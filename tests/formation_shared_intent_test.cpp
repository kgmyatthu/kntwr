#include "../src/formation/formation_shared_intent.h"
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>
#include <stdexcept>
#include <array>
#include <type_traits>
#include <new>
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

namespace si = ntw_shared_intent;
unsigned checks = 0;
void Check(bool condition, const char* label) {
    ++checks;
    if (!condition) { std::fprintf(stderr, "FAIL: %s\n", label); std::exit(1); }
}

// Only this owned test process uses protected pages; no native image or external process is involved.
struct GuardAllocation { void* data = nullptr; std::size_t bytes = 0; };
GuardAllocation guardAllocations[2];
bool captureArrays = false;
unsigned capturedArrays = 0, freedArrays = 0;
std::uint64_t scalarAllocations = 0;
int failArrayAfter = -1;
std::size_t formationRowBytes = 0, soldierRowBytes = 0;
void* operator new(std::size_t bytes) {
    void* p = std::malloc(bytes ? bytes : 1);
    if (!p) throw std::bad_alloc();
    ++scalarAllocations;
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void* operator new[](std::size_t bytes) {
    if (failArrayAfter == 0) { failArrayAfter = -1; throw std::bad_alloc(); }
    if (failArrayAfter > 0) --failArrayAfter;
    if (!captureArrays) return ::operator new(bytes);
    if (capturedArrays == 2) throw std::bad_alloc();
    void* p = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) throw std::bad_alloc();
    guardAllocations[capturedArrays++] = {p, bytes};
    return p;
}
void operator delete[](void* p) noexcept {
    for (auto& allocation : guardAllocations) {
        if (p && allocation.data == p) {
            if (!VirtualFree(p, 0, MEM_RELEASE)) std::abort();
            allocation = {};
            ++freedArrays;
            return;
        }
    }
    ::operator delete(p);
}
void operator delete[](void* p, std::size_t) noexcept { ::operator delete[](p); }
si::Intent Intent(float x = 100) {
    si::Intent i;
    i.revision = i.topology = i.constraints = 1;
    i.command = {{71, 1}, 1, x, 3, 200, 4, 16384, si::Mode::Walk};
    i.frame = {1, x, 3, 200, 0, 1};
    return i;
}
si::Binding Binding(si::Formation f, std::uint64_t slot = 42) {
    return {f, 1, 1, 1, {slot, 2, 5, si::Role::Line}, si::Role::Line};
}
void NoFollowerAccess() {
    si::Work work;
    {
        captureArrays = true;
        si::Store store(1, 17, 850, work);
        captureArrays = false;
        Check(capturedArrays == 2, "guard captures exactly the two owned arrays");
        si::Formation formations[17];
        for (unsigned n = 0; n < 17; ++n) {
            Check(store.CreateFormation(n, {n + 1, 1}, 1, formations[n]) == si::Result::Applied, "guard formation");
            Check(store.Publish(formations[n], Intent()) == si::Result::Applied, "guard initial intent");
        }
        si::Soldier soldier;
        Check(store.CreateSoldier(0, {99, 1}, 1, soldier) == si::Result::Applied, "guard member");
        Check(store.Bind(soldier, Binding(formations[0])) == si::Result::Applied, "guard binding");
        const auto memberBank = guardAllocations[1];
        formationRowBytes = guardAllocations[0].bytes / 17;
        soldierRowBytes = memberBank.bytes / 850;
        Check(work.allocatedBytes == guardAllocations[0].bytes + memberBank.bytes, "compiled allocation byte ledger");
        std::printf("MEMORY formation_row_bytes=%zu soldier_row_bytes=%zu store_bytes=%zu work_bytes=%zu index_node_bytes=%llu\n",
            formationRowBytes, soldierRowBytes, sizeof(si::Store), sizeof(si::Work), work.indexNodeBytes / 867);
        DWORD oldProtection = 0, ignored = 0;
        Check(VirtualProtect(memberBank.data, memberBank.bytes, PAGE_NOACCESS, &oldProtection) != 0, "protect entire soldier bank");
        const auto memberIndex = work.soldierIndex;
        for (auto f : formations) {
            Check(store.Publish(f, Intent()) == si::Result::Unchanged, "guard unchanged command");
            auto changed = Intent(); changed.revision = changed.command.revision = 2;
            changed.command.x = 700;
            Check(store.Publish(f, changed) == si::Result::Applied, "guard changed command");
            Check(store.Cancel(f, 3) == si::Result::Applied, "guard cancel");
            Check(store.Retire(f) == si::Result::Applied, "guard formation retirement");
            si::Formation replacement;
            Check(store.CreateFormation(f.index, formations[(f.index + 1) % 17].id, 2, replacement) == si::Result::Invalid,
                "guard duplicate formation lookup never touches member index");
            Check(store.CreateFormation(f.index, f.id, 2, replacement) == si::Result::Applied, "guard formation index insertion");
            Check(store.Publish(f, Intent()) == si::Result::Stale, "guard stale formation refusal");
        }
        Check(work.soldierIndex == memberIndex, "guard protects embedded member index as well as bindings");
        Check(VirtualProtect(memberBank.data, memberBank.bytes, oldProtection, &ignored) != 0, "restore owned pages");
        Check(store.Resolve(soldier).verdict == si::Verdict::StaleFormation, "guard preserves lazy invalidation");
    }
    Check(freedArrays == 2 && work.deallocations == 2, "guarded arrays reclaimed");
    std::printf("STRUCTURAL protected_soldier_capacity=850 formations=17 command_member_access=none\n");
}
void InitialSharing() {
    si::Work work;
    si::Store store(9, 2, 3, work);
    si::Formation a, b;
    si::Soldier x, y, z;
    Check(store.CreateFormation(0, {0x12345678, 3}, 1, a) == si::Result::Applied, "create formation A");
    Check(store.CreateFormation(1, {0x92345678, 3}, 1, b) == si::Result::Applied, "full serial distinguishes formation B");
    Check(store.CreateSoldier(0, {11, 2}, 1, x) == si::Result::Applied, "create soldier X");
    Check(store.CreateSoldier(1, {12, 2}, 1, y) == si::Result::Applied, "create soldier Y");
    Check(store.CreateSoldier(2, {13, 2}, 1, z) == si::Result::Applied, "create soldier Z");
    Check(store.Publish(a, Intent()) == si::Result::Applied, "publish A");
    Check(store.Publish(b, Intent(300)) == si::Result::Applied, "publish B");
    Check(store.Bind(x, Binding(a)) == si::Result::Applied, "bind X to A");
    Check(store.Bind(y, Binding(a, 43)) == si::Result::Applied, "bind Y to A");
    Check(store.Bind(z, Binding(b)) == si::Result::Applied, "bind Z to B");
    auto rx = store.Resolve(x), ry = store.Resolve(y), rz = store.Resolve(z);
    Check(rx.verdict == si::Verdict::Shared && ry.verdict == si::Verdict::Shared && rz.verdict == si::Verdict::Shared, "all followers resolve");
    Check(rx.view.intent == ry.view.intent && rx.view.intent != rz.view.intent, "sharing stays within formation");
    Check(rx.view.x == 95 && rx.view.y == 3 && rx.view.z == 202, "local (2,5), quarter-turn at (100,200) gives (95,202)");
    Check(rz.view.x == 295 && store.Current(rx.view), "other formation frame and current snapshot");
}
struct Fixture {
    si::Work work;
    si::Store store{9, 2, 2, work};
    si::Formation f;
    si::Soldier s;
    Fixture() {
        Check(store.CreateFormation(0, {21, 1}, 1, f) == si::Result::Applied, "fixture formation");
        Check(store.CreateSoldier(0, {31, 1}, 1, s) == si::Result::Applied, "fixture soldier");
        Check(store.Publish(f, Intent()) == si::Result::Applied, "fixture publish");
        Check(store.Bind(s, Binding(f)) == si::Result::Applied, "fixture binding");
    }
};
void RevisionsAndRefusal() {
    Fixture f;
    auto old = f.store.Resolve(f.s).view;
    Check(f.store.Publish(f.f, Intent()) == si::Result::Unchanged, "identical publication is no-op");
    Check(f.store.Bind(f.s, Binding(f.f)) == si::Result::Unchanged, "identical binding is no-op");
    auto command = Intent();
    command.revision = command.command.revision = 2;
    command.command.x = 400;
    Check(f.store.Publish(f.f, command) == si::Result::Applied, "new common command");
    auto current = f.store.Resolve(f.s).view;
    Check(current.binding == old.binding && current.x == old.x, "common command preserves stable slot and separate frame");
    Check(!f.store.Current(old) && f.store.Current(current), "old publication view rejected");
    Check(f.store.Publish(f.f, Intent()) == si::Result::Stale, "old publication cannot overwrite command");
    Check(f.store.Current(current), "refused publication leaves committed state");
    auto frame = command;
    frame.revision = 3;
    frame.frame.revision = 2;
    frame.frame.x = 110;
    Check(f.store.Publish(f.f, frame) == si::Result::Applied, "frame advances without command/topology change");
    current = f.store.Resolve(f.s).view;
    Check(current.x == 105 && current.binding == old.binding && current.intent.command == command.command, "frame moves target only");
    auto bad = frame;
    bad.revision = 4;
    bad.frame.x = 120;
    Check(f.store.Publish(f.f, bad) == si::Result::Stale, "changed frame needs new frame revision");
    bad = frame; bad.revision = 4; bad.command.speed = 9;
    Check(f.store.Publish(f.f, bad) == si::Result::Stale, "changed command needs new command revision");
    for (unsigned kind = 0; kind < 8; ++kind) {
        bad = frame; bad.revision = 4; bad.command.revision = 3; bad.frame.revision = 3;
        switch (kind) {
        case 0: bad.command.x = std::numeric_limits<float>::quiet_NaN(); break;
        case 1: bad.frame.z = std::numeric_limits<float>::infinity(); break;
        case 2: bad.command.speed = -1; break;
        case 3: bad.command.mode = static_cast<si::Mode>(99); break;
        case 4: bad.frame.cosine = 1; break;
        case 5: bad.command.id.incarnation = 0; break;
        case 6: bad.topology = 0; break;
        case 7: bad.constraints = 0; break;
        }
        Check(f.store.Publish(f.f, bad) == si::Result::Invalid, "malformed publication refused");
        Check(f.store.Current(current), "malformed publication is transactional");
    }
    auto topology = frame;
    topology.revision = 4; topology.topology = 2;
    Check(f.store.Publish(f.f, topology) == si::Result::Applied, "new topology does not enumerate bindings");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::StaleBinding, "old topology binding explicitly stale");
    Check(!f.store.Current(current), "topology invalidates old view");
    auto binding = Binding(f.f); binding.revision = 2; binding.topology = 2;
    Check(f.store.Bind(f.s, binding) == si::Result::Applied, "explicit topology rebind");
    current = f.store.Resolve(f.s).view;
    auto staleTopology = Binding(f.f); staleTopology.revision = 3;
    Check(f.store.Bind(f.s, staleTopology) == si::Result::Stale && f.store.Current(current), "old topology cannot rebind");
    auto wrong = binding; wrong.revision = 3; wrong.role = si::Role::LeftOfficer;
    Check(f.store.Bind(f.s, wrong) == si::Result::Invalid, "role mismatch refused");
    wrong = binding; wrong.revision = 3; wrong.slot.x = std::numeric_limits<float>::quiet_NaN();
    Check(f.store.Bind(f.s, wrong) == si::Result::Invalid, "nonfinite slot refused");
    wrong = binding; wrong.revision = 3; wrong.slot.id = 0;
    Check(f.store.Bind(f.s, wrong) == si::Result::Invalid, "missing logical slot refused");
    wrong = binding; wrong.revision = 3;
    wrong.role = wrong.slot.role = static_cast<si::Role>(99);
    Check(f.store.Bind(f.s, wrong) == si::Result::Invalid, "unknown role refused even if matching");
    Check(f.store.Current(current), "refused bindings retain committed target");
    topology.revision = 5; topology.constraints = 2;
    Check(f.store.Publish(f.f, topology) == si::Result::Applied, "constraints advance separately");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::StaleBinding, "constraint change requires explicit valid rebind");
    Check(f.store.Bind(f.s, binding) == si::Result::Stale, "old constraints cannot rejoin");
    binding.constraints = 2; binding.revision = 3;
    Check(f.store.Bind(f.s, binding) == si::Result::Applied, "constraints explicitly accepted");
    current = f.store.Resolve(f.s).view;
    auto backwards = topology; backwards.revision = 6; backwards.topology = 1;
    Check(f.store.Publish(f.f, backwards) == si::Result::Stale && f.store.Current(current), "topology cannot decrease");
    backwards = topology; backwards.revision = 6; backwards.constraints = 1;
    Check(f.store.Publish(f.f, backwards) == si::Result::Stale && f.store.Current(current), "constraints cannot decrease");
    // Finite inputs can overflow projection; do not publish an unusable target.
    topology.revision = 6; topology.frame.revision = 3;
    topology.frame = {3, (std::numeric_limits<float>::max)(), 3, 0, 1, 0};
    Check(f.store.Publish(f.f, topology) == si::Result::Applied, "finite extreme frame admitted");
    binding.revision = 4; binding.slot.x = (std::numeric_limits<float>::max)();
    Check(f.store.Bind(f.s, binding) == si::Result::Applied, "finite extreme local slot admitted");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::InvalidGeometry, "projection overflow returns no shared intent");
}
void Lifecycle() {
    Fixture f;
    auto initial = f.store.Resolve(f.s).view;
    const si::Exception exceptions[] = {si::Exception::Detached, si::Exception::Blocked,
        si::Exception::IndividualCombat, si::Exception::Unsupported};
    const si::Verdict verdicts[] = {si::Verdict::Detached, si::Verdict::Blocked,
        si::Verdict::IndividualCombat, si::Verdict::Unsupported};
    std::uint64_t revision = 1;
    for (unsigned n = 0; n < 4; ++n) {
        Check(f.store.Override(f.s, ++revision, exceptions[n]) == si::Result::Applied, "explicit exception");
        Check(f.store.Resolve(f.s).verdict == verdicts[n], "exception remains caller responsibility");
        Check(!f.store.Current(initial), "exception invalidates view");
        Check(f.store.Override(f.s, revision, exceptions[n]) == si::Result::Unchanged, "duplicate exception event no-op");
        Check(f.store.Override(f.s, revision + 1, si::Exception::None) == si::Result::Invalid, "cannot silently clear exception");
        Check(f.store.Bind(f.s, Binding(f.f)) == si::Result::Stale, "old binding cannot rejoin");
        auto b = Binding(f.f); b.revision = ++revision;
        Check(f.store.Bind(f.s, b) == si::Result::Applied, "explicit valid rejoin");
        Check(f.store.Resolve(f.s).verdict == si::Verdict::Shared, "rejoined consumer resolves");
    }
    Check(f.store.Override(f.s, revision + 1, static_cast<si::Exception>(99)) == si::Result::Invalid, "unknown exception refused");
    auto before = f.work;
    Check(f.store.Cancel(f.f, 2) == si::Result::Applied, "cancel command");
    Check(f.work.memberVisits == before.memberVisits && f.work.bindingWrites == before.bindingWrites, "cancel has no member fanout");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::NoCommand, "cancellation invalidates lazily");
    Check(f.store.Cancel(f.f, 2) == si::Result::Unchanged, "duplicate cancellation no-op");
    auto cancelledBinding = Binding(f.f); cancelledBinding.revision = revision + 1;
    Check(f.store.Bind(f.s, cancelledBinding) == si::Result::Stale, "no rejoin into cancelled command");
    auto i = Intent(); i.revision = 3;
    Check(f.store.Publish(f.f, i) == si::Result::Stale, "cancelled command cannot reactivate without new command revision");
    i.command.revision = 2;
    Check(f.store.Publish(f.f, i) == si::Result::Applied, "explicit newer command resumes formation");
    si::Formation other;
    Check(f.store.CreateFormation(1, {22, 1}, 1, other) == si::Result::Applied, "transfer destination");
    Check(f.store.Publish(other, Intent(300)) == si::Result::Applied, "destination intent");
    auto b = Binding(other); b.revision = ++revision;
    Check(f.store.Bind(f.s, b) == si::Result::Applied, "soldier transfer");
    Check(f.store.Resolve(f.s).view.x == 295, "transfer uses destination formation");
    Check(f.store.Retire(f.f) == si::Result::Applied, "retire source formation");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::Shared, "source retirement does not affect transferred soldier");
    auto prior = f.store.Resolve(f.s).view;
    before = f.work;
    Check(f.store.Retire(other) == si::Result::Applied, "retire destination");
    Check(f.work.memberVisits == before.memberVisits, "retirement no eager member scan");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::StaleFormation && !f.store.Current(prior), "retired formation invalidates binding and view");
    auto oldFormation = other;
    Check(f.store.CreateFormation(1, {22, 2}, 1, other) == si::Result::Stale, "reuse requires greater storage generation");
    Check(f.store.CreateFormation(1, {22, 2}, 2, other) == si::Result::Applied, "formation reuse");
    Check(f.store.Publish(oldFormation, Intent()) == si::Result::Stale, "old-generation command refused");
    Check(f.store.Publish(other, Intent(500)) == si::Result::Applied, "new generation publish");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::StaleFormation, "reuse never implicitly rejoins followers");
    b = Binding(other); b.revision = ++revision;
    Check(f.store.Bind(f.s, b) == si::Result::Applied, "explicit rebind to new generation");
    auto oldSoldier = f.s;
    Check(f.store.Retire(f.s) == si::Result::Applied, "soldier retires");
    Check(f.store.Resolve(oldSoldier).verdict == si::Verdict::StaleSoldier, "retired soldier rejected");
    Check(f.store.CreateSoldier(0, {31, 2}, 2, f.s) == si::Result::Applied, "soldier reuse");
    Check(f.store.Bind(oldSoldier, b) == si::Result::Stale, "stale soldier cannot bind");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::Unbound, "new soldier has no inherited binding");
    b.revision = 1;
    Check(f.store.Bind(f.s, b) == si::Result::Applied, "fresh soldier binding");
    auto current = f.store.Resolve(f.s).view;
    auto forged = f.s; forged.id.incarnation--;
    Check(f.store.Resolve(forged).verdict == si::Verdict::StaleSoldier, "full source incarnation checked");
    forged = f.s; forged.generation--;
    Check(f.store.Resolve(forged).verdict == si::Verdict::StaleSoldier, "storage generation checked");
    forged = f.s; forged.epoch--;
    Check(f.store.Resolve(forged).verdict == si::Verdict::StaleSoldier, "store epoch checked");
    forged = f.s; forged.index = 2;
    Check(f.store.Resolve(forged).verdict == si::Verdict::StaleSoldier, "out-of-range soldier handle refused");
    auto forgedFormation = other; forgedFormation.index = 2;
    Check(f.store.Publish(forgedFormation, Intent()) == si::Result::Stale, "out-of-range formation handle refused");
    forgedFormation = other; forgedFormation.generation--;
    Check(f.store.Publish(forgedFormation, Intent()) == si::Result::Stale, "formation generation checked");
    Check(f.store.Reset(9) == si::Result::Stale && f.store.Current(current), "old reset epoch refused transactionally");
    Check(f.store.Reset(10) == si::Result::Applied, "explicit epoch reset");
    Check(!f.store.Current(current) && f.store.Resolve(f.s).verdict == si::Verdict::StaleSoldier, "reset invalidates values without dangling references");
    Check(f.store.Publish(other, Intent()) == si::Result::Stale, "old epoch command refused");
    Check(f.store.CreateFormation(1, {22, 2}, 1, other) == si::Result::Applied, "new epoch can restart generations");
    Check(f.store.CreateSoldier(0, {31, 2}, 1, f.s) == si::Result::Applied, "new epoch soldier storage recovery");
}
void CapacityAndOverflow() {
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    si::Work work;
    {
        si::Store store(1, 2, 2, work);
        si::Formation f, spare;
        si::Soldier s, extra;
        Check(store.CreateFormation(0, {10, 1}, 1, f) == si::Result::Applied, "capacity first formation");
        spare = f;
        Check(store.CreateFormation(2, {20, 1}, 1, spare) == si::Result::Capacity && spare == f, "out-of-capacity preserves output handle");
        Check(store.CreateFormation(1, {10, 1}, 1, spare) == si::Result::Invalid, "duplicate full formation identity refused");
        Check(store.CreateFormation(1, {10, 2}, max, spare) == si::Result::Applied, "same serial distinct incarnation");
        Check(store.Retire(spare) == si::Result::Applied, "retire max-generation formation");
        Check(store.CreateFormation(1, {20, 1}, 1, spare) == si::Result::Overflow, "formation generation cannot wrap");
        Check(store.CreateSoldier(0, {30, 1}, 1, s) == si::Result::Applied, "capacity first soldier");
        Check(store.CreateSoldier(0, {31, 1}, 2, extra) == si::Result::Capacity, "occupied row cannot be stolen");
        Check(store.CreateSoldier(1, {30, 1}, 1, extra) == si::Result::Invalid, "duplicate soldier identity refused");
        Check(store.CreateSoldier(1, {0, 1}, 1, extra) == si::Result::Invalid, "zero serial refused");
        Check(store.CreateSoldier(1, {31, 1}, 0, extra) == si::Result::Invalid, "zero generation refused");
        Check(store.CreateSoldier(1, {31, 1}, max, extra) == si::Result::Applied, "last soldier generation");
        Check(store.Retire(extra) == si::Result::Applied, "retire last generation");
        Check(store.CreateSoldier(1, {32, 1}, 1, extra) == si::Result::Overflow, "soldier generation cannot wrap");
        Check(store.Publish(f, Intent()) == si::Result::Applied, "overflow fixture intent");
        auto b = Binding(f); b.revision = max;
        Check(store.Bind(s, b) == si::Result::Applied, "last membership revision");
        auto v = store.Resolve(s).view;
        Check(store.Override(s, 1, si::Exception::Blocked) == si::Result::Overflow && store.Current(v), "membership overflow is transactional");
        auto i = Intent(); i.revision = max; i.command.revision = 2;
        Check(store.Publish(f, i) == si::Result::Applied, "last publication revision");
        v = store.Resolve(s).view;
        i.revision = 1; i.command.revision = 3;
        Check(store.Publish(f, i) == si::Result::Overflow && store.Current(v), "publication overflow is transactional");
        Check(store.Cancel(f, 1) == si::Result::Overflow && store.Current(v), "cancellation overflow does not corrupt state");
        work.resolutions = max;
        Check(store.Resolve(s).verdict == si::Verdict::Shared && work.resolutions == max && work.saturated, "accounting saturates visibly rather than wrapping");
        Check(store.Reset(max) == si::Result::Applied, "last epoch");
        Check(store.Reset(1) == si::Result::Overflow && store.Epoch() == max, "epoch cannot wrap");
        Check(store.CreateSoldier(0, {30, 1}, 1, s) == si::Result::Applied, "reset recovers capacity");
        Check(store.Retire(s) == si::Result::Applied, "retirement permits ordinary capacity reuse");
        Check(store.CreateSoldier(0, {30, 2}, 2, s) == si::Result::Applied, "ordinary capacity recovery");
    }
    Check(work.allocations == 2 && work.deallocations == 2, "both owned arrays reclaimed");
    bool invalid = false;
    try { si::Store bad(0, 1, 1, work); }
    catch (const std::invalid_argument&) { invalid = true; }
    Check(invalid, "zero epoch constructor refused");
    si::Store empty(1, 0, 0, work);
    si::Soldier s;
    Check(empty.CreateSoldier(0, {1, 1}, 1, s) == si::Result::Capacity, "zero capacity explicit refusal");
}
struct Physical {
    int health = 99, ammo = 17;
    float fatigue = 0.25f, x = -42, y = 8, z = 19;
    std::uint64_t rng = 0xFEDCBA9876543210ull;
    bool operator==(const Physical&) const = default;
};
template<class T> concept HasCompletion = requires(T& store, si::Formation f) { store.Complete(f); };
static_assert(!HasCompletion<si::Store>);
static_assert(std::is_trivially_copyable_v<si::Binding> && std::is_trivially_copyable_v<si::View>);

unsigned HeightBound(std::uint32_t count) {
    std::uint64_t previous = 0, minimum = 1;
    unsigned height = 0;
    while (minimum <= count) {
        ++height;
        const auto next = 1 + previous + minimum;
        previous = minimum;
        minimum = next;
    }
    return height;
}
void IndexBudget(const si::IndexWork& before, const si::IndexWork& after, unsigned height) {
    Check(after.comparisons - before.comparisons <= 2ull * height, "exact-key comparisons bounded by two AVL paths");
    Check(after.probes - before.probes <= 24ull * height + 24, "all index probes bounded by AVL height");
    Check(after.linkWrites - before.linkWrites <= 8ull * height + 8 &&
        after.heightWrites - before.heightWrites <= 6ull * height + 4 &&
        after.rotations - before.rotations <= 2ull * height, "index updates and rotations bounded by AVL height");
}
void PrintIndex(const char* phase, const char* kind, const si::IndexWork& i) {
    std::printf("INDEX phase=%s kind=%s probes=%llu comparisons=%llu link_writes=%llu height_writes=%llu rotations=%llu cleared_nodes=%llu\n",
        phase, kind, i.probes, i.comparisons, i.linkWrites, i.heightWrites, i.rotations, i.clearedNodes);
}
void PrintWork(const char* phase, std::uint32_t capacity, std::uint32_t active, const si::Work& w) {
    std::printf("LEDGER phase=%s capacity=%u active=%u initialized=%llu formation_probes=%llu soldier_probes=%llu member_visits=%llu "
        "binding_writes=%llu publications=%llu unchanged=%llu resolutions=%llu exceptions=%llu outputs=%llu "
        "allocations=%llu deallocations=%llu allocated_bytes=%llu deallocated_bytes=%llu index_node_bytes=%llu "
        "reclaimed=%llu reset_visits=%llu saturated=%u\n", phase, capacity, active, w.initializedRows, w.formationProbes,
        w.soldierProbes, w.memberVisits, w.bindingWrites, w.publications, w.unchanged, w.resolutions, w.exceptions, w.outputCopies,
        w.allocations, w.deallocations, w.allocatedBytes, w.deallocatedBytes, w.indexNodeBytes, w.reclaimedRows, w.resetVisits,
        unsigned(w.saturated));
    PrintIndex(phase, "formation", w.formationIndex);
    PrintIndex(phase, "soldier", w.soldierIndex);
}
void Population(std::uint32_t count, std::uint32_t formationCount, unsigned distribution = 0) {
    // Synthetic caller-owned fixtures, not native replay or engine manpower limits.
    Check(formationCount && (std::uint64_t(count) + formationCount - 1) / formationCount <= 850,
        "synthetic total does not increase per-formation membership beyond fixture boundary");
    si::Work work;
    std::vector<Physical> physical(count);
    const auto untouched = physical;
    std::vector<si::Soldier> soldiers(count);
    std::vector<si::Formation> formations(formationCount);
    {
        si::Store store(77, formationCount, count, work);
        const auto allocations = scalarAllocations;
        for (std::uint32_t n = 0; n < formationCount; ++n) {
            Check(store.CreateFormation(n, {10000 + n, 1}, 1, formations[n]) == si::Result::Applied, "population formation creation");
            Check(store.Publish(formations[n], Intent()) == si::Result::Applied, "population initial intent");
        }
        for (std::uint32_t n = 0; n < count; ++n) {
            si::Id id{0x80000000u + n, 5};
            if (distribution == 1) id.serial = 0x80000000u + count - 1 - n;
            if (distribution == 2) id = {((n & 0xFFFFu) << 16) | 0x55AAu, (n >> 16) + 1};
            const auto before = work.soldierIndex;
            Check(store.CreateSoldier(n, id, 1, soldiers[n]) == si::Result::Applied, "population soldier creation");
            IndexBudget(before, work.soldierIndex, HeightBound(n + 1));
            auto binding = Binding(formations[n % formationCount], n + 1);
            binding.slot.x = float(n % 40); binding.slot.z = float(n / 40);
            Check(store.Bind(soldiers[n], binding) == si::Result::Applied, "population membership");
        }
        const auto initialized = work;
        Check(initialized.initializedRows == count + formationCount &&
            initialized.memberVisits == std::uint64_t(count) * 2 + initialized.soldierIndex.probes,
            "initial membership and identity index work fully counted");
        Check(initialized.bindingWrites == count && initialized.allocations == 2, "membership writes and owned allocations counted");
        Check(initialized.soldierIndex.comparisons <= 2ull * count * HeightBound(count) &&
            initialized.soldierIndex.probes <= std::uint64_t(count) * (24 * HeightBound(count) + 24),
            "population registration has subquadratic count bound");
        Check(work.allocatedBytes == formationRowBytes * formationCount + soldierRowBytes * count,
            "population memory uses actual compiled row sizes");
        std::printf("POPULATION total=%u formations=%u distribution=%u max_members=%u\n",
            count, formationCount, distribution, (count + formationCount - 1) / formationCount);
        PrintWork("initialized", count, count, initialized);
        auto intent = Intent();
        for (auto f : formations) Check(store.Publish(f, intent) == si::Result::Unchanged, "idle unchanged publication");
        intent.revision = intent.command.revision = 2;
        intent.command.x = 123;
        for (auto f : formations) Check(store.Publish(f, intent) == si::Result::Applied, "shared common-command change");
        const auto published = work;
        Check(published.formationProbes - initialized.formationProbes == 2 * formationCount, "one formation probe per publication");
        Check(published.memberVisits == initialized.memberVisits && published.soldierProbes == initialized.soldierProbes &&
            published.bindingWrites == initialized.bindingWrites && published.resolutions == initialized.resolutions &&
            published.outputCopies == initialized.outputCopies && published.allocations == initialized.allocations &&
            published.resetVisits == initialized.resetVisits, "shared publication has no hidden follower work or output materialization");
        Check(published.soldierIndex == initialized.soldierIndex && published.formationIndex == initialized.formationIndex,
            "common commands never traverse either identity index");
        PrintWork("commands", count, count, published);
        for (auto s : soldiers) {
            const auto r = store.Resolve(s);
            Check(r.verdict == si::Verdict::Shared && r.view.binding.slot.id == s.index + 1 &&
                r.view.intent.command.x == 123 && r.view.x == 100 - float(s.index / 40) &&
                r.view.z == 200 + float(s.index % 40), "individual resolution remains required with stable grid slot");
        }
        const auto resolved = work;
        Check(resolved.resolutions - published.resolutions == count &&
            resolved.memberVisits - published.memberVisits == count &&
            resolved.soldierProbes - published.soldierProbes == count &&
            resolved.formationProbes - published.formationProbes == count &&
            resolved.outputCopies - published.outputCopies == count, "all individual resolution and output work counted");
        PrintWork("resolved", count, count, resolved);
        if (count >= 80000) {
            std::uint64_t maxCreate = 0, maxRetire = 0;
            for (unsigned event = 0; event < 128; ++event) {
                const auto at = (event * 7919u) % count;
                const auto old = soldiers[at];
                auto before = work.soldierIndex;
                Check(store.Retire(old) == si::Result::Applied, "large-tree retire");
                IndexBudget(before, work.soldierIndex, HeightBound(count));
                if (work.soldierIndex.probes - before.probes > maxRetire) maxRetire = work.soldierIndex.probes - before.probes;
                before = work.soldierIndex;
                Check(store.CreateSoldier(at, old.id, old.generation + 1, soldiers[at]) == si::Result::Applied, "large-tree exact-ID reuse");
                IndexBudget(before, work.soldierIndex, HeightBound(count));
                if (work.soldierIndex.probes - before.probes > maxCreate) maxCreate = work.soldierIndex.probes - before.probes;
                auto binding = Binding(formations[at % formationCount], at + 1);
                binding.slot.x = float(at % 40); binding.slot.z = float(at / 40);
                Check(store.Bind(soldiers[at], binding) == si::Result::Applied &&
                    store.Retire(old) == si::Result::Stale && store.Resolve(soldiers[at]).verdict == si::Verdict::Shared,
                    "large-tree stale retirement preserves rebound replacement");
            }
            std::printf("LARGE_CHURN population=%u cycles=128 active=%u height_bound=%u max_create_probes=%llu max_retire_probes=%llu\n",
                count, count, HeightBound(count), maxCreate, maxRetire);
            PrintWork("large-churn", count, count, work);
        }
        // Even a frame centered on the destination conveys no member arrival/completion.
        Check(store.Override(soldiers[0], 2, si::Exception::Blocked) == si::Result::Applied, "blocked population member");
        Check(store.Override(soldiers[1], 2, si::Exception::Detached) == si::Result::Applied, "detached population member");
        std::uint32_t shared = 0, callerOwned = 0;
        for (auto s : soldiers) {
            const auto r = store.Resolve(s);
            if (r.verdict == si::Verdict::Shared) ++shared; else ++callerOwned;
        }
        Check(shared == count - 2 && callerOwned == 2 && work.exceptions == 2, "completion cannot ignore outstanding exceptions: caller still receives both");
        Check(physical == untouched, "no health/ammo/fatigue/pose/RNG mutation");
        const auto beforeReset = work;
        Check(store.Reset(78) == si::Result::Applied, "explicit population reclamation");
        Check(work.resetVisits - beforeReset.resetVisits == count + formationCount &&
            work.memberVisits - beforeReset.memberVisits == count &&
            work.reclaimedRows - beforeReset.reclaimedRows == count + formationCount, "reset scans and reclamation fully counted");
        Check(work.formationIndex.clearedNodes - beforeReset.formationIndex.clearedNodes == formationCount &&
            work.soldierIndex.clearedNodes - beforeReset.soldierIndex.clearedNodes == count, "reset index clearing fully counted");
        Check(scalarAllocations == allocations, "no scalar or array allocations during registration/events/resolution/reset");
        std::printf("WORK synthetic population=%u formations=%u init_rows=%llu init_member_visits=%llu "
            "command_probes=%llu command_member_visits=%llu resolutions=%llu resolution_outputs=%llu "
            "exception_events=%llu reset_visits=%llu allocations=%llu\n", count, formationCount,
            initialized.initializedRows, initialized.memberVisits,
            published.formationProbes - initialized.formationProbes, published.memberVisits - initialized.memberVisits,
            resolved.resolutions - published.resolutions, resolved.outputCopies - published.outputCopies,
            work.exceptions, work.resetVisits, work.allocations);
    }
    Check(work.deallocations == 2, "population storage released");
    Check(work.deallocatedBytes == work.allocatedBytes, "population byte reclamation balanced");
    PrintWork("reclaimed", count, 0, work);
}

std::array<si::Resolution, 4> OrderedStream(bool reverseReads, std::uint32_t padding) {
    si::Work work;
    si::Store store(42, 2 + padding, 4 + padding, work);
    std::array<si::Formation, 2> formations;
    std::array<si::Soldier, 4> soldiers;
    for (unsigned n = 0; n < 2; ++n) {
        Check(store.CreateFormation(n, {100 + n, 1}, 1, formations[n]) == si::Result::Applied, "determinism create formation");
        Check(store.Publish(formations[n], Intent(float(100 * (n + 1)))) == si::Result::Applied, "determinism publish");
    }
    for (unsigned n = 0; n < 4; ++n) {
        Check(store.CreateSoldier(n, {200 + n, 1}, 1, soldiers[n]) == si::Result::Applied, "determinism create soldier");
        Check(store.Bind(soldiers[n], Binding(formations[n % 2], n + 10)) == si::Result::Applied, "determinism bind");
    }
    auto changed = Intent(999); changed.revision = changed.command.revision = changed.frame.revision = 2;
    Check(store.Publish(formations[0], changed) == si::Result::Applied, "determinism command event");
    Check(store.Override(soldiers[1], 2, si::Exception::Blocked) == si::Result::Applied, "determinism exception event");
    auto transfer = Binding(formations[1], 90); transfer.revision = 2;
    Check(store.Bind(soldiers[2], transfer) == si::Result::Applied, "determinism transfer event");
    std::array<si::Resolution, 4> results;
    for (unsigned n = 0; n < 4; ++n) {
        const unsigned index = reverseReads ? 3 - n : n;
        results[index] = store.Resolve(soldiers[index]);
    }
    return results; // Test-owned canonical output array, separate from store accounting.
}
void Determinism() {
    const auto a = OrderedStream(false, 0), b = OrderedStream(true, 7);
    for (unsigned n = 0; n < 4; ++n)
        Check(a[n].verdict == b[n].verdict && a[n].view == b[n].view, "same ordered events, different allocation and consumer order: exact canonical equality");
}

namespace pf = ntw_formation_plan;
si::Result Handoff(si::Store& store, si::Soldier soldier, si::Formation formation,
                   const pf::State& state, const pf::Binding& binding) {
    if (!state.valid || !state.slots || binding.slot >= state.count ||
        binding.member != soldier.id || state.key.formation != formation.id) return si::Result::Invalid;
    // This all-Line fixture explicitly chooses layout as topology and starts constraint/binding revisions at one.
    return store.Bind(soldier, {formation, 1, state.key.layout, 1, state.slots[binding.slot], si::Role::Line});
}
void AssignmentHandoff() {
    pf::Binding bindings[2][2]{};
    pf::Slot slots[2][2]{};
    pf::Target targets[2][2]{};
    std::uint32_t order[2]{}, owners[2]{}, rankMembers[2]{}, rankSlots[2]{};
    pf::Projection projections[2]{};
    pf::State state;
    state.bindings = bindings[0]; state.slots = slots[0]; state.targets = targets[0]; state.capacity = 2;
    pf::Scratch scratch;
    scratch.bindings = bindings[1]; scratch.slots = slots[1]; scratch.targets = targets[1]; scratch.capacity = 2;
    scratch.order = order; scratch.owners = owners; scratch.rankMembers = rankMembers;
    scratch.rankSlots = rankSlots; scratch.projections = projections;
    const pf::Member members[] = {{{31, 1}, 0, 0}, {{32, 1}, 2, 0}};
    const pf::Slot inputSlots[] = {{101, 0, 0}, {202, 2, 0}};
    pf::Request request;
    request.key = {{21, 1}, {71, 1}, 1}; request.members = members; request.slots = inputSlots; request.count = 2;
    pf::Counts planWork;
    Check(pf::Prepare(state, request, scratch, &planWork) == pf::Result::Ready, "offline assignment Prepare");
    Check(pf::Commit(state, scratch), "offline assignment Commit");
    si::Work work;
    si::Store store(9, 1, 2, work);
    si::Formation formation;
    Check(store.CreateFormation(0, state.key.formation, 1, formation) == si::Result::Applied, "assignment formation identity");
    auto intent = Intent(); intent.frame = {1, 0, 0, 0, 1, 0};
    Check(store.Publish(formation, intent) == si::Result::Applied, "assignment shared intent");
    si::Soldier soldiers[2];
    for (unsigned n = 0; n < 2; ++n) {
        Check(store.CreateSoldier(n, state.bindings[n].member, 1, soldiers[n]) == si::Result::Applied, "assignment member identity");
        Check(Handoff(store, soldiers[n], formation, state, state.bindings[n]) == si::Result::Applied, "typed committed assignment handoff");
        auto r = store.Resolve(soldiers[n]);
        Check(r.verdict == si::Verdict::Shared && r.view.binding.slot.id == (n == 0 ? 101 : 202) &&
            r.view.x == (n == 0 ? 0 : 2), "logical slot from committed planner, not physical index");
    }
    Check(planWork.fullSolves == 1, "offline handoff fixture initialized by one explicit full solve");
    intent.revision = intent.command.revision = 2; intent.command.x = 77;
    Check(store.Publish(formation, intent) == si::Result::Applied, "common command after assignment handoff");
    Check(store.Resolve(soldiers[1]).view.binding.slot.id == 202, "common change retains handoff binding");
}
void SmallRegistrationBudget() {
    constexpr std::uint32_t count = 256;
    si::Work work;
    si::Store store(1, count, count, work);
    for (std::uint32_t n = 0; n < count; ++n) {
        si::Formation formation;
        si::Soldier soldier;
        Check(store.CreateFormation(n, {n + 1, 1}, 1, formation) == si::Result::Applied, "small registration formation");
        Check(store.CreateSoldier(n, {n + 1, 1}, 1, soldier) == si::Result::Applied, "small registration soldier");
    }
    std::printf("SMALL capacity=%u formation_probes=%llu member_visits=%llu budget_per_kind=%llu\n",
        count, work.formationProbes, work.memberVisits, std::uint64_t(count) * 96);
    Check(work.memberVisits <= std::uint64_t(count) * 96 && work.formationProbes <= std::uint64_t(count) * 96,
        "registration work must be subquadratic at 256 rows");
}
// Characterization of existing-correct exception/revision/constructor contracts, not fabricated REDs.
void ExceptionAndRevisionCharacterization() {
    Fixture f;
    Check(f.store.Override(f.s, 2, si::Exception::Blocked) == si::Result::Applied, "persistent override begins");
    auto i = Intent(); i.revision = i.command.revision = 2; i.command.x = 500;
    Check(f.store.Publish(f.f, i) == si::Result::Applied, "publish while overridden");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::Blocked, "publish preserves override");
    Check(f.store.Cancel(f.f, 3) == si::Result::Applied, "cancel while overridden");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::Blocked, "cancel preserves explicit exception verdict");
    i.revision = 4; i.command.revision = 3;
    Check(f.store.Publish(f.f, i) == si::Result::Applied, "resume while overridden");
    Check(f.store.Resolve(f.s).verdict == si::Verdict::Blocked, "resume cannot implicitly rejoin member");
    auto b = Binding(f.f); b.revision = 2;
    Check(f.store.Bind(f.s, b) == si::Result::Stale, "equal membership revision cannot rejoin");
    b.revision = 3;
    Check(f.store.Bind(f.s, b) == si::Result::Applied && f.store.Resolve(f.s).verdict == si::Verdict::Shared, "newer explicit rejoin");

    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    Fixture command;
    i = Intent(); i.revision = 2; i.command.revision = max;
    Check(command.store.Publish(command.f, i) == si::Result::Applied, "independent command token exhaustion");
    const auto v = command.store.Resolve(command.s).view;
    Check(command.store.Publish(command.f, i) == si::Result::Unchanged && command.store.Current(v), "max-command exact no-op");
    auto rejected = i; rejected.revision = 3; rejected.command.x = 101;
    Check(command.store.Publish(command.f, rejected) == si::Result::Overflow && command.store.Current(v), "command exhaustion transactional refusal");
    i.revision = 3; i.frame.revision = 2; i.frame.x = 111;
    Check(command.store.Publish(command.f, i) == si::Result::Applied, "exhausted command permits independent frame event");
    Fixture frame;
    i = Intent(); i.revision = 2; i.frame.revision = max;
    Check(frame.store.Publish(frame.f, i) == si::Result::Applied, "independent frame token exhaustion");
    const auto fv = frame.store.Resolve(frame.s).view;
    Check(frame.store.Publish(frame.f, i) == si::Result::Unchanged && frame.store.Current(fv), "max-frame exact no-op");
    rejected = i; rejected.revision = 3; rejected.frame.x = 101;
    Check(frame.store.Publish(frame.f, rejected) == si::Result::Overflow && frame.store.Current(fv), "frame exhaustion transactional refusal");
    i.revision = 3; i.command.revision = 2; i.command.x = 111;
    Check(frame.store.Publish(frame.f, i) == si::Result::Applied, "exhausted frame permits independent command event");
    i.revision = max;
    Check(frame.store.Publish(frame.f, i) == si::Result::Applied &&
        frame.store.Publish(frame.f, i) == si::Result::Unchanged, "max-publication exact no-op");
    b = Binding(frame.f); b.revision = max;
    Check(frame.store.Bind(frame.s, b) == si::Result::Applied &&
        frame.store.Bind(frame.s, b) == si::Result::Unchanged, "max-membership exact no-op");
    Fixture cancelled;
    const auto cv = cancelled.store.Resolve(cancelled.s).view;
    Check(cancelled.store.Cancel(cancelled.f, max) == si::Result::Applied && !cancelled.store.Current(cv), "max cancellation invalidates view");
    Check(cancelled.store.Cancel(cancelled.f, max) == si::Result::Unchanged &&
        !cancelled.store.Current(cv) && cancelled.store.Resolve(cancelled.s).verdict == si::Verdict::NoCommand, "max cancellation exact no-op");
    Fixture overridden;
    const auto ov = overridden.store.Resolve(overridden.s).view;
    Check(overridden.store.Override(overridden.s, max, si::Exception::Blocked) == si::Result::Applied &&
        !overridden.store.Current(ov), "max override invalidates view");
    Check(overridden.store.Override(overridden.s, max, si::Exception::Blocked) == si::Result::Unchanged &&
        !overridden.store.Current(ov) && overridden.store.Resolve(overridden.s).verdict == si::Verdict::Blocked, "max override exact no-op");
}
void AllocationFailureCharacterization() {
    for (int stage = 1; stage <= 2; ++stage) {
        si::Work work;
        capturedArrays = freedArrays = 0;
        captureArrays = true;
        failArrayAfter = stage - 1;
        bool failed = false;
        try { si::Store store(9, 7, 11, work); }
        catch (const std::bad_alloc&) { failed = true; }
        captureArrays = false;
        failArrayAfter = -1;
        Check(failed && capturedArrays == unsigned(stage - 1) && freedArrays == unsigned(stage - 1),
            "constructor allocation fault propagates and frees every acquired bank");
        Check(work.allocations == unsigned(stage - 1) && work.deallocations == work.allocations &&
            work.allocatedBytes == std::uint64_t(stage - 1) * 7 * formationRowBytes &&
            work.deallocatedBytes == work.allocatedBytes && work.initializedRows == unsigned(stage - 1) * 7,
            "constructor failure accounting matches actual cleanup");
        Check(work.formationIndex.clearedNodes == unsigned(stage - 1) * 7 && work.soldierIndex.clearedNodes == 0,
            "failed constructor never initializes nonexistent member index");
        std::printf("ALLOCATION_FAILURE stage=%d allocated=%llu freed=%llu bytes=%llu\n",
            stage, work.allocations, work.deallocations, work.allocatedBytes);
    }
}
si::Result Create(si::Store& store, unsigned index, si::Id id, std::uint64_t generation, si::Formation& out) {
    return store.CreateFormation(index, id, generation, out);
}
si::Result Create(si::Store& store, unsigned index, si::Id id, std::uint64_t generation, si::Soldier& out) {
    return store.CreateSoldier(index, id, generation, out);
}
template<class Handle> void RefusalOrder() {
    si::Work work;
    si::Store store(1, 4, 4, work);
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    Handle exhausted, live, retired, out;
    Check(Create(store, 0, {1, 1}, max, exhausted) == si::Result::Applied, "refusal exhausted fixture");
    Check(Create(store, 1, {2, 1}, 2, live) == si::Result::Applied, "refusal duplicate fixture");
    Check(Create(store, 2, {3, 1}, 3, retired) == si::Result::Applied, "refusal stale fixture");
    Check(store.Retire(exhausted) == si::Result::Applied && store.Retire(retired) == si::Result::Applied, "refusal retire fixtures");
    out = live;
    auto refuse = [&](unsigned index, si::Id id, std::uint64_t generation, si::Result expected) {
        const auto before = work;
        Check(Create(store, index, id, generation, out) == expected && out == live, "refusal precedence and untouched output");
        Check(work.formationIndex.linkWrites == before.formationIndex.linkWrites &&
            work.soldierIndex.linkWrites == before.soldierIndex.linkWrites &&
            work.formationIndex.clearedNodes == before.formationIndex.clearedNodes &&
            work.soldierIndex.clearedNodes == before.soldierIndex.clearedNodes, "refusal leaves identity structure unchanged");
    };
    refuse(4, {0, 0}, 0, si::Result::Capacity);
    refuse(1, {0, 0}, 0, si::Result::Capacity);
    refuse(0, {0, 0}, 0, si::Result::Overflow);
    refuse(2, live.id, 0, si::Result::Invalid);
    refuse(2, live.id, 3, si::Result::Stale);
    refuse(2, live.id, 4, si::Result::Invalid);
    Check(Create(store, 2, retired.id, 4, out) == si::Result::Applied, "refused duplicate leaves reusable slot");
    Check(store.Retire(retired) == si::Result::Stale, "stale retirement cannot erase replacement");
}
void TreeLifetimes() {
    const unsigned insertion[3][7] = {{0,1,2,3,4,5,6}, {6,5,4,3,2,1,0}, {3,1,5,0,2,4,6}};
    const unsigned deletion[7] = {3,4,0,5,1,6,2}; // Root/deep successor, root/direct successor, leaf, internal.
    for (const auto& order : insertion) {
        si::Work work;
        si::Store store(1, 8, 8, work);
        si::Formation formations[7], extraFormation;
        si::Soldier soldiers[7], extraSoldier;
        bool live[7]{};
        for (auto k : order) {
            const unsigned index = (k * 3) % 7;
            Check(store.CreateFormation(index, {k + 1, 1}, 1, formations[k]) == si::Result::Applied, "tree formation insertion");
            Check(store.CreateSoldier(index, {k + 1, 1}, 1, soldiers[k]) == si::Result::Applied, "same ID independent entity kind");
            live[k] = true;
        }
        Check(store.CreateFormation(7, {99, 1}, 1, extraFormation) == si::Result::Applied &&
            store.CreateSoldier(7, {99, 1}, 1, extraSoldier) == si::Result::Applied, "fill entire index capacity");
        Check(store.CreateSoldier(8, {100, 1}, 1, extraSoldier) == si::Result::Capacity, "full bounded storage refusal");
        Check(store.Retire(extraFormation) == si::Result::Applied && store.Retire(extraSoldier) == si::Result::Applied, "spare storage recovered");
        std::uint64_t spareGeneration = 2;
        for (auto k : deletion) {
            const auto oldF = formations[k]; const auto oldS = soldiers[k];
            const auto memberWork = work.soldierIndex;
            Check(store.Retire(oldF) == si::Result::Applied && work.soldierIndex == memberWork, "formation deletion leaves member index alone");
            Check(store.CreateSoldier(7, oldS.id, spareGeneration, extraSoldier) == si::Result::Invalid, "retiring formation never erases soldier identity");
            Check(store.Retire(oldS) == si::Result::Applied, "root leaf or internal soldier deletion");
            live[k] = false;
            Check(store.CreateFormation(oldF.index, oldF.id, 2, formations[k]) == si::Result::Applied &&
                store.CreateSoldier(oldS.index, oldS.id, 2, soldiers[k]) == si::Result::Applied, "same-ID same-slot reuse");
            Check(store.Retire(oldF) == si::Result::Stale && store.Retire(oldS) == si::Result::Stale, "stale handles cannot delete reused identity");
            Check(store.CreateSoldier(7, oldS.id, spareGeneration, extraSoldier) == si::Result::Invalid, "replacement stays duplicate protected");
            Check(store.Retire(formations[k]) == si::Result::Applied && store.Retire(soldiers[k]) == si::Result::Applied, "retire replacements");
            Check(store.CreateFormation(7, oldF.id, spareGeneration, extraFormation) == si::Result::Applied &&
                store.CreateSoldier(7, oldS.id, spareGeneration, extraSoldier) == si::Result::Applied, "same-ID moved-slot reuse");
            Check(store.Retire(oldF) == si::Result::Stale && store.Retire(oldS) == si::Result::Stale, "stale old slot cannot erase moved identity");
            si::Soldier untouched = extraSoldier;
            Check(store.CreateSoldier(oldS.index, oldS.id, 3, untouched) == si::Result::Invalid && untouched == extraSoldier, "moved identity remains protected");
            Check(store.Retire(extraFormation) == si::Result::Applied && store.Retire(extraSoldier) == si::Result::Applied, "retire moved identities");
            ++spareGeneration;
            for (unsigned j = 0; j < 7; ++j) if (live[j]) {
                Check(store.CreateFormation(7, formations[j].id, spareGeneration, extraFormation) == si::Result::Invalid &&
                    store.CreateSoldier(7, soldiers[j].id, spareGeneration, extraSoldier) == si::Result::Invalid, "all surviving identities remain indexed");
                Check(store.Resolve(soldiers[j]).verdict == si::Verdict::Unbound, "tree rotations never move soldier identity values");
            }
        }
        const auto before = work;
        Check(store.Reset(2) == si::Result::Applied && work.resetVisits - before.resetVisits == 16, "empty index reset fully counted");
        for (auto k : order) {
            Check(store.CreateFormation(k, {k + 1, 1}, 1, formations[k]) == si::Result::Applied &&
                store.CreateSoldier(k, {k + 1, 1}, 1, soldiers[k]) == si::Result::Applied, "reset/refill with fresh generations");
        }
    }
}
void FullIdentityKeys() {
    constexpr std::uint32_t parts[] = {1, 2, 0x7FFFFFFFu, 0x80000000u, 0x80000001u, 0xFFFFFFFFu};
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
        si::Work work;
        si::Store store(1, 37, 37, work);
        si::Formation formations[36], f;
        si::Soldier soldiers[36], s;
        for (unsigned n = 0; n < 36; ++n) {
            const unsigned key = reverse ? 35 - n : n;
            const si::Id id{parts[key / 6], parts[key % 6]};
            Check(store.CreateFormation(n, id, 1, formations[n]) == si::Result::Applied &&
                store.CreateSoldier(n, id, 1, soldiers[n]) == si::Result::Applied, "full high-bit serial/incarnation ordering");
            Check(store.CreateFormation(36, id, 1, f) == si::Result::Invalid &&
                store.CreateSoldier(36, id, 1, s) == si::Result::Invalid, "exact duplicate key detection");
        }
        for (unsigned n = 0; n < 36; n += 2) {
            const auto old = soldiers[n];
            Check(store.Retire(formations[n]) == si::Result::Applied && store.Retire(soldiers[n]) == si::Result::Applied, "delete alternating full keys");
            Check(store.CreateFormation(n, formations[n].id, 2, formations[n]) == si::Result::Applied &&
                store.CreateSoldier(n, soldiers[n].id, 2, soldiers[n]) == si::Result::Applied, "reinsert same full keys");
            Check(store.Retire(old) == si::Result::Stale, "full-key replacement survives stale retire");
        }
        for (unsigned n = 0; n < 36; ++n)
            Check(store.CreateSoldier(36, soldiers[n].id, 1, s) == si::Result::Invalid, "all high-bit keys still indexed after churn");
    }
}

// Deliberately simple linear reference: independent of the product's AVL representation and counters.
template<class Handle> struct ReferenceModel {
    struct Row { Handle handle; bool alive = false; };
    std::array<Row, 32> rows{};
    std::uint64_t epoch = 1;
    si::Result Insert(unsigned at, si::Id id, std::uint64_t generation, Handle& out) {
        constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
        if (at >= rows.size()) return si::Result::Capacity;
        auto& row = rows[at];
        if (row.alive) return si::Result::Capacity;
        if (row.handle.generation == max) return si::Result::Overflow;
        if (!id.serial || !id.incarnation || !generation) return si::Result::Invalid;
        if (generation <= row.handle.generation) return si::Result::Stale;
        for (const auto& other : rows) if (other.alive && other.handle.id == id) return si::Result::Invalid;
        row = {{epoch, generation, at, id}, true};
        out = row.handle;
        return si::Result::Applied;
    }
    si::Result Retire(Handle h) {
        if (h.epoch != epoch || h.index >= rows.size() || !rows[h.index].alive || rows[h.index].handle != h)
            return si::Result::Stale;
        rows[h.index].alive = false;
        return si::Result::Applied;
    }
    si::Result Reset(std::uint64_t next) {
        if (epoch == (std::numeric_limits<std::uint64_t>::max)()) return si::Result::Overflow;
        if (next <= epoch) return si::Result::Stale;
        rows = {};
        epoch = next;
        return si::Result::Applied;
    }
};
std::uint32_t Next(std::uint32_t& seed) { seed = seed * 1664525u + 1013904223u; return seed; }
template<class Handle> void ReferenceEvents() {
    constexpr bool formation = std::is_same_v<Handle, si::Formation>;
    si::Work work;
    si::Store store(1, formation ? 32 : 0, formation ? 0 : 32, work);
    ReferenceModel<Handle> model;
    std::array<Handle, 32> saved{};
    std::uint32_t seed = 0x123ABCDu;
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    for (unsigned event = 0; event < 40000; ++event) {
        const auto bits = Next(seed);
        const unsigned at = (bits >> 16) % 33;
        const auto before = formation ? work.formationIndex : work.soldierIndex;
        const auto allocations = scalarAllocations;
        if (event % 211 == 210) {
            const auto epoch = model.epoch + (bits & 1);
            Check(store.Reset(epoch) == model.Reset(epoch), "random reset matches independent model");
        } else if ((bits & 3) != 0) {
            const auto prior = at < 32 ? model.rows[at].handle.generation : 0;
            std::uint64_t generation = prior == max ? 1 : prior + 1;
            if ((bits & 0x30) == 0) generation = prior;
            if ((bits & 0x30) == 0x10) generation = 0;
            if ((bits & 0xF0) == 0xF0) generation = max;
            si::Id id{(((bits >> 8) % 17) << 24) | 0x55AAu, ((bits >> 24) % 3) + 1};
            if ((bits & 0xFF) == 1) id.incarnation = 0;
            Handle expected{999, 99, 99, {99, 99}}, actual = expected;
            if (at < 32) saved[at] = model.rows[at].handle;
            const auto result = model.Insert(at, id, generation, expected);
            Check(Create(store, at, id, generation, actual) == result && actual == expected, "random registration matches model and output atomicity");
        } else {
            auto h = at < 32 ? model.rows[at].handle : Handle{};
            if (bits & 0x40) h = saved[at % 32];
            if (bits & 0x80) h.id.incarnation ^= 0x80000000u;
            Check(store.Retire(h) == model.Retire(h), "random stale/current retirement matches independent model");
        }
        Check(scalarAllocations == allocations, "model event has no product allocation");
        const auto after = formation ? work.formationIndex : work.soldierIndex;
        IndexBudget(before, after, HeightBound(32));
        if constexpr (!formation) {
            if (event % 32 == 0) for (const auto& row : model.rows)
                Check(store.Resolve(row.handle).verdict == (row.alive ? si::Verdict::Unbound : si::Verdict::StaleSoldier),
                    "random canonical liveness matches model");
        }
    }
    unsigned active = 0;
    for (const auto& row : model.rows) active += row.alive;
    std::printf("REFERENCE kind=%s events=40000 capacity=32 active=%u\n", formation ? "formation" : "soldier", active);
    PrintWork("reference", 32, active, work);
}
void LongChurn() {
    constexpr unsigned count = 257, events = 100000;
    si::Work work;
    si::Store store(1, count + 1, count + 1, work);
    std::array<si::Soldier, count> soldiers;
    std::array<si::Formation, count> formations;
    for (unsigned n = 0; n < count; ++n) {
        Check(store.CreateFormation(n, {n + 1, 1}, 1, formations[n]) == si::Result::Applied &&
            store.CreateSoldier(n, {n + 1, 1}, 1, soldiers[n]) == si::Result::Applied, "churn initial fill");
    }
    const auto allocations = scalarAllocations;
    std::uint32_t seed = 0xA13Fu;
    std::uint64_t maxCreateProbes = 0, maxRetireProbes = 0;
    for (unsigned event = 0; event < events; ++event) {
        const auto at = Next(seed) % count;
        const auto old = soldiers[at];
        auto before = work.soldierIndex;
        Check(store.Retire(formations[at]) == si::Result::Applied && store.Retire(old) == si::Result::Applied, "long churn retires exact identity");
        IndexBudget(before, work.soldierIndex, HeightBound(count));
        if (work.soldierIndex.probes - before.probes > maxRetireProbes) maxRetireProbes = work.soldierIndex.probes - before.probes;
        const si::Id id = event % 2 ? old.id : si::Id{event + count + 1, 0x80000001u};
        before = work.soldierIndex;
        Check(store.CreateFormation(at, id, old.generation + 1, formations[at]) == si::Result::Applied &&
            store.CreateSoldier(at, id, old.generation + 1, soldiers[at]) == si::Result::Applied, "long churn no tombstone exhaustion");
        IndexBudget(before, work.soldierIndex, HeightBound(count));
        if (work.soldierIndex.probes - before.probes > maxCreateProbes) maxCreateProbes = work.soldierIndex.probes - before.probes;
        Check(store.Retire(old) == si::Result::Stale, "long churn old token cannot remove replacement");
        si::Soldier duplicate;
        Check(store.CreateSoldier(count, id, 1, duplicate) == si::Result::Invalid, "long churn replacement indexed exactly");
    }
    Check(scalarAllocations == allocations, "no allocations across 100000 retire/reinsert cycles");
    std::printf("CHURN cycles=%u capacity=%u active=%u height_bound=%u max_create_probes=%llu max_retire_probes=%llu\n",
        events, count + 1, count, HeightBound(count), maxCreateProbes, maxRetireProbes);
    PrintWork("churn", count + 1, count, work);
}
si::View SaturatedSequence(bool saturated) {
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    si::Work work;
    if (saturated) {
        work.initializedRows = work.formationProbes = work.soldierProbes = work.memberVisits = work.bindingWrites = max;
        work.publications = work.unchanged = work.resolutions = work.exceptions = work.outputCopies = max;
        work.allocations = work.deallocations = work.reclaimedRows = work.resetVisits = max;
        work.allocatedBytes = work.deallocatedBytes = work.indexNodeBytes = max;
        work.formationIndex = work.soldierIndex = {max, max, max, max, max, max};
    }
    si::Store store(7, 3, 3, work);
    si::Formation f;
    si::Soldier soldiers[3];
    Check(store.CreateFormation(0, {1, 1}, 1, f) == si::Result::Applied && store.Publish(f, Intent()) == si::Result::Applied, "saturation formation");
    for (unsigned n = 0; n < 3; ++n) Check(store.CreateSoldier(n, {n + 1, 1}, 1, soldiers[n]) == si::Result::Applied, "saturation index insertion");
    Check(store.Retire(soldiers[1]) == si::Result::Applied &&
        store.CreateSoldier(1, {2, 1}, 2, soldiers[1]) == si::Result::Applied, "saturation balanced deletion/reuse");
    Check(store.Bind(soldiers[1], Binding(f)) == si::Result::Applied, "saturation binding");
    auto result = store.Resolve(soldiers[1]);
    Check(result.verdict == si::Verdict::Shared, "saturation resolution");
    if (saturated) Check(work.saturated && work.soldierIndex == si::IndexWork{max,max,max,max,max,max} &&
        work.memberVisits == max && work.allocatedBytes == max, "all saturated index counters remain max without changing semantics");
    return result.view;
}
int main() {
    NoFollowerAccess();
    SmallRegistrationBudget();
    InitialSharing();
    RevisionsAndRefusal();
    Lifecycle();
    CapacityAndOverflow();
    ExceptionAndRevisionCharacterization();
    AllocationFailureCharacterization();
    RefusalOrder<si::Formation>();
    RefusalOrder<si::Soldier>();
    TreeLifetimes();
    FullIdentityKeys();
    ReferenceEvents<si::Formation>();
    ReferenceEvents<si::Soldier>();
    LongChurn();
    Check(SaturatedSequence(false) == SaturatedSequence(true), "saturated accounting does not control canonical results");
    Population(16, 1);
    Population(800, 1);
    Population(850, 1);
    Population(850, 17);
    Population(80000, 100);
    Population(100000, 125);
    Population(100000, 125, 1);
    Population(100000, 125, 2);
    Determinism();
    AssignmentHandoff();
    std::printf("PASS checks=%u\n", checks);
}
