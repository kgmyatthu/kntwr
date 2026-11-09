// Behavioral process-owned-state proof; no native multiplayer handshake is available.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdint>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>
#include "support/native_image_relocation.h"
#include "../src/battle/native_battle_state.h"
#include "../src/battle/native_battle_identity.h"
#include "../src/battle/native_battle_schedule.h"
#include "../src/battle/native_battle_spatial.h"
#include "../src/battle/native_battle_roles.h"
#include "../src/battle/native_battle_brain.h"
#include "../src/battle/native_battle_intent.h"
#include "../src/battle/native_battle_presentation.h"
#include "../src/battle/native_battle_collision.h"
#include "../src/battle/native_battle_movement.h"
#include "../src/battle/native_battle_adapter.h"
#include "../src/battle/native_battle_storage.h"
#include "../src/battle/native_battle.h"
#include "../src/loco/native_loco.h"
#include "../src/loco/native_move_delta.h"
#include "../src/battle/native_battle_formation.h"
#include "../src/battle/native_battle_units.h"
#include "../src/brain2/native_brain_hot_step.h"
#include "../src/brain2/native_unit_fatigue.h"
#include "../src/render/native_snapshot_workers.h"
#include "../src/render/native_view_lifetime.h"

extern "C" ntw_u32 __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
extern "C" ntw_u32 __stdcall ntw_pool_shutdown(ntw_pool*);
extern "C" ntw_u32 __stdcall ntw_pool_worker_start(void*);
extern "C" void __stdcall ntw_pool_dispatch(ntw_u32, ntw_u32, ntw_u32, void*);
extern bool RunBattleCapacityQualification();
extern bool RunBattlePoolScheduleQualification(ntw_pool*);

namespace kntwr_battle {
// Mirror only the frozen diagnostic wire, not the production implementation.
struct alignas(8) BrainScaffoldProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t values[6]{};
};
extern BrainScaffoldProbe g_brain_mask_probe, g_brain_mask_histogram[43];
extern BrainScaffoldProbe g_brain_mask_callees[11], g_brain_draw_probe[40];
static_assert(sizeof(BrainScaffoldProbe) == 64 && alignof(BrainScaffoldProbe) == 8 &&
    offsetof(BrainScaffoldProbe, version) == 0 && offsetof(BrainScaffoldProbe, sequence) == 4 &&
    offsetof(BrainScaffoldProbe, completed) == 8 && offsetof(BrainScaffoldProbe, values) == 16,
    "P2b/P7 retain the frozen 64-byte <II7Q> ABI");
}
namespace kntwr_brain_hot_step {
void BeginCensus() noexcept;
void RecordCensusOccurrence(bool owned, bool commuting) noexcept;
void EndCensus(bool completed) noexcept;
}

namespace {
using namespace kntwr_battle;
constexpr unsigned kEntities = 193;
struct Checks {
    unsigned failures = 0;
    bool Require(bool value, const char* name) {
        if (!value) { ++failures; std::fprintf(stderr, "battle consumers: %s\n", name); }
        return value;
    }
};
struct Arena {
    std::vector<std::byte> bytes;
    BattleStorageLease lease{};
    explicit Arena(BattleStorageRequirement requirement, unsigned layout = 0) {
        if (!requirement.valid || !requirement.alignment) return;
        bytes.resize(requirement.bytes + requirement.alignment * (2 + layout % 7),
                     static_cast<std::byte>(0x40u + layout % 173));
        const auto base = reinterpret_cast<std::uintptr_t>(bytes.data()) + requirement.alignment * (layout % 7);
        const auto aligned = (base + requirement.alignment - 1) & ~(requirement.alignment - 1);
        lease = {reinterpret_cast<std::byte*>(aligned), requirement.bytes};
    }
};
std::uint16_t ControlWord() {
    std::uint16_t value;
    __asm { fnstcw value }
    return value;
}
void SetControlWord(std::uint16_t value) {
    __asm { fldcw value }
    (void)value;
}
struct FPGuard {
    std::uint16_t cw = ControlWord();
    unsigned csr = _mm_getcsr();
    ~FPGuard() { SetControlWord(cw); _mm_setcsr(csr); }
};
ntw_u32 Address(const void* pointer) {
    return static_cast<ntw_u32>(reinterpret_cast<std::uintptr_t>(pointer));
}
DWORD worker_thread_ids[NTW_POOL_MAX_WORKERS]{};
ntw_u32 __stdcall DirtyWorker(ntw_u32, ntw_u32 index) {
    SetControlWord(index & 1 ? 0x0e7f : 0x0a7f);
    _mm_setcsr(index & 1 ? 0x7f80 : 0x5f80);
    if (index < NTW_POOL_MAX_WORKERS) worker_thread_ids[index] = GetCurrentThreadId();
    return 0;
}
struct Pool {
    __declspec(align(64)) ntw_pool value{};
    bool live = false;
    bool Start(unsigned workers) {
        ntw_pool_config config{};
        config.abi = NTW_POOL_ABI; config.workers = workers;
        config.api = {Address(reinterpret_cast<const void*>(&CreateEventW)),
                      Address(reinterpret_cast<const void*>(&CloseHandle)),
                      Address(reinterpret_cast<const void*>(&SetEvent)),
                      Address(reinterpret_cast<const void*>(&WaitForSingleObject)),
                      Address(reinterpret_cast<const void*>(&CreateThread)),
                      Address(reinterpret_cast<const void*>(&ntw_pool_worker_start))};
        config.thread_init = Address(reinterpret_cast<const void*>(&DirtyWorker));
        live = ntw_pool_init(&value, &config) == NTW_POOL_OK;
        return live;
    }
    bool Stop() {
        if (!live) return true;
        const bool stopped = ntw_pool_shutdown(&value) == NTW_POOL_OK;
        if (stopped) live = false;
        return stopped;
    }
    ~Pool() { if (live) ntw_pool_shutdown(&value); }
};
bool PoolCapacity(Checks& check, const Pool& pool, unsigned workers) {
    std::size_t reserved = 17, committed = 19;
    check.Require(MeasureBattlePoolStorage(nullptr, reserved, committed) && !reserved && !committed,
                  "null pool accounts for genuine serial execution without invented worker stacks");
    if (!check.Require(MeasureBattlePoolStorage(&pool.value, reserved, committed) &&
                       reserved >= committed && committed >= sizeof(ntw_pool) &&
                       (workers ? reserved > sizeof(ntw_pool) : reserved == sizeof(ntw_pool) && committed == sizeof(ntw_pool)),
                       "quiescent real pool accounting includes retained pool bytes and measured live worker stack VA")) return false;
    BattleStoragePlan plan;
    plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] = {129, 64, true};
    plan.external_reserved_bytes = reserved; plan.external_committed_bytes = committed;
    BattleStorage storage;
    check.Require(storage.Reserve(plan) && storage.Reserved() && !storage.Active() &&
                  !storage.Lease(BattleStorageSlot::State).data && storage.Activate(plan) &&
                  storage.Accounting().total_reserved_bytes == storage.Accounting().arena_reserved_bytes + reserved &&
                  storage.Accounting().total_committed_bytes == storage.Accounting().arena_committed_bytes + committed,
                  "activation accounting consumes the measured pool authority exactly once");
    __declspec(align(64)) ntw_pool uninitialized{};
    reserved = 23; committed = 29;
    check.Require(!MeasureBattlePoolStorage(&uninitialized, reserved, committed) && reserved == 23 && committed == 29,
                  "an uninitialized pool refuses admission transactionally instead of claiming zero external VA");
    return check.failures == 0;
}
// This executable is the caller's admission authority, not a native success stub.
// Use the published production default VA floors against the real child process:
// charge the candidate first, then only remaining shared capacity, then remeasure
// after allocation. No fixture may arm routes or publish ACTIVE before approval.
bool QualificationBudget(std::uint64_t reservation) {
    MEMORYSTATUSEX memory{};
    memory.dwLength = sizeof(memory);
    if (!GlobalMemoryStatusEx(&memory) ||
        memory.ullAvailVirtual < KNTWR_MEMORY_MIN_AVAIL_VIRTUAL ||
        reservation > memory.ullAvailVirtual - KNTWR_MEMORY_MIN_AVAIL_VIRTUAL) return false;
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    std::uintptr_t cursor = reinterpret_cast<std::uintptr_t>(system.lpMinimumApplicationAddress);
    const auto end = reinterpret_cast<std::uintptr_t>(system.lpMaximumApplicationAddress);
    std::uint64_t largest = 0;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION region{};
        if (VirtualQuery(reinterpret_cast<void*>(cursor), &region, sizeof(region)) != sizeof(region))
            return false;
        if (region.State == MEM_FREE)
            largest = (std::max)(largest, static_cast<std::uint64_t>(region.RegionSize));
        const auto base = reinterpret_cast<std::uintptr_t>(region.BaseAddress);
        if (region.RegionSize > UINTPTR_MAX - base) return false;
        const auto next = base + region.RegionSize;
        if (next <= cursor) return false;
        cursor = next;
    }
    return largest >= KNTWR_MEMORY_MIN_LARGEST_HOLE;
}
struct QualificationAdmission {
    Checks& check;
    std::uint32_t image_base = 0;
    bool authorize = true, observed_allocation = false, callback_valid = false, budget_approved = false;
    unsigned stage = 0, approvals = 0;
    std::uint64_t arena_bytes = 0;
    unsigned char native_sites[2][5]{};
    std::uint32_t before[kBattleReceiptWords]{};
    void CaptureUnpublished() {
        std::memcpy(native_sites[0], reinterpret_cast<const void*>(image_base + 0x555cebu - 0x400000u), 5);
        std::memcpy(native_sites[1], reinterpret_cast<const void*>(image_base + 0x539ca5u - 0x400000u), 5);
        kntwr_battle::Snapshot(before);
    }
    bool Unpublished() const {
        std::uint32_t after[kBattleReceiptWords]{};
        kntwr_battle::Snapshot(after);
        return !kntwr_battle::Active() && !kntwr_battle::Presentation() && !formation::Started() &&
               !std::memcmp(native_sites[0], reinterpret_cast<const void*>(image_base + 0x555cebu - 0x400000u), 5) &&
               !std::memcmp(native_sites[1], reinterpret_cast<const void*>(image_base + 0x539ca5u - 0x400000u), 5) &&
               !std::memcmp(before, after, sizeof(before));
    }
    static bool Postallocation(void* opaque) {
        auto& admission = *static_cast<QualificationAdmission*>(opaque);
        ++admission.approvals;
        admission.observed_allocation = admission.arena_bytes &&
            kntwr_battle::StorageBytes() >= admission.arena_bytes && BattleAdapterStorageBytes() &&
            kntwr_loco::StorageBytes();
        admission.callback_valid = admission.check.Require(
            admission.stage == 3 && admission.approvals == 1 && admission.observed_allocation &&
            admission.Unpublished(),
            "postallocation policy observes actual candidate/shared storage once before native sites, formation, receipt or presentation publish");
        admission.budget_approved = QualificationBudget(0);
        // Deliberate caller-policy denial is not an OS failure or native success.
        return admission.callback_valid && admission.budget_approved && admission.authorize;
    }
};
bool QualifyBattleAdmission(Checks& check, const BattleBinding& binding, bool authorize) {
    QualificationAdmission admission{check, binding.image_base, authorize};
    admission.CaptureUnpublished();
    if (!kntwr_battle::Start(binding)) return false;
    kntwr_loco::BattleActivationFailure failure{};
    AdmissionParts parts{};
    std::uint64_t arena = 0, remaining = 0;
    bool admitted = kntwr_battle::PrepareAdmission(arena, failure) && QualificationBudget(arena);
    admission.arena_bytes = arena;
    if (admitted) {
        admission.stage = 1;
        admitted = kntwr_battle::ReserveAdmission();
    }
    if (admitted) {
        admission.stage = 2;
        admitted = kntwr_battle::RequiredRemainingBytes(remaining, parts, failure) &&
                   QualificationBudget(remaining);
    }
    if (admitted) {
        admission.stage = 3;
        admitted = kntwr_battle::Activate(&QualificationAdmission::Postallocation, &admission);
    }
    if (admitted && authorize)
        return check.Require(admission.approvals == 1 && kntwr_battle::Active(),
                             "only approved staged activation publishes the actual battle owner");
    const bool policy_denied = !authorize && !admitted && admission.approvals == 1 &&
        admission.callback_valid && admission.budget_approved && admission.observed_allocation &&
        admission.Unpublished();
    if (!kntwr_battle::Stop()) {
        std::fputs("battle fixture cannot retire refused admission\n", stderr);
        TerminateProcess(GetCurrentProcess(), 5);
    }
    if (authorize) return false;
    return check.Require(policy_denied && !kntwr_battle::StorageBytes() &&
                         !BattleAdapterStorageBytes() && !kntwr_loco::StorageBytes() && admission.Unpublished(),
                         "real postallocation policy denial leaves native sites and publication unchanged, then Stop releases candidate and shared authorities");
}
bool StartQualifiedBattle(Checks& check, const BattleBinding& binding) {
    return QualifyBattleAdmission(check, binding, true);
}
// Explicit little-endian scalar serialization: never hash a native pointer, a row address,
// struct representation/padding, allocator poison, scheduler counters or wall-clock data.
struct CanonicalDigest {
    std::uint64_t value = 14695981039346656037ull;
    void U32(std::uint32_t field) {
        for (unsigned i = 0; i != 4; ++i) {
            value ^= static_cast<unsigned char>(field >> (i * 8)); value *= 1099511628211ull;
        }
    }
    void Float(float field) {
        std::uint32_t bits = 0;
        std::memcpy(&bits, &field, sizeof(bits)); U32(bits);
    }
    void Id(BattleId id) { U32(id.full_serial); U32(id.incarnation); }
};
struct CapturePoolVariant {
    ntw_pool* pool;
    unsigned partitions;
    bool busy;
};
struct BusyCaptureCall {
    BattleState& state;
    unsigned manager, dirty;
    BattleCaptureSource source;
    ntw_pool& pool;
    bool entered_busy = false, captured = false;
};
void __fastcall CaptureWhilePoolBusy(void* opaque, ntw_u32) {
    auto& call = *static_cast<BusyCaptureCall*>(opaque);
    call.entered_busy = call.pool.state == NTW_POOL_S_BUSY;
    call.captured = CaptureBattleState(call.state, call.manager, call.dirty, call.source);
}
bool CaptureWithPoolVariant(Checks& check, BattleState& state, unsigned manager, unsigned dirty,
                            BattleCaptureSource source, const CapturePoolVariant& variant) {
    if (!variant.busy) return CaptureBattleState(state, manager, dirty, source);
    BusyCaptureCall call{state, manager, dirty, source, *variant.pool};
    // A real outer dispatch owns the pool: the nested gather must refuse the
    // team before work starts and execute its identical partitions serially.
    ntw_pool_dispatch(Address(variant.pool), Address(reinterpret_cast<void*>(&CaptureWhilePoolBusy)), 1, &call);
    return check.Require(call.entered_busy, "capture fallback runs inside a genuinely busy live pool") && call.captured;
}
std::uint64_t CaptureStateDigest(Checks& check, const BattleState& state,
                                 const std::vector<const void*>& native_sources) {
    CanonicalDigest digest;
    const auto Structural = [&](BattleStructuralId id) {
        digest.U32(id.source_ordinal); digest.U32(id.incarnation);
    };
    const auto Binding = [&](const void* pointer) {
        if (!pointer) { digest.U32(0); return; }
        const auto source = std::find(native_sources.begin(), native_sources.end(), pointer);
        check.Require(source != native_sources.end(), "capture digest labels every native binding by fixture source, never address");
        digest.U32(source == native_sources.end() ? kNoBattleIndex :
                   static_cast<unsigned>(source - native_sources.begin()) + 1);
    };
    const auto counts = state.TableCounts();
    digest.U32(counts.entities); digest.U32(counts.occurrences);
    digest.U32(counts.structural_references); digest.U32(counts.units); digest.U32(counts.formations);
    const auto& hot = state.Hot(); const auto& cold = state.Cold();
    // Include the complete allocated planes, not merely currently active rows:
    // Brain/Movement leave a dense list-row scratch stream at occurrence count 0.
    for (unsigned row = 0; row != state.Capacity().persistent_entities; ++row) {
        digest.Id(hot.ids[row]); Structural(hot.ordinals[row]);
        digest.U32(hot.active[row]); digest.U32(hot.inserted[row]);
        digest.U32(hot.roles[row].source_value); digest.U32(hot.states[row]); digest.U32(hot.capabilities[row]);
        digest.Float(hot.x[row]); digest.Float(hot.y[row]); digest.Float(hot.z[row]);
        digest.Float(hot.extent[row]); digest.Float(hot.radius[row]); digest.U32(hot.headings[row]);
        digest.Float(hot.dx[row]); digest.Float(hot.dy[row]); digest.Float(hot.dz[row]);
        digest.U32(hot.associations[row].unit); digest.U32(hot.associations[row].formation);
        digest.U32(hot.associations[row].parent);
        Structural(cold.attachment[row]); Structural(cold.platform[row]); Structural(cold.artillery[row]);
        Structural(cold.foreign_frame[row]); Structural(cold.unit_context[row]);
        const auto& binding = state.Bindings()[row];
        Binding(binding.record); Binding(binding.attachment); Binding(binding.platform);
        Binding(binding.foreign_frame); Binding(binding.unit_context);
        digest.U32(state.OwnedFields(row)); digest.U32(state.IdentityPresent()[row]); digest.U32(state.IdentitySeen()[row]);
    }
    for (unsigned occurrence = 0; occurrence != state.Capacity().current_occurrences; ++occurrence) {
        digest.U32(state.OccurrenceToSlot()[occurrence]); Structural(state.OccurrenceOrdinals()[occurrence]);
        digest.U32(state.OccurrenceParents()[occurrence]);
    }
    for (unsigned unit = 0; unit != state.Capacity().units; ++unit) Structural(state.Units()[unit].id);
    for (unsigned formation = 0; formation != state.Capacity().formations; ++formation) Structural(state.Formations()[formation].id);
    return digest.value;
}
struct CapturePoolDifferential {
    Checks& check;
    std::vector<std::uint64_t>& expected;
    const std::vector<const void*>& native_sources;
    const CapturePoolVariant& variant;
    bool baseline;
    unsigned next = 0;
    bool Capture(BattleState& state, unsigned manager, unsigned dirty, BattleCaptureSource source) {
        if (!CaptureWithPoolVariant(check, state, manager, dirty, source, variant)) return false;
        return Compare(CaptureStateDigest(check, state, native_sources));
    }
    bool Compare(std::uint64_t actual) {
        if (baseline) expected.push_back(actual);
        else if (!check.Require(next < expected.size() && actual == expected[next],
                               "lane-gather capture matches null-pool Hot/Cold/Bindings/actions/tables and every structural ordinal/generation")) {
            std::fprintf(stderr, "capture differential: checkpoint=%u partitions=%u busy=%u actual=%016llX expected=%016llX\n",
                         next, variant.partitions, variant.busy, static_cast<unsigned long long>(actual),
                         static_cast<unsigned long long>(next < expected.size() ? expected[next] : 0));
            return false;
        }
        ++next;
        return check.failures == 0;
    }
    bool Finish() {
        return check.Require(next == expected.size(), "every pool variant executes every capture scenario checkpoint");
    }
};
struct NativeRecords {
    std::vector<std::vector<std::byte>> allocations;
    std::vector<void*> semantic;
    std::uint32_t vtable[0x78 / 4]{};
    explicit NativeRecords(unsigned count, unsigned layout) : allocations(count), semantic(count) {
        for (unsigned physical = 0; physical != count; ++physical)
            allocations[physical].resize(0x900 + 16 * ((physical + layout) % 11),
                                         static_cast<std::byte>(0x21 + (layout + physical) % 193));
        for (unsigned row = 0; row != count; ++row) {
            const unsigned physical = (row * 47 + layout) % count;
            semantic[row] = allocations[physical].data() + 16 * ((layout + row) % 7);
        }
        vtable[4] = 0x7f08f0; // The actual generic numerical mover selector; this compact fixture never calls the image address.
        vtable[0x74 / 4] = 0x64c780; // Genuine stock normal-extent identity: CaptureOccurrence may now gather the numerical operands.
    }
    void Serial(unsigned row, unsigned serial) {
        std::memcpy(static_cast<std::byte*>(semantic[row]) + 0x2c, &serial, sizeof(serial));
    }
};
unsigned Serial(unsigned row) {
    const unsigned edge_serials[]{1u, 65537u, 262175u, 0u, 0xffffffffu, 0x80000000u, 0x01000000u, 0xff00ff00u};
    return row < std::size(edge_serials) ? edge_serials[row] : 1000u + row;
}
bool IdentityLifecycle(Checks& check, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{4, 8, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    BattleState state;
    NativeRecords native(7, layout); // 47 is coprime to seven too.
    if (!check.Require(state.Reset(arena.lease, capacity) && state.BeginPhase(BattlePhase::Preparation, 10) &&
                       BattleIdentityBeginCapture(state) &&
                       BattleIdentityRetain(state, 1, native.semantic[0]) &&
                       BattleIdentityRetain(state, 65537, native.semantic[1]) &&
                       BattleIdentityRetain(state, 0, native.semantic[3]) &&
                       BattleIdentityRetain(state, 0xffffffffu, native.semantic[4]) &&
                       BattleIdentityFinishRetention(state), "identity lifecycle opens a complete owner capture")) return false;
    BattleIndex a = kNoBattleIndex, b = kNoBattleIndex, duplicate = kNoBattleIndex, refused = kNoBattleIndex;
    if (!check.Require(BattleIdentityObserve(state, 1, native.semantic[0], 9, kNoBattleIndex, &a) &&
                  BattleIdentityObserve(state, 65537, native.semantic[1], 11, 0, &b) && a != b &&
                  BattleIdentityObserve(state, 1, native.semantic[0], 12, kNoBattleIndex, &duplicate) && duplicate == a,
                  "full serial collision and repeated native occurrences retain distinct semantics")) return false;
    const auto original = state.Hot().ids[a];
    check.Require(!BattleIdentityObserve(state, 1, native.semantic[2], 13, kNoBattleIndex, &refused) &&
                  refused == kNoBattleIndex && state.Hot().ids[a] == original &&
                  state.Bindings()[a].record == native.semantic[0],
                  "contradictory duplicate cannot redirect earlier actions");
    check.Require(!BattleIdentityObserve(state, 3, native.semantic[3], 14, 3, &refused) &&
                  BattleIdentityFindCurrent(state, 3) == kNoBattleIndex,
                  "forward occurrence parent refuses without creating a phantom entity");
    check.Require(BattleIdentityObserve(state, 0, native.semantic[3], kNoBattleIndex, kNoBattleIndex, &refused) &&
                  BattleIdentityObserve(state, 0xffffffffu, native.semantic[4], kNoBattleIndex, kNoBattleIndex, &refused) &&
                  BattleIdentityEndCapture(state) && state.TableCounts().entities == 4 &&
                  state.TableCounts().occurrences == 3,
                  "serial zero and all-ones are identities, and secondary records add no actions");
    check.Require(state.SealPhaseInputs(), "identity occurrence input seals");
    const auto view = state.PhaseView();
    check.Require(view.occurrence_to_slot[0] == a && view.occurrence_to_slot[1] == b &&
                  view.occurrence_to_slot[2] == a && view.occurrence_ordinals[2].source_ordinal == 12 &&
                  view.occurrence_parents[1] == 0, "source ordinals and occurrence ancestry survive deduplication");
    check.Require(!BattleIdentityEnsure(state, 1, native.semantic[0], &refused) &&
                  state.CommitPhase(BattlePhase::Preparation) && !state.IsCurrent(view) &&
                  state.Hot().ids[a] == original, "phase commit changes freshness, not entity incarnation");
    check.Require(state.BeginPhase(BattlePhase::Preparation, 11) && BattleIdentityBeginCapture(state) &&
                  BattleIdentityRetain(state, 65537, native.semantic[1]) &&
                  BattleIdentityFinishRetention(state) &&
                  BattleIdentityObserve(state, 65537, native.semantic[1], 0, kNoBattleIndex, &duplicate) &&
                  BattleIdentityEndCapture(state) && BattleIdentityFindCurrent(state, 1) == kNoBattleIndex &&
                  !state.Bindings()[a].record && !state.Hot().active[a] && !state.Hot().inserted[a],
                  "complete sweep retires an absent native binding");
    if (!check.Require(state.CommitPhase(BattlePhase::Preparation) &&
                  state.BeginPhase(BattlePhase::Preparation, 12) && BattleIdentityBeginCapture(state) &&
                  BattleIdentityRetain(state, 1, native.semantic[0]) &&
                  BattleIdentityRetain(state, 65537, native.semantic[5]) &&
                  BattleIdentityFinishRetention(state) &&
                  BattleIdentityObserve(state, 1, native.semantic[0], 0, kNoBattleIndex, &a) &&
                  BattleIdentityObserve(state, 65537, native.semantic[5], 1, kNoBattleIndex, &b) &&
                  BattleIdentityEndCapture(state) && state.Hot().ids[a].incarnation != original.incarnation &&
                  state.Hot().ids[b].full_serial == 65537 && state.Bindings()[b].record == native.semantic[5],
                  "same-address reappearance and replacement binding get fresh entity generations")) return false;
    digest.Id(state.Hot().ids[a]); digest.Id(state.Hot().ids[b]);
    check.Require(state.CommitPhase(BattlePhase::Preparation), "identity fixture commits its final sweep");
    return check.failures == 0;
}
bool FullCapacityChurn(Checks& check, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{2, 4, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    BattleState state;
    NativeRecords records(7, layout);
    BattleIndex departed = kNoBattleIndex, survivor = kNoBattleIndex, arrival = kNoBattleIndex, repeat = kNoBattleIndex;
    if (!check.Require(state.Reset(arena.lease, capacity) && state.BeginPhase(BattlePhase::Preparation, 0) &&
        BattleIdentityBeginCapture(state) &&
        BattleIdentityRetain(state, 1, records.semantic[0]) &&
        BattleIdentityRetain(state, 2, records.semantic[1]) && BattleIdentityFinishRetention(state) &&
        BattleIdentityObserve(state, 1, records.semantic[0], 0, kNoBattleIndex, &departed) &&
        BattleIdentityObserve(state, 2, records.semantic[1], 1, kNoBattleIndex, &survivor) &&
        BattleIdentityEndCapture(state), "full-capacity initial coherent set is real and tick zero is valid")) return false;
    const BattleId old_survivor = state.Hot().ids[survivor], old_departed = state.Hot().ids[departed];
    if (!check.Require(state.CommitPhase(BattlePhase::Preparation) && state.BeginPhase(BattlePhase::Preparation, 1) &&
        BattleIdentityBeginCapture(state) && BattleIdentityRetain(state, 3, records.semantic[2]) &&
        BattleIdentityRetain(state, 2, records.semantic[1]) && BattleIdentityFinishRetention(state) &&
        BattleIdentityObserve(state, 3, records.semantic[2], 0, kNoBattleIndex, &arrival) &&
        BattleIdentityObserve(state, 2, records.semantic[1], 1, kNoBattleIndex, &survivor) &&
        BattleIdentityObserve(state, 3, records.semantic[2], 2, 1, &repeat) &&
        BattleIdentityEndCapture(state), "new arrival first reuses a departure at full capacity, never refuses avoidably")) return false;
    check.Require(state.Hot().ids[survivor] == old_survivor &&
        state.Hot().ids[arrival].full_serial == 3 &&
        state.Hot().ids[arrival].incarnation != old_departed.incarnation && arrival == repeat &&
        state.TableCounts().entities == 2 && state.TableCounts().occurrences == 3 &&
        BattleIdentityFindCurrent(state, 1) == kNoBattleIndex,
        "retention preserves survivor generation and duplicate actions while retiring only departures");
    digest.Id(state.Hot().ids[arrival]); digest.Id(state.Hot().ids[survivor]);
    check.Require(state.CommitPhase(BattlePhase::Preparation), "churn capture commits coherently");
    return check.failures == 0;
}
struct GridFixture {
    kntwr_loco::GridView view{};
    std::vector<std::uint32_t> records, serials, incarnations, teams, flags, active, inserted;
    std::vector<std::uint32_t> left, right, top, bottom, occupants;
    std::vector<float> x, y, z, extent, radius;
    std::uint32_t cells[2]{0, 1}, offsets[3]{}, dense[16]{};
    explicit GridFixture(const BattleState& state) {
        const unsigned count = state.TableCounts().entities;
        records.resize(count); serials.resize(count); incarnations.resize(count, 31);
        teams.resize(count, 1); flags.resize(count, 1); active.resize(count, 1); inserted.resize(count, 2);
        left.resize(count, 0); right.resize(count, 1); top.resize(count, 0); bottom.resize(count, 0);
        x.resize(count, 0); y.resize(count, 0); z.resize(count, 0); extent.resize(count, 1); radius.resize(count, 1);
        occupants.resize(count * 2);
        for (unsigned i = 0; i != count; ++i) {
            records[i] = Address(state.Bindings()[i].record); serials[i] = state.Hot().ids[i].full_serial;
            occupants[i] = count - 1 - i; occupants[count + i] = i;
        }
        offsets[1] = count; offsets[2] = count * 2; dense[0] = 1; dense[1] = 2;
        view.generation = 7; view.epoch = 9; view.count = count; view.cells = 2; view.memberships = count * 2;
        view.record = records.data(); view.serial = serials.data(); view.incarnation = incarnations.data();
        view.team = teams.data(); view.flags = flags.data(); view.active = active.data(); view.inserted = inserted.data();
        view.x = x.data(); view.y = y.data(); view.z = z.data(); view.extent = extent.data(); view.radius = radius.data();
        view.left = left.data(); view.right = right.data(); view.top = top.data(); view.bottom = bottom.data();
        view.cell_ids = cells; view.offsets = offsets; view.occupants = occupants.data(); view.cell_dense = dense;
        view.primary_count = count; view.cell_count = 16; view.row_shift = 2;
        view.origin = 0; view.maximum = 3; view.inverse_scale = 1;
    }
};
struct SpatialPrepareCall {
    BattleSpatial& spatial;
    BattlePhaseView input;
    const kntwr_loco::GridView& grid;
    ntw_pool* pool;
    unsigned partitions;
    bool entered_busy = false, prepared = false;
};
void __fastcall PrepareSpatialWhileBusy(void* opaque, ntw_u32) {
    auto& call = *static_cast<SpatialPrepareCall*>(opaque);
    call.entered_busy = call.pool && call.pool->state == NTW_POOL_S_BUSY;
    call.prepared = call.spatial.Prepare(call.input, call.grid, call.pool, call.partitions);
}
bool SpatialPreparationDifferential(Checks& check, BattleState& state, Pool& pool,
                                    CanonicalDigest& digest, unsigned layout) {
    GridFixture grid(state);
    std::vector<BattleIndex> expected;
    for (unsigned slot = 0; slot != state.TableCounts().entities; ++slot) expected.push_back(slot);
    std::sort(expected.begin(), expected.end(), [&](BattleIndex a, BattleIndex b) {
        const auto x = state.Hot().ids[a], y = state.Hot().ids[b];
        return x.full_serial < y.full_serial ||
            (x.full_serial == y.full_serial && x.incarnation < y.incarnation);
    });
    std::uint64_t reference = 0;
    for (unsigned partitions : {1u, 8u, 32u}) for (unsigned mode = 0; mode != 3; ++mode) {
        const BattleSpatialCapacity capacity{kEntities, kEntities, 2 * kEntities, 2, partitions};
        Arena arena(BattleSpatial::StorageRequirement(capacity), layout + mode + partitions);
        BattleSpatial spatial;
        if (!spatial.Reset(arena.lease, capacity)) return false;
        SpatialPrepareCall call{spatial, state.PhaseView(), grid.view,
                                mode ? &pool.value : nullptr, partitions};
        if (mode == 2) {
            ntw_pool_dispatch(Address(&pool.value), Address(reinterpret_cast<void*>(&PrepareSpatialWhileBusy)), 1, &call);
            check.Require(call.entered_busy, "spatial preparation differential owns a genuinely busy pool");
        } else PrepareSpatialWhileBusy(&call, 0);
        if (!check.Require(call.prepared, "spatial preparation publishes with null/live/busy schedules")) return false;
        const auto view = spatial.View();
        if (!check.Require(view.ranked_entities == expected.size(), "radix ranking retains every semantic identity")) return false;
        CanonicalDigest actual;
        for (unsigned rank = 0; rank != expected.size(); ++rank) {
            check.Require(view.rank_to_slot[rank] == expected[rank],
                          "radix rank equals independent std::sort by full serial and incarnation");
            actual.U32(view.rank_to_slot[rank]);
            const auto slot = expected[rank], entry = view.slot_to_grid[slot];
            check.Require(entry < grid.view.count &&
                          grid.view.record[entry] == Address(state.Bindings()[slot].record),
                          "inverse grid permutation resolves the exact native receiver");
            actual.U32(entry);
        }
        for (unsigned cell = 0; cell != grid.view.cells; ++cell)
            for (unsigned at = grid.view.offsets[cell]; at != grid.view.offsets[cell + 1]; ++at) {
                check.Require(view.occupants[at] == at - grid.view.offsets[cell],
                              "each dense cell publishes sorted semantic ranks despite reversed native insertion");
                actual.U32(view.occupants[at]);
            }
        if (partitions == 1 && mode == 0) reference = actual.value;
        check.Require(actual.value == reference,
                      "rank_to_slot, slot_to_grid and occupant digests match across 1/8/32 and null/live/busy pools");
    }
    digest.U32(static_cast<std::uint32_t>(reference)); digest.U32(static_cast<std::uint32_t>(reference >> 32));
    return check.failures == 0;
}
bool DenseNeighbors(Checks& check, BattleState& state, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    if (!SpatialPreparationDifferential(check, state, pool, digest, layout)) return false;
    Arena arena(BattleSpatial::StorageRequirement({kEntities, kEntities, 2 * kEntities}), layout);
    BattleSpatial spatial;
    GridFixture grid(state);
    if (!check.Require(spatial.Reset(arena.lease, {kEntities, kEntities, 2 * kEntities}) &&
                       spatial.Prepare(state.PhaseView(), grid.view), "dense spatial publication accepts borrowed authority")) return false;
    const auto first = spatial.View();
    BattleSpatialCursor cursor;
    check.Require(BeginQuery(first, 0, 0, 1, 0, cursor), "two-cell dense query opens");
    unsigned count = 0, previous = 0;
    BattleIndex row;
    while (NextNeighbor(first, cursor, row)) {
        const unsigned serial = state.Hot().ids[row].full_serial;
        check.Require(count == 0 || serial > previous, "neighbor order is semantic, not pointer/cell insertion order");
        previous = serial; ++count; digest.Id(state.Hot().ids[row]);
    }
    check.Require(count == kEntities && count > 128,
                  "all 193 equal-geometry entities appear exactly once across duplicate cell memberships");
    check.Require(spatial.Prepare(state.PhaseView(), grid.view) &&
                  !BeginQuery(first, 0, 0, 1, 0, cursor), "same-phase recapture invalidates a borrowed spatial view");
    const auto second = spatial.View();
    ++grid.view.epoch;
    check.Require(!BeginQuery(second, 0, 0, 1, 0, cursor), "grid epoch turnover invalidates dependent query views");
    --grid.view.epoch;
    check.Require(!BeginQuery(spatial.View(), 1, 0, 0, 0, cursor), "inverted query bounds cannot leak neighbors");
    return check.failures == 0;
}
bool DenseContacts(Checks& check, BattleState& state, Pool& pool, unsigned partitions,
                   CanonicalDigest& digest, unsigned layout) {
    const BattleSpatialCapacity spatial_capacity{kEntities, kEntities, 2 * kEntities, 2, partitions};
    Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity), layout);
    Arena collision_arena(BattleCollision::StorageRequirement(kEntities), layout + 1);
    BattleSpatial spatial;
    BattleCollision collision;
    GridFixture grid(state);
    std::vector<BattleCollisionInput> input(kEntities);
    std::vector<BattleShapeParameters> shapes(kEntities);
    for (auto& row : input) {
        row.flags = 1; row.exclusion = 0x10000; row.team = 1;
        row.mass = row.inverse = 1; row.active = 1;
    }
    const BattleCollisionConstants constants{0, 1, 1, 1, 0, 1};
    if (!check.Require(spatial.Reset(spatial_arena.lease, spatial_capacity) &&
        collision.Reset(collision_arena.lease, kEntities) &&
        spatial.Prepare(state.PhaseView(), grid.view) &&
        collision.Compute(spatial.View(), input.data(), shapes.data(), constants, &pool.value, partitions),
        "real spatial->collision numeric stage accepts all dense contacts")) return false;
    check.Require(collision.Contacts() == 18720,
        "193 dense entities retain 18528 unordered pairs plus 192 repeated-receiver actions, never membership duplicates");
    for (unsigned row = 0; row != kEntities; ++row) {
        const auto& output = collision.Outputs()[row];
        check.Require(output.processed && output.sum_x == 0 && output.sum_z == 0 &&
                      output.absolute_x == 0 && output.absolute_z == 0,
                      "equal geometry remains eligible but contributes no invented directional force");
        digest.Float(output.sum_x); digest.Float(output.sum_z);
        digest.Float(output.absolute_x); digest.Float(output.absolute_z);
    }
    digest.U32(static_cast<unsigned>(collision.Contacts()));
    const auto borrowed = spatial.View();
    check.Require(state.CommitPhase(BattlePhase::Collision) &&
        !collision.Compute(borrowed, input.data(), shapes.data(), constants, &pool.value, partitions),
        "actual collision cannot consume a spatial publication from a committed phase");
    return check.failures == 0;
}
bool Roles(Checks& check, BattleState& state, CanonicalDigest& digest) {
    std::vector<BattleMovementRole> roles(kEntities + 1);
    std::vector<BattleIndex> last(kEntities), order(kEntities + 1), offsets(kEntities + 2), cursor(kEntities + 2);
    BattleMovementRoleStorage storage{roles.data(), last.data(), order.data(), offsets.data(), cursor.data(),
                                     kEntities, kEntities + 1};
    BattleMovementRolePlan plan{};
    check.Require(PrepareBattleMovementRoles(state.PhaseView(), storage, plan) &&
                  plan.occurrences == kEntities + 1, "all roles and duplicate movement actions receive dependencies");
    check.Require(roles[0].level == 0 && roles[1].level == 1 && roles[2].level == 2 &&
                  roles[3].level == 2 && roles[2].previous == 0 && roles[1].parent_occurrence == 0 &&
                  roles[3].parent_occurrence == 1, "A,B,A,C preserves repeated A and nested parent frontiers");
    unsigned visits[kEntities + 1]{};
    for (unsigned i = 0; i != plan.occurrences; ++i) {
        const auto occurrence = plan.order[i]; ++visits[occurrence];
        const auto& role = roles[occurrence];
        if (role.previous != kNoBattleIndex)
            check.Require(roles[role.previous].level < role.level, "repeated receiver never races an earlier action");
        if (role.parent_occurrence != kNoBattleIndex)
            check.Require(roles[role.parent_occurrence].level < role.level, "parent output precedes dependent child");
        digest.Id(state.Hot().ids[role.slot]); digest.U32(role.level); digest.U32(role.capabilities);
    }
    for (auto visit : visits) check.Require(visit == 1, "dependency schedule retains every source occurrence once");
    for (unsigned row = 0; row != kEntities; ++row)
        check.Require(state.PhaseView().hot.capabilities[row] == (row & 255u),
                      "attachment/platform/artillery/mount/rider/ranged/driver/foreign-frame capabilities survive planning");
    return check.failures == 0;
}
struct MovementBatch {
    BattleState* state;
    BattleMovementAdapter adapter;
    const BattleMovementRolePlan* plan;
    std::vector<BattleMovementResult>* inputs;
    std::vector<BattleMovementResult>* outputs;
};
std::uint32_t __cdecl MovementWork(void* context, std::uint32_t, std::uint32_t,
                                  std::uint32_t begin, std::uint32_t end) {
    auto& batch = *static_cast<MovementBatch*>(context);
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) return 1;
    for (unsigned index = begin; index != end; ++index) {
        const auto occurrence = batch.plan->order[index];
        if (!batch.adapter.ComputeOccurrence(*batch.state, (*batch.inputs)[occurrence], nullptr,
                                              nullptr, (*batch.outputs)[occurrence])) return 2;
    }
    return 0;
}
bool CompactMovement(Checks& check, BattleState& state, Pool& pool, unsigned partitions) {
    const auto view = state.PhaseView();
    const unsigned count = view.counts.occurrences, entities = view.counts.entities;
    std::vector<BattleMovementRole> roles(count);
    std::vector<BattleIndex> last(entities), order(count), offsets(count + 1), cursor(count + 1);
    BattleMovementRoleStorage storage{roles.data(), last.data(), order.data(), offsets.data(), cursor.data(), entities, count};
    BattleMovementRolePlan plan{};
    BattleMovementAdapter adapter;
    std::vector<BattleMovementResult> inputs(count), outputs(count);
    if (!check.Require(PrepareBattleMovementRoles(view, storage, plan), "movement derives real duplicate/parent frontiers")) return false;
    for (unsigned occurrence = 0; occurrence != count; ++occurrence)
        if (!check.Require(adapter.CaptureOccurrence(state, occurrence, inputs[occurrence]),
                           "movement captures actual native displacement and frozen collision sums")) return false;
    MovementBatch batch{&state, {}, &plan, &inputs, &outputs};
    for (unsigned level = 0; level != plan.levels; ++level) {
        const BattleScheduleRange range{offsets[level], offsets[level + 1], &MovementWork, &batch};
        const BattleSchedulePhase phase{1, 0, &range, 1, nullptr, nullptr};
        const BattleScheduleRequest request{&pool.value, partitions, 0x027f, 0, 0x1f80, &phase, 1};
        if (!check.Require(ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed,
                           "actual movement numeric kernel executes complete dependency levels")) return false;
    }
    for (unsigned occurrence = 0; occurrence != count; ++occurrence)
        if (!check.Require(PublishBattleMovementPose(state, outputs[occurrence]),
                           "actual production pose writer integrates every source occurrence in order")) return false;
    check.Require(outputs[0].dx == 0.25f && outputs[0].dy == -0.5f && outputs[0].dz == 0.75f &&
                  outputs[2].dx == 0.25f && outputs[2].dy == -0.5f && outputs[2].dz == 0.75f,
                  "pure numerical capture computes only actual frozen native displacement, not unit-intent speed or synthetic previous-role resets");
    check.Require(view.output.x[0] == 0.5f && view.output.y[0] == -1 && view.output.z[0] == 1.5f,
                  "the shared native pose writer integrates each explicitly supplied result; full native duplicate continuation is separately qualified");
    return check.failures == 0;
}
struct BrainBatch {
    BattlePhaseView view;
    unsigned perturbation;
    unsigned visits[kEntities]{};
};
std::uint32_t __cdecl BrainWork(void* context, std::uint32_t, std::uint32_t partition,
                               std::uint32_t begin, std::uint32_t end) {
    auto& batch = *static_cast<BrainBatch*>(context);
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) return 1;
    if ((partition + batch.perturbation) & 1u) SwitchToThread();
    for (unsigned row = begin; row != end; ++row) {
        ComputeBattleBrainMotion(batch.view.brain_inputs[row], batch.view.output.brain_outputs[row]);
        ++batch.visits[row];
    }
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
    return 0;
}
std::uint32_t __cdecl BrainComplete(void* context, std::uint32_t) {
    auto& batch = *static_cast<BrainBatch*>(context);
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) return 2;
    for (unsigned row = 0; row != kEntities; ++row) {
        const auto& input = batch.view.brain_inputs[row];
        const auto& output = batch.view.output.brain_outputs[row];
        if (batch.visits[row] != 1 || !output.has_motion || output.desired_x != input.x + 3 ||
            output.desired_z != input.z + 4) return 3;
    }
    SetControlWord(0x0a7f); _mm_setcsr(0x5f80);
    return 0;
}
bool FinalizerMotion(Checks& check, BattleState& state, NativeRecords& native) {
    check.Require(BattleIntentBegin(state) && BattleIntentActive(), "real finalizer capture owns the Brain bracket");
    const float dx = state.Hot().dx[0], dy = state.Hot().dy[0], dz = state.Hot().dz[0];
    check.Require(BattleIntentRecord(native.semantic[0]) && BattleIntentRecords() == 1 &&
                  BattleIntentScaffoldCounters().token_misses == 1,
                  "an unbound finalizer resolves its exact live identity through the counted slow path");
    std::uint32_t serial;
    std::memcpy(&serial, static_cast<std::byte*>(native.semantic[0]) + 0x2c, sizeof(serial));
    BattleIntentBindOccurrence(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(native.semantic[0])),
                               serial, 0);
    check.Require(BattleIntentRecord(native.semantic[0]) && BattleIntentRecord(native.semantic[0]) &&
                  BattleIntentRecords() == 3 && BattleIntentScaffoldCounters().token_misses == 1 &&
                  state.Hot().dx[0] == dx && state.Hot().dy[0] == dy && state.Hot().dz[0] == dz &&
                  !(state.OwnedFields(0) & kBattleFieldMotion),
                  "repeated token-bound finalizers count in source order without writing Hot Motion or claiming ownership");
    BattleIntentBindOccurrence(0, 0, kNoBattleIndex);
    check.Require(BattleIntentEnd(state) && !BattleIntentActive(), "finalizer bracket closes after joined work");
    check.Require(BattleIntentBegin(state) && BattleIntentRecords() == 0, "next finalizer bracket starts independently");
    std::vector<std::byte> foreign(0x30);
    std::memcpy(foreign.data() + 0x2c, &serial, sizeof(serial));
    check.Require(!BattleIntentRecord(foreign.data()) &&
                  state.Hot().dx[0] == dx && state.Hot().dy[0] == dy && state.Hot().dz[0] == dz &&
                  BattleIntentRecords() == 0 && !BattleIntentEnd(state) && !BattleIntentActive(),
                  "foreign receiver with the right serial fails sticky without changing or counting Hot Motion");
    if (!BattleIntentBegin(state)) return false;
    BattleIntentBindOccurrence(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(native.semantic[0])),
                               serial, 0);
    const std::uint32_t rewritten = 0xFE000001u;
    std::memcpy(static_cast<std::byte*>(native.semantic[0]) + 0x2c, &rewritten, sizeof(rewritten));
    check.Require(!BattleIntentRecord(native.semantic[0]) && BattleIntentRecords() == 0 &&
                  BattleIntentScaffoldCounters().token_misses == 1,
                  "native serial rewrite invalidates the occurrence token and refuses through the counted slow path");
    std::memcpy(static_cast<std::byte*>(native.semantic[0]) + 0x2c, &serial, sizeof(serial));
    check.Require(!BattleIntentValidate(native.semantic[0]) && !BattleIntentEnd(state),
                  "restoring the serial cannot clear a token miss's sticky refusal");
    return check.failures == 0;
}
template<class T> void NativeField(void* record, unsigned offset, T value) {
    std::memcpy(static_cast<std::byte*>(record) + offset, &value, sizeof(value));
}
template<class T> T NativeValue(const void* record, unsigned offset) {
    T value{};
    std::memcpy(&value, static_cast<const std::byte*>(record) + offset, sizeof(value));
    return value;
}
struct SnapshotRegistry {
    std::uint32_t model[0xb4 / 4]{}, holder[0x74 / 4]{};
    std::vector<std::uint32_t> root = std::vector<std::uint32_t>(0x28204 / 4);
    std::uint32_t* source_model = nullptr;
    bool owns_lifetime = !kntwr_native_view::Active(), ready = false;
    std::uint32_t current_context = 0;
    std::uint64_t retired = 0;
    [[noreturn]] static void Failure(std::uint32_t detail) {
        std::fprintf(stderr, "snapshot native-view authority failed: %08x\n", detail);
        TerminateProcess(GetCurrentProcess(), 5);
        std::abort();
    }
    explicit SnapshotRegistry(std::uint32_t* selected_model = nullptr)
        : source_model(selected_model ? selected_model : model) {
        ready = !owns_lifetime || kntwr_native_view::Start(&Failure);
        if (!ready) return;
        // This fixture owns the constructor/manager lifetime, not a raw-cell bootstrap.
        // Publish the same authoritative stores as a newly constructed native system.
        source_model[0] = Address(root.data()); root[8 / 4] = Address(source_model);
        holder[0x14 / 4] = Address(root.data()); holder[0x1c / 4] = Address(source_model);
        kntwr_native_view::StoreEmptySystem(Address(root.data()));
    }
    void Retire() {
        if (ready && !retired) retired = kntwr_native_view::RetireSystem(Address(root.data()));
    }
    ~SnapshotRegistry() {
        const auto system = Address(root.data());
        Retire();
        std::vector<std::uint32_t>().swap(root); // real owned native system storage ends before EndSystem
        if (retired) kntwr_native_view::EndSystem(system, retired);
        if (owns_lifetime && ready &&
            (!kntwr_native_view::Stop() || kntwr_native_view::StorageBytes())) Failure(0x53525646u);
    }
    void SetContext(void* context, unsigned tick) {
        source_model[0x58 / 4] = tick;
        if (current_context == Address(context)) return;
        NativeField(context, 4, Address(root.data()));
        holder[0x70 / 4] = Address(context);
        kntwr_native_view::StoreDisplay(Address(root.data()), Address(holder));
        current_context = Address(context);
    }
};
const char* qualification_image_path = nullptr;
struct SnapshotNativeImage {
    std::byte* base = nullptr;
    bool Load() {
        FILE* file = qualification_image_path ? std::fopen(qualification_image_path, "rb") : nullptr;
        if (!file) {
            std::fprintf(stderr, "Battle qualification requires --image with a configured pinned native image\n");
            return false;
        }
        if (std::fseek(file, 0, SEEK_END)) { std::fclose(file); return false; }
        const long size = std::ftell(file); std::rewind(file);
        if (size <= 0 || size >= 256 * 1024 * 1024) { std::fclose(file); return false; }
        std::vector<unsigned char> bytes(static_cast<std::size_t>(size));
        const bool read = std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size();
        std::fclose(file);
        if (!read) return false;
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        unsigned char hash[32]{};
        if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) return false;
        const bool hashed = BCryptHash(algorithm, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), hash, 32) == 0;
        BCryptCloseAlgorithmProvider(algorithm, 0);
        if (!hashed) return false;
        char hex[65]{};
        for (unsigned i = 0; i != 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", hash[i]);
        if (std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") &&
            std::strcmp(hex, "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4")) return false;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
        if (nt->OptionalHeader.ImageBase != 0x400000) return false;
        base = static_cast<std::byte*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
                                                   MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
        if (!base) return false;
        std::memcpy(base, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
        const auto* sections = IMAGE_FIRST_SECTION(nt);
        for (unsigned i = 0; i != nt->FileHeader.NumberOfSections; ++i)
            std::memcpy(base + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                        (std::min)(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
        return RelocateNativeImage(reinterpret_cast<std::uint8_t*>(base), nt->OptionalHeader.SizeOfImage,
            reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew), Address(base) - 0x400000);
    }
    SnapshotNativeImage() {
        if (!Load()) { if (base) VirtualFree(base, 0, MEM_RELEASE); base = nullptr; return; }
        Set(0x1325dac, 10430.378350470453f); Set(0x1318048, 1.0f); Set(0x1318038, 0.5f);
        Set(0x1331b4c, 1.0f); Set(0x1325c60, 0.1f); // Preserve the pinned image's FLT_MAX shared with formation.
        Set(0x150ca20 + 0x5c, 8.0f);
        Set<std::int16_t>(0x150bd18, 64);
        const float quaternion[4]{0, 0, 0, 1};
        std::memcpy(base + 0x1453780 - 0x400000, quaternion, sizeof(quaternion));
        std::memcpy(base + 0x1331d50 - 0x400000, quaternion, sizeof(quaternion));
    }
    template<class T> void Set(unsigned preferred, T value) { NativeField(base, preferred - 0x400000, value); }
    std::uint32_t AddressBase() const { return Address(base); }
    ~SnapshotNativeImage() { if (base) VirtualFree(base, 0, MEM_RELEASE); }
};
SnapshotNativeImage& SnapshotImage() {
    static SnapshotNativeImage image;
    return image;
}
HANDLE snapshot_native_entered, snapshot_native_release, snapshot_original_entered;
volatile LONG snapshot_block_once, snapshot_original_calls;
void SnapshotNativeBoundary() {
    if (snapshot_native_entered && InterlockedCompareExchange(&snapshot_block_once, 1, 0) == 0) {
        SetEvent(snapshot_native_entered);
        WaitForSingleObject(snapshot_native_release, INFINITE);
    }
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
void* __fastcall SnapshotOriginalTask(void*, void*) {
    InterlockedIncrement(&snapshot_original_calls);
    if (snapshot_original_entered) SetEvent(snapshot_original_entered);
    return nullptr;
}
float __fastcall SnapshotItemScalar(void* item, void*) {
    auto* observation = reinterpret_cast<std::uint32_t*>(NativeValue<std::uint32_t>(item, 0xe0));
    observation[12] = ControlWord(); observation[13] = _mm_getcsr();
    ++observation[11];
    SnapshotNativeBoundary();
    return 3.25f;
}
float __fastcall SnapshotMutatingScalar(void* item, void*) {
    const float result = SnapshotItemScalar(item, nullptr);
    NativeField(item, 8, 0u); // A genuine opaque render callback changes its scalar receiver after writes began.
    return result;
}
float* __fastcall SnapshotParentPose(void* item, void*, float* result) {
    auto* observation = reinterpret_cast<std::uint32_t*>(NativeValue<std::uint32_t>(item, 0xe0));
    ++observation[10];
    result[0] = NativeValue<float>(item, 0x28);
    result[1] = NativeValue<float>(item, 0x38);
    result[2] = NativeValue<float>(item, 0x48);
    return result;
}
struct __declspec(align(16)) SnapshotFpState { unsigned char bytes[512]{}; };
void (*snapshot_execute_gate)() = &kntwr_snapshot_workers::ExecuteGate;
__declspec(naked) void __cdecl SnapshotExecuteFp(void*, SnapshotFpState*, SnapshotFpState*, SnapshotFpState*) {
    __asm {
        mov eax, dword ptr [esp+10h]
        fxsave [eax]
        fninit
        fldcw word ptr [eax]
        ldmxcsr dword ptr [eax+18h]
        mov eax, dword ptr [esp+8]
        fxsave [eax]
        mov ecx, dword ptr [esp+4]
        call dword ptr [snapshot_execute_gate]
        mov eax, dword ptr [esp+0Ch]
        fxsave [eax]
        mov eax, dword ptr [esp+10h]
        fxrstor [eax]
        ret
    }
}
bool SameSnapshotFp(const SnapshotFpState& before, const SnapshotFpState& after) {
    // Ordinary native task calls may clobber XMM, instruction/data pointers and status flags.
    const unsigned before_top = (NativeValue<std::uint16_t>(before.bytes, 2) >> 11) & 7u;
    const unsigned after_top = (NativeValue<std::uint16_t>(after.bytes, 2) >> 11) & 7u;
    return before.bytes[4] == 0 && after.bytes[4] == 0 && before_top == after_top &&
        NativeValue<std::uint16_t>(before.bytes, 0) == NativeValue<std::uint16_t>(after.bytes, 0) &&
        (NativeValue<std::uint32_t>(before.bytes, 24) & 0xffc0u) ==
        (NativeValue<std::uint32_t>(after.bytes, 24) & 0xffc0u);
}
void SnapshotUnexpectedFailure(void* context) {
    InterlockedIncrement(static_cast<volatile LONG*>(context));
}
struct SnapshotExecutable {
    const std::byte* body = nullptr;
    std::uint32_t item_vtable[0x24 / 4]{};
    static constexpr unsigned kItems = 2 * kntwr_snapshot_workers::kChunkItems + 1;
    std::uint32_t task[8]{}, owner[4]{}, context[0x294 / 4]{}, items[kItems + 1]{};
    std::byte x[(kItems + 1) * 0xf0]{}, y[(kItems + 1) * 0xfc]{};
    std::uint32_t observation[14]{}, additional[kItems - 1][14]{};
    std::byte item_records[kItems + 1][0x1b8]{};
    volatile LONG failures = 0;
    std::byte fast_context[0x22c]{};
    void SetSlot(unsigned slot, void* record, SnapshotRegistry& registry) {
        items[slot] = record ? Address(item_records[slot]) : 0;
        if (!record) return;
        NativeField(item_records[slot], 0, Address(item_vtable));
        NativeField(item_records[slot], 4, Address(registry.root.data()));
        NativeField(item_records[slot], 8, Address(record));
        NativeField(item_records[slot], 0x14, Address(x + slot * 0xf0));
        NativeField(item_records[slot], 0x18, Address(y + slot * 0xfc));
        NativeField(item_records[slot], 0xe0, Address(slot == 1 ? observation : additional[slot - 2]));
        NativeField(y + slot * 0xfc, 0, Address(record));
        NativeField(x + slot * 0xf0, 0xbc, Address(fast_context));
    }
    bool Prepare(const std::vector<void*>& records, SnapshotRegistry& registry, unsigned tick) {
        if (!registry.ready || records.size() < 2 || records.size() > kItems + 1) return false;
        task[1] = static_cast<unsigned>(records.size()); task[2] = 1;
        task[4] = Address(owner); task[5] = Address(context);
        const float time = 17; std::memcpy(task + 6, &time, 4);
        owner[3] = Address(items);
        context[0x18 / 4] = static_cast<unsigned>(records.size()); context[0x1c / 4] = Address(items);
        context[0x28c / 4] = Address(x); context[0x290 / 4] = Address(y);
        fast_context[0x228] = std::byte{1};
        item_vtable[0x20 / 4] = Address(reinterpret_cast<void*>(&SnapshotItemScalar));
        for (unsigned slot = 1; slot < records.size(); ++slot) SetSlot(slot, records[slot], registry);
        registry.SetContext(context, tick);
        return true;
    }
    bool Start(BattlePresentation& publication, void* record, Pool* pool,
               kntwr_snapshot_workers::Failure failure, void* failure_context, unsigned count = 1) {
        // Production admission authenticates the privately mapped pinned native code.
        // The actual immutable producer, not this native body, writes the fixture's X/Y.
        if (!SnapshotImage().base) return false;
        body = SnapshotImage().base + 0x79ff50 - 0x400000;
        (void)record;
        if (!count || count > kItems || !task[4] || !context[0x1c / 4]) return false;
        task[1] = count + 1;
        kntwr_snapshot_workers::Binding binding{};
        binding.original = Address(reinterpret_cast<void*>(&SnapshotOriginalTask));
        binding.body = Address(body);
        binding.delta = SnapshotImage().AddressBase() - 0x400000;
        if (pool) { binding.pool = &pool->value; binding.dispatch = &ntw_pool_dispatch; }
        return kntwr_snapshot_workers::Start(binding) &&
               kntwr_snapshot_workers::BindBattlePresentation(&publication, failure, failure_context);
    }
    void Execute() {
        reinterpret_cast<void(__thiscall*)(void*)>(&kntwr_snapshot_workers::ExecuteGate)(task);
    }
    bool ExecuteFp() {
        SnapshotFpState original, before, after;
        SnapshotExecuteFp(task, &before, &after, &original);
        return SameSnapshotFp(before, after);
    }
    ~SnapshotExecutable() {
        kntwr_snapshot_workers::Stop();
        // The process-owned native image is shared by independent publication generations.
    }
};
struct WorkerFpProbe {
    DWORD owner;
    std::uint16_t owner_cw;
    unsigned owner_csr, workers;
    volatile LONG bad = 0, seen = 0;
    HANDLE worker_entered = nullptr;
    volatile LONG owner_waited = 0;
};
void __fastcall SnapshotWorkerFpProbe(void* context, std::uint32_t) {
    auto& probe = *static_cast<WorkerFpProbe*>(context);
    const DWORD thread = GetCurrentThreadId();
    const unsigned cw = ControlWord(), csr = _mm_getcsr();
    if (thread == probe.owner) {
        if (cw != probe.owner_cw || (csr & 0xffc0u) != (probe.owner_csr & 0xffc0u)) InterlockedIncrement(&probe.bad);
        if (probe.workers && InterlockedCompareExchange(&probe.owner_waited, 1, 0) == 0 &&
            WaitForSingleObject(probe.worker_entered, 10000) != WAIT_OBJECT_0)
            InterlockedIncrement(&probe.bad);
        return;
    }
    for (unsigned worker = 0; worker != probe.workers; ++worker) {
        if (worker_thread_ids[worker] != thread) continue;
        if (cw != (worker & 1 ? 0x0e7f : 0x0a7f) ||
            (csr & 0xffc0u) != (worker & 1 ? 0x7f80u : 0x5f80u)) InterlockedIncrement(&probe.bad);
        InterlockedOr(&probe.seen, static_cast<LONG>(1u << worker));
        SetEvent(probe.worker_entered);
        return;
    }
    if (probe.worker_entered) SetEvent(probe.worker_entered);
    InterlockedIncrement(&probe.bad);
}
struct SnapshotBusyPool { Pool* pool; HANDLE entered, release; };
void __fastcall SnapshotHoldPool(void* context, std::uint32_t) {
    const auto& hold = *static_cast<SnapshotBusyPool*>(context);
    SetEvent(hold.entered);
    WaitForSingleObject(hold.release, INFINITE);
}
DWORD WINAPI SnapshotHoldPoolThread(void* context) {
    const auto& hold = *static_cast<SnapshotBusyPool*>(context);
    ntw_pool_dispatch(Address(&hold.pool->value), Address(reinterpret_cast<void*>(&SnapshotHoldPool)),
                      hold.pool->value.workers + 1, context);
    return 0;
}
bool SnapshotBusyFallback(Checks& check, SnapshotExecutable& executable, Pool& pool) {
    SnapshotBusyPool hold{&pool, CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!hold.entered || !hold.release) {
        if (hold.entered) CloseHandle(hold.entered);
        if (hold.release) CloseHandle(hold.release);
        return check.Require(false, "busy-pool fixture creates owned synchronization events");
    }
    HANDLE dispatching = CreateThread(nullptr, 0, &SnapshotHoldPoolThread, &hold, 0, nullptr);
    const bool busy = dispatching && WaitForSingleObject(hold.entered, 10000) == WAIT_OBJECT_0;
    check.Require(busy, "an actual pool dispatch is held before trying prepared inline admission");
    std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
    if (busy) {
        kntwr_snapshot_workers::Snapshot(before);
        const auto inline_before = pool.value.st_inline;
        check.Require(executable.ExecuteFp(), "BUSY-pool prepared inline execution preserves owner arithmetic controls and x87 stack");
        kntwr_snapshot_workers::Snapshot(after);
        check.Require(pool.value.st_inline > inline_before &&
                      after[15] - before[15] == SnapshotExecutable::kItems,
                      "refused prepared dispatch serves every item exactly once inline, without partial replay or native fallback");
        for (unsigned item = 0; item != SnapshotExecutable::kItems; ++item) {
            const auto* row = item ? executable.additional[item - 1] : executable.observation;
            check.Require((row[12] & 0xffffu) == 0x027f && (row[13] & 0xffc0u) == 0x1f80,
                          "BUSY-pool inline items recover canonical FP after each actual native body");
        }
    }
    SetEvent(hold.release);
    if (dispatching) {
        if (!check.Require(WaitForSingleObject(dispatching, 10000) == WAIT_OBJECT_0, "held real pool dispatch drains cleanly"))
            TerminateProcess(GetCurrentProcess(), 5);
        CloseHandle(dispatching);
    }
    CloseHandle(hold.entered); CloseHandle(hold.release);
    return check.failures == 0;
}
struct SnapshotCall {
    SnapshotExecutable* executable;
    HANDLE done;
    bool fp_restored = false;
    bool denied_without_prepared = false;
};
DWORD WINAPI SnapshotExecuteThread(void* context) {
    auto& call = *static_cast<SnapshotCall*>(context);
    SetControlWord(0x0a7f); _mm_setcsr(0x5f80);
    call.fp_restored = call.executable->ExecuteFp();
    SetEvent(call.done);
    return 0;
}
DWORD WINAPI SnapshotDeniedThread(void* context) {
    auto& call = *static_cast<SnapshotCall*>(context);
    call.fp_restored = true;
    for (const ULONGLONG end = GetTickCount64() + 10000; GetTickCount64() < end;) {
        std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
        kntwr_snapshot_workers::Snapshot(before);
        const bool restored = call.executable->ExecuteFp();
        if (InterlockedCompareExchange(&snapshot_original_calls, 0, 0)) {
            kntwr_snapshot_workers::Snapshot(after);
            call.denied_without_prepared = before[15] == after[15];
            break;
        }
        call.fp_restored = restored && call.fp_restored;
        SwitchToThread();
    }
    SetEvent(call.done);
    return 0;
}
DWORD WINAPI SnapshotStopThread(void* context) {
    kntwr_snapshot_workers::Stop();
    SetEvent(static_cast<HANDLE>(context));
    return 0;
}
bool SnapshotConcurrentStop(Checks& check, SnapshotExecutable& executable) {
    HANDLE entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE original = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE denied_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE stopped = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!entered || !release || !original || !completed || !denied_done || !stopped) {
        for (HANDLE handle : {entered, release, original, completed, denied_done, stopped}) if (handle) CloseHandle(handle);
        return check.Require(false, "snapshot concurrency fixture creates its real synchronization events");
    }
    executable.task[1] = 2;
    snapshot_native_entered = entered; snapshot_native_release = release; snapshot_original_entered = original;
    InterlockedExchange(&snapshot_block_once, 0); InterlockedExchange(&snapshot_original_calls, 0);
    SnapshotCall admitted{&executable, completed}, denied{&executable, denied_done};
    // Attempts may race admission closure; only the attempt that actually reaches OriginalTask must publish no prepared items.
    HANDLE executing = CreateThread(nullptr, 0, &SnapshotExecuteThread, &admitted, 0, nullptr);
    const bool held = executing && WaitForSingleObject(entered, 10000) == WAIT_OBJECT_0;
    check.Require(held, "actual admitted BodyPrepared reaches and holds its native cold continuation");
    HANDLE stopping = held ? CreateThread(nullptr, 0, &SnapshotStopThread, stopped, 0, nullptr) : nullptr;
    HANDLE refusing = stopping ? CreateThread(nullptr, 0, &SnapshotDeniedThread, &denied, 0, nullptr) : nullptr;
    const bool denied_without_wait = refusing && WaitForSingleObject(original, 10000) == WAIT_OBJECT_0 &&
                                    WaitForSingleObject(denied_done, 10000) == WAIT_OBJECT_0;
    check.Require(denied_without_wait && denied.fp_restored && denied.denied_without_prepared &&
                  WaitForSingleObject(stopped, 0) == WAIT_TIMEOUT &&
                  WaitForSingleObject(completed, 0) == WAIT_TIMEOUT,
                  "Stop denies later task admission through the real original-task continuation without waiting for an admitted prepared body");
    SetEvent(release);
    for (HANDLE thread : {executing, refusing, stopping}) {
        if (!thread) continue;
        if (!check.Require(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0,
                           "admitted snapshot and Stop drain after the native body is released")) {
            TerminateProcess(GetCurrentProcess(), 5);
        }
        CloseHandle(thread);
    }
    check.Require(admitted.fp_restored && !executable.failures && WaitForSingleObject(stopped, 0) == WAIT_OBJECT_0,
                  "already-admitted prepared work finishes with its captured binding and caller FP even after Stop closes admission");
    snapshot_native_entered = snapshot_native_release = snapshot_original_entered = nullptr;
    for (HANDLE handle : {entered, release, original, completed, denied_done, stopped}) CloseHandle(handle);
    return check.failures == 0;
}
void SeedRenderRecord(void* record, unsigned slot, void* normal, const BattlePresentationPose& pose) {
    std::memset(record, 0, 0x700);
    NativeField(record, 0x2c, slot); NativeField(record, 0x10, Address(normal));
    NativeField(record, 0x30, std::uint8_t{1}); NativeField(record, 0xa0, std::uint8_t{1});
    NativeField(record, 0xa1, std::uint8_t{1}); NativeField(record, 0x64, pose.heading);
    for (unsigned axis = 0; axis != 3; ++axis) NativeField(record, 0x48 + 4 * axis, pose.position[axis]);
    NativeField(record, 0x94, 5.0f); NativeField(record, 0x90, -2.0f);
    NativeField(record, 0x98, 0x10203040u); NativeField(record, 0x144, 1.25f);
    NativeField(record, 0x148, -4.5f); NativeField(record, 0x14c, 2.5f);
    NativeField(record, 0x150, -3.5f); NativeField(record, 0x154, 6.25f);
    NativeField(record, 0x1b8, 0x18u); NativeField(record, 0x1bc, 0x12345678u);
    NativeField(record, 0x1c4, 0x76543210u); NativeField(record, 0x1e0, 7.5f);
    NativeField(record, 0x1e4, 13.0f);
}
std::uint64_t PresentationInputsDigest(Checks& check, const BattlePresentationView& view,
                                      const std::vector<void*>& records) {
    CanonicalDigest digest;
    const auto Binding = [&](const void* record) {
        if (!record) { digest.U32(0); return; }
        const auto found = std::find(records.begin(), records.end(), record);
        check.Require(found != records.end(), "presentation digest labels native bindings by source slot, never address");
        digest.U32(found == records.end() ? kNoBattleIndex : static_cast<unsigned>(found - records.begin()));
    };
    digest.U32(view.EntityCount()); digest.U32(view.OccurrenceCount());
    digest.U32(view.HasNativeInputs()); digest.U32(static_cast<unsigned>(view.Phase()));
    for (unsigned row = 0; row != view.EntityCount(); ++row) {
        const auto& pose = view.Poses()[row];
        digest.Id(pose.id);
        for (float value : pose.position) digest.Float(value);
        digest.U32(pose.heading); digest.U32(pose.active);
        const auto* input = view.Inputs(&pose);
        digest.U32(input != nullptr);
        if (!input) continue;
        digest.U32(row); // Native publication token is the sparse completed-item slot.
        check.Require(row < records.size() &&
                      view.Find(row, records[row]) == (records[row] ? &pose : nullptr) &&
                      !view.Find(view.EntityCount(), records[row]) &&
                      !view.Find(row, records[(row + 1) % records.size()]),
                      "direct native token lookup accepts admitted slot plus record and rejects empty, cross-record, or out-of-range lookups");
        digest.Float(input->velocity_x); digest.Float(input->velocity_y); digest.Float(input->velocity_z);
        digest.U32(input->motion_98);
        digest.Float(input->scalar_144); digest.Float(input->scalar_148); digest.Float(input->scalar_14c);
        digest.Float(input->scalar_150); digest.Float(input->scalar_154);
        digest.U32(input->category_1b8); digest.U32(input->parameter_1bc); digest.U32(input->parameter_1c0);
        digest.U32(input->parameter_1c4); digest.U32(input->parameter_1c8); digest.U32(input->parameter_1cc);
        digest.Float(input->time_1e0); digest.Float(input->event_time_1e4);
        for (float value : input->normal) digest.Float(value);
        for (float value : input->orientation_quaternion) digest.Float(value);
        // Frame/scalar addresses are opaque tokens, not semantic digest inputs.
        digest.U32(input->normal_frame_token != 0);
        digest.U32(input->parent_serial); digest.U32(input->relation_serial);
        Binding(input->parent_record); Binding(input->relation_record);
        for (float value : input->attachment_position) digest.Float(value);
        for (float value : input->attachment_vector) digest.Float(value);
        digest.U32(input->attachment_heading);
        digest.U32(input->flag_a0); digest.U32(input->flag_a1); digest.U32(input->flag_ec);
        digest.U32(input->orientation_gate_18); digest.U32(input->relation_eligible);
        digest.U32(input->attachment_valid); digest.U32(input->reset_history);
        digest.U32(input->shared_battle_identity); digest.U32(input->scalar_flags);
        digest.U32(input->scalar_target_20 != 0); digest.U32(input->scalar_receiver_8 != 0);
    }
    for (unsigned occurrence = 0; occurrence != view.OccurrenceCount(); ++occurrence)
        digest.U32(view.Occurrences()[occurrence]);
    return digest.value;
}
struct PresentationCaptureCall {
    BattlePresentation& publication;
    BattleState& state;
    ntw_pool* pool;
    bool finish = false, entered_busy = false;
    BattlePresentationResult result = BattlePresentationResult::Error;
};
void __fastcall CapturePresentationWhileBusy(void* opaque, ntw_u32) {
    auto& call = *static_cast<PresentationCaptureCall*>(opaque);
    call.entered_busy = call.pool && call.pool->state == NTW_POOL_S_BUSY;
    call.result = call.finish ? call.publication.FinishUpdate(call.state) : call.publication.Initialize(call.state);
}
BattlePresentationResult CapturePresentation(Checks& check, BattlePresentation& publication,
                                             BattleState& state, const CapturePoolVariant& variant,
                                             bool finish = false) {
    PresentationCaptureCall call{publication, state, variant.pool, finish};
    if (variant.busy) {
        ntw_pool_dispatch(Address(variant.pool), Address(reinterpret_cast<void*>(&CapturePresentationWhileBusy)), 1, &call);
        check.Require(call.entered_busy, "presentation capture fallback enters a genuinely busy pool");
    } else CapturePresentationWhileBusy(&call, 0);
    return call.result;
}
bool PresentationCaptureSweep(Checks& check, BattleState& state, BattlePresentation& publication,
                              Arena& arena, SnapshotRegistry& registry, SnapshotExecutable& executable,
                              const std::vector<void*>& records, Pool& pool) {
    const unsigned capacity = static_cast<unsigned>(records.size());
    void* inaccessible = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (!check.Require(inaccessible != nullptr, "presentation lane fault owns an inaccessible normal-frame page")) return false;
    const auto normal = NativeValue<std::uint32_t>(records.back(), 0x10);
    NativeField(records.back(), 0x10, Address(inaccessible));
    std::vector<std::byte> native_before((capacity - 1) * 0x700);
    for (unsigned slot = 1; slot != capacity; ++slot)
        std::memcpy(native_before.data() + (slot - 1) * 0x700, records[slot], 0x700);
    const std::vector<std::byte> x_before(std::begin(executable.x), std::end(executable.x));
    const std::vector<std::byte> y_before(std::begin(executable.y), std::end(executable.y));
    const auto* items = reinterpret_cast<const std::byte*>(executable.item_records);
    const std::vector<std::byte> items_before(items, items + sizeof(executable.item_records));
    for (unsigned partitions : {1u, 3u, 8u, 9u, 32u}) {
        const bool configured = publication.Reset(arena.lease, capacity, 1) &&
            publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase()) &&
            publication.ConfigureSchedule(&pool.value, partitions) && publication.BeginUpdate();
        check.Require(configured, "native presentation fault fixture configures every partition count");
        if (!configured) break;
        check.Require(publication.Initialize(state) == BattlePresentationResult::Error &&
                      publication.Closed() && !publication.AcquireRead(),
                      "fault in the final presentation lane refuses before installing any generation");
        for (unsigned slot = 1; slot != capacity; ++slot)
            check.Require(!std::memcmp(native_before.data() + (slot - 1) * 0x700, records[slot], 0x700),
                          "presentation lane fault leaves every native source record byte-identical");
        check.Require(!std::memcmp(x_before.data(), executable.x, x_before.size()) &&
                      !std::memcmp(y_before.data(), executable.y, y_before.size()) &&
                      !std::memcmp(items_before.data(), executable.item_records, items_before.size()),
                      "presentation lane fault never mutates native item or X/Y history outputs");
    }
    NativeField(records.back(), 0x10, normal);
    VirtualFree(inaccessible, 0, MEM_RELEASE);
    if (check.failures) return false;
    std::uint64_t expected = 0;
    for (unsigned partitions : {1u, 3u, 8u, 9u, 32u}) for (unsigned mode = 0; mode != 3; ++mode) {
        const CapturePoolVariant variant{mode ? &pool.value : nullptr, partitions, mode == 2};
        if (!check.Require(publication.Reset(arena.lease, capacity, 1) &&
                           publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase()) &&
                           publication.ConfigureSchedule(variant.pool, partitions) && publication.BeginUpdate() &&
                           CapturePresentation(check, publication, state, variant) == BattlePresentationResult::Published,
                           "native presentation capture publishes with null/live/busy pools")) return false;
        const auto* view = publication.AcquireRead();
        if (!check.Require(view && view->HasNativeInputs(), "partition sweep leases completed native presentation inputs"))
            return false;
        const auto actual = PresentationInputsDigest(check, *view, records);
        publication.ReleaseRead(view);
        if (partitions == 1 && mode == 0) expected = actual;
        check.Require(actual == expected, "poses, native tokens, occurrences and inputs are bit-identical across partitions and pool variants");
    }
    return check.failures == 0;
}
bool SnapshotPoseSelection(Checks& check, BattlePresentation&, NativeRecords&,
                           const BattlePresentationPose& expected, Pool& pool, CanonicalDigest& digest) {
    constexpr unsigned count = SnapshotExecutable::kItems;
    NativeRecords native(count, 3);
    float normal[16]{}; normal[13] = 1;
    std::vector<void*> records(count + 1);
    for (unsigned slot = 1; slot <= count; ++slot) {
        records[slot] = native.semantic[slot - 1];
        SeedRenderRecord(records[slot], slot, normal, expected);
    }
    std::uint32_t orientation[0x34 / 4]{}, sampler[0x34 / 4]{};
    NativeField(sampler, 0, SnapshotImage().AddressBase() + 0x1338f8c - 0x400000);
    const float sampled_quaternion[4]{0.25f, -0.5f, 0.75f, 1.0f};
    for (unsigned component = 0; component != 4; ++component)
        NativeField(sampler, 0x24 + 4 * component, sampled_quaternion[component]);
    NativeField(orientation, 0x24, Address(sampler)); NativeField(orientation, 0x30, 0u);
    NativeField(records[1], 0x18, Address(orientation)); NativeField(records[1], 0x20, 0.375f);
    std::byte attachment[0xb8]{}, catalog[0xdc]{}, attachment_slot[0x48]{};
    std::uint32_t null_attachment[] = {SnapshotImage().AddressBase() + 0x1334218 - 0x400000};
    NativeField(attachment, 0, SnapshotImage().AddressBase() + 0x1334250 - 0x400000);
    NativeField(attachment, 0x64, Address(catalog));
    NativeField(attachment, 0x68, 10.0f); NativeField(attachment, 0x6c, 20.0f);
    NativeField(attachment, 0x70, 30.0f); NativeField(attachment, 0x74, std::uint16_t{0});
    NativeField(attachment, 0x78, 0u); NativeField(attachment, 0x7c, 0u);
    NativeField(attachment, 0x9c, std::uint8_t{1});
    NativeField(attachment, 0xac, 4.0f); NativeField(attachment, 0xb0, 5.0f); NativeField(attachment, 0xb4, 6.0f);
    NativeField(catalog, 0xd4, 1u); NativeField(catalog, 0xd8, Address(attachment_slot));
    NativeField(attachment_slot, 0x3a, std::uint16_t{17});
    NativeField(attachment_slot, 0x3c, 2.0f); NativeField(attachment_slot, 0x40, 3.0f);
    SnapshotImage().Set(0x176cff8, 0.0f); SnapshotImage().Set(0x176cffc, 1.0f);
    NativeField(records[2], 0x628, Address(attachment));
    NativeField(records[3], 0x628, Address(null_attachment));
    SnapshotExecutable executable;
    SnapshotRegistry registry; // retires the source before executable context/item storage ends
    if (!executable.Prepare(records, registry, 77)) return false;
    NativeField(executable.item_records[3], 0x6c, 17u);
    NativeField(executable.item_records[3], 0x70, 999.0f);
    NativeField(executable.item_records[3], 0x8c, -999.0f);
    const BattleStateCapacity capacity{1, 1, 0, 0, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), 1);
    Arena publication_arena(BattlePresentation::StorageRequirement(count + 1, 1), 2);
    BattleState state; BattlePresentation publication;
    void* record = records[1];
    if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 77) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityRetain(state, 1, record) ||
        !BattleIdentityFinishRetention(state) ||
        !BattleIdentityObserve(state, 1, record, 0, kNoBattleIndex, nullptr) || !BattleIdentityEndCapture(state)) return false;
    state.Hot().x[0] = expected.position[0]; state.Hot().y[0] = expected.position[1]; state.Hot().z[0] = expected.position[2];
    state.Hot().headings[0] = expected.heading; state.Hot().active[0] = 1;
    if (!state.CommitPhase(BattlePhase::Preparation) ||
        !PresentationCaptureSweep(check, state, publication, publication_arena, registry, executable, records, pool)) return false;
    const auto* view = publication.AcquireRead();
    const auto* shared = view ? view->Find(1, records[1]) : nullptr;
    const auto* local = view ? view->Find(count, records[count]) : nullptr;
    check.Require(view && view->HasNativeInputs() && shared && local &&
                  view->Inputs(shared)->shared_battle_identity && !view->Inputs(local)->shared_battle_identity &&
                  view->Inputs(shared)->normal[1] == 1 && view->Inputs(local)->flag_a1 == 1,
                  "completed sparse item map captures both compact-owned and renderer-only identities with immutable native operands");
    for (unsigned component = 0; shared && component != 4; ++component)
        check.Require(view->Inputs(shared)->orientation_quaternion[component] == sampled_quaternion[component],
                      "coherent native capture invokes the authenticated non-null stock orientation sampler");
    const auto* attached_pose = view ? view->Find(2, records[2]) : nullptr;
    const auto* null_pose = view ? view->Find(3, records[3]) : nullptr;
    const auto* attached_input = attached_pose ? view->Inputs(attached_pose) : nullptr;
    const auto* null_input = null_pose ? view->Inputs(null_pose) : nullptr;
    check.Require(attached_input && attached_input->attachment_valid &&
                  attached_input->attachment_position[0] == 12 && attached_input->attachment_position[1] == 20 &&
                  attached_input->attachment_position[2] == 33 && attached_input->attachment_heading == 17 &&
                  attached_input->attachment_vector[0] == 4 && attached_input->attachment_vector[1] == 5 &&
                  attached_input->attachment_vector[2] == 6 && null_input && !null_input->attachment_valid,
                  "genuine self-state attachment getter samples native local transform/catalog offsets while genuine null-state receiver takes the legal skip branch");
    if (view) publication.ReleaseRead(view);
    for (unsigned slot = 1; slot <= count; ++slot) {
        void* live = records[slot];
        NativeField(live, 0x2c, 0u); // even a changed live source serial cannot invalidate the owned completed tuple
        NativeField(live, 0x48, 900.0f); NativeField(live, 0x4c, 901.0f); NativeField(live, 0x50, 902.0f);
        NativeField(live, 0x64, std::uint16_t{0x0123}); NativeField(live, 0x30, std::uint8_t{0});
        NativeField(live, 0x8c, 100.0f); NativeField(live, 0x90, 101.0f); NativeField(live, 0x94, 102.0f);
        NativeField(live, 0x1b8, 0x41u); NativeField(live, 0xa0, std::uint8_t{0});
        NativeField(live, 0x144, 999.0f); NativeField(live, 0x1e4, 100.0f);
    }
    normal[13] = 0.25f;
    NativeField(orientation, 0x24, 0u); NativeField(orientation, 0x30, 99u);
    NativeField(sampler, 0, 0u);
    for (unsigned component = 0; component != 4; ++component) NativeField(sampler, 0x24 + 4 * component, 999.0f);
    NativeField(records[1], 0x18, 0u); NativeField(records[1], 0x20, 999.0f);
    NativeField(attachment, 0, 0u); NativeField(attachment, 0x64, 0u);
    NativeField(attachment, 0x68, 999.0f); NativeField(attachment, 0x6c, 999.0f);
    NativeField(attachment, 0x70, 999.0f); NativeField(attachment, 0x74, std::uint16_t{0xabcd});
    NativeField(attachment, 0x9c, std::uint8_t{0});
    for (unsigned component = 0; component != 3; ++component) NativeField(attachment, 0xac + component * 4, 999.0f);
    NativeField(catalog, 0xd4, 0u); NativeField(attachment_slot, 0x3a, std::uint16_t{0xabcd});
    NativeField(attachment_slot, 0x3c, 999.0f); NativeField(attachment_slot, 0x40, 999.0f);
    SnapshotImage().Set(0x176cff8, 7.0f); SnapshotImage().Set(0x176cffc, 9.0f);
    null_attachment[0] = 0;
    NativeField(records[2], 0x628, 0u); NativeField(records[3], 0x628, 0u);
    if (!check.Require(executable.Start(publication, record, &pool, &SnapshotUnexpectedFailure,
                                        const_cast<LONG*>(&executable.failures), SnapshotExecutable::kItems),
                       "actual prepared gate authenticates the relocated native image and immutable renderer")) return false;
    for (unsigned item = 1; item <= SnapshotExecutable::kItems; ++item)
        NativeField(executable.y + item * 0xfc, 0xc, 1u);
    check.Require(executable.ExecuteFp(), "actual prepared owner preserves arithmetic controls and returns an empty balanced x87 stack at the native task ABI");
    check.Require(!executable.failures && NativeValue<std::uint32_t>(executable.x, 0x5c) == 0 &&
                  NativeValue<std::uint32_t>(executable.y, 0x28) == 0,
                  "nonzero native task begin index leaves item-zero history untouched");
    for (unsigned item = 1; item <= SnapshotExecutable::kItems; ++item) {
        const auto* x = executable.x + item * 0xf0;
        const auto* y = executable.y + item * 0xfc;
        const auto* row = item == 1 ? executable.observation : executable.additional[item - 2];
        check.Require(NativeValue<std::uint32_t>(x, 0x5c) == 1 && NativeValue<std::uint32_t>(y, 0x28) == 1 &&
                      NativeValue<float>(x, 0x60) == expected.position[0] &&
                      NativeValue<float>(x, 0x64) == expected.position[1] &&
                      NativeValue<float>(x, 0x68) == expected.position[2] &&
                      NativeValue<std::uint16_t>(x, 0x72) == expected.heading,
                      "every worker-produced native X history slot contains the completed compact pose exactly once");
        check.Require(NativeValue<float>(x, 0x6c) == 0.5f && !NativeValue<std::uint8_t>(x, 0x70) &&
                      NativeValue<std::uint32_t>(x, 0x74) == 0x18 &&
                      NativeValue<std::uint32_t>(x, 0x78) == 0x12345678 &&
                      NativeValue<std::uint8_t>(x, 0x7c) == 1 &&
                      NativeValue<std::uint32_t>(x, 0x80) == 0x76543210,
                      "actual fade, event and category-18 heading interpolation consume immutable completed native operands");
        const auto* slot = y + 0x2c;
        check.Require(NativeValue<float>(slot, 0) == 2.5f && NativeValue<float>(slot, 4) == -3.5f &&
                      NativeValue<float>(slot, 8) == 5 && NativeValue<float>(slot, 0xc) == -2 &&
                      NativeValue<std::uint16_t>(slot, 0x10) == 0 &&
                      NativeValue<float>(slot, 0x20) == 1 &&
                      NativeValue<float>(slot, 0x24) == 1.25f && NativeValue<float>(slot, 0x28) == 3.25f &&
                      NativeValue<float>(slot, 0x40) == -4.5f &&
                      NativeValue<float>(slot, 0x4c) == 6.25f &&
                      NativeValue<std::uint32_t>(slot, 0x54) == 0x10203040 &&
                      NativeValue<std::uint32_t>(slot, 0x58) == 1 &&
                      NativeValue<std::uint8_t>(slot, 0x60) == 1 &&
                      NativeValue<float>(slot, 0x64) == 7.5f,
                      "actual Y history computes speed/heading/quaternion and carries scalar/event inputs without native simulation rereads");
        for (unsigned component = 0; component != 4; ++component)
            check.Require(NativeValue<float>(slot, 0x14 + 4 * component) ==
                          (item == 1 ? sampled_quaternion[component] : (component == 3 ? 1.0f : 0.0f)),
                          "actual Y quaternion remains the completed sampler result after native orientation object, vtable, key and quaternion storage mutate");
        check.Require(row[11] == 1 && row[12] == 0x027f && (row[13] & 0xffc0u) == 0x1f80,
                      "each actual native render callback runs exactly once with canonical controls despite prior callback contamination");
    }
    const auto* attached_output = executable.item_records[2];
    check.Require(NativeValue<unsigned>(attached_output, 0x6c) == 1 &&
                  NativeValue<float>(attached_output, 0x70) == 12 && NativeValue<float>(attached_output, 0x74) == 20 &&
                  NativeValue<float>(attached_output, 0x78) == 33 && NativeValue<unsigned>(attached_output, 0x7c) == 17 &&
                  NativeValue<float>(attached_output, 0x80) == 4 && NativeValue<float>(attached_output, 0x84) == 5 &&
                  NativeValue<float>(attached_output, 0x88) == 6,
                  "actual producer emits completed attachment position/heading/vector after native getter, transform, catalog, slot and trig inputs mutate");
    check.Require(NativeValue<unsigned>(executable.item_records[3], 0x6c) == 17 &&
                  NativeValue<float>(executable.item_records[3], 0x70) == 999 &&
                  NativeValue<float>(executable.item_records[3], 0x8c) == -999,
                  "nonnull receiver with the genuine null-state getter leaves both attachment history slots and counter untouched");
    for (unsigned offset : {0x70u,0x74u,0x78u,0x80u,0x84u,0x88u})
        digest.Float(NativeValue<float>(attached_output, offset));
    digest.U32(NativeValue<unsigned>(attached_output, 0x6c));
    digest.U32(NativeValue<unsigned>(attached_output, 0x7c));
    const auto* x = executable.x + 0xf0;
    const auto* y = executable.y + 0xfc + 0x2c;
    for (unsigned offset : {0x60u,0x64u,0x68u,0x6cu}) digest.Float(NativeValue<float>(x, offset));
    digest.U32(NativeValue<std::uint16_t>(x, 0x72));
    for (unsigned offset : {0x74u,0x78u,0x80u}) digest.U32(NativeValue<std::uint32_t>(x, offset));
    digest.U32(NativeValue<std::uint8_t>(x, 0x70)); digest.U32(NativeValue<std::uint8_t>(x, 0x7c));
    for (unsigned offset : {0u,4u,8u,0xcu,0x14u,0x18u,0x1cu,0x20u,0x24u,0x28u,0x40u,0x4cu,0x64u})
        digest.Float(NativeValue<float>(y, offset));
    WorkerFpProbe probe{GetCurrentThreadId(), ControlWord(), _mm_getcsr(), pool.value.workers};
    if (probe.workers) probe.worker_entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!check.Require(!probe.workers || probe.worker_entered,
                       "worker restoration rendezvous owns a bounded participant signal")) return false;
    ntw_pool_dispatch(Address(&pool.value), Address(reinterpret_cast<void*>(&SnapshotWorkerFpProbe)),
                      pool.value.workers + 1, &probe);
    if (probe.worker_entered) CloseHandle(probe.worker_entered);
    check.Require(!probe.bad, "actual snapshot workers restore their dirty startup controls before subsequent real work");
    check.Require(!probe.workers || probe.seen,
                  "the owner rendezvous guarantees a real worker participates in the subsequent control check");
    SnapshotBusyFallback(check, executable, pool);
    SnapshotConcurrentStop(check, executable);
    return check.failures == 0;
}
struct ClosePublication {
    BattlePresentation* publication;
    HANDLE entered;
    HANDLE done;
};
DWORD WINAPI ClosePublicationThread(void* context) {
    auto& close = *static_cast<ClosePublication*>(context);
    SetEvent(close.entered);
    close.publication->CancelUpdate();
    SetEvent(close.done);
    return 0;
}
bool Presentation(Checks& check, BattleState& state, NativeRecords& native,
                  BattlePresentation& publication, Pool& pool, CanonicalDigest& digest) {
    const auto* older = publication.AcquireRead();
    if (!check.Require(older && older->Phase() == BattlePhase::Preparation &&
                       older->ModelTick() == 77, "an open simulation update leaves the completed activation generation readable"))
        return false;
    const auto* old_value = older->Find(1, native.semantic[0]);
    if (!check.Require(old_value != nullptr, "completed activation includes the actual initial snapshot identity")) {
        publication.ReleaseRead(older);
        return false;
    }
    const auto old_pose = *old_value;
    check.Require(publication.FinishUpdate(state) == BattlePresentationResult::Published, "completed movement publishes a newer immutable generation");
    const auto* current = publication.AcquireRead();
    if (!check.Require(current && current != older && current->Phase() == BattlePhase::Movement &&
                       current->PhaseSequence() > older->PhaseSequence(),
                       "readers lease the newly completed generation without invalidating an older lease")) {
        publication.ReleaseRead(older);
        return false;
    }
    const auto* pose = current->Find(1, native.semantic[0]);
    check.Require(pose && pose->id == state.Hot().ids[0] && pose->position[0] == state.Hot().x[0] &&
                  pose->position[1] == state.Hot().y[0] && pose->position[2] == state.Hot().z[0] &&
                  pose->heading == 0xf123 && pose->active == 1,
                  "snapshot consumer sees completed xyz, full-turn heading and active state");
    if (pose) SnapshotPoseSelection(check, publication, native, *pose, pool, digest);
    const auto* preserved = older->Find(1, native.semantic[0]);
    check.Require(preserved && preserved->position[0] == old_pose.position[0] &&
                  preserved->position[1] == old_pose.position[1] && preserved->position[2] == old_pose.position[2] &&
                  preserved->heading == old_pose.heading && preserved->id == old_pose.id,
                  "a held older generation never reads mutable State or native pose");
    check.Require(!current->Find(65537, native.semantic[0]) && !current->Find(1, native.semantic[1]) &&
                  !current->Find(0xfedcba98u, native.semantic[0]) && current->Find(1, native.semantic[0]),
                  "unknown or cross-paired bindings reject without poisoning valid semantic lookup");
    check.Require(current->EntityCount() == kEntities && current->OccurrenceCount() == kEntities + 1,
                  "presentation retains repeated native actions independently of pose rows");
    for (unsigned i = 0; i != current->EntityCount(); ++i) {
        const auto& value = current->Poses()[i]; digest.Id(value.id);
        digest.Float(value.position[0]); digest.Float(value.position[1]); digest.Float(value.position[2]);
        digest.U32(value.heading); digest.U32(value.active);
    }
    for (unsigned i = 0; i != current->OccurrenceCount(); ++i)
        digest.Id(current->Poses()[current->Occurrences()[i]].id);
    publication.ReleaseRead(older);
    check.Require(publication.BeginUpdate(), "the next native update can start while its completed front has a reader");
    const auto* during_update = publication.AcquireRead();
    check.Require(during_update == current, "a new update never exposes an incomplete back generation");
    if (during_update) publication.ReleaseRead(during_update);
    ClosePublication close{&publication, CreateEventW(nullptr, TRUE, FALSE, nullptr),
                           CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    HANDLE closer = close.entered && close.done ? CreateThread(nullptr, 0, ClosePublicationThread, &close, 0, nullptr) : nullptr;
    check.Require(closer && WaitForSingleObject(close.entered, 10000) == WAIT_OBJECT_0 &&
                  WaitForSingleObject(close.done, 0) == WAIT_TIMEOUT,
                  "teardown cannot retire storage while a completed-generation reader is held");
    publication.ReleaseRead(current);
    if (closer) {
        check.Require(WaitForSingleObject(close.done, 10000) == WAIT_OBJECT_0 &&
                      WaitForSingleObject(closer, 10000) == WAIT_OBJECT_0, "releasing the final reader lets teardown drain");
        CloseHandle(closer);
    } else publication.CancelUpdate();
    if (close.entered) CloseHandle(close.entered);
    if (close.done) CloseHandle(close.done);
    check.Require(publication.Closed() && !publication.AcquireRead(), "cancelled publication is permanently closed");
    return check.failures == 0;
}
bool WideNeighbors(Checks& check, CanonicalDigest& digest, unsigned layout) {
    constexpr unsigned cells = 128, entities = cells + 1;
    const BattleStateCapacity capacity{entities, entities, 0, 0, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    BattleState state;
    NativeRecords native(entities, layout);
    if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state)) return false;
    for (unsigned row = 0; row != entities; ++row) {
        native.Serial(row, Serial(row));
        if (!BattleIdentityObserve(state, Serial(row), native.semantic[row], row, kNoBattleIndex, nullptr)) return false;
        state.Hot().active[row] = state.Hot().inserted[row] = 1;
    }
    if (!BattleIdentityEndCapture(state) || !state.SealPhaseInputs()) return false;
    GridFixture grid(state);
    grid.left.assign(entities, 0); grid.right.assign(entities, 0); grid.inserted.assign(entities, 1);
    grid.right[0] = cells - 1; grid.inserted[0] = cells;
    std::vector<std::uint32_t> cell_ids(cells), offsets(cells + 1), dense(256 * 256), occupants(2 * cells);
    for (unsigned cell = 0; cell != cells; ++cell) {
        cell_ids[cell] = cell; offsets[cell] = cell * 2; dense[cell] = cell + 1;
        occupants[cell * 2] = 0; occupants[cell * 2 + 1] = cell + 1;
        grid.left[cell + 1] = grid.right[cell + 1] = cell;
    }
    offsets[cells] = cells * 2;
    auto& view = grid.view;
    view.cells = cells; view.memberships = 2 * cells;
    view.left = grid.left.data(); view.right = grid.right.data(); view.inserted = grid.inserted.data();
    view.cell_ids = cell_ids.data(); view.offsets = offsets.data(); view.cell_dense = dense.data();
    view.occupants = occupants.data(); view.cell_count = 256 * 256; view.row_shift = 8; view.maximum = 255;
    for (unsigned gathered = 0; gathered != 2; ++gathered) {
        const BattleSpatialCapacity query_capacity{entities, entities, 2 * cells, cells + 2 * gathered, 2};
        Arena query_arena(BattleSpatial::StorageRequirement(query_capacity), layout + gathered);
        BattleSpatial spatial;
        if (!check.Require(spatial.Reset(query_arena.lease, query_capacity) &&
                           spatial.Prepare(state.PhaseView(), view), "wide multicell spatial input prepares")) return false;
        BattleSpatialCursor first, second;
        check.Require(BeginCellQuery(spatial.View(), 0, cells - 1, 0, 0, first, 0) &&
                      BeginCellQuery(spatial.View(), 0, cells - 1, 0, 0, second, 1),
                      "distinct activation-owned query lanes coexist");
        std::vector<std::uint32_t> actual, concurrent;
        BattleIndex row = 0, other = 0;
        while (NextNeighbor(spatial.View(), first, row)) {
            actual.push_back(state.Hot().ids[row].full_serial);
            check.Require(NextNeighbor(spatial.View(), second, other), "one lane cannot consume another lane's cursor");
            concurrent.push_back(state.Hot().ids[other].full_serial);
        }
        check.Require(!NextNeighbor(spatial.View(), second, other) && actual == concurrent &&
                      actual.size() == entities && std::is_sorted(actual.begin(), actual.end()) &&
                      std::adjacent_find(actual.begin(), actual.end()) == actual.end(),
                      "one wide record and every small neighbor appear once in semantic order");
        check.Require(first.cell_probes == cells && first.membership_pops <= 2 * cells &&
                      second.cell_probes == cells && second.membership_pops <= 2 * cells,
                      "query work visits cells once and memberships at most once, not the rectangle for every output");
        for (auto serial : actual) digest.U32(serial);
        check.Require(BeginCellQuery(spatial.View(), 0, 0, 0, 0, first, 0) &&
                      BeginCellQuery(spatial.View(), 1, 1, 0, 0, second, 0) &&
                      !NextNeighbor(spatial.View(), first, row) && first.fault,
                      "reusing one lane invalidates its old cursor with an explicit fault");
    }
    return check.failures == 0;
}
bool OwnedHeadingMath(Checks& check, CanonicalDigest& digest) {
    FPGuard restore;
    EstablishBattleFp();
    struct Direction { float x, z; std::uint16_t heading; };
    const Direction directions[]{{0,1,0},{1,0,16384},{0,-1,32768},{-1,0,49152},
                                 {1,1,8192},{1,-1,24576},{-1,-1,40960},{-1,1,57344},{0,0,0}};
    for (const auto& direction : directions) {
        BattleBrainInput input{};
        input.x = direction.x; input.z = direction.z; input.angle_scale = 10430.378350470453f;
        input.target_heading = direction.heading; input.target_serial = 262175; input.has_target = 1;
        input.angle_threshold = 1;
        BattleBrainOutput output{};
        ComputeBattleBrainHeading(input, output);
        check.Require(output.target_serial == 262175, "owned heading handles axes, all quadrants and the zero vector");
        input.target_heading = static_cast<std::uint16_t>(direction.heading + 5); input.angle_threshold = 5;
        ComputeBattleBrainHeading(input, output);
        check.Require(output.target_serial == 0x10000, "heading equality at the strict angular threshold is rejected");
        input.angle_threshold = 6; ComputeBattleBrainHeading(input, output);
        check.Require(output.target_serial == 262175, "one angular unit inside the threshold is accepted");
        input.target_heading = static_cast<std::uint16_t>(direction.heading + 32768); input.angle_threshold = 32768;
        ComputeBattleBrainHeading(input, output);
        check.Require(output.target_serial == 0x10000, "signed-short half-turn magnitude is 32768, never negative");
        input.angle_threshold = 32769; ComputeBattleBrainHeading(input, output);
        check.Require(output.target_serial == 262175, "a threshold above a half-turn accepts the exact opposite direction");
        digest.U32(direction.heading); digest.U32(output.target_serial);
    }
    EstablishBattleFp(); // Start this independent kernel check without earlier heading arithmetic's sticky flags.
    const float zero = ComputeBattleAtanRadians(0, 0);
    std::uint32_t bits = 1; std::memcpy(&bits, &zero, 4);
    check.Require(bits == 0 && ControlWord() == 0x027f && _mm_getcsr() == 0x1f80,
                  "owned zero direction is positive zero under the canonical arithmetic environment");
    return check.failures == 0;
}
unsigned native_brain_calls[2]{}, native_brain_bad_fp;
void __fastcall NativeBrainCollisionObserver(void* receiver, void*) {
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) ++native_brain_bad_fp;
    const unsigned index = NativeValue<std::uint32_t>(receiver, 0x2c) == 1 ? 0 : 1;
    ++native_brain_calls[index];
    const float collision = NativeValue<float>(receiver, 0x70);
    NativeField(receiver, 0xd4, collision * 0.5f);
    NativeField(receiver, 0x3c, native_brain_calls[index]);
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
struct NativeBrainRun {
    BattleState* state;
    Pool* pool;
    unsigned partitions, manager;
};
std::uint32_t __cdecl NativeBrainComplete(void* context, std::uint32_t) {
    const auto& run = *static_cast<NativeBrainRun*>(context);
    return RunBattleBrain(*run.state, SnapshotImage().AddressBase(), &run.pool->value, run.partitions, run.manager) ? 0 : 1;
}
struct AdapterResetLifetime { ~AdapterResetLifetime() { StopBattleAdapter(); } };
struct GuardedRawMover {
    static constexpr unsigned kBytes = 0xf4; // Source-authenticated 7F08F0 highest field is +F3.
    std::byte* allocation = nullptr;
    void* record = nullptr;
    GuardedRawMover() {
        SYSTEM_INFO system{}; GetSystemInfo(&system);
        allocation = static_cast<std::byte*>(VirtualAlloc(nullptr, 2 * system.dwPageSize, MEM_RESERVE, PAGE_NOACCESS));
        if (allocation && VirtualAlloc(allocation, system.dwPageSize, MEM_COMMIT, PAGE_READWRITE)) {
            record = allocation + system.dwPageSize - kBytes;
            std::memset(record, 0, kBytes);
        }
    }
    ~GuardedRawMover() { if (allocation) VirtualFree(allocation, 0, MEM_RELEASE); }
};
struct CollisionCaptureCall {
    const BattleState& state;
    BattleCollisionInput* inputs;
    BattleShapeParameters* shapes;
    unsigned capacity;
    BattleCollisionConstants& constants;
    ntw_pool* pool;
    bool entered_busy = false, completed = false;
};
void __fastcall CaptureCollisionBusy(void* opaque, ntw_u32) {
    auto& call = *static_cast<CollisionCaptureCall*>(opaque);
    call.entered_busy = call.pool && call.pool->state == NTW_POOL_S_BUSY;
    call.completed = CaptureBattleCollision(call.state, call.inputs, call.shapes, call.capacity, call.constants);
}
bool CaptureNumericLanes(Checks& check, BattleState& state, const BattleStorageLease& lease,
                         const BattleStateCapacity& capacity, NativeRecords& records,
                         unsigned* manager, void* unreadable, CapturePoolDifferential& differential) {
    unsigned actions[3]{};
    float shape[3][3]{};
    manager[0x24c / 4] = manager[0x278 / 4] = 0;
    manager[0x260 / 4] = 3; manager[0x264 / 4] = Address(actions);
    for (unsigned row = 0; row != 3; ++row) {
        void* p = records.semantic[row];
        std::memset(p, 0, 0x700); records.Serial(row, 0x20000001u + row);
        NativeField(p, 0, Address(records.vtable)); actions[row] = Address(p);
        NativeField<std::uint8_t>(p, 0x30, 1); NativeField(p, 0x38, 1u + row);
        NativeField(p, 0x3c, 71u + row); NativeField(p, 0x44, row + 2);
        NativeField<std::uint8_t>(p, 0x5c, row & 1); NativeField<std::uint8_t>(p, 0x66, row == 2);
        NativeField(p, 0x48, 11.0f + row); NativeField(p, 0x4c, 21.0f + row);
        NativeField(p, 0x50, 31.0f + row); NativeField(p, 0x54, 0.5f + row);
        NativeField(p, 0x58, 1.5f + row); NativeField<std::uint16_t>(p, 0x64, 1234u + row);
        for (unsigned column = 0; column != 6; ++column)
            NativeField(p, 0x68 + column * 4, float(100 + row * 10 + column));
        shape[row][1] = 0.25f + row; shape[row][2] = 1.25f + row;
        NativeField(p, 0x60, Address(shape[row]));
    }
    if (!state.Reset(lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 64) ||
        !differential.Capture(state, Address(manager), kBattleFieldAll, BattleCaptureSource::Registry)) return false;
    std::vector<BattleCollisionInput> inputs(capacity.persistent_entities);
    std::vector<BattleShapeParameters> shapes(capacity.persistent_entities);
    BattleCollisionConstants constants{};
    const auto Capture = [&] {
        if (!differential.variant.busy)
            return CaptureBattleCollision(state, inputs.data(), shapes.data(), capacity.persistent_entities, constants);
        CollisionCaptureCall call{state, inputs.data(), shapes.data(), capacity.persistent_entities,
                                  constants, differential.variant.pool};
        return ntw_pool_try_dispatch(Address(call.pool), Address(reinterpret_cast<void*>(&CaptureCollisionBusy)),
                                     1, &call) == NTW_POOL_OK && call.entered_busy && call.completed;
    };
    if (!check.Require(Capture(), "collision numeric lanes join in serial/live/busy schedules")) return false;
    CanonicalDigest collision;
    for (unsigned source = 0; source != 3; ++source) {
        const auto row = BattleIdentityFindCurrent(state, 0x20000001u + source);
        if (!check.Require(row != kNoBattleIndex, "collision capture retains each source identity")) return false;
        const auto& a = inputs[row]; const auto& s = shapes[row];
        if (!check.Require(a.flags == 1 + source && a.exclusion == 71 + source && a.team == 2 + source &&
                           a.active == 1 && !a.done && a.adjust == (source & 1) && a.fixed == (source == 2) &&
                           a.has_shape && a.mass == float(100 + source * 10) &&
                           a.inverse == float(101 + source * 10) && a.sum_x == float(102 + source * 10) &&
                           a.sum_z == float(103 + source * 10) && a.absolute_x == float(104 + source * 10) &&
                           a.absolute_z == float(105 + source * 10) &&
                           s.p1 == shape[source][1] && s.p2 == shape[source][2],
                           "collision lane captures every scalar and raw shape parameter in the correct row")) return false;
        collision.U32(a.flags); collision.U32(a.exclusion); collision.U32(a.team);
        collision.Float(a.mass); collision.Float(a.inverse); collision.Float(a.sum_x); collision.Float(a.sum_z);
        collision.Float(a.absolute_x); collision.Float(a.absolute_z);
        collision.U32(a.active); collision.U32(a.done); collision.U32(a.adjust); collision.U32(a.fixed);
        collision.U32(a.has_shape); collision.Float(s.p1); collision.Float(s.p2);
    }
    if (!differential.Compare(collision.value)) return false;
    const std::vector<std::byte> before(lease.data, lease.data + lease.bytes);
    std::vector<std::byte> native_before;
    for (void* p : records.semantic)
        native_before.insert(native_before.end(), static_cast<std::byte*>(p), static_cast<std::byte*>(p) + 0x700);
    NativeField(records.semantic[2], 0x60, Address(unreadable));
    const bool refused = !Capture();
    NativeField(records.semantic[2], 0x60, Address(shape[2]));
    bool native_unchanged = true;
    for (unsigned row = 0; row != 3; ++row)
        native_unchanged &= !std::memcmp(records.semantic[row], native_before.data() + row * 0x700, 0x700);
    if (!check.Require(refused && native_unchanged && !std::memcmp(before.data(), lease.data, lease.bytes) &&
                       !state.InputsSealed(),
                       "PAGE_NOACCESS shape lane refuses before any native publication or state/seal mutation")) return false;
    // Keep a readable identity/header, but put pose coordinates on the inaccessible page.
    void* short_record = static_cast<std::byte*>(unreadable) - 0x40;
    std::memset(short_record, 0, 0x40);
    NativeField(short_record, 0, Address(records.vtable));
    NativeField(short_record, 0x2c, 0x20000003u);
    actions[2] = Address(short_record);
    std::byte short_before[0x40];
    std::memcpy(short_before, short_record, sizeof(short_before));
    const auto counts = state.TableCounts();
    const auto sequence = state.PhaseSequence();
    const bool pose_refused = !CaptureWithPoolVariant(check, state, Address(manager),
        kBattleFieldPose | kBattleFieldLifecycle, BattleCaptureSource::Registry, differential.variant);
    native_unchanged = !std::memcmp(short_before, short_record, sizeof(short_before));
    for (unsigned row = 0; row != 3; ++row)
        native_unchanged &= !std::memcmp(records.semantic[row], native_before.data() + row * 0x700, 0x700);
    const auto refused_counts = state.TableCounts();
    if (!check.Require(pose_refused && native_unchanged && !state.InputsSealed() &&
                       state.PhaseSequence() == sequence &&
                       refused_counts.entities == counts.entities && refused_counts.occurrences == counts.occurrences &&
                       refused_counts.structural_references == counts.structural_references &&
                       refused_counts.units == counts.units && refused_counts.formations == counts.formations,
                       "PAGE_NOACCESS pose/lifecycle lane refuses without native writes, seal/publication or committed counts")) return false;
    // Retention/gather scratch need not roll back after refusal. Restoring the
    // valid source must still permit a clean capture of all consumer inputs.
    actions[2] = Address(records.semantic[2]);
    if (!check.Require(differential.Capture(state, Address(manager), kBattleFieldAll, BattleCaptureSource::Registry) &&
                       state.TableCounts().entities == counts.entities &&
                       state.TableCounts().occurrences == counts.occurrences && !state.InputsSealed(),
                       "valid capture recovers cleanly after a refused pose/lifecycle lane")) return false;
    for (unsigned source = 0; source != 3; ++source) {
        const auto row = BattleIdentityFindCurrent(state, 0x20000001u + source);
        if (!check.Require(row != kNoBattleIndex && state.Bindings()[row].record == records.semantic[source] &&
                           state.Hot().active[row] == 1 && state.Hot().x[row] == 11.0f + source &&
                           state.Hot().y[row] == 21.0f + source && state.Hot().z[row] == 31.0f + source &&
                           state.Hot().headings[row] == 1234u + source,
                           "post-refusal recovery publishes the valid source's lifecycle and pose, never partial lane scratch")) return false;
    }
    return state.SealPhaseInputs() && state.CommitPhase(BattlePhase::Preparation);
}

bool CaptureGatherFaults(Checks& check, BattleState& state, const BattleStorageLease& lease,
                        const BattleStateCapacity& capacity, NativeRecords& records, void* unit,
                        unsigned* manager, void* unreadable, CapturePoolDifferential& differential) {
    unsigned actions[7]{};
    manager[0x24c / 4] = manager[0x278 / 4] = 0;
    manager[0x260 / 4] = 7; manager[0x264 / 4] = Address(actions);
    for (const auto source : {BattleCaptureSource::Geometry, BattleCaptureSource::Registry}) {
        for (unsigned row = 0; row != 2; ++row) {
            std::memset(records.semantic[row], 0, 0x700);
            NativeField(records.semantic[row], 0, Address(records.vtable));
            records.Serial(row, 0x10000001u + row);
            NativeField(records.semantic[row], 0x1f0, Address(unit));
        }
        std::fill(std::begin(actions), std::end(actions), Address(records.semantic[1]));
        actions[6] = Address(records.semantic[0]);
        if (!check.Require(state.Reset(lease, capacity) && state.BeginPhase(BattlePhase::Preparation, 64) &&
                           differential.Capture(state, Address(manager), kBattleFieldAll, source),
                           "gather fault fixture starts with repeated list-only rows and a faultable final lane")) return false;
        const auto row = BattleIdentityFindCurrent(state, 0x10000001u);
        const std::vector<std::byte> before(lease.data, lease.data + lease.bytes);
        const auto before_digest = CaptureStateDigest(check, state, differential.native_sources);
        const auto phase = state.Phase(); const auto sequence = state.PhaseSequence();
        const auto tick = state.NativeModelTick(); const auto fields = state.CaptureFields();
        const auto lifetime = state.LifetimeEpoch(), storage = state.StorageEpoch();
        const auto Unchanged = [&] {
            return !std::memcmp(before.data(), lease.data, lease.bytes) &&
                   before_digest == CaptureStateDigest(check, state, differential.native_sources) &&
                   state.Phase() == phase && state.PhaseSequence() == sequence &&
                   state.NativeModelTick() == tick && state.CaptureFields() == fields &&
                   state.LifetimeEpoch() == lifetime && state.StorageEpoch() == storage &&
                   state.PhaseActive() && !state.InputsSealed();
        };
        actions[6] = Address(unreadable);
        if (!check.Require(!CaptureWithPoolVariant(check, state, Address(manager), kBattleFieldAssociation,
                                                   source, differential.variant) && Unchanged(),
                           "unreadable action record refuses before any capture state mutation")) return false;
        actions[6] = Address(records.semantic[0]);
        NativeField(records.semantic[0], 0x1f0, 0xffffffffu);
        if (!check.Require(!CaptureWithPoolVariant(check, state, Address(manager), kBattleFieldAssociation,
                                                   source, differential.variant) && Unchanged(),
                           "nil-minus-one unit refuses before any capture state mutation")) return false;
        if (!check.Require(row != kNoBattleIndex && state.MarkOwned(row, kBattleFieldAssociation),
                           "dangling-unit fixture owns the existing association authority")) return false;
        const auto owned_digest = CaptureStateDigest(check, state, differential.native_sources);
        if (!check.Require(differential.Capture(state, Address(manager), kBattleFieldAssociation, source) &&
                           state.Bindings()[row].unit_context == unit &&
                           NativeValue<unsigned>(records.semantic[0], 0x1f0) == 0xffffffffu &&
                           owned_digest == CaptureStateDigest(check, state, differential.native_sources),
                           "owned-association lane fence skips dangling unit words and succeeds without replacing frozen authority")) return false;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
        bool optimized = false, full = true;
        if (!check.Require(QualifyBattleMovementNeedsFull(state, row, Address(records.semantic[0]), optimized, full) &&
                           optimized == full,
                           "owned association NeedsFull elision never dereferences a dangling native unit pointer")) return false;
#endif
        if (!state.SealPhaseInputs() || !state.CommitPhase(BattlePhase::Preparation)) return false;
    }
    manager[0x260 / 4] = 0;
    return check.failures == 0;
}
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
struct PrefixCaptureCall {
    BattleState& state;
    bool entered_busy = false, completed = false;
    ntw_pool* pool = nullptr;
    std::uint32_t dirty = kBattleFieldPose | kBattleFieldLifecycle;
};
void __fastcall CapturePrefixBusy(void* opaque, ntw_u32) {
    auto& call = *static_cast<PrefixCaptureCall*>(opaque);
    call.entered_busy = call.pool && call.pool->state == NTW_POOL_S_BUSY;
    call.completed = QualifyBattleCapturePrefix(call.state, call.dirty);
}
std::vector<std::byte> CaptureHotBytes(const BattleState& state) {
    std::vector<std::byte> bytes;
    const auto& hot = state.Hot();
    const auto Append = [&](const auto* column) {
        const auto* begin = reinterpret_cast<const std::byte*>(column);
        bytes.insert(bytes.end(), begin, begin + sizeof(*column) * state.Capacity().persistent_entities);
    };
    Append(hot.ids); Append(hot.ordinals); Append(hot.active); Append(hot.inserted);
    Append(hot.roles); Append(hot.states); Append(hot.capabilities);
    Append(hot.x); Append(hot.y); Append(hot.z); Append(hot.extent); Append(hot.radius);
    Append(hot.headings); Append(hot.dx); Append(hot.dy); Append(hot.dz);
    Append(hot.associations); Append(hot.brain); Append(hot.intents);
    return bytes;
}
bool CaptureDeltaCases(Checks& check, Pool& pool, const BattleBinding& binding, unsigned layout,
                       CanonicalDigest& digest) {
    constexpr unsigned count = 64;
    const BattleStateCapacity capacity{66, count, 330, 66, 66};
    const CapturePoolVariant variants[]{
        {nullptr, 1, false}, {nullptr, 8, false}, {nullptr, 32, false},
        {&pool.value, 1, false}, {&pool.value, 8, false}, {&pool.value, 32, false},
        {&pool.value, 1, true}, {&pool.value, 8, true}, {&pool.value, 32, true}
    };
    NativeRecords native(66, layout);
    GuardedRawMover guarded;
    if (!check.Require(guarded.record != nullptr, "delta oracle allocates a guarded readable header")) return false;
    void* short_record = static_cast<std::byte*>(guarded.record) + GuardedRawMover::kBytes - 0x40;
    unsigned attachment[2]{};
    std::vector<const void*> sources(native.semantic.begin(), native.semantic.end());
    sources.push_back(&attachment[0]); sources.push_back(&attachment[1]); sources.push_back(short_record);
    std::vector<std::uint64_t> expected;
    std::vector<std::vector<std::byte>> expected_hot;
    auto workload_capacity = binding.capacity;
    workload_capacity.primary = count;
    workload_capacity.records = capacity.persistent_entities;
    for (unsigned execution = 0; execution != 1 + std::size(variants); ++execution) {
        const bool full = execution == 0;
        const auto& variant = variants[full ? 0 : execution - 1];
        Arena state_arena(BattleState::StorageRequirement(capacity), layout + execution);
        Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + execution + 1);
        BattleState state;
        unsigned checkpoint = 0;
        if (!check.Require(StartBattleAdapter(binding.image_base),
                           "delta oracle starts its sequential adapter lifetime")) return false;
        AdapterResetLifetime adapter_lifetime;
        if (!check.Require(ActivateBattleAdapter(binding.manager, workload_capacity, variant.pool, variant.partitions),
                           "delta oracle activates the admitted native model/catalog for its pool variant")) return false;
        if (!check.Require(ResetBattleAdapter(adapter_arena.lease, capacity),
                           "delta oracle binds its complete adapter storage lease")) return false;
        if (!check.Require(state.Reset(state_arena.lease, capacity) &&
                           state.BeginPhase(BattlePhase::Preparation, 64),
                           "delta oracle resets State and opens its first preparation")) return false;
        QualifyBattleCaptureForceFull(full);
        struct FullModeGuard { ~FullModeGuard() { QualifyBattleCaptureForceFull(false); } } full_mode_guard;
        unsigned records[count]{}, serials[count]{};
        for (unsigned row = 0; row != 66; ++row) {
            auto* p = native.semantic[row];
            std::memset(p, 0, 0x700);
            NativeField(p, 0, Address(native.vtable));
            NativeField(p, 0x2c, 0x30000000u + row);
            NativeField<std::uint8_t>(p, 0x30, 1);
            NativeField<std::uint8_t>(p, 0x34, 1);
            NativeField(p, 0x48, float(row)); NativeField(p, 0x4c, row == 17 ? 0.0f : float(row + 100));
            NativeField(p, 0x50, float(row + 200)); NativeField(p, 0x54, 0.5f);
            NativeField(p, 0x58, 1.5f); NativeField<std::uint16_t>(p, 0x64, 1000 + row);
            if (row < count) { records[row] = Address(p); serials[row] = 0x30000000u + row; }
        }
        const auto Shadow = [&] {
            const auto actual = CaptureStateDigest(check, state, sources);
            auto bytes = CaptureHotBytes(state);
            if (full) { expected.push_back(actual); expected_hot.push_back(std::move(bytes)); }
            else if (!check.Require(checkpoint < expected.size() && actual == expected[checkpoint] &&
                                    bytes == expected_hot[checkpoint],
                                    "capture delta matches full capture digest and every hot column byte across null/live/busy 1/8/32 partitions")) return false;
            ++checkpoint;
            return true;
        };
        const auto Admit = [&] {
            return QualifyBattleCaptureAdmission(state, records, serials, count);
        };
        const auto Prefix = [&](std::uint32_t dirty = kBattleFieldPose | kBattleFieldLifecycle) {
            PrefixCaptureCall call{state, false, false, variant.pool, dirty};
            if (!variant.busy) { CapturePrefixBusy(&call, 0); return call.completed; }
            ntw_pool_dispatch(Address(variant.pool), Address(reinterpret_cast<void*>(&CapturePrefixBusy)), 1, &call);
            return check.Require(call.entered_busy, "delta prefix lanes run inside a genuinely busy pool") && call.completed;
        };
        const auto Row = [&](unsigned index) { return BattleIdentityFindCurrent(state, serials[index]); };
        const auto Warm = [&] {
            for (unsigned index = 0; index != count; ++index)
                if (records[index] && !CaptureBattleReceiver(state, records[index],
                        kBattleFieldPose | kBattleFieldLifecycle, nullptr)) return false;
            return true;
        };
        if (!Admit() || !Warm() || !Shadow()) return false;
        auto before = QualifyBattleCaptureDeltaCounts();
        if (!Admit() || !Shadow()) return false;
        auto after = QualifyBattleCaptureDeltaCounts();
        if (!full && !check.Require(after.retain_ranges_skipped - before.retain_ranges_skipped == 32 &&
                                   after.retain_ranges_full == before.retain_ranges_full,
                                   "zero identity changes skip all 32 exact ranges without a retention/observation full path")) return false;
        const auto retired = Row(12);
        records[12] = 0;
        before = after;
        if (!Admit() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!check.Require(BattleIdentityFindCurrent(state, serials[12]) == kNoBattleIndex &&
                           !state.Bindings()[retired].record && !state.Hot().active[retired],
                           "one absent identity is retired rather than resurrected from the equal snapshot ranges") ||
            (!full && !check.Require(after.retain_ranges_full - before.retain_ranges_full == 1 &&
                                    after.retain_ranges_skipped - before.retain_ranges_skipped == 31,
                                    "retiring one identity full-captures exactly its two-entry logical range"))) return false;
        if (!Admit() || !check.Require(BattleIdentityFindCurrent(state, serials[12]) == kNoBattleIndex,
                                      "the next equal-range capture cannot resurrect the previously retired identity") || !Shadow()) return false;
        const auto rebound_id = state.Hot().ids[Row(30)];
        records[30] = Address(native.semantic[64]); NativeField(native.semantic[64], 0x2c, serials[30]);
        before = QualifyBattleCaptureDeltaCounts();
        if (!Admit() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!check.Require(state.Bindings()[Row(30)].record == native.semantic[64] &&
                           state.Hot().ids[Row(30)] != rebound_id,
                           "same list slot and serial with a replacement record gets a fresh binding/incarnation") ||
            (!full && !check.Require(after.retain_ranges_full - before.retain_ranges_full == 1 &&
                                    after.retain_ranges_skipped - before.retain_ranges_skipped == 31,
                                    "same-slot record rebinding invalidates exactly its identity range"))) return false;
        records[12] = Address(native.semantic[12]); serials[12] += 0x10000;
        NativeField(native.semantic[12], 0x2c, serials[12]);
        if (!Admit() || !Warm()) return false;
        std::uint32_t words[6]{};
        const auto association_row = Row(4);
        const auto Assoc = [&](bool dirty = false) {
            return QualifyBattleCaptureAssociation(state, association_row, words, dirty);
        };
        if (!Assoc() || !Shadow()) return false;
        before = QualifyBattleCaptureDeltaCounts();
        if (!Assoc() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!full && !check.Require(after.assoc_skips - before.assoc_skips == 1 && after.assoc_full == before.assoc_full,
                                   "unchanged clean association words skip the full row capture")) return false;
        before = after;
        if (!Assoc(true) || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!full && !check.Require(after.assoc_full - before.assoc_full == 1 && after.assoc_skips == before.assoc_skips,
                                   "a dirty association mark forces full capture even when every gathered word is equal")) return false;
        words[0] = Address(&attachment[0]); NativeField(native.semantic[4], 0x18, words[0]);
        before = after;
        if (!Assoc(true) || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!check.Require(state.Bindings()[association_row].attachment == &attachment[0],
                           "a dirty-marked association change publishes its replacement attachment") ||
            (!full && !check.Require(after.assoc_full - before.assoc_full == 1,
                                    "a dirty-marked association change full-captures its row"))) return false;
        words[0] = Address(&attachment[1]); NativeField(native.semantic[4], 0x18, words[0]);
        before = after;
        if (!Assoc() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!check.Require(state.Bindings()[association_row].attachment == &attachment[1],
                           "association word mismatch publishes the new native attachment") ||
            (!full && !check.Require(after.assoc_full - before.assoc_full == 1,
                                    "an unmarked association word mismatch still forces full capture"))) return false;
        if (!state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Collision, 64)) return false;
        for (unsigned index = 0; index != count; ++index) QualifyBattleCaptureMirror(state, Row(index));
        // One distinct row per store domain: an omitted equality operand must
        // miss a row rather than being masked by another changed column.
        NativeField(reinterpret_cast<void*>(records[5]), 0x48, -6.0f);
        NativeField(reinterpret_cast<void*>(records[17]), 0x4c, -0.0f);
        NativeField(reinterpret_cast<void*>(records[49]), 0x50, 549.0f);
        NativeField(reinterpret_cast<void*>(records[6]), 0x54, 3.5f);
        NativeField(reinterpret_cast<void*>(records[7]), 0x58, 4.5f);
        NativeField<std::uint16_t>(reinterpret_cast<void*>(records[8]), 0x64, 5008);
        NativeField<std::uint8_t>(reinterpret_cast<void*>(records[9]), 0x30, 0);
        NativeField<std::uint32_t>(reinterpret_cast<void*>(records[10]), 0x34, 0);
        NativeField<std::uint32_t>(reinterpret_cast<void*>(records[11]), 0xac, 1);
        before = QualifyBattleCaptureDeltaCounts();
        if (!Prefix() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!full && !check.Require(after.patch_mismatch_rows - before.patch_mismatch_rows == 9 &&
                                   after.patch_full_rows == before.patch_full_rows,
                                   "post-mirror changes patch exactly nine single-field rows, including signed-zero and inserted-only changes")) return false;
        if (!state.CommitPhase(BattlePhase::Collision) || !state.BeginPhase(BattlePhase::Preparation, 65)) return false;
        serials[0] += 0x10000; NativeField(native.semantic[0], 0x2c, serials[0]);
        records[1] = Address(native.semantic[65]); NativeField(native.semantic[65], 0x2c, serials[1]);
        if (!Admit() || !state.CommitPhase(BattlePhase::Preparation) ||
            !state.BeginPhase(BattlePhase::Collision, 65)) return false;
        for (unsigned index = 3; index != count; ++index) QualifyBattleCaptureMirror(state, Row(index));
        before = QualifyBattleCaptureDeltaCounts();
        if (!Prefix() || !Shadow()) return false;
        after = QualifyBattleCaptureDeltaCounts();
        if (!full && !check.Require(after.patch_full_rows - before.patch_full_rows == 3 &&
                                   after.patch_mismatch_rows == before.patch_mismatch_rows,
                                   "new identity, rebound record and prior-tick stamp mismatch each use the full prefix path")) return false;
        // Admit a readable header whose coordinates lie on PAGE_NOACCESS, then
        // stamp that exact binding so the refusal is specifically a lane compare.
        std::memset(short_record, 0, 0x40);
        NativeField(short_record, 0, Address(native.vtable)); NativeField(short_record, 0x2c, serials[63]);
        records[63] = Address(short_record);
        if (!Admit()) return false;
        for (unsigned index = 0; index != count; ++index) QualifyBattleCaptureMirror(state, Row(index));
        const std::vector<std::byte> state_before(state_arena.lease.data, state_arena.lease.data + state_arena.lease.bytes);
        const auto sequence = state.PhaseSequence();
        const auto hot_before = CaptureHotBytes(state);
        if (!check.Require(!Prefix(kBattleFieldPose) && !state.InputsSealed() && state.PhaseSequence() == sequence &&
                           !std::memcmp(state_before.data(), state_arena.lease.data, state_arena.lease.bytes) &&
                           hot_before == CaptureHotBytes(state),
                           "PAGE_NOACCESS in an eligible pose compare refuses before any hot/state mutation or seal")) return false;
        if (!check.Require(checkpoint == expected.size(), "every delta variant reaches every full-shadow checkpoint")) return false;
    }
    for (auto value : expected) { digest.U32(static_cast<unsigned>(value)); digest.U32(static_cast<unsigned>(value >> 32)); }
    return check.failures == 0;
}
#endif

unsigned short_brain_calls, short_brain_bad_fp;
void __fastcall ShortRawBrainAction(void* receiver, void*) {
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) ++short_brain_bad_fp;
    ++short_brain_calls;
    NativeField(receiver, 0x3c, 0x12345u);
    NativeField(receiver, 0xd4, 0.25f); NativeField(receiver, 0xd8, -0.5f); NativeField(receiver, 0xdc, 0.75f);
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
bool MovementNeedsFullDifferential(Checks& check, const BattleState& state, BattleIndex row,
                                   const void* record, int expected = -1) {
    bool optimized = true, full = false;
    return check.Require(QualifyBattleMovementNeedsFull(state, row, Address(record), optimized, full) &&
                         optimized == full && (expected < 0 || optimized == (expected != 0)),
                         "NeedsFull cached-source elision matches the full comparer without changing recapture decisions");
}
#endif
bool ShortRawReceiver(Checks& check, Pool& pool, unsigned partitions, CanonicalDigest& digest, unsigned layout) {
    GuardedRawMover native;
    if (!check.Require(native.record != nullptr, "raw mover has exactly F4 readable bytes ending at an inaccessible page")) return false;
    const BattleStateCapacity capacity{1, 1, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    if (!ResetBattleAdapter(adapter_arena.lease, capacity)) return false;
    AdapterResetLifetime adapter_lifetime;
    std::uint32_t vtable[0x78 / 4]{};
    vtable[0x0c / 4] = Address(reinterpret_cast<void*>(&ShortRawBrainAction));
    vtable[0x10 / 4] = 0x7f08f0; vtable[0x74 / 4] = 0x64c780;
    NativeField(native.record, 0, Address(vtable));
    NativeField(native.record, 0x2c, 262175u);
    NativeField<std::uint8_t>(native.record, 0x30, 1); NativeField<std::uint8_t>(native.record, 0xa1, 1);
    NativeField(native.record, 0x48, 2.0f); NativeField(native.record, 0x4c, 3.0f); NativeField(native.record, 0x50, 4.0f);
    NativeField<std::uint16_t>(native.record, 0x64, 0xf123);
    NativeField(native.record, 0x68, 1.0f); NativeField(native.record, 0x6c, 1.0f);
    BattleState state;
    if (!state.Reset(arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state) ||
        !BattleIdentityObserve(state, 262175, native.record, 0, kNoBattleIndex, nullptr) ||
        !BattleIdentityEndCapture(state) ||
        !check.Require(CaptureBattleReceiver(state, Address(native.record), kBattleFieldAll, nullptr),
                       "actual raw receiver capture never reads UnitAgent-only description, unit, artillery or brain-tail fields") ||
        !state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Brain, 1)) return false;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    // A complete raw capture sets adapter extended bookkeeping without granting
    // UnitAgent layout. Unchanged associations/roles need no full recapture.
    if (!MovementNeedsFullDifferential(check, state, 0, native.record, 0)) return false;
    NativeField(native.record, 0x3c, 0x87654321u);
    if (!MovementNeedsFullDifferential(check, state, 0, native.record, 0)) return false;
#endif
    std::uint32_t list[]{Address(native.record)}, manager[0x268 / 4]{};
    manager[0x260 / 4] = 1; manager[0x264 / 4] = Address(list);
    short_brain_calls = short_brain_bad_fp = 0;
    NativeBrainRun run{&state, &pool, partitions, Address(manager)};
    const BattleSchedulePhase brain_phase{1, 0, nullptr, 0, &NativeBrainComplete, &run};
    const BattleScheduleRequest brain_request{&pool.value, partitions, 0x027f, 0, 0x1f80, &brain_phase, 1};
    if (!check.Require(ExecuteBattleSchedule(brain_request).status == BattleScheduleStatus::Completed,
                       "real Brain dispatch preserves an exact-size raw receiver's native callback")) return false;
    check.Require(short_brain_calls == 1 && !short_brain_bad_fp &&
                  NativeValue<unsigned>(native.record, 0x3c) == 0x12345 &&
                  NativeValue<float>(native.record, 0xd4) == 0.25f &&
                  NativeValue<float>(native.record, 0xd8) == -0.5f &&
                  NativeValue<float>(native.record, 0xdc) == 0.75f,
                  "raw native callback preserves its real gameplay/motion writes without UnitAgent overreads");
    if (!state.CommitPhase(BattlePhase::Brain) || !state.BeginPhase(BattlePhase::Movement, 1) ||
        !state.SealPhaseInputs()) return false;
    BattleMovementAdapter movement;
    std::vector<BattleMovementResult> inputs(1), outputs(1);
    BattleMovementRole roles[1]{};
    BattleIndex last[1]{}, order[1]{}, offsets[2]{}, cursors[2]{};
    const BattleMovementRoleStorage role_storage{roles, last, order, offsets, cursors, 1, 1};
    BattleMovementRolePlan role_plan{};
    if (!PrepareBattleMovementRoles(state.PhaseView(), role_storage, role_plan) ||
        !movement.CaptureOccurrence(state, 0, inputs[0])) return false;
    MovementBatch batch{&state, {}, &role_plan, &inputs, &outputs};
    const BattleScheduleRange range{0, 1, &MovementWork, &batch};
    const BattleSchedulePhase movement_phase{1, 0, &range, 1, nullptr, nullptr};
    const BattleScheduleRequest movement_request{&pool.value, partitions, 0x027f, 0, 0x1f80, &movement_phase, 1};
    if (ExecuteBattleSchedule(movement_request).status != BattleScheduleStatus::Completed ||
        !PublishBattleMovementPose(state, outputs[0])) return false;
    check.Require(NativeValue<float>(native.record, 0x48) == 2.25f &&
                  NativeValue<float>(native.record, 0x4c) == 2.5f &&
                  NativeValue<float>(native.record, 0x50) == 4.75f &&
                  state.PhaseView().output.x[0] == 2.25f,
                  "exact-size raw mover reaches actual numerical movement and pose publication, not a safety no-op");
    digest.U32(NativeValue<unsigned>(native.record, 0x3c)); digest.Float(state.PhaseView().output.x[0]);
    digest.Float(state.PhaseView().output.y[0]); digest.Float(state.PhaseView().output.z[0]);
    return check.failures == 0;
}
void* native_action_records[2]{};
unsigned native_action_calls[2]{}, native_action_errors;
bool native_action_fault;
void __fastcall NativeMovementAction(void* receiver, void*) {
    const unsigned serial = NativeValue<std::uint32_t>(receiver, 0x2c);
    const unsigned index = serial == 1 ? 0 : serial == 65537 ? 1 : 2;
    if (index > 1) { ++native_action_errors; return; }
    ++native_action_calls[index];
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) ++native_action_errors;
    if (index == 1 && native_action_fault) {
        SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
        RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 0, nullptr);
    }
    if (index == 0) {
        if (NativeValue<std::uint32_t>(receiver, 0x38) != 0x38112233u ||
            NativeValue<float>(receiver, 0x54) != 5.25f ||
            NativeValue<float>(receiver, 0x80) != 8.5f ||
            NativeValue<float>(receiver, 0xc0) != 12.75f ||
            NativeValue<float>(receiver, 0xd4) != 0.5f) ++native_action_errors;
        NativeField(native_action_records[1], 0xd4, 1.25f);
        NativeField(native_action_records[1], 0x688, 0xabcde123u);
    } else {
        const float displacement = NativeValue<float>(receiver, 0xd4);
        if (displacement != 1.25f || NativeValue<std::uint32_t>(receiver, 0x688) != 0xabcde123u)
            ++native_action_errors;
        NativeField(receiver, 0x48, 10.0f + displacement);
        NativeField(receiver, 0xd4, 2.5f);
    }
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
bool MovementAuthDifferential(Checks& check) {
    std::uint32_t table[0x100 / 4]{};
    std::byte record[0x680]{};
    auto SameNew = [](const BattleMovementAuthQualification& a, const BattleMovementAuthQualification& b) {
        return std::equal(std::begin(a.words), std::end(a.words), std::begin(b.words));
    };
    auto SameOld = [](const BattleMovementAuthQualification& a, const BattleMovementAuthQualification& b) {
        return a.legacy[0] == b.legacy[0] && a.legacy[1] == b.legacy[1];
    };
    for (unsigned row = 0; row != 65; ++row) {
        std::memset(record, 0, sizeof(record));
        NativeField(record, 0, Address(table));
        NativeField<std::uint8_t>(record, 0x30, 1);
        NativeField(record, 0x48, row * 0x9e3779b9u);
        NativeField(record, 0x58, ~row);
        NativeField(record, 0x1fc, row ^ 0x80000000u);
        table[0xec / 4] = row & 1;
        const auto published = QualifyBattleMovementAuth(Address(record));
        auto Verdict = [&](bool expected, const char* description) {
            const auto current = QualifyBattleMovementAuth(Address(record));
            const bool old_accept = SameOld(current, published), new_accept = SameNew(current, published);
            return check.Require(old_accept == new_accept && new_accept == expected, description);
        };
        if (!Verdict(true, "each unchanged row has equivalent legacy and four-lane auth acceptance")) return false;
        for (unsigned offset : {0x48u, 0x58u})
            NativeField(record, offset, NativeValue<std::uint32_t>(record, offset) ^ 0x80000000u);
        // These are bit 63 of two legacy 8-byte chunks. Odd 64-bit
        // multipliers preserve each flip until the second cancels it: a known
        // legacy collision, not an acceptance-equivalence corpus member.
        const auto adversarial = QualifyBattleMovementAuth(Address(record));
        if (!check.Require(SameOld(adversarial, published) && !SameNew(adversarial, published),
                           "new auth rejects the paired-sign mutation that collides in both legacy accumulators")) return false;
        for (unsigned offset : {0x48u, 0x58u})
            NativeField(record, offset, NativeValue<std::uint32_t>(record, offset) ^ 0x80000000u);
        record[0x1ff] ^= std::byte{0x80};
        if (!Verdict(false, "auth includes the final source byte at the active readset boundary")) return false;
        record[0x1ff] ^= std::byte{0x80};
        record[0x98] ^= std::byte{0x80};
        if (!Verdict(true, "excluded native motion word does not spuriously refuse either auth")) return false;
        NativeField<std::uint8_t>(record, 0x30, 0);
        if (!Verdict(false, "active-to-inactive readset length change refuses both hashes")) return false;
        const auto inactive = QualifyBattleMovementAuth(Address(record));
        record[0x1ff] ^= std::byte{0x80};
        const auto changed_inactive = QualifyBattleMovementAuth(Address(record));
        if (!check.Require(SameOld(inactive, changed_inactive) && SameNew(inactive, changed_inactive) &&
                           !SameNew(inactive, QualifyBattleMovementAuth(0)),
                           "inactive readset ignores dead body bytes but remains distinct from the null record")) return false;
    }
    return true;
}
#endif
bool NativeMovementActions(Checks& check, Pool& pool, unsigned partitions,
                           CanonicalDigest& digest, unsigned layout, unsigned fault = 0) {
    const BattleStateCapacity capacity{2, 2, 0, 0, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    Arena movement_arena(BattleMovement::StorageRequirement(capacity), layout + 2);
    if (!ResetBattleAdapter(adapter_arena.lease, capacity)) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state; BattleMovement movement; NativeRecords native(2, layout);
    native.vtable[4] = Address(reinterpret_cast<void*>(&NativeMovementAction));
    for (unsigned row = 0; row != 2; ++row) {
        std::memset(native.semantic[row], 0, 0x700);
        native.Serial(row, row ? 65537 : 1);
        NativeField(native.semantic[row], 0, Address(native.vtable));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
        NativeField(native.semantic[row], 0xac, 1u);
        NativeField(native.semantic[row], 0x48, static_cast<float>(row));
        NativeField(native.semantic[row], 0x38, 0x38112233u);
        NativeField(native.semantic[row], 0x54, 5.25f);
        NativeField(native.semantic[row], 0x80, 8.5f);
        NativeField(native.semantic[row], 0xc0, 12.75f);
        NativeField(native.semantic[row], 0xd4, 0.5f);
        native_action_records[row] = native.semantic[row];
    }
    if (!state.Reset(state_arena.lease, capacity) || !movement.Reset(movement_arena.lease, capacity) ||
        !state.BeginPhase(BattlePhase::Preparation, 1) || !BattleIdentityBeginCapture(state) ||
        !BattleIdentityFinishRetention(state) ||
        !BattleIdentityObserve(state, 1, native.semantic[0], 0, kNoBattleIndex, nullptr) ||
        !BattleIdentityObserve(state, 65537, native.semantic[1], 1, kNoBattleIndex, nullptr) ||
        !BattleIdentityEndCapture(state)) return false;
    for (unsigned row = 0; row != 2; ++row)
        if (!CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr)) return false;
    if (!state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Movement, 1)) return false;
    native_action_calls[0] = native_action_calls[1] = native_action_errors = 0;
    native_action_fault = fault == 2;
    const auto caller_cw = ControlWord(); const auto caller_csr = _mm_getcsr();
    std::uint32_t list[2]{Address(native.semantic[0]), Address(native.semantic[1])};
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!MovementAuthDifferential(check)) return false;
#endif
    std::uint32_t manager[0x268 / 4]{};
    manager[0x260 / 4] = 2; manager[0x264 / 4] = Address(list);
    if (fault) {
        const std::vector<std::byte> first_before(static_cast<std::byte*>(native.semantic[0]),
                                                static_cast<std::byte*>(native.semantic[0]) + 0x700);
        const std::vector<std::byte> second_before(static_cast<std::byte*>(native.semantic[1]),
                                                 static_cast<std::byte*>(native.semantic[1]) + 0x700);
        void* unreadable = fault == 1 ?
            VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS) : nullptr;
        if (fault == 1 && !check.Require(unreadable != nullptr, "movement gather fault fixture owns an unreadable native row"))
            return false;
        if (fault == 1) list[1] = Address(unreadable);
        const bool ran = movement.Run(state, &pool.value, partitions, Address(manager));
        list[1] = Address(native.semantic[1]);
        if (unreadable) VirtualFree(unreadable, 0, MEM_RELEASE);
        const auto counts = BattleMovementAdapter{}.MovementCommitCounts();
        check.Require(!ran && !movement.Completed() && !state.InputsSealed() &&
                      ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                      "a movement fault is explicit and restores caller FP without a serial fallback");
        if (fault == 1) {
            check.Require(!native_action_calls[0] && !native_action_calls[1] &&
                          movement.CompletedOccurrences() == 0 && counts.lane_committed == 0 &&
                          counts.owner_exact == 0 && counts.refused == 0 && counts.fence_redo == 0 &&
                          !std::memcmp(first_before.data(), native.semantic[0], first_before.size()) &&
                          !std::memcmp(second_before.data(), native.semantic[1], second_before.size()),
                          "joined native-word gather refuses an unreadable later row before any earlier native mutation");
        } else {
            check.Require(!native_action_errors && native_action_calls[0] == 1 && native_action_calls[1] == 1 &&
                          movement.CompletedOccurrences() == 1 && counts.lane_committed == 0 &&
                          counts.owner_exact == 1 && counts.refused == 2 &&
                          !std::memcmp(first_before.data(), native.semantic[0], first_before.size()) &&
                          NativeValue<float>(native.semantic[1], 0x48) == 1.0f &&
                          NativeValue<float>(native.semantic[1], 0xd4) == 1.25f &&
                          NativeValue<unsigned>(native.semantic[1], 0x688) == 0xabcde123u,
                          "mid-owner-replay failure retains the committed prefix and both counted lane refusals, never a hidden fallback");
        }
        check.Require(!movement.Run(state, &pool.value, partitions, Address(manager)) &&
                      native_action_calls[0] == (fault == 1 ? 0u : 1u) &&
                      native_action_calls[1] == (fault == 1 ? 0u : 1u),
                      "a failed movement sweep cannot retry and duplicate already committed native effects");
        const auto after_retry = BattleMovementAdapter{}.MovementCommitCounts();
        check.Require(after_retry.refused == counts.refused && after_retry.owner_exact == counts.owner_exact &&
                      after_retry.lane_committed == counts.lane_committed && after_retry.fence_redo == counts.fence_redo,
                      "refusal and committed-prefix counters remain visible after a rejected retry");
        digest.U32(fault); digest.U32(movement.CompletedOccurrences());
        digest.U32(static_cast<unsigned>(counts.refused)); digest.U32(static_cast<unsigned>(counts.owner_exact));
        native_action_fault = false;
        return check.failures == 0;
    }
    if (!check.Require(movement.Run(state, &pool.value, partitions, Address(manager)) && movement.Completed() &&
                  movement.CompletedOccurrences() == 2, "actual live-cursor movement executes unfamiliar native actions in source order")) return false;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    const auto auth = QualifyBattleMovementAuthCounts();
    if (!check.Require(!auth.diverged && auth.compared == auth.accepted + auth.refused,
                       "joined lane/owner auth qualification counts every accept or refuse with no verdict divergence")) return false;
#endif
    if (!check.Require(!state.InputsSealed() && state.CommitPhase(BattlePhase::Movement),
                       "completed native movement publishes before its owner commits the phase exactly once")) return false;
    const auto output = state.Hot();
    check.Require(!native_action_errors && native_action_calls[0] == 1 && native_action_calls[1] == 1 &&
                  NativeValue<std::uint32_t>(native.semantic[0], 0x38) == 0x38112233u &&
                  NativeValue<float>(native.semantic[0], 0x54) == 5.25f &&
                  NativeValue<float>(native.semantic[0], 0x80) == 8.5f &&
                  NativeValue<float>(native.semantic[0], 0xc0) == 12.75f &&
                  NativeValue<float>(native.semantic[0], 0xd4) == 0.5f,
                  "unknown movement capability runs its real vf+10 without generic mover bookkeeping or receiver corruption");
    check.Require(output.x[1] == 11.25f && output.dx[1] == 2.5f &&
                  NativeValue<float>(native.semantic[1], 0x48) == 11.25f &&
                  NativeValue<float>(native.semantic[1], 0xd4) == 2.5f &&
                  ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                  "a mutating action frontier recaptures later native D4/688 effects and restores canonical/caller FP");
    digest.Float(output.x[1]); digest.Float(output.dx[1]);
    return check.failures == 0;
}
std::uint32_t* owned_brain_list;
std::uint32_t* owned_brain_manager;
void* owned_brain_first;
void* owned_brain_replacement;
unsigned owned_brain_mode, owned_brain_calls[3];
std::uint32_t* owned_brain_formation;
std::uint32_t* owned_brain_unit;
std::uint32_t owned_brain_related;
unsigned owned_brain_commands[3], owned_brain_command_count;
unsigned owned_brain_fp_bad = 0, owned_brain_leaf_calls = 0, owned_brain_fp_reentries = 0;
bool owned_brain_fp_dirty = false;
void DirtyBrainNativeFp() {
    // Leave a masked x87 invalid flag without changing stack depth, plus SSE
    // status/control dirt. The next native entry must see neither.
    __asm { fldz }
    __asm { fldz }
    __asm { fdivp st(1), st(0) }
    __asm { fstp st(0) }
    SetControlWord(0x0e7f); _mm_setcsr(0x7fa1);
    owned_brain_fp_dirty = true;
}
void ObserveBrainNativeFp() {
    unsigned short status;
    __asm { fnstsw status }
    owned_brain_fp_bad += ControlWord() != 0x027f || _mm_getcsr() != 0x1f80 || (status & 0x3fu) != 0;
    owned_brain_fp_reentries += owned_brain_fp_dirty;
    owned_brain_fp_dirty = false;
}
std::uint32_t __fastcall OwnedBrainRelated(void*, void*) { ObserveBrainNativeFp(); return owned_brain_related; }
std::uint32_t __fastcall OwnedBrainKind(void*, void*) { ObserveBrainNativeFp(); return 5; }
std::uint8_t __fastcall OwnedBrainCommand(void* receiver, void*) {
    ObserveBrainNativeFp();
    const unsigned command = NativeValue<unsigned>(receiver, 4);
    if (owned_brain_command_count < 3) owned_brain_commands[owned_brain_command_count] = command;
    ++owned_brain_command_count;
    return command == 2;
}
std::uint8_t __fastcall OwnedBrainQuiet(void*, void*) {
    ObserveBrainNativeFp(); ++owned_brain_leaf_calls; DirtyBrainNativeFp(); return 0;
}
void* __fastcall OwnedBrainIdentity(void* receiver, void*) {
    ObserveBrainNativeFp(); ++owned_brain_leaf_calls; DirtyBrainNativeFp(); return receiver;
}
void __fastcall OwnedBrainEngaged(void*, void*, std::uint8_t* engaged) { ObserveBrainNativeFp(); *engaged = 0; }
void __fastcall OwnedBrainContinue(void* receiver, void*) {
    ObserveBrainNativeFp();
    const unsigned index = receiver == owned_brain_first ? 0 : receiver == owned_brain_replacement ? 2 : 1;
    ++owned_brain_calls[index];
    if (owned_brain_mode == 1 && receiver == owned_brain_first) owned_brain_manager[0x260 / 4] = 1;
    if (owned_brain_mode == 2 && receiver == owned_brain_first)
        owned_brain_list[1] = Address(owned_brain_replacement);
    if (owned_brain_mode == 3 && receiver == owned_brain_first)
        owned_brain_formation[0x460 / 4] = owned_brain_calls[0] == 1 ? 2 : 1;
    if (owned_brain_mode == 4 && index == 1) owned_brain_unit[0xadc / 4] = 0;
    if (owned_brain_mode == 5 && index == 0) NativeField(receiver, 0x2c, 99u);
    if (owned_brain_mode == 6 && index == 1) NativeField(receiver, 0x2c, 1u);
    DirtyBrainNativeFp();
}
bool RunOwnedBrainMutationCase(Checks& check, ntw_pool* pool, unsigned partitions, unsigned layout,
                               std::uint32_t image_base, unsigned mode, CanonicalDigest& digest) {
    const BattleStateCapacity capacity{3, 3, mode >= 3 ? 2u : 0u, mode >= 3 ? 1u : 0u, mode >= 3 ? 1u : 0u};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    if (!ResetBattleAdapter(adapter_arena.lease, capacity)) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state; NativeRecords native(3, layout);
    std::vector<std::uint32_t> vtable(0x1ac / 4 + 1);
    vtable[0x0c / 4] = kntwr_brain_hot_step::Entry();
    vtable[0xe8 / 4] = vtable[0xec / 4] = vtable[0xf0 / 4] =
        Address(reinterpret_cast<void*>(&OwnedBrainQuiet));
    vtable[0x108 / 4] = Address(reinterpret_cast<void*>(&OwnedBrainContinue));
    vtable[0x1a8 / 4] = Address(reinterpret_cast<void*>(&OwnedBrainEngaged));
    std::uint32_t unit[0xae0 / 4]{}, formation[0x464 / 4]{};
    std::uint32_t root[3]{}, model[0xb4 / 4]{}, mode_manager[6]{};
    root[2] = Address(model); // Armed P7 follows every soldier's model +0x50 LCG.
    std::uint32_t related_table[0x1b4 / 4]{}, related[1]{Address(related_table)};
    std::uint32_t command_table[4]{}, commands[2][2]{};
    if (mode >= 3) {
        model[0xb0 / 4] = Address(mode_manager); mode_manager[0x14 / 4] = 2;
        unit[0xadc / 4] = Address(formation); formation[0x460 / 4] = mode == 3 ? 1 : 2;
        related_table[0x1b0 / 4] = Address(reinterpret_cast<void*>(&OwnedBrainKind));
        command_table[0x0c / 4] = Address(reinterpret_cast<void*>(&OwnedBrainCommand));
        for (unsigned command = 1; command != 3; ++command) {
            commands[command - 1][0] = Address(command_table); commands[command - 1][1] = command;
            formation[(0x418 + command * 8) / 4] = Address(commands[command - 1]);
        }
        vtable[0xa8 / 4] = Address(reinterpret_cast<void*>(&OwnedBrainRelated));
        owned_brain_related = Address(related); owned_brain_formation = formation; owned_brain_unit = unit;
        owned_brain_command_count = 0;
    }
    for (unsigned row = 0; row != 3; ++row) {
        std::memset(native.semantic[row], 0, 0x700);
        native.Serial(row, mode == 2 ? 1 : row + 1);
        NativeField(native.semantic[row], 0, Address(vtable.data()));
        NativeField(native.semantic[row], 0x28, Address(root));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
        NativeField<std::uint8_t>(native.semantic[row], 0x37a, 1);
        NativeField(native.semantic[row], 0x628, 1u);
        if (mode >= 3) {
            NativeField(native.semantic[row], 0x1f0, Address(unit));
            NativeField<std::uint8_t>(native.semantic[row], 0x61c, 0x7f);
        }
    }
    if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state) ||
        !BattleIdentityEndCapture(state) || !state.CommitPhase(BattlePhase::Preparation) ||
        !state.BeginPhase(BattlePhase::Brain, 1)) return false;
    std::uint32_t list[3]{Address(native.semantic[0]), Address(native.semantic[1]), Address(native.semantic[0])};
    std::uint32_t manager[0x268 / 4]{};
    manager[0x260 / 4] = mode == 3 ? 3 : 2; manager[0x264 / 4] = Address(list);
    owned_brain_list = list; owned_brain_manager = manager; owned_brain_first = native.semantic[0];
    owned_brain_replacement = native.semantic[2]; owned_brain_mode = mode;
    owned_brain_calls[0] = owned_brain_calls[1] = owned_brain_calls[2] = 0;
    if (mode == 4) {
        BattleIndex row;
        if (!CaptureBattleReceiver(state, Address(native.semantic[1]), kBattleFieldAssociation, &row) ||
            !state.MarkOwned(row, kBattleFieldAssociation)) return false;
    }
    const auto caller_cw = ControlWord(); const auto caller_csr = _mm_getcsr();
    const bool completed = RunBattleBrain(state, image_base, pool, partitions, Address(manager));
    if (mode == 5) {
        check.Require(!completed && owned_brain_calls[0] == 1 && !owned_brain_calls[1] &&
                      !owned_brain_calls[2] && !owned_brain_command_count &&
                      NativeValue<unsigned>(native.semantic[0], 0x2c) == 99 &&
                      NativeValue<std::uint8_t>(native.semantic[0], 0x61c) == 0x7f &&
                      NativeValue<std::uint8_t>(native.semantic[1], 0x61c) == 0x7f &&
                      !state.InputsSealed() && ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                      "native Continue serial churn refuses before later stages or later receivers without hiding the callback's write");
        digest.U32(completed); digest.U32(owned_brain_calls[0]);
        digest.U32(owned_brain_command_count); digest.U32(NativeValue<unsigned>(native.semantic[0], 0x2c));
        return check.failures == 0;
    }
    if (mode == 6) {
        check.Require(!completed && owned_brain_calls[0] == 1 && owned_brain_calls[1] == 1 &&
                      !owned_brain_calls[2] && owned_brain_command_count == 1 &&
                      owned_brain_commands[0] == 2 &&
                      NativeValue<unsigned>(native.semantic[1], 0x2c) == 1 &&
                      NativeValue<std::uint8_t>(native.semantic[0], 0x61c) == 1 &&
                      NativeValue<std::uint8_t>(native.semantic[1], 0x61c) == 0x7f &&
                      !state.InputsSealed() && ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                      "serial-only StillCurrent refuses native mid-occurrence reuse of an already-admitted serial without replaying prior effects");
        digest.U32(completed); digest.U32(owned_brain_calls[1]);
        digest.U32(owned_brain_command_count); digest.U32(NativeValue<unsigned>(native.semantic[1], 0x2c));
        return check.failures == 0;
    }
    if (mode == 4) {
        check.Require(!completed && owned_brain_calls[0] == 1 && owned_brain_calls[1] == 1 &&
                      owned_brain_command_count == 1 && owned_brain_commands[0] == 2 &&
                      NativeValue<std::uint8_t>(native.semantic[0], 0x61c) == 1 &&
                      NativeValue<std::uint8_t>(native.semantic[1], 0x61c) == 0x7f &&
                      NativeValue<unsigned>(native.semantic[1], 0x3c) == 0x10000 &&
                      !state.InputsSealed() && ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                      "the later native End observes the formation lost during Continue and fails after the earlier command already took effect");
        digest.U32(completed); digest.U32(owned_brain_command_count);
        digest.U32(owned_brain_commands[0]);
        digest.U32(NativeValue<std::uint8_t>(native.semantic[0], 0x61c));
        digest.U32(NativeValue<std::uint8_t>(native.semantic[1], 0x61c));
        digest.U32(NativeValue<unsigned>(native.semantic[1], 0x3c));
        return check.failures == 0;
    }
    if (!check.Require(completed,
                       "actual owned Brain list mutation completes through Begin/Continue/End frontiers")) return false;
    if (mode == 1)
        check.Require(owned_brain_calls[0] == 1 && owned_brain_calls[1] == 0,
                      "a first owned Continue shrink stops the live cursor before the removed second entry");
    else if (mode == 3) {
        check.Require(owned_brain_calls[0] == 2 && owned_brain_calls[1] == 1 &&
                      owned_brain_command_count == 3 &&
                      owned_brain_commands[0] == 2 && owned_brain_commands[1] == 2 && owned_brain_commands[2] == 1 &&
                      NativeValue<std::uint8_t>(native.semantic[0], 0x61c) == 0 &&
                      NativeValue<std::uint8_t>(native.semantic[1], 0x61c) == 1,
                      "each real Brain End consumes the command refreshed after Continue, including a repeated member action and a later change of the shared formation");
    } else {
        const BattleIndex rebound = BattleIdentityFindCurrent(state, 1);
        check.Require(owned_brain_calls[0] == 1 && owned_brain_calls[1] == 0 &&
                      owned_brain_calls[2] == 1 &&
                      rebound != kNoBattleIndex && state.Bindings()[rebound].record == native.semantic[2],
                      "same-serial replacement drains the pending old row, never executes the displaced record, and captures replacement once");
    }
    check.Require(ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                  "owned native Continue callbacks cannot contaminate later Brain work or caller FP");
    digest.U32(owned_brain_calls[0]); digest.U32(owned_brain_calls[1]); digest.U32(owned_brain_calls[2]);
    for (unsigned row = 0; row != 3; ++row) {
        digest.U32(NativeValue<unsigned>(native.semantic[row], 0x3c));
        digest.U32(NativeValue<std::uint16_t>(native.semantic[row], 0x64));
        digest.Float(NativeValue<float>(native.semantic[row], 0xd4));
        digest.Float(NativeValue<float>(native.semantic[row], 0xd8));
        digest.Float(NativeValue<float>(native.semantic[row], 0xdc));
        if (mode >= 3) digest.U32(NativeValue<std::uint8_t>(native.semantic[row], 0x61c));
    }
    if (mode >= 3) {
        digest.U32(owned_brain_command_count);
        for (unsigned command = 0; command != owned_brain_command_count; ++command)
            digest.U32(owned_brain_commands[command]);
    }
    return check.failures == 0;
}
bool RunOwnedBrainTargetCase(Checks& check, ntw_pool* pool, unsigned partitions, unsigned layout,
                                std::uint32_t image_base, CanonicalDigest& digest, bool direct_thunk = false,
                                bool stock_leaves = true) {
    const BattleStateCapacity capacity{2, 2, 0, 0, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    if (!ResetBattleAdapter(adapter_arena.lease, capacity)) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state; NativeRecords native(2, layout); std::byte target[2][0x100]{};
    std::uint32_t root[3]{}, model[0xb4 / 4]{};
    root[2] = Address(model);
    std::vector<std::uint32_t> vtable(0x10c / 4);
    vtable[0x0c / 4] = direct_thunk ? image_base + 0x2f50f0 : kntwr_brain_hot_step::Entry();
    vtable[0xe8 / 4] = vtable[0xec / 4] = vtable[0xf0 / 4] =
        stock_leaves ? image_base + 0x62cb0 : Address(reinterpret_cast<void*>(&OwnedBrainQuiet));
    vtable[0x108 / 4] = stock_leaves ? image_base + 0x470b0 : Address(reinterpret_cast<void*>(&OwnedBrainIdentity));
    for (unsigned row = 0; row != 2; ++row) {
        std::memset(native.semantic[row], 0, 0x700); native.Serial(row, row + 11);
        NativeField(native.semantic[row], 0, Address(vtable.data()));
        NativeField(native.semantic[row], 0x28, Address(root));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
        NativeField<std::uint8_t>(native.semantic[row], 0x5ee, 1);
        NativeField(native.semantic[row], 0x5b8, Address(target[row]));
        NativeField<std::uint8_t>(target[row], 0x34, 1);
        NativeField(target[row], 0x48, static_cast<float>(row + 1));
        NativeField(target[row], 0x50, static_cast<float>(row + 2));
        NativeField<std::uint16_t>(target[row], 0x64, static_cast<std::uint16_t>(row * 4096));
        NativeField<std::uint32_t>(target[row], 0x2c, 101 + row);
    }
    if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state) ||
        !BattleIdentityEndCapture(state) || !state.CommitPhase(BattlePhase::Preparation) ||
        !state.BeginPhase(BattlePhase::Brain, 1)) return false;
    std::uint32_t list[2]{Address(native.semantic[0]), Address(native.semantic[1])};
    std::uint32_t manager[0x268 / 4]{};
    manager[0x260 / 4] = 2; manager[0x264 / 4] = Address(list);
    FPGuard caller_fp;
    SetControlWord(0x0a7f); _mm_setcsr(0x5fa1);
    const auto caller_cw = ControlWord(); const auto caller_csr = _mm_getcsr();
    const auto reentries = owned_brain_fp_reentries;
    if (!RunBattleBrain(state, image_base, pool, partitions, Address(manager))) return false;
    check.Require(ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                  "leaf-elided and real-call Brain paths restore the exact caller FP controls");
    if (!stock_leaves)
        check.Require(owned_brain_fp_reentries - reentries >= 2,
                      "two adjacent real native leaf calls cannot inherit the first callback's deferred FP dirt");
    check.Require(NativeValue<unsigned>(native.semantic[0], 0x3c) == 101 &&
                  NativeValue<unsigned>(native.semantic[1], 0x3c) == 102,
                  "both native receivers publish meaningful target selection through the fused ordered Brain pass");
    for (unsigned row = 0; row != 2; ++row) {
        digest.U32(NativeValue<unsigned>(native.semantic[row], 0x3c));
        digest.U32(NativeValue<std::uint16_t>(native.semantic[row], 0x64));
        digest.Float(NativeValue<float>(native.semantic[row], 0xd4));
        digest.Float(NativeValue<float>(native.semantic[row], 0xd8));
        digest.Float(NativeValue<float>(native.semantic[row], 0xdc));
    }
    return check.failures == 0;
}
bool OwnedBrainLeafDifferential(Checks& check, ntw_pool* pool, unsigned partitions,
                               unsigned layout, unsigned image, CanonicalDigest& digest) {
    std::uint64_t expected = 0;
    for (unsigned thunk = 0; thunk != 2; ++thunk) for (unsigned stock = 0; stock != 2; ++stock) {
        CanonicalDigest actual;
        const auto calls = owned_brain_leaf_calls;
        if (!RunOwnedBrainTargetCase(check, pool, partitions, layout + thunk + stock,
                                    image, actual, thunk != 0, stock != 0)) return false;
        if (!stock) check.Require(owned_brain_leaf_calls > calls,
                                 "non-stock leaf addresses still execute genuine virtual native callbacks");
        if (!thunk && !stock) expected = actual.value;
        check.Require(actual.value == expected,
                      "authenticated stock leaf elision and foreign real-call leaves publish identical target/heading/motion bits");
    }
    digest.U32(static_cast<std::uint32_t>(expected)); digest.U32(static_cast<std::uint32_t>(expected >> 32));
    return check.failures == 0;
}
struct NativeFatigueCallbacks {
    Checks* check;
    unsigned mode, node_calls = 0, stat_calls = 0, table_calls = 0, writer_calls = 0, original_calls = 0, bad = 0;
    unsigned dirty_entries = 0;
    bool fp_dirty = false;
    unsigned log[16]{}, log_count = 0;
    void* receiver;
    void* root[2];
    void* unit[2];
    void* stat[3];
    void* controller;
    void* table;
    void* target[2];
};
NativeFatigueCallbacks* native_fatigue_callbacks = nullptr;
void DirtyFatigueFp() {
    __asm { fldz }
    __asm { fldz }
    __asm { fdivp st(1), st(0) }
    __asm { fstp st(0) }
    SetControlWord(0x0e7f); _mm_setcsr(0x7fa1);
    native_fatigue_callbacks->fp_dirty = true;
}
void FatigueCallbackBoundary(unsigned code) {
    auto& call = *native_fatigue_callbacks;
    unsigned short status;
    __asm { fnstsw status }
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80 || (status & 0x3fu)) ++call.bad;
    call.dirty_entries += call.fp_dirty;
    if (call.log_count < sizeof(call.log) / sizeof(call.log[0])) call.log[call.log_count++] = code;
    else ++call.bad;
    // Dirty native returns leave deferred status/control debt for the next
    // actual loader, even when integer-only owned fatigue work intervenes.
    DirtyFatigueFp();
}
void __fastcall ForbiddenNativeFatigue(void*, void*) {
    auto& call = *native_fatigue_callbacks;
    ++call.original_calls;
    call.check->Require(false, "owned fatigue never executes the original 670F40 numeric body");
}
std::uint8_t __fastcall OrderedFatiguePredicate(void* node, void*) {
    auto& call = *native_fatigue_callbacks;
    const unsigned occurrence = call.node_calls++;
    FatigueCallbackBoundary(0x10 + occurrence);
    if (node != static_cast<std::byte*>(call.receiver) + 0x22c) ++call.bad;
    if (!occurrence) {
        NativeField(call.receiver, 0x28, Address(call.root[1]));
        NativeField(call.receiver, 0x514, Address(call.stat[1]));
        NativeField<std::uint32_t>(call.receiver, 0x1b8, 1);
        NativeField<std::int32_t>(call.receiver, 0x370, 80);
    } else {
        if (occurrence != 1 || NativeValue<std::int32_t>(call.receiver, 0x370) != 7 ||
            NativeValue<std::uint32_t>(call.receiver, 0x5b8) != Address(call.target[1])) ++call.bad;
        // InitialStep genuinely rewrites activity before this second predicate.
        NativeField<std::uint32_t>(call.receiver, 0x1b8, 20);
    }
    return 0;
}
std::uint32_t __fastcall OrderedFatigueStat(std::uint32_t receiver, void*) {
    auto& call = *native_fatigue_callbacks;
    const unsigned occurrence = call.stat_calls++;
    FatigueCallbackBoundary(0x20 + occurrence);
    auto* database = reinterpret_cast<void*>(receiver);
    if (call.mode == 2) {
        if (occurrence == 0) {
            // Model a genuine loader endpoint populating/changing native cache state.
            NativeField(database, 0x6c0, Address(call.stat[1]));
            NativeField(call.receiver, 0x514, Address(call.stat[2]));
            NativeField<std::uint8_t>(call.receiver, 0x118, 1);
            NativeField<std::uint8_t>(call.receiver, 0x110, 1);
            NativeField(call.receiver, 0x1a0, 20.0f);
            NativeField<std::int32_t>(call.receiver, 0x370, 110);
            return Address(call.stat[0]);
        }
        if (occurrence != 1) ++call.bad;
        NativeField<std::int32_t>(call.controller, 0x2c, 5);
        NativeField<std::int32_t>(call.controller, 0x30, 6);
        NativeField<std::int32_t>(call.receiver, 0x370, 180);
        NativeField<std::uint32_t>(call.receiver, 0x374, 1);
    }
    return NativeValue<std::uint32_t>(database, 0x6c0);
}
std::uint32_t __fastcall OrderedFatigueTable(std::uint32_t receiver, void*) {
    auto& call = *native_fatigue_callbacks;
    const unsigned occurrence = call.table_calls++;
    FatigueCallbackBoundary(0x30 + occurrence);
    NativeField(reinterpret_cast<void*>(receiver), 0x2c0, Address(call.table));
    if (call.mode == 2 && occurrence == 0) {
        // These writes must not retroactively change the already-captured controller.
        NativeField<std::int32_t>(call.controller, 0x2c, 100);
        NativeField<std::int32_t>(call.controller, 0x30, 200);
        NativeField(call.receiver, 0x1f0, Address(call.unit[1]));
        NativeField(call.receiver, 0x514, Address(call.stat[2]));
        NativeField<std::int32_t>(call.receiver, 0x370, 150);
        NativeField<std::uint32_t>(call.receiver, 0x374, 1);
        NativeField(call.receiver, 0x5b8, Address(call.target[0]));
    }
    return Address(call.table);
}
void __fastcall OrderedFatigueWriter(void* receiver, void*) {
    auto& call = *native_fatigue_callbacks;
    ++call.writer_calls;
    FatigueCallbackBoundary(0x40);
    if (NativeValue<std::int32_t>(call.receiver, 0x370) != 242 ||
        NativeValue<std::uint32_t>(call.receiver, 0x374) != 2 ||
        NativeValue<std::uint32_t>(call.receiver, 0x3c) != 202) ++call.bad;
    NativeField(call.receiver, 0x28, Address(call.root[0]));
    NativeField(call.receiver, 0x1f0, Address(call.unit[0]));
    NativeField(call.receiver, 0x514, Address(call.stat[0]));
    NativeField<std::uint8_t>(call.receiver, 0x118, 0);
    NativeField<std::int32_t>(call.receiver, 0x370, 7);
    NativeField<std::uint32_t>(call.receiver, 0x374, 0);
    NativeField<std::int32_t>(call.controller, 0x2c, 2);
    NativeField<std::int32_t>(call.controller, 0x30, 3);
    NativeField(call.receiver, 0x5b8, Address(call.target[1]));
    NativeField<std::uint32_t>(receiver, 0x3c, 0x12345678);
}
bool RunOwnedFatigueCase(Checks& check, ntw_pool* pool, unsigned partitions, unsigned layout,
                         std::uint32_t image_base, unsigned mode, CanonicalDigest& digest) {
    namespace fatigue = kntwr_unit_fatigue;
    FPGuard restore;
    const BattleStateCapacity capacity{4, 6, 16, 2, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    if (!check.Require(ResetBattleAdapter(adapter_arena.lease, capacity),
                       "fatigue fixture admits its real adapter lease")) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state; NativeRecords native(4, layout);
    std::vector<std::uint32_t> root[2]{std::vector<std::uint32_t>(0x28050 / 4), std::vector<std::uint32_t>(0x28050 / 4)};
    std::uint32_t model[2][0xb4 / 4]{}, manager[2][0x268 / 4]{}, holder[2][0x14 / 4]{};
    std::uint32_t database[2][0x6c4 / 4]{}, controller[2][0x34 / 4]{}, environment[2][0x14 / 4]{};
    std::uint32_t selected[2][2]{}, unit[2][0xd50 / 4]{}, experience[0x14 / 4]{};
    std::uint32_t rows[2][0x24 / 4]{}, row_pointers[2]{Address(rows[0]), Address(rows[1])};
    std::int32_t stat[3][0xc10 / 4]{};
    std::byte target[4][0x100]{};
    std::uint32_t predicate[2][0x24 / 4]{};
    std::vector<std::uint32_t> vtable(0x10c / 4);
    vtable[0x0c / 4] = kntwr_brain_hot_step::Entry();
    vtable[0xe8 / 4] = vtable[0xec / 4] = vtable[0xf0 / 4] = image_base + 0x62cb0;
    vtable[0x108 / 4] = image_base + 0x270f40;
    predicate[0][0x20 / 4] = image_base + 0x62cb0;
    predicate[1][0x20 / 4] = image_base + 0x47880;
    for (unsigned plane = 0; plane != 2; ++plane) {
        root[plane][8 / 4] = Address(model[plane]);
        root[plane][0x2804c / 4] = Address(holder[plane]);
        model[plane][0] = Address(root[plane].data()); model[plane][0xb0 / 4] = Address(manager[plane]);
        manager[plane][0] = Address(root[plane].data()); manager[plane][8 / 4] = Address(model[plane]);
        manager[plane][0x198 / 4] = Address(controller[plane]);
        holder[plane][0x10 / 4] = Address(database[plane]);
        database[plane][0x6c0 / 4] = mode == 2 ? 0 : Address(stat[0]);
        database[plane][0x2c0 / 4] = mode == 2 ? 0 : Address(experience);
        controller[plane][0x10 / 4] = Address(selected[plane]);
        selected[plane][0] = Address(environment[plane]);
        environment[plane][0x10 / 4] = plane;
        NativeField<std::int32_t>(controller[plane], 0x2c, plane ? 1000 : 2);
        NativeField<std::int32_t>(controller[plane], 0x30, plane ? 2000 : 3);
        unit[plane][0x14 / 4] = Address(root[mode == 2 ? plane : 0].data());
        NativeField<std::uint8_t>(unit[plane], 0xd48, static_cast<std::uint8_t>(plane));
    }
    NativeField<std::uint8_t>(unit[1], 0x18e, 1);
    NativeField<std::uint8_t>(unit[1], 0x18f, 1);
    experience[0xc / 4] = 2; experience[0x10 / 4] = Address(row_pointers);
    rows[0][0x20 / 4] = 5; rows[1][0x20 / 4] = mode == 2 ? 17 : 11;
    for (auto& record : stat) {
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::E10] + 0x5c, 20);
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::E3D0] + 0x5c, -10);
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::E6D0] + 0x5c, 4);
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::EEnv0] + 0x5c, 7);
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::EEnv1] + 0x5c, 13);
        for (auto entry : {fatigue::EMulFast, fatigue::EMulMed, fatigue::EMulSlow})
            NativeField<std::int32_t>(record, fatigue::kEntryOffset[entry] + 0x5c, 200);
        for (unsigned threshold = 0; threshold != 5; ++threshold)
            NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::ET1 + threshold] + 0x5c,
                                      static_cast<std::int32_t>((threshold + 1) * 100));
        NativeField<std::int32_t>(record, fatigue::kEntryOffset[fatigue::EHigh] + 0x5c, 1000);
    }
    NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::E6D0] + 0x5c, 40);
    NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::ET3] + 0x5c, 250);
    if (mode == 2) {
        NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::E10] + 0x5c, 40);
        NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::EMulFast] + 0x5c, 150);
        NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::EHigh] + 0x5c, 200);
        for (unsigned threshold = 0; threshold != 5; ++threshold)
            NativeField<std::int32_t>(stat[1], fatigue::kEntryOffset[fatigue::ET1 + threshold] + 0x5c,
                                      static_cast<std::int32_t>((threshold + 1) * 25));
        NativeField<std::int32_t>(stat[2], fatigue::kEntryOffset[fatigue::E10] + 0x5c, 100);
        NativeField<std::int32_t>(stat[2], fatigue::kEntryOffset[fatigue::ET2] + 0x5c, 220);
        NativeField<std::int32_t>(stat[2], fatigue::kEntryOffset[fatigue::ET3] + 0x5c, 400);
        NativeField<std::int32_t>(stat[2], fatigue::kEntryOffset[fatigue::ET4] + 0x5c, 600);
        NativeField<std::int32_t>(stat[2], fatigue::kEntryOffset[fatigue::ET5] + 0x5c, 800);
        predicate[0][0x20 / 4] = Address(reinterpret_cast<void*>(&OrderedFatiguePredicate));
    }
    const std::int32_t initial_acc[4]{90,210,390,990};
    const unsigned initial_level[4]{0,2,4,5};
    for (unsigned row = 0; row != 4; ++row) {
        std::memset(native.semantic[row], 0, 0x700); native.Serial(row, row + 11);
        NativeField(native.semantic[row], 0, Address(vtable.data()));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
        NativeField<std::uint8_t>(native.semantic[row], 0x5ee, 1);
        NativeField<std::uint32_t>(native.semantic[row], 0x1b8, 1);
        NativeField(native.semantic[row], 0x28, Address(root[0].data()));
        NativeField(native.semantic[row], 0x1f0, Address(unit[mode == 0 && row >= 2 ? 1 : 0]));
        NativeField(native.semantic[row], 0x514, Address(stat[mode == 1 && row == 1 ? 1 : 0]));
        NativeField(native.semantic[row], 0x22c, Address(predicate[(mode == 0 && row >= 2) || (mode == 1 && row == 1) ? 1 : 0]));
        NativeField(native.semantic[row], 0x370, initial_acc[row]);
        NativeField(native.semantic[row], 0x374, initial_level[row]);
        NativeField(native.semantic[row], 0x5b8, Address(target[row]));
        NativeField<std::uint8_t>(target[row], 0x34, 1);
        NativeField(target[row], 0x48, static_cast<float>(row + 1));
        NativeField(target[row], 0x50, static_cast<float>(row + 2));
        NativeField<std::uint32_t>(target[row], 0x2c, 101 * (row + 1));
    }
    const unsigned speed_row = mode == 1 ? 1 : 3;
    NativeField<std::uint8_t>(native.semantic[speed_row], 0x118, 1);
    NativeField<std::uint8_t>(native.semantic[speed_row], 0x110, 1);
    NativeField(native.semantic[speed_row], 0x1a0, 20.0f);
    std::uint32_t list[4]{Address(native.semantic[0]), Address(native.semantic[1]),
                          Address(native.semantic[2]), Address(native.semantic[3])};
    manager[0][0x260 / 4] = mode == 0 ? 4 : mode == 1 ? 2 : 3;
    manager[0][0x264 / 4] = Address(list);
    NativeFatigueCallbacks callbacks{};
    callbacks.check = &check; callbacks.mode = mode; callbacks.receiver = native.semantic[0];
    for (unsigned i = 0; i != 2; ++i) { callbacks.root[i] = root[i].data(); callbacks.unit[i] = unit[i]; }
    for (unsigned i = 0; i != 3; ++i) callbacks.stat[i] = stat[i];
    callbacks.controller = controller[0]; callbacks.table = experience;
    callbacks.target[0] = target[1]; callbacks.target[1] = target[2];
    native_fatigue_callbacks = &callbacks;
    struct ClearCallbacks { ~ClearCallbacks() { native_fatigue_callbacks = nullptr; } } clear_callbacks;
    if (mode == 2) {
        native.vtable[0x0c / 4] = Address(reinterpret_cast<void*>(&OrderedFatigueWriter));
        NativeField(native.semantic[1], 0, Address(native.vtable));
        list[2] = Address(native.semantic[0]);
    }
    NativeField(reinterpret_cast<void*>(image_base), 0x1325ca8 - 0x400000, 8.0f);
    NativeField(reinterpret_cast<void*>(image_base), 0x131a7b0 - 0x400000, 4.0f);
    NativeField(reinterpret_cast<void*>(image_base), 0x1325c88 - 0x400000, 1.0f);
    NativeField(reinterpret_cast<void*>(image_base), 0x1318048 - 0x400000, 100.0f);
    kntwr_brain_hot_step::Bind(image_base);
    if (!check.Require(kntwr_brain_hot_step::CanReadAhead(native.semantic[0]) == (mode != 2) &&
                       (mode == 2 ? !kntwr_brain_hot_step::Owns(native.semantic[1]) :
                        kntwr_brain_hot_step::CanReadAhead(native.semantic[1]) == (mode == 0)),
                       "genuine fatigue capabilities admit warm shared rows but order stat-mismatch and mutating predicate rows")) return false;
    if (!check.Require(state.Reset(state_arena.lease, capacity), "fatigue fixture admits its real State lease") ||
        !check.Require(state.BeginPhase(BattlePhase::Preparation, 1) && BattleIdentityBeginCapture(state) &&
                       BattleIdentityFinishRetention(state) && BattleIdentityEndCapture(state),
                       "fatigue fixture completes its initial identity preparation") ||
        !check.Require(state.CommitPhase(BattlePhase::Preparation) && state.BeginPhase(BattlePhase::Brain, 1),
                       "fatigue fixture enters Brain from a committed preparation at the same model tick")) return false;
    EstablishBattleFp();
    DirtyFatigueFp();
    if (!check.Require(RunBattleBrain(state, image_base, pool, partitions, Address(manager[0])),
                       "the actual owned Brain chain completes fatigue before its ordered heading and native suffix")) return false;
    if (!check.Require(ControlWord() == 0x0e7f && _mm_getcsr() == 0x7fa1,
                       "owned fatigue restores dirty caller FP while every native loader saw canonical state")) return false;
    EstablishBattleFp();
    if (mode == 0) {
        const std::int32_t expected_acc[2][4]{{100,220,407,1000},{127,247,405,1000}};
        const unsigned expected_level[2][4]{{0,2,4,5},{1,2,4,5}};
        for (unsigned pass = 0; pass != 2; ++pass) {
            if (pass) {
                rows[0][0x20 / 4] = 15;
                NativeField<std::int32_t>(rows[1], 0x20, -5);
                NativeField<std::uint8_t>(unit[1], 0x190, 1);
                controller[0][0x2c / 4] = 9; environment[0][0x10 / 4] = 1;
                if (!check.Require(state.CommitPhase(BattlePhase::Brain) &&
                                   state.BeginPhase(BattlePhase::Preparation, 2) && BattleIdentityBeginCapture(state),
                                   "the next fatigue invocation advances native model time through a new preparation")) return false;
                for (unsigned row = 0; row != 4; ++row)
                    if (!check.Require(BattleIdentityRetain(state, row + 11, native.semantic[row]),
                                       "the next fatigue preparation retains every actual surviving receiver")) return false;
                if (!check.Require(BattleIdentityFinishRetention(state),
                                   "fatigue survivor retention completes before action observation")) return false;
                for (unsigned row = 0; row != 4; ++row)
                    if (!check.Require(BattleIdentityObserve(state, row + 11, native.semantic[row],
                                                            row, kNoBattleIndex, nullptr),
                                       "the next fatigue preparation observes real actions in native source order")) return false;
                if (!check.Require(BattleIdentityEndCapture(state),
                                   "the next fatigue preparation closes its complete identity sweep")) return false;
                for (unsigned row = 0; row != 4; ++row)
                    if (!check.Require(CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr),
                                       "the next fatigue preparation recaptures live native associations and state")) return false;
                if (!check.Require(state.CommitPhase(BattlePhase::Preparation) && state.BeginPhase(BattlePhase::Brain, 2),
                                   "recaptured unit state admits the next Brain phase at model tick two") ||
                    !check.Require(RunBattleBrain(state, image_base, pool, partitions, Address(manager[0])),
                                   "the next actual Brain invocation consumes changed live unit modifiers")) return false;
            }
            for (unsigned row = 0; row != 4; ++row) {
                const auto acc = NativeValue<std::int32_t>(native.semantic[row], 0x370);
                const auto level = NativeValue<std::uint32_t>(native.semantic[row], 0x374);
                check.Require(acc == expected_acc[pass][row] && level == expected_level[pass][row] &&
                              NativeValue<std::uint32_t>(native.semantic[row], 0x3c) == 101 * (row + 1),
                              "shared unit modifiers advance distinct per-man predicate/speed histories, hysteresis and clamps without averaging");
                digest.U32(static_cast<std::uint32_t>(acc)); digest.U32(level);
                digest.U32(NativeValue<std::uint32_t>(native.semantic[row], 0x3c));
            }
        }
        const unsigned expected_log[10]{0x30,0x31,0x32,0x20,0x33,0x34,0x35,0x36,0x21,0x37};
        check.Require(callbacks.stat_calls == 2 && callbacks.table_calls == 8 &&
                      !callbacks.node_calls && !callbacks.writer_calls && callbacks.log_count == 10 &&
                      !std::memcmp(callbacks.log, expected_log, sizeof(expected_log)),
                      "each fatigue action invokes its table loader in native order and each speed action loads fresh stats, even with warm records");
        for (unsigned code : expected_log) digest.U32(code);
    } else if (mode == 1) {
        const unsigned expected_log[3]{0x30,0x20,0x31};
        check.Require(NativeValue<std::int32_t>(native.semantic[0], 0x370) == 100 &&
                      NativeValue<std::uint32_t>(native.semantic[0], 0x374) == 0 &&
                      NativeValue<std::int32_t>(native.semantic[1], 0x370) == 300 &&
                      NativeValue<std::uint32_t>(native.semantic[1], 0x374) == 3 &&
                      callbacks.stat_calls == 1 && callbacks.table_calls == 2 && callbacks.log_count == 3 &&
                      !std::memcmp(callbacks.log, expected_log, sizeof(expected_log)),
                      "stat-mismatch actions retain their own base/hysteresis records and invoke speed/table loaders in native order");
        for (unsigned row = 0; row != 2; ++row) {
            digest.U32(NativeValue<std::uint32_t>(native.semantic[row], 0x370));
            digest.U32(NativeValue<std::uint32_t>(native.semantic[row], 0x374));
        }
        for (unsigned code : expected_log) digest.U32(code);
    } else {
        const unsigned expected_log[7]{0x10,0x20,0x21,0x30,0x40,0x11,0x31};
        check.Require(!callbacks.bad && callbacks.node_calls == 2 && callbacks.stat_calls == 2 &&
                      callbacks.table_calls == 2 && callbacks.writer_calls == 1 && callbacks.log_count == 7 &&
                      !std::memcmp(callbacks.log, expected_log, sizeof(expected_log)) &&
                      NativeValue<std::int32_t>(native.semantic[0], 0x370) == 21 &&
                      NativeValue<std::uint32_t>(native.semantic[0], 0x374) == 0 &&
                      NativeValue<std::uint32_t>(native.semantic[0], 0x3c) == 303,
                      "ordered predicate/loader mutations preserve already-read operands, refresh later operands, publish before the native writer and honor repeated actions");
        digest.U32(NativeValue<std::uint32_t>(native.semantic[0], 0x370));
        digest.U32(NativeValue<std::uint32_t>(native.semantic[0], 0x374));
        digest.U32(NativeValue<std::uint32_t>(native.semantic[0], 0x3c));
        for (unsigned i = 0; i != callbacks.log_count; ++i) digest.U32(callbacks.log[i]);
    }
    check.Require(!callbacks.bad && !callbacks.original_calls &&
                  callbacks.dirty_entries == callbacks.log_count &&
                  ControlWord() == 0x027f && (_mm_getcsr() & 0xffc0u) == 0x1f80,
                  "every fatigue predicate/stat/table/writer entry clears deferred x87 and SSE status/control debt while per-action loader order and fresh stats remain unchanged");
    return check.failures == 0;
}

struct BrainFixtureCall {
    Checks& check;
    ntw_pool* pool;
    unsigned partitions, layout, image;
    CanonicalDigest& digest;
    bool entered_busy = false, completed = false;
};
void __fastcall RunBrainFixture(void* opaque, ntw_u32) {
    auto& call = *static_cast<BrainFixtureCall*>(opaque);
    // Each allocation is a new activation, even when VirtualAlloc reuses its VA.
    kntwr_brain_hot_step::ResetAuthentication();
    kntwr_brain_hot_step::Bind(call.image);
    const bool previous_timing = g_battle_probe_timing_active;
    g_battle_probe_timing_active = true;
    const auto kernel_before = kntwr_brain_hot_step::ReadKernelDiagnostics();
    call.entered_busy = call.pool && call.pool->state == NTW_POOL_S_BUSY;
    owned_brain_fp_bad = owned_brain_fp_reentries = 0;
    owned_brain_fp_dirty = false;
    call.completed =
        OwnedBrainLeafDifferential(call.check, call.pool, call.partitions, call.layout, call.image, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 2, call.image, 1, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 5, call.image, 2, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 9, call.image, 3, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 10, call.image, 4, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 11, call.image, 5, call.digest) &&
        RunOwnedBrainMutationCase(call.check, call.pool, call.partitions, call.layout + 12, call.image, 6, call.digest) &&
        RunOwnedFatigueCase(call.check, call.pool, call.partitions, call.layout + 6, call.image, 0, call.digest) &&
        RunOwnedFatigueCase(call.check, call.pool, call.partitions, call.layout + 7, call.image, 1, call.digest) &&
        RunOwnedFatigueCase(call.check, call.pool, call.partitions, call.layout + 8, call.image, 2, call.digest);
    call.completed = call.check.Require(!owned_brain_fp_bad && owned_brain_fp_reentries > 0,
        "adjacent real native Brain calls materialize deferred control/status debt before entry and restore caller FP") && call.completed;
    const auto kernel_after = kntwr_brain_hot_step::ReadKernelDiagnostics();
    call.completed = call.check.Require(kernel_after.elided > kernel_before.elided &&
        kernel_after.native_calls > kernel_before.native_calls,
        "every partition/pool digest exercises authenticated K0 elisions and genuine native fallbacks") && call.completed;
    g_battle_probe_timing_active = previous_timing;
}
std::uint32_t* census_rng = nullptr;
unsigned census_draws = 0, census_calls = 0;
void DrawCensusRng() {
    for (unsigned n = 0; n != census_draws; ++n) *census_rng = *census_rng * 0x343fdu + 0x269ec3u;
    ++census_calls;
}
std::uint8_t __fastcall CensusPredicate(void*, void*) { DrawCensusRng(); return 0; }
void __fastcall CensusDriver(void*, void*, unsigned) { DrawCensusRng(); }
bool BrainMaskAndDrawCensus(Checks& check, unsigned image, CanonicalDigest& digest) {
    namespace hot = kntwr_brain_hot_step;
    auto* bytes = reinterpret_cast<std::byte*>(image);
    const auto target = [image](unsigned va) { return image + va - 0x400000; };
    const auto endpoint = [&](unsigned va, unsigned function) {
        auto* code = bytes + va - 0x400000;
        code[0] = std::byte{0xb8}; std::memcpy(code + 1, &function, 4);
        code[5] = std::byte{0xff}; code[6] = std::byte{0xe0};
    };
    for (unsigned va : {0x63c440u, 0x62dff0u, 0x6718f0u, 0x602e00u})
        endpoint(va, Address(reinterpret_cast<void*>(&CensusPredicate)));
    endpoint(0x658c50, Address(reinterpret_cast<void*>(&CensusDriver)));
    FlushInstructionCache(GetCurrentProcess(), bytes, 0x10e0000);
    hot::ResetAuthentication(); hot::Bind(image);
    std::uint32_t soldier[0x700 / 4]{}, provider[0x700 / 4]{}, root[0x100 / 4]{}, clock[0x100 / 4]{};
    std::uint32_t mount[0x100 / 4]{}; // A rider is a real object, not a boolean sentinel.
    NativeField(soldier, 0x28, Address(root)); NativeField(root, 8, Address(clock));
    NativeField(provider, 4, Address(root));
    NativeField(soldier, 0x1b8, 0xdu); NativeField(soldier, 0x224, 1u);
    NativeField(clock, 0x58, 10u); NativeField(clock, 0x50, 0x12345678u);
    NativeField(provider, 8, 100.0f); NativeField(provider, 0xc, 100.0f);
    census_rng = clock + 0x50 / 4; census_calls = census_draws = 0;
    const bool previous_timing = g_battle_probe_timing_active;
    g_battle_probe_timing_active = true;
    const auto completed = g_brain_mask_probe.completed;
    const auto intent_counts = BattleIntentScaffoldCounters();
    hot::BeginCensus();
    {
        hot::OrderedScope scope;
        const auto occurrence = [&](bool rider) {
            hot::RecordCensusOccurrence(true, false);
            NativeField(soldier, 0x1ec, rider ? Address(mount) : 0u);
            hot::SetCensusReceiver(Address(soldier));
        };
        const auto call = [&](unsigned va, void* receiver, unsigned draws = 0, unsigned bit = 32) {
            census_draws = draws;
            return hot::CapturePredicate(target(va), Address(receiver), bit);
        };
        const auto four_quiet = [&] {
            call(0x63c440, soldier); call(0x62dff0, soldier);
            call(0x6718f0, soldier); call(0x602e00, provider);
        };
        occurrence(false); four_quiet();
        occurrence(true); four_quiet();
        census_draws = 0; hot::CaptureDriver(target(0x658c50), Address(soldier), 0);
        census_draws = 1; hot::CaptureDriver(target(0x658c50), Address(soldier), 1);
        occurrence(false);
        call(0x6718f0, soldier, 2);
        NativeField(soldier, 0x224, 0u); NativeField<std::uint8_t>(soldier, 0x5c0, 1);
        call(0x6718f0, soldier);
        check.Require(call(0x447880, soldier, 0, 24) == 1, "elided node20 invocation participates in P2b without a native draw");
        occurrence(false);
        census_draws = 0; hot::CaptureDriver(target(0x658c50), Address(soldier), 0);
        census_draws = 2; hot::CaptureDriver(target(0x658c50), Address(soldier), 1);
        for (unsigned arm = 0; arm != 4; ++arm) {
            NativeField(provider, 8, arm & 1 ? -1.0f : 100.0f);
            NativeField(provider, 0xc, arm & 2 ? -1.0f : 100.0f);
            call(0x602e00, provider);
        }
    }
    hot::EndCensus(true);
    const std::uint64_t summary[]{4, 1, 2, 1, 0, 0};
    check.Require(g_brain_mask_probe.completed == completed + 1 &&
                  !std::memcmp(g_brain_mask_probe.values, summary, sizeof(summary)),
                  "P2b exact occurrence/all-quiet/four-quiet/rider counts exclude nonquiet repeated bits");
    const unsigned masks[]{0x17, 0x1f, 0x01000004, 0x18};
    unsigned seen[4]{}, occupied = 0;
    for (unsigned slot = 0; slot != 256; ++slot) {
        const auto& wire = g_brain_mask_histogram[slot / 6];
        const auto packed = wire.values[slot % 6];
        check.Require(wire.version == 1 && !(wire.sequence.load() & 1) && wire.completed,
                      "P2b histogram rows publish stable versioned completed 64-byte wires");
        if (!packed) continue;
        ++occupied;
        const unsigned mask = static_cast<unsigned>(packed >> 32), count = static_cast<unsigned>(packed);
        bool known = false;
        for (unsigned n = 0; n != 4; ++n) if (mask == masks[n]) {
            known = true; ++seen[n]; check.Require(count == 1, "each synthetic occurrence mask has exact histogram count one");
        }
        check.Require(known, "P2b histogram has no unexpected masks");
    }
    check.Require(occupied == 4 && seen[0] == 1 && seen[1] == 1 && seen[2] == 1 && seen[3] == 1,
                  "P2b complete histogram equals the four known synthetic call masks");
    check.Require(g_brain_mask_histogram[42].values[4] == intent_counts.token_misses &&
                  g_brain_mask_histogram[42].values[5] == intent_counts.envelope_skips,
                  "synthetic census publishes the unchanged intent counters in former histogram padding lanes");
    const unsigned called[32]{2,2,4,4,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const unsigned quiet[32]{2,2,3,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    for (unsigned lane = 0; lane != 64; ++lane) {
        const auto actual = g_brain_mask_callees[lane / 6].values[lane % 6];
        const auto expected = lane & 1 ? quiet[lane / 2] : called[lane / 2];
        check.Require(actual == expected, "P2b exact per-bit called/quiet invocation counts");
        digest.U32(static_cast<unsigned>(actual));
    }
    // The six provider calls each take one numeric GuardQuiet envelope. Other
    // fixture guards return on integer tests, and this path never calls AllQuiet.
    check.Require(g_brain_mask_callees[10].values[4] == 6 &&
                  g_brain_mask_callees[10].values[5] == 0,
                  "P2b former callee padding counts six canonical guard skips and no AllQuiet memo hits");
    digest.U32(static_cast<unsigned>(g_brain_mask_callees[10].values[4]));
    digest.U32(static_cast<unsigned>(g_brain_mask_callees[10].values[5]));
    for (unsigned row = 0; row != 40; ++row) {
        std::uint64_t expected[6]{};
        if (row == 0 || row == 1) { expected[0] = expected[5] = 2; }
        else if (row == 2) { expected[0] = 3; expected[2] = 1; expected[5] = 4; }
        else if (row == 3) { expected[0] = 2; expected[1] = expected[2] = 1; expected[5] = 4; }
        else if (row == 4) { expected[0] = expected[5] = 6; }
        else if (row == 32 || row == 33) { expected[0] = expected[5] = 1; }
        else if (row == 34) { expected[2] = expected[5] = 1; }
        else if (row == 35) { expected[1] = expected[5] = 1; }
        else if (row == 36) { expected[0] = expected[5] = 3; }
        else if (row > 36) { expected[0] = expected[5] = 1; }
        check.Require(!std::memcmp(g_brain_draw_probe[row].values, expected, sizeof(expected)),
                      "P7 exact zero/one/two-draw bins, native totals, driver-flag/rider cross product and deadline arms");
        for (auto value : expected) digest.U32(static_cast<unsigned>(value));
    }
    std::uint32_t expected_rng = 0x12345678u;
    for (unsigned n = 0; n != 5; ++n) expected_rng = expected_rng * 0x343fdu + 0x269ec3u;
    check.Require(census_calls == 18 && *census_rng == expected_rng,
                  "P7 observation does not invent or consume draws beyond the eighteen fixture native calls");
    std::byte committed[sizeof(g_brain_mask_probe)];
    std::memcpy(committed, &g_brain_mask_probe, sizeof(committed));
    hot::BeginCensus(); hot::RecordCensusOccurrence(true, false);
    hot::SetCensusReceiver(Address(soldier)); hot::EndCensus(false);
    check.Require(!std::memcmp(committed, &g_brain_mask_probe, sizeof(committed)),
                  "refused synthetic sweeps do not publish partial P2b wires");
    g_battle_probe_timing_active = previous_timing;
    census_rng = nullptr;
    return check.failures == 0;
}

bool OwnedBrainListMutations(Checks& check, Pool& pool, unsigned,
                             CanonicalDigest& digest, unsigned layout) {
    constexpr std::size_t bytes = 0x10e0000;
    void* image = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!check.Require(image != nullptr, "owned Brain fixture allocates its relocated constants and exact stock leaf targets")) return false;
    const std::uint32_t base = Address(image);
    NativeField(image, 0x1325dac - 0x400000, 10430.378350470453f);
    NativeField(image, 0x131a7b0 - 0x400000, 0.0f);
    NativeField(image, 0x1318048 - 0x400000, 1.0f);
    NativeField<std::uint16_t>(image, 0x14d05ac - 0x400000, 0);
    NativeField<std::int16_t>(image, 0x14d0844 - 0x400000, 32767);
    const std::uint8_t false_leaf[]{0x32, 0xc0, 0xc3};
    std::memcpy(static_cast<std::byte*>(image) + 0x62cb0, false_leaf, sizeof(false_leaf));
    const std::uint8_t identity_leaf[]{0x8b, 0xc1, 0xc3};
    std::memcpy(static_cast<std::byte*>(image) + 0x470b0, identity_leaf, sizeof(identity_leaf));
    const std::uint8_t true_leaf[]{0xb0, 0x01, 0xc3};
    std::memcpy(static_cast<std::byte*>(image) + 0x47880, true_leaf, sizeof(true_leaf));
    const std::uint8_t mode_getter[]{0x8b,0x41,0x14,0x83,0xf8,0x02,0x74,0x12,0x83,0xf8,0x03,0x74,0x0d,
        0x83,0xf8,0x04,0x74,0x08,0x83,0xf8,0x05,0x74,0x03,0x32,0xc0,0xc3,0xb0,0x01,0xc3};
    std::memcpy(static_cast<std::byte*>(image) + 0x15ac60, mode_getter, sizeof(mode_getter));
    // Native endpoints only: the real capture, scheduler, Step and publication remain production code.
    auto NativeEndpoint = [&](unsigned va, std::uint32_t function) {
        auto* code = static_cast<std::byte*>(image) + va - 0x400000;
        code[0] = std::byte{0xb8}; std::memcpy(code + 1, &function, sizeof(function));
        code[5] = std::byte{0xff}; code[6] = std::byte{0xe0};
    };
    NativeEndpoint(0x670f40, Address(reinterpret_cast<void*>(&ForbiddenNativeFatigue)));
    NativeEndpoint(0xe202f0, Address(reinterpret_cast<void*>(&OrderedFatigueStat)));
    NativeEndpoint(0xe31490, Address(reinterpret_cast<void*>(&OrderedFatigueTable)));
    FlushInstructionCache(GetCurrentProcess(), image, bytes);
    bool result = true;
    std::uint64_t expected = 0;
    for (unsigned partitions : {1u, 3u, 8u, 9u, 32u}) {
        for (unsigned mode = 0; mode != 3 && result; ++mode) {
            CanonicalDigest actual;
            BrainFixtureCall call{check, mode ? &pool.value : nullptr, partitions,
                                  layout + partitions + mode, base, actual};
            if (mode == 2) {
                ntw_pool_dispatch(Address(&pool.value), Address(reinterpret_cast<void*>(&RunBrainFixture)), 1, &call);
                result = check.Require(call.entered_busy, "fused Brain differential actually enters a busy live pool");
            } else RunBrainFixture(&call, 0);
            result = result && call.completed;
            if (partitions == 1 && mode == 0) expected = actual.value;
            else result = check.Require(actual.value == expected,
                "K0-active native Brain target/heading/motion/fatigue/callback digest matches serial at partitions 1/8/32 and null/live/busy pools") && result;
        }
    }
    digest.U32(static_cast<std::uint32_t>(expected));
    digest.U32(static_cast<std::uint32_t>(expected >> 32));
    result = BrainMaskAndDrawCensus(check, base, digest) && result;
    kntwr_brain_hot_step::ResetAuthentication();
    VirtualFree(image, 0, MEM_RELEASE);
    return result;
}
// Real kind-0 cache header and the unmodified native builder, with enough
// caller-owned capacity that this fixture never asks the game allocator.
struct NativeCollisionShape {
    std::uint32_t header[7]{};
    float table[256]{};
    bool Build(Checks& check, float p1, float p2) {
        FPGuard restore;
        EstablishBattleFp();
        NativeField(header, 4, p1); NativeField(header, 8, p2);
        header[4] = 256; header[5] = 0; header[6] = Address(table);
        const auto target = SnapshotImage().AddressBase() + 0x10ddd40 - 0x400000;
        reinterpret_cast<void(__thiscall*)(void*)>(target)(header);
        return check.Require(header[0] == 0 && header[4] == 256 && header[5] == 256 &&
                             header[6] == Address(table),
                             "unmodified native ellipse builder fills the supported cache without allocation");
    }
};
bool DigestCollisionPairStream(Checks& check, const BattleState& state,
                               const BattleCollision& collision, CanonicalDigest& digest) {
    const auto stream = collision.PairStream();
    const unsigned entities = state.TableCounts().entities;
    if (!check.Require(stream.rows && stream.pairs, "collision exposes its retained row and pair planes")) return false;
    std::vector<BattleIndex> rows(entities);
    for (unsigned row = 0; row != entities; ++row) rows[row] = row;
    const auto less = [&](BattleIndex a, BattleIndex b) {
        const auto x = state.Hot().ids[a], y = state.Hot().ids[b];
        return x.full_serial < y.full_serial ||
               (x.full_serial == y.full_serial && x.incarnation < y.incarnation);
    };
    std::sort(rows.begin(), rows.end(), less);
    digest.U32(entities);
    for (const auto row : rows) {
        const auto span = stream.rows[row];
        digest.Id(state.Hot().ids[row]); digest.U32(span.count);
        if (span.count == BattleCollisionRow::kRefused) continue;
        if (!check.Require(span.first <= stream.pair_slots && span.count <= stream.pair_slots - span.first,
                           "a retained collision row is wholly inside the pair lease")) return false;
        for (unsigned n = 0; n != span.count; ++n) {
            const auto& pair = stream.pairs[span.first + n];
            if (!check.Require(pair.neighbor < entities && !pair.plan_flags && !pair.reserved &&
                               !(pair.bits & ~(BattleCollisionPair::kShaped | BattleCollisionPair::kDifferent)),
                               "Phase 1 records contain only valid neighbors and reserved-zero metadata")) return false;
            if (n && !check.Require(less(stream.pairs[span.first + n - 1].neighbor, pair.neighbor),
                                    "merged shaped and unshaped records retain strict semantic neighbor order")) return false;
            digest.Id(state.Hot().ids[pair.neighbor]);
            digest.U32(pair.plan_flags); digest.U32(pair.bits); digest.U32(pair.reserved);
            digest.Float(pair.dx); digest.Float(pair.dz); digest.Float(pair.rr); digest.Float(pair.rs);
        }
    }
    return true;
}
bool CanonicalWorkerShapes(Checks& check, Pool& pool, unsigned partitions,
                           CanonicalDigest& digest, unsigned layout) {
    FPGuard restore;
    NativeCollisionShape native_shapes[3];
    if (!native_shapes[0].Build(check, 0.5f, 1.5f) ||
        !native_shapes[1].Build(check, 0.75f, 1.25f) ||
        !native_shapes[2].Build(check, 0.25f, 0.25f)) return false;
    const BattleStateCapacity capacity{2, 3, 0, 0, 0};
    const BattleSpatialCapacity spatial_capacity{2, 2, 4, 2, partitions};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity), layout + 2);
    Arena collision_arena(BattleCollision::StorageRequirement(2), layout + 3);
    if (!check.Require(ResetBattleAdapter(adapter_arena.lease, capacity), "worker shape fixture resets adapter storage") ||
        !check.Require(StartBattleAdapter(SnapshotImage().AddressBase()), "worker shape fixture starts mapped adapter")) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state;
    NativeRecords native(2, layout);
    BattleSpatial spatial;
    BattleCollision collision;
    if (!check.Require(spatial.Reset(spatial_arena.lease, spatial_capacity), "worker shape fixture resets spatial storage") ||
        !check.Require(collision.Reset(collision_arena.lease, 2), "worker shape fixture resets collision storage")) return false;
    struct Direction { float x, z; unsigned angle; bool narrow = false; };
    // Fractional full-turn angles are 11547.9800... and 9672.0399...;
    // nearest-even must round in opposite directions, even under dirty caller FP.
    // The extra axis case uses narrow circular TABLEs: two radius-2 receivers
    // survive the base distance check, but their shaped radius sum is only 1.
    const Direction directions[]{{1, 0, 16384}, {0, -1, 32768}, {-1, 0, 49152},
                                 {1, 1, 8192}, {1, 0.5f, 11548}, {1, 0.75f, 9672},
                                 {1.5f, 0, 16384, true}};
    const unsigned samples[]{0, 1, 63, 64, 65, 127, 128, 191, 192, 255};
    const std::uint16_t biases[]{0, 0x4000, 0x8000, 0xff00};
    unsigned next_case = 0;
    unsigned rejected_candidates = 0;
    for (const auto& direction : directions) for (unsigned index : samples)
    for (unsigned mask = 1; mask != 4; ++mask) for (unsigned sink = 0; sink != 2; ++sink)
    for (unsigned remainder : {0u, 255u}) {
        const unsigned case_id = next_case++;
        EstablishBattleFp();
        const auto bias = biases[index % 4];
        const unsigned destination_index = (index + 37) & 255;
        const auto source_heading = static_cast<std::uint16_t>(direction.angle - index * 256 - remainder);
        const auto destination_heading = static_cast<std::uint16_t>(
            direction.angle + bias - destination_index * 256 - remainder);
        const auto stage = [&](bool result, const char* name, unsigned row = UINT32_MAX) {
            if (!result) std::fprintf(stderr,
                "[shape-stage] case=%u stage=%s result=0 row=%u index=%u mask=%u sink=%u remainder=%u "
                "angle=%u bias=%u sealed=%u entities=%u occurrences=%u failures=%u\n",
                case_id, name, row, index, mask, sink, remainder, direction.angle, static_cast<unsigned>(bias),
                static_cast<unsigned>(state.InputsSealed()), state.TableCounts().entities,
                state.TableCounts().occurrences, check.failures);
            return result;
        };
        BattleCollisionInput input[2]{};
        BattleShapeParameters shapes[2]{};
        for (unsigned row = 0; row != 2; ++row) {
            std::memset(native.semantic[row], 0, 0x700); native.Serial(row, row + 1);
            NativeField(native.semantic[row], 0, Address(native.vtable));
            NativeField<std::uint8_t>(native.semantic[row], 0x30, row == 0 && sink ? 2 : 1);
            NativeField(native.semantic[row], 0x48, row ? direction.x : 0.0f);
            NativeField(native.semantic[row], 0x50, row ? direction.z : 0.0f);
            NativeField(native.semantic[row], 0x54, 1.0f); NativeField(native.semantic[row], 0x58, 2.0f);
            NativeField(native.semantic[row], 0x64, row ? destination_heading : source_heading);
            auto& item = input[row];
            item.flags = sink ? (row ? 4 : 5) : 1; item.team = sink ? 0 : 1;
            item.exclusion = 0x10000; item.mass = item.inverse = 1;
            item.active = row == 0 && sink ? 2 : 1; item.done = row == 0 && sink;
            item.has_shape = (mask & (1u << row)) != 0;
            if (item.has_shape) {
                NativeField(native.semantic[row], 0x60, Address(native_shapes[direction.narrow ? 2 : row].header));
                shapes[row] = direction.narrow ? BattleShapeParameters{0.25f, 0.25f} :
                    row ? BattleShapeParameters{0.75f, 1.25f} : BattleShapeParameters{0.5f, 1.5f};
            }
        }
        if (!stage(state.Reset(state_arena.lease, capacity), "state.Reset") ||
            !stage(state.BeginPhase(BattlePhase::Preparation, 1), "BeginPhase.Preparation") ||
            !stage(BattleIdentityBeginCapture(state), "IdentityBeginCapture") ||
            !stage(BattleIdentityFinishRetention(state), "IdentityFinishRetention")) return false;
        for (unsigned row : {0u, 1u, 0u})
            if (!stage(BattleIdentityObserve(state, row + 1, native.semantic[row],
                       state.TableCounts().occurrences, kNoBattleIndex, nullptr), "IdentityObserve", row)) return false;
        if (!stage(BattleIdentityEndCapture(state), "IdentityEndCapture")) return false;
        for (unsigned row = 0; row != 2; ++row)
            if (!stage(CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr),
                       "CaptureBattleReceiver", row)) return false;
        if (!stage(state.CommitPhase(BattlePhase::Preparation), "CommitPhase.Preparation") ||
            !stage(state.BeginPhase(BattlePhase::Collision, 1), "BeginPhase.Collision") ||
            !stage(state.SealPhaseInputs(), "SealPhaseInputs")) return false;
        GridFixture grid(state); grid.x[1] = direction.x; grid.z[1] = direction.z;
        if (!stage(spatial.Prepare(state.PhaseView(), grid.view), "spatial.Prepare")) return false;
        const BattleCollisionConstants constants{0, 1, 1, 1, 0, 1, bias};
        // Independent native-built TABLE samples, not BattleShapeRadius, anchor
        // these expected forces. The literal axes/diagonal angles above also
        // exercise unsigned heading subtraction and destination-bias wrapping.
        const auto add = [](float a, float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); };
        const auto mul = [](float a, float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); };
        const float rr = mask & 1 ?
            mul(native_shapes[direction.narrow ? 2 : 0].table[index], state.Hot().radius[0]) : state.Hot().radius[0];
        const float rs = mask & 2 ?
            mul(native_shapes[direction.narrow ? 2 : 1].table[destination_index], state.Hot().radius[1]) : state.Hot().radius[1];
        const float radius = add(rs, rr), threshold = mul(radius, radius);
        const float distance = add(mul(direction.z, direction.z), mul(direction.x, direction.x));
        const bool accepted = threshold > distance;
        if (direction.narrow && mask == 3 &&
            !check.Require(!accepted, "narrow native TABLEs reject a retained base-prefilter candidate")) return false;
        const float q = _mm_cvtss_f32(_mm_sub_ss(
            _mm_div_ss(_mm_set_ss(threshold), _mm_set_ss(distance)), _mm_set_ss(1)));
        const float fx = accepted ? mul(q, direction.x) : 0;
        const float fz = accepted ? mul(q, direction.z) : 0;
        const float twice_x = add(fx, fx), twice_z = add(fz, fz);
        const auto bits = [](float value) {
            std::uint32_t result; std::memcpy(&result, &value, sizeof(result)); return result;
        };
        const auto angle_scale = _mm_castsi128_ps(_mm_cvtsi32_si128(0x4622f983));
        const auto owned_angle = static_cast<std::uint16_t>(_mm_cvtss_si32(_mm_mul_ss(
            _mm_set_ss(ComputeBattleAtanRadians(direction.x, direction.z)), angle_scale)));
        for (unsigned execution = 0; execution != 3; ++execution) {
            const auto dirty_cw = static_cast<std::uint16_t>(execution & 1 ? 0x0e7f : 0x0a7f);
            const unsigned dirty_csr = execution & 1 ? 0x7f80 : 0x5f80;
            SetControlWord(dirty_cw); _mm_setcsr(dirty_csr);
            if (!check.Require(collision.Compute(spatial.View(), input, shapes, constants,
                                   execution ? &pool.value : nullptr, execution == 2 ? partitions : 1),
                               "real serial and worker shape ranges accept supported ellipse parameters")) return false;
            check.Require(ControlWord() == dirty_cw && _mm_getcsr() == dirty_csr,
                          "shaped numeric ranges restore dirty caller FP in serial and worker execution");
            for (unsigned row = 0; row != 2; ++row) {
                const auto& output = collision.Outputs()[row];
                const float expected[4]{row ? twice_x : -twice_x, row ? twice_z : -twice_z,
                                       twice_x < 0 ? -twice_x : twice_x, twice_z < 0 ? -twice_z : twice_z};
                const unsigned expected_processed = row ? !sink : 1;
                if (!check.Require(output.sum_x == expected[0] && output.sum_z == expected[1] &&
                                   output.absolute_x == expected[2] && output.absolute_z == expected[3] &&
                                   output.processed == expected_processed,
                                   "actual worker shapes retain null-side radii, full-turn indices, duplicate forces and SRC/DST eligibility")) {
                    std::fprintf(stderr,
                        "[shape-case] id=%u execution=%u partitions=%u workers=%u row=%u mask=%u sink=%u remainder=%u "
                        "direction=%08X,%08X literal_angle=%u owned_angle=%u heading=%u,%u sealed_heading=%u,%u bias=%u "
                        "index=%u,%u owned_index=%u,%u params=%08X,%08X;%08X,%08X "
                        "flags=%u,%u active=%u,%u done=%u,%u radii=%08X,%08X threshold=%08X distance=%08X q=%08X "
                        "expected=%08X,%08X,%08X,%08X processed=%u actual=%08X,%08X,%08X,%08X processed=%u "
                        "contacts=%llu expected_contacts=%u\n",
                        case_id, execution, execution == 2 ? partitions : 1, execution ? pool.value.workers : 0,
                        row, mask, sink, remainder, bits(direction.x), bits(direction.z), direction.angle,
                        static_cast<unsigned>(owned_angle), static_cast<unsigned>(source_heading),
                        static_cast<unsigned>(destination_heading), static_cast<unsigned>(state.Hot().headings[0]),
                        static_cast<unsigned>(state.Hot().headings[1]), static_cast<unsigned>(bias), index, destination_index,
                        static_cast<unsigned>(static_cast<std::uint16_t>(owned_angle - source_heading) >> 8),
                        static_cast<unsigned>(static_cast<std::uint16_t>(owned_angle - destination_heading + bias) >> 8),
                        bits(shapes[0].p1), bits(shapes[0].p2), bits(shapes[1].p1), bits(shapes[1].p2),
                        input[0].flags, input[1].flags, static_cast<unsigned>(input[0].active),
                        static_cast<unsigned>(input[1].active), static_cast<unsigned>(input[0].done),
                        static_cast<unsigned>(input[1].done), bits(rr), bits(rs), bits(threshold), bits(distance), bits(q),
                        bits(expected[0]), bits(expected[1]), bits(expected[2]), bits(expected[3]), expected_processed,
                        bits(output.sum_x), bits(output.sum_z), bits(output.absolute_x), bits(output.absolute_z),
                        static_cast<unsigned>(output.processed), static_cast<unsigned long long>(collision.Contacts()),
                        accepted ? 2u : 0u);
                }
                digest.Float(output.sum_x); digest.Float(output.sum_z);
                digest.Float(output.absolute_x); digest.Float(output.absolute_z); digest.U32(output.processed);
            }
            check.Require(collision.Contacts() == (accepted ? 2u : 0u),
                          "shaped contacts count repeated source actions, never repeated cell memberships");
            digest.U32(static_cast<unsigned>(collision.Contacts()));
            const auto stream = collision.PairStream();
            const auto& counters = collision.DiagnosticStream();
            if (!check.Require(stream.rows && stream.pairs && stream.rows[0].count == 1 &&
                               stream.rows[1].count == 0 && stream.rows[0].first < stream.pair_slots,
                               "shaped base-prefilter survivors are retained even when their numeric verdict rejects")) return false;
            const auto& candidate = stream.pairs[stream.rows[0].first];
            check.Require(candidate.neighbor == 1 && candidate.bits == BattleCollisionPair::kShaped &&
                          candidate.dx == direction.x && candidate.dz == direction.z &&
                          candidate.rr == state.Hot().radius[0] && candidate.rs == state.Hot().radius[1] &&
                          counters.records == 1 && counters.candidates == 2 &&
                          counters.accepted == (accepted ? 2u : 0u) && !counters.refused_rows,
                          "candidate records preserve base radii and count duplicate outgoing actions, not incoming sums");
            rejected_candidates += !accepted;
            if (!DigestCollisionPairStream(check, state, collision, digest)) return false;
            if (check.failures) return false;
        }
        if (!stage(state.CommitPhase(BattlePhase::Collision), "CommitPhase.Collision")) return false;
    }
    check.Require(rejected_candidates != 0,
                  "worker shape qualification exercises retained candidates with zero accepted numeric contacts");
    return check.failures == 0;
}
struct NativeCollisionPublication {
    NativeRecords* records = nullptr;
    kntwr_loco::GridView* grid = nullptr;
    float* scales = nullptr;
    DWORD owner = 0;
    unsigned calls = 0, bad = 0;
    bool invalidate = false;
    unsigned pairs[8]{}, labels[8]{};
    float source_momentum[8]{}, destination_momentum[8]{};
};
NativeCollisionPublication* native_collision_publication = nullptr;
void __fastcall NativeCollisionPublicationContact(void* destination, void*, void* source) {
    auto& observation = *native_collision_publication;
    const unsigned call = observation.calls++;
    if (call >= 8) { ++observation.bad; return; }
    observation.bad += GetCurrentThreadId() != observation.owner || ControlWord() != 0x027f ||
                       (_mm_getcsr() & 0xffc0u) != 0x1f80;
    const unsigned r = NativeValue<std::uint32_t>(source, 0x2c);
    const unsigned s = NativeValue<std::uint32_t>(destination, 0x2c);
    observation.pairs[call] = r * 16 + s;
    observation.source_momentum[call] = NativeValue<float>(source, 0x80);
    observation.destination_momentum[call] = NativeValue<float>(destination, 0x80);
    observation.labels[call] = NativeValue<std::uint32_t>(source, 0x88);
    observation.bad += observation.labels[call] != NativeValue<std::uint32_t>(destination, 0x88);
    // Joined forces, including the non-source sink, must already be visible to
    // the very first native callback. No callback computes these expectations.
    const float sums[7]{-12, 6, 0, 0, 0, 6, 0};
    const float absolute[7]{12, 6, 0, 0, 0, 6, 0};
    for (unsigned row = 0; row != 7; ++row) {
        const void* record = observation.records->semantic[row];
        observation.bad += NativeValue<float>(record, 0x70) != sums[row] ||
                           NativeValue<float>(record, 0x74) != 0 ||
                           NativeValue<float>(record, 0x78) != absolute[row] ||
                           NativeValue<float>(record, 0x7c) != 0 ||
                           NativeValue<std::uint8_t>(record, 0x40) != (row == 5 ? 0 : 1);
    }
    NativeField(source, 0x3d0, NativeValue<std::uint32_t>(source, 0x3d0) * 10 + s);
    NativeField(destination, 0x3d4, NativeValue<std::uint32_t>(destination, 0x3d4) + r);
    if (!call) {
        // The initially rejected 3->4 shape candidate has zero computed
        // outgoing contacts. Publication must nevertheless reread this native
        // geometry after the earlier, unrelated 1->2 callback.
        for (unsigned index = 0; index != 256; ++index) observation.scales[index] = 1.5f;
        if (observation.invalidate) ++observation.grid->epoch;
    }
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
bool ActualCollisionPublication(Checks& check, Pool& pool, unsigned partitions,
                                CanonicalDigest& digest, unsigned layout, unsigned pair_slot_override = 0) {
    FPGuard fp;
    auto& image = SnapshotImage();
    if (!check.Require(image.base != nullptr, "actual collision maps the pinned native image")) return false;
    // Pin the numeric branch of this worked example; restore the shared mapped
    // data before any other fixture. All native code and ABI remain unmodified.
    struct RestoreCrossover {
        void* image;
        float value;
        ~RestoreCrossover() { NativeField(image, 0x1331b04 - 0x400000, value); }
    } restore{image.base, NativeValue<float>(image.base, 0x1331b04 - 0x400000)};
    image.Set(0x1331b04, 0.0f);
    for (unsigned stale = 0; stale != 2; ++stale) {
        const BattleStateCapacity capacity{7, 8, 0, 0, 0};
        const BattleSpatialCapacity spatial_capacity{7, 7, 7, 4, partitions};
        Arena state_arena(BattleState::StorageRequirement(capacity), layout);
        Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
        Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity), layout + 2);
        Arena collision_arena(BattleCollision::StorageRequirement(7, pair_slot_override), layout + 3);
        std::uint32_t model[0xd0 / 4]{}, manager[0x300 / 4]{}, empty[1]{};
        std::uint32_t soft[0x40 / 4]{}, obstacle[0x40 / 4]{}, kd[0x80 / 4]{}, tree[0x40 / 4]{};
        std::uint32_t soft_cells[1024]{}, obstacle_cells[1024]{}, avoid[0x94 / 4]{};
        std::vector<std::byte> avoid_bits(0x8004);
        SnapshotRegistry registry(model);
        manager[0] = Address(registry.root.data()); manager[8 / 4] = Address(model);
        model[0xb0 / 4] = Address(manager);
        for (unsigned offset : {0x74u, 0x78u, 0x84u, 0x88u}) NativeField(model, offset, -10000.0f);
        for (unsigned offset : {0x7cu, 0x80u, 0x8cu, 0x90u}) NativeField(model, offset, 10000.0f);
        model[0xa4 / 4] = Address(soft); model[0xa8 / 4] = Address(obstacle); model[0xc0 / 4] = Address(kd);
        for (auto* grid : {soft, obstacle}) {
            grid[8 / 4] = 5; grid[0x10 / 4] = 16; grid[0x14 / 4] = 31;
            NativeField(grid, 0x24, 0.25f);
        }
        soft[0] = Address(soft_cells); obstacle[0] = Address(obstacle_cells); kd[0x4c / 4] = Address(tree);
        NativeField(tree, 0x10, -1.0e9f); NativeField(tree, 0x18, -1.0e9f);
        NativeField(tree, 0x1c, 1.0e9f); NativeField(tree, 0x24, 1.0e9f);
        manager[0x9c / 4] = manager[0x250 / 4] = manager[0x264 / 4] = manager[0x27c / 4] = Address(empty);
        avoid[0] = image.AddressBase() + 0x1334234 - 0x400000;
        avoid[0x90 / 4] = model[0xc4 / 4] = Address(avoid_bits.data());
        model[0xcc / 4] = Address(avoid);
        kntwr_workload::Capacity native_capacity{};
        native_capacity.primary = 8; native_capacity.records = 8; native_capacity.cells = 1024;
        native_capacity.memberships = 256; native_capacity.pairs = 56;
        if (!check.Require(StartBattleAdapter(image.AddressBase()),
                           "actual collision starts the mapped native adapter")) return false;
        AdapterResetLifetime adapter_lifetime;
        if (!check.Require(ActivateBattleAdapter(Address(manager), native_capacity, &pool.value, partitions) &&
                           ResetBattleAdapter(adapter_arena.lease, capacity),
                           "actual collision admits the model, real scene and avoidance manager before capture")) return false;
        BattleState state; NativeRecords native(7, layout);
        native.vtable[0x44 / 4] = Address(reinterpret_cast<void*>(&NativeCollisionPublicationContact));
        NativeCollisionShape shape;
        if (!shape.Build(check, 0.25f, 0.25f)) return false;
        const float positions[7]{0, 1, 0, 1.5f, 20, 1, 30};
        for (unsigned row = 0; row != 7; ++row) {
            std::memset(native.semantic[row], 0, 0x700); native.Serial(row, row + 1);
            NativeField(native.semantic[row], 0, Address(native.vtable));
            NativeField(native.semantic[row], 0x28, Address(registry.root.data()));
            NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
            NativeField<std::uint32_t>(native.semantic[row], 0x38, row == 0 ? 0x25 : row == 2 ? 0x21 : row == 5 ? 4 : 1);
            NativeField<std::uint32_t>(native.semantic[row], 0x3c, 0x10000);
            NativeField<std::uint32_t>(native.semantic[row], 0x44, row == 5 ? 0 : 1);
            NativeField(native.semantic[row], 0x48, positions[row]);
            NativeField(native.semantic[row], 0x50, row == 2 || row == 3 ? 3.0f : 0.0f);
            NativeField(native.semantic[row], 0x54, 1.0f); NativeField(native.semantic[row], 0x58, 1.0f);
            NativeField(native.semantic[row], 0x68, 1.0f); NativeField(native.semantic[row], 0x6c, 1.0f);
            NativeField(native.semantic[row], 0x80, row == 0 || row == 2 ? 4.0f : 0.0f);
            NativeField<std::uint32_t>(native.semantic[row], 0x88, row == 1 ? 9 : row == 3 ? 13 : 1);
            NativeField<std::uint32_t>(native.semantic[row], 0xac, 1);
        }
        NativeField(native.semantic[3], 0x60, Address(shape.header));
        const unsigned order[8]{0, 1, 0, 2, 3, 4, 5, 6};
        if (!check.Require(state.Reset(state_arena.lease, capacity) &&
                           state.BeginPhase(BattlePhase::Preparation, 1) &&
                           BattleIdentityBeginCapture(state) && BattleIdentityFinishRetention(state),
                           "actual collision begins unseeded identity preparation")) return false;
        for (unsigned n = 0; n != 8; ++n)
            if (!BattleIdentityObserve(state, order[n] + 1, native.semantic[order[n]], n, kNoBattleIndex, nullptr)) return false;
        if (!BattleIdentityEndCapture(state)) return false;
        for (unsigned row = 0; row != 7; ++row)
            if (!CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr)) return false;
        if (!state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Collision, 1) ||
            !state.SealPhaseInputs()) return false;
        GridFixture grid(state);
        std::uint32_t cells[4]{0, 1, 2, 3}, offsets[5]{0, 3, 5, 6, 7};
        const unsigned cell[7]{0, 0, 1, 1, 2, 0, 3};
        grid.occupants = {5, 1, 0, 3, 2, 4, 6};
        for (unsigned row = 0; row != 7; ++row) {
            grid.left[row] = grid.right[row] = cell[row]; grid.inserted[row] = 1;
        }
        for (unsigned n = 0; n != 4; ++n) grid.dense[n] = n + 1;
        grid.view.cells = 4; grid.view.memberships = 7;
        grid.view.cell_ids = cells; grid.view.offsets = offsets; grid.view.occupants = grid.occupants.data();
        BattleSpatial spatial; BattleCollision collision;
        if (!check.Require(spatial.Reset(spatial_arena.lease, spatial_capacity) &&
                           collision.Reset(collision_arena.lease, 7, pair_slot_override) && spatial.Prepare(state.PhaseView(), grid.view),
                           "actual collision prepares separate native-order neighborhoods and zero-outgoing unshaped rows")) return false;
        NativeCollisionPublication observation{};
        observation.records = &native; observation.grid = &grid.view; observation.scales = shape.table;
        observation.owner = GetCurrentThreadId(); observation.invalidate = stale != 0;
        native_collision_publication = &observation;
        struct ClearObservation { ~ClearObservation() { native_collision_publication = nullptr; } } clear;
        EstablishBattleFp();
        const bool completed = collision.Run(state, spatial.View(), Address(manager), &pool.value, partitions);
        check.Require(!completed || (ControlWord() == 0x027f && (_mm_getcsr() & 0xffc0u) == 0x1f80),
                      "successful collision replay reestablishes canonical FP after its final dirty native callback");
        const unsigned expected_pairs[5]{0x12, 0x16, 0x12, 0x16, 0x34};
        const float expected_momentum[5]{2, 1, 1.5f, 1.25f, 2};
        const unsigned expected_labels[5]{9, 9, 9, 9, 13};
        const unsigned expected_calls = stale ? 1 : 5;
        check.Require(completed == !stale && !observation.bad && observation.calls == expected_calls &&
                      !std::memcmp(observation.pairs, expected_pairs, expected_calls * sizeof(unsigned)) &&
                      !std::memcmp(observation.source_momentum, expected_momentum, expected_calls * sizeof(float)) &&
                      !std::memcmp(observation.destination_momentum, expected_momentum, expected_calls * sizeof(float)) &&
                      !std::memcmp(observation.labels, expected_labels, expected_calls * sizeof(unsigned)),
                      stale ? "a native callback invalidating the grid refuses publication before another contact" :
                              "actual Run publishes complete forces then preserves occurrence/neighbor order, fresh shapes and momentum at each native callback");
        const float final_momentum[7]{stale ? 2.0f : 1.25f, stale ? 2.0f : 1.5f,
                                     stale ? 4.0f : 2.0f, stale ? 0.0f : 2.0f, 0, stale ? 0.0f : 1.25f, 0};
        const unsigned effects[7]{stale ? 2u : 2626u, 0, stale ? 0u : 4u, 0, 0, 0, 0};
        const unsigned received[7]{0, stale ? 1u : 2u, 0, stale ? 0u : 3u, 0, stale ? 0u : 2u, 0};
        for (unsigned row = 0; row != 7; ++row) {
            const void* record = native.semantic[row];
            check.Require(NativeValue<float>(record, 0x80) == final_momentum[row] &&
                          NativeValue<float>(record, 0x84) == 0 &&
                          NativeValue<std::uint32_t>(record, 0x3d0) == effects[row] &&
                          NativeValue<std::uint32_t>(record, 0x3d4) == received[row],
                          "actual native records retain momentum and ordered callback gameplay writes, including the sink");
            digest.Float(NativeValue<float>(record, 0x70)); digest.Float(NativeValue<float>(record, 0x78));
            digest.Float(NativeValue<float>(record, 0x80)); digest.U32(NativeValue<std::uint32_t>(record, 0x88));
            digest.U32(NativeValue<std::uint32_t>(record, 0x3d0)); digest.U32(NativeValue<std::uint32_t>(record, 0x3d4));
        }
        digest.U32(completed); digest.U32(observation.calls);
        for (unsigned n = 0; n != observation.calls && n < 8; ++n) {
            digest.U32(observation.pairs[n]); digest.Float(observation.source_momentum[n]);
            digest.Float(observation.destination_momentum[n]); digest.U32(observation.labels[n]);
        }
        check.Require(!pair_slot_override || collision.DiagnosticStream().refused_rows != 0,
                      "the tiny-override publication oracle exercises whole-row refusal");
        if (check.failures) return false;
    }
    return true;
}
bool ActualCollisionPublicationForcedRefusal(Checks& check, Pool& pool, unsigned partitions,
                                            CanonicalDigest& digest, unsigned layout) {
    return ActualCollisionPublication(check, pool, partitions, digest, layout, 1);
}
struct CollisionStreamObservation {
    DWORD owner = 0;
    unsigned calls = 0, bad = 0;
    unsigned secondary[3]{};
    bool saw_secondary = false;
    NativeCollisionShape* shape = nullptr;
    std::vector<std::uint32_t> events;
};
CollisionStreamObservation* collision_stream_observation = nullptr;
void __fastcall CollisionStreamContact(void* destination, void*, void* source) {
    auto& observation = *collision_stream_observation;
    observation.bad += GetCurrentThreadId() != observation.owner || ControlWord() != 0x027f ||
                       (_mm_getcsr() & 0xffc0u) != 0x1f80;
    const auto r = NativeValue<std::uint32_t>(source, 0x2c);
    const auto s = NativeValue<std::uint32_t>(destination, 0x2c);
    // The foreign virtual table makes every InteractBattleCollision reach this
    // callback exactly once; record the ordered boundary before gameplay writes.
    observation.events.push_back(r); observation.events.push_back(s);
    for (const auto* record : {source, destination})
        for (unsigned offset : {0x80u, 0x84u, 0x88u})
            observation.events.push_back(NativeValue<std::uint32_t>(record, offset));
    for (const auto serial : observation.secondary) observation.saw_secondary |= serial == s;
    NativeField(source, 0x3d0, NativeValue<std::uint32_t>(source, 0x3d0) * 33u + s);
    NativeField(destination, 0x3d4, NativeValue<std::uint32_t>(destination, 0x3d4) * 17u + r);
    if (!observation.calls || observation.calls == 3) {
        for (unsigned index = 0; index != 256; ++index)
            observation.shape->table[index] = observation.calls && (index & 1) ? 0.25f : 1.5f;
    }
    if (observation.calls % 5 == 2)
        NativeField<std::uint16_t>(source, 0x64,
            static_cast<std::uint16_t>(NativeValue<std::uint16_t>(source, 0x64) + 256));
    ++observation.calls;
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
struct CollisionStreamResult {
    std::vector<std::uint32_t> events, words;
    std::uint64_t stream_digest = 0, contacts = 0;
};
bool RunCollisionStreamFixture(Checks& check, Pool& pool, unsigned partitions, unsigned layout,
                               unsigned query_cells, unsigned seed, unsigned pair_slots,
                               CollisionStreamResult& result) {
    FPGuard restore;
    constexpr unsigned entities = 11, primary = 8, occurrences = 10;
    const unsigned serials[entities]{65537, 7, 0xfffffffeu, 0, 262175, 0x80000001u,
                                    12345, 2, 0xffffffffu, 0x12345678u, 65538};
    std::uint32_t random = seed;
    const auto next = [&]() { random = random * 1664525u + 1013904223u; return random; };
    const BattleStateCapacity capacity{entities, occurrences, 0, 0, 0};
    const BattleSpatialCapacity spatial_capacity{entities, entities, 2 * entities, query_cells, partitions};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity), layout + 2);
    const auto collision_requirement = BattleCollision::StorageRequirement(entities, pair_slots);
    Arena collision_arena(collision_requirement, layout + 3);
    if (!check.Require(collision_requirement.alignment == 64 && collision_arena.lease.data &&
                       reinterpret_cast<std::uintptr_t>(collision_arena.lease.data) % collision_requirement.alignment == 0,
                       "the existing test arena honors the cache-line-aligned collision lease")) return false;
    auto& image = SnapshotImage();
    std::uint32_t model[0xd0 / 4]{}, manager[0x300 / 4]{}, empty[1]{};
    std::uint32_t soft[0x40 / 4]{}, obstacle[0x40 / 4]{}, kd[0x80 / 4]{}, tree[0x40 / 4]{};
    std::uint32_t soft_cells[1024]{}, obstacle_cells[1024]{}, avoid[0x94 / 4]{};
    std::vector<std::byte> avoid_bits(0x8004);
    SnapshotRegistry registry(model);
    manager[0] = Address(registry.root.data()); manager[8 / 4] = Address(model);
    model[0xb0 / 4] = Address(manager);
    for (unsigned offset : {0x74u, 0x78u, 0x84u, 0x88u}) NativeField(model, offset, -10000.0f);
    for (unsigned offset : {0x7cu, 0x80u, 0x8cu, 0x90u}) NativeField(model, offset, 10000.0f);
    model[0xa4 / 4] = Address(soft); model[0xa8 / 4] = Address(obstacle); model[0xc0 / 4] = Address(kd);
    for (auto* grid : {soft, obstacle}) {
        grid[8 / 4] = 5; grid[0x10 / 4] = 16; grid[0x14 / 4] = 31;
        NativeField(grid, 0x24, 0.25f);
    }
    soft[0] = Address(soft_cells); obstacle[0] = Address(obstacle_cells); kd[0x4c / 4] = Address(tree);
    NativeField(tree, 0x10, -1.0e9f); NativeField(tree, 0x18, -1.0e9f);
    NativeField(tree, 0x1c, 1.0e9f); NativeField(tree, 0x24, 1.0e9f);
    manager[0x9c / 4] = manager[0x250 / 4] = manager[0x264 / 4] = manager[0x27c / 4] = Address(empty);
    avoid[0] = image.AddressBase() + 0x1334234 - 0x400000;
    avoid[0x90 / 4] = model[0xc4 / 4] = Address(avoid_bits.data());
    model[0xcc / 4] = Address(avoid);
    kntwr_workload::Capacity native_capacity{};
    native_capacity.primary = primary; native_capacity.records = entities; native_capacity.cells = 1024;
    native_capacity.memberships = 2 * entities; native_capacity.pairs = entities * (entities - 1);
    if (!check.Require(StartBattleAdapter(image.AddressBase()), "stream equivalence starts the real mapped adapter")) return false;
    AdapterResetLifetime adapter_lifetime;
    if (!check.Require(ActivateBattleAdapter(Address(manager), native_capacity, &pool.value, partitions) &&
                       ResetBattleAdapter(adapter_arena.lease, capacity),
                       "stream equivalence admits the same native scene used by the publication oracle")) return false;
    BattleState state;
    NativeRecords native(entities, layout);
    native.vtable[0x44 / 4] = Address(reinterpret_cast<void*>(&CollisionStreamContact));
    NativeCollisionShape shape;
    if (!shape.Build(check, 0.25f, 0.25f)) return false;
    for (unsigned row = 0; row != entities; ++row) {
        std::memset(native.semantic[row], 0, 0x700); native.Serial(row, serials[row]);
        NativeField(native.semantic[row], 0, Address(native.vtable));
        NativeField(native.semantic[row], 0x28, Address(registry.root.data()));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, row == 7 ? 2 : 1);
        NativeField<std::uint8_t>(native.semantic[row], 0x40, row == 5);
        NativeField<std::uint32_t>(native.semantic[row], 0x38, 0x27);
        NativeField<std::uint32_t>(native.semantic[row], 0x3c, row == 4 ? serials[2] : 0xeeeeeeeeu);
        NativeField<std::uint32_t>(native.semantic[row], 0x44, next() % 3);
        NativeField(native.semantic[row], 0x48, static_cast<float>(static_cast<int>(next() % 17) - 8) * 0.125f);
        NativeField(native.semantic[row], 0x4c, row == 9 && (seed & 1) ? 2.0f : 0.0f);
        NativeField(native.semantic[row], 0x50, static_cast<float>(static_cast<int>(next() % 17) - 8) * 0.125f);
        NativeField(native.semantic[row], 0x54, 1.0f); NativeField(native.semantic[row], 0x58, 1.0f);
        NativeField(native.semantic[row], 0x68, 1.0f); NativeField(native.semantic[row], 0x6c, 1.0f);
        NativeField(native.semantic[row], 0x80, static_cast<float>(static_cast<int>(next() % 9) - 4) * 0.25f);
        NativeField(native.semantic[row], 0x84, static_cast<float>(static_cast<int>(next() % 9) - 4) * 0.25f);
        NativeField<std::uint32_t>(native.semantic[row], 0x88, 1 + next() % 19);
        NativeField<std::uint16_t>(native.semantic[row], 0x64, static_cast<std::uint16_t>(next()));
        NativeField<std::uint32_t>(native.semantic[row], 0xac, 1);
        if (row % 3 == 1) NativeField(native.semantic[row], 0x60, Address(shape.header));
    }
    // Guaranteed tracer contacts surround otherwise randomized positions,
    // teams and headings: both merge runs, a rejected shape and a secondary.
    const unsigned pinned_rows[]{0, 1, 2, 3, 8, 10};
    const float pinned_x[]{0, 1.5f, 0.5f, -0.5f, 0, 1.25f};
    const float pinned_z[]{0, 0, 0, 0, 0.5f, 0.5f};
    for (unsigned n = 0; n != 6; ++n) {
        NativeField(native.semantic[pinned_rows[n]], 0x48, pinned_x[n]);
        NativeField(native.semantic[pinned_rows[n]], 0x50, pinned_z[n]);
    }
    unsigned primary_order[primary]{0, 1, 2, 3, 4, 5, 6, 7};
    for (unsigned n = primary - 1; n > 1; --n)
        std::swap(primary_order[n], primary_order[1 + next() % n]);
    if (!check.Require(state.Reset(state_arena.lease, capacity) &&
                       state.BeginPhase(BattlePhase::Preparation, 1) &&
                       BattleIdentityBeginCapture(state) && BattleIdentityFinishRetention(state),
                       "stream equivalence opens independent identity preparation")) return false;
    BattleIndex slots[entities]{};
    unsigned occurrence = 0;
    for (unsigned n = 0; n != primary; ++n) {
        const unsigned row = primary_order[n];
        if (!BattleIdentityObserve(state, serials[row], native.semantic[row], occurrence++,
                                   kNoBattleIndex, &slots[row])) return false;
        if (n == 2 || n == 5) {
            const unsigned repeated = n == 2 ? 0 : primary_order[1];
            if (!BattleIdentityObserve(state, serials[repeated], native.semantic[repeated], occurrence++,
                                       kNoBattleIndex, nullptr)) return false;
        }
    }
    for (unsigned row = primary; row != entities; ++row)
        if (!BattleIdentityObserve(state, serials[row], native.semantic[row], kNoBattleIndex,
                                   kNoBattleIndex, &slots[row])) return false;
    if (!check.Require(BattleIdentityEndCapture(state) && occurrence == occurrences &&
                       state.TableCounts().entities == entities && state.TableCounts().occurrences == occurrences &&
                       state.OccurrenceToSlot()[0] == state.OccurrenceToSlot()[3],
                       "randomized stream rows retain duplicate occurrences and three action-free secondaries")) return false;
    for (unsigned row = 0; row != entities; ++row)
        if (!CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr)) return false;
    if (!state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Collision, 1) ||
        !state.SealPhaseInputs()) return false;
    GridFixture grid(state);
    for (unsigned row = 0; row != entities; ++row) {
        grid.x[row] = state.Hot().x[row]; grid.y[row] = state.Hot().y[row]; grid.z[row] = state.Hot().z[row];
    }
    std::uint32_t insertion = seed ^ (layout * 0x9e3779b9u);
    for (unsigned cell = 0; cell != 2; ++cell)
        for (unsigned n = entities - 1; n; --n) {
            insertion = insertion * 1664525u + 1013904223u;
            std::swap(grid.occupants[cell * entities + n], grid.occupants[cell * entities + insertion % (n + 1)]);
        }
    BattleSpatial spatial;
    BattleCollision collision;
    if (!check.Require(spatial.Reset(spatial_arena.lease, spatial_capacity) &&
                       collision.Reset(collision_arena.lease, entities, pair_slots) &&
                       spatial.Prepare(state.PhaseView(), grid.view),
                       "stream equivalence prepares randomized duplicate-cell insertion order")) return false;
    CollisionStreamObservation observation;
    observation.owner = GetCurrentThreadId(); observation.shape = &shape;
    observation.events.reserve(occurrences * (entities - 1) * 8);
    for (unsigned n = 0; n != 3; ++n) observation.secondary[n] = serials[primary + n];
    collision_stream_observation = &observation;
    struct ClearStreamObservation { ~ClearStreamObservation() { collision_stream_observation = nullptr; } } clear;
    EstablishBattleFp();
    if (!check.Require(collision.Run(state, spatial.View(), Address(manager), &pool.value, partitions) &&
                       observation.calls && !observation.bad && observation.saw_secondary &&
                       observation.events.size() == observation.calls * 8 &&
                       ControlWord() == 0x027f && (_mm_getcsr() & 0xffc0u) == 0x1f80,
                       "every real ordered Interact reaches the owner callback with canonical FP, including secondaries")) return false;
    const auto& counters = collision.DiagnosticStream();
    if (!check.Require(counters.candidates > counters.accepted && counters.accepted == collision.Contacts() &&
                       (pair_slots == 1 ? counters.refused_rows != 0 : counters.refused_rows == 0),
                       "randomized fixtures distinguish retained rejected candidates from accepted contacts and forced refusal")) return false;
    if (pair_slots != 1) {
        const auto stream = collision.PairStream();
        bool mixed_row = false;
        for (unsigned row = 0; row != entities; ++row) {
            const auto span = stream.rows[row];
            if (!check.Require(span.count != BattleCollisionRow::kRefused,
                               "the equivalence stream has enough slots for every partition's chunk")) return false;
            bool shaped = false, unshaped = false;
            for (unsigned n = 0; n != span.count; ++n) {
                const auto& pair = stream.pairs[span.first + n];
                shaped |= (pair.bits & BattleCollisionPair::kShaped) != 0;
                unshaped |= (pair.bits & BattleCollisionPair::kShaped) == 0;
            }
            mixed_row |= shaped && unshaped;
        }
        if (!check.Require(mixed_row, "randomized equivalence exercises a merged shaped/unshaped source row")) return false;
        CanonicalDigest stream_digest;
        if (!DigestCollisionPairStream(check, state, collision, stream_digest)) return false;
        result.stream_digest = stream_digest.value;
    }
    for (unsigned row = 0; row != entities; ++row) {
        const auto* record = native.semantic[row];
        for (unsigned offset : {0x70u, 0x74u, 0x78u, 0x7cu, 0x80u, 0x84u, 0x88u, 0x3d0u, 0x3d4u})
            result.words.push_back(NativeValue<std::uint32_t>(record, offset));
        result.words.push_back(NativeValue<std::uint8_t>(record, 0x40));
        result.words.push_back(NativeValue<std::uint16_t>(record, 0x64));
        if (row >= primary &&
            !check.Require(!collision.Outputs()[slots[row]].processed,
                           "secondary rows receive forces and contacts without becoming source occurrences")) return false;
    }
    result.contacts = collision.Contacts();
    result.events = std::move(observation.events);
    return check.failures == 0;
}
bool CollisionStreamEquivalence(Checks& check, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    const unsigned partitions[]{1, 2, 3, 5, 9, 32};
    for (unsigned seed : {0x13579bdu, 0x2468aceu, 0xc001d00du}) {
        CollisionStreamResult baseline;
        bool first = true;
        for (unsigned partition : partitions) for (unsigned mode = 0; mode != 2; ++mode) {
            CollisionStreamResult retained, refused;
            const unsigned fixture_layout = layout + mode * 13;
            // Reserve enough for all 32 minimum-size lane claims. The 1-slot
            // run instead forces whole-row legacy replay, never truncation.
            if (!RunCollisionStreamFixture(check, pool, partition, fixture_layout, mode ? 16 : 2,
                                           seed, 32 * 1024, retained) ||
                !RunCollisionStreamFixture(check, pool, partition, fixture_layout + 7, mode ? 16 : 2,
                                           seed, 1, refused)) return false;
            if (!check.Require(retained.events == refused.events && retained.words == refused.words &&
                               retained.contacts == refused.contacts,
                               "retained stream and forced-refusal replay have identical ordered Interact events and native outputs")) {
                std::fprintf(stderr, "[stream-refusal] seed=%08X partitions=%u mode=%u layout=%u\n",
                             seed, partition, mode, fixture_layout);
                return false;
            }
            if (first) { baseline = std::move(retained); first = false; }
            else if (!check.Require(retained.events == baseline.events && retained.words == baseline.words &&
                                    retained.contacts == baseline.contacts &&
                                    retained.stream_digest == baseline.stream_digest,
                                    "per-row stream content and native effects are invariant across all partitions and heap/gather layouts")) {
                std::fprintf(stderr, "[stream-layout] seed=%08X partitions=%u mode=%u layout=%u\n",
                             seed, partition, mode, fixture_layout);
                return false;
            }
        }
        digest.U32(static_cast<std::uint32_t>(baseline.stream_digest));
        digest.U32(static_cast<std::uint32_t>(baseline.stream_digest >> 32));
        digest.U32(static_cast<std::uint32_t>(baseline.contacts));
        digest.U32(static_cast<std::uint32_t>(baseline.contacts >> 32));
        digest.U32(static_cast<std::uint32_t>(baseline.events.size()));
        for (const auto word : baseline.events) digest.U32(word);
        digest.U32(static_cast<std::uint32_t>(baseline.words.size()));
        for (const auto word : baseline.words) digest.U32(word);
    }
    return check.failures == 0;
}
bool CollisionBeforeNativeBrain(Checks& check, Pool& pool, unsigned partitions,
                                CanonicalDigest& digest, unsigned layout) {
    CanonicalDigest refusal_digest = digest;
    if (!ActualCollisionPublication(check, pool, partitions, digest, layout) ||
        !ActualCollisionPublicationForcedRefusal(check, pool, partitions, refusal_digest, layout)) return false;
    if (!check.Require(digest.value == refusal_digest.value,
                       "forced pool refusal preserves every publication-oracle callback and native output bit")) return false;
    if (!CollisionStreamEquivalence(check, pool, digest, layout)) return false;
    if (!CanonicalWorkerShapes(check, pool, partitions, digest, layout)) return false;
    {
        // Native-built supported caches independently anchor the captured ellipse
        // parameters; no shape-result or angle leaf stub feeds the worker path.
        const BattleStateCapacity capacity{5,7,0,0,0};
        const BattleSpatialCapacity spatial_capacity{5,5,10,2,partitions};
        Arena state_arena(BattleState::StorageRequirement(capacity),layout);
        Arena adapter_arena(BattleAdapterStorageRequirement(capacity),layout+1);
        Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity),layout+2);
        Arena collision_arena(BattleCollision::StorageRequirement(5),layout+3);
        if (!ResetBattleAdapter(adapter_arena.lease,capacity) ||
            !StartBattleAdapter(SnapshotImage().AddressBase())) return false;
        AdapterResetLifetime adapter_lifetime;
        BattleState state; NativeRecords native(5,layout);
        NativeCollisionShape shapes[2];
        if (!shapes[0].Build(check, 0.5f, 0.5f) || !shapes[1].Build(check, 1.5f, 1.5f)) return false;
        BattleShapeParameters shape_parameters[5]{};
        shape_parameters[1] = {0.5f, 0.5f}; shape_parameters[4] = {1.5f, 1.5f};
        BattleCollisionInput input[5]{};
        const unsigned order[7]{0,1,0,2,3,2,4};
        for (unsigned row=0;row!=5;++row) {
            std::memset(native.semantic[row],0,0x700); native.Serial(row,row+1);
            NativeField(native.semantic[row],0,Address(native.vtable));
            NativeField<std::uint8_t>(native.semantic[row],0x30,1);
            NativeField<std::uint8_t>(native.semantic[row],0xa1,1);
            NativeField(native.semantic[row],0x48,row==2?1.0f:(row==1 || row==4)?2.0f:0.0f);
            NativeField(native.semantic[row],0x54,1.0f); NativeField(native.semantic[row],0x58,1.0f);
            NativeField(native.semantic[row],0x68,1.0f); NativeField(native.semantic[row],0x6c,1.0f);
            auto& item=input[row];
            item.flags=1; item.exclusion=0x10000; item.team=1;
            item.mass=item.inverse=1; item.active=1;
            if (row==1 || row==4) {
                NativeField(native.semantic[row],0x60,Address(shapes[row==1?0:1].header));
                item.has_shape=1;
            }
        }
        input[2].sum_x=16777208.0f;
        if (!state.Reset(state_arena.lease,capacity) || !state.BeginPhase(BattlePhase::Preparation,1) ||
            !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state)) return false;
        for (unsigned n=0;n!=7;++n)
            if (!BattleIdentityObserve(state,order[n]+1,native.semantic[order[n]],n,kNoBattleIndex,nullptr)) return false;
        if (!BattleIdentityEndCapture(state)) return false;
        for (unsigned row=0;row!=5;++row)
            if (!CaptureBattleReceiver(state,Address(native.semantic[row]),kBattleFieldAll,nullptr)) return false;
        if (!state.CommitPhase(BattlePhase::Preparation) ||
            !state.BeginPhase(BattlePhase::Collision,1) || !state.SealPhaseInputs()) return false;
        GridFixture grid(state);
        grid.x[0]=0; grid.x[1]=2; grid.x[2]=1; grid.x[3]=0; grid.x[4]=2;
        BattleSpatial spatial; BattleCollision collision;
        const BattleCollisionConstants constants{0,1,1,1,0,1};
        if (!spatial.Reset(spatial_arena.lease,spatial_capacity) ||
            !collision.Reset(collision_arena.lease,5) || !spatial.Prepare(state.PhaseView(),grid.view) ||
            !collision.Compute(spatial.View(),input,shape_parameters,constants,&pool.value,partitions)) return false;
        const auto expected_csr=_mm_getcsr();
        _mm_setcsr(0x1f80);
        auto add=[](float a,float b) {
            return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a),_mm_set_ss(b)));
        };
        float expected=16777208.0f;
        // Middle row: unshaped outgoing, unshaped incoming, shaped outgoing,
        // shaped incoming. Every repeated source action rounds individually.
        expected=add(add(expected,3),3);
        expected=add(add(expected,3),3);
        expected=add(add(expected,-5.25f),-5.25f);
        expected=add(expected,-1.25f);
        _mm_setcsr(expected_csr);
        check.Require(collision.Contacts()==10 && collision.Outputs()[0].sum_x==-6 &&
            collision.Outputs()[1].sum_x==1.25f && collision.Outputs()[2].sum_x==expected &&
            collision.Outputs()[2].absolute_x==23.75f && collision.Outputs()[3].sum_x==-6 &&
            collision.Outputs()[4].sum_x==10.5f,
            "mixed real shapes preserve all four numeric subsequences and duplicate-source rounding");
        for (unsigned row=0;row!=5;++row) {
            const auto& output=collision.Outputs()[row];
            digest.Float(output.sum_x); digest.Float(output.sum_z);
            digest.Float(output.absolute_x); digest.Float(output.absolute_z);
            digest.U32(output.processed);
        }
        digest.U32(static_cast<unsigned>(collision.Contacts()));
        for (unsigned row=0;row!=5;++row)
            if (!PublishBattleCollision(state,row,collision.Outputs()[row])) return false;
        check.Require(NativeValue<float>(native.semantic[2],0x70)==expected &&
            NativeValue<float>(native.semantic[2],0x78)==23.75f,
            "mixed shape output publishes the exact completed accumulation to native receivers");
        // A repeated active==2 source is not a destination; a flags==4
        // receiver is a sink only, despite occurring in the native list.
        for (auto& row:input) {
            row={}; row.exclusion=0x10000; row.mass=row.inverse=1;
            row.sum_x=7; row.sum_z=-9; row.absolute_x=11; row.absolute_z=13;
        }
        input[1].has_shape=input[4].has_shape=1;
        input[0].flags=5; input[0].active=2; input[0].done=1;
        input[2].flags=4; input[2].active=1;
        if (!check.Require(collision.Compute(spatial.View(),input,shape_parameters,constants,&pool.value,partitions),
            "source-only and sink-only rows retain the complete directed collision")) return false;
        check.Require(collision.Contacts()==2 &&
            collision.Outputs()[0].sum_x==1 && collision.Outputs()[0].absolute_x==17 &&
            collision.Outputs()[2].sum_x==13 && collision.Outputs()[2].absolute_x==17 &&
            collision.Outputs()[0].processed && !collision.Outputs()[2].processed,
            "active==2 repeated source contributes twice to a sink-only receiver with full incoming accumulation");
        for (unsigned row:{1u,3u,4u}) {
            const auto& output=collision.Outputs()[row];
            check.Require(output.sum_x==7 && output.sum_z==-9 && output.absolute_x==11 &&
                output.absolute_z==13 && !output.processed,
                "rows with neither collision role retain every initialized output");
        }
        for (unsigned row=0;row!=5;++row) {
            const auto& output=collision.Outputs()[row];
            digest.Float(output.sum_x); digest.Float(output.sum_z);
            digest.Float(output.absolute_x); digest.Float(output.absolute_z);
            digest.U32(output.processed);
        }
        digest.U32(static_cast<unsigned>(collision.Contacts()));
    }
    // The compact fixtures below use preferred-base native selector identities.
    // Stop does not reset the image delta, so restore that fixture environment.
    if (!check.Require(StartBattleAdapter(0x400000),
        "shape fixture restores the preferred-base adapter environment")) return false;
    StopBattleAdapter();
    float consumed_motion[2]{};
    for (unsigned separated = 0; separated != 2; ++separated) {
        const BattleStateCapacity capacity{2, 3, 0, 0, 0};
        const BattleSpatialCapacity spatial_capacity{2, 2, 4, 2, partitions};
        Arena state_arena(BattleState::StorageRequirement(capacity), layout);
        Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
        Arena spatial_arena(BattleSpatial::StorageRequirement(spatial_capacity), layout + 2);
        Arena collision_arena(BattleCollision::StorageRequirement(2), layout + 3);
        if (!check.Require(ResetBattleAdapter(adapter_arena.lease, capacity), "compact adapter owns real receiver capture maps")) return false;
        AdapterResetLifetime adapter_lifetime;
        BattleState state;
        NativeRecords native(2, layout);
        native.vtable[3] = Address(reinterpret_cast<void*>(&NativeBrainCollisionObserver));
        for (unsigned row = 0; row != 2; ++row) {
            std::memset(native.semantic[row], 0, 0x700);
            native.Serial(row, row == 0 ? 1 : 65537);
            NativeField(native.semantic[row], 0, Address(native.vtable));
            NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
            NativeField<std::uint8_t>(native.semantic[row], 0xa1, 1);
            NativeField(native.semantic[row], 0xac, 1u);
            NativeField(native.semantic[row], 0x48, row == 0 ? 0.0f : separated ? 3.0f : 1.0f);
            NativeField(native.semantic[row], 0x54, 1.0f); NativeField(native.semantic[row], 0x58, 1.0f);
            NativeField(native.semantic[row], 0x68, 1.0f); NativeField(native.semantic[row], 0x6c, 1.0f);
        }
        if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
            !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state)) return false;
        for (unsigned occurrence = 0; occurrence != 3; ++occurrence) {
            const unsigned row = occurrence == 1 ? 1 : 0;
            if (!BattleIdentityObserve(state, row == 0 ? 1 : 65537, native.semantic[row], occurrence,
                                       kNoBattleIndex, nullptr)) return false;
        }
        if (!BattleIdentityEndCapture(state)) return false;
        for (unsigned row = 0; row != 2; ++row)
            if (!CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr)) return false;
        if (!state.CommitPhase(BattlePhase::Preparation) || !state.BeginPhase(BattlePhase::Collision, 1) ||
            !state.SealPhaseInputs()) return false;
        GridFixture grid(state); grid.x[1] = separated ? 3.0f : 1.0f;
        BattleSpatial spatial; BattleCollision collision;
        BattleCollisionInput input[2]{};
        BattleShapeParameters shapes[2]{};
        for (auto& item : input) { item.flags = 1; item.exclusion = 0x10000; item.team = 1; item.mass = item.inverse = 1; item.active = 1; }
        const BattleCollisionConstants constants{0, 1, 1, 1, 0, 1};
        if (!spatial.Reset(spatial_arena.lease, spatial_capacity) || !collision.Reset(collision_arena.lease, 2) ||
            !spatial.Prepare(state.PhaseView(), grid.view) ||
            !collision.Compute(spatial.View(), input, shapes, constants, &pool.value, partitions)) return false;
        check.Require(collision.Contacts() == (separated ? 0u : 2u) &&
                      collision.Outputs()[0].sum_x == (separated ? 0.0f : -6.0f) &&
                      collision.Outputs()[1].sum_x == (separated ? 0.0f : 6.0f),
                      "real spatial contacts retain duplicate source actions and change the signed physical collision outcome");
        for (unsigned row = 0; row != 2; ++row)
            if (!PublishBattleCollision(state, row, collision.Outputs()[row])) return false;
        if (!state.CommitPhase(BattlePhase::Collision) || !state.BeginPhase(BattlePhase::Brain, 1)) return false;
        std::uint32_t list[3]{Address(native.semantic[0]), Address(native.semantic[1]), Address(native.semantic[0])};
        std::uint32_t manager[0x268 / 4]{};
        manager[0x260 / 4] = 3; manager[0x264 / 4] = Address(list);
        native_brain_calls[0] = native_brain_calls[1] = native_brain_bad_fp = 0;
        NativeBrainRun run{&state, &pool, partitions, Address(manager)};
        const auto caller_cw = ControlWord(); const auto caller_csr = _mm_getcsr();
        const BattleSchedulePhase phase{1, 0, nullptr, 0, &NativeBrainComplete, &run};
        const BattleScheduleRequest request{&pool.value, partitions, 0x027f, 0, 0x1f80, &phase, 1};
        if (!check.Require(ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed,
                           "real RunBattleBrain dispatches actual owner vtable callbacks after joined collision publication")) return false;
        check.Require(!native_brain_bad_fp && native_brain_calls[0] == 2 && native_brain_calls[1] == 1 &&
                      NativeValue<unsigned>(native.semantic[0], 0x3c) == 2 &&
                      NativeValue<unsigned>(native.semantic[1], 0x3c) == 1 &&
                      NativeValue<float>(native.semantic[0], 0xd4) == (separated ? 0.0f : -3.0f) &&
                      ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                      "native Brain sees completed collision, retains duplicate callbacks/gameplay writes, and cannot contaminate the next callback or caller FP");
        if (!state.CommitPhase(BattlePhase::Brain) || !state.BeginPhase(BattlePhase::Movement, 1) ||
            !state.SealPhaseInputs()) return false;
        BattleMovementAdapter movement;
        std::vector<BattleMovementResult> captured(3), computed(3);
        BattleMovementRole roles[3]{};
        BattleIndex last[2]{}, order[3]{}, offsets[4]{}, cursors[4]{};
        const BattleMovementRoleStorage role_storage{roles, last, order, offsets, cursors, 2, 3};
        BattleMovementRolePlan role_plan{};
        if (!PrepareBattleMovementRoles(state.PhaseView(), role_storage, role_plan)) return false;
        for (unsigned occurrence = 0; occurrence != 3; ++occurrence)
            if (!movement.CaptureOccurrence(state, occurrence, captured[occurrence])) return false;
        MovementBatch movement_batch{&state, {}, &role_plan, &captured, &computed};
        const BattleScheduleRange movement_range{0, 1, &MovementWork, &movement_batch};
        const BattleSchedulePhase movement_phase{1, 0, &movement_range, 1, nullptr, nullptr};
        const BattleScheduleRequest movement_request{&pool.value, partitions, 0x027f, 0, 0x1f80, &movement_phase, 1};
        if (ExecuteBattleSchedule(movement_request).status != BattleScheduleStatus::Completed ||
            !PublishBattleMovementPose(state, computed[0])) return false;
        consumed_motion[separated] = state.PhaseView().output.x[0];
        check.Require(consumed_motion[separated] == (separated ? 0.0f : -2.0f),
                      "actual movement clamps and publishes the collision-dependent native Brain displacement rather than ignoring spatial consumers");
        digest.Float(consumed_motion[separated]);
        digest.U32(NativeValue<unsigned>(native.semantic[0], 0x3c));
        digest.U32(NativeValue<unsigned>(native.semantic[1], 0x3c));
    }
    check.Require(consumed_motion[0] != consumed_motion[1], "changing only neighbor contact geometry changes actual completed movement");
    return check.failures == 0;
}
bool MixedRoleFrontiers(Checks& check, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{4, 6, 8, 1, 1};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    Arena adapter_arena(BattleAdapterStorageRequirement(capacity), layout + 1);
    if (!ResetBattleAdapter(adapter_arena.lease, capacity)) return false;
    AdapterResetLifetime adapter_lifetime;
    BattleState state;
    NativeRecords native(4, layout);
    native.vtable[0x0c / 4] = 0x66ce00; // Genuine UnitAgent core capability authenticates the extended structural fields below.
    std::uint32_t unit[0xae0 / 4]{}, formation[0x464 / 4]{}, foreign_frame[8]{}, description[1]{0x523};
    unit[0xadc / 4] = Address(formation); formation[0x460 / 4] = 37;
    std::uint32_t unit_members[2]{Address(native.semantic[0]), Address(native.semantic[1])};
    std::uint32_t formation_members[2]{Address(native.semantic[0]), Address(native.semantic[1])};
    unit[0x2c8 / 4] = 2; unit[0x2cc / 4] = 2; unit[0x2d0 / 4] = Address(unit_members);
    formation[0x18 / 4] = 2; formation[0x1c / 4] = Address(formation_members);
    for (unsigned row = 0; row != 4; ++row) {
        std::memset(native.semantic[row], 0, 0x700); native.Serial(row, Serial(row));
        NativeField(native.semantic[row], 0, Address(native.vtable));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
    }
    NativeField(native.semantic[0], 0x18, Address(native.semantic[1]));
    NativeField(native.semantic[0], 0x10, Address(native.semantic[2]));
    NativeField(native.semantic[0], 0x170, Address(foreign_frame));
    NativeField(native.semantic[0], 0x628, Address(native.semantic[3]));
    NativeField(native.semantic[0], 0x444, Address(description));
    NativeField(native.semantic[0], 0x1f0, Address(unit)); NativeField(native.semantic[1], 0x1f0, Address(unit));
    if (!state.Reset(arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state)) return false;
    const unsigned source[6]{0,1,2,0,3,1};
    const BattleIndex parents[6]{kNoBattleIndex,0,1,1,2,3};
    for (unsigned occurrence = 0; occurrence != 6; ++occurrence)
        if (!BattleIdentityObserve(state, Serial(source[occurrence]), native.semantic[source[occurrence]],
                                   occurrence, parents[occurrence], nullptr)) return false;
    if (!BattleIdentityEndCapture(state)) return false;
    for (unsigned row = 0; row != 4; ++row)
        if (!CaptureBattleReceiver(state, Address(native.semantic[row]), kBattleFieldAll, nullptr)) return false;
    if (!RefreshBattleUnitPreparation(state, 0) || !RefreshBattleUnitPreparation(state, 1)) return false;
    unsigned member_actions = 0;
    for (unsigned occurrence = 0; occurrence != state.TableCounts().occurrences; ++occurrence)
        if (state.Hot().associations[state.OccurrenceToSlot()[occurrence]].unit == 0) ++member_actions;
    check.Require(member_actions == 4 &&
                  BattlePreparedFormationCommand(state, 0) == 37 && BattlePreparedFormationCommand(state, 1) == 37,
                  "four repeated member actions retain their shared prepared formation command");
    formation[0x460 / 4] = 42;
    check.Require(RefreshBattleUnitPreparation(state, 0) && BattlePreparedFormationCommand(state, 1) == 42,
                  "a native formation command change reaches every member through the actual prepared consumer");
    // A native member removal changes the roster, not the already-captured action sequence.
    unit_members[1] = formation_members[1] = 0;
    unit[0x2cc / 4] = formation[0x18 / 4] = 1;
    NativeField<std::uint32_t>(native.semantic[1], 0x1f0, 0);
    formation[0x460 / 4] = 73;
    if (!check.Require(CaptureBattleReceiver(state, Address(native.semantic[1]), kBattleFieldAssociation, nullptr) &&
                       RefreshBattleUnitPreparation(state, 0),
                       "a joined frontier recaptures native unit removal before refreshing shared preparation")) return false;
    check.Require(state.TableCounts().occurrences == 6 &&
                  state.Hot().associations[1].unit == kNoBattleIndex &&
                  BattlePreparedFormationCommand(state, 0) == 73 && BattlePreparedFormationCommand(state, 1) == ~0u,
                  "refreshed source rosters retain duplicate actions while detached members lose the stale formation command");
    if (!state.SealPhaseInputs()) return false;
    BattleMovementRole roles[6]{};
    BattleIndex last[4]{}, order[6]{}, offsets[7]{}, cursor[7]{};
    BattleMovementRoleStorage storage{roles, last, order, offsets, cursor, 4, 6};
    BattleMovementRolePlan plan{};
    if (!PrepareBattleMovementRoles(state.PhaseView(), storage, plan)) return false;
    const unsigned levels[6]{0,1,2,2,3,3};
    for (unsigned occurrence = 0; occurrence != 6; ++occurrence)
        check.Require(roles[occurrence].level == levels[occurrence], "mixed wrapper/attachment actions derive full real dependency frontiers");
    const unsigned capabilities = kBattleCapabilityAttached | kBattleCapabilityPlatform |
                                  kBattleCapabilityForeignFrame | kBattleCapabilityArtillery;
    check.Require((roles[0].capabilities & capabilities) == capabilities &&
                  (roles[3].capabilities & capabilities) == capabilities,
                  "actual native attached/platform/foreign-frame/artillery receiver actions are not excluded from movement planning");
    PrepareBattleMovementRoleFrontier(storage, 0, 1, plan);
    check.Require(plan.levels == 1 && order[0] == 0 && offsets[0] == 0 && offsets[1] == 1,
                  "the first ordered-capture wrapper has one numerical action");
    PrepareBattleMovementRoleFrontier(storage, 1, 5, plan);
    check.Require(plan.levels == 3 && roles[1].level == 0 && roles[2].level == 1 &&
                  roles[3].level == 1 && roles[4].level == 2 &&
                  order[0] == 1 && order[1] == 2 && order[2] == 3 && order[3] == 4 &&
                  offsets[0] == 0 && offsets[1] == 1 && offsets[2] == 3 && offsets[3] == 4,
                  "a new real capture frontier relevels only same-frontier dependencies while retaining stable source order");
    PrepareBattleMovementRoleFrontier(storage, 5, 6, plan);
    check.Require(plan.levels == 1 && roles[5].level == 0 && order[0] == 5 &&
                  roles[5].previous == 1 && roles[5].parent_occurrence == 3,
                  "the late wrapper keeps global provenance without depending again on already-published captures");
    digest.U32(BattlePreparedFormationCommand(state, 0)); digest.U32(BattlePreparedFormationCommand(state, 1));
    for (unsigned occurrence = 0; occurrence != 6; ++occurrence) {
        digest.Id(state.Hot().ids[roles[occurrence].slot]); digest.U32(roles[occurrence].capabilities);
        digest.U32(roles[occurrence].previous); digest.U32(roles[occurrence].parent_occurrence);
    }
    return check.failures == 0;
}
bool OccurrenceRollback(Checks& check, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{3, 6, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    BattleState state; NativeRecords native(3, layout);
    native.Serial(0, 1); native.Serial(1, 2);
    if (!state.Reset(arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state) ||
        !BattleIdentityObserve(state, 1, native.semantic[0], 7, kNoBattleIndex, nullptr) ||
        !BattleIdentityEndCapture(state) || !state.CommitPhase(BattlePhase::Preparation) ||
        !state.BeginPhase(BattlePhase::Movement, 1)) return false;
    BattleIndex fresh = kNoBattleIndex;
    if (!BattleIdentityEnsure(state, 2, native.semantic[1], &fresh) ||
        !state.AppendOccurrence(fresh, 17, kNoBattleIndex) ||
        !state.AppendOccurrence(0, 18, kNoBattleIndex) ||
        !state.AppendOccurrence(fresh, 19, kNoBattleIndex)) return false;
    check.Require(state.Hot().ordinals[0].source_ordinal == 7 &&
                  state.Hot().ordinals[fresh].source_ordinal == 17,
                  "append preserves committed canonical ordinals and writes a fresh row only once");
    check.Require(state.TruncateOccurrences(1) && state.TableCounts().occurrences == 1 &&
                  state.Hot().ordinals[0].source_ordinal == 7 &&
                  state.Hot().ordinals[fresh].source_ordinal == kNoBattleIndex,
                  "suffix rollback clears only append-established canonical ordinals, including duplicate suffixes");
    if (!state.AppendOccurrence(fresh, 20, kNoBattleIndex) ||
        !state.AppendOccurrence(fresh, 21, kNoBattleIndex)) return false;
    check.Require(state.TruncateOccurrences(2) && state.Hot().ordinals[fresh].source_ordinal == 20 &&
                  state.TruncateOccurrences(1) && state.Hot().ordinals[fresh].source_ordinal == kNoBattleIndex,
                  "discarding a duplicate leaves its committed-prefix canonical ordinal until that first action is also discarded");
    check.Require(!state.TruncateOccurrences(2) && state.TableCounts().occurrences == 1,
                  "occurrence truncation rejects forward growth transactionally");
    digest.U32(state.Hot().ordinals[0].source_ordinal); digest.U32(state.Hot().ordinals[fresh].source_ordinal);
    return check.failures == 0;
}
bool PartialFrontierPublication(Checks& check, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{3, 3, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    BattleState state; NativeRecords native(3, layout);
    if (!state.Reset(arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityFinishRetention(state)) return false;
    for (unsigned row = 0; row != 3; ++row) {
        native.Serial(row, Serial(row));
        if (!BattleIdentityObserve(state, Serial(row), native.semantic[row], row, kNoBattleIndex, nullptr)) return false;
        state.Hot().dx[row] = static_cast<float>(row + 1);
    }
    if (!BattleIdentityEndCapture(state) || !state.CommitPhase(BattlePhase::Preparation) ||
        !state.BeginPhase(BattlePhase::Movement, 1)) return false;
    const BattleIndex first[]{1, 2}, second[]{2}, invalid[]{3};
    if (!state.SealPhaseInputs(first, 2)) return false;
    const auto first_view = state.PhaseView();
    first_view.output.dx[1] = 5; first_view.output.x[1] = 77;
    first_view.output.dx[2] = 999; first_view.output.x[2] = 888;
    if (!state.PublishPhaseOutputs(1)) return false;
    check.Require(!state.IsCurrent(first_view) && state.Hot().dx[0] == 1 && state.Hot().dx[1] == 5 &&
                  state.Hot().dx[2] == 3 && state.Hot().x[1] == 77 && state.Hot().x[2] == 0,
                  "an early-stopped joined frontier publishes only its completed prefix and discards suffix outputs");
    check.Require(!state.SealPhaseInputs(invalid, 1) && !state.InputsSealed(),
                  "invalid frontier validation is transactional and does not poison the next seal");
    state.Hot().dx[2] = 4; // models a later callback recapture after the prefix's joined publication.
    if (!state.SealPhaseInputs(second, 1)) return false;
    const auto second_view = state.PhaseView();
    check.Require(second_view.hot.dx[2] == 4,
                  "recaptured suffix input is fresh rather than the discarded speculative frontier value");
    second_view.output.dx[2] = 9;
    check.Require(state.PublishPhaseOutputs() && state.Hot().dx[0] == 1 &&
                  state.Hot().dx[1] == 5 && state.Hot().dx[2] == 9,
                  "the recaptured suffix consumes fresh input without republishing or erasing an earlier joined receiver");
    for (unsigned row = 0; row != 3; ++row) digest.Float(state.Hot().dx[row]);
    return check.failures == 0;
}
bool CapturePublishedSet(BattleState& state, std::uint64_t tick, NativeRecords& native,
                         const unsigned* rows, unsigned count) {
    if (!state.BeginPhase(BattlePhase::Preparation, tick) || !BattleIdentityBeginCapture(state)) return false;
    for (unsigned i = 0; i != count; ++i)
        if (!BattleIdentityRetain(state, NativeValue<std::uint32_t>(native.semantic[rows[i]], 0x2c), native.semantic[rows[i]])) return false;
    if (!BattleIdentityFinishRetention(state)) return false;
    for (unsigned i = 0; i != count; ++i)
        if (!BattleIdentityObserve(state, NativeValue<std::uint32_t>(native.semantic[rows[i]], 0x2c), native.semantic[rows[i]], i, kNoBattleIndex, nullptr)) return false;
    if (!BattleIdentityEndCapture(state)) return false;
    for (unsigned i = 0; i != count; ++i) {
        const auto row = BattleIdentityFindCurrent(state, NativeValue<std::uint32_t>(native.semantic[rows[i]], 0x2c));
        if (row == kNoBattleIndex) return false;
        state.Hot().active[row] = state.Hot().inserted[row] = 1;
        state.Hot().x[row] = 10.0f + rows[i]; state.Hot().y[row] = 20.0f + rows[i];
        state.Hot().z[row] = 30.0f + rows[i]; state.Hot().headings[row] = static_cast<std::uint16_t>(0x1100 + rows[i]);
    }
    return state.CommitPhase(BattlePhase::Preparation);
}
bool CompletePublishedTick(BattleState& state, std::uint64_t tick) {
    for (BattlePhase phase : {BattlePhase::Collision, BattlePhase::Brain, BattlePhase::Intervening}) {
        if (!state.BeginPhase(phase, tick) || !state.CommitPhase(phase)) return false;
    }
    return state.BeginPhase(BattlePhase::Movement, tick) && state.SealPhaseInputs() &&
           state.CommitPhase(BattlePhase::Movement);
}
// Only the test oracle invokes native793770. Production must capture its reached A8 readset
// without invoking that capability, and must leave item+1B4 render-owned until consumption.
float NativeScalarOracle(void* item) {
    FPGuard restore;
    EstablishBattleFp();
    using Scalar = float (__thiscall*)(void*);
    return reinterpret_cast<Scalar>(SnapshotImage().AddressBase() + 0x793770 - 0x400000)(item);
}
struct GuardedScalarReceiver {
    std::byte* allocation = nullptr;
    void* record = nullptr;
    unsigned page_bytes = 0;
    GuardedScalarReceiver() {
        SYSTEM_INFO system{}; GetSystemInfo(&system); page_bytes = system.dwPageSize;
        allocation = static_cast<std::byte*>(VirtualAlloc(nullptr, 2 * page_bytes, MEM_RESERVE, PAGE_NOACCESS));
        if (allocation && VirtualAlloc(allocation, page_bytes, MEM_COMMIT, PAGE_READWRITE))
            record = allocation + page_bytes - sizeof(std::uint32_t);
    }
    ~GuardedScalarReceiver() { if (allocation) VirtualFree(allocation, 0, MEM_RELEASE); }
};
unsigned scalar_unknown_calls = 0;
void* __fastcall ScalarUnknownPredicate(void* receiver, void*) {
    ++scalar_unknown_calls;
    return receiver;
}
struct ScalarGraph {
    static constexpr unsigned kStride = 0x674;
    std::uint32_t tables[4][0xac / 4]{};
    std::vector<std::byte> nodes;
    explicit ScalarGraph(unsigned count) : nodes(count * kStride) {
        const unsigned targets[]{0x461180, 0x4470b0, 0x6a7dd0};
        for (unsigned kind = 0; kind != 3; ++kind)
            tables[kind][0xa8 / 4] = SnapshotImage().AddressBase() + targets[kind] - 0x400000;
        tables[3][0xa8 / 4] = Address(reinterpret_cast<void*>(&ScalarUnknownPredicate));
        for (unsigned row = 0; row != count; ++row) Kind(row, 0);
    }
    void* Node(unsigned row) { return nodes.data() + row * kStride; }
    void Kind(unsigned row, unsigned kind) { NativeField(Node(row), 0, Address(tables[kind])); }
    void Children(unsigned row, const std::uint32_t* children, unsigned count) {
        Kind(row, 2); NativeField(Node(row), 0x66c, count);
        NativeField(Node(row), 0x670, Address(children));
    }
};
struct ScalarCaptureFixture {
    NativeRecords native;
    float normal[16]{};
    SnapshotRegistry registry;
    BattleState state;
    BattlePresentation publication;
    Arena state_arena, presentation_arena;
    // Keep bulk fixtures off a combined case frame; destroy them first so Stop runs while
    // publication, source registration, and arenas are still alive.
    std::unique_ptr<SnapshotExecutable> executable_storage = std::make_unique<SnapshotExecutable>();
    SnapshotExecutable& executable = *executable_storage;
    explicit ScalarCaptureFixture(unsigned layout)
        : native(1, layout), state_arena(BattleState::StorageRequirement({1, 1, 0, 0, 0}), layout),
          presentation_arena(BattlePresentation::StorageRequirement(2, 1), layout + 1) {}
    void* Item() { return executable.item_records[1]; }
    bool Prepare(void* receiver) {
        normal[13] = 1;
        BattlePresentationPose pose{}; pose.active = 1; pose.heading = 0x1100;
        pose.position[0] = 10; pose.position[1] = 20; pose.position[2] = 30;
        SeedRenderRecord(native.semantic[0], 1, normal, pose);
        if (!executable.Prepare({nullptr, native.semantic[0]}, registry, 1)) return false;
        executable.item_vtable[0x20 / 4] = SnapshotImage().AddressBase() + 0x793770 - 0x400000;
        NativeField(Item(), 8, Address(receiver)); NativeField(Item(), 0x1b4, 91.125f);
        return state.Reset(state_arena.lease, {1, 1, 0, 0, 0}) &&
            publication.Reset(presentation_arena.lease, 2, 1) &&
            publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase()) &&
            CapturePublishedSet(state, 1, native, nullptr, 0);
    }
    bool Initialize() {
        return publication.BeginUpdate() && publication.Initialize(state) == BattlePresentationResult::Published;
    }
    bool Start(Pool& pool) {
        return executable.Start(publication, native.semantic[0], &pool, &SnapshotUnexpectedFailure,
                                const_cast<LONG*>(&executable.failures));
    }
    bool Output(Checks& check, float expected, const char* description) {
        const unsigned next = NativeValue<unsigned>(executable.y + 0xfc, 0x28);
        const bool fp = executable.ExecuteFp();
        const float actual = NativeValue<float>(executable.y + 0xfc + 0x2c + (next & 1) * 0x68, 0x28);
        return check.Require(fp && !executable.failures &&
                             NativeValue<unsigned>(executable.y + 0xfc, 0x28) == next + 1 &&
                             !std::memcmp(&actual, &expected, sizeof(actual)), description);
    }
};
bool ScalarLaneFaultPublication(Checks& check, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    void* inaccessible = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    if (!check.Require(inaccessible != nullptr, "scalar lane fault owns a PAGE_NOACCESS receiver")) return false;
    struct ReleasePage { void* page; ~ReleasePage() { VirtualFree(page, 0, MEM_RELEASE); } } release{inaccessible};
    for (unsigned partitions : {1u, 8u, 32u}) for (unsigned mode = 0; mode != 3; ++mode) {
        ScalarGraph graph(1); graph.Kind(0, 1);
        ScalarCaptureFixture fixture(layout + mode + partitions);
        const CapturePoolVariant variant{mode ? &pool.value : nullptr, partitions, mode == 2};
        if (!fixture.Prepare(graph.Node(0)) ||
            !fixture.publication.ConfigureSchedule(variant.pool, partitions) ||
            !fixture.publication.BeginUpdate() ||
            CapturePresentation(check, fixture.publication, fixture.state, variant) != BattlePresentationResult::Published)
            return false;
        const auto* old = fixture.publication.AcquireRead();
        if (!check.Require(old != nullptr, "scalar fault holds the preceding complete render bank")) return false;
        const std::vector<void*> sources{nullptr, fixture.native.semantic[0]};
        const auto before = PresentationInputsDigest(check, *old, sources);
        const auto tick = old->ModelTick(), sequence = old->PhaseSequence();
        NativeField(fixture.Item(), 8, Address(inaccessible));
        NativeField(fixture.native.semantic[0], 0x48, 99.0f);
        fixture.registry.SetContext(fixture.executable.context, 2);
        const bool rejected = fixture.publication.BeginUpdate() &&
            CapturePublishedSet(fixture.state, 2, fixture.native, nullptr, 0) &&
            CompletePublishedTick(fixture.state, 2) &&
            CapturePresentation(check, fixture.publication, fixture.state, variant, true) == BattlePresentationResult::Error;
        const auto* unavailable = fixture.publication.AcquireRead();
        check.Require(rejected && fixture.publication.Closed() && !unavailable &&
                      old->ModelTick() == tick && old->PhaseSequence() == sequence &&
                      PresentationInputsDigest(check, *old, sources) == before &&
                      fixture.executable.observation[11] == 0,
                      "visited scalar receiver lane fault joins then closes without native execution or replacing the held front");
        if (unavailable) fixture.publication.ReleaseRead(unavailable);
        fixture.publication.ReleaseRead(old);
        if (check.failures) return false;
    }
    digest.U32(0x53434650u);
    return true;
}
bool ScalarReadsetPublication(Checks& check, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    if (!ScalarLaneFaultPublication(check, pool, digest, layout)) return false;
    GuardedScalarReceiver short_receiver;
    if (!check.Require(short_receiver.record != nullptr,
                       "scalar NULL receiver has only its vptr readable before a real inaccessible page")) return false;
    ScalarGraph leaves(2); leaves.Kind(1, 1);
    NativeField(short_receiver.record, 0, Address(leaves.tables[0]));
    {
        ScalarCaptureFixture fixture(layout);
        if (!fixture.Prepare(short_receiver.record) || !fixture.Initialize() || !fixture.Start(pool)) return false;
        const float expected = NativeScalarOracle(fixture.Item());
        if (!fixture.Output(check, expected,
                            "NULL A8 capture and actual prepared scalar consume a four-byte receiver without extended flag reads")) return false;
        digest.Float(expected);
    }
    for (unsigned flags = 0; flags != 4; ++flags) {
        ScalarGraph graph(2); graph.Kind(0, 1);
        NativeField(graph.Node(0), 0x1d4, flags & 1 ? 0x80000000u : 0u);
        NativeField(graph.Node(0), 0x1d8, flags & 2 ? 4u : 7u);
        ScalarCaptureFixture fixture(layout + flags);
        if (!fixture.Prepare(graph.Node(0))) return false;
        NativeField(fixture.Item(), 0x1b4, 0.33333334f);
        const float published_value = NativeScalarOracle(fixture.Item());
        if (!fixture.Initialize() || !fixture.Start(pool)) return false;
        // Compute the independent native oracle before changing SIM, using the LATER render value.
        NativeField(fixture.Item(), 0x1b4, 12345.678f);
        const float later_value = NativeScalarOracle(fixture.Item());
        NativeField(graph.Node(0), 0x1d4, flags & 1 ? 0u : 1u);
        NativeField(graph.Node(0), 0x1d8, flags & 2 ? 7u : 4u);
        graph.Kind(0, 0);
        if (!check.Require(published_value != later_value, "render-owned scalar mutation changes the native oracle") ||
            !fixture.Output(check, later_value,
                            "all original receiver flag combinations survive postpublication SIM mutations while item1B4 stays consumer-timed")) return false;
        NativeField(fixture.Item(), 0x1b4, -0.000031415927f);
        // Restore only for the oracle; the prepared consumer still receives deliberately wrong live SIM.
        graph.Kind(0, 1);
        NativeField(graph.Node(0), 0x1d4, flags & 1 ? 0x80000000u : 0u);
        NativeField(graph.Node(0), 0x1d8, flags & 2 ? 4u : 7u);
        const float repeated = NativeScalarOracle(fixture.Item());
        graph.Kind(0, 3); NativeField(graph.Node(0), 0x1d4, flags & 1 ? 0u : 1u);
        NativeField(graph.Node(0), 0x1d8, flags & 2 ? 7u : 4u);
        scalar_unknown_calls = 0;
        if (!fixture.Output(check, repeated,
                            "a second prepared sample preserves native x87 multiplier ordering without revisiting a now-unknown A8") ||
            !check.Require(!scalar_unknown_calls && !fixture.executable.observation[11],
                           "known scalar capture and consumption never invoke native or overridden A8/render scalar callbacks")) return false;
        digest.Float(later_value); digest.Float(repeated);
    }
    // A returned SELF child cannot supply the ORIGINAL recursive receiver's flags.
    for (unsigned flags = 0; flags != 4; ++flags) {
        ScalarGraph graph(4); graph.Kind(1, 1);
        NativeField(graph.Node(0), 0x1d4, flags & 1 ? 1u : 0u);
        NativeField(graph.Node(0), 0x1d8, flags & 2 ? 4u : 0u);
        NativeField(graph.Node(1), 0x1d4, flags & 1 ? 0u : 1u);
        NativeField(graph.Node(1), 0x1d8, flags & 2 ? 0u : 4u);
        const std::uint32_t children[]{Address(graph.Node(2)), Address(graph.Node(1)), Address(graph.Node(3))};
        graph.Kind(3, 3); graph.Children(0, children, 3);
        ScalarCaptureFixture fixture(layout + flags);
        if (!fixture.Prepare(graph.Node(0))) return false;
        const float expected = NativeScalarOracle(fixture.Item());
        scalar_unknown_calls = 0;
        if (!fixture.Initialize() || !fixture.Start(pool) ||
            !fixture.Output(check, expected,
                            "ordered recursive true uses root flags rather than opposite returned-child flags and skips an unknown suffix") ||
            !check.Require(!scalar_unknown_calls, "an unvisited unknown recursive suffix is never called")) return false;
        digest.Float(expected);
    }
    {
        ScalarGraph graph(1);
        NativeField(short_receiver.record, 0, Address(graph.tables[1]));
        const std::uint32_t children[]{Address(short_receiver.record), Address(graph.Node(0))};
        graph.Children(0, children, 2);
        NativeField(graph.Node(0), 0x1d4, 1u); NativeField(graph.Node(0), 0x1d8, 4u);
        ScalarCaptureFixture fixture(layout);
        if (!fixture.Prepare(graph.Node(0))) return false;
        const float expected = NativeScalarOracle(fixture.Item());
        if (!fixture.Initialize() || !fixture.Start(pool) ||
            !fixture.Output(check, expected,
                            "a four-byte returned SELF child supplies only predicate truth; its unreachable cycle suffix and nonexistent extended flags are not read")) return false;
        digest.Float(expected);
    }
    for (unsigned shape = 0; shape != 4; ++shape) {
        constexpr unsigned depth = 1025, width = 513;
        ScalarGraph graph(depth + width + 4);
        std::vector<std::uint32_t> edges(depth + width + 4);
        graph.Kind(depth, 1);
        NativeField(graph.Node(0), 0x1d4, 1u); NativeField(graph.Node(0), 0x1d8, 4u);
        if (shape == 0) {
            for (unsigned row = 0; row != depth; ++row) {
                edges[row] = Address(graph.Node(row + 1)); graph.Children(row, &edges[row], 1);
            }
        } else if (shape == 1) {
            for (unsigned row = 0; row != width; ++row) edges[row] = Address(graph.Node(row + 1));
            graph.Kind(width, 1); edges[width] = Address(short_receiver.allocation + short_receiver.page_bytes);
            graph.Children(0, edges.data(), width + 1);
        } else if (shape == 2) {
            // A shared false subtree is reached twice before true; it is a DAG, not a cycle.
            const unsigned branch = depth + 1, shared = depth + 2;
            edges[0] = edges[1] = Address(graph.Node(branch)); edges[2] = Address(graph.Node(depth));
            edges[3] = edges[4] = Address(graph.Node(shared));
            graph.Children(0, edges.data(), 3); graph.Children(branch, &edges[3], 2);
            graph.Children(shared, nullptr, 0);
        } else {
            // The false deep branch must restore traversal state before a later recursive true branch.
            for (unsigned row = 1; row != depth; ++row) {
                edges[row + 2] = Address(graph.Node(row + 1)); graph.Children(row, &edges[row + 2], 1);
            }
            graph.Kind(depth, 0); graph.Kind(depth + 2, 1);
            edges[0] = Address(graph.Node(1)); edges[1] = Address(graph.Node(depth + 1));
            edges[2] = Address(graph.Node(depth + 2));
            graph.Children(0, edges.data(), 2); graph.Children(depth + 1, &edges[2], 1);
        }
        ScalarCaptureFixture fixture(layout + shape);
        if (!fixture.Prepare(graph.Node(0))) return false;
        const float expected = NativeScalarOracle(fixture.Item());
        if (!fixture.Initialize() || !fixture.Start(pool) ||
            !fixture.Output(check, expected,
                            "deep/wide ordered recursive graphs, repeated shared DAGs and restored sibling paths match the actual native scalar")) return false;
        digest.Float(expected);
    }
    {
        ScalarGraph graph(1); graph.Kind(0, 1);
        ScalarCaptureFixture fixture(layout);
        if (!fixture.Prepare(graph.Node(0))) return false;
        const float expected = NativeScalarOracle(fixture.Item());
        if (!fixture.Initialize() || !fixture.Start(pool) ||
            !fixture.Output(check, expected, "the known SELF body first publishes and reaches the actual prepared consumer")) return false;
        const auto* old = fixture.publication.AcquireRead();
        const auto* old_pose = old ? old->Find(1, fixture.native.semantic[0]) : nullptr;
        const auto old_tick = old ? old->ModelTick() : 0;
        const auto old_sequence = old ? old->PhaseSequence() : 0;
        const auto old_id = old_pose ? old_pose->id : BattleId{};
        NativeField(fixture.native.semantic[0], 0x48, 99.0f);
        scalar_unknown_calls = 0;
        bool rejected = false;
        {
            // This private image is already RWX; leave its protection unchanged. Scope-bound
            // restoration also runs on every ordinary failure path before later native cases.
            auto* body = SnapshotImage().base + 0x793770 - 0x400000;
            struct RestoreKnownBody {
                std::byte* body;
                std::byte original;
                ~RestoreKnownBody() {
                    *body = original;
                    FlushInstructionCache(GetCurrentProcess(), body, 1);
                }
            } restore{body, *body};
            *body ^= std::byte{1};
            fixture.registry.SetContext(fixture.executable.context, 2);
            rejected = fixture.publication.BeginUpdate() &&
                CapturePublishedSet(fixture.state, 2, fixture.native, nullptr, 0) &&
                CompletePublishedTick(fixture.state, 2) &&
                fixture.publication.FinishUpdate(fixture.state) == BattlePresentationResult::Error;
        }
        const auto* unavailable = fixture.publication.AcquireRead();
        const auto* unchanged_pose = old ? old->Find(1, fixture.native.semantic[0]) : nullptr;
        check.Require(rejected && fixture.publication.Closed() && !scalar_unknown_calls &&
                      old && !unavailable && old->ModelTick() == old_tick &&
                      old->PhaseSequence() == old_sequence && unchanged_pose &&
                      unchanged_pose->id.full_serial == old_id.full_serial &&
                      unchanged_pose->id.incarnation == old_id.incarnation &&
                      unchanged_pose->position[0] == 10.0f,
                      "a visited known body changed between attempts is reauthenticated and rejected without replacing the held published bank");
        if (unavailable) fixture.publication.ReleaseRead(unavailable);
        if (old) fixture.publication.ReleaseRead(old);
        if (check.failures) return false;
        digest.Float(expected);
    }
    for (unsigned bad_graph = 0; bad_graph != 4; ++bad_graph) {
        ScalarGraph graph(5); graph.Kind(0, 1);
        ScalarCaptureFixture fixture(layout + bad_graph);
        if (!fixture.Prepare(graph.Node(0)) || !fixture.Initialize()) return false;
        const auto* old = fixture.publication.AcquireRead();
        const auto* old_pose = old ? old->Find(1, fixture.native.semantic[0]) : nullptr;
        const auto old_tick = old ? old->ModelTick() : 0;
        const auto old_sequence = old ? old->PhaseSequence() : 0;
        const auto old_id = old_pose ? old_pose->id : BattleId{};
        NativeField(fixture.native.semantic[0], 0x48, 99.0f);
        std::uint32_t children[4]{};
        if (bad_graph == 0) graph.Kind(0, 3);
        if (bad_graph == 1) {
            children[0] = Address(graph.Node(1)); graph.Kind(1, 3); graph.Children(0, children, 1);
        }
        if (bad_graph == 2) {
            children[0] = Address(graph.Node(0)); graph.Children(0, children, 1);
        }
        if (bad_graph == 3) {
            children[0] = Address(graph.Node(1)); children[1] = Address(graph.Node(2));
            children[2] = Address(graph.Node(3)); children[3] = Address(graph.Node(1));
            graph.Children(0, children, 1); graph.Children(1, &children[1], 1);
            graph.Children(2, &children[2], 1); graph.Children(3, &children[3], 1);
        }
        scalar_unknown_calls = 0;
        fixture.registry.SetContext(fixture.executable.context, 2);
        const bool rejected = fixture.publication.BeginUpdate() &&
            CapturePublishedSet(fixture.state, 2, fixture.native, nullptr, 0) && CompletePublishedTick(fixture.state, 2) &&
            fixture.publication.FinishUpdate(fixture.state) == BattlePresentationResult::Error;
        const auto* unchanged = fixture.publication.AcquireRead();
        const auto* unchanged_pose = old ? old->Find(1, fixture.native.semantic[0]) : nullptr;
        check.Require(rejected && fixture.publication.Closed() && !scalar_unknown_calls &&
                      old && !unchanged && old->ModelTick() == old_tick &&
                      old->PhaseSequence() == old_sequence && unchanged_pose &&
                      unchanged_pose->id.full_serial == old_id.full_serial &&
                      unchanged_pose->position[0] == 10.0f &&
                      unchanged_pose->id.incarnation == old_id.incarnation,
                      "visited unknown root/child and reached self/long cycles fail capture without calling capabilities or replacing the held published bank");
        if (unchanged) fixture.publication.ReleaseRead(unchanged);
        if (old) fixture.publication.ReleaseRead(old);
        if (check.failures) return false;
        digest.U32(bad_graph);
    }
    for (unsigned opaque = 0; opaque != 2; ++opaque) for (unsigned receiver_change = 0; receiver_change != 2; ++receiver_change) {
        ScalarGraph graph(2); graph.Kind(0, 1); graph.Kind(1, 1);
        ScalarCaptureFixture fixture(layout);
        if (!fixture.Prepare(graph.Node(0))) return false;
        if (opaque) fixture.executable.item_vtable[0x20 / 4] = Address(reinterpret_cast<void*>(&SnapshotItemScalar));
        if (opaque) graph.Kind(0, 3); // Unknown scalar callbacks keep their original timing; no A8 walk is introduced.
        scalar_unknown_calls = 0;
        if (!fixture.Initialize() || !fixture.Start(pool)) return false;
        const auto selector = fixture.executable.item_vtable[0x20 / 4];
        if (receiver_change) NativeField(fixture.Item(), 8, Address(graph.Node(1)));
        else fixture.executable.item_vtable[0x20 / 4] = Address(reinterpret_cast<void*>(&SnapshotMutatingScalar));
        std::byte before_item[0x1b8], before_x[0xf0], before_y[0xfc];
        std::memcpy(before_item, fixture.Item(), sizeof(before_item));
        std::memcpy(before_x, fixture.executable.x + 0xf0, sizeof(before_x));
        std::memcpy(before_y, fixture.executable.y + 0xfc, sizeof(before_y));
        std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
        kntwr_snapshot_workers::Snapshot(before);
        const bool fp = fixture.executable.ExecuteFp();
        kntwr_snapshot_workers::Snapshot(after);
        if (!check.Require(fp && !fixture.executable.failures && !fixture.executable.observation[11] &&
                           after[3] == before[3] + 1 && after[15] == before[15] &&
                           !std::memcmp(before_item, fixture.Item(), sizeof(before_item)) &&
                           !std::memcmp(before_x, fixture.executable.x + 0xf0, sizeof(before_x)) &&
                           !std::memcmp(before_y, fixture.executable.y + 0xfc, sizeof(before_y)),
                           "known/opaque scalar selector or receiver mismatch defers the whole item before native output or callback writes")) return false;
        fixture.executable.item_vtable[0x20 / 4] = selector;
        NativeField(fixture.Item(), 8, Address(graph.Node(0)));
        const float expected = opaque ? 3.25f : NativeScalarOracle(fixture.Item());
        if (!fixture.Output(check, expected, "restoring exact scalar identity resumes the immutable item without republishing") ||
            !check.Require(!scalar_unknown_calls && fixture.executable.observation[11] == opaque,
                           "unknown scalar callbacks run exactly once at render consumption, never during capture or identity deferral")) return false;
        digest.U32(opaque); digest.U32(receiver_change); digest.Float(expected);
    }
    return check.failures == 0;
}
bool LateIdentityPublication(Checks& check, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    const BattleStateCapacity capacity{3, 3, 0, 0, 0};
    Arena state_arena(BattleState::StorageRequirement(capacity), layout);
    Arena presentation_arena(BattlePresentation::StorageRequirement(4, 3), layout + 1);
    NativeRecords native(3, layout);
    SnapshotExecutable executable; SnapshotRegistry registry;
    BattleState state; BattlePresentation publication;
    float normal[16]{}; normal[13] = 1;
    BattlePresentationPose pose{}; pose.active = 1; pose.heading = 0x1100;
    for (unsigned row = 0; row != 3; ++row) {
        pose.position[0] = 10.0f + row * 11; pose.position[1] = 20.0f + row;
        pose.position[2] = 30.0f + row;
        SeedRenderRecord(native.semantic[row], row ? 2 : 1, normal, pose);
    }
    const std::vector<void*> initial_map{nullptr, native.semantic[0], nullptr, nullptr};
    if (!executable.Prepare(initial_map, registry, 1)) return false;
    const unsigned initial[]{0};
    if (!state.Reset(state_arena.lease, capacity) || !publication.Reset(presentation_arena.lease, 4, 3) ||
        !publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase()) ||
        !publication.BeginUpdate() || !CapturePublishedSet(state, 1, native, initial, 1) ||
        publication.Initialize(state) != BattlePresentationResult::Published ||
        !executable.Start(publication, native.semantic[0], &pool, &SnapshotUnexpectedFailure,
                          const_cast<LONG*>(&executable.failures), 2)) return false;
    const auto* first = publication.AcquireRead();
    if (!check.Require(first && first->Find(1, native.semantic[0]) && !first->Find(2, native.semantic[1]),
                       "completed sparse generation omits unregistered renderer-only births")) return false;
    auto SeedConstructor = [&](unsigned slot, float marker) {
        auto* x = executable.x + slot * 0xf0; auto* y = executable.y + slot * 0xfc;
        NativeField(x, 0x5c, 0u); NativeField(y, 0x28, 0u);
        for (unsigned version = 0; version != 2; ++version) {
            NativeField(x, 0x60 + version * 36, marker);
            NativeField(x, 0x64 + version * 36, marker + 1);
            NativeField(x, 0x72 + version * 36, std::uint16_t{0x2211});
            NativeField(y, 0x2c + version * 104, marker + 2);
        }
    };
    if (!publication.BeginUpdate() || !CapturePublishedSet(state, 2, native, initial, 1) ||
        !CompletePublishedTick(state, 2)) { publication.ReleaseRead(first); return false; }
    // Native tail runs after Movement has committed, without recapturing SIM state.
    NativeField(native.semantic[0], 0x48, 71.0f);
    NativeField(native.semantic[0], 0x4c, 72.0f);
    NativeField(native.semantic[0], 0x50, 73.0f);
    NativeField(native.semantic[0], 0x64, std::uint16_t{0x4321});
    NativeField(native.semantic[0], 0x30, std::uint8_t{0});
    NativeField(native.semantic[1], 0x48, 81.0f);
    executable.SetSlot(2, native.semantic[1], registry);
    SeedConstructor(2, 123);
    std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
    kntwr_snapshot_workers::Snapshot(before);
    const bool first_frame_restored = executable.ExecuteFp();
    const bool second_frame_restored = executable.ExecuteFp();
    kntwr_snapshot_workers::Snapshot(after);
    if (!check.Require(first_frame_restored && second_frame_restored,
                       "same-tick late birth frames preserve caller arithmetic controls and x87 stack") ||
        !check.Require(!executable.failures && after[3] - before[3] == 4 && after[15] - before[15] == 2 &&
                       NativeValue<unsigned>(executable.x + 2 * 0xf0, 0x5c) == 0 &&
                       NativeValue<unsigned>(executable.y + 2 * 0xfc, 0x28) == 0 &&
                       NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 123 &&
                       NativeValue<float>(executable.x + 2 * 0xf0, 0x84) == 123 &&
                       NativeValue<float>(executable.y + 2 * 0xfc, 0x2c) == 125 &&
                       executable.additional[0][11] == 0 && !first->Find(2, native.semantic[1]),
                       "post-capture registration preserves both constructor history slots and invokes no native callback while deferred")) {
        publication.ReleaseRead(first); return false;
    }
    registry.SetContext(executable.context, 2);
    if (publication.FinishUpdate(state) != BattlePresentationResult::Published) {
        publication.ReleaseRead(first); return false;
    }
    const auto* second = publication.AcquireRead();
    const auto* born = second ? second->Find(2, native.semantic[1]) : nullptr;
    const auto* fresh = second ? second->Find(1, native.semantic[0]) : nullptr;
    const auto* old_pose = first->Find(1, native.semantic[0]);
    check.Require(fresh && fresh->position[0] == 71 && fresh->position[1] == 72 &&
                  fresh->position[2] == 73 && fresh->heading == 0x4321 && !fresh->active &&
                  second->Inputs(fresh)->shared_battle_identity && fresh->id == old_pose->id &&
                  state.Hot().x[0] == 10 && state.Hot().y[0] == 20 && state.Hot().z[0] == 30 &&
                  state.Hot().headings[0] == 0x1100 && state.Hot().active[0] == 1 &&
                  old_pose->position[0] == 10 && old_pose->position[1] == 20 &&
                  old_pose->position[2] == 30 && old_pose->heading == 0x1100 && old_pose->active == 1,
                  "post-Movement native tail publishes fresh xyz/heading/active with committed SIM identity and unchanged Hot/leased front");
    check.Require(born && born->position[0] == 81 && !second->Inputs(born)->shared_battle_identity &&
                  BattleIdentityFindCurrent(state, 2) == kNoBattleIndex,
                  "post-Movement registration and tail pose publish a renderer-only birth without inventing battle actions");
    check.Require(executable.ExecuteFp() && NativeValue<unsigned>(executable.x + 2 * 0xf0, 0x5c) == 1 &&
                  NativeValue<unsigned>(executable.y + 2 * 0xfc, 0x28) == 1 &&
                  NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 81 && executable.additional[0][11] == 1,
                  "actual immutable X/Y producer replaces constructor history only after the birth is completed-published");
    const auto* tail_x = executable.x + 0xf0;
    const auto* tail_y = executable.y + 0xfc;
    check.Require(NativeValue<float>(tail_x, 0x60) == 71 && NativeValue<float>(tail_x, 0x64) == 72 &&
                  NativeValue<float>(tail_x, 0x68) == 73 && NativeValue<std::uint16_t>(tail_x, 0x72) == 0x4321 &&
                  !NativeValue<std::uint8_t>(tail_x, 0x7c) &&
                  NativeValue<std::uint16_t>(tail_y, 0xa) == 0x4321 &&
                  NativeValue<unsigned>(tail_y, 0x28) == 3,
                  "actual X/Y producers consume post-Movement native pose and inactive-event state rather than committed Hot");
    if (fresh) {
        digest.Id(fresh->id);
        for (float coordinate : fresh->position) digest.Float(coordinate);
        digest.U32(fresh->heading); digest.U32(fresh->active);
    }
    const BattleId born_id = born ? born->id : BattleId{};
    publication.ReleaseRead(first);
    if (!publication.BeginUpdate()) { if (second) publication.ReleaseRead(second); return false; }
    if (!CapturePublishedSet(state, 3, native, nullptr, 0) || !CompletePublishedTick(state, 3)) {
        if (second) publication.ReleaseRead(second); return false;
    }
    NativeField(native.semantic[2], 0x48, 91.0f);
    executable.SetSlot(1, nullptr, registry);
    std::byte rebound_item[0x100]{};
    NativeField(rebound_item, 0, Address(executable.item_vtable));
    NativeField(rebound_item, 4, Address(registry.root.data()));
    NativeField(rebound_item, 8, Address(native.semantic[2]));
    NativeField(rebound_item, 0x14, Address(executable.x + 2 * 0xf0));
    NativeField(rebound_item, 0x18, Address(executable.y + 2 * 0xfc));
    NativeField(rebound_item, 0xe0, Address(executable.additional[0]));
    executable.items[2] = Address(rebound_item);
    NativeField(executable.y + 2 * 0xfc, 0, Address(native.semantic[2]));
    SeedConstructor(2, 234);
    check.Require(executable.ExecuteFp() && NativeValue<unsigned>(executable.x + 2 * 0xf0, 0x5c) == 0 &&
                  NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 234 &&
                  NativeValue<float>(executable.y + 2 * 0xfc, 0x2c) == 236 && executable.additional[0][11] == 1,
                  "different-item same-slot rebinding preserves real constructor pose until its own completed publication");
    registry.SetContext(executable.context, 3);
    if (publication.FinishUpdate(state) != BattlePresentationResult::Published) {
        if (second) publication.ReleaseRead(second); return false;
    }
    const auto* third = publication.AcquireRead();
    const auto* rebound = third ? third->Find(2, native.semantic[2]) : nullptr;
    check.Require(second && second->Find(2, native.semantic[1]) &&
                  second->Find(2, native.semantic[1])->position[0] == 81 && !second->Find(2, native.semantic[2]) &&
                  rebound && rebound->position[0] == 91 && rebound->id.incarnation != born_id.incarnation &&
                  !third->Find(2, native.semantic[1]) && !third->Find(1, native.semantic[0]),
                  "held generations keep exact old bindings while completed retirement/rebind publishes a fresh renderer incarnation");
    check.Require(executable.ExecuteFp() && NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 91 &&
                  NativeValue<unsigned>(executable.y + 2 * 0xfc, 0x28) == 1 && executable.additional[0][11] == 2,
                  "actual prepared consumer serves the newly completed rebound, not the displaced record");
    if (rebound) { digest.Id(rebound->id); digest.Float(rebound->position[0]); }
    if (second) publication.ReleaseRead(second);
    if (third) publication.ReleaseRead(third);
    executable.SetSlot(2, native.semantic[1], registry);
    SeedConstructor(2, 345);
    check.Require(executable.ExecuteFp(), "a different late item starts a fresh deferral at tick three");
    auto PublishEmpty = [&](unsigned tick) {
        executable.items[2] = 0;
        registry.SetContext(executable.context, tick);
        return publication.BeginUpdate() && CapturePublishedSet(state, tick, native, nullptr, 0) &&
               CompletePublishedTick(state, tick) && publication.FinishUpdate(state) == BattlePresentationResult::Published;
    };
    if (!PublishEmpty(6)) return false;
    executable.items[2] = Address(rebound_item);
    NativeField(executable.y + 2 * 0xfc, 0, Address(native.semantic[2]));
    check.Require(executable.ExecuteFp() && !executable.failures &&
                  NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 345,
                  "a new item at an old deferred slot gets its own first-miss deadline rather than inheriting a stale item's age");
    executable.items[2] = 0;
    check.Require(executable.ExecuteFp(), "visiting an empty slot clears its old deferral identity");
    if (!PublishEmpty(9)) return false;
    executable.items[2] = Address(rebound_item);
    check.Require(executable.ExecuteFp() && !executable.failures &&
                  NativeValue<float>(executable.x + 2 * 0xf0, 0x60) == 345,
                  "an emptied and later reused item starts a new legal deferral even after two model-tick advances");
    const auto* completed = publication.AcquireRead();
    const auto completed_sequence = completed ? completed->PhaseSequence() : 0;
    const auto completed_tick = completed ? completed->ModelTick() : 0;
    registry.Retire();
    const bool retired_update = registry.retired && publication.BeginUpdate() &&
        CapturePublishedSet(state, 10, native, nullptr, 0) && CompletePublishedTick(state, 10) &&
        publication.FinishUpdate(state) == BattlePresentationResult::Retired;
    const auto* unchanged = publication.AcquireRead();
    check.Require(retired_update && !publication.Closed() && completed && unchanged == completed &&
                  unchanged->PhaseSequence() == completed_sequence && unchanged->ModelTick() == completed_tick,
                  "authoritative system retirement completes the update without installing an empty frame or advancing completed-frame evidence");
    if (unchanged) publication.ReleaseRead(unchanged);
    if (completed) publication.ReleaseRead(completed);
    kntwr_snapshot_workers::Snapshot(before);
    const LONG original_calls = InterlockedCompareExchange(&snapshot_original_calls, 0, 0);
    const auto saved_owner = executable.task[4], saved_map = executable.context[0x1c / 4];
    const auto saved_count = executable.context[0x18 / 4];
    // Keep the real opaque task context value; retired native storage is no longer walkable.
    executable.task[4] = 1; executable.context[0x1c / 4] = 1; executable.context[0x18 / 4] = ~0u;
    const bool retired_fp = executable.ExecuteFp();
    executable.task[4] = saved_owner; executable.context[0x1c / 4] = saved_map;
    executable.context[0x18 / 4] = saved_count;
    kntwr_snapshot_workers::Snapshot(after);
    check.Require(retired_fp && !executable.failures && after[3] == before[3] && after[15] == before[15] &&
                  InterlockedCompareExchange(&snapshot_original_calls, 0, 0) == original_calls,
                  "a retired selected source restores caller FP without reading dead native owner/map/count, producing, deferring, or stale-forwarding the original task");
    kntwr_snapshot_workers::Stop();
    publication.CancelUpdate();
    return check.failures == 0;
}
bool ReboundRelatedPublication(Checks& check, Pool& pool, CanonicalDigest& digest, unsigned layout) {
    for (unsigned parent_case : {0u, 1u}) for (unsigned fast : {0u, 1u}) {
        NativeRecords native(3, layout);
        float normal[16]{}; normal[13] = 1;
        BattlePresentationPose pose{}; pose.active = 1; pose.heading = 0x1100;
        for (unsigned row = 0; row != 3; ++row) {
            pose.position[0] = 10.0f + 11 * row; pose.position[1] = 20.0f + row;
            pose.position[2] = 30.0f + row;
            SeedRenderRecord(native.semantic[row], row ? 2 : 1, normal, pose);
            NativeField(native.semantic[row], 0, SnapshotImage().AddressBase() + 0x132ba04 - 0x400000);
        }
        const unsigned relationship = parent_case ? 0x1d0 : 0x1ec;
        NativeField(native.semantic[0], relationship, Address(native.semantic[1]));
        SnapshotExecutable executable; SnapshotRegistry registry;
        const std::vector<void*> records{nullptr, native.semantic[0], native.semantic[1]};
        if (!executable.Prepare(records, registry, 1)) return false;
        executable.task[1] = 2; // visit only the source; the target is a real registered item, not another task action.
        executable.fast_context[0x228] = static_cast<std::byte>(fast);
        executable.item_vtable[8 / 4] = Address(reinterpret_cast<void*>(&SnapshotParentPose));
        std::byte dirty_wrapper[0x20]{}, posture_wrapper[0x20]{};
        NativeField(executable.item_records[1], 0xa8, Address(dirty_wrapper));
        NativeField(executable.item_records[1], 0xd4, Address(posture_wrapper));
        auto* source_x = executable.x + 0xf0;
        auto* source_y = executable.y + 0xfc;
        auto* source_item = executable.item_records[1];
        NativeField(source_x, 0x5c, 7u); NativeField(source_y, 0x28, 9u);
        NativeField(source_y, 4, 0xfeedu); NativeField(source_y, 0xa, std::uint16_t{0xbeef});
        for (unsigned version = 0; version != 2; ++version) {
            NativeField(source_x, 0x60 + version * 36, 123.0f + version);
            NativeField(source_y, 0x2c + version * 104, 234.0f + version);
        }
        NativeField(source_y, 0x10, 345.0f); NativeField(source_y, 0x14, 346.0f);
        NativeField(source_y, 0x18, 347.0f);
        const BattleStateCapacity capacity{1, 1, 0, 0, 0};
        Arena state_arena(BattleState::StorageRequirement(capacity), layout);
        Arena presentation_arena(BattlePresentation::StorageRequirement(3, 1), layout + 1);
        BattleState state; BattlePresentation publication;
        const unsigned source_row[]{0};
        if (!state.Reset(state_arena.lease, capacity) || !publication.Reset(presentation_arena.lease, 3, 1) ||
            !publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase()) ||
            !publication.BeginUpdate() || !CapturePublishedSet(state, 1, native, source_row, 1) ||
            publication.Initialize(state) != BattlePresentationResult::Published) return false;
        const auto* captured = publication.AcquireRead();
        const auto* captured_source = captured ? captured->Find(1, native.semantic[0]) : nullptr;
        const auto* captured_input = captured_source ? captured->Inputs(captured_source) : nullptr;
        check.Require(captured_input && (parent_case ? captured_input->parent_record : captured_input->relation_record) ==
                      native.semantic[1] && (parent_case || captured_input->relation_eligible),
                      "the completed source captures an actual parent or eligible relation identity");
        if (captured) publication.ReleaseRead(captured);
        std::byte rebound_item[0x100]{};
        NativeField(rebound_item, 0, Address(executable.item_vtable));
        NativeField(rebound_item, 4, Address(registry.root.data()));
        NativeField(rebound_item, 8, Address(native.semantic[2]));
        NativeField(rebound_item, 0x14, Address(executable.x + 2 * 0xf0));
        NativeField(rebound_item, 0x18, Address(executable.y + 2 * 0xfc));
        NativeField(rebound_item, 0xe0, Address(executable.additional[0]));
        NativeField(rebound_item, 0x28, 81.0f); NativeField(rebound_item, 0x38, 82.0f);
        NativeField(rebound_item, 0x48, 83.0f);
        executable.items[2] = Address(rebound_item);
        NativeField(executable.y + 2 * 0xfc, 0, Address(native.semantic[2]));
        auto* target_x = executable.x + 2 * 0xf0;
        NativeField(target_x, 0xd0, 1.0f); NativeField(target_x, 0xe8, 0x5a5a5a5au);
        std::byte before_x[0xf0], before_y[0xfc], before_item[0x100];
        std::memcpy(before_x, source_x, sizeof(before_x));
        std::memcpy(before_y, source_y, sizeof(before_y));
        std::memcpy(before_item, source_item, sizeof(before_item));
        if (!executable.Start(publication, native.semantic[0], &pool, &SnapshotUnexpectedFailure,
                              const_cast<LONG*>(&executable.failures), 1)) return false;
        std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
        kntwr_snapshot_workers::Snapshot(before);
        check.Require(executable.ExecuteFp(), "related-slot deferral preserves the prepared caller's arithmetic controls and x87 stack");
        kntwr_snapshot_workers::Snapshot(after);
        check.Require(!executable.failures && after[3] - before[3] == 1 && after[15] == before[15] &&
                      !std::memcmp(before_x, source_x, sizeof(before_x)) &&
                      !std::memcmp(before_y, source_y, sizeof(before_y)) &&
                      !std::memcmp(before_item, source_item, sizeof(before_item)) &&
                      NativeValue<unsigned>(target_x, 0xe8) == 0x5a5a5a5au &&
                      executable.observation[11] == 0 && executable.additional[0][10] == 0 &&
                      executable.additional[0][11] == 0,
                      "rebound captured parent/relation defers the whole source before header, history, counter, pending-link, target-E8 or native-callback writes in normal and fast contexts");
        NativeField(native.semantic[0], relationship, Address(native.semantic[2]));
        registry.SetContext(executable.context, 2);
        if (!publication.BeginUpdate() || !CapturePublishedSet(state, 2, native, source_row, 1) ||
            !CompletePublishedTick(state, 2) || publication.FinishUpdate(state) != BattlePresentationResult::Published) return false;
        check.Require(executable.ExecuteFp() && !executable.failures && executable.observation[11] == 1 &&
                      NativeValue<unsigned>(source_x, 0x5c) == 8 && NativeValue<unsigned>(source_y, 0x28) == 10,
                      "the next coherent publication resumes the source against the actual replacement target");
        if (parent_case) {
            check.Require(executable.additional[0][10] == 1 &&
                          NativeValue<float>(source_y, 0x10) == 81 && NativeValue<float>(source_y, 0x14) == 82 &&
                          NativeValue<float>(source_y, 0x18) == 83,
                          "resumed parent sampling invokes only the newly captured target item and consumes its real render pose");
            for (unsigned offset : {0x10u, 0x14u, 0x18u}) digest.Float(NativeValue<float>(source_y, offset));
        } else {
            check.Require(NativeValue<unsigned>(source_item, 0xf8) == Address(rebound_item) &&
                          NativeValue<unsigned>(source_x, 0xcc) == (fast ? Address(rebound_item) : 0u) &&
                          NativeValue<std::uint8_t>(target_x, 0xe8) == (fast ? 1 : 0x5a) &&
                          NativeValue<std::uint8_t>(dirty_wrapper, 0x14) == fast,
                          "resumed eligible relation selects the replacement and fast mode executes the genuine native link helper");
            digest.U32(NativeValue<std::uint8_t>(target_x, 0xe8));
        }
        digest.U32(parent_case); digest.U32(fast);
        digest.U32(NativeValue<unsigned>(source_x, 0x5c));
        digest.U32(NativeValue<unsigned>(source_y, 0x28));
        executable.SetSlot(2, nullptr, registry);
        NativeField(source_item, 0xf8, 0u); NativeField(source_x, 0xcc, 0u);
        const unsigned parent_calls = executable.additional[0][10];
        for (unsigned empty_tick : {3u, 4u, 5u}) {
            registry.SetContext(executable.context, empty_tick);
            if (!publication.BeginUpdate() || !CapturePublishedSet(state, empty_tick, native, source_row, 1) ||
                !CompletePublishedTick(state, empty_tick) || publication.FinishUpdate(state) != BattlePresentationResult::Published) return false;
            kntwr_snapshot_workers::Snapshot(before);
            check.Require(executable.ExecuteFp(), "a persistently unregistered parent/relation target is a legitimate native skip");
            kntwr_snapshot_workers::Snapshot(after);
            check.Require(!executable.failures && after[15] == before[15] + 1 &&
                          executable.observation[11] == empty_tick - 1 &&
                          executable.additional[0][10] == parent_calls &&
                          NativeValue<unsigned>(source_x, 0x5c) == empty_tick + 6 &&
                          NativeValue<unsigned>(source_y, 0x28) == empty_tick + 8 &&
                          !NativeValue<unsigned>(source_item, 0xf8) && !NativeValue<unsigned>(source_x, 0xcc),
                          "empty completed and current target slots keep producing across three model ticks without callbacks, deferral age failure or a fabricated link in either context");
        }
        digest.U32(executable.observation[11]);
        kntwr_snapshot_workers::Stop();
        publication.CancelUpdate();
    }
    return check.failures == 0;
}
constexpr unsigned kFormationMen = 12;
struct FormationNativeCalls {
    NativeRecords* men = nullptr;
    unsigned count = 0, calls = 0, mutations = 0, bad = 0, allocations = 0, frees = 0, live = 0;
    DWORD owner = 0;
    bool owned = true, mutate = false, anchored = false;
    float x[kFormationMen]{}, z[kFormationMen]{};
};
FormationNativeCalls* formation_native_calls = nullptr;
std::uint8_t __fastcall FormationAnchored(void* receiver, void*) {
    auto& call = *formation_native_calls;
    unsigned row = 0;
    while (row != call.count && call.men->semantic[row] != receiver) ++row;
    if (row == call.count || GetCurrentThreadId() != call.owner ||
        (call.owned && (ControlWord() != 0x027f || (_mm_getcsr() & 0xffc0u) != 0x1f80u))) ++call.bad;
    ++call.calls;
    if (call.mutate && !call.mutations) {
        ++call.mutations;
        for (unsigned i = 0; i != call.count; ++i) {
            NativeField(call.men->semantic[i], 0x48, call.x[i]);
            NativeField(call.men->semantic[i], 0x50, call.z[i]);
        }
    }
    if (call.owned) { SetControlWord(0x0e7f); _mm_setcsr(0x7f80); }
    return call.anchored ? 1 : 0;
}
void* __cdecl FormationAllocate(std::size_t bytes, void*) {
    void* result = std::malloc(bytes ? bytes : 1);
    if (result) { ++formation_native_calls->allocations; ++formation_native_calls->live; }
    return result;
}
void __cdecl FormationFree(void* pointer) {
    if (pointer) { ++formation_native_calls->frees; --formation_native_calls->live; }
    std::free(pointer);
}
struct FormationNativeGlue {
    SnapshotNativeImage& image;
    unsigned char allocation[7]{}, release[7]{};
    std::uint32_t angle[2]{};
    bool installed = false;
    explicit FormationNativeGlue(SnapshotNativeImage& source) : image(source) {}
    bool Install() {
        auto* a = image.base + 0xff7f20 - 0x400000;
        auto* f = image.base + 0xff7ef0 - 0x400000;
        std::memcpy(allocation, a, sizeof(allocation)); std::memcpy(release, f, sizeof(release));
        std::memcpy(angle, image.base + 0x176cff8 - 0x400000, sizeof(angle));
        const auto alloc = Address(reinterpret_cast<void*>(&FormationAllocate));
        const auto free = Address(reinterpret_cast<void*>(&FormationFree));
        a[0] = f[0] = std::byte{0xb8};
        std::memcpy(a + 1, &alloc, 4); std::memcpy(f + 1, &free, 4);
        a[5] = f[5] = std::byte{0xff}; a[6] = f[6] = std::byte{0xe0};
        image.Set(0x176cff8, 0.0f); image.Set(0x176cffc, 1.0f);
        installed = true;
        return FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0;
    }
    ~FormationNativeGlue() {
        if (!installed) return;
        std::memcpy(image.base + 0xff7f20 - 0x400000, allocation, sizeof(allocation));
        std::memcpy(image.base + 0xff7ef0 - 0x400000, release, sizeof(release));
        std::memcpy(image.base + 0x176cff8 - 0x400000, angle, sizeof(angle));
        FlushInstructionCache(GetCurrentProcess(), nullptr, 0);
    }
};
struct NativeFormationFixture {
    NativeRecords men;
    std::uint32_t formation[0x2800 / 4]{}, unit[0x1000 / 4]{}, side[0x100 / 4]{};
    std::uint32_t members[kFormationMen]{}, entries[3 * kFormationMen]{}, slots[6]{};
    std::byte slot_records[36 * kFormationMen]{};
    std::uint32_t man_vtable[0xf8 / 4]{}, layout_vtable[0x28 / 4]{}, layout[6]{};
    std::uint32_t tick_root[3]{}, tick_model[0x5c / 4]{}, cache[2]{};
    std::uint32_t child[0x98 / 4]{}, children[1]{}, container[0x3c / 4]{};
    std::uint32_t terrain_x[0xb8 / 4]{}, terrain_t[2]{}, terrain_u[4]{}, terrain_q[0xa0 / 4]{}, terrain_h[0x28 / 4]{};
    float terrain_samples[128]{};
    FormationNativeCalls calls;
    explicit NativeFormationFixture(unsigned allocation_layout) : men(kFormationMen, allocation_layout) {
        calls.men = &men; calls.owner = GetCurrentThreadId();
        formation[4 / 4] = Address(tick_root); tick_root[8 / 4] = Address(tick_model);
        tick_model[0x58 / 4] = 777;
        formation[0x14 / 4] = kFormationMen; formation[0x1c / 4] = Address(members);
        formation[0x510 / 4] = Address(unit); formation[0x628 / 4] = Address(layout);
        formation[0x51c / 4] = kFormationMen; formation[0x524 / 4] = Address(entries);
        cache[1] = Address(formation); unit[0x2c / 4] = Address(side); side[0x1c / 4] = 2;
        man_vtable[0xf4 / 4] = Address(reinterpret_cast<void*>(&FormationAnchored));
        layout[0] = Address(layout_vtable);
        for (unsigned offset : {8u, 0xcu, 0x10u, 0x14u}) NativeField(layout, offset, 1.0f);
        children[0] = Address(child); container[0x10 / 4] = 1; container[0x14 / 4] = Address(children);
        child[0] = Va(0x1333944);
        NativeField(child, 0x14, 120.0f); NativeField(child, 0x60, 1.0f);
        NativeField(child, 0x70, 120.0f); NativeField(child, 0x8c, 1.0f);
        child[0x1c / 4] = Address(terrain_x);
        terrain_x[0xb4 / 4] = Address(terrain_t); terrain_t[0] = Address(terrain_u);
        terrain_u[8 / 4] = Address(terrain_q); terrain_q[0x9c / 4] = Address(terrain_h);
        terrain_h[0] = Address(terrain_samples); terrain_h[8 / 4] = 1; terrain_h[0x14 / 4] = 1;
        for (unsigned offset : {0x1cu, 0x20u, 0x24u}) NativeField(terrain_h, offset, 1.0f);
    }
    std::uint32_t Va(unsigned preferred) const { return SnapshotImage().AddressBase() + preferred - 0x400000; }
    std::uint32_t EntryVector() const { return Address(formation) + 0x518; }
    void Reset(unsigned count, bool markers = false) {
        formation[0x18 / 4] = count; formation[0x520 / 4] = 0; formation[0x2784 / 4] = 0xdeadbeef;
        slots[1] = slots[2] = count; slots[3] = Address(slot_records);
        layout_vtable[0x24 / 4] = Va(markers ? 0x18ed200 : 0x62fd60);
        calls.count = count; calls.calls = calls.mutations = calls.bad = 0;
        calls.owned = true; calls.mutate = false; calls.anchored = false;
        for (unsigned i = 0; i != count; ++i) {
            std::memset(men.semantic[i], 0, 0x700); men.Serial(i, i + 501);
            const auto table = markers ? Va(i < 2 ? 0x134841c : 0x1333714) : Address(man_vtable);
            NativeField(men.semantic[i], 0, table);
            NativeField(men.semantic[i], 0x48, 10.0f * i);
            NativeField(men.semantic[i], 0x66c, 0x57460000u + (i == 0 ? 1u : i == 1 ? 2u : 0u));
            members[i] = Address(men.semantic[i]);
            NativeField(slot_records, 36 * i + 4, 10.0f * i);
        }
    }
    unsigned Man(std::uint32_t pointer) const {
        for (unsigned i = 0; i != calls.count; ++i) if (Address(men.semantic[i]) == pointer) return i;
        return kNoBattleIndex;
    }
    bool Entries(Checks& check, CanonicalDigest& digest, const unsigned* expected, bool static_slots = true) {
        if (!check.Require(formation[0x520 / 4] == calls.count,
                           "the real native entry vector contains every assigned receiver")) return false;
        unsigned seen = 0;
        for (unsigned i = 0; i != calls.count; ++i) {
            const unsigned man = Man(entries[3 * i]);
            if (!check.Require(man < calls.count && !(seen & (1u << man)) && (!expected || man == expected[i]),
                               "published native entries are the expected complete receiver permutation")) return false;
            seen |= 1u << man;
            if (static_slots && !check.Require(entries[3 * i + 1] == Address(slot_records) + 36 * i,
                                              "assignment preserves the actual native slot pointer for each entry")) return false;
            digest.U32(man);
            const float cost = NativeValue<float>(entries, 12 * i + 8);
            check.Require((NativeValue<std::uint32_t>(entries, 12 * i + 8) & 0x7f800000u) != 0x7f800000u,
                          "actual assignment publishes a finite native pair cost");
            digest.Float(cost);
        }
        return true;
    }
};
bool FormationConsumers(Checks& check, CanonicalDigest& digest, unsigned layout,
                        const BattleBinding& binding, volatile std::uint32_t& tick_owner,
                        volatile std::uint32_t& epoch_mask) {
    NativeFormationFixture fixture(layout);
    struct ClearCalls { ~ClearCalls() { formation_native_calls = nullptr; } } clear;
    formation_native_calls = &fixture.calls;
    FormationNativeGlue glue(SnapshotImage());
    if (!check.Require(glue.Install(), "real native generator allocation glue binds the existing private image")) return false;
    auto Evidence = [&](const std::uint32_t* before, unsigned rows, unsigned entries) {
        std::uint32_t after[kBattleReceiptWords]{};
        kntwr_battle::Snapshot(after);
        check.Require(after[24] == before[24] + 1 && after[25] == before[25] + 1 &&
                      after[26] == before[26] + rows && after[27] == before[27] + entries,
                      "native entry publication earns one real assignment, solve, padded cost-row fill and entry receipt");
        for (unsigned i = 24; i != 28; ++i) digest.U32(after[i] - before[i]);
    };
    auto Reverse = [&] {
        fixture.calls.mutate = true;
        for (unsigned i = 0; i != fixture.calls.count; ++i) fixture.calls.x[i] = 10.0f * (fixture.calls.count - 1 - i);
    };
    unsigned reverse[kFormationMen]{};
    for (unsigned i = 0; i != kFormationMen; ++i) reverse[i] = kFormationMen - 1 - i;
    std::uint32_t before[kBattleReceiptWords]{}, after[kBattleReceiptWords]{};
    fixture.Reset(kFormationMen); Reverse(); EstablishBattleFp();
    kntwr_battle::Snapshot(before);
    formation::AssignStockGate(fixture.formation, nullptr, Address(fixture.slots), 1, fixture.EntryVector(), UINT32_MAX);
    if (!fixture.Entries(check, digest, reverse)) return false;
    check.Require(!fixture.calls.bad && fixture.calls.mutations && fixture.calls.calls == 2 * kFormationMen &&
                  ControlWord() == 0x027f && (_mm_getcsr() & 0xffc0u) == 0x1f80u,
                  "actual native predicates run on the owner with canonical arithmetic and fresh mutated poses reach the owned multirange solve");
    Evidence(before, 16, kFormationMen);
    for (unsigned overlay = 0; overlay != 2; ++overlay) {
        fixture.Reset(4, true);
        NativeField(fixture.men.semantic[1], 0x48, 30.0f);
        NativeField(fixture.men.semantic[2], 0x48, 10.0f);
        NativeField(fixture.men.semantic[3], 0x48, 20.0f);
        EstablishBattleFp(); kntwr_battle::Snapshot(before);
        const auto gate = overlay ? &formation::AssignOverlayGate : &formation::AssignStockGate;
        gate(fixture.formation, nullptr, Address(fixture.slots), 1, fixture.EntryVector(), UINT32_MAX);
        const unsigned stock_order[4]{0, 1, 2, 3}, overlay_order[4]{0, 2, 3, 1};
        if (!fixture.Entries(check, digest, overlay ? overlay_order : stock_order)) return false;
        Evidence(before, 4, 4);
    }
    fixture.Reset(kFormationMen); Reverse(); EstablishBattleFp();
    using Cache = void(__thiscall*)(void*, std::uint32_t, std::uint32_t, std::uint32_t);
    kntwr_battle::Snapshot(before);
    reinterpret_cast<Cache>(fixture.Va(0x539c90))(fixture.cache, Address(fixture.slots), 1, fixture.EntryVector());
    if (!fixture.Entries(check, digest, reverse)) return false;
    check.Require(fixture.members[0] == Address(fixture.men.semantic[0]) && !fixture.calls.bad,
                  "the real three-argument cache wrapper resolves its formation and publishes entries without pretending to rebuild members");
    Evidence(before, 16, kFormationMen);

    fixture.Reset(kFormationMen);
    using Generator = std::uint32_t(__thiscall*)(void*, void*, void*, float, std::uint32_t);
    using Apply = void(__thiscall*)(void*, void*, void*, float, std::uint32_t, std::uint32_t);
    std::uint32_t generated[6]{};
    EstablishBattleFp();
    reinterpret_cast<Generator>(fixture.Va(0x62fd60))(fixture.layout, generated, fixture.container, 500.0f, kFormationMen);
    if (!check.Require(generated[2] == kFormationMen && generated[3],
                       "the real native line generator produces the complete terrain-correct slot vector")) {
        if (generated[3]) FormationFree(reinterpret_cast<void*>(generated[3]));
        return false;
    }
    fixture.calls.mutate = true;
    for (unsigned i = 0; i != kFormationMen; ++i) {
        const auto* slot = reinterpret_cast<const void*>(generated[3] + 36 * (kFormationMen - 1 - i));
        fixture.calls.x[i] = NativeValue<float>(slot, 4);
        fixture.calls.z[i] = NativeValue<float>(slot, 0xc);
        NativeField(fixture.men.semantic[i], 0x64, NativeValue<std::uint16_t>(slot, 0x18));
    }
    check.Require(fixture.calls.x[0] != fixture.calls.x[kFormationMen - 1] ||
                  fixture.calls.z[0] != fixture.calls.z[kFormationMen - 1],
                  "the real native generator supplies spatially distinct first and last slots");
    FormationFree(reinterpret_cast<void*>(generated[3]));
    EstablishBattleFp(); kntwr_battle::Snapshot(before);
    reinterpret_cast<Apply>(fixture.Va(0x555ca0))(fixture.formation, fixture.layout, fixture.container,
                                                500.0f, 1, UINT32_MAX);
    if (!fixture.Entries(check, digest, reverse, false)) return false;
    for (unsigned i = 0; i != kFormationMen; ++i) {
        check.Require(fixture.members[i] == fixture.entries[3 * i] && fixture.Man(fixture.members[i]) == reverse[i],
                      "real 555CA0 consumes the owned entry vector and itself rebuilds the native member order");
        digest.U32(fixture.Man(fixture.members[i]));
    }
    check.Require(fixture.formation[0x2784 / 4] == 777 && !fixture.calls.bad && fixture.calls.allocations &&
                  !fixture.calls.live && fixture.calls.allocations == fixture.calls.frees,
                  "real 557C80 observes the rebuilt colocated members and native continuation frees its generated slot storage");
    digest.U32(fixture.formation[0x2784 / 4]);
    Evidence(before, 16, kFormationMen);

    if (!check.Require(kntwr_battle::Stop() && !formation::Started() && formation::Reset({nullptr, 0}),
                       "actual Stop restores both call sites, drains assignment and invalidates its numeric lease")) return false;
    tick_owner = 0; epoch_mask = 0;
    fixture.Reset(kFormationMen); fixture.calls.owned = false; fixture.calls.anchored = true;
    kntwr_battle::Snapshot(before);
    for (const auto gate : {&kntwr_battle::FormationAssignGate, &kntwr_battle::FormationCacheAssignGate}) {
        fixture.formation[0x520 / 4] = 0;
        EstablishBattleFp();
        gate(fixture.formation, nullptr, Address(fixture.slots), 1, fixture.EntryVector(), UINT32_MAX);
        const unsigned identity[kFormationMen]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        if (!fixture.Entries(check, digest, identity)) return false;
    }
    kntwr_battle::Snapshot(after);
    check.Require(!std::memcmp(before, after, sizeof(before)),
                  "late ordinary and cache arrivals use their independently retained native targets without a live owner, epoch, arena or owned receipt");
    tick_owner = GetCurrentThreadId(); epoch_mask = KNTWR_LOCO;
    if (!QualifyBattleAdmission(check, binding, false)) return false;
    if (!check.Require(StartQualifiedBattle(check, binding),
                       "the same real scene admits fresh formation storage and native routes after a drained Stop")) return false;
    fixture.Reset(kFormationMen); Reverse(); EstablishBattleFp();
    kntwr_battle::Snapshot(before);
    kntwr_battle::FormationAssignGate(fixture.formation, nullptr, Address(fixture.slots), 1,
                                    fixture.EntryVector(), UINT32_MAX);
    if (!fixture.Entries(check, digest, reverse)) return false;
    Evidence(before, 16, kFormationMen);
    return check.failures == 0;
}

unsigned preparation_movement_calls[2]{}, preparation_movement_errors, preparation_owner;
unsigned preparation_contact_calls, preparation_contact_errors;
void __fastcall PreparationContactAction(void* destination, void*, void* source) {
    if (GetCurrentThreadId() != preparation_owner ||
        ControlWord() != 0x027f || (_mm_getcsr() & 0xffc0u) != 0x1f80u ||
        NativeValue<unsigned>(source, 0x2c) != 1 ||
        NativeValue<unsigned>(destination, 0x2c) != 65537 ||
        !(NativeValue<float>(source, 0x70) < 0) ||
        !(NativeValue<float>(destination, 0x70) > 0)) ++preparation_contact_errors;
    ++preparation_contact_calls;
    NativeField(destination, 0x690, NativeValue<unsigned>(destination, 0x690) + 1);
    NativeField(source, 0x694, NativeValue<unsigned>(source, 0x694) + 1);
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}
void __fastcall PreparationMovementAction(void* receiver, void*) {
    const unsigned serial = NativeValue<std::uint32_t>(receiver, 0x2c);
    const unsigned index = serial == 1 ? 0 : serial == 65537 ? 1 : 2;
    if (index > 1) { ++preparation_movement_errors; return; }
    if (GetCurrentThreadId() != preparation_owner ||
        ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) ++preparation_movement_errors;
    ++preparation_movement_calls[index];
    NativeField(receiver, 0x48, NativeValue<float>(receiver, 0x48) + NativeValue<float>(receiver, 0xd4));
    NativeField(receiver, 0x688, NativeValue<unsigned>(receiver, 0x688) + 1);
    SetControlWord(0x0e7f); _mm_setcsr(0x7f80);
}

bool BattleInvocationLifecycle(Checks& check, Pool& pool, unsigned partitions, CanonicalDigest& digest, unsigned layout) {
    FPGuard fp;
    std::uint32_t model[0xd0 / 4]{}, manager[0x300 / 4]{}, context[0x294 / 4]{}, empty[1]{};
    std::uint32_t soft[0x40 / 4]{}, obstacle[0x40 / 4]{}, kd[0x80 / 4]{}, tree[0x40 / 4]{};
    std::uint32_t soft_cells[1024]{}, obstacle_cells[1024]{}, avoid[0x94 / 4]{};
    std::vector<std::byte> avoid_bits(0x8004);
    std::byte x[0xf0]{}, y[0xfc]{};
    // Admission selects the actual model whose constructor publishes source authority.
    SnapshotRegistry registry(model);
    model[0] = manager[0] = Address(registry.root.data());
    manager[8 / 4] = Address(model);
    model[0x58 / 4] = 10;
    model[0xb0 / 4] = Address(manager);
    for (unsigned offset : {0x74u, 0x78u, 0x84u, 0x88u}) NativeField(model, offset, -10000.0f);
    for (unsigned offset : {0x7cu, 0x80u, 0x8cu, 0x90u}) NativeField(model, offset, 10000.0f);
    model[0xa4 / 4] = Address(soft); model[0xa8 / 4] = Address(obstacle); model[0xc0 / 4] = Address(kd);
    for (auto* grid : {soft, obstacle}) {
        grid[8 / 4] = 5; grid[0x10 / 4] = 16; grid[0x14 / 4] = 31;
        NativeField(grid, 0x24, 0.25f);
    }
    soft[0] = Address(soft_cells); obstacle[0] = Address(obstacle_cells);
    kd[0x4c / 4] = Address(tree);
    NativeField(tree, 0x10, -1.0e9f); NativeField(tree, 0x18, -1.0e9f);
    NativeField(tree, 0x1c, 1.0e9f); NativeField(tree, 0x24, 1.0e9f);
    manager[0x9c / 4] = manager[0x250 / 4] = manager[0x264 / 4] = manager[0x27c / 4] = Address(empty);
    context[0x1c / 4] = Address(empty); context[0x28c / 4] = Address(x); context[0x290 / 4] = Address(y);
    avoid[0] = SnapshotImage().AddressBase() + 0x1334234 - 0x400000;
    avoid[0x90 / 4] = model[0xc4 / 4] = Address(avoid_bits.data());
    model[0xcc / 4] = Address(avoid);
    registry.SetContext(context, 10); // publish only after the owned display/context is complete
    kntwr_workload::Capacity capacity{};
    capacity.primary = 1; capacity.records = 2; capacity.cells = 1024;
    capacity.memberships = 256; capacity.pairs = 14;
    volatile std::uint32_t tick_owner = GetCurrentThreadId(), epoch_mask = KNTWR_LOCO;
    const BattleBinding binding{SnapshotImage().AddressBase(), Address(manager), Address(model),
                                &pool.value, partitions, capacity, &tick_owner, &epoch_mask, KNTWR_LOCO};
    struct StopSession {
        ~StopSession() {
            if (!kntwr_battle::Stop()) {
                std::fputs("battle fixture cannot retire its native formation routes\n", stderr);
                TerminateProcess(GetCurrentProcess(), 5);
            }
        }
    } cleanup;
    auto StartSession = [&](unsigned tick) {
        model[0x58 / 4] = tick;
        return StartQualifiedBattle(check, binding);
    };
    auto Complete = [&](unsigned tick) {
        model[0x58 / 4] = tick;
        return kntwr_battle::BeginTick() && kntwr_battle::BeginPreparation(tick) &&
               kntwr_battle::FinishPreparation() && kntwr_battle::Collision() && kntwr_battle::Brain() &&
               kntwr_battle::Movement() && kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Completed;
    };
    auto Published = [&](std::uint64_t& tick, std::uint64_t& sequence, unsigned occurrences) {
        const auto* publication = kntwr_battle::Presentation();
        const auto* view = publication ? publication->AcquireRead() : nullptr;
        if (!view) {
            std::fprintf(stderr, "Preparation publication missing expected_sim_occurrences=%u\n", occurrences);
            return false;
        }
        tick = view->ModelTick(); sequence = view->PhaseSequence();
        // The render item map is empty, but committed SIM occurrences remain
        // attributable even when none has a completed native render item yet.
        const bool expected_domain = !view->EntityCount() && view->OccurrenceCount() == occurrences;
        if (!expected_domain)
            std::fprintf(stderr, "Preparation publication domain render_entities=%u sim_occurrences=%u expected=%u tick=%llu sequence=%llu\n",
                         view->EntityCount(), view->OccurrenceCount(), occurrences, tick, sequence);
        publication->ReleaseRead(view);
        return expected_domain;
    };
    if (!check.Require(StartSession(10) && Complete(11),
                       "actual shared-scene battle activation completes a full empty-domain owned invocation")) return false;
    std::uint32_t before[kBattleReceiptWords]{}, after[kBattleReceiptWords]{};
    std::uint64_t tick = 0, sequence = 0, idle_tick = 0, idle_sequence = 0;
    if (!check.Require(Published(tick, sequence, 0) && tick == 11,
                       "full invocation publishes a real completed generation")) return false;
    kntwr_battle::Snapshot(before);
    check.Require(before[0] == KNTWR_BATTLE_VERSION && before[2] == 1 && before[3] == 1 &&
                  before[4] == 1 && before[6] == 1 && before[7] == 1,
                  "only the complete preparation/collision/brain/movement/tail sequence earns phase evidence");
    for (unsigned idle = 0; idle != 3; ++idle) {
        check.Require(kntwr_battle::BeginTick() && kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Completed,
                      "a later private tick invocation with no Preparation is a successful idle invocation");
        kntwr_battle::Snapshot(after);
        check.Require(!std::memcmp(before, after, sizeof(before)) &&
                      Published(idle_tick, idle_sequence, 0) && idle_tick == tick && idle_sequence == sequence &&
                      model[0x58 / 4] == 11,
                      "idle invocations at repeated native model time preserve completed publication and every receipt counter");
    }
    check.Require(Complete(12) && Published(idle_tick, idle_sequence, 0) && idle_tick == 12 && idle_sequence > sequence,
                  "closed idle invocations do not poison reuse by the next real owned tick");
    kntwr_battle::Snapshot(after);
    for (unsigned counter : {2u, 3u, 4u, 6u, 7u}) {
        check.Require(after[counter] == before[counter] + 1,
                      "the next full invocation contributes exactly one of each completed phase");
        digest.U32(after[counter]);
    }
    kntwr_battle::Snapshot(before);
    check.Require(kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Error, "a duplicate tail without a new invocation fails closed");
    kntwr_battle::Snapshot(after);
    check.Require(!std::memcmp(before, after, sizeof(before)),
                  "duplicate tail never republishes or earns completed phase evidence");
    if (!check.Require(kntwr_battle::Stop(), "failed invocation Stop restores both real native formation routes")) return false;
    for (unsigned failure : {0u, 1u, 2u}) {
        const unsigned start_tick = 20 + failure * 10;
        if (!check.Require(StartSession(start_tick),
                           "a drained owner activates a fresh session after a previous failed invocation") ||
            !check.Require(Published(tick, sequence, 0),
                           "the restarted owner exposes its initial completed presentation generation") ||
            !check.Require(kntwr_battle::BeginTick(),
                           "the restarted owner admits a fresh invocation after a previous failed invocation")) return false;
        bool rejected = false;
        if (failure == 2) {
            rejected = !kntwr_battle::Brain(); // out of order before any Preparation
        } else {
            model[0x58 / 4] = start_tick + 1;
            if (!kntwr_battle::BeginPreparation(start_tick + 1)) return false;
            if (failure == 1) {
                if (!kntwr_battle::FinishPreparation()) return false;
                rejected = !kntwr_battle::FinishPreparation(); // duplicate completed phase
            }
        }
        kntwr_battle::Snapshot(before);
        check.Require((failure == 0 || rejected) && kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Error && !kntwr_battle::BeginTick(),
                      "partial, duplicate-phase and out-of-order invocations cannot be treated as idle or silently reused");
        kntwr_battle::Snapshot(after);
        check.Require(!std::memcmp(before, after, sizeof(before)) && Published(idle_tick, idle_sequence, 0) &&
                      idle_tick == tick && idle_sequence == sequence && before[7] == 0,
                      "failed invocations never replace the last completed generation or invent a tail publication");
        if (!check.Require(kntwr_battle::Stop(), "partial invocation Stop drains and restores the selected formation owner")) return false;
    }
    if (!check.Require(StartSession(60) && Complete(61),
                       "actual teardown retires failed invocation state so a new owner can complete normally")) return false;
    digest.U32(61);
    if (!FormationConsumers(check, digest, layout, binding, tick_owner, epoch_mask)) return false;
    // Exercise the real scene/adapter capture, not a hand-built occurrence map.
    if (!check.Require(kntwr_battle::Stop(), "capture semantics starts with a drained scene owner")) return false;
    BattleBinding capture_binding = binding;
    capture_binding.capacity.primary = 7; capture_binding.capacity.records = 8;
    if (!StartQualifiedBattle(check, capture_binding)) return false;
    {
        // The real invocation owns Preparation while native Armies/formation
        // execute. Reaper/visibility may still change membership and poses
        // before Collision; neither transient rows nor raw list length are SIM.
        NativeRecords live(4, layout);
        live.vtable[3] = Address(reinterpret_cast<void*>(&NativeBrainCollisionObserver));
        live.vtable[4] = Address(reinterpret_cast<void*>(&PreparationMovementAction));
        live.vtable[0x44 / 4] = Address(reinterpret_cast<void*>(&PreparationContactAction));
        constexpr unsigned kLiveNodeCapacity = 16;
        unsigned live_nodes[4][kLiveNodeCapacity * (0x1c / 4)]{};
        for (unsigned row = 0; row != 4; ++row) {
            std::memset(live.semantic[row], 0, 0x700);
            NativeField(live.semantic[row], 0, Address(live.vtable));
            NativeField(live.semantic[row], 0x28, Address(registry.root.data()));
            live.Serial(row, row == 0 ? 1 : row == 2 ? 3 : 65537);
            NativeField<std::uint8_t>(live.semantic[row], 0x30, 1);
            NativeField(live.semantic[row], 0x38, 1u);
            NativeField(live.semantic[row], 0x44, 1u);
            NativeField(live.semantic[row], 0x54, 1.0f);
            NativeField(live.semantic[row], 0x58, 1.0f);
            NativeField(live.semantic[row], 0x68, 1.0f);
            NativeField(live.semantic[row], 0x6c, 1.0f);
            NativeField(live.semantic[row], 0xa8, Address(live_nodes[row]));
            NativeField(live.semantic[row], 0xb0, kLiveNodeCapacity);
        }
        unsigned primary_live[3]{}, actions_live[7]{};
        // A native inserted record owns an exact CoverRecord-sized node array,
        // including full serials, native owner/cell backlinks and linked heads.
        // Use the same coverage arithmetic as native insertion/grid capture.
        const auto RebuildLiveGrid = [&]() {
            std::memset(soft_cells, 0, sizeof(soft_cells));
            const kntwr_loco::CoverGeometry geometry{
                NativeValue<float>(soft, 0x24),
                NativeValue<float>(reinterpret_cast<void*>(SnapshotImage().AddressBase()), 0x1318038 - 0x400000),
                soft[0x10 / 4], soft[0x14 / 4]};
            for (unsigned row = 0; row != 4; ++row) {
                void* receiver = live.semantic[row];
                NativeField(receiver, 0xac, 0u);
                if (std::find(primary_live, primary_live + 3, Address(receiver)) == primary_live + 3) continue;
                const auto rect = kntwr_loco::CoverRecord(
                    NativeValue<float>(receiver, 0x48), NativeValue<float>(receiver, 0x50),
                    NativeValue<float>(receiver, 0x58), NativeValue<std::uint8_t>(receiver, 0x5c) == 1, geometry);
                if (rect.left > rect.right || rect.top > rect.bottom ||
                    (rect.right - rect.left + 1) * (rect.bottom - rect.top + 1) > kLiveNodeCapacity) return false;
                unsigned inserted = 0;
                for (unsigned z = rect.top; z <= rect.bottom; ++z)
                    for (unsigned x = rect.left; x <= rect.right; ++x, ++inserted) {
                        auto* node = live_nodes[row] + inserted * (0x1c / 4);
                        const unsigned cell = (z << soft[8 / 4]) + x, head = soft_cells[cell];
                        node[0] = 8; node[1] = NativeValue<unsigned>(receiver, 0x2c);
                        node[2] = Address(receiver) + 0x30; node[3] = Address(receiver);
                        node[4] = 0; node[5] = head; node[6] = Address(soft_cells + cell);
                        if (head) NativeField(reinterpret_cast<void*>(head), 0x10, Address(node));
                        soft_cells[cell] = Address(node);
                    }
                NativeField(receiver, 0xac, inserted);
            }
            return true;
        };
        manager[0x24c / 4] = 3; manager[0x250 / 4] = Address(primary_live);
        manager[0x260 / 4] = 7; manager[0x264 / 4] = Address(actions_live);
        preparation_owner = GetCurrentThreadId();
        for (unsigned rebound = 0; rebound != 2; ++rebound) {
            void* a = live.semantic[0];
            void* b = live.semantic[rebound ? 3 : 1];
            void* transient = live.semantic[2];
            for (void* receiver : {a, b, transient}) {
                NativeField(receiver, 0x3c, 0x10000u);
                NativeField<std::uint8_t>(receiver, 0x40, 0);
                NativeField(receiver, 0x70, 0.0f); NativeField(receiver, 0x74, 0.0f);
                NativeField(receiver, 0x78, 0.0f); NativeField(receiver, 0x7c, 0.0f);
                NativeField(receiver, 0xd4, 0.0f); NativeField(receiver, 0x688, 0u);
                NativeField(receiver, 0x690, 0u); NativeField(receiver, 0x694, 0u);
            }
            NativeField(a, 0x48, -20.0f); NativeField(b, 0x48, 20.0f);
            NativeField(transient, 0x48, 30.0f); NativeField(transient, 0x70, 73.0f);
            if (rebound) {
                NativeField(live.semantic[1], 0x48, 27.0f);
                NativeField(live.semantic[1], 0x70, 71.0f);
                NativeField(live.semantic[1], 0x688, 0xdeadbeefu);
            }
            primary_live[0] = Address(a); primary_live[1] = 0;
            primary_live[2] = Address(rebound ? live.semantic[1] : transient);
            actions_live[0] = actions_live[4] = actions_live[6] = 0;
            actions_live[1] = actions_live[3] = Address(a);
            actions_live[2] = actions_live[5] = primary_live[2];
            manager[0x260 / 4] = 7;
            native_brain_calls[0] = native_brain_calls[1] = native_brain_bad_fp = 0;
            preparation_contact_calls = preparation_contact_errors = 0;
            preparation_movement_calls[0] = preparation_movement_calls[1] = preparation_movement_errors = 0;
            model[0x58 / 4] = 62 + rebound;
            kntwr_battle::Snapshot(before);
            if (!check.Require(kntwr_battle::BeginTick() && kntwr_battle::BeginPreparation(62 + rebound),
                               "real Preparation opens without consuming transient native action rows")) return false;
            if (!check.Require(RebuildLiveGrid(), "native pre-Armies records have valid inserted grid nodes")) return false;
            if (!rebound) {
                NativeFormationFixture formation_fixture(layout);
                struct ClearCalls { ~ClearCalls() { formation_native_calls = nullptr; } } clear_calls;
                formation_native_calls = &formation_fixture.calls;
                FormationNativeGlue glue(SnapshotImage());
                if (!check.Require(glue.Install(), "native formation glue remains callable during open Preparation")) return false;
                formation_fixture.Reset(kFormationMen);
                formation_fixture.calls.mutate = true;
                unsigned reverse[kFormationMen]{};
                for (unsigned i = 0; i != kFormationMen; ++i) {
                    reverse[i] = kFormationMen - 1 - i;
                    formation_fixture.calls.x[i] = 10.0f * reverse[i];
                }
                CanonicalDigest formation_digest;
                formation::AssignStockGate(formation_fixture.formation, nullptr, Address(formation_fixture.slots),
                                           1, formation_fixture.EntryVector(), UINT32_MAX);
                if (!formation_fixture.Entries(check, formation_digest, reverse) ||
                    !check.Require(!formation_fixture.calls.bad && formation_fixture.calls.mutations &&
                                   formation_fixture.calls.calls == 2 * kFormationMen,
                                   "Preparation preserves real native predicate callbacks and owned formation publication")) return false;
            }
            if (!check.Require(kntwr_battle::FinishPreparation(),
                               "native Preparation commits before the later consuming phases")) return false;
            kntwr_battle::Snapshot(after);
            // Activation resets the receipt before exposing its bootstrap phase
            // sequence. Compare cadence only once a real generation published it.
            const bool preparation_evidence = after[2] == before[2] + 1 &&
                after[8] == before[8] && after[9] == before[9] &&
                after[10] == before[10] && after[11] == before[11] &&
                (!rebound || (after[22] == before[22] + 2 && after[23] == before[23]));
            if (!preparation_evidence) {
                std::fprintf(stderr, "Preparation evidence mismatch rebound=%u tick=%u\n", rebound, model[0x58 / 4]);
                for (unsigned word : {2u, 8u, 9u, 10u, 11u})
                    std::fprintf(stderr, "  receipt[%u] before=%u after=%u expected=%u\n", word, before[word],
                                 after[word], before[word] + (word == 2 ? 1u : 0u));
                std::fprintf(stderr, "  sequence before=%u:%u after=%u:%u cadence_checked=%u\n",
                             before[23], before[22], after[23], after[22], rebound);
            }
            check.Require(preparation_evidence,
                          "completed Preparation earns its phase cadence but no fresh SIM rows or converted-row evidence");
            // Model the native post-Armies membership/pose changes. On the
            // second invocation the same full serial now binds another address;
            // verify that binding at consumption, not an unseen incarnation.
            primary_live[2] = Address(b);
            actions_live[2] = Address(b); actions_live[5] = 0;
            NativeField(a, 0x48, 0.0f); NativeField(b, 0x48, 1.0f);
            if (!check.Require(RebuildLiveGrid(), "post-Armies native membership and poses relink their real grid nodes")) return false;
            const bool collided = kntwr_battle::Collision();
            if (!collided) {
                kntwr_battle::Snapshot(after);
                std::fprintf(stderr, "Preparation consumer stages rebound=%u tick=%u FinishPreparation=1 Collision=%u primary_count=%u secondary_count=%u action_count=%u\n",
                             rebound, model[0x58 / 4], collided, manager[0x24c / 4],
                             manager[0x278 / 4], manager[0x260 / 4]);
                for (unsigned word = 0; word != kBattleReceiptWords; ++word)
                    std::fprintf(stderr, "  receipt[%u]=%u\n", word, after[word]);
                for (unsigned ordinal = 0; ordinal != 3; ++ordinal)
                    std::fprintf(stderr, "  primary[%u]=%08x\n", ordinal, primary_live[ordinal]);
                for (unsigned ordinal = 0; ordinal != 7; ++ordinal)
                    std::fprintf(stderr, "  action[%u]=%08x\n", ordinal, actions_live[ordinal]);
                for (void* receiver : {a, b, transient})
                    std::fprintf(stderr, "  receiver=%p serial=%u vtable=%08x active=%u done=%u flags=%08x exclusion=%08x team=%u x=%g z=%g extent=%g radius=%g mass=%g inverse=%g sum_x=%g inserted=%u\n",
                                 receiver, NativeValue<unsigned>(receiver, 0x2c), NativeValue<unsigned>(receiver, 0),
                                 NativeValue<std::uint8_t>(receiver, 0x30), NativeValue<std::uint8_t>(receiver, 0x40),
                                 NativeValue<unsigned>(receiver, 0x38), NativeValue<unsigned>(receiver, 0x3c),
                                 NativeValue<unsigned>(receiver, 0x44), NativeValue<float>(receiver, 0x48),
                                 NativeValue<float>(receiver, 0x50), NativeValue<float>(receiver, 0x54),
                                 NativeValue<float>(receiver, 0x58), NativeValue<float>(receiver, 0x68),
                                 NativeValue<float>(receiver, 0x6c), NativeValue<float>(receiver, 0x70),
                                 NativeValue<unsigned>(receiver, 0xac));
            }
            if (!check.Require(collided, "Collision samples live native membership and poses after Preparation")) return false;
            const float collision_a = NativeValue<float>(a, 0x70), collision_b = NativeValue<float>(b, 0x70);
            kntwr_battle::Snapshot(after);
            check.Require(after[8] == 2 && after[9] == 3 && !preparation_contact_errors &&
                          preparation_contact_calls == 2 &&
                          NativeValue<unsigned>(a, 0x694) == 2 && NativeValue<unsigned>(b, 0x690) == 2 &&
                          collision_a < 0 && collision_b > 0 &&
                          NativeValue<std::uint8_t>(a, 0x40) == 1 && NativeValue<std::uint8_t>(b, 0x40) == 1,
                          "Collision publishes fresh colliding geometry and dense hole/duplicate counts, not the raw action-list length");
            // Native Brain/Movement consume a non-null live action worklist.
            // Keep Collision's hole/duplicate coverage above, then expose the
            // same three dense occurrences before their own Registry captures.
            manager[0x260 / 4] = 3;
            actions_live[0] = actions_live[2] = Address(a); actions_live[1] = Address(b);
            if (!check.Require(kntwr_battle::Brain() && kntwr_battle::Movement() &&
                               kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Completed,
                               "the actual native owner callbacks complete Brain, Movement and tail after capture-free Preparation")) return false;
            check.Require(!native_brain_bad_fp && !preparation_movement_errors &&
                          native_brain_calls[0] == 2 && native_brain_calls[1] == 1 &&
                          preparation_movement_calls[0] == 2 && preparation_movement_calls[1] == 1 &&
                          NativeValue<unsigned>(a, 0x688) == 2 && NativeValue<unsigned>(b, 0x688) == 1 &&
                          NativeValue<float>(a, 0x48) == collision_a &&
                          NativeValue<float>(b, 0x48) == 1.0f + collision_b * 0.5f &&
                          NativeValue<float>(transient, 0x70) == 73.0f &&
                          NativeValue<unsigned>(transient, 0x688) == 0,
                          "real callbacks consume joined Collision outputs once per live occurrence and never dispatch removed transient rows");
            if (rebound) check.Require(NativeValue<float>(live.semantic[1], 0x48) == 27.0f &&
                                       NativeValue<float>(live.semantic[1], 0x70) == 71.0f &&
                                       NativeValue<unsigned>(live.semantic[1], 0x688) == 0xdeadbeefu,
                                       "serial rebinding retires the former native receiver without publishing or dispatching through its old address");
            kntwr_battle::Snapshot(before);
            const bool published = Published(tick, sequence, 3);
            const bool current_tick = published && tick == 62 + rebound;
            const bool idle_began = current_tick && kntwr_battle::BeginTick();
            auto idle_result = kntwr_battle::BattleTickResult::Error;
            if (idle_began) idle_result = kntwr_battle::FinishTick();
            const bool idle_completed = idle_began && idle_result == kntwr_battle::BattleTickResult::Completed;
            if (!idle_completed)
                std::fprintf(stderr, "Preparation idle mismatch rebound=%u published=%u tick=%llu expected_tick=%u sequence=%llu native_tick=%u BeginTick=%u FinishTick_called=%u result=%u expected=%u receipt_sequence=%u:%u\n",
                             rebound, published, tick, 62 + rebound, sequence, model[0x58 / 4],
                             idle_began, idle_began, static_cast<unsigned>(idle_result),
                             static_cast<unsigned>(kntwr_battle::BattleTickResult::Completed), before[23], before[22]);
            if (!check.Require(idle_completed,
                               "an idle invocation remains legal after a nonempty completed SIM generation")) return false;
            kntwr_battle::Snapshot(after);
            check.Require(!std::memcmp(before, after, sizeof(before)) &&
                          Published(idle_tick, idle_sequence, 3) && idle_tick == tick && idle_sequence == sequence,
                          "idle preserves the last real SIM counts, receipts and immutable presentation generation");
        }
        primary_live[0] = primary_live[2] = Address(live.semantic[2]);
        actions_live[1] = actions_live[2] = actions_live[3] = Address(live.semantic[2]);
        actions_live[0] = actions_live[4] = actions_live[5] = actions_live[6] = 0;
        manager[0x260 / 4] = 7;
        model[0x58 / 4] = 64;
        kntwr_battle::Snapshot(before);
        if (!check.Require(kntwr_battle::BeginTick() && kntwr_battle::BeginPreparation(64),
                           "a nonempty partial invocation opens real Preparation")) return false;
        if (!check.Require(RebuildLiveGrid() && kntwr_battle::FinishPreparation(),
                           "a nonempty partial invocation can commit real Preparation without sampling its transient rows")) return false;
        kntwr_battle::Snapshot(after);
        check.Require(after[2] == before[2] + 1 && after[8] == before[8] && after[9] == before[9] &&
                      after[10] == before[10] && after[11] == before[11] &&
                      Published(idle_tick, idle_sequence, 3) && idle_tick == tick && idle_sequence == sequence,
                      "a Preparation-only invocation preserves the last completed SIM and presentation generation");
        std::memcpy(before, after, sizeof(before));
        check.Require(kntwr_battle::FinishTick() == kntwr_battle::BattleTickResult::Error &&
                      !kntwr_battle::BeginTick(),
                      "completed Preparation without its consuming phases is partial, never idle or silently reusable");
        kntwr_battle::Snapshot(after);
        check.Require(!std::memcmp(before, after, sizeof(before)) &&
                      Published(idle_tick, idle_sequence, 3) && idle_tick == tick && idle_sequence == sequence &&
                      NativeValue<float>(live.semantic[2], 0x70) == 73.0f &&
                      NativeValue<unsigned>(live.semantic[2], 0x688) == 0,
                      "partial failure neither consumes transient rows nor invents a tail publication or evidence");
        manager[0x24c / 4] = manager[0x260 / 4] = 0;
        manager[0x250 / 4] = manager[0x264 / 4] = Address(empty);
        std::memset(soft_cells, 0, sizeof(soft_cells));
        model[0x58 / 4] = 61;
        if (!check.Require(kntwr_battle::Stop() && StartQualifiedBattle(check, capture_binding),
                           "real callback lifetime coverage drains before independent generic capture cases")) return false;
    }
    const BattleStateCapacity capture_capacity{15, 7, 75, 7, 7};
    Arena capture_arena(BattleState::StorageRequirement(capture_capacity), layout);
    Arena capture_adapter_arena(BattleAdapterStorageRequirement(capture_capacity), layout);
    Arena capture_movement_arena(BattleMovement::StorageRequirement(capture_capacity), layout);
    BattleMovement capture_movement;
    if (!capture_movement.Reset(capture_movement_arena.lease, capture_capacity)) return false;
    BattleState captured;
    NativeRecords records(3, layout);
    GuardedRawMover prefix_allocation;
    if (!check.Require(prefix_allocation.record != nullptr, "secondary capture has a guarded collision-prefix record")) return false;
    // Only B4 bytes remain readable: neither extended fields nor a vtable exists.
    void* prefix = static_cast<std::byte*>(prefix_allocation.record) + 0x40;
    const CapturePoolVariant capture_variants[]{
        {nullptr, 1, false}, {nullptr, 8, false}, {nullptr, 32, false},
        {&pool.value, 1, true}, {&pool.value, 8, true}, {&pool.value, 32, true},
        {&pool.value, 1, false}, {&pool.value, 3, false}, {&pool.value, 8, false},
        {&pool.value, 9, false}, {&pool.value, 32, false}
    };
    std::vector<std::uint64_t> capture_expected;
    for (unsigned variant_index = 0; variant_index != std::size(capture_variants); ++variant_index) {
    const auto& capture_variant = capture_variants[variant_index];
    manager[0x24c / 4] = manager[0x278 / 4] = manager[0x260 / 4] = 0;
    manager[0x250 / 4] = manager[0x27c / 4] = manager[0x264 / 4] = Address(empty);
    if (!check.Require(kntwr_battle::Stop() && StartBattleAdapter(capture_binding.image_base),
                       "each capture pool variant starts with an independent adapter lifetime")) return false;
    AdapterResetLifetime capture_adapter_lifetime;
    if (!check.Require(ActivateBattleAdapter(Address(manager), capture_binding.capacity,
                                           capture_variant.pool, capture_variant.partitions) &&
                       ResetBattleAdapter(capture_adapter_arena.lease, capture_capacity),
                       "each capture variant binds its real pool and partitions before gathering")) return false;
    CanonicalDigest repeated_digest;
    auto& capture_digest = variant_index == 0 ? digest : repeated_digest;
    records.vtable[0x0c / 4] = 0;
    std::memset(prefix, 0, 0xb4);
    for (unsigned row = 0; row != 3; ++row) {
        std::memset(records.semantic[row], 0, 0x700);
        NativeField(records.semantic[row], 0, Address(records.vtable));
    }
    records.Serial(0, 0u); records.Serial(1, 0xffffffffu); records.Serial(2, 65537u);
    NativeField(prefix, 0x2c, 262175u); NativeField(prefix, 0x48, 19.0f);
    NativeField(records.semantic[0], 0x48, 23.0f);
    const unsigned wrapper_table = SnapshotImage().AddressBase() + 0x132ba04u - 0x400000u;
    NativeField(records.semantic[1], 0, wrapper_table); NativeField(records.semantic[2], 0, wrapper_table);
    unsigned children[2]{Address(records.semantic[0]), Address(prefix)};
    for (unsigned row : {1u, 2u}) {
        NativeField(records.semantic[row], 0x66c, 2u);
        NativeField(records.semantic[row], 0x670, Address(children));
    }
    unsigned attachment[2]{};
    std::vector<const void*> capture_sources{records.semantic[0], records.semantic[1], records.semantic[2],
                                             prefix, &attachment[0], &attachment[1]};
    CapturePoolDifferential capture_case{check, capture_expected, capture_sources, capture_variant, variant_index == 0};
    NativeField(records.semantic[1], 0x18, Address(&attachment[0]));
    NativeField(records.semantic[0], 0x18, Address(&attachment[1]));
    unsigned primary[3]{Address(records.semantic[2]), 0, Address(records.semantic[0])};
    unsigned secondary[1]{Address(prefix)};
    unsigned actions[7]{0, Address(records.semantic[1]), Address(records.semantic[0]),
                        Address(records.semantic[0]), 0, Address(records.semantic[2]), Address(records.semantic[0])};
    manager[0x24c / 4] = 3; manager[0x250 / 4] = Address(primary);
    manager[0x278 / 4] = 1; manager[0x27c / 4] = Address(secondary);
    manager[0x260 / 4] = 7; manager[0x264 / 4] = Address(actions);
    for (const auto source : {BattleCaptureSource::Geometry, BattleCaptureSource::Registry}) {
    if (!check.Require(captured.Reset(capture_arena.lease, capture_capacity) &&
                       captured.BeginPhase(BattlePhase::Preparation, 62),
                       "each capture source begins with a closed previous phase and fresh state") ||
        !check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAll, source),
                       source == BattleCaptureSource::Geometry ?
                       "geometry capture admits holes, duplicate children, two wrappers and a prefix-only secondary" :
                       "registry capture admits holes, duplicate children, two wrappers and a prefix-only secondary")) return false;
    const auto child = BattleIdentityFindCurrent(captured, 0u);
    const auto first_wrapper = BattleIdentityFindCurrent(captured, 0xffffffffu);
    const auto last_wrapper = BattleIdentityFindCurrent(captured, 65537u);
    const auto secondary_row = BattleIdentityFindCurrent(captured, 262175u);
    if (!check.Require(child != kNoBattleIndex && first_wrapper != kNoBattleIndex &&
                       last_wrapper != kNoBattleIndex && secondary_row != kNoBattleIndex,
                       "capture keeps full-width identities for each source family")) return false;
    check.Require(captured.TableCounts().occurrences == 5 &&
                  captured.OccurrenceToSlot()[0] == first_wrapper &&
                  captured.OccurrenceToSlot()[1] == child && captured.OccurrenceToSlot()[2] == child &&
                  captured.OccurrenceToSlot()[3] == last_wrapper && captured.OccurrenceToSlot()[4] == child &&
                  captured.OccurrenceOrdinals()[0].source_ordinal == 1 &&
                  captured.OccurrenceOrdinals()[3].source_ordinal == 5 &&
                  captured.OccurrenceOrdinals()[4].source_ordinal == 6,
                  "dense actions retain source holes and every repeated child interaction");
    check.Require(captured.Hot().associations[child].parent == last_wrapper &&
                  captured.OccurrenceParents()[1] == kNoBattleIndex &&
                  captured.OccurrenceParents()[2] == kNoBattleIndex && captured.OccurrenceParents()[4] == 3,
                  "later wrapper overwrites the child parent before prior-parent occurrence resolution");
    check.Require(captured.Hot().ordinals[last_wrapper].source_ordinal == 0 &&
                  captured.Hot().ordinals[child].source_ordinal == 2 &&
                  captured.Hot().ordinals[secondary_row].source_ordinal == 3 &&
                  captured.Hot().ordinals[first_wrapper].source_ordinal == 1 &&
                  captured.Hot().x[child] == 23.0f && captured.Hot().x[secondary_row] == 19.0f &&
                  captured.Hot().dx[secondary_row] == 0 &&
                  captured.Cold().attachment[first_wrapper].source_ordinal == 0 &&
                  captured.Cold().attachment[child].source_ordinal == 1,
                  "grid-first canonical ordinals and prefix-only rows coexist with list-first structural metadata");
    if (!check.Require(captured.SealPhaseInputs(), "captured duplicate and parent semantics seal as real consumer inputs")) return false;
    for (unsigned occurrence = 0; occurrence != captured.TableCounts().occurrences; ++occurrence) {
        capture_digest.U32(captured.OccurrenceOrdinals()[occurrence].source_ordinal);
        capture_digest.U32(captured.OccurrenceParents()[occurrence]);
    }
    if (!check.Require(captured.Bindings()[child].record == records.semantic[0] &&
                       captured.Bindings()[secondary_row].record == prefix &&
                       captured.Bindings()[last_wrapper].record == records.semantic[2],
                       "both capture sources bind the live receivers rather than geometry snapshot addresses")) return false;
    unsigned brain_actions[5]{Address(records.semantic[1]), Address(records.semantic[0]),
                              Address(records.semantic[0]), Address(records.semantic[2]), Address(records.semantic[0])};
    manager[0x260 / 4] = 5; manager[0x264 / 4] = Address(brain_actions);
    if (!check.Require(captured.CommitPhase(BattlePhase::Preparation) && captured.Reset(capture_arena.lease, capture_capacity) &&
                       captured.BeginPhase(BattlePhase::Preparation, 62) && captured.CommitPhase(BattlePhase::Preparation) &&
                       captured.BeginPhase(BattlePhase::Brain, 62),
                       "fresh Brain fixture establishes its initial Preparation commit before admitting Brain") ||
        !check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAll & captured.CaptureFields(), source) &&
                       captured.TableCounts().occurrences == 0 &&
                       captured.Hot().ordinals[first_wrapper].source_ordinal == 0 &&
                       captured.Hot().ordinals[child].source_ordinal == 2,
                       "independent Brain whole capture admits registry-first and first-source list-only canonical identities without claiming any consumer actions") ||
        !check.Require(RunBattleBrain(captured, SnapshotImage().AddressBase(), &pool.value, partitions, Address(manager)) &&
                       !captured.InputsSealed() &&
                       captured.Bindings()[first_wrapper].record == records.semantic[1] &&
                       captured.Bindings()[child].record == records.semantic[0] &&
                       captured.Bindings()[last_wrapper].record == records.semantic[2],
                       "Brain completes the live duplicate/wrapper list without disturbing the identities consumed by Movement") ||
        !captured.CommitPhase(BattlePhase::Brain)) return false;
    manager[0x260 / 4] = 7; manager[0x264 / 4] = Address(actions);
    const auto incarnation = captured.Hot().ids[child].incarnation;
    records.Serial(0, 0x90000000u);
    NativeField(records.semantic[0], 0x48, 29.0f);
    if (!check.Require(captured.BeginPhase(BattlePhase::Movement, 62) &&
                       capture_case.Capture(captured, Address(manager), kBattleFieldAll & captured.CaptureFields(), source),
                       "both modes recapture a same-address new serial between actual preparation and movement")) return false;
    const auto rebound = BattleIdentityFindCurrent(captured, 0x90000000u);
    if (!check.Require(rebound != kNoBattleIndex && BattleIdentityFindCurrent(captured, 0u) == kNoBattleIndex &&
                       captured.Hot().ids[rebound].incarnation != incarnation &&
                       captured.Bindings()[rebound].record == records.semantic[0] &&
                       captured.Hot().x[rebound] == 29.0f &&
                       captured.TableCounts().occurrences == 0 &&
                       captured.Hot().ordinals[rebound].source_ordinal == 2 &&
                       captured.Hot().ordinals[first_wrapper].source_ordinal == 1 &&
                       captured.Hot().associations[rebound].parent == BattleIdentityFindCurrent(captured, 65537u),
                       "whole Movement capture binds the new serial and last parent but leaves live action construction to Movement")) return false;
    captured.Hot().x[rebound] = 31.0f;
    if (!captured.MarkOwned(rebound, kBattleFieldPose)) return false;
    NativeField(records.semantic[0], 0x48, 41.0f);
    if (!check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAll & captured.CaptureFields(), source) &&
                       captured.Hot().x[rebound] == 31.0f &&
                       (captured.OwnedFields(rebound) & kBattleFieldPose) &&
                       NativeValue<float>(records.semantic[0], 0x48) == 41.0f,
                       "both sources preserve owned pose while refreshing live identities without writing native output")) return false;
    if (!check.Require(capture_movement.Run(captured, &pool.value, partitions, Address(manager)) &&
                       captured.TableCounts().occurrences == 5 &&
                       captured.OccurrenceToSlot()[0] == first_wrapper &&
                       captured.OccurrenceToSlot()[1] == rebound && captured.OccurrenceToSlot()[2] == rebound &&
                       captured.OccurrenceToSlot()[3] == last_wrapper && captured.OccurrenceToSlot()[4] == rebound &&
                       captured.OccurrenceOrdinals()[0].source_ordinal == 1 &&
                       captured.OccurrenceOrdinals()[3].source_ordinal == 5 &&
                       captured.OccurrenceOrdinals()[4].source_ordinal == 6 &&
                       captured.OccurrenceParents()[1] == kNoBattleIndex &&
                       captured.OccurrenceParents()[2] == kNoBattleIndex && captured.OccurrenceParents()[4] == 3 &&
                       captured.Hot().ordinals[first_wrapper].source_ordinal == 1 &&
                       captured.CommitPhase(BattlePhase::Movement),
                       "real Movement reconstructs sparse duplicate actions and resolves only actual prior parents, never whole-capture row-scratch marks")) return false;
    records.Serial(0, 0u); NativeField(records.semantic[0], 0x48, 23.0f);
    }
    // An inactive Brain occurrence admits identity only. After it leaves the
    // action list, Movement's prefix-only tail must retain that identity and
    // mirror live Pose; Brain-time Motion is not a consumer contract.
    primary[0] = Address(records.semantic[0]); primary[1] = primary[2] = 0;
    manager[0x278 / 4] = 0;
    actions[0] = Address(records.semantic[0]);
    manager[0x260 / 4] = 1; manager[0x264 / 4] = Address(actions);
    NativeField(records.semantic[0], 0xd4, 0.0f);
    NativeField(records.semantic[0], 0xd8, 0.0f);
    NativeField(records.semantic[0], 0xdc, 0.0f);
    if (!check.Require(captured.Reset(capture_arena.lease, capture_capacity) &&
                       captured.BeginPhase(BattlePhase::Preparation, 62) &&
                       capture_case.Capture(captured, Address(manager), kBattleFieldAll, BattleCaptureSource::Registry) &&
                       captured.CommitPhase(BattlePhase::Preparation) &&
                       captured.BeginPhase(BattlePhase::Brain, 62) &&
                       capture_case.Capture(captured, Address(manager), kBattleFieldAssociation | kBattleFieldRoles,
                                          BattleCaptureSource::Registry),
                       "inactive Brain edge starts with real registry identity and pre-action capture")) return false;
    const auto inactive_row = BattleIdentityFindCurrent(captured, 0u);
    if (!check.Require(inactive_row != kNoBattleIndex &&
                       NativeValue<std::uint8_t>(records.semantic[0], 0x30) == 0,
                       "registry-bound Brain receiver is inactive and cannot run a finalizer")) return false;
    NativeField(records.semantic[0], 0xd4, 0.25f);
    NativeField(records.semantic[0], 0xd8, -0.5f);
    NativeField(records.semantic[0], 0xdc, 0.75f);
    if (!RunBattleBrain(captured, SnapshotImage().AddressBase(), &pool.value, partitions, Address(manager)) ||
        !captured.CommitPhase(BattlePhase::Brain)) return false;
    const auto inactive_id = captured.Hot().ids[inactive_row];
    // The later native Motion is irrelevant to this identity/Pose retention case.
    NativeField(records.semantic[0], 0xd4, 0.0f);
    NativeField(records.semantic[0], 0xd8, 0.0f);
    NativeField(records.semantic[0], 0xdc, 0.0f);
    manager[0x260 / 4] = 0;
    if (!captured.BeginPhase(BattlePhase::Movement, 62) ||
        !capture_case.Capture(captured, Address(manager), kBattleFieldAssociation | kBattleFieldRoles,
                            BattleCaptureSource::Registry)) return false;
    NativeField(records.semantic[0], 0x48, 47.0f);
    if (!check.Require(capture_movement.Run(captured, &pool.value, partitions, Address(manager)) &&
                       capture_movement.Completed() && captured.CommitPhase(BattlePhase::Movement),
                       "real Movement tail commits after the inactive Brain receiver leaves its action list")) return false;
    check.Require(captured.TableCounts().occurrences == 0 &&
                  captured.Hot().ids[inactive_row] == inactive_id &&
                  captured.Bindings()[inactive_row].record == records.semantic[0] &&
                  captured.Hot().x[inactive_row] == 47.0f,
                  "prefix-only row retains Brain-admitted identity through the actual Movement final pose mirror");
    manager[0x260 / 4] = 7;
    // Exercise structural retirement through the same actual scene/adapter capture.
    std::uint32_t association_units[6][0xae0 / 4]{}, association_formations[6]{};
    for (unsigned unit = 0; unit != 6; ++unit) {
        capture_sources.push_back(association_units[unit]);
        capture_sources.push_back(&association_formations[unit]);
    }
    for (unsigned unit = 0; unit != 6; ++unit)
        association_units[unit][0xadc / 4] = Address(&association_formations[unit]);
    records.vtable[0x0c / 4] = SnapshotImage().AddressBase() + 0x66ce00u - 0x400000u;
    for (unsigned row = 0; row != 2; ++row) {
        std::memset(records.semantic[row], 0, 0x700);
        NativeField(records.semantic[row], 0, Address(records.vtable));
        records.Serial(row, 0x10000001u + row);
        primary[row] = Address(records.semantic[row]);
    }
    primary[2] = 0;
    manager[0x278 / 4] = 0;
    auto ReadAssociationIds = [&](BattleIndex row, BattleStructuralId (&ids)[3]) {
        const auto association = captured.Hot().associations[row];
        ids[0] = captured.Cold().unit_context[row];
        ids[1] = association.unit < captured.TableCounts().units ?
            captured.Units()[association.unit].id : InvalidBattleStructuralId();
        ids[2] = association.formation < captured.TableCounts().formations ?
            captured.Formations()[association.formation].id : InvalidBattleStructuralId();
    };
    for (const auto source : {BattleCaptureSource::Geometry, BattleCaptureSource::Registry}) {
        NativeField(records.semantic[0], 0x1f0, Address(association_units[0]));
        NativeField(records.semantic[1], 0x1f0, Address(association_units[1]));
        actions[0] = actions[4] = actions[6] = 0;
        actions[1] = actions[3] = Address(records.semantic[0]);
        actions[2] = actions[5] = Address(records.semantic[1]);
        if (!check.Require(captured.Reset(capture_arena.lease, capture_capacity) &&
                           captured.BeginPhase(BattlePhase::Preparation, 63) &&
                           capture_case.Capture(captured, Address(manager), kBattleFieldAll, source),
                           "actual association capture admits two distinct unit and formation sources")) return false;
        const BattleIndex rows[2]{BattleIdentityFindCurrent(captured, 0x10000001u),
                                  BattleIdentityFindCurrent(captured, 0x10000002u)};
        if (!check.Require(rows[0] != kNoBattleIndex && rows[1] != kNoBattleIndex,
                           "actual association fixture binds both native receivers")) return false;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
        for (unsigned row = 0; row != 2; ++row)
            if (!MovementNeedsFullDifferential(check, captured, rows[row], records.semantic[row], 0)) return false;
        NativeField(records.semantic[0], 0x1f0, Address(association_units[2]));
        if (!MovementNeedsFullDifferential(check, captured, rows[0], records.semantic[0], 1)) return false;
        NativeField(records.semantic[0], 0x1f0, Address(association_units[0]));
        const auto formation = association_units[0][0xadc / 4];
        association_units[0][0xadc / 4] = Address(&association_formations[5]);
        if (!MovementNeedsFullDifferential(check, captured, rows[0], records.semantic[0], 1)) return false;
        association_units[0][0xadc / 4] = formation;
        std::uint32_t role_source = 0x55;
        NativeField(records.semantic[0], 0x444, Address(&role_source));
        if (!MovementNeedsFullDifferential(check, captured, rows[0], records.semantic[0], 1)) return false;
        NativeField(records.semantic[0], 0x444, 0u);
        NativeField(records.semantic[0], 0x18, Address(&association_formations[5]));
        if (!MovementNeedsFullDifferential(check, captured, rows[0], records.semantic[0], 1)) return false;
        NativeField(records.semantic[0], 0x18, 0u);
#endif
        BattleStructuralId original[2][3]{}, unchanged[2][3]{}, partial[2][3]{}, replacement[2][3]{}, kept[2][3]{};
        for (unsigned row = 0; row != 2; ++row) ReadAssociationIds(rows[row], original[row]);
        for (unsigned map = 0; map != 3; ++map)
            if (!check.Require(original[0][map] != InvalidBattleStructuralId() &&
                               original[1][map] != InvalidBattleStructuralId() &&
                               original[0][map].source_ordinal < original[1][map].source_ordinal,
                               "reference, unit and formation ids follow first native source order")) return false;
        if (!check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAll, source) &&
                           captured.TableCounts().occurrences == 4 &&
                           captured.OccurrenceToSlot()[0] == rows[0] && captured.OccurrenceToSlot()[1] == rows[1] &&
                           captured.OccurrenceToSlot()[2] == rows[0] && captured.OccurrenceToSlot()[3] == rows[1] &&
                           captured.Cold().attachment[rows[0]] == InvalidBattleStructuralId() &&
                           captured.Cold().platform[rows[1]] == InvalidBattleStructuralId(),
                           "unchanged association recapture retains every duplicate action and ignores nil sources")) return false;
        for (unsigned row = 0; row != 2; ++row) ReadAssociationIds(rows[row], unchanged[row]);
        for (unsigned map = 0; map != 3; ++map)
            if (!check.Require(unchanged[0][map] == original[0][map] && unchanged[1][map] == original[1][map],
                               "all-retained recapture preserves every structural ordinal and generation")) return false;

        // Exactly two duplicate sightings of one retained key must not hide the
        // other unretained key in any of the three two-key maps.
        NativeField(records.semantic[1], 0x1f0, Address(association_units[2]));
        actions[0] = actions[2] = Address(records.semantic[0]);
        actions[4] = Address(records.semantic[1]);
        actions[1] = actions[3] = actions[5] = actions[6] = 0;
        if (!check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAssociation, source) &&
                           captured.TableCounts().occurrences == 3 &&
                           captured.OccurrenceToSlot()[0] == rows[0] && captured.OccurrenceToSlot()[1] == rows[0] &&
                           captured.OccurrenceToSlot()[2] == rows[1],
                           "partial association retirement preserves duplicated survivor actions before a new source")) return false;
        for (unsigned row = 0; row != 2; ++row) ReadAssociationIds(rows[row], partial[row]);
        for (unsigned map = 0; map != 3; ++map)
            if (!check.Require(partial[0][map] == original[0][map] &&
                               partial[1][map].source_ordinal == original[1][map].source_ordinal &&
                               partial[1][map].incarnation == original[1][map].incarnation + 1,
                               "duplicate Retain sightings cannot conceal retirement; arrivals reuse the departed ordinal with a new generation")) return false;

        NativeField(records.semantic[0], 0x1f0, Address(association_units[3]));
        NativeField(records.semantic[1], 0x1f0, Address(association_units[4]));
        actions[0] = actions[3] = Address(records.semantic[1]);
        actions[2] = actions[5] = Address(records.semantic[0]);
        actions[4] = 0;
        if (!check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAssociation, source) &&
                           captured.TableCounts().occurrences == 4 && captured.OccurrenceToSlot()[0] == rows[1] &&
                           captured.OccurrenceToSlot()[1] == rows[0] && captured.OccurrenceToSlot()[2] == rows[1] &&
                           captured.OccurrenceToSlot()[3] == rows[0],
                           "full association replacement admits every new source in the changed native action order")) return false;
        for (unsigned row = 0; row != 2; ++row) ReadAssociationIds(rows[row], replacement[row]);
        for (unsigned map = 0; map != 3; ++map)
            if (!check.Require(replacement[0][map].source_ordinal == partial[1][map].source_ordinal &&
                               replacement[0][map].incarnation == partial[1][map].incarnation + 1 &&
                               replacement[1][map].source_ordinal == partial[0][map].source_ordinal &&
                               replacement[1][map].incarnation == partial[0][map].incarnation + 1,
                               "full retirement reuses both ordinals in first-source order with fresh generations")) return false;

        if (!check.Require(captured.MarkOwned(rows[0], kBattleFieldAssociation),
                           "the actual phase owns its retained association before native sources change")) return false;
        NativeField(records.semantic[0], 0x1f0, 0u);
        NativeField(records.semantic[1], 0x1f0, Address(association_units[5]));
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
        if (!MovementNeedsFullDifferential(check, captured, rows[0], records.semantic[0])) return false;
#endif
        actions[0] = actions[2] = Address(records.semantic[0]);
        actions[4] = Address(records.semantic[1]);
        actions[3] = actions[5] = 0;
        if (!check.Require(capture_case.Capture(captured, Address(manager), kBattleFieldAssociation, source) &&
                           captured.Bindings()[rows[0]].unit_context == association_units[3] &&
                           NativeValue<unsigned>(records.semantic[0], 0x1f0) == 0,
                           "owned association recapture keeps frozen unit authority without restoring the changed native pointer")) return false;
        for (unsigned row = 0; row != 2; ++row) ReadAssociationIds(rows[row], kept[row]);
        for (unsigned map = 0; map != 3; ++map)
            if (!check.Require(kept[0][map] == replacement[0][map] &&
                               kept[1][map].source_ordinal == replacement[1][map].source_ordinal &&
                               kept[1][map].incarnation == replacement[1][map].incarnation + 1,
                               "duplicate Keep sightings retain only the owned key and cannot conceal another source's retirement")) return false;
        if (!check.Require(captured.SealPhaseInputs() && captured.CommitPhase(BattlePhase::Preparation),
                           "actual structural retirement coverage closes its phase before the next independent reset")) return false;
    }
    if (!CaptureNumericLanes(check, captured, capture_arena.lease, capture_capacity, records, manager,
                             static_cast<std::byte*>(prefix_allocation.record) + GuardedRawMover::kBytes,
                             capture_case)) return false;
    if (!CaptureGatherFaults(check, captured, capture_arena.lease, capture_capacity, records,
                             association_units[0], manager,
                             static_cast<std::byte*>(prefix_allocation.record) + GuardedRawMover::kBytes,
                             capture_case)) return false;
    if (!capture_case.Finish()) return false;
    }
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!CaptureDeltaCases(check, pool, capture_binding, layout, digest)) return false;
#endif
    manager[0x24c / 4] = manager[0x278 / 4] = manager[0x260 / 4] = 0;
    manager[0x250 / 4] = manager[0x27c / 4] = manager[0x264 / 4] = Address(empty);
    if (!StartQualifiedBattle(check, capture_binding)) return false;
    model[0x58 / 4] = 62;
    if (!check.Require(kntwr_battle::BeginTick() && kntwr_battle::BeginPreparation(62) &&
                       kntwr_battle::FinishPreparation() && kntwr_battle::Collision() &&
                       kntwr_battle::Brain() && kntwr_battle::Movement() && Published(tick, sequence, 0),
                       "the real owner reaches committed Movement before native-tail source retirement")) return false;
    kntwr_battle::Snapshot(before);
    registry.Retire();
    const auto retired_tail = kntwr_battle::FinishTick();
    kntwr_battle::Snapshot(after);
    check.Require(registry.retired && retired_tail == kntwr_battle::BattleTickResult::Retired &&
                  !std::memcmp(before, after, sizeof(before)) &&
                  Published(idle_tick, idle_sequence, 0) && idle_tick == tick && idle_sequence == sequence,
                  "a retired native tail preserves the actual owner front and every receipt word without a fake publication");
    {
        if (!check.Require(kntwr_battle::Stop(),
                           "native-tail retirement evidence completes before independent replacement coverage")) return false;
        SnapshotRegistry replacement_registry(model);
        model[0] = manager[0] = Address(replacement_registry.root.data());
        // The native catalog bounds all registry entries, independently of the
        // tested consumer/adapter capacities: 15 identities and 7 occurrences.
        auto replacement_capacity = capture_binding.capacity;
        replacement_capacity.records = 15;
        Arena replacement_adapter_arena(BattleAdapterStorageRequirement(capture_capacity), layout);
        NativeRecords replacements(60, layout);
        unsigned replacement_primary[7]{}, replacement_secondary[8]{}, replacement_actions[7]{};
        std::vector<const void*> replacement_sources(replacements.semantic.begin(), replacements.semantic.end());
        std::vector<std::uint64_t> replacement_expected;
        for (unsigned variant_index = 0; variant_index != std::size(capture_variants); ++variant_index) {
        const auto& capture_variant = capture_variants[variant_index];
        CapturePoolDifferential replacement_case{check, replacement_expected, replacement_sources,
                                                 capture_variant, variant_index == 0};
        BattleId previous_ids[15]{};
        if (!captured.Reset(capture_arena.lease, capture_capacity)) return false;
        if (!check.Require(StartBattleAdapter(capture_binding.image_base),
                           "full replacement starts an independently sized native scene lease")) return false;
        {
            AdapterResetLifetime replacement_adapter_lifetime;
            if (!check.Require(ActivateBattleAdapter(Address(manager), replacement_capacity,
                                                    capture_variant.pool, capture_variant.partitions) &&
                               ResetBattleAdapter(replacement_adapter_arena.lease, capture_capacity),
                               "full replacement binds a 15-record native catalog without widening the 15-identity, 7-action adapter")) return false;
            for (unsigned wave = 0; wave != 4; ++wave) {
                unsigned previous_max_incarnation = 0;
                for (const auto& id : previous_ids) previous_max_incarnation = std::max(previous_max_incarnation, id.incarnation);
                for (unsigned i = 0; i != 15; ++i) {
                    const unsigned index = wave * 15 + i;
                    std::memset(replacements.semantic[index], 0, 0x700);
                    NativeField(replacements.semantic[index], 0, Address(replacements.vtable));
                    replacements.Serial(index, 0xc0000000u + index);
                    if (i < 7) replacement_primary[i] = Address(replacements.semantic[index]);
                    else replacement_secondary[i - 7] = Address(replacements.semantic[index]);
                }
                const unsigned action_rows[7]{0, 1, 2, 0, 3, 1, 6};
                for (unsigned action = 0; action != 7; ++action)
                    replacement_actions[action] = Address(replacements.semantic[wave * 15 + action_rows[action]]);
                manager[0x24c / 4] = 7; manager[0x250 / 4] = Address(replacement_primary);
                manager[0x278 / 4] = 8; manager[0x27c / 4] = Address(replacement_secondary);
                manager[0x260 / 4] = 7; manager[0x264 / 4] = Address(replacement_actions);
                const auto replacement_source = wave < 2 ? BattleCaptureSource::Geometry : BattleCaptureSource::Registry;
                if (!check.Require(captured.BeginPhase(BattlePhase::Preparation, 63 + wave) &&
                                   captured.CommitPhase(BattlePhase::Preparation) &&
                                   captured.BeginPhase(BattlePhase::Movement, 63 + wave) &&
                                   replacement_case.Capture(captured, Address(manager), kBattleFieldAll & captured.CaptureFields(),
                                                      replacement_source) &&
                                   captured.TableCounts().entities == capture_capacity.persistent_entities &&
                                   captured.TableCounts().occurrences == 0 &&
                                   capture_movement.Run(captured, &pool.value, partitions, Address(manager)) &&
                                   captured.TableCounts().occurrences == 7,
                                   "real Movement admits a full-capacity source set before reconstructing its repeated actions")) return false;
                for (unsigned row = 0; row != 15; ++row) {
                    const unsigned index = wave * 15 + row;
                    const auto live_row = BattleIdentityFindCurrent(captured, 0xc0000000u + index);
                    if (!check.Require(live_row != kNoBattleIndex &&
                                       captured.Bindings()[live_row].record == replacements.semantic[index],
                                       "full replacement retains all 15 distinct current native identities")) return false;
                    if (wave && !check.Require(BattleIdentityFindCurrent(captured, previous_ids[row].full_serial) == kNoBattleIndex &&
                                              captured.Hot().ids[row].incarnation > previous_max_incarnation,
                                              "full replacement retires every prior identity before reusing all capacity slots with fresh incarnations")) return false;
                    previous_ids[row] = captured.Hot().ids[row];
                }
                check.Require(captured.OccurrenceToSlot()[0] == captured.OccurrenceToSlot()[3] &&
                              captured.OccurrenceToSlot()[1] == captured.OccurrenceToSlot()[5],
                              "full-capacity live reconstruction retains both repeated action identities");
                if (!captured.CommitPhase(BattlePhase::Movement)) return false;
            }
            if (!replacement_case.Finish()) return false;
            manager[0x24c / 4] = manager[0x278 / 4] = manager[0x260 / 4] = 0;
            manager[0x250 / 4] = manager[0x27c / 4] = manager[0x264 / 4] = Address(empty);
        }
        }
    }
    return check.failures == 0;
}
struct SnapshotFailureReceipt {
    HANDLE writer;
    unsigned mode;
    SnapshotExecutable* executable = nullptr;
};
void SnapshotExpectedFailure(void* context) {
    const auto& receipt = *static_cast<SnapshotFailureReceipt*>(context);
    if (receipt.mode == 6) {
        const auto* executable = receipt.executable;
        if (!executable || executable->observation[11] != 1 ||
            executable->observation[12] != 0x027f || (executable->observation[13] & 0xffc0u) != 0x1f80 ||
            NativeValue<unsigned>(executable->item_records[1], 8) != 0 ||
            NativeValue<unsigned>(executable->x + 0xf0, 0x5c) != 1 ||
            NativeValue<unsigned>(executable->y + 0xfc, 0x28) != 1 ||
            NativeValue<float>(executable->y + 0xfc + 0x2c, 0x28) != 9876.5f) return;
    }
    const std::uint32_t words[2]{0x534e5046u, receipt.mode};
    DWORD written = 0;
    WriteFile(receipt.writer, words, sizeof(words), &written, nullptr);
    // Return deliberately: the actual selected snapshot path must fast-fail even if its reporter returns.
}
} // namespace

bool SetBattleQualificationImage(const char* path) {
    if (!path || !path[0]) return false;
    qualification_image_path = path;
    return true;
}

bool RunBattleSnapshotFailureScenario(unsigned mode, void* writer) {
    if (mode > 6 || !writer) return false;
    const BattleStateCapacity capacity{1, 1, 0, 0, 0};
    const unsigned presentation_capacity = mode == 5 ? 1u : 2u;
    Arena state_arena(BattleState::StorageRequirement(capacity));
    Arena presentation_arena(BattlePresentation::StorageRequirement(presentation_capacity, 1));
    NativeRecords native(1, 0);
    float normal[16]{}; normal[13] = 1;
    BattlePresentationPose pose{}; pose.active = 1;
    SeedRenderRecord(native.semantic[0], 1, normal, pose);
    SnapshotExecutable executable; SnapshotRegistry registry;
    const std::vector<void*> records{nullptr, native.semantic[0]};
    if (!executable.Prepare(records, registry, 1)) return false;
    if (mode == 5) executable.context[0x18 / 4] = 1;
    BattleState state; BattlePresentation publication;
    if (!state.Reset(state_arena.lease, capacity) || !state.BeginPhase(BattlePhase::Preparation, 1) ||
        !BattleIdentityBeginCapture(state) || !BattleIdentityRetain(state, 1, native.semantic[0]) ||
        !BattleIdentityFinishRetention(state) ||
        !BattleIdentityObserve(state, 1, native.semantic[0], 0, kNoBattleIndex, nullptr) ||
        !BattleIdentityEndCapture(state) || !state.CommitPhase(BattlePhase::Preparation) ||
        !publication.Reset(presentation_arena.lease, presentation_capacity, 1) ||
        !publication.ConfigureNative(Address(registry.model), SnapshotImage().AddressBase())) return false;
    // Establish the incomplete renderer registration BEFORE its first native publication.
    // A serial mutation after publication cannot invalidate a still-owned immutable pose.
    if (mode == 4) native.Serial(0, 0);
    if (mode == 6) {
        executable.item_vtable[0x20 / 4] = Address(reinterpret_cast<void*>(&SnapshotMutatingScalar));
        NativeField(executable.y + 0xfc + 0x2c, 0x28, 9876.5f);
    }
    if (mode != 0 && (!publication.BeginUpdate() || publication.Initialize(state) != BattlePresentationResult::Published)) return false;
    if (mode == 2 && !publication.Reset(presentation_arena.lease, presentation_capacity, 1)) return false;
    if (mode == 3 && (!publication.BeginUpdate() || publication.FinishUpdate(state) != BattlePresentationResult::Error || !publication.Closed())) return false;
    SnapshotFailureReceipt receipt{static_cast<HANDLE>(writer), mode, &executable};
    if (!executable.Start(publication, native.semantic[0], nullptr, &SnapshotExpectedFailure, &receipt)) return false;
    if (mode == 1) executable.task[4] = 0; // malformed selected owner is not a legitimate late item.
    if (mode == 4) {
        auto* constructor_x = executable.x + 0xf0;
        auto* constructor_y = executable.y + 0xfc;
        NativeField(constructor_x, 0x5c, 7u); NativeField(constructor_y, 0x28, 9u);
        for (unsigned version = 0; version != 2; ++version) {
            NativeField(constructor_x, 0x60 + version * 36, 123.0f + version);
            NativeField(constructor_y, 0x2c + version * 104, 234.0f + version);
        }
        std::byte preserved_x[0xf0], preserved_y[0xfc];
        std::memcpy(preserved_x, constructor_x, sizeof(preserved_x));
        std::memcpy(preserved_y, constructor_y, sizeof(preserved_y));
        auto ConstructorPreserved = [&] {
            return !std::memcmp(preserved_x, constructor_x, sizeof(preserved_x)) &&
                   !std::memcmp(preserved_y, constructor_y, sizeof(preserved_y)) &&
                   executable.observation[11] == 0;
        };
        std::uint32_t before[kntwr_snapshot_workers::kWords]{}, after[kntwr_snapshot_workers::kWords]{};
        kntwr_snapshot_workers::Snapshot(before);
        executable.Execute();
        kntwr_snapshot_workers::Snapshot(after);
        if (after[3] - before[3] != 1 || after[15] != before[15] || !ConstructorPreserved()) {
            std::fprintf(stderr, "snapshot mode=4 first-miss premise failed: tick=1 visited=%u produced=%u constructor_preserved=%u\n",
                         after[3] - before[3], after[15] - before[15], ConstructorPreserved() ? 1u : 0u);
            return false;
        }
        for (unsigned tick = 2; tick <= 3; ++tick) {
            registry.SetContext(executable.context, tick);
            if (!publication.BeginUpdate() || !CapturePublishedSet(state, tick, native, nullptr, 0) ||
                !CompletePublishedTick(state, tick) || publication.FinishUpdate(state) != BattlePresentationResult::Published) return false;
            kntwr_snapshot_workers::Snapshot(before);
            executable.Execute(); // tick two is legal; the same item still deferred at tick three must fail closed.
            kntwr_snapshot_workers::Snapshot(after);
            if (after[3] - before[3] != 1 || after[15] != before[15] || !ConstructorPreserved()) {
                std::fprintf(stderr, "snapshot mode=4 deferred-frame premise failed: tick=%u visited=%u produced=%u constructor_preserved=%u\n",
                             tick, after[3] - before[3], after[15] - before[15], ConstructorPreserved() ? 1u : 0u);
                return false;
            }
        }
    } else {
        if (mode == 5) executable.context[0x18 / 4] = 2; // a slot beyond the activation-owned presentation lease.
        executable.Execute();
    }
    return false; // Reaching here is a consumer-visible fail-open regression.
}

bool RunBattleQualificationScenario(unsigned workers, unsigned partitions, unsigned layout,
                                    unsigned perturbation, std::uint64_t* result_digest) {
    if (!result_digest || workers > NTW_POOL_MAX_WORKERS || !partitions) return false;
    *result_digest = 0;
    Checks check;
    CanonicalDigest digest;
    FPGuard restore;
    const std::uint16_t caller_cw = perturbation & 1 ? 0x0e7f : 0x0a7f;
    const unsigned caller_csr = perturbation & 2 ? 0x7f80 : 0x5f80;
    SetControlWord(caller_cw); _mm_setcsr(caller_csr);
    if (!IdentityLifecycle(check, digest, layout) || !FullCapacityChurn(check, digest, layout) ||
        !WideNeighbors(check, digest, layout) || !OwnedHeadingMath(check, digest)) return false;
    Pool pool;
    if (!check.Require(pool.Start(workers), "real persistent worker pool admits requested worker count")) return false;
    if (!PoolCapacity(check, pool, workers)) return false;
    if (!check.Require(RunBattlePoolScheduleQualification(&pool.value),
                       "actual live worker failure/SEH drains preserve subsequent gameplay schedules")) return false;
    if (!OwnedBrainListMutations(check, pool, partitions, digest, layout) ||
        !CollisionBeforeNativeBrain(check, pool, partitions, digest, layout) ||
        !ShortRawReceiver(check, pool, partitions, digest, layout) ||
        !NativeMovementActions(check, pool, partitions, digest, layout) ||
        !NativeMovementActions(check, pool, partitions, digest, layout + 1, 1) ||
        !NativeMovementActions(check, pool, partitions, digest, layout + 2, 2)) return false;
    if (!MixedRoleFrontiers(check, digest, layout) || !OccurrenceRollback(check, digest, layout) ||
        !PartialFrontierPublication(check, digest, layout) ||
        !LateIdentityPublication(check, pool, digest, layout) ||
        !ReboundRelatedPublication(check, pool, digest, layout) ||
        !ScalarReadsetPublication(check, pool, digest, layout)) return false;
    const BattleStateCapacity capacity{kEntities, kEntities + 1, 0, 0, 0};
    Arena arena(BattleState::StorageRequirement(capacity), layout);
    Arena presentation_arena(BattlePresentation::StorageRequirement(kEntities, kEntities + 1), layout + 3);
    BattlePresentation publication;
    BattleState state;
    NativeRecords native(kEntities, layout);
    float snapshot_normal_frame[16]{};
    snapshot_normal_frame[13] = 1.0f;
    if (!check.Require(state.Reset(arena.lease, capacity) && state.BeginPhase(BattlePhase::Preparation, 77) &&
                       BattleIdentityBeginCapture(state), "consumer fixture opens native tick preparation")) return false;
    for (unsigned row = 0; row != kEntities; ++row) {
        std::memset(native.semantic[row], 0, 0x700);
        NativeField(native.semantic[row], 0, Address(native.vtable));
        NativeField(native.semantic[row], 0x10, Address(snapshot_normal_frame));
        NativeField<std::uint8_t>(native.semantic[row], 0x30, 1);
        NativeField<std::uint8_t>(native.semantic[row], 0xa1, 1);
        NativeField(native.semantic[row], 0x68, 1.0f); NativeField(native.semantic[row], 0x6c, 1.0f);
        NativeField<std::uint16_t>(native.semantic[row], 0x64, 0xf123);
        NativeField<std::uint8_t>(native.semantic[row], 0xa0, 1);
        NativeField(native.semantic[row], 0x94, 5.0f); NativeField(native.semantic[row], 0x90, -2.0f);
        NativeField(native.semantic[row], 0x98, 0x10203040u);
        NativeField(native.semantic[row], 0x144, 1.25f); NativeField(native.semantic[row], 0x148, -4.5f);
        NativeField(native.semantic[row], 0x14c, 2.5f); NativeField(native.semantic[row], 0x150, -3.5f);
        NativeField(native.semantic[row], 0x154, 6.25f); NativeField(native.semantic[row], 0x1b8, 0x18u);
        NativeField(native.semantic[row], 0x1bc, 0x12345678u); NativeField(native.semantic[row], 0x1c4, 0x76543210u);
        NativeField(native.semantic[row], 0x1e0, 7.5f); NativeField(native.semantic[row], 0x1e4, 13.0f);
        native.Serial(row, Serial(row));
        if (!check.Require(BattleIdentityRetain(state, Serial(row), native.semantic[row]),
                           "complete future source set participates before any identity reuse")) return false;
    }
    if (!check.Require(BattleIdentityFinishRetention(state), "future source retention finishes before canonical actions")) return false;
    // A,B,A,C comes before independent rows. Allocation addresses and unused bytes vary per process.
    for (unsigned occurrence = 0; occurrence != kEntities + 1; ++occurrence) {
        const unsigned semantic = occurrence == 2 ? 0 : occurrence > 2 ? occurrence - 1 : occurrence;
        native.Serial(semantic, Serial(semantic));
        BattleIndex row = kNoBattleIndex;
        const BattleIndex parent = occurrence == 1 ? 0 : occurrence == 2 || occurrence == 3 ? 1 : kNoBattleIndex;
        if (!check.Require(BattleIdentityObserve(state, Serial(semantic), native.semantic[semantic], occurrence,
                           parent, &row), "real occurrence capture keeps source action order")) return false;
        auto& hot = state.Hot();
        hot.active[row] = hot.inserted[row] = 1; hot.roles[row].source_value = static_cast<std::uint16_t>(semantic % 7);
        hot.states[row] = semantic % 4; hot.capabilities[row] = semantic & 255u;
        hot.x[row] = hot.y[row] = hot.z[row] = 0;
        hot.extent[row] = hot.radius[row] = 1; hot.headings[row] = 0xf123;
        hot.associations[row].parent = semantic == 1 ? 0 : semantic == 2 ? 1 : kNoBattleIndex;
    }
    if (!check.Require(BattleIdentityEndCapture(state) && state.SealPhaseInputs(),
                       "prepared compact inputs seal before readers enter")) return false;
    const auto preparation = state.PhaseView();
    check.Require(!state.CanCapture(kBattleFieldPose) && !state.SetTableCounts(state.TableCounts()),
                  "sealed worker input rejects adapter and lifecycle recapture");
    DenseNeighbors(check, state, pool, digest, layout); Roles(check, state, digest);
    check.Require(state.CommitPhase(BattlePhase::Preparation) && !state.IsCurrent(preparation) &&
                  publication.Reset(presentation_arena.lease, kEntities, kEntities + 1) &&
                  publication.BeginUpdate() && !publication.AcquireRead() && publication.Initialize(state) == BattlePresentationResult::Published &&
                  publication.BeginUpdate() && !state.BeginPhase(BattlePhase::Collision, 78) &&
                  state.BeginPhase(BattlePhase::Collision, 77) && state.SealPhaseInputs(),
                  "activation publishes completed Preparation before later native writers start");
    const auto collision = state.PhaseView();
    DenseContacts(check, state, pool, partitions, digest, layout);
    check.Require(!state.IsCurrent(collision) && state.BeginPhase(BattlePhase::Brain, 77),
                  "actual complete collision stage commits before Brain capture in the same tick");
    FinalizerMotion(check, state, native);
    for (unsigned row = 0; row != kEntities; ++row) {
        auto& input = state.BrainInputs()[row]; input = {};
        input.x = static_cast<float>(row); input.z = -static_cast<float>(row);
        input.vector_x = 3; input.vector_z = 4; input.speed = 10; input.step_scale = 0.5f;
        input.length_epsilon = 0.001f; input.has_motion = 1;
    }
    check.Require(state.SealPhaseInputs(), "Brain compact frontier seals after ordered native capture");
    BrainBatch batch{state.PhaseView(), perturbation};
    BattleScheduleRange range{0, kEntities, &BrainWork, &batch};
    BattleSchedulePhase phase{1, 0, &range, 1, &BrainComplete, &batch};
    BattleScheduleRequest request{&pool.value, partitions, 0x027f, 0, 0x1f80, &phase, 1};
    const auto execution = ExecuteBattleSchedule(request);
    check.Require(execution.status == BattleScheduleStatus::Completed && execution.completed_phases == 1,
                  "actual compact Brain kernel completes under worker/schedule perturbation");
    check.Require(ControlWord() == caller_cw && _mm_getcsr() == caller_csr,
                  "dirty worker/completion callbacks restore the caller's noncanonical FP controls");
    for (unsigned row = 0; row != kEntities; ++row) {
        const auto& output = batch.view.output.brain_outputs[row];
        digest.Float(output.desired_x); digest.Float(output.desired_z); digest.U32(output.has_motion);
    }
    const auto sealed_brain = state.PhaseView();
    check.Require(state.PublishPhaseOutputs() && !state.IsCurrent(sealed_brain) &&
                  state.NativeModelTick() == 77 && state.Phase() == BattlePhase::Brain &&
                  !state.InputsSealed(), "joined frontier publication invalidates readers without ending Brain or advancing time");
    check.Require(state.CommitPhase(BattlePhase::Brain) &&
                  state.BeginPhase(BattlePhase::Intervening, 77),
                  "completed Brain admits the same-tick native writer boundary");
    state.Hot().dx[0] = 0.25f; state.Hot().dy[0] = -0.5f; state.Hot().dz[0] = 0.75f;
    NativeField(native.semantic[0], 0xd4, 0.25f); NativeField(native.semantic[0], 0xd8, -0.5f);
    NativeField(native.semantic[0], 0xdc, 0.75f);
    check.Require(state.CanCapture(kBattleFieldMotion) && !(state.OwnedFields(0) & kBattleFieldMotion) &&
                  state.CommitPhase(BattlePhase::Intervening) &&
                  state.BeginPhase(BattlePhase::Movement, 77), "intervening native displacement stays authoritative for Movement");
    check.Require(state.SealPhaseInputs(), "movement input seals refreshed native displacement");
    CompactMovement(check, state, pool, partitions);
    check.Require(state.CommitPhase(BattlePhase::Movement), "completed movement output publishes once");
    Presentation(check, state, native, publication, pool, digest);
    std::vector<BattleIndex> semantic(kEntities);
    for (unsigned row = 0; row != kEntities; ++row) semantic[row] = row;
    std::sort(semantic.begin(), semantic.end(), [&](BattleIndex a, BattleIndex b) {
        return state.Hot().ids[a].full_serial < state.Hot().ids[b].full_serial;
    });
    for (const auto row : semantic) {
        const auto& hot = state.Hot(); digest.Id(hot.ids[row]); digest.U32(hot.active[row]); digest.U32(hot.inserted[row]);
        digest.U32(hot.roles[row].source_value); digest.U32(hot.states[row]); digest.U32(hot.capabilities[row]);
        digest.Float(hot.x[row]); digest.Float(hot.y[row]); digest.Float(hot.z[row]); digest.U32(hot.headings[row]);
        digest.Float(hot.dx[row]); digest.Float(hot.dy[row]); digest.Float(hot.dz[row]);
    }
    check.Require(state.BeginPhase(BattlePhase::Preparation, 78) && state.OwnedFields(0) == 0,
                  "next authoritative tick releases earlier field ownership");
    if (!BattleInvocationLifecycle(check, pool, partitions, digest, layout)) return false;
    check.Require(pool.Stop(), "worker shutdown drains the exact team before private storage release");
    std::size_t stopped_reserved = 31, stopped_committed = 37;
    check.Require(!MeasureBattlePoolStorage(&pool.value, stopped_reserved, stopped_committed) &&
                  stopped_reserved == 31 && stopped_committed == 37,
                  "a stopped pool cannot be admitted as a fresh active storage authority");
    if (!check.failures) *result_digest = digest.value;
    return check.failures == 0;
}
#ifndef KNTWR_BATTLE_DETERMINISM_DRIVER
int main(int argc, char** argv) {
    if (argc != 3 || std::strcmp(argv[1], "--image") || !SetBattleQualificationImage(argv[2])) return 2;
    std::uint64_t digest = 0;
    const bool ok = RunBattleQualificationScenario(3, 7, 11, 7, &digest) && RunBattleCapacityQualification();
    if (ok) std::printf("native battle consumer qualification passed; canonical digest=%016llX\n",
                        static_cast<unsigned long long>(digest));
    return ok ? 0 : 1;
}
#endif
