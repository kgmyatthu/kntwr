// Private-image differential oracle: the untouched 0x57DC30/0x81A790 and
// 0x7EFA80 insertion bodies versus the linked production Phase-B solver.
// Only private allocator boundaries are supplied; no game file is modified.
// Recording virtuals stand in for fixture-owned entities, not collision code.
//
// Intentional Phase-B divergences from the original image (everything else is
// still compared against it):
//  * Packets are selected once from stage-entry state and computed in parallel;
//    callback mutations of geometry/flags/radius/height cannot add or remove
//    pairs in the tick that made them. Immutable-input fixtures therefore keep
//    the original accepted pair set. Mutation fixtures use a native run with the
//    mutation disabled as the frozen reference, and a live native run only to
//    document and pin the old live divergence.
//  * Per-record numeric sums (+70..+7C) are privately accumulated and reduced
//    deterministically before any callback, so they are compared with a forward
//    error bound scaled by absolute totals and by incident pair count, not bits.
//    Callbacks observe those FINAL sums, not the original's intermediate sums.
//  * Final velocities (+80/+84), labels (+88), +40 processed bytes and callback
//    receiver/argument order still match the native image exactly. Fully supported
//    stages finish ordered redistribution/label stores before any callback, so
//    callbacks observe FINAL processed bytes, velocities and labels too.
//  * Mixed native-local stages retain original per-record processed-byte timing
//    and interleaved redistribution/callbacks. Native-local queries execute at
//    their original position and retain original intermediate numeric sums.
//  * Whole-stage fallbacks to the original (grid/capacity/chunk-fault/sticky) are
//    compared bit-for-bit including callback observations.
//  * Every unordered logical pair must be applied and called back at most once
//    in both engines; the solver's Contacts/Callbacks counters must equal the
//    number of non-native-local unordered pairs, so duplicate processing fails.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include <functional>
#include <memory>
#include <utility>
#include "core/kntwr_attribution.h"
#include "loco/native_owned_grid.h"
#include "native_image_relocation.h"
#include "native_collision_solver.h"
#include "native_contact.h"
#include "native_query_identity.h"
#include "native_worker_dispatch.h"
#pragma fenv_access(on)
using U = uint32_t;
using B = unsigned char;
using Pair = std::array<U, 2>; // unordered record pair {min, max}
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static_assert(kntwr_collide::WordCount == 61, "oracle samples the full 61-word diagnostic block");
static_assert(kntwr_collide::UnsupportedCells == 43 && kntwr_collide::ShapedPairs == 44 &&
    kntwr_collide::AuditThreadUs == 60, "performance diagnostics append after the existing 44 words");
static_assert(kntwr_collide::CandidateCountBound(0, 7) == 0 &&
    kntwr_collide::CandidateCountBound(0xffffffffu, 0) == 0 &&
    kntwr_collide::CandidateCountBound(0xffffffffu, 1) == 0,
    "candidate count has no destinations for empty or singleton merged registries");
static_assert(kntwr_collide::CandidateCountBound(3, 3) == 6 &&
    kntwr_collide::CandidateCountBound(3, 7) == 18,
    "secondary destinations contribute without becoming primary queries");
static_assert(kntwr_collide::CandidateCountBound(65536, 65536) == 4294901760u &&
    kntwr_collide::CandidateCountBound(65535, 65538) == 0xffffffffu &&
    kntwr_collide::CandidateCountBound(65536, 65537) == 0xffffffffu &&
    kntwr_collide::CandidateCountBound(0xffffffffu, 0xffffffffu) == 0xffffffffu,
    "candidate count preserves representable totals and saturates only above the U32 domain");
extern "C" {
U __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
U __stdcall ntw_pool_shutdown(ntw_pool*);
U __stdcall ntw_pool_worker_start(void*);
void __stdcall ntw_pool_dispatch(U, U, U, void*);
}
static B* image;
static U delta, checks, cases;
static const char* currentCase = "mapping";
static U ownerThread;
[[noreturn]] static void Fail(const char* fmt, ...) {
    std::fprintf(stderr, "FAIL [%s]: ", currentCase);
    va_list ap; va_start(ap, fmt); std::vfprintf(stderr, fmt, ap); va_end(ap);
    std::fputc('\n', stderr); std::exit(1);
}
static void Require(bool ok, const char* what) { ++checks; if (!ok) Fail("%s", what); }
template<class T> static T Get(const void* p, size_t off) {
    T v; std::memcpy(&v, static_cast<const B*>(p) + off, sizeof(v)); return v;
}
template<class T> static void Put(void* p, size_t off, T v) {
    std::memcpy(static_cast<B*>(p) + off, &v, sizeof(v));
}
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> static U Fn(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
static void ResetFp() {
    unsigned short cw = 0x27f;
    __asm { fninit }
    __asm { fldcw cw }
    _mm_setcsr(0x1f80);
}
static void* __cdecl Allocate(size_t n, void*) {
    void* p = std::malloc(n ? n : 1); Require(p != nullptr, "private native heap allocation"); return p;
}
static void __cdecl Release(void* p) { std::free(p); }
static void Jump(U va, U target) {
    B* p = At(va); p[0] = 0xb8; Put(p, 1, target); p[5] = 0xff; p[6] = 0xe0;
}
static void Map(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open supported image read-only");
    Require(!std::fseek(f, 0, SEEK_END), "seek image"); long n = std::ftell(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size"); std::rewind(f);
    std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0, "SHA image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4"), "supported image identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
        MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private image mapping"); delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
            std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
        reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta), "image relocation");
    Jump(0xff7f20, Fn(&Allocate)); Jump(0xff7ef0, Fn(&Release));
    Require(FlushInstructionCache(GetCurrentProcess(), image, nt->OptionalHeader.SizeOfImage) != 0, "flush private loader seams");
}
struct Record { B bytes[0x680]; }; // through the LAND fields Predict reads (+0x5B8, +0x67C)
struct Node { U type, serial, payload, owner, previous, next, head; };
static_assert(sizeof(Node) == 0x1c, "native node stride");
struct Event {
    U receiver, argument;
    std::array<U, 7> receiverState, argumentState; // +70..+88 at callback position
    B receiverDone, argumentDone;
};
static std::vector<Event>* events;
static B* mutationTarget;
static U mutationMode;
static bool raiseAfterContact;
static B* poisonShape;
static void __stdcall PoisonGatherDispatch(U user, U body, U chunks, void* context) {
    B* target = poisonShape;
    if (!target) { ntw_pool_dispatch(user, body, chunks, context); return; }
    poisonShape = nullptr;
    const U originalShape = Get<U>(target, 0x60);
    // Gather copies but never dereferences this pointer. Restore live memory
    // after the genuine dispatch barrier; a later numeric chunk faults on its
    // snapshot while native pre-write fallback sees the restored valid input.
    Put(target, 0x60, U(1));
    ntw_pool_dispatch(user, body, chunks, context);
    Put(target, 0x60, originalShape);
}
static void __fastcall Contact(void* receiver, void*, void* argument) {
    Require(GetCurrentThreadId() == ownerThread, "callbacks execute on owner");
    Event e{}; e.receiver = Get<U>(receiver, 0x2c); e.argument = Get<U>(argument, 0x2c);
    std::memcpy(e.receiverState.data(), static_cast<B*>(receiver) + 0x70, 28);
    std::memcpy(e.argumentState.data(), static_cast<B*>(argument) + 0x70, 28);
    e.receiverDone = Get<B>(receiver, 0x40); e.argumentDone = Get<B>(argument, 0x40);
    events->push_back(e);
    Put(receiver, 0x13c, Get<U>(receiver, 0x13c) + 1);
    Put(argument, 0x13c, Get<U>(argument, 0x13c) + 1);
    if (mutationTarget && e.receiver == 1 && e.argument == 0) {
        if (mutationMode == 1 || mutationMode == 4)
            Put(mutationTarget, 0x54, mutationMode == 1 ? 0.0f : 3.0f);
        if (mutationMode == 2 || mutationMode == 5)
            Put(mutationTarget, 0x38, mutationMode == 2 ? U(0) : U(1));
        if (mutationMode == 3 || mutationMode == 6)
            Put(mutationTarget, 0x58, mutationMode == 3 ? 0.0f : 0.5f);
    }
    if (raiseAfterContact && e.receiver == 1 && e.argument == 0) {
        // Effects have completed: fault-free native is a valid output oracle.
        // Raise only once, only inside production solver callback consumption.
        raiseAfterContact = false;
        RaiseException(0xe0422001u, 0, 0, nullptr);
    }
}
static U vtable[18];
struct Input {
    float x = 0, y = 0, z = 0, height = 3, radius = 1;
    float mass = 1, inverse = 1, vx = 0, vz = 0;
    U flags = 1, team = 1, exclusion = 0x10000, label = 0;
    B active = 1, processed = 0, bump = 0, weight = 0;
    uint16_t heading = 0;
    U shape = 0;
    bool inserted = true;
    U nodeType = 8;
};
struct Spec {
    std::vector<Input> input;
    std::vector<U> order;
    U tick = 1;
    B rebuild = 0;
    bool reverseInsertion = false;
    bool controlled = true;
    bool breadthFirst = false;
    bool invalidGrid = false;
    bool foreignNodes = false;
    U primaryCount = 0xffffffffu; // trailing records may be foreign grid producers
    U nodeCapacity = 1024; // explicit one-cell dense fixtures need no full-grid node reserve
    U expectedNativeQueries = 0;
    U expectedSolverContacts = 0xffffffffu;
    U mutation = 0;
    bool callbackFault = false;
    bool workerFault = false;
    // Trailing inserted records (index >= primaryCount) are registered in the manager's secondary
    // registry (count +278, pointer +27C; destination-only for the solver) instead of left unregistered.
    bool secondaryRegistry = false;
    U expectedContacts = 0xffffffffu;
    // Mutation fixtures only: pair count of the frozen (mutation-disabled) reference.
    // expectedContacts then pins the old LIVE native count for the same fixture.
    U frozenContacts = 0xffffffffu;
    // Require native intermediate callback sums to differ from final solver sums.
    bool expectFinalObservation = false;
    U expectedShapedPairs = 0xffffffffu;
    bool checkCellCoverage = false;
    bool expectFinalOwnerObservation = false;
};
struct Fixture {
    std::array<B, 0x280> manager{};
    std::array<B, 0x10> root{};
    std::array<B, 0x100> model{};
    // Avoidance manager (model+0xCC) with the pinned image vtable: admits contact-response stages.
    std::array<B, 0x100> avoid{};
    std::vector<B> avoidBits = std::vector<B>(0x2000);
    std::array<B, 0x28> grid{};
    std::array<U, 1024> cells{};
    std::vector<Record> records;
    std::vector<std::vector<Node>> nodes;
    std::vector<U> registry, worklist, secondary;
    std::vector<Event> calls;
    U mutation;
    bool callbackFault;
    bool workerFault;
    explicit Fixture(const Spec& spec) : records(spec.input.size()), nodes(spec.input.size()),
        registry(spec.primaryCount == 0xffffffffu ? spec.input.size() : spec.primaryCount),
        worklist(registry.size()), mutation(spec.mutation),
        callbackFault(spec.callbackFault), workerFault(spec.workerFault) {
        Put(root.data(), 8, A(model.data())); Put(model.data(), 0x58, spec.tick);
        Put(model.data(), 0xcc, A(avoid.data())); Put(avoid.data(), 0, A(At(0x1334234)));
        Put(avoid.data(), 0x90, A(avoidBits.data()));
        Put(model.data(), 0xa4, A(grid.data())); Put(grid.data(), 0, A(cells.data()));
        // Actual insertion: both axes use +10; +14 is an UNSIGNED clamp max.
        // The original body performs FADD -0.5, not the design's historical -1.
        Put(grid.data(), 8, U(5)); Put(grid.data(), 0x10, U(16));
        Put(grid.data(), 0x14, U(31)); Put(grid.data(), 0x24, 0.25f);
        Put(manager.data(), 0, A(root.data())); Put(manager.data(), 0x24c, U(registry.size()));
        Put(manager.data(), 0x250, A(registry.data())); Put(manager.data(), 0x25c, U(registry.size()));
        Put(manager.data(), 0x260, U(worklist.size()));
        Put(manager.data(), 0x264, A(worklist.data())); Put(manager.data(), 0x268, spec.rebuild);
        for (U i = 0; i < records.size(); ++i) {
            B* r = records[i].bytes; const Input& s = spec.input[i];
            if (i < registry.size()) registry[i] = A(r);
            Put(r, 0, A(vtable)); Put(r, 0x28, A(root.data())); Put(r, 0x2c, i);
            Put(r, 0x30, s.active); Put(r, 0x38, s.flags); Put(r, 0x3c, s.exclusion);
            Put(r, 0x40, s.processed); Put(r, 0x44, s.team); Put(r, 0x48, s.x);
            Put(r, 0x4c, s.y); Put(r, 0x50, s.z); Put(r, 0x54, s.height); Put(r, 0x58, s.radius);
            Put(r, 0x5c, s.bump); Put(r, 0x60, s.shape); Put(r, 0x64, s.heading); Put(r, 0x66, s.weight);
            Put(r, 0x68, s.mass); Put(r, 0x6c, s.inverse); Put(r, 0x80, s.vx); Put(r, 0x84, s.vz);
            Put(r, 0x88, s.label);
            // Nonzero incoming accumulators catch accidental replacement/clearing.
            Put(r, 0x70, 0.125f); Put(r, 0x74, -0.25f); Put(r, 0x78, 0.375f); Put(r, 0x7c, 0.5f);
            if (s.inserted) {
                nodes[i].resize(spec.nodeCapacity);
                for (Node& node : nodes[i]) node = {spec.foreignNodes ? 16u : s.nodeType, i, A(r + 0x30), A(r), 0, 0, 0};
                Put(r, 0xa8, A(nodes[i].data())); Put(r, 0xb0, U(nodes[i].size()));
            }
        }
        using Insert = void(__fastcall*)(void*);
        auto insert = reinterpret_cast<Insert>(At(0x7efa80));
        ResetFp();
        for (U j = 0; j < records.size(); ++j) {
            const U i = spec.reverseInsertion ? U(records.size()) - j - 1 : j;
            if (spec.input[i].inserted) {
                insert(records[i].bytes);
                Require(Get<U>(records[i].bytes, 0xac) <= nodes[i].size(), "real insertion fits node capacity");
            }
        }
        for (U i = 0; i < worklist.size(); ++i) worklist[i] = registry[spec.order.empty() ? i : spec.order[i]];
        if (spec.secondaryRegistry) {
            for (U i = U(registry.size()); i < records.size(); ++i) secondary.push_back(A(records[i].bytes));
            Put(manager.data(), 0x278, U(secondary.size())); Put(manager.data(), 0x27c, A(secondary.data()));
        }
        // Deliberately unsupported solver geometry, after genuine insertion.
        // Original queries use node head slots, so this is safe for native fallback.
        if (spec.invalidGrid) Put(grid.data(), 8, U(32));
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
    std::vector<U> Order() const {
        std::vector<U> result;
        for (U r : worklist) result.push_back(Get<U>(reinterpret_cast<void*>(r), 0x2c));
        return result;
    }
    bool ShareCell(U a, U b) const {
        const U na = Get<U>(records[a].bytes, 0xac), nb = Get<U>(records[b].bytes, 0xac);
        for (U i = 0; i < na; ++i) for (U j = 0; j < nb; ++j)
            if (nodes[a][i].head == nodes[b][j].head) return true;
        return false;
    }
};
static std::vector<Pair> PairSet(const std::vector<Event>& calls, const char* who) {
    std::vector<Pair> result;
    for (const Event& e : calls) {
        if (e.receiver == e.argument) Fail("%s called record %u back with itself", who, e.receiver);
        result.push_back({std::min(e.receiver, e.argument), std::max(e.receiver, e.argument)});
    }
    std::sort(result.begin(), result.end());
    const auto duplicate = std::adjacent_find(result.begin(), result.end());
    if (duplicate != result.end())
        Fail("%s processed unordered pair {%u,%u} more than once (%zu callbacks)", who, (*duplicate)[0], (*duplicate)[1], calls.size());
    ++checks;
    return result;
}
// Records whose chains meet an unsupported node execute the original query at
// their native position; pairs touching them keep original (intermediate) timing.
static std::vector<bool> NativeLocal(const Fixture& f, const Spec& spec) {
    std::vector<bool> local(f.records.size(), false);
    if (!spec.expectedNativeQueries) return local;
    for (U i = 0; i < f.registry.size(); ++i) for (U j = 0; j < f.records.size(); ++j) {
        const bool unsupported = spec.foreignNodes || spec.input[j].nodeType != 8 || j >= f.registry.size();
        if (unsupported && f.ShareCell(i, j)) local[i] = true;
    }
    for (U j = U(f.registry.size()); j < f.records.size(); ++j) local[j] = true;
    return local;
}
static void CheckBfs(const Fixture& f) {
    // Build only the visibility graph from game-inserted node head slots, not a
    // second collision implementation. Rebuild enqueues rejected candidates too.
    const U n = U(f.records.size()); std::vector<U> component(n, n), depth(n), queue;
    for (U seed = 0; seed < n; ++seed) if (component[seed] == n) {
        queue.clear(); queue.push_back(seed); component[seed] = seed;
        for (size_t q = 0; q < queue.size(); ++q) for (U j = 0; j < n; ++j)
            if (component[j] == n && f.ShareCell(queue[q], j)) {
                component[j] = seed; depth[j] = depth[queue[q]] + 1; queue.push_back(j);
            }
    }
    auto order = f.Order(); U lastComponent = 0, lastDepth = 0;
    for (U i = 0; i < n; ++i) {
        U c = component[order[i]], d = depth[order[i]];
        if (i && c == lastComponent) Require(d >= lastDepth, "BFS nondecreasing levels within visibility component");
        else {
            Require(!i || c > lastComponent, "components follow ascending unseen registry seeds");
            Require(d == 0 && order[i] == c, "component starts at its seed");
        }
        lastComponent = c; lastDepth = d;
    }
}
static void Compare(const Fixture& expected, const Fixture& actual, const Spec& spec, bool original) {
    const auto pairs = PairSet(expected.calls, "native reference");
    Require(PairSet(actual.calls, "production solver") == pairs, "accepted unordered pair set");
    Require(expected.calls.size() == pairs.size() && actual.calls.size() == pairs.size(),
        "exactly one callback per unordered logical pair");
    if (spec.expectedContacts != 0xffffffffu) Require(pairs.size() == spec.expectedContacts, "fixture exercises intended contact count");
    const std::vector<bool> local = NativeLocal(actual, spec);
    const bool finalOwnerState = !original && spec.expectedNativeQueries == 0;
    if (spec.controlled) {
        for (size_t i = 0; i < expected.calls.size(); ++i) {
            const Event& a = expected.calls[i]; const Event& b = actual.calls[i];
            Require(a.receiver == b.receiver && a.argument == b.argument, "controlled callback receiver/argument sequence");
            if (!finalOwnerState)
                Require(a.receiverDone == b.receiverDone && a.argumentDone == b.argumentDone,
                    "fallback and mixed-stage callbacks observe original processed-byte timing");
            if (original || local[b.receiver] || local[b.argument])
                Require(a.receiverState == b.receiverState && a.argumentState == b.argumentState,
                    "original-position callbacks observe native numeric, velocity and label stores");
            else if (!finalOwnerState) {
                // Mixed stages retain interleaved live +80/+84/+88 stores.
                for (U w = 4; w < 7; ++w)
                    Require(a.receiverState[w] == b.receiverState[w] && a.argumentState[w] == b.argumentState[w],
                        "callbacks observe live velocity and label stores in record/pair order");
            }
        }
    }
    if (!original) {
        // Contract: after parallel numerics and the deterministic reduction, every solver
        // callback sees each record's FINAL +70..+7C sums, bit-for-bit what the stage leaves.
        for (const Event& e : actual.calls) {
            if (local[e.receiver] || local[e.argument]) continue;
            for (U w = 0; w < 4; ++w) {
                Require(e.receiverState[w] == Get<U>(actual.records[e.receiver].bytes, 0x70 + 4 * w) &&
                    e.argumentState[w] == Get<U>(actual.records[e.argument].bytes, 0x70 + 4 * w),
                    "solver callbacks observe final numeric sums");
            }
            if (finalOwnerState) {
                for (U w = 4; w < 7; ++w)
                    Require(e.receiverState[w] == Get<U>(actual.records[e.receiver].bytes, 0x70 + 4 * w) &&
                        e.argumentState[w] == Get<U>(actual.records[e.argument].bytes, 0x70 + 4 * w),
                        "fully supported callbacks observe final velocity and label stores");
                Require(e.receiverDone == Get<B>(actual.records[e.receiver].bytes, 0x40) &&
                    e.argumentDone == Get<B>(actual.records[e.argument].bytes, 0x40),
                    "fully supported callbacks observe final processed bytes");
            }
        }
        if (spec.expectFinalObservation) {
            bool differs = false;
            for (const Event& e : expected.calls) for (U w = 0; w < 4; ++w) {
                differs |= std::abs(Get<float>(&e.receiverState[w], 0) - Get<float>(actual.records[e.receiver].bytes, 0x70 + 4 * w)) > 1e-4f;
                differs |= std::abs(Get<float>(&e.argumentState[w], 0) - Get<float>(actual.records[e.argument].bytes, 0x70 + 4 * w)) > 1e-4f;
            }
            Require(differs, "fixture distinguishes final solver observation from original intermediate observation");
        }
        if (spec.expectFinalOwnerObservation) {
            Require(finalOwnerState, "owner-state observation fixture uses the fully supported path");
            bool velocityDiffers = false, labelDiffers = false, processedDiffers = false;
            for (const Event& e : expected.calls) {
                for (U w = 4; w < 6; ++w) {
                    velocityDiffers |= e.receiverState[w] != Get<U>(actual.records[e.receiver].bytes, 0x70 + 4 * w);
                    velocityDiffers |= e.argumentState[w] != Get<U>(actual.records[e.argument].bytes, 0x70 + 4 * w);
                }
                labelDiffers |= e.receiverState[6] != Get<U>(actual.records[e.receiver].bytes, 0x88);
                labelDiffers |= e.argumentState[6] != Get<U>(actual.records[e.argument].bytes, 0x88);
                processedDiffers |= e.receiverDone != Get<B>(actual.records[e.receiver].bytes, 0x40);
                processedDiffers |= e.argumentDone != Get<B>(actual.records[e.argument].bytes, 0x40);
            }
            Require(velocityDiffers, "fixture distinguishes final velocities from native callback-time velocities");
            Require(labelDiffers, "fixture distinguishes final labels from native callback-time labels");
            Require(processedDiffers, "fixture distinguishes final processed bytes from native callback-time bytes");
        }
    }
    std::vector<U> incident(expected.records.size());
    for (const Event& e : expected.calls) { ++incident[e.receiver]; ++incident[e.argument]; }
    const U maxIncident = incident.empty() ? 0 : *std::max_element(incident.begin(), incident.end());
    for (U i = 0; i < expected.records.size(); ++i) {
        const B* a = expected.records[i].bytes; const B* b = actual.records[i].bytes;
        for (U off = 0x70; off <= 0x7c; off += 4) {
            const float x = Get<float>(a, off), y = Get<float>(b, off);
            if (original) Require(Get<U>(a, off) == Get<U>(b, off), "original fallback correction bits");
            else {
                // Phase B reduces each record's private contributions in a deterministic order
                // different from the original's interleaved subtract/add. For k incident binary32
                // contributions both orders are within ~k*epsilon of the absolute total; bound the
                // difference by 8*(k+2)*epsilon*max(1, absolute totals). Absolute totals avoid a
                // useless relative tolerance near cancellation. Fixtures have finite inputs.
                double scale = 1.0;
                for (U absOff : {0x78u, 0x7cu}) {
                    scale = std::max(scale, std::max(std::abs(double(Get<float>(a, absOff))), std::abs(double(Get<float>(b, absOff)))));
                }
                const double tolerance = 8.0 * std::numeric_limits<float>::epsilon() * (maxIncident + 2) * scale;
                ++checks;
                if (!std::isfinite(x) || !std::isfinite(y) || std::abs(double(x) - y) > tolerance)
                    Fail("record %u +%02X sums native=%.9g solver=%.9g tolerance=%.9g", i, off, x, y, tolerance);
            }
        }
        Require(Get<U>(a, 0x80) == Get<U>(b, 0x80) && Get<U>(a, 0x84) == Get<U>(b, 0x84), "velocity transition bits");
        // Compare to instructions, not the historical spec's mistaken MIN claim.
        Require(Get<U>(a, 0x88) == Get<U>(b, 0x88), "native unsigned label propagation");
        Require(Get<B>(a, 0x40) == Get<B>(b, 0x40), "processed byte including early exits");
        Require(Get<U>(a, 0x13c) == Get<U>(b, 0x13c), "recording callback witness writes");
        Require(Get<U>(a, 0xac) == Get<U>(b, 0xac), "node counts unchanged");
    }
    Require(Get<U>(expected.manager.data(), 0x260) == Get<U>(actual.manager.data(), 0x260), "worklist count unchanged");
    Require(Get<B>(expected.manager.data(), 0x268) == Get<B>(actual.manager.data(), 0x268), "rebuild flag exact");
    auto a = expected.Order(), b = actual.Order();
    const bool rebuild = spec.rebuild == 1 || spec.tick % 100 == 0;
    if (!rebuild || spec.controlled) Require(a == b, "reuse or controlled-rebuild worklist order");
    std::sort(a.begin(), a.end()); std::sort(b.begin(), b.end());
    Require(a == b, "rebuild retains native worklist membership");
    for (U i = 0; i < b.size(); ++i) Require(b[i] == i, "worklist is a complete registry permutation");
    if (spec.breadthFirst) { CheckBfs(expected); CheckBfs(actual); }
}
// Dense differential fixtures deliberately exceed the live replay's contacts/primary ratio.
// Their explicit activation budget admits those worlds without restoring global maxima.
static const kntwr_workload::Capacity oracleCapacity{4096,4096,1024,16384,262144};
static void ActivateFixture(Fixture& f) {
    Require(kntwr_collide::Activate(f.manager.data(),oracleCapacity), "explicit fixture activation");
}
static void Execute(Fixture& f, bool native) {
    events = &f.calls; f.calls.clear(); ResetFp();
    mutationMode = f.mutation;
    mutationTarget = mutationMode ? f.records[2].bytes : nullptr;
    raiseAfterContact = f.callbackFault && !native;
    poisonShape = f.workerFault && !native ? f.records[0].bytes : nullptr;
    if (native) reinterpret_cast<U(__fastcall*)(void*)>(At(0x57dc30))(f.manager.data());
    else kntwr_collide::Stage(f.manager.data());
    Require(!raiseAfterContact, "requested callback fault was reached");
    Require(!poisonShape, "requested gather snapshot injection was reached");
    events = nullptr; mutationTarget = nullptr; mutationMode = 0;
}
static void CheckLocalQueries(const Fixture& f, const Spec& spec, const U* before, const U* after) {
    if (!spec.expectedNativeQueries) return;
    Require(after[kntwr_collide::NativeQueries] == before[kntwr_collide::NativeQueries] + spec.expectedNativeQueries,
        "only affected records execute original queries");
    Require(after[kntwr_collide::NodeFallbacks] == before[kntwr_collide::NodeFallbacks] + spec.expectedNativeQueries,
        "unsupported nodes count per-record native queries");
    Require(after[kntwr_collide::UnsupportedCells] > before[kntwr_collide::UnsupportedCells],
        "unsupported cells recorded without refusing the stage");
    Require(after[kntwr_collide::Faults] == before[kntwr_collide::Faults], "safe native aliases do not fault");
    Require(after[kntwr_collide::LayoutFallbacks] == before[kntwr_collide::LayoutFallbacks],
        "local node incompatibility is not a global layout refusal");
    if (spec.expectedSolverContacts != 0xffffffffu) {
        Require(after[kntwr_collide::Contacts] == before[kntwr_collide::Contacts] + spec.expectedSolverContacts,
            "unaffected cluster retains solver contacts");
        Require(after[kntwr_collide::Callbacks] == before[kntwr_collide::Callbacks] + spec.expectedSolverContacts,
            "unaffected cluster retains owner solver callbacks");
    }
    {
        const bool external = f.registry.size() < f.records.size();
        const U owner = external ? U(f.registry.size()) : 0;
        const Node& node = f.nodes[owner][0];
        Require(after[kntwr_collide::DiagnosticReason] == (external ? kntwr_collide::ChainOwner : kntwr_collide::OwnType),
            "first synthetic unsupported-node reason");
        Require(after[kntwr_collide::DiagnosticNode] == A(&node), "diagnostic identifies actual offending node");
        Require(after[kntwr_collide::DiagnosticType] == node.type, "diagnostic captures node type");
        Require(after[kntwr_collide::DiagnosticOwner] == node.owner, "diagnostic captures raw owner pointer");
        Require(after[kntwr_collide::DiagnosticPayload] == node.payload, "diagnostic captures raw payload pointer");
        Require(after[kntwr_collide::DiagnosticId] == node.serial, "diagnostic captures full node ID");
        Require(after[kntwr_collide::DiagnosticCell] == (node.head - A(f.cells.data())) / sizeof(U),
            "diagnostic captures actual native cell");
        Require(after[kntwr_collide::DiagnosticVtable] == A(vtable), "diagnostic captures known record vtable");
        Require(after[kntwr_collide::DiagnosticRecord] == 0, "diagnostic identifies first known querying record");
        Require(after[kntwr_collide::DiagnosticExpectedRecord] == A(f.records[0].bytes),
            "diagnostic captures expected known record address");
    }
}
static void CheckSolverCounts(const Fixture& actual, const Spec& spec, const U* before, const U* after) {
    // Counter-level once-only gate: each non-native-local unordered logical pair is
    // applied and called back by the solver exactly once, never once per worker/cell/orientation.
    const std::vector<bool> local = NativeLocal(actual, spec);
    U solverPairs = 0;
    for (const Event& e : actual.calls) if (!local[e.receiver] && !local[e.argument]) ++solverPairs;
    Require(after[kntwr_collide::Contacts] - before[kntwr_collide::Contacts] == solverPairs,
        "solver Contacts counter equals non-native-local unordered pairs (no double processing)");
    Require(after[kntwr_collide::Callbacks] - before[kntwr_collide::Callbacks] == solverPairs,
        "solver Callbacks counter equals non-native-local unordered pairs (no double callbacks)");
    // These samples come from the production solver, not an instrumented radius-leaf mock.
    // Count attempted shaped radius tests even when the original leaf rejects the contact.
    if (std::none_of(spec.input.begin(), spec.input.end(), [](const Input& in) { return in.shape != 0; }))
        Require(after[kntwr_collide::ShapedPairs] == before[kntwr_collide::ShapedPairs],
            "unshaped circles bypass the original radius leaf");
    if (spec.expectedShapedPairs != 0xffffffffu)
        Require(after[kntwr_collide::ShapedPairs] - before[kntwr_collide::ShapedPairs] == spec.expectedShapedPairs,
            "original radius leaf runs exactly once per eligible shaped pair");
    if (spec.checkCellCoverage) {
        U occupied = 0, candidates = 0;
        bool multicell = false;
        for (U cell : actual.cells) if (cell) ++occupied;
        for (U i = 0; i < actual.records.size(); ++i) {
            multicell |= Get<U>(actual.records[i].bytes, 0xac) > 1;
            for (U k = i + 1; k < actual.records.size(); ++k)
                if (actual.ShareCell(i, k)) candidates += 2;
        }
        Require(occupied > 1 && multicell, "dense fixture spans multiple real native cells");
        Require(after[kntwr_collide::Cells] - before[kntwr_collide::Cells] == occupied,
            "occupied-cell total matches real native insertion");
        Require(after[kntwr_collide::Pairs] - before[kntwr_collide::Pairs] == candidates,
            "every directed shared-cell candidate is counted exactly once");
    }
    // Eligible-query gate at stage entry: snapshot +30 nonzero (NOT active==1) and (flags&3)!=0.
    // Counts native-local and solver queries per initial worklist entry, never destination-only slots.
    U eligible = 0;
    for (U r : actual.worklist) {
        const Input& in = spec.input[Get<U>(reinterpret_cast<const void*>(r), 0x2c)];
        if (in.active != 0 && (in.flags & 3) != 0) ++eligible;
    }
    Require(after[kntwr_collide::EligibleQueries] - before[kntwr_collide::EligibleQueries] == eligible,
        "EligibleQueries equals initial worklist entries with +30 nonzero and flags&3 (queries only, no destinations)");
}
static void CheckFrozenSelection(const Fixture& actual, const Spec& spec) {
    // The six mutation fixtures: record 2's callback-time edits must have run in the production
    // solver, yet must not alter this tick's pair set, which equals the mutation-disabled native
    // reference (checked by Compare). The live native run documents the intentional divergence.
    const B* target = actual.records[2].bytes;
    switch (spec.mutation) {
    case 1: Require(Get<float>(target, 0x54) == 0.0f, "mutation 1 height edit executed"); break;
    case 2: Require(Get<U>(target, 0x38) == 0, "mutation 2 flags edit executed"); break;
    case 3: Require(Get<float>(target, 0x58) == 0.0f, "mutation 3 radius edit executed"); break;
    case 4: Require(Get<float>(target, 0x54) == 3.0f, "mutation 4 height edit executed"); break;
    case 5: Require(Get<U>(target, 0x38) == 1, "mutation 5 flags edit executed"); break;
    case 6: Require(Get<float>(target, 0x58) == 0.5f, "mutation 6 radius edit executed"); break;
    default: Fail("unknown mutation fixture");
    }
    Fixture live(spec); Execute(live, true);
    const auto livePairs = PairSet(live.calls, "live native mutation reference");
    const auto frozenPairs = PairSet(actual.calls, "production solver");
    Require(livePairs.size() == spec.expectedContacts, "live native callback mutation yields the original live pair count");
    Require(frozenPairs.size() == spec.frozenContacts, "frozen Phase B selection yields the entry-state pair count");
    Require(livePairs != frozenPairs, "intentional Phase B divergence: callback mutation does not change preselected packets");
    // Mutations 1..3 make a candidate ineligible, 4..6 eligible: live is a strict subset or superset of frozen.
    if (spec.mutation <= 3) Require(std::includes(frozenPairs.begin(), frozenPairs.end(), livePairs.begin(), livePairs.end()),
        "live native pruned pairs that the frozen selection retains");
    else Require(std::includes(livePairs.begin(), livePairs.end(), frozenPairs.begin(), frozenPairs.end()),
        "live native added pairs that the frozen selection excludes");
}
static void Run(const char* name, const Spec& spec, bool fallback = false, bool reuseAfter = false) {
    currentCase = name;
    // Reference policy: the native image is the oracle on immutable inputs. A mutating fixture's
    // reference is the frozen entry-state selection, i.e. the same native run with the mutation off.
    Spec reference = spec; reference.mutation = 0;
    if (spec.mutation) reference.expectedContacts = spec.frozenContacts;
    Fixture expected(reference), actual(spec);
    ActivateFixture(actual);
    // A callback fault still runs the solver's numeric commit and owner continuation; only
    // true fallbacks execute the original stage (bit-exact callback observations).
    const bool original = fallback && !spec.callbackFault;
    U before[kntwr_collide::WordCount], after[kntwr_collide::WordCount]; kntwr_collide::Sample(before);
    if (spec.expectedNativeQueries && spec.expectedSolverContacts != 0xffffffffu) {
        // Validate original insertion isolates one bad cell from a valid cluster.
        const U local = actual.nodes[0][0].head;
        U affected = 0;
        for (U i = 0; i < actual.registry.size(); ++i) {
            Require(Get<U>(actual.records[i].bytes, 0xac) == 1, "mixed fixture records occupy one real native cell");
            if (actual.nodes[i][0].head == local) ++affected;
        }
        Require(affected == spec.expectedNativeQueries && affected < actual.registry.size(),
            "mixed fixture isolates local fallback from distant solver queries");
    }
    if (spec.mutation) for (U i = 0; i < spec.input.size(); ++i) {
        Require(Get<U>(expected.records[i].bytes, 0xac) == 1 &&
            expected.nodes[i][0].head == expected.nodes[0][0].head,
            "controlled mutation records share exactly one native cell");
    }
    Execute(expected, true); Execute(actual, false); Compare(expected, actual, reference, original);
    kntwr_collide::Sample(after);
    Require(after[kntwr_collide::Calls] == before[kntwr_collide::Calls] + 1, "one routed stage counter");
    if (fallback) Require(after[kntwr_collide::FallbackTicks] == before[kntwr_collide::FallbackTicks] + 1, "original fallback exercised");
    else {
        Require(after[kntwr_collide::SolverTicks] == before[kntwr_collide::SolverTicks] + 1, "production solver exercised, not silent fallback");
        Require(after[kntwr_collide::FallbackTicks] == before[kntwr_collide::FallbackTicks], "supported fixture does not fall back");
        CheckSolverCounts(actual, spec, before, after);
    }
    CheckLocalQueries(actual, spec, before, after);
    if (spec.secondaryRegistry) {
        Require(after[kntwr_collide::DiagnosticReason] == 0 && before[kntwr_collide::DiagnosticReason] == 0,
            "registered secondary owner records no unsupported-node diagnostic");
        Require(after[kntwr_collide::NativeQueries] == before[kntwr_collide::NativeQueries] &&
            after[kntwr_collide::NodeFallbacks] == before[kntwr_collide::NodeFallbacks] &&
            after[kntwr_collide::UnsupportedCells] == before[kntwr_collide::UnsupportedCells],
            "registered secondary owner needs no native-local query");
        Require(after[kntwr_collide::Contacts] - before[kntwr_collide::Contacts] == PairSet(actual.calls, "production solver").size() &&
            after[kntwr_collide::Callbacks] - before[kntwr_collide::Callbacks] == actual.calls.size(),
            "solver counters cover every contact touching the secondary owner exactly once");
    }
    if (spec.mutation) CheckFrozenSelection(actual, spec);
    if (spec.workerFault) {
        Require(after[kntwr_collide::Faults] == before[kntwr_collide::Faults] + 1, "one numeric chunk fault recorded");
        Require(after[kntwr_collide::StickyFallbacks] == before[kntwr_collide::StickyFallbacks] + 1, "chunk fault makes fallback sticky");
        Require(after[kntwr_collide::SolverTicks] == before[kntwr_collide::SolverTicks], "chunk fault refuses before apply");
        Require(after[kntwr_collide::OwnerContinuations] == before[kntwr_collide::OwnerContinuations], "pre-write chunk fault needs no owner continuation");
        Require(after[kntwr_collide::LastException] == EXCEPTION_ACCESS_VIOLATION, "snapshot shape access fault retained");
    }
    if (spec.callbackFault) {
        Require(after[kntwr_collide::Faults] == before[kntwr_collide::Faults] + 1, "one callback fault recorded");
        // Numeric effects are already committed: the owner finishes the remaining precomputed
        // redistribution/callback records (counted as an owner continuation); it never re-queries
        // natively, and the original stage takes over only on the NEXT tick (sticky).
        Require(after[kntwr_collide::OwnerContinuations] == before[kntwr_collide::OwnerContinuations] + 1, "remaining records finish through owner continuation");
        Require(after[kntwr_collide::NativeQueries] == before[kntwr_collide::NativeQueries], "callback fault continuation issues no native queries");
        Require(after[kntwr_collide::LastException] == 0xe0422001u, "callback exception code retained");
    }
    ++cases;
    if (reuseAfter) {
        // Replay the native rebuild permutation on both fixtures. This isolates
        // reuse semantics from the intentionally permitted rebuild permutation.
        const auto order = expected.Order();
        for (U i = 0; i < order.size(); ++i) {
            actual.worklist[i] = actual.registry[order[i]];
            Put(expected.records[i].bytes, 0x40, B(0)); Put(actual.records[i].bytes, 0x40, B(0));
        }
        Put(expected.model.data(), 0x58, U(101)); Put(actual.model.data(), 0x58, U(101));
        Spec reuse = reference; reuse.tick = 101; reuse.rebuild = 0; reuse.breadthFirst = false;
        kntwr_collide::Sample(before);
        Execute(expected, true); Execute(actual, false); Compare(expected, actual, reuse, false);
        kntwr_collide::Sample(after);
        Require(after[kntwr_collide::SolverTicks] == before[kntwr_collide::SolverTicks] + 1,
            "post-rebuild reuse remains a solver tick");
        Require(after[kntwr_collide::FallbackTicks] == before[kntwr_collide::FallbackTicks],
            "post-rebuild reuse avoids whole-stage fallback");
        CheckSolverCounts(actual, reuse, before, after);
        CheckLocalQueries(actual, reuse, before, after); ++cases;
    }
}
static Spec Two() {
    Spec s; s.input.resize(2); s.input[1].x = 0.75f; s.input[1].z = 0.25f;
    s.input[0].label = 0x80000001u; s.input[1].label = 7; return s;
}
static void TwoRecordCases() {
    Spec s = Two(); s.expectedContacts = 1; Run("same team overlap", s);
    s.reverseInsertion = true; Run("reverse insertion", s);
    s = Two(); s.order = {1, 0}; Run("reverse worklist", s);
    s = Two(); s.input[0].team = 0; s.input[0].flags = s.input[1].flags = 5;
    s.expectedContacts = 1; Run("null current team bit four path", s);
    s.input[1].team = 0; Run("both null teams bit four path", s);
    s = Two(); s.rebuild = 1; s.expectedContacts = 1; Run("controlled contact rebuild", s, false, true);
    for (U teamMode = 0; teamMode < 3; ++teamMode) for (U a = 0; a < 8; ++a) for (U b = 0; b < 8; ++b) {
        s = Two(); s.input[0].flags = a; s.input[1].flags = b;
        s.input[1].team = teamMode == 0 ? 1 : teamMode == 1 ? 2 : 0;
        Run("team/filter flags exhaustive", s);
    }
    for (U side = 0; side < 2; ++side) {
        for (float dy : {-3.25f, -3.0f, -2.75f, 0.0f, 2.75f, 3.0f, 3.25f}) {
            s = Two(); s.input[side].y = dy; Run("strict height both directions", s);
        }
        s = Two(); s.input[side].exclusion = 1 - side; s.expectedContacts = 0; Run("symmetric exclusion", s);
        s = Two(); s.input[side].active = 0; s.expectedContacts = 0; Run("inactive record", s);
        s = Two(); s.input[side].active = 2; Run("entry nonzero versus neighbor exactly one", s);
        s = Two(); s.input[side].processed = 1; Run("already processed neighbor", s);
        s = Two(); s.input[side].inserted = false; s.expectedContacts = 0; Run("zero inserted nodes", s);
    }
    for (float x : {0.0f, 0.00001f, 1.9999f, std::nextafter(2.0f, 0.0f), 2.0f,
            std::nextafter(2.0f, std::numeric_limits<float>::infinity()), 2.0001f, 3.5f, 9.0f}) {
        s = Two(); s.input[1].x = x; s.input[1].z = 0;
        s.expectedContacts = x < 2.0f ? 1 : 0;
        Run("radius boundary and distance crossover", s);
    }
    for (U a = 0; a < 3; ++a) for (U b = 0; b < 3; ++b) {
        s = Two(); s.input[0].flags = s.input[1].flags = 2; s.input[1].team = 2;
        s.input[0].bump = B(a); s.input[1].bump = B(b); s.input[1].x = 2.125f;
        Run("different team bump flags exactly one", s);
    }
    for (U different = 0; different < 2; ++different) for (U weight = 0; weight < 3; ++weight)
        for (U toward = 0; toward < 3; ++toward) {
            s = Two(); s.input[0].flags = s.input[1].flags = different ? 2 : 0x21;
            s.input[1].team = different ? 2 : 1; s.input[1].weight = B(weight);
            s.input[0].mass = 2; s.input[0].inverse = 0.5f; s.input[1].mass = 3; s.input[1].inverse = 1.0f / 3.0f;
            s.input[0].vx = toward == 0 ? 4.0f : -2.0f;
            s.input[1].vx = toward == 1 ? -5.0f : 2.0f;
            s.input[0].vz = 0.5f; s.input[1].vz = -0.25f;
            Run("live velocity exchange weight override suppress and unsigned labels", s);
        }
    // Distinct nonconstant scale tables force the original FPATAN/FISTP helper
    // through both shape operands and wrapped heading differences.
    std::array<float, 256> scalesA{}, scalesB{}; std::array<U, 7> shapeA{}, shapeB{};
    for (U i = 0; i < 256; ++i) {
        scalesA[i] = 0.125f + float(i % 17) / 16.0f;
        scalesB[i] = 0.25f + float((255 - i) % 13) / 16.0f;
    }
    shapeA[6] = A(scalesA.data()); shapeB[6] = A(scalesB.data());
    for (U mask = 0; mask < 4; ++mask) for (U heading : {0u, 1u, 255u, 256u, 32767u, 32768u, 65535u}) {
        s = Two(); s.input[0].shape = mask & 1 ? A(shapeA.data()) : 0;
        s.input[1].shape = mask & 2 ? A(shapeB.data()) : 0;
        s.input[0].heading = uint16_t(heading); s.input[1].heading = uint16_t(65535 - heading);
        s.expectedShapedPairs = mask ? 1 : 0;
        Run("oriented radii and heading wrap", s);
    }
    for (float base : {-80.0f, -64.0f, -63.0f, -4.5f, -0.5f, 0.0f, 0.5f, 4.5f, 60.0f, 80.0f}) {
        s = Two(); s.input[0].x += base; s.input[1].x += base;
        s.input[0].z += base; s.input[1].z += base;
        Run("native grid rounding origin and unsigned clamp", s);
    }
    s = Two(); s.input[0].inserted = s.input[1].inserted = false; Run("all zero nodes", s);
    s = Spec{}; Run("empty reuse", s); s.tick = 100; Run("empty modulo rebuild", s);
}
static void MultiRecordCases() {
    Spec s; s.input.resize(8); s.expectedContacts = 4;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = float(i / 2) * 12.0f + float(i % 2) * 0.75f;
        s.input[i].flags = 0x21; s.input[i].vx = i % 2 ? -1.0f : 2.0f;
        s.input[i].label = 20 - i;
    }
    Run("controlled multi-callback order and state", s);
    // Contact path 0--1--2: 0 and 2 do not contact. Ordered redistribution leaves
    // labels {2,9,9}, not the component maximum {9,9,9}; the first callback sees
    // record 1's later velocity/label/processed stores only in the supported solver.
    s = Spec{}; s.input.resize(3); s.reverseInsertion = true; s.expectedContacts = 2;
    s.expectFinalObservation = true; s.expectFinalOwnerObservation = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = 1.5f + float(i) * 0.75f; s.input[i].z = 2.0f;
        s.input[i].radius = 0.5f; s.input[i].flags = 0x21;
        s.input[i].label = i == 2 ? 9 : i + 1;
    }
    s.input[0].vx = 4.0f;
    Run("final callback owner state preserves ordered conditional label propagation", s);
    for (U mode = 1; mode <= 6; ++mode) {
        s = Spec{}; s.input.resize(3); s.reverseInsertion = true; s.mutation = mode;
        for (Input& in : s.input) { in.radius = 0.5f; in.z = 2.0f; }
        s.input[0].x = 1.5f; s.input[1].x = 1.875f; s.input[2].x = 2.375f;
        if (mode == 4) s.input[2].height = 0;
        if (mode == 5) s.input[2].flags = 0;
        if (mode == 6) s.input[2].radius = 0;
        // Reverse insertion makes both engines visit 0->1 before 0->2. Neither old nor new
        // radius changes this fixture's single-cell cover.
        // Callback (1,0) edits record 2 after the Phase B packet set is frozen. Live native
        // (expectedContacts) prunes (modes 1..3) or adds (modes 4..6) later pairs; the frozen
        // solver selection equals the mutation-disabled native reference (frozenContacts), so
        // the reference pair set is the opposite and the intentional divergence is asserted.
        s.expectedContacts = mode <= 3 ? 1 : 3;
        s.frozenContacts = mode <= 3 ? 3 : 1;
        // Three frozen pairs give record 0/1 later contributions that the first callback must see.
        s.expectFinalObservation = mode <= 3;
        Run("callback mutation cannot change frozen Phase B packet selection", s);
    }
    // Initial +40 and reversed worklist once-only orientation: three mutually visible records
    // in every worklist permutation, every initial processed mask and both insertion orders.
    // The native image is the oracle (immutable inputs keep its accepted pair set); each logical
    // pair may be applied/called back at most once whichever record queries first.
    for (bool reverse : {false, true}) {
        std::array<U, 3> perm{0, 1, 2};
        do {
            for (U mask = 0; mask < 8; ++mask) {
                s = Spec{}; s.input.resize(3); s.reverseInsertion = reverse;
                s.order.assign(perm.begin(), perm.end());
                for (Input& in : s.input) { in.radius = 0.5f; in.z = 2.0f; }
                s.input[0].x = 1.5f; s.input[1].x = 1.875f; s.input[2].x = 2.375f;
                for (U i = 0; i < 3; ++i) s.input[i].processed = B((mask >> i) & 1);
                if (!mask) { s.expectedContacts = 3; s.expectFinalObservation = true; }
                Run("once-only pair orientation over worklist permutations and initial processed bytes", s);
            }
        } while (std::next_permutation(perm.begin(), perm.end()));
    }
    for (bool reverse : {false, true}) {
        s = Spec{}; s.input.resize(192); s.reverseInsertion = reverse; s.checkCellCoverage = true;
        for (U i = 0; i < s.input.size(); ++i) {
            s.input[i].x = float(i % 16) * 0.3f; s.input[i].z = float(i / 16) * 0.35f;
            s.input[i].radius = 0.8f + float(i % 3) * 0.1f;
            s.input[i].mass = float(1 + i % 4); s.input[i].inverse = 1.0f / s.input[i].mass;
            s.input[i].label = i + 1;
        }
        Run("dense multicell coverage, dedup and exact native callback order", s);
    }
    // Radius .25 leaves broadphase-visible, noncontact neighbors. BFS must use
    // first-seen candidate IDs, not just accepted contacts. Three distant groups.
    s = Spec{}; s.input.resize(12); s.controlled = false; s.breadthFirst = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = float(i / 4) * 16.0f + float(i % 4) * 0.8f;
        s.input[i].radius = 0.25f; s.order.push_back(U(s.input.size()) - 1 - i);
    }
    s.expectedContacts = 0; s.rebuild = 1; Run("requested rebuild includes rejected neighbors", s, false, true);
    s.rebuild = 0; s.tick = 100; Run("modulo 100 rebuild visibility BFS", s, false, true);
    s.tick = 99; s.rebuild = 2; s.breadthFirst = false; Run("rebuild flag must equal one", s);
    s.rebuild = 1; s.tick = 101; s.breadthFirst = true; s.expectedContacts = 0xffffffffu;
    for (Input& in : s.input) in.radius = 1.0f;
    Run("contact cluster rebuild and subsequent reuse", s, false, true);
}
// Contact-mode plan chunks split the dense contact range, not records: 128 five-record clusters give
// 1280 contacts (4/3/2/1/0 per cluster), so the 10 plan chunks' boundaries fall inside a record's
// contact run. A plan row left unwritten would replay as an effect-free port plan and drop a callback.
static Spec ClusterWorld(U width = 5) {
    Spec s; s.input.resize(128 * width);
    for (U i = 0; i < s.input.size(); ++i) {
        U group = i / width;
        s.input[i].x = -60.0f + float(group % 16) * 8.0f + float(i % width) * (width == 5 ? 0.125f : 0.0625f);
        s.input[i].z = -56.0f + float(group / 16) * 8.0f;
        s.input[i].radius = 0.5f;
    }
    return s;
}
static void PlanChunkCases() {
    Spec s = ClusterWorld(); s.expectedContacts = 1280;
    Run("contact plan chunks split record contact runs", s);
}
static __declspec(align(64)) ntw_pool pool;
static kntwr_collide::Binding Binding(U workers) { return {delta, &ntw_pool_dispatch, A(&pool), workers}; }
static void StartPool(U workers) {
    ntw_pool_config cfg{}; cfg.abi = NTW_POOL_ABI; cfg.workers = workers;
    cfg.api.create_event = Fn(&CreateEventW); cfg.api.close_handle = Fn(&CloseHandle);
    cfg.api.set_event = Fn(&SetEvent); cfg.api.wait_single = Fn(&WaitForSingleObject);
    cfg.api.create_thread = Fn(&CreateThread); cfg.api.worker_entry = Fn(&ntw_pool_worker_start);
    Require(ntw_pool_init(&pool, &cfg) == NTW_POOL_OK, "real persistent pool starts");
}
// Real LAND-class contacts through the production solver: records carry the image's type-8 callback
// pair (+0x40 = 0x64CAD0, +0x44 = 0x64CC70), so the native stage runs the original
// callback. +0x117 alternates blocking roles inside each cluster, so a plan's WriteR/WriteS depends on
// its orientation and its keys identify its pair; both-blocked pairs take the availability path
// (manager bits recorded and revalidated). Checked per worker count 0/1/3/8: final state equals
// the native stage, plan rows are predicted exactly once (counted at prediction), each row equals a
// serial Predict of its own (R, S), and final +0x13C state is identical across lane counts.
static U landVtable[18];
static void MakeLand(Fixture& f) {
    for (U i = 0; i < f.records.size(); ++i) {
        B* r = f.records[i].bytes;
        Put(r, 0, A(landVtable));
        Put(r, 0x117, B(i % 5 == 0 || i % 5 == 2 ? 0 : 1)); Put(r, 0x118, B(1));
        Put(r, 0x160, Get<float>(r, 0x48)); Put(r, 0x168, Get<float>(r, 0x50)); // slot = position
    }
    for (U i = 0; i < f.records.size(); i += 7) f.avoidBits[i >> 3] |= B(1u << (i & 7));
}
static void CompareExact(const Fixture& a, const Fixture& b, const char* what);
static void LandPlanCases(bool framed) {
    landVtable[0x40 / 4] = A(At(0x64cad0)); landVtable[0x44 / 4] = A(At(0x64cc70));
    // The framed world also exercises all 32 plan chunks plus the redistribution chunk.
    const U width = framed ? 10 : 5;
    Spec spec = ClusterWorld(width);
    constexpr U r = 160, s = 162;
    if (framed) {
        // The first pair's final velocities and labels become the later pair's frame X/Z.
        // Before redistribution neither blocks; without the label commit only R blocks.
        spec.input[0].flags = 0x21;
        spec.input[1].vx = 2 * spec.input[r].x;
        spec.input[0].label = Get<U>(&spec.input[r].z, 0);
    }
    std::vector<Pair> pairs;
    for (U i = 0; i < spec.input.size(); ++i)
        for (U j = i + 1; j < spec.input.size() && j / width == i / width; ++j) pairs.push_back({i, j});
    Require(pairs.size() == (framed ? 5760u : 1280u), "LAND cluster world has all within-cluster geometric pairs");
    std::vector<kntwr_contact::Plan> firstRows;
    std::unique_ptr<Fixture> serial;
    for (U workers : {0u, 1u, 3u, 8u}) {
        currentCase = framed ? "LAND contact plans with collision-record frames" : "LAND contact plans";
        if (workers) StartPool(workers);
        auto bind = Binding(workers); bind.contact_mode = kntwr_contact::ModeWorkers;
        Require(kntwr_collide::Start(bind), "contact-mode solver starts");
        Fixture expected(spec);
        auto fixture = std::make_unique<Fixture>(spec);
        Fixture& actual = *fixture;
        for (Fixture* f : {&expected, &actual}) {
            MakeLand(*f);
            if (framed) {
                Put(f->records[r].bytes, 0x170, A(f->records[0].bytes));
                Put(f->records[s].bytes, 0x170, A(f->records[1].bytes));
            }
        }
        // Without a pool only a high next-serial selects the safety solver.
        if (!workers) Put(actual.manager.data(), 0x1f0, U(65538));
        ActivateFixture(actual);
        U before[kntwr_collide::WordCount], after[kntwr_collide::WordCount]; kntwr_collide::Sample(before);
        Execute(expected, true); Execute(actual, false);
        Compare(expected, actual, spec, false);
        kntwr_collide::Sample(after);
        Require(after[kntwr_collide::SolverTicks] == before[kntwr_collide::SolverTicks] + 1 &&
            after[kntwr_collide::Callbacks] - before[kntwr_collide::Callbacks] == pairs.size(), "LAND world runs the solver");
        U c[kntwr_contact::WordCount]; kntwr_contact::Sample(c);
        Require(c[kntwr_contact::Contacts] == pairs.size() && c[kntwr_contact::PortContacts] == pairs.size(),
            "every LAND contact is consumed once as a port plan");
        Require(c[kntwr_contact::PredictedWriteR] > 0 && c[kntwr_contact::PredictedWriteS] > 0,
            "fixture distinguishes receiver and argument writes");
        Require(c[kntwr_contact::Replays] == pairs.size() && c[kntwr_contact::OwnerCallbacks] == 0,
            "workers replay every LAND row without the original");
        U rows = 0, predicted = 0;
        const kntwr_contact::Plan* plans = kntwr_collide::ContactPlans(rows, predicted);
        Require(plans && rows == pairs.size() && predicted == rows, "every row predicted exactly once at plan time");
        std::vector<Pair> keyed;
        for (U n = 0; n < rows; ++n) keyed.push_back({std::min<U>(plans[n].keyR, plans[n].keyS), std::max<U>(plans[n].keyR, plans[n].keyS)});
        std::sort(keyed.begin(), keyed.end());
        Require(keyed == pairs, "plan rows cover the geometric pair set exactly once");
        // Plan inputs are untouched by the callback pass, so post-stage state re-derives every row.
        kntwr_contact::Stage stage; ResetFp();
        Require(kntwr_contact::BeginStage(stage, actual.model.data()), "serial reference stage admits");
        for (U n = 0; n < rows; ++n) {
            kntwr_contact::Plan p;
            kntwr_contact::Predict(stage, p, actual.records[plans[n].keyR].bytes, actual.records[plans[n].keyS].bytes);
            Require(!std::memcmp(&p, &plans[n], sizeof(p)), "row equals a serial prediction of its own (R, S)");
        }
        if (framed) {
            auto pair = std::find_if(plans, plans + rows, [](const auto& p) { return p.keyR == r && p.keyS == s; });
            constexpr U writes = kntwr_contact::FlagWriteR | kntwr_contact::FlagWriteS;
            Require(pair != plans + rows && (pair->flags & writes) == writes &&
                after[kntwr_collide::Redistributions] == 1 && after[kntwr_collide::LabelChanges] == 1,
                "both sides observe the committed frame velocity and label");
        }
        if (!serial) { firstRows.assign(plans, plans + rows); serial = std::move(fixture); }
        else {
            Require(!std::memcmp(firstRows.data(), plans, rows * sizeof(kntwr_contact::Plan)), "plan rows identical across lane counts and modes");
            CompareExact(*serial, actual, "callback, worklist and numeric state match serial redistribution then planning");
        }
        kntwr_collide::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "real pool drains after LAND plans");
        ++cases;
    }
}
static B *fenceTracker, *fenceBits;
static std::vector<U> fenceCounts;
static void __fastcall TrackerFence(void*, void*, void*) {
    Require(GetCurrentThreadId()==ownerThread,"opaque tracker callback stays on owner");
    fenceCounts.push_back(Get<U>(fenceTracker,0x202c));
    reinterpret_cast<void (__thiscall*)(void*)>(At(0x542aa0))(fenceTracker+0x20);
    // Invalidate a later queue proposal; validation before this fence would append it anyway.
    fenceBits[403/8]|=B(1u<<(403%8));
}
static void TrackerCases() {
    namespace C=kntwr_contact;
    namespace S=kntwr_collide;
    currentCase="ordered pooled tracker replay with a clearing owner callback";
    Spec spec=ClusterWorld();
    for (U i=0;i<spec.input.size();++i) {
        auto& in=spec.input[i];
        in.flags=0x21; in.vx=float(4-i%5); in.vz=float(i%3); in.label=i+1;
        in.mass=float(1+i%3); in.inverse=1.f/in.mass;
    }
    Fixture f(spec);
    U foreign[18]{};
    foreign[16]=foreign[17]=Fn(&TrackerFence);
    struct Host { B object[0x74c+0x2034]; uint16_t keys[1024]; };
    std::vector<Host> hosts(8);
    for (auto& host:hosts) {
        Put(host.object,0x74c+0x2028,U(1024));
        Put(host.object,0x74c+0x2030,A(host.keys));
    }
    MakeLand(f);
    const uint16_t bias=Get<uint16_t>(At(0x150fbc4),0);
    Put(At(0x150fbc4),0,uint16_t(0x8000));
    for (U i=0;i<f.records.size();++i) {
        B* r=f.records[i].bytes;
        // Repeated A-B, B-C, C-A pairs in different validation chunks.
        // Host zero is independent and still observed by the opaque fence.
        const U group=(i/5)%hosts.size();
        const U host=group>=1 && group<=3 ? 1+(group+i%5)%3 : group;
        Put(r,0x388,A(hosts[host].object));
        Put(r,0x1f0,A(r));
        if (i%5>=3) {
            // Two available agents facing one another emit a real 629240 pair.
            Put(r,0xec,B(1)); Put(r,0x110,U(1)); Put(r,0x64,uint16_t(i%5==3 ? 0x4000 : 0xc000));
        }
    }
    Put(f.records[2].bytes,0x2c,U(65537));
    for (auto& node:f.nodes[2]) node.serial=65537;
    Put(f.records[320].bytes,0,A(foreign));
    Put(f.manager.data(),0x1f0,U(65538));
    Put(f.model.data(),0xb0,A(f.manager.data()));
    B combat[0x100]{};
    fenceBits=static_cast<B*>(C::TryIssueAvoidBitset(A(f.model.data())));
    Require(fenceBits!=nullptr,"resident validation bitmap");
    Put(f.model.data(),0xc4,A(fenceBits)); Put(f.model.data(),0xc8,A(combat));
    Put(combat,0x90,A(fenceBits)); Put(f.avoid.data(),0x90,A(fenceBits));
    U page[0x2ee8/4],queue[128];
    Put(f.avoid.data(),0x10,U(128)); Put(f.avoid.data(),0x18,A(queue));
    Put(f.avoid.data(),0x1c,A(page)); Put(f.avoid.data(),0x20,A(page)); Put(f.avoid.data(),0x24,U(1));
    // Restore in place, including pointer-bearing records and queue storage, for a byte-exact diff.
    const auto records=f.records;
    const auto initialHosts=hosts;
    std::vector<B> reference;
    struct Run { U workers; bool noDense=false,noValidation=false,noLog=false,noPipeline=false,noStream=false; };
    for (Run run : {Run{0},Run{1},Run{3},Run{3,true},Run{3,false,true},Run{3,false,false,true},
                    Run{3,false,false,false,true},Run{3,false,false,false,false,true}}) {
        const U workers=run.workers;
        if (workers) StartPool(workers);
        auto bind=Binding(workers); bind.contact_mode=C::ModeWorkers;
        bind.no_dense_redistribution=run.noDense;
        bind.no_contact_validation_workers=run.noValidation;
        bind.no_effect_log=run.noLog;
        bind.no_pipeline=run.noPipeline;
        bind.no_stream=run.noStream;
        Require(S::Start(bind),"tracker stage starts");
        std::copy(records.begin(),records.end(),f.records.begin());
        std::copy(initialHosts.begin(),initialHosts.end(),hosts.begin());
        std::copy(f.avoidBits.begin(),f.avoidBits.end(),fenceBits);
        std::memset(page,0,sizeof page); std::memset(queue,0,sizeof queue);
        Put(f.avoid.data(),0x14,U(0));
        fenceTracker=hosts[0].object+0x74c; fenceCounts.clear();
        kntwr_query_identity::SetManager(f.manager.data());
        ActivateFixture(f); Execute(f,false);
        U counters[kntwr_contact::WordCount]; kntwr_contact::Sample(counters);
        const U stale=counters[C::ReplayRevalidated];
        Require(stale && counters[C::OwnerCallbacks]==4+stale && counters[C::Replays]==1276-stale &&
            counters[C::PredictedWriteR] && counters[C::PredictedWriteS] && counters[C::PredictedAvoid]>1 &&
            Get<U>(f.avoid.data(),0x14)==counters[C::PredictedAvoid]-1 && !counters[C::ReplayFaults],
            "pooled replay honors changed availability without a stale avoid or duplicate tracker");
        U phases[S::PhaseWordCount],metrics[S::WordCount]; S::SamplePhases(phases); S::Sample(metrics);
        Require(metrics[S::Redistributions]>128 && phases[S::DenseStages]==U(workers && !run.noDense) &&
            (workers && !run.noValidation ? phases[S::ValidationRows]==1276 && phases[S::ValidationRefusals]>0 :
             !phases[S::ValidationRows]),"dense velocity chains and post-fence rejection exercised on selected lanes");
        U effects[S::EffectWordCount]; S::SampleEffects(effects);
        const bool logged=workers && !run.noValidation && !run.noLog;
        U pipeline[S::PipelineWordCount]; S::SamplePipeline(pipeline);
        Require(pipeline[S::DispatchUs]+pipeline[S::BetweenUs]==metrics[S::StageUs] &&
            pipeline[S::BarrierUs]<=pipeline[S::DispatchUs] &&
            pipeline[S::WorkerTrackerRows]==(logged && !run.noPipeline?(run.noStream?400u:640u):0u) &&
            pipeline[S::OwnerTrackerRows]==(logged?(run.noPipeline?640u:run.noStream?240u:0u):0u) &&
            pipeline[S::CrossHostRows]==(logged && !run.noPipeline && !run.noStream?192u:0u) &&
            (run.noPipeline ? pipeline[S::PacketReservations]==1280 : pipeline[S::PacketReservations]<1280),
            "exclusive components publish cross-host runs across log chunks and preserve exact demand");
        Require(effects[S::LogUses]==(logged?640u:0u) && effects[S::LogFallbacks]==1280-effects[S::LogUses] &&
            effects[S::SerialContacts]==(logged?640u:workers?4+stale:1280u) && effects[S::OpaqueContacts]==4 &&
            effects[S::TrackerOnly]+effects[S::WriteContacts]+effects[S::AvoidContacts]==1276 &&
            effects[S::AvoidContacts]==counters[C::PredictedAvoid] && effects[S::WriteContacts] &&
            (!logged || (effects[S::LogRuns]>=5 && effects[S::LogRuns]<640)),
            "worker logs stop at the opaque fence; rejected suffix revalidates in contact order");
        Require(fenceCounts.size()==4 && fenceCounts.front()==40,
            "owner sees all eight preceding clusters, including distinct serials 1 and 65537");
        std::vector<B> snapshot;
        auto append=[&](const void* p,size_t n) {
            const auto first=static_cast<const B*>(p);
            snapshot.insert(snapshot.end(),first,first+n);
        };
        append(fenceCounts.data(),fenceCounts.size()*sizeof(U));
        append(f.records.data(),f.records.size()*sizeof(Record));
        append(hosts.data(),hosts.size()*sizeof(Host));
        append(fenceBits,C::kAvoidBitsetBytes); append(f.avoid.data(),f.avoid.size()); append(combat,sizeof combat);
        append(page,sizeof page); append(queue,sizeof queue);
        if (!workers) reference=std::move(snapshot);
        else Require(reference==snapshot,"all agent bytes, ordered tracker lists, opaque observations and queue match serial");
        S::Stop(); kntwr_query_identity::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"tracker pool drains");
        ++cases;
    }
    C::FreeBitset(fenceBits,C::kStockAvoidBitsetBytes);
    Put(At(0x150fbc4),0,bias);
}
// The last 256 rows are a second dispatchable window in the bounded path.
static void MultiWindowCases() {
    namespace S=kntwr_collide;
    currentCase="tracker stream spanning the legacy 8192-row boundary";
    Fixture f(ClusterWorld(12));
    MakeLand(f);
    struct Host { B object[0x74c+0x2034]; uint16_t keys[512]; };
    std::vector<Host> hosts(4);
    for (auto& host:hosts) {
        Put(host.object,0x74c+0x2028,U(512));
        Put(host.object,0x74c+0x2030,A(host.keys));
    }
    for (U i=0;i<f.records.size();++i) {
        B* r=f.records[i].bytes;
        Put(r,0x388,A(hosts[(i/12)%hosts.size()].object));
        Put(r,0x1f0,A(r));
    }
    Put(f.manager.data(),0x1f0,U(65538));
    const auto records=f.records;
    const auto initial=hosts;
    std::vector<Host> expected;
    std::vector<Record> soldiers;
    U bounded=0;
    for (U mode:{0u,4u,1u,3u}) {
        const U workers=mode==4?3:mode;
        if (workers) StartPool(workers);
        auto bind=Binding(workers); bind.contact_mode=kntwr_contact::ModeWorkers; bind.no_stream=mode==4;
        Require(S::Start(bind),"multi-window tracker stage starts");
        std::copy(records.begin(),records.end(),f.records.begin());
        std::copy(initial.begin(),initial.end(),hosts.begin());
        ActivateFixture(f);
        Require(S::GrowContactStorage(f.manager.data(),8448),"grow past the initial 8192 packets");
        Execute(f,false);
        U pipeline[S::PipelineWordCount]; S::SamplePipeline(pipeline);
        if (!workers) { expected=hosts; soldiers=f.records; }
        else {
            Require(!memcmp(hosts.data(),expected.data(),hosts.size()*sizeof(Host)) &&
                !memcmp(soldiers.data(),f.records.data(),soldiers.size()*sizeof(Record)) &&
                pipeline[S::WorkerTrackerRows]==8448,"both windows preserve serial tracker order and soldier bytes");
            if (bind.no_stream) bounded=pipeline[S::Dispatches];
            else Require(bounded==11 && pipeline[S::Dispatches]==8 && pipeline[S::FusedValidations]==1,
                "two validation and two tracker dispatches reduce to one tracker dispatch");
        }
        S::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"multi-window tracker pool drains");
        ++cases;
    }
}
static void EnemyTrackerCases() {
    namespace C=kntwr_contact;
    namespace S=kntwr_collide;
    currentCase="ordered enemy tracker intents with allocating first visits and shared counters";
    auto spec=ClusterWorld();
    for (U i=0;i<spec.input.size();++i) {
        spec.input[i].flags=3;
        spec.input[i].team=i%5==4?2:1;
    }
    Fixture f(spec);
    MakeLand(f);
    U table[61]{};
    table[16]=A(At(0x64cad0)); table[17]=A(At(0x64cc70)); table[0xec/4]=A(At(0x447880));
    B combat[0x100]{};
    Put(combat,4,A(f.root.data())); Put(combat,0x90,A(f.avoidBits.data()));
    Put(f.model.data(),0xc8,A(combat)); Put(f.manager.data(),0x1f0,U(65538));
    B hosts[2][0x74c+0x2034]{};
    U units[2][2]{};
    for (U i=0;i<f.records.size();++i) {
        B* r=f.records[i].bytes;
        Put(r,0,A(table)); Put(r,0x1f0,A(&units[i%5==4][i/5%2])); Put(r,0x388,A(hosts[i%5==4]));
    }
    const auto records=f.records;
    std::vector<B> reference;
    for (U mode:{0u,1u,3u,4u,5u}) {
        const U workers=mode>=4?3:mode;
        if (workers) StartPool(workers);
        auto bind=Binding(workers); bind.contact_mode=C::ModeWorkers; bind.no_effect_log=mode==4;
        bind.no_stream=mode==5;
        Require(S::Start(bind),"enemy tracker stage starts");
        std::copy(records.begin(),records.end(),f.records.begin());
        std::memset(hosts,0,sizeof hosts);
        ActivateFixture(f); Execute(f,false);
        U effects[S::EffectWordCount]; S::SampleEffects(effects);
        const bool logged=workers && !bind.no_effect_log;
        U counters[C::WordCount]; C::Sample(counters);
        Require(counters[C::OwnerDiffTeam]==(logged?0u:512u) && counters[C::PortContacts]==counters[C::Replays] &&
            counters[C::Contacts]==1280 && counters[C::Replays]+counters[C::OwnerCallbacks]==1280,
            "admitted enemy logs count as port replays, not owner-original calls");
        Require(effects[S::EnemyContacts]==512 && effects[S::LogUses]==(logged?1280u:0u) &&
            effects[S::SerialContacts]==(logged?0u:workers?512u:1280u),"enemy LAND arm logs only with validation");
        Require(Get<B>(f.records[0].bytes,0x5ec)==1 && !Get<B>(f.records[1].bytes,0x5ec) &&
            Get<B>(f.records[4].bytes,0x5ec)==1,"only the first opposing-key visit sets the flag");
        std::vector<B> snapshot;
        auto append=[&](const void* p,U bytes) {
            const B* from=static_cast<const B*>(p);
            snapshot.insert(snapshot.end(),from,from+bytes);
        };
        append(f.records.data(),U(f.records.size()*sizeof(Record)));
        for (U i=0;i<2;++i) {
            B* t=hosts[i]+0x74c;
            auto* pairs=Get<B*>(t,0xc); auto* list=Get<B*>(t,0x2030);
            Require(Get<U>(t,8)==2 && Get<U>(t,4)==2 && pairs && list,"first and doubling allocations occurred");
            for (U k=0;k<2;++k)
                Require(Get<U>(pairs,12*k)==A(&units[1-i][k]) && Get<U>(pairs,12*k+4)==(i?256u:64u) &&
                    Get<U>(pairs,12*k+8)==0,"unit order and counters honor the tracker first-visit gate");
            append(pairs,24); append(list,Get<U>(t,0x202c)*2);
            std::free(pairs); std::free(list);
            Put(t,0xc,U(0)); Put(t,0x2030,U(0));
        }
        append(hosts,sizeof hosts);
        if (!workers) reference=std::move(snapshot);
        else Require(snapshot==reference,"all soldiers, tracker order, grown unit vectors and counters equal serial");
        S::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"enemy tracker pool drains");
        ++cases;
    }
}
static U __fastcall EnemyPredicate(void*) {
    Require(GetCurrentThreadId()==ownerThread,"unrecognized enemy predicate stays on owner");
    return 1;
}
static void EnemyWindowCases() {
    namespace S=kntwr_collide;
    currentCase="enemy predicates separating three dispatchable LAND windows";
    Spec spec=ClusterWorld();
    for (U i=0;i<spec.input.size();++i) {
        spec.input[i].flags=3;
        if (i%200==199) spec.input[i].team=2;
    }
    Fixture f(spec);
    MakeLand(f);
    U table[61]{};
    table[16]=A(At(0x64cad0)); table[17]=A(At(0x64cc70)); table[0xec/4]=Fn(&EnemyPredicate);
    B combat[0x100]{};
    Put(combat,4,A(f.root.data())); Put(combat,0x90,A(f.avoidBits.data()));
    Put(f.model.data(),0xc8,A(combat)); Put(f.manager.data(),0x1f0,U(65538));
    struct Host { B object[0x74c+0x2034]; uint16_t keys[256]; };
    std::vector<Host> hosts(4);
    for (auto& host:hosts) {
        Put(host.object,0x74c+0x2028,U(256));
        Put(host.object,0x74c+0x2030,A(host.keys));
    }
    for (U i=0;i<f.records.size();++i) {
        B* r=f.records[i].bytes;
        Put(r,0,A(table));
        if (i%200>=195) continue;
        Put(r,0x388,A(hosts[i/200].object)); Put(r,0x1f0,A(r));
    }
    const auto records=f.records;
    const auto initial=hosts;
    std::vector<Record> soldiers;
    std::vector<Host> expected;
    U prior=0;
    for (U mode:{0u,4u,1u,3u}) {
        const U workers=mode==4?3:mode;
        if (workers) StartPool(workers);
        auto bind=Binding(workers); bind.contact_mode=kntwr_contact::ModeWorkers; bind.no_tail=mode==4;
        Require(S::Start(bind),"enemy window solver starts");
        std::copy(records.begin(),records.end(),f.records.begin());
        std::copy(initial.begin(),initial.end(),hosts.begin());
        ActivateFixture(f); Execute(f,false);
        U pipeline[S::PipelineWordCount],tail[S::TailWordCount],contacts[kntwr_contact::WordCount];
        S::SamplePipeline(pipeline); S::SampleTail(tail); kntwr_contact::Sample(contacts);
        Require(contacts[kntwr_contact::OwnerDiffTeam]==12 && contacts[kntwr_contact::Contacts]==1280 &&
                contacts[kntwr_contact::Replays]==1268 && contacts[kntwr_contact::OwnerCallbacks]==12 &&
                tail[S::EnemyDeferred]==(bind.no_tail?0u:12u),"all LAND and enemy effects run once");
        if (!workers) { soldiers=f.records; expected=hosts; }
        else {
            Require(!memcmp(hosts.data(),expected.data(),hosts.size()*sizeof(Host)) &&
                    !memcmp(soldiers.data(),f.records.data(),soldiers.size()*sizeof(Record)),
                    "disjoint enemy effects preserve all soldiers and ordered tracker vectors");
            if (bind.no_tail) prior=pipeline[S::Dispatches];
            else Require(prior==13 && pipeline[S::Dispatches]==8 && pipeline[S::FusedValidations]==1,
                    "three validation and run windows collapse to a single tracker dispatch");
        }
        S::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"enemy window pool drains");
        ++cases;
    }
}
// Real image-backed geometry and actual large registries/worklists, not a forged count
// over a tiny vector. High-serial collision arithmetic uses the full-identity audit path.
struct GuardRecord { B bytes[0xb4]{}; };
static U forbiddenStageCalls;
static U __fastcall ForbiddenStage(void*) { ++forbiddenStageCalls; return 0xfeed1234u; }
static void GuardBoundaryCase(U count, bool highNeighbor, bool reuse, U secondaryCount = 0) {
    currentCase = reuse ? "large guarded native reuse" : "large guarded native rebuild";
    constexpr U canary = 0xa76b93d1u, high = 70000;
    Spec spec = highNeighbor ? Two() : Spec{};
    if (highNeighbor && secondaryCount) {
        spec.input.push_back(spec.input[1]); spec.input.back().x+=0.125f;
    }
    if (!highNeighbor) {
        spec.input.resize(1); spec.input[0].active = 0; spec.input[0].inserted = false;
    }
    spec.rebuild = reuse || highNeighbor ? 0 : 1;
    spec.tick = highNeighbor ? 100 : 1; // modulo rebuild must be guarded too
    Fixture f(spec);
    std::vector<GuardRecord> inactive(count + secondaryCount);
    std::vector<U> registryStorage(count + 2, canary), workStorage(count + 2, canary),
        secondaryStorage(secondaryCount + 2, canary);
    U* const registry = registryStorage.data() + 1;
    U* const work = workStorage.data() + 1;
    U* const secondary = secondaryStorage.data() + 1;
    for (U i = 0; i < count; ++i) {
        Put(inactive[i].bytes, 0x2c, i);
        registry[i] = A(inactive[i].bytes);
    }
    for (U i = 0; i < secondaryCount; ++i) {
        Put(inactive[count+i].bytes, 0x2c, count+i);
        secondary[i] = A(inactive[count+i].bytes);
    }
    if (highNeighbor && secondaryCount) {
        const U serial=count+secondaryCount-1;
        secondary[secondaryCount-1]=A(f.records[2].bytes);
        Put(f.records[2].bytes,0x2c,serial);
        for (Node& node:f.nodes[2]) node.serial=serial;
    }
    if (highNeighbor) {
        Require(high < count, "high neighbor is a real primary registry slot");
        registry[0] = A(f.records[0].bytes); registry[high] = A(f.records[1].bytes);
        Put(f.records[1].bytes, 0x2c, high);
        for (Node& node : f.nodes[1]) node.serial = high;
    }
    if (reuse) for (U i = 0; i < count; ++i) work[i] = registry[count - 1 - i];
    Put(f.manager.data(), 0x24c, count); Put(f.manager.data(), 0x250, A(registry));
    Put(f.manager.data(), 0x25c, count); Put(f.manager.data(), 0x260, count);
    Put(f.manager.data(), 0x264, A(work));
    Put(f.manager.data(), 0x278, secondaryCount); Put(f.manager.data(), 0x27c, A(secondary));
    Put(f.manager.data(), 0x1f0, count + secondaryCount);
    Require(kntwr_collide::Start(Binding(0)) &&
        kntwr_collide::Activate(f.manager.data(),kntwr_workload::Capacity{count,count+secondaryCount,1024,32,128}),
        "owner-only high-identity safety arena activates without a pool");
    forbiddenStageCalls = 0;
    const U before = kntwr_collide::RebuildGuards();
    volatile U observed = 0;
    events = &f.calls; ResetFp();
    const U result = kntwr_collide::GuardedStage(f.manager.data(), Fn(&ForbiddenStage),
        A(At(0x81a790)), A(At(0xff7ef0)), &observed);
    events = nullptr;
    const U expectedGuards = reuse ? 0u : 1u;
    Require(result != 0xffffffffu, "supported real registry completes");
    Require(observed == expectedGuards && kntwr_collide::RebuildGuards() == before + expectedGuards,
        "only unsafe rebuilds increment the observed guard counters");
    Require(forbiddenStageCalls == 0, "high-serial worlds never execute the native u16 query stage");
    Require(registryStorage.front() == canary && registryStorage.back() == canary &&
        workStorage.front() == canary && workStorage.back() == canary &&
        secondaryStorage.front() == canary && secondaryStorage.back() == canary,
        "real primary/secondary registry and worklist canaries survive");
    Require(Get<B>(f.manager.data(), 0x268) == 0, "completed stage retains native rebuild-flag semantics");
    if (highNeighbor) {
        Require(work[0] == registry[0] && work[1] == registry[high],
            "real high primary neighbor enters BFS directly, not its truncated serial alias");
        if (!secondaryCount) Require(f.calls.size() == 1 && f.calls[0].receiver == high && f.calls[0].argument == 0,
            "real high-index neighbor contact executes exactly once");
        else {
            Require(f.calls.size()==3,"primary and high merged secondary each participate in all real contacts");
            U secondaryContacts=0;
            const U serial=count+secondaryCount-1;
            for (const Event& e:f.calls) if (e.receiver==serial || e.argument==serial) ++secondaryContacts;
            Require(secondaryContacts==2,"last merged slot beyond131072 is a real callback destination");
        }
        std::vector<B> seen(count);
        for (U i = 0; i < count; ++i) {
            U slot;
            if (work[i] == registry[0]) slot = 0;
            else if (work[i] == registry[high]) slot = high;
            else {
                const U offset = work[i] - A(inactive.data());
                Require(work[i] >= A(inactive.data()) && offset % sizeof(GuardRecord) == 0 &&
                    offset / sizeof(GuardRecord) < count, "rebuilt worklist contains only real registry records");
                slot = offset / sizeof(GuardRecord);
            }
            Require(!seen[slot], "large rebuilt worklist is a complete nonduplicated permutation");
            seen[slot] = 1;
        }
    } else for (U i = 0; i < count; ++i)
        Require(work[i] == registry[reuse ? count - 1 - i : i],
            "rebuild replaces stale worklist; reuse preserves its exact order");
    kntwr_collide::Stop();
    ++cases;
}
static void GuardedStageCases() {
    for (B rebuild:{B(0),B(1)}) {
        currentCase="low-serial guarded stage preserves real supplied native callbacks/order";
        Spec spec=Two(); spec.rebuild=rebuild;
        Fixture expected(spec),actual(spec);
        Put(actual.manager.data(),0x1f0,U(2));
        Execute(expected,true);
        const U before=kntwr_collide::RebuildGuards();
        volatile U observed=0;
        events=&actual.calls; ResetFp();
        kntwr_collide::GuardedStage(actual.manager.data(),A(At(0x57dc30)),
            A(At(0x81a790)),A(At(0xff7ef0)),&observed);
        events=nullptr;
        Compare(expected,actual,spec,true);
        Require(observed==0 && kntwr_collide::RebuildGuards()==before,
            "low-serial reuse/rebuild forwards without artificial guard observations");
        ++cases;
    }
    for (U count : {65567u, 65568u, 65569u}) GuardBoundaryCase(count, false, false);
    GuardBoundaryCase(120000, true, false);
    GuardBoundaryCase(120000, false, true);
    GuardBoundaryCase(120000, true, false, 24000);
    currentCase = "guarded rebuild explicit refusal before writes";
    Spec spec; spec.input.resize(1); spec.input[0].active = 0; spec.input[0].inserted = false; spec.rebuild = 1;
    Fixture f(spec);
    U untouched = 0xc9a57863u;
    Put(f.manager.data(), 0x250, A(&untouched)); Put(f.manager.data(), 0x264, A(&untouched));
    forbiddenStageCalls = 0;
    for (bool oversize : {true, false}) {
        const U count = oversize ? 131073u : 65569u;
        Put(f.manager.data(), 0x24c, count); Put(f.manager.data(), 0x260, count);
        Put(f.manager.data(), 0x25c, oversize ? count : count - 1);
        volatile U observed = 0;
        Require(kntwr_collide::GuardedStage(f.manager.data(), Fn(&ForbiddenStage),
            A(At(0x81a790)), A(At(0xff7ef0)), &observed) == 0xffffffffu,
            "oversize or undersized real worklist capacity returns explicit failure");
        Require(forbiddenStageCalls == 0 && untouched == 0xc9a57863u &&
            Get<B>(f.manager.data(), 0x268) == 1 && observed == 1,
            "refusal neither calls the stock stage nor queries/writes a partial rebuild");
        U receipt[kntwr_collide::WordCount]{}; kntwr_collide::Sample(receipt);
        Require(receipt[kntwr_collide::DiagnosticReason] == (oversize ?
            kntwr_collide::CapacityPrimaryRecords : kntwr_collide::CapacityWorkStorage) &&
            receipt[kntwr_collide::DiagnosticNode] == count &&
            receipt[kntwr_collide::DiagnosticType] == (oversize ? 131072u : count-1),
            "guarded rebuild receipt names the actual primary or work-storage bound");
        Require(receipt[kntwr_collide::DiagnosticPayload] == (kntwr_collide::RefusalTerminal |
            kntwr_collide::RefusalNativeRequested | kntwr_collide::RefusalRebuild) &&
            receipt[kntwr_collide::DiagnosticId] == kntwr_collide::CapacityFallbacks &&
            receipt[kntwr_collide::DiagnosticCell] == kntwr_collide::SourceNativeAudit &&
            receipt[kntwr_collide::DiagnosticRecord] == 0xffffffffu &&
            receipt[kntwr_collide::DiagnosticVtable] == 0xffffffffu &&
            receipt[kntwr_collide::DiagnosticExpectedRecord] == 0,
            "direct guarded refusal replaces the prior receipt and records terminal native rebuild flags");
    }
    ++cases;
}
static void FallbackCases(U workers) {
    Spec s = Two(); s.invalidGrid = true;
    Run("unsupported grid pre-write fallback", s, true);
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart after layout refusal");
    // Type16 uses the native payload alias but deliberately has no type8 callback.
    s = Two(); s.foreignNodes = true; s.expectedContacts = 0; s.expectedNativeQueries = 2;
    Run("foreign nodes use record-local original queries", s);
    {
        currentCase = "repaired native cells resume solver contacts without reactivation";
        Fixture actual(s);
        const auto initial = actual.records;
        ActivateFixture(actual);
        U before[kntwr_collide::WordCount], after[kntwr_collide::WordCount];
        kntwr_collide::Sample(before);
        Execute(actual, false);
        kntwr_collide::Sample(after);
        CheckLocalQueries(actual, s, before, after);
        std::copy(initial.begin(), initial.end(), actual.records.begin());
        for (U i = 0; i < actual.records.size(); ++i)
            for (U n = 0; n < Get<U>(actual.records[i].bytes, 0xac); ++n) actual.nodes[i][n].type = 8;
        const Spec repaired = Two();
        Fixture expected(repaired);
        Execute(expected, true);
        kntwr_collide::Sample(before);
        Execute(actual, false);
        kntwr_collide::Sample(after);
        Compare(expected, actual, repaired, false);
        Require(after[kntwr_collide::NativeQueries] == before[kntwr_collide::NativeQueries] &&
            after[kntwr_collide::UnsupportedCells] == before[kntwr_collide::UnsupportedCells] &&
            after[kntwr_collide::Contacts] == before[kntwr_collide::Contacts] + 1,
            "prior bad-cell classification does not survive a clean audit");
        std::copy(initial.begin(), initial.end(), actual.records.begin());
        for (U i = 0; i < actual.records.size(); ++i)
            for (U n = 0; n < Get<U>(actual.records[i].bytes, 0xac); ++n) actual.nodes[i][n].type = 16;
        kntwr_collide::Sample(before);
        Execute(actual, false);
        kntwr_collide::Sample(after);
        CheckLocalQueries(actual, s, before, after);
        ++cases;
    }
    // Keep the binding/counters: each later stage must refresh its own node diagnostic.
    s = Spec{}; s.input.resize(4); s.reverseInsertion = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = 1.5f + float(i / 2) * 16.0f + float(i % 2) * 0.375f;
        s.input[i].z = 2.0f; s.input[i].radius = 0.5f;
        s.input[i].flags = 0x21; s.input[i].vx = i % 2 ? -1.0f : 2.0f;
        s.input[i].label = 20 - i;
    }
    s.input[0].nodeType = 16; s.expectedNativeQueries = 2;
    s.expectedContacts = 2; s.expectedSolverContacts = 1;
    Run("own type16 alias local cluster and distant solver callbacks", s);
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart for mixed own-node diagnostic");
    // Interleave registry IDs across clusters: native query IDs must enqueue
    // local 2/4 before the distant seed1, not silently fall back to seed order.
    s = Spec{}; s.input.resize(6); s.reverseInsertion = true; s.rebuild = 1; s.breadthFirst = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = 1.5f + float(i % 2) * 16.0f + float(i / 2) * 0.375f;
        s.input[i].z = 2.0f; s.input[i].radius = 0.5f;
        s.input[i].flags = 0x21; s.input[i].vx = i < 2 ? 2.0f : -1.0f;
        s.input[i].label = 20 - i; s.order.push_back(5 - i);
    }
    s.input[0].nodeType = 16; s.expectedNativeQueries = 3;
    s.expectedContacts = 6; s.expectedSolverContacts = 3;
    Run("mixed native-query BFS and solver cluster rebuild reuse", s, false, true);
    for (Input& in : s.input) in.radius = 0.125f;
    s.expectedContacts = 0; s.expectedSolverContacts = 0;
    Run("mixed rebuild keeps rejected native-query IDs for BFS reuse", s, false, true);
    // A genuine inserted producer absent from the primary registry still owns
    // live numeric state and type8 callbacks; no foreign contacts may be omitted. Until a
    // secondary-registry owner is supported by the solver this stays an original native-local
    // cluster (Reason ChainOwner, original ordering and intermediate callback observations);
    // supporting it replaces this fixture with a solver-owned one (expectedNativeQueries 0).
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart for foreign-owner diagnostic");
    s = Spec{}; s.input.resize(5); s.primaryCount = 4; s.reverseInsertion = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = i == 4 ? 2.25f : 1.5f + float(i / 2) * 16.0f + float(i % 2) * 0.375f;
        s.input[i].z = 2.0f; s.input[i].radius = 0.5f;
        s.input[i].flags = 0x21; s.input[i].vx = i % 2 ? -1.0f : 2.0f;
        s.input[i].label = 20 - i;
    }
    s.expectedNativeQueries = 2; s.expectedSolverContacts = 1; s.expectedContacts = 4;
    Run("foreign chain owner outside primary registry preserves full effects", s);
    // Registered in the secondary registry (manager +278/+27C), the same producer is a
    // destination-only solver slot: no native query, no unsupported-node diagnostic, and the
    // solver itself applies and calls back every contact that touches it, once.
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart for registered secondary owner");
    s.secondaryRegistry = true; s.expectedNativeQueries = 0; s.expectedSolverContacts = 0xffffffffu; s.expectedContacts = 4;
    // The original constructor selects the secondary wrapper iff record+66 == 1; the solver reads the
    // actual byte, so the secondary record carries it. Native comparison proves the weight override
    // and the no-redistribution neighbor semantics for a destination-only slot.
    s.input[4].weight = 1;
    Run("secondary-registered chain owner is a solver destination slot", s);
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart after local node cases");
    currentCase = "capacity pre-write fallback";
    // A safe native reuse list larger than the arena. Every entry is inactive;
    // refusal must precede any worklist uniqueness/layout inspection or writes.
    Spec inactive; inactive.input.resize(1); inactive.input[0].active = 0; inactive.input[0].inserted = false;
    Fixture a(inactive), b(inactive);
    ActivateFixture(b);
    std::vector<U> wa(131073, A(a.records[0].bytes)), wb(131073, A(b.records[0].bytes));
    Put(a.manager.data(), 0x260, U(wa.size())); Put(b.manager.data(), 0x260, U(wb.size()));
    Put(a.manager.data(), 0x264, A(wa.data())); Put(b.manager.data(), 0x264, A(wb.data()));
    Put(a.manager.data(), 0x24c, U(wa.size())); Put(b.manager.data(), 0x24c, U(wb.size()));
    Put(a.manager.data(), 0x250, A(wa.data())); Put(b.manager.data(), 0x250, A(wb.data()));
    U before[kntwr_collide::WordCount], after[kntwr_collide::WordCount]; kntwr_collide::Sample(before);
    Execute(a, true); Execute(b, false);
    Require(!std::memcmp(a.records[0].bytes + 0x30, b.records[0].bytes + 0x30, 0x74), "capacity refusal leaves native record outputs");
    Require(a.calls.empty() && b.calls.empty(), "inactive capacity fallback has no callbacks");
    kntwr_collide::Sample(after);
    Require(after[kntwr_collide::FallbackTicks] == before[kntwr_collide::FallbackTicks] + 1, "capacity invokes original stage");
    Require(after[kntwr_collide::CapacityFallbacks] == before[kntwr_collide::CapacityFallbacks] + 1, "capacity reason recorded");
    Require(after[kntwr_collide::DiagnosticReason] == kntwr_collide::CapacityPrimaryRecords &&
        after[kntwr_collide::DiagnosticNode] == wb.size() &&
        after[kntwr_collide::DiagnosticType] == oracleCapacity.primary,
        "capacity receipt identifies the attempted primary count and inclusive arena bound");
    Require(after[kntwr_collide::DiagnosticRecord] == 0xffffffffu &&
        after[kntwr_collide::DiagnosticVtable] == 0xffffffffu &&
        after[kntwr_collide::DiagnosticPayload] == 0 &&
        after[kntwr_collide::DiagnosticId] == kntwr_collide::CapacityFallbacks &&
        after[kntwr_collide::DiagnosticCell] == kntwr_collide::SourceNativeAudit &&
        after[kntwr_collide::DiagnosticExpectedRecord] == 0,
        "pre-gather native-audit receipt has no record, detail, node issue or optional retry flags");
    ++cases;
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart after capacity refusal");
    s = Two(); s.expectedContacts = 1; Run("restart restores solver", s);
    s = Spec{}; s.input.resize(4); s.reverseInsertion = true; s.callbackFault = true;
    for (Input& in : s.input) { in.radius = 0.5f; in.z = 2.0f; }
    s.input[0].x = 1.5f; s.input[1].x = 1.875f; s.input[2].x = 2.375f; s.input[3].x = 2.75f;
    s.expectedContacts = 5;
    Run("callback fault finishes current pairs through owner continuation", s, true);
    kntwr_collide::Sample(before);
    s = Two(); s.expectedContacts = 1; Run("post-fault sticky original stage", s, true);
    kntwr_collide::Sample(after);
    Require(after[kntwr_collide::StickyFallbacks] == before[kntwr_collide::StickyFallbacks] + 1, "fault remains sticky until restart");
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart clears callback fault");
    Run("restart after callback fault restores solver", s);
    kntwr_collide::Stop();
    auto poisonBinding = Binding(workers); poisonBinding.dispatch = &PoisonGatherDispatch;
    Require(kntwr_collide::Start(poisonBinding), "start with real dispatch snapshot injection seam");
    s = Two(); s.workerFault = true; s.expectedContacts = 1;
    Run("numeric chunk fault restores inputs before original fallback", s, true);
    kntwr_collide::Sample(before);
    s = Two(); s.expectedContacts = 1; Run("post-chunk-fault sticky original stage", s, true);
    kntwr_collide::Sample(after);
    Require(after[kntwr_collide::StickyFallbacks] == before[kntwr_collide::StickyFallbacks] + 1, "chunk fault stays sticky");
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "restart clears chunk fault");
    kntwr_collide::Sample(after);
    for (U word : after) Require(word == 0, "restart resets all solver counters");
    Run("restart after chunk fault restores solver", s);
}
// ---------------------------------------------------------------------------------------------
// Owned-grid CSR consumption. The borrowed view is synthesized from the SAME fixture's genuine
// insertion (native chains read test-side, in native chain order); the solver under test never
// links the loco module. Three engines run every world: the untouched original image, the
// native-audit solver, and the owned-view solver. Owned and native-audit stages must select the
// same pair set (here also bit-identical state, because the synthetic CSR keeps chain order).
// ---------------------------------------------------------------------------------------------
static const kntwr_loco::GridView* gView;
static const kntwr_loco::GridView* ReadView(void*) { return gView; }
static B* P(U address) { return reinterpret_cast<B*>(static_cast<uintptr_t>(address)); }
struct OwnedView {
    std::vector<U> record, serial, incarnation, team, flags, active, left, right, top, bottom, inserted,
        nodeType, cellIds, offsets, occupants, cellDense, sigNodes, sigCap, sigBump;
    std::vector<float> x, z, y, extent, radius;
    kntwr_loco::GridView view{};
};
template<class T> static void Size(std::vector<T>& v, size_t n) { v.assign(n + 1, T()); } // never null
// dense=false imports native chain order. dense=true builds the production-style stable dense-slot CSR
// purely from the published bounds: compact cells in first-appearance order, ascending slot per cell.
static void BuildView(const Fixture& f, U tick, OwnedView& v, bool dense = false) {
    std::vector<U> slots(f.registry.begin(), f.registry.end()); // primary holes keep their native index
    for (U s : f.secondary)
        if (s && std::find(slots.begin(), slots.end(), s) == slots.end()) slots.push_back(s);
    const size_t count = slots.size(), cellsTotal = f.cells.size();
    for (auto* u : {&v.record, &v.serial, &v.incarnation, &v.team, &v.flags, &v.active, &v.left, &v.right,
                    &v.top, &v.bottom, &v.inserted, &v.nodeType}) Size(*u, count);
    for (auto* d : {&v.x, &v.z, &v.y, &v.extent, &v.radius}) Size(*d, count);
    U memberships = 0;
    for (size_t i = 0; i < count; ++i) {
        v.record[i] = slots[i];
        if (!slots[i]) continue;
        const B* r = P(slots[i]);
        v.serial[i] = Get<U>(r, 0x2c); v.incarnation[i] = U(i + 1); v.team[i] = Get<U>(r, 0x44);
        v.flags[i] = Get<U>(r, 0x38); v.active[i] = Get<B>(r, 0x30);
        v.x[i] = Get<float>(r, 0x48); v.y[i] = Get<float>(r, 0x4c); v.z[i] = Get<float>(r, 0x50);
        v.extent[i] = Get<float>(r, 0x54); v.radius[i] = Get<float>(r, 0x58);
        v.inserted[i] = Get<U>(r, 0xac); memberships += v.inserted[i];
        if (!v.inserted[i]) continue; // absent: node_type 0, bounds unspecified
        v.nodeType[i] = 8;
        const B* nodes = P(Get<U>(r, 0xa8));
        const U first = (Get<U>(nodes, 24) - A(f.cells.data())) / 4;
        const U last = (Get<U>(nodes + (v.inserted[i] - 1) * 0x1c, 24) - A(f.cells.data())) / 4;
        v.left[i] = first & 31; v.top[i] = first >> 5; v.right[i] = last & 31; v.bottom[i] = last >> 5;
    }
    std::vector<U> ids, offsets{0}, occupants;
    Size(v.cellDense, cellsTotal);
    if (dense) {
        std::vector<U> counts;
        for (size_t s = 0; s < count; ++s) {
            if (!v.inserted[s]) continue;
            for (U y = v.top[s]; y <= v.bottom[s]; ++y) for (U x = v.left[s]; x <= v.right[s]; ++x) {
                const U cell = (y << 5) + x;
                if (!v.cellDense[cell]) { ids.push_back(cell); v.cellDense[cell] = U(ids.size()); counts.push_back(0); }
                ++counts[v.cellDense[cell] - 1];
            }
        }
        for (U c : counts) offsets.push_back(offsets.back() + c);
        occupants.assign(offsets.back(), 0);
        std::vector<U> cursor(offsets.begin(), offsets.end() - 1);
        for (size_t s = 0; s < count; ++s) {
            if (!v.inserted[s]) continue;
            for (U y = v.top[s]; y <= v.bottom[s]; ++y) for (U x = v.left[s]; x <= v.right[s]; ++x)
                occupants[cursor[v.cellDense[(y << 5) + x] - 1]++] = U(s);
        }
    } else for (U cell = 0; cell < cellsTotal; ++cell) {
        U node = f.cells[cell];
        if (!node) continue;
        ids.push_back(cell); v.cellDense[cell] = U(ids.size());
        for (; node; node = Get<U>(P(node), 20)) { // native chain order, newest insertion first
            const U owner = Get<U>(P(node), 12);
            const auto at = std::find(slots.begin(), slots.end(), owner);
            Require(at != slots.end(), "view builder resolves every chain owner to a slot");
            occupants.push_back(U(at - slots.begin()));
        }
        offsets.push_back(U(occupants.size()));
    }
    Size(v.cellIds, ids.size()); Size(v.offsets, ids.size()); Size(v.occupants, occupants.size());
    std::copy(ids.begin(), ids.end(), v.cellIds.begin());
    std::copy(offsets.begin(), offsets.end(), v.offsets.begin());
    std::copy(occupants.begin(), occupants.end(), v.occupants.begin());
    kntwr_loco::GridView& g = v.view; g = kntwr_loco::GridView{};
    g.generation = 1; g.epoch = 1; g.count = U(count); g.cells = U(ids.size()); g.memberships = memberships;
    g.record = v.record.data(); g.serial = v.serial.data(); g.incarnation = v.incarnation.data();
    g.team = v.team.data(); g.flags = v.flags.data(); g.x = v.x.data(); g.z = v.z.data(); g.y = v.y.data();
    g.extent = v.extent.data(); g.radius = v.radius.data();
    g.left = v.left.data(); g.right = v.right.data(); g.top = v.top.data(); g.bottom = v.bottom.data();
    g.inserted = v.inserted.data(); g.cell_ids = v.cellIds.data(); g.offsets = v.offsets.data();
    g.occupants = v.occupants.data(); g.active = v.active.data();
    g.manager = A(f.manager.data()); g.model = A(f.model.data()); g.tick = tick;
    g.primary_count = U(f.registry.size()); g.secondary_count = U(f.secondary.size());
    g.primary_registry = A(f.registry.data()); g.secondary_registry = f.secondary.empty() ? 0 : A(f.secondary.data());
    g.grid = A(f.grid.data()); g.native_cells = A(f.cells.data()); g.cell_count = U(cellsTotal);
    g.row_shift = 5; g.origin = 16; g.maximum = 31; g.inverse_scale = 0.25f;
    g.cell_dense = v.cellDense.data(); g.node_type = v.nodeType.data();
}
static void SignView(OwnedView& v) {
    auto& g=v.view;
    for (auto* column:{&v.sigNodes,&v.sigCap,&v.sigBump}) Size(*column,g.count);
    for (U i=0;i<g.count;++i) if (v.inserted[i]) {
        const B* r=P(v.record[i]);
        v.sigNodes[i]=Get<U>(r,0xa8); v.sigCap[i]=Get<U>(r,0xb0);
        v.sigBump[i]=Get<B>(r,0x5c)==1;
    }
    g.sig_nodes=v.sigNodes.data(); g.sig_cap=v.sigCap.data(); g.sig_bump=v.sigBump.data();
    g.bump_bits=Get<U>(At(0x1318038),0);
    g.cw=0x27f; g.mxcsr=0x1f80;
}
static void ProjectionCases(bool benchmark=false) {
    namespace S=kntwr_collide;
    namespace C=kntwr_contact;
    currentCase="verified footprint and direct tracker rows with interleaved enemy fences";
    Spec spec=ClusterWorld(12);
    spec.nodeCapacity=4; spec.reverseInsertion=true;
    // The dense case stresses ordered reductions. For timing, use the live
    // ratio of one contact per two records and roughly two memberships each.
    if (benchmark) spec.input.resize(8192);
    const U contacts=benchmark?4096:8448;
    std::array<float,256> scales{};
    for (U i=0;i<scales.size();++i) scales[i]=1.f+float(i%5)*.0625f;
    std::array<U,7> shape{};
    shape[6]=A(scales.data());
    for (U i=0;i<spec.input.size();++i) {
        auto& in=spec.input[i];
        if (benchmark) {
            // Keep the complete footprint inside the native insertion bounds.
            in.x=-59.85f+3.8f*float(i/8%32)+2.f*float(i/2%2)+.7f*float(i%2);
            in.z=-60.f+3.8f*float(i/256)+2.f*float(i/4%2);
            in.radius=.4f;
        } else {
            // Distinguish weight==1 in packet generation from weight!=0 in
            // redistribution, and cover a shaped side against an unshaped one.
            in.weight=B(i%3);
            in.mass=2.f+float(i%3); in.inverse=1.f/in.mass;
            if (i%4==0) in.shape=A(shape.data());
            in.heading=uint16_t(997*i);
        }
        in.flags=0x23;
        in.team=i%192==191 ? 2 : 1;
        in.vx=float(int(i%11)-5); in.label=i+4;
    }
    Fixture f(spec); MakeLand(f);
    U table[61]{};
    table[16]=A(At(0x64cad0)); table[17]=A(At(0x64cc70)); table[0xec/4]=Fn(&EnemyPredicate);
    B combat[0x100]{};
    Put(combat,4,A(f.root.data())); Put(combat,0x90,A(f.avoidBits.data()));
    Put(f.model.data(),0xc8,A(combat)); Put(f.manager.data(),0x1f0,U(65538));
    struct Host { B data[0x74c+0x2034]; uint16_t keys[512]; };
    std::vector<Host> hosts(benchmark?32:4);
    for (U i=0;i<hosts.size();++i) {
        Put(hosts[i].data,0x74c+0x2028,U(512));
        Put(hosts[i].data,0x74c+0x2030,A(hosts[i].keys));
    }
    for (U i=0;i<f.records.size();++i) {
        B* r=f.records[i].bytes; Put(r,0,A(table));
        if (i%192>=180) continue;
        Put(r,0x388,A(hosts[(i/12)%hosts.size()].data)); Put(r,0x1f0,A(r));
    }
    OwnedView view; BuildView(f,spec.tick,view,true); SignView(view); gView=&view.view;
    // One signature mismatches. Never accept a stale footprint or skip the
    // live node audit just because all of the other inputs were reusable.
    view.sigBump[7]^=1;
    const auto initial=f.records;
    const auto clean=hosts;
    std::vector<Record> expected;
    std::vector<Host> trackers;
    std::vector<C::Plan> plans;
    const U repeats=benchmark?24:1;
    for (U workers:{0u,1u,3u,8u}) for (bool optOut:{true,false}) {
        if (!workers && !optOut) continue;
        if (workers) StartPool(workers);
        auto binding=Binding(workers); binding.read_grid=&ReadView;
        binding.contact_mode=C::ModeWorkers; binding.no_projection=optOut;
        Require(S::Start(binding),"signed projection starts");
        if (benchmark) {
            const kntwr_workload::Capacity capacity{8192,8192,1024,32768,524288};
            Require(S::Activate(f.manager.data(),capacity),"sparse projection activates");
        } else {
            ActivateFixture(f);
            Require(S::GrowContactStorage(f.manager.data(),contacts),"projected plans grow before the first stage");
        }
        for (U n=0;n<repeats;++n) {
            std::copy(initial.begin(),initial.end(),f.records.begin());
            std::copy(clean.begin(),clean.end(),hosts.begin());
            Execute(f,false);
            U count=0,predicted=0;
            const auto* rows=S::ContactPlans(count,predicted);
            if (count!=contacts || count!=predicted) {
                U w[S::WordCount]; S::Sample(w);
                fprintf(stderr,"projection %u/%u tick %u: %u/%u expected %u, pairs %u, layout %u, faults %u, reason %u\n",
                    workers,optOut,n,count,predicted,contacts,w[S::Pairs],w[S::LayoutFallbacks],w[S::Faults],w[S::DiagnosticReason]);
            }
            Require(count==contacts && count==predicted,"each projected packet owns exactly one prediction");
            if (!workers) { expected=f.records; trackers=hosts; plans.assign(rows,rows+count); }
            else Require(!memcmp(expected.data(),f.records.data(),initial.size()*sizeof(Record)) &&
                         !memcmp(trackers.data(),hosts.data(),hosts.size()*sizeof(Host)) &&
                         !memcmp(plans.data(),rows,plans.size()*sizeof(C::Plan)),
                         "projected effects preserve serial soldier bytes, tracker order, and every plan");
        }
        U counters[S::ProjectionWordCount]; S::SampleProjection(counters);
        Require(counters[optOut?S::ProjectionFallbacks:S::ProjectionUses]==repeats &&
                counters[S::ProjectedRecords]==(optOut?0:(view.view.count-1)*repeats) &&
                counters[S::RecomputedRecords]==(optOut?0:repeats) &&
                counters[S::ProjectedPlans]==(optOut?0:contacts*repeats),
                "one stale signature recomputes while all validated records skip footprint arithmetic");
        if (benchmark) {
            U pipeline[S::PipelineWordCount]; S::SamplePipeline(pipeline);
            auto wall=[&](U phase){return double(pipeline[S::DispatchDetail+3*phase+1])/repeats;};
            printf("projection workers=%u enabled=%u repeats=%u gather=%.1f packet=%.1f plan=%.1f labels=%.1f total=%.1f us\n",
                workers,!optOut,repeats,wall(0),wall(4),wall(9),wall(8),
                double(pipeline[S::DispatchUs]+pipeline[S::BetweenUs])/repeats);
        }
        S::Stop();
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"projected pool drains");
        ++cases;
    }
    gView=nullptr;
}
static void RepairViewCases(bool benchmark=false) {
    namespace S=kntwr_collide;
    currentCase="stale owned radius and new memberships, weighted packet partitions";
    Spec spec=ClusterWorld(benchmark?10:5);
    spec.nodeCapacity=4; spec.reverseInsertion=true;
    Input inactive; inactive.inserted=false; inactive.active=0;
    spec.input.resize(8192,inactive);
    Fixture reference(spec);
    Put(reference.manager.data(),0x1f0,U(65538));
    const kntwr_workload::Capacity cap{8192,8192,1024,8192,262144};
    Require(S::Start(Binding(0)) && S::Activate(reference.manager.data(),cap),"audit reference starts");
    Execute(reference,false); S::Stop();
    Require(reference.calls.size()==(benchmark?5760u:1280u),"all live contacts reach reference callbacks");
    for (U mode:{0u,1u,3u,4u,5u,6u}) {
        if (benchmark ? mode<3 : mode>4) continue;
        const U workers=mode>=3?3:mode;
        const bool stale=mode<5;
        if (workers) StartPool(workers);
        Fixture actual(spec);
        Put(actual.manager.data(),0x1f0,U(65538));
        OwnedView view;
        // The previous publication lacks one soldier. The current native
        // chains and live insertion already include it.
        B* added=actual.records[18].bytes;
        const U count=Get<U>(added,0xac);
        if (stale) Put(added,0xac,U(0));
        BuildView(actual,spec.tick,view,true);
        SignView(view);
        if (stale) { Put(added,0xac,count); view.radius[2]=0.025f; }
        gView=&view.view;
        auto binding=Binding(workers); binding.read_grid=&ReadView; binding.no_tail=mode==4 || mode==6;
        binding.contact_mode=kntwr_contact::ModeWorkers;
        Require(S::Start(binding) && S::Activate(actual.manager.data(),cap),"stale publication activates");
        const auto initial=actual.records;
        U first[S::TailWordCount],start[S::PipelineWordCount];
        constexpr U repeats=12;
        for (U n=1;n<=(benchmark?repeats+2:2);++n) {
            std::copy(initial.begin(),initial.end(),actual.records.begin());
            Execute(actual,false);
            CompareExact(reference,actual,"local repair and weighted scheduling equal native audit");
            U tail[S::TailWordCount],pipeline[S::PipelineWordCount],source[S::SourceWordCount];
            S::SampleTail(tail); S::SamplePipeline(pipeline); S::SampleSource(source);
            if (benchmark && n==2) { S::SampleTail(first); S::SamplePipeline(start); }
            if (benchmark && n==repeats+2) {
                auto avg=[&](U word) { return double(tail[word]-first[word])/repeats; };
                auto wall=[&](U word) { return double(pipeline[word]-start[word])/repeats; };
                std::printf("stale=%d tail=%d workers=3 repeats=%u stage=%.1f us "
                    "packet wall/mean/max/wait=%.1f/%.1f/%.1f/%.1f plan=%.1f/%.1f/%.1f/%.1f\n",
                    stale,!binding.no_tail,repeats,wall(S::DispatchUs)+wall(S::BetweenUs),
                    wall(S::DispatchDetail+3*4+1),avg(S::PacketMeanUs),avg(S::PacketLongestUs),avg(S::PacketTailUs),
                    wall(S::DispatchDetail+3*9+1),avg(S::PlanMeanUs),avg(S::PlanLongestUs),avg(S::PlanTailUs));
            }
            if (!stale) continue;
            Require(view.radius[2]==0.025f && !view.inserted[18],"borrowed publication remains immutable");
            if (binding.no_tail)
                Require(source[S::NativeStages]==n && tail[S::RepairFallbacks]==n &&
                        pipeline[S::DispatchDetail]==2*n && pipeline[S::DispatchDetail+3]==n,
                        "unrepaired publication needs a second gather and full audit");
            else Require(source[S::OwnedStages]==n && tail[S::RepairUses]==n &&
                    tail[S::RepairMembership]==n && tail[S::RepairGeometry]==n &&
                    tail[S::BalanceUses]==n && pipeline[S::DispatchDetail]==n && !pipeline[S::DispatchDetail+3],
                    "dirty cells alone are refreshed, with a single gather and no audit dispatch");
        }
        S::Stop(); gView=nullptr;
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"repair pool drains");
        ++cases;
    }
}
static void PacketRowCases(bool benchmark=false) {
    namespace S=kntwr_collide;
    currentCase="mixed unaligned packet cells with sparse numeric overlaps";
    Spec spec=ClusterWorld(12);
    spec.reverseInsertion=true;
    spec.nodeCapacity=4;
    for (U i=0;i<spec.input.size();++i) {
        Input& in=spec.input[i];
        const U k=i%12;
        in.x=-60.f+float(i/12%16)*8.f+float(k%4)*0.75f;
        in.z+=float(k/4)*1.5f;
        in.flags=i%29==0?4:0x27; // a lower unranked slot can still be a destination
        in.team=(i%23==0)?0:1+(i/7)%2;
        in.processed=i%19==0;
        in.exclusion=i%13==0?i+1:0xffffffffu;
        in.bump=i%11==0;
        in.radius=i%17==0?0.2f:0.45f;
        in.vx=float(int(i%7)-3);
        in.label=i+1;
    }
    Fixture reference(spec);
    Put(reference.manager.data(),0x1f0,U(65538)); // owner-only solver instead of low-ID original callback visibility
    Require(S::Start(Binding(0)),"serial sparse packet reference starts");
    ActivateFixture(reference); Execute(reference,false);
    U referenceState[S::WordCount]; S::Sample(referenceState);
    Require(referenceState[S::SolverTicks]==1,"serial sparse solver admits reference");
    S::Stop();
    Require(!reference.calls.empty(),"sparse fixture reaches real contact callbacks");
    for (U workers:{1u,3u}) for (U route:{0u,1u,2u}) {
        const bool compact=route!=0;
        StartPool(workers);
        Fixture actual(spec);
        Put(actual.manager.data(),0x1f0,U(65538));
        auto binding=Binding(workers); binding.no_packet_rows=!compact; binding.read_grid=&ReadView;
        binding.no_reciprocal=route==1;
        OwnedView view; BuildView(actual,spec.tick,view,true); gView=&view.view;
        Require(S::Start(binding),"sparse packet solver starts");
        ActivateFixture(actual);
        const auto initial=actual.records;
        const U runs=benchmark?32u:1u;
        for (U n=0;n<runs;++n) {
            std::copy(initial.begin(),initial.end(),actual.records.begin());
            Execute(actual,false);
            U sample[S::WordCount]; S::Sample(sample);
            Require(sample[S::SolverTicks]==n+1 && !sample[S::FallbackTicks],"sparse packet path admits every stage");
            Require(sample[S::Pairs]==referenceState[S::Pairs]*(n+1),"deduplicated candidate counts match the owner");
            CompareExact(reference,actual,"mixed masks, teams, weights, exclusions and duplicate-cell removal match");
        }
        U packets[S::PacketWordCount]; S::SamplePacket(packets);
        Require(packets[compact?S::RowUses:S::RowFallbacks]==runs,"sparse packet route selected");
        U reciprocal[S::ReciprocalWordCount]; S::SampleReciprocal(reciprocal);
        Require(reciprocal[route==2?S::ReciprocalUses:S::ReciprocalFallbacks]==runs &&
                (reciprocal[S::ReverseOmitted]!=0)==(route==2),
                "registered ranks omit only mirrored visits, with lower unranked destinations retained");
        if (benchmark) {
            U pipeline[S::PipelineWordCount]; S::SamplePipeline(pipeline);
            U words[S::WordCount]; S::Sample(words);
            printf("mixed records=%u pairs=%u contacts=%u workers=%u compact=%u gather_us=%.2f packet_us=%.2f stage_us=%.2f\n",
                U(initial.size()),words[S::Pairs]/runs,words[S::Contacts]/runs,workers,compact,
                double(pipeline[S::DispatchDetail+1])/runs,double(pipeline[S::DispatchDetail+4*3+1])/runs,
                double(words[S::StageUs])/runs);
        }
        S::Stop(); gView=nullptr;
        Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"sparse packet pool drains");
        ++cases;
    }
}
static void SlotOrderCases(bool benchmark=false) {
    namespace S=kntwr_collide;
    currentCase="full-ID registry ranks on requested and periodic rebuilds";
    Spec spec=ClusterWorld();
    spec.nodeCapacity=4; spec.reverseInsertion=true;
    // Interleave the clusters across chunks. BFS consumes a whole cluster
    // before the next seed; registry order instead visits every seed first.
    const auto input=spec.input;
    for (U i=0;i<input.size();++i) {
        spec.input[i]=input[(i%128)*5+i/128];
        spec.input[i].flags=0x21; spec.input[i].label=1000-i;
        spec.input[i].vx=i%2?-1.f:2.f;
    }
    Fixture slots(spec);
    spec.rebuild=1;
    Fixture bfs(spec);
    for (Fixture* ref:{&slots,&bfs}) {
        Put(ref->manager.data(),0x1f0,U(65538));
        Require(S::Start(Binding(0)),"serial order reference starts");
        ActivateFixture(*ref); Execute(*ref,false); S::Stop();
        Require(ref->calls.size()==1280,"serial order reference selects all clusters");
    }
    Require(slots.Order()!=bfs.Order() && PairSet(slots.calls,"slots")==PairSet(bfs.calls,"BFS"),
            "the two orders cover the same contacts exactly once");
    for (U workers:{0u,1u,3u}) for (bool legacy:{false,true}) for (U route:{0u,1u,2u}) {
        const bool compact=route!=0,folded=workers && route==2;
        if ((benchmark && workers!=3) || (!workers && route!=1)) continue;
        if (workers) StartPool(workers);
        Fixture actual(spec);
        Put(actual.manager.data(),0x1f0,U(65538));
        OwnedView view; BuildView(actual,spec.tick,view,true); gView=&view.view;
        auto binding=Binding(workers); binding.read_grid=&ReadView; binding.no_slot_order=legacy;
        binding.no_packet_rows=!compact;
        binding.no_fold=route==1;
        binding.contact_mode=kntwr_contact::ModeWorkers;
        Require(S::Start(binding),"owned rank path starts");
        ActivateFixture(actual);
        const auto initial=actual.records;
        const U runs=benchmark?32:3;
        for (U n=0;n<runs;++n) {
            std::copy(initial.begin(),initial.end(),actual.records.begin());
            const bool rebuild=benchmark || n!=1;
            if (rebuild) std::fill(actual.worklist.begin(),actual.worklist.end(),0u);
            Put(actual.model.data(),0x58,U(rebuild && n?100:1));
            S::BeginTick(2501+n);
            Execute(actual,false);
            CompareExact(legacy?bfs:slots,actual,"ranks, callbacks and numeric state match the serial traversal");
        }
        U packets[S::PacketWordCount]; S::SamplePacket(packets);
        Require(packets[S::RowUses]==(workers && compact?runs:0) &&
                packets[S::RowUses]+packets[S::RowFallbacks]==runs &&
                packets[S::MiddleStages]==runs-1 && packets[S::MiddleDispatch+4*3]==runs-1,
                "only compact stages use packed rows, middle window counts one packet pass per tick");
        U folds[S::FoldWordCount]; S::SampleFold(folds);
        Require(folds[S::FoldUses]==(folded?runs:0) && folds[S::FoldFallbacks]==(folded?0:runs) &&
                folds[S::FoldContacts]==(folded?1280u*runs:0),"only compact dense workers fold reduction into committed stores");
        if (folded && !legacy) {
            U chain[S::ReciprocalWordCount], pipeline[S::PipelineWordCount];
            S::SampleReciprocal(chain); S::SamplePipeline(pipeline);
            Require(chain[S::LinkedUses]==runs && !chain[S::LinkedFallbacks] &&
                    !pipeline[S::DispatchDetail+5*3],"owned ranks use ordered packet links without an incoming barrier");
        }
        U order[S::OrderWordCount],source[S::SourceWordCount];
        S::SampleOrder(order); S::SampleSource(source);
        const U rebuilds=benchmark?runs:2;
        Require(order[S::SlotUses]==(legacy?0:rebuilds) && order[S::SlotFallbacks]==(legacy?rebuilds:0) &&
                order[S::SlotRecords]==(legacy?0:rebuilds*input.size()) && source[S::OwnedStages]==runs,
                "only complete owned rebuilds assign slot ranks; reuse consumes the committed permutation");
        if (benchmark) {
            U pipeline[S::PipelineWordCount]; S::SamplePipeline(pipeline);
            std::printf("slot_order=%u records=%u workers=%u repeats=%u compact=%u packet_us=%.2f order_us=%.2f stage_us=%.2f\n",
                !legacy,U(input.size()),workers,runs,compact,double(pipeline[S::DispatchDetail+4*3+1])/runs,double(pipeline[S::OwnerOrder])/runs,
                double(pipeline[S::DispatchUs]+pipeline[S::BetweenUs])/runs);
        }
        S::Stop(); gView=nullptr;
        if (workers) Require(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"rank pool drains");
        ++cases;
    }
}
static void FullIdentityCases() {
    Spec spec; spec.input.resize(3); spec.rebuild=1;
    for (U i=0;i<3;++i) {
        spec.input[i].x=1.5f+0.2f*i; spec.input[i].z=2.0f; spec.input[i].radius=0.5f;
    }
    const kntwr_workload::Capacity capacity{3,3,1024,32,64};
    Fixture reference(spec);
    Put(reference.manager.data(),0x1f0,U(65538));
    Require(kntwr_collide::Start(Binding(0)) &&
        kntwr_collide::Activate(reference.manager.data(),capacity),"full-identity numeric reference activates");
    events=&reference.calls; ResetFp();
    Require(kntwr_collide::Stage(reference.manager.data())==0,"full-identity reference completes");
    events=nullptr; kntwr_collide::Stop();
    Require(reference.calls.size()==3,"reference contains all three real overlap contacts");
    for (U mode=0;mode<6;++mode) {
        currentCase="full serials1/65537 remain distinct across audit/owned/refused/retired/recovered views";
        Fixture actual(spec);
        Put(actual.records[2].bytes,0x2c,U(65537));
        for (Node& node:actual.nodes[2]) node.serial=65537;
        Put(actual.manager.data(),0x1f0,U(65538));
        OwnedView view; BuildView(actual,spec.tick,view);
        gView=mode==2?nullptr:&view.view;
        // Publication tick is informational: site 5 consumes the preceding site-13 view.
        // Stale identity must instead disagree with the actual live high-serial record.
        if (mode==3) view.serial[2]=2;
        auto binding=Binding(0);
        if (mode) binding.read_grid=&ReadView;
        // Compare the native-chain orientation here; SlotOrderCases separately
        // compares the default traversal against an explicit serial permutation.
        binding.no_slot_order=true;
        Require(kntwr_collide::Start(binding) &&
            kntwr_collide::Activate(actual.manager.data(),capacity),"actual high-serial storage activates");
        const U bytes=kntwr_collide::StorageBytes();
        if (mode>=4) {
            kntwr_collide::RetireToOwnerAudit();
            Require(kntwr_collide::StorageBytes()==bytes,"optional retirement retains mandatory audit storage");
            auto larger=capacity; larger.cells*=2;
            Require(!kntwr_collide::ResumeFromOwnerAudit(actual.manager.data(),binding,larger,[](U need){ return need!=0; }) &&
                    kntwr_collide::StorageBytes()==bytes,"post-allocation refusal preserves the high-identity audit");
            if(mode==5) Require(kntwr_collide::ResumeFromOwnerAudit(actual.manager.data(),binding,capacity,[](U need){ return need==0; }) &&
                    kntwr_collide::StorageBytes()==bytes,"a matching audit restores the owned read without a second arena");
        }
        events=&actual.calls; ResetFp();
        Require(kntwr_collide::Stage(actual.manager.data())==0,"high-serial real stage completes");
        events=nullptr;
        U words[kntwr_collide::WordCount]{},source[kntwr_collide::SourceWordCount]{};
        kntwr_collide::Sample(words); kntwr_collide::SampleSource(source);
        Require(words[kntwr_collide::SolverTicks]==1 && words[kntwr_collide::NativeQueries]==0 &&
            words[kntwr_collide::FallbackTicks]==0,"high serials never pass through truncated native query");
        Require(source[kntwr_collide::Source]==(mode==1 || mode==5?kntwr_collide::SourceOwned:kntwr_collide::SourceNativeAudit),
            "missing/stale/retired owned input uses the real native-chain audit");
        Require(source[kntwr_collide::OwnedRefusals]==((mode==2 || mode==3)?1u:0u),
            "owned refusal telemetry distinguishes the successful audit fallback");
        Require(words[kntwr_collide::DiagnosticReason] == 0,
            "successful final audit attempt clears any refused owned attempt diagnostic");
        Require(actual.calls.size()==reference.calls.size(),"both colliding low16 identities generate contacts");
        for (U i=0;i<actual.calls.size();++i) {
            const Event& a=actual.calls[i]; const Event& b=reference.calls[i];
            Require((a.receiver==65537?2:a.receiver)==b.receiver &&
                (a.argument==65537?2:a.argument)==b.argument &&
                a.receiverState==b.receiverState && a.argumentState==b.argumentState &&
                a.receiverDone==b.receiverDone && a.argumentDone==b.argumentDone,
                "full serial identity preserves exact callback order/state without alias loss");
        }
        const auto referenceOrder=reference.Order();
        for (U i=0;i<3;++i) {
            Require(memcmp(actual.records[i].bytes+0x70,reference.records[i].bytes+0x70,0x1c)==0 &&
                Get<B>(actual.records[i].bytes,0x40)==Get<B>(reference.records[i].bytes,0x40),
                "high-serial arithmetic and processed bytes equal the identity-normalized reference");
            Require(actual.worklist[i]==actual.registry[referenceOrder[i]],
                "high-serial rebuild is a true primary-slot worklist, not truncated serial slots");
        }
        if (mode==3) {
            U memberships=0;
            for (const Record& record:actual.records) memberships+=Get<U>(record.bytes,0xac);
            auto limited=capacity; limited.memberships=memberships-1;
            Require(kntwr_collide::Activate(actual.manager.data(),limited),
                "stale high-serial fixture reactivates with a one-short membership budget");
            Require(kntwr_collide::Stage(actual.manager.data())==0xffffffffu,
                "failed final high-serial audit attempt refuses without a stock retry");
            kntwr_collide::Sample(words);
            Require(words[kntwr_collide::DiagnosticReason]==kntwr_collide::CapacityTotalMemberships &&
                words[kntwr_collide::DiagnosticNode]==memberships &&
                words[kntwr_collide::DiagnosticType]==limited.memberships &&
                words[kntwr_collide::DiagnosticRecord]==2 &&
                words[kntwr_collide::DiagnosticVtable]==0xffffffffu,
                "final audit membership receipt replaces the first owned-membership refusal");
            Require(words[kntwr_collide::DiagnosticPayload]==(kntwr_collide::RefusalFullIdentity |
                kntwr_collide::RefusalNativeRequested | kntwr_collide::RefusalAuditRetried) &&
                words[kntwr_collide::DiagnosticId]==kntwr_collide::CapacityFallbacks &&
                words[kntwr_collide::DiagnosticCell]==kntwr_collide::SourceNativeAudit &&
                words[kntwr_collide::DiagnosticExpectedRecord]==0,
                "final attempt retains audit retry flags but no owned flag or stale node issue");
        }
        kntwr_collide::Stop(); gView=nullptr; ++cases;
    }
    // Producer opcodes are exercised independently by the exclusion identity
    // oracle. Here the real query consumer must distinguish that schema's NONE
    // from an intentional exclusion of the first serial formerly used as NONE.
    for (bool exclude65536:{false,true}) for (bool owned:{false,true}) {
        currentCase="physical serial65536 contact distinguishes full NONE from real exclusion";
        Fixture actual(spec);
        Put(actual.records[2].bytes,0x2c,U(65536));
        for (Node& node:actual.nodes[2]) node.serial=65536;
        for (Record& record:actual.records) Put(record.bytes,0x3c,U(0xffffffffu));
        Put(actual.records[0].bytes,0x3c,U(exclude65536?65536:0xffffffffu));
        Put(actual.manager.data(),0x1f0,U(65537));
        OwnedView view; BuildView(actual,spec.tick,view);
        gView=&view.view;
        auto binding=Binding(0);
        if (owned) binding.read_grid=&ReadView;
        Require(kntwr_collide::Start(binding) &&
            kntwr_collide::Activate(actual.manager.data(),capacity),
            "serial65536 exclusion consumer activates actual scene");
        events=&actual.calls; ResetFp();
        Require(kntwr_collide::Stage(actual.manager.data())==0,
            "serial65536 exclusion consumer completes real contacts");
        events=nullptr;
        U pairs=0;
        for (const Event& event:actual.calls) {
            const U lo=(std::min)(event.receiver,event.argument);
            const U hi=(std::max)(event.receiver,event.argument);
            const U bit=lo==0 && hi==1?1u:lo==0 && hi==65536?2u:
                lo==1 && hi==65536?4u:0u;
            Require(bit && !(pairs&bit),"full exclusion consumer emits each actual pair once");
            pairs|=bit;
        }
        Require(pairs==(exclude65536?5u:7u),
            "NONE permits serial65536 contact; a real exclusion suppresses only its pair");
        U words[kntwr_collide::WordCount]{};
        kntwr_collide::Sample(words);
        Require(words[kntwr_collide::NativeQueries]==0 && words[kntwr_collide::FallbackTicks]==0,
            "physical exclusion result comes from full-ID consumer, never truncated query");
        kntwr_collide::Stop(); gView=nullptr; ++cases;
    }
    currentCase="high-serial arena absence refuses before any native query or write";
    Fixture unowned(spec); Put(unowned.manager.data(),0x1f0,U(65538));
    const auto before=unowned.worklist;
    Require(kntwr_collide::Start(Binding(0)),"empty high-serial binding starts");
    forbiddenStageCalls=0;
    Require(kntwr_collide::GuardedStage(unowned.manager.data(),Fn(&ForbiddenStage),
        A(At(0x81a790)),A(At(0xff7ef0)))==0xffffffffu && forbiddenStageCalls==0 &&
        unowned.worklist==before && Get<B>(unowned.manager.data(),0x268)==1,
        "no-arena high-serial refusal is explicit and preserves the uncommitted worklist");
    U refusal[kntwr_collide::WordCount]{}; kntwr_collide::Sample(refusal);
    Require(refusal[kntwr_collide::DiagnosticReason]==kntwr_collide::StagePrewriteRefusal &&
        refusal[kntwr_collide::DiagnosticNode]==0 && refusal[kntwr_collide::DiagnosticType]==0 &&
        refusal[kntwr_collide::DiagnosticRecord]==0xffffffffu &&
        refusal[kntwr_collide::DiagnosticVtable]==0xffffffffu &&
        refusal[kntwr_collide::DiagnosticPayload]==(kntwr_collide::RefusalFullIdentity |
            kntwr_collide::RefusalNativeRequested) &&
        refusal[kntwr_collide::DiagnosticId]==kntwr_collide::ArenaFallbacks &&
        refusal[kntwr_collide::DiagnosticCell]==kntwr_collide::SourceNativeAudit,
        "no-arena refusal records full-identity native request without inventing a capacity reason");
    kntwr_collide::Stop(); ++cases;
}
// Contact storage is seeded from the ACTIVATION primary bound. These real eight-record
// clusters exceed that seed even when activation has no spare primary/record slots.
static bool denyContactAllocation;
static U contactAllocationCalls, contactAllocationRequest, initialContactBytes;
static void* initialContactAllocation;
static void* AllocateOracleContacts(U bytes) {
    Require(GetCurrentThreadId() == ownerThread, "contact reservations execute on owner");
    ++contactAllocationCalls; contactAllocationRequest = bytes;
    if (initialContactAllocation) {
        MEMORY_BASIC_INFORMATION info{};
        Require(VirtualQuery(initialContactAllocation, &info, sizeof(info)) == sizeof(info) &&
            info.State == MEM_COMMIT && info.RegionSize >= initialContactBytes,
            "replacement reserves while the complete old contact arena is still live");
    }
    if (denyContactAllocation) return nullptr;
    void* result = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!initialContactAllocation) { initialContactAllocation = result; initialContactBytes = bytes; }
    return result;
}
static void DenseContactGrowthCases() {
    const kntwr_workload::Capacity capacity{640,640,1024,2560,10240};
    const U seed = 2 * capacity.primary, accepted = 80 * 28;
    Spec spec; spec.primaryCount = capacity.primary; spec.input.resize(capacity.primary + 1);
    spec.reverseInsertion = true; spec.expectedContacts = accepted;
    for (U i = 0; i < capacity.primary; ++i) {
        const U group = i / 8;
        Input& in = spec.input[i];
        in.x = -60.0f + float(group % 16) * 8.0f + float(i % 8) * 0.125f;
        in.z = -56.0f + float(group / 16) * 8.0f; in.radius = 0.5f;
        in.flags = 0x21; in.vx = i % 2 ? -1.0f : 2.0f; in.label = 1000 - i;
        spec.order.push_back(capacity.primary - 1 - i);
    }
    // Not registered or inserted during the collision test; used only to probe the
    // unchanged merged-record ceiling after the successful contact-only replacement.
    spec.input.back().active = 0; spec.input.back().inserted = false;
    Require(accepted > seed, "dense demand exceeds twice activation.primary, not just twice live count");
    std::unique_ptr<Fixture> serial[2]; // zero-worker, unplanned owner callbacks, reuse and rebuild
    for (U workers : {0u, 1u, 3u, 8u})
        for (U mode : {U(kntwr_contact::ModeOff), U(kntwr_contact::ModeWorkers)})
            for (B rebuild : {B(0), B(1)}) {
                currentCase = "measured dense contacts refuse, retain, grow exactly and retry";
                if (workers) StartPool(workers);
                auto bind = Binding(workers); bind.contact_mode = mode;
                bind.allocate_contacts = &AllocateOracleContacts;
                denyContactAllocation = false; contactAllocationCalls = contactAllocationRequest = initialContactBytes = 0;
                initialContactAllocation = nullptr;
                Require(kntwr_collide::Start(bind), "dense growth binding starts");
                spec.rebuild = rebuild;
                Fixture expected(spec);
                auto fixture = std::make_unique<Fixture>(spec);
                Fixture& actual = *fixture;
                // Only the manager's NEXT serial selects full-identity refusal semantics.
                // Physical record/node serials stay native-comparable indices.
                Put(actual.manager.data(), 0x1f0, U(65538));
                Require(kntwr_collide::Activate(actual.manager.data(), capacity), "exact live primary/record bounds activate");
                const U bytes = kntwr_collide::StorageBytes();
                Require(bytes == kntwr_collide::EstimateActivationBytes(capacity) &&
                    contactAllocationCalls == 1 && initialContactAllocation && initialContactBytes,
                    "initial seed uses the binding allocator and exact activation estimate");
                Execute(expected, true);
                Require(expected.calls.size() == accepted, "untouched native acceptance produces all 2240 dense contacts");
                const auto managerBefore = actual.manager;
                const auto workBefore = actual.worklist, registryBefore = actual.registry;
                const auto recordsBefore = actual.records;
                const auto cellsBefore = actual.cells;
                const auto avoidBefore = actual.avoidBits;
                auto untouched = [&]() {
                    Require(actual.manager == managerBefore && actual.worklist == workBefore &&
                        actual.registry == registryBefore && actual.cells == cellsBefore && actual.avoidBits == avoidBefore,
                        "refusal/growth preserves complete manager, rebuild flag, worklist, grid and avoidance bits");
                    Require(!std::memcmp(actual.records.data(), recordsBefore.data(), recordsBefore.size() * sizeof(Record)),
                        "refusal/growth preserves every byte of every physical record");
                    Require(actual.calls.empty(), "refusal/growth publishes no callbacks");
                };
                events = &actual.calls; ResetFp();
                Require(kntwr_collide::Stage(actual.manager.data()) == 0xffffffffu,
                    "full-identity contact overflow refuses instead of executing the stock stage");
                events = nullptr;
                untouched();
                U words[kntwr_collide::WordCount]; kntwr_collide::Sample(words);
                Require(words[kntwr_collide::DiagnosticReason] == kntwr_collide::CapacityContactPackets &&
                    words[kntwr_collide::DiagnosticNode] == accepted && words[kntwr_collide::DiagnosticType] == seed &&
                    words[kntwr_collide::DiagnosticRecord] == 0xffffffffu &&
                    words[kntwr_collide::DiagnosticVtable] == 0xffffffffu,
                    "count-only acceptance reports exact stage-global demand, not the first overflowing packet");
                Require(words[kntwr_collide::CapacityFallbacks] == 1 && words[kntwr_collide::SolverTicks] == 0 &&
                    words[kntwr_collide::Contacts] == 0 && words[kntwr_collide::Callbacks] == 0 &&
                    words[kntwr_collide::NativeQueries] == 0 && words[kntwr_collide::Faults] == 0 &&
                    words[kntwr_collide::OwnerContinuations] == 0,
                    "count-only refusal precedes numeric Apply, native queries and owner continuation");
                U rows = 0, predicted = 0;
                const auto* oldPlans = kntwr_collide::ContactPlans(rows, predicted);
                Require(rows == 0 && predicted == 0, "refused stage predicts and consumes no partial plans");
                const U growthBytes = kntwr_collide::EstimateContactGrowthBytes(accepted);
                Require(growthBytes != 0xffffffffu && growthBytes > initialContactBytes &&
                    kntwr_collide::StorageBytes() == bytes && contactAllocationCalls == 1,
                    "growth estimate is allocation-free and budgets the full replacement alongside the old arena");
                Require(kntwr_collide::EstimateContactGrowthBytes(seed) == 0xffffffffu &&
                    kntwr_collide::EstimateContactGrowthBytes(capacity.pairs + 1) == 0xffffffffu &&
                    !kntwr_collide::GrowContactStorage(actual.manager.data(), capacity.pairs + 1) &&
                    contactAllocationCalls == 1, "non-growth and over-pair-cap demand are invalid without allocation");
                const std::vector<B> contactBefore(static_cast<B*>(initialContactAllocation),
                    static_cast<B*>(initialContactAllocation) + initialContactBytes);
                denyContactAllocation = true;
                Require(!kntwr_collide::GrowContactStorage(actual.manager.data(), accepted) &&
                    contactAllocationCalls == 2 && contactAllocationRequest == growthBytes,
                    "replacement budget denial fails through the actual contact allocator");
                Require(kntwr_collide::StorageBytes() == bytes &&
                    !std::memcmp(initialContactAllocation, contactBefore.data(), initialContactBytes) &&
                    kntwr_collide::ContactPlans(rows, predicted) == oldPlans && rows == 0 && predicted == 0,
                    "allocation failure retains old reservation bytes and optional plan pointer atomically");
                untouched();
                denyContactAllocation = false;
                Require(kntwr_collide::GrowContactStorage(actual.manager.data(), accepted) &&
                    contactAllocationCalls == 3 && contactAllocationRequest == growthBytes,
                    "owner grows all contact arrays to the exact measured accepted count");
                Require(kntwr_collide::StorageBytes() == bytes - initialContactBytes + growthBytes &&
                    kntwr_collide::EstimateContactGrowthBytes(accepted) == 0xffffffffu,
                    "growth replaces only contact bytes and commits exactly the requested contact bound");
                untouched();
                events = &actual.calls; ResetFp();
                Require(kntwr_collide::Stage(actual.manager.data()) == 0, "one retry completes the untouched dense stage");
                events = nullptr;
                Compare(expected, actual, spec, false);
                kntwr_collide::Sample(words);
                Require(words[kntwr_collide::Calls] == 2 && words[kntwr_collide::CapacityFallbacks] == 1 &&
                    words[kntwr_collide::SolverTicks] == 1 && words[kntwr_collide::Contacts] == accepted &&
                    words[kntwr_collide::Callbacks] == accepted && words[kntwr_collide::NativeQueries] == 0 &&
                    words[kntwr_collide::Faults] == 0 && words[kntwr_collide::DiagnosticReason] == 0 &&
                    contactAllocationCalls == 3,
                    "single retry applies and calls every accepted contact once without further allocation");
                Require(words[kntwr_collide::WorkerChunks] + words[kntwr_collide::InlineChunks] > 0 &&
                    (workers || words[kntwr_collide::WorkerChunks] == 0),
                    "owner and pool variants execute production chunks without assuming OS claim order");
                const auto* plans = kntwr_collide::ContactPlans(rows, predicted);
                if (mode) {
                    Require(plans && rows == accepted && predicted == rows && rows > seed,
                        "all grown plan rows, including the old-capacity tail, are initialized exactly once");
                    U contact[kntwr_contact::WordCount]; kntwr_contact::Sample(contact);
                    Require(contact[kntwr_contact::Stages] == 1 && contact[kntwr_contact::Contacts] == accepted &&
                        contact[kntwr_contact::OwnerForeignClass] == accepted &&
                        contact[kntwr_contact::OwnerCallbacks] == accepted &&
                        contact[kntwr_contact::IdentityRefusals] == 0,
                        "every initialized grown foreign plan is consumed once through its recording callback");
                    kntwr_contact::Stage stage; ResetFp();
                    Require(kntwr_contact::BeginStage(stage, actual.model.data()), "dense serial plan reference admits");
                    for (U n = 0; n < rows; ++n) {
                        const Event& e = actual.calls[n];
                        kntwr_contact::Plan p;
                        kntwr_contact::Predict(stage, p, actual.records[e.argument].bytes, actual.records[e.receiver].bytes);
                        Require(plans[n].kind == kntwr_contact::KindForeign &&
                            !std::memcmp(&p, &plans[n], sizeof(p)),
                            "each plan row in callback order equals its serial prediction, including beyond the old bound");
                    }
                } else Require(!plans && !rows && !predicted, "unbound contact mode reserves and consumes no plans");
                // Contact-only growth must not silently widen either independent record limit.
                const auto managerAfter = actual.manager;
                const auto recordsAfter = actual.records;
                const auto workAfter = actual.worklist;
                auto unchangedBounds = [&](U reason) {
                    events = &actual.calls; ResetFp();
                    const size_t calls = actual.calls.size();
                    const auto managerProbe = actual.manager;
                    Require(kntwr_collide::Stage(actual.manager.data()) == 0xffffffffu,
                        "contact growth leaves record overflow a terminal prewrite refusal");
                    events = nullptr; kntwr_collide::Sample(words);
                    Require(words[kntwr_collide::DiagnosticReason] == reason &&
                        words[kntwr_collide::DiagnosticNode] == capacity.primary + 1 &&
                        words[kntwr_collide::DiagnosticType] == capacity.primary &&
                        actual.calls.size() == calls && actual.manager == managerProbe && actual.worklist == workAfter &&
                        !std::memcmp(actual.records.data(), recordsAfter.data(), recordsAfter.size() * sizeof(Record)) &&
                        kntwr_collide::StorageBytes() == bytes - initialContactBytes + growthBytes,
                        "primary/merged record limits and all live outputs remain unchanged by contact growth");
                };
                Put(actual.manager.data(), 0x24c, capacity.primary + 1);
                unchangedBounds(kntwr_collide::CapacityPrimaryRecords);
                actual.manager = managerAfter;
                U extra = A(actual.records.back().bytes);
                Put(actual.manager.data(), 0x278, U(1)); Put(actual.manager.data(), 0x27c, A(&extra));
                unchangedBounds(kntwr_collide::CapacityMergedRecords);
                actual.manager = managerAfter;
                if (!serial[rebuild]) serial[rebuild] = std::move(fixture);
                else CompareExact(*serial[rebuild], actual, "dense numeric state, worklist and every callback match serial order");
                kntwr_collide::Stop();
                initialContactAllocation = nullptr;
                if (workers) Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "real pool drains after dense growth");
                ++cases;
            }
}
template<class T> static uint64_t Mix(uint64_t h, const std::vector<T>& v) {
    const B* p = reinterpret_cast<const B*>(v.data());
    for (size_t i = 0; i < v.size() * sizeof(T); ++i) h = (h ^ p[i]) * 1099511628211ull;
    return h;
}
static uint64_t Hash(const OwnedView& v) {
    uint64_t h = 1469598103934665603ull;
    h = Mix(h, v.record); h = Mix(h, v.serial); h = Mix(h, v.incarnation); h = Mix(h, v.team);
    h = Mix(h, v.flags); h = Mix(h, v.active); h = Mix(h, v.left); h = Mix(h, v.right);
    h = Mix(h, v.top); h = Mix(h, v.bottom); h = Mix(h, v.inserted); h = Mix(h, v.nodeType);
    h = Mix(h, v.cellIds); h = Mix(h, v.offsets); h = Mix(h, v.occupants); h = Mix(h, v.cellDense);
    h = Mix(h, v.x); h = Mix(h, v.z); h = Mix(h, v.y); h = Mix(h, v.extent); h = Mix(h, v.radius);
    const B* g = reinterpret_cast<const B*>(&v.view);
    for (size_t i = 0; i < sizeof(v.view); ++i) h = (h ^ g[i]) * 1099511628211ull;
    return h;
}
struct OwnedCase {
    const char* name;
    Spec spec;
    std::function<void(Fixture&)> prepare;   // legitimate world setup, before the view is published
    std::function<void(Fixture&)> mutate;    // live change AFTER publication (applied to every engine)
    std::function<void(OwnedView&)> corrupt; // damage to the publication itself
    bool nullView = false, refuse = false;
    bool loose = false;      // high serials: compare by serial->record mapping, not event-as-index
    bool skipCounts = false; // mutated worlds no longer match the spec-derived counter expectations
};
struct Sampled {
    U before[kntwr_collide::WordCount], after[kntwr_collide::WordCount];
    U sourceBefore[kntwr_collide::SourceWordCount], sourceAfter[kntwr_collide::SourceWordCount];
};
static void ExecuteSampled(Fixture& f, Sampled& s) {
    ActivateFixture(f);
    kntwr_collide::Sample(s.before); kntwr_collide::SampleSource(s.sourceBefore);
    Execute(f, false);
    kntwr_collide::Sample(s.after); kntwr_collide::SampleSource(s.sourceAfter);
}
static void CompareExact(const Fixture& a, const Fixture& b, const char* what) {
    Require(a.calls.size() == b.calls.size(), what);
    for (size_t i = 0; i < a.calls.size(); ++i) {
        const Event& x = a.calls[i]; const Event& y = b.calls[i];
        Require(x.receiver == y.receiver && x.argument == y.argument && x.receiverState == y.receiverState &&
            x.argumentState == y.argumentState && x.receiverDone == y.receiverDone && x.argumentDone == y.argumentDone, what);
    }
    Require(a.records.size() == b.records.size(), what);
    for (size_t i = 0; i < a.records.size(); ++i)
        Require(!std::memcmp(a.records[i].bytes + 0x30, b.records[i].bytes + 0x30, 0x78) &&
            Get<U>(a.records[i].bytes, 0x13c) == Get<U>(b.records[i].bytes, 0x13c), what);
    Require(a.Order() == b.Order() && Get<U>(a.manager.data(), 0x260) == Get<U>(b.manager.data(), 0x260) &&
        Get<B>(a.manager.data(), 0x268) == Get<B>(b.manager.data(), 0x268), what);
}
static U IndexOf(const Fixture& f, U serial) {
    for (U i = 0; i < f.records.size(); ++i) if (Get<U>(f.records[i].bytes, 0x2c) == serial) return i;
    Fail("event serial %u has no fixture record", serial);
}
static std::vector<Pair> PairsByRecord(const Fixture& f) {
    std::vector<Pair> result;
    for (const Event& e : f.calls) {
        const U a = IndexOf(f, e.receiver), b = IndexOf(f, e.argument);
        result.push_back({std::min(a, b), std::max(a, b)});
    }
    std::sort(result.begin(), result.end());
    Require(std::adjacent_find(result.begin(), result.end()) == result.end(), "each unordered pair is applied once");
    return result;
}
static void CompareLoose(const Fixture& ref, const Fixture& own) {
    Require(PairsByRecord(ref) == PairsByRecord(own), "high-serial owned pair set equals the original image");
    for (U i = 0; i < ref.records.size(); ++i) {
        const B* a = ref.records[i].bytes; const B* b = own.records[i].bytes;
        Require(Get<B>(a, 0x40) == Get<B>(b, 0x40), "processed byte");
        Require(Get<U>(a, 0x80) == Get<U>(b, 0x80) && Get<U>(a, 0x84) == Get<U>(b, 0x84) &&
            Get<U>(a, 0x88) == Get<U>(b, 0x88) && Get<U>(a, 0x13c) == Get<U>(b, 0x13c),
            "high-serial velocity, label and callback witness state");
    }
}
static Spec Three(bool reverse) {
    Spec s; s.input.resize(3); s.reverseInsertion = reverse;
    for (Input& in : s.input) { in.radius = 0.5f; in.z = 2.0f; }
    s.input[0].x = 1.5f; s.input[1].x = 1.875f; s.input[2].x = 2.375f;
    return s;
}
static Spec SecondaryWorld() {
    Spec s; s.input.resize(5); s.primaryCount = 4; s.reverseInsertion = true; s.secondaryRegistry = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = i == 4 ? 2.25f : 1.5f + float(i / 2) * 16.0f + float(i % 2) * 0.375f;
        s.input[i].z = 2.0f; s.input[i].radius = 0.5f; s.input[i].flags = 0x21;
        s.input[i].vx = i % 2 ? -1.0f : 2.0f; s.input[i].label = 20 - i;
    }
    s.input[4].weight = 1; s.expectedContacts = 4;
    return s;
}
static std::array<float, 256> ownedScalesA, ownedScalesB;
static std::array<U, 7> ownedShapeA, ownedShapeB;
static std::vector<OwnedCase> OwnedSpecs() {
    std::vector<OwnedCase> v;
    auto add = [&v](const char* name, Spec s) -> OwnedCase& { v.push_back(OwnedCase{name, std::move(s)}); return v.back(); };
    Spec s = Two(); s.expectedContacts = 1; add("owned same team overlap", s);
    s.reverseInsertion = true; add("owned reverse insertion", s);
    s = Two(); s.order = {1, 0}; add("owned reverse worklist", s);
    s = Two(); s.input[0].team = 0; s.input[0].flags = s.input[1].flags = 5; s.expectedContacts = 1;
    add("owned null team bit four path", s);
    s = Two(); s.input[0].flags = s.input[1].flags = 2; s.input[1].team = 2; s.input[0].bump = 1; s.input[1].x = 2.125f;
    add("owned different team bump", s);
    for (U weight = 0; weight < 3; ++weight) for (U toward = 0; toward < 3; ++toward) {
        s = Two(); s.input[0].flags = s.input[1].flags = 0x21; s.input[1].weight = B(weight);
        s.input[0].mass = 2; s.input[0].inverse = 0.5f; s.input[1].mass = 3; s.input[1].inverse = 1.0f / 3.0f;
        s.input[0].vx = toward == 0 ? 4.0f : -2.0f; s.input[1].vx = toward == 1 ? -5.0f : 2.0f;
        s.input[0].vz = 0.5f; s.input[1].vz = -0.25f;
        add("owned live velocity exchange and unsigned labels", s);
    }
    for (U i = 0; i < 256; ++i) {
        ownedScalesA[i] = 0.125f + float(i % 17) / 16.0f; ownedScalesB[i] = 0.25f + float((255 - i) % 13) / 16.0f;
    }
    ownedShapeA[6] = A(ownedScalesA.data()); ownedShapeB[6] = A(ownedScalesB.data());
    for (U mask = 1; mask < 4; ++mask) for (U heading : {0u, 255u, 32768u, 65535u}) {
        s = Two(); s.input[0].shape = mask & 1 ? A(ownedShapeA.data()) : 0; s.input[1].shape = mask & 2 ? A(ownedShapeB.data()) : 0;
        s.input[0].heading = uint16_t(heading); s.input[1].heading = uint16_t(65535 - heading); s.expectedShapedPairs = 1;
        add("owned oriented radius leaf on borrowed neighbors", s);
    }
    // Absence: inserted==0 slots have node_type 0 and appear in no cell; records may also be inactive.
    s = Two(); s.input[1].inserted = false; s.expectedContacts = 0; add("owned absent neighbor", s);
    s = Two(); s.input[0].inserted = false; s.expectedContacts = 0; add("owned absent querying record", s);
    add("owned absent query never reads unspecified borrowed bounds",s).corrupt = [](OwnedView& w) {
        w.left[0]=w.right[0]=w.top[0]=w.bottom[0]=0xffffffffu;
    };
    s = Three(false); s.input[1].inserted = false; add("owned absent middle record", s);
    s = Three(true); s.input[1].active = 0; add("owned inactive middle record", s);
    s = Three(false); for (Input& in : s.input) in.inserted = false; add("owned every record absent", s);
    // Controlled multi-callback order and final-state callbacks.
    s = Spec{}; s.input.resize(8); s.expectedContacts = 4;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = float(i / 2) * 12.0f + float(i % 2) * 0.75f; s.input[i].flags = 0x21;
        s.input[i].vx = i % 2 ? -1.0f : 2.0f; s.input[i].label = 20 - i;
    }
    add("owned controlled multi-callback order and state", s);
    s = Spec{}; s.input.resize(3); s.reverseInsertion = true; s.expectedContacts = 2;
    s.expectFinalObservation = true; s.expectFinalOwnerObservation = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = 1.5f + float(i) * 0.75f; s.input[i].z = 2.0f; s.input[i].radius = 0.5f;
        s.input[i].flags = 0x21; s.input[i].label = i == 2 ? 9 : i + 1;
    }
    s.input[0].vx = 4.0f;
    add("owned final callback owner state keeps ordered label propagation", s);
    // Once-only orientation: every worklist permutation, initial processed mask and insertion order.
    for (bool reverse : {false, true}) {
        std::array<U, 3> perm{0, 1, 2};
        do {
            for (U mask = 0; mask < 8; ++mask) {
                s = Three(reverse); s.order.assign(perm.begin(), perm.end());
                for (U i = 0; i < 3; ++i) s.input[i].processed = B((mask >> i) & 1);
                add("owned once-only orientation over permutations and processed masks", s);
            }
        } while (std::next_permutation(perm.begin(), perm.end()));
    }
    for (bool reverse : {false, true}) {
        s = Spec{}; s.input.resize(192); s.reverseInsertion = reverse; s.checkCellCoverage = true;
        for (U i = 0; i < s.input.size(); ++i) {
            s.input[i].x = float(i % 16) * 0.3f; s.input[i].z = float(i / 16) * 0.35f;
            s.input[i].radius = 0.8f + float(i % 3) * 0.1f; s.input[i].mass = float(1 + i % 4);
            s.input[i].inverse = 1.0f / s.input[i].mass; s.input[i].label = i + 1;
        }
        add("owned dense multicell enumeration, dedup and callback order", s);
    }
    // Rebuild: BFS ranks consume every first-seen borrowed neighbor, including rejected ones.
    s = Spec{}; s.input.resize(12); s.controlled = false; s.breadthFirst = true;
    for (U i = 0; i < s.input.size(); ++i) {
        s.input[i].x = float(i / 4) * 16.0f + float(i % 4) * 0.8f; s.input[i].radius = 0.25f;
        s.order.push_back(U(s.input.size()) - 1 - i);
    }
    s.expectedContacts = 0; s.rebuild = 1; add("owned requested rebuild includes rejected neighbors", s);
    s.rebuild = 0; s.tick = 100; add("owned modulo 100 rebuild visibility BFS", s);
    s.rebuild = 1; s.tick = 101; s.expectedContacts = 0xffffffffu; for (Input& in : s.input) in.radius = 1.0f;
    add("owned contact cluster rebuild", s);
    // Secondary registry slots append after primary slots (and after a null primary hole).
    add("owned secondary-registered destination slot", SecondaryWorld());
    add("owned secondary slot after null primary hole", SecondaryWorld()).prepare = [](Fixture& f) {
        f.registry.push_back(0);
        Put(f.manager.data(), 0x24c, U(f.registry.size())); Put(f.manager.data(), 0x250, A(f.registry.data()));
    };
    for (B rebuild : {B(0), B(1)}) {
        OwnedCase& c = add("owned high-serial secondary record", SecondaryWorld());
        c.spec.rebuild = rebuild; c.loose = true; c.skipCounts = true; // serial 0x12345 is not a record index
        c.prepare = [](Fixture& f) {
            const U serial = 0x12345;
            Put(f.records[4].bytes, 0x2c, serial);
            for (Node& node : f.nodes[4]) node.serial = serial;
        };
    }
    // Eligibility and numerics are captured live: changes after publication must not be frozen.
    auto live = [&add](const char* name, std::function<void(Fixture&)> mutate) {
        OwnedCase& c = add(name, Three(true)); c.mutate = std::move(mutate); c.skipCounts = true;
        c.spec.expectedContacts = 0xffffffffu;
    };
    live("owned live inactive record is not frozen", [](Fixture& f) { Put(f.records[1].bytes, 0x30, B(0)); });
    live("owned live cleared flags are not frozen", [](Fixture& f) { Put(f.records[2].bytes, 0x38, U(0)); });
    live("owned live processed byte is not frozen", [](Fixture& f) { Put(f.records[0].bytes, 0x40, B(1)); });
    live("owned live team change is not frozen", [](Fixture& f) {
        Put(f.records[0].bytes, 0x38, U(3)); Put(f.records[1].bytes, 0x38, U(3)); Put(f.records[1].bytes, 0x44, U(2));
    });
    live("owned live exclusion is not frozen", [](Fixture& f) { Put(f.records[0].bytes, 0x3c, U(1)); });
    live("owned live mass velocity and label are not frozen", [](Fixture& f) {
        for (Record& r : f.records) Put(r.bytes, 0x38, U(0x21));
        Put(f.records[0].bytes, 0x68, 2.0f); Put(f.records[0].bytes, 0x6c, 0.5f);
        Put(f.records[0].bytes, 0x80, 4.0f); Put(f.records[0].bytes, 0x88, U(9));
    });
    // A publication from an earlier (or later) tick is accepted while every record still matches.
    add("owned accepts publication tick gap", Three(false)).corrupt = [](OwnedView& w) { w.view.tick = 0; };
    add("owned accepts later publication tick", Three(true)).corrupt = [](OwnedView& w) { w.view.tick = 1000; };
    // Refusals: stale or missing publications run the untouched original before any write.
    auto refuse = [&add](const char* name) -> OwnedCase& {
        OwnedCase& c = add(name, Three(false)); c.refuse = true; c.spec.expectedContacts = 0xffffffffu; return c;
    };
    refuse("owned missing view refuses").nullView = true;
    refuse("owned changed live serial refuses").mutate = [](Fixture& f) { Put(f.records[1].bytes, 0x2c, U(77)); };
    refuse("owned changed inserted count refuses").mutate = [](Fixture& f) { Put(f.records[2].bytes, 0xac, U(0)); };
    refuse("owned moved record geometry refuses").mutate = [](Fixture& f) { Put(f.records[1].bytes, 0x48, 10.875f); };
    refuse("owned swapped registry slots refuse").mutate = [](Fixture& f) { std::swap(f.registry[0], f.registry[1]); };
    refuse("owned changed grid origin refuses").mutate = [](Fixture& f) { Put(f.grid.data(), 0x10, U(17)); };
    refuse("owned changed grid maximum refuses").mutate = [](Fixture& f) { Put(f.grid.data(), 0x14, U(30)); };
    refuse("owned changed row shift refuses").mutate = [](Fixture& f) { Put(f.grid.data(), 8, U(6)); };
    refuse("owned changed own-node header refuses").mutate = [](Fixture& f) { f.nodes[1][0].type = 16; };
    refuse("owned changed live x bits refuse").mutate = [](Fixture& f) { Put(f.records[1].bytes, 0x48, std::nextafter(1.875f, 2.0f)); };
    refuse("owned changed live y bits refuse").mutate = [](Fixture& f) { Put(f.records[0].bytes, 0x4c, 0.25f); };
    refuse("owned changed live z bits refuse").mutate = [](Fixture& f) { Put(f.records[2].bytes, 0x50, std::nextafter(2.0f, 3.0f)); };
    refuse("owned changed live extent bits refuse").mutate = [](Fixture& f) { Put(f.records[2].bytes, 0x54, 0.0f); };
    refuse("owned changed live radius bits refuse").mutate = [](Fixture& f) { Put(f.records[1].bytes, 0x58, std::nextafter(0.5f, 1.0f)); };
    {
        OwnedCase& c = add("owned changed secondary registry count refuses", SecondaryWorld());
        c.refuse = true; c.spec.expectedContacts = 0xffffffffu;
        c.mutate = [](Fixture& f) { Put(f.manager.data(), 0x278, U(0)); };
    }
    refuse("owned published node type refuses").corrupt = [](OwnedView& w) { w.nodeType[1] = 0; };
    refuse("owned published bounds refuse").corrupt = [](OwnedView& w) { ++w.left[2]; };
    refuse("owned published inclusive right bound refuses").corrupt = [](OwnedView& w) { ++w.right[2]; };
    refuse("owned published inclusive bottom bound refuses").corrupt = [](OwnedView& w) { ++w.bottom[2]; };
    refuse("owned empty published cell refuses").corrupt = [](OwnedView& w) { w.cellDense[w.cellIds[0]] = 0; };
    refuse("owned out-of-range occupant refuses").corrupt = [](OwnedView& w) { w.occupants[0] = 100; };
    refuse("owned published count mismatch refuses").corrupt = [](OwnedView& w) { ++w.view.count; };
    refuse("owned published memberships mismatch refuses").corrupt = [](OwnedView& w) { ++w.view.memberships; };
    refuse("owned foreign manager publication refuses").corrupt = [](OwnedView& w) { w.view.manager ^= 4; };
    refuse("owned published slot identity refuses").corrupt = [](OwnedView& w) { w.record[1] = w.record[2]; };
    refuse("owned missing node type array refuses").corrupt = [](OwnedView& w) { w.view.node_type = nullptr; };
    refuse("owned missing x geometry refuses").corrupt = [](OwnedView& w) { w.view.x = nullptr; };
    refuse("owned missing y geometry refuses").corrupt = [](OwnedView& w) { w.view.y = nullptr; };
    refuse("owned missing z geometry refuses").corrupt = [](OwnedView& w) { w.view.z = nullptr; };
    refuse("owned missing extent geometry refuses").corrupt = [](OwnedView& w) { w.view.extent = nullptr; };
    refuse("owned missing radius geometry refuses").corrupt = [](OwnedView& w) { w.view.radius = nullptr; };
    refuse("owned undersized published cell array refuses").corrupt = [](OwnedView& w) { w.view.cell_count = 1; };
    refuse("owned changed published scale refuses").corrupt = [](OwnedView& w) { w.view.inverse_scale = 0.5f; };
    return v;
}
static void OwnedCases(U workers) {
    std::vector<OwnedCase> worlds = OwnedSpecs();
    const size_t n = worlds.size();
    std::vector<std::unique_ptr<Fixture>> audited(n);
    std::vector<Sampled> auditedSample(n);
    U accepted = 0, refused = 0;
    // Phase 1: native-audit solver (no read_grid) is the same-world baseline.
    kntwr_collide::Stop(); Require(kntwr_collide::Start(Binding(workers)), "native-audit solver starts");
    for (size_t k = 0; k < n; ++k) {
        const OwnedCase& c = worlds[k]; currentCase = c.name;
        if (c.refuse) continue;
        audited[k] = std::make_unique<Fixture>(c.spec);
        if (c.prepare) c.prepare(*audited[k]);
        if (c.mutate) c.mutate(*audited[k]);
        ExecuteSampled(*audited[k], auditedSample[k]);
        const Sampled& m = auditedSample[k];
        Require(m.after[kntwr_collide::SolverTicks] == m.before[kntwr_collide::SolverTicks] + 1 &&
            m.after[kntwr_collide::FallbackTicks] == m.before[kntwr_collide::FallbackTicks], "baseline is a native-audit solver stage");
        Require(m.sourceAfter[kntwr_collide::Source] == kntwr_collide::SourceNativeAudit &&
            m.sourceAfter[kntwr_collide::NativeStages] == m.sourceBefore[kntwr_collide::NativeStages] + 1 &&
            m.sourceAfter[kntwr_collide::OwnedStages] == 0 && m.sourceAfter[kntwr_collide::OwnedRefusals] == 0,
            "native-audit stages report native-audit source telemetry only");
        ++accepted;
    }
    U sourceWords[kntwr_collide::SourceWordCount];
    // Phase 2: owned-view solver on the identical worlds, with the original image as the oracle.
    kntwr_collide::Stop();
    kntwr_collide::Binding owned = Binding(workers); owned.read_grid = &ReadView;
    owned.no_fused_gather=workers==4;
    Require(kntwr_collide::Start(owned), "owned-view solver starts");
    kntwr_collide::SampleSource(sourceWords);
    for (U word : sourceWords) Require(word == 0, "restart resets source telemetry");
    U expectedOwned = 0, expectedRefusals = 0;
    for (size_t k = 0; k < n; ++k) {
        const OwnedCase& c = worlds[k]; currentCase = c.name;
        Fixture ref(c.spec), own(c.spec);
        if (c.prepare) { c.prepare(ref); c.prepare(own); }
        auto view = std::make_unique<OwnedView>();
        BuildView(own, c.spec.tick ? c.spec.tick - 1 : 0, *view);
        if (c.corrupt) c.corrupt(*view);
        if (c.mutate) { c.mutate(ref); c.mutate(own); }
        Execute(ref, true);
        gView = c.nullView ? nullptr : &view->view;
        const uint64_t hash = Hash(*view);
        Sampled s; ExecuteSampled(own, s);
        gView = nullptr;
        Require(Hash(*view) == hash, "the borrowed publication is never mutated");
        Require(s.after[kntwr_collide::Calls] == s.before[kntwr_collide::Calls] + 1, "one routed stage counter");
        Require(s.after[kntwr_collide::Faults] == s.before[kntwr_collide::Faults] &&
            s.after[kntwr_collide::StickyFallbacks] == s.before[kntwr_collide::StickyFallbacks], "owned stage has no faults");
        if (c.refuse) {
            Require(s.after[kntwr_collide::SolverTicks] == s.before[kntwr_collide::SolverTicks], "refused view runs no solver stage");
            Require(s.after[kntwr_collide::FallbackTicks] == s.before[kntwr_collide::FallbackTicks] + 1 &&
                s.after[kntwr_collide::LayoutFallbacks] == s.before[kntwr_collide::LayoutFallbacks] + 1,
                "stale or missing view is a layout refusal to the original stage");
            Require(s.after[kntwr_collide::NativeQueries] == s.before[kntwr_collide::NativeQueries], "refusal is not a native-local query");
            Require(s.sourceAfter[kntwr_collide::Source] == kntwr_collide::SourceNone &&
                s.sourceAfter[kntwr_collide::OwnedRefusals] == s.sourceBefore[kntwr_collide::OwnedRefusals] + 1 &&
                s.sourceAfter[kntwr_collide::OwnedStages] == s.sourceBefore[kntwr_collide::OwnedStages] &&
                s.sourceAfter[kntwr_collide::NativeStages] == 0, "refusal telemetry");
            // Refusal precedes the first write: bit-identical to the untouched original stage.
            CompareExact(ref, own, "refused owned stage equals the untouched original bit-for-bit");
            ++expectedRefusals; ++refused; ++cases;
            continue;
        }
        const Sampled& m = auditedSample[k];
        Require(s.after[kntwr_collide::SolverTicks] == s.before[kntwr_collide::SolverTicks] + 1 &&
            s.after[kntwr_collide::FallbackTicks] == s.before[kntwr_collide::FallbackTicks], "owned view is consumed, not refused");
        Require(s.sourceAfter[kntwr_collide::Source] == kntwr_collide::SourceOwned &&
            s.sourceAfter[kntwr_collide::OwnedStages] == s.sourceBefore[kntwr_collide::OwnedStages] + 1 &&
            s.sourceAfter[kntwr_collide::NativeStages] == 0 &&
            s.sourceAfter[kntwr_collide::OwnedRefusals] == s.sourceBefore[kntwr_collide::OwnedRefusals], "owned source telemetry");
        Require(s.after[kntwr_collide::NativeQueries] == s.before[kntwr_collide::NativeQueries] &&
            s.after[kntwr_collide::UnsupportedCells] == 0, "owned stage never needs native-local handling");
        // No chain audit or CSR binning on the owned path.
        Require(s.after[kntwr_collide::AuditUs] == 0 && s.after[kntwr_collide::AuditThreadUs] == 0 &&
            s.after[kntwr_collide::BinUs] == 0 && s.after[kntwr_collide::BinThreadUs] == 0, "owned stage neither audits nor bins");
        Require(PairSet(audited[k]->calls, "native-audit solver") == PairSet(own.calls, "owned-view solver"),
            "native-audited CSR and owned view select the same pair set");
        CompareExact(*audited[k], own, "owned and native-audit solvers agree bit-for-bit on same-order CSR");
        for (kntwr_collide::Word w : {kntwr_collide::Records, kntwr_collide::Cells, kntwr_collide::Pairs, kntwr_collide::Contacts,
                kntwr_collide::Callbacks, kntwr_collide::Rebuilds, kntwr_collide::Redistributions, kntwr_collide::LabelChanges,
                kntwr_collide::EligibleQueries, kntwr_collide::ShapedPairs})
            Require(s.after[w] - s.before[w] == m.after[w] - m.before[w], "owned and native-audit stage counters agree");
        if (c.loose) CompareLoose(ref, own);
        else {
            Compare(ref, own, c.spec, false);
            if (!c.skipCounts) CheckSolverCounts(own, c.spec, s.before, s.after);
        }
        ++expectedOwned; ++cases;
        // Production-style stable dense-slot CSR built from the published geometry. Occupant order
        // differs from chain order, so callback sequence and float sums are not asserted; the
        // unordered pair set, once-only processing and order-independent state must still agree.
        {
            Fixture dense(c.spec);
            if (c.prepare) c.prepare(dense);
            auto dview = std::make_unique<OwnedView>();
            BuildView(dense, c.spec.tick ? c.spec.tick - 1 : 0, *dview, true);
            if (c.corrupt) c.corrupt(*dview);
            if (c.mutate) c.mutate(dense);
            gView = &dview->view; const uint64_t dhash = Hash(*dview);
            Sampled d; ExecuteSampled(dense, d);
            gView = nullptr;
            Require(Hash(*dview) == dhash, "the dense borrowed publication is never mutated");
            Require(d.after[kntwr_collide::SolverTicks] == d.before[kntwr_collide::SolverTicks] + 1 &&
                d.after[kntwr_collide::FallbackTicks] == d.before[kntwr_collide::FallbackTicks], "dense view is consumed, not refused");
            Require(d.sourceAfter[kntwr_collide::Source] == kntwr_collide::SourceOwned &&
                d.sourceAfter[kntwr_collide::OwnedStages] == d.sourceBefore[kntwr_collide::OwnedStages] + 1 &&
                d.sourceAfter[kntwr_collide::OwnedRefusals] == d.sourceBefore[kntwr_collide::OwnedRefusals], "dense owned source telemetry");
            Require(d.after[kntwr_collide::NativeQueries] == d.before[kntwr_collide::NativeQueries] &&
                d.after[kntwr_collide::AuditUs] == 0 && d.after[kntwr_collide::BinUs] == 0, "dense owned stage neither audits, bins nor queries natively");
            const auto pairs = PairSet(dense.calls, "owned dense CSR");
            Require(pairs == PairSet(audited[k]->calls, "native-audit solver"), "dense-slot CSR and native-audited CSR select the same unordered pair set");
            Require(pairs == PairSet(ref.calls, "original image"), "dense-slot CSR selects the original image's unordered pair set");
            Require(dense.calls.size() == pairs.size() && d.after[kntwr_collide::Contacts] - d.before[kntwr_collide::Contacts] == pairs.size() &&
                d.after[kntwr_collide::Callbacks] - d.before[kntwr_collide::Callbacks] == pairs.size(), "dense order processes each pair exactly once");
            for (kntwr_collide::Word w : {kntwr_collide::Records, kntwr_collide::Cells, kntwr_collide::Pairs, kntwr_collide::Contacts,
                    kntwr_collide::Callbacks, kntwr_collide::Rebuilds, kntwr_collide::EligibleQueries, kntwr_collide::ShapedPairs})
                Require(d.after[w] - d.before[w] == m.after[w] - m.before[w], "dense and native-audit order-independent counters agree");
            for (U i = 0; i < dense.records.size(); ++i)
                Require(Get<B>(dense.records[i].bytes, 0x40) == Get<B>(audited[k]->records[i].bytes, 0x40) &&
                    Get<U>(dense.records[i].bytes, 0x13c) == Get<U>(audited[k]->records[i].bytes, 0x13c),
                    "dense order leaves processed bytes and callback witness counts unchanged");
            std::vector<U> order = dense.Order(), expectedOrder = audited[k]->Order();
            const bool rebuildStage = c.spec.rebuild == 1 || c.spec.tick % 100 == 0;
            if (!rebuildStage) Require(order == expectedOrder, "reuse worklist order is independent of CSR order");
            std::sort(order.begin(), order.end()); std::sort(expectedOrder.begin(), expectedOrder.end());
            Require(order == expectedOrder, "dense rebuild keeps worklist membership");
            if (c.spec.breadthFirst) CheckBfs(dense);
            ++expectedOwned; ++cases;
        }
    }
    kntwr_collide::SampleSource(sourceWords);
    Require(sourceWords[kntwr_collide::OwnedStages] == expectedOwned && sourceWords[kntwr_collide::OwnedRefusals] == expectedRefusals &&
        sourceWords[kntwr_collide::NativeStages] == 0, "cumulative source telemetry");
    Require(2 * accepted == expectedOwned && refused == expectedRefusals, "every accepted case ran in baseline, chain-order and dense-order configurations");
    U effects[kntwr_collide::EffectWordCount]; kntwr_collide::SampleEffects(effects);
    Require(effects[kntwr_collide::FusedGathers]==(owned.no_fused_gather?0u:expectedOwned) &&
        effects[kntwr_collide::UnfusedGathers]==(owned.no_fused_gather?expectedOwned:0u),
        "only successfully consumed borrowed grids count as fused gathers, including opt-out");
    // Workers must be idle across a Stop/Start cycle with no view published yet: untouched fallback.
    currentCase = "owned first stage before any publication";
    kntwr_collide::Stop(); Require(kntwr_collide::Start(owned), "owned solver restarts without a publication");
    kntwr_collide::SampleSource(sourceWords);
    for (U word : sourceWords) Require(word == 0, "restart resets source telemetry again");
    Spec first = Two(); first.expectedContacts = 1;
    Fixture ref(first), own(first); Execute(ref, true); gView = nullptr;
    Sampled s; ExecuteSampled(own, s);
    Require(s.after[kntwr_collide::FallbackTicks] == 1 && s.after[kntwr_collide::SolverTicks] == 0 &&
        s.sourceAfter[kntwr_collide::OwnedRefusals] == 1, "missing first publication falls back untouched");
    CompareExact(ref, own, "missing first publication equals the original stage");
    ++cases;
}
static void CapacityCases(U workers) {
    currentCase = "activation storage includes workload-bounded mandatory audit fallback";
    Spec pair = Two(); Fixture sizing(pair);
    const kntwr_workload::Capacity small{4,4,1024,64,12};
    auto owned = Binding(workers); owned.read_grid = &ReadView;
    Require(kntwr_collide::Start(owned), "bind owned solver without workload storage");
    Require(kntwr_collide::StorageBytes() == 0, "Start reserves no workload address space");
    const U smallEstimate = kntwr_collide::EstimateActivationBytes(small);
    const kntwr_workload::Capacity replayCapacity{48128,74752,1048576,160256,3080192};
    const U replayEstimate = kntwr_collide::EstimateActivationBytes(replayCapacity);
    Require(replayEstimate != 0xffffffffu, "replay-sized owned and fallback audit capacity is representable");
    auto invalid = small; invalid.records = 3;
    Require(kntwr_collide::EstimateActivationBytes(invalid) == 0xffffffffu, "invalid capacity estimate fails closed");
    auto saturated = small; saturated.pairs = 0xffffffffu;
    Require(kntwr_collide::EstimateActivationBytes(saturated) == smallEstimate,
        "saturated candidate count is valid and allocates only the unchanged contact seed");
    Require(kntwr_collide::StorageBytes() == 0, "estimates neither reserve nor retain workload storage");
    Require(kntwr_collide::Activate(sizing.manager.data(),small), "activate small owned workload");
    const U ownedBytes = kntwr_collide::StorageBytes();
    Require(ownedBytes == smallEstimate, "planned and actual owned reservation agree exactly");
    Require(kntwr_collide::Activate(sizing.manager.data(),saturated),
        "activate saturated candidate count without a giant candidate allocation");
    Require(kntwr_collide::StorageBytes() == ownedBytes,
        "saturated candidate count retains the same actual seed allocation");
    for (U contacts : {0x3fffffffu,0x40000000u,0xffffffffu})
        Require(kntwr_collide::EstimateContactGrowthBytes(contacts) == 0xffffffffu,
            "full candidate domain does not admit unrepresentable packet bytes or overflowing contact links");
    Require(kntwr_collide::StorageBytes() == ownedBytes,
        "rejected enormous contact-growth estimates allocate no replacement arena");
    auto larger = small; larger.cells = 1048576;
    Require(kntwr_collide::Activate(sizing.manager.data(),larger), "activate wider borrowed grid");
    Require(kntwr_collide::StorageBytes() > ownedBytes, "owned binding retains native cell audit tables for high-ID fallback");
    larger = small; larger.memberships += 65536;
    Require(kntwr_collide::Activate(sizing.manager.data(),larger), "activate larger cell-order geometry cache");
    Require(kntwr_collide::StorageBytes() > ownedBytes &&
        kntwr_collide::StorageBytes() == kntwr_collide::EstimateActivationBytes(larger),
        "owned memberships reserve both geometry and actual fallback topology");
    larger = small; larger.records += 65536;
    Require(kntwr_collide::EstimateActivationBytes(larger) > ownedBytes,
        "secondary-heavy capacity includes full-width identity audit storage");
    Require(kntwr_collide::Activate(sizing.manager.data(),larger), "activate secondary-heavy owned capacity");
    Require(kntwr_collide::StorageBytes() == kntwr_collide::EstimateActivationBytes(larger),
        "secondary-heavy estimate matches actual allocation");
    const kntwr_workload::Capacity candidateBudget{4096,4096,1024,64,8192};
    larger = candidateBudget; larger.pairs = 65536; // Same contact seed: 8192 in both.
    auto clippedSeed = candidateBudget; clippedSeed.pairs = 4096;
    Require(kntwr_collide::EstimateActivationBytes(clippedSeed) < kntwr_collide::EstimateActivationBytes(candidateBudget),
        "candidate-pair bound clips the initial contact seed below twice primary");
    Require(kntwr_collide::EstimateActivationBytes(larger) == kntwr_collide::EstimateActivationBytes(candidateBudget),
        "candidate capacity allocates no candidate array at all");
    const kntwr_workload::Capacity maximum{131072,131072,1048576,2097152,4194304};
    Require(kntwr_collide::EstimateActivationBytes(maximum) != 0xffffffffu,
        "maximum supported contact capacity remains below the packet-link sentinel");
    auto otherLanes = owned; otherLanes.workers = workers == 8 ? 1 : 8;
    Require(kntwr_collide::Start(otherLanes) && kntwr_collide::Activate(sizing.manager.data(),small),
        "activate another owned lane count");
    Require(kntwr_collide::StorageBytes() >= ownedBytes, "more fallback audit lanes never shrink its reservation");
    Require(kntwr_collide::Start(Binding(workers)) && kntwr_collide::Activate(sizing.manager.data(),small),
        "activate native audit separately");
    const U auditBytes = kntwr_collide::StorageBytes();
    Require(auditBytes == ownedBytes &&
        kntwr_collide::EstimateActivationBytes(replayCapacity) == replayEstimate,
        "owned bindings retain the same real audit fallback allocation");
    larger = small; larger.cells = 1048576;
    Require(kntwr_collide::Activate(sizing.manager.data(),larger), "activate wide native audit");
    Require(kntwr_collide::StorageBytes() > auditBytes, "wide grids reserve real native audit address tables");
    kntwr_collide::Stop();
    Require(kntwr_collide::StorageBytes() == 0, "Stop releases actual reservation and accounting");

    for (bool borrowed : {false,true}) {
        auto bind = Binding(workers); if (borrowed) bind.read_grid = &ReadView;
        auto run = [&](const char* name, Spec spec, kntwr_workload::Capacity cap, bool refuse,
            U* measuredPairs = nullptr, U reason = 0, U observed = 0, U bound = 0) {
            currentCase = name;
            Fixture ref(spec), own(spec);
            OwnedView view; if (borrowed) BuildView(own,spec.tick,view);
            gView = borrowed ? &view.view : nullptr;
            Require(kntwr_collide::Start(bind), "bind capacity regression");
            Require(kntwr_collide::StorageBytes() == 0, "binding has no hidden allocation");
            U estimate = kntwr_collide::EstimateActivationBytes(cap);
            Require(kntwr_collide::StorageBytes() == 0, "capacity estimate is allocation-free in either mode");
            Require(kntwr_collide::Activate(own.manager.data(),cap), "activate fixed capacity regression");
            U bytes = kntwr_collide::StorageBytes();
            Require(bytes == estimate, "estimate matches actual owned or audit reservation");
            const uint64_t viewHash = borrowed ? Hash(view) : 0;
            Execute(ref,true); Execute(own,false);
            if (borrowed) Require(Hash(view) == viewHash, "borrowed geometry and inclusive bounds remain read-only");
            U words[kntwr_collide::WordCount]; kntwr_collide::Sample(words);
            if (measuredPairs) *measuredPairs = words[kntwr_collide::MaxPairs];
            Require(kntwr_collide::StorageBytes() == bytes, "stage never grows or replaces activation storage");
            Require(words[kntwr_collide::Faults] == 0, "capacity boundary is a clean refusal, never an access fault");
            if (refuse) {
                Require(words[kntwr_collide::CapacityFallbacks] == 1 && words[kntwr_collide::SolverTicks] == 0 &&
                    words[kntwr_collide::Callbacks] == 0, "capacity failure precedes all solver writes and callbacks");
                Require(words[kntwr_collide::DiagnosticReason] > kntwr_collide::StagePrewriteRefusal &&
                    words[kntwr_collide::DiagnosticNode] > words[kntwr_collide::DiagnosticType] &&
                    words[kntwr_collide::DiagnosticId] == kntwr_collide::CapacityFallbacks,
                    "capacity receipt names a real exhausted bound and its attempted count");
                Require((words[kntwr_collide::DiagnosticPayload] & ~kntwr_collide::RefusalRebuild) ==
                    (borrowed ? U(kntwr_collide::RefusalOwned) : 0u) &&
                    words[kntwr_collide::DiagnosticCell] ==
                        (borrowed ? kntwr_collide::SourceOwned : kntwr_collide::SourceNativeAudit),
                    "capacity receipt distinguishes owned/audit without terminal or retry flags");
                if (reason) Require(words[kntwr_collide::DiagnosticReason] == reason &&
                    words[kntwr_collide::DiagnosticNode] == observed &&
                    words[kntwr_collide::DiagnosticType] == bound,
                    "focused capacity fixture records its exact reason, observed count and inclusive bound");
                CompareExact(ref,own,"capacity refusal runs the complete original with bit-identical observations");
            } else {
                Require(words[kntwr_collide::SolverTicks] == 1 && words[kntwr_collide::FallbackTicks] == 0,
                    "exact capacity boundary is admitted");
                Require(words[kntwr_collide::NativeQueries] == spec.expectedNativeQueries,
                    "streaming retains exactly the requested native-local query set");
                Compare(ref,own,spec,false);
            }
            gView = nullptr; ++cases;
        };
        // Candidate totals are tallied per chunk and folded after the packet barrier, so the stage-wide bound
        // must hold across chunks and the serial native-record counts: measure the stage's exact total, then
        // require that total admitted (inclusive) and one fewer refused before any write, with no chunk alone
        // over the reduced limit (every record counts at least its partner, so chunks sum to the total).
        auto exactPairBoundary = [&](const char* name, const Spec& spec, kntwr_workload::Capacity cap) {
            U total = 0;
            run(name,spec,cap,false,&total);
            Require(total > 0, "pair boundary fixture produces candidates");
            cap.pairs = total; run(name,spec,cap,false);
            cap.pairs = total - 1; run(name,spec,cap,true);
        };
        Spec four; four.input.resize(4); four.expectedContacts = 4;
        const float xs[]{1.5f,1.875f,2.375f,3.125f};
        for (U i = 0; i < 4; ++i) {
            four.input[i].x = xs[i]; four.input[i].z = 2.0f; four.input[i].radius = 0.5f;
        }
        run("exact compact contact and candidate boundary",four,small,false);
        auto cap = small; cap.pairs = 11;
        run("candidate capacity refuses before writes",four,cap,true,nullptr,
            kntwr_collide::CapacityChunkPairs,12,11);
        // Contact slots are 2x primary (independent of the pair bound): six mutually overlapping records yield 15 > 12.
        Spec five; five.input.resize(6); five.expectedContacts = 15;
        for (U i = 0; i < 6; ++i) { five.input[i].x = 2.0f + 0.05f * i; five.input[i].z = 2.0f; five.input[i].radius = 0.5f; }
        auto contactCap = small; contactCap.primary = contactCap.records = 6; contactCap.pairs = 64;
        run("contact capacity overflow measures every accepted pair before writes",five,contactCap,true,nullptr,
            kntwr_collide::CapacityContactPackets,15,12);
        Spec rejected = four; rejected.expectedContacts = 0;
        for (Input& in : rejected.input) in.radius = 0.01f;
        run("rejected candidates consume no contact packets",rejected,small,false);
        for (B rebuild : {B(1),B(0)}) {
            Spec ordered = four; ordered.rebuild = rebuild; ordered.reverseInsertion = true;
            ordered.order = {3,2,1,0};
            for (U i = 0; i < 4; ++i) {
                ordered.input[i].team = 1 + i % 2; ordered.input[i].flags = 3;
                ordered.input[i].vx = i % 2 ? -1.0f : 2.0f;
            }
            run("streamed contact links preserve low flag bits and native callback order",ordered,small,false);
            ordered = rejected; ordered.rebuild = rebuild; ordered.order = {3,2,1,0};
            run("streaming rebuild keeps rejected-neighbor BFS order",ordered,small,false);
            ordered = four; ordered.rebuild = rebuild;
            cap = small; cap.pairs = 11;
            run("streamed candidate overflow never publishes a partial rebuild",ordered,cap,true);
            ordered = five; ordered.rebuild = rebuild;
            run("streamed contact overflow never publishes a partial rebuild",ordered,small,true);
        }
        if (!borrowed) {
            Spec mixed; mixed.input.resize(6); mixed.reverseInsertion = true; mixed.rebuild = 1;
            mixed.breadthFirst = true; mixed.expectedNativeQueries = 3;
            mixed.expectedContacts = 6; mixed.expectedSolverContacts = 3;
            for (U i = 0; i < 6; ++i) {
                mixed.input[i].x = 1.5f + float(i % 2) * 16.0f + float(i / 2) * 0.375f;
                mixed.input[i].z = 2.0f; mixed.input[i].radius = 0.5f;
                mixed.input[i].flags = 0x21; mixed.input[i].vx = i < 2 ? 2.0f : -1.0f;
                mixed.input[i].label = 20-i; mixed.order.push_back(5-i);
            }
            mixed.input[0].nodeType = 16;
            const kntwr_workload::Capacity mixedCapacity{6,6,1024,64,512};
            run("streaming mixed native-local BFS preserves raw-ID order",mixed,mixedCapacity,false);
            exactPairBoundary("exact mixed native and chunk candidate total boundary",mixed,mixedCapacity);
            mixed.rebuild = 0; mixed.breadthFirst = false;
            // Reverse reuse queries record 0 last. Its type-16 destination nodes do not
            // emit +44 callbacks for the two earlier native queries; rebuild seeded 0 first.
            mixed.expectedContacts = 4;
            run("streaming mixed native-local reuse preserves owner query order",mixed,mixedCapacity,false);
            exactPairBoundary("exact mixed reuse candidate total boundary",mixed,mixedCapacity);
            mixed.rebuild = 1; mixed.breadthFirst = true;
            mixed.expectedContacts = mixed.expectedSolverContacts = 0;
            for (Input& in : mixed.input) in.radius = 0.125f;
            run("streaming mixed rebuild preserves rejected native raw IDs",mixed,mixedCapacity,false);
        }
        cap = small; cap.primary = 3;
        run("primary capacity refuses before writes",four,cap,true,nullptr,
            kntwr_collide::CapacityPrimaryRecords,4,3);
        cap = small; cap.cells = 1023;
        run("addressable cell capacity refuses before writes",four,cap,true,nullptr,
            kntwr_collide::CapacityGridCells,1024,1023);
        cap = small; cap.memberships = 3;
        run("membership capacity refuses before writes",four,cap,true,nullptr,
            borrowed ? kntwr_collide::CapacityOwnedMemberships : kntwr_collide::CapacityTotalMemberships,4,3);
        run("secondary records do not fit primary-only record capacity",SecondaryWorld(),small,true,nullptr,
            borrowed ? kntwr_collide::CapacityOwnedRecords : kntwr_collide::CapacityMergedRecords,5,4);
        cap = small; cap.records = 5; cap.pairs = 32;
        run("secondary destination beyond primary metadata capacity remains supported",SecondaryWorld(),cap,false);
        // More than 64 records per participant: exercise every lane, not just pool creation.
        Spec parallel; parallel.input.resize(640); parallel.expectedContacts = 320;
        for (U i = 0; i < parallel.input.size(); ++i) {
            U pair = i / 2;
            parallel.input[i].x = -60.0f + float(pair % 32) * 4.0f + float(i % 2) * 0.125f;
            parallel.input[i].z = -56.0f + float(pair / 32) * 4.0f;
            parallel.input[i].radius = 0.25f;
        }
        const kntwr_workload::Capacity lanes{640,640,1024,2560,10240};
        run("compact contacts preserve order across every worker lane",parallel,lanes,false);
        exactPairBoundary("aggregate candidates across lanes: exact limit admitted, one fewer refused",parallel,lanes);
        parallel.rebuild = 1;
        run("owner rebuild then streamed contacts preserve every lane's order",parallel,lanes,false);
        exactPairBoundary("aggregate rebuilt candidates across lanes: exact limit admitted, one fewer refused",parallel,lanes);
        parallel.rebuild = 0;
        for (U i = 0; i < parallel.input.size(); ++i) {
            U group = i / 8;
            parallel.input[i].x = -60.0f + float(group % 16) * 8.0f + float(i % 8) * 0.125f;
            parallel.input[i].z = -56.0f + float(group / 16) * 8.0f;
            parallel.input[i].radius = 0.5f;
        }
        parallel.expectedContacts = 2240; // 80 groups x C(8,2) > 2 x 640 contact slots
        run("concurrent contact overflow never commits a partial stage",parallel,lanes,true);
        parallel.rebuild = 1;
        run("concurrent streamed overflow leaves original rebuild untouched",parallel,lanes,true);
    }
    kntwr_collide::Stop();
}

static void LargeCandidateCases(U workers) {
    currentCase = "derived dense candidate count exceeds the old global pair ceiling";
    constexpr U count = 2049, directedCandidates = 4196352;
    const kntwr_workload::Capacity capacity{count,count,1024,count,
        kntwr_collide::CandidateCountBound(count,count)};
    Require(capacity.pairs == directedCandidates, "derived bound admits the real dense directed candidate total");
    for (bool borrowed : {false,true}) for (B rebuild : {B(0),B(1)}) {
        currentCase = borrowed ? "over-four-million borrowed chain-order candidates" :
            "over-four-million native-audit candidates";
        Spec spec; spec.input.resize(count); spec.nodeCapacity = 1;
        spec.rebuild = rebuild; spec.reverseInsertion = true;
        spec.expectedContacts = spec.expectedSolverContacts = 0;
        for (U i = 0; i < count; ++i) {
            // Nonzero sources remain query-eligible, but active != 1 destinations
            // fail contact eligibility before any packet or callback is emitted.
            spec.input[i].active = 2; spec.input[i].radius = 0.125f;
            // Native insertion applies (coordinate +/- radius) * 0.25 + 16 - 0.5,
            // then nearest-integer conversion: both endpoints round to cell 16.
            spec.input[i].x = spec.input[i].z = 2.0f;
            spec.order.push_back(count - 1 - i);
        }
        Fixture reference(spec), actual(spec);
        for (const Fixture* f : {&reference,&actual}) {
            const U head = f->nodes[0][0].head;
            Require(head != 0, "dense fixture has an actual inserted cell");
            for (U i = 0; i < count; ++i)
                Require(Get<U>(f->records[i].bytes,0xac) == 1 && f->nodes[i][0].head == head,
                    "every dense record has exactly one actual membership in the same cell");
        }
        // Keep the untouched native reference within its low-serial domain.
        // The solver's high identity ceiling must not conceal a capacity refusal
        // by taking the original truncated-identity stage instead.
        Put(reference.manager.data(),0x1f0,count);
        Put(actual.manager.data(),0x1f0,U(65538));
        OwnedView view;
        if (borrowed) BuildView(actual,spec.tick,view); // actual native chain order, not dense-slot CSR
        gView = borrowed ? &view.view : nullptr;
        auto binding = Binding(workers); if (borrowed) binding.read_grid = &ReadView;
        Require(kntwr_collide::Start(binding), "dense candidate solver binds without workload storage");
        Require(kntwr_collide::StorageBytes() == 0, "dense candidate binding has no hidden allocation");
        const U estimate = kntwr_collide::EstimateActivationBytes(capacity);
        auto seedCapacity = capacity; seedCapacity.pairs = 2 * count;
        Require(estimate != 0xffffffffu &&
            estimate == kntwr_collide::EstimateActivationBytes(seedCapacity),
            "millions of candidates reserve no more bytes than the same accepted-contact seed");
        Require(kntwr_collide::Activate(actual.manager.data(),capacity),
            "dense candidate workload activates with its derived count bound");
        const U bytes = kntwr_collide::StorageBytes();
        Require(bytes == estimate, "dense candidate activation matches its bounded estimate");
        const uint64_t viewHash = borrowed ? Hash(view) : 0;
        Execute(reference,true); Execute(actual,false);
        U words[kntwr_collide::WordCount]{}, source[kntwr_collide::SourceWordCount]{};
        kntwr_collide::Sample(words); kntwr_collide::SampleSource(source);
        Require(words[kntwr_collide::MaxPairs] == directedCandidates,
            "real enumeration and global chunk fold retain all 4196352 directed candidates");
        Require(words[kntwr_collide::SolverTicks] == 1 && words[kntwr_collide::FallbackTicks] == 0 &&
            words[kntwr_collide::CapacityFallbacks] == 0 && words[kntwr_collide::Faults] == 0 &&
            words[kntwr_collide::NativeQueries] == 0,
            "over-four-million candidate stage completes through the solver without native fallback");
        Require(words[kntwr_collide::Contacts] == 0 && words[kntwr_collide::Callbacks] == 0 &&
            reference.calls.empty() && actual.calls.empty(),
            "rejected dense candidates produce no accepted packets or callback events");
        Require(source[kntwr_collide::Source] ==
            (borrowed ? kntwr_collide::SourceOwned : kntwr_collide::SourceNativeAudit) &&
            source[kntwr_collide::OwnedRefusals] == 0,
            "dense candidate stage uses the requested audit or borrowed-chain source");
        Require(kntwr_collide::StorageBytes() == bytes &&
            kntwr_collide::EstimateActivationBytes(capacity) == estimate,
            "candidate enumeration neither grows contact storage nor changes its estimate");
        if (borrowed) Require(Hash(view) == viewHash, "dense borrowed chain-order view remains read-only");
        CompareExact(reference,actual,"dense rejected-candidate state and worklist match the native image exactly");
        gView = nullptr; kntwr_collide::Stop(); ++cases;
    }
}

static void RegistryMapReuseCase(bool secondary, bool timed) {
    currentCase = secondary ? "exact secondary registry-map reuse" : "exact registry-map reuse";
    StartPool(1);
    Require(kntwr_collide::Start(Binding(1)), "registry-map test starts");
    Spec spec = Two();
    if (secondary) {
        spec.primaryCount = 2; spec.secondaryRegistry = true;
        spec.input.resize(3); spec.input[2].x = 0.5f; spec.input[2].z = 0.75f;
    }
    Fixture expected(spec), actual(spec);
    ActivateFixture(actual);
    for (U stage = 0; stage < 2; ++stage) {
        for (U i = 0; i < actual.records.size(); ++i) {
            Put(expected.records[i].bytes, 0x40, B(0));
            Put(actual.records[i].bytes, 0x40, B(0));
        }
        Execute(expected, true); Execute(actual, false);
        Compare(expected, actual, spec, false);
    }
    U builds, hits;
    kntwr_collide::RegistryMapOperations(builds, hits);
    Require(builds == 1 && hits == 1, "unchanged second stage reuses map instead of rebuilding");
    namespace S = kntwr_collide;
    U metrics[S::WordCount], pipeline[S::PipelineWordCount];
    S::Sample(metrics); S::SamplePipeline(pipeline);
    Require(metrics[S::SolverTicks] == 2 && pipeline[S::Dispatches] &&
        metrics[S::WorkerChunks] + metrics[S::InlineChunks] > 0, "untimed stages still account for dispatched work");
    Require((metrics[S::StageUs] != 0) == timed && metrics[S::StageUs] == pipeline[S::DispatchUs] + pipeline[S::BetweenUs],
        "stage and dispatch timing require attribution");
    if (!timed) {
        U stalls[S::StallWordCount]; S::SampleStalls(stalls);
        for (U value : stalls) Require(!value, "untimed stages have no stall attribution");
        Require(!metrics[S::GatherThreadUs] && !metrics[S::ApplyThreadUs] && !metrics[S::ThreadClockFailures],
            "untimed stages have no thread attribution");
    }
    kntwr_collide::Stop();
    Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "registry-map pool drains");
    ++cases;
}

static void CheckRegistryOperations(U expectedBuilds, U expectedHits) {
    U builds, hits; kntwr_collide::RegistryMapOperations(builds, hits);
    if (builds != expectedBuilds || hits != expectedHits)
        Fail("registry operations builds=%u hits=%u expected=%u/%u", builds, hits, expectedBuilds, expectedHits);
    ++checks;
}
static U RegistryStage(Fixture& f) {
    events = &f.calls; f.calls.clear(); ResetFp();
    const U result = kntwr_collide::Stage(f.manager.data());
    events = nullptr;
    return result;
}
static void RegistryMapMutationCases() {
    struct Mutation { const char* name; std::function<void(Fixture&)> apply; };
    const Mutation mutations[] = {
        {"primary same-buffer reorder", [](Fixture& f) { std::swap(f.registry[0], f.registry[1]); }},
        {"primary same-buffer replacement", [](Fixture& f) { f.registry[0] = f.secondary[0]; }},
        {"primary null hole", [](Fixture& f) { f.registry[1] = 0; }},
        {"primary count growth", [](Fixture& f) { f.registry.push_back(0); }},
        {"primary count shrink", [](Fixture& f) { f.registry.pop_back(); }},
        {"primary new buffer same contents", [](Fixture& f) {
            std::vector<U> fresh(f.registry); fresh.swap(f.registry);
        }},
        {"secondary same-buffer reorder", [](Fixture& f) { std::swap(f.secondary[0], f.secondary[1]); }},
        {"secondary primary duplicate", [](Fixture& f) { f.secondary[0] = f.registry[0]; }},
        {"secondary internal duplicate", [](Fixture& f) { f.secondary[1] = f.secondary[0]; }},
        {"secondary null hole", [](Fixture& f) { f.secondary[0] = 0; }},
        {"secondary count growth", [](Fixture& f) { f.secondary.push_back(0); }},
        {"secondary count shrink", [](Fixture& f) { f.secondary.pop_back(); }},
        {"secondary new buffer same contents", [](Fixture& f) {
            std::vector<U> fresh(f.secondary); fresh.swap(f.secondary);
        }}
    };
    for (const Mutation& mutation : mutations) {
        currentCase = mutation.name;
        Spec spec; spec.input.resize(4); spec.primaryCount = 2; spec.secondaryRegistry = true;
        for (Input& in : spec.input) { in.inserted = false; in.active = 0; }
        Fixture f(spec);
        f.registry.reserve(8); f.secondary.reserve(8);
        Put(f.manager.data(), 0x1f0, U(65538));
        Put(f.manager.data(), 0x260, U(0)); // Mapping/identity only; no query ordering ambiguity.
        OwnedView view;
        auto publish = [&]() {
            Put(f.manager.data(), 0x24c, U(f.registry.size())); Put(f.manager.data(), 0x250, A(f.registry.data()));
            Put(f.manager.data(), 0x278, U(f.secondary.size())); Put(f.manager.data(), 0x27c, A(f.secondary.data()));
            BuildView(f, spec.tick, view); gView = &view.view;
        };
        publish();
        auto binding = Binding(0); binding.read_grid = &ReadView;
        Require(kntwr_collide::Start(binding), "mutation binding starts");
        ActivateFixture(f);
        Require(RegistryStage(f) == 0, "initial exact map builds"); CheckRegistryOperations(1, 0);
        mutation.apply(f); publish();
        Require(RegistryStage(f) == 0, "changed registry rebuilds successfully"); CheckRegistryOperations(2, 0);
        Require(RegistryStage(f) == 0, "changed registry is reusable next stage"); CheckRegistryOperations(2, 1);
        U source[kntwr_collide::SourceWordCount]{}; kntwr_collide::SampleSource(source);
        Require(source[kntwr_collide::OwnedStages] == 3 && source[kntwr_collide::OwnedRefusals] == 0,
            "every merged slot/order matches fresh publication without hiding a stale map through audit retry");
        kntwr_collide::Stop(); gView = nullptr; ++cases;
    }
}

static void RegistryMapFailureCases() {
    struct FailureCase { const char* name; U reason, failure; bool hit, build; };
    const FailureCase failures[] = {
        {"duplicate primary precedes secondary capacity refusal", kntwr_collide::StagePrewriteRefusal, kntwr_collide::LayoutFallbacks, false, true},
        {"secondary count above snapshot bound", kntwr_collide::CapacitySecondaryRecords, kntwr_collide::CapacityFallbacks, false, true},
        {"partial merged map capacity refusal", kntwr_collide::CapacityMergedRecords, kntwr_collide::CapacityFallbacks, false, true},
        {"cached map still validates live serial ceiling", kntwr_collide::CapacityRecordSerial, kntwr_collide::CapacityFallbacks, true, false},
        {"cached map still validates worklist", kntwr_collide::StagePrewriteRefusal, kntwr_collide::LayoutFallbacks, true, false},
        {"early layout failure invalidates prior map", kntwr_collide::StagePrewriteRefusal, kntwr_collide::LayoutFallbacks, false, false}
    };
    for (U which = 0; which < sizeof(failures) / sizeof(failures[0]); ++which) {
        const FailureCase& test = failures[which]; currentCase = test.name;
        Spec spec; spec.input.resize(4); spec.primaryCount = 2; spec.secondaryRegistry = true;
        for (Input& in : spec.input) { in.inserted = false; in.active = 0; }
        Fixture f(spec); f.secondary.resize(1);
        Put(f.manager.data(), 0x278, U(1)); Put(f.manager.data(), 0x1f0, U(65538));
        Put(f.manager.data(), 0x260, U(0));
        const kntwr_workload::Capacity capacity{2,3,1024,32,32};
        Require(kntwr_collide::Start(Binding(0)) && kntwr_collide::Activate(f.manager.data(), capacity), "failure fixture activates");
        Require(RegistryStage(f) == 0, "failure fixture warms map"); CheckRegistryOperations(1, 0);
        const auto manager = f.manager; const auto registry = f.registry; const auto work = f.worklist;
        switch (which) {
        case 0: f.registry[1] = f.registry[0]; Put(f.manager.data(), 0x278, U(131073)); break;
        case 1: Put(f.manager.data(), 0x278, U(131073)); break;
        case 2: f.secondary.push_back(A(f.records[3].bytes)); Put(f.manager.data(), 0x278, U(2)); break;
        case 3: Put(f.records[0].bytes, 0x2c, U(kntwr_contact::kAvoidSerialCap)); break;
        case 4: f.worklist[0] = A(f.records[3].bytes); Put(f.manager.data(), 0x260, U(1)); break;
        case 5: Put(f.grid.data(), 8, U(32)); break;
        }
        const auto before = f.records;
        Require(RegistryStage(f) == 0xffffffffu && f.calls.empty(), "failed preparation never falls back to unsafe stock or callbacks");
        Require(!memcmp(before.data(), f.records.data(), before.size() * sizeof(Record)), "failed preparation performs no record writes");
        U words[kntwr_collide::WordCount]{}; kntwr_collide::Sample(words);
        Require(words[kntwr_collide::DiagnosticReason] == test.reason && words[kntwr_collide::DiagnosticId] == test.failure &&
            words[kntwr_collide::Faults] == 0, "original refusal category and precedence retained");
        CheckRegistryOperations(1 + U(test.build), U(test.hit));
        f.manager = manager; f.registry = registry; f.worklist = work; f.secondary.resize(1);
        Put(f.records[0].bytes, 0x2c, U(0)); Put(f.grid.data(), 8, U(5));
        Require(RegistryStage(f) == 0, "repaired fixture recovers without reactivation");
        CheckRegistryOperations(2 + U(test.build), U(test.hit));
        Require(RegistryStage(f) == 0, "successful repair is reusable");
        CheckRegistryOperations(2 + U(test.build), 1 + U(test.hit));
        kntwr_collide::Stop(); ++cases;
    }
}
static void RegistryMapIdentityCase() {
    currentCase = "cached address map never substitutes for live serial or topology validation";
    Fixture f(Two()); Put(f.manager.data(), 0x1f0, U(65538));
    OwnedView view; BuildView(f, 1, view); gView = &view.view;
    auto binding = Binding(0); binding.read_grid = &ReadView;
    Require(kntwr_collide::Start(binding), "identity fixture starts"); ActivateFixture(f);
    Require(RegistryStage(f) == 0, "identity fixture warms map"); CheckRegistryOperations(1, 0);
    // Same object address, new full serial: the old publication is stale. Native audit
    // must accept only the updated node serial, not a cached snapshot of either identity.
    Put(f.records[1].bytes, 0x2c, U(65537));
    for (Node& node : f.nodes[1]) node.serial = 65537;
    for (Record& r : f.records) Put(r.bytes, 0x40, B(0));
    Require(RegistryStage(f) == 0, "same-address new serial replans through fresh native audit");
    CheckRegistryOperations(2, 1); // Owned hit refuses; audit retry must rebuild after invalidation.
    U source[kntwr_collide::SourceWordCount]{}; kntwr_collide::SampleSource(source);
    Require(source[kntwr_collide::OwnedRefusals] == 1 && source[kntwr_collide::Source] == kntwr_collide::SourceNativeAudit,
        "cached mapping does not hide stale publication identity");
    Require(f.calls.size() == 1 && (f.calls[0].receiver == 65537 || f.calls[0].argument == 65537),
        "callback observes current full serial at reused address");
    BuildView(f, 1, view); gView = &view.view;
    Require(RegistryStage(f) == 0, "fresh publication accepts same cached mapping"); CheckRegistryOperations(2, 2);
    const U payload = f.nodes[1][0].payload; f.nodes[1][0].payload = 0;
    const auto before = f.records;
    Require(RegistryStage(f) == 0xffffffffu && f.calls.empty(), "changed live node payload refuses owned and native audit before writes");
    Require(!memcmp(before.data(), f.records.data(), before.size() * sizeof(Record)), "topology refusal preserves records");
    CheckRegistryOperations(3, 3);
    f.nodes[1][0].payload = payload;
    Require(RegistryStage(f) == 0, "repaired node requires a fresh map after failure"); CheckRegistryOperations(4, 3);
    kntwr_collide::Stop(); gView = nullptr; ++cases;
}

static void RegistryMapFaultCases() {
    for (bool secondary : {false, true}) {
        currentCase = secondary ? "unreadable cached secondary registry" : "unreadable cached primary registry";
        Spec spec; spec.input.resize(3); spec.primaryCount = 2; spec.secondaryRegistry = true;
        for (Input& in : spec.input) { in.inserted = false; in.active = 0; }
        Fixture f(spec); Put(f.manager.data(), 0x1f0, U(65538));
        U* page = static_cast<U*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        Require(page != nullptr, "dedicated registry fault page allocated");
        if (secondary) { page[0] = f.secondary[0]; Put(f.manager.data(), 0x27c, A(page)); }
        else { page[0] = f.registry[0]; page[1] = f.registry[1]; Put(f.manager.data(), 0x250, A(page)); }
        Require(kntwr_collide::Start(Binding(0)), "registry fault fixture starts"); ActivateFixture(f);
        Require(RegistryStage(f) == 0, "readable registry warms map"); CheckRegistryOperations(1, 0);
        DWORD previous;
        Require(VirtualProtect(page, 4096, PAGE_NOACCESS, &previous) != 0, "registry becomes unreadable at identical address");
        const auto before = f.records;
        Require(RegistryStage(f) == 0xffffffffu && f.calls.empty(), "cached comparison fault refuses before writes");
        Require(!memcmp(before.data(), f.records.data(), before.size() * sizeof(Record)), "comparison fault preserves every record byte");
        U words[kntwr_collide::WordCount]{}; kntwr_collide::Sample(words);
        Require(words[kntwr_collide::Faults] == 1 && words[kntwr_collide::LastException] == EXCEPTION_ACCESS_VIOLATION &&
            words[kntwr_collide::DiagnosticId] == kntwr_collide::StickyFallbacks,
            "comparison uses original SEH and sticky-fault contract");
        CheckRegistryOperations(1, 0);
        Require(VirtualProtect(page, 4096, PAGE_READWRITE, &previous) != 0, "registry readability restored");
        Require(RegistryStage(f) == 0xffffffffu, "restoring memory does not bypass sticky failure"); CheckRegistryOperations(1, 0);
        Require(kntwr_collide::Start(Binding(0)), "explicit restart clears sticky failure"); ActivateFixture(f);
        Require(RegistryStage(f) == 0, "restart rebuilds readable registry"); CheckRegistryOperations(1, 0);
        Require(RegistryStage(f) == 0, "restart mapping is reusable"); CheckRegistryOperations(1, 1);
        kntwr_collide::Stop(); Require(VirtualFree(page, 0, MEM_RELEASE) != 0, "fault page released after cache retirement"); ++cases;
    }
}
static void RegistryMapLifecycleCase() {
    currentCase = "registry map lifecycle, raw secondary bound and allocation estimate";
    Spec spec; spec.input.resize(3); spec.primaryCount = 2; spec.secondaryRegistry = true;
    for (Input& in : spec.input) { in.inserted = false; in.active = 0; }
    Fixture f(spec);
    // The raw sequence may be much longer than the merged population. Its last
    // entry must be checked/copied even when all earlier entries are duplicates/null.
    f.secondary.assign(131072, f.registry[0]); f.secondary[1] = 0;
    f.secondary.back() = A(f.records[2].bytes);
    Put(f.manager.data(), 0x278, U(f.secondary.size())); Put(f.manager.data(), 0x27c, A(f.secondary.data()));
    Put(f.manager.data(), 0x1f0, U(65538));
    const kntwr_workload::Capacity capacity{2,3,1024,32,32};
    Require(kntwr_collide::Start(Binding(0)), "bounded snapshot fixture starts");
    const U estimate = kntwr_collide::EstimateActivationBytes(capacity);
    Require(estimate >= f.secondary.size() * sizeof(U) && estimate <= 4u * 65536 + f.secondary.size() * sizeof(U),
        "small activation covers the full secondary snapshot within its existing storage budget");
    Require(kntwr_collide::Activate(f.manager.data(), capacity) && kntwr_collide::StorageBytes() == estimate,
        "actual activation storage equals snapshot-inclusive estimate");
    Require(RegistryStage(f) == 0, "maximum raw secondary sequence is admitted"); CheckRegistryOperations(1, 0);
    Require(RegistryStage(f) == 0, "maximum raw secondary sequence hits"); CheckRegistryOperations(1, 1);
    f.secondary.back() = f.registry[1];
    Require(RegistryStage(f) == 0, "mutation of final raw secondary entry rebuilds"); CheckRegistryOperations(2, 1);
    Require(kntwr_collide::StorageBytes() == estimate, "stages never allocate cache storage");
    kntwr_collide::RetireToOwnerAudit();
    Require(RegistryStage(f) == 0, "optional retirement retains valid native mapping"); CheckRegistryOperations(2, 2);
    Require(kntwr_collide::Activate(f.manager.data(), capacity), "same manager reactivates");
    Require(RegistryStage(f) == 0, "reactivation cannot reuse old allocation map"); CheckRegistryOperations(3, 2);
    Fixture other(spec); Put(other.manager.data(), 0x1f0, U(65538));
    Require(RegistryStage(other) == 0xffffffffu, "different manager is refused"); CheckRegistryOperations(3, 2);
    Require(RegistryStage(f) == 0, "manager refusal invalidates prior cache"); CheckRegistryOperations(4, 2);
    kntwr_collide::Stop(); Require(kntwr_collide::StorageBytes() == 0, "stop releases cache storage");
    Require(RegistryStage(f) == 0xffffffffu, "stopped mapping cannot be used"); CheckRegistryOperations(4, 2);
    Require(kntwr_collide::Start(Binding(0)), "new binding resets operation counters"); CheckRegistryOperations(0, 0);
    Require(kntwr_collide::Activate(other.manager.data(), capacity) && RegistryStage(other) == 0,
        "new manager builds its own mapping after restart"); CheckRegistryOperations(1, 0);
    Require(kntwr_collide::StorageBytes() == estimate, "new activation keeps exact bounded accounting");
    kntwr_collide::Stop(); ++cases;
}

static void NativeAuditBenchmark() {
    using namespace kntwr_collide;
    currentCase = "native audit benchmark";
    constexpr U groups = 16 * 16, count = groups * 4, repeats = 32;
    Spec spec; spec.input.resize(count); spec.nodeCapacity = 4; spec.expectedContacts = groups * 6;
    for (U i = 0; i < count; ++i) {
        Input& in = spec.input[i];
        in.x = -60.0f + float(i / 4 % 16) * 8.0f + float(i % 4) * 0.125f;
        in.z = -60.0f + float(i / 64) * 8.0f;
        in.radius = 0.75f;
    }
    Fixture reference(spec), actual(spec);
    Execute(reference, true);
    // High next-serial selects the guarded full-identity path even without a pool.
    Put(actual.manager.data(), 0x1f0, U(65538));
    const auto manager = actual.manager;
    const auto cells = actual.cells;
    const auto records = actual.records;
    for (const Record& r : records)
        Require(Get<U>(r.bytes, 0xac) == 4, "each cluster spans four native cells");
    U checksum = 0;
    for (U workers : {0u, 3u}) {
        if (workers) StartPool(workers);
        Require(Start(::Binding(workers)), "benchmark solver starts");
        ActivateFixture(actual);
        U before[WordCount], after[WordCount], start[WordCount], source[SourceWordCount];
        // Keep one activation through populated -> empty -> populated, then time steady state.
        for (U run = 0; run < repeats + 3; ++run) {
            actual.manager = manager;
            actual.cells = cells;
            std::copy(records.begin(), records.end(), actual.records.begin());
            std::copy(actual.registry.begin(), actual.registry.end(), actual.worklist.begin());
            const bool empty = run == 1;
            if (empty) {
                actual.cells.fill(0);
                for (Record& r : actual.records) Put(r.bytes, 0xac, U(0));
            }
            Sample(before);
            Execute(actual, false);
            Sample(after); SampleSource(source);
            Require(source[Source] == SourceNativeAudit && after[SolverTicks] == before[SolverTicks] + 1 &&
                !after[Faults] && !after[NativeQueries] && !after[UnsupportedCells], "complete native audit stage");
            Require(after[Cells] - before[Cells] == (empty ? 0u : groups * 4) &&
                after[Pairs] - before[Pairs] == (empty ? 0u : groups * 12) &&
                actual.calls.size() == (empty ? 0u : spec.expectedContacts), "current occupied cells and deduplicated pairs");
            if (empty) continue;
            if (run < 3) Compare(reference, actual, spec, false);
            U hash = 2166136261u;
            auto mix = [&](U word) { hash = (hash ^ word) * 16777619u; };
            for (const Record& r : actual.records) {
                mix(Get<B>(r.bytes, 0x40)); mix(Get<U>(r.bytes, 0x13c));
                for (U off = 0x70; off <= 0x88; off += 4) mix(Get<U>(r.bytes, off));
            }
            for (const Event& e : actual.calls) { mix(e.receiver); mix(e.argument); }
            if (!workers && !run) checksum = hash;
            Require(hash == checksum, "stable result and callback order across stages and lanes");
            if (run == 2) std::copy_n(after, WordCount, start);
        }
        auto mean = [&](Word word) { return double(after[word] - start[word]) / repeats; };
        std::printf("native-audit workers=%u repeats=%u records=%u memberships=%u cells=%.0f pairs=%.0f "
            "contacts=%.0f worker_chunks=%u storage_bytes=%u checksum=%08x mean_stage_us=%.2f "
            "mean_bin_us=%.2f mean_audit_us=%.2f\n", workers, repeats, count, count * 4,
            mean(Cells), mean(Pairs), mean(Contacts), after[WorkerChunks] - start[WorkerChunks],
            StorageBytes(), checksum, mean(StageUs), mean(BinUs), mean(AuditUs));
        Stop();
        if (workers) Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "benchmark pool drains");
    }
}

int main(int argc, char** argv) {
    const bool benchmark = argc == 3 && !std::strcmp(argv[2], "--bench-native-audit");
    const bool tail = argc == 3 && !std::strcmp(argv[2], "--bench-tail");
    const bool order = argc == 3 && !std::strcmp(argv[2], "--bench-order");
    const bool recovery = argc == 3 && !std::strcmp(argv[2], "--identity-recovery");
    if (argc != 2 && !benchmark && !tail && !order && !recovery) { std::fprintf(stderr, "usage: native_collision_solver_oracle Napoleon.exe [--bench-native-audit|--bench-tail|--bench-order|--identity-recovery]\n"); return 2; }
    Map(argv[1]); ownerThread = GetCurrentThreadId(); vtable[0x44 / 4] = Fn(&Contact);
    if (argc == 2) RegistryMapReuseCase(false, false);
    kntwr_attribution::enabled = true;
    if (benchmark || tail || order || recovery) {
        if (recovery) FullIdentityCases();
        else if (order) { SlotOrderCases(true); PacketRowCases(true); ProjectionCases(true); }
        else if (tail) RepairViewCases(true);
        else NativeAuditBenchmark();
        Require(VirtualFree(image, 0, MEM_RELEASE) != 0, "release private image");
        return 0;
    }
    RegistryMapReuseCase(false, true);
    RegistryMapReuseCase(true, true);
    RegistryMapMutationCases();
    RegistryMapFailureCases();
    RegistryMapIdentityCase();
    RegistryMapFaultCases();
    RegistryMapLifecycleCase();
    GuardedStageCases();
    FullIdentityCases();
    SlotOrderCases();
    PacketRowCases();
    RepairViewCases();
    DenseContactGrowthCases();
    for (U workers : {0u,3u}) {
        if (workers) StartPool(workers);
        LargeCandidateCases(workers);
        if (workers) Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "dense candidate worker pool drains");
    }
    for (U workers : {1u, 3u}) {
        StartPool(workers); Require(kntwr_collide::Start(Binding(workers)), "production solver arena starts");
        TwoRecordCases(); MultiRecordCases();
        U counters[kntwr_collide::WordCount]; kntwr_collide::Sample(counters);
        Require(counters[kntwr_collide::Contacts] > 0 && counters[kntwr_collide::Callbacks] > 0, "contact/callback coverage");
        Require(counters[kntwr_collide::Rebuilds] > 0 && counters[kntwr_collide::Redistributions] > 0, "rebuild/redistribution coverage");
        Require(counters[kntwr_collide::ShapedPairs] > 0, "real original shaped radius leaf coverage");
        Require(counters[kntwr_collide::Faults] == 0, "supported fixtures have no solver faults");
        FallbackCases(workers);
        kntwr_collide::Stop(); Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "real pool drains");
    }
    // Contact-response wiring: the fixture recorder tables are foreign classes, so every planned
    // contact still runs the original callback; Run() compares callback order with the native stage.
    {
        constexpr U mode = kntwr_contact::ModeWorkers;
        currentCase = "contact workers wiring";
        StartPool(3); auto bind = Binding(3); bind.contact_mode = mode;
        Require(kntwr_collide::Start(bind), "contact-mode solver starts");
        TwoRecordCases(); MultiRecordCases(); PlanChunkCases();
        U counters[kntwr_collide::WordCount], contact[kntwr_contact::WordCount];
        kntwr_collide::Sample(counters); kntwr_contact::Sample(contact);
        Require(contact[kntwr_contact::ModeWord] == mode && contact[kntwr_contact::Stages] == counters[kntwr_collide::SolverTicks],
            "every solver stage opens one contact stage");
        Require(contact[kntwr_contact::Contacts] == counters[kntwr_collide::Callbacks] && contact[kntwr_contact::Contacts] > 0,
            "every solver callback is planned exactly once");
        Require(contact[kntwr_contact::OwnerForeignClass] == contact[kntwr_contact::Contacts] &&
            contact[kntwr_contact::IdentityRefusals] == 0, "recorder tables plan as foreign classes");
        Require(contact[kntwr_contact::OwnerCallbacks] ==
            contact[kntwr_contact::Contacts], "every foreign plan runs the original callback");
        kntwr_collide::Stop(); Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "real pool drains after contact wiring");
    }
    LandPlanCases(false);
    LandPlanCases(true);
    TrackerCases();
    MultiWindowCases();
    EnemyTrackerCases();
    EnemyWindowCases();
    ProjectionCases();
    for (U workers : {1u, 4u, 8u}) {
        StartPool(workers);
        OwnedCases(workers);
        CapacityCases(workers);
        kntwr_collide::Stop(); Require(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "real pool drains after owned-grid cases");
    }
    Require(VirtualFree(image, 0, MEM_RELEASE) != 0, "release private image");
    std::printf("collision solver: %u differential stages; %u checks; real worker pools 1/3 plus owned-grid pools 1/4/8 and dense candidates 0/3\n", cases, checks);
    return 0;
}
