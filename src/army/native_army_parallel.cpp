#include "native_army_parallel.h"
#include "native_army_private.h"
#include "native_army_unit.h"
#include "brain2/native_region_table.h"
#include "core/kntwr_guard.h"
#include "worker/kntwr_pool_census.h"
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <cstring>

extern "C" __declspec(dllexport) kntwr_army_parallel::Probe g_army_parallel_probe = {1, 0, 0, {}};
extern "C" __declspec(dllexport) kntwr_army_parallel::Probe g_army_parallel_detail_probe = {1, 0, 0, {}};
extern "C" __declspec(dllexport) kntwr_army_parallel::RefusalProbe g_army_refusal_probe = {1, 0, 0, {}};
#pragma comment(linker, "/EXPORT:g_army_parallel_probe=_g_army_parallel_probe,DATA")
#pragma comment(linker, "/EXPORT:g_army_parallel_detail_probe=_g_army_parallel_detail_probe,DATA")
#pragma comment(linker, "/EXPORT:g_army_refusal_probe=_g_army_refusal_probe,DATA")

namespace kntwr_army_parallel {
namespace {
namespace priv = kntwr_army_private;
namespace observed = kntwr_army_unit;
constexpr U kPrivateReasons = static_cast<U>(priv::Reason::Count);
enum Refusal : U { PreUnreadable = kPrivateReasons, PreAlloc, PreTransition, PreRecorder,
    PreFormation, PreQueue, PreScratch, StageSolver, StageCapacity, StageTls, StartAdmission,
    PreCaptureFormationCount, PreComputeNotRun, kReasons };
static_assert(PreCaptureFormationCount == 32 && PreComputeNotRun == 33 && kReasons <= 256,
    "frozen army refusal reason IDs");
struct RefusalRow { U reason, va, count; };
struct UnknownRow { priv::UnknownCalleeTuple tuple; U count; };
struct Occurrence {
    U unit, reason, va, computed, eax, spanCount, recorderCount;
    priv::UnknownCalleeTuple unknown;
    priv::Span spans[priv::kMaxSpans];
    priv::RecorderTuple recorder[priv::kMaxRecorders];
};
struct Storage {
    priv::Bank banks[kExecutionBanks];
    volatile LONG leased[kExecutionBanks];
    Occurrence occurrence[kMaxOccurrences];
    alignas(16) unsigned char post[kPostArenaBytes];
};
struct State {
    Binding binding;
    Storage* storage = nullptr;
    kntwr_region::Table table;
    bool started = false, stage = false, dispatched = false, blocked = false, invalid = false;
    U container = 0, model = 0, root = 0, list = 0, count = 0, ordinal = 0;
    U modelRng = 0, recorderRing = 0, planner = 0, opaque = 0, capturedOpaque = 0;
    U control = 0, mxcsr = 0, tlsEpoch = 0, tlsValid = 0;
    U startFailure = 0, startDetail = 0;
    std::uint64_t startRefusals = 0;
    std::uint64_t membership = 0, completed = 0, commitsAfterOwner = 0, lanes[kLanes] = {}, refused[kReasons] = {};
    RefusalRow refusal[kRefusalLanes] = {};
    UnknownRow unknown[64] = {};
    U unknownCount = 0, unknownOverflow = 0, lastCommandWord = 0, lastCommandTarget = 0;
    observed::Globals recorder = {};
    volatile LONG arenaUsed = 0;
} g;
U D(U p) { return *reinterpret_cast<volatile U*>(p); }
U Address(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
U V(U p) { return p + g.binding.imageBase - 0x400000u; }
void Publish() {
    auto& p = g_army_parallel_probe;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&p.sequence));
    p.completed = g.completed;
    U top = 0;
    for (U i = 1; i < kReasons; ++i) if (g.refused[i] > g.refused[top]) top = i;
    g.lanes[RefusedTop] = (static_cast<std::uint64_t>(top) << 32) |
        (g.refused[top] > 0xffffffffull ? 0xffffffffull : g.refused[top]);
    for (U i = 0; i < kLanes; ++i) p.lane[i] = g.lanes[i];
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&p.sequence));
    auto& detail = g_army_parallel_detail_probe;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&detail.sequence));
    detail.completed = g.completed;
    detail.lane[0] = g.commitsAfterOwner;
    detail.lane[1] = g.started ? 1 : 0;
    detail.lane[2] = g.startRefusals;
    detail.lane[3] = g.startDetail;
    detail.lane[4] = g.startFailure;
    const auto captureCount = g.refused[PreCaptureFormationCount];
    const auto notRunCount = g.refused[PreComputeNotRun];
    detail.lane[5] = ((captureCount > 0xffffffffull ? 0xffffffffull : captureCount) << 32) |
        (notRunCount > 0xffffffffull ? 0xffffffffull : notRunCount);
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&detail.sequence));
    auto& refusal = g_army_refusal_probe;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&refusal.sequence));
    std::uint64_t reasons = 0;
    for (U i = 0; i < kRefusalLanes; ++i) {
        const auto& row = g.refusal[i];
        reasons |= static_cast<std::uint64_t>(row.reason) << (8 * i);
        refusal.lane[i] = (static_cast<std::uint64_t>(row.va) << 32) | row.count;
    }
    refusal.reasons = reasons;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&refusal.sequence));
    U words[8] = {};
    const UnknownRow* leading = nullptr;
    for (U i = 0; i < g.unknownCount; ++i)
        if (!leading || g.unknown[i].count > leading->count) leading = &g.unknown[i];
    if (leading) {
        words[0] = leading->tuple.site; words[1] = leading->tuple.word;
        words[2] = leading->tuple.target; words[3] = leading->count;
        words[7] = static_cast<U>(leading->tuple.branch);
    }
    words[4] = g.unknownOverflow; words[5] = g.lastCommandWord; words[6] = g.lastCommandTarget;
    observed::PublishParallelRefusals(words);
}
void Refuse(U reason, U va = 0) {
    if (!reason || reason >= kReasons) return;
    ++g.refused[reason];
    // Owner-only, after dispatch joins: no participant atomics or shared table races.
    for (auto& row : g.refusal) {
        if (row.count && (row.reason != reason || row.va != va)) continue;
        if (!row.count) { row.reason = reason; row.va = va; }
        if (row.count != ~0u) ++row.count;
        return;
    }
}
void RecordUnknown(priv::UnknownCalleeTuple tuple) {
    const U delta = g.binding.imageBase - 0x400000u;
    if (tuple.word) tuple.word -= delta;
    if (tuple.target) tuple.target -= delta;
    if (tuple.site == 0x54C717) {
        g.lastCommandWord = tuple.word; g.lastCommandTarget = tuple.target;
    }
    for (U i = 0; i < g.unknownCount; ++i) {
        auto& row = g.unknown[i];
        if (row.tuple.branch != tuple.branch || row.tuple.site != tuple.site ||
            row.tuple.word != tuple.word || row.tuple.target != tuple.target) continue;
        if (row.count != ~0u) ++row.count;
        return;
    }
    if (g.unknownCount < 64) {
        g.unknown[g.unknownCount++] = {tuple, 1};
    } else if (g.unknownOverflow != ~0u) ++g.unknownOverflow;
}
void BlockStage(U reason) { g.blocked = true; ++g.lanes[SerialFallback]; Refuse(reason); }
[[noreturn]] void Fatal(U detail) {
    // No native redo after the first store, or after a private-phase shared-state mutation.
    TerminateProcess(GetCurrentProcess(), 0xE0A90000u | detail);
    __assume(0);
}
U FpuControl() {
    unsigned short cw = 0;
    __asm fnstcw cw
    return cw;
}
void SetFpu(U control, U csr) {
    const unsigned short cw = static_cast<unsigned short>(control);
    __asm fninit
    __asm fldcw cw
    _mm_setcsr(csr);
}
U TlsSlot() {
    const U array = static_cast<U>(__readfsdword(0x2c));
    if (!array) return 0;
    const U index = D(V(0x1841bb8));
    if (index > 0x10000) return 0;
    const U block = D(array + 4 * index);
    return block ? block + 8 : 0;
}
bool CaptureTls() {
    bool ok = false;
    ++kntwr::probeDepth;
    __try { const U slot = TlsSlot(); if (slot) { g.tlsEpoch = D(slot); ok = true; } }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    --kntwr::probeDepth;
    return ok;
}
bool MirrorTls() {
    if (!g.tlsValid) return true; // The private interpreter itself never enters native runtime gates.
    bool ok = false;
    ++kntwr::probeDepth;
    __try {
        const U slot = TlsSlot();
        if (slot) {
            if (static_cast<LONG>(g.tlsEpoch) > static_cast<LONG>(D(slot)))
                *reinterpret_cast<volatile U*>(slot) = g.tlsEpoch;
            ok = true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    --kntwr::probeDepth;
    return ok;
}
bool Read(U p, U bytes, U& queries) { return g.table.Readable(p, bytes, queries); }
bool Membership(U& queries, std::uint64_t& hash) {
    if (!Read(g.container + 0xf0, 8, queries) || D(g.container + 0xf0) != g.count ||
        D(g.container + 0xf4) != g.list || (g.count && !Read(g.list, g.count * 4, queries))) return false;
    hash = priv::Hash(reinterpret_cast<const void*>(g.list), g.count * 4);
    return true;
}
bool Model(U& queries) {
    return g.model && Read(g.model, 0x60, queries) && D(g.model) == g.root &&
        g.root && Read(g.root + 8, 4, queries) && D(g.root + 8) == g.model;
}
U EligibilityReason(U unit, U& queries) {
    observed::Probe p{};
    observed::B0Probe b{};
    if (!observed::ReadProbe(unit, g.binding.imageBase - 0x400000u, g.table, queries, p) ||
        !observed::ReadB0Probe(unit, g.binding.imageBase - 0x400000u, g.table, queries, b) || b.unreadable)
        return PreUnreadable;
    if (p.formationCommand || p.attachedRemove) return PreAlloc;
    if (D(unit + 0xd68) != V(0x1320f28) || p.fsm != V(0x1450908)) return PreTransition;
    if (!observed::RecorderQualified(g.recorder)) return PreRecorder;
    if (b.other || b.dirty) return PreFormation;
    if (b.queueBad || b.commands != b.queue) return PreQueue;
    for (U i = 0; i < b.commands; ++i) {
        const U c = b.commandClass[i], s = b.commandState[i];
        if (c == 0x1324b54 ? (s != 0x1450bdc && s != 0x1450be4) :
            (c != 0x1325428 && c != 0x1325470 && c != 0x1324da0 && c != 0x13254d8)) return PreQueue;
    }
    // Native scratch counts are unrelated to the reset, participant-private headers.
    if (!g.recorder.scratchOk || b.nMax > priv::kScratchCapacity)
        return PreScratch;
    // B0 deliberately bounds census reads. Establish exact aggregate/list readability here before dispatch.
    const U nf = D(unit + 0xacc), list = D(unit + 0xad0);
    for (U i = 0; i < nf; ++i) {
        const U f = D(list + 4 * i), aggregate = D(f + 0x630);
        if (!aggregate || !Read(aggregate + 0xc, 4, queries)) return PreUnreadable;
        if (D(aggregate + 0xc) > priv::kScratchCapacity) return PreScratch;
    }
    return 0;
}
U ReservePost(U bytes) {
    LONG old = _InterlockedCompareExchange(&g.arenaUsed, 0, 0);
    for (;;) {
        if (old < 0 || bytes > kPostArenaBytes - static_cast<U>(old)) return ~0u;
        const LONG next = old + static_cast<LONG>(bytes);
        const LONG seen = _InterlockedCompareExchange(&g.arenaUsed, next, old);
        if (seen == old) return static_cast<U>(old);
        old = seen;
    }
}
void Save(Occurrence& out, const priv::Result& in) {
    out.reason = static_cast<U>(in.reason); out.va = in.va;
    out.unknown = in.unknown;
    // The outer eligibility census permits no formations; strict private capture
    // rejects U+ACC==0 (or >8) before Invoke. Expose this independently of callee gates.
    if (in.reason == priv::Reason::Eligibility && in.va == 0x581F30)
        out.reason = PreCaptureFormationCount;
    if (!in.Computed()) return;
    U bytes = 0;
    for (U i = 0; i < in.spanCount; ++i) if (in.spans[i].changed) bytes += in.spans[i].bytes;
    const U start = ReservePost(bytes);
    if (start == ~0u) { out.reason = StageCapacity; return; }
    U at = start;
    out.eax = in.eax; out.spanCount = in.spanCount; out.recorderCount = in.recorderCount;
    for (U i = 0; i < in.spanCount; ++i) {
        out.spans[i] = in.spans[i];
        if (!in.spans[i].changed) continue;
        std::memcpy(g.storage->post + at, in.data + in.spans[i].offset, in.spans[i].bytes);
        out.spans[i].offset = at; at += in.spans[i].bytes;
    }
    std::memcpy(out.recorder, in.recorder, in.recorderCount * sizeof(in.recorder[0]));
    out.computed = 1;
}
U Lease() {
    for (;;) {
        for (U i = 0; i < kExecutionBanks; ++i)
            if (!_InterlockedCompareExchange(g.storage->leased + i, 1, 0)) return i;
        YieldProcessor();
        SwitchToThread(); // A lease holder does not wait on another pool job or on the owner.
    }
}
void __fastcall Chunk(void*, U chunk) {
    const U bank = Lease(), savedControl = FpuControl(), savedMxcsr = _mm_getcsr();
    __try {
        SetFpu(g.control, g.mxcsr);
        const bool tls = MirrorTls();
        const U begin = chunk * kChunkUnits, end = begin + kChunkUnits < g.count ? begin + kChunkUnits : g.count;
        for (U i = begin; i < end; ++i) {
            auto& o = g.storage->occurrence[i];
            if (o.reason != PreComputeNotRun) continue;
            if (!tls) { o.reason = StageTls; continue; }
            Save(o, priv::ComputeOccurrence(o.unit, g.storage->banks[bank]));
        }
    } __finally {
        SetFpu(savedControl, savedMxcsr);
        _InterlockedExchange(g.storage->leased + bank, 0);
    }
}
void Dispatch() {
    g.dispatched = true;
    if (g.blocked) return;
    U queries = 0, capturedCount = 0;
    bool captured = false;
    g.table.Clear();
    ++kntwr::probeDepth;
    __try {
        if (Read(g.container + 0xf0, 8, queries)) {
            g.count = D(g.container + 0xf0); g.list = D(g.container + 0xf4);
            if (g.count <= kMaxOccurrences && (!g.count || Read(g.list, g.count * 4, queries)) &&
                Read(g.model, 0x60, queries)) {
                g.root = D(g.model);
                if (Model(queries) && Membership(queries, g.membership)) {
                    g.modelRng = D(g.model + 0x50);
                    observed::ReadGlobals(g.binding.imageBase - 0x400000u, g.table, queries, g.recorder);
                    if (g.recorder.managerOk) g.recorderRing = D(g.recorder.manager);
                    g.planner = g.binding.plannerVersion ? g.binding.plannerVersion() : 0;
                    g.capturedOpaque = g.opaque;
                    for (; capturedCount < g.count; ++capturedCount) {
                        auto& o = g.storage->occurrence[capturedCount];
                        o.unit = D(g.list + 4 * capturedCount); o.computed = 0; o.va = 0;
                        o.reason = EligibilityReason(o.unit, queries);
                        if (!o.reason) { ++g.lanes[Eligible]; o.reason = PreComputeNotRun; }
                    }
                    captured = true;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    --kntwr::probeDepth;
    if (!captured) {
        // A later capture fault must not strand already-counted eligible rows.
        // Only inspect this scan's completed prefix, never stale prior-stage rows.
        for (U i = 0; i < capturedCount; ++i)
            if (g.storage->occurrence[i].reason == PreComputeNotRun) Refuse(PreComputeNotRun);
        BlockStage(g.count > kMaxOccurrences ? StageCapacity : PreUnreadable);
        return;
    }
    g.control = FpuControl(); g.mxcsr = _mm_getcsr(); g.tlsValid = CaptureTls() ? 1u : 0u;
    g.arenaUsed = 0;
    if (g.count) g.binding.dispatch(g.binding.pool, Address(reinterpret_cast<const void*>(&Chunk)),
        (g.count + kChunkUnits - 1) / kChunkUnits, nullptr); // ntw_pool_dispatch joins before returning.
    bool rngUnchanged = false;
    ++kntwr::probeDepth;
    __try { rngUnchanged = D(g.model + 0x50) == g.modelRng; }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
    --kntwr::probeDepth;
    if (!rngUnchanged) Fatal(1);
    for (U i = 0; i < g.count; ++i) {
        const auto& o = g.storage->occurrence[i];
        if (o.computed) ++g.lanes[Computed];
        else {
            Refuse(o.reason, o.va);
            if (o.reason == static_cast<U>(priv::Reason::UnknownCallee)) RecordUnknown(o.unknown);
        }
    }
}
bool Validate(const Occurrence& o, U ordinal) {
    U queries = 0;
    bool valid = false;
    g.table.Clear(); // An earlier native redo may have freed or decommitted any old proof.
    ++kntwr::probeDepth;
    __try {
        std::uint64_t membership = 0;
        observed::Globals recorder{};
        observed::ReadGlobals(g.binding.imageBase - 0x400000u, g.table, queries, recorder);
        const bool planner = !g.binding.plannerVersion || g.binding.plannerVersion() == g.planner;
        if (planner && Model(queries) && Membership(queries, membership) && membership == g.membership &&
            ordinal < g.count && D(g.list + ordinal * 4) == o.unit &&
            observed::RecorderQualified(recorder) && recorder.manager == g.recorder.manager &&
            D(recorder.manager) == g.recorderRing && recorder.provider == g.recorder.provider &&
            recorder.comparator == g.recorder.comparator && recorder.inhibit == g.recorder.inhibit &&
            recorder.enable == g.recorder.enable && recorder.dcc == g.recorder.dcc) {
            valid = true;
            for (U i = 0; valid && i < o.spanCount; ++i) {
                const auto& s = o.spans[i];
                valid = Read(s.base, s.bytes, queries) &&
                    priv::Hash(reinterpret_cast<const void*>(s.base), s.bytes) == s.preHash;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { valid = false; }
    --kntwr::probeDepth;
    return valid;
}
U Commit(const Occurrence& o) {
    // Validation has finished. Any store/tail failure is fatal, never an invitation to execute native again.
    __try {
        for (U i = 0; i < o.spanCount; ++i) {
            const auto& s = o.spans[i];
            if (s.changed) std::memcpy(reinterpret_cast<void*>(s.base), g.storage->post + s.offset, s.bytes);
        }
        using Recorder = void (__cdecl*)(U, U, U, U, U);
        const auto append = reinterpret_cast<Recorder>(V(0xdacdc0));
        for (U i = 0; i < o.recorderCount; ++i) {
            const U* w = o.recorder[i].word;
            append(w[0], w[1], w[2], w[3], w[4]);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { Fatal(2); }
    ++g.lanes[Committed];
    if (g.opaque != g.capturedOpaque) ++g.commitsAfterOwner;
    return o.eax;
}
}
std::uint64_t RequiredStorageBytes() { return sizeof(Storage); }
std::uint64_t StorageBytes() { return g.storage ? sizeof(Storage) : 0; }
bool Start(const Binding& binding) {
    Stop();
    std::memset(g.unknown, 0, sizeof(g.unknown));
    g.unknownCount = g.unknownOverflow = g.lastCommandWord = g.lastCommandTarget = 0;
    Publish();
    if (!binding.imageBase || !binding.dispatch || !binding.pool || binding.workers > 31) {
        RefuseStartup(StartFailure::Binding); return false;
    }
    g.binding = binding;
    kntwr_pool_census::Name(&Chunk,"armyunit");
    U detail = 0;
    if (!priv::Initialize(binding.imageBase, &detail)) { RefuseStartup(StartFailure::Kernel, detail); return false; }
    g.storage = static_cast<Storage*>(VirtualAlloc(nullptr, sizeof(Storage), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!g.storage) { RefuseStartup(StartFailure::Storage, GetLastError()); return false; }
    for (U i = 0; i < kExecutionBanks; ++i) {
        if (!priv::InitializeBank(g.storage->banks[i], binding.imageBase)) { RefuseStartup(StartFailure::Bank, i); return false; }
    }
    g.started = true;
    Publish();
    return true;
}
void RefuseStartup(StartFailure reason, U detail) {
    Stop();
    g.startFailure = static_cast<U>(reason); g.startDetail = detail;
    ++g.startRefusals; ++g.lanes[SerialFallback]; Refuse(StartAdmission);
    Publish();
}
bool Started() { return g.started; }
void Stop() {
    // Runtime stops only after the owner stage and its synchronous dispatch have joined.
    g.stage = false;
    if (g.storage) {
        for (U i = 0; i < kExecutionBanks; ++i) priv::DestroyBank(g.storage->banks[i]);
        VirtualFree(g.storage, 0, MEM_RELEASE); g.storage = nullptr;
    }
    priv::Shutdown(); g.started = false;
    Publish();
}
void BeginStage(void* container, U model, bool solverBlocked) {
    if (!g.started) return;
    g.stage = true; g.dispatched = false; g.invalid = false; g.blocked = false;
    g.container = Address(container); g.model = model; g.count = 0; g.ordinal = 0;
    if (solverBlocked) BlockStage(StageSolver);
}
void BeforeOwnerCall() { ++g.opaque; }
U Unit(void* unit, Native native) {
    if (!g.stage || !g.started) { BeforeOwnerCall(); return native(unit); }
    if (!g.dispatched) Dispatch();
    const U ordinal = g.ordinal++;
    if (!g.blocked && !g.invalid && ordinal < g.count) {
        const auto& o = g.storage->occurrence[ordinal];
        if (o.unit != Address(unit)) g.invalid = true;
        else if (o.computed) {
            if (Validate(o, ordinal)) return Commit(o);
            ++g.lanes[RedoMismatch];
        }
    }
    // Ineligible, refused, appended, changed membership or stale speculation: exact original ordinal, once.
    if (!g.blocked) ++g.lanes[SerialFallback];
    BeforeOwnerCall();
    return native(unit);
}
void EndStage() {
    if (!g.stage) return;
    g.stage = false; ++g.completed; Publish();
}
void Snapshot(Probe& out) { out = g_army_parallel_probe; }
}
