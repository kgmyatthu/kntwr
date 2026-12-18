// Bit-exact memoised flag=1 slot solver, runtime side (native_army_solver.h). Owner-thread only; writes only its own row and the entries /
// allocator state the kernel replicates (ntw_solver).
#include "native_army_solver.h"
#include "native_army_solver_workers.h"
#include "native_army_queue_slots.h"
#include "native_army_settled.h"
#include "worker/kntwr_pool_census.h"
#include "native_unit_update_phases.h"
#include "formation/native_formation_solver.h"
#include "formation/experimental_formation_rank.h"
#include "clones/kntwr_clones.h"
#include "core/kntwr_entry_patch.h"
#include <windows.h>
#include <intrin.h>
#include <float.h>
#include <string.h>

namespace kntwr_army_solver {
namespace {
using u64 = unsigned long long;
using ntw_solver::Entry12;
constexpr U kZeroBits = 0x00000000u, kOneBits = 0x3F800000u, kPairWeightBits = 0x3F000000u; // [131A7A4] [1318048] [1318038] (image bytes, verified at Start)
constexpr U kMaxFormations = 256;                 // distinct formations tracked per tick (the count saturates)
constexpr U kMembersOffset = 0x18;                // F+0x18: member count ([proven by disasm] 5373F0 `cmp [ebx+18],0`)
using NativeSolve = U (__fastcall*)(const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr);
using NativeCacheAssign = U (__fastcall*)(void* cache, void* edx, U slots, U flag, U entries);
using NativeFormation = void* (__fastcall*)(void* cache, void* edx);

bool g_started;
bool g_queuePack, g_pruneSearch, g_indexSearch, g_wide;
ntw_solver::Policy SearchPolicy() {
    return g_indexSearch ? ntw_solver::kIndexed : g_pruneSearch ? ntw_solver::kPruned : ntw_solver::kSimd;
}
std::atomic<U> g_packCounts[KNTWR_QUEUE_PACK_WORDS];
Mode g_mode;
U g_delta, g_nativeSolve, g_nativeAssign, g_cloneAssign, g_cacheCloneAssign;
LimitedSink g_limitedSink;   // nullable: set from Binding::limitedSink at Start, cleared at Stop
ntw_solver::Workspace* g_ws;
ntw_solver::Env g_env;
const volatile int32_t* g_targetGuard;
LARGE_INTEGER g_frequency;
u64 g_tscPerSecond;      // rdtsc ticks per second, calibrated against QPC at Start
U g_ownerTid, g_assignDepth, g_curFormation, g_curMembers;
enum class Origin : U { Ordinary, Cache, Command };
Origin g_origin;
volatile U g_shimExpected, g_shimSuppressed, g_shimForwarded, g_viaShim;
// Command route (57B021 rewrite): the gate's operands are plain 32-bit words so the naked gate can read them without a frame.
volatile U g_commandClone;     // CLONE_SOLVER_555CA0 entry; 0 = the gate runs the native 555CA0 (set LAST at install, cleared FIRST at stop)
volatile U g_commandNative;    // V(0x555CA0)
volatile U g_tickOwnerPtr, g_epochMaskPtr, g_routedMask;
volatile U g_pendingCommand;   // set by the gate on the tick owner right before the clone chain, consumed by AssignGate (555CEB)
volatile U g_cmdGateNative;    // gate entries that ran the native 555CA0
volatile LONG g_cmdInstalled;
U g_cmdSite;
unsigned char g_cmdPatch[8];
volatile LONG g_pathInstalled;
U g_pathReturn;
unsigned char g_pathPatch[8];
volatile LONG g_pathCacheInstalled;
U g_cacheReturn, g_cacheNative;
unsigned char g_pathCachePatch[8];
U g_targetNative, g_targetReturn[2];
U g_cursorNative, g_cursorReturn;
volatile LONG g_cursorInstalled;
unsigned char g_cursorPatch[8];
constexpr unsigned char kCursorCall[8]={0xE8,0xFF,0x51,0xD4,0xFF,0x8B,0x08,0x89};
volatile LONG g_targetInstalled[2];
unsigned char g_targetPatch[2][8];
constexpr unsigned char kTargetCall[2][8] = {
    {0xE8,0x7C,0x27,0,0,0x8B,0x4C,0x24}, // 5004CF -> 502C50
    {0xE8,0x9C,0x2A,0,0,0x8B,0x4C,0x24}  // 5001AF -> 502C50
};
volatile U g_gateAddress;
Entry12 g_shadowCopy[ntw_solver::kMaxM];
U g_rank[kRankWords], g_rankSlots, g_rankEntries, g_rankFlag, g_rankSelected;
__declspec(thread) U t_rankDepth;
bool g_admissionCensus;
U g_admission[kCensusWords];
volatile LONG g_admissionUnowned, g_admissionUnownedOverflow;
static_assert(ntw_rank::ObservationWords == kCensusTupleWords, "admission tuple geometry");
// Naked/nonwaiting: the existing RankSolve SEH frame may introduce WAIT before its body.
__declspec(naked) void __cdecl CaptureAdmissionFp(ntw_rank::Observation*) {
    __asm {
        mov eax, dword ptr [esp + 4]
        mov dword ptr [eax + 12], 0
        fnstcw word ptr [eax + 12]
        stmxcsr dword ptr [eax + 16]
        ret
    }
}
constexpr bool AdmissionWouldOverflow(U counter, U amount) { return counter > 0xFFFFFFFFu - amount; }
constexpr U AdmissionSum(U counter, U amount) { return AdmissionWouldOverflow(counter, amount) ? 0xFFFFFFFFu : counter + amount; }
static_assert(AdmissionSum(0xFFFFFFFEu, 1) == 0xFFFFFFFFu && !AdmissionWouldOverflow(0xFFFFFFFEu, 1) &&
              AdmissionSum(0xFFFFFFFFu, 1) == 0xFFFFFFFFu && AdmissionWouldOverflow(0xFFFFFFFFu, 1) &&
              AdmissionSum(0xFFFFFFFEu, 3) == 0xFFFFFFFFu && AdmissionWouldOverflow(0xFFFFFFFEu, 3),
              "admission counters saturate without wrapping and distinguish exact maximum");
__declspec(noinline) void AdmissionAdd(U& counter, U amount = 1) {
    if (AdmissionWouldOverflow(counter, amount)) g_admission[7] = 1;
    counter = AdmissionSum(counter, amount);
}
__declspec(noinline) void AdmissionBegin(ntw_rank::Observation& observation, Entry12* begin, Entry12* end, U limit, const float* threshold) {
    using namespace ntw_rank;
    U* const row = observation.words;
    for (U i = 0; i < ObservationWords; ++i) if (i != CwRaw && i != MxcsrRaw) row[i] = 0;
    row[ValidBits] = HasFp;
    row[KernelCapacity] = ntw_solver::kMaxM;
    row[LimitRaw] = limit;
    memcpy(row + ThresholdBits, threshold, sizeof(U));
    row[FlagLow] = g_rankFlag & 255u; row[OriginRaw] = static_cast<U>(g_origin);
    row[AssignmentDepth] = g_assignDepth; row[Route2Depth] = t_rankDepth;
    row[ImageDelta] = g_delta; row[SelectedIndexRaw] = g_rankSelected;
    if (g_assignDepth) { row[MemberCount] = g_curMembers; row[ValidBits] |= HasMembers; }
    const U b = static_cast<U>(reinterpret_cast<uintptr_t>(begin)), e = static_cast<U>(reinterpret_cast<uintptr_t>(end));
    if (b && e > b && (e - b) % sizeof(Entry12) == 0) {
        row[SuffixCount] = (e - b) / sizeof(Entry12); row[ValidBits] |= HasSuffix;
    }
    AdmissionAdd(g_admission[2]);
    U i = 0;
    for (; i < g_admission[9]; ++i) {
        U* const mode = g_admission + kCensusHeaderWords + i * kCensusFpWords;
        if (mode[0] == row[CwRaw] && mode[1] == (row[MxcsrRaw] & 0xFFC0u)) break;
    }
    if (i == kCensusFpModes) { AdmissionAdd(g_admission[10]); return; }
    U* const mode = g_admission + kCensusHeaderWords + i * kCensusFpWords;
    if (i == g_admission[9]) {
        ++g_admission[9]; mode[0] = row[CwRaw]; mode[1] = row[MxcsrRaw] & 0xFFC0u; mode[2] = row[MxcsrRaw];
    }
    mode[3] |= row[MxcsrRaw] & 0x3Fu; AdmissionAdd(mode[4]);
}
__declspec(noinline) void AdmissionSize(U offset, bool valid, U value, bool buckets) {
    U* const stats = g_admission + offset;
    if (!valid) { AdmissionAdd(stats[1]); return; }
    if (!stats[0] || value < stats[2]) stats[2] = value;
    if (!stats[0] || value > stats[3]) stats[3] = value;
    AdmissionAdd(stats[0]);
    if (buckets) AdmissionAdd(stats[4 + (value == 0 ? 0 : value <= 64 ? 1 : value <= 256 ? 2 :
                                       value <= 800 ? 3 : value <= 1600 ? 4 : 5)]);
}
__declspec(noinline) void AdmissionComplete(ntw_rank::Observation& observation, ntw_rank::Reason reason) {
    using namespace ntw_rank;
    U* const row = observation.words;
    row[AdmissionReason] = reason;
    AdmissionAdd(g_admission[3]);
    if (row[ValidBits] != 0x7FFu) AdmissionAdd(g_admission[4]);
    AdmissionSize(16, (row[ValidBits] & HasSuffix) != 0, row[SuffixCount], true);
    AdmissionSize(26, (row[ValidBits] & HasMembers) != 0, row[MemberCount], true);
    AdmissionSize(36, (row[ValidBits] & HasEntries) != 0, row[EntryCount], true);
    AdmissionSize(46, (row[ValidBits] & HasSlots) != 0, row[SlotCount], true);
    AdmissionSize(56, (row[ValidBits] & HasPrefix) != 0, row[PrefixCount], false);
    U i = 0;
    for (; i < g_admission[5]; ++i) {
        const U* const tuple = g_admission + kCensusHeaderWords + kCensusFpModes * kCensusFpWords + i * kCensusTupleWords;
        U j = 1; for (; j < kCensusTupleWords && tuple[j] == row[j]; ++j) {}
        if (j == kCensusTupleWords) break;
    }
    if (i == kCensusTuples) { AdmissionAdd(g_admission[6]); return; }
    U* const tuple = g_admission + kCensusHeaderWords + kCensusFpModes * kCensusFpWords + i * kCensusTupleWords;
    if (i == g_admission[5]) {
        ++g_admission[5]; for (U j = 1; j < kCensusTupleWords; ++j) tuple[j] = row[j];
    }
    AdmissionAdd(tuple[0]);
}
bool RankMode() { return g_mode == ModeRank || g_mode == ModeRankLimited; }
void RankAdd(RankWord word, U amount = 1) {
    if (g_rank[word] > 0xFFFFFFFFu - amount) { g_rank[word] = 0xFFFFFFFFu; g_rank[RankOverflow] = 1; }
    else g_rank[word] += amount;
}

struct Totals {
    u64 ticks, seen, flag1, kernel, flag0, foreign, fallback[8], compares, mismatchSolves, mismatchEntries, mismatchEax, assignCalls,
        r1, r1b, r2, nativeQ, kernelQ, evals, distinct, iterations, swaps, removals, observerQ, membersSum, hist[6],
        scans, gatherQ, profN, profCostQ, profLoopQ, profTotalQ, direct, empty, cacheAssignCalls, cacheSolvedKernel, cmdAssignCalls, cmdSolvedKernel;   // gather/cost/loop/total are raw rdtsc ticks
    u64 limitedQ, assignScopeQ, assignScopeCalls;   // census-only (CensusSnapshot): armed only under a limitedSink / CensusProbeEnter
    U maxM, maxMembers;
};
struct TickAcc {
    u64 solves, nativeQ, kernelQ, evals, distinct, iterations, swaps, solvedKernel, fallbacks;
    U maxM, formationCount, solveFormationCount;   // formationCount: distinct formations passing 555CEB (assign); solveFormationCount: distinct formations among the flag=1 solves
    U formations[kMaxFormations], solveFormations[kMaxFormations];
};
struct SolveRec { U tick, formation, m, evals, distinct, iterations, swaps, flags, members, eax, scans; u64 nativeQ, kernelQ, costQ, loopQ, key; };
struct TickRec { U tick, solves, formations, assignFormations, evals, distinct, iterations, maxM, solvedKernel, fallbacks, swaps; u64 nativeQ, kernelQ, key; };
Totals g_total;
TickAcc g_tick;
SolveRec g_curSolves[kTop];  U g_curCount;   // top solves of the open tick (tick id assigned at TickEnd)
SolveRec g_topSolves[kTop];  U g_topSolveCount;
TickRec g_topTicks[kTop];    U g_topTickCount;

__declspec(thread) U t_censusProbe;   // calling thread's CensusProbeEnter depth; non-zero only inside the residual's routed GateAssign (census)
LONGLONG Now() { LARGE_INTEGER t; QueryPerformanceCounter(&t); return t.QuadPart; }
U Sat(u64 v) { return v > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<U>(v); }
U Us(u64 q) { return g_frequency.QuadPart ? Sat(q * 1000000ull / static_cast<u64>(g_frequency.QuadPart)) : 0; }
// rdtsc ticks -> us with the rate QPC-calibrated at Start (the kernel reports raw TSC ticks).
U TscUs(u64 ticks) { return g_tscPerSecond ? Sat(static_cast<u64>(static_cast<double>(ticks) * 1.0e6 / static_cast<double>(g_tscPerSecond))) : 0; }
U Bits(U address) { return *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(address)); }
U V(U preferred) { return preferred + g_delta; }
U FnAddress(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }

template <class T> void InsertTop(T* table, U& count, const T& rec) {
    U at = count;
    if (count < kTop) ++count;
    else if (table[kTop - 1].key >= rec.key) return;
    else at = kTop - 1;
    while (at > 0 && table[at - 1].key < rec.key) { table[at] = table[at - 1]; --at; }
    table[at] = rec;
}
U Bucket(U m) { return m <= 16 ? 0 : m <= 64 ? 1 : m <= 128 ? 2 : m <= 256 ? 3 : m <= 512 ? 4 : 5; }
void NoteDistinct(U* list, U& count, U formation) {
    for (U i = 0; i < count && i < kMaxFormations; ++i) if (list[i] == formation) return;
    if (count < kMaxFormations) list[count] = formation;
    ++count; // keeps counting past the table (a saturated tick reports its formation count, not a distinct set)
}
void NoteFormation(U formation) { NoteDistinct(g_tick.formations, g_tick.formationCount, formation); }
// Folds one flag=1 solve into the totals, the tick accumulator and the open tick's top-solve list.
void Record(U m, const ntw_solver::Counters& c, u64 nativeQ, u64 kernelQ, U flags, U eax, bool published=false) {
    namespace sm=kntwr_army_samples;
    if (sm::insideUnit) {
        ++sm::cost.byOrigin[U(g_origin)];
        if (published) ++sm::cost.publishedByOrigin[U(g_origin)];
        else if (g_origin==Origin::Cache && sm::lazyMoves) sm::LazyCount(sm::LazyMiss);
    }
    if (g_origin == Origin::Cache) {
        flags |= 0x200u;
        if (flags & 2u) ++g_total.cacheSolvedKernel;
    } else if (g_origin == Origin::Command) {
        flags |= 0x400u;
        if (flags & 2u) ++g_total.cmdSolvedKernel;
    }
    g_total.nativeQ += nativeQ; g_total.kernelQ += kernelQ;
    kntwr_unit_phases::solves.q += nativeQ + kernelQ;
    kntwr_army_samples::SolveElapsed(kntwr_army_samples::FormationSolve,nativeQ+kernelQ,c.iterations);
    kntwr_unit_phases::solves.iterations += c.iterations;
    if (g_pruneSearch) kntwr_army_samples::Add((flags & 2u) && !c.telemetry ?
        kntwr_army_samples::Search : kntwr_army_samples::SearchFallback);
    if (g_indexSearch) kntwr_army_samples::Add((flags & 2u) && !c.telemetry ?
        kntwr_army_samples::Index : kntwr_army_samples::IndexFallback);
    g_total.evals += c.evals; g_total.distinct += c.distinct; g_total.iterations += c.iterations;
    g_total.swaps += c.swaps; g_total.removals += c.removals;
    if (m) ++g_total.hist[Bucket(m)];
    if (m > g_total.maxM) g_total.maxM = m;
    NoteDistinct(g_tick.solveFormations, g_tick.solveFormationCount, g_curFormation);
    ++g_tick.solves; g_tick.nativeQ += nativeQ; g_tick.kernelQ += kernelQ;
    g_tick.evals += c.evals; g_tick.distinct += c.distinct; g_tick.iterations += c.iterations; g_tick.swaps += c.swaps;
    if (flags & 2u) ++g_tick.solvedKernel;
    if (flags & 8u) ++g_tick.fallbacks;
    if (m > g_tick.maxM) g_tick.maxM = m;
    // Kernel phases (default kSimd policy; the table fill is INCLUDED in loopTicks): cost phase = gather + table fill, loop phase = the rest of the loop.
    const u64 costQ = c.gatherTicks + c.fillTicks, loopQ = c.loopTicks > c.fillTicks ? c.loopTicks - c.fillTicks : 0;
    if ((flags & 2u) || (flags & 4u)) { // the kernel produced a result
        g_total.scans += c.scans; g_total.gatherQ += c.gatherTicks;
        ++g_total.profN; g_total.profCostQ += costQ; g_total.profLoopQ += loopQ; g_total.profTotalQ += c.totalTicks;
    }
    SolveRec r = {};
    r.formation = g_curFormation; r.m = m; r.evals = c.evals; r.distinct = c.distinct; r.iterations = c.iterations; r.swaps = c.swaps;
    r.flags = flags; r.members = g_curMembers; r.eax = eax; r.nativeQ = nativeQ; r.kernelQ = kernelQ;
    r.scans = ((flags & 6u) ? c.scans : 0);
    if (flags & 6u) { r.costQ = costQ; r.loopQ = loopQ; }
    r.key = (nativeQ ? nativeQ : kernelQ) | ((flags & 0x100u) ? (1ull << 63) : 0);
    InsertTop(g_curSolves, g_curCount, r);
}
void CountFallback(U reason) {
    if (reason >= 1 && reason <= 7) ++g_total.fallback[reason];
}
// Time the native limited solve for callback peaks or the storm sink, not the unlimited solver tables.
U NativeLimited(NativeSolve native, const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr) {
    const LimitedSink sink = g_limitedSink;
    if (!sink && !kntwr_army_samples::storage && !kntwr_unit_phases::timingEnabled)
        return native(ctx, edx, begin, end, limit, thr);
    const LONGLONG t0 = Now();
    const U eax = native(ctx, edx, begin, end, limit, thr);
    const LONGLONG t1 = Now();
    kntwr_unit_phases::solves.q += t1 - t0;
    kntwr_army_samples::SolveElapsed(kntwr_army_samples::NativeStep,t1-t0,limit==1);
    if (limit == 1) ++kntwr_unit_phases::solves.iterations;
    if (sink) {
        g_total.limitedQ += static_cast<u64>(t1 - t0);
        sink(static_cast<u64>(t1 - t0));
    }
    return eax;
}
bool RankEpoch() {
    return g_tickOwnerPtr && g_epochMaskPtr && g_routedMask &&
        *reinterpret_cast<const volatile long*>(static_cast<uintptr_t>(g_tickOwnerPtr)) == static_cast<long>(GetCurrentThreadId()) &&
        (*reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(g_epochMaskPtr)) & g_routedMask);
}
U RankSolve(NativeSolve native, const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr,
            ntw_rank::Observation* observation) {
    RankAdd(RankSolveEntries);
    ntw_rank::Reason reason = ntw_rank::Ok;
    if (g_assignDepth != 1 || g_origin != Origin::Ordinary || GetCurrentThreadId() != g_ownerTid ||
        t_rankDepth != 1 || !RankEpoch()) reason = ntw_rank::Route;
    else if (g_mode == ModeRankLimited ? (limit != 1 || (g_rankFlag & 255u) != 0 || thr != 16.0f)
                                       : (limit != 0 || (g_rankFlag & 255u) != 1)) reason = ntw_rank::Limit;
    else if (static_cast<int32_t>(g_rankSelected) < -1 ||
             (static_cast<int32_t>(g_rankSelected) >= 0 && g_rankSelected >= g_curMembers)) reason = ntw_rank::Range;
    ntw_rank::Work work = {};
    if (reason == ntw_rank::Ok) {
        g_rank[RankPending] = 1;
        __try {
            reason = ntw_rank::Run(g_env, g_delta, g_curFormation, g_rankSlots, g_rankEntries, ctx, begin, end, thr, work,
                                   g_mode == ModeRankLimited, observation);
        } __finally {
            g_rank[RankPending] = 0;
            RankAdd(RankValidationMembers, work.validation);
            RankAdd(RankPairCostCalls, work.pairCosts);
            if (AbnormalTermination()) RankAdd(RankFaults);
        }
    }
    if (observation) AdmissionComplete(*observation, reason);
    if (reason == ntw_rank::Ok) {
        const U count = static_cast<U>((reinterpret_cast<uintptr_t>(end) - reinterpret_cast<uintptr_t>(begin)) / sizeof(*begin));
        RankAdd(RankEligible); RankAdd(RankCommits); RankAdd(RankBypassedSearch);
        RankAdd(RankMembers, count); RankAdd(RankMaterializedEntries, count);
        if (count > g_rank[RankMaxMembers]) g_rank[RankMaxMembers] = count;
        // Limited policy consumes one native iteration; neither native outer caller consumes solver EAX.
        return work.done;
    }
    RankAdd(RankRefused);
    if (reason == ntw_rank::Fault) RankAdd(RankFaults);
    else RankAdd(static_cast<RankWord>(RankReasonRange + static_cast<U>(reason) - 1));
    RankAdd(RankOldSolverCalls);
    if (limit) ++g_total.flag0; // Only actual native limited work contributes to Flag0Native.
    return limit ? NativeLimited(native, ctx, edx, begin, end, limit, thr) : native(ctx, edx, begin, end, limit, thr);
}
} // namespace

// ---- host gates (bound into the SOLVER clones)
// 18F12AA / the shim's tail jump: the 0x502770 call (thiscall ECX = ctx, four stack arguments, ret 0x10, EAX = (iterations & ~0xFF) | done).
static U RunSolve(const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr) {
    const NativeSolve native = reinterpret_cast<NativeSolve>(g_nativeSolve);
    const bool viaShim = g_viaShim != 0; // set by SolveShim's forward path just before it jumps here; 18F12AA's direct call leaves it clear
    g_viaShim = 0;
    if (g_started && RankMode()) {
        ntw_rank::Observation observation;
        ntw_rank::Observation* sample = nullptr;
        // The tick-owner lease outlives this callback; snapshots run after it returns or unwinds.
        if (g_admissionCensus) {
            CaptureAdmissionFp(&observation);
            if (__readfsdword(0x24) == g_ownerTid && RankEpoch()) {
                AdmissionBegin(observation, begin, end, limit, &thr);
                sample = &observation;
            } else if (static_cast<U>(_InterlockedIncrement(&g_admissionUnowned)) == 0) {
                _InterlockedExchange(&g_admissionUnownedOverflow, 1);
            }
        }
        ++g_total.seen;
        if (!viaShim) ++g_total.direct;
        if (!limit) ++g_total.flag1;
        return RankSolve(native, ctx, edx, begin, end, limit, thr, sample);
    }
    if (!g_started || !g_assignDepth || GetCurrentThreadId() != g_ownerTid) {
        if (g_started) ++g_total.foreign;
        return native(ctx, edx, begin, end, limit, thr);
    }
    ++g_total.seen;
    if (!viaShim) ++g_total.direct;
    if (g_mode == ModeForward) { if (limit != 0) { ++g_total.flag0; return NativeLimited(native, ctx, edx, begin, end, limit, thr); } ++g_total.flag1; return native(ctx, edx, begin, end, limit, thr); } // workers/chain oracle: every missed solve stays native
    if (limit != 0) { ++g_total.flag0; return NativeLimited(native, ctx, edx, begin, end, limit, thr); }
    ++g_total.flag1;
    if (begin == end) { ++g_total.empty; return native(ctx, edx, begin, end, limit, thr); } // empty range (data may be null): nothing to solve, no kernel call
    const uintptr_t b = reinterpret_cast<uintptr_t>(begin), e = reinterpret_cast<uintptr_t>(end);
    const bool rangeOk = e >= b && (e - b) % sizeof(Entry12) == 0;
    const U m = rangeOk ? static_cast<U>((e - b) / sizeof(Entry12)) : 0;
    ntw_solver::Counters c = {};
    c.profile = 0; // census mode forces the scalar loop; shadow and memo both run the shipping (kSimd) path, so distinct stays 0 (evals/scans/swaps/iterations are native-exact)
    c.telemetry = g_limitedSink ? 1u : 0u; // exact packed-loop evals/scans only when the storm census is wired; default ships the fast loop (both read 0)
    if (!rangeOk || m > ntw_solver::kMaxM) { // out of the kernel contract before any work: the native solver runs, counted
        c.fallback = rangeOk ? ntw_solver::kReasonTooLarge : ntw_solver::kReasonRange;
        CountFallback(c.fallback);
        const LONGLONG t0 = Now();
        const U eax = native(ctx, edx, begin, end, limit, thr);
        const u64 q = static_cast<u64>(Now() - t0);
        Record(m, c, q, 0, 1u | 8u | (c.fallback << 4), eax);
        return eax;
    }
    if (g_mode == ModeShadow) {
        const LONGLONG t0 = Now();
        memcpy(g_shadowCopy, begin, static_cast<size_t>(m) * sizeof(Entry12));
        const LONGLONG t1 = Now();
        const U eax = native(ctx, edx, begin, end, limit, thr);   // authoritative
        const LONGLONG t2 = Now();
        U kernelEax = 0;
        const ntw_solver::Outcome out = ntw_solver::SolveCopy(*g_ws, g_env, ctx, g_shadowCopy, g_shadowCopy + m, limit, thr, &kernelEax, &c);
        const LONGLONG t3 = Now();
        U flags = 1u | 4u;
        U mismatchEntries = 0;
        if (out != ntw_solver::kSolved) {
            flags = 1u | 8u | (c.fallback << 4);
            CountFallback(c.fallback);
        } else {
            ++g_total.compares;
            for (U i = 0; i < m; ++i)
                if (memcmp(&g_shadowCopy[i], &begin[i], sizeof(Entry12)) != 0) ++mismatchEntries;
            const bool eaxDiffers = kernelEax != eax;
            if (mismatchEntries || eaxDiffers) {
                flags |= 0x100u;
                ++g_total.mismatchSolves;
                g_total.mismatchEntries += mismatchEntries;
                if (eaxDiffers) ++g_total.mismatchEax;
            }
        }
        const LONGLONG t4 = Now();
        g_total.observerQ += static_cast<u64>((t1 - t0) + (t4 - t3));
        Record(m, c, static_cast<u64>(t2 - t1), static_cast<u64>(t3 - t2), flags, eax);
        return eax;
    }
    // memo: the kernel replaces the native solver; kFallback wrote nothing, so the native solver runs on pristine state
    U eax = 0;
    const LONGLONG t0 = Now();
    namespace sm=kntwr_army_samples;
    const bool consumed=kntwr_army_settled::Consume(g_curFormation,g_env,ctx,begin,m,thr,eax,c,g_origin==Origin::Cache);
    const auto out=consumed ? ntw_solver::kSolved : ntw_solver::SolveWith(SearchPolicy(),
        true, *g_ws, g_env, ctx, begin, end, limit, thr, &eax, &c);
    const LONGLONG t1 = Now();
    if (c.seedResult==ntw_solver::SeedHigher) {
        sm::Accumulate(sm::FormationHigher);
        sm::Accumulate(sm::FormationHigherUs,U(sm::Micros(t1-t0)));
        if (sm::insideUnit) { ++sm::cost.high; sm::cost.highQ+=t1-t0; }
    }
    if (g_env.searchGroups && m>=384) kntwr_army_samples::Note(c.grouped ?
        kntwr_army_samples::LocalSearch : kntwr_army_samples::LocalMiss);
    if (g_env.steep && m>=128) kntwr_army_samples::Count(c.steep ?
        kntwr_army_samples::Steep : kntwr_army_samples::SteepMiss);
    if (g_env.spatialSeed && m>=128) {
        kntwr_army_samples::Add(c.seeded ? kntwr_army_samples::Seed : kntwr_army_samples::SeedFallback);
        kntwr_army_samples::SeedOutcome(false,c.seedResult);
    }
    if (!consumed && g_env.rows && m>=128) kntwr_army_samples::Add(out==ntw_solver::kSolved ?
        kntwr_army_samples::ParallelRows : kntwr_army_samples::SerialRows);
    if (out == ntw_solver::kSolved) {
        ++g_total.kernel;
        Record(m, c, 0, static_cast<u64>(t1 - t0), 1u | 2u, eax,consumed);
        return eax;
    }
    CountFallback(c.fallback);
    const LONGLONG t2 = Now();
    eax = native(ctx, edx, begin, end, limit, thr);
    const LONGLONG t3 = Now();
    Record(m, c, static_cast<u64>(t3 - t2), static_cast<u64>(t1 - t0), 1u | 8u | (c.fallback << 4), eax);
    return eax;
}
U __fastcall SolveGate(const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr) {
    if (!kntwr_unit_phases::inQueue) return RunSolve(ctx, edx, begin, end, limit, thr);
    const LONGLONG start = Now();
    const U result = RunSolve(ctx, edx, begin, end, limit, thr);
    kntwr_unit_phases::Record(limit ? KNTWR_FORM_PHASE_queue_limited : KNTWR_FORM_PHASE_queue_unlimited, Now() - start);
    return result;
}

// 537442/537500/537675 ask the same pure role question on two passes. Read each
// scattered man once, partitioning pointers from opposite ends of local scratch.
// Only an already-sized vector can skip the native growth/copy/free sequence.
static bool PackAssignment(U f, U n, U slots, U entries, U selected) {
    if (!n || n > ntw_solver::kMaxM || Bits(slots + 8) != n || Bits(entries + 4) < n ||
        (selected != 0xFFFFFFFFu && selected >= n)) return false;
    const U data = Bits(slots + 12), members = Bits(f + 0x1C), unit = Bits(f + 0x510);
    auto* const rows = reinterpret_cast<Entry12*>(Bits(entries + 12));
    if (!data || !members || !unit || !rows) return false;
    const U normal = V(0x1333714), officer = V(0x134841C);
    if (Bits(normal + 0xF4) != V(0x64FA80) || Bits(normal + 0xA8) != V(0x461180)) return false;
    // Only a validated projection may replace the tagged officer overlay.
    // Otherwise leave 18F0200 and 18F1200 together on the native path.
    const U layout = selected == 0xFFFFFFFFu ? Bits(f + 0x628) : 0;
    const U side = layout && Bits(Bits(layout) + 0x24) == V(0x18ED200) ? Bits(unit + 0x2C) : 0;
    const bool overlay = side && Bits(side + 0x1C) == 2;
    const bool tail = reinterpret_cast<U(__thiscall*)(void*)>(V(0x54C8B0))(reinterpret_cast<void*>(unit)) != 0;
    namespace qs = kntwr_army_queue_slots;
    namespace sm = kntwr_army_samples;
    if (sm::batch && qs::limited && qs::command) {
        const auto begin=Now();
        if (tail && !sm::projected) sm::Note(sm::RowTail);
        else if (!ntw_solver::ListInitialized(g_env) || g_env.listGlobal[1] || g_env.listGlobal[0]<n) sm::Note(sm::RowList);
        else if (qs::CommitPacked(f,slots,rows,selected,n,overlay,tail)) {
            *reinterpret_cast<U*>(entries+8)=n;
            sm::Add(sm::Packed);
            sm::Add(sm::Limited);
            const auto elapsed=Now()-begin;
            kntwr_unit_phases::solves.q+=elapsed;
            sm::SolveElapsed(sm::ProjectedStep,elapsed,1);
            ++kntwr_unit_phases::solves.iterations;
            return true;
        }
        sm::Add(sm::PackedFallback);
        if (sm::stageRows) sm::Count(sm::SnapshotMiss);
    }
    U packed[ntw_solver::kMaxM], freeCount = 0, anchored = n, chosen = 0, selectedAnchor = n;
    for (U i = 0; i < n; ++i) {
        const U man = Bits(members + 4*i);
        const U vt = Bits(man);
        if (vt == normal) {
            if (i == selected) chosen = man;
            else packed[freeCount++] = man;
        } else {
            if (Bits(vt + 0xF4) != V(0x64FA80) || Bits(vt + 0xA8) != V(0x4470B0)) return false;
            if (overlay && vt == officer && Bits(man + 0x66C) - 0x57460001u < 2) return false;
            packed[--anchored] = man;
            if (i == selected) selectedAnchor = anchored;
        }
    }
    U count = 0;
    auto append = [&](U man) {
        rows[count] = {man, data + 36*count, 0.0f};
        ++count;
    };
    if (!tail) for (U i = n; i > anchored; ) append(packed[--i]);
    if (chosen) append(chosen);
    const U prefix = count;
    for (U i = 0; i < freeCount; ++i) append(packed[i]);
    auto& size = *reinterpret_cast<U*>(entries + 8);
    size = count;
    if (prefix == n) return true; // 537613: no trampoline, no tail
    const float ctx[] = {0.0f, FLT_MAX};
    bool predicted = false;
    if (qs::limited && qs::command) {
        // Growth and static initialization are observable. Only replace the
        // solve when the native list already has enough space and is idle.
        const auto begin = Now();
        predicted = ntw_solver::ListInitialized(g_env) && !g_env.listGlobal[1] &&
            g_env.listGlobal[0] >= count-prefix && qs::CommitLimited(f, slots, rows, prefix, count);
        kntwr_army_samples::Add(predicted ? kntwr_army_samples::Limited : kntwr_army_samples::LimitedFallback);
        if (predicted) {
            const auto elapsed=Now()-begin;
            kntwr_unit_phases::solves.q+=elapsed;
            sm::SolveElapsed(sm::ProjectedStep,elapsed,1);
            ++kntwr_unit_phases::solves.iterations;
        }
    }
    if (!predicted) {
        ++g_shimForwarded;
        g_viaShim = 1;
        SolveGate(ctx, nullptr, rows + prefix, rows + count, 1, *reinterpret_cast<const float*>(V(0x1325D48)));
    }
    if (tail) {
        // 537687 excludes a selected anchored man by index, not identity.
        for (U i = n; i > anchored; ) if (--i != selectedAnchor) append(packed[i]);
        size = count;
    }
    return true;
}
// Common assignment scope: both the ordinary 555CEB route and the formerly native cache assignment use the same solver gates.
U RunAssign(void* formation, void* edx, U a1, U a2, U a3, U a4, U target, Origin origin, bool workerR2 = false) {
    const U f = static_cast<U>(reinterpret_cast<uintptr_t>(formation));
    const U members = Bits(f + kMembersOffset);
    ++g_total.assignCalls; g_total.membersSum += members;
    if (origin != Origin::Ordinary || (a2 & 255u)) kntwr_army_queue_slots::Invalidate(f);
    if (origin == Origin::Cache) ++g_total.cacheAssignCalls;
    else if (origin == Origin::Command) ++g_total.cmdAssignCalls;
    if (members > g_total.maxMembers) g_total.maxMembers = members;
    NoteFormation(f);
    const U savedFormation = g_curFormation, savedMembers = g_curMembers;
    const Origin savedOrigin = g_origin;
    const U savedSlots = g_rankSlots, savedEntries = g_rankEntries, savedFlag = g_rankFlag, savedSelected = g_rankSelected;
    const U rankFaultsBefore = g_rank[RankFaults];
    if (RankMode()) {
        RankAdd(RankAssignmentEntries);
        g_rankSlots = a1; g_rankFlag = a2; g_rankEntries = a3; g_rankSelected = a4;
    }
    g_origin = origin;
    const bool censusTimed = t_censusProbe && !g_assignDepth; // census only: outermost scope inside the routed GateAssign (default: one TLS load + test, no QPC)
    if (!g_assignDepth++) g_ownerTid = GetCurrentThreadId();
    g_curFormation = f; g_curMembers = members;
    const bool queueTimed = kntwr_unit_phases::inQueue;
    const LONGLONG scopeT0 = censusTimed || queueTimed ? Now() : 0;
    U r = 0;
    bool committed = false;
    __try {
        if (workerR2)
            committed = kntwr_army_solver_workers::TryCommitR2(formation, a1, a2, a3, static_cast<int32_t>(a4), &r);
        else if (origin == Origin::Command)
            committed = kntwr_army_solver_workers::TryCommit(formation, a1, a2, a3, static_cast<int32_t>(a4), &r);
        if (!committed && g_queuePack && origin == Origin::Ordinary && !(a2 & 255u)) {
            committed = PackAssignment(f, members, a1, a3, a4); // 555CFD overwrites EAX before use.
            auto& counter = g_packCounts[committed ? 0 : 1];
            const U value = counter.load(std::memory_order_relaxed);
            if (value != UINT32_MAX) counter.store(value + 1, std::memory_order_relaxed);
        }
        if (!committed) r = reinterpret_cast<NativeAssign>(target)(formation, edx, a1, a2, a3, a4);
    } __finally {
        if (RankMode() && AbnormalTermination() && g_rank[RankFaults] == rankFaultsBefore) RankAdd(RankFaults);
        if (censusTimed || queueTimed) {
            const u64 elapsed = static_cast<u64>(Now() - scopeT0);
            if (censusTimed) { g_total.assignScopeQ += elapsed; ++g_total.assignScopeCalls; }
            if (queueTimed) kntwr_unit_phases::Record(KNTWR_FORM_PHASE_queue_assign, elapsed);
        }
        if (g_assignDepth) --g_assignDepth;
        g_curFormation = savedFormation; g_curMembers = savedMembers;
        g_rankSlots = savedSlots; g_rankEntries = savedEntries; g_rankFlag = savedFlag;
        g_rankSelected = savedSelected;
        g_origin = savedOrigin;
    }
    return r;
}
// 555CEB: ECX = formation, four stack arguments, ret 0x10.
U __fastcall AssignGate(void* formation, void* edx, U a1, U a2, U a3, U a4) {
    const U command = g_pendingCommand; // 57B021 or the explicit-selection 57AFF3 path
    g_pendingCommand = 0;
    if (!g_started) return reinterpret_cast<NativeAssign>(g_nativeAssign)(formation, edx, a1, a2, a3, a4);
    // R2's 0x576B3D container and native 0x555CD5 layout generation have completed at this existing 0x555CEB hook.
    // Only the assignment solves are parked; PrepareRoute2 returns false outside the exact 0x581AE0 scope.
    const bool workerR2 = !RankMode() && kntwr_army_solver_workers::PrepareRoute2(formation, a1, a2, a3, static_cast<int32_t>(a4));
    const auto before = g_total.kernel;
    const U result = RunAssign(formation, edx, a1, a2, a3, a4, g_cloneAssign, command ? Origin::Command : Origin::Ordinary, workerR2);
    if (command == 2) kntwr_army_samples::Add(g_total.kernel != before ?
        kntwr_army_samples::Assignment : kntwr_army_samples::AssignmentFallback);
    return result;
}
// 57AC3B: replay the fully pinned 539C90 wrapper. Run 15 selects its stock 5373F0 or overlaid 18F0A00 target.
// Keep the native 4B4A50 call and argument order; neither the cache vector nor its allocation/free lifetime is changed here.
U __fastcall CacheAssignGate(void* cache, void* edx, U slots, U flag, U entries) {
    if (!g_started) return reinterpret_cast<NativeCacheAssign>(V(0x539C90))(cache, edx, slots, flag, entries);
    void* formation = reinterpret_cast<NativeFormation>(V(0x4B4A50))(cache, edx);
    const auto before = g_total.kernel;
    const U result = RunAssign(formation, edx, slots, flag, entries, 0xFFFFFFFFu, g_cacheCloneAssign, Origin::Cache);
    if (FnAddress(_ReturnAddress()) == g_cacheReturn) kntwr_army_samples::Add(g_total.kernel != before ?
        kntwr_army_samples::Assignment : kntwr_army_samples::AssignmentFallback);
    return result;
}
// 53765A: the call of the .aistbl trampoline 18F0D00, replayed instruction for instruction (same pushes, same frame offsets); only the
// compared return address differs: the SOLVER_18F0A00 clone's. Suppression returns with EAX and EFLAGS restored; otherwise the registers,
// flags and stack are exactly what the native `jmp 0x502770` leaves, and control passes to SolveGate.
__declspec(naked) void SolveShim() {
    __asm {
        pushfd
        push eax
        mov eax, dword ptr [g_shimExpected]
        cmp dword ptr [esp + 0x58], eax
        jne forward
        mov eax, dword ptr [esp + 0x24]
        cmp dword ptr [eax - 8], 1
        jne forward
        inc dword ptr [g_shimSuppressed]
        pop eax
        popfd
        ret 0x10
    forward:
        inc dword ptr [g_shimForwarded]
        mov dword ptr [g_viaShim], 1
        pop eax
        popfd
        jmp dword ptr [g_gateAddress]
    }
}

// Both ranged-assignment callers pass the same unrestricted search. Unlike
// 502770, 502C50 scores soldier targets and owns a separate static scratch list.
U __fastcall TargetSolve(const float* ctx, void* edx, Entry12* begin, Entry12* end, U limit, float thr) {
    namespace sm = kntwr_army_samples;
    const auto start = Now();
    ntw_solver::Env env = g_env;
    env.listGlobal = reinterpret_cast<U*>(V(0x14A4134));
    env.listGuard = g_targetGuard;
    ntw_solver::Counters c{};
    U eax = 0;
    const bool solved = !limit && thr == FLT_MAX &&
        ntw_solver::SolveTargets(SearchPolicy(), *g_ws, env, ctx, begin, end, &eax, &c) == ntw_solver::kSolved;
    const U n=(reinterpret_cast<U>(end)-reinterpret_cast<U>(begin))/sizeof(*begin);
    if (n>sm::counts[sm::LargestTarget]) sm::counts[sm::LargestTarget]=n;
    if (n>ntw_solver::kMaxM) sm::Add(solved ? sm::WideTargets : sm::WideFallback);
    if (!solved) {
        sm::Add(static_cast<sm::Word>(sm::TargetReason+c.fallback));
        eax = reinterpret_cast<NativeSolve>(g_targetNative)(ctx, edx, begin, end, limit, thr);
    }
    if (env.searchGroups && n>=384) sm::Note(c.grouped ? sm::LocalSearch : sm::LocalMiss);
    if (env.spatialSeed && n>=128) {
        sm::Add(c.seeded ? sm::TargetSeed : sm::TargetSeedFallback);
        sm::SeedOutcome(true,c.seedResult);
    }
    if (env.rows && n>=128) sm::Add(solved ? sm::ParallelRows : sm::SerialRows);
    const auto elapsed=Now()-start;
    if (c.seedResult==ntw_solver::SeedTooFew) {
        sm::Accumulate(sm::RangedFew);
        sm::Accumulate(sm::RangedFewUs,U(sm::Micros(elapsed)));
        if (sm::insideUnit) { ++sm::cost.few; sm::cost.fewQ+=elapsed; }
    }
    kntwr_unit_phases::solves.q+=elapsed;
    sm::SolveElapsed(sm::RangedSolve,elapsed,c.iterations);
    kntwr_unit_phases::solves.iterations += c.iterations;
    sm::Add(solved ? sm::Target : sm::TargetFallback);
    return eax;
}

// 810C9C passes a stack result distinct from the formation. 555EA0 calls
// 5A3820(node,0), then 7F05F0 once per ordered member (+1C, count +18).
// With no successor (node+8), 816E40, 47B420 and 10D0900 always return
// the same start (+8C,+90) and end (+84,+88). 7F063C gets mode zero;
// only man+48/+50 and the running maximum vary. 7F06AE/6BF are SQRTSS
// and DIVSS, not x87. Preserve both multiplies by inv before the dot.
bool TerminalCursor(U f,U* out,U node) {
    namespace sm=kntwr_army_samples;
    if (!sm::insideUnit || !node || sm::D(node+8) || (_mm_getcsr()&0x1F80)!=0x1F80) return false;
    const U n=sm::D(f+0x18);
    const auto* men=reinterpret_cast<const U*>(sm::D(f+0x1C));
    const auto startX=_mm_set1_ps(sm::F(node+0x8C)),startZ=_mm_set1_ps(sm::F(node+0x90));
    const auto dx=_mm_sub_ps(_mm_set1_ps(sm::F(node+0x84)),startX);
    const auto dz=_mm_sub_ps(_mm_set1_ps(sm::F(node+0x88)),startZ);
    const auto zero=_mm_setzero_ps(),one=_mm_set1_ps(1.f);
    const auto length=_mm_sqrt_ss(_mm_add_ss(_mm_mul_ss(dx,dx),_mm_mul_ss(dz,dz)));
    if (!_mm_comigt_ss(length,zero)) return false;
    const auto scalar=_mm_div_ss(one,length);
    const auto inv=_mm_shuffle_ps(scalar,scalar,0);
    const auto ux=_mm_mul_ps(dx,inv),uz=_mm_mul_ps(dz,inv);
    auto best=zero;
    for (U i=0;i<n;i+=4) {
        // Repeat the last lane in a short block; an identical final
        // candidate is idempotent even when the maximum is signed zero.
        const U a=men[i],b=i+1<n ? men[i+1] : a,c=i+2<n ? men[i+2] : b,d=i+3<n ? men[i+3] : c;
        const auto x=_mm_setr_ps(sm::F(a+0x48),sm::F(b+0x48),sm::F(c+0x48),sm::F(d+0x48));
        const auto z=_mm_setr_ps(sm::F(a+0x50),sm::F(b+0x50),sm::F(c+0x50),sm::F(d+0x50));
        const auto tx=_mm_mul_ps(_mm_mul_ps(_mm_sub_ps(x,startX),inv),ux);
        const auto tz=_mm_mul_ps(_mm_mul_ps(_mm_sub_ps(z,startZ),inv),uz);
        const auto t=_mm_min_ps(_mm_max_ps(zero,_mm_add_ps(tz,tx)),one);
        // 7F073C can reject even this single segment (NaN or overflow).
        // Nothing has been published: restart natively for that case.
        const auto ex=_mm_sub_ps(_mm_add_ps(startX,_mm_mul_ps(dx,t)),x);
        const auto ez=_mm_sub_ps(_mm_add_ps(startZ,_mm_mul_ps(dz,t)),z);
        if (_mm_movemask_ps(_mm_cmplt_ps(_mm_add_ps(_mm_mul_ps(ex,ex),_mm_mul_ps(ez,ez)),_mm_set1_ps(FLT_MAX)))!=15)
            return false;
        // 7F0773 prefers the new value on equality, including +/-0.
        const auto pairs=_mm_max_ps(t,_mm_shuffle_ps(t,t,_MM_SHUFFLE(3,3,1,1)));
        best=_mm_max_ss(best,_mm_max_ss(pairs,_mm_movehl_ps(pairs,pairs)));
    }
    out[0]=node;
    out[1]=_mm_cvtsi128_si32(_mm_castps_si128(best));
    return true;
}
U* __fastcall CursorGate(U f,U edx,U* out,U path,U node) {
    namespace sm=kntwr_army_samples;
    if (TerminalCursor(f,out,node)) { sm::Compact(sm::CursorUsed); return out; }
    sm::Compact(sm::CursorMiss);
    return reinterpret_cast<decltype(&CursorGate)>(g_cursorNative)(f,edx,out,path,node);
}

// 57B021/57AFF3 call 555CA0 (five arguments); 57AC3B calls 539C90 (three).
// Tail-jump on the tick owner to the corresponding private solver entry.
// Outside that epoch, including during disarm, keep the original call ABI.
__declspec(naked) void CommandAssignGate() {
    __asm {
        cmp dword ptr [g_commandClone], 0
        je native
        push eax
        push edx
        mov eax, dword ptr [g_tickOwnerPtr]
        mov edx, dword ptr fs:[0x24]
        cmp edx, dword ptr [eax]
        jne foreign
        mov eax, dword ptr [g_epochMaskPtr]
        mov eax, dword ptr [eax]
        test eax, dword ptr [g_routedMask]
        jz foreign
        mov eax, [esp + 8]
        cmp eax, dword ptr [g_cursorReturn]
        je cursor
        cmp eax, dword ptr [g_targetReturn]
        je ranged
        cmp eax, dword ptr [g_targetReturn+4]
        je ranged
        cmp eax, dword ptr [g_cacheReturn]
        je cache
        mov dword ptr [g_pendingCommand], 1
        cmp eax, dword ptr [g_pathReturn]
        jne selected
        mov dword ptr [g_pendingCommand], 2
    selected:
        pop edx
        pop eax
        jmp dword ptr [g_commandClone]
    cache:
        pop edx
        pop eax
        jmp CacheAssignGate
    ranged:
        pop edx
        pop eax
        jmp TargetSolve
    cursor:
        pop edx
        pop eax
        jmp CursorGate
    foreign:
        pop edx
        pop eax
        lock inc dword ptr [g_cmdGateNative]
    native:
        push eax
        mov eax, [esp + 4]
        cmp eax, dword ptr [g_cursorReturn]
        je cursorNative
        cmp eax, dword ptr [g_targetReturn]
        je rangedNative
        cmp eax, dword ptr [g_targetReturn+4]
        je rangedNative
        cmp eax, dword ptr [g_cacheReturn]
        pop eax
        jne commandNative
        jmp dword ptr [g_cacheNative]
    rangedNative:
        pop eax
        jmp dword ptr [g_targetNative]
    cursorNative:
        pop eax
        jmp dword ptr [g_cursorNative]
    commandNative:
        jmp dword ptr [g_commandNative]   // 6 bytes: FF 25 <g_commandNative>
        _emit 0x4B                        // tail marker (never executed)
        _emit 0xD1
        _emit 0x92
        _emit 0x6E
        _emit 0x35
        _emit 0xA8
        _emit 0x07
        _emit 0xF2
    }
}

constexpr U kCmdSite = 0x57B021u, kCmdBody = 0x57B000u, kCmdSpan = 5;
constexpr unsigned char kCmdBodyBytes[0x29] = {   // 57B000..57B028: call 4B4A50; movss xmm0,[esp+c]; push -1; push [esp+14]; push ecx; movss [esp],xmm0; mov ecx,eax; push [esp+14] x2; call 555CA0; ret 0x10
    0xE8,0x4B,0x9A,0xF3,0xFF, 0xF3,0x0F,0x10,0x44,0x24,0x0C, 0x6A,0xFF, 0xFF,0x74,0x24,0x14, 0x51,
    0xF3,0x0F,0x11,0x04,0x24, 0x8B,0xC8, 0xFF,0x74,0x24,0x14, 0xFF,0x74,0x24,0x14,
    0xE8,0x7A,0xAC,0xFD,0xFF, 0xC2,0x10,0x00};
constexpr unsigned char kCmdTailMarker[8] = {0x4B,0xD1,0x92,0x6E,0x35,0xA8,0x07,0xF2};
// 57AFC0 is the other 555CA0 caller (51A9A0 path-ready, 576B30 path
// creation, 581200 relayout and 583185). Preserve its explicit fifth arg.
constexpr unsigned char kPathBody[] = {
    0x56,0x57,0x8B,0xF1,0xE8,0x87,0x9A,0xF3,0xFF,0x8B,0xCE,0x8B,0xF8,0xE8,0x7E,0x9A,0xF3,0xFF,
    0xFF,0x74,0x24,0x18,0xF3,0x0F,0x10,0x44,0x24,0x14,0xFF,0x74,0x24,0x18,0x8B,0x88,0x28,0x06,
    0,0,0x51,0xF3,0x0F,0x11,0x04,0x24,0xFF,0x74,0x24,0x18,0x51,0x8B,0xCF,0xE8,0xA8,0xAC,0xFD,
    0xFF,0x5F,0x5E,0xC2,0x10,0};
// Path-ready 51A530 can also enter 584E10 outside the routed R1/R2
// clones. Catch its lazy 585269 map fill; leave writeback and free native.
constexpr unsigned char kCachePrefix[] = {
    0x83,0xEC,0x10,0x53,0x55,0x57,0x8B,0xD9,0xC7,0x44,0x24,0x10,0,0,0,0,
    0x8D,0x44,0x24,0x0C,0xC7,0x44,0x24,0x14,0,0,0,0,0x50,0x6A,1,0x8D,
    0x43,0x48,0xC7,0x44,0x24,0x20,0,0,0,0,0x50,0xE8,0x50,0xF0,0xFB,0xFF};

U ResolveThunk(U fn) {
    for (U hop = 0; hop < 4; ++hop) {
        const auto p = reinterpret_cast<const unsigned char*>(static_cast<uintptr_t>(fn));
        if (p[0] != 0xE9) return fn;
        U displacement; memcpy(&displacement, p + 1, 4);
        const U next = fn + 5 + displacement;
        if (next <= fn || next - fn > 0x10000u) return 0;
        fn = next;
    }
    return 0;
}
// [begin, end) = every gate byte a frozen thread could still execute, including the final 6-byte jmp; the marker is accepted only right behind
// `FF 25 &g_commandNative`. begin == 0 on failure.
bool CommandGateRange(U& begin, U& end) {
    begin = end = 0;
    const U gate = ResolveThunk(FnAddress(reinterpret_cast<const void*>(&CommandAssignGate)));
    if (!gate) return false;
    const auto p = reinterpret_cast<const unsigned char*>(static_cast<uintptr_t>(gate));
    const U native = FnAddress(const_cast<const U*>(&g_commandNative));
    for (U offset = 6; offset + 8 <= 320; ++offset) {
        if (memcmp(p + offset, kCmdTailMarker, 8) != 0) continue;
        U target; memcpy(&target, p + offset - 4, 4);
        if (p[offset - 6] != 0xFF || p[offset - 5] != 0x25 || target != native) continue;
        begin = gate; end = gate + offset;
        return true;
    }
    return false;
}
bool BytesAre(U address, const unsigned char* want, U bytes) {
    __try { return memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(address)), want, bytes) == 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool CursorPins() {
    using kntwr_unit_phases::Body;
    unsigned char bytes[0x19A];
    constexpr uint16_t rel[]={0x7,0xCB,0x117};
    __try {
        // Check the live image after capacity routing, not the clone input.
        return BytesAre(V(0x810C9C),kCursorCall,8) && Bits(V(0x1325DB4))==0x7F7FFFFFu &&
            Body{0x555EA0,V(0x555EA0),bytes}.Pin(0x71,0xFDA364B483F44C34ull) &&
            Body{0x5A3820,V(0x5A3820),bytes}.Pin(0x16,0x1D35091410B45CE4ull) &&
            Body{0x7F05F0,V(0x7F05F0),bytes}.Pin(sizeof bytes,0x82D7423EC3FCB976ull,rel,_countof(rel),g_delta) &&
            Body{0x47B420,V(0x47B420),bytes}.Pin(7,0x22B6AE6F19B54FA4ull) &&
            Body{0x816E40,V(0x816E40),bytes}.Pin(7,0xBD3E951B2F38498Cull) &&
            Body{0x10D0900,V(0x10D0900),bytes}.Pin(0x22,0xFDBB889BB7686F27ull);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Installs `call 555CA0` -> `call CommandAssignGate` at 57B021 (8 bytes swapped atomically; the three bytes of `ret 0x10` are rewritten with themselves).
// Everything is pinned first: the complete 57B000 body (including the call's original rel32, hence its 555CA0 target).
bool InstallCommandRoute(const Binding& b) {
    if (!b.cloneCommandAssign || !b.tickOwner || !b.epochMask || !b.routedMask) return false;
    const U body = V(kCmdBody), site = V(kCmdSite);
    if (!BytesAre(body, kCmdBodyBytes, sizeof(kCmdBodyBytes))) return false;
    U gateBegin, gateEnd;
    if (!CommandGateRange(gateBegin, gateEnd)) return false;
    unsigned char to[8];
    memcpy(to, kCmdBodyBytes + (kCmdSite - kCmdBody), 8);
    to[0] = 0xE8;
    const U rel = gateBegin - (site + 5);
    memcpy(to + 1, &rel, 4);
    memcpy(g_cmdPatch, to, 8);
    g_cmdSite = site;
    g_pathReturn = V(0x57AFF8);
    g_cacheReturn = V(0x57AC40);
    g_cacheNative = V(0x539C90);
    g_commandNative = V(0x555CA0);
    g_targetNative = V(0x502C50);
    g_targetReturn[0] = V(0x5004D4);
    g_targetReturn[1] = V(0x5001B4);
    g_tickOwnerPtr = static_cast<U>(reinterpret_cast<uintptr_t>(b.tickOwner));
    g_epochMaskPtr = static_cast<U>(reinterpret_cast<uintptr_t>(b.epochMask));
    g_routedMask = b.routedMask;
    g_pendingCommand = 0; g_cmdGateNative = 0;
    const kntwr_entry_patch::Guard drain(gateBegin, gateEnd, nullptr);
    if (!kntwr_entry_patch::Swap8(site, kCmdBodyBytes + (kCmdSite - kCmdBody), to, kCmdSpan, drain, [] { _InterlockedExchange(&g_cmdInstalled, 1); })) return false;
    if (b.pathAssignments) {
        if (!BytesAre(V(0x57AFC0), kPathBody, sizeof kPathBody) ||
            !BytesAre(V(0x57AC10), kCachePrefix, sizeof kCachePrefix)) return false;
        memcpy(g_pathPatch, kPathBody + 0x33, 8);
        const U pathRel = gateBegin - g_pathReturn;
        memcpy(g_pathPatch + 1, &pathRel, 4);
        if (!kntwr_entry_patch::Swap8(V(0x57AFF3), kPathBody + 0x33, g_pathPatch, kCmdSpan, drain,
                                      [] { _InterlockedExchange(&g_pathInstalled, 1); })) return false;
        // Keep the 8-byte exchange aligned, preserving the three bytes before the call.
        memcpy(g_pathCachePatch, kCachePrefix + 0x28, 8);
        const U cacheRel = gateBegin - g_cacheReturn;
        memcpy(g_pathCachePatch + 4, &cacheRel, 4);
        if (!kntwr_entry_patch::Swap8(V(0x57AC38), kCachePrefix + 0x28, g_pathCachePatch, 8, drain,
                                      [] { _InterlockedExchange(&g_pathCacheInstalled, 1); })) return false;
    }
    if (b.targets && b.mode == ModeMemo) {
        for (U i=0; i<2; ++i) {
            memcpy(g_targetPatch[i], kTargetCall[i], 8);
            const U targetRel = gateBegin - g_targetReturn[i];
            memcpy(g_targetPatch[i]+1, &targetRel, 4);
            if (!kntwr_entry_patch::Swap8(g_targetReturn[i]-5, kTargetCall[i], g_targetPatch[i], kCmdSpan, drain,
                    [i] { _InterlockedExchange(&g_targetInstalled[i], 1); })) return false;
        }
    }
    namespace sm=kntwr_army_samples;
    if (sm::terminalCursor && b.mode==ModeMemo) {
        g_cursorNative=V(0x555EA0);
        g_cursorReturn=V(0x810CA1);
        memcpy(g_cursorPatch,kCursorCall,8);
        const U cursorRel=gateBegin-g_cursorReturn;
        memcpy(g_cursorPatch+1,&cursorRel,4);
        const bool installed=CursorPins() && kntwr_entry_patch::Swap8(V(0x810C9C),kCursorCall,g_cursorPatch,kCmdSpan,
            drain,[] { _InterlockedExchange(&g_cursorInstalled,1); });
        sm::compactWords[sm::CursorInstalled]=installed;
        if (!installed) { sm::Compact(sm::CursorAuthMiss); sm::Compact(sm::CursorMiss); }
    }
    g_commandClone = b.cloneCommandAssign;   // armed last: until now the patched call ran the native 555CA0
    return true;
}
bool RemoveCommandRoute() {
    g_commandClone = 0;                      // disarmed first: a thread still inside the gate runs the native 555CA0
    if (!_InterlockedCompareExchange(&g_cmdInstalled, 0, 0)) return true;
    U gateBegin, gateEnd;
    if (!CommandGateRange(gateBegin, gateEnd)) return false;
    const kntwr_entry_patch::Guard drain(gateBegin, gateEnd, nullptr);
    if (_InterlockedCompareExchange(&g_cursorInstalled,0,0) &&
        !kntwr_entry_patch::Swap8(g_cursorReturn-5,g_cursorPatch,kCursorCall,kCmdSpan,drain,
                                  [] { _InterlockedExchange(&g_cursorInstalled,0); })) return false;
    for (U i=0; i<2; ++i)
        if (_InterlockedCompareExchange(&g_targetInstalled[i], 0, 0) &&
            !kntwr_entry_patch::Swap8(g_targetReturn[i]-5, g_targetPatch[i], kTargetCall[i], kCmdSpan, drain,
                [i] { _InterlockedExchange(&g_targetInstalled[i], 0); })) return false;
    if (_InterlockedCompareExchange(&g_pathCacheInstalled, 0, 0) &&
        !kntwr_entry_patch::Swap8(g_cacheReturn - 8, g_pathCachePatch, kCachePrefix + 0x28, 8, drain,
                                  [] { _InterlockedExchange(&g_pathCacheInstalled, 0); })) return false;
    if (_InterlockedCompareExchange(&g_pathInstalled, 0, 0) &&
        !kntwr_entry_patch::Swap8(g_pathReturn - 5, g_pathPatch, kPathBody + 0x33, kCmdSpan, drain,
                                  [] { _InterlockedExchange(&g_pathInstalled, 0); })) return false;
    return kntwr_entry_patch::Swap8(g_cmdSite, g_cmdPatch, kCmdBodyBytes + (kCmdSite - kCmdBody), kCmdSpan, drain, [] { _InterlockedExchange(&g_cmdInstalled, 0); });
}

void Bind(U delta, uint32_t* bindings) {
    g_delta = delta;
    g_nativeSolve = V(0x502770);
    g_nativeAssign = V(0x18f0a00);
    g_gateAddress = FnAddress(reinterpret_cast<const void*>(&SolveGate));
    bindings[KNTWR_BIND_SOLVER_ASSIGN] = FnAddress(reinterpret_cast<const void*>(&AssignGate));
    bindings[KNTWR_BIND_SOLVER_SOLVE] = g_gateAddress;
    bindings[KNTWR_BIND_SOLVER_SHIM] = FnAddress(reinterpret_cast<const void*>(&SolveShim));
    bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN] = FnAddress(reinterpret_cast<const void*>(&CacheAssignGate));
}

bool Start(const Binding& binding) {
    if (!Stop()) return false;   // a previous command route that could not be restored stays armed for the retry; never start over it
    if (binding.mode != ModeMemo && binding.mode != ModeShadow && binding.mode != ModeForward &&
        binding.mode != ModeRank && binding.mode != ModeRankLimited) return false;
    if (binding.admissionCensus && binding.mode != ModeRank && binding.mode != ModeRankLimited) return false;
    g_delta = binding.delta;
    g_mode = binding.mode;
    g_pruneSearch = binding.mode == ModeMemo && binding.pruneSearch && !binding.limitedSink;
    g_indexSearch = g_pruneSearch && binding.indexSearch;
    // The native solver the gates replace/shadow is the original 0x502770 (prologue `mov eax, fs:[2C]`); refuse any other bytes there.
    static const uint8_t prologue[] = { 0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00 };
    if (memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(V(0x502770))), prologue, sizeof(prologue)) != 0) return false;
    if (binding.targets && binding.mode == ModeMemo) {
        static const uint8_t targetCost[] = {0x51,0x8B,0x44,0x24,0x0C,0x8B,0x4C,0x24,0x08,0xF3,0x0F,0x10,0x50,0x48};
        if (!BytesAre(V(0x502C50), prologue, sizeof prologue) ||
            !BytesAre(V(0x5280D0), targetCost, sizeof targetCost)) return false;
    }
    if (Bits(V(0x131a7a4)) != kZeroBits || Bits(V(0x1318048)) != kOneBits || Bits(V(0x1318038)) != kPairWeightBits) return false;
    // 539C90 has no relocations. Accept only the complete stock wrapper or its exact run-15 overlay.
    // This check is activation-only: filtered run 15 must not invalidate the always-built clone catalog.
    static const uint8_t cacheStock[] = {
        0xE8,0xBB,0xAD,0xF7,0xFF,0x6A,0xFF,0xFF,0x74,0x24,0x10,0x8B,0xC8,0xFF,0x74,
        0x24,0x10,0xFF,0x74,0x24,0x10,0xE8,0x46,0xD7,0xFF,0xFF,0xC2,0x0C,0x00
    };
    static const uint8_t cacheOverlay[] = {
        0xE8,0xBB,0xAD,0xF7,0xFF,0x6A,0xFF,0xFF,0x74,0x24,0x10,0x8B,0xC8,0xFF,0x74,
        0x24,0x10,0xFF,0x74,0x24,0x10,0xE8,0x56,0x6D,0x3B,0x01,0xC2,0x0C,0x00
    };
    const void* cacheWrapper = reinterpret_cast<const void*>(static_cast<uintptr_t>(V(0x539C90)));
    if (memcmp(cacheWrapper, cacheStock, sizeof(cacheStock)) == 0) g_cacheCloneAssign = binding.cloneStockAssign;
    else if (memcmp(cacheWrapper, cacheOverlay, sizeof(cacheOverlay)) == 0) g_cacheCloneAssign = binding.cloneAssign;
    else return false;
    if (!binding.cloneAssign || !binding.cloneStockAssign) return false;
    static const unsigned char anchored[] = {0x8B,0x01,0xFF,0x90,0xA8,0x00,0x00,0x00,0x85,0xC0,0x0F,0x95,0xC0,0xC3};
    static const unsigned char zero[] = {0x33,0xC0,0xC3};
    static const unsigned char self[] = {0x8B,0xC1,0xC3};
    g_queuePack = binding.queuePack && binding.mode == ModeMemo &&
        BytesAre(V(0x64FA80), anchored, sizeof(anchored)) && BytesAre(V(0x461180), zero, sizeof(zero)) &&
        BytesAre(V(0x4470B0), self, sizeof(self));
    if (RankMode()) {
        static const unsigned char cost[] = {0x83,0xEC,0x10,0x8B,0x4C,0x24,0x18};
        if (binding.cloneCommandAssign || !binding.tickOwner || !binding.epochMask || !binding.routedMask ||
            !BytesAre(V(0x64FA80), anchored, sizeof(anchored)) || !BytesAre(V(0x461180), zero, sizeof(zero)) ||
            !BytesAre(V(0x5281D0), cost, sizeof(cost)) || Bits(V(0x1333714 + 0xF4)) != V(0x64FA80) ||
            Bits(V(0x1333714 + 0xA8)) != V(0x461180)) return false;
        g_tickOwnerPtr = FnAddress(const_cast<const long*>(binding.tickOwner));
        g_epochMaskPtr = FnAddress(const_cast<const U*>(binding.epochMask));
        g_routedMask = binding.routedMask;
    }
    g_env = ntw_solver::Env();
    g_env.angleTable = reinterpret_cast<const float*>(static_cast<uintptr_t>(V(0x176cff8)));
    g_env.zero = *reinterpret_cast<const float*>(static_cast<uintptr_t>(V(0x131a7a4)));
    g_env.one = *reinterpret_cast<const float*>(static_cast<uintptr_t>(V(0x1318048)));
    g_env.pairWeight = *reinterpret_cast<const float*>(static_cast<uintptr_t>(V(0x1318038)));
    g_env.pose = reinterpret_cast<const float* (__fastcall*)(void*, void*, float*)>(static_cast<uintptr_t>(V(0x80e9d0)));
    g_env.listGlobal = reinterpret_cast<uint32_t*>(static_cast<uintptr_t>(V(0x14a40a4)));
    g_env.alloc = reinterpret_cast<void* (__cdecl*)(uint32_t, uint32_t)>(static_cast<uintptr_t>(V(0x444b40)));
    g_env.release = reinterpret_cast<void (__cdecl*)(void*)>(static_cast<uintptr_t>(V(0xff7ef0)));
    g_env.listGuard = reinterpret_cast<const int32_t*>(static_cast<uintptr_t>(V(0x14a40b0)));
    g_targetGuard = reinterpret_cast<const int32_t*>(V(0x14A4140));
    namespace qs = kntwr_army_queue_slots;
    kntwr_pool_census::Name(&kntwr_army_samples::Claims::Run,"armymeas");
    kntwr_pool_census::Name(&kntwr_army_samples::Compute,"armysamp");
    kntwr_pool_census::Name(&qs::Combined,"armycomb");
    kntwr_pool_census::Name(&qs::Compute,"armyslot");
    kntwr_pool_census::Name(&qs::RowDispatch::Rows,"armyrows");
    kntwr_pool_census::Name(&qs::RowDispatch::Group,"armygrp");
    kntwr_pool_census::Name(&kntwr_unit_phases::bids::Evaluate,"armybids");
    kntwr_pool_census::Name(&kntwr_army_settled::Execute,"armyfsm");
    kntwr_pool_census::Name(&kntwr_army_settled::ProjectApproach,"armyfirst");
    g_wide = binding.targets && binding.mode == ModeMemo && qs::solverRows.dispatch;
    g_env.spatialSeed = binding.spatialSeed && binding.mode == ModeMemo;
    static_assert(ntw_solver::SeedRecovered+1==kntwr_army_samples::seedKinds);
    g_env.jointSeed=g_env.spatialSeed && kntwr_army_samples::jointSeed;
    g_env.steep = g_env.spatialSeed && kntwr_army_samples::steep;
    if (qs::solverRows.dispatch && binding.mode == ModeMemo) {
        g_env.rows = &qs::RowDispatch::Run;
        if (kntwr_army_samples::projected && g_env.steep) g_env.searchGroups=&qs::RowDispatch::Search;
        g_env.rowContext = &qs::solverRows;
    }
    g_ws = RankMode() ? nullptr : g_wide ? ntw_solver::CreateTargetWorkspace() : ntw_solver::CreateWorkspace();
    if (!RankMode() && !g_ws) return false;
    g_cloneAssign = binding.cloneAssign;
    g_limitedSink = binding.limitedSink;
    g_shimExpected = binding.cloneAssign + KNTWR_SOLVER_ASSIGN_RET_OFFSET;
    QueryPerformanceFrequency(&g_frequency);
    if (!RankMode()) { // TSC calibration is only used by memo/shadow telemetry.
        LARGE_INTEGER a, b;
        QueryPerformanceCounter(&a);
        const unsigned long long t0 = __rdtsc();
        const LONGLONG span = g_frequency.QuadPart / 50;
        do QueryPerformanceCounter(&b); while (b.QuadPart - a.QuadPart < span);
        const unsigned long long t1 = __rdtsc();
        g_tscPerSecond = static_cast<u64>(static_cast<double>(t1 - t0) * static_cast<double>(g_frequency.QuadPart) / static_cast<double>(b.QuadPart - a.QuadPart));
    }
    Reset();
    g_admissionCensus = binding.admissionCensus != 0;
    g_started = true;
    if (binding.cloneCommandAssign && !InstallCommandRoute(binding)) { Stop(); return false; }
    return true;
}
bool CommandRouteInstalled() { return _InterlockedCompareExchange(&g_cmdInstalled, 0, 0) != 0; }
StageLists::StageLists(bool owner) {
    if (!owner || !g_started) return;
    // A cold guard can complete during the pass. Only the following pass
    // may change route; count, capacity and all rows still validate live.
    previous = g_env.listGuard;
    previousTarget = g_targetGuard;
    formation = *previous;
    target = *previousTarget;
    g_env.listGuard = &formation;
    g_targetGuard = &target;
}
StageLists::~StageLists() {
    if (!previous) return;
    g_env.listGuard = previous;
    g_targetGuard = previousTarget;
}
namespace staged=kntwr_army_settled;
unsigned long long SettledBytes(U workers) {
    return sizeof(staged::Batch)+(staged::Lanes(workers)-1)*ntw_solver::WorkspaceBytes();
}
static void ReleaseSettled() {
    auto* b=staged::batch;
    if (!b) return;
    for (U i=1;i<b->lanes;++i) if (b->workspace[i]) ntw_solver::DestroyWorkspace(b->workspace[i]);
    VirtualFree(b,0,MEM_RELEASE);
    staged::batch=nullptr;
}
bool StartSettled(U workers) {
    if (!g_ws || g_mode!=ModeMemo || staged::batch) return false;
    auto* b=staged::batch=static_cast<staged::Batch*>(VirtualAlloc(nullptr,sizeof(staged::Batch),
        MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if (!b) return false;
    // The owner cannot enter RunSolve until after this batch has joined.
    b->workspace[0]=g_ws;
    b->lanes=staged::Lanes(workers);
    for (U i=1;i<b->lanes;++i) if (!(b->workspace[i]=ntw_solver::CreateWorkspace())) {
        ReleaseSettled(); return false;
    }
    b->policy=SearchPolicy(); b->env=g_env;
    b->env.rows=nullptr; b->env.rowContext=nullptr;
    b->env.compactPairs=kntwr_army_samples::compact;
    if (b->env.searchGroups) b->env.searchGroups=&staged::Groups;
    return true;
}
void PrepareSettled(void (__stdcall* dispatch)(U,U,U,void*),U pool) {
    namespace sm=kntwr_army_samples;
    auto* b=staged::batch;
    if (!b || !sm::settled) return;
    b->count=b->moveCount=b->entryCount=b->destinationCount=b->approachCount=0;
    for (U k=0;k<sm::formCount;++k) {
        const U f=sm::formKeys[k]-0x62C;
        if (sm::destinations) {
            const U owner=sm::D(f+0x510);
            const U move=owner && sm::D(owner+0xADC)==f ? kntwr_army_queue_slots::UnitCommand(owner) : 0;
            if (move && sm::D(move)==V(0x1323BB0))
                b->moves[b->moveCount++]={move,sm::D(move+0x50)};
            if (sm::farMoves && owner && sm::D(owner+0xADC)==f) {
                const U head=staged::Head(owner);
                const bool pending=head && sm::D(head)==V(0x1321CA4) && staged::Pending(head);
                b->entry[b->entryCount++]={owner,pending ? head : 0,pending ? sm::D(head+4) : 0,
                    move && sm::D(move)==V(0x1323BB0) ? sm::D(move+0x50) : 0};
            }
        }
        if (b->count==staged::maxBatch) continue;
        auto& j=b->jobs[b->count];
        if (!staged::Select(j,f)) continue;
        sm::NoteIssue(j.issuer ? sm::StageMove : j.kind==sm::QueueHit ? sm::StageOther : sm::StageFsm);
        ++b->count;
    }
    if (b->approachCount) {
        namespace qs=kntwr_army_queue_slots;
        if (sm::regeneration && sm::batch) {
            // Ordinary slots grow up; terminal and first-issue slots grow
            // down. A full arena leaves the remaining callbacks native.
            const U stop=qs::maxJobs-b->destinationCount-b->approachCount;
            for (U i=0;i<b->approachCount && qs::count<stop;++i) {
                auto& next=qs::jobs[qs::count++];
                next.initial=true; next.ready=false; next.command=0;
                next.active=next.vector=0;
                b->approaches[i].follow=&next;
            }
        }
        sm::DispatchMeasured(dispatch,pool,&staged::ProjectApproach,b->approachCount,b->approaches,sm::SamplesTeam);
        for (U i=0;i<b->approachCount;++i) {
            auto& a=b->approaches[i];
            if (a.slots->ready) sm::CountBurst(sm::ApproachBuilt);
            if (a.follow && a.follow->ready) sm::RecordRegen(sm::R2Prepared);
            if ((!a.slots->lazy && !(a.follow && a.follow->ready && a.dirty)) || b->count==staged::maxBatch) continue;
            if (staged::Select(b->jobs[b->count],a.slots->formation,&a)) ++b->count;
        }
    }
    if (b->destinationCount) {
        sm::DispatchMeasured(dispatch,pool,&staged::GenerateTerminal,b->destinationCount,b->destinations,sm::SamplesTeam);
        for (U i=0;i<b->destinationCount;++i) if (b->destinations[i]->ready) sm::Far(sm::FarBuilt);
    }
    if (!b->count) return;
    const auto start=Now();
    b->active=b->count<b->lanes ? b->count : b->lanes;
    // Long rows first. Each lane owns its workspace; a helper which
    // finishes early claims the next complete solve, never another lane's
    // partial search. The owner still visits the original formation order.
    b->next=b->active;
    for (U k=0;k<b->count;++k) {
        U at=k;
        if (sm::bursts) {
            const auto men=sm::D(b->jobs[k].f+0x18);
            while (at && sm::D(b->jobs[b->order[at-1]].f+0x18)<men) {
                b->order[at]=b->order[at-1];
                --at;
            }
        }
        b->order[at]=k;
    }
    sm::CountBurst(sm::bursts && b->active>1 ? sm::Multi : sm::Single);
    if (b->active>sm::burstWords[sm::PeakLanes]) sm::burstWords[sm::PeakLanes]=b->active;
    sm::DispatchMeasured(dispatch,pool,&staged::Execute,b->active,b,sm::SettledTeam);
    sm::cost.solveBatch+=Now()-start;
    for (U k=0;k<b->count;++k) {
        const auto& j=b->jobs[k];
        if (j.issuer) sm::NoteIssue(sm::UnitPaths);
        if (j.pending) sm::NoteIssue(sm::PendingPaths);
        if (j.surfaces) sm::NoteIssue(sm::SurfacePaths);
        if (j.cached) sm::Destination(sm::CachedVector);
        if (j.queued) sm::Destination(sm::QueueReady);
        if (j.ready) {
            if (sm::compact) sm::Compact(j.counters.compactPairs ? sm::CompactUsed : sm::CompactMiss);
            sm::Accumulate(sm::Prepared); ++sm::cost.prepared;
            if (j.oriented && !j.lazy) sm::Destination(sm::DestPrepared);
            if (j.farForced) sm::Far(sm::FarPrepared);
            if (j.implicit) sm::CountBurst(sm::ImplicitPrepared);
            if (j.r2 && j.r2->issued) sm::RecordRegen(sm::R2Forced);
            if (j.approach) sm::CountBurst(sm::CrossingPrepared);
            else if (j.lazy) sm::LazyCount(sm::LazyPrepared);
        } else {
            sm::Accumulate(sm::BuildFailed);
            sm::Destination(j.failure);
        }
    }
}
void EndSettled() {
    auto* b=staged::batch;
    if (!b) return;
    for (U i=0;i<b->approachCount;++i) {
        auto* next=b->approaches[i].follow;
        if (next && next->ready) kntwr_army_samples::RecordRegen(kntwr_army_samples::R2Unused);
    }
    for (U k=0;k<b->count;++k) {
        auto& j=b->jobs[k];
        if (!j.ready || j.consumed) continue;
        if (j.approach || j.proven) kntwr_army_samples::CountBurst(kntwr_army_samples::CrossingUnused);
        else if (j.lazy) kntwr_army_samples::LazyCount(kntwr_army_samples::LazyUnused);
        if (j.farForced) kntwr_army_samples::Far(kntwr_army_samples::FarUnused);
        else if (j.ring && !j.ringRejected) {
            if (staged::CheckRing(j,j.issuer!=0)) kntwr_army_samples::Ring(kntwr_army_samples::RingUnused);
        }
        kntwr_army_samples::Accumulate(kntwr_army_samples::Unused);
        if (j.oriented && !j.lazy) kntwr_army_samples::Destination(kntwr_army_samples::DestUnused);
    }
    b->count=b->destinationCount=b->entryCount=b->approachCount=0;
}
bool Stop() {
    // Called from StopModules (src/core/kntwr_runtime.cpp), which first waits until tickOwner == 0, so no gate/assign occurrence is live here.
    const bool restored = RemoveCommandRoute();   // first: the native bytes return before the clone chain's gates are retired
    g_started = false;
    g_admissionCensus = false;
    g_limitedSink = nullptr;
    ReleaseSettled();
    if (g_ws) ntw_solver::DestroyWorkspace(g_ws);
    g_ws = nullptr;
    g_assignDepth = 0;
    t_rankDepth = 0;
    g_rank[RankPending] = 0;
    g_rankSlots = g_rankEntries = g_rankFlag = g_rankSelected = 0;
    g_origin = Origin::Ordinary;
    g_cacheCloneAssign = 0;
    g_pendingCommand = 0;
    g_ownerTid = 0;
    return restored;
}
void QueuePackSnapshot(volatile U* words) {
    for (U i = 0; i < KNTWR_QUEUE_PACK_WORDS; ++i) words[i] = g_packCounts[i].load(std::memory_order_relaxed);
}
void Reset() {
    for (auto& count : g_packCounts) count.store(0, std::memory_order_relaxed);
    memset(&g_total, 0, sizeof(g_total));
    memset(&g_tick, 0, sizeof(g_tick));
    memset(g_curSolves, 0, sizeof(g_curSolves)); g_curCount = 0;
    memset(g_topSolves, 0, sizeof(g_topSolves)); g_topSolveCount = 0;
    memset(g_topTicks, 0, sizeof(g_topTicks)); g_topTickCount = 0;
    g_shimSuppressed = g_shimForwarded = g_viaShim = 0;
    g_curFormation = g_curMembers = 0;
    g_origin = Origin::Ordinary;
    g_pendingCommand = 0; g_cmdGateNative = 0;
    memset(g_rank, 0, sizeof(g_rank));
    memset(g_admission, 0, sizeof(g_admission));
    g_admissionUnowned = g_admissionUnownedOverflow = 0;
    g_ownerTid = 0;
    t_rankDepth = 0;
    g_rankSlots = g_rankEntries = g_rankFlag = g_rankSelected = 0;
}
bool Started() { return g_started; }
void ReadCensus(CensusSnapshot* out) {
    const Totals& t = g_total;
    out->assignEntries = t.assignCalls; out->solvesSeen = t.seen; out->solvedKernel = t.kernel; out->flag0Native = t.flag0;
    out->shimSuppressed = g_shimSuppressed; out->kernelQ = t.kernelQ; out->limitedQ = t.limitedQ;
    out->assignScopeQ = t.assignScopeQ; out->assignScopeCalls = t.assignScopeCalls;
}
void CensusProbeEnter() { ++t_censusProbe; }
void CensusProbeLeave() { if (t_censusProbe) --t_censusProbe; }
void CensusProbeReset() { t_censusProbe = 0; }
void RankRoute2Enter() {
    if (g_started && RankMode()) {
        if (t_rankDepth != 0xFFFFFFFFu) ++t_rankDepth;
        else g_rank[RankOverflow] = 1;
    }
}
void RankRoute2Leave() { if (t_rankDepth) --t_rankDepth; }
unsigned long long StorageBytes() {
    const auto extra=staged::batch ? SettledBytes(staged::batch->lanes-1) : 0ull;
    return !g_ws ? 0ull : extra+(g_wide ? ntw_solver::TargetWorkspaceBytes() : ntw_solver::WorkspaceBytes());
}
void NoteRoute(Route route) {
    if (!g_started) return;
    if (route == RouteR1) ++g_total.r1; else if (route == RouteR1b) ++g_total.r1b; else ++g_total.r2;
}
void TickEnd(U tick) {
    if (!g_started || !g_tick.solves) { if (g_started) { g_curCount = 0; memset(&g_tick, 0, sizeof(g_tick)); } return; }
    ++g_total.ticks;
    for (U i = 0; i < g_curCount; ++i) { g_curSolves[i].tick = tick; InsertTop(g_topSolves, g_topSolveCount, g_curSolves[i]); }
    TickRec r = {};
    r.tick = tick; r.solves = Sat(g_tick.solves); r.formations = g_tick.solveFormationCount; r.assignFormations = g_tick.formationCount; r.evals = Sat(g_tick.evals); r.distinct = Sat(g_tick.distinct);
    r.iterations = Sat(g_tick.iterations); r.maxM = g_tick.maxM; r.solvedKernel = Sat(g_tick.solvedKernel); r.fallbacks = Sat(g_tick.fallbacks);
    r.swaps = Sat(g_tick.swaps); r.nativeQ = g_tick.nativeQ; r.kernelQ = g_tick.kernelQ;
    r.key = g_tick.nativeQ ? g_tick.nativeQ : g_tick.kernelQ;
    InsertTop(g_topTicks, g_topTickCount, r);
    g_curCount = 0;
    memset(&g_tick, 0, sizeof(g_tick));
}
void Snapshot(U* w) {
    memset(w, 0, sizeof(U) * kWords);
    memcpy(w + kCensusBase, g_admission, sizeof(g_admission));
    w[kCensusBase] = kCensusVersion;
    w[kCensusBase + 1] = g_started && g_admissionCensus ? 1u : 0u;
    w[kCensusBase + 8] = ntw_solver::kMaxM;
    const U unowned = static_cast<U>(g_admissionUnowned);
    w[kCensusBase + 2] = AdmissionSum(g_admission[2], unowned);
    w[kCensusBase + 7] |= g_admissionUnownedOverflow || AdmissionWouldOverflow(g_admission[2], unowned) ? 1u : 0u;
    w[kCensusBase + 11] = w[kCensusBase + 2] >= g_admission[3] ? w[kCensusBase + 2] - g_admission[3] : 0;
    w[kCensusBase + 12] = unowned;
    if (RankMode()) {
        memcpy(w + kRankBase, g_rank, sizeof(g_rank));
        w[kRankBase + RankVersion] = kRankVersion;
        w[kRankBase + RankPolicyVersion] = g_mode == ModeRankLimited ? 2u : 1u;
        w[kRankBase + RankEffective] = g_started ? 1 : 0;
    }
    if (!g_started && !g_total.seen && !g_total.assignCalls) return;
    const Totals& t = g_total;
    w[Version] = kVersion; w[WMode] = g_mode; w[WStarted] = g_started ? 1 : 0; w[Ticks] = Sat(t.ticks);
    w[SolvesSeen] = Sat(t.seen); w[SolvesFlag1] = Sat(t.flag1); w[SolvedKernel] = Sat(t.kernel); w[Flag0Native] = Sat(t.flag0);
    w[ForeignNative] = Sat(t.foreign);
    w[FbTooLarge] = Sat(t.fallback[ntw_solver::kReasonTooLarge]); w[FbRange] = Sat(t.fallback[ntw_solver::kReasonRange]);
    w[FbListState] = Sat(t.fallback[ntw_solver::kReasonListState]); w[FbGuard] = Sat(t.fallback[ntw_solver::kReasonGuard]);
    w[FbEnv] = Sat(t.fallback[ntw_solver::kReasonEnv]); w[FbFpEnv] = Sat(t.fallback[ntw_solver::kReasonFpEnv]); w[FbCtx] = Sat(t.fallback[ntw_solver::kReasonCtx]); w[EmptyNative] = Sat(t.empty);
    w[ShadowCompares] = Sat(t.compares); w[ShadowMismatchSolves] = Sat(t.mismatchSolves); w[MismatchEntries] = Sat(t.mismatchEntries);
    w[MismatchEax] = Sat(t.mismatchEax); w[ShimSuppressed] = g_shimSuppressed; w[ShimForwarded] = g_shimForwarded;
    w[AssignCalls] = Sat(t.assignCalls); w[RouteR1Entries] = Sat(t.r1); w[RouteR1bEntries] = Sat(t.r1b); w[RouteR2Entries] = Sat(t.r2);
    w[NativeUs] = Us(t.nativeQ); w[KernelUs] = Us(t.kernelQ);
    w[EvalsLo] = static_cast<U>(t.evals); w[EvalsHi] = static_cast<U>(t.evals >> 32);
    w[DistinctLo] = static_cast<U>(t.distinct); w[DistinctHi] = static_cast<U>(t.distinct >> 32);
    w[IterationsLo] = static_cast<U>(t.iterations); w[IterationsHi] = static_cast<U>(t.iterations >> 32);
    w[Swaps] = Sat(t.swaps); w[Removals] = Sat(t.removals); w[MaxM] = t.maxM; w[MaxFormationMembers] = t.maxMembers;
    for (U i = 0; i < 6; ++i) w[MHist0 + i] = Sat(t.hist[i]);
    w[ObserverUs] = Us(t.observerQ); w[AssignMembersSum] = Sat(t.membersSum);
    w[ScansLo] = static_cast<U>(t.scans); w[ScansHi] = static_cast<U>(t.scans >> 32); w[CostUs] = TscUs(t.profCostQ); w[LoopUs] = TscUs(t.profLoopQ);
    w[TimedSolves] = Sat(t.profN); w[KernelTotalUs] = TscUs(t.profTotalQ); w[GatherUs] = TscUs(t.gatherQ); w[Direct18F12AA] = Sat(t.direct);
    w[CacheAssignCalls] = Sat(t.cacheAssignCalls); w[CacheSolvedKernel] = Sat(t.cacheSolvedKernel);
    w[CmdAssignCalls] = Sat(t.cmdAssignCalls); w[CmdSolvedKernel] = Sat(t.cmdSolvedKernel); w[CmdGateNative] = g_cmdGateNative;
    for (U i = 0; i < g_topTickCount; ++i) {
        const TickRec& r = g_topTicks[i];
        U* e = w + TickTable + i * kTickWords;
        e[TTick] = r.tick; e[TSolves] = r.solves; e[TFormations] = r.formations; e[TAssignFormations] = r.assignFormations; e[TNativeUs] = Us(r.nativeQ); e[TKernelUs] = Us(r.kernelQ);
        e[TEvals] = r.evals; e[TDistinct] = r.distinct; e[TIterations] = r.iterations; e[TMaxM] = r.maxM; e[TSolvedKernel] = r.solvedKernel;
        e[TFallbacks] = r.fallbacks; e[TSwaps] = r.swaps;
    }
    for (U i = 0; i < g_topSolveCount; ++i) {
        const SolveRec& r = g_topSolves[i];
        U* e = w + SolveTable + i * kSolveWords;
        e[STick] = r.tick; e[SFormation] = r.formation; e[SM] = r.m; e[SEvals] = r.evals; e[SDistinct] = r.distinct; e[SIterations] = r.iterations;
        e[SNativeUs] = Us(r.nativeQ); e[SKernelUs] = Us(r.kernelQ); e[SSwaps] = r.swaps; e[SFlags] = r.flags; e[SMembers] = r.members; e[SEax] = r.eax;
        e[SScans] = r.scans; e[SCostUs] = TscUs(r.costQ); e[SLoopUs] = TscUs(r.loopQ);
    }
}
} // namespace kntwr_army_solver
