#pragma once
#include "kntwr_runtime.h"
#include "../core/kntwr_attribution.h"
#include <windows.h>
#include <atomic>
#include <initializer_list>
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>

// Site 18, immediately before its first 581F30: workers see one immutable
// pre-movement sample. Commands, list changes, notifications and navigation
// still run on the owner. Never apply a sample to a different ordered roster.
namespace kntwr_army_samples {
using U = uint32_t;
using Dispatch = void (__stdcall*)(U,U,U,void*);
using Method = void (__thiscall*)(void*, void*);
enum Word : U { Bounds, BoundsFallback, Fatigue, FatigueFallback, Aggregate, AggregateFallback,
    Distance, DistanceFallback, Assignment, AssignmentFallback, OtherTable, OtherMen, OtherSlot,
    FsmTable, FsmMen, RelayoutTable, RelayoutMen, OtherSolveUs, OtherIterations,
    FsmSolveUs, FsmIterations, RelayoutSolveUs, RelayoutIterations,
    OtherTick, OtherType, OtherUs, OtherOutside, FsmTick, FsmType, FsmUs, FsmOutside,
    RelayoutTick, RelayoutType, RelayoutUs, RelayoutOutside, Histogram,
    Search = Histogram + 15, SearchFallback, Limited, LimitedFallback,
    DistanceNoVector, DistanceOrder, DistanceEnvironment, Target, TargetFallback, Index, IndexFallback,
    OtherChild, OtherChildUs, RelayoutChild, RelayoutChildUs, Dominant,
    Ordinary = Dominant + 2*KNTWR_ARMY_DOMINANT_ROWS*KNTWR_ARMY_DOMINANT_STRIDE,
    Reissues = Ordinary + 18, ReissueMen, ReissueUs, ReissueUsHi, Requests,
    Batch, BatchFallback, Packed, PackedFallback, ParallelRows, SerialRows, WideTargets, WideFallback,
    TargetReason, LargestTarget = TargetReason + 10, BatchUnit, BatchUnitFallback, Seed, SeedFallback,
    TargetSeed, TargetSeedFallback, Nearby, NearbyFallback, Nearest, NearestFallback, Cursor, CursorFallback,
    Regions, RegionsFallback, Words };
static_assert(Words == KNTWR_ARMY_SAMPLE_WORDS);
inline std::atomic<U> counts[Words];
inline void Add(Word w) {
    const U value = counts[w].load(std::memory_order_relaxed);
    if (value != UINT32_MAX) counts[w].store(value + 1, std::memory_order_relaxed);
}
inline void Snapshot(volatile U* out) {
    for (U i = 0; i < Words; ++i) out[i] = counts[i].load(std::memory_order_relaxed);
}
inline U tick;
inline uint64_t frequency, duration[5];
inline U calls[5];
inline uint64_t Micros(uint64_t q) { return q / frequency * 1000000 + q % frequency * 1000000 / frequency; }
struct SlowRow { U va, n, men; uint64_t q, solver; };
inline SlowRow slow[3][KNTWR_ARMY_DOMINANT_ROWS];
enum Part : U { CheckBounds, CheckFatigue, Geometry, Slots, R2, Fsm, Command, Reissue, Other, Parts };
inline uint64_t current[Parts], ordinary[Parts], reissueTicks;
inline bool batch, reads, stageRows, bidCache, steep;
inline bool projected, jointSeed;
inline bool settled;
inline bool issue;
inline bool destinations;
inline bool ringMoves;
inline bool farMoves;
inline bool lazyMoves;
inline bool bursts;
inline bool regeneration;
inline bool compact;
inline bool terminalCursor;
enum CompactWord : U { CompactUsed, CompactMiss, OfficerUsed, OfficerMiss,
    CursorInstalled, CursorUsed, CursorMiss, CursorAuthMiss, OfficerPrepared, CompactWords };
inline std::atomic<U> compactWords[CompactWords];
inline void Compact(CompactWord k) { compactWords[k].fetch_add(1,std::memory_order_relaxed); }
enum Regen : U { Culled, Exact, PositionHit, PositionMiss, SameCell, FindRoute, Queries,
    EndpointsUs, RoutesUs, CollectUs, R2Prepared, R2Published, R2Miss, R2Unused,
    R2Forced, R2ForcedUsed, R2Late, R2Other, RegenWords };
inline std::atomic<U> regenWords[RegenWords];
enum PolicyWord : U { R2Outside, R2Issued, R2Existing, R2Unprojected, GeneratorFallback, PolicyCounters };
inline std::atomic<U> policyCounters[PolicyCounters];
inline void RecordRegen(Regen k,U n=1) { regenWords[k].fetch_add(n,std::memory_order_relaxed); }
enum Burst : U { Multi, Single, PeakLanes, ImplicitPrepared, ImplicitUsed, ImplicitMiss,
    ApproachBuilt, ApproachUsed, ApproachMiss, CrossingPrepared, CrossingUsed, CrossingMiss, CrossingUnused,
    CrossingStale, NativePath, NativeR2, NativeLayout, NativeOther, BurstWords };
inline std::atomic<U> burstWords[BurstWords];
inline void CountBurst(Burst k) { burstWords[k].fetch_add(1,std::memory_order_relaxed); }
enum Lazy : U { LazyDue, LazySelected, LazyReady, LazyPrepared, LazyPublished, LazyReadyPublished,
    LazyMiss, LazyUnused, LazyWords };
constexpr U originStride=7;
inline std::atomic<U> lazyWords[LazyWords+32*originStride];
inline void LazyCount(Lazy k) {
    auto& w=lazyWords[k];
    const U n=w.load(std::memory_order_relaxed);
    if (n!=UINT32_MAX) w.store(n+1,std::memory_order_relaxed);
}
enum FarWord : U { FarSelected, FarPrepared, FarIssued, FarAdmitted, FarPublished, FarUnused,
    FarSeam, FarForward, FarOrigin, FarDeferred, FarNotForced, FarGeometry, FarCursor, FarChanged,
    FarBuilt, FarSlots, FarSlotMiss, FlankLists, FlankListMiss, FarRows, FarWords };
constexpr U farStride=6;
inline std::atomic<U> farWords[FarWords+32*farStride];
inline void Far(FarWord k) {
    auto& w=farWords[k];
    const U n=w.load(std::memory_order_relaxed);
    if (n!=UINT32_MAX) w.store(n+1,std::memory_order_relaxed);
}
enum RingWord : U { RingSelected, RingIssued, RingGate, RingPublished, RingCancelled,
    RingReordered, RingReplaced, RingWaiting, RingMismatch, RingFar, ReadyFar,
    CachePast, CacheBusy, StraightUnits, StraightMen, RingUnused, RingWords };
inline std::atomic<U> ringWords[RingWords];
inline void Ring(RingWord word,U count=1) {
    auto& a=ringWords[word];
    const U old=a.load(std::memory_order_relaxed);
    a.store(count>UINT32_MAX-old ? UINT32_MAX : old+count,std::memory_order_relaxed);
}
enum DestinationWord : U {
    DestSelected, DestPrepared, DestGate, DestPath, DestLayout, DestLate, DestChanged,
    DestContainer, DestUnused, DestRows, DestGeometry, DestRole, DestSmall, DestSolve,
    CachedVector, CachedPublished, QueueReady, QueuePublished, ExistingPublished, DestWords
};
inline std::atomic<U> destinationWords[DestWords];
inline void Destination(DestinationWord w) {
    auto& a=destinationWords[w];
    const auto n=a.load(std::memory_order_relaxed);
    if (n!=UINT32_MAX) a.store(n+1,std::memory_order_relaxed);
}
enum IssueWord : U { UnitPaths, UnitPublished, SurfacePaths, SurfacePublished,
    SlotJobs, SlotReady, SlotUsed, SlotMiss, PendingPaths, PendingPublished,
    StageFsm, StageMove, StageOther, MissingPath, MissingLayout, MissingQueue, IssueWords };
inline std::atomic<U> issueWords[IssueWords];
inline void NoteIssue(IssueWord w) {
    auto& a=issueWords[w];
    const auto n=a.load(std::memory_order_relaxed);
    if (n!=UINT32_MAX) a.store(n+1,std::memory_order_relaxed);
}
enum StageWord : U { Prepared, Published, Missing, Replaced, Membership, PoseChanged, SlotsChanged,
    PolicyChanged, BuildFailed, Unused, PathHit, LayoutHit, QueueHit, OrderFast, OrderNative,
    FormationHigher, FormationHigherUs, RangedFew, RangedFewUs, Overflow, StageWords };
enum Team : U { SamplesTeam, FillTeam, ExchangeTeam, SettledTeam };
constexpr U teamLimit=128, stageStride=10+teamLimit/4;
inline std::atomic<U> stageWords[StageWords+32*stageStride];
inline void Accumulate(StageWord k,U n=1) {
    auto& a=stageWords[k];
    const U old=a.load(std::memory_order_relaxed);
    a.store(n>UINT32_MAX-old ? UINT32_MAX : old+n,std::memory_order_relaxed);
}
// Only owner time inside the unit gate belongs to these solve buckets.
// Site 18 also contains an army prepass, the worker barrier and list traversal.
enum SolvePart : U { FormationSolve, RangedSolve, NativeStep, ProjectedStep, SolveParts };
struct SolveTime { uint64_t q; U n, iterations; };
struct TickCost {
    uint64_t stage, prepare, units, longest;
    U n, va;
    SolveTime solves[SolveParts];
    uint64_t callback[4];
    U fsmCalls;
    uint64_t solveBatch, highQ, fewQ;
    U prepared, published, high, few, dispatches;
    U forcedRing, forcedReady, forcedOther, forcedPublished, farPublished;
    U byOrigin[3], publishedByOrigin[3];
    uint8_t teams[teamLimit];
};
inline TickCost cost;
inline bool insideUnit;
// Record claims, not the configured pool size. Each chunk is single-writer
// even when a busy pool executes the entire dispatch on this thread.
using BodyFn = void (__fastcall*)(void*,U);
struct Claims {
    BodyFn body;
    void* context;
    U tid[512];
    static void __fastcall Run(void* p,U i) {
        auto& c=*static_cast<Claims*>(p);
        c.tid[i]=GetCurrentThreadId();
        c.body(c.context,i);
    }
};
inline void DispatchMeasured(Dispatch dispatch,U pool,BodyFn body,U n,void* context,Team team) {
    if (!n) return;
    if (!kntwr_attribution::enabled) {
        dispatch(pool,reinterpret_cast<U>(body),n,context);
        return;
    }
    Claims c;
    if (n>_countof(c.tid) || cost.dispatches>=teamLimit) {
        Accumulate(Overflow);
        dispatch(pool,reinterpret_cast<U>(body),n,context);
        return;
    }
    c.body=body;
    c.context=context;
    const U owner=GetCurrentThreadId();
    dispatch(pool,reinterpret_cast<U>(&Claims::Run),n,&c);
    U helpers=0;
    for (U i=0;i<n;++i) {
        const U id=c.tid[i];
        if (id==owner) continue;
        U k=0;
        while (k<helpers && c.tid[k]!=id) ++k;
        if (k==helpers) c.tid[helpers++]=id;
    }
    cost.teams[cost.dispatches++]=uint8_t((team<<6)|helpers);
}
constexpr U seedKinds=9, tickRows=32, tickStride=24;
constexpr U mediumBase=2*seedKinds, tickBase=mediumBase+KNTWR_ARMY_DOMINANT_ROWS*KNTWR_ARMY_DOMINANT_STRIDE;
inline std::atomic<U> costs[tickBase+tickStride*tickRows];
inline uint64_t ranks[tickRows];
inline U smallest;
inline void SeedOutcome(bool target,U reason) {
    auto& w=costs[U(target)*seedKinds+reason];
    const U n=w.load(std::memory_order_relaxed);
    if (n!=UINT32_MAX) w.store(n+1,std::memory_order_relaxed);
}
inline void SolveElapsed(SolvePart part,uint64_t q,U iterations) {
    if (!insideUnit) return;
    auto& t=cost.solves[part];
    ++t.n;
    t.q+=q;
    t.iterations+=iterations;
}
inline void Callback(U va,uint64_t elapsed,uint64_t solver) {
    if (!insideUnit) return;
    if (va==0x6488E0) ++cost.fsmCalls;
    const U k=va==0x6488E0 ? 0 : va==0x564870 ? 1 : va==0x581AE0 ? 2 : 3;
    if (elapsed>=solver) cost.callback[k]+=elapsed-solver;
}
inline void PublishTick() {
    insideUnit=false;
    if (cost.stage<=ranks[smallest]) return;
    ranks[smallest]=cost.stage;
    U at=tickBase+smallest*tickStride;
    const auto put=[&](U value) { costs[at++].store(value,std::memory_order_relaxed); };
    put(tick); put(U(Micros(cost.stage))); put(U(Micros(cost.prepare)));
    put(cost.n); put(U(Micros(cost.units))); put(cost.va); put(U(Micros(cost.longest)));
    uint64_t spent=0;
    for (U k=0;k<SolveParts;++k) {
        const auto& t=cost.solves[k];
        spent+=t.q;
        put(t.n); put(U(Micros(t.q)));
        if (k<=RangedSolve) put(t.iterations);
    }
    put(cost.fsmCalls);
    for (auto q:cost.callback) { put(U(Micros(q))); spent+=q; }
    put(U(Micros(cost.units>=spent ? cost.units-spent : 0)));
    const auto work=cost.units+cost.prepare;
    put(U(Micros(cost.stage>=work ? cost.stage-work : 0)));
    auto* extra=stageWords+StageWords+smallest*stageStride;
    extra[0]=tick; extra[1]=cost.prepared; extra[2]=cost.published;
    extra[3]=U(Micros(cost.solveBatch));
    extra[4]=cost.high; extra[5]=U(Micros(cost.highQ));
    extra[6]=cost.few; extra[7]=U(Micros(cost.fewQ));
    extra[8]=cost.dispatches;
    extra[9]=cost.solves[FormationSolve].n-cost.published;
    auto* paths=farWords+FarWords+smallest*farStride;
    paths[0]=tick; paths[1]=cost.forcedRing; paths[2]=cost.forcedReady;
    paths[3]=cost.forcedOther; paths[4]=cost.forcedPublished; paths[5]=cost.farPublished;
    auto* origins=lazyWords+LazyWords+smallest*originStride;
    origins[0]=tick;
    for (U i=0;i<3;++i) {
        origins[1+i]=cost.byOrigin[i]-cost.publishedByOrigin[i];
        origins[4+i]=cost.publishedByOrigin[i];
    }
    for (U k=0;k<cost.dispatches;k+=4) {
        U word;
        memcpy(&word,cost.teams+k,sizeof word);
        extra[10+k/4]=word;
    }
    for (U i=0;i<tickRows;++i) if (ranks[i]<ranks[smallest]) smallest=i;
}
enum Projection : U {
    FlankSide, FlankCapacity, FlankStructure, FlankChanged, FlankLegacy,
    RowMissing, RowRole, RowSelected, RowChanged, RowOverlay, RowList, RowTail,
    Mounted, TailPacked, Orders, OrdersMiss, Decay, DecayMiss, BidBatch, BidSerial,
    PlannerReset, PlannerGenerate, PlannerLocked, PlannerResolve, PlannerValidate, PlannerOrders,
    PlannerCalls, PlannerSumLo, PlannerSumHi, PlannerMax, LocalSearch, LocalMiss, ProjectionWords
};
inline std::atomic<U> projection[ProjectionWords];
inline void Note(Projection at,U n=1) {
    const U old=projection[at].load(std::memory_order_relaxed);
    projection[at].store(n>UINT32_MAX-old ? UINT32_MAX : old+n,std::memory_order_relaxed);
}
enum Tail : U { SnapshotRows, SnapshotMiss, BidHits, BidMiss, Steep, SteepMiss,
    ResolveCalls, ResolveFallback, Detail, Flanks=Detail+11*4, FlankMiss, Threshold, ThresholdMiss, TailWords };
static_assert(TailWords==KNTWR_ARMY_TAIL_WORDS);
inline std::atomic<U> tail[TailWords];
inline void Count(Tail w, U n=1) {
    const U v=tail[w].load(std::memory_order_relaxed);
    tail[w].store(n>UINT32_MAX-v ? UINT32_MAX : v+n,std::memory_order_relaxed);
}
inline void SnapshotTail(volatile U* out) {
    for (U i=0;i<TailWords;++i) out[i]=tail[i].load(std::memory_order_relaxed);
}
struct DetailRow { U va, calls; uint64_t ticks; };
// Keep the seven fixed call sites and the four most expensive commands
// in the receipt, even if a cheap command appeared first in the battle.
inline DetailRow details[32];
inline uint64_t detailTime[_countof(details)];
inline U DetailIndex(U va) {
    U i=7;
    while (i<_countof(details)-1 && details[i].va && details[i].va!=va) ++i;
    details[i].va=i==_countof(details)-1 ? UINT32_MAX : va;
    return i;
}
inline uint64_t Clock() { LARGE_INTEGER now; QueryPerformanceCounter(&now); return now.QuadPart; }
inline void BeginUnit() {
    insideUnit=true;
    if (!kntwr_attribution::enabled) return;
    memset(current,0,sizeof current);
    memset(detailTime,0,sizeof detailTime);
}
inline void UnitDuration(uint64_t q, U va, U men, uint64_t solver) {
    insideUnit=false;
    if (!kntwr_attribution::enabled) return;
    const auto scaled = q * 10000;
    const U i = scaled < frequency ? 0 : scaled < frequency*10 ? 1 : scaled < frequency*100 ? 2 : scaled < frequency*500 ? 3 : 4;
    ++calls[i];
    duration[i] += q;
    ++cost.n;
    cost.units+=q;
    if (q>cost.longest) { cost.longest=q; cost.va=va; }
    if (i < 2) {
        uint64_t left = q;
        for (U k=0; k<Other; ++k) {
            const auto part = current[k] < left ? current[k] : left;
            ordinary[k] += part;
            left -= part;
        }
        ordinary[Other] += left;
        for (U k=0;k<_countof(details);++k) if (detailTime[k]) {
            details[k].ticks+=detailTime[k];
            ++details[k].calls;
        }
        if (!i) return;
    }
    auto& rows = slow[i==1 ? 2 : U(i>=3)];
    U k = 0;
    while (k < _countof(rows)-1 && rows[k].n && rows[k].va != va) ++k;
    auto& row = rows[k];
    // 0 means no nested callback. Reserve the last slot for all excess VAs.
    row.va = k == _countof(rows)-1 ? UINT32_MAX : va;
    ++row.n;
    row.q += q;
    row.solver += solver;
    row.men += men;
}
inline void PublishDurations() {
    PublishTick();
    auto storeTime = [](U at, uint64_t q) {
        const auto us = Micros(q);
        counts[at].store(U(us),std::memory_order_relaxed);
        counts[at+1].store(U(us>>32),std::memory_order_relaxed);
    };
    for (U k=0; k<Parts; ++k) storeTime(Ordinary+2*k,ordinary[k]);
    storeTime(ReissueUs,reissueTicks);
    U order[]={0,1,2,3,4,5,6,7,8,9,10};
    for (U k=11;k<_countof(details) && details[k].va;++k) {
        U least=7;
        for (U t=8;t<_countof(order);++t) if (details[order[t]].ticks<details[order[least]].ticks) least=t;
        if (details[k].ticks>details[order[least]].ticks) order[least]=k;
    }
    for (U k=0;k<_countof(order);++k) {
        const auto& row=details[order[k]];
        const auto us=Micros(row.ticks);
        const U at=Detail+4*k;
        tail[at]=row.va; tail[at+1]=row.calls;
        tail[at+2]=U(us); tail[at+3]=U(us>>32);
    }
    for (U i = 0; i < 5; ++i) {
        const uint64_t us = Micros(duration[i]);
        counts[Histogram+3*i].store(calls[i], std::memory_order_relaxed);
        counts[Histogram+3*i+1].store(static_cast<U>(us), std::memory_order_relaxed);
        counts[Histogram+3*i+2].store(static_cast<U>(us >> 32), std::memory_order_relaxed);
    }
    for (U bucket = 0; bucket < 3; ++bucket) {
        for (U k = 0; k < KNTWR_ARMY_DOMINANT_ROWS; ++k) {
            const auto& row = slow[bucket][k];
            if (!row.n) break;
            const U base = bucket==2 ? mediumBase+k*KNTWR_ARMY_DOMINANT_STRIDE :
                Dominant + (bucket*KNTWR_ARMY_DOMINANT_ROWS+k)*KNTWR_ARMY_DOMINANT_STRIDE;
            auto* out=bucket==2 ? costs : counts;
            const uint64_t us = Micros(row.q), nested = Micros(row.solver);
            const U data[] = {row.va,row.n,U(us),U(us>>32),U(nested),U(nested>>32),row.men};
            for (U j=0; j<_countof(data); ++j) out[base+j].store(data[j],std::memory_order_relaxed);
        }
    }
}
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline float F(U p) { return *reinterpret_cast<const float*>(p); }
inline uint16_t Control() {
    uint16_t cw;
    __asm fnstcw cw
    return cw;
}
constexpr U maxJobs = 256, maxMen = 800, geometrySize = 0x1051;
struct Roster {
    U data, n, men[maxMen];
    bool Read(U list) {
        n = D(list); data = D(list + 4);
        if (!n || n > maxMen || !data) return false;
        memcpy(men, reinterpret_cast<void*>(data), n * 4);
        return true;
    }
    bool Matches(U list) const {
        return D(list) == n && D(list + 4) == data && !memcmp(men, reinterpret_cast<void*>(data), n * 4);
    }
};
// The 582292 scan reads the side's +44/+48 array. Present a private
// subsequence to its owner loop; the actual side and its array never change.
struct Candidates {
    U side, formation, radius, x, z;
    U original[maxJobs];
    U header[0x44/4], count, data, nearby[maxJobs];
    U enemies[maxJobs], allies[maxJobs], enemyCount, allyCount, allyRoster[maxJobs], allySize;
    float enemyD2[maxJobs], enemyRadius[maxJobs], allyD2[maxJobs], allyRadius[maxJobs];
    U order, prior, chosen, box[9], enemyBoxes[maxJobs][9];
    Projection reason;
};
struct Unit {
    Roster roster;
    U model, limits[4], sumA, sumB;
    U formEnd, slotEnd;
    Candidates candidates;
    U flank[3], width, angle, flankSide;
    bool inside, getters;
};
struct Record { U man, x, z, angle, radius, a, b; };
static_assert(sizeof(Record) == 28);
struct Region { U area, n; float x, z; };
struct RegionSummary {
    Region groups[16];
    U count, front, grid;
    bool any;
};
struct Formation {
    Roster roster;
    U before[0x98/4], after[0x98/4], tick;
    Record records[maxMen];
    float distances[maxMen];
    U nearest[19]; // live locals [esp+30..78] at 53C5FF
    RegionSummary regions;
    bool ready;
};
struct Storage { Unit units[maxJobs]; Formation formations[maxJobs]; };
inline Storage* storage;
inline Method geometry, nearest;
inline bool filter;
inline U classifier, resultCapacity=100;
inline U delta, pending, unitCount, formCount, unitKeys[maxJobs], formKeys[maxJobs], mxcsr;
inline uint16_t control;
inline bool Start(U imageDelta, bool enabled) {
    for (auto& c : counts) c.store(0, std::memory_order_relaxed);
    delta = imageDelta;
    if (kntwr_attribution::enabled) {
        LARGE_INTEGER hz;
        QueryPerformanceFrequency(&hz);
        frequency = hz.QuadPart;
    }
    memset(calls, 0, sizeof calls);
    memset(duration, 0, sizeof duration);
    memset(slow, 0, sizeof slow);
    cost={};
    insideUnit=jointSeed=settled=false;
    destinations=issue=ringMoves=farMoves=lazyMoves=bursts=false;
    for (auto& w:burstWords) w.store(0,std::memory_order_relaxed);
    regeneration=false;
    for (auto& w:regenWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:policyCounters) w.store(0,std::memory_order_relaxed);
    for (auto& w:compactWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:farWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:lazyWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:ringWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:issueWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:destinationWords) w.store(0,std::memory_order_relaxed);
    for (auto& w:stageWords) w.store(0,std::memory_order_relaxed);
    smallest=0;
    memset(ranks,0,sizeof ranks);
    for (auto& w:costs) w.store(0,std::memory_order_relaxed);
    memset(ordinary, 0, sizeof ordinary);
    reissueTicks = 0;
    batch = reads = filter = false;
    stageRows = bidCache = steep = false;
    projected=false;
    classifier=0;
    for (auto& c:projection) c.store(0,std::memory_order_relaxed);
    for (auto& c : tail) c.store(0,std::memory_order_relaxed);
    memset(details,0,sizeof details);
    constexpr U sites[]={0x57F08E,0x57F099,0x57F138,0x580B85,0x582002,0x58202E,0x58214A};
    for (U i=0;i<_countof(sites);++i) details[i].va=sites[i];
    nearest = nullptr;
    tick = 0;
    if (enabled) storage = static_cast<Storage*>(VirtualAlloc(nullptr, sizeof(Storage), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    return !enabled || storage;
}
inline void End() { pending = unitCount = formCount = 0; }
inline void Stop() {
    End();
    if (storage) VirtualFree(storage, 0, MEM_RELEASE);
    storage = nullptr;
    geometry = nullptr;
}
// 53D1A0's argument is a private vector. Its unused first word holds the
// fixed-size distance buffer. No TLS initialization, game heap or draw calls.
template<class Body> bool BindGeometry(const Body& b) {
    constexpr uint16_t rel[] = {0x64,0x6d,0x80,0xd4,0xdc,0x11b,0x145,0x167,0x17e,0x18d,0x1a1,0x1ae,0x1b5,0x1c5,
        0x1e2,0x1f9,0x1ff,0x229,0x230,0x277,0x321,0x339,0x4e9,0x4f5,0x517,0x537,0x541,0x56e,0x594,0x5d6,0x5ea,
        0x73b,0x756,0x7a9,0x7d7,0x800,0x80a,0x9d3,0xa21,0xb74,0xb7d,0xb87,0xca1,0xd6f,0xde7,0xe5c,0xee9,0xefa,
        0xf4c,0xf5a,0xf62,0xf73,0xf7b,0x1007,0x1016,0x1020};
    if (!b.Pin(geometrySize, 0x0FA0F1AE149E351Cull, rel, _countof(rel))) return false;
    auto at = [&](U va) { return b.copy + (va - b.va); };
    memset(at(0x53D26C), 0x90, 0x20);
    memcpy(at(0x53D2B9), "\x33\xd2\x90\x90\x90\x90", 6); // xor edx,edx
    memset(at(0x53D2E4), 0x90, 5);
    memset(at(0x53D302), 0x90, 4); // count <= maxMen; no growth
    memcpy(at(0x53D306), "\x8b\x45\x08\x8b\x00", 5); // eax = **(ebp+8)
    memset(at(0x53D3C7), 0x90, 6); // keep inc edx; drop both global accesses
    memset(at(0x53D3CE), 0x90, 6);
    for (U site : {0x53D415u,0x53D732u,0x53D788u})
        memcpy(at(site), "\x8b\x55\x08\x8b\x12\x90", 6);
    *at(0x53DD6E) = 0xE9;
    b.Redirect(0x53DD6E, reinterpret_cast<U>(at(0x53E1AF)));
    geometry = reinterpret_cast<Method>(b.copy);
    return true;
}
inline bool Environment() { return (_mm_getcsr() & ~63u) == mxcsr && Control() == control; }
// 80E9D0 reads the position, optionally through a frame transform. The
// only game inputs sampled early here are the other units' centers/radii.
inline const float* Center(U formation, float* temp) {
    return reinterpret_cast<const float* (__thiscall*)(U,float*)>(delta+0x80E9D0)(formation+0x6DC,temp);
}
inline void Filter(Candidates& c, U unit) {
    c.side=0;
    const U parent=D(unit+0x1EC), f=D(unit+0xADC);
    if (!parent || !f) return;
    const U side=D(parent+0xD8);
    if (!side) return;
    const U n=D(side+0x44);
    if (!n || n>maxJobs) return;
    memcpy(c.original,reinterpret_cast<void*>(D(side+0x48)),4*n);
    c.formation=f;
    c.radius=D(f+0x670);
    float local[3];
    const float* p=Center(f,local);
    memcpy(&c.x,p,4); memcpy(&c.z,p+2,4);
    const float radius=F(f+0x670)+F(delta+0x1318064);
    c.count=0;
    c.enemyCount=c.allyCount=c.allySize=0;
    c.order=0;
    float best=0;
    const U depth=projected && D(f)==delta+0x13211D8 ? D(f+0x460) : 0;
    if (depth && depth<=8) {
        const U cmd=D(f+0x418+8*depth);
        if (cmd && D(cmd)==delta+0x1324B54 && D(cmd+4)==f && D(f+0x510)==unit) {
            c.order=cmd;
            c.prior=D(cmd+0x30);
            c.chosen=0;
            best=c.prior ? 1225.f : 625.f;
            memcpy(c.box,reinterpret_cast<void*>(f+0x644),sizeof c.box);
        }
    }
    c.data=reinterpret_cast<U>(c.nearby);
    for (U i=0;i<n;++i) {
        const U other=D(c.original[i]+0xADC);
        if (!other) return;
        float temp[3];
        const auto* q=Center(other,temp);
        const float dx=p[0]-q[0], dz=p[2]-q[2], r=F(other+0x670)+radius;
        const float d=dx*dx+dz*dz;
        if (r*r>d) c.nearby[c.count++]=c.original[i];
        c.enemyD2[i]=d;
        c.enemyRadius[i]=F(other+0x670);
        if (!projected) continue;
        if (d<10000.f) c.enemies[c.enemyCount++]=c.original[i];
        // 5819D0 uses 701310's circle test before its exact box distance.
        if (c.order) {
            const float reach=F(f+0x670)+(c.prior ? 35.f : 25.f)+c.enemyRadius[i];
            if (reach*reach>d) {
                memcpy(c.enemyBoxes[i],reinterpret_cast<void*>(other+0x644),sizeof c.box);
                if (best<=0) continue;
                const float sep=reinterpret_cast<float (__thiscall*)(U,U)>(delta+0x5774A0)(other+0x644,f+0x644);
                if (best>sep) { best=sep; c.chosen=c.original[i]; }
            }
        }
    }
    c.header[0]=n;
    c.side=side;
}
// 5557E0 calls the flank classifier with a null exclusion. Its only
// writes are six output words. On the allied pass it asks each unit for
// its ID; never speculate an unknown virtual method on a worker.
inline bool PlainId(U unit) {
    const U vt=D(unit+0x10);
    if (!vt || !D(vt)) return false;
    const auto* fn=reinterpret_cast<const uint8_t*>(D(vt));
    return (fn[0]==0x8B && fn[1]==0x41 && fn[3]==0xC3) ||
           (fn[0]==0x8B && fn[1]==0x81 && fn[6]==0xC3);
}
inline void SampleFlanks(Unit& j,U unit) {
    auto& c=j.candidates;
    const U side=c.side;
    c.reason=FlankSide;
    if (projected && classifier && side) {
        // The native/widened limit applies to nearby results, not source rows.
        // Only sample geometry here. Leave both virtual ID reads on owner.
        c.reason=FlankCapacity;
        if (c.enemyCount>resultCapacity) return;
        for (U i=0;i<D(side+0x20);++i) {
            const U ally=D(D(side+0x24)+4*i);
            const U n=D(ally+0xF0);
            if (n>maxJobs-c.allySize) return;
            for (U k=0;k<n;++k) {
                const U other=D(D(ally+0xF4)+4*k), f=D(other+0xADC);
                if (!f) { c.reason=FlankStructure; return; }
                const U index=c.allySize++;
                c.allyRoster[index]=other;
                float temp[3];
                const auto* q=Center(f,temp);
                const float dx=F(reinterpret_cast<U>(&c.x))-q[0], dz=F(reinterpret_cast<U>(&c.z))-q[2];
                const float d=dx*dx+dz*dz;
                c.allyD2[index]=d;
                c.allyRadius[index]=F(f+0x670);
                if (d<10000.f) {
                    if (c.allyCount==resultCapacity) return;
                    c.allies[c.allyCount++]=other;
                }
            }
        }
        j.flankSide=side;
        return;
    }
    c.reason=side ? FlankLegacy : FlankSide;
    // 6C9D50 and 701260 each use a 100-entry stack vector.
    if (resultCapacity!=100 || !side || c.header[0]>100 || !D(unit+0x14) || !D(D(unit+0x14)+8)) return;
    U total=0;
    for (U i=0;i<D(side+0x20);++i) {
        const U ally=D(D(side+0x24)+4*i);
        const U n=D(ally+0xF0);
        if (n>100-total || (n && !PlainId(unit))) return;
        total+=n;
        for (U k=0;k<n;++k) {
            const U other=D(D(ally+0xF4)+4*k);
            if (!D(other+0xADC) || !PlainId(other)) return;
        }
    }
    U scratch;
    j.width=D(c.formation+0x650);
    j.angle=*reinterpret_cast<const uint16_t*>(c.formation+0x64C);
    const U center[]={c.x,c.z};
    using Classify=void (__thiscall*)(U,U*,U*,U*,U*,U*,U*,const U*,U,U,U);
    reinterpret_cast<Classify>(delta+0x554E40)(unit,&scratch,&scratch,&scratch,
        j.flank,j.flank+1,j.flank+2,center,j.angle,0,0);
    j.flankSide=side;
}
inline void SampleUnit(Unit& j, U unit) {
    j.flankSide=0;
    j.candidates.reason=FlankSide;
    j.candidates.side=0;
    if (filter) {
        Filter(j.candidates,unit);
        if (stageRows) SampleFlanks(j,unit);
    }
    j.getters = j.inside = false;
    if (!j.roster.Read(unit + 0x2CC) || !D(unit + 0x14)) return;
    j.model = D(D(unit + 0x14) + 8);
    if (!j.model) return;
    memcpy(j.limits, reinterpret_cast<void*>(j.model + 0x84), sizeof j.limits);
    const U lo = j.model + 0x84;
    U a = 0, b = 0;
    j.inside = j.getters = true;
    for (U i = 0; i < j.roster.n; ++i) {
        const U m = j.roster.men[i], vt = D(m);
        const float x = F(m + 0x48), z = F(m + 0x50), r = F(m + 0x58);
        j.inside &= F(lo) <= x-r && F(lo+4) <= z-r && x+r <= F(lo+8) && z+r <= F(lo+12);
        if (j.getters && (D(vt + 0xE4) != delta + 0x5CCF00 || D(vt + 0xE0) != delta + 0x5CCF10)) j.getters = false;
        if (j.getters) { a += D(m + 0x370); b += D(m + 0x374); }
    }
    j.sumA = a / j.roster.n;
    j.sumB = b / j.roster.n;
}
// 67A790 -> 6498B0: a uniform 2x2 neighborhood needs neither the
// polygon test nor the global growable candidate vector. Leave exceptional
// cells, attachment virtuals and all allocations to the ordered owner.
inline U Grid(U model) {
    const U nav=D(model+0xB4);
    return nav ? D(D(D(nav)+8)+0xB8) : 0;
}
inline U GridCell(float p, float scale, U origin, U limit) {
    const float f=p*scale;
    int cell;
    const float half=0.5f;
    __asm {
        fld f
        fadd st(0),st(0)
        fsub half
        fistp cell
    }
    const U v=origin+(cell>>1);
    return v<limit ? v : limit;
}
inline bool SummarizeRegions(Formation& j,U model) {
    auto& r=j.regions;
    r.grid=Grid(model);
    if (!r.grid) return false;
    const U grid=r.grid, bounds=D(D(grid+0x38)+8), cells=D(grid), shift=D(grid+8);
    const U origin=D(grid+0x10), limit=D(grid+0x14), dim=D(grid+12), areas=D(D(grid+0x3C)+0x50);
    const float scale=F(grid+0x24);
    r.count=r.front=0;
    r.any=false;
    for (U i=0;i<j.roster.n;++i) {
        const auto& row=j.records[i];
        if (row.a) return false;
        const float x=F(reinterpret_cast<U>(&row.x)), z=F(reinterpret_cast<U>(&row.z));
        if (!(x>=F(bounds+0x74) && x<=F(bounds+0x7C) && z>=F(bounds+0x78) && z<=F(bounds+0x80))) return false;
        const U a=GridCell(x,scale,origin,limit), b=GridCell(z,scale,origin,limit);
        if (a>=dim-1 || b>=dim-1) return false;
        const U cell=cells+8*((b<<shift)+a)+4, stride=8u<<shift;
        const U id=D(cell)&0xFFFF;
        if (id>=0xFFFE || (D(cell+8)&0xFFFF)!=id ||
            (D(cell+stride)&0xFFFF)!=id || (D(cell+stride+8)&0xFFFF)!=id) return false;
        const U area=D(areas+4*id);
        if (D(area+0x18)==1) return false;
        if (row.man==j.nearest[18]) r.front=area;
        r.any |= row.b!=0;
        U k=0;
        while (k<r.count && r.groups[k].area!=area) ++k;
        if (k==r.count) {
            if (k==_countof(r.groups)) return false;
            r.groups[r.count++]={area,0,F(delta+0x14A3BB8),F(delta+0x14A3BBC)};
        }
        auto& g=r.groups[k];
        ++g.n; g.x+=x; g.z+=z;
    }
    for (U i=0;i<r.count;++i) {
        auto& g=r.groups[i];
        const float inv=1.f/static_cast<float>(g.n);
        g.x*=inv; g.z*=inv;
    }
    return true;
}
inline void SampleFormation(Formation& j, U agg) {
    j.ready = false;
    const U members = D(agg + 4);
    if (!members || !D(agg) || !D(D(agg) + 8)) return;
    const U model = D(D(agg) + 8), manager = D(model + 0xB0);
    j.tick = D(model + 0x58);
    // 53C183..53C1AE: roughly half the formations skip this tick. If a
    // command changes the decision, the intact owner branch runs it natively.
    if (!manager || (!*reinterpret_cast<const uint8_t*>(agg - 0x62C + 0x514) &&
        D(manager + 0x14) > 1 && ((D(agg + 8) ^ j.tick) & 1))) return;
    if (!j.roster.Read(members + 0xC) || j.roster.n < 2 || D(agg + 0x8C) > 7 || D(agg + 0x90) >= 7) return;
    memcpy(j.before, reinterpret_cast<void*>(agg), sizeof j.before);
    memcpy(j.after, j.before, sizeof j.after);
    for (U i = 0; i < j.roster.n; ++i) {
        const U m = j.roster.men[i];
        j.records[i] = {m, D(m+0x48), D(m+0x50), *reinterpret_cast<const uint16_t*>(m+0x64), D(m+0x620), D(m+0x10), D(m+0x18)};
    }
    U vector[] = {reinterpret_cast<U>(j.distances), maxMen, j.roster.n, reinterpret_cast<U>(j.records)};
    reinterpret_cast<Method>(delta + 0x53A390)(j.after, vector);
    reinterpret_cast<Method>(delta + 0x53A1D0)(j.after, vector);
    geometry(j.after, vector);
    if (nearest) {
        vector[0]=reinterpret_cast<U>(j.nearest);
        nearest(j.after,vector);
        if (!SummarizeRegions(j,model)) j.regions.count=0;
    }
    j.ready = true;
}
inline void __fastcall Compute(void*, U i) {
    const U saved = _mm_getcsr();
    const uint16_t cw = Control();
    _mm_setcsr(mxcsr);
    __asm fldcw control
    if (i < unitCount) SampleUnit(storage->units[i], unitKeys[i]);
    else SampleFormation(storage->formations[i-unitCount], formKeys[i-unitCount]);
    __asm fldcw cw
    _mm_setcsr(saved);
}
inline void Prepare(U army) {
    End();
    mxcsr = _mm_getcsr() & ~63u; control = Control();
    if ((mxcsr & 0x1F80) != 0x1F80 || (control & 63) != 63) return;
    for (U list : {0xF0u, 0x1A4u}) {
        const U n = D(army + list), units = D(army + list + 4);
        for (U i = 0; i < n && unitCount < maxJobs; ++i) {
            const U unit = D(units + 4*i);
            unitKeys[unitCount++] = unit;
            for (U off : {0xAB0u, 0xACCu}) {
                const U size = D(unit + off), data = D(unit + off + 4);
                for (U k = 0; k < size && formCount < maxJobs; ++k) {
                    const U f = D(data + 4*k);
                    if (f && D(f) == delta + 0x13211D8 && D(f + 0x18)) formKeys[formCount++] = f + 0x62C;
                }
            }
            storage->units[unitCount-1].formEnd = formCount;
        }
    }
}
inline void Begin(U army, Dispatch dispatch, U pool) {
    Prepare(army);
    DispatchMeasured(dispatch,pool,&Compute,unitCount+formCount,storage,SamplesTeam);
}
inline Unit* FindUnit(U u) {
    for (U i = 0; i < unitCount; ++i) if (unitKeys[i] == u) return &storage->units[i];
    return nullptr;
}
// Earlier formations in the same stage can change size or position without
// changing either roster. D2 and radius suffice for circle/side queries;
// 5819D0 also ranks oriented boxes, so a rotation alone can change its winner.
inline bool CurrentGeometry(const Candidates& c,bool allies,bool target=false) {
    const auto n=allies ? c.allySize : c.header[0];
    const auto* roster=allies ? c.allyRoster : c.original;
    const auto* radii=allies ? c.allyRadius : c.enemyRadius;
    const auto* distances=allies ? c.allyD2 : c.enemyD2;
    float x,z;
    memcpy(&x,&c.x,4); memcpy(&z,&c.z,4);
    if (target) {
        float tmp[3];
        const auto* p=Center(c.formation,tmp);
        if (x!=p[0] || z!=p[2]) return false;
    }
    for (U i=0;i<n;++i) {
        const U f=D(roster[i]+0xADC);
        if (!f || F(f+0x670)!=radii[i]) return false;
        float tmp[3];
        const auto* p=D(f+0x6EC) ? Center(f,tmp) : reinterpret_cast<const float*>(f+0x6DC);
        const float dx=x-p[0],dz=z-p[2], d=dx*dx+dz*dz;
        if (d!=distances[i]) return false;
        if (target) {
            const float r=F(c.formation+0x670)+(c.prior ? 35.f : 25.f)+radii[i];
            if (r*r>d && memcmp(c.enemyBoxes[i],reinterpret_cast<void*>(f+0x644),sizeof c.box)) return false;
        }
    }
    return true;
}
inline bool CurrentEnemies(const Candidates& c,U unit) {
    return c.side && D(unit+0x1EC) && D(D(unit+0x1EC)+0xD8)==c.side && D(unit+0xADC)==c.formation &&
        D(c.side+0x44)==c.header[0] && !memcmp(c.original,reinterpret_cast<void*>(D(c.side+0x48)),4*c.header[0]) &&
        Environment();
}
inline bool CurrentAllies(const Candidates& c) {
    U seen=0;
    for (U i=0;i<D(c.side+0x20);++i) {
        const U army=D(D(c.side+0x24)+4*i), n=D(army+0xF0);
        if (n>c.allySize-seen || (n && memcmp(c.allyRoster+seen,reinterpret_cast<void*>(D(army+0xF4)),4*n))) return false;
        seen+=n;
    }
    return seen==c.allySize;
}
// 554E40 is called synchronously; the classifier's two scans take no
// ownership of these pointers. All ID comparisons remain native.
inline const Candidates* flankInput;
template<bool Allies> U __fastcall FlankList(U,U,U* out,U,U,U) {
    const auto& c=*flankInput;
    const U count=Allies ? c.allyCount : c.enemyCount;
    out[resultCapacity]=count;
    memcpy(out,Allies ? c.allies : c.enemies,4*count);
    return reinterpret_cast<U>(out);
}
// 6C9D50 and 701260 consume only the ordered, strictly inside-100
// subset. Radius and distance changes that preserve it do not invalidate
// 554E40: it still classifies the live boxes and reads IDs on the owner.
inline bool SameNeighborhood(const Candidates& c,bool allies) {
    const U n=allies ? c.allySize : c.header[0], count=allies ? c.allyCount : c.enemyCount;
    const auto* roster=allies ? c.allyRoster : c.original;
    const auto* nearby=allies ? c.allies : c.enemies;
    float own[3];
    const auto* center=Center(c.formation,own);
    const float x=center[0],z=center[2];
    U seen=0;
    for (U i=0;i<n;++i) {
        const U f=D(roster[i]+0xADC);
        if (!f) return false;
        float tmp[3];
        const auto* p=D(f+0x6EC) ? Center(f,tmp) : reinterpret_cast<const float*>(f+0x6DC);
        const float dx=x-p[0],dz=z-p[2];
        if (dx*dx+dz*dz<10000.f && (seen==count || nearby[seen++]!=roster[i])) return false;
    }
    return seen==count;
}
inline void __fastcall PublishFlanks(U unit) {
    auto* j=FindUnit(unit);
    if (projected && classifier) {
        if (j && j->flankSide && CurrentEnemies(j->candidates,unit) && CurrentAllies(j->candidates) &&
            (farMoves ? SameNeighborhood(j->candidates,false) && SameNeighborhood(j->candidates,true) :
                        CurrentGeometry(j->candidates,false) && CurrentGeometry(j->candidates,true))) {
            auto* out=reinterpret_cast<U*>(unit+0xD5C);
            const U f=j->candidates.formation;
            float temp[3];
            const auto* p=Center(f,temp);
            if (farMoves || (!memcmp(p,&j->candidates.x,4) && !memcmp(p+2,&j->candidates.z,4))) {
                const float center[]={p[0],p[2]};
                U scratch;
                using Classify=void (__thiscall*)(U,U*,U*,U*,U*,U*,U*,const float*,U,U,U);
                flankInput=&j->candidates;
                reinterpret_cast<Classify>(classifier)(unit,&scratch,&scratch,&scratch,out,out+1,out+2,
                    center,*reinterpret_cast<const uint16_t*>(f+0x64C),0,0);
                flankInput=nullptr;
                if (farMoves) Far(FlankLists);
                Count(Flanks);
                return;
            }
        }
    } else if (j && j->flankSide && D(unit+0x1EC) && D(D(unit+0x1EC)+0xD8)==j->flankSide &&
        D(unit+0xADC)==j->candidates.formation && Environment()) {
        const U f=j->candidates.formation;
        float temp[3];
        const auto* p=Center(f,temp);
        if (D(f+0x650)==j->width && *reinterpret_cast<const uint16_t*>(f+0x64C)==j->angle &&
            !memcmp(p,&j->candidates.x,4) && !memcmp(p+2,&j->candidates.z,4)) {
            memcpy(reinterpret_cast<void*>(unit+0xD5C),j->flank,sizeof j->flank);
            Count(Flanks);
            return;
        }
    }
    if (farMoves) Far(FlankListMiss);
    Note(!j ? FlankSide : j->flankSide ? FlankChanged : j->candidates.reason);
    Count(FlankMiss);
    reinterpret_cast<void (__thiscall*)(U)>(delta+0x5557E0)(unit);
}
inline bool Inside(U u) {
    Unit* j = FindUnit(u);
    const bool hit = j && j->inside && D(u + 0xAA0) && D(D(u + 0x14) + 8) == j->model &&
        !memcmp(j->limits, reinterpret_cast<void*>(j->model + 0x84), sizeof j->limits) && Environment() && j->roster.Matches(u + 0x2CC);
    Add(hit ? Bounds : BoundsFallback);
    return hit;
}
// Cover the native reset branch and the full on-miss getter loop too.
inline uint64_t fatigueBegin;
inline void __fastcall BeginFatigue(U unit) {
    fatigueBegin = Clock();
    *reinterpret_cast<U*>(unit+0xC74)=0;
}
inline void EndFatigue() {
    current[CheckFatigue] += Clock()-fatigueBegin;
}
inline __declspec(naked) void FatigueExit() {
    __asm {
        call EndFatigue
        cmp dword ptr [ebx + 0x930], 0
        ret
    }
}
inline bool __fastcall Average(U u) {
    Unit* j = FindUnit(u);
    if (j && j->getters && j->roster.Matches(u + 0x2CC)) {
        *reinterpret_cast<U*>(u + 0xC74) = j->sumA;
        *reinterpret_cast<U*>(u + 0xC70) = j->sumB;
        j->getters = false;
        Add(Fatigue);
        return true;
    }
    Add(FatigueFallback);
    return false;
}
// 57F15E is reached only on the nonempty, non-reset branch. On a miss
// replay the three displaced zeroes; the native getter loop remains intact.
inline U fatigueDone, fatigueLoop;
inline __declspec(naked) void FatigueEntry() {
    __asm {
        mov ecx, ebx
        call Average
        test al, al
        jz missed
        jmp dword ptr [fatigueDone]
    missed:
        xor ecx, ecx
        xor ebp, ebp
        xor esi, esi
        jmp dword ptr [fatigueLoop]
    }
}
inline U __fastcall SelectCandidates(U unit, const U* frame) {
    const auto* j=FindUnit(unit);
    if (j) {
        const auto& c=j->candidates;
        // 582275 still has the owner's unexpanded radius and world center.
        if (c.side && c.side==frame[0x24/4] && D(unit+0xADC)==c.formation &&
            c.radius==frame[3] && c.x==frame[7] && c.z==frame[8] && Environment() &&
            D(c.side+0x44)==c.header[0] && !memcmp(c.original,reinterpret_cast<void*>(D(c.side+0x48)),4*c.header[0]) &&
            CurrentGeometry(c,false)) {
            Add(Nearby);
            return reinterpret_cast<U>(c.header);
        }
    }
    Add(NearbyFallback);
    return 0;
}
inline U* navigationFrame;
inline RegionSummary* regions;
inline void __fastcall PublishRegions(U agg,U,U vector,U front) {
    const auto* r=regions;
    regions=nullptr;
    const U model=D(D(agg)+8);
    if (!r || !r->count || r->count>D(agg+0xF4) || Grid(model)!=r->grid ||
        D(delta+0x14D0A7C)==0 || D(delta+0x14D0A74) || D(delta+0x14D0A70)<1) {
        Add(RegionsFallback);
        reinterpret_cast<void (__thiscall*)(U,U,U)>(delta+0x53E500)(agg,vector,front);
        return;
    }
    Add(Regions);
    memcpy(reinterpret_cast<void*>(D(agg+0xFC)),r->groups,r->count*sizeof(Region));
    auto* out=reinterpret_cast<U*>(agg);
    out[0x98/4]=r->front;
    out[0xF8/4]=r->count;
    out[0xEC/4]=out[0x104/4]=out[0x114/4]=out[0x11C/4]=0;
    *reinterpret_cast<uint16_t*>(agg+0x100)=0;
    *reinterpret_cast<uint8_t*>(agg+0x108)=r->any;
}
inline bool __fastcall Apply(U agg, U padding) {
    navigationFrame=nullptr;
    regions=nullptr;
    auto* vector = reinterpret_cast<U*>(delta + 0x14A3ED8);
    for (U i = 0; i < formCount; ++i) if (formKeys[i] == agg) {
        Formation& j = storage->formations[i];
        if (!j.ready || vector[2] || vector[1] < j.roster.n || !Environment() ||
            memcmp(j.before, reinterpret_cast<void*>(agg), sizeof j.before)) break;
        const U model = D(D(agg) + 8), manager = D(model + 0xB0);
        if (D(model + 0x58) != j.tick || !manager || *reinterpret_cast<const uint8_t*>(manager + 0x2B44) ||
            !j.roster.Matches(D(agg + 4) + 0xC)) break;
        j.ready = false;
        // 519150 writes only the low word of the stack temporary's angle.
        auto* out = reinterpret_cast<Record*>(vector[3]);
        for (U k = 0; k < j.roster.n; ++k) {
            out[k] = j.records[k];
            out[k].angle |= padding << 16;
        }
        vector[2] = j.roster.n;
        memcpy(reinterpret_cast<void*>(agg + 12), j.after + 3, sizeof j.after - 12);
        if (nearest) {
            navigationFrame=j.nearest;
            regions=&j.regions;
        }
        Add(Aggregate);
        return true;
    }
    Add(AggregateFallback);
    return false;
}
} // namespace kntwr_army_samples
