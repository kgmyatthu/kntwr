#pragma once
#include <stdint.h>
#include "core/native_workload.h"

// Owner-owned lifetime. No original executable instructions are patched.
namespace kntwr_loco { struct GridView; }
namespace kntwr_contact { struct Plan; }
namespace kntwr_collide {
// Streamed queries exclude self and deduplicate logical neighbours; secondaries are
// destinations only. This is an arithmetic ceiling, never a candidate allocation.
// Larger theoretical worlds explicitly stop at the 32-bit count representation.
constexpr uint32_t CandidateCountBound(uint32_t primary,uint32_t records) {
    const uint64_t count=uint64_t(primary)*(records?records-1u:0u);
    return count>UINT32_MAX?UINT32_MAX:static_cast<uint32_t>(count);
}
enum Word : uint32_t {
    Calls, SolverTicks, FallbackTicks, CapacityFallbacks, LayoutFallbacks,
    StickyFallbacks, Records, Cells, Pairs, Contacts, Callbacks,
    GatherUs, BinUs, PairsUs, ApplyUs, RebuildUs, StageUs, MaxUs,
    Faults, Rebuilds, Redistributions, LabelChanges, WorkerChunks,
    InlineChunks, MaxPairs, MaxRecords, NodeFallbacks, PoolFallbacks,
    ArenaFallbacks, LastException, OwnerContinuations, EligibleQueries,
    DiagnosticReason, DiagnosticRecord, DiagnosticNode, DiagnosticType,
    DiagnosticVtable, DiagnosticOwner, DiagnosticPayload, DiagnosticId,
    DiagnosticCell, DiagnosticExpectedRecord, NativeQueries, UnsupportedCells,
    ShapedPairs, GatherThreadUs, BinThreadUs, PairsThreadUs, ApplyThreadUs,
    RebuildThreadUs, AuditUs, StoreUs, RedistributeUs, CallbackUs, ReductionUs,
    ThreadClockFailures, StoreThreadUs, RedistributeThreadUs, CallbackThreadUs,
    ReductionThreadUs, AuditThreadUs,
    WordCount
};
enum NodeIssue : uint32_t {
    OwnType=1, OwnId, OwnPayload, OwnOwner, OwnCell, OwnCoverage,
    ChainType, ChainPrevious, ChainCell, ChainOwner, ChainPayload,
    ChainId, ChainArray, ChainCount
};
// Failure-boundary receipt in the existing Diagnostic* slots (no status ABI growth).
// For reason >= StagePrewriteRefusal: Record=query/record (UINT32_MAX when absent),
// Node=observed attempted count (UINT32_MAX with RefusalCountSaturated if larger),
// Type=inclusive bound, Vtable=site detail (chunk, cell, neighbour, member or secondary
// index; UINT32_MAX when absent), Owner=Phase,
// Payload=RefusalFlag bits, Id=failure Word, Cell=SourceKind attempted,
// ExpectedRecord=final attempt's NodeIssue.
// Replaced on every attempt, including owned->audit and runtime grow/retry.
enum CapacityIssue : uint32_t {
    StagePrewriteRefusal=0x100,
    CapacityNextSerial, CapacityRecordSerial, CapacityRecordMemberships,
    CapacityContactPackets, CapacityQueryPairs, CapacityChunkPairs,
    CapacityNativePairFold, CapacityGlobalPairFold, CapacityCellChainMemberships,
    CapacityAuditMemberships, CapacityNativeQueryVisits, CapacityPrimaryRecords,
    CapacityWorkRecords, CapacityWorkPrimary, CapacityWorkStorage, CapacityGridCells,
    CapacityOwnedRecords, CapacityOwnedMemberships, CapacityOwnedCells,
    CapacitySecondaryRecords, CapacityMergedRecords, CapacityTotalMemberships,
    CapacityContactFold, CapacityContactLinks
};
enum RefusalFlag : uint32_t {
    RefusalFullIdentity=1u, RefusalTerminal=2u, RefusalOwned=4u,
    RefusalNativeRequested=8u, RefusalAuditRetried=16u,
    RefusalGrowAttempted=32u, RefusalGrowthObserved=64u,
    RefusalReactivated=128u, RefusalStageRetried=256u, RefusalRebuild=512u,
    RefusalCountSaturated=1024u
};
struct Binding {
    uint32_t image_delta;
    void (__stdcall* dispatch)(uint32_t, uint32_t, uint32_t, void*);
    uint32_t pool;
    uint32_t workers;
    // Optional borrowed owned-grid publication reader (null = native chain audit path).
    // Missing/stale publications refuse before game writes. The low-serial path retains
    // guarded native behavior; high-serial worlds retry the full-identity native-chain audit.
    const kntwr_loco::GridView* (*read_grid)(void* manager);
    // kntwr_contact::Mode (0 off): ModeShadow plans every callback on the pool and compares it with
    // the original the owner still runs; ModeWorkers replays planned same-team effects on the owner.
    uint32_t contact_mode;
    // Optional VirtualAlloc-compatible contact-arena allocator (MEM_RESERVE|MEM_COMMIT,
    // PAGE_READWRITE). Owner-only; null uses VirtualAlloc. Released with VirtualFree.
    void* (*allocate_contacts)(uint32_t bytes);
    bool no_dense_redistribution;
    bool no_contact_validation_workers;
    bool no_effect_log;
    bool no_fused_gather;
    bool no_pipeline;
    bool no_stream;
    bool no_tail;
    bool no_slot_order;
    bool no_packet_rows;
    bool no_fold;
    bool no_reciprocal;
    bool no_projection;
};
// Separate append-only status block; never extends Word/WordCount.
enum SourceKind : uint32_t { SourceNone, SourceNativeAudit, SourceOwned };
enum SourceWord : uint32_t {
    // SourceKind of the most recent stage (SourceNone when it ran the original stage).
    Source,
    NativeStages,   // completed solver stages built from the native-chain audit
    OwnedStages,    // completed solver stages that borrowed the owned CSR
    OwnedRefusals,  // missing/stale owned publications, including safe native-audit retries
    SourceWordCount
};
enum PhaseWord : uint32_t {
    RegistryUs, OwnedCacheUs, RankUs, PlanDispatchUs, OverlapRedistributeUs, DeferredUs,
    DenseStages, DenseContacts, ValidationBatches, ValidationRows, ValidationRefusals,
    TrackerBatches, TrackerOps, Remainders, DeferredRows, PhaseWordCount
};
enum EffectWord : uint32_t {
    LogUses, LogFallbacks, SerialContacts, TrackerOnly, WriteContacts, AvoidContacts,
    EnemyContacts, OpaqueContacts, UnsupportedContacts, UnplannedContacts,
    LogRuns, FusedGathers, UnfusedGathers, EffectWordCount
};
enum PipelineWord : uint32_t {
    PipelineUses, PipelineFallbacks, OrderHits, OrderLookups, PacketReservations, RankRejects,
    Dispatches, DispatchUs, BarrierUs, BetweenUs, ValidationUs, DrainUs, TrackerDispatchUs,
    WorkerTrackerRows, OwnerTrackerRows, ExtraChunks,
    StreamUses, StreamFallbacks, FusedValidations, CrossHostRows, GrowthRows, EnemyRows,
    OwnerRegistry, OwnerBin, OwnerRank, OwnerOrder, OwnerFold, OwnerScatter, OwnerStores,
    OwnerWalk, OwnerDrain, OwnerOther,
    // Three words (dispatch count, wall us, chunk count) per Phase in declaration order.
    DispatchDetail, PipelineWordCount=DispatchDetail+13*3
};
enum TailWord : uint32_t {
    RepairUses, RepairFallbacks, RepairRecords, RepairCells, RepairGeometry, RepairMembership,
    RefusedIdentity, RefusedTopology, EnemyUses, EnemyFallbacks, EnemyDeferred, BalanceUses, BalanceFallbacks,
    PacketMeanUs, PacketLongestUs, PacketTailUs, PlanMeanUs, PlanLongestUs, PlanTailUs,
    SlowStages, SlowStageUs, SlowAudit, SlowRepaired, SlowBalanced, SlowEnemy, SlowGrowth,
    SlowDispatches, SlowDispatchUs, SlowBarrierUs, SlowBetweenUs, SlowContacts, SlowPairs, SlowRebuilds,
    SlowValidations, SlowRuns, SlowPhases, SlowOwner=SlowPhases+13, TailWordCount=SlowOwner+10
};
enum OrderWord : uint32_t {
    SlotUses, SlotFallbacks, SlotRecords,
    DispatchCpu, OrderWordCount=DispatchCpu+13
};
// Per phase, separated into <=18 ms and >18 ms stage cohorts after the final join.
enum StallWord : uint32_t {
    StallCalls, StallWall, StallCpu, StallLanes, StallWake, StallWait, StallJoin, StallBodies,
    StallOwnerIdle, StallWakeMax, StallWaitMax, StallBodyMax, StallStride, StallWordCount=2*13*StallStride
};
// Helperless dispatch counts per phase/cohort, then the longest solver calls.
// The retained prefix is in invocation order, including repeated phases.
enum WorstWord : uint32_t {
    WorstCounts=26, WorstRows=16, WorstDispatches=16, WorstStride=6+WorstDispatches*4,
    WorstWordCount=WorstCounts+WorstRows*WorstStride
};
void BeginTick(uint32_t tick);
void SampleWorst(uint32_t out[WorstWordCount]);
enum PacketWord : uint32_t { RowUses, RowFallbacks, MiddleStages, MiddleDispatch, PacketWordCount=MiddleDispatch+13*3 };
void SamplePacket(uint32_t out[PacketWordCount]);
enum FoldWord : uint32_t { FoldUses, FoldFallbacks, FoldContacts, FoldScatterUs, FoldWordCount };
void SampleFold(uint32_t out[FoldWordCount]);
enum ReciprocalWord : uint32_t { ReciprocalUses, ReciprocalFallbacks, ReverseOmitted, LinkedUses, LinkedFallbacks, ReciprocalWordCount };
void SampleReciprocal(uint32_t out[ReciprocalWordCount]);
enum ProjectionWord : uint32_t { ProjectionUses, ProjectionFallbacks, ProjectedRecords, RecomputedRecords,
    ProjectedPlans, ProjectionWordCount };
void SampleProjection(uint32_t out[ProjectionWordCount]);
// Resets counters and binds callbacks; no workload storage is reserved.
bool Start(const Binding& binding);
// Exact planned reservation (base + contact seed) after Start, without allocation;
// UINT32_MAX for invalid storage capacity. pairs is a full-width arithmetic ceiling;
// no candidate array is allocated. Contacts start at min(2*primary,pairs).
uint32_t EstimateActivationBytes(const kntwr_workload::Capacity& capacity);
// Owner-boundary allocation/prefault only. Independent primary/work and secondary ceilings
// are 131072 each; merged record/hash/audit storage supports 262144, allocated from actual capacity.
// Capacity exhaustion later refuses the whole stage before game writes.
bool Activate(void* manager,const kntwr_workload::Capacity& capacity);
uint32_t StorageBytes();
// Owner-only, after a CapacityContactPackets prewrite refusal. contacts is the EXACT
// accepted count in DiagnosticNode, bounded independently by the activation's
// candidate ceiling, 30-bit packet-link domain and representable byte layout.
// The estimate is zero if the existing rounded reservation fits the new layout,
// otherwise the full replacement reservation (budget it while the old one is live).
// Invalid/non-growing requests return UINT32_MAX.
uint32_t EstimateContactGrowthBytes(uint32_t contacts);
// Coherently re-carves existing slack or atomically replaces packets/outgoing/incoming/
// optional plans without copying stale preparation data. Allocation failure retains
// the old arena. Retry the untouched stage once.
bool GrowContactStorage(void* manager,uint32_t contacts);
// Called only after the routed tick/pool has drained. Retains counters.
void Stop();
// Retires optional owned publication/contact planning/pool use while keeping mandatory
// high-serial native-audit storage alive. Owner-only; call before stopping LOCO/the pool.
void RetireToOwnerAudit();
// Owner boundary only. Reuse the retained audit arena when possible; budget a full
// replacement before and after allocation otherwise. Failure leaves the audit live.
bool ResumeFromOwnerAudit(void* manager,const Binding& requested,const kntwr_workload::Capacity& capacity,
                          bool (*admit)(uint32_t reservation));
// Executes the stage. UINT32_MAX is a terminal prewrite capacity/layout refusal, never a stock retry.
uint32_t __fastcall Stage(void* manager);
// Universal native-stage gate, including SOFT_ACTIVE and every original-stage fallback.
// Low serial worlds preserve stageFn/queryFn semantics; oversized rebuilds use a bounded
// worklist bitmap. With next shared serial >65536, native u16 query identities are unsafe:
// a live activated solver runs full-width native-chain audit (pool or owner-only). Missing scratch,
// unsupported high-identity topology, or serials outside the avoidance domain return UINT32_MAX.
uint32_t GuardedStage(void* manager,uint32_t stageFn,uint32_t queryFn,uint32_t freeFn,
    volatile uint32_t* guardCounter=nullptr);
uint32_t RebuildGuards();
void Sample(uint32_t words[WordCount]);
void SampleSource(uint32_t words[SourceWordCount]);
void SamplePhases(uint32_t words[PhaseWordCount]);
void SampleEffects(uint32_t words[EffectWordCount]);
void SamplePipeline(uint32_t words[PipelineWordCount]);
void SampleTail(uint32_t words[TailWordCount]);
void SampleOrder(uint32_t words[OrderWordCount]);
void SampleStalls(uint32_t words[StallWordCount]);
// Internal oracle seam, owner-only between stages; not part of the runtime status ABI.
// Counts registry-map build attempts and exact-registry reuse hits since Start.
void RegistryMapOperations(uint32_t& builds, uint32_t& hits);
// Oracle seam, owner only, between stages: the most recent stage's contact plan rows
// (plans[0, rows) in contact order; null without a contact mode) and the number of Predict
// calls its plan phase made (counted at prediction, per chunk). Zero rows when no plan phase ran.
const kntwr_contact::Plan* ContactPlans(uint32_t& rows, uint32_t& predicted);
}
