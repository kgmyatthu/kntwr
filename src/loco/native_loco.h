#pragma once
#include <stdint.h>
#include "core/native_workload.h"

// Keep this order identical to kntwr_loco::Word and the append-only public status.
#define KNTWR_LOCO_WORD_LABELS \
    "version", "calls", "entities", "admitted", "rejected", \
    "reject_class", "reject_lifetime", "reject_activity", "reject_target", "reject_parked", \
    "reject_pending", "reject_charge_fire", "reject_posture_order", "reject_node", "reject_environment", \
    "wrapper_battle", "wrapper_alternate", "direct", "staging", \
    "admitted_us", "admitted_max_us", "rejected_us", "rejected_max_us", \
    "dispatch_us", "dispatch_max_us", "max_entities", "filtered", "cloned", "native", \
    "service_calls", "max_entity_services", "serviced_entities", \
    "unlink_grid", "unlink_owner", "insert_owner", "insert_grid", "sweep", "resolve", "height_owner", "wrapper_query", \
    "trace_overflow", "class_wrapper", "clone_bytes", "generation", "clone_enabled", "owner_thread", "reentry_refusals", "list_rescan_records"

// Independent diagnostics at site 13; these buckets overlap and are not a
// partition. Only reasons selected by enforced_mask refuse serial MOVE.
#define KNTWR_LOCO_GATE_LABELS \
    "version", "entities", "candidates", "admitted", "enforced_mask", \
    "class", "lifetime", "activity", "target", "parked", "pending", \
    "charge_fire", "posture_order", "node", "environment", \
    "charge_4e8", "fire_390", "fire_3bc", "fire_3c8", "posture_220", "order", \
    "slot_row", "reference_node", "holder_2cc", "holder_51c", \
    "activity_0", "activity_1", "activity_9", "activity_1d", "activity_23", "activity_0c", "activity_other", \
    "latch_618", "latch_619", "latch_f1", "latch_5ab", \
    "unclassified", "diagnostic_faults", "legacy_admitted", "newly_admitted", \
    "reserved_40", "reserved_41", "reserved_42", "reserved_43", \
    "reserved_44", "reserved_45", "reserved_46", "reserved_47"

#define KNTWR_LOCO_SERVICE_LABELS \
    "version", "enabled", "timed_calls", "stack_overflows", "abandoned_frames", \
    "clone_wall_us", "services_union_us", "outside_services_us", "max_depth", "qpc_failures", \
    "reserved_10", "reserved_11", \
    "unlink_grid_us", "unlink_owner_us", "insert_owner_us", "insert_grid_us", \
    "sweep_us", "resolve_us", "height_owner_us", "wrapper_query_us", \
    "unlink_grid_max_us", "unlink_owner_max_us", "insert_owner_max_us", "insert_grid_max_us", \
    "sweep_max_us", "resolve_max_us", "height_owner_max_us", "wrapper_query_max_us", \
    "unlink_grid_calls", "unlink_owner_calls", "insert_owner_calls", "insert_grid_calls", \
    "sweep_calls", "resolve_calls", "height_owner_calls", "wrapper_query_calls", \
    "reserved_36", "reserved_37", "reserved_38", "reserved_39"

#define KNTWR_LOCO_GRID_LABELS \
    "version", "captures", "records", "primary", "secondary", "memberships", "cells", "mismatches", \
    "sampled_records", "births", "removals", "reused_addresses", "capture_us", "csr_us", "faults", "refusals", \
    "generation", "epoch", "bytes", "max_records", "max_memberships", "native_order_cells", "unsupported_nodes", \
    "deactivations", "membership_removals", "reserved_25", "reserved_26", "reserved_27", "reserved_28", "reserved_29", "reserved_30", "reserved_31"
#define KNTWR_LOCO_PARALLEL_LABELS \
    "version", "enabled", "chunks", "worker_entities", "owner_entities", "needs_env", "needs_sweep", "needs_resolve", \
    "needs_class_wrapper", "needs_relationship", "needs_staging", "needs_duplicate", "replayed_services", \
    "capture_us", "csr_us", "kernel_us", "replay_us", "staging_us", "faults", "sticky", "inline_chunks", \
    "invalidated", "last_exception", "max_worker_run", "committed", "native_fallbacks", "needs_admission", \
    "last_entity", "last_ordinal", "last_eip", "last_access", "last_serial"

// B2 diagnostics are a new status tail; never resize the original parallel block.
#define KNTWR_LOCO_OWNED_LABELS \
    "version", "enabled", "worker_active_direct", "worker_active_battle", "worker_inactive", \
    "needs_class_wrapper", "needs_alternate_wrapper", "needs_pending", "needs_foreign_transform", \
    "needs_staging_oob", "needs_unit_dependency", "needs_sweep", "needs_resolve", "env_untested", \
    "needs_event", "needs_capacity", "needs_duplicate", \
    "replay_unlink_grid", "replay_unlink_owner", "replay_insert_owner", "replay_insert_grid", "replay_env", \
    "capture_us", "kernel_us", "replay_us", "worker_time_us", "max_chunk_us", "chunks", \
    "duplicate_refusals", "faults", "fallback_entities", "active_entities"

#define KNTWR_LOCO_OWNED_DETAIL_LABELS \
    "version", "quiet_enabled", "staging_initial_a3_zero", "staging_result_a3_zero", \
    "staging_clamp_callback", "actual_class_wrapper", "other_class", "actual_alternate_wrapper", \
    "unit_blocked_class", "unit_blocked_staging", "unit_blocked_other", \
    "observed_f0", "worker_f0", "observed_initial_a3_zero", "final_pass_records", "list_change_rescans"

// Per-stage B2 phase breakdown. `dispatches / loco_words.calls` must stay 1.0 per active stage.
// chunk_us histogram buckets are <=16, <=32, <=64, <=128, <=256, <=512, <=1024, >1024 microseconds.
// Outside quiet mode, replay_commit_us/replay_fallback_us estimate x16 from every 16th occurrence.
#define KNTWR_LOCO_OWNED_PHASE_LABELS \
    "version", "dispatches", "chunks", "list_entities", "max_chunk_entities", \
    "chunk_le16us", "chunk_le32us", "chunk_le64us", "chunk_le128us", "chunk_le256us", "chunk_le512us", "chunk_le1024us", "chunk_gt1024us", \
    "index_us", "scene_prepare_us", "catalog_prepare_us", "worker_prepare_us", "dispatch_wall_us", \
    "replay_loop_us", "replay_commit_est_us", "replay_fallback_est_us", "replay_samples", \
    "unprocessed", "validation_refusals", "chunk_time_sum_us", "computed", "worker_refused", \
    "participants_used", "chunk_size_last", "participant_overflow", "guarded_commits", "unguarded_commits"

// Raw cumulative QPC for 1/64 ordinals on alternating stages, not extrapolated. Clock is an empty
// interval. Control/profiled cover entire replay loops, including fallback and filtered ordinals.
#define KNTWR_LOCO_REPLAY_PHASE_LABELS \
    "lookup", "guard", "count", "fields", "unlink_grid", "unlink_owner", "insert_owner", "insert_grid", \
    "children", "bookkeeping", "clock", "control", "profiled"

// One-time activation work and paired chunk wall/CPU evidence; appended status block.
#define KNTWR_LOCO_OWNED_LOAD_LABELS \
    "version", "activation_calls", "activation_us", "scene_us", "catalog_us", "participants_us", "arena_us", \
    "model_changes", "capacity_refusals", "chunk_cpu_us", "chunk_wall_max_us", "chunk_cpu_at_wall_max_us", \
    "activation_failure_reason", "activation_exception", "activation_detail", "activation_actual"

// Stage C tail: old grid/status rows retain their original size and offsets. `dispatches` counts every
// separate pool dispatch of a publication: exactly two for a normal build (1: capture, identity, node validation,
// per-cell tally and strip totals; 2: row-run scan/scatter tasks plus the incarnation/accounting finish chunks), plus
// the optional native-chain verifier as its own final dispatch. Refusals before the first dispatch count none.
// `build_us` is the owner's whole entry-to-publication time (serial registry/identity construction and the owner
// plan between the dispatches included) and never includes verify_us.
#define KNTWR_LOCO_GRID_V2_LABELS \
    "version", "enabled", "verify_enabled", "builds", "build_us", "max_build_us", "records", "memberships", \
    "verify_mismatches", "verify_us", "dispatches", "committed_records", "record_reads", \
    "refusals", "faults", "epoch"

// Grid build row (MovementSlices Contract 2, appended after grid v2): phase timers are owner-QPC microsecond sums over
// every successful build. `registry_us` is the serial identity/hash pass that runs on the owner before dispatch 1;
// `capture_wall_us`/`build_wall_us` bracket dispatches 1 and 2; `plan_us` is everything the owner does between them.
// `registry_reuses` (word 15) counts builds whose registry arrays were byte-identical to the previous build, so the
// record/hash tables were reused instead of rebuilt.
#define KNTWR_LOCO_GRID_BUILD_LABELS \
    "version", "mode", "full_builds", "incremental_builds", "changed_records", \
    "delta_hint_records", "registry_us", "capture_wall_us", "plan_us", "build_wall_us", \
    "full_fallbacks", "last_fallback_reason", "shadow_compares", "shadow_mismatches", "dispatches", "registry_reuses"

// Relink row (MovementSlices Contract 2/3, appended after grid build): the site-13 soft-grid relink op log and apply.
// mode 0 off / 1 shadow / 2 live. `batches` counts applied batches with at least one op; flush_* count every flush
// (barrier) by cause: native-vtable fallback (untapped), class-wrapper clone fallback (not provably chain-free), end of
// replay loop / unwind, anything else (gate outside a logged occurrence, staging gate, batch capacity, serial fallback).
// log_us is a 1-in-16 sampled owner estimate (x16); apply_wall_us is the owner wall of every apply (serial and pool),
// apply_cpu_us the summed pool task time; shadow_us the owner time of the mirror apply + compare. `refusals` counts
// batches/ops that could not be verified or whose kernels saw a broken chain invariant; `untapped_writers` counts
// grid mismatches shadow mode attributes to writers outside the log. Words 28-31 histogram the applied batch sizes.
#define KNTWR_LOCO_RELINK_LABELS \
    "version", "mode", "stages", "ops_unlink", "ops_insert", \
    "collapsed", "batches", "flush_fallback", "flush_class_wrapper", "flush_end", \
    "flush_other", "max_batch_ops", "log_us", "apply_wall_us", "apply_cpu_us", \
    "dispatches", "partitions_used", "shadow_batches", "shadow_cells", "shadow_mismatch_cells", \
    "shadow_mismatch_nodes", "shadow_us", "serial_fallbacks", "refusals", "faults", \
    "last_mismatch_cell", "last_mismatch_record", "untapped_writers", \
    "batches_le16", "batches_le256", "batches_le2048", "batches_gt2048"

// Class-wrapper census (slice C step 0, owner-side, always on with owned services): observed at CommitOwned for every
// occurrence the workers refused as needs_class_wrapper (receiver 0x132BA04, wrapper 0x5B2CA0). Pre-step = D(+0x688) != 0
// (0x5F3040 runs), children = D(+0x66C) entries of the array at D(+0x670), state = D(+0x224) (9 = aim arm, 8 = skipped
// child). empty_closure = no pre-step and no children; with_children_no_pre_step = candidates for a replayed child family.
// vt<N>/count<N> are the first four distinct child vtable addresses (child object word 0, live) and their child counts;
// vtable_overflow counts children of further vtables. Counters cumulative per run.
// Phase 2 (version 2, words 24-31; --loco-cw-shadow / --loco-cw-workers): cw_mode 0 off / 1 shadow / 2 live; cw_admitted =
// worker-computed wrappers with children that passed the commit re-check (live: committed; shadow: compared); cw_events =
// child relocations replayed through native 0x80BAC0 (live) or compared (shadow); cw_refused_class = census occurrences
// refused only because a child vtable is not the World agent table 0x1333714; cw_refused_gate = other phase-2 gate refusals
// (pre-step, state 9, >8 children, null/self child, unproven child slots); cw_recheck_fallbacks = computed wrappers whose
// child list/vtables/state/0x14A51A0 word changed before commit (run natively); cw_shadow_compares/mismatches.
#define KNTWR_LOCO_CW_LABELS \
    "version", "occurrences", "pre_step_nonzero", "children_0", "children_1", "children_2plus", \
    "children_max", "state_9", "state_8", "state_other", "empty_closure", "with_children_no_pre_step", \
    "children_total", "null_children", "vtable_overflow", "unreadable", \
    "vt0", "count0", "vt1", "count1", "vt2", "count2", "vt3", "count3", \
    "cw_mode", "cw_admitted", "cw_events", "cw_refused_class", "cw_refused_gate", "cw_recheck_fallbacks", \
    "cw_shadow_compares", "cw_shadow_mismatches"

// Opt-in owner-only observation; complete pairs never imply order-safe elision.
#define KNTWR_LOCO_SPATIAL_LABELS \
    "version", "attempts", "complete_pairs", "no_grid", "incomplete", "unsupported_signature", \
    "class_wrapper", "relink_pending", "invalid_geometry", "invalid_nodes", "unreadable", "over_limit", \
    "unchanged_pose", "same_footprint_mover", "changed_footprint", "empty_footprint", "multi_node", \
    "old_nodes", "new_nodes", "order_unknown", "native_fallback", "guard_refused", "saturated", "fp_unsupported"

#ifdef __cplusplus
#include "native_owned_grid.h"
namespace kntwr_sweep { struct WorkerScene; }
namespace kntwr_resolve { struct WorkerCatalog; }
namespace kntwr_loco {
enum Word : uint32_t {
    Version, Calls, Entities, Admitted, Rejected,
    RejectClass, RejectLifetime, RejectActivity, RejectTarget, RejectParked,
    RejectPending, RejectChargeFire, RejectPostureOrder, RejectNode, RejectEnvironment,
    WrapperBattle, WrapperAlternate, Direct, Staging,
    AdmittedUs, AdmittedMaxUs, RejectedUs, RejectedMaxUs,
    DispatchUs, DispatchMaxUs, MaxEntities, Filtered, Cloned, Native,
    ServiceCalls, MaxEntityServices, ServicedEntities,
    ServiceUnlinkGrid, ServiceUnlinkOwner, ServiceInsertOwner, ServiceInsertGrid,
    ServiceSweep, ServiceResolve, ServiceHeightOwner, ServiceWrapperQuery,
    TraceOverflow, ClassWrapper, CloneBytes, Generation, CloneEnabled, OwnerThread,
    ReentryRefusals, ListRescanRecords, WordCount
};
enum Reason : uint32_t {
    Eligible, Class, Lifetime, Activity, Target, Parked, Pending,
    ChargeFire, PostureOrder, Node, Environment
};
// Activity/order/node/fire constrain future owned NODE/worker kernels, not an
// instruction-identical mover whose services still run on the owner thread.
constexpr uint32_t kMoveGateMask = 0x233u; // bit(reason-1): class, lifetime, parked, pending, environment
enum GateWord : uint32_t {
    GateVersion, GateEntities, GateCandidates, GateAdmitted, GateEnforcedMask,
    GateClass, GateLifetime, GateActivity, GateTarget, GateParked, GatePending,
    GateChargeFire, GatePostureOrder, GateNode, GateEnvironment,
    GateCharge4E8, GateFire390, GateFire3BC, GateFire3C8, GatePosture220,
    GateOrder, GateSlotRow, GateReferenceNode, GateHolder2CC, GateHolder51C,
    GateActivity0, GateActivity1, GateActivity9, GateActivity1D, GateActivity23,
    GateActivity0C, GateActivityOther, GateLatch618, GateLatch619, GateLatchF1,
    GateLatch5AB, GateUnclassified, GateDiagnosticFaults, GateLegacyAdmitted,
    GateNewlyAdmitted, GateReserved40, GateReserved41, GateReserved42,
    GateReserved43, GateReserved44, GateReserved45, GateReserved46, GateReserved47,
    GateWordCount
};
enum Service : uint32_t {
    UnlinkGrid, UnlinkOwner, InsertOwner, InsertGrid, Sweep, Resolve, HeightOwner, WrapperQuery, ServiceCount
};
enum ServiceWord : uint32_t {
    TimingVersion, TimingEnabled, TimingCalls, TimingOverflows, TimingAbandoned,
    TimingCloneWallUs, TimingUnionUs, TimingOutsideUs, TimingMaxDepth, TimingQpcFailures,
    TimingReserved10, TimingReserved11,
    TimingServiceUs = 12, TimingServiceMaxUs = 20, TimingServiceCalls = 28,
    TimingReserved36 = 36, TimingReserved37, TimingReserved38, TimingReserved39,
    ServiceWordCount
};
enum GridWord : uint32_t {
    GridVersion, GridCaptures, GridRecords, GridPrimary, GridSecondary, GridMemberships, GridCells, GridMismatches,
    GridSampled, GridBirths, GridRemovals, GridReused, GridCaptureUs, GridCsrUs, GridFaults, GridRefusals,
    GridGeneration, GridEpoch, GridBytes, GridMaxRecords, GridMaxMemberships, GridNativeOrderCells, GridUnsupported,
    GridDeactivations, GridMembershipRemovals,
    GridWordCount = 32
};
enum ParallelWord : uint32_t {
    ParallelVersion, ParallelEnabled, ParallelChunks, ParallelWorkerEntities, ParallelOwnerEntities,
    ParallelNeedsEnv, ParallelNeedsSweep, ParallelNeedsResolve, ParallelNeedsClassWrapper,
    ParallelNeedsRelationship, ParallelNeedsStaging, ParallelNeedsDuplicate, ParallelReplayedServices,
    ParallelCaptureUs, ParallelCsrUs, ParallelKernelUs, ParallelReplayUs, ParallelStagingUs,
    ParallelFaults, ParallelSticky, ParallelInlineChunks, ParallelInvalidated, ParallelLastException,
    ParallelMaxWorkerRun, ParallelCommitted, ParallelNativeFallbacks, ParallelNeedsAdmission,
    ParallelLastEntity, ParallelLastOrdinal, ParallelLastEip, ParallelLastAccess, ParallelLastSerial,
    ParallelWordCount = 32
};
enum OwnedWord : uint32_t {
    OwnedVersion, OwnedEnabled, OwnedWorkerDirect, OwnedWorkerBattle, OwnedWorkerInactive,
    OwnedNeedsClassWrapper, OwnedNeedsAlternateWrapper, OwnedNeedsPending, OwnedNeedsForeignTransform,
    OwnedNeedsStaging, OwnedNeedsUnit, OwnedNeedsSweep, OwnedNeedsResolve, OwnedNeedsEnv,
    OwnedNeedsEvent, OwnedNeedsCapacity, OwnedNeedsDuplicate,
    OwnedReplayUnlinkGrid, OwnedReplayUnlinkOwner, OwnedReplayInsertOwner, OwnedReplayInsertGrid, OwnedReplayEnv,
    OwnedCaptureUs, OwnedKernelUs, OwnedReplayUs, OwnedWorkerTimeUs, OwnedMaxChunkUs, OwnedChunks,
    OwnedDuplicateRefusals, OwnedFaults, OwnedFallbackEntities, OwnedActiveEntities, OwnedWordCount
};
enum OwnedDetailWord : uint32_t {
    OwnedDetailVersion, OwnedDetailQuiet, OwnedDetailInitialA3, OwnedDetailResultA3,
    OwnedDetailClampCallback, OwnedDetailClassWrapper, OwnedDetailOtherClass, OwnedDetailAlternate,
    OwnedDetailUnitClass, OwnedDetailUnitStaging, OwnedDetailUnitOther,
    OwnedDetailObservedF0, OwnedDetailWorkerF0, OwnedDetailObservedInitialA3,
    OwnedDetailFinalPassRecords, OwnedDetailListChangeRescans, OwnedDetailWordCount
};
enum OwnedPhaseWord : uint32_t {
    OwnedPhaseVersion, OwnedPhaseDispatches, OwnedPhaseChunks, OwnedPhaseListEntities, OwnedPhaseMaxChunkEntities,
    OwnedPhaseChunkLe16, OwnedPhaseChunkLe32, OwnedPhaseChunkLe64, OwnedPhaseChunkLe128,
    OwnedPhaseChunkLe256, OwnedPhaseChunkLe512, OwnedPhaseChunkLe1024, OwnedPhaseChunkGt1024,
    OwnedPhaseIndexUs, OwnedPhaseScenePrepareUs, OwnedPhaseCatalogPrepareUs, OwnedPhaseWorkerPrepareUs,
    OwnedPhaseDispatchWallUs, OwnedPhaseReplayLoopUs, OwnedPhaseReplayCommitEstUs, OwnedPhaseReplayFallbackEstUs,
    OwnedPhaseReplaySamples, OwnedPhaseUnprocessed, OwnedPhaseValidationRefusals, OwnedPhaseChunkTimeSumUs,
    OwnedPhaseComputed, OwnedPhaseWorkerRefused, OwnedPhaseParticipantsUsed, OwnedPhaseChunkSizeLast,
    OwnedPhaseParticipantOverflow, OwnedPhaseGuardedCommits, OwnedPhaseUnguardedCommits, OwnedPhaseWordCount
};
enum StoreWord : uint32_t {
    StoreWorkerRecords, StoreTickCommits, StoreGridRelinks, StoreGridSkipped, StoreDispatchUs, StoreTickUs, StoreWordCount
};
enum TickPassWord : uint32_t {
    TickWalk, TickWalkUs, TickRelinks, TickRelinksUs, TickClosed, TickClosedUs, TickOpaque, TickOpaqueUs,
    TickStage, TickStageUs, TickOther, TickOtherUs, TickWorkerRelinks, TickWorkerRelinksUs,
    TickOwnerRelinks, TickOwnerRelinksUs, TickMixed, TickMixedUs, TickParkedDirect, TickParkedWrap, TickPassWordCount
};
enum FusionWord : uint32_t {
    FusionStored, FusionFallbacks, FusionRestored, FusionParents, FusionEarlyChildren,
    OwnerGuarded, OwnerDuplicate, OwnerRelocating, OwnerChild, OwnerOther, FusionWordCount
};
enum RepeatWord : uint32_t {
    RepeatHits, RepeatMisses, RepeatGrid, RepeatPoolUs, RepeatBarrierUs, RepeatJoinUs, RepeatFoldUs, RepeatCpuUs,
    NarrowStores, NarrowFallbacks, GridFusedStages, GridFusedFallbacks, GridFusedRecords, GridLateRecords,
    PumpOwnerUs, PumpIdleUs, PumpOwnerIdleUs, PumpMinChunks, PumpMaxChunks, PumpCapacityUs, RepeatWordCount
};
enum GridReasonWord : uint32_t {
    GridWorldCandidates, GridLateChild, GridLateInactive, GridLateUncommitted, GridLateInvalid, GridReasonWordCount
};
enum GridMapWord : uint32_t { GridMapUses, GridMapFallbacks, GridMapWordCount };
// Stage tail words: max us, count >20 ms, and total us on >20 ms stages for each phase.
constexpr uint32_t TailPhases = 25;
enum TailWord : uint32_t {
    TailIdentity, TailSlowClamps, TailSlowOpaque, TailSlowFullGrids, TailSlowCpuUs,
    TailHeadUses, TailHeadFallbacks, TailHeadChanges,
    TailPhaseBase, TailWordCount = TailPhaseBase + 3 * TailPhases
};
// Keep the peak's correlated values together; independent phase maxima can be on different ticks.
enum StallWord : uint32_t {
    TileHeadUses, TileHeadFallbacks, TileHeadCrossings,
    StallSamples, StallUnavailable, StallSlowCpuUs, StallSlowFaults, StallSlowGrowth, StallSlowOverlap,
    StallStage, StallWallUs, StallTickCpuUs, StallPoolUs, StallOwnerUs, StallOwnerCpuUs,
    StallOwnerThread, StallOwnerChunks, StallOwnerMaxUs, StallChunkUs, StallChunkThread, StallChunkIndex,
    StallChunks, StallParticipants, StallParticipantCpuUs, StallOverlap, StallGrowth, StallFaults, StallFaultsValid,
    StallGridCaptureUs, StallSticky, StallUnwinds, StallUnwindMaxUs, StallLastWorkerUs,
    StallGridStage, StallGridMaxUs, StallGridFull, StallGridFaults, StallGridFaultsValid, StallGridCpuUs,
    StallWordCount
};
// Cycle pairs are low word first. The peak dispatch is independent of the peak stage.
enum ClockPhase : uint32_t {
    ClockNone, ClockKernel, ClockRelinks, ClockGridCapture, ClockGridBuild, ClockGridVerify, ClockStores,
    ClockSamples, ClockPrepare, ClockJoin, ClockFold, ClockWalk, ClockOwnerRelinks, ClockClosed, ClockOpaque,
    ClockRegistry, ClockPlan, ClockPublish, ClockCleanup, ClockPhaseCount
};
enum ClockWord : uint32_t {
    ClockStages, ClockFailures, ClockDispatches, ClockProcessClass, ClockStageUs, ClockStageCycles,
    ClockHistogram = ClockStageCycles + 2, ClockWakeHistogram = ClockHistogram + 5, ClockTailHistogram = ClockWakeHistogram + 5,
    ClockPeakStage = ClockTailHistogram + 5, ClockPeakUs, ClockPeakCycles, ClockPeakThread = ClockPeakCycles + 2,
    ClockPriority, ClockBoostDisabled, ClockPeakGap,
    ClockDispatchStage = ClockPeakGap + 6, ClockDispatchPhase, ClockPostUs, ClockDispatchUs, ClockDispatchCycles,
    ClockOwner = ClockDispatchCycles + 2, ClockClaims, ClockWakeUs, ClockTailUs, ClockOwnerGap,
    ClockLastThread = ClockOwnerGap + 6, ClockFirstUs, ClockFinishUs, ClockLastCycles, ClockLastGap = ClockLastCycles + 2,
    ClockLanes = ClockLastGap + 6, ClockRows = ClockLanes + 32 * 5,
    ClockSlowGaps = ClockRows + ClockStores * 7, ClockWordCount = ClockSlowGaps + ClockPhaseCount
};
enum WorstWord : uint32_t {
    WorstStage, WorstUs, WorstCycles, WorstThread = WorstCycles + 2, WorstParticipants, WorstChunks, WorstInline,
    WorstRecords, WorstClosed, WorstChildren, WorstOpaque, WorstUnwinds, WorstFull, WorstClamps, WorstRelinks,
    WorstSticky, WorstComputed, WorstPhases,
    WorstStride = WorstPhases + 3 * (ClockPhaseCount - 1), WorstCount = 16, WorstWordCount = WorstStride * WorstCount
};
enum SteadyWord : uint32_t {
    EmptySweeps, EmptyResolves, EmptyEnvironments, GeometryFallbacks,
    CompactLists, CompactFallbacks, CompactSkipped, CompactRescans, CompactWideRows,
    SteadyWordCount
};
enum ReplayPhase : uint32_t {
    ReplayLookup, ReplayGuard, ReplayCount, ReplayFields, ReplayUnlinkGrid, ReplayUnlinkOwner,
    ReplayInsertOwner, ReplayInsertGrid, ReplayChildren, ReplayBookkeeping, ReplayClock,
    ReplayControl, ReplayProfiled, ReplayPhaseCount, ReplayPhaseWordCount = ReplayPhaseCount * 4
};
enum OwnedLoadWord : uint32_t {
    OwnedLoadVersion, OwnedLoadCalls, OwnedLoadUs, OwnedLoadSceneUs, OwnedLoadCatalogUs,
    OwnedLoadParticipantsUs, OwnedLoadArenaUs, OwnedLoadModelChanges, OwnedLoadCapacityRefusals,
    OwnedLoadChunkCpuUs, OwnedLoadChunkWallMaxUs, OwnedLoadChunkCpuAtWallMaxUs,
    OwnedLoadFailureReason, OwnedLoadException, OwnedLoadDetail, OwnedLoadActual, OwnedLoadWordCount
};
// Cached allocation breakdown (SampleStorage). The first eight words are bytes and sum exactly to StorageBytes();
// Participants includes the arena object, participant/context structs, private clones and the legacy worker arena.
// The last three words are native counts (chain occurrences, owner closure, tree entries) of the captured scene.
enum StorageWord : uint32_t {
    StorageMovement, StorageGrid, StorageScene, StorageCatalog, StorageParticipants,
    StorageSweep, StorageResolve, StorageEnv, StorageSceneNodes, StorageSceneOwners, StorageTreeEntries,
    StorageWordCount
};
enum OwnedActivationFailure : uint32_t {
    ActivationOk, ActivationNotStarted, ActivationDisabled, ActivationBusy, ActivationBadModel,
    ActivationBadCapacity, ActivationModelMismatch, ActivationGridAllocation, ActivationAlreadyAttempted,
    ActivationSlotAllocation, ActivationWarmup, ActivationOwnerUnavailable, ActivationSceneCapture,
    ActivationSceneVerification, ActivationSceneIdentity, ActivationCatalog,
    ActivationSweepWorker, ActivationResolveWorker, ActivationEnvWorker
};
enum GridV2Word : uint32_t {
    GridV2Version, GridV2Enabled, GridV2VerifyEnabled, GridV2Builds, GridV2BuildUs, GridV2MaxBuildUs,
    GridV2Records, GridV2Memberships, GridV2VerifyMismatches, GridV2VerifyUs, GridV2Dispatches,
    GridV2CommittedRecords, GridV2RecordReads, GridV2Refusals, GridV2Faults, GridV2Epoch, GridV2WordCount
};
enum GridBuildWord : uint32_t {
    GridBuildVersion, GridBuildMode, GridBuildFull, GridBuildIncremental, GridBuildChanged,
    GridBuildDeltaHint, GridBuildRegistryUs, GridBuildCaptureWallUs, GridBuildPlanUs, GridBuildWallUs,
    GridBuildFallbacks, GridBuildFallbackReason, GridBuildShadowCompares, GridBuildShadowMismatches, GridBuildDispatches,
    GridBuildRegistryReuses, GridBuildWordCount
};
enum RelinkWord : uint32_t {
    RelinkVersion, RelinkMode, RelinkStages, RelinkOpsUnlink, RelinkOpsInsert,
    RelinkCollapsed, RelinkBatches, RelinkFlushFallback, RelinkFlushClassWrapper, RelinkFlushEnd,
    RelinkFlushOther, RelinkMaxBatchOps, RelinkLogUs, RelinkApplyWallUs, RelinkApplyCpuUs,
    RelinkDispatches, RelinkPartitions, RelinkShadowBatches, RelinkShadowCells, RelinkShadowMismatchCells,
    RelinkShadowMismatchNodes, RelinkShadowUs, RelinkSerialFallbacks, RelinkRefusals, RelinkFaults,
    RelinkLastMismatchCell, RelinkLastMismatchRecord, RelinkUntappedWriters,
    RelinkBatchesLe16, RelinkBatchesLe256, RelinkBatchesLe2048, RelinkBatchesGt2048, RelinkWordCount
};
enum CwWord : uint32_t {
    CwVersion, CwOccurrences, CwPreStep, CwKids0, CwKids1, CwKids2Plus,
    CwKidsMax, CwState9, CwState8, CwStateOther, CwEmpty, CwWithKidsNoPre,
    CwChildrenTotal, CwNullChildren, CwVtOverflow, CwUnreadable, CwVtBase, CwVtEntries = 4,
    CwMode = CwVtBase + 2 * CwVtEntries, CwAdmitted, CwEvents, CwRefusedClass, CwRefusedGate, CwRecheckFallbacks,
    CwShadowCompares, CwShadowMismatches, CwWordCount
};
enum SpatialWord : uint32_t {
    SpatialVersion, SpatialAttempts, SpatialCompletePairs, SpatialNoGrid, SpatialIncomplete, SpatialUnsupportedSignature,
    SpatialClassWrapper, SpatialRelinkPending, SpatialInvalidGeometry, SpatialInvalidNodes, SpatialUnreadable, SpatialOverLimit,
    SpatialUnchangedPose, SpatialSameFootprintMover, SpatialChangedFootprint, SpatialEmptyFootprint, SpatialMultiNode,
    SpatialOldNodes, SpatialNewNodes, SpatialOrderUnknown, SpatialNativeFallback, SpatialGuardRefused, SpatialSaturated,
    SpatialFpUnsupported, SpatialWordCount
};
struct Binding {
    uint32_t image_delta;
    uint32_t wrap_clone;
    uint32_t move_clone;
    bool use_clone;
    uint32_t selector_clone;
    uint32_t class_wrap_clone;
    uint32_t clone_bytes;
    bool use_parallel;
    void (__stdcall* dispatch)(uint32_t, uint32_t, uint32_t, void*);
    uint32_t pool;
    uint32_t workers;
    bool use_shadow;
    bool use_owned_services;
    bool use_quiet;
    // Stage C publication after site-13 replay; verification alone also enables it.
    bool use_grid;
    bool verify_grid;
    // Incremental grid build (requires use_grid): unchanged records keep their previous publication; every stage falls back
    // to the full build on a first build, geometry change, dirty map, capacity breach or large change set. With
    // verify_grid the full build also runs into a shadow store and every published array is compared (GridBuildShadow*).
    bool grid_incremental;
    // Synchronous owner-boundary handoff for live scene capture only. Null means
    // the caller already owns a quiescent model (standalone mapped-image oracles).
    bool (*capture_at_tick)(void (*capture)(void*), void* context);
    // Optional grid-probation relink window (kntwr_grid_probation::Window): the runtime opens the owner's native
    // relink window after PrepareOwned and closes it in Stage's finally (after grid publication). Null = disabled.
    void (__cdecl *grid_window)(void* manager, uint32_t open);
    // Cell-partitioned relink apply (requires use_owned_services and use_grid; exclusive with each other). Shadow: the native serial
    // services still run and a private mirror verifies the parallel apply; workers: the pool applies the logged batches.
    bool use_relink_shadow;
    bool use_relink_workers;
    // Class-wrapper phase 2 (requires use_owned_services; exclusive): 0x132BA04 wrappers whose children are all World agents
    // (vtable 0x1333714) run on workers with proxy children; the owner replays each child relocation through native 0x80BAC0.
    // Shadow: the worker result is computed, the owner still runs the wrapper natively and compares (loco_cw_words).
    bool use_cw_shadow;
    bool use_cw_workers;
    // Compact battle deployment borrows Scene/Catalog/grid, never legacy movement slots,
    // receiver snapshots, private mover clones or owned participants.
    bool use_battle_dod;
    bool use_spatial_census;
    bool use_replay_phases;
    bool single_pass; // Original order with a full receiver guard at every computed ordinal.
    bool no_worker_stores; // Keep the split order, but commit all fields and grid pairs on the owner.
    bool no_tile_relinks;
    bool no_parked_workers;
    bool no_fused_stores;
    bool use_repeat;
    bool no_narrow_stores;
    bool use_grid_fusion;
    bool no_ordinal_map;
    bool no_batch_heads;
    bool no_batch_tiles;
    bool no_stall_sampling;
    bool no_empty_geometry;
    bool no_compact_walk;
    bool no_ground_step;
    bool no_steady_move;
    bool no_stream_move;
};
// Bind before clone emission. Scratch headers have stable addresses across starts.
void Bind(uint32_t image_delta, uint32_t* bindings);
// Worker kernels use private receivers; grid and owner-list publication stays ordered.
bool Start(const Binding& binding);
void Stop();
uint32_t __fastcall Stage(void* manager);
void Sample(uint32_t words[WordCount]);
void SampleGates(uint32_t words[GateWordCount]);
// Inclusive QPC time while Run/Stage owns a clone invocation. Outside-services
// time includes untapped helpers and instrumentation; it is NOT pure arithmetic.
void SampleServices(uint32_t words[ServiceWordCount]);
void SampleGrid(uint32_t words[GridWordCount]);
void SampleGridV2(uint32_t words[GridV2WordCount]);
void SampleGridBuild(uint32_t words[GridBuildWordCount]);
void SampleRelink(uint32_t words[RelinkWordCount]);
void SampleClassWrapper(uint32_t words[CwWordCount]);
// Last completed Stage (or successful Start) row, retained after Stop. A busy reader gate returns false
// without touching the destination; success may repeat the previous complete row while the owner runs.
// The runtime monitor is the sole production consumer, serialized across restarts: activation/final drain
// cannot contend. Any future additional production reader must explicitly handle false.
// The optional replay rows share the same publication, keeping 64-bit pairs intact on Win32.
bool SampleSpatial(uint32_t words[SpatialWordCount], uint32_t replay[ReplayPhaseWordCount] = nullptr);
void SampleParallel(uint32_t words[ParallelWordCount]);
void SampleOwned(uint32_t words[OwnedWordCount]);
void SampleOwnedDetails(uint32_t words[OwnedDetailWordCount]);
void SampleOwnedPhase(uint32_t words[OwnedPhaseWordCount], uint32_t stores[StoreWordCount] = nullptr,
                      uint32_t tick[TickPassWordCount] = nullptr, uint32_t fusion[FusionWordCount] = nullptr,
                      uint32_t repeat[RepeatWordCount] = nullptr, uint32_t gridReasons[GridReasonWordCount] = nullptr,
                      uint32_t gridMap[GridMapWordCount] = nullptr);
void SampleOwnedLoad(uint32_t words[OwnedLoadWordCount]);
void SampleTail(uint32_t words[TailWordCount]);
void SampleStalls(uint32_t words[StallWordCount]);
void SampleClocks(uint32_t words[ClockWordCount]);
void SampleWorst(uint32_t words[WorstWordCount]);
void SampleSteady(uint32_t words[SteadyWordCount]);
enum GroundWord { GroundMoving, GroundStill, GroundFallbacks, GroundRects, GroundRectMisses, GroundWordCount };
void SampleGround(uint32_t words[GroundWordCount]);
enum MotionWord { MotionPacked, MotionFallback, MotionRetained, MotionChecked, MotionWordCount };
void SampleMotion(uint32_t words[MotionWordCount]);
enum StreamWord {
    StreamUses, StreamFallbacks, StreamCancelled, StreamRecovered,
    GroupUses, GroupRelinksDone, GroupChildren, GroupNotPacked, GroupCapacity,
    GroupParent, GroupOwner, GroupGrid, GroupNodes, GroupBounds, StreamWordCount
};
void SampleStream(uint32_t words[StreamWordCount]);
// Allocation breakdown refreshed at Start/ActivateOwned/Stop only; O(1) copy, all zero when stopped.
void SampleStorage(uint32_t words[StorageWordCount]);
// Cached catalog geometry accounting (same refresh points and O(1) copy, all zero when stopped), in
// kntwr_resolve::SampleCatalogStorage order: capacity bytes of rings, capsules, walls, edges, polygon points (these five
// sum to the catalog bytes in StorageCatalog), then the five unique logical counts in the same order.
enum : uint32_t { CatalogStorageWordCount = 10 };
void SampleCatalogStorage(uint32_t words[CatalogStorageWordCount]);
// Battle activation only, after Start and before Stage. Allocation/prefault/warmup
// and participant preparation stay on the caller; only scene/catalog capture uses capture_at_tick.
// Capacity fixes every activation-sized buffer: movement slots use capacity.primary (never records),
// the owned grid uses records/cells/memberships. Admission ceilings are distinct: primary/work <= 131072,
// merged primary+secondary records <= 262144, cells <= 1048576, memberships <= 2097152;
// primary must be nonzero and records must cover it. Nothing grows afterwards: a Stage whose worklist or a grid
// capture whose registries/cells/memberships exceed the capacity refuses before any publication or game write.
// A failed or mismatched activation leaves owned execution unavailable, never partially published.
bool ActivateOwned(void* model, const kntwr_workload::Capacity& capacity);
// Bytes owned by this module: movement slots/states/worklist, participant structs+clones+contexts,
// scene/catalog, owned grid block, legacy worker arena. Cached; O(1); zero when stopped.
uint32_t StorageBytes();
// Actual retained speculation only (slots, receiver clones/contexts and legacy arena).
// Shared Scene/Catalog/grid are deliberately excluded.
uint64_t LegacySpeculationBytes();
// Planned activation allocation for `capacity`, valid after Start and before ActivateOwned (no allocation, same
// layout arithmetic as ActivateOwned): page-rounded grid block + slots/states/worklist + one context struct per
// participant that has none yet. Scene/catalog/vector capacities (known only after capture) are NOT included;
// they are visible in StorageBytes() afterwards. UINT32_MAX = not started, incoherent capacity, or overflow.
uint32_t EstimateActivationBytes(const kntwr_workload::Capacity& capacity);
// Selected-mode preadmission inside the protected source capture, before ActivateOwned.
// No allocation, native callbacks or retained geometry cache. Requires immutable
// model topology, as PrepareScene does; access faults, malformed chains/cycles,
// unsupported census bounds, incoherent capacity and arithmetic overflow fail
// closed and zero the result. Does not change the legacy estimator above.
struct BattleActivationEstimate {
    uint64_t virtualAllocationBytes = 0; // remaining page-rounded grid/relink VirtualAlloc blocks
    uint64_t allocatorCapacityBytes = 0; // conservative PEAK allocator-request payload, NOT heap VA
    uint64_t allocatorAllocationCount = 0; // upper bound on simultaneously live allocator requests
};
struct BattleActivationWorkspace {
    uint64_t capsuleReferences = 0;
    uint64_t bytes = 0;
};
// TEMP live-admission provenance; reason is the existing ModuleError detail.
// actual/detail are reason-specific failure operands, never byte-count outputs.
struct BattleActivationFailure { uint32_t reason = 0, actual = 0, detail = 0; };
static_assert(sizeof(BattleActivationFailure)==12,"TEMP admission failure is three existing-status operands");
// Includes shared Scene/Catalog, build maps/sets/hash buckets/check tapes and
// old+new vector backing during growth/compaction, plus containing service contexts
// and every sweep/resolve/environment scratch vector for `participants` service
// contexts (one for the selected adapter's owner-only Ports, NOT pool threads).
// BattleStorage's single arena and already-created adapter/pool objects are separate.
// Audited release x86 MSVC STL 143 and 145/202604 growth/layout is bounded
// explicitly and checked at compile time. Other STL/debug ABIs refuse. CRT metadata, fragmentation
// and segment reservation are NOT deducible from payload: this is a conservative
// capacity admission charge, never a byte-exact CRT VA reservation prediction.
// Two bounded source passes: Plan counts raw capsule roots without polygon
// walks; Estimate collects into caller memory, sorts/uniques roots and counts
// the canonical native-node union. No heap allocation or native writes.
// Scratch is writable, 4-byte aligned and at least workspace.bytes; zero allows null.
// Its written prefix is restored to zero on success AND refusal; unused tail
// bytes are unchanged. The 98912-byte stack census keeps its 65536-byte margin,
// owners8192/depth128, grid1048576 and individual chain/cycle2097152 guards.
bool PlanBattleActivation(void* model, const kntwr_workload::Capacity& capacity,
    uint32_t participants, BattleActivationWorkspace& workspace, BattleActivationFailure& failure);
bool EstimateBattleActivation(void* model, const kntwr_workload::Capacity& capacity,
    uint32_t participants, const BattleActivationWorkspace& workspace, void* scratch,
    uint64_t scratchBytes, BattleActivationEstimate& estimate, BattleActivationFailure& failure);
// Movement slot size (all primary-capacity slots are this wide): 448 bytes + 1 state byte + 4 worklist bytes.
// The slot stores only the proven live-in guard footprint and the proven write footprint of the mover closure.
constexpr uint32_t kOwnedSlotBytes = 448;
// Read-only geometry build seam; no native chain import. Requires ActivateOwned.
bool CaptureGrid(void* manager);
const GridView* ReadGrid();
const GridView* ReadGridForCollision(void* manager);
// Fresh registry/serial capture using existing scratch storage; invalidates ReadGrid.
// Clears out on entry and leaves it empty on refusal or fault. Requires ActivateOwned.
bool CaptureRegistry(void* manager, RegistryView& out);
// Shared geometry authority for the compact battle deployment. Null until activation succeeds.
// Native addresses inside these adapter catalogs are never entity identity or canonical order.
const kntwr_sweep::WorkerScene* ReadBattleScene();
const kntwr_resolve::WorkerCatalog* ReadBattleCatalog();
// No counters or mutation; evaluates the actual occurrence, not a cached cohort.
uint32_t Classify(void* entity);
// Executes precisely one wrapper/integrator, without selector latch/staging work.
// Also the mapped-original oracle seam. Run never retries a partially executed call.
void Run(void* entity, bool wrapper);
struct ServiceRecord { uint32_t service; uint32_t receiver; };
// Trace of the last Run/selector occurrence; bounded, with explicit overflow status.
// Records are copied by the caller before the next execution. No callback changes FP state.
const ServiceRecord* ServiceTrace(uint32_t* count);
void ResetServiceTrace();
#ifdef KNTWR_LOCO_ORACLE
// Isolated ABI preservation probes only; absent from the runtime build.
uint32_t SetServiceTargetForTest(Service service, uint32_t address);
// Compact movement-slot footprint inspection (offsets are native receiver offsets, spans sorted/disjoint/dword aligned).
struct OwnedSpanForTest { uint32_t offset, bytes; };
struct OwnedLayoutForTest {
    uint32_t slotBytes, guardBytes, outputBytes, wrapperOutputBytes;
    uint32_t guardCount, outputCount, wrapperCount, alwaysWrittenCount;
    const OwnedSpanForTest *guard, *output, *wrapperOutput;
    const uint32_t* alwaysWritten; // dword offsets rewritten on every committed path and therefore not guarded
};
OwnedLayoutForTest OwnedLayout();
enum OwnedTestPhase { OwnedTestSerial, OwnedTestPort, OwnedTestReplay };
using OwnedServiceObserverForTest = void (*)(uint32_t original, Service service, uint32_t ordinal, OwnedTestPhase phase);
OwnedServiceObserverForTest SetOwnedServiceObserverForTest(OwnedServiceObserverForTest observer);
// Edge probes use the production observer; both receiver and post-state are complete native-shaped fixture images.
void ObserveSpatialForTest(uint32_t entity, const void* nativeShapedPost, uint32_t services, uint32_t serviceCount);
void SetSpatialCounterForTest(SpatialWord word, uint32_t value);
void FaultNextSpatialObservationForTest();
enum SpatialPublicationPointForTest : uint32_t { SpatialAfterPair, SpatialBeforePublishExchange, SpatialReadPinned };
void SetSpatialPublicationHookForTest(void (*hook)(uint32_t));
void PublishSpatialForTest();
// Restore the returned delta before invoking any mapped native code or lifecycle entry.
uint32_t SetSpatialImageDeltaForTest(uint32_t delta);
// Relink seams: the parallel-apply threshold (cell operations) of this run; the op-log service stub address (what
// g_serviceTargets holds while relink is on); opening/closing the logging window outside Stage (close flushes and publishes).
void SetRelinkMinCellsForTest(uint32_t cells);
uint32_t RelinkStubForTest(uint32_t insert);
void RelinkWindowForTest(bool open);
#endif
static_assert(WordCount == 48, "Stage 1 status is append-only");
static_assert(GateWordCount == 48, "independent gate diagnostics are append-only");
static_assert(ServiceWordCount == 40, "service timing diagnostics are append-only");
static_assert(GridWordCount == 32 && ParallelWordCount == 32, "owned-grid status is append-only");
static_assert(OwnedWordCount == 32, "owned service diagnostics are a separate append-only tail");
static_assert(OwnedDetailWordCount == 16, "owned admission details are a separate append-only tail");
static_assert(OwnedPhaseWordCount == 32, "owned phase diagnostics are a separate append-only tail");
static_assert(OwnedLoadWordCount == 16, "owned activation diagnostics are a separate append-only tail");
static_assert(StorageWordCount == 11, "storage breakdown is the published memory-row tail");
static_assert(GridV2WordCount == 16, "Stage C diagnostics are a separate append-only tail");
static_assert(RelinkWordCount == 32, "relink diagnostics are a separate append-only tail");
static_assert(CwWordCount == 32, "class-wrapper census is a separate append-only tail");
static_assert(SpatialWordCount == 24, "spatial census is a separate append-only tail");
} // namespace kntwr_loco
#endif
