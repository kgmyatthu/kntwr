// Owned-process runtime lifecycle oracle. No game is launched. The real DLL sees
// a privately relocated supported image through a test-owned GetModuleHandleW
// import substitution. All source pins, clone generation, slot publication and
// restoration execute unchanged. Startup allocation/free use owned-process heap
// fixtures; AI lifecycle cases execute a synthetic planner, never the game's planner or renderer.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <algorithm>
#include <initializer_list>
#include <memory>
#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"
#include "kntwr_sample_stream.h"
#include "native_image_relocation.h"
#include "clones/kntwr_clones.h"
#include "core/kntwr_entry_patch.h"
#include "army/native_unit_update_phases.h"
#include "brain2/native_brain_hot.h"
#include "core/kntwr_topology.h"
#include "worker/native_worker_dispatch.h"
#include "native_ai_ctrl_stage.h"
#include "clones/kntwr_clone_specs.inc" // generated clone layout metadata (read-only; used to derive emitted entries)

static_assert(NTW_POOL_ABI==4u && NTW_POOL_CONFIG_BYTES==0x38u && sizeof(ntw_pool_config)==0x38u &&
              offsetof(ntw_pool_config,spin_barrier)==0x2Cu && offsetof(ntw_pool_config,spin_worker_polls)==0x30u &&
              offsetof(ntw_pool_config,census_enabled)==0x34u,
              "native worker ABI 4 appends census configuration without moving spin settings");
static_assert(NTW_POOL_BYTES==0xF80u && sizeof(ntw_pool)==0xF80u &&
              offsetof(ntw_pool,spin_barrier)==0x50u && offsetof(ntw_pool,spin_worker_polls)==0x54u &&
              offsetof(ntw_pool,st_barrier_spins_entered)==0x11Cu && offsetof(ntw_pool,st_barrier_spin_hits)==0x120u &&
              offsetof(ntw_pool,st_worker_poll_hits)==0x124u && offsetof(ntw_pool,st_worker_poll_fallbacks)==0x128u &&
              offsetof(ntw_pool,slots)==0x140u && offsetof(ntw_pool,census_rows)==0x900u &&
              offsetof(ntw_pool,census_enabled)==0xF40u && offsetof(ntw_pool,census_row_count)==0xF44u &&
              offsetof(ntw_pool,census_epoch)==0xF48u && sizeof(ntw_pool_census_row)==0x40u,
              "native worker census appends storage without moving existing spin counters or slots");

static_assert(KNTWR_TRACE_ABI==8u && KNTWR_TRACE_ENTRIES==1024u, "trace ABI 8 ring contract");
static_assert(KNTWR_TRACE_SITES==112u && KNTWR_TIMED_SITES==110u, "trace site capacity and populated range");
static_assert(sizeof(kntwr_trace_entry)==944u, "trace ABI 8 entry layout");
static_assert(sizeof(kntwr_trace_ring)==966688u, "trace ABI 8 ring layout");
static_assert(offsetof(kntwr_trace_entry,site_us)==32u && offsetof(kntwr_trace_entry,site_calls)==480u &&
              offsetof(kntwr_trace_entry,qpc_start_lo)==928u && offsetof(kntwr_trace_entry,qpc_end_lo)==936u,
              "raw gate QPC fields preserve site offsets");
static_assert(offsetof(kntwr_trace_ring,ring)==32u && offsetof(kntwr_trace_ring,qpc_freq_lo)==20u,
              "QPC frequency reuses trace header reserved words");
static_assert(KNTWR_PROFILE_ABI==8u && sizeof(kntwr_profile_status)==15748u &&
              offsetof(kntwr_profile_status,main_modules)==10832u && KNTWR_PROFILE_MODULE_COUNT==9,
              "split tick phases preserve module counter offsets");
static_assert(KNTWR_PROFILE_MAIN_PHASES==4u && KNTWR_PROFILE_INLINE_PHASES==3u &&
              offsetof(kntwr_profile_status,main_start_tick_ms)==10948u &&
              offsetof(kntwr_profile_status,main_rest)==10952u && sizeof(kntwr_profile_phase_status)==184u,
              "A2 and A1 chains are appended after ABI 6");
static_assert(KNTWR_PROFILE_START_TICK_MS==25u && KNTWR_PROFILE_POST_TICK_MS==40u &&
              KNTWR_PROFILE_PHASE_A1==0 && KNTWR_PROFILE_PHASE_B==1 &&
              KNTWR_PROFILE_PHASE_C==2 && KNTWR_PROFILE_PHASE_A2==3,
              "split-phase timing and histogram storage order");
static constexpr uint32_t kSiteCallees[]=KNTWR_SITE_CALLEE_VAS;
static_assert(sizeof(kSiteCallees)/sizeof(kSiteCallees[0])==KNTWR_TIMED_SITES, "all timed sites have labels");
static_assert(kSiteCallees[18]==0x580390u && kSiteCallees[95]==0x55CB50u &&
              kSiteCallees[101]==0x581F30u && kSiteCallees[105]==0x579AD0u, "army direct callees appended without renumbering");
static_assert(kSiteCallees[106]==0x81A790u && kSiteCallees[107]==0x56EE80u &&
              kSiteCallees[108]==0x81A670u && kSiteCallees[109]==0x44u, "collision sites append without renumbering");
static_assert(KNTWR_AI_ASYNC==0x08u && (KNTWR_ALL&KNTWR_AI_ASYNC)==KNTWR_AI_ASYNC && !(KNTWR_PROFILE&KNTWR_AI_ASYNC), "ai feature bit");
static_assert(KNTWR_AI_CTRL==0x800u && !(KNTWR_ALL&KNTWR_AI_CTRL) && (KNTWR_VALID_MASK&KNTWR_AI_CTRL), "controller feature is opt-in");
static_assert(KNTWR_AI_BUDGET_EMA==0x1000u && KNTWR_AI_SAFE_PARK==0x2000u &&
              !(KNTWR_ALL&(KNTWR_AI_BUDGET_EMA|KNTWR_AI_SAFE_PARK)) &&
              !(KNTWR_VALID_MASK&(KNTWR_AI_BUDGET_EMA|KNTWR_AI_SAFE_PARK)),
              "retired policy bits cannot bypass same-tick completion");
static_assert(KNTWR_BRAIN==0x40u && !(KNTWR_ALL&KNTWR_BRAIN) && !(KNTWR_PROFILE&KNTWR_BRAIN), "brain feature bit is opt-in and outside KNTWR_ALL");
static_assert(KNTWR_BRAIN2==0x80u && !(KNTWR_ALL&KNTWR_BRAIN2) && (KNTWR_VALID_MASK&KNTWR_BRAIN2)==KNTWR_BRAIN2 && !(KNTWR_PROFILE&KNTWR_BRAIN2) && !(KNTWR_BRAIN&KNTWR_BRAIN2), "brain2 feature bit is an opt-in simulation feature, valid but outside KNTWR_ALL");
static_assert(KNTWR_VISUAL==0x100u && (KNTWR_ALL&KNTWR_VISUAL)==KNTWR_VISUAL && !(KNTWR_PROFILE&KNTWR_VISUAL) && !(KNTWR_BRAIN2&KNTWR_VISUAL), "visual feature bit is a main-thread feature inside the shipping set KNTWR_ALL");
static_assert(KNTWR_COLLIDE==0x200u && (KNTWR_ALL&KNTWR_COLLIDE)==KNTWR_COLLIDE && (KNTWR_VALID_MASK&KNTWR_COLLIDE)==KNTWR_COLLIDE, "collide is part of the shipping set");
static_assert(KNTWR_COLLIDE_LOD==0x400u && !(KNTWR_ALL&KNTWR_COLLIDE_LOD) &&
              (KNTWR_VALID_MASK&KNTWR_COLLIDE_LOD)==KNTWR_COLLIDE_LOD, "collision LOD is an opt-in simulation feature");
static_assert(KNTWR_ALL==(KNTWR_AI_ASYNC|KNTWR_BATCH64|KNTWR_VISUAL|KNTWR_LOCO|KNTWR_COLLIDE), "KNTWR_ALL is exactly the optimization set batch64,ai,visual,loco,collide");
static_assert(!(KNTWR_ALL&KNTWR_PROFILE) && (KNTWR_VALID_MASK&KNTWR_PROFILE), "profiling stays available only by explicit selection");
static_assert(KNTWR_BRAIN_SLOTS==23u && KNTWR_BRAIN_FAMILIES==5u && KNTWR_BRAIN_SITE_FIRST==46u && KNTWR_BRAIN_SITES==49u && KNTWR_BRAIN_WORDS==512u, "brain profiling geometry");
static_assert(sizeof(kntwr_status)==4*(KNTWR_IMPOSTOR_STREAM_WORDS+KNTWR_EFFECT_ERASE_WORDS+
    KNTWR_CLOTH_STREAM_WORDS+KNTWR_ARMY_COMPACT_WORDS+KNTWR_POOL_JOIN_WORDS+KNTWR_SOLDIER_LINK_WORDS+KNTWR_LOCO_STREAM_WORDS+KNTWR_POOL_STALL_WORDS+KNTWR_ARMY_POLICY_WORDS+KNTWR_COLLIDE_PROJECTION_WORDS+KNTWR_SOLDIER_ROW_WORDS+KNTWR_ARMY_OBJECTIVE_WORDS+KNTWR_ARMY_GENERATOR_TRACE_WORDS+KNTWR_CONTACT_BATCH_WORDS+KNTWR_POOL_TAIL_WORDS+KNTWR_LOCO_MOTION_WORDS+KNTWR_ARMY_GENERATION_WORDS+KNTWR_COMBAT_STRATA_WORDS+KNTWR_SOLDIER_DETAIL_WORDS+KNTWR_ARMY_BURST_WORDS+KNTWR_SOLDIER_GATE_WORDS+KNTWR_ARMY_LAZY_WORDS+KNTWR_SOLDIER_RECOVERY_WORDS+KNTWR_ARMY_FAR_WORDS+KNTWR_SOLDIER_ORDERED_WORDS+KNTWR_ARMY_RING_WORDS+KNTWR_ARMY_DESTINATION_WORDS+KNTWR_COLLIDE_FOLD_WORDS+KNTWR_AI_SCORE_TERMS_WORDS+KNTWR_GROUP_WORDS+KNTWR_ARMY_ISSUE_WORDS+KNTWR_AI_SCORE_RUN_WORDS+KNTWR_COLLIDE_PACKET_WORDS+KNTWR_ARMY_SETTLED_WORDS+KNTWR_ARMY_COST_WORDS+KNTWR_AVOIDANCE_REFUSAL_WORDS+KNTWR_AVOIDANCE_WORDS+KNTWR_ARMY_PROJECTION_WORDS+29+16+16+24+8+192+16+16+64+16+16+32+32+512+32+80+8+8+32+KNTWR_ALLOCATOR_WORDS+2+KNTWR_BRAIN_STATE_WORDS+KNTWR_COLLISION_WORDS+KNTWR_COLLIDE_WORDS+KNTWR_BRAIN2_WORDS+KNTWR_COLLIDE_LOD_WORDS+16+KNTWR_AI_SLICE_BUDGET_WORDS+8+KNTWR_LOCO_WORDS+KNTWR_LOCO_GATE_WORDS+KNTWR_LOCO_SERVICE_WORDS+KNTWR_LOCO_GRID_WORDS+KNTWR_LOCO_PARALLEL_WORDS+KNTWR_SWEEP_WORDS+KNTWR_RESOLVE_WORDS+KNTWR_ENV_WORDS+KNTWR_ENV_TARGET_WORDS+KNTWR_RESOLVE_FRAME_WORDS+KNTWR_LOCO_OWNED_WORDS+KNTWR_LOCO_OWNED_DETAIL_WORDS+KNTWR_LOCO_OWNED_PHASE_WORDS+KNTWR_LOCO_OWNED_LOAD_WORDS+KNTWR_LOCO_GRID_V2_WORDS+KNTWR_COLLIDE_SOURCE_WORDS+KNTWR_MEMORY_WORDS+KNTWR_AI_COMPLETION_WORDS+KNTWR_AI_CENSUS_WORDS+KNTWR_BRAIN2_CENSUS_WORDS+KNTWR_NODE_WORDS+KNTWR_NODE_EVENT_WORDS+KNTWR_FIRE_WORDS+KNTWR_BRAIN2_ROUTE_WORDS+KNTWR_FIRE_COMMIT_WORDS+KNTWR_MOVE_NODE_WORDS+KNTWR_MOVE_NODE_EVENT_WORDS+KNTWR_BRAIN2_NODE_TARGET_WORDS+(KNTWR_IDLE_NODE_CLASSES+KNTWR_ACTION_NODE_CLASSES)*(KNTWR_NODE_WORDS+KNTWR_NODE_EVENT_WORDS)+KNTWR_BRAIN2_UNKNOWN_SITE_WORDS+KNTWR_BRAIN_WORKER_WORDS+KNTWR_AI_ASYNC2_WORDS+KNTWR_BRAIN_WORKER_PHASE_WORDS+KNTWR_BRAIN_UNIT_WORDS+KNTWR_COLLIDE_CONTACT_WORDS+KNTWR_GRID_PROBATION_WORDS+KNTWR_AI_ASYNC2_ROUTE_WORDS+KNTWR_ARMY_UNIT_WORDS+KNTWR_VA_WATCH_WORDS+KNTWR_ARMY_B0_WORDS+KNTWR_ARMY_STORM_WORDS+KNTWR_BRAIN_S0_WORDS+KNTWR_AI_DEFERRED_WORDS+KNTWR_AI_CTRL_REUSE_WORDS+KNTWR_LOCO_RELINK_WORDS+KNTWR_LOCO_CW_WORDS+KNTWR_LOCO_GRID_BUILD_WORDS+KNTWR_BRAIN_UNIT_POLICY_WORDS+KNTWR_AI_PREPASS_CENSUS_WORDS+KNTWR_AI_PREPASS_WORDS+KNTWR_AI_SPIRAL_WORDS+KNTWR_ARMY_SOLVER_WORDS+KNTWR_ALLOC_CENSUS_WORDS+KNTWR_ARENA_WORDS+KNTWR_OVERLAY_WORDS+KNTWR_MOUNTED_OFFICER_WORDS+KNTWR_ENGAGE_CENSUS_WORDS+KNTWR_ANIM_GUARD_WORDS+KNTWR_FORMATION_RESIDUAL_WORDS+KNTWR_DRAG_LADDER_WORDS+KNTWR_WOUNDED_WORDS+KNTWR_DEFER_WORDS+KNTWR_CAPACITY_WORDS+KNTWR_TICK_SPIN_WORDS+KNTWR_POOL_CENSUS_WORDS+KNTWR_SNAPSHOT_WORKERS_WORDS+KNTWR_BRAIN_HOT_WORDS+KNTWR_BATTLE_WORDS+KNTWR_LOCO_SPATIAL_WORDS+KNTWR_AI_CTRL_GEOMETRY_WORDS+KNTWR_RENDER_DIAGNOSTIC_WORDS+KNTWR_BRAIN_STAGE_WORDS+KNTWR_ARMY_REGROUP_WORDS+KNTWR_SOLDIER_TAIL_WORDS+KNTWR_UNIT_PHASE_WORDS+KNTWR_LOCO_REPLAY_PHASE_WORDS+KNTWR_QUEUE_PHASE_WORDS+KNTWR_QUEUE_PACK_WORDS+KNTWR_LOCO_STORE_WORDS+KNTWR_SOLDIER_HEAVY_WORDS+KNTWR_ARMY_QUEUE_WORDS+KNTWR_SOLDIER_NODE_WORDS+KNTWR_SOLDIER_WATCHER_WORDS+KNTWR_LOCO_TICK_PASS_WORDS+KNTWR_COLLIDE_PHASE_WORDS+KNTWR_ARMY_SAMPLE_WORDS+KNTWR_AI_CTRL_SCORE_WORDS+KNTWR_COLLIDE_EFFECT_WORDS+KNTWR_LOCO_FUSION_WORDS+KNTWR_COLLIDE_PIPELINE_WORDS+KNTWR_LOCO_REPEAT_WORDS+KNTWR_COLLIDE_TAIL_WORDS+KNTWR_LOCO_GRID_REASON_WORDS+KNTWR_COLLIDE_ORDER_WORDS+KNTWR_SOLDIER_BATCH_WORDS+KNTWR_ARMY_TAIL_WORDS+KNTWR_TICK_REMAINDER_WORDS+KNTWR_LOCO_GRID_MAP_WORDS+KNTWR_SOLDIER_COMPACT_WORDS+KNTWR_LOCO_TAIL_WORDS+KNTWR_LOCO_STALL_WORDS+KNTWR_SOLDIER_MELEE_WORDS+KNTWR_ARMY_CORRIDOR_WORDS+KNTWR_SOLDIER_PATH_WORDS+KNTWR_AVOIDANCE_TRACKER_WORDS+KNTWR_COLLIDE_STALL_WORDS+KNTWR_LOCO_CLOCK_WORDS+KNTWR_SOLDIER_BURST_WORDS+KNTWR_LOCO_WORST_WORDS+KNTWR_POOL_BUSY_WORDS+KNTWR_PLANNER_TAIL_WORDS+KNTWR_COLLIDE_WORST_WORDS+KNTWR_SOLDIER_WINDOW_WORDS+KNTWR_LOCO_STEADY_WORDS+KNTWR_LOCO_GROUND_WORDS)+sizeof(kntwr_grid_census_status), "status ABI preserves all existing words");
static_assert(KNTWR_AI_SLICE_BUDGET_WORDS==8u && offsetof(kntwr_status,ai_slice_budget_words)==offsetof(kntwr_status,ai_ctrl_words)+16*sizeof(uint32_t), "slice budget words retain their shipped offset");
static_assert(offsetof(kntwr_status,ai_park_words)==offsetof(kntwr_status,ai_slice_budget_words)+KNTWR_AI_SLICE_BUDGET_WORDS*sizeof(uint32_t) &&
              offsetof(kntwr_status,ai_park_words)+8*sizeof(uint32_t)==offsetof(kntwr_status,loco_words), "parking refusal histogram keeps its shipped offset");
static_assert(KNTWR_LOCO_WORDS==48u && offsetof(kntwr_status,loco_words)==offsetof(kntwr_status,ai_park_words)+8*sizeof(uint32_t) &&
              offsetof(kntwr_status,loco_words)+KNTWR_LOCO_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_gate_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_words)==48*sizeof(uint32_t), "loco telemetry preserves its shipped layout");
static_assert(KNTWR_LOCO_GATE_WORDS==48u &&
              offsetof(kntwr_status,loco_gate_words)+KNTWR_LOCO_GATE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_service_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_gate_words)==48*sizeof(uint32_t), "loco all-gates telemetry preserves its shipped layout");
static_assert(KNTWR_LOCO_SERVICE_WORDS==40u &&
              offsetof(kntwr_status,loco_service_words)+KNTWR_LOCO_SERVICE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_grid_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_service_words)==40*sizeof(uint32_t), "loco service timing telemetry preserves its shipped layout");
static_assert(KNTWR_LOCO_GRID_WORDS==32u &&
              offsetof(kntwr_status,loco_grid_words)+KNTWR_LOCO_GRID_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_parallel_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_grid_words)==32*sizeof(uint32_t), "loco grid telemetry is append-only");
static_assert(KNTWR_LOCO_PARALLEL_WORDS==32u &&
              offsetof(kntwr_status,loco_parallel_words)+KNTWR_LOCO_PARALLEL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,sweep_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_parallel_words)==32*sizeof(uint32_t), "loco parallel telemetry is append-only");
static_assert(KNTWR_SWEEP_WORDS==32u && KNTWR_RESOLVE_WORDS==32u &&
              offsetof(kntwr_status,sweep_words)+32*sizeof(uint32_t)==offsetof(kntwr_status,resolve_words) &&
              offsetof(kntwr_status,resolve_words)+32*sizeof(uint32_t)==offsetof(kntwr_status,env_words) &&
              offsetof(kntwr_status,env_words)+32*sizeof(uint32_t)==offsetof(kntwr_status,env_target_words) &&
              offsetof(kntwr_status,env_target_words)+64*sizeof(uint32_t)==offsetof(kntwr_status,resolve_frame_words) &&
              offsetof(kntwr_status,resolve_frame_words)+4*sizeof(uint32_t)==offsetof(kntwr_status,loco_owned_words) &&
              KNTWR_LOCO_OWNED_WORDS==32u && offsetof(kntwr_status,loco_owned_words)+KNTWR_LOCO_OWNED_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_owned_detail_words) &&
              KNTWR_LOCO_OWNED_DETAIL_WORDS==16u && offsetof(kntwr_status,loco_owned_detail_words)+KNTWR_LOCO_OWNED_DETAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_owned_phase_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_owned_detail_words)==16*sizeof(uint32_t) &&
              KNTWR_LOCO_OWNED_PHASE_WORDS==32u && offsetof(kntwr_status,loco_owned_phase_words)+KNTWR_LOCO_OWNED_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_owned_load_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_owned_phase_words)==32*sizeof(uint32_t) &&
              KNTWR_LOCO_OWNED_LOAD_WORDS==16u && offsetof(kntwr_status,loco_owned_load_words)+KNTWR_LOCO_OWNED_LOAD_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_grid_v2_words) &&
              sizeof(((kntwr_status*)nullptr)->loco_owned_load_words)==16*sizeof(uint32_t), "shadow, owned, detail, phase and load arrays append without moving existing words");
static_assert(KNTWR_LOCO_GRID_V2_WORDS==16u && KNTWR_COLLIDE_SOURCE_WORDS==4u &&
              offsetof(kntwr_status,loco_grid_v2_words)+16*sizeof(uint32_t)==offsetof(kntwr_status,collide_source_words) &&
              offsetof(kntwr_status,collide_source_words)+4*sizeof(uint32_t)==offsetof(kntwr_status,memory_words),
              "Stage C telemetry keeps all shipped offsets");
static_assert(offsetof(kntwr_status,memory_words)+KNTWR_MEMORY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_completion_words) &&
              offsetof(kntwr_status,ai_completion_words)+KNTWR_AI_COMPLETION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,grid_census) &&
              offsetof(kntwr_status,grid_census)+sizeof(kntwr_grid_census_status)==offsetof(kntwr_status,ai_census_words) &&
              offsetof(kntwr_status,ai_census_words)+KNTWR_AI_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain2_census_words) &&
              offsetof(kntwr_status,brain2_census_words)+KNTWR_BRAIN2_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,node_words) &&
              offsetof(kntwr_status,node_words)+KNTWR_NODE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,node_event_words) &&
              offsetof(kntwr_status,node_event_words)+KNTWR_NODE_EVENT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,fire_words) &&
              offsetof(kntwr_status,fire_words)+KNTWR_FIRE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain2_route_words) &&
              offsetof(kntwr_status,brain2_route_words)+KNTWR_BRAIN2_ROUTE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,fire_commit_words) &&
              offsetof(kntwr_status,fire_commit_words)+KNTWR_FIRE_COMMIT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,move_node_words) &&
              offsetof(kntwr_status,move_node_words)+KNTWR_MOVE_NODE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,move_node_event_words) &&
              offsetof(kntwr_status,move_node_event_words)+KNTWR_MOVE_NODE_EVENT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain2_node_target_words) &&
              offsetof(kntwr_status,brain2_node_target_words)+KNTWR_BRAIN2_NODE_TARGET_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,idle_node_words) &&
              offsetof(kntwr_status,idle_node_words)+KNTWR_IDLE_NODE_CLASSES*KNTWR_NODE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,idle_node_event_words) &&
              offsetof(kntwr_status,idle_node_event_words)+KNTWR_IDLE_NODE_CLASSES*KNTWR_NODE_EVENT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,action_node_words) &&
              offsetof(kntwr_status,action_node_words)+KNTWR_ACTION_NODE_CLASSES*KNTWR_NODE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,action_node_event_words) &&
              offsetof(kntwr_status,action_node_event_words)+KNTWR_ACTION_NODE_CLASSES*KNTWR_NODE_EVENT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain2_unknown_site_words) &&
              offsetof(kntwr_status,brain2_unknown_site_words)+KNTWR_BRAIN2_UNKNOWN_SITE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_worker_words) &&
              offsetof(kntwr_status,brain_worker_words)+KNTWR_BRAIN_WORKER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_async2_words) &&
              offsetof(kntwr_status,ai_async2_words)+KNTWR_AI_ASYNC2_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_worker_phase_words) &&
              offsetof(kntwr_status,brain_worker_phase_words)+KNTWR_BRAIN_WORKER_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_unit_words) &&
              offsetof(kntwr_status,brain_unit_words)+KNTWR_BRAIN_UNIT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_contact_words) && KNTWR_BRAIN_UNIT_WORDS==176u &&
              offsetof(kntwr_status,collide_contact_words)+KNTWR_COLLIDE_CONTACT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,grid_probation_words) && KNTWR_COLLIDE_CONTACT_WORDS==48u &&
              offsetof(kntwr_status,grid_probation_words)+KNTWR_GRID_PROBATION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_async2_route_words) && KNTWR_GRID_PROBATION_WORDS==32u+256u*8u &&
              offsetof(kntwr_status,ai_async2_route_words)+KNTWR_AI_ASYNC2_ROUTE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_unit_words) && KNTWR_AI_ASYNC2_ROUTE_WORDS==65u &&
              offsetof(kntwr_status,army_unit_words)+KNTWR_ARMY_UNIT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,va_watch_words) && KNTWR_ARMY_UNIT_WORDS==192u &&
              offsetof(kntwr_status,va_watch_words)+KNTWR_VA_WATCH_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_b0_words) && KNTWR_VA_WATCH_WORDS==64u &&
              offsetof(kntwr_status,army_b0_words)+KNTWR_ARMY_B0_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_storm_words) && KNTWR_ARMY_B0_WORDS==192u &&
              offsetof(kntwr_status,army_storm_words)+KNTWR_ARMY_STORM_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_s0_words) && KNTWR_ARMY_STORM_WORDS==128u &&
              offsetof(kntwr_status,brain_s0_words)+KNTWR_BRAIN_S0_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_deferred_words) && KNTWR_BRAIN_S0_WORDS==560u &&
              offsetof(kntwr_status,ai_deferred_words)+KNTWR_AI_DEFERRED_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_ctrl_reuse_words) && KNTWR_AI_DEFERRED_WORDS==64u &&
              offsetof(kntwr_status,ai_ctrl_reuse_words)+KNTWR_AI_CTRL_REUSE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_relink_words) && KNTWR_AI_CTRL_REUSE_WORDS==32u &&
              offsetof(kntwr_status,loco_relink_words)+KNTWR_LOCO_RELINK_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_cw_words) && KNTWR_LOCO_RELINK_WORDS==32u &&
              offsetof(kntwr_status,loco_cw_words)+KNTWR_LOCO_CW_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_grid_build_words) && KNTWR_LOCO_CW_WORDS==32u &&
              offsetof(kntwr_status,loco_grid_build_words)+KNTWR_LOCO_GRID_BUILD_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_unit_policy_words) && KNTWR_LOCO_GRID_BUILD_WORDS==16u &&
              offsetof(kntwr_status,brain_unit_policy_words)+KNTWR_BRAIN_UNIT_POLICY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_prepass_census_words) && KNTWR_BRAIN_UNIT_POLICY_WORDS==256u &&
              offsetof(kntwr_status,ai_prepass_census_words)+KNTWR_AI_PREPASS_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_prepass_words) && KNTWR_AI_PREPASS_CENSUS_WORDS==82u &&
              offsetof(kntwr_status,ai_prepass_words)+KNTWR_AI_PREPASS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_spiral_words) && KNTWR_AI_PREPASS_WORDS==60u && KNTWR_AI_POLY_WORDS==32u && KNTWR_AI_RECORD_TEST_WORDS==28u &&
              offsetof(kntwr_status,ai_spiral_words)+KNTWR_AI_SPIRAL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_solver_words) && KNTWR_AI_SPIRAL_WORDS==32u &&
              offsetof(kntwr_status,army_solver_words)+KNTWR_ARMY_SOLVER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,alloc_census_words) && KNTWR_ARMY_SOLVER_WORDS==1054u && KNTWR_ARMY_SOLVER_WORKER_BASE==524u && KNTWR_ARMY_SOLVER_WORKER_WORDS==10u &&
              KNTWR_FORMATION_RANK_BASE==534u && KNTWR_FORMATION_RANK_WORDS==32u && KNTWR_FORMATION_RANK_BASE+KNTWR_FORMATION_RANK_WORDS==KNTWR_RANK_CENSUS_BASE &&
              KNTWR_RANK_CENSUS_BASE==566u && KNTWR_RANK_CENSUS_WORDS==488u && KNTWR_RANK_CENSUS_HEADER_WORDS==64u &&
              KNTWR_RANK_CENSUS_FP_MODES==8u && KNTWR_RANK_CENSUS_FP_WORDS==5u && KNTWR_RANK_CENSUS_TUPLES==16u && KNTWR_RANK_CENSUS_TUPLE_WORDS==24u &&
              KNTWR_RANK_CENSUS_BASE+KNTWR_RANK_CENSUS_WORDS==KNTWR_ARMY_SOLVER_WORDS &&
              offsetof(kntwr_status,alloc_census_words)+KNTWR_ALLOC_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,arena_words) && KNTWR_ALLOC_CENSUS_WORDS==1056u &&
              offsetof(kntwr_status,arena_words)+KNTWR_ARENA_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,overlay_words) && KNTWR_ARENA_WORDS==32u &&
              offsetof(kntwr_status,overlay_words)+KNTWR_OVERLAY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,mounted_officer_words) && KNTWR_OVERLAY_WORDS==16u &&
              offsetof(kntwr_status,mounted_officer_words)+KNTWR_MOUNTED_OFFICER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,engage_census_words) && KNTWR_MOUNTED_OFFICER_WORDS==16u &&
              offsetof(kntwr_status,engage_census_words)+KNTWR_ENGAGE_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,anim_guard_words) && KNTWR_ENGAGE_CENSUS_WORDS==6832u && KNTWR_ENGAGE_CENSUS==0x80000u &&
              offsetof(kntwr_status,anim_guard_words)+KNTWR_ANIM_GUARD_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_residual_words) && KNTWR_ANIM_GUARD_WORDS==8u &&
              offsetof(kntwr_status,army_residual_words)+KNTWR_FORMATION_RESIDUAL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,drag_ladder_words) && KNTWR_FORMATION_RESIDUAL_WORDS==832u &&
              offsetof(kntwr_status,drag_ladder_words)+KNTWR_DRAG_LADDER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,wounded_words) && KNTWR_DRAG_LADDER_WORDS==16u &&
              offsetof(kntwr_status,wounded_words)+KNTWR_WOUNDED_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,defer_words) &&
              offsetof(kntwr_status,defer_words)+KNTWR_DEFER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,capacity_words) &&
              offsetof(kntwr_status,capacity_words)+KNTWR_CAPACITY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,tick_spin_words) &&
              offsetof(kntwr_status,tick_spin_words)+KNTWR_TICK_SPIN_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,pool_census) &&
              offsetof(kntwr_status,pool_census)+KNTWR_POOL_CENSUS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,snapshot_words) &&
              offsetof(kntwr_status,snapshot_words)+KNTWR_SNAPSHOT_WORKERS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_hot_words) &&
              offsetof(kntwr_status,brain_hot_words)+KNTWR_BRAIN_HOT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,battle_words) &&
              offsetof(kntwr_status,battle_words)+KNTWR_BATTLE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_spatial_words) &&
              offsetof(kntwr_status,loco_spatial_words)+KNTWR_LOCO_SPATIAL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_ctrl_geometry_words) &&
              offsetof(kntwr_status,ai_ctrl_geometry_words)+KNTWR_AI_CTRL_GEOMETRY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,render_diagnostic_words) &&
              offsetof(kntwr_status,render_diagnostic_words)+KNTWR_RENDER_DIAGNOSTIC_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,brain_stage_words) &&
              offsetof(kntwr_status,brain_stage_words)+KNTWR_BRAIN_STAGE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_regroup_words) &&
              offsetof(kntwr_status,army_regroup_words)+KNTWR_ARMY_REGROUP_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_tail_words) && KNTWR_ARMY_REGROUP_WORDS==4u &&
              offsetof(kntwr_status,soldier_tail_words)+KNTWR_SOLDIER_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,unit_update_phase_words) &&
              offsetof(kntwr_status,unit_update_phase_words)+KNTWR_UNIT_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_replay_phase_words) &&
              offsetof(kntwr_status,loco_replay_phase_words)+KNTWR_LOCO_REPLAY_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,queue_phase_words) &&
              offsetof(kntwr_status,queue_phase_words)+KNTWR_QUEUE_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,queue_pack_words) &&
              offsetof(kntwr_status,queue_pack_words)+KNTWR_QUEUE_PACK_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_store_words) &&
              offsetof(kntwr_status,loco_store_words)+KNTWR_LOCO_STORE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_heavy_words) &&
              offsetof(kntwr_status,soldier_heavy_words)+KNTWR_SOLDIER_HEAVY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_queue_words) &&
              offsetof(kntwr_status,army_queue_words)+KNTWR_ARMY_QUEUE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_node_words) &&
              offsetof(kntwr_status,soldier_node_words)+KNTWR_SOLDIER_NODE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_watcher_words) &&
              offsetof(kntwr_status,soldier_watcher_words)+KNTWR_SOLDIER_WATCHER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_tick_pass_words) &&
              offsetof(kntwr_status,loco_tick_pass_words)+KNTWR_LOCO_TICK_PASS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_phase_words) &&
              offsetof(kntwr_status,collide_phase_words)+KNTWR_COLLIDE_PHASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_sample_words) &&
              offsetof(kntwr_status,army_sample_words)+KNTWR_ARMY_SAMPLE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_ctrl_score_words) &&
              offsetof(kntwr_status,ai_ctrl_score_words)+KNTWR_AI_CTRL_SCORE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_effect_words) &&
              offsetof(kntwr_status,collide_effect_words)+KNTWR_COLLIDE_EFFECT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_fusion_words) &&
              offsetof(kntwr_status,loco_fusion_words)+KNTWR_LOCO_FUSION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_pipeline_words) &&
              offsetof(kntwr_status,collide_pipeline_words)+KNTWR_COLLIDE_PIPELINE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_repeat_words) &&
              offsetof(kntwr_status,loco_repeat_words)+KNTWR_LOCO_REPEAT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_tail_words) &&
              offsetof(kntwr_status,collide_tail_words)+KNTWR_COLLIDE_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_grid_reason_words) &&
              offsetof(kntwr_status,loco_grid_reason_words)+KNTWR_LOCO_GRID_REASON_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_order_words) &&
              offsetof(kntwr_status,collide_order_words)+KNTWR_COLLIDE_ORDER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_batch_words) &&
              offsetof(kntwr_status,soldier_batch_words)+KNTWR_SOLDIER_BATCH_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_tail_words) &&
              offsetof(kntwr_status,army_tail_words)+KNTWR_ARMY_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,tick_remainder_words) &&
              offsetof(kntwr_status,tick_remainder_words)+KNTWR_TICK_REMAINDER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_grid_map_words) &&
              offsetof(kntwr_status,loco_grid_map_words)+KNTWR_LOCO_GRID_MAP_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_compact_words) &&
              offsetof(kntwr_status,soldier_compact_words)+KNTWR_SOLDIER_COMPACT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_projection_words) &&
              offsetof(kntwr_status,army_projection_words)+KNTWR_ARMY_PROJECTION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,avoidance_words) &&
              offsetof(kntwr_status,avoidance_words)+KNTWR_AVOIDANCE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_tail_words) &&
              offsetof(kntwr_status,loco_tail_words)+KNTWR_LOCO_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,avoidance_refusal_words) &&
              offsetof(kntwr_status,avoidance_refusal_words)+KNTWR_AVOIDANCE_REFUSAL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_stall_words) &&
              offsetof(kntwr_status,loco_stall_words)+KNTWR_LOCO_STALL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_melee_words) &&
              offsetof(kntwr_status,soldier_melee_words)+KNTWR_SOLDIER_MELEE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_corridor_words) &&
              offsetof(kntwr_status,army_corridor_words)+KNTWR_ARMY_CORRIDOR_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_path_words) &&
              offsetof(kntwr_status,soldier_path_words)+KNTWR_SOLDIER_PATH_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,avoidance_tracker_words) &&
              offsetof(kntwr_status,avoidance_tracker_words)+KNTWR_AVOIDANCE_TRACKER_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_stall_words) &&
              offsetof(kntwr_status,collide_stall_words)+KNTWR_COLLIDE_STALL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_cost_words) &&
              offsetof(kntwr_status,army_cost_words)+KNTWR_ARMY_COST_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_clock_words) &&
              offsetof(kntwr_status,loco_clock_words)+KNTWR_LOCO_CLOCK_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_burst_words) &&
              offsetof(kntwr_status,soldier_burst_words)+KNTWR_SOLDIER_BURST_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_worst_words) &&
              offsetof(kntwr_status,loco_worst_words)+KNTWR_LOCO_WORST_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,pool_busy_words) &&
              offsetof(kntwr_status,pool_busy_words)+KNTWR_POOL_BUSY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_settled_words) &&
              offsetof(kntwr_status,army_settled_words)+KNTWR_ARMY_SETTLED_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,planner_tail_words) &&
              offsetof(kntwr_status,planner_tail_words)+KNTWR_PLANNER_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_worst_words) &&
              offsetof(kntwr_status,collide_worst_words)+KNTWR_COLLIDE_WORST_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_window_words) &&
              offsetof(kntwr_status,soldier_window_words)+KNTWR_SOLDIER_WINDOW_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_score_run_words) &&
              offsetof(kntwr_status,ai_score_run_words)+KNTWR_AI_SCORE_RUN_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_packet_words) &&
              offsetof(kntwr_status,collide_packet_words)+KNTWR_COLLIDE_PACKET_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_steady_words) &&
              offsetof(kntwr_status,loco_steady_words)+KNTWR_LOCO_STEADY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_issue_words) &&
              offsetof(kntwr_status,army_issue_words)+KNTWR_ARMY_ISSUE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_fold_words) &&
              offsetof(kntwr_status,collide_fold_words)+KNTWR_COLLIDE_FOLD_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,ai_score_terms_words) &&
              offsetof(kntwr_status,ai_score_terms_words)+KNTWR_AI_SCORE_TERMS_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,group_words) &&
              offsetof(kntwr_status,group_words)+KNTWR_GROUP_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_destination_words) &&
              offsetof(kntwr_status,army_destination_words)+KNTWR_ARMY_DESTINATION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_ground_words) &&
              offsetof(kntwr_status,loco_ground_words)+KNTWR_LOCO_GROUND_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_ring_words) &&
              offsetof(kntwr_status,army_ring_words)+KNTWR_ARMY_RING_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_ordered_words) &&
              offsetof(kntwr_status,soldier_ordered_words)+KNTWR_SOLDIER_ORDERED_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_far_words) &&
              offsetof(kntwr_status,army_far_words)+KNTWR_ARMY_FAR_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_recovery_words) &&
              offsetof(kntwr_status,soldier_recovery_words)+KNTWR_SOLDIER_RECOVERY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_lazy_words) &&
              offsetof(kntwr_status,army_lazy_words)+KNTWR_ARMY_LAZY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_gate_words) &&
              offsetof(kntwr_status,soldier_gate_words)+KNTWR_SOLDIER_GATE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_burst_words) &&
              offsetof(kntwr_status,army_burst_words)+KNTWR_ARMY_BURST_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_detail_words) &&
              offsetof(kntwr_status,soldier_detail_words)+KNTWR_SOLDIER_DETAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,combat_strata_words) &&
              offsetof(kntwr_status,combat_strata_words)+KNTWR_COMBAT_STRATA_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_generation_words) &&
              offsetof(kntwr_status,army_generation_words)+KNTWR_ARMY_GENERATION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,pool_tail_words) &&
              offsetof(kntwr_status,pool_tail_words)+KNTWR_POOL_TAIL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_motion_words) &&
              offsetof(kntwr_status,loco_motion_words)+KNTWR_LOCO_MOTION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,contact_batch_words) &&
              offsetof(kntwr_status,contact_batch_words)+KNTWR_CONTACT_BATCH_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_generator_trace) &&
              offsetof(kntwr_status,army_generator_trace)+KNTWR_ARMY_GENERATOR_TRACE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_objective_words) &&
              offsetof(kntwr_status,army_objective_words)+KNTWR_ARMY_OBJECTIVE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_row_words) &&
              offsetof(kntwr_status,soldier_row_words)+KNTWR_SOLDIER_ROW_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,collide_projection_words) &&
              offsetof(kntwr_status,collide_projection_words)+KNTWR_COLLIDE_PROJECTION_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_policy_words) &&
              offsetof(kntwr_status,army_policy_words)+KNTWR_ARMY_POLICY_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,loco_stream_words) &&
              offsetof(kntwr_status,loco_stream_words)+KNTWR_LOCO_STREAM_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,pool_stall_words) &&
              offsetof(kntwr_status,pool_stall_words)+KNTWR_POOL_STALL_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,soldier_link_words) &&
              offsetof(kntwr_status,soldier_link_words)+KNTWR_SOLDIER_LINK_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,pool_join_words) &&
              offsetof(kntwr_status,pool_join_words)+KNTWR_POOL_JOIN_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,army_compact_words) &&
              offsetof(kntwr_status,army_compact_words)+KNTWR_ARMY_COMPACT_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,cloth_stream_words) &&
              offsetof(kntwr_status,cloth_stream_words)+KNTWR_CLOTH_STREAM_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,effect_erase_words) &&
              offsetof(kntwr_status,effect_erase_words)+KNTWR_EFFECT_ERASE_WORDS*sizeof(uint32_t)==offsetof(kntwr_status,impostor_stream_words) &&
              offsetof(kntwr_status,impostor_stream_words)+KNTWR_IMPOSTOR_STREAM_WORDS*sizeof(uint32_t)==sizeof(kntwr_status) &&
              KNTWR_IMPOSTOR_STREAM_WORDS==16u && KNTWR_IMPOSTOR_STREAM_REUSE==0x01000000u &&
              (KNTWR_VALID_MASK&KNTWR_IMPOSTOR_STREAM_REUSE) && !(KNTWR_ALL&KNTWR_IMPOSTOR_STREAM_REUSE) &&
              KNTWR_EFFECT_ERASE_WORDS==8u && KNTWR_ABI==3u &&
              KNTWR_BRAIN_STAGE_WORDS==71u &&
              sizeof(((kntwr_status*)nullptr)->loco_spatial_words)==24u*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->ai_ctrl_geometry_words)==11u*sizeof(uint32_t) &&
              KNTWR_LOCO_SPATIAL_WORDS==24u && KNTWR_LOCO_SPATIAL_CENSUS==0x2000u &&
              sizeof(((kntwr_status*)nullptr)->battle_words)==KNTWR_BATTLE_WORDS*sizeof(uint32_t) &&
              KNTWR_BATTLE_WORDS==28u && KNTWR_BATTLE_VERSION==2u &&
              KNTWR_TICK_SPIN_WORDS==16u && KNTWR_POOL_CENSUS_WORDS==437u && KNTWR_SNAPSHOT_WORKERS_WORDS==16u && KNTWR_BRAIN_HOT_WORDS==16u &&
              KNTWR_POOL_CENSUS_VERSION==1u && KNTWR_POOL_CENSUS_ROWS==25u &&
              KNTWR_POOL_CENSUS_HEADER_WORDS==12u && KNTWR_POOL_CENSUS_ROW_WORDS==17u &&
              sizeof(((kntwr_status*)nullptr)->pool_census)==437*sizeof(uint32_t) &&
              KNTWR_WOUNDED_WORDS==16u && KNTWR_DEFER_WORDS==16u && KNTWR_CAPACITY_WORDS==9u &&
              KNTWR_AI_CTRL_FLAGS_VALID==0x41FFFu && KNTWR_AI_CTRL_PHASES==0x10u &&
              KNTWR_AI_POLY_SHADOW==0x4u && KNTWR_AI_POLY==0x8u && KNTWR_AI_SPIRAL_CENSUS==0x10u && KNTWR_AI_SPIRAL_CAP_SHIFT==16u &&
              KNTWR_AI_RECORD_TEST_SHADOW==0x20u && KNTWR_AI_RECORD_TEST==0x40u && KNTWR_AI_PREPASS_FLAGS_VALID==0xFFFF007Fu &&
              KNTWR_AI_ASYNC2==0x20000u && !(KNTWR_ALL&KNTWR_AI_ASYNC2) && (KNTWR_VALID_MASK&KNTWR_AI_ASYNC2)==KNTWR_AI_ASYNC2,
              "class shadow and target rows append after the existing fire commit tail");
static_assert(KNTWR_ARMY_UNIT_SHADOW==0x40000u && !(KNTWR_ALL&KNTWR_ARMY_UNIT_SHADOW) &&
              (KNTWR_VALID_MASK&KNTWR_ARMY_UNIT_SHADOW)==KNTWR_ARMY_UNIT_SHADOW && !(KNTWR_ARMY_UNIT_SHADOW&KNTWR_PROFILE),
              "army unit shadow is its own opt-in observation bit outside the shipping set");
static_assert(!(KNTWR_VALID_MASK&0x80000u),"the retired puppet probe mask bit stays refused");
static_assert(KNTWR_AI_CENSUS==0x10000u && !(KNTWR_ALL&KNTWR_AI_CENSUS) && (KNTWR_VALID_MASK&KNTWR_AI_CENSUS)==KNTWR_AI_CENSUS &&
              !(KNTWR_AI_CENSUS&(KNTWR_PROFILE|KNTWR_GRID_CENSUS)) && KNTWR_AI_CENSUS_WORDS==768u,
              "ai census is its own opt-in bit outside the shipping set");
static_assert(KNTWR_GRID_CENSUS==0x8000u && !(KNTWR_ALL&KNTWR_GRID_CENSUS) &&
              (KNTWR_VALID_MASK&KNTWR_GRID_CENSUS)==KNTWR_GRID_CENSUS && !(KNTWR_GRID_CENSUS&KNTWR_PROFILE),
              "grid census is independent of PROFILE and off in the shipping set");
static_assert(KNTWR_GRID_READERS==64u && KNTWR_GRID_EDGES==512u &&
              KNTWR_GRID_SITES==113u && KNTWR_GRID_UNKNOWN_SITE==112u &&
              KNTWR_GRID_PHASES==4u && KNTWR_GRID_THREADS==3u,
              "grid census reader, edge and attribution capacities are bounded");
static_assert(sizeof(kntwr_grid_reader_status)==1008u && sizeof(kntwr_grid_edge_status)==32u &&
              sizeof(kntwr_grid_census_status)==80936u &&
              offsetof(kntwr_grid_census_status,readers)==40u &&
              offsetof(kntwr_grid_census_status,edges)==64552u &&
              offsetof(kntwr_grid_reader_status,calls_phase)==48u &&
              offsetof(kntwr_grid_reader_status,calls_site)==104u,
              "grid census v1 is a fixed-width append-only status payload");
static_assert(KNTWR_LOCO==0x4000u && (KNTWR_ALL&KNTWR_LOCO)==KNTWR_LOCO && (KNTWR_VALID_MASK&KNTWR_LOCO)==KNTWR_LOCO &&
              !(KNTWR_LOCO&(KNTWR_BRAIN|KNTWR_BRAIN2|KNTWR_COLLIDE|KNTWR_COLLIDE_LOD)), "loco is part of the shipping set KNTWR_ALL");
static_assert(offsetof(kntwr_status,ai_ctrl_words)==offsetof(kntwr_status,collide_lod_words)+KNTWR_COLLIDE_LOD_WORDS*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->ai_ctrl_words)==16*sizeof(uint32_t), "controller counters preserve all previous offsets");
static_assert(offsetof(kntwr_status,ai_slice_words)==4*(29+16+16+24+8+192+16+16+64+16+16+32+32+512+32+80), "slice counters preserve all previous offsets");
static_assert(offsetof(kntwr_status,ai_validation_words)==offsetof(kntwr_status,ai_slice_words)+32, "validation counters preserve all previous offsets");
static_assert(offsetof(kntwr_status,visual_words)==offsetof(kntwr_status,ai_validation_words)+32 && sizeof(((kntwr_status*)nullptr)->visual_words)==32*sizeof(uint32_t), "visual words are appended after validation counters");
static_assert(offsetof(kntwr_status,allocator_words)==offsetof(kntwr_status,visual_words)+32*sizeof(uint32_t), "allocator words preserve visual offsets");
static_assert(offsetof(kntwr_status,ai_slice_site_words)==offsetof(kntwr_status,allocator_words)+KNTWR_ALLOCATOR_WORDS*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->ai_slice_site_words)==2*sizeof(uint32_t), "slice-location counters preserve all previous offsets");
static_assert(offsetof(kntwr_status,brain_state_words)==offsetof(kntwr_status,ai_slice_site_words)+2*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->brain_state_words)==288*sizeof(uint32_t), "brain census preserves all previous offsets");
static_assert(KNTWR_BRAIN_STATE_BUCKETS==64 && KNTWR_BRAIN_SUBSTATE_BUCKETS==80 &&
              KNTWR_BRAIN_STATE_COUNTS==16 && KNTWR_BRAIN_SUBSTATE_COUNTS==80 &&
              KNTWR_BRAIN_TRANSITION_COUNTS==160 && KNTWR_BRAIN_TRANSITION_UNITS==224, "brain census histogram geometry");
static_assert(offsetof(kntwr_status,collision_words)==offsetof(kntwr_status,brain_state_words)+KNTWR_BRAIN_STATE_WORDS*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->collision_words)==32*sizeof(uint32_t), "collision census preserves all previous offsets");
static_assert(offsetof(kntwr_status,collide_words)==offsetof(kntwr_status,collision_words)+KNTWR_COLLISION_WORDS*sizeof(uint32_t) &&
              KNTWR_COLLIDE_WORDS==61u && sizeof(((kntwr_status*)nullptr)->collide_words)==61*sizeof(uint32_t),
              "collision solver appends diagnostics, then shaped-pair/thread/sub-timer words, without moving earlier fields");
static_assert(KNTWR_BRAIN2_WORDS==48u && offsetof(kntwr_status,brain2_words)==offsetof(kntwr_status,collide_words)+KNTWR_COLLIDE_WORDS*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->brain2_words)==48*sizeof(uint32_t) &&
              offsetof(kntwr_status,brain2_reason_words)==4*(29+16+16+24+8+192+16+16+64+16+16+32+32+512) &&
              offsetof(kntwr_status,brain2_gate_words)==offsetof(kntwr_status,brain2_reason_words)+32*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->brain2_reason_words)==32*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->brain2_gate_words)==80*sizeof(uint32_t),
              "brain2 words are appended after the collide words; the attribution arrays keep the byte positions of the former agents arrays");
static_assert(offsetof(kntwr_status,collide_lod_words)==offsetof(kntwr_status,brain2_words)+KNTWR_BRAIN2_WORDS*sizeof(uint32_t) &&
              sizeof(((kntwr_status*)nullptr)->collide_lod_words)==16*sizeof(uint32_t), "collision LOD preserves every prior status offset");
static_assert(KNTWR_ABI==3u && sizeof(kntwr_config)==76 && offsetof(kntwr_config,scheduling_flags)==72 && KNTWR_TICK_SPIN_ASSIST==0x1u && KNTWR_POOL_CENSUS==0x2u && KNTWR_SNAPSHOT_WORKERS==0x4u && KNTWR_BATTLE_DOD==0x8u && KNTWR_ARMY_PARALLEL==0x10u && KNTWR_RECORD_ARENA==0x20u && KNTWR_TIMER_STREAM==0x40u && KNTWR_SAMPLE_STREAM==0x80u && KNTWR_RECORD_ARENA_SHIFT_MASK==0x0FFF0000u && KNTWR_RENDER_DIAGNOSTICS==0x100u && KNTWR_BRAIN_STAGE_CENSUS==0x200u &&
              KNTWR_SOLDIER_WORK_TRACE==0x400u && KNTWR_SOLDIER_TAIL_PROBE==0x800u && KNTWR_UNIT_UPDATE_PHASES==0x1000u &&
              KNTWR_SOLDIER_NODE_PHASES==0x2000u && KNTWR_NO_SOLDIER_NODE==0x4000u && KNTWR_NO_SOLDIER_LINKED_PREFIX==0x20000000u && KNTWR_ARMY_SAMPLES==0x40000000u && KNTWR_NO_AI_CTRL_MEMO==0x80000000u && KNTWR_SCHEDULING_FLAGS_VALID==0xFFFFFFFFu &&
              KNTWR_SCHEDULING_FLAGS_VALID==(KNTWR_TICK_SPIN_ASSIST|KNTWR_POOL_CENSUS|KNTWR_SNAPSHOT_WORKERS|KNTWR_BATTLE_DOD|KNTWR_ARMY_PARALLEL|KNTWR_RECORD_ARENA|KNTWR_TIMER_STREAM|KNTWR_SAMPLE_STREAM|KNTWR_RENDER_DIAGNOSTICS|KNTWR_BRAIN_STAGE_CENSUS|KNTWR_SOLDIER_WORK_TRACE|KNTWR_SOLDIER_TAIL_PROBE|KNTWR_UNIT_UPDATE_PHASES|KNTWR_SOLDIER_NODE_PHASES|KNTWR_NO_SOLDIER_NODE|KNTWR_NO_SOLDIER_SEARCH_WORKERS|KNTWR_NO_SOLDIER_SPAN_CACHE|KNTWR_NO_SOLDIER_LINKED_PREFIX|KNTWR_ARMY_SAMPLES|KNTWR_NO_AI_CTRL_MEMO|KNTWR_RECORD_ARENA_SHIFT_MASK) &&
              offsetof(kntwr_config,gameplay_flags)==64 && offsetof(kntwr_config,army_solver_flags)==68 && KNTWR_ARMY_SOLVER_WORKERS==0x1u && KNTWR_EXPERIMENTAL_FORMATION_RANK==0x2u && KNTWR_EXPERIMENTAL_FORMATION_RANK_LIMITED==0x4u && KNTWR_FORMATION_RANK_ADMISSION_CENSUS==0x8u && KNTWR_FORMATION_RANK_FLAGS==0x6u && KNTWR_ARMY_QUEUE_PACK==0x10u && KNTWR_ARMY_QUEUE_SLOTS==0x20u &&
              KNTWR_NO_ARMY_SEARCH==0x40u && KNTWR_NO_ARMY_LIMITED==0x80u && KNTWR_NO_ARMY_TARGETS==0x100u &&
              KNTWR_NO_ARMY_INDEX==0x200u && KNTWR_NO_ARMY_BATCH==0x400u && KNTWR_NO_ARMY_ROWS==0x800u &&
              KNTWR_NO_ARMY_SEED==0x1000u && KNTWR_NO_ARMY_READS==0x2000u && KNTWR_ARMY_SOLVER_FLAGS_VALID==0xFFFFFFFFu &&
              KNTWR_DRAG_LADDER==0x1u && KNTWR_WOUNDED==0x2u && KNTWR_LARGE_BATTLE==0x4u && KNTWR_WOUNDED_PCT_SHIFT==8u && KNTWR_WOUNDED_PCT_MASK==0x7F00u && KNTWR_DEFERRED_TICK_JOIN==0x8u && KNTWR_GAMEPLAY_FLAGS_VALID==(KNTWR_DRAG_LADDER|KNTWR_WOUNDED|KNTWR_LARGE_BATTLE|KNTWR_DEFERRED_TICK_JOIN|KNTWR_NO_AVOIDANCE|KNTWR_NO_AVOIDANCE_TRACKERS|KNTWR_NO_TICK_CLOCKS|KNTWR_NO_POOL_REJOIN|KNTWR_POOL_STALL_PROBE|KNTWR_NO_GROUP_BATCH|KNTWR_NO_COMBAT_VISITS|KNTWR_WOUNDED_PCT_MASK) && offsetof(kntwr_config,ai_prepass_flags)==60 && offsetof(kntwr_config,ai_ctrl_flags)==56 && offsetof(kntwr_config,ai_deferred)==52 && offsetof(kntwr_config,va_watch_flags)==48 && KNTWR_VA_WATCH==1u && KNTWR_VA_WATCH_FLAGS_VALID==(KNTWR_VA_WATCH|KNTWR_ARMY_STORM_CENSUS|KNTWR_ARMY_STORM_SAMPLE_MASK|KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB|KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW|KNTWR_ALLOC_CENSUS|KNTWR_ARENA_RELEASE|KNTWR_HEAP_OPTIMIZE|KNTWR_ALLOC_FIX|KNTWR_MOUNTED_OFFICER|KNTWR_MOUNTED_OFFICER_WIDEN|KNTWR_ENGAGE_CENSUS|KNTWR_FORMATION_CENSUS|KNTWR_VA_FLOOR_MASK|KNTWR_VA_HOLE_MASK) && KNTWR_FORMATION_CENSUS==0x100000u && KNTWR_ARMY_STORM_CENSUS==2u && KNTWR_ARMY_STORM_SAMPLE_MASK==0xFF00u && KNTWR_TICK_PCORE==4u && KNTWR_TICK_CORE_AB==8u && KNTWR_ARMY_SOLVER_MEMO==0x10u && KNTWR_ARMY_SOLVER_SHADOW==0x20u && KNTWR_ALLOC_CENSUS==0x40u && KNTWR_ARENA_RELEASE==0x80u && KNTWR_HEAP_OPTIMIZE==0x10000u && KNTWR_ALLOC_FIX==0x200000u && KNTWR_VA_FLOOR_SHIFT==22u && KNTWR_VA_HOLE_SHIFT==27u && offsetof(kntwr_config,collide_lod_m)==32 && offsetof(kntwr_config,loco_flags)==36 &&
              offsetof(kntwr_config,collide_flags)==44 && KNTWR_COLLIDE_CONTACT_SHADOW==1u && KNTWR_COLLIDE_CONTACT_WORKERS==2u &&
              KNTWR_COLLIDE_NO_DENSE_REDISTRIBUTION==4u && KNTWR_COLLIDE_NO_VALIDATION_WORKERS==8u &&
              KNTWR_COLLIDE_NO_EFFECT_LOG==16u && KNTWR_COLLIDE_NO_FUSED_GATHER==32u &&
              KNTWR_COLLIDE_NO_PIPELINE==64u && KNTWR_COLLIDE_NO_STREAM==128u &&
              KNTWR_COLLIDE_NO_TAIL==256u && KNTWR_COLLIDE_NO_SLOT_ORDER==512u && KNTWR_COLLIDE_FLAGS_VALID==16383u &&
              offsetof(kntwr_config,brain_flags)==40 && KNTWR_BRAIN2_VERSION==2u &&
              KNTWR_BRAIN_CENSUS==1u && KNTWR_BRAIN_TIMING==2u &&
              KNTWR_BRAIN_NODE_SHADOW==4u && KNTWR_BRAIN_FIRE_SHADOW==8u && KNTWR_BRAIN_PARALLEL==16u &&
              KNTWR_BRAIN_FINALIZER_SHADOW==32u && KNTWR_BRAIN_QUIET==64u && KNTWR_BRAIN_UNIT_SHADOW==128u && KNTWR_BRAIN_S0==256u &&
              KNTWR_BRAIN_UNIT_FATIGUE==512u && KNTWR_BRAIN_UNIT_FATIGUE_SHADOW==1024u && KNTWR_BRAIN_UNIT_POSTURE==2048u &&
              KNTWR_BRAIN_UNIT_POSTURE_SHADOW==4096u && KNTWR_BRAIN_UNIT_ENGAGE==8192u && KNTWR_BRAIN_UNIT_ENGAGE_SHADOW==16384u &&
              KNTWR_BRAIN_LOCALITY==32768u && KNTWR_BRAIN_LOCALITY_MARK==524288u &&
              KNTWR_BRAIN_LEGACY_FLAGS_VALID==0x0008ffffu && KNTWR_BRAIN_HOT_FINALIZER==0x00100000u &&
              KNTWR_BRAIN_HOT_DISPATCH==0x00200000u && KNTWR_BRAIN_HOT_STEP==0x00400000u &&
              KNTWR_BRAIN_HOT_MODIFIER==0x00800000u && KNTWR_BRAIN_HOT_HELPER==0x01000000u &&
              KNTWR_BRAIN_HOT_TERRAIN==0x02000000u && KNTWR_BRAIN_HOT_MASK==0x03f00000u &&
              KNTWR_BRAIN_KERNEL_SHADOW==0x04000000u && KNTWR_NO_SOLDIER_LINKS==0x10000u && KNTWR_BRAIN_FLAGS_VALID==0xfff9ffffu,
              "brain flags append without moving existing configuration fields");
static_assert((KNTWR_COLLIDE_CENSUS&KNTWR_COLLIDE_LOD_METRES_MASK)==0 &&
              (KNTWR_COLLIDE_CENSUS|KNTWR_COLLIDE_LOD_METRES_MASK)==UINT32_MAX, "census flag keeps collide_lod_m self-contained");

using U=uint32_t;
static uint8_t* image;
static U delta;
static unsigned checks, failures;
static HMODULE runtimeModule;
static HMODULE (WINAPI *realModule)(LPCWSTR)=GetModuleHandleW;
static HMODULE WINAPI TestModule(LPCWSTR name) { return name ? realModule(name) : reinterpret_cast<HMODULE>(image); }
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static void Check(bool ok,const char* what) { ++checks; if(!ok) { ++failures; fprintf(stderr,"FAIL %s (%lu)\n",what,GetLastError()); } }
// The runtime clamps the pool to min(requested, max(1, usable LPs - 2)) from the process affinity at start (kntwr_runtime.cpp StartImpl),
// so published workers / allocator rows / probe totals follow this value, not the requested count. Affinity is read, never changed.
static U EffectiveWorkers(U requested) {
    DWORD_PTR affinity=0, systemAffinity=0;
    if(!GetProcessAffinityMask(GetCurrentProcess(),&affinity,&systemAffinity)) return requested;
    return kntwr_topology::ClampWorkers(requested,kntwr_topology::PopCount(static_cast<uint32_t>(affinity)));
}
static bool InRuntime(U address);
static bool AiEventWorker(const kntwr_status& s) {
    if(s.ai_slice_words[6] || !s.ai_slice_words[7]) return false;
    HANDLE thread=OpenThread(THREAD_SUSPEND_RESUME,FALSE,s.ai_slice_words[7]);
    if(!thread) return false;
    // The oracle briefly samples the suspend count; production must never own a suspension.
    const DWORD previous=SuspendThread(thread);
    const bool restored=previous!=static_cast<DWORD>(-1) && ResumeThread(thread)!=static_cast<DWORD>(-1);
    CloseHandle(thread);
    return restored && previous==0;
}
static U* At(U va) { return reinterpret_cast<U*>(va+delta); }
static bool MapImage(const char* path) {
    HANDLE file=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);
    if(file==INVALID_HANDLE_VALUE) return false;
    const DWORD fileSize=GetFileSize(file,nullptr);
    auto read=[&](DWORD offset,void* out,DWORD size) {
        if(offset>fileSize || size>fileSize-offset) return false;
        LARGE_INTEGER pos={}; pos.QuadPart=offset; DWORD got=0;
        return SetFilePointerEx(file,pos,nullptr,FILE_BEGIN) && ReadFile(file,out,size,&got,nullptr) && got==size;
    };
    alignas(4) uint8_t header[4096];
    if(!read(0,header,sizeof(header))) { CloseHandle(file); return false; }
    auto dos=reinterpret_cast<IMAGE_DOS_HEADER*>(header);
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE || dos->e_lfanew<0 || static_cast<size_t>(dos->e_lfanew)>sizeof(header)-sizeof(IMAGE_NT_HEADERS32)) { CloseHandle(file); return false; }
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS32*>(header+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE || nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_I386) { CloseHandle(file); return false; }
    const U size=nt->OptionalHeader.SizeOfImage, base=nt->OptionalHeader.ImageBase;
    image=static_cast<uint8_t*>(VirtualAlloc(nullptr,size,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
    if(!image) { CloseHandle(file); return false; }
    bool ok=nt->OptionalHeader.SizeOfHeaders<=size && read(0,image,nt->OptionalHeader.SizeOfHeaders);
    auto loaded=reinterpret_cast<IMAGE_NT_HEADERS32*>(image+dos->e_lfanew);
    auto sections=IMAGE_FIRST_SECTION(loaded);
    for(unsigned i=0;ok && i<loaded->FileHeader.NumberOfSections;++i) {
        const U n=sections[i].SizeOfRawData<sections[i].Misc.VirtualSize ? sections[i].SizeOfRawData : sections[i].Misc.VirtualSize;
        ok=sections[i].VirtualAddress<=size && n<=size-sections[i].VirtualAddress && read(sections[i].PointerToRawData,image+sections[i].VirtualAddress,n);
    }
    CloseHandle(file);
    delta=A(image)-base;
    if(!ok || !RelocateNativeImage(image,size,loaded,delta)) return false;
    loaded->OptionalHeader.ImageBase=A(image); // the loader publishes the actual base after relocation
    for(unsigned i=0;i<loaded->FileHeader.NumberOfSections;++i) {
        const U flags=sections[i].Characteristics;
        if(!sections[i].Misc.VirtualSize) continue;
        const DWORD protect=(flags&IMAGE_SCN_MEM_EXECUTE) ? PAGE_EXECUTE_READ : ((flags&IMAGE_SCN_MEM_WRITE) ? PAGE_READWRITE : PAGE_READONLY);
        DWORD old=0;
        if(!VirtualProtect(image+sections[i].VirtualAddress,sections[i].Misc.VirtualSize,protect,&old)) return false;
    }
    return true;
}
static U* ModuleImport(HMODULE module,const char* name) {
    auto base=reinterpret_cast<uint8_t*>(module);
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS32*>(base+reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    auto dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if(!dir.VirtualAddress) return nullptr;
    auto descriptor=reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base+dir.VirtualAddress);
    for(;descriptor->Name;++descriptor) {
        if(!descriptor->OriginalFirstThunk) continue;
        auto names=reinterpret_cast<IMAGE_THUNK_DATA32*>(base+descriptor->OriginalFirstThunk);
        auto slots=reinterpret_cast<U*>(base+descriptor->FirstThunk);
        for(;names->u1.AddressOfData;++names,++slots) {
            if(IMAGE_SNAP_BY_ORDINAL32(names->u1.Ordinal)) continue;
            auto entry=reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base+names->u1.AddressOfData);
            if(!strcmp(reinterpret_cast<char*>(entry->Name),name)) return slots;
        }
    }
    return nullptr;
}
static bool Replace(U* cell,U value) {
    DWORD old=0,ignored=0;
    if(!VirtualProtect(cell,4,PAGE_READWRITE,&old)) return false;
    InterlockedExchange(reinterpret_cast<volatile LONG*>(cell),static_cast<LONG>(value));
    return VirtualProtect(cell,4,old,&ignored)!=FALSE;
}
static bool ReadState(volatile kntwr_status* state,kntwr_status& out) {
    for(unsigned i=0;i<1000;++i) {
        const U before=static_cast<U>(InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&state->sequence),0,0));
        if(before&1) { if(i>=8) Sleep(0); continue; } // writer in progress (may be preempted mid-copy): yield instead of hot-spinning
        memcpy(&out,const_cast<const kntwr_status*>(state),sizeof(out));
        const U after=static_cast<U>(InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&state->sequence),0,0));
        if(before==after && !(after&1)) return true;
    }
    return false;
}
static kntwr_activation_boundary_fn activationBoundary;
static U activationBoundaries;
static void PumpActivation(const kntwr_status& state) {
    // The fixture owns this synthetic model exclusively; production calls the
    // identical seam from TickGate before executing the native tick.
    if (state.phase==KNTWR_ACTIVATING && activationBoundary) {
        Check(activationBoundary(reinterpret_cast<void*>(state.model+4))==0,"foreign model cannot consume an activation request");
        if (activationBoundary(reinterpret_cast<void*>(state.model))) {
            Check(state.active_mask==0,"capture completes before any feature epoch is enabled");
            ++activationBoundaries;
        }
    }
}
static bool WaitActive(volatile kntwr_status* state,U mask=KNTWR_BATCH64) {
    const ULONGLONG end=GetTickCount64()+3000;
    do {
        kntwr_status value={};
        if(ReadState(state,value)) {
            PumpActivation(value);
            if(value.phase==KNTWR_ACTIVE && value.active_mask==mask) return true;
            if(value.phase==KNTWR_FAILED) { fprintf(stderr,"runtime error=%u detail=%08x\n",value.error,value.error_detail); return false; }
        }
        Sleep(1);
    } while(GetTickCount64()<end);
    return false;
}
static bool ReadOnly(U* cell) { MEMORY_BASIC_INFORMATION m={}; return VirtualQuery(cell,&m,sizeof(m)) && m.Protect==PAGE_READONLY; }
static void __fastcall ForeignWorker(void*) {}
static uint8_t engine[0x200], root[0x29000], model[0x1000], armyManager[0x400];
static void Put(uint8_t* p,U offset,U value) { memcpy(p+offset,&value,4); }
// Minimal real immutable owned scene read by KNTWR_LOCO_OWNED_SERVICES activation: [model+A8] obstacle grid (empty 32x32 cell heads)
// and [model+C0] kd root node whose bounds straddle everything. Bound only around loco cycles; absent it activation fails closed.
static uint8_t locoGrid[0x40], locoCells[4096], locoKd[0x80], locoTree[0x40];
static void BindLocoScene(bool on) {
    if(!on) { Put(model,0xA8,0); Put(model,0xC0,0); return; }
    memset(locoGrid,0,sizeof(locoGrid)); memset(locoCells,0,sizeof(locoCells)); memset(locoKd,0,sizeof(locoKd)); memset(locoTree,0,sizeof(locoTree));
    const float huge=1.0e9f, scale=0.25f;
    Put(locoGrid,0,A(locoCells)); Put(locoGrid,8,5); Put(locoGrid,0x10,16); Put(locoGrid,0x14,31); memcpy(locoGrid+0x24,&scale,4);
    Put(locoKd,0x4C,A(locoTree));
    const float lo=-huge; memcpy(locoTree+0x10,&lo,4); memcpy(locoTree+0x18,&lo,4); memcpy(locoTree+0x1C,&huge,4); memcpy(locoTree+0x24,&huge,4);
    Put(model,0xA4,A(locoGrid)); Put(model,0xA8,A(locoGrid)); Put(model,0xC0,A(locoKd));
}
// Only the private mapped image is patched: its allocator cannot run without the game's process startup.
// Startup still executes the runtime's real worker callback, SEH admission, barrier and activation refusal.
static volatile LONG allocatorProbeFault, allocatorAllocations, allocatorFrees;
__declspec(thread) static volatile U allocatorTestTls[3]={0,0,0x80000000u};
static void* __cdecl TestAllocate(U count) {
    if(allocatorTestTls[2]!=0x80000000u) return nullptr;
    if(InterlockedCompareExchange(&allocatorProbeFault,0,0)==1)
        RaiseException(EXCEPTION_ACCESS_VIOLATION,0,0,nullptr);
    InterlockedIncrement(&allocatorAllocations);
    return HeapAlloc(GetProcessHeap(),0,count*sizeof(U));
}
static void __cdecl TestFree(void* value) {
    if(value) { InterlockedIncrement(&allocatorFrees); HeapFree(GetProcessHeap(),0,value); }
    if(InterlockedCompareExchange(&allocatorProbeFault,0,0)==2)
        RaiseException(EXCEPTION_ACCESS_VIOLATION,0,0,nullptr);
}
static bool RedirectImage(U va,const void* destination) {
    uint8_t* entry=reinterpret_cast<uint8_t*>(At(va));
    DWORD old=0,ignored=0;
    if(!VirtualProtect(entry,5,PAGE_EXECUTE_READWRITE,&old)) return false;
    entry[0]=0xe9;
    const U relative=A(destination)-A(entry)-5;
    memcpy(entry+1,&relative,sizeof(relative));
    const bool flushed=FlushInstructionCache(GetCurrentProcess(),entry,5)!=FALSE;
    return VirtualProtect(entry,5,old,&ignored)!=FALSE && flushed;
}
static volatile LONG capacityNativeCalls, capacityAllocations, capacityFrees;
static void MarkCapacityHeap(void* block) {
    if(!block) return;
    const U owner=0x17639F8+240*12;
    *reinterpret_cast<uint8_t*>(A(At(0x165F508))+(A(block)>>12))=240;
    At(owner)[0]=A(At(0x13EDE38)); At(owner)[1]=240;
    At(owner)[2]=A(GetProcessHeap());
}
static void* __cdecl TestCapacityAllocate(U bytes) {
    void* block=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    MarkCapacityHeap(block);
    if(block) InterlockedIncrement(&capacityAllocations);
    return block;
}
static void __cdecl TestCapacityFree(void* block,U) {
    if(block) { InterlockedIncrement(&capacityFrees); HeapFree(GetProcessHeap(),0,block); }
}
static U __fastcall TestCapacityNativeStage(void*,void*) {
    InterlockedIncrement(&capacityNativeCalls); return 0x12345678u;
}
struct CapacityRaySegment { U type; float points[6]; };
struct CapacityHeldRay {
    uint8_t grid[0x60],thread[0x20],unit[2][0x140];
    U heads[64],vtable[20],entries[2][6];
    CapacityRaySegment segment;
};
static CapacityHeldRay capacityHeldRay;
static HANDLE capacityQueryEntered,capacityQueryRelease;
static kntwr_stop_fn capacityHeldStop;
static volatile LONG capacityRayHits,capacityStopResult;
static U __fastcall CapacityBlockingGetter(void* receiver,void*) {
    SetEvent(capacityQueryEntered);
    WaitForSingleObject(capacityQueryRelease,INFINITE); // owned test thread, released below
    return A(receiver);
}
static DWORD WINAPI CapacityRayThread(void*) {
    auto& f=capacityHeldRay;
    Put(f.thread,4,GetCurrentThreadId());
    U out[4]={0,32,0,0};
    uint8_t records[32][0x1C]={}; out[3]=A(records);
    using Ray=bool(__thiscall*)(void*,void*,const CapacityRaySegment*,U,U,const CapacityRaySegment*,U,void*,U,float);
    reinterpret_cast<Ray>(At(0x6392C0))(f.grid,out,&f.segment,0,8,nullptr,0,nullptr,0,0);
    InterlockedExchange(&capacityRayHits,static_cast<LONG>(out[2]));
    return 0;
}
static DWORD WINAPI CapacityStopThread(void*) {
    InterlockedExchange(&capacityStopResult,static_cast<LONG>(capacityHeldStop(nullptr)));
    return 0;
}
// Execute the installed outer destructor, its joined root clone, and the whole
// model destructor. Only unrelated engine services and ownership of our static
// fixture objects are substituted. In particular, 51F40E's real bitmap free
// and its later 51F497 G-destructor call both execute in the production clone.
static HANDLE capacityDtorEntered[2],capacityDtorRelease[2];
static volatile LONG capacityDtorErrors,capacityDtorStaticFrees,capacityDtorReturns;
static LONG capacityExpectedFrees=2; // stock adoption plus native release; resident pairs use neither
static bool capacityDtorContainer;
static uint8_t capacityDtorOwner[0xC80F0];
static U capacityDtorDevice[1],capacityDtorDeviceVtable[21];
static U capacityDtorService[9],capacityDtorServiceOwner[1],capacityDtorServiceVtable[42];
static U capacityDtorSubscriber[1],capacityDtorSubscriberVtable[3],capacityDtorSentinel[2];
static U __fastcall CapacityDtorNoop(void*,void*) { return 0; }
static void __fastcall CapacityDtorOne(void*,void*,U) {}
static U* __fastcall CapacityDtorString(void*,void*,U* out) {
    out[0]=out[1]=out[2]=0; out[3]=0x146D894+delta;
    return out;
}
static U __fastcall CapacityDtorDevice(void*,void*) { return A(capacityDtorDevice); }
static void CapacityDtorRendezvous(U stage) {
    if(capacityDtorEntered[stage]) {
        SetEvent(capacityDtorEntered[stage]);
        if(WaitForSingleObject(capacityDtorRelease[stage],10000)!=WAIT_OBJECT_0)
            InterlockedIncrement(&capacityDtorErrors);
    }
}
static void __fastcall CapacityDtorArmy(void* army,void*) {
    if(army!=armyManager || capacityFrees!=capacityExpectedFrees) InterlockedIncrement(&capacityDtorErrors);
    CapacityDtorRendezvous(0); // AFTER the actual bitmap free, before G destruction returns
}
static void __fastcall CapacityDtorRootBase(void* base,void*) {
    if(base!=root+0x18 || capacityDtorStaticFrees!=2)
        InterlockedIncrement(&capacityDtorErrors);
    CapacityDtorRendezvous(1); // model destroyed/freed, outer native return still pending
}
static void __cdecl CapacityDtorFree(void* block,U bytes) {
    if(block==root || block==model || block==armyManager) {
        if((block==root && bytes!=0x282A8) || (block==model && bytes!=0x144) ||
           (block==armyManager && bytes!=0x2DF8)) InterlockedIncrement(&capacityDtorErrors);
        // Native destruction need not zero freed identities. Leave these static
        // fixture bytes stale deliberately: completion must come from return.
        InterlockedIncrement(&capacityDtorStaticFrees);
    } else TestCapacityFree(block,bytes);
}
static bool CapacityPrepareDestruction(bool container) {
    capacityDtorContainer=container;
    memset(capacityDtorOwner,0,sizeof(capacityDtorOwner));
    Put(capacityDtorOwner,container ? 0xC80E4 : 0x14,A(root));
    // Empty optional native subobjects, retaining the captured world identity
    // and real adopted bitmap until their actual native destruction sites.
    for(U offset=0x94;offset<=0xFC;offset+=4)
        if(offset!=0xB0 && offset!=0xC4) Put(model,offset,0);
    Put(model,0x138,0);
    memset(root+0x28000,0,0x2A8);
    capacityDtorDevice[0]=A(capacityDtorDeviceVtable);
    capacityDtorDeviceVtable[0x30/4]=A(reinterpret_cast<void*>(&CapacityDtorOne));
    capacityDtorDeviceVtable[0x48/4]=capacityDtorDeviceVtable[0x50/4]=A(reinterpret_cast<void*>(&CapacityDtorNoop));
    capacityDtorServiceOwner[0]=A(capacityDtorServiceVtable);
    capacityDtorServiceVtable[0xA4/4]=A(reinterpret_cast<void*>(&CapacityDtorDevice));
    capacityDtorSubscriber[0]=A(capacityDtorSubscriberVtable);
    capacityDtorSubscriberVtable[2]=A(reinterpret_cast<void*>(&CapacityDtorOne));
    capacityDtorService[0]=A(capacityDtorServiceOwner);
    capacityDtorService[8]=A(capacityDtorSubscriber);
    Put(root,0x2804C,A(capacityDtorService));
    Put(root,0x2828C,A(capacityDtorSentinel)); Put(root,0x28290,A(capacityDtorSentinel));
    const U noops[]={0x527E70,0xFF7FA0,0xFF7E40,0x51EAC0,0x5B85F0,0x5A8DA0,
                     0x45A100,0x4F0930,0xDA6D60};
    bool ok=true;
    for(U va:noops) ok=RedirectImage(va,reinterpret_cast<void*>(&CapacityDtorNoop)) && ok;
    return ok && RedirectImage(0x56CCD0,reinterpret_cast<void*>(&CapacityDtorString)) &&
        RedirectImage(0x56CCB0,reinterpret_cast<void*>(&CapacityDtorString)) &&
        RedirectImage(0x520110,reinterpret_cast<void*>(&CapacityDtorArmy)) &&
        RedirectImage(0x49DC60,reinterpret_cast<void*>(&CapacityDtorRootBase)) &&
        RedirectImage(0x126E016,reinterpret_cast<void*>(&CapacityDtorFree));
}
static DWORD WINAPI CapacityDestructionThread(void*) {
    using Destroy=U (__fastcall*)(void*,void*,U);
    const U result=reinterpret_cast<Destroy>(*At(capacityDtorContainer ? 0x132E740 : 0x132B280))
        (capacityDtorOwner,nullptr,0);
    if(result!=A(capacityDtorOwner)) InterlockedIncrement(&capacityDtorErrors);
    InterlockedIncrement(&capacityDtorReturns);
    return 0;
}
static int CapacityDestructionFixture(kntwr_stop_fn stop,volatile kntwr_status* state,bool container) {
    Check(CapacityPrepareDestruction(container),"prepare native destructor leaves without replacing its root/model bodies");
    for(U i=0;i<2;++i) {
        capacityDtorEntered[i]=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        capacityDtorRelease[i]=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!capacityDtorEntered[i] || !capacityDtorRelease[i]) return 1;
    }
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot),"capture the active generation before WM_CLOSE-style global withdrawal");
    const U generation=snapshot.generation,modelAddress=snapshot.model;
    *At(0x14A418C)=0;
    Sleep(100); // multiple monitor observations: absence is not completion or a detach request
    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && !snapshot.error &&
          snapshot.generation==generation && snapshot.model==modelAddress &&
          *At(0x132B280)!=0x5ACEC0+delta && *At(0x132E740)!=0x5ACE90+delta,
          "automatic global loss keeps the generation and mandatory destructor hooks resident");
    HANDLE thread=CreateThread(nullptr,0,&CapacityDestructionThread,nullptr,0,nullptr);
    for(U stage=0;stage<2;++stage) {
        const bool entered=thread && WaitForSingleObject(capacityDtorEntered[stage],3000)==WAIT_OBJECT_0;
        Check(entered,"real native destructor reaches the post-bitmap/post-model lifetime boundary");
        Sleep(100);
        Check(entered && WaitForSingleObject(thread,0)==WAIT_TIMEOUT &&
              ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && !snapshot.error &&
              snapshot.generation==generation && snapshot.model==modelAddress &&
              *reinterpret_cast<uint8_t*>(At(0x57DF40))==0xE9 &&
              *reinterpret_cast<uint8_t*>(At(0x6392C0))==0xE9 &&
              *At(0x660A1D)==0xFFFFFFFFu &&
              *At(0x132B280)!=0x5ACEC0+delta && *At(0x132E740)!=0x5ACE90+delta,
              "early native frees cannot retire tick/query routes, schemas or lifecycle hooks");
        SetEvent(capacityDtorRelease[stage]);
    }
    const bool joined=thread && WaitForSingleObject(thread,10000)==WAIT_OBJECT_0;
    if(!joined) ExitProcess(1); // never let a failed fixture free an executing callback
    bool retired=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(2))
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE &&
           !snapshot.active_mask && !snapshot.model && !snapshot.error) { retired=true; break; }
    Check(retired && !capacityDtorErrors && capacityDtorReturns==1 &&
          capacityDtorStaticFrees==3 && capacityFrees==capacityExpectedFrees &&
          *reinterpret_cast<U*>(model)==A(root) && *reinterpret_cast<U*>(model+0xB0)==A(armyManager),
          "normal outer-destructor return retires exactly that generation despite stale freed identities");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
          *At(0x132B280)==0x5ACEC0+delta && *At(0x132E740)==0x5ACE90+delta &&
          *At(0x660A1D)==0x10000u && *reinterpret_cast<uint8_t*>(At(0x6392C0))==0x55 &&
          *reinterpret_cast<uint8_t*>(At(0x12522A0))==0xE9 &&
          *reinterpret_cast<uint8_t*>(At(0x1252270))==0xE9 &&
          *reinterpret_cast<uint8_t*>(At(0x1251E67))==0x8B,
          "completed native shutdown restores entity/query hooks but preserves the process-lifetime visual schema");
    CloseHandle(thread);
    for(U i=0;i<2;++i) { CloseHandle(capacityDtorEntered[i]); CloseHandle(capacityDtorRelease[i]); }
    return failures ? 1 : 0;
}
static int CapacityQueryStopFixture(kntwr_stop_fn stop,volatile kntwr_status* state) {
    // Execute the production global query and native 809620 geometry, not a
    // helper/depth echo. Its virtual getter blocks outside the clone allocation.
    auto& f=capacityHeldRay;
    memset(&f,0,sizeof(f));
    Put(f.grid,0,A(f.heads)); Put(f.grid,8,3); Put(f.grid,0xC,8);
    Put(f.grid,0x10,4); Put(f.grid,0x14,7); Put(f.grid,0x38,A(f.thread));
    const float cell=16,inv=1.0f/16,height=2,radius=.75f;
    memcpy(f.grid+0x1C,&cell,4); memcpy(f.grid+0x20,&cell,4); memcpy(f.grid+0x24,&inv,4);
    const float lower=-64,upper=64;
    memcpy(f.grid+0x28,&lower,4); memcpy(f.grid+0x2C,&lower,4);
    memcpy(f.grid+0x30,&upper,4); memcpy(f.grid+0x34,&upper,4);
    f.vtable[0x14/4]=A(At(0x4470B0));
    f.vtable[0x18/4]=A(reinterpret_cast<void*>(&CapacityBlockingGetter));
    for(U i=0;i<2;++i) {
        Put(f.unit[i],0,A(f.vtable)); f.unit[i][0x30]=1;
        Put(f.unit[i],0x34,0x1B);
        const float x=4.0f*i; memcpy(f.unit[i]+0x48,&x,4);
        memcpy(f.unit[i]+0x54,&height,4); memcpy(f.unit[i]+0x58,&radius,4);
        f.entries[i][0]=8; f.entries[i][1]=i ? 65537u : 1u;
        f.entries[i][3]=A(f.unit[i]); f.entries[i][5]=i ? 0u : A(f.entries[1]);
    }
    for(U& head:f.heads) head=A(f.entries);
    f.segment={2,{-8,1,0,24,1,0}};
    const U banks[]={0x14D0A80,0x14D2A94,0x14D4AB0,0x14D6AC4,0x14D8AE0,0x14DAAF4,
        0x14DCC60,0x15095C8,0x15ABB30,0x15A3920,0x15A5938,0x15A7968,0x15A9998,0x15A18F0};
    static uint16_t touched[14][128];
    static U queues[4][128],gathered[2][256];
    for(U i=0;i<14;++i) {
        memset(At(banks[i]),0,0x2014);
        At(banks[i]+0x2008)[0]=128; At(banks[i]+0x2010)[0]=A(touched[i]);
    }
    const U queueVas[]={0x15ADB48,0x15A9980,0x15AB9B0,0x15A3908};
    for(U i=0;i<4;++i) { memset(At(queueVas[i]),0,20); At(queueVas[i])[0]=128; At(queueVas[i])[1]=A(queues[i]); }
    for(U i=0;i<2;++i) { memset(At(0x14DCB0C)+4*i,0,16); At(0x14DCB0C)[4*i+1]=128; At(0x14DCB0C)[4*i+3]=A(gathered[i]); }
    const U guards[]={0x14D4AA8,0x14D8AD8,0x14DCB08,0x14DCB2C,0x14DEC74,0x150B5DC,
        0x15ADB44,0x15ADB5C,0x15A5934,0x15A794C,0x15A7960,0x15A997C,0x15A9994,0x15AB9AC,0x15AB9C4,0x15A3904,0x15A391C};
    for(U va:guards) *At(va)=0x80000000u;
    // MapImage preserves the native read-only IAT; bind through its existing
    // protection-preserving import helper, as the other owned-image seams do.
    const bool threadImport=Replace(At(0x1307178),A(reinterpret_cast<void*>(&GetCurrentThreadId)));
    Check(threadImport,"bind the native query thread-ID import without leaving its IAT writable");
    if(!threadImport) return 1;
    Put(armyManager,0x1F0,65538);
    capacityQueryEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    capacityQueryRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(!capacityQueryEntered || !capacityQueryRelease) return 1;
    capacityHeldStop=stop; capacityRayHits=-1; capacityStopResult=-1;
    HANDLE queryThread=CreateThread(nullptr,0,&CapacityRayThread,nullptr,0,nullptr);
    const bool entered=queryThread && WaitForSingleObject(capacityQueryEntered,3000)==WAIT_OBJECT_0;
    Check(entered,"actual high-ID native query is held in an external geometry callback");
    // Complete the real native root/model destruction while a query still owns
    // its provider. Stop must additionally drain that external callback.
    Check(CapacityPrepareDestruction(false),"prepare real native destruction around the borrowed query provider");
    *At(0x14A418C)=0;
    CapacityDestructionThread(nullptr);
    HANDLE stopThread=entered ? CreateThread(nullptr,0,&CapacityStopThread,nullptr,0,nullptr) : nullptr;
    kntwr_status snapshot={};
    bool restoring=false;
    for(const ULONGLONG end=GetTickCount64()+3000;stopThread && GetTickCount64()<end;Sleep(2))
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_RESTORING) { restoring=true; break; }
    Check(restoring && WaitForSingleObject(stopThread,500)==WAIT_TIMEOUT &&
          *reinterpret_cast<uint8_t*>(At(0x6392C0))==0xE9 && *At(0x660A1D)==0xFFFFFFFFu &&
          *reinterpret_cast<uint8_t*>(At(0x12522A0))==0xE9 &&
          *reinterpret_cast<uint8_t*>(At(0x1251E67))==0x8B,
          "Stop preserves query entries, entity/visual schemas and provider while the external callback is held");
    SetEvent(capacityQueryRelease);
    const bool queryJoined=queryThread && WaitForSingleObject(queryThread,10000)==WAIT_OBJECT_0;
    const bool stopJoined=stopThread && WaitForSingleObject(stopThread,10000)==WAIT_OBJECT_0;
    Check(queryJoined && stopJoined && capacityRayHits==2 && capacityStopResult==0 &&
          ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
          *reinterpret_cast<uint8_t*>(At(0x6392C0))==0x55 && *At(0x660A1D)==0x10000 &&
          *reinterpret_cast<uint8_t*>(At(0x12522A0))==0xE9 && *reinterpret_cast<uint8_t*>(At(0x1252270))==0xE9 &&
          *reinterpret_cast<uint8_t*>(At(0x1251E67))==0x8B,
          "joined Stop restores entity/query state but keeps the process-lifetime visual schema resident");
    if(queryJoined) CloseHandle(queryThread);
    if(stopJoined) CloseHandle(stopThread);
    CloseHandle(capacityQueryEntered); CloseHandle(capacityQueryRelease);
    return failures ? 1 : 0;
}
struct VariantAppendRecord {
    U vtable, capacity, count;
    void* subobject;
};
struct VariantAppendVector {
    U unknown0, unknown1, count;
    VariantAppendRecord* records;
};
struct VariantAppendInvocation {
    void* entry;
    VariantAppendVector* vector;
    const void* source;
};
static HANDLE variantAppendEntered=nullptr,variantAppendRelease=nullptr;
static volatile LONG variantAppendReturns=0;

// The installed wrapper reaches this test callback through its real native
// B5E7D0 original. ECX and the single stack argument therefore retain the
// native append ABI; no production depth hook or synthetic counter is exposed.
static void __fastcall VariantBlockingAppend(void*,void*,const void*) {
    SetEvent(variantAppendEntered);
    WaitForSingleObject(variantAppendRelease,10000);
    InterlockedIncrement(&variantAppendReturns);
}
__declspec(naked) static void __cdecl InvokeVariantAppendFirst(void*,void*,const void*,U) {
    __asm {
        sub esp,0x44
        mov eax,[esp+0x48]
        mov ecx,[esp+0x4c]
        mov edx,[esp+0x50]
        mov [esp],edx
        mov edx,0xdeadbeef
        mov [esp+0x24],edx
        mov edx,[esp+0x54]
        mov [esp+0x28],edx
        call eax
        add esp,0x40
        ret
    }
}
static DWORD WINAPI VariantAppendThread(void* raw) {
    VariantAppendInvocation* invocation=static_cast<VariantAppendInvocation*>(raw);
    InvokeVariantAppendFirst(invocation->entry,invocation->vector,invocation->source,58);
    return 0;
}
static void* VariantAppendTarget(U va) {
    uint8_t* site=reinterpret_cast<uint8_t*>(At(va));
    if(site[0]!=0xE8) return nullptr;
    int32_t displacement=0;
    memcpy(&displacement,site+1,sizeof(displacement));
    return site+5+displacement;
}
static int CapacityAppendStopFixture(kntwr_stop_fn stop,volatile kntwr_status* state) {
    VariantAppendRecord record={},source={};
    VariantAppendVector vector{0,1,0,&record};
    VariantAppendInvocation invocation{VariantAppendTarget(0x1251E62),&vector,&source};
    variantAppendEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    variantAppendRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(invocation.entry && variantAppendEntered && variantAppendRelease,
          "resolve the installed ordinary append and create its native hold events");
    if(!invocation.entry || !variantAppendEntered || !variantAppendRelease) return 1;
    Check(RedirectImage(0xB5E7D0,reinterpret_cast<const void*>(&VariantBlockingAppend)),
          "redirect the actual append-original helper to the blocking native callback");
    variantAppendReturns=0;
    HANDLE appendThread=CreateThread(nullptr,0,&VariantAppendThread,&invocation,0,nullptr);
    const bool entered=appendThread && WaitForSingleObject(variantAppendEntered,3000)==WAIT_OBJECT_0;
    Check(entered && WaitForSingleObject(appendThread,0)==WAIT_TIMEOUT,
          "an actual installed ordinary append is held inside its original native callback");
    const U stopResult=entered ? stop(nullptr) : 1u;
    kntwr_status snapshot={};
    const uint8_t wideDedup[]={0x8B,0xC7,0x90};
    Check(stopResult!=0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
          snapshot.error==KNTWR_ERROR_CAPACITY && snapshot.error_detail==8 &&
          WaitForSingleObject(appendThread,0)==WAIT_TIMEOUT &&
          VariantAppendTarget(0x1251E62)==invocation.entry &&
          !memcmp(At(0x1251E9B),wideDedup,sizeof(wideDedup)) &&
          *reinterpret_cast<uint8_t*>(At(0x12522A0))==0xE9 &&
          *reinterpret_cast<uint8_t*>(At(0x1251E67))==0x66 &&
          *reinterpret_cast<uint8_t*>(At(0x1252270))==0x8B &&
          *reinterpret_cast<uint8_t*>(At(0x1251EE0))==0x0F,
          "ordinary Stop refuses an active append with error 8 and retains the ordinary hooks and stock large-only sites");
    SetEvent(variantAppendRelease);
    const bool joined=appendThread && WaitForSingleObject(appendThread,10000)==WAIT_OBJECT_0;
    Check(joined && variantAppendReturns==1 && VariantAppendTarget(0x1251E62)==invocation.entry &&
          !memcmp(At(0x1251E9B),wideDedup,sizeof(wideDedup)),
          "the held original callback returns through the retained append wrapper without deferred teardown");
    if(appendThread) CloseHandle(appendThread);
    CloseHandle(variantAppendEntered); CloseHandle(variantAppendRelease);
    return failures ? 1 : 0;
}

static U BootstrapLargeRender() {
    auto bootstrap=reinterpret_cast<kntwr_variant_bootstrap_fn>(GetProcAddress(runtimeModule,"kntwr_variant_bootstrap"));
    return bootstrap ? bootstrap(image) : UINT32_MAX;
}
static int CapacityJoinFixture(const char* mode,kntwr_site_callee_fn site,kntwr_stop_fn stop,
                               volatile kntwr_status* state);
static int CapacityLifecycleFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,
                                    volatile kntwr_status* state,kntwr_config config) {
    alignas(4) static uint8_t avoid[0x94], combat[0x94];
    config={KNTWR_ABI,sizeof(config),KNTWR_AI_ASYNC,0,A(image),10,0,0,0};
    const bool large=strcmp(mode,"--capacity-low-stop") && strcmp(mode,"--capacity-fatal") &&
                     strcmp(mode,"--capacity-append-stop");
    if(large) config.gameplay_flags=KNTWR_LARGE_BATTLE;
    const U initialSerial=large ? 0u : 65536u, guardBits=large ? 11u : 3u;
    auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    if(!siteCallee) return 1;
    root[0x2829c]=1;
    void* stock=TestCapacityAllocate(0x2004);
    Check(stock!=nullptr,"allocate a real stock model bitmap on its native owner heap");
    if(!stock) return 1;
    static_cast<U*>(stock)[0]=0x80000001u;
    static_cast<U*>(stock)[2048]=0x00000001u;
    Put(model,0xC4,A(stock)); Put(model,0xC8,A(combat)); Put(model,0xCC,A(avoid));
    Put(combat,0x90,A(stock)); Put(avoid,0x90,A(stock));
    Put(armyManager,0x1F0,initialSerial);
    Check(RedirectImage(0x10D3140,reinterpret_cast<const void*>(&TestCapacityAllocate)) &&
          RedirectImage(0x126E016,reinterpret_cast<const void*>(&TestCapacityFree)),
          "bind native sized allocation/free to their real owner heap");
    kntwr_status snapshot={};
    const U engineAddress=*At(0x14A418C);
    if(large) {
        *At(0x14A418C)=0;
        Check(BootstrapLargeRender()==0,"bootstrap the large renderer before publishing any battle world");
        if(failures) return 1;
    }
    if(!strcmp(mode,"--capacity-large-live-attach")) {
        *At(0x14A418C)=engineAddress;
        Check(start(&config)==0,"queue explicit large-mode admission against an already published world");
        bool refused=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(2))
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED) { refused=true; break; }
        Check(refused && snapshot.error==KNTWR_ERROR_CAPACITY &&
              *At(0x660A1D)==0x10000 && *At(0x1320E60)==0x5472C0+delta &&
              *reinterpret_cast<U*>(model+0xC4)==A(stock) && capacityAllocations==1 && !capacityFrees,
              "live-world large attach refuses before any schema/constructor/bitmap changes");
        stop(nullptr);
        TestCapacityFree(stock,0x2004);
        return failures ? 1 : 0;
    }
    Check(start(&config)==0,"start the collision/loco opt-out generation");
    if(large) {
        bool waiting=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(2))
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE) { waiting=true; break; }
        Check(waiting && snapshot.capacity_words[KNTWR_CAP_GUARD_ACTIVE_BITS]==8,
              "explicit large mode publishes its immutable schema before battle admission");
        *At(0x14A418C)=engineAddress;
    }
    Check(WaitActive(state,config.enabled_mask),"standard collision/loco opt-out generation activates");
    Check(*At(0x660A1D)==(large ? 0xFFFFFFFFu : 0x10000u),
          "preselected large schema changes the native NONE producer; normal numeric serialization stays stock");
    const U grown=*reinterpret_cast<U*>(model+0xC4);
    Check(grown && grown!=A(stock) && *reinterpret_cast<U*>(combat+0x90)==grown &&
          *reinterpret_cast<U*>(avoid+0x90)==grown &&
          HeapSize(GetProcessHeap(),0,reinterpret_cast<void*>(grown))>=0x8014 &&
          reinterpret_cast<U*>(grown)[0]==0x80000001u && reinterpret_cast<U*>(grown)[2048]==1 &&
          capacityAllocations==2 && capacityFrees==1,
          "activation adopts once before writes and preserves bits in every model bitmap owner");
    Check(ReadState(state,snapshot) && snapshot.capacity_words[KNTWR_CAP_NEXT_SERIAL_HIGH]==initialSerial &&
          snapshot.capacity_words[KNTWR_CAP_NEXT_SERIAL_LAST]==initialSerial &&
          snapshot.capacity_words[KNTWR_CAP_GUARD_ACTIVE_BITS]==guardBits &&
          snapshot.collision_words[28]==1 && snapshot.collision_words[31]==0x8004 &&
          !snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES],
          "low opt-out publishes next-serial domain and both guards without allocating a collision arena");
    using Stage=U(__fastcall*)(void*,void*);
    auto stage=reinterpret_cast<Stage>(static_cast<uintptr_t>(siteCallee(5)));
    Check(RedirectImage(0x57DC30,reinterpret_cast<const void*>(&TestCapacityNativeStage)),
          "install below-bound native stage behavior probe after source verification");
    Check(stage && stage(armyManager,nullptr)==0x12345678u && capacityNativeCalls==1,
          "low-prefix stage retains exact native behavior with either preselected schema");
    if(!strncmp(mode,"--capacity-join-",16)) return CapacityJoinFixture(mode,siteCallee,stop,state);
    if(!strcmp(mode,"--capacity-query-stop")) return CapacityQueryStopFixture(stop,state);
    if(!strcmp(mode,"--capacity-append-stop")) return CapacityAppendStopFixture(stop,state);
    if(!strcmp(mode,"--capacity-native-destroy"))
        return CapacityDestructionFixture(stop,state,false);
    if(!strcmp(mode,"--capacity-native-container-destroy"))
        return CapacityDestructionFixture(stop,state,true);
    if(!strcmp(mode,"--capacity-fatal")) {
        Put(armyManager,0x1F0,262177);
        stage(armyManager,nullptr);
        Check(false,"out-of-contract stage must not return or retry the native route");
        return 1;
    }
    const bool high=strcmp(mode,"--capacity-low-stop")!=0;
    if(high && strcmp(mode,"--capacity-large-prefix-stop")) Put(armyManager,0x1F0,65537);
    if(!strcmp(mode,"--capacity-transient-global")) *At(0x14A418C)=0;
    if(!strcmp(mode,"--capacity-lost-identity")) {
        Put(model,0,0); Put(model,0xB0,0); *At(0x14A418C)=0;
    }
    if(high) {
        Check(stop(nullptr)!=0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.error==KNTWR_ERROR_CAPACITY &&
              siteCallee(5)!=0x57DC30+delta &&
              *At(0x1320E60)!=0x5472C0+delta &&
              HeapSize(GetProcessHeap(),0,reinterpret_cast<void*>(grown))>=0x8014,
              "unsafe live detach, including transient global loss, retains hooks, bitmap and DLL lifetime");
    } else {
        const U stopResult=stop(nullptr);
        const bool haveState=ReadState(state,snapshot);
        Check(stopResult==0 && haveState && snapshot.phase==KNTWR_STOPPED &&
              siteCallee(5)==0x57DC30+delta &&
              *reinterpret_cast<uint8_t*>(At(0x12522A0))==0x0F &&
              *reinterpret_cast<uint8_t*>(At(0x1252270))==0x8B &&
              *reinterpret_cast<uint8_t*>(At(0x1251E67))==0x66,
              "ordinary below-bound Stop restores the stock visual schema despite a surviving enlarged bitmap");
        TestCapacityFree(reinterpret_cast<void*>(grown),0x2004);
        Check(capacityFrees==2,"native size-ignoring free safely releases the grown bitmap after low-domain stop");
    }
    return failures ? 1 : 0;
}
static bool InstallAllocatorTlsFixture() {
    auto base=reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS32*>(base+reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    const U rva=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    if(!rva) return false;
    auto tls=reinterpret_cast<IMAGE_TLS_DIRECTORY32*>(base+rva);
    *At(0x1841bb8)=*reinterpret_cast<const U*>(tls->AddressOfIndex);
    return true;
}
// Exercises the actual native 7C9350 / 4456D0 vector setup and 10E9DC0 allocator, through the published
// visual entry/item clones. Only world lookup, reset, item work, heap backing and Win32 lock adapters
// are fixtures; the runtime's provider, dispatch, native per-slot allocation and restoration are real.
constexpr U kArenaItems=256;
alignas(4) static uint8_t arenaContext[0x200], arenaRoot[0x4c], arenaSelf[0x140], arenaEntity[0x200];
static U arenaBuckets[3][KNTWR_ALLOCATOR_THREADS], arenaItems[kArenaItems][8], arenaRecords[kArenaItems][2];
static U arenaList[kArenaItems], arenaPose[8], arenaEntityMethods[8], arenaOwnerMethods[2], arenaOwner[1];
static unsigned char arenaStatus[kArenaItems];
static volatile LONG arenaSlotOwners[KNTWR_ALLOCATOR_THREADS], arenaSeen, arenaCalls, arenaProblems, arenaResets, arenaTails;
static HANDLE arenaOverlap, arenaTickDone;
static volatile LONG arenaHoldHelper;
static volatile LONG arenaArrivals, arenaArrived[KNTWR_ALLOCATOR_THREADS];
static U arenaParticipants=3;   // main + effective pool workers (set by VisualArenaFixture)
static U ArenaAddress(U i) { return i==0 ? A(arenaRoot) : A(arenaContext)+(i==1 ? 0x80 : 0x118); }
static void __fastcall TestArenaPrepare(U context) {
    auto bytes=reinterpret_cast<uint8_t*>(context);
    if(bytes[0x16c]) return;
    InterlockedIncrement(&arenaResets);
    for(U i=0;i<3;++i) {
        U* arena=reinterpret_cast<U*>(ArenaAddress(i));
        arena[1]=arena[0];
        if(arena[0]) *reinterpret_cast<U*>(arena[0]+0xf4244)=0;
    }
    bytes[0x16c]=1;
}
static U __fastcall TestAnimationOwner(U) { return A(arenaOwner); }
static U __fastcall TestRootArena(U) { return A(arenaRoot); }
static U __fastcall TestArenaVirtualZero(U) { return 0; }
static void* __cdecl TestArenaBacking(U bytes) { return HeapAlloc(GetProcessHeap(),0,bytes); }
static void __fastcall TestArenaEnter(U* guard,void*,CRITICAL_SECTION* lock) {
    *guard=A(lock); EnterCriticalSection(lock);
}
static void __fastcall TestArenaLeave(U* guard) { LeaveCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(*guard)); }
static void __fastcall TestArenaResize(U* vector,void*,U count) { vector[2]=count; vector[3]=A(arenaStatus); }
static void __cdecl TestArenaTail(void*,void*,void*) {
    InterlockedIncrement(&arenaTails);
    for(U i=0;i<3;++i) {
        const U arena=ArenaAddress(i);
        if(*reinterpret_cast<unsigned char*>(arena+0x1c) || *reinterpret_cast<U*>(arena+0x20) ||
           *reinterpret_cast<U*>(arena+0x2c)) InterlockedIncrement(&arenaProblems);
    }
}
static void __fastcall TestArenaPose(U context,void*,U item) {
    if(!reinterpret_cast<uint8_t*>(context)[0x16c]) InterlockedIncrement(&arenaProblems);
    TestArenaPrepare(context); // the real 7911E0 starts with this call on every item
    U allocation[3]={}, participant=0;
    for(U i=0;i<3;++i) {
        const U arena=ArenaAddress(i), provider=*reinterpret_cast<const U*>(arena+0x20);
        if(!provider || !*reinterpret_cast<const unsigned char*>(arena+0x1c)) { InterlockedIncrement(&arenaProblems); return; }
        const U methods=*reinterpret_cast<const U*>(provider);
        const U count=reinterpret_cast<U (__fastcall*)(U)>(*reinterpret_cast<const U*>(methods))(provider);
        const U slot=reinterpret_cast<U (__fastcall*)(U)>(*reinterpret_cast<const U*>(methods+4))(provider);
        if(count!=3 || slot>=count) { InterlockedIncrement(&arenaProblems); return; }
        participant=slot;
        const LONG tid=static_cast<LONG>(GetCurrentThreadId());
        const LONG previous=InterlockedCompareExchange(&arenaSlotOwners[slot],tid,0);
        if(previous && previous!=tid) InterlockedIncrement(&arenaProblems);
        InterlockedOr(&arenaSeen,1L<<slot);
        allocation[i]=reinterpret_cast<U (__fastcall*)(U,void*,U,U)>(At(0x10e9dc0))(arena,nullptr,64,4);
        if(!allocation[i]) { InterlockedIncrement(&arenaProblems); return; }
        for(U word=0;word<16;++word) reinterpret_cast<volatile U*>(allocation[i])[word]=item+i+word;
    }
    // A one-time rendezvous guarantees overlapping live outputs on all three participants.
    // Per-item Sleep(1) is unsuitable: Windows can round it to a full ~15.6 ms timer interval.
    if(!InterlockedCompareExchange(&arenaArrived[participant],1,0)) {
        if(InterlockedIncrement(&arenaArrivals)==static_cast<LONG>(arenaParticipants)) SetEvent(arenaOverlap);
        if(WaitForSingleObject(arenaOverlap,1000)!=WAIT_OBJECT_0) InterlockedIncrement(&arenaProblems);
        if(!participant && arenaTickDone && WaitForSingleObject(arenaTickDone,10000)!=WAIT_OBJECT_0)
            InterlockedIncrement(&arenaProblems);
        if(participant==1 && InterlockedExchange(&arenaHoldHelper,0)) Sleep(120);
    }
    SwitchToThread();
    for(U i=0;i<3;++i) for(U word=0;word<16;++word)
        if(reinterpret_cast<volatile U*>(allocation[i])[word]!=item+i+word) InterlockedIncrement(&arenaProblems);
    InterlockedIncrement(&arenaCalls);
}

struct StopCall { kntwr_stop_fn stop; U result; };
static DWORD WINAPI ConcurrentStop(void* value) {
    auto call=static_cast<StopCall*>(value);
    call->result=call->stop(nullptr);
    return 0;
}

// Independent copy of the census (analysis/native-agent-loop-structure.md 2.1): the 23 registry vtables whose slot +0x0C the brain
// profiling publishes, and the exact value each must hold before it is touched.
struct BrainSlot { U table, original; };
static const BrainSlot kBrain[KNTWR_BRAIN_SLOTS]={
    {0x1333714,0x66ce00},{0x13473d0,0x66ce00},{0x13475e4,0x66ce00},{0x13477f8,0x66ce00},{0x13479b4,0x66ce00},{0x1347b70,0x66ce00},
    {0x1347d2c,0x66ce00},{0x134841c,0x66ce00},{0x1347ee8,0x66ce00},{0x13480a4,0x66ce00},{0x1348260,0x66ce00},
    {0x132b7d8,0x6f50f0},
    {0x13394c0,0x6f4660},{0x13396e4,0x6f4660},{0x1339924,0x6f4660},{0x1339b64,0x6f4660},{0x1339da4,0x6f4660},{0x133af78,0x6f4660},
    {0x132ba04,0x602eb0},
    {0x132be3c,0x5fceb0},{0x132c0c8,0x5fceb0},{0x132c2f0,0x5fceb0},{0x132c528,0x5fceb0}};
static const U kBrainFamilyOriginal[5]={0x66ce00,0x6f50f0,0x6f4660,0x602eb0,0x5fceb0};
constexpr U kSlotConflict=6; // runtime Error::SlotConflict
static bool InRuntime(U address) {
    MEMORY_BASIC_INFORMATION m={};
    return VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(address)),&m,sizeof(m)) && m.AllocationBase==runtimeModule;
}
static bool AllBrainWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_BRAIN_WORDS;++i) if(s.brain_words[i]) return false;
    for(unsigned i=0;i<KNTWR_BRAIN_STATE_WORDS;++i) if(s.brain_state_words[i]) return false;
    return true;
}
static bool AllCollisionWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_COLLISION_WORDS;++i) if(s.collision_words[i]) return false;
    return true;
}
static bool AllTickSpinWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_TICK_SPIN_WORDS;++i) if(s.tick_spin_words[i]) return false;
    return true;
}
static bool AllPoolCensusWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_POOL_CENSUS_WORDS;++i) if(s.pool_census[i]) return false;
    return true;
}
static bool AllCollideWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_COLLIDE_WORDS;++i) if(s.collide_words[i]) return false;
    for(unsigned i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) if(s.collide_source_words[i]) return false;
    return true;
}
static bool GridCensusWithoutCalls(const kntwr_status& s, bool enabled) {
    const auto& c=s.grid_census;
    if(!enabled) {
        static const kntwr_grid_census_status zero={};
        return !memcmp(&c,&zero,sizeof(c));
    }
    if(c.version!=1u || !c.reader_count || c.reader_count>KNTWR_GRID_READERS ||
       !c.edge_count || c.edge_count>KNTWR_GRID_EDGES || c.routed_ticks || c.edge_dropped) return false;
    for(U i=0;i<c.reader_count;++i) {
        const auto& r=c.readers[i];
        if(r.va>=r.end || (i && r.va<=c.readers[i-1].va) ||
           r.route_calls || r.route_tick_calls || r.entry_calls || r.entry_tick_calls) return false;
        for(U j=0;j<KNTWR_GRID_PHASES;++j) if(r.calls_phase[j]) return false;
        for(U j=0;j<KNTWR_GRID_THREADS;++j) if(r.calls_thread[j]) return false;
        for(U j=0;j<KNTWR_GRID_SITES;++j) if(r.calls_site[j]) return false;
    }
    for(U i=0;i<c.edge_count;++i) {
        const auto& e=c.edges[i];
        if(e.reader>=c.reader_count || !e.site || !e.source_clone ||
           e.route>KNTWR_GRID_ROUTE_OTHER || e.route_calls || e.route_tick_calls) return false;
    }
    return true; // Sampler attempts/failures/occupancy may advance independently of exact calls.
}
// Work excludes loco 0,42..45, gate 0/4, service 0/1, grid 0/16/18 (version/generation/storage bytes) and parallel 0/1 metadata.
static bool AllLocoWorkWordsZero(const kntwr_status& s) {
    for(unsigned i=1;i<=41;++i) if(s.loco_words[i]) return false;
    for(unsigned i=1;i<KNTWR_LOCO_GATE_WORDS;++i) if(i!=4 && s.loco_gate_words[i]) return false;
    for(unsigned i=2;i<KNTWR_LOCO_SERVICE_WORDS;++i) if(s.loco_service_words[i]) return false;
    for(unsigned i=1;i<KNTWR_LOCO_GRID_WORDS;++i) if(i!=16 && i!=18 && s.loco_grid_words[i]) return false;
    for(unsigned i=2;i<KNTWR_LOCO_PARALLEL_WORDS;++i) if(s.loco_parallel_words[i]) return false;
    for(unsigned i=2;i<KNTWR_SWEEP_WORDS;++i) if(s.sweep_words[i]) return false;
    for(unsigned i=2;i<KNTWR_RESOLVE_WORDS;++i) if(s.resolve_words[i]) return false;
    for(unsigned i=2;i<KNTWR_ENV_WORDS;++i) if(i!=30 && s.env_words[i]) return false;
    for(unsigned i=0;i<KNTWR_ENV_TARGET_WORDS;++i) if(s.env_target_words[i]) return false;
    for(unsigned i=0;i<KNTWR_RESOLVE_FRAME_WORDS;++i) if(s.resolve_frame_words[i]) return false;
    for(unsigned i=2;i<KNTWR_LOCO_OWNED_WORDS;++i) if(s.loco_owned_words[i]) return false;
    for(unsigned i=2;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) if(s.loco_owned_detail_words[i]) return false;
    for(unsigned i=1;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) if(s.loco_owned_phase_words[i]) return false;
    for(unsigned i=7;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) if(s.loco_owned_load_words[i]) return false;
    for(unsigned i=3;i<KNTWR_LOCO_GRID_V2_WORDS;++i) if(s.loco_grid_v2_words[i]) return false; // builds..epoch are work; no stage has run
    return !s.loco_words[46] && !s.loco_words[47];
}
static bool AllLocoWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_LOCO_WORDS;++i) if(s.loco_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_GATE_WORDS;++i) if(s.loco_gate_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_SERVICE_WORDS;++i) if(s.loco_service_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_GRID_WORDS;++i) if(s.loco_grid_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_PARALLEL_WORDS;++i) if(s.loco_parallel_words[i]) return false;
    for(unsigned i=0;i<KNTWR_SWEEP_WORDS;++i) if(s.sweep_words[i]) return false;
    for(unsigned i=0;i<KNTWR_RESOLVE_WORDS;++i) if(s.resolve_words[i]) return false;
    for(unsigned i=0;i<KNTWR_ENV_WORDS;++i) if(s.env_words[i]) return false;
    for(unsigned i=0;i<KNTWR_ENV_TARGET_WORDS;++i) if(s.env_target_words[i]) return false;
    for(unsigned i=0;i<KNTWR_RESOLVE_FRAME_WORDS;++i) if(s.resolve_frame_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) if(s.loco_owned_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) if(s.loco_owned_detail_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) if(s.loco_owned_phase_words[i]) return false;
    for(U word:s.loco_tick_pass_words) if(word) return false;
    for(U word:s.loco_fusion_words) if(word) return false;
    for(U word:s.loco_repeat_words) if(word) return false;
    for(U word:s.loco_grid_reason_words) if(word) return false;
    for(U word:s.loco_grid_map_words) if(word) return false;
    for(U word:s.loco_tail_words) if(word) return false;
    for(U word:s.loco_stall_words) if(word) return false;
    for(U word:s.loco_clock_words) if(word) return false;
    for(U word:s.loco_worst_words) if(word) return false;
    for(U word:s.loco_steady_words) if(word) return false;
    for(U word:s.loco_ground_words) if(word) return false;
    for(U word:s.loco_motion_words) if(word) return false;
    for(U word:s.loco_stream_words) if(word) return false;
    for(unsigned i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) if(s.loco_owned_load_words[i]) return false;
    for(unsigned i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) if(s.loco_grid_v2_words[i]) return false;
    return true;
}
// Quiet disables per-service QPC timing even with clone execution; version stays 1 while LOCO is active.
static bool LocoServiceMetadata(const kntwr_status& s, bool clone, bool quiet=false) {
    return s.loco_service_words[0]==1u && s.loco_service_words[1]==((clone && !quiet) ? 1u : 0u);
}
// Stage C grid v2 metadata: version 2 and enabled/verify mirror the effective flags while LOCO is active; every later word is work.
static bool LocoGridV2Metadata(const kntwr_status& s, bool grid, bool verify) {
    return s.loco_grid_v2_words[0]==2u && s.loco_grid_v2_words[1]==(grid ? 1u : 0u) && s.loco_grid_v2_words[2]==(verify ? 1u : 0u);
}
// Detail tail: version 1, quiet_enabled mirrors --loco-quiet, every other word is work. Quiet requires owned services.
static bool LocoOwnedMetadata(const kntwr_status& s, bool parallel, bool owned=false, bool quiet=false, bool grid=false) {
    if (!grid)
        for(unsigned i=1;i<KNTWR_LOCO_GRID_WORDS;++i) if(s.loco_grid_words[i]) return false;
    return s.loco_grid_words[0]==1u && s.loco_grid_words[16]==(grid ? s.loco_words[43] : 0u) &&
           s.loco_owned_phase_words[0]==(owned ? 1u : 0u) &&
           s.loco_owned_load_words[0]==(owned ? 1u : 0u) && s.loco_owned_load_words[1]==(owned ? 1u : 0u) &&
           s.loco_parallel_words[0]==1u && s.loco_parallel_words[1]==(parallel ? 1u : 0u) &&
           s.loco_owned_words[0]==1u && s.loco_owned_words[1]==(owned ? 1u : 0u) &&
           s.loco_owned_detail_words[0]==1u && s.loco_owned_detail_words[1]==(quiet ? 1u : 0u) && (!quiet || owned);
}
static bool LocoPortMetadata(const kntwr_status& s, bool ports) {
    const U enabled=ports ? 1u : 0u;
    return s.sweep_words[0]==(ports ? 2u : 0u) && s.sweep_words[1]==enabled &&
           s.sweep_words[2]==0 &&
           s.resolve_words[0]==enabled && s.resolve_words[1]==enabled &&
           s.env_words[0]==enabled && s.env_words[1]==enabled &&
           s.env_words[30]==(ports ? s.loco_words[43] : 0u);
}
static bool AllCollideLodWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_COLLIDE_LOD_WORDS;++i) if(s.collide_lod_words[i]) return false;
    return true;
}
// No dispatch means every BRAIN2 v2 work/attribution/census word stays zero.
static bool AllBrain2WordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<KNTWR_BRAIN2_WORDS;++i) if(s.brain2_words[i]) return false;
    for(unsigned i=0;i<32;++i) if(s.brain2_reason_words[i]) return false;
    for(unsigned i=0;i<80;++i) if(s.brain2_gate_words[i]) return false;
    for(unsigned i=0;i<KNTWR_BRAIN2_CENSUS_WORDS;++i) if(s.brain2_census_words[i]) return false;
    for(unsigned i=0;i<KNTWR_BRAIN_UNIT_WORDS;++i) if(s.brain_unit_words[i]) return false;
    for(unsigned i=0;i<KNTWR_COLLIDE_CONTACT_WORDS;++i) if(s.collide_contact_words[i]) return false;
    return true;
}

// KNTWR_VISUAL: the runtime publishes the host thunk into the single read-only .rdata word holding the relocated original 0x779E60.
// The test finds that slot by an independent scan of the mapped real image and never takes its address from the runtime.
constexpr U kVisualOriginalVa=0x779e60;
constexpr U kVisualScanError=13; // runtime Error::VisualSlotScan; error_detail = hit count
static bool RdataWords(U*& begin,U*& end) {
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS32*>(image+reinterpret_cast<IMAGE_DOS_HEADER*>(image)->e_lfanew);
    auto sections=IMAGE_FIRST_SECTION(nt);
    for(unsigned i=0;i<nt->FileHeader.NumberOfSections;++i) {
        if(strncmp(reinterpret_cast<const char*>(sections[i].Name),".rdata",8)) continue;
        begin=reinterpret_cast<U*>(image+sections[i].VirtualAddress);
        end=begin+sections[i].Misc.VirtualSize/4;
        return true;
    }
    return false;
}
static unsigned VisualHits(U** first) {
    U *begin=nullptr,*end=nullptr;
    if(first) *first=nullptr;
    if(!RdataWords(begin,end)) return 0;
    unsigned hits=0;
    for(U* p=begin;p<end;++p) if(*p==kVisualOriginalVa+delta) { if(!hits && first) *first=p; ++hits; }
    return hits;
}
// Every visual word except word 13 (live slot metadata, not a work counter) is zero.
static bool AllVisualWorkWordsZero(const kntwr_status& s) {
    for(unsigned i=0;i<32;++i) if(i!=13 && s.visual_words[i]) return false;
    return true;
}

// Terminal scenarios run in child processes (each leaves the runtime FAILED for the life of its process): the slot scan finding zero
// or several original-value words refuses activation with runtime error 13 (detail = hit count) without touching any slot, and a
// foreign value in the published slot makes stop refuse restoration (error 6) without overwriting the foreign value.
static int VisualFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const bool zero=!strcmp(mode,"--visual-scan-zero"), multiple=!strcmp(mode,"--visual-scan-multiple"), stopConflict=!strcmp(mode,"--visual-stop-conflict");
    if(!zero && !multiple && !stopConflict) { fprintf(stderr,"unknown child mode %s\n",mode); return 2; }
    const U original=kVisualOriginalVa+delta, foreign=A(reinterpret_cast<void*>(&ForeignWorker));
    U* slot=nullptr; U* extra=nullptr;
    Check(VisualHits(&slot)==1 && slot && *slot==original && ReadOnly(slot),"visual fixture: exactly one pristine read-only slot");
    if(!slot) return 1;
    config.enabled_mask=KNTWR_VISUAL; config.main_thread_id=0; config.workers=0;
    if(zero) {
        Check(Replace(slot,foreign) && VisualHits(nullptr)==0,"scan fixture: no word holds the original");
    }
    if(multiple) {
        U *begin=nullptr,*end=nullptr;
        Check(RdataWords(begin,end),".rdata section found");
        for(U* p=begin;p && p<end;++p) if(!*p) { extra=p; break; }
        Check(extra && Replace(extra,original) && VisualHits(nullptr)==2,"scan fixture: a second word holds the original");
    }
    Check(start(&config)==0,"visual start accepted");
    kntwr_status snapshot={};
    if(stopConflict) {
        Check(WaitActive(state,KNTWR_VISUAL),"visual became active for the stop conflict");
        Check(*slot!=original && ReadOnly(slot) && Replace(slot,foreign),"foreign value replaces the published visual slot");
        Check(stop(nullptr)!=0,"stop reports refused visual restoration");
        Check(*slot==foreign && ReadOnly(slot),"stop does not overwrite the foreign visual value");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED && snapshot.error==kSlotConflict,"foreign-value stop refusal is runtime error 6");
        Check(start(&config)!=0,"failed restoration prevents restart");
        Replace(slot,original);
    } else {
        bool failed=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED) { failed=true; break; }
        Check(failed,"visual slot scan refusal published");
        Check(failed && snapshot.error==kVisualScanError && snapshot.error_detail==(zero ? 0u : 2u) && !snapshot.active_mask,"scan refusal is error 13 with the hit count as detail");
        Check(failed && AllVisualWorkWordsZero(snapshot),"no visual work counter after a refused scan");
        if(zero) Check(*slot==foreign && ReadOnly(slot),"zero-hit scan touched no slot");
        else Check(*slot==original && ReadOnly(slot) && *extra==original && ReadOnly(extra),"multiple-hit scan published no hook into either word");
        Check(start(&config)!=0,"refused scan prevents restart");
        Check(stop(nullptr)==0,"stop after a refused scan is clean");
        Replace(slot,original);
        if(extra) Replace(extra,0);
    }
    printf("native host lifecycle (visual %s): checks=%u failures=%u\n",mode+2,checks,failures);
    return failures ? 1 : 0;
}

// Terminal scenario run in a child process (a refused install leaves the runtime FAILED for the life of its process): the last of the
// 23 slots holds a foreign hook before start, so the install must be refused, every slot published before it rolled back, and the
// foreign hook never overwritten.
static int InstallConflict(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    U* cells[KNTWR_BRAIN_SLOTS];
    for(unsigned i=0;i<KNTWR_BRAIN_SLOTS;++i) cells[i]=At(kBrain[i].table+0x0c);
    const unsigned bad=KNTWR_BRAIN_SLOTS-1;
    const U foreign=A(reinterpret_cast<void*>(&ForeignWorker));
    U* task=At(0x132e954); U* walk=At(0x133e2dc);
    Check(*cells[bad]==kBrain[bad].original+delta && ReadOnly(cells[bad]) && Replace(cells[bad],foreign),"foreign hook installed in the last brain slot");
    config.enabled_mask=KNTWR_PROFILE|KNTWR_BRAIN; config.main_thread_id=GetCurrentThreadId();
    Check(start(&config)==0,"brain start accepted for the foreign-slot scenario");
    kntwr_status snapshot={};
    bool failed=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED) { failed=true; break; }
    Check(failed,"a brain slot that does not hold the expected original is refused");
    Check(failed && snapshot.error==kSlotConflict && snapshot.error_detail==A(cells[bad]) && !snapshot.active_mask,"slot conflict names the foreign slot");
    bool rolledBack=true;
    for(unsigned i=0;i<bad;++i) rolledBack=rolledBack && *cells[i]==kBrain[i].original+delta && ReadOnly(cells[i]);
    Check(rolledBack,"every brain slot published before the refusal was restored read-only");
    Check(*cells[bad]==foreign && ReadOnly(cells[bad]),"the foreign hook was not overwritten");
    Check(*task==0x5cc390+delta && ReadOnly(task) && *walk==0x702bb0+delta && ReadOnly(walk),"task and planner slots rolled back");
    Check(failed && AllBrainWordsZero(snapshot),"no brain counter without work");
    Check(failed && AllCollisionWordsZero(snapshot),"no collision counter without work");
    Check(start(&config)!=0,"failed install prevents restart");
    Check(stop(nullptr)==0,"stop after a refused install is clean");
    Replace(cells[bad],kBrain[bad].original+delta);
    printf("native host lifecycle (brain install conflict): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}
static int AllocatorFailureFixture(bool ai,U faultMode,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    Put(model,0xB0,A(armyManager));
    root[0x2829c]=ai ? 1 : 0;
    config.enabled_mask=KNTWR_VISUAL|(ai ? KNTWR_AI_ASYNC : 0);
    config.workers=2;
    U* visual=nullptr;
    Check(VisualHits(&visual)==1 && visual,"allocator refusal fixture finds the visual slot");
    if(!visual) return 1;
    const U original=*visual;
    InterlockedExchange(&allocatorProbeFault,static_cast<LONG>(faultMode));
    Check(start(&config)==0,"allocator refusal start accepted for asynchronous admission");
    kntwr_status snapshot={};
    bool failed=false;
    const ULONGLONG deadline=GetTickCount64()+3000;
    do {
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED) { failed=true; break; }
        Sleep(1);
    } while(GetTickCount64()<deadline);
    const U row=ai ? KNTWR_ALLOCATOR_THREADS-1 : 0;
    const U result=faultMode==1 ? 0x103u : 0x105u;
    Check(failed && snapshot.error==KNTWR_ERROR_ALLOCATOR && snapshot.error_detail==((row<<16)|result),
          "allocator SEH has a distinct admission error and worker index");
    Check(!snapshot.active_mask && *visual==original && ReadOnly(visual),"failed admission publishes no visual hook");
    Check(snapshot.allocator_words[row*KNTWR_ALLOCATOR_ROW_WORDS]==result &&
          snapshot.allocator_words[row*KNTWR_ALLOCATOR_ROW_WORDS+4]==EXCEPTION_ACCESS_VIOLATION,
          "allocator stage and exception survive failed startup unwind");
    if(!ai && EffectiveWorkers(config.workers)>=2) Check(snapshot.allocator_words[KNTWR_ALLOCATOR_ROW_WORDS]==result,"every created pool worker reports its failed probe");
    Check(!snapshot.crash_words[0],"caught admission fault is not reported as a gameplay crash");
    Check(stop(nullptr)==0,"failed allocator admission joins its workers");
    printf("native host lifecycle (allocator %s refusal): checks=%u failures=%u\n",ai ? "AI" : "pool",checks,failures);
    return failures ? 1 : 0;
}
alignas(8) static volatile LONG64 virtualAvailOverride;
static volatile LONG virtualMemoryCalls, virtualLowAfter, virtualHoleCapBytes;
static SIZE_T WINAPI TestVirtualQuery(LPCVOID address,PMEMORY_BASIC_INFORMATION buffer,SIZE_T length) {
    const SIZE_T got=VirtualQuery(address,buffer,length);
    const U cap=static_cast<U>(InterlockedCompareExchange(&virtualHoleCapBytes,0,0));
    if(got==sizeof(MEMORY_BASIC_INFORMATION) && buffer->State==MEM_FREE && cap && buffer->RegionSize>cap)
        buffer->RegionSize=cap; // WalkUserVirtualAddressSpace advances by capped RegionSize, revisiting the tail in <=cap chunks and terminating normally.
    return got;
}
static BOOL WINAPI TestMemoryStatus(LPMEMORYSTATUSEX memory) {
    if(!GlobalMemoryStatusEx(memory)) return FALSE;
    const LONG call=InterlockedIncrement(&virtualMemoryCalls);
    const LONG lowAfter=InterlockedCompareExchange(&virtualLowAfter,0,0);
    memory->ullAvailVirtual=lowAfter && call>=lowAfter ? 255ull<<20 :
        static_cast<ULONGLONG>(InterlockedCompareExchange64(&virtualAvailOverride,0,0));
    return TRUE;
}
static ULONGLONG MemoryValue(const kntwr_status& state,U at) {
    return state.memory_words[at] | (static_cast<ULONGLONG>(state.memory_words[at+1])<<32);
}
static int VirtualBudgetFixture(bool post,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    U* import=ModuleImport(runtimeModule,"GlobalMemoryStatusEx");
    Check(import!=nullptr,"runtime exposes actual GlobalMemoryStatusEx admission seam");
    if(!import) return 1;
    const U original=*import;
    Check(Replace(import,A(reinterpret_cast<void*>(&TestMemoryStatus))),"install bounded-VA memory query fixture");
    InterlockedExchange64(&virtualAvailOverride,2ll<<30);
    InterlockedExchange(&virtualMemoryCalls,0); InterlockedExchange(&virtualLowAfter,0);
    root[0x2829c]=1; config.enabled_mask=KNTWR_BATCH64; config.workers=0;
    Check(start(&config)==0 && WaitActive(state,KNTWR_BATCH64),"ample VA admits the original workload");
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot) && MemoryValue(snapshot,KNTWR_MEM_ACTIVATION_AVAIL_LO)==2ull<<30 &&
          MemoryValue(snapshot,KNTWR_MEM_POST_ALLOC_AVAIL_LO)==2ull<<30,"activation and post-reservation VA are measured separately");
    InterlockedExchange64(&virtualAvailOverride,3ll<<29);
    bool sampled=false;
    for(const ULONGLONG end=GetTickCount64()+2500;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && MemoryValue(snapshot,KNTWR_MEM_MIN_AVAIL_LO)==3ull<<29) { sampled=true; break; }
    Check(sampled && snapshot.memory_words[KNTWR_MEM_SAMPLES]>=4,"periodic memory sampling records a decreasing available-VA minimum");
    Check(stop(nullptr)==0,"periodic memory fixture stops");
    // Admission failure is terminal for this DLL lifetime. Each refusal mode
    // runs in its own child rather than restarting a Failed runtime.
    if(!failures) {
        InterlockedExchange64(&virtualAvailOverride,post ? 2ll<<30 : 255ll<<20);
        InterlockedExchange(&virtualMemoryCalls,0);
        // Activation floor, thread reserve, collision reserve, and movement
        // reserve pass; pressure arrives at the final pre-publication check.
        InterlockedExchange(&virtualLowAfter,post ? 5 : 0);
        config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE; config.workers=2;
        config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID_VERIFY;
        BindLocoScene(true);
        Check(start(&config)==0,"low-VA admission is monitored asynchronously");
        bool failed=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
            if(ReadState(state,snapshot)) {
                PumpActivation(snapshot);
                if(snapshot.phase==KNTWR_FAILED) { failed=true; break; }
            }
        Check(failed && snapshot.error==KNTWR_ERROR_VA_BUDGET && !snapshot.active_mask &&
              snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS]==1 &&
              snapshot.memory_words[KNTWR_MEM_LATCH_REASON]==KNTWR_LATCH_REASON_TOTAL,"low VA refuses activation without enabling a feature epoch");
        Check(MemoryValue(snapshot,post ? KNTWR_MEM_POST_ALLOC_AVAIL_LO : KNTWR_MEM_ACTIVATION_AVAIL_LO)==255ull<<20,
              "the failing available-VA sample is retained exactly");
        Check((snapshot.memory_words[KNTWR_MEM_LOCO_BYTES]>0)==(post!=0) &&
              (snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES]>0)==(post!=0),
              "post-allocation refusal records owned bytes; early refusal reserves no workload arenas");
        U* task=At(0x132e954);
        Check(*task==0x5cc390+delta && ReadOnly(task),"VA refusal restores the task slot and native fallback");
        Check(stop(nullptr)==0 && activationBoundary(model)==0,"VA refusal drains contexts and stops cleanly");
    }
    Check(Replace(import,original),"restore real memory query import");
    printf("native host lifecycle (VA budget %s): checks=%u failures=%u\n",post ? "post-allocation" : "early",checks,failures);
    return failures ? 1 : 0;
}
static int PeriodicBudgetFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    U* import=ModuleImport(runtimeModule,"GlobalMemoryStatusEx");
    Check(import!=nullptr,"runtime exposes periodic available-VA seam");
    if(!import) return 1;
    const U original=*import, owned=KNTWR_LOCO|KNTWR_COLLIDE;
    Check(Replace(import,A(reinterpret_cast<void*>(&TestMemoryStatus))),"install periodic VA pressure fixture");
    InterlockedExchange64(&virtualAvailOverride,2ll<<30);
    InterlockedExchange(&virtualMemoryCalls,0); InterlockedExchange(&virtualLowAfter,0);
    root[0x2829c]=1; BindLocoScene(true);
    config.enabled_mask=KNTWR_BATCH64|owned; config.workers=2;
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID_VERIFY;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"periodic pressure starts real owned modules plus an unrelated feature");
    kntwr_status before={}, snapshot={};
    Check(ReadState(state,before),"capture allocated owned storage before pressure");
    U breakdown=0;
    for(U i=KNTWR_MEM_LOCO_MOVEMENT_BYTES;i<=KNTWR_MEM_LOCO_ENV_SCRATCH_BYTES;++i) breakdown+=before.memory_words[i];
    Check(before.memory_words[KNTWR_MEM_LOCO_BYTES]>0 && before.memory_words[KNTWR_MEM_COLLIDE_BYTES]>0 &&
          breakdown==before.memory_words[KNTWR_MEM_LOCO_BYTES],"LOCO categories exactly reconcile with actual reserved storage");
    Check(before.memory_words[KNTWR_MEM_NATIVE_GRID_SHIFT]==5 &&
          before.memory_words[KNTWR_MEM_NATIVE_GRID_MAXIMUM]==31 &&
          before.memory_words[KNTWR_MEM_NATIVE_GRID_DIMENSION]==32 &&
          before.memory_words[KNTWR_MEM_CELL_CAPACITY]==1024,"grid capacity and dimensions come from the captured native header");
    U catalogBytes=0;
    for(U i=KNTWR_MEM_LOCO_CATALOG_RING_BYTES;i<=KNTWR_MEM_LOCO_CATALOG_POLYGON_BYTES;++i) catalogBytes+=before.memory_words[i];
    Check(catalogBytes==before.memory_words[KNTWR_MEM_LOCO_CATALOG_BYTES],"catalog backing categories reconcile with its retained allocation");
    // A single low sample is filtered by the 2-sample jitter guard when VA recovers before the next sample;
    // 2 consecutive samples latch and retire.
    const U preDipSamples=before.memory_words[KNTWR_MEM_SAMPLES];
    InterlockedExchange64(&virtualAvailOverride,255ll<<20);
    bool oneDip=false;
    for(const ULONGLONG end=GetTickCount64()+2000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.memory_words[KNTWR_MEM_SAMPLES]>preDipSamples) { oneDip=true; break; }
    InterlockedExchange64(&virtualAvailOverride,2ll<<30);
    Check(oneDip && !snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK] && !snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS] &&
          !snapshot.memory_words[KNTWR_MEM_LATCH_REASON] && snapshot.active_mask==(KNTWR_BATCH64|owned),
          "single periodic low-VA sample does not trip the 2-sample latch");
    const U postRecoverySamples=snapshot.memory_words[KNTWR_MEM_SAMPLES];
    bool recoveredOnce=false;
    for(const ULONGLONG end=GetTickCount64()+2000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.memory_words[KNTWR_MEM_SAMPLES]>postRecoverySamples) { recoveredOnce=true; break; }
    Check(recoveredOnce && !snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK],"recovery resets the breach streak before sustained pressure");
    InterlockedExchange64(&virtualAvailOverride,255ll<<20);
    bool retired=false;
    for(const ULONGLONG end=GetTickCount64()+4000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.memory_words[KNTWR_MEM_BUDGET_RELEASES]==1) { retired=true; break; }
    Check(retired && snapshot.phase==KNTWR_ACTIVE && snapshot.active_mask==KNTWR_BATCH64 && !snapshot.error,
          "periodic low VA disables only owned stages without failing unrelated features");
    Check(snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS]==1 &&
          snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK]==owned &&
          !snapshot.memory_words[KNTWR_MEM_BUDGET_RELEASE_PENDING] &&
          snapshot.memory_words[KNTWR_MEM_LATCH_REASON]==KNTWR_LATCH_REASON_TOTAL &&
          snapshot.memory_words[KNTWR_MEM_MIN_LARGEST_HOLE]>=KNTWR_MEMORY_MIN_LARGEST_HOLE &&
          MemoryValue(snapshot,KNTWR_MEM_MIN_AVAIL_LO)==255ull<<20,"pressure latches one exact budget refusal and completes quiescent retirement");
    Check(!snapshot.memory_words[KNTWR_MEM_LOCO_BYTES] &&
          snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES]==before.memory_words[KNTWR_MEM_COLLIDE_BYTES] &&
          snapshot.memory_words[KNTWR_MEM_RELEASED_LOCO_BYTES]==before.memory_words[KNTWR_MEM_LOCO_BYTES] &&
          !snapshot.memory_words[KNTWR_MEM_RELEASED_COLLIDE_BYTES],
          "retirement releases LOCO but retains exact collision audit storage for safe fallback");
    for(U i=KNTWR_MEM_LOCO_MOVEMENT_BYTES;i<=KNTWR_MEM_LOCO_TREE_ENTRIES;++i)
        Check(snapshot.memory_words[i]==before.memory_words[i],"retirement retains allocation attribution");
    for(U i=KNTWR_MEM_NATIVE_GRID_SHIFT;i<=KNTWR_MEM_LOCO_CATALOG_POLYGON_POINTS;++i)
        Check(snapshot.memory_words[i]==before.memory_words[i],"retirement retains header and distinct catalog geometry attribution");
    Check(*At(0x1345374)!=0x78bac0+delta && ReadOnly(At(0x1345374)),"unrelated batch hook survives owned retirement");
    const U samples=snapshot.memory_words[KNTWR_MEM_SAMPLES];
    InterlockedExchange64(&virtualAvailOverride,2ll<<30);
    bool recovered=false;
    for(const ULONGLONG end=GetTickCount64()+2500;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.memory_words[KNTWR_MEM_SAMPLES]>samples) { recovered=true; break; }
    Check(recovered && snapshot.active_mask==KNTWR_BATCH64 &&
          snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS]==1 && snapshot.memory_words[KNTWR_MEM_BUDGET_RELEASES]==1 &&
          !snapshot.memory_words[KNTWR_MEM_LOCO_BYTES] &&
          snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES]==before.memory_words[KNTWR_MEM_COLLIDE_BYTES],
          "restored VA does not re-enable owned stages or release the retained native-audit safety arena");
    Check(snapshot.loco_owned_load_words[0]==1,"retired owned activation counters survive later monitoring samples");
    Put(model,0,0); // Identity loss, not a scheduler-mode change, ends the battle.
    bool waiting=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE) { waiting=true; break; }
    Check(waiting,"budget fallback can leave the current battle normally");
    Put(model,0,A(root));
    Check(WaitActive(state,KNTWR_BATCH64) && ReadState(state,snapshot) &&
          snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK]==owned &&
          !snapshot.memory_words[KNTWR_MEM_LOCO_BYTES] && !snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES],
          "a new battle generation preserves the sticky native fallback");
    Check(stop(nullptr)==0,"periodic fallback stops cleanly");
    Put(locoGrid,0x14,15); // valid 16-by-16 coordinates with native row stride 32
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask) && ReadState(state,snapshot) &&
          !snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK] && !snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS] &&
          !snapshot.memory_words[KNTWR_MEM_LATCH_REASON] &&
          snapshot.memory_words[KNTWR_MEM_LOCO_BYTES]>0 && snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES]>0,
          "explicit runtime restart clears the latch and admits owned stages again");
    Check(snapshot.memory_words[KNTWR_MEM_NATIVE_GRID_SHIFT]==5 &&
          snapshot.memory_words[KNTWR_MEM_NATIVE_GRID_MAXIMUM]==15 &&
          snapshot.memory_words[KNTWR_MEM_NATIVE_GRID_DIMENSION]==16 &&
          snapshot.memory_words[KNTWR_MEM_CELL_CAPACITY]==496,"header sizing preserves native row-stride padding without a fixed million-cell reserve");
    Check(stop(nullptr)==0,"restarted periodic fixture stops cleanly");
    // Verify va_watch_flags floor/hole encoding validation and custom thresholds (e.g. 512 MiB total floor, 256 MiB hole floor).
    config.va_watch_flags=(1u<<KNTWR_VA_FLOOR_SHIFT);
    Check(start(&config)!=0,"va_floor_mib encoding 1 (32 MiB < 64 MiB min) is refused");
    config.va_watch_flags=(18u<<KNTWR_VA_FLOOR_SHIFT);
    Check(start(&config)!=0,"va_floor_mib encoding 18 (>17 max) is refused");
    config.va_watch_flags=(17u<<KNTWR_VA_HOLE_SHIFT);
    Check(start(&config)!=0,"va_hole_mib encoding 17 (>512 MiB max) is refused");
    config.va_watch_flags=(17u<<KNTWR_VA_FLOOR_SHIFT)|(8u<<KNTWR_VA_HOLE_SHIFT); // 1024 MiB total floor, 256 MiB hole floor
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask) && ReadState(state,snapshot) &&
          snapshot.memory_words[KNTWR_MEM_FLOOR_BYTES]==(1024u<<20) &&
          snapshot.memory_words[KNTWR_MEM_HOLE_FLOOR_BYTES]==(256u<<20),
          "custom va_floor_mib=1024 and va_hole_mib=256 decode into floor_bytes and hole_floor_bytes");
    // Test hole-only periodic latch (latch_reason == KNTWR_LATCH_REASON_HOLE) while total avail (2 GiB) stays above floor (1024 MiB).
    U* vqImport=ModuleImport(runtimeModule,"VirtualQuery");
    Check(vqImport!=nullptr,"runtime exposes VirtualQuery seam for hole-floor test");
    if(vqImport) {
        const U vqOriginal=*vqImport;
        InterlockedExchange(&virtualHoleCapBytes,0);
        Check(Replace(vqImport,A(reinterpret_cast<void*>(&TestVirtualQuery))),"install VirtualQuery hole cap fixture");
        InterlockedExchange(&virtualHoleCapBytes,255<<20); // cap largest free hole to 255 MiB (< 256 MiB hole floor)
        bool holeRetired=false;
        for(const ULONGLONG end=GetTickCount64()+4000;GetTickCount64()<end;Sleep(5))
            if(ReadState(state,snapshot) && snapshot.memory_words[KNTWR_MEM_BUDGET_RELEASES]==1) { holeRetired=true; break; }
        Check(holeRetired && snapshot.active_mask==KNTWR_BATCH64 &&
              snapshot.memory_words[KNTWR_MEM_BUDGET_DISABLED_MASK]==owned &&
              snapshot.memory_words[KNTWR_MEM_LATCH_REASON]==KNTWR_LATCH_REASON_HOLE &&
              snapshot.memory_words[KNTWR_MEM_MIN_LARGEST_HOLE]==(255u<<20),
              "2 consecutive low-hole samples latch KNTWR_LATCH_REASON_HOLE and retire owned arenas while total VA is ample");
        InterlockedExchange(&virtualHoleCapBytes,0);
        Check(Replace(vqImport,vqOriginal),"restore real VirtualQuery import");
    }
    Check(stop(nullptr)==0,"custom floor fixture stops cleanly");
    config.va_watch_flags=0;
    Check(Replace(import,original),"restore real memory query after periodic pressure");
    {
        // Measure 32-bit VirtualQuery user-space walk cost across ~1000+ regions (mapped Napoleon.exe + allocations).
        void* extra[500]={};
        for(unsigned i=0;i<500;++i) extra[i]=VirtualAlloc(nullptr,131072,MEM_RESERVE,PAGE_NOACCESS);
        for(unsigned i=0;i<500;++i) if(extra[i]) { VirtualFree(extra[i],0,MEM_RELEASE); extra[i]=VirtualAlloc(extra[i],65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE); }
        LARGE_INTEGER freq,t0,t1; QueryPerformanceFrequency(&freq);
        U totalRegions=0, freeRegions=0;
        LONGLONG sumTicks=0, maxTicks=0;
        for(unsigned rep=0;rep<50;++rep) {
            QueryPerformanceCounter(&t0);
            MEMORY_BASIC_INFORMATION mbi;
            U regs=0, frees=0;
            for(U addr=0;VirtualQuery(reinterpret_cast<const void*>(addr),&mbi,sizeof(mbi))==sizeof(mbi);) {
                ++regs; if(mbi.State==MEM_FREE) ++frees;
                const ULONGLONG next=static_cast<ULONGLONG>(addr)+mbi.RegionSize;
                if(next>0xFFFFFFFFull) break;
                addr=static_cast<U>(next);
            }
            QueryPerformanceCounter(&t1);
            const LONGLONG dt=t1.QuadPart-t0.QuadPart;
            sumTicks+=dt; if(dt>maxTicks) maxTicks=dt;
            totalRegions=regs; freeRegions=frees;
        }
        for(unsigned i=0;i<500;++i) if(extra[i]) VirtualFree(extra[i],0,MEM_RELEASE);
        const double meanMs=(static_cast<double>(sumTicks)/50.0)*1000.0/static_cast<double>(freq.QuadPart);
        const double maxMs=static_cast<double>(maxTicks)*1000.0/static_cast<double>(freq.QuadPart);
        printf("native host lifecycle (periodic VA retirement): checks=%u failures=%u walk_regions=%u free_regions=%u walk_mean_ms=%.3f walk_max_ms=%.3f\n",
               checks,failures,totalRegions,freeRegions,meanMs,maxMs);
    }
    return failures ? 1 : 0;
}
// Owned services with no real scene at the quiescent boundary: activation refuses,
// restores the temporary disabled task route and never enables a feature epoch.
static int LocoOwnedActivationRefusalFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    U* taskSlot=At(0x132e954);
    const U taskOriginal=0x5cc390+delta;
    root[0x2829c]=1; BindLocoScene(false);
    config.enabled_mask=KNTWR_LOCO; config.workers=2; config.main_thread_id=0;
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES;
    Check(start(&config)==0,"owned activation refusal start accepted for asynchronous admission");
    kntwr_status snapshot={};
    bool failed=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
        if(ReadState(state,snapshot)) {
            PumpActivation(snapshot);
            if(snapshot.phase==KNTWR_FAILED) { failed=true; break; }
        }
    Check(failed && snapshot.error==5u && snapshot.error_detail==KNTWR_LOCO && !snapshot.active_mask,"missing owned scene fails activation as module error 5 for LOCO");
    Check(*taskSlot==taskOriginal && ReadOnly(taskSlot),"refused owned activation restores the temporary tick route");
    Check(failed && snapshot.loco_owned_load_words[0]==1u && snapshot.loco_owned_load_words[9]==0u,
          "refused activation publishes load metadata and no tick ever ran");
    Check(snapshot.loco_owned_load_words[12]==12u && snapshot.loco_owned_load_words[13]==EXCEPTION_ACCESS_VIOLATION,
          "missing scene reports scene-capture phase and exact access violation");
    Check(stop(nullptr)==0,"refused owned activation stops cleanly");
    printf("native host lifecycle (owned activation refusal): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}
struct BattleNativeViewProof;
static bool ObserveOwnedEmptyBirth(volatile kntwr_status* state,BattleNativeViewProof* proof=nullptr);
static int BattleOwnedLifecycleFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                       volatile kntwr_status* state,kntwr_config config) {
    root[0x2829c]=1;
    BindLocoScene(true);
    Put(armyManager,8,A(model));
    config.enabled_mask=KNTWR_LOCO;
    config.main_thread_id=GetCurrentThreadId();
    config.scheduling_flags=KNTWR_BATTLE_DOD;
    config.loco_flags=0;
    U* taskSlot=At(0x132e954);
    const U taskOriginal=*taskSlot;
    kntwr_status snapshot={};
    // Primary clones remain process-resident for pending native return paths and restart reuse.
    // The selected epoch must release its own arenas and worker stacks, not those shared clones.
    const auto ownedResourcesReleased=[](const kntwr_status& value) {
        const U* memory=value.memory_words;
        const bool released=!value.storage_bytes && memory[KNTWR_MEM_CLONE_BYTES] &&
            value.retained_bytes==memory[KNTWR_MEM_CLONE_BYTES] &&
            !memory[KNTWR_MEM_LOCO_BYTES] && !memory[KNTWR_MEM_COLLIDE_BYTES] &&
            !memory[KNTWR_MEM_POOL_STACK_BYTES] && !memory[KNTWR_MEM_OTHER_BYTES];
        if(!released)
            fprintf(stderr,"owned teardown storage=%u retained=%u clones=%u loco=%u collide=%u pool=%u other=%u\n",
                    value.storage_bytes,value.retained_bytes,memory[KNTWR_MEM_CLONE_BYTES],
                    memory[KNTWR_MEM_LOCO_BYTES],memory[KNTWR_MEM_COLLIDE_BYTES],
                    memory[KNTWR_MEM_POOL_STACK_BYTES],memory[KNTWR_MEM_OTHER_BYTES]);
        return released;
    };
    const U workerCounts[]={0u,2u,0u};
    for(U workers:workerCounts) {
        config.workers=workers;
        const U worldIdentity=*reinterpret_cast<U*>(model);
        Put(model,0,0); // keep the monitor at WAITING_BATTLE until the authoritative empty birth is observed
        const U startResult=start(&config);
        const bool birthed=startResult==0 && ObserveOwnedEmptyBirth(state);
        Put(model,0,worldIdentity);
        Check(birthed,"selected owned battle observes its authoritative empty SYSTEM birth");
        const bool admitted=birthed && WaitActive(state,KNTWR_LOCO);
        if(!admitted) {
            const bool readable=ReadState(state,snapshot);
            fprintf(stderr,"owned Start workers=%u result=%u readable=%u phase=%u error=%u detail=%08X mask=%08X receipt=%u/%u arena=%u\n",
                    workers,startResult,readable?1u:0u,snapshot.phase,snapshot.error,snapshot.error_detail,
                    snapshot.active_mask,snapshot.battle_words[0],snapshot.battle_words[21],snapshot.battle_words[12]);
        }
        Check(admitted,
              "selected owned battle admits an empty real scene with serial or persistent-worker execution");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE &&
              (snapshot.active_mask&KNTWR_LOCO) && !snapshot.error && snapshot.retained_bytes &&
              snapshot.battle_words[0]==KNTWR_BATTLE_VERSION && snapshot.battle_words[21]==1 && snapshot.battle_words[12],
              "owned activation publishes one live runtime epoch and real reserved resources");
        Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
              !snapshot.active_mask && ownedResourcesReleased(snapshot) && *taskSlot==taskOriginal && ReadOnly(taskSlot) &&
              snapshot.battle_words[0]==KNTWR_BATTLE_VERSION && snapshot.battle_words[21]==0 && snapshot.battle_words[12],
              "owned Stop drains work, retires state/presentation and restores the native task route before reactivation");
    }
    config.enabled_mask=KNTWR_BATCH64;
    config.scheduling_flags=0;
    config.workers=0;
    Check(start(&config)==0 && WaitActive(state,KNTWR_BATCH64),
          "the same process can start an unrelated default-off runtime after owned battle teardown");
    bool receiptCleared=ReadState(state,snapshot);
    for(U word:snapshot.battle_words) receiptCleared=receiptCleared && word==0;
    Check(receiptCleared,"a new nonselected Start cannot inherit proof, coverage or allocation receipts from the prior selected run");
    Check(stop(nullptr)==0,"default-off restart releases its native epoch");
    config.enabled_mask=KNTWR_LOCO;
    config.scheduling_flags=KNTWR_BATTLE_DOD;
    config.workers=0;
    const U priorGeneration=snapshot.generation;
    const U freshWorldIdentity=*reinterpret_cast<U*>(model);
    Put(model,0,0);
    const U freshStart=start(&config);
    const bool freshBirth=freshStart==0 && ObserveOwnedEmptyBirth(state);
    Put(model,0,freshWorldIdentity);
    Check(freshBirth,"selected restart observes a fresh authoritative empty SYSTEM birth");
    const bool freshActive=freshBirth && WaitActive(state,KNTWR_LOCO);
    const bool freshRead=freshActive && ReadState(state,snapshot);
    const bool freshProof=freshRead && !snapshot.error &&
        snapshot.battle_words[0]==KNTWR_BATTLE_VERSION && snapshot.battle_words[21]==1 &&
        snapshot.battle_words[12] && snapshot.retained_bytes;
    if(!freshProof) {
        fprintf(stderr,"owned fresh Start result=%u active-wait=%u read-attempted=%u readable=%u prior-generation=%u\n",
                freshStart,freshActive?1u:0u,freshActive?1u:0u,freshRead?1u:0u,priorGeneration);
        const auto dump=[](const char* label,bool readable,const kntwr_status& value) {
            fprintf(stderr,"owned fresh %s readable=%u sequence=%u generation=%u phase=%u error=%u detail=%08X mask=%08X version=%u expected-version=%u battle-active=%u arena=%u/%u retained=%u other=%u\n",
                    label,readable?1u:0u,value.sequence,value.generation,value.phase,value.error,value.error_detail,
                    value.active_mask,value.battle_words[0],static_cast<U>(KNTWR_BATTLE_VERSION),
                    value.battle_words[21],value.battle_words[12],value.battle_words[13],value.retained_bytes,
                    value.memory_words[KNTWR_MEM_OTHER_BYTES]);
        };
        dump("assertion-snapshot",freshRead,snapshot);
        kntwr_status followup{};
        const bool followupRead=ReadState(state,followup);
        dump("diagnostic-followup",followupRead,followup);
        fflush(stderr);
    }
    Check(freshProof,"selected activation after default-off restart publishes a fresh owned receipt");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
          !snapshot.active_mask && ownedResourcesReleased(snapshot) && snapshot.battle_words[21]==0 &&
          *taskSlot==taskOriginal && ReadOnly(taskSlot),
          "fresh selected teardown leaves historical proof for the following failed-admission reset");
    BindLocoScene(false);
    config.workers=0;
    Check(start(&config)==0,"selected owned battle accepts asynchronous scene admission, not native fallback");
    bool failed=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1)) {
        if(!ReadState(state,snapshot)) continue;
        PumpActivation(snapshot);
        if(snapshot.phase==KNTWR_FAILED) { failed=true; break; }
    }
    Check(failed && !snapshot.active_mask && snapshot.error &&
          *taskSlot==taskOriginal && ReadOnly(taskSlot),
          "missing authority fails selected activation closed and rolls back the temporary native route");
    bool failedReceiptCleared=true;
    for(U word:snapshot.battle_words) failedReceiptCleared=failedReceiptCleared && word==0;
    Check(failedReceiptCleared,"a failed selected admission cannot report old successful owned-state coverage");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
          snapshot.error && !snapshot.active_mask && ownedResourcesReleased(snapshot) &&
          *taskSlot==taskOriginal && ReadOnly(taskSlot),
          "failed selected activation drains its resources without erasing its terminal failure");
    BindLocoScene(true);
    Check(start(&config)==1 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
          snapshot.error && !snapshot.active_mask && ownedResourcesReleased(snapshot) &&
          *taskSlot==taskOriginal && ReadOnly(taskSlot),
          "a terminal failed runtime refuses restart even when the missing scene has been repaired");
    failedReceiptCleared=true;
    for(U word:snapshot.battle_words) failedReceiptCleared=failedReceiptCleared && word==0;
    Check(failedReceiptCleared,"a refused restart cannot resurrect the earlier owned receipt");
    printf("native host lifecycle (owned battle): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}
using ArenaPoseFn=void (__fastcall*)(U,void*,U);
using ArenaTailFn=void (__cdecl*)(void*,void*,void*);
static U* PrepareVisualArena(ArenaPoseFn pose=TestArenaPose,ArenaTailFn tail=TestArenaTail) {
    if(pose==TestArenaPose)
        Check(RedirectImage(0x75d280,reinterpret_cast<const void*>(&TestArenaPrepare)),"install synthetic arena reset");
    const struct { U va; const void* fn; } redirects[]={
        {0x611a60,reinterpret_cast<const void*>(&TestAnimationOwner)},
        {0x7911e0,reinterpret_cast<const void*>(pose)},
        {0x10d3140,reinterpret_cast<const void*>(&TestArenaBacking)},
        {0x4c3900,reinterpret_cast<const void*>(&TestArenaEnter)},
        {0x4c3a00,reinterpret_cast<const void*>(&TestArenaLeave)},
        {0x7c5990,reinterpret_cast<const void*>(&TestArenaResize)},
        {0x708870,reinterpret_cast<const void*>(tail)}};
    for(const auto& redirect:redirects) Check(RedirectImage(redirect.va,redirect.fn),"install native-arena owned-process adapter");
    arenaOwnerMethods[1]=A(reinterpret_cast<const void*>(&TestRootArena));
    arenaOwner[0]=A(arenaOwnerMethods);
    arenaEntityMethods[7]=A(reinterpret_cast<const void*>(&TestArenaVirtualZero));
    Put(arenaEntity,0,A(arenaEntityMethods));
    Put(arenaContext,4,A(root)); Put(arenaContext,0x2c,A(arenaList));
    Put(arenaSelf,0xec,A(arenaContext)); Put(arenaSelf,0xf8,kArenaItems);
    for(U i=0;i<kArenaItems;++i) {
        arenaItems[i][2]=A(arenaEntity); arenaItems[i][5]=A(arenaPose);
        arenaRecords[i][0]=A(arenaItems[i]); arenaList[i]=A(arenaRecords[i]);
    }
    for(U i=0;i<3;++i) {
        U* arena=reinterpret_cast<U*>(ArenaAddress(i));
        arena[0x28/4]=KNTWR_ALLOCATOR_THREADS; arena[0x30/4]=A(arenaBuckets[i]);
        InitializeCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(ArenaAddress(i)+0x34));
    }
    U* slot=nullptr;
    Check(VisualHits(&slot)==1 && slot,"native-arena fixture finds visual slot");
    arenaParticipants=1+EffectiveWorkers(2);
    arenaOverlap=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(arenaOverlap!=nullptr,"create the overlap barrier (main plus every effective pool worker)");
    return slot;
}
static void ReleaseVisualArena() {
    if(arenaOverlap) { CloseHandle(arenaOverlap); arenaOverlap=nullptr; }
    for(U i=0;i<3;++i) {
        U chunk=*reinterpret_cast<U*>(ArenaAddress(i));
        while(chunk) {
            const U next=*reinterpret_cast<U*>(chunk+0xf4240);
            HeapFree(GetProcessHeap(),0,reinterpret_cast<void*>(chunk)); chunk=next;
        }
        DeleteCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(ArenaAddress(i)+0x34));
    }
}
static int VisualArenaFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    U* slot=PrepareVisualArena();
    config.enabled_mask=KNTWR_VISUAL; config.workers=2;
    root[0x2829c]=0;
    U maxDispatchUs=0;
    LARGE_INTEGER frequency={};
    QueryPerformanceFrequency(&frequency);
    Check(start(&config)==0 && WaitActive(state,KNTWR_VISUAL),"native arena fixture activates");
    if(slot && !failures) {
        for(U tick=0;tick<2;++tick) {
            arenaContext[0x16c]=0;
            ResetEvent(arenaOverlap);
            arenaArrivals=0;
            for(U i=0;i<KNTWR_ALLOCATOR_THREADS;++i) arenaArrived[i]=0;
            LARGE_INTEGER begin,finish;
            QueryPerformanceCounter(&begin);
            reinterpret_cast<void (__fastcall*)(void*,void*,U)>(*slot)(arenaSelf,nullptr,0);
            QueryPerformanceCounter(&finish);
            const U elapsed=static_cast<U>((finish.QuadPart-begin.QuadPart)*1000000/frequency.QuadPart);
            if(elapsed>maxDispatchUs) maxDispatchUs=elapsed;
            Check(elapsed<1000000,"256-item native-arena dispatch completes below one second without injected timer delays");
        }
        kntwr_status snapshot={};
        const ULONGLONG deadline=GetTickCount64()+3000;
        do {
            // calls counts entries, not completions. A sequence-consistent monitor snapshot can be mid-call.
            if(ReadState(state,snapshot) && snapshot.visual_words[1]+snapshot.visual_words[2]==2) break;
            Sleep(1);
        } while(GetTickCount64()<deadline);
        Check(snapshot.visual_words[1]==2 && snapshot.visual_words[8]==0 && snapshot.visual_words[14]==2,
              "native arenas shard both calls without faults");
        Check(arenaCalls==2*kArenaItems && !arenaProblems && arenaSeen==static_cast<LONG>((1u<<arenaParticipants)-1u),
              "native arena slots are bounded, thread-exclusive and preserve every concurrent output");
        Check(arenaResets==2 && arenaTails==2,"one main-thread reset per call; native serial tail sees restored arenas");
    }
    Check(stop(nullptr)==0,"native arena fixture joins before releasing backing chunks");
    ReleaseVisualArena();
    printf("native host lifecycle (per-worker native arenas): checks=%u failures=%u max_dispatch_us=%u\n",checks,failures,maxDispatchUs);
    return failures ? 1 : 0;
}
// Hold the installed snapshot dispatch across the visual entry, not a simulated pool state.
static struct {
    HANDLE entered,release,snapshot,stopping;
    StopCall stop;
    volatile kntwr_status* state;
    U caller,csr,count;
    unsigned short cw;
    bool hold,foreign,fault,shard;
    volatile LONG visits[kArenaItems],helpers;
    U* buffers[kArenaItems][3];
    unsigned char last;
} busyVisual;
static void __fastcall HoldSnapshot(void*,void*,void*,void*,U) {
    SetEvent(busyVisual.entered);
    if(WaitForSingleObject(busyVisual.release,10000)!=WAIT_OBJECT_0) InterlockedIncrement(&arenaProblems);
}
static DWORD WINAPI DispatchSnapshot(void*) {
    U items[257]={A(arenaItems)},owner[4]={0,0,0,A(items)},context[0x294/4]={};
    context[0x28c/4]=context[0x290/4]=A(arenaContext);
    U task[]={A(At(0x1345364)),257,0,1,A(owner),A(context),0,0};
    reinterpret_cast<U (__fastcall*)(void*,void*)>(*At(0x1345368))(task,nullptr);
    return 0;
}
static unsigned short VisualControl() {
    unsigned short cw;
    __asm fnstcw word ptr [cw]
    return cw;
}
static U __fastcall VisualTrue(U) { return 1; }
static U VisualBytes(U i) { return i<32 ? 32768u : 64u; }
static void __fastcall BusyPose(U context,void*,U item) {
    auto& b=busyVisual;
    const U index=(item-A(arenaItems))/sizeof(arenaItems[0]);
    if(index>=b.count || InterlockedIncrement(&b.visits[index])!=1) {
        InterlockedIncrement(&arenaProblems);
        return;
    }
    const bool helper=GetCurrentThreadId()!=b.caller;
    const bool threaded=b.shard && index>=32;
    if((helper && !threaded) || VisualControl()!=b.cw || (_mm_getcsr()&~63u)!=(b.csr&~63u))
        InterlockedIncrement(&arenaProblems);
    reinterpret_cast<void (__fastcall*)(U)>(At(0x75d280))(context);
    for(U i=0;i<3;++i) {
        U* arena=reinterpret_cast<U*>(ArenaAddress(i));
        if(!!arena[7]!=threaded || !!arena[8]!=threaded ||
           arena[11]!=(threaded ? 2u : (b.foreign && i==2 ? 1u : 0u)))
            InterlockedIncrement(&arenaProblems);
        U* buffer=reinterpret_cast<U* (__fastcall*)(U,void*,U,U)>(At(0x10e9dc0))(A(arena),nullptr,VisualBytes(index),4);
        b.buffers[index][i]=buffer;
        for(U w=0;w<VisualBytes(index)/4;++w) buffer[w]=item+i+w;
        if(index==31 && arena[0]==arena[1]) InterlockedIncrement(&arenaProblems);
    }
    if(helper) {
        InterlockedIncrement(&b.helpers);
        SetEvent(arenaOverlap);
    } else if(threaded && WaitForSingleObject(arenaOverlap,3000)!=WAIT_OBJECT_0) {
        InterlockedIncrement(&arenaProblems);
        SetEvent(arenaOverlap);
    }
    if(threaded && index==32) {
        // The other participant must finish the last logical item before this chunk returns.
        const volatile unsigned char* finalStatus=arenaStatus+b.count-1;
        const ULONGLONG deadline=GetTickCount64()+3000;
        while(*finalStatus!=1 && GetTickCount64()<deadline) SwitchToThread();
        if(*finalStatus!=1) InterlockedIncrement(&arenaProblems);
    }
    if(index==31 && b.snapshot && !b.hold) {
        if(b.stop.stop) {
            b.stopping=CreateThread(nullptr,0,ConcurrentStop,&b.stop,0,nullptr);
            const ULONGLONG deadline=GetTickCount64()+3000;
            while(b.state->phase!=KNTWR_RESTORING && GetTickCount64()<deadline) Sleep(1);
            Check(b.state->phase==KNTWR_RESTORING && WaitForSingleObject(b.stopping,0)==WAIT_TIMEOUT,
                  "Stop waits for the visual prefix owner");
        }
        SetEvent(b.release);
        Check(WaitForSingleObject(b.snapshot,3000)==WAIT_OBJECT_0,"snapshot owner joins before suffix");
        if(b.fault) RaiseException(0xe0000042,0,0,nullptr);
    }
}
static void __cdecl BusyTail(void*,void*,void* last) {
    busyVisual.last=*static_cast<unsigned char*>(last);
    ++arenaTails;
    for(U i=0;i<3;++i) {
        const U* arena=reinterpret_cast<U*>(ArenaAddress(i));
        if(arena[7] || arena[8] || arena[11]!=(busyVisual.foreign && i==2 ? 1u : 0u))
            ++arenaProblems;
    }
}
static int VisualBusyFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,
                             volatile kntwr_status* state,kntwr_config config) {
    auto& b=busyVisual;
    const bool zero=!strcmp(mode,"zero"),legacy=!strcmp(mode,"legacy"),stopping=!strcmp(mode,"stop");
    b.hold=!strcmp(mode,"held");
    b.count=!strcmp(mode,"single") ? 64u : 128u;
    b.caller=GetCurrentThreadId();
    b.state=state;
    U* slot=PrepareVisualArena(BusyPose,BusyTail);
    if(!slot || failures) return 1;
    Check(RedirectImage(0x79ff50,reinterpret_cast<const void*>(&HoldSnapshot)),"install snapshot body barrier");
    U empty[2][7]={},methods[18]={},receiver[]={A(methods)};
    methods[16]=A(reinterpret_cast<const void*>(&VisualTrue));
    methods[17]=A(reinterpret_cast<const void*>(&TestArenaVirtualZero));
    alignas(4) uint8_t lastEntity[sizeof(arenaEntity)]={};
    Put(lastEntity,0,A(arenaEntityMethods));
    lastEntity[0xec]=0x5a;
    arenaItems[b.count-1][2]=A(lastEntity);
    arenaRecords[b.count-1][1]=A(receiver);
    Put(arenaContext,0x1e8,A(empty[0])); Put(arenaContext,0x1ec,A(empty[1]));
    Put(arenaSelf,0xf8,b.count);
    root[0x2829c]=0;
    config.enabled_mask=KNTWR_VISUAL;
    config.main_thread_id=b.caller;
    config.workers=zero ? 0 : 1;
    config.scheduling_flags=KNTWR_SNAPSHOT_WORKERS;
    if(legacy) config.gameplay_flags|=KNTWR_NO_POOL_REJOIN;
    if(start(&config) || !WaitActive(state,KNTWR_VISUAL)) return 1;
    const U savedCsr=_mm_getcsr();
    const unsigned short savedCw=VisualControl(),wanted=static_cast<unsigned short>(savedCw^0x400);
    b.cw=wanted; b.csr=savedCsr^0x2000;
    __asm fldcw word ptr [wanted]
    _mm_setcsr(b.csr);
    unsigned char expected[kArenaItems]={};
    const bool fault=!strcmp(mode,"fault");
    for(U pass=0;pass<=(fault ? 2u : 1u);++pass) {
        b.foreign=pass && !strcmp(mode,"foreign");
        b.fault=pass==1 && fault;
        b.shard=pass && (!strcmp(mode,"rejoin") || stopping);
        if(stopping && pass) b.stop.stop=stop;
        // The animation root resets outside 75D280. Leave both context cursors for the real reset.
        U* rootArena=reinterpret_cast<U*>(arenaRoot);
        rootArena[1]=rootArena[0];
        if(rootArena[0]) *reinterpret_cast<U*>(rootArena[0]+0xf4244)=0;
        arenaContext[0x16c]=0;
        for(U i=0;i<3;++i) {
            U* arena=reinterpret_cast<U*>(ArenaAddress(i));
            arena[11]=b.foreign && i==2 ? 1u : 0u;
            arenaBuckets[i][0]=arenaBuckets[i][1]=arena[0];
        }
        memset(arenaStatus,0xcc,b.count);
        for(U i=0;i<b.count;++i) b.visits[i]=0;
        b.last=0;
        if(pass==1 && !zero) {
            b.entered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            b.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            b.snapshot=CreateThread(nullptr,0,DispatchSnapshot,nullptr,0,nullptr);
            if(!b.snapshot || WaitForSingleObject(b.entered,3000)!=WAIT_OBJECT_0) return 1;
        }
        reinterpret_cast<void (__fastcall*)(void*,void*,U)>(pass ? *slot : A(At(kVisualOriginalVa)))(arenaSelf,nullptr,0);
        if(b.snapshot) {
            if(b.hold) Check(WaitForSingleObject(b.snapshot,0)==WAIT_TIMEOUT,"snapshot remains busy through tail");
            SetEvent(b.release);
            if(WaitForSingleObject(b.snapshot,3000)!=WAIT_OBJECT_0) return 1;
            CloseHandle(b.snapshot); CloseHandle(b.entered); CloseHandle(b.release);
            b.snapshot=nullptr;
        }
        Check(VisualControl()==b.cw && _mm_getcsr()==b.csr,"caller FP controls preserved");
        Check(arenaTails==static_cast<LONG>(pass+1) && b.last==0x5a && arenaStatus[b.count-1]==1,
              "one restored serial tail receives the last logical entity byte");
        if(!pass) memcpy(expected,arenaStatus,b.count);
        bool intact=true;
        for(U j=0;j<b.count;++j) {
            intact&=b.visits[j]==1 && arenaStatus[j]==(b.fault && j==31 ? 0xcc : expected[j]);
            for(U i=0;i<3;++i) for(U w=0;w<VisualBytes(j)/4;++w)
                intact&=b.buffers[j][i] && b.buffers[j][i][w]==A(arenaItems[j])+i+w;
        }
        Check(intact && !arenaProblems && !!b.helpers==b.shard,"exact indexed outputs, live prefix buffers and actual helper use");
    }
    __asm fldcw word ptr [savedCw]
    _mm_setcsr(savedCsr);
    if(stopping) {
        Check(WaitForSingleObject(b.stopping,5000)==WAIT_OBJECT_0 && !b.stop.result,"Stop joins the visual suffix");
        CloseHandle(b.stopping);
    } else {
        static kntwr_status snapshot;
        const ULONGLONG deadline=GetTickCount64()+3000;
        do {
            if(ReadState(state,snapshot) && snapshot.visual_words[1]+snapshot.visual_words[2]==(fault ? 2u : 1u)) break;
            Sleep(1);
        } while(GetTickCount64()<deadline);
        const auto& v=snapshot.visual_words;
        Check(v[0]==(fault ? 2u : 1u) && v[1]==b.shard && v[4]==(zero || legacy ? 0u : b.count/32) &&
              v[14]==b.shard && v[15]==b.foreign && v[8]==fault && (!fault || v[12]==31),
              "BUSY prefix, native fallback, arena refusal and sticky fault counters");
        Check(!stop(nullptr),"visual busy fixture stops");
    }
    ReleaseVisualArena();
    printf("visual busy %s: checks=%u failures=%u\n",mode,checks,failures);
    return failures ? 1 : 0;
}
// Synthetic native planner: retain an element pointer in a native frame past the former 40 ms cap.
// Destruction changes that receiver's virtual table and owner link between tick boundaries.
// A stale dispatch is observable without freeing the fixture's storage or suppressing a real purecall.
struct AiFakeUnit { U* vtable; void* owner; };
struct AiFakePlanner { AiFakeUnit* units[2]; U count, delayMs, calls, dispatches, flags, thread; };
static volatile LONG aiFakeStale;
static HANDLE aiTimerEntered,aiTimerRelease;
static void __fastcall AiFakeLive(AiFakeUnit* unit,void*) {
    if(!unit->owner) { InterlockedIncrement(&aiFakeStale); return; }
    ++static_cast<AiFakePlanner*>(unit->owner)->dispatches;
}
static void __fastcall AiFakeDestroyed(AiFakeUnit*,void*) { InterlockedIncrement(&aiFakeStale); }
static void __fastcall AiFakeThink(AiFakePlanner* planner,void*,U flag) {
    AiFakeUnit* cached[2]={planner->units[0],planner->units[1]};
    const U count=planner->count;
    planner->flags=(planner->flags<<1)|(flag&1u);
    planner->thread=GetCurrentThreadId();
    if(aiTimerEntered) {
        SetEvent(aiTimerEntered);
        if(aiTimerRelease) WaitForSingleObject(aiTimerRelease,10000);
    }
    Sleep(planner->delayMs);
    for(U i=0;i<count;++i)
        reinterpret_cast<void (__fastcall*)(AiFakeUnit*,void*)>(cached[i]->vtable[10])(cached[i],nullptr);
    ++planner->calls;
}
struct AiBoundaryCall { kntwr_ai_boundary_fn boundary; void* model; AiFakePlanner* planner; U flag,result; };
static DWORD WINAPI AiBoundaryThread(void* value) {
    auto call=static_cast<AiBoundaryCall*>(value);
    call->result=call->boundary(call->model,call->planner,call->flag);
    return 0;
}
using kntwr_timer_installed_dispatch_probe_fn=U (__stdcall*)(void*,void*,U);
using kntwr_timer_worker_pre_observation_probe_fn=void (__stdcall*)(HANDLE,HANDLE);
using kntwr_timer_worker_admission_pause_probe_fn=void (__stdcall*)(HANDLE,HANDLE);
using kntwr_timer_worker_stream_stop_probe_fn=void (__stdcall*)();
using kntwr_timer_installed_owner_pause_probe_fn=void (__stdcall*)(HANDLE,HANDLE);
using kntwr_timer_installed_contention_scope_probe_fn=void (__stdcall*)(HANDLE,HANDLE);
using kntwr_timer_installed_contention_probe_fn=U (__stdcall*)(void*);
using kntwr_timer_installed_routes_probe_fn=U (__stdcall*)(void*);
using kntwr_timer_installed_gate_routes_probe_fn=U (__stdcall*)(void*,U);
enum TimerGateProbe : U {
    TimerGateCollisionNormal=1u,
    TimerGateCollisionFallback=2u,
    TimerGateLocoNormal=3u,
    TimerGateLocoFallback=4u,
    TimerGateControllerDispatch=5u,
    TimerGateControllerRefusal=6u,
    TimerGateCollisionMixed=7u,
    TimerGateOwnedCollision=8u,
    TimerGateCensus=9u,
    TimerGateOwnedLoco=10u,
    TimerGateBrainStage=11u,
    TimerGateSuppressObservation=0x100u,
    TimerGateWrongObservation=0x200u,
    TimerGateSkipControllerFallbackTarget=0x400u,
    TimerGateWrongControllerFallbackTarget=0x800u,
    TimerGateBranchCollisionNormal=1u<<0,
    TimerGateBranchCollisionFallback=1u<<1,
    TimerGateBranchLocoNormal=1u<<2,
    TimerGateBranchLocoFallback=1u<<3,
    TimerGateBranchControllerDispatch=1u<<4,
    TimerGateBranchControllerRefusal=1u<<5,
    TimerGateBranchOwnedCollision=1u<<6,
    TimerGateBranchOwnedLoco=1u<<7,
    TimerGateBranchCensus=1u<<8,
    TimerGateBranchControllerFallbackTarget=1u<<9,
    TimerGateBranchControllerWrongTarget=1u<<10
};
struct AiInstalledTimerCall {
    kntwr_timer_installed_dispatch_probe_fn boundary;
    void* model;
    AiFakePlanner* planner;
    U flag,result;
};
static DWORD WINAPI AiInstalledTimerThread(void* value) {
    auto call=static_cast<AiInstalledTimerCall*>(value);
    call->result=call->boundary(call->model,call->planner,call->flag);
    return 0;
}
struct AiInstalledContentionCall {
    kntwr_timer_installed_contention_probe_fn boundary;
    void* model;
    U thread,result;
};
static DWORD WINAPI AiInstalledContentionThread(void* value) {
    auto call=static_cast<AiInstalledContentionCall*>(value);
    call->thread=GetCurrentThreadId();
    call->result=call->boundary(call->model);
    return 0;
}
static uint16_t TimerRead16(const uint8_t* p) { return static_cast<uint16_t>(p[0]|(p[1]<<8)); }
static U TimerRead32(const uint8_t* p) {
    return static_cast<U>(p[0])|(static_cast<U>(p[1])<<8)|(static_cast<U>(p[2])<<16)|(static_cast<U>(p[3])<<24);
}
static uint64_t TimerRead64(const uint8_t* p) {
    return TimerRead32(p)|(static_cast<uint64_t>(TimerRead32(p+4))<<32);
}
static const uint8_t* TimerLaneFrame(const uint8_t* ring,U lane,uint64_t sequence) {
    const uint8_t* base=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
    return base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE;
}
static bool TimerFrameValid(const uint8_t* slot,uint64_t sequence) {
    const uint8_t* frame=slot+16;
    const U count=TimerRead16(frame+120);
    const U length=KNTWR_TIMER_FRAME_HEADER_BYTES+count*KNTWR_TIMER_RECORD_BYTES;
    return !(TimerRead32(slot)&1u) && count>=KNTWR_TIMER_RECORD_COUNT && count<=KNTWR_TIMER_RECORD_MAX_COUNT &&
           TimerRead32(slot+4)==length && length<=KNTWR_TIMER_FRAME_MAX_BYTES &&
           TimerRead64(slot+8)==sequence && !memcmp(frame,"KNTWTM9",7) && frame[7]==0 &&
           TimerRead16(frame+8)==KNTWR_TIMER_STREAM_ABI_MAJOR &&
           TimerRead16(frame+10)==(count>KNTWR_TIMER_RECORD_COUNT ? 1u : 0u) &&
           TimerRead16(frame+12)==KNTWR_TIMER_FRAME_HEADER_BYTES &&
           TimerRead16(frame+14)==KNTWR_TIMER_RECORD_BYTES &&
           TimerRead32(frame+16)==length && TimerRead64(frame+24)==sequence;
}
static const uint8_t* TimerRow(const uint8_t* frame,U index) {
    return frame+KNTWR_TIMER_FRAME_HEADER_BYTES+index*KNTWR_TIMER_RECORD_BYTES;
}
static int AiTimerStreamFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                volatile kntwr_status* state,kntwr_config config) {
    auto boundary=reinterpret_cast<kntwr_timer_installed_dispatch_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_dispatch_probe_v9"));
    auto preObservation=reinterpret_cast<kntwr_timer_worker_pre_observation_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_worker_pre_observation_probe_v9"));
    auto admissionPause=reinterpret_cast<kntwr_timer_worker_admission_pause_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_worker_admission_pause_probe_v9"));
    auto streamStop=reinterpret_cast<kntwr_timer_worker_stream_stop_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_worker_stream_stop_probe_v9"));
    auto ownerPause=reinterpret_cast<kntwr_timer_installed_owner_pause_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_owner_pause_probe_v9"));
    auto scopePause=reinterpret_cast<kntwr_timer_installed_contention_scope_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_contention_scope_probe_v9"));
    auto contention=reinterpret_cast<kntwr_timer_installed_contention_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_contention_probe_v9"));
    auto ring=reinterpret_cast<const uint8_t*>(GetProcAddress(runtimeModule,"kntwr_timers_v9"));
    auto trace=reinterpret_cast<volatile kntwr_trace_ring*>(GetProcAddress(runtimeModule,"kntwr_trace"));
    Check(boundary!=nullptr && preObservation!=nullptr && admissionPause!=nullptr && streamStop!=nullptr && ownerPause!=nullptr && scopePause!=nullptr && contention!=nullptr &&
          ring!=nullptr && trace!=nullptr,"installed timer AI lifecycle exports exist");
    root[0x2829c]=0; Put(model,0xB0,A(armyManager));
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_PROFILE;
    config.scheduling_flags=KNTWR_TIMER_STREAM;
    config.main_thread_id=GetCurrentThreadId();
    config.workers=0;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),
          "timer AI fixture activates the installed async route");
    Check(RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&AiFakeThink)),
          "timer AI fixture installs the owned-image synthetic planner");
    HANDLE ownerEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE ownerRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(ownerEntered && ownerRelease,"installed timer contention fixture creates owner rendezvous");
    if(ownerPause) ownerPause(ownerEntered,ownerRelease);
    AiInstalledTimerCall ownerCall{boundary,model,nullptr,0,0};
    HANDLE ownerThread=boundary ? CreateThread(nullptr,0,AiInstalledTimerThread,&ownerCall,0,nullptr) : nullptr;
    Check(ownerThread && WaitForSingleObject(ownerEntered,5000)==WAIT_OBJECT_0,
          "installed tick owner holds production TickGate before native return");
    HANDLE bodyDone=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE scopeRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(bodyDone && scopeRelease,"installed contention timing fixture creates body/scope rendezvous");
    if(scopePause) scopePause(bodyDone,scopeRelease);
    AiInstalledContentionCall contentionCall{contention,model,0,0};
    HANDLE contentionThread=contention ? CreateThread(nullptr,0,AiInstalledContentionThread,&contentionCall,0,nullptr) : nullptr;
    Check(contentionThread && WaitForSingleObject(bodyDone,5000)==WAIT_OBJECT_0,
          "foreign installed tick reaches the rejected body/scope boundary");
    Sleep(20);
    if(scopeRelease) SetEvent(scopeRelease);
    Check(contentionThread && WaitForSingleObject(contentionThread,5000)==WAIT_OBJECT_0,
          "foreign installed tick executes the production rejected-owner path");
    bool installedContentionData=false,installedContentionBodyValid=false;
    U rejectedBodyCap=0,rejectedBodyArm=0;
    uint64_t rejectedBodyHits=0;
    uint64_t rejectedBodyUs=0,rejectedScopeUs=0;
    if(ring && contentionCall.thread) {
        for(U lane=1;lane<KNTWR_TIMER_LANES && !installedContentionData;++lane) {
            const uint8_t* laneBase=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
            const uint64_t published=TimerRead64(laneBase+24);
            const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
            for(uint64_t sequence=first;sequence<=published;++sequence) {
                const uint8_t* slot=TimerLaneFrame(ring,lane,sequence);
                if(!TimerFrameValid(slot,sequence)) continue;
                const uint8_t* frame=slot+16;
                if(TimerRead16(frame+20)==KNTWR_TIMER_FRAME_DATA && TimerRead32(frame+60)==contentionCall.thread &&
                   TimerRead64(frame+72)==0 && (TimerRead16(frame+22)&KNTWR_TIMER_FRAME_UNJOINED) &&
                   TimerRead64(frame+112)>=1) {
                    installedContentionData=true;
                    const uint64_t begin=TimerRead64(frame+80),end=TimerRead64(frame+88),frequency=TimerRead64(frame+96);
                    if(end>=begin && frequency) {
                        const uint64_t delta=end-begin;
                        rejectedScopeUs=(delta/frequency)*1000000ull+((delta%frequency)*1000000ull)/frequency;
                    }
                    const uint8_t* body=TimerRow(frame,KNTWR_TIMER_RECORD_COUNT-1);
                    rejectedBodyUs=TimerRead64(body+32);
                    rejectedBodyCap=TimerRead32(body+4);
                    rejectedBodyArm=TimerRead32(body+8);
                    rejectedBodyHits=TimerRead64(body+24);
                    installedContentionBodyValid=(rejectedBodyCap&KNTWR_TIMER_CAP_REQUIRED)==KNTWR_TIMER_CAP_REQUIRED &&
                        rejectedBodyArm==(KNTWR_TIMER_ARMED_AT_START|KNTWR_TIMER_ARMED_WHOLE_SCOPE) && rejectedBodyHits==1;
                }
            }
        }
    }
    Check(installedContentionData,"installed rejected tick publishes truthful UNJOINED outer bypass");
    Check(installedContentionBodyValid && rejectedBodyUs>=1000,
          "rejected tick reports independently measurable body work with valid hit metadata");
    Check(rejectedScopeUs>=rejectedBodyUs+10000,
          "rejected tick body duration excludes the controlled post-body scope interval");
    if(scopePause) scopePause(nullptr,nullptr);
    SetEvent(ownerRelease);
    if(ownerThread) Check(WaitForSingleObject(ownerThread,5000)==WAIT_OBJECT_0,
                          "installed tick owner exits after contention witness");
    if(ownerPause) ownerPause(nullptr,nullptr);
    if(contentionThread) CloseHandle(contentionThread);
    if(ownerThread) CloseHandle(ownerThread);
    if(ownerEntered) CloseHandle(ownerEntered);
    if(ownerRelease) CloseHandle(ownerRelease);
    if(bodyDone) CloseHandle(bodyDone);
    if(scopeRelease) CloseHandle(scopeRelease);
    printf("AI installed contention witness: worker_tid=%u unjoined_bypass=%u body_cap=%u body_arm=%u body_hits=%llu body_us=%llu scope_us=%llu\n",
           contentionCall.thread,installedContentionData ? 1u : 0u,
           rejectedBodyCap,rejectedBodyArm,static_cast<unsigned long long>(rejectedBodyHits),
           static_cast<unsigned long long>(rejectedBodyUs),static_cast<unsigned long long>(rejectedScopeUs));
    AiFakePlanner planner={}; planner.delayMs=5;
    Check(boundary && boundary(model,&planner,1)==1 && planner.calls==1 && planner.thread!=GetCurrentThreadId(),
          "normal installed async planner completes on production AiWorkerMain");
    const LONG normalCalls=planner.calls;
    bool opaqueWorkerData=false,opaqueDescendantsUnavailable=false;
    if(ring && !memcmp(ring,"KNTWTR9",7) && TimerRead16(ring+8)==KNTWR_TIMER_STREAM_ABI_MAJOR) {
        for(U lane=0;lane<KNTWR_TIMER_LANES;++lane) {
            const uint8_t* laneBase=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
            const uint64_t published=TimerRead64(laneBase+24);
            const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
            for(uint64_t sequence=first;sequence<=published;++sequence) {
                const uint8_t* slot=TimerLaneFrame(ring,lane,sequence);
                if(!TimerFrameValid(slot,sequence)) continue;
                const uint8_t* frame=slot+16;
                const uint16_t type=TimerRead16(frame+20),flags=TimerRead16(frame+22);
                if(lane==0 && type==KNTWR_TIMER_FRAME_STATUS) {
                    bool unavailable=true;
                    for(U site=40;site<=45;++site) {
                        const uint8_t* row=TimerRow(frame,site);
                        unavailable=unavailable && !TimerRead32(row+4) && !TimerRead32(row+8) && !TimerRead32(row+20);
                    }
                    opaqueDescendantsUnavailable=opaqueDescendantsUnavailable || unavailable;
                }
                if(type==KNTWR_TIMER_FRAME_DATA && (flags&KNTWR_TIMER_FRAME_UNJOINED) &&
                   TimerRead32(frame+60)==planner.thread && !TimerRead64(frame+72) &&
                   TimerRead64(frame+112)>=1) opaqueWorkerData=true;
            }
        }
    }
    Check(opaqueWorkerData && opaqueDescendantsUnavailable,
          "normal opaque async completion counts its known outer bypass while descendants stay unavailable");
    printf("AI opaque timer witness: worker_tid=%u unassigned_bypass=%u descendants_40_45_unavailable=%u\n",
           planner.thread,opaqueWorkerData ? 1u : 0u,opaqueDescendantsUnavailable ? 1u : 0u);
    HANDLE preEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE preRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(preEntered && preRelease,"timer AI fixture creates pre-observation rendezvous");
    if(preObservation) preObservation(preEntered,preRelease);
    AiInstalledTimerCall call={boundary,model,&planner,1,0};
    HANDLE owner=CreateThread(nullptr,0,AiInstalledTimerThread,&call,0,nullptr);
    const DWORD ownerTid=owner ? GetThreadId(owner) : 0;
    Check(owner && WaitForSingleObject(preEntered,5000)==WAIT_OBJECT_0 && planner.calls==normalCalls,
          "production AiWorkerMain is claimed and paused before timer observation admission");
    StopCall stopping={stop,0xffffffffu};
    HANDLE stopper=CreateThread(nullptr,0,ConcurrentStop,&stopping,0,nullptr);
    Check(stopper!=nullptr,"timer AI fixture starts concurrent runtime Stop");
    kntwr_status restoring={};
    bool sawRestoring=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
        if(ReadState(state,restoring) && restoring.phase==KNTWR_RESTORING) { sawRestoring=true; break; }
    Check(sawRestoring && stopper && WaitForSingleObject(stopper,0)==WAIT_TIMEOUT,
          "Stop disarms the timer stream but waits for claimed pre-observation work");
    if(preRelease) SetEvent(preRelease);
    Check(owner && WaitForSingleObject(owner,5000)==WAIT_OBJECT_0 && call.result==1 && planner.calls==normalCalls+1,
          "TickGateBody -> SiteCall34 -> installed planner route returns after the real worker completes");
    Check(stopper && WaitForSingleObject(stopper,5000)==WAIT_OBJECT_0 && stopping.result==0,
          "runtime Stop joins the worker and completes without abandoning open timer work");

    bool startStatus=false,stopStatus=false,installedData=false;
    uint64_t entryEpoch=0,dataEpoch=0,stopEpoch=0,ownerInstance=0,ownerInvocation=0,siteHits=0,siteUs=0;
    if(ring && !memcmp(ring,"KNTWTR9",7) && TimerRead16(ring+8)==KNTWR_TIMER_STREAM_ABI_MAJOR) {
        for(U lane=0;lane<KNTWR_TIMER_LANES;++lane) {
            const uint8_t* laneBase=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
            const uint64_t published=TimerRead64(laneBase+24);
            const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
            for(uint64_t sequence=first;sequence<=published;++sequence) {
                const uint8_t* slot=TimerLaneFrame(ring,lane,sequence);
                if(!TimerFrameValid(slot,sequence)) continue;
                const uint8_t* frame=slot+16;
                const uint16_t type=TimerRead16(frame+20),flags=TimerRead16(frame+22);
                const uint64_t epoch=TimerRead64(frame+48);
                const uint8_t* route34=TimerRow(frame,34);
                if(lane==0 && type==KNTWR_TIMER_FRAME_STATUS) {
                    if(TimerRead32(route34+20)==13u && TimerRead32(route34+8)==KNTWR_TIMER_ARMED_AT_START) {
                        startStatus=true; entryEpoch=epoch;
                    } else if(startStatus && epoch==entryEpoch+1 && !TimerRead32(route34+4) &&
                              !TimerRead32(route34+8) && !TimerRead32(route34+20)) {
                        stopStatus=true; stopEpoch=epoch;
                    }
                }
                if(type!=KNTWR_TIMER_FRAME_DATA || (flags&KNTWR_TIMER_FRAME_UNJOINED) ||
                   TimerRead32(frame+60)!=ownerTid || TimerRead64(frame+72)==0 ||
                   TimerRead32(route34+20)!=13u) continue;
                siteHits=TimerRead64(route34+24); siteUs=TimerRead64(route34+32);
                if(!siteHits || !siteUs) continue;
                installedData=true; dataEpoch=epoch; ownerInstance=TimerRead64(frame+64);
                ownerInvocation=TimerRead64(frame+72);
            }
        }
    }
    Check(startStatus && entryEpoch,"STATUS declares installed route 13 before use");
    Check(stopStatus && stopEpoch==entryEpoch+1,"Stop publishes the next disarmed STATUS epoch");
    Check(installedData && ownerInstance && ownerInvocation && dataEpoch==entryEpoch,
          "installed TickGateBody/SiteCall34 DATA retains entry epoch, identity, hit and duration");
    Check(planner.thread && planner.thread!=ownerTid,"production AiWorkerMain executes the installed planner callee");
    Check(TimerRead32(ring+64)>=1 && (TimerRead32(ring+68)&1u),
          "claimed-before-observation worker crossing Stop is explicit unknown loss, never silent completeness");
    printf("AI installed timer fixture: owner_tid=%u worker_tid=%u owner_instance=%llu invocation=%llu entry_epoch=%llu stop_epoch=%llu route34=13 hits=%llu us=%llu pre_observation_loss=%u open_stop=%u\n",
           ownerTid,planner.thread,static_cast<unsigned long long>(ownerInstance),static_cast<unsigned long long>(ownerInvocation),static_cast<unsigned long long>(entryEpoch),
           static_cast<unsigned long long>(stopEpoch),static_cast<unsigned long long>(siteHits),
           static_cast<unsigned long long>(siteUs),TimerRead32(ring+64),sawRestoring ? 1u : 0u);
    if(preObservation) preObservation(nullptr,nullptr);

    // Exercise the later Stop race: the worker has passed its initial Armed
    // check and is paused inside capture_observation. The failed admission and
    // caller-owned timer expectation are one omitted observation, not two.
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),
          "timer AI fixture restarts for inside-admission Stop accounting");
    HANDLE admissionEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE admissionRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(admissionEntered && admissionRelease,"inside-admission Stop fixture creates rendezvous");
    if(admissionPause) admissionPause(admissionEntered,admissionRelease);
    const U admissionLossBefore=ring ? TimerRead32(ring+64) : 0;
    AiInstalledTimerCall admissionCall={boundary,model,&planner,1,0};
    HANDLE admissionOwner=CreateThread(nullptr,0,AiInstalledTimerThread,&admissionCall,0,nullptr);
    Check(admissionOwner && WaitForSingleObject(admissionEntered,5000)==WAIT_OBJECT_0,
          "production AiWorkerMain pauses inside timer observation admission");
    if(streamStop) streamStop();
    if(admissionRelease) SetEvent(admissionRelease);
    Check(admissionOwner && WaitForSingleObject(admissionOwner,5000)==WAIT_OBJECT_0 && admissionCall.result==1,
          "inside-admission worker returns after failed timer admission");
    const U admissionLossAfter=ring ? TimerRead32(ring+64) : UINT32_MAX;
    Check(admissionLossAfter==admissionLossBefore+1,
          "inside-admission Stop charges one omitted worker observation exactly once");
    printf("AI worker admission Stop witness: loss_before=%u loss_after=%u omitted=1\n",
           admissionLossBefore,admissionLossAfter);
    if(admissionPause) admissionPause(nullptr,nullptr);
    if(admissionOwner) CloseHandle(admissionOwner);
    if(admissionEntered) CloseHandle(admissionEntered);
    if(admissionRelease) CloseHandle(admissionRelease);
    Check(stop(nullptr)==0,"inside-admission fixture completes full runtime Stop after worker return");

    config.scheduling_flags=0;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),
          "timer opt-out fixture restarts PROFILE with the same installed async route");
    HANDLE disabledOwnerEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE disabledOwnerRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(disabledOwnerEntered && disabledOwnerRelease,
          "timer opt-out contention fixture creates owner rendezvous");
    if(ownerPause) ownerPause(disabledOwnerEntered,disabledOwnerRelease);
    AiInstalledTimerCall disabledOwnerCall{boundary,model,nullptr,0,0};
    HANDLE disabledOwner=boundary ? CreateThread(nullptr,0,AiInstalledTimerThread,&disabledOwnerCall,0,nullptr) : nullptr;
    Check(disabledOwner && WaitForSingleObject(disabledOwnerEntered,5000)==WAIT_OBJECT_0,
          "timer opt-out owner holds production TickGate");
    const U disabledLossBefore=ring ? TimerRead32(ring+64) : 0;
    AiInstalledContentionCall disabledContentionCall{contention,model,0,0};
    HANDLE disabledContention=contention ? CreateThread(nullptr,0,AiInstalledContentionThread,&disabledContentionCall,0,nullptr) : nullptr;
    Check(disabledContention && WaitForSingleObject(disabledContention,5000)==WAIT_OBJECT_0,
          "timer opt-out foreign tick executes the contended production path");
    const U disabledLossAfter=ring ? TimerRead32(ring+64) : UINT32_MAX;
    Check(disabledLossAfter==disabledLossBefore,
          "TIMER_STREAM-disabled contention does not mutate timer loss state");
    if(disabledOwnerRelease) SetEvent(disabledOwnerRelease);
    if(disabledOwner) Check(WaitForSingleObject(disabledOwner,5000)==WAIT_OBJECT_0,
                            "timer opt-out owner exits after contention discriminator");
    if(ownerPause) ownerPause(nullptr,nullptr);
    printf("AI timer opt-out contention witness: loss_before=%u loss_after=%u delta=%u\n",
           disabledLossBefore,disabledLossAfter,disabledLossAfter-disabledLossBefore);
    if(disabledContention) CloseHandle(disabledContention);
    if(disabledOwner) CloseHandle(disabledOwner);
    if(disabledOwnerEntered) CloseHandle(disabledOwnerEntered);
    if(disabledOwnerRelease) CloseHandle(disabledOwnerRelease);
    const U writtenBefore=trace ? trace->written : 0;
    Check(boundary && boundary(model,&planner,1)==1,
          "timer opt-out first PROFILE tick executes installed SiteCall34");
    Check(boundary && boundary(model,nullptr,0)==0,
          "timer opt-out second PROFILE tick executes no timed site");
    bool resetAcrossTicks=false;
    if(trace && trace->written>=writtenBefore+2) {
        const U secondIndex=(trace->head+KNTWR_TRACE_ENTRIES-1)%KNTWR_TRACE_ENTRIES;
        const U firstIndex=(trace->head+KNTWR_TRACE_ENTRIES-2)%KNTWR_TRACE_ENTRIES;
        resetAcrossTicks=trace->ring[firstIndex].site_calls[34]>=1 && trace->ring[secondIndex].site_calls[34]==0 &&
                         trace->ring[secondIndex].site_us[34]==0;
    }
    Check(resetAcrossTicks,
          "two PROFILE ticks with TIMER_STREAM opted out reset ordinary site counters between ticks");
    printf("AI timer opt-out witness: first_site34_calls=%u second_site34_calls=%u second_site34_us=%u reset=%u\n",
           trace && trace->written>=writtenBefore+2 ? trace->ring[(trace->head+KNTWR_TRACE_ENTRIES-2)%KNTWR_TRACE_ENTRIES].site_calls[34] : 0u,
           trace && trace->written>=writtenBefore+2 ? trace->ring[(trace->head+KNTWR_TRACE_ENTRIES-1)%KNTWR_TRACE_ENTRIES].site_calls[34] : UINT32_MAX,
           trace && trace->written>=writtenBefore+2 ? trace->ring[(trace->head+KNTWR_TRACE_ENTRIES-1)%KNTWR_TRACE_ENTRIES].site_us[34] : UINT32_MAX,
           resetAcrossTicks ? 1u : 0u);
    Check(stop(nullptr)==0,"timer opt-out fixture stops after the two-tick reset witness");
    if(owner) CloseHandle(owner);
    if(stopper) CloseHandle(stopper);
    if(preEntered) CloseHandle(preEntered);
    if(preRelease) CloseHandle(preRelease);
    return failures ? 1 : 0;
}
static int InstalledTimerRouteMatrixFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                            volatile kntwr_status* state,kntwr_config config) {
    auto probe=reinterpret_cast<kntwr_timer_installed_gate_routes_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_gate_routes_probe_v9"));
    auto ring=reinterpret_cast<const uint8_t*>(GetProcAddress(runtimeModule,"kntwr_timers_v9"));
    Check(probe!=nullptr && ring!=nullptr,"branch-sensitive installed gate-route probe and ABI9 ring exports exist");
    root[0x2829c]=1; BindLocoScene(true); Put(armyManager,8,A(model)); Put(model,0xB0,A(armyManager));
    config.main_thread_id=GetCurrentThreadId();
    config.workers=0;
    const U tid=GetCurrentThreadId();
    char rawPath[2048]={};
    const DWORD rawPathBytes=GetEnvironmentVariableA("KNTWR_TIMER_ROUTE_MATRIX_RAW",rawPath,sizeof(rawPath));
    const bool rawRequested=rawPathBytes && rawPathBytes<sizeof(rawPath);
    uint8_t* rawCopies=rawRequested ? static_cast<uint8_t*>(VirtualAlloc(nullptr,
        24u*KNTWR_TIMER_FRAME_MAX_BYTES,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE)) : nullptr;
    U rawCopyBytes[24]{},rawCopyCount=0;
    struct Witness {
        bool status=false,data=false;
        uint64_t epoch=0,invocation=0,hits5=0,hits13=0,hits33=0,hits106=0;
        U route5=0,route13=0,route33=0,route106=0,quality5=0,branches=0;
        U status5=0,status13=0,status33=0,status106=0,caps106=0,arming106=0;
        const uint8_t* statusFrame=nullptr; const uint8_t* dataFrame=nullptr;
        U statusBytes=0,dataBytes=0;
    };
    const auto latest=[&]() {
        Witness witness{};
        if(ring && !memcmp(ring,"KNTWTR9",7) && TimerRead16(ring+8)==KNTWR_TIMER_STREAM_ABI_MAJOR) {
            for(U lane=0;lane<KNTWR_TIMER_LANES;++lane) {
                const uint8_t* laneBase=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
                const uint64_t published=TimerRead64(laneBase+24);
                const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
                for(uint64_t sequence=first;sequence<=published;++sequence) {
                    const uint8_t* slot=TimerLaneFrame(ring,lane,sequence);
                    if(!TimerFrameValid(slot,sequence)) continue;
                    const uint8_t* frame=slot+16;
                    const uint16_t type=TimerRead16(frame+20);
                    const uint64_t epoch=TimerRead64(frame+48);
                    if(lane==0 && type==KNTWR_TIMER_FRAME_STATUS && epoch>=witness.epoch) {
                        const uint8_t* row5=TimerRow(frame,5); const uint8_t* row13=TimerRow(frame,13);
                        const uint8_t* row33=TimerRow(frame,33); const uint8_t* row106=TimerRow(frame,106);
                        witness={}; witness.status=true; witness.epoch=epoch;
                        witness.statusFrame=frame; witness.statusBytes=TimerRead32(slot+4);
                        witness.status5=TimerRead32(row5+20); witness.status13=TimerRead32(row13+20);
                        witness.status33=TimerRead32(row33+20); witness.status106=TimerRead32(row106+20);
                        witness.caps106=TimerRead32(row106+4); witness.arming106=TimerRead32(row106+8);
                    }
                }
            }
            for(U lane=1;lane<KNTWR_TIMER_LANES;++lane) {
                const uint8_t* laneBase=ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
                const uint64_t published=TimerRead64(laneBase+24);
                const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
                for(uint64_t sequence=first;sequence<=published;++sequence) {
                    const uint8_t* slot=TimerLaneFrame(ring,lane,sequence);
                    if(!TimerFrameValid(slot,sequence)) continue;
                    const uint8_t* frame=slot+16;
                    if(TimerRead16(frame+20)!=KNTWR_TIMER_FRAME_DATA || TimerRead64(frame+48)!=witness.epoch ||
                       TimerRead32(frame+60)!=tid || !TimerRead64(frame+72)) continue;
                    const uint8_t* row5=TimerRow(frame,5); const uint8_t* row13=TimerRow(frame,13);
                    const uint8_t* row33=TimerRow(frame,33); const uint8_t* row106=TimerRow(frame,106);
                    witness.data=true; witness.invocation=TimerRead64(frame+72);
                    witness.dataFrame=frame; witness.dataBytes=TimerRead32(slot+4);
                    witness.route5=TimerRead32(row5+20); witness.route13=TimerRead32(row13+20);
                    witness.route33=TimerRead32(row33+20); witness.route106=TimerRead32(row106+20);
                    witness.hits5=TimerRead64(row5+24); witness.hits13=TimerRead64(row13+24);
                    witness.hits33=TimerRead64(row33+24); witness.hits106=TimerRead64(row106+24);
                    witness.quality5=TimerRead32(row5+12);
                }
            }
        }
        return witness;
    };
    U positiveCount=0;
    const auto run=[&](const char* label,U enabled,U scheduling,U collideLod,U scenario,U branchMask,
                       U site,U expectedRoute,uint64_t expectedHits,bool record=true) {
        kntwr_config next=config;
        next.enabled_mask=enabled; next.scheduling_flags=KNTWR_TIMER_STREAM|scheduling;
        next.collide_lod_m=collideLod; next.main_thread_id=tid; next.workers=0;
        const U startResult=start(&next);
        const bool active=startResult==0 && WaitActive(state,next.enabled_mask);
        Check(active,label);
        const U branches=active && probe ? probe(model,scenario) : 0;
        Check((branches&branchMask)==branchMask,"production gate branch evidence matches the requested route scenario");
        Witness witness=latest();
        witness.branches=branches;
        Check(witness.status && witness.data && witness.epoch && witness.invocation,
              "STATUS precedes branch-sensitive installed-gate DATA");
        U route=0; uint64_t hits=0;
        if(site==5) { route=witness.route5; hits=witness.hits5; }
        else if(site==13) { route=witness.route13; hits=witness.hits13; }
        else if(site==33) { route=witness.route33; hits=witness.hits33; }
        else { route=witness.route106; hits=witness.hits106; }
        Check(route==expectedRoute && hits==expectedHits,
              "DATA route and hit count agree with the independently recorded production gate branch");
        if(record && rawCopies && rawCopyCount+2<=sizeof(rawCopyBytes)/sizeof(rawCopyBytes[0]) &&
           witness.statusFrame && witness.dataFrame && witness.statusBytes<=KNTWR_TIMER_FRAME_MAX_BYTES &&
           witness.dataBytes<=KNTWR_TIMER_FRAME_MAX_BYTES) {
            memcpy(rawCopies+rawCopyCount*KNTWR_TIMER_FRAME_MAX_BYTES,witness.statusFrame,witness.statusBytes);
            rawCopyBytes[rawCopyCount++]=witness.statusBytes;
            memcpy(rawCopies+rawCopyCount*KNTWR_TIMER_FRAME_MAX_BYTES,witness.dataFrame,witness.dataBytes);
            rawCopyBytes[rawCopyCount++]=witness.dataBytes;
        }
        Check(stop(nullptr)==0,"branch-sensitive installed route generation stops cleanly");
        if(record) ++positiveCount;
        return witness;
    };
    const Witness collision=run("collision normal gate activates",KNTWR_PROFILE|KNTWR_COLLIDE,0,0,
        TimerGateCollisionNormal,TimerGateBranchCollisionNormal,5,5u,1);
    const Witness collisionFallback=run("collision fallback gate activates",KNTWR_PROFILE|KNTWR_COLLIDE,0,0,
        TimerGateCollisionFallback,TimerGateBranchCollisionFallback,5,1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED,1);
    const Witness loco=run("LOCO normal gate activates",KNTWR_PROFILE|KNTWR_LOCO,0,0,
        TimerGateLocoNormal,TimerGateBranchLocoNormal,13,7u,1);
    const Witness locoFallback=run("LOCO fallback gate activates",KNTWR_PROFILE|KNTWR_LOCO,0,0,
        TimerGateLocoFallback,TimerGateBranchLocoFallback,13,1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED,1);
    const Witness controller=run("controller dispatch gate activates",KNTWR_PROFILE|KNTWR_AI_ASYNC|KNTWR_AI_CTRL,0,0,
        TimerGateControllerDispatch,TimerGateBranchControllerDispatch,33,10u,1);
    const Witness controllerRefusal=run("controller refusal gate activates",KNTWR_PROFILE|KNTWR_AI_ASYNC|KNTWR_AI_CTRL,0,0,
        TimerGateControllerRefusal,TimerGateBranchControllerRefusal|TimerGateBranchControllerFallbackTarget,
        33,1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED,1);
    const Witness mixed=run("collision mixed-route gate activates",KNTWR_PROFILE|KNTWR_COLLIDE,0,0,
        TimerGateCollisionMixed,TimerGateBranchCollisionNormal|TimerGateBranchCollisionFallback,5,UINT32_MAX,2);
    Check((mixed.quality5&(KNTWR_TIMER_QUALITY_PARTIAL|KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN))==
          (KNTWR_TIMER_QUALITY_PARTIAL|KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN),
          "mixed installed collision routes retain partial/coverage-unknown quality");
    const Witness owned=run("owned BATTLE_DOD collision gate activates",KNTWR_PROFILE|KNTWR_COLLIDE,0,0,
        TimerGateOwnedCollision,TimerGateBranchOwnedCollision,5,6u,1);
    const Witness ownedLoco=run("owned BATTLE_DOD movement gate activates",KNTWR_PROFILE|KNTWR_LOCO,0,0,
        TimerGateOwnedLoco,TimerGateBranchOwnedLoco,13,8u,1);
    const Witness censusDisabled=run("requested collision census with COLLIDE activates",KNTWR_PROFILE|KNTWR_COLLIDE,0,
        KNTWR_COLLIDE_CENSUS,TimerGateCensus,TimerGateBranchCensus,106,0u,0);
    Check(!censusDisabled.status106 && !censusDisabled.caps106 && !censusDisabled.arming106,
          "requested-but-COLLIDE-disabled census remains unavailable rather than measured zero");
    const Witness censusEnabled=run("requested collision census without COLLIDE activates",KNTWR_PROFILE,0,
        KNTWR_COLLIDE_CENSUS,TimerGateCensus,TimerGateBranchCensus,106,1u,1);
    Check(censusEnabled.status106==1u && (censusEnabled.caps106&KNTWR_TIMER_CAP_REQUIRED)==KNTWR_TIMER_CAP_REQUIRED &&
          censusEnabled.arming106==KNTWR_TIMER_ARMED_AT_START,
          "requested census positive control is declared, armed and observed");
    const auto negative=[&](U mutation,const char* label) {
        kntwr_config next=config; next.enabled_mask=KNTWR_PROFILE|KNTWR_COLLIDE;
        next.scheduling_flags=KNTWR_TIMER_STREAM; next.main_thread_id=tid; next.workers=0;
        Check(start(&next)==0 && WaitActive(state,next.enabled_mask),label);
        const U branches=probe ? probe(model,TimerGateCollisionFallback|mutation) : 0;
        const Witness witness=latest();
        Check((branches&TimerGateBranchCollisionFallback)!=0 && witness.status && witness.data,
              "negative control still executes the collision fallback decision branch");
        Check(witness.route5!=(1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED),
              "wrong or missing route observation is rejected by the branch-sensitive witness");
        Check(stop(nullptr)==0,"negative branch-sensitivity generation stops cleanly");
    };
    negative(TimerGateSuppressObservation,"missing-observation negative control activates");
    negative(TimerGateWrongObservation,"wrong-observation negative control activates");
    const auto controllerTransferNegative=[&](U mutation,U expectedDestination,const char* label) {
        kntwr_config next=config; next.enabled_mask=KNTWR_PROFILE|KNTWR_AI_ASYNC|KNTWR_AI_CTRL;
        next.scheduling_flags=KNTWR_TIMER_STREAM; next.main_thread_id=tid; next.workers=0;
        Check(start(&next)==0 && WaitActive(state,next.enabled_mask),label);
        const U branches=probe ? probe(model,TimerGateControllerRefusal|mutation) : 0;
        Check((branches&TimerGateBranchControllerRefusal)!=0,
              "controller transfer negative still executes the refusal observation branch");
        Check((branches&TimerGateBranchControllerFallbackTarget)==0 &&
              (branches&TimerGateBranchControllerWrongTarget)==expectedDestination,
              "controller transfer witness rejects a skipped or wrong downstream destination");
        Check(stop(nullptr)==0,"controller transfer negative generation stops cleanly");
        return branches;
    };
    const U skippedControllerTarget=controllerTransferNegative(TimerGateSkipControllerFallbackTarget,0,
        "skipped controller fallback destination negative activates");
    const U wrongControllerTarget=controllerTransferNegative(TimerGateWrongControllerFallbackTarget,TimerGateBranchControllerWrongTarget,
        "wrong controller fallback destination negative activates");
    if(rawRequested) {
        printf("installed gate route raw frames: copied=%u expected=%u\n",rawCopyCount,positiveCount*2);
        HANDLE raw=CreateFileA(rawPath,GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
        bool written=raw!=INVALID_HANDLE_VALUE && rawCopies && rawCopyCount==positiveCount*2;
        for(U i=0;written && i<rawCopyCount;++i) {
            DWORD bytes=0;
            const uint8_t* frame=rawCopies+i*KNTWR_TIMER_FRAME_MAX_BYTES;
            written=WriteFile(raw,frame,rawCopyBytes[i],&bytes,nullptr) && bytes==rawCopyBytes[i];
        }
        if(raw!=INVALID_HANDLE_VALUE) CloseHandle(raw);
        Check(written,"raw branch-sensitive route witness persists every positive STATUS/DATA prefix without claiming completeness");
    }
    if(rawCopies) VirtualFree(rawCopies,0,MEM_RELEASE);
    printf("installed gate route matrix: tid=%u collision(epoch=%llu invocation=%llu normal=%u fallback=%u) loco(epoch=%llu invocation=%llu normal=%u fallback=%u) controller=%u refusal=%u controller_target=%u skipped_target=%u wrong_target=%u mixed=%u owned=%u/%u census=%u/%u positives=%u\n",
           tid,static_cast<unsigned long long>(collision.epoch),static_cast<unsigned long long>(collision.invocation),
           collision.route5,collisionFallback.route5,static_cast<unsigned long long>(loco.epoch),
           static_cast<unsigned long long>(loco.invocation),loco.route13,locoFallback.route13,
           controller.route33,controllerRefusal.route33,
           (controllerRefusal.branches&TimerGateBranchControllerFallbackTarget)!=0,
           (skippedControllerTarget&TimerGateBranchControllerFallbackTarget)!=0,
           (wrongControllerTarget&TimerGateBranchControllerWrongTarget)!=0,
           mixed.route5,owned.route5,ownedLoco.route13,
           censusDisabled.route106,censusEnabled.route106,positiveCount);
    return failures ? 1 : 0;
}
static int AiCompletionFixture(bool controller,kntwr_start_fn start,kntwr_stop_fn stop,
                               volatile kntwr_status* state,kntwr_config config) {
    auto boundary=reinterpret_cast<kntwr_ai_boundary_fn>(GetProcAddress(runtimeModule,"kntwr_ai_boundary"));
    Check(boundary!=nullptr,"AI lifecycle completion boundary export exists");
    root[0x2829c]=0; Put(model,0xB0,A(armyManager));
    config.enabled_mask=KNTWR_AI_ASYNC|(controller ? KNTWR_AI_CTRL : 0);
    config.workers=0;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"AI completion fixture activates in synchronous mode");
    kntwr_status modeState={};
    Check(ReadState(state,modeState),"AI completion generation is readable");
    const U generation=modeState.generation, worker=modeState.ai_slice_words[7];
    // Redirect only the oracle's private image, after clone byte validation. No installed executable is patched.
    Check(RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&AiFakeThink)),"install synthetic planner in owned image");
    U live[11]={}, destroyed[11]={};
    live[10]=A(reinterpret_cast<void*>(&AiFakeLive)); destroyed[10]=A(reinterpret_cast<void*>(&AiFakeDestroyed));
    AiFakePlanner planner={}; AiFakeUnit first={live,&planner}, second={live,&planner};
    planner.units[0]=&first; planner.units[1]=&second; planner.count=2; planner.delayMs=80;
    const U owner=GetCurrentThreadId();
    if(boundary && !failures) {
        Check(boundary(model+4,&planner,1)==0,"foreign model cannot dispatch AI work");
        Check(boundary(model,&planner,1)==1,"first native call is admitted in its own tick");
        Check(planner.calls==1 && planner.dispatches==2 && planner.thread!=owner,
              "long native call finishes on worker before tick boundary returns");
        // Combat/cleanup in the next tick unlinks the unit, rewrites its vtable and clears its backlink.
        planner.units[1]=nullptr; planner.count=1;
        second.vtable=destroyed; second.owner=nullptr;
        planner.delayMs=12;
        root[0x2829c]=1;
        Sleep(80);
        Check(ReadState(state,modeState) && modeState.phase==KNTWR_ACTIVE && modeState.generation==generation &&
              modeState.ai_slice_words[7]==worker,"sync-to-async preserves the AI generation and worker");
        Check(boundary(model,&planner,0)==1,"next tick runs a fresh native frame with the changed list");
        Check(planner.calls==2 && planner.dispatches==3 && planner.flags==2 && !aiFakeStale,
              "subordinate destruction between ticks never causes stale slot +0x28 dispatch");
        root[0x2829c]=0;
        Sleep(80);
        Check(ReadState(state,modeState) && modeState.phase==KNTWR_ACTIVE && modeState.generation==generation &&
              modeState.ai_slice_words[7]==worker,"async-to-sync preserves completed AI work and its worker");
    }
    Check(stop(nullptr)==0,"AI completion fixture joins before teardown");
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot),"AI completion telemetry remains readable after stop");
    U thinks=0, barriers=0, longThinks=0;
    for(U i=0;i<9;++i) {
        thinks+=snapshot.ai_completion_words[6+i];
        barriers+=snapshot.ai_completion_words[15+i];
        if(i>=4) longThinks+=snapshot.ai_completion_words[6+i];
    }
    Check(thinks==2 && barriers==2 && snapshot.ai_completion_words[0]==2 &&
          snapshot.ai_completion_words[3]==2,"each completed native call and boundary records one histogram bucket");
    Check(longThinks>=1 && snapshot.ai_completion_words[2]>=80000 &&
          snapshot.ai_words[6]==snapshot.ai_completion_words[2],"duration histogram measures calls beyond the former slice cap");
    Check(!snapshot.ai_slice_words[3] && snapshot.ai_slice_words[4]==1 &&
          !snapshot.ai_slice_words[6] && !snapshot.ai_slice_words[7] && !aiFakeStale,
          "no native job spans ticks and no suspended worker survives teardown");
    printf("AI completion fixture: max_planner_us=%u max_barrier_us=%u think_hist=",
           snapshot.ai_completion_words[2],snapshot.ai_completion_words[5]);
    for(U i=6;i<15;++i) printf("%s%u",i==6 ? "" : ",",snapshot.ai_completion_words[i]);
    printf(" barrier_hist=");
    for(U i=15;i<24;++i) printf("%s%u",i==15 ? "" : ",",snapshot.ai_completion_words[i]);
    printf(" stale_dispatches=%ld\n",aiFakeStale);
    return failures ? 1 : 0;
}

static int ProfileSelectionFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                   volatile kntwr_status* state,kntwr_config config) {
    auto profile=reinterpret_cast<volatile kntwr_profile_status*>(GetProcAddress(runtimeModule,"kntwr_profile"));
    Check(profile!=nullptr,"canonical profiler export remains available when profiling defaults off");
    if(!profile) return 1;
    root[0x2829c]=1; BindLocoScene(true);
    config.workers=2; config.main_thread_id=GetCurrentThreadId();
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_QUIET;
    config.collide_flags=KNTWR_COLLIDE_CONTACT_WORKERS;
    // Exercise the real DLL, first cold/off, then on/off/on. No game tick executes.
    const U masks[]={KNTWR_ALL,KNTWR_ALL|KNTWR_PROFILE,KNTWR_ALL,KNTWR_ALL|KNTWR_PROFILE};
    for(U mask:masks) {
        if(failures) break;
        const bool sampling=(mask&KNTWR_PROFILE)!=0;
        const U roundsBefore=profile->rounds, samplesBefore=profile->samples;
        config.enabled_mask=mask;
        Check(start(&config)==0 && WaitActive(state,mask),"optimization set activates with profiling independently selected");
        kntwr_status snapshot={};
        Check(ReadState(state,snapshot) && snapshot.requested_mask==mask &&
              (snapshot.active_mask&KNTWR_ALL)==KNTWR_ALL,"profiling selection preserves all optimization feature bits");
        if(sampling) {
            bool observed=false;
            for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
                if(profile->rounds && profile->main_samples[KNTWR_PROFILE_PHASE_C]) { observed=true; break; }
            Check(observed && profile->hist_va && profile->tick_hist_va,
                  "explicit PROFILE allocates histograms and runs the native sampler");
        } else {
            Sleep(120);
            Check(!profile->hist_va && !profile->tick_hist_va && !profile->frames_hist_va &&
                  profile->rounds==roundsBefore && profile->samples==samplesBefore,
                  "default optimization set allocates no profiler histograms and performs no sampling");
            Check(ReadState(state,snapshot) && !snapshot.memory_words[KNTWR_MEM_PROFILE_BYTES],
                  "default runtime reports zero profiler storage");
        }
        Check(stop(nullptr)==0 && !profile->hist_va && !profile->tick_hist_va,
              "stop releases sampler resources before the next profiling selection");
        const U stoppedRounds=profile->rounds;
        Sleep(30);
        Check(profile->rounds==stoppedRounds,"sampler stays stopped after runtime teardown");
    }
    return failures ? 1 : 0;
}

static int GridCensusFixture(bool lateEnable,kntwr_start_fn start,kntwr_stop_fn stop,
                             volatile kntwr_status* state,kntwr_config config) {
    auto profile=reinterpret_cast<volatile kntwr_profile_status*>(GetProcAddress(runtimeModule,"kntwr_profile"));
    Check(profile!=nullptr,"canonical profiler export present for grid census");
    U* taskSlot=At(0x132e954);
    const U taskOriginal=*taskSlot;
    root[0x2829c]=1; BindLocoScene(true);
    kntwr_status snapshot={};
    if(lateEnable) {
        config.enabled_mask=KNTWR_LOCO;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"build resident clones with census disabled");
        Check(stop(nullptr)==0,"stop disabled-first generation");
        config.enabled_mask|=KNTWR_GRID_CENSUS; config.main_thread_id=GetCurrentThreadId();
        Check(start(&config)==0,"late census request reaches asynchronous clone admission");
        bool refused=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED) { refused=true; break; }
        Check(refused && snapshot.error && snapshot.error_detail==0x7f000001u && !snapshot.active_mask,
              "late census enable refuses non-instrumented resident clones rather than claiming coverage");
        Check(stop(nullptr)==0 && *taskSlot==taskOriginal && ReadOnly(taskSlot),
              "late census refusal leaves the original tick slot intact");
        return failures ? 1 : 0;
    }
    struct Cycle { U mask, flags, workers; };
    const Cycle cycles[]={
        {KNTWR_LOCO|KNTWR_GRID_CENSUS,0,0},
        {KNTWR_LOCO,0,0},
        {KNTWR_LOCO|KNTWR_GRID_CENSUS,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL,2},
        {KNTWR_LOCO|KNTWR_PROFILE|KNTWR_GRID_CENSUS,KNTWR_LOCO_CLONE,1},
        {KNTWR_BATCH64,0,0}
    };
    for(U i=0;i<2*(sizeof(cycles)/sizeof(cycles[0])) && !failures;++i) {
        const auto& c=cycles[i%(sizeof(cycles)/sizeof(cycles[0]))];
        config.enabled_mask=c.mask; config.loco_flags=c.flags; config.workers=c.workers;
        config.main_thread_id=(c.mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS)) ? GetCurrentThreadId() : 0;
        Check(start(&config)==0 && WaitActive(state,c.mask),"census-first mixed cycle activates exactly the requested mask");
        Check(ReadState(state,snapshot) && snapshot.requested_mask==c.mask &&
              GridCensusWithoutCalls(snapshot,(c.mask&KNTWR_GRID_CENSUS)!=0),
              "census metadata is bounded, route/entry counts stay zero without work, and disabled starts clear the tail");
        if(c.mask&KNTWR_GRID_CENSUS)
            Check(profile && profile->abi==KNTWR_PROFILE_ABI && profile->size==sizeof(kntwr_profile_status) &&
                  profile->hist_va && profile->tick_hist_va,
                  "census-only starts canonical sampler storage without setting PROFILE");
        Check(stop(nullptr)==0 && *taskSlot==taskOriginal && ReadOnly(taskSlot),
              "census cycle stops sampler and restores the tick route");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask &&
              GridCensusWithoutCalls(snapshot,(c.mask&KNTWR_GRID_CENSUS)!=0),
              "census stop retains metadata and zero route/entry counts, never treating occupancy as calls");
    }
    return failures ? 1 : 0;
}

// ---- KNTWR_AI_CENSUS: pinned vtable-slot gates + AI_CONTROLLER clone-call gate, in the owned (relocated) image --------------------------
// Same table as src/ai/kntwr_ai_census.cpp, restated here from the audited image scan: delegate replacement virtual 0x6EA520 is slot 19 of five
// vtables, its sibling 0x6B3010 slot 20 of three; observer vtables 0x13432A0/0x1343318 slot 0 hold the `ret 4` no-op 0x44A780; delegate
// destructors 0x69D710/0x69D750 are slot 0 of 0x13376FC/0x13376AC.
struct CensusPin { U vtable, slot, original, target; };
static const CensusPin kCensusPins[12]={
    {0x13378F8,19,0x6EA520,0},{0x1337998,19,0x6EA520,0},{0x1337BB8,19,0x6EA520,0},{0x1337C30,19,0x6EA520,0},{0x1349C18,19,0x6EA520,0},
    {0x1337BB8,20,0x6B3010,1},{0x1337C30,20,0x6B3010,1},{0x1349C18,20,0x6B3010,1},
    {0x13432A0,0,0x44A780,2},{0x1343318,0,0x44A780,3},{0x13376FC,0,0x69D710,4},{0x13376AC,0,0x69D750,5}};
static const U kCensusTargetOriginal[7]={0x6EA520,0x6B3010,0x44A780,0x44A780,0x69D710,0x69D750,0x7492F0};
constexpr U kCensusHeaderWords=16, kCensusTargetWords=104, kCensusRangeBase=16+7*104;
static U* CensusCell(unsigned i) { return At(kCensusPins[i].vtable+4*kCensusPins[i].slot); }
// The observer slot-0 original is `ret 4`: calling through the (gated) slot is harmless in the owned image.
static void CallNoop(U word) { reinterpret_cast<void (__stdcall*)(U)>(static_cast<uintptr_t>(word))(0); }
static U* aiCensusProbeCell;
static void __fastcall AiCensusProbe(AiFakeUnit*,void*) { if(aiCensusProbeCell) CallNoop(*aiCensusProbeCell); }
static DWORD WINAPI CensusHelper(void* cell) { CallNoop(*static_cast<U*>(cell)); return 0; }
// Each gate ends in `jmp dword ptr [abs]`; the cell holds the forwarded original.
static U GateForward(U gate) {
    const uint8_t* p=reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(gate));
    for(unsigned i=0;i<96;++i) if(p[i]==0xFF && p[i+1]==0x25) { U cell; memcpy(&cell,p+i+2,4); return *reinterpret_cast<const U*>(static_cast<uintptr_t>(cell)); }
    return 0;
}
static bool CloneBranch(U clone,U offset,uint8_t opcode,U& target) {
    const uint8_t* p=reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(clone+offset));
    int32_t rel; memcpy(&rel,p+1,4);
    target=clone+offset+5+static_cast<U>(rel);
    return p[0]==opcode;
}
template<class F> static bool WaitFor(volatile kntwr_status* state,kntwr_status& out,F ok) {
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(2))
        if(ReadState(state,out) && ok(out)) return true;
    return false;
}
static int AiCensusFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    auto boundary=reinterpret_cast<kntwr_ai_boundary_fn>(GetProcAddress(runtimeModule,"kntwr_ai_boundary"));
    Check(siteCallee!=nullptr && boundary!=nullptr,"census fixture exports present");
    if(!siteCallee || !boundary) return 1;
    root[0x2829c]=1; Put(model,0xB0,A(armyManager));
    const U controllerOriginal=0x7C8BD0+delta;
    for(unsigned i=0;i<12;++i)
        Check(*CensusCell(i)==kCensusPins[i].original+delta && ReadOnly(CensusCell(i)),"census pin holds the pinned original word and is read-only before start");
    // 1. AI alone never touches a census slot, never clones the controller into the site, and leaves every census word zero.
    config.enabled_mask=KNTWR_AI_ASYNC; config.workers=0; config.main_thread_id=GetCurrentThreadId();
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai without census activates");
    for(unsigned i=0;i<12;++i) Check(*CensusCell(i)==kCensusPins[i].original+delta,"ai alone leaves census slots untouched");
    Check(siteCallee(33)==controllerOriginal,"ai alone keeps the original controller callee");
    kntwr_status snapshot={};
    bool zero=ReadState(state,snapshot);
    for(unsigned i=0;i<KNTWR_AI_CENSUS_WORDS;++i) zero=zero && !snapshot.ai_census_words[i];
    Check(zero,"census words are all zero without the feature");
    Check(stop(nullptr)==0,"stop ai-only generation");
    // 2. Census generation.
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_CENSUS;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai census activates (sampler thread admitted)");
    U gates[7]={};
    for(unsigned i=0;i<12;++i) {
        const U word=*CensusCell(i);
        Check(word!=kCensusPins[i].original+delta && InRuntime(word) && ReadOnly(CensusCell(i)),"census slot holds a read-only runtime gate");
        const U target=kCensusPins[i].target;
        if(!gates[target]) gates[target]=word;
        Check(gates[target]==word,"every slot of one target holds the same gate");
        Check(GateForward(word)==kCensusTargetOriginal[target]+delta,"gate forwards to the exact pinned original");
    }
    for(unsigned a=0;a<6;++a) for(unsigned b=a+1;b<6;++b) Check(gates[a]!=gates[b],"each target has its own gate");
    const U clone=siteCallee(33);
    U callTarget=0, rebuildGate=0;
    Check(clone!=controllerOriginal && !InRuntime(clone),"census binds the AI_CONTROLLER clone at site 33");
    Check(CloneBranch(clone,0x8A,0xE8,callTarget) && InRuntime(callTarget),"clone call at 0x7C8C5A reaches a runtime gate");
    rebuildGate=callTarget;
    Check(CloneBranch(clone,0xB3,0xE8,callTarget) && callTarget==rebuildGate,"clone call at 0x7C8C83 reaches the same gate");
    Check(GateForward(rebuildGate)==0x7492F0+delta,"rebuild gate forwards to the original planner rebuild 0x7492F0");
    Check(CloneBranch(clone,0x0A,0xE8,callTarget) && callTarget==0x7C8CB0+delta,"other controller calls are untouched direct calls");
    Check(CloneBranch(clone,0x1E,0xE9,callTarget) && callTarget==0x7C8F70+delta,"controller tail jump stays original");
    {
        const uint8_t* jump=reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(clone+0x2F));
        U table; memcpy(&table,jump+3,4);
        bool inside=jump[0]==0xFF && jump[1]==0x24 && jump[2]==0x85 && table==clone+0xBC;
        for(unsigned i=0;i<9 && inside;++i) {
            U entry; memcpy(&entry,reinterpret_cast<const void*>(static_cast<uintptr_t>(table+4*i)),4);
            inside=entry>=clone && entry<clone+0xBC;
        }
        Check(inside,"controller switch table is rebased into the clone");
    }
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.ai_census_words[0]==1 && s.ai_census_words[7]==12; }),
          "census publishes version 1 with all twelve slots owned");
    Check(snapshot.ai_census_words[1]==7 && snapshot.ai_census_words[2]==256 && snapshot.ai_census_words[4]==8 &&
          snapshot.ai_census_words[8]==12 && snapshot.ai_census_words[9]==3 && snapshot.ai_census_words[5]==0,"census geometry metadata and zero calls before any caller");
    for(unsigned t=0;t<7;++t) {
        const U* row=snapshot.ai_census_words+kCensusHeaderWords+t*kCensusTargetWords;
        U slots=0; for(const CensusPin& pin:kCensusPins) slots+=pin.target==t;
        Check(row[0]==kCensusTargetOriginal[t] && row[1]==slots,"target row names its original and slot count");
    }
    // Calls through the gated slots. Observer slot 0 is a `ret 4` no-op, so the whole call chain is safe in the owned image.
    {   // (a) register/flag/stack preservation from the test thread (class main_render, outside tick).
        U gate=*CensusCell(8), r[6]={}, carry=0;
        __asm {
            pushfd
            pushad
            stc
            mov eax, 0x11111111
            mov ecx, 0x22222222
            mov edx, 0x33333333
            mov ebx, 0x44444444
            mov esi, 0x55555555
            mov edi, 0x66666666
            push 0xABCD
            call dword ptr [gate]
            mov dword ptr [r+0], eax
            mov dword ptr [r+4], ecx
            mov dword ptr [r+8], edx
            mov dword ptr [r+12], ebx
            mov dword ptr [r+16], esi
            mov dword ptr [r+20], edi
            setc byte ptr [carry]
            popad
            popfd
        }
        Check(r[0]==0x11111111 && r[1]==0x22222222 && r[2]==0x33333333 && r[3]==0x44444444 && r[4]==0x55555555 && r[5]==0x66666666 && (carry&0xFF)==1,
              "gate preserves every general register and the flags and forwards ret 4 unchanged");
    }
    // (b) the AI worker, inside a planner job dispatched through the lifecycle boundary.
    U live[11]={}, destroyed[11]={};
    live[10]=A(reinterpret_cast<void*>(&AiCensusProbe)); destroyed[10]=A(reinterpret_cast<void*>(&AiFakeDestroyed));
    Check(RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&AiFakeThink)),"install synthetic planner in owned image");
    AiFakePlanner planner={}; AiFakeUnit unit={live,&planner};
    planner.units[0]=&unit; planner.count=1; planner.delayMs=1;
    aiCensusProbeCell=CensusCell(8);
    Check(boundary(model,&planner,1)==1 && planner.calls==1 && planner.thread!=GetCurrentThreadId(),"synthetic planner runs on the AI worker");
    aiCensusProbeCell=nullptr;
    // (c) an unrelated thread (class other) through observer vtable 0x1343318.
    HANDLE helper=CreateThread(nullptr,0,CensusHelper,CensusCell(9),0,nullptr);
    Check(helper!=nullptr && WaitForSingleObject(helper,3000)==WAIT_OBJECT_0,"helper thread calls through the second observer slot");
    if(helper) CloseHandle(helper);
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.ai_census_words[5]==3; }),"census publishes the three calls");
    {
        const U* w=snapshot.ai_census_words;
        const U* t2=w+kCensusHeaderWords+2*kCensusTargetWords;
        const U* t3=w+kCensusHeaderWords+3*kCensusTargetWords;
        Check(w[3]==3 && w[6]==0 && w[13]==0 && w[14]==3 && w[12]==0,"three distinct callers, none dropped, all outside any tick");
        Check(t2[2]==2 && t2[3]==0 && t2[4]==1 && t2[5]==1 && t2[6]==0 && t2[7]==0,"observer 0x13432A0: one AI-worker and one main/render call");
        Check(t3[2]==1 && t3[3]==0 && t3[4]==0 && t3[5]==0 && t3[6]==1,"observer 0x1343318: one other-thread call");
        const U exe=A(GetModuleHandleA(nullptr));
        auto nt=reinterpret_cast<const IMAGE_NT_HEADERS32*>(exe+reinterpret_cast<const IMAGE_DOS_HEADER*>(static_cast<uintptr_t>(exe))->e_lfanew);
        unsigned rows=0; bool placed=true;
        for(unsigned k=0;k<8;++k) {
            const U* c=t2+8+k*12; // caller rows follow the 8-word target header
            if(!c[2]) continue;
            ++rows;
            placed=placed && c[1]==2 && c[0]>=exe && c[0]-exe<nt->OptionalHeader.SizeOfImage && c[7]==0 && c[8]==c[2] && c[9]==c[2];
        }
        Check(rows==2 && placed,"each caller row names a raw return address inside the test, outside-tick site code 0");
        for(unsigned t=0;t<7;++t) if(t!=2 && t!=3) Check(w[kCensusHeaderWords+t*kCensusTargetWords+2]==0,"untouched targets stay at zero");
    }
    Check(stop(nullptr)==0,"census generation stops");
    for(unsigned i=0;i<12;++i)
        Check(*CensusCell(i)==kCensusPins[i].original+delta && ReadOnly(CensusCell(i)),"stop restores every census word exactly and its read-only protection");
    Check(siteCallee(33)==controllerOriginal,"stop restores the original controller callee");
    Check(ReadState(state,snapshot) && snapshot.ai_census_words[0]==1 && snapshot.ai_census_words[5]==3 && snapshot.ai_census_words[7]==0,
          "final totals are retained after stop with no slot owned");
    return failures ? 1 : 0;
}

// ---- KNTWR_AI_ASYNC2 boundary schedule ------------------------------------------------------------------------------------
// Every kntwr_ai_async2_boundary call is one synthetic tick: the blocking tick-start lifetime join, site-34 queueing, a
// tick-side callback, the optional TICK quadtree join and the tick-end publish. The planner 0x7D99F0, the delegate
// destructor 0x69D750 (slot 0 of 0x13376AC, ret 4), the observer owner destructor 0x73E180 (slot 2 of 0x1343318, ret 4)
// and the observer 0x6A95A0 (slot 16 of 0x13376FC, ret 0xC) are redirected in the owned image to probes. No installed
// executable is patched.
// Schedule the real drained-worker -> fallback handoff without changing an OS result or runtime state.
// Stages: 1 count drain signals; 2 drain signalled; 3 parked after unlock; 4 owner armed; 5 wake sent.
struct Ai2Handoff {
    U owner, worker;
    volatile LONG stage, signals, waits, errors;
    HANDLE drained, release, settled, wake;
};
static Ai2Handoff ai2Handoff;
static BOOL WINAPI Ai2HandoffSetEvent(HANDLE event) {
    const BOOL result=SetEvent(event);
    const U thread=GetCurrentThreadId();
    const LONG stage=InterlockedCompareExchange(&ai2Handoff.stage,0,0);
    if(result && thread==ai2Handoff.worker && stage==1) {
        // WorkerEnd idle, WorkerNext idle, then WorkerNext drained (still under its queue lock).
        if(InterlockedIncrement(&ai2Handoff.signals)==3) InterlockedExchange(&ai2Handoff.stage,2);
    } else if(result && thread==ai2Handoff.owner && stage==4) {
        ai2Handoff.wake=event;
        InterlockedExchange(&ai2Handoff.stage,5);
        SetEvent(ai2Handoff.release);
        if(WaitForSingleObject(ai2Handoff.settled,5000)!=WAIT_OBJECT_0)
            InterlockedIncrement(&ai2Handoff.errors);
    }
    return result;
}
static VOID WINAPI Ai2HandoffUnlock(PSRWLOCK lock) {
    ReleaseSRWLockExclusive(lock); // the owner must be able to finish T16 before the worker parks
    if(GetCurrentThreadId()==ai2Handoff.worker &&
       InterlockedCompareExchange(&ai2Handoff.stage,3,2)==2) {
        SetEvent(ai2Handoff.drained);
        if(WaitForSingleObject(ai2Handoff.release,5000)!=WAIT_OBJECT_0)
            InterlockedIncrement(&ai2Handoff.errors);
    }
}
static DWORD WINAPI Ai2HandoffWait(HANDLE event,DWORD timeout) {
    if(GetCurrentThreadId()==ai2Handoff.worker &&
       InterlockedCompareExchange(&ai2Handoff.stage,0,0)==5 && event==ai2Handoff.wake &&
       InterlockedIncrement(&ai2Handoff.waits)==2)
        SetEvent(ai2Handoff.settled);
    return WaitForSingleObject(event,timeout);
}
struct Ai2Planner {
    volatile U calls; volatile LONG started; U delayMs, thread, destroyFromWorker, walk, hash;
    HANDLE entered,release;
};
struct Ai2Probe { volatile LONG calls; U thread, thinksAtEntry; Ai2Planner* planner; };
static Ai2Probe ai2Probe;
static U* Ai2DestroyCell() { return At(0x13376AC); }
static U* Ai2OwnerCell() { return At(0x1343318+4*2); }
static U* Ai2ObserverCell() { return At(0x13376FC+4*16); }
static void* __fastcall Ai2FakeDestroy(void* self,void*,U) {
    ai2Probe.thread=GetCurrentThreadId();
    ai2Probe.thinksAtEntry=ai2Probe.planner ? ai2Probe.planner->calls : 0;
    InterlockedIncrement(&ai2Probe.calls);
    return self;
}
static void __fastcall Ai2FakeDirectDestroy(void*,void*) {
    ai2Probe.thread=GetCurrentThreadId();
    ai2Probe.thinksAtEntry=ai2Probe.planner ? ai2Probe.planner->calls : 0;
    InterlockedIncrement(&ai2Probe.calls);
}
static U Ai2DirectTarget(U siteVa) {
    const uint8_t* p=reinterpret_cast<const uint8_t*>(At(siteVa));
    U rel=0; memcpy(&rel,p+1,4);
    return (siteVa+delta)+5u+rel;
}
static void CallDirectSite(U siteVa) {
    U object=0;
    reinterpret_cast<void (__fastcall*)(void*,void*)>(static_cast<uintptr_t>(Ai2DirectTarget(siteVa)))(&object,nullptr);
}
struct Ai2DirectSite { U va, target; uint8_t opcode; };
static const Ai2DirectSite kAi2DirectSites[19]={
    {0x73924C,0x8254D0,0xE8},{0x7394D0,0x8254D0,0xE8},{0x7395E5,0x8254D0,0xE8},{0x73967C,0x8254D0,0xE8},{0x73E059,0x8254D0,0xE8},
    {0x73E0EC,0x8254D0,0xE8},{0x76BA18,0x8254D0,0xE8},{0x826293,0x8254D0,0xE8},{0x85DC1A,0x8254D0,0xE8},{0x739439,0x8254D0,0xE9},
    {0x69E173,0x69C720,0xE8},{0x825AEC,0x69C720,0xE8},{0x825BBC,0x69C720,0xE8},{0x825C2F,0x69C720,0xE8},{0x825CBC,0x69C720,0xE8},
    {0x825CDC,0x69C720,0xE8},{0x825CFC,0x69C720,0xE8},{0x825D3C,0x69C720,0xE8},{0x82566B,0x69C720,0xE9},
};
static bool Ai2DirectSitesState(bool gated) {
    for(const Ai2DirectSite& s:kAi2DirectSites) {
        const uint8_t* p=reinterpret_cast<const uint8_t*>(At(s.va));
        if(p[0]!=s.opcode) return false;
        const U target=Ai2DirectTarget(s.va);
        if(gated ? !InRuntime(target) : target!=s.target+delta) return false;
    }
    return true;
}
static void CallDeleting(U* cell) {
    U object=0;
    reinterpret_cast<void* (__fastcall*)(void*,void*,U)>(static_cast<uintptr_t>(*cell))(&object,nullptr,0);
}
static void CallDestroySlot() { CallDeleting(Ai2DestroyCell()); }
static volatile LONG ai2ObserverCalls;
static U ai2ObserverThread[4];
static U __fastcall Ai2FakeObserver(void*,void*,U,U,U) {
    const LONG n=InterlockedIncrement(&ai2ObserverCalls);
    if(n<=4) ai2ObserverThread[n-1]=GetCurrentThreadId();
    return 0;
}
static void CallObserverSlot() {
    U object=0;
    reinterpret_cast<U (__fastcall*)(void*,void*,U,U,U)>(static_cast<uintptr_t>(*Ai2ObserverCell()))(&object,nullptr,1,2,3);
}

// AI-thread private walk vs shared-global mutation. The AI worker, inside a think, runs the real AI2_WALK clone
// (7F1D40 family: AI2_GATHER, AI2_809110, kept originals 7EE620/6DC9A0/448B90/7FA540; vector growth through the owned
// image's 444B40/FF7EF0 fixture) on a synthetic static interest tree while another thread keeps sentinels in the ORIGINAL
// scratch the clones were rebased away from.
// Layouts (recovered from 7F1D40/804DD0/809110/7FA540/7EE620/6DC9A0): walker[0]=obj, obj+8=model, model+0xBC=tree holder,
// [holder+0x24]+0x1C=root node; node +4..+0x18 = min xyz/max xyz, +0x1C interest list, +0x20 four children (leaf: 0);
// interest +0 type (0x10 = owner record), +0xC owner, +0x14 next; owner +8 tag, +0xC vtable (slot 0: live predicate,
// ecx=owner+0xC), +0x1C LOS flag; query[0]=1 = box from the points at +0x28/+0x30/+0x38, query+0x40 mode 2 = report each
// gathered owner with flag 1 through 808F90(query, owner+8) (redirected to a recorder returning 0).
struct Ai2Node { U pad; float minX, minY, minZ, maxX, maxY, maxZ; U list, child[4]; };
struct Ai2Owner { U pad[2]; U tag, vtable, live, pad2[2], los; };
struct Ai2Interest { U type, pad[2], owner, pad2, next; };
static_assert(sizeof(Ai2Node)==0x30 && offsetof(Ai2Node,list)==0x1C && offsetof(Ai2Node,child)==0x20 &&
              offsetof(Ai2Owner,tag)==8 && offsetof(Ai2Owner,vtable)==0xC && offsetof(Ai2Owner,los)==0x1C &&
              offsetof(Ai2Interest,owner)==0xC && offsetof(Ai2Interest,next)==0x14, "synthetic tree layouts");
constexpr U kAi2WalkIterations=2000, kAi2Hits=5;
static const U kAi2ExpectedHits[kAi2Hits]={0x100,0x200,0x302,0x303,0x220};
struct Ai2WalkTest {
    kntwr_ai_async2_private_entry_fn entry;
    U walker[1], query[0x20], aux[8], hits[16];
    volatile U hitCount;
    U walkEntry, observerEntry, badEntry, thread, correct, wrong;
};
static Ai2WalkTest ai2Walk;
static uint8_t ai2WalkObj[0x28200], ai2WalkModel[0x100], ai2WalkHolder[0x40], ai2WalkTreeRef[0x40];
static Ai2Node ai2Nodes[13];
static Ai2Owner ai2Owners[12];
static Ai2Interest ai2Interests[12];
static U ai2OwnerVtable[1];
static bool __fastcall Ai2OwnerLive(const U* sub) { return sub[1]!=0; } // sub = owner+0xC, sub[1] = owner+0x10
static U __fastcall Ai2RecordLos(void*,void*,U ownerTag) {
    const U n=ai2Walk.hitCount;
    if(n<16) ai2Walk.hits[n]=ownerTag;
    ai2Walk.hitCount=n+1;
    return 0; // not blocked: the walk reports every gathered owner
}
static volatile LONG ai2CtorCalls;
static U ai2CtorSelf[8], ai2CtorThread[8];
static U __fastcall Ai2FakeSearchCtor(U self,void*) {
    const LONG n=InterlockedIncrement(&ai2CtorCalls);
    if(n<=8) { ai2CtorSelf[n-1]=self; ai2CtorThread[n-1]=GetCurrentThreadId(); }
    return self;
}
static void Ai2BuildTree() {
    auto node=[](U i,float x0,float z0,float x1,float z1) {
        Ai2Node& n=ai2Nodes[i]; n={}; n.minX=x0; n.minZ=z0; n.maxX=x1; n.maxZ=z1; n.minY=-10; n.maxY=10;
    };
    auto interest=[](U i,U node,U type,U tag,bool live,U los) {
        ai2Owners[i]={}; ai2Owners[i].tag=tag; ai2Owners[i].vtable=A(ai2OwnerVtable); ai2Owners[i].live=live ? 1 : 0; ai2Owners[i].los=los;
        ai2Interests[i]={}; ai2Interests[i].type=type; ai2Interests[i].owner=A(&ai2Owners[i]);
        ai2Interests[i].next=ai2Nodes[node].list; ai2Nodes[node].list=A(&ai2Interests[i]); // push front
    };
    ai2OwnerVtable[0]=A(reinterpret_cast<const void*>(&Ai2OwnerLive));
    enum { R, C0, C1, C2, C3, G0, G1, G2, G3 };
    node(R,0,0,100,100); node(C0,0,0,50,50); node(C1,50,0,100,50); node(C2,0,50,50,100); node(C3,50,50,100,100);
    node(G0,0,0,25,25); node(G1,25,0,50,25); node(G2,0,25,25,50); node(G3,25,25,40,50);
    for(U k=0;k<4;++k) { ai2Nodes[R].child[k]=A(&ai2Nodes[C0+k]); ai2Nodes[C0].child[k]=A(&ai2Nodes[G0+k]); }
    // Query box x[5,45] z[5,55]: R, C0, G0, G1, G2, C2 overlap partially; G3 is contained (7FA540); C1, C3 are rejected.
    interest(0,R,0x10,0x100,true,1);
    interest(3,C0,0x08,0x202,true,1);  // type outside the 0x10 mask: never gathered
    interest(2,C0,0x10,0x201,false,1); // live predicate false: never gathered
    interest(1,C0,0x10,0x200,true,1);  // list order: 0x200, 0x201, 0x202
    interest(4,G0,0x10,0x300,true,0);  // gathered, LOS flag 0: not reported
    interest(5,G2,0x10,0x302,true,1);
    interest(6,G3,0x10,0x303,true,1);
    interest(7,C1,0x10,0x210,true,1);  // rejected node
    interest(8,C2,0x10,0x220,true,1);
    interest(9,C3,0x10,0x230,true,1);  // rejected node
    Put(ai2WalkTreeRef,0x1C,A(&ai2Nodes[R])); Put(ai2WalkHolder,0x24,A(ai2WalkTreeRef)); Put(ai2WalkModel,0xBC,A(ai2WalkHolder));
    Put(ai2WalkObj,8,A(ai2WalkModel)); Put(ai2WalkObj,0x281AC,A(ai2Walk.aux)); ai2Walk.aux[6]=1; // [[obj+281AC]+18] != 0
    ai2Walk.walker[0]=A(ai2WalkObj);
    const float points[6]={5,5,45,10,20,55};
    ai2Walk.query[0]=1; memcpy(&ai2Walk.query[10],points,sizeof(points)); ai2Walk.query[16]=2;
}
static void Ai2WalkThink() {
    Ai2WalkTest& t=ai2Walk;
    t.thread=GetCurrentThreadId();
    t.walkEntry=t.entry(KNTWR_CLONE_AI2_WALK);
    t.observerEntry=t.entry(KNTWR_CLONE_AI2_6A95A0);
    t.badEntry=t.entry(KNTWR_CLONE_TICK);
    if(!t.walkEntry) return;
    const auto walk=reinterpret_cast<U (__fastcall*)(void*,void*,void*)>(static_cast<uintptr_t>(t.walkEntry)); // thiscall, ret 4
    for(U i=0;i<kAi2WalkIterations;++i) {
        t.hitCount=0;
        const U result=walk(t.walker,nullptr,t.query)&0xFF;
        bool ok=result==0 && t.hitCount==kAi2Hits;
        for(U k=0;ok && k<kAi2Hits;++k) ok=t.hits[k]==kAi2ExpectedHits[k];
        ++(ok ? t.correct : t.wrong);
    }
}
struct Ai2Region { U va, bytes; };
static const Ai2Region kAi2Regions[4]={{0x15AFBA8,0x214},{0x15BBF4C,0x14},{0x14D0A6C,0x14},{0x150B5F8,0x100}};
static U Ai2Sentinel(U va) { return 0xA5000000u^va; }
static volatile LONG ai2MutatorStop, ai2MutatorPasses, ai2MutatorClobbers;
static void Ai2FillSentinels() {
    for(const Ai2Region& r:kAi2Regions) for(U o=0;o<r.bytes;o+=4) *reinterpret_cast<volatile U*>(At(r.va+o))=Ai2Sentinel(r.va+o);
}
static U Ai2SentinelMismatches() {
    U bad=0;
    for(const Ai2Region& r:kAi2Regions) for(U o=0;o<r.bytes;o+=4) bad+=*reinterpret_cast<volatile U*>(At(r.va+o))!=Ai2Sentinel(r.va+o);
    return bad;
}
static DWORD WINAPI Ai2Mutator(void*) { // shared-global writer: any foreign write between two passes is a clobber
    while(!ai2MutatorStop) {
        for(const Ai2Region& r:kAi2Regions)
            for(U o=0;o<r.bytes;o+=4) {
                volatile U* p=reinterpret_cast<volatile U*>(At(r.va+o));
                if(*p!=Ai2Sentinel(r.va+o)) InterlockedIncrement(&ai2MutatorClobbers);
                *p=Ai2Sentinel(r.va+o);
            }
        InterlockedIncrement(&ai2MutatorPasses);
    }
    return 0;
}

static void __fastcall Ai2FakeThink(Ai2Planner* planner,void*,U flag) {
    planner->thread=GetCurrentThreadId();
    InterlockedIncrement(&planner->started);
    if(planner->entered) SetEvent(planner->entered);
    if(planner->release) WaitForSingleObject(planner->release,5000);
    if(planner->destroyFromWorker) CallDestroySlot(); // worker-side delegate destruction inside the think: marshalled
    if(planner->walk) Ai2WalkThink();
    Sleep(planner->delayMs);
    const U next=planner->calls+1u;
    planner->hash=((planner->hash^(flag+0x9e3779b9u))*16777619u)^next;
    planner->calls=next;
}
static DWORD WINAPI Ai2DestroyHelper(void* cell) { CallDeleting(static_cast<U*>(cell)); return 0; }
static DWORD WINAPI Ai2DirectDestroyHelper(void* rawSite) { CallDirectSite(static_cast<U>(reinterpret_cast<uintptr_t>(rawSite))); return 0; }
struct Ai2Mid { Ai2Planner* planner; ULONGLONG begin, elapsed; U thinksAtMid, hashAtMid, sleepMs, directSite; bool destroy, observer; };
static void __stdcall Ai2MidTick(void* raw) {
    Ai2Mid& m=*static_cast<Ai2Mid*>(raw);
    m.elapsed=GetTickCount64()-m.begin;
    m.thinksAtMid=m.planner->calls;
    m.hashAtMid=m.planner->hash;
    if(m.sleepMs) Sleep(m.sleepMs);
    if(m.destroy) CallDestroySlot();             // tick-owner writer: the batch has already been joined at the tick start
    if(m.directSite) CallDirectSite(m.directSite); // tick-owner direct destructor site: publishes staged calls before joining
    if(m.observer) CallObserverSlot();           // routed observer slot on the tick thread: original
}
static bool Ai2WaitCalls(const Ai2Planner& p,U calls,U ms) {
    const ULONGLONG end=GetTickCount64()+ms;
    while(p.calls<calls) { if(GetTickCount64()>=end) return false; Sleep(1); }
    return true;
}
static bool Ai2WaitStarted(const Ai2Planner& p,LONG started,U ms) {
    const ULONGLONG end=GetTickCount64()+ms;
    while(p.started<started) { if(GetTickCount64()>=end) return false; Sleep(1); }
    return true;
}
// A non-tick owner/delegate destructor started while the published batch runs: it must not enter before every queued
// call of that batch returned (thinksAtEntry), and it must block while they run.
static void Ai2TeardownWhileThinking(Ai2Planner& p,U* cell,LONG started,U callsAtEntry,LONG probeCalls,const char* what) {
    Check(Ai2WaitStarted(p,started,3000),what);
    DWORD helperId=0;
    HANDLE helper=CreateThread(nullptr,0,Ai2DestroyHelper,cell,0,&helperId);
    Check(helper && WaitForSingleObject(helper,40)==WAIT_TIMEOUT,what);
    if(helper) { WaitForSingleObject(helper,15000); CloseHandle(helper); }
    Check(ai2Probe.calls==probeCalls && ai2Probe.thinksAtEntry==callsAtEntry && ai2Probe.thread==helperId,what);
    Sleep(50); // the lease release resumes the worker, which reports idle before the next tick start
}
static void Ai2DirectTeardownWhileThinking(Ai2Planner& p,U siteVa,LONG started,U callsAtEntry,LONG probeCalls,const char* what) {
    Check(Ai2WaitStarted(p,started,3000),what);
    DWORD helperId=0;
    HANDLE helper=CreateThread(nullptr,0,Ai2DirectDestroyHelper,reinterpret_cast<void*>(static_cast<uintptr_t>(siteVa)),0,&helperId);
    Check(helper && WaitForSingleObject(helper,40)==WAIT_TIMEOUT,what);
    if(helper) { WaitForSingleObject(helper,15000); CloseHandle(helper); }
    Check(ai2Probe.calls==probeCalls && ai2Probe.thinksAtEntry==callsAtEntry && ai2Probe.thread==helperId,what);
    Sleep(50);
}

// ---- --ai-prepass-census / --ai-presize: ten pinned node-think slots + the walk-state slot (census) and the 0x56A610 slot (presize) in the owned
// image: untouched without the flags, published read-only while active, restored on stop with the row retained; an out-of-scope call through a
// node gate runs the original 0x7D7BF0 unchanged and records nothing.
static const U kPrepassNodeSlots[10]={0x13429b4,0x13429e8,0x1342a1c,0x1342a50,0x1342a84,0x1342ac4,0x1342afc,0x1342b34,0x1342b6c,0x1342bac};
// Secondary planner's virtual think calls the real, installed fallback claim slot.
static U plannerClaimThread;
static void __fastcall PlannerClaim(void* obs,void*) {
    plannerClaimThread=GetCurrentThreadId();
    reinterpret_cast<U (__thiscall*)(void*,U*)>(*At(0x1343358))(obs,At(0x150F6A4));
}
static int PlannerInlineFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const auto boundary=reinterpret_cast<kntwr_timer_installed_dispatch_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_dispatch_probe_v9"));
    Check(boundary!=nullptr,"installed planner boundary available");
    root[0x2829c]=0; Put(model,0xb0,A(armyManager));
    config.enabled_mask=KNTWR_AI_ASYNC;
    config.main_thread_id=GetCurrentThreadId();
    constexpr U repeats=256;
    static uint8_t node[0x200],child[0x100],obs[0x900],unit[2][0xb80],kind[0x40];
    U planner[0xc0/4]={},primary=A(node),secondary=A(obs),children=A(child),members[2]={};
    U nodeVt[9]={},obsVt[9]={},ctrlVt[29]={};
    U rows[2][3]={{A(unit[0])},{A(unit[1])}};
    nodeVt[8]=obsVt[8]=A(At(0x55ab90)); // same native false guard on both nodes
    obsVt[4]=A(reinterpret_cast<void*>(&PlannerClaim)); ctrlVt[28]=A(At(0x826e80));
    Put(node,0,A(nodeVt)); Put(node,0x2c,A(kind)); Put(node,0x48,1); Put(node,0x4c,A(&children));
    Put(obs,0,A(obsVt)); Put(obs,0x2c,A(kind)); Put(obs,0x68,2); Put(obs,0x70,A(members)); Put(obs,0x78,A(ctrlVt));
    for(U i=0;i<2;++i) { Put(unit[i],0x2c,A(kind)); Put(unit[i],0xb34,6+i); }
    planner[0x9c/4]=planner[0xb0/4]=1; planner[0xa0/4]=A(&primary); planner[0xb4/4]=A(&secondary);
    LARGE_INTEGER freq; QueryPerformanceFrequency(&freq);
    // The live monitor detaches on a model tick rewind, including between
    // activation and the first probe in a restarted fixture generation.
    U tick=0;
    Put(model,0x58,tick);
    for(bool census:{false,true}) for(U workers:{1u,3u}) {
        U reference[8]={},referencePlanner[0xc0/4]={};
        for(bool local:{false,true}) {
            config.workers=workers;
            config.ai_prepass_flags=census?KNTWR_AI_PREPASS_CENSUS:KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST;
            config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|(local?0:KNTWR_NO_AI_PLANNER_INLINE);
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"planner scheduling activates");
            if(failures) return 1;
            nodeVt[4]=*At(kPrepassNodeSlots[0]);
            At(0x150f6a4)[2]=2; At(0x150f6a4)[3]=A(rows);
            planner[0xb8/4]=0;
            LARGE_INTEGER begin,end; QueryPerformanceCounter(&begin);
            bool valid=true;
            for(U n=0;n<repeats;++n) {
                rows[0][1]=rows[0][2]=rows[1][1]=rows[1][2]=0;
                members[0]=members[1]=0; Put(obs,0x6c,0); Put(model,0x58,++tick);
                boundary(model,planner,0);
                valid=valid && planner[0xb8/4]==n+1 && (plannerClaimThread==GetCurrentThreadId())==local &&
                    rows[0][1]==A(obs) && rows[1][1]==A(obs) && rows[0][2]==1 && rows[1][2]==1 &&
                    members[0]==A(unit[0]) && members[1]==A(unit[1]);
            }
            QueryPerformanceCounter(&end);
            Check(valid,"native round robin and two ordered claims ran once on the selected thread");
            Check(stop(nullptr)==0,"stop joins planner");
            kntwr_status s={}; Check(ReadState(state,s),"planner status retained");
            const auto* w=s.planner_tail_words;
            Check(w[0]==(local?repeats:0) && w[1]==(local?0:repeats) &&
                  s.ai_completion_words[0]==w[1] && s.ai_completion_words[3]==w[1],
                  "only worker handoffs have matching completion barriers");
            Check(s.ai_ctrl_reuse_words[24]==repeats && s.ai_ctrl_reuse_words[25]==2*repeats &&
                  s.ai_prepass_census_words[1]==(census?repeats:0) && s.ai_prepass_census_words[2]==(census?repeats:0),
                  "planner claim and prepass hooks see the same native scope");
            if(!local) {
                memcpy(reference,s.ai_ctrl_reuse_words+24,sizeof reference); memcpy(referencePlanner,planner,sizeof planner);
            } else Check(!memcmp(reference,s.ai_ctrl_reuse_words+24,sizeof reference) && !memcmp(referencePlanner,planner,sizeof planner),
                         "native planner bytes and claim state hash match worker handoff");
            printf("planner workers=%u census=%d inline=%d mapped_tick_us=%.3f think_us=%u barrier_us=%u calls=%u\n",
                workers,census,local,1e6*(end.QuadPart-begin.QuadPart)/freq.QuadPart/repeats,
                local?w[2]:s.ai_completion_words[1],s.ai_completion_words[4],repeats);
        }
    }
    return failures?1:0;
}
static int AiPrepassFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    root[0x2829c]=1; Put(model,0xB0,A(armyManager));
    const U nodeOriginal=0x7D7BF0+delta, presizeOriginal=0x56A610+delta, walkOriginal=0x702BB0+delta;
    U* presizeSlot=At(0x13247EC); U* walkSlot=At(0x133e2dc);
    for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal && ReadOnly(At(slot)),"prepass node slot holds the pinned 0x7D7BF0 and is read-only before start");
    Check(*presizeSlot==presizeOriginal && ReadOnly(presizeSlot) && *walkSlot==walkOriginal,"presize and walk-state slots pristine before start");
    config.enabled_mask=KNTWR_AI_ASYNC; config.workers=0; config.main_thread_id=GetCurrentThreadId(); config.ai_prepass_flags=0;
    // 1. AI alone: nothing published, row all zero.
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai without prepass flags activates");
    for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal,"no flags leave the node slots untouched");
    Check(*presizeSlot==presizeOriginal && *walkSlot==walkOriginal,"no flags leave the presize and walk slots untouched");
    kntwr_status snapshot={};
    bool zero=ReadState(state,snapshot);
    for(unsigned i=0;i<KNTWR_AI_PREPASS_CENSUS_WORDS;++i) zero=zero && !snapshot.ai_prepass_census_words[i];
    for(unsigned i=0;i<KNTWR_AI_PREPASS_WORDS;++i) zero=zero && !snapshot.ai_prepass_words[i];
    Check(zero,"prepass row is all zero without the flags");
    Check(stop(nullptr)==0,"stop prepass-free generation");
    // 2. Census.
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai prepass census activates");
    const U gate=*At(kPrepassNodeSlots[0]);
    Check(gate!=nodeOriginal && InRuntime(gate),"census node slot holds a runtime gate");
    for(U slot:kPrepassNodeSlots) Check(*At(slot)==gate && ReadOnly(At(slot)),"all ten node slots hold the same read-only gate");
    Check(*walkSlot!=walkOriginal && InRuntime(*walkSlot),"census publishes the walk-state gate");
    Check(*presizeSlot==presizeOriginal,"census alone leaves the presize slot untouched");
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.ai_prepass_census_words[0]==1 && s.ai_prepass_census_words[63]==KNTWR_AI_PREPASS_CENSUS; }),
          "census row publishes version 1 and the latched flag");
    {   // Out of any site-34 scope: the gate tail-jumps the original think (one child with an empty guard, nothing to do).
        static uint8_t nodeBuf[0x200], childBuf[0x100]; static U childList[1];
        childList[0]=A(childBuf); Put(nodeBuf,0x48,1); Put(nodeBuf,0x4C,A(childList));
        const U g=gate; const void* node=nodeBuf; U esiBefore=0, esiAfter=0, ediBefore=0, ediAfter=0;
        __asm {
            pushad
            mov esi, 0x55555555
            mov edi, 0x66666666
            mov esiBefore, esi
            mov ediBefore, edi
            mov ecx, node
            call dword ptr [g]
            mov esiAfter, esi
            mov ediAfter, edi
            popad
        }
        Check(esiAfter==esiBefore && ediAfter==ediBefore,"out-of-scope node gate preserves the callee-saved registers");
        Check(ReadState(state,snapshot) && snapshot.ai_prepass_census_words[2]==0 && snapshot.ai_prepass_census_words[3]==0,
              "out-of-scope node think records nothing");
    }
    Check(stop(nullptr)==0,"stop census generation");
    for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal && ReadOnly(At(slot)),"stop restores every node slot read-only");
    Check(*walkSlot==walkOriginal && *presizeSlot==presizeOriginal,"stop restores the walk-state slot");
    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && snapshot.ai_prepass_census_words[0]==1,"stop retains the census row");
    // 3. Presize alone.
    config.ai_prepass_flags=KNTWR_AI_PRESIZE;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai presize activates");
    Check(*presizeSlot!=presizeOriginal && !InRuntime(*presizeSlot) && ReadOnly(presizeSlot),"presize publishes the PRESIZE clone chain entry read-only");
    for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal,"presize alone leaves the node slots untouched");
    Check(*walkSlot==walkOriginal,"presize alone leaves the walk-state slot untouched");
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.ai_prepass_census_words[0]==1 && s.ai_prepass_census_words[63]==KNTWR_AI_PRESIZE; }),
          "presize row publishes version 1 and the latched flag");
    Check(stop(nullptr)==0 && *presizeSlot==presizeOriginal,"stop restores the presize slot");
    // 4. Both.
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_PRESIZE;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"census+presize activates");
    Check(*presizeSlot!=presizeOriginal && *At(kPrepassNodeSlots[9])!=nodeOriginal,"both sets of slots published");
    Check(stop(nullptr)==0 && *presizeSlot==presizeOriginal && *At(kPrepassNodeSlots[9])==nodeOriginal && *walkSlot==walkOriginal,"stop restores both sets");
    // 5. --ai-poly-shadow / --ai-poly: the observer slot 0x13376FC+0x40 and the walk-state slot are published read-only, the node slots are not, the
    // row publishes version 1 and its mode, stop restores both slots and retains the row; a later generation without the bits zeroes it.
    {
        U* observerSlot=At(0x13376fc+4*16); const U observerOriginal=0x6A95A0+delta;
        Check(*observerSlot==observerOriginal && ReadOnly(observerSlot),"observer slot pristine before the poly modes");
        const U modes[2]={KNTWR_AI_POLY_SHADOW,KNTWR_AI_POLY};
        for(U k=0;k<2;++k) {
            config.ai_prepass_flags=modes[k];
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai poly mode activates");
            Check(*observerSlot!=observerOriginal && InRuntime(*observerSlot) && ReadOnly(observerSlot),"poly publishes the read-only observer gate");
            Check(*walkSlot!=walkOriginal && InRuntime(*walkSlot) && *presizeSlot==presizeOriginal,"poly publishes the walk-state gate, not the presize slot");
            for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal,"poly leaves the node slots untouched");
            bool published=false;
            for(U i=0;i<300 && !published;++i) { if(ReadState(state,snapshot) && snapshot.ai_prepass_words[0]==1 && snapshot.ai_prepass_words[1]==k+1) published=true; else Sleep(10); }
            Check(published,"poly row publishes version 1 and its mode (1 shadow, 2 live)");
            bool censusZero=true; for(unsigned i=0;i<KNTWR_AI_PREPASS_CENSUS_WORDS;++i) censusZero=censusZero && !snapshot.ai_prepass_census_words[i];
            Check(censusZero,"poly leaves the census row zero");
            Check(stop(nullptr)==0 && *observerSlot==observerOriginal && ReadOnly(observerSlot) && *walkSlot==walkOriginal,"stop restores the observer and walk-state slots");
            Check(ReadState(state,snapshot) && snapshot.ai_prepass_words[0]==1,"stop retains the poly row");
        }
        config.ai_prepass_flags=0;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai without prepass flags activates after the poly generations");
        bool rowZero=ReadState(state,snapshot);
        for(unsigned i=0;i<KNTWR_AI_PREPASS_WORDS;++i) rowZero=rowZero && !snapshot.ai_prepass_words[i];
        Check(rowZero && *observerSlot==observerOriginal,"poly row is all zero and the observer slot pristine without the bits");
        Check(stop(nullptr)==0,"stop poly-free generation");
    }
    // 5b. --ai-record-test-shadow / --ai-record-test (on top of --ai-poly): the alternate delegate slot 0x13376EC (= 0x6A99E0) is published read-only
    // next to the default observer slot, both restored by stop; words 32..59 of the prepass row publish version 1 and the mode; a generation without
    // the bits zeroes them.
    {
        U* altSlot=At(0x13376ac+4*16); U* observerSlot=At(0x13376fc+4*16);
        const U altOriginal=0x6A99E0+delta, observerOriginal=0x6A95A0+delta;
        Check(*altSlot==altOriginal && ReadOnly(altSlot),"alternate delegate slot pristine before the record-test modes");
        const U modes[2]={KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST_SHADOW,KNTWR_AI_POLY_SHADOW|KNTWR_AI_RECORD_TEST};
        for(U k=0;k<2;++k) {
            config.ai_prepass_flags=modes[k];
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai record-test mode activates");
            Check(*altSlot!=altOriginal && InRuntime(*altSlot) && ReadOnly(altSlot),"record-test publishes the read-only alternate delegate gate");
            Check(*observerSlot!=observerOriginal && InRuntime(*observerSlot),"record-test keeps the poly observer gate");
            bool published=false;
            for(U i=0;i<300 && !published;++i) {
                if(ReadState(state,snapshot) && snapshot.ai_prepass_words[KNTWR_AI_POLY_WORDS]==1 && snapshot.ai_prepass_words[KNTWR_AI_POLY_WORDS+1]==(k==0?1u:2u)) published=true;
                else Sleep(10);
            }
            Check(published,"record-test row publishes version 1 and its own mode (1 shadow, 2 live)");
            Check(snapshot.ai_prepass_words[0]==1 && snapshot.ai_prepass_words[1]==(k==0?2u:1u),"record-test leaves the poly row mode independent");
            Check(stop(nullptr)==0 && *altSlot==altOriginal && ReadOnly(altSlot) && *observerSlot==observerOriginal,"stop restores the alternate delegate and observer slots");
        }
        config.ai_prepass_flags=KNTWR_AI_POLY;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai poly without record-test bits activates");
        bool recordZero=ReadState(state,snapshot);
        for(unsigned i=0;i<KNTWR_AI_RECORD_TEST_WORDS;++i) recordZero=recordZero && !snapshot.ai_prepass_words[KNTWR_AI_POLY_WORDS+i];
        Check(recordZero && *altSlot==altOriginal,"record-test row is zero and the alternate slot pristine without the bits");
        Check(stop(nullptr)==0,"stop record-test-free generation");
    }
    // 6. --ai-spiral-census / --ai-spiral-cap-m: the observer slot plus the fallback observer (0x1343318 slot 16) and inline controller
    // (0x1349C18 slot 28) gates are published read-only, the walk-state slot is not (R2 routing unchanged); the row publishes version 1 and the
    // cap; stop restores all three slots and retains the row; a generation without the bits zeroes it.
    {
        U* observerSlot=At(0x13376fc+4*16); U* fallbackSlot=At(0x1343318+4*16); U* controllerSlot=At(0x1349c18+4*28);
        const U observerOriginal=0x6A95A0+delta, fallbackOriginal=0x7524A0+delta, controllerOriginal=0x826E80+delta;
        Check(*observerSlot==observerOriginal && *fallbackSlot==fallbackOriginal && *controllerSlot==controllerOriginal &&
              ReadOnly(fallbackSlot) && ReadOnly(controllerSlot),"spiral slots pristine before start");
        const U modes[3]={KNTWR_AI_SPIRAL_CENSUS,200u<<KNTWR_AI_SPIRAL_CAP_SHIFT,KNTWR_AI_POLY|KNTWR_AI_SPIRAL_CENSUS|(20u<<KNTWR_AI_SPIRAL_CAP_SHIFT)};
        const U caps[3]={0,200,20};
        for(U k=0;k<3;++k) {
            config.ai_prepass_flags=modes[k];
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai spiral mode activates");
            Check(*observerSlot!=observerOriginal && InRuntime(*observerSlot) && ReadOnly(observerSlot),"spiral publishes the read-only observer gate");
            Check(*fallbackSlot!=fallbackOriginal && InRuntime(*fallbackSlot) && ReadOnly(fallbackSlot),"spiral publishes the read-only fallback gate");
            Check(*controllerSlot!=controllerOriginal && InRuntime(*controllerSlot) && ReadOnly(controllerSlot),"spiral publishes the read-only controller gate");
            Check((*walkSlot!=walkOriginal)==((modes[k]&KNTWR_AI_POLY)!=0),"spiral alone leaves the walk-state slot untouched");
            for(U slot:kPrepassNodeSlots) Check(*At(slot)==nodeOriginal,"spiral leaves the node slots untouched");
            bool published=false;
            for(U i=0;i<300 && !published;++i) { if(ReadState(state,snapshot) && snapshot.ai_spiral_words[0]==1 && snapshot.ai_spiral_words[1]==caps[k]) published=true; else Sleep(10); }
            Check(published,"spiral row publishes version 1 and the cap");
            Check(stop(nullptr)==0 && *observerSlot==observerOriginal && *fallbackSlot==fallbackOriginal && *controllerSlot==controllerOriginal &&
                  ReadOnly(fallbackSlot) && ReadOnly(controllerSlot) && *walkSlot==walkOriginal,"stop restores the spiral slots");
            Check(ReadState(state,snapshot) && snapshot.ai_spiral_words[0]==1 && snapshot.ai_spiral_words[1]==caps[k],"stop retains the spiral row");
        }
        config.ai_prepass_flags=0;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai without prepass flags activates after the spiral generations");
        bool rowZero=ReadState(state,snapshot);
        for(unsigned i=0;i<KNTWR_AI_SPIRAL_WORDS;++i) rowZero=rowZero && !snapshot.ai_spiral_words[i];
        Check(rowZero && *fallbackSlot==fallbackOriginal && *controllerSlot==controllerOriginal,"spiral row is all zero and its slots pristine without the bits");
        Check(stop(nullptr)==0,"stop spiral-free generation");
    }
    return failures ? 1 : 0;
}
static int AiAsync2Fixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    auto boundary=reinterpret_cast<kntwr_ai_async2_boundary_fn>(GetProcAddress(runtimeModule,"kntwr_ai_async2_boundary"));
    auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    ai2Walk.entry=reinterpret_cast<kntwr_ai_async2_private_entry_fn>(GetProcAddress(runtimeModule,"kntwr_ai_async2_private_entry"));
    Check(boundary!=nullptr && siteCallee!=nullptr && ai2Walk.entry!=nullptr,"ai_async2 lifecycle exports present");
    if(!boundary || !siteCallee || !ai2Walk.entry) return 1;
    root[0x2829c]=0; Put(model,0xB0,A(armyManager));
    config.workers=0; config.main_thread_id=GetCurrentThreadId();
    config.enabled_mask=KNTWR_AI_ASYNC2; Check(start(&config)==1,"ai_async2 without ai is refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2|KNTWR_AI_CTRL; Check(start(&config)==1,"ai_async2 with ai_ctrl is refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2|KNTWR_AI_CENSUS; Check(start(&config)==1,"ai_async2 with ai_census is refused");
    const U destroyOriginal=*Ai2DestroyCell(), walkOriginal=*At(0x133E2DC), observerOriginal=*Ai2ObserverCell(),
            ownerOriginal=*Ai2OwnerCell();
    Check(destroyOriginal==0x69D750+delta && walkOriginal==0x702BB0+delta && observerOriginal==0x6A95A0+delta &&
          ownerOriginal==0x73E180+delta,"pinned originals before start");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai_async2 activates in synchronous mode");
    kntwr_status modeState={};
    Check(ReadState(state,modeState),"AI_ASYNC2 initial generation is readable");
    const U modeGeneration=modeState.generation, modeWorker=modeState.ai_slice_words[7];
    // Probes go in only after the first activation validated and copied the clone sources (0x7D99F0 and 0x6A95A0 are
    // sources); the resident clones call the probed entries as kept externals.
    Check(RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&Ai2FakeThink)) &&
          RedirectImage(0x69D750,reinterpret_cast<const void*>(&Ai2FakeDestroy)) &&
          RedirectImage(0x73E180,reinterpret_cast<const void*>(&Ai2FakeDestroy)) &&
          RedirectImage(0x6A95A0,reinterpret_cast<const void*>(&Ai2FakeObserver)) &&
          RedirectImage(0x7E6C30,reinterpret_cast<const void*>(&Ai2FakeSearchCtor)) &&
          RedirectImage(0x808F90,reinterpret_cast<const void*>(&Ai2RecordLos)),
          "install planner, delegate/owner destructor, observer, search-object ctor and LOS recorder probes");
    Check(InRuntime(*Ai2DestroyCell()) && ReadOnly(Ai2DestroyCell()) && InRuntime(*At(0x133E2DC)) &&
          InRuntime(*Ai2ObserverCell()) && ReadOnly(Ai2ObserverCell()) && InRuntime(*Ai2OwnerCell()) && ReadOnly(Ai2OwnerCell()) &&
          InRuntime(*At(0x1349C18+4*26)) && InRuntime(*At(0x134B48C+4*2)),
          "delegate, owner-destructor, walk-entry and observer slots hold read-only runtime gates");
    Check(InRuntime(siteCallee(33)) && InRuntime(siteCallee(34)),"site 33 join gate and site 34 queueing gate are bound");
    Ai2Planner p={};
    ai2Probe={}; ai2Probe.planner=&p;
    const U owner=GetCurrentThreadId();
    Ai2Mid m={};
    auto tick=[&](Ai2Planner* planner,U delayMs,U options,Ai2Mid* mid) {
        if(planner) p.delayMs=delayMs; // a null-planner tick must not retime a think still queued or running
        if(mid) { const Ai2Mid keep=*mid; *mid={}; mid->planner=&p; mid->sleepMs=keep.sleepMs; mid->destroy=keep.destroy;
                  mid->observer=keep.observer; mid->directSite=keep.directSite; mid->begin=GetTickCount64(); }
        return boundary(model,planner,1,mid ? &Ai2MidTick : nullptr,mid,options);
    };
    // T1: site 34 queues and returns; nothing runs during the admitting tick (published only at its end); the think
    // runs on the AI worker in the inter-tick window. The tick-side observer call keeps the original.
    m={}; m.sleepMs=50; m.observer=true;
    Check(tick(&p,0,0,&m)==1 && m.elapsed<100 && m.thinksAtMid==0,"T1: site 34 queued and returned; no think ran inside the admitting tick");
    Check(Ai2WaitCalls(p,1,3000) && p.thread!=owner,"T1: the think ran once on the AI worker after the tick end");
    CallObserverSlot(); // outside any tick: class other
    Check(ai2ObserverCalls==2 && ai2ObserverThread[0]==owner && ai2ObserverThread[1]==owner,"observer slot: tick and other threads run the original");
    Sleep(50); // let the worker report idle so the next start join counts the batch as complete
    Check(tick(nullptr,0,0,nullptr)==1,"T2: tick start counts the complete batch without stalling");
    // T3/T4: a think longer than the window: the next tick start blocks until it returns (no think crosses into a tick).
    p.entered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    p.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    Check(p.entered && p.release,"create pending-mode-transition planner rendezvous");
    Check(tick(&p,300,0,nullptr)==1 && p.entered && WaitForSingleObject(p.entered,3000)==WAIT_OBJECT_0,
          "T3: long think enters its controlled inter-tick rendezvous");
    root[0x2829c]=1;
    Sleep(80);
    Check(ReadState(state,modeState) && modeState.phase==KNTWR_ACTIVE && modeState.generation==modeGeneration &&
          modeState.ai_slice_words[7]==modeWorker && p.calls==1,
          "pending AI_ASYNC2 batch survives sync-to-async without worker replacement");
    if(p.release) SetEvent(p.release);
    m={};
    Check(tick(nullptr,0,2,&m)==1 && m.thinksAtMid==2 && p.calls==2,"T4: the tick-start lifetime join waited for the whole think");
    // T5/T6: a tick-owner structural writer runs after the start join, never concurrently with the think.
    if(p.entered) ResetEvent(p.entered);
    if(p.release) ResetEvent(p.release);
    Check(tick(&p,150,0,nullptr)==1 && p.entered && WaitForSingleObject(p.entered,3000)==WAIT_OBJECT_0,
          "T5: think enters its controlled inter-tick rendezvous");
    root[0x2829c]=0;
    Sleep(80);
    Check(ReadState(state,modeState) && modeState.phase==KNTWR_ACTIVE && modeState.generation==modeGeneration &&
          modeState.ai_slice_words[7]==modeWorker && p.calls==2,
          "pending AI_ASYNC2 batch survives async-to-sync without worker replacement");
    if(p.release) SetEvent(p.release);
    m={}; m.destroy=true;
    Check(tick(nullptr,0,2,&m)==1 && ai2Probe.calls==1 && ai2Probe.thread==owner && ai2Probe.thinksAtEntry==3 && p.calls==3,
          "T6: tick-side destructor ran only after the think completed");
    if(p.entered) CloseHandle(p.entered);
    if(p.release) CloseHandle(p.release);
    p.entered=p.release=nullptr;
    // T7: a main/render delegate destructor waits for the executing think (owner teardown lease).
    Check(tick(&p,150,0,nullptr)==1,"T7: think queued");
    Ai2TeardownWhileThinking(p,Ai2DestroyCell(),4,4,2,"T7: non-tick delegate destructor blocks until the think returned");
    Check(tick(nullptr,0,0,nullptr)==1,"T8: tick start counts the drained batch as complete");
    // T9: owner teardown while a think runs and a second call of the same batch is still queued: the observer owner
    // destructor (0x1343318 slot 2 -> 0x73E180) enters only after BOTH calls returned -- the queued call holds a raw
    // planner pointer, so waiting for the executing call alone would let it run on a destroyed owner.
    Check(tick(&p,100,1,nullptr)==1,"T9: two thinks queued in one tick");
    Ai2TeardownWhileThinking(p,Ai2OwnerCell(),5,6,3,"T9: owner teardown waits for the whole published batch, not only the executing call");
    Check(tick(nullptr,0,0,nullptr)==1,"T10: drained batch complete at tick start");
    // T11/T12: the worker's own destructor call is marshalled; posted in the window it is served by the next tick start.
    p.destroyFromWorker=1;
    Check(tick(&p,20,0,nullptr)==1,"T11: think queued");
    Sleep(100);
    Check(ai2Probe.calls==3,"T11: the marshalled call waits for a servicing thread");
    Check(tick(nullptr,0,2,nullptr)==1 && ai2Probe.calls==4 && ai2Probe.thread==owner && ai2Probe.thinksAtEntry==6 && p.calls==7,
          "T12: the tick-start join executed the worker's destructor call and drained the think");
    p.destroyFromWorker=0;
    // T13/T14: two admissions in one tick both run in FIFO order (nothing is skipped).
    Check(tick(&p,10,1,nullptr)==1 && Ai2WaitCalls(p,9,3000),"T13: both queued thinks ran");
    Sleep(50);
    Check(tick(nullptr,0,0,nullptr)==1,"T14: complete batch counted at the tick start");
    // T15/T16: watchdog. A join waiting more than 5 s records deadlock_suspected and the sticky fallback; it is not aborted.
    U* handoffSet=ModuleImport(runtimeModule,"SetEvent");
    U* handoffWait=ModuleImport(runtimeModule,"WaitForSingleObject");
    U* handoffUnlock=ModuleImport(runtimeModule,"ReleaseSRWLockExclusive");
    ai2Handoff={}; ai2Handoff.owner=owner; ai2Handoff.worker=p.thread;
    ai2Handoff.drained=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    ai2Handoff.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    ai2Handoff.settled=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE handoffThread=OpenThread(SYNCHRONIZE,FALSE,p.thread);
    const bool handoffReady=handoffSet && handoffWait && handoffUnlock && ai2Handoff.drained &&
                            ai2Handoff.release && ai2Handoff.settled && handoffThread;
    Check(handoffReady,"watchdog handoff has real runtime imports and owned synchronization handles");
    if(!handoffReady) {
        stop(nullptr);
        if(handoffThread) CloseHandle(handoffThread);
        if(ai2Handoff.drained) CloseHandle(ai2Handoff.drained);
        if(ai2Handoff.release) CloseHandle(ai2Handoff.release);
        if(ai2Handoff.settled) CloseHandle(ai2Handoff.settled);
        return 1;
    }
    const U handoffSetOriginal=*handoffSet, handoffWaitOriginal=*handoffWait, handoffUnlockOriginal=*handoffUnlock;
    const bool handoffInstalled=Replace(handoffSet,A(reinterpret_cast<void*>(&Ai2HandoffSetEvent))) &&
        Replace(handoffWait,A(reinterpret_cast<void*>(&Ai2HandoffWait))) &&
        Replace(handoffUnlock,A(reinterpret_cast<void*>(&Ai2HandoffUnlock)));
    Check(handoffInstalled,"install real-call-only drained-worker handoff rendezvous");
    if(handoffInstalled) InterlockedExchange(&ai2Handoff.stage,1);
    Check(tick(&p,5600,0,nullptr)==1,"T15: very long think queued");
    Check(tick(nullptr,0,2,nullptr)==1 && p.calls==10,"T16: the waiting tick-start join was not aborted");
    const bool handoffParked=handoffInstalled && WaitForSingleObject(ai2Handoff.drained,3000)==WAIT_OBJECT_0;
    Check(handoffParked,"T16: worker parks only after signalling drain and releasing the real queue lock");
    if(handoffParked) InterlockedExchange(&ai2Handoff.stage,4);
    // T17: sticky fallback: the planner now runs through the synchronous same-call barrier.
    m={};
    const U fallbackTick=tick(&p,10,0,&m);
    Check(fallbackTick==1 && m.thinksAtMid==11 && p.calls==11,"T17: fallback think completes before site 34 returns");
    if(fallbackTick!=1 || m.thinksAtMid!=11 || p.calls!=11)
        fprintf(stderr,"ai_async2 forced handoff: tick=%u mid=%u calls=%u signals=%ld waits=%ld errors=%ld\n",
                fallbackTick,m.thinksAtMid,p.calls,ai2Handoff.signals,ai2Handoff.waits,ai2Handoff.errors);
    SetEvent(ai2Handoff.release); // also unblock a failed admission or rendezvous before Stop
    Check(handoffParked && ai2Handoff.waits==2 && !ai2Handoff.errors,
          "T17: fallback completes exactly once before the worker consumes its leftover wake and waits again");
    kntwr_status snapshot={};
    Check(stop(nullptr)==0,"ai_async2 generation stops");
    const bool handoffJoined=WaitForSingleObject(handoffThread,5000)==WAIT_OBJECT_0;
    Check(handoffJoined,"handoff worker terminates before imports and synchronization handles are retired");
    if(!handoffJoined) ExitProcess(1); // no executing wrapper may observe retired fixture handles
    InterlockedExchange(&ai2Handoff.stage,0);
    const bool restoredSet=Replace(handoffSet,handoffSetOriginal), restoredWait=Replace(handoffWait,handoffWaitOriginal),
               restoredUnlock=Replace(handoffUnlock,handoffUnlockOriginal);
    Check(restoredSet && restoredWait && restoredUnlock,"restore all real handoff imports after worker drain");
    CloseHandle(handoffThread);
    CloseHandle(ai2Handoff.drained); CloseHandle(ai2Handoff.release); CloseHandle(ai2Handoff.settled);
    Check(*Ai2DestroyCell()==destroyOriginal && ReadOnly(Ai2DestroyCell()) && *At(0x133E2DC)==walkOriginal &&
          *Ai2ObserverCell()==observerOriginal && ReadOnly(Ai2ObserverCell()) && *Ai2OwnerCell()==ownerOriginal &&
          ReadOnly(Ai2OwnerCell()),"stop restores the pinned slot words and their protection");
    Check(ReadState(state,snapshot),"ai_async2 telemetry readable after stop");
    {
        const U* w=snapshot.ai_async2_words;
        const U* q=snapshot.ai_async2_route_words;
        U think=0, overlap=0, join=0, fn=0;
        for(U i=0;i<12;++i) { think+=w[20+i]; overlap+=w[32+i]; join+=w[44+i]; }
        for(U i=26;i<47;++i) fn+=q[i];
        Check(w[0]==3 && w[1]==8 && w[2]==10 && w[3]==0 && w[4]==0 && w[5]==1 && w[19]==0,
              "eight published batches, ten async completions, one fallback join");
        Check(w[6]>=1 && w[7]==1 && w[8]==1,"watchdog recorded deadlock_suspected, sticky fallback and one fallback think");
        Check(w[9]==1 && w[80+5]==1 && w[12]>=w[11],"one worker destructor call marshalled");
        Check(think==10 && overlap==8 && join==8 && w[14]>=5600000u && w[18]>=5000000u,
              "one think sample per async think; one overlap and one join-wait sample per batch");
        Check(w[56+2*5]==2 && w[56+2*5+1]>=50000u && w[89]==2 && w[94]==2,"two owner-teardown leases waited for their batches");
        Check(w[88]==1 && w[92]==0 && w[93]==0,"spotting route reported unresolved; nothing serviced or aborted by stop");
        Check(q[0]==3 && q[1]==2 && q[2]==17 && q[3]==10 && q[4]==8 && q[6]==0 && q[7]==0,"route row: ticks, queued, batches");
        Check(q[8]==8 && q[9]==4 && q[10]==1 && q[16]==0,"four batches complete before the next tick start; one start-join marshal service");
        Check(q[11]==4 && q[12]>=5600000u && q[13]>=5000000u && q[14]==16 && q[15]==16,
              "four tick-start stalls reported separately (last at tick 16); fallback at tick 16");
        Check(q[18]==0 && q[19]==0 && q[20]==0 && q[21]==0 && q[22]==0 && q[23]==0 && q[24]==1 && q[25]==1,
              "route matrix: one tick and one other observer call, no walk-slot entry");
        Check(fn==0 && q[47+9]==1 && q[60]==0 && q[64]==0,"no private clone entered, pin 9 marshalled once, no scratch constructed");
        printf("ai_async2 fixture: max_think_us=%u start_stalls=%u start_stall_sum_us=%u marshal_wait_max_us=%u deadlock=%u\n",
               w[14],q[11],q[12],w[12],w[6]);
    }

    // Second generation: the fallback is sticky only for its generation; the AI-thread private walk runs on the real
    // clones against a synthetic tree while the original scratch is continuously rewritten by another thread; then the
    // generation stops with a worker marshal pending and no tick to service it.
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"second ai_async2 generation activates");
    Check(ai2CtorCalls==0,"no private search object is constructed at activation");
    Ai2BuildTree();
    Check(ai2Walk.entry(KNTWR_CLONE_AI2_WALK)==0,"private clone entries are refused to a non-worker thread");
    m={};
    Check(tick(&p,10,0,&m)==1 && m.thinksAtMid==11 && Ai2WaitCalls(p,12,3000),"new generation queues asynchronously again");
    Check(tick(nullptr,0,0,nullptr)==1,"second generation joins its first batch");
    Ai2FillSentinels();
    ai2MutatorStop=0; ai2MutatorPasses=0; ai2MutatorClobbers=0;
    HANDLE mutator=CreateThread(nullptr,0,Ai2Mutator,nullptr,0,nullptr);
    { const ULONGLONG end=GetTickCount64()+1000; while(mutator && ai2MutatorPasses<2 && GetTickCount64()<end) Sleep(1); }
    p.walk=1;
    Check(mutator && tick(&p,0,0,nullptr)==1 && tick(nullptr,0,0,nullptr)==1 && p.calls==13,"walk think queued and joined");
    p.walk=0;
    const LONG passes=ai2MutatorPasses;
    InterlockedExchange(&ai2MutatorStop,1);
    if(mutator) { WaitForSingleObject(mutator,5000); CloseHandle(mutator); }
    Check(ai2Walk.thread==p.thread && ai2Walk.thread!=owner && ai2Walk.walkEntry && ai2Walk.walkEntry!=0x7F1D40+delta &&
          ai2Walk.observerEntry && ai2Walk.badEntry==0,"the AI worker inside a think receives the private walk and observer entries");
    Check(ai2Walk.correct==kAi2WalkIterations && ai2Walk.wrong==0,
          "every private walk gathered exactly the expected owners (partial, contained, rejected nodes; mask, predicate, LOS flag)");
    Check(passes>0 && ai2MutatorClobbers==0 && Ai2SentinelMismatches()==0,
          "the private walk never wrote the original search objects, walk/gather/lookup vectors or observer object");
    const U congruent[3]={0x15AFBA8u&15u,0x15AFCA8u&15u,0x150B5F8u&15u}, originals[3]={0x15AFBA8,0x15AFCA8,0x150B5F8};
    bool constructed=ai2CtorCalls==3;
    for(U i=0;constructed && i<3;++i)
        constructed=ai2CtorThread[i]==p.thread && (ai2CtorSelf[i]&15u)==congruent[i] && InRuntime(ai2CtorSelf[i]) &&
                    ai2CtorSelf[i]!=A(At(originals[i]));
    Check(constructed,"the three private search objects were constructed once, lazily, on the AI worker, congruent mod 16");
    // Stop with an inter-tick marshal pending and the receivers still bound: no tick comes, so the stopping thread
    // services the call itself after the grace period; the think returns and stop completes.
    p.destroyFromWorker=1;
    Check(tick(&p,0,0,nullptr)==1,"stop-pending: think queued");
    Sleep(100);
    Check(ai2Probe.calls==4 && p.calls==13,"stop-pending: the worker is blocked in its marshalled call");
    const ULONGLONG stopBegin=GetTickCount64();
    Check(stop(nullptr)==0 && GetTickCount64()-stopBegin<5000,"stop-pending: stop drains the pending marshal instead of timing out");
    Check(ai2Probe.calls==5 && ai2Probe.thread!=owner && ai2Probe.thread!=p.thread && p.calls==14,
          "stop-pending: the stopping thread executed the call while the receivers were bound; the think returned");
    p.destroyFromWorker=0;
    Check(*Ai2DestroyCell()==destroyOriginal && *Ai2OwnerCell()==ownerOriginal && *Ai2ObserverCell()==observerOriginal,
          "stop-pending: slots restored after the drain");
    Check(ReadState(state,snapshot),"second generation telemetry readable");
    {
        const U* w=snapshot.ai_async2_words;
        const U* q=snapshot.ai_async2_route_words;
        U otherFn=0;
        for(U i=26;i<47;++i) if(i!=29 && i!=30 && i!=45) otherFn+=q[i];
        Check(w[7]==0 && w[1]==3 && w[2]==3 && w[92]==1 && w[93]==0,"fallback reset at activation; three batches; one stop-serviced marshal");
        Check(q[29]==kAi2WalkIterations && q[30]==kAi2WalkIterations && q[45]==9*kAi2WalkIterations && otherFn==0,
              "route counters: one AI2_WALK and AI2_GATHER entry per walk, nine AI2_809110 node visits per walk");
        Check(q[64]==3 && q[63]>=6 && q[62]>=6 && w[90]==2 && w[91]==1,"private vectors grew in the private images; scratch constructed");
    }
    // Third generation: the battle disappears (world unbound) with a worker marshal pending. The monitor's world-loss
    // deactivation aborts the call (EAX = 0, the original is NOT executed on destroyed receivers) so the think returns.
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"third ai_async2 generation activates");
    p.destroyFromWorker=1;
    Check(tick(&p,0,0,nullptr)==1,"world-loss: think queued");
    Sleep(100);
    Check(ai2Probe.calls==5 && p.calls==14,"world-loss: the worker is blocked in its marshalled call");
    Put(model,0,0); // the model no longer names the root: the battle is gone
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_WAITING_BATTLE; }) && Ai2WaitCalls(p,15,3000),
          "world-loss: the monitor deactivated and the think returned");
    Check(ai2Probe.calls==5,"world-loss: the aborted call never executed the destructor");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.ai_async2_words[93]==1 && snapshot.ai_async2_words[92]==0,
          "world-loss: one aborted marshal recorded; stop succeeds");
    Put(model,0,A(root));
    p.destroyFromWorker=0;

    // Fourth generation: direct-call owner-teardown gates (0x8254D0 and 0x69C720, 19 rel32 call/jmp sites), same-tick
    // staged-then-teardown publish order, and coexistence with --brain-target-cull and --ai-claim-once.
    Check(Ai2DirectSitesState(false),"stop restored all 19 direct-call teardown sites to their stock targets");
    Check(RedirectImage(0x8254D0,reinterpret_cast<const void*>(&Ai2FakeDirectDestroy)) &&
          RedirectImage(0x69C720,reinterpret_cast<const void*>(&Ai2FakeDirectDestroy)),
          "install direct-call operation (0x8254D0) and delegate (0x69C720) destructor probes");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2;
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL|KNTWR_AI_CLAIM_ONCE;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),
          "fourth ai_async2 generation activates with brain-target-cull and ai-claim-once");
    Check(Ai2DirectSitesState(true),"activation retargets all 19 direct-call/jmp teardown sites into runtime gates");
    // Direct-call teardown on a non-tick thread with NO think in flight: immediate execution under lease.
    {
        DWORD helperId=0;
        HANDLE h1=CreateThread(nullptr,0,Ai2DirectDestroyHelper,reinterpret_cast<void*>(static_cast<uintptr_t>(0x73924Cu)),0,&helperId);
        Check(h1 && WaitForSingleObject(h1,3000)==WAIT_OBJECT_0,"direct 0x8254D0 teardown with no think in flight completes immediately");
        if(h1) CloseHandle(h1);
        Check(ai2Probe.calls==6 && ai2Probe.thinksAtEntry==15 && ai2Probe.thread==helperId,
              "direct 0x8254D0 no-flight call ran on the helper thread");
        HANDLE h2=CreateThread(nullptr,0,Ai2DirectDestroyHelper,reinterpret_cast<void*>(static_cast<uintptr_t>(0x825AECu)),0,&helperId);
        Check(h2 && WaitForSingleObject(h2,3000)==WAIT_OBJECT_0,"direct 0x69C720 teardown with no think in flight completes immediately");
        if(h2) CloseHandle(h2);
        Check(ai2Probe.calls==7 && ai2Probe.thinksAtEntry==15 && ai2Probe.thread==helperId,
              "direct 0x69C720 no-flight call ran on the helper thread");
    }
    // Non-tick direct-call teardown DURING an in-flight two-think batch: 0x8254D0 call site (0x73924C), 0x8254D0 tail-jmp
    // site (0x739439), and 0x69C720 call site (0x825AEC) must each block until the whole published batch has drained.
    Check(tick(&p,100,1,nullptr)==1,"direct 0x8254D0 call-site: two thinks queued in one tick");
    Ai2DirectTeardownWhileThinking(p,0x73924C,17,17,8,"direct 0x8254D0 call site (0x73924C) waits for the whole published batch");
    Check(tick(nullptr,0,0,nullptr)==1,"direct 0x8254D0 call-site batch joined at tick start");
    Check(tick(&p,100,1,nullptr)==1,"direct 0x8254D0 jmp-site: two thinks queued in one tick");
    Ai2DirectTeardownWhileThinking(p,0x739439,19,19,9,"direct 0x8254D0 tail-jmp site (0x739439) waits for the whole published batch");
    Check(tick(nullptr,0,0,nullptr)==1,"direct 0x8254D0 jmp-site batch joined at tick start");
    Check(tick(&p,100,1,nullptr)==1,"direct 0x69C720 call-site: two thinks queued in one tick");
    Ai2DirectTeardownWhileThinking(p,0x825AEC,21,21,10,"direct 0x69C720 call site (0x825AEC) waits for the whole published batch");
    Check(tick(nullptr,0,0,nullptr)==1,"direct 0x69C720 call-site batch joined at tick start");
    // Same-tick staged-then-teardown: a think staged at site 34 earlier in the SAME tick is published and joined by a
    // subsequent tick-owner KDestroy before the destructor body runs (synchronous order, counted in word 95).
    m={}; m.directSite=0x73924C;
    Check(tick(&p,20,0,&m)==1 && m.thinksAtMid==21 && ai2Probe.calls==11 && ai2Probe.thread==owner &&
          ai2Probe.thinksAtEntry==22 && p.calls==22,
          "same-tick staged think is published and completed before tick-owner direct teardown enters");
    Check(stop(nullptr)==0 && Ai2DirectSitesState(false),"fourth generation stops and restores all 19 direct-call sites");
    Check(ReadState(state,snapshot) && snapshot.ai_async2_words[94]==5 && snapshot.ai_async2_words[95]==1,
          "fourth generation recorded 5 owner-teardown leases and 1 staged-teardown publish");
    config.ai_ctrl_flags=0;

    // Fifth & sixth generations: repeated battle start/stop cycles and determinism under artificial worker delay.
    // Two runs of the same 5-tick scripted admission sequence (flags 1, 0, 1, 1, 0; options 0, 1, 0, 1, 0 -> 7 thinks):
    // Run 0 uses 0 ms worker delay with a 30 ms inter-tick gap (0 seam stalls); Run 1 injects 35 ms worker delay per think
    // with 0 ms inter-tick gap (every batch spans the window and blocks the tick-start seam). Both runs must produce
    // byte-identical per-tick (calls, hash) observations at every tick seam and reset cleanly across start/stop cycles.
    U traceCalls[2][6]={}, traceHash[2][6]={}, runStalls[2]={}, runComplete[2]={};
    const U scriptFlags[5]={1,0,1,1,0}, scriptOpts[5]={0,1,0,1,0};
    for(U run=0;run<2;++run) {
        p={}; p.hash=2166136261u;
        ai2Probe={}; ai2Probe.planner=&p;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask) && Ai2DirectSitesState(true),
              "determinism cycle: generation activates and installs all 19 direct-call gates");
        Check(ReadState(state,snapshot) && snapshot.ai_async2_words[1]==0 && snapshot.ai_async2_words[2]==0 &&
              snapshot.ai_async2_words[94]==0 && snapshot.ai_async2_words[95]==0,
              "determinism cycle: owner and schedule counters reset at activation");
        for(U t=0;t<5;++t) {
            p.delayMs=run ? 35u : 0u;
            m={}; m.planner=&p; m.begin=GetTickCount64();
            Check(boundary(model,&p,scriptFlags[t],&Ai2MidTick,&m,scriptOpts[t])==1,"determinism cycle: scripted tick");
            traceCalls[run][t]=m.thinksAtMid;
            traceHash[run][t]=m.hashAtMid;
            if(!run) Sleep(30);
        }
        m={}; m.planner=&p; m.begin=GetTickCount64();
        Check(boundary(model,nullptr,0,&Ai2MidTick,&m,0)==1,"determinism cycle: final join tick");
        traceCalls[run][5]=m.thinksAtMid;
        traceHash[run][5]=m.hashAtMid;
        Check(stop(nullptr)==0 && Ai2DirectSitesState(false) &&
              *Ai2DestroyCell()==destroyOriginal && *Ai2OwnerCell()==ownerOriginal && *Ai2ObserverCell()==observerOriginal,
              "determinism cycle: stop restores all 19 direct sites and all pinned vtable slots");
        Check(ReadState(state,snapshot),"determinism cycle: telemetry readable after stop");
        runStalls[run]=snapshot.ai_async2_route_words[11];
        runComplete[run]=snapshot.ai_async2_route_words[9];
    }
    Check(runComplete[0]==5 && runStalls[0]==0 && runStalls[1]==5,
          "determinism cycle: fast run completed all 5 batches in-window; slow run stalled at all 5 tick-start seams");
    Check(traceCalls[0][5]==7 && memcmp(traceCalls[0],traceCalls[1],sizeof(traceCalls[0]))==0 &&
          memcmp(traceHash[0],traceHash[1],sizeof(traceHash[0]))==0,
          "determinism cycle: per-tick think counts and stateful hashes are byte-identical regardless of worker delay");
    return failures ? 1 : 0;
}

// ---- KNTWR_AI_ASYNC2 deferred schedule (--ai-deferred) -------------------------------------------------------------------
// A synthetic planner (P+9C/A0 node list, P+B0/B4 second array, P+B8 round-robin counter, P->vt+8->+64->+80 full-walk
// gate) whose node bodies record their order. 0x7CD010 / 0x7CCF80 are redirected in the owned image to recorders;
// decomposable nodes carry 0x7D7BF0 in their think slot (redirected to a trap: the driver must never call it), whole
// nodes a recording think. Every tick's callback appends a tick marker after the start seam joined the slice, so the
// log is the exact interleaving of slices and ticks. The scenario runs under four perturbations (workers 1/8, sleeps in
// the worker's node bodies, sleeps on the tick thread) and must produce the identical log and counters each time.
struct DfChild { U vtable, id, pad[10], f30, pad2[3], f40, marshal; };
struct DfNode { U vtable, id, current, pad[15], childCount, children, pendingCount, pending[4], childArray[4]; };
static_assert(offsetof(DfChild,f30)==0x30 && offsetof(DfChild,f40)==0x40 && offsetof(DfNode,childCount)==0x48 &&
              offsetof(DfNode,children)==0x4C, "synthetic planner node layouts");
static char dfLog[4096];
static size_t dfLen;
static volatile LONG dfCalls, dfOverlaps, dfThinkBodyCalls, dfPlannerCalls;
static U dfChildSleepMs, dfMidSleepMs, dfWorkerThread, dfDestroyThread;
static void DfNote(const char* format,U value) {
    if(dfLen<sizeof(dfLog)) dfLen+=static_cast<size_t>(_snprintf_s(dfLog+dfLen,sizeof(dfLog)-dfLen,_TRUNCATE,format,value));
    InterlockedIncrement(&dfCalls);
}
static void __fastcall DfPassA(DfNode* n,void*) { dfWorkerThread=GetCurrentThreadId(); DfNote(" A%u",n->id); }
static void __fastcall DfPassB(DfNode* n,void*) { DfNote(" B%u",n->id); }
static void __fastcall DfGenerate(DfNode* n,void*) {
    DfNote(" G%u",n->id);
    for(U i=0;i<n->pendingCount;++i) n->childArray[i]=n->pending[i];
    n->childCount=n->pendingCount; n->children=A(n->childArray);
}
static U __fastcall DfCurrent(DfNode* n,void*) { return n->current; }
static void __fastcall DfWhole(DfNode* n,void*) { DfNote(" W%u",n->id); if(dfChildSleepMs) Sleep(dfChildSleepMs); }
static void __fastcall DfChildThink(DfChild* c,void*) {
    DfNote(" C%u",c->id);
    if(dfChildSleepMs) Sleep(dfChildSleepMs);
    if(c->marshal) CallDestroySlot(); // worker-side delegate destruction inside a slice: marshalled to the next seam
}
static void* __fastcall DfDestroy(void* self,void*,U) { dfDestroyThread=GetCurrentThreadId(); DfNote(" D",0); return self; }
static void __fastcall DfThinkBody(void*,void*) { InterlockedIncrement(&dfThinkBodyCalls); }
static void __fastcall DfPlannerBody(void*,void*,U) { InterlockedIncrement(&dfPlannerCalls); }
static U dfDecomposableVt[11], dfWholeVt[11], dfChildVt[11], dfPlannerVt[4], dfGateA[32], dfGateB[40];
static DfNode dfNodes[5]; // N0..N3 (array 1), M0 (array 2, id 10)
static DfChild dfChildren[5]; // 11, 12 (flags zero), 13 of N1; 21, 22 of M0
static U dfArray1[4], dfArray2[1], dfPlanner[0x40];
static void DfBuild() {
    dfDecomposableVt[0]=A(reinterpret_cast<const void*>(&DfGenerate)); dfDecomposableVt[4]=0x7D7BF0+delta;
    dfDecomposableVt[8]=A(reinterpret_cast<const void*>(&DfCurrent));
    dfWholeVt[4]=A(reinterpret_cast<const void*>(&DfWhole)); dfWholeVt[8]=A(reinterpret_cast<const void*>(&DfCurrent));
    dfChildVt[10]=A(reinterpret_cast<const void*>(&DfChildThink));
    const U childIds[5]={11,12,13,21,22};
    for(U i=0;i<5;++i) { dfChildren[i]={}; dfChildren[i].vtable=A(dfChildVt); dfChildren[i].id=childIds[i]; dfChildren[i].f30=i==1 ? 0 : 1; }
    const U nodeIds[5]={0,1,2,3,10};
    for(U i=0;i<5;++i) { dfNodes[i]={}; dfNodes[i].vtable=A(i==3 ? dfWholeVt : dfDecomposableVt); dfNodes[i].id=nodeIds[i]; }
    dfNodes[0].current=1;
    dfNodes[1].pendingCount=3; for(U i=0;i<3;++i) dfNodes[1].pending[i]=A(&dfChildren[i]);
    dfNodes[4].pendingCount=2; dfNodes[4].pending[0]=A(&dfChildren[3]); dfNodes[4].pending[1]=A(&dfChildren[4]);
    for(U i=0;i<4;++i) dfArray1[i]=A(&dfNodes[i]);
    dfArray2[0]=A(&dfNodes[4]);
    memset(dfPlanner,0,sizeof(dfPlanner)); memset(dfGateA,0,sizeof(dfGateA)); memset(dfGateB,0,sizeof(dfGateB));
    dfPlannerVt[2]=A(dfGateA); dfGateA[0x64/4]=A(dfGateB); dfGateB[0x80/4]=0; // full walk enabled
    dfPlanner[0]=A(dfPlannerVt);
    dfPlanner[0x9C/4]=4; dfPlanner[0xA0/4]=A(dfArray1); dfPlanner[0xB0/4]=1; dfPlanner[0xB4/4]=A(dfArray2); dfPlanner[0xB8/4]=0;
    dfLen=0; dfLog[0]=0; dfCalls=dfOverlaps=0;
}
// Tick-thread callback (after site 34): the marker, an optional sleep that must not overlap any node body, and the
// scheduled mutations of the live planner state between slices.
static void __stdcall DfMid(void* raw) {
    const U tick=*static_cast<U*>(raw);
    const LONG before=dfCalls;
    DfNote(" T%u",tick);
    if(dfMidSleepMs) Sleep(dfMidSleepMs);
    if(tick==3) { dfNodes[4].childArray[0]=A(&dfChildren[4]); dfNodes[4].childCount=1; } // M0 loses child 21
    if(tick==5) { dfArray1[2]=A(&dfNodes[3]); dfPlanner[0x9C/4]=3; }                     // N2 leaves the node list
    if(tick==7) dfChildren[4].marshal=1;
    if(tick==8) dfChildren[4].marshal=0;
    if(dfCalls!=before+1) InterlockedIncrement(&dfOverlaps);
}
static const char kDfExpected[]=
    " T1 A0 A1 A2 A3 B0 B1 B2 B3 G1 B1 C11 T2 C13 G10 B10 T3 C22 T4 A0 A1 A2 A3 B0 B1 B2 B3 C11 C13 T5 W3"
    " T6 A0 A1 A3 B0 B1 B3 W3 C22 T7 A0 A1 A3 B0 B1 B3 C22 D T8 A0 A1 A3 B0 B1 B3 C11 C13 T9"
    " T10 A0 A1 A3 B0 B1 B3 W3 C22 T11";
// Deferred-row words that are functions of the schedule only (everything except the timing words).
static const U kDfDeterministic[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,21,24,25,26,27,28,29,30,31,39,40,41,42,43,
                                   44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59};
static int AiDeferredFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    auto boundary=reinterpret_cast<kntwr_ai_async2_boundary_fn>(GetProcAddress(runtimeModule,"kntwr_ai_async2_boundary"));
    auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    Check(boundary!=nullptr && siteCallee!=nullptr,"ai_deferred lifecycle exports present");
    if(!boundary || !siteCallee) return 1;
    root[0x2829c]=1; Put(model,0xB0,A(armyManager));
    config.workers=0; config.main_thread_id=GetCurrentThreadId();
    const U deferred=1u|(2u<<KNTWR_AI_DEFERRED_BUDGET_SHIFT);
    config.enabled_mask=KNTWR_AI_ASYNC; config.ai_deferred=deferred;
    Check(start(&config)==1,"ai_deferred without ai_async2 is refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2|KNTWR_AI_CTRL; Check(start(&config)==1,"ai_deferred with ai_ctrl is refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2|KNTWR_AI_CENSUS; Check(start(&config)==1,"ai_deferred with ai_census is refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2;
    config.ai_deferred=2u<<KNTWR_AI_DEFERRED_BUDGET_SHIFT; Check(start(&config)==1,"K = 0 is refused");
    config.ai_deferred=(KNTWR_AI_DEFERRED_MAX_K+1)|(2u<<KNTWR_AI_DEFERRED_BUDGET_SHIFT); Check(start(&config)==1,"K above the maximum is refused");
    config.ai_deferred=1u; Check(start(&config)==1,"budget 0 is refused");
    config.ai_deferred=deferred|0x1000000u; Check(start(&config)==1,"unknown ai_deferred bits are refused");
    const U destroyOriginal=*Ai2DestroyCell();
    U tickIndex=0, gapMs=0;
    auto tick=[&](U* planner,U flag,U options) {
        if(gapMs) Sleep(gapMs); // a long inter-tick window: slices finish before the seam instead of stalling it
        ++tickIndex;
        return boundary(model,planner,flag,&DfMid,&tickIndex,options);
    };
    kntwr_status reference={};
    char referenceLog[sizeof(dfLog)]={};
    // workers, sleep in the worker's node bodies, sleep on the tick thread, sleep between ticks
    struct Run { U workers, childSleepMs, midSleepMs, gapMs; };
    const Run runs[5]={{1,0,0,0},{8,0,0,0},{1,15,0,0},{8,0,15,0},{8,0,0,20}};
    for(U r=0;r<5;++r) {
        config.workers=runs[r].workers; config.ai_deferred=deferred;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"ai_deferred generation activates");
        if(r==0) {
            // Probes go in only after the first activation validated and copied the clone sources.
            Check(RedirectImage(0x7CD010,reinterpret_cast<const void*>(&DfPassA)) &&
                  RedirectImage(0x7CCF80,reinterpret_cast<const void*>(&DfPassB)) &&
                  RedirectImage(0x7D7BF0,reinterpret_cast<const void*>(&DfThinkBody)) &&
                  RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&DfPlannerBody)) &&
                  RedirectImage(0x69D750,reinterpret_cast<const void*>(&DfDestroy)),
                  "install node-body, think-body trap, planner trap and destructor probes");
            Check(InRuntime(siteCallee(34)) && InRuntime(*Ai2DestroyCell()),"site 34 and the delegate destructor slot are gated");
        }
        DfBuild(); tickIndex=0;
        dfChildSleepMs=runs[r].childSleepMs; dfMidSleepMs=runs[r].midSleepMs; gapMs=runs[r].gapMs;
        const U owner=GetCurrentThreadId();
        U* p=dfPlanner;
        Check(tick(p,0,0)==1,"tick 1: site 34 admits; the think is deferred");
        tick(p,1,0);  // busy refusal; the refused full-walk flag is owed
        tick(p,0,0);  // busy refusal; M0 loses child 21 between slices
        tick(p,0,0);  // think 1 consumed late (3 ticks); think 2 admitted with the owed full walk
        tick(p,0,0);  // busy refusal; N2 leaves the node list between slices
        tick(p,0,0);  // think 2 consumed late (2 ticks); think 3 admitted, finishes in one slice
        tick(p,0,0);  // think 3 consumed on time; think 4 marshals the destructor from its slice
        tick(p,0,0);  // the seam served the marshal; think 4 consumed on time; think 5 blocks on the budget
        tick(nullptr,0,0); // planner not presented: think 5 is abandoned before the slice
        tick(p,0,1);  // think 6 admitted, the second same-tick admission is a busy refusal
        tick(nullptr,0,0); // think 6 consumed on time
        Check(stop(nullptr)==0,"ai_deferred generation stops");
        Check(*Ai2DestroyCell()==destroyOriginal && ReadOnly(Ai2DestroyCell()),"stop restores the gated destructor slot");
        kntwr_status snapshot={};
        Check(ReadState(state,snapshot),"ai_deferred telemetry readable after stop");
        Check(dfLen<sizeof(dfLog) && !strcmp(dfLog,kDfExpected),"node order and slice/tick interleaving match the driver contract");
        if(strcmp(dfLog,kDfExpected)) fprintf(stderr,"run %u log:%s\n",r,dfLog);
        Check(dfOverlaps==0,"no node body ran while a tick was in progress");
        Check(dfThinkBodyCalls==0 && dfPlannerCalls==0,"the driver never entered 0x7D7BF0 or the whole planner 0x7D99F0");
        Check(dfWorkerThread && dfWorkerThread!=owner && dfDestroyThread==owner,"node bodies ran on the AI worker; the marshal was served by the tick");
        const U* d=snapshot.ai_deferred_words;
        Check(d[0]==1 && d[1]==1 && d[2]==2 && d[3]==6 && d[4]==4 && d[5]==0,"admitted 6, busy refusals 4, K=1, B=2");
        Check(d[6]==5 && d[7]==3 && d[8]==2 && d[9]==1 && d[10]==0,"consumed 5 (3 on time, 2 late); one think abandoned unseen");
        Check(d[11]==9 && d[12]==4 && d[13]==1 && d[14]==2 && d[15]==1 && d[16]==0,
              "9 slices, 4 budget hits; one node skipped and two relocated on resume; one child skipped");
        Check(d[17]+d[18]==9 && d[21]==1 && d[24]==1 && d[25]==0,"every slice joined at a seam; one seam marshal service; one carried flag");
        Check(d[26]==20 && d[27]==22 && d[28]==12 && d[29]==2 && d[30]==10 && d[31]==3,"per-kind node calls");
        Check(d[41]==3 && d[42]==3 && d[40]==11 && d[43]==0,"spanned max 3, slices max 3, last consumption at tick 11, nothing outstanding");
        Check(d[44]==3 && d[45]==1 && d[46]==1 && d[52]==3 && d[53]==1 && d[54]==1,"histograms of ticks spanned and slices per think");
        Check(snapshot.ai_async2_route_words[1]==3 && snapshot.ai_async2_words[1]==9 && snapshot.ai_async2_words[2]==9 &&
              snapshot.ai_async2_words[6]==0,"route schedule 3; one dispatch and one completion per slice; no watchdog");
        printf("ai_deferred fixture run %u (workers=%u child_sleep=%u mid_sleep=%u gap=%u): slices=%u slice_max_us=%u "
               "slice_sum_us=%u seam_waits=%u seam_complete=%u seam_wait_sum_us=%u unit_max_us=%u\n",r,runs[r].workers,
               runs[r].childSleepMs,runs[r].midSleepMs,runs[r].gapMs,d[11],d[22],d[23],d[17],d[18],d[19],d[38]);
        if(r==0) { reference=snapshot; memcpy(referenceLog,dfLog,sizeof(dfLog)); continue; }
        bool same=!strcmp(referenceLog,dfLog);
        for(U w:kDfDeterministic) same=same && reference.ai_deferred_words[w]==d[w];
        Check(same,"identical log, consumption hash and schedule counters under scheduling perturbations and worker counts");
    }
    // K = 2, B = 1: a finished think is consumed only at the seam two ticks after its admission; the planner is busy in
    // between. Stop with a think parked between slices (no native frame) completes and drops it.
    {
        static DfNode x={};
        static U arrayX[1];
        DfBuild(); x={}; x.vtable=A(dfWholeVt); x.id=9; arrayX[0]=A(&x);
        dfPlanner[0x9C/4]=1; dfPlanner[0xA0/4]=A(arrayX); dfPlanner[0xB0/4]=1; dfPlanner[0xB4/4]=A(arrayX);
        dfChildSleepMs=dfMidSleepMs=0; gapMs=0; tickIndex=0;
        config.workers=1; config.ai_deferred=2u|(1u<<KNTWR_AI_DEFERRED_BUDGET_SHIFT);
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"K=2 generation activates");
        for(U t=0;t<4;++t) tick(dfPlanner,0,0);
        Sleep(50);
        const ULONGLONG stopBegin=GetTickCount64();
        Check(stop(nullptr)==0 && GetTickCount64()-stopBegin<5000,"stop with a think parked between slices completes");
        kntwr_status snapshot={};
        Check(ReadState(state,snapshot),"K=2 telemetry readable");
        const U* d=snapshot.ai_deferred_words;
        Check(!strcmp(dfLog," T1 A9 B9 W9 T2 W9 T3 A9 B9 W9 T4 W9"),"K=2: two slices per think, consumption at the second seam");
        if(strcmp(dfLog," T1 A9 B9 W9 T2 W9 T3 A9 B9 W9 T4 W9")) fprintf(stderr,"K=2 log:%s\n",dfLog);
        Check(d[1]==2 && d[2]==1 && d[3]==2 && d[4]==2 && d[6]==1 && d[7]==1 && d[8]==0 && d[11]==4 && d[12]==2 &&
              d[45]==1 && d[53]==1 && d[40]==3,"K=2: admitted 2, busy 2, one on-time consumption spanning 2 ticks after 2 slices");
    }
    return failures ? 1 : 0;
}

// --grid-probation: the real runtime's vectored handler traps, logs and resumes accesses to a synthetic
// PAGE_NOACCESS range armed through the same handler path the owner window uses for the native cell heads.
typedef U (__stdcall *kntwr_grid_probation_probe_fn)(void* base,U bytes);
static __declspec(noinline) U ProbationRead(const volatile U* p) { return *p; }
static __declspec(noinline) void ProbationWrite(volatile U* p,U value) { *p=value; }
// Distinct instruction (different displacement) so the foreign-thread trap forms its own {EIP, caller} row.
static __declspec(noinline) U ProbationReadNext(const volatile U* p) { return p[1]; }
static DWORD WINAPI ProbationReader(void* raw) { return ProbationReadNext(static_cast<const volatile U*>(raw)); }
static volatile LONG probationSpinStop;
static DWORD WINAPI ProbationSpinReader(void* raw) { // keeps faulting while the main thread toggles and retires
    U sum=0;
    while(!probationSpinStop) sum^=ProbationReadNext(static_cast<const volatile U*>(raw));
    return sum&1;
}
static volatile LONG probationGate, probationReady;
static DWORD WINAPI ProbationGatedReader(void* raw) { // spin-gate: both threads' faults land before any restore
    InterlockedIncrement(&probationReady);
    while(!probationGate) YieldProcessor();
    return ProbationReadNext(static_cast<const volatile U*>(raw));
}
static U PageProtection(const void* p) { MEMORY_BASIC_INFORMATION m={}; return VirtualQuery(p,&m,sizeof(m)) ? m.Protect : 0; }
static int GridProbationFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    auto probe=reinterpret_cast<kntwr_grid_probation_probe_fn>(GetProcAddress(runtimeModule,"kntwr_grid_probation_probe"));
    Check(probe!=nullptr,"grid probation probe export present");
    if(!probe) return 1;
    root[0x2829c]=1; BindLocoScene(true);
    config.enabled_mask=KNTWR_LOCO; config.workers=2; config.main_thread_id=GetCurrentThreadId();
    const U owned=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES;
    config.loco_flags=owned|KNTWR_LOCO_GRID_PROBATION; Check(start(&config)==1,"probation without the owned grid is refused");
    config.enabled_mask=KNTWR_LOCO|KNTWR_BALLISTICS; config.loco_flags=owned|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_PROBATION;
    Check(start(&config)==1,"probation with the ballistics query cache is refused");
    config.enabled_mask=KNTWR_BATCH64; config.loco_flags=KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_PROBATION;
    Check(start(&config)==1,"probation without the loco feature is refused");
    U* pages=static_cast<U*>(VirtualAlloc(nullptr,4*4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(pages!=nullptr,"synthetic probation pages allocated");
    if(!pages) return 1;
    for(U i=0;i<4*1024;++i) pages[i]=0xC0DE0000u+i;
    Check(probe(pages,4*4096)==0,"probe refused while no probation generation runs");
    config.enabled_mask=KNTWR_LOCO; config.loco_flags=owned|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_PROBATION;
    Check(start(&config)==0 && WaitActive(state,KNTWR_LOCO),"probation generation activates with owned grid");
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot) && snapshot.grid_probation_words[0]==1 && snapshot.grid_probation_words[1]==1 &&
          snapshot.grid_probation_words[2]==0 && snapshot.grid_probation_words[4]==0,
          "detector starts enabled, idle and unarmed until the first owner window closes");
    Check(probe(pages,4*4096)==1,"synthetic range armed through the probation handler");
    Check(probe(pages,4*4096)==0,"a second synthetic arm is refused");
    Check(PageProtection(pages)==PAGE_NOACCESS && PageProtection(pages+3*1024)==PAGE_NOACCESS,"armed pages are PAGE_NOACCESS");
    // Main thread: one read (page 0) and one write (page 1), each trapped once, values intact, then resumed.
    Check(ProbationRead(pages+7)==0xC0DE0007u,"trapped read resumes with the original value");
    ProbationWrite(pages+1024+5,0x5EED0005u);
    Check(pages[1024+5]==0x5EED0005u,"trapped write resumes and lands");
    Check(ProbationRead(pages+9)==0xC0DE0009u,"a restored page no longer traps");
    Check(PageProtection(pages)==PAGE_READWRITE && PageProtection(pages+1024)==PAGE_READWRITE &&
          PageProtection(pages+2*1024)==PAGE_NOACCESS,"only the trapped pages were restored");
    // A foreign thread (no runtime thread class) traps on page 2.
    HANDLE reader=CreateThread(nullptr,0,ProbationReader,pages+2*1024+2,0,nullptr);
    DWORD readerValue=0;
    Check(reader && WaitForSingleObject(reader,5000)==WAIT_OBJECT_0 && GetExitCodeThread(reader,&readerValue) &&
          readerValue==0xC0DE0803u,"foreign-thread trap resumes with the original value");
    if(reader) CloseHandle(reader);
    Check(probe(nullptr,0)==1,"synthetic range disarmed");
    Check(PageProtection(pages+3*1024)==PAGE_READWRITE,"disarm restores the untouched page");
    bool published=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.grid_probation_words[6]==3 && snapshot.grid_probation_words[31]==1) { published=true; break; }
    const U* w=snapshot.grid_probation_words;
    Check(published && w[7]==3 && w[8]==0 && w[9]==1 && w[10]==0 && w[11]==0,"three cell traps (one write), no restore failure or foreign fault");
    Check(w[4]==1 && w[5]==0 && w[14]==4 && w[15]==0 && w[3]==1 && w[30]==1,"one probe arm of four isolated pages; no owner window ran");
    Check(w[25]==0 && w[26]==0 && w[27]==0 && w[28]==2 && w[29]==1,"thread classes: two main-thread traps, one foreign-thread trap");
    Check(w[12]==3 && w[13]==0,"three distinct caller rows recorded, none dropped");
    U rows=0, mainMask=0, otherMask=0, writes=0;
    for(U i=0;i<KNTWR_GRID_PROBATION_CALLERS;++i) {
        const U* row=w+KNTWR_GRID_PROBATION_HEADER_WORDS+8*i;
        if(!row[4]) continue;
        ++rows; writes+=row[5];
        Check(row[0] && (row[2]&0xF)==3 && row[4]>=1 && (row[2]>>16)==0,"test-module EIP rows carry no clone id");
        if((row[2]>>8)&(1u<<3)) ++mainMask;
        if((row[2]>>8)&(1u<<4)) ++otherMask;
        Check(!(row[6]&0x80000000u),"no routed tick was executing at the trap");
    }
    Check(rows==3 && mainMask==2 && otherMask==1 && writes==1,"rows attribute two main-thread and one foreign-thread instruction");
    // Two threads fault the SAME armed page concurrently. A spin-gate releases both faulting instructions within
    // nanoseconds, well before either vectored handler reaches VirtualProtect, so both threads genuinely trap;
    // the second handler then sees the restore race (page already PAGE_READWRITE) and resumes. Re-arm per
    // iteration (the page is open again after a restore) and require at least one double-trap iteration.
    const U samePageTrapsBefore=3, kSamePageIterations=12;
    U iter=0;
    for(;iter<kSamePageIterations;++iter) {
        Check(probe(pages,4*4096)==1,"synthetic range re-armed for the same-page race");
        probationGate=0; probationReady=0;
        HANDLE pair[2]={};
        for(U t=0;t<2;++t) pair[t]=CreateThread(nullptr,0,ProbationGatedReader,pages+1024+9,0,nullptr);
        DWORD pairValues[2]={};
        // Both readers must be parked at the gate before release, otherwise one thread's whole trap/restore
        // cycle can complete before the other's first instruction and the page is already open.
        for(const ULONGLONG readyEnd=GetTickCount64()+2000;probationReady!=2 && GetTickCount64()<readyEnd;Sleep(0)) {}
        Check(probationReady==2,"same-page readers reached the gate");
        probationGate=1;
        Check(pair[0] && pair[1] && WaitForMultipleObjects(2,pair,TRUE,5000)==WAIT_OBJECT_0 &&
              GetExitCodeThread(pair[0],&pairValues[0]) && GetExitCodeThread(pair[1],&pairValues[1]) &&
              pairValues[0]==0xC0DE040Au && pairValues[1]==0xC0DE040Au,"same-page faults on two threads both resume");
        if(pair[0]) CloseHandle(pair[0]);
        if(pair[1]) CloseHandle(pair[1]);
        if(iter+1<kSamePageIterations) Check(probe(nullptr,0)==1,"same-page iteration disarmed");
    }
    published=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.grid_probation_words[30]==1+iter &&
           snapshot.grid_probation_words[31]==iter) { published=true; break; }
    w=snapshot.grid_probation_words;
    const U trapsAfterSamePage=w[6];
    Check(published && trapsAfterSamePage>samePageTrapsBefore+iter && trapsAfterSamePage<=samePageTrapsBefore+2*iter,
          "gated iterations each trapped once or twice, at least one double (both handlers raced the restore)");
    Check(w[12]==3 && w[29]==trapsAfterSamePage-2 && w[10]==0 && w[11]==0,
          "same-page traps merged into the existing row; no restore failure or foreign fault");
    // Retirement with a fault stream in flight: the spin reader keeps trapping page 2 while the main thread
    // re-arms it behind the handler and then retires the whole span; every raised trap must stay resumable.
    probationSpinStop=0;
    HANDLE spinner=CreateThread(nullptr,0,ProbationSpinReader,pages+2*1024+2,0,nullptr);
    Check(spinner!=nullptr,"pending-fault reader started");
    const ULONGLONG toggleEnd=GetTickCount64()+60;
    while(GetTickCount64()<toggleEnd) {
        DWORD old=0;
        VirtualProtect(pages+2*1024,4096,PAGE_NOACCESS,&old);
        VirtualProtect(pages+2*1024,4096,PAGE_READWRITE,&old);
    }
    Check(probe(nullptr,0)==1,"span retired while faults were in flight");
    probationSpinStop=1;
    Check(spinner && WaitForSingleObject(spinner,5000)==WAIT_OBJECT_0,"pending-fault reader survived retirement");
    if(spinner) CloseHandle(spinner);
    published=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.grid_probation_words[31]==iter+1) { published=true; break; }
    w=snapshot.grid_probation_words;
    Check(published && w[6]>=trapsAfterSamePage && w[10]==0 && w[11]==0,
          "retirement under a pending fault stream: no restore failure or foreign fault");
    // Allocation reuse: the same address range recommitted for a new owner is never claimed by the detector.
    const U trapsBeforeReuse=w[6];
    Check(VirtualFree(pages,0,MEM_RELEASE)!=0,"synthetic pages released before reuse");
    pages=static_cast<U*>(VirtualAlloc(pages,4*4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(pages!=nullptr,"same-address range reallocated");
    if(!pages) return 1;
    for(U i=0;i<4*1024;++i) pages[i]=0xF00D0000u+i;
    HANDLE reuser=CreateThread(nullptr,0,ProbationReader,pages+2*1024+2,0,nullptr);
    DWORD reusedValue=0;
    Check(reuser && WaitForSingleObject(reuser,5000)==WAIT_OBJECT_0 && GetExitCodeThread(reuser,&reusedValue) &&
          reusedValue==0xF00D0803u,"reused allocation reads without interference");
    if(reuser) CloseHandle(reuser);
    Check(ProbationRead(pages+7)==0xF00D0007u,"reused allocation read on the main thread");
    published=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot) && snapshot.grid_probation_words[6]==trapsBeforeReuse) { published=true; break; }
    Check(published && snapshot.grid_probation_words[11]==0,"reused allocation produced no detector activity");
    Check(stop(nullptr)==0,"probation generation stops");
    Check(ReadState(state,snapshot) && snapshot.grid_probation_words[6]==trapsBeforeReuse && snapshot.grid_probation_words[2]==4,
          "final detector totals are retained and the state is retired after stop");
    Check(probe(pages,4096)==0,"probe refused after stop");
    Check(VirtualFree(pages,0,MEM_RELEASE)!=0,"synthetic pages released");
    printf("native host lifecycle (grid probation): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

// Cavalry attack-intent entry hook (native flush 0x542AE0) beside the attack-row slot gate (0x1324080 slot 0). Each scenario runs in a
// child process because a refused install or refused restoration leaves the runtime FAILED for the life of its process. Only the private
// mapped image is observed or patched; the installed flush is never called (no valid receiver exists in this fixture).
constexpr U kCavalryEntryVa=0x542AE0, kCavalryAttackSlotVa=0x1324080, kCavalryGoSlotVa=0x132ba04+0x118; // Go slot: stock 0x5DCE70 (mount virtual +0x118)
static const uint8_t kCavalryEntryStock[10]={0x56,0x8B,0xF1,0x83,0xBE,0xA0,0x05,0x00,0x00,0x00};
struct CavalrySlot { U va, original; };
static const CavalrySlot kCavalrySlots[]={{0x132ba04+0x188,0x5dd450},{0x132ba04+0x110,0x5dcde0},{kCavalryGoSlotVa,0x5dce70},{kCavalryAttackSlotVa,0x529d80}};
static uint8_t* CavalryEntry() { return reinterpret_cast<uint8_t*>(At(kCavalryEntryVa)); }
static bool CavalryEntryStockBytes() { return !memcmp(CavalryEntry(),kCavalryEntryStock,sizeof(kCavalryEntryStock)); }
// A near jump whose destination lies in the runtime module, with the bytes past the 8-byte write window untouched.
static bool CavalryEntryHooked() {
    const uint8_t* entry=CavalryEntry();
    U relative=0; memcpy(&relative,entry+1,sizeof(relative));
    return entry[0]==0xE9 && InRuntime(A(entry)+5+relative) && !memcmp(entry+8,kCavalryEntryStock+8,2);
}
// Every owned gate slot (except skipVa, which a scenario controls) and the tick task slot hold the pinned native original read-only.
static bool CavalryGatesWithdrawn(U skipVa) {
    if(*At(0x132e954)!=0x5cc390+delta || !ReadOnly(At(0x132e954))) return false;
    for(const CavalrySlot& s:kCavalrySlots)
        if(s.va!=skipVa && (*At(s.va)!=s.original+delta || !ReadOnly(At(s.va)))) return false;
    return true;
}
static bool CavalryGatesPublished() {
    for(const CavalrySlot& s:kCavalrySlots)
        if(*At(s.va)==s.original+delta || !ReadOnly(At(s.va)) || !InRuntime(*At(s.va))) return false;
    return *At(0x132e954)!=0x5cc390+delta;
}
static bool CavalryPatchBytes(U va,const void* bytes,size_t count) {
    void* target=At(va);
    DWORD old=0,ignored=0;
    if(!VirtualProtect(target,count,PAGE_EXECUTE_READWRITE,&old)) return false;
    memcpy(target,bytes,count);
    const bool flushed=FlushInstructionCache(GetCurrentProcess(),target,count)!=FALSE;
    return VirtualProtect(target,count,old,&ignored)!=FALSE && flushed;
}
static bool CavalryWaitFailed(volatile kntwr_status* state,kntwr_status& snapshot) {
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
        if(ReadState(state,snapshot)) {
            PumpActivation(snapshot);
            if(snapshot.phase==KNTWR_FAILED) return true;
        }
    return false;
}
static int CavalryEntryFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const bool lifecycle=!strcmp(mode,"--cavalry-entry-lifecycle"), foreignEntry=!strcmp(mode,"--cavalry-entry-foreign"),
               attackConflict=!strcmp(mode,"--cavalry-entry-slot-conflict"), goConflict=!strcmp(mode,"--cavalry-entry-go-slot-conflict"),
               stopConflict=!strcmp(mode,"--cavalry-entry-stop-conflict"), slotConflict=attackConflict || goConflict;
    if(!lifecycle && !foreignEntry && !slotConflict && !stopConflict) { fprintf(stderr,"unknown child mode %s\n",mode); return 2; }
    const U conflictVa=goConflict ? kCavalryGoSlotVa : kCavalryAttackSlotVa, conflictOriginal=goConflict ? 0x5dce70u : 0x529d80u;
    U* attackSlot=At(conflictVa);  // the slot a conflict scenario poisons (the Go slot or the attack row slot)
    const U foreign=A(reinterpret_cast<void*>(&ForeignWorker));
    config.enabled_mask=KNTWR_CAVALRY_ORBIT; config.main_thread_id=0; config.workers=0;
    Put(model,0xB0,A(armyManager));
    root[0x2829c]=1;
    Check(CavalryEntryStockBytes() && CavalryGatesWithdrawn(0),"cavalry fixture: stock flush entry bytes and pristine gate slots");
    const U entryProtection=PageProtection(CavalryEntry());
    kntwr_status snapshot={};
    if(lifecycle) {
        // A missing world publishes neither the entry hook nor any gate, even in synchronous mode.
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"cavalry start accepted without a world");
        Sleep(80); // several 10 ms monitor polls
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              CavalryEntryStockBytes() && CavalryGatesWithdrawn(0),"missing-world cavalry publishes neither the flush entry hook nor a gate");
        Put(model,0,A(root));
        Check(WaitActive(state,KNTWR_CAVALRY_ORBIT),"synchronous cavalry activates with the exact requested mask");
        for(unsigned i=0;i<4 && !failures;++i) {
            if(i) Check(start(&config)==0 && WaitActive(state,KNTWR_CAVALRY_ORBIT),"cavalry reactivates after a clean stop");
            Check(CavalryEntryHooked() && CavalryGatesPublished(),"activation installs the flush entry hook and the read-only attack row gate");
            if(i==0 && !failures) {
                // Real-execution ABI smoke on the verified empty path: the installed entry is actually called with ECX
                // pointing into a zeroed private unit (site convention U+0x390). The gate forwards ECX to ObserveFlush by
                // value only (never dereferenced), saves/restores EFLAGS, all GPRs and the full FXSAVE image, replays the
                // displaced stock bytes and resumes at site+10. There the stock body's je (stock44880 report §4: bytes
                // `74 63` → 0x542B4F, "count 0 returns at once", plain ret, no stack args, no globals, EDX preserved)
                // takes the count dword [ESI+0x5A0] = unit+0x930 == 0 branch, so nothing may be published for the unit
                // and no FP control state may survive the round trip.
                void* fakeUnit=VirtualAlloc(nullptr,0x2000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
                Check(fakeUnit!=nullptr,"cavalry smoke: zeroed private unit allocated");
                if(fakeUnit) {
                    static const unsigned char kZeroUnit[0x2000]={};
                    const U entryAddress=A(At(kCavalryEntryVa)), unitAddress=A(fakeUnit)+0x390;
                    unsigned short cwBefore=0, cwAfter=0;
                    U mxcsrBefore=0, mxcsrAfter=0;
                    __asm {
                        stmxcsr dword ptr [mxcsrBefore]
                        fnstcw  word ptr [cwBefore]
                        mov     ecx, dword ptr [unitAddress]
                        call    dword ptr [entryAddress]
                        stmxcsr dword ptr [mxcsrAfter]
                        fnstcw  word ptr [cwAfter]
                    }
                    Check(!memcmp(fakeUnit,kZeroUnit,sizeof(kZeroUnit)),"cavalry smoke: empty-count flush call publishes nothing for the unit");
                    Check(mxcsrAfter==mxcsrBefore && cwAfter==cwBefore,"cavalry smoke: the flush round trip preserves MXCSR and the x87 control word");
                    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && snapshot.active_mask==KNTWR_CAVALRY_ORBIT,
                          "cavalry smoke: the runtime stays active across the real empty flush call");
                    VirtualFree(fakeUnit,0,MEM_RELEASE);
                }
            }
            if(i==1) {
                // World loss: the battle disappears, the feature epoch ends and nothing may keep a gate or the entry hook.
                Put(model,0,0);
                Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_WAITING_BATTLE; }),"cavalry world loss returns to waiting");
                Check(!snapshot.active_mask && CavalryEntryStockBytes() && PageProtection(CavalryEntry())==entryProtection && CavalryGatesWithdrawn(0),
                      "world loss withdraws the flush entry hook, every gate and the page protection");
                Put(model,0,A(root));
                Check(WaitActive(state,KNTWR_CAVALRY_ORBIT),"cavalry reactivates when the battle returns");
                Check(CavalryEntryHooked() && CavalryGatesPublished(),"reactivation reinstalls the flush entry hook and gates");
            }
            Check(stop(nullptr)==0,"cavalry stop drains and restores");
            Check(CavalryEntryStockBytes() && PageProtection(CavalryEntry())==entryProtection && CavalryGatesWithdrawn(0),
                  "stop restores the exact flush entry bytes, page protection and every gate slot");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,"cavalry stopped snapshot published");
            Check(stop(nullptr)==0 && CavalryEntryStockBytes() && CavalryGatesWithdrawn(0),"second stop is idempotent and leaves the stock entry");
        }
    } else if(foreignEntry) {
        // A foreign patch in the flush entry must refuse activation, roll every gate back and survive untouched.
        Check(RedirectImage(kCavalryEntryVa,reinterpret_cast<const void*>(&ForeignWorker)) && !CavalryEntryStockBytes(),"foreign patch installed in the flush entry");
        uint8_t foreignBytes[sizeof(kCavalryEntryStock)]; memcpy(foreignBytes,CavalryEntry(),sizeof(foreignBytes));
        Check(start(&config)==0,"cavalry start accepted for the foreign-entry scenario");
        const bool failed=CavalryWaitFailed(state,snapshot);
        Check(failed && snapshot.error && !snapshot.active_mask,"foreign flush entry bytes refuse activation");
        Check(!memcmp(CavalryEntry(),foreignBytes,sizeof(foreignBytes)) && PageProtection(CavalryEntry())==entryProtection,
              "the foreign flush patch is not clobbered");
        Check(CavalryGatesWithdrawn(0),"every gate published before the refusal was rolled back");
        Check(start(&config)!=0,"refused entry install prevents restart");
        Check(stop(nullptr)==0,"stop after a refused entry install is clean");
        Check(!memcmp(CavalryEntry(),foreignBytes,sizeof(foreignBytes)),"clean stop still leaves the foreign flush patch");
        Check(CavalryPatchBytes(kCavalryEntryVa,kCavalryEntryStock,sizeof(kCavalryEntryStock)),"restore the stock flush entry");
    } else if(slotConflict) {
        // A gate slot refused after (or before) the entry hook must leave no dangling entry hook behind.
        Check(Replace(attackSlot,foreign),"foreign hook installed in the contested gate slot");
        Check(start(&config)==0,"cavalry start accepted for the foreign-slot scenario");
        const bool failed=CavalryWaitFailed(state,snapshot);
        Check(failed && snapshot.error==kSlotConflict && !snapshot.active_mask,goConflict ? "foreign Go slot refuses activation" : "foreign attack row slot refuses activation");
        Check(CavalryEntryStockBytes() && PageProtection(CavalryEntry())==entryProtection,"refused install leaves no dangling flush entry hook");
        Check(*attackSlot==foreign && ReadOnly(attackSlot),goConflict ? "the foreign Go hook was not overwritten" : "the foreign attack row hook was not overwritten");
        Check(CavalryGatesWithdrawn(conflictVa),"every other gate was rolled back");
        Check(start(&config)!=0,"refused install prevents restart");
        Check(stop(nullptr)==0 && CavalryEntryStockBytes(),"stop after a refused slot install is clean and leaves stock entry bytes");
        Replace(attackSlot,conflictOriginal+delta);
    } else {
        // A foreign patch written over the live entry hook must make stop refuse restoration without overwriting it.
        Check(start(&config)==0 && WaitActive(state,KNTWR_CAVALRY_ORBIT),"cavalry active for the stop conflict");
        uint8_t hookedBytes[sizeof(kCavalryEntryStock)]; memcpy(hookedBytes,CavalryEntry(),sizeof(hookedBytes));
        Check(CavalryEntryHooked() && RedirectImage(kCavalryEntryVa,reinterpret_cast<const void*>(&ForeignWorker)) &&
              memcmp(CavalryEntry(),hookedBytes,sizeof(hookedBytes))!=0,"foreign patch replaces the live flush entry hook");
        uint8_t foreignBytes[sizeof(kCavalryEntryStock)]; memcpy(foreignBytes,CavalryEntry(),sizeof(foreignBytes));
        Check(stop(nullptr)!=0,"stop reports refused flush entry restoration");
        Check(!memcmp(CavalryEntry(),foreignBytes,sizeof(foreignBytes)),"stop does not overwrite the foreign flush patch");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED,"refused entry restoration is visible");
        Check(start(&config)!=0,"failed restoration prevents restart");
        Check(CavalryPatchBytes(kCavalryEntryVa,kCavalryEntryStock,sizeof(kCavalryEntryStock)),"restore the stock flush entry");
    }
    printf("native host lifecycle (cavalry entry %s): checks=%u failures=%u\n",mode+16,checks,failures);
    return failures ? 1 : 0;
}

struct BrainHotSite {
    U va, bit;
    uint8_t stock[10];
    U span;
};
static const BrainHotSite kBrainHotSites[] = {
    {0x819770,KNTWR_BRAIN_HOT_FINALIZER,{0x83,0xec,0x34,0x53,0x8b,0xd9,0x56,0x57},6},
    {0x585D10,KNTWR_BRAIN_HOT_DISPATCH,{0x56,0x57,0x8b,0xf9,0x8b,0xb7,0x64,0x02,0x00,0x00},10},
    {0x66CE00,KNTWR_BRAIN_HOT_STEP,{0x83,0xec,0x40,0x57,0x8b,0xf9,0x6a,0x20},6},
    {0x602E00,KNTWR_BRAIN_HOT_MODIFIER,{0x51,0x56,0x8b,0xf1,0x8b,0x46,0x04,0x8b},7},
    {0x63C440,KNTWR_BRAIN_HOT_HELPER,{0x56,0x8b,0xf1,0x80,0xbe,0xec,0x00,0x00,0x00,0x01},10},
    {0x64C5F0,KNTWR_BRAIN_HOT_TERRAIN,{0x83,0xec,0x0c,0x8b,0x54,0x24,0x10,0x53},7}
};
static bool BrainHotStock(const BrainHotSite& s) {
    return !memcmp(At(s.va),s.stock,s.span<8 ? 8 : s.span);
}
static bool BrainHotHooked(const BrainHotSite& s) {
    const uint8_t* p=reinterpret_cast<const uint8_t*>(At(s.va));
    U relative=0; memcpy(&relative,p+1,sizeof(relative));
    return p[0]==0xE9 && !memcmp(p+5,s.stock+5,3) && InRuntime(A(p)+5+relative) &&
           (s.span<=8 || !memcmp(p+8,s.stock+8,s.span-8));
}
static bool BrainHotAllStock(U mask) {
    for(const BrainHotSite& s:kBrainHotSites) if((s.bit&mask) && !BrainHotStock(s)) return false;
    return true;
}
static bool BrainHotAllHooked(U mask) {
    for(const BrainHotSite& s:kBrainHotSites) if((s.bit&mask) && !BrainHotHooked(s)) return false;
    return true;
}
static int BrainHotFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const bool lifecycle=!strcmp(mode,"--brain-hot-lifecycle"), foreign=!strcmp(mode,"--brain-hot-foreign"),
               lateConflict=!strcmp(mode,"--brain-hot-late-conflict"),
               stopConflict=!strcmp(mode,"--brain-hot-stop-conflict");
    if(!lifecycle && !foreign && !lateConflict && !stopConflict) { fprintf(stderr,"unknown child mode %s\n",mode); return 2; }
    config.enabled_mask=KNTWR_BATCH64; config.main_thread_id=0; config.workers=0;
    config.brain_flags=foreign ? KNTWR_BRAIN_HOT_FINALIZER|KNTWR_BRAIN_HOT_DISPATCH|KNTWR_BRAIN_HOT_STEP :
                       stopConflict ? KNTWR_BRAIN_HOT_FINALIZER : KNTWR_BRAIN_HOT_MASK;
    Put(model,0xB0,A(armyManager)); root[0x2829c]=1; Put(model,0,A(root));
    Check(BrainHotAllStock(KNTWR_BRAIN_HOT_MASK),"brain-hot fixture starts with all six stock entries");
    kntwr_status snapshot={};
    if(lifecycle) {
        for(unsigned cycle=0;cycle<8 && !failures;++cycle) {
            const U requested=cycle<2 ? KNTWR_BRAIN_HOT_MASK : kBrainHotSites[cycle-2].bit;
            config.brain_flags=requested;
            config.enabled_mask=KNTWR_BATCH64 | (cycle==1 ? KNTWR_CAVALRY_ORBIT : 0u);
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"brain-hot start activates without BRAIN/BRAIN2");
            Check(BrainHotAllHooked(requested) && BrainHotAllStock(KNTWR_BRAIN_HOT_MASK&~requested),
                  "only requested brain-hot entries point directly to resident native bodies");
            if(cycle==1) Check(CavalryEntryHooked() && CavalryGatesPublished(),"brain-hot entries coexist with the requested cavalry entry and gates");
            Check(ReadState(state,snapshot) && snapshot.brain_hot_words[kntwr_brain_hot::Version]==1 &&
                  snapshot.brain_hot_words[kntwr_brain_hot::Requested]==requested &&
                  snapshot.brain_hot_words[kntwr_brain_hot::Installed]==requested &&
                  snapshot.brain_hot_words[kntwr_brain_hot::Bound]==KNTWR_BRAIN_HOT_MASK &&
                  snapshot.brain_hot_words[kntwr_brain_hot::BindFailMask]==0 &&
                  snapshot.brain_hot_words[kntwr_brain_hot::InstallFailMask]==0 &&
                  snapshot.brain_hot_words[kntwr_brain_hot::BoundImage]==A(image),
                  "brain-hot status publishes requested, bound, installed and immutable image");
            Check(stop(nullptr)==0,"brain-hot stop restores all entries");
            Check(BrainHotAllStock(KNTWR_BRAIN_HOT_MASK),"brain-hot stop restores every stock span bit-exactly");
            if(cycle==1) Check(CavalryEntryStockBytes() && CavalryGatesWithdrawn(0),"combined stop independently restores cavalry hooks");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
                  snapshot.brain_hot_words[kntwr_brain_hot::Installed]==0 &&
                  snapshot.brain_hot_words[kntwr_brain_hot::RestoreOkMask]==KNTWR_BRAIN_HOT_MASK &&
                  snapshot.brain_hot_words[kntwr_brain_hot::RestoreFailMask]==0 &&
                  snapshot.brain_hot_words[kntwr_brain_hot::RestoreAttempts]==cycle+1,
                  "brain-hot final status retains exact restoration diagnostics");
        }
    } else if(foreign) {
        const BrainHotSite& failed=kBrainHotSites[1];
        Check(RedirectImage(failed.va,reinterpret_cast<const void*>(&ForeignWorker)),"foreign dispatch entry patch installed");
        uint8_t foreignBytes[10]; memcpy(foreignBytes,At(failed.va),sizeof(foreignBytes));
        Check(start(&config)==0,"brain-hot start accepted for asynchronous foreign-entry refusal");
        Check(CavalryWaitFailed(state,snapshot) && snapshot.error==kSlotConflict,"foreign dispatch entry fails activation closed");
        Check(BrainHotStock(kBrainHotSites[0]) && BrainHotStock(kBrainHotSites[2]),
              "full prevalidation leaves finalizer and step untouched when dispatch is foreign");
        Check(!memcmp(At(failed.va),foreignBytes,sizeof(foreignBytes)),"foreign dispatch bytes remain untouched");
        Check(snapshot.brain_hot_words[kntwr_brain_hot::Installed]==0 &&
              snapshot.brain_hot_words[kntwr_brain_hot::InstallFailMask]==KNTWR_BRAIN_HOT_DISPATCH &&
              snapshot.brain_hot_words[kntwr_brain_hot::InstallFailVa]==A(At(failed.va)) &&
              snapshot.brain_hot_words[kntwr_brain_hot::RollbackRestoredMask]==0 &&
              snapshot.brain_hot_words[kntwr_brain_hot::RollbackFailedMask]==0,
              "startup prevalidation status identifies the foreign entry before any publication");
        Check(start(&config)!=0,"failed brain-hot activation prevents immediate restart");
        Check(stop(nullptr)==0,"stop after refused brain-hot startup is clean");
        Check(CavalryPatchBytes(failed.va,failed.stock,failed.span),"restore foreign dispatch fixture");
    } else if(lateConflict) {
        constexpr U guardVa=0xE5F760;
        uint8_t guardStock[8]; memcpy(guardStock,At(guardVa),sizeof(guardStock));
        Check(RedirectImage(guardVa,reinterpret_cast<const void*>(&ForeignWorker)),
              "foreign always-on picker entry forces a late startup refusal");
        uint8_t foreignBytes[8]; memcpy(foreignBytes,At(guardVa),sizeof(foreignBytes));
        Check(start(&config)==0,"brain-hot startup accepted before later picker conflict");
        Check(CavalryWaitFailed(state,snapshot) && snapshot.error==kSlotConflict,
              "later startup hook refusal is visible");
        Check(snapshot.brain_hot_words[kntwr_brain_hot::InstallAttempts]==1 &&
              snapshot.brain_hot_words[kntwr_brain_hot::Installed]==0 &&
              snapshot.brain_hot_words[kntwr_brain_hot::RestoreOkMask]==KNTWR_BRAIN_HOT_MASK &&
              BrainHotAllStock(KNTWR_BRAIN_HOT_MASK),
              "late startup failure rolls every installed brain-hot entry back through production teardown");
        Check(!memcmp(At(guardVa),foreignBytes,sizeof(foreignBytes)),
              "late startup rollback does not overwrite the foreign picker");
        Check(stop(nullptr)==0,"late startup rollback leaves no owned hook outstanding");
        Check(CavalryPatchBytes(guardVa,guardStock,sizeof(guardStock)),"restore late-conflict picker fixture");
    } else {
        const BrainHotSite& failed=kBrainHotSites[0];
        Check(start(&config)==0 && WaitActive(state,KNTWR_BATCH64),"brain-hot finalizer active for stop conflict");
        Check(BrainHotHooked(failed) && RedirectImage(failed.va,reinterpret_cast<const void*>(&ForeignWorker)),
              "foreign patch replaces live finalizer hook");
        uint8_t foreignBytes[10]; memcpy(foreignBytes,At(failed.va),sizeof(foreignBytes));
        Check(stop(nullptr)!=0,"foreign live finalizer patch refuses stop restoration");
        Check(!memcmp(At(failed.va),foreignBytes,sizeof(foreignBytes)),"stop never overwrites foreign finalizer patch");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.brain_hot_words[kntwr_brain_hot::Installed]==KNTWR_BRAIN_HOT_FINALIZER &&
              snapshot.brain_hot_words[kntwr_brain_hot::RestoreFailMask]==KNTWR_BRAIN_HOT_FINALIZER &&
              snapshot.brain_hot_words[kntwr_brain_hot::RestoreFailVa]==A(At(failed.va)),
              "restore refusal retains installed binding and exact failure diagnostics");
        Check(start(&config)!=0,"foreign restore refusal prevents unsafe reuse");
        Check(CavalryPatchBytes(failed.va,failed.stock,8),"restore foreign finalizer fixture");
    }
    printf("native host lifecycle (brain hot %s): checks=%u failures=%u\n",mode+12,checks,failures);
    return failures ? 1 : 0;
}

static U syncNativeCallAddress;
// Enter the actual image CALL with its native register/stack contract. The
// image's result-copy continuation runs too; only its later post-frame bracket
// is replaced by SyncNativeResume in this private mapping.
static __declspec(naked) U __stdcall SyncNativeCall(void*,void*,void*) {
    __asm {
        push ebx
        push esi
        push edi
        mov ecx, [esp+16]
        mov esi, [ecx]
        mov ebx, [esp+24]
        push ebx
        push dword ptr [esp+24]
        jmp dword ptr [syncNativeCallAddress]
    }
}
static __declspec(naked) void SyncNativeResume() {
    __asm {
        pop edi
        pop esi
        pop ebx
        ret 12
    }
}
// The tick itself returns out*, but the native result-copy continuation at
// 5F953C executes mov al,[eax+2] before this bounded adapter returns.
static U SyncContinuationResult(const uint8_t* output) {
    return (A(output)&0xFFFFFF00u)|output[2];
}
// Execute the complete native TASK body through the published TBB slot. Its
// native prologue only changes this thread's FP environment, which we restore.
static U SyncTaskCall(uint8_t* currentModel,uint8_t* output,U entry=0) {
    Put(root,0xC,A(currentModel));
    Put(root,0x10,A(root+0x28040));
    Put(root,0x14,0);
    Put(root,0x28040,1);
    U task[2]={0,A(root+0xC)};
    alignas(16) uint8_t savedFp[512];
    __asm { lea eax, savedFp }
    __asm { fxsave [eax] }
    using Task=U (__fastcall*)(void*,void*);
    const U result=reinterpret_cast<Task>(entry ? entry : *At(0x132E954))(task,nullptr);
    __asm { lea eax, savedFp }
    __asm { fxrstor [eax] }
    memcpy(output,root+0x2803C,3);
    return result;
}
struct SyncPendingTask {
    U waitVtable[2], scheduler, parentStorage[8];
    uint8_t* currentModel;
    uint8_t* frame;
    uint8_t output[3], driverOutput[3];
    HANDLE release, waiting, worker;
    volatile LONG waits, destroys, errors;
    U result, driverResult;
};
static SyncPendingTask* syncPendingTask;
static U SyncParent(SyncPendingTask& task) { return A(task.parentStorage+6); }
static DWORD WINAPI SyncPendingWorker(void* raw) {
    auto& task=*static_cast<SyncPendingTask*>(raw);
    if(WaitForSingleObject(task.release,5000)!=WAIT_OBJECT_0) InterlockedOr(&task.errors,1);
    task.result=SyncTaskCall(task.currentModel,task.output);
    InterlockedExchange(reinterpret_cast<volatile LONG*>(task.parentStorage+7),1);
    return 0;
}
// Only the TBB scheduler/parent destruction are standins: the worker executes
// the complete published native TASK, and the driver owns the pending clear.
static void __fastcall SyncPendingWait(void* scheduler,void*,U parent,U child) {
    auto& task=*syncPendingTask;
    if(scheduler!=&task.scheduler || parent!=SyncParent(task) || child ||
       *reinterpret_cast<U*>(root+0x282A0)!=parent) InterlockedOr(&task.errors,2);
    InterlockedIncrement(&task.waits);
    SetEvent(task.waiting);
    if(WaitForSingleObject(task.worker,5000)!=WAIT_OBJECT_0 || task.parentStorage[7]!=1 ||
       task.result || *reinterpret_cast<U*>(root+0x28040))
        InterlockedOr(&task.errors,4);
}
static void __fastcall SyncPendingDestroy(U parent,void*,U argument) {
    auto& task=*syncPendingTask;
    if(parent!=SyncParent(task) || argument!=parent || task.parentStorage[7]!=1 || task.waits!=1 ||
       *reinterpret_cast<U*>(root+0x282A0)!=parent) InterlockedOr(&task.errors,8);
    InterlockedIncrement(&task.destroys);
}
static U syncDriverTail;
static __declspec(naked) void SyncDriverResume() {
    __asm {
        lea ebx, [esi+14h]
        jmp dword ptr [syncDriverTail]
    }
}
static DWORD WINAPI SyncPendingDriver(void* raw) {
    auto& task=*static_cast<SyncPendingTask*>(raw);
    using Driver=U (__stdcall*)(void*,void*,void*);
    task.driverResult=reinterpret_cast<Driver>(At(0x57E110))(task.driverOutput,task.frame,root);
    return 0;
}
static bool SyncPendingTransition(volatile kntwr_status* state,uint8_t* currentModel,const uint8_t* expected) {
    // Real adapter -> driver join/consume/tail, but NOT a full frame: the
    // post-frame bracket 5EDCB0 alone is skipped. Its two pushed arguments
    // therefore must not be left on the native tail's four-register stack.
    // The later mode write is a controlled boundary, not execution of 5EE050.
    alignas(4) static uint8_t frame[0x28028], ring[0x10];
    memset(frame,0,sizeof(frame)); memset(ring,0,sizeof(ring));
    Put(frame,0,0x3DCCCCCDu);
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot),"read the generation before a pending native task");
    const U generation=snapshot.generation, worker=snapshot.ai_slice_words[7];
    SyncPendingTask task={};
    task.currentModel=currentModel; task.frame=frame; task.result=task.driverResult=0xFFFFFFFFu;
    memset(task.output,0xCC,sizeof(task.output)); memset(task.driverOutput,0xCC,sizeof(task.driverOutput));
    task.waitVtable[1]=A(reinterpret_cast<const void*>(&SyncPendingWait));
    task.scheduler=A(task.waitVtable); task.parentStorage[0]=A(&task.scheduler); task.parentStorage[7]=2;
    task.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    task.waiting=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    syncPendingTask=&task; syncDriverTail=A(At(0x5F9551));
    uint8_t destroy[5]; memcpy(destroy,At(0x12A7A1B),sizeof(destroy));
    const bool adapted=RedirectImage(0x12A7A1B,reinterpret_cast<const void*>(&SyncPendingDestroy)) &&
                       RedirectImage(0x5F9545,reinterpret_cast<const void*>(&SyncDriverResume));
    Check(adapted && task.release && task.waiting,"prepare only controlled TBB and post-frame boundaries");
    root[0x2829c]=1; root[0x28044]=0; root[0x282A5]=0;
    Put(root,0x281D4,A(ring)); Put(root,0x28038,0); Put(root,0x282A0,SyncParent(task));
    Put(root,0x28040,1);
    memset(root+0x2803C,0xCC,3); currentModel[0x60]=0;
    if(adapted && task.release && task.waiting)
        task.worker=CreateThread(nullptr,0,&SyncPendingWorker,&task,0,nullptr);
    HANDLE driver=task.worker ? CreateThread(nullptr,0,&SyncPendingDriver,&task,0,nullptr) : nullptr;
    const bool waiting=driver && WaitForSingleObject(task.waiting,3000)==WAIT_OBJECT_0;
    Check(waiting && WaitForSingleObject(driver,80)==WAIT_TIMEOUT &&
          *reinterpret_cast<U*>(root+0x282A0)==SyncParent(task) && *reinterpret_cast<U*>(root+0x28040)==1 &&
          !task.destroys && !currentModel[0x60],
          "real native driver waits on its pending task before destroy, clear and result consumption");
    if(task.release) SetEvent(task.release);
    const bool workerDone=!task.worker || WaitForSingleObject(task.worker,5000)==WAIT_OBJECT_0;
    const bool driverDone=!driver || WaitForSingleObject(driver,5000)==WAIT_OBJECT_0;
    if(!workerDone || !driverDone) ExitProcess(1);
    const bool consumed=waiting && !task.errors && task.waits==1 && task.destroys==1 && task.result==0 &&
        task.driverResult==A(task.driverOutput) && !*reinterpret_cast<U*>(root+0x282A0) &&
        !*reinterpret_cast<U*>(root+0x28040) && *reinterpret_cast<U*>(root+0x14)==*reinterpret_cast<U*>(frame) &&
        !memcmp(task.output,expected,3) && !memcmp(task.driverOutput,expected,3) && currentModel[0x60]==1;
    Check(consumed,"native TASK results survive the actual join, destroy, pending clear, ring read and driver copy-out");
    const bool destroyRestored=CavalryPatchBytes(0x12A7A1B,destroy,sizeof(destroy));
    const bool directRestored=RedirectImage(0x5F9545,reinterpret_cast<const void*>(&SyncNativeResume));
    Check(destroyRestored && directRestored,"restore controlled scheduler destruction and direct-sync continuation");
    bool transitioned=false;
    if(consumed && directRestored) {
        root[0x2829c]=0;
        U zeroFrame[2]={}; uint8_t output[3]={0xCC,0xCC,0xCC};
        memset(root+0x2803C,0xCC,3); currentModel[0x60]=0;
        const U result=SyncNativeCall(currentModel,output,zeroFrame);
        transitioned=result==SyncContinuationResult(output) && !memcmp(output,expected,3) && currentModel[0x60]==1 &&
            !memcmp(root+0x2803C,expected,3) && task.waits==1 && task.destroys==1 &&
            WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_ACTIVE && s.probe==0; }) &&
            snapshot.generation==generation && snapshot.ai_slice_words[7]==worker;
        Check(transitioned,"after the native pending join, the controlled sync transition retains generation and native results");
    }
    if(task.worker) CloseHandle(task.worker);
    if(driver) CloseHandle(driver);
    if(task.release) CloseHandle(task.release);
    if(task.waiting) CloseHandle(task.waiting);
    syncPendingTask=nullptr;
    Put(root,0x282A0,0); Put(root,0x28040,0); root[0x2829c]=0;
    return consumed && transitioned && destroyRestored && directRestored;
}
static bool SyncWaitActive(volatile kntwr_status* state,U mask,uint8_t* currentModel,U previousGeneration=0,bool taskRoute=false) {
    kntwr_status snapshot={};
    uint8_t out[3]={}; U frame[2]={};
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1)) {
        if(!ReadState(state,snapshot)) continue;
        if(snapshot.phase==KNTWR_ACTIVE && snapshot.active_mask==mask && snapshot.generation>previousGeneration) return true;
        if(snapshot.phase==KNTWR_FAILED) return false;
        if(snapshot.phase==KNTWR_ACTIVATING) {
            if(taskRoute) SyncTaskCall(currentModel,out);
            else SyncNativeCall(currentModel,out,frame);
        }
    }
    return false;
}

static uint8_t* syncGuardOutput;
static HANDLE syncGuardEntered,syncGuardRelease;
static volatile LONG syncGuardErrors;
static LONG CALLBACK SyncOutputFault(EXCEPTION_POINTERS* fault) {
    const auto record=fault->ExceptionRecord;
    if(record->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION || record->NumberParameters<2 || !syncGuardOutput ||
       record->ExceptionInformation[1]<A(syncGuardOutput) || record->ExceptionInformation[1]>=A(syncGuardOutput)+3)
        return EXCEPTION_CONTINUE_SEARCH;
    SetEvent(syncGuardEntered);
    if(WaitForSingleObject(syncGuardRelease,5000)!=WAIT_OBJECT_0) InterlockedIncrement(&syncGuardErrors);
    DWORD old=0;
    if(!VirtualProtect(syncGuardOutput,4096,PAGE_READWRITE,&old)) return EXCEPTION_CONTINUE_SEARCH;
    return EXCEPTION_CONTINUE_EXECUTION;
}
struct SyncTickCall { uint8_t* model; uint8_t* output; U frame[2]; U thread; bool taskRoute; };
static DWORD WINAPI SyncTickThread(void* raw) {
    auto call=static_cast<SyncTickCall*>(raw);
    call->thread=GetCurrentThreadId();
    if(call->taskRoute) SyncTaskCall(call->model,call->output);
    else SyncNativeCall(call->model,call->output,call->frame);
    return 0;
}
// Block the real native tick at its output store, without replacing its body
// or any native leaf. Stop and world replacement must drain the same lifetime.
static bool SyncDrainInFlight(kntwr_stop_fn stop,volatile kntwr_status* state,uint8_t* currentModel,
                              uint8_t* nextModel=nullptr,U activeMask=0) {
    const char* subcase=nextModel ? "world-replacement" :
        (*reinterpret_cast<U*>(root+8)==A(currentModel) ? "bound-stop" : "foreign-stop");
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot),"read the generation before a held native invocation");
    const U originalGeneration=snapshot.generation, originalWorker=snapshot.ai_slice_words[7];
    uint8_t installedEntry[8]; memcpy(installedEntry,At(0x57DF40),sizeof(installedEntry));
    syncGuardErrors=0;
    syncGuardOutput=static_cast<uint8_t*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    syncGuardEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    syncGuardRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    void* handler=AddVectoredExceptionHandler(1,&SyncOutputFault);
    DWORD old=0;
    const bool armed=syncGuardOutput && syncGuardEntered && syncGuardRelease && handler &&
                     VirtualProtect(syncGuardOutput,4096,PAGE_NOACCESS,&old);
    Check(armed,"arm a private output-page rendezvous inside the real native tick");
    SyncTickCall tick={currentModel,syncGuardOutput,{0,0},0};
    StopCall ending={stop,0xFFFFFFFFu};
    HANDLE execution=armed ? CreateThread(nullptr,0,&SyncTickThread,&tick,0,nullptr) : nullptr;
    const bool entered=execution && WaitForSingleObject(syncGuardEntered,3000)==WAIT_OBJECT_0;
    Check(entered,"native tick reaches its output store with the runtime invocation still in flight");
    if(entered && nextModel) {
        const U modes[]={1u,0u};
        for(U mode:modes) {
            root[0x2829c]=static_cast<uint8_t>(mode);
            Check(WaitFor(state,snapshot,[&](const kntwr_status& s){
                return s.phase==KNTWR_ACTIVE && s.probe==(mode ? 0x100u : 0u);
            }) && snapshot.generation==originalGeneration && snapshot.ai_slice_words[7]==originalWorker &&
                  WaitForSingleObject(execution,0)==WAIT_TIMEOUT,
                  "both mode changes retain the generation and worker while a real native tick is held");
        }
        Put(root,8,A(nextModel));
    }
    DWORD stopThreadId=0;
    HANDLE stopping=entered && !nextModel ? CreateThread(nullptr,0,&ConcurrentStop,&ending,0,&stopThreadId) : nullptr;
    const bool draining=entered && (nextModel || stopping) &&
        WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_RESTORING; });
    Check(draining && WaitForSingleObject(execution,80)==WAIT_TIMEOUT &&
          (!stopping || WaitForSingleObject(stopping,0)==WAIT_TIMEOUT) &&
          !memcmp(installedEntry,At(0x57DF40),sizeof(installedEntry)),
          "observed lifecycle drain retains the installed native entry while its invocation is blocked");
    if(syncGuardRelease) SetEvent(syncGuardRelease);
    const DWORD executionWait=execution ? WaitForSingleObject(execution,5000) : WAIT_OBJECT_0;
    const DWORD stopWait=stopping ? WaitForSingleObject(stopping,5000) : WAIT_OBJECT_0;
    const bool tickDone=executionWait==WAIT_OBJECT_0, stopDone=stopWait==WAIT_OBJECT_0;
    const bool released=tickDone && stopDone && (nextModel || (stopping && ending.result==0)) && !syncGuardErrors;
    Check(released,"releasing the native instruction permits the requested lifecycle drain");
    if(!released) {
        kntwr_status failureState={};
        const bool stateRead=ReadState(state,failureState);
        printf("sync native drain failure: case=%s current=%08X next=%08X execution_wait=%08lX stop_wait=%08lX "
               "stop_result=%u guard_errors=%ld state_read=%u phase=%u error=%u error_detail=%08X generation=%u "
               "tick_tid=%u stop_tid=%lu\n",
               subcase,A(currentModel),A(nextModel),executionWait,stopWait,ending.result,syncGuardErrors,
               static_cast<U>(stateRead),failureState.phase,failureState.error,failureState.error_detail,
               failureState.generation,tick.thread,stopThreadId);
        fflush(stdout); // preserve the bounded failure record before a live-thread safety exit
    }
    if(!tickDone || !stopDone) ExitProcess(1); // stack arguments and VEH must outlive any blocked thread
    if(!stopping && !nextModel) stop(nullptr);
    if(execution) CloseHandle(execution);
    if(stopping) CloseHandle(stopping);
    if(handler) RemoveVectoredExceptionHandler(handler);
    if(syncGuardOutput) VirtualFree(syncGuardOutput,0,MEM_RELEASE);
    if(syncGuardEntered) CloseHandle(syncGuardEntered);
    if(syncGuardRelease) CloseHandle(syncGuardRelease);
    syncGuardOutput=nullptr; syncGuardEntered=syncGuardRelease=nullptr;
    const bool resumed=!nextModel || SyncWaitActive(state,activeMask,nextModel,originalGeneration);
    return entered && draining && !syncGuardErrors && resumed && (nextModel || (stopping && ending.result==0));
}

static int RenderHookFixture(U feature,bool rollback,kntwr_start_fn start,kntwr_stop_fn stop,
                              volatile kntwr_status* state,kntwr_config config) {
    auto* snapshot=static_cast<kntwr_status*>(HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(kntwr_status)));
    if(!snapshot) return 1;
    const bool erase=feature==KNTWR_EFFECT_ERASE, impostor=feature==KNTWR_IMPOSTOR_STREAM_REUSE;
    const U* words=impostor ? snapshot->impostor_stream_words : erase ? snapshot->effect_erase_words : snapshot->cloth_stream_words;
    const U last=impostor ? 11 : (erase ? KNTWR_EFFECT_ERASE_WORDS : KNTWR_CLOTH_STREAM_WORDS)-1;
    const U call=impostor ? 0x1425ef8 : erase ? 0x124B241 : 0x1194117;
    uint8_t stock[6],tick[8];
    memcpy(stock,At(call),sizeof stock);
    memcpy(tick,At(0x57DF40),sizeof tick);
    root[0x2829c]=1;
    config.enabled_mask=feature;
    if(!erase) {
        Check(start(&config)==1,"stream reuse needs a selected main thread");
        config.main_thread_id=GetCurrentThreadId();
    }
    if(impostor) {
        Check(SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"1") && start(&config)==1,
              "frame phase tracing excludes impostor reuse");
        Check(SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"0")!=0,"disable frame phase tracing");
        config.scheduling_flags=KNTWR_RENDER_DIAGNOSTICS;
        Check(start(&config)==1,"render diagnostics exclude impostor reuse");
        config.scheduling_flags=0;
    }
    if(rollback) {
        config.enabled_mask|=KNTWR_BATCH64;
        U* batch=At(0x1345374);
        const U original=*batch,foreign=A(reinterpret_cast<void*>(&ForeignWorker));
        Check(Replace(batch,foreign),"contest the later batch activation");
        Check(start(&config)==0 && CavalryWaitFailed(state,*snapshot) && snapshot->error==kSlotConflict &&
              snapshot->error_detail==A(batch) && words[0] && !words[1] && !words[last] &&
              !memcmp(stock,At(call),sizeof stock) && *batch==foreign,"later activation failure rolls back the render hook only");
        Check(stop(nullptr)==0 && Replace(batch,original),"rolled-back render hook has drained");
    } else {
        const U masks[]={feature,KNTWR_BATCH64,feature,feature|KNTWR_CLOTH_STREAM_REUSE,KNTWR_CLOTH_STREAM_REUSE,feature};
        for(U i=0;i<(impostor ? _countof(masks) : 3u);++i) {
            const U mask=masks[i];
            config.enabled_mask=mask;
            const bool on=(mask&feature)!=0;
            Check(start(&config)==0,"render hook lifecycle start");
            const ULONGLONG end=GetTickCount64()+3000;
            while(GetTickCount64()<end) {
                if(ReadState(state,*snapshot)) {
                    PumpActivation(*snapshot);
                    if(snapshot->phase==KNTWR_ACTIVE || snapshot->phase==KNTWR_FAILED) break;
                }
                Sleep(1);
            }
            Check(snapshot->phase==KNTWR_ACTIVE && snapshot->requested_mask==mask && snapshot->active_mask==mask &&
                  words[0]==U(on) && words[1]==U(on) && !words[last] &&
                  (memcmp(stock,At(call),sizeof stock)!=0)==on &&
                  !memcmp(tick,At(0x57DF40),sizeof tick) && *At(0x132e954)==0x5cc390+delta,
                  "render hook tracks restart selection without routing the tick");
            if(erase) {
                const U expected[KNTWR_EFFECT_ERASE_WORDS]={U(on),U(on)};
                Check(!memcmp(words,expected,sizeof expected),"effect erase starts with fresh counters or a cleared status row");
            }
            if(impostor) {
                const U expected[KNTWR_IMPOSTOR_STREAM_WORDS]={U(on),U(on)};
                Check(!memcmp(words,expected,sizeof expected) &&
                      snapshot->cloth_stream_words[1]==U((mask&KNTWR_CLOTH_STREAM_REUSE)!=0),
                      "impostor counters reset and cloth installation follows its own bit");
            }
            Check(stop(nullptr)==0 && ReadState(state,*snapshot) && snapshot->phase==KNTWR_STOPPED &&
                  words[0]==U(on) && !words[1] && !memcmp(stock,At(call),sizeof stock),"stop restores native bytes and publishes removal");
            if(failures) break;
        }
        const uint8_t foreign=stock[0]^1;
        Check(CavalryPatchBytes(call,&foreign,1),"contest the render hook site");
        Check(start(&config)==0 && CavalryWaitFailed(state,*snapshot) && snapshot->error==kSlotConflict &&
              !snapshot->active_mask && !words[1] && words[last] && words[last]==snapshot->error_detail &&
              *reinterpret_cast<uint8_t*>(At(call))==foreign,"foreign patch refuses install without claiming ownership");
        Check(stop(nullptr)==0 && CavalryPatchBytes(call,stock,sizeof stock),"clean stop after refused render hook install");
    }
    HeapFree(GetProcessHeap(),0,snapshot);
    return failures ? 1 : 0;
}

// Real zero-step native TICK execution, not a simulated tick or direct call to
// a runtime export. The native driver join/consume region deliberately skips
// post-frame 5EDCB0; neither it nor the controlled mode write claims a full frame.
static int SyncNativeFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                             volatile kntwr_status* state,kntwr_config config) {
    constexpr U callVa=0x5F952D;
    const uint8_t stock[8]={0xE8,0x0E,0x4A,0xF8,0xFF,0x66,0x8B,0x08};
    auto call=reinterpret_cast<const uint8_t*>(At(callVa));
    Check(!memcmp(call,stock,sizeof(stock)),"sync native callsite starts with the pinned CALL and continuation");
    const uint8_t resultCopy[19]={
        0x66,0x8B,0x08,0x66,0x89,0x8E,0x3C,0x80,0x02,0x00,
        0x8A,0x40,0x02,0x88,0x86,0x3E,0x80,0x02,0x00
    };
    const bool copyMatches=!memcmp(At(0x5F9532),resultCopy,sizeof(resultCopy));
    Check(copyMatches,"native result-copy bytes pin the post-CALL AL clobber contract");
    if(!copyMatches) return 1;
    const DWORD protection=PageProtection(call);
    syncNativeCallAddress=A(call);
    uint8_t continuation[5]; memcpy(continuation,At(0x5F9545),sizeof(continuation));
    uint8_t tickEntry[8]; memcpy(tickEntry,At(0x57DF40),sizeof(tickEntry));
    const U tickProtection=PageProtection(At(0x57DF40));
    Check(RedirectImage(0x5F9545,reinterpret_cast<const void*>(&SyncNativeResume)),
          "private-image adapter returns after the unmodified native result-copy continuation");
    Put(armyManager,0x14,8); model[0x140]=0;
    uint8_t nativeOut[3]={}; U frame[2]={};
    using Tick=U (__fastcall*)(void*,void*,U,U);
    const U nativeResult=reinterpret_cast<Tick>(At(0x57DF40))(model,nullptr,A(nativeOut),A(frame));
    Check(nativeResult==A(nativeOut) && nativeOut[0]==1 && !nativeOut[1] && !nativeOut[2] && model[0x60]==1,
          "unmodified native zero-step tick returns its exact output pointer and army-state bytes");
    uint8_t continuedStorage[4]={0xCC,0xCC,0xCC,0xCC};
    // A nonzero pointer low byte makes the native AL change observable when
    // the phase-8 result's third byte is zero, rather than accidentally equal.
    uint8_t* continuedOut=continuedStorage+((A(continuedStorage)&0xFFu)==0 ? 1 : 0);
    memset(root+0x2803C,0xCC,3); model[0x60]=0;
    const U continuedResult=SyncNativeCall(model,continuedOut,frame);
    Check(continuedResult==SyncContinuationResult(continuedOut) && continuedResult!=A(continuedOut) &&
          !memcmp(continuedOut,nativeOut,3) && !memcmp(root+0x2803C,nativeOut,3) && model[0x60]==1,
          "unmodified native CALL independently proves the continuation return and result-copy contract");
    const U capturesBefore=activationBoundaries;
    const U taskOriginal=*At(0x132e954);
    root[0x2829c]=0;
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_COLLIDE;
    config.workers=0; config.main_thread_id=GetCurrentThreadId();
    Check(start(&config)==0,"initial synchronous-world request is admitted");
    const bool active=SyncWaitActive(state,config.enabled_mask,model);
    Check(active,"initial synchronous world becomes ACTIVE without enabling the async scheduler");
    if(!active) {
        Check(stop(nullptr)==0,"failed sync activation is stopped cleanly");
        return failures ? 1 : 0;
    }
    uint8_t routedOut[3]={};
    model[0x60]=0;
    memset(root+0x2803C,0xCC,3);
    SyncNativeCall(model,routedOut,frame);
    Check(!memcmp(routedOut,nativeOut,sizeof(nativeOut)) && model[0x60]==1 &&
          !memcmp(root+0x2803C,nativeOut,sizeof(nativeOut)),
          "actual sync CALL executes the real tick clone and native result-copy continuation");
    Check(activationBoundaries==capturesBefore,"collision activation captures through the native sync CALL, not an exported fixture boundary");
    Check(!memcmp(call+5,stock+5,3),"native sync result-copy instructions remain unchanged");
    Check(PageProtection(call)==protection && root[0x2829c]==0,
          "sync hook preserves executable protection and never changes the scheduler byte");
    kntwr_status snapshot={};
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.sim_words[15]>0; }) &&
          snapshot.sim_words[13]==GetCurrentThreadId(),"native sync call is recorded as a routed tick on the caller thread");
    const U generation=snapshot.generation, worker=snapshot.ai_slice_words[7], task=*At(0x132e954);
    const uint8_t scriptCall[5]={0xE8,0x64,0x49,0xF8,0xFF};
    uint8_t scriptContinuation[5]; memcpy(scriptContinuation,At(0x5F95DC),sizeof(scriptContinuation));
    const bool scriptReady=!memcmp(At(0x5F95D7),scriptCall,sizeof(scriptCall)) &&
        RedirectImage(0x5F95DC,reinterpret_cast<const void*>(&SyncNativeResume));
    Check(scriptReady,"bound-model alternate native CALL has its pinned bytes and a private post-call adapter");
    if(scriptReady) {
        // Exercise only this native CALL, not the scripted driver's surrounding frame.
        const U ticksBefore=snapshot.sim_words[15];
        syncNativeCallAddress=A(At(0x5F95D7));
        memset(routedOut,0xCC,3); model[0x60]=0;
        const U result=SyncNativeCall(model,routedOut,frame);
        syncNativeCallAddress=A(call);
        Check(result==A(routedOut) && !memcmp(routedOut,nativeOut,3) && model[0x60]==1,
              "alternate native callsite preserves the bound-model tick ABI and results");
        Check(WaitFor(state,snapshot,[&](const kntwr_status& s){ return s.sim_words[15]>ticksBefore; }) &&
              snapshot.sim_words[13]==GetCurrentThreadId(),"alternate native CALL enters the same caller-thread tick gate");
        Check(CavalryPatchBytes(0x5F95DC,scriptContinuation,sizeof(scriptContinuation)),
              "restore alternate native post-call continuation");
    }
    const U modes[]={1u,0u};
    for(U asyncMode:modes) {
        root[0x2829c]=static_cast<uint8_t>(asyncMode);
        memset(root+0x2803C,0xCC,3); memset(routedOut,0xCC,3); model[0x60]=0;
        const U routeResult=asyncMode ? SyncTaskCall(model,routedOut) : SyncNativeCall(model,routedOut,frame);
        Check(routeResult==(asyncMode ? 0u : SyncContinuationResult(routedOut)) && !memcmp(routedOut,nativeOut,3) && model[0x60]==1 &&
              !memcmp(root+0x2803C,nativeOut,3) && (!asyncMode || !*reinterpret_cast<U*>(root+0x28040)),
              "both actual native routes preserve tick results and the task completion flag");
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && snapshot.generation==generation &&
              snapshot.active_mask==config.enabled_mask && snapshot.ai_slice_words[7]==worker &&
              *At(0x132e954)==task && snapshot.probe==(asyncMode ? 0x100u : 0u),
              "scheduler transition retains the same world generation, AI worker and TBB task route");
    }
    const bool transitioned=SyncPendingTransition(state,model,nativeOut);
    Check(transitioned,"pending native-task join and controlled synchronous transition preserve one world generation");
    if(!transitioned) {
        Check(stop(nullptr)==0,"failed pending-transition fixture stops before any further native calls");
        return 1;
    }
    alignas(4) static uint8_t replacement[sizeof(model)], foreign[sizeof(model)];
    memcpy(replacement,model,sizeof(model));
    Check(SyncDrainInFlight(stop,state,model,replacement,config.enabled_mask),
          "replacement world waits for the held native call, then captures a new generation through the sync route");
    Check(ReadState(state,snapshot) && snapshot.generation>generation,"world replacement does not retain the previous generation");
    U priorGeneration=snapshot.generation;
    Put(replacement,0,0);
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_WAITING_BATTLE; }) &&
          !snapshot.active_mask,"actual world-identity loss deactivates the synchronous generation");
    Put(replacement,0,A(root));
    Check(SyncWaitActive(state,config.enabled_mask,replacement,priorGeneration),"same synchronous route recaptures after identity returns");
    Check(SyncDrainInFlight(stop,state,replacement),"bound-model native sync invocation drains before stop");
    Check(start(&config)==0 && SyncWaitActive(state,config.enabled_mask,replacement),"restart for foreign-model native fallback");
    memcpy(foreign,replacement,sizeof(foreign));
    Check(SyncDrainInFlight(stop,state,foreign),"foreign-model native fallback also drains before stop");
    config.enabled_mask|=KNTWR_AI_ASYNC2;
    root[0x2829c]=1;
    Check(start(&config)==0 && SyncWaitActive(state,config.enabled_mask,replacement,0,true) &&
          activationBoundaries==capturesBefore,
          "native TASK route captures AI_ASYNC2 and collision activation without an exported boundary");
    auto ai2Boundary=reinterpret_cast<kntwr_ai_async2_boundary_fn>(GetProcAddress(runtimeModule,"kntwr_ai_async2_boundary"));
    Check(ai2Boundary && RedirectImage(0x7D99F0,reinterpret_cast<const void*>(&Ai2FakeThink)),
          "install the existing planner standin after clone validation");
    Ai2Planner planner={};
    planner.entered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    planner.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    const bool producerReady=ai2Boundary && planner.entered && planner.release;
    Check(producerReady,"create deterministic native-consumer AI rendezvous");
    if(producerReady) {
        // The exported boundary only produces the pending batch; consumers
        // execute the real sync CALL or complete native TASK body.
        for(U taskRoute=0;taskRoute<2;++taskRoute) {
            ResetEvent(planner.entered); ResetEvent(planner.release);
            root[0x2829c]=static_cast<uint8_t>(taskRoute);
            Check(ai2Boundary(replacement,&planner,1,nullptr,nullptr,0)==1 &&
                  WaitForSingleObject(planner.entered,3000)==WAIT_OBJECT_0 && planner.calls==taskRoute,
                  "producer publishes a genuinely in-flight inter-tick planner batch");
            U ticksBefore=0;
            const bool sampled=WaitFor(state,snapshot,[&](const kntwr_status& s){
                return s.ai_async2_route_words[3]>=taskRoute+1;
            });
            if(sampled) ticksBefore=snapshot.ai_async2_route_words[2];
            uint8_t out[3]={0xCC,0xCC,0xCC};
            replacement[0x60]=0;
            SyncTickCall consumer={replacement,out,{0,0},0,taskRoute!=0};
            HANDLE thread=CreateThread(nullptr,0,&SyncTickThread,&consumer,0,nullptr);
            const bool joined=thread && sampled && WaitFor(state,snapshot,[&](const kntwr_status& s){
                return s.ai_async2_route_words[2]>ticksBefore && s.ai_async2_route_words[8]>taskRoute;
            });
            Check(joined && WaitForSingleObject(thread,80)==WAIT_TIMEOUT &&
                  planner.calls==taskRoute && !replacement[0x60],
                  "observed native sync/task tick-start join precedes its real tick body");
            SetEvent(planner.release);
            const bool completed=thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0;
            Check(completed && planner.calls==taskRoute+1 && replacement[0x60]==1 && !memcmp(out,nativeOut,3),
                  "planner completion releases each native consumer with unchanged tick results");
            if(thread && !completed) ExitProcess(1);
            if(thread) CloseHandle(thread);
        }
    }
    if(planner.release) SetEvent(planner.release);
    Check(stop(nullptr)==0,"native AI_ASYNC2 consumer generation joins before planner teardown");
    if(planner.entered) CloseHandle(planner.entered);
    if(planner.release) CloseHandle(planner.release);
    root[0x2829c]=0;
    Check(start(&config)==0,"start a generation whose collision capture is still pending");
    bool capturePending=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
        if(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVATING) { capturePending=true; break; }
    Check(capturePending && !snapshot.active_mask,"native activation waits for an owner boundary before publishing enabled modules");
    Check(stop(nullptr)==0,"stop cancels pending native activation without requiring another tick");
    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,
          "cancelled native capture never publishes an active generation");
    Put(root,8,A(model));
    Check(!memcmp(At(0x57DF40),tickEntry,sizeof(tickEntry)) && PageProtection(At(0x57DF40))==tickProtection,
          "all native tick entry bytes and protection are restored after capture cancellation");
    Check(!memcmp(call,stock,sizeof(stock)) && PageProtection(call)==protection &&
          *At(0x132e954)==taskOriginal,"stop restores exact native sync bytes and the original async task");
    memset(routedOut,0xCC,3); memset(root+0x2803C,0xCC,3); model[0x60]=0;
    Check(SyncTaskCall(model,routedOut,task)==0 && !memcmp(routedOut,nativeOut,3) && model[0x60]==1 &&
          !*reinterpret_cast<U*>(root+0x28040),"a cached resident TASK safely falls back to the native tick after stop");
    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,
          "a late cached task cannot reactivate a stopped generation");
    Check(CavalryPatchBytes(0x5F9545,continuation,sizeof(continuation)),"restore private-image continuation adapter bytes");
    printf("native host lifecycle (sync native): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

// Adversarial scheduling inside a REAL native tick, not a claim about stock
// phase order: the private output page pauses the native output-store instruction
// while its real TickGate owner/epoch is still live. All formation calls below
// enter the unmodified 539C90 wrapper and publish a nonempty native entry vector.
struct BattleTransitionScene {
    alignas(16) unsigned char formation[0x2800]{}, unit[0x1000]{}, men[2][0x700]{};
    U vtable[64]{}, members[2]{}, entries[6]{}, slots[6]{}, slotRecords[18]{}, cache[2]{};
    void Prepare() {
        vtable[0xF4/4]=static_cast<U>(reinterpret_cast<uintptr_t>(At(0x64FA80)));
        vtable[0xA8/4]=static_cast<U>(reinterpret_cast<uintptr_t>(At(0x461180)));
        for(U i=0;i<2;++i) {
            *reinterpret_cast<U*>(men[i])=reinterpret_cast<U>(vtable);
            *reinterpret_cast<float*>(men[i]+0x48)=static_cast<float>(i*20);
            members[i]=reinterpret_cast<U>(men[i]);
            *reinterpret_cast<float*>(slotRecords+i*9+1)=static_cast<float>((1-i)*20);
        }
        *reinterpret_cast<U*>(formation+4)=reinterpret_cast<U>(root);
        *reinterpret_cast<U*>(formation+0x14)=2;
        *reinterpret_cast<U*>(formation+0x1C)=reinterpret_cast<U>(members);
        *reinterpret_cast<U*>(formation+0x510)=reinterpret_cast<U>(unit);
        *reinterpret_cast<U*>(formation+0x51C)=2;
        *reinterpret_cast<U*>(formation+0x524)=reinterpret_cast<U>(entries);
        cache[1]=reinterpret_cast<U>(formation);
        slots[1]=slots[2]=2; slots[3]=reinterpret_cast<U>(slotRecords);
        ResetEntries();
    }
    void ResetEntries() {
        *reinterpret_cast<U*>(formation+0x18)=2;
        *reinterpret_cast<U*>(formation+0x520)=0;
        memset(entries,0xCD,sizeof(entries));
    }
    void Assign() {
        using CacheAssign=void (__thiscall*)(void*,U,U,U);
        reinterpret_cast<CacheAssign>(At(0x539C90))(cache,reinterpret_cast<U>(slots),1,
                                                 reinterpret_cast<U>(formation+0x518));
    }
    bool Published() const {
        return *reinterpret_cast<const U*>(formation+0x520)==2 &&
            entries[0]==members[1] && entries[3]==members[0] &&
            entries[1]==reinterpret_cast<U>(slotRecords) &&
            entries[4]==reinterpret_cast<U>(slotRecords+9) && !entries[2] && !entries[5];
    }
};
// Hold a genuine capture wait across the fixture's actual native invocation.
// Earlier census captures are released individually; the first ACTIVE read is
// made before the monitor can return from the final capture and sample counters.
struct BattleActivationRendezvous {
    volatile kntwr_status* state;
    U* taskSlot;
    U originalTask;
    volatile LONG armed, held, errors;
    HANDLE parked, release;
};
static BattleActivationRendezvous battleActivationRendezvous;
static VOID WINAPI BattleActivationSleep(DWORD milliseconds) {
    Sleep(milliseconds);
    auto& rendezvous=battleActivationRendezvous;
    if(milliseconds!=1 || !InterlockedCompareExchange(&rendezvous.armed,0,0)) return;
    kntwr_status snapshot{};
    if(!ReadState(rendezvous.state,snapshot) || GetCurrentThreadId()!=snapshot.monitor_thread ||
       snapshot.phase!=KNTWR_ACTIVATING || *rendezvous.taskSlot==rendezvous.originalTask) return;
    InterlockedExchange(&rendezvous.held,1);
    SetEvent(rendezvous.parked);
    if(WaitForSingleObject(rendezvous.release,5000)!=WAIT_OBJECT_0)
        InterlockedIncrement(&rendezvous.errors);
    InterlockedExchange(&rendezvous.held,0);
}
struct BattleStopRendezvous {
    volatile kntwr_status* state;
    U monitor;
    volatile LONG stage, entrant, parked, errors;
    HANDLE closed, startEntrant, parkedEntrant, releaseMonitor, releaseEntrant;
    unsigned char* output;
};
static BattleStopRendezvous battleStopRendezvous;
static ULONGLONG WINAPI BattleStopClock() {
    const ULONGLONG result=GetTickCount64(); // preserve the real clock and API result
    auto& rendezvous=battleStopRendezvous;
    if(GetCurrentThreadId()==rendezvous.monitor && InterlockedCompareExchange(&rendezvous.stage,0,0)==1) {
        kntwr_status snapshot{};
        if(ReadState(rendezvous.state,snapshot) && snapshot.phase==KNTWR_RESTORING &&
           InterlockedCompareExchange(&rendezvous.stage,2,1)==1) {
            SetEvent(rendezvous.closed);
            if(WaitForSingleObject(rendezvous.releaseMonitor,5000)!=WAIT_OBJECT_0)
                InterlockedIncrement(&rendezvous.errors);
        }
    }
    return result;
}
static VOID WINAPI BattleStopSleep(DWORD milliseconds) {
    Sleep(milliseconds); // do not fabricate a sleep, wait result or completion
    auto& rendezvous=battleStopRendezvous;
    if(GetCurrentThreadId()==static_cast<U>(InterlockedCompareExchange(&rendezvous.entrant,0,0)) &&
       InterlockedCompareExchange(&rendezvous.stage,0,0)==2 &&
       InterlockedCompareExchange(&rendezvous.parked,1,0)==0) {
        SetEvent(rendezvous.parkedEntrant);
        if(WaitForSingleObject(rendezvous.releaseEntrant,5000)!=WAIT_OBJECT_0)
            InterlockedIncrement(&rendezvous.errors);
    }
}
static DWORD WINAPI BattleNextNativeTick(void*) {
    auto& rendezvous=battleStopRendezvous;
    InterlockedExchange(&rendezvous.entrant,GetCurrentThreadId());
    if(WaitForSingleObject(rendezvous.startEntrant,5000)!=WAIT_OBJECT_0) {
        InterlockedIncrement(&rendezvous.errors); return 0;
    }
    U frame[2]{};
    SyncNativeCall(model,rendezvous.output,frame);
    return 0;
}
struct BattleTransitionFault {
    BattleTransitionScene* scene;
    volatile kntwr_status* state;
    unsigned char* output;
    const unsigned char* stockCache;
    HANDLE stopEntered;
    bool duringStop;
    U faults, published, restoring, errors;
};
static BattleTransitionFault* battleTransitionFault;
static LONG CALLBACK BattleTransitionException(EXCEPTION_POINTERS* exception) {
    auto* fault=battleTransitionFault;
    if(!fault || exception->ExceptionRecord->ExceptionCode!=EXCEPTION_ACCESS_VIOLATION ||
       exception->ExceptionRecord->NumberParameters<2 ||
       exception->ExceptionRecord->ExceptionInformation[0]!=1) return EXCEPTION_CONTINUE_SEARCH;
    const uintptr_t address=exception->ExceptionRecord->ExceptionInformation[1];
    auto& rendezvous=battleStopRendezvous;
    const bool ownerOutput=address>=reinterpret_cast<uintptr_t>(fault->output) &&
        address<reinterpret_cast<uintptr_t>(fault->output)+3;
    const bool entrantOutput=rendezvous.output && address>=reinterpret_cast<uintptr_t>(rendezvous.output) &&
        address<reinterpret_cast<uintptr_t>(rendezvous.output)+3;
    if(!ownerOutput && !entrantOutput) return EXCEPTION_CONTINUE_SEARCH;
    DWORD previous=0;
    if(!VirtualProtect(ownerOutput ? fault->output : rendezvous.output,4096,PAGE_READWRITE,&previous))
        return EXCEPTION_CONTINUE_SEARCH;
    // Workload census may need an earlier real tick. Only the invocation that
    // actually arms the selected assignment route carries this ownership proof.
    if(!memcmp(At(0x539CA5),fault->stockCache,8)) return EXCEPTION_CONTINUE_EXECUTION;
    ++fault->faults;
    if(fault->duringStop && ownerOutput) {
        SetEvent(fault->stopEntered);
        const ULONGLONG deadline=GetTickCount64()+3000;
        kntwr_status snapshot{};
        do {
            if(ReadState(fault->state,snapshot) && snapshot.phase==KNTWR_RESTORING) {
                ++fault->restoring; break;
            }
            Sleep(1);
        } while(GetTickCount64()<deadline);
        if(!fault->restoring) ++fault->errors;
        if(WaitForSingleObject(rendezvous.closed,3000)!=WAIT_OBJECT_0) ++fault->errors;
        SetEvent(rendezvous.startEntrant);
        if(WaitForSingleObject(rendezvous.parkedEntrant,3000)!=WAIT_OBJECT_0) ++fault->errors;
    }
    fault->scene->Assign();
    if(fault->scene->Published()) ++fault->published;
    else ++fault->errors;
    if(fault->duringStop && ownerOutput) SetEvent(rendezvous.releaseMonitor);
    return EXCEPTION_CONTINUE_EXECUTION;
}
struct BattleTransitionStop {
    kntwr_stop_fn stop;
    HANDLE entered;
    U result;
};
static DWORD WINAPI BattleTransitionStopThread(void* argument) {
    auto* call=static_cast<BattleTransitionStop*>(argument);
    if(WaitForSingleObject(call->entered,5000)==WAIT_OBJECT_0) call->result=call->stop(nullptr);
    else call->result=UINT32_MAX;
    return 0;
}
static bool BattleTransitionReleased(const kntwr_status& snapshot) {
    return !snapshot.storage_bytes && snapshot.memory_words[KNTWR_MEM_CLONE_BYTES] &&
        snapshot.retained_bytes==snapshot.memory_words[KNTWR_MEM_CLONE_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_LOCO_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_POOL_STACK_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_OTHER_BYTES];
}
static int BattleOwnedTransitionFixture(U mode,kntwr_start_fn start,kntwr_stop_fn stop,
                                       volatile kntwr_status* state,kntwr_config config) {
    const bool activation=mode==0, conflict=mode==2;
    const U capturesBefore=activationBoundaries;
    const unsigned char nativeCall[]={0xE8,0x0E,0x4A,0xF8,0xFF,0x66,0x8B,0x08};
    Check(!memcmp(At(0x5F952D),nativeCall,sizeof(nativeCall)),
          "owned transition enters the authenticated native synchronous tick CALL");
    unsigned char continuation[5]{}, resume[5]={0xE9};
    memcpy(continuation,At(0x5F9545),sizeof(continuation));
    const U resumeTarget=reinterpret_cast<U>(&SyncNativeResume);
    const U resumeSite=reinterpret_cast<U>(At(0x5F9545));
    *reinterpret_cast<U*>(resume+1)=resumeTarget-resumeSite-5;
    Check(CavalryPatchBytes(0x5F9545,resume,sizeof(resume)),
          "install private post-copy continuation, leaving the actual tick CALL unchanged");
    syncNativeCallAddress=reinterpret_cast<U>(At(0x5F952D));
    U* taskSlot=At(0x132E954);
    const U originalTask=*taskSlot;
    unsigned char ordinaryOriginal[8]{}, cacheOriginal[8]{}, ordinaryOwned[8]{}, cacheOwned[8]{};
    memcpy(ordinaryOriginal,At(0x555CEB),8); memcpy(cacheOriginal,At(0x539CA5),8);
    *reinterpret_cast<U*>(root+0x2829C)=0;
    *reinterpret_cast<U*>(armyManager+0x14)=8;
    *reinterpret_cast<U*>(model+0x140)=0;
    *reinterpret_cast<U*>(model+0x58)=777;
    BindLocoScene(true);
    config.enabled_mask=KNTWR_LOCO;
    config.main_thread_id=GetCurrentThreadId();
    config.scheduling_flags=KNTWR_BATTLE_DOD;
    config.loco_flags=0; config.workers=2;
    BattleTransitionScene scene{}; scene.Prepare();
    auto* output=static_cast<unsigned char*>(VirtualAlloc(nullptr,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    HANDLE stopEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    BattleTransitionFault fault{&scene,state,output,cacheOriginal,stopEntered,false,0,0,0,0};
    battleTransitionFault=&fault;
    void* handler=AddVectoredExceptionHandler(1,&BattleTransitionException);
    Check(output && stopEntered && handler,"allocate bounded native-output rendezvous prerequisites");
    if(!output || !stopEntered || !handler) {
        battleTransitionFault=nullptr;
        if(handler) RemoveVectoredExceptionHandler(handler);
        if(output) VirtualFree(output,0,MEM_RELEASE);
        if(stopEntered) CloseHandle(stopEntered);
        CavalryPatchBytes(0x5F9545,continuation,sizeof(continuation));
        return 1;
    }
    auto& activationRendezvous=battleActivationRendezvous;
    U* activationSleepCell=nullptr;
    U activationSleepOriginal=0;
    bool activationSleepInstalled=false;
    if(activation) {
        activationRendezvous={};
        activationRendezvous.state=state;
        activationRendezvous.taskSlot=taskSlot;
        activationRendezvous.originalTask=originalTask;
        activationRendezvous.parked=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        activationRendezvous.release=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        activationSleepCell=ModuleImport(runtimeModule,"Sleep");
        activationSleepOriginal=activationSleepCell ? *activationSleepCell : 0;
        const bool prepared=activationRendezvous.parked && activationRendezvous.release && activationSleepCell;
        activationSleepInstalled=prepared &&
            Replace(activationSleepCell,A(reinterpret_cast<void*>(&BattleActivationSleep)));
        Check(activationSleepInstalled,"install real capture-wait scheduling before selected activation");
        if(activationSleepInstalled) InterlockedExchange(&activationRendezvous.armed,1);
    }
    const auto retireActivationRendezvous=[&]() {
        if(activationSleepInstalled)
            Check(Replace(activationSleepCell,activationSleepOriginal),
                  "restore the real capture-wait import after monitor drain");
        if(activationRendezvous.parked) CloseHandle(activationRendezvous.parked);
        if(activationRendezvous.release) CloseHandle(activationRendezvous.release);
        activationRendezvous={};
    };
    const U worldIdentity=*reinterpret_cast<U*>(model);
    Put(model,0,0); // prevent activation from outrunning the test-owned empty-birth observer
    const U started=start(&config);
    Check(started==0,"accept selected native transition activation");
    // Every fresh selected generation needs the authoritative constructor-owned empty
    // SYSTEM birth (installed 0x593DBC observer) before owned activation can bind.
    const bool birthed=started==0 && ObserveOwnedEmptyBirth(state);
    Put(model,0,worldIdentity);
    Check(birthed,"selected owned transition observes its authoritative empty SYSTEM birth");
    kntwr_status snapshot{};
    unsigned char frame[0x100]{};
    DWORD previous=0;
    bool armed=false, active=false;
    if(activation) {
        const ULONGLONG deadline=GetTickCount64()+5000;
        bool pending=false, observedActive=false;
        while(activationSleepInstalled && GetTickCount64()<deadline &&
              WaitForSingleObject(activationRendezvous.parked,3000)==WAIT_OBJECT_0) {
            pending=true;
            armed=VirtualProtect(output,4096,PAGE_NOACCESS,&previous)!=0;
            if(armed) SyncNativeCall(model,output,frame);
            const bool readable=ReadState(state,snapshot);
            if(readable && snapshot.phase==KNTWR_ACTIVE) {
                observedActive=true;
                Check(activationRendezvous.held==1 && !activationRendezvous.errors &&
                      !snapshot.error && snapshot.active_mask==KNTWR_LOCO &&
                      snapshot.battle_words[0]==KNTWR_BATTLE_VERSION && snapshot.battle_words[21]==1 &&
                      snapshot.battle_words[12] && snapshot.retained_bytes &&
                      snapshot.memory_words[KNTWR_MEM_OTHER_BYTES],
                      "first ACTIVE publication includes fresh owned proof before the monitor's first counter sample");
                break;
            }
            SetEvent(activationRendezvous.release);
            if(!armed || !readable || snapshot.phase==KNTWR_FAILED) break;
        }
        InterlockedExchange(&activationRendezvous.armed,0);
        if(activationRendezvous.release) SetEvent(activationRendezvous.release);
        Check(observedActive && !activationRendezvous.errors,
              "bounded real capture waits reach the final activation publication");
        Check(pending && armed,"arm private output stores in actual native activation invocations");
        Check(armed && fault.faults==1 && fault.published==1 && !fault.errors &&
              output[0]==1 && !output[1] && !output[2] && model[0x60]==1,
              "first activation invocation keeps a real epoch through nonempty native formation publication");
    }
    active=SyncWaitActive(state,KNTWR_LOCO,model);
    if(!active) {
        const bool readable=ReadState(state,snapshot);
        fprintf(stderr,"owned transition mode=%u readable=%u phase=%u error=%u detail=%08X mask=%08X receipt=%u/%u\n",
                mode,readable?1u:0u,snapshot.phase,snapshot.error,snapshot.error_detail,
                snapshot.active_mask,snapshot.battle_words[0],snapshot.battle_words[21]);
    }
    Check(active && activationBoundaries==capturesBefore,
          "selected admission uses real native ticks, never an exported activation boundary");
    if(active && conflict) {
        armed=VirtualProtect(output,4096,PAGE_NOACCESS,&previous)!=0;
        Check(armed,"arm an actual owned assignment before introducing a restoration conflict");
        if(armed) SyncNativeCall(model,output,frame);
        Check(fault.faults==1 && fault.published==1 && !fault.errors && scene.Published(),
              "terminal conflict starts from a genuinely published nonempty owned assignment");
    }
    const U priorAssignments=activation || conflict ? 1u : 0u;
    Check(active && WaitFor(state,snapshot,[&](const kntwr_status& value) {
              return value.battle_words[0]==KNTWR_BATTLE_VERSION && value.battle_words[21]==1 &&
                  value.battle_words[24]==priorAssignments && value.battle_words[25]==priorAssignments &&
                  value.battle_words[26]==4*priorAssignments && value.battle_words[27]==2*priorAssignments;
          }),"public receipt records actual native assignment, solver, aligned cost rows and entries");
    if(!active) {
        stop(nullptr);
        if(activation) retireActivationRendezvous();
        battleTransitionFault=nullptr;
        RemoveVectoredExceptionHandler(handler);
        CloseHandle(stopEntered); VirtualFree(output,0,MEM_RELEASE);
        CavalryPatchBytes(0x5F9545,continuation,sizeof(continuation));
        return 1;
    }
    memcpy(ordinaryOwned,At(0x555CEB),8);
    memcpy(cacheOwned,At(0x539CA5),8);
    const U ownedTask=*taskSlot;
    if(conflict) {
        const kntwr_status active=snapshot;
        unsigned char foreign[8]{}; memcpy(foreign,ordinaryOwned,8); foreign[7]^=0x40;
        Check(memcmp(ordinaryOwned,ordinaryOriginal,8)!=0 &&
              CavalryPatchBytes(0x555CEB,foreign,8),
              "introduce exactly one private owned assignment-patch ownership mismatch");
        const U refused=stop(nullptr);
        Check(refused==5 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.error==5 && snapshot.error_detail==KNTWR_BATTLE_DOD &&
              snapshot.active_mask==active.active_mask && snapshot.storage_bytes==active.storage_bytes &&
              snapshot.retained_bytes==active.retained_bytes && snapshot.battle_words[21]==1 &&
              !memcmp(snapshot.battle_words,active.battle_words,sizeof(snapshot.battle_words)) &&
              !memcmp(At(0x555CEB),foreign,8) && !memcmp(At(0x539CA5),cacheOwned,8) &&
              *taskSlot==ownedTask && ReadOnly(taskSlot),
              "one refused assignment restoration retains all selected storage, dependencies and owned proof");
        Check(CavalryPatchBytes(0x555CEB,ordinaryOwned,8),
              "repair only the fixture-owned mismatch without inventing a runtime recovery API");
        Check(stop(nullptr)==5 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.active_mask==active.active_mask && snapshot.storage_bytes==active.storage_bytes &&
              snapshot.retained_bytes==active.retained_bytes &&
              !memcmp(snapshot.battle_words,active.battle_words,sizeof(snapshot.battle_words)),
              "terminal failed public Stop does not implicitly retry module retirement after byte repair");
        Check(start(&config)==1 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.active_mask==active.active_mask && snapshot.storage_bytes==active.storage_bytes &&
              snapshot.retained_bytes==active.retained_bytes &&
              !memcmp(snapshot.battle_words,active.battle_words,sizeof(snapshot.battle_words)),
              "refused restart cannot reset a retained terminal generation's proof or storage");
    } else if(!activation) {
        scene.ResetEntries(); fault.duringStop=true;
        auto& rendezvous=battleStopRendezvous;
        rendezvous={}; rendezvous.state=state; rendezvous.monitor=snapshot.monitor_thread;
        rendezvous.output=output+4096;
        rendezvous.closed=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        rendezvous.startEntrant=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        rendezvous.parkedEntrant=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        rendezvous.releaseMonitor=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        rendezvous.releaseEntrant=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        U* clockCell=ModuleImport(runtimeModule,"GetTickCount64");
        U* sleepCell=ModuleImport(runtimeModule,"Sleep");
        const U clockOriginal=clockCell ? *clockCell : 0, sleepOriginal=sleepCell ? *sleepCell : 0;
        const bool prepared=clockCell && sleepCell && rendezvous.closed && rendezvous.startEntrant &&
            rendezvous.parkedEntrant && rendezvous.releaseMonitor && rendezvous.releaseEntrant &&
            VirtualProtect(rendezvous.output,4096,PAGE_NOACCESS,&previous);
        const bool clockInstalled=prepared && Replace(clockCell,A(reinterpret_cast<void*>(&BattleStopClock)));
        const bool sleepInstalled=prepared && Replace(sleepCell,A(reinterpret_cast<void*>(&BattleStopSleep)));
        Check(prepared && clockInstalled && sleepInstalled,
              "prepare real clock/sleep import rendezvous for a native entrant after admission closes");
        if(clockInstalled && sleepInstalled) InterlockedExchange(&rendezvous.stage,1);
        HANDLE entrant=prepared && clockInstalled && sleepInstalled ?
            CreateThread(nullptr,0,&BattleNextNativeTick,nullptr,0,nullptr) : nullptr;
        Check(entrant!=nullptr,"create the next real native synchronous invocation");
        BattleTransitionStop call{stop,stopEntered,UINT32_MAX};
        HANDLE thread=CreateThread(nullptr,0,&BattleTransitionStopThread,&call,0,nullptr);
        Check(thread!=nullptr,"create a bounded real public Stop contender");
        armed=thread && entrant && clockInstalled && sleepInstalled &&
            VirtualProtect(output,4096,PAGE_NOACCESS,&previous);
        Check(armed,"arm a native output store while Stop contends with its actual tick owner");
        if(armed) SyncNativeCall(model,output,frame);
        else SetEvent(rendezvous.releaseMonitor);
        SetEvent(stopEntered);
        const bool drained=thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0;
        Check(drained,"public Stop drains the in-flight native output owner before fixture teardown");
        if(thread && !drained) ExitProcess(1);
        SetEvent(rendezvous.releaseMonitor); SetEvent(rendezvous.releaseEntrant);
        SetEvent(rendezvous.startEntrant);
        const bool entrantDrained=!entrant || WaitForSingleObject(entrant,5000)==WAIT_OBJECT_0;
        Check(entrant && entrantDrained && rendezvous.parked==1 && !rendezvous.errors &&
              rendezvous.output[0]==1 && !rendezvous.output[1] && !rendezvous.output[2],
              "a genuine next native invocation parks outside admission and resumes as native-only after cleanup");
        if(!entrantDrained) ExitProcess(1);
        if(entrant) CloseHandle(entrant);
        InterlockedExchange(&rendezvous.stage,0);
        const bool clockRestored=!clockInstalled || Replace(clockCell,clockOriginal);
        const bool sleepRestored=!sleepInstalled || Replace(sleepCell,sleepOriginal);
        Check(clockRestored && sleepRestored,"restore real-call rendezvous imports after monitor and entrant drain");
        if(rendezvous.closed) CloseHandle(rendezvous.closed);
        if(rendezvous.startEntrant) CloseHandle(rendezvous.startEntrant);
        if(rendezvous.parkedEntrant) CloseHandle(rendezvous.parkedEntrant);
        if(rendezvous.releaseMonitor) CloseHandle(rendezvous.releaseMonitor);
        if(rendezvous.releaseEntrant) CloseHandle(rendezvous.releaseEntrant);
        rendezvous={};
        if(thread) CloseHandle(thread);
        if(!thread) stop(nullptr);
        Check(call.result==0 && fault.faults==1 && fault.published==1 &&
              fault.restoring==1 && !fault.errors && scene.Published() &&
              output[0]==1 && !output[1] && !output[2],
              "nonempty actual assignment survives Stop transition inside the still-live native epoch");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask &&
              BattleTransitionReleased(snapshot) && *taskSlot==originalTask && ReadOnly(taskSlot) &&
              !memcmp(At(0x555CEB),ordinaryOriginal,8) && !memcmp(At(0x539CA5),cacheOriginal,8) &&
              snapshot.battle_words[21]==0 && snapshot.battle_words[24]==1 &&
              snapshot.battle_words[25]==1 && snapshot.battle_words[26]==4 && snapshot.battle_words[27]==2,
              "successful Stop restores both native routes and retires storage after the observed assignment");
    } else {
        Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
              !snapshot.active_mask && BattleTransitionReleased(snapshot) && *taskSlot==originalTask &&
              ReadOnly(taskSlot) && !memcmp(At(0x555CEB),ordinaryOriginal,8) &&
              !memcmp(At(0x539CA5),cacheOriginal,8) && snapshot.battle_words[21]==0 &&
              snapshot.battle_words[24]==1 && snapshot.battle_words[27]==2,
              "first activation's genuine assignment survives ordinary final receipt publication and drained Stop");
    }
    if(activation) retireActivationRendezvous();
    battleTransitionFault=nullptr;
    RemoveVectoredExceptionHandler(handler);
    CloseHandle(stopEntered); VirtualFree(output,0,MEM_RELEASE);
    Check(CavalryPatchBytes(0x5F9545,continuation,sizeof(continuation)),
          "restore the fixture-owned post-copy continuation after all native frames drained");
    printf("native host lifecycle (owned %s): checks=%u failures=%u\n",
           conflict ? "stop conflict" : activation ? "activation" : "stop transition",checks,failures);
    return failures ? 1 : 0;
}
// Terminal children observe real refusal paths. Their IAT seams forward every
// OS call; they never supply an owner, epoch, completion or successful restore.
struct NativeViewAllocationProof {
    NativeViewAllocationProof* next;
    uint64_t bytes;
};
struct NativeViewProofView {
    U system, model, outer, context;
    uint64_t systemGeneration, generation;
};
struct NativeViewRecordProof {
    NativeViewRecordProof *next, *parent, *gate, *contexts, *current;
    NativeViewProofView view;
    volatile LONG readers, references, state;
    U writer, writerDepth;
    LONG resumeState;
    bool retiring, ended;
};
static_assert(sizeof(NativeViewAllocationProof)==16 && sizeof(NativeViewRecordProof)==88,
              "native-view proof mirrors the pinned Win32 allocation and record layouts");
struct BattleNativeViewProof {
    NativeViewAllocationProof* blocks[2];
    NativeViewRecordProof *system, *observation;
    HANDLE heaps[2];
    DWORD flags[2];
    SIZE_T requested[2];
    U count;
    bool overflow, valid;
    uint64_t systemGeneration, observationGeneration, bytes;
};
using NativeViewHeapAlloc=LPVOID (WINAPI*)(HANDLE,DWORD,SIZE_T);
static NativeViewHeapAlloc nativeViewHeapAllocOriginal;
static BattleNativeViewProof* nativeViewBirthCapture;
static DWORD nativeViewBirthThread;
static LPVOID WINAPI CaptureNativeViewHeapAlloc(HANDLE heap,DWORD flags,SIZE_T bytes) {
    LPVOID result=nativeViewHeapAllocOriginal(heap,flags,bytes);
    auto* proof=nativeViewBirthCapture;
    if(proof && GetCurrentThreadId()==nativeViewBirthThread) {
        const U index=proof->count++;
        if(index<2) {
            proof->blocks[index]=static_cast<NativeViewAllocationProof*>(result);
            proof->heaps[index]=heap; proof->flags[index]=flags; proof->requested[index]=bytes;
        } else proof->overflow=true;
    }
    return result;
}
static LONG NativeViewLoad(const volatile LONG& value) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&value),0,0);
}
static bool NativeViewProofLive(const BattleNativeViewProof& proof) {
    if(!proof.valid || proof.count!=2 || proof.overflow || !proof.system || !proof.observation) return false;
    const HANDLE heap=GetProcessHeap();
    SIZE_T sizes[2]{};
    for(U i=0;i<2;++i) {
        if(!proof.blocks[i] || proof.heaps[i]!=heap || proof.flags[i]!=HEAP_ZERO_MEMORY ||
           proof.requested[i]!=sizeof(NativeViewAllocationProof)+sizeof(NativeViewRecordProof) ||
           !HeapValidate(heap,0,proof.blocks[i])) return false;
        sizes[i]=HeapSize(heap,0,proof.blocks[i]);
        if(sizes[i]==static_cast<SIZE_T>(-1) || proof.blocks[i]->bytes!=sizes[i]) return false;
    }
    const auto* systemBlock=proof.blocks[0]; const auto* observationBlock=proof.blocks[1];
    const auto* system=proof.system; const auto* observation=proof.observation;
    return proof.bytes==static_cast<uint64_t>(sizes[0])+sizes[1] &&
        systemBlock->next==nullptr && observationBlock->next==systemBlock &&
        system==reinterpret_cast<const NativeViewRecordProof*>(systemBlock+1) &&
        observation==reinterpret_cast<const NativeViewRecordProof*>(observationBlock+1) &&
        system->next==nullptr && !system->parent && system->gate==system &&
        system->contexts==observation && system->current==observation &&
        system->view.system==A(root) && system->view.model==A(model) &&
        !system->view.outer && !system->view.context &&
        system->view.systemGeneration==proof.systemGeneration && !system->view.generation &&
        !NativeViewLoad(system->readers) && !NativeViewLoad(system->references) &&
        NativeViewLoad(system->state)==2 && !system->writer && !system->writerDepth &&
        !system->resumeState && !system->retiring && !system->ended &&
        !observation->next && observation->parent==system && observation->gate==observation &&
        !observation->contexts && !observation->current &&
        observation->view.system==A(root) && observation->view.model==A(model) &&
        !observation->view.outer && !observation->view.context &&
        observation->view.systemGeneration==proof.systemGeneration &&
        observation->view.generation==proof.observationGeneration &&
        proof.observationGeneration>proof.systemGeneration &&
        !NativeViewLoad(observation->readers) && !NativeViewLoad(observation->references) &&
        NativeViewLoad(observation->state)==2 && !observation->writer && !observation->writerDepth &&
        !observation->resumeState && !observation->retiring && !observation->ended;
}
static bool SealNativeViewProof(BattleNativeViewProof& proof) {
    if(proof.count!=2 || proof.overflow || !proof.blocks[0] || !proof.blocks[1]) return false;
    proof.system=reinterpret_cast<NativeViewRecordProof*>(proof.blocks[0]+1);
    proof.observation=reinterpret_cast<NativeViewRecordProof*>(proof.blocks[1]+1);
    const SIZE_T systemBytes=HeapSize(GetProcessHeap(),0,proof.blocks[0]);
    const SIZE_T observationBytes=HeapSize(GetProcessHeap(),0,proof.blocks[1]);
    if(systemBytes==static_cast<SIZE_T>(-1) || observationBytes==static_cast<SIZE_T>(-1)) return false;
    proof.systemGeneration=proof.system->view.systemGeneration;
    proof.observationGeneration=proof.observation->view.generation;
    proof.bytes=static_cast<uint64_t>(systemBytes)+observationBytes;
    proof.valid=true;
    if(!NativeViewProofLive(proof)) proof.valid=false;
    return proof.valid;
}
struct BattleTerminalRendezvous {
    volatile kntwr_status* state;
    U monitor, generation, mode, taskOriginal, taskForeign, raiseOriginal;
    volatile LONG stage, injected, parked, entrant, errors, removalCalls, cleanupComplete;
    uintptr_t removalCaller, ordinaryCaller;
    HANDLE proof, startEntrant, parkedEntrant;
    U* taskSlot;
    unsigned char ordinaryOriginal[8], cacheOriginal[8], routeOwned[8], routeForeign[8];
    unsigned char* output;
    U savedRoute;
    kntwr_status active;
    BattleNativeViewProof nativeView;
    bool releasedAtReturn;
};
static BattleTerminalRendezvous battleTerminal;
static bool BattleOrdinaryRemoval(const BattleTerminalRendezvous& context,const kntwr_status& snapshot) {
    const uint64_t clone=snapshot.memory_words[KNTWR_MEM_CLONE_BYTES];
    return context.generation && snapshot.generation==context.generation &&
        snapshot.monitor_thread==context.monitor && !snapshot.root && !snapshot.model && !snapshot.active_mask &&
        NativeViewProofLive(context.nativeView) && context.nativeView.bytes<=UINT32_MAX &&
        snapshot.storage_bytes==context.nativeView.bytes &&
        snapshot.memory_words[KNTWR_MEM_OTHER_BYTES]==context.nativeView.bytes && clone &&
        static_cast<uint64_t>(snapshot.retained_bytes)==clone+context.nativeView.bytes &&
        !snapshot.memory_words[KNTWR_MEM_LOCO_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES] &&
        !snapshot.memory_words[KNTWR_MEM_POOL_STACK_BYTES] && !snapshot.battle_words[21] &&
        *context.taskSlot==context.taskOriginal && ReadOnly(context.taskSlot) &&
        !memcmp(At(0x555CEB),context.ordinaryOriginal,8) &&
        !memcmp(At(0x539CA5),context.cacheOriginal,8) &&
        !memcmp(At(0x57DF40),context.routeOwned,8);
}
static __declspec(noinline) ULONGLONG WINAPI BattleTerminalClock() {
    const uintptr_t caller=reinterpret_cast<uintptr_t>(_ReturnAddress());
    const ULONGLONG result=GetTickCount64();
    auto& context=battleTerminal;
    if(GetCurrentThreadId()!=context.monitor) return result;
    kntwr_status snapshot{};
    if(!ReadState(context.state,snapshot) || snapshot.phase!=KNTWR_RESTORING) return result;
    if(context.mode==0 && InterlockedCompareExchange(&context.stage,2,1)==1) {
        if(Replace(context.taskSlot,context.taskForeign)) InterlockedExchange(&context.injected,1);
        else InterlockedIncrement(&context.errors);
    } else if(context.mode==1 && !snapshot.root && !snapshot.model && !snapshot.active_mask) {
        const LONG stage=InterlockedCompareExchange(&context.stage,0,0);
        const bool released=BattleTransitionReleased(snapshot);
        const bool ordinary=(stage==-1 || (stage==1 && !context.injected)) &&
            BattleOrdinaryRemoval(context,snapshot);
        if(stage==0 && released) {
            // Learn the last real deadline during an actual terminal Stop.
            context.removalCaller=caller;
        } else if(stage==-1 && ordinary) {
            // The first such caller during actual world loss is ordinary removal.
            if(!context.ordinaryCaller) context.ordinaryCaller=caller;
        } else if(stage==1 && !context.injected && ordinary && caller==context.ordinaryCaller) {
            InterlockedIncrement(&context.removalCalls);
            if(CavalryPatchBytes(0x57DF40,context.routeForeign,8))
                InterlockedExchange(&context.injected,1);
            else InterlockedIncrement(&context.errors);
            SetEvent(context.startEntrant);
            if(WaitForSingleObject(context.parkedEntrant,3000)!=WAIT_OBJECT_0)
                InterlockedIncrement(&context.errors);
        } else if(stage==1 && context.injected && released && caller==context.removalCaller) {
            InterlockedIncrement(&context.removalCalls);
            InterlockedExchange(&context.cleanupComplete,1);
        }
    }
    return result;
}
static VOID WINAPI BattleTerminalSleep(DWORD milliseconds) {
    Sleep(milliseconds);
    auto& context=battleTerminal;
    if(GetCurrentThreadId()==static_cast<U>(InterlockedCompareExchange(&context.entrant,0,0)) &&
       InterlockedCompareExchange(&context.parked,1,0)==0)
        SetEvent(context.parkedEntrant);
}
static DWORD WINAPI BattleTerminalNative(void*) {
    auto& context=battleTerminal;
    InterlockedExchange(&context.entrant,GetCurrentThreadId());
    if(WaitForSingleObject(context.startEntrant,5000)!=WAIT_OBJECT_0) {
        InterlockedIncrement(&context.errors); return 0;
    }
    using NativeTick=U (__fastcall*)(void*,void*,U,U);
    U frame[2]{};
    const U result=reinterpret_cast<NativeTick>(context.savedRoute)(model,nullptr,A(context.output),A(frame));
    kntwr_status snapshot{};
    context.releasedAtReturn=ReadState(context.state,snapshot) &&
        InterlockedCompareExchange(&context.cleanupComplete,0,0)==1 &&
        !snapshot.root && !snapshot.model && !snapshot.active_mask &&
        BattleTransitionReleased(snapshot) && result==A(context.output) &&
        context.output[0]==1 && !context.output[1] && !context.output[2];
    return 0;
}
static VOID WINAPI BattleTerminalRaise(PEXCEPTION_RECORD record,PCONTEXT registers,DWORD flags) {
    auto& context=battleTerminal;
    kntwr_status snapshot{};
    const bool readable=ReadState(context.state,snapshot);
    // Admission is already disabled, but failed TASK restoration must leave the
    // actual owned arena and its live dependencies allocated, not merely a receipt.
    const bool observed=readable && snapshot.phase==KNTWR_FAILED &&
        snapshot.error==6 && snapshot.error_detail==A(context.taskSlot) &&
        snapshot.active_mask==0 &&
        snapshot.storage_bytes==context.active.storage_bytes &&
        snapshot.retained_bytes==context.active.retained_bytes &&
        snapshot.memory_words[KNTWR_MEM_OTHER_BYTES]!=0 &&
        snapshot.memory_words[KNTWR_MEM_OTHER_BYTES]==context.active.memory_words[KNTWR_MEM_OTHER_BYTES] &&
        snapshot.memory_words[KNTWR_MEM_LOCO_BYTES]==context.active.memory_words[KNTWR_MEM_LOCO_BYTES] &&
        snapshot.memory_words[KNTWR_MEM_POOL_STACK_BYTES]==context.active.memory_words[KNTWR_MEM_POOL_STACK_BYTES] &&
        snapshot.battle_words[21]==1 &&
        !memcmp(snapshot.battle_words,context.active.battle_words,sizeof(snapshot.battle_words)) &&
        !memcmp(At(0x555CEB),context.ordinaryOriginal,8) &&
        !memcmp(At(0x539CA5),context.cacheOriginal,8) &&
        *context.taskSlot==context.taskForeign && ReadOnly(context.taskSlot) &&
        context.injected==1 && !context.errors && !record && !registers && !flags;
    if(!observed) {
        U ordinary[2]{}, cache[2]{}, ordinaryExpected[2]{}, cacheExpected[2]{};
        memcpy(ordinary,At(0x555CEB),8); memcpy(cache,At(0x539CA5),8);
        memcpy(ordinaryExpected,context.ordinaryOriginal,8); memcpy(cacheExpected,context.cacheOriginal,8);
        fprintf(stderr,"cleanup-fatal read=%u phase=%u expected-phase=%u error=%u detail=%08X expected-detail=%08X mask=%08X expected-mask=%08X baseline-mask=%08X\n",
                readable?1u:0u,snapshot.phase,static_cast<U>(KNTWR_FAILED),snapshot.error,snapshot.error_detail,
                A(context.taskSlot),snapshot.active_mask,0u,context.active.active_mask);
        fprintf(stderr,"cleanup-fatal root/model=%08X/%08X storage=%u expected-storage=%u retained=%u expected-retained=%u receipt-version=%u arena=%u battle-active=%u\n",
                snapshot.root,snapshot.model,snapshot.storage_bytes,context.active.storage_bytes,
                snapshot.retained_bytes,context.active.retained_bytes,snapshot.battle_words[0],
                snapshot.battle_words[12],snapshot.battle_words[21]);
        fprintf(stderr,"cleanup-fatal current-other=%u expected-other=%u current-loco=%u expected-loco=%u current-pool=%u expected-pool=%u\n",
                snapshot.memory_words[KNTWR_MEM_OTHER_BYTES],context.active.memory_words[KNTWR_MEM_OTHER_BYTES],
                snapshot.memory_words[KNTWR_MEM_LOCO_BYTES],context.active.memory_words[KNTWR_MEM_LOCO_BYTES],
                snapshot.memory_words[KNTWR_MEM_POOL_STACK_BYTES],context.active.memory_words[KNTWR_MEM_POOL_STACK_BYTES]);
        fprintf(stderr,"cleanup-fatal task=%08X expected-task=%08X readonly=%u injected=%ld errors=%ld record=%p context=%p flags=%08lX\n",
                *context.taskSlot,context.taskForeign,ReadOnly(context.taskSlot)?1u:0u,
                context.injected,context.errors,record,registers,flags);
        fprintf(stderr,"cleanup-fatal ordinary=%08X/%08X expected=%08X/%08X cache=%08X/%08X expected=%08X/%08X\n",
                ordinary[0],ordinary[1],ordinaryExpected[0],ordinaryExpected[1],
                cache[0],cache[1],cacheExpected[0],cacheExpected[1]);
        for(U i=0;i<KNTWR_BATTLE_WORDS;++i) if(snapshot.battle_words[i]!=context.active.battle_words[i])
            fprintf(stderr,"cleanup-fatal receipt[%u]=%u expected=%u\n",i,snapshot.battle_words[i],context.active.battle_words[i]);
        fflush(stderr);
    }
    Check(observed,"post-pair cleanup refusal publishes FAILED and live resources before genuine fail-fast");
    if(observed && !failures) SetEvent(context.proof);
    using Raise=VOID (WINAPI*)(PEXCEPTION_RECORD,PCONTEXT,DWORD);
    reinterpret_cast<Raise>(context.raiseOriginal)(record,registers,flags);
}
static int BattleOwnedTerminalFixture(bool fatal,HANDLE proof,kntwr_start_fn start,kntwr_stop_fn stop,
                                     volatile kntwr_status* state,kntwr_config config) {
    auto& context=battleTerminal;
    context={}; context.state=state; context.mode=fatal?0u:1u; context.proof=proof;
    context.taskSlot=At(0x132E954); const U originalTask=*context.taskSlot;
    context.taskOriginal=originalTask;
    context.taskForeign=A(reinterpret_cast<void*>(&ForeignWorker));
    memcpy(context.ordinaryOriginal,At(0x555CEB),8); memcpy(context.cacheOriginal,At(0x539CA5),8);
    unsigned char continuation[5]{}, resume[5]={0xE9};
    memcpy(continuation,At(0x5F9545),5);
    *reinterpret_cast<U*>(resume+1)=A(reinterpret_cast<void*>(&SyncNativeResume))-A(At(0x5F9545))-5;
    const bool continuationInstalled=CavalryPatchBytes(0x5F9545,resume,5);
    syncNativeCallAddress=A(At(0x5F952D));
    root[0x2829C]=0; Put(armyManager,0x14,8); Put(model,0x140,0); Put(model,0x58,777);
    BindLocoScene(true);
    config.enabled_mask=KNTWR_LOCO; config.main_thread_id=GetCurrentThreadId();
    config.scheduling_flags=KNTWR_BATTLE_DOD; config.loco_flags=0; config.workers=2;
    BattleTransitionScene scene{}; scene.Prepare();
    auto* output=static_cast<unsigned char*>(VirtualAlloc(nullptr,8192,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    BattleTransitionFault fault{&scene,state,output,context.cacheOriginal,nullptr,false,0,0,0,0};
    battleTransitionFault=&fault;
    void* handler=AddVectoredExceptionHandler(1,&BattleTransitionException);
    U* clockCell=ModuleImport(runtimeModule,"GetTickCount64");
    U* sleepCell=ModuleImport(runtimeModule,"Sleep");
    U* raiseCell=ModuleImport(runtimeModule,"RaiseFailFastException");
    const U clockOriginal=clockCell?*clockCell:0, sleepOriginal=sleepCell?*sleepCell:0;
    context.raiseOriginal=raiseCell?*raiseCell:0;
    const bool prerequisites=continuationInstalled && output && handler && clockCell &&
        (fatal ? proof && raiseCell : sleepCell);
    Check(prerequisites,"prepare real terminal-refusal native and OS-call prerequisites");
    if(!prerequisites) {
        battleTransitionFault=nullptr;
        if(handler) RemoveVectoredExceptionHandler(handler);
        if(output) VirtualFree(output,0,MEM_RELEASE);
        if(continuationInstalled) CavalryPatchBytes(0x5F9545,continuation,5);
        return 1;
    }
    bool clockInstalled=false, sleepInstalled=false, raiseInstalled=false;
    HANDLE entrant=nullptr;
    kntwr_status snapshot{}; U frame[2]{}; DWORD previous=0;
    const auto activate=[&] {
        Put(model,0x58,777);
        const U worldIdentity=*reinterpret_cast<U*>(model);
        Put(model,0,0);
        const U result=start(&config);
        // Each fresh selected generation is born through the installed 0x593DBC
        // empty SYSTEM observer before owned activation may bind its model.
        const bool birthed=result==0 && ObserveOwnedEmptyBirth(state,&context.nativeView);
        Put(model,0,worldIdentity);
        Check(birthed,"terminal fixture generation observes its authoritative empty SYSTEM birth");
        bool admitted=birthed && SyncWaitActive(state,KNTWR_LOCO,model);
        if(admitted) {
            admitted=ReadState(state,snapshot);
            if(admitted) {
                context.generation=snapshot.generation;
                memcpy(context.routeOwned,At(0x57DF40),8);
            }
        }
        Check(admitted,"terminal fixture admits through the real native synchronous tick");
        if(!admitted) {
            const bool readable=ReadState(state,snapshot);
            fprintf(stderr,"terminal Start result=%u readable=%u phase=%u error=%u detail=%08X\n",
                    result,readable?1u:0u,snapshot.phase,snapshot.error,snapshot.error_detail);
        }
        return admitted;
    };
    bool active=activate();
    if(active && !fatal) {
        ReadState(state,snapshot); context.monitor=snapshot.monitor_thread;
        clockInstalled=Replace(clockCell,A(reinterpret_cast<void*>(&BattleTerminalClock)));
        Check(clockInstalled,"observe genuine final clock caller during a clean calibration Stop");
        const U result=stop(nullptr);
        Check(result==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
              BattleTransitionReleased(snapshot) && context.removalCaller,
              "learn the last real removal deadline only after successful complete cleanup");
        active=clockInstalled && context.removalCaller && activate();
        if(active) {
            ReadState(state,snapshot); context.monitor=snapshot.monitor_thread;
            InterlockedExchange(&context.stage,-1);
            const U savedRoot=*reinterpret_cast<U*>(engine+0xF8);
            Put(engine,0xF8,0); // a real missing world, without destroying the owned model
            const bool waiting=WaitFor(state,snapshot,[](const kntwr_status& value) {
                return value.phase==KNTWR_WAITING_BATTLE || value.phase==KNTWR_FAILED;
            }) && snapshot.phase==KNTWR_WAITING_BATTLE;
            const bool learned=waiting && context.ordinaryCaller;
            InterlockedExchange(&context.stage,-2); // public Stop cannot supply a missing ordinary deadline
            const U ordinaryStop=stop(nullptr);
            Put(engine,0xF8,savedRoot);
            Check(waiting && ordinaryStop==0 && ReadState(state,snapshot) &&
                  snapshot.phase==KNTWR_STOPPED && BattleTransitionReleased(snapshot) && learned,
                  "learn ordinary removal from genuine world loss independently of terminal compiler inlining");
            active=waiting && ordinaryStop==0 && learned && activate();
        }
    }
    if(active) {
        scene.ResetEntries(); fault.faults=fault.published=fault.errors=0;
        const bool armed=VirtualProtect(output,4096,PAGE_NOACCESS,&previous)!=0;
        Check(armed,"arm an actual native assignment before terminal refusal");
        if(armed) SyncNativeCall(model,output,frame);
        Check(fault.faults==1 && fault.published==1 && !fault.errors && scene.Published(),
              "terminal refusal begins with actual nonempty owned formation publication");
        Check(WaitFor(state,snapshot,[](const kntwr_status& value) {
                  return value.battle_words[24]==1 && value.battle_words[25]==1 &&
                      value.battle_words[26]==4 && value.battle_words[27]==2;
              }),"terminal starting receipt includes the real solver and published entries");
        context.active=snapshot; context.monitor=snapshot.monitor_thread;
        if(fatal) {
            clockInstalled=Replace(clockCell,A(reinterpret_cast<void*>(&BattleTerminalClock)));
            raiseInstalled=Replace(raiseCell,A(reinterpret_cast<void*>(&BattleTerminalRaise)));
            Check(clockInstalled && raiseInstalled,"observe real post-commit fatal publication and forward the real OS raise");
            if(clockInstalled && raiseInstalled) InterlockedExchange(&context.stage,1);
            stop(nullptr);
            Check(false,"genuine post-pair cleanup failure must terminate, not return or park");
        } else {
            memcpy(context.routeForeign,context.routeOwned,8); context.routeForeign[7]^=0x40;
            int32_t displacement=0; memcpy(&displacement,context.routeOwned+1,4);
            context.savedRoute=A(At(0x57DF40))+5+displacement;
            context.output=output+4096;
            context.startEntrant=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            context.parkedEntrant=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            sleepInstalled=Replace(sleepCell,A(reinterpret_cast<void*>(&BattleTerminalSleep)));
            const bool prepared=context.routeOwned[0]==0xE9 && context.startEntrant &&
                context.parkedEntrant && sleepInstalled;
            Check(prepared,"retain the actual native route and prepare a genuine admission waiter");
            if(prepared) entrant=CreateThread(nullptr,0,&BattleTerminalNative,nullptr,0,nullptr);
            Check(entrant!=nullptr,"create a late saved-native-route entrant without an owned epoch");
            if(entrant) {
                InterlockedExchange(&context.stage,1);
                Put(model,0x58,0); // real model tick regression drives ordinary/inter-world Deactivate
                Check(WaitFor(state,snapshot,[](const kntwr_status& value) {
                          return value.phase==KNTWR_FAILED;
                      }),"ordinary entry-removal refusal reaches terminal FAILED cleanup");
            }
            const U result=stop(nullptr);
            SetEvent(context.startEntrant);
            const bool drained=!entrant || WaitForSingleObject(entrant,5000)==WAIT_OBJECT_0;
            Check(drained,"late native bridge execution drains before fixture release");
            if(!drained) ExitProcess(1);
            if(entrant) CloseHandle(entrant);
            Check(result==6 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
                  snapshot.error==6 && snapshot.error_detail==A(At(0x57DF40)) &&
                  !snapshot.root && !snapshot.model && !snapshot.active_mask &&
                  BattleTransitionReleased(snapshot) && !snapshot.battle_words[21] &&
                  context.injected==1 && context.removalCalls>=2 && context.parked==1 &&
                  context.cleanupComplete==1 && context.releasedAtReturn && !context.errors &&
                  *context.taskSlot==originalTask && ReadOnly(context.taskSlot) &&
                  !memcmp(At(0x555CEB),context.ordinaryOriginal,8) &&
                  !memcmp(At(0x539CA5),context.cacheOriginal,8) &&
                  !memcmp(At(0x57DF40),context.routeForeign,8),
                  "ordinary refusal retains only released-state native forwarding through terminal cleanup");
            const kntwr_status cleaned=snapshot;
            unsigned char lateOutput[3]{}; U lateFrame[2]{};
            using NativeTick=U (__fastcall*)(void*,void*,U,U);
            Check(reinterpret_cast<NativeTick>(context.savedRoute)(model,nullptr,A(lateOutput),A(lateFrame))==A(lateOutput) &&
                  lateOutput[0]==1 && !lateOutput[1] && !lateOutput[2] &&
                  ReadState(state,snapshot) && BattleTransitionReleased(snapshot) &&
                  !memcmp(snapshot.battle_words,cleaned.battle_words,sizeof(snapshot.battle_words)),
                  "a late saved real route executes native output without touching retired owned counters");
            Check(CavalryPatchBytes(0x57DF40,context.routeOwned,8),
                  "repair only the test-owned final-entry mismatch, retaining the resident bridge");
            Check(start(&config)==1 && stop(nullptr)==6 && ReadState(state,snapshot) &&
                  snapshot.phase==KNTWR_FAILED && BattleTransitionReleased(snapshot) &&
                  !memcmp(snapshot.battle_words,cleaned.battle_words,sizeof(snapshot.battle_words)) &&
                  !memcmp(At(0x57DF40),context.routeOwned,8),
                  "terminal cleaned refusal rejects restart and does not retry restoration after byte repair");
        }
    } else stop(nullptr);
    const bool clockRestored=!clockInstalled || Replace(clockCell,clockOriginal);
    const bool sleepRestored=!sleepInstalled || Replace(sleepCell,sleepOriginal);
    const bool raiseRestored=!raiseInstalled || Replace(raiseCell,context.raiseOriginal);
    Check(clockRestored && sleepRestored && raiseRestored,"restore terminal OS-call imports after real monitor drain");
    if(context.startEntrant) CloseHandle(context.startEntrant);
    if(context.parkedEntrant) CloseHandle(context.parkedEntrant);
    battleTransitionFault=nullptr; RemoveVectoredExceptionHandler(handler);
    VirtualFree(output,0,MEM_RELEASE);
    Check(CavalryPatchBytes(0x5F9545,continuation,5),"restore private post-copy continuation after terminal frames drain");
    printf("native host lifecycle (owned terminal %s): checks=%u failures=%u\n",fatal?"fatal":"native-only",checks,failures);
    return failures?1:0;
}

// INITIAL native Publish versus the actual native display retirement, not a
// post-ACTIVE tick tail and not a G/model destructor. The destroyer enters the
// real holder vtable slot 2 (0x73E300 -> 739A20 -> 73A660(holder+0x70) -> 126E016(ctx,0x298)),
// i.e. whatever entry the runtime has installed there. Every native body runs:
// item vt0 (73E760 -> 73A970 -> 7C4B20, which early-returns for X+slot*F0+C0==-1),
// the sub-object destructors, the 61A700-layout critical-section teardown and the
// FF7EF0/126E016 free requests. The fixture allocator only turns requests that
// NATIVE code makes for fixture-owned pages into real VirtualFree(MEM_DECOMMIT);
// the item page is never freed by this fixture and is not claimed freed.
struct BattleDisplayRetire {
    enum Kind : U { kItem, kX, kY, kMap, kCtx, kKinds };
    volatile kntwr_status* state;
    uint8_t* page[kKinds];
    alignas(16) U holder[0x128/4];
    alignas(16) uint8_t record[0x700];
    uint8_t normal[0x3C];
    HANDLE startReader, readerParked, releaseReader, firstFree;
    volatile LONG readerId, destroyId, faulted, stepping, itemRead, errors, quit;
    volatile LONG freeRequests[kKinds], retired[kKinds], order[2*kKinds], orderCount;
    volatile LONG sizeMismatch, staleReads, staleThread, destroyerItemFaults, destroyReturned;
    U faultIp, staleAddress, staleIp, staleKind, destroyEntry, destroyResult;
    volatile LONG readerStage, readerReads, readerReadFailures, readerTicks, readerReturns, readerTrapStage;
    U readerPhase, readerError, readerDetail, readerRoot, readerModel, readerResult, readerOutput;
    U readerTrapCode, readerTrapIp, readerTrapAddress;
};
static BattleDisplayRetire* battleDisplayRetire;
static BattleDisplayRetire::Kind DisplayRetireKind(const BattleDisplayRetire& context,U address) {
    for(U kind=0;kind<BattleDisplayRetire::kKinds;++kind) {
        const U base=A(context.page[kind]);
        if(address>=base && address-base<4096) return static_cast<BattleDisplayRetire::Kind>(kind);
    }
    return BattleDisplayRetire::kKinds;
}
static LONG CALLBACK BattleDisplayRetireException(EXCEPTION_POINTERS* exception) {
    auto* context=battleDisplayRetire;
    if(!context) return EXCEPTION_CONTINUE_SEARCH;
    auto& fault=*exception->ExceptionRecord;
    const DWORD thread=GetCurrentThreadId();
    const bool reader=thread==static_cast<DWORD>(context->readerId);
    if(reader) {
        context->readerTrapCode=fault.ExceptionCode; context->readerTrapIp=A(fault.ExceptionAddress);
        context->readerTrapAddress=fault.NumberParameters>=2 ? static_cast<U>(fault.ExceptionInformation[1]) : 0;
    }
    if(reader && fault.ExceptionCode==EXCEPTION_SINGLE_STEP && InterlockedExchange(&context->stepping,0)) {
        exception->ContextRecord->EFlags&=~0x100u;
        InterlockedExchange(&context->readerTrapStage,2);
        const U resumed=exception->ContextRecord->Eip;
        if(resumed>context->faultIp && resumed-context->faultIp<=15u)
            InterlockedExchange(&context->itemRead,1); // the actual item+14 instruction completed
        else InterlockedOr(&context->errors,32); // an unwind/handler trap is not read evidence
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if(fault.ExceptionCode!=EXCEPTION_ACCESS_VIOLATION || fault.NumberParameters<2) return EXCEPTION_CONTINUE_SEARCH;
    const U address=static_cast<U>(fault.ExceptionInformation[1]);
    const U item=A(context->page[BattleDisplayRetire::kItem]);
    if(reader && fault.ExceptionInformation[0]==0 && address==item+0x14u &&
       !InterlockedCompareExchange(&context->faulted,1,0)) {
        context->faultIp=A(fault.ExceptionAddress);
        InterlockedExchange(&context->readerTrapStage,1);
        SetEvent(context->readerParked);
        if(WaitForSingleObject(context->releaseReader,5000)!=WAIT_OBJECT_0)
            InterlockedOr(&context->errors,1);
        DWORD previous=0;
        if(!VirtualProtect(context->page[BattleDisplayRetire::kItem],4096,PAGE_READWRITE,&previous))
            InterlockedOr(&context->errors,2);
        // The same instruction runs again under a one-shot trap: its completion
        // is observed, not assumed, and a stale-page fault is never swallowed here.
        InterlockedExchange(&context->stepping,1);
        exception->ContextRecord->EFlags|=0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if(thread==static_cast<DWORD>(context->destroyId) && address>=item && address-item<4096 &&
       !context->retired[BattleDisplayRetire::kItem]) {
        // Real item vt0 read/write by the native destructor: the owned page is an
        // ordinary live object once native code reaches it, so open only this page.
        DWORD previous=0;
        if(VirtualProtect(context->page[BattleDisplayRetire::kItem],4096,PAGE_READWRITE,&previous)) {
            InterlockedIncrement(&context->destroyerItemFaults);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        InterlockedOr(&context->errors,64);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const auto kind=DisplayRetireKind(*context,address);
    if(kind!=BattleDisplayRetire::kKinds && context->retired[kind] && context->staleReads<8) {
        // A touch of a page native code already asked to free is the use-after-free
        // itself. Record the real address/IP, then give the page back zeroed so the
        // child reaches its assertions instead of dying at the first stale access.
        if(!InterlockedCompareExchange(&context->staleReads,1,0)) {
            context->staleAddress=address; context->staleIp=A(fault.ExceptionAddress);
            context->staleKind=kind; InterlockedExchange(&context->staleThread,static_cast<LONG>(thread));
        } else InterlockedIncrement(&context->staleReads);
        if(VirtualAlloc(context->page[kind],4096,MEM_COMMIT,PAGE_READWRITE)) return EXCEPTION_CONTINUE_EXECUTION;
        InterlockedOr(&context->errors,128);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
// Native FF7EF0/126E016 requests for a fixture-owned page become a real decommit.
// Anything else stays on the process-heap fixtures the owned image already uses.
static bool BattleDisplayRetireTrack(void* block,U bytes,bool sized) {
    auto* context=battleDisplayRetire;
    if(!context || !block) return false;
    for(U kind=0;kind<BattleDisplayRetire::kKinds;++kind) {
        if(block!=context->page[kind]) continue;
        if(sized!=(kind==BattleDisplayRetire::kCtx) || (sized && bytes!=0x298u))
            InterlockedIncrement(&context->sizeMismatch);
        const LONG sequence=InterlockedIncrement(&context->orderCount)-1;
        if(sequence>=0 && static_cast<U>(sequence)<2*BattleDisplayRetire::kKinds)
            InterlockedExchange(&context->order[sequence],static_cast<LONG>(kind));
        InterlockedIncrement(&context->freeRequests[kind]);
        InterlockedExchange(&context->retired[kind],1);
        if(!VirtualFree(block,4096,MEM_DECOMMIT)) InterlockedOr(&context->errors,256);
        SetEvent(context->firstFree);
        return true;
    }
    return false;
}
static void __cdecl BattleDisplayRetireFree(void* block) {
    if(!BattleDisplayRetireTrack(block,0,false)) TestFree(block);
}
static void __cdecl BattleDisplayRetireSizedFree(void* block,U bytes) {
    if(!BattleDisplayRetireTrack(block,bytes,true)) TestCapacityFree(block,bytes);
}
static DWORD WINAPI BattleDisplayRetireReader(void* raw) {
    auto& context=*static_cast<BattleDisplayRetire*>(raw);
    InterlockedExchange(&context.readerStage,1); // entered, before the existing start-event wait
    if(WaitForSingleObject(context.startReader,5000)!=WAIT_OBJECT_0) {
        InterlockedOr(&context.errors,16); return 0;
    }
    InterlockedExchange(&context.readerStage,2); // start event consumed, polling runtime phase
    U frame[2]{}; uint8_t output[3]{};
    kntwr_status snapshot{};
    for(const ULONGLONG end=GetTickCount64()+6000;GetTickCount64()<end && !context.quit;Sleep(1)) {
        if(!ReadState(context.state,snapshot)) { InterlockedIncrement(&context.readerReadFailures); continue; }
        context.readerPhase=snapshot.phase; context.readerError=snapshot.error; context.readerDetail=snapshot.error_detail;
        context.readerRoot=snapshot.root; context.readerModel=snapshot.model;
        InterlockedIncrement(&context.readerReads);
        if(snapshot.phase==KNTWR_FAILED || snapshot.phase==KNTWR_STOPPED) break;
        if(snapshot.phase==KNTWR_ACTIVATING) {
            InterlockedExchange(&context.readerStage,3); // inside the actual native tick helper
            InterlockedIncrement(&context.readerTicks);
            context.readerResult=SyncNativeCall(model,output,frame);
            context.readerOutput=output[0]|(static_cast<U>(output[1])<<8)|(static_cast<U>(output[2])<<16);
            InterlockedIncrement(&context.readerReturns);
            InterlockedExchange(&context.readerStage,4); // native tick helper returned
            // One real native tick carries the held initial Publish; later ticks
            // would read a context the destroyer has legitimately retired.
            if(context.faulted) break;
        }
    }
    InterlockedExchange(&context.readerStage,5); // polling ended (deadline, quit or terminal phase)
    return 0;
}
static DWORD WINAPI BattleDisplayRetireNative(void* raw) {
    auto& context=*static_cast<BattleDisplayRetire*>(raw);
    InterlockedExchange(&context.destroyId,static_cast<LONG>(GetCurrentThreadId()));
    // Slot 2 of the live holder vtable, read at call time: the stock 73E300 or any
    // entry the runtime has installed over it. Flag 0: no holder delete.
    context.destroyEntry=*reinterpret_cast<U*>(static_cast<uintptr_t>(context.holder[0]+8));
    using Destroy=U (__thiscall*)(void*,U);
    context.destroyResult=reinterpret_cast<Destroy>(static_cast<uintptr_t>(context.destroyEntry))(context.holder,0);
    InterlockedExchange(&context.destroyReturned,1);
    return 0;
}
static U birthSavedEsp, birthEmptyEntry, birthDisplayEntry;
static void BirthManagerFunction() {}
// Enter the actual constructor-owned empty store 593DBC (EBP=system) and the completed
// live-birth store 549199 (EAX=system, ECX=outer, EBX=manager) with the native register
// contract. Their unmodified continuations 593DC6/5491A1 are replaced only in this private
// mapping, after the runtime published WAITING_BATTLE, so each adapter returns to the test.
static __declspec(naked) void __stdcall BirthEmptyCall(void*) {
    __asm {
        pushfd
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        mov [esp+200h],esi
        mov birthSavedEsp,esp
        mov ebp,[esi+40]
        jmp dword ptr [birthEmptyEntry]
    }
}
static __declspec(naked) void BirthEmptyResume() {
    __asm {
        mov esp, birthSavedEsp
        fxrstor [esp]
        mov esp,[esp+200h]
        popad
        popfd
        ret 4
    }
}
static bool ObserveOwnedEmptyBirth(volatile kntwr_status* state,BattleNativeViewProof* proof) {
    // Deterministic lifecycle discriminator: a delayed observer must still see the
    // authoritative WAITING_BATTLE boundary when the fixture withholds world identity.
    // This is test-only and inert unless the environment variable is set explicitly.
    wchar_t delayText[16]{};
    const DWORD delayChars=GetEnvironmentVariableW(L"KNTWR_TEST_LATE_BIRTH_HELPER_MS",delayText,
                                                     static_cast<DWORD>(sizeof delayText/sizeof delayText[0]));
    if(delayChars && delayChars<sizeof delayText/sizeof delayText[0]) {
        unsigned delay=0;
        bool digits=true;
        for(DWORD i=0;i<delayChars;++i) {
            if(delayText[i]<L'0' || delayText[i]>L'9') { digits=false; break; }
            delay=delay*10u+static_cast<unsigned>(delayText[i]-L'0');
        }
        if(digits && delay && delay<=5000) Sleep(delay);
    }
    kntwr_status waiting{};
    bool reached=false;
    for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1)) {
        if(!ReadState(state,waiting)) continue;
        if(waiting.phase==KNTWR_WAITING_BATTLE || waiting.phase==KNTWR_FAILED) { reached=true; break; }
    }
    if(!reached || waiting.phase!=KNTWR_WAITING_BATTLE || waiting.error ||
       *reinterpret_cast<uint8_t*>(At(0x593DBC))!=0xE9) return false;
    uint8_t resumeStock[5];
    memcpy(resumeStock,At(0x593DC6),sizeof(resumeStock));
    if(!RedirectImage(0x593DC6,reinterpret_cast<void*>(&BirthEmptyResume))) return false;
    U* heapAllocCell=proof ? ModuleImport(runtimeModule,"HeapAlloc") : nullptr;
    const U heapAllocOriginal=heapAllocCell ? *heapAllocCell : 0;
    bool captureInstalled=!proof;
    if(proof) {
        *proof={};
        nativeViewHeapAllocOriginal=reinterpret_cast<NativeViewHeapAlloc>(static_cast<uintptr_t>(heapAllocOriginal));
        nativeViewBirthCapture=proof; nativeViewBirthThread=GetCurrentThreadId();
        captureInstalled=heapAllocCell && nativeViewHeapAllocOriginal &&
            Replace(heapAllocCell,A(reinterpret_cast<void*>(&CaptureNativeViewHeapAlloc)));
        if(!captureInstalled) nativeViewBirthCapture=nullptr;
    }
    if(!captureInstalled) {
        CavalryPatchBytes(0x593DC6,resumeStock,sizeof(resumeStock));
        return false;
    }
    birthEmptyEntry=A(At(0x593DBC));
    BirthEmptyCall(root);
    nativeViewBirthCapture=nullptr;
    const bool captureRestored=!proof || Replace(heapAllocCell,heapAllocOriginal);
    const bool resumeRestored=CavalryPatchBytes(0x593DC6,resumeStock,sizeof(resumeStock));
    return captureRestored && resumeRestored && (!proof || SealNativeViewProof(*proof));
}
static __declspec(naked) void __stdcall BirthDisplayCall(void*,void*,void*) {
    __asm {
        pushfd
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        mov [esp+200h],esi
        mov birthSavedEsp,esp
        mov eax,[esi+40]
        mov ecx,[esi+44]
        mov ebx,[esi+48]
        jmp dword ptr [birthDisplayEntry]
    }
}
static __declspec(naked) void BirthDisplayResume() {
    __asm {
        mov esp, birthSavedEsp
        fxrstor [esp]
        mov esp,[esp+200h]
        popad
        popfd
        ret 12
    }
}
static int BattleInitialDisplayRetireFixture(kntwr_start_fn start,kntwr_stop_fn stop,
    volatile kntwr_status* state,kntwr_config config) {
    BattleDisplayRetire context{};
    context.state=state;
    bool pages=true;
    for(U kind=0;kind<BattleDisplayRetire::kKinds;++kind) {
        context.page[kind]=static_cast<uint8_t*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        pages=pages && context.page[kind];
    }
    context.startReader=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    context.readerParked=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    context.releaseReader=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    context.firstFree=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    const HANDLE events[]={context.startReader,context.readerParked,context.releaseReader,context.firstFree};
    bool eventsReady=true;
    for(HANDLE event:events) eventsReady=eventsReady && event;
    constexpr U holderVtableVa=0x1340104, itemVtableVa=0x1340910, emptyStringVa=0x14A2F50;
    uint8_t *const item=context.page[BattleDisplayRetire::kItem], *const x=context.page[BattleDisplayRetire::kX],
            *const y=context.page[BattleDisplayRetire::kY], *const map=context.page[BattleDisplayRetire::kMap],
            *const ctx=context.page[BattleDisplayRetire::kCtx];
    // The native image's IAT is raw in this private mapping: bind only the two real OS calls
    // 61A700/4C3A10 make for their critical sections (no result is substituted).
    const bool prepared=pages && eventsReady &&
        *At(holderVtableVa+8)==A(At(0x73E300)) && *At(itemVtableVa)==A(At(0x73E760)) &&
        Replace(At(0x13071BC),A(reinterpret_cast<void*>(&InitializeCriticalSectionAndSpinCount))) &&
        Replace(At(0x13071C0),A(reinterpret_cast<void*>(&DeleteCriticalSection))) &&
        RedirectImage(0x10D3140,reinterpret_cast<void*>(&TestCapacityAllocate)) &&
        RedirectImage(0xFF7EF0,reinterpret_cast<void*>(&BattleDisplayRetireFree)) &&
        RedirectImage(0x126E016,reinterpret_cast<void*>(&BattleDisplayRetireSizedFree));
    Check(prepared,"prepare actual holder/display layout and fixture allocator for native-requested page frees");
    const auto cleanupPrepare=[&] {
        for(HANDLE event:events) if(event) CloseHandle(event);
        for(U kind=0;kind<BattleDisplayRetire::kKinds;++kind) if(context.page[kind]) VirtualFree(context.page[kind],0,MEM_RELEASE);
    };
    if(!prepared) { cleanupPrepare(); return 1; }
    BindLocoScene(true); // no model+C4 bitmap: this race never reaches G, and an unowned C4 without an avoid group is refused by workload capture (0xCA0C0000)
    Put(armyManager,8,A(model)); Put(armyManager,0x14,8); Put(model,0x140,0);
    root[0x2829C]=1;
    Put(model,0,0); // no world identity until the native birth stores have been entered
    // Registered completed item for slot 2, with its native X/Y registration. X+2*F0+C0==-1
    // is the legitimate no-device state 7C4B20 early-returns on during item vt0.
    const U sentinel=emptyStringVa+delta;
    const U xSlot=A(x+2*0xF0), ySlot=A(y+2*0xFC);
    Put(item,0,A(At(itemVtableVa))); Put(item,4,A(root)); Put(item,8,A(context.record));
    Put(item,0x14,xSlot); Put(item,0x18,ySlot);
    Put(x,2*0xF0+0xC0,0xFFFFFFFFu); Put(y,2*0xFC,A(context.record));
    Put(context.record,0x2C,2); Put(context.record,0x10,A(context.normal));
    const float up=1.0f; memcpy(context.normal+0x34,&up,4);
    Put(map,8,A(item));
    // ctx (0x298): item map, X/Y bases and native-constructed 61A700 members; every other
    // owned container/array is its legitimate empty state, so native ownership alone frees.
    Put(ctx,0x18,3); Put(ctx,0x1C,A(map)); Put(ctx,0x28C,A(x)); Put(ctx,0x290,A(y));
    Put(ctx,0x1A4,sentinel); Put(ctx,0x1B4,sentinel); // empty wide-string sentinels read by 4F0930
    using Construct=void* (__thiscall*)(void*);
    const auto construct=reinterpret_cast<Construct>(At(0x61A700));
    uint8_t* const members[]={ctx+0x80,ctx+0xCC,ctx+0x118,reinterpret_cast<uint8_t*>(context.holder)+0x20};
    for(uint8_t* member:members) construct(member);
    context.holder[0]=holderVtableVa+delta; Put(reinterpret_cast<uint8_t*>(context.holder),0xC,sentinel);
    Put(reinterpret_cast<uint8_t*>(context.holder),0x70,A(ctx));
    Put(reinterpret_cast<uint8_t*>(context.holder),0x14,A(root)); // system backlink read by the retirement gate
    Put(reinterpret_cast<uint8_t*>(context.holder),0x1C,A(model)); Put(ctx,4,A(root));
    uint8_t continuation[5]; memcpy(continuation,At(0x5F9545),sizeof(continuation));
    syncNativeCallAddress=A(At(0x5F952D));
    battleDisplayRetire=&context;
    void* handler=AddVectoredExceptionHandler(1,&BattleDisplayRetireException);
    DWORD protection=0,readerId=0;
    HANDLE reader=CreateThread(nullptr,0,&BattleDisplayRetireReader,&context,0,&readerId);
    InterlockedExchange(&context.readerId,static_cast<LONG>(readerId));
    const bool continuationReady=handler && reader &&
        RedirectImage(0x5F9545,reinterpret_cast<void*>(&SyncNativeResume));
    const bool protectedItem=continuationReady && VirtualProtect(item,4096,PAGE_NOACCESS,&protection);
    const bool armed=protectedItem;
    Check(armed,"arm only the actual registered slot2 item read in the genuine initial native publication");
    config={KNTWR_ABI,sizeof(config),KNTWR_LOCO,0,A(image),10,0,0,0};
    config.main_thread_id=readerId; config.scheduling_flags=KNTWR_BATTLE_DOD;
    const U admitted=armed ? start(&config) : 1;
    Check(admitted==0,"select owned battle before its initial publication and before enabled is published");
    // Observers are installed before WAITING_BATTLE is published; only after it are the
    // authentic birth stores entered, with owned valid objects and no metadata seed.
    static U managerVtable[2], manager[1];
    managerVtable[1]=A(reinterpret_cast<void*>(&BirthManagerFunction)); manager[0]=A(managerVtable);
    uint8_t emptyResumeStock[5]{}, displayResumeStock[5]{};
    bool resumeAttempted=false, birthObservers=false, birthed=false;
    bool waitingReached=false, emptyRedirected=false, displayRedirected=false;
    bool emptyRestored=true, liveRestored=true;
    U emptyIdentity=0, liveIdentity=0;
    kntwr_status waiting{};
    if(admitted==0 && (waitingReached=WaitFor(state,waiting,[](const kntwr_status& s){
           return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED; })) &&
       waiting.phase==KNTWR_WAITING_BATTLE && !waiting.error) {
        birthObservers=*reinterpret_cast<uint8_t*>(At(0x593DBC))==0xE9 && *reinterpret_cast<uint8_t*>(At(0x549199))==0xE9;
        memcpy(emptyResumeStock,At(0x593DC6),5); memcpy(displayResumeStock,At(0x5491A1),5);
        resumeAttempted=true;
        if((emptyRedirected=RedirectImage(0x593DC6,reinterpret_cast<void*>(&BirthEmptyResume))) &&
           (displayRedirected=RedirectImage(0x5491A1,reinterpret_cast<void*>(&BirthDisplayResume)))) {
            birthEmptyEntry=A(At(0x593DBC)); birthDisplayEntry=A(At(0x549199));
            BirthEmptyCall(root);
            emptyIdentity=*reinterpret_cast<U*>(root+0x28200);
            BirthDisplayCall(root,context.holder,manager);
            liveIdentity=*reinterpret_cast<U*>(root+0x28200);
            birthed=liveIdentity==A(context.holder);
        }
    }
    bool resumesRestored=true;
    if(resumeAttempted) {
        emptyRestored=CavalryPatchBytes(0x593DC6,emptyResumeStock,5);
        liveRestored=CavalryPatchBytes(0x5491A1,displayResumeStock,5);
        resumesRestored=emptyRestored && liveRestored;
        resumeAttempted=!resumesRestored;
        Check(resumesRestored,"restore private birth-store continuations before publishing world identity");
    }
    Check(birthObservers,"startup observers cover native stores 593DBC/549199 before WAITING_BATTLE");
    Check(birthed,"native empty store then live-birth store publish the owned holder through the installed entries");
    if(birthed && resumesRestored) Put(model,0,A(root)); else InterlockedExchange(&context.quit,1);
    const BOOL readerSignaled=SetEvent(context.startReader);
    const DWORD parkWait=admitted==0 ? WaitForSingleObject(context.readerParked,5000) : WAIT_FAILED;
    const bool parked=admitted==0 && parkWait==WAIT_OBJECT_0;
    kntwr_status snapshot{};
    Check(parked && ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVATING &&
          !snapshot.active_mask && !snapshot.error && context.faultIp && InRuntime(context.faultIp),
          "genuine initial Publish holds map[2] item+14 while configured DOD has no enabled publication");
    if(!parked) {
        kntwr_status diagnostic{}; const bool readable=ReadState(state,diagnostic);
        fprintf(stderr,"INITIAL Publish PREREQUISITE: start=%u state_read=%u phase=%u error=%u detail=%08x active=%08x "
                "world_root/model=%08x/%08x expected=%08x/%08x engine_root=%08x root_model=%08x model_root=%08x\n",
                admitted,readable?1u:0u,diagnostic.phase,diagnostic.error,diagnostic.error_detail,diagnostic.active_mask,
                diagnostic.root,diagnostic.model,A(root),A(model),*reinterpret_cast<U*>(engine+0xF8),
                *reinterpret_cast<U*>(root+8),*reinterpret_cast<U*>(model));
        fprintf(stderr,"INITIAL Publish PREREQUISITE: handler=%u reader=%u continuation=%u protect=%u waiting_helper=%u "
                "waiting_phase/error/detail=%u/%u/%08x birth_hooks=%u redirects=%u/%u restores=%u/%u "
                "empty/live/expected_identity=%08x/%08x/%08x birthed=%u signal=%lu park_wait=%08lx\n",
                handler?1u:0u,reader?1u:0u,continuationReady?1u:0u,protectedItem?1u:0u,waitingReached?1u:0u,
                waiting.phase,waiting.error,waiting.error_detail,birthObservers?1u:0u,emptyRedirected?1u:0u,
                displayRedirected?1u:0u,emptyRestored?1u:0u,liveRestored?1u:0u,emptyIdentity,liveIdentity,
                A(context.holder),birthed?1u:0u,static_cast<DWORD>(readerSignaled),parkWait);
        fprintf(stderr,"INITIAL Publish PREREQUISITE: reader_tid=%ld configured_tid=%u stage=%ld(1=wait,2=poll,3=tick,4=returned,5=end) "
                "reads/failures=%ld/%ld last_phase/error/detail=%u/%u/%08x last_root/model=%08x/%08x "
                "ticks/returns=%ld/%ld result=%08x output=%06x trap_stage=%ld(1=held,2=step) trap_code/ip/address=%08x/%08x/%08x "
                "expected_item_read=%08x faulted=%ld stepping=%ld completed=%ld errors=%ld quit=%ld\n",
                context.readerId,config.main_thread_id,context.readerStage,context.readerReads,context.readerReadFailures,
                context.readerPhase,context.readerError,context.readerDetail,context.readerRoot,context.readerModel,
                context.readerTicks,context.readerReturns,context.readerResult,context.readerOutput,context.readerTrapStage,
                context.readerTrapCode,context.readerTrapIp,context.readerTrapAddress,A(item)+0x14,
                context.faulted,context.stepping,context.itemRead,context.errors,context.quit);
        fflush(stderr);
    }
    HANDLE destroy=parked ? CreateThread(nullptr,0,&BattleDisplayRetireNative,&context,0,nullptr) : nullptr;
    // Observe lifetime, not a guessed phase/latch: the actual display retirement may enter
    // its installed entry, but while this actual publication read is held it must not
    // request a free of X/Y/map/ctx (nor of the item). No OS result is replaced.
    const DWORD boundary=destroy ? WaitForSingleObject(context.firstFree,1000) : WAIT_FAILED;
    const bool entryInstalled=context.destroyEntry && InRuntime(context.destroyEntry);
    LONG requestsWhileHeld[BattleDisplayRetire::kKinds];
    for(U kind=0;kind<BattleDisplayRetire::kKinds;++kind) requestsWhileHeld[kind]=context.freeRequests[kind];
    Check(boundary==WAIT_TIMEOUT && context.destroyEntry && context.destroyId &&
          !context.orderCount && WaitForSingleObject(destroy,0)==WAIT_TIMEOUT,
          "native display retirement requests no page free while the initial Publish item+14 read is held");
    if(boundary==WAIT_OBJECT_0) {
        fprintf(stderr,"INITIAL Publish OLD RED: registered item=%08x item+14=%08x ip=%08x runtime_rva=%08x "
                "installed_entry=%u entry=%08x native free requests while held: X=%ld Y=%ld map=%ld ctx=%ld item=%ld "
                "order_count=%ld item_read_completed=%ld errors=%ld\n",
                A(item),A(item)+0x14u,context.faultIp,context.faultIp-A(runtimeModule),
                entryInstalled?1u:0u,context.destroyEntry,requestsWhileHeld[BattleDisplayRetire::kX],
                requestsWhileHeld[BattleDisplayRetire::kY],requestsWhileHeld[BattleDisplayRetire::kMap],
                requestsWhileHeld[BattleDisplayRetire::kCtx],requestsWhileHeld[BattleDisplayRetire::kItem],
                context.orderCount,context.itemRead,context.errors);
        fflush(stderr);
    }
    SetEvent(context.releaseReader);
    const bool destroyed=!destroy || WaitForSingleObject(destroy,10000)==WAIT_OBJECT_0;
    if(!destroyed) ExitProcess(1); // never retire fixture state under a live native destructor
    InterlockedExchange(&context.quit,1);
    const bool readerDone=!reader || WaitForSingleObject(reader,5000)==WAIT_OBJECT_0;
    if(!readerDone) ExitProcess(1);
    if(context.staleReads) {
        fprintf(stderr,"INITIAL Publish OLD RED: reader touched a page native display retirement already freed: "
                "kind=%u(X=1,Y=2,map=3,ctx=4,item=0) address=%08x ip=%08x runtime_rva=%08x thread=%ld reader=%ld "
                "touches=%ld item_read_completed=%ld\n",
                context.staleKind,context.staleAddress,context.staleIp,context.staleIp-A(runtimeModule),
                context.staleThread,context.readerId,context.staleReads,context.itemRead);
        fflush(stderr);
    }
    Check(parked && destroy && context.itemRead==1 && !context.staleReads && !context.errors,
          "held initial Publish completes its item+14 read and no later read touches a retired display page");
    const LONG expected[]={BattleDisplayRetire::kX,BattleDisplayRetire::kY,BattleDisplayRetire::kMap,BattleDisplayRetire::kCtx};
    bool ordered=context.orderCount==4;
    for(U i=0;ordered && i<4;++i) ordered=context.order[i]==expected[i];
    MEMORY_BASIC_INFORMATION pageInfo{};
    bool released=true;
    for(U kind=BattleDisplayRetire::kX;kind<BattleDisplayRetire::kKinds;++kind)
        released=released && VirtualQuery(context.page[kind],&pageInfo,sizeof(pageInfo)) && pageInfo.State!=MEM_COMMIT &&
            context.freeRequests[kind]==1;
    Check(context.destroyReturned==1 && context.destroyResult==A(context.holder) && ordered && released &&
          !context.freeRequests[BattleDisplayRetire::kItem] && !context.sizeMismatch,
          "native retirement later frees X, Y, map then ctx(0x298) exactly once each; item is not claimed freed");
    printf("display retirement entry=%08x installed_in_runtime=%u item_vt0_faults=%ld birth_observers=%u\n",
           context.destroyEntry,entryInstalled?1u:0u,context.destroyerItemFaults,birthObservers?1u:0u);
    stop(nullptr);
    Check(CavalryPatchBytes(0x5F9545,continuation,sizeof(continuation)),
          "restore private continuation only after reader/destructor/monitor drain");
    if(resumeAttempted)
        Check(CavalryPatchBytes(0x593DC6,emptyResumeStock,5) && CavalryPatchBytes(0x5491A1,displayResumeStock,5),
              "restore private birth-store continuations after the registry retired");
    if(handler) RemoveVectoredExceptionHandler(handler);
    battleDisplayRetire=nullptr;
    if(!destroy) for(uint8_t* member:members) DeleteCriticalSection(reinterpret_cast<CRITICAL_SECTION*>(member+0x34));
    if(reader) CloseHandle(reader);
    if(destroy) CloseHandle(destroy);
    cleanupPrepare();
    printf("native host lifecycle (INITIAL publication/native display retirement): checks=%u failures=%u\n",checks,failures);
    return failures?1:0;
}


// ABI QUALIFICATION ONLY of the SYSTEM destruction wrapper's CPU-state contract. The native body is NOT executed:
// a test-owned observer replaces its first instruction (original route: the live 5A8A66; private route: the emitted
// AVOID_5A8A60_BODY clone entry) and stands in for its computation and epilogue. It proves nothing about the actual
// native body, its frees or its completion. Everything around it is production: entry hook or private joined entry,
// the runtime wrapper, the historical 6-byte prologue replay and the returns. The private BODY/entry addresses are
// derived from the generated clone-layout metadata and cross-checked against three published site callees.
struct SystemAbiRegisters { U edi,esi,ebp,esp,ebx,edx,ecx,eax,flags; };
static SystemAbiRegisters systemAtBody, systemReturned;
static U systemThis, systemEntry, systemSavedEbx, systemCallStack, systemReturnStack;
static volatile LONG systemBodyCalls;
__declspec(align(16)) static uint8_t systemFxOriginal[512], systemFxBefore[512], systemFxAtBody[512],
    systemFxBodyOut[512], systemFxReturned[512];
__declspec(align(16)) static const U systemXmm[4]={0x12345678,0x9ABCDEF0,0x13579BDF,0x2468ACE0};
__declspec(align(16)) static const U systemOutXmm[4]={0xA5A5A5A5,0x5A5A5A5A,0xC3C3C3C3,0x3C3C3C3C};
static const unsigned short systemCw=0x027F, systemOutCw=0x0B7F;
static const U systemMxcsr=0x5F80, systemOutMxcsr=0x3F80, systemOutEax=0xB0DECAFEu, systemOutFlags=0xED7u;
// Stands in for the native body at 5A8A66 (ESP: saved EBX, 0x38 locals, return into the caller of the body).
__declspec(naked) static void SystemBodyObserver() {
    __asm {
        pushfd
        pushad
        mov eax,[esp+36]
        mov systemSavedEbx,eax
        mov esi,esp
        lea edi,systemAtBody
        mov ecx,9
        cld
        rep movsd
        fxsave systemFxAtBody
        lock inc systemBodyCalls
        fninit
        fldcw systemOutCw
        fldln2
        ldmxcsr systemOutMxcsr
        movdqa xmm0,systemOutXmm
        movdqa xmm1,systemOutXmm
        movdqa xmm2,systemOutXmm
        movdqa xmm3,systemOutXmm
        movdqa xmm4,systemOutXmm
        movdqa xmm5,systemOutXmm
        movdqa xmm6,systemOutXmm
        movdqa xmm7,systemOutXmm
        fxsave systemFxBodyOut
        popad
        popfd
        pop ebx
        lea esp,[esp+38h]
        mov eax,systemOutEax
        push systemOutFlags
        popfd
        ret
    }
}
__declspec(naked) static void SystemRouteInvoke() {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        fxsave systemFxOriginal
        fninit
        fldcw systemCw
        fld1
        ldmxcsr systemMxcsr
        movdqa xmm0,systemXmm
        movdqa xmm1,systemXmm
        movdqa xmm2,systemXmm
        movdqa xmm3,systemXmm
        movdqa xmm4,systemXmm
        movdqa xmm5,systemXmm
        movdqa xmm6,systemXmm
        movdqa xmm7,systemXmm
        fxsave systemFxBefore
        mov eax,12345678h
        mov ecx,systemThis
        mov edx,23456789h
        mov ebx,3456789Ah
        mov ebp,456789ABh
        mov esi,56789ABCh
        mov edi,6789ABCDh
        push 603h
        popfd
        mov systemCallStack,esp
        call dword ptr [systemEntry]
        mov systemReturnStack,esp
        pushfd
        pushad
        mov esi,esp
        lea edi,systemReturned
        mov ecx,9
        cld
        rep movsd
        fxsave systemFxReturned
        popad
        popfd
        cld
        fxrstor systemFxOriginal
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
static DWORD WINAPI SystemRouteThread(void*) { SystemRouteInvoke(); return 0; }
static bool SystemPatchRaw(void* target,const void* bytes,size_t count) {
    DWORD old=0,ignored=0;
    if(!VirtualProtect(target,count,PAGE_EXECUTE_READWRITE,&old)) return false;
    memcpy(target,bytes,count);
    const bool flushed=FlushInstructionCache(GetCurrentProcess(),target,count)!=FALSE;
    return VirtualProtect(target,count,old,&ignored)!=FALSE && flushed;
}
static U SystemCloneOffset(U clone) {
    U cursor=0;
    for(U c=0;c<KNTWR_CLONE_COUNT;++c) {
        cursor=(cursor+15u)&~15u;
        if(c==clone) return cursor;
        cursor+=kntwr_specs[c].size;
    }
    return 0xFFFFFFFFu;
}
// Runs one route and checks its CPU-state contract. entry: the call target; patch: the body's first instruction.
static bool SystemRouteCase(const char* route,U entry,U patch,const uint8_t* patchStock) {
    char label[200];
    const auto named=[&](bool ok,const char* what) {
        snprintf(label,sizeof(label),"[%s route, observed-body ABI only] %s",route,what);
        Check(ok,label);
    };
    // Register the system through the authentic empty store so native-view retirement runs for real.
    uint8_t emptyResumeStock[5]{};
    memcpy(emptyResumeStock,At(0x593DC6),5);
    birthEmptyEntry=A(At(0x593DBC));
    bool birthed=false;
    if(RedirectImage(0x593DC6,reinterpret_cast<void*>(&BirthEmptyResume))) { BirthEmptyCall(root); birthed=true; }
    const bool resumeRestored=CavalryPatchBytes(0x593DC6,emptyResumeStock,5);
    uint8_t jump[5]={0xE9};
    const U relative=A(reinterpret_cast<void*>(&SystemBodyObserver))-patch-5;
    memcpy(jump+1,&relative,4);
    const bool patched=SystemPatchRaw(reinterpret_cast<void*>(static_cast<uintptr_t>(patch)),jump,5);
    named(birthed && resumeRestored && patched,"register the system and bind the body observer");
    bool ran=false;
    if(birthed && patched) {
        memset(&systemAtBody,0,sizeof(systemAtBody)); memset(&systemReturned,0,sizeof(systemReturned));
        systemBodyCalls=0; systemThis=A(root); systemEntry=entry;
        HANDLE thread=CreateThread(nullptr,0,&SystemRouteThread,nullptr,0,nullptr);
        ran=thread && WaitForSingleObject(thread,10000)==WAIT_OBJECT_0;
        if(!ran) ExitProcess(1); // the seeded frame and observer statics must outlive any blocked thread
        CloseHandle(thread);
    }
    if(patched) named(SystemPatchRaw(reinterpret_cast<void*>(static_cast<uintptr_t>(patch)),patchStock,5),
                      "restore the body bytes before the route is torn down");
    const SystemAbiRegisters& b=systemAtBody;
    const U left=b.esp+4+4+0x38, result=left-0x38;
    U parity=result&0xFF; parity^=parity>>4; parity^=parity>>2; parity^=parity>>1;
    const U subFlags=0x600|(left<0x38 ? 1u : 0u)|((parity&1) ? 0u : 4u)|((left^0x38^result)&0x10)|
        (result==0 ? 0x40u : 0u)|((result>>24)&0x80)|(((left^0x38)&(left^result)&0x80000000u)>>20);
    named(ran && systemBodyCalls==1,"the observed body is entered exactly once through the production wrapper");
    named(ran && b.eax==0x12345678u && b.ecx==systemThis && b.edx==0x23456789u && b.ebx==b.ecx &&
          b.ebp==0x456789ABu && b.esi==0x56789ABCu && b.edi==0x6789ABCDu && systemSavedEbx==0x3456789Au,
          "body sees the caller's EAX/EDX/EBP/ESI/EDI and saved EBX after the exact historical prologue");
    named(ran && (b.flags&0xED5)==subFlags,"body sees DF1 and the flags of the historical SUB ESP,0x38, not bookkeeping flags");
    named(ran && !memcmp(systemFxBefore,systemFxAtBody,288),"body sees the caller's x87 stack/control words, MXCSR and XMM0-7 unchanged");
    const SystemAbiRegisters& r=systemReturned;
    named(ran && r.eax==systemOutEax && (r.flags&0xED5)==(systemOutFlags&0xED5),
          "post-body bookkeeping preserves the body's EAX result and exit flags");
    named(ran && !memcmp(systemFxBodyOut,systemFxReturned,288),"post-body bookkeeping preserves the body's x87/MXCSR/XMM exit state");
    named(ran && r.ebx==0x3456789Au && r.ebp==0x456789ABu && r.esi==0x56789ABCu && r.edi==0x6789ABCDu &&
          systemReturnStack==systemCallStack,"native nonvolatile registers and the caller stack survive the route");
    const bool incomingBad=ran && !(b.eax==0x12345678u && b.ecx==systemThis && b.edx==0x23456789u && b.ebx==b.ecx &&
        b.ebp==0x456789ABu && b.esi==0x56789ABCu && b.edi==0x6789ABCDu && systemSavedEbx==0x3456789Au);
    const bool flagsBad=ran && (b.flags&0xED5)!=subFlags;
    const bool outBad=ran && !(r.eax==systemOutEax && (r.flags&0xED5)==(systemOutFlags&0xED5));
    if(incomingBad || flagsBad || outBad) // failure-only operands for the assertions above (expected / actual)
        fprintf(stderr,"[%s route] SYSTEM ABI operands: incoming eax %08x/%08x ecx %08x/%08x edx %08x/%08x ebx %08x/%08x(ecx) "
                "ebp %08x/%08x esi %08x/%08x edi %08x/%08x saved_ebx %08x/%08x; body_flags(mask ED5) %08x/%08x raw=%08x esp_at_body=%08x; "
                "outgoing eax %08x/%08x flags(mask ED5) %08x/%08x raw=%08x; returned ebx %08x ebp %08x esi %08x edi %08x esp %08x/%08x\n",
                route,0x12345678u,b.eax,systemThis,b.ecx,0x23456789u,b.edx,b.ecx,b.ebx,0x456789ABu,b.ebp,0x56789ABCu,b.esi,
                0x6789ABCDu,b.edi,0x3456789Au,systemSavedEbx,subFlags,b.flags&0xED5,b.flags,b.esp,
                systemOutEax,r.eax,systemOutFlags&0xED5,r.flags&0xED5,r.flags,r.ebx,r.ebp,r.esi,r.edi,systemCallStack,systemReturnStack);
    return ran;
}
static int SystemRouteAbiFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    BindLocoScene(true);
    Put(armyManager,8,A(model)); Put(armyManager,0x14,8); Put(model,0x140,0);
    root[0x2829C]=1; Put(model,0,0); Put(root,0x28200,0);
    config={KNTWR_ABI,sizeof(config),KNTWR_LOCO,0,A(image),10,0,0,0};
    config.main_thread_id=GetCurrentThreadId(); config.scheduling_flags=KNTWR_BATTLE_DOD;
    Check(start(&config)==0,"start the owned battle runtime so its native observers and SYSTEM routes install");
    kntwr_status waiting{};
    const bool ready=WaitFor(state,waiting,[](const kntwr_status& s){
        return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED; }) && waiting.phase==KNTWR_WAITING_BATTLE && !waiting.error;
    // A missing 5A8A60 hook means the runtime under test lacks the production wrapper route: that is a test
    // PREREQUISITE failure, not an ABI result of the wrapper.
    const bool hooked=ready && *reinterpret_cast<uint8_t*>(At(0x5A8A60))==0xE9;
    Check(hooked,"PREREQUISITE (not an ABI result): WAITING_BATTLE publishes the 5A8A60 original SYSTEM entry hook");
    // Emitted-clone derivation: cumulative 16-byte layout from the generated specs, anchored by three published callees.
    auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    U base=0;
    bool derived=false;
    if(hooked && siteCallee) {
        const U armies=SystemCloneOffset(KNTWR_CLONE_ARMIES), update=SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE),
                wrap=SystemCloneOffset(KNTWR_CLONE_AIWRAP), body=SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60_BODY),
                joined=SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60);
        base=siteCallee(2)-armies;
        derived=base && !(base&0xFFFu) && siteCallee(18)==base+update && siteCallee(24)==base+wrap &&
            !memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(base+body)),At(0x5A8A66),0x0D) &&
            *reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(base+joined))!=0xCC;
    }
    {
        // Diagnostic only: the emitted clones live in the runtime's private VirtualAlloc region, not inside its module image,
        // so no module-relative RVA applies; compare these absolute values with the runtime's initialized privateSystemBody.
        const U bodyOffset=SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60_BODY), joinedOffset=SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60);
        printf("system-route derivation: derived=%u base=%08x body=%08x(offset %05x) joined_entry=%08x(offset %05x) "
               "site_callee[2,18,24]=%08x,%08x,%08x layout_offsets[armies,update,aiwrap]=%05x,%05x,%05x\n",
               derived?1u:0u,base,base+bodyOffset,bodyOffset,base+joinedOffset,joinedOffset,
               siteCallee?siteCallee(2):0u,siteCallee?siteCallee(18):0u,siteCallee?siteCallee(24):0u,
               SystemCloneOffset(KNTWR_CLONE_ARMIES),SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE),SystemCloneOffset(KNTWR_CLONE_AIWRAP));
        fflush(stdout);
    }
    Check(derived,"PREREQUISITE (not an ABI result): emitted clone layout derived from metadata matches three site callees and the BODY source bytes");
    if(hooked) {
        uint8_t stock[5]; memcpy(stock,At(0x5A8A66),5);
        SystemRouteCase("original",A(At(0x5A8A60)),A(At(0x5A8A66)),stock);
    }
    if(derived) {
        const U body=base+SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60_BODY);
        uint8_t stock[5]; memcpy(stock,reinterpret_cast<const void*>(static_cast<uintptr_t>(body)),5);
        SystemRouteCase("private",base+SystemCloneOffset(KNTWR_CLONE_AVOID_5A8A60),body,stock);
    }
    Check(stop(nullptr)==0 && ReadState(state,waiting) && waiting.phase==KNTWR_STOPPED,"stop withdraws every observer after both routes drain");
    printf("native host lifecycle (SYSTEM route CPU-state ABI with observed body; not native-body/free completion): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

// STARTUP QUIESCENCE. An actual pre-hook invocation of the stock 5A8A60 SYSTEM destructor is suspended inside an
// ordinary native CALL made by the real body, so genuine return addresses sit on its stack:
//   "callee":        the body's first call 5A8A72 -> 56CCD0 (stack [esp]=5A8A77, the body's return address)
//   "nested callee": 5A8A72 -> 56CCD0 -> 4F0240 (stack [esp]=56CCE0, [esp+8]=5A8A77)
// The park point is the entry of that callee, redirected in the private mapping by a 5-byte jump to a stub that waits only
// for the harness thread's id (every other caller executes the displaced instructions and is counted as an error).
// 56CCD0 and 4F0240 are not clone source spans (kntwr_sources has no entry covering them), so every pin stays valid; the
// body itself (5A8A66+0x331) is never patched. No pending count or completion is faked. A thread whose EIP is literally
// inside the pinned body (no return address of its own) cannot be parked here without patching the pinned body or using
// an exception frame, neither of which is a genuine in-flight frame, so that case is NOT represented.
// While the thread is held, Start runs: the runtime must not publish READY (WAITING_BATTLE), install the 5A8A60 entry
// hook or otherwise expose observation. The old invocation is then released: the stub abandons the held frames through the
// native epilogue (pop ebx; add esp,0x38; ret) and the late Start must be admitted once quiescent. Release does not claim
// the native body completed; this is startup admission only.
struct StartupHold {
    HANDLE parked, release;
    volatile LONG errors, otherCallers;
    U tid, stack[4];
};
static StartupHold startupHold;
static U startupResume;
static void __cdecl StartupParkWait(const U* stack) {
    auto& h=startupHold;
    for(U i=0;i<4;++i) h.stack[i]=stack[i];
    SetEvent(h.parked);
    if(WaitForSingleObject(h.release,30000)!=WAIT_OBJECT_0) InterlockedOr(&h.errors,1);
}
// Both stubs use EDX for the thread-id test: neither displaced function reads EDX before writing it. The harness left ESP
// at systemCallStack; the call pushed the return address, the prologue allocated 0x38 and pushed EBX (hence -0x40).
__declspec(naked) static void StartupParkStubCallee() {
    __asm {
        mov edx,fs:[24h]
        cmp edx,[startupHold.tid]
        jne other
        cld
        push esp
        call StartupParkWait
        mov esp,systemCallStack
        sub esp,40h
        pop ebx
        lea esp,[esp+38h]
        ret
    other:
        lock inc dword ptr [startupHold.otherCallers]
        lea eax,[ecx+0B8h]
        jmp dword ptr [startupResume]
    }
}
__declspec(naked) static void StartupParkStubNested() {
    __asm {
        mov edx,fs:[24h]
        cmp edx,[startupHold.tid]
        jne other
        cld
        push esp
        call StartupParkWait
        mov esp,systemCallStack
        sub esp,40h
        pop ebx
        lea esp,[esp+38h]
        ret
    other:
        lock inc dword ptr [startupHold.otherCallers]
        push esi
        mov esi,ecx
        or edx,0FFFFFFFFh
        jmp dword ptr [startupResume]
    }
}
static uint8_t startupSystem[0x100], startupModel[0x100];
static void StartupQuiescenceCase(bool nested,kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    char label[220];
    const char* route=nested ? "nested callee 4F0240" : "callee 56CCD0";
    const auto named=[&](bool ok,const char* what) {
        snprintf(label,sizeof(label),"[startup, in-flight %s] %s",route,what);
        Check(ok,label);
    };
    BindLocoScene(true);
    Put(armyManager,8,A(model)); Put(armyManager,0x14,8); Put(model,0x140,0);
    root[0x2829C]=1; Put(model,0,0); Put(root,0x28200,0);
    memset(startupSystem,0,sizeof(startupSystem)); memset(startupModel,0,sizeof(startupModel));
    memset(&startupHold,0,sizeof(startupHold));
    // The body reads [system+8]=model and [model+0x64]; both are ordinary readable values (the callee never dereferences them).
    Put(startupSystem,8,A(startupModel)); Put(startupModel,0x64,A(startupModel));
    startupHold.parked=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    startupHold.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    const U parkVa=nested ? 0x4F0240u : 0x56CCD0u;
    static const uint8_t calleeStock[6]={0x8D,0x81,0xB8,0x00,0x00,0x00}, nestedStock[6]={0x56,0x8B,0xF1,0x83,0xCA,0xFF};
    const uint8_t* expected=nested ? nestedStock : calleeStock;
    uint8_t saved[5]; memcpy(saved,At(parkVa),5);
    const bool stock=!memcmp(At(0x5A8A60),kntwr_root_original_entry,sizeof(kntwr_root_original_entry)) &&
        !memcmp(At(parkVa),expected,6);
    const bool prepared=startupHold.parked && startupHold.release && stock;
    named(prepared,"PREREQUISITE (not a startup result): events, the stock 5A8A60 entry and the displaced park-site bytes are as pinned");
    if(!prepared) {
        if(startupHold.parked) CloseHandle(startupHold.parked);
        if(startupHold.release) CloseHandle(startupHold.release);
        return;
    }
    startupResume=A(At(parkVa))+6;
    systemThis=A(startupSystem); systemEntry=A(At(0x5A8A60));
    DWORD id=0;
    HANDLE thread=CreateThread(nullptr,0,&SystemRouteThread,nullptr,CREATE_SUSPENDED,&id);
    bool redirected=false;
    if(thread) {
        startupHold.tid=id;
        redirected=RedirectImage(parkVa,reinterpret_cast<void*>(nested ? &StartupParkStubNested : &StartupParkStubCallee));
        if(redirected) ResumeThread(thread);
    }
    named(thread && redirected,"redirect the pin-safe callee entry in the private mapping and start the harness thread");
    const bool parked=thread && redirected && WaitForSingleObject(startupHold.parked,5000)==WAIT_OBJECT_0;
    // Genuine return addresses: callee: [esp]=5A8A77; nested: [esp]=56CCE0 and [esp+8]=5A8A77.
    named(parked && (nested ? (startupHold.stack[0]==A(At(0x56CCE0)) && startupHold.stack[2]==A(At(0x5A8A77)))
                            : startupHold.stack[0]==A(At(0x5A8A77))),
          "the held invocation's stack carries the body's real return addresses (5A8A77, and 56CCE0 when nested)");
    kntwr_status snapshot{};
    config={KNTWR_ABI,sizeof(config),KNTWR_LOCO,0,A(image),10,0,0,0};
    config.main_thread_id=GetCurrentThreadId(); config.scheduling_flags=KNTWR_BATTLE_DOD;
    const U started=parked ? start(&config) : 1;
    named(started==0,"asynchronous Start is accepted while the pre-hook destructor is held");
    bool heldReady=false, heldHook=false, heldFailed=false;
    U heldPhase=0, heldError=0;
    if(started==0) for(const ULONGLONG end=GetTickCount64()+1500;GetTickCount64()<end;Sleep(5)) {
        if(ReadState(state,snapshot)) {
            heldPhase=snapshot.phase; heldError=snapshot.error;
            if(snapshot.phase==KNTWR_WAITING_BATTLE || snapshot.phase==KNTWR_ACTIVATING || snapshot.phase==KNTWR_ACTIVE) heldReady=true;
            if(snapshot.phase==KNTWR_FAILED) heldFailed=true;
        }
        if(*reinterpret_cast<uint8_t*>(At(0x5A8A60))==0xE9) heldHook=true;
    }
    if(started==0 && (heldReady || heldHook || heldFailed))
        fprintf(stderr,"STARTUP in-flight %s OLD RED: while the destructor was held (return %08x): ready_phase_seen=%u "
                "hook_installed=%u failed=%u last_phase=%u error=%u\n",route,startupHold.stack[0],heldReady?1u:0u,
                heldHook?1u:0u,heldFailed?1u:0u,heldPhase,heldError);
    named(started==0 && !heldReady && !heldHook && !heldFailed,
          "Start publishes no READY, entry hook or failure while a pre-hook destructor is in flight");
    SetEvent(startupHold.release);
    const bool joined=!thread || WaitForSingleObject(thread,10000)==WAIT_OBJECT_0;
    if(!joined) ExitProcess(1); // the seeded frame and stub state must outlive any blocked thread
    named(joined && !startupHold.errors && !startupHold.otherCallers,
          "the held invocation abandons its frames after release and no other caller reached the park site");
    bool admitted=false;
    if(started==0) for(const ULONGLONG end=GetTickCount64()+20000;GetTickCount64()<end;Sleep(5))
        if(ReadState(state,snapshot)) {
            if(snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.error && *reinterpret_cast<uint8_t*>(At(0x5A8A60))==0xE9) { admitted=true; break; }
            if(snapshot.phase==KNTWR_FAILED) break;
        }
    named(admitted,"once the old invocation is quiescent the late Start is admitted (READY with the entry hook installed)");
    named(CavalryPatchBytes(parkVa,saved,5),"restore the park-site bytes");
    const bool stopped=stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED;
    named(stopped,"stop withdraws every observer");
    if(thread) CloseHandle(thread);
    CloseHandle(startupHold.parked); CloseHandle(startupHold.release);
}
static int SystemStartupQuiescenceFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    StartupQuiescenceCase(false,start,stop,state,config);
    StartupQuiescenceCase(true,start,stop,state,config);
    printf("native host lifecycle (startup quiescence with an in-flight pre-hook SYSTEM destructor, ordinary callee and nested callee): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

struct EntryFreezePeer {
    HANDLE ready, release;
    volatile LONG busy;
};
static DWORD WINAPI EntryFreezeLivePeer(void* argument) {
    auto* peer=static_cast<EntryFreezePeer*>(argument);
    InterlockedExchange(&peer->busy,1);
    SetEvent(peer->ready);
    WaitForSingleObject(peer->release,INFINITE);
    return 0;
}
static DWORD WINAPI EntryFreezeCompletedPeer(void*) { return 0; }
static HANDLE EntryEnumeratedPeer(DWORD wanted,ACCESS_MASK access) {
    using NextThread=LONG (NTAPI*)(HANDLE,HANDLE,ACCESS_MASK,ULONG,ULONG,PHANDLE);
    const auto nextThread=reinterpret_cast<NextThread>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtGetNextThread"));
    if(!nextThread) return nullptr;
    HANDLE cursor=nullptr;
    for(U count=0;count<512;++count) {
        HANDLE next=nullptr;
        const LONG status=nextThread(GetCurrentProcess(),cursor,access,0,0,&next);
        if(cursor) CloseHandle(cursor);
        cursor=next;
        if(status<0) { if(cursor) CloseHandle(cursor); return nullptr; }
        if(GetThreadId(cursor)==wanted) return cursor;
    }
    if(cursor) CloseHandle(cursor);
    return nullptr;
}
static int EntryFreezeFixture() {
    // Exercise the production header directly, without a DLL or mapped game.
    // The original completed-thread HANDLE stays open through both swaps.
    const uint8_t stock[8]={0xC3,0x90,0x90,0x90,0x90,0x90,0x90,0x90};
    const uint8_t patched[8]={0xC3,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC};
    auto* site=static_cast<uint8_t*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(site!=nullptr,"entry freeze owns aligned executable storage");
    if(!site) return 1;
    memcpy(site,stock,sizeof(stock));
    DWORD oldProtection=0;
    const bool executable=VirtualProtect(site,4096,PAGE_EXECUTE_READ,&oldProtection)!=FALSE;
    Check(executable,"entry freeze protects its owned bytes as executable read-only");
    if(!executable) { VirtualFree(site,0,MEM_RELEASE); return 1; }
    EntryFreezePeer peer={CreateEventW(nullptr,TRUE,FALSE,nullptr),CreateEventW(nullptr,TRUE,FALSE,nullptr),0};
    HANDLE live=peer.ready && peer.release ? CreateThread(nullptr,0,&EntryFreezeLivePeer,&peer,0,nullptr) : nullptr;
    const bool ready=live && WaitForSingleObject(peer.ready,5000)==WAIT_OBJECT_0;
    Check(ready,"entry freeze has a real live peer with its busy guard set");
    U swaps=0;
    const kntwr_entry_patch::Guard guard(0,0,&peer.busy);
    if(ready) {
        Check(!kntwr_entry_patch::Swap8(A(site),stock,patched,8,guard,[&](){ ++swaps; }) &&
              !memcmp(site,stock,8) && swaps==0 && PageProtection(site)==PAGE_EXECUTE_READ &&
              WaitForSingleObject(live,0)==WAIT_TIMEOUT,
              "entry freeze refuses a live busy peer without changing bytes, protection or callback state");
        InterlockedExchange(&peer.busy,0);
        Check(kntwr_entry_patch::Swap8(A(site),stock,patched,8,guard,[&](){ ++swaps; }) &&
              !memcmp(site,patched,8) && swaps==1 && PageProtection(site)==PAGE_EXECUTE_READ,
              "entry freeze swaps with the same live peer after its busy guard clears");
        Check(kntwr_entry_patch::Swap8(A(site),patched,stock,8,guard,[&](){ ++swaps; }) &&
              !memcmp(site,stock,8) && swaps==2 && PageProtection(site)==PAGE_EXECUTE_READ,
              "entry freeze restores bytes and protection with the live peer retained");
    }
    DWORD deadId=0;
    HANDLE completed=ready ? CreateThread(nullptr,0,&EntryFreezeCompletedPeer,nullptr,0,&deadId) : nullptr;
    const bool exited=completed && WaitForSingleObject(completed,5000)==WAIT_OBJECT_0;
    Check(exited,"entry freeze retains an explicitly completed peer handle");
    if(exited) {
        constexpr ACCESS_MASK legacyAccess=THREAD_SUSPEND_RESUME|THREAD_GET_CONTEXT|THREAD_QUERY_INFORMATION;
        static_assert(legacyAccess==0x4Au,"regression uses the original freeze enumeration rights");
        HANDLE legacy=EntryEnumeratedPeer(deadId,legacyAccess);
        const bool enumerated=legacy!=nullptr;
        Check(enumerated,"NtGetNextThread with original freeze rights still enumerates the retained dead peer");
        if(legacy) {
            const DWORD suspended=SuspendThread(legacy);
            Check(suspended==static_cast<DWORD>(-1),
                  "the enumerated completed peer cannot be suspended despite granted suspend access");
            if(suspended!=static_cast<DWORD>(-1)) ResumeThread(legacy);
            CloseHandle(legacy);
        }
        HANDLE synchronized=EntryEnumeratedPeer(deadId,legacyAccess|SYNCHRONIZE);
        const bool provenExited=synchronized && WaitForSingleObject(synchronized,0)==WAIT_OBJECT_0;
        Check(provenExited,"synchronized kernel enumeration positively proves the retained peer has exited");
        if(synchronized) CloseHandle(synchronized);
        if(enumerated && provenExited) {
            Check(kntwr_entry_patch::Swap8(A(site),stock,patched,8,guard,[&](){ ++swaps; }) &&
                  !memcmp(site,patched,8) && swaps==3 && PageProtection(site)==PAGE_EXECUTE_READ,
                  "actual entry swap succeeds while a kernel-enumerable completed peer handle remains open");
            Check(kntwr_entry_patch::Swap8(A(site),patched,stock,8,guard,[&](){ ++swaps; }) &&
                  !memcmp(site,stock,8) && swaps==4 && PageProtection(site)==PAGE_EXECUTE_READ,
                  "actual entry restoration succeeds with the completed peer handle still retained");
            InterlockedExchange(&peer.busy,1);
            Check(!kntwr_entry_patch::Swap8(A(site),stock,patched,8,guard,[&](){ ++swaps; }) &&
                  !memcmp(site,stock,8) && swaps==4 && PageProtection(site)==PAGE_EXECUTE_READ,
                  "recognizing a retained dead peer never bypasses refusal for the still-live busy peer");
            InterlockedExchange(&peer.busy,0);
            Check(WaitForSingleObject(completed,0)==WAIT_OBJECT_0 && WaitForSingleObject(live,0)==WAIT_TIMEOUT,
                  "completed and live peer handles retain their distinct states through both swaps");
        }
    }
    if(peer.release) SetEvent(peer.release);
    const bool liveDone=!live || WaitForSingleObject(live,5000)==WAIT_OBJECT_0;
    const bool deadDone=!completed || WaitForSingleObject(completed,5000)==WAIT_OBJECT_0;
    Check(liveDone && deadDone,"entry freeze resumes its live peer and safely joins both owned threads");
    if(!liveDone || !deadDone) { fflush(stderr); ExitProcess(1); }
    if(completed) CloseHandle(completed);
    if(live) CloseHandle(live);
    if(peer.ready) CloseHandle(peer.ready);
    if(peer.release) CloseHandle(peer.release);
    VirtualFree(site,0,MEM_RELEASE);
    printf("native host lifecycle (entry freeze): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

static bool RunChild(const char* imagePath,const char* dllPath,const char* mode,DWORD expectedCode=0,HANDLE fatalProof=nullptr) {
    char self[MAX_PATH];
    if(!GetModuleFileNameA(nullptr,self,MAX_PATH)) return false;
    char command[3*MAX_PATH+64];
    if(snprintf(command,sizeof(command),"\"%s\" \"%s\" \"%s\" %s",self,imagePath,dllPath,mode)<=0) return false;
    STARTUPINFOA si={}; si.cb=sizeof(si);
    si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdInput=GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE); si.hStdError=GetStdHandle(STD_ERROR_HANDLE);
    const HANDLE inherited[3]={si.hStdInput,si.hStdOutput,si.hStdError};
    for(HANDLE h:inherited) if(h && h!=INVALID_HANDLE_VALUE) SetHandleInformation(h,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT);
    PROCESS_INFORMATION pi={};
    if(!CreateProcessA(nullptr,command,nullptr,nullptr,TRUE,0,nullptr,nullptr,&si,&pi)) return false;
    DWORD code=1;
    const bool finished=WaitForSingleObject(pi.hProcess,90000)==WAIT_OBJECT_0;
    if(!finished) TerminateProcess(pi.hProcess,3);
    const bool exited=finished && GetExitCodeProcess(pi.hProcess,&code);
    const bool proof=fatalProof && WaitForSingleObject(fatalProof,0)==WAIT_OBJECT_0;
    const bool ok=exited && (fatalProof ? proof && (code&0xC0000000u)==0xC0000000u : code==expectedCode);
    if(fatalProof) printf("child %s genuine fatal exit=%08lX observed-proof=%u\n",mode,code,proof?1u:0u);
    if(!ok) fprintf(stderr,"child %s finished=%u exit=%08lX expected=%08lX\n",mode,finished,code,expectedCode);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return ok;
}
// Independent native entry pins: a missing root or a swapped clone id in the
// runtime table must not change the oracle's expected jump destinations.
struct NeighborPin { U va,clone,span; uint8_t stock[14]; };
#define NEIGHBOR_PIN(va,span) {0x##va##u,KNTWR_CLONE_NEIGHBOR_##va,span,{}}
static NeighborPin neighborPins[]={
    NEIGHBOR_PIN(513760,8), NEIGHBOR_PIN(51DDB0,8), NEIGHBOR_PIN(51FC30,8), NEIGHBOR_PIN(53B970,8),
    NEIGHBOR_PIN(53CBD0,9), NEIGHBOR_PIN(5428A0,14),NEIGHBOR_PIN(54C2B0,8), NEIGHBOR_PIN(54C9D0,9),
    NEIGHBOR_PIN(554600,8), NEIGHBOR_PIN(554E40,8), NEIGHBOR_PIN(55C500,8), NEIGHBOR_PIN(5622E0,12),
    NEIGHBOR_PIN(563AB0,9), NEIGHBOR_PIN(5819D0,9), NEIGHBOR_PIN(585EC0,8), NEIGHBOR_PIN(601500,8),
    NEIGHBOR_PIN(643270,9), NEIGHBOR_PIN(6562E0,13),NEIGHBOR_PIN(65B230,9), NEIGHBOR_PIN(790C70,8),
    NEIGHBOR_PIN(799B90,14),NEIGHBOR_PIN(7CFA50,14),NEIGHBOR_PIN(7D23E0,14),NEIGHBOR_PIN(7D2CF0,14),
    NEIGHBOR_PIN(835870,8), NEIGHBOR_PIN(837900,9), NEIGHBOR_PIN(839B90,8), NEIGHBOR_PIN(83D060,8),
    NEIGHBOR_PIN(83D9F0,8), NEIGHBOR_PIN(83E660,8), NEIGHBOR_PIN(83F060,14),NEIGHBOR_PIN(841FB0,8),
    NEIGHBOR_PIN(842990,9), NEIGHBOR_PIN(843AD0,8), NEIGHBOR_PIN(844B20,9), NEIGHBOR_PIN(84B400,14),
    NEIGHBOR_PIN(84BE30,9), NEIGHBOR_PIN(84EC60,9)
};
#undef NEIGHBOR_PIN
static constexpr U kNeighborPinCount=sizeof(neighborPins)/sizeof(neighborPins[0]);
static_assert(kNeighborPinCount==38);
static kntwr_site_callee_fn neighborCallee;
static U NeighborBase() { return neighborCallee(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES); }
static bool NeighborEntries(U base) {
    if(base && ((base&0xFFFu) || neighborCallee(18)!=base+SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE))) return false;
    for(const auto& pin:neighborPins) {
        const auto* bytes=reinterpret_cast<const uint8_t*>(At(pin.va));
        MEMORY_BASIC_INFORMATION page{};
        U target=0,skip=base ? 5u : 0u;
        if(!VirtualQuery(bytes,&page,sizeof(page)) || page.Protect!=PAGE_EXECUTE_READ ||
           (base && (!CloneBranch(A(bytes),0,0xE9,target) || target!=base+SystemCloneOffset(pin.clone))) ||
           memcmp(bytes+skip,pin.stock+skip,pin.span-skip)) return false;
    }
    return true;
}
// Resolve the resident DLL binding from the emitted call, not a second copy linked into the harness.
static U ResidentBinding(U base,U clone,U binding) {
    const auto& spec=kntwr_specs[clone];
    for(U i=0;i<spec.operation_count;++i) {
        const auto& op=spec.operations[i];
        if(op.source!=KNTWR_TARGET_BINDING || op.offset!=binding ||
           op.kind!=KNTWR_RELATIVE || !op.destination) continue;
        U target=0;
        if(CloneBranch(base+SystemCloneOffset(clone),op.destination-1,0xE8,target) && InRuntime(target))
            return target;
    }
    return 0;
}
// Keep the native 506C00 prologue (ECX -> ESI), 507485 allocator/clear/publication,
// both manager argument and publication sequences, and callee cleanup. Skip unrelated
// construction and string tracing. Restore every fixture splice before a lifetime boundary.
static uint8_t bitmapCombat[0x10C],bitmapAvoid[0x100];
static U bitmapClearCount,bitmapClearAddress,bitmapRequested;
static HANDLE bitmapEntered,bitmapRelease;
static U bitmapResume,bitmapReturn;
static bool bitmapParkAfter,bitmapFailManager;
static constexpr DWORD kBitmapManagerFault=0xE0421501u;
static void BitmapPark() {
    SetEvent(bitmapEntered);
    if(WaitForSingleObject(bitmapRelease,10000)!=WAIT_OBJECT_0) ExitProcess(1);
}
static __declspec(naked) void BitmapBefore() {
    __asm {
        call BitmapPark
        jmp dword ptr [bitmapResume]
    }
}
static __declspec(naked) void BitmapAfter() {
    __asm {
        add esp,8 // 5074C7 tracing call, including its one argument
        jmp dword ptr [bitmapReturn]
    }
}
static void* __cdecl BitmapAllocate(U bytes) {
    if(bytes==sizeof(bitmapCombat)) return bitmapCombat;
    if(bytes==sizeof(bitmapAvoid)) return bitmapAvoid;
    bitmapRequested=bytes;
    return TestCapacityAllocate(bytes);
}
static void* __fastcall BitmapManager(uint8_t* self,void*,U context,U bits) {
    if(context!=A(root) || bits!=*reinterpret_cast<U*>(model+0xC4)) ExitProcess(1);
    // Fixture injection at 5074FD, after publication and before either manager
    // exists. This tests unwind through the mapped constructor, not 61C760's internals.
    if(bitmapFailManager && self==bitmapCombat)
        RaiseException(kBitmapManagerFault,EXCEPTION_NONCONTINUABLE,0,nullptr);
    Put(self,0x90,bits);
    return self;
}
static void* __cdecl BitmapClear(void* block,int value,U bytes) {
    if(value || bytes!=0x8004 || *reinterpret_cast<U*>(model+0xC4)) ExitProcess(1);
    bitmapClearAddress=A(block); ++bitmapClearCount;
    if(bitmapParkAfter) BitmapPark();
    return memset(block,value,bytes);
}
static void __cdecl BitmapRelease(void* block) {
    if(InRuntime(A(block))) ExitProcess(1);
    TestCapacityFree(block,0);
}
static void BitmapJump(U from,U to,bool discardArgument=false) {
    uint8_t jump[6]={0x59,0xE9}; // pop ecx when skipping the one-argument trace
    const U rel=to-from-5-static_cast<U>(discardArgument);
    memcpy(jump+2,&rel,4);
    if(!SystemPatchRaw(reinterpret_cast<void*>(from),jump+!discardArgument,5+discardArgument)) ExitProcess(1);
}
static DWORD WINAPI BitmapConstruct(void* entry) {
    using Constructor=U(__fastcall*)(void*,void*,void*,U,U,U,U);
    if(reinterpret_cast<Constructor>(entry)(model,nullptr,root,0,0,0,0)!=A(model)) ExitProcess(1);
    return 0;
}
static bool BitmapUnwinds(U entry) {
    __try { BitmapConstruct(reinterpret_cast<void*>(entry)); }
    __except(GetExceptionCode()==kBitmapManagerFault ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
    return false;
}
static U BitmapBirth(U ctor,U entry,bool failManager=false) {
    for(U field:{0xC4u,0xC8u,0xCCu}) Put(model,field,0);
    const U offsets[]={0xE,0x8C7,0x910,0x967};
    uint8_t saved[4][6];
    for(U i=0;i<4;++i) memcpy(saved[i],reinterpret_cast<void*>(ctor+offsets[i]),6);
    BitmapJump(ctor+0xE,ctor+0x885);
    BitmapJump(ctor+0x8C7,ctor+0x8E3,true);
    BitmapJump(ctor+0x910,ctor+0x93A);
    BitmapJump(ctor+0x967,ctor+0xDA7);
    const U clears=bitmapClearCount;
    bitmapFailManager=failManager;
    const bool unwound=BitmapUnwinds(entry);
    bitmapFailManager=false;
    for(U i=0;i<4;++i)
        if(!SystemPatchRaw(reinterpret_cast<void*>(ctor+offsets[i]),saved[i],6)) ExitProcess(1);
    const U bits=*reinterpret_cast<U*>(model+0xC4);
    Check(bits && bitmapClearCount==clears+1 && bitmapClearAddress==bits && unwound==failManager,
          "native constructor clears before publication and only the injected failure unwinds");
    if(failManager) {
        Check(InRuntime(bits) && !*reinterpret_cast<U*>(model+0xC8) && !*reinterpret_cast<U*>(model+0xCC) &&
              !capacityFrees,"manager fault strands the published private bitmap without a native free");
        return bits;
    }
    Check(*reinterpret_cast<U*>(model+0xC8)==A(bitmapCombat) && *reinterpret_cast<U*>(model+0xCC)==A(bitmapAvoid) &&
          *reinterpret_cast<U*>(bitmapCombat+0x90)==bits && *reinterpret_cast<U*>(bitmapAvoid+0x90)==bits &&
          !*reinterpret_cast<U*>(bits+0x8000),"native constructor passes both managers the same cleared bitmap");
    return bits;
}
static void BitmapDestroy(U bits) {
    // Empty model as in CapacityPrepareDestruction: run the entire original
    // entry through its 51F40E binding, without synthetic manager destructors.
    alignas(4) static uint8_t shell[0x144];
    memset(shell,0,sizeof(shell)); Put(shell,0,A(root)); Put(shell,0xC4,bits);
    reinterpret_cast<void(__fastcall*)(void*)>(At(0x51F150))(shell);
}
static FARPROC WINAPI MissingFormationBinding(HMODULE module,LPCSTR name) {
    if(module==runtimeModule && !IS_INTRESOURCE(name) && !strcmp(name,"nfr_assign_hook")) return nullptr;
    return GetProcAddress(module,name);
}
static int BitmapFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,
                         volatile kntwr_status* state,kntwr_config config) {
    const U engineAddress=*At(0x14A418C),original=A(At(0x506C00)),destructor=A(At(0x51F150));
    *At(0x14A418C)=0;
    root[0x2829C]=1;
    config={KNTWR_ABI,sizeof(config),KNTWR_AI_ASYNC,0,A(image),10,0,0,0};
    kntwr_status snapshot{};
    const auto begin=[&] {
        return start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s) {
            return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED;
        }) && snapshot.phase==KNTWR_WAITING_BATTLE;
    };
    auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    if(!strcmp(mode,"--bitmap-required-binding")) {
        // The ordinary case below admits a zero legacy allocator slot. Suppress
        // one still-referenced export instead, before any clone can be published.
        U* lookup=ModuleImport(runtimeModule,"GetProcAddress");
        if(!lookup || !Replace(lookup,A(reinterpret_cast<void*>(&MissingFormationBinding)))) return 1;
        Check(start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s) {
                  return s.phase==KNTWR_FAILED || s.phase==KNTWR_WAITING_BATTLE;
              }) && snapshot.phase==KNTWR_FAILED && snapshot.error==4 && // CloneError
              (snapshot.error_detail&0xFFFFu)==KNTWR_CLONE_FORM_ASSIGN &&
              *At(0x506C00)==0x5678EC83 && *At(0x51F150)==0x530CEC83 && stop(nullptr)==0,
              "missing live export refuses its clone before hooks are installed");
        return failures ? 1 : 0;
    }
    const bool ordinary=!strcmp(mode,"--bitmap-ordinary");
    if(!ordinary) {
        config.gameplay_flags=KNTWR_LARGE_BATTLE;
        if(BootstrapLargeRender()!=0) return 1;
    }
    if(!site || !begin()) return 1;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    const U ctor=base+SystemCloneOffset(KNTWR_CLONE_AVOID_506C00);
    const U dtor=base+SystemCloneOffset(KNTWR_CLONE_AVOID_51F150);
    U target=0,privateCtor=0;
    const auto routed=[&] { return CloneBranch(destructor,0,0xE9,target) && target==dtor; };
    Check(CloneBranch(base+SystemCloneOffset(KNTWR_CLONE_AVOID_593BD0),0xF2A,0xE8,privateCtor) && privateCtor==ctor &&
          ResidentBinding(base,KNTWR_CLONE_AVOID_506C00,KNTWR_BIND_AVOID_MODEL_ALLOC) &&
          ResidentBinding(base,KNTWR_CLONE_AVOID_51F150,KNTWR_BIND_AVOID_FREE),
          "real constructor and destructor calls resolve to the resident runtime bindings");
    Check(ordinary ? (*At(0x506C00)==0x5678EC83 && *At(0x51F150)==0x530CEC83) :
          (routed() && CloneBranch(original,0,0xE9,target) && target==ctor),
          "only large mode routes the original model entries");
    if(failures) return 1;
    if(!strcmp(mode,"--bitmap-foreign")) {
        const uint8_t changed=static_cast<uint8_t>(reinterpret_cast<uint8_t*>(destructor)[7]^1);
        Check(SystemPatchRaw(reinterpret_cast<void*>(destructor+7),&changed,1) && stop(nullptr)!=0 &&
              ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED && snapshot.error==kSlotConflict &&
              snapshot.error_detail==destructor && reinterpret_cast<uint8_t*>(destructor)[7]==changed,
              "foreign destructor tail refuses Stop without overwriting the conflicting byte");
        return failures ? 1 : 0;
    }
    if(!strcmp(mode,"--bitmap-binding")) {
        auto* binding=reinterpret_cast<uint8_t*>(dtor+0x2BF);
        const uint8_t changed=*binding^1;
        Check(stop(nullptr)==0 && routed() && SystemPatchRaw(binding,&changed,1) &&
              start(&config)==kSlotConflict && *binding==changed && stop(nullptr)!=0,
              "a zero-issue Stop preserves the route and restart rejects a foreign free binding");
        return failures ? 1 : 0;
    }
    uint8_t nativeFree[5]; memcpy(nativeFree,At(0x126E016),5);
    if(!CapacityPrepareDestruction(false) ||
       !SystemPatchRaw(At(0x126E016),nativeFree,5) ||
       !RedirectImage(0x10D3180,reinterpret_cast<void*>(&BitmapRelease)) ||
       !RedirectImage(0x10D3140,reinterpret_cast<void*>(&BitmapAllocate)) ||
       !RedirectImage(0x12A3320,reinterpret_cast<void*>(&BitmapClear)) ||
       !RedirectImage(0x61C760,reinterpret_cast<void*>(&BitmapManager)) ||
       !RedirectImage(0x61A9C0,reinterpret_cast<void*>(&BitmapManager))) return 1;
    if(ordinary) {
        const U bits=BitmapBirth(ctor,privateCtor);
        Check(!InRuntime(bits) && bitmapRequested==0x8014 && capacityAllocations==1,
              "ordinary private constructor still uses the authenticated native-backed allocation");
        BitmapDestroy(bits);
        Check(capacityFrees==1 && stop(nullptr)==0 && *At(0x51F150)==0x530CEC83,
              "ordinary mode needs no permanent destructor");
        return failures ? 1 : 0;
    }
    if(!strncmp(mode,"--bitmap-park-",14)) {
        bitmapParkAfter=!strcmp(mode,"--bitmap-park-after");
        bitmapEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        bitmapRelease=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        bitmapResume=ctor+0x885; bitmapReturn=ctor+0xDA7;
        if(!bitmapEntered || !bitmapRelease || !RedirectImage(0x4F5500,reinterpret_cast<void*>(&BitmapAfter))) return 1;
        uint8_t saved[5]; memcpy(saved,reinterpret_cast<void*>(ctor+0xE),5);
        BitmapJump(ctor+0xE,bitmapParkAfter ? bitmapResume : A(reinterpret_cast<void*>(&BitmapBefore)));
        HANDLE thread=CreateThread(nullptr,0,&BitmapConstruct,At(0x506C00),0,nullptr);
        if(!thread || WaitForSingleObject(bitmapEntered,3000)!=WAIT_OBJECT_0 ||
           !SystemPatchRaw(reinterpret_cast<void*>(ctor+0xE),saved,5)) ExitProcess(1);
        Check(!*reinterpret_cast<U*>(model+0xC4) && bitmapClearCount==static_cast<U>(bitmapParkAfter) &&
              stop(nullptr)==0 && routed() && *At(0x506C00)==0x5678EC83,
              "Stop before publication restores constructor only, with or without an outstanding reservation");
        SetEvent(bitmapRelease);
        if(WaitForSingleObject(thread,3000)!=WAIT_OBJECT_0) ExitProcess(1);
        CloseHandle(thread); CloseHandle(bitmapEntered); CloseHandle(bitmapRelease);
        const U bits=*reinterpret_cast<U*>(model+0xC4);
        Check(bits && bits==bitmapClearAddress && InRuntime(bits)==bitmapParkAfter &&
              (bitmapParkAfter || bitmapRequested==0x8004),"parked constructor samples permission at the allocation call");
        BitmapDestroy(bits);
        if(bitmapParkAfter) BitmapDestroy(bits);
        Check(capacityFrees==(bitmapParkAfter ? 0 : 1),"post-Stop destructor swallows private addresses and forwards native storage once");
        return failures ? 1 : 0;
    }
    const U first=BitmapBirth(ctor,original,!strcmp(mode,"--bitmap-restart"));
    Check(InRuntime(first) && !capacityAllocations,"large native entry issues a resident bitmap");
    if(!strcmp(mode,"--bitmap-system")) {
        root[0x2829C]=1; BindLocoScene(true);
        *At(0x14A418C)=engineAddress;
        Check(WaitActive(state,config.enabled_mask) && *reinterpret_cast<U*>(model+0xC4)==first &&
              !capacityAllocations && !capacityFrees,"activation authenticates the actual ESI model without copying");
        if(failures) return 1;
        capacityExpectedFrees=0;
        if(CapacityDestructionFixture(stop,state,false)) return 1;
        Check(routed() && *At(0x506C00)==0x5678EC83,"SYSTEM teardown preserves only the private free route");
        return failures ? 1 : 0;
    }
    Check(stop(nullptr)==0 && routed() && *At(0x506C00)==0x5678EC83 && !capacityFrees &&
          *reinterpret_cast<U*>(model+0xC4)==first,"Stop after constructor unwind preserves the pending block and free route");
    config.gameplay_flags=0;
    Check(start(&config)!=0 && routed(),"ordinary restart cannot acquire the pinned large image");
    config.gameplay_flags=KNTWR_LARGE_BATTLE;
    if(!begin() || !routed()) return 1;
    for(U i=1;i<16;++i) {
        const U bits=BitmapBirth(ctor,i&1 ? privateCtor : original);
        Check(bits==first+i*0x8004 && InRuntime(bits),"same-address construction never recycles a retired or stranded slot");
        BitmapDestroy(bits);
    }
    const U fallback=BitmapBirth(ctor,privateCtor);
    Check(!InRuntime(fallback) && bitmapRequested==0x8014 && capacityAllocations==1 && !capacityFrees &&
          HeapSize(GetProcessHeap(),0,reinterpret_cast<void*>(fallback))>=0x8014,
          "pool exhaustion uses the full native-backed bitmap and trailer");
    Check(stop(nullptr)==0 && routed(),"large restart and second Stop preserve the same destructor clone");
    BitmapDestroy(first); BitmapDestroy(fallback);
    Check(capacityFrees==1,"after Stop only the foreign allocation reaches native 126E016");
    return failures ? 1 : 0;
}
// Run 581F30, 57F070, both 585D50 lists, infantry 580A30 and a one-member
// 53C180/53D1A0 gather. Redirect external effects only in the mapped fixture.
using UnitCall=U (__fastcall*)(void*);
static UnitCall phaseSites[2];
static UnitCall sampleStage;
static U phaseUnit[0x1000/4], phaseObject[0x700/4], phaseCalls;
static U phaseFormation[0x2800/4], phaseRecords[7], phaseEffects;
static U __fastcall PhaseNested(void*) { return 0x12345601; }
static U __fastcall PhaseOne(void* self,void*,U arg) {
    if(self==phaseUnit) {
        if(arg) ExitProcess(1);
        phaseUnit[0xAE8/4]=0; // admit the six-argument order path
    } else if(A(self)==A(phaseUnit)+0xA80) {
        if(arg!=0x12345601) ExitProcess(1);
    } else if(self!=phaseObject || arg) ExitProcess(1);
    return 1;
}
static U __fastcall PhaseTwo(void* self,void*,U a,U b) {
    if(A(self)==A(phaseUnit)+0xC00 ? a!=0 : self!=phaseObject || a!=A(phaseUnit) || b!=1) ExitProcess(1);
    return 0;
}
static U __fastcall PhaseTransition(void* self,void*,U a,U b,U c,U d,U e) {
    if(A(self)!=A(phaseUnit)+0xD30 || a!=13 || b!=9 || c || d!=0x12345601 || e) ExitProcess(1);
    ++phaseEffects;
    return 0;
}
static U __fastcall PhaseOrder(void* self,void*,U a,U b,U c,U d,U e,U f) {
    if(self!=phaseUnit || a!=A(phaseFormation)+0x62C+0x9C || (b&65535)!=12 || c!=0x3F800000 || d || e!=1 || f)
        ExitProcess(1);
    ++phaseEffects;
    return 0;
}
static U __cdecl PhaseAllocate(U bytes,U queue) {
    if(bytes!=0x34 || queue!=A(phaseFormation)+0x20) ExitProcess(1);
    return A(phaseObject);
}
static U __fastcall PhaseConstruct(void* self,void*,U a,U b,U c) {
    if(self!=phaseObject || a!=A(phaseFormation) || b!=a+0x20 || *reinterpret_cast<U*>(c)!=0x12345601) ExitProcess(1);
    phaseFormation[0x460/4]=phaseFormation[0x428/4] ? 2 : 1;
    ++phaseEffects;
    return 0;
}
static U __cdecl PhaseRecorder(U tag,U,U a,U b,U c) {
    if(tag!=0x1324BD8+delta || a || b || c!=0x2CC) ExitProcess(1);
    ++phaseEffects;
    return 0;
}
static U __fastcall PhaseNavigation(void* self,void*,U vector) {
    if(A(self)!=A(phaseFormation)+0x62C || vector!=A(At(0x14A3ED8)) || *At(0x14A3EE0)!=1 ||
       phaseRecords[0]!=A(phaseObject) || phaseFormation[(0x62C+0x18)/4]!=0x40000000) ExitProcess(1);
    ++phaseEffects;
    return 0;
}
static U __fastcall PhaseReceiver(void*) {
    ++phaseCalls;
    return 0x12345601;
}
static U __fastcall PhaseArgument(void* self,void*,U arg) {
    const U u=A(phaseUnit);
    if (!((A(self)==u+0x398 && arg==A(phaseObject)) || (A(self)==u+0x940 && !arg) ||
          (A(self)==u && (arg==u+0x398 || arg==A(phaseObject))))) ExitProcess(1);
    return PhaseReceiver(self);
}
static U __fastcall PhasePrepare(void* self) {
    phaseUnit[0xAE8/4]=1;
    LARGE_INTEGER start,now;
    QueryPerformanceCounter(&start);
    do { QueryPerformanceCounter(&now); } while(now.QuadPart==start.QuadPart);
    return PhaseReceiver(self);
}
static bool sampleProjectionOff;
static void ExerciseUnit(UnitCall call,U expectedProgress=1) {
    U table[57]{}, list[6]{}, member=A(phaseObject), formation=A(phaseFormation);
    U formTable[4]={0,0,0,A(At(0x580A30))}, members[5]={0,0,1,1,A(&member)};
    table[0]=table[8]=A(reinterpret_cast<void*>(&PhaseNested));
    table[1]=table[3]=table[56]=A(reinterpret_cast<void*>(&PhaseReceiver));
    table[4]=A(reinterpret_cast<void*>(&PhaseArgument));
    phaseObject[0]=phaseUnit[0x398/4]=A(table);
    phaseObject[3]=phaseObject[0x6F8/4]=1;
    phaseObject[1]=A(armyManager);
    phaseObject[0x68/4]=1; // inactive 601500 controller; leave its widened entry intact
    phaseUnit[0xAE8/4]=phaseUnit[0x930/4]=phaseUnit[0xA60/4]=1;
    phaseUnit[0xAE0/4]=phaseUnit[0xA40/4]=phaseUnit[0xDC8/4]=phaseUnit[0xDCC/4]=member;
    phaseUnit[0x398/4+7]=0x100;
    phaseUnit[0x1F4/4]=A(list); list[4]=1; list[5]=A(&member);
    phaseUnit[0xE34/4]=9;
    phaseUnit[0x10/4]=A(table); phaseUnit[0x14/4]=A(armyManager);
    phaseUnit[0xC9C/4]=13; phaseUnit[0xC8C/4]=9;
    phaseUnit[0x93C/4]=0x101;
    phaseUnit[0xAB0/4]=phaseUnit[0xACC/4]=1;
    phaseUnit[0xAB4/4]=A(&member); phaseUnit[0xAD0/4]=A(&formation);
    phaseUnit[0xADC/4]=formation; phaseUnit[0x384/4]=phaseUnit[0xAEC/4]=member;
    phaseObject[0x24/4]=0x3F800000; phaseObject[0x48/4]=0x40000000;
    phaseFormation[0]=A(formTable); phaseFormation[0x18/4]=1;
    U command[7]={A(table)};
    phaseFormation[0x420/4]=A(command); phaseFormation[0x460/4]=0;
    phaseFormation[0x2790/4]=phaseFormation[0x514/4]=0x101;
    phaseFormation[0x510/4]=A(phaseUnit);
    phaseFormation[0x62C/4]=A(armyManager); phaseFormation[0x630/4]=A(members);
    phaseFormation[(0x62C+0x20)/4]=12;
    phaseCalls=phaseEffects=0;
    Check(call(phaseUnit)==8 && phaseUnit[0xE34/4]==8,"unit returns its decremented countdown");
    Check(phaseEffects==5 && !*At(0x14A3EE0) && !phaseFormation[0x2790/4] && phaseFormation[0x514/4]==0x100,
          "preparation, geometry, command construction and recorder execute once with native arguments and effects");
    // The non-projected 5557E0 receiver is also invoked once in the opt-out case.
    Check(phaseUnit[0xE30/4]==0x12345601 && phaseCalls==(expectedProgress || sampleProjectionOff ? 17u : 16u) && command[4]==expectedProgress,
          "all direct and indirect calls forward once with intact arguments, AL and EAX");
}
static U __fastcall SampleUnit(void*) { return phaseSites[0](phaseUnit); }
static U sampleAssign;
static bool sampleMove;
struct SettledSample {
    static constexpr U n=128;
    U unit[0x1000/4]{}, f[0x2800/4]{}, layout[6]{}, vt[10]{};
    U source[12]{}, piece[0xA4/4]{}, men[n][0x1EC/4]{}, roster[n], slots[n][9]{};
    U move[0x5C/4]{}, path[0x90/4]{}, node[0xB0/4]{}, speed[12]{};
    U world[0xB8/4]{}, map[2]{}, link[4]{}, terrain[0xA0/4]{}, height[10]{};
    float field[512]{};
    U member, form, child;
    void SetUp(U* army) {
        namespace nf=ntw_formation_layout;
        member=A(unit); form=A(f); child=A(piece);
        army[0x1A4/4]=1; army[0x1A8/4]=A(&member);
        unit[0xAB0/4]=1; unit[0xAB4/4]=A(&form);
        f[0]=A(At(0x13211D8)); f[0x18/4]=n; f[0x1C/4]=A(roster);
        f[0x510/4]=member; f[0x628/4]=A(layout);
        vt[9]=A(At(0x62FD60)); layout[0]=A(vt);
        for(U k=2;k<6;++k) layout[k]=0x3F800000;
        f[0x480/4]=form; f[0x488/4]=A(At(0x1333D6C)); f[0x490/4]=form+0x480;
        f[0x508/4]=1; f[0x4CC/4]=A(source); f[0x4D0/4]=0x42900000;
        source[4]=1; source[5]=A(&child);
        piece[0]=A(At(0x1333944)); piece[0x14/4]=piece[0x70/4]=0x42F00000;
        piece[0x64/4]=piece[0x8C/4]=0x3F800000;
        // Ready unit queue entry, before 582081 installs the formation FSM.
        unit[0xADC/4]=form; unit[0xA40/4]=A(move); unit[0xA60/4]=1;
        move[0]=A(At(0x1323BB0)); move[1]=member; move[0x50/4]=A(path);
        path[0x14/4]=3; path[0x18/4]=1; path[0x54/4]=0x42900000; path[0x34/4]=member;
        path[0x84/4]=A(node); path[0x8C/4]=1;
        node[0]=A(path); node[0x24/4]=A(world);
        node[0x1C/4]=node[0x78/4]=node[0x84/4]=0x42F00000;
        node[0x6C/4]=node[0x94/4]=0x3F800000;
        world[0xB4/4]=A(map); map[0]=A(link); link[2]=A(terrain); terrain[0x9C/4]=A(height);
        height[0]=A(field); height[1]=256; height[2]=4; height[3]=16; height[4]=8; height[5]=15;
        height[7]=0x42800000; height[8]=0x41000000; height[9]=0x3E000000;
        men[0][0x1E8/4]=A(speed); speed[7]=0x40000000;
        unit[0xAF0/4]=f[0x2780/4]=0x3F800000;
        if (sampleMove) f[0x508/4]=0;
        else {
            // Already-issued movement in the existing FSM: destination is
            // materialized, but the forced-path bit remains clear.
            unit[0xA60/4]=0; path[0x8C/4]=0;
            f[0x4B0/4]=A(path); f[0x4C8/4]=1;
        }
        nf::Piece p{};
        p.p1[0]=p.width=120; p.step[1]=p.dir[0]=1;
        nf::Input in{};
        in.men=n; in.f=72; in.pieces=&p; in.pieceCount=1; in.origin.frame=-1;
        memcpy(&in.layout8,layout+2,16);
        nf::Slot records[n]; nf::Result result{};
        Check(nf::Generate(in,records,n,&result)==nf::kOk && result.count==n,"fixture generates all command slots");
        for(U i=0;i<n;++i) {
            roster[i]=A(men[i]); men[i][0]=A(At(0x1333714));
            const auto& s=records[i];
            memcpy(slots[i]+1,&s.x,4); memcpy(slots[i]+3,&s.z,4); slots[i][6]=s.angle;
            memcpy(men[n-1-i]+0x48/4,&s.x,4); memcpy(men[n-1-i]+0x50/4,&s.z,4);
        }
    }
    void Apply() {
        if (sampleMove) {
            move[0x54/4]=1; ++move[4];
            f[0x508/4]=1; f[0x4B0/4]=A(path);
        }
        f[0x4A8/4]=A(At(0x1452404));
        U rows[n][3]{}, vector[]={0,n,n,A(slots)}, entries[]={0,n,0,A(rows)};
        using Assign=U (__fastcall*)(void*,void*,U,U,U,U);
        reinterpret_cast<Assign>(sampleAssign)(f,nullptr,A(vector),1,A(entries),0xFFFFFFFFu);
        Check(entries[2]==n,"existing FSM produces every formation row");
        for(U i=0;i<n;++i) Check(!rows[i][2] && rows[i][0]==roster[n-1-i],
            "existing FSM assigns each soldier to its own distinct slot");
    }
};
static SettledSample* settledSample;
static U* cancelledRing;
static void SampleNestedSolve() {
    // Real installed 555CEB gate and assignment clone, with pre-sized scratch
    // so no game heap, static initializer or world data is needed.
    constexpr U n=128, ranged=2361;
    U form[0x630/4]{}, men[n][0x70/4]{}, roster[n], slots[n][9]{}, rows[n][3]{}, list[ranged];
    U vector[4]={0,n,n,A(slots)}, entries[4]={0,n,0,A(rows)};
    form[0x510/4]=A(phaseUnit); form[0x18/4]=n; form[0x1C/4]=A(roster);
    for(U i=0;i<n;++i) {
        roster[i]=A(men[i]); men[i][0]=A(At(0x1333714));
        const float x=8.f*i,z=-float(i),target=16.f*n-4.f*i,tz=8.f*n-7.f*i;
        memcpy(men[i]+0x48/4,&x,4); memcpy(slots[i]+1,&target,4);
        memcpy(men[i]+0x50/4,&z,4); memcpy(slots[i]+3,&tz,4);
    }
    *At(0x14A40A4)=n; *At(0x14A40A8)=0; *At(0x14A40AC)=A(list);
    using Assign=U (__fastcall*)(void*,void*,U,U,U,U);
    reinterpret_cast<Assign>(sampleAssign)(form,nullptr,A(vector),1,A(entries),0xFFFFFFFFu);
    Check(entries[2]==n && rows[0][0]==roster[n-1] && rows[n-1][0]==roster[0],"installed memo reverses a line");
    U node[0x94/4]{}, projected[2]{}, expected[2]{};
    node[0x84/4]=0x45000000;
    using Cursor=U* (__fastcall*)(U,U,U*,U,U);
    reinterpret_cast<Cursor>(At(0x555EA0))(A(form),0,expected,0,A(node));
    Check(reinterpret_cast<Cursor>(At(0x810C90))(A(form),0,projected,0,A(node))==projected &&
          expected[0]==A(node) && expected[1] && !memcmp(expected,projected,sizeof expected),
          "installed terminal cursor preserves the complete formation's maximum projection");
    // The ownership CAS covers the first three post-call bytes as well.
    const uint8_t caller[]={0x8B,0x08,0x89};
    Check(SystemPatchRaw(At(0x810CA1),caller,sizeof caller),"cursor caller restored before shutdown");
    settledSample->Apply();
    *At(0x14A40A4)=*At(0x14A40AC)=0;
    U shooters[2][0x390/4]{}, pose[0x670/4]{}, unit[0xE34/4]{}, weapon[0x68/4]{};
    unit[0xE30/4]=A(weapon);
    for(auto& man:shooters) { man[0x1F0/4]=A(unit); man[0x388/4]=A(pose); }
    shooters[1][0x48/4]=0x3F800000;
    U targets[ranged][3]={{A(shooters[0]),A(shooters[1]),0},{A(shooters[1]),A(shooters[0]),0}};
    for (U i=2; i<ranged; ++i) targets[i][1]=A(shooters[0]);
    U ctx[2]={0,0x7F7FFFFF};
    *At(0x14A4134)=ranged; *At(0x14A4138)=0; *At(0x14A413C)=A(list);
    reinterpret_cast<Assign>(At(0x5004BF))(ctx,nullptr,A(targets),A(targets+ranged),0,ctx[1]);
    Check(targets[0][0]==A(shooters[1]) && targets[1][0]==A(shooters[0]) && !targets[0][2] && !targets[1][2],
          "installed ranged target route swaps both shooters exactly once");
    *At(0x14A4134)=*At(0x14A413C)=0;
}
static U __fastcall SampleCallback(void* self) {
    const auto start=kntwr_unit_phases::Clock();
    while(kntwr_unit_phases::Clock()-start<100) {}
    if(A(self)==A(phaseFormation)+0x488) phaseFormation[0x498/4]=1;
    else if(A(self)==phaseFormation[0x420/4]+0x18) {
        ++phaseCalls;
        *cancelledRing=0; // the first unit cancels a later queued move
        SampleNestedSolve();
        // The receipt subtracts both solves. Hold the callback open for
        // 10 ms of exclusive time, regardless of how long its workers took.
        const auto afterSolves=kntwr_unit_phases::Clock();
        LARGE_INTEGER hz;
        QueryPerformanceFrequency(&hz);
        while(kntwr_unit_phases::Clock()-afterSolves < uint64_t(hz.QuadPart)/100+1) Sleep(1);
        return 1;
    }
    return 0;
}
static U __fastcall NoNeighbors(void*,void*,U,U) { return 0; }
static float __fastcall EmptyPower(void*,void*,U) { return 0.f; }
static U __fastcall SampleStage(void* unit) {
    U army[0x1B0/4]{}, man[0x380/4]{}, member=A(man), u=A(unit);
    man[0]=A(At(0x1333714)); man[0x370/4]=17; man[0x374/4]=23;
    phaseUnit[0x2CC/4]=phaseUnit[0xAA0/4]=1;
    phaseUnit[0x2D0/4]=A(&member);
    army[0xF0/4]=1; army[0xF4/4]=A(&u);
    // Real 5821B0 and periodic 582540/584020. A distant enemy is
    // present on the side but outside all three neighborhood radii.
    U side[0x50/4]{}, parent[0xDC/4]{}, enemy[0xAE0/4]{}, farForm[0x700/4]{}, other=A(enemy);
    U layoutVt[5]={0,0,0,0,A(reinterpret_cast<void*>(&NoNeighbors))}, layout=A(layoutVt);
    phaseFormation[0x628/4]=A(&layout);
    phaseUnit[0x1EC/4]=A(parent); parent[0xD8/4]=A(side);
    U allied=A(army);
    side[0x20/4]=1; side[0x24/4]=A(&allied);
    side[0x44/4]=1; side[0x48/4]=A(&other);
    enemy[0xADC/4]=A(farForm); farForm[0x6DC/4]=0x461C4000;
    phaseUnit[0xA80/4]=u;
    phaseUnit[0xC00/4]=A(armyManager); phaseUnit[0xC04/4]=u;
    phaseUnit[0xC6C/4]=A(phaseObject);
    U relayout[10]={A(At(0x13239F0)),A(phaseFormation),0,0,0,A(armyManager),0,0,0,u};
    U fsm[3]={0,A(reinterpret_cast<void*>(&SampleCallback)),A(reinterpret_cast<void*>(&SampleCallback))};
    phaseFormation[0x428/4]=A(relayout);
    phaseFormation[0x488/4]=A(fsm);
    phaseFormation[0x508/4]=1;
    phaseFormation[0x498/4]=0;
    auto* command=reinterpret_cast<U*>(phaseFormation[0x420/4]);
    reinterpret_cast<U*>(command[0])[2]=A(At(0x564870));
    *At(0x14A35D0)=0xFFFFFFFFu;
    // Keep the per-army records off the x86 owner stack. The nested
    // native planner and target assignment also need their original frames.
    auto fixtures=std::make_unique<SettledSample[]>(5);
    auto& sample=fixtures[0]; auto& ring=fixtures[1]; auto& reverse=fixtures[2];
    auto& lazy=fixtures[3]; auto& officer=fixtures[4];
    for (U i=0;i<5;++i) fixtures[i].SetUp(army);
    settledSample=&sample;
    // A completed action, still outside the destination bound, whose
    // first order cursor already reaches the terminal node at 584E91.
    lazy.f[0x508/4]=0; lazy.f[0x6DC/4]=0x46000000;
    lazy.unit[0x2CC/4]=lazy.n; lazy.unit[0x2D0/4]=A(lazy.roster);
    lazy.unit[0xA60/4]=1; lazy.path[0x8C/4]=0;
    lazy.path[0x80/4]=A(lazy.node); lazy.move[0x44/4]=1; lazy.move[0x48/4]=0x42900000;
    lazy.node[0x8C/4]=lazy.node[0x84/4]; lazy.node[0x84/4]=0;
    lazy.men[0][0x48/4]=0x40000000;
    for (U k:{2u,3u,4u,5u}) lazy.vt[k]=*At(0x1333AA8+4*k);
    // A resident first R2 on a fifth unit is sampled but not executed.
    // This exercises the private marker pass without an artificial publish.
    U tags[0x670/4]{},sideType[8]{},r2[0x80/4]{};
    tags[0]=A(At(0x134841C)); tags[0x66C/4]=0x57460001;
    officer.roster[1]=A(tags);
    officer.unit[0x2C/4]=A(sideType); sideType[7]=2;
    officer.vt[9]=A(At(0x18ED200));
    officer.unit[0xA60/4]=officer.f[0x508/4]=0;
    officer.f[0x420/4]=A(r2); officer.f[0x460/4]=1;
    r2[0]=A(At(0x1325470)); r2[1]=A(officer.f);
    r2[0x18/4]=A(officer.path); r2[0x34/4]=A(officer.node);
    U members[]={sample.member,ring.member,reverse.member,lazy.member,officer.member};
    army[0x1A4/4]=_countof(members); army[0x1A8/4]=A(members);
    ring.f[0x508/4]=ring.unit[0xA60/4]=0;
    ring.unit[0x2CC/4]=ring.n; ring.unit[0x2D0/4]=A(ring.roster);
    ring.vt[3]=A(At(0x63A1D0)); ring.vt[4]=A(At(0x642D00)); ring.vt[5]=A(At(0x642B50));
    ring.unit[0x390/4]=ring.member; ring.unit[0x394/4]=ring.member+0x940;
    U* cmd=ring.unit+0x398/4;
    cmd[0]=A(At(0x1321CA4)); cmd[1]=77; cmd[2]=ring.member+0x390; cmd[3]=ring.member+0x940;
    cmd[0x50/4]=cmd[0x80/4]=1; cmd[0x54/4]=0x42900000; cmd[0x58/4]=0x10001;
    ring.unit[0x930/4]=1; cancelledRing=ring.unit+0x930/4;
    // Pending, distant reverse march. Only the issued native query can
    // admit publication; this unit gets sampled but is not entered.
    reverse.f[0x508/4]=reverse.unit[0xA60/4]=0;
    reverse.unit[0x2CC/4]=reverse.n; reverse.unit[0x2D0/4]=A(reverse.roster);
    reverse.unit[0x14/4]=A(reverse.link); reverse.link[2]=A(reverse.world);
    reverse.unit[0x390/4]=reverse.member; reverse.unit[0x394/4]=reverse.member+0x940;
    reverse.unit[0x930/4]=1;
    memcpy(reverse.vt+3,ring.vt+3,12);
    U* distant=reverse.unit+0x398/4;
    memcpy(distant,cmd,0x84);
    distant[2]=reverse.member+0x390; distant[3]=reverse.member+0x940;
    reverse.f[0x6D0/4]=reverse.f[0x6E4/4]=0xC4000000;
    reverse.f[0x664/4]=0xBF800000;
    const U north=*At(0x176CFFC); // unit fixture does not run the game's angle-table initializer
    *At(0x176CFFC)=0x3F800000;
    // The installed pass samples the already-initialized native statics at entry.
    *At(0x14A40B0)=*At(0x14A4140)=0x80000000;
    const U result=sampleStage(army);
    *At(0x176CFFC)=north;
    settledSample=nullptr;
    Check(relayout[4]==1 && !command[4] && phaseFormation[0x498/4]==1,"both queue callbacks and FSM entry run once");
    phaseFormation[0x428/4]=phaseFormation[0x508/4]=0;
    Check(phaseUnit[0xC74/4]==17 && phaseUnit[0xC70/4]==23,"installed fatigue branch writes both means");
    phaseUnit[0x2CC/4]=phaseUnit[0xAA0/4]=phaseUnit[0x2D0/4]=0;
    phaseUnit[0x1EC/4]=phaseFormation[0x628/4]=0;
    return result;
}
struct OrderTraceUnit {
    U u[0x1000/4]{}, f[0x700/4]{}, side[0x80/4]{}, army[0x100/4]{};
    U unit=A(u), formation=A(f), sidePtr=A(side), armyPtr=A(army);
    U move[16]{}, predicate[4]{}, state[3]{}, machine[3]{}, next=A(state);
    static U __fastcall Step(U,U,U) { return 0; }
    void Begin() {
        Put(root,0x84,1); Put(root,0x88,A(&sidePtr));
        side[3]=1; side[4]=3; side[8]=1; side[9]=A(&armyPtr);
        army[0xD8/4]=sidePtr; army[0xF0/4]=1; army[0xF4/4]=A(&unit);
        u[0x1EC/4]=armyPtr; u[0xADC/4]=formation; u[0x2CC/4]=750; u[0x14/4]=A(armyManager);
        u[0x390/4]=unit; u[0x394/4]=unit+0x940;
        f[0x510/4]=unit; f[0x420/4]=A(move);
        predicate[3]=A(At(0x461180)); move[0]=A(predicate); move[1]=formation; move[5]=A(armyManager);
        machine[2]=A(At(0x461180)); state[0]=state[2]=A(reinterpret_cast<void*>(&Step));
        move[6]=A(machine); move[7]=A(&next); move[12]=unit;
    }
    void During(bool samples) {
        float to[16]={120.f,0,240.f};
        using Ctor=U (__thiscall*)(U,U,U,U);
        reinterpret_cast<Ctor>(At(0x51D770))(unit+0x398,unit+0x390,0,A(to));
        Check(u[0x398/4]==A(At(0x1321CA4)) && u[0x3BC/4]==0x42F00000,"motion tracer keeps the native constructor result");
        if (!samples) {
            reinterpret_cast<UnitCall>(*At(0x1324B58))(move);
            Check(!move[12],"empty native scan clears the command target");
        }
        predicate[3]=A(reinterpret_cast<void*>(&Moving));
        f[0x460/4]=1;
    }
    static U __fastcall Moving(void*) { return 1; }
};
static OrderTraceUnit* traceUnit;
static U __fastcall PhaseTick(void* current,void*,U out,U) {
    if(current!=model) ExitProcess(1);
    if(sampleStage) ExerciseUnit(&SampleStage,0);
    else for(auto call:phaseSites) ExerciseUnit(call);
    if (traceUnit) traceUnit->During(sampleStage!=nullptr);
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static void CheckPhaseRows(const volatile U* words,const volatile U* queue,U units) {
    for(U i=0;i<KNTWR_UNIT_PHASE_COUNT;++i) {
        kntwr_unit_phases::Row row;
        const bool child=i>=KNTWR_FORM_PHASE_queue_r2;
        const auto src=child ? queue+6*(i-KNTWR_FORM_PHASE_queue_r2) : words+6*i;
        memcpy(&row,const_cast<const U*>(src),sizeof row);
        const U expected=child ? (i==KNTWR_FORM_PHASE_queue_other || i==KNTWR_FORM_PHASE_aggregate_gather ? 1u : 0u) :
            (i==KNTWR_UNIT_PHASE_other || i==KNTWR_PREP_PHASE_other ? 3u : 1u);
        Check(row.calls==units*expected && row.total>=row.peak &&
              (units ? i!=KNTWR_UNIT_PHASE_preparation || row.peak>0 : row.total==0),
              "owner-only count and inclusive QPC maximum for each unit phase");
    }
}
static int UnitPhaseFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config,bool stock,U largeWorkers) {
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    const U original=A(At(0x581F30));
    uint8_t before[0x277],resident[0x277],candidates[5],controller[5];
    memcpy(before,At(0x581F30),sizeof before);
    memcpy(candidates,At(0x5821B0),sizeof candidates);
    memcpy(controller,At(0x582540),sizeof controller);
    root[0x2829C]=1;
    Put(armyManager,8,A(model));
    Put(model,0xB0,A(root));
    config.main_thread_id=GetCurrentThreadId();
    config.enabled_mask=KNTWR_PROFILE;
    const U engineAddress=*At(0x14A418C);
    for(U pass=0;pass<(stock ? 3u : 4u);++pass) {
        const bool samples=pass==3;
        config.scheduling_flags=pass==1 ? KNTWR_UNIT_UPDATE_PHASES : samples ? KNTWR_ARMY_SAMPLES : 0;
        if(samples) {
            config.enabled_mask|=KNTWR_COLLIDE;
            config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO;
            config.army_solver_flags=KNTWR_ARMY_QUEUE_SLOTS|KNTWR_ARMY_QUEUE_PACK;
            if(sampleProjectionOff) config.army_solver_flags|=KNTWR_NO_ARMY_PROJECTION|KNTWR_NO_ARMY_SETTLED|KNTWR_NO_ARMY_ISSUE|KNTWR_NO_ARMY_DESTINATIONS|KNTWR_NO_ARMY_COMPACT|KNTWR_NO_ARMY_TERMINAL;
            if(largeWorkers==3 && !sampleProjectionOff) config.army_solver_flags|=KNTWR_ARMY_GENERATOR_TRACE;
            sampleMove=largeWorkers!=0;
            config.workers=largeWorkers ? largeWorkers : 1;
            if(!SystemPatchRaw(At(0x5821B0),candidates,sizeof candidates) ||
               !SystemPatchRaw(At(0x582540),controller,sizeof controller)) return 1;
            if(largeWorkers) {
                *At(0x14A418C)=0;
                config.gameplay_flags=KNTWR_LARGE_BATTLE;
                if(BootstrapLargeRender()!=0) return 1;
            }
        }
        OrderTraceUnit trace;
        HANDLE owner=nullptr;
        OrderStream* events=nullptr;
        if (!stock && (pass==2 || (samples && largeWorkers))) {
            events=order_stream_open(GetCurrentProcessId(),&owner);
            if (!events) return 1;
            config.army_solver_flags|=KNTWR_UNIT_ORDER_TRACE;
        }
        if(!stock) {
            if(!site || start(&config)) return 1;
            if(samples && largeWorkers) {
                kntwr_status snapshot{};
                if(!WaitFor(state,snapshot,[](const kntwr_status& s){return s.phase==KNTWR_WAITING_BATTLE;})) {
                    fprintf(stderr,"large sample admission phase=%u error=%u detail=%08x\n",snapshot.phase,snapshot.error,snapshot.error_detail);
                    return 1;
                }
                *At(0x14A418C)=engineAddress;
            }
            if(!WaitActive(state,config.enabled_mask)) return 1;
        }
        if(!pass) {
            *At(0x14A3EE8)=0x80000000; // initialized scratch, no static initialization
            *At(0x14A3EDC)=1; *At(0x14A3EE4)=A(phaseRecords);
            for(U va:{0x56D8B0,0x5557E0,0x582530,0x56E410,0x600EF0,0x53A9E0,0x54C1F0})
                if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseReceiver))) return 1;
            for(U va:{0x56AC40,0x56D910,0x52E840})
                if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseArgument))) return 1;
            for(U va:{0x5857A0,0x5821B0,0x5828A0,0x55C780,0x542CE0,0x576EA0,0x57C9F0,0x555DF0})
                if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseNested))) return 1;
            for(U va:{0x56CBF0,0x535AA0,0x586440})
                if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseOne))) return 1;
            for(U va:{0x582540,0x566D90})
                if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseTwo))) return 1;
            if(!RedirectImage(0x6011F0,reinterpret_cast<void*>(&PhaseTransition)) ||
               !RedirectImage(0x537E40,reinterpret_cast<void*>(&PhaseOrder)) ||
               !RedirectImage(0x582830,reinterpret_cast<void*>(&PhasePrepare)) ||
               !RedirectImage(0x522D70,reinterpret_cast<void*>(&PhaseAllocate)) ||
               !RedirectImage(0x51A3A0,reinterpret_cast<void*>(&PhaseConstruct)) ||
               !RedirectImage(0x53C3D0,reinterpret_cast<void*>(&PhaseNavigation)) ||
               !RedirectImage(0xDACDC0,reinterpret_cast<void*>(&PhaseRecorder))) return 1;
        }
        if(stock) {
            // Stock cannot run the complete patched-image DLL. Use its relocated
            // unit body as the source for the very same private-copy installation.
            const U entry=pass==1 ? kntwr_unit_phases::Start(original,delta) : original;
            if(!entry) return 1;
            ExerciseUnit(reinterpret_cast<UnitCall>(entry));
            if(pass==1) {
                U row[KNTWR_UNIT_PHASE_WORDS],queue[KNTWR_QUEUE_PHASE_WORDS];
                kntwr_unit_phases::Publish();
                kntwr_unit_phases::Snapshot(row,queue);
                CheckPhaseRows(row,queue,1);
                kntwr_unit_phases::Stop();
                Check(!kntwr_unit_phases::code,"stock phase copy released");
            }
        } else {
            const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
            const auto unit=reinterpret_cast<void*>(base+SystemCloneOffset(KNTWR_CLONE_ARMY_UNIT));
            if(!pass) {
                memcpy(resident,unit,sizeof resident);
                BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_TICK),A(reinterpret_cast<void*>(&PhaseTick)));
            }
            Check(!memcmp(resident,unit,sizeof resident),"resident unit body unchanged across activations");
            for(U i=0;i<2;++i) {
                phaseSites[i]=reinterpret_cast<UnitCall>(ResidentBinding(base,KNTWR_CLONE_ARMY_UPDATE,KNTWR_BIND_SITE_CALL_101+2*i));
                Check(phaseSites[i] && (pass==1 || samples ? InRuntime(site(101+2*i)) : site(101+2*i)==original),
                      "both diagnostic and simulation memo route both unit sites");
            }
            if(samples) {
                sampleStage=reinterpret_cast<UnitCall>(site(18));
                U corridorScan=0;
                if(largeWorkers) for(U va:{0x554E40,0x53CBD0,0x53B970,0x7CFA50})
                    Check(*reinterpret_cast<uint8_t*>(At(va))==0xE9,"large-battle neighborhood entry installed before stage");
                if(largeWorkers) {
                    U path=0,scan=0;
                    if(!CloneBranch(A(At(0x7CFA50)),0,0xE9,path)) return 1;
                    Check((path==base+SystemCloneOffset(KNTWR_CLONE_NEIGHBOR_7CFA50))==sampleProjectionOff,
                          "opt-out restores the resident widened planner path");
                    const auto& spec=kntwr_specs[KNTWR_CLONE_NEIGHBOR_7CFA50];
                    for(U i=0;i<spec.operation_count;++i) {
                        const auto& op=spec.operations[i];
                        if(op.kind==KNTWR_RELATIVE && op.source==KNTWR_TARGET_CLONE &&
                           op.offset==KNTWR_CLONE_NEIGHBOR_701140)
                            CloneBranch(path,op.destination-1,0xE8,scan);
                    }
                    if(!scan) return 1;
                    corridorScan=scan;
                    U list[KNTWR_NEIGHBOR_CAPACITY+1]{},side[0x4C/4]{},other=A(phaseUnit);
                    side[0x44/4]=1; side[0x48/4]=A(&other);
                    phaseUnit[0xADC/4]=A(phaseFormation);
                    kntwr_unit_phases::corridor::Box box{0,0,0,4,8,1,0,0,1};
                    memcpy(phaseFormation+0x644/4,&box,sizeof box);
                    reinterpret_cast<U (__thiscall*)(U,U*,U,void*)>(scan)(0,list,A(side),&box);
                    Check(list[KNTWR_NEIGHBOR_CAPACITY]==1 && list[0]==other,"installed corridor includes intersecting unit");
                    memset(phaseFormation+0x644/4,0,sizeof box);
                }
                U planner[0x9C/4]{};
                Check(site(38)!=A(At(0x7DB360)),"private bid resolver installed");
                reinterpret_cast<UnitCall>(site(38))(planner);
                Check(planner[0x94/4]==1,"site 38 advances the planner once before the periodic pass");
                if(corridorScan && !sampleProjectionOff) {
                    // Real site-38 regeneration: one objective, one disjoint unit.
                    struct Objective {
                        U table,scan; U* manager;
                        static void __fastcall Generate(Objective* self) {
                            U list[KNTWR_NEIGHBOR_CAPACITY+1]{},side[0x4C/4]{},other=A(phaseUnit);
                            side[0x44/4]=1; side[0x48/4]=A(&other);
                            using Box=kntwr_unit_phases::corridor::Box;
                            Box unitBox{40,0,0,4,8,.6f,-.8f,.8f,.6f}, query{0,0,0,4,8,1,0,0,1};
                            memcpy(phaseFormation+0x644/4,&unitBox,sizeof unitBox);
                            reinterpret_cast<U (__thiscall*)(U,U*,U,void*)>(self->scan)(0,list,A(side),&query);
                            Check(!list[KNTWR_NEIGHBOR_CAPACITY],"regeneration excludes a separated box");
                            memset(phaseFormation+0x644/4,0,sizeof unitBox);
                            self->manager[0x58/4]=0;
                        }
                    };
                    U table[5]{},artillery[9]{},art=A(artillery);
                    table[4]=A(reinterpret_cast<void*>(&Objective::Generate));
                    Objective objective{A(table),corridorScan,planner};
                    U obj=A(&objective);
                    planner[0x58/4]=planner[0x80/4]=1;
                    planner[0x5c/4]=A(&art); planner[0x84/4]=A(&obj); planner[0x94/4]=29;
                    reinterpret_cast<UnitCall>(site(38))(planner);
                    Check(planner[0x94/4]==30 && !planner[0x58/4],"periodic objective runs on native tick 30");
                }
                sampleAssign=ResidentBinding(base,KNTWR_CLONE_SOLVER_555CA0,KNTWR_BIND_SOLVER_ASSIGN);
                if(!sampleAssign) return 1;
                Put(model,0x58,77);
                for(U va:{0x5821B0,0x585BE0,0x54E4C0,0x53BC70,0x53C720,0x53E450,0x53BB40})
                    if(!RedirectImage(va,reinterpret_cast<void*>(&PhaseNested))) return 1;
                if(!RedirectImage(0x582540,reinterpret_cast<void*>(&PhaseTwo)) ||
                   !RedirectImage(0x5840B3,At(0x58486B)) ||
                   !RedirectImage(0x564190,At(0x461180)) ||
                   !RedirectImage(0x564420,reinterpret_cast<void*>(&NoNeighbors)) ||
                   !RedirectImage(0x54E3C0,reinterpret_cast<void*>(&NoNeighbors)) ||
                   !RedirectImage(0x6B05B0,reinterpret_cast<void*>(&EmptyPower)) ||
                   !RedirectImage(0x6AFB70,reinterpret_cast<void*>(&EmptyPower)) ||
                   !RedirectImage(0x55EB30,reinterpret_cast<void*>(&SampleCallback)) ||
                   !RedirectImage(0x10FBBD0,reinterpret_cast<void*>(&SampleCallback))) return 1;
                // Keep the installed native 5004CF call and its return IP.
                // Forward four stack arguments and return before targeting side effects.
                const uint8_t args[]={0xFF,0x74,0x24,16,0xFF,0x74,0x24,16,0xFF,0x74,0x24,16,0xFF,0x74,0x24,16};
                const uint8_t ret[]={0xC2,16,0};
                if(!SystemPatchRaw(At(0x5004BF),args,sizeof args) || !SystemPatchRaw(At(0x5004D8),ret,sizeof ret)) return 1;
                // Keep the live call and return IP. 555EA0 has three stack args.
                const uint8_t cursorArgs[]={0xFF,0x74,0x24,12,0xFF,0x74,0x24,12,0xFF,0x74,0x24,12};
                const uint8_t cursorRet[]={0xC2,12,0};
                if(!SystemPatchRaw(At(0x810C90),cursorArgs,sizeof cursorArgs) ||
                   !SystemPatchRaw(At(0x810CA1),cursorRet,sizeof cursorRet)) return 1;
                BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE),A(reinterpret_cast<void*>(&SampleUnit)));
                BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_ARMY_PREP_REGROUP),A(At(0x56CBF0)));
            }
            const auto installed=reinterpret_cast<UnitCall>(site(101));
            if (events) { trace.Begin(); traceUnit=&trace; }
            ExerciseUnit(installed); // Not in a tick: must not be counted.
            uint8_t output[3]{};
            Check(SyncTaskCall(model,output)==0,"owner tick runs once");
            if (events) {
                Put(root,0x84,0); Put(root,0x88,0); traceUnit=nullptr;
                U kinds=0;
                for (LONG k=0;k<events->written;++k) {
                    const auto& e=events->events[k];
                    if (e.unit!=trace.unit) continue;
                    Check(e.ai && e.alliance==3,"trace retains AI alliance");
                    if (e.kind==OrderPush) Check(e.x==120.f && e.z==240.f && e.type==0x1321CA4,"trace retains native move destination");
                    kinds|=1u<<e.kind;
                }
                const U expected=(1u<<OrderInitial)|(1u<<OrderMove)|(1u<<OrderPush)|(samples ? 0 : (1u<<OrderTarget));
                Check(kinds==expected && !events->dropped && !events->faults,"installed trace captures pushes, movement and native target changes");
                UnmapViewOfFile(events); CloseHandle(owner);
            }
            if(samples && largeWorkers) {
                kntwr_status published{};
                Check(WaitFor(state,published,[](const kntwr_status& current) {
                    const auto* q=current.army_sample_words+kntwr_army_samples::Histogram;
                    return q[0]+q[3]+q[6]+q[9]+q[12]==1 && current.army_corridor_words[0]==2*U(!sampleProjectionOff) &&
                           current.army_corridor_words[1]==0;
                }),"completed owner tick and planner collector visible before refused live detach");
                Check(stop(nullptr)!=0 && state->error==KNTWR_ERROR_CAPACITY && site(101)!=original,
                      "live large model keeps its required readers at refused detach");
            } else {
                Check(stop(nullptr)==0,"owner tick drains");
                Check(site(101)==original && site(103)==original,"stop restores both unit routes");
                ExerciseUnit(installed);
            }
            CheckPhaseRows(state->unit_update_phase_words,state->queue_phase_words,pass==1 ? 2u : 0u);
            if(samples) {
                namespace sm=kntwr_army_samples;
                const auto* q=state->army_sample_words;
                const auto* t=state->army_cost_words+KNTWR_ARMY_COST_BASE;
                const auto* settled=state->army_settled_words;
                const auto* compact=state->army_compact_words;
                Check(compact[sm::CursorInstalled]==U(!sampleProjectionOff) && compact[sm::CursorUsed]==U(!sampleProjectionOff) &&
                      !compact[sm::CursorMiss] && !compact[sm::CursorAuthMiss],"authenticated terminal cursor in clean stage");
                Check(compact[sm::CompactUsed]==4*U(!sampleProjectionOff) && !compact[sm::CompactMiss] &&
                      compact[sm::OfficerPrepared]==U(!sampleProjectionOff),"installed compact solves and tagged R2 preparation");
                Check(settled[sm::Prepared]==4*U(!sampleProjectionOff) && settled[sm::Published]==U(!sampleProjectionOff) &&
                      settled[sm::PathHit]==U(!sampleProjectionOff) && settled[sm::StageWords]==77 &&
                      settled[sm::StageWords+1]==4*U(!sampleProjectionOff) &&
                      settled[sm::StageWords+2]==U(!sampleProjectionOff) && settled[sm::StageWords+8]>=3,
                      "installed FSM solve publishes once or opts out, retaining actual per-dispatch claims");
                Check(state->army_ring_words[sm::RingSelected]==U(!sampleProjectionOff) &&
                      state->army_ring_words[sm::RingCancelled]==U(!sampleProjectionOff) && !state->army_ring_words[sm::RingPublished],
                      "installed stage discards the cancelled move before publication");
                Check(state->army_far_words[sm::FarPrepared]==U(!sampleProjectionOff) &&
                      state->army_far_words[sm::FarUnused]==U(!sampleProjectionOff) && !state->army_far_words[sm::FarPublished],
                      "unissued reverse march prepares privately, without publishing or advancing a command");
                const auto* burst=state->army_burst_words;
                Check(burst[sm::Multi]==U(!sampleProjectionOff) && (burst[sm::PeakLanes]>1)==!sampleProjectionOff,
                      "installed clean stage dispatches one solve per available lane");
                const auto* lazy=state->army_lazy_words;

                Check(lazy[sm::LazyReady]==U(!sampleProjectionOff) && lazy[sm::LazyPrepared]==U(!sampleProjectionOff) &&
                      lazy[sm::LazyUnused]==U(!sampleProjectionOff) && lazy[sm::LazyWords]==77 &&
                      lazy[sm::LazyWords+1]==1+U(sampleProjectionOff) && lazy[sm::LazyWords+4]==U(!sampleProjectionOff),
                      "terminal approach prepares once; receipt separates ordinary owner and published assignments");
                Check(state->army_destination_words[sm::ExistingPublished]==U(!sampleMove && !sampleProjectionOff),
                      "installed stage consumes a ready destination without the forced-path bit");
                Check(state->army_issue_words[sm::UnitPublished]==U(sampleMove && !sampleProjectionOff) &&
                      state->army_issue_words[sm::SlotReady]==(1+U(sampleMove))*U(!sampleProjectionOff),
                      "installed clean stage projects first slots and publishes the newly constructed formation order");
                Check(state->army_cost_words[8]==1 && t[0]==77 && t[3]==1 && t[5]==0x564870 &&
                      t[7]==2 && t[9]>0 && t[10]==1 && t[12]>0 && t[19]>=10000 && t[1]>=t[4],
                      "clean owner recovers skew seed and attributes both solves plus residual command time");
                Check(state->army_tail_words[sm::SteepMiss]==2,"ordinary solves finish before steep scan");
                printf("installed projections: flank %u legacy %u controller %u\n",state->army_tail_words[sm::Flanks],
                    state->army_projection_words[sm::FlankLegacy],state->army_projection_words[sm::Decay]);
                Check(state->army_tail_words[sm::Flanks]==U(!sampleProjectionOff) &&
                      state->army_tail_words[sm::FlankMiss]==U(sampleProjectionOff) &&
                      state->army_projection_words[sm::FlankLegacy]==U(sampleProjectionOff) &&
                      state->army_projection_words[sm::Decay]==(sampleProjectionOff ? 0u : 4u) &&
                      !state->army_projection_words[sm::DecayMiss],
                      "installed projection switches between widened queries and legacy refusal");
                if(largeWorkers==3 && !sampleProjectionOff)
                    Check(state->army_generator_trace[1]==511 && state->army_generator_trace[4+2*kntwr_unit_phases::generation::Native]==1,
                          "large-mode generator pins and native unknown objective fallback");
                else Check(!state->army_generator_trace[0],"candidate clocks off by default");
                Check(state->army_objective_words[kntwr_unit_phases::generation::EnemyScan]==U(largeWorkers && !sampleProjectionOff),
                      "installed planner scans generation-local geometry with trace on or off");
                Check(state->army_policy_words[sm::GeneratorFallback]==U(largeWorkers && !sampleProjectionOff) &&
                      state->army_policy_words[5]==kntwr_unit_phases::corridor::objectiveStorage &&
                      (!(largeWorkers && !sampleProjectionOff) || state->army_policy_words[6]==0x3F0+kntwr_unit_phases::generation::bytes),
                      "installed generator records native fallback and fixed storage");
                Check(state->army_generation_words[sm::Culled]==U(largeWorkers && !sampleProjectionOff),
                      "installed large-mode collector records the separated unit inside generation");
                Check(state->army_projection_words[sm::PlannerCalls]==1+U(largeWorkers && !sampleProjectionOff) && state->army_projection_words[sm::LocalSearch]==U(!sampleProjectionOff),
                      "clean installed planner measured and ranged candidates dispatched");
                Check(q[sm::Bounds]==1 && q[sm::Fatigue]==1 && q[sm::AggregateFallback]==1,
                    "samples consume bounds/fatigue and fall back for singleton geometry with diagnostics off");
                Check(q[sm::OtherTable] && q[sm::OtherSlot]==8 && q[sm::FsmTable] && q[sm::RelayoutTable]==0x13239F0 &&
                    q[sm::OtherMen]==1 && q[sm::FsmMen]==1 && q[sm::RelayoutMen]==1,"three installed callback peaks");
                Check(q[sm::Index]==2 && q[sm::Target]==1 && !q[sm::IndexFallback] && !q[sm::TargetFallback],
                    "both clean search routes are installed");
                Check(q[sm::Batch]==1 && q[sm::ParallelRows]==2+U(sampleProjectionOff) && !q[sm::SerialRows] &&
                      q[sm::WideTargets]==1 && q[sm::LargestTarget]==2361,"clean stage joins both packed-row dispatches");
                Check(q[sm::BatchUnit]==1 && !q[sm::BatchUnitFallback] && q[sm::Seed]==2 &&
                      q[sm::TargetSeed]+q[sm::TargetSeedFallback]==1,"one covered unit and both starting-assignment routes");
                const U d=sm::Dominant+KNTWR_ARMY_DOMINANT_ROWS*KNTWR_ARMY_DOMINANT_STRIDE;
                Check(q[d]==0x564870 && q[d+1]==1 && q[d+2]>=10000 && q[d+4]==q[sm::OtherSolveUs] && q[d+6]==1 &&
                      q[sm::OtherChild]==0x10FBBD0 && q[sm::OtherChildUs]>=10000 && q[sm::RelayoutChild]==0x55EB30,
                      "slow unit bucket and child peaks include the issuing callback and both solves");
                Check(q[sm::Search]==2 && q[sm::OtherSolveUs] && q[sm::OtherIterations]>64 &&
                      !q[sm::FsmIterations] && !q[sm::RelayoutIterations],"only the issuing callback owns the nested solve");
                for(U i : {sm::OtherTick,sm::FsmTick,sm::RelayoutTick})
                    Check(q[i]==77 && q[i+1] && q[i+2] && q[i+2]==q[i+3]+(i==sm::OtherTick ? q[sm::OtherSolveUs] : 0),
                          "clean tick, command identity and exclusive time");
                U calls=0;
                for(U i=0;i<5;++i) calls+=q[sm::Histogram+3*i];
                Check(calls==1,"histogram excludes calls outside the owner epoch");
            }
        }
        Check(!memcmp(before,At(0x581F30),sizeof before),"original unit body and all direct calls unchanged");
        if(failures) return 1;
    }
    printf("unit update phases: checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}
// Keep TASK, the owner epoch, both timed calls, the prep gate and the actual prefix. Shorten
// each unit body to its preparation call and count the native scan before the unrelated tail.
static U (__fastcall* boundsSites[2])(void*);
static U boundsUnit[0x1000/4], boundsBegins, boundsScans;
static U regroupBodies, regroupOriginals;
static void __fastcall RegroupBody(void* unit) {
    if(unit!=boundsUnit) ExitProcess(1);
    ++regroupBodies;
}
static void __fastcall RegroupOriginal(void* unit) {
    if(unit!=boundsUnit) ExitProcess(1);
    ++regroupOriginals;
}
static __declspec(naked) void AfterRegroup() {
    __asm {
        inc dword ptr [boundsBegins]
        ret 4
    }
}
static void __fastcall BoundsBegin(void* unit,void*,U arg) {
    if(unit!=boundsUnit || arg) ExitProcess(1);
    ++boundsBegins;
}
static void __fastcall BoundsScan(void* unit) {
    if(unit!=boundsUnit) ExitProcess(1);
    ++boundsScans;
}
static __declspec(naked) void BoundsTail() {
    __asm {
        mov eax,ebx
        pop esi
        pop ebp
        pop ebx
        add esp,8
        ret
    }
}
static U __fastcall BoundsTick(void* current,void*,U out,U) {
    if(current!=model) ExitProcess(1);
    unsigned short cw=0x027F;
    __asm fldcw cw
    _mm_setcsr(0x1F80);
    for(auto call:boundsSites) {
        boundsUnit[0xAA0/4]=1;
        if(call(boundsUnit)!=A(boundsUnit)) ExitProcess(1);
        boundsUnit[0xAA0/4]=0;
        if(call(boundsUnit)!=A(boundsUnit)) ExitProcess(1);
    }
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static int ArmyBoundsFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    const auto ring=reinterpret_cast<const uint8_t*>(GetProcAddress(runtimeModule,"kntwr_timers_v9"));
    if(!site || !ring) return 1;
    root[0x2829C]=1;
    Put(armyManager,8,A(model));
    config.main_thread_id=GetCurrentThreadId();
    config.scheduling_flags=KNTWR_TIMER_STREAM;
    U member=A(boundsUnit);
    boundsUnit[0x14/4]=boundsUnit[0xC00/4]=A(root);
    boundsUnit[0x2C8/4]=boundsUnit[0x2CC/4]=1;
    boundsUnit[0x2D0/4]=A(&member);
    const U stock=A(At(0x581F30));
    for(U pass:{0u,1u,2u,3u,4u}) {
        // Shipping combination: queue copies exist but no timed preparation body was emitted.
        const bool slots=pass==4;
        const bool selected=pass==1 || slots;
        config.workers=slots ? 1u : 0u;
        config.army_solver_flags=slots ? KNTWR_ARMY_QUEUE_SLOTS : 0u;
        config.enabled_mask=KNTWR_PROFILE|(pass ? KNTWR_COLLIDE : 0);
        config.va_watch_flags=pass==2 ? KNTWR_ARMY_SOLVER_SHADOW : pass==3 ? 0 : KNTWR_ARMY_SOLVER_MEMO;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"army bounds lifecycle activation");
        if(failures) return 1;
        const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
        const U prep=ResidentBinding(base,KNTWR_CLONE_ARMY_UNIT,KNTWR_BIND_ARMY_PREP);
        for(U i=0;i<2;++i) {
            boundsSites[i]=reinterpret_cast<U (__fastcall*)(void*)>(
                ResidentBinding(base,KNTWR_CLONE_ARMY_UPDATE,KNTWR_BIND_SITE_CALL_101+2*i));
            Check(boundsSites[i] && (selected ? InRuntime(site(101+2*i)) : site(101+2*i)==stock),
                  "only simulation memo installs the ordinary unit gate");
        }
        const auto regroup=reinterpret_cast<void (__fastcall*)(void*)>(
            ResidentBinding(base,KNTWR_CLONE_ARMY_PREP_REGROUP,KNTWR_BIND_ARMY_REGROUP));
        const U prelude=base+SystemCloneOffset(KNTWR_CLONE_ARMY_PREP_REGROUP);
        const auto& spec=kntwr_specs[KNTWR_CLONE_ARMY_PREP_REGROUP];
        U regroupCall=0;
        for(U i=0;i<spec.operation_count;++i) {
            const auto& op=spec.operations[i];
            if(op.kind==KNTWR_RELATIVE && op.source==KNTWR_TARGET_BINDING && op.offset==KNTWR_BIND_ARMY_REGROUP)
                regroupCall=prelude+op.destination-1;
        }
        Check(regroup && regroupCall && ResidentBinding(base,KNTWR_CLONE_ARMY_REGROUP,KNTWR_BIND_ARMY_REGROUP_DISCOVERY),
              "both private regroup bindings resolve inside the resident DLL");
        if(!prep || failures) return 1;
        for(auto word:state->army_regroup_words) Check(!word,"fresh activation resets previous regroup counts");
        // Shorten the cloned prelude to its real emitted regroup call. Preserve ECX
        // and RET 4; the regroup oracle exercises the full clone and native heap.
        const U entries[]={base+SystemCloneOffset(KNTWR_CLONE_TICK),base+SystemCloneOffset(KNTWR_CLONE_ARMY_UNIT),
                           stock,A(At(0x56CBF0)),A(At(0x5857A0)),A(At(0x57F086)),prelude,regroupCall+5,
                           base+SystemCloneOffset(KNTWR_CLONE_ARMY_REGROUP),A(At(0x57B0E0))};
        const U targets[]={A(reinterpret_cast<void*>(&BoundsTick)),prep,A(At(0x57F070)),
                           A(reinterpret_cast<void*>(&BoundsBegin)),A(reinterpret_cast<void*>(&BoundsScan)),
                           A(reinterpret_cast<void*>(&BoundsTail)),regroupCall,A(reinterpret_cast<void*>(&AfterRegroup)),
                           A(reinterpret_cast<void*>(&RegroupBody)),A(reinterpret_cast<void*>(&RegroupOriginal))};
        constexpr U entryCount=sizeof(entries)/sizeof(entries[0]);
        uint8_t saved[entryCount][5];
        for(U i=0;i<entryCount;++i) {
            uint8_t jump[5]={0xE9};
            Put(jump,1,targets[i]-entries[i]-5);
            memcpy(saved[i],reinterpret_cast<void*>(entries[i]),5);
            if(!SystemPatchRaw(reinterpret_cast<void*>(entries[i]),jump,5)) return 1;
        }
        boundsBegins=boundsScans=regroupBodies=regroupOriginals=0;
        regroup(boundsUnit);
        Check(regroupOriginals==1 && !regroupBodies,"outside the owner epoch regroup stays native");
        boundsUnit[0xAA0/4]=1;
        const auto installed=reinterpret_cast<U (__fastcall*)(void*)>(site(101));
        Check(installed(boundsUnit)==A(boundsUnit) && boundsScans==1,"outside the owner epoch the installed gate stays native");
        uint8_t output[3]{};
        Check(SyncTaskCall(model,output)==0 && boundsBegins==5 && boundsScans==(selected ? 3u : 5u),
              "each owner site skips only eligible scans, preserving rejected scans");
        bool observed=false;
        for(U lane=1;lane<KNTWR_TIMER_LANES;++lane) {
            const auto sequence=TimerRead64(ring+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE+24);
            if(!sequence) continue;
            const auto slot=TimerLaneFrame(ring,lane,sequence);
            const auto frame=slot+16;
            if(!TimerFrameValid(slot,sequence) || TimerRead16(frame+20)!=KNTWR_TIMER_FRAME_DATA ||
               TimerRead32(frame+60)!=GetCurrentThreadId()) continue;
            observed=true;
            for(U id:{101u,103u}) {
                const auto row=TimerRow(frame,id);
                Check(TimerRead32(row+20)==(selected ? 23u : 1u) && TimerRead64(row+24)==2,
                      "timed owner calls identify the installed unit route and both occurrences");
            }
        }
        Check(observed,"published owner DATA for unit calls");
        Check(stop(nullptr)==0 && site(101)==stock && site(103)==stock,"stop restores both native unit routes");
        const auto* row=state->army_regroup_words;
        Check(regroupBodies==(selected ? 4u : 0u) && regroupOriginals==1 && row[0]==regroupBodies && !row[1] && !row[2] && !row[3],
              "only owner memo prep invokes regroup; stopped status retains actual calls without fictitious seeds");
        regroup(boundsUnit);
        Check(regroupOriginals==2 && row[0]==regroupBodies,"retained regroup binding runs native after stop");
        Check(installed(boundsUnit)==A(boundsUnit) && boundsScans==(selected ? 4u : 6u),
              "a retained gate forwards natively after stop");
        for(U i=0;i<entryCount;++i) if(!SystemPatchRaw(reinterpret_cast<void*>(entries[i]),saved[i],5)) return 1;
        if(failures) return 1;
    }
    printf("native army bounds lifecycle: checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}
// Keep TASK, TickGateBody, the resident ARMY call target and the real sampler. Only the private
// tick and army simulation bodies are replaced, so the fixture can hold a known site open.
static U (__fastcall* armySampleSite)(void*);
static U __fastcall ArmySampleTick(void* current,void*,U out,U) {
    if(current!=model || armySampleSite(armyManager)!=1) ExitProcess(1);
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static U __fastcall ArmySampleBody(void* current) {
    Sleep(400);
    return current==armyManager;
}
static int ArmySiteSamplingFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    auto profile=reinterpret_cast<volatile kntwr_profile_status*>(GetProcAddress(runtimeModule,"kntwr_profile"));
    auto stream=reinterpret_cast<volatile U*>(GetProcAddress(runtimeModule,"kntwr_samples_v1"));
    if(!site || !profile || !stream) return 1;
    root[0x2829C]=1;
    config.enabled_mask=KNTWR_PROFILE;
    config.scheduling_flags=KNTWR_SAMPLE_STREAM;
    config.workers=0;
    kntwr_status snapshot{};
    for(U selection:{7u,19u}) {
        config.profile_site=selection;
        config.va_watch_flags=KNTWR_ARMY_STORM_SAMPLE_MASK; // 255 ms
        Put(model,0,0);
        Check(start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s){ return s.phase==KNTWR_WAITING_BATTLE; }),
              "profile waits for a battle with census off");
        if(failures) return 1;
        const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
        if(!base || (base&0xFFFu) || site(18)!=base+SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE)) return 1;
        armySampleSite=reinterpret_cast<decltype(armySampleSite)>(ResidentBinding(base,KNTWR_CLONE_ARMY,KNTWR_BIND_SITE_CALL_18));
        if(!armySampleSite) return 1;
        const U entries[]={base+SystemCloneOffset(KNTWR_CLONE_TICK),site(18)};
        const U bodies[]={A(reinterpret_cast<void*>(&ArmySampleTick)),A(reinterpret_cast<void*>(&ArmySampleBody))};
        uint8_t saved[2][5];
        for(U i=0;i<2;++i) {
            uint8_t jump[5]={0xE9};
            Put(jump,1,bodies[i]-entries[i]-5);
            memcpy(saved[i],reinterpret_cast<void*>(entries[i]),5);
            if(!SystemPatchRaw(reinterpret_cast<void*>(entries[i]),jump,5)) return 1;
        }
        if(selection==19) Check(armySampleSite(armyManager)==1 && !profile->rounds && !profile->samples,
                                "inactive battle pauses the sampler even inside site 18");
        Put(model,0,A(root));
        Check(WaitActive(state,config.enabled_mask),"census-free profile activates");
        // ACTIVE can precede the sampler's first timer wake after its initial
        // thread/module enumeration. Require a fresh round inside the test tick.
        Check(WaitFor(state,snapshot,[&](const kntwr_status&){return profile->rounds!=0;}),
              "site sampler ready before the controlled tick");
        if(failures) return 1;
        const U readyRounds=profile->rounds;
        uint8_t output[3]{};
        LARGE_INTEGER before{},frequency{};
        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&before);
        Check(SyncTaskCall(model,output)==0,"installed task completes the site 18 tick");
        Check(WaitFor(state,snapshot,[](const kntwr_status& s){ return s.sim_words[15]!=0; }) &&
              snapshot.sim_words[13]==GetCurrentThreadId() && !snapshot.army_storm_words[1],
              "real tick owner ran without the storm census");
        if(selection==19) {
            const U count=stream[KNTWR_NTS1_H_WRITE_SEQ];
            bool early=false,late=false;
            const U owner=GetCurrentThreadId();
            const U required=KNTWR_NTS1_CONTEXT_OK|KNTWR_NTS1_RESUME_OK|KNTWR_NTS1_OWNER;
            for(U i=0;i<count && i<KNTWR_NTS1_CAPACITY;++i) {
                const volatile U* row=stream+KNTWR_NTS1_RECORDS_OFFSET/4+i*KNTWR_NTS1_RECORD_WORDS;
                const U flags=row[KNTWR_NTS1_R_FLAGS];
                if((flags&required)!=required || !row[KNTWR_NTS1_R_EIP] || row[KNTWR_NTS1_R_TID]!=owner ||
                   row[KNTWR_NTS1_R_ACTUAL_GATE]!=owner || row[KNTWR_NTS1_R_SELECTED_GATE]!=owner) continue;
                const uint64_t qpc=(uint64_t(row[KNTWR_NTS1_R_QPC_HI])<<32)|row[KNTWR_NTS1_R_QPC_LO];
                if(qpc<uint64_t(before.QuadPart+frequency.QuadPart*255/1000)) {
                    Check(!(flags&KNTWR_NTS1_SELECTED),"no owner IP is selected before 255 ms");
                    early=true;
                } else if(flags&KNTWR_NTS1_SELECTED) late=true;
            }
            Check(early && late && profile->tick_samples && profile->tick_thread_id==owner,
                  "site 18 rejects early observations and admits owner IPs past the threshold");
        } else Check(profile->rounds>readyRounds && !profile->samples && !stream[KNTWR_NTS1_H_WRITE_SEQ],
                     "site 6 selection ignores the entire site 18 call");
        const U rounds=profile->rounds, observed=profile->samples;
        Sleep(120);
        Check(profile->rounds>rounds && profile->samples==observed,"leaving site 18 closes the gate");
        for(U i=0;i<2;++i) if(!SystemPatchRaw(reinterpret_cast<void*>(entries[i]),saved[i],5)) return 1;
        Check(stop(nullptr)==0 && !profile->tick_hist_va,"stop disables sampling and releases histograms");
        if(failures) return 1;
    }
    const U stopped=profile->rounds;
    config.enabled_mask=KNTWR_BATCH64;
    config.scheduling_flags=config.va_watch_flags=0;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"site selection alone does not enable profiling");
    Sleep(120);
    Check(!profile->hist_va && profile->rounds==stopped,"disabled generation leaves the sampler stopped");
    Check(stop(nullptr)==0,"disabled generation shuts down");
    return failures ? 1 : 0;
}

// Keep the installed TASK -> TickRoute -> TickGateBody and ACTIVE's actual S5 thunk.
// Only the private tick's unrelated simulation is replaced by a controlled stage call.
static const char* capacityJoinMode;
static HANDLE capacityJoinEntered;
static U (__fastcall* capacityJoinStage)(void*,void*);
static U capacityJoinOwner,capacityJoinContacts;
static uint8_t capacityJoinRecords[2][0x140];
static void __fastcall CapacityJoinContact(void* receiver,void*,void* argument) {
    if(receiver!=capacityJoinRecords[1] || argument!=capacityJoinRecords[0] ||
       GetCurrentThreadId()!=capacityJoinOwner || capacityFrees!=1 || capacityDtorStaticFrees ||
       syncPendingTask->destroys || capacityDtorReturns) ExitProcess(1);
    if(syncPendingTask->waits==1 && !*At(0x14A418C)) ++capacityJoinContacts;
}
static VOID WINAPI CapacityJoinFatal(PEXCEPTION_RECORD record,PCONTEXT registers,DWORD flags) {
    // A later solver/layout failure must not count as an identity/serial rejection.
    if(failures || !record || record->ExceptionCode!=KNTWR_CAPACITY_FATAL_EXCEPTION ||
       record->NumberParameters!=5 || record->ExceptionInformation[0]!=0xCA110001u) ExitProcess(1);
    RaiseFailFastException(record,registers,flags);
}
static void __fastcall CapacityWrongOwner(void*,void*,U,U) {
    capacityJoinStage(armyManager,nullptr);
    ExitProcess(1);
}
static U __fastcall CapacityJoinedTick(void* current,void*,U out,U) {
    if(current!=model || !*At(0x14A418C)) ExitProcess(1);
    capacityJoinOwner=GetCurrentThreadId();
    if(strcmp(capacityJoinMode,"cold")) {
        if(capacityJoinStage(armyManager,nullptr)!=0 || armyManager[0x268]) ExitProcess(1);
        for(auto& record:capacityJoinRecords) record[0x40]=0;
        armyManager[0x268]=1;
    }
    SetEvent(capacityJoinEntered);
    if(WaitForSingleObject(syncPendingTask->waiting,5000)!=WAIT_OBJECT_0 ||
       *At(0x14A418C) || syncPendingTask->waits!=1) ExitProcess(1);
    uint8_t foreign[sizeof(armyManager)];
    void* manager=armyManager;
    if(!strcmp(capacityJoinMode,"manager")) {
        memcpy(foreign,armyManager,sizeof(foreign));
        manager=foreign;
    }
    if(!strcmp(capacityJoinMode,"model")) Put(model,0,0);
    if(!strcmp(capacityJoinMode,"serial")) Put(armyManager,0x1F0,262177);
    if(capacityJoinStage(manager,nullptr)!=0 || armyManager[0x268] || capacityJoinContacts!=1)
        ExitProcess(1);
    Put(model,0xA4,0); Put(model,0xCC,0); // remove the static grid and bitmap alias before native frees
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static int CapacityJoinFixture(const char* mode,kntwr_site_callee_fn site,kntwr_stop_fn stop,
                               volatile kntwr_status* state) {
    capacityJoinMode=mode+16;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    const U tick=base+SystemCloneOffset(KNTWR_CLONE_TICK);
    const auto installedGate=reinterpret_cast<decltype(capacityJoinStage)>(site(5));
    capacityJoinStage=reinterpret_cast<decltype(capacityJoinStage)>(
        ResidentBinding(base,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+5));
    const U avoid=*reinterpret_cast<U*>(model+0xCC);
    U* raise=ModuleImport(runtimeModule,"RaiseFailFastException");
    if(failures || !capacityJoinStage || !raise || !CapacityPrepareDestruction(false) ||
       !Replace(raise,A(reinterpret_cast<void*>(&CapacityJoinFatal))) ||
       !RedirectImage(0x12A7A1B,reinterpret_cast<void*>(&SyncPendingDestroy))) return 1;
    Put(model,0xA4,A(locoGrid)); Put(model,0xCC,avoid);
    // Two real grid insertions, one overlapping pair with distinct full-width serials.
    U vtable[18]={},registry[2]={},work[2]={},nodes[2][4][7]={};
    vtable[17]=A(reinterpret_cast<void*>(&CapacityJoinContact));
    for(U i=0;i<2;++i) {
        auto* record=capacityJoinRecords[i];
        const U serial=i ? 65537u : 1u;
        registry[i]=A(record);
        Put(record,0,A(vtable)); Put(record,0x28,A(root)); Put(record,0x2C,serial);
        Put(record,0x30,1); Put(record,0x38,1); Put(record,0x3C,UINT32_MAX); Put(record,0x44,1);
        const float fields[]={i ? 0.75f : 0.f,0.f,i ? 0.25f : 0.f,3.f,1.f};
        memcpy(record+0x48,fields,sizeof(fields));
        Put(record,0x68,0x3F800000); Put(record,0x6C,0x3F800000);
        Put(record,0xA8,A(nodes[i])); Put(record,0xB0,4);
        for(auto& node:nodes[i]) {
            node[0]=8; node[1]=serial; node[2]=A(record+0x30); node[3]=A(record);
        }
        reinterpret_cast<void(__fastcall*)(void*)>(At(0x7EFA80))(record);
    }
    Put(armyManager,0x1F0,127713); Put(armyManager,0x24C,2); Put(armyManager,0x250,A(registry));
    Put(armyManager,0x25C,2); Put(armyManager,0x260,2); Put(armyManager,0x264,A(work));
    armyManager[0x268]=1;
    uint8_t stock[5],jump[5]={0xE9};
    const U relative=A(reinterpret_cast<void*>(&CapacityJoinedTick))-tick-5;
    memcpy(jump+1,&relative,4); memcpy(stock,reinterpret_cast<void*>(tick),5);
    if(!SystemPatchRaw(reinterpret_cast<void*>(tick),jump,5)) return 1;
    SyncPendingTask task{};
    syncPendingTask=&task; task.currentModel=model;
    task.waitVtable[1]=A(reinterpret_cast<void*>(!strcmp(capacityJoinMode,"owner") ?
        &CapacityWrongOwner : &SyncPendingWait));
    task.scheduler=A(task.waitVtable); task.parentStorage[0]=A(&task.scheduler); task.parentStorage[7]=2;
    Put(root,0x282A0,SyncParent(task)); root[0x2829C]=1;
    capacityJoinEntered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    task.waiting=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    task.release=CreateEventW(nullptr,TRUE,TRUE,nullptr);
    if(!capacityJoinEntered || !task.waiting || !task.release) return 1;
    task.worker=CreateThread(nullptr,0,&SyncPendingWorker,&task,0,nullptr);
    if(!task.worker || WaitForSingleObject(capacityJoinEntered,5000)!=WAIT_OBJECT_0) ExitProcess(1);
    *At(0x14A418C)=0;
    CapacityDestructionThread(nullptr);
    if(WaitForSingleObject(task.worker,0)!=WAIT_OBJECT_0) ExitProcess(1);
    Check(!task.errors && task.waits==1 && task.destroys==1 && !*reinterpret_cast<U*>(root+0x282A0) &&
          capacityJoinContacts==1 && capacityNativeCalls==1 && !capacityDtorErrors &&
          capacityDtorReturns==1 && capacityDtorStaticFrees==3 && capacityFrees==2,
          "admitted S5 commits one high-serial contact inside the native pending join before destruction");
    CloseHandle(task.worker); CloseHandle(task.waiting); CloseHandle(task.release); CloseHandle(capacityJoinEntered);
    syncPendingTask=nullptr;
    if(!SystemPatchRaw(reinterpret_cast<void*>(tick),stock,5)) return 1;
    kntwr_status snapshot{};
    Check(WaitFor(state,snapshot,[](const kntwr_status& s){
        return s.phase==KNTWR_WAITING_BATTLE && !s.active_mask && !s.model && !s.error;
    }),"joined outer return retires the admitted tick generation");
    if(!strcmp(capacityJoinMode,"retired")) {
        installedGate(armyManager,nullptr); // the live site has already reverted to its stock target
        return 1;
    }
    Check(stop(nullptr)==0,"joined capacity generation restores cleanly");
    return failures ? 1 : 0;
}
using NeighborRetain=U* (__cdecl*)(U,U*,U);
static NeighborRetain NeighborBinding(U base,U clone) {
    return reinterpret_cast<NeighborRetain>(ResidentBinding(base,clone,KNTWR_BIND_NEIGHBOR_RETAIN));
}
constexpr U kNeighborLateSlot=0x132E740;
static U neighborFault;
static bool neighborPublished;
static BOOL WINAPI NeighborProtect(void* address,SIZE_T size,DWORD protection,DWORD* old) {
    const BOOL ok=VirtualProtect(address,size,protection,old);
    if(ok && neighborFault && address==At(neighborFault)) {
        if(neighborFault==kNeighborLateSlot && size==4 && protection==PAGE_READWRITE) {
            neighborPublished=NeighborEntries(NeighborBase());
            *static_cast<U*>(address)=A(reinterpret_cast<void*>(&ForeignWorker));
            neighborFault=0;
        } else if(size==8 && protection==PAGE_EXECUTE_READWRITE) {
            // Peers are frozen. Change the last root AFTER preflight but BEFORE
            // CMPXCHG8B, forcing the real transaction to unwind earlier stores.
            static_cast<uint8_t*>(address)[7]^=1;
            neighborFault=0;
        }
    }
    return ok;
}
static int NeighborFixture(const char* mode,kntwr_start_fn start,kntwr_stop_fn stop,
                           volatile kntwr_status* state,kntwr_config config) {
    neighborCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    if(!neighborCallee) return 1;
    for(auto& pin:neighborPins) memcpy(pin.stock,At(pin.va),pin.span);
    if(!strcmp(mode,"--neighbor-live")) {
        if(CapacityLifecycleFixture("--capacity-large-prefix-stop",start,stop,state,config)) return 1;
        Check(NeighborBase() && NeighborEntries(NeighborBase()),"live large world retains all neighbor guards even below the serial threshold");
        return failures ? 1 : 0;
    }
    *At(0x14A418C)=0; // exercise pre-world installation and teardown independently of active-world refusal
    config={KNTWR_ABI,sizeof(config),KNTWR_AI_ASYNC,0,A(image),10,0,0,0};
    // Each scenario is a separate child. Do not reserve another full receipt
    // on the live child's stack while it runs the nested capacity fixture.
    static kntwr_status snapshot{};
    const auto begin=[&] {
        return start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s) {
            return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED;
        });
    };
    const bool clean=!strcmp(mode,"--neighbor-clean"), cas=!strcmp(mode,"--neighbor-cas"),
               late=!strcmp(mode,"--neighbor-late"), foreign=!strcmp(mode,"--neighbor-foreign");
    if(!clean && !cas && !late && !foreign && strcmp(mode,"--neighbor-retained")) return 2;
    if(clean) {
        Check(begin() && snapshot.phase==KNTWR_WAITING_BATTLE && *At(0x1320E60)!=A(At(0x5472C0)) &&
              NeighborEntries(0),"ordinary guard installation leaves every high-only neighbor span stock");
        Check(stop(nullptr)==0 && NeighborEntries(0),"ordinary stop leaves neighbor entries unchanged");
        if(failures) return 1;
    }
    config.gameplay_flags=KNTWR_LARGE_BATTLE;
    Check(BootstrapLargeRender()==0,"bootstrap the large renderer before neighbor installation");
    if(failures) return 1;
    auto& last=neighborPins[kNeighborPinCount-1];
    if(cas || late) {
        U* cell=ModuleImport(runtimeModule,"VirtualProtect");
        const U fault=late ? kNeighborLateSlot : last.va;
        neighborFault=fault;
        if(!cell || !Replace(cell,A(reinterpret_cast<void*>(&NeighborProtect)))) return 1;
        Check(begin() && snapshot.phase==KNTWR_FAILED && snapshot.error==kSlotConflict &&
              snapshot.error_detail==A(At(fault)),"install refusal identifies the exact foreign word");
        Check(stop(nullptr)==0 && !neighborFault,"failed installation joins cleanly after the real write conflict");
        if(cas) {
            last.stock[7]^=1;
            Check(*At(0x51F150)==0x530CEC83 && *At(0x506C00)==0x5678EC83,
                  "an aborted entry transaction never enables issuance and rolls both entries back");
        } else {
            U target=0;
            Check(neighborPublished && *At(fault)==A(reinterpret_cast<void*>(&ForeignWorker)) && ReadOnly(At(fault)),
                  "all 38 jumps were live before the later provider conflict; its foreign slot survives");
            Check(*At(0x506C00)==0x5678EC83 && CloneBranch(A(At(0x51F150)),0,0xE9,target) &&
                  target==NeighborBase()+SystemCloneOffset(KNTWR_CLONE_AVOID_51F150),
                  "late startup failure retains the free route even with zero issued bitmaps");
        }
        Check(NeighborEntries(0) && *At(0x1320E60)==A(At(0x5472C0)) && ReadOnly(At(0x1320E60)),
              "rollback restores earlier guards and page protections without clobbering foreign bytes");
        return failures ? 1 : 0;
    }
    Check(begin() && snapshot.phase==KNTWR_WAITING_BATTLE,"large neighbor schema installs before the first world");
    const U base=NeighborBase();
    Check(base && NeighborEntries(base),"all 38 relocated entries jump to their exact clones with intact instruction tails and RX pages");
    if(failures) return 1;
    if(foreign) {
        last.stock[7]^=1;
        Check(CavalryPatchBytes(last.va+7,last.stock+7,1),"replace one owned jump-tail byte");
        Check(stop(nullptr)!=0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.error==kSlotConflict && snapshot.error_detail==A(At(last.va)) && NeighborEntries(base),
              "foreign-byte stop leaves the conflicting byte and the complete resident guard set intact");
    } else {
        const auto retain=NeighborBinding(base,KNTWR_CLONE_NEIGHBOR_585EC0);
        Check(retain && retain==NeighborBinding(base,KNTWR_CLONE_NEIGHBOR_5428A0) &&
              retain==NeighborBinding(base,KNTWR_CLONE_NEIGHBOR_563AB0) &&
              retain==NeighborBinding(base,KNTWR_CLONE_NEIGHBOR_513760) &&
              retain==NeighborBinding(base,KNTWR_CLONE_NEIGHBOR_51FC30),
              "writer, readers, constructor and destructor share the installed DLL owner binding");
        if(failures) return 1;
        static U owner[0x24C/4], source[KNTWR_NEIGHBOR_CAPACITY+1];
        for(U i=0;i<101;++i) source[i]=A(source+i);
        source[KNTWR_NEIGHBOR_CAPACITY]=101;
        U* list=retain(A(owner),source,1);
        Check(list && list!=source && list[KNTWR_NEIGHBOR_CAPACITY]==101 &&
              !memcmp(list,source,101*sizeof(U)) && owner[0x248/4]<=100,"publish 101 ordered pointers before any world has activated");
        if(clean) {
            retain(A(owner),nullptr,2);
            Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED &&
                  NeighborEntries(0),"last owner release permits clean restoration of every original span");
            return failures ? 1 : 0;
        }
        Check(stop(nullptr)!=0 && ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED &&
              snapshot.error==KNTWR_ERROR_CAPACITY && snapshot.error_detail==0xCA140001u &&
              NeighborEntries(base) && *At(0x1320E60)!=A(At(0x5472C0)),
              "a retained owner alone prevents stock reader restoration and provider withdrawal");
        if(!failures) Check(retain(A(owner),nullptr,0)==list && list[KNTWR_NEIGHBOR_CAPACITY]==101 &&
                            !memcmp(list,source,101*sizeof(U)),"failed stop preserves the same backing and all 101 entries");
    }
    Check(start(&config)!=0 && NeighborEntries(base),"a refused stop cannot be bypassed by restarting the generation");
    return failures ? 1 : 0;
}

// Run only the mapped per-entry loop head and its installed gate. The private
// image returns in place of the following MOV EDI,[EDI]; no renderer is needed.
static __declspec(naked) void __fastcall VisitRenderEntry(U,const U*) {
    __asm {
        push esi
        mov esi, edx
        sub esp, 24h
        mov dword ptr [esp+20h], 1
        call ecx
        add esp, 24h
        pop esi
        ret
    }
}
static int RenderDiagnosticsFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                    volatile kntwr_status* state,kntwr_config config) {
    constexpr U entry=0x1194700, draw=0x12000FE, single=21+3*16;
    static_assert(KNTWR_RENDER_DIAGNOSTIC_WORDS==213);
    const auto byte=[](U va) { return *reinterpret_cast<uint8_t*>(At(va)); };
    const uint8_t next=byte(entry+5), ret=0xC3, foreign=0xCC;
    *At(0x14A418C)=0; // menu: no world, tick, or GPU
    config.enabled_mask=KNTWR_AI_ASYNC;
    kntwr_status snapshot{};
    const U* w=snapshot.render_diagnostic_words;
    const auto begin=[&](U flags) {
        config.scheduling_flags=flags;
        return start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s) {
            return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED;
        });
    };
    const auto empty=[&](U first) {
        for(U i=first;i<KNTWR_RENDER_DIAGNOSTIC_WORDS;++i) if(w[i]) return false;
        return true;
    };
    Check(begin(0) && snapshot.phase==KNTWR_WAITING_BATTLE && empty(0) && byte(entry)==0x83 &&
          byte(draw)==0xFF && stop(nullptr)==0,"menu leaves diagnostics and render sites untouched by default");
    if(failures) return 1;
    Check(begin(KNTWR_RENDER_DIAGNOSTICS) && snapshot.phase==KNTWR_WAITING_BATTLE &&
          w[0]==1 && w[1]==1 && empty(2) && byte(entry)==0xE9 && byte(draw)==0xE9 &&
          next==0x8B && CavalryPatchBytes(entry+5,&ret,1),"menu publishes installed diagnostics before any world");
    if(failures) return 1;
    const U renderer=A(At(0x142D6EC));
    VisitRenderEntry(A(At(entry)),&renderer);
    Check(CavalryPatchBytes(entry+5,&next,1) && WaitFor(state,snapshot,[](const kntwr_status& s) {
        return s.render_diagnostic_words[single]==1;
    }) && w[1] && w[single+1]==1 && w[single+2]==1,"poll publishes one weighted single entry from the real gate");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && !w[1] && !w[2] && w[single+1]==1 &&
          byte(entry)==0x83 && byte(draw)==0xFF,"stop restores mapped sites and retains final counts");
    if(failures) return 1;
    Check(CavalryPatchBytes(draw,&foreign,1) && begin(KNTWR_RENDER_DIAGNOSTICS) &&
          snapshot.phase==KNTWR_FAILED && snapshot.error==kSlotConflict && snapshot.error_detail==draw &&
          w[0]==1 && !w[1] && w[2]==draw && empty(3) && byte(entry)==0x83 && byte(draw)==foreign,
          "refused restart publishes a fresh empty generation and leaves the foreign draw intact");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && w[2]==draw && empty(3),
          "joining failed monitor preserves the refusal, not the prior counters");
    return failures ? 1 : 0;
}

static int WeightedRenderFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                 volatile kntwr_status* state,kntwr_config config) {
    constexpr U factory=0x1167370, schedulerSlot=0x182EB24, variant=0x1251E67;
    uint8_t stock[8],owned[8];
    memcpy(stock,At(factory),8);
    *At(0x14A418C)=0;
    config.enabled_mask=KNTWR_AI_ASYNC;
    kntwr_status snapshot{};
    const auto begin=[&] {
        return start(&config)==0 && WaitFor(state,snapshot,[](const kntwr_status& s) {
            return s.phase==KNTWR_WAITING_BATTLE || s.phase==KNTWR_FAILED;
        }) && snapshot.phase==KNTWR_WAITING_BATTLE;
    };
    Check(begin() && !memcmp(At(factory),stock,8) && stop(nullptr)==0 && !memcmp(At(factory),stock,8),
          "ordinary monitoring never replaces the weighted factory");
    if(failures) return 1;
    config.gameplay_flags=KNTWR_LARGE_BATTLE;
    Check(start(&config)==KNTWR_ERROR_CAPACITY && !memcmp(At(factory),stock,8),
          "large monitoring cannot install a late factory in lieu of early bootstrap");
    U scheduler[0x6C/4]{},lists[3]{},owners[1]{};
    uint8_t flags[3]{};
    scheduler[0x28/4]=A(flags); scheduler[0x58/4]=A(lists);
    scheduler[0x40/4]=1; scheduler[0x48/4]=A(owners);
    *At(schedulerSlot)=A(scheduler);
    Check(BootstrapLargeRender()!=0 && !memcmp(At(factory),stock,8),
          "first bootstrap refuses an already published render scheduler");
    *At(schedulerSlot)=0;
    U* protection=ModuleImport(runtimeModule,"VirtualProtect");
    if(!protection) return 1;
    const U realProtection=*protection;
    neighborFault=factory;
    Check(Replace(protection,A(reinterpret_cast<void*>(&NeighborProtect))) &&
          BootstrapLargeRender()!=0 && !neighborFault && Replace(protection,realProtection),
          "factory CAS refuses an intervening owner");
    uint8_t foreign[8];
    memcpy(foreign,stock,8); foreign[7]^=1;
    Check(!memcmp(At(factory),foreign,8) && *reinterpret_cast<uint8_t*>(At(variant))==0x66,
          "foreign factory tail survives and the variant schema stays stock");
    const uint8_t bad=0xCC,original=0x66;
    MEMORY_BASIC_INFORMATION region{};
    Check(CavalryPatchBytes(factory,stock,8) && CavalryPatchBytes(variant,&bad,1) &&
          BootstrapLargeRender()!=0 && !memcmp(At(factory),stock,8) &&
          *reinterpret_cast<uint8_t*>(At(variant))==bad &&
          VirtualQuery(At(factory),&region,sizeof(region)) && region.Protect==PAGE_EXECUTE_READ &&
          CavalryPatchBytes(variant,&original,1),
          "later variant conflict rolls back only the owned factory and restores RX");
    if(failures) return 1;
    Check(RedirectImage(0x10D3140,reinterpret_cast<const void*>(&TestCapacityAllocate)) &&
          RedirectImage(0x126E016,reinterpret_cast<const void*>(&TestCapacityFree)) &&
          BootstrapLargeRender()==0,"bootstrap at the real factory with owned heap leaves");
    memcpy(owned,At(factory),8);
    Check(owned[0]==0xE9 && !memcmp(owned+5,stock+5,3) &&
          *reinterpret_cast<uint8_t*>(At(variant))==0x8B,"large render routes commit together");
    if(failures) return 1;
    *At(schedulerSlot)=A(scheduler);
    const LONG allocated=capacityAllocations,freed=capacityFrees;
    const U result=reinterpret_cast<U(__stdcall*)(U)>(At(0x1167430))(2);
    auto* list=reinterpret_cast<void*>(lists[2]);
    Check(list && result==A(list) && flags[2]==1 && !flags[0] && !flags[1] && !lists[0] && !lists[1] &&
          scheduler[0x44/4]==1 && owners[0]==A(list),
          "native singleton wrapper registers the new list through the real ownership append before Start");
    if(failures) return 1;
    const auto methods=*reinterpret_cast<const U* const*>(list);
    Check(InRuntime(A(methods)) && InRuntime(methods[0]) && InRuntime(methods[2]) &&
          BootstrapLargeRender()==0 && begin(),"same bootstrap and first Start retain the published custom list");
    if(failures) return 1;
    const auto add=reinterpret_cast<void(__thiscall*)(void*,U,U,U)>(methods[2]);
    const auto next=reinterpret_cast<bool(__thiscall*)(void*)>(methods[3]);
    const auto packet=reinterpret_cast<U(__thiscall*)(void*)>(methods[4]);
    const auto first=reinterpret_cast<const U*(__thiscall*)(void*)>(methods[5]);
    const auto end=reinterpret_cast<const U*(__thiscall*)(void*)>(methods[6]);
    const auto mask=reinterpret_cast<U(__thiscall*)(void*)>(methods[7]);
    add(list,0x1234,0x5678,7);
    Check(stop(nullptr)==0 && !memcmp(At(factory),owned,8),"monitor Stop leaves the render owner and factory resident");
    config.gameplay_flags=0;
    Check(start(&config)!=0,"ordinary restart cannot reinterpret resident large-mode lists");
    config.gameplay_flags=KNTWR_LARGE_BATTLE;
    memcpy(foreign,owned,8); foreign[7]^=1;
    Check(CavalryPatchBytes(factory,foreign,8) && BootstrapLargeRender()!=0 && start(&config)!=0 &&
          !memcmp(At(factory),foreign,8) && CavalryPatchBytes(factory,owned,8),
          "neither bootstrap nor restart overwrites a displaced resident factory");
    if(failures) return 1;
    add(list,0x1234,0x789A,0);
    Check(next(list) && packet(list)==0x1234 && mask(list)==7 && end(list)==first(list)+2 &&
          first(list)[0]==0x5678 && first(list)[1]==0x789A,
          "stopped monitor leaves the original group usable by renderer submissions and iteration");
    if(failures) return 1;
    const U* retained=first(list);
    Check(begin() && first(list)==retained && retained[1]==0x789A && stop(nullptr)==0,
          "same-mode restart preserves the list cursor and item span");
    Check(FreeLibrary(runtimeModule) && InRuntime(A(methods)) && InRuntime(methods[0]),
          "the DLL remains pinned after releasing its explicit loader reference");
    if(failures) return 1;
    reinterpret_cast<void(__thiscall*)(void*)>(methods[1])(list);
    Check(!next(list),"the resident reset and iterator survive monitor teardown");
    reinterpret_cast<U(__thiscall*)(void*,U)>(methods[0])(list,1);
    *At(schedulerSlot)=0;
    Check(capacityAllocations>allocated && capacityAllocations-allocated==capacityFrees-freed,
          "native scalar deletion releases the list and all its backing on the original heap");
    return failures ? 1 : 0;
}

static int BattleCleanupFatalChild(const char* imagePath,const char* dllPath) {
    SECURITY_ATTRIBUTES attributes{sizeof(attributes),nullptr,TRUE};
    HANDLE proof=CreateEventW(&attributes,TRUE,FALSE,nullptr);
    Check(proof!=nullptr,"allocate inherited observation of actual pre-fatal state");
    if(!proof) return 1;
    char mode[80]{};
    snprintf(mode,sizeof(mode),"--battle-owned-cleanup-fatal=%08X",A(proof));
    const bool passed=RunChild(imagePath,dllPath,mode,0,proof);
    CloseHandle(proof);
    Check(passed,"actual post-pair cleanup refusal publishes live FAILED state and genuinely terminates");
    return failures?1:0;
}

static U (__fastcall* locoTickStage)(void*);
static U __fastcall LocoTick(void* current,void*,U out,U) {
    if(current!=model) ExitProcess(1);
    locoTickStage(armyManager);
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static DWORD WINAPI LocoDuringVisual(void*) {
    uint8_t output[3]{};
    const bool ready=WaitForSingleObject(arenaOverlap,10000)==WAIT_OBJECT_0;
    const U result=ready ? SyncTaskCall(model,output) : 1;
    Sleep(120); // Hold the visual owner in its started chunk after all helper work is drained.
    SetEvent(arenaTickDone);
    return result;
}
static int LocoTickFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    root[0x2829C]=1;
    Put(armyManager,8,A(model));
    uint8_t soft[sizeof locoGrid],terrain[sizeof locoGrid],record[0x700]={};
    U cells[1024]={},heights[1024][2]={},nodes[4][7]={},receiver=A(record);
    memcpy(terrain,locoGrid,sizeof terrain);
    const float scale[]={64.f,4.f};
    memcpy(terrain+0x1C,scale,sizeof scale);
    Put(terrain,0,A(heights)); Put(model,0x9C,A(terrain));
    memcpy(soft,locoGrid,sizeof soft);
    Put(soft,0,A(cells)); Put(model,0xA4,A(soft));
    const float bounds[]={-64.f,-64.f,64.f,64.f,-64.f,-64.f,64.f,64.f};
    memcpy(model+0x74,bounds,sizeof bounds);
    Put(record,0,A(At(0x1333714))); Put(record,0x28,A(root)); Put(record,0x2C,1);
    Put(record,0x30,1); Put(record,0x34,0x407); record[0xA1]=record[0xA3]=1;
    Put(record,0x628,1); Put(record,0x62C,3);
    Put(record,0xA8,A(nodes)); Put(record,0xB0,4);
    for(auto& node:nodes) { node[0]=8; node[1]=1; node[2]=A(record+0x30); node[3]=receiver; }
    const float fields[]={22.f,0.f,26.f,0.f,.125f};
    memcpy(record+0x48,fields,sizeof fields);
    reinterpret_cast<void(__fastcall*)(void*)>(At(0x7EFA80))(record);
    Check(cells[725]==A(nodes),"parked mover starts in the real native grid");
    // A corrected pose with zero displacement still requires the active grid pair.
    const float x=26.f;
    memcpy(record+0x48,&x,4);
    Put(armyManager,0x24C,1); Put(armyManager,0x250,A(&receiver));
    Put(armyManager,0x25C,1); Put(armyManager,0x260,1); Put(armyManager,0x264,A(&receiver));
    config.main_thread_id=GetCurrentThreadId(); config.workers=2;
    config.enabled_mask=KNTWR_LOCO;
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET|
                      KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_INCREMENTAL|KNTWR_LOCO_CW_WORKERS|KNTWR_LOCO_GRID_FUSION|KNTWR_LOCO_REPEAT;
    config.gameplay_flags|=KNTWR_POOL_STALL_PROBE;
    U* visual=PrepareVisualArena();
    config.enabled_mask|=KNTWR_VISUAL;
    if(!site || start(&config) || !WaitActive(state,config.enabled_mask)) return 1;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    locoTickStage=reinterpret_cast<decltype(locoTickStage)>(ResidentBinding(base,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+13));
    if(!locoTickStage || !InRuntime(site(13))) return 1;
    BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_TICK),A(reinterpret_cast<void*>(&LocoTick)));
    uint8_t output[3]{};
    // Hold the actual shared team in the visual entry while the installed
    // tick runs on another thread. No optional pool census is enabled.
    arenaTickDone=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    DWORD caller=0, result=1;
    HANDLE tick=CreateThread(nullptr,0,LocoDuringVisual,nullptr,0,&caller);
    if(!visual || !tick || !arenaTickDone) return 1;
    reinterpret_cast<void (__fastcall*)(void*,void*,U)>(*visual)(arenaSelf,nullptr,0);
    Check(WaitForSingleObject(tick,10000)==WAIT_OBJECT_0 && GetExitCodeThread(tick,&result) && !result &&
          arenaCalls==kArenaItems && !arenaProblems,"installed visual holder and movement both complete");
    CloseHandle(tick); CloseHandle(arenaTickDone); arenaTickDone=nullptr;
    // Invert the hold: the caller has drained and waits on a helper's token.
    arenaContext[0x16c]=0;
    ResetEvent(arenaOverlap);
    arenaArrivals=0;
    for(auto& arrived:arenaArrived) arrived=0;
    InterlockedExchange(&arenaHoldHelper,1);
    reinterpret_cast<void (__fastcall*)(void*,void*,U)>(*visual)(arenaSelf,nullptr,0);
    Check(!arenaHoldHelper && arenaCalls==2*kArenaItems && !arenaProblems,"second visual dispatch drains its held helper");
    for(U n=1;n<4;++n) {
        if(n==3) { const float step=.25f; memcpy(record+0xD4,&step,sizeof step); }
        Check(SyncTaskCall(model,output)==0,"installed quiet movement tick runs");
    }
    Check(stop(nullptr)==0,"installed quiet movement drains");
    ReleaseVisualArena();
    const volatile U* tail=state->pool_tail_words;
    bool observedVisual=false;
    for(U i=0;i<tail[0];++i) {
        const volatile U* d=tail+1+i*KNTWR_POOL_TAIL_STRIDE;
        if(!memcmp(const_cast<const U*>(d+2),"visual",6)) observedVisual=true;
        Check(d[8]<=d[9] && d[9]<=d[0] && d[17]<=d[18] && d[18]<=d[0] && d[9]<=d[18] && !d[22],
              "uncensused pool retains the last finishing lane and no stale chunk");
    }
    Check(observedVisual && tail[0]<=KNTWR_POOL_TAIL_ROWS,"retained dispatches include the occupied visual holder");
    const volatile U* probe=state->pool_stall_words;
    bool stalledVisual=false,waitingVisual=false;
    for(U i=0;i<probe[0];++i) {
        const volatile U* d=probe+2+i*KNTWR_POOL_STALL_STRIDE;
        if(memcmp(const_cast<const U*>(d+2),"visual",6)) continue;
        const volatile U* j=state->pool_join_words+21*i;
        stalledVisual|=d[4]==GetCurrentThreadId() && d[5]!=d[4] && d[8]>=2 && d[9]>=d[7]+5000 &&
                       d[10]==5 && d[24] && d[25] && !d[33] && !d[34] && j[0]==d[6]+1;
        waitingVisual|=d[4]==GetCurrentThreadId() && d[5]!=d[4] && d[8]>=2 && d[10]==5 &&
                       j[0]==static_cast<U>(-2) && j[1]==1 && d[6]==~0u && !j[3];
    }
    Check(stalledVisual && !probe[1],"monitor samples the blocked visual owner and its instruction");
    Check(waitingVisual,"monitor distinguishes a barrier wait with a still outstanding helper");
    const volatile U* busy=state->pool_busy_words;
    Check(busy[0] && busy[4]==busy[0] && !busy[6] && busy[7] && busy[14]==GetCurrentThreadId() &&
          busy[15]==caller && busy[16]==1 && busy[18]==1 &&
          !memcmp(const_cast<const U*>(busy+9),"locoown",7) && !memcmp(const_cast<const U*>(busy+12),"visual",6),
          "uncensused shared dispatcher identifies the visual holder and refused tick kernel");
    Check(state->loco_worst_words[0]==state->loco_stall_words[9] && state->loco_worst_words[8]==1 &&
          state->loco_worst_words[19] && state->loco_worst_words[3*72] && !state->loco_worst_words[4*72],
          "ranked installed movement retains owner kernel cycles and exactly four stages");
    Check(!cells[725] && cells[726]==A(nodes) && nodes[0][6]==A(cells+726),"tile relink moves the actual cell head");
    Check(state->loco_tail_words[5]==4 && !state->loco_tail_words[6] && state->loco_tail_words[7]==1,
          "installed quiet head batch finds a same-count move and skips three unchanged pairs");
    Check(state->loco_stall_words[3]==4 && state->loco_stall_words[10]==state->loco_tail_words[8] &&
          state->loco_stall_words[15] && state->loco_stall_words[19]==state->loco_stall_words[15] &&
          state->loco_stall_words[16]==1 && state->loco_stall_words[21]==1 && state->loco_stall_words[27],
          "quiet peak records the one owner chunk, stage wall and process fault sample");
    const auto& clock = state->loco_clock_words;
    Check(clock[0]==4 && !clock[1] && clock[2]>=4 && clock[22]==state->loco_stall_words[9] &&
          clock[23]==state->loco_stall_words[10] && (clock[24] || clock[25]) && clock[26]==state->loco_stall_words[15] &&
          clock[7]+clock[8]+clock[9]+clock[10]+clock[11]==4 && clock[222]==4 && clock[243],
          "installed quiet mover samples every owner stage and actual kernel and CSR dispatches");
    Check(state->loco_store_words[0]==4 && state->loco_tick_pass_words[12]==1 && state->loco_tick_pass_words[18]==4 &&
          state->loco_tick_pass_words[6]==0,"parked MOVE stored and relinked without a stock fallback");
    Check(state->loco_repeat_words[0] && state->loco_repeat_words[0]+state->loco_repeat_words[1]==4,
          "quiet installed mover reuses the stationary result after a cold run");
    Check(state->loco_repeat_words[8] && state->loco_repeat_words[10] && state->loco_repeat_words[12],
          "quiet installed moving kernel stores its result and contributes to incremental publication");
    const auto& steady=state->loco_steady_words;
    Check(steady[0] && steady[0]==steady[1] && steady[2] && !steady[3] && steady[4]==3 && steady[5]==1,
          "installed quiet mover keeps the live policy and reuses three exact unique worklists");
    Check(state->loco_grid_reason_words[0]==3 && !state->loco_repeat_words[13],
          "ordinary World records are not treated as child relocations");
    Check(state->loco_fusion_words[0]==4 && !state->loco_fusion_words[1] && !state->loco_store_words[4],
          "quiet installed kernel stores its mover without a second dispatch");

    // A second installed run uses shipping defaults and two different orders.
    config.gameplay_flags&=~KNTWR_POOL_STALL_PROBE;
    uint8_t second[sizeof record];
    U otherNodes[4][7]={};
    memcpy(second,record,sizeof record);
    Put(second,0x2C,2); Put(second,0xA8,A(otherNodes)); Put(second,0xAC,0);
    second[0xEC]=1;
    memcpy(second+0x48,fields,sizeof fields);
    for(auto& node:otherNodes) { node[0]=8; node[1]=2; node[2]=A(second+0x30); node[3]=A(second); }
    reinterpret_cast<void(__fastcall*)(void*)>(At(0x7EFA80))(second);
    U registry[]={receiver,A(second)},movement[]={A(second),receiver};
    Put(armyManager,0x24C,2); Put(armyManager,0x250,A(registry));
    Put(armyManager,0x25C,2); Put(armyManager,0x260,2); Put(armyManager,0x264,A(movement));
    config.enabled_mask=KNTWR_LOCO;
    config.loco_flags&=~(KNTWR_LOCO_GRID_FUSION|KNTWR_LOCO_REPEAT);
    if(start(&config) || !WaitActive(state,config.enabled_mask)) return 1;
    const U mapBase=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    locoTickStage=reinterpret_cast<decltype(locoTickStage)>(ResidentBinding(mapBase,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+13));
    if(!locoTickStage || !InRuntime(site(13))) return 1;
    BitmapJump(mapBase+SystemCloneOffset(KNTWR_CLONE_TICK),A(reinterpret_cast<void*>(&LocoTick)));
    for(U n=0;n<3;++n) Check(SyncTaskCall(model,output)==0,"installed reversed movement tick runs");
    movement[0]=receiver; movement[1]=A(second);
    // x=24 spans two cells inside the old cell's tile; the old count was one.
    const float boundary=23.75f, step=.25f;
    memcpy(second+0xD4,&step,sizeof step);
    memcpy(second+0x48,&boundary,sizeof boundary);
    Check(SyncTaskCall(model,output)==0,"installed aligned movement tick runs");
    Check(stop(nullptr)==0,"installed mapped movement drains");
    const auto& ground=state->loco_ground_words;
    Check(ground[0]==1 && ground[1]==3 && ground[2]==4 && ground[3]==1,
          "installed grounded World takes three stationary steps, moves and reuses its exact footprint");
    for(U word:state->pool_busy_words) Check(!word,"pool refusal history resets on restart");
    Check(state->pool_tail_words[0] && state->loco_motion_words[0]==3 && state->loco_motion_words[1]==1,
          "installed default mover packs the three warm stages after the cold publication");
    Check(!state->pool_stall_words[0] && state->loco_stream_words[0]==3 && state->loco_stream_words[1]==1,
          "the default stream runs without the diagnostic and the previous probe is cleared");
    for(U i=0;i<state->pool_tail_words[0];++i)
        Check(memcmp(const_cast<const U*>(state->pool_tail_words+3+i*KNTWR_POOL_TAIL_STRIDE),"visual",6)!=0,
              "dispatch tail retains only the new team's work after restart");
    Check(state->loco_grid_map_words[0]==3 && state->loco_tail_words[0]==1 && state->loco_grid_map_words[1]==1 && !state->loco_repeat_words[0],
          "quiet installed grid hashes once then reuses reverse and direct ordinals");
    Check(state->loco_stall_words[0] && !state->loco_stall_words[2] && cells[725] && cells[726] && nodes[0][6]==A(cells+726),
          "installed count-changing tile batch relinks both cells without crossing tiles");
    return failures ? 1 : 0;
}

// Configuration-only selector stays before the owned-image import fixture and never activates a native scene.
static int LocoSpatialConfigFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                    volatile kntwr_status* state,kntwr_config config) {
    const U owned=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES;
    const U census=KNTWR_LOCO_SPATIAL_CENSUS;
    config.enabled_mask=KNTWR_LOCO; config.workers=2; config.main_thread_id=GetCurrentThreadId();
    config.loco_flags=census;
    Check(start(&config)==1,"spatial census without owned services is refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|census;
    Check(start(&config)==1,"spatial census does not bypass owned-service requirement");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_OWNED_SERVICES|census;
    Check(start(&config)==1,"spatial census does not bypass parallel requirement");
    config.loco_flags=KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|census;
    Check(start(&config)==1,"spatial census does not bypass clone requirement");
    config.enabled_mask=KNTWR_BATCH64; config.loco_flags=owned|census;
    Check(start(&config)==1,"spatial census without loco is refused");
    config.enabled_mask=KNTWR_LOCO;
    for(U flag:{KNTWR_LOCO_NO_TILE_RELINKS,KNTWR_LOCO_NO_PARKED_WORKERS,KNTWR_LOCO_NO_FUSED_STORES,KNTWR_LOCO_REPEAT,
                KNTWR_LOCO_NO_NARROW_STORES,KNTWR_LOCO_GRID_FUSION,KNTWR_LOCO_NO_ORDINAL_MAP,KNTWR_LOCO_NO_BATCH_HEADS,
                KNTWR_LOCO_NO_BATCH_TILES,KNTWR_LOCO_NO_STALL_SAMPLING,
                KNTWR_LOCO_NO_EMPTY_GEOMETRY,KNTWR_LOCO_NO_COMPACT_WALK,KNTWR_LOCO_NO_GROUND_STEP,KNTWR_LOCO_NO_STEADY_MOVE,KNTWR_LOCO_NO_STREAM_MOVE}) {
        config.loco_flags=flag;
        Check(start(&config)==1,"tile and parked controls require owned services");
    }
    config.loco_flags=KNTWR_LOCO_NO_WORKER_STORES;
    Check(start(&config)==1,"tick-thread stores require owned services");
    config.loco_flags=KNTWR_LOCO_SINGLE_PASS;
    Check(start(&config)==1,"single-pass replay requires owned services");
    config.loco_flags=KNTWR_LOCO_REPLAY_PHASES;
    Check(start(&config)==1,"replay timings require owned services");
    config.loco_flags=owned|KNTWR_LOCO_REPLAY_PHASES; config.scheduling_flags=KNTWR_BATTLE_DOD;
    Check(start(&config)==1,"battle-dod has no owned replay to time");
    config.loco_flags=owned|census; config.scheduling_flags=KNTWR_BATTLE_DOD;
    Check(start(&config)==1,"spatial census with battle-dod is refused without an owned replay seam");
    config.loco_flags=owned;
    Check(start(&config)==2,"owned battle-dod without spatial census reaches the existing foreign-image identity refusal");
    config.scheduling_flags=0;
    const U shipping=owned|KNTWR_LOCO_QUIET|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_INCREMENTAL|KNTWR_LOCO_CW_WORKERS;
    Check(shipping==0x113Bu && (shipping|census)==0x313Bu,"explicit census adds only bit 0x2000 to the shipping loco bundle");
    const U accepted[]={owned,owned|census,owned|KNTWR_LOCO_QUIET|census,shipping,shipping|census,
                        shipping|KNTWR_LOCO_REPLAY_PHASES,shipping|census|KNTWR_LOCO_REPLAY_PHASES,
                        shipping|KNTWR_LOCO_NO_TILE_RELINKS,shipping|KNTWR_LOCO_NO_PARKED_WORKERS,
                        shipping|KNTWR_LOCO_NO_FUSED_STORES,shipping|KNTWR_LOCO_REPEAT,
                        shipping|KNTWR_LOCO_NO_NARROW_STORES,shipping|KNTWR_LOCO_GRID_FUSION,shipping|KNTWR_LOCO_NO_ORDINAL_MAP,shipping|KNTWR_LOCO_NO_BATCH_HEADS,
                        shipping|KNTWR_LOCO_NO_BATCH_TILES,shipping|KNTWR_LOCO_NO_STALL_SAMPLING,
                        shipping|KNTWR_LOCO_NO_EMPTY_GEOMETRY,shipping|KNTWR_LOCO_NO_COMPACT_WALK,shipping|KNTWR_LOCO_NO_GROUND_STEP,
                        shipping|KNTWR_LOCO_SINGLE_PASS|KNTWR_LOCO_REPLAY_PHASES,shipping|KNTWR_LOCO_NO_WORKER_STORES};
    for(U flags:accepted) {
        config.loco_flags=flags;
        const kntwr_config original=config;
        Check(start(&config)==2,"valid spatial census/off configuration reaches unchanged foreign-image identity refusal");
        Check(!memcmp(&config,&original,sizeof(config)),"runtime validation leaves configuration bytes unchanged");
    }
    kntwr_status snapshot={};
    bool cleared=ReadState(state,snapshot);
    for(U word:snapshot.loco_spatial_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_replay_phase_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_store_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_tick_pass_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_fusion_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_repeat_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_grid_reason_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_grid_map_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_tail_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_stall_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_clock_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_worst_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_steady_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_ground_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_motion_words) cleared=cleared && word==0;
    for(U word:snapshot.loco_stream_words) cleared=cleared && word==0;
    Check(cleared && snapshot.abi==KNTWR_ABI && snapshot.size==sizeof(snapshot),
          "configuration refusal leaves the exact-sized spatial status tail disabled and zero");
    Check(stop(nullptr)==0,"spatial configuration-only fixture stops without activation");
    printf("native host lifecycle (spatial configuration): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

// Config/schema only: return before native-image fixtures, constructors or scene activation.
static int FormationRankConfigFixture(kntwr_start_fn start,kntwr_stop_fn stop,
                                      volatile kntwr_status* state,kntwr_config config) {
    const U rankFlags[]={KNTWR_EXPERIMENTAL_FORMATION_RANK,KNTWR_EXPERIMENTAL_FORMATION_RANK_LIMITED};
    Check(stop(nullptr)==0,"rank config stop before start");
    for(U rank:rankFlags) for(U census:{0u,KNTWR_FORMATION_RANK_ADMISSION_CENSUS}) {
        config.army_solver_flags=rank|census; config.enabled_mask=KNTWR_PROFILE;
        config.main_thread_id=GetCurrentThreadId();
        const kntwr_config valid=config;
        Check(start(&config)==2,"standalone rank config reaches existing foreign-main-image refusal, not BadConfig");
        Check(!memcmp(&config,&valid,sizeof(config)),"rank validation does not mutate caller config");
        config.enabled_mask=KNTWR_BATCH64;
        Check(start(&config)==1,"rank requires manager-routed tick");
        config=valid; config.main_thread_id=0;
        Check(start(&config)==1,"rank requires main thread identity");
        for(U flags:{KNTWR_ARMY_SOLVER_MEMO,KNTWR_ARMY_SOLVER_SHADOW}) {
            config=valid; config.va_watch_flags=flags;
            Check(start(&config)==1,"rank excludes memo and shadow");
        }
        config=valid; config.workers=1; config.army_solver_flags|=KNTWR_ARMY_SOLVER_WORKERS;
        Check(start(&config)==1,"rank excludes solver workers even with pool");
        for(U flags:{KNTWR_BATTLE_DOD,KNTWR_BATTLE_DOD|KNTWR_ARMY_PARALLEL}) {
            config=valid; config.scheduling_flags=flags;
            Check(start(&config)==1,"rank excludes battle-dod and army-parallel");
        }
        config=valid; config.enabled_mask|=KNTWR_FORMATION;
        Check(start(&config)==1,"rank excludes FORMATION authority");
        config=valid; config.army_solver_flags=KNTWR_FORMATION_RANK_FLAGS|census;
        Check(start(&config)==1,"rank policies are mutually exclusive with census off or on");
        config=valid; config.army_solver_flags|=0x10u;
        Check(start(&config)==1,"rank does not admit unknown solver flag");
        config=valid; config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS;
        Check(start(&config)==2,"rank beside read-only storm census reaches image refusal");
        Check(stop(nullptr)==0,"rank config stop after refusal");
        config=valid;
        Check(start(&config)==2,"rank config retry after stop preserves image checks");
        Check(stop(nullptr)==0,"rank config repeated stop");
    }
    for(U mode:{0u,KNTWR_ARMY_SOLVER_WORKERS}) {
        config.army_solver_flags=mode|KNTWR_FORMATION_RANK_ADMISSION_CENSUS;
        config.workers=1;
        Check(start(&config)==1,"census without rank is refused even with solver workers");
    }
    config.army_solver_flags=KNTWR_FORMATION_RANK_ADMISSION_CENSUS;
    for(U flags:{KNTWR_ARMY_SOLVER_MEMO,KNTWR_ARMY_SOLVER_SHADOW}) {
        config.va_watch_flags=flags;
        Check(start(&config)==1,"memo/shadow do not qualify as a rank policy for census");
    }
    config.va_watch_flags=0;
    config.army_solver_flags=0;
    Check(start(&config)==2,"control without either rank option retains image checks");
    Check(stop(nullptr)==0,"control config stop after refusal");
    U words[KNTWR_ARMY_SOLVER_WORDS]={};
    Check(kntwr_formation_rank_active_matches(words,0),"native control has no effective rank");
    Check(!kntwr_formation_rank_active_matches(words,KNTWR_FORMATION_RANK_ADMISSION_CENSUS),
          "census request without a policy is never ACTIVE evidence");
    words[KNTWR_RANK_CENSUS_BASE+KNTWR_RANK_CENSUS_EFFECTIVE]=1;
    Check(!kntwr_formation_rank_active_matches(words,0),"unrequested census cannot be effective in native control");
    words[KNTWR_RANK_CENSUS_BASE+KNTWR_RANK_CENSUS_EFFECTIVE]=0;
    for(U mode:{1u,2u,3u}) {
        words[1]=mode;
        Check(kntwr_formation_rank_active_matches(words,0),"non-rank solver control modes remain accepted");
    }
    memset(words,0,sizeof(words));
    for(U policy=1;policy<=2;++policy) {
        const U rank=rankFlags[policy-1],otherRank=rankFlags[2-policy];
        Check(!kntwr_formation_rank_active_matches(words,rank),"pre-Start row is not effective rank activation");
        words[0]=3; words[1]=policy==1 ? 4u : 5u; words[2]=1;
        U* row=words+KNTWR_FORMATION_RANK_BASE;
        row[KNTWR_RANK_VERSION]=1; row[KNTWR_RANK_POLICY_VERSION]=policy; row[KNTWR_RANK_EFFECTIVE]=1;
        Check(kntwr_formation_rank_active_matches(words,rank),"schema1 selected mode and independent policy match request");
        U* census=words+KNTWR_RANK_CENSUS_BASE;
        const U observed=rank|KNTWR_FORMATION_RANK_ADMISSION_CENSUS;
        Check(!kntwr_formation_rank_active_matches(words,observed),"requested census rejects a missing schema/effective row");
        census[KNTWR_RANK_CENSUS_SCHEMA]=KNTWR_RANK_CENSUS_VERSION;
        Check(kntwr_formation_rank_active_matches(words,rank),"versioned but disabled census preserves ordinary rank activation");
        Check(!kntwr_formation_rank_active_matches(words,observed),"requested census must be effective");
        census[KNTWR_RANK_CENSUS_EFFECTIVE]=1;
        Check(kntwr_formation_rank_active_matches(words,observed),"census schema/effective match both requested rank policies");
        Check(!kntwr_formation_rank_active_matches(words,rank),"unrequested effective census is rejected");
        Check(!kntwr_formation_rank_active_matches(words,0),"unrequested census and rank cannot become native control");
        for(U stale:{0u,2u}) {
            census[KNTWR_RANK_CENSUS_SCHEMA]=stale;
            Check(!kntwr_formation_rank_active_matches(words,observed),"missing or stale census schema is rejected");
            census[KNTWR_RANK_CENSUS_EFFECTIVE]=0;
            Check(kntwr_formation_rank_active_matches(words,rank)==(stale==0u),"OFF allows absent census schema but rejects a stale nonzero schema");
            census[KNTWR_RANK_CENSUS_EFFECTIVE]=1;
        }
        census[KNTWR_RANK_CENSUS_SCHEMA]=KNTWR_RANK_CENSUS_VERSION;
        census[KNTWR_RANK_CENSUS_EFFECTIVE]=2;
        Check(!kntwr_formation_rank_active_matches(words,observed),"nonboolean census effective word is rejected");
        census[KNTWR_RANK_CENSUS_EFFECTIVE]=0;
        Check(!kntwr_formation_rank_active_matches(words,otherRank),"other rank policy request is refused");
        Check(!kntwr_formation_rank_active_matches(words,KNTWR_FORMATION_RANK_FLAGS),"both requested rank policies are refused");
        Check(!kntwr_formation_rank_active_matches(words,0),"unrequested effective rank is refused");
        row[KNTWR_RANK_POLICY_VERSION]=3-policy;
        Check(!kntwr_formation_rank_active_matches(words,rank),"valid schema does not mask wrong policy version");
        row[KNTWR_RANK_POLICY_VERSION]=policy;
        row[KNTWR_RANK_VERSION]=2;
        Check(!kntwr_formation_rank_active_matches(words,rank),"policy2 still requires schema1, not schema2");
        row[KNTWR_RANK_VERSION]=1;
        words[1]=policy==1 ? 5u : 4u;
        Check(!kntwr_formation_rank_active_matches(words,rank),"valid schema and policy do not mask wrong selected mode");
        words[1]=policy==1 ? 4u : 5u;
        const U changed[]={0,1,2,KNTWR_FORMATION_RANK_BASE+KNTWR_RANK_VERSION,
            KNTWR_FORMATION_RANK_BASE+KNTWR_RANK_POLICY_VERSION,KNTWR_FORMATION_RANK_BASE+KNTWR_RANK_EFFECTIVE};
        for(U index:changed) {
            const U saved=words[index]; words[index]=0;
            Check(!kntwr_formation_rank_active_matches(words,rank),"version/mode/started/schema/policy/effective mismatch is refused");
            words[index]=saved;
        }
        row[KNTWR_RANK_EFFECTIVE]=0; words[2]=0;
        Check(!kntwr_formation_rank_active_matches(words,rank),"stopped policy snapshot is not active evidence");
        Check(!kntwr_formation_rank_active_matches(words,0),"control refuses either rank mode even after Stop");
        memset(words,0,sizeof(words));
    }
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot) && snapshot.abi==KNTWR_ABI && snapshot.size==sizeof(snapshot) &&
          !snapshot.army_solver_words[KNTWR_FORMATION_RANK_BASE+KNTWR_RANK_EFFECTIVE] &&
          !snapshot.army_solver_words[KNTWR_FORMATION_RANK_BASE+KNTWR_RANK_PENDING] &&
          !snapshot.army_solver_words[KNTWR_RANK_CENSUS_BASE+KNTWR_RANK_CENSUS_EFFECTIVE],
          "configuration-only refusal never claims effective policy, census or pending work");
    printf("native host lifecycle (formation rank configuration): checks=%u failures=%u\n",checks,failures);
    return failures ? 1 : 0;
}

static int AiCtrlStatusFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,
                               kntwr_config config,const char* output) {
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    root[0x2829c]=1;
    config.enabled_mask=KNTWR_AI_ASYNC;
    config.main_thread_id=GetCurrentThreadId();
    config.ai_ctrl_flags=KNTWR_AI_CTRL_HISTOGRAM|KNTWR_AI_CTRL_GEOMETRY|KNTWR_AI_CTRL_VERIFY|KNTWR_AI_TARGET_CULL;
    Check(site && start(&config)==0 && WaitActive(state,config.enabled_mask),"verified controller reuse activates with live cull");
    if(failures) return 1;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    Check(base && !(base&0xFFFu) && site(18)==base+SystemCloneOffset(KNTWR_CLONE_ARMY_UPDATE),"controller clone layout");
    if(failures) return 1;
    const U refresh=ResidentBinding(base,KNTWR_CLONE_AI_CTRL_ASSIGN,KNTWR_BIND_AI_CTRL_REFRESH);
    const U identity=ResidentBinding(base,KNTWR_CLONE_AI_CTRL_SCORER,KNTWR_BIND_AI_CTRL_IDENTITY);
    const U finish=ResidentBinding(base,KNTWR_CLONE_AI_CTRL_ASSIGN,KNTWR_BIND_AI_CTRL_BATCH_EXIT);
    const U trackerTick=ResidentBinding(base,KNTWR_CLONE_STEP_676FD0,KNTWR_BIND_RJ_TRACKER_TICK);
    Check(refresh && identity && finish && trackerTick,"installed batch, geometry and tracker calls resolve inside the DLL");
    if(failures) return 1;

    // One batch, two visits to list index zero through the actual scorer trampoline and image getter.
    U planner[36]={},vt[13]={},node=A(vt),getter=A(At(0x57E910));
    uint8_t unit[0xB00]={},agent[0x600]={};
    vt[12]=A(reinterpret_cast<void*>(&ForeignWorker));
    Put(unit,4,17); Put(unit,0x10,A(&getter));
    __asm {
        pushad
        lea ebx, planner
        lea ecx, node
        call dword ptr [refresh]
        popad
    }
    for(unsigned visit=0;visit<2;++visit) {
        __asm {
            pushad
            sub esp, 0x1C
            lea eax, unit
            lea edx, [eax+0x10]
            mov ecx, edx
            mov [esp+0x18], eax
            xor ebx, ebx
            call dword ptr [identity]
            add esp, 0x1C
            popad
        }
    }
    reinterpret_cast<void(__cdecl*)()>(finish)();

    // One eligible contact with no men: the live cull scans the entry and the tracker starts its native cooldown.
    U entry[4]={A(unit),1},tracker[8]={A(unit)};
    Put(agent,0xB4,1); Put(agent,0x1F0,A(unit));
    Put(unit,0xA80+0xC,1); Put(unit,0xA80+0x10,A(entry));
    using Tick=U(__fastcall*)(U,U,U);
    Check(!reinterpret_cast<Tick>(trackerTick)(A(tracker),0,A(agent)) && tracker[5]==0x28,"empty target search keeps native cooldown");
    const auto separate=[](const kntwr_status& s) {
        const U* w=s.ai_ctrl_reuse_words;
        const U* g=s.ai_ctrl_geometry_words;
        return w[0]==1 && w[11]==1 && w[16]==1 && !w[17] && !w[20] &&
               g[0]==2 && g[1]==1 && !g[6] && g[7]==1;
    };
    kntwr_status snapshot{};
    Check(WaitFor(state,snapshot,separate),"poll publishes two identity calls, one reuse and one independent cull");
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && separate(snapshot),"final publication retains both rows");
    if(output && !failures) {
        FILE* file=nullptr;
        if(fopen_s(&file,output,"wb")) return 1;
        const bool written=fwrite(&snapshot,sizeof(snapshot),1,file)==1;
        Check(!fclose(file) && written,"export real stopped status to the receipt fixture");
    }
    config.scheduling_flags=KNTWR_SOLDIER_WORK_TRACE;
    config.ai_ctrl_flags=0;
    Check(start(&config)==1,"soldier work trace refuses an uninstrumented native search");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask) && ReadState(state,snapshot),"cull-only restart with soldier work trace");
    bool clear=!snapshot.ai_ctrl_reuse_words[16];
    for(U word:snapshot.ai_ctrl_geometry_words) clear=clear && !word;
    Check(clear && stop(nullptr)==0,"restart clears both independent rows");

    Check(RedirectImage(0x453680,reinterpret_cast<const void*>(&ctrl_stage::Allocate)) &&
          RedirectImage(0x453A60,reinterpret_cast<const void*>(&ctrl_stage::Release)),"install planner scratch in private image");
    if(failures) return 1;
    config.ai_ctrl_flags=KNTWR_AI_CTRL_HISTOGRAM|KNTWR_AI_CTRL_GEOMETRY;
    for(U workers:{1u,3u}) {
        config.workers=workers;
        config.scheduling_flags=0;
        Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"default controller memo activates without diagnostics");
        if(failures) return 1;
        const U rebuild=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES)+SystemCloneOffset(KNTWR_CLONE_AI_CTRL_REBUILD);
        for(U t=0;t<4;++t) {
            ctrl_stage::Result expected,actual;
            Check(ctrl_stage::Run(delta,A(At(0x7492F0)),t,24,expected,t>=2) && ctrl_stage::Run(delta,rebuild,t,24,actual,t>=2) &&
                  ctrl_stage::Equal(expected,actual),"moving planner: real assignments, all top-two scores and winners match stock");
        }
        Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.ai_ctrl_score_words[0] &&
              snapshot.ai_ctrl_score_words[1] && snapshot.ai_ctrl_score_words[2] && !snapshot.ai_ctrl_score_words[3] &&
              !snapshot.ai_ctrl_score_words[12],"installed memo used with cold fallbacks and no phase clocks");
        Check(snapshot.ai_score_run_words[0] && snapshot.ai_score_run_words[1] &&
              snapshot.ai_score_run_words[0]+snapshot.ai_score_run_words[1]==snapshot.ai_ctrl_score_words[1]+snapshot.ai_ctrl_score_words[2],
              "installed scorer proves integer assignment runs and revalidates their first hit");
        Check(snapshot.ai_score_terms_words[0]==snapshot.ai_score_run_words[0] && snapshot.ai_score_terms_words[1],
              "installed scorer reuses node terms until the next refresh");
        Check(snapshot.contact_batch_words[5] && snapshot.contact_batch_words[6] &&
              snapshot.contact_batch_words[7] && snapshot.contact_batch_words[8],
              "native refresh shares only a continuous greedy roster; opaque refresh restarts it");
    }
    return failures ? 1 : 0;
}

alignas(4) static uint8_t stageActors[4][0x34];
static U stageCallbackOrder,stageEntryMxcsr;
static void __fastcall StageCombat(uint8_t* actor,void*) {
    reinterpret_cast<void(__thiscall*)(void*)>(*At(0x1333e44))(actor+0x22c);
}
static void __fastcall StageMutate(uint8_t* actor,void*) {
    if(actor[4]==1) {
        stageEntryMxcsr=_mm_getcsr();
        stageActors[1][0x30]=0;
        stageActors[2][0x30]=1;
        Put(armyManager,0x260,6);
    }
    if(actor[4]==4) Put(model,0x58,770);
    stageCallbackOrder=10*stageCallbackOrder+actor[4];
}
static int BrainStageFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,
                             kntwr_config config,const char* output) {
    auto probe=reinterpret_cast<kntwr_timer_installed_gate_routes_probe_fn>(
        GetProcAddress(runtimeModule,"kntwr_timer_installed_gate_routes_probe_v9"));
    auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    if(!probe || !site) return 1;
    config.scheduling_flags=KNTWR_BRAIN_STAGE_CENSUS;
    config.main_thread_id=GetCurrentThreadId();
    Check(start(&config)==1,"stock census requires a manager route");
    for(U feature:{KNTWR_BRAIN,KNTWR_BRAIN2}) {
        config.enabled_mask=KNTWR_PROFILE|feature;
        Check(start(&config)==1,"stock census refuses alternate brain routing");
    }
    config.enabled_mask=KNTWR_PROFILE;
    config.brain_flags=KNTWR_BRAIN_HOT_DISPATCH;
    Check(start(&config)==1,"stock census refuses native hot replacement");
    config.brain_flags=0;
    config.scheduling_flags|=KNTWR_BATTLE_DOD;
    Check(start(&config)==1,"stock census refuses the owned battle route");
    config.scheduling_flags=KNTWR_BRAIN_STAGE_CENSUS;
    root[0x2829C]=1;
    Put(model,0x58,769);
    kntwr_status snapshot{};
    const U* w=snapshot.brain_stage_words;
    const auto begin=[&] {
        return start(&config)==0 && WaitActive(state,config.enabled_mask) && ReadState(state,snapshot) &&
               site(6) && (site(6)!=A(At(0x585D10)))==!!config.scheduling_flags &&
               *At(0x1333714+0xC)==A(At(0x66CE00));
    };
    const auto call=[&] { probe(model,TimerGateBrainStage); };
    const auto published=[&](U calls) {
        return WaitFor(state,snapshot,[&](const kntwr_status& s) { return s.brain_stage_words[KNTWR_STAGE_calls]==calls; });
    };
    Check(begin() && w[KNTWR_STAGE_version]==2 && w[KNTWR_STAGE_generation]==snapshot.generation &&
          !w[KNTWR_STAGE_calls],"serial census starts armed on its own route");
    if(failures) return 1;
    U callbacks[4]={0,0,0,A(reinterpret_cast<const void*>(&StageMutate))};
    auto& a=stageActors;
    for(U i=0;i<4;++i) {
        Put(a[i],0,A(callbacks));
        a[i][4]=static_cast<uint8_t>(i+1);
        a[i][0x30]=i==2 ? 2 : 1;
    }
    U list[]={A(a[0]),A(a[1]),A(a[1]),A(a[2]),A(a[2]),A(a[1])};
    Put(armyManager,0x260,2); Put(armyManager,0x264,A(list));
    const U mxcsr=_mm_getcsr();
    _mm_setcsr(0x5F80);
    call();
    _mm_setcsr(mxcsr);
    Check(published(1) && stageCallbackOrder==133 && (stageEntryMxcsr&~0x3Eu)==0x5F80 &&
          w[KNTWR_STAGE_last_complete_tick]==769 && w[KNTWR_STAGE_last_complete_model]==A(model) &&
          w[KNTWR_STAGE_completed]==1 && w[KNTWR_STAGE_occurrences]==6 && w[KNTWR_STAGE_skipped]==3 &&
          w[KNTWR_STAGE_list_changes]==1 && w[KNTWR_STAGE_reason_foreign_entry]==3 && !w[KNTWR_STAGE_direct_entry],
          "actual list growth, deactivation, activation and repeated foreign callbacks are observed in order");
    Put(armyManager,0x260,0);
    for(U i=1;i<64;++i) call();
    Check(published(64) && w[KNTWR_STAGE_attempts]==1 && w[KNTWR_STAGE_occurrences]==6,"no resample through call 64");
    list[0]=A(a[3]);
    Put(armyManager,0x260,1);
    call();
    Check(published(65) && stageCallbackOrder==1334 && w[KNTWR_STAGE_attempts]==2 && w[KNTWR_STAGE_completed]==1 &&
          w[KNTWR_STAGE_partial]==1 && w[KNTWR_STAGE_stale]==1 && w[KNTWR_STAGE_last_complete_tick]==769 &&
          w[KNTWR_STAGE_occurrences]==6,"a callback changing model tick invalidates only its own sweep");
    Put(armyManager,0x260,0); Put(armyManager,0x264,0);
    for(U i=0;i<64;++i) call();
    Check(published(129) && w[KNTWR_STAGE_attempts]==3 && w[KNTWR_STAGE_completed]==2 &&
          w[KNTWR_STAGE_last_complete_tick]==770 && w[KNTWR_STAGE_occurrences]==6 &&
          stop(nullptr)==0 && site(6)==A(At(0x585D10)) && ReadState(state,snapshot) &&
          w[KNTWR_STAGE_completed]==2 && w[KNTWR_STAGE_partial]==1,"empty sweep, cumulative totals and restored stock on stop");
    if(output && !failures) {
        FILE* file=nullptr;
        if(fopen_s(&file,output,"wb")) return 1;
        const bool written=fwrite(&snapshot,sizeof(snapshot),1,file)==1;
        Check(!fclose(file) && written,"export stopped serial census to the launcher receipt fixture");
    }
    Check(begin() && !w[KNTWR_STAGE_calls] && !w[KNTWR_STAGE_completed] && !w[KNTWR_STAGE_partial],
          "new activation clears old successes and failures");
    if(failures) return 1;
    call();
    Check(published(1) && w[KNTWR_STAGE_completed]==1 && !w[KNTWR_STAGE_occurrences] && stop(nullptr)==0,
          "a measured empty list is distinct from no sample");
    config.scheduling_flags=0;
    Check(begin(),"stock route also activates without observation");
    if(failures) return 1;
    call();
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && !w[KNTWR_STAGE_version] && !w[KNTWR_STAGE_calls],
          "opt-out clears the prior row and never samples");
    // Exercise the installed site, real node slot and clone continuation,
    // not just a direct call into an oracle with diagnostics enabled.
    config.enabled_mask=KNTWR_PROFILE|KNTWR_SOLDIER_TAIL;
    config.workers=1;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"soldier tail activates with node diagnostics off");
    if(failures) return 1;
    uint8_t actor[0x700]={},speed[0x24]={},fatigue[0xb00]={},surface[0x40]={},rest[0x700]={},clip[0x60]={};
    U action[]={1,A(clip),0};
    Put(clip,0x50,20);
    Put(rest,0,A(At(0x1333714))); Put(rest,0x28,A(root)); rest[0x30]=1;
    Put(rest,0x1b8,0x4b); Put(rest,0x444,A(action));
    U weather[5]={0,0,0,0,2},currentWeather[2]={A(weather)},weatherManager[16]={0,0,0,0,A(currentWeather)};
    Put(armyManager,0x198,A(weatherManager)); Put(model,0x64,A(surface));
    Put(actor,0,A(At(0x1333714))); Put(actor,0x28,A(root)); Put(actor,0x514,A(fatigue));
    actor[0x30]=actor[0xec]=actor[0xb4]=actor[0x4b4]=actor[0x2c4]=actor[0x23c]=1;
    Put(actor,0x228,A(actor)); Put(actor,0x240,A(root));
    Put(actor,0x22c,A(At(0x1333e3c))); Put(actor,0x230,A(actor)); Put(actor,0x248,2);
    Put(actor,0x1e8,A(speed)); Put(actor,0x390,4); Put(actor,0x424,0x40400000); Put(actor,0x444,1);
    *At(0x14def78)=*At(0x14def7c)=0x80000000u;
    // One friendly contact through the real sector walk. The zero-size
    // grid has one cell and the sector origin lies on its first corner.
    uint8_t friendly[0x700]={},inactive[0x34]={};
    U link[]={8,11,0,A(friendly),0,0},head=A(link),grid[16]={A(&head)},dirty=0,neighbor=0,expanded=0;
    Put(model,0xa4,A(grid)); Put(actor,0x34,3);
    Put(friendly,0,A(At(0x1333714))); Put(friendly,0x34,3); Put(friendly,0x2c,11);
    friendly[0xec]=1; Put(friendly,0x54,0x40400000);
    *At(0x14dec74)=*At(0x14dec9c)=0x80000000u;
    *At(0x14525ac)=*At(0x14525c0)=*At(0x14dec68)=1;
    *At(0x14525b4)=A(&neighbor); *At(0x14525c8)=A(&expanded); *At(0x14dec70)=A(&dirty);
    U combatList[258];
    for(auto& entry:combatList) entry=A(inactive);
    combatList[0]=A(rest); combatList[257]=A(actor);
    // Linked begin, no traversable cells: native 802685 must reject the
    // request and decrement the old reference once, even without tracing.
    uint8_t moving[0x700]={};
    U paths[0x710/4]={A(root)},request[0x70/4]={0,A(root),2},polygons[24]={},lookup[16]={};
    U height[16]={},samples[8]={},materials[20]={},material=A(surface);
    lookup[0x38/4]=A(root); lookup[0x3c/4]=A(polygons); *At(0x14d0a7c)=0x80000000u;
    Put(model,0xb4,A(paths)); Put(model,0xb8,A(lookup));
    height[0]=materials[0]=A(samples); materials[0x48/4]=A(&material);
    Put(model,0x9c,A(height)); Put(model,0xa0,A(materials));
    Put(moving,0,A(At(0x1333714))); Put(moving,0x28,A(root)); Put(moving,0x44,A(paths));
    moving[0x30]=moving[0xec]=moving[0x2c4]=moving[0x23c]=moving[0x35b]=1;
    Put(moving,0x228,A(moving)); Put(moving,0x22c,A(At(0x1348b44))); Put(moving,0x230,A(moving));
    Put(moving,0x240,A(root)); Put(moving,0x2c8,A(root)); Put(moving,0x2cc,A(moving));
    Put(moving,0x2d4,A(At(0x13493b8))); Put(moving,0x2dc,A(moving+0x2cc)); Put(moving,0x2e0,A(moving+0x228));
    Put(moving,0x394,A(root)); Put(moving,0x39c,A(request)); Put(moving,0x514,A(fatigue));
    Put(moving,0x1e8,A(speed)); Put(moving,0xf4,A(At(0x13338c4))); Put(moving,0x19c,25);
    combatList[1]=A(moving);
    uint8_t leaf[0x700]={},statsOwner[0x14]={},settings[0x6c4]={};
    Put(root,0x2804c,A(statsOwner)); Put(statsOwner,0x10,A(settings)); Put(settings,0x6c0,A(fatigue));
    Put(leaf,0,A(At(0x1333714))); Put(leaf,0x28,A(root)); Put(leaf,0x514,A(fatigue));
    Put(leaf,0x1e8,A(speed)); Put(leaf,0x218,A(clip)); Put(leaf,0x228,A(leaf));
    Put(leaf,0x22c,A(At(0x13336b0))); Put(leaf,0x230,A(leaf));
    leaf[0x30]=leaf[0xec]=leaf[0xb4]=leaf[0x4b4]=leaf[0x2c4]=1;
    combatList[2]=A(leaf);
    // 66D750's action arm has its own sample clock. A zero grid mask
    // still executes the real 5CB830 query and latches the strike once.
    uint8_t strike[0x700]={},receiver[0x700]={},strikeClip[0xa8]={};
    U strikeAction[]={1,A(strikeClip)},strikeSlots[]={0,0,0,A(reinterpret_cast<const void*>(&StageCombat))};
    Put(strike,0,A(strikeSlots)); Put(strike,0x230,A(receiver)); strike[0x30]=strike[0x29d]=1;
    Put(receiver,0,A(At(0x132ba04))); Put(receiver,0x444,A(strikeAction));
    *At(0x14a7d7c)=0x80000000u;
    combatList[3]=A(strike);
    uint8_t seeker[sizeof actor],rosterUnit[0xd50]={},fallen[0x600]={};
    U bonusRow=A(fatigue),bonusClasses[]={0,0,0,1,A(&bonusRow)};
    Put(settings,0x2c0,A(bonusClasses));
    U rosterGetter=A(At(0x57e910)),rowEntry[4]={A(rosterUnit),1},lastMember=0;
    // More than one scoring block, no live member. The owner still
    // publishes the last row and releases the stale reference just once.
    U targetRows[4097];
    for (auto& row : targetRows) row=A(fallen);
    Put(rosterUnit,0x10,A(&rosterGetter)); Put(rosterUnit,0xa8c,1); Put(rosterUnit,0xa90,A(rowEntry));
    Put(rosterUnit,0x2cc,4097); Put(rosterUnit,0x2d0,A(targetRows)); Put(fallen,0,A(At(0x1333714)));
    *At(0x14a3e74)=0x80000000u; *At(0x1450ce8)=1; *At(0x1450cf0)=A(&lastMember);
    memcpy(seeker,actor,sizeof actor);
    Put(seeker,0x228,A(seeker)); Put(seeker,0x230,A(seeker));
    // The first actor marks this friendly; the second must not append it again.
    U tracker[0x2780/4]={},contactId=0;
    tracker[(0x74c+0x2028)/4]=1; tracker[(0x74c+0x2030)/4]=A(&contactId);
    Put(friendly,0x1f0,A(rosterUnit)); Put(actor,0x388,A(tracker)); Put(seeker,0x388,A(tracker));
    Put(seeker,0x1f0,A(rosterUnit)); Put(seeker,0x248,1); Put(seeker,0x24c,A(rosterUnit)); Put(seeker,0x274,A(rosterUnit));
    // An invalid retained target must be released once before the roster
    // search, even though the worker already predicted that it is dead.
    Put(seeker,0x254,1); Put(seeker,0x284,A(fallen)); Put(fallen,0x474,1);
    combatList[256]=A(seeker);
    Put(armyManager,0x260,258); Put(armyManager,0x264,A(combatList));
    uint8_t direct[sizeof moving];
    memcpy(direct,moving,sizeof moving);
    call();
    actor[0x30]=moving[0x30]=leaf[0x30]=strike[0x30]=seeker[0x30]=0;
    // One completed child is rewritten in place. A second holder of
    // its root must receive the single free slot, without a heap call.
    U child[0x70/4]={0,A(root),1,A(request)},cellData[2]={},polygon[32]={},cell=A(polygon);
    request[0x14/4]=A(child); request[0x68/4]=cell; child[0x10/4]=A(request); child[0x68/4]=cell;
    paths[0x15c/4]=A(request); paths[0x160/4]=A(child); paths[0x708/4]=2;
    lookup[0]=A(cellData); lookup[3]=1; polygons[0x4c/4]=1; polygons[0x50/4]=A(&cell);
    Put(model,0x7c,0x41800000); Put(model,0x80,0x41800000);
    Put(direct,0x228,A(direct)); Put(direct,0x230,A(direct)); Put(direct,0x2cc,A(direct));
    Put(direct,0x2dc,A(direct+0x2cc)); Put(direct,0x2e0,A(direct+0x228)); Put(direct,0x39c,A(child));
    Put(direct,0x4f4,0x3f800000); Put(direct,0x2f4,0x41200000); Put(direct,0x218,A(clip));
    Put(direct,0x19c,0); Put(direct,0x184,2); // gather-capable, not stopped
    for(U i=0;i<13;++i) *At(0x1454168+4*i)=A(At(0x1346994+0x14*i));
    child[0x20/4]=0x101;
    reinterpret_cast<U(__thiscall*)(void*,U*,void*,U,U)>(At(0x63efa0))(direct,child+9,direct+0x2f4,0,3);
    child[0x3c/4]=0x41000000;
    U pointHit;
    *At(0x14d0a70)=1; *At(0x14d0a78)=A(&pointHit);
    combatList[1]=A(direct);
    uint8_t sharedRoot[sizeof direct];
    U reserved[0x70/4]={};
    memcpy(sharedRoot,direct,sizeof direct);
    Put(sharedRoot,0x228,A(sharedRoot)); Put(sharedRoot,0x230,A(sharedRoot)); Put(sharedRoot,0x2cc,A(sharedRoot));
    Put(sharedRoot,0x2dc,A(sharedRoot+0x2cc)); Put(sharedRoot,0x2e0,A(sharedRoot+0x228)); Put(sharedRoot,0x39c,A(request));
    Put(sharedRoot,0x22c,A(At(0x133405c))); // formation order replaces idle
    request[2]=2; request[0x20/4]=0x101;
    memcpy(request+9,child+9,64);
    paths[0x170/4]=A(reserved);
    combatList[8]=A(sharedRoot);
    uint8_t turn[sizeof direct],timed[sizeof leaf];
    U provider=A(At(0x1334218));
    memcpy(turn,direct,sizeof turn);
    Put(turn,0x228,A(turn)); Put(turn,0x230,A(turn)); Put(turn,0x39c,0);
    Put(turn,0x628,A(&provider)); Put(turn,0x62c,3); Put(turn,0x390,4);
    turn[0x35b]=0;
    memcpy(timed,leaf,sizeof timed);
    Put(timed,0x228,A(timed)); Put(timed,0x230,A(timed)); Put(timed,0x240,A(root));
    Put(timed,0x22c,A(At(0x13488ec))); Put(timed,0xf4,A(At(0x13338c4)));
    Put(timed,0xf8,A(At(0x1454168))); Put(timed,0x394,A(root));
    Put(timed,0x254,0x47000000); timed[0x30]=1;
    combatList[5]=A(turn); combatList[6]=A(timed);
    // A stationary attacker starts with no reference and acquires one.
    uint8_t held[0x700]={};
    memcpy(held,actor,sizeof actor);
    Put(held,0,A(At(0x132ba04))); Put(held,0x694,0x447a0000); // rider, group scan not due
    held[0x30]=held[0x4b4]=held[0x29c]=1;
    Put(held,0x228,A(held)); Put(held,0x230,A(held)); Put(held,0x248,1); Put(held,0x390,0);
    Put(held,0x1f0,A(rosterUnit)); Put(held,0x178,1); Put(held,0x504,A(polygon)); Put(held,0x54,0x40400000);
    Put(held,0x284,0); Put(held,0x298,0); Put(held,0x294,0); Put(held,0x444,0); Put(held,0x388,0);
    Put(held,0x218,A(clip)); polygon[0x40/4]=A(polygon);
    Put(friendly,0x28,A(root)); Put(friendly,0x44,1); Put(friendly,0x504,A(polygon)); friendly[0xb4]=1;
    combatList[7]=A(held);
    // During the response clip, 66E050 consumes a radial query (empty
    // mask here) and must advance once without completing the action.
    uint8_t response[sizeof timed];
    memcpy(response,timed,sizeof timed);
    Put(response,0x228,A(response)); Put(response,0x230,A(response));
    Put(response,0x238,0); response[0x234]=0; response[0x23c]=1;
    Put(response,0x224,0x10); Put(response,0x22c,A(At(0x13340e4)));
    Put(response,0x444,A(action)); Put(response,0x368,0x40000000); response[0xb4]=0;
    *At(0x14defb0)=*At(0x14dec88)=0x80000000u;
    combatList[9]=A(response);
    call();
    // An all-fire stage has no phase B. A friendly crosses the muzzle:
    // commit the worker hit through the real blocker cache and state machine.
    uint8_t gun[sizeof direct],muzzle[0x88]={},animations[0x14]={},service[0x2a00]={};
    U slot[]={1,A(muzzle)},clips[0x86]={A(slot)},cells[256],fireGrid[16]={A(cells)};
    U spatial[20]={A(root)},bounds[9]={},shotHits[7]={};
    memcpy(gun,moving,sizeof gun);
    Put(gun,0x228,A(gun)); Put(gun,0x230,A(gun)); Put(gun,0x2cc,A(gun)); Put(gun,0x2d0,A(gun+0x228));
    Put(gun,0x2d4,A(At(0x1348640))); Put(gun,0x2dc,A(gun+0x2cc)); Put(gun,0x2e0,A(gun+0x228));
    Put(gun,0x2ec,A(root)); Put(gun,0x2f8,0x41200000); Put(gun,0x2fc,0x40900000); Put(gun,0x300,0x41d00000);
    Put(gun,0x314,2); Put(gun,0x390,0); Put(gun,0x1d8,8); Put(gun,0xf8,A(At(0x1454168)));
    Put(gun,0x494,A(link)); Put(gun,0x4a8,0xffffffffu);
    Put(gun,0x48,0x41200000); Put(gun,0x4c,0x40900000); Put(gun,0x50,0x414c0000);
    Put(gun,0x218,A(animations)); Put(animations,16,A(clips));
    gun[0x35c]=gun[0x234]=gun[0x2e4]=0; gun[0x30]=gun[0x35b]=gun[0x117]=gun[0x619]=1;
    Put(friendly,0x34,8); Put(friendly,0x44,A(paths)); Put(friendly,0x48,0x41200000); Put(friendly,0x50,0x41900000);
    Put(friendly,0x54,0x41400000); Put(friendly,0x58,0x3f800000); friendly[0x30]=1;
    for(auto& cellHead:cells) cellHead=A(link);
    fireGrid[2]=4; fireGrid[3]=16; fireGrid[5]=15; fireGrid[8]=0x40000000; fireGrid[9]=0x3f000000;
    fireGrid[12]=fireGrid[13]=0x42000000; fireGrid[14]=A(root);
    for(U k=1;k<=6;++k) bounds[k]=0x42c80000;
    spatial[9]=A(spatial); spatial[7]=A(bounds);
    for(U va:{0x14decb0u,0x15afeb8u,0x15b3ee8u,0x15b7f18u,0x15bbf48u,0x15afe94u})
        *At(va)=0x80000000u;
    *At(0x14deca4)=1; *At(0x14decac)=A(shotHits);
    // The second shooter waits before the selector. Its unconsumed
    // target must not trigger another ray or overwrite its cache.
    uint8_t delayed[sizeof gun];
    memcpy(delayed,gun,sizeof gun);
    Put(delayed,0x228,A(delayed)); Put(delayed,0x230,A(delayed)); Put(delayed,0x2cc,A(delayed));
    Put(delayed,0x2d0,A(delayed+0x228)); Put(delayed,0x2dc,A(delayed+0x2cc)); Put(delayed,0x2e0,A(delayed+0x228));
    Put(delayed,0x31c,0x41200000);
    combatList[0]=A(gun); combatList[1]=A(delayed); Put(armyManager,0x260,2);
    memcpy(service,armyManager,sizeof armyManager); Put(service,0,A(root));
    Put(model,0xb0,A(service)); Put(model,0xa4,A(fireGrid)); Put(model,0xbc,A(spatial));
    const auto threadIdImport=*At(0x1307178),ownerThread=*reinterpret_cast<U*>(root+4);
    if(!Replace(At(0x1307178),A(reinterpret_cast<void*>(&GetCurrentThreadId)))) return 1;
    Put(root,4,GetCurrentThreadId());
    Put(root,0x281ac,A(surface));
    call();
    Put(root,0x281ac,0);
    Put(root,4,ownerThread);
    if(!Replace(At(0x1307178),threadIdImport)) return 1;
    Put(model,0xb0,A(armyManager)); Put(model,0xbc,0);
    Put(root,0x2804c,0);
    Put(armyManager,0x260,0); Put(armyManager,0x264,0);
    const U* worker=snapshot.soldier_watcher_words+KNTWR_SOLDIER_WORKER_BASE;
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && snapshot.soldier_node_words[0]==3 &&
          worker[0]==3 && !worker[2] && worker[4]==1 && worker[6]==2 &&
          snapshot.soldier_watcher_words[KNTWR_SOLDIER_AFTER_SEARCH_BASE]==3 &&
          snapshot.soldier_watcher_words[KNTWR_SOLDIER_AFTER_SEARCH_BASE+4+6*KNTWR_AFTER_contacts+4]==1 &&
          *reinterpret_cast<U*>(rest+0x1c0)==2 &&
          dirty==11 && neighbor==A(friendly) && expanded==A(friendly) && !*At(0x14dec6c) && !*At(0x14dcc60) &&
          !snapshot.soldier_node_words[2] && !snapshot.soldier_node_words[4] &&
          actor[0x294]==1 && *reinterpret_cast<U*>(actor+0x28c)==0x40400000,
          "unsampled combat step executes its movement prefix and returns through the installed continuation");
    const U* commit=snapshot.soldier_watcher_words+KNTWR_SOLDIER_COMMIT_BASE;
    const auto batches=[&](U field) {
        return snapshot.soldier_batch_words[2*field]+snapshot.soldier_batch_words[2*(KNTWR_BATCH_COUNT+field)];
    };
    Check(snapshot.soldier_melee_words[2*KNTWR_MELEE_uses]==1 &&
          snapshot.soldier_window_words[2*KNTWR_WINDOW_rider_uses]==1 &&
          snapshot.soldier_melee_words[2*KNTWR_MELEE_references]==1 &&
          *reinterpret_cast<U*>(held+0x284)==A(friendly) && *reinterpret_cast<U*>(friendly+0x474)==1,
          "worker publishes a valid melee target once with diagnostics off");
    Check(snapshot.soldier_window_words[2*KNTWR_WINDOW_shove_uses]==1 &&
          *reinterpret_cast<U*>(response+0x238)==1 && !response[0x234],
          "worker advances a radial response once with diagnostics off");
    Check(snapshot.soldier_compact_words[2*KNTWR_COMPACT_uses] &&
          snapshot.soldier_compact_words[2*KNTWR_COMPACT_melee_workers]==3 &&
          snapshot.soldier_compact_words[2*KNTWR_COMPACT_melee_publish]==2 &&
          snapshot.soldier_compact_words[2*KNTWR_COMPACT_skipped]>=3,
          "installed soldier workers omit stepped identities from the ordered cursor without diagnostics");
    Check(batches(KNTWR_BATCH_uses)==3 && batches(KNTWR_BATCH_folded)==1 &&
          batches(KNTWR_BATCH_stages)==3 && !batches(KNTWR_BATCH_releases),
          "worker contact plan publishes the shared identity once, without node diagnostics");
    Check(commit[2*KNTWR_COMMIT_approach_uses]==3 && commit[2*KNTWR_COMMIT_contact_skips]==5 &&
          commit[2*KNTWR_COMMIT_contact_hits]==1 && commit[2*KNTWR_COMMIT_contact_misses]==1 &&
          contactId==11 && tracker[(0x74c+0x202c)/4]==1 &&
          commit[2*KNTWR_COMMIT_roster_uses]==1 && commit[2*KNTWR_COMMIT_roster_members]==4097 &&
          snapshot.soldier_row_words[1]==4097 && snapshot.soldier_row_words[2]>1 && snapshot.soldier_row_words[3]==1 &&
          lastMember==A(fallen) && *reinterpret_cast<U*>(seeker+0x288)==40 &&
          !*reinterpret_cast<U*>(fallen+0x474) && !*reinterpret_cast<U*>(seeker+0x284) &&
          commit[2*KNTWR_COMMIT_reuse_fallbacks]==1 && commit[2*KNTWR_COMMIT_linked_samples]==1 &&
          commit[2*KNTWR_COMMIT_step_samples]==1 && commit[2*KNTWR_COMMIT_leaf_uses]==3 &&
          commit[2*KNTWR_COMMIT_control_route_workers]==1 && commit[2*KNTWR_COMMIT_timed_workers]==1 &&
          *reinterpret_cast<U*>(timed+0x110)==0x41 && *reinterpret_cast<U*>(timed+0x238)==2 &&
          commit[2*KNTWR_COMMIT_action_samples]==1 && commit[2*KNTWR_COMMIT_strike_samples]==1 &&
          commit[2*KNTWR_COMMIT_batch_fallbacks]==1 && strike[0x29e]==1 &&
          leaf[0x23c] && *reinterpret_cast<U*>(leaf+0x238)==1,
          "installed melee and linked paths publish ordered work with node diagnostics off");
    const U* linked=snapshot.soldier_watcher_words+KNTWR_SOLDIER_LINKED_BASE;
    Check(commit[2*KNTWR_COMMIT_reissue_workers]==2 && commit[2*KNTWR_COMMIT_inplace_uses]==1 &&
          commit[2*KNTWR_COMMIT_reissue_has_gather]==2 && !commit[2*KNTWR_COMMIT_reissue_gather] &&
          commit[2*KNTWR_COMMIT_class_samples]==1 && paths[0x708/4]==3 && paths[0x6f8/4]==2 &&
          child[0x3c/4]==0x41200000 && direct[0x35c] && direct[0x23c],
          "installed worker reissues one exclusive request in place without node diagnostics");
    const auto* stage = snapshot.soldier_burst_words + 4*KNTWR_BURST_COUNT;
    const auto bursts=[&](U field) {
        return snapshot.soldier_burst_words[2*field]+snapshot.soldier_burst_words[2*(KNTWR_BURST_COUNT+field)];
    };
    Check(bursts(KNTWR_BURST_fire_uses)==2 && !bursts(KNTWR_BURST_fire_fallbacks) &&
          snapshot.soldier_window_words[2*KNTWR_WINDOW_fire_waits]==1 && *reinterpret_cast<U*>(delayed+0x4a8)==0xffffffffu &&
          bursts(KNTWR_BURST_fire_cached)==1 && !bursts(KNTWR_BURST_fire_candidates) &&
          snapshot.soldier_window_words[2*KNTWR_WINDOW_cache_refreshed]==1 &&
          *reinterpret_cast<U*>(gun+0x494)==A(link) && *reinterpret_cast<U*>(gun+0x4a8)!=0xffffffffu && !*At(0x14deca8),
          "installed fire watcher publishes the stage-entry blocker without node diagnostics");
    Check(stage[KNTWR_WORST_ordinal] && stage[KNTWR_WORST_tick]==770 && stage[KNTWR_WORST_a_participants] &&
          bursts(KNTWR_BURST_prefix_uses)==1 &&
          *reinterpret_cast<U*>(sharedRoot+0x22c)==A(At(0x1348b44)),
          "installed formation batch replaces idle and records the tick and participants without diagnostics");
    Check(snapshot.soldier_path_words[2*KNTWR_PATH_children]+
          snapshot.soldier_path_words[2*(KNTWR_PATH_COUNT+KNTWR_PATH_children)]==1 &&
          snapshot.soldier_link_words[0]==1 && !snapshot.soldier_link_words[2] &&
          !paths[0x170/4] && paths[0x160/4]==A(reserved) && reserved[3]==A(request) && reserved[4]==A(child) &&
          child[5]==A(reserved) && *reinterpret_cast<U*>(sharedRoot+0x39c)==A(reserved) && reserved[0x3c/4]==0x41200000,
          "installed worker fills and links a reserved root child exactly once without diagnostics");
    Check(linked[2*KNTWR_LINKED_uses]==3 && !linked[2*KNTWR_LINKED_fallbacks] &&
          linked[2*KNTWR_LINKED_installed]==3 && linked[2*KNTWR_LINKED_failed]==1 &&
          request[2]==2 && paths[0x700/4]==1 && moving[0x35c] && moving[0x234] &&
          *reinterpret_cast<U*>(moving+0x238)==1 && *reinterpret_cast<U*>(moving+0x390)==7,
          "linked begin commits one rejection and finishes the installed step without diagnostics");
    Put(model,0x9c,0); Put(model,0xa0,0); Put(model,0xb4,0); Put(model,0xb8,0);
    callbacks[3]=A(reinterpret_cast<const void*>(&StageCombat));
    Put(actor,0,A(callbacks)); actor[0x30]=1;
    list[0]=A(actor);
    Put(armyManager,0x198,0); Put(model,0x64,0); Put(model,0xa4,0); Put(actor,0x34,0);
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL;
    config.scheduling_flags=KNTWR_SOLDIER_NODE_PHASES;
    Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"combat diagnostic activates with live target cull");
    if(failures) return 1;
    uint8_t unit[0xb00]={},dead[0x600]={};
    U getter=A(At(0x57e910)),contact[4]={A(unit),1},man=A(dead),scratch=0;
    Put(unit,0x10,A(&getter)); Put(unit,0xa8c,1); Put(unit,0xa90,A(contact));
    Put(unit,0x2cc,1); Put(unit,0x2d0,A(&man)); Put(dead,0,A(At(0x1333714)));
    Put(actor,0x1f0,A(unit)); Put(actor,0x240,A(root)); Put(actor,0x248,1);
    Put(actor,0x24c,A(unit)); Put(actor,0x274,A(unit)); actor[0xb4]=1;
    *At(0x14a3e74)=0x80000000u; *At(0x1450ce8)=1; *At(0x1450cf0)=A(&scratch);
    Put(armyManager,0x260,1); Put(armyManager,0x264,A(list));
    call();
    Put(armyManager,0x260,0); Put(armyManager,0x264,0);
    const U* roster=snapshot.soldier_node_words+4+6*KNTWR_NODE_roster;
    Check(stop(nullptr)==0 && ReadState(state,snapshot) && roster[0]==1 && roster[4]==1 &&
          snapshot.ai_ctrl_reuse_words[17]==1 && scratch==man && *reinterpret_cast<U*>(actor+0x288)==40,
          "sampled roster search runs cull once and starts the native no-target cooldown");
    return failures ? 1 : 0;
}
static U (__fastcall* collisionSite)(void*,void*);
static void (__thiscall* digestVisit)(U,U,U);
static U digestTracker,digestActor,digestEnemy;
static void (__fastcall* digestStep)(void*);
static U digestOwner;
static void DigestStaticGuards() {
    // 66E050 with an empty radial query never touches 676FD0's vectors.
    // Their guards select worker vs native; native must remain callable
    // even when the unrelated static is being constructed.
    uint8_t actor[0x700]{},clip[0x60]{},speed[0x24]{},fatigue[0xb00]{},surface[0x40]{};
    U action[]={1,A(clip),0},weather[]={0,0,0,0,2},current[]={A(weather)},manager[16]={0,0,0,0,A(current)};
    U list=A(actor),owner[5]{},settings[0x6c4/4]{},height[16]{},materials[20]{},samples[8]{},material=A(surface);
    Put(root,0x2804c,A(owner)); owner[4]=A(settings); settings[0x6c0/4]=A(fatigue);
    height[0]=materials[0]=A(samples); materials[0x48/4]=A(&material);
    Put(model,0x9c,A(height)); Put(model,0xa0,A(materials));
    Put(model,0x64,A(surface)); Put(armyManager,0x198,A(manager));
    Put(armyManager,0x260,1); Put(armyManager,0x264,A(&list));
    Put(clip,0x50,20);
    Put(actor,0,A(At(0x1333714))); Put(actor,0x28,A(root)); Put(actor,0x514,A(fatigue));
    Put(actor,0x1e8,A(speed)); Put(actor,0x218,A(clip)); Put(actor,0x228,A(actor)); Put(actor,0x230,A(actor));
    Put(actor,0x240,A(root)); Put(actor,0xf4,A(At(0x13338c4))); Put(actor,0xf8,A(At(0x1454168)));
    Put(actor,0x394,A(root)); Put(actor,0x224,0x10); Put(actor,0x22c,A(At(0x13340e4)));
    Put(actor,0x444,A(action)); Put(actor,0x368,0x40000000);
    actor[0x30]=actor[0xec]=actor[0x4b4]=actor[0x2c4]=actor[0x23c]=1;
    for(U i=0;i<13;++i) *At(0x1454168+4*i)=A(At(0x1346994+0x14*i));
    for(U va:{0x14def7cu,0x14dec74u,0x14dec9cu,0x14defb0u,0x14dec88u}) *At(va)=0x80000000u;
    auto& epoch=reinterpret_cast<U**>(__readfsdword(0x2c))[*At(0x1841bb8)][2];
    const U saved=epoch;
    for(U guard:{0x80000001u,0u,UINT32_MAX}) {
        *At(0x14def78)=guard;
        epoch=GetCurrentThreadId()==digestOwner ? 0x80000002u : 0x80000000u;
        digestStep(armyManager);
        epoch=saved;
    }
    Check(*reinterpret_cast<U*>(actor+0x238)==3,"each guard state advances the response exactly once");
    // An existing fire node transitions to reload. No ray, timer draw,
    // projectile or command change on this arm.
    Put(actor,0x224,0); Put(actor,0x22c,A(At(0x13487b8))); Put(actor,0x444,0);
    Put(actor,0x248,A(At(0x134882c))); Put(actor,0x24c,A(At(0x14542f0))); actor[0x117]=1;
    Put(actor,0x1d8,0x10); Put(actor,0x274,2); actor[0x618]=1;
    digestStep(armyManager);
    Check(*reinterpret_cast<U*>(actor+0x24c)==A(At(0x1454308)),
          "active fire enters reload on both owners");
    U orderWeights[9*73*7]{};
    Put(actor,0x21c,A(orderWeights)); // empty transition when 806020 changes 8 to 16
    Put(actor,0x24c,A(At(0x1454304))); Put(actor,0x1d8,8); Put(actor,0x368,0x40000000);
    digestStep(armyManager);
    Check(*reinterpret_cast<U*>(actor+0x24c)==A(At(0x1454308)),
          "post-release selector enters reload without firing twice");
    Put(actor,0x24c,A(At(0x14542f8))); Put(actor,0x1d8,4); Put(actor,0x220,1);
    digestStep(armyManager);
    Check(*reinterpret_cast<U*>(actor+0x24c)==A(At(0x1454310)) && !*reinterpret_cast<U*>(actor+0x220) &&
          *reinterpret_cast<U*>(actor+0x1d8)==8,
          "misfire resets stance and reaches the terminal state");
    uint8_t gun[sizeof actor];
    memcpy(gun,actor,sizeof actor);
    Put(gun,0x228,A(gun)); Put(gun,0x230,A(gun)); Put(gun,0x24c,A(At(0x14542fc)));
    Put(gun,0x1d8,8); Put(gun,0x368,0); Put(gun,0x2a0,0xbf800000); gun[0x2a4]=1;
    U attackAnimations[5]{},attackClasses[12]{},attackSlots[0x168]{};
    U attackClips[0xe0*6]{};
    attackAnimations[0]=A(attackClasses); attackAnimations[4]=A(attackSlots); attackClasses[11]=A(attackClips);
    attackSlots[0x167]=A(action);
    auto* choice=orderWeights+(4*73+8)*7;
    choice[0]=0x167; choice[6]=1;
    // Replace an existing melee tracker. Its old target loses exactly
    // one reference even though the new watcher has no target at all.
    uint8_t retired[0x478]{};
    *At(0x14def78)=0x80000001u;
    Put(actor,0x22c,A(At(0x1333e3c))); Put(actor,0x1d8,4); Put(actor,0x2c8,A(root));
    Put(actor,0x218,A(attackAnimations));
    Put(actor,0x284,A(retired)); Put(retired,0x474,1); Put(actor,0x2cc,A(actor));
    Put(actor,0x2dc,A(actor+0x2cc)); Put(actor,0x2e0,A(actor+0x228)); Put(actor,0x2d4,A(At(0x1348eec)));
    actor[0x35b]=actor[0x619]=1;
    actor[0x35c]=actor[0x2e4]=actor[0x234]=actor[0x29d]=0;
    Put(actor,0x224,0xc); Put(actor,0x2dc,A(actor+0x228));
    // A clear formation ray acknowledges the row and resumes the native
    // loop, which must submit the following row too.
    uint8_t group[0x800]{},service[0x2a00]{};
    memcpy(group,actor,sizeof actor);
    U orders[]={0x10000,0x10,0,0x20000,0x12,0,0x40,0x14,0},table[]={A(orders),3},members[]={A(actor),A(group)};
    Put(group,0,A(At(0x13394c0))); Put(group,0x228,A(group)); Put(group,0x230,A(group));
    Put(group,0x22c,A(At(0x13340e4))); Put(group,0x224,0x10); Put(group,0x444,A(action));
    Put(group,0x284,0); group[0x35b]=group[0x619]=0; group[0xb4]=group[0x6ac]=1;
    Put(group,0x48,0x41200000); Put(group,0x50,0x414c0000);
    Put(group,0x6b0,0x41200000); Put(group,0x6b8,0x41d00000);
    Put(group,0x6dc,A(table)); Put(group,0x6e8,0x30040); Put(group,0x6ec,0x30040);
    U cells[256]{},grid[16]={A(cells)},spatial[20]={A(root)},bounds[9]{};
    grid[2]=4; grid[3]=16; grid[5]=15; grid[8]=0x40000000; grid[9]=0x3f000000;
    grid[12]=grid[13]=0x42000000; grid[14]=A(root);
    for(U k=1;k<=6;++k) bounds[k]=0x42c80000;
    spatial[7]=A(bounds); spatial[9]=A(spatial);
    for(U va:{0x14decb0u,0x15afeb8u,0x15b3ee8u,0x15b7f18u,0x15bbf48u,0x15afe94u})
        *At(va)=0x80000000u;
    memcpy(service,armyManager,sizeof armyManager); Put(service,0,A(root));
    const U savedGrid=*reinterpret_cast<U*>(model+0xa4),savedSpatial=*reinterpret_cast<U*>(model+0xbc);
    const U threadIdImport=*At(0x1307178),ownerThread=*reinterpret_cast<U*>(root+4);
    if(!Replace(At(0x1307178),A(reinterpret_cast<void*>(&GetCurrentThreadId)))) { Check(false,"install owner id"); return; }
    Put(root,4,GetCurrentThreadId()); Put(root,0x281ac,A(surface));
    Put(model,0xb0,A(service)); Put(model,0xa4,A(grid)); Put(model,0xbc,A(spatial));
    Put(armyManager,0x260,2); Put(armyManager,0x264,A(members));
    digestStep(armyManager);
    Check(!*reinterpret_cast<U*>(retired+0x474) && *reinterpret_cast<U*>(actor+0x238)==1,
          "pending attack replaces and retires its tracker on both owners");
    Check(*reinterpret_cast<U*>(actor+0x1d8)==8 && *reinterpret_cast<U*>(actor+0x448)==0x3f800000,
          "formation charge publishes the selected order transition");
    Put(actor,0x444,0); Put(actor,0x218,A(clip));
    // The old target died while the tracker cooled down. No replacement
    // is due yet, so clear exactly one reference and decrement the timer.
    Put(retired,0x474,1); Put(actor,0x284,A(retired)); Put(actor,0x288,3);
    Put(actor,0x248,1); Put(actor,0x250,1); actor[0x234]=0;
    Put(armyManager,0x260,1);
    digestStep(armyManager);
    Check(!*reinterpret_cast<U*>(retired+0x474) && !*reinterpret_cast<U*>(actor+0x284) &&
          *reinterpret_cast<U*>(actor+0x288)==2,"lost tracker releases before the next search");
    Put(retired,0x474,1); Put(actor,0x284,A(retired)); Put(actor,0x224,0);
    Put(actor,0x1d8,9); Put(actor,0x2d4,A(At(0x1349298)));
    actor[0x35c]=actor[0x2e4]=actor[0x234]=0;
    digestStep(armyManager);
    Check(!*reinterpret_cast<U*>(retired+0x474),"a stop retires the old melee target once");
    // A pending controller takes the far arm even with a short endpoint.
    // Give it a single free wrapper, then retire the holder into idle.
    uint8_t move[0x700]{};
    U paths[0x710/4]={A(root)},request[0x70/4]{},polygons[24]{},lookup[16]{},cellData[2]{};
    U predicate=A(At(0x447880)),polygon[32]{},pathCell=A(polygon),pointHit=0;
    paths[0x170/4]=A(request); polygon[3]=A(&predicate);
    lookup[0]=A(cellData); lookup[3]=1; lookup[0x38/4]=A(root); lookup[0x3c/4]=A(polygons);
    polygons[0x4c/4]=1; polygons[0x50/4]=A(&pathCell);
    *At(0x14d0a7c)=0x80000000u; *At(0x14d0a70)=1; *At(0x14d0a78)=A(&pointHit);
    Put(model,0xb4,A(paths)); Put(model,0xb8,A(lookup));
    Put(model,0x7c,0x41800000); Put(model,0x80,0x41800000);
    Put(move,0,A(At(0x1333714))); Put(move,0x28,A(root)); Put(move,0x44,A(paths));
    move[0x30]=move[0xec]=move[0x2c4]=move[0x23c]=move[0x35b]=move[0x619]=move[0x118]=1;
    Put(move,0x228,A(move)); Put(move,0x22c,A(At(0x1333e3c))); Put(move,0x230,A(move));
    Put(move,0x284,A(retired)); Put(retired,0x474,1);
    Put(move,0x240,A(root)); Put(move,0x2c8,A(root)); Put(move,0x2cc,A(move));
    Put(move,0x2d4,A(At(0x13472a4))); Put(move,0x2dc,A(move+0x2cc)); Put(move,0x2e0,A(move+0x228));
    Put(move,0x394,A(root)); Put(move,0x514,A(fatigue)); Put(move,0x218,A(clip));
    Put(move,0x1e8,A(speed)); Put(move,0xf4,A(At(0x13338c4))); Put(move,0xf8,A(At(0x1454168)));
    Put(move,0x110,1); Put(move,0x2f4,0x41200000); Put(move,0x4f4,0x3f800000);
    Put(move,0x1d8,4); Put(move,0x308,4); Put(move,0x30c,4);
    members[0]=A(move);
    digestStep(armyManager);
    Check(!*reinterpret_cast<U*>(retired+0x474) &&
          *reinterpret_cast<U*>(move+0x39c)==A(request) && !paths[0x170/4] && request[2]==1,
          "pending controller consumes the one available direct wrapper");
    // Completed pursuit on a rider. 602EB0 must clear its pending
    // chance once even though the command/controller ran off-owner.
    uint8_t rider[sizeof move];
    memcpy(rider,move,sizeof rider);
    Put(rider,0,A(At(0x132ba04))); Put(rider,0x228,A(rider)); Put(rider,0x230,A(rider));
    Put(rider,0x2cc,A(rider)); Put(rider,0x2dc,A(rider+0x2cc)); Put(rider,0x2e0,A(rider+0x228));
    Put(rider,0x22c,A(At(0x1333ea4))); Put(rider,0x2d4,A(At(0x1348f7c))); Put(rider,0x248,A(move));
    Put(rider,0x1d8,0); Put(rider,0x220,2); Put(rider,0x390,6); Put(rider,0x39c,0);
    Put(rider,0x218,A(attackAnimations)); Put(rider,0x21c,A(orderWeights));
    Put(rider,0x110,0); rider[0x117]=1; rider[0x118]=0;
    Put(rider,0x254,1); Put(rider,0x258,0); Put(rider,0x694,0x447a0000); Put(rider,0x698,0x3f800000);
    rider[0x234]=rider[0x2e4]=0; rider[0x23c]=rider[0x35c]=1;
    members[0]=A(rider);
    digestStep(armyManager);
    Check(rider[0x234] && !*reinterpret_cast<U*>(rider+0x698),"completed rider publishes the terminal suffix");
    members[0]=A(move);
    // Timed-out travel: reapply the endpoint without an observer, leave
    // singleton 12, and execute the controller, fatigue and timer tails.
    uint8_t unit[0xe00]{},stats[0x100]{};
    U bonus=A(fatigue),classes[]={0,0,0,1,A(&bonus)},clock[16]={A(At(0x132b308)),A(root)};
    settings[0x2c0/4]=A(classes);
    Put(unit,0x2c,A(stats)); Put(unit,0x14,A(root)); unit[0xda4]=1;
    Put(move,0x1f0,A(unit)); Put(move,0x22c,A(At(0x1348b44))); Put(move,0x260,4);
    Put(move,0x390,4); Put(move,0x438,0x110); Put(move,0x410,0); Put(move,0x43c,0);
    Put(move,0xf8,A(At(0x1454198))); Put(move,0x134,7); Put(move,0x518,A(clock));
    move[0x35b]=move[0x619]=move[0x234]=move[0x118]=0;
    move[0x618]=move[0x23c]=move[0x414]=move[0x117]=1;
    digestStep(armyManager);
    Check(!*reinterpret_cast<U*>(move+0x134) && *reinterpret_cast<U*>(move+0x43c)==0x3dcccccdu && clock[2],
          "expired quiet travel resets the controller and advances both clocks");
    Put(move,0x1f0,0); Put(move,0x518,0);
    ++request[2];
    move[0x35b]=move[0x364]=move[0x234]=0;
    move[0x619]=move[0x18c]=1;
    Put(move,0x1d8,0); Put(move,0x22c,A(At(0x1348b44)));
    Put(service,0x14,2);
    digestStep(armyManager);
    Put(service,0x14,0);
    Check(request[2]==1 && !*reinterpret_cast<U*>(move+0x39c) &&
          *reinterpret_cast<U*>(move+0x22c)==A(At(0x133405c)),"secondary installs idle and retires exactly one wrapper");
    Put(model,0xb4,0); Put(model,0xb8,0);
    // A blocked 2FC release still consumes exactly one model draw after
    // the stage reservation. No projectile may pass the friendly.
    uint8_t blocker[0x700]{},muzzle[0x88]{},animations[0x14]{};
    U slot[]={1,A(muzzle)},clips[0x86]={A(slot)},timer[32]={A(At(0x132b308)),A(root)},shotHits[7]{};
    U link[]={8,17,0,A(blocker),0,0};
    Put(blocker,0,A(At(0x1333714))); Put(blocker,0x34,8); blocker[0x30]=blocker[0xec]=1;
    Put(blocker,0x48,0x41200000); Put(blocker,0x50,0x41900000);
    Put(blocker,0x54,0x41400000); Put(blocker,0x58,0x3f800000);
    for(auto& cell:cells) cell=A(link);
    *At(0x14deca4)=1; *At(0x14decac)=A(shotHits);
    Put(gun,0x48,0x41200000); Put(gun,0x4c,0x40900000); Put(gun,0x50,0x414c0000);
    Put(gun,0x258,0x41200000); Put(gun,0x25c,0x40900000); Put(gun,0x260,0x41d00000);
    Put(gun,0x218,A(animations)); Put(animations,16,A(clips));
    Put(gun,0x518,A(timer)); timer[0x20/4]=0xbf800000;
    members[0]=A(gun);
    const U seed=*reinterpret_cast<U*>(model+0x50);
    digestStep(armyManager);
    Check(gun[0x2ac] && gun[0x298] && *reinterpret_cast<U*>(gun+0x494)==A(link) &&
          *reinterpret_cast<U*>(model+0x50)==(seed*0x343fdu+0x269ec3u)*0x343fdu+0x269ec3u,
          "timer release observes the blocker after one ordered draw");
    Put(root,4,ownerThread); Put(root,0x281ac,0);
    Check(Replace(At(0x1307178),threadIdImport),"restore owner id");
    Put(model,0xb0,A(armyManager)); Put(model,0xa4,savedGrid); Put(model,0xbc,savedSpatial);
    Check(*reinterpret_cast<U*>(group+0x6e0)==0x30040 && !*reinterpret_cast<U*>(group+0x6ec),
          "clear formation order advances to the next row on both owners");
    Put(armyManager,0x260,0); Put(armyManager,0x264,0); Put(armyManager,0x198,0); Put(model,0x64,0);
    Put(root,0x2804c,0); Put(model,0x9c,0); Put(model,0xa0,0);
}
static U digestMovers[128];
static U __fastcall CollisionTick(void* current,void*,U out,U) {
    if(current!=model) ExitProcess(1);
    if(locoTickStage && !digestVisit) locoTickStage(armyManager);
    if(!digestVisit || model[0x58]==1) {
        if(collisionSite(armyManager,nullptr)!=0) ExitProcess(1);
    }
    if(digestVisit) {
        reinterpret_cast<float(__thiscall*)(void*)>(At(0x5fc070))(model+0x50);
        // The collision pass marked low serial 1. A different soldier with
        // that low word counts once, even when tick 2 revisits before 551A40.
        Put(armyManager,0x1f0,65538);
        digestVisit(digestTracker,digestActor,digestEnemy);
        // Exercise a cold and a warm publication across owners without
        // changing the collision/visit roster or its end-of-tick digest.
        U saved[7];
        memcpy(saved,armyManager+0x24c,sizeof saved);
        Put(armyManager,0x24c,_countof(digestMovers)); Put(armyManager,0x250,A(digestMovers));
        Put(armyManager,0x25c,_countof(digestMovers)); Put(armyManager,0x260,_countof(digestMovers));
        Put(armyManager,0x264,A(digestMovers));
        locoTickStage(armyManager);
        memcpy(armyManager+0x24c,saved,sizeof saved);
        if(model[0x58]==2) DigestStaticGuards();
    }
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static int CollisionFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config,const char* mode) {
    const bool slot=!strcmp(mode,"--collision-order"), fused=slot || !strcmp(mode,"--collision-fused");
    const bool digest=!strncmp(mode,"--tick-digest-",14);
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    root[0x2829C]=1; Put(armyManager,8,A(model)); Put(model,0x58,1);
    config.enabled_mask=KNTWR_COLLIDE; config.workers=!strcmp(mode,"--tick-digest-1") ? 1 : 3; config.main_thread_id=GetCurrentThreadId();
    if(digest) config.enabled_mask|=KNTWR_SOLDIER_TAIL;
    config.collide_flags=KNTWR_COLLIDE_CONTACT_WORKERS;
    uint8_t soft[sizeof locoGrid],terrain[sizeof locoGrid];
    U cells[1024]={},heights[1024][2]={};
    if(fused || digest) {
        memcpy(soft,locoGrid,sizeof soft); Put(soft,0,A(cells)); Put(model,0xa4,A(soft));
        memcpy(terrain,locoGrid,sizeof terrain); Put(terrain,0,A(heights)); Put(model,0x9c,A(terrain));
        const float scale[]={64.f,4.f},bounds[]={-64.f,-64.f,64.f,64.f,-64.f,-64.f,64.f,64.f};
        memcpy(terrain+0x1c,scale,sizeof scale); memcpy(model+0x74,bounds,sizeof bounds);
        config.enabled_mask|=KNTWR_LOCO;
        config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_QUIET;
        if(digest || !slot) config.loco_flags|=KNTWR_LOCO_GRID_INCREMENTAL;
        if(digest) config.loco_flags|=KNTWR_LOCO_CW_WORKERS;
    }
    constexpr U count=180,contacts=count/4*6;
    static uint8_t records[count][0x680],avoid[0x100],bits[0x2004];
    static uint8_t hosts[2][0x74c+0x2034];
    uint16_t keys[2][count];
    for(U i=0;i<2;++i) {
        Put(hosts[i],0x74c+0x2028,count);
        Put(hosts[i],0x74c+0x2030,A(keys[i]));
    }
    U registry[count],work[count],nodes[count][4][7]={};
    Put(avoid,0,A(At(0x1334234))); Put(avoid,0x90,A(bits)); Put(model,0xcc,A(avoid));
    U controller=A(At(0x1334218));
    for(U i=0;i<count;++i) {
        auto* r=records[i];
        registry[i]=work[i]=A(r);
        Put(r,0,A(At(0x1333714))); Put(r,0x28,A(root)); Put(r,0x2c,i); Put(r,0x30,1);
        if(!fused) { Put(r,0x388,A(hosts[(i/4)%2])); Put(r,0x1f0,A(r)); }
        // LAND movement regenerates flags and height from +34/+A4 and ages a nonzero label.
        Put(r,0x34,0x427); Put(r,0xa4,0x40400000); r[0xa1]=r[0xa3]=1;
        Put(r,0x628,A(&controller)); Put(r,0x62c,3);
        Put(r,0x38,0x21); Put(r,0x3c,UINT32_MAX); Put(r,0x44,1);
        // Empty-world activation reserves 256 memberships. Keep five four-cell
        // groups; center the other forty within one cell each (240 memberships).
        const float offset=slot && i>=20 ? 2.f : 0.f;
        const float fields[]={float(i/4%8)*8.f+.125f*float(i%4)+offset,0.f,float(i/32)*8.f+offset,3.f,.75f};
        memcpy(r+0x48,fields,sizeof(fields));
        Put(r,0x68,0x3f800000); Put(r,0x6c,0x3f800000);
        if(!(i%4)) { Put(r,0x80,0x3f800000); Put(r,0xd4,0x3d800000); Put(r,0x88,11+U(fused)); }
        Put(r,0xa8,A(nodes[i])); Put(r,0xb0,4);
        for(auto& node:nodes[i]) { node[0]=8; node[1]=i; node[2]=A(r+0x30); node[3]=A(r); }
        reinterpret_cast<void(__fastcall*)(void*)>(At(0x7efa80))(r);
    }
    if(!site) return 1;
    if(slot) {
        // Large installations must see an empty registry before the first creation.
        const U engine=*At(0x14A418C);
        *At(0x14A418C)=0;
        config.gameplay_flags=KNTWR_LARGE_BATTLE;
        if(BootstrapLargeRender() || start(&config)) return 1;
        kntwr_status pending{};
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(2))
            if(ReadState(state,pending) && pending.phase==KNTWR_WAITING_BATTLE) break;
        if(pending.phase!=KNTWR_WAITING_BATTLE) return 1;
        *At(0x14A418C)=engine;
        if(!WaitActive(state,config.enabled_mask)) return 1;
        armyManager[0x268]=1;
        std::reverse(work,work+count);
    }
    Put(armyManager,0x1f0,slot?65538u:count); Put(armyManager,0x24c,count); Put(armyManager,0x250,A(registry));
    Put(armyManager,0x25c,count); Put(armyManager,0x260,count); Put(armyManager,0x264,A(work));
    OrderTraceUnit roster;
    U contact[]={roster.unit,2,37,1}, pair[]={roster.unit,17,4}, host=A(hosts[0]);
    U pending[3]{};
    uint8_t enemy[0x680]{};
    if(digest) {
        static uint8_t movers[_countof(digestMovers)][0x680];
        static U links[_countof(digestMovers)][4][7];
        for(U i=0;i<_countof(digestMovers);++i) {
            auto* a=movers[i];
            digestMovers[i]=A(a);
            memcpy(a,records[i],sizeof movers[i]);
            Put(a,0x388,0); Put(a,0x1f0,0);
            a[0xec]=1;
            const float pose[]={-58.f+float(i%8)*4.f,0.f,-58.f+float(i/8)*4.f,0.f,.125f};
            memcpy(a+0x48,pose,sizeof pose);
            Put(a,0xa8,A(links[i])); Put(a,0xac,0);
            for(auto& node:links[i]) { node[0]=8; node[1]=i; node[2]=A(a+0x30); node[3]=A(a); }
            reinterpret_cast<void(__fastcall*)(void*)>(At(0x7efa80))(a);
        }
        digestTracker=host+0x74c; digestActor=registry[0]; digestEnemy=A(enemy);
        Put(hosts[0],0x74c+4,1); Put(hosts[0],0x74c+12,A(pending));
        memcpy(enemy,records[1],sizeof enemy);
        Put(enemy,0x2c,65537); Put(enemy,0x44,2); Put(enemy,0x1f0,roster.unit);
        roster.u[0xa8c/4]=1; roster.u[0xa90/4]=A(contact);
        roster.u[0xab0/4]=1; roster.u[0xab4/4]=A(&host);
        Put(hosts[0],0x74c+0x18,1); Put(hosts[0],0x74c+0x1c,A(pair));
        roster.Begin();
        Put(armyManager,0x84,1); Put(armyManager,0x88,A(&roster.sidePtr));
        roster.u[0x2cc/4]=count; roster.u[0x2d0/4]=A(registry);
        roster.u[0x930/4]=1; roster.u[0x398/4]=A(At(0x1321ca4)); roster.u[0x3bc/4]=0x42f00000;
        Put(records[0],0x5b8,registry[1]);
        roster.u[0xda8/4]=0x40a00000;
        roster.u[0x194/4]=4;
        Put(model,0x50,17);
    }
    if(!slot && (start(&config) || !WaitActive(state,config.enabled_mask))) return 1;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    if(digest) {
        digestVisit=reinterpret_cast<decltype(digestVisit)>(base+SystemCloneOffset(KNTWR_CLONE_QUERY_52EDB0));
        digestStep=reinterpret_cast<decltype(digestStep)>(ResidentBinding(base,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+6));
        digestOwner=GetCurrentThreadId();
        if(!digestStep) return 1;
        reinterpret_cast<float(__thiscall*)(void*)>(At(0x5fc070))(model+0xfb8);
    }
    collisionSite=reinterpret_cast<decltype(collisionSite)>(ResidentBinding(base,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+5));
    if(fused || digest) locoTickStage=reinterpret_cast<decltype(locoTickStage)>(ResidentBinding(base,KNTWR_CLONE_ACTIVE,KNTWR_BIND_SITE_CALL_0+13));
    if(!collisionSite || ((fused || digest) && !locoTickStage)) return 1;
    BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_TICK),A(reinterpret_cast<void*>(&CollisionTick)));
    uint8_t out[3]{};
    Check(!SyncTaskCall(model,out),"installed collision tick drains with diagnostics off");
    if(digest) {
        Check(pending[0]==roster.unit && pending[1]==1,"high serial counts despite a marked low alias");
        Put(model,0x58,2);
        if(!strcmp(mode,"--tick-digest-migrate")) {
            SyncTickCall call{model,out,{},0,true};
            HANDLE thread=CreateThread(nullptr,0,&SyncTickThread,&call,0,nullptr);
            if(!thread || WaitForSingleObject(thread,5000)!=WAIT_OBJECT_0) return 1;
            CloseHandle(thread);
            Check(call.thread && call.thread!=GetCurrentThreadId(),"second installed tick ran on a different owner");
        } else Check(!SyncTaskCall(model,out),"second installed tick runs on the original owner");
        if(pending[1]!=1) fprintf(stderr,"%s: pending count after tracker revisit = %u\n",mode,pending[1]);
        Check(pending[1]==1,"tracker remembers the high serial across the tick boundary");
        *At(0x14A418C)=0; // unpublish the synthetic world before retiring full-serial hooks
    }
    if(slot) {
        capacityExpectedFrees=0;
        if(!CapacityPrepareDestruction(false)) return 1;
        *At(0x14A418C)=0;
        CapacityDestructionThread(nullptr);
        Check(!capacityDtorErrors,"large collision model destruction completes");
    }
    Check(!stop(nullptr),"installed collision runtime retires");
    kntwr_status snapshot{};
    Check(ReadState(state,snapshot) && snapshot.collide_words[1]==1 && snapshot.collide_words[10]==contacts,
          "installed solver runs exactly one stage and selects all contacts");
    if(digest) {
        Check(snapshot.pool_tail_words[0] && snapshot.pool_tail_words[1+6] && snapshot.pool_tail_words[1+7],
              "installed digest tick publishes owner and team dispatch evidence");
        Check(snapshot.loco_motion_words[0]==2 && !snapshot.loco_motion_words[1] &&
              snapshot.loco_motion_words[2]>0,"warm movement retains footprints after owner migration");
        Check(snapshot.loco_stream_words[0]==2 && !snapshot.loco_stream_words[1],
              "both owners use the same quiet streaming pass");
        const U* windows=snapshot.soldier_window_words;
        if(windows[2*KNTWR_WINDOW_shove_uses]!=1 || windows[2*KNTWR_WINDOW_shove_fallbacks]!=2)
            fprintf(stderr,"%s: response worker=%u native=%u\n",mode,windows[2*KNTWR_WINDOW_shove_uses],windows[2*KNTWR_WINDOW_shove_fallbacks]);
        Check(windows[2*KNTWR_WINDOW_shove_uses]==1 && windows[2*KNTWR_WINDOW_shove_fallbacks]==2,
              "completed static admits on both owners, cold and constructing guards stay native");
        Check(snapshot.soldier_ordered_words[4*KNTWR_ORDERED_active_uses]==3 &&
              snapshot.soldier_recovery_words[2]==1,
              "existing fire uses the prepared selector and release with ordered timing off");
        Check(snapshot.soldier_recovery_words[0]==1,"lost tracker cooldown advances on the worker path");
        Check(snapshot.soldier_path_words[2*KNTWR_PATH_follow]==1,"rider pursuit runs on the worker path");
        Check(snapshot.soldier_ordered_words[4*KNTWR_ORDERED_attack_uses]==3 &&
              snapshot.soldier_row_words[4]==1 && snapshot.soldier_row_words[6]==1,
              "pending melee, stop, move replacement and misfire finish on workers");
        Check(snapshot.soldier_compact_words[2*KNTWR_COMPACT_quiet_workers]==1,
              "expired quiet travel used the private controller path");
        Check(snapshot.soldier_gate_words[4*KNTWR_GATE_secondary_uses]==1 &&
              snapshot.soldier_gate_words[4*KNTWR_GATE_route_uses]==1,
              "controller and secondary both run on the worker path");
        Check(snapshot.soldier_ordered_words[4*KNTWR_ORDERED_formation_uses]==1 &&
              snapshot.soldier_gate_words[4*KNTWR_GATE_formation_turn]==1,
              "formation fires through its prepared ray with ordered timing off");
    }
    // With movement installed the collision stage can also publish a cold grid.
    const bool published=fused || digest;
    Check(snapshot.collide_effect_words[11]==U(published) && snapshot.collide_effect_words[12]==U(!published),
          "only the published grid allows fused gather");
    Check(snapshot.collide_packet_words[0]==U(published) && snapshot.collide_packet_words[1]==U(!published),
          "installed packet scan uses compact rows only with the published grid");
    Check(snapshot.collide_fold_words[0]==U(published) && snapshot.collide_fold_words[1]==U(!published) &&
          snapshot.collide_fold_words[2]==(published?contacts:0),"folded stream commits every selected contact once");
    Check(snapshot.contact_batch_words[0]==U(published) && snapshot.contact_batch_words[1]==U(!published) &&
          (snapshot.contact_batch_words[2]!=0)==published,"registered order folds reciprocal visits on installed owned ticks only");
    if(published && !slot) {
        const auto* projection=snapshot.collide_projection_words;
        Check(projection[0]==1 && !projection[1] && projection[2] && projection[4]==contacts,
              "installed collision reuses signed footprints and emits tracker rows during prediction");
    } else Check(snapshot.collide_projection_words[1]==1,"unsigned grids retain the full gather");
    Check(snapshot.collide_phase_words[6]==1 && snapshot.collide_phase_words[7]==contacts &&
          snapshot.collide_phase_words[9]==contacts && !snapshot.collide_phase_words[10] &&
          snapshot.collide_effect_words[0]==contacts && !snapshot.collide_effect_words[1] &&
          !snapshot.collide_effect_words[2] && snapshot.collide_effect_words[10]>=2 &&
          snapshot.collide_contact_words[29]==contacts,"installed solver drains all LAND log chunks");
    const U* pipeline=snapshot.collide_pipeline_words;
    const U* tail=snapshot.collide_tail_words;
    if(slot) Check(snapshot.collide_order_words[0]==1 && !snapshot.collide_order_words[1] &&
                    snapshot.collide_order_words[2]==count && !armyManager[0x268] && !memcmp(work,registry,sizeof work),
                    "installed full-ID rebuild publishes every primary slot in registry order");
    Check(tail[8]+tail[9]==1 && tail[11]+tail[12]==1 && tail[14]>=tail[13] && tail[17]>=tail[16] &&
          tail[20]==tail[27]+tail[29],"installed solver records chunk occupancy and exclusive slow-stage costs");
    U between=0,dispatches=0,wall=0,chunks=0;
    for(U i=22;i<32;++i) between+=pipeline[i];
    for(U i=32;i<KNTWR_COLLIDE_PIPELINE_WORDS;i+=3) {
        dispatches+=pipeline[i]; wall+=pipeline[i+1]; chunks+=pipeline[i+2];
    }
    // 270 contacts do not fit the 256-membership activation's retired CSR scratch.
    Check(pipeline[16]==U(!slot) && pipeline[17]==U(slot) && pipeline[18]==U(!slot) && pipeline[32+11*3]==U(slot),
          "installed solver fuses validation or uses one bounded dispatch on the smaller arena");
    Check(between==pipeline[9] && dispatches==pipeline[6] && wall==pipeline[7] &&
          chunks==snapshot.collide_words[22]+snapshot.collide_words[23],
          "installed solver partitions all owner and pool work");
    U measured=0,joined=0;
    for(U i=0;i<KNTWR_COLLIDE_STALL_WORDS;i+=KNTWR_COLLIDE_STALL_STRIDE) {
        const U* row=snapshot.collide_stall_words+i;
        measured+=row[1]; joined+=row[5];
        Check(row[6]<=row[5] && row[5]<=row[1] && row[3]<=row[0]*config.workers,
              "collision final join fits inside owner wait and every worker contributes at most one wake");
    }
    Check(measured==wall && joined==pipeline[8],"collision cohort timing partitions dispatch wall and owner wait");
    const U* worst=snapshot.collide_worst_words+26;
    U dispatchWall=0,helperless=0;
    for(U j=0;j<worst[4] && j<KNTWR_COLLIDE_WORST_DISPATCHES;++j) {
        const U* d=worst+6+4*j;
        dispatchWall+=d[2]; helperless+=!d[1];
        Check(d[0]<13 && d[1]<=config.workers && d[1]<=d[3],"each participant claimed at least one dispatch chunk");
    }
    Check(worst[3]==contacts && worst[4]==pipeline[6] && worst[5]==helperless && dispatchWall==wall,
          "retained dispatch prefix accounts for the complete installed solver call");
    Check(pipeline[0]==1 && !pipeline[1] && pipeline[4]<contacts &&
          pipeline[7]+pipeline[9]==snapshot.collide_words[16] && pipeline[8]<=pipeline[7] &&
          pipeline[13]==(fused?0u:contacts) && pipeline[14]==(fused?contacts:0u),
          "installed collision partitions stage time and drains in-capacity tracker runs");
    if(!fused) Check(snapshot.collide_contact_words[45]==count,"exactly one tracker append per serial");
    Check(records[3][0x40]==1 && records[3][0x88]==11,"installed solver commits processed bytes and labels");
    if(failures) fprintf(stderr,"collision source=%u refusal=%u issue=%u contacts=%u logged=%u label=%u grid builds=%u\n",
        snapshot.collide_source_words[0],snapshot.collide_source_words[3],snapshot.collide_words[32],snapshot.collide_words[10],
        snapshot.collide_effect_words[0],records[3][0x88],snapshot.loco_grid_v2_words[3]);
    return failures ? 1 : 0;
}
static void BindOwnedImage(U* import) {
    Check(Replace(import,A(reinterpret_cast<void*>(&TestModule))),"install owned-image identity fixture");
    Put(engine,0xf8,A(root)); Put(root,8,A(model)); Put(model,0,A(root));
    Put(model,0xB0,A(armyManager)); Put(armyManager,0,A(root)); BindLocoScene(true);
    *At(0x14a418c)=A(engine);
    Check(RedirectImage(0x444b40,reinterpret_cast<const void*>(&TestAllocate)) &&
          RedirectImage(0xff7ef0,reinterpret_cast<const void*>(&TestFree)),"install owned-image allocation probes");
    Check(InstallAllocatorTlsFixture(),"bind executable CRT TLS lookup to the owned-process TLS block");
}
static U remainderCalls[24],remainderCount;
static U __fastcall RemainderReceiver(void* self) {
    if(remainderCount<_countof(remainderCalls)) remainderCalls[remainderCount++]=A(self);
    if(self==model+0x404) {
        // Force a process soft fault inside the avoidance call, not between ticks.
        auto* page=static_cast<volatile U*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        Check(page!=nullptr,"allocate process fault fixture");
        if(page) { *page=1; VirtualFree(const_cast<U*>(page),0,MEM_RELEASE); }
    }
    if(self==model+0x400 || self==model+0x404 || self==armyManager) {
        LARGE_INTEGER frequency,start,now;
        QueryPerformanceFrequency(&frequency); QueryPerformanceCounter(&start);
        do { QueryPerformanceCounter(&now); } while(now.QuadPart-start.QuadPart<frequency.QuadPart/1000);
    }
    return 0;
}
static U __fastcall RemainderCurve(void* self,void*,U out,U timeBits) {
    U values[]={A(self),timeBits,3,4,5};
    memcpy(reinterpret_cast<void*>(out),values,sizeof values);
    return out;
}
// Keep pointers identical between runs: compare the entire live arena including
// free-list links, sorted queues, ordered tracker entries and every soldier byte.
static int AvoidanceOracle(kntwr_stop_fn stop,volatile kntwr_status* state,U flags,bool large) {
    const bool off=(flags&KNTWR_NO_AVOIDANCE)!=0;
    constexpr U count=192, members=2*count+2;
    struct World {
        uint8_t manager[0x100],soldier[members][0x680],host[0x74C+0x2034],second[0x74C+0x2034],groups[count+2][0x50];
        U bitmap[0x8004/4],active[count+2],pending[count+2],queue[count*2],pairs[count*2][3],secondary,side[3];
        U vtable[64],actions[8],actionTable[16],actionRows[1500];
        uint8_t combat[0x100],fights[2][0x3fc];
        U combatQueue[6],combatPairs[6][3],combatPending[2],combatBits[0x2004/4];
        uint8_t running[0x3fc],animation[0x100],frames[8][0x48],unit[0xe00],combatHost[0x74C+0x2034];
        uint8_t fighter[5][0x680];
        U activeFight,unitVt,notice[32],matrix[3]; uint16_t entries[5];
        uint16_t keys[members],otherKeys[members];
    };
    static World live,seed,expected;
    auto& w=live;
    auto* bits=large ? *reinterpret_cast<U**>(model+0xC4) : w.bitmap;
    if(large) Put(armyManager,0x1F0,127713);
    Put(model,0xCC,A(w.manager)); Put(model,0x100,0);
    Put(w.manager,0,A(At(0x1334234))); Put(w.manager,4,A(root)); Put(w.manager,0x90,A(bits));
    Put(w.manager,0x10,2*count); Put(w.manager,0x14,2*count); Put(w.manager,0x18,A(w.queue));
    Put(w.manager,0x70,count+2); Put(w.manager,0x78,A(w.active));
    Put(w.manager,0x84,count+2); Put(w.manager,0x8C,A(w.pending)); Put(w.manager,0xF4,A(w.groups));
    Put(w.manager,0x9C,1); Put(w.manager,0xA0,1); Put(w.manager,0xA4,A(&w.secondary));
    Put(w.host,0x74C+0x2028,members); Put(w.host,0x74C+0x2030,A(w.keys));
    Put(w.second,0x74C+0x2028,members); Put(w.second,0x74C+0x2030,A(w.otherKeys));
    w.vtable[6]=A(At(0x4470B0)); w.vtable[0xE8/4]=w.vtable[0xEC/4]=w.vtable[0xF0/4]=A(At(0x462CB0));
    w.actions[0]=A(w.actionTable); w.actionTable[0x2C/4]=A(w.actionRows);
    for(U i=0;i<members;++i) {
        auto s=w.soldier[i];
        Put(s,0,A(w.vtable)); Put(s,0x28,A(root)); Put(s,0x2C,large ? 127713-members+i : i+1);
        if(large && i==3) Put(s,0x2C,127713-members+2-65536); // low alias of member 2 on the same tracker
        Put(s,0x388,A(i%8?w.host:w.second)); Put(s,0x1F0,A(w.host));
        Put(s,0x50,i&1 ? 0x3F800000 : 0); Put(s,0x58,0x3F800000); Put(s,0x64,i&1 ? 0x8000 : 0);
        Put(s,0x1E8,A(w.actionRows)); Put(s,0x218,A(w.actions)); Put(s,0x10C,0x3F800000); Put(s,0x190,0x3F800000);
        s[0xEC]=s[0x110]=s[0x117]=s[0x118]=1;
    }
    for(U i=0;i<count;++i) {
        Put(w.groups[i],0,A(w.groups[i+1]));
        for(U j=0;j<2;++j) {
            auto pair=w.pairs[2*i+j];
            pair[0]=A(w.soldier[2*i]); pair[1]=A(w.soldier[j ? 2*count : 2*i+1]);
            pair[2]=(j ? 0x40000000 : 0x3F800000)+i;
            w.queue[2*count-1-2*i-j]=A(pair);
        }
    }
    // The one-member queue references a soldier also seen by an ordinary pair.
    w.side[0]=A(w.soldier[2*count]); w.side[1]=A(w.soldier[1]); w.secondary=A(w.side);
    const auto native=reinterpret_cast<void (__thiscall*)(void*)>(At(0x66E770));
    // Static angle initialization is normally performed by the game's CRT.
    *reinterpret_cast<uint16_t*>(At(0x150FBC4))=0x8000;
    U foreign[5]; memcpy(foreign,At(0x1334234),sizeof foreign);
    if(!large) {
        // Stop at the downstream combat activation boundary: use the engine's
        // reject leaf so the native release still owns the freelist and bitmap.
        w.vtable[0x98/4]=*reinterpret_cast<U*>(At(0x1333714+0x98)); // 65B0A9: LAND member lookup during release
        if(!RedirectImage(0x664E80,At(0x447880))) return 1;
        Put(model,0xA4,A(locoGrid)); Put(locoGrid,0x20,0x40800000); // 61C711: double the grid cell width
        Put(model,0xC8,A(w.combat));
        Put(w.combat,0,A(At(0x1334274))); Put(w.combat,4,A(root)); Put(w.combat,0x90,A(w.combatBits));
        Put(w.combat,0x10,6); Put(w.combat,0x14,6); Put(w.combat,0x18,A(w.combatQueue));
        Put(w.combat,0x84,2); Put(w.combat,0x8c,A(w.combatPending));
        Put(w.combat,0x94,A(w.fights[0])); Put(w.fights[0],0,A(w.fights[1]));
        // An already running combat animation has two active members and
        // three reserves, all writing the same native unit tracker.
        w.activeFight=A(w.running);
        Put(w.combat,0x70,1); Put(w.combat,0x74,1); Put(w.combat,0x78,A(&w.activeFight));
        Put(w.running,0,A(At(0x1334250))); Put(w.running,4,A(root));
        Put(w.running,0x24,5); Put(w.running,0x28,5); Put(w.running,0x38,2); Put(w.running,0x48,3);
        Put(w.running,0x64,A(w.animation)); Put(w.animation,0xd4,8); Put(w.animation,0xd8,A(w.frames));
        w.running[0x9c]=w.running[0x9e]=w.running[0x3f4]=1;
        Put(w.running,0xa8,0x4e800000); Put(w.running,0x3e8,0x41000000); Put(w.running,0x3e4,A(w.actionRows));
        Put(w.unit,0x1e8,A(w.notice)); Put(w.unit,0x1ec,A(w.unit));
        Put(w.unit,0xc78+4,A(w.unit)); w.unit[0xc78+0xb4]=1;
        w.unitVt=A(At(0x57e910)); Put(w.unit,0x10,A(&w.unitVt)); w.vtable[0x9c/4]=A(At(0x461180));
        Put(w.combatHost,0x74c+4,1); Put(w.combatHost,0x74c+12,A(w.matrix));
        Put(w.combatHost,0x74c+0x2028,5); Put(w.combatHost,0x74c+0x2030,A(w.entries));
        for(U i=0;i<5;++i) {
            auto* member=w.fighter[i]; memcpy(member,w.soldier[48+i],sizeof w.fighter[i]);
            Put(member,0x2c,members+1+i);
            Put(w.running,0x10+4*i,A(member)); Put(w.running,i<2?0x30+4*i:0x3c+4*(i-2),A(member));
            Put(member,0x44,i==1?2:1); Put(member,0x1f0,A(w.unit)); Put(member,0x388,A(w.combatHost));
        }
        const U pairs[][2]={{0,1},{2,3},{2,4},{5,4},{6,5},{6,7}};
        for(U i=0;i<6;++i) {
            auto pair=w.combatPairs[i];
            pair[0]=A(w.soldier[pairs[i][0]]); pair[1]=A(w.soldier[pairs[i][1]]);
            pair[2]=0x3F800000+i;
            w.combatQueue[5-i]=A(pair);
        }
    }
    for(U stage=0;stage<5;++stage) {
        if(stage==1) {
            for(U i=0;i<count;i+=3) Put(w.groups[i],0x30,0);
            // Already visited; a full host must hand off its untouched suffix,
            // without fencing the other host or duplicating a low-u16 alias.
            Put(w.second,0x74C+0x2028,*reinterpret_cast<U*>(w.second+0x74C+0x202C));
        }
        if(stage==2) Put(w.soldier[2],0x224,0x14); // retire after the first tracker visit
        if(stage==3) w.vtable[0xE8/4]=A(At(0x444B60)); // unrecognized virtual: serial active pass
        if(stage==4) Put(w.manager,0,A(foreign)); // same entry, unrecognized table: full original
        seed=w;
        if(!large) native(w.combat);
        native(w.manager);
        expected=w;
        w=seed;
        if(large) {
            memcpy(expected.bitmap,bits,sizeof w.bitmap);
            memcpy(bits,w.bitmap,sizeof w.bitmap);
        }
        uint8_t out[3]={}; model[0x140]=1;
        Check(!SyncTaskCall(model,out),"installed avoidance tick returned");
        if(large) memcpy(w.bitmap,bits,sizeof w.bitmap);
        // 61C51B writes only a u16 heading at pose+C. The 16-byte copy
        // at 6756DB includes two uninitialized stack padding bytes at +E.
        // They vary even between two native calls on different stacks.
        if(!large) w.running[0x76]=w.running[0x77]=expected.running[0x76]=expected.running[0x77]=0;
        if(memcmp(&w,&expected,sizeof w)) {
            const auto *a=reinterpret_cast<const uint8_t*>(&w),*b=reinterpret_cast<const uint8_t*>(&expected);
            for(U i=0;i<sizeof w;++i) if(a[i]!=b[i]) {
                fprintf(stderr,"combat/avoidance stage %u: first changed byte %x (group+%x), got %02x expected %02x\n",stage,i,i-U(offsetof(World,running)),a[i],b[i]); break;
            }
        }
        Check(!memcmp(&w,&expected,sizeof w),"model+CC matches native sort, groups, forces, trackers and reverse retirements");
        if(!stage) Check(w.active[count-1] && w.keys[0] && *reinterpret_cast<U*>(w.soldier[0]+0x628),
                         "native avoidance fixture publishes active member moves and a shared tracker");
    }
    if(large) {
        // Release the embedded tracker through its installed destructor. Keep
        // the native bit set: at a recycled address it belongs to page zero.
        U tracker[0x2034/4]={};
        uint16_t dirty[2]={};
        tracker[0x2028/4]=2; tracker[0x2030/4]=A(dirty);
        const auto visit=reinterpret_cast<void (__thiscall*)(void*,void*,void*)>(At(0x52EDB0));
        visit(tracker,w.soldier[0],w.soldier[1]);
        visit(tracker,w.soldier[0],w.soldier[1]);
        Check(tracker[0x202C/4]==1,"installed tracker deduplicates the high serial before release");
        tracker[0x2030/4]=0; // test-owned dirty storage, not a native allocation
        reinterpret_cast<void (__thiscall*)(void*)>(At(0x521A10))(tracker);
        tracker[0x2030/4]=A(dirty);
        visit(tracker,w.soldier[0],w.soldier[1]);
        Check(tracker[0x202C/4]==2 && dirty[0]==dirty[1],
              "installed tracker destructor retires a high mark before same-address reuse");
        capacityExpectedFrees=0;
        if(!CapacityPrepareDestruction(false)) return 1;
        *At(0x14A418C)=0;
        CapacityDestructionThread(nullptr);
        Check(!capacityDtorErrors,"owned avoidance bitmap retired through installed 51F150");
    }
    kntwr_status snapshot{};
    Check(!stop(nullptr) && ReadState(state,snapshot),"avoidance counters retained at shutdown");
    const U* stats=snapshot.avoidance_words;
    if(off) Check(!stats[0] && !stats[4] && !stats[8],"opt-out routes to the original virtual call");
    else {
        Check(stats[0]==4 && stats[2]==1 && stats[4]==3 && stats[6]==1,
              "installed avoidance runs both worker passes and preserves both native fallback boundaries");
        const U* trackers=snapshot.avoidance_tracker_words;
        const U* groups=snapshot.group_words;
        if(!large && !(flags&KNTWR_NO_COMBAT_VISITS))
            Check(snapshot.contact_batch_words[9]==5 && snapshot.contact_batch_words[11] &&
                  snapshot.contact_batch_words[12] && snapshot.contact_batch_words[13],
                  "active combat folds repeated visits after each host's first ordered effect");
        Check(groups[0]==1 && groups[2]==3 && groups[4]==count &&
              (large ? groups[8]==5 : groups[6]==5 && groups[10]>=4 && !groups[12]),
              "installed group births and indexed joins preserve sorted native combat probes and release");
        Check(trackers[6]+trackers[8]==stats[14],"every tracker visit is accounted for once");
        if(flags&KNTWR_NO_AVOIDANCE_TRACKERS)
            Check(!trackers[0] && !trackers[6] && trackers[8]==stats[14],"tracker opt-out keeps the owner loop");
        else Check(trackers[0]==3 && !trackers[2] && trackers[4]==6 && trackers[6]>2*count && trackers[8] && trackers[12]==2,
                   "two host chains execute in the move dispatch; only the full tracker stops");
        const U* reasons=snapshot.avoidance_refusal_words;
        Check(!reasons[0] && reasons[2]==1 && reasons[18]==1 && reasons[22]==reasons[24],
              "foreign manager and opaque member each charge only their own fallback boundary");
        Check(stats[8]==count && stats[10]==count*(count-1) && !stats[12] && stats[14] && stats[16]>count/3,
              "full pending groups bypass the quadratic scan without suppressing trackers or retirements");
        const U* rows=stats+2*KNTWR_AVOIDANCE_COUNTER_COUNT;
        Check(rows[0]==4 && rows[6]==2*count && rows[12+6]==2*count && rows[12*2+6]==count &&
              rows[12*3+6]==1 && rows[12*6+6]>=count && rows[12*7]==3 && rows[12*8]==1,
              "avoidance phase items distinguish input, creation, secondary and surviving moves");
        if(failures) fprintf(stderr,"avoidance uses=%u fallback=%u active=%u serial=%u scans=%u probes=%u trackers=%u retired=%u moves=%u\n",
            stats[0],stats[2],stats[4],stats[6],stats[8],stats[10],stats[14],stats[16],rows[12*6+6]);
    }
    return failures ? 1 : 0;
}
// Run the installed orbit scan, movement gate and combat installer. Only the
// intervening battle tick is replaced: the order and the world stay stationary.
static U orbitMount;
static U __fastcall OrbitTick(void*,void*,U out,U) {
    if(!*reinterpret_cast<uint8_t*>(orbitMount+0x2c4)) {
        U move[11]{};
        move[7]=1; move[8]=0x40900000; // run at 4.5
        using Move=void (__fastcall*)(U,U,const U*);
        reinterpret_cast<Move>(*At(0x132ba04+0x188))(orbitMount,0,move);
    }
    memset(reinterpret_cast<void*>(out),0,3);
    return out;
}
static int CavalryRelocation(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,kntwr_config config) {
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    if(!site) return 1;
    config.enabled_mask=KNTWR_CAVALRY_ORBIT;
    config.main_thread_id=GetCurrentThreadId();
    root[0x2829c]=1;
    Put(model,0xb0,A(armyManager)); Put(armyManager,8,A(model));
    const float bounds[]={-512.f,-512.f,512.f,512.f};
    memcpy(model+0x84,bounds,sizeof bounds);
    U flat[10]{},sample[2]{};
    flat[0]=A(sample); Put(model,0x9c,A(flat));
    struct Scenario {
        OrderTraceUnit roster;
        U target[1024]{},mount[0x700/4]{},enemy[0x700/4]{},category[8]{};
        U units[2]={roster.unit,A(target)},own=A(mount),other=A(enemy),square=A(At(0x132b5fc)); // +D8 returns true
    };
    static Scenario worlds[4];
    U first=0,decision[2]{};
    for(U i=0;i<_countof(worlds);++i) {
        auto& w=worlds[i];
        auto& r=w.roster;
        r.Begin();
        Put(armyManager,0x84,1); Put(armyManager,0x88,A(&r.sidePtr));
        r.army[0xf0/4]=2; r.army[0xf4/4]=A(w.units);
        r.u[0x2c/4]=A(w.category); r.u[0x930/4]=1; r.u[0x938/4]=1;
        r.u[0x398/4]=A(At(0x1324080)); r.u[0x39c/4]=123; r.u[0x3bc/4]=A(w.target);
        r.u[0xaa0/4]=w.target[0xaa0/4]=1;
        r.u[0x2cc/4]=w.target[0x2cc/4]=1;
        r.u[0x2d0/4]=A(&w.own); w.target[0x2d0/4]=A(&w.other);
        r.u[0x2f8/4]=w.target[0x2f8/4]=0x3f800000;
        w.target[0xae8/4]=1; w.target[0xae0/4]=A(&w.square);
        orbitMount=w.own;
        w.mount[0]=A(At(0x132ba04)); w.mount[0x30/4]=1; w.mount[0x48/4]=0x42c80000;
        w.mount[0x1f0/4]=r.unit; w.mount[0x228/4]=w.own; w.mount[0x2c8/4]=A(model);
        // Rewind before activation: an in-world rewind ends the current epoch.
        Put(model,0x58,2613);
        config.workers=i%2 ? 3 : 1;
        if(start(&config) || !WaitActive(state,config.enabled_mask)) return 1;
        const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
        BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_TICK),A(reinterpret_cast<void*>(&OrbitTick)));
        U probe=0;
        for(U n=0;n<=40;++n) {
            Put(model,0x58,2613+n);
            uint8_t out[3]{};
            if(i%2 && n>=25) {
                SyncTickCall task{model,out,{},0,true};
                HANDLE thread=CreateThread(nullptr,0,&SyncTickThread,&task,0,nullptr);
                if(!thread || WaitForSingleObject(thread,5000)!=WAIT_OBJECT_0) return 1;
                CloseHandle(thread);
            } else if(SyncTaskCall(model,out)) return 1;
            const U vt=w.mount[0x22c/4];
            if(vt==A(At(0x1333e3c))) {
                probe=2613+n;
                Check(w.mount[0x248/4]==1 && w.mount[0x24c/4]==A(w.target),"probe acquired the same square");
                break;
            }
            Check(vt==A(At(0x1348b44)) && w.mount[0x248/4],"mounted gate installed an orbit waypoint");
            if(!i && !n) { decision[0]=w.mount[0x248/4]; decision[1]=w.mount[0x250/4]; }
            Check(w.mount[0x248/4]==decision[0] && w.mount[0x250/4]==decision[1],"relocation preserves the orbit waypoint");
        }
        if(!i) first=probe;
        if(probe!=first || !probe) fprintf(stderr,"cavalry probe: unit=%08x first=%u actual=%u\n",r.unit,first,probe);
        Check(probe>=2638 && probe<=2653 && probe==first,"relocation preserves the first combat probe tick");
        if(stop(nullptr)) return 1;
    }
    return failures ? 1 : 0;
}
static int TickRemainderFixture(kntwr_start_fn start,kntwr_stop_fn stop,volatile kntwr_status* state,
                                kntwr_config config,bool mismatch) {
    config.enabled_mask=config.workers ? KNTWR_COLLIDE : KNTWR_CAVALRY_ORBIT;
    config.main_thread_id=GetCurrentThreadId();
    root[0x2829C]=1; Put(armyManager,8,A(model)); Put(model,0x58,1);
    kntwr_status snapshot{};
    if(mismatch) {
        const U task=*At(0x132E954),entry=*At(0x57DF40);
        const uint8_t wrongSlot=8;
        if(!CavalryPatchBytes(0x57DFAC,&wrongSlot,1) || start(&config)) return 1;
        Check(CavalryWaitFailed(state,snapshot) && snapshot.error==4 && !snapshot.active_mask &&
              *At(0x132E954)==task && *At(0x57DF40)==entry && (*At(0x57DFAC)&255)==wrongSlot,
              "changed model+C8 virtual call refuses the clone before installing tick or task routes");
        stop(nullptr);
        return failures ? 1 : 0;
    }
    const auto site=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(runtimeModule,"kntwr_site_callee"));
    const auto trace=reinterpret_cast<volatile kntwr_trace_ring*>(GetProcAddress(runtimeModule,"kntwr_trace"));
    if(!site || !trace) return 1;
    const bool large=(config.gameplay_flags&KNTWR_LARGE_BATTLE)!=0;
    if(large) {
        const U engine=*At(0x14A418C);
        *At(0x14A418C)=0;
        neighborCallee=site;
        for(auto& pin:neighborPins) memcpy(pin.stock,At(pin.va),pin.span);
        if(BootstrapLargeRender() || start(&config) ||
           !WaitFor(state,snapshot,[](const kntwr_status& s) { return s.phase==KNTWR_WAITING_BATTLE; })) return 1;
        const U base=NeighborBase();
        U target=0;
        Check(NeighborEntries(base) && CloneBranch(A(At(0x51F150)),0,0xE9,target) &&
              target==base+SystemCloneOffset(KNTWR_CLONE_AVOID_51F150) &&
              *At(0x672B00)==UINT32_MAX && (*At(0x629180)&255)==0xE9,
              "large avoidance uses all neighbor clones, the owned free route, full NONE and installed capacity guard");
        if(!RedirectImage(0x10D3140,reinterpret_cast<void*>(&BitmapAllocate)) ||
           !RedirectImage(0x12A3320,reinterpret_cast<void*>(&BitmapClear)) ||
           !RedirectImage(0x61C760,reinterpret_cast<void*>(&BitmapManager)) ||
           !RedirectImage(0x61A9C0,reinterpret_cast<void*>(&BitmapManager))) return 1;
        Check(InRuntime(BitmapBirth(base+SystemCloneOffset(KNTWR_CLONE_AVOID_506C00),A(At(0x506C00)))),
              "large avoidance issues an owned 0x8004 bitmap from the installed constructor");
        *At(0x14A418C)=engine;
    } else if(start(&config)) return 1;
    if(!WaitActive(state,config.enabled_mask)) return 1;
    const U base=site(2)-SystemCloneOffset(KNTWR_CLONE_ARMIES);
    const auto leaf=reinterpret_cast<void*>(&RemainderReceiver);
    BitmapJump(base+SystemCloneOffset(KNTWR_CLONE_MANAGER),A(leaf));
    for(U va:{0x6063C0,0x6F73C0,0x817D20,0x81A2C0,0x6F6BC0,0x6F3D00,0x600910})
        if(!RedirectImage(va,leaf)) return 1;
    if(!RedirectImage(0x10E21F0,reinterpret_cast<void*>(&RemainderCurve)) ||
       !RedirectImage(0x55AD90,reinterpret_cast<void*>(&ForeignWorker))) return 1;
    U vt[]={0,A(leaf)};
    Put(model,0x400,A(vt)); Put(model,0x404,A(vt));
    if(large) Put(bitmapCombat,0,A(vt));
    else { Put(model,0xC8,A(model+0x400)); Put(model,0xCC,A(model+0x404)); }
    Put(model,0xD8,A(model+0x408)); Put(model,0xD0,A(model+0x40C));
    Put(model,0xE8,A(model+0x410)); Put(model,0xEC,A(model+0x414));
    Put(model,0x100,A(model+0x500)); Put(model,0x58C,0x1111); Put(model,0x590,0x2222);
    if(config.workers) return AvoidanceOracle(stop,state,config.gameplay_flags,large);
    const U expected[]={A(model+0x408),A(model+0x400),A(model+0x404),A(model+0x40C),A(armyManager),
                        *reinterpret_cast<U*>(model+0xC0),*reinterpret_cast<U*>(model+0xB4),
                        *reinterpret_cast<U*>(model+0xE4),A(model+0x410),A(model+0x414)};
    uint64_t outside=0;
    for(U i=0;i<2;++i) {
        const U head=trace->head;
        uint8_t out[3]{};
        model[0x140]=1;
        Check(!SyncTaskCall(model,out) && trace->head!=head && remainderCount==(i+1)*_countof(expected) &&
              !memcmp(remainderCalls+i*_countof(expected),expected,sizeof expected),
              "real TICK clone preserves every direct and virtual receiver and phase order");
        Check(*reinterpret_cast<U*>(model+0x104)==0x1111 && *reinterpret_cast<U*>(model+0x118)==0x2222 &&
              *reinterpret_cast<U*>(model+0x128)==5,"curve wrappers preserve both hidden outputs and EAX");
        Put(model,0x100,0);
        const auto& row=trace->ring[head];
        Check((row.flags&3)==3 && row.manager_us>=900,"manager has an independently measurable duration");
        const auto& storage=*reinterpret_cast<volatile kntwr_trace_storage*>(trace);
        const auto& c=storage.clocks[head];
        if(config.gameplay_flags&KNTWR_NO_TICK_CLOCKS)
            Check(!c.valid && !storage.clock_thread.id,"disabled tick clocks publish no observations");
        else Check(c.valid==(KNTWR_CLOCK_CYCLES|KNTWR_CLOCK_FAULTS) && c.cycles && !c.stage_failed &&
                   c.faults && c.avoidance_us>=900 && c.stage_cycles[KNTWR_CLOCK_AVOIDANCE] &&
                   c.stage_cycles[KNTWR_CLOCK_AVOIDANCE]<=c.cycles && storage.clock_thread.id==row.thread_id &&
                   storage.clock_thread.process_class==GetPriorityClass(GetCurrentProcess()),
                   "installed owner tick publishes clocks and process faults in the matching trace slot");
        outside+=row.duration_us-row.manager_us-row.ballistics_us-row.path_us;
    }
    Check(!stop(nullptr) && ReadState(state,snapshot),"tick remainder retained at shutdown");
    LARGE_INTEGER hz; QueryPerformanceFrequency(&hz);
    uint64_t measured=0,unassigned=0;
    for(U i=0;i<KNTWR_REMAINDER_COUNT;++i) {
        uint64_t row[3];
        memcpy(row,snapshot.tick_remainder_words+6*i,sizeof row);
        const U calls=i==KNTWR_REMAINDER_reclaim || i==KNTWR_REMAINDER_battle_begin || i==KNTWR_REMAINDER_battle_finish ? 0 :
                      i==KNTWR_REMAINDER_curve_57e052 || i==KNTWR_REMAINDER_curve_57e0a4 ? 1 : 2;
        Check(row[0]==calls && row[1]>=row[2] && (calls!=1 || row[1]==row[2]),
              "only executed tick parts publish counts, totals and maxima");
        if(i==KNTWR_REMAINDER_model_c8) Check(row[2]>=uint64_t(hz.QuadPart/1000),"virtual call charged to C8");
        if(i==KNTWR_REMAINDER_unattributed) unassigned=row[1]*1000000/hz.QuadPart;
        measured+=row[1];
    }
    measured=measured*1000000/hz.QuadPart;
    printf("tick remainder: outside=%llu us measured=%llu us unattributed=%llu us\n",outside,measured,unassigned);
    Check(outside>=1900 && measured<=outside+500 && outside<=measured+500,
          "exclusive QPC sum matches tick minus manager, ballistics and path within half a millisecond");
    return failures ? 1 : 0;
}
int main(int argc,char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
    if((argc==2 && !strcmp(argv[1],"--entry-freeze")) ||
       (argc==4 && !strcmp(argv[3],"--entry-freeze"))) return EntryFreezeFixture();
    const bool aiStatus=(argc==4 || argc==5) && !strcmp(argv[3],"--ai-ctrl-status");
    const bool brainStatus=(argc==4 || argc==5) && !strcmp(argv[3],"--brain-stage-census");
    const bool child=aiStatus || brainStatus || (argc==4 && !strncmp(argv[3],"--",2));
    if(argc!=3 && !child) { fprintf(stderr,"usage: native_runtime_lifecycle Napoleon.exe kntwr_runtime.dll\n"); return 2; }
    if(child && !strcmp(argv[3],"--tick-digest")) {
        wchar_t dir[MAX_PATH],path[MAX_PATH];
        const char* modes[]={"--tick-digest-1","--tick-digest-3","--tick-digest-migrate","--tick-digest-migrate","--tick-digest-migrate"};
        char rows[_countof(modes)][8192]{};
        if(!GetTempPathW(MAX_PATH,dir)) return 1;
        for(U i=0;i<_countof(modes);++i) {
            if(!GetTempFileNameW(dir,L"dig",0,path) || !SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_CSV",path)) return 1;
            const bool endOnly=i>=3;
            if(!SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_SITES",i==4 ? L"2" : L"0")) return 1;
            if(!SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_END",endOnly ? L"1" : L"0")) return 1;
            const bool ran=RunChild(argv[1],argv[2],modes[i]);
            SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_CSV",nullptr);
            SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_END",nullptr);
            SetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_SITES",nullptr);
            FILE* f=nullptr;
            if(!_wfopen_s(&f,path,L"rb")) {
                Check(fread(rows[i],1,sizeof(rows[i])-1,f)<sizeof(rows[i])-1 && feof(f),"compare the complete digest");
                fclose(f);
            }
            DeleteFileW(path);
            if(i==4) {
                Check(ran && strstr(rows[i],"\n1,0,") && !strstr(rows[i],"\n1,5,") &&
                      strstr(rows[i],"\n2,6,") && strstr(rows[i],"\n2,0,") && strstr(rows[i],"\nunit,") &&
                      !strstr(rows[i],"\ndraw,"),"range digest starts at the requested tick without draw probes");
                continue;
            }
            if(endOnly) {
                const char* first=strstr(rows[2],"\n1,0,"), *second=strstr(rows[2],"\n2,0,");
                const char* end=first ? strchr(first+1,'\n') : nullptr;
                const char* header=strchr(rows[i],'\n');
                Check(ran && header && end && second && !strncmp(header,first,end-first) &&
                      !strcmp(header+(end-first),second),"end-only omits probes and intermediate rows, retaining both full tick hashes");
                continue;
            }
            Check(ran && strstr(rows[i],"\n1,5,") && strstr(rows[i],"\n1,0,") && strstr(rows[i],"\n2,0,") &&
                  strstr(rows[i],"entry,0,pending,0,0,1,0\n") && !strstr(rows[i],"error"),
                  "installed digest observes collision entry, pending tracker pair and both tick exits");
            Check(strstr(rows[i],"\nunit,0,0,40a00000,0,4,") && strstr(rows[i],",predicate,orders,avoidance,contacts,pending,published\n"),
                  "digest exposes move predicate inputs under the roster ordinal");
            Check(strstr(rows[i],"queue,0,contacts,1\nentry,0,contacts,0,2,37,1\n") &&
                  strstr(rows[i],"queue,0,published,1\nentry,0,published,0,0,17,4\n"),
                  "digest distinguishes live unit relationships from the prior formation pair counts");
            Check(strstr(rows[i],"draw,main,005fc071,00000000,model+fb8,1\n") &&
                  strstr(rows[i],"draw,tick,005fc071,00000000,model+50,1\n"),
                  "digest distinguishes visual and simulation receivers and tick ownership");
        }
        Check(!strcmp(rows[0],rows[1]),"stage and final digests agree at one and three workers across processes");
        Check(!strcmp(rows[1],rows[2]),"changing the tick owner preserves pending tracker counts and full digests");
        return failures ? 1 : 0;
    }
    if(child && !strcmp(argv[3],"--bitmap-capacity")) {
        for(const char* mode:{"--bitmap-ordinary","--bitmap-required-binding","--bitmap-system","--bitmap-restart","--bitmap-park-before",
                              "--bitmap-park-after","--bitmap-foreign","--bitmap-binding","--neighbor-cas","--neighbor-late"})
            Check(RunChild(argv[1],argv[2],mode),mode);
        return failures ? 1 : 0;
    }
    if(child && !strcmp(argv[3],"--capacity-tick-shutdown")) {
        Check(RunChild(argv[1],argv[2],"--planner-inline"),"mapped native planner, claim and prepass scheduling");
        for(const char* mode:{"--tick-remainder","--tick-clocks-off","--tick-remainder-mismatch"}) Check(RunChild(argv[1],argv[2],mode),mode);
        for(const char* mode:{"--avoidance-1","--avoidance-3","--avoidance-off","--avoidance-large-1",
                              "--avoidance-large-3","--avoidance-large-off","--avoidance-large-owner"}) Check(RunChild(argv[1],argv[2],mode),mode);
        for(const char* mode:{"--collision-owner","--collision-fused","--collision-order","--capacity-join-warm","--capacity-join-cold"}) Check(RunChild(argv[1],argv[2],mode),mode);
        for(const char* mode:{"--capacity-join-owner","--capacity-join-manager","--capacity-join-model",
                              "--capacity-join-serial","--capacity-join-retired"})
            Check(RunChild(argv[1],argv[2],mode,KNTWR_CAPACITY_FATAL_EXCEPTION),mode);
        return failures ? 1 : 0;
    }
    if(child && !strcmp(argv[3],"--neighbor-capacity")) {
        for(const char* mode:{"--neighbor-clean","--neighbor-cas","--neighbor-late","--neighbor-foreign",
                              "--neighbor-retained","--neighbor-live"})
            Check(RunChild(argv[1],argv[2],mode),mode);
        printf("native neighbor lifecycle: scenarios=%u failures=%u\n",checks,failures);
        return failures ? 1 : 0;
    }
    if(!child) {
        Check(RunChild(argv[1],argv[2],"--entry-freeze"),"retained completed-peer entry freeze regression passed");
        if(failures) return 1;
    }
    HMODULE dll=LoadLibraryA(argv[2]);
    runtimeModule=dll;
    if(!dll || !MapImage(argv[1])) { fprintf(stderr,"cannot load test inputs (%lu)\n",GetLastError()); return 2; }
    auto start=reinterpret_cast<kntwr_start_fn>(GetProcAddress(dll,"kntwr_start"));
    auto stop=reinterpret_cast<kntwr_stop_fn>(GetProcAddress(dll,"kntwr_stop"));
    auto state=reinterpret_cast<volatile kntwr_status*>(GetProcAddress(dll,"kntwr_state"));
    activationBoundary=reinterpret_cast<kntwr_activation_boundary_fn>(GetProcAddress(dll,"kntwr_activation_boundary"));
    if(!start || !stop || !state || !activationBoundary) return 2;
    kntwr_config config={KNTWR_ABI,sizeof(config),KNTWR_BATCH64,0,A(image),10,0,0,0};
    if(child && !strcmp(argv[3],"--loco-spatial-config")) return LocoSpatialConfigFixture(start,stop,state,config);
    if(child && !strcmp(argv[3],"--formation-rank-config")) return FormationRankConfigFixture(start,stop,state,config);
    U* import=ModuleImport(dll,"GetModuleHandleW");
    if(!import) { fprintf(stderr,"main-module identity import not found\n"); return 2; }
    const U originalImport=*import;
    if(child && !strncmp(argv[3],"--visual-busy-",14)) {
        BindOwnedImage(import);
        return VisualBusyFixture(argv[3]+14,start,stop,state,config);
    }
    if(child && (!strcmp(argv[3],"--cloth-stream-reuse") || !strcmp(argv[3],"--cloth-stream-rollback") ||
                 !strcmp(argv[3],"--impostor-stream-reuse") || !strcmp(argv[3],"--impostor-stream-rollback") ||
                 !strcmp(argv[3],"--effect-erase") || !strcmp(argv[3],"--effect-erase-rollback"))) {
        const bool erase=!strcmp(argv[3],"--effect-erase") || !strcmp(argv[3],"--effect-erase-rollback");
        const bool impostor=!strcmp(argv[3],"--impostor-stream-reuse") || !strcmp(argv[3],"--impostor-stream-rollback");
        const char* rollback=impostor ? "--impostor-stream-rollback" : erase ? "--effect-erase-rollback" : "--cloth-stream-rollback";
        const bool rollingBack=!strcmp(argv[3],rollback);
        if(!rollingBack) Check(RunChild(argv[1],argv[2],rollback),"render hook activation rollback");
        BindOwnedImage(import);
        const U feature=impostor ? KNTWR_IMPOSTOR_STREAM_REUSE : erase ? KNTWR_EFFECT_ERASE : KNTWR_CLOTH_STREAM_REUSE;
        return RenderHookFixture(feature,rollingBack,start,stop,state,config);
    }
    if(child && !strncmp(argv[3],"--avoidance-",12)) {
        BindOwnedImage(import);
        const char* mode=argv[3]+12;
        if(!strncmp(mode,"large-",6)) { config.gameplay_flags=KNTWR_LARGE_BATTLE; mode+=6; }
        if(strcmp(mode,"1") && strcmp(mode,"3") && strcmp(mode,"off") && strcmp(mode,"owner")) return 2;
        config.workers=!strcmp(mode,"1") ? 1 : 3;
        if(!strcmp(mode,"off")) config.gameplay_flags|=KNTWR_NO_AVOIDANCE;
        if(!strcmp(mode,"owner")) config.gameplay_flags|=KNTWR_NO_AVOIDANCE_TRACKERS|KNTWR_NO_COMBAT_VISITS;
        return failures ? 1 : TickRemainderFixture(start,stop,state,config,false);
    }
    if(child && (!strcmp(argv[3],"--tick-remainder") || !strcmp(argv[3],"--tick-clocks-off") || !strcmp(argv[3],"--tick-remainder-mismatch"))) {
        BindOwnedImage(import);
        if(!strcmp(argv[3],"--tick-clocks-off")) config.gameplay_flags|=KNTWR_NO_TICK_CLOCKS;
        return failures ? 1 : TickRemainderFixture(start,stop,state,config,!strcmp(argv[3],"--tick-remainder-mismatch"));
    }
    if(child && (!strcmp(argv[3],"--collision-owner") || !strcmp(argv[3],"--collision-fused") || !strcmp(argv[3],"--collision-order") ||
                 !strcmp(argv[3],"--tick-digest-1") || !strcmp(argv[3],"--tick-digest-3") || !strcmp(argv[3],"--tick-digest-migrate"))) {
        BindOwnedImage(import);
        return failures ? 1 : CollisionFixture(start,stop,state,config,argv[3]);
    }
    if(child && !strcmp(argv[3],"--loco-tick-pass")) {
        BindOwnedImage(import);
        return failures ? 1 : LocoTickFixture(start,stop,state,config);
    }
    if(child && (!strcmp(argv[3],"--unit-update-phases") || !strcmp(argv[3],"--unit-update-phases-stock") ||
                 !strcmp(argv[3],"--unit-large-1") || !strcmp(argv[3],"--unit-large-3") || !strcmp(argv[3],"--unit-large-off"))) {
        const bool stock=!strcmp(argv[3],"--unit-update-phases-stock");
        sampleProjectionOff=!strcmp(argv[3],"--unit-large-off");
        const U workers=!strcmp(argv[3],"--unit-large-1") ? 1 : (sampleProjectionOff || !strcmp(argv[3],"--unit-large-3")) ? 3 : 0;
        if(!stock && !workers) for(const char* mode:{"--unit-large-off","--unit-large-1","--unit-large-3"})
            Check(RunChild(argv[1],argv[2],mode),mode);
        if(!stock) BindOwnedImage(import);
        return failures ? 1 : UnitPhaseFixture(start,stop,state,config,stock,workers);
    }
    if(child && !strcmp(argv[3],"--army-bounds")) {
        BindOwnedImage(import);
        return failures ? 1 : ArmyBoundsFixture(start,stop,state,config);
    }
    if(child && !strcmp(argv[3],"--army-site-sampling")) {
        config.main_thread_id=GetCurrentThreadId();
        config.va_watch_flags=1u<<KNTWR_ARMY_STORM_SAMPLE_SHIFT;
        config.profile_site=19;
        Check(start(&config)==1,"site threshold requires PROFILE");
        config.enabled_mask=KNTWR_PROFILE;
        for(U selection:{0u,18u,20u}) {
            config.profile_site=selection;
            Check(start(&config)==1,"threshold refuses absent and unsupported sites");
        }
        for(U selection:{7u,19u,35u}) {
            config.profile_site=selection;
            Check(start(&config)==2,"supported site without census reaches image validation");
        }
        config.enabled_mask|=KNTWR_AI_ASYNC;
        config.workers=2;
        Check(start(&config)==1,"planner threshold refuses async AI");
        BindOwnedImage(import);
        return failures ? 1 : ArmySiteSamplingFixture(start,stop,state,config);
    }
    if(brainStatus) {
        BindOwnedImage(import);
        return failures ? 1 : BrainStageFixture(start,stop,state,config,argc==5 ? argv[4] : nullptr);
    }
    if(child && !strcmp(argv[3],"--planner-inline")) {
        BindOwnedImage(import);
        return failures ? 1 : PlannerInlineFixture(start,stop,state,config);
    }
    if(aiStatus) {
        BindOwnedImage(import);
        return failures ? 1 : AiCtrlStatusFixture(start,stop,state,config,argc==5 ? argv[4] : nullptr);
    }
    if(child && !strcmp(argv[3],"--render-diagnostics")) {
        BindOwnedImage(import);
        return failures ? 1 : RenderDiagnosticsFixture(start,stop,state,config);
    }
    if(child && !strcmp(argv[3],"--weighted-render-list")) {
        BindOwnedImage(import);
        return failures ? 1 : WeightedRenderFixture(start,stop,state,config);
    }
    if(child && !strncmp(argv[3],"--neighbor-",11)) {
        BindOwnedImage(import);
        return failures ? 1 : NeighborFixture(argv[3],start,stop,state,config);
    }
    Check(stop(nullptr)==0,"stop before start");
    Check(start(nullptr)==1,"null configuration refused");
    void* unreadable=VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_NOACCESS);
    Check(unreadable && start(unreadable)==1,"unreadable configuration refused");
    if(unreadable) VirtualFree(unreadable,0,MEM_RELEASE);
    Check(start(&config)==2,"valid 10ms configuration refuses a foreign main image");
    {
        kntwr_config cavalry=config;
        cavalry.enabled_mask=KNTWR_CAVALRY_ORBIT;
        Check(start(&cavalry)==2,"cavalry self-routes without another simulation feature");
        cavalry.workers=2; cavalry.main_thread_id=GetCurrentThreadId();
        cavalry.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2;
        Check(start(&cavalry)==2,"inter-tick AI configuration is otherwise admissible");
        cavalry.enabled_mask|=KNTWR_CAVALRY_ORBIT;
        Check(start(&cavalry)==1,"cavalry refuses inter-tick AI ownership");
        cavalry.enabled_mask=KNTWR_BRAIN2;
        cavalry.brain_flags=KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET;
        Check(start(&cavalry)==2,"speculative brain configuration is otherwise admissible");
        cavalry.enabled_mask|=KNTWR_CAVALRY_ORBIT;
        Check(start(&cavalry)==1,"cavalry refuses speculative brain receivers");
        cavalry.brain_flags=KNTWR_BRAIN_CENSUS;
        cavalry.enabled_mask=KNTWR_BRAIN2;
        Check(start(&cavalry)==2,"serial brain census is otherwise admissible");
        cavalry.enabled_mask|=KNTWR_CAVALRY_ORBIT;
        Check(start(&cavalry)==1,"cavalry refuses serial cloned driver callsites");
    }
    config.poll_ms=9; Check(start(&config)==1,"poll below supported boundary refused"); config.poll_ms=10;
    config.abi=1u; Check(start(&config)==1,"previous configuration ABI 1 refused"); config.abi=KNTWR_ABI;
    config.size=72u; Check(start(&config)==1,"previous 72-byte configuration refused"); config.size=sizeof(config);
    config.scheduling_flags=KNTWR_TICK_SPIN_ASSIST;
    Check(start(&config)==2,"tick spin assistance passes validation without a routed tick or pool");
    config.scheduling_flags=KNTWR_POOL_CENSUS;
    Check(start(&config)==2,"pool census passes validation without a routed tick or pool");
    config.scheduling_flags=KNTWR_TICK_SPIN_ASSIST|KNTWR_POOL_CENSUS;
    Check(start(&config)==2,"pool census combines with tick spin assistance");
    config.scheduling_flags=KNTWR_SNAPSHOT_WORKERS;
    Check(start(&config)==2,"snapshot workers passes validation without a routed tick or pool");
    config.scheduling_flags=KNTWR_TICK_SPIN_ASSIST|KNTWR_POOL_CENSUS|KNTWR_SNAPSHOT_WORKERS;
    Check(start(&config)==2,"snapshot workers combines with other scheduling flags");
    {
        kntwr_config owned=config;
        owned.scheduling_flags=KNTWR_SOLDIER_TAIL_PROBE;
        owned.enabled_mask=KNTWR_LOCO;
        owned.main_thread_id=GetCurrentThreadId();
        Check(start(&owned)==1,"soldier tail probe requires the soldier tail route");
        owned.enabled_mask|=KNTWR_SOLDIER_TAIL;
        Check(start(&owned)==2,"soldier tail probe admits the soldier tail route before image validation");
        owned.enabled_mask=KNTWR_LOCO;
        owned.scheduling_flags=KNTWR_BATTLE_DOD;
        Check(start(&owned)==2,"owned battle admits serial manager configuration before image validation");
        owned.main_thread_id=0;
        Check(start(&owned)==1,"owned battle requires an identified native simulation owner");
        owned.main_thread_id=GetCurrentThreadId();
        owned.enabled_mask=KNTWR_BATCH64;
        Check(start(&owned)==1,"owned battle cannot become inert on an unrouted manager");
        owned.enabled_mask=KNTWR_FORMATION|KNTWR_LOCO;
        Check(start(&owned)==1,"owned battle refuses conflicting legacy formation ownership");
    }
    for(unsigned bit=0;bit<32;++bit) {
        if((1u<<bit)&KNTWR_SCHEDULING_FLAGS_VALID) continue; // arena shift bits 16..27 and arena bit are valid
        config.scheduling_flags=1u<<bit;
        Check(start(&config)==1,"unknown scheduling flag bit refused");
        config.scheduling_flags|=KNTWR_TICK_SPIN_ASSIST|KNTWR_POOL_CENSUS|KNTWR_SNAPSHOT_WORKERS|KNTWR_BATTLE_DOD;
        Check(start(&config)==1,"unknown scheduling flag beside all valid flags refused");
    }
    config.scheduling_flags=1u<<KNTWR_RECORD_ARENA_SHIFT;
    Check(start(&config)==1,"record arena shift without --arena refused");
    config.scheduling_flags=0;
    config.workers=17; Check(start(&config)==1,"unsupported worker count refused"); config.workers=0;
    config.profile_site=KNTWR_TIMED_SITES+1; Check(start(&config)==1,"profile site beyond the timed sites refused"); config.profile_site=0;
    config.enabled_mask=0; Check(start(&config)==1,"empty feature set refused");
    config.enabled_mask=0x10000u; Check(start(&config)==1,"undefined feature bit refused");
    config.enabled_mask=KNTWR_GRID_CENSUS; config.main_thread_id=GetCurrentThreadId();
    Check(start(&config)==1,"grid census without LOCO refused");
    config.enabled_mask=KNTWR_LOCO|KNTWR_GRID_CENSUS; config.main_thread_id=0;
    Check(start(&config)==1,"grid census sampler without main thread refused");
    config.enabled_mask=KNTWR_COLLIDE_LOD|KNTWR_COLLIDE; Check(start(&config)==1,"LOD and replacement solver cannot silently override each other");
    config.enabled_mask=KNTWR_COLLIDE_LOD|KNTWR_FORMATION; Check(start(&config)==1,"LOD rejects the original-manager formation route");
    config.enabled_mask=KNTWR_COLLIDE_LOD; config.collide_lod_m=100001;
    Check(start(&config)==1,"invalid collision LOD distance refused"); config.collide_lod_m=0;
    config.collide_lod_m=KNTWR_COLLIDE_CENSUS;
    Check(start(&config)==1,"explicit collision census without PROFILE refused"); config.collide_lod_m=0;
    config.enabled_mask=KNTWR_BATCH64; config.collide_flags=KNTWR_COLLIDE_CONTACT_SHADOW;
    Check(start(&config)==1,"contact shadow requires the collision solver");
    config.collide_flags=KNTWR_COLLIDE_CONTACT_WORKERS;
    Check(start(&config)==1,"contact workers require the collision solver");
    config.enabled_mask=KNTWR_COLLIDE; config.workers=2;
    config.collide_flags=KNTWR_COLLIDE_CONTACT_SHADOW|KNTWR_COLLIDE_CONTACT_WORKERS;
    Check(start(&config)==1,"contact shadow and contact workers are exclusive");
    config.collide_flags=KNTWR_COLLIDE_NO_VALIDATION_WORKERS;
    Check(start(&config)==1,"validation opt-out requires contact workers");
    config.collide_flags=KNTWR_COLLIDE_NO_EFFECT_LOG;
    Check(start(&config)==1,"effect log opt-out requires contact workers");
    config.collide_flags=~KNTWR_COLLIDE_FLAGS_VALID;
    Check(start(&config)==1,"unknown collide flags refused");
    config.collide_flags=0; config.workers=0;
    config.enabled_mask=KNTWR_ARMY_UNIT_SHADOW; Check(start(&config)==1,"army unit shadow alone refused (no routed tick reaches site 18)");
    config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL|KNTWR_ARMY_UNIT_SHADOW;
    Check(start(&config)==1,"army unit shadow refused without profile or a simulation feature");
    // Retired puppet probe: its mask bit and the config word at offset 48 are refused.
    config.enabled_mask=0x80000u; Check(start(&config)==1,"retired puppet mask bit refused");
    config.enabled_mask=KNTWR_BATCH64; config.va_watch_flags=0x4u; Check(start(&config)==1,"unknown va_watch_flags bit 2 refused");
    config.va_watch_flags=KNTWR_FORMATION_CENSUS; Check(start(&config)==1,"formation census refused without a routed tick");
    config.va_watch_flags=KNTWR_ENGAGE_CENSUS; Check(start(&config)==1,"engage census refused without a routed tick");
    config.va_watch_flags=KNTWR_VA_WATCH; Check(start(&config)==2,"--va-watch passes validation and refuses a foreign main image");
    config.va_watch_flags=KNTWR_VA_WATCH|KNTWR_ARMY_STORM_CENSUS; Check(start(&config)==1,"census beside --va-watch still needs a routed tick");
    // The storm census and selected-site threshold have independent prerequisites.
    config.main_thread_id=GetCurrentThreadId();
    config.enabled_mask=KNTWR_PATH; config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS;
    Check(start(&config)==1,"storm census refused on a mask without the manager-routed tick (PATH only)");
    config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL; config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS;
    Check(start(&config)==1,"storm census refused without a routed tick");
    config.enabled_mask=KNTWR_AI_ASYNC; config.main_thread_id=0;
    Check(start(&config)==1,"storm census refused without a main thread id");
    config.main_thread_id=GetCurrentThreadId();
    config.enabled_mask=KNTWR_PROFILE|KNTWR_ARMY_UNIT_SHADOW;
    Check(start(&config)==1,"storm census and the army unit shadow are exclusive");
    config.enabled_mask=KNTWR_PROFILE; Check(start(&config)==2,"storm census with PROFILE passes validation and refuses a foreign main image");
    config.enabled_mask=KNTWR_AI_ASYNC; Check(start(&config)==2,"storm census with a simulation feature passes validation");
    config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS|KNTWR_FORMATION_CENSUS; config.enabled_mask=KNTWR_PROFILE;
    Check(start(&config)==2,"formation census beside the storm census passes validation and refuses a foreign main image");
    config.va_watch_flags=5u<<KNTWR_ARMY_STORM_SAMPLE_SHIFT; config.profile_site=19;
    Check(start(&config)==2,"site 18 threshold without census passes validation and refuses a foreign main image");
    config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS|(5u<<KNTWR_ARMY_STORM_SAMPLE_SHIFT); config.enabled_mask=KNTWR_AI_ASYNC;
    Check(start(&config)==1,"storm sample threshold without PROFILE refused");
    config.enabled_mask=KNTWR_PROFILE; config.profile_site=0;
    Check(start(&config)==1,"storm sample threshold without a selected site refused");
    config.profile_site=18; Check(start(&config)==1,"storm sample threshold with the wrong profile site (index 17) refused");
    config.profile_site=20; Check(start(&config)==1,"storm sample threshold with the wrong profile site (index 19) refused");
    config.profile_site=19; Check(start(&config)==2,"storm sample threshold with census, PROFILE and site 18 passes validation");
    config.va_watch_flags=KNTWR_ARMY_STORM_CENSUS|KNTWR_ARMY_STORM_SAMPLE_MASK; Check(start(&config)==2,"storm sample threshold 255 ms passes validation");
    // --tick-pcore / --tick-core-ab validation: routed tick only, one placement mode at a time.
    config.profile_site=0; config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL; config.va_watch_flags=KNTWR_TICK_PCORE;
    Check(start(&config)==1,"tick placement refused without a routed tick");
    config.enabled_mask=KNTWR_AI_ASYNC; Check(start(&config)==2,"tick placement with a simulation feature passes validation");
    config.enabled_mask=KNTWR_PROFILE; config.va_watch_flags=KNTWR_TICK_CORE_AB;
    Check(start(&config)==2,"tick core A/B with PROFILE passes validation");
    config.va_watch_flags=KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB; Check(start(&config)==1,"tick placement modes are exclusive");
    // --army-solver-memo / --army-solver-shadow validation: manager-routed tick and main thread id, one mode at a time, compatible with the storm census.
    config.main_thread_id=GetCurrentThreadId(); config.profile_site=0; config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL; config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO;
    Check(start(&config)==1,"solver memo refused without a routed tick");
    config.enabled_mask=KNTWR_PROFILE; Check(start(&config)==2,"solver memo with PROFILE passes validation and refuses a foreign main image");
    config.va_watch_flags=KNTWR_ARMY_SOLVER_SHADOW; Check(start(&config)==2,"solver shadow with PROFILE passes validation");
    config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW; Check(start(&config)==1,"solver memo and shadow are exclusive");
    config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_STORM_CENSUS; Check(start(&config)==2,"solver memo is compatible with the storm census");
    config.va_watch_flags=KNTWR_ARMY_SOLVER_SHADOW|KNTWR_ARMY_STORM_CENSUS; Check(start(&config)==2,"solver shadow is compatible with the storm census");
    config.enabled_mask=KNTWR_AI_ASYNC; config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO; Check(start(&config)==2,"solver memo with a simulation feature passes validation");
    config.main_thread_id=0; Check(start(&config)==1,"solver refused without a main thread id");
    config.main_thread_id=GetCurrentThreadId(); config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO|KNTWR_FORMATION_CENSUS; Check(start(&config)==2,"formation census beside the solver passes validation");
    // --army-solver-workers is independent of memo/shadow but requires the existing pool and routed tick.
    config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL; config.va_watch_flags=0; config.army_solver_flags=KNTWR_ARMY_SOLVER_WORKERS; config.workers=0;
    Check(start(&config)==1,"solver workers refused without a pool");
    config.workers=1; Check(start(&config)==1,"solver workers refused without a routed tick");
    config.enabled_mask=KNTWR_PROFILE; Check(start(&config)==2,"solver workers with PROFILE passes validation and refuses a foreign main image");
    config.va_watch_flags=KNTWR_ARMY_SOLVER_MEMO; Check(start(&config)==2,"solver workers composes with solver memo");
    static_assert(KNTWR_ARMY_SOLVER_FLAGS_VALID==UINT32_MAX,"all army solver flag bits are assigned");
    config.army_solver_flags=0; config.workers=0;
    config.enabled_mask=KNTWR_BATCH64|KNTWR_VISUAL; config.main_thread_id=0; config.va_watch_flags=KNTWR_ALLOC_CENSUS|KNTWR_ARENA_RELEASE|KNTWR_HEAP_OPTIMIZE;
    Check(start(&config)==2,"alloc census, arena release and heap optimize flags pass validation without a routed tick");
    config.va_watch_flags=0; config.profile_site=0; config.main_thread_id=0;
    // --ai-ctrl-* validation: routed tick, census shadow-only, verify needs a live feature, no ai_ctrl/ai_async2, known bits only.
    config.enabled_mask=KNTWR_AI_ASYNC; config.ai_ctrl_flags=KNTWR_AI_CTRL_HISTOGRAM;
    Check(start(&config)==2,"ai-ctrl histogram passes validation and refuses a foreign main image");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_HISTOGRAM|KNTWR_AI_CTRL_GEOMETRY|KNTWR_AI_CTRL_VERIFY;
    Check(start(&config)==2,"ai-ctrl histogram+geometry+verify passes validation");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_CENSUS; Check(start(&config)==2,"ai-ctrl census passes validation");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_CENSUS|KNTWR_AI_CTRL_HISTOGRAM; Check(start(&config)==1,"ai-ctrl census is shadow-only");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_VERIFY; Check(start(&config)==1,"ai-ctrl verify alone refused");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_FLAGS_VALID+1; Check(start(&config)==1,"ai-ctrl unknown flag bit refused");
    config.ai_ctrl_flags=KNTWR_AI_CTRL_HISTOGRAM; config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"ai-ctrl without a routed tick refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2; Check(start(&config)==1,"ai-ctrl excludes ai_async2");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_CTRL; Check(start(&config)==1,"ai-ctrl excludes the controller offload");
    config.ai_ctrl_flags=0;
    // --ai-claim-once (ai_ctrl_flags bit 8): same routed-tick / exclusion rules as the --ai-ctrl modes, composes with them.
    config.enabled_mask=KNTWR_AI_ASYNC; config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE;
    Check(start(&config)==2,"ai-claim-once passes validation and refuses a foreign main image");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|KNTWR_AI_CTRL_HISTOGRAM; Check(start(&config)==2,"ai-claim-once combines with an --ai-ctrl mode");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|KNTWR_AI_CTRL_VERIFY; Check(start(&config)==1,"ai-claim-once does not relax the --ai-ctrl-verify rule");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|(KNTWR_AI_CTRL_FLAGS_VALID+1); Check(start(&config)==1,"ai-claim-once beside an unknown ai_ctrl bit refused");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE_CENSUS; Check(start(&config)==2,"ai-claim-once-census passes validation");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|KNTWR_AI_CLAIM_ONCE_CENSUS; Check(start(&config)==1,"ai-claim-once and its census are exclusive");
    config.ai_ctrl_flags=0x20000u; Check(start(&config)==1,"bits 17..31 are reserved");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE; config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"ai-claim-once without a routed tick refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2; Check(start(&config)==2,"ai-claim-once coexists with ai_async2 (non-deferred)");
    config.ai_deferred=2u|(2u<<8); Check(start(&config)==1,"ai-claim-once excludes ai_deferred"); config.ai_deferred=0;
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_CTRL; Check(start(&config)==1,"ai-claim-once excludes the controller offload");
    config.ai_ctrl_flags=0;
    // Retired AI group lever bits 13..17 (group, hold slots (+all), march slots) are no longer defined: every one is refused alone and beside a valid routed-tick brain-step setup.
    config.enabled_mask=KNTWR_AI_ASYNC;
    for(unsigned bit=13;bit<=17;++bit){
        config.ai_ctrl_flags=1u<<bit; Check(start(&config)==1,"retired ai_ctrl bit 13..17 refused");
        config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|KNTWR_AI_TARGET_CULL|(1u<<bit); Check(start(&config)==1,"retired ai_ctrl bit 13..17 refused beside valid claim and brain-step bits");
    }
    config.ai_ctrl_flags=0x3E000u; Check(start(&config)==1,"all retired ai_ctrl bits refused together");
    config.ai_ctrl_flags=KNTWR_AI_CLAIM_ONCE|KNTWR_AI_TARGET_CULL|KNTWR_AI_RETARGET_JITTER; Check(start(&config)==2,"the valid claim and brain-step bits still pass validation");
    config.ai_ctrl_flags=0;
    // --brain-target-cull-shadow / --brain-target-cull / --brain-retarget-jitter (bits 10..12): same routed-tick / exclusion rules, compose with the claim bits.
    config.enabled_mask=KNTWR_AI_ASYNC; config.ai_ctrl_flags=KNTWR_AI_RETARGET_JITTER;
    Check(start(&config)==2,"brain-retarget-jitter passes validation and refuses a foreign main image");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL; Check(start(&config)==2,"brain-target-cull passes validation");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL_SHADOW; Check(start(&config)==2,"brain-target-cull-shadow passes validation");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL|KNTWR_AI_RETARGET_JITTER|KNTWR_AI_CLAIM_ONCE; Check(start(&config)==2,"the brain-step levers compose with each other and the claim bit");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL|KNTWR_AI_TARGET_CULL_SHADOW; Check(start(&config)==1,"brain-target-cull and its shadow are exclusive");
    config.ai_ctrl_flags=KNTWR_AI_RETARGET_JITTER|KNTWR_AI_CTRL_GEOMETRY|KNTWR_AI_TARGET_CULL_SHADOW;
    Check(start(&config)==2,"brain-step counters coexist with geometry in separate rows");
    config.ai_ctrl_flags=KNTWR_AI_RETARGET_JITTER|KNTWR_AI_CTRL_HISTOGRAM; Check(start(&config)==2,"brain-retarget-jitter combines with the histogram mode");
    config.ai_ctrl_flags=KNTWR_AI_RETARGET_JITTER; config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"brain-retarget-jitter without a routed tick refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2; Check(start(&config)==2,"brain-retarget-jitter coexists with ai_async2");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL; Check(start(&config)==2,"brain-target-cull coexists with ai_async2");
    config.ai_ctrl_flags=KNTWR_AI_TARGET_CULL_SHADOW; Check(start(&config)==2,"brain-target-cull-shadow coexists with ai_async2");
    config.ai_ctrl_flags=KNTWR_AI_RETARGET_JITTER;
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_CTRL; Check(start(&config)==1,"brain-retarget-jitter excludes the controller offload");
    config.ai_ctrl_flags=0;
    // --drag-ladder: a standalone gameplay bit (no routed tick needed), known bits only.
    config.enabled_mask=KNTWR_AI_ASYNC; config.gameplay_flags=KNTWR_DRAG_LADDER;
    Check(start(&config)==2,"drag-ladder passes validation and refuses a foreign main image");
    config.gameplay_flags=KNTWR_GAMEPLAY_FLAGS_VALID+1; Check(start(&config)==1,"drag-ladder unknown gameplay flag bit refused");
    config.gameplay_flags=0x80000000u; Check(start(&config)==1,"drag-ladder high gameplay flag bit refused");
    config.gameplay_flags=0;
    config.gameplay_flags=KNTWR_LARGE_BATTLE;
    Check(start(&config)==2,"explicit large-battle mode passes standard-route config validation");
    config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"large-battle mode refuses an unrouted custom feature mask");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_FORMATION;
    Check(start(&config)==1,"large-battle mode refuses the alternate formation manager route");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_BALLISTICS;
    Check(start(&config)==1,"large-battle mode refuses the low-prefix-only ballistic cache");
    config.enabled_mask=KNTWR_AI_ASYNC; config.gameplay_flags=0;
    // --wounded: a standalone gameplay bit with a packed percent field; flag and percent travel together, percent stays 1..100.
    config.gameplay_flags=KNTWR_WOUNDED|(33u<<KNTWR_WOUNDED_PCT_SHIFT);
    Check(start(&config)==2,"wounded passes validation and refuses a foreign main image");
    config.gameplay_flags=KNTWR_WOUNDED|(100u<<KNTWR_WOUNDED_PCT_SHIFT);
    Check(start(&config)==2,"wounded percent 100 accepted");
    config.gameplay_flags=KNTWR_DRAG_LADDER|KNTWR_WOUNDED|(33u<<KNTWR_WOUNDED_PCT_SHIFT);
    Check(start(&config)==2,"wounded combines with drag-ladder");
    config.gameplay_flags=KNTWR_WOUNDED; Check(start(&config)==1,"wounded without a percent refused");
    config.gameplay_flags=KNTWR_WOUNDED|(101u<<KNTWR_WOUNDED_PCT_SHIFT); Check(start(&config)==1,"wounded percent above 100 refused");
    config.gameplay_flags=(33u<<KNTWR_WOUNDED_PCT_SHIFT); Check(start(&config)==1,"wounded percent without the flag refused");
    config.gameplay_flags=0;
    // --ai-prepass-*: routed tick, no ai_async2, census combines only with presize, known bits only.
    config.enabled_mask=KNTWR_AI_ASYNC; config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS;
    Check(start(&config)==2,"ai-prepass census passes validation and refuses a foreign main image");
    config.ai_prepass_flags=KNTWR_AI_PRESIZE; Check(start(&config)==2,"ai-presize passes validation");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_PRESIZE; Check(start(&config)==2,"ai-prepass census+presize passes validation");
    config.ai_prepass_flags=KNTWR_AI_POLY_SHADOW; Check(start(&config)==2,"ai-poly-shadow passes validation");
    config.ai_prepass_flags=KNTWR_AI_POLY; Check(start(&config)==2,"ai-poly passes validation");
    config.ai_prepass_flags=KNTWR_AI_POLY|KNTWR_AI_PRESIZE; Check(start(&config)==2,"ai-poly combines with presize");
    config.ai_prepass_flags=KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY; Check(start(&config)==1,"ai-poly-shadow and ai-poly exclude each other");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY; Check(start(&config)==1,"ai-poly excludes the census");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW; Check(start(&config)==1,"ai-poly-shadow excludes the census");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_FLAGS_VALID+1; Check(start(&config)==1,"ai-prepass unknown flag bit refused");
    config.ai_prepass_flags=0x80; Check(start(&config)==1,"ai-prepass bit 0x80 refused");
    config.ai_prepass_flags=KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST; Check(start(&config)==2,"ai-record-test passes validation with ai-poly");
    config.ai_prepass_flags=KNTWR_AI_POLY_SHADOW|KNTWR_AI_RECORD_TEST_SHADOW; Check(start(&config)==2,"ai-record-test-shadow passes validation with ai-poly-shadow");
    config.ai_prepass_flags=KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST|KNTWR_AI_PRESIZE|(200u<<KNTWR_AI_SPIRAL_CAP_SHIFT); Check(start(&config)==2,"ai-record-test combines with presize and the spiral cap");
    config.ai_prepass_flags=KNTWR_AI_RECORD_TEST; Check(start(&config)==1,"ai-record-test without a poly bit refused");
    config.ai_prepass_flags=KNTWR_AI_RECORD_TEST_SHADOW; Check(start(&config)==1,"ai-record-test-shadow without a poly bit refused");
    config.ai_prepass_flags=KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST|KNTWR_AI_RECORD_TEST_SHADOW; Check(start(&config)==1,"ai-record-test-shadow and ai-record-test exclude each other");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY|KNTWR_AI_RECORD_TEST; Check(start(&config)==1,"ai-record-test excludes the census");
    config.ai_prepass_flags=KNTWR_AI_SPIRAL_CENSUS; Check(start(&config)==2,"ai-spiral-census passes validation");
    config.ai_prepass_flags=200u<<KNTWR_AI_SPIRAL_CAP_SHIFT; Check(start(&config)==2,"ai-spiral-cap-m 200 passes validation");
    config.ai_prepass_flags=0xFFFFu<<KNTWR_AI_SPIRAL_CAP_SHIFT; Check(start(&config)==2,"ai-spiral-cap-m 65535 passes validation");
    config.ai_prepass_flags=KNTWR_AI_SPIRAL_CAP_MIN_M<<KNTWR_AI_SPIRAL_CAP_SHIFT; Check(start(&config)==2,"ai-spiral-cap-m 20 passes validation");
    config.ai_prepass_flags=19u<<KNTWR_AI_SPIRAL_CAP_SHIFT; Check(start(&config)==1,"ai-spiral-cap-m below the first ring refused");
    config.ai_prepass_flags=1u<<KNTWR_AI_SPIRAL_CAP_SHIFT; Check(start(&config)==1,"ai-spiral-cap-m 1 refused");
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_SPIRAL_CENSUS|(200u<<KNTWR_AI_SPIRAL_CAP_SHIFT); Check(start(&config)==2,"ai-spiral combines with the prepass census");
    config.ai_prepass_flags=KNTWR_AI_POLY|KNTWR_AI_PRESIZE|(200u<<KNTWR_AI_SPIRAL_CAP_SHIFT); Check(start(&config)==2,"ai-spiral combines with ai-poly and presize");
    config.ai_prepass_flags=200u<<KNTWR_AI_SPIRAL_CAP_SHIFT; config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"ai-spiral without a routed tick refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2; Check(start(&config)==1,"ai-spiral excludes ai_async2");
    config.enabled_mask=KNTWR_AI_ASYNC;
    config.ai_prepass_flags=KNTWR_AI_PREPASS_CENSUS; config.enabled_mask=KNTWR_BATCH64;
    Check(start(&config)==1,"ai-prepass without a routed tick refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_ASYNC2; Check(start(&config)==1,"ai-prepass excludes ai_async2");
    config.ai_prepass_flags=0;
    config.enabled_mask=KNTWR_BRAIN; config.main_thread_id=1; Check(start(&config)==1,"brain profiling without profile refused"); config.main_thread_id=0;
    config.enabled_mask=KNTWR_AI_CTRL; Check(start(&config)==1,"controller offload without ai refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_BUDGET_EMA; Check(start(&config)==1,"retired EMA budget refused with ai");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_SAFE_PARK; Check(start(&config)==1,"retired unsafe parking refused with ai");
    config.enabled_mask=KNTWR_BATCH64; config.brain_flags=KNTWR_BRAIN_CENSUS;
    Check(start(&config)==1,"brain census requires brain2");
    config.brain_flags=KNTWR_BRAIN_TIMING;
    Check(start(&config)==1,"brain timing requires brain2");
    config.brain_flags=KNTWR_BRAIN_NODE_SHADOW;
    Check(start(&config)==1,"node shadow requires brain2");
    config.brain_flags=KNTWR_BRAIN_FIRE_SHADOW;
    Check(start(&config)==1,"sequence shadow requires brain2");
    config.enabled_mask=KNTWR_BRAIN2; config.brain_flags=16u;
    Check(start(&config)==1,"brain parallel without census or quiet refused");
    config.brain_flags=0x08000000u;
    Check(start(&config)==1,"unknown brain flags refused");
    config.enabled_mask=KNTWR_BRAIN2; config.brain_flags=KNTWR_BRAIN_HOT_FINALIZER;
    Check(start(&config)==1,"brain hot finalizer conflicts with BRAIN2 routing");
    config.enabled_mask=KNTWR_BRAIN|KNTWR_PROFILE; config.main_thread_id=GetCurrentThreadId(); config.brain_flags=KNTWR_BRAIN_HOT_STEP;
    Check(start(&config)==1,"brain hot step conflicts with BRAIN vtable routing");
    config.enabled_mask=KNTWR_BATCH64; config.main_thread_id=0; config.brain_flags=KNTWR_BRAIN_HOT_TERRAIN|KNTWR_BRAIN_CENSUS;
    Check(start(&config)==1,"brain hot excludes every legacy BRAIN2 body flag");
    config.enabled_mask=KNTWR_BRAIN2; config.brain_flags=0;
    {
        // Per-unit brain slices: every refusal is a pure validation result (no activation).
        const U unit=KNTWR_BRAIN_UNIT_FATIGUE;
        const U bad[]={unit|KNTWR_BRAIN_CENSUS,unit|KNTWR_BRAIN_TIMING,unit|KNTWR_BRAIN_NODE_SHADOW,unit|KNTWR_BRAIN_FIRE_SHADOW,
                       unit|KNTWR_BRAIN_FINALIZER_SHADOW,unit|KNTWR_BRAIN_UNIT_SHADOW,unit|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_CENSUS,
                       unit|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET,KNTWR_BRAIN_UNIT_FATIGUE_SHADOW,KNTWR_BRAIN_UNIT_POSTURE_SHADOW,
                       KNTWR_BRAIN_UNIT_ENGAGE_SHADOW};
        config.workers=2;
        for (unsigned k=0;k<sizeof(bad)/sizeof(bad[0]);++k) { config.brain_flags=bad[k]; Check(start(&config)==1,"unit brain flag combination refused"); }
        config.workers=0;
        const U saved=config.enabled_mask;
        config.enabled_mask=KNTWR_BATCH64; config.brain_flags=unit; Check(start(&config)==1,"unit brain flag requires brain2");
        config.enabled_mask=saved;
    }
    config.brain_flags=KNTWR_BRAIN_UNIT_SHADOW|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_CENSUS; config.workers=2;
    Check(start(&config)==1,"unit shadow with brain parallel refused");
    config.brain_flags=KNTWR_BRAIN_UNIT_SHADOW|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET;
    Check(start(&config)==1,"unit shadow with brain quiet refused");
    {
        const U others[]={KNTWR_BRAIN_CENSUS,KNTWR_BRAIN_TIMING,KNTWR_BRAIN_NODE_SHADOW,KNTWR_BRAIN_FIRE_SHADOW,
                          KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET,KNTWR_BRAIN_FINALIZER_SHADOW,KNTWR_BRAIN_UNIT_SHADOW};
        for (unsigned k=0;k<sizeof(others)/sizeof(others[0]);++k) {
            config.brain_flags=KNTWR_BRAIN_S0|others[k];
            Check(start(&config)==1,"brain S0 excludes every other brain flag");
        }
    }
    config.enabled_mask=KNTWR_BATCH64; config.brain_flags=KNTWR_BRAIN_S0;
    Check(start(&config)==1,"brain S0 requires brain2");
    {
        // --brain-locality owns the occurrence call and the S0 row; the ETW option requires the base bit.
        const U L=KNTWR_BRAIN_LOCALITY;
        const U bad[]={L|KNTWR_BRAIN_CENSUS,L|KNTWR_BRAIN_TIMING,L|KNTWR_BRAIN_NODE_SHADOW,L|KNTWR_BRAIN_FIRE_SHADOW,
                       L|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET,L|KNTWR_BRAIN_FINALIZER_SHADOW,L|KNTWR_BRAIN_UNIT_SHADOW,L|KNTWR_BRAIN_S0,
                       L|KNTWR_BRAIN_UNIT_FATIGUE,L|KNTWR_BRAIN_UNIT_POSTURE,L|KNTWR_BRAIN_UNIT_ENGAGE,
                       L|KNTWR_BRAIN_KERNEL_SHADOW,KNTWR_BRAIN_LOCALITY_MARK,
                       L|KNTWR_BRAIN_LOCALITY_MARK|KNTWR_BRAIN_S0,L|KNTWR_BRAIN_LOCALITY_MARK|KNTWR_BRAIN_CENSUS};
        config.enabled_mask=KNTWR_BRAIN2; config.workers=2;
        for (unsigned k=0;k<sizeof(bad)/sizeof(bad[0]);++k) { config.brain_flags=bad[k]; Check(start(&config)==1,"locality flag combination refused"); }
        config.workers=0;
        config.enabled_mask=KNTWR_BATCH64; config.brain_flags=L; Check(start(&config)==1,"locality requires brain2");
    }
    config.enabled_mask=KNTWR_BATCH64; config.brain_flags=KNTWR_BRAIN_UNIT_SHADOW;
    Check(start(&config)==1,"unit shadow requires brain2");
    config.enabled_mask=KNTWR_BRAIN2;
    config.workers=2;
    config.brain_flags=KNTWR_BRAIN_QUIET;
    Check(start(&config)==1,"brain quiet without parallel refused");
    config.brain_flags=KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET|KNTWR_BRAIN_CENSUS;
    Check(start(&config)==1,"brain quiet with census refused");
    config.brain_flags=KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET|KNTWR_BRAIN_TIMING;
    Check(start(&config)==1,"brain quiet with timing refused");
    config.brain_flags=KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET|KNTWR_BRAIN_FINALIZER_SHADOW;
    Check(start(&config)==1,"brain quiet with a shadow refused");
    config.workers=0; config.brain_flags=KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET;
    Check(start(&config)==1,"brain quiet parallel without workers refused");
    config.brain_flags=0;
    config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE; Check(start(&config)==1,"combined loco and collision require explicit owned grid and movement flags");
    config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE_LOD; Check(start(&config)==1,"loco and collision LOD are refused");
    config.enabled_mask=KNTWR_LOCO|KNTWR_PROFILE|KNTWR_BRAIN; config.main_thread_id=1;
    Check(start(&config)==1,"loco and brain profiling slots are refused"); config.main_thread_id=0;
    config.enabled_mask=KNTWR_BATCH64; config.loco_flags=KNTWR_LOCO_CLONE; Check(start(&config)==1,"loco clone flag without the loco feature refused");
    config.loco_flags=KNTWR_LOCO_PARALLEL; Check(start(&config)==1,"loco parallel flag without the loco feature refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL; Check(start(&config)==1,"loco parallel and clone flags without the loco feature refused");
    config.loco_flags=KNTWR_LOCO_GRID; Check(start(&config)==1,"loco grid without the loco feature refused");
    config.loco_flags=KNTWR_LOCO_GRID_VERIFY; Check(start(&config)==1,"grid verification without the loco feature refused");
    config.enabled_mask=KNTWR_LOCO; config.loco_flags=KNTWR_LOCO_PARALLEL; Check(start(&config)==1,"loco parallel without clone refused");
    config.loco_flags=KNTWR_LOCO_SHADOW; Check(start(&config)==1,"loco shadow without clone refused");
    config.loco_flags=KNTWR_LOCO_GRID|KNTWR_LOCO_PARALLEL; Check(start(&config)==1,"grid does not relax parallel's clone dependency");
    config.loco_flags=KNTWR_LOCO_GRID|KNTWR_LOCO_QUIET; Check(start(&config)==1,"grid does not relax quiet's owned-service dependency");
    config.loco_flags=KNTWR_LOCO_RELINK_SHADOW; Check(start(&config)==1,"relink shadow without owned services and grid refused");
    config.loco_flags=KNTWR_LOCO_GRID_INCREMENTAL; Check(start(&config)==1,"incremental grid without the grid refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID_INCREMENTAL; Check(start(&config)==1,"incremental grid with owned services but without the grid refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_RELINK_WORKERS; Check(start(&config)==1,"relink workers without the grid refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_GRID|KNTWR_LOCO_RELINK_WORKERS; Check(start(&config)==1,"relink workers without owned services refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_RELINK_SHADOW|KNTWR_LOCO_RELINK_WORKERS; Check(start(&config)==1,"relink shadow and workers are exclusive");
    config.loco_flags=KNTWR_LOCO_OWNED_SERVICES; Check(start(&config)==1,"loco owned services without clone and parallel refused");
    config.loco_flags=KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet without clone, parallel and owned services refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet without owned services refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_SHADOW|KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet with shadow but without owned services refused");
    config.loco_flags=KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet with owned services but without clone and parallel refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet with owned services and clone but without parallel refused");
    config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_OWNED_SERVICES; Check(start(&config)==1,"loco owned services without parallel refused");
    config.loco_flags=KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES; Check(start(&config)==1,"loco owned services with parallel but without clone refused");
    config.enabled_mask=KNTWR_BATCH64; config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES; Check(start(&config)==1,"loco owned services without the loco feature refused");
    config.enabled_mask=KNTWR_BATCH64; config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET; Check(start(&config)==1,"loco quiet without the loco feature refused");
    config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE; config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL;
    Check(start(&config)==1,"combined loco and collision without owned services and grid refused");
    const U combinedFlags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID;
    const U requiredFlags[]={KNTWR_LOCO_CLONE,KNTWR_LOCO_PARALLEL,KNTWR_LOCO_OWNED_SERVICES,KNTWR_LOCO_GRID};
    for(U missing:requiredFlags) {
        config.loco_flags=combinedFlags&~missing;
        Check(start(&config)==1,"combined mode rejects each missing requirement");
    }
    config.loco_flags=combinedFlags|KNTWR_LOCO_GRID_VERIFY;
    config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_COLLIDE_LOD;
    Check(start(&config)==1,"complete combined flags do not relax collision LOD exclusion");
    config.enabled_mask=KNTWR_LOCO; config.loco_flags=KNTWR_LOCO_NO_STREAM_MOVE; Check(start(&config)==1,"movement stream control requires owned services");
    config.loco_flags=0;
    config.enabled_mask=KNTWR_AI_CENSUS; config.main_thread_id=GetCurrentThreadId(); Check(start(&config)==1,"ai census without ai refused");
    config.enabled_mask=KNTWR_AI_ASYNC|KNTWR_AI_CENSUS; config.main_thread_id=0; Check(start(&config)==1,"ai census without a main thread id refused");
    config.main_thread_id=0;
    config.enabled_mask=KNTWR_BATCH64;
    kntwr_status snapshot={};
    Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_IDLE && !snapshot.retained_bytes,"rejected starts publish no runtime resources");
    BindOwnedImage(import);
    if(child) {
        if(!strncmp(argv[3],"--bitmap-",9)) return BitmapFixture(argv[3],start,stop,state,config);
        if(!strncmp(argv[3],"--capacity-",11)) return CapacityLifecycleFixture(argv[3],start,stop,state,config);
        if(!strcmp(argv[3],"--profile-selection")) return ProfileSelectionFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--grid-census")) return GridCensusFixture(false,start,stop,state,config);
        if(!strcmp(argv[3],"--grid-census-late-enable")) return GridCensusFixture(true,start,stop,state,config);
        if(!strcmp(argv[3],"--allocator-pool-fault")) return AllocatorFailureFixture(false,1,start,stop,state,config);
        if(!strcmp(argv[3],"--allocator-ai-fault")) return AllocatorFailureFixture(true,1,start,stop,state,config);
        if(!strcmp(argv[3],"--allocator-free-fault")) return AllocatorFailureFixture(false,2,start,stop,state,config);
        if(!strcmp(argv[3],"--visual-native-arenas")) return VisualArenaFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--sync-native")) return SyncNativeFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--ai-completion")) return AiCompletionFixture(false,start,stop,state,config);
        if(!strcmp(argv[3],"--ai-completion-controller")) return AiCompletionFixture(true,start,stop,state,config);
        if(!strcmp(argv[3],"--ai-timer-stream")) return AiTimerStreamFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--timer-installed-route-matrix"))
            return InstalledTimerRouteMatrixFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--ai-census")) return AiCensusFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--ai-prepass")) return AiPrepassFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--ai-async2")) return AiAsync2Fixture(start,stop,state,config);
        if(!strcmp(argv[3],"--ai-deferred")) return AiDeferredFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--loco-owned-activation-refusal")) return LocoOwnedActivationRefusalFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-lifecycle")) return BattleOwnedLifecycleFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-activation")) return BattleOwnedTransitionFixture(0,start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-stop-transition")) return BattleOwnedTransitionFixture(1,start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-stop-conflict")) return BattleOwnedTransitionFixture(2,start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-cleanup-fatal")) return BattleCleanupFatalChild(argv[1],argv[2]);
        const char fatalPrefix[]="--battle-owned-cleanup-fatal=";
        if(!strncmp(argv[3],fatalPrefix,sizeof(fatalPrefix)-1)) {
            U proof=0; char extra=0;
            if(sscanf_s(argv[3]+sizeof(fatalPrefix)-1,"%x%c",&proof,&extra,1u)!=1 || !proof) return 2;
            return BattleOwnedTerminalFixture(true,reinterpret_cast<HANDLE>(static_cast<uintptr_t>(proof)),start,stop,state,config);
        }
        if(!strcmp(argv[3],"--battle-owned-native-only-refusal"))
            return BattleOwnedTerminalFixture(false,nullptr,start,stop,state,config);
        if(!strcmp(argv[3],"--battle-owned-initial-publish-destroy"))
            return BattleInitialDisplayRetireFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--system-route-abi")) return SystemRouteAbiFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--system-startup-quiescence")) return SystemStartupQuiescenceFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--va-budget")) return VirtualBudgetFixture(false,start,stop,state,config);
        if(!strcmp(argv[3],"--va-budget-post")) return VirtualBudgetFixture(true,start,stop,state,config);
        if(!strcmp(argv[3],"--va-budget-periodic")) return PeriodicBudgetFixture(start,stop,state,config);
        if(!strcmp(argv[3],"--grid-probation")) return GridProbationFixture(start,stop,state,config);
        if(!strncmp(argv[3],"--cavalry-entry-",16)) {
            const int result=CavalryEntryFixture(argv[3],start,stop,state,config);
            if(result || strcmp(argv[3],"--cavalry-entry-lifecycle")) return result;
            return CavalryRelocation(start,stop,state,config);
        }
        if(!strncmp(argv[3],"--brain-hot-",12)) return BrainHotFixture(argv[3],start,stop,state,config);
        return !strcmp(argv[3],"--install-conflict") ? InstallConflict(start,stop,state,config) : VisualFixture(argv[3],start,stop,state,config);
    }
    if(!failures) Check(RunChild(argv[1],argv[2],"--profile-selection"),"default-off and explicit-on profiling lifecycle child passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--loco-spatial-config"),"spatial census explicit configuration child passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--grid-census"),"census-first lifecycle child passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--grid-census-late-enable"),"late census admission refusal child passed");
    U* slot=At(0x1345374);
    const U original=0x78bac0+delta;
    Check(*slot==original && ReadOnly(slot),"pristine read-only batch worker slot");
    // Calibration belongs to the runtime epoch, even before any pool work exists.
    const U censusFlags[]={KNTWR_POOL_CENSUS,KNTWR_POOL_CENSUS|KNTWR_TICK_SPIN_ASSIST};
    for(U flags:censusFlags) {
        if(failures) break;
        config.scheduling_flags=flags;
        Check(start(&config)==0 && WaitActive(state),"census-enabled batch lifecycle starts without a pool");
        Check(ReadState(state,snapshot),"census-enabled active status is sequence-consistent");
        const U* c=snapshot.pool_census;
        const auto pair=[&](unsigned word) { return static_cast<uint64_t>(c[word])|(static_cast<uint64_t>(c[word+1])<<32); };
        LARGE_INTEGER frequency={};
        Check(c[0]==KNTWR_POOL_CENSUS_VERSION && c[1]==0,
              "pool census publishes version and no used rows before any dispatch");
        Check(pair(2)!=0 && pair(4)!=0,"pool census captures nonzero start QPC and TSC pairs");
        Check(pair(6)!=0 && pair(8)!=0 && pair(6)>=pair(2) && pair(8)>=pair(4),
              "pool census publishes ordered nonzero QPC and TSC calibration pairs");
        Check(QueryPerformanceFrequency(&frequency) && pair(10)!=0 && pair(10)==static_cast<uint64_t>(frequency.QuadPart),
              "pool census publishes the process QPC frequency pair");
        Check(stop(nullptr)==0,"census-enabled lifecycle stops");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,
              "census-enabled lifecycle publishes stopped status");
        Check(*slot==original && ReadOnly(slot),"census-enabled stop restores batch slot and protection");
    }
    config.scheduling_flags=0;
    U retained=0;
    for(unsigned i=0;i<80 && !failures;++i) {
        Check(start(&config)==0,"start/restart accepted");
        Check(WaitActive(state),"batch hook became active");
        Check(ReadState(state,snapshot) && AllPoolCensusWordsZero(snapshot),
              "census-off restart clears every pool census word from the prior epoch");
        Check(*slot!=original && ReadOnly(slot),"published hook retains read-only protection");
        Check(start(&config)==1,"duplicate start refused");
        Check(stop(nullptr)==0,"stop joins the monitor");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask && !snapshot.root,"stopped snapshot published");
        Check(AllPoolCensusWordsZero(snapshot),"census-off stopped status keeps all pool census words zero");
        Check(*slot==original && ReadOnly(slot),"original slot and protection restored");
        if(!i) retained=snapshot.retained_bytes;
        else Check(snapshot.retained_bytes==retained,"restart reuses the clone allocation");
        Check(stop(nullptr)==0,"stop is idempotent");
    }
    for(unsigned i=0;i<80 && !failures;++i) {
        Check(start(&config)==0,"immediate restart accepted");
        Check(stop(nullptr)==0,"immediate cancellation joins the monitor");
        Check(*slot==original && ReadOnly(slot),"immediate cancellation leaves no hook");
    }
    for(unsigned i=0;i<32 && !failures;++i) {
        Check(start(&config)==0 && WaitActive(state),"start for concurrent stop/restart");
        StopCall call={stop,0xffffffffu};
        HANDLE stopper=CreateThread(nullptr,0,ConcurrentStop,&call,0,nullptr);
        Check(stopper!=nullptr,"create concurrent stop caller");
        if(!stopper) break;
        const ULONGLONG deadline=GetTickCount64()+3000;
        bool stopped=false;
        while(GetTickCount64()<deadline) {
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED) { stopped=true; break; }
            YieldProcessor();
        }
        Check(stopped,"monitor publishes stopped phase");
        Check(stop(nullptr)==0,"concurrent stop acknowledgement joins the same monitor");
        Check(start(&config)==0,"restart cannot race the old monitor tail");
        Check(WaitForSingleObject(stopper,3000)==WAIT_OBJECT_0 && call.result==0,"first stop caller completed");
        CloseHandle(stopper);
        Check(stop(nullptr)==0,"stop the restarted generation");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && *slot==original,"no false completion from an old generation");
    }
    if(!failures) {
        U* walkSlot=At(0x133e2dc);
        const U walkOriginal=0x702bb0+delta;
        Check(*walkSlot==walkOriginal && ReadOnly(walkSlot),"pristine read-only planner state slot");
        config.enabled_mask=KNTWR_PROFILE; config.main_thread_id=GetCurrentThreadId();
        Check(start(&config)==0 && WaitActive(state,KNTWR_PROFILE),"profile publishes primary walk route");
        Check(*walkSlot!=walkOriginal && ReadOnly(walkSlot),"planner gate retains read-only slot protection");
        Check(stop(nullptr)==0,"profile stop joins sampler and owner monitor");
        Check(*walkSlot==walkOriginal && ReadOnly(walkSlot),"planner slot and protection restored");
        config.enabled_mask=KNTWR_BATCH64; config.main_thread_id=0;
    }
    if(!failures) {
        // KNTWR_BRAIN: slot +0x0C of all 23 registry vtables is published (read-only protection retained) and restored with the
        // runtime; without the feature none is touched; no counter moves without work (no tick runs in the owned image).
        U* cells[KNTWR_BRAIN_SLOTS];
        bool pristine=true;
        for(unsigned i=0;i<KNTWR_BRAIN_SLOTS;++i) { cells[i]=At(kBrain[i].table+0x0c); pristine=pristine && *cells[i]==kBrain[i].original+delta && ReadOnly(cells[i]); }
        Check(pristine,"all 23 registry vtable slots +0x0C pristine and read-only");
        config.main_thread_id=GetCurrentThreadId();
        for(unsigned cycle=0;cycle<12 && !failures;++cycle) {
            const bool brain=(cycle&1)==0;
            config.enabled_mask=KNTWR_PROFILE|(brain ? KNTWR_BRAIN : 0u);
            Check(start(&config)==0 && WaitActive(state,config.enabled_mask),"brain profiling cycle became active");
            U entry[5]={};
            bool published=true, consistent=true;
            for(unsigned i=0;i<KNTWR_BRAIN_SLOTS;++i) {
                const U cur=*cells[i], orig=kBrain[i].original+delta;
                published=published && ReadOnly(cells[i]);
                if(!brain) { published=published && cur==orig; continue; }
                unsigned family=5;
                for(unsigned f=0;f<5;++f) if(kBrain[i].original==kBrainFamilyOriginal[f]) family=f;
                published=published && cur!=orig && InRuntime(cur) && family<5;
                if(family<5) { if(!entry[family]) entry[family]=cur; else consistent=consistent && entry[family]==cur; }
            }
            bool distinct=true;
            if(brain) for(unsigned a=0;a<5;++a) for(unsigned b=a+1;b<5;++b) distinct=distinct && entry[a] && entry[b] && entry[a]!=entry[b];
            Check(published,brain ? "all 23 brain slots published read-only to entry thunks" : "profile alone leaves every brain slot untouched");
            Check(consistent && distinct,"slots of one family share one entry, families differ");
            Check(ReadState(state,snapshot) && snapshot.requested_mask==config.enabled_mask && snapshot.active_mask==config.enabled_mask,"brain request and activation published");
            Check(AllBrainWordsZero(snapshot),"no brain counter without work");
            Check(AllCollisionWordsZero(snapshot),"no collision counter without routed tick work");
            Check(stop(nullptr)==0,"brain profiling stop joins the monitor");
            bool restored=true;
            for(unsigned i=0;i<KNTWR_BRAIN_SLOTS;++i) restored=restored && *cells[i]==kBrain[i].original+delta && ReadOnly(cells[i]);
            Check(restored,"stop restores all 23 brain slots and their protection");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,"brain stop published");
        }
        config.enabled_mask=KNTWR_BATCH64; config.main_thread_id=0;
    }
    if(!failures) Check(RunChild(argv[1],argv[2],"--install-conflict"),"foreign brain slot refusal scenario (child process) passed");
    if(!failures) {
        // KNTWR_AI_ASYNC: world/manager admission is independent of synchronous versus TBB scheduling.
        // No think runs in these idle cycles: counters stay zero and the worker sleeps without OS suspension.
        U* taskSlot=At(0x132e954);
        const U taskOriginal=0x5cc390+delta;
        const U aiMasks[]={
            KNTWR_AI_ASYNC|KNTWR_BATCH64, KNTWR_AI_ASYNC,
            KNTWR_AI_ASYNC|KNTWR_AI_CTRL};
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot),"pristine read-only tick task slot");
        config.enabled_mask=aiMasks[0];
        Put(model,0xB0,A(armyManager));
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"start with the ai feature and no world");
        Sleep(80); // several 10 ms monitor polls
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              *taskSlot==taskOriginal && *slot==original,"ai waits for a world, not for asynchronous scheduling");
        Put(model,0xB0,0);
        Put(model,0,A(root));
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && snapshot.probe==6 &&
              !snapshot.active_mask,"AI without formation refuses a missing army manager instead of cancelling every job");
        Put(model,0xB0,A(armyManager));
        Check(WaitActive(state,aiMasks[0]),"synchronous AI binds its manager and becomes active");
        Check(*taskSlot!=taskOriginal && ReadOnly(taskSlot),"tick task hook published for the ai feature");
        Check(ReadState(state,snapshot) && AiEventWorker(snapshot),"ai worker owns no suspension after activation");
        Check(stop(nullptr)==0,"ai stop joins the monitor and the think worker");
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"ai stop restores the task slot and protection");
        for(unsigned i=0;i<16 && !failures;++i) {
            const U mask=aiMasks[i%(sizeof(aiMasks)/sizeof(aiMasks[0]))];
            config.enabled_mask=mask;
            Check(start(&config)==0 && WaitActive(state,mask),"ai policy start/restart accepted");
            Check(ReadState(state,snapshot) && snapshot.requested_mask==mask,"ai policy request published");
            bool zero=true;
            for(unsigned w=0;w<32;++w) zero=zero && !(w<16 && snapshot.ai_words[w]) && !snapshot.ai_extra_words[w] && !snapshot.crash_words[w];
            for(unsigned w=0;w<6;++w) zero=zero && !snapshot.ai_slice_words[w];
            for(unsigned w=0;w<8;++w) zero=zero && !snapshot.ai_validation_words[w];
            for(unsigned w=0;w<2;++w) zero=zero && !snapshot.ai_slice_site_words[w];
            for(unsigned w=0;w<KNTWR_AI_SLICE_BUDGET_WORDS;++w) zero=zero && !snapshot.ai_slice_budget_words[w];
            for(unsigned w=0;w<16;++w) zero=zero && !snapshot.ai_ctrl_words[w];
            for(unsigned w=0;w<8;++w) zero=zero && !snapshot.ai_park_words[w];
            for(unsigned w=0;w<KNTWR_AI_COMPLETION_WORDS;++w) zero=zero && !snapshot.ai_completion_words[w];
            Check(AiEventWorker(snapshot),"ai restart leaves the event worker unsuspended");
            Check(zero,"no think ran in the owned image and the crash capture stayed silent");
            Check(stop(nullptr)==0,"ai stop joins the monitor and the think worker");
            Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"ai stop restores every slot");
        }
        root[0x2829c]=0;
        config.enabled_mask=KNTWR_BATCH64;
    }
    if(!failures) {
        // BRAIN2 v2 owns site 6 only while active. It needs no worker pool,
        // preserves world-identity lifecycle across scheduling modes, and keeps profiling entry
        // slots original in both observation and serial-census modes.
        auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(dll,"kntwr_site_callee"));
        Check(siteCallee!=nullptr,"site callee diagnostic export present");
        U* taskSlot=At(0x132e954); U* cells[KNTWR_BRAIN_SLOTS];
        const U taskOriginal=0x5cc390+delta, loopOriginal=0x585d10+delta;
        for(unsigned i=0;i<KNTWR_BRAIN_SLOTS;++i) cells[i]=At(kBrain[i].table+0x0c);
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot),"pristine read-only tick task slot");
        config.enabled_mask=KNTWR_BRAIN2|KNTWR_BATCH64; config.workers=2;
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"start with the brain2 feature and no world");
        Sleep(80); // several 10 ms monitor polls
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              *taskSlot==taskOriginal && *slot==original && AllBrain2WordsZero(snapshot),"brain2 waits for a world and counters stay zero");
        Check(siteCallee && siteCallee(6)==loopOriginal,"entity loop site stays the original until the world is present");
        Put(model,0,A(root));
        Check(WaitActive(state,config.enabled_mask),"synchronous brain2 became active with the exact mask");
        Check(*taskSlot!=taskOriginal && ReadOnly(taskSlot),"tick task hook published for the brain2 feature");
        Check(ReadState(state,snapshot) && AllBrain2WordsZero(snapshot),"brain2 counters are zero without a dispatch");
        Check(siteCallee && siteCallee(6)!=loopOriginal && InRuntime(siteCallee(6)),"entity loop site bound to the host dispatcher while brain2 is active");
        const U brain2Generation=snapshot.generation, brain2Task=*taskSlot;
        U brain2Before[KNTWR_BRAIN2_WORDS];
        memcpy(brain2Before,snapshot.brain2_words,sizeof(brain2Before));
        root[0x2829c]=1;
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && snapshot.generation==brain2Generation &&
              snapshot.probe==0x100 && *taskSlot==brain2Task,"initial synchronous brain2 switches to async without reactivation");
        root[0x2829c]=0;
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && snapshot.generation==brain2Generation &&
              snapshot.active_mask==config.enabled_mask && snapshot.probe==0 && *taskSlot==brain2Task && ReadOnly(taskSlot),
              "same-world synchronous interval keeps brain2 hooks owned and generation active");
        Check(!memcmp(brain2Before,snapshot.brain2_words,sizeof(brain2Before)),"idle synchronous brain2 interval retains counters");
        root[0x2829c]=1;
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVE && snapshot.generation==brain2Generation &&
              snapshot.probe==0x100 && *taskSlot==brain2Task,"asynchronous route resumes without reactivation");
        Check(stop(nullptr)==0,"brain2 stop joins the monitor and drains owner dispatch");
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"brain2 stop restores the task slot and protection");
        Check(ReadState(state,snapshot) && AllBrain2WordsZero(snapshot) && siteCallee && siteCallee(6)==loopOriginal,"brain2 stopped status retains zero counters and restores the original site6 callee");
        // Restart observe/census/timing modes, alone and alongside other pool features.
        struct Cycle { U mask; U workers; bool brain2; };
        const Cycle cycles[]={{KNTWR_BRAIN2|KNTWR_BATCH64,2,true},{KNTWR_BRAIN2,0,true},{KNTWR_AI_ASYNC,0,false},{KNTWR_BRAIN2|KNTWR_AI_ASYNC|KNTWR_AI_CTRL,3,true},
                              {KNTWR_BATCH64,0,false},{KNTWR_BRAIN2|KNTWR_PROFILE|KNTWR_BRAIN,1,true},
                              {KNTWR_BRAIN2|KNTWR_LOCO,0,true},{KNTWR_AI_ASYNC|KNTWR_AI_CTRL,4,false}};
        for(unsigned i=0;i<2*(sizeof(cycles)/sizeof(cycles[0])) && !failures;++i) {
            const Cycle& c=cycles[i%(sizeof(cycles)/sizeof(cycles[0]))];
            config.enabled_mask=c.mask; config.workers=c.workers;
            // The second pass adds the per-unit Stage A shadow (it needs no census and runs inline without workers).
            config.brain_flags=c.brain2 ? (i&KNTWR_BRAIN_LEGACY_FLAGS_VALID)|(i>=sizeof(cycles)/sizeof(cycles[0]) ? KNTWR_BRAIN_UNIT_SHADOW : 0u) : 0u;
            config.main_thread_id=(c.mask&KNTWR_PROFILE) ? GetCurrentThreadId() : 0;
            Check(start(&config)==0 && WaitActive(state,c.mask),"brain2 cycle became active with the exact mask");
            Check(ReadState(state,snapshot) && snapshot.requested_mask==c.mask && snapshot.active_mask==c.mask && snapshot.workers==EffectiveWorkers(c.workers),"brain2 request and activation published");
            Check(siteCallee && ((siteCallee(6)==loopOriginal)==!c.brain2) && (!c.brain2 || InRuntime(siteCallee(6))),
                  c.brain2 ? "entity loop site bound to the host dispatcher" : "entity loop site stays the original without the feature");
            Check(siteCallee && ((siteCallee(13)==0x531AF0+delta)==!(c.mask&KNTWR_LOCO)),
                  "brain and movement loop bindings coexist independently");
            Check(siteCallee && ((siteCallee(33)==0x7C8BD0+delta)==!(c.mask&KNTWR_AI_CTRL)) &&
                  (!(c.mask&KNTWR_AI_CTRL) || InRuntime(siteCallee(33))),
                  "controller site binds the host gate only with explicit ai_ctrl; ai alone stays original");
            Check(AllBrain2WordsZero(snapshot),"no brain2 counter without work");
            Check(AllTickSpinWordsZero(snapshot),"assist-off activation leaves shim and native pool spin words zero");
            if (c.brain2) {
                const U gated = (config.brain_flags & (KNTWR_BRAIN_CENSUS | KNTWR_BRAIN_NODE_SHADOW | KNTWR_BRAIN_FIRE_SHADOW |
                                                       KNTWR_BRAIN_FINALIZER_SHADOW)) ? 1u : 0u;
                Check(snapshot.brain2_route_words[0]==1 && snapshot.brain2_route_words[1]==gated &&
                      snapshot.brain2_route_words[2]==0 && snapshot.brain2_route_words[3]==0,
                      "site6 selects BRAIN_W driver for shadow without census; LOCO does not change its variant");
            }
            if(c.mask&KNTWR_BRAIN) {
                bool untouched=true;
                for(unsigned s=0;s<KNTWR_BRAIN_SLOTS;++s) untouched=untouched && *cells[s]==kBrain[s].original+delta && ReadOnly(cells[s]);
                Check(untouched,"brain profiling slots are not published while brain2 runs the clones");
            }
            bool zero=true;
            for(unsigned w=0;w<32;++w) zero=zero && !(w<16 && snapshot.ai_words[w]) && !snapshot.ai_extra_words[w] && !snapshot.crash_words[w];
            for(unsigned w=0;w<6;++w) zero=zero && !snapshot.ai_slice_words[w];
            for(unsigned w=0;w<2;++w) zero=zero && !snapshot.ai_slice_site_words[w];
            for(unsigned w=0;w<KNTWR_AI_SLICE_BUDGET_WORDS;++w) zero=zero && !snapshot.ai_slice_budget_words[w];
            for(unsigned w=0;w<16;++w) zero=zero && !snapshot.ai_ctrl_words[w];
            for(unsigned w=0;w<8;++w) zero=zero && !snapshot.ai_park_words[w];
            Check(zero,"no think ran and the crash capture stayed silent");
            Check(stop(nullptr)==0,"brain2 cycle stop drains the owner and any other feature workers");
            Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"brain2 cycle stop restores every slot");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask && AllBrain2WordsZero(snapshot),"brain2 cycle stop published with zero counters");
            Check(AllTickSpinWordsZero(snapshot),"assist-off stop leaves all tick spin words zero after pool teardown");
            Check(siteCallee && siteCallee(6)==loopOriginal,"brain2 cycle stop unbinds the dispatcher");
            Check(siteCallee && siteCallee(33)==0x7C8BD0+delta,"stop restores the original controller site");
        }
        // --brain-s0: activation starts the timer (CPU check, BRAIN_S0 family routed, calibration) without any dispatch.
        config.enabled_mask=KNTWR_BRAIN2; config.workers=0; config.main_thread_id=0; config.brain_flags=KNTWR_BRAIN_S0;
        Check(start(&config)==0 && WaitActive(state,KNTWR_BRAIN2),"brain S0 generation became active");
        Check(ReadState(state,snapshot) && snapshot.brain_s0_words[0]==1 && snapshot.brain_s0_words[1]==1 &&
              snapshot.brain_s0_words[2]==1 && snapshot.brain_s0_words[3]==6 && snapshot.brain_s0_words[4]==0 &&
              snapshot.brain_s0_words[17]!=0 && snapshot.brain_s0_words[31]==2048,
              "brain S0 published version/configured/running, 1/64 sampling, calibration and no stage");
        Check(siteCallee && siteCallee(6)!=loopOriginal && InRuntime(siteCallee(6)),"brain S0 binds the site-6 dispatcher");
        Check(stop(nullptr)==0,"brain S0 stop drains the owner");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && snapshot.brain_s0_words[2]==1 &&
              siteCallee(6)==loopOriginal,"brain S0 stop retains its row and restores site 6");
        config.ai_ctrl_flags=0; config.enabled_mask=KNTWR_BRAIN2; config.workers=0; config.main_thread_id=0; config.brain_flags=KNTWR_BRAIN_S0;
        // --brain-locality: activation starts the census (CPU check, storage, static line tables, bracket calibration) without any
        // dispatch; it reuses the S0 status row (1 census, 17 ETW markers).
        {
            const U locCycles[]={KNTWR_BRAIN_LOCALITY,KNTWR_BRAIN_LOCALITY|KNTWR_BRAIN_LOCALITY_MARK};
            const U configured[]={1u,17u};
            for (unsigned i=0;i<sizeof(locCycles)/sizeof(locCycles[0]) && !failures;++i) {
                config.enabled_mask=KNTWR_BRAIN2; config.workers=0; config.main_thread_id=0; config.brain_flags=locCycles[i];
                Check(start(&config)==0 && WaitActive(state,KNTWR_BRAIN2),"brain locality generation became active");
                const bool mark=(locCycles[i]&KNTWR_BRAIN_LOCALITY_MARK)!=0;   // pass-through: no calibration, no storage
                Check(ReadState(state,snapshot) && snapshot.brain_s0_words[0]==1 && snapshot.brain_s0_words[1]==configured[i] &&
                      snapshot.brain_s0_words[2]==1 && snapshot.brain_s0_words[4]==0 &&
                      (mark || (snapshot.brain_s0_words[3]==4 && snapshot.brain_s0_words[11]!=0 && snapshot.brain_s0_words[12]!=0 &&
                                snapshot.brain_s0_words[31]==2048)),
                      "brain locality published version/configured/running, 1/16 sampling, calibration and no stage");
                Check(siteCallee && siteCallee(6)!=loopOriginal && InRuntime(siteCallee(6)),"brain locality binds the site-6 dispatcher");
                Check(stop(nullptr)==0,"brain locality stop drains the owner");
                Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && snapshot.brain_s0_words[2]==1 &&
                      siteCallee(6)==loopOriginal,"brain locality stop retains its row and restores site 6");
            }
        }
        // Per-unit fatigue slices: shadow, live, live with S0 and a second shadow cycle. Activation pins the image tables and
        // publishes the unit policy / fatigue rows (modes 1 = shadow, 2 = live; the posture/engage half stays zero); stop restores
        // site 6. A later activation without any unit flag leaves the whole unit row zero.
        {
            const U unitCycles[]={KNTWR_BRAIN_UNIT_FATIGUE|KNTWR_BRAIN_UNIT_FATIGUE_SHADOW,KNTWR_BRAIN_UNIT_FATIGUE,
                                  KNTWR_BRAIN_S0|KNTWR_BRAIN_UNIT_FATIGUE,KNTWR_BRAIN_UNIT_FATIGUE|KNTWR_BRAIN_UNIT_FATIGUE_SHADOW};
            for (unsigned i=0;i<sizeof(unitCycles)/sizeof(unitCycles[0]) && !failures;++i) {
                config.enabled_mask=KNTWR_BRAIN2; config.workers=0; config.main_thread_id=0; config.brain_flags=unitCycles[i];
                Check(start(&config)==0 && WaitActive(state,KNTWR_BRAIN2),"unit fatigue generation became active");
                const U mode=(unitCycles[i]&KNTWR_BRAIN_UNIT_FATIGUE_SHADOW) ? 1u : 2u;
                bool halfZero=true;
                Check(ReadState(state,snapshot) && snapshot.brain_unit_policy_words[0]==1 && snapshot.brain_unit_policy_words[1]==mode &&
                      snapshot.brain_unit_policy_words[2]==0 && snapshot.brain_unit_policy_words[32]==1 &&
                      snapshot.brain_unit_policy_words[33]==mode,"unit fatigue row published version/mode and no stage at activation");
                for (unsigned w=128;w<KNTWR_BRAIN_UNIT_POLICY_WORDS;++w) halfZero=halfZero && !snapshot.brain_unit_policy_words[w];
                Check(halfZero,"the posture/engage half of the unit policy row stays zero");
                Check(siteCallee && siteCallee(6)!=loopOriginal && InRuntime(siteCallee(6)),"unit fatigue binds the site-6 dispatcher");
                Check(stop(nullptr)==0,"unit fatigue stop drains the owner");
                Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && siteCallee(6)==loopOriginal,"unit fatigue stop restores site 6");
            }
            config.brain_flags=KNTWR_BRAIN_S0;
            Check(start(&config)==0 && WaitActive(state,KNTWR_BRAIN2),"S0 only generation after unit cycles became active");
            bool zero=true;
            Check(ReadState(state,snapshot),"read state");
            for (unsigned w=0;w<KNTWR_BRAIN_UNIT_POLICY_WORDS;++w) zero=zero && !snapshot.brain_unit_policy_words[w];
            Check(zero,"a later activation without unit flags leaves every unit policy word zero");
            Check(stop(nullptr)==0,"S0-only stop after unit cycles");
        }
        root[0x2829c]=0;
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0;
        config.brain_flags=0;
    }
    if(!failures) {
        // COLLIDE shares the simulation epoch and persistent pool; no stage is invoked by this lifecycle fixture.
        U* taskSlot=At(0x132e954);
        const U taskOriginal=0x5cc390+delta;
        config.enabled_mask=KNTWR_COLLIDE; config.workers=2; config.main_thread_id=0;
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"collide start accepted without a world");
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              *taskSlot==taskOriginal && ReadOnly(taskSlot) && AllCollideWordsZero(snapshot),
              "collide activation waits for world identity");
        Put(model,0xB0,0);
        Put(model,0,A(root));
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && snapshot.probe==6 &&
              !snapshot.active_mask && *taskSlot==taskOriginal,
              "standalone collide waits for its own manager without requiring LOCO or AI");
        Put(model,0xB0,A(armyManager));
        const U boundariesBefore=activationBoundaries;
        Check(WaitActive(state,KNTWR_COLLIDE),"synchronous collide activates with exact requested mask");
        Check(*taskSlot!=taskOriginal && ReadOnly(taskSlot),"collide publishes the tick task hook");
        Check(ReadState(state,snapshot) && AllCollideWordsZero(snapshot),"collide counters remain zero without a stage");
        Check(activationBoundaries-boundariesBefore==1 &&
              snapshot.memory_words[KNTWR_MEM_PRIMARY_CAPACITY]==256 &&
              snapshot.memory_words[KNTWR_MEM_RECORD_CAPACITY]==256 &&
              snapshot.memory_words[KNTWR_MEM_COLLIDE_BYTES]>0 && snapshot.memory_words[KNTWR_MEM_LOCO_BYTES]==0,
              "standalone collide captures an empty workload once and allocates only native-audit collision storage");
        Check(stop(nullptr)==0,"collide stop drains and joins the pool");
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot),"collide stop restores task slot and protection");
        struct CollideCycle { U mask; U workers; };
        const CollideCycle cycles[]={{KNTWR_COLLIDE,0},{KNTWR_COLLIDE|KNTWR_PROFILE,2},
                                    {KNTWR_BATCH64,0},{KNTWR_COLLIDE|KNTWR_BRAIN2,3},
                                    {KNTWR_COLLIDE|KNTWR_BATCH64,1}};
        for(unsigned i=0;i<10 && !failures;++i) {
            const CollideCycle& c=cycles[i%(sizeof(cycles)/sizeof(cycles[0]))];
            config.enabled_mask=c.mask; config.workers=c.workers;
            config.main_thread_id=(c.mask&KNTWR_PROFILE) ? GetCurrentThreadId() : 0;
            Check(start(&config)==0 && WaitActive(state,c.mask),"collide restart activates exact feature mask");
            Check(ReadState(state,snapshot) && snapshot.requested_mask==c.mask && snapshot.workers==EffectiveWorkers(c.workers) &&
                  AllCollideWordsZero(snapshot),"collide restart resets counters, including disabled generations");
            Check(stop(nullptr)==0,"collide restart stop joins monitor and pool");
            Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"collide restart restores slots");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask &&
                  AllCollideWordsZero(snapshot),"collide stopped status retains zero work counters");
        }
        root[0x2829c]=0;
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0;
    }
    if(!failures) {
        auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(dll,"kntwr_site_callee"));
        U* taskSlot=At(0x132e954);
        const U taskOriginal=0x5cc390+delta, stageOriginal=0x57dc30+delta, queryOriginal=0x81a790+delta;
        config.enabled_mask=KNTWR_COLLIDE_LOD; config.workers=0; config.main_thread_id=0;
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"collision LOD start accepted without a world");
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              *taskSlot==taskOriginal && ReadOnly(taskSlot) && AllCollideLodWordsZero(snapshot),
              "collision LOD waits for world identity; counters zero");
        Check(siteCallee && siteCallee(5)==stageOriginal,"site 5 stays original until LOD activation");
        Check(siteCallee && siteCallee(106)==queryOriginal,"query site remains original before activation");
        Put(model,0,A(root));
        Check(WaitActive(state,KNTWR_COLLIDE_LOD),"synchronous collision LOD activates alone without PROFILE or workers");
        Check(*taskSlot!=taskOriginal && ReadOnly(taskSlot),"collision LOD owns the tick task slot");
        Check(siteCallee && siteCallee(5)!=stageOriginal && InRuntime(siteCallee(5)),"site 5 binds the host stage gate while LOD active");
        Check(siteCallee && siteCallee(106)==queryOriginal,"LOD without census never binds the pair-timed query clone");
        Check(ReadState(state,snapshot) && AllCollideLodWordsZero(snapshot),"collision LOD remains zero before a stage");
        Check(stop(nullptr)==0 && siteCallee && siteCallee(5)==stageOriginal,"collision LOD stop unbinds site 5");
        const U masks[]={KNTWR_COLLIDE_LOD,KNTWR_BATCH64,KNTWR_COLLIDE_LOD|KNTWR_PROFILE,
                         KNTWR_COLLIDE_LOD|KNTWR_BATCH64,KNTWR_AI_ASYNC|KNTWR_COLLIDE_LOD,KNTWR_PROFILE};
        for(unsigned i=0;i<12 && !failures;++i) {
            const U mask=masks[i%(sizeof(masks)/sizeof(masks[0]))];
            config.enabled_mask=mask; config.workers=i%3;
            config.main_thread_id=(mask&KNTWR_PROFILE) ? GetCurrentThreadId() : 0;
            config.collide_lod_m=i%2 ? 55 : 0; // explicit distance and default-zero contract
            const bool census=(mask&KNTWR_PROFILE) && i>=6;
            if (census) config.collide_lod_m|=KNTWR_COLLIDE_CENSUS;
            Check(start(&config)==0 && WaitActive(state,mask),"collision LOD restart activates exact requested mask");
            Check(siteCallee && siteCallee(5)!=stageOriginal && InRuntime(siteCallee(5)),
                  "every active generation publishes the capacity-safe collision stage gate");
            Check(siteCallee && ((siteCallee(106)!=queryOriginal)==census),
                  "PROFILE alone keeps original queries; explicit census alone admits the timed query clone");
            Check(siteCallee && ((siteCallee(33)==0x7C8BD0+delta)==!(mask&KNTWR_AI_CTRL)),
                  "planner ai, PROFILE and collision features alone do not bind the controller gate");
            Check(ReadState(state,snapshot) && AllCollideLodWordsZero(snapshot),"collision LOD restart and disabled generation reset every word");
            Check(stop(nullptr)==0 && siteCallee && siteCallee(5)==stageOriginal,"collision LOD restart stop restores site 5");
            Check(siteCallee && siteCallee(106)==queryOriginal,"stop restores the untimed original query after census generations");
            Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"collision LOD restart restores all slots");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask &&
                  AllCollideLodWordsZero(snapshot),"stopped collision LOD status retains zero counters without work");
        }
        root[0x2829c]=0;
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0; config.collide_lod_m=0;
    }
    if(!failures) {
        // KNTWR_LOCO Stages A/B/C: shares the simulation epoch; sites 13 and 5 bind independently in combined mode.
        // No battle tick runs in the owned image, so every work counter stays zero; metadata words are asserted separately.
        auto siteCallee=reinterpret_cast<kntwr_site_callee_fn>(GetProcAddress(dll,"kntwr_site_callee"));
        U* taskSlot=At(0x132e954);
        const U taskOriginal=0x5cc390+delta, moveOriginal=0x531af0+delta, stageOriginal=0x57dc30+delta;
        Check(siteCallee!=nullptr,"site callee diagnostic export present for loco");
        BindLocoScene(true);
        config.enabled_mask=KNTWR_LOCO; config.workers=0; config.main_thread_id=0; config.loco_flags=0;
        root[0x2829c]=0; Put(model,0,0);
        Check(start(&config)==0,"loco start accepted without a world");
        Sleep(80);
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_WAITING_BATTLE && !snapshot.active_mask &&
              *taskSlot==taskOriginal && ReadOnly(taskSlot) && AllLocoWordsZero(snapshot),
              "loco activation waits for world identity");
        Check(siteCallee && siteCallee(13)==moveOriginal,"site 13 stays the original until loco activation");
        Put(model,0,A(root));
        Check(WaitActive(state,KNTWR_LOCO),"synchronous loco activates alone with the exact mask and an inline-capable shared pool");
        Check(*taskSlot!=taskOriginal && ReadOnly(taskSlot),"loco owns the tick task slot");
        Check(siteCallee && siteCallee(13)!=moveOriginal && InRuntime(siteCallee(13)),"site 13 binds the host movement gate while loco is active");
        Check(ReadState(state,snapshot) && AllLocoWorkWordsZero(snapshot) && snapshot.loco_words[44]==0 &&
              snapshot.loco_gate_words[0]==1 && snapshot.loco_gate_words[4]==0x233 && LocoServiceMetadata(snapshot,false) &&
              LocoOwnedMetadata(snapshot,false),
              "loco work counters zero before a stage; observe-only gate/service/grid/parallel metadata published at activation");
        Check(stop(nullptr)==0 && siteCallee && siteCallee(13)==moveOriginal,"loco stop unbinds site 13");
        Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"loco stop restores the task slot and protection");
        // Stop while the handoff is still pending: no owner callback may retain
        // this generation's context or run after its arenas have been destroyed.
        config.enabled_mask=KNTWR_LOCO|KNTWR_COLLIDE;
        config.loco_flags=KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID_VERIFY;
        config.workers=2; config.main_thread_id=0;
        Check(start(&config)==0,"pending combined activation starts");
        bool pending=false;
        for(const ULONGLONG end=GetTickCount64()+3000;GetTickCount64()<end;Sleep(1))
            if(ReadState(state,snapshot) && snapshot.phase==KNTWR_ACTIVATING && *taskSlot!=taskOriginal) {
                pending=true; break;
            }
        Check(pending && !snapshot.active_mask && ReadOnly(taskSlot),"only the disabled task route is published before capture");
        Check(stop(nullptr)==0 && *taskSlot==taskOriginal && ReadOnly(taskSlot),"pending capture cancels and restores its task slot");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.error && !snapshot.active_mask,
              "explicit stop during capture wait is not an activation error");
        Check(activationBoundary(model)==0,"cancelled capture cannot run against freed arenas");
        struct LocoCycle { U mask; U flags; U workers; };
        const LocoCycle cycles[]={{KNTWR_LOCO,KNTWR_LOCO_CLONE,0},{KNTWR_LOCO|KNTWR_BATCH64,0,2},{KNTWR_BATCH64,0,0},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID,0}, {KNTWR_LOCO,KNTWR_LOCO_GRID,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID_VERIFY,0}, {KNTWR_LOCO,KNTWR_LOCO_GRID_VERIFY,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_INCREMENTAL,0}, {KNTWR_LOCO,KNTWR_LOCO_GRID_VERIFY|KNTWR_LOCO_GRID_INCREMENTAL,2},
                                  {KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_BRAIN2,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID,0},
                                  {KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_BRAIN2,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID_VERIFY,2},
                                  {KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_PROFILE,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY|KNTWR_LOCO_QUIET,2},
                                  {KNTWR_COLLIDE,0,2}, {KNTWR_BATCH64,0,0},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID|KNTWR_LOCO_CLONE,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID|KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_GRID|KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET,2},
                                  {KNTWR_LOCO|KNTWR_AI_ASYNC,KNTWR_LOCO_CLONE,1},{KNTWR_LOCO|KNTWR_PROFILE,0,0},
                                  {KNTWR_LOCO|KNTWR_PROFILE,KNTWR_LOCO_CLONE,3},{KNTWR_LOCO|KNTWR_AI_ASYNC|KNTWR_AI_CTRL,0,4},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL,0},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_SHADOW,0},
                                  {KNTWR_LOCO|KNTWR_PROFILE,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL,3},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES,0},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_SHADOW|KNTWR_LOCO_OWNED_SERVICES,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET,2},
                                  {KNTWR_LOCO,KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_SHADOW|KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_QUIET,2}};
        for(unsigned i=0;i<2*(sizeof(cycles)/sizeof(cycles[0])) && !failures;++i) {
            const LocoCycle& c=cycles[i%(sizeof(cycles)/sizeof(cycles[0]))];
            config.enabled_mask=c.mask; config.loco_flags=c.flags; config.workers=c.workers;
            config.brain_flags=(c.mask&KNTWR_BRAIN2) ? KNTWR_BRAIN_CENSUS : 0u;
            config.main_thread_id=(c.mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS)) ? GetCurrentThreadId() : 0;
            const bool loco=(c.mask&KNTWR_LOCO)!=0;
            const U boundariesBefore=activationBoundaries;
            Check(start(&config)==0 && WaitActive(state,c.mask),"loco cycle became active with the exact mask");
            const U expectedBoundaries=((c.mask&KNTWR_COLLIDE) ||
                (c.flags&(KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)) ? 1u : 0u)+
                ((c.flags&KNTWR_LOCO_OWNED_SERVICES) ? 1u : 0u);
            Check(activationBoundaries==boundariesBefore+expectedBoundaries,
                  "each generation captures workload once and owned scene once at quiescent boundaries");
            Check(ReadState(state,snapshot) && snapshot.requested_mask==c.mask && snapshot.active_mask==c.mask && snapshot.workers==EffectiveWorkers(c.workers),"loco request and activation published");
            Check(GridCensusWithoutCalls(snapshot,false),"ordinary LOCO starts keep census disabled");
            U storage=0;
            for(U m=KNTWR_MEM_LOCO_BYTES;m<=KNTWR_MEM_OTHER_BYTES;++m) storage+=snapshot.memory_words[m];
            Check(snapshot.memory_words[KNTWR_MEM_VERSION]==4 && snapshot.memory_words[KNTWR_MEM_TOTAL_BYTES]==storage &&
                  snapshot.memory_words[KNTWR_MEM_FLOOR_BYTES]==KNTWR_MEMORY_MIN_AVAIL_VIRTUAL &&
                  snapshot.memory_words[KNTWR_MEM_HOLE_FLOOR_BYTES]==KNTWR_MEMORY_MIN_LARGEST_HOLE &&
                  snapshot.memory_words[KNTWR_MEM_MIN_LARGEST_HOLE]>=KNTWR_MEMORY_MIN_LARGEST_HOLE &&
                  !snapshot.memory_words[KNTWR_MEM_LATCH_REASON] &&
                  !snapshot.memory_words[KNTWR_MEM_BUDGET_REFUSALS],"memory row accounts every module and preserves VA total and hole floors");
            Check(storage<96u*1024u*1024u,"small workloads never reserve worst-case Stage C arenas");
            Check(siteCallee && ((siteCallee(13)==moveOriginal)==!loco) && (!loco || InRuntime(siteCallee(13))),
                  loco ? "site 13 bound to the host movement gate" : "site 13 stays the original without the feature");
            Check(siteCallee && siteCallee(5)!=stageOriginal && InRuntime(siteCallee(5)),
                  "collision safety gate remains independent of movement and collision feature opt-outs");
            Check(AllCollideWordsZero(snapshot),"combined and standalone restarts reset collision work and source tails before any stage");
            Check(siteCallee && ((siteCallee(6)==0x585D10+delta)==!(c.mask&KNTWR_BRAIN2)) && AllBrain2WordsZero(snapshot),
                  "combined owned mover and brain census bind separately without executing work");
            Check(AllLocoWorkWordsZero(snapshot) && LocoPortMetadata(snapshot,(c.flags&(KNTWR_LOCO_SHADOW|KNTWR_LOCO_OWNED_SERVICES))!=0) &&
                  (loco ? snapshot.loco_words[44]==((c.flags&KNTWR_LOCO_CLONE) ? 1u : 0u) &&
                          snapshot.loco_gate_words[0]==1 && snapshot.loco_gate_words[4]==0x233 &&
                          LocoServiceMetadata(snapshot,(c.flags&KNTWR_LOCO_CLONE)!=0,(c.flags&KNTWR_LOCO_QUIET)!=0) &&
                          LocoGridV2Metadata(snapshot,(c.flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))!=0,(c.flags&KNTWR_LOCO_GRID_VERIFY)!=0) &&
                          LocoOwnedMetadata(snapshot,(c.flags&KNTWR_LOCO_PARALLEL)!=0,(c.flags&KNTWR_LOCO_OWNED_SERVICES)!=0,(c.flags&KNTWR_LOCO_QUIET)!=0,(c.flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))!=0) : AllLocoWordsZero(snapshot)),
                  "loco cycle has zero work and exact clone/gate/service/grid-v2/parallel/owned-phase metadata; all arrays zero when disabled");
            Check(start(&config)==1,"duplicate loco start refused");
            Check(stop(nullptr)==0,"loco cycle stop joins the monitor and the pool");
            Check(*taskSlot==taskOriginal && ReadOnly(taskSlot) && *slot==original,"loco cycle stop restores every slot");
            Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask && AllLocoWorkWordsZero(snapshot) &&
                  LocoPortMetadata(snapshot,(c.flags&(KNTWR_LOCO_SHADOW|KNTWR_LOCO_OWNED_SERVICES))!=0) &&
                  (loco ? snapshot.loco_gate_words[0]==1 && snapshot.loco_gate_words[4]==0x233 &&
                          LocoServiceMetadata(snapshot,(c.flags&KNTWR_LOCO_CLONE)!=0,(c.flags&KNTWR_LOCO_QUIET)!=0) &&
                          LocoGridV2Metadata(snapshot,(c.flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))!=0,(c.flags&KNTWR_LOCO_GRID_VERIFY)!=0) &&
                          LocoOwnedMetadata(snapshot,(c.flags&KNTWR_LOCO_PARALLEL)!=0,(c.flags&KNTWR_LOCO_OWNED_SERVICES)!=0,(c.flags&KNTWR_LOCO_QUIET)!=0,(c.flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))!=0) : AllLocoWordsZero(snapshot)),
                  "loco stop retains grid-v2/parallel/owned-phase metadata and zero work; disabled arrays stay entirely zero");
            Check(GridCensusWithoutCalls(snapshot,false),"ordinary LOCO stops retain an all-zero census tail");
            Check(siteCallee && siteCallee(13)==moveOriginal,"loco cycle stop restores the original movement loop");
            Check(siteCallee && siteCallee(5)==stageOriginal && AllCollideWordsZero(snapshot),
                  "combined stop restores collision site and retains zero source/work tails");
        }
        root[0x2829c]=0; BindLocoScene(false);
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0; config.loco_flags=0;
    }
    if(!failures) {
        // KNTWR_VISUAL: published into the single .rdata word holding the relocated original 0x779E60 (found by scanning the mapped
        // real image), read-only throughout, restored on every stop. It is not a simulation feature: no tick epoch gates it, so it
        // is startable alone with no scheduler route. No work runs in the owned image: every work counter stays zero; word 13
        // (live slot VA) is slot metadata and is asserted separately.
        U* vslot=nullptr;
        Check(VisualHits(&vslot)==1 && vslot && ReadOnly(vslot) && *vslot==kVisualOriginalVa+delta,"exactly one read-only .rdata word holds the relocated original 0x779E60");
        if(vslot) {
            const U vOriginal=*vslot;
            U* taskSlot=At(0x132e954); U* walkSlot=At(0x133e2dc);
            const U taskOriginal=0x5cc390+delta, walkOriginal=0x702bb0+delta;
            struct VisualCycle { U mask; bool async; };
            const VisualCycle cycles[]={{KNTWR_VISUAL,false},{KNTWR_BATCH64|KNTWR_AI_ASYNC|KNTWR_VISUAL|KNTWR_PROFILE,true},{KNTWR_BATCH64|KNTWR_VISUAL,false},{KNTWR_VISUAL,true}};
            // Mixed visual/AI/profile cycles must expose the complete manager
            // domain read by capacity admission, not a visual-only receiver.
            Put(model,0xB0,A(armyManager));
            for(unsigned i=0;i<16 && !failures;++i) {
                const VisualCycle& c=cycles[i%(sizeof(cycles)/sizeof(cycles[0]))];
                config.enabled_mask=c.mask; config.workers=i%3;
                const LONG allocatedBefore=allocatorAllocations, freedBefore=allocatorFrees;
                config.main_thread_id=(c.mask&KNTWR_PROFILE) ? GetCurrentThreadId() : 0;
                root[0x2829c]=c.async ? 1 : 0;
                Check(start(&config)==0 && WaitActive(state,c.mask),"visual cycle became active with the exact mask");
                const U published=*vslot;
                Check(published!=vOriginal && ReadOnly(vslot) && InRuntime(published),"visual slot holds a read-only host thunk");
                Check(ReadState(state,snapshot) && snapshot.requested_mask==c.mask && snapshot.active_mask==c.mask,"visual request and activation published");
                Check(snapshot.visual_words[13]==A(vslot),"visual words[13] reports the live slot VA");
                Check(AllVisualWorkWordsZero(snapshot),"no visual work counter without work");
                if(c.mask&KNTWR_AI_ASYNC) Check(AiEventWorker(snapshot),"ai worker idles without suspension beside visual");
                bool admitted=true;
                const U effWorkers=EffectiveWorkers(config.workers);
                for(U worker=0;worker<effWorkers;++worker)
                    admitted=admitted && snapshot.allocator_words[worker*KNTWR_ALLOCATOR_ROW_WORDS]==1;
                if(c.mask&KNTWR_AI_ASYNC)
                    admitted=admitted && snapshot.allocator_words[(KNTWR_ALLOCATOR_THREADS-1)*KNTWR_ALLOCATOR_ROW_WORDS]==1;
                const LONG probes=static_cast<LONG>(effWorkers+((c.mask&KNTWR_AI_ASYNC) ? 1 : 0));
                Check(admitted && allocatorAllocations-allocatedBefore==probes && allocatorFrees-freedBefore==probes,
                      "every pool and AI worker allocates and frees exactly once before activation");
                Check(start(&config)==1,"duplicate visual start refused");
                Check(stop(nullptr)==0,"visual stop joins the monitor");
                Check(*vslot==vOriginal && ReadOnly(vslot),"visual stop restores the read-only original");
                Check(*slot==original && ReadOnly(slot) && *taskSlot==taskOriginal && ReadOnly(taskSlot) && *walkSlot==walkOriginal && ReadOnly(walkSlot),"visual stop restores every companion slot");
                Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_STOPPED && !snapshot.active_mask,"visual stop published");
                Check(stop(nullptr)==0,"visual stop is idempotent");
            }
            config.enabled_mask=KNTWR_VISUAL; config.main_thread_id=0; root[0x2829c]=0;
            for(unsigned i=0;i<32 && !failures;++i) {
                Check(start(&config)==0,"visual immediate restart accepted");
                Check(stop(nullptr)==0,"visual immediate cancellation joins the monitor");
                Check(*vslot==vOriginal && ReadOnly(vslot),"visual immediate cancellation leaves no hook");
            }
        }
        root[0x2829c]=0;
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0;
    }
    if(!failures) {
        U* allocSlot=At(0x13ede3c);
        U* freeSlot=At(0x13ede40);
        const U allocOriginal=0x00ff8350+delta, freeOriginal=0x00ff7fb0+delta;
        Check(ReadOnly(allocSlot) && *allocSlot==allocOriginal && ReadOnly(freeSlot) && *freeSlot==freeOriginal,
              "provider vtable alloc/free slots start read-only with relocated originals");
        const U oldHeapAlloc=*At(0x13071a4), oldHeapFree=*At(0x13071a8);
        Check(Replace(At(0x13071a4),A(reinterpret_cast<void*>(&HeapAlloc))) &&
              Replace(At(0x13071a8),A(reinterpret_cast<void*>(&HeapFree))),"bind HeapAlloc/HeapFree IAT slots for alloc census test");
        // 1) mode=2 (--alloc-fix via KNTWR_ALLOC_FIX in va_watch_flags): zero VirtualAlloc storage, zero vtable slots swapped, ReclaimTick active.
        config.enabled_mask=KNTWR_BATCH64; config.workers=0; config.main_thread_id=0; config.va_watch_flags=KNTWR_ALLOC_FIX;
        state->alloc_census_words[KNTWR_ALLOC_CENSUS_MODE]=0u;
        Check(start(&config)==0 && WaitActive(state,KNTWR_BATCH64),"alloc-fix alone (KNTWR_ALLOC_FIX, mode=2) activates");
        Check(ReadOnly(allocSlot) && *allocSlot==allocOriginal && ReadOnly(freeSlot) && *freeSlot==freeOriginal,
              "alloc-fix alone (mode=2) leaves provider vtable slots untouched");
        Check(ReadState(state,snapshot) && snapshot.alloc_census_words[0]==1u && snapshot.alloc_census_words[1]==1u &&
              snapshot.alloc_census_words[KNTWR_ALLOC_CENSUS_MODE]==2u && snapshot.alloc_census_words[22]==0u &&
              snapshot.alloc_census_words[23]==0u,
              "alloc-fix alone (mode=2) reserves 0 bytes of census storage");
        const U otherBytesMode2=snapshot.memory_words[KNTWR_MEM_OTHER_BYTES];
        alignas(4) uint8_t fakePf[0x200]={};
        U sub1=0, sub2=0, oldFree=0x12345678u;
        sub1=A(&sub2); sub2=0;
        *reinterpret_cast<U*>(fakePf+0x170)=oldFree;
        *reinterpret_cast<U*>(fakePf+0x178)=0xC8u;
        *reinterpret_cast<U*>(fakePf+0x17c)=A(&sub1);
        *reinterpret_cast<U*>(fakePf+0x184)=0x3E8u;
        Put(model,0xB4,A(fakePf));
        Check(stop(nullptr)==0,"alloc-fix alone (mode=2) stop succeeds");
        Put(model,0xB4,0);
        Check(*reinterpret_cast<U*>(fakePf+0x17c)==0u && *reinterpret_cast<U*>(fakePf+0x170)==A(&sub1) && sub2==oldFree &&
              ReadState(state,snapshot) && snapshot.alloc_census_words[19]==2u && snapshot.alloc_census_words[20]==2u*0x70u &&
              snapshot.alloc_census_words[21]==1u,
              "alloc-fix alone (mode=2) splices orphaned pathfinder +0x17C subnodes onto +0x170 with 0 census storage");
        // 2) mode=3 (KNTWR_ALLOC_CENSUS | KNTWR_ALLOC_FIX): swaps provider slots, tracks Provider[3] only, ignores Provider[0].
        config.va_watch_flags=KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX;
        Check(start(&config)==0 && WaitActive(state,KNTWR_BATCH64),"alloc census+fix (mode=3) activates");
        Check(ReadOnly(allocSlot) && *allocSlot!=allocOriginal && InRuntime(*allocSlot) &&
              ReadOnly(freeSlot) && *freeSlot!=freeOriginal && InRuntime(*freeSlot),
              "alloc census+fix (mode=3) swaps both provider vtable slots to read-only runtime gates");
        Check(ReadState(state,snapshot) && snapshot.alloc_census_words[0]==1u && snapshot.alloc_census_words[1]==1u &&
              snapshot.alloc_census_words[KNTWR_ALLOC_CENSUS_MODE]==3u && snapshot.alloc_census_words[3]==(1u<<22) &&
              snapshot.alloc_census_words[5]==8192u && snapshot.alloc_census_words[22]>0u && snapshot.alloc_census_words[23]==2u &&
              snapshot.memory_words[KNTWR_MEM_OTHER_BYTES]==otherBytesMode2+snapshot.alloc_census_words[22],
              "alloc census+fix (mode=3) publishes header metadata and storage at activation");
        struct FakeOut { U ptr, owner; } outs[2]={}, luaOut={};
        U fakeProvider3[3]={A(At(0x13ede38)),3u,A(GetProcessHeap())};
        U fakeProvider0[3]={A(At(0x13ede38)),0u,A(GetProcessHeap())};
        using ProvAlloc = FakeOut* (__fastcall *)(void*,void*,FakeOut*,U);
        using ProvFree = U (__fastcall *)(void*,void*,U);
        const auto pAlloc=reinterpret_cast<ProvAlloc>(static_cast<uintptr_t>(*allocSlot));
        const auto pFree=reinterpret_cast<ProvFree>(static_cast<uintptr_t>(*freeSlot));
        for(unsigned k=0;k<2;++k) pAlloc(fakeProvider3,nullptr,&outs[k],256u);
        pAlloc(fakeProvider0,nullptr,&luaOut,128u);
        Check(outs[0].ptr!=0 && outs[1].ptr!=0 && luaOut.ptr!=0,"hooked provider alloc returns heap blocks for Provider[3] and Provider[0]");
        pFree(fakeProvider3,nullptr,outs[0].ptr);
        pFree(fakeProvider0,nullptr,luaOut.ptr);
        Check(stop(nullptr)==0,"alloc census+fix (mode=3) stop succeeds");
        Check(ReadOnly(allocSlot) && *allocSlot==allocOriginal && ReadOnly(freeSlot) && *freeSlot==freeOriginal,
              "alloc census+fix (mode=3) stop restores provider vtable slots");
        Check(ReadState(state,snapshot) && snapshot.alloc_census_words[8]==0u && snapshot.alloc_census_words[9]==256u &&
              snapshot.alloc_census_words[10]==1u && snapshot.alloc_census_words[13]==512u &&
              snapshot.alloc_census_words[14]==2u && snapshot.alloc_census_words[15]==1u &&
              snapshot.alloc_census_words[22]==0u && snapshot.alloc_census_words[23]==0u &&
              snapshot.alloc_census_words[32+2]==256u && snapshot.alloc_census_words[32+3]==1u &&
              snapshot.alloc_census_words[32+4]==2u && snapshot.alloc_census_words[32+5]==1u &&
              snapshot.alloc_census_words[32+6]==512u,
              "alloc census+fix (mode=3) tracks only Provider[3] and releases storage on stop");
        HeapFree(GetProcessHeap(),0,reinterpret_cast<void*>(static_cast<uintptr_t>(outs[1].ptr)));
        Replace(At(0x13071a4),oldHeapAlloc); Replace(At(0x13071a8),oldHeapFree);
        config.va_watch_flags=0;
    }
    if(!failures) Check(RunChild(argv[1],argv[2],"--visual-scan-zero"),"visual zero-hit scan refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--visual-scan-multiple"),"visual multiple-hit scan refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--visual-stop-conflict"),"visual foreign-value stop refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--allocator-pool-fault"),"pool allocator refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--allocator-ai-fault"),"AI allocator refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--allocator-free-fault"),"allocator free-side refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--visual-native-arenas"),"native per-worker arena scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--sync-native"),"initial synchronous activation and native CALL routing scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-completion"),"AI subordinate destruction completion barrier scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-completion-controller"),"AI controller configuration preserves subordinate completion boundary scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-census"),"AI mutation census gates, clone-call retarget, restore and refusals scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-ctrl-status"),"controller geometry and target cull publish independently");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-prepass"),"AI prepass census/presize slot gates, restore, row and refusals scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-async2"),"ai_async2 boundary schedule, writer joins, worker marshalling, watchdog and private walk scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--ai-deferred"),"ai_deferred sliced thinks: node order, consumption seams, busy refusals, revalidation and perturbation determinism scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--loco-owned-activation-refusal"),"owned activation without a scene fails closed scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-lifecycle"),"owned battle serial/worker/serial lifecycle, rollback and resource retirement scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-activation"),"first owned activation native invocation retains assignment authority scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-stop-transition"),"owned native assignment survives draining Stop transition scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-stop-conflict"),"one owned assignment restoration conflict retains terminal dependencies and refuses restart scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-cleanup-fatal"),"post-pair cleanup refusal truthfully fails fast in an independently observed child");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-native-only-refusal"),"ordinary final-entry refusal carries closed admission through terminal cleanup and native-only forwarding");
    if(!failures) Check(RunChild(argv[1],argv[2],"--battle-owned-initial-publish-destroy"),"initial native display retirement defers every X/Y/map/ctx free until the held owned Publish read completes");
    if(!failures) Check(RunChild(argv[1],argv[2],"--system-startup-quiescence"),"startup defers READY/observation while an actual pre-hook SYSTEM destructor is in its body or callee, then admits the quiescent late start");
    if(!failures) Check(RunChild(argv[1],argv[2],"--system-route-abi"),"actual original SYSTEM destruction route preserves the native body's incoming and outgoing CPU state");
    if(!failures) Check(RunChild(argv[1],argv[2],"--va-budget"),"activation VA floor and periodic minimum scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--va-budget-post"),"post-reservation VA refusal scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--va-budget-periodic"),"periodic VA native fallback and arena retirement scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-low-stop"),"real bitmap adoption, below-bound native behavior and ordinary stop scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-append-stop"),"ordinary Stop retains a still-running native append callback scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-high-stop"),"live high-serial detach refusal scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-transient-global"),"transient global loss retains high-serial safety hooks scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-lost-identity"),"unobserved world identity loss cannot substitute for native destructor completion");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-native-destroy"),"real outer/root/model native destruction retains high-domain hooks through completion");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-native-container-destroy"),"native container destruction records completion only after its outer return");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-large-prefix-stop"),"immutable large schema retains live hooks even before the first high serial");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-large-live-attach"),"explicit large mode rejects an already published legacy world without mutation");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-fatal",KNTWR_CAPACITY_FATAL_EXCEPTION),"out-of-contract capacity fails with the typed fatal exception in the owned child");
    if(!failures) Check(RunChild(argv[1],argv[2],"--capacity-query-stop"),"whole native query lifetime holds Stop across an external geometry callback");
    if(!failures) Check(RunChild(argv[1],argv[2],"--grid-probation"),"grid probation trap/log/resume on a synthetic page scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--cavalry-entry-lifecycle"),"cavalry flush entry hook activation, exact stop restoration, dormancy and reactivation scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--cavalry-entry-foreign"),"foreign flush entry bytes refusal and rollback scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--cavalry-entry-slot-conflict"),"foreign attack row slot refusal leaves no dangling flush entry hook scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--cavalry-entry-go-slot-conflict"),"foreign Go slot (mount +0x118) refusal leaves no dangling flush entry hook scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--cavalry-entry-stop-conflict"),"foreign patch over live flush entry hook stop refusal scenario (child process) passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--brain-hot-lifecycle"),"six brain-hot entries install, restore and rebind across reuse scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--brain-hot-foreign"),"brain-hot foreign stock entry refuses publication scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--brain-hot-late-conflict"),"late startup conflict restores every installed brain-hot entry scenario passed");
    if(!failures) Check(RunChild(argv[1],argv[2],"--brain-hot-stop-conflict"),"brain-hot foreign live patch refuses unsafe stop restoration scenario passed");
    if(!failures) {
        Check(start(&config)==0 && WaitActive(state),"start for external-hook conflict");
        const U foreign=A(reinterpret_cast<void*>(&ForeignWorker));
        Check(Replace(slot,foreign),"install owned-process competing hook");
        Check(stop(nullptr)!=0,"stop reports incomplete restoration");
        Check(*slot==foreign && ReadOnly(slot),"stop does not overwrite another hook");
        Check(ReadState(state,snapshot) && snapshot.phase==KNTWR_FAILED,"restoration failure is visible");
        Check(start(&config)!=0,"failed restoration prevents restart");
        Replace(slot,original);
    }
    stop(nullptr);
    Check(Replace(import,originalImport),"restore the identity fixture");
    printf("native host lifecycle: checks=%u failures=%u retained_clone_bytes=%u; no renderer executed\n",checks,failures,retained);
    VirtualFree(image,0,MEM_RELEASE);
    return failures ? 1 : 0;
}
