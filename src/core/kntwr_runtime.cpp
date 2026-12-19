#include "core/kntwr_record_arena.h"
// In-process owner of source-checked native optimization hooks.
// Only the monitor publishes/restores slots and changes module lifetimes. The
// tick gate owns the complete private tick; stop waits for it before teardown.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbghelp.h> // MiniDumpWriteDump types only: the function is resolved with LoadLibrary at start (no import)
#include <intrin.h>
#include <xmmintrin.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>
#include <wchar.h>
#include <stdlib.h>
#include <math.h>
#include <cmath>
#include "kntwr_runtime.h"
#include "kntwr_tick_remainder.h"
#include "kntwr_pool_stall.h"
#include "kntwr_tick_digest.h"
namespace remainderTiming=kntwr_tick_remainder;
#include "clones/kntwr_clones.h"
#include "profile/kntwr_profile.h"
#include "profile/timer_stream.h"
#include "ai/kntwr_ai_census.h"
#include "ai/kntwr_ai_async2.h"
#include "ai/kntwr_ai_ctrl_batch.h"
#include "ai/kntwr_ai_ctrl_geometry.h"
#include "ai/kntwr_ai_ctrl_phases.h"
#include "ai/kntwr_planner_tail.h"
#include "kntwr_guard.h"
#include "kntwr_entry_patch.h"
#include "native_workload.h"
#include "collision/native_query_identity.h"
#include "collision/native_exclusion_identity.h"
#include "worker/native_worker_dispatch.h"
#include "worker/kntwr_pool_census.h"
#include "ballistics/native_ballistics_abi.h"
#include "ballistics/native_ballistics_query_cache.h"
#include "brain2/native_brain2.h"
#include "brain2/native_move_census.h"
#include "brain2/native_soldier_tail.h"
#include "brain2/native_brain_workers.h"
#include "brain2/native_unit_brain.h"
#include "army/native_army_unit.h"
#include "army/native_army_parallel.h"
#include "army/native_army_private.h"
#include "army/native_unit_neighbors.h"
#include "army/native_army_storm.h"
#include "army/native_army_bounds.h"
#include "army/native_army_regroup.h"
#include "army/native_unit_update_phases.h"
#include "army/native_army_queue_slots.h"
#include "army/native_formation_residual.h"
#include "army/native_army_solver.h"
#include "army/native_army_solver_workers.h"
#include <atomic>
#include "army/native_cavalry_runtime.h"
#include "army/kntwr_cavalry_intent_hook.h"
#include "formation/native_formation_solver.h"
#include "brain2/native_brain_s0.h"
#include "brain2/native_brain_locality.h"
#include "brain2/native_unit_policy.h"
#include "brain2/native_unit_fatigue.h"
#include "brain2/native_unit_posture_engage.h"
#include "brain2/native_node.h"
#include "brain2/native_move_node.h"
#include "brain2/native_idle_node.h"
#include "brain2/native_action_node.h"
#include "brain2/native_node_projection.h"
#include "brain2/native_fire.h"
#include "collision/native_collision_solver.h"
#include "collision/native_contact.h"
#include "loco/native_loco.h"
#include "loco/native_grid_probation.h"
#include "loco/native_sweep.h"
#include "loco/native_resolve.h"
#include "loco/native_env.h"
#include "formation/native_formation_runtime.h"
#include "path/native_path_runtime.h"
#include "ai/kntwr_walk_memo.h"
#include "ai/kntwr_planner_search.h"
#include "ai/kntwr_record_test.h"
#include "ai/kntwr_planner_prepass.h"
#include "ai/kntwr_spiral.h"
#include "ai/kntwr_claim_once.h"
#include "brain/kntwr_retarget_jitter.h"
#include "brain/kntwr_target_cull.h"
#include "army/kntwr_mounted_officer.h"
#include "animation/kntwr_clip_picker_guard.h"
#include "ai/kntwr_terrain_merge_guard.h"
#include "ai/kntwr_engage_census.h"
#include "formation/kntwr_formation_census.h"
#include "formation/kntwr_drag_ladder_hook.h"
#include "core/kntwr_deferred_join.h"
#include "core/kntwr_tick_spin.h"
#include "animation/kntwr_wounded_hook.h"
#include "core/kntwr_alloc_census.h"
#include "core/kntwr_topology.h"
#include "render/kntwr_arena_release.h"
#include "render/native_view_lifetime.h"
#include "render/native_variant_identity.h"
#include "render/native_weighted_render_list.h"
#include "render/native_render_diagnostics.h"
#include "render/native_frame_phases.h"
#include "render/native_cloth_stream.h"
#include "render/native_effect_erase.h"
#include "render/native_snapshot_workers.h"
#include "brain2/native_brain_hot.h"
#include "brain2/native_brain_hot_step.h"
#include "battle/native_battle.h"

// Private measurement seams; not part of the public battle runtime interface.
namespace kntwr_battle {
void Site2Snapshot() noexcept;
void Site2Compare() noexcept;
}

using U = uint32_t;
using Init = U (__stdcall *)(void*);
using Manager = U (__fastcall *)(void*);
using Scheduler = void (__fastcall *)(void*);
using Tick = U (__fastcall *)(void*, void*, U, U); // original 57DF40: ECX=model, ret 8

extern "C" {
__declspec(dllexport) volatile kntwr_status kntwr_state = {0, KNTWR_ABI, sizeof(kntwr_status)};
__declspec(dllexport) kntwr_trace_storage kntwr_trace = {{KNTWR_TRACE_ABI, sizeof(kntwr_trace_ring), KNTWR_TRACE_ENTRIES}};
U __stdcall kntwr_start(void*);
U __stdcall kntwr_stop(void*);
U __stdcall kntwr_variant_bootstrap(void* imageBase);
U __stdcall kntwr_timer_site_thunk_probe_v9();
U __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
U __stdcall ntw_pool_shutdown(ntw_pool*);
U __stdcall ntw_pool_worker_start(void*);
void __stdcall ntw_pool_dispatch(U, U, U, void*);
void __fastcall bal_stage(void*, bal_job*);
void __fastcall bal_step(void*, bal_job*);
void __fastcall bal_worker(bal_job*, U);
}

namespace {
constexpr U kPreferred = 0x400000, kSimulation = KNTWR_PATH | KNTWR_FORMATION | KNTWR_BALLISTICS | KNTWR_AI_ASYNC | KNTWR_BRAIN2 | KNTWR_COLLIDE | KNTWR_COLLIDE_LOD | KNTWR_LOCO | KNTWR_CAVALRY_ORBIT | KNTWR_SOLDIER_TAIL;
constexpr U kProjectileCapacity = 65536, kStopTimeoutMs = 15000;
// Activation capture waits for the first tick to run the capture task. Battle load on slow or affinity-restricted machines (6 LPs
// observed) can delay that tick beyond kStopTimeoutMs, which permanently failed activation (StorageError); stop paths keep 15 s.
constexpr U kActivationCaptureTimeoutMs = 60000;
enum Error : U { BadConfig=1, BadImage=2, MissingExport=3, CloneError=4, ModuleError=5,
                 SlotConflict=6, SlotProtection=7, StopTimeout=8, PoolError=9, ThreadError=10,
                 StorageError=12, VisualSlotCount=13, AllocatorError=KNTWR_ERROR_ALLOCATOR,
                 VirtualAddressBudget=KNTWR_ERROR_VA_BUDGET, CapacityError=KNTWR_ERROR_CAPACITY };
enum Life : LONG { Never, Running, Stopped, Failed };
struct World { U root, model, army, path, projectiles, tick; };
struct Module { Init init, stop; volatile U* state; U feature, busy; bool ready; };
struct Slot { U address, original, replacement; DWORD protection; bool owned, protectionDirty; };
HMODULE selfModule;
HANDLE stopEvent, budgetWakeEvent, monitorThread;
SRWLOCK apiLock=SRWLOCK_INIT;
volatile LONG life = Never, enabled = 0, tickOwner = 0, quiesced = 1;
U epochMask, tickGeneration, imageBase, imageSize, delta, slotCount, generation;
// Admission and physical patch ownership are separate: a refused final restore
// may leave only the process-resident native-forward continuation reachable.
volatile LONG tickAdmissionClosed=0, tickRouteNativeOnly=0;
U failure, failureDetail;
// TEMP lossless builder provenance; the public error remains Runtime CloneError
// with the builder's unmodified detail, not a foreign-enum reinterpretation.
volatile U g_last_clone_builder_failure[2]={0,0};
kntwr_config config;
bool framePhasesRequested;
kntwr_clone_set clones;
U cloneBindings[KNTWR_BIND_COUNT]; // the exact table the primary clone set was built with (BRAIN2 Stage 2 rebuilds its worker family from it)
World world;
bool arenaKeepHooks; // set around the Deactivate() of a live-but-dormant world: kntwr_arena_release keeps its slots and frees nothing
bool avoidKeepHooks; // a live unsafe count/identity domain refuses detach with its tick, audit arena and lifecycle hooks resident
Module formation, query, path;
volatile U* pathStorage;
volatile U* formationDiag;
constexpr U kBrainSlotCount = KNTWR_BRAIN_SLOTS;
constexpr U kMaxSlots = 12 + kBrainSlotCount + kntwr_ai_census::kPinCount + kntwr_ai_async2::kPinCount + kntwr_prepass::kNodeThinkSlotCount + 2 + 2 + 2 + 1 + 1 + kntwr_alloc_census::kSlotCount; // batch64 + snapshot execute + formation + task + planner walk + visual + brain vtables + ai census pins + ai_async2 pins + prepass node/presize slots + the PS observer slot, with margin + the spiral fallback/controller gates + the storm census R2/R1 route slots + the solver's second R1 slot + the --ai-record-test alternate delegate slot + alloc census provider slots
Slot slots[kMaxSlots + 1]; // +1: the cavalry go-command slot (0x132BA04+0x118); AddSlot has no bounds check, so the table owns the spare entry
Slot avoidSlots[5]; // model construction/destruction must stay guarded before the first active tick
Slot recordArenaSlots[2]; // same provider seam, resident from pre-load through native teardown
volatile LONG capacityEntryDepth;
// Stop may race monitor startup. Only the frozen hook transaction sets Hooks;
// only Start sets Permit, and Stop clears it before asking the monitor to drain.
constexpr LONG kBitmapHooks=1, kBitmapPermit=2;
volatile LONG bitmapMode;
U bitmapImage; // immutable once the primary RX arena has been built
uint64_t bitmapCloneHash;
volatile LONG capacityQueryDepth; // entire native query, including external native callbacks
// Only a normal return from the matching native outer destructor retires a
// generation. Global disappearance and the earlier model bitmap free do not.
enum WorldDestruction : LONG { WorldIntact, WorldDestroying, WorldDestroyed };
volatile LONG worldDestruction;
struct CapacityEntry {
    U source, clone, span;
    unsigned char stock[8], patch[8];
    bool installed;
    bool highOnly;
    bool neighbor=false;
};
CapacityEntry capacityEntries[]={
    {0x51F150,KNTWR_CLONE_AVOID_51F150,8,{0x83,0xec,0x0c,0x53,0x56,0x57,0x8b,0xf9},{},false,true},
    {0x506C00,KNTWR_CLONE_AVOID_506C00,14,{0x83,0xec,0x78,0x56,0x8b,0xf1,0x57,0x8b},{},false,true},
    {0x6392C0,KNTWR_CLONE_QUERY_ID,9,{0x55,0x8b,0xec,0x81,0xec,0x84,0x00,0x00},{},false,true},
    {0x649560,KNTWR_CLONE_QUERY_649560,10,{0x83,0xec,0x08,0x57,0x8b,0xf9,0xf6,0x47},{},false,true},
    {0x6F6620,KNTWR_CLONE_QUERY_6F6620,8,{0x83,0xec,0x48,0x53,0x56,0x57,0x8b,0xd9},{},false,true},
    {0x7F1ED0,KNTWR_CLONE_QUERY_7F1ED0,8,{0xa1,0xb8,0x1b,0x84,0x01,0x83,0xec,0x10},{},false,true},
    {0x801140,KNTWR_CLONE_QUERY_801140,11,{0x83,0xec,0x24,0x8b,0x44,0x24,0x28,0x8b},{},false,true},
    {0x804690,KNTWR_CLONE_QUERY_804690,9,{0x64,0xa1,0x2c,0x00,0x00,0x00,0x83,0xec},{},false,true},
    {0x81AE40,KNTWR_CLONE_QUERY_81AE40,8,{0x83,0xec,0x48,0x8b,0x44,0x24,0x4c,0x56},{},false,true},
    {0x52EDB0,KNTWR_CLONE_QUERY_52EDB0,9,{0x51,0x56,0x57,0x8b,0x7c,0x24,0x14,0x8b},{},false,true},
    {0x521A10,KNTWR_CLONE_COUNT,9,{0x56,0x8b,0xf1,0x8b,0x86,0x30,0x20,0x00},{},false,true},
    {0x7EB610,KNTWR_CLONE_QUERY_CREATE_7EB610,9,{0x55,0x8b,0xec,0x8b,0x45,0x08,0x56,0x8b},{},false,false},
    {0x629180,KNTWR_CLONE_QUERY_WRITE_629180,8,{0x56,0x8b,0xf1,0x57,0x80,0x7e,0x0c,0x00},{},false,false},
    {0x65FF20,KNTWR_CLONE_QUERY_WRITE_65FF20,8,{0x56,0x57,0x8b,0x7c,0x24,0x0c,0x8b,0xf1},{},false,false},
#define NEIGHBOR_ENTRY(va,id,span) {va,id,span,{},{},false,true,true},
    KNTWR_NEIGHBOR_ROOTS(NEIGHBOR_ENTRY)
#undef NEIGHBOR_ENTRY
};
U censusSlotFirst, censusSlotEnd; // [first,end) of the AI census pins inside slots[] for the current generation
U allocCensusSlotFirst, allocCensusSlotEnd; // [first,end) of the alloc census provider slots inside slots[]
U allocCensusRequestedMode; // 0 = off, 1 = --alloc-census, 2 = --alloc-fix (captured at kntwr_start before status reset)
static_assert(1+1+6+1+1+1+kBrainSlotCount+kntwr_ai_census::kPinCount+kntwr_ai_async2::kPinCount+kntwr_prepass::kNodeThinkSlotCount+2+2+2+1+1+kntwr_alloc_census::kSlotCount<=kMaxSlots, "slot table holds every possible hook");
__declspec(align(64)) ntw_pool pool;
bool poolReady, poolOwned; // ownership also covers an init-unwind whose join needs retrying
U poolSpinWords[4]; // monitor-owned snapshot retained when pool shutdown clears its storage
struct PoolCensusName { U body; char label[8]; };
PoolCensusName poolCensusNames[64];
U poolCensusNameCount;
// Main, path, and formation each own one pool. Snapshots survive teardown and
// seed the next activation, so rows remain cumulative for this runtime Start.
struct PoolCensusSource {
    ntw_pool* identity;
    ntw_pool* live;
    ntw_pool_census_row rows[KNTWR_POOL_CENSUS_ROWS];
    U rowCount;
};
PoolCensusSource poolCensusSources[3];
ULONGLONG poolCensusQpc0, poolCensusTsc0, poolCensusQpf;
bool collideSampleReady; // current runtime start has initialized solver counters; stop retains final samples
bool collideSafetyReady; // owned solver or lazy native-audit activation; retained across VA retirement
bool locoSampleReady, locoRunning; // locoSampleReady: current runtime start has initialized loco counters (stop retains final samples); locoRunning: module Start succeeded and Stop is pending
// Only the scene/catalog read is handed to the tick owner; large activation
// allocations and participant prefaults continue on the monitor without a gate.
struct ActivationCapture {
    volatile LONG state; // 0 idle/cancelled, 1 pending, 2 running, 3 completed
    U model;
    void (*capture)(void*);
    void* context;
} activationCapture = {};
bool CaptureAtTick(void (*capture)(void*), void* context);
bool NeedsActivationWorkload();
kntwr_workload::Capacity activationCapacity{};
U memoryWords[KNTWR_MEMORY_WORDS]{}, defaultStackBytes, runtimeImageBytes;
ULONGLONG memoryNextSample, vaLastHoleWalk, vaCachedLargestHole;
U vaTotalFloorBytes=KNTWR_MEMORY_MIN_AVAIL_VIRTUAL, vaHoleFloorBytes=KNTWR_MEMORY_MIN_LARGEST_HOLE;
U vaBreachStreak, vaLastWalkUs;
volatile LONG budgetDisabledMask, budgetReleasePending;
bool budgetRetired;
void SampleMemoryStorage();
U allocatorWords[KNTWR_ALLOCATOR_WORDS];
constexpr U kAiAllocatorRow=KNTWR_ALLOCATOR_THREADS-1;
U __stdcall WorkerAllocatorInit(U context, U workerIndex);
__declspec(thread) U visualArenaIndex; // caller 0; runtime pool workers 1..31, assigned once at startup
bal_job ballistic;
bal_record* records;
U pathHook, formHook, privateTick, privateManager;

U Address(const volatile void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> U FnAddress(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
U V(U preferred) { return preferred + delta; }
U Export(const char* name) { return FnAddress(GetProcAddress(selfModule, name)); }
LONG Load(volatile LONG* value) { return _InterlockedCompareExchange(value, 0, 0); }
bool BattleDod() { return (config.scheduling_flags&KNTWR_BATTLE_DOD)!=0; }
__declspec(noreturn) void BattleFail(U detail) {
    RaiseFailFastException(nullptr,nullptr,0);
    TerminateProcess(GetCurrentProcess(),detail);
    __assume(0);
}
void BattleCanonicalFp() {
    const unsigned short cw=0x027f;
    const U mxcsr=0x1f80;
    __asm fldcw cw
    __asm ldmxcsr mxcsr
}
void PublishAllocatorStatus() { // caller holds the lifecycle sequence; result is published last by its worker
    for (U row=0;row<KNTWR_ALLOCATOR_THREADS;++row) {
        const U at=row*KNTWR_ALLOCATOR_ROW_WORDS;
        const U result=static_cast<U>(Load(reinterpret_cast<volatile LONG*>(&allocatorWords[at])));
        for (U i=1;i<KNTWR_ALLOCATOR_ROW_WORDS;++i)
            kntwr_state.allocator_words[at+i]=result ? allocatorWords[at+i] : 0;
        kntwr_state.allocator_words[at]=result;
    }
}
bool Read(U address, void* out, size_t bytes) {
    if (address < 0x10000 || bytes > UINT32_MAX - address) return false;
    bool ok=false;
    ++kntwr::probeDepth; // an expected, caught fault: the crash capture (CrashVeh) must not treat it as a crash
    __try { memcpy(out, reinterpret_cast<const void*>(address), bytes); ok=true; }
    __except(EXCEPTION_EXECUTE_HANDLER) { ok=false; }
    --kntwr::probeDepth;
    return ok;
}
bool Word(U address, U& out) { return !(address & 3) && Read(address, &out, sizeof(out)); }
U WordOrZero(U address) { U out=0; Word(address,out); return out; }
bool LargeBattle() { return (config.gameplay_flags&KNTWR_LARGE_BATTLE)!=0; }
void StateBegin() { _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&kntwr_state.sequence)); }
void StateEnd() { _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&kntwr_state.sequence)); }
void RecordError(U error, U detail) { if (!failure) { failure=error; failureDetail=detail; } }
void Memory64(U at,ULONGLONG value) {
    memoryWords[at]=static_cast<U>(value); memoryWords[at+1]=static_cast<U>(value>>32);
}
ULONGLONG Memory64(U at) {
    return static_cast<ULONGLONG>(memoryWords[at]) | (static_cast<ULONGLONG>(memoryWords[at+1])<<32);
}
struct VaWalk {
    ULONGLONG largestFree, reserved, committed, image, mapped;
    U freeRegions;
};
VaWalk WalkUserVirtualAddressSpace() {
    static LONGLONG freq=0;
    if(!freq) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); freq=f.QuadPart; }
    LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
    VaWalk w={};
    MEMORY_BASIC_INFORMATION info;
    for(U address=0; VirtualQuery(reinterpret_cast<const void*>(address),&info,sizeof(info))==sizeof(info); ) {
        const ULONGLONG size=info.RegionSize;
        if(info.State==MEM_FREE) { ++w.freeRegions; if(size>w.largestFree) w.largestFree=size; }
        else {
            if(info.State==MEM_COMMIT) w.committed+=size;
            w.reserved+=size;
            if(info.Type==MEM_IMAGE) w.image+=size; else if(info.Type==MEM_MAPPED) w.mapped+=size;
        }
        const ULONGLONG next=static_cast<ULONGLONG>(address)+size;
        if(next>0xFFFFFFFFull) break;
        address=static_cast<U>(next);
    }
    QueryPerformanceCounter(&t1);
    vaLastWalkUs=freq ? static_cast<U>((t1.QuadPart-t0.QuadPart)*1000000ll/freq) : 0u;
    return w;
}
// --va-watch (KNTWR_VA_WATCH): opt-in process-VA sampler for load-time crash forensics. Runs on the monitor thread once
// per second in every phase (the ACTIVE-only memory_words sampler cannot see a battle load). GlobalMemoryStatusEx plus
// one VirtualQuery walk of user space (~1200 regions, ~0.54 ms mean / 0.71 ms max; shared with SampleVirtualMemory). Reads only; publishes under the status sequence.
U vaWords[KNTWR_VA_WATCH_WORDS];
ULONGLONG vaNextSample=0, vaStart=0;
bool SampleVirtualMemory(bool force,ULONGLONG* available=nullptr,ULONGLONG* largestHoleOut=nullptr) {
    const ULONGLONG now=GetTickCount64();
    if(!force && now<memoryNextSample) return true;
    MEMORYSTATUSEX memory={}; memory.dwLength=sizeof(memory);
    if(!GlobalMemoryStatusEx(&memory)) { memoryWords[KNTWR_MEM_ERROR]=GetLastError(); return false; }
    if(!memoryWords[KNTWR_MEM_SAMPLES] || memory.ullAvailVirtual<Memory64(KNTWR_MEM_MIN_AVAIL_LO))
        Memory64(KNTWR_MEM_MIN_AVAIL_LO,memory.ullAvailVirtual);
    // Shared VirtualQuery walk: when --va-watch just walked in this monitor cycle (now == vaLastHoleWalk), reuse its result;
    // otherwise walk here (1 Hz, ~0.54 ms measured; if >1 ms on a slow host, walks every 5 s when avail > 2x total_floor
    // and every 1 s at or below).
    ULONGLONG largestHole=vaCachedLargestHole;
    const ULONGLONG walkIntervalMs=(vaLastWalkUs>1000u && memory.ullAvailVirtual>2ull*vaTotalFloorBytes) ? 5000ull : 1000ull;
    if(force || !vaLastHoleWalk || (now>vaLastHoleWalk && now-vaLastHoleWalk>=walkIntervalMs)) {
        const VaWalk w=WalkUserVirtualAddressSpace();
        largestHole=w.largestFree;
        vaCachedLargestHole=largestHole;
        vaLastHoleWalk=now;
    }
    const U holeBytes=largestHole>UINT32_MAX ? UINT32_MAX : static_cast<U>(largestHole);
    if(!memoryWords[KNTWR_MEM_SAMPLES] || holeBytes<memoryWords[KNTWR_MEM_MIN_LARGEST_HOLE])
        memoryWords[KNTWR_MEM_MIN_LARGEST_HOLE]=holeBytes;
    ++memoryWords[KNTWR_MEM_SAMPLES]; memoryNextSample=now+1000;
    const U owned=static_cast<U>(Load(&enabled))&(KNTWR_LOCO|KNTWR_COLLIDE);
    const bool lowTotal=memory.ullAvailVirtual<vaTotalFloorBytes;
    const bool lowHole=largestHole<vaHoleFloorBytes;
    if(owned && !Load(&budgetDisabledMask)) {
        // Require the breach on 2 consecutive periodic samples before latching to filter transient 1-sample dips.
        if(!force && (lowTotal || lowHole)) {
            if(++vaBreachStreak>=2) {
                if(BattleDod()) BattleFail(0xD0D00001u);
                // Stage entry observes this latch before touching either module. A stage
                // already in progress finishes; its tick owner protects the retained arenas.
                _InterlockedExchange(&budgetReleasePending,1);
                _InterlockedExchange(&budgetDisabledMask,static_cast<LONG>(owned));
                memoryWords[KNTWR_MEM_BUDGET_DISABLED_MASK]=owned;
                memoryWords[KNTWR_MEM_BUDGET_RELEASE_PENDING]=1;
                memoryWords[KNTWR_MEM_LATCH_REASON]=lowTotal ? KNTWR_LATCH_REASON_TOTAL : KNTWR_LATCH_REASON_HOLE;
                ++memoryWords[KNTWR_MEM_BUDGET_REFUSALS];
            }
        } else if(!force) {
            vaBreachStreak=0;
        }
    }
    if(available) *available=memory.ullAvailVirtual;
    if(largestHoleOut) *largestHoleOut=largestHole;
    return true;
}
bool VirtualBudget(ULONGLONG reservation=0,bool activation=false,bool post=false) {
    ULONGLONG available=0, largestHole=0;
    const bool measured=SampleVirtualMemory(true,&available,&largestHole);
    if(activation) Memory64(KNTWR_MEM_ACTIVATION_AVAIL_LO,available);
    if(post) Memory64(KNTWR_MEM_POST_ALLOC_AVAIL_LO,available);
    const bool lowTotal=!measured || available<reservation+KNTWR_MEMORY_MIN_AVAIL_VIRTUAL;
    const bool lowHole=measured && largestHole<KNTWR_MEMORY_MIN_LARGEST_HOLE;
    if(lowTotal || lowHole) {
        if(measured && !memoryWords[KNTWR_MEM_LATCH_REASON])
            memoryWords[KNTWR_MEM_LATCH_REASON]=lowTotal ? KNTWR_LATCH_REASON_TOTAL : KNTWR_LATCH_REASON_HOLE;
        ++memoryWords[KNTWR_MEM_BUDGET_REFUSALS];
        RecordError(VirtualAddressBudget,measured ? static_cast<U>((lowTotal ? available : largestHole)>>20) : memoryWords[KNTWR_MEM_ERROR]);
        return false;
    }
    return true;
}
void PublishMemory() { // lifecycle sequence is held by the caller
    for(U i=0;i<KNTWR_MEMORY_WORDS;++i) kntwr_state.memory_words[i]=memoryWords[i];
    U battle[KNTWR_BATTLE_WORDS]{};
    kntwr_battle::Snapshot(battle);
    for(U i=0;i<KNTWR_BATTLE_WORDS;++i) kntwr_state.battle_words[i]=battle[i];
}
void VaWatchSample() {
    if(!(config.va_watch_flags&(KNTWR_VA_WATCH|KNTWR_HEAP_OPTIMIZE))) return;
    const ULONGLONG now=GetTickCount64();
    if(now<vaNextSample) return;
    vaNextSample=now+1000;
    if(!vaStart) vaStart=now;
    MEMORYSTATUSEX memory={}; memory.dwLength=sizeof(memory);
    if(!GlobalMemoryStatusEx(&memory)) return;
    if(!(config.va_watch_flags&KNTWR_VA_WATCH)) {
        kntwr_arena_release::OnVaWatch(static_cast<U>(memory.ullAvailVirtual>>20));
        return;
    }
    const VaWalk w=WalkUserVirtualAddressSpace();
    vaCachedLargestHole=w.largestFree;
    vaLastHoleWalk=now;
    const U uptime=static_cast<U>((now-vaStart)/1000), phase=kntwr_state.phase;
    const U availMiB=static_cast<U>(memory.ullAvailVirtual>>20), largestMiB=static_cast<U>(w.largestFree>>20);
    vaWords[KNTWR_VA_VERSION]=1;
    vaWords[KNTWR_VA_AVAIL_LO]=static_cast<U>(memory.ullAvailVirtual); vaWords[KNTWR_VA_AVAIL_HI]=static_cast<U>(memory.ullAvailVirtual>>32);
    if(!vaWords[KNTWR_VA_SAMPLES] || memory.ullAvailVirtual<(static_cast<ULONGLONG>(vaWords[KNTWR_VA_MIN_AVAIL_LO])|(static_cast<ULONGLONG>(vaWords[KNTWR_VA_MIN_AVAIL_HI])<<32))) {
        vaWords[KNTWR_VA_MIN_AVAIL_LO]=vaWords[KNTWR_VA_AVAIL_LO]; vaWords[KNTWR_VA_MIN_AVAIL_HI]=vaWords[KNTWR_VA_AVAIL_HI];
        vaWords[KNTWR_VA_MIN_PHASE]=phase; vaWords[KNTWR_VA_MIN_UPTIME_S]=uptime;
    }
    vaWords[KNTWR_VA_LARGEST_FREE]=largestMiB;
    if(!vaWords[KNTWR_VA_SAMPLES] || largestMiB<vaWords[KNTWR_VA_MIN_LARGEST_FREE]) vaWords[KNTWR_VA_MIN_LARGEST_FREE]=largestMiB;
    vaWords[KNTWR_VA_FREE_REGIONS]=w.freeRegions;
    vaWords[KNTWR_VA_RESERVED_MIB]=static_cast<U>(w.reserved>>20); vaWords[KNTWR_VA_COMMITTED_MIB]=static_cast<U>(w.committed>>20);
    vaWords[KNTWR_VA_IMAGE_MIB]=static_cast<U>(w.image>>20); vaWords[KNTWR_VA_MAPPED_MIB]=static_cast<U>(w.mapped>>20);
    U* ring=vaWords+KNTWR_VA_RING_BASE+(vaWords[KNTWR_VA_RING_NEXT]%KNTWR_VA_RING_ENTRIES)*KNTWR_VA_RING_WORDS;
    ring[0]=uptime; ring[1]=availMiB; ring[2]=largestMiB; ring[3]=phase;
    ++vaWords[KNTWR_VA_RING_NEXT]; ++vaWords[KNTWR_VA_SAMPLES];
    kntwr_arena_release::OnVaWatch(availMiB);
    StateBegin();
    for(U i=0;i<KNTWR_VA_WATCH_WORDS;++i) kntwr_state.va_watch_words[i]=vaWords[i];
    StateEnd();
}
void Phase(U phase) {
    if (phase!=KNTWR_ACTIVE) kntwr_profile_set_active(false);
    StateBegin(); kntwr_state.phase=phase; kntwr_state.error=failure; kntwr_state.error_detail=failureDetail;
    kntwr_state.active_mask=static_cast<U>(Load(&enabled)); StateEnd();
}

bool MainImage(U base) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    if (base != Address(GetModuleHandleW(nullptr)) || !Read(base,&dos,sizeof(dos)) || dos.e_magic!=IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew<sizeof(dos) || dos.e_lfanew>0x100000 || !Read(base+dos.e_lfanew,&nt,sizeof(nt)) ||
        nt.Signature!=IMAGE_NT_SIGNATURE || nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_I386 ||
        nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        // The loader rewrites the mapped ImageBase to the actual base after relocation.
        (nt.OptionalHeader.ImageBase!=kPreferred && nt.OptionalHeader.ImageBase!=base) ||
        nt.OptionalHeader.SizeOfImage < 0x14f5000 || nt.OptionalHeader.SizeOfImage > 0x10000000) return false;
    imageBase=base; imageSize=nt.OptionalHeader.SizeOfImage; delta=base-kPreferred;
    defaultStackBytes=nt.OptionalHeader.SizeOfStackReserve;
    const auto selfDos=reinterpret_cast<const IMAGE_DOS_HEADER*>(selfModule);
    const auto selfNt=reinterpret_cast<const IMAGE_NT_HEADERS32*>(Address(selfModule)+selfDos->e_lfanew);
    runtimeImageBytes=selfNt->OptionalHeader.SizeOfImage;
    return (delta & 0xffff)==0;
}

U probe;
bool Probe(U code) { probe=code; return false; }
constexpr U kManagerRouted = KNTWR_PROFILE | KNTWR_BRAIN2 | KNTWR_AI_ASYNC | KNTWR_COLLIDE | KNTWR_COLLIDE_LOD | KNTWR_LOCO | KNTWR_CAVALRY_ORBIT | KNTWR_SOLDIER_TAIL;
bool FindWorld(World& out, bool& asynchronous) {
    out={}; asynchronous=false;
    U engine=0, back=0;
    if (!Word(V(0x14a418c),engine) || !engine) return Probe(1);
    if (!Word(engine+0xf8,out.root) || !out.root) return Probe(2);
    if (!Word(out.root+8,out.model) || !out.model) return Probe(3);
    if (!Word(out.model,back) || back!=out.root) return Probe(4);
    if (!Word(out.model+0x58,out.tick)) return Probe(5);
    if ((config.enabled_mask & (KNTWR_FORMATION|kManagerRouted)) || NeedsActivationWorkload()) {
        // Workload-sized collision/LOD/owned-grid activation also binds this manager,
        // independently of whether formation, AI or LOCO is enabled.
        U armies=0;
        if (!Word(out.model+0xb0,out.army) || !out.army) return Probe(6);
        if ((config.enabled_mask & (KNTWR_FORMATION|KNTWR_AI_ASYNC)) && !Word(out.army+0x84,armies)) return Probe(7);
    }
    if (config.enabled_mask & KNTWR_PATH)
        if (!Word(out.model+0xb4,out.path) || !out.path) return Probe(8);
    if (config.enabled_mask & KNTWR_BALLISTICS) {
        U grid=0;
        if (!Word(out.model+0xe4,out.projectiles) || !out.projectiles) return Probe(9);
        if (!Word(out.projectiles,back) || back!=out.root) return Probe(10);
        if (!Word(out.model+0xa4,grid) || !grid) return Probe(11);
    }
    unsigned char flag=0;
    if (!Read(out.root+0x2829c,&flag,1)) return Probe(20);
    asynchronous=flag==1;
    probe=asynchronous ? 0x100 : 0;
    return true;
}
bool SameWorld(const World& a, const World& b) {
    return a.root==b.root && a.model==b.model && a.army==b.army && a.path==b.path &&
           a.projectiles==b.projectiles;
}
bool BoundModel(U model) {
    U engine=0, root=0, back=0, current=0;
    return model==world.model && Word(V(0x14a418c),engine) && engine && Word(engine+0xf8,root) && root==world.root &&
           Word(root+8,current) && current==model && Word(model,back) && back==root;
}

// Simulation tick timing measured at the gate (QPC). Words: 0 ticks, 1 sum duration us, 2 max duration us,
// 3..9 duration histogram (<=1,<=2,<=5,<=10,<=20,<=50,>50 ms), 10 sum interval us, 11 max interval us,
// 12 intervals >150 ms, 13 tick thread id, 14 intervals >250 ms, 15 ticks routed through the private clone.
volatile U simWords[16];
LONGLONG tickLastStart;
void SimRecord(LONGLONG start, LONGLONG end, U tid, bool routed) {
    static LONGLONG freq;
    if (!freq) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); freq=f.QuadPart; }
    const U dur=static_cast<U>((end-start)*1000000/freq);
    ++simWords[0]; simWords[1]+=dur; if (dur>simWords[2]) simWords[2]=dur;
    static const U bounds[6]={1000,2000,5000,10000,20000,50000};
    U bucket=6; for (U i=0;i<6;++i) if (dur<=bounds[i]) { bucket=i; break; }
    ++simWords[3+bucket];
    if (tickLastStart) {
        const U interval=static_cast<U>((start-tickLastStart)*1000000/freq);
        simWords[10]+=interval; if (interval>simWords[11]) simWords[11]=interval;
        if (interval>150000) ++simWords[12];
        if (interval>250000) ++simWords[14];
    }
    tickLastStart=start;
    simWords[13]=tid;
    if (routed) ++simWords[15];
}
// Tick cadence observed by the monitor (poll granularity): intervals between changes of the model tick word.
struct TickCadence { U words[16]; ULONGLONG lastChange; U lastTick; bool armed; };
TickCadence cadence;
volatile U tickInProgress;
volatile LONG gateDepth;
// One admission envelope for the native tick entry and the resident TASK clone.
// The native scheduler owns its mode and pending-task join; these words own only
// our route. They never change root+2829C, root+282A0, or option 0x4B.
// The separate explicit deferred-join module may defer that native join without changing these fields.
constexpr U kNativeTickEntry=0x57df40u;
constexpr unsigned char kNativeTickStock[8]={0x8b,0x44,0x24,0x08,0x83,0xec,0x14,0x53};
constexpr unsigned char kTickRouteTail[8]={0x43,0xd7,0x8a,0x91,0x6e,0x25,0xb0,0xfc};
volatile LONG tickRouteDepth, tickRouteInstalled;
volatile LONG timerInstalledContentionProbe;
HANDLE timerInstalledContentionBodyDone,timerInstalledContentionScopeRelease;
U nativeTickResume, nativeTickOriginalTarget;
unsigned char tickRoutePatch[8];
constexpr U kRouted = kSimulation | KNTWR_PROFILE; // the clone route is also taken for profiling (sub-phase timing)
// Features whose sites live behind the MANAGER clone route (FORMATION takes its own hook; PATH and BALLISTICS are
// bound in the TICK clone). Every other routed feature must take the clone, or its site gates are never reached.
static_assert(kManagerRouted == (kRouted & ~(KNTWR_FORMATION | KNTWR_PATH | KNTWR_BALLISTICS)),
              "every routed feature except formation/path/ballistics takes the MANAGER clone");
__declspec(thread) uint64_t phaseUs[3]; // manager, ballistics, path: current executing thread/invocation
__declspec(thread) uint64_t phaseHits[3];
__declspec(thread) U phaseQuality[3];
// Timer returns and accumulators are thread-owned. Worker calls may overlap the tick owner;
// they must never share a return stack or race the owner's reset/publication.
struct SiteFrame {
    U site, returnAddress, outputList, family, brainAgent, brainState, brainUnit, brainActive, recursive;
    uint16_t treeNode, treeParent;
    LARGE_INTEGER start;
};
static_assert(sizeof(SiteFrame)==48 && offsetof(SiteFrame,start)==40,"site thunk frame layout");
struct TimerCallTreeState {
    kntwr_timer_call_node_v9 nodes[KNTWR_TIMER_CALL_NODE_MAX_COUNT];
    uint64_t ticks[KNTWR_TIMER_CALL_NODE_MAX_COUNT];
    uint16_t lookup[1024], count, current, depth, refusedDepth;
    bool active, rootMeasured;
};
static_assert(sizeof(kntwr_timer_call_node_v9)==16,"packed timer call node");
constexpr uint16_t kTimerCallDepthSkipped=0xfffeu;
__declspec(thread) TimerCallTreeState timerTree{};
struct SiteTimerState {
    SiteFrame stack[64];
    U depth, self[KNTWR_TRACE_SITES], lastUs[KNTWR_TRACE_SITES], quality[KNTWR_TRACE_SITES];
    uint64_t us[KNTWR_TRACE_SITES], calls[KNTWR_TRACE_SITES];
    uint64_t bypass[KNTWR_TRACE_SITES], recursive[KNTWR_TRACE_SITES];
    U observedRoute[KNTWR_TIMED_SITES];
};
__declspec(thread) SiteTimerState siteTimer{};
__declspec(thread) bool timerWorkerObservation=false;
__declspec(thread) uint64_t timerBodyUs64=0;
__declspec(thread) U timerBodyQuality=0;
__declspec(thread) bool timerBodyMeasurementValid=false;
#define siteStack (siteTimer.stack)
#define siteDepth (siteTimer.depth)
#define siteUs (siteTimer.us)
#define siteCalls (siteTimer.calls)
#define siteThis (siteTimer.self)
#define siteBypass (siteTimer.bypass)
#define siteRecursive (siteTimer.recursive)
#define siteLastUs (siteTimer.lastUs)
#define siteQuality (siteTimer.quality)
#define siteObservedRoute (siteTimer.observedRoute)
bool TimerMetricsActive() { return kntwr_timer_stream::ObservationActive(); }
void ObserveTimerRoute(U site,U route) {
    if(!TimerMetricsActive() || site>=KNTWR_TIMED_SITES || !route) return;
    U& observed=siteObservedRoute[site];
    if(!observed) observed=route;
    else if(observed!=route) observed=UINT32_MAX;
}
bool TimerSaturatingAdd(uint64_t& target,uint64_t value) {
    if(UINT64_MAX-target<value) { target=UINT64_MAX; return false; }
    target+=value;
    return true;
}
bool TimerSaturatingIncrement(uint64_t& target) {
    if(target==UINT64_MAX) return false;
    ++target;
    return true;
}
U TimerNarrow(uint64_t value) { return value>UINT32_MAX ? UINT32_MAX : static_cast<U>(value); }
void BeginTimerCallTree() {
    std::memset(&timerTree,0,sizeof timerTree);
    timerTree.count=1;
    timerTree.nodes[0].parent=KNTWR_TIMER_CALL_NODE_NONE;
    timerTree.nodes[0].site=0xff;
    timerTree.active=true;
}
void IncrementTimerCallValue(uint32_t& value,kntwr_timer_call_node_v9& node) {
    if(value==UINT32_MAX) node.flags|=KNTWR_TIMER_CALL_NODE_SATURATED;
    else ++value;
}
void EnterTimerCallNode(U site,uint16_t& index,uint16_t& parent) {
    index=parent=KNTWR_TIMER_CALL_NODE_NONE;
    if(!timerTree.active) return;
    parent=timerTree.current;
    if(timerTree.depth==64) {
        timerTree.nodes[parent].flags|=KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW;
        index=kTimerCallDepthSkipped;
        return;
    }
    ++timerTree.depth;
    if(timerTree.refusedDepth) {
        ++timerTree.refusedDepth;
        return; // Remain inside the refused subtree until its outer frame leaves.
    }
    U slot=((parent*113u+site)*2654435761u)&1023u;
    while(timerTree.lookup[slot]) {
        const uint16_t found=timerTree.lookup[slot];
        if(timerTree.nodes[found].parent==parent && timerTree.nodes[found].site==site) {
            index=timerTree.current=found;
            timerTree.nodes[index].flags|=KNTWR_TIMER_CALL_NODE_OPEN;
            return;
        }
        slot=(slot+1)&1023u;
    }
    if(timerTree.count==KNTWR_TIMER_CALL_NODE_MAX_COUNT) {
        auto& node=timerTree.nodes[parent];
        IncrementTimerCallValue(node.refused_direct_entries,node);
        node.flags|=KNTWR_TIMER_CALL_NODE_OPEN_UNRECORDED;
        timerTree.refusedDepth=1;
        return;
    }
    index=timerTree.current=timerTree.count++;
    timerTree.lookup[slot]=index;
    timerTree.nodes[index].parent=parent;
    timerTree.nodes[index].site=static_cast<uint8_t>(site);
    timerTree.nodes[index].flags=KNTWR_TIMER_CALL_NODE_OPEN;
}
void LeaveTimerCallNode(uint16_t index,uint16_t parent,LONGLONG start,LONGLONG end) {
    if(!timerTree.active || parent>=timerTree.count || index==kTimerCallDepthSkipped) return;
    --timerTree.depth;
    if(index>=timerTree.count) {
        if(!--timerTree.refusedDepth) timerTree.nodes[parent].flags&=~KNTWR_TIMER_CALL_NODE_OPEN_UNRECORDED;
        return;
    }
    timerTree.current=parent;
    auto& node=timerTree.nodes[index];
    node.flags&=~KNTWR_TIMER_CALL_NODE_OPEN;
    IncrementTimerCallValue(node.hits,node);
    if(start<0 || end<start) node.flags|=KNTWR_TIMER_CALL_NODE_CLOCK_INVALID;
    else if(!TimerSaturatingAdd(timerTree.ticks[index],static_cast<uint64_t>(end)-static_cast<uint64_t>(start)))
        node.flags|=KNTWR_TIMER_CALL_NODE_SATURATED;
}
void SetTimerCallRoot(LONGLONG start,LONGLONG end,bool completed) {
    if(!timerTree.active) return;
    auto& root=timerTree.nodes[0];
    timerTree.rootMeasured=true;
    root.hits=completed ? 1u : 0u;
    if(!completed) root.flags|=KNTWR_TIMER_CALL_NODE_OPEN;
    if(start<0 || end<start) root.flags|=KNTWR_TIMER_CALL_NODE_CLOCK_INVALID;
    else if(completed) timerTree.ticks[0]=static_cast<uint64_t>(end)-static_cast<uint64_t>(start);
}
// Sampler gate for --profile-site: the executing thread id while the selected site (index+1) is active, else 0.
volatile U siteInProgress; U siteGateIndex; __declspec(thread) U siteGateDepth;
volatile U brainScopeTid; // --brain-target-cull* / --brain-retarget-jitter: the tick thread's id while it executes site 6 (the soldier-brain stage), else 0
U siteCallees[KNTWR_TIMED_SITES];
// Tick core census + placement (trace flags bits 3..31; KNTWR_TICK_PCORE / KNTWR_TICK_CORE_AB). The topology is read once per start
// from the CPU set information. Masks are group 0, processor numbers 0..31 (a 32-bit affinity mask in this WOW64 process); the
// census table covers group-0 processor numbers 0..63. Decision rules live in kntwr_topology.h: a CPU-set entry in another group or
// at an index >= 32 makes the read partial (placement inert, cpuHybrid=false); another group also turns the census off because
// GetCurrentProcessorNumber is group-relative; fewer than kMinPinnedP usable P processors, or an empty P/E mask, is also inert.
// The census state is tick-owner only.
unsigned char cpuECore[64]; // 1: processor number is in a lower efficiency class than the highest one present
DWORD_PTR cpuPMask, cpuEMask; // highest-class / lower-class processors, intersected with the process affinity
bool cpuTopology, cpuHybrid;  // topology read; both classes present, fully covered and usable
struct CoreCensus { LONGLONG last, all, e, s6All, s6E; U lastE, changes, owner; bool inSite6, active; } coreCensus;
void CpuTopologyInit() {
    memset(cpuECore,0,sizeof(cpuECore)); cpuPMask=cpuEMask=0; cpuTopology=cpuHybrid=false;
    alignas(8) static unsigned char buffer[16384];
    ULONG length=0;
    if (!GetSystemCpuSetInformation(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buffer),sizeof(buffer),&length,GetCurrentProcess(),0) ||
        length>sizeof(buffer)) return;
    BYTE minClass=0xff, maxClass=0;
    bool sawGroup0=false, sawOtherGroup=false, sawHighIndex=false;
    DWORD_PTR classMask[2]={}; // [0]: processors of the highest class (second pass), [1]: all lower classes
    for (int pass=0; pass<2; ++pass) {
        for (ULONG offset=0; offset+sizeof(DWORD)*2<=length;) {
            const auto* info=reinterpret_cast<const SYSTEM_CPU_SET_INFORMATION*>(buffer+offset);
            if (!info->Size || offset+info->Size>length) return;
            if (info->Type==CpuSetInformation) {
                const BYTE index=info->CpuSet.LogicalProcessorIndex;
                if (info->CpuSet.Group!=0) sawOtherGroup=true;
                else if (index>=kntwr_topology::kCensusSlots) sawHighIndex=true;
                else {
                    sawGroup0=true;
                    if (index>=kntwr_topology::kMaskBits) sawHighIndex=true;
                    const BYTE cls=info->CpuSet.EfficiencyClass;
                    if (!pass) { if (cls<minClass) minClass=cls; if (cls>maxClass) maxClass=cls; }
                    else {
                        cpuECore[index]=cls==maxClass ? 0 : 1;
                        if (index<kntwr_topology::kMaskBits) classMask[cls==maxClass ? 0 : 1]|=static_cast<DWORD_PTR>(1)<<index;
                    }
                }
            }
            offset+=info->Size;
        }
        if (!pass && minClass>maxClass) return; // no group-0 processor reported
    }
    if (!kntwr_topology::CensusUsable(sawGroup0,sawOtherGroup)) { memset(cpuECore,0,sizeof(cpuECore)); return; }
    DWORD_PTR process=0, system=0;
    if (!GetProcessAffinityMask(GetCurrentProcess(),&process,&system)) return;
    cpuPMask=classMask[0]&process; cpuEMask=classMask[1]&process;
    cpuTopology=true;
    cpuHybrid=kntwr_topology::PinUsable(kntwr_topology::PartialCoverage(sawOtherGroup,sawHighIndex),minClass,maxClass,
                                        static_cast<uint32_t>(cpuPMask),static_cast<uint32_t>(cpuEMask));
}
// One census sample: the gap since the previous sample counts for their class (half each when they differ). Inert outside a
// census tick (CoreBegin .. CoreFlags) and on any other thread: the AI worker also reaches timed sites (e.g. site 40 under the
// prepass census / polygon modes) while the owner waits, and its processor must not enter the owner's census.
inline void CoreSample(LONGLONG now) {
    CoreCensus& c=coreCensus;
    if (!c.active || GetCurrentThreadId()!=c.owner) return;
    const U e=cpuECore[GetCurrentProcessorNumber()&63];
    const LONGLONG dt=now-c.last, eShare=(static_cast<LONGLONG>(e+c.lastE)*dt)>>1;
    c.all+=dt; c.e+=eShare;
    if (c.inSite6) { c.s6All+=dt; c.s6E+=eShare; }
    if (e!=c.lastE) ++c.changes;
    c.last=now; c.lastE=e;
}
inline void CoreBegin(LONGLONG now) {
    CoreCensus& c=coreCensus;
    c.owner=GetCurrentThreadId(); c.all=c.e=c.s6All=c.s6E=0; c.changes=0; c.inSite6=false; c.active=true;
    c.last=now; c.lastE=cpuECore[GetCurrentProcessorNumber()&63];
}
inline U CoreShare(LONGLONG part, LONGLONG all) { return all>0 ? static_cast<U>((part*255+all/2)/all) : 0u; }
// Ends the census tick. placed: 0 none, 1 pinned to P, 2 pinned to E. Layout: kntwr_trace_entry::flags.
U CoreFlags(U entryE, U placed) {
    CoreCensus& c=coreCensus;
    c.active=false;
    return 8u | (entryE<<4) | (c.lastE<<5) | (placed==1 ? 0x40u : placed==2 ? 0x80u : 0u) |
           (CoreShare(c.e,c.all)<<8) | (CoreShare(c.s6E,c.s6All)<<16) | ((c.changes>255u ? 255u : c.changes)<<24);
}
const U siteCalleeVas[]=KNTWR_SITE_CALLEE_VAS;
static_assert(sizeof(siteCalleeVas)/sizeof(siteCalleeVas[0])==KNTWR_TIMED_SITES, "one callee VA per timed site");
// KNTWR_BRAIN accounting (tick-owner thread only; cumulative since the last activation, copied into kntwr_status::brain_words).
// Sites 46..50 are the class entry sites (family = site-46); 51..64 belong to their wrapper's family; 65..94 belong to the family
// whose entry site encloses them (brainFamily, saved and restored by the entry frames).
constexpr U kBrainFirst=KNTWR_BRAIN_SITE_FIRST, kBrainEntries=KNTWR_BRAIN_FAMILIES, kNoFamily=0xffffffffu;
volatile U brainWords[KNTWR_BRAIN_WORDS];
__declspec(thread) U brainFamily=kNoFamily;
volatile U brainStateWords[KNTWR_BRAIN_STATE_WORDS];
// Common battles use the inline table. Grow only when a new unit exceeds half capacity;
// retain the high-water allocation across ticks/activations. No locks or game allocations.
struct BrainUnit { U unit, destinations[2], transitioned; };
static BrainUnit brainUnitsInline[1024];
BrainUnit* brainUnits=brainUnitsInline;
U brainUnitCapacity=1024, brainUnitCount;
U BrainUnitHash(U unit, U capacity) { return ((unit>>4)*2654435761u)&(capacity-1); }
BrainUnit* BrainFindUnit(U unit) {
    if (!unit) return nullptr;
    U slot=BrainUnitHash(unit,brainUnitCapacity);
    while (brainUnits[slot].unit && brainUnits[slot].unit!=unit) slot=(slot+1)&(brainUnitCapacity-1);
    if (brainUnits[slot].unit) return brainUnits+slot;
    if (brainUnitCount==brainUnitCapacity/2) {
        const U capacity=brainUnitCapacity*2;
        BrainUnit* grown=capacity>brainUnitCapacity && capacity<=0xffffffffu/sizeof(BrainUnit)
            ? static_cast<BrainUnit*>(calloc(capacity,sizeof(BrainUnit))) : nullptr;
        if (!grown) { ++brainStateWords[11]; return nullptr; }
        for (U i=0;i<brainUnitCapacity;++i) if (brainUnits[i].unit) {
            U at=BrainUnitHash(brainUnits[i].unit,capacity);
            while (grown[at].unit) at=(at+1)&(capacity-1);
            grown[at]=brainUnits[i];
        }
        if (brainUnits!=brainUnitsInline) free(brainUnits);
        brainUnits=grown; brainUnitCapacity=capacity;
        slot=BrainUnitHash(unit,capacity);
        while (brainUnits[slot].unit) slot=(slot+1)&(capacity-1);
    }
    brainUnits[slot].unit=unit;
    ++brainUnitCount; ++brainStateWords[7];
    return brainUnits+slot;
}
U BrainStateBucket(U state) { return state<62 ? state : state==0x4b ? 62u : 63u; }
bool BrainCoreSite(U site) { return site==46 || site==47 || site==55 || site==56 || site==59; }
void BrainStateBeginTick() {
    brainUnitsInline[0].unit=0;
    memset(brainUnits,0,brainUnitCapacity*sizeof(BrainUnit));
    brainUnitCount=0;
}
void BrainStateEnter(SiteFrame& frame, U agent) {
    const auto* bytes=reinterpret_cast<const volatile uint8_t*>(static_cast<uintptr_t>(agent));
    frame.brainAgent=agent;
    frame.brainState=*reinterpret_cast<const volatile U*>(bytes+0x1b8);
    frame.brainUnit=*reinterpret_cast<const volatile U*>(bytes+0x1f0);
    frame.brainActive=bytes[0x30];
    const U substate=*reinterpret_cast<const volatile U*>(bytes+0x1d8);
    ++brainStateWords[1];
    ++brainStateWords[KNTWR_BRAIN_STATE_COUNTS+BrainStateBucket(frame.brainState)];
    ++brainStateWords[KNTWR_BRAIN_SUBSTATE_COUNTS+(substate<79 ? substate : 79)];
    if (!bytes[0xec] && frame.brainState==0x4b) ++brainStateWords[2];
    if (bytes[0xf0]) ++brainStateWords[4];
    if (frame.brainUnit) {
        // 0x66D55F: the brain requires unit+AA0!=0 before setting its engage byte.
        // This is a cheap engagement proxy, not the complete unit combat predicate.
        if (*reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(frame.brainUnit+0xaa0))) ++brainStateWords[5];
        BrainFindUnit(frame.brainUnit);
    } else ++brainStateWords[6];
}
void BrainStateLeave(const SiteFrame& frame) {
    const auto* bytes=reinterpret_cast<const volatile uint8_t*>(static_cast<uintptr_t>(frame.brainAgent));
    if (frame.brainActive && !bytes[0x30]) ++brainStateWords[3];
    if (frame.brainState!=0x4b) return;
    const U state=*reinterpret_cast<const volatile U*>(bytes+0x1b8);
    if (state==0x4b) return;
    const U bucket=BrainStateBucket(state);
    ++brainStateWords[8];
    ++brainStateWords[KNTWR_BRAIN_TRANSITION_COUNTS+bucket];
    if (!frame.brainUnit) { ++brainStateWords[10]; return; }
    BrainUnit* unit=BrainFindUnit(frame.brainUnit);
    if (!unit) return;
    if (!unit->transitioned) { unit->transitioned=1; ++brainStateWords[9]; }
    const U bit=1u<<(bucket&31);
    if (!(unit->destinations[bucket>>5]&bit)) {
        unit->destinations[bucket>>5]|=bit;
        ++brainStateWords[KNTWR_BRAIN_TRANSITION_UNITS+bucket];
    }
}
U BrainOwner(U site) {
    if (site<kBrainFirst+kBrainEntries) return site-kBrainFirst;
    if (site<56) return 2;  // 0x6F4660 wrapper callees 51..55
    if (site<59) return 3;  // 0x602EB0 wrapper callees 56..58
    if (site<65) return 4;  // 0x5FCEB0 wrapper callees 59..64
    return brainFamily;     // brain callees 65..94
}
// The broadphase lists are per-query spatial scratch, NOT pending request queues.
// Count them only after 0x809110 has filled them, before gather resets the count.
volatile U plannerWalkWords[16];
U walkScopeDepth, walksInScope;
volatile U walkScopeThread;
// The scope belongs to the thread that EXECUTES the site-34 planner update: the tick thread without KNTWR_AI_ASYNC (or when the
// dispatch is refused), the AI worker while it runs the dispatched original 0x7D99F0 (the tick thread only waits in AiBarrier).
extern volatile U aiThreadId;
extern volatile LONG aiBusy;
bool PlannerScopeThread(U tid) {
    // The AI worker joins the scope only for generations that asked for the prepass hooks (census or the sibling's poly modes); the
    // default ai/profile stack keeps the worker on the original code (no clone chain, walk memo or site frames on it).
    const bool workerRoute=(config.ai_prepass_flags&(KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY))!=0;
    return walkScopeThread && (walkScopeThread==tid || (workerRoute && tid==aiThreadId && Load(&aiBusy)));
}
bool Ai2WalkRouted(U tid);
// The PS_* observer chain's sibling rule: the same scope, but the worker also joins for the --ai-spiral-* bits (the planner's R2 walk
// routing via PlannerScopeThread stays unchanged for them), and --ai-claim-once[-census] also joins on the AI_ASYNC2 worker think route.
bool PsScopeThread(U tid) {
    const bool workerRoute=(config.ai_prepass_flags&(KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY|KNTWR_AI_SPIRAL_BITS))!=0 ||
                           (config.ai_ctrl_flags&KNTWR_AI_CLAIM_BITS)!=0; // --ai-claim-once[-census]: the claim loop runs inside the worker's site-34 scope
    return (walkScopeThread && (walkScopeThread==tid || (workerRoute && tid==aiThreadId && Load(&aiBusy)))) ||
           ((config.ai_ctrl_flags&KNTWR_AI_CLAIM_BITS)!=0 && Ai2WalkRouted(tid));
}
void BeginWalkScope(U planner) {
    if (walkScopeDepth++) return;
    walksInScope=0;
    walkScopeThread=GetCurrentThreadId();
    kntwr_walk_memo::begin();
    kntwr_prepass::ScopeBegin(planner);
}
void EndWalkScope(U us) {
    if (--walkScopeDepth) return;
    kntwr_walk_memo::end();
    kntwr_prepass::ScopeEnd(us);
    walkScopeThread=0;
    ++plannerWalkWords[0];
    if (walksInScope>plannerWalkWords[10]) plannerWalkWords[10]=walksInScope;
}
// This process-wide slot is a bridge only: unrelated threads/scopes stay native.
// KNTWR_AI_ASYNC2: the AI worker inside a think enters its private walk family instead (Ai2WalkEntry); every entry is
// classified into the route matrix (kntwr_ai_async2::NoteGate, slot SlotWalk).
bool Ai2WalkRouted(U tid);
U Ai2WalkEntry();
extern volatile LONG ai2Armed;
extern "C" U __stdcall WalkStateRoute() {
    const U tid=GetCurrentThreadId();
    const bool routed=Ai2WalkRouted(tid);
    if (Load(&ai2Armed)) kntwr_ai_async2::NoteGate(kntwr_ai_async2::SlotWalk,routed);
    if (routed) return Ai2WalkEntry();
    return PlannerScopeThread(tid) ? clones.entries[KNTWR_CLONE_AI_STATE_UPDATE] : V(0x702bb0);
}
__declspec(naked) void WalkStateGate() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call WalkStateRoute
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
U Micro(LONGLONG a, LONGLONG b);
uint64_t TimerMicro(LONGLONG a,LONGLONG b,U& quality);
void SiteExit();
bool Epoch(U feature);
extern "C" U __stdcall AiPlannerGate(U planner,U flag);
extern "C" U __stdcall AiControllerGate(U controller);
extern HANDLE aiThread;
// Pair-level collision census requires explicit --collide-census plus the PROFILE tick epoch.
// Accumulate raw QPC ticks before converting: per-contact durations are commonly below one microsecond.
volatile U collisionWords[KNTWR_COLLISION_WORDS];
volatile U capacityWords[KNTWR_CAPACITY_WORDS];
U collisionAttemptFlags; // sole collision-stage owner; final failure receipt, not cumulative
U collisionGrowthKinds; // one workload capture and one measured contact replacement per stage
bool EnsureCollisionCapacity(void* manager);
bool GrowCollisionCapacity(void* manager,bool contactsOnly=false);
__declspec(noreturn) void FailCollisionCapacity(U detail);
void SampleCapacity(U manager) {
    const U values[4]={WordOrZero(manager+0x24C),WordOrZero(manager+0x278),
        WordOrZero(manager+0x260),WordOrZero(manager+0x1F0)};
    for(U i=0;i<4;++i) {
        volatile LONG* high=reinterpret_cast<volatile LONG*>(&capacityWords[i]);
        LONG old=Load(high);
        while(static_cast<U>(old)<values[i]) {
            const LONG prior=_InterlockedCompareExchange(high,static_cast<LONG>(values[i]),old);
            if(prior==old) break;
            old=prior;
        }
        if(i<3) capacityWords[KNTWR_CAP_PRIMARY_LAST+i]=values[i];
        else capacityWords[KNTWR_CAP_NEXT_SERIAL_LAST]=values[i];
    }
}
LONGLONG collisionQpc[6]; // stage, numeric region, callbacks, query, append, oriented-radius helper
LARGE_INTEGER collisionNumericStart;
bool collisionNumericActive;
U collisionCensusEnabled;
bool CollisionCensus() { return collisionCensusEnabled && Epoch(KNTWR_PROFILE); }
extern "C" void __stdcall CollisionNumericBegin() {
    ++collisionWords[20];
    collisionNumericActive=true;
    QueryPerformanceCounter(&collisionNumericStart);
}
extern "C" void __stdcall CollisionNumericEnd() {
    if (!collisionNumericActive) return;
    LARGE_INTEGER end; QueryPerformanceCounter(&end);
    collisionQpc[1]+=end.QuadPart-collisionNumericStart.QuadPart;
    collisionNumericActive=false;
}
#define COLLISION_MARKER(name, offset) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm cmp dword ptr [collisionCensusEnabled], 0 \
        __asm je marker_done \
        __asm test dword ptr [epochMask], 0x20 \
        __asm jz marker_done \
        __asm inc dword ptr [collisionWords + offset] \
        __asm marker_done: \
        __asm popfd \
        __asm ret \
    }
COLLISION_MARKER(CollisionReuse, 8)
COLLISION_MARKER(CollisionRebuild, 12)
COLLISION_MARKER(CollisionAccept, 24)
#undef COLLISION_MARKER
// This seam executes once after the four redistribution writes, before either label store.
// An unequal pair changes exactly one label; equal pairs still perform both native stores.
__declspec(naked) void CollisionLabel() {
    __asm pushfd
    __asm push eax
    __asm inc dword ptr [collisionWords + 28]
    __asm inc dword ptr [collisionWords + 32]
    __asm mov eax, dword ptr [edi + 0x88]
    __asm cmp eax, dword ptr [esi + 0x58]
    __asm je equal_labels
    __asm inc dword ptr [collisionWords + 36]
equal_labels:
    __asm pop eax
    __asm popfd
    __asm ret
}
#define COLLISION_FP_MARKER(name, target) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm call target \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm ret \
    }
COLLISION_FP_MARKER(CollisionNumericBeginGate, CollisionNumericBegin)
COLLISION_FP_MARKER(CollisionNumericEndGate, CollisionNumericEnd)
#undef COLLISION_FP_MARKER
void CollideLodPrepare(void* manager);
enum TimerInstalledGateProbe : U {
    TimerInstalledGateCollisionNormal=1u,
    TimerInstalledGateCollisionFallback=2u,
    TimerInstalledGateLocoNormal=3u,
    TimerInstalledGateLocoFallback=4u,
    TimerInstalledGateControllerDispatch=5u,
    TimerInstalledGateControllerRefusal=6u,
    TimerInstalledGateCollisionMixed=7u,
    TimerInstalledGateOwnedCollision=8u,
    TimerInstalledGateCensus=9u,
    TimerInstalledGateOwnedLoco=10u,
    TimerInstalledGateBrainStage=11u,
    TimerInstalledGateBaseMask=0xffu,
    TimerInstalledGateSuppressObservation=0x100u,
    TimerInstalledGateWrongObservation=0x200u,
    TimerInstalledGateSkipControllerFallbackTarget=0x400u,
    TimerInstalledGateWrongControllerFallbackTarget=0x800u,
    TimerInstalledGateBranchCollisionNormal=1u<<0,
    TimerInstalledGateBranchCollisionFallback=1u<<1,
    TimerInstalledGateBranchLocoNormal=1u<<2,
    TimerInstalledGateBranchLocoFallback=1u<<3,
    TimerInstalledGateBranchControllerDispatch=1u<<4,
    TimerInstalledGateBranchControllerRefusal=1u<<5,
    TimerInstalledGateBranchOwnedCollision=1u<<6,
    TimerInstalledGateBranchOwnedLoco=1u<<7,
    TimerInstalledGateBranchCensus=1u<<8,
    TimerInstalledGateBranchControllerFallbackTarget=1u<<9,
    TimerInstalledGateBranchControllerWrongTarget=1u<<10
};
__declspec(thread) U timerInstalledGateProbeMode;
__declspec(thread) U timerInstalledGateProbeBranches;
bool TimerInstalledGateProbeActive() { return (timerInstalledGateProbeMode&TimerInstalledGateBaseMask)!=0; }
void ObserveInstalledGateTimerRoute(U site,U route,U branch) {
    if(TimerInstalledGateProbeActive()) {
        timerInstalledGateProbeBranches|=branch;
        if(timerInstalledGateProbeMode&TimerInstalledGateSuppressObservation) return;
        if(timerInstalledGateProbeMode&TimerInstalledGateWrongObservation) route=7u;
    }
    ObserveTimerRoute(site,route);
}
U __fastcall CollisionStageGate(void* manager) {
    if(BattleDod()) {
        ObserveInstalledGateTimerRoute(5,6u,TimerInstalledGateBranchOwnedCollision);
        if(TimerInstalledGateProbeActive()) return 0;
        if(!Epoch(kManagerRouted) || !kntwr_battle::Collision()) BattleFail(0xD0D00005u);
        BattleCanonicalFp();
        return 0;
    }
    collisionAttemptFlags=0;
    collisionGrowthKinds=0;
    if(!TimerInstalledGateProbeActive()) {
        SampleCapacity(Address(manager));
        if(!EnsureCollisionCapacity(manager)) FailCollisionCapacity(memoryWords[KNTWR_MEM_ERROR]);
    }
    const bool collideRequested=Epoch(KNTWR_COLLIDE);
    const bool collideFallback=collideRequested &&
                               (static_cast<U>(Load(&budgetDisabledMask))&KNTWR_COLLIDE)!=0;
    if (collideRequested && !collideFallback) {
        ObserveInstalledGateTimerRoute(5,5u,TimerInstalledGateBranchCollisionNormal);
        if(TimerInstalledGateProbeActive()) return 1;
        const U before=kntwr_collide::RebuildGuards();
        U result=kntwr_collide::Stage(manager);
        collisionWords[27]+=kntwr_collide::RebuildGuards()-before;
        if(result==UINT32_MAX && GrowCollisionCapacity(manager)) {
            collisionAttemptFlags|=kntwr_collide::RefusalStageRetried;
            result=kntwr_collide::Stage(manager);
        }
        // A workload recapture may expose the first measurable contact demand.
        // Only that distinct resource may grow on this second prewrite boundary.
        if(result==UINT32_MAX && GrowCollisionCapacity(manager,true)) {
            collisionAttemptFlags|=kntwr_collide::RefusalStageRetried;
            result=kntwr_collide::Stage(manager);
        }
        if(result==UINT32_MAX) FailCollisionCapacity(0xCA120001u);
        return result;
    }
    const bool collideLod=Epoch(KNTWR_COLLIDE_LOD);
    if (collideLod && !TimerInstalledGateProbeActive()) CollideLodPrepare(manager);
    ObserveInstalledGateTimerRoute(5,1u|(collideLod ? KNTWR_TIMER_ROUTE_COLLISION_LOD : 0u)|
        (collideFallback ? KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED : 0u),TimerInstalledGateBranchCollisionFallback);
    if(TimerInstalledGateProbeActive()) return 1;
    const U target=(Epoch(KNTWR_PROFILE) || Epoch(KNTWR_COLLIDE_LOD)) ? clones.entries[KNTWR_CLONE_SOFT_ACTIVE] : V(0x57dc30);
    U result=kntwr_collide::GuardedStage(manager,target,V(0x81a790),V(0xff7ef0),&collisionWords[27]);
    if(result==UINT32_MAX && GrowCollisionCapacity(manager)) {
        collisionAttemptFlags|=kntwr_collide::RefusalStageRetried;
        result=kntwr_collide::GuardedStage(manager,target,V(0x81a790),V(0xff7ef0),&collisionWords[27]);
    }
    if(result==UINT32_MAX && GrowCollisionCapacity(manager,true)) {
        collisionAttemptFlags|=kntwr_collide::RefusalStageRetried;
        result=kntwr_collide::GuardedStage(manager,target,V(0x81a790),V(0xff7ef0),&collisionWords[27]);
    }
    if(result==UINT32_MAX) FailCollisionCapacity(0xCA120002u);
    return result;
}
// Timed site 13: the ACTIVE clone's call of the army movement loop 0x531AF0 (ECX = manager, plain ret; the result is unused by the caller).
// Only the tick-owner thread inside a LOCO epoch enters the module; every other caller, tick or generation runs the original loop.
U __fastcall LocoMoveGate(void* manager) {
    if(BattleDod()) {
        ObserveInstalledGateTimerRoute(13,8u,TimerInstalledGateBranchOwnedLoco);
        if(TimerInstalledGateProbeActive()) return 0;
        if(!Epoch(kManagerRouted) || !kntwr_battle::Movement()) BattleFail(0xD0D00006u);
        BattleCanonicalFp();
        return 0;
    }
    const bool locoRequested=Epoch(KNTWR_LOCO);
    const bool locoFallback=locoRequested &&
                            (static_cast<U>(Load(&budgetDisabledMask))&KNTWR_LOCO)!=0;
    if (locoRequested && !locoFallback) {
        ObserveInstalledGateTimerRoute(13,7u,TimerInstalledGateBranchLocoNormal);
        if(TimerInstalledGateProbeActive()) return 1;
        return kntwr_loco::Stage(manager);
    }
    ObserveInstalledGateTimerRoute(13,1u|(locoFallback ? KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED : 0u),
        TimerInstalledGateBranchLocoFallback);
    if(TimerInstalledGateProbeActive()) return 1;
    return reinterpret_cast<Manager>(V(0x531af0))(manager);
}
static_assert(kntwr_army_unit::kWords==KNTWR_ARMY_UNIT_WORDS, "army unit status word contract");
static_assert(kntwr_army_unit::kB0Words==KNTWR_ARMY_B0_WORDS, "army B0 status word contract");
static_assert(kntwr_army_storm::kWords==KNTWR_ARMY_STORM_WORDS, "army storm status word contract");
static_assert(kntwr_army_solver::kWords==KNTWR_ARMY_SOLVER_WORDS, "army solver status word contract");
static_assert(kntwr_army_solver::kWorkerWords==KNTWR_ARMY_SOLVER_WORKER_WORDS && KNTWR_ARMY_SOLVER_WORKER_BASE==524,
              "army solver worker telemetry appends after the solve table");
static_assert(kntwr_army_solver::kRankBase==KNTWR_FORMATION_RANK_BASE &&
              kntwr_army_solver::kRankWords==KNTWR_FORMATION_RANK_WORDS,
              "rank telemetry appends after the unchanged worker row");
static_assert(kntwr_army_solver::kVersion==3u && kntwr_army_solver::ModeRank==4u &&
              kntwr_army_solver::ModeRankLimited==5u && kntwr_army_solver::kRankVersion==KNTWR_FORMATION_RANK_VERSION,
              "activation and launcher agree on solver/rank schema and selected mode");
static_assert(kntwr_army_solver::kCensusBase==KNTWR_RANK_CENSUS_BASE &&
              kntwr_army_solver::kCensusHeaderWords==KNTWR_RANK_CENSUS_HEADER_WORDS &&
              kntwr_army_solver::kCensusFpModes==KNTWR_RANK_CENSUS_FP_MODES &&
              kntwr_army_solver::kCensusFpWords==KNTWR_RANK_CENSUS_FP_WORDS &&
              kntwr_army_solver::kCensusTuples==KNTWR_RANK_CENSUS_TUPLES &&
              kntwr_army_solver::kCensusTupleWords==KNTWR_RANK_CENSUS_TUPLE_WORDS &&
              kntwr_army_solver::kCensusWords==KNTWR_RANK_CENSUS_WORDS &&
              kntwr_army_solver::kCensusVersion==KNTWR_RANK_CENSUS_VERSION,
              "admission census appends to the same coherent owner snapshot");
static_assert(std::atomic<U>::is_always_lock_free, "rank snapshot uses plain x86 word loads/stores");
std::atomic<U> rankSnapshotSequence{0};
std::atomic<U> rankSnapshot[KNTWR_ARMY_SOLVER_WORDS]{};
// Single writer: activation, then tick owner, then drained teardown. No live module reads by the monitor.
void CaptureRankSnapshot() {
    U words[KNTWR_ARMY_SOLVER_WORDS];
    kntwr_army_solver::Snapshot(words);
    const U sequence=rankSnapshotSequence.load(std::memory_order_relaxed);
    rankSnapshotSequence.store(sequence+1u,std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    for(U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) rankSnapshot[i].store(words[i],std::memory_order_relaxed);
    rankSnapshotSequence.store(sequence+2u,std::memory_order_release);
}
using FormationAssignCall=U(__fastcall*)(void*,void*,U,U,U,U);
using FormationCacheCall=U(__fastcall*)(void*,void*,U,U,U);
FormationAssignCall legacyFormationAssign=nullptr;
FormationCacheCall legacyFormationCacheAssign=nullptr;
U __fastcall FormationAssignmentRoute(void* receiver,void* edx,U assignmentSlots,U flag,U entries,U layout) {
    if(BattleDod() && kntwr_battle::Active()) {
        kntwr_battle::FormationAssignGate(receiver,edx,assignmentSlots,flag,entries,layout);
        return 0; // the native assignment call's continuation does not consume EAX
    }
    return legacyFormationAssign(receiver,edx,assignmentSlots,flag,entries,layout);
}
U __fastcall FormationCacheAssignmentRoute(void* cache,void* edx,U assignmentSlots,U flag,U entries) {
    if(BattleDod() && kntwr_battle::Active()) {
        // This binding replaces the THREE-argument wrapper, not its assignment call.
        // Retain 4B4A50 and the -1 layout argument; 539CA5 inside it is owned.
        return reinterpret_cast<FormationCacheCall>(V(0x539C90))(cache,edx,assignmentSlots,flag,entries);
    }
    return legacyFormationCacheAssign(cache,edx,assignmentSlots,flag,entries);
}
// --army-storm-census gate: the tick owner inside a routed epoch with the census bit (the bit is feature-independent, so it is not
// part of epochMask).
bool StormEpoch() { return (config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS)!=0 && Epoch(kRouted); }
// --army-solver-memo/-shadow gate: the tick owner inside a routed epoch with either solver bit and a started module.
bool SolverEpoch() { return (config.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW))!=0 && kntwr_army_solver::Started() && Epoch(kRouted); }
bool ArmyBoundsRoute() {
    return (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) && (config.enabled_mask&kSimulation) &&
        !(config.enabled_mask&KNTWR_ARMY_UNIT_SHADOW) && !(config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS) &&
        !(config.scheduling_flags&(KNTWR_BATTLE_DOD|KNTWR_ARMY_PARALLEL));
}
bool ArmyBoundsEpoch() { return ArmyBoundsRoute() && SolverEpoch() && (epochMask&kSimulation); }
U armyUnitEntry; // resident ARMY_UNIT or its private, timed copy; only reached inside an owner epoch
void SampleArmy() {
    if(!kntwr_army_samples::pending || !ArmyBoundsEpoch()) return;
    const auto prepare=kntwr_army_samples::batch ? &kntwr_army_queue_slots::BeginBatch : &kntwr_army_samples::Begin;
    const auto start=kntwr_army_samples::Clock();
    prepare(kntwr_army_samples::pending,&ntw_pool_dispatch,Address(&pool));
    if(kntwr_army_samples::settled) kntwr_army_solver::PrepareSettled(&ntw_pool_dispatch,Address(&pool));
    kntwr_army_samples::cost.prepare+=kntwr_army_samples::Clock()-start;
}
U __fastcall PhaseUnitGate(void* unit) {
    if (!(kntwr_unit_phases::timingEnabled ? Epoch(kManagerRouted) : ArmyBoundsEpoch()))
        return reinterpret_cast<kntwr_army_unit::Native>(V(0x581f30))(unit);
    SampleArmy();
    using namespace kntwr_unit_phases;
    const auto before=solves.q;
    dominant={};
    kntwr_army_samples::BeginUnit();
    if (kntwr_army_samples::batch) kntwr_army_samples::Add(kntwr_army_samples::FindUnit(Address(unit)) ?
        kntwr_army_samples::BatchUnit : kntwr_army_samples::BatchUnitFallback);
    const auto begin=kntwr_unit_phases::Clock();
    if (tick_digest::Detailed()) tick_digest::UnitGate(Address(unit),false);
    const U result=reinterpret_cast<kntwr_army_unit::Native>(armyUnitEntry)(unit);
    if (tick_digest::Detailed()) tick_digest::UnitGate(Address(unit),true);
    kntwr_army_samples::UnitDuration(kntwr_unit_phases::Clock()-begin,dominant.va,dominant.men,solves.q-before);
    return result;
}
// Workers opt into R2 only; keeping this separate prevents combined census+workers flags from rerouting R1.
bool WorkerRoute2Epoch() { return (config.army_solver_flags&KNTWR_ARMY_SOLVER_WORKERS)!=0 && kntwr_army_solver::Started() && Epoch(kRouted); }
bool RankRoute2Epoch() { return (config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS)!=0 && kntwr_army_solver::Started() && Epoch(kRouted); }
static_assert(kntwr_brain_s0::kWords==KNTWR_BRAIN_S0_WORDS, "brain S0 status word contract");
static_assert(kntwr_brain_locality::kWords==KNTWR_BRAIN_S0_WORDS && KNTWR_BRAIN_LOC_WORDS==KNTWR_BRAIN_S0_WORDS,
              "brain locality census reuses the S0 status row");
static_assert(kntwr_unit_policy::kWords==KNTWR_BRAIN_UNIT_POLICY_WORDS && kntwr_unit_policy::kHeaderWords==32 &&
              kntwr_unit_policy::kFatigueBase==kntwr_unit_policy::kHeaderWords &&
              kntwr_unit_policy::kFatigueBase+kntwr_unit_fatigue::kWords==kntwr_unit_policy::kPolicyBase &&
              kntwr_unit_policy::kPolicyBase+kntwr_unit_posture_engage::kWords==kntwr_unit_policy::kWords &&
              kntwr_unit_fatigue::kWords==kntwr_unit_policy::kFatigueWords &&
              kntwr_unit_posture_engage::kWords==kntwr_unit_policy::kPolicyWords,
              "brain unit policy status word contract (header 0..31, fatigue 32..127, posture/engage 128..255)");
// KNTWR_ARMY_UNIT_SHADOW (item 4 Stage A + B0): site 18 (ARMY clone's call of the ARMY_UPDATE clone, ECX = container) and
// sites 101/103 (that clone's calls of 0x581F30, ECX = unit). Only the tick owner inside an epoch with the feature
// enters the module; the unit update always runs exactly once and its EAX is returned. Inside the epoch it runs as the
// ARMY_UNIT clone (preparation, FSM and formation gates; only the FSM gate observes the shadow).
bool ArmyParallelEpoch() {
    return (config.scheduling_flags&KNTWR_ARMY_PARALLEL) && kntwr_army_parallel::Started() &&
        BattleDod() && kntwr_battle::Active() && Epoch(kRouted);
}
U __fastcall ArmyParallelNativeMain(void* unit) {
    const auto native=reinterpret_cast<kntwr_army_unit::Native>(armyUnitEntry);
    if (Epoch(KNTWR_ARMY_UNIT_SHADOW)) return kntwr_army_unit::Unit(unit,0,native);
    if (StormEpoch()) return kntwr_army_storm::Unit(unit,0,reinterpret_cast<kntwr_army_storm::Native>(native));
    return native(unit);
}
U __fastcall ArmyStageGate(void* container) {
    // Existing pinned site-18 entry 0x580390: 83 EC 08 53 55 56 57 8B F9; native 0x5804C0 later calls 0x581F30.
    const auto start=kntwr_army_samples::storage ? kntwr_army_samples::Clock() : 0;
    const kntwr_army_solver::StageLists lists(Epoch(kRouted));
    kntwr_army_solver_workers::PrefetchArmy(container);
    const bool slots=(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) && SolverEpoch();
    const bool samples=kntwr_army_samples::storage && ArmyBoundsEpoch();
    if(slots && !(samples && kntwr_army_samples::batch))
        kntwr_army_queue_slots::Begin(Address(container),&ntw_pool_dispatch,Address(&pool));
    if(samples) kntwr_army_samples::pending=Address(container); // after 580390's preparation passes, at the first unit gate
    const auto native=reinterpret_cast<kntwr_army_unit::Native>(clones.entries[KNTWR_CLONE_ARMY_UPDATE]);
    const bool parallel=ArmyParallelEpoch();
    // Only active interference blocks Stage B. Dormant --battle-dod solver request bits
    // are not worker activity, and owner-only SOLVER_MEMO never blocks this phase.
    if (parallel) kntwr_army_parallel::BeginStage(container,world.model,StormEpoch() || WorkerRoute2Epoch());
    const U result=Epoch(KNTWR_ARMY_UNIT_SHADOW) ? kntwr_army_unit::Stage(container,world.model,native) : native(container);
    if (parallel) kntwr_army_parallel::EndStage();
    if(samples && kntwr_army_samples::settled) kntwr_army_solver::EndSettled();
    if(samples) kntwr_army_samples::End();
    if(slots) kntwr_army_queue_slots::End();
    if(samples) kntwr_army_samples::cost.stage+=kntwr_army_samples::Clock()-start;
    return result;
}
U __fastcall ArmyUnitGateMain(void* unit) {
    if (ArmyParallelEpoch()) return kntwr_army_parallel::Unit(unit,&ArmyParallelNativeMain);
    if (!Epoch(KNTWR_ARMY_UNIT_SHADOW)) return reinterpret_cast<kntwr_army_unit::Native>(V(0x581f30))(unit);
    return kntwr_army_unit::Unit(unit,0,reinterpret_cast<kntwr_army_unit::Native>(armyUnitEntry));
}
U __fastcall ArmyUnitGateAlternate(void* unit) {
    if (!Epoch(KNTWR_ARMY_UNIT_SHADOW)) return reinterpret_cast<kntwr_army_unit::Native>(V(0x581f30))(unit);
    return kntwr_army_unit::Unit(unit,1,reinterpret_cast<kntwr_army_unit::Native>(armyUnitEntry));
}
// ARMY_UNIT's call 58202E of 0x582530 (ECX = S = U+D68, no stack argument, plain return, AL result; EAX/ECX/EDX are
// caller-saved there). Forwards the original exactly once; the module only reads S around it.
U __fastcall ArmyFsmGate(void* fsm) {
    const auto native=reinterpret_cast<kntwr_army_unit::Native>(V(0x582530));
    if (Epoch(KNTWR_ARMY_UNIT_SHADOW)) return kntwr_army_unit::Fsm(fsm,native);
    return StormEpoch() ? kntwr_army_storm::Call(kntwr_army_storm::BFsm,fsm,reinterpret_cast<kntwr_army_storm::Native>(native)) : native(fsm);
}
// --army-storm-census (src/army/native_army_storm.h): sites 101/103 enter the census on the tick owner inside a routed epoch, which
// runs the unit as the ARMY_UNIT clone; its preparation (581FFB -> 57F070) and formation update (5820DE -> 585D50) calls reach
// the inclusive brackets below (ECX = U, no stack argument, plain return). Outside the epoch every gate runs the original.
U __fastcall StormUnitGateMain(void* unit) {
    if (!StormEpoch()) return reinterpret_cast<kntwr_army_storm::Native>(V(0x581f30))(unit);
    return kntwr_army_storm::Unit(unit,siteThis[2],reinterpret_cast<kntwr_army_storm::Native>(armyUnitEntry));
}
U __fastcall StormUnitGateAlternate(void* unit) {
    if (!StormEpoch()) return reinterpret_cast<kntwr_army_storm::Native>(V(0x581f30))(unit);
    return kntwr_army_storm::Unit(unit,siteThis[2],reinterpret_cast<kntwr_army_storm::Native>(armyUnitEntry));
}
U __fastcall ArmyPrepGate(void* unit) {
    const U entry=ArmyBoundsEpoch() ? clones.entries[KNTWR_CLONE_ARMY_PREP_BOUNDS] : V(0x57f070);
    const auto native=(kntwr_unit_phases::timingEnabled || kntwr_army_samples::storage) ? kntwr_unit_phases::Preparation(entry) :
        reinterpret_cast<kntwr_army_storm::Native>(entry);
    return StormEpoch() ? kntwr_army_storm::Call(kntwr_army_storm::BPrep,unit,native) : native(unit);
}
U __fastcall ArmyFormationGate(void* unit) {
    const auto native=(kntwr_unit_phases::timingEnabled || kntwr_army_samples::storage) ? &kntwr_unit_phases::Formation :
        reinterpret_cast<kntwr_army_storm::Native>(V(0x585d50));
    // Census epoch: the residual module's exact port of 0x585D50 runs instead of the original (still one inclusive BFormation
    // bracket of the same native work; the port brackets every [vtbl+0xC] callee, native_formation_residual.h).
    return StormEpoch() ? kntwr_army_storm::Call(kntwr_army_storm::BFormation,unit,
        reinterpret_cast<kntwr_army_storm::Native>(FnAddress(reinterpret_cast<const void*>(&kntwr_form_residual::Formation)))) : native(unit);
}
// R2 (slot 0x1325474, 0x581AE0: ECX = command C, plain ret) and R1 (slot 0x1331E74, 0x617510: ECX = state, one stack argument, ret 4).
// --army-solver-memo/-shadow: on the tick owner inside a routed epoch the same gates enter the dedicated SOLVER clone of the target instead
// of the original (same ABI), so its flag=1 solves reach kntwr_army_solver::SolveGate; the census (when also on) brackets whichever target runs.
U __fastcall StormRoute2Gate(void* command) {
    const bool workerScope=WorkerRoute2Epoch();
    const bool rankScope=RankRoute2Epoch();
    const bool solver=SolverEpoch() || workerScope || rankScope;
    if (workerScope) {
        void* commandFormation=nullptr;
        // formation-command-executes.asm 00581AF6 `mov ecx,esi`; 00581AF8 `call 0x4b4a50`: resolve the command itself.
        // The byte-[cmd+0x3C]==0 branch (00581AF0/00581AF4) needs no formation for its short-circuit eligibility.
        if (*reinterpret_cast<volatile unsigned char*>(reinterpret_cast<U>(command)+0x3c)!=0)
            commandFormation=reinterpret_cast<void*(__thiscall*)(void*)>(V(0x4b4a50))(command);
        kntwr_army_solver_workers::Route2Begin(command,commandFormation);
    }
    const bool slots=solver && (config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS);
    const bool timed=(solver || StormEpoch()) && kntwr_unit_phases::inQueue;
    const auto native=timed ? &kntwr_unit_phases::R2 :
        slots ? reinterpret_cast<kntwr_army_storm::Native>(kntwr_unit_phases::code+kntwr_unit_phases::r2Offset) :
        reinterpret_cast<kntwr_army_storm::Native>(solver ? clones.entries[KNTWR_CLONE_SOLVER_581AE0] : V(0x581ae0));
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR2);
    U result=0;
    if(rankScope) kntwr_army_solver::RankRoute2Enter();
    const U prior=slots ? kntwr_army_queue_slots::command : 0;
    if(slots) kntwr_army_queue_slots::command=Address(command);
    __try {
        result=StormEpoch() ? kntwr_army_storm::Route2(command,native) : native(command);
    } __finally {
        if(slots) kntwr_army_queue_slots::command=prior;
        if(rankScope) kntwr_army_solver::RankRoute2Leave();
        if(workerScope) kntwr_army_solver_workers::Route2End();
    }
    return result;
}
U __fastcall RelayoutGate(void* command) {
    const bool solver=SolverEpoch();
    if (solver) kntwr_army_queue_slots::Invalidate(kntwr_army_samples::D(Address(command)+4));
    const U entry=solver ? Address(kntwr_unit_phases::code+kntwr_unit_phases::relayoutOffset) : V(0x581200);
    return reinterpret_cast<kntwr_army_storm::Native>(entry)(command);
}
U __fastcall StormRoute1Gate(void* state, void* edx, U arg) {
    const bool solver=SolverEpoch();
    const U entry=solver && kntwr_army_samples::settled ?
        Address(kntwr_unit_phases::code+kntwr_unit_phases::enterOffset) :
        solver ? clones.entries[KNTWR_CLONE_SOLVER_617510] : V(0x617510);
    const auto native=reinterpret_cast<kntwr_army_storm::Native3>(entry);
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR1);
    return StormEpoch() ? kntwr_army_storm::Route1(state,edx,arg,native) : native(state,edx,arg);
}
// Second R1 state-enter (slot 0x1332110, 0x611CF0: ECX unused, one stack argument, ret 4): 611CF0 is `ecx = arg ? arg-0x1C : 0; call 65D7D0;
// ret 4` ([proven by disasm], pinned by the generator), so the gate performs that arithmetic and enters the SOLVER_65D7D0 clone (thiscall,
// plain ret, EAX returned unchanged). The slot is installed with a solver bit or with --army-storm-census (the census times the entry
// inclusively so the formation residual module can split 611CF0 out of the 580990 FSM step); outside an epoch it runs the original.
static U __fastcall Route1bSolverNative(void* state, void* edx, U arg) {
    (void)state; (void)edx;
    return reinterpret_cast<kntwr_army_storm::Native>(clones.entries[KNTWR_CLONE_SOLVER_65D7D0])(reinterpret_cast<void*>(arg ? arg-0x1c : 0));
}
U __fastcall SolverRoute1bGate(void* state, void* edx, U arg) {
    const bool solver=SolverEpoch();
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR1b);
    if (!solver && !StormEpoch()) return reinterpret_cast<kntwr_army_storm::Native3>(V(0x611cf0))(state,edx,arg);
    return kntwr_army_storm::Route1b(state,edx,arg,solver ? &Route1bSolverNative
                                                          : reinterpret_cast<kntwr_army_storm::Native3>(V(0x611cf0)));
}
__declspec(naked) void CollisionSlot44() {
    __asm mov eax, dword ptr [ecx]
    __asm jmp dword ptr [eax + 0x44]
}
extern "C" __declspec(noinline) void __stdcall EnterSite(U site, U* returnSlot, U ecx) {
    if(site>=KNTWR_TIMED_SITES) return;
    if (tick_digest::index && (site==5 || site==6 || site==13 || site==18 || site==24) &&
        remainderTiming::current && tickInProgress==GetCurrentThreadId() && Load(&worldDestruction)==WorldIntact &&
        tick_digest::Sites(remainderTiming::current->tick))
        tick_digest::Observe(world.model,remainderTiming::current->tick,site);
    // Brain sites live in clones/slots that also run on ticks and threads this runtime does not own: untimed pass-through there.
    if (site>=kBrainFirst && site<kBrainFirst+KNTWR_BRAIN_SITES && !Epoch(KNTWR_BRAIN)) return;
    if (site>=106 && site<=109 && TimerInstalledGateProbeActive())
        timerInstalledGateProbeBranches|=TimerInstalledGateBranchCensus;
    if (site>=106 && site<=109 && !CollisionCensus()) return;
    if (site==40) { ++plannerWalkWords[1]; ++walksInScope; }
    if (siteDepth==64) {
        if(timerTree.active) timerTree.nodes[timerTree.current].flags|=KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW;
        if (TimerMetricsActive() && site<KNTWR_TIMED_SITES && !TimerSaturatingIncrement(siteBypass[site]))
            siteQuality[site]|=KNTWR_TIMER_QUALITY_OVERFLOW;
        if (site>=106 && site<=109) ++collisionWords[23];
        return; // Plain tail jump, no matching exit; census explicitly reports this gap.
    }
    if (site==34) BeginWalkScope(ecx);
    U recursive=0;
    if(TimerMetricsActive()) for (U i=0;i<siteDepth;++i) if (siteStack[i].site==site) { recursive=1; break; }
    SiteFrame& frame=siteStack[siteDepth++];
    frame.site=site;
    EnterTimerCallNode(site,frame.treeNode,frame.treeParent);
    frame.recursive=recursive;
    frame.returnAddress=*returnSlot;
    frame.outputList=(site==41 || site==44 || site==106) ? returnSlot[1] : 0; // 44: the polygon argument of the 0x80DCF0 predicate (census V)
    siteThis[site]=ecx;
    frame.family=brainFamily;
    if (site<kBrainFirst+kBrainEntries && site>=kBrainFirst) brainFamily=site-kBrainFirst;
    if (site==5 && CollisionCensus() && !Epoch(KNTWR_COLLIDE)) ++collisionWords[21];
    if (site==106) ++collisionWords[1];
    if (site==109) {
        ++collisionWords[10];
        const U target=WordOrZero(WordOrZero(ecx)+0x44);
        if (target==V(0x64cc70)) {
            const U otherTarget=WordOrZero(WordOrZero(returnSlot[1])+0x40);
            ++collisionWords[otherTarget==V(0x64cad0) ? 11 : 24];
        } else ++collisionWords[target==V(0x808ef0) ? 12 : 25];
    }
    if (BrainCoreSite(site)) BrainStateEnter(frame,ecx);
    if (site+1==siteGateIndex && !siteGateDepth++) {
        if (kntwr_profile_storm_threshold_ms) { // --army-storm-sample-ms: entry QPC is published before the gate word
            LARGE_INTEGER entry;
            QueryPerformanceCounter(&entry);
            kntwr_profile_storm_entry(static_cast<uint64_t>(entry.QuadPart));
        }
        siteInProgress=GetCurrentThreadId();
    }
    // In-place pop/push of the return slot; stack arguments never move.
    if ((config.enabled_mask&(KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) || (config.loco_flags&KNTWR_LOCO_GRID_PROBATION)) kntwr_grid_census_site=site+1;
    *returnSlot=FnAddress(&SiteExit);
    // Census (observation only): the covered walk's key is read before its frame timer starts.
    if (site==40) kntwr_prepass::WalkBegin(ecx,returnSlot[1],frame.returnAddress,0);
    if(!QueryPerformanceCounter(&frame.start)) frame.start.QuadPart=-1;
    if(site<=24 && remainderTiming::current) kntwr_tick_clocks::Site(remainderTiming::current->clock,site,true);
    CoreSample(frame.start.QuadPart); // tick core census (trace flags): the class sample costs one processor-number read
    if (site==6) { coreCensus.inSite6=true; brainScopeTid=GetCurrentThreadId(); }
}
extern "C" __declspec(noinline) U __stdcall LeaveSite(U eax) { // EAX of the exiting callee (SiteExit passes its saved EAX)
    LARGE_INTEGER end{};
    if(!QueryPerformanceCounter(&end)) end.QuadPart=-1;
    const SiteFrame& frame=siteStack[--siteDepth];
    if(frame.site<=24 && remainderTiming::current) kntwr_tick_clocks::Site(remainderTiming::current->clock,frame.site,false);
    LeaveTimerCallNode(frame.treeNode,frame.treeParent,frame.start.QuadPart,end.QuadPart);
    CoreSample(end.QuadPart);
    if (frame.site==6) { coreCensus.inSite6=false; brainScopeTid=0; }
    if ((config.enabled_mask&(KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) || (config.loco_flags&KNTWR_LOCO_GRID_PROBATION))
        kntwr_grid_census_site=siteDepth ? siteStack[siteDepth-1].site+1 : 0;
    U timerQuality=0;
    const uint64_t timerUs=TimerMicro(frame.start.QuadPart,end.QuadPart,timerQuality);
    const U us=TimerNarrow(timerUs);
    if (BrainCoreSite(frame.site)) BrainStateLeave(frame);
    if(!TimerSaturatingAdd(siteUs[frame.site],timerUs) && TimerMetricsActive()) timerQuality|=KNTWR_TIMER_QUALITY_OVERFLOW;
    if(TimerMetricsActive()) siteQuality[frame.site]|=timerQuality;
    siteLastUs[frame.site]=us;
    const LONGLONG elapsed=end.QuadPart-frame.start.QuadPart;
    if (frame.site==5 && CollisionCensus() && !Epoch(KNTWR_COLLIDE)) {
        collisionQpc[0]+=elapsed;
        collisionWords[13]=Micro(0,collisionQpc[0]);
        collisionWords[15]=Micro(0,collisionQpc[1]);
        collisionWords[16]=Micro(0,collisionQpc[2]);
        collisionWords[14]=Micro(0,collisionQpc[0]-collisionQpc[1]-collisionQpc[2]);
        for (U i=3;i<6;++i) collisionWords[14+i]=Micro(0,collisionQpc[i]);
    }
    if (frame.site==106) {
        collisionQpc[3]+=elapsed;
        const U count=WordOrZero(frame.outputList+0x200c);
        collisionWords[4]+=count;
        if (count>collisionWords[22]) collisionWords[22]=count;
    }
    if (frame.site==107) { ++collisionWords[5]; collisionQpc[4]+=elapsed; }
    if (frame.site==108) { ++collisionWords[26]; collisionQpc[5]+=elapsed; }
    if (frame.site==109) collisionQpc[2]+=elapsed;
    if(!TimerSaturatingIncrement(siteCalls[frame.site]) && TimerMetricsActive()) siteQuality[frame.site]|=KNTWR_TIMER_QUALITY_OVERFLOW;
    if (TimerMetricsActive() && frame.recursive && frame.site<KNTWR_TIMED_SITES && !TimerSaturatingIncrement(siteRecursive[frame.site]))
        siteQuality[frame.site]|=KNTWR_TIMER_QUALITY_OVERFLOW;
    if (frame.site>=kBrainFirst && frame.site<kBrainFirst+KNTWR_BRAIN_SITES) {
        const U family=BrainOwner(frame.site);
        if (family<kBrainEntries) {
            volatile U* w=brainWords+KNTWR_BRAIN_HEADER_WORDS+2*(family*KNTWR_BRAIN_SITES+(frame.site-kBrainFirst));
            w[0]+=us; ++w[1];
        }
        if (frame.site<kBrainFirst+kBrainEntries) brainFamily=frame.family;
    }
    if (frame.site==6 && (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX))) kntwr_alloc_census::ReclaimTick(world.model);
    if (frame.site==34) EndWalkScope(us);
    if (frame.site==40) { plannerWalkWords[7]+=us; kntwr_prepass::WalkEnd(eax,elapsed,end.QuadPart); }
    if (frame.site==41) {
        kntwr_prepass::WalkGathered(frame.outputList,elapsed,end.QuadPart);
        ++plannerWalkWords[2]; plannerWalkWords[8]+=us;
        const U count=WordOrZero(frame.outputList+8);
        plannerWalkWords[5]+=count;
        if (count>plannerWalkWords[15]) plannerWalkWords[15]=count;
    }
    if (frame.site==42) {
        const U count=WordOrZero(V(0x15bbf54));
        plannerWalkWords[3]+=count;
        if (count>plannerWalkWords[4]) plannerWalkWords[4]=count;
    }
    if (frame.site==43) ++plannerWalkWords[6];
    if (frame.site==44 || frame.site==45) { ++plannerWalkWords[11]; plannerWalkWords[9]+=us; kntwr_prepass::WalkPolygon(frame.site==44 ? frame.outputList : 0,eax,elapsed); }
    if (frame.site+1==siteGateIndex && siteGateDepth && !--siteGateDepth) siteInProgress=0;
    return frame.returnAddress;
}
// ESP here is the callee's POST-cleanup ESP: stdcall/thiscall have already
// removed their arguments; cdecl arguments remain for the original caller.
// Reserve a return slot and aligned temporary FP save area; preserve GPRs
// (including EAX/EDX), EFLAGS and x87/SSE results before returning to the caller.
__declspec(naked) void SiteExit() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm push dword ptr [ebp+28]
    __asm call LeaveSite
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
// pushfd + pushad place the original return slot at ESP+36. Replacing that
// slot is equivalent to popping the caller's address and pushing SiteExit,
// without disturbing registers/flags or thiscall/stdcall/cdecl argument layout.
// pushad layout at ESP0: EDI ESI EBP ESP EBX EDX ECX(+24) EAX(+28); the return slot is at ESP0+36.
// Host key copies/comparisons may use SSE: preserve the complete x87/SSE state
// around EnterSite as well as GPRs/EFLAGS, including callers' FP control modes.
#define SITE_THUNK(index, offset) \
    __declspec(naked) void SiteCall##index() { \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm lea eax, [ebp+36] \
        __asm push dword ptr [ebp+24] \
        __asm push eax \
        __asm push index \
        __asm call EnterSite \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm jmp dword ptr [siteCallees + offset] \
    }
SITE_THUNK(0, 0)
SITE_THUNK(1, 4)
SITE_THUNK(2, 8)
SITE_THUNK(3, 12)
SITE_THUNK(4, 16)
SITE_THUNK(5, 20)
SITE_THUNK(6, 24)
SITE_THUNK(7, 28)
SITE_THUNK(8, 32)
SITE_THUNK(9, 36)
SITE_THUNK(10, 40)
SITE_THUNK(11, 44)
SITE_THUNK(12, 48)
SITE_THUNK(13, 52)
SITE_THUNK(14, 56)
SITE_THUNK(15, 60)
SITE_THUNK(16, 64)
SITE_THUNK(17, 68)
SITE_THUNK(18, 72)
SITE_THUNK(19, 76)
SITE_THUNK(20, 80)
SITE_THUNK(21, 84)
SITE_THUNK(22, 88)
SITE_THUNK(23, 92)
SITE_THUNK(24, 96)
SITE_THUNK(25, 100)
SITE_THUNK(26, 104)
SITE_THUNK(27, 108)
SITE_THUNK(28, 112)
SITE_THUNK(29, 116)
SITE_THUNK(30, 120)
SITE_THUNK(31, 124)
SITE_THUNK(32, 128)
SITE_THUNK(33, 132)
SITE_THUNK(34, 136)
SITE_THUNK(35, 140)
SITE_THUNK(36, 144)
SITE_THUNK(37, 148)
SITE_THUNK(38, 152)
SITE_THUNK(39, 156)
SITE_THUNK(40, 160)
SITE_THUNK(41, 164)
SITE_THUNK(42, 168)
SITE_THUNK(43, 172)
SITE_THUNK(44, 176)
SITE_THUNK(45, 180)
SITE_THUNK(46, 184)
SITE_THUNK(47, 188)
SITE_THUNK(48, 192)
SITE_THUNK(49, 196)
SITE_THUNK(50, 200)
SITE_THUNK(51, 204)
SITE_THUNK(52, 208)
SITE_THUNK(53, 212)
SITE_THUNK(54, 216)
SITE_THUNK(55, 220)
SITE_THUNK(56, 224)
SITE_THUNK(57, 228)
SITE_THUNK(58, 232)
SITE_THUNK(59, 236)
SITE_THUNK(60, 240)
SITE_THUNK(61, 244)
SITE_THUNK(62, 248)
SITE_THUNK(63, 252)
SITE_THUNK(64, 256)
SITE_THUNK(65, 260)
SITE_THUNK(66, 264)
SITE_THUNK(67, 268)
SITE_THUNK(68, 272)
SITE_THUNK(69, 276)
SITE_THUNK(70, 280)
SITE_THUNK(71, 284)
SITE_THUNK(72, 288)
SITE_THUNK(73, 292)
SITE_THUNK(74, 296)
SITE_THUNK(75, 300)
SITE_THUNK(76, 304)
SITE_THUNK(77, 308)
SITE_THUNK(78, 312)
SITE_THUNK(79, 316)
SITE_THUNK(80, 320)
SITE_THUNK(81, 324)
SITE_THUNK(82, 328)
SITE_THUNK(83, 332)
SITE_THUNK(84, 336)
SITE_THUNK(85, 340)
SITE_THUNK(86, 344)
SITE_THUNK(87, 348)
SITE_THUNK(88, 352)
SITE_THUNK(89, 356)
SITE_THUNK(90, 360)
SITE_THUNK(91, 364)
SITE_THUNK(92, 368)
SITE_THUNK(93, 372)
SITE_THUNK(94, 376)
SITE_THUNK(95, 380)
SITE_THUNK(96, 384)
SITE_THUNK(97, 388)
SITE_THUNK(98, 392)
SITE_THUNK(99, 396)
SITE_THUNK(100, 400)
SITE_THUNK(101, 404)
SITE_THUNK(102, 408)
SITE_THUNK(103, 412)
SITE_THUNK(104, 416)
SITE_THUNK(105, 420)
SITE_THUNK(106, 424)
SITE_THUNK(107, 428)
SITE_THUNK(108, 432)
SITE_THUNK(109, 436)
#undef SITE_THUNK

struct TimerThunkProbeRegisters {
    U edi, esi, ebp, esp, ebx, edx, ecx, eax, eflags;
};
TimerThunkProbeRegisters timerProbeTargetRegisters{}, timerProbeReturnedRegisters{};
alignas(16) unsigned char timerProbeInputFx[512]{}, timerProbeOutputFx[512]{},
    timerProbeTargetFx[512]{}, timerProbeReturnedFx[512]{}, timerProbeSavedFx[512]{};
U timerProbeSavedEsp=0, timerProbeCallEsp=0, timerProbeTargetEsp=0, timerProbeReturnedEsp=0;
bool AcquireTickOwnerTimerState(U tid,uint64_t& invocation,bool* rejectedObservation=nullptr);
volatile LONG timerProbeExerciseRejectedReentry=0;
volatile LONG timerProbeStopRejectedReentry=0;
U timerProbeRejectedReentryFailures=0;
bool timerProbeTreeEntered=false;
alignas(16) const U timerProbeInputXmm[8]={
    0x10213243u,0x54657687u,0x98A9BACBu,0xDCEDFE0Fu,
    0x89ABCDEFu,0x76543210u,0x0F1E2D3Cu,0x4B5A6978u};
alignas(16) const U timerProbeOutputXmm[8]={
    0xFFEEDDCCu,0xBBAA9988u,0x77665544u,0x33221100u,
    0x13579BDFu,0x2468ACE0u,0x55AA55AAu,0xAA55AA55u};

void PrepareTimerProbeFx(unsigned char* image, U control, U mxcsr, const U* xmm, bool pi) {
    alignas(16) unsigned char saved[512];
    __asm {
        fxsave [saved]
        fninit
        fldcw control
        ldmxcsr mxcsr
        mov eax,xmm
        movups xmm0,[eax]
        movups xmm1,[eax+16]
    }
    if(pi) { __asm fldpi }
    else { __asm fld1 }
    __asm {
        mov eax,image
        fxsave [eax]
        fxrstor [saved]
    }
}

bool SameTimerProbeFx(const unsigned char* a,const unsigned char* b) {
    // FIP/FDP depend on the save site. Compare control/status/tag, MXCSR,
    // the complete x87 register image and the first eight XMM registers.
    return !std::memcmp(a,b,8) && !std::memcmp(a+24,b+24,264);
}

void __cdecl TimerThunkProbeRejectedReentry() {
    timerProbeTreeEntered=timerTree.active && timerTree.count==2 && timerTree.depth==1 &&
        timerTree.current==1 && timerTree.nodes[1].parent==0 && timerTree.nodes[1].site==0 &&
        (timerTree.nodes[1].flags&KNTWR_TIMER_CALL_NODE_OPEN) && siteStack[0].treeNode==1;
    if(!Load(&timerProbeExerciseRejectedReentry)) return;
    const U depth=siteDepth;
    const uint64_t us=siteUs[0],calls=siteCalls[0],phase=phaseUs[0];
    const bool observation=kntwr_timer_stream::ObservationActive();
    uint64_t nestedInvocation=UINT64_MAX;
    if(AcquireTickOwnerTimerState(GetCurrentThreadId(),nestedInvocation)) timerProbeRejectedReentryFailures|=1u;
    if(nestedInvocation!=0) timerProbeRejectedReentryFailures|=2u;
    if(siteDepth!=depth || siteUs[0]!=us || siteCalls[0]!=calls || phaseUs[0]!=phase)
        timerProbeRejectedReentryFailures|=4u;
    if(!observation || !kntwr_timer_stream::ObservationActive()) timerProbeRejectedReentryFailures|=8u;

    // Reproduce the ownership-transition composition: the prior owner has
    // released tickOwner while this thread still owns a real open SiteCall0
    // frame and its outer UNJOINED observation. The nested acquisition must be
    // rejected without consuming/resetting either lifetime.
    const SiteTimerState savedSite=siteTimer;
    uint64_t savedPhaseUs[3],savedPhaseHits[3];
    U savedPhaseQuality[3];
    std::memcpy(savedPhaseUs,phaseUs,sizeof savedPhaseUs);
    std::memcpy(savedPhaseHits,phaseHits,sizeof savedPhaseHits);
    std::memcpy(savedPhaseQuality,phaseQuality,sizeof savedPhaseQuality);
    const U savedBrainFamily=brainFamily,savedBrainScopeTid=brainScopeTid;
    _InterlockedExchange(&tickOwner,0);
    nestedInvocation=UINT64_MAX;
    const bool nestedOwned=AcquireTickOwnerTimerState(GetCurrentThreadId(),nestedInvocation);
    if(nestedOwned) timerProbeRejectedReentryFailures|=16u;
    if(nestedInvocation!=0) timerProbeRejectedReentryFailures|=32u;
    if(std::memcmp(&siteTimer,&savedSite,sizeof siteTimer) ||
       std::memcmp(phaseUs,savedPhaseUs,sizeof savedPhaseUs) ||
       std::memcmp(phaseHits,savedPhaseHits,sizeof savedPhaseHits) ||
       std::memcmp(phaseQuality,savedPhaseQuality,sizeof savedPhaseQuality) ||
       brainFamily!=savedBrainFamily || brainScopeTid!=savedBrainScopeTid)
        timerProbeRejectedReentryFailures|=64u;
    if(!kntwr_timer_stream::ObservationActive()) timerProbeRejectedReentryFailures|=128u;
    // Restore only to keep this RED discriminator safe against the old defect;
    // the GREEN path is already byte-identical and needs no repair.
    siteTimer=savedSite;
    std::memcpy(phaseUs,savedPhaseUs,sizeof savedPhaseUs);
    std::memcpy(phaseHits,savedPhaseHits,sizeof savedPhaseHits);
    std::memcpy(phaseQuality,savedPhaseQuality,sizeof savedPhaseQuality);
    brainFamily=savedBrainFamily; brainScopeTid=savedBrainScopeTid;
    _InterlockedExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()));
    if(Load(&timerProbeStopRejectedReentry)) kntwr_timer_stream::Stop();
}

__declspec(naked) void TimerThunkProbeTarget() {
    __asm {
        mov [timerProbeTargetEsp],esp
        fxsave [timerProbeTargetFx]
        pushfd
        pushad
        cld
        mov esi,esp
        lea edi,timerProbeTargetRegisters
        mov ecx,9
        rep movsd
        add esp,36
        call TimerThunkProbeRejectedReentry
        fxrstor [timerProbeOutputFx]
        push 0446h
        popfd
        mov ebx,0BBBBBBB1h
        mov ebp,0DDDDDDD3h
        mov esi,0EEEEEEE4h
        mov edi,0FFFFFFF5h
        mov ecx,0AAAAAAA0h
        mov edx,0CCCCCCC2h
        mov eax,09999999Fh
        ret
    }
}

__declspec(naked) void InvokeTimerThunkProbe() {
    __asm {
        pushfd
        pushad
        mov [timerProbeSavedEsp],esp
        fxsave [timerProbeSavedFx]
        fxrstor [timerProbeInputFx]
        mov [timerProbeCallEsp],esp
        push 0C97h
        popfd
        mov ebx,044444444h
        mov ebp,055555555h
        mov esi,066666666h
        mov edi,077777777h
        mov ecx,022222222h
        mov edx,033333333h
        mov eax,011111111h
        call SiteCall0
        mov [timerProbeReturnedEsp],esp
        fxsave [timerProbeReturnedFx]
        pushfd
        pushad
        cld
        mov esi,esp
        lea edi,timerProbeReturnedRegisters
        mov ecx,9
        rep movsd
        mov esp,[timerProbeSavedEsp]
        fxrstor [timerProbeSavedFx]
        popad
        popfd
        ret
    }
}

U TimerSiteThunkProbe(bool activeTree) {
    const U savedCallee=siteCallees[0];
    siteCallees[0]=Address(TimerThunkProbeTarget);
    siteDepth=0;
    if(!activeTree) timerTree.active=false;
    siteUs[0]=0; siteTimer.self[0]=0; siteCalls[0]=0; siteBypass[0]=0; siteRecursive[0]=0;
    timerProbeTreeEntered=false;
    PrepareTimerProbeFx(timerProbeInputFx,0x007Fu,0x1F80u,timerProbeInputXmm,false);
    PrepareTimerProbeFx(timerProbeOutputFx,0x037Fu,0x3F80u,timerProbeOutputXmm,true);
    std::memset(&timerProbeTargetRegisters,0,sizeof timerProbeTargetRegisters);
    std::memset(&timerProbeReturnedRegisters,0,sizeof timerProbeReturnedRegisters);
    InvokeTimerThunkProbe();
    siteCallees[0]=savedCallee;
    const U flagsMask=0xCD5u;
    U failures=0;
    if(timerProbeTargetRegisters.eax!=0x11111111u || timerProbeTargetRegisters.ecx!=0x22222222u ||
       timerProbeTargetRegisters.edx!=0x33333333u || timerProbeTargetRegisters.ebx!=0x44444444u ||
       timerProbeTargetRegisters.ebp!=0x55555555u || timerProbeTargetRegisters.esi!=0x66666666u ||
       timerProbeTargetRegisters.edi!=0x77777777u || timerProbeTargetEsp!=timerProbeCallEsp-4 ||
       (timerProbeTargetRegisters.eflags&flagsMask)!=(0xC97u&flagsMask)) failures|=1;
    if(timerProbeReturnedRegisters.eax!=0x9999999Fu || timerProbeReturnedRegisters.ecx!=0xAAAAAAA0u ||
       timerProbeReturnedRegisters.edx!=0xCCCCCCC2u || timerProbeReturnedRegisters.ebx!=0xBBBBBBB1u ||
       timerProbeReturnedRegisters.ebp!=0xDDDDDDD3u || timerProbeReturnedRegisters.esi!=0xEEEEEEE4u ||
       timerProbeReturnedRegisters.edi!=0xFFFFFFF5u || timerProbeReturnedEsp!=timerProbeCallEsp ||
       (timerProbeReturnedRegisters.eflags&flagsMask)!=(0x446u&flagsMask)) failures|=2;
    if(!SameTimerProbeFx(timerProbeTargetFx,timerProbeInputFx)) failures|=4;
    if(!SameTimerProbeFx(timerProbeReturnedFx,timerProbeOutputFx)) failures|=8;
    if(siteDepth || siteCalls[0]!=1) failures|=16;
    if(activeTree && (!kntwr_timer_stream::ObservationActive() || !timerProbeTreeEntered ||
       !timerTree.active || timerTree.count!=2 || timerTree.depth || timerTree.current ||
       timerTree.nodes[1].parent!=0 || timerTree.nodes[1].site!=0 ||
       timerTree.nodes[1].hits!=1 || timerTree.nodes[1].flags)) failures|=32;
    return failures;
}
extern "C" U __stdcall kntwr_timer_site_thunk_probe_v9() {
    return TimerSiteThunkProbe(false);
}

// The brain clone replaces `mov ecx,edi; call [eax+disp]` by `mov ecx,edi; call SiteCall; nop`. The site's callee is one of these
// trampolines: it loads the entity's vtable from ECX and tail-jumps through the same slot, so the callee sees the original
// register/stack state (ECX = entity, stack arguments and return address untouched; EAX is a scratch the callee ignores).
__declspec(naked) void VirtualSlot1A8() {
    __asm mov eax, dword ptr [ecx]
    __asm jmp dword ptr [eax + 0x1A8]
}
__declspec(naked) void VirtualSlot108() {
    __asm mov eax, dword ptr [ecx]
    __asm jmp dword ptr [eax + 0x108]
}
LONGLONG qpcFreq;
uint64_t TimerRemainderMicros(uint64_t remainder,uint64_t frequency) {
    uint64_t quotient=0, carried=0;
    for(uint32_t bit=1u<<19;bit;bit>>=1) {
        quotient*=2;
        if(carried>=frequency-carried) { carried-=frequency-carried; ++quotient; }
        else carried+=carried;
        if(1000000u&bit) {
            if(carried>=frequency-remainder) { carried-=frequency-remainder; ++quotient; }
            else carried+=remainder;
        }
    }
    return quotient;
}
uint64_t TimerMicroFromFrequency(LONGLONG a,LONGLONG b,LONGLONG frequency,U& quality) {
    if(frequency<=0 || b<a) { quality|=KNTWR_TIMER_QUALITY_CLOCK_INVALID; return 0; }
    const uint64_t delta=static_cast<uint64_t>(b)-static_cast<uint64_t>(a);
    const uint64_t divisor=static_cast<uint64_t>(frequency);
    const uint64_t seconds=delta/divisor;
    if(seconds>UINT64_MAX/1000000u) { quality|=KNTWR_TIMER_QUALITY_OVERFLOW; return UINT64_MAX; }
    const uint64_t whole=seconds*1000000u;
    const uint64_t fractional=TimerRemainderMicros(delta%divisor,divisor);
    if(UINT64_MAX-whole<fractional) { quality|=KNTWR_TIMER_QUALITY_OVERFLOW; return UINT64_MAX; }
    return whole+fractional;
}
uint64_t TimerMicro(LONGLONG a,LONGLONG b,U& quality) {
    if(qpcFreq<=0) {
        LARGE_INTEGER f{};
        if(!QueryPerformanceFrequency(&f) || f.QuadPart<=0) {
            quality|=KNTWR_TIMER_QUALITY_CLOCK_INVALID;
            return 0;
        }
        qpcFreq=f.QuadPart;
    }
    return TimerMicroFromFrequency(a,b,qpcFreq,quality);
}
void FinishTimerCallTree(kntwr_timer_snapshot_v9& snapshot,LONGLONG start,LONGLONG end,bool completed,bool worker) {
    if(!timerTree.active) return;
    if(worker) SetTimerCallRoot(start,end,completed);
    else if(!timerTree.rootMeasured) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_OPEN;
    if(!worker) {
        if(snapshot.tick_body_quality&KNTWR_TIMER_QUALITY_CLOCK_INVALID) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_CLOCK_INVALID;
        if(snapshot.tick_body_quality&KNTWR_TIMER_QUALITY_OVERFLOW) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_SATURATED;
    }
    if(!completed || timerTree.depth) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_OPEN;
    // Ensure the same QPC frequency as the legacy timers, including root-only observations.
    U frequencyQuality=0;
    TimerMicro(0,0,frequencyQuality);
    for(U i=0;i<timerTree.count;++i) {
        auto& node=timerTree.nodes[i];
        U quality=frequencyQuality;
        const uint64_t ticks=timerTree.ticks[i];
        const uint64_t us=ticks<=LLONG_MAX
            ? TimerMicroFromFrequency(0,static_cast<LONGLONG>(ticks),qpcFreq,quality)
            : TimerMicroFromFrequency(LLONG_MIN,static_cast<LONGLONG>(ticks-(uint64_t(1)<<63)),qpcFreq,quality);
        if(quality&KNTWR_TIMER_QUALITY_CLOCK_INVALID) node.flags|=KNTWR_TIMER_CALL_NODE_CLOCK_INVALID;
        if((quality&KNTWR_TIMER_QUALITY_OVERFLOW) || us>UINT32_MAX) node.flags|=KNTWR_TIMER_CALL_NODE_SATURATED;
        node.inclusive_wall_us=TimerNarrow(us);
    }
    snapshot.call_nodes=timerTree.nodes;
    snapshot.call_node_count=timerTree.count;
}
void SetTimerBodyMeasurement(LONGLONG start,LONGLONG end,bool completed) {
    timerBodyQuality=0;
    timerBodyUs64=completed ? TimerMicro(start,end,timerBodyQuality) : 0;
    timerBodyMeasurementValid=completed;
    SetTimerCallRoot(start,end,completed);
}
U Micro(LONGLONG a, LONGLONG b) {
    U quality=0;
    return TimerNarrow(TimerMicro(a,b,quality));
}
// AI planner attribution: site 34 (0x7D99F0) runs cheap passes over every planner object then ONE round-robin heavy
// think ([this+0xB8] % [this+0x9C] after the increment). Attribute the site's duration to that object's vtable.
// Words: 4 per row {vtable, sum us, calls, max us}, 16 rows; row 0 unused when no planner was seen.
constexpr U kPlannerSite=34;
volatile U plannerWords[64];
void AttributePlanner() {
    if (!siteCalls[kPlannerSite]) return;
    const U self=siteThis[kPlannerSite];
    U count=0, list=0, counter=0, object=0, vtable=0;
    if (!Word(self+0x9c,count) || !count || !Word(self+0xa0,list) || !Word(self+0xb8,counter) ||
        !Word(list+4*(counter%count),object) || !object || !Word(object,vtable)) return;
    const U us=siteLastUs[kPlannerSite];
    for (U row=0; row<16; ++row) {
        volatile U* w=plannerWords+4*row;
        if (w[0]==vtable || !w[0]) {
            w[0]=vtable; w[1]+=us; ++w[2]; if (us>w[3]) w[3]=us;
            return;
        }
    }
}
void TraceTick(kntwr_trace_entry& e, U tick, U tid, U duration, U interval, bool routed, LONGLONG start) {
    e.tick=tick; e.duration_us=duration; e.interval_us=interval;
    e.manager_us=routed ? TimerNarrow(phaseUs[0]) : 0u;
    e.ballistics_us=routed ? TimerNarrow(phaseUs[1]) : 0u;
    e.path_us=routed ? TimerNarrow(phaseUs[2]) : 0u; e.thread_id=tid; e.flags=routed ? 3u : 0u;
    e.qpc_start_lo=static_cast<U>(start); e.qpc_start_hi=static_cast<U>(static_cast<uint64_t>(start)>>32);
    e.qpc_end_lo=e.qpc_end_hi=0;
    for (U i=0;i<KNTWR_TRACE_SITES;++i) {
        e.site_us[i]=routed ? TimerNarrow(siteUs[i]) : 0;
        e.site_calls[i]=routed ? TimerNarrow(siteCalls[i]) : 0;
        if (e.site_calls[i]) e.flags|=4u;
    }
    if (routed && (config.enabled_mask & KNTWR_BRAIN)) {
        ++brainWords[0]; brainWords[1]+=duration; ++brainStateWords[0];
    }
    if (routed && collisionCensusEnabled && (config.enabled_mask & KNTWR_PROFILE) && !(config.enabled_mask & KNTWR_COLLIDE)) ++collisionWords[0];
    if (routed && !(config.enabled_mask & KNTWR_AI_ASYNC)) AttributePlanner(); // with the async think, site 34 no longer contains it
    if (routed && (config.va_watch_flags & KNTWR_ARMY_STORM_CENSUS)) { // slots 110/111 are not timed sites: four census words
        U census[4];
        bool stormTick=false;
        kntwr_army_storm::TickEnd(e.tick,TimerNarrow(siteUs[18]),TimerNarrow(siteUs[34]),census,&stormTick);
        e.site_us[110]=census[0]; e.site_calls[110]=census[1]; e.site_us[111]=census[2]; e.site_calls[111]=census[3];
        kntwr_form_residual::TickEnd(e.tick,TimerNarrow(siteUs[18]),stormTick,static_cast<unsigned long long>(start),duration); // same classification: the residual row's top ticks are the census's; start = this invocation's QPC identity
    }
    if (routed && ((config.va_watch_flags & (KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) ||
                  (config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS)))
        kntwr_army_solver::TickEnd(e.tick); // same tick id for legacy and rank accounting
    if (routed) kntwr_army_solver_workers::TickEnd(); // non-routed contention paths may run while the tick owner still has a live batch
}
void PublishTrace(kntwr_tick_log_entry_v9& row, LONGLONG end,const kntwr_tick_clock* clock) {
    auto& trace=kntwr_trace.trace;
    row.tick.qpc_end_lo=static_cast<U>(end); row.tick.qpc_end_hi=static_cast<U>(static_cast<uint64_t>(end)>>32);
    trace.qpc_freq_lo=static_cast<U>(qpcFreq);
    trace.qpc_freq_hi=static_cast<U>(static_cast<uint64_t>(qpcFreq)>>32);
    // Publish all sidecars before advancing the shared head.
    if(clock) kntwr_trace.clocks[trace.head]=*clock;
    if (config.scheduling_flags&KNTWR_SOLDIER_WORK_TRACE) kntwr_trace.work[trace.head]=row.work;
    trace.ring[trace.head]=row.tick;
    trace.head=(trace.head+1)%KNTWR_TRACE_ENTRIES;
    ++trace.written;
}
extern "C" __declspec(noinline) void __cdecl kntwr_publish_timers_impl(uint64_t invocation,U tid,LONGLONG start,LONGLONG end,U bodyUs,bool bodyCompleted,bool incomplete,bool unassignedBypass) {
    (void)bodyUs;
    const bool unjoined=invocation==0;
    const bool worker=timerWorkerObservation;
    kntwr_timer_snapshot_v9 s{};
    s.invocation_id=invocation; s.thread_id=tid;
    s.scope_start_qpc=static_cast<uint64_t>(start); s.scope_end_qpc=static_cast<uint64_t>(end);
    s.frame_flags=(incomplete ? KNTWR_TIMER_FRAME_INCOMPLETE : 0u) |
                  (unjoined ? KNTWR_TIMER_FRAME_UNJOINED : 0u);
    s.unassigned_bypass_total=unassignedBypass ? 1u : 0u;
    if(!unjoined || worker) {
        for(U i=0;i<KNTWR_TIMED_SITES;++i) {
            s.site_hits[i]=siteCalls[i]; s.site_us[i]=siteUs[i]; s.site_bypass[i]=siteBypass[i]; s.site_recursive[i]=siteRecursive[i];
            s.site_quality[i]=siteQuality[i];
            s.site_route[i]=siteObservedRoute[i];
        }
        if(!bodyCompleted) {
            for(U i=0;i<siteDepth;++i) if(siteStack[i].site<KNTWR_TIMED_SITES) ++s.site_lost[siteStack[i].site];
        }
        if(!worker) for(U i=0;i<3;++i) {
            s.phase_hits[i]=phaseHits[i]; s.phase_us[i]=phaseUs[i]; s.phase_quality[i]=phaseQuality[i];
        }
    }
    if(!worker) {
        if(bodyCompleted) {
            U quality=0;
            const uint64_t measured=timerBodyMeasurementValid ? timerBodyUs64 : TimerMicro(start,end,quality);
            s.tick_body_completed=1;
            s.tick_body_us=measured;
            s.tick_body_quality=timerBodyMeasurementValid ? timerBodyQuality : quality;
        } else {
            s.tick_body_lost=1;
            s.tick_body_quality=KNTWR_TIMER_QUALITY_PARTIAL;
        }
        timerBodyMeasurementValid=false;
    }
    s.executing_worker=worker ? 1u : 0u;
    if(!unjoined || worker) FinishTimerCallTree(s,start,end,bodyCompleted,worker);
    kntwr_timer_stream::PublishOwner(s);
    timerTree.active=false;
}
__declspec(naked) void __cdecl PublishTimers(uint64_t,U,LONGLONG,LONGLONG,U,bool,bool,bool) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        push dword ptr [ebp + 48]
        push dword ptr [ebp + 44]
        push dword ptr [ebp + 40]
        push dword ptr [ebp + 36]
        push dword ptr [ebp + 32]
        push dword ptr [ebp + 28]
        push dword ptr [ebp + 24]
        push dword ptr [ebp + 20]
        push dword ptr [ebp + 16]
        push dword ptr [ebp + 12]
        push dword ptr [ebp + 8]
        call kntwr_publish_timers_impl
        add esp, 44
        fxrstor [esp]
        mov esp, ebp
        pop ebp
        ret
    }
}
void ResetTimerThreadObservation() {
    siteDepth=0;
    timerTree.active=false;
    timerBodyMeasurementValid=false;
    std::memset(siteUs,0,sizeof siteUs);
    std::memset(siteCalls,0,sizeof siteCalls);
    std::memset(siteBypass,0,sizeof siteBypass);
    std::memset(siteRecursive,0,sizeof siteRecursive);
    std::memset(siteQuality,0,sizeof siteQuality);
    std::memset(siteObservedRoute,0,sizeof siteObservedRoute);
}
bool AcquireTickOwnerTimerState(U tid,uint64_t& invocation,bool* rejectedObservation) {
    invocation=0;
    if(rejectedObservation) *rejectedObservation=false;
    if(_InterlockedCompareExchange(&tickOwner,static_cast<LONG>(tid),0)!=0) {
        // The outer gate is opaque at this point: preserve its open TLS frames
        // and account the known forwarded tick without inventing descendants.
        if(rejectedObservation && kntwr_timer_stream::Armed() &&
           !kntwr_timer_stream::ObservationActive()) {
            *rejectedObservation=kntwr_timer_stream::BeginUnjoinedObservation();
            if(!*rejectedObservation) {
                kntwr_timer_stream::ReportLostObservation();
                return false;
            }
        }
        kntwr_timer_stream::NoteUnassignedBypass();
        return false;
    }
    if(kntwr_timer_stream::ObservationActive()) {
        // This thread is still inside an earlier rejected/worker observation.
        // Even if the process-wide owner became free meanwhile, admitting a
        // nested owner would reset/consume the outer TLS return stack and
        // observation. Release native ownership and keep the nested work as a
        // bypass in the outer lifetime instead.
        _InterlockedExchange(&tickOwner,0);
        kntwr_timer_stream::NoteUnassignedBypass();
        return false;
    }
    // Phase totals predate ABI9 and feed the ordinary tick trace.  Reset them
    // for every owned tick. siteUs/siteCalls/siteDepth are the same pre-ABI9
    // accumulators consumed by TraceTick, so they must also reset on opt-out.
    phaseUs[0]=phaseUs[1]=phaseUs[2]=0;
    siteDepth=0; timerTree.active=false; timerBodyMeasurementValid=false; brainFamily=kNoFamily; brainScopeTid=0;
    std::memset(siteUs,0,sizeof siteUs);
    std::memset(siteCalls,0,sizeof siteCalls);
    if(!kntwr_timer_stream::Armed()) return true;
    invocation=kntwr_timer_stream::BeginInvocation();
    if(invocation) {
        phaseHits[0]=phaseHits[1]=phaseHits[2]=0;
        phaseQuality[0]=phaseQuality[1]=phaseQuality[2]=0;
    }
    if(invocation) {
        BeginTimerCallTree();
        std::memset(siteBypass,0,sizeof siteBypass);
        std::memset(siteRecursive,0,sizeof siteRecursive);
        std::memset(siteQuality,0,sizeof siteQuality);
        std::memset(siteObservedRoute,0,sizeof siteObservedRoute);
    }
    return true;
}
uint64_t BeginWorkerTimerObservation() {
    if(!kntwr_timer_stream::BeginUnjoinedObservation()) return 0;
    ResetTimerThreadObservation();
    timerWorkerObservation=true;
    BeginTimerCallTree();
    return 1;
}
void EndWorkerTimerObservation(uint64_t token,LONGLONG start,LONGLONG end,bool completed=true,bool clockValid=true) {
    if(!token) return;
    U quality=clockValid ? 0u : KNTWR_TIMER_QUALITY_CLOCK_INVALID;
    TimerMicro(start,end,quality);
    if(quality) {
        if(timerTree.active) {
            if(quality&KNTWR_TIMER_QUALITY_CLOCK_INVALID) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_CLOCK_INVALID;
            if(quality&KNTWR_TIMER_QUALITY_OVERFLOW) timerTree.nodes[0].flags|=KNTWR_TIMER_CALL_NODE_SATURATED;
        }
        for(U site=0;site<KNTWR_TIMED_SITES;++site)
            if(siteCalls[site] || siteBypass[site] || siteRecursive[site]) siteQuality[site]|=quality;
    }
    kntwr_publish_timers_impl(0,GetCurrentThreadId(),start,end,0,completed,!completed,false);
    timerWorkerObservation=false;
}
uint64_t TimerProbeU64(const unsigned char* p) {
    uint64_t value=0;
    std::memcpy(&value,p,sizeof value);
    return value;
}
bool TimerProbeHasInvocation(uint64_t invocation) {
    for(U lane=1;lane<KNTWR_TIMER_LANES;++lane) {
        const unsigned char* base=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published=TimerProbeU64(base+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const unsigned char* frame=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            kntwr_timer_frame_view_v9 view{};
            if(kntwr_timer_validate_frame_v9(frame,KNTWR_TIMER_FRAME_MAX_BYTES,&view)==KNTWR_TIMER_OK &&
               view.frame_type==KNTWR_TIMER_FRAME_DATA && view.invocation_id==invocation) return true;
        }
    }
    return false;
}
const unsigned char* TimerProbeFindInvocation(uint64_t invocation,kntwr_timer_frame_view_v9& out);
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_stop_publish_probe_v9() {
    U failures=0;
    kntwr_timer_stream::Stop();
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=1;
    const uint64_t stoppedInvocation=kntwr_timer_stream::BeginInvocation();
    if(!stoppedInvocation) failures|=2;
    kntwr_timer_stream::Stop();
    kntwr_publish_timers_impl(stoppedInvocation,GetCurrentThreadId(),100,200,10,true,false,false);
    if(stoppedInvocation && !TimerProbeHasInvocation(stoppedInvocation)) failures|=4;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=8;
    const uint64_t restartedInvocation=kntwr_timer_stream::BeginInvocation();
    if(!restartedInvocation) failures|=16;
    kntwr_publish_timers_impl(restartedInvocation,GetCurrentThreadId(),300,400,10,true,false,false);
    if(restartedInvocation && !TimerProbeHasInvocation(restartedInvocation)) failures|=32;
    kntwr_timer_stream::Stop();
    return failures;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_arithmetic_probe_v9() {
    U failures=0,quality=0;
    if(TimerMicroFromFrequency(0,10000000,10000000,quality)!=1000000 || quality) failures|=1;
    quality=0;
    if(TimerMicroFromFrequency(0,1,3,quality)!=333333 || quality) failures|=2;
    quality=0;
    if(TimerMicroFromFrequency(2,1,1,quality)!=0 || !(quality&KNTWR_TIMER_QUALITY_CLOCK_INVALID)) failures|=4;
    quality=0;
    if(TimerMicroFromFrequency(0,1,0,quality)!=0 || !(quality&KNTWR_TIMER_QUALITY_CLOCK_INVALID)) failures|=8;
    quality=0;
    if(TimerMicroFromFrequency(LLONG_MIN,LLONG_MAX,1,quality)!=UINT64_MAX ||
       !(quality&KNTWR_TIMER_QUALITY_OVERFLOW)) failures|=16;
    const uint64_t savedUs=siteUs[0],savedCalls=siteCalls[0];
    siteUs[0]=UINT64_MAX-1;
    if(TimerSaturatingAdd(siteUs[0],2) || siteUs[0]!=UINT64_MAX) failures|=32;
    siteCalls[0]=UINT64_MAX;
    if(TimerSaturatingIncrement(siteCalls[0]) || siteCalls[0]!=UINT64_MAX) failures|=64;
    siteUs[0]=savedUs; siteCalls[0]=savedCalls;
    kntwr_timer_snapshot_v9 snapshot{};
    snapshot.producer_epoch=1; snapshot.qpc_frequency=1; snapshot.thread_id=1; snapshot.thread_instance=1;
    snapshot.invocation_id=1; snapshot.scope_start_qpc=1; snapshot.scope_end_qpc=2;
    snapshot.enabled_mask=KNTWR_PROFILE; snapshot.scheduling_flags=KNTWR_TIMER_STREAM;
    snapshot.route_state_valid=1; snapshot.site_route[0]=1; snapshot.tick_body_route=1;
    snapshot.site_quality[0]=KNTWR_TIMER_QUALITY_OVERFLOW|KNTWR_TIMER_QUALITY_CLOCK_INVALID;
    unsigned char frame[KNTWR_TIMER_FRAME_MAX_BYTES]{};
    const size_t length=kntwr_timer_encode_data_v9(&snapshot,frame,sizeof frame);
    U encodedQuality=0;
    if(length>=KNTWR_TIMER_FRAME_HEADER_BYTES+16) std::memcpy(&encodedQuality,frame+KNTWR_TIMER_FRAME_HEADER_BYTES+12,sizeof encodedQuality);
    if(!length || (encodedQuality&snapshot.site_quality[0])!=snapshot.site_quality[0]) failures|=128;

    kntwr_timer_stream::Stop();
    U routes[110]{},phases[3]={20,22,21};
    for(U i=0;i<110;++i) routes[i]=1;
    kntwr_timer_stream::ConfigureRoutes(routes,phases,1);
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=256;
    ResetTimerThreadObservation();
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    const LONGLONG savedFrequency=qpcFreq;
    qpcFreq=1;
    SetTimerBodyMeasurement(0,LLONG_MAX,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),0,LLONG_MAX,0,true,false,false);
    qpcFreq=savedFrequency;
    kntwr_timer_frame_view_v9 bodyView{};
    const unsigned char* bodyFrame=TimerProbeFindInvocation(invocation,bodyView);
    if(!bodyFrame) failures|=512;
    else {
        const unsigned char* body=bodyFrame+KNTWR_TIMER_FRAME_HEADER_BYTES+113*KNTWR_TIMER_RECORD_BYTES;
        uint64_t bodyUs=0; U bodyQuality=0;
        std::memcpy(&bodyUs,body+32,sizeof bodyUs);
        std::memcpy(&bodyQuality,body+12,sizeof bodyQuality);
        if(bodyUs!=UINT64_MAX || !(bodyQuality&KNTWR_TIMER_QUALITY_OVERFLOW)) failures|=1024;
    }
    kntwr_timer_stream::Stop();
    return failures;
}
U TimerProbeU32(const unsigned char* p) {
    U value=0;
    std::memcpy(&value,p,sizeof value);
    return value;
}
const unsigned char* TimerProbeFindInvocation(uint64_t invocation,kntwr_timer_frame_view_v9& out) {
    for(U lane=1;lane<KNTWR_TIMER_LANES;++lane) {
        const unsigned char* base=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published=TimerProbeU64(base+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const unsigned char* frame=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            if(kntwr_timer_validate_frame_v9(frame,KNTWR_TIMER_FRAME_MAX_BYTES,&out)==KNTWR_TIMER_OK &&
               out.frame_type==KNTWR_TIMER_FRAME_DATA && out.invocation_id==invocation) return frame;
        }
    }
    return nullptr;
}
const unsigned char* TimerProbeFindWorker(U tid,kntwr_timer_frame_view_v9& out);
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_reentry_probe_v9() {
    U failures=0;
    kntwr_timer_stream::Stop();
    U routes[110]{},phases[3]={20,22,21};
    for(U i=0;i<110;++i) routes[i]=1;
    kntwr_timer_stream::ConfigureRoutes(routes,phases,1);
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=1u;
    ResetTimerThreadObservation();
    if(!kntwr_timer_stream::BeginUnjoinedObservation()) failures|=2u;
    kntwr_timer_stream::NoteUnassignedBypass();
    LARGE_INTEGER begin{},end{};
    QueryPerformanceCounter(&begin);
    timerProbeRejectedReentryFailures=0;
    _InterlockedExchange(&timerProbeExerciseRejectedReentry,1);
    _InterlockedExchange(&timerProbeStopRejectedReentry,1);
    _InterlockedExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()));
    const U thunkFailures=kntwr_timer_site_thunk_probe_v9();
    _InterlockedExchange(&tickOwner,0);
    _InterlockedExchange(&timerProbeStopRejectedReentry,0);
    _InterlockedExchange(&timerProbeExerciseRejectedReentry,0);
    QueryPerformanceCounter(&end);
    if(thunkFailures) failures|=4u;
    if(timerProbeRejectedReentryFailures) failures|=8u;
    if(!kntwr_timer_stream::ObservationActive() || siteDepth || siteCalls[0]!=1) failures|=16u;
    kntwr_publish_timers_impl(0,GetCurrentThreadId(),begin.QuadPart,end.QuadPart,0,true,false,false);
    kntwr_timer_frame_view_v9 view{};
    const unsigned char* frame=TimerProbeFindWorker(GetCurrentThreadId(),view);
    if(!frame) failures|=32u;
    else {
        const unsigned char* row=frame+KNTWR_TIMER_FRAME_HEADER_BYTES;
        uint64_t stopEpoch=0;
        const unsigned char* control=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES;
        const uint64_t published=TimerProbeU64(control+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const unsigned char* status=control+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            kntwr_timer_frame_view_v9 statusView{};
            if(kntwr_timer_validate_frame_v9(status,KNTWR_TIMER_FRAME_MAX_BYTES,&statusView)==KNTWR_TIMER_OK &&
               statusView.frame_type==KNTWR_TIMER_FRAME_STATUS)
                stopEpoch=statusView.producer_epoch;
        }
        if(view.invocation_id!=0 || !(view.frame_flags&KNTWR_TIMER_FRAME_UNJOINED)) failures|=0x10000u;
        if(TimerProbeU64(frame+112)!=3) failures|=0x20000u;
        if(TimerProbeU64(row+24)!=0) failures|=0x40000u; // opaque UNJOINED rows do not invent descendant hits
        if(stopEpoch!=view.producer_epoch+1) failures|=0x80000u;
    }
    kntwr_timer_stream::Stop();

    // Repeat the ownership-transition rejection without an open site and stop
    // the stream after nested completion but before the outer observation
    // returns. The retained DATA must keep its entry epoch and precede the
    // disarmed Stop STATUS.
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=512u;
    ResetTimerThreadObservation();
    if(!kntwr_timer_stream::BeginUnjoinedObservation()) failures|=1024u;
    kntwr_timer_stream::NoteUnassignedBypass();
    uint64_t nestedInvocation=UINT64_MAX;
    const bool nestedOwned=AcquireTickOwnerTimerState(GetCurrentThreadId(),nestedInvocation);
    if(nestedOwned || nestedInvocation!=0) failures|=2048u;
    _InterlockedExchange(&tickOwner,0); // RED-path cleanup; GREEN already released it.
    if(!kntwr_timer_stream::ObservationActive()) failures|=4096u;
    kntwr_timer_stream::Stop();
    if(!kntwr_timer_stream::ObservationActive()) failures|=8192u;
    kntwr_publish_timers_impl(0,GetCurrentThreadId(),100,200,0,true,false,false);
    uint64_t nestedEpoch=0,stopEpoch=0,nestedBypass=0;
    for(U lane=0;lane<KNTWR_TIMER_LANES;++lane) {
        const unsigned char* base=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published=TimerProbeU64(base+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const unsigned char* frame=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            kntwr_timer_frame_view_v9 nestedView{};
            if(kntwr_timer_validate_frame_v9(frame,KNTWR_TIMER_FRAME_MAX_BYTES,&nestedView)!=KNTWR_TIMER_OK) continue;
            if(lane==0 && nestedView.frame_type==KNTWR_TIMER_FRAME_STATUS)
                stopEpoch=nestedView.producer_epoch;
            if(lane && nestedView.frame_type==KNTWR_TIMER_FRAME_DATA && nestedView.thread_id==GetCurrentThreadId() &&
               nestedView.invocation_id==0 && (nestedView.frame_flags&KNTWR_TIMER_FRAME_UNJOINED)) {
                nestedEpoch=nestedView.producer_epoch;
                nestedBypass=TimerProbeU64(frame+112);
            }
        }
    }
    if(!nestedEpoch || stopEpoch!=nestedEpoch+1 || nestedBypass!=2 || kntwr_timer_stream::ObservationActive())
        failures|=16384u;

    ResetTimerThreadObservation();
    siteDepth=7; siteCalls[0]=11; siteUs[0]=13; phaseUs[0]=17;
    siteBypass[0]=19; siteRecursive[0]=23;
    siteQuality[0]=KNTWR_TIMER_QUALITY_PARTIAL; siteObservedRoute[0]=29;
    uint64_t disabledInvocation=UINT64_MAX;
    if(!AcquireTickOwnerTimerState(GetCurrentThreadId(),disabledInvocation)) failures|=128u;
    // Existing per-tick trace accumulators reset even when ABI9 is opted out;
    // only new ABI9 bypass/quality/route bookkeeping remains untouched.
    if(disabledInvocation!=0 || siteDepth || siteCalls[0] || siteUs[0] || phaseUs[0]!=0 ||
       siteBypass[0]!=19 || siteRecursive[0]!=23 || siteQuality[0]!=KNTWR_TIMER_QUALITY_PARTIAL ||
       siteObservedRoute[0]!=29)
        failures|=256u;
    _InterlockedExchange(&tickOwner,0);
    ResetTimerThreadObservation();
    return failures;
}
const unsigned char* TimerProbeFindWorker(U tid,kntwr_timer_frame_view_v9& out) {
    const unsigned char* found=nullptr;
    uint64_t bestEpoch=0,bestSequence=0;
    for(U lane=1;lane<KNTWR_TIMER_LANES;++lane) {
        const unsigned char* base=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published=TimerProbeU64(base+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const unsigned char* frame=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            kntwr_timer_frame_view_v9 candidate{};
            if(kntwr_timer_validate_frame_v9(frame,KNTWR_TIMER_FRAME_MAX_BYTES,&candidate)==KNTWR_TIMER_OK &&
               candidate.frame_type==KNTWR_TIMER_FRAME_DATA && candidate.thread_id==tid && candidate.invocation_id==0 &&
               (candidate.frame_flags&KNTWR_TIMER_FRAME_UNJOINED)!=0 &&
               (!found || candidate.producer_epoch>bestEpoch ||
                (candidate.producer_epoch==bestEpoch && candidate.sequence>bestSequence))) {
                found=frame;
                out=candidate;
                bestEpoch=candidate.producer_epoch;
                bestSequence=candidate.sequence;
            }
        }
    }
    return found;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_route_observation_probe_v9() {
    U failures=0;
    kntwr_timer_stream::Stop();
    U routes[110]{},phases[3]={20,22,21};
    for(U i=0;i<110;++i) routes[i]=1;
    kntwr_timer_stream::ConfigureRoutes(routes,phases,1);
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=1;
    ResetTimerThreadObservation();
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    if(!invocation) failures|=2;
    const U savedEpochMask=epochMask;
    HANDLE savedAiThread=aiThread;
    const LONG savedTickOwner=Load(&tickOwner);
    epochMask=KNTWR_AI_ASYNC|KNTWR_AI_CTRL;
    aiThread=nullptr;
    _InterlockedExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()));
    AiControllerGate(0);
    AiPlannerGate(0,0);
    _InterlockedExchange(&tickOwner,savedTickOwner);
    aiThread=savedAiThread;
    epochMask=savedEpochMask;
    siteCalls[5]=2; siteUs[5]=9;
    ObserveTimerRoute(5,5u);
    ObserveTimerRoute(5,1u);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,10,true,false,false);
    kntwr_timer_frame_view_v9 view{};
    const unsigned char* frame=TimerProbeFindInvocation(invocation,view);
    if(!frame) failures|=4;
    else {
        const unsigned char* row=frame+KNTWR_TIMER_FRAME_HEADER_BYTES+5*KNTWR_TIMER_RECORD_BYTES;
        const U quality=TimerProbeU32(row+12),route=TimerProbeU32(row+20);
        if(route!=UINT32_MAX || (quality&(KNTWR_TIMER_QUALITY_PARTIAL|KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN))!=
           (KNTWR_TIMER_QUALITY_PARTIAL|KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN)) failures|=8;
        const unsigned char* controller=frame+KNTWR_TIMER_FRAME_HEADER_BYTES+33*KNTWR_TIMER_RECORD_BYTES;
        const unsigned char* planner=frame+KNTWR_TIMER_FRAME_HEADER_BYTES+34*KNTWR_TIMER_RECORD_BYTES;
        if(TimerProbeU32(controller+20)!=(1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED)) failures|=16;
        if(TimerProbeU32(planner+20)!=(12u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED)) failures|=32;
    }
    kntwr_timer_stream::Stop();
    return failures;
}
struct TimerWorkerProbeContext { uint64_t invocation; U tid; HANDLE begun; HANDLE release; };
DWORD WINAPI TimerWorkerProbeThread(void* raw) {
    auto* context=static_cast<TimerWorkerProbeContext*>(raw);
    LARGE_INTEGER begin{},end{};
    context->tid=GetCurrentThreadId();
    context->invocation=BeginWorkerTimerObservation();
    QueryPerformanceCounter(&begin);
    U slot[2]={0x12345678u,0};
    EnterSite(0,slot,0);
    LeaveSite(0);
    if(context->begun) SetEvent(context->begun);
    if(context->release) WaitForSingleObject(context->release,5000);
    QueryPerformanceCounter(&end);
    EndWorkerTimerObservation(context->invocation,begin.QuadPart,end.QuadPart);
    kntwr_timer_stream::RetireThread();
    return 0;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_worker_publish_probe_v9() {
    U failures=0;
    U routes[110]{},phases[3]={20,22,21};
    for(U i=0;i<110;++i) routes[i]=1;
    kntwr_timer_stream::ConfigureRoutes(routes,phases,1);
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE|KNTWR_AI_ASYNC;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=1;
    TimerWorkerProbeContext worker{};
    worker.begun=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    worker.release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(!worker.begun || !worker.release) failures|=2;
    HANDLE thread=CreateThread(nullptr,0,&TimerWorkerProbeThread,&worker,0,nullptr);
    if(!thread || WaitForSingleObject(worker.begun,5000)!=WAIT_OBJECT_0) failures|=2;
    kntwr_timer_stream::Stop();
    if(worker.release) SetEvent(worker.release);
    if(thread && WaitForSingleObject(thread,5000)!=WAIT_OBJECT_0) failures|=2;
    if(thread) CloseHandle(thread);
    if(worker.begun) CloseHandle(worker.begun);
    if(worker.release) CloseHandle(worker.release);
    if(!worker.invocation) failures|=4;
    kntwr_timer_frame_view_v9 workerView{};
    const unsigned char* workerFrame=TimerProbeFindWorker(worker.tid,workerView);
    if(!workerFrame || workerView.thread_id!=worker.tid || !workerView.thread_instance ||
       workerView.invocation_id!=0 || !(workerView.frame_flags&KNTWR_TIMER_FRAME_UNJOINED)) failures|=8;
    if(workerFrame) {
        const unsigned char* row=workerFrame+KNTWR_TIMER_FRAME_HEADER_BYTES;
        const U route=TimerProbeU32(row+20);
        if(TimerProbeU64(row+24)!=1 || route!=(0x100u|1u)) failures|=16;
        for(U index=110;index<KNTWR_TIMER_RECORD_COUNT;++index) {
            const unsigned char* ownerOnly=workerFrame+KNTWR_TIMER_FRAME_HEADER_BYTES+index*KNTWR_TIMER_RECORD_BYTES;
            if(TimerProbeU32(ownerOnly+4) || TimerProbeU32(ownerOnly+8) ||
               TimerProbeU64(ownerOnly+24) || TimerProbeU64(ownerOnly+32)) failures|=128;
        }
    }
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=32;
    ResetTimerThreadObservation();
    const uint64_t ownerInvocation=kntwr_timer_stream::BeginInvocation();
    siteCalls[40]=1; siteUs[40]=3;
    kntwr_publish_timers_impl(ownerInvocation,GetCurrentThreadId(),100,200,1,true,false,false);
    kntwr_timer_frame_view_v9 ownerView{};
    const unsigned char* ownerFrame=TimerProbeFindInvocation(ownerInvocation,ownerView);
    if(!ownerFrame) failures|=32;
    else {
        const unsigned char* row=ownerFrame+KNTWR_TIMER_FRAME_HEADER_BYTES+40*KNTWR_TIMER_RECORD_BYTES;
        if(TimerProbeU32(row+20)!=1u || TimerProbeU64(row+24)!=1u) failures|=64;
    }
    kntwr_timer_stream::Stop();
    return failures;
}
void TimerCallTreeProbeEnter(U site) {
    U slot[2]={0x12345678u,0};
    EnterSite(site,slot,0);
}
DWORD WINAPI TimerCallTreeProbeWorker(void* raw) {
    auto* context=static_cast<TimerWorkerProbeContext*>(raw);
    context->tid=GetCurrentThreadId();
    context->invocation=BeginWorkerTimerObservation();
    LARGE_INTEGER begin{},end{};
    QueryPerformanceCounter(&begin);
    TimerCallTreeProbeEnter(0);
    TimerCallTreeProbeEnter(1);
    LeaveSite(0);
    LeaveSite(0);
    QueryPerformanceCounter(&end);
    EndWorkerTimerObservation(context->invocation,begin.QuadPart,end.QuadPart);
    kntwr_timer_stream::RetireThread();
    return 0;
}
U TimerCallTreePhaseProbe();
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_call_tree_probe_v9() {
    U failures=0;
    const LONG savedOwner=Load(&tickOwner);
    const LONGLONG savedFrequency=qpcFreq;
    kntwr_timer_stream::Stop();
    U routes[110]{},phases[3]={20,22,21};
    for(U i=0;i<110;++i) routes[i]=1;
    kntwr_timer_stream::ConfigureRoutes(routes,phases,1);
    kntwr_config timerConfig{};
    timerConfig.enabled_mask=KNTWR_PROFILE;
    timerConfig.scheduling_flags=KNTWR_TIMER_STREAM;
    if(!kntwr_timer_stream::Start(timerConfig)) failures|=1;
    _InterlockedExchange(&tickOwner,0);
    uint64_t invocation=0;
    if(!AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation) || !invocation || !timerTree.active) failures|=2;
    TimerCallTreeProbeEnter(0);
    TimerCallTreeProbeEnter(1);
    TimerCallTreeProbeEnter(0);
    LeaveSite(0); LeaveSite(0); LeaveSite(0);
    TimerCallTreeProbeEnter(2);
    TimerCallTreeProbeEnter(1);
    LeaveSite(0); LeaveSite(0);
    TimerCallTreeProbeEnter(0); LeaveSite(0);
    if(timerTree.count!=6 || timerTree.nodes[1].parent!=0 || timerTree.nodes[2].parent!=1 ||
       timerTree.nodes[3].parent!=2 || timerTree.nodes[3].site!=0 ||
       timerTree.nodes[4].parent!=0 || timerTree.nodes[5].parent!=4 || timerTree.nodes[5].site!=1 ||
       timerTree.nodes[1].hits!=2 || siteCalls[0]!=3 || siteRecursive[0]!=1) failures|=4;
    U untouched[2]={0x12345678u,0};
    EnterSite(0x10000u,untouched,0);
    if(untouched[0]!=0x12345678u || siteDepth || timerTree.count!=6) failures|=8;
    uint64_t rejected=1;
    bool rejectedObservation=true;
    if(AcquireTickOwnerTimerState(GetCurrentThreadId(),rejected,&rejectedObservation) ||
       rejected || rejectedObservation || !timerTree.active || timerTree.count!=6) failures|=16;
    // Concurrent worker TLS must not reset or append the owner's paths.
    TimerWorkerProbeContext worker{};
    HANDLE thread=CreateThread(nullptr,0,TimerCallTreeProbeWorker,&worker,0,nullptr);
    if(!thread || WaitForSingleObject(thread,5000)!=WAIT_OBJECT_0) failures|=32;
    if(thread) CloseHandle(thread);
    kntwr_timer_frame_view_v9 workerView{};
    const unsigned char* workerFrame=TimerProbeFindWorker(worker.tid,workerView);
    if(!worker.invocation || !workerFrame || workerView.minor!=1 || workerView.invocation_id ||
       !(workerView.frame_flags&KNTWR_TIMER_FRAME_UNJOINED) || timerTree.count!=6 ||
       timerTree.nodes[1].hits!=2) failures|=32;
    if(workerFrame) {
        const unsigned char* packed=workerFrame+KNTWR_TIMER_FRAME_CURRENT_BYTES;
        const unsigned char* site=workerFrame+KNTWR_TIMER_FRAME_HEADER_BYTES;
        if(packed[3]!=3 || packed[11] || packed[26]!=0 || packed[42]!=1 ||
           TimerProbeU32(site+20)!=(KNTWR_TIMER_ROUTE_ASYNC_OBSERVED|1u)) failures|=32;
    }
    SetTimerBodyMeasurement(100,200,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,true,false,false);
    kntwr_timer_frame_view_v9 view{};
    const unsigned char* frame=TimerProbeFindInvocation(invocation,view);
    if(!frame || view.minor!=1 || view.record_count!=116 || timerTree.active) failures|=64;
    if(frame) {
        const unsigned char* packed=frame+KNTWR_TIMER_FRAME_CURRENT_BYTES;
        if(packed[3]!=4 || TimerProbeU32(packed+28)!=2 || TimerProbeU32(packed+60)!=1 ||
           packed[80+3]!=2) failures|=64;
    }
    // A rejected gate following a reset must never publish stale paths.
    ResetTimerThreadObservation();
    if(AcquireTickOwnerTimerState(GetCurrentThreadId(),rejected,&rejectedObservation) ||
       !rejectedObservation || timerTree.active) failures|=128;
    TimerCallTreeProbeEnter(0);
    if(siteStack[0].treeNode!=KNTWR_TIMER_CALL_NODE_NONE || siteStack[0].treeParent!=KNTWR_TIMER_CALL_NODE_NONE) failures|=128;
    LeaveSite(0);
    kntwr_publish_timers_impl(0,GetCurrentThreadId(),100,200,0,true,false,false);
    frame=TimerProbeFindWorker(GetCurrentThreadId(),view);
    if(!frame || view.minor || view.record_count!=114) failures|=128;
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    // Binary paths exceed capacity using safe real hooks, independent of optional routes.
    for(U path=0;path<128;++path) {
        for(U depth=0;depth<8;++depth) TimerCallTreeProbeEnter((path>>depth)&1u);
        for(U depth=0;depth<8;++depth) LeaveSite(0);
    }
    if(timerTree.count!=KNTWR_TIMER_CALL_NODE_MAX_COUNT) failures|=256;
    const U rootRefused=timerTree.nodes[0].refused_direct_entries;
    TimerCallTreeProbeEnter(2);
    TimerCallTreeProbeEnter(3);
    if(siteStack[0].treeNode!=KNTWR_TIMER_CALL_NODE_NONE || siteStack[1].treeNode!=KNTWR_TIMER_CALL_NODE_NONE ||
       timerTree.nodes[0].refused_direct_entries!=rootRefused+1) failures|=256;
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,true,false,false);
    frame=TimerProbeFindInvocation(invocation,view);
    if(!frame || view.record_count!=203 || (view.frame_flags&KNTWR_TIMER_FRAME_INCOMPLETE) ||
       !(timerTree.nodes[0].flags&KNTWR_TIMER_CALL_NODE_OPEN_UNRECORDED)) failures|=512;
    LeaveSite(0); LeaveSite(0);
    if(siteQuality[0] || siteQuality[1]) failures|=512;
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    for(U i=0;i<64;++i) TimerCallTreeProbeEnter(0);
    U depthSlot[2]={0x12345678u,0};
    EnterSite(1,depthSlot,0);
    if(siteDepth!=64 || depthSlot[0]!=0x12345678u || siteBypass[1]!=1 ||
       !(timerTree.nodes[64].flags&KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW)) failures|=1024;
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,false,true,false);
    if(!(timerTree.nodes[1].flags&KNTWR_TIMER_CALL_NODE_OPEN) ||
       !(timerTree.nodes[64].flags&KNTWR_TIMER_CALL_NODE_OPEN)) failures|=1024;
    for(U i=0;i<64;++i) LeaveSite(0);
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    TimerCallTreeProbeEnter(0);
    siteStack[0].start.QuadPart=LLONG_MAX;
    LeaveSite(0);
    TimerCallTreeProbeEnter(1);
    const uint16_t saturated=siteStack[0].treeNode;
    timerTree.ticks[saturated]=UINT64_MAX;
    timerTree.nodes[saturated].hits=UINT32_MAX;
    siteStack[0].start.QuadPart=0;
    LeaveSite(0);
    TimerCallTreeProbeEnter(2); LeaveSite(0);
    timerTree.ticks[3]=19;
    qpcFreq=10000000;
    SetTimerBodyMeasurement(0,100,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),0,100,0,true,false,false);
    if(!(timerTree.nodes[1].flags&KNTWR_TIMER_CALL_NODE_CLOCK_INVALID) ||
       !(timerTree.nodes[saturated].flags&KNTWR_TIMER_CALL_NODE_SATURATED) ||
       timerTree.nodes[saturated].hits!=UINT32_MAX || timerTree.ticks[saturated]!=UINT64_MAX ||
       timerTree.nodes[3].inclusive_wall_us!=1) failures|=2048;
    _InterlockedExchange(&tickOwner,0);
    const uint64_t workerToken=BeginWorkerTimerObservation();
    TimerCallTreeProbeEnter(0); LeaveSite(0);
    qpcFreq=1;
    EndWorkerTimerObservation(workerToken,0,LLONG_MAX);
    frame=TimerProbeFindWorker(GetCurrentThreadId(),view);
    if(!frame || !(frame[KNTWR_TIMER_FRAME_CURRENT_BYTES+11]&KNTWR_TIMER_CALL_NODE_SATURATED)) failures|=4096;
    const uint64_t invalidClockToken=BeginWorkerTimerObservation();
    TimerCallTreeProbeEnter(0); LeaveSite(0);
    EndWorkerTimerObservation(invalidClockToken,100,200,true,false);
    frame=TimerProbeFindWorker(GetCurrentThreadId(),view);
    if(!frame || !(frame[KNTWR_TIMER_FRAME_CURRENT_BYTES+11]&KNTWR_TIMER_CALL_NODE_CLOCK_INVALID) ||
       !(siteQuality[0]&KNTWR_TIMER_QUALITY_CLOCK_INVALID)) failures|=16384;
    const uint64_t badToken=BeginWorkerTimerObservation();
    const uint64_t lastWorkerSequence=view.sequence;
    EndWorkerTimerObservation(badToken,200,100);
    frame=TimerProbeFindWorker(GetCurrentThreadId(),view);
    if(!(timerTree.nodes[0].flags&KNTWR_TIMER_CALL_NODE_CLOCK_INVALID) ||
       !frame || view.sequence!=lastWorkerSequence ||
       !(TimerProbeU32(kntwr_timers_v9+68)&KNTWR_TIMER_DIRECTORY_INCOMPLETE) ||
       kntwr_timer_stream::ObservationActive()) failures|=8192;
    qpcFreq=savedFrequency;
    // Exercise the real SiteCall/EnterSite/SiteExit/LeaveSite path with an armed tree and live FP values.
    uint64_t fpInvocation=0;
    if(!AcquireTickOwnerTimerState(GetCurrentThreadId(),fpInvocation) || !fpInvocation || !timerTree.active)
        failures|=32768;
    LARGE_INTEGER fpBegin{},fpEnd{};
    QueryPerformanceCounter(&fpBegin);
    if(TimerSiteThunkProbe(true)) failures|=32768;
    QueryPerformanceCounter(&fpEnd);
    SetTimerBodyMeasurement(fpBegin.QuadPart,fpEnd.QuadPart,true);
    kntwr_publish_timers_impl(fpInvocation,GetCurrentThreadId(),fpBegin.QuadPart,fpEnd.QuadPart,0,true,false,false);
    frame=TimerProbeFindInvocation(fpInvocation,view);
    if(!frame || view.minor!=1 || view.record_count!=115 || timerTree.active) failures|=32768;
    if(frame) {
        const unsigned char* packed=frame+KNTWR_TIMER_FRAME_CURRENT_BYTES;
        if(packed[3]!=2 || packed[26]!=0 || packed[27] || TimerProbeU32(packed+28)!=1 ||
           TimerProbeU64(frame+KNTWR_TIMER_FRAME_HEADER_BYTES+24)!=1) failures|=32768;
    }
    _InterlockedExchange(&tickOwner,0);
    failures|=TimerCallTreePhaseProbe();
    kntwr_timer_stream::Stop();
    ResetTimerThreadObservation();
    qpcFreq=savedFrequency;
    _InterlockedExchange(&tickOwner,savedOwner);
    return failures;
}
bool Epoch(U feature);
// ===================================================================================================================
// A single event-driven AI job belongs to the CURRENT tick. Native frames are never suspended,
// abandoned, or carried to another tick. The owner joins before site 34 returns to the native controller.
// The engine's flag is a full-walk boolean, not a time budget; its round-robin node can take arbitrarily
// long. No copied subordinate graph or top-level pointer check can make a suspended native stack safe.
enum AiJobKind : U { AiPlanner, AiController, AiPlannerAsync };
struct AiJob { U planner, method, flag, fpuControl, mxcsr, tlsEpoch, tlsValid, kind, timerExpected; };
volatile U aiWords[16], aiExtra[32], aiCtrlWords[16], aiParkWords[8], aiValidationWords[8];
enum AiSliceWord : U { AsSlices, AsUs, AsTimeouts, AsSpanning, AsMaxSlices, AsCancelled, AsParked, AsThread };
volatile U aiSliceWords[8], aiSliceSiteWords[2], aiBudgetWords[KNTWR_AI_SLICE_BUDGET_WORDS];
volatile U aiCompletionWords[KNTWR_AI_COMPLETION_WORDS];
enum AiCompletionWord : U { AtThinkCount, AtThinkUs, AtThinkMaxUs, AtBarrierCount, AtBarrierUs, AtBarrierMaxUs,
                            AtThinkHistogram, AtBarrierHistogram=AtThinkHistogram+9 };
static_assert(AtBarrierHistogram+9==KNTWR_AI_COMPLETION_WORDS,"AI completion histogram layout");
volatile U aiThreadId;
enum AiSlotState : LONG { AiSlotIdle=0, AiSlotPublished=1, AiSlotClaimed=2 };
volatile LONG aiBusy, aiRunning, aiInThink, aiStop;
// This handoff owns only the synchronous one-slot job, never the AI_ASYNC2 queue or slice.
HANDLE aiThread, aiWake, aiDone;
AiJob aiJob;
bool aiPending; // tick-owner only: a published job has not yet been joined, even if it already completed
U aiPlannerClone, aiControllerOriginal;
HANDLE aiTimerPreObservationEntered,aiTimerPreObservationRelease;

U AiFpuControl() {
    unsigned short control=0;
    __asm { fnstcw control }
    return control;
}
U AiPreferred(U address) { return (address>=imageBase && address-imageBase<imageSize) ? address-imageBase+kPreferred : address; }
// This thread's MSVC thread-safe-static epoch slot ([TLS block of the exe]+8), 0 when unavailable.
U AiTlsSlot() {
    U index=0, block=0;
    const U array=static_cast<U>(__readfsdword(0x2C));
    if (!array || !Word(V(0x1841bb8),index) || index>0x10000 || !Word(array+4*index,block) || !block) return 0;
    return block+8;
}
LONG AllocatorCapture(EXCEPTION_POINTERS* info,U* row) {
    const EXCEPTION_RECORD* record=info->ExceptionRecord;
    row[4]=record->ExceptionCode;
    row[5]=AiPreferred(Address(record->ExceptionAddress));
    if ((record->ExceptionCode==EXCEPTION_ACCESS_VIOLATION || record->ExceptionCode==EXCEPTION_IN_PAGE_ERROR) &&
        record->NumberParameters>=2) row[6]=static_cast<U>(record->ExceptionInformation[1]);
    return EXCEPTION_EXECUTE_HANDLER;
}
// FF7F20's TLS access is the executable CRT static epoch, NOT a TLS allocator:
// [1763C54] is a static guard; the allocator is its explicit second argument.
// Use the ordinary engine allocation path to run its lazy initialization on this thread,
// then free through the page-owner lookup. Do not manufacture an arena or copy another thread's TLS.
U __stdcall WorkerAllocatorInit(U, U workerIndex) {
    U* row=allocatorWords+workerIndex*KNTWR_ALLOCATOR_ROW_WORDS;
    for (U i=0;i<KNTWR_ALLOCATOR_ROW_WORDS;++i) row[i]=0;
    row[1]=GetCurrentThreadId();
    if (workerIndex<NTW_POOL_MAX_WORKERS) visualArenaIndex=workerIndex+1;
    kntwr_army_solver_workers::SetWorkerIndex(workerIndex+1);
    U result=2, stage=2;
    ++kntwr::probeDepth; // startup failures are admission failures, not gameplay crash captures
    __try {
        const U slot=AiTlsSlot();
        if (slot && Word(V(0x1841bb8),row[7]) && Word(slot,row[2])) {
            stage=3; // includes FF7F20's normal lazy initialization
            void* allocation=reinterpret_cast<void* (__cdecl*)(U)>(V(0x444b40))(16);
            if (!allocation) result=4;
            else {
                stage=5;
                reinterpret_cast<void (__cdecl*)(void*)>(V(0xff7ef0))(allocation);
                result=1;
            }
            Word(slot,row[3]);
        }
    } __except(AllocatorCapture(GetExceptionInformation(),row)) {
        result=stage|0x100u;
    }
    --kntwr::probeDepth;
    _InterlockedExchange(reinterpret_cast<volatile LONG*>(row),static_cast<LONG>(result));
    return result==1 ? 0 : result;
}
void AiMirrorTlsEpoch(const AiJob& job) {
    if (!job.tlsValid) return;
    const U slot=AiTlsSlot();
    U own=0;
    if (slot && Word(slot,own) && static_cast<LONG>(job.tlsEpoch)>static_cast<LONG>(own))
        *reinterpret_cast<volatile U*>(slot)=job.tlsEpoch;
}
void AiHistogram(U first, U us) {
    U bucket=0, ceiling=8000;
    while (bucket<8 && us>ceiling) { ++bucket; ceiling*=2; }
    ++aiCompletionWords[first+bucket];
}
// Preserve the exact engine ABI: ECX=this, planner receives one unmodified full-walk flag.
// No SEH recovery or non-unwinding abort skips the engine's cleanup on a native fault.
void AiRunThink(const AiJob& job) {
    const unsigned short control=static_cast<unsigned short>(job.fpuControl);
    AiMirrorTlsEpoch(job);
    __asm {
        fninit
        fldcw control
    }
    _mm_setcsr(job.mxcsr);
    _InterlockedExchange(&aiInThink,1);
    if (job.kind==AiController)
        reinterpret_cast<void (__fastcall*)(void*,void*)>(job.method)(reinterpret_cast<void*>(job.planner),nullptr);
    else
        reinterpret_cast<void (__fastcall*)(void*,void*,U)>(job.method)(reinterpret_cast<void*>(job.planner),nullptr,job.flag);
    _InterlockedExchange(&aiInThink,0);
}
extern volatile LONG ai2Armed; // defined with the AI2 gates below; the worker reads it on every wake
void Ai2NoteScratch();         // AI worker: private-image witnesses after each async think
// Deferred slice bracket (AI worker): the same FPU entry state as AiRunThink, the think flag that routes the private
// walk/observer family, and the private-image witnesses after the slice.
void Ai2DeferEnter() {
    const unsigned short control=static_cast<unsigned short>(AiFpuControl());
    const U csr=_mm_getcsr();
    __asm {
        fninit
        fldcw control
    }
    _mm_setcsr(csr);
    _InterlockedExchange(&aiInThink,1);
}
void Ai2DeferLeave() { _InterlockedExchange(&aiInThink,0); Ai2NoteScratch(); }
DWORD WINAPI AiWorkerMain(void*) {
    struct TimerRetirement { ~TimerRetirement() { kntwr_timer_stream::RetireThread(); } } timerRetirement;
    aiThreadId=GetCurrentThreadId();
    const U startup=WorkerAllocatorInit(0,kAiAllocatorRow);
    SetEvent(aiDone);
    if (startup) return startup;
    for (;;) {
        if (WaitForSingleObject(aiWake,INFINITE)!=WAIT_OBJECT_0) return GetLastError();
        if (Load(&aiStop)) return 0;
        if (Load(&ai2Armed) && kntwr_ai_async2::Deferred()) { // deferred schedule: run the open count-budgeted slice
            const uint64_t timerInvocation=BeginWorkerTimerObservation();
            LARGE_INTEGER timerBegin{},timerEnd{};
            const bool timerBeginValid=timerInvocation && QueryPerformanceCounter(&timerBegin);
            while (kntwr_ai_async2::WorkerSlice(&Ai2DeferEnter,&Ai2DeferLeave)) {}
            if(timerInvocation) {
                const bool timerEndValid=QueryPerformanceCounter(&timerEnd)!=0;
                EndWorkerTimerObservation(timerInvocation,timerBegin.QuadPart,timerEnd.QuadPart,true,timerBeginValid && timerEndValid);
            }
        } else if (Load(&ai2Armed)) { // KNTWR_AI_ASYNC2 boundary schedule: run every published whole call in FIFO order
            U planner=0, flag=0;
            while (kntwr_ai_async2::WorkerNext(&planner,&flag)) {
                AiJob next={planner,V(0x7D99F0),flag,AiFpuControl(),_mm_getcsr(),0,0,AiPlannerAsync,
                            kntwr_timer_stream::Armed() ? 1u : 0u};
                const U tls=AiTlsSlot();
                next.tlsValid=tls && Word(tls,next.tlsEpoch) ? 1u : 0u;
                kntwr_ai_async2::WorkerBegin();
                LARGE_INTEGER begin{}, finish{};
                const uint64_t timerInvocation=BeginWorkerTimerObservation();
                if(!timerInvocation && next.timerExpected) kntwr_timer_stream::ReportLostObservation();
                const bool beginValid=QueryPerformanceCounter(&begin)!=0;
                AiRunThink(next);
                const bool finishValid=QueryPerformanceCounter(&finish)!=0;
                EndWorkerTimerObservation(timerInvocation,begin.QuadPart,finish.QuadPart,true,beginValid && finishValid);
                Ai2NoteScratch();
                kntwr_ai_async2::WorkerEnd(Micro(begin.QuadPart,finish.QuadPart));
            }
        }
        // Queue/lease wakes may remain signaled across the fallback transition. Claim
        // the one-slot publication exactly once, then acquire its current payload.
        if (_InterlockedCompareExchange(&aiBusy,AiSlotClaimed,AiSlotPublished)!=AiSlotPublished) continue;
        const AiJob job=aiJob;
        _InterlockedExchange(&aiRunning,1);
        const HANDLE timerEntered=aiTimerPreObservationEntered;
        const HANDLE timerRelease=aiTimerPreObservationRelease;
        if(timerEntered) {
            SetEvent(timerEntered);
            if(timerRelease) WaitForSingleObject(timerRelease,10000);
        }
        LARGE_INTEGER begin{}, finish{};
        const uint64_t timerInvocation=BeginWorkerTimerObservation();
        if(!timerInvocation && job.timerExpected) kntwr_timer_stream::ReportLostObservation();
        if(timerInvocation && job.kind==AiPlanner) kntwr_timer_stream::NoteUnassignedBypass();
        const bool beginValid=QueryPerformanceCounter(&begin)!=0;
        AiRunThink(job);
        const bool finishValid=QueryPerformanceCounter(&finish)!=0;
        EndWorkerTimerObservation(timerInvocation,begin.QuadPart,finish.QuadPart,true,beginValid && finishValid);
        const U us=Micro(begin.QuadPart,finish.QuadPart);
        if (job.kind==AiController) {
            ++aiCtrlWords[1]; aiCtrlWords[4]+=us;
            if (us>aiCtrlWords[5]) aiCtrlWords[5]=us;
            aiCtrlWords[15]=0;
        } else {
            ++aiWords[1]; aiWords[7]+=us;
            if (us>aiWords[6]) aiWords[6]=us;
            ++aiCompletionWords[AtThinkCount]; aiCompletionWords[AtThinkUs]+=us;
            if (us>aiCompletionWords[AtThinkMaxUs]) aiCompletionWords[AtThinkMaxUs]=us;
            AiHistogram(AtThinkHistogram,us);
        }
        _InterlockedExchange(&aiRunning,0);
        _InterlockedExchange(&aiBusy,AiSlotIdle);
        SetEvent(aiDone); // release all game frames and publish their writes before the owner continues
    }
}
// The owner must consume the completion event even if aiBusy already cleared; otherwise a new job
// could reset aiDone just before the previous job's SetEvent and mistake that stale event for completion.
void AiBarrier() {
    if (!aiPending) return;
    LARGE_INTEGER begin, finish;
    QueryPerformanceCounter(&begin);
    while (WaitForSingleObject(aiDone,INFINITE)!=WAIT_OBJECT_0) {
        ++aiWords[10];
        Sleep(1); // fail closed: a wait error is never permission to advance the world
    }
    aiPending=false;
    QueryPerformanceCounter(&finish);
    const U us=Micro(begin.QuadPart,finish.QuadPart);
    ++aiCompletionWords[AtBarrierCount]; aiCompletionWords[AtBarrierUs]+=us;
    if (us>aiCompletionWords[AtBarrierMaxUs]) aiCompletionWords[AtBarrierMaxUs]=us;
    AiHistogram(AtBarrierHistogram,us);
    aiSliceWords[AsUs]+=us;
}
bool AiDispatch(U object, U method, U flag, U kind) {
    AiBarrier(); // one slot; never replace, replay, or drop a previous native call
    aiJob={object,method,flag,AiFpuControl(),_mm_getcsr(),0,0,kind,
           kntwr_timer_stream::Armed() ? 1u : 0u};
    const U tls=AiTlsSlot();
    aiJob.tlsValid=tls && Word(tls,aiJob.tlsEpoch) ? 1u : 0u;
    if (!ResetEvent(aiDone)) { ++aiWords[10]; return false; }
    aiPending=true;
    _InterlockedExchange(&aiBusy,AiSlotPublished);
    if (kind==AiController) aiCtrlWords[15]=1;
    if (!SetEvent(aiWake)) {
        ++aiWords[10];
        if (_InterlockedCompareExchange(&aiBusy,AiSlotIdle,AiSlotPublished)==AiSlotPublished) {
            if (kind==AiController) aiCtrlWords[15]=0;
            aiPending=false;
            return false; // cancelled before worker ownership: the caller may execute the original once
        }
        // Already claimed or completed: preserve aiPending so the owner consumes
        // this job's completion event instead of replaying the native call.
    }
    ++aiSliceWords[AsSlices]; aiSliceWords[AsMaxSlices]=1;
    if (kind==AiController) {
        ++aiCtrlWords[0]; aiCtrlWords[6]=1; ++aiCtrlWords[11];
    } else {
        ++aiWords[0]; ++aiExtra[11]; ++aiSliceSiteWords[0];
    }
    return true;
}
extern "C" __declspec(noinline) U __stdcall AiPlannerGate(U planner, U flag) {
    const bool requested=Epoch(KNTWR_AI_ASYNC);
    if (!aiThread || !requested) {
        ObserveTimerRoute(34,12u|((requested && !aiThread) ? KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED : 0u));
        return 0;
    }
    // Choose before publishing. Worker wake time never selects an execution
    // thread, and both routes complete the entire native walk before site 35.
    namespace tail=kntwr_planner_tail;
    const U route=KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY;
    if ((config.ai_prepass_flags&route) && !(config.ai_ctrl_flags&KNTWR_NO_AI_PLANNER_INLINE) &&
        walkScopeDepth==1 && walkScopeThread==GetCurrentThreadId() && !aiPending &&
        !(config.enabled_mask&KNTWR_AI_ASYNC2) && !kntwr_timer_stream::Armed()) {
        LARGE_INTEGER begin,finish;
        QueryPerformanceCounter(&begin);
        tail::Run(V(0x7D99F0),planner,flag);
        QueryPerformanceCounter(&finish);
        const U us=Micro(begin.QuadPart,finish.QuadPart);
        ++tail::current.local; tail::current.think+=us;
        ++tail::words[0]; tail::words[2]+=us;
        if (us>tail::words[3]) tail::words[3]=us;
        return 1;
    }
    const U think=aiCompletionWords[AtThinkUs],barrier=aiCompletionWords[AtBarrierUs];
    if (!AiDispatch(planner,V(0x7D99F0),flag,AiPlanner)) {
        ObserveTimerRoute(34,12u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED); return 0;
    }
    ObserveTimerRoute(34,13u);
    // Site 35 immediately follows and invokes unit virtual/event callbacks whose
    // destruction closure is not proven. Join before ANY subsequent native phase.
    AiBarrier();
    ++tail::words[1];
    ++tail::current.handed;
    tail::current.think+=aiCompletionWords[AtThinkUs]-think;
    tail::current.barrier+=aiCompletionWords[AtBarrierUs]-barrier;
    return 1;
}
__declspec(naked) void PlannerGate() {
    __asm {
        push ecx
        push dword ptr [esp+8]
        push ecx
        call AiPlannerGate
        pop ecx
        test eax, eax
        jnz dispatched
        jmp dword ptr [aiPlannerClone]
    dispatched:
        ret 4
    }
}
extern "C" __declspec(noinline) U __stdcall AiControllerGate(U controller) {
    const bool requested=Epoch(KNTWR_AI_CTRL);
    if (!aiThread || !requested) {
        ObserveInstalledGateTimerRoute(33,1u|((requested && !aiThread) ? KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED : 0u),
            (requested && !aiThread) ? TimerInstalledGateBranchControllerRefusal : 0u);
        return 0;
    }
    const U gateScenario=timerInstalledGateProbeMode&TimerInstalledGateBaseMask;
    const bool dispatched=TimerInstalledGateProbeActive() ? gateScenario==TimerInstalledGateControllerDispatch :
        AiDispatch(controller,aiControllerOriginal,0,AiController);
    if (!dispatched) {
        ObserveInstalledGateTimerRoute(33,1u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED,
            TimerInstalledGateBranchControllerRefusal);
        return 0;
    }
    ObserveInstalledGateTimerRoute(33,10u,TimerInstalledGateBranchControllerDispatch);
    if(!TimerInstalledGateProbeActive()) AiBarrier(); // controller rebuilds the planner arrays: join before the following planner call
    return 1;
}
__declspec(naked) void ControllerGate() {
    __asm {
        push ecx
        push ecx
        call AiControllerGate
        pop ecx
        test eax, eax
        jz original
        xor eax, eax
        ret
    original:
        jmp dword ptr [aiControllerOriginal]
    }
}
// ===================================================================================================================
// KNTWR_AI_ASYNC2 (src/ai/kntwr_ai_async2.h): site 34 queues the whole planner call and returns; tick end publishes the batch;
// the worker runs it in the inter-tick window; the next tick start is the non-blocking effect seam; site 33, TICK 57DFDF
// and the tick-owner delegate gates are blocking structural joins.
volatile LONG ai2Armed; // generation has AI_ASYNC2; read by the TICK clone's quadtree gate before any other work
U ai2SpatialTarget, ai2ControllerTarget;
// Worker-private walk images (see kntwr_clones.h AI2_*_IMAGE), congruent mod 16 with the originals. Zero is the
// constructed state of the three vectors; the three search objects (walk images of 15AFBA8/15AFCA8, observer image of
// 150B5F8) are constructed by the engine's own 7E6C30 on the AI worker at its first private entry -- never at monitor
// activation, whose thread must not run the ctor's CRT allocation -- and live until process exit, like the clones.
__declspec(align(16)) uint8_t ai2WalkImage[0x220], ai2GatherImage[0x20], ai2LookupImage[0x20], ai2SpotImage[0x110];
constexpr U kAi2WalkBias=0x15AFBA8u&15u, kAi2GatherBias=0x15BBF4Cu&15u, kAi2LookupBias=0x14D0A6Cu&15u,
            kAi2SpotBias=0x150B5F8u&15u;
static_assert(kAi2WalkBias+(0x15AFDBCu-0x15AFBA8u)<=sizeof(ai2WalkImage) && kAi2SpotBias+0x100u<=sizeof(ai2SpotImage) &&
              kAi2GatherBias+0x14u<=sizeof(ai2GatherImage) && kAi2LookupBias+0x14u<=sizeof(ai2LookupImage),
              "AI2 images cover their generator ranges");
bool ai2ScratchReady; // worker only
bool Ai2WalkRouted(U tid) { return Load(&ai2Armed) && tid==aiThreadId && Load(&aiInThink); }
// AI worker only (Ai2WalkRouted): constructs the private search objects before the first private clone runs; the
// clones' static-init branches are NOPped, so this is their only construction.
void Ai2EnsureScratch() {
    if (!ai2ScratchReady) {
        const U base=Address(ai2WalkImage)+kAi2WalkBias;
        const auto construct=reinterpret_cast<U (__fastcall*)(U,U)>(V(0x7E6C30)); // thiscall, no stack argument
        construct(base,0);                          // image of search object 15AFBA8 (808040)
        construct(base+(0x15AFCA8u-0x15AFBA8u),0);  // image of search object 15AFCA8 (7FCA90)
        construct(Address(ai2SpotImage)+kAi2SpotBias,0); // image of search object 150B5F8 (6C71D0)
        ai2ScratchReady=true;
    }
    kntwr_ai_async2::NoteRoute(ai2ScratchReady);
}
U Ai2WalkEntry() {
    Ai2EnsureScratch();
    return clones.entries[KNTWR_CLONE_AI2_STATE_UPDATE];
}
void Ai2NoteScratch() {
    const U walk=Address(ai2WalkImage)+kAi2WalkBias+(0x15AFDA8u-0x15AFBA8u);
    kntwr_ai_async2::NotePrivate(0,*reinterpret_cast<const U*>(Address(ai2LookupImage)+kAi2LookupBias+4));
    kntwr_ai_async2::NotePrivate(1,*reinterpret_cast<const U*>(Address(ai2GatherImage)+kAi2GatherBias+4));
    kntwr_ai_async2::NotePrivate(2,*reinterpret_cast<const U*>(walk+4));
    kntwr_ai_async2::NotePrivate(3,ai2ScratchReady ? 3u : 0u);
}
// Observer slot 16 of vtable 0x13376FC (0x133773C = 0x6A95A0, the LOS observer route of the triage): the AI worker
// inside a think enters AI2_6A95A0; every other caller (tick, main/render, worker outside a think) keeps the original.
extern "C" U __stdcall Ai2ObserverRoute() {
    const bool routed=Ai2WalkRouted(GetCurrentThreadId());
    kntwr_ai_async2::NoteGate(kntwr_ai_async2::SlotObserver,routed);
    if (!routed) return V(0x6A95A0);
    Ai2EnsureScratch();
    return clones.entries[KNTWR_CLONE_AI2_6A95A0];
}
// Same transparent frame as WalkStateGate: registers, EFLAGS and x87/SSE state preserved; `ret` enters the target with
// the caller's exact stack (thiscall, ret 0xC).
__declspec(naked) void Ai2ObserverGate() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call Ai2ObserverRoute
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
// --ai-poly-shadow / --ai-poly (and the census' observer route): the SAME observer slot 16 of 0x13376FC, but routed to pure-retarget PS_* clones
// that run on the ORIGINAL scratch, only inside a site-34 scope on the executing thread (PsScopeThread: tick thread without `ai`,
// the AI worker under `ai`). Everyone else, including main/render, keeps the original. Excludes AI_ASYNC2, which owns the same slot.
U psWalkTarget; // target of PS_808040's 0x808492 call: poly -> the bare PS_WALK clone, census-only -> the timed SITE_CALL_40 thunk, spiral-only -> 0x7F1D40
__declspec(naked) void PsWalkCall() { __asm jmp dword ptr [psWalkTarget] }
extern "C" U __stdcall PsObserverRoute() {
    const bool routed=PsScopeThread(GetCurrentThreadId());
    kntwr_poly::NoteObserver(routed);
    return routed ? clones.entries[KNTWR_CLONE_PS_6A95A0] : V(0x6A95A0);
}
__declspec(naked) void PsObserverGate() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call PsObserverRoute
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
// --ai-record-test*: slot 16 of the ALTERNATE placement delegate class 0x13376AC (0x13376EC = 0x6A99E0). Same transparent frame; the routed
// target is the integer-only scope forwarder kntwr_record_test::Entry (fastcall, ret 0xC like 0x6A99E0), which opens the alt scope around the
// PS_6A99E0 clone chain. Off the planner thread (main/render spotting, workers outside a think) the original is returned untouched.
extern "C" U __stdcall PsAltObserverRoute() {
    const bool routed=PsScopeThread(GetCurrentThreadId());
    kntwr_record_test::NoteSlot(routed);
    return routed ? FnAddress(&kntwr_record_test::Entry) : V(0x6A99E0);
}
__declspec(naked) void PsAltObserverGate() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call PsAltObserverRoute
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
// --brain-target-cull* / --brain-retarget-jitter: slot +8 of the combat node vtable 0x1333E3C (0x1333E44 = thunk 0x66D750: `cmp byte [ecx+0x71],0; je 0x676FD0;
// jmp 0x675710`). Integer-only (EAX and EFLAGS; ECX and the stack are the caller's untouched thiscall frame): on the tick thread inside site 6 the node runs the
// pure-retarget clone of 0x676FD0 (its tracker tick call bound to kntwr_retarget_jitter::TrackerTick), everywhere else (other threads, outside the stage) the
// original thunk. fs:[0x24] is TEB.ClientId.UniqueThread (GetCurrentThreadId); brainScopeTid is 0 outside site 6, so it never matches.
U nodeStepClone, nodeStepOriginal, nodeStepAction;
__declspec(naked) void NodeStepGate() {
    __asm {
        mov eax, dword ptr fs:[0x24]
        cmp eax, dword ptr [brainScopeTid]
        jne original
        cmp byte ptr [ecx+0x71], 0
        jne action
        jmp dword ptr [nodeStepClone]
    action:
        jmp dword ptr [nodeStepAction]
    original:
        jmp dword ptr [nodeStepOriginal]
    }
}

bool CavalryEpoch() {
    return (epochMask & KNTWR_CAVALRY_ORBIT) != 0 &&
           static_cast<U>(Load(&tickOwner)) == GetCurrentThreadId();
}
void __fastcall CavalryMoveGate(U mount, U edx, const void* descriptor) {
    const auto original = reinterpret_cast<kntwr_cavalry::NativeOrder>(V(0x5dd450));
    if (CavalryEpoch()) kntwr_cavalry::Move(mount, descriptor, original);
    else { kntwr_cavalry::NoteForeignOrder(mount); original(mount, edx, descriptor); }
}
void __fastcall CavalryCombatGate(U mount, U edx, const void* descriptor) {
    const auto original = reinterpret_cast<kntwr_cavalry::NativeOrder>(V(0x5dcde0));
    if (CavalryEpoch())
        kntwr_cavalry::Combat(mount, descriptor, Address(_ReturnAddress()), original);
    else { kntwr_cavalry::NoteForeignOrder(mount); original(mount, edx, descriptor); }
}
// Go-command begin gate (agent vtable +0x118, stock original 0x5DCE70; thiscall, ret 4).  Reached by `jmp [eax+0x118]` at 0x809CE7, so the
// return address is the 0x7FF4F0 caller's (0x7FF51A entity / 0x7FF53D point); the original is the only other callee.
void __fastcall CavalryGoGate(U mount, U edx, const void* descriptor) {
    const auto original = reinterpret_cast<kntwr_cavalry::NativeOrder>(V(0x5dce70));
    if (CavalryEpoch())
        kntwr_cavalry::Go(mount, descriptor, Address(_ReturnAddress()), original);
    else { kntwr_cavalry::NoteForeignOrder(mount); original(mount, edx, descriptor); }
}
U __fastcall CavalryTrackerGate(U tracker, U edx, U mount) {
    if (CavalryEpoch())
        return kntwr_cavalry::Tracker(tracker, mount, &kntwr_retarget_jitter::TrackerTick);
    return kntwr_retarget_jitter::TrackerTick(tracker, edx, mount);
}
// Attack-row destructor gate (vtable 0x1324080 slot 0, stock original 0x529D80; thiscall(row,flags), ret 4,
// EAX=row). The row's owner/serial/target are intact only before the original runs, so the observation precedes
// the call and is owner-epoch-only (every other caller of the slot is a byte-identical passthrough). The return
// address classifies the end: 0x582738 is the queue-step normal pop; 0x56D8D8 is the 56D8B0 pop path, whose own
// return address (the word above 56D8B0's edi/esi pushes) must be the normal 0x58275C. Every other caller class
// (the 542AE0 flush loop 0x542B11, the 0x581FA0 formation-abort pop, issuer in-place destroys) is a cancel the
// adapter applies conservatively, so no stack word is read for them.
U CavalryOuterReturn(const U* frame) {
    U outer=0;
    ++kntwr::probeDepth; // a guarded probe of the caller's live frame, not a gameplay crash capture
    __try { outer=frame[4]; }
    __except(EXCEPTION_EXECUTE_HANDLER) { outer=0; }
    --kntwr::probeDepth;
    return outer;
}
U __fastcall CavalryAttackRowDtorGate(U row, U edx, U flags) {
    if (CavalryEpoch()) {
        const U* const frame=static_cast<const U*>(_AddressOfReturnAddress()); // f[0]=ret f[1]=flags f[2]=edi f[3]=esi
        const U ret=Address(_ReturnAddress());
        const U outer=(ret==V(0x56d8d8)) ? CavalryOuterReturn(frame) : 0u;
        kntwr_cavalry::ObserveRowEnd(row,ret,outer);
    }
    return reinterpret_cast<U(__fastcall*)(U,U,U)>(V(0x529d80))(row,edx,flags);
}
// AI2_WALK 7F1D73: EAX = model in, ESI = static interest tree object (live root model+0xBC) out. A retained read
// generation replaces exactly this resolution; registers other than ESI and EFLAGS are untouched.
__declspec(naked) void Ai2RootInterest() {
    __asm mov esi, dword ptr [eax + 0xBC]
    __asm ret
}
extern "C" __declspec(noinline) U __stdcall Ai2PlannerGate(U planner, U flag) {
    if (!aiThread || !Epoch(KNTWR_AI_ASYNC2)) return 0;
    if (kntwr_ai_async2::Admit(planner,flag)==kntwr_ai_async2::Synchronous) {
        ObserveTimerRoute(34,14u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED);
        return AiPlannerGate(planner,flag); // sticky watchdog fallback: the same-call AI_ASYNC barrier
    }
    ObserveTimerRoute(34,14u);
    return 1; // queued (a delayed think) or a deferred-schedule busy refusal: the native call is skipped
}
__declspec(naked) void Planner2Gate() {
    __asm {
        push ecx
        push dword ptr [esp+8]
        push ecx
        call Ai2PlannerGate
        pop ecx
        test eax, eax
        jnz dispatched
        jmp dword ptr [aiPlannerClone]
    dispatched:
        ret 4
    }
}
extern "C" void __stdcall Ai2TickJoin(U kind) { if (Epoch(KNTWR_AI_ASYNC2)) kntwr_ai_async2::Join(kind); }
// Tick-end seam: publish the staged calls (never join). Tick start: non-blocking effect seam. Exceptional exit: drop the
// unpublished calls and drain what already ran, so no native frame outlives a failed tick.
void Ai2TickEnd() { kntwr_ai_async2::SetWake(Address(aiWake)); kntwr_ai_async2::PublishBatch(); }
void Ai2TickStart() { kntwr_ai_async2::SetWake(Address(aiWake)); kntwr_ai_async2::TickSeam(); }
void Ai2TickAbort() { kntwr_ai_async2::AbortBatch(); Ai2TickJoin(kntwr_ai_async2::KTickEnd); }
// Transparent join thunks: registers, EFLAGS and x87/SSE state preserved; the callee sees the caller's exact stack.
#define AI2_JOIN_THUNK(name, kind, target) \
    __declspec(naked) void name() { \
        __asm cmp dword ptr [ai2Armed], 0 \
        __asm je forward \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm push kind \
        __asm call Ai2TickJoin \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm forward: \
        __asm jmp dword ptr [target] \
    }
AI2_JOIN_THUNK(Ai2ControllerGate, 1, ai2ControllerTarget) // site 33: before the controller's 7492F0 planner rebuild
AI2_JOIN_THUNK(Ai2SpatialGate, 2, ai2SpatialTarget)       // TICK 57DFDF: before the dynamic quadtree update 817D20
#undef AI2_JOIN_THUNK
static_assert(kntwr_ai_async2::KController==1 && kntwr_ai_async2::KSpatial==2, "join thunk kinds");
static_assert(kntwr_ai_async2::kDeferWords==KNTWR_AI_DEFERRED_WORDS && kntwr_ai_async2::kWords==KNTWR_AI_ASYNC2_WORDS &&
              kntwr_ai_async2::kRouteWords==KNTWR_AI_ASYNC2_ROUTE_WORDS, "ai_async2 rows match the status ABI");
bool AiStart() {
    if (aiThread) return true;
    if (!aiWake) aiWake=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    if (!aiDone) aiDone=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if (!aiWake || !aiDone) { RecordError(ThreadError,GetLastError()); return false; }
    _InterlockedExchange(&aiStop,0);
    _InterlockedExchange(&aiBusy,AiSlotIdle);
    _InterlockedExchange(&aiRunning,0);
    aiPending=false;
    ResetEvent(aiWake); ResetEvent(aiDone);
    DWORD tid=0;
    aiThread=CreateThread(nullptr,1u<<20,AiWorkerMain,nullptr,STACK_SIZE_PARAM_IS_A_RESERVATION,&tid);
    if (!aiThread) { RecordError(ThreadError,GetLastError()); return false; }
    aiThreadId=tid;
    if (WaitForSingleObject(aiDone,kStopTimeoutMs)!=WAIT_OBJECT_0) {
        RecordError(StopTimeout,KNTWR_AI_ASYNC); return false;
    }
    const U startup=allocatorWords[kAiAllocatorRow*KNTWR_ALLOCATOR_ROW_WORDS];
    if (startup!=1) { RecordError(AllocatorError,(kAiAllocatorRow<<16)|startup); return false; }
    return true;
}
void AiReset() {
    for (U i=0;i<16;++i) { aiWords[i]=0; aiCtrlWords[i]=0; }
    for (U i=0;i<32;++i) aiExtra[i]=0;
    for (U i=0;i<8;++i) { aiParkWords[i]=0; aiSliceWords[i]=0; aiValidationWords[i]=0; }
    for (U i=0;i<KNTWR_AI_SLICE_BUDGET_WORDS;++i) aiBudgetWords[i]=0;
    for (U i=0;i<KNTWR_AI_COMPLETION_WORDS;++i) aiCompletionWords[i]=0;
    memset(kntwr_planner_tail::words,0,sizeof kntwr_planner_tail::words);
    for (U i=0;i<2;++i) aiSliceSiteWords[i]=0;
    aiJob={}; aiPending=false;
}
bool AiDrain() {
    if (!aiThread) return true;
    // Close tick admission before calling this. The owning tick, not the monitor, joins native work.
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    if (!kntwr_ai_async2::Drain(kStopTimeoutMs)) { RecordError(StopTimeout,KNTWR_AI_ASYNC2); return false; }
    while (Load(&tickOwner) || Load(&aiBusy) || aiPending) {
        if (GetTickCount64()>=deadline) { RecordError(StopTimeout,KNTWR_AI_ASYNC); return false; }
        Sleep(1);
    }
    return true;
}
bool AiShutdown() {
    if (!aiThread) return true;
    if (!AiDrain()) return false;
    _InterlockedExchange(&aiStop,1);
    SetEvent(aiWake);
    if (WaitForSingleObject(aiThread,kStopTimeoutMs)!=WAIT_OBJECT_0) { RecordError(StopTimeout,KNTWR_AI_ASYNC); return false; }
    CloseHandle(aiThread); aiThread=nullptr; aiThreadId=0;
    CloseHandle(aiWake); aiWake=nullptr;
    CloseHandle(aiDone); aiDone=nullptr;
    StateBegin();
    kntwr_state.ai_slice_words[AsParked]=0; kntwr_state.ai_slice_words[AsThread]=0;
    StateEnd();
    return true;
}
// ===================================================================================================================
// In-process crash capture (KNTWR_AI_ASYNC runs). The game installs its own unhandled-exception filter and exits with the
// exception code, so WER and the event log see nothing. CrashVeh is a first-chance vectored handler (first in the chain) that, for
// the fatal-class exceptions (access violation, illegal instruction, stack overflow, in-page error, 0xC0000409), records what the
// faulting thread looked like into kntwr_status::crash_words (layout: kntwr_runtime.h), writes a minidump through a helper thread and
// returns EXCEPTION_CONTINUE_SEARCH, so every handler the game has still runs. Only deliberate guarded
// foreign-memory probes (Read, keyForGuarded, profiler sampling) bracket kntwr::probeDepth and are silent.
// AI worker faults are not suppressed or converted into successful partial thinks.
// First-chance exceptions that the game or a library catches itself cannot be told from fatal ones here; the record is overwritten
// by the next one (the fatal exception is always the last), a repeat of an already seen (code, EIP) signature is recorded
// without a dump or handshake, and at most kCrashDumps dumps are written per process.
// Re-entrancy: crashBusy is taken with an interlocked compare-exchange; a second exception (from another thread, or one raised by the
// handler's own guarded stack scan) passes through. The faulting thread allocates nothing: the dump path strings and the helper
// thread/events are created by CrashInstall, the dump itself runs on the helper thread (own stack, so a stack overflow can be dumped)
// against the faulting thread's EXCEPTION_POINTERS while that thread waits inside the handler.
// The launcher polls the status about every 200 ms and the process exits right after the handler returns, so the handler publishes
// the record, waits (bounded) for the launcher's acknowledgement in crash_words[31], dumps, publishes the dump result and waits again.
// ===================================================================================================================
enum CrashWord : U { CwCount, CwThread, CwCode, CwEip, CwRawEip, CwAddress, CwTick, CwState, CwStack, CwEsp=CwStack+16, CwEbp,
                     CwEax, CwEcx, CwEdx, CwEsi, CwEdi, CwAck };
static_assert(CwAck==31, "crash_words layout");
constexpr U kCrashDumps=2, kCrashSignatures=16, kCrashStackWords=1024, kCrashAckMs=750, kCrashDumpMs=60000;
constexpr U kCsRunning=1u<<4, kCsBusy=1u<<5, kCsSwapped=1u<<6, kCsParked=1u<<7, kCsInThink=1u<<8, kCsTickThread=1u<<9,
            kCsWorkerThread=1u<<10, kCsRepeat=1u<<11, kCsDumpShift=12, kCsDumpsShift=14, kCsErrorShift=16;
enum CrashDump : U { DumpNone, DumpRunning, DumpWritten, DumpFailed };
using MiniDumpFn = BOOL (WINAPI*)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE, PMINIDUMP_EXCEPTION_INFORMATION,
                                  PMINIDUMP_USER_STREAM_INFORMATION, PMINIDUMP_CALLBACK_INFORMATION);
struct CrashSignature { U code, eip; };
PVOID crashHandler;
HANDLE crashThread, crashRequest, crashDone;
MiniDumpFn crashDumpFn;
wchar_t crashPaths[kCrashDumps][MAX_PATH];
volatile LONG crashBusy, crashStop;
U crashDumps, crashSetupError, crashSelfLo, crashSelfHi, crashSignatureCount;
CrashSignature crashSignatures[kCrashSignatures];
// hand-off to the dump thread (written by the faulting thread before it signals crashRequest)
EXCEPTION_POINTERS* volatile crashInfo;
volatile DWORD crashTid, crashSlot, crashResult;

// Which module a raw instruction address belongs to: 0 main image, 1 runtime DLL, 2 private clone, 3 other.
U CrashModule(U address) {
    if (address>=imageBase && address-imageBase<imageSize) return 0;
    if (crashSelfHi && address>=crashSelfLo && address<crashSelfHi) return 1;
    const U clone=Address(clones.allocation);
    if (clone && address>=clone && address-clone<clones.allocation_bytes) return 2;
    return 3;
}
// True when `address` (inside the main image) is preceded by a call instruction: the profiler's decoder (kntwr_profile.cpp
// FollowsCall): E8 rel32, FF /2 with reg, [reg], [reg+disp8], [reg+disp32], [disp32], SIB forms.
bool CrashFollowsCall(U address) {
    const U offset=address-imageBase;
    const auto p=reinterpret_cast<const volatile unsigned char*>(address);
    __try {
        if (offset>=5 && p[-5]==0xe8) return true;
        if (offset>=2 && p[-2]==0xff) {
            const U modrm=p[-1];
            if (modrm>=0xd0 && modrm<=0xd7) return true;
            if (modrm>=0x10 && modrm<=0x17 && modrm!=0x14 && modrm!=0x15) return true;
        }
        if (offset>=3 && p[-3]==0xff) {
            const U modrm=p[-2];
            if (modrm>=0x50 && modrm<=0x57 && modrm!=0x54) return true;
            if (modrm==0x14 && p[-1]==0x24) return true;
        }
        if (offset>=4 && p[-4]==0xff && p[-3]==0x54 && p[-2]==0x24) return true;
        if (offset>=6 && p[-6]==0xff) {
            const U modrm=p[-5];
            if (modrm==0x15 || (modrm>=0x90 && modrm<=0x97 && modrm!=0x94)) return true;
        }
        return offset>=7 && p[-7]==0xff && p[-6]==0x94 && p[-5]==0x24;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// The first 16 in-image words found scanning up to 1024 stack words upward from ESP that follow a call (return-address candidates,
// preferred-base VAs), bounded by the readable committed region, never touching a guard page. Returns how many were stored.
U CrashStack(U esp, volatile U* out) {
    MEMORY_BASIC_INFORMATION memory;
    esp&=~3u;
    if (!esp || !VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(esp)),&memory,sizeof(memory)) ||
        memory.State!=MEM_COMMIT || (memory.Protect&(PAGE_GUARD|PAGE_NOACCESS)) ||
        !(memory.Protect&(PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)))
        return 0;
    const SIZE_T available=memory.RegionSize-(esp-reinterpret_cast<uintptr_t>(memory.BaseAddress));
    const U words=available<kCrashStackWords*sizeof(U) ? static_cast<U>(available/sizeof(U)) : kCrashStackWords;
    U found=0;
    __try {
        const volatile U* stack=reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(esp));
        for (U i=0;i<words && found<16;++i) {
            const U value=stack[i];
            if (value>=imageBase && value-imageBase<imageSize && CrashFollowsCall(value)) out[found++]=AiPreferred(value);
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return found;
}
U CrashTag(U count, U state) { return (count&0xFFFFu)|(((state>>kCsDumpShift)&3u)<<16)|0x80000000u; }
void CrashWaitAck(U tag) {
    const ULONGLONG deadline=GetTickCount64()+kCrashAckMs;
    while (kntwr_state.crash_words[CwAck]!=tag && GetTickCount64()<deadline) Sleep(5);
}
// Dump thread: one MiniDumpWriteDump per request, against the faulting thread's exception pointers.
DWORD WINAPI CrashDumpMain(void*) {
    kntwr::probeDepth=1; // nothing this thread catches is a crash
    for (;;) {
        WaitForSingleObject(crashRequest,INFINITE);
        if (Load(&crashStop)) break;
        DWORD error=0;
        const HANDLE file=CreateFileW(crashPaths[crashSlot],GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (file==INVALID_HANDLE_VALUE) { error=GetLastError(); if (!error) error=0xFFFF; }
        else {
            MINIDUMP_EXCEPTION_INFORMATION exception={crashTid,crashInfo,FALSE};
            const MINIDUMP_TYPE type=static_cast<MINIDUMP_TYPE>(MiniDumpWithIndirectlyReferencedMemory|MiniDumpWithDataSegs|
                                                                MiniDumpWithHandleData);
            if (!crashDumpFn(GetCurrentProcess(),GetCurrentProcessId(),file,type,&exception,nullptr,nullptr)) {
                error=GetLastError(); if (!error) error=0xFFFF; // dbghelp reports an HRESULT (e.g. ERROR_PARTIAL_COPY)
            }
            CloseHandle(file);
        }
        crashResult=error;
        SetEvent(crashDone);
    }
    return 0;
}
// Faulting thread, crashBusy held.
void CrashRecord(EXCEPTION_POINTERS* info, DWORD tid) {
    const EXCEPTION_RECORD* record=info->ExceptionRecord;
    const CONTEXT* context=info->ContextRecord;
    volatile U* w=kntwr_state.crash_words;
    const U code=record->ExceptionCode, raw=Address(record->ExceptionAddress);
    U access=3, address=0;
    if ((code==EXCEPTION_ACCESS_VIOLATION || code==EXCEPTION_IN_PAGE_ERROR) && record->NumberParameters>=2) {
        const U kind=static_cast<U>(record->ExceptionInformation[0]);
        access=kind==0 ? 0 : kind==1 ? 1 : kind==8 ? 2 : 3;
        address=static_cast<U>(record->ExceptionInformation[1]);
    }
    bool repeat=false;
    const U known=crashSignatureCount<kCrashSignatures ? crashSignatureCount : kCrashSignatures;
    for (U i=0;i<known;++i) if (crashSignatures[i].code==code && crashSignatures[i].eip==raw) repeat=true;
    if (!repeat) crashSignatures[crashSignatureCount++%kCrashSignatures]={code,raw};
    U dumpState=DumpNone, dumpError=0;
    if (!repeat && crashDumps<kCrashDumps) {
        if (crashDumpFn && crashThread) dumpState=DumpRunning;
        else { dumpState=DumpFailed; dumpError=crashSetupError; }
    }
    U state=CrashModule(raw)|(access<<2)|(dumpState<<kCsDumpShift)|(crashDumps<<kCsDumpsShift)|((dumpError&0xFFFFu)<<kCsErrorShift);
    if (Load(&aiRunning)) state|=kCsRunning;
    if (Load(&aiBusy)) state|=kCsBusy;
    state|=kCsSwapped; // original game scratch is always live; no suspended-stack scratch banks remain
    if (Load(&aiInThink)) state|=kCsInThink;
    if (tid==tickInProgress) state|=kCsTickThread;
    if (tid==aiThreadId) state|=kCsWorkerThread;
    if (repeat) state|=kCsRepeat;
    w[CwThread]=tid; w[CwCode]=code; w[CwEip]=AiPreferred(raw); w[CwRawEip]=raw; w[CwAddress]=address;
    w[CwTick]=world.model ? WordOrZero(world.model+0x58) : 0;
    w[CwEsp]=context->Esp; w[CwEbp]=context->Ebp; w[CwEax]=context->Eax; w[CwEcx]=context->Ecx;
    w[CwEdx]=context->Edx; w[CwEsi]=context->Esi; w[CwEdi]=context->Edi;
    for (U i=0;i<16;++i) w[CwStack+i]=0;
    CrashStack(context->Esp,w+CwStack);
    w[CwState]=state;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&w[CwCount])); // commit last (full barrier)
    if (repeat) return;
    CrashWaitAck(CrashTag(w[CwCount],state));
    if (dumpState!=DumpRunning) return;
    crashSlot=crashDumps; crashInfo=info; crashTid=tid; crashResult=0;
    ResetEvent(crashDone);
    SetEvent(crashRequest);
    const DWORD waited=WaitForSingleObject(crashDone,kCrashDumpMs);
    const U error=waited==WAIT_OBJECT_0 ? crashResult : (waited==WAIT_TIMEOUT ? 0x102u : 0xFFFFu);
    ++crashDumps;
    dumpState=error ? DumpFailed : DumpWritten;
    state=(state&~((3u<<kCsDumpShift)|(3u<<kCsDumpsShift)|(0xFFFFu<<kCsErrorShift)))|(dumpState<<kCsDumpShift)|
          (crashDumps<<kCsDumpsShift)|((error&0xFFFFu)<<kCsErrorShift);
    w[CwState]=state;
    CrashWaitAck(CrashTag(w[CwCount],state));
}
LONG CALLBACK CrashVeh(EXCEPTION_POINTERS* info) {
    const DWORD code=info->ExceptionRecord->ExceptionCode;
    if (code!=EXCEPTION_ACCESS_VIOLATION && code!=EXCEPTION_ILLEGAL_INSTRUCTION && code!=EXCEPTION_STACK_OVERFLOW &&
        code!=EXCEPTION_IN_PAGE_ERROR && code!=0xC0000409u) return EXCEPTION_CONTINUE_SEARCH;
    if (kntwr::probeDepth) return EXCEPTION_CONTINUE_SEARCH;
    // Grid probation traps are expected first-chance faults that its own handler resumes.
    if (code==EXCEPTION_ACCESS_VIOLATION && info->ExceptionRecord->NumberParameters>=2 &&
        kntwr_grid_probation::Owns(static_cast<U>(info->ExceptionRecord->ExceptionInformation[1]))) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD tid=GetCurrentThreadId();
    if (_InterlockedCompareExchange(&crashBusy,1,0)) return EXCEPTION_CONTINUE_SEARCH;
    CrashRecord(info,tid);
    _InterlockedExchange(&crashBusy,0);
    return EXCEPTION_CONTINUE_SEARCH;
}
// kntwr_start (KNTWR_AI_ASYNC requested): everything the handler needs is created here, none of it on the faulting thread.
void CrashInstall() {
    if (crashHandler) return;
    StateBegin();
    for (U i=0;i<32;++i) kntwr_state.crash_words[i]=0;
    StateEnd();
    IMAGE_DOS_HEADER dos; IMAGE_NT_HEADERS32 nt;
    crashSelfLo=Address(selfModule); crashSelfHi=0;
    if (Read(crashSelfLo,&dos,sizeof(dos)) && dos.e_magic==IMAGE_DOS_SIGNATURE && dos.e_lfanew>=sizeof(dos) && dos.e_lfanew<0x100000 &&
        Read(crashSelfLo+dos.e_lfanew,&nt,sizeof(nt)) && nt.Signature==IMAGE_NT_SIGNATURE) crashSelfHi=crashSelfLo+nt.OptionalHeader.SizeOfImage;
    const DWORD pid=GetCurrentProcessId();
    CreateDirectoryW(L"F:\\NTW2\\translated_code\\analysis\\crashdumps",nullptr); // exists after the first run; failure surfaces as a dump error
    for (U slot=0;slot<kCrashDumps;++slot)
        _snwprintf_s(crashPaths[slot],MAX_PATH,_TRUNCATE,L"F:\\NTW2\\translated_code\\analysis\\crashdumps\\kntwr-%lu-%u.dmp",
                     static_cast<unsigned long>(pid),slot);
    if (!crashDumpFn) {
        crashSetupError=0;
        const HMODULE dbghelp=LoadLibraryExW(L"dbghelp.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        crashDumpFn=dbghelp ? reinterpret_cast<MiniDumpFn>(GetProcAddress(dbghelp,"MiniDumpWriteDump")) : nullptr;
        if (!crashDumpFn) crashSetupError=GetLastError();
    }
    if (crashDumpFn && !crashThread) {
        if (!crashRequest) crashRequest=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        if (!crashDone) crashDone=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        _InterlockedExchange(&crashStop,0);
        if (crashRequest && crashDone) crashThread=CreateThread(nullptr,0,CrashDumpMain,nullptr,0,nullptr);
        if (!crashThread) crashSetupError=GetLastError();
    }
    crashHandler=AddVectoredExceptionHandler(1,CrashVeh);
}
// Monitor end / failed start: after this no new record can begin; a dump in flight is waited for (bounded).
void CrashRemove() {
    if (crashHandler) { RemoveVectoredExceptionHandler(crashHandler); crashHandler=nullptr; }
    if (crashThread) {
        _InterlockedExchange(&crashStop,1);
        SetEvent(crashRequest);
        WaitForSingleObject(crashThread,5000);
        CloseHandle(crashThread); crashThread=nullptr;
    }
}
struct BrainTable { U table, original, site; };
constexpr U kBrainSlotOffset=0x0c;
constexpr BrainTable kBrainTables[kBrainSlotCount]={
    {0x1333714,0x66ce00,46},{0x13473d0,0x66ce00,46},{0x13475e4,0x66ce00,46},{0x13477f8,0x66ce00,46},{0x13479b4,0x66ce00,46},
    {0x1347b70,0x66ce00,46},{0x1347d2c,0x66ce00,46},{0x134841c,0x66ce00,46},{0x1347ee8,0x66ce00,46},{0x13480a4,0x66ce00,46},
    {0x1348260,0x66ce00,46},
    {0x132b7d8,0x6f50f0,47},
    {0x13394c0,0x6f4660,48},{0x13396e4,0x6f4660,48},{0x1339924,0x6f4660,48},{0x1339b64,0x6f4660,48},{0x1339da4,0x6f4660,48},
    {0x133af78,0x6f4660,48},
    {0x132ba04,0x602eb0,49},
    {0x132be3c,0x5fceb0,50},{0x132c0c8,0x5fceb0,50},{0x132c2f0,0x5fceb0,50},{0x132c528,0x5fceb0,50}};

constexpr U kWorklistLimit=131072;
bool BrainStageIdentity(U manager,U gen,U& model,U& tick) {
    model=world.model;
    return manager && manager==world.army && gen && gen==generation && gen==tickGeneration &&
        Load(&worldDestruction)==WorldIntact && BoundModel(model) && WordOrZero(model+0xB0)==manager &&
        WordOrZero(manager)==world.root && Word(model+0x58,tick);
}
// R is the agent head, not an agent pointer embedded in the collision record: 0x585D10
// loads these same worklist pointers into ECX and invokes their brain slot +0x0C.
// Restrict +0x1F0 reads to its pinned agent vtables; unknown records always query.
constexpr U kLodUnits=512;
struct LodRecord { U pointer, unit, hashSlot; double x, z, radius; bool isFar; }; // `far` is a Windows macro
struct LodUnit { U pointer, side, count; double x, z, extent; bool isFar, mixed; };
LodRecord* lodRecords;
LodUnit lodUnits[kLodUnits];
U* lodHash;
U lodCapacity, lodHashCapacity, lodBytes, lodRecordCount, lodUnitCount, lodTick;
U lodUnitHash[2*kLodUnits];
U lodWords[KNTWR_COLLIDE_LOD_WORDS];
bool lodReuse, lodReady, lodDisabled;
U LodWord(U p, U offset) { return *reinterpret_cast<const U*>(p+offset); }
U LodHash(U p) { return ((p>>4)*2654435761u)&(lodHashCapacity-1); }
void CollideLodReset() {
    if(lodHash) memset(lodHash,0,static_cast<size_t>(lodHashCapacity)*sizeof(U));
    memset(lodWords,0,sizeof(lodWords));
    memset(lodUnits,0,sizeof(lodUnits));
    memset(lodUnitHash,0,sizeof(lodUnitHash));
    lodRecordCount=lodUnitCount=lodTick=0;
    lodReuse=lodReady=lodDisabled=false;
}
bool CollideLodActivate() {
    if(!(config.enabled_mask&KNTWR_COLLIDE_LOD)) return true;
    lodCapacity=activationCapacity.records;
    if(!lodCapacity) return false;
    lodHashCapacity=16;
    while(lodHashCapacity<2*lodCapacity) lodHashCapacity<<=1;
    const size_t bytes=static_cast<size_t>(lodCapacity)*sizeof(LodRecord)+static_cast<size_t>(lodHashCapacity)*sizeof(U);
    if(!VirtualBudget(bytes)) return false;
    lodRecords=static_cast<LodRecord*>(VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if(!lodRecords) { RecordError(StorageError,GetLastError()); return false; }
    memset(lodRecords,0,bytes);
    lodHash=reinterpret_cast<U*>(lodRecords+lodCapacity);
    MEMORY_BASIC_INFORMATION memory={};
    lodBytes=VirtualQuery(lodRecords,&memory,sizeof(memory)) ? static_cast<U>(memory.RegionSize) :
        static_cast<U>((bytes+4095u)&~size_t(4095u));
    return true;
}
void CollideLodStop() {
    if(lodRecords) VirtualFree(lodRecords,0,MEM_RELEASE);
    lodRecords=nullptr; lodHash=nullptr;
    lodCapacity=lodHashCapacity=lodBytes=lodRecordCount=0;
    lodReady=false;
}
bool CollideLodGather(U manager) {
    if(!lodRecords || !lodHash) return false;
    // Clear only occupied record slots from the preceding stage.
    for (U i=0;i<lodRecordCount;++i) lodHash[lodRecords[i].hashSlot]=0;
    lodRecordCount=0;
    for (U i=0;i<lodUnitCount;++i) {
        LodUnit& u=lodUnits[i]; u.count=0; u.x=u.z=u.extent=0; u.isFar=true; u.mixed=false; u.side=0;
    }
    lodTick=LodWord(LodWord(LodWord(manager,0),8),0x58);
    lodReuse=*reinterpret_cast<const uint8_t*>(manager+0x268)!=1 && lodTick%100!=0;
    if (!lodReuse) { ++lodWords[5]; return true; } // BFS must receive every original query ID.
    ++lodWords[13];
    const U counts[2]={LodWord(manager,0x24c),LodWord(manager,0x278)};
    const U arrays[2]={LodWord(manager,0x250),LodWord(manager,0x27c)};
    if (counts[0]>lodCapacity || counts[1]>lodCapacity-counts[0]) return false;
    U firstArmy=0;
    bool multipleArmies=false;
    for (U domain=0;domain<2;++domain) for (U slot=0;slot<counts[domain];++slot) {
        const U r=LodWord(arrays[domain],4*slot);
        if (!r || !*reinterpret_cast<const uint8_t*>(r+0x30)) continue;
        U h=LodHash(r);
        while (lodHash[h] && lodRecords[lodHash[h]-1].pointer!=r) h=(h+1)&(lodHashCapacity-1);
        if (lodHash[h]) continue;
        const U table=LodWord(r,0);
        bool known=false;
        for (const BrainTable& t:kBrainTables) if (table==V(t.table)) { known=true; break; }
        if (!known) continue;
        const U army=LodWord(r,0x1f8);
        if (army) { if (firstArmy && firstArmy!=army) multipleArmies=true; else firstArmy=army; }
        const U unit=LodWord(r,0x1f0), side=LodWord(r,0x44);
        if (!unit) continue;
        U uh=LodHash(unit)&(2*kLodUnits-1);
        while (lodUnitHash[uh] && lodUnits[lodUnitHash[uh]-1].pointer!=unit) uh=(uh+1)&(2*kLodUnits-1);
        if (!lodUnitHash[uh]) {
            if (lodUnitCount==kLodUnits) return false;
            lodUnits[lodUnitCount]={unit,0,0,0,0,0,true,false};
            lodUnitHash[uh]=++lodUnitCount;
        }
        const U index=lodUnitHash[uh]-1;
        const double x=*reinterpret_cast<const float*>(r+0x48), z=*reinterpret_cast<const float*>(r+0x50);
        const double radius=*reinterpret_cast<const float*>(r+0x58);
        if (!std::isfinite(x) || !std::isfinite(z) || !std::isfinite(radius) || radius<0) return false;
        LodUnit& u=lodUnits[index];
        if (!side || (u.count && u.side!=side)) u.mixed=true;
        u.side=side; ++u.count; u.x+=x; u.z+=z;
        lodRecords[lodRecordCount]={r,index,h,x,z,radius,false};
        lodHash[h]=++lodRecordCount;
    }
    lodWords[3]=lodWords[4]=lodWords[15]=0;
    for (U i=0;i<lodUnitCount;++i) if (lodUnits[i].count) {
        LodUnit& u=lodUnits[i]; u.x/=u.count; u.z/=u.count; ++lodWords[3];
    }
    for (U i=0;i<lodRecordCount;++i) {
        const LodRecord& r=lodRecords[i]; LodUnit& u=lodUnits[r.unit];
        const double dx=r.x-u.x, dz=r.z-u.z, extent=sqrt(dx*dx+dz*dz)+r.radius;
        if (extent>u.extent) u.extent=extent;
    }
    for (U a=0;a<lodUnitCount;++a) if (lodUnits[a].count) {
        LodUnit& u=lodUnits[a];
        if (u.mixed) u.isFar=false;
        for (U b=0;b<a;++b) if (lodUnits[b].count) {
            LodUnit& v=lodUnits[b];
            // 0x81A889/890/897 compare DWORD R+44 with payload N+14 (= owner S+44), not army +1F8.
            if (u.mixed || v.mixed) { u.isFar=v.isFar=false; continue; }
            if (u.side==v.side) continue;
            ++lodWords[15];
            const double dx=u.x-v.x, dz=u.z-v.z, range=lodWords[6]+u.extent+v.extent;
            if (dx*dx+dz*dz<=range*range) u.isFar=v.isFar=false;
        }
    }
    for (U i=0;i<lodUnitCount;++i) if (lodUnits[i].count && lodUnits[i].isFar) ++lodWords[4];
    const bool refuseAllFar=multipleArmies && lodWords[3]>1 && lodWords[4]==lodWords[3];
    if (refuseAllFar) ++lodWords[14]; // tick-local refusal, not a sticky fault or an invented enemy identity
    for (U i=0;i<lodRecordCount;++i) lodRecords[i].isFar=!refuseAllFar && lodUnits[lodRecords[i].unit].isFar;
    return true;
}
void CollideLodPrepare(void* manager) {
    ++lodWords[0];
    const U metres=config.collide_lod_m&KNTWR_COLLIDE_LOD_METRES_MASK;
    lodWords[6]=metres ? metres : 40;
    lodReady=false;
    if (lodDisabled) return;
    LARGE_INTEGER begin,end; QueryPerformanceCounter(&begin);
    bool ok=false;
    ++kntwr::probeDepth;
    __try { ok=CollideLodGather(Address(manager)); }
    __except(EXCEPTION_EXECUTE_HANDLER) { ok=false; }
    --kntwr::probeDepth;
    QueryPerformanceCounter(&end);
    const U us=Micro(begin.QuadPart,end.QuadPart);
    lodWords[8]+=us; if (us>lodWords[7]) lodWords[7]=us;
    if (!ok) { ++lodWords[9]; lodWords[10]=1; lodDisabled=true; }
    else lodReady=true;
}
// Original 0x81A790 ABI: ECX=R, one stack scratch pointer, ret 4; its caller ignores EAX.
// The unused EDX parameter preserves precisely that thiscall stack contract.
void __fastcall CollideQueryGate(void* record, void*, void* scratch) {
    if (Epoch(KNTWR_COLLIDE_LOD)) {
        ++lodWords[1];
        if (lodReady && lodReuse) {
            const U r=Address(record);
            U h=LodHash(r);
            while (lodHash[h] && lodRecords[lodHash[h]-1].pointer!=r) h=(h+1)&(lodHashCapacity-1);
            if (!lodHash[h]) ++lodWords[12];
            else {
                const LodRecord& entry=lodRecords[lodHash[h]-1];
                if (entry.isFar) {
                    ++lodWords[11];
                    if ((lodTick+entry.unit)&1) { ++lodWords[2]; return; }
                }
            }
        }
    }
    using Query=void (__fastcall *)(void*,void*,void*);
    const U target=CollisionCensus() ? FnAddress(&SiteCall106) : V(0x81a790);
    reinterpret_cast<Query>(target)(record,nullptr,scratch);
}

// BRAIN2 v2 Stage 1 is owner-only. Preserve the native cursor (not an index into a
// snapshot), equality filter and end reload after EVERY occurrence, including
// skipped and duplicate entries. Services complete synchronously before advancing.
static_assert(kntwr_brain2::kWords==KNTWR_BRAIN2_WORDS &&
              kntwr_brain2::kCensusWords==KNTWR_BRAIN2_CENSUS_WORDS &&
              kntwr_brain2::kVersion==KNTWR_BRAIN2_VERSION,"brain v2 status geometry");
static_assert(kntwr_node::kWords==KNTWR_NODE_WORDS && kntwr_node::kEventWords==KNTWR_NODE_EVENT_WORDS &&
              kntwr_fire::WordCount==KNTWR_FIRE_WORDS && kntwr_fire::CommitWordCount==KNTWR_FIRE_COMMIT_WORDS &&
              kntwr_brain2::kRouteWords==KNTWR_BRAIN2_ROUTE_WORDS &&
              kntwr_brain2::kNodeTargetWords==KNTWR_BRAIN2_NODE_TARGET_WORDS &&
              kntwr_brain2::kUnknownSiteWords==KNTWR_BRAIN2_UNKNOWN_SITE_WORDS &&
              kntwr_move_node::kWords==KNTWR_MOVE_NODE_WORDS && kntwr_move_node::kEventWords==KNTWR_MOVE_NODE_EVENT_WORDS,
              "brain shadow status geometry");
static_assert(kntwr_brain_workers::kWords==KNTWR_BRAIN_WORKER_WORDS, "brain worker status geometry");
static_assert(kntwr_brain_workers::kPhaseWords==KNTWR_BRAIN_WORKER_PHASE_WORDS, "brain worker phase row geometry");
static_assert(kntwr_idle_node::kClassCount==KNTWR_IDLE_NODE_CLASSES && kntwr_action_node::kClassCount==KNTWR_ACTION_NODE_CLASSES &&
              kntwr_idle_node::kWords==KNTWR_NODE_WORDS && kntwr_action_node::kWords==KNTWR_NODE_WORDS &&
              kntwr_idle_node::kEventWords==KNTWR_NODE_EVENT_WORDS && kntwr_action_node::kEventWords==KNTWR_NODE_EVENT_WORDS,
              "concrete node family status geometry");
// --brain-s0: every site-6 occurrence runs through the BRAIN_S0 clone family (counting/timing gates, one native
// execution); validation allows only the unit bits next to it, so census is off and the runner is always taken.
const kntwr_brain2::OccurrenceRunner kS0Runner={&kntwr_brain_s0::BeginStage,&kntwr_brain_s0::EndStage,
                                               &kntwr_brain_s0::RunOccurrence};
// --brain-locality and --brain-locality-mark own the occurrence call (original step exactly once);
// validation excludes every other brain flag, so census is off and the runner is always taken.
const kntwr_brain2::OccurrenceRunner kLocalityRunner={&kntwr_brain_locality::BeginStage,&kntwr_brain_locality::EndStage,
                                                     &kntwr_brain_locality::RunOccurrence};
constexpr U kLocalityBits=KNTWR_BRAIN_LOCALITY|KNTWR_BRAIN_LOCALITY_MARK;
U LocalityMode() {
    return (config.brain_flags&KNTWR_BRAIN_LOCALITY_MARK) ? kntwr_brain_locality::ModeMark : kntwr_brain_locality::ModeCensus;
}
// --brain-unit-* without S0: the shared unit-policy module owns the occurrence call (routes admitted occurrences to BRAIN_U).
const kntwr_brain2::OccurrenceRunner kUnitRunner={&kntwr_unit_policy::BeginStage,&kntwr_unit_policy::EndStage,
                                                 &kntwr_unit_policy::RunOccurrence};
constexpr U kUnitBrainBits=KNTWR_BRAIN_UNIT_FATIGUE|KNTWR_BRAIN_UNIT_POSTURE|KNTWR_BRAIN_UNIT_ENGAGE;
U UnitMode(U base, U shadow) {
    return !(config.brain_flags&base) ? kntwr_unit_policy::Off :
           (config.brain_flags&shadow) ? kntwr_unit_policy::Shadow : kntwr_unit_policy::Live;
}
// Per-unit brain slices: the mechanic modules first (their providers), then the shared admission module over them.
bool BrainUnitPolicyStart() {
    const U fatigue=UnitMode(KNTWR_BRAIN_UNIT_FATIGUE,KNTWR_BRAIN_UNIT_FATIGUE_SHADOW);
    const U posture=UnitMode(KNTWR_BRAIN_UNIT_POSTURE,KNTWR_BRAIN_UNIT_POSTURE_SHADOW);
    const U engage=UnitMode(KNTWR_BRAIN_UNIT_ENGAGE,KNTWR_BRAIN_UNIT_ENGAGE_SHADOW);
    kntwr_unit_policy::Config cfg={};
    cfg.imageBase=imageBase; cfg.cloneEntries=clones.entries; cfg.s0=(config.brain_flags&KNTWR_BRAIN_S0)!=0;
    if (fatigue) {
        if (!kntwr_unit_fatigue::Start(imageBase,fatigue)) { RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x13); return false; }
        cfg.providers[kntwr_unit_policy::Fatigue]=kntwr_unit_fatigue::Provider();
    }
    if (posture || engage) {
        if (!kntwr_unit_posture_engage::Start(imageBase,posture,engage,clones.entries)) {
            RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x14); return false;
        }
        cfg.providers[kntwr_unit_policy::Posture]=kntwr_unit_posture_engage::PostureProvider();
        cfg.providers[kntwr_unit_policy::Engage]=kntwr_unit_posture_engage::EngageProvider();
    }
    if ((fatigue && !cfg.providers[kntwr_unit_policy::Fatigue]) || (posture && !cfg.providers[kntwr_unit_policy::Posture]) ||
        (engage && !cfg.providers[kntwr_unit_policy::Engage]) || !kntwr_unit_policy::Start(cfg)) {
        RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x15); return false;
    }
    return true;
}
bool Brain2Start() {
    kntwr_brain2::Configure(config.brain_flags&KNTWR_BRAIN_CENSUS,
                           config.brain_flags&KNTWR_BRAIN_TIMING,
                           config.brain_flags&KNTWR_BRAIN_NODE_SHADOW,
                           config.brain_flags&KNTWR_BRAIN_FIRE_SHADOW,
                           config.brain_flags&KNTWR_BRAIN_FINALIZER_SHADOW);
    kntwr_brain_hot_step::SetKernelShadow((config.brain_flags&KNTWR_BRAIN_KERNEL_SHADOW)!=0); // decl owned by B2K0 in brain2/native_brain_hot_step.h
    kntwr_brain2::SetOccurrenceRunner(nullptr);
    const bool units=(config.brain_flags&kUnitBrainBits)!=0;
    if (units && !BrainUnitPolicyStart()) return false;
    if (config.brain_flags&KNTWR_BRAIN_S0) {
        if (!kntwr_brain_s0::Start(clones.entries,kntwr_brain_s0::kDefaultShift,cloneBindings,units)) {
            RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x12); return false;
        }
        kntwr_brain2::SetOccurrenceRunner(&kS0Runner);
    } else if (config.brain_flags&KNTWR_BRAIN_LOCALITY) {
        if (!kntwr_brain_locality::Start(imageBase,LocalityMode())) { RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x16); return false; }
        kntwr_brain2::SetOccurrenceRunner(&kLocalityRunner);
    } else if (units) kntwr_brain2::SetOccurrenceRunner(&kUnitRunner);
    return true;
}
// Stage 2 (--brain-parallel). Started after the pool; the worker family is private to the dispatch and never published.
bool BrainWorkersStart() {
    kntwr_brain_workers::Binding binding={};
    binding.image_base=imageBase; binding.clones=&clones; binding.bindings=cloneBindings;
    binding.dispatch=&ntw_pool_dispatch; binding.pool=Address(&pool); binding.workers=config.workers;
    binding.min_entities=64; binding.defer_events=0; // event deferral needs per-site tail proofs that do not exist
    // --brain-quiet: Brain2Start configured kntwr_brain2 without census (validation refuses quiet with census/timing/
    // shadows), so owner-run occurrences execute the ORIGINAL step; workers skip guard-miss block checksums.
    binding.quiet=(config.brain_flags&KNTWR_BRAIN_QUIET)!=0;
    if (!kntwr_brain_workers::Start(binding)) { RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x10); return false; }
    return true;
}
// Per-unit brain Stage A (--brain-unit-shadow): shadow only. One pool dispatch decides every known unit before the
// unchanged site-6 loop; kntwr_brain2::RunWorklist calls Observe after each occurrence. No native write anywhere.
const kntwr_brain2::StageObserver kUnitObserver={&kntwr_unit_brain::BeginStage,&kntwr_unit_brain::Observe,
                                                 &kntwr_unit_brain::EndStage};
bool BrainUnitStart() {
    kntwr_unit_brain::Binding binding={imageBase,&ntw_pool_dispatch,Address(&pool),config.workers};
    if (!kntwr_unit_brain::Start(binding)) { RecordError(ModuleError,(KNTWR_BRAIN2<<24)|0x11); return false; }
    kntwr_brain2::SetStageObserver(&kUnitObserver);
    return true;
}
void Brain2Reset() {
    kntwr_brain2::Reset(); kntwr_brain_workers::Reset(); kntwr_unit_brain::Reset(); kntwr_brain_s0::Reset(); kntwr_brain_locality::Reset();
    kntwr_unit_policy::Reset(); kntwr_unit_fatigue::Reset(); kntwr_unit_posture_engage::Reset();
}
void Brain2Release() {
    kntwr_brain2::SetStageObserver(nullptr); kntwr_unit_brain::Stop();
    kntwr_brain2::SetOccurrenceRunner(nullptr); kntwr_brain_s0::Stop(); kntwr_brain_locality::Stop();
    kntwr_unit_policy::Stop(); kntwr_unit_fatigue::Stop(); kntwr_unit_posture_engage::Stop();
    kntwr_brain_workers::Stop(); kntwr_brain2::Release();
}
void __fastcall SoldierTailGate(void* manager) {
    if (Epoch(KNTWR_SOLDIER_TAIL)) kntwr_soldier_tail::Run(Address(manager),delta,Address(&pool),
        (config.scheduling_flags&KNTWR_SOLDIER_TAIL_PROBE)!=0);
    else reinterpret_cast<void(__fastcall*)(void*)>(V(0x585d10))(manager);
}
void __fastcall BrainKernelGate(void* g) {
    if(BattleDod()) {
        if(!Epoch(kManagerRouted) || !kntwr_battle::Brain()) BattleFail(0xD0D00007u);
        BattleCanonicalFp();
        return;
    }
    using Loop = void (__fastcall*)(void*);
    if (!Epoch(KNTWR_BRAIN2) || !clones.allocation) {
        reinterpret_cast<Loop>(V(0x585d10))(g);
        return;
    }
    if (kntwr_brain_workers::Started() && kntwr_brain_workers::RunWorklist(Address(g),clones.entries)) return;
    kntwr_brain2::RunWorklist(Address(g),clones.entries);
}
U __fastcall BattlePreparationGate(void* armies) {
    if(!Epoch(kManagerRouted) || !kntwr_battle::BeginPreparation(WordOrZero(world.model+0x58)))
        BattleFail(0xD0D00008u);
    BattleCanonicalFp();
    kntwr_battle::Site2Snapshot();
    const U result=reinterpret_cast<Manager>(clones.entries[KNTWR_CLONE_ARMIES])(armies);
    BattleCanonicalFp();
    kntwr_battle::Site2Compare();
    if(!kntwr_battle::FinishPreparation()) BattleFail(0xD0D00009u);
    return result;
}

// Main-thread visual apply, 0x779E60: ECX=this, one unused stack dword, void / ret 4.
// VISUAL_ENTRY retains the one-shot, status resize, post-pass and both remaining
// loops byte-for-byte; only loop 1 calls VisualLoop. It is NOT a tick-owner epoch.
// The owner is acquired before rechecking enabled, and teardown drains it before
// shutting down the shared pool. A delayed thunk after disable uses only original code.
enum VisualWord : U { VwCalls, VwSharded, VwInline, VwItems, VwChunks, VwShardUs, VwInlineUs,
                      VwMaxUs, VwFaults, VwFaultEip, VwFaultAddress, VwFaultItem, VwFaultIndex, VwSlot,
                      VwArenaEpochs, VwArenaBusy };
volatile U visualWords[32];
volatile LONG visualOwner, visualFaulted, visualFaultLock;
using VisualApply = void (__fastcall *)(void*, void*, U);
using VisualItem = U (__fastcall *)(void*, U);
struct VisualJob {
    void* self;
    U count, chunkSize, mxcsr, fpuControl, caller, lastByte;
    volatile LONG workerSeen;
    U chunkBase;
};
VisualJob* visualJob; // only the acquired main-thread owner publishes/reads this stack pointer
// Mirror the game's TBB arena epoch (77083F..770888 / 770ACF..770B17), not its TBB TLS registry.
// 10E9DC0 uses provider->index() to select arena[+30][index]; only backing-chunk growth takes
// the native arena lock. Buffers stay game-owned until its ordinary arena reset, including escaped poses.
struct VisualArenaProvider;
using VisualArenaMethod=U (__fastcall *)(VisualArenaProvider*,void*);
struct VisualArenaProvider { const VisualArenaMethod* methods; U participants; };
U __fastcall VisualArenaCount(VisualArenaProvider* provider,void*) { return provider->participants; }
U __fastcall VisualArenaSlot(VisualArenaProvider*,void*) { return visualArenaIndex; }
const VisualArenaMethod kVisualArenaMethods[]={&VisualArenaCount,&VisualArenaSlot};
struct VisualArenas { U address[3], enabled; };
bool VisualArenaBegin(void* self,VisualArenaProvider& provider,VisualArenas& arenas) {
    const U context=*reinterpret_cast<const U*>(Address(self)+0xec);
    const U owner=*reinterpret_cast<const U*>(context+4);
    const U animation=reinterpret_cast<U (__fastcall*)(U)>(V(0x611a60))(owner);
    const U methods=*reinterpret_cast<const U*>(animation);
    arenas.address[0]=reinterpret_cast<U (__fastcall*)(U)>(*reinterpret_cast<const U*>(methods+4))(animation);
    arenas.address[1]=context+0x80+0x4c*(*reinterpret_cast<const U*>(context+0x164));
    arenas.address[2]=context+0x118;
    // An existing native epoch belongs to another owner; never replace its provider or active slots.
    for (U i=0;i<3;++i) {
        const U arena=arenas.address[i];
        if (*reinterpret_cast<const unsigned char*>(arena+0x1c) ||
            *reinterpret_cast<const U*>(arena+0x20) || *reinterpret_cast<const U*>(arena+0x2c)) return false;
    }
    // 7911E0 normally does this per item: concurrent first calls can reset another item's live buffers.
    reinterpret_cast<void (__fastcall*)(U)>(V(0x75d280))(context);
    for (U i=0;i<3;++i) {
        arenas.enabled=i+1; // includes a partially initialized arena if the native vector resize throws
        reinterpret_cast<void (__fastcall*)(U,void*,VisualArenaProvider*)>(V(0x7c9350))(arenas.address[i],nullptr,&provider);
    }
    return true;
}
void VisualArenaEnd(VisualArenas& arenas) {
    for (U i=0;i<arenas.enabled;++i) {
        const U arena=arenas.address[i];
        *reinterpret_cast<unsigned char*>(arena+0x1c)=0;
        *reinterpret_cast<U*>(arena+0x20)=0;
        *reinterpret_cast<U*>(arena+0x2c)=0;
    }
}

int VisualFilter(EXCEPTION_POINTERS* exception, U item, U index) {
    _InterlockedExchange(&visualFaulted,1);
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&visualWords[VwFaults]));
    while (_InterlockedCompareExchange(&visualFaultLock,1,0)) YieldProcessor();
    visualWords[VwFaultEip]=exception->ContextRecord->Eip;
    const EXCEPTION_RECORD* record=exception->ExceptionRecord;
    visualWords[VwFaultAddress]=(record->ExceptionCode==EXCEPTION_ACCESS_VIOLATION ||
        record->ExceptionCode==EXCEPTION_IN_PAGE_ERROR) && record->NumberParameters>=2 ?
        static_cast<U>(record->ExceptionInformation[1]) : Address(record->ExceptionAddress);
    visualWords[VwFaultItem]=item;
    visualWords[VwFaultIndex]=index;
    _InterlockedExchange(&visualFaultLock,0);
    return EXCEPTION_EXECUTE_HANDLER;
}
void __fastcall VisualChunk(void* context, U chunk) {
    VisualJob* job=static_cast<VisualJob*>(context);
    if (GetCurrentThreadId()!=job->caller) _InterlockedExchange(&job->workerSeen,1);
    const U first=(job->chunkBase+chunk)*job->chunkSize;
    const U end=job->count-first<job->chunkSize ? job->count : first+job->chunkSize;
    const U savedCsr=_mm_getcsr();
    unsigned short savedCw=0, wantedCw=static_cast<unsigned short>(job->fpuControl);
    __asm fnstcw word ptr [savedCw]
    _mm_setcsr(job->mxcsr);
    __asm fldcw word ptr [wantedCw]
    volatile U index=first, item=0;
    // A failed item is never replayed (it may already have changed game state).
    // Continue the rest of this chunk and join all chunks before the serial tail.
    while (index<end) {
        __try {
            for (;index<end;++index) {
                item=0;
                const U list=*reinterpret_cast<const U*>(Address(job->self)+0xec);
                const U data=*reinterpret_cast<const U*>(list+0x2c);
                item=*reinterpret_cast<const U*>(data+4*index);
                const U last=reinterpret_cast<VisualItem>(clones.entries[KNTWR_CLONE_VISUAL_ITEM])(job->self,index);
                if (index==job->count-1) job->lastByte=last;
            }
        } __except(VisualFilter(GetExceptionInformation(),item,index)) {
            ++index;
            __asm fninit
            __asm fldcw word ptr [wantedCw]
            _mm_setcsr(job->mxcsr);
        }
    }
    __asm fldcw word ptr [savedCw]
    _mm_setcsr(savedCsr);
}
U __fastcall VisualLoop(void* self) {
    VisualJob* job=visualJob;
    job->self=self;
    job->count=*reinterpret_cast<const U*>(Address(self)+0xf8);
    visualWords[VwItems]+=job->count;
    U chunkSize=pool.workers ? job->count/(4*pool.workers) : job->count;
    if (chunkSize<32) chunkSize=32;
    job->chunkSize=chunkSize;
    const U chunks=job->count/chunkSize+(job->count%chunkSize!=0);
    U next=0;
    while (chunks-next>=2 && job->count>=64 && poolReady && pool.workers && !Load(&visualFaulted)) {
        const U state=Load(reinterpret_cast<volatile LONG*>(&pool.state));
        if (state==NTW_POOL_S_BUSY && !pool.no_rejoin) {
            // Keep native serial cursors until READY. 75D280 is one-shot; new slots claim successor blocks.
            VisualChunk(job,next++);
            continue;
        }
        if (state!=NTW_POOL_S_READY) break;
        VisualArenaProvider provider={kVisualArenaMethods,pool.workers+1};
        VisualArenas arenas={};
        const U savedIndex=visualArenaIndex;
        visualArenaIndex=0;
        __try {
            if (VisualArenaBegin(self,provider,arenas)) {
                ++visualWords[VwArenaEpochs];
                job->chunkBase=next;
                // A racing owner can still win the dispatch CAS; the pool handles that fallback.
                ntw_pool_dispatch(Address(&pool),FnAddress(&VisualChunk),chunks-next,job);
                next=chunks;
            } else {
                ++visualWords[VwArenaBusy];
            }
        } __finally {
            // The dispatcher has joined every chunk, including SEH-failed items, before the native serial tail.
            VisualArenaEnd(arenas);
            visualArenaIndex=savedIndex;
        }
        break;
    }
    for (;next<chunks;++next) VisualChunk(job,next);
    visualWords[VwChunks]+=chunks;
    return job->lastByte;
}
void __fastcall VisualApplyBody(void* self, void* edx, U argument) {
    const VisualApply original=reinterpret_cast<VisualApply>(V(0x779e60));
    if (!(Load(&enabled)&KNTWR_VISUAL) ||
        (config.main_thread_id && config.main_thread_id!=GetCurrentThreadId()) ||
        _InterlockedCompareExchange(&visualOwner,1,0)) {
        original(self,edx,argument);
        return;
    }
    __try {
        if (!(Load(&enabled)&KNTWR_VISUAL)) {
            original(self,edx,argument);
        } else {
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            ++visualWords[VwCalls];
            const U count=*reinterpret_cast<const U*>(Address(self)+0xf8);
            VisualJob job={self,count,0,_mm_getcsr(),AiFpuControl(),GetCurrentThreadId(),0,0,0};
            visualJob=&job;
            const U state=poolReady && pool.workers ? Load(reinterpret_cast<volatile LONG*>(&pool.state)) : NTW_POOL_S_UNINIT;
            if (count<64 || Load(&visualFaulted) ||
                (state!=NTW_POOL_S_READY && (state!=NTW_POOL_S_BUSY || pool.no_rejoin))) {
                if (!*reinterpret_cast<const unsigned char*>(Address(self)+0x130)) visualWords[VwItems]+=count;
                original(self,edx,argument);
            } else {
                reinterpret_cast<VisualApply>(clones.entries[KNTWR_CLONE_VISUAL_ENTRY])(self,edx,argument);
            }
            QueryPerformanceCounter(&end);
            const U us=Micro(begin.QuadPart,end.QuadPart);
            if (Load(&job.workerSeen)) {
                ++visualWords[VwSharded]; visualWords[VwShardUs]+=us;
            } else {
                ++visualWords[VwInline]; visualWords[VwInlineUs]+=us;
            }
            if (us>visualWords[VwMaxUs]) visualWords[VwMaxUs]=us;
        }
    } __finally {
        visualJob=nullptr;
        _InterlockedExchange(&visualOwner,0);
    }
}
void __fastcall VisualApplyThunk(void* self, void* edx, U argument) {
    if (kntwr_frame_phases::Active())
        kntwr_frame_phases::InvokeOwner(self,edx,argument,kntwr_frame_phases::Verlet,&VisualApplyBody);
    else VisualApplyBody(self,edx,argument);
}
// Exactly the three whole displaced instructions at 57DF40. The resume address
// remains valid after stop: the DLL is pinned and the primary clones (including
// TASK, its TLS-helper return addresses, and this binding) are process-resident.
// Never call the patched native entry from a TickGate fallback.
__declspec(naked) U __fastcall NativeTickOriginal(void*, void*, U, U) {
    __asm {
        mov eax, [esp+8]
        sub esp, 14h
        push ebx
        jmp dword ptr [nativeTickResume]
    }
}
bool ActivationBoundary(void* model) {
    if (Load(&activationCapture.state)!=1 || Load(&gateDepth)>1 || Load(&enabled)) return false;
    const LONG tid=static_cast<LONG>(GetCurrentThreadId());
    if (_InterlockedCompareExchange(&tickOwner,tid,0)!=0) return false;
    bool captured=false;
    alignas(16) unsigned char fp[512];
    __asm { fxsave fp }
    __try {
        if (_InterlockedCompareExchange(&activationCapture.state,2,1)==1) {
            if (Address(model)==activationCapture.model && BoundModel(Address(model))) {
                activationCapture.capture(activationCapture.context);
                captured=true;
                _InterlockedExchange(&activationCapture.state,3);
            } else {
                _InterlockedExchange(&activationCapture.state,1);
            }
        }
    } __finally {
        __asm { fxrstor fp }
        _InterlockedExchange(&tickOwner,0);
    }
    return captured;
}
U __fastcall TickGateBody(void* model, void* edx, U a, U b) {
    if (kntwr_record_arena::Armed) kntwr_record_arena::EndLoad();
    const LONG depth=_InterlockedIncrement(&gateDepth);
    U mask=static_cast<U>(Load(&enabled));
    if (!(mask&kRouted)) {
        ActivationBoundary(model);
        // Earlier census captures stay native. The FINAL owned activation
        // publishes enabled inside this boundary, before this continuation.
        while (Load(&activationCapture.state)==2) Sleep(0);
        if(BattleDod()) mask=static_cast<U>(Load(&enabled));
        if(!(mask&kRouted)) {
            U result=0;
            __try {
                result=NativeTickOriginal(model,edx,a,b);
                if (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) kntwr_alloc_census::ReclaimTick(Address(model));
            } __finally { _InterlockedDecrement(&gateDepth); }
            return result;
        }
    }
    const U tid=GetCurrentThreadId();
    LARGE_INTEGER start, end;
    kntwr_tick_log_entry_v9 row{};
    auto& trace=row.tick;
    kntwr_tick_clock clocks{};
    auto* clock=(config.gameplay_flags&KNTWR_NO_TICK_CLOCKS) ? nullptr : &clocks;
    if(clock) kntwr_tick_clocks::Begin(*clock);
    QueryPerformanceCounter(&start);
    uint64_t timerInvocation=0;
    bool rejectedTimerObservation=false;
    if(!AcquireTickOwnerTimerState(tid,timerInvocation,&rejectedTimerObservation)) {
        if(BattleDod()) BattleFail(0xD0D00002u);
        const U modelTick=WordOrZero(Address(model)+0x58);
        const U interval=tickLastStart ? Micro(tickLastStart,start.QuadPart) : 0;
        const U r=Load(&timerInstalledContentionProbe)
            ? reinterpret_cast<Tick>(privateTick)(model,edx,a,b)
            : NativeTickOriginal(model,edx,a,b);
        QueryPerformanceCounter(&end);
        if(clock) kntwr_tick_clocks::End(*clock);
        if(rejectedTimerObservation) SetTimerBodyMeasurement(start.QuadPart,end.QuadPart,true);
        if(rejectedTimerObservation && timerInstalledContentionBodyDone) {
            SetEvent(timerInstalledContentionBodyDone);
            if(timerInstalledContentionScopeRelease)
                WaitForSingleObject(timerInstalledContentionScopeRelease,10000);
        }
        SimRecord(start.QuadPart,end.QuadPart,tid,false);
        TraceTick(trace,modelTick,tid,Micro(start.QuadPart,end.QuadPart),interval,false,start.QuadPart);
        _InterlockedDecrement(&gateDepth);
        QueryPerformanceCounter(&end);
        PublishTrace(row,end.QuadPart,clock);
        if(rejectedTimerObservation)
            PublishTimers(0,tid,start.QuadPart,end.QuadPart,trace.duration_us,true,false,false);
        return r;
    }
    if (mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) kntwr_profile_tick_start(start.QuadPart);
    tickInProgress=tid; // nonzero while the owned tick executes; rejected reentry preserves the outer value
    {   // Diagnostic: how many threads execute the hooked task entry concurrently (expected: one, the tick).
        // Depth was acquired before the activation boundary.
        if (static_cast<U>(depth)>cadence.words[13]) cadence.words[13]=static_cast<U>(depth);
        if (tid!=cadence.words[14]) { cadence.words[14]=tid; ++cadence.words[15]; }
    }
    const U modelTick=WordOrZero(Address(model)+0x58);
    const U interval=tickLastStart ? Micro(tickLastStart,start.QuadPart) : 0;
    const U currentMask=static_cast<U>(Load(&enabled));
    if (!(currentMask&kRouted) || !BoundModel(Address(model))) {
        if(BattleDod() && currentMask) BattleFail(0xD0D00003u);
        _InterlockedExchange(&tickOwner,0);
        const U r=NativeTickOriginal(model,edx,a,b);
        QueryPerformanceCounter(&end);
        if(clock) kntwr_tick_clocks::End(*clock);
        if(timerInvocation || kntwr_timer_stream::Armed()) SetTimerBodyMeasurement(start.QuadPart,end.QuadPart,true);
        SimRecord(start.QuadPart,end.QuadPart,tid,false);
        TraceTick(trace,modelTick,tid,Micro(start.QuadPart,end.QuadPart),interval,false,start.QuadPart);
        _InterlockedDecrement(&gateDepth);
        QueryPerformanceCounter(&end);
        if (mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) kntwr_profile_tick_end(end.QuadPart);
        PublishTrace(row,end.QuadPart,clock);
        if(timerInvocation || kntwr_timer_stream::Armed())
            PublishTimers(timerInvocation,tid,start.QuadPart,end.QuadPart,trace.duration_us,true,true,true);
        tickInProgress=0;
        return r;
    }

    epochMask=currentMask;
    tickGeneration=generation;
    if (unit_orders::stream) unit_orders::Observe(Address(model),modelTick);
    kntwr_grid_census_site=0;
    if (currentMask&KNTWR_GRID_CENSUS) kntwr_grid_census_tick(modelTick);
    if (currentMask&KNTWR_AI_CENSUS) kntwr_ai_census::Tick();
    if (config.ai_ctrl_flags&KNTWR_AI_CTRL_PHASES) kntwr_ai_ctrl_phases::Tick();
    if (currentMask&KNTWR_BRAIN) BrainStateBeginTick();
    // Tick core census (trace flags bits 3..31) and opt-in placement (KNTWR_TICK_PCORE / KNTWR_TICK_CORE_AB): a hard affinity for the
    // tick body only, restored first thing in the __finally below. Placement never touches engine state or order.
    const bool census=cpuTopology;
    const U entryE=census ? cpuECore[GetCurrentProcessorNumber()&63] : 0u;
    U placed=0;
    DWORD_PTR priorAffinity=0;
    if (cpuHybrid && (config.va_watch_flags&(KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB))) {
        const bool toE=(config.va_watch_flags&KNTWR_TICK_CORE_AB) && (modelTick&1u);
        const DWORD_PTR target=toE ? cpuEMask : cpuPMask;
        if (target) priorAffinity=SetThreadAffinityMask(GetCurrentThread(),target); // never SetThreadAffinityMask(0)
        if (priorAffinity) placed=toE ? 2u : 1u;
    }
    if (census) { LARGE_INTEGER now; QueryPerformanceCounter(&now); CoreBegin(now.QuadPart); }
    U result=0;
    bool traced=false, ai2Published=false;
    if (config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS) kntwr_form_residual::TickBegin(); // owner + model guards passed: scope of this one invocation (closed by TraceTick's TickEnd or aborted below)
    kntwr_army_solver_workers::TickBegin();
    kntwr_army_samples::tick=modelTick;
    kntwr_planner_tail::current={};
    kntwr_collide::BeginTick(modelTick);
    kntwr_army_samples::cost={};
    const bool soldierWork=(config.scheduling_flags&KNTWR_SOLDIER_WORK_TRACE)!=0;
    if (soldierWork) kntwr_target_cull::BeginTick(row.work);
    remainderTiming::Frame frame{start.QuadPart};
    frame.tick=modelTick;
    frame.clock=clock;
    remainderTiming::current=&frame;
    __try {
        if(BattleDod()) remainderTiming::Measure(remainderTiming::battle_begin,[] {
            if(!kntwr_battle::BeginTick()) BattleFail(0xD0D0000Bu);
        });
        remainderTiming::Measure(remainderTiming::ai_start,[] {
            Ai2TickStart(); // service a posted worker call; join only an already-complete batch
            AiBarrier(); // no previous tick is permitted to retain native AI frames
        });
        if (currentMask & KNTWR_CAVALRY_ORBIT)
            remainderTiming::Measure(remainderTiming::cavalry_scan,[&] { kntwr_cavalry::BeginTick(Address(model), modelTick); });
        result=reinterpret_cast<Tick>(privateTick)(model,edx,a,b);
        if (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX))
            remainderTiming::Measure(remainderTiming::reclaim,[&] { kntwr_alloc_census::ReclaimTick(Address(model)); });
        remainderTiming::Measure(remainderTiming::ai_publish,Ai2TickEnd);
        ai2Published=true;
        remainderTiming::Measure(remainderTiming::final_hold,AiBarrier);
        if (currentMask & KNTWR_CAVALRY_ORBIT)
            remainderTiming::Measure(remainderTiming::cavalry_sweep,kntwr_cavalry::EndTick);
        if(BattleDod()) remainderTiming::Measure(remainderTiming::battle_finish,[] {
            BattleCanonicalFp();
            const auto outcome=Load(&worldDestruction)==WorldIntact ?
                kntwr_battle::FinishTick() : kntwr_battle::RetireTick();
            if(outcome==kntwr_battle::BattleTickResult::Error) BattleFail(0xD0D0000Au);
            BattleCanonicalFp();
        });
        QueryPerformanceCounter(&end);
        if(clock) {
            kntwr_tick_clocks::End(*clock);
            clock->avoidance_us=Micro(0,frame.ticks[remainderTiming::model_cc]);
            kntwr_tick_clocks::ObserveThread(kntwr_trace.clock_thread,tid);
        }
        remainderTiming::Finish(frame,end.QuadPart);
        U bodyQuality=0;
        const uint64_t bodyTimerUs=TimerMicro(start.QuadPart,end.QuadPart,bodyQuality);
        if(timerInvocation) {
            timerBodyUs64=bodyTimerUs;
            timerBodyQuality=bodyQuality;
            timerBodyMeasurementValid=true;
            SetTimerCallRoot(start.QuadPart,end.QuadPart,true);
        }
        const U bodyUs=TimerNarrow(bodyTimerUs);
        SimRecord(start.QuadPart,end.QuadPart,tid,true);
        TraceTick(trace,modelTick,tid,bodyUs,interval,true,start.QuadPart);
        kntwr_planner_tail::Finish(trace);
        if (census && Load(&worldDestruction)==WorldIntact) { CoreSample(end.QuadPart); trace.flags|=CoreFlags(entryE,placed); }
        traced=true;
        if(Load(&worldDestruction)==WorldIntact) {
            if (unit_orders::stream) unit_orders::Observe(Address(model),modelTick);
            if (tick_digest::index) tick_digest::Observe(Address(model),modelTick,0);
            if (config.va_watch_flags&KNTWR_ENGAGE_CENSUS) kntwr_engage_census::Tick(Address(model),modelTick);
            if (config.va_watch_flags&KNTWR_FORMATION_CENSUS) kntwr_formation_census::Tick(Address(model),modelTick);
        }
    } __finally {
        remainderTiming::current=nullptr;
        coreCensus.active=false;
        if (soldierWork) row.work.search_us=Micro(0,kntwr_target_cull::EndTick());
        if (placed) SetThreadAffinityMask(GetCurrentThread(),priorAffinity);
        if (!ai2Published) Ai2TickAbort();
        AiBarrier();
        if (!traced && (config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS)) kntwr_form_residual::TickAbort(); // TraceTick never closed this invocation: discard + account its limited/formation work before the next owner can begin
        if (!traced) kntwr_army_solver_workers::TickAbort();
        if (config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) kntwr_move_census::EndTick();
        if(config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS) CaptureRankSnapshot();
        if(config.scheduling_flags&KNTWR_UNIT_UPDATE_PHASES) kntwr_unit_phases::Publish();
        if(kntwr_unit_phases::timingEnabled || ArmyBoundsRoute()) kntwr_army_samples::PublishDurations();
        tickGeneration=0;
        epochMask=0; _InterlockedExchange(&tickOwner,0);
        if(Load(&budgetReleasePending)) {
            // Yield this completed tick to the monitor exactly once instead of
            // hoping a polling sample lands in a tiny gap between busy ticks.
            SetEvent(budgetWakeEvent);
            while(Load(&budgetReleasePending) && WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0) Sleep(1);
        }
        _InterlockedDecrement(&gateDepth);
        QueryPerformanceCounter(&end);
        if (mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) kntwr_profile_tick_end(end.QuadPart);
        kntwr_grid_census_site=0;
        if (traced) PublishTrace(row,end.QuadPart,clock);
        if(timerInvocation || kntwr_timer_stream::Armed())
            PublishTimers(timerInvocation,tid,start.QuadPart,end.QuadPart,traced ? trace.duration_us : 0u,traced,!traced,!traced);
        tickInProgress=0;
    }
    return result;
}
// Scope the entire native/clone invocation, including non-profiled native fallbacks.
// Only this tick executor writes the flag; worker readers may miss one bounded window.
U __fastcall TickGate(void* model, void* edx, U a, U b) {
    const bool owned=BattleDod();
    const bool spin=(config.scheduling_flags&KNTWR_TICK_SPIN_ASSIST)!=0;
    alignas(16) unsigned char fp[512];
    if(owned) { __asm { fxsave fp } BattleCanonicalFp(); }
    if(spin) kntwr_tick_spin::TickBegin();
    U result=0;
    __try { result=TickGateBody(model,edx,a,b); }
    __finally {
        if(spin) kntwr_tick_spin::TickEnd();
        if(owned) { __asm { fxrstor fp } }
    }
    return result;
}

volatile LONG timerInstalledDispatchProbeBusy;
U timerInstalledDispatchProbePlanner,timerInstalledDispatchProbeFlag;
HANDLE timerInstalledOwnerProbeEntered,timerInstalledOwnerProbeRelease;
volatile LONG timerInstalledOwnerProbeClaimed;
U __fastcall TimerInstalledDispatchProbeTick(void*,void*,U,U) {
    if(timerInstalledOwnerProbeEntered &&
       _InterlockedCompareExchange(&timerInstalledOwnerProbeClaimed,1,0)==0) {
        SetEvent(timerInstalledOwnerProbeEntered);
        if(timerInstalledOwnerProbeRelease) WaitForSingleObject(timerInstalledOwnerProbeRelease,10000);
    }
    // Measurable body work for the explicit installed-contention oracle only;
    // normal runtime ticks never arm timerInstalledContentionProbe.
    if(Load(&timerInstalledContentionProbe)) Sleep(5);
    if(!timerInstalledDispatchProbePlanner) return 0;
    using PlannerSite=U (__thiscall*)(void*,U);
    return reinterpret_cast<PlannerSite>(&SiteCall34)(reinterpret_cast<void*>(timerInstalledDispatchProbePlanner),
                                                       timerInstalledDispatchProbeFlag);
}
extern "C" __declspec(dllexport) void __stdcall kntwr_timer_worker_pre_observation_probe_v9(HANDLE entered,HANDLE release) {
    aiTimerPreObservationEntered=entered;
    aiTimerPreObservationRelease=release;
}
extern "C" __declspec(dllexport) void __stdcall kntwr_timer_worker_admission_pause_probe_v9(HANDLE entered,HANDLE release) {
    kntwr_timer_stream::TestSetSnapshotPause(entered,release);
}
extern "C" __declspec(dllexport) void __stdcall kntwr_timer_worker_stream_stop_probe_v9() {
    kntwr_timer_stream::Stop();
}
extern "C" __declspec(dllexport) void __stdcall kntwr_timer_installed_owner_pause_probe_v9(HANDLE entered,HANDLE release) {
    timerInstalledOwnerProbeEntered=entered;
    timerInstalledOwnerProbeRelease=release;
    _InterlockedExchange(&timerInstalledOwnerProbeClaimed,0);
}
extern "C" __declspec(dllexport) void __stdcall kntwr_timer_installed_contention_scope_probe_v9(HANDLE bodyDone,HANDLE scopeRelease) {
    timerInstalledContentionBodyDone=bodyDone;
    timerInstalledContentionScopeRelease=scopeRelease;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_installed_contention_probe_v9(void* model) {
    if(!model) return 0;
    _InterlockedIncrement(&timerInstalledContentionProbe);
    U result=0;
    __try { result=TickGateBody(model,nullptr,0,0); }
    __finally { _InterlockedDecrement(&timerInstalledContentionProbe); }
    return result;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_installed_dispatch_probe_v9(void* model,void* planner,U flag) {
    if(_InterlockedCompareExchange(&timerInstalledDispatchProbeBusy,1,0)!=0 || !model) return 0;
    const U savedPrivateTick=privateTick;
    timerInstalledDispatchProbePlanner=Address(planner);
    timerInstalledDispatchProbeFlag=flag;
    privateTick=FnAddress(&TimerInstalledDispatchProbeTick);
    U result=0;
    __try { result=TickGateBody(model,nullptr,0,0); }
    __finally {
        privateTick=savedPrivateTick;
        timerInstalledDispatchProbePlanner=timerInstalledDispatchProbeFlag=0;
        _InterlockedExchange(&timerInstalledDispatchProbeBusy,0);
    }
    return result;
}
// Park outside TickRoute's guarded entry/exit IP range, without owning depth.
// Stop can therefore prove complete invocation drain while new callers wait.
void __cdecl WaitTickAdmission() {
    while(Load(&tickAdmissionClosed)) Sleep(1);
}
// ECX/EDX and both native stack arguments are passed unchanged; the native return
// value and ret 8 convention are preserved. Count the ENTIRE TickGate call,
// including foreign-model fallback and its final profiling epilogue.
//
// A TASK may already be in its native TLS helper, or have loaded the clone slot,
// when removal freezes peers. After the route closes, that resident continuation
// must run only the original tick: no config, telemetry or freed module access.
// Swap8 checks both the counter and this wrapper's entry/exit IP range while
// peers are frozen, and closes admission in that same frozen transaction.
__declspec(naked) U __fastcall TickRoute(void*, void*, U, U) {
    __asm {
        pushfd
    admission_retry:
        cmp dword ptr [tickAdmissionClosed], 0
        jne admission_wait
        lock inc dword ptr [tickRouteDepth]
        cmp dword ptr [tickAdmissionClosed], 0
        je admission_ready
        lock dec dword ptr [tickRouteDepth]
    admission_wait:
        pushad
        call WaitTickAdmission
        popad
        jmp admission_retry
    admission_ready:
        cmp dword ptr [tickRouteNativeOnly], 0
        jne native_only
        cmp dword ptr [tickRouteInstalled], 0
        je native_only
        popfd
        push ebp
        mov ebp, esp
        push dword ptr [ebp+0ch]
        push dword ptr [ebp+8]
        call TickGate
        pop ebp
        pushfd
        lock dec dword ptr [tickRouteDepth]
        popfd
        ret 8
    native_only:
        lock dec dword ptr [tickRouteDepth]
        popfd
        jmp dword ptr [nativeTickOriginalTarget]
        _emit 0x43
        _emit 0xd7
        _emit 0x8a
        _emit 0x91
        _emit 0x6e
        _emit 0x25
        _emit 0xb0
        _emit 0xfc
    }
}
volatile LONG timerInstalledRoutesProbeBusy=0;
volatile LONG timerInstalledRoutesProbeCalls=0;
volatile LONG timerInstalledControllerFallbackCalls=0;
volatile LONG timerInstalledControllerWrongTargetCalls=0;
__declspec(naked) void TimerInstalledRoutesProbeTarget() {
    __asm {
        lock inc dword ptr [timerInstalledRoutesProbeCalls]
        mov eax,1
        ret
    }
}
U __fastcall TimerInstalledControllerFallbackTarget(void*) {
    _InterlockedIncrement(&timerInstalledControllerFallbackCalls);
    return 1;
}
U __fastcall TimerInstalledControllerWrongTarget(void*) {
    _InterlockedIncrement(&timerInstalledControllerWrongTargetCalls);
    return 1;
}
__declspec(naked) U __fastcall TimerInstalledGateProbeSite5(void*) { __asm jmp SiteCall5 }
__declspec(naked) U __fastcall TimerInstalledGateProbeSite13(void*) { __asm jmp SiteCall13 }
__declspec(naked) U __fastcall TimerInstalledGateProbeSite33(void*) { __asm jmp SiteCall33 }
__declspec(naked) U __fastcall TimerInstalledGateProbeSite106(void*) {
    __asm push 0
    __asm call SiteCall106
    __asm add esp,4
    __asm ret
}
U __fastcall TimerInstalledGateRoutesProbeTick(void* manager,void*,U,U) {
    const U scenario=timerInstalledGateProbeMode&TimerInstalledGateBaseMask;
    const LONG savedBudget=Load(&budgetDisabledMask);
    const HANDLE savedAiThread=aiThread;
    const U savedAiControllerOriginal=aiControllerOriginal;
    const U savedScheduling=config.scheduling_flags;
    const U saved106=siteCallees[106];
    __try {
        if(scenario==TimerInstalledGateCollisionFallback || scenario==TimerInstalledGateLocoFallback)
            _InterlockedOr(&budgetDisabledMask,scenario==TimerInstalledGateCollisionFallback ? KNTWR_COLLIDE : KNTWR_LOCO);
        if(scenario==TimerInstalledGateControllerDispatch || scenario==TimerInstalledGateControllerRefusal)
            aiThread=reinterpret_cast<HANDLE>(1);
        if(scenario==TimerInstalledGateControllerRefusal) {
            aiControllerOriginal=(timerInstalledGateProbeMode&TimerInstalledGateWrongControllerFallbackTarget) ?
                FnAddress(&TimerInstalledControllerWrongTarget) :
                (timerInstalledGateProbeMode&TimerInstalledGateSkipControllerFallbackTarget) ?
                    FnAddress(&TimerInstalledRoutesProbeTarget) : FnAddress(&TimerInstalledControllerFallbackTarget);
        }
        if(scenario==TimerInstalledGateOwnedCollision || scenario==TimerInstalledGateOwnedLoco)
            config.scheduling_flags|=KNTWR_BATTLE_DOD;
        if(scenario==TimerInstalledGateCensus) siteCallees[106]=FnAddress(&TimerInstalledRoutesProbeTarget);
        switch(scenario) {
        case TimerInstalledGateCollisionNormal:
        case TimerInstalledGateCollisionFallback:
            TimerInstalledGateProbeSite5(manager); break;
        case TimerInstalledGateLocoNormal:
        case TimerInstalledGateLocoFallback:
            TimerInstalledGateProbeSite13(manager); break;
        case TimerInstalledGateControllerDispatch:
        case TimerInstalledGateControllerRefusal:
            TimerInstalledGateProbeSite33(manager); break;
        case TimerInstalledGateCollisionMixed:
            _InterlockedAnd(&budgetDisabledMask,~static_cast<LONG>(KNTWR_COLLIDE));
            TimerInstalledGateProbeSite5(manager);
            _InterlockedOr(&budgetDisabledMask,KNTWR_COLLIDE);
            TimerInstalledGateProbeSite5(manager);
            break;
        case TimerInstalledGateOwnedCollision:
            config.scheduling_flags|=KNTWR_BATTLE_DOD;
            TimerInstalledGateProbeSite5(manager);
            break;
        case TimerInstalledGateOwnedLoco:
            config.scheduling_flags|=KNTWR_BATTLE_DOD;
            TimerInstalledGateProbeSite13(manager);
            break;
        case TimerInstalledGateCensus:
            TimerInstalledGateProbeSite106(manager); break;
        case TimerInstalledGateBrainStage:
            reinterpret_cast<void(__thiscall*)(U)>(&SiteCall6)(world.army); break;
        default: break;
        }
    } __finally {
        siteCallees[106]=saved106;
        config.scheduling_flags=savedScheduling;
        aiThread=savedAiThread;
        aiControllerOriginal=savedAiControllerOriginal;
        _InterlockedExchange(&budgetDisabledMask,savedBudget);
    }
    return timerInstalledGateProbeBranches;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_installed_gate_routes_probe_v9(void* model,U scenario) {
    if(!model || _InterlockedCompareExchange(&timerInstalledRoutesProbeBusy,1,0)!=0 || !Load(&tickRouteInstalled)) return 0;
    const U savedPrivateTick=privateTick;
    const U savedMode=timerInstalledGateProbeMode;
    const U savedBranches=timerInstalledGateProbeBranches;
    _InterlockedExchange(&timerInstalledRoutesProbeCalls,0);
    _InterlockedExchange(&timerInstalledControllerFallbackCalls,0);
    _InterlockedExchange(&timerInstalledControllerWrongTargetCalls,0);
    timerInstalledGateProbeMode=scenario;
    timerInstalledGateProbeBranches=0;
    privateTick=FnAddress(&TimerInstalledGateRoutesProbeTick);
    U result=0;
    __try {
        result=TickRoute(model,nullptr,0,0);
        if(Load(&timerInstalledControllerFallbackCalls)) result|=TimerInstalledGateBranchControllerFallbackTarget;
        if(Load(&timerInstalledControllerWrongTargetCalls)) result|=TimerInstalledGateBranchControllerWrongTarget;
    }
    __finally {
        privateTick=savedPrivateTick;
        timerInstalledGateProbeMode=savedMode;
        timerInstalledGateProbeBranches=savedBranches;
        _InterlockedExchange(&timerInstalledRoutesProbeBusy,0);
    }
    return result;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_installed_routes_probe_v9(void* model) {
    return kntwr_timer_installed_gate_routes_probe_v9(model,TimerInstalledGateCollisionNormal);
}
bool TickRouteRange(U& begin,U& end) {
    U entry=FnAddress(&TickRoute);
    // Follow a linker incremental-jump thunk, if present; never infer a function
    // extent from the order the linker happens to place neighboring functions.
    for (U hop=0;hop<4;++hop) {
        unsigned char opcode=0; U displacement=0;
        if (!Read(entry,&opcode,1)) return false;
        if (opcode!=0xe9) break;
        if (!Read(entry+1,&displacement,4)) return false;
        const U next=entry+5+displacement;
        if (next<=entry || next-entry>0x10000u) return false;
        entry=next;
    }
    unsigned char code[128];
    if (!Read(entry,code,sizeof(code)) || code[0]!=0x9c) return false;
    for (U offset=6;offset+sizeof(kTickRouteTail)<=sizeof(code);++offset) {
        if (memcmp(code+offset,kTickRouteTail,sizeof(kTickRouteTail)) ||
            code[offset-6]!=0xff || code[offset-5]!=0x25) continue;
        U target=0;
        memcpy(&target,code+offset-4,4);
        if (target!=Address(&nativeTickOriginalTarget)) continue;
        begin=entry; end=entry+offset;
        return true;
    }
    return false;
}
bool CloseTickAdmission() {
    U begin=0,end=0;
    if(!TickRouteRange(begin,end)) { RecordError(SlotConflict,V(kNativeTickEntry)); return false; }
    _InterlockedExchange(&tickAdmissionClosed,1);
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    for(;;) {
        bool quiet=false;
        {
            const kntwr_entry_patch::Guard guard(begin,end,&tickRouteDepth);
            kntwr_entry_patch::FrozenThreads peers;
            quiet=peers.Freeze(V(kNativeTickEntry),8,guard);
        }
        if(quiet) return true;
        if(GetTickCount64()>=deadline) {
            _InterlockedExchange(&tickAdmissionClosed,0);
            RecordError(StopTimeout,V(kNativeTickEntry));
            return false;
        }
        Sleep(1);
    }
}
bool InstallTickRoute() {
    if (!(config.enabled_mask&kRouted) && !(config.scheduling_flags&KNTWR_RECORD_ARENA)) return true;
    if (Load(&tickRouteInstalled)) return true;
    U begin=0,end=0;
    const U site=V(kNativeTickEntry);
    if (!TickRouteRange(begin,end) || (nativeTickResume && nativeTickResume!=site+8)) {
        RecordError(SlotConflict,site); return false;
    }
    nativeTickResume=site+8;
    nativeTickOriginalTarget=FnAddress(&NativeTickOriginal);
    memcpy(tickRoutePatch,kNativeTickStock,8);
    tickRoutePatch[0]=0xe9;
    const U displacement=begin-site-5;
    memcpy(tickRoutePatch+1,&displacement,4);
    const kntwr_entry_patch::Guard guard(begin,end,&tickRouteDepth);
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    for (;;) {
        unsigned char current[8];
        if (!Read(site,current,8) || memcmp(current,kNativeTickStock,8)) {
            RecordError(SlotConflict,site); return false;
        }
        if (kntwr_entry_patch::Swap8(site,kNativeTickStock,tickRoutePatch,8,guard,[] {
            _InterlockedExchange(&tickRouteNativeOnly,0);
            _InterlockedExchange(&tickRouteInstalled,1);
        })) return true;
        if (GetTickCount64()>=deadline) { RecordError(StopTimeout,site); return false; }
        Sleep(1); // no peer is held while waiting for an interior instruction
    }
}
bool RemoveTickRoute() {
    if (!Load(&tickRouteInstalled)) return true;
    U begin=0,end=0;
    const U site=V(kNativeTickEntry);
    if (!TickRouteRange(begin,end)) { RecordError(SlotConflict,site); return false; }
    const kntwr_entry_patch::Guard guard(begin,end,&tickRouteDepth);
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    for (;;) {
        unsigned char current[8];
        if (!Read(site,current,8) || memcmp(current,tickRoutePatch,8)) {
            RecordError(SlotConflict,site); return false;
        }
        // This optimistic check avoids repeatedly freezing a running tick.
        // Guard rechecks depth AND pre-increment/post-decrement IPs under freeze.
        if (!Load(&tickRouteDepth) &&
            kntwr_entry_patch::Swap8(site,tickRoutePatch,kNativeTickStock,8,guard,[] {
                _InterlockedExchange(&tickRouteInstalled,0);
            })) return true;
        if (GetTickCount64()>=deadline) { RecordError(StopTimeout,site); return false; }
        Sleep(1);
    }
}
// These adjacent generated bodies contain both rel32 bindings. Capture their
// relocated bytes once from the authenticated builder, never from a restart.
bool BitmapCloneHash(uint64_t& hash) {
    const U begin=clones.entries[KNTWR_CLONE_AVOID_506C00],end=clones.entries[KNTWR_CLONE_AVOID_593BD0];
    if(!begin || end<=begin || end-Address(clones.allocation)>clones.allocation_bytes) return false;
    hash=0xCBF29CE484222325ull;
    __try {
        for(U p=begin;p<end;++p) hash=(hash^*reinterpret_cast<const unsigned char*>(p))*0x100000001B3ull;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
    return true;
}
bool BitmapRouteIntact() {
    const auto& destructor=capacityEntries[0];
    if(!destructor.installed) return true;
    unsigned char current[8];
    uint64_t hash;
    return bitmapImage==imageBase && Read(V(destructor.source),current,8) && !memcmp(current,destructor.patch,8) &&
        BitmapCloneHash(hash) && hash==bitmapCloneHash;
}
// Process-lifetime private copies, like the primary arena. Their owner
// frames participate in capacityQueryDepth, including native fallbacks.
kntwr_clone_set armyProjection;
void PrepareArmyProjection() {
    namespace phase=kntwr_unit_phases;
    phase::nativeLists=LargeBattle() ? &clones : nullptr;
    phase::widened=nullptr;
    phase::corridor::uses=phase::corridor::fallbacks=0;
    if(!LargeBattle() || !(config.scheduling_flags&KNTWR_ARMY_SAMPLES) ||
       (config.army_solver_flags&KNTWR_NO_ARMY_PROJECTION)) return;
    if(!armyProjection.allocation) {
        U bindings[KNTWR_BIND_COUNT]={};
        bindings[KNTWR_BIND_QUERY_DEPTH]=Address(&capacityQueryDepth);
        bindings[KNTWR_BIND_NEIGHBOR_FAILURE]=FnAddress(&FailCollisionCapacity);
        const auto routes=phase::ProjectionRoutes();
        const U error=kntwr_build_army_projection(&clones,imageBase,bindings,&routes,&armyProjection);
        if(error) { RecordError(CloneError,error); return; }
    }
    phase::imageDelta=delta;
    phase::widened=&armyProjection;
}
// 52193F destroys the unit's embedded tracker before recycling its storage.
// Retire that exact bitmap, then resume 521A10 at the test of its dirty vector.
void __fastcall ReleaseTrackerBank(const U* bitmap) {
    kntwr_query_identity::Release(bitmap);
}
__declspec(naked) void __fastcall DestroyTracker(void*,void*) {
    __asm {
        push esi
        mov esi,ecx
        lock inc dword ptr [capacityEntryDepth]
        lea ecx,[esi+20h]
        call ReleaseTrackerBank
        lock dec dword ptr [capacityEntryDepth]
        mov eax,[esi+2030h]
        mov ecx,dword ptr [delta]
        add ecx,0521A19h
        jmp ecx
    }
}
bool PeersOutsideCapacityEntries(const kntwr_entry_patch::FrozenThreads& peers,bool installing=false) {
    for(U p=0;p<peers.count;++p) {
        CONTEXT context{}; context.ContextFlags=CONTEXT_CONTROL;
        if(!GetThreadContext(peers.handles[p],&context)) return false;
        if(context.Eip-Address(armyProjection.allocation)<armyProjection.allocation_bytes) return false;
        for(const CapacityEntry& entry:capacityEntries) if(entry.installed || (installing && (!entry.highOnly || LargeBattle()))) {
            const U site=V(entry.source);
            if(context.Eip>=site && context.Eip<site+entry.span) return false;
        }
    }
    return true;
}
// These entries protect native callers as well as private-clone callers. The
// low-domain clone paths preserve native behavior; no feature opt-out removes
// full-identity deduplication or the pre-write capacity checks.
// Publish and restore as one frozen transaction: the retained-list writer must
// never run with a stock reader, even on a later entry's preflight failure.
enum class CapacitySwap { Done, Busy, Refused };
CapacitySwap TrySwapCapacityEntries(bool install) {
    constexpr U count=_countof(capacityEntries);
    LONG64 before[count]{},after[count]{};
    DWORD protections[count]{};
    bool selected[count]{}, writable[count]{};
    bool any=false;
    for(U i=0;i<count;++i) {
        CapacityEntry& entry=capacityEntries[i];
        // Publication commits the destructor for process lifetime, even if a
        // subsequent slot fails before we have observed the first allocation.
        if(entry.installed==install || (install && entry.highOnly && !LargeBattle()) ||
           (!install && entry.clone==KNTWR_CLONE_AVOID_51F150)) continue;
        selected[i]=any=true;
        if(install) {
            if(entry.source==0x7F1ED0) {
                const U tlsIndex=V(0x1841BB8);
                memcpy(entry.stock+1,&tlsIndex,4);
            }
            memcpy(entry.patch,entry.stock,8);
            entry.patch[0]=0xe9;
            const auto& arena=entry.clone==KNTWR_CLONE_NEIGHBOR_7CFA50 && kntwr_unit_phases::widened ?
                armyProjection : clones;
            const U target=entry.source==0x521A10 ? FnAddress(&DestroyTracker) : arena.entries[entry.clone];
            const U relative=target-V(entry.source)-5;
            memcpy(entry.patch+1,&relative,4);
        }
        memcpy(&before[i],install ? entry.stock : entry.patch,8);
        memcpy(&after[i],install ? entry.patch : entry.stock,8);
    }
    if(!any) return CapacitySwap::Done;
    const kntwr_entry_patch::Guard guard(Address(clones.allocation),
        Address(clones.allocation)+clones.allocation_bytes,&capacityQueryDepth);
    kntwr_entry_patch::FrozenThreads peers;
    if(!peers.Freeze(0,0,guard) || Load(&capacityEntryDepth) || !PeersOutsideCapacityEntries(peers,install))
        return CapacitySwap::Busy;
    uint64_t hash;
    if(!BitmapRouteIntact() || (install && LargeBattle() && (!BitmapCloneHash(hash) || hash!=bitmapCloneHash))) {
        RecordError(SlotConflict,V(0x51F150)); return CapacitySwap::Refused;
    }
    // A native callback can publish a list after the monitor's pre-stop check.
    if(!install && kntwr_unit_neighbors::HasOwners()) {
        RecordError(CapacityError,0xCA140001u);
        return CapacitySwap::Refused;
    }
    U bad=0;
    for(U i=0;i<count;++i) if(selected[i]) {
        auto* site=reinterpret_cast<volatile LONG64*>(V(capacityEntries[i].source));
        LONG64 current;
        if(!Read(Address(site),&current,sizeof(current)) || current!=before[i]) {
            bad=SlotConflict; RecordError(bad,Address(site)); break;
        }
        writable[i]=VirtualProtect(const_cast<LONG64*>(site),8,PAGE_EXECUTE_READWRITE,&protections[i])!=FALSE;
        if(!writable[i]) { bad=SlotProtection; RecordError(bad,Address(site)); break; }
    }
    U changed=0;
    if(!bad) for(;changed<count;++changed) if(selected[changed]) {
        auto* site=reinterpret_cast<volatile LONG64*>(V(capacityEntries[changed].source));
        if(_InterlockedCompareExchange64(site,after[changed],before[changed])!=before[changed]) {
            bad=SlotConflict; RecordError(bad,Address(site)); break;
        }
    }
    if(bad) for(U n=changed;n;--n) if(selected[n-1]) {
        auto* site=reinterpret_cast<volatile LONG64*>(V(capacityEntries[n-1].source));
        if(_InterlockedCompareExchange64(site,before[n-1],after[n-1])!=after[n-1])
            BattleFail(0xCA170001u); // a mixed reader/writer set cannot resume
    }
    // Multiple entries can share a page: unwind the nested protections in reverse.
    for(U n=count;n;--n) if(writable[n-1]) {
        void* site=reinterpret_cast<void*>(V(capacityEntries[n-1].source));
        DWORD ignored;
        VirtualProtect(site,8,protections[n-1],&ignored);
        FlushInstructionCache(GetCurrentProcess(),site,8);
    }
    if(bad) return CapacitySwap::Refused;
    for(U i=0;i<count;++i) if(selected[i]) {
        CapacityEntry& entry=capacityEntries[i];
        entry.installed=install;
        if(entry.neighbor) kntwr_army_private::BindNeighborEntry(entry.clone,install ? entry.patch : nullptr);
    }
    if(install) _InterlockedOr(&bitmapMode,kBitmapHooks);
    else _InterlockedExchange(&bitmapMode,0);
    return CapacitySwap::Done;
}
bool SwapCapacityEntries(bool install) {
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    for(;;) {
        const CapacitySwap result=TrySwapCapacityEntries(install);
        if(result!=CapacitySwap::Busy) return result==CapacitySwap::Done;
        if(GetTickCount64()>=deadline) { RecordError(StopTimeout,0xCA170001u); return false; }
        Sleep(1);
    }
}
U* __cdecl CapacityRetainNeighbors(U owner,U* source,U operation) {
    // The generated root keeps capacityQueryDepth claimed across this call.
    U* list=kntwr_unit_neighbors::Retain(owner,source,operation);
    if(!list) FailCollisionCapacity(0xCA160001u);
    return list;
}
void* __cdecl AllocateModelBitmap(U model,U bytes) {
    _InterlockedIncrement(&capacityEntryDepth);
    void* result=nullptr;
    __try {
        const LONG mode=Load(&bitmapMode);
        if(mode==(kBitmapHooks|kBitmapPermit) && bytes==kntwr_contact::kStockAvoidBitsetBytes)
            result=kntwr_contact::TryIssueAvoidBitset(model);
        if(!result) {
            if(mode&kBitmapHooks) result=kntwr_contact::AllocBitset(bytes);
            else {
                // A parked clone still runs the enlarged native memset. No
                // stopped-generation registration, trailer or callbacks.
                using Alloc=void* (__cdecl*)(U);
                result=reinterpret_cast<Alloc>(bitmapImage-kPreferred+0x10D3140)(kntwr_contact::kAvoidBitsetBytes);
            }
        }
    } __finally { _InterlockedDecrement(&capacityEntryDepth); }
    return result;
}
__declspec(naked) void* __cdecl CapacityModelAllocate(U) {
    __asm {
        push dword ptr [esp+4]
        push esi
        call AllocateModelBitmap
        add esp,8
        ret
    }
}
void __cdecl CapacityFree(void* block,U bytes) {
    _InterlockedIncrement(&capacityEntryDepth);
    __try {
        kntwr_contact::FreeBitset(block,bytes,(Load(&bitmapMode)&kBitmapHooks) ? 0 : bitmapImage-kPreferred+0x126E016);
    }
    __finally { _InterlockedDecrement(&capacityEntryDepth); }
}
U privateSystemBody=0;
__declspec(naked) void __fastcall PrivateSystemBody(void*,void*) {
    __asm {
        sub esp,38h
        push ebx
        mov ebx,ecx
        jmp dword ptr [privateSystemBody]
    }
}
// The entry's PUSHAD/PUSHFD image stays on its own stack until final return.
// Only this pointer and the aligned full FXSAVE image cross the C++ boundary;
// nested SYSTEM destruction therefore needs neither TLS nor shared scratch.
struct alignas(16) SystemDestructionCpu {
    unsigned char fx[512];
    U* registers;
};
static_assert(offsetof(SystemDestructionCpu,registers)==512,"SYSTEM CPU frame layout");
// Restore native input only at the actual body call. The separate C++ bridge
// frame keeps its nonvolatile registers even when the native body changes them.
// On return, capture native output BEFORE CLD/FP normalization/bookkeeping.
__declspec(naked) void __cdecl CallSystemDestructionBody(
    SystemDestructionCpu*,kntwr_arena_release::SystemDestroyCall) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        mov eax,[esp+20]
        mov edx,[esp+24]
        push eax
        push edx
        mov ecx,[eax+512]
        fxrstor [eax]
        push dword ptr [ecx+32]
        push dword ptr [ecx+28]
        push dword ptr [ecx+24]
        push dword ptr [ecx+20]
        push dword ptr [ecx+16]
        push dword ptr [ecx+12]
        push dword ptr [ecx+8]
        push dword ptr [ecx+4]
        push dword ptr [ecx]
        popad
        popfd
        call dword ptr [esp]
        pushfd
        pushad
        cld
        mov eax,[esp+40]
        fxsave [eax]
        mov edi,[eax+512]
        mov esi,esp
        mov ecx,9
        rep movsd
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp,4
        add esp,44
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
void InvokeSystemDestruction(void* system,void*,kntwr_arena_release::SystemDestroyCall body,
                             SystemDestructionCpu* cpu) {
    // Only the original entry passes a null body and owns the arena gate claim.
    const bool originalEntry=!body;
    _InterlockedIncrement(&capacityEntryDepth);
    __try {
        const U root=Address(system),model=WordOrZero(root+8),capturedGeneration=generation;
        const bool matching=root && model && root==world.root && model==world.model &&
            WordOrZero(model)==root;
        const bool ownsTransition=matching &&
            _InterlockedCompareExchange(&worldDestruction,WorldDestroying,WorldIntact)==WorldIntact;
        const std::uint64_t incarnation=BattleDod() ? kntwr_native_view::RetireSystem(root) : 0;
        if(!body) body=reinterpret_cast<kntwr_arena_release::SystemDestroyCall>(
            static_cast<uintptr_t>(kntwr_arena_release::OriginalSystemBodyCallAddress()));
        CallSystemDestructionBody(cpu,body); // one native body/prologue; no task/join duplication
        kntwr_record_arena::EndSystem(root);
        if(ownsTransition && generation==capturedGeneration && world.root==root && world.model==model)
            _InterlockedExchange(&worldDestruction,WorldDestroyed);
        if(incarnation) kntwr_native_view::EndSystem(root,incarnation);
    } __finally {
        // Exceptional native exit bypasses the bridge's normal ABI reset.
        // Leave WorldDestroying resident, but always release this entry depth.
        __asm {
            cld
            fninit
            push 1F80h
            ldmxcsr [esp]
            add esp,4
        }
        _InterlockedDecrement(&capacityEntryDepth);
        if(originalEntry) kntwr_arena_release::EndOriginalSystemObservation();
    }
}
// Save before ANY C++ code, including original-target resolution. The native
// body's output replaces the entry image, so post-bookkeeping cannot change
// EAX, flags (including DF), any other GPR, or x87/MXCSR/XMM state seen by caller.
#define SYSTEM_DESTRUCTION_ENTRY(name,body) \
    __declspec(naked) void __fastcall name(void*,void*) { \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp,esp \
        __asm sub esp,528 \
        __asm and esp,-16 \
        __asm fxsave [esp] \
        __asm mov dword ptr [esp+512],ebp \
        __asm cld \
        __asm fninit \
        __asm push 1F80h \
        __asm ldmxcsr [esp] \
        __asm add esp,4 \
        __asm mov eax,esp \
        __asm push eax \
        __asm push body \
        __asm push dword ptr [ebp+20] \
        __asm push dword ptr [ebp+24] \
        __asm call InvokeSystemDestruction \
        __asm add esp,16 \
        __asm fxrstor [esp] \
        __asm mov esp,ebp \
        __asm popad \
        __asm popfd \
        __asm ret \
    }
SYSTEM_DESTRUCTION_ENTRY(OriginalSystemDestruction,0)
SYSTEM_DESTRUCTION_ENTRY(PrivateSystemDestruction,offset PrivateSystemBody)
#undef SYSTEM_DESTRUCTION_ENTRY
U CapacityDestroyWorld(void* receiver,void* edx,U flags,U rootOffset,U clone) {
    _InterlockedIncrement(&capacityEntryDepth);
    const U root=WordOrZero(Address(receiver)+rootOffset);
    const U model=WordOrZero(root+8), capturedGeneration=generation;
    const bool matching=root && model && root==world.root && model==world.model &&
        WordOrZero(model)==root;
    const bool ownsTransition=matching &&
        _InterlockedCompareExchange(&worldDestruction,WorldDestroying,WorldIntact)==WorldIntact;
    U result=0;
    const std::uint64_t viewIncarnation=BattleDod() ? kntwr_native_view::RetireSystem(root) : 0;
    __try {
        using Destroy=U (__fastcall*)(void*,void*,U);
        result=reinterpret_cast<Destroy>(clones.entries[clone])(receiver,edx,flags);
        // The clone includes the existing native pending-TBB join, the model
        // destructor (bitmap free BEFORE G destruction), and native sized frees.
        // An exception leaves WorldDestroying resident, never a false completion.
        if(ownsTransition && generation==capturedGeneration &&
           world.root==root && world.model==model)
            _InterlockedExchange(&worldDestruction,WorldDestroyed);
        if(viewIncarnation) kntwr_native_view::EndSystem(root,viewIncarnation);
    } __finally { _InterlockedDecrement(&capacityEntryDepth); }
    return result;
}
U __fastcall CapacityDestroyOwner(void* receiver,void* edx,U flags) {
    return CapacityDestroyWorld(receiver,edx,flags,0x14,KNTWR_CLONE_AVOID_5ACEC0);
}
U __fastcall CapacityDestroyContainer(void* receiver,void* edx,U flags) {
    return CapacityDestroyWorld(receiver,edx,flags,0xC80E4,KNTWR_CLONE_AVOID_5ACE90);
}
U __cdecl CapacityQuerySeen(const U* bitmap,U serial,U mark) {
    _InterlockedIncrement(&capacityEntryDepth);
    U result=0;
    __try { result=kntwr_query_seen(bitmap,serial,mark); }
    __finally { _InterlockedDecrement(&capacityEntryDepth); }
    return result;
}
void __cdecl CapacityCreation(U context) {
    _InterlockedIncrement(&capacityEntryDepth);
    __try { kntwr_contact::CheckCreationSerial(context); }
    __finally { _InterlockedDecrement(&capacityEntryDepth); }
}
void __cdecl CapacityWrite(U group,U agent) {
    _InterlockedIncrement(&capacityEntryDepth);
    __try { kntwr_contact::CheckAvoidWrite(group,agent); }
    __finally { _InterlockedDecrement(&capacityEntryDepth); }
}
bool TryCapacityManager(U manager,LONG ownedHelpers,LONG ownedCalls) {
    void* next=reinterpret_cast<void*>(manager);
    if(InterlockedCompareExchangePointer(&kntwr_query_identity::manager,nullptr,nullptr)==next) return true;
    const kntwr_entry_patch::Guard guard(Address(clones.allocation),
        Address(clones.allocation)+clones.allocation_bytes,nullptr);
    kntwr_entry_patch::FrozenThreads peers;
    if(!peers.Freeze(0,0,guard) || Load(&capacityQueryDepth)!=ownedCalls ||
       Load(&capacityEntryDepth)!=ownedHelpers || !PeersOutsideCapacityEntries(peers)) return false;
    kntwr_query_identity::SetManager(next); // frozen zero readers, apart from this creating call
    return true;
}
bool CapacityCallsQuiet() {
    const kntwr_entry_patch::Guard guard(Address(clones.allocation),
        Address(clones.allocation)+clones.allocation_bytes,&capacityQueryDepth);
    kntwr_entry_patch::FrozenThreads peers;
    return peers.Freeze(0,0,guard) && !Load(&capacityEntryDepth) && PeersOutsideCapacityEntries(peers);
}
void __cdecl CapacitySchema(U manager) {
    _InterlockedIncrement(&capacityEntryDepth);
    __try {
        if(!TryCapacityManager(manager,1,1)) FailCollisionCapacity(0xCA170002u);
        kntwr_exclusion_identity::CheckBeforeCreation(manager);
    }
    __finally { _InterlockedDecrement(&capacityEntryDepth); }
}
bool Epoch(U feature) { return static_cast<U>(Load(&tickOwner))==GetCurrentThreadId() && (epochMask & feature)!=0; }
struct PhaseTimer {
    U index, quality; LARGE_INTEGER begin; bool metrics;
    uint16_t treeNode, treeParent;
    explicit PhaseTimer(U i) : index(i), quality(0), begin{}, metrics(TimerMetricsActive()) {
        EnterTimerCallNode(110+i,treeNode,treeParent);
        if(!QueryPerformanceCounter(&begin)) {
            begin.QuadPart=-1;
            if(metrics) quality|=KNTWR_TIMER_QUALITY_CLOCK_INVALID;
        }
    }
    ~PhaseTimer() {
        LARGE_INTEGER now{};
        if(!QueryPerformanceCounter(&now)) {
            now.QuadPart=-1;
            if(metrics) quality|=KNTWR_TIMER_QUALITY_CLOCK_INVALID;
        }
        if(remainderTiming::current) remainderTiming::current->covered+=now.QuadPart-begin.QuadPart;
        LeaveTimerCallNode(treeNode,treeParent,begin.QuadPart,now.QuadPart);
        U conversionQuality=0;
        const uint64_t us=TimerMicro(begin.QuadPart,now.QuadPart,conversionQuality);
        if(!TimerSaturatingAdd(phaseUs[index],us) && metrics) quality|=KNTWR_TIMER_QUALITY_OVERFLOW;
        if(metrics) {
            quality|=conversionQuality;
            if(!TimerSaturatingIncrement(phaseHits[index])) quality|=KNTWR_TIMER_QUALITY_OVERFLOW;
            phaseQuality[index]|=quality;
        }
    }
};
U TimerCallTreePhaseProbe() {
    U failures=0;
    uint64_t invocation=0;
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    {
        PhaseTimer manager(0);
        TimerCallTreeProbeEnter(0);
        {
            PhaseTimer path(2);
            TimerCallTreeProbeEnter(1); LeaveSite(0);
        }
        TimerCallTreeProbeEnter(3); LeaveSite(0);
        LeaveSite(0);
    }
    { PhaseTimer ballistics(1); TimerCallTreeProbeEnter(1); LeaveSite(0); }
    if(timerTree.count!=8 || timerTree.current || timerTree.depth ||
       timerTree.nodes[1].site!=110 || timerTree.nodes[1].parent!=0 ||
       timerTree.nodes[2].parent!=1 || timerTree.nodes[3].site!=112 || timerTree.nodes[3].parent!=2 ||
       timerTree.nodes[4].parent!=3 || timerTree.nodes[5].parent!=2 ||
       timerTree.nodes[6].site!=111 || timerTree.nodes[6].parent!=0 || timerTree.nodes[7].parent!=6 ||
       phaseHits[0]!=1 || phaseHits[1]!=1 || phaseHits[2]!=1) failures|=0x10000;
    { PhaseTimer invalid(0); invalid.begin.QuadPart=LLONG_MAX; }
    SetTimerBodyMeasurement(100,200,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,true,false,false);
    kntwr_timer_frame_view_v9 view{};
    const unsigned char* frame=TimerProbeFindInvocation(invocation,view);
    if(!frame || !(timerTree.nodes[1].flags&KNTWR_TIMER_CALL_NODE_CLOCK_INVALID) ||
       !(phaseQuality[0]&KNTWR_TIMER_QUALITY_CLOCK_INVALID) ||
       TimerProbeU32(frame+KNTWR_TIMER_FRAME_CURRENT_BYTES+32)!=0) failures|=0x10000;
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    {
        PhaseTimer manager(0);
        for(U i=0;i<63;++i) TimerCallTreeProbeEnter(0);
        TimerCallTreeProbeEnter(1);
        if(siteDepth!=64 || siteStack[63].treeNode!=kTimerCallDepthSkipped || timerTree.count!=65 ||
           !(timerTree.nodes[64].flags&KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW) || siteBypass[1]) failures|=0x20000;
        { PhaseTimer skipped(1); }
        LeaveSite(0);
        for(U i=0;i<63;++i) LeaveSite(0);
    }
    if(timerTree.depth || timerTree.current) failures|=0x20000;
    SetTimerBodyMeasurement(100,200,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,true,false,false);
    _InterlockedExchange(&tickOwner,0);
    AcquireTickOwnerTimerState(GetCurrentThreadId(),invocation);
    for(U path=0;path<128;++path) {
        for(U depth=0;depth<8;++depth) TimerCallTreeProbeEnter((path>>depth)&1u);
        for(U depth=0;depth<8;++depth) LeaveSite(0);
    }
    const U refused=timerTree.nodes[0].refused_direct_entries;
    {
        PhaseTimer unrecorded(0);
        TimerCallTreeProbeEnter(2);
        { PhaseTimer descendant(2); }
        LeaveSite(0);
    }
    if(timerTree.count!=356 || timerTree.nodes[0].refused_direct_entries!=refused+1 ||
       timerTree.nodes[0].flags&KNTWR_TIMER_CALL_NODE_OPEN_UNRECORDED ||
       timerTree.depth || timerTree.current || timerTree.refusedDepth) failures|=0x40000;
    timerTree.nodes[0].refused_direct_entries=UINT32_MAX;
    { PhaseTimer saturated(1); }
    if(timerTree.nodes[0].refused_direct_entries!=UINT32_MAX ||
       !(timerTree.nodes[0].flags&KNTWR_TIMER_CALL_NODE_SATURATED)) failures|=0x40000;
    SetTimerBodyMeasurement(100,200,true);
    kntwr_publish_timers_impl(invocation,GetCurrentThreadId(),100,200,0,true,false,false);
    _InterlockedExchange(&tickOwner,0);
    return failures;
}
U __fastcall FormationGate(void* manager) {
    PhaseTimer timer(0);
    // The MANAGER clone route carries the timed sites, including the planner gate (site 34): every feature that lives behind a
    // site must take it, not only profiling. (Shipping `ai` without `profile` was inert before this line included KNTWR_AI_ASYNC.)
    const U target=Epoch(KNTWR_FORMATION) ? formHook :
        Epoch(kManagerRouted) ? clones.entries[KNTWR_CLONE_MANAGER] : V(0x580640);
    return reinterpret_cast<Manager>(target)(manager);
}
void __fastcall PathGate(void* pf) {
    PhaseTimer timer(2);
    reinterpret_cast<Scheduler>(Epoch(KNTWR_PATH) ? pathHook : V(0x81a2c0))(pf);
}
U __fastcall BallisticGate(void* manager) {
    PhaseTimer timer(1);
    return reinterpret_cast<Manager>(Epoch(KNTWR_BALLISTICS) && Address(manager)==world.projectiles ? privateManager : V(0x6f6bc0))(manager);
}

bool LoadModule(Module& module, const char* init, const char* stop, const char* state, U feature, U busy) {
    module.init=reinterpret_cast<Init>(Export(init)); module.stop=reinterpret_cast<Init>(Export(stop));
    module.state=reinterpret_cast<volatile U*>(Export(state)); module.feature=feature; module.busy=busy;
    return module.init && module.stop && module.state;
}
bool LoadEntries() {
    if (!LoadModule(formation,"nfr_initialize","nfr_stop","nfr_state",KNTWR_FORMATION,NFR_E_BUSY) ||
        !LoadModule(query,"nqc_initialize","nqc_stop","nqc_state",KNTWR_BALLISTICS,NQC_E_BUSY) ||
        !LoadModule(path,"npr_initialize","npr_stop","npr_state",KNTWR_PATH,NPR_E_BUSY)) return false;
    pathStorage=reinterpret_cast<volatile U*>(Export("npr_storage_bytes"));
    formationDiag=reinterpret_cast<volatile U*>(Export("nfr_diag"));
    pathHook=Export("npr_scheduler_hook"); formHook=Export("nfr_manager_hook");
    return pathStorage && pathHook && formHook;
}
// The S0 row is shared with --brain-locality (mutually exclusive): the configured feature's module fills it.
void SnapshotBrainRow() {
    if (config.enabled_mask&KNTWR_SOLDIER_TAIL) {
        kntwr_soldier_tail::Snapshot(kntwr_state.soldier_tail_words,kntwr_state.soldier_heavy_words,
                                     kntwr_state.soldier_watcher_words,kntwr_state.soldier_batch_words,
                                     kntwr_state.soldier_compact_words,kntwr_state.soldier_melee_words,
                                     kntwr_state.soldier_path_words,kntwr_state.soldier_burst_words,
                                     kntwr_state.soldier_window_words,kntwr_state.soldier_ordered_words,
                                     kntwr_state.soldier_recovery_words,kntwr_state.soldier_gate_words,
                                     kntwr_state.soldier_detail_words,kntwr_state.soldier_row_words,kntwr_state.soldier_link_words);
        kntwr_soldier_tail::NodeSnapshot(kntwr_state.soldier_node_words);
    }
    U* row=const_cast<U*>(kntwr_state.brain_s0_words);
    if (config.brain_flags&KNTWR_BRAIN_LOCALITY) kntwr_brain_locality::Snapshot(row);
    else kntwr_brain_s0::Snapshot(row);
}
// --brain-unit-*: the shared header, the fatigue half and the posture/engage half of brain_unit_policy_words. Only the halves
// whose feature is configured are published (every other word stays zero from the activation reset).
void SnapshotUnitPolicy() {
    if (!(config.brain_flags&kUnitBrainBits)) return;
    U words[KNTWR_BRAIN_UNIT_POLICY_WORDS]={};
    kntwr_unit_policy::Snapshot(words);
    if (config.brain_flags&KNTWR_BRAIN_UNIT_FATIGUE) kntwr_unit_fatigue::Snapshot(words+kntwr_unit_policy::kFatigueBase);
    if (config.brain_flags&(KNTWR_BRAIN_UNIT_POSTURE|KNTWR_BRAIN_UNIT_ENGAGE))
        kntwr_unit_posture_engage::Snapshot(words+kntwr_unit_policy::kPolicyBase);
    for (U i=0;i<KNTWR_BRAIN_UNIT_POLICY_WORDS;++i) kntwr_state.brain_unit_policy_words[i]=words[i];
}
// --army-storm-census: the module row with the profile gate's admitted/rejected sampler counters; all zero without the census.
void SnapshotArmyStorm() {
    U words[KNTWR_ARMY_STORM_WORDS];
    kntwr_army_storm::Snapshot(words,kntwr_profile_storm_admitted,kntwr_profile_storm_rejected);
    for (U i=0;i<KNTWR_ARMY_STORM_WORDS;++i) kntwr_state.army_storm_words[i]=words[i];
}
// --army-solver-memo/-shadow: the module row (all zero without the bits).
void SnapshotArmySolver() {
    static_assert(kntwr_army_regroup::kWords==KNTWR_ARMY_REGROUP_WORDS);
    kntwr_army_regroup::Snapshot(kntwr_state.army_regroup_words);
    kntwr_army_solver::QueuePackSnapshot(kntwr_state.queue_pack_words);
    kntwr_army_queue_slots::Snapshot(kntwr_state.army_queue_words);
    kntwr_army_samples::Snapshot(kntwr_state.army_sample_words);
    static_assert(kntwr_army_samples::TailWords==KNTWR_ARMY_TAIL_WORDS);
    kntwr_army_samples::SnapshotTail(kntwr_state.army_tail_words);
    static_assert(kntwr_army_samples::ProjectionWords==KNTWR_ARMY_PROJECTION_WORDS);
    for (U i=0;i<KNTWR_ARMY_PROJECTION_WORDS;++i)
        kntwr_state.army_projection_words[i]=kntwr_army_samples::projection[i].load(std::memory_order_relaxed);
    kntwr_state.army_corridor_words[0]=kntwr_unit_phases::corridor::uses.load(std::memory_order_relaxed);
    kntwr_state.army_corridor_words[1]=kntwr_unit_phases::corridor::fallbacks.load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::costs)==KNTWR_ARMY_COST_WORDS);
    for (U i=0;i<KNTWR_ARMY_COST_WORDS;++i)
        kntwr_state.army_cost_words[i]=kntwr_army_samples::costs[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::stageWords)==KNTWR_ARMY_SETTLED_WORDS);
    for (U i=0;i<KNTWR_ARMY_SETTLED_WORDS;++i)
        kntwr_state.army_settled_words[i]=kntwr_army_samples::stageWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::issueWords)==KNTWR_ARMY_ISSUE_WORDS);
    for (U i=0;i<KNTWR_ARMY_ISSUE_WORDS;++i)
        kntwr_state.army_issue_words[i]=kntwr_army_samples::issueWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::destinationWords)==KNTWR_ARMY_DESTINATION_WORDS);
    for (U i=0;i<KNTWR_ARMY_DESTINATION_WORDS;++i)
        kntwr_state.army_destination_words[i]=kntwr_army_samples::destinationWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::ringWords)==KNTWR_ARMY_RING_WORDS);
    for (U i=0;i<KNTWR_ARMY_RING_WORDS;++i)
        kntwr_state.army_ring_words[i]=kntwr_army_samples::ringWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::farWords)==KNTWR_ARMY_FAR_WORDS);
    for (U i=0;i<KNTWR_ARMY_FAR_WORDS;++i)
        kntwr_state.army_far_words[i]=kntwr_army_samples::farWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::lazyWords)==KNTWR_ARMY_LAZY_WORDS);
    for (U i=0;i<KNTWR_ARMY_LAZY_WORDS;++i)
        kntwr_state.army_lazy_words[i]=kntwr_army_samples::lazyWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::burstWords)==KNTWR_ARMY_BURST_WORDS);
    for (U i=0;i<KNTWR_ARMY_BURST_WORDS;++i)
        kntwr_state.army_burst_words[i]=kntwr_army_samples::burstWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_army_samples::regenWords)==KNTWR_ARMY_GENERATION_WORDS);
    for (U i=0;i<KNTWR_ARMY_GENERATION_WORDS;++i)
        kntwr_state.army_generation_words[i]=kntwr_army_samples::regenWords[i].load(std::memory_order_relaxed);
    static_assert(_countof(kntwr_unit_phases::generation::words)==KNTWR_ARMY_GENERATOR_TRACE_WORDS);
    for(U i=0;i<KNTWR_ARMY_GENERATOR_TRACE_WORDS;++i)
        kntwr_state.army_generator_trace[i]=kntwr_unit_phases::generation::words[i].load(std::memory_order_relaxed);
    static_assert(kntwr_unit_phases::generation::ObjectiveWords==KNTWR_ARMY_OBJECTIVE_WORDS);
    for(U i=0;i<KNTWR_ARMY_OBJECTIVE_WORDS;++i)
        kntwr_state.army_objective_words[i]=kntwr_unit_phases::generation::totals[i].load(std::memory_order_relaxed);
    static_assert(kntwr_army_samples::PolicyCounters+2==KNTWR_ARMY_POLICY_WORDS);
    static_assert(kntwr_army_samples::CompactWords==KNTWR_ARMY_COMPACT_WORDS);
    for (U i=0;i<KNTWR_ARMY_COMPACT_WORDS;++i)
        kntwr_state.army_compact_words[i]=kntwr_army_samples::compactWords[i].load(std::memory_order_relaxed);
    for (U i=0;i<kntwr_army_samples::PolicyCounters;++i)
        kntwr_state.army_policy_words[i]=kntwr_army_samples::policyCounters[i].load(std::memory_order_relaxed);
    kntwr_state.army_policy_words[5]=kntwr_unit_phases::corridor::objectiveStorage;
    // The aligned 790C70 body (including its five local switch fixups)
    // plus 798800 and the authenticated outer and row-loop copies.
    kntwr_state.army_policy_words[6]=(kntwr_unit_phases::widened ? 0x3F0u : 0u)+kntwr_unit_phases::generation::CodeSize();
    U words[KNTWR_ARMY_SOLVER_WORDS];
    if(config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS) {
        const U sequence=rankSnapshotSequence.load(std::memory_order_acquire);
        if(sequence&1u) return; // retain the last complete status row during publication
        for(U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) words[i]=rankSnapshot[i].load(std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_acquire);
        if(sequence!=rankSnapshotSequence.load(std::memory_order_relaxed)) return;
    } else {
        kntwr_army_solver::Snapshot(words);
        kntwr_army_solver_workers::Snapshot(words+KNTWR_ARMY_SOLVER_WORKER_BASE);
    }
    for (U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) kntwr_state.army_solver_words[i]=words[i];
}
// --army-storm-census: the formation residual row (all zero without the census; kntwr_form_residual::Snapshot is a memcpy).
void SnapshotArmyResidual() {
    kntwr_form_residual::Snapshot(const_cast<U*>(kntwr_state.army_residual_words));
}
void SnapshotAiCtrl() {
    volatile U* row=kntwr_state.ai_ctrl_reuse_words;
    static_assert(kntwr_ai_ctrl::kAWords==16 && kntwr_target_cull::kWords==4 && kntwr_retarget_jitter::kWords==4 &&
                  kntwr_claim_once::kWords==KNTWR_AI_CTRL_REUSE_WORDS-24, "AI reuse row: batch, cull, jitter, claim");
    kntwr_ai_ctrl::Snapshot(row);
    if (config.ai_ctrl_flags&(KNTWR_AI_TARGET_CULL_SHADOW|KNTWR_AI_TARGET_CULL)) kntwr_target_cull::Snapshot(row+16);
    if (config.ai_ctrl_flags&KNTWR_AI_RETARGET_JITTER) {
        kntwr_retarget_jitter::Snapshot(row+20);
        row[20] += kntwr_state.soldier_melee_words[2*KNTWR_MELEE_uses];
    }
    kntwr_claim_once::Snapshot(row+24);
    static_assert(kntwr_ai_ctrl_geometry::kStatusWords==KNTWR_AI_CTRL_GEOMETRY_WORDS, "geometry snapshot fills its own row");
    kntwr_ai_ctrl_geometry::FillStatus(const_cast<U*>(kntwr_state.ai_ctrl_geometry_words));
    kntwr_ai_ctrl_geometry::ScoreCounts(kntwr_state.ai_ctrl_score_words);
    kntwr_ai_ctrl_geometry::ScoreRunCounts(kntwr_state.ai_score_run_words);
    kntwr_ai_ctrl_geometry::ScoreTermCounts(kntwr_state.ai_score_terms_words);
    kntwr_ai_ctrl_geometry::ScoreRangeCounts(kntwr_state.contact_batch_words+5);
    kntwr_ai_ctrl::RosterCounts(kntwr_state.contact_batch_words+7);
    kntwr_ai_ctrl_phases::Snapshot(kntwr_state.ai_ctrl_score_words);
    static_assert(kntwr_prepass::kCensusWords==KNTWR_AI_PREPASS_CENSUS_WORDS, "census snapshot writes exactly the status row");
    kntwr_prepass::CensusSnapshot(kntwr_state.ai_prepass_census_words); // --ai-prepass-*: same three poll/stop sites; all zero without the flags
    static_assert(kntwr_poly::kWords==KNTWR_AI_POLY_WORDS && kntwr_record_test::kWords==KNTWR_AI_RECORD_TEST_WORDS, "poly + record-test rows fill the prepass status row");
    for (U i=0;i<KNTWR_AI_POLY_WORDS;++i) kntwr_state.ai_prepass_words[i]=kntwr_poly::words[i]; // --ai-poly*: all zero without the bits
    for (U i=0;i<KNTWR_AI_RECORD_TEST_WORDS;++i) kntwr_state.ai_prepass_words[KNTWR_AI_POLY_WORDS+i]=kntwr_record_test::words[i]; // --ai-record-test*: all zero without the bits
    static_assert(kntwr_spiral::kWords==KNTWR_AI_SPIRAL_WORDS, "spiral snapshot writes exactly the status row");
    for (U i=0;i<KNTWR_AI_SPIRAL_WORDS;++i) kntwr_state.ai_spiral_words[i]=kntwr_spiral::words[i]; // --ai-spiral-*: all zero without the bits
}
bool clonesCensus; // resident private clones were emitted with reader edge gates (census cannot be added to a resident arena)
bool BuildClones() {
    if (clones.allocation) {
        privateSystemBody=clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY];
        if ((config.enabled_mask&KNTWR_GRID_CENSUS) && !clonesCensus) { RecordError(CloneError,0x7f000001u); return false; }
        if (config.ai_ctrl_flags&KNTWR_AI_CTRL_PHASES) kntwr_ai_ctrl_phases::Build(clones,delta);
        return true;
    }
    U bindings[KNTWR_BIND_COUNT]={};
    bindings[KNTWR_BIND_AI_CENSUS_REBUILD]=kntwr_ai_census::Gate(6);
    bindings[KNTWR_BIND_PS_WALK_CALL]=FnAddress(&PsWalkCall);
    bindings[KNTWR_BIND_PS_POLY]=FnAddress(&kntwr_poly::Gate);
    bindings[KNTWR_BIND_RJ_TRACKER_TICK]=FnAddress(&CavalryTrackerGate);
    bindings[KNTWR_BIND_MO_GATE]=FnAddress(&kntwr_mounted_officer::Gate);
    bindings[KNTWR_BIND_PS_LADDER]=FnAddress(&kntwr_spiral::Ladder);
    bindings[KNTWR_BIND_PS_LADDER_PROBE]=FnAddress(&kntwr_spiral::LadderProbe);
    bindings[KNTWR_BIND_PS_SPIRAL]=FnAddress(&kntwr_spiral::Spiral);
    bindings[KNTWR_BIND_PS_SPIRAL_PROBE]=FnAddress(&kntwr_spiral::SpiralProbe);
    bindings[KNTWR_BIND_ARMY_FSM_UPDATE]=FnAddress(&ArmyFsmGate);
    bindings[KNTWR_BIND_ARMY_PREP]=FnAddress(&ArmyPrepGate);
    bindings[KNTWR_BIND_ARMY_BOUNDS]=kntwr_army_bounds::Bind(delta);
    kntwr_army_regroup::Bind(delta,bindings,&ArmyBoundsEpoch);
    bindings[KNTWR_BIND_ARMY_FORMATION]=FnAddress(&ArmyFormationGate);
    kntwr_army_solver::Bind(delta,bindings); // solver gates (inert until Start: they forward to the originals)
    // The routes below consume these two targets directly, before replacing
    // their entries in the table that the clone emitter validates.
    legacyFormationAssign=reinterpret_cast<FormationAssignCall>(bindings[KNTWR_BIND_SOLVER_ASSIGN]);
    legacyFormationCacheAssign=reinterpret_cast<FormationCacheCall>(bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN]);
    if (!legacyFormationAssign || !legacyFormationCacheAssign) {
        RecordError(MissingExport,!legacyFormationAssign ? KNTWR_BIND_SOLVER_ASSIGN : KNTWR_BIND_SOLVER_CACHE_ASSIGN);
        return false;
    }
    bindings[KNTWR_BIND_SOLVER_ASSIGN]=FnAddress(&FormationAssignmentRoute);
    bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN]=FnAddress(&FormationCacheAssignmentRoute);
    kntwr_form_residual::Bind(delta,bindings); // CLONE_FORM_UPDATE's nine gates (inert outside a census Formation occurrence)
    bindings[KNTWR_BIND_TICK_ENTRY]=FnAddress(&TickRoute);
    bindings[KNTWR_BIND_BAL_MANAGER]=FnAddress(&BallisticGate);
    bindings[KNTWR_BIND_FORM_MANAGER]=FnAddress(&FormationGate);
    bindings[KNTWR_BIND_FORM_ASSIGN]=Export("nfr_assign_hook");
    bindings[KNTWR_BIND_BAL_STAGE]=FnAddress(&bal_stage);
    bindings[KNTWR_BIND_BAL_STEP]=FnAddress(&bal_step);
    bindings[KNTWR_BIND_BAL_JOB]=Address(&ballistic);
    bindings[KNTWR_BIND_QUERY_GATHER]=Export("nqc_gather_hook");
    bindings[KNTWR_BIND_QUERY_UNIT]=Export("nqc_unit_hook");
    bindings[KNTWR_BIND_QUERY]=Export("nqc_query_hook");
    bindings[KNTWR_BIND_BATCH_APPEND]=Export("append_vec3");
    bindings[KNTWR_BIND_BATCH_FLUSH]=Export("flush_vec3");
    bindings[KNTWR_BIND_PATH_HOOK]=FnAddress(&PathGate);
    bindings[KNTWR_BIND_PATH_SOLVE]=Export("npr_solve");
    bindings[KNTWR_BIND_VISUAL_LOOP]=FnAddress(&VisualLoop);
    bindings[KNTWR_BIND_COLLISION_REUSE]=FnAddress(&CollisionReuse);
    bindings[KNTWR_BIND_COLLISION_REBUILD]=FnAddress(&CollisionRebuild);
    bindings[KNTWR_BIND_COLLISION_ACCEPT]=FnAddress(&CollisionAccept);
    bindings[KNTWR_BIND_COLLISION_LABEL]=FnAddress(&CollisionLabel);
    bindings[KNTWR_BIND_COLLISION_NUMERIC_BEGIN]=FnAddress(&CollisionNumericBeginGate);
    bindings[KNTWR_BIND_COLLISION_NUMERIC_END]=FnAddress(&CollisionNumericEndGate);
    bindings[KNTWR_BIND_COLLIDE_QUERY]=FnAddress(&CollideQueryGate);
    bindings[KNTWR_BIND_AI2_SPATIAL_JOIN]=FnAddress(&Ai2SpatialGate);
    bindings[KNTWR_BIND_AI2_WALK_IMAGE]=Address(ai2WalkImage)+kAi2WalkBias;
    bindings[KNTWR_BIND_AI2_GATHER_IMAGE]=Address(ai2GatherImage)+kAi2GatherBias;
    bindings[KNTWR_BIND_AI2_LOOKUP_IMAGE]=Address(ai2LookupImage)+kAi2LookupBias;
    bindings[KNTWR_BIND_AI2_ROOT_INTEREST]=FnAddress(&Ai2RootInterest);
    bindings[KNTWR_BIND_AI2_SPOT_IMAGE]=Address(ai2SpotImage)+kAi2SpotBias;
    bindings[KNTWR_BIND_AI2_ROUTE_COUNTS]=kntwr_ai_async2::FunctionCounters();
    bindings[KNTWR_BIND_AI2_UNROUTED_83FD00]=kntwr_ai_async2::Gate(kntwr_ai_async2::kUnroutedPin);
    ai2SpatialTarget=V(0x817D20); ai2ControllerTarget=V(0x7C8BD0);
    if (!kntwr_brain2::Bind(imageBase,bindings)) return false; // private scratch is initialized before clone publication
    if (!kntwr_brain_s0::Bind(imageBase,bindings)) return false; // S0 gates forward to the originals until Start routes them
    if (!kntwr_unit_policy::Bind(imageBase,bindings) || !kntwr_unit_fatigue::Bind(imageBase,bindings) ||
        !kntwr_unit_posture_engage::Bind(imageBase,bindings)) return false; // per-unit brain gates/data bindings (inert until Start)
    if (!kntwr_ai_ctrl::Bind(bindings) || !kntwr_ai_ctrl_geometry::Bind(imageBase,bindings)) return false; // gates are inert until Activate configures them
    bindings[KNTWR_BIND_PP_CHILD_THINK]=kntwr_prepass::ChildThinkGateAddress(); // --ai-prepass-census / --ai-presize gates: inert until Activate configures them
    bindings[KNTWR_BIND_PP_RESERVE]=kntwr_prepass::PresizeReserveGateAddress();
    bindings[KNTWR_BIND_PP_EXIT]=kntwr_prepass::PresizeExitGateAddress();
    kntwr_loco::Bind(delta,bindings); // before kntwr_build_clones: the module owns its clone bindings
    kntwr_contact::ConfigureAvoidHooks(delta);
    kntwr_contact::SetAvoidCapacityFailure(&FailCollisionCapacity);
    bindings[KNTWR_BIND_AVOID_MODEL_ALLOC]=FnAddress(&CapacityModelAllocate);
    bindings[KNTWR_BIND_AVOID_FREE]=FnAddress(&CapacityFree);
    bindings[KNTWR_BIND_QUERY_MANAGER]=Address(&kntwr_query_identity::manager);
    bindings[KNTWR_BIND_QUERY_DEPTH]=Address(&capacityQueryDepth);
    bindings[KNTWR_BIND_NEIGHBOR_FAILURE]=FnAddress(&FailCollisionCapacity);
    bindings[KNTWR_BIND_NEIGHBOR_RETAIN]=FnAddress(&CapacityRetainNeighbors);
    bindings[KNTWR_BIND_VIEW_SYSTEM_EMPTY]=kntwr_arena_release::EmptySystemCallAddress();
    // Private copies remain callable in every feature mode, including while
    // optional native-view observers are stopped.
    bindings[KNTWR_BIND_VIEW_SYSTEM_DESTROY]=FnAddress(&PrivateSystemDestruction);
    bindings[KNTWR_BIND_QUERY_SEEN]=FnAddress(&CapacityQuerySeen);
    bindings[KNTWR_BIND_QUERY_CREATION_GUARD]=FnAddress(&CapacityCreation);
    bindings[KNTWR_BIND_QUERY_WRITE_GUARD]=FnAddress(&CapacityWrite);
    bindings[KNTWR_BIND_QUERY_SCHEMA_GUARD]=FnAddress(&CapacitySchema);
    const U siteThunks[KNTWR_TIMED_SITES]={
        FnAddress(&SiteCall0), FnAddress(&SiteCall1), FnAddress(&SiteCall2), FnAddress(&SiteCall3),
        FnAddress(&SiteCall4), FnAddress(&SiteCall5), FnAddress(&SiteCall6), FnAddress(&SiteCall7),
        FnAddress(&SiteCall8), FnAddress(&SiteCall9), FnAddress(&SiteCall10), FnAddress(&SiteCall11),
        FnAddress(&SiteCall12), FnAddress(&SiteCall13), FnAddress(&SiteCall14), FnAddress(&SiteCall15),
        FnAddress(&SiteCall16), FnAddress(&SiteCall17), FnAddress(&SiteCall18), FnAddress(&SiteCall19),
        FnAddress(&SiteCall20), FnAddress(&SiteCall21), FnAddress(&SiteCall22), FnAddress(&SiteCall23),
        FnAddress(&SiteCall24), FnAddress(&SiteCall25), FnAddress(&SiteCall26), FnAddress(&SiteCall27),
        FnAddress(&SiteCall28), FnAddress(&SiteCall29), FnAddress(&SiteCall30), FnAddress(&SiteCall31),
        FnAddress(&SiteCall32), FnAddress(&SiteCall33), FnAddress(&SiteCall34), FnAddress(&SiteCall35),
        FnAddress(&SiteCall36), FnAddress(&SiteCall37), FnAddress(&SiteCall38), FnAddress(&SiteCall39),
        FnAddress(&SiteCall40), FnAddress(&SiteCall41), FnAddress(&SiteCall42), FnAddress(&SiteCall43),
        FnAddress(&SiteCall44), FnAddress(&SiteCall45),
        FnAddress(&SiteCall46), FnAddress(&SiteCall47), FnAddress(&SiteCall48), FnAddress(&SiteCall49),
        FnAddress(&SiteCall50), FnAddress(&SiteCall51), FnAddress(&SiteCall52), FnAddress(&SiteCall53),
        FnAddress(&SiteCall54), FnAddress(&SiteCall55), FnAddress(&SiteCall56), FnAddress(&SiteCall57),
        FnAddress(&SiteCall58), FnAddress(&SiteCall59), FnAddress(&SiteCall60), FnAddress(&SiteCall61),
        FnAddress(&SiteCall62), FnAddress(&SiteCall63), FnAddress(&SiteCall64), FnAddress(&SiteCall65),
        FnAddress(&SiteCall66), FnAddress(&SiteCall67), FnAddress(&SiteCall68), FnAddress(&SiteCall69),
        FnAddress(&SiteCall70), FnAddress(&SiteCall71), FnAddress(&SiteCall72), FnAddress(&SiteCall73),
        FnAddress(&SiteCall74), FnAddress(&SiteCall75), FnAddress(&SiteCall76), FnAddress(&SiteCall77),
        FnAddress(&SiteCall78), FnAddress(&SiteCall79), FnAddress(&SiteCall80), FnAddress(&SiteCall81),
        FnAddress(&SiteCall82), FnAddress(&SiteCall83), FnAddress(&SiteCall84), FnAddress(&SiteCall85),
        FnAddress(&SiteCall86), FnAddress(&SiteCall87), FnAddress(&SiteCall88), FnAddress(&SiteCall89),
        FnAddress(&SiteCall90), FnAddress(&SiteCall91), FnAddress(&SiteCall92), FnAddress(&SiteCall93),
        FnAddress(&SiteCall94), FnAddress(&SiteCall95), FnAddress(&SiteCall96), FnAddress(&SiteCall97),
        FnAddress(&SiteCall98), FnAddress(&SiteCall99), FnAddress(&SiteCall100), FnAddress(&SiteCall101),
        FnAddress(&SiteCall102), FnAddress(&SiteCall103), FnAddress(&SiteCall104), FnAddress(&SiteCall105),
        FnAddress(&SiteCall106), FnAddress(&SiteCall107), FnAddress(&SiteCall108), FnAddress(&SiteCall109)};
    for (U i=0;i<KNTWR_TIMED_SITES;++i) {
        siteCallees[i]=siteCalleeVas[i]<kPreferred ? 0 : V(siteCalleeVas[i]); // virtual-slot sites get a host trampoline below
        bindings[KNTWR_BIND_SITE_CALL_0+i]=siteThunks[i];
    }
    // Binding IDs outlive their call sites. Primary and worker emitters reject
    // missing targets at each actual fixup, not unused slots in the retained table.
    U detail=0;
    // Capture relocated preimages once, before the builder authenticates every
    // source span. A later Start must never learn a new detour as stock.
    for(auto& entry:capacityEntries) if(entry.neighbor && !Read(V(entry.source),entry.stock,8)) {
        RecordError(SlotConflict,V(entry.source)); return false;
    }
    kntwr_clones_grid_callback((config.enabled_mask&KNTWR_GRID_CENSUS) ? FnAddress(&kntwr_grid_census_call) : 0);
    kntwr_clones_tick_callback([](uint8_t* tick,U bytes) {
        return remainderTiming::Install(tick,bytes,delta,FnAddress(&Ai2SpatialGate));
    });
    const U error=kntwr_build_clones(imageBase,bindings,&clones,&detail);
    kntwr_clones_tick_callback(nullptr);
    kntwr_clones_grid_callback(0);
    if(error) {
        g_last_clone_builder_failure[0]=error;
        g_last_clone_builder_failure[1]=detail;
        RecordError(CloneError,detail);
        return false;
    }
    if (config.ai_ctrl_flags&KNTWR_AI_CTRL_PHASES) kntwr_ai_ctrl_phases::Build(clones,delta);
    bitmapImage=imageBase;
    if(!BitmapCloneHash(bitmapCloneHash)) { RecordError(CloneError,KNTWR_CLONE_AVOID_51F150); return false; }
    privateSystemBody=clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY];
    kntwr_army_regroup::Configure(clones.entries[KNTWR_CLONE_ARMY_REGROUP]);
    memcpy(cloneBindings,bindings,sizeof(cloneBindings));
    clonesCensus=(config.enabled_mask&KNTWR_GRID_CENSUS)!=0;
    // ACTIVE site 2 is still timed inclusively; its callee is the ARMIES clone,
    // which in turn invokes the ARMY and AIPASS clones.
    siteCallees[2]=clones.entries[KNTWR_CLONE_ARMIES];
    siteCallees[18]=clones.entries[KNTWR_CLONE_ARMY_UPDATE];
    siteCallees[5]=V(0x57dc30); // bound to the feature/profile gate only for an active generation
    siteCallees[106]=V(0x81a790); // pair-level profiling is explicitly opt-in, not implied by PROFILE
    siteCallees[109]=FnAddress(&CollisionSlot44);
    // Site 24 remains inclusive of the conditional controller update and sites 26..39.
    siteCallees[24]=clones.entries[KNTWR_CLONE_AIWRAP];
    siteCallees[40]=clones.entries[KNTWR_CLONE_AI_WALK];
    siteCallees[41]=clones.entries[KNTWR_CLONE_AI_GATHER];
    siteCallees[44]=FnAddress(&kntwr_walk_memo::kernel);
    // KNTWR_BRAIN. The slot +0x0C targets are the entry thunks themselves; their callees are the family's clone. The wrappers' brain
    // calls (formerly the 0x6F50F0 jmp thunk) reach the brain clone, and the two timed vtable calls go through host trampolines.
    siteCallees[46]=siteCallees[47]=siteCallees[55]=siteCallees[56]=siteCallees[59]=clones.entries[KNTWR_CLONE_BRAIN];
    siteCallees[48]=clones.entries[KNTWR_CLONE_WRAP_6F4660];
    siteCallees[49]=clones.entries[KNTWR_CLONE_WRAP_602EB0];
    siteCallees[50]=clones.entries[KNTWR_CLONE_WRAP_5FCEB0];
    siteCallees[93]=FnAddress(&VirtualSlot1A8);
    siteCallees[94]=FnAddress(&VirtualSlot108);
    for (U i=kBrainFirst;i<KNTWR_TIMED_SITES;++i) if (!siteCallees[i]) { RecordError(MissingExport,0x1000+i); return false; }
    kntwr_walk_memo::configure(reinterpret_cast<kntwr_walk_memo::Kernel>(V(0x80dcf0)),
        reinterpret_cast<const U*>(V(0x1318038)),reinterpret_cast<const U*>(V(0x1318048)));
    kntwr_prepass::PresizeConfigure(reinterpret_cast<kntwr_prepass::AllocFn>(V(0x449e10)));
    privateTick=clones.entries[KNTWR_CLONE_TICK]; privateManager=clones.entries[KNTWR_CLONE_BAL_MANAGER];
    return true;
}
void PoolCensusNameBody(U body, const char* label) {
    U index=0;
    for (;index<poolCensusNameCount;++index) if (poolCensusNames[index].body==body) break;
    if (index==poolCensusNameCount) {
        if (index==_countof(poolCensusNames)) return;
        ++poolCensusNameCount;
    }
    poolCensusNames[index].body=body;
    bool end=false;
    for (U i=0;i<8;++i) {
        const char ch=end ? '\0' : label[i];
        poolCensusNames[index].label[i]=ch;
        if (!ch) end=true;
    }
}
bool PoolCensusSnapshot(PoolCensusSource& source) {
    if (!source.live) return true;
    ntw_pool_census_row rows[KNTWR_POOL_CENSUS_ROWS];
    const volatile ntw_pool* live=source.live;
    for (U attempt=0;attempt<4;++attempt) {
        const U epoch=live->census_epoch;
        if (epoch&1u) continue;
        _ReadWriteBarrier();
        const U count=live->census_row_count;
        if (count>KNTWR_POOL_CENSUS_ROWS) continue;
        const volatile U* from=reinterpret_cast<const volatile U*>(live->census_rows);
        U* to=reinterpret_cast<U*>(rows);
        for (U i=0;i<sizeof(rows)/sizeof(U);++i) to[i]=from[i];
        _ReadWriteBarrier();
        if (epoch!=live->census_epoch) continue;
        memcpy(source.rows,rows,sizeof(rows)); source.rowCount=count;
        return true;
    }
    return false; // publish the previous complete snapshot, never torn 64-bit totals
}
// One dispatch at a time per persistent team. Lanes only touch their own
// row until the barrier; the join alone may publish a ranked observation.
struct PoolStamp { LONGLONG qpc; ULONGLONG cycles; };
struct PoolLane {
    PoolStamp enter,leave,begin,end;
    U sequence,thread,chunks,index;
};
struct PoolWatch {
    kntwr_pool_stall::Watch probe;
    ntw_pool* team;
    PoolStamp start;
    U sequence,tick,chunks;
    PoolLane lanes[NTW_POOL_MAX_WORKERS+1];
};
PoolWatch poolWatch[_countof(poolCensusSources)];
U poolTail[KNTWR_POOL_TAIL_WORDS];
SRWLOCK poolTailLock=SRWLOCK_INIT;
volatile LONG poolTailFloor;
void PoolCensusPut64(U*,ULONGLONG);
PoolStamp PoolNow() {
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    ULONGLONG cycles;
    return {qpc.QuadPart,QueryThreadCycleTime(GetCurrentThread(),&cycles) ? cycles : ~0ull};
}
ULONGLONG PoolCycles(PoolStamp a,PoolStamp b) {
    return b.cycles!=~0ull && b.cycles>=a.cycles ? b.cycles-a.cycles : 0;
}
void __stdcall ObserveDispatch(void* context,U lane,U edge,U value) {
    auto& watch=*static_cast<PoolWatch*>(context);
    auto& l=watch.lanes[lane];
    const PoolStamp now=PoolNow();
    if(edge==NTW_POOL_BEGIN) {
        watch.start=now; watch.chunks=value;
        watch.tick=GetCurrentThreadId()==static_cast<U>(Load(&tickOwner)) ? kntwr_army_samples::tick : 0;
        if(++watch.sequence==0) { memset(watch.lanes,0,sizeof(watch.lanes)); ++watch.sequence; }
        if(watch.team->observe_owner) {
            auto& p=watch.probe;
            p.phase=p.drain=p.leaves=0;
            p.owner=watch.team->holder_thread; p.tick=watch.tick; p.body=watch.team->body;
            InterlockedExchange64(&p.start,now.qpc);
            InterlockedExchange(&p.sequence,watch.sequence);
        }
    } else if(edge==NTW_POOL_ENTER) {
        l.enter=now; l.thread=GetCurrentThreadId(); l.sequence=watch.sequence;
    } else if(edge==NTW_POOL_LEAVE) {
        l.leave=now; l.chunks=value;
        if(watch.team->observe_owner) {
            auto& p=watch.probe;
            if(lane) InterlockedOr(&p.leaves,1u<<(lane-1));
            else p.phase=kntwr_pool_stall::Leaving;
            InterlockedCompareExchange(&p.drain,Micro(watch.start.qpc,now.qpc)+1,0);
        }
    } else if(edge==NTW_POOL_CHUNK_BEGIN) {
        l.begin=now; l.index=value;
        if(!lane && watch.team->observe_owner) watch.probe.phase=value+1;
    } else if(edge==NTW_POOL_CHUNK_END) {
        if(!lane && watch.team->observe_owner) watch.probe.phase=kntwr_pool_stall::Between;
        l.end=now;
    } else if(edge==NTW_POOL_WAIT_BEGIN || edge==NTW_POOL_WAIT_END) {
        watch.probe.phase=edge==NTW_POOL_WAIT_BEGIN ? kntwr_pool_stall::Waiting : kntwr_pool_stall::Returned;
    } else {
        if(watch.team->observe_owner) InterlockedExchange(&watch.probe.sequence,0);
        const auto elapsed=[&](PoolStamp s) { return Micro(watch.start.qpc,s.qpc); };
        const U wall=elapsed(now);
        if(wall<static_cast<U>(Load(&poolTailFloor))) return;
        U last=0,lanes=0;
        for(U i=0;i<_countof(watch.lanes);++i) {
            const auto& row=watch.lanes[i];
            if(row.sequence!=watch.sequence) continue;
            ++lanes;
            if(row.leave.qpc>watch.lanes[last].leave.qpc) last=i;
        }
        const auto& tail=watch.lanes[last];
        const bool chunk=tail.chunks && (config.scheduling_flags&KNTWR_POOL_CENSUS);
        // Wall times are offsets from dispatch admission. An empty late wake
        // can hold the barrier but never inherits a previous job's chunk.
        U data[KNTWR_POOL_TAIL_STRIDE]={wall,value-Address(selfModule),0,0,watch.tick,watch.chunks,lanes,l.thread,
            elapsed(l.enter),elapsed(l.leave),l.chunks,0,0,0,0,last,tail.thread,elapsed(tail.enter),elapsed(tail.leave),tail.chunks};
        PoolCensusPut64(data+11,PoolCycles(watch.start,now));
        PoolCensusPut64(data+13,PoolCycles(l.enter,l.leave));
        PoolCensusPut64(data+20,PoolCycles(tail.enter,tail.leave));
        if(chunk) {
            data[22]=tail.index+1; data[23]=elapsed(tail.begin); data[24]=elapsed(tail.end);
            PoolCensusPut64(data+25,PoolCycles(tail.begin,tail.end));
        }
        for(U i=0;i<poolCensusNameCount;++i) if(poolCensusNames[i].body==value) {
            memcpy(data+2,poolCensusNames[i].label,8); break;
        }
        AcquireSRWLockExclusive(&poolTailLock);
        U& count=poolTail[0];
        U* row=poolTail+1;
        U i=0;
        while(i<count && row[0]>=wall) { ++i; row+=KNTWR_POOL_TAIL_STRIDE; }
        if(i<KNTWR_POOL_TAIL_ROWS) {
            if(count<KNTWR_POOL_TAIL_ROWS) ++count;
            memmove(row+KNTWR_POOL_TAIL_STRIDE,row,(count-1-i)*sizeof(data));
            memcpy(row,data,sizeof(data));
            if(count==KNTWR_POOL_TAIL_ROWS)
                _InterlockedExchange(&poolTailFloor,poolTail[1+(count-1)*KNTWR_POOL_TAIL_STRIDE]);
        }
        ReleaseSRWLockExclusive(&poolTailLock);
    }
}
void PoolCensusPool(ntw_pool* storage, bool starting) {
    for (PoolCensusSource& source:poolCensusSources) {
        if (source.identity && source.identity!=storage) continue;
        source.identity=storage;
        if(config.gameplay_flags&KNTWR_POOL_STALL_PROBE) {
            auto& probe=poolWatch[&source-poolCensusSources].probe;
            if(starting) {
                probe.main=config.main_thread_id; probe.visual=&visualOwner; probe.tickOwner=&tickOwner;
                probe.label=[](U body) -> const char* {
                    for(U n=0;n<poolCensusNameCount;++n) if(poolCensusNames[n].body==body) return poolCensusNames[n].label;
                    return nullptr;
                };
            }
            kntwr_pool_stall::Pool(probe,storage,starting,selfModule);
        }
        if(starting && (!(config.gameplay_flags&KNTWR_NO_TICK_CLOCKS) || storage->census_enabled || storage->observe_owner)) {
            auto& watch=poolWatch[&source-poolCensusSources];
            watch.team=storage;
            storage->observation=&watch;
            storage->observe=&ObserveDispatch;
        }
        if (!(config.scheduling_flags&KNTWR_POOL_CENSUS)) return;
        if (starting) {
            memcpy(storage->census_rows,source.rows,sizeof(source.rows));
            storage->census_row_count=source.rowCount;
            source.live=storage;
        } else {
            // Dispatch owners drained before teardown: the epoch must be stable.
            (void)PoolCensusSnapshot(source); source.live=nullptr;
        }
        return;
    }
}
// Refusals occur on arbitrary threads, including nested dispatches. Never
// hold this lock across a callback, a job, or the worker barrier.
SRWLOCK poolBusyLock=SRWLOCK_INIT;
U poolBusy[KNTWR_POOL_BUSY_WORDS];
void __stdcall ObservePoolBusy(ntw_pool_busy* event,U finished) {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if(!finished) {
        event->tick_thread=static_cast<U>(Load(&tickOwner));
        event->start=now.QuadPart;
        return;
    }
    const U elapsed=event->strict ? 0 : Micro(event->start,now.QuadPart);
    const U caller=GetCurrentThreadId(), holder=event->holder_thread;
    const U roles=(caller==event->tick_thread ? 1u : 0u) |
                  (holder && holder==event->tick_thread ? 2u : 0u) | (holder==caller ? 4u : 0u);
    AcquireSRWLockExclusive(&poolBusyLock);
    U& count=poolBusy[7];
    if(event->strict) ++poolBusy[5];
    else {
        ++poolBusy[0]; poolBusy[1]+=event->inline_chunks; poolBusy[2]+=elapsed;
        ++poolBusy[event->acquired ? 3 : 4];
    }
    U i=0;
    U* row=poolBusy+8;
    for(;i<count;++i,row+=KNTWR_POOL_BUSY_STRIDE)
        if(row[0]==event->caller && row[3]==event->holder && row[6]==holder && row[8]==roles) break;
    if(i==KNTWR_POOL_BUSY_ROWS) ++poolBusy[6];
    else {
        if(i==count) {
            ++count;
            row[0]=event->caller; row[3]=event->holder; row[6]=holder; row[8]=roles;
            for(U n=0;n<poolCensusNameCount;++n) {
                const auto& name=poolCensusNames[n];
                if(name.body==event->caller) memcpy(row+1,name.label,8);
                if(name.body==event->holder) memcpy(row+4,name.label,8);
            }
        }
        row[7]=caller;
        if(event->strict) ++row[14];
        else {
            ++row[9]; row[10]+=event->inline_chunks; row[11]+=elapsed; row[12]+=event->acquired;
            row[13]+=event->chunks-event->inline_chunks;
            if(elapsed>row[15]) row[15]=elapsed;
        }
    }
    ReleaseSRWLockExclusive(&poolBusyLock);
}
void PublishPoolBusy() {
    AcquireSRWLockShared(&poolBusyLock);
    StateBegin();
    for(U i=0;i<8+poolBusy[7]*KNTWR_POOL_BUSY_STRIDE;++i) {
        U value=poolBusy[i];
        if(i>=8 && ((i-8)%KNTWR_POOL_BUSY_STRIDE==0 || (i-8)%KNTWR_POOL_BUSY_STRIDE==3) && value)
            value-=Address(selfModule);
        kntwr_state.pool_busy_words[i]=value;
    }
    StateEnd();
    ReleaseSRWLockShared(&poolBusyLock);
    AcquireSRWLockShared(&poolTailLock);
    StateBegin();
    for(U i=0;i<1+poolTail[0]*KNTWR_POOL_TAIL_STRIDE;++i) kntwr_state.pool_tail_words[i]=poolTail[i];
    if(config.gameplay_flags&KNTWR_POOL_STALL_PROBE) kntwr_pool_stall::Publish(kntwr_state.pool_stall_words,kntwr_state.pool_join_words);
    StateEnd();
    ReleaseSRWLockShared(&poolTailLock);
}
void ResetPoolCensus() {
    kntwr_pool_stall::Reset();
    memset(poolBusy,0,sizeof(poolBusy));
    memset(poolTail,0,sizeof(poolTail)); poolTailFloor=0;
    memset(poolCensusSources,0,sizeof(poolCensusSources));
    memset(poolCensusNames,0,sizeof(poolCensusNames)); poolCensusNameCount=0;
    poolCensusQpc0=poolCensusTsc0=poolCensusQpf=0;
    const bool enabled=(config.scheduling_flags&KNTWR_POOL_CENSUS)!=0;
    kntwr_pool_census::Enabled()=enabled;
    kntwr_pool_census::Sink()=&PoolCensusNameBody;
    kntwr_pool_census::Pools()=&PoolCensusPool;
    if (enabled) {
        LARGE_INTEGER frequency, sample;
        QueryPerformanceFrequency(&frequency);
        QueryPerformanceCounter(&sample); poolCensusTsc0=__rdtsc();
        poolCensusQpc0=sample.QuadPart; poolCensusQpf=frequency.QuadPart;
    }
}
void PoolCensusPut64(U* words, ULONGLONG value) {
    words[0]=static_cast<U>(value); words[1]=static_cast<U>(value>>32);
}
void PublishPoolCensus() {
    PublishPoolBusy();
    if (!(config.scheduling_flags&KNTWR_POOL_CENSUS)) return;
    ntw_pool_census_row rows[KNTWR_POOL_CENSUS_ROWS]={};
    U count=0;
    for (PoolCensusSource& source:poolCensusSources) {
        if (!source.identity) continue;
        (void)PoolCensusSnapshot(source);
        for (U i=0;i<source.rowCount;++i) {
            const ntw_pool_census_row& from=source.rows[i];
            if (!from.dispatches) continue;
            U index=0;
            if (i==KNTWR_POOL_CENSUS_ROWS-1) index=KNTWR_POOL_CENSUS_ROWS-1;
            else {
                for (;index<count && index<KNTWR_POOL_CENSUS_ROWS-1;++index)
                    if (rows[index].body==from.body) break;
                if (index==KNTWR_POOL_CENSUS_ROWS-1) count=KNTWR_POOL_CENSUS_ROWS;
                else if (index==count) ++count;
            }
            ntw_pool_census_row& to=rows[index];
            if (!to.dispatches) { to=from; if (index==KNTWR_POOL_CENSUS_ROWS-1) to.body=0; }
            else {
                to.dispatches+=from.dispatches; to.chunks+=from.chunks;
                to.wall_sum+=from.wall_sum; if (from.wall_max>to.wall_max) to.wall_max=from.wall_max;
                to.chunk_sum+=from.chunk_sum; to.straggler_sum+=from.straggler_sum;
                if (from.straggler_max>to.straggler_max) to.straggler_max=from.straggler_max;
                if (from.min_chunks<to.min_chunks) to.min_chunks=from.min_chunks;
                if (from.max_chunks>to.max_chunks) to.max_chunks=from.max_chunks;
            }
            if (index==KNTWR_POOL_CENSUS_ROWS-1) count=KNTWR_POOL_CENSUS_ROWS;
        }
    }
    U words[KNTWR_POOL_CENSUS_WORDS]={};
    LARGE_INTEGER sample; QueryPerformanceCounter(&sample);
    const ULONGLONG tsc=__rdtsc();
    words[0]=KNTWR_POOL_CENSUS_VERSION; words[1]=count;
    PoolCensusPut64(words+2,poolCensusQpc0); PoolCensusPut64(words+4,poolCensusTsc0);
    PoolCensusPut64(words+6,sample.QuadPart); PoolCensusPut64(words+8,tsc);
    PoolCensusPut64(words+10,poolCensusQpf);
    for (U i=0;i<count;++i) {
        const ntw_pool_census_row& row=rows[i];
        U* out=words+KNTWR_POOL_CENSUS_HEADER_WORDS+i*KNTWR_POOL_CENSUS_ROW_WORDS;
        out[0]=row.body;
        if (i==KNTWR_POOL_CENSUS_ROWS-1) { out[1]=0x7265766fu; out[2]=0x776f6c66u; } // overflow
        else for (U n=0;n<poolCensusNameCount;++n) if (poolCensusNames[n].body==row.body) {
            memcpy(out+1,poolCensusNames[n].label,8); break;
        }
        out[3]=row.dispatches; out[4]=row.chunks;
        PoolCensusPut64(out+5,row.wall_sum); PoolCensusPut64(out+7,row.wall_max);
        PoolCensusPut64(out+9,row.chunk_sum); PoolCensusPut64(out+11,row.straggler_sum);
        PoolCensusPut64(out+13,row.straggler_max); out[15]=row.min_chunks; out[16]=row.max_chunks;
    }
    StateBegin();
    for (U i=0;i<KNTWR_POOL_CENSUS_WORDS;++i) kntwr_state.pool_census[i]=words[i];
    StateEnd();
}
bool StartPool() {
    if (poolReady) return true;
    if (poolOwned) { RecordError(PoolError,NTW_POOL_E_STATE); return false; }
    ntw_pool_config c={NTW_POOL_ABI,config.workers,0u,{FnAddress(&CreateEventW),FnAddress(&CloseHandle),
        FnAddress(&SetEvent),FnAddress(&WaitForSingleObject),FnAddress(&CreateThread),FnAddress(&ntw_pool_worker_start)},
        FnAddress(&WorkerAllocatorInit),0,0,0,0};
    if (config.scheduling_flags&KNTWR_TICK_SPIN_ASSIST) {
        c.spin_barrier=kntwr_tick_spin::kPoolBarrierSpins;
        c.spin_worker_polls=kntwr_tick_spin::kPoolWorkerPolls;
    }
    c.census_enabled=(config.scheduling_flags&KNTWR_POOL_CENSUS)!=0;
    const U error=ntw_pool_init(&pool,&c);
    poolOwned=error==NTW_POOL_OK || error==NTW_POOL_E_JOIN;
    if (error) {
        for (U i=0;i<config.workers;++i) {
            const U result=static_cast<U>(Load(reinterpret_cast<volatile LONG*>(&allocatorWords[i*KNTWR_ALLOCATOR_ROW_WORDS])));
            if (result>1) { RecordError(AllocatorError,(i<<16)|result); break; }
        }
        RecordError(PoolError,error);
        return false;
    }
    pool.busy_observer=FnAddress(&ObservePoolBusy);
    pool.no_rejoin=(config.gameplay_flags&KNTWR_NO_POOL_REJOIN)!=0;
    kntwr_pool_census::Pool(&pool,true);
    kntwr_pool_census::Name(&VisualChunk,"visual");
    kntwr_pool_census::Name(&bal_worker,"ballist");
    poolReady=true; return true;
}
bool StartModule(Module& module, void* cfg) {
    const U error=module.init(cfg);
    if (error) { RecordError(ModuleError,(module.feature<<24)|(error&0xffffff)); return false; }
    module.ready=true; return true;
}
bool NeedsActivationWorkload() {
    return (config.enabled_mask&(KNTWR_COLLIDE|KNTWR_COLLIDE_LOD)) ||
        ((config.enabled_mask&KNTWR_LOCO) && (config.loco_flags&(KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)));
}
// Every refusal leaves a reason in memoryWords[KNTWR_MEM_ERROR] (0xCA000000 | code), published as the StorageError detail.
bool CaptureWorkloadImpl() {
    constexpr U maxPrimary=131072, maxSecondary=131072, maxCells=1048576, maxMemberships=2097152;
    const U manager=world.army;
    auto refuse=[](U code,U value){ memoryWords[KNTWR_MEM_ERROR]=0xCA000000u|(code<<16)|(value&0xFFFFu); return false; };
    if(!manager) return refuse(1,0);
    const U primary=WordOrZero(manager+0x24C), secondary=WordOrZero(manager+0x278), work=WordOrZero(manager+0x260);
    const U nextSerial=WordOrZero(manager+0x1F0);
    SampleCapacity(manager);
    if(nextSerial>262176) return refuse(11,nextSerial);
    if(!LargeBattle() && nextSerial>65536) return refuse(13,nextSerial);
    if(WordOrZero(world.model+0xC4) && !kntwr_contact::AdoptModelBitset(world.model)) return refuse(12,0);
    if(primary>maxPrimary) return refuse(2,primary);
    if(secondary>maxSecondary) return refuse(3,secondary);
    if(work>kWorklistLimit) return refuse(4,work);
    const U primaryNeed=primary>work ? primary : work;
    // Alignment headroom is not a count-domain limit. Primary/work and scenery
    // are admitted independently; every later refusal still uses GuardedStage.
    activationCapacity.primary=((primaryNeed ? primaryNeed : 1u)+255u)&~255u;
    const U recordsNeed=primary+secondary>primaryNeed ? primary+secondary : primaryNeed;
    activationCapacity.records=((recordsNeed ? recordsNeed : 1u)+255u)&~255u;
    activationCapacity.cells=1;
    ULONGLONG memberships=0;
    const bool spatial=BattleDod() || nextSerial>65536 || (config.enabled_mask&KNTWR_COLLIDE) ||
        ((config.enabled_mask&KNTWR_LOCO) && (config.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)));
    if(spatial) {
        const U grid=LodWord(world.model,0xA4);
        if(!grid) return refuse(5,0);
        const U shift=LodWord(grid,8), maximum=LodWord(grid,0x14);
        if(shift>20 || maximum>=(1u<<shift)) return refuse(6,shift|(maximum<<8));
        const ULONGLONG cells=(static_cast<ULONGLONG>(maximum)<<shift)+maximum+1;
        if(cells>maxCells) return refuse(7,static_cast<U>(cells>>8));
        activationCapacity.cells=static_cast<U>(cells);
        memoryWords[KNTWR_MEM_NATIVE_GRID_SHIFT]=shift;
        memoryWords[KNTWR_MEM_NATIVE_GRID_MAXIMUM]=maximum;
        memoryWords[KNTWR_MEM_NATIVE_GRID_DIMENSION]=maximum+1;
        const U arrays[2]={LodWord(manager,0x250),LodWord(manager,0x27C)};
        const U counts[2]={primary,secondary};
        for(U domain=0;domain<2;++domain) {
            if(counts[domain] && !arrays[domain]) return refuse(8,domain);
            for(U i=0;i<counts[domain];++i) {
                const U record=LodWord(arrays[domain],4*i);
                if(record) memberships+=LodWord(record,0xAC);
                if(memberships>maxMemberships) return refuse(9,static_cast<U>(memberships>>8));
            }
        }
    }
    // Candidates are streamed, not stored: each primary query excludes itself and
    // deduplicates at most records-1 logical destinations (including secondaries).
    // Saturation is the explicit 32-bit count boundary, never an empirical density cap.
    activationCapacity.pairs=kntwr_collide::CandidateCountBound(activationCapacity.primary,activationCapacity.records);
    memberships=(memberships+(memberships+3)/4+255u)&~ULONGLONG(255u);
    if(!memberships) memberships=256;
    if(memberships>maxMemberships) return refuse(10,static_cast<U>(memberships>>8));
    activationCapacity.memberships=static_cast<U>(memberships);
    return true;
}
void CaptureWorkload(void* context) {
    bool& ready=*static_cast<bool*>(context);
    ++kntwr::probeDepth;
    __try { ready=CaptureWorkloadImpl(); }
    __except(EXCEPTION_EXECUTE_HANDLER) { memoryWords[KNTWR_MEM_ERROR]=GetExceptionCode(); ready=false; }
    --kntwr::probeDepth;
}
bool BoundCollisionManager(U manager) {
    if(manager!=world.army || !world.root || WordOrZero(manager)!=world.root ||
       WordOrZero(world.model+0xB0)!=manager) return false;
    const bool published=BoundModel(world.model);
    const LONG destruction=Load(&worldDestruction);
    if(destruction==WorldIntact) return published;
    // WM_CLOSE withdraws the global before the outer destructor joins its pending TASK.
    if(destruction!=WorldDestroying || !Epoch(kManagerRouted) ||
       !tickGeneration || tickGeneration!=generation) return false;
    U engine=0;
    return published || (Word(V(0x14a418c),engine) && !engine &&
        WordOrZero(world.root+8)==world.model && WordOrZero(world.model)==world.root);
}
bool EnsureCollisionCapacity(void* manager) {
    const U address=Address(manager), nextSerial=WordOrZero(address+0x1F0);
    if(nextSerial<=65536) return true; // exact low-domain opt-out path: no arena or pool
    if(!LargeBattle()) { memoryWords[KNTWR_MEM_ERROR]=0xCA150004u; return false; }
    if(nextSerial>262176 || !BoundCollisionManager(address)) {
        memoryWords[KNTWR_MEM_ERROR]=0xCA110001u; return false;
    }
    if(collideSafetyReady) return true;
    bool captured=false;
    CaptureWorkload(&captured); // already on the sole tick owner, before any stage write
    if(!captured) return false;
    const kntwr_collide::Binding binding={delta,nullptr,0,0};
    if(!kntwr_collide::Start(binding)) {
        memoryWords[KNTWR_MEM_ERROR]=0xCA110002u; return false;
    }
    const U reservation=kntwr_collide::EstimateActivationBytes(activationCapacity);
    if(reservation==UINT32_MAX || !VirtualBudget(reservation) ||
       !kntwr_collide::Activate(manager,activationCapacity)) {
        memoryWords[KNTWR_MEM_ERROR]=0xCA110002u; return false;
    }
    collideSampleReady=collideSafetyReady=true;
    return true;
}
bool GrowCollisionCapacity(void* manager,bool contactsOnly) {
    // Only prewrite refusals reach here. Each stage admits at most one fresh
    // workload capture and one exact measured contact replacement, never a blind
    // retry loop. A workload retry may be the first pass able to measure contacts.
    collisionAttemptFlags|=kntwr_collide::RefusalGrowAttempted;
    if(WordOrZero(Address(manager)+0x1F0)<=65536 || !collideSafetyReady) return false;
    U receipt[kntwr_collide::WordCount]={};
    kntwr_collide::Sample(receipt);
    // Link-domain exhaustion cannot be repaired by storage/census growth; unlike a
    // packet-arena refusal it is not an exact completed accepted-demand measurement.
    if(receipt[kntwr_collide::DiagnosticReason]==kntwr_collide::CapacityContactLinks ||
       (receipt[kntwr_collide::DiagnosticPayload]&kntwr_collide::RefusalCountSaturated)) return false;
    if(receipt[kntwr_collide::DiagnosticReason]==kntwr_collide::CapacityContactPackets) {
        if(collisionGrowthKinds&2u) return false;
        collisionGrowthKinds|=2u;
        const U contacts=receipt[kntwr_collide::DiagnosticNode];
        const U reservation=kntwr_collide::EstimateContactGrowthBytes(contacts);
        if(reservation==UINT32_MAX) return false;
        collisionAttemptFlags|=kntwr_collide::RefusalGrowthObserved;
        // Budget the WHOLE new contact arena: the old arena is kept until all
        // replacement pointers can be published together after allocation succeeds.
        if(!VirtualBudget(reservation) || !kntwr_collide::GrowContactStorage(manager,contacts)) {
            memoryWords[KNTWR_MEM_ERROR]=0xCA110003u; return false;
        }
        collisionAttemptFlags|=kntwr_collide::RefusalReactivated;
        return true;
    }
    if(contactsOnly || (collisionGrowthKinds&1u)) return false;
    collisionGrowthKinds|=1u;
    const kntwr_workload::Capacity previous=activationCapacity;
    bool captured=false;
    CaptureWorkload(&captured);
    if(!captured) return false;
    const bool grew=activationCapacity.primary>previous.primary || activationCapacity.records>previous.records ||
        activationCapacity.cells>previous.cells || activationCapacity.memberships>previous.memberships;
    if(!grew) { activationCapacity=previous; return false; }
    collisionAttemptFlags|=kntwr_collide::RefusalGrowthObserved;
    activationCapacity.primary=(std::max)(previous.primary,activationCapacity.primary);
    activationCapacity.records=(std::max)(previous.records,activationCapacity.records);
    activationCapacity.cells=(std::max)(previous.cells,activationCapacity.cells);
    activationCapacity.memberships=(std::max)(previous.memberships,activationCapacity.memberships);
    activationCapacity.pairs=kntwr_collide::CandidateCountBound(activationCapacity.primary,activationCapacity.records);
    const U reservation=kntwr_collide::EstimateActivationBytes(activationCapacity);
    if(reservation==UINT32_MAX || !VirtualBudget(reservation)) {
        activationCapacity=previous; return false;
    }
    if(!kntwr_collide::Activate(manager,activationCapacity)) {
        memoryWords[KNTWR_MEM_ERROR]=0xCA110003u; return false;
    }
    collisionAttemptFlags|=kntwr_collide::RefusalReactivated;
    return true;
}
__declspec(noreturn) void FailCollisionCapacity(U detail) {
    // NativeTickOriginal/privateTick have finally cleanup, but no recoverable
    // abort-current-tick ABI. Returning would silently skip a stage and continue
    // a partially executed tick. Only irrecoverable prewrite refusals reach here.
    SampleCapacity(world.army);
    RecordError(CapacityError,detail);
    // The monitor's last tick predates this refusal. Sample the final solver attempt
    // even when COLLIDE is off but the mandatory high-identity safety solver is live.
    U collideWords[KNTWR_COLLIDE_WORDS]={};
    U collideSourceWords[KNTWR_COLLIDE_SOURCE_WORDS]={};
    if(collideSampleReady) {
        kntwr_collide::Sample(collideWords);
        kntwr_collide::SampleSource(collideSourceWords);
        if((detail==0xCA120001u || detail==0xCA120002u) &&
           collideWords[kntwr_collide::DiagnosticReason]>=kntwr_collide::StagePrewriteRefusal)
            collideWords[kntwr_collide::DiagnosticPayload]|=collisionAttemptFlags;
    }
    StateBegin();
    kntwr_state.error=CapacityError; kntwr_state.error_detail=detail; kntwr_state.phase=KNTWR_FAILED;
    for(U i=0;i<KNTWR_CAPACITY_WORDS;++i) kntwr_state.capacity_words[i]=capacityWords[i];
    for(U i=0;i<KNTWR_COLLISION_WORDS;++i) kntwr_state.collision_words[i]=collisionWords[i];
    for(U i=0;i<KNTWR_COLLIDE_WORDS;++i) kntwr_state.collide_words[i]=collideWords[i];
    for(U i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) kntwr_state.collide_source_words[i]=collideSourceWords[i];
    StateEnd();
    EXCEPTION_RECORD record={};
    record.ExceptionCode=KNTWR_CAPACITY_FATAL_EXCEPTION;
    record.ExceptionFlags=EXCEPTION_NONCONTINUABLE;
    record.NumberParameters=5;
    record.ExceptionInformation[0]=detail;
    for(U i=0;i<4;++i) record.ExceptionInformation[i+1]=capacityWords[i];
    RaiseFailFastException(&record,nullptr,0);
    __assume(0);
}
bool PrepareActivationWorkload() {
    activationCapacity={};
    const U remaining=(config.enabled_mask&(KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_COLLIDE_LOD))&
        ~static_cast<U>(Load(&budgetDisabledMask));
    // Unrouted custom masks preserve their existing low-count behavior. They do not
    // claim the high-domain manager route used by the standard native profile.
    if(!(config.enabled_mask&kManagerRouted) || (config.enabled_mask&KNTWR_FORMATION)) {
        if(WordOrZero(world.army+0x1F0)>65536 || WordOrZero(world.army+0x24C)>65568 ||
           WordOrZero(world.army+0x260)>65568) {
            RecordError(CapacityError,0xCA130001u); return false;
        }
        return true;
    }
    if(!BattleDod() && !NeedsActivationWorkload() && WordOrZero(world.army+0x1F0)<=65536 &&
       !WordOrZero(world.model+0xC4)) return true;
    bool ready=false;
    if(!CaptureAtTick(&CaptureWorkload,&ready) || !ready) {
        if(WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0) RecordError(StorageError,memoryWords[KNTWR_MEM_ERROR]);
        return false;
    }
    if(!remaining && WordOrZero(world.army+0x1F0)<=65536) return true;
    memoryWords[KNTWR_MEM_PRIMARY_CAPACITY]=activationCapacity.primary;
    memoryWords[KNTWR_MEM_RECORD_CAPACITY]=activationCapacity.records;
    memoryWords[KNTWR_MEM_CELL_CAPACITY]=activationCapacity.cells;
    memoryWords[KNTWR_MEM_MEMBERSHIP_CAPACITY]=activationCapacity.memberships;
    memoryWords[KNTWR_MEM_PAIR_CAPACITY]=activationCapacity.pairs;
    return true;
}
void SampleMemoryStorage() {
    memoryWords[KNTWR_MEM_LOCO_BYTES]=kntwr_loco::StorageBytes();
    static_assert(kntwr_loco::StorageWordCount==11 &&
        KNTWR_MEM_LOCO_TREE_ENTRIES-KNTWR_MEM_LOCO_MOVEMENT_BYTES+1==kntwr_loco::StorageWordCount,
        "cached LOCO storage breakdown matches the appended memory row");
    static_assert(kntwr_loco::CatalogStorageWordCount==10 &&
        KNTWR_MEM_LOCO_CATALOG_POLYGON_POINTS-KNTWR_MEM_LOCO_CATALOG_RING_BYTES+1==kntwr_loco::CatalogStorageWordCount,
        "cached catalog storage breakdown matches the appended memory row");
    // Preserve the last allocation breakdown after a budget retirement, while
    // the module's current byte count below accurately becomes zero.
    if(memoryWords[KNTWR_MEM_LOCO_BYTES] || !budgetRetired) {
        kntwr_loco::SampleStorage(memoryWords+KNTWR_MEM_LOCO_MOVEMENT_BYTES);
        kntwr_loco::SampleCatalogStorage(memoryWords+KNTWR_MEM_LOCO_CATALOG_RING_BYTES);
    }
    memoryWords[KNTWR_MEM_COLLIDE_BYTES]=kntwr_collide::StorageBytes();
    memoryWords[KNTWR_MEM_PROFILE_BYTES]=kntwr_profile_storage_bytes();
    memoryWords[KNTWR_MEM_RUNTIME_IMAGE_BYTES]=runtimeImageBytes;
    memoryWords[KNTWR_MEM_CLONE_BYTES]=clones.allocation_bytes;
    memoryWords[KNTWR_MEM_POOL_STACK_BYTES]=poolOwned ? pool.workers*(pool.stack_bytes ? pool.stack_bytes : defaultStackBytes) : 0;
    memoryWords[KNTWR_MEM_AI_STACK_BYTES]=aiThread ? 1u<<20 : 0;
    memoryWords[KNTWR_MEM_OTHER_STACK_BYTES]=defaultStackBytes*((monitorThread ? 1u : 0u)+(crashThread ? 1u : 0u)+
        (memoryWords[KNTWR_MEM_PROFILE_BYTES] ? 1u : 0u));
    memoryWords[KNTWR_MEM_LOD_BYTES]=lodBytes;
    memoryWords[KNTWR_MEM_BALLISTICS_BYTES]=records ? sizeof(bal_record)*kProjectileCapacity : 0;
    memoryWords[KNTWR_MEM_OTHER_BYTES]=(formation.state ? formation.state[NFR_S_STORAGE_BYTES] : 0)+
        (query.state ? query.state[NQC_S_STORAGE_BYTES] : 0)+(pathStorage ? *pathStorage : 0)+
        kntwr_unit_policy::StorageBytes()+ // retained unit-policy storage (allocated once, kept for the process)
        kntwr_unit_neighbors::StorageBytes()+
        kntwr_army_regroup::StorageBytes()+
        (kntwr_army_queue_slots::jobs ? kntwr_army_queue_slots::bytes : 0)+
        (kntwr_army_samples::storage ? sizeof(kntwr_army_samples::Storage) : 0)+
        static_cast<U>(kntwr_army_solver::StorageBytes())+ // solver workspace (allocated at kntwr_army_solver::Start, freed at Stop)
        static_cast<U>(kntwr_army_solver_workers::StorageBytes())+ // opt-in batch arena plus per-participant workspaces
        kntwr_alloc_census::StorageBytes()+ // alloc census open-addressing tables (allocated at Start, freed at Stop)
        kntwr_brain_locality::StorageBytes()+
        static_cast<U>(kntwr_battle::StorageBytes())+ // shared loco bytes already counted above
        static_cast<U>(kntwr_native_view::StorageBytes());
    ULONGLONG total=0;
    for(U i=KNTWR_MEM_LOCO_BYTES;i<=KNTWR_MEM_OTHER_BYTES;++i) total+=memoryWords[i];
    memoryWords[KNTWR_MEM_TOTAL_BYTES]=total>UINT32_MAX ? UINT32_MAX : static_cast<U>(total);
}
// --grid-probation (KNTWR_LOCO_GRID_PROBATION): native soft-grid head trap detector (src/loco/native_grid_probation.h).
// Pool worker ids are captured once at start (the pool is persistent for the generation); classifying a trapping
// thread is plain word compares (no locks, allocation or faults inside the vectored handler).
U probationWorkerIds[NTW_POOL_MAX_WORKERS]; U probationWorkers; bool probationRunning;
U ProbationThreadClass() {
    const U tid=GetCurrentThreadId();
    if (tid==tickInProgress) return kntwr_grid_probation::ThreadTick;
    for (U i=0;i<probationWorkers;++i) if (tid==probationWorkerIds[i]) return kntwr_grid_probation::ThreadPool;
    if (tid==aiThreadId) return kntwr_grid_probation::ThreadAi;
    if (tid==config.main_thread_id) return kntwr_grid_probation::ThreadMain;
    return kntwr_grid_probation::ThreadOther;
}
bool ProbationStart() {
    probationWorkers=0;
    if (poolOwned)
        for (U i=0;i<pool.workers && i<NTW_POOL_MAX_WORKERS;++i)
            if (pool.slots[i].thread) probationWorkerIds[probationWorkers++]=GetThreadId(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(pool.slots[i].thread)));
    kntwr_grid_probation::Binding binding={imageBase,imageSize,Address(selfModule),Address(selfModule)+runtimeImageBytes,
        &clones,&kntwr_grid_census_site,&tickInProgress,&ProbationThreadClass};
    probationRunning=kntwr_grid_probation::Start(binding);
    return probationRunning;
}
// Tick owner drained (StopModules, budget retirement): restores the armed pages and removes the handler.
void ProbationStop() {
    if (!probationRunning) return;
    kntwr_grid_probation::Stop();
    probationRunning=false;
}
void RetireBudgetOwned() {
    const U stopped=static_cast<U>(Load(&budgetDisabledMask));
    if(!stopped || budgetRetired || Load(&tickOwner)) return;
    // Owned publication may retire, but the native-audit fallback remains the
    // sole full-identity route after the VA latch. Its arena is not reclaimable
    // until this world is destroyed or a low-domain detach has drained.
    memoryWords[KNTWR_MEM_RELEASED_LOCO_BYTES]=kntwr_loco::StorageBytes();
    memoryWords[KNTWR_MEM_RELEASED_COLLIDE_BYTES]=0;
    if(collideSafetyReady) kntwr_collide::RetireToOwnerAudit();
    if((stopped&KNTWR_LOCO) && locoRunning) {
        StateBegin();
        kntwr_loco::SampleSpatial(const_cast<U*>(kntwr_state.loco_spatial_words),
                                  const_cast<U*>(kntwr_state.loco_replay_phase_words));
        StateEnd();
        kntwr_loco::Stop(); locoRunning=false; locoSampleReady=false;
        ProbationStop(); // the native stage now relinks every tick: the detector has no owner window left
    }
    budgetRetired=true;
    _InterlockedExchange(&budgetReleasePending,0);
    memoryWords[KNTWR_MEM_BUDGET_RELEASE_PENDING]=0;
    ++memoryWords[KNTWR_MEM_BUDGET_RELEASES];
    SampleMemoryStorage();
    StateBegin(); PublishMemory(); StateEnd();
}
bool StartModules() {
    armyUnitEntry=clones.entries[KNTWR_CLONE_ARMY_UNIT];
    const bool slots=(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS)!=0;
    const bool timed=(config.scheduling_flags&KNTWR_UNIT_UPDATE_PHASES)!=0;
    if(slots && !VirtualBudget(kntwr_army_queue_slots::bytes)) return false;
    if(!kntwr_army_queue_slots::Start(delta,slots,clones.entries[KNTWR_CLONE_SOLVER_57AFC0])) {
        RecordError(StorageError,KNTWR_ARMY_QUEUE_SLOTS); return false;
    }
    const bool samples=(config.scheduling_flags&KNTWR_ARMY_SAMPLES)!=0;
    kntwr_army_queue_slots::limited=samples && slots && (config.army_solver_flags&KNTWR_ARMY_QUEUE_PACK) &&
        !(config.army_solver_flags&KNTWR_NO_ARMY_LIMITED);
    if(samples && !VirtualBudget(sizeof(kntwr_army_samples::Storage))) return false;
    if(!kntwr_army_samples::Start(delta,samples)) { RecordError(StorageError,KNTWR_ARMY_SAMPLES); return false; }
    kntwr_army_samples::batch=samples && slots && !(config.army_solver_flags&KNTWR_NO_ARMY_BATCH);
    kntwr_army_samples::reads=kntwr_army_samples::batch && !(config.army_solver_flags&KNTWR_NO_ARMY_READS);
    kntwr_army_samples::stageRows=kntwr_army_samples::batch && !(config.army_solver_flags&KNTWR_NO_ARMY_STAGE_ROWS);
    kntwr_army_samples::compact=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_COMPACT);
    kntwr_army_samples::terminalCursor=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_TERMINAL);
    kntwr_army_samples::bidCache=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_BIDS);
    kntwr_army_samples::regeneration=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_GENERATION);
    kntwr_unit_phases::generation::enabled=samples && (config.army_solver_flags&KNTWR_ARMY_GENERATOR_TRACE);
    kntwr_unit_phases::generation::objectives=kntwr_army_samples::regeneration && kntwr_army_samples::bidCache &&
        kntwr_unit_phases::widened && !(config.army_solver_flags&KNTWR_NO_ARMY_OBJECTIVES);
    kntwr_army_samples::steep=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_STEEP);
    kntwr_army_samples::projected=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_PROJECTION);
    kntwr_army_samples::jointSeed=samples && !(config.army_solver_flags&KNTWR_NO_ARMY_JOINT_SEED);
    kntwr_army_samples::settled=false;
    kntwr_army_samples::destinations=samples && slots && (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) &&
        !(config.army_solver_flags&(KNTWR_NO_ARMY_SETTLED|KNTWR_NO_ARMY_DESTINATIONS));
    kntwr_army_samples::ringMoves=kntwr_army_samples::destinations && !(config.army_solver_flags&KNTWR_NO_ARMY_RING_MOVES);
    kntwr_army_samples::farMoves=kntwr_army_samples::ringMoves && !(config.army_solver_flags&KNTWR_NO_ARMY_FAR_MOVES);
    kntwr_army_samples::lazyMoves=kntwr_army_samples::ringMoves && kntwr_army_samples::batch &&
        !(config.army_solver_flags&KNTWR_NO_ARMY_LAZY_MOVES);
    kntwr_army_samples::bursts=samples && slots && (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) &&
        !(config.army_solver_flags&(KNTWR_NO_ARMY_SETTLED|KNTWR_NO_ARMY_BURSTS));
    kntwr_army_queue_slots::solverRows={samples && !(config.army_solver_flags&KNTWR_NO_ARMY_ROWS) ?
        &ntw_pool_dispatch : nullptr,Address(&pool)};
    if(timed || slots || samples) {
        const bool solver=!BattleDod() && ((config.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) ||
            (config.army_solver_flags&(KNTWR_ARMY_SOLVER_WORKERS|KNTWR_FORMATION_RANK_FLAGS)));
        armyUnitEntry=kntwr_unit_phases::Start(armyUnitEntry,delta,solver ? clones.entries[KNTWR_CLONE_SOLVER_581AE0] : 0,
            timed,slots ? &kntwr_army_queue_slots::Generate : nullptr,slots ? FnAddress(&kntwr_army_queue_slots::Forced) : 0,
            samples && slots ? FnAddress(&kntwr_army_queue_slots::Distance) : 0,
            samples && slots && solver && !(config.army_solver_flags&KNTWR_NO_ARMY_SETTLED) ?
                clones.entries[KNTWR_CLONE_SOLVER_617510] : 0);
        if(!armyUnitEntry) { RecordError(CloneError,KNTWR_CLONE_ARMY_UNIT); return false; }
        if(kntwr_unit_phases::bids::entry) siteCallees[38]=kntwr_unit_phases::bids::entry;
    }
    const U mask=(config.enabled_mask&~static_cast<U>(Load(&budgetDisabledMask)))&
        ~(BattleDod() ? (KNTWR_BRAIN2|KNTWR_LOCO|KNTWR_COLLIDE|KNTWR_COLLIDE_LOD) : 0u);
    const bool brainParallel=(mask&KNTWR_BRAIN2) && (config.brain_flags&KNTWR_BRAIN_PARALLEL);
    // The unit shadow's decision dispatch uses the pool when there are workers, else it runs on the tick owner.
    const bool brainUnit=(mask&KNTWR_BRAIN2) && (config.brain_flags&KNTWR_BRAIN_UNIT_SHADOW);
    const bool brainUnitPool=brainUnit && config.workers;
    const bool solverWorkers=!BattleDod() && (config.army_solver_flags&KNTWR_ARMY_SOLVER_WORKERS)!=0;
    const bool formationRank=(config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS)!=0;
    const bool snapshotWorkers=(config.scheduling_flags&KNTWR_SNAPSHOT_WORKERS)!=0;
    const bool armyParallel=(config.scheduling_flags&KNTWR_ARMY_PARALLEL)!=0;
    const U poolMask=KNTWR_PATH|KNTWR_BALLISTICS|KNTWR_VISUAL|KNTWR_COLLIDE|KNTWR_LOCO|KNTWR_SOLDIER_TAIL;
    const ULONGLONG stacks=(((mask&poolMask) || brainParallel || brainUnitPool || solverWorkers || slots || samples || snapshotWorkers || armyParallel) ? static_cast<ULONGLONG>(config.workers)*
        defaultStackBytes : 0)+((mask&KNTWR_AI_ASYNC) ? 1u<<20 : 0);
    if(!VirtualBudget(stacks)) return false;
    if (mask&KNTWR_SOLDIER_TAIL) kntwr_soldier_tail::Reset();
    if(!BattleDod() && !CollideLodActivate()) { RecordError(StorageError,KNTWR_COLLIDE_LOD); return false; }
    if ((mask & KNTWR_AI_ASYNC) && !AiStart()) return false;
    // The unit-policy storage is allocated once and retained for the process: budget it before the first allocation.
    if ((mask & KNTWR_BRAIN2) && (config.brain_flags&kUnitBrainBits) && !kntwr_unit_policy::StorageBytes() &&
        !VirtualBudget(kntwr_unit_policy::RequiredStorageBytes())) return false;
    if ((mask & KNTWR_BRAIN2) && (config.brain_flags&KNTWR_BRAIN_LOCALITY) && !(config.brain_flags&KNTWR_BRAIN_LOCALITY_MARK) &&
        !kntwr_brain_locality::StorageBytes() &&
        !VirtualBudget(kntwr_brain_locality::RequiredStorageBytes())) return false;
    if ((mask & KNTWR_BRAIN2) && !Brain2Start()) return false;
    if (((mask & poolMask) || brainParallel || brainUnitPool || solverWorkers || slots || samples || snapshotWorkers || armyParallel) &&
        !StartPool()) return false;
    kntwr_avoidance::Reset(delta,Address(&pool),poolReady ? pool.workers : 0,
                           (mask&kSimulation) && !(config.gameplay_flags&KNTWR_NO_AVOIDANCE),
                           !(config.gameplay_flags&KNTWR_NO_AVOIDANCE_TRACKERS));
    kntwr_avoidance::EnableGroups(!(config.gameplay_flags&KNTWR_NO_GROUP_BATCH));
    kntwr_avoidance::EnableCombat(!(config.gameplay_flags&KNTWR_NO_COMBAT_VISITS));
    if (snapshotWorkers) {
        const kntwr_snapshot_workers::Binding binding={delta,&ntw_pool_dispatch,&pool,0,0};
        if (!kntwr_snapshot_workers::Start(binding)) { RecordError(ModuleError,KNTWR_SNAPSHOT_WORKERS); return false; }
    }
    if (brainParallel && !BrainWorkersStart()) return false;
    if (brainUnit && !BrainUnitStart()) return false;
    if (mask & KNTWR_ARMY_UNIT_SHADOW) {
        const kntwr_army_unit::Binding binding={imageBase,config.workers,
            (mask&KNTWR_AI_CENSUS) ? &kntwr_ai_census::OwnerCalls : nullptr,(mask&KNTWR_AI_ASYNC2) ? 1u : 0u};
        if (!kntwr_army_unit::Start(binding)) { RecordError(ModuleError,KNTWR_ARMY_UNIT_SHADOW); return false; }
    }
    if (armyParallel) {
        // Optional accelerator admission must not call VirtualBudget/RecordError:
        // rejecting this private arena disables only parallel army, never the battle.
        ULONGLONG available=0, largestHole=0;
        const bool measured=SampleVirtualMemory(true,&available,&largestHole);
        const bool budget=measured &&
            available>=kntwr_army_parallel::RequiredStorageBytes()+KNTWR_MEMORY_MIN_AVAIL_VIRTUAL &&
            largestHole>=KNTWR_MEMORY_MIN_LARGEST_HOLE;
        if (!budget) {
            ++memoryWords[KNTWR_MEM_BUDGET_REFUSALS];
            kntwr_army_parallel::RefuseStartup(kntwr_army_parallel::StartFailure::Budget,
                measured ? static_cast<U>((available<largestHole ? available : largestHole)>>20) : memoryWords[KNTWR_MEM_ERROR]);
        } else {
            const kntwr_army_parallel::Binding binding={imageBase,&ntw_pool_dispatch,Address(&pool),config.workers,&tickOwner,nullptr};
            (void)kntwr_army_parallel::Start(binding); // refusal is counted; native ordinal execution remains active
        }
    }
    if (config.va_watch_flags & KNTWR_ARMY_STORM_CENSUS) {
        const kntwr_army_storm::Binding binding={imageBase,(config.va_watch_flags&KNTWR_ARMY_STORM_SAMPLE_MASK)>>KNTWR_ARMY_STORM_SAMPLE_SHIFT};
        if (!kntwr_army_storm::Start(binding)) { RecordError(ModuleError,KNTWR_ARMY_STORM_CENSUS); return false; }
        if (!kntwr_form_residual::Start(clones.entries[KNTWR_CLONE_FORM_UPDATE],clones.entries[KNTWR_CLONE_CMD_581CA0],clones.entries[KNTWR_CLONE_CMD_4F84C0])) { RecordError(ModuleError,KNTWR_ARMY_STORM_CENSUS); return false; } // the private command-split chain is armed only when both of its entries exist
    }
    if (solverWorkers) {
        if (!VirtualBudget(kntwr_army_solver_workers::RequiredStorageBytes(config.workers))) return false;
        const kntwr_army_solver_workers::Binding binding={delta,&ntw_pool_dispatch,Address(&pool),config.workers,&tickOwner};
        if (!kntwr_army_solver_workers::Start(binding)) { RecordError(ModuleError,KNTWR_ARMY_SOLVER_WORKERS); return false; }
    }
    if (!BattleDod() && (config.va_watch_flags & (KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW))) { // legacy-only private workspace
        const bool wide=kntwr_army_queue_slots::solverRows.dispatch && !(config.army_solver_flags&KNTWR_NO_ARMY_TARGETS);
        if (!VirtualBudget(wide ? ntw_solver::TargetWorkspaceBytes() : ntw_solver::WorkspaceBytes())) return false;
    }
    if (!BattleDod() && ((config.va_watch_flags & (KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) || solverWorkers || formationRank)) {
        const kntwr_army_solver::Mode mode=(config.army_solver_flags&KNTWR_EXPERIMENTAL_FORMATION_RANK_LIMITED) ? kntwr_army_solver::ModeRankLimited :
            formationRank ? kntwr_army_solver::ModeRank :
            (config.va_watch_flags&KNTWR_ARMY_SOLVER_SHADOW) ? kntwr_army_solver::ModeShadow :
            (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) ? kntwr_army_solver::ModeMemo : kntwr_army_solver::ModeForward;
        const kntwr_army_solver::Binding binding={delta,mode,
                                                 clones.entries[KNTWR_CLONE_SOLVER_18F0A00],clones.entries[KNTWR_CLONE_SOLVER_5373F0],
                                                 (config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS) ? &kntwr_form_residual::NoteLimitedSolve : nullptr,
                                                 formationRank ? 0u : clones.entries[KNTWR_CLONE_SOLVER_555CA0],&tickOwner,&epochMask,kRouted,
                                                 (config.army_solver_flags&KNTWR_FORMATION_RANK_ADMISSION_CENSUS) ? 1u : 0u,
                                                 (config.army_solver_flags&KNTWR_ARMY_QUEUE_PACK)!=0,samples,
                                                 !(config.army_solver_flags&KNTWR_NO_ARMY_SEARCH),
                                                 !(config.army_solver_flags&KNTWR_NO_ARMY_INDEX),
                                                 samples && !(config.army_solver_flags&KNTWR_NO_ARMY_TARGETS),
                                                 samples && !(config.army_solver_flags&KNTWR_NO_ARMY_SEED)};
        const bool settled=mode==kntwr_army_solver::ModeMemo && samples && slots &&
            !(config.army_solver_flags&KNTWR_NO_ARMY_SETTLED);
        if(settled && !VirtualBudget(kntwr_army_solver::SettledBytes(config.workers))) return false;
        if (!kntwr_army_solver::Start(binding)) {
            const U solverFlag = config.va_watch_flags & (KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW);
            RecordError(ModuleError,solverFlag ? solverFlag : config.army_solver_flags);
            return false;
        }
        U words[KNTWR_ARMY_SOLVER_WORDS];
        if(settled && !kntwr_army_solver::StartSettled(config.workers)) {
            RecordError(StorageError,KNTWR_ARMY_SOLVER_MEMO); return false;
        }
        kntwr_army_samples::settled=settled;
        kntwr_army_samples::issue=settled && kntwr_army_samples::batch && !(config.army_solver_flags&KNTWR_NO_ARMY_ISSUE);
        kntwr_army_solver::Snapshot(words);
        if(!kntwr_formation_rank_active_matches(words,config.army_solver_flags)) {
            RecordError(ModuleError,config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS); return false;
        }
        if(formationRank) CaptureRankSnapshot();
    }
    if (config.va_watch_flags & (KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) {
        const U mode=allocCensusRequestedMode ? allocCensusRequestedMode : kntwr_alloc_census::kModeCensus;
        if (!VirtualBudget(kntwr_alloc_census::RequiredStorageBytes(mode))) return false;
        const kntwr_alloc_census::Binding binding={imageBase,imageSize,delta,mode,&clones};
        if (!kntwr_alloc_census::Start(binding)) { RecordError(ModuleError,config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)); return false; }
    }
    if (mask & KNTWR_COLLIDE) {
        kntwr_collide::Binding binding={delta,&ntw_pool_dispatch,Address(&pool),config.workers};
        if ((mask&KNTWR_LOCO) && (config.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)))
            binding.read_grid=&kntwr_loco::ReadGridForCollision;
        // Contact responses: shadow compares plans with the original callbacks; workers replay them.
        binding.contact_mode=(config.collide_flags&KNTWR_COLLIDE_CONTACT_SHADOW) ? kntwr_contact::ModeShadow :
            (config.collide_flags&KNTWR_COLLIDE_CONTACT_WORKERS) ? kntwr_contact::ModeWorkers : kntwr_contact::ModeOff;
        binding.no_dense_redistribution=(config.collide_flags&KNTWR_COLLIDE_NO_DENSE_REDISTRIBUTION)!=0;
        binding.no_contact_validation_workers=(config.collide_flags&KNTWR_COLLIDE_NO_VALIDATION_WORKERS)!=0;
        binding.no_effect_log=(config.collide_flags&KNTWR_COLLIDE_NO_EFFECT_LOG)!=0;
        binding.no_fused_gather=(config.collide_flags&KNTWR_COLLIDE_NO_FUSED_GATHER)!=0;
        binding.no_pipeline=(config.collide_flags&KNTWR_COLLIDE_NO_PIPELINE)!=0;
        binding.no_stream=(config.collide_flags&KNTWR_COLLIDE_NO_STREAM)!=0;
        binding.no_tail=(config.collide_flags&KNTWR_COLLIDE_NO_TAIL)!=0;
        binding.no_slot_order=(config.collide_flags&KNTWR_COLLIDE_NO_SLOT_ORDER)!=0;
        binding.no_packet_rows=(config.collide_flags&KNTWR_COLLIDE_NO_PACKET_ROWS)!=0;
        binding.no_fold=(config.collide_flags&KNTWR_COLLIDE_NO_FOLD)!=0;
        binding.no_reciprocal=(config.collide_flags&KNTWR_COLLIDE_NO_RECIPROCAL)!=0;
        binding.no_projection=(config.collide_flags&KNTWR_COLLIDE_NO_PROJECTION)!=0;
        if (!kntwr_collide::Start(binding)) { RecordError(ModuleError,KNTWR_COLLIDE); return false; }
        collideSampleReady=true;
        const U reservation=kntwr_collide::EstimateActivationBytes(activationCapacity);
        if(reservation==UINT32_MAX) { RecordError(StorageError,KNTWR_COLLIDE); return false; }
        if(!VirtualBudget(reservation)) return false;
        if(!kntwr_collide::Activate(reinterpret_cast<void*>(world.army),activationCapacity)) {
            RecordError(ModuleError,KNTWR_COLLIDE); return false;
        }
        collideSafetyReady=true;
    }
    if (mask & KNTWR_LOCO) {
        kntwr_loco::Binding binding={};
        binding.image_delta=delta;
        binding.wrap_clone=clones.entries[KNTWR_CLONE_LOCO_WRAP];
        binding.move_clone=clones.entries[KNTWR_CLONE_LOCO_MOVE];
        binding.selector_clone=clones.entries[KNTWR_CLONE_LOCO_SELECT];
        binding.class_wrap_clone=clones.entries[KNTWR_CLONE_LOCO_CLASS_WRAP];
        binding.use_clone=(config.loco_flags&KNTWR_LOCO_CLONE)!=0;
        binding.clone_bytes=KNTWR_LOCO_CLONE_BYTES;
        binding.use_parallel=(config.loco_flags&KNTWR_LOCO_PARALLEL)!=0;
        // Quiet overrides owner shadow comparisons even when both flags are supplied; port initialization is owned-service driven.
        binding.use_quiet=(config.loco_flags&KNTWR_LOCO_QUIET)!=0;
        binding.use_shadow=(config.loco_flags&KNTWR_LOCO_SHADOW)!=0 && !binding.use_quiet;
        binding.use_owned_services=(config.loco_flags&KNTWR_LOCO_OWNED_SERVICES)!=0;
        binding.use_grid=(config.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))!=0;
        binding.verify_grid=(config.loco_flags&KNTWR_LOCO_GRID_VERIFY)!=0;
        binding.grid_incremental=(config.loco_flags&KNTWR_LOCO_GRID_INCREMENTAL)!=0;
        binding.use_relink_shadow=(config.loco_flags&KNTWR_LOCO_RELINK_SHADOW)!=0;
        binding.use_relink_workers=(config.loco_flags&KNTWR_LOCO_RELINK_WORKERS)!=0;
        binding.use_cw_shadow=(config.loco_flags&KNTWR_LOCO_CW_SHADOW)!=0;
        binding.use_cw_workers=(config.loco_flags&KNTWR_LOCO_CW_WORKERS)!=0;
        binding.use_spatial_census=(config.loco_flags&KNTWR_LOCO_SPATIAL_CENSUS)!=0;
        binding.use_replay_phases=(config.loco_flags&KNTWR_LOCO_REPLAY_PHASES)!=0;
        binding.single_pass=(config.loco_flags&KNTWR_LOCO_SINGLE_PASS)!=0;
        binding.no_worker_stores=(config.loco_flags&KNTWR_LOCO_NO_WORKER_STORES)!=0;
        binding.no_tile_relinks=(config.loco_flags&KNTWR_LOCO_NO_TILE_RELINKS)!=0;
        binding.no_parked_workers=(config.loco_flags&KNTWR_LOCO_NO_PARKED_WORKERS)!=0;
        binding.no_fused_stores=(config.loco_flags&KNTWR_LOCO_NO_FUSED_STORES)!=0;
        binding.use_repeat=(config.loco_flags&KNTWR_LOCO_REPEAT)!=0;
        binding.no_narrow_stores=(config.loco_flags&KNTWR_LOCO_NO_NARROW_STORES)!=0;
        binding.use_grid_fusion=(config.loco_flags&KNTWR_LOCO_GRID_FUSION)!=0;
        binding.no_ordinal_map=(config.loco_flags&KNTWR_LOCO_NO_ORDINAL_MAP)!=0;
        binding.no_batch_heads=(config.loco_flags&KNTWR_LOCO_NO_BATCH_HEADS)!=0;
        binding.no_batch_tiles=(config.loco_flags&KNTWR_LOCO_NO_BATCH_TILES)!=0;
        binding.no_stall_sampling=(config.loco_flags&KNTWR_LOCO_NO_STALL_SAMPLING)!=0;
        binding.no_empty_geometry=(config.loco_flags&KNTWR_LOCO_NO_EMPTY_GEOMETRY)!=0;
        binding.no_compact_walk=(config.loco_flags&KNTWR_LOCO_NO_COMPACT_WALK)!=0;
        binding.no_ground_step=(config.loco_flags&KNTWR_LOCO_NO_GROUND_STEP)!=0;
        binding.no_steady_move=(config.loco_flags&KNTWR_LOCO_NO_STEADY_MOVE)!=0;
        binding.no_stream_move=(config.loco_flags&KNTWR_LOCO_NO_STREAM_MOVE)!=0;
        binding.dispatch=&ntw_pool_dispatch;
        binding.pool=Address(&pool);
        binding.workers=config.workers;
        binding.capture_at_tick=&CaptureAtTick;
        // Probation: the owner's relink window brackets replay and grid publication; heads stay armed outside it.
        if (config.loco_flags&KNTWR_LOCO_GRID_PROBATION) binding.grid_window=&kntwr_grid_probation::Window;
        if (!kntwr_loco::Start(binding)) { RecordError(ModuleError,KNTWR_LOCO); return false; }
        locoRunning=true; locoSampleReady=true;
        if (binding.use_owned_services || binding.use_grid) {
            const U reservation=kntwr_loco::EstimateActivationBytes(activationCapacity);
            if(reservation==UINT32_MAX) { RecordError(StorageError,KNTWR_LOCO); return false; }
            if(!VirtualBudget(reservation)) return false;
            // The disabled task route captures the immutable scene only; large
            // allocations and prefaults remain on this monitor thread.
            if(!kntwr_loco::ActivateOwned(reinterpret_cast<void*>(world.model),activationCapacity)) {
                if (WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0) RecordError(ModuleError,KNTWR_LOCO);
                return false;
            }
        }
        // After activation: the first arm happens at the first site-13 window close of this generation.
        if ((config.loco_flags&KNTWR_LOCO_GRID_PROBATION) && !ProbationStart()) { RecordError(ModuleError,KNTWR_LOCO); return false; }
    }
    if (mask & KNTWR_FORMATION) {
        nfr_config c={NFR_ABI,sizeof(c),delta,world.root,world.model,config.workers,256,4096,64u<<20,4};
        if (!StartModule(formation,&c)) return false;
    }
    if (mask & KNTWR_PATH) {
        npr_config c={NPR_ABI,sizeof(c),delta,world.root,world.model,world.path,
            clones.entries[KNTWR_CLONE_PATH_SCHEDULER],config.workers,16,0,0,0,0,0,Address(&pool),4};
        if (!StartModule(path,&c)) return false;
    }
    if (mask & KNTWR_BALLISTICS) {
        if (!records) records=static_cast<bal_record*>(VirtualAlloc(nullptr,sizeof(bal_record)*kProjectileCapacity,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        if (!records) { RecordError(StorageError,GetLastError()); return false; }
        memset(&ballistic,0,sizeof(ballistic));
        ballistic.abi=BAL_ABI_VERSION; ballistic.capacity=kProjectileCapacity; ballistic.records=records;
        ballistic.prefix_entry=clones.entries[KNTWR_CLONE_BAL_PREFIX];
        ballistic.orig_item=clones.entries[KNTWR_CLONE_BAL_ITEM];
        ballistic.tail_va=ballistic.orig_item+KNTWR_BAL_ITEM_TAIL_OFFSET;
        ballistic.one_ptr=V(0x1318048); ballistic.dispatch=FnAddress(&ntw_pool_dispatch);
        ballistic.dispatch_user=Address(&pool); ballistic.min_parallel=64; ballistic.chunk_items=32;
        ballistic.worker_entry=FnAddress(&bal_worker);
        nqc_config c={NQC_ABI,sizeof(c),delta,world.root,world.model,8192,32,FnAddress(&ntw_pool_dispatch),Address(&pool),
            clones.entries[KNTWR_CLONE_QUERY],V(0x10e8500),V(0x10e7030),V(0x10e83e0),V(0x5db450),
            clones.entries[KNTWR_CLONE_UNIT_HIT],V(0x809c00),
            Address(&kntwr_query_identity::manager),FnAddress(&CapacityQuerySeen)};
        if (!StartModule(query,&c)) return false;
    }
    return true;
}

// KNTWR_BRAIN: slot +0x0C of the 23 registry vtables (census: analysis/native-agent-loop-structure.md 2.1; every aligned table with
// [table+0x44]==0x64CC70). The loop 0x585D10 calls it once per active entity. Each slot publishes the entry site thunk of its family
// (the thunk times the call and runs the family clone); `original` is the exact value the slot must hold, or the install is refused.
U BrainEntryThunk(U site) {
    switch (site) {
    case 46: return FnAddress(&SiteCall46);
    case 47: return FnAddress(&SiteCall47);
    case 48: return FnAddress(&SiteCall48);
    case 49: return FnAddress(&SiteCall49);
    default: return FnAddress(&SiteCall50);
    }
}
void AddSlot(U address, U original, U replacement) { slots[slotCount++]={V(address),V(original),replacement,0,false,false}; }
bool FindVisualSlot(U& address) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    if (!Read(imageBase,&dos,sizeof(dos)) || !Read(imageBase+dos.e_lfanew,&nt,sizeof(nt))) {
        RecordError(VisualSlotCount,0); return false;
    }
    const U sections=imageBase+dos.e_lfanew+offsetof(IMAGE_NT_HEADERS32,OptionalHeader)+nt.FileHeader.SizeOfOptionalHeader;
    U hits=0;
    for (U i=0;i<nt.FileHeader.NumberOfSections;++i) {
        IMAGE_SECTION_HEADER section;
        if (!Read(sections+i*sizeof(section),&section,sizeof(section))) {
            RecordError(VisualSlotCount,0); return false;
        }
        if (memcmp(section.Name,".rdata",7)!=0) continue;
        const U size=section.Misc.VirtualSize;
        if (section.VirtualAddress>imageSize || size>imageSize-section.VirtualAddress) {
            RecordError(VisualSlotCount,0); return false;
        }
        for (U offset=0;offset+4<=size;offset+=4) {
            U value=0;
            const U candidate=imageBase+section.VirtualAddress+offset;
            if (!Word(candidate,value)) { RecordError(SlotProtection,candidate); return false; }
            if (value==V(0x779e60)) { address=candidate; ++hits; }
        }
    }
    if (hits!=1) { RecordError(VisualSlotCount,hits); return false; }
    return true;
}
bool BuildSlots() {
    slotCount=0;
    if (config.army_solver_flags & KNTWR_UNIT_ORDER_TRACE) AddSlot(0x1324B58,0x5819D0,FnAddress(&kntwr_unit_phases::ObserveOrder));
    if (config.enabled_mask & KNTWR_BATCH64) AddSlot(0x1345374,0x78bac0,clones.entries[KNTWR_CLONE_BATCH_WORKER]);
    if (config.scheduling_flags & KNTWR_SNAPSHOT_WORKERS)
        AddSlot(kntwr_snapshot_workers::kExecuteSlot,kntwr_snapshot_workers::kExecuteVa,FnAddress(&kntwr_snapshot_workers::ExecuteGate));
    if (config.enabled_mask & KNTWR_FORMATION) {
        const U tables[]={0x13239b0,0x13239f0,0x1323a30,0x1323a70,0x1323ab0,0x1323af0};
        for (U table:tables) AddSlot(table+4,0x581200,clones.entries[KNTWR_CLONE_FORM_COMMAND]);
    } else if(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) AddSlot(0x13239F4,0x581200,FnAddress(&RelayoutGate));
    if (config.enabled_mask & (kSimulation|KNTWR_PROFILE)) AddSlot(0x132e954,0x5cc390,clones.entries[KNTWR_CLONE_TASK]);
    if ((config.enabled_mask & (KNTWR_PROFILE|KNTWR_AI_ASYNC2)) || (config.ai_prepass_flags & (KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY))) AddSlot(0x133e2dc,0x702bb0,FnAddress(&WalkStateGate));
    // --ai-prepass-census: +0x10 of the ten node classes (pinned 0x7D7BF0) -> NodeThinkGate (clone only inside a site-34 scope on the
    // executing thread). --ai-presize: the only vtable word reaching 0x551FE0 (0x13247EC = 0x56A610) -> the PRESIZE clone chain.
    if (config.ai_prepass_flags & KNTWR_AI_PREPASS_CENSUS)
        for (U i=0;i<kntwr_prepass::kNodeThinkSlotCount;++i)
            AddSlot(kntwr_prepass::kNodeThinkSlots[i],kntwr_prepass::kNodeThinkOriginal,kntwr_prepass::NodeThinkGateAddress());
    if (config.ai_prepass_flags & KNTWR_AI_PRESIZE)
        AddSlot(kntwr_prepass::kPresizeSlot,kntwr_prepass::kPresizeSlotOriginal,clones.entries[KNTWR_CLONE_PRESIZE_56A610]);
    // --army-storm-census route gates: the 0x581AE0 execute slot of the class-1325470 assignment command (R2) and the 0x617510 state-enter
    // that builds it (R1); both gates run the original unless the tick owner is inside a census epoch.
    if (config.va_watch_flags & (KNTWR_ARMY_STORM_CENSUS|KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) {
        AddSlot(0x1325474,0x581ae0,FnAddress(&StormRoute2Gate));
        AddSlot(0x1331e74,0x617510,FnAddress(&StormRoute1Gate));
    } else if (config.army_solver_flags&(KNTWR_ARMY_SOLVER_WORKERS|KNTWR_FORMATION_RANK_FLAGS)) {
        AddSlot(0x1325474,0x581ae0,FnAddress(&StormRoute2Gate)); // R2 only; no R1 state-enter clone for rank/workers
    }
    // --army-solver-memo/-shadow (and --army-storm-census, which times the entry): the second R1 state-enter (0x1332110 = 0x611CF0), entered
    // through SolverRoute1bGate (SOLVER_65D7D0 clone chain with a solver bit, the original with census only).
    if (config.va_watch_flags & (KNTWR_ARMY_STORM_CENSUS|KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) AddSlot(0x1332110,0x611cf0,FnAddress(&SolverRoute1bGate));
    // KNTWR_AI_ASYNC2 observer LOS route: slot 16 of 0x13376FC, routed by thread (Ai2ObserverRoute).
    if (config.enabled_mask & KNTWR_AI_ASYNC2) AddSlot(0x13376fc+4*16,0x6a95a0,FnAddress(&Ai2ObserverGate));
    // --ai-poly* and --ai-prepass-census: the same slot, routed to the PS_* clone chain inside a site-34 scope (PsObserverRoute). Census-only
    // runs reach the AI_WALK clone through the timed SITE_CALL_40 thunk (PsWalkCall target), so the census observes the 0x808492 route.
    // --ai-spiral-*: the same PS_* route (its PS_LADDER/PS_SPIRAL forwarders count and cap), plus the fallback observer (0x7524A0) and
    // inline controller (0x826E80) counting gates; no other feature publishes those two words.
    if (config.ai_prepass_flags & (KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY|KNTWR_AI_SPIRAL_BITS)) AddSlot(0x13376fc+4*16,0x6a95a0,FnAddress(&PsObserverGate));
    // --ai-record-test*: the alternate delegate class 0x13376AC, slot 16 (0x13376EC = 0x6A99E0), routed on the planner thread into PS_6A99E0.
    if (config.ai_prepass_flags & KNTWR_AI_RECORD_TEST_BITS) AddSlot(0x13376ac+4*16,0x6a99e0,FnAddress(&PsAltObserverGate));
    // --ai-claim-once: the same fallback slot. With the spiral census the census gate stays in the slot and calls the claim-once gate as its native.
    if (config.ai_prepass_flags & KNTWR_AI_SPIRAL_BITS) {
        AddSlot(kntwr_spiral::kFallbackSlot,kntwr_spiral::kFallbackOriginal,FnAddress(&kntwr_spiral::FallbackGate));
        AddSlot(kntwr_spiral::kControllerSlot,kntwr_spiral::kControllerOriginal,FnAddress(&kntwr_spiral::ControllerGate));
    } else if (config.ai_ctrl_flags & KNTWR_AI_CLAIM_BITS) AddSlot(kntwr_claim_once::kFallbackSlot,kntwr_claim_once::kFallbackOriginal,FnAddress(&kntwr_claim_once::Gate));
    // --brain-target-cull* / --brain-retarget-jitter: the combat node step slot (0x1333E44 = 0x66D750) -> NodeStepGate (the clone runs only on the tick thread inside site 6).
    if ((config.ai_ctrl_flags & KNTWR_AI_BRAIN_STEP_BITS) || (config.enabled_mask & (KNTWR_CAVALRY_ORBIT|KNTWR_SOLDIER_TAIL)))
        AddSlot(kntwr_retarget_jitter::kVtableSlot,kntwr_retarget_jitter::kThunk,FnAddress(&NodeStepGate));
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) {
        AddSlot(0x132ba04 + 0x188, 0x5dd450, FnAddress(&CavalryMoveGate));
        AddSlot(0x132ba04 + 0x110, 0x5dcde0, FnAddress(&CavalryCombatGate));
        AddSlot(0x132ba04 + 0x118, 0x5dce70, FnAddress(&CavalryGoGate));
        AddSlot(0x1324080, 0x529d80, FnAddress(&CavalryAttackRowDtorGate)); // attack-row dtor slot 0: retained-intent observation
    }
    // Owned battle dispatch recognizes the native entry families directly; legacy
    // profiling thunks must not hide their capabilities or unit associations.
    // Site 6 timing and owned phase/row receipts remain the selected observers.
    if (!BattleDod() && (config.enabled_mask & KNTWR_BRAIN) && !(config.enabled_mask & KNTWR_BRAIN2))
        for (const BrainTable& t:kBrainTables) AddSlot(t.table+kBrainSlotOffset,t.original,BrainEntryThunk(t.site));
    if ((config.enabled_mask & KNTWR_VISUAL) || kntwr_frame_phases::Active()) {
        U address=0;
        if (!FindVisualSlot(address)) return false;
        if (kntwr_frame_phases::Active() && address!=V(0x1341178)) {
            RecordError(SlotConflict,address); return false;
        }
        slots[slotCount++]={address,V(0x779e60),FnAddress(&VisualApplyThunk),0,false,false};
        visualWords[VwSlot]=address;
    }
    censusSlotFirst=censusSlotEnd=slotCount;
    if (config.enabled_mask & KNTWR_AI_CENSUS) {
        // Observation-only vtable-slot gates: each word is pinned to its audited original, swapped atomically like every other slot.
        const kntwr_ai_census::Pin* pins=kntwr_ai_census::Pins();
        for (U i=0;i<kntwr_ai_census::kPinCount;++i)
            AddSlot(pins[i].vtable+4*pins[i].slot,pins[i].original,kntwr_ai_census::Gate(pins[i].target));
        censusSlotEnd=slotCount;
    }
    if (config.enabled_mask & KNTWR_AI_ASYNC2) {
        // Join/marshal gates on the delegate replacement, destructor and command-callback slots (pinned originals).
        const kntwr_ai_async2::Pin* pins=kntwr_ai_async2::Pins();
        for (U i=0;i<kntwr_ai_async2::kPinCount;++i)
            if (pins[i].vtable) AddSlot(pins[i].vtable+4*pins[i].slot,pins[i].original,kntwr_ai_async2::Gate(i));
    }
    allocCensusSlotFirst=allocCensusSlotEnd=slotCount;
    if (!(config.scheduling_flags&KNTWR_RECORD_ARENA) && (config.va_watch_flags & (KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) &&
        ((allocCensusRequestedMode ? allocCensusRequestedMode : kntwr_alloc_census::kModeCensus) & kntwr_alloc_census::kModeCensus)) {
        AddSlot(kntwr_alloc_census::kProviderAllocSlot,kntwr_alloc_census::kProviderAllocOriginal,kntwr_alloc_census::AllocGateAddress());
        AddSlot(kntwr_alloc_census::kProviderFreeSlot,kntwr_alloc_census::kProviderFreeOriginal,kntwr_alloc_census::FreeGateAddress());
        allocCensusSlotEnd=slotCount;
    }
    return true;
}
U CensusSlotsOwned() { // monitor thread only: census pins currently swapped in (slots are published/restored there)
    U owned=0;
    for (U i=censusSlotFirst;i<censusSlotEnd && i<slotCount;++i) if (slots[i].owned) ++owned;
    return owned;
}
U AllocCensusSlotsOwned() {
    U owned=0;
    for (U i=allocCensusSlotFirst;i<allocCensusSlotEnd && i<slotCount;++i) if (slots[i].owned) ++owned;
    return owned;
}
bool RestoreProtection(Slot& slot) {
    if (!slot.protectionDirty) return true;
    DWORD ignored=0;
    if (!VirtualProtect(reinterpret_cast<void*>(slot.address),4,slot.protection,&ignored)) {
        RecordError(SlotProtection,slot.address); return false;
    }
    slot.protectionDirty=false;
    return true;
}
bool SwapSlot(Slot& slot, bool install) {
    U current=0;
    if (!Word(slot.address,current)) { RecordError(SlotProtection,slot.address); return false; }
    const U expected=install ? slot.original : slot.replacement;
    const U replacement=install ? slot.replacement : slot.original;
    if (!install && current==slot.original) { slot.owned=false; return RestoreProtection(slot); }
    if (current!=expected) {
        if (!install) RestoreProtection(slot);
        RecordError(SlotConflict,slot.address); return false;
    }
    MEMORY_BASIC_INFORMATION memory={};
    if (!VirtualQuery(reinterpret_cast<void*>(slot.address),&memory,sizeof(memory)) || memory.State!=MEM_COMMIT ||
        memory.AllocationBase!=reinterpret_cast<void*>(imageBase) || (memory.Protect&(PAGE_GUARD|PAGE_NOACCESS))) {
        RecordError(SlotProtection,slot.address); return false;
    }
    if (install && memory.Protect!=PAGE_READONLY) { RecordError(SlotProtection,slot.address); return false; }
    DWORD old=0;
    if (!VirtualProtect(reinterpret_cast<void*>(slot.address),4,PAGE_READWRITE,&old)) {
        RecordError(SlotProtection,slot.address); return false;
    }
    if (install) slot.protection=old;
    slot.protectionDirty=true;
    const U prior=static_cast<U>(_InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(slot.address),
                                                           static_cast<LONG>(replacement),static_cast<LONG>(expected)));
    if (prior==expected) slot.owned=install;
    const bool protection=RestoreProtection(slot);
    if (prior!=expected) RecordError(SlotConflict,slot.address);
    return protection && prior==expected;
}
bool CaptureAtTick(void (*capture)(void*), void* context) {
    Slot* task=nullptr;
    for (U i=0;i<slotCount;++i) if (slots[i].address==V(0x132e954)) { task=&slots[i]; break; }
    if (!task || Load(&activationCapture.state) || WaitForSingleObject(stopEvent,0)==WAIT_OBJECT_0) return false;
    activationCapture.model=world.model;
    activationCapture.capture=capture;
    activationCapture.context=context;
    if (!task->owned && !SwapSlot(*task,true)) {
        activationCapture.capture=nullptr; activationCapture.context=nullptr; activationCapture.model=0;
        return false;
    }
    _InterlockedExchange(&activationCapture.state,1);
    const ULONGLONG deadline=GetTickCount64()+kActivationCaptureTimeoutMs;
    bool completed=false;
    for (;;) {
        const LONG state=Load(&activationCapture.state);
        if (state==3) { completed=true; break; }
        if (state==1 && (GetTickCount64()>=deadline || WaitForSingleObject(stopEvent,0)==WAIT_OBJECT_0 ||
                         !BoundModel(world.model)) &&
            _InterlockedCompareExchange(&activationCapture.state,0,1)==1) break;
        // A running capture owns this stack context: it must complete before
        // cancellation/teardown can reclaim either the context or owned arenas.
        Sleep(1);
    }
    _InterlockedExchange(&activationCapture.state,0);
    activationCapture.capture=nullptr; activationCapture.context=nullptr; activationCapture.model=0;
    return completed;
}
U ModuleStorageBytes() {
    return (formation.state ? formation.state[NFR_S_STORAGE_BYTES] : 0)+(query.state ? query.state[NQC_S_STORAGE_BYTES] : 0)+
        (pathStorage ? *pathStorage : 0)+
        (records ? sizeof(bal_record)*kProjectileCapacity : 0)+kntwr_unit_neighbors::StorageBytes()+
        static_cast<U>(kntwr_native_view::StorageBytes());
}
void PublishStorageSnapshot() {
    SampleMemoryStorage();
    const U held=ModuleStorageBytes();
    StateBegin();
    kntwr_state.storage_bytes=held;
    kntwr_state.retained_bytes=held+clones.allocation_bytes;
    PublishMemory();
    StateEnd();
}
void SampleCounters() {
    SampleVirtualMemory(false);
    SampleMemoryStorage();
    U chunks=0;
    if (poolReady) for (U i=0;i<pool.workers && i<NTW_POOL_MAX_WORKERS;++i) chunks+=pool.slots[i].chunks;
    StateBegin();
    PublishMemory();
    kntwr_state.active_mask=static_cast<U>(Load(&enabled))&~static_cast<U>(Load(&budgetDisabledMask));
    kntwr_state.tick=world.model ? WordOrZero(world.model+0x58) : 0;
    kntwr_state.path_completed=path.state ? path.state[NPR_S_CONSUMED] : 0;
    kntwr_state.formation_committed=formation.state ? formation.state[NFR_S_COMMITTED] : 0;
    kntwr_state.ballistic_committed=ballistic.st_committed;
    kntwr_state.collision_cache_hits=query.state ? query.state[NQC_S_CACHE_HITS] : 0;
    kntwr_state.worker_chunks=chunks+(formation.state ? formation.state[NFR_S_WORKER_CHUNKS] : 0);
    const U held=ModuleStorageBytes();
    kntwr_state.storage_bytes=held;
    kntwr_state.retained_bytes=held+clones.allocation_bytes;
    kntwr_state.path_fallbacks=path.state ? path.state[NPR_S_FALLBACKS] : 0;
    kntwr_state.path_refused=path.state ? path.state[NPR_S_REJECTED]+path.state[NPR_S_STALE] : 0;
    kntwr_state.formation_epochs=formation.state ? formation.state[NFR_S_EPOCHS] : 0;
    kntwr_state.formation_refused=formation.state ? formation.state[NFR_S_FALLBACKS]+formation.state[NFR_S_REJECTED] : 0;
    kntwr_state.ballistic_stages=ballistic.st_stages;
    for (U i=0;i<16;++i) {
        kntwr_state.formation_words[i]=formation.state ? formation.state[i] : 0;
        kntwr_state.query_words[i]=query.state ? query.state[i] : 0;
    }
    static_assert(NPR_STATE_WORDS<=24, "path words fit the status copy");
    for (U i=0;i<24;++i) kntwr_state.path_words[i]=(path.state && i<NPR_STATE_WORDS) ? path.state[i] : 0;
    const U balWords[8]={ballistic.st_stages,ballistic.st_items,ballistic.st_skip,ballistic.st_prefixed,
                         ballistic.st_committed,ballistic.st_rejected,ballistic.st_overflow,ballistic.st_unmatched};
    for (U i=0;i<8;++i) kntwr_state.ballistic_words[i]=balWords[i];
    static_assert(NFR_DIAG_WORDS==192 && sizeof(kntwr_state.formation_diag)==sizeof(U)*NFR_DIAG_WORDS,"formation_diag mirrors nfr_diag");
    for (U i=0;i<NFR_DIAG_WORDS;++i) kntwr_state.formation_diag[i]=formationDiag ? formationDiag[i] : 0;
    for (U i=0;i<16;++i) kntwr_state.sim_words[i]=simWords[i];
    remainderTiming::Snapshot(kntwr_state.tick_remainder_words);
    kntwr_avoidance::Snapshot(kntwr_state.avoidance_words,kntwr_state.avoidance_refusal_words,
                              kntwr_state.avoidance_tracker_words,kntwr_state.group_words);
    static_assert(sizeof(kntwr_avoidance::combatStrata)==sizeof kntwr_state.combat_strata_words);
    kntwr_avoidance::SnapshotCombat(kntwr_state.combat_strata_words);
    static_assert(sizeof(kntwr_avoidance::CombatTotals)==(KNTWR_CONTACT_BATCH_WORDS-9)*sizeof(U));
    memcpy(const_cast<U*>(kntwr_state.contact_batch_words)+9,&kntwr_avoidance::combatTotals,sizeof(kntwr_avoidance::CombatTotals));
    for (U i=0;i<64;++i) kntwr_state.planner_words[i]=plannerWords[i];
    for (U i=0;i<3;++i) plannerWalkWords[12+i]=kntwr_walk_memo::counters[1+i];
    for (U i=0;i<16;++i) kntwr_state.planner_walk_words[i]=plannerWalkWords[i];
    for (U i=0;i<16;++i) kntwr_state.ai_words[i]=aiWords[i];
    for (U i=0;i<16;++i) kntwr_state.ai_ctrl_words[i]=aiCtrlWords[i];
    for (U i=0;i<32;++i) kntwr_state.ai_extra_words[i]=aiExtra[i];
    for (U i=0;i<8;++i) kntwr_state.ai_slice_words[i]=aiSliceWords[i];
    for (U i=0;i<2;++i) kntwr_state.ai_slice_site_words[i]=aiSliceSiteWords[i];
    for (U i=0;i<KNTWR_AI_SLICE_BUDGET_WORDS;++i) kntwr_state.ai_slice_budget_words[i]=aiBudgetWords[i];
    for (U i=0;i<8;++i) kntwr_state.ai_park_words[i]=aiParkWords[i];
    for (U i=0;i<8;++i) kntwr_state.ai_validation_words[i]=aiValidationWords[i];
    for (U i=0;i<KNTWR_AI_COMPLETION_WORDS;++i) kntwr_state.ai_completion_words[i]=aiCompletionWords[i];
    for (U i=0;i<KNTWR_PLANNER_TAIL_WORDS;++i) kntwr_state.planner_tail_words[i]=kntwr_planner_tail::words[i];
    kntwr_ai_async2::Snapshot(kntwr_state.ai_async2_words);
    kntwr_ai_async2::RouteSnapshot(kntwr_state.ai_async2_route_words);
    kntwr_ai_async2::DeferredSnapshot(kntwr_state.ai_deferred_words);
    kntwr_state.ai_slice_words[AsParked]=0; // no OS suspension, including while idle
    kntwr_state.ai_slice_words[AsThread]=aiThreadId;
    for (U i=0;i<KNTWR_BRAIN_WORDS;++i) kntwr_state.brain_words[i]=brainWords[i];
    for (U i=0;i<KNTWR_BRAIN_STATE_WORDS;++i) kntwr_state.brain_state_words[i]=brainStateWords[i];
    if(config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) kntwr_move_census::Snapshot(kntwr_state.brain_stage_words);
    kntwr_contact::SampleAvoidWords(const_cast<U&>(collisionWords[28]),const_cast<U&>(collisionWords[29]),
        const_cast<U&>(collisionWords[30]),const_cast<U&>(collisionWords[31]));
    if(world.army && BoundModel(world.model)) SampleCapacity(world.army);
    bool allAvoid=true;
    for(const Slot& slot:avoidSlots) allAvoid=allAvoid && slot.owned;
    capacityWords[KNTWR_CAP_GUARD_ACTIVE_BITS]=
        ((Load(&enabled) && Load(&tickRouteInstalled) && siteCallees[5]==FnAddress(&CollisionStageGate) &&
          (config.enabled_mask&kManagerRouted) && !(config.enabled_mask&KNTWR_FORMATION)) ? 1u : 0u) |
        (allAvoid ? 2u : 0u) |
        ((world.army && WordOrZero(world.army+0x1F0)>65536) ? 4u : 0u) |
        (LargeBattle() ? 8u : 0u);
    for(U i=0;i<KNTWR_CAPACITY_WORDS;++i) kntwr_state.capacity_words[i]=capacityWords[i];
    for (U i=0;i<KNTWR_COLLISION_WORDS;++i) kntwr_state.collision_words[i]=collisionWords[i];
    // Keep the last completed owned-stage counters after emergency retirement.
    if(!budgetRetired) {
        U collideWords[KNTWR_COLLIDE_WORDS]={};
        static_assert(kntwr_collide::WordCount==KNTWR_COLLIDE_WORDS, "solver status word contract");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::Sample(collideWords);
        for (U i=0;i<KNTWR_COLLIDE_WORDS;++i) kntwr_state.collide_words[i]=collideWords[i];
        U collideSourceWords[KNTWR_COLLIDE_SOURCE_WORDS]={};
        static_assert(kntwr_collide::SourceWordCount==KNTWR_COLLIDE_SOURCE_WORDS, "collision source status word contract");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SampleSource(collideSourceWords);
        for (U i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) kntwr_state.collide_source_words[i]=collideSourceWords[i];
        U phaseWords[KNTWR_COLLIDE_PHASE_WORDS]={};
        static_assert(kntwr_collide::PhaseWordCount==KNTWR_COLLIDE_PHASE_WORDS, "collision phase status word contract");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SamplePhases(phaseWords);
        for (U i=0;i<KNTWR_COLLIDE_PHASE_WORDS;++i) kntwr_state.collide_phase_words[i]=phaseWords[i];
        U effects[KNTWR_COLLIDE_EFFECT_WORDS]={};
        static_assert(kntwr_collide::EffectWordCount==KNTWR_COLLIDE_EFFECT_WORDS, "collision effect status word contract");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SampleEffects(effects);
        for (U i=0;i<KNTWR_COLLIDE_EFFECT_WORDS;++i) kntwr_state.collide_effect_words[i]=effects[i];
        U pipeline[KNTWR_COLLIDE_PIPELINE_WORDS]={};
        static_assert(kntwr_collide::PipelineWordCount==KNTWR_COLLIDE_PIPELINE_WORDS, "collision pipeline status");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SamplePipeline(pipeline);
        for (U i=0;i<KNTWR_COLLIDE_PIPELINE_WORDS;++i) kntwr_state.collide_pipeline_words[i]=pipeline[i];
        U collideTail[KNTWR_COLLIDE_TAIL_WORDS]={};
        static_assert(kntwr_collide::TailWordCount==KNTWR_COLLIDE_TAIL_WORDS, "collision tail status");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SampleTail(collideTail);
        for (U i=0;i<KNTWR_COLLIDE_TAIL_WORDS;++i) kntwr_state.collide_tail_words[i]=collideTail[i];
        U collideOrder[KNTWR_COLLIDE_ORDER_WORDS]={};
        static_assert(kntwr_collide::OrderWordCount==KNTWR_COLLIDE_ORDER_WORDS, "collision order status");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SampleOrder(collideOrder);
        for (U i=0;i<KNTWR_COLLIDE_ORDER_WORDS;++i) kntwr_state.collide_order_words[i]=collideOrder[i];
        static_assert(kntwr_collide::StallWordCount==KNTWR_COLLIDE_STALL_WORDS,"collision stall layout");
        U stalls[KNTWR_COLLIDE_STALL_WORDS]={};
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) kntwr_collide::SampleStalls(stalls);
        for (U i=0;i<KNTWR_COLLIDE_STALL_WORDS;++i) kntwr_state.collide_stall_words[i]=stalls[i];
        static_assert(kntwr_collide::WorstWordCount==KNTWR_COLLIDE_WORST_WORDS,"collision worst dispatch layout");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady)
            kntwr_collide::SampleWorst(const_cast<U*>(kntwr_state.collide_worst_words));
        static_assert(kntwr_collide::PacketWordCount==KNTWR_COLLIDE_PACKET_WORDS,"collision packet status");
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady)
            kntwr_collide::SamplePacket(const_cast<U*>(kntwr_state.collide_packet_words));
        static_assert(kntwr_collide::FoldWordCount==KNTWR_COLLIDE_FOLD_WORDS);
        static_assert(kntwr_collide::ReciprocalWordCount==5);
        if ((config.enabled_mask&KNTWR_COLLIDE) && collideSampleReady) {
            kntwr_collide::SampleFold(const_cast<U*>(kntwr_state.collide_fold_words));
            kntwr_collide::SampleReciprocal(const_cast<U*>(kntwr_state.contact_batch_words));
            static_assert(kntwr_collide::ProjectionWordCount==KNTWR_COLLIDE_PROJECTION_WORDS);
            kntwr_collide::SampleProjection(const_cast<U*>(kntwr_state.collide_projection_words));
        }
        U contactWords[KNTWR_COLLIDE_CONTACT_WORDS]={};
        static_assert(kntwr_contact::WordCount==KNTWR_COLLIDE_CONTACT_WORDS, "contact response status word contract");
        if ((config.collide_flags&(KNTWR_COLLIDE_CONTACT_SHADOW|KNTWR_COLLIDE_CONTACT_WORKERS)) && collideSampleReady)
            kntwr_contact::Sample(contactWords);
        for (U i=0;i<KNTWR_COLLIDE_CONTACT_WORDS;++i) kntwr_state.collide_contact_words[i]=contactWords[i];
        U locoWords[KNTWR_LOCO_WORDS]={}, locoGateWords[KNTWR_LOCO_GATE_WORDS]={};
        U locoServiceWords[KNTWR_LOCO_SERVICE_WORDS]={};
        U locoGridWords[KNTWR_LOCO_GRID_WORDS]={}, locoParallelWords[KNTWR_LOCO_PARALLEL_WORDS]={};
        U sweepWords[KNTWR_SWEEP_WORDS]={}, resolveWords[KNTWR_RESOLVE_WORDS]={};
        U envWords[KNTWR_ENV_WORDS]={}, envTargetWords[KNTWR_ENV_TARGET_WORDS]={};
        U resolveFrameWords[KNTWR_RESOLVE_FRAME_WORDS]={};
        U locoOwnedWords[KNTWR_LOCO_OWNED_WORDS]={};
        U locoOwnedDetailWords[KNTWR_LOCO_OWNED_DETAIL_WORDS]={};
        U locoOwnedPhaseWords[KNTWR_LOCO_OWNED_PHASE_WORDS]={};
        U locoStoreWords[KNTWR_LOCO_STORE_WORDS]={};
        U locoTickPassWords[KNTWR_LOCO_TICK_PASS_WORDS]={};
        U locoFusionWords[KNTWR_LOCO_FUSION_WORDS]={};
        U locoRepeatWords[KNTWR_LOCO_REPEAT_WORDS]={};
        U locoGridReasonWords[KNTWR_LOCO_GRID_REASON_WORDS]={};
        U locoGridMapWords[KNTWR_LOCO_GRID_MAP_WORDS]={};
        U locoTailWords[KNTWR_LOCO_TAIL_WORDS]={};
        U locoStallWords[KNTWR_LOCO_STALL_WORDS]={};
        U locoClockWords[KNTWR_LOCO_CLOCK_WORDS]={};
        U locoWorstWords[KNTWR_LOCO_WORST_WORDS]={};
        U locoSteadyWords[KNTWR_LOCO_STEADY_WORDS]={};
        U locoGroundWords[KNTWR_LOCO_GROUND_WORDS]={};
        U locoMotionWords[KNTWR_LOCO_MOTION_WORDS]={};
        U locoStreamWords[KNTWR_LOCO_STREAM_WORDS]={};
        U locoOwnedLoadWords[KNTWR_LOCO_OWNED_LOAD_WORDS]={};
        U locoGridV2Words[KNTWR_LOCO_GRID_V2_WORDS]={};
        U locoRelinkWords[KNTWR_LOCO_RELINK_WORDS]={};
        U locoCwWords[KNTWR_LOCO_CW_WORDS]={};
        U locoGridBuildWords[KNTWR_LOCO_GRID_BUILD_WORDS]={};
        static_assert(kntwr_loco::SpatialWordCount==KNTWR_LOCO_SPATIAL_WORDS, "loco spatial census status word contract");
        static_assert(kntwr_loco::ReplayPhaseWordCount==KNTWR_LOCO_REPLAY_PHASE_WORDS, "loco replay phase word contract");
        static_assert(kntwr_loco::GridBuildWordCount==KNTWR_LOCO_GRID_BUILD_WORDS, "loco grid build status word contract");
        static_assert(kntwr_loco::WordCount==KNTWR_LOCO_WORDS, "loco status word contract");
        static_assert(kntwr_loco::GateWordCount==KNTWR_LOCO_GATE_WORDS, "loco all-gates status word contract");
        static_assert(kntwr_loco::ServiceWordCount==KNTWR_LOCO_SERVICE_WORDS, "loco service timing status word contract");
        static_assert(kntwr_loco::GridWordCount==KNTWR_LOCO_GRID_WORDS, "loco grid status word contract");
        static_assert(kntwr_loco::GridV2WordCount==KNTWR_LOCO_GRID_V2_WORDS, "loco grid v2 status word contract");
        static_assert(kntwr_loco::RelinkWordCount==KNTWR_LOCO_RELINK_WORDS, "loco relink status word contract");
        static_assert(kntwr_loco::CwWordCount==KNTWR_LOCO_CW_WORDS, "loco class-wrapper census status word contract");
        static_assert(kntwr_loco::ParallelWordCount==KNTWR_LOCO_PARALLEL_WORDS, "loco parallel status word contract");
        static_assert(kntwr_sweep::WordCount==KNTWR_SWEEP_WORDS && kntwr_resolve::WordCount==KNTWR_RESOLVE_WORDS, "shadow status word contract");
        static_assert(kntwr_env::WordCount==KNTWR_ENV_WORDS && KNTWR_ENV_TARGET_WORDS==64, "environment shadow status word contract");
        static_assert(kntwr_resolve::FrameWordCount==KNTWR_RESOLVE_FRAME_WORDS, "resolve frame status word contract");
        static_assert(kntwr_loco::OwnedWordCount==KNTWR_LOCO_OWNED_WORDS, "loco owned-service status word contract");
        static_assert(kntwr_loco::OwnedDetailWordCount==KNTWR_LOCO_OWNED_DETAIL_WORDS, "loco owned-service detail status word contract");
        static_assert(kntwr_loco::OwnedPhaseWordCount==KNTWR_LOCO_OWNED_PHASE_WORDS, "loco owned phase status word contract");
        static_assert(kntwr_loco::StoreWordCount==KNTWR_LOCO_STORE_WORDS, "loco store status word contract");
        static_assert(kntwr_loco::TickPassWordCount==KNTWR_LOCO_TICK_PASS_WORDS, "loco tick pass status word contract");
        static_assert(kntwr_loco::FusionWordCount==KNTWR_LOCO_FUSION_WORDS, "loco fusion status word contract");
        static_assert(kntwr_loco::RepeatWordCount==KNTWR_LOCO_REPEAT_WORDS, "loco repeat status word contract");
        static_assert(kntwr_loco::GridReasonWordCount==KNTWR_LOCO_GRID_REASON_WORDS, "loco grid reason status word contract");
        static_assert(kntwr_loco::GridMapWordCount==KNTWR_LOCO_GRID_MAP_WORDS, "loco grid map status word contract");
        static_assert(kntwr_loco::TailWordCount==KNTWR_LOCO_TAIL_WORDS, "loco tail status word contract");
        static_assert(kntwr_loco::StallWordCount==KNTWR_LOCO_STALL_WORDS, "loco stall status word contract");
        static_assert(kntwr_loco::ClockWordCount==KNTWR_LOCO_CLOCK_WORDS, "loco clock status word contract");
        static_assert(kntwr_loco::WorstWordCount==KNTWR_LOCO_WORST_WORDS, "loco worst status word contract");
        static_assert(kntwr_loco::SteadyWordCount==KNTWR_LOCO_STEADY_WORDS, "loco steady status word contract");
        static_assert(kntwr_loco::GroundWordCount==KNTWR_LOCO_GROUND_WORDS, "loco ground status word contract");
        static_assert(kntwr_loco::MotionWordCount==KNTWR_LOCO_MOTION_WORDS, "loco motion status word contract");
        static_assert(kntwr_loco::StreamWordCount==KNTWR_LOCO_STREAM_WORDS, "loco stream status word contract");
        static_assert(kntwr_loco::OwnedLoadWordCount==KNTWR_LOCO_OWNED_LOAD_WORDS, "loco owned load status word contract");
        if ((config.enabled_mask&KNTWR_LOCO) && locoSampleReady) {
            kntwr_loco::Sample(locoWords);
            kntwr_loco::SampleGates(locoGateWords);
            kntwr_loco::SampleServices(locoServiceWords);
            kntwr_loco::SampleGrid(locoGridWords);
            kntwr_loco::SampleGridV2(locoGridV2Words);
            kntwr_loco::SampleRelink(locoRelinkWords);
            kntwr_loco::SampleClassWrapper(locoCwWords);
            kntwr_loco::SampleGridBuild(locoGridBuildWords);
            // Direct destination preserves the last complete row if another reader holds the try-gate.
            kntwr_loco::SampleSpatial(const_cast<U*>(kntwr_state.loco_spatial_words),
                                      const_cast<U*>(kntwr_state.loco_replay_phase_words));
            kntwr_loco::SampleParallel(locoParallelWords);
            kntwr_sweep::Sample(sweepWords);
            kntwr_resolve::Sample(resolveWords);
            kntwr_env::Sample(envWords, envTargetWords);
            kntwr_resolve::SampleFrames(resolveFrameWords);
            kntwr_loco::SampleOwned(locoOwnedWords);
            kntwr_loco::SampleOwnedDetails(locoOwnedDetailWords);
            kntwr_loco::SampleOwnedPhase(locoOwnedPhaseWords,locoStoreWords,locoTickPassWords,locoFusionWords,locoRepeatWords,locoGridReasonWords,locoGridMapWords);
            kntwr_loco::SampleTail(locoTailWords);
            kntwr_loco::SampleStalls(locoStallWords);
            kntwr_loco::SampleClocks(locoClockWords);
            kntwr_loco::SampleWorst(locoWorstWords);
            kntwr_loco::SampleSteady(locoSteadyWords);
            kntwr_loco::SampleGround(locoGroundWords);
            kntwr_loco::SampleMotion(locoMotionWords);
            kntwr_loco::SampleStream(locoStreamWords);
            kntwr_loco::SampleOwnedLoad(locoOwnedLoadWords);
        }
        for (U i=0;i<KNTWR_LOCO_WORDS;++i) kntwr_state.loco_words[i]=locoWords[i];
        for (U i=0;i<KNTWR_LOCO_GATE_WORDS;++i) kntwr_state.loco_gate_words[i]=locoGateWords[i];
        for (U i=0;i<KNTWR_LOCO_SERVICE_WORDS;++i) kntwr_state.loco_service_words[i]=locoServiceWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_WORDS;++i) kntwr_state.loco_grid_words[i]=locoGridWords[i];
        for (U i=0;i<KNTWR_LOCO_PARALLEL_WORDS;++i) kntwr_state.loco_parallel_words[i]=locoParallelWords[i];
        for (U i=0;i<KNTWR_SWEEP_WORDS;++i) kntwr_state.sweep_words[i]=sweepWords[i];
        for (U i=0;i<KNTWR_RESOLVE_WORDS;++i) kntwr_state.resolve_words[i]=resolveWords[i];
        for (U i=0;i<KNTWR_ENV_WORDS;++i) kntwr_state.env_words[i]=envWords[i];
        for (U i=0;i<KNTWR_ENV_TARGET_WORDS;++i) kntwr_state.env_target_words[i]=envTargetWords[i];
        for (U i=0;i<KNTWR_RESOLVE_FRAME_WORDS;++i) kntwr_state.resolve_frame_words[i]=resolveFrameWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=locoOwnedWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=locoOwnedDetailWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=locoOwnedPhaseWords[i];
        for (U i=0;i<KNTWR_LOCO_STORE_WORDS;++i) kntwr_state.loco_store_words[i]=locoStoreWords[i];
        for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=locoTickPassWords[i];
        for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=locoFusionWords[i];
        for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=locoRepeatWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_REASON_WORDS;++i) kntwr_state.loco_grid_reason_words[i]=locoGridReasonWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_MAP_WORDS;++i) kntwr_state.loco_grid_map_words[i]=locoGridMapWords[i];
        for (U i=0;i<KNTWR_LOCO_TAIL_WORDS;++i) kntwr_state.loco_tail_words[i]=locoTailWords[i];
        for (U i=0;i<KNTWR_LOCO_STALL_WORDS;++i) kntwr_state.loco_stall_words[i]=locoStallWords[i];
        for (U i=0;i<KNTWR_LOCO_CLOCK_WORDS;++i) kntwr_state.loco_clock_words[i]=locoClockWords[i];
        for (U i=0;i<KNTWR_LOCO_WORST_WORDS;++i) kntwr_state.loco_worst_words[i]=locoWorstWords[i];
        for (U i=0;i<KNTWR_LOCO_STEADY_WORDS;++i) kntwr_state.loco_steady_words[i]=locoSteadyWords[i];
        for (U i=0;i<KNTWR_LOCO_GROUND_WORDS;++i) kntwr_state.loco_ground_words[i]=locoGroundWords[i];
        for (U i=0;i<KNTWR_LOCO_MOTION_WORDS;++i) kntwr_state.loco_motion_words[i]=locoMotionWords[i];
        for (U i=0;i<KNTWR_LOCO_STREAM_WORDS;++i) kntwr_state.loco_stream_words[i]=locoStreamWords[i];
        // TEMP: the selected admission failure was published at the protected
        // capture. Do not replace that tail with this inactive sampler's zeros.
        if(!(BattleDod() &&
             ((kntwr_state.loco_owned_load_words[kntwr_loco::OwnedLoadFailureReason]&0xFFFFFu)==0x00020008u ||
              (kntwr_state.loco_owned_load_words[kntwr_loco::OwnedLoadFailureReason]&0xFF000000u)==0xBA000000u)))
            for (U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) kntwr_state.loco_owned_load_words[i]=locoOwnedLoadWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) kntwr_state.loco_grid_v2_words[i]=locoGridV2Words[i];
        for (U i=0;i<KNTWR_LOCO_RELINK_WORDS;++i) kntwr_state.loco_relink_words[i]=locoRelinkWords[i];
        for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=locoCwWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=locoGridBuildWords[i];
    }
    kntwr_brain2::Snapshot(const_cast<U*>(kntwr_state.brain2_words));
    kntwr_brain2::CensusSnapshot(const_cast<U*>(kntwr_state.brain2_census_words));
    kntwr_node::Snapshot(const_cast<U*>(kntwr_state.node_words));
    kntwr_node::EventSnapshot(const_cast<U*>(kntwr_state.node_event_words));
    kntwr_fire::Sample(const_cast<U*>(kntwr_state.fire_words));
    kntwr_brain2::RouteSnapshot(const_cast<U*>(kntwr_state.brain2_route_words));
    kntwr_fire::SampleCommit(const_cast<U*>(kntwr_state.fire_commit_words));
    kntwr_move_node::Snapshot(const_cast<U*>(kntwr_state.move_node_words));
    kntwr_move_node::EventSnapshot(const_cast<U*>(kntwr_state.move_node_event_words));
    kntwr_brain2::NodeTargetSnapshot(const_cast<U*>(kntwr_state.brain2_node_target_words));
    kntwr_brain2::UnknownSiteSnapshot(const_cast<U*>(kntwr_state.brain2_unknown_site_words));
    kntwr_brain_workers::Snapshot(const_cast<U*>(kntwr_state.brain_worker_words));
    kntwr_brain_workers::PhaseSnapshot(const_cast<U*>(kntwr_state.brain_worker_phase_words));
    kntwr_unit_brain::Snapshot(const_cast<U*>(kntwr_state.brain_unit_words));
    kntwr_army_unit::Snapshot(const_cast<U*>(kntwr_state.army_unit_words));
    kntwr_army_unit::SnapshotB0(const_cast<U*>(kntwr_state.army_b0_words));
    SnapshotArmyStorm();
    SnapshotArmySolver();
    if(kntwr_unit_phases::timingEnabled) kntwr_unit_phases::Snapshot(kntwr_state.unit_update_phase_words,kntwr_state.queue_phase_words);
    SnapshotArmyResidual();
    SnapshotBrainRow();
    SnapshotUnitPolicy();
    SnapshotAiCtrl();
    for (U cls=0;cls<KNTWR_IDLE_NODE_CLASSES;++cls) {
        kntwr_idle_node::Snapshot(cls,const_cast<U*>(kntwr_state.idle_node_words[cls]));
        kntwr_idle_node::EventSnapshot(cls,const_cast<U*>(kntwr_state.idle_node_event_words[cls]));
    }
    for (U cls=0;cls<KNTWR_ACTION_NODE_CLASSES;++cls) {
        kntwr_action_node::Snapshot(cls,const_cast<U*>(kntwr_state.action_node_words[cls]));
        kntwr_action_node::EventSnapshot(cls,const_cast<U*>(kntwr_state.action_node_event_words[cls]));
    }
    for (U i=0;i<KNTWR_COLLIDE_LOD_WORDS;++i) kntwr_state.collide_lod_words[i]=lodWords[i];
    kntwr_brain2::DiagSnapshot(const_cast<U*>(kntwr_state.brain2_reason_words),const_cast<U*>(kntwr_state.brain2_gate_words));
    for (U i=0;i<KNTWR_POSE_GROUP_PEAK;++i) kntwr_state.visual_words[i]=visualWords[i];
    kntwr_arena_release::SamplePose(kntwr_state.visual_words);
    PublishAllocatorStatus();
    kntwr_arena_release::Sample(const_cast<U*>(kntwr_state.arena_words));
    if (config.va_watch_flags&KNTWR_ENGAGE_CENSUS) kntwr_engage_census::Snapshot(kntwr_state.engage_census_words);
    // The tick-only histogram follows whichever thread currently executes the tick (gate word = that thread id).
    if (config.enabled_mask&KNTWR_GRID_CENSUS) kntwr_grid_census_snapshot(&kntwr_state.grid_census);
    if (config.loco_flags&KNTWR_LOCO_GRID_PROBATION) kntwr_grid_probation::Snapshot(const_cast<U*>(kntwr_state.grid_probation_words));
    if (config.enabled_mask&KNTWR_AI_CENSUS) kntwr_ai_census::Snapshot(kntwr_state.ai_census_words,CensusSlotsOwned());
    if (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words,AllocCensusSlotsOwned(),false);
    kntwr_record_arena::Snapshot(kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_WORD_BASE,
        kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_MODE_WORD);
    StateEnd();
    RetireBudgetOwned();
}
void PublishTickSpin();
void PublishSnapshotWorkers();
bool StopModules() {
    const ULONGLONG deadline=GetTickCount64()+kStopTimeoutMs;
    while (Load(&tickOwner) || Load(&visualOwner)) {
        if (GetTickCount64()>=deadline) { RecordError(StopTimeout,0); return false; }
        Sleep(1);
    }
    // A remaining assignment hook owns the whole battle dependency graph.
    // Restore both routes before stopping ANY module, snapshot reader or pool.
    if(BattleDod() && !kntwr_battle::DisarmFormation()) {
        RecordError(ModuleError,KNTWR_BATTLE_DOD);
        SampleMemoryStorage();
        StateBegin(); PublishMemory(); StateEnd();
        return false;
    }
    if (!unit_orders::Stop()) { RecordError(SlotConflict,0x51D250); return false; }
    if (!tick_draws::Stop()) { RecordError(SlotConflict,0x343FD); return false; }
    Module* modules[]={&path,&query,&formation};
    bool all=true;
    for (Module* module:modules) {
        while (module->ready) {
            const U error=module->stop(nullptr);
            if (!error) { module->ready=false; break; }
            if ((error&0xff)!=module->busy) { RecordError(ModuleError,(module->feature<<24)|(error&0xffffff)); all=false; break; }
            if (GetTickCount64()>=deadline) { RecordError(StopTimeout,module->feature); all=false; break; }
            Sleep(1);
        }
    }
    {   // Arena memory is freed only when the battle world is gone. A live world's
        // render items still refer to its pose/scene/scratch blocks after stop.
        const U savedProbe=probe; World now; bool asynchronousNow=false;
        const bool worldAlive=FindWorld(now,asynchronousNow) && SameWorld(world,now);
        probe=savedProbe; // FindWorld records its failure reason; the monitor owns that word
        kntwr_arena_release::Stop(!worldAlive ? kntwr_arena_release::StopMode::Release :
                                 arenaKeepHooks ? kntwr_arena_release::StopMode::KeepHooks : kntwr_arena_release::StopMode::Detach);
    }
    if(config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS) CaptureRankSnapshot();
    SampleCounters();
    kntwr_unit_phases::Stop();
    kntwr_army_queue_slots::Stop();
    kntwr_army_samples::Stop();
    PublishSnapshotWorkers();
    kntwr_snapshot_workers::Stop(); // tick and visual owners drained; final counters remain published
    if(BattleDod()) {
        if(!kntwr_battle::Stop()) {
            RecordError(ModuleError,KNTWR_BATTLE_DOD);
            SampleMemoryStorage();
            StateBegin(); PublishMemory(); StateEnd();
            return false;
        }
        StateBegin(); PublishMemory(); StateEnd(); // retain completed counters, publish active=0
    }
    kntwr_collide::Stop(); // tick owner and every synchronous solver dispatch have drained; counters retained
    collideSafetyReady=false;
    kntwr_army_unit::Stop(); // the tick owner has drained; counters are retained (sampled above)
    kntwr_army_parallel::Stop(); // same joined owner drain; standalone probe counters remain available
    kntwr_army_storm::Stop();
    kntwr_form_residual::Stop();
    kntwr_army_regroup::Stop();
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) {
        // The flush detour must be gone before the adapter state it publishes is discarded: the detour calls
        // kntwr_cavalry::ObserveFlush on any thread. A refused removal leaves the detour live, so the adapter
        // state stays resident (fail closed: this stop reports failure and a later stop retries the removal).
        if (!kntwr_cavalry_intent_hook::Installed() || kntwr_cavalry_intent_hook::Remove())
            kntwr_cavalry::Reset();
        else { RecordError(SlotConflict,0x542ae0u); all=false; }
    }
    if (config.va_watch_flags&KNTWR_FORMATION_CENSUS) kntwr_formation_census::Stop(); // tick owner drained: flush the buffered rows, rewrite the summary
    if (!kntwr_army_solver::Stop()) { RecordError(SlotConflict,0x57b021u); all=false; } // same drain: the final counters stay published; a refused restore of the 57B000 call site fails this stop closed
    else kntwr_army_solver_workers::Stop(); // no live 555CEB consumer remains when its arena/workspaces are freed
    if(config.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS) {
        CaptureRankSnapshot();
        StateBegin(); SnapshotArmySolver(); StateEnd();
    }
    if (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) {
        kntwr_alloc_census::ReclaimTick(world.model);
        kntwr_alloc_census::Stop();
        StateBegin();
        kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words,0,true);
        kntwr_record_arena::Snapshot(kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_WORD_BASE,
            kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_MODE_WORD);
        StateEnd();
    }
    if (locoRunning) { kntwr_loco::Stop(); locoRunning=false; } // the single participant is the drained tick owner; final counters stay sampled
    if (probationRunning) { // pages restored and handler removed: publish the final detector totals
        ProbationStop();
        StateBegin(); kntwr_grid_probation::Snapshot(const_cast<U*>(kntwr_state.grid_probation_words)); StateEnd();
    }
    CollideLodStop();
    if (all && poolOwned) {
        PublishTickSpin(); // dispatch owners drained; retain counters before shutdown zeroes the pool
        kntwr_pool_census::Pool(&pool,false);
        poolReady=false;
        const U error=ntw_pool_shutdown(&pool);
        if (error) { RecordError(PoolError,error); all=false; }
        else poolOwned=false;
    }
    PublishPoolCensus(); // include retained private-pool rows even without the shared pool
    if(BattleDod()) {
        // Phase counters retain their history; current owned storage must reflect the drained resources.
        SampleMemoryStorage();
        StateBegin(); PublishMemory(); StateEnd();
    }
    return all;
}
bool Ai2ReceiversValid() { return world.model && BoundModel(world.model); }
__declspec(noreturn) void BattleCleanupFatal() {
    RecordError(ModuleError,KNTWR_BATTLE_DOD);
    // Post-commit cleanup is not retryable: preserve truthful diagnostics, but
    // never reopen mixed algorithms or strand a live simulation indefinitely.
    SampleMemoryStorage();
    StateBegin(); PublishMemory(); StateEnd();
    Phase(KNTWR_FAILED);
    BattleFail(0xD0D0000Du);
}
__declspec(noreturn) void NativeViewFailure(U detail) {
    RecordError(ModuleError,detail);
    SampleMemoryStorage();
    StateBegin(); PublishMemory(); StateEnd();
    Phase(KNTWR_FAILED);
    BattleFail(detail);
}
bool Deactivate(bool terminal=false) {
    // A previous ordinary transition may have completed owned teardown and
    // refused only the physical entry restore. Never re-run stopped modules.
    if(BattleDod() && Load(&tickRouteNativeOnly) && Load(&tickRouteInstalled) && !Load(&enabled)) {
        if(terminal) return Load(&tickAdmissionClosed) || CloseTickAdmission();
        if(!RemoveTickRoute()) return false;
        _InterlockedExchange(&tickAdmissionClosed,0);
        return true;
    }
    // WM_CLOSE removes the engine global before native world teardown ends.
    // Neither a missing global nor stale readable backpointers prove lifetime.
    // A completed matching outer destructor is authoritative even when freed
    // storage still contains its old identity; do not read that storage again.
    const LONG destruction=Load(&worldDestruction);
    const bool destroyed=destruction==WorldDestroyed;
    const U savedProbe=probe;
    World live={}; bool asynchronous=false;
    const bool foundSame=!destroyed && FindWorld(live,asynchronous) && SameWorld(world,live);
    const bool storedIdentity=!destroyed && world.model && world.army &&
        WordOrZero(world.model)==world.root && WordOrZero(world.model+0xB0)==world.army;
    const bool retainedModel=storedIdentity && (LargeBattle() ||
        kntwr_contact::IsEnlargedBitset(WordOrZero(world.model+0xC4)));
    const bool sameLive=!destroyed && (foundSame || retainedModel);
    const U manager=foundSame ? live.army : world.army;
    probe=savedProbe;
    avoidKeepHooks=destruction==WorldDestroying ||
        (!destroyed && world.root && LargeBattle()) ||
        (sameLive && (WordOrZero(manager+0x24C)>65568 ||
         WordOrZero(manager+0x260)>65568 || WordOrZero(manager+0x1F0)>65536));
    if(avoidKeepHooks) {
        RecordError(CapacityError,0xCA140001u);
        return false; // keep tick routing, full-width arena/pool and all callbacks alive
    }
    const bool dod=BattleDod();
    if(dod) {
        Phase(KNTWR_RESTORING);
        if(!CloseTickAdmission()) { Phase(KNTWR_FAILED); return false; }
        // Refusal here changes NO algorithm or dependency. Reopen the complete
        // owned mode; both call sites are one frozen transaction.
        if(!kntwr_battle::DisarmFormation()) {
            RecordError(ModuleError,KNTWR_BATTLE_DOD);
            SampleMemoryStorage();
            StateBegin(); PublishMemory(); StateEnd();
            Phase(KNTWR_FAILED);
            _InterlockedExchange(&tickAdmissionClosed,0);
            return false;
        }
    }
    // Quiescence may change owned execution state, so selected DOD performs it
    // only AFTER committing both native formation routes, with admission shut.
    const bool ai2Quiet=kntwr_ai_async2::Quiesce(500,kStopTimeoutMs,&Ai2ReceiversValid);
    _InterlockedExchange(&enabled,0);
    kntwr_timer_stream::Stop();
    if(!dod) Phase(KNTWR_RESTORING);
    bool ok=true;
    if (!ai2Quiet) {
        RecordError(StopTimeout,KNTWR_AI_ASYNC2);
        if(dod) BattleCleanupFatal();
        return false;
    }
    if (!AiDrain()) {
        if(dod) BattleCleanupFatal();
        return false;
    }
    if (!dod && kntwr_record_arena::Armed && !terminal && !CloseTickAdmission()) return false;
    if (!dod && (terminal || !kntwr_record_arena::Armed) && !RemoveTickRoute()) return false;
    for (U i=slotCount;i;--i)
        if ((slots[i-1].owned || slots[i-1].protectionDirty) && !SwapSlot(slots[i-1],false)) {
            if(dod) BattleCleanupFatal();
            ok=false;
        }
    if (!StopModules()) {
        if(dod) BattleCleanupFatal();
        ok=false;
    }
    kntwr_poly::Release(); // --ai-poly*: slots are restored and the AI worker drained; a thread somehow still inside keeps its buffer (Release never frees an in-flight evaluation)
    // Keep the old generation identity/provider through the joined-world
    // boundary until external native callbacks have returned as well.
    const ULONGLONG queryDeadline=GetTickCount64()+kStopTimeoutMs;
    while(ok && !CapacityCallsQuiet()) {
        if(GetTickCount64()>=queryDeadline) {
            RecordError(StopTimeout,0xCA170001u);
            if(dod) BattleCleanupFatal();
            ok=false; break;
        }
        Sleep(1);
    }
    if (ok) {
        if(config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) kntwr_move_census::EndTick();
        // Native query frames, AI and tick dispatches have all drained. A
        // later battle can reuse even the same manager and bitmap addresses.
        if(!sameLive && InterlockedCompareExchangePointer(&kntwr_query_identity::manager,nullptr,nullptr)==
           reinterpret_cast<void*>(world.army)) kntwr_query_identity::Stop();
        siteCallees[6]=V(0x585d10); // drained: no dispatcher remains bound outside an active generation
        siteCallees[5]=V(0x57dc30);
        siteCallees[106]=V(0x81a790);
        siteCallees[33]=V(0x7C8BD0);
        siteCallees[38]=V(0x7DB360);
        siteCallees[13]=V(0x531af0);
        siteCallees[18]=clones.entries[KNTWR_CLONE_ARMY_UPDATE];
        siteCallees[101]=siteCallees[103]=V(0x581f30);
        _InterlockedExchange(&ai2Armed,0);
        collisionCensusEnabled=0;
        world={};
        _InterlockedExchange(&worldDestruction,WorldIntact);
        if(!sameLive) {
            capacityWords[KNTWR_CAP_PRIMARY_LAST]=capacityWords[KNTWR_CAP_SECONDARY_LAST]=0;
            capacityWords[KNTWR_CAP_WORK_LAST]=capacityWords[KNTWR_CAP_NEXT_SERIAL_LAST]=0;
        }
        StateBegin(); kntwr_state.root=0; kntwr_state.model=0; kntwr_state.active_mask=0; StateEnd();
    }
    if (!dod && kntwr_record_arena::Armed && !terminal) _InterlockedExchange(&tickAdmissionClosed,0);
    if(dod && !terminal) {
        // All owned dependencies are gone. A refused final physical unpatch can
        // retain only this resident native-forward bridge, never the owned mode.
        if (kntwr_record_arena::Armed) {
            // Keep the pre-load lifecycle close edge for the next battle.
            _InterlockedExchange(&tickRouteNativeOnly,0);
            _InterlockedExchange(&tickAdmissionClosed,0);
        } else {
            _InterlockedExchange(&tickRouteNativeOnly,1);
            if(!RemoveTickRoute()) ok=false;
            else _InterlockedExchange(&tickAdmissionClosed,0);
        }
    }
    return ok;
}
void ConfigureTimerRoutes() {
    U routes[KNTWR_TIMED_SITES]{};
    const bool installed=Load(&tickRouteInstalled)!=0;
    if(installed) for(U i=0;i<KNTWR_TIMED_SITES;++i) routes[i]=1;
    const bool dod=(config.scheduling_flags&KNTWR_BATTLE_DOD)!=0;
    const bool ai2=(config.enabled_mask&KNTWR_AI_ASYNC2)!=0;
    const bool async=(config.enabled_mask&KNTWR_AI_ASYNC)!=0;
    const bool poly=(config.ai_prepass_flags&(KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY))!=0;
    const bool prepass=(config.ai_prepass_flags&KNTWR_AI_PREPASS_CENSUS)!=0;
    if(installed) {
        routes[2]=dod ? 2u : 1u;
        routes[5]=dod ? 6u : (config.enabled_mask&KNTWR_COLLIDE) ? 5u : 1u;
        routes[6]=dod ? 4u : (config.enabled_mask&KNTWR_BRAIN2) ? 3u :
            (config.enabled_mask&KNTWR_SOLDIER_TAIL) ? 25u :
            (config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) ? kntwr_move_census::ObservedRoute : 1u;
        routes[13]=dod ? 8u : (config.enabled_mask&KNTWR_LOCO) ? 7u : 1u;
        routes[18]=((config.enabled_mask&KNTWR_ARMY_UNIT_SHADOW) ||
                    (config.scheduling_flags&KNTWR_ARMY_PARALLEL) ||
                    (config.scheduling_flags&KNTWR_ARMY_SAMPLES) ||
                    (config.army_solver_flags&(KNTWR_ARMY_SOLVER_WORKERS|KNTWR_ARMY_QUEUE_SLOTS))) ? 9u : 1u;
        routes[33]=(config.enabled_mask&KNTWR_AI_CTRL) ? 10u : ai2 ? 11u : 1u;
        routes[34]=ai2 ? 14u : async ? 13u : 12u;
        if(ai2 || (async && !prepass && !poly)) for(U i=40;i<=45;++i) routes[i]=0;
        else { for(U i=40;i<=45;++i) routes[i]=1u; routes[44]=poly?19u:18u; }
        if (!(config.enabled_mask&KNTWR_BRAIN) || (config.enabled_mask&KNTWR_BRAIN2) || dod)
            for(U i=46;i<=94;++i) routes[i]=0;
        const bool unit=(config.enabled_mask&KNTWR_ARMY_UNIT_SHADOW)!=0;
        const bool parallel=(config.scheduling_flags&KNTWR_ARMY_PARALLEL)!=0;
        const bool storm=(config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS)!=0;
        // 23 identifies the installed bounds unit gate, not a new timer or a parent/child relation.
        const U ordinary=ArmyBoundsRoute()?23u:1u;
        routes[101]=unit?16u:parallel?17u:storm?15u:ordinary;
        routes[103]=unit?16u:storm?15u:ordinary;
        for(U i=106;i<=109;++i) routes[i]=collisionCensusEnabled ? 1u : 0u;
    }
    const U phases[3]={installed?20u:0u,installed?22u:0u,installed?21u:0u};
    kntwr_timer_stream::ConfigureRoutes(routes,phases,installed?1u:0u);
}
void PublishActivation() {
    SampleMemoryStorage();
    const U held=ModuleStorageBytes();
    ++generation;
    if(config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS)
        kntwr_move_census::Activate(delta,generation,{[] { return Epoch(kManagerRouted); },&BrainStageIdentity,
                                                      [](U route) { ObserveTimerRoute(6,route); }});
    _InterlockedExchange(&enabled,static_cast<LONG>(config.enabled_mask));
    ConfigureTimerRoutes();
    kntwr_timer_stream::Start(config);
    StateBegin(); kntwr_state.generation=generation;
    if(config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) kntwr_move_census::Snapshot(kntwr_state.brain_stage_words);
    kntwr_state.active_mask=config.enabled_mask&~static_cast<U>(Load(&budgetDisabledMask));
    kntwr_state.phase=KNTWR_ACTIVE;
    kntwr_state.ai_slice_words[AsParked]=0; kntwr_state.ai_slice_words[AsThread]=aiThreadId;
    kntwr_state.visual_words[VwSlot]=visualWords[VwSlot];
    PublishAllocatorStatus();
    kntwr_state.storage_bytes=held;
    kntwr_state.retained_bytes=held+clones.allocation_bytes;
    PublishMemory();
    StateEnd();
    if (config.enabled_mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS)) kntwr_profile_set_active(true);
}
bool Activate(const World& candidate) {
    world=candidate;
    _InterlockedExchange(&worldDestruction,WorldIntact);
    if(world.army && !kntwr_exclusion_identity::SetWorld(world.army)) {
        RecordError(CapacityError,0xCA150004u); return false;
    }
    if(!TryCapacityManager(world.army,0,0)) {
        RecordError(CapacityError,0xCA170002u); return false;
    }
    // The planner site is timed through SiteCall34 either way; only its callee changes with the feature.
    aiPlannerClone=clones.entries[KNTWR_CLONE_PLANNER];
    siteCallees[kPlannerSite]=(config.enabled_mask&KNTWR_AI_ASYNC2) ? FnAddress(&Planner2Gate) :
        (config.enabled_mask&KNTWR_AI_ASYNC) ? FnAddress(&PlannerGate) : aiPlannerClone;
    // --ai-ctrl-*: site 33 runs the AI_CONTROLLER clone, whose rebuild gate is retargeted to the AI_CTRL_REBUILD clone (the census
    // gate keeps counting). Reset -> geometry Configure (registers its retire) precede the first batch.
    const U aiCtrl=config.ai_ctrl_flags&KNTWR_AI_CTRL_MODE_MASK; // bit 8 is --ai-claim-once, not an --ai-ctrl mode
    kntwr_ai_ctrl_geometry::Reset();
    const U reuse=KNTWR_AI_CTRL_GEOMETRY|KNTWR_AI_CTRL_HISTOGRAM;
    const bool memo=(aiCtrl&(reuse|KNTWR_AI_CTRL_VERIFY))==reuse && !(config.scheduling_flags&KNTWR_NO_AI_CTRL_MEMO);
    const bool scoreRun=!(config.ai_ctrl_flags&(KNTWR_NO_AI_SCORE_RUN|KNTWR_AI_CTRL_PHASES));
    kntwr_ai_ctrl_geometry::ScoreTerms(scoreRun && !(config.ai_ctrl_flags&KNTWR_NO_AI_SCORE_TERMS));
    const bool ranges=memo && scoreRun && !(config.ai_ctrl_flags&(KNTWR_NO_AI_SCORE_TERMS|KNTWR_NO_AI_SCORE_RANGE));
    kntwr_ai_ctrl_geometry::ScoreRange(ranges);
    const U scorer=kntwr_ai_ctrl_geometry::Scorer(clones.entries[KNTWR_CLONE_AI_CTRL_SCORER],memo,
        scoreRun ? clones.entries[KNTWR_CLONE_AI_CTRL_ASSIGN] : 0);
    kntwr_ai_ctrl::Reset(aiCtrl,delta,kntwr_ai_ctrl_phases::Scorer(scorer));
    kntwr_ai_ctrl::ShareRoster(ranges);
    kntwr_ai_ctrl_geometry::Configure((aiCtrl&KNTWR_AI_CTRL_CENSUS)!=0,(aiCtrl&KNTWR_AI_CTRL_GEOMETRY)!=0,(aiCtrl&KNTWR_AI_CTRL_VERIFY)!=0);
    kntwr_ai_census::Retarget(6,aiCtrl ? kntwr_ai_ctrl_phases::Rebuild(clones.entries[KNTWR_CLONE_AI_CTRL_REBUILD]) : V(0x7492F0));
    aiControllerOriginal=((config.enabled_mask&KNTWR_AI_CENSUS) || aiCtrl) ? clones.entries[KNTWR_CLONE_AI_CONTROLLER] : V(0x7C8BD0);
    siteCallees[33]=(config.enabled_mask&KNTWR_AI_CTRL) ? FnAddress(&ControllerGate) :
        (config.enabled_mask&KNTWR_AI_ASYNC2) ? FnAddress(&Ai2ControllerGate) : aiControllerOriginal;
    _InterlockedExchange(&ai2Armed,(config.enabled_mask&KNTWR_AI_ASYNC2) ? 1 : 0);
    // --ai-prepass-*: counters and tables are cleared before BuildSlots publishes the node/presize slots.
    static_assert(kntwr_prepass::kFlagCensus==KNTWR_AI_PREPASS_CENSUS && kntwr_prepass::kFlagPresize==KNTWR_AI_PRESIZE, "prepass flag bits");
    {
        LARGE_INTEGER frequency; QueryPerformanceFrequency(&frequency);
        const kntwr_prepass::Targets targets={V(0x7d7bf0),clones.entries[KNTWR_CLONE_AI_THINK],clones.entries[KNTWR_CLONE_AI_SHAPE_SEARCH],&PlannerScopeThread,
                                             clones.entries[KNTWR_CLONE_PS_808040]}; // the sibling's observer-route clone of 0x808040 (walk site 0x808492)
        kntwr_prepass::CensusReset(config.ai_prepass_flags&(KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_PRESIZE),targets,frequency.QuadPart);
    }
    // --ai-poly*: configure/reset the row before BuildSlots publishes the observer slot. The kernel gate replaces the walk memo at the timed
    // site 44 (R2/R3 AI_WALK clones); the PS_WALK clone calls the same gate through the bare PS_POLY binding.
    {
        const U polyBits=config.ai_prepass_flags&(KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY);
        kntwr_poly::Configure(reinterpret_cast<kntwr_poly::Native>(V(0x80dcf0)),
                             polyBits==KNTWR_AI_POLY ? kntwr_poly::ModeLive : polyBits ? kntwr_poly::ModeShadow : kntwr_poly::ModeOff);
        siteCallees[44]=polyBits ? FnAddress(&kntwr_poly::Gate) : FnAddress(&kntwr_walk_memo::kernel);
        // Spiral-only runs keep the native walk on the PS_808040 0x808492 call.
        psWalkTarget=polyBits ? clones.entries[KNTWR_CLONE_PS_WALK] : (config.ai_prepass_flags&KNTWR_AI_PREPASS_CENSUS) ? FnAddress(&SiteCall40) : V(0x7f1d40);
        // --ai-record-test*: arm after the poly Configure (it calibrates the TSC the record-test row copies); disarmed Entry forwards to 0x6A99E0.
        const U recordBits=config.ai_prepass_flags&KNTWR_AI_RECORD_TEST_BITS;
        kntwr_record_test::Configure(recordBits==KNTWR_AI_RECORD_TEST ? kntwr_record_test::ModeLive : recordBits ? kntwr_record_test::ModeShadow : kntwr_record_test::ModeOff,
                                    clones.entries[KNTWR_CLONE_PS_6A99E0],V(0x6a99e0),kntwr_poly::words[31]);
    }
    // --ai-spiral-*: reset the row and point the forwarders/gates at their callees before BuildSlots publishes the slots.
    {
        const kntwr_spiral::Targets targets={clones.entries[KNTWR_CLONE_PS_6C71D0],clones.entries[KNTWR_CLONE_PS_6CC730],
                                            clones.entries[KNTWR_CLONE_PS_7FCA40],clones.entries[KNTWR_CLONE_PS_808040],
                                            (config.ai_ctrl_flags&KNTWR_AI_CLAIM_BITS) ? FnAddress(&kntwr_claim_once::Gate) : V(kntwr_spiral::kFallbackOriginal),
                                            V(kntwr_spiral::kControllerOriginal),&PsScopeThread};
        kntwr_spiral::Configure((config.ai_prepass_flags&KNTWR_AI_SPIRAL_BITS)!=0,config.ai_prepass_flags>>KNTWR_AI_SPIRAL_CAP_SHIFT,targets);
    }
    {
        const kntwr_claim_once::Targets targets={V(kntwr_claim_once::kFallbackOriginal),V(kntwr_claim_once::kEligible),V(kntwr_claim_once::kClaim),V(kntwr_claim_once::kPost),
                                                V(kntwr_claim_once::kMemoState),V(kntwr_claim_once::kRecompute),V(kntwr_claim_once::kWorkingList),&PsScopeThread};
        kntwr_claim_once::Configure((config.ai_ctrl_flags&KNTWR_AI_CLAIM_ONCE) ? kntwr_claim_once::ModeOnce :
                                   (config.ai_ctrl_flags&KNTWR_AI_CLAIM_ONCE_CENSUS) ? kntwr_claim_once::ModeCensus : kntwr_claim_once::ModeOff,targets);
    }
    {
        // The mirror's search call: --brain-target-cull(-shadow) substitutes its 0x553420 replacement here (same ABI).
        const bool cull=(config.ai_ctrl_flags&(KNTWR_AI_TARGET_CULL_SHADOW|KNTWR_AI_TARGET_CULL))!=0;
        const U search=cull ? FnAddress(&kntwr_target_cull::Search) : V(kntwr_retarget_jitter::kSearch);
        const bool roster=(config.enabled_mask&KNTWR_SOLDIER_TAIL) && !(config.brain_flags&KNTWR_NO_SOLDIER_APPROACH) &&
                          !(config.ai_ctrl_flags&KNTWR_AI_TARGET_CULL_SHADOW);
        const kntwr_retarget_jitter::Targets targets={V(kntwr_retarget_jitter::kValid),V(kntwr_retarget_jitter::kClear),
                                                     roster || (config.scheduling_flags&KNTWR_SOLDIER_NODE_PHASES) ? FnAddress(&kntwr_soldier_tail::NodeSearch) : search,
                                                     V(kntwr_retarget_jitter::kSecond),V(kntwr_retarget_jitter::kThird),V(kntwr_retarget_jitter::kAssign)};
        namespace tc=kntwr_target_cull;
        const tc::Targets cullTargets={V(tc::kSearch),V(tc::kLoop),V(tc::kFlagState),V(tc::kAlive),V(tc::kReach),V(tc::kScore),V(tc::kKindDist),V(tc::kSettings),
                                       V(tc::kScratch),V(tc::kGuard),V(tc::kTlsIndex),V(tc::kInitHeader),V(tc::kAtexit),V(tc::kAtexitArg),V(tc::kInitFooter),
                                       V(tc::kU32Table),V(tc::kMaxFloat)};
        tc::Configure((config.ai_ctrl_flags&KNTWR_AI_TARGET_CULL) ? tc::ModeLive : (config.ai_ctrl_flags&KNTWR_AI_TARGET_CULL_SHADOW) ? tc::ModeShadow : tc::ModeOff,cullTargets);
        kntwr_retarget_jitter::Configure((config.ai_ctrl_flags&KNTWR_AI_RETARGET_JITTER)!=0,targets);
        nodeStepClone=clones.entries[KNTWR_CLONE_STEP_676FD0]; nodeStepOriginal=V(kntwr_retarget_jitter::kThunk);
        nodeStepAction=nodeStepOriginal;
        if (config.enabled_mask&KNTWR_SOLDIER_TAIL) {
            kntwr_soldier_tail::BindNode(delta,nodeStepClone,config.scheduling_flags,config.brain_flags,search,
                                        cull ? tc::words+tc::WCandidates : nullptr,&capacityQueryDepth,roster,
                                        (config.ai_ctrl_flags&KNTWR_AI_RETARGET_JITTER)!=0);
            nodeStepAction=nodeStepClone=FnAddress(&kntwr_soldier_tail::CombatStep);
        }
    }
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) kntwr_cavalry::Bind(imageBase);
    // Site 6 (the ACTIVE clone's call of the entity loop 0x585D10) stays timed either way; only its callee changes with the feature.
    siteCallees[2]=BattleDod() ? FnAddress(&BattlePreparationGate) : clones.entries[KNTWR_CLONE_ARMIES];
    siteCallees[6]=(BattleDod() || (config.enabled_mask&KNTWR_BRAIN2)) ? FnAddress(&BrainKernelGate) :
        (config.enabled_mask&KNTWR_SOLDIER_TAIL) ? FnAddress(&SoldierTailGate) :
        (config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) ? kntwr_move_census::Entry() : V(0x585d10);
    siteCallees[13]=(BattleDod() || (config.enabled_mask&KNTWR_LOCO)) ? FnAddress(&LocoMoveGate) : V(0x531af0);
    const bool armyUnit=(config.enabled_mask&KNTWR_ARMY_UNIT_SHADOW)!=0;
    const bool armyParallel=(config.scheduling_flags&KNTWR_ARMY_PARALLEL)!=0;
    const bool solverWorkers=(config.army_solver_flags&KNTWR_ARMY_SOLVER_WORKERS)!=0;
    const bool armyStorm=(config.va_watch_flags&KNTWR_ARMY_STORM_CENSUS)!=0; // exclusive with armyUnit (validated)
    siteCallees[18]=(armyUnit || solverWorkers || armyParallel || (config.scheduling_flags&KNTWR_ARMY_SAMPLES) ||
                     (config.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) ||
                     (config.army_solver_flags&(KNTWR_ARMY_QUEUE_SLOTS|KNTWR_FORMATION_RANK_FLAGS))) ?
        FnAddress(&ArmyStageGate) : clones.entries[KNTWR_CLONE_ARMY_UPDATE];
    const U ordinaryUnit=((config.scheduling_flags&KNTWR_UNIT_UPDATE_PHASES) || ArmyBoundsRoute()) ?
        FnAddress(&PhaseUnitGate) : V(0x581f30);
    siteCallees[101]=(armyUnit || armyParallel) ? FnAddress(&ArmyUnitGateMain) : armyStorm ? FnAddress(&StormUnitGateMain) : ordinaryUnit;
    siteCallees[103]=armyUnit ? FnAddress(&ArmyUnitGateAlternate) : armyStorm ? FnAddress(&StormUnitGateAlternate) : ordinaryUnit;
    CollideLodReset();
    siteCallees[5]=FnAddress(&CollisionStageGate); // capacity safety is not an optional feature
    collisionCensusEnabled=(config.collide_lod_m&KNTWR_COLLIDE_CENSUS) &&
        (config.enabled_mask&KNTWR_PROFILE) && !(config.enabled_mask&KNTWR_COLLIDE);
    siteCallees[106]=collisionCensusEnabled ? clones.entries[KNTWR_CLONE_COLLIDE_Q] : V(0x81a790);
    StateBegin(); kntwr_state.root=world.root; kntwr_state.model=world.model; kntwr_state.phase=KNTWR_ACTIVATING; StateEnd();
    if (!BuildSlots() || !InstallTickRoute() || !VirtualBudget(0,true) || !PrepareActivationWorkload() || !StartModules() ||
        !VirtualBudget(0,false,true)) {
        if(!BattleDod()) Deactivate();
        return false;
    }
    if (!tick_digest::Start(delta) || (tick_digest::Detailed() &&
        !tick_draws::Start(delta,world.model,clones,config.main_thread_id,&tickInProgress,&aiThreadId,pool))) {
        RecordError(SlotConflict,GetLastError());
        if(!BattleDod()) Deactivate();
        return false;
    }
    if ((config.army_solver_flags & KNTWR_UNIT_ORDER_TRACE) && !unit_orders::Start(delta,clones)) {
        RecordError(SlotConflict,unit_orders::refusal);
        if(!BattleDod()) Deactivate();
        return false;
    }
    // Cavalry retained intent: the 542AE0 flush entry detour goes in after the adapter Bind (its fixed atomic
    // publication/cancel state is the detour's only payload) and strictly before this activation exposes the
    // dtor slot or the cavalry epoch. A refusal (foreign bytes at the pinned entry) fails the activation closed.
    if ((config.enabled_mask & KNTWR_CAVALRY_ORBIT) && !kntwr_cavalry_intent_hook::Install(imageBase)) {
        RecordError(SlotConflict,0x542ae0u);
        if(!BattleDod()) Deactivate();
        return false;
    }
    SampleMemoryStorage();
    StateBegin();
    PublishMemory();
    // Selection metadata must be visible in the same publication as ACTIVE.
    kntwr_brain2::RouteSnapshot(const_cast<U*>(kntwr_state.brain2_route_words));
    kntwr_move_node::Snapshot(const_cast<U*>(kntwr_state.move_node_words));
    kntwr_move_node::EventSnapshot(const_cast<U*>(kntwr_state.move_node_event_words));
    kntwr_brain2::NodeTargetSnapshot(const_cast<U*>(kntwr_state.brain2_node_target_words));
    kntwr_brain2::UnknownSiteSnapshot(const_cast<U*>(kntwr_state.brain2_unknown_site_words));
    kntwr_brain_workers::Snapshot(const_cast<U*>(kntwr_state.brain_worker_words));
    kntwr_brain_workers::PhaseSnapshot(const_cast<U*>(kntwr_state.brain_worker_phase_words));
    kntwr_unit_brain::Snapshot(const_cast<U*>(kntwr_state.brain_unit_words));
    kntwr_army_unit::Snapshot(const_cast<U*>(kntwr_state.army_unit_words));
    kntwr_army_unit::SnapshotB0(const_cast<U*>(kntwr_state.army_b0_words));
    SnapshotArmyStorm();
    SnapshotArmySolver();
    if(kntwr_unit_phases::timingEnabled) kntwr_unit_phases::Snapshot(kntwr_state.unit_update_phase_words,kntwr_state.queue_phase_words);
    SnapshotArmyResidual();
    SnapshotBrainRow();
    SnapshotUnitPolicy();
    SnapshotAiCtrl();
    for (U cls=0;cls<KNTWR_IDLE_NODE_CLASSES;++cls) {
        kntwr_idle_node::Snapshot(cls,const_cast<U*>(kntwr_state.idle_node_words[cls]));
        kntwr_idle_node::EventSnapshot(cls,const_cast<U*>(kntwr_state.idle_node_event_words[cls]));
    }
    for (U cls=0;cls<KNTWR_ACTION_NODE_CLASSES;++cls) {
        kntwr_action_node::Snapshot(cls,const_cast<U*>(kntwr_state.action_node_words[cls]));
        kntwr_action_node::EventSnapshot(cls,const_cast<U*>(kntwr_state.action_node_event_words[cls]));
    }
    for (U i=0;i<KNTWR_COLLIDE_WORDS;++i) kntwr_state.collide_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) kntwr_state.collide_source_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_CONTACT_WORDS;++i) kntwr_state.collide_contact_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PHASE_WORDS;++i) kntwr_state.collide_phase_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_EFFECT_WORDS;++i) kntwr_state.collide_effect_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PIPELINE_WORDS;++i) kntwr_state.collide_pipeline_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_TAIL_WORDS;++i) kntwr_state.collide_tail_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_ORDER_WORDS;++i) kntwr_state.collide_order_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_BATCH_WORDS;++i) kntwr_state.soldier_batch_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_COMPACT_WORDS;++i) kntwr_state.soldier_compact_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_MELEE_WORDS;++i) kntwr_state.soldier_melee_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_PATH_WORDS;++i) kntwr_state.soldier_path_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_BURST_WORDS;++i) kntwr_state.soldier_burst_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_WINDOW_WORDS;++i) kntwr_state.soldier_window_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_ORDERED_WORDS;++i) kntwr_state.soldier_ordered_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_RECOVERY_WORDS;++i) kntwr_state.soldier_recovery_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_GATE_WORDS;++i) kntwr_state.soldier_gate_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_DETAIL_WORDS;++i) kntwr_state.soldier_detail_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_ROW_WORDS;++i) kntwr_state.soldier_row_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_LINK_WORDS;++i) kntwr_state.soldier_link_words[i]=0;
    for (U i=0;i<KNTWR_TICK_REMAINDER_WORDS;++i) kntwr_state.tick_remainder_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_WORDS;++i) kntwr_state.avoidance_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_REFUSAL_WORDS;++i) kntwr_state.avoidance_refusal_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_TRACKER_WORDS;++i) kntwr_state.avoidance_tracker_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_STALL_WORDS;++i) kntwr_state.collide_stall_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_WORST_WORDS;++i) kntwr_state.collide_worst_words[i]=0;
    for (U i=0;i<KNTWR_AI_SCORE_RUN_WORDS;++i) kntwr_state.ai_score_run_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PACKET_WORDS;++i) kntwr_state.collide_packet_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_FOLD_WORDS;++i) kntwr_state.collide_fold_words[i]=0;
    for (U i=0;i<KNTWR_AI_SCORE_TERMS_WORDS;++i) kntwr_state.ai_score_terms_words[i]=0;
    for (U i=0;i<KNTWR_GROUP_WORDS;++i) kntwr_state.group_words[i]=0;
    for (U i=0;i<KNTWR_COMBAT_STRATA_WORDS;++i) kntwr_state.combat_strata_words[i]=0;
    for (U i=0;i<KNTWR_CONTACT_BATCH_WORDS;++i) kntwr_state.contact_batch_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PROJECTION_WORDS;++i) kntwr_state.collide_projection_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_LOD_WORDS;++i) kntwr_state.collide_lod_words[i]=0;
    for (U i=0;i<KNTWR_ALLOC_CENSUS_WORDS;++i) kntwr_state.alloc_census_words[i]=0;
    if (config.va_watch_flags&(KNTWR_ALLOC_CENSUS|KNTWR_ALLOC_FIX)) {
        const U mode=allocCensusRequestedMode ? allocCensusRequestedMode : kntwr_alloc_census::kModeCensus;
        kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words,(mode&kntwr_alloc_census::kModeCensus) ? kntwr_alloc_census::kSlotCount : 0u,true);
    }
    kntwr_record_arena::Snapshot(kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_WORD_BASE,
        kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_MODE_WORD);
    for (U i=0;i<KNTWR_ARENA_WORDS;++i) kntwr_state.arena_words[i]=0;
    for (U i=0;i<KNTWR_OVERLAY_WORDS;++i) kntwr_state.overlay_words[i]=0;
    // Publish all LOCO row metadata with activation, not a later poll.
    if (locoRunning) {
        kntwr_loco::Sample(const_cast<U*>(kntwr_state.loco_words));
        kntwr_loco::SampleGates(const_cast<U*>(kntwr_state.loco_gate_words));
        kntwr_loco::SampleServices(const_cast<U*>(kntwr_state.loco_service_words));
        kntwr_loco::SampleGrid(const_cast<U*>(kntwr_state.loco_grid_words));
        kntwr_loco::SampleGridV2(const_cast<U*>(kntwr_state.loco_grid_v2_words));
        kntwr_loco::SampleRelink(const_cast<U*>(kntwr_state.loco_relink_words));
        kntwr_loco::SampleClassWrapper(const_cast<U*>(kntwr_state.loco_cw_words));
        kntwr_loco::SampleGridBuild(const_cast<U*>(kntwr_state.loco_grid_build_words));
        kntwr_loco::SampleSpatial(const_cast<U*>(kntwr_state.loco_spatial_words),
                                  const_cast<U*>(kntwr_state.loco_replay_phase_words));
        kntwr_loco::SampleParallel(const_cast<U*>(kntwr_state.loco_parallel_words));
        kntwr_sweep::Sample(const_cast<U*>(kntwr_state.sweep_words));
        kntwr_resolve::Sample(const_cast<U*>(kntwr_state.resolve_words));
        kntwr_env::Sample(const_cast<U*>(kntwr_state.env_words), const_cast<U*>(kntwr_state.env_target_words));
        kntwr_resolve::SampleFrames(const_cast<U*>(kntwr_state.resolve_frame_words));
        kntwr_loco::SampleOwned(const_cast<U*>(kntwr_state.loco_owned_words));
        kntwr_loco::SampleOwnedDetails(const_cast<U*>(kntwr_state.loco_owned_detail_words));
        kntwr_loco::SampleOwnedPhase(const_cast<U*>(kntwr_state.loco_owned_phase_words),
                                    const_cast<U*>(kntwr_state.loco_store_words),
                                    const_cast<U*>(kntwr_state.loco_tick_pass_words),
                                    const_cast<U*>(kntwr_state.loco_fusion_words),
                                    const_cast<U*>(kntwr_state.loco_repeat_words),
                                    const_cast<U*>(kntwr_state.loco_grid_reason_words),
                                    const_cast<U*>(kntwr_state.loco_grid_map_words));
        kntwr_loco::SampleTail(const_cast<U*>(kntwr_state.loco_tail_words));
        kntwr_loco::SampleStalls(const_cast<U*>(kntwr_state.loco_stall_words));
        kntwr_loco::SampleClocks(const_cast<U*>(kntwr_state.loco_clock_words));
        kntwr_loco::SampleWorst(const_cast<U*>(kntwr_state.loco_worst_words));
        kntwr_loco::SampleSteady(const_cast<U*>(kntwr_state.loco_steady_words));
        kntwr_loco::SampleGround(const_cast<U*>(kntwr_state.loco_ground_words));
        kntwr_loco::SampleMotion(const_cast<U*>(kntwr_state.loco_motion_words));
        kntwr_loco::SampleStream(const_cast<U*>(kntwr_state.loco_stream_words));
        kntwr_loco::SampleOwnedLoad(const_cast<U*>(kntwr_state.loco_owned_load_words));
    } else {
        for (U i=0;i<KNTWR_LOCO_WORDS;++i) kntwr_state.loco_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GATE_WORDS;++i) kntwr_state.loco_gate_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_SERVICE_WORDS;++i) kntwr_state.loco_service_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_WORDS;++i) kntwr_state.loco_grid_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_PARALLEL_WORDS;++i) kntwr_state.loco_parallel_words[i]=0;
        for (U i=0;i<KNTWR_SWEEP_WORDS;++i) kntwr_state.sweep_words[i]=0;
        for (U i=0;i<KNTWR_RESOLVE_WORDS;++i) kntwr_state.resolve_words[i]=0;
        for (U i=0;i<KNTWR_ENV_WORDS;++i) kntwr_state.env_words[i]=0;
        for (U i=0;i<KNTWR_ENV_TARGET_WORDS;++i) kntwr_state.env_target_words[i]=0;
        for (U i=0;i<KNTWR_RESOLVE_FRAME_WORDS;++i) kntwr_state.resolve_frame_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_REASON_WORDS;++i) kntwr_state.loco_grid_reason_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_MAP_WORDS;++i) kntwr_state.loco_grid_map_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_TAIL_WORDS;++i) kntwr_state.loco_tail_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_STALL_WORDS;++i) kntwr_state.loco_stall_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_CLOCK_WORDS;++i) kntwr_state.loco_clock_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_WORST_WORDS;++i) kntwr_state.loco_worst_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_STEADY_WORDS;++i) kntwr_state.loco_steady_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GROUND_WORDS;++i) kntwr_state.loco_ground_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_MOTION_WORDS;++i) kntwr_state.loco_motion_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_STREAM_WORDS;++i) kntwr_state.loco_stream_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_STORE_WORDS;++i) kntwr_state.loco_store_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) kntwr_state.loco_owned_load_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) kntwr_state.loco_grid_v2_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_RELINK_WORDS;++i) kntwr_state.loco_relink_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_SPATIAL_WORDS;++i) kntwr_state.loco_spatial_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_REPLAY_PHASE_WORDS;++i) kntwr_state.loco_replay_phase_words[i]=0;
    }
    for (U i=0;i<16;++i) kntwr_state.ai_ctrl_words[i]=0;
    for (U i=0;i<KNTWR_AI_SLICE_BUDGET_WORDS;++i) kntwr_state.ai_slice_budget_words[i]=0;
    for (U i=0;i<8;++i) kntwr_state.ai_park_words[i]=0;
    StateEnd();
    for (U i=0;i<slotCount;++i)
        if (!slots[i].owned && !SwapSlot(slots[i],true)) {
            if(!BattleDod()) Deactivate();
            return false;
        }
    if (!kntwr_arena_release::Start(imageBase,config.va_watch_flags,world.root,config.main_thread_id)) {
        RecordError(SlotConflict,0x1340aacu);
        if(!BattleDod()) Deactivate();
        return false;
    }
    World now; bool asynchronous=false;
    if (!FindWorld(now,asynchronous) || !SameWorld(world,now)) {
        arenaKeepHooks=FindWorld(now,asynchronous) && SameWorld(world,now);
        const bool clean=Deactivate();
        arenaKeepHooks=false;
        if (clean) Phase(KNTWR_WAITING_BATTLE);
        return clean && !failure;
    }
    if(BattleDod()) {
        const kntwr_battle::BattleBinding binding={imageBase,world.army,world.model,&pool,
            kntwr_battle::kBattleScheduleMaxPartitions,activationCapacity,reinterpret_cast<const volatile U*>(&tickOwner),&epochMask,kManagerRouted,
            (config.enabled_mask & KNTWR_PROFILE) != 0};
        struct BattleActivation {
            const kntwr_battle::BattleBinding* binding;
            bool committed,budgetRejected;
            U failedStage;
            kntwr_loco::BattleActivationFailure refusal;
        };
        BattleActivation activation={&binding,false,false,0x00050008u,{}};
        // This is the FINAL capture: census, admission, allocation, native routes
        // and publication form one handoff to this invocation's owned tick.
        if(!CaptureAtTick([](void* opaque) {
            auto& context=*static_cast<BattleActivation*>(opaque);
            std::uint64_t reservation=0;
            kntwr_battle::AdmissionParts parts{};
            const auto rollback=[&context]() {
                if(!kntwr_battle::Stop()) {
                    RecordError(ModuleError,context.failedStage);
                    SampleMemoryStorage();
                    StateBegin(); PublishMemory(); StateEnd();
                    Phase(KNTWR_FAILED);
                    BattleFail(0xD0D0000Cu);
                }
            };
            // TEMP: requested groups only; actual held storage is published
            // separately by the normal memory sampler.
            const auto publishBudgetParts=[&parts]() {
                StateBegin();
                kntwr_state.loco_owned_load_words[kntwr_loco::OwnedLoadActual]=static_cast<U>(parts.arenaBytes>>20);
                kntwr_state.loco_owned_load_words[kntwr_loco::OwnedLoadDetail]=static_cast<U>(parts.sharedVirtualBytes>>20);
                kntwr_state.loco_owned_load_words[kntwr_loco::OwnedLoadFailureReason]=
                    0xBA000000u|static_cast<U>((parts.sharedCRTBytes+parts.portsBytes)>>20);
                StateEnd();
            };
            const auto publishRefusal=[&context]() {
                context.failedStage=context.refusal.reason;
                U words[KNTWR_LOCO_OWNED_LOAD_WORDS]={};
                kntwr_loco::SampleOwnedLoad(words);
                words[kntwr_loco::OwnedLoadFailureReason]=context.refusal.reason;
                words[kntwr_loco::OwnedLoadActual]=context.refusal.actual;
                words[kntwr_loco::OwnedLoadDetail]=context.refusal.detail;
                words[kntwr_loco::OwnedLoadException]=
                    context.refusal.reason==0x1FF20008u ? context.refusal.actual : 0;
                StateBegin();
                for(U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i)
                    kntwr_state.loco_owned_load_words[i]=words[i];
                StateEnd();
            };
            context.failedStage=0x00010008u;
            if(!kntwr_battle::Start(*context.binding)) return;
            context.failedStage=0x00020008u;
            if(!kntwr_battle::PrepareAdmission(reservation,context.refusal)) {
                publishRefusal(); rollback(); return;
            }
            // First guard covers the checked max(final-layout,scratch) arena.
            if(!VirtualBudget(reservation)) {
                context.budgetRejected=true;
                rollback(); return;
            }
            context.failedStage=0x00060008u;
            if(!kntwr_battle::ReserveAdmission()) { rollback(); return; }
            context.failedStage=0x00020008u;
            if(!kntwr_battle::RequiredRemainingBytes(reservation,parts,context.refusal)) {
                publishRefusal(); rollback(); return;
            }
            // Available VA ALREADY excludes the candidate. This charge contains
            // only future shared grid/CRT/Ports allocations, not the arena again.
            if(!VirtualBudget(reservation)) {
                context.budgetRejected=true;
                publishBudgetParts(); rollback(); return;
            }
            context.failedStage=0x00030008u;
            if(!kntwr_battle::Activate([](void* opaqueCheck) {
                auto& checked=*static_cast<BattleActivation*>(opaqueCheck);
                if(VirtualBudget(0,false,true)) return true;
                checked.budgetRejected=true;
                return false;
            },&context)) {
                if(context.budgetRejected) publishBudgetParts();
                rollback(); return;
            }
            context.failedStage=0x00040008u;
            if(!kntwr_snapshot_workers::BindBattlePresentation(kntwr_battle::Presentation(),
                [](void*) { BattleFail(0xD0D00004u); },nullptr)) {
                rollback(); return;
            }
            PublishActivation();
            context.committed=true;
        },&activation) || !activation.committed) {
            if(!activation.budgetRejected) RecordError(ModuleError,activation.failedStage);
            // Monitor owns terminal cleanup; retain world/routes until admission
            // closes across the COMPLETE provider/identity/AI teardown.
            return false;
        }
    } else PublishActivation();
    return true;
}
void CadenceReset() { cadence={}; }
void CadenceSample(U tick) {
    const ULONGLONG now=GetTickCount64();
    if (!cadence.armed) { cadence.armed=true; cadence.lastChange=now; cadence.lastTick=tick; return; }
    if (tick==cadence.lastTick) return;
    const U advanced=tick-cadence.lastTick, interval=static_cast<U>(now-cadence.lastChange);
    U* w=cadence.words;
    ++w[0]; w[1]+=interval; if (interval>w[2]) w[2]=interval;
    static const U bounds[6]={20,50,100,200,500,1000};
    U bucket=6; for (U i=0;i<6;++i) if (interval<=bounds[i]) { bucket=i; break; }
    ++w[3+bucket];
    if (advanced>w[10]) w[10]=advanced;
    w[11]=interval; w[12]+=interval;
    cadence.lastChange=now; cadence.lastTick=tick;
    StateBegin(); for (U i=0;i<16;++i) kntwr_state.tick_words[i]=w[i]; StateEnd();
}
void PublishMountedOfficer() { // monitor thread: the row is zero without KNTWR_MOUNTED_OFFICER
    if (!(config.va_watch_flags&KNTWR_MOUNTED_OFFICER)) return;
    StateBegin(); kntwr_mounted_officer::Snapshot(kntwr_state.mounted_officer_words); StateEnd();
}
void PublishAnimGuard() { // monitor thread: hot-path-free counters of the clip picker guard (always installed)
    static_assert(kntwr_clip_picker_guard::kWords==KNTWR_ANIM_GUARD_WORDS, "guard words fill anim_guard_words");
    StateBegin(); kntwr_clip_picker_guard::Snapshot(kntwr_state.anim_guard_words); StateEnd();
}
void PublishDragLadder() { // monitor thread: counters of the --drag-ladder FilesPerRow detour (plain increments in the hot path)
    if (!(config.gameplay_flags&KNTWR_DRAG_LADDER)) return; // the row stays zero without the flag
    static_assert(kntwr_drag_ladder_hook::kWords==KNTWR_DRAG_LADDER_WORDS, "hook words fill drag_ladder_words");
    StateBegin(); kntwr_drag_ladder_hook::Snapshot(kntwr_state.drag_ladder_words); StateEnd();
}
void PublishWounded() { // monitor thread: counters of the --wounded state-commit detour (plain increments in the hot path)
    if (!(config.gameplay_flags&KNTWR_WOUNDED)) return; // the row stays zero without the flag
    static_assert(kntwr_wounded_hook::kWords==KNTWR_WOUNDED_WORDS, "hook words fill wounded_words");
    StateBegin(); kntwr_wounded_hook::Snapshot(kntwr_state.wounded_words); StateEnd();
}
void PublishDeferredJoin() { // monitor thread: opt-in deferred gate/spawn counters and FIFO gauge
    if (!(config.gameplay_flags&KNTWR_DEFERRED_TICK_JOIN)) return;
    static_assert(kntwr_deferred_join::kWords==KNTWR_DEFER_WORDS, "deferred words fill defer_words");
    StateBegin(); kntwr_deferred_join::Snapshot(kntwr_state.defer_words); StateEnd();
}
void PublishTickSpin() { // monitor thread: atomically sample live pool counters, retain after shutdown
    if (!(config.scheduling_flags&KNTWR_TICK_SPIN_ASSIST)) return;
    static_assert(kntwr_tick_spin::kWords==KNTWR_TICK_SPIN_WORDS, "spin words fill tick_spin_words");
    U words[KNTWR_TICK_SPIN_WORDS];
    kntwr_tick_spin::CopyWords(words);
    if (poolOwned) {
        poolSpinWords[0]=Load(reinterpret_cast<volatile LONG*>(&pool.st_barrier_spins_entered));
        poolSpinWords[1]=Load(reinterpret_cast<volatile LONG*>(&pool.st_barrier_spin_hits));
        poolSpinWords[2]=Load(reinterpret_cast<volatile LONG*>(&pool.st_worker_poll_hits));
        poolSpinWords[3]=Load(reinterpret_cast<volatile LONG*>(&pool.st_worker_poll_fallbacks));
    }
    words[kntwr_tick_spin::PoolBarrierSpins]=poolSpinWords[0];
    words[kntwr_tick_spin::PoolBarrierHits]=poolSpinWords[1];
    words[kntwr_tick_spin::PoolWorkerPollHits]=poolSpinWords[2];
    words[kntwr_tick_spin::PoolWorkerPollFallbacks]=poolSpinWords[3];
    StateBegin();
    for (U i=0;i<KNTWR_TICK_SPIN_WORDS;++i) kntwr_state.tick_spin_words[i]=words[i];
    StateEnd();
}
void PublishSnapshotWorkers() {
    if (!(config.scheduling_flags&KNTWR_SNAPSHOT_WORKERS)) return;
    static_assert(kntwr_snapshot_workers::kWords==KNTWR_SNAPSHOT_WORKERS_WORDS, "snapshot words fill snapshot_words");
    StateBegin(); kntwr_snapshot_workers::Snapshot(kntwr_state.snapshot_words); StateEnd();
}
void PublishImpostorStream() {
    static_assert(kntwr_frame_phases::ReuseWords==KNTWR_IMPOSTOR_STREAM_WORDS);
    StateBegin(); kntwr_frame_phases::ReuseSnapshot(kntwr_state.impostor_stream_words); StateEnd();
}
void PublishClothStream() {
    static_assert(kntwr_cloth_stream::Words==KNTWR_CLOTH_STREAM_WORDS);
    StateBegin(); kntwr_cloth_stream::Snapshot(kntwr_state.cloth_stream_words); StateEnd();
}
void PublishEffectErase() {
    static_assert(kntwr_effect_erase::Words==KNTWR_EFFECT_ERASE_WORDS);
    StateBegin(); kntwr_effect_erase::Snapshot(kntwr_state.effect_erase_words); StateEnd();
}
void PublishRenderDiagnostics() {
    if (!(config.scheduling_flags & KNTWR_RENDER_DIAGNOSTICS)) return;
    StateBegin(); kntwr_render_diagnostics::Snapshot(kntwr_state.render_diagnostic_words); StateEnd();
}
void PublishBrainHot() {
    if (!(config.brain_flags&KNTWR_BRAIN_HOT_MASK)) return;
    static_assert(kntwr_brain_hot::WordCount==KNTWR_BRAIN_HOT_WORDS, "brain-hot words fill brain_hot_words");
    StateBegin(); kntwr_brain_hot::Snapshot(kntwr_state.brain_hot_words); StateEnd();
}
DWORD WINAPI Monitor(void*) {
    if (!kntwr_record_arena::Configure((config.scheduling_flags&KNTWR_RECORD_ARENA)!=0,
            (config.scheduling_flags&KNTWR_RECORD_ARENA_SHIFT_MASK)>>KNTWR_RECORD_ARENA_SHIFT))
        RecordError(StorageError,KNTWR_RECORD_ARENA);
    if (!LoadEntries()) RecordError(MissingExport,0);
    if (!failure) BuildClones();
    if (!failure) PrepareArmyProjection();
    if (!failure && kntwr_record_arena::Armed) {
        recordArenaSlots[0]={V(kntwr_alloc_census::kProviderAllocSlot),V(kntwr_alloc_census::kProviderAllocOriginal),
            kntwr_alloc_census::AllocGateAddress(),0,false,false};
        recordArenaSlots[1]={V(kntwr_alloc_census::kProviderFreeSlot),V(kntwr_alloc_census::kProviderFreeOriginal),
            kntwr_alloc_census::FreeGateAddress(),0,false,false};
        for (auto& slot:recordArenaSlots) if (!failure) SwapSlot(slot,true);
        if (!failure && !InstallTickRoute()) RecordError(SlotConflict,kNativeTickEntry);
    }
    // Keep source hashing pristine, then observe original/copied construction,
    // every SYSTEM destruction path and healthy native owner callbacks.
    if(!failure && !kntwr_arena_release::StartObservers(imageBase,&NativeViewFailure,
            &OriginalSystemDestruction,BattleDod()))
        RecordError(SlotConflict,0x549199u);
    if (!failure && kntwr_record_arena::Armed) kntwr_record_arena::Installed();
    if (!failure && (config.brain_flags&KNTWR_BRAIN_HOT_MASK)) {
        if (!kntwr_brain_hot::Bind(imageBase,config.brain_flags&KNTWR_BRAIN_HOT_MASK)) RecordError(SlotConflict,imageBase);
        else {
            const U refused=kntwr_brain_hot::Install(config.brain_flags&KNTWR_BRAIN_HOT_MASK);
            if (refused) RecordError(SlotConflict,refused);
        }
        PublishBrainHot();
    }
    if(!failure) {
        kntwr_exclusion_identity::SetFailure(&FailCollisionCapacity);
        const U engine=WordOrZero(V(0x14a418c)), root=WordOrZero(engine+0xF8);
        const U model=WordOrZero(root+8);
        if(LargeBattle() && model && WordOrZero(model)==root) RecordError(CapacityError,0xCA150004u);
        if(!failure && LargeBattle() && VirtualBudget(kntwr_unit_neighbors::ReservationBytes())) {
            if(!kntwr_unit_neighbors::Start()) RecordError(StorageError,GetLastError());
            else VirtualBudget(); // the reservation must also preserve the largest free hole
            PublishStorageSnapshot();
        }
        kntwr_variant_identity::SetFailure(&FailCollisionCapacity);
        if(!failure && !kntwr_variant_identity::Install(imageBase,LargeBattle()))
            RecordError(CapacityError,kntwr_variant_identity::LastError());
        U count=0;
        const kntwr_exclusion_clone_site* metadata=kntwr_exclusion_clone_sites(&count);
        auto* sites=count && count<=UINT32_MAX/sizeof(kntwr_exclusion_identity::CloneSite)
            ? static_cast<kntwr_exclusion_identity::CloneSite*>(HeapAlloc(GetProcessHeap(),0,count*sizeof(kntwr_exclusion_identity::CloneSite))) : nullptr;
        if(!failure && (!metadata || !sites)) RecordError(StorageError,ERROR_NOT_ENOUGH_MEMORY);
        for(U i=0;i<count && !failure;++i) {
            const auto& row=metadata[i];
            if(row.clone>=KNTWR_CLONE_COUNT || !clones.entries[row.clone] ||
               row.offset>=clones.allocation_bytes) { RecordError(CapacityError,0xCA150004u); break; }
            sites[i]={clones.entries[row.clone]+row.offset,row.source_va};
        }
        if(!failure && !kntwr_exclusion_identity::Install(imageBase,sites,count,LargeBattle()))
            RecordError(CapacityError,kntwr_exclusion_identity::LastError());
        if(sites) HeapFree(GetProcessHeap(),0,sites);
    }
    if(!failure) SwapCapacityEntries(true);
    if(!failure) {
        const U addresses[5]={0x1320E60,0x132E774,0x132E768,0x132B280,0x132E740};
        const U originals[5]={0x5472C0,0x5B9140,0x5B9200,0x5ACEC0,0x5ACE90};
        const U replacements[5]={clones.entries[KNTWR_CLONE_AVOID_5472C0],
            clones.entries[KNTWR_CLONE_AVOID_5B9140],clones.entries[KNTWR_CLONE_AVOID_5B9200],
            FnAddress(&CapacityDestroyOwner),FnAddress(&CapacityDestroyContainer)};
        for(U i=0;i<5 && !failure;++i) {
            avoidSlots[i]={V(addresses[i]),V(originals[i]),replacements[i],0,false,false};
            SwapSlot(avoidSlots[i],true);
        }
    }
    if (!failure && (config.enabled_mask&KNTWR_AI_CENSUS)) kntwr_ai_census::SetController(clones.entries[KNTWR_CLONE_AI_CONTROLLER],0xBC);
    if (!failure && (config.va_watch_flags&KNTWR_MOUNTED_OFFICER)) {
        // --mounted-officer: the constructor clone is resident (BuildClones); redirect its single call now, before any battle loads.
        namespace mo=kntwr_mounted_officer;
        const mo::Targets targets={V(mo::kNative.alloc),V(mo::kNative.vecAlloc),V(mo::kNative.vecFree),V(mo::kNative.modelCtx),V(mo::kNative.animCtx),
                                   V(mo::kNative.pose),V(mo::kNative.ctor),V(mo::kNative.attach)};
        mo::Configure((config.va_watch_flags&KNTWR_MOUNTED_OFFICER_WIDEN)!=0,targets);
        if (!mo::InstallRedirect(delta,clones.entries[KNTWR_CLONE_UNIT_CTOR])) RecordError(SlotConflict,mo::kCallSite);
        if (!failure && !mo::InstallPlacement(delta)) RecordError(SlotConflict,mo::kSlotAdjust);
        if (!failure && !mo::InstallVisual(delta)) RecordError(SlotConflict,mo::kVisualSite);
        PublishMountedOfficer();
    }
    if (!failure) {
        // Clip picker crash guard (always on, no switch): the entry 0xE5F760 jumps into the guarded copy; restored at stop. A refusal (modified bytes) leaves the native picker untouched.
        if (!kntwr_clip_picker_guard::InstallRedirect(delta)) RecordError(SlotConflict,kntwr_clip_picker_guard::kEntry);
        PublishAnimGuard();
    }
    if (!failure && (config.gameplay_flags&KNTWR_DRAG_LADDER)) {
        // --drag-ladder (gameplay change, implied by --features all; launcher --no-drag-ladder opts out): one detour at stock FilesPerRow 0x642C90 floors files>60 to a 60-multiple at the source. The site verifies stock bytes first; a refusal is a silent no-op reported only in the words row (WInstalled), never a runtime failure.
        (void)kntwr_drag_ladder_hook::Install(imageBase);
        PublishDragLadder();
    }
    if (!failure && (config.gameplay_flags&KNTWR_WOUNDED)) {
        // --wounded[=PCT] (EXPERIMENTAL gameplay change, explicit opt-in only): one detour at the kill-path state commit 0x653F1A flips
        // FACE-tagged static deaths to wounded state 0x4B with probability PCT%. The site verifies stock bytes first; a refusal is a
        // silent no-op reported only in the words row (WInstalled), never a runtime failure.
        (void)kntwr_wounded_hook::Install(imageBase,(config.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)>>KNTWR_WOUNDED_PCT_SHIFT);
        PublishWounded();
    }
    if (!failure && (config.gameplay_flags&KNTWR_DEFERRED_TICK_JOIN)) {
        // Explicit opt-in only: gate 0x5F9440 may render against the last completed tick while retaining
        // the pending task; mid-spawn guard 0x5EE092 prevents double-spawn. Failed paired install is a no-op.
        (void)kntwr_deferred_join::Install(imageBase);
        PublishDeferredJoin();
    }
    if (!failure) {
        // Terrain-analyser merge predicate fast rejection (always on, no switch): the displacement of the call at 0x62CA2B points at the guard, which answers only pairs the native
        // predicate provably rejects; restored at stop. A refusal (modified bytes) leaves the native call untouched.
        if (!kntwr_terrain_merge_guard::InstallRedirect(delta)) RecordError(SlotConflict,kntwr_terrain_merge_guard::kCallSite);
    }
    // A disabled generation must not retain the previous generation's profile-site bookkeeping.
    siteGateIndex=siteGateDepth=siteInProgress=0;
    kntwr_profile_tick_gate=kntwr_profile_main_tick_gate=nullptr;
    kntwr_profile_storm_threshold_ms=(config.va_watch_flags&KNTWR_ARMY_STORM_SAMPLE_MASK)>>KNTWR_ARMY_STORM_SAMPLE_SHIFT;
    if (!failure && (config.enabled_mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS))) {
        siteGateIndex=config.profile_site;
        kntwr_profile_tick_gate=config.profile_site ? &siteInProgress : &tickInProgress;
        kntwr_profile_main_tick_gate=&tickInProgress;
        const U error=kntwr_profile_start(config.main_thread_id,imageBase,imageSize,Address(selfModule),
                                        Address(clones.allocation),clones.allocation_bytes,config.scheduling_flags,&clones);
        if (error) RecordError(ThreadError,error);
    }
    if (!failure && (config.scheduling_flags & KNTWR_RENDER_DIAGNOSTICS)) {
        const U refused=kntwr_render_diagnostics::Install(imageBase,imageSize);
        if (refused) RecordError(SlotConflict,refused);
        PublishRenderDiagnostics();
    }
    const bool phaseAttempted=!failure && framePhasesRequested;
    if (phaseAttempted) {
        const U refused=kntwr_frame_phases::Start(imageBase,imageSize,config.main_thread_id);
        if (refused) RecordError(SlotConflict,refused);
    }
    const bool reuseAttempted=!failure && (config.enabled_mask&KNTWR_IMPOSTOR_STREAM_REUSE);
    if (reuseAttempted) {
        const U refused=kntwr_frame_phases::StartReuse(imageBase,imageSize,config.main_thread_id);
        if (refused) RecordError(SlotConflict,refused);
        PublishImpostorStream();
    }
    const bool clothAttempted=!failure && (config.enabled_mask&KNTWR_CLOTH_STREAM_REUSE);
    if (clothAttempted) {
        const U refused=kntwr_cloth_stream::Install(imageBase,imageSize,config.main_thread_id);
        if (refused) RecordError(SlotConflict,refused);
        PublishClothStream();
    }
    const bool eraseAttempted=!failure && (config.enabled_mask&KNTWR_EFFECT_ERASE);
    if (eraseAttempted) {
        const U refused=kntwr_effect_erase::Install(imageBase,imageSize);
        if (refused) RecordError(SlotConflict,refused);
        PublishEffectErase();
    }
    U previousTick=0;
    bool tickSpinAttempted=false;
    if (!failure) Phase(KNTWR_WAITING_BATTLE);
    HANDLE wakeEvents[2]={stopEvent,budgetWakeEvent};
    while (!failure) {
        const DWORD wake=WaitForMultipleObjects(2,wakeEvents,FALSE,config.poll_ms);
        if(wake==WAIT_OBJECT_0) break;
        if(wake!=WAIT_TIMEOUT && wake!=WAIT_OBJECT_0+1) { RecordError(ThreadError,GetLastError()); break; }
        const LONG destruction=Load(&worldDestruction);
        // Do not sample an identity while native destructors own it. Keep every
        // hook/provider until their normal return AND all external callbacks.
        if(Load(&enabled) && (destruction==WorldDestroying ||
           (destruction==WorldDestroyed && !CapacityCallsQuiet()))) continue;
        World candidate={}; bool asynchronous=false;
        const bool found=destruction!=WorldDestroyed && FindWorld(candidate,asynchronous);
        StateBegin(); kntwr_state.probe=probe; StateEnd();
        VaWatchSample(); // no-op unless --va-watch; rate-limited to 1 Hz
        PublishMountedOfficer(); // the unit constructors run while loading: publish in every phase
        PublishAnimGuard();
        PublishDragLadder();
        PublishWounded();
        PublishDeferredJoin();
        PublishTickSpin();
        StateBegin();
        kntwr_arena_release::SamplePose(kntwr_state.visual_words);
        kntwr_record_arena::Snapshot(kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_WORD_BASE,
            kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_MODE_WORD);
        StateEnd();
        PublishPoolCensus();
        PublishSnapshotWorkers();
        PublishRenderDiagnostics();
        if (reuseAttempted) PublishImpostorStream();
        if (clothAttempted) PublishClothStream();
        if (eraseAttempted) PublishEffectErase();
        if (Load(&enabled)) {
            // Preserve native 5F9440/5EE050 joins, scheduling and mode writes unless the explicit
            // --deferred-tick-join module is active; that module alone owns its guarded skip/flush path.
            // Both synchronous calls and TASK enter the same route; +2829C
            // selects native scheduling, not world identity. No assumption
            // about a pending task's mode is needed for admission or teardown.
            if (!found || !SameWorld(world,candidate) || candidate.tick<previousTick) {
                // Automatic loss is not an explicit detach request. A large
                // world remains pending, not successful or failed, until its
                // matching native destructor returns. Stop still refuses it.
                if(LargeBattle() && destruction!=WorldDestroyed) continue;
                arenaKeepHooks=found && SameWorld(world,candidate) && candidate.tick>=previousTick;
                const bool clean=Deactivate();
                arenaKeepHooks=false;
                if (!clean) break;
                Phase(KNTWR_WAITING_BATTLE);
            } else { previousTick=candidate.tick; CadenceSample(candidate.tick); SampleCounters(); continue; }
        }
        if (!found) continue;
        previousTick=candidate.tick; CadenceReset();
        for (U i=0;i<16;++i) simWords[i]=0;
        memset(remainderTiming::totals,0,sizeof remainderTiming::totals);
        for (U i=0;i<KNTWR_BRAIN_WORDS;++i) brainWords[i]=0;
        for (U i=0;i<KNTWR_BRAIN_STATE_WORDS;++i) brainStateWords[i]=0;
        for (U i=0;i<KNTWR_COLLISION_WORDS;++i) collisionWords[i]=0;
        for (LONGLONG& ticks:collisionQpc) ticks=0;
        collisionNumericActive=false;
        Brain2Reset();
        AiReset();
        if (!kntwr_ai_async2::Reset((config.enabled_mask&KNTWR_AI_ASYNC2)!=0,delta,&tickOwner,&aiThreadId,config.ai_deferred)) {
            RecordError(ThreadError,GetLastError()); break; // the generation's join events are unavailable
        }
        tickLastStart=0;
        if (!Activate(candidate)) break;
        if (!tickSpinAttempted && (config.scheduling_flags&KNTWR_TICK_SPIN_ASSIST)) {
            tickSpinAttempted=true; // refuse an alien IAT owner once, never chain or retry blindly
            (void)kntwr_tick_spin::Install(imageBase);
            PublishTickSpin();
        }
        SampleCounters();
    }
    _InterlockedAnd(&bitmapMode,kBitmapHooks); // also closes issuance on asynchronous failure
    const U eraseRefusal=eraseAttempted ? kntwr_effect_erase::Remove() : 0;
    if (eraseRefusal) RecordError(eraseRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,eraseRefusal);
    if (eraseAttempted) PublishEffectErase();
    const U clothRefusal=clothAttempted ? kntwr_cloth_stream::Remove() : 0;
    if (clothRefusal) RecordError(clothRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,clothRefusal);
    if (clothAttempted) PublishClothStream();
    const U phaseRefusal=(phaseAttempted || reuseAttempted) ? kntwr_frame_phases::Stop() : 0;
    if (reuseAttempted) PublishImpostorStream();
    if (phaseRefusal) RecordError(phaseRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,phaseRefusal);
    if (config.scheduling_flags & KNTWR_RENDER_DIAGNOSTICS) {
        const U refused=kntwr_render_diagnostics::Remove();
        if (refused) RecordError(SlotConflict,refused);
        PublishRenderDiagnostics();
    }
    // A failed activation cannot detach the provider under live owned records.
    // The pinned host waits for the already-observed normal SYSTEM destructor.
    kntwr_record_arena::EndLoad();
    while (kntwr_record_arena::HasLiveSystem()) Sleep(1);
    bool clean=true;
    if (config.scheduling_flags&KNTWR_TICK_SPIN_ASSIST) {
        // Restore before detaching; process-lifetime pin keeps parked shim return addresses safe.
        // A restore refusal is diagnostic, never a reason to block the remaining teardown.
        if (!kntwr_tick_spin::Remove()) RecordError(SlotConflict,kntwr_tick_spin::kWaitIatVa);
        PublishTickSpin();
    }
    bool hooks=false;
    for (U i=0;i<slotCount;++i) hooks=hooks || slots[i].owned || slots[i].protectionDirty;
    // A retained native owner can predate the first active tick or outlive a
    // world. Only the actual constructor/destructor hook retires its address.
    if(kntwr_unit_neighbors::HasOwners()) {
        RecordError(CapacityError,0xCA140001u);
        clean=false;
    } else if (hooks || Load(&tickRouteInstalled) || Load(&enabled) || formation.ready || query.ready || path.ready || poolReady ||
        kntwr_arena_release::HooksInstalled() || (BattleDod() && world.root))
        clean=Deactivate(true);
    const bool terminalDod=BattleDod() && clean && Load(&tickAdmissionClosed) && !Load(&enabled);
    if ((Load(&tickRouteInstalled) && !terminalDod) || ((BattleDod() || LargeBattle()) && !clean)) {
        // A precommit refusal retains the entire coherent owned mode. Successful
        // terminal DOD cleanup instead keeps admission shut through EVERY outer
        // provider/identity/AI teardown below, before the final physical unpatch.
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED);
        _InterlockedExchange(&life,Failed);
        return 0;
    }
    if(!SwapCapacityEntries(false)) {
        if(terminalDod) BattleCleanupFatal();
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    if(!kntwr_unit_neighbors::Stop()) {
        RecordError(StorageError,GetLastError());
        if(terminalDod) BattleCleanupFatal();
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    const bool retainLargeVariant=kntwr_variant_identity::LargeSchema();
    if(!retainLargeVariant && !kntwr_variant_identity::Restore()) {
        RecordError(CapacityError,kntwr_variant_identity::LastError());
        if(terminalDod) BattleCleanupFatal();
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    if(!kntwr_exclusion_identity::Restore(true)) {
        RecordError(CapacityError,kntwr_exclusion_identity::LastError());
        if(terminalDod) BattleCleanupFatal();
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    for(U i=5;i;--i)
        if((avoidSlots[i-1].owned || avoidSlots[i-1].protectionDirty) && !SwapSlot(avoidSlots[i-1],false)) clean=false;
    if(clean) {
        kntwr_contact::ClearAvoidRegistry(); // tick and native callbacks have drained
        kntwr_contact::SetAvoidCapacityFailure(nullptr);
        kntwr_query_identity::SetCapacityFailure(nullptr);
        kntwr_query_identity::Stop();
        kntwr_exclusion_identity::SetFailure(nullptr);
        if(!retainLargeVariant) kntwr_variant_identity::SetFailure(nullptr);
    }
    if (!AiShutdown()) clean=false;
    if (clean && (config.enabled_mask&KNTWR_BRAIN2)) Brain2Release(); // dispatch drained; no owner occurrence can still use its context
    CrashRemove();
    kntwr_profile_stop();
    if (config.brain_flags&KNTWR_BRAIN_HOT_MASK) {
        if (kntwr_brain_hot::InstalledMask()) {
            const U refused=kntwr_brain_hot::Remove();
            if (refused) { RecordError(SlotConflict,refused); clean=false; }
        }
        PublishBrainHot();
    }
    // Cavalry flush detour: a refusal inside StopModules left it live with the adapter state resident (that stop
    // already reported failure). Retry once more at the final teardown; only a successful removal lets the last
    // owner-locked adapter state go. A second refusal keeps both resident and fails this stop closed.
    if ((config.enabled_mask & KNTWR_CAVALRY_ORBIT) && kntwr_cavalry_intent_hook::Installed()) {
        if (kntwr_cavalry_intent_hook::Remove()) kntwr_cavalry::Reset();
        else { RecordError(SlotConflict,0x542ae0u); clean=false; }
    }
    if (!unit_orders::Stop()) { RecordError(SlotConflict,0x51D250); clean=false; }
    if (!tick_draws::Stop()) { RecordError(SlotConflict,0x343FD); clean=false; }
    tick_digest::Stop();
    if (kntwr_army_solver::CommandRouteInstalled() && !kntwr_army_solver::Stop()) { RecordError(SlotConflict,0x57b021u); clean=false; } // final retry: the native 57B000 must not keep a call into this module
    if (!kntwr_mounted_officer::RemoveRedirect(delta)) { RecordError(SlotConflict,kntwr_mounted_officer::kCallSite); clean=false; } // restore the constructor call before the final publish
    if (!kntwr_mounted_officer::RemovePlacement(delta)) { RecordError(SlotConflict,kntwr_mounted_officer::kSlotAdjust); clean=false; }
    if (!kntwr_mounted_officer::RemoveVisual(delta)) { RecordError(SlotConflict,kntwr_mounted_officer::kVisualSite); clean=false; }
    PublishMountedOfficer();
    if (!kntwr_clip_picker_guard::RemoveRedirect(delta)) { RecordError(SlotConflict,kntwr_clip_picker_guard::kEntry); clean=false; } // restore the picker entry before the final publish
    if (!kntwr_terrain_merge_guard::RemoveRedirect(delta)) { RecordError(SlotConflict,kntwr_terrain_merge_guard::kCallSite); clean=false; } // restore the merge predicate call before the final publish
    PublishAnimGuard();
    if (config.gameplay_flags&KNTWR_DRAG_LADDER) {
        if (!kntwr_drag_ladder_hook::Remove()) { RecordError(SlotConflict,0x642c90u); clean=false; } // restore the FilesPerRow entry bytes before the final publish
        PublishDragLadder();
    }
    if (config.gameplay_flags&KNTWR_WOUNDED) {
        if (!kntwr_wounded_hook::Remove()) { RecordError(SlotConflict,kntwr_wounded_hook::kCommitSite); clean=false; } // restore the state-commit bytes before the final publish
        PublishWounded();
    }
    if (config.gameplay_flags&KNTWR_DEFERRED_TICK_JOIN) {
        // The existing root-destructor pin still joins native pending work. Remove only our detours and discard our unapplied stash.
        if (!kntwr_deferred_join::Remove()) { RecordError(SlotConflict,kntwr_deferred_join::kGateSite); clean=false; }
        PublishDeferredJoin();
    }
    if (config.enabled_mask&KNTWR_AI_CENSUS) { // sampler joined, slots restored: publish the final totals
        StateBegin(); kntwr_ai_census::Snapshot(kntwr_state.ai_census_words,CensusSlotsOwned()); StateEnd();
    }
    StateBegin(); // worker joined: final totals
    kntwr_ai_async2::Snapshot(kntwr_state.ai_async2_words);
    kntwr_ai_async2::RouteSnapshot(kntwr_state.ai_async2_route_words);
    kntwr_ai_async2::DeferredSnapshot(kntwr_state.ai_deferred_words);
    SnapshotAiCtrl();
    StateEnd();
    if(!kntwr_arena_release::StopObservers()) {
        RecordError(SlotConflict,0x549199u);
        if(terminalDod) BattleCleanupFatal();
        clean=false;
    }
    if (kntwr_record_arena::HasLiveObjects()) {
        // Arena objects outlived SYSTEM teardown: their frees still need the provider seam.
        RecordError(StorageError,KNTWR_RECORD_ARENA); clean=false;
    } else {
        for (U i=2;i;--i)
            if ((recordArenaSlots[i-1].owned || recordArenaSlots[i-1].protectionDirty) &&
                !SwapSlot(recordArenaSlots[i-1],false)) clean=false;
        if (clean && !kntwr_record_arena::Shutdown()) clean=false;
    }
    StateBegin();
    kntwr_arena_release::SamplePose(kntwr_state.visual_words);
    kntwr_record_arena::Snapshot(kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_WORD_BASE,
        kntwr_state.alloc_census_words+KNTWR_RECORD_ARENA_MODE_WORD);
    StateEnd();
    if(terminalDod && !clean) BattleCleanupFatal();
    if(terminalDod || LargeBattle()) PublishStorageSnapshot();
    if(terminalDod) {
        _InterlockedExchange(&tickRouteNativeOnly,1);
        if(!RemoveTickRoute()) clean=false;
        _InterlockedExchange(&tickAdmissionClosed,0);
    }
    _InterlockedExchange(&quiesced,clean && !eraseRefusal && !clothRefusal && !phaseRefusal ? 1 : 0);
    Phase(failure ? KNTWR_FAILED : KNTWR_STOPPED);
    _InterlockedExchange(&life,failure ? Failed : Stopped);
    return 0;
}
}

static bool PinLargeRuntime() {
    HMODULE pinned=nullptr;
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
                              reinterpret_cast<LPCWSTR>(&PinLargeRuntime),&pinned) && pinned==selfModule;
}
// The scheduler owns these lists beyond monitor Stop. Only a failed pre-launch
// transaction can remove the factory; successful publication is process-wide.
static constexpr U kWeightedFactory=0x1167370, kRenderScheduler=0x182EB24, kWeightedConflict=0xCA16000Au;
static constexpr unsigned char kWeightedStock[8]={0x53,0x55,0x8B,0xE9,0x8B,0x4C,0x24,0x0C};
static unsigned char weightedPatch[8];
static U weightedImageBase;

static bool WeightedSourcesMatch(bool installed) {
    unsigned char factory[0xCB], append[0xB9];
    if(!Read(V(kWeightedFactory),factory,sizeof(factory)) || !Read(V(0x448B90),append,sizeof(append)) ||
       memcmp(factory,installed ? weightedPatch : kWeightedStock,8)) return false;
    memcpy(factory,kWeightedStock,8);
    // Normalize the vtable immediate and the singleton wrapper's scheduler address.
    constexpr U relocations[]={0x2D,0xC2};
    for(U offset:relocations) {
        U pointer;
        memcpy(&pointer,factory+offset,4);
        pointer-=delta;
        memcpy(factory+offset,&pointer,4);
    }
    const auto hash=[](const auto& bytes) {
        uint64_t h=0xCBF29CE484222325ull;
        for(unsigned char byte:bytes) h=(h^byte)*0x100000001B3ull;
        return h;
    };
    // Stock eagerly builds 8,192 groups; the gameplay patch builds 65,536.
    const uint64_t signature=hash(factory);
    return (signature==0x09B3E0FCAF5F3C17ull || signature==0xAF3B03388EA7F330ull) &&
           hash(append)==0xCBED65D85895EEEFull;
}

static U BootstrapLargeRender(U base) {
    if(weightedImageBase)
        return base==weightedImageBase && WeightedSourcesMatch(true) ? 0 : kWeightedConflict;
    const LONG current=Load(&life);
    if((current!=Never && current!=Stopped) || !MainImage(base)) return 0xCA160003u;
    U scheduler;
    if(!Word(V(kRenderScheduler),scheduler) || scheduler || !WeightedSourcesMatch(false)) return kWeightedConflict;
    if(!PinLargeRuntime()) return 0xCA160008u;
    if(!kntwr_weighted_render_list::Bind(base,nullptr)) return kWeightedConflict;
    const U site=V(kWeightedFactory), relative=FnAddress(&kntwr_weighted_render_list::Factory)-site-5;
    memcpy(weightedPatch,kWeightedStock,8);
    weightedPatch[0]=0xE9;
    memcpy(weightedPatch+1,&relative,4);
    const kntwr_entry_patch::Guard guard(0,0,reinterpret_cast<volatile LONG*>(V(kRenderScheduler)));
    if(!kntwr_entry_patch::Swap8(site,kWeightedStock,weightedPatch,8,guard,[]{})) return kWeightedConflict;
    // The large variant schema cannot be uninstalled. Commit it last.
    kntwr_variant_identity::SetFailure(FailCollisionCapacity);
    if(!kntwr_variant_identity::Install(base,true)) {
        if(!kntwr_weighted_render_list::CanStop() ||
           !kntwr_entry_patch::Swap8(site,weightedPatch,kWeightedStock,8,guard,[]{})) BattleFail(kWeightedConflict);
        return kntwr_variant_identity::LastError() ? kntwr_variant_identity::LastError() : 0xCA160003u;
    }
    weightedImageBase=base;
    return 0;
}
static U StartImpl(void* raw) {
    kntwr_config next;
    if (!Read(Address(raw),&next,sizeof(next)) || next.abi!=KNTWR_ABI || next.size!=sizeof(next) ||
        !next.enabled_mask || (next.enabled_mask&~KNTWR_VALID_MASK) || next.workers>16 || next.poll_ms<10 || next.poll_ms>1000 ||
        ((next.enabled_mask&KNTWR_BRAIN) && !(next.enabled_mask&KNTWR_PROFILE)) || // brain sites exist only inside the profiling epoch
        ((next.enabled_mask&KNTWR_AI_CTRL) && !(next.enabled_mask&KNTWR_AI_ASYNC)) ||
        (next.collide_lod_m&KNTWR_COLLIDE_LOD_METRES_MASK)>100000 ||
        ((next.collide_lod_m&KNTWR_COLLIDE_CENSUS) && !(next.enabled_mask&KNTWR_PROFILE)) ||
        ((next.enabled_mask&KNTWR_COLLIDE_LOD) && (next.enabled_mask&(KNTWR_COLLIDE|KNTWR_FORMATION))) ||
        (next.collide_flags&~KNTWR_COLLIDE_FLAGS_VALID) || (next.collide_flags && !(next.enabled_mask&KNTWR_COLLIDE)) ||
        ((next.collide_flags&KNTWR_COLLIDE_CONTACT_SHADOW) && (next.collide_flags&KNTWR_COLLIDE_CONTACT_WORKERS)) ||
        ((next.collide_flags&(KNTWR_COLLIDE_NO_VALIDATION_WORKERS|KNTWR_COLLIDE_NO_EFFECT_LOG)) &&
            !(next.collide_flags&KNTWR_COLLIDE_CONTACT_WORKERS)) ||
        (next.brain_flags&~KNTWR_BRAIN_FLAGS_VALID) ||
        ((next.brain_flags&KNTWR_BRAIN_SOLDIER_MASK) && !(next.enabled_mask&KNTWR_SOLDIER_TAIL)) ||
        ((next.brain_flags&KNTWR_BRAIN_LEGACY_FLAGS_VALID) && !(next.enabled_mask&KNTWR_BRAIN2)) ||
        // Native hot entries replace the original stock bodies directly. They cannot share BRAIN/BRAIN2 vtable or clone routing,
        // nor legacy BRAIN2 body substitutions; this refusal is independent of cavalry's enabled-mask compatibility.
        ((next.brain_flags&KNTWR_BRAIN_HOT_MASK) &&
         ((next.enabled_mask&(KNTWR_BRAIN|KNTWR_BRAIN2)) || (next.brain_flags&KNTWR_BRAIN_LEGACY_FLAGS_VALID))) ||
        ((next.brain_flags&KNTWR_BRAIN_PARALLEL) && (!(next.brain_flags&(KNTWR_BRAIN_CENSUS|KNTWR_BRAIN_QUIET)) || !next.workers)) ||
        ((next.brain_flags&KNTWR_BRAIN_QUIET) && (!(next.brain_flags&KNTWR_BRAIN_PARALLEL) ||
         (next.brain_flags&(KNTWR_BRAIN_CENSUS|KNTWR_BRAIN_TIMING|KNTWR_BRAIN_NODE_SHADOW|KNTWR_BRAIN_FIRE_SHADOW|KNTWR_BRAIN_FINALIZER_SHADOW|KNTWR_BRAIN_KERNEL_SHADOW)))) ||
        // The unit shadow observes kntwr_brain2::RunWorklist; the Stage 2 owner walk would bypass it.
        ((next.brain_flags&KNTWR_BRAIN_UNIT_SHADOW) && (next.brain_flags&(KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET))) ||
        // --brain-s0 owns the occurrence call (BRAIN_S0 family, census off): it excludes every other brain flag except the
        // unit bits, which it routes (the unit seams ride its runner).
        ((next.brain_flags&KNTWR_BRAIN_S0) && (next.brain_flags&~(KNTWR_BRAIN_S0|kUnitBrainBits))) ||
        // --brain-locality owns the occurrence call and its status row: it excludes every other brain flag (S0 included);
        // the ETW marker option requires the base bit.
        ((next.brain_flags&kLocalityBits) && ((next.brain_flags&~kLocalityBits) || !(next.brain_flags&KNTWR_BRAIN_LOCALITY))) ||
        // Per-unit brain slices: a shadow bit needs its base bit; every unit bit excludes the census/timing/shadow flags, the
        // Stage 2 worker walk (bypasses the runner) and --brain-unit-shadow (one observer owner).
        (next.brain_flags&KNTWR_BRAIN_UNIT_FATIGUE_SHADOW && !(next.brain_flags&KNTWR_BRAIN_UNIT_FATIGUE)) ||
        (next.brain_flags&KNTWR_BRAIN_UNIT_POSTURE_SHADOW && !(next.brain_flags&KNTWR_BRAIN_UNIT_POSTURE)) ||
        (next.brain_flags&KNTWR_BRAIN_UNIT_ENGAGE_SHADOW && !(next.brain_flags&KNTWR_BRAIN_UNIT_ENGAGE)) ||
        ((next.brain_flags&kUnitBrainBits) && (next.brain_flags&(KNTWR_BRAIN_CENSUS|KNTWR_BRAIN_TIMING|KNTWR_BRAIN_NODE_SHADOW|
            KNTWR_BRAIN_FIRE_SHADOW|KNTWR_BRAIN_FINALIZER_SHADOW|KNTWR_BRAIN_KERNEL_SHADOW|KNTWR_BRAIN_PARALLEL|KNTWR_BRAIN_QUIET|KNTWR_BRAIN_UNIT_SHADOW))) ||
        (next.loco_flags&~KNTWR_LOCO_FLAGS_VALID) || (next.loco_flags && !(next.enabled_mask&KNTWR_LOCO)) ||
        ((next.loco_flags&(KNTWR_LOCO_PARALLEL|KNTWR_LOCO_SHADOW)) && !(next.loco_flags&KNTWR_LOCO_CLONE)) ||
        ((next.loco_flags&KNTWR_LOCO_OWNED_SERVICES) && !(next.loco_flags&KNTWR_LOCO_PARALLEL)) ||
        ((next.loco_flags&KNTWR_LOCO_QUIET) && !(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES)) ||
        // The relink apply replaces/verifies the owner's grid services in the owned-service replay and needs the grid; shadow and workers are exclusive.
        ((next.loco_flags&KNTWR_LOCO_RELINK_SHADOW) && (next.loco_flags&KNTWR_LOCO_RELINK_WORKERS)) ||
        // Class-wrapper phase 2 replays through the owned-service commit; shadow and live are exclusive.
        ((next.loco_flags&KNTWR_LOCO_CW_SHADOW) && (next.loco_flags&KNTWR_LOCO_CW_WORKERS)) ||
        ((next.loco_flags&(KNTWR_LOCO_CW_SHADOW|KNTWR_LOCO_CW_WORKERS)) && !(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES)) ||
        ((next.loco_flags&(KNTWR_LOCO_SPATIAL_CENSUS|KNTWR_LOCO_REPLAY_PHASES|KNTWR_LOCO_SINGLE_PASS|KNTWR_LOCO_NO_WORKER_STORES|
                           KNTWR_LOCO_NO_TILE_RELINKS|KNTWR_LOCO_NO_PARKED_WORKERS|KNTWR_LOCO_NO_FUSED_STORES|KNTWR_LOCO_REPEAT|
                           KNTWR_LOCO_NO_NARROW_STORES|KNTWR_LOCO_GRID_FUSION|KNTWR_LOCO_NO_ORDINAL_MAP|KNTWR_LOCO_NO_BATCH_HEADS|
                           KNTWR_LOCO_NO_BATCH_TILES|KNTWR_LOCO_NO_STALL_SAMPLING|
                           KNTWR_LOCO_NO_EMPTY_GEOMETRY|KNTWR_LOCO_NO_COMPACT_WALK|KNTWR_LOCO_NO_GROUND_STEP|KNTWR_LOCO_NO_STEADY_MOVE|KNTWR_LOCO_NO_STREAM_MOVE)) &&
         (!(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES) || (next.scheduling_flags&KNTWR_BATTLE_DOD))) ||
        ((next.loco_flags&(KNTWR_LOCO_RELINK_SHADOW|KNTWR_LOCO_RELINK_WORKERS)) &&
         (!(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES) || !(next.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)))) ||
        // The incremental grid patches the owned grid v2 and needs it.
        ((next.loco_flags&KNTWR_LOCO_GRID_INCREMENTAL) && !(next.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY))) ||
        ((next.enabled_mask&KNTWR_LOCO) && (next.enabled_mask&(KNTWR_BRAIN|KNTWR_COLLIDE_LOD))) ||
        ((next.enabled_mask&(KNTWR_LOCO|KNTWR_COLLIDE))==(KNTWR_LOCO|KNTWR_COLLIDE) &&
         ((next.loco_flags&(KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES))!=(KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES) ||
          !(next.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)))) ||
        // Probation arms the native heads outside the owner's relink window, published by the grid; the ballistics
        // query cache walks those heads in runtime code (its own reader would trip the detector), so it is refused.
        ((next.loco_flags&KNTWR_LOCO_GRID_PROBATION) &&
         (!(next.loco_flags&(KNTWR_LOCO_GRID|KNTWR_LOCO_GRID_VERIFY)) || (next.enabled_mask&KNTWR_BALLISTICS))) ||
        ((next.enabled_mask&KNTWR_GRID_CENSUS) && !(next.enabled_mask&KNTWR_LOCO)) ||
        ((next.enabled_mask&KNTWR_AI_CENSUS) && !(next.enabled_mask&KNTWR_AI_ASYNC)) ||
        // ai_async2 shares the AI worker, site 33 and the delegate slots with ai_ctrl/ai_census.
        ((next.enabled_mask&KNTWR_AI_ASYNC2) && (!(next.enabled_mask&KNTWR_AI_ASYNC) || (next.enabled_mask&(KNTWR_AI_CTRL|KNTWR_AI_CENSUS)))) ||
        // Cavalry requires the original driver callsite and joined owner epoch. BRAIN2 can substitute
        // serial cloned drivers as well as speculative receivers; neither is an admitted cavalry path.
        ((next.enabled_mask & KNTWR_CAVALRY_ORBIT) &&
         (next.enabled_mask & (KNTWR_AI_ASYNC2 | KNTWR_BRAIN2))) ||
        // The deferred schedule is an AI_ASYNC2 mode: K in 1..MAX_K, budget B >= 1, no other bits.
        (next.ai_deferred && (!(next.enabled_mask&KNTWR_AI_ASYNC2) ||
                              (next.ai_deferred&~(KNTWR_AI_DEFERRED_K_MASK|KNTWR_AI_DEFERRED_BUDGET_MASK)) ||
                              !(next.ai_deferred&KNTWR_AI_DEFERRED_K_MASK) ||
                              (next.ai_deferred&KNTWR_AI_DEFERRED_K_MASK)>KNTWR_AI_DEFERRED_MAX_K ||
                              !(next.ai_deferred&KNTWR_AI_DEFERRED_BUDGET_MASK))) ||
        // The army unit shadow observes the cloned ARMY_UPDATE stage, reached only through a routed tick.
        ((next.enabled_mask&KNTWR_ARMY_UNIT_SHADOW) && !(next.enabled_mask&kRouted)) ||
        // --ai-ctrl-*: the batch hooks live in the AI_CONTROLLER clone chain behind the routed MANAGER tick, on the tick owner;
        // CENSUS is shadow-only, VERIFY needs a live feature. The offload / async2 controller gates bypass the clone chain.
        (next.ai_ctrl_flags&~KNTWR_AI_CTRL_FLAGS_VALID) || (next.ai_ctrl_flags&KNTWR_AI_CLAIM_BITS)==KNTWR_AI_CLAIM_BITS ||
        (next.ai_ctrl_flags&(KNTWR_AI_TARGET_CULL_SHADOW|KNTWR_AI_TARGET_CULL))==(KNTWR_AI_TARGET_CULL_SHADOW|KNTWR_AI_TARGET_CULL) ||
        ((next.ai_ctrl_flags&~KNTWR_AI_OPT_OUTS) && (!(next.enabled_mask&kManagerRouted) || (next.enabled_mask&KNTWR_AI_CTRL) ||
                                ((next.enabled_mask&KNTWR_AI_ASYNC2) && ((next.ai_ctrl_flags&KNTWR_AI_CTRL_MODE_MASK) || (next.ai_deferred && (next.ai_ctrl_flags&KNTWR_AI_CLAIM_BITS)))) ||
                                ((next.ai_ctrl_flags&KNTWR_AI_CTRL_CENSUS) && (next.ai_ctrl_flags&(KNTWR_AI_CTRL_HISTOGRAM|KNTWR_AI_CTRL_GEOMETRY))) ||
                                ((next.ai_ctrl_flags&KNTWR_AI_CTRL_VERIFY) && !(next.ai_ctrl_flags&(KNTWR_AI_CTRL_HISTOGRAM|KNTWR_AI_CTRL_GEOMETRY))))) ||
        (next.gameplay_flags&~KNTWR_GAMEPLAY_FLAGS_VALID) || // --drag-ladder / --wounded: stand alone (no manager route needed: their seams are installed at monitor start)
        (next.army_solver_flags&~KNTWR_ARMY_SOLVER_FLAGS_VALID) ||
        (next.scheduling_flags&~KNTWR_SCHEDULING_FLAGS_VALID) ||
        ((next.scheduling_flags&KNTWR_SOLDIER_WORK_TRACE) &&
         !(next.ai_ctrl_flags&(KNTWR_AI_TARGET_CULL|KNTWR_AI_TARGET_CULL_SHADOW))) ||
        ((next.scheduling_flags&(KNTWR_SOLDIER_TAIL_PROBE|KNTWR_SOLDIER_NODE_PHASES|KNTWR_NO_SOLDIER_NODE|
                                 KNTWR_NO_SOLDIER_SEARCH_WORKERS|KNTWR_NO_SOLDIER_SPAN_CACHE|KNTWR_NO_SOLDIER_LINKED_PREFIX)) && !(next.enabled_mask&KNTWR_SOLDIER_TAIL)) ||
        ((next.scheduling_flags&KNTWR_UNIT_UPDATE_PHASES) && (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id)) ||
        ((next.enabled_mask&KNTWR_SOLDIER_TAIL) &&
         ((next.enabled_mask&(KNTWR_BRAIN|KNTWR_BRAIN2|KNTWR_AI_ASYNC2|KNTWR_FORMATION)) || (next.brain_flags&~KNTWR_BRAIN_SOLDIER_MASK) ||
          (next.scheduling_flags&(KNTWR_BATTLE_DOD|KNTWR_BRAIN_STAGE_CENSUS)))) ||
        ((next.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) &&
         (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id || (next.enabled_mask&(KNTWR_BRAIN|KNTWR_BRAIN2)) ||
          next.brain_flags || (next.scheduling_flags&KNTWR_BATTLE_DOD))) ||
        ((next.scheduling_flags&(KNTWR_TIMER_STREAM|KNTWR_SAMPLE_STREAM)) && !(next.enabled_mask&KNTWR_PROFILE)) ||
        ((next.scheduling_flags&KNTWR_RECORD_ARENA_SHIFT_MASK) && !(next.scheduling_flags&KNTWR_RECORD_ARENA)) ||
        ((next.scheduling_flags&KNTWR_BATTLE_DOD) &&
            (!(next.enabled_mask&kManagerRouted) || (next.enabled_mask&KNTWR_FORMATION) || !next.main_thread_id)) ||
        ((next.scheduling_flags&KNTWR_ARMY_PARALLEL) && !(next.scheduling_flags&KNTWR_BATTLE_DOD)) ||
        ((next.army_solver_flags&KNTWR_ARMY_SOLVER_WORKERS) &&
            (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id || !next.workers)) ||
        ((next.army_solver_flags&(KNTWR_ARMY_QUEUE_PACK|KNTWR_ARMY_QUEUE_SLOTS)) && !(next.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO)) ||
        ((next.scheduling_flags&KNTWR_ARMY_SAMPLES) &&
            (!next.workers || !(next.enabled_mask&kSimulation) || !(next.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) ||
             (next.enabled_mask&KNTWR_ARMY_UNIT_SHADOW) || (next.va_watch_flags&KNTWR_ARMY_STORM_CENSUS) ||
             (next.scheduling_flags&KNTWR_BATTLE_DOD))) ||
        ((next.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) &&
            (!next.workers || (next.scheduling_flags&KNTWR_BATTLE_DOD) || (next.enabled_mask&KNTWR_FORMATION))) ||
        ((next.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS)==KNTWR_FORMATION_RANK_FLAGS) ||
        ((next.army_solver_flags&KNTWR_FORMATION_RANK_ADMISSION_CENSUS) &&
            !(next.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS)) ||
        ((next.army_solver_flags&KNTWR_FORMATION_RANK_FLAGS) &&
            (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id ||
             (next.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) ||
             (next.army_solver_flags&KNTWR_ARMY_SOLVER_WORKERS) ||
             (next.scheduling_flags&(KNTWR_BATTLE_DOD|KNTWR_ARMY_PARALLEL)) ||
             (next.enabled_mask&KNTWR_FORMATION))) ||
        // Large-mode native query entry detours precede module admission. The
        // opt-in ballistics cache requires unchanged native query source pins.
        ((next.gameplay_flags&KNTWR_LARGE_BATTLE) &&
            (!(next.enabled_mask&kManagerRouted) || (next.enabled_mask&(KNTWR_FORMATION|KNTWR_BALLISTICS)))) ||
        // --wounded[=PCT]: the percent bits carry 1..100 and exist exactly when the flag does.
        (((next.gameplay_flags&KNTWR_WOUNDED)!=0) != ((next.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)!=0)) ||
        ((next.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)>>KNTWR_WOUNDED_PCT_SHIFT > 100u) ||
        // --ai-prepass-*: the census hooks live behind the routed MANAGER tick and run on the thread executing site 34; the async2
        // schedule (private clones, no site-34 scope on the executing thread) is excluded. CENSUS combines only with PRESIZE.
        (next.ai_prepass_flags&~KNTWR_AI_PREPASS_FLAGS_VALID) ||
        (next.ai_prepass_flags && (!(next.enabled_mask&kManagerRouted) || (next.enabled_mask&KNTWR_AI_ASYNC2) ||
                                   ((next.ai_prepass_flags&KNTWR_AI_PREPASS_CENSUS) && (next.ai_prepass_flags&~(KNTWR_AI_PREPASS_CENSUS|KNTWR_AI_PRESIZE|KNTWR_AI_SPIRAL_BITS))) ||
                                   // --ai-spiral-cap-m: the first ring (radius 20) always runs, so a cap below it is refused.
                                   ((next.ai_prepass_flags>>KNTWR_AI_SPIRAL_CAP_SHIFT) && (next.ai_prepass_flags>>KNTWR_AI_SPIRAL_CAP_SHIFT)<KNTWR_AI_SPIRAL_CAP_MIN_M) ||
                                   ((next.ai_prepass_flags&KNTWR_AI_POLY_SHADOW) && (next.ai_prepass_flags&KNTWR_AI_POLY)) ||
                                   // --ai-record-test*: one mode, and the kernel/clones/walk-state scope are --ai-poly's, so a poly bit is required.
                                   ((next.ai_prepass_flags&KNTWR_AI_RECORD_TEST_SHADOW) && (next.ai_prepass_flags&KNTWR_AI_RECORD_TEST)) ||
                                   ((next.ai_prepass_flags&KNTWR_AI_RECORD_TEST_BITS) && !(next.ai_prepass_flags&(KNTWR_AI_POLY_SHADOW|KNTWR_AI_POLY))))) ||
        // --va-watch / --army-storm-*: the VA watch sampler plus the storm census bit and its sampler threshold (bits 8..15).
        (next.va_watch_flags&~KNTWR_VA_WATCH_FLAGS_VALID) ||
        // --mounted-officer-widen needs --mounted-officer (the gate it modifies).
        ((next.va_watch_flags&KNTWR_MOUNTED_OFFICER_WIDEN) && !(next.va_watch_flags&KNTWR_MOUNTED_OFFICER)) ||
        // --va-floor-mib (bits 22..26, 0=default 256 MiB, 2..16 = 64..512 MiB in 32 MiB units, 17 = 1024 MiB; 1 and 18..31 refused)
        // and --va-hole-mib (bits 27..31, 0=default 128 MiB, 1..16 = 32..512 MiB in 32 MiB units; 17..31 refused).
        (((next.va_watch_flags&KNTWR_VA_FLOOR_MASK)>>KNTWR_VA_FLOOR_SHIFT)==1u ||
         ((next.va_watch_flags&KNTWR_VA_FLOOR_MASK)>>KNTWR_VA_FLOOR_SHIFT)>17u ||
         ((next.va_watch_flags&KNTWR_VA_HOLE_MASK)>>KNTWR_VA_HOLE_SHIFT)>16u) ||
        // The storm census times the 0x581F30 calls on the tick owner behind a routed tick; it binds sites 101/103 like the shadow.
        ((next.va_watch_flags&KNTWR_ARMY_STORM_CENSUS) && (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id ||
                                                          (next.enabled_mask&KNTWR_ARMY_UNIT_SHADOW))) ||
        // Sites 6, 18 and 34 publish entry QPC independently of the census. Planner think must run on the gated thread.
        ((next.va_watch_flags&KNTWR_ARMY_STORM_SAMPLE_MASK) && (!(next.enabled_mask&KNTWR_PROFILE) ||
            (next.profile_site!=7 && next.profile_site!=19 && next.profile_site!=35) ||
            (next.profile_site==35 && (next.enabled_mask&KNTWR_AI_ASYNC)))) ||
        // --engage-census observes after the routed native tick on the tick owner.
        ((next.va_watch_flags&KNTWR_ENGAGE_CENSUS) && !(next.enabled_mask&kRouted)) ||
        // --formation-census observes after the routed native tick on the tick owner.
        ((next.va_watch_flags&KNTWR_FORMATION_CENSUS) && !(next.enabled_mask&kRouted)) ||
        // --tick-pcore / --tick-core-ab place the routed tick body (TickGate's routed path); one placement mode at a time.
        ((next.va_watch_flags&(KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB)) && (!(next.enabled_mask&kRouted) ||
                                                                       (next.va_watch_flags&(KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB))==(KNTWR_TICK_PCORE|KNTWR_TICK_CORE_AB))) ||
        // --army-solver-memo / --army-solver-shadow: like the census, a routed tick behind the MANAGER clone and main_thread_id; the two modes are exclusive.
        ((next.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW)) && (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id ||
            (next.va_watch_flags&(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW))==(KNTWR_ARMY_SOLVER_MEMO|KNTWR_ARMY_SOLVER_SHADOW))) ||
        ((next.enabled_mask&KNTWR_IMPOSTOR_STREAM_REUSE) && (next.scheduling_flags&KNTWR_RENDER_DIAGNOSTICS)) ||
        ((next.enabled_mask&(KNTWR_PROFILE|KNTWR_GRID_CENSUS|KNTWR_AI_CENSUS|KNTWR_CLOTH_STREAM_REUSE|KNTWR_IMPOSTOR_STREAM_REUSE)) && !next.main_thread_id) || next.profile_site>KNTWR_TIMED_SITES) return BadConfig;
    const LONG before=Load(&life);
    if (before!=Never && before!=Stopped) return BadConfig;
    if (_InterlockedCompareExchange(&life,Running,before)!=before) return BadConfig;
    // Life is published just before the monitor returns. Join its actual thread
    // before resetting shared state; an event signal alone has a restart race.
    if (monitorThread) {
        if (WaitForSingleObject(monitorThread,kStopTimeoutMs+1000)!=WAIT_OBJECT_0) {
            _InterlockedExchange(&life,before); return ThreadError;
        }
        CloseHandle(monitorThread); monitorThread=nullptr;
    }
    kntwr_battle::ResetReceipt();
    StateBegin(); PublishMemory(); StateEnd(); // no retained proof can leak into a new/failed session
    failure=failureDetail=0;
    if ((bitmapImage && next.image_base!=bitmapImage) || !MainImage(next.image_base)) {
        _InterlockedExchange(&life,before); return BadImage;
    }
    if(!BitmapRouteIntact()) { _InterlockedExchange(&life,before); return SlotConflict; }
    const bool large=(next.gameplay_flags&KNTWR_LARGE_BATTLE)!=0;
    if (large!=(weightedImageBase!=0) ||
        (large && (weightedImageBase!=imageBase || !WeightedSourcesMatch(true)))) {
        _InterlockedExchange(&life,before); return CapacityError;
    }
    framePhasesRequested=kntwr_frame_phases::Requested();
    if (framePhasesRequested && (!next.main_thread_id || (next.enabled_mask&KNTWR_IMPOSTOR_STREAM_REUSE))) {
        _InterlockedExchange(&life,before); return BadConfig;
    }
    if ((framePhasesRequested || (next.enabled_mask&(KNTWR_CLOTH_STREAM_REUSE|KNTWR_EFFECT_ERASE|KNTWR_IMPOSTOR_STREAM_REUSE)) || (next.gameplay_flags&KNTWR_LARGE_BATTLE) ||
         (next.scheduling_flags&(KNTWR_TICK_SPIN_ASSIST|KNTWR_BATTLE_DOD|KNTWR_RECORD_ARENA|KNTWR_RENDER_DIAGNOSTICS)) ||
         (next.brain_flags&KNTWR_BRAIN_HOT_MASK)) && !PinLargeRuntime()) {
        _InterlockedExchange(&life,before); return ThreadError;
    }
    config=next;
    if(BattleDod()) {
        config.scheduling_flags|=KNTWR_SNAPSHOT_WORKERS;
        config.brain_flags|=KNTWR_BRAIN_HOT_FINALIZER;
    }
    // Worker pool (shared by loco class-wrapper workers, collide contact workers, path, formation, ...): never more workers than
    // max(1, usable logical processors - 2), usable = process affinity at start. Published as kntwr_state.workers below.
    { DWORD_PTR affinity=0, systemAffinity=0;
      if (GetProcessAffinityMask(GetCurrentProcess(),&affinity,&systemAffinity))
          config.workers=kntwr_topology::ClampWorkers(config.workers,kntwr_topology::PopCount(static_cast<uint32_t>(affinity))); }
    const U preAllocMode=kntwr_state.alloc_census_words[KNTWR_ALLOC_CENSUS_MODE];
    U reqAllocMode=((config.va_watch_flags&KNTWR_ALLOC_CENSUS) ? kntwr_alloc_census::kModeCensus : 0u) |
                   ((config.va_watch_flags&KNTWR_ALLOC_FIX) ? kntwr_alloc_census::kModeFix : 0u);
    if (reqAllocMode==kntwr_alloc_census::kModeCensus &&
        (preAllocMode>=kntwr_alloc_census::kModeCensus && preAllocMode<=kntwr_alloc_census::kModeFixCensus))
        reqAllocMode=preAllocMode;
    allocCensusRequestedMode=reqAllocMode;
    kntwr_alloc_census::Reset();
    kntwr_alloc_census::Configure(imageBase,imageSize,delta,allocCensusRequestedMode);
    CpuTopologyInit(); // tick core census + KNTWR_TICK_PCORE / KNTWR_TICK_CORE_AB masks; no tick is routed before activation
    kntwr_grid_census_reset((config.enabled_mask&KNTWR_GRID_CENSUS)!=0); // sampler is stopped; disabled starts publish an all-zero row
    kntwr_engage_census::Reset((config.va_watch_flags&KNTWR_ENGAGE_CENSUS)!=0,delta,imageBase,imageSize);
    kntwr_formation_census::Reset((config.va_watch_flags&KNTWR_FORMATION_CENSUS)!=0,delta,imageBase,imageSize);
    kntwr_ai_census::Reset((config.enabled_mask&KNTWR_AI_CENSUS)!=0,imageBase,imageSize,delta,config.main_thread_id,&tickInProgress,&aiThreadId,&kntwr_grid_census_site);
    kntwr_ai_async2::Reset(false,delta,&tickOwner,&aiThreadId); // zero row until a generation activates
    kntwr_ai_ctrl::Reset(0,delta,0); kntwr_ai_ctrl_geometry::Reset(); // zero rows until a generation activates (Activate configures)
    kntwr_ai_ctrl_phases::Reset();
    { const kntwr_prepass::Targets none={}; kntwr_prepass::CensusReset(0,none,1); } // zero row until a generation activates
    memset(memoryWords,0,sizeof(memoryWords));
    memoryWords[KNTWR_MEM_VERSION]=4;
    _InterlockedExchange(&budgetDisabledMask,0); budgetRetired=false;
    _InterlockedExchange(&budgetReleasePending,0);
    const U floorCode=(config.va_watch_flags&KNTWR_VA_FLOOR_MASK)>>KNTWR_VA_FLOOR_SHIFT;
    const U holeCode=(config.va_watch_flags&KNTWR_VA_HOLE_MASK)>>KNTWR_VA_HOLE_SHIFT;
    vaTotalFloorBytes=floorCode ? ((floorCode==17u ? 32u : floorCode)*KNTWR_VA_FLOOR_UNIT_MIB*1024u*1024u) : KNTWR_MEMORY_MIN_AVAIL_VIRTUAL;
    vaHoleFloorBytes=holeCode ? (holeCode*KNTWR_VA_FLOOR_UNIT_MIB*1024u*1024u) : KNTWR_MEMORY_MIN_LARGEST_HOLE;
    memoryWords[KNTWR_MEM_FLOOR_BYTES]=vaTotalFloorBytes;
    memoryWords[KNTWR_MEM_HOLE_FLOOR_BYTES]=vaHoleFloorBytes;
    memoryNextSample=0; vaLastHoleWalk=0; vaCachedLargestHole=0; vaBreachStreak=0; vaLastWalkUs=0; activationCapacity={};
    memset(vaWords,0,sizeof(vaWords)); vaNextSample=0; vaStart=0;
    collideSampleReady=false; // retained solver words belong to the previous start until the next activation
    locoSampleReady=false; // retained loco words belong to the previous start until the next activation
    memset(poolSpinWords,0,sizeof(poolSpinWords));
    ResetPoolCensus();
    Brain2Reset(); kntwr_army_unit::Reset(); kntwr_army_storm::Reset(); kntwr_form_residual::Reset(); kntwr_army_solver::Reset();
    kntwr_army_regroup::Reset();
    CollideLodReset();
    avoidKeepHooks=false; collideSafetyReady=false;
    memset(const_cast<U*>(capacityWords),0,sizeof(capacityWords));
    capacityWords[KNTWR_CAP_GUARD_ACTIVE_BITS]=LargeBattle() ? 8u : 0u;
    memset(const_cast<U*>(collisionWords),0,sizeof(collisionWords));
    memset(avoidSlots,0,sizeof(avoidSlots));
    // A retained destructor can still be in a stateless native free across restart.
    // Its depth is a process lifetime count; never erase its matching decrement.
    _InterlockedExchange(&capacityQueryDepth,0); // only a fresh, previously quiesced Start reaches here
    kntwr_contact::ConfigureAvoidHooks(delta);
    kntwr_contact::SetAvoidCapacityFailure(&FailCollisionCapacity);
    kntwr_query_identity::SetCapacityFailure(&FailCollisionCapacity);
    kntwr_contact::ClearAvoidRegistry();
    kntwr_contact::ResetAvoidCounters();
    memset(const_cast<U*>(visualWords),0,sizeof(visualWords));
    memset(allocatorWords,0,sizeof(allocatorWords));
    _InterlockedExchange(&visualFaulted,0);
    if (!stopEvent) stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if (!budgetWakeEvent) budgetWakeEvent=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    if (!stopEvent || !budgetWakeEvent) {
        RecordError(ThreadError,GetLastError()); Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return ThreadError;
    }
    ResetEvent(stopEvent);
    ResetEvent(budgetWakeEvent);
    if (config.enabled_mask&KNTWR_AI_ASYNC) CrashInstall();
    StateBegin();
    PublishMemory();
    kntwr_state.requested_mask=config.enabled_mask; kntwr_state.active_mask=0; kntwr_state.error=0; kntwr_state.error_detail=0;
    kntwr_state.pid=GetCurrentProcessId(); kntwr_state.image_base=imageBase; kntwr_state.workers=config.workers;
    kntwr_state.phase=KNTWR_VERIFYING;
    for (U i=0;i<32;++i) kntwr_state.visual_words[i]=0;
    for (U i=0;i<KNTWR_ALLOCATOR_WORDS;++i) kntwr_state.allocator_words[i]=0;
    for(U i=0;i<KNTWR_COLLISION_WORDS;++i) kntwr_state.collision_words[i]=0;
    for(U i=0;i<KNTWR_CAPACITY_WORDS;++i) kntwr_state.capacity_words[i]=capacityWords[i];
    for (U i=0;i<KNTWR_COLLIDE_WORDS;++i) kntwr_state.collide_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) kntwr_state.collide_source_words[i]=0;
    for (U i=0;i<KNTWR_VA_WATCH_WORDS;++i) kntwr_state.va_watch_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN2_WORDS;++i) kntwr_state.brain2_words[i]=0;
    for (U i=0;i<32;++i) kntwr_state.brain2_reason_words[i]=0;
    for (U i=0;i<80;++i) kntwr_state.brain2_gate_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN2_CENSUS_WORDS;++i) kntwr_state.brain2_census_words[i]=0;
    for (U i=0;i<KNTWR_NODE_WORDS;++i) kntwr_state.node_words[i]=0;
    for (U i=0;i<KNTWR_NODE_EVENT_WORDS;++i) kntwr_state.node_event_words[i]=0;
    for (U i=0;i<KNTWR_FIRE_WORDS;++i) kntwr_state.fire_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN2_ROUTE_WORDS;++i) kntwr_state.brain2_route_words[i]=0;
    for (U i=0;i<KNTWR_FIRE_COMMIT_WORDS;++i) kntwr_state.fire_commit_words[i]=0;
    for (U i=0;i<KNTWR_MOVE_NODE_WORDS;++i) kntwr_state.move_node_words[i]=0;
    for (U i=0;i<KNTWR_MOVE_NODE_EVENT_WORDS;++i) kntwr_state.move_node_event_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN2_NODE_TARGET_WORDS;++i) kntwr_state.brain2_node_target_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN2_UNKNOWN_SITE_WORDS;++i) kntwr_state.brain2_unknown_site_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_WORKER_WORDS;++i) kntwr_state.brain_worker_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_WORKER_PHASE_WORDS;++i) kntwr_state.brain_worker_phase_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_UNIT_WORDS;++i) kntwr_state.brain_unit_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_CONTACT_WORDS;++i) kntwr_state.collide_contact_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PHASE_WORDS;++i) kntwr_state.collide_phase_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_EFFECT_WORDS;++i) kntwr_state.collide_effect_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PIPELINE_WORDS;++i) kntwr_state.collide_pipeline_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_TAIL_WORDS;++i) kntwr_state.collide_tail_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_ORDER_WORDS;++i) kntwr_state.collide_order_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_BATCH_WORDS;++i) kntwr_state.soldier_batch_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_COMPACT_WORDS;++i) kntwr_state.soldier_compact_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_MELEE_WORDS;++i) kntwr_state.soldier_melee_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_PATH_WORDS;++i) kntwr_state.soldier_path_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_BURST_WORDS;++i) kntwr_state.soldier_burst_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_WINDOW_WORDS;++i) kntwr_state.soldier_window_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_ORDERED_WORDS;++i) kntwr_state.soldier_ordered_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_RECOVERY_WORDS;++i) kntwr_state.soldier_recovery_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_GATE_WORDS;++i) kntwr_state.soldier_gate_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_DETAIL_WORDS;++i) kntwr_state.soldier_detail_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_ROW_WORDS;++i) kntwr_state.soldier_row_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_LINK_WORDS;++i) kntwr_state.soldier_link_words[i]=0;
    for (U i=0;i<KNTWR_TICK_REMAINDER_WORDS;++i) kntwr_state.tick_remainder_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_WORDS;++i) kntwr_state.avoidance_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_REFUSAL_WORDS;++i) kntwr_state.avoidance_refusal_words[i]=0;
    for (U i=0;i<KNTWR_AVOIDANCE_TRACKER_WORDS;++i) kntwr_state.avoidance_tracker_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_STALL_WORDS;++i) kntwr_state.collide_stall_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_WORST_WORDS;++i) kntwr_state.collide_worst_words[i]=0;
    for (U i=0;i<KNTWR_AI_SCORE_RUN_WORDS;++i) kntwr_state.ai_score_run_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PACKET_WORDS;++i) kntwr_state.collide_packet_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_FOLD_WORDS;++i) kntwr_state.collide_fold_words[i]=0;
    for (U i=0;i<KNTWR_AI_SCORE_TERMS_WORDS;++i) kntwr_state.ai_score_terms_words[i]=0;
    for (U i=0;i<KNTWR_GROUP_WORDS;++i) kntwr_state.group_words[i]=0;
    for (U i=0;i<KNTWR_COMBAT_STRATA_WORDS;++i) kntwr_state.combat_strata_words[i]=0;
    for (U i=0;i<KNTWR_CONTACT_BATCH_WORDS;++i) kntwr_state.contact_batch_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PROJECTION_WORDS;++i) kntwr_state.collide_projection_words[i]=0;
    for (U i=0;i<KNTWR_GRID_PROBATION_WORDS;++i) kntwr_state.grid_probation_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_UNIT_WORDS;++i) kntwr_state.army_unit_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_B0_WORDS;++i) kntwr_state.army_b0_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_STORM_WORDS;++i) kntwr_state.army_storm_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) {
        kntwr_state.army_solver_words[i]=0;
        rankSnapshot[i].store(0,std::memory_order_relaxed);
    }
    rankSnapshotSequence.store(0,std::memory_order_relaxed);
    for (U i=0;i<KNTWR_FORMATION_RESIDUAL_WORDS;++i) kntwr_state.army_residual_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_S0_WORDS;++i) kntwr_state.brain_s0_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_UNIT_POLICY_WORDS;++i) kntwr_state.brain_unit_policy_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_REUSE_WORDS;++i) kntwr_state.ai_ctrl_reuse_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_GEOMETRY_WORDS;++i) kntwr_state.ai_ctrl_geometry_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_SCORE_WORDS;++i) kntwr_state.ai_ctrl_score_words[i]=0;
    for (U i=0;i<KNTWR_RENDER_DIAGNOSTIC_WORDS;++i) kntwr_state.render_diagnostic_words[i]=0;
    for (U i=0;i<KNTWR_CLOTH_STREAM_WORDS;++i) kntwr_state.cloth_stream_words[i]=0;
    for (U i=0;i<KNTWR_EFFECT_ERASE_WORDS;++i) kntwr_state.effect_erase_words[i]=0;
    for (U i=0;i<KNTWR_IMPOSTOR_STREAM_WORDS;++i) kntwr_state.impostor_stream_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_STAGE_WORDS;++i) kntwr_state.brain_stage_words[i]=0;
    if(config.scheduling_flags&KNTWR_BRAIN_STAGE_CENSUS) kntwr_move_census::Reset();
    for (U i=0;i<KNTWR_AI_PREPASS_CENSUS_WORDS;++i) kntwr_state.ai_prepass_census_words[i]=0;
    for (U i=0;i<KNTWR_AI_PREPASS_WORDS;++i) kntwr_state.ai_prepass_words[i]=0;
    for (U i=0;i<KNTWR_AI_SPIRAL_WORDS;++i) kntwr_state.ai_spiral_words[i]=0;
    for (U i=0;i<KNTWR_ALLOC_CENSUS_WORDS;++i) kntwr_state.alloc_census_words[i]=0;
    for (U i=0;i<KNTWR_ARENA_WORDS;++i) kntwr_state.arena_words[i]=0;
    for (U i=0;i<KNTWR_OVERLAY_WORDS;++i) kntwr_state.overlay_words[i]=0;
    kntwr_spiral::ResetRow(); // the poll copies the module row: a session that never activates must not republish the previous one
    kntwr_record_test::Reset();
    kntwr_claim_once::ResetRow();
    kntwr_retarget_jitter::ResetRow();
    kntwr_target_cull::ResetRow();
    kntwr_mounted_officer::ResetRow();
    for (U i=0;i<KNTWR_MOUNTED_OFFICER_WORDS;++i) kntwr_state.mounted_officer_words[i]=0;
    kntwr_clip_picker_guard::ResetRow();
    for (U i=0;i<KNTWR_ANIM_GUARD_WORDS;++i) kntwr_state.anim_guard_words[i]=0;
    kntwr_drag_ladder_hook::ResetRow();
    for (U i=0;i<KNTWR_DRAG_LADDER_WORDS;++i) kntwr_state.drag_ladder_words[i]=0;
    kntwr_wounded_hook::ResetRow();
    for (U i=0;i<KNTWR_WOUNDED_WORDS;++i) kntwr_state.wounded_words[i]=0;
    kntwr_deferred_join::ResetRow();
    for (U i=0;i<KNTWR_DEFER_WORDS;++i) kntwr_state.defer_words[i]=0;
    kntwr_tick_spin::ResetRow();
    for (U i=0;i<KNTWR_TICK_SPIN_WORDS;++i) kntwr_state.tick_spin_words[i]=0;
    for (U i=0;i<KNTWR_POOL_CENSUS_WORDS;++i) kntwr_state.pool_census[i]=0;
    for (U i=0;i<KNTWR_POOL_BUSY_WORDS;++i) kntwr_state.pool_busy_words[i]=0;
    for (U i=0;i<KNTWR_POOL_TAIL_WORDS;++i) kntwr_state.pool_tail_words[i]=0;
    for (U i=0;i<KNTWR_POOL_STALL_WORDS;++i) kntwr_state.pool_stall_words[i]=0;
    for (U i=0;i<KNTWR_POOL_JOIN_WORDS;++i) kntwr_state.pool_join_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_WORST_WORDS;++i) kntwr_state.loco_worst_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_TAIL_WORDS;++i) kntwr_state.soldier_tail_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_HEAVY_WORDS;++i) kntwr_state.soldier_heavy_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_WATCHER_WORDS;++i) kntwr_state.soldier_watcher_words[i]=0;
    for (U i=0;i<KNTWR_UNIT_PHASE_WORDS;++i) kntwr_state.unit_update_phase_words[i]=0;
    for (U i=0;i<KNTWR_QUEUE_PHASE_WORDS;++i) kntwr_state.queue_phase_words[i]=0;
    for (U i=0;i<KNTWR_QUEUE_PACK_WORDS;++i) kntwr_state.queue_pack_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_QUEUE_WORDS;++i) kntwr_state.army_queue_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_SAMPLE_WORDS;++i) kntwr_state.army_sample_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_NODE_WORDS;++i) kntwr_state.soldier_node_words[i]=0;
    for (U i=0;i<KNTWR_BRAIN_HOT_WORDS;++i) kntwr_state.brain_hot_words[i]=0;
    if (config.brain_flags&KNTWR_BRAIN_HOT_MASK) {
        kntwr_state.brain_hot_words[kntwr_brain_hot::Version]=kntwr_brain_hot::kVersion;
        kntwr_state.brain_hot_words[kntwr_brain_hot::Requested]=config.brain_flags&KNTWR_BRAIN_HOT_MASK;
    }
    kntwr_engage_census::Snapshot(kntwr_state.engage_census_words); // zero row (Reset above) or the armed header
    for (U cls=0;cls<KNTWR_IDLE_NODE_CLASSES;++cls) {
        for (U i=0;i<KNTWR_NODE_WORDS;++i) kntwr_state.idle_node_words[cls][i]=0;
        for (U i=0;i<KNTWR_NODE_EVENT_WORDS;++i) kntwr_state.idle_node_event_words[cls][i]=0;
    }
    for (U cls=0;cls<KNTWR_ACTION_NODE_CLASSES;++cls) {
        for (U i=0;i<KNTWR_NODE_WORDS;++i) kntwr_state.action_node_words[cls][i]=0;
        for (U i=0;i<KNTWR_NODE_EVENT_WORDS;++i) kntwr_state.action_node_event_words[cls][i]=0;
    }
    for (U i=0;i<KNTWR_COLLIDE_LOD_WORDS;++i) kntwr_state.collide_lod_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_WORDS;++i) kntwr_state.loco_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GATE_WORDS;++i) kntwr_state.loco_gate_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_SERVICE_WORDS;++i) kntwr_state.loco_service_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_WORDS;++i) kntwr_state.loco_grid_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_PARALLEL_WORDS;++i) kntwr_state.loco_parallel_words[i]=0;
    for (U i=0;i<KNTWR_SWEEP_WORDS;++i) kntwr_state.sweep_words[i]=0;
    for (U i=0;i<KNTWR_RESOLVE_WORDS;++i) kntwr_state.resolve_words[i]=0;
    for (U i=0;i<KNTWR_ENV_WORDS;++i) kntwr_state.env_words[i]=0;
    for (U i=0;i<KNTWR_ENV_TARGET_WORDS;++i) kntwr_state.env_target_words[i]=0;
    for (U i=0;i<KNTWR_RESOLVE_FRAME_WORDS;++i) kntwr_state.resolve_frame_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) kntwr_state.loco_owned_load_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_REASON_WORDS;++i) kntwr_state.loco_grid_reason_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_STORE_WORDS;++i) kntwr_state.loco_store_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) kntwr_state.loco_grid_v2_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_RELINK_WORDS;++i) kntwr_state.loco_relink_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_SPATIAL_WORDS;++i) kntwr_state.loco_spatial_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_REPLAY_PHASE_WORDS;++i) kntwr_state.loco_replay_phase_words[i]=0;
    for (U i=0;i<16;++i) kntwr_state.ai_ctrl_words[i]=0;
    for (U i=0;i<KNTWR_AI_SLICE_BUDGET_WORDS;++i) kntwr_state.ai_slice_budget_words[i]=0;
    for (U i=0;i<8;++i) kntwr_state.ai_park_words[i]=0;
    kntwr_grid_census_snapshot(&kntwr_state.grid_census);
    kntwr_ai_census::Snapshot(kntwr_state.ai_census_words,0);
    kntwr_ai_async2::Snapshot(kntwr_state.ai_async2_words);
    kntwr_ai_async2::RouteSnapshot(kntwr_state.ai_async2_route_words);
    kntwr_ai_async2::DeferredSnapshot(kntwr_state.ai_deferred_words);
    StateEnd();
    PublishPoolCensus();
    DWORD tid=0;
    HANDLE thread=CreateThread(nullptr,0,Monitor,nullptr,CREATE_SUSPENDED,&tid);
    if (!thread) {
        RecordError(ThreadError,GetLastError());
        if(!kntwr_arena_release::StopObservers()) _InterlockedExchange(&quiesced,0);
        CrashRemove(); Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return ThreadError;
    }
    StateBegin(); kntwr_state.monitor_thread=tid; StateEnd();
    _InterlockedExchange(&quiesced,0);
    _InterlockedExchange(&bitmapMode,large ? kBitmapPermit : 0);
    if (ResumeThread(thread)==static_cast<DWORD>(-1)) {
        RecordError(ThreadError,GetLastError());
        CrashRemove();
        TerminateThread(thread,ThreadError); // suspended thread has never executed or acquired a lock
        CloseHandle(thread); _InterlockedExchange(&quiesced,1);
        if(!kntwr_arena_release::StopObservers()) _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return ThreadError;
    }
    monitorThread=thread;
    return 0;
}
static U StopImpl() {
    // Even a refused Stop disables new private issuance until restart. Existing
    // resident bitmaps stay valid; later constructors use native storage.
    _InterlockedAnd(&bitmapMode,kBitmapHooks);
    const LONG current=Load(&life);
    if (current==Never) return 0;
    if (kntwr_record_arena::HasLiveSystem()) return StorageError;
    if (current==Running && (!stopEvent || !SetEvent(stopEvent))) return ThreadError;
    if (monitorThread && WaitForSingleObject(monitorThread,kStopTimeoutMs+1000)!=WAIT_OBJECT_0) return StopTimeout;
    if(!BitmapRouteIntact()) return SlotConflict;
    return Load(&quiesced) ? 0 : (failure ? failure : ThreadError);
}
// Diagnostic export (lifecycle oracle): the callee currently behind timed site `site` (0 beyond the sites).
extern "C" U __stdcall kntwr_site_callee(U site) { return site<KNTWR_TIMED_SITES ? siteCallees[site] : 0; }
// Diagnostic export (lifecycle oracle): arms [base, base+bytes) of committed private PAGE_READWRITE memory through the
// --grid-probation handler (base=0 disarms). 1 on success; 0 when no probation generation runs or a game array is armed.
extern "C" U __stdcall kntwr_grid_probation_probe(void* base, U bytes) {
    return probationRunning && kntwr_grid_probation::Probe(base,bytes) ? 1u : 0u;
}
// Same short owner-only boundary used by TickGate. The mapped-image lifecycle
// oracle has no engine task scheduler and supplies that boundary explicitly.
extern "C" U __stdcall kntwr_activation_boundary(void* model) { return ActivationBoundary(model) ? 1u : 0u; }
// The mapped-image lifecycle oracle owns its fake model exclusively and has no engine scheduler.
// Exercise the production admission and tick-finally barrier without exposing an arbitrary callee.
extern "C" U __stdcall kntwr_ai_boundary(void* model, void* planner, U flag) {
    if (!BoundModel(Address(model)) || !(Load(&enabled)&KNTWR_AI_ASYNC)) return 0;
    if (_InterlockedCompareExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()),0)) return 0;
    U result=0;
    __try {
        if (BoundModel(Address(model)) && (Load(&enabled)&KNTWR_AI_ASYNC)) {
            epochMask=static_cast<U>(Load(&enabled));
            result=AiPlannerGate(Address(planner),flag);
        }
    } __finally {
        AiBarrier(); epochMask=0; _InterlockedExchange(&tickOwner,0);
    }
    return result;
}
// KNTWR_AI_ASYNC2 counterpart, one synthetic tick under tick ownership: the production tick-start seam, site-34 admission
// of `planner` (skipped when null), `mid(context)` on the tick thread while earlier batches may still run, optional
// second admission (options bit 0), the production TICK quadtree join (skipped with options bit 1, a tick without
// structural writers) and the tick-end publish.
extern "C" U __stdcall kntwr_ai_async2_boundary(void* model, void* planner, U flag, void (__stdcall* mid)(void*),
                                               void* context, U options) {
    if (!BoundModel(Address(model)) || !(Load(&enabled)&KNTWR_AI_ASYNC2)) return 0;
    if (_InterlockedCompareExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()),0)) return 0;
    U result=0;
    bool published=false;
    __try {
        if (BoundModel(Address(model)) && (Load(&enabled)&KNTWR_AI_ASYNC2)) {
            epochMask=static_cast<U>(Load(&enabled));
            Ai2TickStart();
            result=planner ? Ai2PlannerGate(Address(planner),flag) : 1u;
            if (mid) mid(context);
            if (planner && (options&1u)) Ai2PlannerGate(Address(planner),flag);
            if (!(options&2u)) Ai2TickJoin(kntwr_ai_async2::KSpatial);
            Ai2TickEnd(); published=true;
        }
    } __finally {
        if (!published) Ai2TickAbort();
        AiBarrier(); epochMask=0; _InterlockedExchange(&tickOwner,0);
    }
    return result;
}
// Lifecycle diagnostic: the entry of AI2 private clone `clone` exactly as the routed slots hand it out. Only the AI
// worker inside a think of an AI_ASYNC2 generation receives it (after the same lazy worker-side scratch construction);
// every other caller, any other clone id and every other generation get 0.
extern "C" U __stdcall kntwr_ai_async2_private_entry(U clone) {
    const bool family=(clone>=KNTWR_CLONE_AI2_STATE_UPDATE && clone<=KNTWR_CLONE_AI2_67A790) ||
                      (clone>=KNTWR_CLONE_AI2_6A95A0 && clone<=KNTWR_CLONE_AI2_80DCF0);
    if (!family || !(Load(&enabled)&KNTWR_AI_ASYNC2) || !Ai2WalkRouted(GetCurrentThreadId())) return 0;
    Ai2EnsureScratch();
    return clones.entries[clone];
}
extern "C" U __stdcall kntwr_variant_bootstrap(void* imageBase) {
    AcquireSRWLockExclusive(&apiLock);
    __try { return BootstrapLargeRender(Address(imageBase)); }
    __finally { ReleaseSRWLockExclusive(&apiLock); }
}
extern "C" U __stdcall kntwr_start(void* raw) {
    AcquireSRWLockExclusive(&apiLock);
    __try { return StartImpl(raw); }
    __finally { ReleaseSRWLockExclusive(&apiLock); }
}
extern "C" U __stdcall kntwr_stop(void*) {
    AcquireSRWLockExclusive(&apiLock);
    __try { return StopImpl(); }
    __finally { ReleaseSRWLockExclusive(&apiLock); }
}
BOOL WINAPI DllMain(HINSTANCE module,DWORD reason,LPVOID) {
    if (reason==DLL_PROCESS_ATTACH) selfModule=module;
    else if (reason==DLL_THREAD_DETACH) kntwr_alloc_census::OnThreadDetach();
    // Static CRT thread notifications stay enabled. Never do teardown under the loader lock.
    return TRUE;
}
