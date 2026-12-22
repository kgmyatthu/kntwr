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
#include "kntwr_attribution.h"
#include "kntwr_capacity_probe.h"
#include "kntwr_tick_remainder.h"
#include "kntwr_root_join.h"
#include "kntwr_tick_digest.h"
namespace remainderTiming=kntwr_tick_remainder;
#include "clones/kntwr_clones.h"
#include "profile/kntwr_profile.h"
#include "profile/timer_stream.h"
#include "ai/kntwr_ai_ctrl_batch.h"
#include "ai/kntwr_ai_ctrl_geometry.h"
#include "ai/kntwr_planner_tail.h"
#include "kntwr_guard.h"
#include "kntwr_entry_patch.h"
#include "native_workload.h"
#include "collision/native_query_identity.h"
#include "collision/native_exclusion_identity.h"
#include "worker/native_worker_dispatch.h"
#include "worker/kntwr_pool_observer.h"
#include "ballistics/native_ballistics_abi.h"
#include "ballistics/native_ballistics_query_cache.h"
#include "brain2/native_soldier_tail.h"
#include "army/native_army_private.h"
#include "army/native_unit_neighbors.h"
#include "army/native_army_bounds.h"
#include "army/native_army_regroup.h"
#include "army/native_unit_update_phases.h"
#include "army/native_army_queue_slots.h"
#include "army/native_army_solver.h"
#include <atomic>
#include "army/native_cavalry_runtime.h"
#include "army/kntwr_cavalry_intent_hook.h"
#include "formation/native_formation_solver.h"
#include "collision/native_collision_solver.h"
#include "collision/native_contact.h"
#include "loco/native_loco.h"
#include "formation/native_formation_runtime.h"
#include "path/native_path_runtime.h"
#include "ai/kntwr_walk_memo.h"
#include "ai/kntwr_planner_search.h"
#include "ai/kntwr_record_test.h"
#include "ai/kntwr_claim_once.h"
#include "brain/kntwr_retarget_jitter.h"
#include "brain/kntwr_target_cull.h"
#include "army/kntwr_army_loss.h"
#include "army/kntwr_mounted_officer.h"
#include "animation/kntwr_clip_picker_guard.h"
#include "ai/kntwr_terrain_merge_guard.h"
#include "formation/kntwr_drag_ladder_hook.h"
#include "animation/kntwr_wounded_hook.h"
#include "core/kntwr_alloc_census.h"
#include "core/kntwr_topology.h"
#include "render/kntwr_arena_release.h"
#include "render/native_variant_identity.h"
#include "render/native_weighted_render_list.h"
#include "render/native_render_diagnostics.h"
#include "render/native_frame_phases.h"
#include "render/native_memory_trace.h"
#include "render/native_impostor_draw.h"
#include "render/native_cloth_stream.h"
#include "render/native_effect_erase.h"
#include "render/native_actor_frame.h"
#include "render/native_far_cull.h"
using U = uint32_t;
using Init = U (__stdcall *)(void*);
using Manager = U (__fastcall *)(void*);
using Scheduler = void (__fastcall *)(void*);
using Tick = U (__fastcall *)(void*, void*, U, U); // original 57DF40: ECX=model, ret 8

extern "C" {
__declspec(dllexport) volatile kntwr_status kntwr_state = {0, KNTWR_ABI, sizeof(kntwr_status)};
__declspec(dllexport) kntwr_capacity::Probe kntwr_capacity_probe = {
    0x3150434Bu, 1, sizeof(kntwr_capacity::Probe), sizeof(kntwr_capacity::Row), kntwr_capacity::Count
};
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
constexpr U kPreferred = 0x400000, kSimulation = KNTWR_PATH | KNTWR_FORMATION | KNTWR_BALLISTICS | KNTWR_AI_ASYNC | KNTWR_COLLIDE | KNTWR_LOCO | KNTWR_CAVALRY_ORBIT | KNTWR_SOLDIER_TAIL;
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
std::atomic<ULONGLONG> requestedStopDeadline{};
ULONGLONG renderDrainDeadline; // monitor only: busy render gates share the stop budget with subsequent teardown
ULONGLONG DrainDeadline() {
    return renderDrainDeadline ? renderDrainDeadline : GetTickCount64()+kStopTimeoutMs;
}
U DrainTimeoutMs() {
    if (!renderDrainDeadline) return kStopTimeoutMs;
    const ULONGLONG now=GetTickCount64();
    return now<renderDrainDeadline ? static_cast<U>(renderDrainDeadline-now) : 0;
}
volatile LONG life = Never, enabled = 0, tickOwner = 0, quiesced = 1;
U epochMask, tickGeneration, imageBase, imageSize, delta, slotCount, generation;
// Admission and physical patch ownership are separate: a refused final restore
// may leave only the process-resident native-forward continuation reachable.
U failure, failureDetail;
// TEMP lossless builder provenance; the public error remains Runtime CloneError
// with the builder's unmodified detail, not a foreign-enum reinterpretation.
volatile U g_last_clone_builder_failure[2]={0,0};
kntwr_config config;
bool framePhasesRequested;
kntwr_clone_set clones;
World world;
bool arenaKeepHooks; // set around the Deactivate() of a live-but-dormant world: kntwr_arena_release keeps its slots and frees nothing
bool avoidKeepHooks; // a live unsafe count/identity domain refuses detach with its tick, audit arena and lifecycle hooks resident
Module formation, query, path;
volatile U* pathStorage;
volatile U* formationDiag;
constexpr U kBrainSlotCount = KNTWR_BRAIN_SLOTS;
// Unit order, batch, formation, task, planner, solver routes, observers,
// claim, combat node, cavalry and visual slots, plus the brain families.
constexpr U kMaxSlots = 1 + 1 + 6 + 1 + 1 + 3 + 2 + 1 + 1 + 4 + 1 + kBrainSlotCount;
Slot slots[kMaxSlots];
Slot avoidSlots[5]; // model construction/destruction must stay guarded before the first active tick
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
__declspec(align(64)) ntw_pool pool;
bool poolReady, poolOwned; // ownership also covers an init-unwind whose join needs retrying
struct PoolBodyName { U body; char label[8]; };
PoolBodyName poolBodyNames[64];
U poolBodyNameCount;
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
U vaBreachStreak, vaRecoveryStreak, vaLastWalkUs;
ULONGLONG vaRetryAfter;
volatile LONG budgetDisabledMask, budgetReleasePending; // pending: 1 drain requested, 2 monitor owns retirement
bool budgetRetired;
struct BudgetRecovery {
    U generation, tick, grid, obstacles, tree, error;
    kntwr_workload::Capacity capacity;
    bool prepared, committed;
} recovery;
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
__declspec(noreturn) void BattleFail(U detail) {
    RaiseFailFastException(nullptr,nullptr,0);
    TerminateProcess(GetCurrentProcess(),detail);
    __assume(0);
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
bool RecoveryHeadroom(ULONGLONG available,ULONGLONG hole,ULONGLONG reservation) {
    // Charge the whole request against the largest hole too: even if all blocks
    // land there, the game's contiguous reserve must survive reacquisition.
    const ULONGLONG required=reservation+(32ull<<20);
    return available>=required+(std::max)(vaTotalFloorBytes,KNTWR_MEMORY_MIN_AVAIL_VIRTUAL) &&
        hole>=required+(std::max)(vaHoleFloorBytes,KNTWR_MEMORY_MIN_LARGEST_HOLE);
}
bool SampleVirtualMemory(bool force,ULONGLONG* available=nullptr,ULONGLONG* largestHoleOut=nullptr) {
    const ULONGLONG now=GetTickCount64();
    if(!force && now<memoryNextSample) return true;
    MEMORYSTATUSEX memory={}; memory.dwLength=sizeof(memory);
    if(!GlobalMemoryStatusEx(&memory)) {
        memoryWords[KNTWR_MEM_ERROR]=GetLastError();
        if(!force) { vaBreachStreak=vaRecoveryStreak=0; memoryNextSample=now+1000; }
        return false;
    }
    if(!memoryWords[KNTWR_MEM_SAMPLES] || memory.ullAvailVirtual<Memory64(KNTWR_MEM_MIN_AVAIL_LO))
        Memory64(KNTWR_MEM_MIN_AVAIL_LO,memory.ullAvailVirtual);
    // Shared VirtualQuery walk: when --va-watch just walked in this monitor cycle (now == vaLastHoleWalk), reuse its result;
    // otherwise walk here (1 Hz, ~0.54 ms measured; if >1 ms on a slow host, walks every 5 s when avail > 2x total_floor
    // and every 1 s at or below).
    ULONGLONG largestHole=vaCachedLargestHole;
    const ULONGLONG walkIntervalMs=(!budgetRetired && vaLastWalkUs>1000u && memory.ullAvailVirtual>2ull*vaTotalFloorBytes) ? 5000ull : 1000ull;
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
                // Stage entry observes this latch before touching either module. A stage
                // already in progress finishes; its tick owner protects the retained arenas.
                vaBreachStreak=vaRecoveryStreak=0;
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
    } else if(!force && owned && budgetRetired) {
        if(now<vaRetryAfter || !RecoveryHeadroom(memory.ullAvailVirtual,largestHole,
                                                memoryWords[KNTWR_MEM_RELEASED_LOCO_BYTES]))
            vaRecoveryStreak=0;
        else ++vaRecoveryStreak;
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
}
void VaWatchSample() {
    if(!(config.va_watch_flags&KNTWR_VA_WATCH)) return;
    const ULONGLONG now=GetTickCount64();
    if(now<vaNextSample) return;
    vaNextSample=now+1000;
    if(!vaStart) vaStart=now;
    MEMORYSTATUSEX memory={}; memory.dwLength=sizeof(memory);
    if(!GlobalMemoryStatusEx(&memory)) return;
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
constexpr U kManagerRouted = KNTWR_PROFILE | KNTWR_AI_ASYNC | KNTWR_COLLIDE | KNTWR_LOCO | KNTWR_CAVALRY_ORBIT | KNTWR_SOLDIER_TAIL;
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
    ++simWords[0];
    simWords[13]=tid;
    if (routed) ++simWords[15];
    if (!kntwr_attribution::enabled) return;
    static LONGLONG freq;
    if (!freq) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); freq=f.QuadPart; }
    const U dur=static_cast<U>((end-start)*1000000/freq);
    simWords[1]+=dur; if (dur>simWords[2]) simWords[2]=dur;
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
}
// Tick cadence observed by the monitor (poll granularity): intervals between changes of the model tick word.
struct TickCadence { U words[16]; ULONGLONG lastChange; U lastTick; bool armed; };
TickCadence cadence;
volatile U tickInProgress;
volatile LONG gateDepth;
// One admission envelope for the native tick entry and the resident TASK clone.
// The native scheduler owns its mode and pending-task join; these words own only
// our route. They never change root+2829C, root+282A0, or option 0x4B.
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
volatile U brainScopeTid; // Target culling: the tick thread's id while it executes site 6 (the soldier-brain stage), else 0
U siteCallees[KNTWR_TIMED_SITES];
// Per-tick trace flags record the owner's group-0 CPU class and transitions.
unsigned char cpuECore[64]; // 1: processor number is in a lower efficiency class than the highest one present
bool cpuTopology;
struct CoreCensus { LONGLONG last, all, e, s6All, s6E; U lastE, changes, owner; bool inSite6, active; } coreCensus;
void CpuTopologyInit() {
    cpuTopology=false;
    if (!kntwr_attribution::enabled) return;
    memset(cpuECore,0,sizeof(cpuECore));
    alignas(8) static unsigned char buffer[16384];
    ULONG length=0;
    if (!GetSystemCpuSetInformation(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buffer),sizeof(buffer),&length,GetCurrentProcess(),0) ||
        length>sizeof(buffer)) return;
    BYTE minClass=0xff, maxClass=0;
    bool sawGroup0=false, sawOtherGroup=false;
    for (int pass=0; pass<2; ++pass) {
        for (ULONG offset=0; offset+sizeof(DWORD)*2<=length;) {
            const auto* info=reinterpret_cast<const SYSTEM_CPU_SET_INFORMATION*>(buffer+offset);
            if (!info->Size || offset+info->Size>length) return;
            if (info->Type==CpuSetInformation) {
                const BYTE index=info->CpuSet.LogicalProcessorIndex;
                if (info->CpuSet.Group!=0) sawOtherGroup=true;
                else if (index<kntwr_topology::kCensusSlots) {
                    sawGroup0=true;
                    const BYTE cls=info->CpuSet.EfficiencyClass;
                    if (!pass) { if (cls<minClass) minClass=cls; if (cls>maxClass) maxClass=cls; }
                    else {
                        cpuECore[index]=cls==maxClass ? 0 : 1;
                    }
                }
            }
            offset+=info->Size;
        }
        if (!pass && minClass>maxClass) return; // no group-0 processor reported
    }
    if (!kntwr_topology::CensusUsable(sawGroup0,sawOtherGroup)) { memset(cpuECore,0,sizeof(cpuECore)); return; }
    cpuTopology=true;
}
// One census sample: the gap since the previous sample counts for their class (half each when they differ). Inert outside a
// census tick (CoreBegin .. CoreFlags) and on any other thread: the AI worker also reaches timed sites (e.g. site 40 under the
// polygon evaluation) while the owner waits, and its processor must not enter the owner's census.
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
// Ends the census tick. Layout: kntwr_trace_entry::flags.
U CoreFlags(U entryE) {
    CoreCensus& c=coreCensus;
    c.active=false;
    return 8u | (entryE<<4) | (c.lastE<<5) |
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
    const bool workerRoute=(config.ai_prepass_flags&KNTWR_AI_POLY)!=0;
    return walkScopeThread && (walkScopeThread==tid || (workerRoute && tid==aiThreadId && Load(&aiBusy)));
}
bool PsScopeThread(U tid) {
    const bool workerRoute=(config.ai_prepass_flags&KNTWR_AI_POLY) || (config.ai_ctrl_flags&KNTWR_AI_CLAIM_ONCE);
    return walkScopeThread && (walkScopeThread==tid || (workerRoute && tid==aiThreadId && Load(&aiBusy)));
}
void BeginWalkScope() {
    if (walkScopeDepth++) return;
    walksInScope=0;
    walkScopeThread=GetCurrentThreadId();
    kntwr_walk_memo::begin();
}
void EndWalkScope() {
    if (--walkScopeDepth) return;
    kntwr_walk_memo::end();
    walkScopeThread=0;
    if (!kntwr_attribution::enabled) return;
    ++plannerWalkWords[0];
    if (walksInScope>plannerWalkWords[10]) plannerWalkWords[10]=walksInScope;
}
// This process-wide slot is a bridge only: unrelated threads/scopes stay native.
extern "C" U __stdcall WalkStateRoute() {
    const U tid=GetCurrentThreadId();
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
extern HANDLE aiThread;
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
enum TimerInstalledGateProbe : U {
    TimerInstalledGateCollisionNormal=1u,
    TimerInstalledGateCollisionFallback=2u,
    TimerInstalledGateLocoNormal=3u,
    TimerInstalledGateLocoFallback=4u,
    TimerInstalledGateCollisionMixed=7u,
    TimerInstalledGateBaseMask=0xffu,
    TimerInstalledGateSuppressObservation=0x100u,
    TimerInstalledGateWrongObservation=0x200u,
    TimerInstalledGateBranchCollisionNormal=1u<<0,
    TimerInstalledGateBranchCollisionFallback=1u<<1,
    TimerInstalledGateBranchLocoNormal=1u<<2,
    TimerInstalledGateBranchLocoFallback=1u<<3,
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
    ObserveInstalledGateTimerRoute(5,1u|(collideFallback ? KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED : 0u),
        TimerInstalledGateBranchCollisionFallback);
    if(TimerInstalledGateProbeActive()) return 1;
    const U target=V(0x57dc30);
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
static_assert(kntwr_army_solver::kWords==KNTWR_ARMY_SOLVER_WORDS, "army solver status word contract");
bool SolverEpoch() { return (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO)!=0 && kntwr_army_solver::Started() && Epoch(kRouted); }
bool ArmyBoundsRoute() {
    return (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) && (config.enabled_mask&kSimulation);
}
bool ArmyBoundsEpoch() { return ArmyBoundsRoute() && SolverEpoch() && (epochMask&kSimulation); }
U armyUnitEntry; // resident ARMY_UNIT or its private queue/sampling copy; only reached inside an owner epoch
void SampleArmy() {
    if(!kntwr_army_samples::pending || !ArmyBoundsEpoch()) return;
    const auto prepare=kntwr_army_samples::batch ? &kntwr_army_queue_slots::BeginBatch : &kntwr_army_samples::Begin;
    const auto start=kntwr_attribution::enabled ? kntwr_army_samples::Clock() : 0;
    prepare(kntwr_army_samples::pending,&ntw_pool_dispatch,Address(&pool));
    if(kntwr_army_samples::settled) kntwr_army_solver::PrepareSettled(&ntw_pool_dispatch,Address(&pool));
    if(kntwr_attribution::enabled) kntwr_army_samples::cost.prepare+=kntwr_army_samples::Clock()-start;
}
U __fastcall PhaseUnitGate(void* unit) {
    if (!ArmyBoundsEpoch())
        return reinterpret_cast<Manager>(V(0x581f30))(unit);
    SampleArmy();
    using namespace kntwr_unit_phases;
    const auto before=solves.q;
    dominant={};
    kntwr_army_samples::BeginUnit();
    if (kntwr_army_samples::batch) kntwr_army_samples::Add(kntwr_army_samples::FindUnit(Address(unit)) ?
        kntwr_army_samples::BatchUnit : kntwr_army_samples::BatchUnitFallback);
    const auto begin=kntwr_attribution::enabled ? kntwr_unit_phases::Clock() : 0;
    if (tick_digest::Detailed()) tick_digest::UnitGate(Address(unit),false);
    const U result=reinterpret_cast<Manager>(armyUnitEntry)(unit);
    if (tick_digest::Detailed()) tick_digest::UnitGate(Address(unit),true);
    if(kntwr_attribution::enabled)
        kntwr_army_samples::UnitDuration(kntwr_unit_phases::Clock()-begin,dominant.va,dominant.men,solves.q-before);
    else kntwr_army_samples::insideUnit=false;
    return result;
}
U __fastcall ArmyStageGate(void* container) {
    // Existing pinned site-18 entry 0x580390: 83 EC 08 53 55 56 57 8B F9; native 0x5804C0 later calls 0x581F30.
    const auto start=kntwr_attribution::enabled && kntwr_army_samples::storage ? kntwr_army_samples::Clock() : 0;
    const kntwr_army_solver::StageLists lists(Epoch(kRouted));
    const bool slots=(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) && SolverEpoch();
    const bool samples=kntwr_army_samples::storage && ArmyBoundsEpoch();
    if(slots && !(samples && kntwr_army_samples::batch))
        kntwr_army_queue_slots::Begin(Address(container),&ntw_pool_dispatch,Address(&pool));
    if(samples) kntwr_army_samples::pending=Address(container); // after 580390's preparation passes, at the first unit gate
    const auto native=reinterpret_cast<Manager>(clones.entries[KNTWR_CLONE_ARMY_UPDATE]);
    const U result=native(container);
    if (kntwr_capacity::active) {
        namespace sm=kntwr_army_samples;
        namespace qs=kntwr_army_queue_slots;
        if (samples && !sm::pending)
            kntwr_capacity::Record(kntwr_capacity::Samples,sm::storage,sizeof(sm::Storage),
                sm::maxJobs, sizeof(sm::Unit), sizeof(sm::Formation), sm::unitCount, sm::formCount,
                sm::unitCount*sizeof(sm::Unit)+sm::formCount*sizeof(sm::Formation));
        if (slots && !(samples && sm::settled))
            kntwr_capacity::Record(kntwr_capacity::Queue,qs::jobs,qs::bytes,
                qs::maxJobs,sizeof(qs::Job),qs::count,0,0,qs::count,qs::count*sizeof(qs::Job));
    }
    if(samples && kntwr_army_samples::settled) kntwr_army_solver::EndSettled();
    if(samples) kntwr_army_samples::End();
    if(slots) kntwr_army_queue_slots::End();
    if(samples && kntwr_attribution::enabled) kntwr_army_samples::cost.stage+=kntwr_army_samples::Clock()-start;
    return result;
}
U __fastcall ArmyPrepGate(void* unit) {
    const U entry=ArmyBoundsEpoch() ? clones.entries[KNTWR_CLONE_ARMY_PREP_BOUNDS] : V(0x57f070);
    const auto native=kntwr_army_samples::storage ? kntwr_unit_phases::Preparation(entry) :
        reinterpret_cast<Manager>(entry);
    return native(unit);
}
U __fastcall SolverRoute2Gate(void* command) {
    const bool solver=SolverEpoch();
    const bool slots=solver && (config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS);
    const auto native=
        slots ? reinterpret_cast<Manager>(kntwr_unit_phases::code+kntwr_unit_phases::r2Offset) :
        reinterpret_cast<Manager>(solver ? clones.entries[KNTWR_CLONE_SOLVER_581AE0] : V(0x581ae0));
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR2);
    U result=0;
    const U prior=slots ? kntwr_army_queue_slots::command : 0;
    if(slots) kntwr_army_queue_slots::command=Address(command);
    __try {
        result=native(command);
    } __finally {
        if(slots) kntwr_army_queue_slots::command=prior;
    }
    return result;
}
U __fastcall RelayoutGate(void* command) {
    const bool solver=SolverEpoch();
    if (solver) kntwr_army_queue_slots::Invalidate(kntwr_army_samples::D(Address(command)+4));
    const U entry=solver ? Address(kntwr_unit_phases::code+kntwr_unit_phases::relayoutOffset) : V(0x581200);
    return reinterpret_cast<Manager>(entry)(command);
}
U __fastcall SolverRoute1Gate(void* state, void* edx, U arg) {
    const bool solver=SolverEpoch();
    const U entry=solver && kntwr_army_samples::settled ?
        Address(kntwr_unit_phases::code+kntwr_unit_phases::enterOffset) :
        solver ? clones.entries[KNTWR_CLONE_SOLVER_617510] : V(0x617510);
    const auto native=reinterpret_cast<U(__fastcall*)(void*,void*,U)>(entry);
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR1);
    return native(state,edx,arg);
}
// Second R1 state-enter (slot 0x1332110, 0x611CF0: ECX unused, one stack argument, ret 4): 611CF0 is `ecx = arg ? arg-0x1C : 0; call 65D7D0;
// ret 4` ([proven by disasm], pinned by the generator), so the gate performs that arithmetic and enters the SOLVER_65D7D0 clone (thiscall, plain ret).
static U __fastcall Route1bSolverNative(void* state, void* edx, U arg) {
    (void)state; (void)edx;
    return reinterpret_cast<Manager>(clones.entries[KNTWR_CLONE_SOLVER_65D7D0])(reinterpret_cast<void*>(arg ? arg-0x1c : 0));
}
U __fastcall SolverRoute1bGate(void* state, void* edx, U arg) {
    const bool solver=SolverEpoch();
    if (solver) kntwr_army_solver::NoteRoute(kntwr_army_solver::RouteR1b);
    const auto native=solver ? &Route1bSolverNative : reinterpret_cast<U(__fastcall*)(void*,void*,U)>(V(0x611cf0));
    return native(state,edx,arg);
}
extern "C" __declspec(noinline) void __stdcall EnterSite(U site, U* returnSlot, U ecx) {
    if(site>=KNTWR_TIMED_SITES) return;
    if (tick_digest::index && (site==5 || site==6 || site==13 || site==18 || site==24) &&
        remainderTiming::current && tickInProgress==GetCurrentThreadId() && Load(&worldDestruction)==WorldIntact &&
        tick_digest::Sites(remainderTiming::current->tick))
        tick_digest::Observe(world.model,remainderTiming::current->tick,site);
    // Brain sites live in clones/slots that also run on ticks and threads this runtime does not own: untimed pass-through there.
    if (site>=kBrainFirst && site<kBrainFirst+KNTWR_BRAIN_SITES && !Epoch(KNTWR_BRAIN)) return;
    if (site==40 && kntwr_attribution::enabled) { ++plannerWalkWords[1]; ++walksInScope; }
    const bool metrics=TimerMetricsActive();
    if (siteDepth==64) {
        if(timerTree.active) timerTree.nodes[timerTree.current].flags|=KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW;
        if (metrics && !TimerSaturatingIncrement(siteBypass[site]))
            siteQuality[site]|=KNTWR_TIMER_QUALITY_OVERFLOW;
        return; // Plain tail jump, no matching exit.
    }
    if (site==34) BeginWalkScope();
    U recursive=0;
    if(metrics) for (U i=0;i<siteDepth;++i) if (siteStack[i].site==site) { recursive=1; break; }
    SiteFrame& frame=siteStack[siteDepth++];
    frame.site=site;
    if(metrics) EnterTimerCallNode(site,frame.treeNode,frame.treeParent);
    frame.recursive=recursive;
    frame.returnAddress=*returnSlot;
    if(site==41 && kntwr_attribution::enabled) frame.outputList=returnSlot[1];
    siteThis[site]=ecx;
    frame.family=brainFamily;
    if (site<kBrainFirst+kBrainEntries && site>=kBrainFirst) brainFamily=site-kBrainFirst;
    if (BrainCoreSite(site)) BrainStateEnter(frame,ecx);
    if (site+1==siteGateIndex && !siteGateDepth++) {
        siteInProgress=GetCurrentThreadId();
    }
    // In-place pop/push of the return slot; stack arguments never move.
    *returnSlot=FnAddress(&SiteExit);
    if(kntwr_attribution::enabled || metrics) {
        if(!QueryPerformanceCounter(&frame.start)) frame.start.QuadPart=-1;
        if(site<=24 && remainderTiming::current) kntwr_tick_clocks::Site(remainderTiming::current->clock,site,true);
        CoreSample(frame.start.QuadPart);
        if(site==6) coreCensus.inSite6=true;
    }
    if (site==6) brainScopeTid=GetCurrentThreadId();
}
extern "C" __declspec(noinline) U __stdcall LeaveSite(U) { // EAX of the exiting callee (SiteExit passes its saved EAX)
    const bool metrics=TimerMetricsActive();
    const SiteFrame& frame=siteStack[--siteDepth];
    U us=0;
    if(kntwr_attribution::enabled || metrics) {
        LARGE_INTEGER end;
        if(!QueryPerformanceCounter(&end)) end.QuadPart=-1;
        if(frame.site<=24 && remainderTiming::current) kntwr_tick_clocks::Site(remainderTiming::current->clock,frame.site,false);
        if(metrics) LeaveTimerCallNode(frame.treeNode,frame.treeParent,frame.start.QuadPart,end.QuadPart);
        CoreSample(end.QuadPart);
        if(frame.site==6) coreCensus.inSite6=false;
        U timerQuality=0;
        const uint64_t timerUs=TimerMicro(frame.start.QuadPart,end.QuadPart,timerQuality);
        us=TimerNarrow(timerUs);
        if(!TimerSaturatingAdd(siteUs[frame.site],timerUs) && metrics) timerQuality|=KNTWR_TIMER_QUALITY_OVERFLOW;
        siteLastUs[frame.site]=us;
        if(!TimerSaturatingIncrement(siteCalls[frame.site]) && metrics) timerQuality|=KNTWR_TIMER_QUALITY_OVERFLOW;
        if(metrics) {
            if(frame.recursive && !TimerSaturatingIncrement(siteRecursive[frame.site])) timerQuality|=KNTWR_TIMER_QUALITY_OVERFLOW;
            siteQuality[frame.site]|=timerQuality;
        }
    }
    if (frame.site==6) brainScopeTid=0;
    if (BrainCoreSite(frame.site)) BrainStateLeave(frame);
    if (frame.site>=kBrainFirst && frame.site<kBrainFirst+KNTWR_BRAIN_SITES) {
        const U family=BrainOwner(frame.site);
        if (family<kBrainEntries) {
            volatile U* w=brainWords+KNTWR_BRAIN_HEADER_WORDS+2*(family*KNTWR_BRAIN_SITES+(frame.site-kBrainFirst));
            w[0]+=us; ++w[1];
        }
        if (frame.site<kBrainFirst+kBrainEntries) brainFamily=frame.family;
    }
    if (frame.site==6 && (config.va_watch_flags&KNTWR_ALLOC_FIX)) kntwr_alloc_census::ReclaimTick(world.model);
    if (frame.site==34) EndWalkScope();
    if (kntwr_attribution::enabled) {
        if (frame.site==40) plannerWalkWords[7]+=us;
        if (frame.site==41) {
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
        if (frame.site==44 || frame.site==45) { ++plannerWalkWords[11]; plannerWalkWords[9]+=us; }
    }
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
    if(siteDepth || siteCalls[0]!=U(kntwr_attribution::enabled || TimerMetricsActive())) failures|=16;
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
    if (routed && !(config.enabled_mask & KNTWR_AI_ASYNC)) AttributePlanner(); // with the async think, site 34 no longer contains it
}
void PublishTrace(kntwr_tick_log_entry_v9& row, LONGLONG end,const kntwr_tick_clock* clock) {
    auto& trace=kntwr_trace.trace;
    row.tick.qpc_end_lo=static_cast<U>(end); row.tick.qpc_end_hi=static_cast<U>(static_cast<uint64_t>(end)>>32);
    trace.qpc_freq_lo=static_cast<U>(qpcFreq);
    trace.qpc_freq_hi=static_cast<U>(static_cast<uint64_t>(qpcFreq)>>32);
    // Publish all sidecars before advancing the shared head.
    kntwr_trace.clocks[trace.head]=*clock;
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
    siteDepth=0; timerTree.active=false; timerBodyMeasurementValid=false; brainFamily=kNoFamily; brainScopeTid=0;
    const bool armed=kntwr_timer_stream::Armed();
    if(!armed && !kntwr_attribution::enabled) return true;
    // The ordinary trace still needs fresh per-tick totals without ABI9.
    phaseUs[0]=phaseUs[1]=phaseUs[2]=0;
    std::memset(siteUs,0,sizeof siteUs);
    std::memset(siteCalls,0,sizeof siteCalls);
    if(!armed) return true;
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
    // Routing always resets; only an enabled trace consumes the ordinary accumulators.
    if(disabledInvocation!=0 || siteDepth || siteCalls[0]!=(kntwr_attribution::enabled ? 0u : 11u) ||
       siteUs[0]!=(kntwr_attribution::enabled ? 0u : 13u) || phaseUs[0]!=(kntwr_attribution::enabled ? 0u : 17u) ||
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
    epochMask=KNTWR_AI_ASYNC;
    aiThread=nullptr;
    _InterlockedExchange(&tickOwner,static_cast<LONG>(GetCurrentThreadId()));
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
        const unsigned char* planner=frame+KNTWR_TIMER_FRAME_HEADER_BYTES+34*KNTWR_TIMER_RECORD_BYTES;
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
struct AiJob { U planner, method, flag, fpuControl, mxcsr, tlsEpoch, tlsValid, timerExpected; };
volatile U aiWords[16], aiExtra[32];
enum AiSliceWord : U { AsSlices, AsUs, AsTimeouts, AsSpanning, AsMaxSlices, AsCancelled, AsParked, AsThread };
volatile U aiSliceWords[8], aiSliceSiteWords[2];
volatile U aiCompletionWords[KNTWR_AI_COMPLETION_WORDS];
enum AiCompletionWord : U { AtThinkCount, AtThinkUs, AtThinkMaxUs, AtBarrierCount, AtBarrierUs, AtBarrierMaxUs,
                            AtThinkHistogram, AtBarrierHistogram=AtThinkHistogram+9 };
static_assert(AtBarrierHistogram+9==KNTWR_AI_COMPLETION_WORDS,"AI completion histogram layout");
volatile U aiThreadId;
enum AiSlotState : LONG { AiSlotIdle=0, AiSlotPublished=1, AiSlotClaimed=2 };
volatile LONG aiBusy, aiRunning, aiInThink, aiStop;
HANDLE aiThread, aiWake, aiDone;
AiJob aiJob;
bool aiPending; // tick-owner only: a published job has not yet been joined, even if it already completed
U aiPlannerClone;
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
    reinterpret_cast<void (__fastcall*)(void*,void*,U)>(job.method)(reinterpret_cast<void*>(job.planner),nullptr,job.flag);
    _InterlockedExchange(&aiInThink,0);
}
DWORD WINAPI AiWorkerMain(void*) {
    struct TimerRetirement { ~TimerRetirement() { kntwr_timer_stream::RetireThread(); } } timerRetirement;
    aiThreadId=GetCurrentThreadId();
    const U startup=WorkerAllocatorInit(0,kAiAllocatorRow);
    SetEvent(aiDone);
    if (startup) return startup;
    for (;;) {
        if (WaitForSingleObject(aiWake,INFINITE)!=WAIT_OBJECT_0) return GetLastError();
        if (Load(&aiStop)) return 0;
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
        const uint64_t timerInvocation=kntwr_attribution::enabled ? BeginWorkerTimerObservation() : 0;
        if(!timerInvocation && job.timerExpected) kntwr_timer_stream::ReportLostObservation();
        if(timerInvocation) kntwr_timer_stream::NoteUnassignedBypass();
        const bool beginValid=kntwr_attribution::enabled && QueryPerformanceCounter(&begin);
        AiRunThink(job);
        if(kntwr_attribution::enabled) {
            const bool finishValid=QueryPerformanceCounter(&finish)!=0;
            EndWorkerTimerObservation(timerInvocation,begin.QuadPart,finish.QuadPart,true,beginValid && finishValid);
            const U us=Micro(begin.QuadPart,finish.QuadPart);
            aiWords[7]+=us;
            if (us>aiWords[6]) aiWords[6]=us;
            aiCompletionWords[AtThinkUs]+=us;
            if (us>aiCompletionWords[AtThinkMaxUs]) aiCompletionWords[AtThinkMaxUs]=us;
            AiHistogram(AtThinkHistogram,us);
        }
        ++aiWords[1]; ++aiCompletionWords[AtThinkCount];
        _InterlockedExchange(&aiRunning,0);
        _InterlockedExchange(&aiBusy,AiSlotIdle);
        SetEvent(aiDone); // release all game frames and publish their writes before the owner continues
    }
}
// The owner must consume the completion event even if aiBusy already cleared; otherwise a new job
// could reset aiDone just before the previous job's SetEvent and mistake that stale event for completion.
void AiBarrier() {
    if (!aiPending) return;
    LARGE_INTEGER begin{}, finish;
    if (kntwr_attribution::enabled) QueryPerformanceCounter(&begin);
    while (WaitForSingleObject(aiDone,INFINITE)!=WAIT_OBJECT_0) {
        ++aiWords[10];
        Sleep(1); // fail closed: a wait error is never permission to advance the world
    }
    aiPending=false;
    ++aiCompletionWords[AtBarrierCount];
    if (!kntwr_attribution::enabled) return;
    QueryPerformanceCounter(&finish);
    const U us=Micro(begin.QuadPart,finish.QuadPart);
    aiCompletionWords[AtBarrierUs]+=us;
    if (us>aiCompletionWords[AtBarrierMaxUs]) aiCompletionWords[AtBarrierMaxUs]=us;
    AiHistogram(AtBarrierHistogram,us);
    aiSliceWords[AsUs]+=us;
}
bool AiDispatch(U object, U method, U flag) {
    AiBarrier(); // one slot; never replace, replay, or drop a previous native call
    aiJob={object,method,flag,AiFpuControl(),_mm_getcsr(),0,0,
           kntwr_timer_stream::Armed() ? 1u : 0u};
    const U tls=AiTlsSlot();
    aiJob.tlsValid=tls && Word(tls,aiJob.tlsEpoch) ? 1u : 0u;
    if (!ResetEvent(aiDone)) { ++aiWords[10]; return false; }
    aiPending=true;
    _InterlockedExchange(&aiBusy,AiSlotPublished);
    if (!SetEvent(aiWake)) {
        ++aiWords[10];
        if (_InterlockedCompareExchange(&aiBusy,AiSlotIdle,AiSlotPublished)==AiSlotPublished) {
            aiPending=false;
            return false; // cancelled before worker ownership: the caller may execute the original once
        }
        // Already claimed or completed: preserve aiPending so the owner consumes
        // this job's completion event instead of replaying the native call.
    }
    ++aiSliceWords[AsSlices]; aiSliceWords[AsMaxSlices]=1;
    ++aiWords[0]; ++aiExtra[11]; ++aiSliceSiteWords[0];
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
    if ((config.ai_prepass_flags&KNTWR_AI_POLY) && walkScopeDepth==1 &&
        walkScopeThread==GetCurrentThreadId() && !aiPending && !kntwr_timer_stream::Armed()) {
        LARGE_INTEGER begin{},finish;
        if(kntwr_attribution::enabled) QueryPerformanceCounter(&begin);
        tail::Run(V(0x7D99F0),planner,flag);
        if(!kntwr_attribution::enabled) return 1;
        QueryPerformanceCounter(&finish);
        const U us=Micro(begin.QuadPart,finish.QuadPart);
        ++tail::current.local; tail::current.think+=us;
        ++tail::words[0]; tail::words[2]+=us;
        if (us>tail::words[3]) tail::words[3]=us;
        return 1;
    }
    const U think=aiCompletionWords[AtThinkUs],barrier=aiCompletionWords[AtBarrierUs];
    if (!AiDispatch(planner,V(0x7D99F0),flag)) {
        ObserveTimerRoute(34,12u|KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED); return 0;
    }
    ObserveTimerRoute(34,13u);
    // Site 35 immediately follows and invokes unit virtual/event callbacks whose
    // destruction closure is not proven. Join before ANY subsequent native phase.
    AiBarrier();
    if(!kntwr_attribution::enabled) return 1;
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
// Target culling: slot +8 of the combat node vtable 0x1333E3C (0x1333E44 = thunk 0x66D750: `cmp byte [ecx+0x71],0; je 0x676FD0;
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
    for (U i=0;i<16;++i) aiWords[i]=0;
    for (U i=0;i<32;++i) aiExtra[i]=0;
    for (U i=0;i<8;++i) aiSliceWords[i]=0;
    for (U i=0;i<KNTWR_AI_COMPLETION_WORDS;++i) aiCompletionWords[i]=0;
    memset(kntwr_planner_tail::words,0,sizeof kntwr_planner_tail::words);
    for (U i=0;i<2;++i) aiSliceSiteWords[i]=0;
    aiJob={}; aiPending=false;
}
bool AiDrain() {
    if (!aiThread) return true;
    // Close tick admission before calling this. The owning tick, not the monitor, joins native work.
    const ULONGLONG deadline=DrainDeadline();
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
    if (WaitForSingleObject(aiThread,DrainTimeoutMs())!=WAIT_OBJECT_0) { RecordError(StopTimeout,KNTWR_AI_ASYNC); return false; }
    CloseHandle(aiThread); aiThread=nullptr; aiThreadId=0;
    CloseHandle(aiWake); aiWake=nullptr;
    CloseHandle(aiDone); aiDone=nullptr;
    StateBegin();
    kntwr_state.ai_slice_words[AsParked]=0; kntwr_state.ai_slice_words[AsThread]=0;
    StateEnd();
    return true;
}
// ===================================================================================================================
// Opt-in in-process crash capture (--crash-dumps). The game installs its own unhandled-exception filter and exits with the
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
    const DWORD tid=GetCurrentThreadId();
    if (_InterlockedCompareExchange(&crashBusy,1,0)) return EXCEPTION_CONTINUE_SEARCH;
    CrashRecord(info,tid);
    _InterlockedExchange(&crashBusy,0);
    return EXCEPTION_CONTINUE_SEARCH;
}
// Prepare everything at opt-in startup, never on the faulting thread.
void CrashInstall() {
    if (crashHandler) return;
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
    _InterlockedExchange(&crashBusy,0);
    crashHandler=AddVectoredExceptionHandler(1,CrashVeh);
}
// Removing the VEH does not join a handler already recording. Drain it before stopping its writer or permitting restart.
bool CrashRemove() {
    if (crashHandler) {
        if (!RemoveVectoredExceptionHandler(crashHandler)) return false;
        crashHandler=nullptr;
        const ULONGLONG deadline=DrainDeadline();
        while (_InterlockedCompareExchange(&crashBusy,-1,0)) {
            if (GetTickCount64()>=deadline) return false;
            Sleep(1);
        }
    }
    if (crashThread) {
        _InterlockedExchange(&crashStop,1);
        SetEvent(crashRequest);
        if (WaitForSingleObject(crashThread,5000)!=WAIT_OBJECT_0) return false;
        CloseHandle(crashThread); crashThread=nullptr;
    }
    return true;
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
void __fastcall SoldierTailGate(void* manager) {
    if (Epoch(KNTWR_SOLDIER_TAIL)) kntwr_soldier_tail::Run(Address(manager),delta,Address(&pool));
    else reinterpret_cast<void(__fastcall*)(void*)>(V(0x585d10))(manager);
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
        if (state==NTW_POOL_S_BUSY) {
            // Keep native serial cursors until READY. 75D280 is one-shot; workers append after live serial claims.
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
            LARGE_INTEGER begin{}, end;
            if(kntwr_attribution::enabled) QueryPerformanceCounter(&begin);
            ++visualWords[VwCalls];
            const U count=*reinterpret_cast<const U*>(Address(self)+0xf8);
            VisualJob job={self,count,0,_mm_getcsr(),AiFpuControl(),GetCurrentThreadId(),0,0,0};
            visualJob=&job;
            const U state=poolReady && pool.workers ? Load(reinterpret_cast<volatile LONG*>(&pool.state)) : NTW_POOL_S_UNINIT;
            if (count<64 || Load(&visualFaulted) ||
                (state!=NTW_POOL_S_READY && state!=NTW_POOL_S_BUSY)) {
                if (!*reinterpret_cast<const unsigned char*>(Address(self)+0x130)) visualWords[VwItems]+=count;
                original(self,edx,argument);
            } else {
                reinterpret_cast<VisualApply>(clones.entries[KNTWR_CLONE_VISUAL_ENTRY])(self,edx,argument);
            }
            const bool sharded=Load(&job.workerSeen)!=0;
            ++visualWords[sharded ? VwSharded : VwInline];
            if(kntwr_attribution::enabled) {
                QueryPerformanceCounter(&end);
                const U us=Micro(begin.QuadPart,end.QuadPart);
                visualWords[sharded ? VwShardUs : VwInlineUs]+=us;
                if (us>visualWords[VwMaxUs]) visualWords[VwMaxUs]=us;
            }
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
bool RecoveryWorld() {
    World current; bool asynchronous;
    if(Load(&worldDestruction)!=WorldIntact || WaitForSingleObject(stopEvent,0)!=WAIT_TIMEOUT ||
       generation!=recovery.generation || !FindWorld(current,asynchronous) || !SameWorld(world,current) ||
       current.tick<recovery.tick || WordOrZero(world.army)!=world.root ||
       WordOrZero(world.model+0xA4)!=recovery.grid || WordOrZero(world.model+0xA8)!=recovery.obstacles ||
       WordOrZero(world.model+0xC0)!=recovery.tree) return false;
    recovery.tick=current.tick;
    return true;
}
bool ActivationBoundary(void* model,bool ownsTick=false) {
    if (Load(&activationCapture.state)!=1 || Load(&gateDepth)>1) return false;
    const LONG tid=static_cast<LONG>(GetCurrentThreadId());
    if (!ownsTick && _InterlockedCompareExchange(&tickOwner,tid,0)!=0) return false;
    const bool active=Load(&enabled)!=0;
    if (active && _InterlockedCompareExchange(&visualOwner,1,0)) {
        if (!ownsTick) _InterlockedExchange(&tickOwner,0);
        return false;
    }
    bool captured=false;
    alignas(16) unsigned char fp[512];
    __asm { fxsave fp }
    __try {
        if (_InterlockedCompareExchange(&activationCapture.state,2,1)==1) {
            if (Load(&gateDepth)<=1 && Address(model)==activationCapture.model && BoundModel(Address(model)) &&
                (!active || (budgetRetired && RecoveryWorld()))) {
                activationCapture.capture(activationCapture.context);
                captured=true;
                _InterlockedExchange(&activationCapture.state,3);
            } else {
                _InterlockedExchange(&activationCapture.state,1);
            }
        }
    } __finally {
        __asm { fxrstor fp }
        if (active) _InterlockedExchange(&visualOwner,0);
        if (!ownsTick) _InterlockedExchange(&tickOwner,0);
    }
    return captured;
}
U __fastcall TickGate(void* model, void* edx, U a, U b) {
    const LONG depth=_InterlockedIncrement(&gateDepth);
    const U mask=static_cast<U>(Load(&enabled));
    if (!(mask&kRouted)) {
        ActivationBoundary(model);
        while (Load(&activationCapture.state)==2) Sleep(0);
        U result=0;
        __try {
            result=NativeTickOriginal(model,edx,a,b);
            if (config.va_watch_flags&KNTWR_ALLOC_FIX) kntwr_alloc_census::ReclaimTick(Address(model));
        } __finally { _InterlockedDecrement(&gateDepth); }
        return result;
    }
    const U tid=GetCurrentThreadId();
    LARGE_INTEGER start{}, end{};
    kntwr_tick_log_entry_v9 row;
    auto& trace=row.tick;
    kntwr_tick_clock clocks;
    auto* clock=kntwr_attribution::enabled ? &clocks : nullptr;
    if(clock) {
        kntwr_tick_clocks::Begin(*clock);
        QueryPerformanceCounter(&start);
    }
    uint64_t timerInvocation=0;
    bool rejectedTimerObservation=false;
    if(!AcquireTickOwnerTimerState(tid,timerInvocation,&rejectedTimerObservation)) {
        // A contending native tick cannot mutate the scene underneath an owner capture.
        while(Load(&activationCapture.state)==2 && static_cast<U>(Load(&tickOwner))!=tid) Sleep(0);
        const U modelTick=clock ? WordOrZero(Address(model)+0x58) : 0;
        const U interval=clock && tickLastStart ? Micro(tickLastStart,start.QuadPart) : 0;
        const U r=Load(&timerInstalledContentionProbe)
            ? reinterpret_cast<Tick>(privateTick)(model,edx,a,b)
            : NativeTickOriginal(model,edx,a,b);
        if(clock) {
            QueryPerformanceCounter(&end);
            kntwr_tick_clocks::End(*clock);
        }
        if(rejectedTimerObservation) SetTimerBodyMeasurement(start.QuadPart,end.QuadPart,true);
        if(rejectedTimerObservation && timerInstalledContentionBodyDone) {
            SetEvent(timerInstalledContentionBodyDone);
            if(timerInstalledContentionScopeRelease)
                WaitForSingleObject(timerInstalledContentionScopeRelease,10000);
        }
        SimRecord(start.QuadPart,end.QuadPart,tid,false);
        if(clock) TraceTick(trace,modelTick,tid,Micro(start.QuadPart,end.QuadPart),interval,false,start.QuadPart);
        _InterlockedDecrement(&gateDepth);
        if(clock) {
            QueryPerformanceCounter(&end);
            PublishTrace(row,end.QuadPart,clock);
            if(rejectedTimerObservation)
                PublishTimers(0,tid,start.QuadPart,end.QuadPart,trace.duration_us,true,false,false);
        }
        return r;
    }
    if (mask&KNTWR_PROFILE) kntwr_profile_tick_start(start.QuadPart);
    tickInProgress=tid; // nonzero while the owned tick executes; rejected reentry preserves the outer value
    if(clock) { // Concurrent task entries and tick owner changes.
        if (static_cast<U>(depth)>cadence.words[13]) cadence.words[13]=static_cast<U>(depth);
        if (tid!=cadence.words[14]) { cadence.words[14]=tid; ++cadence.words[15]; }
    }
    const U modelTick=WordOrZero(Address(model)+0x58);
    const U interval=clock && tickLastStart ? Micro(tickLastStart,start.QuadPart) : 0;
    const U currentMask=static_cast<U>(Load(&enabled));
    if (!(currentMask&kRouted) || !BoundModel(Address(model))) {
        _InterlockedExchange(&tickOwner,0);
        const U r=NativeTickOriginal(model,edx,a,b);
        if(clock) {
            QueryPerformanceCounter(&end);
            kntwr_tick_clocks::End(*clock);
            if(timerInvocation || kntwr_timer_stream::Armed()) SetTimerBodyMeasurement(start.QuadPart,end.QuadPart,true);
        }
        SimRecord(start.QuadPart,end.QuadPart,tid,false);
        if(clock) TraceTick(trace,modelTick,tid,Micro(start.QuadPart,end.QuadPart),interval,false,start.QuadPart);
        _InterlockedDecrement(&gateDepth);
        if(clock) {
            QueryPerformanceCounter(&end);
            if (mask&KNTWR_PROFILE) kntwr_profile_tick_end(end.QuadPart);
            PublishTrace(row,end.QuadPart,clock);
            if(timerInvocation || kntwr_timer_stream::Armed())
                PublishTimers(timerInvocation,tid,start.QuadPart,end.QuadPart,trace.duration_us,true,true,true);
        }
        tickInProgress=0;
        return r;
    }

    // A monitor that has begun retiring won the race with this owner. Never
    // enter the high-serial audit while its worker/grid binding is changing.
    while(Load(&budgetReleasePending)==2) Sleep(0);
    if(Load(&activationCapture.state)==1) ActivationBoundary(model,true);
    epochMask=currentMask;
    tickGeneration=generation;
    if (unit_orders::stream) unit_orders::Observe(Address(model),modelTick);
    if (currentMask&KNTWR_BRAIN) BrainStateBeginTick();
    const bool census=cpuTopology;
    const U entryE=census ? cpuECore[GetCurrentProcessorNumber()&63] : 0u;
    if (census) { LARGE_INTEGER now; QueryPerformanceCounter(&now); CoreBegin(now.QuadPart); }
    U result=0;
    bool traced=false;
    kntwr_army_samples::tick=modelTick;
    if(clock) kntwr_planner_tail::current={};
    kntwr_collide::BeginTick(modelTick);
    kntwr_army_samples::cost={};
    remainderTiming::Frame frame{start.QuadPart};
    frame.tick=modelTick;
    frame.clock=clock;
    remainderTiming::current=&frame;
    __try {
        remainderTiming::Measure(remainderTiming::ai_start,AiBarrier);
        if (currentMask & KNTWR_CAVALRY_ORBIT)
            remainderTiming::Measure(remainderTiming::cavalry_scan,[&] { kntwr_cavalry::BeginTick(Address(model), modelTick); });
        result=reinterpret_cast<Tick>(privateTick)(model,edx,a,b);
        if (config.va_watch_flags&KNTWR_ALLOC_FIX)
            remainderTiming::Measure(remainderTiming::reclaim,[&] { kntwr_alloc_census::ReclaimTick(Address(model)); });
        remainderTiming::Measure(remainderTiming::final_hold,AiBarrier);
        if (currentMask & KNTWR_CAVALRY_ORBIT)
            remainderTiming::Measure(remainderTiming::cavalry_sweep,kntwr_cavalry::EndTick);
        if(clock) {
            QueryPerformanceCounter(&end);
            kntwr_tick_clocks::End(*clock);
            clock->avoidance_us=Micro(0,frame.ticks[remainderTiming::model_cc]);
            kntwr_tick_clocks::ObserveThread(kntwr_trace.clock_thread,tid);
            remainderTiming::Finish(frame,end.QuadPart);
        }
        SimRecord(start.QuadPart,end.QuadPart,tid,true);
        if(clock) {
            U bodyQuality=0;
            const uint64_t bodyTimerUs=TimerMicro(start.QuadPart,end.QuadPart,bodyQuality);
            if(timerInvocation) {
                timerBodyUs64=bodyTimerUs;
                timerBodyQuality=bodyQuality;
                timerBodyMeasurementValid=true;
                SetTimerCallRoot(start.QuadPart,end.QuadPart,true);
            }
            TraceTick(trace,modelTick,tid,TimerNarrow(bodyTimerUs),interval,true,start.QuadPart);
        }
        if (config.va_watch_flags & KNTWR_ARMY_SOLVER_MEMO) kntwr_army_solver::TickEnd(modelTick);
        if(clock) {
            kntwr_planner_tail::Finish(trace);
            if (census && Load(&worldDestruction)==WorldIntact) { CoreSample(end.QuadPart); trace.flags|=CoreFlags(entryE); }
            traced=true;
        }
        if(Load(&worldDestruction)==WorldIntact) {
            if (unit_orders::stream) unit_orders::Observe(Address(model),modelTick);
            if (tick_digest::index) tick_digest::Observe(Address(model),modelTick,0);
        }
    } __finally {
        remainderTiming::current=nullptr;
        coreCensus.active=false;
        AiBarrier();
        if(ArmyBoundsRoute()) {
            if(clock) kntwr_army_samples::PublishDurations();
            else kntwr_army_samples::insideUnit=false;
        }
        tickGeneration=0;
        epochMask=0; _InterlockedExchange(&tickOwner,0);
        if(Load(&budgetReleasePending)) {
            // Yield this completed tick to the monitor exactly once instead of
            // hoping a polling sample lands in a tiny gap between busy ticks.
            SetEvent(budgetWakeEvent);
            while(Load(&budgetReleasePending) && Load(&enabled) && Load(&worldDestruction)==WorldIntact &&
                  WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0 && BoundModel(Address(model))) Sleep(1);
        }
        _InterlockedDecrement(&gateDepth);
        if(clock) {
            QueryPerformanceCounter(&end);
            if (mask&KNTWR_PROFILE) kntwr_profile_tick_end(end.QuadPart);
            if (traced) PublishTrace(row,end.QuadPart,clock);
            if(timerInvocation || kntwr_timer_stream::Armed())
                PublishTimers(timerInvocation,tid,start.QuadPart,end.QuadPart,traced ? trace.duration_us : 0u,traced,!traced,!traced);
        }
        tickInProgress=0;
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
    __try { result=TickGate(model,nullptr,0,0); }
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
    __try { result=TickGate(model,nullptr,0,0); }
    __finally {
        privateTick=savedPrivateTick;
        timerInstalledDispatchProbePlanner=timerInstalledDispatchProbeFlag=0;
        _InterlockedExchange(&timerInstalledDispatchProbeBusy,0);
    }
    return result;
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
        lock inc dword ptr [tickRouteDepth]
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
__declspec(naked) U __fastcall TimerInstalledGateProbeSite5(void*) { __asm jmp SiteCall5 }
__declspec(naked) U __fastcall TimerInstalledGateProbeSite13(void*) { __asm jmp SiteCall13 }
U __fastcall TimerInstalledGateRoutesProbeTick(void* manager,void*,U,U) {
    const U scenario=timerInstalledGateProbeMode&TimerInstalledGateBaseMask;
    const LONG savedBudget=Load(&budgetDisabledMask);
    __try {
        if(scenario==TimerInstalledGateCollisionFallback || scenario==TimerInstalledGateLocoFallback)
            _InterlockedOr(&budgetDisabledMask,scenario==TimerInstalledGateCollisionFallback ? KNTWR_COLLIDE : KNTWR_LOCO);
        switch(scenario) {
        case TimerInstalledGateCollisionNormal:
        case TimerInstalledGateCollisionFallback:
            TimerInstalledGateProbeSite5(manager); break;
        case TimerInstalledGateLocoNormal:
        case TimerInstalledGateLocoFallback:
            TimerInstalledGateProbeSite13(manager); break;
        case TimerInstalledGateCollisionMixed:
            _InterlockedAnd(&budgetDisabledMask,~static_cast<LONG>(KNTWR_COLLIDE));
            TimerInstalledGateProbeSite5(manager);
            _InterlockedOr(&budgetDisabledMask,KNTWR_COLLIDE);
            TimerInstalledGateProbeSite5(manager);
            break;
        default: break;
        }
    } __finally {
        _InterlockedExchange(&budgetDisabledMask,savedBudget);
    }
    return timerInstalledGateProbeBranches;
}
extern "C" __declspec(dllexport) U __stdcall kntwr_timer_installed_gate_routes_probe_v9(void* model,U scenario) {
    if(!model || _InterlockedCompareExchange(&timerInstalledRoutesProbeBusy,1,0)!=0 || !Load(&tickRouteInstalled)) return 0;
    const U savedPrivateTick=privateTick;
    const U savedMode=timerInstalledGateProbeMode;
    const U savedBranches=timerInstalledGateProbeBranches;
    timerInstalledGateProbeMode=scenario;
    timerInstalledGateProbeBranches=0;
    privateTick=FnAddress(&TimerInstalledGateRoutesProbeTick);
    U result=0;
    __try {
        result=TickRoute(model,nullptr,0,0);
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
bool InstallTickRoute() {
    if (!(config.enabled_mask&kRouted)) return true;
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
    const ULONGLONG deadline=DrainDeadline();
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
    if(!LargeBattle() || !(config.scheduling_flags&KNTWR_ARMY_SAMPLES)) return;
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
    const ULONGLONG deadline=DrainDeadline();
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
        if(!body) body=reinterpret_cast<kntwr_arena_release::SystemDestroyCall>(
            static_cast<uintptr_t>(kntwr_arena_release::OriginalSystemBodyCallAddress()));
        CallSystemDestructionBody(cpu,body); // one native body/prologue; no task/join duplication
        if(ownsTransition && generation==capturedGeneration && world.root==root && world.model==model)
            _InterlockedExchange(&worldDestruction,WorldDestroyed);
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
    __try {
        using Destroy=U (__fastcall*)(void*,void*,U);
        result=reinterpret_cast<Destroy>(clones.entries[clone])(receiver,edx,flags);
        // The clone includes the existing native pending-TBB join, the model
        // destructor (bitmap free BEFORE G destruction), and native sized frees.
        // An exception leaves WorldDestroying resident, never a false completion.
        if(ownsTransition && generation==capturedGeneration &&
           world.root==root && world.model==model)
            _InterlockedExchange(&worldDestruction,WorldDestroyed);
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
        if(!kntwr_attribution::enabled && !metrics) return;
        EnterTimerCallNode(110+i,treeNode,treeParent);
        if(!QueryPerformanceCounter(&begin)) {
            begin.QuadPart=-1;
            if(metrics) quality|=KNTWR_TIMER_QUALITY_CLOCK_INVALID;
        }
    }
    ~PhaseTimer() {
        if(!kntwr_attribution::enabled && !metrics) return;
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
}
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
    kntwr_army_solver::Snapshot(words);
    for (U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) kntwr_state.army_solver_words[i]=words[i];
}
void SnapshotAiCtrl() {
    volatile U* row=kntwr_state.ai_ctrl_reuse_words;
    static_assert(kntwr_ai_ctrl::kAWords==16 && kntwr_target_cull::kWords==4 &&
                  kntwr_claim_once::kWords==KNTWR_AI_CTRL_REUSE_WORDS-24, "AI reuse row: batch, cull, reserved, claim");
    kntwr_ai_ctrl::Snapshot(row);
    if (config.ai_ctrl_flags&KNTWR_AI_TARGET_CULL) kntwr_target_cull::Snapshot(row+16);
    kntwr_claim_once::Snapshot(row+24);
    static_assert(kntwr_ai_ctrl_geometry::kStatusWords==KNTWR_AI_CTRL_GEOMETRY_WORDS, "geometry snapshot fills its own row");
    kntwr_ai_ctrl_geometry::FillStatus(const_cast<U*>(kntwr_state.ai_ctrl_geometry_words));
    kntwr_ai_ctrl_geometry::ScoreCounts(kntwr_state.ai_ctrl_score_words);
    kntwr_ai_ctrl_geometry::ScoreRunCounts(kntwr_state.ai_score_run_words);
    kntwr_ai_ctrl_geometry::ScoreTermCounts(kntwr_state.ai_score_terms_words);
    kntwr_ai_ctrl_geometry::ScoreRangeCounts(kntwr_state.contact_batch_words+5);
    kntwr_ai_ctrl::RosterCounts(kntwr_state.contact_batch_words+7);
    static_assert(kntwr_poly::kWords==KNTWR_AI_POLY_WORDS && kntwr_record_test::kWords==KNTWR_AI_RECORD_TEST_WORDS, "poly + record-test rows fill the prepass status row");
    for (U i=0;i<KNTWR_AI_POLY_WORDS;++i) kntwr_state.ai_prepass_words[i]=kntwr_poly::words[i]; // --ai-poly*: all zero without the bits
    for (U i=0;i<KNTWR_AI_RECORD_TEST_WORDS;++i) kntwr_state.ai_prepass_words[KNTWR_AI_POLY_WORDS+i]=kntwr_record_test::words[i]; // --ai-record-test*: all zero without the bits
}
bool BuildClones() {
    if (clones.allocation) {
        privateSystemBody=clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY];
        return true;
    }
    U bindings[KNTWR_BIND_COUNT]={};
    bindings[KNTWR_BIND_PS_POLY]=FnAddress(&kntwr_poly::Gate);
    bindings[KNTWR_BIND_RJ_TRACKER_TICK]=FnAddress(&CavalryTrackerGate);
    bindings[KNTWR_BIND_MO_GATE]=FnAddress(&kntwr_mounted_officer::Gate);
    bindings[KNTWR_BIND_ARMY_PREP]=FnAddress(&ArmyPrepGate);
    bindings[KNTWR_BIND_ARMY_BOUNDS]=kntwr_army_bounds::Bind(delta);
    kntwr_army_regroup::Bind(delta,bindings,&ArmyBoundsEpoch);
    kntwr_army_solver::Bind(delta,bindings); // solver gates (inert until Start: they forward to the originals)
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
    if (!kntwr_ai_ctrl::Bind(bindings) || !kntwr_ai_ctrl_geometry::Bind(imageBase,bindings)) return false; // gates are inert until Activate configures them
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
    // optional arena observers are stopped.
    bindings[KNTWR_BIND_VIEW_SYSTEM_DESTROY]=FnAddress(&PrivateSystemDestruction);
    bindings[KNTWR_BIND_QUERY_SEEN]=FnAddress(&CapacityQuerySeen);
    bindings[KNTWR_BIND_QUERY_CREATION_GUARD]=FnAddress(&CapacityCreation);
    bindings[KNTWR_BIND_QUERY_WRITE_GUARD]=FnAddress(&CapacityWrite);
    bindings[KNTWR_BIND_QUERY_SCHEMA_GUARD]=FnAddress(&CapacitySchema);
    static_assert(KNTWR_BIND_SITE_CALL_105-KNTWR_BIND_SITE_CALL_0+1==KNTWR_PROFILE_SITE_COUNT);
    const U siteThunks[KNTWR_PROFILE_SITE_COUNT]={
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
        FnAddress(&SiteCall102), FnAddress(&SiteCall103), FnAddress(&SiteCall104), FnAddress(&SiteCall105)};
    for (U i=0;i<_countof(siteThunks);++i) {
        siteCallees[i]=siteCalleeVas[i]<kPreferred ? 0 : V(siteCalleeVas[i]); // virtual-slot sites get a host trampoline below
        bindings[KNTWR_BIND_SITE_CALL_0+i]=siteThunks[i];
    }
    U detail=0;
    // Capture relocated preimages once, before the builder authenticates every
    // source span. A later Start must never learn a new detour as stock.
    for(auto& entry:capacityEntries) if(entry.neighbor && !Read(V(entry.source),entry.stock,8)) {
        RecordError(SlotConflict,V(entry.source)); return false;
    }
    kntwr_clones_tick_callback([](uint8_t* tick,U bytes) {
        return remainderTiming::Install(tick,bytes,delta);
    });
    const U error=kntwr_build_clones(imageBase,bindings,&clones,&detail);
    kntwr_clones_tick_callback(nullptr);
    if(error) {
        g_last_clone_builder_failure[0]=error;
        g_last_clone_builder_failure[1]=detail;
        RecordError(CloneError,detail);
        return false;
    }
    bitmapImage=imageBase;
    if(!BitmapCloneHash(bitmapCloneHash)) { RecordError(CloneError,KNTWR_CLONE_AVOID_51F150); return false; }
    privateSystemBody=clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY];
    kntwr_army_regroup::Configure(clones.entries[KNTWR_CLONE_ARMY_REGROUP]);
    // ACTIVE site 2 is still timed inclusively; its callee is the ARMIES clone,
    // which in turn invokes the ARMY and AIPASS clones.
    siteCallees[2]=clones.entries[KNTWR_CLONE_ARMIES];
    siteCallees[18]=clones.entries[KNTWR_CLONE_ARMY_UPDATE];
    siteCallees[5]=V(0x57dc30); // bound to the feature/profile gate only for an active generation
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
    for (U i=kBrainFirst;i<_countof(siteThunks);++i) if (!siteCallees[i]) { RecordError(MissingExport,0x1000+i); return false; }
    kntwr_walk_memo::configure(reinterpret_cast<kntwr_walk_memo::Kernel>(V(0x80dcf0)),
        reinterpret_cast<const U*>(V(0x1318038)),reinterpret_cast<const U*>(V(0x1318048)));
    privateTick=clones.entries[KNTWR_CLONE_TICK]; privateManager=clones.entries[KNTWR_CLONE_BAL_MANAGER];
    return true;
}
void PoolBodyNameBody(U body, const char* label) {
    U index=0;
    for (;index<poolBodyNameCount;++index) if (poolBodyNames[index].body==body) break;
    if (index==poolBodyNameCount) {
        if (index==_countof(poolBodyNames)) return;
        ++poolBodyNameCount;
    }
    poolBodyNames[index].body=body;
    bool end=false;
    for (U i=0;i<8;++i) {
        const char ch=end ? '\0' : label[i];
        poolBodyNames[index].label[i]=ch;
        if (!ch) end=true;
    }
}
// One dispatch at a time per persistent team. Lanes only touch their own
// row until the barrier; the join alone may publish a ranked observation.
struct PoolStamp { LONGLONG qpc; ULONGLONG cycles; };
struct PoolLane {
    PoolStamp enter,leave;
    U sequence,thread,chunks;
};
struct PoolWatch {
    ntw_pool* team;
    PoolStamp start;
    U sequence,tick,chunks;
    PoolLane lanes[NTW_POOL_MAX_WORKERS+1];
};
PoolWatch poolWatch[3]; // Shared, formation and path teams.
U poolTail[KNTWR_POOL_TAIL_WORDS];
SRWLOCK poolTailLock=SRWLOCK_INIT;
volatile LONG poolTailFloor;
void PoolPut64(U*,ULONGLONG);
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
    } else if(edge==NTW_POOL_ENTER) {
        l.enter=now; l.thread=GetCurrentThreadId(); l.sequence=watch.sequence;
    } else if(edge==NTW_POOL_LEAVE) {
        l.leave=now; l.chunks=value;
    } else {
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
        // Wall times are offsets from dispatch admission. An empty late wake
        // can hold the barrier but never inherits a previous job's chunk.
        U data[KNTWR_POOL_TAIL_STRIDE]={wall,value-Address(selfModule),0,0,watch.tick,watch.chunks,lanes,l.thread,
            elapsed(l.enter),elapsed(l.leave),l.chunks,0,0,0,0,last,tail.thread,elapsed(tail.enter),elapsed(tail.leave),tail.chunks};
        PoolPut64(data+11,PoolCycles(watch.start,now));
        PoolPut64(data+13,PoolCycles(l.enter,l.leave));
        PoolPut64(data+20,PoolCycles(tail.enter,tail.leave));
        for(U i=0;i<poolBodyNameCount;++i) if(poolBodyNames[i].body==value) {
            memcpy(data+2,poolBodyNames[i].label,8); break;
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
void ObservePool(ntw_pool* storage, bool starting) {
    for(auto& watch:poolWatch) {
        if(watch.team && watch.team!=storage) continue;
        if(starting) {
            watch.team=storage;
            storage->observation=&watch;
            storage->observe=&ObserveDispatch;
        } else if(watch.team==storage) {
            watch.team=nullptr;
        } else continue;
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
            for(U n=0;n<poolBodyNameCount;++n) {
                const auto& name=poolBodyNames[n];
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
    if(!kntwr_attribution::enabled) return;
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
    StateEnd();
    ReleaseSRWLockShared(&poolTailLock);
}
void ResetPoolObserver() {
    kntwr_pool_observer::Sink()=kntwr_attribution::enabled ? &PoolBodyNameBody : nullptr;
    kntwr_pool_observer::Pools()=kntwr_attribution::enabled ? &ObservePool : nullptr;
    if(!kntwr_attribution::enabled) return;
    memset(poolBusy,0,sizeof(poolBusy));
    memset(poolTail,0,sizeof(poolTail)); poolTailFloor=0;
    memset(poolWatch,0,sizeof(poolWatch));
    memset(poolBodyNames,0,sizeof(poolBodyNames)); poolBodyNameCount=0;
}
void PoolPut64(U* words, ULONGLONG value) {
    words[0]=static_cast<U>(value); words[1]=static_cast<U>(value>>32);
}
bool StartPool() {
    if (poolReady) return true;
    if (poolOwned) { RecordError(PoolError,NTW_POOL_E_STATE); return false; }
    ntw_pool_config c={NTW_POOL_ABI,config.workers,0u,{FnAddress(&CreateEventW),FnAddress(&CloseHandle),
        FnAddress(&SetEvent),FnAddress(&WaitForSingleObject),FnAddress(&CreateThread),FnAddress(&ntw_pool_worker_start)},
        FnAddress(&WorkerAllocatorInit),0,{}};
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
    if(kntwr_attribution::enabled) pool.busy_observer=FnAddress(&ObservePoolBusy);
    kntwr_pool_observer::Pool(&pool,true);
    kntwr_pool_observer::Name(&VisualChunk,"visual");
    kntwr_pool_observer::Name(&bal_worker,"ballist");
    poolReady=true; return true;
}
bool StartModule(Module& module, void* cfg) {
    const U error=module.init(cfg);
    if (error) { RecordError(ModuleError,(module.feature<<24)|(error&0xffffff)); return false; }
    module.ready=true; return true;
}
bool NeedsActivationWorkload() {
    return (config.enabled_mask&KNTWR_COLLIDE) ||
        ((config.enabled_mask&KNTWR_LOCO) && (config.loco_flags&(KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID)));
}
// Every refusal leaves a reason in memoryWords[KNTWR_MEM_ERROR] (0xCA000000 | code), published as the StorageError detail.
bool CaptureWorkloadImpl() {
    constexpr U maxPrimary=131072, maxSecondary=131072, maxCells=1048576, maxMemberships=2097152;
    const U manager=world.army;
    auto load=[](U base,U offset) { return *reinterpret_cast<const U*>(base+offset); };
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
    const bool spatial=nextSerial>65536 || (config.enabled_mask&KNTWR_COLLIDE) ||
        ((config.enabled_mask&KNTWR_LOCO) && (config.loco_flags&KNTWR_LOCO_GRID));
    if(spatial) {
        const U grid=load(world.model,0xA4);
        if(!grid) return refuse(5,0);
        const U shift=load(grid,8), maximum=load(grid,0x14);
        if(shift>20 || maximum>=(1u<<shift)) return refuse(6,shift|(maximum<<8));
        const ULONGLONG cells=(static_cast<ULONGLONG>(maximum)<<shift)+maximum+1;
        if(cells>maxCells) return refuse(7,static_cast<U>(cells>>8));
        activationCapacity.cells=static_cast<U>(cells);
        memoryWords[KNTWR_MEM_NATIVE_GRID_SHIFT]=shift;
        memoryWords[KNTWR_MEM_NATIVE_GRID_MAXIMUM]=maximum;
        memoryWords[KNTWR_MEM_NATIVE_GRID_DIMENSION]=maximum+1;
        const U arrays[2]={load(manager,0x250),load(manager,0x27C)};
        const U counts[2]={primary,secondary};
        for(U domain=0;domain<2;++domain) {
            if(counts[domain] && !arrays[domain]) return refuse(8,domain);
            for(U i=0;i<counts[domain];++i) {
                const U record=load(arrays[domain],4*i);
                if(record) memberships+=load(record,0xAC);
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
    // Link-domain exhaustion cannot be repaired by storage growth; unlike a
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
void PublishCapacity() {
    memoryWords[KNTWR_MEM_PRIMARY_CAPACITY]=activationCapacity.primary;
    memoryWords[KNTWR_MEM_RECORD_CAPACITY]=activationCapacity.records;
    memoryWords[KNTWR_MEM_CELL_CAPACITY]=activationCapacity.cells;
    memoryWords[KNTWR_MEM_MEMBERSHIP_CAPACITY]=activationCapacity.memberships;
    memoryWords[KNTWR_MEM_PAIR_CAPACITY]=activationCapacity.pairs;
}
bool PrepareActivationWorkload() {
    activationCapacity={};
    const U remaining=(config.enabled_mask&(KNTWR_LOCO|KNTWR_COLLIDE))&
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
    if(!NeedsActivationWorkload() && WordOrZero(world.army+0x1F0)<=65536 &&
       !WordOrZero(world.model+0xC4)) return true;
    bool ready=false;
    if(!CaptureAtTick(&CaptureWorkload,&ready) || !ready) {
        if(WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0) RecordError(StorageError,memoryWords[KNTWR_MEM_ERROR]);
        return false;
    }
    if(!remaining && WordOrZero(world.army+0x1F0)<=65536) return true;
    PublishCapacity();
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
    memoryWords[KNTWR_MEM_BALLISTICS_BYTES]=records ? sizeof(bal_record)*kProjectileCapacity : 0;
    memoryWords[KNTWR_MEM_OTHER_BYTES]=(formation.state ? formation.state[NFR_S_STORAGE_BYTES] : 0)+
        (query.state ? query.state[NQC_S_STORAGE_BYTES] : 0)+(pathStorage ? *pathStorage : 0)+
        kntwr_unit_neighbors::StorageBytes()+
        kntwr_army_regroup::StorageBytes()+
        (kntwr_army_queue_slots::jobs ? kntwr_army_queue_slots::bytes : 0)+
        (kntwr_army_samples::storage ? sizeof(kntwr_army_samples::Storage) : 0)+
        static_cast<U>(kntwr_army_solver::StorageBytes()); // solver workspace (allocated at kntwr_army_solver::Start, freed at Stop)
    ULONGLONG total=0;
    for(U i=KNTWR_MEM_LOCO_BYTES;i<=KNTWR_MEM_OTHER_BYTES;++i) total+=memoryWords[i];
    memoryWords[KNTWR_MEM_TOTAL_BYTES]=total>UINT32_MAX ? UINT32_MAX : static_cast<U>(total);
}
void RetireBudgetOwned() {
    const U stopped=static_cast<U>(Load(&budgetDisabledMask));
    if(!stopped || budgetRetired || _InterlockedCompareExchange(&budgetReleasePending,2,1)!=1) return;
    if(Load(&tickOwner)) { _InterlockedExchange(&budgetReleasePending,1); return; }
    // Owned publication may retire, but the native-audit fallback remains the
    // sole full-identity route after the VA latch. Its arena is not reclaimable
    // until this world is destroyed or a low-domain detach has drained.
    memoryWords[KNTWR_MEM_RELEASED_LOCO_BYTES]=kntwr_loco::StorageBytes();
    memoryWords[KNTWR_MEM_RELEASED_COLLIDE_BYTES]=0;
    if(collideSafetyReady) kntwr_collide::RetireToOwnerAudit();
    if((stopped&KNTWR_LOCO) && locoRunning) {
        kntwr_loco::Stop(); locoRunning=false; locoSampleReady=false;
    }
    budgetRetired=true;
    _InterlockedExchange(&budgetReleasePending,0);
    memoryWords[KNTWR_MEM_BUDGET_RELEASE_PENDING]=0;
    ++memoryWords[KNTWR_MEM_BUDGET_RELEASES];
    SampleMemoryStorage();
    StateBegin(); PublishMemory(); StateEnd();
}
kntwr_collide::Binding CollisionBinding() {
    kntwr_collide::Binding binding={delta,&ntw_pool_dispatch,Address(&pool),config.workers};
    if ((config.enabled_mask&KNTWR_LOCO) && (config.loco_flags&KNTWR_LOCO_GRID))
        binding.read_grid=&kntwr_loco::ReadGridForCollision;
    binding.contact_mode=(config.collide_flags&KNTWR_COLLIDE_CONTACT_WORKERS) ? kntwr_contact::ModeWorkers : kntwr_contact::ModeOff;
    return binding;
}
bool RecoveryBudget(U reservation) {
    ULONGLONG available=0, hole=0;
    if(!SampleVirtualMemory(true,&available,&hole)) {
        recovery.error=memoryWords[KNTWR_MEM_ERROR]; return false;
    }
    if(!RecoveryHeadroom(available,hole,reservation)) {
        recovery.error=KNTWR_ERROR_VA_BUDGET; return false;
    }
    return RecoveryWorld();
}
bool StartLoco(bool recovering) {
    kntwr_loco::Binding binding={};
    binding.image_delta=delta;
    binding.wrap_clone=clones.entries[KNTWR_CLONE_LOCO_WRAP];
    binding.move_clone=clones.entries[KNTWR_CLONE_LOCO_MOVE];
    binding.selector_clone=clones.entries[KNTWR_CLONE_LOCO_SELECT];
    binding.class_wrap_clone=clones.entries[KNTWR_CLONE_LOCO_CLASS_WRAP];
    binding.use_clone=(config.loco_flags&KNTWR_LOCO_CLONE)!=0;
    binding.clone_bytes=KNTWR_LOCO_CLONE_BYTES;
    binding.use_parallel=(config.loco_flags&KNTWR_LOCO_PARALLEL)!=0;
    binding.use_quiet=(config.loco_flags&KNTWR_LOCO_QUIET)!=0;
    binding.use_owned_services=(config.loco_flags&KNTWR_LOCO_OWNED_SERVICES)!=0;
    binding.no_stall_sampling=!kntwr_attribution::enabled;
    binding.use_grid=(config.loco_flags&KNTWR_LOCO_GRID)!=0;
    binding.grid_incremental=(config.loco_flags&KNTWR_LOCO_GRID_INCREMENTAL)!=0;
    binding.use_cw_workers=(config.loco_flags&KNTWR_LOCO_CW_WORKERS)!=0;
    binding.dispatch=&ntw_pool_dispatch;
    binding.pool=Address(&pool);
    binding.workers=config.workers;
    binding.capture_at_tick=&CaptureAtTick;
    if (!kntwr_loco::Start(binding)) {
        if(recovering) recovery.error=0xCA180001u;
        else RecordError(ModuleError,KNTWR_LOCO);
        return false;
    }
    locoRunning=true;
    if(!recovering) locoSampleReady=true;
    if (!binding.use_owned_services && !binding.use_grid) return true;
    const U reservation=kntwr_loco::EstimateActivationBytes(recovering ? recovery.capacity : activationCapacity);
    if(reservation==UINT32_MAX) {
        if(recovering) recovery.error=0xCA180002u;
        else RecordError(StorageError,KNTWR_LOCO);
        return false;
    }
    if(!recovering) return VirtualBudget(reservation);
    // The activation estimate omits scene, catalog and worker scratch. Their last
    // measured costs supplement today's slot/grid estimate until the post-check.
    ULONGLONG need=reservation;
    for(U i=KNTWR_MEM_LOCO_SCENE_BYTES;i<=KNTWR_MEM_LOCO_ENV_SCRATCH_BYTES;++i)
        if(i!=KNTWR_MEM_LOCO_PARTICIPANTS_BYTES) need+=memoryWords[i];
    if(need>UINT32_MAX) { recovery.error=KNTWR_ERROR_VA_BUDGET; return false; }
    return RecoveryBudget(static_cast<U>(need));
}
bool ActivateLoco(const kntwr_workload::Capacity& capacity) {
    return !(config.loco_flags&(KNTWR_LOCO_OWNED_SERVICES|KNTWR_LOCO_GRID)) ||
        kntwr_loco::ActivateOwned(reinterpret_cast<void*>(world.model),capacity);
}
bool CaptureRecoveryCapacity(kntwr_workload::Capacity& capacity) {
    // The running audit may grow while the monitor prepares private LOCO storage.
    // Never replace its live capacity with a speculative or failed capture.
    const auto live=activationCapacity;
    bool ready=false;
    CaptureWorkload(&ready);
    capacity=activationCapacity;
    activationCapacity=live;
    if(!ready) { recovery.error=memoryWords[KNTWR_MEM_ERROR]; return false; }
    if(config.enabled_mask&KNTWR_COLLIDE) {
        capacity.primary=(std::max)(capacity.primary,live.primary);
        capacity.records=(std::max)(capacity.records,live.records);
        capacity.cells=(std::max)(capacity.cells,live.cells);
        capacity.memberships=(std::max)(capacity.memberships,live.memberships);
        capacity.pairs=kntwr_collide::CandidateCountBound(capacity.primary,capacity.records);
    }
    return true;
}
void PrepareRecovery(void*) {
    if(!CaptureRecoveryCapacity(recovery.capacity) || !RecoveryBudget(memoryWords[KNTWR_MEM_RELEASED_LOCO_BYTES])) return;
    recovery.prepared=!(config.enabled_mask&KNTWR_LOCO) || StartLoco(true);
}
void CommitRecovery(void*) {
    kntwr_workload::Capacity current{};
    if(!CaptureRecoveryCapacity(current)) return;
    const auto& capacity=recovery.capacity;
    if(current.primary>capacity.primary || current.records>capacity.records ||
       current.cells>capacity.cells || current.memberships>capacity.memberships) {
        recovery.error=ERROR_RETRY; return;
    }
    if(config.enabled_mask&KNTWR_COLLIDE) {
        if(!kntwr_collide::ResumeFromOwnerAudit(reinterpret_cast<void*>(world.army),CollisionBinding(),
                                               capacity,&RecoveryBudget)) {
            if(!recovery.error) recovery.error=0xCA180003u;
            return;
        }
        collideSampleReady=collideSafetyReady=true;
    } else if(!RecoveryBudget(0)) return;
    activationCapacity=capacity;
    PublishCapacity();
    locoSampleReady=locoRunning;
    budgetRetired=false;
    memoryWords[KNTWR_MEM_BUDGET_DISABLED_MASK]=0;
    recovery.committed=true;
    _InterlockedExchange(&budgetDisabledMask,0);
}
void RecoverBudgetOwned() {
    vaRecoveryStreak=0;
    recovery={generation,kntwr_state.tick,WordOrZero(world.model+0xA4),
        WordOrZero(world.model+0xA8),WordOrZero(world.model+0xC0)};
    if(CaptureAtTick(&PrepareRecovery,nullptr) && recovery.prepared) {
        // Large allocations, prefaults and participant preparation stay on the
        // monitor. Until commit, both stage gates still select native/audit.
        if(!locoRunning || ActivateLoco(recovery.capacity)) {
            if(CaptureAtTick(&CommitRecovery,nullptr) && recovery.committed) return;
        } else {
            U load[kntwr_loco::OwnedLoadWordCount]{};
            kntwr_loco::SampleOwnedLoad(load);
            recovery.error=load[kntwr_loco::OwnedLoadException] ? load[kntwr_loco::OwnedLoadException] :
                0xCA181000u|load[kntwr_loco::OwnedLoadFailureReason];
        }
    }
    if(locoRunning) { kntwr_loco::Stop(); locoRunning=false; }
    vaRetryAfter=GetTickCount64()+10000;
    if(WaitForSingleObject(stopEvent,0)==WAIT_TIMEOUT) {
        ++memoryWords[KNTWR_MEM_BUDGET_REFUSALS];
        memoryWords[KNTWR_MEM_ERROR]=recovery.error ? recovery.error : ERROR_RETRY;
    }
}
bool StartModules() {
    armyUnitEntry=clones.entries[KNTWR_CLONE_ARMY_UNIT];
    const bool slots=(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS)!=0;
    if(slots && !VirtualBudget(kntwr_army_queue_slots::bytes)) return false;
    if(!kntwr_army_queue_slots::Start(delta,slots,clones.entries[KNTWR_CLONE_SOLVER_57AFC0])) {
        RecordError(StorageError,KNTWR_ARMY_QUEUE_SLOTS); return false;
    }
    const bool samples=(config.scheduling_flags&KNTWR_ARMY_SAMPLES)!=0;
    kntwr_army_queue_slots::limited=samples && slots && (config.army_solver_flags&KNTWR_ARMY_QUEUE_PACK);
    if(samples && !VirtualBudget(sizeof(kntwr_army_samples::Storage))) return false;
    if(!kntwr_army_samples::Start(delta,samples)) { RecordError(StorageError,KNTWR_ARMY_SAMPLES); return false; }
    kntwr_army_samples::batch=samples && slots;
    kntwr_army_samples::reads=kntwr_army_samples::batch;
    kntwr_army_samples::stageRows=kntwr_army_samples::batch;
    kntwr_army_samples::compact=samples;
    kntwr_army_samples::terminalCursor=samples;
    kntwr_army_samples::bidCache=samples;
    kntwr_army_samples::regeneration=samples;
    kntwr_unit_phases::generation::objectives=kntwr_army_samples::regeneration && kntwr_army_samples::bidCache &&
        kntwr_unit_phases::widened;
    kntwr_army_samples::steep=samples;
    kntwr_army_samples::projected=samples;
    kntwr_army_samples::jointSeed=samples;
    kntwr_army_samples::settled=false;
    kntwr_army_samples::destinations=samples && slots && (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO);
    kntwr_army_samples::ringMoves=kntwr_army_samples::destinations;
    kntwr_army_samples::farMoves=kntwr_army_samples::ringMoves;
    kntwr_army_samples::lazyMoves=kntwr_army_samples::ringMoves && kntwr_army_samples::batch;
    kntwr_army_samples::bursts=samples && slots && (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO);
    kntwr_army_queue_slots::solverRows={samples ?
        &ntw_pool_dispatch : nullptr,Address(&pool)};
    if(slots || samples) {
        const bool solver=(config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO)!=0;
        armyUnitEntry=kntwr_unit_phases::Start(armyUnitEntry,delta,solver ? clones.entries[KNTWR_CLONE_SOLVER_581AE0] : 0,
            slots ? &kntwr_army_queue_slots::Generate : nullptr,slots ? FnAddress(&kntwr_army_queue_slots::Forced) : 0,
            samples && slots ? FnAddress(&kntwr_army_queue_slots::Distance) : 0,
            samples && slots && solver ?
                clones.entries[KNTWR_CLONE_SOLVER_617510] : 0);
        if(!armyUnitEntry) { RecordError(CloneError,KNTWR_CLONE_ARMY_UNIT); return false; }
        if(kntwr_unit_phases::bids::entry) siteCallees[38]=kntwr_unit_phases::bids::entry;
    }
    const U mask=config.enabled_mask&~static_cast<U>(Load(&budgetDisabledMask));
    const U poolMask=KNTWR_PATH|KNTWR_BALLISTICS|KNTWR_VISUAL|KNTWR_COLLIDE|KNTWR_LOCO|KNTWR_SOLDIER_TAIL;
    const bool needPool=(config.enabled_mask&poolMask) || slots || samples;
    const ULONGLONG stacks=(needPool ? static_cast<ULONGLONG>(config.workers)*defaultStackBytes : 0)+
        ((mask&KNTWR_AI_ASYNC) ? 1u<<20 : 0);
    if(!VirtualBudget(stacks)) return false;
    if (mask&KNTWR_SOLDIER_TAIL) kntwr_soldier_tail::Reset();
    if ((mask & KNTWR_AI_ASYNC) && !AiStart()) return false;
    if (needPool && !StartPool()) return false;
    kntwr_avoidance::Reset(delta,Address(&pool),poolReady ? pool.workers : 0,(config.enabled_mask&kSimulation)!=0);
    kntwr_avoidance::EnableGroups();
    kntwr_avoidance::EnableCombat();
    if (config.va_watch_flags & KNTWR_ARMY_SOLVER_MEMO) {
        const bool wide=kntwr_army_queue_slots::solverRows.dispatch!=nullptr;
        if (!VirtualBudget(wide ? ntw_solver::TargetWorkspaceBytes() : ntw_solver::WorkspaceBytes())) return false;
        const kntwr_army_solver::Binding binding={delta,kntwr_army_solver::ModeMemo,
            clones.entries[KNTWR_CLONE_SOLVER_18F0A00],clones.entries[KNTWR_CLONE_SOLVER_5373F0],
            clones.entries[KNTWR_CLONE_SOLVER_555CA0],&tickOwner,&epochMask,kRouted,
            (config.army_solver_flags&KNTWR_ARMY_QUEUE_PACK)!=0,samples,true,true,samples,samples};
        const bool settled=samples && slots;
        if(settled && !VirtualBudget(kntwr_army_solver::SettledBytes(config.workers))) return false;
        if (!kntwr_army_solver::Start(binding)) {
            RecordError(ModuleError,KNTWR_ARMY_SOLVER_MEMO);
            return false;
        }
        if(settled && !kntwr_army_solver::StartSettled(config.workers)) {
            RecordError(StorageError,KNTWR_ARMY_SOLVER_MEMO); return false;
        }
        kntwr_army_samples::settled=settled;
        kntwr_army_samples::issue=settled && kntwr_army_samples::batch;
    }
    if (config.enabled_mask & KNTWR_COLLIDE) {
        if (!kntwr_collide::Start(CollisionBinding())) { RecordError(ModuleError,KNTWR_COLLIDE); return false; }
        collideSampleReady=true;
        if (!(mask&KNTWR_COLLIDE)) kntwr_collide::RetireToOwnerAudit();
    }
    if (mask & KNTWR_COLLIDE) {
        const U reservation=kntwr_collide::EstimateActivationBytes(activationCapacity);
        if(reservation==UINT32_MAX) { RecordError(StorageError,KNTWR_COLLIDE); return false; }
        if(!VirtualBudget(reservation)) return false;
        if(!kntwr_collide::Activate(reinterpret_cast<void*>(world.army),activationCapacity)) {
            RecordError(ModuleError,KNTWR_COLLIDE); return false;
        }
        collideSafetyReady=true;
    }
    if (mask & KNTWR_LOCO) {
        if(!StartLoco(false)) return false;
        if(!ActivateLoco(activationCapacity)) {
            if (WaitForSingleObject(stopEvent,0)!=WAIT_OBJECT_0) RecordError(ModuleError,KNTWR_LOCO);
            return false;
        }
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
    if (config.enabled_mask & KNTWR_FORMATION) {
        const U tables[]={0x13239b0,0x13239f0,0x1323a30,0x1323a70,0x1323ab0,0x1323af0};
        for (U table:tables) AddSlot(table+4,0x581200,clones.entries[KNTWR_CLONE_FORM_COMMAND]);
    } else if(config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) AddSlot(0x13239F4,0x581200,FnAddress(&RelayoutGate));
    if (config.enabled_mask & (kSimulation|KNTWR_PROFILE)) AddSlot(0x132e954,0x5cc390,clones.entries[KNTWR_CLONE_TASK]);
    if ((config.enabled_mask & KNTWR_PROFILE) || (config.ai_prepass_flags & KNTWR_AI_POLY))
        AddSlot(0x133e2dc,0x702bb0,FnAddress(&WalkStateGate));
    if (config.va_watch_flags & KNTWR_ARMY_SOLVER_MEMO) {
        AddSlot(0x1325474,0x581ae0,FnAddress(&SolverRoute2Gate));
        AddSlot(0x1331e74,0x617510,FnAddress(&SolverRoute1Gate));
        AddSlot(0x1332110,0x611cf0,FnAddress(&SolverRoute1bGate));
    }
    if (config.ai_prepass_flags & KNTWR_AI_POLY) AddSlot(0x13376fc+4*16,0x6a95a0,FnAddress(&PsObserverGate));
    // --ai-record-test*: the alternate delegate class 0x13376AC, slot 16 (0x13376EC = 0x6A99E0), routed on the planner thread into PS_6A99E0.
    if (config.ai_prepass_flags & KNTWR_AI_RECORD_TEST) AddSlot(0x13376ac+4*16,0x6a99e0,FnAddress(&PsAltObserverGate));
    if (config.ai_ctrl_flags & KNTWR_AI_CLAIM_ONCE)
        AddSlot(kntwr_claim_once::kFallbackSlot,kntwr_claim_once::kFallbackOriginal,FnAddress(&kntwr_claim_once::Gate));
    if ((config.ai_ctrl_flags & KNTWR_AI_TARGET_CULL) || (config.enabled_mask & (KNTWR_CAVALRY_ORBIT|KNTWR_SOLDIER_TAIL)))
        AddSlot(kntwr_retarget_jitter::kVtableSlot,kntwr_retarget_jitter::kThunk,FnAddress(&NodeStepGate));
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) {
        AddSlot(0x132ba04 + 0x188, 0x5dd450, FnAddress(&CavalryMoveGate));
        AddSlot(0x132ba04 + 0x110, 0x5dcde0, FnAddress(&CavalryCombatGate));
        AddSlot(0x132ba04 + 0x118, 0x5dce70, FnAddress(&CavalryGoGate));
        AddSlot(0x1324080, 0x529d80, FnAddress(&CavalryAttackRowDtorGate)); // attack-row dtor slot 0: retained-intent observation
    }
    if (config.enabled_mask & KNTWR_BRAIN)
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
    return true;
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
    const bool active=Load(&enabled)!=0;
    const ULONGLONG deadline=GetTickCount64()+(active ? 1000u : kActivationCaptureTimeoutMs);
    bool completed=false;
    for (;;) {
        const LONG state=Load(&activationCapture.state);
        if (state==3) { completed=true; break; }
        if (state==1 && (GetTickCount64()>=deadline || WaitForSingleObject(stopEvent,0)==WAIT_OBJECT_0 ||
                         !BoundModel(world.model) || (active && (Load(&worldDestruction)!=WorldIntact ||
                         WordOrZero(world.model+0xB0)!=world.army))) &&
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
        (records ? sizeof(bal_record)*kProjectileCapacity : 0)+kntwr_unit_neighbors::StorageBytes();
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
    if(vaRecoveryStreak>=3 && Load(&enabled) && budgetRetired) RecoverBudgetOwned();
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
    if(kntwr_attribution::enabled) remainderTiming::Snapshot(kntwr_state.tick_remainder_words);
    kntwr_avoidance::Snapshot(kntwr_state.avoidance_words,kntwr_state.avoidance_refusal_words,
                              kntwr_state.avoidance_tracker_words,kntwr_state.group_words);
    static_assert(sizeof(kntwr_avoidance::CombatTotals)==(KNTWR_CONTACT_BATCH_WORDS-9)*sizeof(U));
    memcpy(const_cast<U*>(kntwr_state.contact_batch_words)+9,&kntwr_avoidance::combatTotals,sizeof(kntwr_avoidance::CombatTotals));
    for (U i=0;i<64;++i) kntwr_state.planner_words[i]=plannerWords[i];
    if(kntwr_attribution::enabled)
        for (U i=0;i<3;++i) plannerWalkWords[12+i]=kntwr_walk_memo::counters[1+i];
    for (U i=0;i<16;++i) kntwr_state.planner_walk_words[i]=plannerWalkWords[i];
    for (U i=0;i<16;++i) kntwr_state.ai_words[i]=aiWords[i];
    for (U i=0;i<32;++i) kntwr_state.ai_extra_words[i]=aiExtra[i];
    for (U i=0;i<8;++i) kntwr_state.ai_slice_words[i]=aiSliceWords[i];
    for (U i=0;i<2;++i) kntwr_state.ai_slice_site_words[i]=aiSliceSiteWords[i];
    for (U i=0;i<KNTWR_AI_COMPLETION_WORDS;++i) kntwr_state.ai_completion_words[i]=aiCompletionWords[i];
    for (U i=0;i<KNTWR_PLANNER_TAIL_WORDS;++i) kntwr_state.planner_tail_words[i]=kntwr_planner_tail::words[i];
    kntwr_state.ai_slice_words[AsParked]=0; // no OS suspension, including while idle
    kntwr_state.ai_slice_words[AsThread]=aiThreadId;
    for (U i=0;i<KNTWR_BRAIN_WORDS;++i) kntwr_state.brain_words[i]=brainWords[i];
    for (U i=0;i<KNTWR_BRAIN_STATE_WORDS;++i) kntwr_state.brain_state_words[i]=brainStateWords[i];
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
        if ((config.collide_flags&KNTWR_COLLIDE_CONTACT_WORKERS) && collideSampleReady)
            kntwr_contact::Sample(contactWords);
        for (U i=0;i<KNTWR_COLLIDE_CONTACT_WORDS;++i) kntwr_state.collide_contact_words[i]=contactWords[i];
        U locoWords[KNTWR_LOCO_WORDS]={}, locoGateWords[KNTWR_LOCO_GATE_WORDS]={};
        U locoServiceWords[KNTWR_LOCO_SERVICE_WORDS]={};
        U locoGridWords[KNTWR_LOCO_GRID_WORDS]={}, locoParallelWords[KNTWR_LOCO_PARALLEL_WORDS]={};
        U locoOwnedWords[KNTWR_LOCO_OWNED_WORDS]={};
        U locoOwnedDetailWords[KNTWR_LOCO_OWNED_DETAIL_WORDS]={};
        U locoOwnedPhaseWords[KNTWR_LOCO_OWNED_PHASE_WORDS]={};
        U locoStoreWords[KNTWR_LOCO_STORE_WORDS]={};
        U locoTickPassWords[KNTWR_LOCO_TICK_PASS_WORDS]={};
        U locoFusionWords[KNTWR_LOCO_FUSION_WORDS]={};
        U locoRepeatWords[KNTWR_LOCO_REPEAT_WORDS]={};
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
        U locoCwWords[KNTWR_LOCO_CW_WORDS]={};
        U locoGridBuildWords[KNTWR_LOCO_GRID_BUILD_WORDS]={};
        static_assert(kntwr_loco::GridBuildWordCount==KNTWR_LOCO_GRID_BUILD_WORDS, "loco grid build status word contract");
        static_assert(kntwr_loco::WordCount==KNTWR_LOCO_WORDS, "loco status word contract");
        static_assert(kntwr_loco::GateWordCount==KNTWR_LOCO_GATE_WORDS, "loco all-gates status word contract");
        static_assert(kntwr_loco::ServiceWordCount==KNTWR_LOCO_SERVICE_WORDS, "loco service timing status word contract");
        static_assert(kntwr_loco::GridWordCount==KNTWR_LOCO_GRID_WORDS, "loco grid status word contract");
        static_assert(kntwr_loco::GridV2WordCount==KNTWR_LOCO_GRID_V2_WORDS, "loco grid v2 status word contract");
        static_assert(kntwr_loco::CwWordCount==KNTWR_LOCO_CW_WORDS, "loco class-wrapper status word contract");
        static_assert(kntwr_loco::ParallelWordCount==KNTWR_LOCO_PARALLEL_WORDS, "loco parallel status word contract");
        static_assert(kntwr_loco::OwnedWordCount==KNTWR_LOCO_OWNED_WORDS, "loco owned-service status word contract");
        static_assert(kntwr_loco::OwnedDetailWordCount==KNTWR_LOCO_OWNED_DETAIL_WORDS, "loco owned-service detail status word contract");
        static_assert(kntwr_loco::OwnedPhaseWordCount==KNTWR_LOCO_OWNED_PHASE_WORDS, "loco owned phase status word contract");
        static_assert(kntwr_loco::StoreWordCount==KNTWR_LOCO_STORE_WORDS, "loco store status word contract");
        static_assert(kntwr_loco::TickPassWordCount==KNTWR_LOCO_TICK_PASS_WORDS, "loco tick pass status word contract");
        static_assert(kntwr_loco::FusionWordCount==KNTWR_LOCO_FUSION_WORDS, "loco fusion status word contract");
        static_assert(kntwr_loco::RepeatWordCount==KNTWR_LOCO_REPEAT_WORDS, "loco repeat status word contract");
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
            kntwr_loco::SampleClassWrapper(locoCwWords);
            kntwr_loco::SampleGridBuild(locoGridBuildWords);
            kntwr_loco::SampleParallel(locoParallelWords);
            kntwr_loco::SampleOwned(locoOwnedWords);
            kntwr_loco::SampleOwnedDetails(locoOwnedDetailWords);
            kntwr_loco::SampleOwnedPhase(locoOwnedPhaseWords,locoStoreWords,locoTickPassWords,locoFusionWords,locoRepeatWords,locoGridMapWords);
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
        for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=locoOwnedWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=locoOwnedDetailWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=locoOwnedPhaseWords[i];
        for (U i=0;i<KNTWR_LOCO_STORE_WORDS;++i) kntwr_state.loco_store_words[i]=locoStoreWords[i];
        for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=locoTickPassWords[i];
        for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=locoFusionWords[i];
        for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=locoRepeatWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_MAP_WORDS;++i) kntwr_state.loco_grid_map_words[i]=locoGridMapWords[i];
        for (U i=0;i<KNTWR_LOCO_TAIL_WORDS;++i) kntwr_state.loco_tail_words[i]=locoTailWords[i];
        for (U i=0;i<KNTWR_LOCO_STALL_WORDS;++i) kntwr_state.loco_stall_words[i]=locoStallWords[i];
        for (U i=0;i<KNTWR_LOCO_CLOCK_WORDS;++i) kntwr_state.loco_clock_words[i]=locoClockWords[i];
        for (U i=0;i<KNTWR_LOCO_WORST_WORDS;++i) kntwr_state.loco_worst_words[i]=locoWorstWords[i];
        for (U i=0;i<KNTWR_LOCO_STEADY_WORDS;++i) kntwr_state.loco_steady_words[i]=locoSteadyWords[i];
        for (U i=0;i<KNTWR_LOCO_GROUND_WORDS;++i) kntwr_state.loco_ground_words[i]=locoGroundWords[i];
        for (U i=0;i<KNTWR_LOCO_MOTION_WORDS;++i) kntwr_state.loco_motion_words[i]=locoMotionWords[i];
        for (U i=0;i<KNTWR_LOCO_STREAM_WORDS;++i) kntwr_state.loco_stream_words[i]=locoStreamWords[i];
        for (U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) kntwr_state.loco_owned_load_words[i]=locoOwnedLoadWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) kntwr_state.loco_grid_v2_words[i]=locoGridV2Words[i];
        for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=locoCwWords[i];
        for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=locoGridBuildWords[i];
    }
    SnapshotArmySolver();
    SnapshotBrainRow();
    SnapshotAiCtrl();
    for (U i=0;i<KNTWR_POSE_GROUP_PEAK;++i) kntwr_state.visual_words[i]=visualWords[i];
    kntwr_arena_release::SamplePose(kntwr_state.visual_words);
    PublishAllocatorStatus();
    kntwr_arena_release::Sample(const_cast<U*>(kntwr_state.arena_words));
    if (config.va_watch_flags&KNTWR_ALLOC_FIX) kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words);
    StateEnd();
    RetireBudgetOwned();
}
bool StopModules() {
    const ULONGLONG deadline=DrainDeadline();
    while (Load(&tickOwner) || Load(&visualOwner)) {
        if (GetTickCount64()>=deadline) { RecordError(StopTimeout,0); return false; }
        Sleep(1);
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
    SampleCounters();
    kntwr_unit_phases::Stop();
    kntwr_army_queue_slots::Stop();
    kntwr_army_samples::Stop();
    kntwr_collide::Stop(); // tick owner and every synchronous solver dispatch have drained; counters retained
    collideSafetyReady=false;
    kntwr_army_regroup::Stop();
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) {
        // The flush detour must be gone before the adapter state it publishes is discarded: the detour calls
        // kntwr_cavalry::ObserveFlush on any thread. A refused removal leaves the detour live, so the adapter
        // state stays resident (fail closed: this stop reports failure and a later stop retries the removal).
        if (!kntwr_cavalry_intent_hook::Installed() || kntwr_cavalry_intent_hook::Remove())
            kntwr_cavalry::Reset();
        else { RecordError(SlotConflict,0x542ae0u); all=false; }
    }
    if (!kntwr_army_solver::Stop()) { RecordError(SlotConflict,0x57b021u); all=false; } // same drain: the final counters stay published; a refused restore of the 57B000 call site fails this stop closed
    if (config.va_watch_flags&KNTWR_ALLOC_FIX) {
        kntwr_alloc_census::ReclaimTick(world.model);
        StateBegin();
        kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words);
        StateEnd();
    }
    if (locoRunning) { kntwr_loco::Stop(); locoRunning=false; } // the single participant is the drained tick owner; final counters stay sampled
    if (all && poolOwned) {
        kntwr_pool_observer::Pool(&pool,false);
        poolReady=false;
        const U error=ntw_pool_shutdown(&pool);
        if (error) { RecordError(PoolError,error); all=false; }
        else poolOwned=false;
    }
    PublishPoolBusy();
    return all;
}
__declspec(noreturn) void NativeViewFailure(U detail) {
    RecordError(ModuleError,detail);
    SampleMemoryStorage();
    StateBegin(); PublishMemory(); StateEnd();
    Phase(KNTWR_FAILED);
    BattleFail(detail);
}
bool Deactivate() {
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
    _InterlockedExchange(&enabled,0);
    kntwr_timer_stream::Stop();
    Phase(KNTWR_RESTORING);
    bool ok=true;
    if (!AiDrain() || !RemoveTickRoute()) return false;
    for (U i=slotCount;i;--i)
        if ((slots[i-1].owned || slots[i-1].protectionDirty) && !SwapSlot(slots[i-1],false)) {
            ok=false;
        }
    if (!StopModules()) ok=false;
    kntwr_poly::Release(); // --ai-poly*: slots are restored and the AI worker drained; a thread somehow still inside keeps its buffer (Release never frees an in-flight evaluation)
    // Keep the old generation identity/provider through the joined-world
    // boundary until external native callbacks have returned as well.
    const ULONGLONG queryDeadline=DrainDeadline();
    while(ok && !CapacityCallsQuiet()) {
        if(GetTickCount64()>=queryDeadline) {
            RecordError(StopTimeout,0xCA170001u);
            ok=false; break;
        }
        Sleep(1);
    }
    if (ok) {
        // Native query frames, AI and tick dispatches have all drained. A
        // later battle can reuse even the same manager and bitmap addresses.
        if(!sameLive && InterlockedCompareExchangePointer(&kntwr_query_identity::manager,nullptr,nullptr)==
           reinterpret_cast<void*>(world.army)) kntwr_query_identity::Stop();
        siteCallees[6]=V(0x585d10); // drained: no dispatcher remains bound outside an active generation
        siteCallees[5]=V(0x57dc30);
        siteCallees[33]=V(0x7C8BD0);
        siteCallees[38]=V(0x7DB360);
        siteCallees[13]=V(0x531af0);
        siteCallees[18]=clones.entries[KNTWR_CLONE_ARMY_UPDATE];
        siteCallees[101]=siteCallees[103]=V(0x581f30);
        kntwr_army_loss::ResetSnapshot();
        world={};
        _InterlockedExchange(&worldDestruction,WorldIntact);
        if(!sameLive) {
            capacityWords[KNTWR_CAP_PRIMARY_LAST]=capacityWords[KNTWR_CAP_SECONDARY_LAST]=0;
            capacityWords[KNTWR_CAP_WORK_LAST]=capacityWords[KNTWR_CAP_NEXT_SERIAL_LAST]=0;
        }
        StateBegin(); kntwr_state.root=0; kntwr_state.model=0; kntwr_state.active_mask=0; StateEnd();
    }
    return ok;
}
void ConfigureTimerRoutes() {
    U routes[KNTWR_TIMED_SITES]{};
    const bool installed=Load(&tickRouteInstalled)!=0;
    if(installed) {
        for(U i=0;i<KNTWR_PROFILE_SITE_COUNT;++i) routes[i]=1;
        routes[5]=(config.enabled_mask&KNTWR_COLLIDE) ? 5u : 1u;
        routes[6]=(config.enabled_mask&KNTWR_SOLDIER_TAIL) ? 25u : 1u;
        routes[13]=(config.enabled_mask&KNTWR_LOCO) ? 7u : 1u;
        routes[18]=((config.scheduling_flags&KNTWR_ARMY_SAMPLES) || (config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS)) ? 9u : 1u;
        const bool async=(config.enabled_mask&KNTWR_AI_ASYNC)!=0;
        const bool poly=(config.ai_prepass_flags&KNTWR_AI_POLY)!=0;
        routes[34]=async ? 13u : 12u;
        if(async && !poly) for(U i=40;i<=45;++i) routes[i]=0;
        else routes[44]=poly ? 19u : 18u;
        if (!(config.enabled_mask&KNTWR_BRAIN)) for(U i=46;i<=94;++i) routes[i]=0;
        // 23 identifies the installed bounds unit gate, not a parent/child relation.
        routes[101]=routes[103]=ArmyBoundsRoute()?23u:1u;
    }
    const U phases[3]={installed?20u:0u,installed?22u:0u,installed?21u:0u};
    kntwr_timer_stream::ConfigureRoutes(routes,phases,installed?1u:0u);
}
void PublishActivation() {
    SampleMemoryStorage();
    const U held=ModuleStorageBytes();
    ++generation;
    if (kntwr_capacity::active) kntwr_capacity_probe.generation=generation;
    _InterlockedExchange(&enabled,static_cast<LONG>(config.enabled_mask));
    ConfigureTimerRoutes();
    kntwr_timer_stream::Start(config);
    StateBegin(); kntwr_state.generation=generation;
    kntwr_state.active_mask=config.enabled_mask&~static_cast<U>(Load(&budgetDisabledMask));
    kntwr_state.phase=KNTWR_ACTIVE;
    kntwr_state.ai_slice_words[AsParked]=0; kntwr_state.ai_slice_words[AsThread]=aiThreadId;
    kntwr_state.visual_words[VwSlot]=visualWords[VwSlot];
    PublishAllocatorStatus();
    kntwr_state.storage_bytes=held;
    kntwr_state.retained_bytes=held+clones.allocation_bytes;
    PublishMemory();
    StateEnd();
    if (config.enabled_mask&KNTWR_PROFILE) kntwr_profile_set_active(true);
}
bool Activate(const World& candidate) {
    world=candidate;
    vaBreachStreak=vaRecoveryStreak=0; vaRetryAfter=0;
    _InterlockedExchange(&worldDestruction,WorldIntact);
    if(world.army && !kntwr_exclusion_identity::SetWorld(world.army)) {
        RecordError(CapacityError,0xCA150004u); return false;
    }
    if(!TryCapacityManager(world.army,0,0)) {
        RecordError(CapacityError,0xCA170002u); return false;
    }
    // The planner site is timed through SiteCall34 either way; only its callee changes with the feature.
    aiPlannerClone=clones.entries[KNTWR_CLONE_PLANNER];
    siteCallees[kPlannerSite]=(config.enabled_mask&KNTWR_AI_ASYNC) ? FnAddress(&PlannerGate) : aiPlannerClone;
    // The controller clone calls the rebuild clone directly. Configure geometry before its first batch.
    const U aiCtrl=config.ai_ctrl_flags&KNTWR_AI_CTRL_MODE_MASK;
    kntwr_ai_ctrl_geometry::Reset();
    const bool memo=aiCtrl==KNTWR_AI_CTRL_MODE_MASK;
    kntwr_ai_ctrl_geometry::ScoreTerms(true);
    kntwr_ai_ctrl_geometry::ScoreRange(memo);
    const U scorer=kntwr_ai_ctrl_geometry::Scorer(clones.entries[KNTWR_CLONE_AI_CTRL_SCORER],memo,
        clones.entries[KNTWR_CLONE_AI_CTRL_ASSIGN]);
    kntwr_ai_ctrl::Reset(aiCtrl,delta,scorer);
    kntwr_ai_ctrl::ShareRoster(memo);
    kntwr_ai_ctrl_geometry::Configure((aiCtrl&KNTWR_AI_CTRL_GEOMETRY)!=0);
    siteCallees[33]=aiCtrl ? clones.entries[KNTWR_CLONE_AI_CONTROLLER] : V(0x7C8BD0);
    // Configure the kernel before publishing the walk slots and timed site 44.
    {
        const bool poly=(config.ai_prepass_flags&KNTWR_AI_POLY)!=0;
        kntwr_poly::Configure(reinterpret_cast<kntwr_poly::Native>(V(0x80dcf0)),
                              poly ? kntwr_poly::ModeLive : kntwr_poly::ModeOff);
        siteCallees[44]=poly ? FnAddress(&kntwr_poly::Gate) : FnAddress(&kntwr_walk_memo::kernel);
        // Record-test uses the TSC calibration copied from the polygon kernel.
        kntwr_record_test::Configure((config.ai_prepass_flags&KNTWR_AI_RECORD_TEST) ? kntwr_record_test::ModeLive : kntwr_record_test::ModeOff,
                                    clones.entries[KNTWR_CLONE_PS_6A99E0],V(0x6a99e0),kntwr_poly::words[31]);
    }
    {
        const kntwr_claim_once::Targets targets={V(kntwr_claim_once::kFallbackOriginal),V(kntwr_claim_once::kEligible),V(kntwr_claim_once::kClaim),V(kntwr_claim_once::kPost),
                                                V(kntwr_claim_once::kMemoState),V(kntwr_claim_once::kRecompute),V(kntwr_claim_once::kWorkingList),&PsScopeThread};
        kntwr_claim_once::Configure((config.ai_ctrl_flags&KNTWR_AI_CLAIM_ONCE) ? kntwr_claim_once::ModeOnce :
                                   kntwr_claim_once::ModeOff,targets);
    }
    {
        const bool cull=(config.ai_ctrl_flags&KNTWR_AI_TARGET_CULL)!=0;
        const U search=cull ? FnAddress(&kntwr_target_cull::Search) : V(kntwr_retarget_jitter::kSearch);
        const bool roster=(config.enabled_mask&KNTWR_SOLDIER_TAIL)!=0;
        const kntwr_retarget_jitter::Targets targets={V(kntwr_retarget_jitter::kValid),V(kntwr_retarget_jitter::kClear),
                                                     roster ? FnAddress(&kntwr_soldier_tail::NodeSearch) : search,
                                                     V(kntwr_retarget_jitter::kSecond),V(kntwr_retarget_jitter::kThird),V(kntwr_retarget_jitter::kAssign)};
        namespace tc=kntwr_target_cull;
        const tc::Targets cullTargets={V(tc::kSearch),V(tc::kFlagState),V(tc::kAlive),V(tc::kReach),V(tc::kScore),V(tc::kKindDist),V(tc::kSettings),
                                       V(tc::kScratch),V(tc::kGuard),V(tc::kTlsIndex),V(tc::kInitHeader),V(tc::kAtexit),V(tc::kAtexitArg),V(tc::kInitFooter),
                                       V(tc::kU32Table),V(tc::kMaxFloat)};
        tc::Configure(cull ? tc::ModeLive : tc::ModeOff,cullTargets);
        kntwr_retarget_jitter::Configure(targets);
        nodeStepClone=clones.entries[KNTWR_CLONE_STEP_676FD0]; nodeStepOriginal=V(kntwr_retarget_jitter::kThunk);
        nodeStepAction=nodeStepOriginal;
        if (roster) {
            kntwr_soldier_tail::BindNode(delta,nodeStepClone,search,&capacityQueryDepth,roster);
            nodeStepAction=nodeStepClone=FnAddress(&kntwr_soldier_tail::CombatStep);
        }
    }
    if (config.enabled_mask & KNTWR_CAVALRY_ORBIT) kntwr_cavalry::Bind(imageBase);
    // Site 6 (the ACTIVE clone's call of the entity loop 0x585D10) stays timed either way; only its callee changes with the feature.
    siteCallees[2]=clones.entries[KNTWR_CLONE_ARMIES];
    siteCallees[6]=(config.enabled_mask&KNTWR_SOLDIER_TAIL) ? FnAddress(&SoldierTailGate) : V(0x585d10);
    siteCallees[13]=(config.enabled_mask&KNTWR_LOCO) ? FnAddress(&LocoMoveGate) : V(0x531af0);
    siteCallees[18]=((config.scheduling_flags&KNTWR_ARMY_SAMPLES) || (config.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) ||
                     (config.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS)) ?
        FnAddress(&ArmyStageGate) : clones.entries[KNTWR_CLONE_ARMY_UPDATE];
    siteCallees[101]=siteCallees[103]=ArmyBoundsRoute() ? FnAddress(&PhaseUnitGate) : V(0x581f30);
    siteCallees[5]=FnAddress(&CollisionStageGate); // capacity safety is not an optional feature
    StateBegin(); kntwr_state.root=world.root; kntwr_state.model=world.model; kntwr_state.phase=KNTWR_ACTIVATING; StateEnd();
    if (!BuildSlots() || !InstallTickRoute() || !VirtualBudget(0,true) || !PrepareActivationWorkload() || !StartModules() ||
        !VirtualBudget(0,false,true)) {
        Deactivate();
        return false;
    }
    if (!tick_digest::Start(delta) || (tick_digest::Detailed() &&
        !tick_draws::Start(delta,world.model,clones,config.main_thread_id,&tickInProgress,&aiThreadId,pool))) {
        RecordError(SlotConflict,GetLastError());
        Deactivate();
        return false;
    }
    if ((config.army_solver_flags & KNTWR_UNIT_ORDER_TRACE) && !unit_orders::Start(delta,clones)) {
        RecordError(SlotConflict,unit_orders::refusal);
        Deactivate();
        return false;
    }
    // Cavalry retained intent: the 542AE0 flush entry detour goes in after the adapter Bind (its fixed atomic
    // publication/cancel state is the detour's only payload) and strictly before this activation exposes the
    // dtor slot or the cavalry epoch. A refusal (foreign bytes at the pinned entry) fails the activation closed.
    if ((config.enabled_mask & KNTWR_CAVALRY_ORBIT) && !kntwr_cavalry_intent_hook::Install(imageBase)) {
        RecordError(SlotConflict,0x542ae0u);
        Deactivate();
        return false;
    }
    SampleMemoryStorage();
    StateBegin();
    PublishMemory();
    // Selection metadata must be visible in the same publication as ACTIVE.
    SnapshotArmySolver();
    SnapshotBrainRow();
    SnapshotAiCtrl();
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
    for (U i=0;i<KNTWR_CONTACT_BATCH_WORDS;++i) kntwr_state.contact_batch_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PROJECTION_WORDS;++i) kntwr_state.collide_projection_words[i]=0;
    for (U i=0;i<KNTWR_ALLOC_CENSUS_WORDS;++i) kntwr_state.alloc_census_words[i]=0;
    if (config.va_watch_flags&KNTWR_ALLOC_FIX) kntwr_alloc_census::Snapshot(kntwr_state.alloc_census_words);
    for (U i=0;i<KNTWR_ARENA_WORDS;++i) kntwr_state.arena_words[i]=0;
    for (U i=0;i<KNTWR_OVERLAY_WORDS;++i) kntwr_state.overlay_words[i]=0;
    // Publish all LOCO row metadata with activation, not a later poll.
    if (locoRunning) {
        kntwr_loco::Sample(const_cast<U*>(kntwr_state.loco_words));
        kntwr_loco::SampleGates(const_cast<U*>(kntwr_state.loco_gate_words));
        kntwr_loco::SampleServices(const_cast<U*>(kntwr_state.loco_service_words));
        kntwr_loco::SampleGrid(const_cast<U*>(kntwr_state.loco_grid_words));
        kntwr_loco::SampleGridV2(const_cast<U*>(kntwr_state.loco_grid_v2_words));
        kntwr_loco::SampleClassWrapper(const_cast<U*>(kntwr_state.loco_cw_words));
        kntwr_loco::SampleGridBuild(const_cast<U*>(kntwr_state.loco_grid_build_words));
        kntwr_loco::SampleParallel(const_cast<U*>(kntwr_state.loco_parallel_words));
        kntwr_loco::SampleOwned(const_cast<U*>(kntwr_state.loco_owned_words));
        kntwr_loco::SampleOwnedDetails(const_cast<U*>(kntwr_state.loco_owned_detail_words));
        kntwr_loco::SampleOwnedPhase(const_cast<U*>(kntwr_state.loco_owned_phase_words),
                                    const_cast<U*>(kntwr_state.loco_store_words),
                                    const_cast<U*>(kntwr_state.loco_tick_pass_words),
                                    const_cast<U*>(kntwr_state.loco_fusion_words),
                                    const_cast<U*>(kntwr_state.loco_repeat_words),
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
        for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=0;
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
        for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=0;
        for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=0;
    }
    StateEnd();
    for (U i=0;i<slotCount;++i)
        if (!slots[i].owned && !SwapSlot(slots[i],true)) {
            Deactivate();
            return false;
        }
    if (!kntwr_arena_release::Start(imageBase,config.va_watch_flags,world.root,config.main_thread_id)) {
        RecordError(SlotConflict,0x1340aacu);
        Deactivate();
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
    PublishActivation();
    return true;
}
void CadenceReset() { cadence={}; }
void CadenceSample(U tick) {
    if(!kntwr_attribution::enabled) return;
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
void PublishImpostorStream() {
    static_assert(kntwr_frame_phases::ReuseWords==KNTWR_IMPOSTOR_STREAM_WORDS);
    StateBegin(); kntwr_frame_phases::ReuseSnapshot(kntwr_state.impostor_stream_words); StateEnd();
}
void PublishClothStream() {
    static_assert(kntwr_cloth_stream::Words==KNTWR_CLOTH_STREAM_WORDS);
    StateBegin(); kntwr_cloth_stream::Snapshot(kntwr_state.cloth_stream_words); StateEnd();
}
void PublishActorFrame() {
    static_assert(kntwr_actor_frame::Words==KNTWR_ACTOR_FRAME_WORDS);
    StateBegin(); kntwr_actor_frame::Snapshot(kntwr_state.actor_frame_words); StateEnd();
}
void PublishFarCull() {
    StateBegin(); kntwr_far_cull::Snapshot(kntwr_state.far_cull_words); StateEnd();
}
U DrainRenderGate(U (*removeGate)(),void (*publish)()) {
    U refused=removeGate();
    if (refused==ERROR_BUSY) {
        // Admission is closed. Leave peer threads running so callbacks can return.
        if (!renderDrainDeadline) renderDrainDeadline=requestedStopDeadline.load();
        if (!renderDrainDeadline) renderDrainDeadline=GetTickCount64()+kStopTimeoutMs;
        publish();
        while (refused==ERROR_BUSY && GetTickCount64()<renderDrainDeadline) {
            Sleep(1);
            if (GetTickCount64()>=renderDrainDeadline) break;
            refused=removeGate();
        }
    }
    publish();
    return refused;
}
void PublishEffects() {
    static_assert(kntwr_effect_erase::Words==KNTWR_EFFECT_ERASE_WORDS);
    static_assert(kntwr_effect_erase::CompactWords==KNTWR_EFFECT_COMPACT_WORDS);
    StateBegin();
    if (config.enabled_mask&KNTWR_EFFECT_ERASE) kntwr_effect_erase::Snapshot(kntwr_state.effect_erase_words);
    if (config.enabled_mask&KNTWR_EFFECT_COMPACT) kntwr_effect_erase::SnapshotCompact(kntwr_state.effect_compact_words);
    StateEnd();
}
void PublishRenderDiagnostics() {
    if (!(config.scheduling_flags & KNTWR_RENDER_DIAGNOSTICS)) return;
    StateBegin(); kntwr_render_diagnostics::Snapshot(kntwr_state.render_diagnostic_words); StateEnd();
}
DWORD WINAPI Monitor(void*) {
    if (!LoadEntries()) RecordError(MissingExport,0);
    if (!failure) BuildClones();
    if (!failure) PrepareArmyProjection();
    if(!failure && !kntwr_arena_release::StartObservers(imageBase,&NativeViewFailure,
            &OriginalSystemDestruction))
        RecordError(SlotConflict,KNTWR_ROOT_ENTRY_VA);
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
    if (!failure && !kntwr_army_loss::Install(imageBase)) RecordError(SlotConflict,kntwr_army_loss::kEntry);
    if (!failure && (config.va_watch_flags&KNTWR_MOUNTED_OFFICER)) {
        // --mounted-officer: the constructor clone is resident (BuildClones); redirect its single call now, before any battle loads.
        namespace mo=kntwr_mounted_officer;
        const mo::Targets targets={V(mo::kNative.alloc),V(mo::kNative.vecAlloc),V(mo::kNative.vecFree),V(mo::kNative.modelCtx),V(mo::kNative.animCtx),
                                   V(mo::kNative.pose),V(mo::kNative.ctor),V(mo::kNative.attach)};
        mo::Configure(targets);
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
        // A refusal leaves stock FilesPerRow untouched and is reported through WInstalled.
        (void)kntwr_drag_ladder_hook::Install(imageBase);
        PublishDragLadder();
    }
    if (!failure && (config.gameplay_flags&KNTWR_WOUNDED)) {
        // A refusal leaves the stock state commit untouched and is reported through WInstalled.
        (void)kntwr_wounded_hook::Install(imageBase,(config.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)>>KNTWR_WOUNDED_PCT_SHIFT);
        PublishWounded();
    }
    if (!failure) {
        // Terrain-analyser merge predicate fast rejection (always on, no switch): the displacement of the call at 0x62CA2B points at the guard, which answers only pairs the native
        // predicate provably rejects; restored at stop. A refusal (modified bytes) leaves the native call untouched.
        if (!kntwr_terrain_merge_guard::InstallRedirect(delta)) RecordError(SlotConflict,kntwr_terrain_merge_guard::kCallSite);
    }
    // A disabled generation must not retain the previous generation's profile-site bookkeeping.
    siteGateIndex=siteGateDepth=siteInProgress=0;
    kntwr_profile_tick_gate=kntwr_profile_main_tick_gate=nullptr;
    if (!failure && (config.enabled_mask&KNTWR_PROFILE)) {
        siteGateIndex=config.profile_site;
        kntwr_profile_tick_gate=config.profile_site ? &siteInProgress : &tickInProgress;
        kntwr_profile_main_tick_gate=&tickInProgress;
        const U error=kntwr_profile_start(config.main_thread_id,imageBase,imageSize,Address(selfModule),
                                        Address(clones.allocation),clones.allocation_bytes,config.scheduling_flags,&clones);
        if (error) RecordError(ThreadError,error);
    }
    const bool drawAttempted=!failure;
    const bool diagnosticsAttempted=drawAttempted && (config.scheduling_flags & KNTWR_RENDER_DIAGNOSTICS);
    if (drawAttempted) {
        U refused=kntwr_impostor_draw::Install(imageBase,imageSize);
        if (diagnosticsAttempted) {
            refused=kntwr_render_diagnostics::Install(imageBase,imageSize,refused);
            PublishRenderDiagnostics();
        }
        if (refused) RecordError(SlotConflict,refused);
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
    const U effects=((config.enabled_mask&KNTWR_EFFECT_ERASE) ? kntwr_effect_erase::EnableErase : 0u) |
                    ((config.enabled_mask&KNTWR_EFFECT_COMPACT) ? kntwr_effect_erase::EnableCompact : 0u);
    const bool effectsAttempted=!failure && effects;
    if (effectsAttempted) {
        const U refused=kntwr_effect_erase::Install(imageBase,imageSize,effects);
        if (refused) RecordError(SlotConflict,refused);
        PublishEffects();
    }
    const bool actorAttempted=!failure && (config.enabled_mask&KNTWR_ACTOR_FRAME);
    if (actorAttempted) {
        const U refused=kntwr_actor_frame::Install(imageBase,imageSize,config.main_thread_id);
        if (refused) RecordError(SlotConflict,refused);
        PublishActorFrame();
    }
    const bool farAttempted=!failure && (config.enabled_mask&KNTWR_FAR_CULL);
    if (farAttempted) {
        const U entry=(config.enabled_mask&KNTWR_BATCH64) ? clones.entries[KNTWR_CLONE_BATCH_CALLEE] : 0;
        const U refused=kntwr_far_cull::Install(imageBase,imageSize,entry);
        if (refused) RecordError(SlotConflict,refused);
        PublishFarCull();
    }
    U previousTick=0;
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
        StateBegin();
        kntwr_arena_release::SamplePose(kntwr_state.visual_words);
        StateEnd();
        PublishPoolBusy();
        PublishRenderDiagnostics();
        if (reuseAttempted) PublishImpostorStream();
        if (clothAttempted) PublishClothStream();
        if (effectsAttempted) PublishEffects();
        if (actorAttempted) PublishActorFrame();
        if (farAttempted) PublishFarCull();
        if (Load(&enabled)) {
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
        AiReset();
        tickLastStart=0;
        if (!Activate(candidate)) break;
        SampleCounters();
    }
    _InterlockedAnd(&bitmapMode,kBitmapHooks); // also closes issuance on asynchronous failure
    const U farRefusal=farAttempted ? DrainRenderGate(kntwr_far_cull::Remove,PublishFarCull) : 0;
    if (farRefusal) {
        // A parked or disputed gate may still return into the owned batch clone.
        RecordError(farRefusal==ERROR_BUSY || farRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,farRefusal);
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    const U actorRefusal=actorAttempted ? kntwr_actor_frame::Remove() : 0;
    if (actorRefusal) RecordError(actorRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,actorRefusal);
    if (actorAttempted) PublishActorFrame();
    const U effectsRefusal=effectsAttempted ? DrainRenderGate(kntwr_effect_erase::Remove,PublishEffects) : 0;
    if (effectsRefusal==ERROR_BUSY) {
        // A parked effect callback still owns its gates. Do not drain or detach its providers.
        RecordError(StopTimeout,effectsRefusal);
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    if (effectsRefusal) RecordError(effectsRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,effectsRefusal);
    const U clothRefusal=clothAttempted ? kntwr_cloth_stream::Remove() : 0;
    if (clothRefusal) RecordError(clothRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,clothRefusal);
    if (clothAttempted) PublishClothStream();
    const U phaseRefusal=(phaseAttempted || reuseAttempted) ? kntwr_frame_phases::Stop() : 0;
    if (reuseAttempted) PublishImpostorStream();
    if (phaseRefusal) RecordError(phaseRefusal==ERROR_TIMEOUT ? StopTimeout : SlotConflict,phaseRefusal);
    if (diagnosticsAttempted) {
        const U refused=kntwr_render_diagnostics::Remove();
        if (refused) RecordError(SlotConflict,refused);
        PublishRenderDiagnostics();
    }
    if (drawAttempted) {
        const U refused=kntwr_impostor_draw::Remove();
        if (refused) RecordError(SlotConflict,refused);
    }
    bool clean=true;
    bool hooks=false;
    for (U i=0;i<slotCount;++i) hooks=hooks || slots[i].owned || slots[i].protectionDirty;
    // A retained native owner can predate the first active tick or outlive a
    // world. Only the actual constructor/destructor hook retires its address.
    if(kntwr_unit_neighbors::HasOwners()) {
        RecordError(CapacityError,0xCA140001u);
        clean=false;
    } else if (hooks || Load(&tickRouteInstalled) || Load(&enabled) || formation.ready || query.ready || path.ready || poolReady ||
        kntwr_arena_release::HooksInstalled())
        clean=Deactivate();
    if (Load(&tickRouteInstalled) || (LargeBattle() && !clean)) {
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED);
        _InterlockedExchange(&life,Failed);
        return 0;
    }
    if(!SwapCapacityEntries(false)) {
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    if(!kntwr_unit_neighbors::Stop()) {
        RecordError(StorageError,GetLastError());
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    const bool retainLargeVariant=kntwr_variant_identity::LargeSchema();
    if(!retainLargeVariant && !kntwr_variant_identity::Restore()) {
        RecordError(CapacityError,kntwr_variant_identity::LastError());
        _InterlockedExchange(&quiesced,0);
        Phase(KNTWR_FAILED); _InterlockedExchange(&life,Failed); return 0;
    }
    if(!kntwr_exclusion_identity::Restore(true)) {
        RecordError(CapacityError,kntwr_exclusion_identity::LastError());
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
    if (!CrashRemove()) { RecordError(StopTimeout,KNTWR_CRASH_DUMPS); clean=false; }
    kntwr_profile_stop();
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
    if (!kntwr_army_loss::Remove()) { RecordError(SlotConflict,kntwr_army_loss::kEntry); clean=false; }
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
    StateBegin(); // worker joined: final totals
    SnapshotAiCtrl();
    StateEnd();
    if(!kntwr_arena_release::StopObservers()) {
        RecordError(SlotConflict,KNTWR_ROOT_ENTRY_VA);
        clean=false;
    }
    StateBegin();
    kntwr_arena_release::SamplePose(kntwr_state.visual_words);
    StateEnd();
    if(LargeBattle()) PublishStorageSnapshot();
    if (!kntwr_memory_trace::Stop()) { RecordError(StopTimeout,0); clean=false; }
    _InterlockedExchange(&quiesced,clean && !actorRefusal && !effectsRefusal && !clothRefusal && !phaseRefusal ? 1 : 0);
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
        next.collide_lod_m || next.brain_flags || next.ai_deferred || // reserved ABI 3 words
        (next.collide_flags&~KNTWR_COLLIDE_FLAGS_VALID) || (next.collide_flags && !(next.enabled_mask&KNTWR_COLLIDE)) ||
        (next.loco_flags&~KNTWR_LOCO_FLAGS_VALID) || (next.loco_flags && !(next.enabled_mask&KNTWR_LOCO)) ||
        ((next.loco_flags&KNTWR_LOCO_PARALLEL) && !(next.loco_flags&KNTWR_LOCO_CLONE)) ||
        ((next.loco_flags&KNTWR_LOCO_OWNED_SERVICES) && !(next.loco_flags&KNTWR_LOCO_PARALLEL)) ||
        ((next.loco_flags&KNTWR_LOCO_QUIET) && !(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES)) ||
        ((next.loco_flags&KNTWR_LOCO_CW_WORKERS) && !(next.loco_flags&KNTWR_LOCO_OWNED_SERVICES)) ||
        // The incremental grid patches the owned grid v2 and needs it.
        ((next.loco_flags&KNTWR_LOCO_GRID_INCREMENTAL) && !(next.loco_flags&KNTWR_LOCO_GRID)) ||
        ((next.enabled_mask&KNTWR_LOCO) && (next.enabled_mask&KNTWR_BRAIN)) ||
        ((next.enabled_mask&(KNTWR_LOCO|KNTWR_COLLIDE))==(KNTWR_LOCO|KNTWR_COLLIDE) &&
         ((next.loco_flags&(KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES))!=(KNTWR_LOCO_CLONE|KNTWR_LOCO_PARALLEL|KNTWR_LOCO_OWNED_SERVICES) ||
          !(next.loco_flags&KNTWR_LOCO_GRID))) ||
        (next.ai_ctrl_flags&~KNTWR_AI_CTRL_FLAGS_VALID) || (next.ai_ctrl_flags && !(next.enabled_mask&kManagerRouted)) ||
        (next.gameplay_flags&~KNTWR_GAMEPLAY_FLAGS_VALID) || // --drag-ladder / --wounded: stand alone (no manager route needed: their seams are installed at monitor start)
        (next.army_solver_flags&~KNTWR_ARMY_SOLVER_FLAGS_VALID) ||
        (next.scheduling_flags&~KNTWR_SCHEDULING_FLAGS_VALID) ||
        ((next.enabled_mask&KNTWR_SOLDIER_TAIL) && (next.enabled_mask&(KNTWR_BRAIN|KNTWR_FORMATION))) ||
        ((next.scheduling_flags&(KNTWR_TIMER_STREAM|KNTWR_SAMPLE_STREAM)) && !(next.enabled_mask&KNTWR_PROFILE)) ||
        ((next.army_solver_flags&(KNTWR_ARMY_QUEUE_PACK|KNTWR_ARMY_QUEUE_SLOTS)) && !(next.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO)) ||
        ((next.scheduling_flags&KNTWR_ARMY_SAMPLES) &&
            (!next.workers || !(next.enabled_mask&kSimulation) || !(next.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO))) ||
        ((next.army_solver_flags&KNTWR_ARMY_QUEUE_SLOTS) &&
            (!next.workers || (next.enabled_mask&KNTWR_FORMATION))) ||
        // Large-mode native query entry detours precede module admission. The
        // opt-in ballistics cache requires unchanged native query source pins.
        ((next.gameplay_flags&KNTWR_LARGE_BATTLE) &&
            (!(next.enabled_mask&kManagerRouted) || (next.enabled_mask&(KNTWR_FORMATION|KNTWR_BALLISTICS)))) ||
        // --wounded[=PCT]: the percent bits carry 1..100 and exist exactly when the flag does.
        (((next.gameplay_flags&KNTWR_WOUNDED)!=0) != ((next.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)!=0)) ||
        ((next.gameplay_flags&KNTWR_WOUNDED_PCT_MASK)>>KNTWR_WOUNDED_PCT_SHIFT > 100u) ||
        (next.ai_prepass_flags&~KNTWR_AI_PREPASS_FLAGS_VALID) ||
        (next.ai_prepass_flags && !(next.enabled_mask&kManagerRouted)) ||
        ((next.ai_prepass_flags&KNTWR_AI_RECORD_TEST) && !(next.ai_prepass_flags&KNTWR_AI_POLY)) ||
        (next.va_watch_flags&~KNTWR_VA_WATCH_FLAGS_VALID) ||
        // --va-floor-mib (bits 22..26, 0=default 256 MiB, 2..16 = 64..512 MiB in 32 MiB units, 17 = 1024 MiB; 1 and 18..31 refused)
        // and --va-hole-mib (bits 27..31, 0=default 128 MiB, 1..16 = 32..512 MiB in 32 MiB units; 17..31 refused).
        (((next.va_watch_flags&KNTWR_VA_FLOOR_MASK)>>KNTWR_VA_FLOOR_SHIFT)==1u ||
         ((next.va_watch_flags&KNTWR_VA_FLOOR_MASK)>>KNTWR_VA_FLOOR_SHIFT)>17u ||
         ((next.va_watch_flags&KNTWR_VA_HOLE_MASK)>>KNTWR_VA_HOLE_SHIFT)>16u) ||
        ((next.va_watch_flags&KNTWR_ARMY_SOLVER_MEMO) && (!(next.enabled_mask&kManagerRouted) || !next.main_thread_id)) ||
        ((next.enabled_mask&KNTWR_IMPOSTOR_STREAM_REUSE) && (next.scheduling_flags&KNTWR_RENDER_DIAGNOSTICS)) ||
        ((next.enabled_mask&(KNTWR_PROFILE|KNTWR_CLOTH_STREAM_REUSE|KNTWR_IMPOSTOR_STREAM_REUSE|
                             KNTWR_ACTOR_FRAME)) && !next.main_thread_id) || next.profile_site>KNTWR_PROFILE_SITE_COUNT) return BadConfig;
    if (next.enabled_mask&KNTWR_EFFECT_COMPACT) {
        wchar_t observe[2];
        if (GetEnvironmentVariableW(L"KNTWR_EFFECT_ELIGIBILITY_TRACE",observe,2)==1 && observe[0]==L'1') return BadConfig;
    }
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
    // Every mode publishes the impostor draw gate. Even a fetched but not
    // yet entered CALL must remain executable after the monitor restores it.
    if (!PinLargeRuntime()) {
        _InterlockedExchange(&life,before); return ThreadError;
    }
    config=next;
    kntwr_attribution::enabled=(config.scheduling_flags&KNTWR_ATTRIBUTION) || (config.enabled_mask&KNTWR_PROFILE);
    kntwr_trace.trace.head=kntwr_trace.trace.written=0;
    kntwr_trace.trace.qpc_freq_lo=kntwr_trace.trace.qpc_freq_hi=0;
    kntwr_trace.clock_thread={};
    memset(const_cast<U*>(plannerWords),0,sizeof plannerWords);
    memset(const_cast<U*>(plannerWalkWords),0,sizeof plannerWalkWords);
    // Worker pool (shared by loco class-wrapper workers, collide contact workers, path, formation, ...): never more workers than
    // max(1, usable logical processors - 2), usable = process affinity at start. Published as kntwr_state.workers below.
    { DWORD_PTR affinity=0, systemAffinity=0;
      if (GetProcessAffinityMask(GetCurrentProcess(),&affinity,&systemAffinity))
          config.workers=kntwr_topology::ClampWorkers(config.workers,kntwr_topology::PopCount(static_cast<uint32_t>(affinity))); }
    kntwr_alloc_census::Reset();
    CpuTopologyInit();
    kntwr_ai_ctrl::Reset(0,delta,0); kntwr_ai_ctrl_geometry::Reset(); // zero rows until a generation activates (Activate configures)
    memset(memoryWords,0,sizeof(memoryWords));
    memoryWords[KNTWR_MEM_VERSION]=4;
    _InterlockedExchange(&budgetDisabledMask,0); budgetRetired=false;
    vaRecoveryStreak=0; vaRetryAfter=0;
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
    ResetPoolObserver();
    kntwr_army_solver::Reset();
    kntwr_army_regroup::Reset();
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
    requestedStopDeadline=0;
    renderDrainDeadline=0;
    ResetEvent(stopEvent);
    ResetEvent(budgetWakeEvent);
    StateBegin();
    PublishMemory();
    kntwr_state.requested_mask=config.enabled_mask; kntwr_state.active_mask=0; kntwr_state.error=0; kntwr_state.error_detail=0;
    kntwr_state.pid=GetCurrentProcessId(); kntwr_state.image_base=imageBase; kntwr_state.workers=config.workers;
    kntwr_state.phase=KNTWR_VERIFYING;
    for (U i=0;i<16;++i) {
        kntwr_state.tick_words[i]=0;
        kntwr_state.sim_words[i]=0;
        kntwr_state.planner_walk_words[i]=0;
    }
    for (U i=0;i<64;++i) kntwr_state.planner_words[i]=0;
    for (U i=0;i<KNTWR_PLANNER_TAIL_WORDS;++i) kntwr_state.planner_tail_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_STALL_WORDS;++i) kntwr_state.loco_stall_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_CLOCK_WORDS;++i) kntwr_state.loco_clock_words[i]=0;
    for (U i=0;i<32;++i) kntwr_state.crash_words[i]=0;
    for (U i=0;i<32;++i) kntwr_state.visual_words[i]=0;
    for (U i=0;i<KNTWR_ALLOCATOR_WORDS;++i) kntwr_state.allocator_words[i]=0;
    for(U i=0;i<KNTWR_COLLISION_WORDS;++i) kntwr_state.collision_words[i]=0;
    for(U i=0;i<KNTWR_CAPACITY_WORDS;++i) kntwr_state.capacity_words[i]=capacityWords[i];
    for (U i=0;i<KNTWR_COLLIDE_WORDS;++i) kntwr_state.collide_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_SOURCE_WORDS;++i) kntwr_state.collide_source_words[i]=0;
    for (U i=0;i<KNTWR_VA_WATCH_WORDS;++i) kntwr_state.va_watch_words[i]=0;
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
    for (U i=0;i<KNTWR_CONTACT_BATCH_WORDS;++i) kntwr_state.contact_batch_words[i]=0;
    for (U i=0;i<KNTWR_COLLIDE_PROJECTION_WORDS;++i) kntwr_state.collide_projection_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_SOLVER_WORDS;++i) kntwr_state.army_solver_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_REUSE_WORDS;++i) kntwr_state.ai_ctrl_reuse_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_GEOMETRY_WORDS;++i) kntwr_state.ai_ctrl_geometry_words[i]=0;
    for (U i=0;i<KNTWR_AI_CTRL_SCORE_WORDS;++i) kntwr_state.ai_ctrl_score_words[i]=0;
    for (U i=0;i<KNTWR_RENDER_DIAGNOSTIC_WORDS;++i) kntwr_state.render_diagnostic_words[i]=0;
    for (U i=0;i<KNTWR_CLOTH_STREAM_WORDS;++i) kntwr_state.cloth_stream_words[i]=0;
    for (U i=0;i<KNTWR_EFFECT_ERASE_WORDS;++i) kntwr_state.effect_erase_words[i]=0;
    for (U i=0;i<KNTWR_IMPOSTOR_STREAM_WORDS;++i) kntwr_state.impostor_stream_words[i]=0;
    for (U i=0;i<KNTWR_ACTOR_FRAME_WORDS;++i) kntwr_state.actor_frame_words[i]=0;
    for (U i=0;i<KNTWR_EFFECT_COMPACT_WORDS;++i) kntwr_state.effect_compact_words[i]=0;
    for (U i=0;i<KNTWR_FAR_CULL_WORDS;++i) kntwr_state.far_cull_words[i]=0;

    for (U i=0;i<KNTWR_AI_PREPASS_WORDS;++i) kntwr_state.ai_prepass_words[i]=0;
    for (U i=0;i<KNTWR_ALLOC_CENSUS_WORDS;++i) kntwr_state.alloc_census_words[i]=0;
    for (U i=0;i<KNTWR_ARENA_WORDS;++i) kntwr_state.arena_words[i]=0;
    for (U i=0;i<KNTWR_OVERLAY_WORDS;++i) kntwr_state.overlay_words[i]=0;
    kntwr_record_test::Reset();
    kntwr_claim_once::ResetRow();
    kntwr_target_cull::ResetRow();
    kntwr_mounted_officer::ResetRow();
    for (U i=0;i<KNTWR_MOUNTED_OFFICER_WORDS;++i) kntwr_state.mounted_officer_words[i]=0;
    kntwr_clip_picker_guard::ResetRow();
    for (U i=0;i<KNTWR_ANIM_GUARD_WORDS;++i) kntwr_state.anim_guard_words[i]=0;
    kntwr_drag_ladder_hook::ResetRow();
    for (U i=0;i<KNTWR_DRAG_LADDER_WORDS;++i) kntwr_state.drag_ladder_words[i]=0;
    kntwr_wounded_hook::ResetRow();
    for (U i=0;i<KNTWR_WOUNDED_WORDS;++i) kntwr_state.wounded_words[i]=0;
    for (U i=0;i<KNTWR_POOL_BUSY_WORDS;++i) kntwr_state.pool_busy_words[i]=0;
    for (U i=0;i<KNTWR_POOL_TAIL_WORDS;++i) kntwr_state.pool_tail_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_WORST_WORDS;++i) kntwr_state.loco_worst_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_TAIL_WORDS;++i) kntwr_state.soldier_tail_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_HEAVY_WORDS;++i) kntwr_state.soldier_heavy_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_WATCHER_WORDS;++i) kntwr_state.soldier_watcher_words[i]=0;
    for (U i=0;i<KNTWR_QUEUE_PACK_WORDS;++i) kntwr_state.queue_pack_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_QUEUE_WORDS;++i) kntwr_state.army_queue_words[i]=0;
    for (U i=0;i<KNTWR_ARMY_SAMPLE_WORDS;++i) kntwr_state.army_sample_words[i]=0;
    for (U i=0;i<KNTWR_SOLDIER_NODE_WORDS;++i) kntwr_state.soldier_node_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_WORDS;++i) kntwr_state.loco_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GATE_WORDS;++i) kntwr_state.loco_gate_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_SERVICE_WORDS;++i) kntwr_state.loco_service_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_WORDS;++i) kntwr_state.loco_grid_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_PARALLEL_WORDS;++i) kntwr_state.loco_parallel_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_WORDS;++i) kntwr_state.loco_owned_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_DETAIL_WORDS;++i) kntwr_state.loco_owned_detail_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_PHASE_WORDS;++i) kntwr_state.loco_owned_phase_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_OWNED_LOAD_WORDS;++i) kntwr_state.loco_owned_load_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_TICK_PASS_WORDS;++i) kntwr_state.loco_tick_pass_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_FUSION_WORDS;++i) kntwr_state.loco_fusion_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_REPEAT_WORDS;++i) kntwr_state.loco_repeat_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_STORE_WORDS;++i) kntwr_state.loco_store_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_V2_WORDS;++i) kntwr_state.loco_grid_v2_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_CW_WORDS;++i) kntwr_state.loco_cw_words[i]=0;
    for (U i=0;i<KNTWR_LOCO_GRID_BUILD_WORDS;++i) kntwr_state.loco_grid_build_words[i]=0;
    StateEnd();
    if (config.gameplay_flags&KNTWR_CRASH_DUMPS) CrashInstall();
    PublishPoolBusy();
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
    if (current==Never) return kntwr_memory_trace::Stop() ? 0 : StopTimeout;
    if (current==Running) {
        if (!requestedStopDeadline.load()) requestedStopDeadline=GetTickCount64()+kStopTimeoutMs;
        if (!stopEvent || !SetEvent(stopEvent)) {
            requestedStopDeadline=0;
            return ThreadError;
        }
    }
    if (monitorThread && WaitForSingleObject(monitorThread,kStopTimeoutMs+1000)!=WAIT_OBJECT_0) return StopTimeout;
    if (!kntwr_memory_trace::Stop()) return StopTimeout;
    if(!BitmapRouteIntact()) return SlotConflict;
    return Load(&quiesced) ? 0 : (failure ? failure : ThreadError);
}
// Diagnostic export (lifecycle oracle): the callee currently behind timed site `site` (0 beyond the sites).
extern "C" U __stdcall kntwr_site_callee(U site) { return site<KNTWR_TIMED_SITES ? siteCallees[site] : 0; }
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
extern "C" U __stdcall kntwr_variant_bootstrap(void* imageBase) {
    AcquireSRWLockExclusive(&apiLock);
    __try {
        wchar_t value[2];
        if (!kntwr_capacity::active && GetEnvironmentVariableW(L"KNTWR_CAPACITY_PROBE",value,2)==1 && value[0]==L'1') {
            kntwr_capacity_probe.enabled=1;
            kntwr_capacity::active=&kntwr_capacity_probe;
        }
        const U result=BootstrapLargeRender(Address(imageBase));
        if (!result && kntwr_memory_trace::Requested() &&
            !kntwr_memory_trace::Start(Address(imageBase)-0x400000u)) return 0xCA16000Bu;
        return result;
    }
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
    // Static CRT thread notifications stay enabled. Never do teardown under the loader lock.
    return TRUE;
}
