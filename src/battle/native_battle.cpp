#include "native_battle.h"
#include "native_battle_adapter.h"
#include "native_battle_units.h"
#include "native_battle_brain.h"
#include "native_battle_intent.h"
#include "native_battle_collision.h"
#include "native_battle_movement.h"
#include "native_battle_presentation.h"
#include "native_battle_spatial.h"
#include "native_battle_storage.h"
#include "native_battle_schedule.h"
#include "native_battle_formation.h"
#include "../core/kntwr_entry_patch.h"
#include "../loco/native_loco.h"
#include "../worker/kntwr_pool_census.h"
#include <windows.h>
#include <atomic>
#include <cstddef>
#include <cstring>

namespace kntwr_battle {
// Published by each owner only after its surrounding State commit.
void CommitMovementCensus() noexcept;
void CommitCollisionCpuProbe() noexcept;
// Adapter-owned layout authentication keeps probe reads valid for short records.
bool Site2ProbeRowHashes(std::uint32_t record,std::uint32_t* hashes) noexcept;

// Temporary private diagnostic wire, read by the external collector with a
// sequence-stable snapshot. Lifetime cumulative totals survive every activation;
// completed counts committed Collision phases, not current/active epochs.
struct alignas(8) CollisionTimingProbe {
    std::uint32_t version=1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed=0;
    std::uint64_t capture_seal=0, spatial_prepare=0, input_capture=0;
    std::uint64_t compute_total=0, shaped_owner=0, publication=0;
};
static_assert(sizeof(CollisionTimingProbe)==64 && alignof(CollisionTimingProbe)==8 &&
    offsetof(CollisionTimingProbe,version)==0 && offsetof(CollisionTimingProbe,sequence)==4 &&
    offsetof(CollisionTimingProbe,completed)==8 && offsetof(CollisionTimingProbe,capture_seal)==16 &&
    offsetof(CollisionTimingProbe,spatial_prepare)==24 && offsetof(CollisionTimingProbe,input_capture)==32 &&
    offsetof(CollisionTimingProbe,compute_total)==40 && offsetof(CollisionTimingProbe,shaped_owner)==48 &&
    offsetof(CollisionTimingProbe,publication)==56,"Temporary Collision timing wire must stay exactly 64 bytes");
static_assert(std::atomic<std::uint32_t>::is_always_lock_free,"Collision timing sequence must not add locks");
CollisionTimingProbe g_collision_timing_probe;

// Independent, sequence-stable stream census; the timing wire above is unchanged.
struct alignas(8) CollisionStreamProbe {
    std::uint32_t version=1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed=0;
    std::uint64_t rows_recorded=0, records=0, candidates=0;
    std::uint64_t accepted=0, refused_rows=0, pool_highwater=0;
};
static_assert(sizeof(CollisionStreamProbe)==64 && alignof(CollisionStreamProbe)==8 &&
    offsetof(CollisionStreamProbe,version)==0 && offsetof(CollisionStreamProbe,sequence)==4 &&
    offsetof(CollisionStreamProbe,completed)==8 && offsetof(CollisionStreamProbe,rows_recorded)==16 &&
    offsetof(CollisionStreamProbe,records)==24 && offsetof(CollisionStreamProbe,candidates)==32 &&
    offsetof(CollisionStreamProbe,accepted)==40 && offsetof(CollisionStreamProbe,refused_rows)==48 &&
    offsetof(CollisionStreamProbe,pool_highwater)==56,"Collision stream census wire must stay exactly 64 bytes");
CollisionStreamProbe g_collision_stream_probe;

// P5-B: lifetime cumulative <II7Q>, with five changed-row groups, not byte counts.
struct alignas(8) Site2RowDeltaProbe {
    std::uint32_t version=1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed=0;
    std::uint64_t rows_scanned=0, pose=0, lifecycle=0, association=0, motion_target=0, order_state=0;
};
static_assert(sizeof(Site2RowDeltaProbe)==64 && alignof(Site2RowDeltaProbe)==8 &&
    offsetof(Site2RowDeltaProbe,version)==0 && offsetof(Site2RowDeltaProbe,sequence)==4 &&
    offsetof(Site2RowDeltaProbe,completed)==8 && offsetof(Site2RowDeltaProbe,rows_scanned)==16 &&
    offsetof(Site2RowDeltaProbe,pose)==24 && offsetof(Site2RowDeltaProbe,lifecycle)==32 &&
    offsetof(Site2RowDeltaProbe,association)==40 && offsetof(Site2RowDeltaProbe,motion_target)==48 &&
    offsetof(Site2RowDeltaProbe,order_state)==56,"Site2 row delta wire must stay exactly 64 bytes");
Site2RowDeltaProbe g_site2_rowdelta_probe;

namespace {
BattleBinding binding{};
BattleStateCapacity capacity{};
std::uint32_t presentation_entities=0;
BattleSpatialCapacity spatial_capacity{};
BattleStoragePlan plan;
BattleStorage storage;
BattleState state;
BattleSpatial spatial;
BattleCollision collision;
BattleMovement movement;
BattlePresentation presentation;
bool started=false, active=false;
enum class AdmissionPhase { Unplanned, Planned, Reserved, Estimated };
AdmissionPhase admission=AdmissionPhase::Unplanned;
kntwr_loco::BattleActivationWorkspace admission_workspace{};
enum class InvocationPhase { Closed, Idle, Preparation, Prepared, Collision, Brain, Movement, Failed };
InvocationPhase invocation=InvocationPhase::Closed;
bool FailInvocation() noexcept { invocation=InvocationPhase::Failed; return false; }

// Exactly six u32 per manager-list ordinal: five hashes plus exact row identity.
// The owner allocates this optional arena only during probes-armed activation.
struct Site2ProbeRow { std::uint32_t hashes[5], record; };
static_assert(sizeof(Site2ProbeRow)==24,"Site2 probe rows must stay 24 bytes");
Site2ProbeRow* site2_probe_rows=nullptr;
std::size_t site2_probe_bytes=0;
std::uint32_t site2_probe_list=0,site2_probe_count=0;
bool site2_snapshot_ready=false,site2_comparison_ready=false;
std::uint64_t site2_probe_delta[6]{};
std::uint32_t Site2ProbeWord(std::uint32_t address,std::uint32_t offset) noexcept {
    std::uint32_t word;
    std::memcpy(&word,reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)+offset),sizeof(word));
    return word;
}
struct alignas(64) Site2ProbeLane { std::uint64_t fields[6]{}; };
struct Site2ProbeScan {
    std::uint32_t list,count,lanes;
    bool compare;
    Site2ProbeLane deltas[kBattleScheduleMaxPartitions]{};
};
std::uint32_t __cdecl ScanSite2Rows(void* context,std::uint32_t,std::uint32_t,
    std::uint32_t begin,std::uint32_t end) {
    auto& scan=*static_cast<Site2ProbeScan*>(context);
    for(auto lane=begin;lane<end;++lane) {
        const auto quotient=scan.count/scan.lanes,remainder=scan.count%scan.lanes;
        const auto first=lane*quotient+(lane<remainder ? lane : remainder);
        const auto last=first+quotient+(lane<remainder ? 1u : 0u);
        for(auto ordinal=first;ordinal<last;++ordinal) {
            const auto record=Site2ProbeWord(scan.list,ordinal*4u);
            auto& saved=site2_probe_rows[ordinal];
            if(scan.compare && saved.record!=record) return 1;
            if(!scan.compare) saved.record=record;
            if(!record) continue; // Holes preserve ordinal identity but are not rows scanned.
            std::uint32_t hashes[5];
            if(!Site2ProbeRowHashes(record,hashes)) return 1;
            if(scan.compare) {
                ++scan.deltas[lane].fields[0];
                for(unsigned group=0;group<5;++group)
                    scan.deltas[lane].fields[group+1]+=hashes[group]!=saved.hashes[group];
            } else {
                for(unsigned group=0;group<5;++group) saved.hashes[group]=hashes[group];
            }
        }
    }
    return 0;
}
bool RunSite2ProbeScan(Site2ProbeScan& scan) noexcept {
    const BattleScheduleRange range{0,scan.lanes,&ScanSite2Rows,&scan};
    const BattleSchedulePhase phase{0x53324450u,0,&range,1,nullptr,nullptr}; // S2DP
    BattleScheduleRequest request{};
    request.pool=binding.pool; request.partition_limit=scan.lanes;
    request.phases=&phase; request.phase_count=1;
    // The existing executor joins all lanes and catches read faults. Failure
    // discards private scratch only; it never refuses or repeats native work.
    return ExecuteBattleSchedule(request).status==BattleScheduleStatus::Completed;
}
std::atomic<std::uint32_t> receipt_sequence{0};
std::atomic<std::uint32_t> receipt[kBattleReceiptWords]{};
std::atomic<std::uint64_t> runtime_storage_bytes{0};
std::uint64_t processed_rows=0;
// Occurrences of the last completed Movement rebuild: the live table count is
// transient after the fused Brain pass (Movement rebuilds it mid-tick).
std::uint64_t completed_occurrences=0;
struct FormationCallPatch {
    std::uint32_t site=0, body=0, body_bytes=0;
    unsigned char original[8]{}, replacement[8]{};
    bool installed=false;
    std::atomic<formation::NativeAssign> native{nullptr}, owned{nullptr};
};
FormationCallPatch formation_calls[2];
enum class FormationRouteState { Disarmed, Prepared, Installed, Armed, Held };
FormationRouteState formation_route_state=FormationRouteState::Disarmed;

bool PrepareFormationRoutes() noexcept {
    // The complete ordinary body has no HIGHLOW relocations. Normalize only
    // its independently approved stock/overlay call before checking its source pin.
    static constexpr std::uint32_t ordinary_body=0x555CA0u, ordinary_call=0x555CEBu;
    static constexpr unsigned ordinary_bytes=0x14Bu, ordinary_offset=ordinary_call-ordinary_body;
    static constexpr std::uint64_t ordinary_hash=0x5667EBBFA2AFD54Eull;
    static const unsigned char cache_stock[]={
        0xE8,0xBB,0xAD,0xF7,0xFF,0x6A,0xFF,0xFF,0x74,0x24,0x10,0x8B,0xC8,0xFF,0x74,
        0x24,0x10,0xFF,0x74,0x24,0x10,0xE8,0x46,0xD7,0xFF,0xFF,0xC2,0x0C,0x00
    };
    static const unsigned char cache_overlay[]={
        0xE8,0xBB,0xAD,0xF7,0xFF,0x6A,0xFF,0xFF,0x74,0x24,0x10,0x8B,0xC8,0xFF,0x74,
        0x24,0x10,0xFF,0x74,0x24,0x10,0xE8,0x56,0x6D,0x3B,0x01,0xC2,0x0C,0x00
    };
    __try {
        const auto delta=binding.image_base-0x400000u;
        const auto* ordinary=reinterpret_cast<const unsigned char*>(ordinary_body+delta);
        const auto* cache=reinterpret_cast<const unsigned char*>(0x539C90u+delta);
        if(ordinary[ordinary_offset]!=0xE8) return false;
        std::uint32_t relative=0;
        std::memcpy(&relative,ordinary+ordinary_offset+1,4);
        const auto target=ordinary_call+delta+5u+relative;
        const bool ordinary_overlay=target==0x18F0A00u+delta;
        if(!ordinary_overlay && target!=0x5373F0u+delta) return false;
        const std::uint32_t canonical[2]={0x5373F0u-ordinary_call-5u,0x18F0A00u-ordinary_call-5u};
        std::uint64_t hashes[2]={14695981039346656037ull,14695981039346656037ull};
        for(unsigned i=0;i<ordinary_bytes;++i) {
            for(unsigned variant=0;variant<2;++variant) {
                const auto byte=(i>ordinary_offset && i<ordinary_offset+5) ?
                    static_cast<unsigned char>(canonical[variant]>>(8u*(i-ordinary_offset-1u))) : ordinary[i];
                hashes[variant]=(hashes[variant]^byte)*1099511628211ull;
            }
        }
        if(hashes[0]!=ordinary_hash && hashes[1]!=ordinary_hash) return false;
        const bool cache_is_overlay=std::memcmp(cache,cache_overlay,sizeof(cache_overlay))==0;
        if(!cache_is_overlay && std::memcmp(cache,cache_stock,sizeof(cache_stock))!=0) return false;
        const std::uint32_t sites[2]={ordinary_call+delta,0x539CA5u+delta};
        const std::uint32_t bodies[2]={ordinary_body+delta,0x539C90u+delta};
        const std::uint32_t body_bytes[2]={ordinary_bytes,sizeof(cache_stock)};
        const bool overlay[2]={ordinary_overlay,cache_is_overlay};
        const std::uint32_t gates[2]={
            static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(&FormationAssignGate)),
            static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(&FormationCacheAssignGate))
        };
        for(unsigned i=0;i<2;++i) {
            auto& route=formation_calls[i];
            if(route.installed) return false;
            route.site=sites[i]; route.body=bodies[i]; route.body_bytes=body_bytes[i];
            std::memcpy(route.original,reinterpret_cast<const void*>(sites[i]),8);
            std::memcpy(route.replacement,route.original,8);
            const auto displacement=gates[i]-sites[i]-5u;
            route.replacement[0]=0xE8;
            std::memcpy(route.replacement+1,&displacement,4);
            route.native.store(reinterpret_cast<formation::NativeAssign>(
                (overlay[i] ? 0x18F0A00u : 0x5373F0u)+delta),std::memory_order_release);
            route.owned.store(overlay[i] ? &formation::AssignOverlayGate : &formation::AssignStockGate,
                              std::memory_order_release);
        }
        formation_route_state=FormationRouteState::Prepared;
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool SwapFormationRoutes(bool install) noexcept {
    LONG64 before[2]{},after[2]{};
    DWORD protections[2]{};
    bool changing[2]{},writable[2]{},any=false;
    for(unsigned i=0;i<2;++i) {
        const auto& route=formation_calls[i];
        changing[i]=route.installed!=install;
        if(!changing[i]) continue;
        any=true;
        std::memcpy(&before[i],install ? route.original : route.replacement,8);
        std::memcpy(&after[i],install ? route.replacement : route.original,8);
    }
    if(!any) return true;
    kntwr_entry_patch::FrozenThreads peers;
    if(!peers.Freeze(0,0,{})) return false;
    for(unsigned p=0;p<peers.count;++p) {
        CONTEXT context{}; context.ContextFlags=CONTEXT_CONTROL;
        if(!GetThreadContext(peers.handles[p],&context)) return false;
        for(const auto& route:formation_calls)
            if(context.Eip>=route.body && context.Eip<route.body+route.body_bytes) return false;
    }
    // Validate BOTH sites and make BOTH writable before changing either.
    // A refused restore must not leave an owned/stock algorithm mixture.
    bool ready=true;
    for(unsigned i=0;i<2 && ready;++i) if(changing[i]) {
        auto* site=reinterpret_cast<volatile LONG64*>(formation_calls[i].site);
        if(*site!=before[i]) { ready=false; break; }
        writable[i]=VirtualProtect(const_cast<LONG64*>(site),8,PAGE_EXECUTE_READWRITE,&protections[i])!=FALSE;
        if(!writable[i]) ready=false;
    }
    unsigned changed=0;
    if(ready) for(;changed<2;++changed) if(changing[changed]) {
        auto* site=reinterpret_cast<volatile LONG64*>(formation_calls[changed].site);
        if(_InterlockedCompareExchange64(site,after[changed],before[changed])!=before[changed]) break;
    }
    const bool committed=ready && changed==2;
    if(!committed) for(unsigned i=changed;i;--i) if(changing[i-1]) {
        auto* site=reinterpret_cast<volatile LONG64*>(formation_calls[i-1].site);
        if(_InterlockedCompareExchange64(site,before[i-1],after[i-1])!=after[i-1]) {
            RaiseFailFastException(nullptr,nullptr,0);
            TerminateProcess(GetCurrentProcess(),0xE04B4E46u);
            __assume(0);
        }
    }
    for(unsigned i=0;i<2;++i) if(writable[i]) {
        void* site=reinterpret_cast<void*>(formation_calls[i].site);
        DWORD ignored;
        VirtualProtect(site,8,protections[i],&ignored);
        FlushInstructionCache(GetCurrentProcess(),site,8);
    }
    if(committed) for(unsigned i=0;i<2;++i) if(changing[i]) formation_calls[i].installed=install;
    return committed;
}
bool RestoreFormationRoutes() noexcept {
    const bool restored=SwapFormationRoutes(false);
    formation_route_state=restored ? FormationRouteState::Disarmed : FormationRouteState::Held;
    return restored;
}
bool InstallFormationRoutes() noexcept {
    if(formation_route_state==FormationRouteState::Held || !PrepareFormationRoutes()) return false;
    if(!SwapFormationRoutes(true)) return false;
    formation_route_state=FormationRouteState::Installed;
    return true;
}
void CallFormationRoute(unsigned index,void* receiver,void* edx,std::uint32_t slots,
                        std::uint32_t flag,std::uint32_t entries,std::uint32_t layout) {
    auto& route=formation_calls[index];
    const auto target=(formation::Started() ? route.owned : route.native).load(std::memory_order_acquire);
    if(!target) {
        RaiseFailFastException(nullptr,nullptr,0);
        TerminateProcess(GetCurrentProcess(),0xE04B4E46u);
        __assume(0);
    }
    target(receiver,edx,slots,flag,entries,layout);
}
void Set64(unsigned index,std::uint64_t value) noexcept {
    receipt[index].store(static_cast<std::uint32_t>(value),std::memory_order_relaxed);
    receipt[index+1].store(static_cast<std::uint32_t>(value>>32),std::memory_order_relaxed);
}
void Evidence(unsigned counter,std::uint64_t rows) noexcept {
    receipt_sequence.fetch_add(1,std::memory_order_acq_rel);
    if(counter) receipt[counter].fetch_add(1,std::memory_order_relaxed);
    // These counts describe the last completed SIM state, not the separate render-item domain.
    receipt[8].store(state.TableCounts().entities,std::memory_order_relaxed);
    receipt[9].store(completed_occurrences ? static_cast<std::uint32_t>(completed_occurrences)
        : state.TableCounts().occurrences,std::memory_order_relaxed);
    processed_rows+=rows; Set64(10,processed_rows); Set64(22,state.PhaseSequence());
    receipt_sequence.fetch_add(1,std::memory_order_release);
}
bool Capture(BattlePhase phase,std::uint32_t fields,BattleCaptureSource source) noexcept {
    EstablishBattleFp();
    return state.BeginPhase(phase,state.NativeModelTick()) &&
        CaptureBattleState(state,binding.manager,fields & state.CaptureFields(),source);
}
}
bool Start(const BattleBinding& value) noexcept {
    if(started || storage.Active() || storage.Reserved() || formation_calls[0].installed || formation_calls[1].installed ||
       !value.image_base || !value.manager || !value.model || !value.tick_owner ||
       !value.epoch_mask || !value.routed_mask ||
       value.partitions<1 || value.partitions>kBattleScheduleMaxPartitions) return false;
    runtime_storage_bytes.store(0,std::memory_order_release);
    binding=value;
    // Work-only births need union space; no source guarantee makes work a registry subset.
    const std::uint64_t entities=static_cast<std::uint64_t>(value.capacity.records)+value.capacity.primary;
    const std::uint64_t references=entities*5u; // attachment, platform, foreign, unit, artillery
    if(!entities || entities>UINT32_MAX || references>UINT32_MAX || !value.capacity.primary) return false;
    capacity={static_cast<std::uint32_t>(entities),value.capacity.primary,
              static_cast<std::uint32_t>(references),value.capacity.primary,value.capacity.primary};
    std::uint32_t registry_count=0;
    if(!ReadBattlePresentationCount(value.manager,registry_count)) return false;
    presentation_entities=registry_count>capacity.persistent_entities ? registry_count : capacity.persistent_entities;
    if(!StartBattleAdapter(value.image_base)) return false;
    plan=BattleStoragePlan{};
    spatial_capacity={capacity.persistent_entities,binding.capacity.records,binding.capacity.memberships,
        binding.capacity.memberships<binding.capacity.cells ? binding.capacity.memberships : binding.capacity.cells,
        binding.partitions};
    plan.slots[static_cast<unsigned>(BattleStorageSlot::State)]=BattleState::StorageRequirement(capacity);
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Spatial)]=BattleSpatial::StorageRequirement(spatial_capacity);
    // Collision rows and its bounded pair pool use the full persistent union capacity.
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Collision)]=BattleCollision::StorageRequirement(capacity.persistent_entities);
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Movement)]=BattleMovement::StorageRequirement(capacity);
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Presentation)]=BattlePresentation::StorageRequirement(presentation_entities,capacity.current_occurrences);
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Adapter)]=BattleAdapterStorageRequirement(capacity);
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Formation)]=formation::StorageRequirement();
    started=true;
    admission=AdmissionPhase::Unplanned;
    admission_workspace={};
    return true;
}
bool PrepareAdmission(std::uint64_t& arenaBytes,kntwr_loco::BattleActivationFailure& failure) noexcept {
    failure={};
    if(!started || active || admission!=AdmissionPhase::Unplanned) {
        failure={0x00120008u,0,0}; return false;
    }
    if(!kntwr_loco::PlanBattleActivation(reinterpret_cast<void*>(binding.model),binding.capacity,1,
        admission_workspace,failure)) return false;
    if(admission_workspace.bytes>SIZE_MAX) { failure={0x00220008u,0,0}; return false; }
    plan.activation_scratch_bytes=static_cast<std::size_t>(admission_workspace.bytes);
    std::size_t arena=0;
    if(!BattleStorage::RequiredBytes(plan,arena)) {
        for(unsigned i=0;i<kBattleStorageSlots;++i) {
            const auto& slot=plan.slots[i];
            if(!slot.valid || !slot.alignment || (slot.alignment&(slot.alignment-1))) {
                failure={((0x10u+i)<<20)|0x00020008u,presentation_entities,0}; return false;
            }
        }
        failure={0x00220008u,presentation_entities,0}; return false;
    }
    arenaBytes=arena;
    admission=AdmissionPhase::Planned;
    return true;
}
bool ReserveAdmission() noexcept {
    if(!started || active || admission!=AdmissionPhase::Planned) return false;
    const bool ready=storage.Reserve(plan);
    // A refused OS rollback may still hold a candidate reservation.
    runtime_storage_bytes.store(storage.Accounting().arena_reserved_bytes,std::memory_order_release);
    if(ready) admission=AdmissionPhase::Reserved;
    return ready;
}
bool RequiredRemainingBytes(std::uint64_t& remainingBytes,AdmissionParts& parts,
    kntwr_loco::BattleActivationFailure& failure) noexcept {
    failure={};
    parts={};
    if(!started || active || admission!=AdmissionPhase::Reserved) {
        failure={0x00120008u,0,0}; return false;
    }
    const auto scratch=storage.Scratch();
    kntwr_loco::BattleActivationEstimate shared{};
    if(!kntwr_loco::EstimateBattleActivation(reinterpret_cast<void*>(binding.model),binding.capacity,1,
        admission_workspace,scratch.data,scratch.bytes,shared,failure)) {
        if(!failure.reason) failure={0x00420008u,0,0};
        return false;
    }
    const std::uint64_t overhead=BattleAdapterActivationOverheadBytes();
    if(shared.virtualAllocationBytes>UINT64_MAX-overhead ||
        shared.allocatorCapacityBytes>UINT64_MAX-overhead-shared.virtualAllocationBytes) {
        failure={0x00320008u,0,0}; return false;
    }
    // Available VA already excludes this candidate. Never charge it twice.
    remainingBytes=overhead+shared.virtualAllocationBytes+shared.allocatorCapacityBytes;
    parts={storage.Accounting().arena_reserved_bytes,shared.virtualAllocationBytes,
        shared.allocatorCapacityBytes,overhead};
    admission=AdmissionPhase::Estimated;
    return true;
}
bool Activate(bool (*postallocationCheck)(void*),void* context) noexcept {
    if(!started || active || admission!=AdmissionPhase::Estimated || !postallocationCheck) return false;
    g_battle_probe_timing_active=binding.probe_timing || kntwr_pool_census::Enabled();
    site2_snapshot_ready=false; site2_comparison_ready=false;
    if(BattleProbeTimingActive() && !site2_probe_rows &&
       capacity.current_occurrences<=SIZE_MAX/sizeof(Site2ProbeRow)) {
        const auto bytes=static_cast<std::size_t>(capacity.current_occurrences)*sizeof(Site2ProbeRow);
        site2_probe_rows=static_cast<Site2ProbeRow*>(VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        if(site2_probe_rows) site2_probe_bytes=bytes; // Optional probe OOM never changes activation.
    }
    if(!ActivateBattleAdapter(binding.manager,binding.capacity,binding.pool,binding.partitions)) return false;
    std::size_t pool_reserved=0,pool_committed=0;
    if(!MeasureBattlePoolStorage(binding.pool,pool_reserved,pool_committed)) return false;
    const std::uint64_t retained=BattleAdapterStorageBytes()+site2_probe_bytes;
    const std::uint64_t shared=kntwr_loco::StorageBytes();
    const std::uint64_t legacy=BattleAdapterLegacySpeculationBytes();
    if(retained<shared || retained>SIZE_MAX-pool_reserved || retained>SIZE_MAX-pool_committed || legacy>SIZE_MAX) return false;
    // Shared CRT geometry is attributable retained capacity, not an exclusive heap-VA claim.
    plan.external_reserved_bytes=static_cast<std::size_t>(retained)+pool_reserved;
    plan.external_committed_bytes=static_cast<std::size_t>(retained)+pool_committed;
    plan.legacy_speculation_bytes=static_cast<std::size_t>(legacy);
    const auto own_retained=retained-shared;
    if(own_retained>UINT64_MAX-storage.Accounting().arena_reserved_bytes) return false;
    // Publish actual retained allocation even if a later pin/reset/route rollback refuses.
    runtime_storage_bytes.store(storage.Accounting().arena_reserved_bytes+own_retained,std::memory_order_release);
    if(!postallocationCheck(context)) return false;
    if(!storage.Activate(plan)) return false;
    if(!state.Reset(storage.Lease(BattleStorageSlot::State),capacity) ||
       !ResetBattleAdapter(storage.Lease(BattleStorageSlot::Adapter),capacity) ||
       !spatial.Reset(storage.Lease(BattleStorageSlot::Spatial),spatial_capacity) ||
       !collision.Reset(storage.Lease(BattleStorageSlot::Collision),capacity.persistent_entities) ||
       !movement.Reset(storage.Lease(BattleStorageSlot::Movement),capacity) ||
       !formation::Reset(storage.Lease(BattleStorageSlot::Formation)) ||
       !presentation.Reset(storage.Lease(BattleStorageSlot::Presentation),presentation_entities,capacity.current_occurrences)) return false;
    EstablishBattleFp();
    const auto tick=*reinterpret_cast<const std::uint32_t*>(binding.model+0x58u);
    if(!presentation.ConfigureNative(binding.model,binding.image_base) ||
       !presentation.ConfigureSchedule(binding.pool,binding.partitions) ||
       !presentation.BeginUpdate() || !state.BeginPhase(BattlePhase::Preparation,tick) ||
       !CaptureBattleState(state,binding.manager,kBattleFieldAll,BattleCaptureSource::Geometry) ||
       !state.SealPhaseInputs() ||
       !state.CommitPhase(BattlePhase::Preparation)) return false;
    const auto initial_publication=presentation.Initialize(state);
    if(initial_publication==BattlePresentationResult::Error) return false;
    if(initial_publication==BattlePresentationResult::Retired) return false;
    if(!InstallFormationRoutes()) return false;
    const formation::Binding formation_binding={binding.image_base-0x400000u,binding.pool,binding.partitions,
        binding.tick_owner,binding.epoch_mask,binding.routed_mask};
    if(!formation::Start(formation_binding)) { RestoreFormationRoutes(); return false; }
    formation_route_state=FormationRouteState::Armed; // all gates are pinned/installed before arming
    receipt_sequence.fetch_add(1,std::memory_order_acq_rel);
    for(auto& word:receipt) word.store(0,std::memory_order_relaxed);
    processed_rows=0; completed_occurrences=0;
    receipt[0].store(KNTWR_BATTLE_VERSION,std::memory_order_relaxed); receipt[1].store(1,std::memory_order_relaxed);
    const auto& account=storage.Accounting();
    Set64(12,account.arena_reserved_bytes); Set64(14,account.arena_committed_bytes);
    Set64(16,account.external_reserved_bytes); Set64(18,account.external_committed_bytes);
    receipt[20].store(static_cast<std::uint32_t>(legacy),std::memory_order_relaxed);
    receipt[21].store(1,std::memory_order_relaxed);
    receipt_sequence.fetch_add(1,std::memory_order_release);
    invocation=InvocationPhase::Closed;
    active=true;
    return true;
}
bool BeginTick() noexcept {
    if(!active || invocation!=InvocationPhase::Closed) return FailInvocation();
    invocation=InvocationPhase::Idle;
    return true;
}
void Site2Snapshot() noexcept {
    if(!BattleProbeTimingActive()) return;
    site2_snapshot_ready=false; site2_comparison_ready=false;
    if(!active || invocation!=InvocationPhase::Preparation || !site2_probe_rows) return;
    __try {
        const auto count=Site2ProbeWord(binding.manager,0x260),list=Site2ProbeWord(binding.manager,0x264);
        if(count>capacity.current_occurrences || count>site2_probe_bytes/sizeof(Site2ProbeRow) || (count && !list) ||
           count>(UINT32_MAX-list)/4u) return;
        Site2ProbeScan scan{list,count,binding.partitions,false};
        if(!RunSite2ProbeScan(scan)) return;
        site2_probe_list=list; site2_probe_count=count;
        site2_snapshot_ready=true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        // Measurement-only fault: do not change the native invocation outcome.
    }
}
void Site2Compare() noexcept {
    if(!BattleProbeTimingActive()) return;
    site2_comparison_ready=false;
    if(!site2_snapshot_ready) return;
    site2_snapshot_ready=false;
    if(!active || invocation!=InvocationPhase::Preparation) return;
    __try {
        // Require the SAME array, count and pointer at every ordinal, including
        // holes. A mutation invalidates the whole sample rather than comparing
        // different rows. Neither point modifies this quiescent native list.
        if(Site2ProbeWord(binding.manager,0x260)!=site2_probe_count ||
           Site2ProbeWord(binding.manager,0x264)!=site2_probe_list) return;
        Site2ProbeScan scan{site2_probe_list,site2_probe_count,binding.partitions,true};
        if(!RunSite2ProbeScan(scan)) return;
        for(unsigned field=0;field<6;++field) {
            site2_probe_delta[field]=0;
            for(std::uint32_t lane=0;lane<scan.lanes;++lane)
                site2_probe_delta[field]+=scan.deltas[lane].fields[field];
        }
        site2_comparison_ready=true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        // Do not publish partial deltas or let probe reads affect native work.
    }
}
bool BeginPreparation(std::uint64_t tick) noexcept {
    EstablishBattleFp();
    if(!active || invocation!=InvocationPhase::Idle || !presentation.BeginUpdate() ||
       !state.BeginPhase(BattlePhase::Preparation,tick)) return FailInvocation();
    invocation=InvocationPhase::Preparation;
    return true;
}
bool FinishPreparation() noexcept {
    EstablishBattleFp();
    if(!active || invocation!=InvocationPhase::Preparation ||
       !state.CommitPhase(BattlePhase::Preparation)) return FailInvocation();
    invocation=InvocationPhase::Prepared;
    // Preparation owns native Armies/formation work, not a compact-state consumer.
    // Keep the last completed SIM counts until Collision samples its live inputs.
    if(BattleProbeTimingActive() && site2_comparison_ready) {
        CommitBattleProbe(g_site2_rowdelta_probe,[](Site2RowDeltaProbe& probe) noexcept {
            probe.rows_scanned+=site2_probe_delta[0]; probe.pose+=site2_probe_delta[1];
            probe.lifecycle+=site2_probe_delta[2]; probe.association+=site2_probe_delta[3];
            probe.motion_target+=site2_probe_delta[4]; probe.order_state+=site2_probe_delta[5];
        });
        site2_comparison_ready=false;
    }
    Evidence(2,0); return true;
}
// Consumer captures discover identities when they are first needed. Collision
// refreshes registry geometry; Brain and Movement refresh associations and then
// their live action-row inputs. Preparation does not observe transient rows.
bool Collision() noexcept {
    if(!active || invocation!=InvocationPhase::Prepared) return FailInvocation();
    LARGE_INTEGER capture_begin{},capture_end{},spatial_begin{},spatial_end{};
    if(BattleProbeTimingActive()) QueryPerformanceCounter(&capture_begin);
    // Collision consumes pose and identity only; Brain refreshes associations
    // before their next consumer. Structural absence is sampled there, not here.
    if(!Capture(BattlePhase::Collision,kBattleFieldPose,BattleCaptureSource::Geometry) ||
       !state.SealPhaseInputs()) return FailInvocation();
    if(BattleProbeTimingActive()) QueryPerformanceCounter(&capture_end);
    if(BattleProbeTimingActive()) QueryPerformanceCounter(&spatial_begin);
    const auto* grid=kntwr_loco::ReadGridForCollision(reinterpret_cast<void*>(binding.manager));
    if(!grid || !spatial.Prepare(state.PhaseView(),*grid,binding.pool,binding.partitions)) return FailInvocation();
    if(BattleProbeTimingActive()) QueryPerformanceCounter(&spatial_end);
    if(!collision.Run(state,spatial.View(),binding.manager,binding.pool,binding.partitions) ||
       !state.CommitPhase(BattlePhase::Collision)) return FailInvocation();
    CommitCollisionCpuProbe();
    // One complete addition only after commit; failed phases publish nothing.
    // compute_total includes shaped_owner, so their difference is elapsed
    // worker/join/other compute overhead, never an exact worker CPU measurement.
    const auto& timing=collision.DiagnosticTiming();
    CommitBattleProbe(g_collision_timing_probe,[&](CollisionTimingProbe& probe) {
        probe.capture_seal+=static_cast<std::uint64_t>(capture_end.QuadPart-capture_begin.QuadPart);
        probe.spatial_prepare+=static_cast<std::uint64_t>(spatial_end.QuadPart-spatial_begin.QuadPart);
        probe.input_capture+=timing.input_capture;
        probe.compute_total+=timing.compute_total;
        probe.shaped_owner+=timing.shaped_owner;
        probe.publication+=timing.publication;
    });
    const auto& stream=collision.DiagnosticStream();
    CommitBattleProbe(g_collision_stream_probe,[&](CollisionStreamProbe& probe) {
        probe.rows_recorded+=stream.rows_recorded;
        probe.records+=stream.records;
        probe.candidates+=stream.candidates;
        probe.accepted+=stream.accepted;
        probe.refused_rows+=stream.refused_rows;
        // Accumulate per-interval high-water marks so snapshot differences retain the mean.
        probe.pool_highwater+=stream.pool_highwater;
    });
    invocation=InvocationPhase::Collision;
    std::uint64_t rows=0;
    for(BattleIndex row=0;row<state.TableCounts().entities;++row)
        if(collision.Outputs()[row].processed) ++rows;
    Evidence(3,rows); return true;
}
bool Brain() noexcept {
    if(!active || invocation!=InvocationPhase::Collision ||
       !Capture(BattlePhase::Brain,kBattleFieldAssociation,BattleCaptureSource::Registry) ||
       !BattleIntentBegin(state)) return FailInvocation();
    const bool ran=RunBattleBrain(state,binding.image_base,binding.pool,binding.partitions,binding.manager);
    const bool ended=BattleIntentEnd(state);
    if(!ran || !ended || !state.CommitPhase(BattlePhase::Brain)) return FailInvocation();
    invocation=InvocationPhase::Brain;
    receipt[5].fetch_add(static_cast<std::uint32_t>(BattleIntentRecords()),std::memory_order_relaxed);
    // Swept entries: the live native dispatch-list length; the occurrence table
    // is rebuilt by Movement, not the fused Brain pass.
    Evidence(4,*reinterpret_cast<const std::uint32_t*>(
        static_cast<std::uintptr_t>(binding.manager)+0x260u)); return true;
}
bool Movement() noexcept {
    if(!active || invocation!=InvocationPhase::Brain ||
       !Capture(BattlePhase::Movement,kBattleFieldAssociation|kBattleFieldRoles,BattleCaptureSource::Registry) ||
       !movement.Run(state,binding.pool,binding.partitions,binding.manager) ||
       !state.CommitPhase(BattlePhase::Movement)) return FailInvocation();
    CommitMovementCensus();
    invocation=InvocationPhase::Movement;
    completed_occurrences=state.TableCounts().occurrences;
    Evidence(6,movement.CompletedOccurrences());
    return true;
}
BattleTickResult FinishTick() noexcept {
    if(!active) { FailInvocation(); return BattleTickResult::Error; }
    if(invocation==InvocationPhase::Idle) {
        invocation=InvocationPhase::Closed;
        return BattleTickResult::Completed;
    }
    if(invocation!=InvocationPhase::Movement) {
        FailInvocation(); return BattleTickResult::Error;
    }
    // Movement is already committed. The native/AI/cavalry tail has completed at this barrier;
    // capture its final presentation inputs without recapturing or recommitting SIM state.
    const auto publication=presentation.FinishUpdate(state);
    if(publication==BattlePresentationResult::Error) { FailInvocation(); return BattleTickResult::Error; }
    invocation=InvocationPhase::Closed;
    if(publication==BattlePresentationResult::Retired) return BattleTickResult::Retired;
    Evidence(7,state.TableCounts().entities);
    // Committed only after the complete tick (presentation C1 counters land in the same interval).
    CommitBattleAdapterProbes();
    return BattleTickResult::Completed;
}
BattleTickResult RetireTick() noexcept {
    if(!active || invocation==InvocationPhase::Closed || invocation==InvocationPhase::Failed) {
        FailInvocation(); return BattleTickResult::Error;
    }
    presentation.RetireUpdate();
    invocation=InvocationPhase::Closed;
    return BattleTickResult::Retired;
}
bool DisarmFormation() noexcept {
    // Do not disarm the adapter behind a remaining native call-site hook.
    return formation::CanStop() && RestoreFormationRoutes() && formation::Stop();
}
bool Stop() noexcept {
    if(!DisarmFormation()) return false;
    if(site2_probe_rows && VirtualFree(site2_probe_rows,0,MEM_RELEASE)) {
        site2_probe_rows=nullptr; site2_probe_bytes=0;
    }
    site2_snapshot_ready=false; site2_comparison_ready=false;
    if(started) {
        if(!formation::Reset({nullptr,0})) return false;
        presentation.CancelUpdate();
        StopBattleAdapter();
        runtime_storage_bytes.store(storage.Accounting().arena_reserved_bytes,std::memory_order_release);
        state.EndLifetime();
        if(!storage.Release()) return false;
    }
    active=false; started=false;
    invocation=InvocationPhase::Closed;
    admission=AdmissionPhase::Unplanned;
    admission_workspace={};
    runtime_storage_bytes.store(0,std::memory_order_release);
    receipt[21].store(0,std::memory_order_release);
    return true;
}
void __fastcall FormationAssignGate(void* receiver,void* edx,std::uint32_t slots,
    std::uint32_t flag,std::uint32_t entries,std::uint32_t layout) {
    CallFormationRoute(0,receiver,edx,slots,flag,entries,layout);
}
void __fastcall FormationCacheAssignGate(void* receiver,void* edx,std::uint32_t slots,
    std::uint32_t flag,std::uint32_t entries,std::uint32_t layout) {
    CallFormationRoute(1,receiver,edx,slots,flag,entries,layout);
}
bool Active() noexcept { return active; }
const BattlePresentation* Presentation() noexcept { return active ? &presentation : nullptr; }
void ResetReceipt() noexcept {
    receipt_sequence.fetch_add(1,std::memory_order_acq_rel);
    for(auto& word:receipt) word.store(0,std::memory_order_relaxed);
    processed_rows=0; completed_occurrences=0;
    receipt_sequence.fetch_add(1,std::memory_order_release);
}
void RecordFormationAssignment(std::uint32_t solver_calls,std::uint32_t cost_rows,std::uint32_t entries) noexcept {
    receipt_sequence.fetch_add(1,std::memory_order_acq_rel);
    receipt[24].fetch_add(1,std::memory_order_relaxed);
    receipt[25].fetch_add(solver_calls,std::memory_order_relaxed);
    receipt[26].fetch_add(cost_rows,std::memory_order_relaxed);
    receipt[27].fetch_add(entries,std::memory_order_relaxed);
    receipt_sequence.fetch_add(1,std::memory_order_release);
}
void Snapshot(std::uint32_t* words) noexcept {
    if(!words) return;
    for(;;) {
        const auto before=receipt_sequence.load(std::memory_order_acquire);
        if(before&1u) { YieldProcessor(); continue; }
        for(unsigned i=0;i<kBattleReceiptWords;++i) words[i]=receipt[i].load(std::memory_order_relaxed);
        if(before==receipt_sequence.load(std::memory_order_acquire)) return;
    }
}
std::uint64_t StorageBytes() noexcept {
    return runtime_storage_bytes.load(std::memory_order_acquire);
}
} // namespace kntwr_battle
