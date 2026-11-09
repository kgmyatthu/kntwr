#include "native_battle_collision.h"
#include "native_battle_adapter.h"
#include "native_battle_intent.h"
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <limits>
#include <emmintrin.h>

namespace kntwr_battle {
// Independent owner-published census: version, sequence, completed, six counters.
struct alignas(8) CollisionCpuProbe {
    std::uint32_t version=1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed=0;
    std::uint64_t prefilter_qpc=0, refine_qpc=0, interact_predict_qpc=0;
    std::uint64_t publish_replay_qpc=0, compute_lane_cpu_qpc_sum=0, records=0;
};
static_assert(sizeof(CollisionCpuProbe)==64 && alignof(CollisionCpuProbe)==8 &&
    offsetof(CollisionCpuProbe,version)==0 && offsetof(CollisionCpuProbe,sequence)==4 &&
    offsetof(CollisionCpuProbe,completed)==8 && offsetof(CollisionCpuProbe,prefilter_qpc)==16 &&
    offsetof(CollisionCpuProbe,refine_qpc)==24 && offsetof(CollisionCpuProbe,interact_predict_qpc)==32 &&
    offsetof(CollisionCpuProbe,publish_replay_qpc)==40 && offsetof(CollisionCpuProbe,compute_lane_cpu_qpc_sum)==48 &&
    offsetof(CollisionCpuProbe,records)==56,"Collision CPU census wire must stay exactly 64 bytes");
static_assert(std::atomic<std::uint32_t>::is_always_lock_free,"Collision CPU census must not add locks");
CollisionCpuProbe g_collision_cpu_probe;

namespace {
struct CollisionCpuCounters {
    std::uint64_t prefilter_qpc=0, refine_qpc=0, interact_predict_qpc=0;
    std::uint64_t publish_replay_qpc=0, compute_lane_cpu_qpc_sum=0, records=0;
    std::uint32_t prefilter_samples=0, refine_samples=0, interact_samples=0;
};
// Owner per-pair regions sample one call in sixteen. QPC totals are estimates
// scaled by 16; all stream/contact/record counters remain exact. No probes-OFF QPC.
CollisionCpuCounters collision_cpu_interval{};
struct alignas(64) CollisionLaneCpu {
    std::uint64_t qpc=0;
};
static_assert(sizeof(CollisionLaneCpu)==64,"Collision CPU lanes must not share cache lines");
CollisionLaneCpu collision_lane_cpu[kBattleScheduleMaxPartitions]{};
float Add(float a,float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a),_mm_set_ss(b))); }
float Sub(float a,float b) { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a),_mm_set_ss(b))); }
float Mul(float a,float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a),_mm_set_ss(b))); }
float Div(float a,float b) { return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a),_mm_set_ss(b))); }
float Abs(float value) { return _mm_cvtss_f32(_mm_andnot_ps(_mm_set_ss(-0.0f),_mm_set_ss(value))); }
bool Greater(float a,float b) { return _mm_comigt_ss(_mm_set_ss(a),_mm_set_ss(b))!=0; }
bool CurrentCollisionView(const BattleSpatialView& v) {
    return v.input.owner && v.input.owner->IsCurrent(v.input) && v.input.phase==BattlePhase::Collision &&
        v.preparation && v.current_preparation && *v.current_preparation==v.preparation && v.grid &&
        v.grid->generation==v.grid_generation && v.grid->epoch==v.grid_epoch;
}
bool CurrentCollisionQuery(const BattleSpatialView& v,const BattleSpatialCursor& c) {
    return !c.fault && CurrentCollisionView(v) && c.preparation==v.preparation &&
        c.lane<v.query_lanes && v.query_sequences && c.query_sequence==v.query_sequences[c.lane];
}
bool HasGridQuery(const BattleSpatialView& v,BattleIndex row) {
    const auto grid_row=v.slot_to_grid[row];
    return grid_row!=kNoBattleIndex && v.grid->inserted[grid_row]!=0;
}
bool EntityQuery(const BattleSpatialView& v,BattleIndex row,BattleSpatialCursor& cursor,std::uint32_t lane=0) {
    const auto grid_row=v.slot_to_grid[row];
    if (grid_row==kNoBattleIndex || !v.grid->inserted[grid_row]) return false;
    return BeginCellQuery(v,v.grid->left[grid_row],v.grid->right[grid_row],
        v.grid->top[grid_row],v.grid->bottom[grid_row],cursor,lane);
}
template<class T> bool Reserve(std::size_t& bytes,std::uint32_t count) {
    constexpr auto maximum=(std::numeric_limits<std::size_t>::max)();
    const auto padding=(alignof(T)-bytes%alignof(T))%alignof(T);
    if (bytes>maximum-padding) return false;
    bytes+=padding;
    if (count>(maximum-bytes)/sizeof(T)) return false;
    bytes+=static_cast<std::size_t>(count)*sizeof(T);
    return true;
}
template<class T> T* Carve(std::byte* base,std::size_t& bytes,std::uint32_t count) {
    bytes+=(alignof(T)-bytes%alignof(T))%alignof(T);
    auto result=reinterpret_cast<T*>(base+bytes);
    bytes+=static_cast<std::size_t>(count)*sizeof(T);
    return result;
}
constexpr std::uint32_t kPairChunk=1024;
std::uint32_t PairSlots(std::uint32_t entities,std::uint32_t override_slots) {
    return override_slots?override_slots:(std::max)(4096u,entities/2);
}
}

// Called by the phase owner only after successful BattleState::CommitPhase.
// Failed or standalone Compute/Run attempts never advance the published census.
void CommitCollisionCpuProbe() noexcept {
    CommitBattleProbe(g_collision_cpu_probe,[](auto& probe) {
        probe.prefilter_qpc+=collision_cpu_interval.prefilter_qpc;
        probe.refine_qpc+=collision_cpu_interval.refine_qpc;
        // InteractBattleCollision includes Predict and its ordered contact Replay;
        // this boundary deliberately does not claim to isolate Predict internally.
        probe.interact_predict_qpc+=collision_cpu_interval.interact_predict_qpc;
        // Inclusive joined publication minus sampled subregions. Sampling can
        // overestimate short intervals, so never wrap the unsigned residue.
        const auto subregions=collision_cpu_interval.prefilter_qpc+collision_cpu_interval.refine_qpc+
            collision_cpu_interval.interact_predict_qpc;
        probe.publish_replay_qpc+=collision_cpu_interval.publish_replay_qpc>subregions?
            collision_cpu_interval.publish_replay_qpc-subregions:0;
        probe.compute_lane_cpu_qpc_sum+=collision_cpu_interval.compute_lane_cpu_qpc_sum;
        probe.records+=collision_cpu_interval.records; // Retained pair records, not occurrence replays.
    });
}

BattleStorageRequirement BattleCollision::StorageRequirement(std::uint32_t entities,std::uint32_t pair_slot_override) {
    std::size_t bytes=0;
    const auto slots=PairSlots(entities,pair_slot_override);
    // Every lane can make at most one final exhausted claim beyond the pool.
    const bool valid=slots<=static_cast<std::uint32_t>((std::numeric_limits<long>::max)())-
            kPairChunk*kBattleScheduleMaxPartitions &&
        Reserve<BattleCollisionInput>(bytes,entities) && Reserve<BattleShapeParameters>(bytes,entities) &&
        Reserve<BattleCollisionOutput>(bytes,entities) &&
        Reserve<BattleIndex>(bytes,entities) && Reserve<std::uint32_t>(bytes,entities) &&
        Reserve<BattleCollisionRow>(bytes,entities) &&
        Reserve<BattleCollisionLane>(bytes,kBattleScheduleMaxPartitions) && Reserve<PoolCursor>(bytes,1) &&
        Reserve<BattleCollisionPair>(bytes,slots);
    return {valid?bytes:0,alignof(BattleCollisionLane),valid};
}
bool BattleCollision::Reset(const BattleStorageLease& lease,std::uint32_t entities,std::uint32_t pair_slot_override) {
    const auto required=StorageRequirement(entities,pair_slot_override);
    if (!required.valid || lease.bytes<required.bytes || (required.bytes && (!lease.data ||
        reinterpret_cast<std::uintptr_t>(lease.data)%required.alignment))) return false;
    std::size_t bytes=0;
    inputs_=entities?Carve<BattleCollisionInput>(lease.data,bytes,entities):nullptr;
    shapes_=entities?Carve<BattleShapeParameters>(lease.data,bytes,entities):nullptr;
    outputs_=entities?Carve<BattleCollisionOutput>(lease.data,bytes,entities):nullptr;
    first_occurrence_=entities?Carve<BattleIndex>(lease.data,bytes,entities):nullptr;
    occurrences_=entities?Carve<std::uint32_t>(lease.data,bytes,entities):nullptr;
    row_span_=entities?Carve<BattleCollisionRow>(lease.data,bytes,entities):nullptr;
    lane_=Carve<BattleCollisionLane>(lease.data,bytes,kBattleScheduleMaxPartitions);
    pool_next_=Carve<PoolCursor>(lease.data,bytes,1);
    pair_slots_=PairSlots(entities,pair_slot_override);
    pairs_=Carve<BattleCollisionPair>(lease.data,bytes,pair_slots_);
    capacity_=entities;
    state_=nullptr;
    spatial_={};
    stream_preparation_=0;
    contacts_=0;
    stream_counters_={};
    return true;
}

bool BattleCollision::PrefilterPair(BattleIndex r,BattleIndex s,bool shaped,Pair& p) const {
    p.candidate=false;
    const auto& a=inputs_[r]; const auto& b=inputs_[s];
    const auto& hot=spatial_.input.hot;
    if (r==s || first_occurrence_[r]==kNoBattleIndex || first_occurrence_[s]<first_occurrence_[r] ||
        !a.active || !(a.flags&3u) || b.done || b.active!=1 ||
        a.exclusion==hot.ids[s].full_serial || b.exclusion==hot.ids[r].full_serial ||
        static_cast<bool>(a.has_shape||b.has_shape)!=shaped) return false;
    const bool both=a.team!=0 && b.team!=0;
    p.different=both && a.team!=b.team;
    const std::uint32_t mask=both?(p.different?2u:1u):4u;
    if (!(a.flags&b.flags&mask)) return false;
    const float dy=Sub(hot.y[r],hot.y[s]);
    if (!Greater(Greater(0,dy)?hot.extent[r]:hot.extent[s],Abs(dy))) return false;
    p.rr=hot.radius[r]; p.rs=hot.radius[s];
    if (p.different) {
        if (a.adjust==1) p.rr=Add(p.rr,constants_.bump);
        if (b.adjust==1) p.rs=Add(p.rs,constants_.bump);
    }
    p.dx=Sub(hot.x[s],hot.x[r]); p.dz=Sub(hot.z[s],hot.z[r]);
    const float sum=Add(p.rs,p.rr);
    p.threshold=Mul(sum,sum);
    const float dx2=Mul(p.dx,p.dx),dz2=Mul(p.dz,p.dz);
    if (Greater(dx2,p.threshold) || Greater(dz2,p.threshold)) return false;
    p.distance=Add(dz2,dx2);
    if (!Greater(p.threshold,p.distance)) return false;
    p.candidate=true;
    return true;
}
bool BattleCollision::RefinePairShape(BattleIndex r,BattleIndex s,Pair& p,bool& accepted) {
    // Both stream replay and MakePair(false) observe fresh native tables/headings.
    const bool sample=BattleProbeTimingActive() && ((collision_cpu_interval.refine_samples++&15u)==0);
    LARGE_INTEGER begin{},end{};
    if (sample) QueryPerformanceCounter(&begin);
    const bool refined=RefineBattleCollisionShape(*state_,r,s,p.dx,p.dz,p.rr,p.rs,p.threshold);
    if (sample) {
        QueryPerformanceCounter(&end);
        collision_cpu_interval.refine_qpc+=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart)*16;
    }
    if (!refined) return false;
    accepted=Greater(p.threshold,p.distance);
    return true;
}
bool BattleCollision::MakePair(BattleIndex r,BattleIndex s,bool shaped,Pair& p,bool& accepted,bool numeric) {
    accepted=false;
    bool candidate;
    if (numeric) candidate=PrefilterPair(r,s,shaped,p);
    else {
        const bool sample=BattleProbeTimingActive() && ((collision_cpu_interval.prefilter_samples++&15u)==0);
        LARGE_INTEGER begin{},end{};
        if (sample) QueryPerformanceCounter(&begin);
        candidate=PrefilterPair(r,s,shaped,p);
        if (sample) {
            QueryPerformanceCounter(&end);
            collision_cpu_interval.prefilter_qpc+=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart)*16;
        }
    }
    if (!candidate) return true;
    const auto& a=inputs_[r]; const auto& b=inputs_[s];
    const auto& hot=spatial_.input.hot;
    float rr=p.rr,rs=p.rs,threshold=p.threshold;
    const float distance=p.distance;
    const bool different=p.different;
    if (shaped) {
        if (numeric) {
            const float radians=ComputeBattleAtanRadians(p.dx,p.dz);
            const __m128 scale=_mm_castsi128_ps(_mm_cvtsi32_si128(0x4622F983));
            const auto angle=static_cast<std::uint16_t>(_mm_cvtss_si32(_mm_mul_ss(_mm_set_ss(radians),scale)));
            if (a.has_shape) {
                const auto index=static_cast<std::uint8_t>(static_cast<std::uint16_t>(angle-hot.headings[r])>>8);
                rr=Mul(BattleShapeRadius(shapes_[r],index),rr);
            }
            if (b.has_shape) {
                const auto index=static_cast<std::uint8_t>(
                    static_cast<std::uint16_t>(static_cast<std::uint16_t>(angle-hot.headings[s])+constants_.shape_bias)>>8);
                rs=Mul(BattleShapeRadius(shapes_[s],index),rs);
            }
            const float shaped_sum=Add(rr,rs);
            threshold=Mul(shaped_sum,shaped_sum);
        } else {
            if (!RefinePairShape(r,s,p,accepted)) return false;
            return true;
        }
        if (!Greater(threshold,distance)) return true;
    }
    if (!numeric) { accepted=true; return true; }
    float weight=Mul(a.inverse,b.mass);
    if (b.fixed==1) weight=constants_.one;
    else if (different) {
        if (a.adjust==1) weight=Mul(weight,constants_.weight_r);
        if (b.adjust==1) weight=Mul(weight,constants_.weight_s);
    }
    const float q=Sub(Greater(distance,constants_.crossover)?Div(threshold,distance):Mul(threshold,constants_.far_scale),constants_.one);
    const float minimum=_mm_cvtss_f32(_mm_min_ss(_mm_set_ss(weight),_mm_set_ss(constants_.one)));
    const float maximum=_mm_cvtss_f32(_mm_max_ss(_mm_set_ss(weight),_mm_set_ss(constants_.one)));
    const float owner=Mul(minimum,q),neighbor=Div(q,maximum);
    p.px=Mul(owner,p.dx); p.pz=Mul(owner,p.dz);
    p.nx=Mul(neighbor,p.dx); p.nz=Mul(neighbor,p.dz);
    accepted=true;
    return true;
}

void BattleCollision::RetainRow(BattleIndex row,BattleCollisionPair (&runs)[2][64],
    const std::uint32_t (&counts)[2],bool refused,BattleCollisionLane& lane) {
    const auto count=counts[0]+counts[1];
    if (!refused && !count) return;
    if (!refused && count>lane.end-lane.next && !lane.pool_exhausted) {
        const auto first=static_cast<std::uint32_t>(InterlockedExchangeAdd(&pool_next_->next,kPairChunk));
        if (first<pair_slots_) {
            lane.next=first;
            lane.end=first+(std::min)(kPairChunk,pair_slots_-first);
            lane.pool_exhausted=lane.end==pair_slots_;
        } else {
            // Keep any tail of this lane's previous chunk for narrower rows.
            lane.pool_exhausted=1;
        }
    }
    if (refused || count>lane.end-lane.next) {
        row_span_[row]={0,BattleCollisionRow::kRefused};
        ++lane.refused_rows;
        return;
    }
    auto* destination=pairs_+lane.next;
    if (!counts[0] || !counts[1]) {
        const auto run=counts[0]?0u:1u;
        std::memcpy(destination,runs[run],static_cast<std::size_t>(count)*sizeof(*destination));
    } else {
        const auto& ids=spatial_.input.hot.ids;
        std::merge(runs[0],runs[0]+counts[0],runs[1],runs[1]+counts[1],destination,
            [&](const BattleCollisionPair& a,const BattleCollisionPair& b) { return ids[a.neighbor]<ids[b.neighbor]; });
    }
    row_span_[row]={lane.next,count};
    lane.next+=count;
    lane.records+=count;
    ++lane.rows_recorded;
    lane.pool_highwater=(std::max)(lane.pool_highwater,lane.next);
}

bool BattleCollision::ComputeRange(BattleIndex begin,BattleIndex end,std::uint32_t lane) {
    if (lane>=spatial_.query_lanes || !CurrentCollisionView(spatial_)) return false;
    LARGE_INTEGER cpu_begin{},cpu_end{};
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&cpu_begin);
    BattleIndex* neighbors=spatial_.query_neighbors+static_cast<std::size_t>(lane)*spatial_.query_neighbor_slots;
    const auto entities=spatial_.input.counts.entities;
    auto& stream_lane=lane_[lane];
    BattleCollisionPair runs[2][64];
    for (BattleIndex r=begin;r<end;++r) {
        auto& output=outputs_[r];
        row_span_[r]={0,0};
        output={inputs_[r].sum_x,inputs_[r].sum_z,inputs_[r].absolute_x,inputs_[r].absolute_z,
            static_cast<std::uint8_t>(inputs_[r].done || first_occurrence_[r]!=kNoBattleIndex)};
        const bool source=first_occurrence_[r]!=kNoBattleIndex;
        const bool destination=inputs_[r].active==1 && !inputs_[r].done;
        if (!source && !destination) continue;
        BattleSpatialCursor cursor;
        if (!HasGridQuery(spatial_,r)) continue;
        if (!EntityQuery(spatial_,r,cursor,lane)) return false;
        std::uint32_t neighbor_count[2]{};
        bool outgoing[2]{},incoming_possible[2]{};
        BattleIndex slot;
        while (NextNeighbor(spatial_,cursor,slot)) {
            if (neighbor_count[0]+neighbor_count[1]>=entities || slot>=entities) return false;
            const bool out_ok=source && inputs_[slot].active==1 && !inputs_[slot].done &&
                first_occurrence_[slot]>=first_occurrence_[r];
            const bool in_ok=destination && first_occurrence_[slot]!=kNoBattleIndex &&
                first_occurrence_[slot]<=first_occurrence_[r];
            if (!out_ok && !in_ok) continue;
            const unsigned shaped=static_cast<unsigned>(inputs_[r].has_shape || inputs_[slot].has_shape);
            outgoing[shaped]=outgoing[shaped] || out_ok;
            incoming_possible[shaped]=incoming_possible[shaped] || in_ok;
            // Grow unshaped forwards and shaped backwards without another buffer
            // or a second traversal. Reverse shaped access restores semantic order.
            neighbors[shaped?entities-1-neighbor_count[1]:neighbor_count[0]]=slot;
            ++neighbor_count[shaped];
        }
        if (cursor.fault) return false;
        std::uint32_t run_counts[2]{};
        bool stream_refused=false;
        // Materialize once, but never interleave the four original subsequences:
        // all unshaped outgoing, unshaped incoming, shaped outgoing, shaped incoming.
        for (unsigned shaped=0;shaped<2;++shaped) {
            for (unsigned incoming=0;incoming<2;++incoming) {
                if (shaped && !CurrentCollisionQuery(spatial_,cursor)) return false;
                if (incoming?!incoming_possible[shaped]:!outgoing[shaped]) continue;
                for (std::uint32_t neighbor=0;neighbor<neighbor_count[shaped];++neighbor) {
                    if (shaped && !CurrentCollisionQuery(spatial_,cursor)) return false;
                    const BattleIndex s=neighbors[shaped?entities-1-neighbor:neighbor];
                    if (incoming) {
                        if (!destination || first_occurrence_[s]==kNoBattleIndex ||
                            first_occurrence_[s]>first_occurrence_[r]) continue;
                    } else if (!source || inputs_[s].active!=1 || inputs_[s].done ||
                        first_occurrence_[s]<first_occurrence_[r]) continue;
                    Pair p; bool accepted=false;
                    const BattleIndex pair_source=incoming?s:r,pair_destination=incoming?r:s;
                    if (!MakePair(pair_source,pair_destination,shaped!=0,p,accepted)) return false;
                    if (!incoming && p.candidate) {
                        stream_lane.candidates+=occurrences_[pair_source];
                        if (run_counts[shaped]==64) stream_refused=true;
                        else if (!stream_refused) runs[shaped][run_counts[shaped]++]={
                            s,0,static_cast<std::uint8_t>((shaped?BattleCollisionPair::kShaped:0) |
                                (p.different?BattleCollisionPair::kDifferent:0)),0,p.dx,p.dz,p.rr,p.rs};
                    }
                    if (!accepted) continue;
                    if (!incoming) stream_lane.contacts+=occurrences_[pair_source];
                    for (std::uint32_t n=0;n<occurrences_[pair_source];++n) {
                        const float x=incoming?p.nx:p.px,z=incoming?p.nz:p.pz;
                        output.sum_x=incoming?Add(output.sum_x,x):Sub(output.sum_x,x);
                        output.sum_z=incoming?Add(output.sum_z,z):Sub(output.sum_z,z);
                        output.absolute_x=Add(output.absolute_x,Abs(x));
                        output.absolute_z=Add(output.absolute_z,Abs(z));
                    }
                }
                // Retain the exhausted query check at each shaped pass transition.
                if (shaped && !CurrentCollisionQuery(spatial_,cursor)) return false;
            }
        }
        if (!CurrentCollisionQuery(spatial_,cursor)) return false;
        RetainRow(r,runs,run_counts,stream_refused,stream_lane);
    }
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&cpu_end);
    collision_lane_cpu[lane].qpc+=static_cast<std::uint64_t>(cpu_end.QuadPart-cpu_begin.QuadPart);
    return true;
}

bool BattleCollision::Publish() {
    if (stream_preparation_!=spatial_.preparation || !CurrentCollisionView(spatial_)) return false;
    for (BattleIndex n=0;n<spatial_.input.counts.occurrences;++n) {
        const BattleIndex r=spatial_.input.occurrence_to_slot[n];
        const auto span=row_span_[r];
        if (!span.count) continue; // Empty occurrences read neither capture nor grid planes.
        if (!CurrentCollisionView(spatial_)) return false;
        if (span.count==BattleCollisionRow::kRefused) {
            // Whole-row fallback: preserve the original query/MakePair(false) path.
            BattleSpatialCursor cursor;
            if (!inputs_[r].active || !(inputs_[r].flags&3u) || !HasGridQuery(spatial_,r)) continue;
            if (!EntityQuery(spatial_,r,cursor)) return false;
            BattleIndex s;
            while (NextNeighbor(spatial_,cursor,s)) {
                Pair p; bool accepted=false;
                const bool shaped=inputs_[r].has_shape || inputs_[s].has_shape;
                if (!MakePair(r,s,shaped,p,accepted,false)) return false;
                if (!accepted) continue;
                {
                    std::uint32_t native_callbacks=0;
                    const bool sample=BattleProbeTimingActive() && ((collision_cpu_interval.interact_samples++&15u)==0);
                    LARGE_INTEGER begin{},end{};
                    if (sample) QueryPerformanceCounter(&begin);
                    const bool interacted=InteractBattleCollision(*state_,r,s,p.dx,p.dz,p.different,native_callbacks);
                    if (sample) {
                        QueryPerformanceCounter(&end);
                        collision_cpu_interval.interact_predict_qpc+=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart)*16;
                    }
                    if (native_callbacks) EstablishBattleFp();
                    if (!interacted) return false;
                }
            }
            if (cursor.fault) return false;
            continue;
        }
        for (std::uint32_t n=0;n<span.count;++n) {
            const auto& record=pairs_[span.first+n];
            if (record.bits & BattleCollisionPair::kShaped) {
                Pair p;
                p.dx=record.dx; p.dz=record.dz; p.rr=record.rr; p.rs=record.rs;
                const float sum=Add(p.rs,p.rr);
                p.threshold=Mul(sum,sum);
                const float dx2=Mul(p.dx,p.dx),dz2=Mul(p.dz,p.dz);
                p.distance=Add(dz2,dx2);
                bool accepted=false;
                if (!RefinePairShape(r,record.neighbor,p,accepted)) return false;
                if (!accepted) continue;
            }
            {
                std::uint32_t native_callbacks=0;
                const bool sample=BattleProbeTimingActive() && ((collision_cpu_interval.interact_samples++&15u)==0);
                LARGE_INTEGER begin{},end{};
                if (sample) QueryPerformanceCounter(&begin);
                const bool interacted=InteractBattleCollision(*state_,r,record.neighbor,record.dx,record.dz,
                    (record.bits & BattleCollisionPair::kDifferent)!=0,native_callbacks);
                if (sample) {
                    QueryPerformanceCounter(&end);
                    collision_cpu_interval.interact_predict_qpc+=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart)*16;
                }
                if (native_callbacks) EstablishBattleFp();
                if (!interacted) return false;
            }
            if (!CurrentCollisionView(spatial_)) return false;
        }
    }
    const bool complete=FinishBattleCollision(manager_);
    EstablishBattleFp();
    return complete;
}
std::uint32_t __cdecl BattleCollision::Work(void* context,std::uint32_t,std::uint32_t,std::uint32_t begin,std::uint32_t end) {
    auto& self=*static_cast<BattleCollision*>(context);
    const auto count=self.spatial_.input.counts.entities;
    const auto lanes=(std::min)(self.partitions_,count);
    if (!lanes) return 1;
    const auto width=count/lanes,extra=count%lanes;
    for (std::uint32_t lane=0;lane<lanes;++lane)
        if (begin==lane*width+(std::min)(lane,extra))
            return self.ComputeRange(begin,end,lane)?0u:1u;
    return 1;
}
std::uint32_t __cdecl BattleCollision::Complete(void* context,std::uint32_t) {
    auto& self=*static_cast<BattleCollision*>(context);
    if (!CurrentCollisionView(self.spatial_)) return 1;
    const auto lanes=(std::min)(self.partitions_,self.spatial_.input.counts.entities);
    for (std::uint32_t lane=0;lane<lanes;++lane) {
        const auto& counters=self.lane_[lane];
        collision_cpu_interval.compute_lane_cpu_qpc_sum+=collision_lane_cpu[lane].qpc;
        collision_cpu_interval.records+=counters.records;
        self.contacts_+=counters.contacts;
        self.stream_counters_.rows_recorded+=counters.rows_recorded;
        self.stream_counters_.records+=counters.records;
        self.stream_counters_.candidates+=counters.candidates;
        self.stream_counters_.refused_rows+=counters.refused_rows;
        self.stream_counters_.pool_highwater=(std::max)(self.stream_counters_.pool_highwater,
            static_cast<std::uint64_t>(counters.pool_highwater));
    }
    self.stream_counters_.accepted=self.contacts_;
    return 0;
}
std::uint32_t __cdecl BattleCollision::PublishComplete(void* context,std::uint32_t) {
    return static_cast<BattleCollision*>(context)->Publish()?0u:1u;
}
bool BattleCollision::Compute(const BattleSpatialView& spatial,const BattleCollisionInput* inputs,
    const BattleShapeParameters* shapes,const BattleCollisionConstants& constants,ntw_pool* pool,std::uint32_t partitions) {
    contacts_=0;
    stream_counters_={};
    stream_preparation_=0;
    timing_.shaped_owner=0;
    collision_cpu_interval={};
    if (!CurrentCollisionView(spatial) ||
        !lane_ || !pool_next_ || !pairs_ || spatial.input.counts.entities>capacity_ ||
        (spatial.input.counts.entities && (!inputs || !shapes)) ||
        !spatial.query_lanes || !spatial.query_sequences ||
        spatial.input.counts.entities>spatial.query_neighbor_slots ||
        (spatial.input.counts.entities && !spatial.query_neighbors) ||
        !partitions || partitions>kBattleScheduleMaxPartitions) return false;
    state_=const_cast<BattleState*>(spatial.input.owner);
    spatial_=spatial; constants_=constants;
    const auto count=spatial.input.counts.entities;
    partitions_=(std::min)(partitions,spatial.query_lanes);
    std::fill_n(lane_,partitions_,BattleCollisionLane{});
    std::fill_n(collision_lane_cpu,partitions_,CollisionLaneCpu{});
    pool_next_->next=0;
    stream_preparation_=spatial.preparation;
    if (count && inputs!=inputs_) std::memcpy(inputs_,inputs,static_cast<std::size_t>(count)*sizeof(*inputs));
    if (count && shapes!=shapes_) std::memcpy(shapes_,shapes,static_cast<std::size_t>(count)*sizeof(*shapes));
    for (BattleIndex row=0;row<count;++row) {
        first_occurrence_[row]=kNoBattleIndex; occurrences_[row]=0;
    }
    for (BattleIndex n=0;n<spatial.input.counts.occurrences;++n) {
        const BattleIndex row=spatial.input.occurrence_to_slot[n];
        if (row>=count) return false;
        if (!inputs_[row].active || !(inputs_[row].flags&3u)) continue;
        if (first_occurrence_[row]==kNoBattleIndex) first_occurrence_[row]=n;
        ++occurrences_[row];
    }
    const BattleScheduleRange range{0,count,&Work,this};
    const BattleSchedulePhase phase{static_cast<std::uint32_t>(BattlePhase::Collision),0,&range,1,&Complete,this};
    BattleScheduleRequest request{};
    request.pool=pool; request.partition_limit=partitions_; request.phases=&phase; request.phase_count=1;
    return ExecuteBattleSchedule(request).status==BattleScheduleStatus::Completed;
}
bool BattleCollision::Run(BattleState& state,const BattleSpatialView& spatial,std::uint32_t manager,ntw_pool* pool,std::uint32_t partitions) {
    if (spatial.input.owner!=&state || !manager || spatial.input.counts.entities>capacity_) return false;
    manager_=manager;
    // Stage clocks share the activation-cached diagnostic timing gate.
    LARGE_INTEGER begin{},end{};
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    const bool captured=CaptureBattleCollision(state,inputs_,shapes_,capacity_,constants_);
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&end);
    timing_.input_capture=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart);
    if (!captured) return false;
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    const bool computed=Compute(spatial,inputs_,shapes_,constants_,pool,partitions);
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&end);
    timing_.compute_total=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart);
    if (!computed) return false;
    // Disjoint output rows publish in lanes; the joined owner continuation alone
    // performs native contact interactions, in unchanged occurrence/pair order.
    const BattleScheduleRange range{0,spatial_.ranked_entities,
        [](void* context,std::uint32_t,std::uint32_t,std::uint32_t first,std::uint32_t last)->std::uint32_t {
            auto& self=*static_cast<BattleCollision*>(context);
            if (!CurrentCollisionView(self.spatial_)) return 1;
            for (BattleIndex rank=first;rank<last;++rank) {
                const BattleIndex row=self.spatial_.rank_to_slot[rank];
                if (self.spatial_.slot_to_grid[row]!=kNoBattleIndex &&
                    !PublishBattleCollision(*self.state_,row,self.outputs_[row])) return 1;
            }
            return 0;
        },this};
    const BattleSchedulePhase phase{static_cast<std::uint32_t>(BattlePhase::Collision),0,&range,1,&PublishComplete,this};
    BattleScheduleRequest request{};
    request.pool=pool; request.partition_limit=partitions_; request.phases=&phase; request.phase_count=1;
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    const bool published=ExecuteBattleSchedule(request).status==BattleScheduleStatus::Completed;
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&end);
    timing_.publication=static_cast<std::uint64_t>(end.QuadPart-begin.QuadPart);
    collision_cpu_interval.publish_replay_qpc=timing_.publication;
    return published;
}
} // namespace kntwr_battle
