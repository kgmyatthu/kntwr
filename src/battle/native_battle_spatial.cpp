#include "native_battle_spatial.h"
#include "native_battle_identity.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <emmintrin.h>
#include <intrin.h>

namespace kntwr_battle {
namespace {
constexpr std::size_t kAlignment = alignof(std::uint64_t);
bool AddArray(std::size_t& bytes, std::size_t count, std::size_t width=sizeof(BattleIndex),
              std::size_t alignment=alignof(BattleIndex)) {
    const auto padding=(alignment-bytes%alignment)%alignment;
    const auto maximum=(std::numeric_limits<std::size_t>::max)();
    if (bytes>maximum-padding || count>(maximum-bytes-padding)/width) return false;
    bytes+=padding+count*width;
    return true;
}
template<class T> T* Carve(std::byte* base,std::size_t& bytes,std::size_t count) {
    bytes+=(alignof(T)-bytes%alignof(T))%alignof(T);
    T* result=base?reinterpret_cast<T*>(base+bytes):nullptr;
    bytes+=count*sizeof(T);
    return result;
}
std::uint32_t QueryCells(const BattleSpatialCapacity& c) { return c.query_cells?c.query_cells:c.memberships; }
bool HeapLess(const BattleSpatialView& v,BattleSpatialHeapNode a,BattleSpatialHeapNode b) {
    const auto ra=v.occupants[a.position],rb=v.occupants[b.position];
    return ra<rb || (ra==rb && a.position<b.position);
}
void SiftDown(const BattleSpatialView& v,BattleSpatialCursor& c,std::uint32_t index) {
    const auto node=c.heap[index];
    while (index<c.heap_count/2) {
        std::uint32_t child=index*2+1;
        if (child+1<c.heap_count && HeapLess(v,c.heap[child+1],c.heap[child])) ++child;
        if (!HeapLess(v,c.heap[child],node)) break;
        c.heap[index]=c.heap[child];
        index=child;
    }
    c.heap[index]=node;
}
bool Current(const BattleSpatialView& v) {
    return v.grid && v.preparation && v.current_preparation && *v.current_preparation==v.preparation &&
        v.grid->generation==v.grid_generation && v.grid->epoch==v.grid_epoch &&
        v.input.owner && v.input.owner->IsCurrent(v.input);
}
// The native grid maps through round-to-nearest(2*scaled - .5), then signed shift.
// Use double only for that exact widened intermediate, just as the native x87 sequence;
// the initial multiply is explicitly single precision. Never inherit caller rounding.
std::uint32_t Cell(float value, const kntwr_loco::GridView& g) {
    const unsigned previous = _mm_getcsr();
    _mm_setcsr(0x1f80);
    const float scaled = _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(value), _mm_set_ss(g.inverse_scale)));
    const __m128d doubled = _mm_add_sd(_mm_mul_sd(_mm_set_sd(scaled),_mm_set_sd(2.0)),_mm_set_sd(-0.5));
    const int rounded = _mm_cvtsd_si32(doubled);
    _mm_setcsr(previous);
    const std::uint32_t cell = static_cast<std::uint32_t>(rounded >> 1) + g.origin;
    return (std::min)(cell, g.maximum);
}
// Stable byte passes in lexicographic BattleId order: incarnation is the low word.
// Reuse the not-yet-live membership plane; eight passes finish in rank_to_slot.
void RadixRanks(const BattleId* ids,BattleIndex* ranks,BattleIndex* scratch,std::uint32_t count) {
    if (count<2) return;
    for (unsigned pass=0;pass<8;++pass) {
        std::uint32_t offsets[256]{};
        const unsigned shift=(pass&3u)*8u;
        const auto byte=[&](BattleIndex slot) {
            return ((pass<4?ids[slot].incarnation:ids[slot].full_serial)>>shift)&255u;
        };
        for (std::uint32_t i=0;i<count;++i) ++offsets[byte(ranks[i])];
        std::uint32_t next=0;
        for (auto& offset:offsets) { const auto size=offset; offset=next; next+=size; }
        for (std::uint32_t i=0;i<count;++i) scratch[offsets[byte(ranks[i])]++]=ranks[i];
        std::swap(ranks,scratch);
    }
}
struct SpatialCells {
    const kntwr_loco::GridView& grid;
    const BattleIndex* grid_to_rank;
    const BattleIndex* rank_to_slot;
    BattleIndex* occupants;
    BattleIndex* membership_counts;
    std::atomic<bool> failed{false};
};
std::uint32_t __cdecl ValidateCells(void* context,std::uint32_t,std::uint32_t,
                                   std::uint32_t first,std::uint32_t last) {
    auto& c=*static_cast<SpatialCells*>(context);
    const auto& grid=c.grid;
    for (auto cell=first;cell<last;++cell) {
        if (grid.cell_ids[cell]>=grid.cell_count || grid.cell_dense[grid.cell_ids[cell]]!=cell+1 ||
            (cell && grid.cell_ids[cell-1]>=grid.cell_ids[cell])) {
            c.failed.store(true,std::memory_order_relaxed); return 0;
        }
        const std::uint32_t x=grid.cell_ids[cell]&((std::uint32_t{1}<<grid.row_shift)-1);
        const std::uint32_t z=grid.cell_ids[cell]>>grid.row_shift;
        const std::uint32_t begin=grid.offsets[cell],end=grid.offsets[cell+1];
        for (auto n=begin;n<end;++n) {
            const BattleIndex record=grid.occupants[n];
            if (record>=grid.count || c.grid_to_rank[record]==kNoBattleIndex || !grid.inserted[record] ||
                x<grid.left[record] || x>grid.right[record] || z<grid.top[record] || z>grid.bottom[record]) {
                c.failed.store(true,std::memory_order_relaxed); return 0;
            }
            const auto rank=c.grid_to_rank[record];
            _InterlockedExchangeAdd(reinterpret_cast<volatile long*>(c.membership_counts+c.rank_to_slot[rank]),1);
            c.occupants[n]=rank;
        }
        if (end>begin+1) std::sort(c.occupants+begin,c.occupants+end);
        // Equal geometry is legal; repeated identity membership in one cell is not.
        for (auto n=begin+1;n<end;++n) if (c.occupants[n]==c.occupants[n-1]) {
            c.failed.store(true,std::memory_order_relaxed); return 0;
        }
    }
    return 0;
}
}

BattleStorageRequirement BattleSpatial::StorageRequirement(const BattleSpatialCapacity& c) {
    std::size_t bytes = 0;
    const auto cells=(std::min)(QueryCells(c),c.entities);
    if (!c.query_lanes || (cells && c.query_lanes>(std::numeric_limits<std::size_t>::max)()/cells) ||
        (c.entities && c.query_lanes>(std::numeric_limits<std::size_t>::max)()/c.entities) ||
        !AddArray(bytes,c.entities) || !AddArray(bytes,c.entities) || !AddArray(bytes,c.entities) ||
        !AddArray(bytes,c.grid_records) || !AddArray(bytes,c.memberships) ||
        !AddArray(bytes,static_cast<std::size_t>(cells)*c.query_lanes,sizeof(BattleSpatialHeapNode),alignof(BattleSpatialHeapNode)) ||
        !AddArray(bytes,c.query_lanes,sizeof(std::uint64_t),alignof(std::uint64_t)) ||
        !AddArray(bytes,static_cast<std::size_t>(c.entities)*c.query_lanes)) return {0,kAlignment,false};
    return {bytes,kAlignment,true};
}
bool BattleSpatial::Reset(const BattleStorageLease& lease, const BattleSpatialCapacity& c) {
    const auto required = StorageRequirement(c);
    if (!required.valid || lease.bytes < required.bytes ||
        !lease.data || reinterpret_cast<std::uintptr_t>(lease.data) % required.alignment) return false;
    std::size_t bytes=0;
    rank_to_slot_=Carve<BattleIndex>(lease.data,bytes,c.entities);
    slot_to_grid_=Carve<BattleIndex>(lease.data,bytes,c.entities);
    grid_to_rank_=Carve<BattleIndex>(lease.data,bytes,c.grid_records);
    occupants_=Carve<BattleIndex>(lease.data,bytes,c.memberships);
    membership_counts_=Carve<BattleIndex>(lease.data,bytes,c.entities);
    const auto slots=(std::min)(QueryCells(c),c.entities);
    const auto scratch_count=static_cast<std::size_t>(slots)*c.query_lanes;
    query_heaps_=nullptr; query_ranks_=nullptr; query_marks_=nullptr;
    if (QueryCells(c)<=c.entities) query_heaps_=Carve<BattleSpatialHeapNode>(lease.data,bytes,scratch_count);
    else {
        query_ranks_=Carve<BattleIndex>(lease.data,bytes,scratch_count);
        query_marks_=Carve<std::uint32_t>(lease.data,bytes,scratch_count);
        std::fill_n(query_marks_,scratch_count,std::uint32_t{0});
    }
    query_sequences_=Carve<std::uint64_t>(lease.data,bytes,c.query_lanes);
    query_neighbors_=Carve<BattleIndex>(lease.data,bytes,static_cast<std::size_t>(c.entities)*c.query_lanes);
    std::fill_n(query_sequences_,c.query_lanes,std::uint64_t{0});
    capacity_ = c;
    view_ = {};
    if (++preparation_==0) ++preparation_;
    return true;
}
bool BattleSpatial::Prepare(const BattlePhaseView& input, const kntwr_loco::GridView& grid,
                            ntw_pool* pool,std::uint32_t partitions) {
    if (++preparation_==0) ++preparation_;
    view_ = {};
    if (!partitions || partitions>kBattleScheduleMaxPartitions ||
        !input.owner || !input.owner->IsCurrent(input) || !input.Readable(kBattleFieldIdentity|kBattleFieldPose) ||
        input.counts.entities > capacity_.entities || grid.count > capacity_.grid_records ||
        grid.memberships > capacity_.memberships || !grid.cell_count || grid.row_shift >= 32 ||
        grid.maximum >= (std::uint64_t{1}<<grid.row_shift) ||
        (static_cast<std::uint64_t>(grid.maximum)<<grid.row_shift)+grid.maximum>=grid.cell_count ||
        grid.cells>grid.cell_count || grid.cells>QueryCells(capacity_) || (!grid.cells && grid.memberships) ||
        !std::isfinite(grid.inverse_scale) || grid.inverse_scale <= 0 ||
        (grid.count && (!grid.record || !grid.serial || !grid.inserted || !grid.left || !grid.right || !grid.top || !grid.bottom)) ||
        (grid.memberships && !grid.occupants) || (grid.cells && (!grid.cell_ids || !grid.offsets)) || !grid.cell_dense) return false;
    const std::uint32_t count = input.counts.entities;
    for (BattleIndex i=0; i<count; ++i) {
        rank_to_slot_[i]=i; slot_to_grid_[i]=kNoBattleIndex;
    }
    RadixRanks(input.hot.ids,rank_to_slot_,membership_counts_,count);
    for (BattleIndex rank=1; rank<count; ++rank)
        if (input.hot.ids[rank_to_slot_[rank-1]] == input.hot.ids[rank_to_slot_[rank]]) return false;
    // Temporary slot-to-rank inverse; membership tallies start only after grid mapping.
    for (BattleIndex rank=0;rank<count;++rank) membership_counts_[rank_to_slot_[rank]]=rank;
    for (BattleIndex i=0; i<grid.count; ++i) {
        grid_to_rank_[i]=kNoBattleIndex;
        if (!grid.record[i]) { if (grid.inserted[i]) return false; continue; }
        const BattleIndex slot=BattleIdentityFindCurrent(*input.owner,grid.serial[i]);
        if (slot>=count || reinterpret_cast<std::uintptr_t>(input.owner->Bindings()[slot].record)!=grid.record[i] ||
            slot_to_grid_[slot]!=kNoBattleIndex) return false;
        const BattleIndex rank=membership_counts_[slot];
        if (grid.inserted[i] && (grid.left[i]>grid.right[i] || grid.top[i]>grid.bottom[i] ||
            grid.right[i]>grid.maximum || grid.bottom[i]>grid.maximum ||
            // Admission above bounds width*height by grid.cell_count (a uint32_t).
            (grid.right[i]-grid.left[i]+1)*(grid.bottom[i]-grid.top[i]+1)!=grid.inserted[i])) return false;
        grid_to_rank_[i]=rank;
        slot_to_grid_[slot]=i;
    }
    if (grid.cells && (grid.offsets[0]!=0 || grid.offsets[grid.cells]!=grid.memberships)) return false;
    // Validate all offsets before lanes write: even a refused grid must not give two
    // cells overlapping scratch spans while either lane is sorting.
    for (std::uint32_t cell=0;cell<grid.cells;++cell)
        if (grid.offsets[cell]>=grid.offsets[cell+1] || grid.offsets[cell+1]>grid.memberships) return false;
    std::fill_n(membership_counts_,count,BattleIndex{0});
    SpatialCells cells{grid,grid_to_rank_,rank_to_slot_,occupants_,membership_counts_};
    const BattleScheduleRange range{0,grid.cells,&ValidateCells,&cells};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase,0,&range,1,nullptr,nullptr};
    BattleScheduleRequest request{};
    request.pool=pool; request.partition_limit=partitions; request.phases=&phase; request.phase_count=1;
    // Per-cell sorted spans are disjoint; integer membership additions commute.
    // The owner alone decides success after every cell lane has joined.
    if (ExecuteBattleSchedule(request).status!=BattleScheduleStatus::Completed ||
        cells.failed.load(std::memory_order_relaxed)) return false;
    for (BattleIndex row=0;row<count;++row) {
        const BattleIndex record=slot_to_grid_[row];
        if (record!=kNoBattleIndex && membership_counts_[row]!=grid.inserted[record]) return false;
    }
    if (++preparation_==0) ++preparation_;
    view_={input,&grid,rank_to_slot_,slot_to_grid_,occupants_,count,preparation_,&preparation_,grid.generation,grid.epoch,
        query_heaps_,query_sequences_,QueryCells(capacity_),capacity_.query_lanes,query_ranks_,query_marks_,
        (std::min)(QueryCells(capacity_),capacity_.entities),QueryCells(capacity_)>capacity_.entities,
        query_neighbors_,capacity_.entities};
    return true;
}
bool BeginQuery(const BattleSpatialView& v,float min_x,float min_z,float max_x,float max_z,BattleSpatialCursor& c,std::uint32_t lane) {
    c={};
    if (!Current(v) || !std::isfinite(min_x) || !std::isfinite(min_z) || !std::isfinite(max_x) || !std::isfinite(max_z) ||
        min_x>max_x || min_z>max_z) { c.fault=true; return false; }
    return BeginCellQuery(v,Cell(min_x,*v.grid),Cell(max_x,*v.grid),Cell(min_z,*v.grid),Cell(max_z,*v.grid),c,lane);
}
bool BeginCellQuery(const BattleSpatialView& v,std::uint32_t left,std::uint32_t right,
                    std::uint32_t top,std::uint32_t bottom,BattleSpatialCursor& c,std::uint32_t lane) {
    c={};
    if (!Current(v) || lane>=v.query_lanes || !v.query_sequences || left>right || top>bottom ||
        right>v.grid->maximum || bottom>v.grid->maximum) { c.fault=true; return false; }
    c.left=left; c.right=right; c.top=top; c.bottom=bottom; c.lane=lane;
    c.preparation=v.preparation;
    ++v.query_sequences[lane];
    std::uint32_t* marks=nullptr;
    if (v.query_gather) {
        c.gathered=v.query_ranks+static_cast<std::size_t>(lane)*v.query_slots;
        marks=v.query_marks+static_cast<std::size_t>(lane)*v.query_slots;
        if (static_cast<std::uint32_t>(v.query_sequences[lane])==0) {
            std::fill_n(marks,v.query_slots,std::uint32_t{0});
            ++v.query_sequences[lane];
        }
    } else {
        if (!v.query_sequences[lane]) ++v.query_sequences[lane];
        c.heap=v.query_heaps+static_cast<std::size_t>(lane)*v.query_slots;
    }
    c.query_sequence=v.query_sequences[lane];
    const auto& grid=*v.grid;
    for (std::uint32_t z=top;;++z) {
        for (std::uint32_t x=left;;++x) {
            ++c.cell_probes;
            const std::uint64_t cell=(static_cast<std::uint64_t>(z)<<grid.row_shift)+x;
            if (cell>=grid.cell_count) { c.heap_count=0; c.fault=true; return false; }
            const auto dense=grid.cell_dense[static_cast<std::uint32_t>(cell)];
            if (dense) {
                if (dense>grid.cells) { c.heap_count=0; c.fault=true; return false; }
                const auto begin=grid.offsets[dense-1],end=grid.offsets[dense];
                if (v.query_gather) {
                    for (auto n=begin;n<end;++n) {
                        ++c.membership_pops;
                        const auto rank=v.occupants[n];
                        if (marks[rank]==static_cast<std::uint32_t>(c.query_sequence)) continue;
                        marks[rank]=static_cast<std::uint32_t>(c.query_sequence);
                        c.gathered[c.heap_count++]=rank;
                    }
                } else {
                    if (c.heap_count>=v.query_slots) { c.heap_count=0; c.fault=true; return false; }
                    c.heap[c.heap_count++]={begin,end};
                }
            }
            if (x==right) break;
        }
        if (z==bottom) break;
    }
    if (v.query_gather) {
        if (c.heap_count>1) std::sort(c.gathered,c.gathered+c.heap_count);
    } else for (std::uint32_t n=c.heap_count/2;n;--n) SiftDown(v,c,n-1);
    return true;
}
bool NextNeighbor(const BattleSpatialView& v,BattleSpatialCursor& c,BattleIndex& slot) {
    slot=kNoBattleIndex;
    if (c.fault) return false;
    if (!Current(v) || c.preparation!=v.preparation || c.lane>=v.query_lanes || !v.query_sequences ||
        c.query_sequence!=v.query_sequences[c.lane]) { c.fault=true; return false; }
    if (v.query_gather) {
        if (c.gather_position==c.heap_count) return false;
        slot=v.rank_to_slot[c.gathered[c.gather_position++]];
        return true;
    }
    while (c.heap_count) {
        const BattleIndex rank=v.occupants[c.heap[0].position];
        ++c.membership_pops;
        if (++c.heap[0].position==c.heap[0].end) c.heap[0]=c.heap[--c.heap_count];
        if (c.heap_count) SiftDown(v,c,0);
        if (rank<c.next_rank) continue; // A semantic entity can occur in several cell lists.
        c.next_rank=rank+1;
        slot=v.rank_to_slot[rank];
        return true;
    }
    return false;
}
} // namespace kntwr_battle
