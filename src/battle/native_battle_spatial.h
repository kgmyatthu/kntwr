#pragma once
#include "native_battle_state.h"
#include "../loco/native_owned_grid.h"
#include "native_battle_schedule.h"

namespace kntwr_battle {

struct BattleSpatialCapacity {
    std::uint32_t entities, grid_records, memberships;
    std::uint32_t query_cells = 0; // Zero uses memberships, the nonempty-cell upper bound.
    std::uint32_t query_lanes = 1; // Concurrent queries require distinct activation-owned lanes.
};
struct BattleSpatialHeapNode { std::uint32_t position, end; };

// A derived query representation, not another geometry/grid authority. The grid and phase
// input remain immutable until every reader drains; Prepare invalidates the previous view.
struct BattleSpatialView {
    BattlePhaseView input{};
    const kntwr_loco::GridView* grid = nullptr;
    const BattleIndex* rank_to_slot = nullptr;
    const BattleIndex* slot_to_grid = nullptr;
    const BattleIndex* occupants = nullptr; // semantic ranks, with borrowed grid offsets
    std::uint32_t ranked_entities = 0;
    std::uint64_t preparation = 0;
    const std::uint64_t* current_preparation = nullptr;
    std::uint32_t grid_generation = 0, grid_epoch = 0;
    BattleSpatialHeapNode* query_heaps = nullptr;
    std::uint64_t* query_sequences = nullptr;
    std::uint32_t query_cells = 0, query_lanes = 0;
    BattleIndex* query_ranks = nullptr;
    std::uint32_t* query_marks = nullptr;
    std::uint32_t query_slots = 0;
    bool query_gather = false;
    // Ordered neighbor slots, not another grid authority. Retain exclusive lane ownership
    // through every reduction that reuses them, including after its cursor drains.
    BattleIndex* query_neighbors = nullptr;
    std::uint32_t query_neighbor_slots = 0; // Entity-capacity stride for each lane.
};

struct BattleSpatialCursor {
    std::uint32_t left = 1, right = 0, top = 1, bottom = 0;
    BattleIndex next_rank = 0;
    BattleSpatialHeapNode* heap = nullptr;
    std::uint32_t heap_count = 0, lane = 0;
    std::uint64_t preparation = 0, query_sequence = 0;
    std::uint64_t cell_probes = 0, membership_pops = 0;
    BattleIndex* gathered = nullptr;
    std::uint32_t gather_position = 0;
    bool fault = false; // Exhaustion is false without fault; stale/invalid queries fail closed.
};

// Unique semantic entities in full-serial/incarnation order. Equal geometry is not identity.
// Duplicate native worklist actions are deliberately retained by input.occurrence_to_slot,
// not emitted repeatedly merely because a record covers several grid cells.
// A lane belongs exclusively to its current cursor until that query drains; starting
// another query on that lane invalidates the preceding cursor without reallocating.
bool BeginQuery(const BattleSpatialView&, float min_x, float min_z,
                float max_x, float max_z, BattleSpatialCursor&, std::uint32_t lane=0);
bool BeginCellQuery(const BattleSpatialView&, std::uint32_t left, std::uint32_t right,
                    std::uint32_t top, std::uint32_t bottom, BattleSpatialCursor&, std::uint32_t lane=0);
bool NextNeighbor(const BattleSpatialView&, BattleSpatialCursor&, BattleIndex& slot);

class BattleSpatial {
public:
    static BattleStorageRequirement StorageRequirement(const BattleSpatialCapacity&);
    bool Reset(const BattleStorageLease&, const BattleSpatialCapacity&);
    bool Prepare(const BattlePhaseView&, const kntwr_loco::GridView&,
                 ntw_pool* pool=nullptr, std::uint32_t partitions=1);
    BattleSpatialView View() const { return view_; }
private:
    BattleSpatialCapacity capacity_{};
    BattleIndex* rank_to_slot_ = nullptr;
    BattleIndex* slot_to_grid_ = nullptr;
    BattleIndex* grid_to_rank_ = nullptr;
    BattleIndex* occupants_ = nullptr;
    BattleIndex* membership_counts_ = nullptr;
    BattleSpatialHeapNode* query_heaps_ = nullptr;
    std::uint64_t* query_sequences_ = nullptr;
    BattleIndex* query_ranks_ = nullptr;
    std::uint32_t* query_marks_ = nullptr;
    BattleIndex* query_neighbors_ = nullptr;
    std::uint64_t preparation_ = 0;
    BattleSpatialView view_{};
};
} // namespace kntwr_battle
