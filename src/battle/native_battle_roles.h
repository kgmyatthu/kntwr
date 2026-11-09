#pragma once

#include "native_battle_state.h"

namespace kntwr_battle {

// Dependencies refer only to earlier native occurrences. Explicit occurrence ancestry wins over
// a row's persistent association. A parent not yet encountered is read from immutable phase input.
struct BattleMovementRole {
    BattleIndex slot;
    BattleIndex previous;
    BattleIndex parent_slot;
    BattleIndex parent_occurrence;
    std::uint32_t capabilities;
    std::uint32_t level;
};

struct BattleMovementRoleStorage {
    BattleMovementRole* roles;
    BattleIndex* last_occurrence; // entity capacity
    BattleIndex* order;          // occurrence capacity
    BattleIndex* level_offsets;  // occurrence capacity + 1
    BattleIndex* level_cursor;   // occurrence capacity + 1
    std::uint32_t entity_capacity;
    std::uint32_t occurrence_capacity;
};

struct BattleMovementRolePlan {
    const BattleMovementRole* roles;
    const BattleIndex* order;
    const BattleIndex* level_offsets;
    std::uint32_t occurrences;
    std::uint32_t levels;
};

// Append one actually visited source occurrence; scratch for newly born rows must first be
// initialized to kNoBattleIndex. Does not read native pointers or alter phase inputs.
bool AppendBattleMovementRole(const BattleMovementRoleStorage& storage,
    BattleIndex occurrence, BattleIndex slot, BattleIndex parent_slot,
    BattleIndex parent_occurrence, std::uint32_t capabilities) noexcept;

// Preparation is owner-side, before any computation/publication. Source occurrence order
// remains the publication order. The level order is only a race-free numerical schedule.
// Every source role and every capability combination uses this same dependency algorithm.
// Invalid references/capacity fail before a plan is published; empty lists have zero levels.
bool PrepareBattleMovementRoles(const BattlePhaseView& input,
    const BattleMovementRoleStorage& storage, BattleMovementRolePlan& plan) noexcept;

// After successful preparation, relevel [begin,end) using already-joined earlier frontiers.
// Requires begin <= end <= plan.occurrences. Roles retain global predecessor indices, while
// order[0..end-begin) and level_offsets describe only this frontier. No input/native reads.
void PrepareBattleMovementRoleFrontier(const BattleMovementRoleStorage& storage,
    BattleIndex begin, BattleIndex end, BattleMovementRolePlan& plan) noexcept;

} // namespace kntwr_battle
