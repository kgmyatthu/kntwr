#include "native_battle_roles.h"

#include <algorithm>

namespace kntwr_battle {

bool AppendBattleMovementRole(const BattleMovementRoleStorage& storage,
    BattleIndex occurrence, BattleIndex slot, BattleIndex parent_slot,
    BattleIndex parent_occurrence, std::uint32_t capabilities) noexcept {
    if (occurrence >= storage.occurrence_capacity || slot >= storage.entity_capacity ||
        !storage.roles || !storage.last_occurrence ||
        (parent_slot != kNoBattleIndex && parent_slot >= storage.entity_capacity) ||
        (parent_occurrence != kNoBattleIndex && parent_occurrence >= occurrence)) return false;
    BattleMovementRole& role = storage.roles[occurrence];
    role = {slot, storage.last_occurrence[slot], parent_slot, parent_occurrence, capabilities, 0};
    if (role.parent_occurrence != kNoBattleIndex)
        role.parent_slot = storage.roles[role.parent_occurrence].slot;
    else if (role.parent_slot != kNoBattleIndex)
        role.parent_occurrence = storage.last_occurrence[role.parent_slot];
    if (role.previous != kNoBattleIndex) role.level = storage.roles[role.previous].level + 1;
    if (role.parent_occurrence != kNoBattleIndex)
        role.level = (std::max)(role.level, storage.roles[role.parent_occurrence].level + 1);
    storage.last_occurrence[slot] = occurrence;
    return true;
}

bool PrepareBattleMovementRoles(const BattlePhaseView& input,
    const BattleMovementRoleStorage& storage, BattleMovementRolePlan& plan) noexcept {
    plan = {};
    const std::uint32_t entities = input.counts.entities;
    const std::uint32_t occurrences = input.counts.occurrences;
    if (entities > storage.entity_capacity || occurrences > storage.occurrence_capacity ||
        !storage.level_offsets || !storage.level_cursor ||
        (entities && !storage.last_occurrence) ||
        (occurrences && (!storage.roles || !storage.order || !input.occurrence_to_slot ||
            !input.hot.associations || !input.hot.capabilities))) return false;

    // Validate every source reference before deriving a schedule. Explicit occurrence parents
    // describe nested native actions; persistent associations also cover parents outside the list.
    for (BattleIndex i = 0; i < occurrences; ++i) {
        const BattleIndex slot = input.occurrence_to_slot[i];
        if (slot >= entities) return false;
        const BattleIndex parent = input.hot.associations[slot].parent;
        if (parent != kNoBattleIndex && parent >= entities) return false;
        if (input.occurrence_parents) {
            const BattleIndex occurrence_parent = input.occurrence_parents[i];
            if (occurrence_parent != kNoBattleIndex && occurrence_parent >= i) return false;
        }
    }

    if (entities) std::fill_n(storage.last_occurrence, entities, kNoBattleIndex);
    std::fill_n(storage.level_offsets, static_cast<std::size_t>(occurrences) + 1, 0u);
    std::uint32_t levels = 0;
    for (BattleIndex i = 0; i < occurrences; ++i) {
        const BattleIndex slot = input.occurrence_to_slot[i];
        if (!AppendBattleMovementRole(storage, i, slot, input.hot.associations[slot].parent,
            input.occurrence_parents ? input.occurrence_parents[i] : kNoBattleIndex,
            input.hot.capabilities[slot])) return false;
        const BattleMovementRole& role = storage.roles[i];
        ++storage.level_offsets[role.level + 1];
        levels = (std::max)(levels, role.level + 1);
    }

    // Stable counting sort retains native action order within each numerical dependency level.
    for (std::uint32_t level = 0; level < levels; ++level)
        storage.level_offsets[level + 1] += storage.level_offsets[level];
    std::copy_n(storage.level_offsets, static_cast<std::size_t>(levels) + 1, storage.level_cursor);
    for (BattleIndex i = 0; i < occurrences; ++i)
        storage.order[storage.level_cursor[storage.roles[i].level]++] = i;
    plan = {storage.roles, storage.order, storage.level_offsets, occurrences, levels};
    return true;
}

void PrepareBattleMovementRoleFrontier(const BattleMovementRoleStorage& storage,
    BattleIndex begin, BattleIndex end, BattleMovementRolePlan& plan) noexcept {
    std::fill_n(storage.level_offsets, static_cast<std::size_t>(end - begin) + 1, 0u);
    std::uint32_t levels = 0;
    for (BattleIndex i = begin; i < end; ++i) {
        BattleMovementRole& role = storage.roles[i];
        role.level = 0;
        if (role.previous != kNoBattleIndex && role.previous >= begin)
            role.level = storage.roles[role.previous].level + 1;
        if (role.parent_occurrence != kNoBattleIndex && role.parent_occurrence >= begin)
            role.level = (std::max)(role.level, storage.roles[role.parent_occurrence].level + 1);
        ++storage.level_offsets[role.level + 1];
        levels = (std::max)(levels, role.level + 1);
    }
    for (std::uint32_t level = 0; level < levels; ++level)
        storage.level_offsets[level + 1] += storage.level_offsets[level];
    std::copy_n(storage.level_offsets, static_cast<std::size_t>(levels) + 1, storage.level_cursor);
    for (BattleIndex i = begin; i < end; ++i)
        storage.order[storage.level_cursor[storage.roles[i].level]++] = i;
    plan.levels = levels;
}

} // namespace kntwr_battle
