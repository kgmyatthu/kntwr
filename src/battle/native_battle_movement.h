#pragma once

#include "native_battle_roles.h"
#include "../worker/native_worker_dispatch.h"

namespace kntwr_battle {

// Compact source-backed mover operands/results, never a native receiver snapshot. Native
// addresses and capability callbacks remain confined to the ordered movement adapter.
// dx/dy/dz are the authoritative native site13 displacement after sites7-12. Intent target,
// speed and heading were already consumed by site6; they are never integrated again here.
struct BattleMovementResult {
    float x, y, z, dx, dy, dz;
    std::uint16_t heading;
    std::uint32_t fields, row, occurrence;
    float sum_x, sum_z, absolute_x, absolute_z, mass, inverse;
    float velocity_x, velocity_y, velocity_z;
    float feedback_x, feedback_z, pivot_x, pivot_z;
    std::uint16_t turn;
    std::uint8_t enabled, airborne, secondary, feedback_enabled;
    std::uint32_t mode;
};

class BattleMovement {
public:
    static BattleStorageRequirement StorageRequirement(const BattleStateCapacity&) noexcept;
    bool Reset(const BattleStorageLease&, const BattleStateCapacity&) noexcept;
    // Caller leaves Movement capture-open after sites7-12. Each sweep joins a
    // whole-list word gather and pure publication preparation, then admits identities
    // immediately before canonical owner commits; opaque changes regather the suffix.
    // The caller commits once on success. A failed/partially published tick is never replayed.
    bool Run(BattleState&, ntw_pool* pool, std::uint32_t partitions,
        std::uint32_t manager) noexcept;
    std::uint32_t CompletedOccurrences() const noexcept { return completed_occurrences_; }
    bool Completed() const noexcept { return completed_; }

private:
    bool RunOwner(BattleState&, ntw_pool*, std::uint32_t partitions,
        std::uint32_t manager) noexcept;
    BattleStateCapacity capacity_{};
    BattleMovementRoleStorage roles_{};
    BattleMovementResult* results_ = nullptr;
    std::uint32_t completed_occurrences_ = 0;
    std::uint64_t attempted_lifetime_ = 0, attempted_storage_ = 0, attempted_tick_ = 0;
    bool attempted_ = false;
    bool ready_ = false;
    bool completed_ = false;
};

} // namespace kntwr_battle
