#pragma once
#include "native_battle_state.h"

namespace kntwr_battle {
// Qualification oracle for frontier-local mutable formation commands; the
// fused production brain reads its native command at the actual source seam.
bool RefreshBattleUnitPreparation(BattleState&, BattleIndex row) noexcept;
std::uint32_t BattlePreparedFormationCommand(const BattleState&, BattleIndex row) noexcept;
} // namespace kntwr_battle
