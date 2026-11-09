#include "native_battle_units.h"
#include "../army/native_army_unit.h"

namespace kntwr_battle {
namespace {
std::uint32_t Native(void* p) noexcept {
    return static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(p));
}
}

bool RefreshBattleUnitPreparation(BattleState& state, BattleIndex row) noexcept {
    if (!state.PhaseActive() || !state.CanCapture(kBattleFieldAssociation) ||
        row >= state.TableCounts().entities) return false;
    const BattleAssociation association = state.Hot().associations[row];
    if (association.unit == kNoBattleIndex) return true;
    if (association.unit >= state.TableCounts().units ||
        state.Units()[association.unit].id == InvalidBattleStructuralId()) return false;
    BattleUnitPreparation& unit = state.UnitPreparation()[association.unit];
    const std::uint32_t native_unit = Native(state.Bindings()[row].unit_context);
    if (!native_unit) return false;
    unit.prepared = 0;
    unit.formation = association.formation;
    if (association.formation == kNoBattleIndex) {
        unit.prepared = 1;
        return true;
    }
    if (association.formation >= state.TableCounts().formations ||
        state.Formations()[association.formation].id == InvalidBattleStructuralId()) return false;
    const std::uint32_t formation = kntwr_army_unit::BattleFormation(native_unit);
    if (!formation) return false;
    BattleFormationPreparation& prepared = state.FormationPreparation()[association.formation];
    prepared.command_index = kntwr_army_unit::BattleFormationCommand(formation);
    unit.prepared = 1;
    return true;
}

std::uint32_t BattlePreparedFormationCommand(const BattleState& state, BattleIndex row) noexcept {
    if (row >= state.TableCounts().entities) return ~0u;
    const BattleIndex unit_index = state.Hot().associations[row].unit;
    if (unit_index == kNoBattleIndex || unit_index >= state.TableCounts().units ||
        state.Units()[unit_index].id == InvalidBattleStructuralId()) return ~0u;
    const BattleUnitPreparation& unit = state.UnitPreparation()[unit_index];
    if (unit.formation == kNoBattleIndex || unit.formation >= state.TableCounts().formations ||
        state.Formations()[unit.formation].id == InvalidBattleStructuralId()) return ~0u;
    return state.FormationPreparation()[unit.formation].command_index;
}
} // namespace kntwr_battle
