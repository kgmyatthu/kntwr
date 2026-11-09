#pragma once

#include "native_battle_state.h"

namespace kntwr_battle {

// Capture is an owner-thread synchronization seam, never concurrent with a sealed worker view.
// A complete sweep is TWO PASS: Begin -> Retain every upcoming source record ->
// FinishRetention -> Observe the same complete set in canonical action order -> End.
// Retiring before observation makes full-capacity replacement independent of source order,
// without changing surviving identities. Every phase may explicitly sweep while capture is open,
// after preceding workers join and native phase writers complete; never while inputs are sealed.
bool BattleIdentityBeginCapture(BattleState& state) noexcept;
bool BattleIdentityRetain(BattleState& state, std::uint32_t full_serial, void* record) noexcept;
bool BattleIdentityFinishRetention(BattleState& state) noexcept;
bool BattleIdentityEndCapture(BattleState& state) noexcept;

// Full serials are never truncated or bounded by the native low-u16 serial domain. Repeated
// serial+record observations preserve every action in source order on the same persistent row.
// parent_occurrence must refer to an earlier action, not a persistent row. kNoBattleIndex for
// source_ordinal registers an entity only (no occurrence), and then parent must also be invalid.
// row is optional: nullptr discards the resolved row, not the identity/occurrence action.
bool BattleIdentityObserve(BattleState& state, std::uint32_t full_serial, void* record,
                           std::uint32_t source_ordinal, BattleIndex parent_occurrence,
                           BattleIndex* row) noexcept;

// Ensure a single identity at an open Preparation/Brain/Movement seam without retiring other rows or
// modifying the occurrence sequence. Binding replacement/reappearance creates a new incarnation.
// row is optional, with the same discarded-result semantics as Observe.
bool BattleIdentityEnsure(BattleState& state, std::uint32_t full_serial, void* record,
                          BattleIndex* row) noexcept;

// Expected constant-time lookup of the current live generation. Native callers must additionally
// validate state.Bindings()[row].record against their receiver; addresses are never identity/order.
BattleIndex BattleIdentityFindCurrent(const BattleState& state,
                                     std::uint32_t full_serial) noexcept;

} // namespace kntwr_battle
