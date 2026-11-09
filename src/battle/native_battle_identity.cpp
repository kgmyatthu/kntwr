#include "native_battle_identity.h"

#include <cstring>

namespace kntwr_battle {
namespace {
std::uint32_t Hash(std::uint32_t value) noexcept {
    value ^= value >> 16; value *= 0x7feb352du;
    value ^= value >> 15; value *= 0x846ca68bu;
    return value ^ (value >> 16);
}

BattleIndex FindSlot(const BattleState& state, std::uint32_t serial) noexcept {
    const auto index = state.IdentityIndex();
    if (!index.slots || !index.size) return kNoBattleIndex;
    // Low serials own their slots; every other key stays in the remaining probe ring.
    const auto direct_size = index.size >> 2;
    if (serial < direct_size) {
        const auto& entry = index.slots[serial];
        return entry.row == kNoBattleIndex || entry.serial == serial ? serial : kNoBattleIndex;
    }
    const auto hashed_size = index.size - direct_size;
    auto slot = direct_size + static_cast<std::uint32_t>(
        (static_cast<std::uint64_t>(Hash(serial)) * hashed_size) >> 32);
    for (std::uint32_t probes = 0; probes < hashed_size; ++probes) {
        const auto& entry = index.slots[slot];
        if (entry.row == kNoBattleIndex || entry.serial == serial) return slot;
        if (++slot == index.size) slot = direct_size;
    }
    return kNoBattleIndex;
}

// Back-shift deletion keeps empty-slot lookup valid without accumulating tombstones over a battle.
void Erase(BattleState& state, std::uint32_t serial) noexcept {
    const auto index = state.IdentityIndex();
    auto hole = FindSlot(state, serial);
    if (hole == kNoBattleIndex || index.slots[hole].row == kNoBattleIndex) return;
    const auto direct_size = index.size >> 2;
    if (serial < direct_size) {
        index.slots[hole] = {0u, kNoBattleIndex};
        return;
    }
    const auto hashed_size = index.size - direct_size;
    auto scan = hole + 1;
    if (scan == index.size) scan = direct_size;
    for (std::uint32_t probes = 0; probes < hashed_size; ++probes) {
        if (index.slots[scan].row == kNoBattleIndex) break;
        const auto home = direct_size + static_cast<std::uint32_t>(
            (static_cast<std::uint64_t>(Hash(index.slots[scan].serial)) * hashed_size) >> 32);
        const auto scan_distance = scan >= home ? scan - home : hashed_size - (home - scan);
        const auto hole_distance = hole >= home ? hole - home : hashed_size - (home - hole);
        if (scan_distance >= hole_distance) {
            index.slots[hole] = index.slots[scan];
            hole = scan;
        }
        if (++scan == index.size) scan = direct_size;
    }
    index.slots[hole] = {0u, kNoBattleIndex};
}

void ClearRow(BattleState& state, BattleIndex row) noexcept {
    auto& h = state.Hot();
    h.active[row] = h.inserted[row] = 0;
    h.roles[row] = {}; h.states[row] = h.capabilities[row] = 0;
    h.x[row] = h.y[row] = h.z[row] = h.extent[row] = h.radius[row] = 0;
    h.headings[row] = 0; h.dx[row] = h.dy[row] = h.dz[row] = 0;
    h.associations[row] = {kNoBattleIndex, kNoBattleIndex, kNoBattleIndex};
    h.ordinals[row] = InvalidBattleStructuralId(); h.brain[row] = 0; h.intents[row] = {};
    auto& c = state.Cold();
    c.attachment[row] = c.platform[row] = c.artillery[row] = c.foreign_frame[row] =
        c.unit_context[row] = InvalidBattleStructuralId();
    state.Bindings()[row] = {};
    state.BrainInputs()[row] = {}; state.BrainOutputs()[row] = {};
    state.LatestOccurrence()[row] = kNoBattleIndex;
}
} // namespace

BattleIndex BattleIdentityFindCurrent(const BattleState& state, std::uint32_t serial) noexcept {
    const auto slot = FindSlot(state, serial);
    if (slot == kNoBattleIndex) return kNoBattleIndex;
    const auto row = state.IdentityIndex().slots[slot].row;
    return row != kNoBattleIndex && state.IdentityPresent()[row] &&
           state.Bindings()[row].record ? row : kNoBattleIndex;
}

bool BattleIdentityBeginCapture(BattleState& state) noexcept {
    if (!state.phase_active_ || state.inputs_sealed_ || state.identity_capture_active_) return false;
    if (state.counts_.entities)
        std::memset(state.identity_seen_, 0, state.counts_.entities);
    for (std::uint32_t row = 0; row < state.counts_.entities; ++row)
        state.hot_.ordinals[row] = InvalidBattleStructuralId();
    state.identity_capture_entities_ = state.identity_capture_occurrences_ = 0;
    state.identity_capture_active_ = true;
    state.identity_retention_finished_ = false;
    return true;
}

bool BattleIdentityRetain(BattleState& state, std::uint32_t serial, void* record) noexcept {
    if (!record || !state.phase_active_ || state.inputs_sealed_ ||
        !state.identity_capture_active_ || state.identity_retention_finished_) return false;
    const auto slot = FindSlot(state, serial);
    if (slot == kNoBattleIndex) return false;
    const auto row = state.identity_index_.slots[slot].row;
    // Only a matching, already-live generation is reserved. A rebound record is intentionally
    // retired before observation so that its replacement receives a fresh incarnation.
    if (row != kNoBattleIndex && state.identity_present_[row] &&
        state.bindings_[row].record == record) state.identity_seen_[row] = 2;
    return true;
}

bool BattleIdentityFinishRetention(BattleState& state) noexcept {
    if (!state.phase_active_ || state.inputs_sealed_ || !state.identity_capture_active_ ||
        state.identity_retention_finished_) return false;
    for (std::uint32_t row = 0; row < state.counts_.entities; ++row) {
        if (state.identity_seen_[row]) continue;
        state.identity_present_[row] = 0;
        state.hot_.active[row] = state.hot_.inserted[row] = 0;
        state.bindings_[row] = {};
        state.owned_fields_[row] = 0;
    }
    state.identity_retention_finished_ = true;
    return true;
}

bool BattleIdentityEnsure(BattleState& state, std::uint32_t serial, void* record,
                          BattleIndex* result) noexcept {
    if (result) *result = kNoBattleIndex;
    if (!record || !state.phase_active_ || state.inputs_sealed_ ||
        (!state.identity_capture_active_ && state.phase_ != BattlePhase::Preparation &&
         state.phase_ != BattlePhase::Brain && state.phase_ != BattlePhase::Movement)) return false;
    if (state.identity_capture_active_ && !state.identity_retention_finished_) return false;
    auto slot = FindSlot(state, serial);
    if (slot == kNoBattleIndex) return false;
    auto row = state.identity_index_.slots[slot].row;
    bool fresh_row = row == kNoBattleIndex;
    if (!fresh_row && state.identity_present_[row] && state.bindings_[row].record == record) {
        if (state.identity_capture_active_) state.identity_seen_[row] = 1;
        if (result) *result = row;
        return true;
    }
    // A contradictory duplicate must not silently reinterpret earlier actions of the same sweep.
    if (!fresh_row && state.identity_capture_active_ && state.identity_seen_[row]) return false;
    if (state.next_incarnation_ == UINT32_MAX) return false;
    if (fresh_row) {
        if (state.counts_.entities < state.capacity_.persistent_entities) {
            row = state.counts_.entities;
        } else {
            auto& cursor = state.identity_capture_entities_;
            while (cursor < state.counts_.entities &&
                   (state.identity_present_[cursor] || state.identity_seen_[cursor])) ++cursor;
            if (cursor == state.counts_.entities) return false;
            row = cursor++;
            Erase(state, state.hot_.ids[row].full_serial);
            slot = FindSlot(state, serial);
            if (slot == kNoBattleIndex) return false;
        }
    }
    ClearRow(state, row);
    state.owned_fields_[row] = 0;
    state.hot_.ids[row] = {serial, state.next_incarnation_++};
    state.bindings_[row].record = record;
    state.identity_present_[row] = 1;
    state.identity_seen_[row] = state.identity_capture_active_ ? 1 : 0;
    state.identity_index_.slots[slot] = {serial, row};
    if (row == state.counts_.entities) ++state.counts_.entities;
    if (result) *result = row;
    return true;
}

bool BattleIdentityObserve(BattleState& state, std::uint32_t serial, void* record,
                           std::uint32_t ordinal, BattleIndex parent,
                           BattleIndex* result) noexcept {
    if (result) *result = kNoBattleIndex;
    if (!state.identity_capture_active_ ||
        (ordinal == kNoBattleIndex && parent != kNoBattleIndex) ||
        (ordinal != kNoBattleIndex &&
         (state.identity_capture_occurrences_ >= state.capacity_.current_occurrences ||
          (parent != kNoBattleIndex && parent >= state.identity_capture_occurrences_)))) return false;
    BattleIndex row = kNoBattleIndex;
    if (!BattleIdentityEnsure(state, serial, record, &row)) return false;
    if (ordinal != kNoBattleIndex) {
        const auto occurrence = state.identity_capture_occurrences_++;
        state.occurrence_to_slot_[occurrence] = row;
        state.occurrence_ordinals_[occurrence] = {ordinal, state.hot_.ids[row].incarnation};
        state.occurrence_parents_[occurrence] = parent;
        state.occurrence_canonical_written_[occurrence] = 0;
        if (state.hot_.ordinals[row] == InvalidBattleStructuralId())
            state.hot_.ordinals[row] = state.occurrence_ordinals_[occurrence];
    }
    if (result) *result = row;
    return true;
}

bool BattleIdentityEndCapture(BattleState& state) noexcept {
    if (!state.phase_active_ || state.inputs_sealed_ || !state.identity_capture_active_ ||
        !state.identity_retention_finished_) return false;
    // A reserved survivor must also be observed in the complete canonical second pass.
    for (std::uint32_t row = 0; row < state.counts_.entities; ++row)
        if (state.identity_seen_[row] == 2) return false;
    for (std::uint32_t row = 0; row < state.counts_.entities; ++row) {
        if (state.identity_seen_[row]) continue;
        state.identity_present_[row] = 0;
        state.hot_.active[row] = state.hot_.inserted[row] = 0;
        state.bindings_[row] = {};
        state.owned_fields_[row] = 0;
    }
    state.counts_.occurrences = state.identity_capture_occurrences_;
    state.identity_capture_active_ = false;
    state.identity_retention_finished_ = false;
    state.identity_capture_entities_ = 0;
    return true;
}
} // namespace kntwr_battle
