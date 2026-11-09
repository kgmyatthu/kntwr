#include "native_battle_state.h"

#include <cstring>

namespace kntwr_battle {
namespace {
constexpr std::size_t kAlignment = alignof(std::max_align_t);

struct Layout {
    std::byte* base = nullptr;
    std::size_t size = 0;
    bool valid = true;

    template<class T> T* Take(std::uint32_t count) {
        const std::size_t mask = alignof(T) - 1;
        const std::size_t max = (std::numeric_limits<std::size_t>::max)();
        if (!valid || size > max - mask) { valid = false; return nullptr; }
        const std::size_t start = (size + mask) & ~mask;
        if (count > (max - start) / sizeof(T)) { valid = false; return nullptr; }
        size = start + sizeof(T) * count;
        return base ? reinterpret_cast<T*>(base + start) : nullptr;
    }
};

bool IndexSize(std::uint32_t count, std::uint32_t& size) {
    if (!count || count > (1u << 30)) return false;
    size = 2;
    while (size / 2 < count) {
        if (size == (1u << 31)) return false;
        size *= 2;
    }
    return true;
}

struct Columns {
    BattleHotSoA hot{};
    BattleColdSoA cold{};
    BattleOutputSoA output{};
    std::uint32_t* owned = nullptr;
    std::uint8_t* present = nullptr;
    std::uint8_t* seen = nullptr;
    BattleNativeBinding* bindings = nullptr;
    BattleIndex* occurrences = nullptr;
    BattleStructuralId* ordinals = nullptr;
    BattleIndex* parents = nullptr;
    std::uint8_t* canonical_written = nullptr;
    BattleStructuralRecord* units = nullptr;
    BattleStructuralRecord* formations = nullptr;
    BattleUnitPreparation* unit_preparation = nullptr;
    BattleFormationPreparation* formation_preparation = nullptr;
    BattleBrainInput* brain_inputs = nullptr;
    kntwr_unit_fatigue::Inputs* fatigue_shared = nullptr;
    kntwr_unit_fatigue::Inputs* fatigue_single = nullptr;
    BattleIndex* fatigue_groups = nullptr;
    BattleIndex* latest_occurrence = nullptr;
    BattleIdentityIndex index{};
};

Columns Carve(Layout& l, const BattleStateCapacity& c, std::uint32_t index_size) {
    Columns p;
    const auto n = c.persistent_entities;
#define TAKE(member, type, count) p.member = l.Take<type>(count)
    TAKE(hot.ids, BattleId, n); TAKE(hot.ordinals, BattleStructuralId, n);
    TAKE(hot.active, std::uint8_t, n); TAKE(hot.inserted, std::uint8_t, n);
    TAKE(hot.roles, BattleRole, n); TAKE(hot.states, std::uint32_t, n);
    TAKE(hot.capabilities, std::uint32_t, n);
    TAKE(hot.x, float, n); TAKE(hot.y, float, n); TAKE(hot.z, float, n);
    TAKE(hot.extent, float, n); TAKE(hot.radius, float, n);
    TAKE(hot.headings, std::uint16_t, n);
    TAKE(hot.dx, float, n); TAKE(hot.dy, float, n); TAKE(hot.dz, float, n);
    TAKE(hot.associations, BattleAssociation, n);
    TAKE(hot.brain, std::uint32_t, n); TAKE(hot.intents, BattleMovementIntent, n);
    TAKE(cold.attachment, BattleStructuralId, n); TAKE(cold.platform, BattleStructuralId, n);
    TAKE(cold.artillery, BattleStructuralId, n); TAKE(cold.foreign_frame, BattleStructuralId, n);
    TAKE(cold.unit_context, BattleStructuralId, n);
    TAKE(output.active, std::uint8_t, n); TAKE(output.inserted, std::uint8_t, n);
    TAKE(output.roles, BattleRole, n); TAKE(output.states, std::uint32_t, n);
    TAKE(output.capabilities, std::uint32_t, n);
    TAKE(output.x, float, n); TAKE(output.y, float, n); TAKE(output.z, float, n);
    TAKE(output.extent, float, n); TAKE(output.radius, float, n);
    TAKE(output.headings, std::uint16_t, n);
    TAKE(output.dx, float, n); TAKE(output.dy, float, n); TAKE(output.dz, float, n);
    TAKE(output.associations, BattleAssociation, n);
    TAKE(output.brain, std::uint32_t, n); TAKE(output.intents, BattleMovementIntent, n);
    TAKE(output.brain_outputs, BattleBrainOutput, n);
    TAKE(owned, std::uint32_t, n); TAKE(present, std::uint8_t, n); TAKE(seen, std::uint8_t, n);
    TAKE(bindings, BattleNativeBinding, n);
    TAKE(occurrences, BattleIndex, c.current_occurrences);
    TAKE(ordinals, BattleStructuralId, c.current_occurrences);
    TAKE(parents, BattleIndex, c.current_occurrences);
    TAKE(canonical_written, std::uint8_t, c.current_occurrences);
    TAKE(units, BattleStructuralRecord, c.units);
    TAKE(formations, BattleStructuralRecord, c.formations);
    TAKE(unit_preparation, BattleUnitPreparation, c.units);
    TAKE(formation_preparation, BattleFormationPreparation, c.formations);
    TAKE(brain_inputs, BattleBrainInput, n);
    TAKE(fatigue_shared, kntwr_unit_fatigue::Inputs, 1);
    TAKE(fatigue_single, kntwr_unit_fatigue::Inputs, 1);
    TAKE(fatigue_groups, BattleIndex, c.units ? c.units : 1);
    TAKE(latest_occurrence, BattleIndex, n);
    TAKE(index.slots, BattleIdentityIndex::Entry, index_size);
#undef TAKE
    p.index.size = index_size;
    return p;
}

std::uint32_t WritableFields(BattlePhase phase) {
    switch (phase) {
    case BattlePhase::Preparation:
        return kBattleFieldLifecycle | kBattleFieldPose | kBattleFieldMotion |
               kBattleFieldAssociation | kBattleFieldRoles;
    case BattlePhase::Collision: return kBattleFieldMotion;
    case BattlePhase::Brain: return kBattleFieldNone;
    case BattlePhase::Movement:
        return kBattleFieldPose | kBattleFieldMotion | kBattleFieldLifecycle;
    case BattlePhase::Intervening: case BattlePhase::None:
        return kBattleFieldNone;
    }
    return kBattleFieldNone;
}

template<class T> void Copy(T* to, const T* from, std::uint32_t count,
                            const BattleIndex* rows) {
    if (rows) {
        for (std::uint32_t i = 0; i < count; ++i) to[rows[i]] = from[rows[i]];
    } else if (count) {
        std::memcpy(to, from, sizeof(T) * static_cast<std::size_t>(count));
    }
}

void CopyColumns(BattleHotSoA& h, BattleOutputSoA& o, std::uint32_t n,
                 std::uint32_t fields, bool publish, const BattleIndex* rows) {
#define COLUMN(member) do { if (publish) Copy(h.member, o.member, n, rows); else Copy(o.member, h.member, n, rows); } while (false)
    if (fields & kBattleFieldLifecycle) { COLUMN(active); COLUMN(inserted); COLUMN(states); }
    if (fields & kBattleFieldRoles) { COLUMN(roles); COLUMN(capabilities); }
    if (fields & kBattleFieldPose) {
        COLUMN(x); COLUMN(y); COLUMN(z); COLUMN(extent); COLUMN(radius); COLUMN(headings);
    }
    if (fields & kBattleFieldMotion) { COLUMN(dx); COLUMN(dy); COLUMN(dz); }
    if (fields & kBattleFieldAssociation) { COLUMN(associations); }
    if (fields & kBattleFieldBrain) { COLUMN(brain); }
    if (fields & kBattleFieldIntent) { COLUMN(intents); }
#undef COLUMN
}
} // namespace

BattleStorageRequirement BattleState::StorageRequirement(const BattleStateCapacity& capacity) {
    std::uint32_t index_size = 0;
    if (!capacity.current_occurrences || !IndexSize(capacity.persistent_entities, index_size))
        return {0, kAlignment, false};
    Layout layout;
    Carve(layout, capacity, index_size);
    return {layout.valid ? layout.size : 0, kAlignment, layout.valid};
}

void BattleState::EndLifetime() noexcept {
    phase_active_ = inputs_sealed_ = identity_capture_active_ = false;
    identity_retention_finished_ = false;
    phase_ = last_committed_ = BattlePhase::None;
    output_rows_ = nullptr; output_row_count_ = 0;
    identity_capture_entities_ = identity_capture_occurrences_ = 0;
    lease_ = {}; capacity_ = {}; counts_ = {};
    hot_ = {}; cold_ = {}; output_ = {}; identity_index_ = {};
    owned_fields_ = nullptr; identity_present_ = identity_seen_ = nullptr;
    bindings_ = nullptr; occurrence_to_slot_ = occurrence_parents_ = nullptr;
    occurrence_ordinals_ = nullptr; occurrence_canonical_written_ = nullptr;
    units_ = formations_ = nullptr;
    unit_preparation_ = nullptr; formation_preparation_ = nullptr;
    brain_inputs_ = nullptr; fatigue_shared_ = fatigue_single_ = nullptr;
    latest_occurrence_ = nullptr;
    fatigue_groups_ = nullptr;
}

bool BattleState::Reset(const BattleStorageLease& lease, const BattleStateCapacity& capacity) {
    const auto requirement = StorageRequirement(capacity);
    if (phase_active_ || !requirement.valid || !lease.data || lease.bytes < requirement.bytes ||
        reinterpret_cast<std::uintptr_t>(lease.data) % requirement.alignment ||
        reinterpret_cast<std::uintptr_t>(lease.data) >
            (std::numeric_limits<std::uintptr_t>::max)() - requirement.bytes ||
        lifetime_epoch_ == UINT64_MAX || storage_epoch_ == UINT64_MAX) return false;
    std::uint32_t index_size = 0;
    if (!IndexSize(capacity.persistent_entities, index_size)) return false;
    Layout layout;
    layout.base = lease.data;
    const Columns p = Carve(layout, capacity, index_size);
    if (!layout.valid || layout.size != requirement.bytes) return false;

    // No mutation precedes complete validation, including the complete output/scratch layout.
    std::memset(lease.data, 0, requirement.bytes);
    lease_ = lease; capacity_ = capacity; counts_ = {};
    hot_ = p.hot; cold_ = p.cold; output_ = p.output;
    owned_fields_ = p.owned; identity_present_ = p.present; identity_seen_ = p.seen;
    bindings_ = p.bindings; occurrence_to_slot_ = p.occurrences;
    occurrence_ordinals_ = p.ordinals; occurrence_parents_ = p.parents;
    occurrence_canonical_written_ = p.canonical_written;
    units_ = p.units; formations_ = p.formations;
    unit_preparation_ = p.unit_preparation; formation_preparation_ = p.formation_preparation;
    brain_inputs_ = p.brain_inputs; identity_index_ = p.index;
    fatigue_shared_ = p.fatigue_shared; fatigue_single_ = p.fatigue_single;
    fatigue_groups_ = p.fatigue_groups;
    latest_occurrence_ = p.latest_occurrence;
    for (std::uint32_t i = 0; i < capacity.persistent_entities; ++i) {
        hot_.ordinals[i] = InvalidBattleStructuralId();
        latest_occurrence_[i] = kNoBattleIndex;
        hot_.associations[i] = {kNoBattleIndex, kNoBattleIndex, kNoBattleIndex};
        cold_.attachment[i] = cold_.platform[i] = cold_.artillery[i] =
            cold_.foreign_frame[i] = cold_.unit_context[i] = InvalidBattleStructuralId();
    }
    for (std::uint32_t i = 0; i < capacity.current_occurrences; ++i) {
        occurrence_to_slot_[i] = occurrence_parents_[i] = kNoBattleIndex;
        occurrence_ordinals_[i] = InvalidBattleStructuralId();
    }
    for (std::uint32_t i = 0; i < identity_index_.size; ++i)
        identity_index_.slots[i] = {0u, kNoBattleIndex};
    ++lifetime_epoch_; ++storage_epoch_;
    native_model_tick_ = 0; phase_sequence_ = 0;
    phase_ = last_committed_ = BattlePhase::None;
    phase_active_ = inputs_sealed_ = identity_capture_active_ = false;
    identity_retention_finished_ = false;
    output_rows_ = nullptr; output_row_count_ = 0;
    identity_capture_entities_ = identity_capture_occurrences_ = 0;
    next_incarnation_ = 1;
    return true;
}

bool BattleState::BeginPhase(BattlePhase phase, std::uint64_t tick) {
    if (!lease_.data || phase_active_ || phase == BattlePhase::None ||
        static_cast<std::uint32_t>(phase) > static_cast<std::uint32_t>(BattlePhase::Movement) ||
        phase_sequence_ == UINT64_MAX) return false;
    if (phase == BattlePhase::Preparation) {
        if (last_committed_ != BattlePhase::None &&
            (tick < native_model_tick_ ||
             (tick == native_model_tick_ && last_committed_ != BattlePhase::Preparation))) return false;
        native_model_tick_ = tick;
        if (counts_.entities) std::memset(owned_fields_, 0, sizeof(*owned_fields_) * counts_.entities);
        last_committed_ = BattlePhase::None;
    } else if (last_committed_ == BattlePhase::None || tick != native_model_tick_ ||
               static_cast<std::uint32_t>(phase) <= static_cast<std::uint32_t>(last_committed_)) {
        return false;
    }
    phase_ = phase; phase_active_ = true; inputs_sealed_ = false;
    ++phase_sequence_;
    return true;
}

bool BattleState::SealPhaseInputs(const BattleIndex* rows, std::uint32_t row_count) {
    if (!phase_active_ || inputs_sealed_ || identity_capture_active_ || (!rows && row_count)) return false;
    if (rows) {
        for (std::uint32_t i = 0; i < row_count; ++i)
            if (rows[i] >= counts_.entities || !identity_present_[rows[i]]) return false;
    }
    output_rows_ = rows;
    output_row_count_ = rows ? row_count : counts_.entities;
    CopyColumns(hot_, output_, output_row_count_, WritableFields(phase_), false, output_rows_);
    inputs_sealed_ = true;
    return true;
}

void BattleState::PublishOutputs() {
    CopyColumns(hot_, output_, output_row_count_, WritableFields(phase_), true, output_rows_);
}

bool BattleState::PublishPhaseOutputs() {
    if (!phase_active_ || !inputs_sealed_ || phase_sequence_ == UINT64_MAX) return false;
    PublishOutputs();
    inputs_sealed_ = false;
    ++phase_sequence_;
    return true;
}

bool BattleState::PublishPhaseOutputs(std::uint32_t row_prefix_count) {
    if (!phase_active_ || !inputs_sealed_ || !output_rows_ ||
        row_prefix_count > output_row_count_ || phase_sequence_ == UINT64_MAX) return false;
    output_row_count_ = row_prefix_count;
    return PublishPhaseOutputs();
}

BattlePhaseView BattleState::PhaseView() const {
    if (!phase_active_ || !inputs_sealed_) return {};
    const BattleHotInput hot{hot_.ids, hot_.ordinals, hot_.active, hot_.inserted,
        hot_.roles, hot_.states, hot_.capabilities, hot_.x, hot_.y, hot_.z, hot_.extent,
        hot_.radius, hot_.headings, hot_.dx, hot_.dy, hot_.dz, hot_.associations,
        hot_.brain, hot_.intents};
    const BattleColdInput cold{cold_.attachment, cold_.platform, cold_.artillery,
        cold_.foreign_frame, cold_.unit_context};
    return {hot, cold, output_, occurrence_to_slot_, occurrence_ordinals_, occurrence_parents_,
        units_, formations_, unit_preparation_, formation_preparation_,
        brain_inputs_, fatigue_shared_, fatigue_single_, fatigue_groups_, counts_,
        lifetime_epoch_, storage_epoch_, native_model_tick_, phase_sequence_,
        phase_, kBattleFieldAll, WritableFields(phase_), this};
}

bool BattleState::IsCurrent(const BattlePhaseView& v) const {
    return phase_active_ && inputs_sealed_ && v.owner == this &&
        v.lifetime_epoch == lifetime_epoch_ && v.storage_epoch == storage_epoch_ &&
        v.native_model_tick == native_model_tick_ && v.phase_sequence == phase_sequence_ &&
        v.phase == phase_;
}

bool BattleState::CommitPhase(BattlePhase phase) {
    if (!phase_active_ || phase != phase_ || identity_capture_active_ ||
        phase_sequence_ == UINT64_MAX) return false;
    if (inputs_sealed_) PublishOutputs();
    inputs_sealed_ = false; phase_active_ = false; last_committed_ = phase;
    ++phase_sequence_;
    return true;
}

bool BattleState::SetTableCounts(const BattleTableCounts& counts) {
    if (!phase_active_ || inputs_sealed_ ||
        counts.entities < counts_.entities || counts.entities > capacity_.persistent_entities ||
        (phase_ != BattlePhase::Preparation &&
         (counts.entities != counts_.entities || counts.occurrences != counts_.occurrences)) ||
        counts.occurrences > capacity_.current_occurrences ||
        counts.structural_references > capacity_.structural_references ||
        counts.units > capacity_.units || counts.formations > capacity_.formations) return false;
    counts_ = counts;
    return true;
}

bool BattleState::SetOccurrenceCount(std::uint32_t count) {
    if (!phase_active_ || inputs_sealed_ || identity_capture_active_ ||
        (phase_ != BattlePhase::Brain && phase_ != BattlePhase::Movement) ||
        count > capacity_.current_occurrences) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto row = occurrence_to_slot_[i];
        const auto parent = occurrence_parents_[i];
        if (row >= counts_.entities || !identity_present_[row] ||
            (parent != kNoBattleIndex && parent >= i)) return false;
    }
    if (count) std::memset(occurrence_canonical_written_, 0, count);
    counts_.occurrences = count;
    return true;
}

bool BattleState::AppendOccurrence(BattleIndex row, std::uint32_t source_ordinal,
                                  BattleIndex parent_occurrence) noexcept {
    if (!phase_active_ || inputs_sealed_ || identity_capture_active_ ||
        (phase_ != BattlePhase::Brain && phase_ != BattlePhase::Movement) ||
        counts_.occurrences >= capacity_.current_occurrences ||
        row >= counts_.entities || !identity_present_[row] || source_ordinal == kNoBattleIndex ||
        (parent_occurrence != kNoBattleIndex && parent_occurrence >= counts_.occurrences)) return false;
    const auto occurrence = counts_.occurrences;
    occurrence_to_slot_[occurrence] = row;
    occurrence_ordinals_[occurrence] = {source_ordinal, hot_.ids[row].incarnation};
    occurrence_parents_[occurrence] = parent_occurrence;
    occurrence_canonical_written_[occurrence] = hot_.ordinals[row] == InvalidBattleStructuralId();
    if (occurrence_canonical_written_[occurrence])
        hot_.ordinals[row] = occurrence_ordinals_[occurrence];
    ++counts_.occurrences;
    return true;
}

bool BattleState::TruncateOccurrences(std::uint32_t count) noexcept {
    if (!phase_active_ || inputs_sealed_ || identity_capture_active_ ||
        (phase_ != BattlePhase::Brain && phase_ != BattlePhase::Movement) ||
        count > counts_.occurrences) return false;
    for (std::uint32_t i = count; i < counts_.occurrences; ++i)
        if (occurrence_to_slot_[i] >= counts_.entities) return false;
    for (std::uint32_t i = counts_.occurrences; i > count;) {
        --i;
        const auto row = occurrence_to_slot_[i];
        if (occurrence_canonical_written_[i] && hot_.ordinals[row] == occurrence_ordinals_[i])
            hot_.ordinals[row] = InvalidBattleStructuralId();
        occurrence_canonical_written_[i] = 0;
    }
    counts_.occurrences = count;
    return true;
}

std::uint32_t BattleState::CaptureFields() const {
    if (!phase_active_ || inputs_sealed_) return kBattleFieldNone;
    return phase_ == BattlePhase::Preparation ? kBattleFieldAll :
        kBattleFieldAll & ~kBattleFieldIdentity;
}

bool BattleState::CanCapture(std::uint32_t fields) const {
    return fields != kBattleFieldNone && (CaptureFields() & fields) == fields;
}

void BattleState::CancelIdentityCapture() noexcept {
    if (!identity_capture_active_) return;
    identity_capture_active_ = false;
    identity_retention_finished_ = false;
    identity_capture_entities_ = identity_capture_occurrences_ = 0;
}
bool BattleState::ObserveRetainedIdentity(BattleIndex row, std::uint32_t ordinal) noexcept {
    if (!phase_active_ || inputs_sealed_ || !identity_capture_active_ ||
        !identity_retention_finished_ || row >= counts_.entities ||
        !identity_present_[row] || !bindings_[row].record || !identity_seen_[row] ||
        (ordinal != kNoBattleIndex && identity_capture_occurrences_ >= capacity_.current_occurrences))
        return false;
    identity_seen_[row] = 1;
    if (ordinal != kNoBattleIndex) {
        const auto occurrence = identity_capture_occurrences_++;
        occurrence_to_slot_[occurrence] = row;
        occurrence_ordinals_[occurrence] = {ordinal, hot_.ids[row].incarnation};
        occurrence_parents_[occurrence] = kNoBattleIndex;
        occurrence_canonical_written_[occurrence] = 0;
        if (hot_.ordinals[row] == InvalidBattleStructuralId())
            hot_.ordinals[row] = occurrence_ordinals_[occurrence];
    }
    return true;
}


bool BattleState::MarkOwned(BattleIndex row, std::uint32_t fields) {
    if (!phase_active_ || row >= counts_.entities || (fields & ~kBattleFieldAll)) return false;
    owned_fields_[row] |= fields;
    return true;
}

std::uint32_t BattleState::OwnedFields(BattleIndex row) const {
    return row < counts_.entities ? owned_fields_[row] : kBattleFieldNone;
}
} // namespace kntwr_battle
