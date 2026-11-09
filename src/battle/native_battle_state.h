#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include "../brain2/native_unit_fatigue.h"

namespace kntwr_battle {

using BattleIndex = std::uint32_t;
constexpr BattleIndex kNoBattleIndex = (std::numeric_limits<BattleIndex>::max)();

// Semantic identity is independent of a native allocation's address. A reused serial with a
// different incarnation is a different entity generation and therefore a different row.
struct BattleId {
    std::uint32_t full_serial;
    std::uint32_t incarnation;
};

struct BattleStructuralId {
    std::uint32_t source_ordinal;
    std::uint32_t incarnation;
};

constexpr BattleStructuralId InvalidBattleStructuralId() {
    return BattleStructuralId{kNoBattleIndex, kNoBattleIndex};
}

constexpr bool operator==(BattleId a, BattleId b) {
    return a.full_serial == b.full_serial && a.incarnation == b.incarnation;
}
constexpr bool operator!=(BattleId a, BattleId b) { return !(a == b); }
constexpr bool operator<(BattleId a, BattleId b) {
    return a.full_serial < b.full_serial || (a.full_serial == b.full_serial && a.incarnation < b.incarnation);
}
constexpr bool operator==(BattleStructuralId a, BattleStructuralId b) {
    return a.source_ordinal == b.source_ordinal && a.incarnation == b.incarnation;
}
constexpr bool operator!=(BattleStructuralId a, BattleStructuralId b) { return !(a == b); }

struct BattleAssociation {
    BattleIndex unit;
    BattleIndex formation;
    BattleIndex parent;
};

// This is the source role value, not an appearance-derived alias. Role-specific interpretation
// belongs in the explicit source-backed role adapters.
struct BattleRole {
    std::uint16_t source_value;
};

enum BattleCapability : std::uint32_t {
    kBattleCapabilityAttached = 1u << 0,
    kBattleCapabilityPlatform = 1u << 1,
    kBattleCapabilityForeignFrame = 1u << 2,
    kBattleCapabilityArtillery = 1u << 3,
    kBattleCapabilityMount = 1u << 4,
    kBattleCapabilityRider = 1u << 5,
    kBattleCapabilityRanged = 1u << 6,
    kBattleCapabilityDriver = 1u << 7,
};

enum BattleMovementIntentFlag : std::uint32_t {
    kBattleIntentValid = 1u << 0,
    // Finalization still has an explicitly identified, owner-ordered native interaction.
    kBattleIntentOrderedNative = 1u << 1,
    kBattleIntentHasHeading = 1u << 2,
    kBattleIntentHasSpeed = 1u << 3,
};

struct BattleMovementIntent {
    // Targets are world-frame native model coordinates, including for attached/foreign-frame
    // entities. desired_speed retains native speed units. heading is a world heading in
    // uint16_t full-turn native units (one turn = 65536), never radians or a float.
    float target_x;
    float target_y;
    float target_z;
    float desired_speed;
    std::uint16_t heading;
    std::uint32_t flags;
};

struct BattleUnitPreparation {
    std::uint8_t prepared;
    BattleIndex formation;
    // Only compact unit modifiers are capacity-sized. The 21-entry numeric
    // template is shared once per joined frontier, not copied for every unit.
    kntwr_unit_fatigue::BattleUnitInputs fatigue;
    BattleIndex fatigue_first, fatigue_last;
    std::uint64_t fatigue_epoch;
};

struct BattleFormationPreparation {
    std::uint32_t command_index;
};

struct BattleBrainFatigueInput {
    kntwr_unit_fatigue::BattleRowInputs row;
    BattleIndex unit, leader, next;
    std::uint8_t owned;
};

struct BattleBrainInput {
    float x, z, vector_x, vector_z, speed, step_scale, length_epsilon;
    float target_x, target_z, angle_scale;
    std::uint16_t heading, target_heading, angle_bias;
    std::int32_t angle_threshold;
    std::uint32_t target_serial, continuation;
    std::uint8_t rotate_motion, has_motion, has_target, engaged;
    BattleBrainFatigueInput fatigue;
};

struct BattleBrainOutput {
    float desired_x, desired_z;
    std::uint32_t target_serial;
    std::uint8_t has_motion;
    kntwr_unit_fatigue::State fatigue;
};

struct BattleHotSoA {
    BattleId* ids;
    BattleStructuralId* ordinals;
    std::uint8_t* active;
    std::uint8_t* inserted;
    BattleRole* roles;
    std::uint32_t* states;
    std::uint32_t* capabilities;
    float* x;
    float* y;
    float* z;
    float* extent;
    float* radius;
    std::uint16_t* headings;
    float* dx;
    float* dy;
    float* dz;
    BattleAssociation* associations;
    // Source-backed brain result/decision code. It is gameplay data, not a virtual-call memo key.
    std::uint32_t* brain;
    BattleMovementIntent* intents;
};

struct BattleColdSoA {
    // Structural references retain occurrence multiplicity even when geometry is identical.
    BattleStructuralId* attachment;
    BattleStructuralId* platform;
    BattleStructuralId* artillery;
    BattleStructuralId* foreign_frame;
    BattleStructuralId* unit_context;
};


// Worker inputs have no writable pointers and no native addresses. They remain unchanged for
// the complete phase, including cross-entity reads while other lanes write their own outputs.
struct BattleHotInput {
    const BattleId* ids;
    const BattleStructuralId* ordinals;
    const std::uint8_t* active;
    const std::uint8_t* inserted;
    const BattleRole* roles;
    const std::uint32_t* states;
    const std::uint32_t* capabilities;
    const float* x;
    const float* y;
    const float* z;
    const float* extent;
    const float* radius;
    const std::uint16_t* headings;
    const float* dx;
    const float* dy;
    const float* dz;
    const BattleAssociation* associations;
    const std::uint32_t* brain;
    const BattleMovementIntent* intents;
};

struct BattleColdInput {
    const BattleStructuralId* attachment;
    const BattleStructuralId* platform;
    const BattleStructuralId* artillery;
    const BattleStructuralId* foreign_frame;
    const BattleStructuralId* unit_context;
};

struct BattleOutputSoA {
    std::uint8_t* active;
    std::uint8_t* inserted;
    BattleRole* roles;
    std::uint32_t* states;
    std::uint32_t* capabilities;
    float* x;
    float* y;
    float* z;
    float* extent;
    float* radius;
    std::uint16_t* headings;
    float* dx;
    float* dy;
    float* dz;
    BattleAssociation* associations;
    std::uint32_t* brain;
    BattleMovementIntent* intents;
    BattleBrainOutput* brain_outputs;
};
struct BattleStructuralRecord {
    BattleStructuralId id;
};

// Native locations, including artillery/formation capture words, are exclusively
// adapter lookup/final-publication metadata: never canonical identity, scheduling
// order, partition keys, or hash input.
struct BattleNativeBinding {
    void* record;
    void* attachment;
    void* platform;
    void* foreign_frame;
    void* unit_context;
    void* artillery;
    void* formation;
};

struct BattleTableCounts {
    std::uint32_t entities;
    std::uint32_t occurrences;
    std::uint32_t structural_references;
    std::uint32_t units;
    std::uint32_t formations;
};

struct BattleStateCapacity {
    std::uint32_t persistent_entities;
    std::uint32_t current_occurrences;
    std::uint32_t structural_references;
    std::uint32_t units;
    std::uint32_t formations;
};

struct BattleStorageLease {
    std::byte* data;
    std::size_t bytes;
};

struct BattleStorageRequirement {
    std::size_t bytes;
    std::size_t alignment;
    bool valid;
};

// Open-addressed index storage owned by BattleState and interpreted by native_battle_identity.
// size is a power of two; empty entries have row == kNoBattleIndex; occupied rows index Hot().ids.
struct BattleIdentityIndex {
    struct Entry {
        std::uint32_t serial;
        BattleIndex row;
    };
    Entry* slots;
    std::uint32_t size;
};

enum class BattlePhase : std::uint32_t {
    None = 0,
    Preparation,
    Collision,
    Brain,
    Intervening,
    Movement,
};

enum BattleField : std::uint32_t {
    kBattleFieldNone = 0,
    kBattleFieldIdentity = 1u << 0,
    kBattleFieldLifecycle = 1u << 1,
    kBattleFieldPose = 1u << 2,
    kBattleFieldMotion = 1u << 3,
    kBattleFieldAssociation = 1u << 4,
    kBattleFieldIntent = 1u << 5,
    kBattleFieldBrain = 1u << 6,
    kBattleFieldRoles = 1u << 7,
    kBattleFieldAll = (1u << 8) - 1u,
};

struct BattlePhaseView {
    BattleHotInput hot;
    BattleColdInput cold;
    BattleOutputSoA output;
    // Ordered occurrence traversal must not be deduplicated: multiple native actions may refer
    // to the same persistent row. Parallel entity kernels must assign each row to only one lane.
    const BattleIndex* occurrence_to_slot;
    const BattleStructuralId* occurrence_ordinals;
    const BattleIndex* occurrence_parents;
    const BattleStructuralRecord* units;
    const BattleStructuralRecord* formations;
    const BattleUnitPreparation* unit_preparation;
    const BattleFormationPreparation* formation_preparation;
    const BattleBrainInput* brain_inputs;
    const kntwr_unit_fatigue::Inputs* fatigue_shared;
    const kntwr_unit_fatigue::Inputs* fatigue_single;
    const BattleIndex* fatigue_groups;
    BattleTableCounts counts;

    // Reset/lifetime, storage reuse, native model time, and phase generation are independent.
    std::uint64_t lifetime_epoch;
    std::uint64_t storage_epoch;
    std::uint64_t native_model_tick;
    std::uint64_t phase_sequence;
    BattlePhase phase;
    std::uint32_t readable_fields;
    std::uint32_t writable_fields;
    const class BattleState* owner;

    bool Readable(std::uint32_t fields) const {
        return (readable_fields & fields) == fields;
    }
    bool Writable(std::uint32_t fields) const {
        return (writable_fields & fields) == fields;
    }
};

class BattleState {
public:
    BattleState() = default;
    BattleState(const BattleState&) = delete;
    BattleState& operator=(const BattleState&) = delete;

    // Checked complete layout, including the identity index. An invalid/overflowing request returns
    // valid=false and bytes=0. Reset validates the entire request before mutating this object.
    static BattleStorageRequirement StorageRequirement(const BattleStateCapacity& capacity);
    bool Reset(const BattleStorageLease& lease, const BattleStateCapacity& capacity);
    // Quiescent owner only, after all phase workers and presentation readers drain.
    // Invalidates every arena-backed view before storage is freed, including an
    // incomplete capture. Epoch history is retained; the next Reset advances it.
    void EndLifetime() noexcept;

    // Preparation may start a new native model tick. Every later phase in that tick must supply the
    // same tick; BattleState never advances authoritative time itself. CommitPhase increments the
    // phase sequence and invalidates all views of the committed phase, never entity incarnations.
    bool BeginPhase(BattlePhase phase, std::uint64_t native_model_tick);
    // BeginPhase opens adapter capture. SealPhaseInputs ends capture, initializes distinct result
    // columns, and enables PhaseView. No capture/publication or lifecycle mutation while sealed.
    // A non-null row list limits initialization/publication to that frontier. Its storage must
    // remain immutable until PublishPhaseOutputs/CommitPhase; workers may write only listed rows.
    bool SealPhaseInputs(const BattleIndex* rows = nullptr, std::uint32_t row_count = 0);
    // Owner-thread only, after all workers have joined: publish this frontier's result columns,
    // invalidate its views, and reopen capture without ending the phase or advancing model time.
    bool PublishPhaseOutputs();
    // Partial-frontier early stop after join: publish only this prefix of the sealed row list.
    // Unpublished suffix outputs are discarded; the list must remain immutable until this returns.
    bool PublishPhaseOutputs(std::uint32_t row_prefix_count);
    BattlePhaseView PhaseView() const;
    bool IsCurrent(const BattlePhaseView& view) const;
    bool CommitPhase(BattlePhase phase);

    // Publish complete structural domains at an explicit capture-open synchronization seam.
    // Persistent rows never shrink/reindex; outside Preparation entity/action counts must match
    // identity/occurrence publication. Capacity checks precede mutation; sealed views reject it.
    // New unit/formation domains require preparation before consumers seal their inputs.
    bool SetTableCounts(const BattleTableCounts& counts);
    // Joined Brain/Movement frontier: refresh the action sequence without sweeping entity lifetime.
    // Validates the entire sequence in O(count); publish once after rebuilding, not per appended row.
    // Mappings and parent-before-child relationships are validated before count publication.
    bool SetOccurrenceCount(std::uint32_t count);
    // O(1) owner-only append at a joined capture-open Brain/Movement frontier. Incarnation is
    // derived from the current row; duplicate rows remain distinct actions. Failure changes nothing.
    bool AppendOccurrence(BattleIndex row, std::uint32_t source_ordinal,
                          BattleIndex parent_occurrence) noexcept;
    // Discard an unpublished action suffix in O(discarded), rolling back only first ordinals
    // established by those appends. Owner unwinds role/predecessor/LatestOccurrence first.
    bool TruncateOccurrences(std::uint32_t count) noexcept;

    // Adapter-only capture. Requested fields are intersected with capture_fields; owned Brain/
    // Intent outputs are never overwritten by later native recapture in the same tick.
    bool CanCapture(std::uint32_t fields) const;
    std::uint32_t CaptureFields() const;
    // Owner-only, after workers join: cancels unfinished identity-capture bookkeeping after a
    // refused capture. Does NOT roll back unsealed arena rows; the next capture must recapture
    // all required inputs.
    void CancelIdentityCapture() noexcept;
    // Adapter replay of a validated retained admission, not identity creation.
    // The caller checked serial/record/incarnation before retention; this checks
    // the reservation again after canonical registry observation.
    bool ObserveRetainedIdentity(BattleIndex row, std::uint32_t ordinal) noexcept;
    bool MarkOwned(BattleIndex row, std::uint32_t fields);
    std::uint32_t OwnedFields(BattleIndex row) const;

    BattleHotSoA& Hot() { return hot_; }
    const BattleHotSoA& Hot() const { return hot_; }
    BattleColdSoA& Cold() { return cold_; }
    const BattleColdSoA& Cold() const { return cold_; }
    BattleNativeBinding* Bindings() { return bindings_; }
    const BattleNativeBinding* Bindings() const { return bindings_; }
    BattleIndex* OccurrenceToSlot() { return occurrence_to_slot_; }
    const BattleIndex* OccurrenceToSlot() const { return occurrence_to_slot_; }
    BattleStructuralId* OccurrenceOrdinals() { return occurrence_ordinals_; }
    const BattleStructuralId* OccurrenceOrdinals() const { return occurrence_ordinals_; }
    BattleIndex* OccurrenceParents() { return occurrence_parents_; }
    const BattleIndex* OccurrenceParents() const { return occurrence_parents_; }
    BattleStructuralRecord* Units() { return units_; }
    const BattleStructuralRecord* Units() const { return units_; }
    BattleStructuralRecord* Formations() { return formations_; }
    const BattleStructuralRecord* Formations() const { return formations_; }
    BattleUnitPreparation* UnitPreparation() { return unit_preparation_; }
    const BattleUnitPreparation* UnitPreparation() const { return unit_preparation_; }
    BattleFormationPreparation* FormationPreparation() { return formation_preparation_; }
    const BattleFormationPreparation* FormationPreparation() const { return formation_preparation_; }
    BattleBrainInput* BrainInputs() { return brain_inputs_; }
    const BattleBrainInput* BrainInputs() const { return brain_inputs_; }
    BattleBrainOutput* BrainOutputs() { return output_.brain_outputs; }
    const BattleBrainOutput* BrainOutputs() const { return output_.brain_outputs; }
    kntwr_unit_fatigue::Inputs& FatigueShared() { return *fatigue_shared_; }
    kntwr_unit_fatigue::Inputs& FatigueSingle() { return *fatigue_single_; }
    BattleIndex* FatigueGroups() { return fatigue_groups_; }
    // Owner-only source traversal scratch. Reinitialize to kNoBattleIndex at each rebuild;
    // never mutate it during dispatch or treat it as a worker input/publication column.
    BattleIndex* LatestOccurrence() { return latest_occurrence_; }
    const BattleIndex* LatestOccurrence() const { return latest_occurrence_; }
    BattleIdentityIndex IdentityIndex() const { return identity_index_; }
    // Identity capture bookkeeping, not a worker compute view.
    std::uint8_t* IdentityPresent() { return identity_present_; }
    std::uint8_t* IdentitySeen() { return identity_seen_; }
    const std::uint8_t* IdentityPresent() const { return identity_present_; }
    const std::uint8_t* IdentitySeen() const { return identity_seen_; }

    const BattleStateCapacity& Capacity() const { return capacity_; }
    const BattleTableCounts& TableCounts() const { return counts_; }
    const BattleStorageLease& Lease() const { return lease_; }
    std::uint64_t LifetimeEpoch() const { return lifetime_epoch_; }
    std::uint64_t StorageEpoch() const { return storage_epoch_; }
    std::uint64_t NativeModelTick() const { return native_model_tick_; }
    std::uint64_t PhaseSequence() const { return phase_sequence_; }
    BattlePhase Phase() const { return phase_; }
    bool PhaseActive() const { return phase_active_; }

    bool InputsSealed() const { return inputs_sealed_; }
private:
    friend bool BattleIdentityBeginCapture(BattleState&) noexcept;
    friend bool BattleIdentityRetain(BattleState&, std::uint32_t, void*) noexcept;
    friend bool BattleIdentityFinishRetention(BattleState&) noexcept;
    friend bool BattleIdentityObserve(BattleState&, std::uint32_t, void*, std::uint32_t,
                                      BattleIndex, BattleIndex*) noexcept;
    friend bool BattleIdentityEndCapture(BattleState&) noexcept;
    friend bool BattleIdentityEnsure(BattleState&, std::uint32_t, void*, BattleIndex*) noexcept;
    void PublishOutputs();
    BattleStorageLease lease_{};
    BattleStateCapacity capacity_{};
    BattleTableCounts counts_{};
    BattleHotSoA hot_{};
    BattleColdSoA cold_{};
    BattleOutputSoA output_{};
    std::uint32_t* owned_fields_ = nullptr;
    std::uint8_t* identity_present_ = nullptr;
    std::uint8_t* identity_seen_ = nullptr;
    BattleNativeBinding* bindings_ = nullptr;
    BattleIndex* occurrence_to_slot_ = nullptr;
    BattleStructuralId* occurrence_ordinals_ = nullptr;
    BattleIndex* occurrence_parents_ = nullptr;
    std::uint8_t* occurrence_canonical_written_ = nullptr;
    BattleStructuralRecord* units_ = nullptr;
    BattleStructuralRecord* formations_ = nullptr;
    BattleUnitPreparation* unit_preparation_ = nullptr;
    BattleFormationPreparation* formation_preparation_ = nullptr;
    BattleBrainInput* brain_inputs_ = nullptr;
    kntwr_unit_fatigue::Inputs* fatigue_shared_ = nullptr;
    kntwr_unit_fatigue::Inputs* fatigue_single_ = nullptr;
    BattleIndex* fatigue_groups_ = nullptr;
    BattleIdentityIndex identity_index_{};

    std::uint64_t lifetime_epoch_ = 0;
    std::uint64_t storage_epoch_ = 0;
    std::uint64_t native_model_tick_ = 0;
    std::uint64_t phase_sequence_ = 0;
    BattlePhase phase_ = BattlePhase::None;
    BattlePhase last_committed_ = BattlePhase::None;
    bool phase_active_ = false;
    bool inputs_sealed_ = false;
    const BattleIndex* output_rows_ = nullptr;
    std::uint32_t output_row_count_ = 0;
    BattleIndex* latest_occurrence_ = nullptr;
    bool identity_capture_active_ = false;
    bool identity_retention_finished_ = false;
    std::uint32_t identity_capture_entities_ = 0;
    std::uint32_t identity_capture_occurrences_ = 0;
    std::uint32_t next_incarnation_ = 1;
};

} // namespace kntwr_battle
