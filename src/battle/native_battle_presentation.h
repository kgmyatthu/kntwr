#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include "native_battle_state.h"
#include "native_battle_schedule.h"
#include "../render/native_view_lifetime.h"

namespace kntwr_battle {

// Pose of exactly one completed native model tick. Native mode captures the final native-tail
// pose; standalone fixtures use the committed State pose. Native X/Y interpolation history,
// animation callbacks and render relationships stay with the existing native consumers.
// Neither this pose nor its companion input record depends on the camera.
struct BattlePresentationPose {
    // Committed SIM identity when the record matches; otherwise a renderer-local publication key.
    // A native-tail birth need not join SIM state until the next Preparation.
    BattleId id;
    float position[3];
    std::uint16_t heading;
    std::uint8_t active;
    std::uint8_t reserved;
};

// Complete simulation read-set of native79FF50, not a receiver image. Offset-derived names
// deliberately avoid inventing meanings for capability parameters whose consumers are native.
// Pointer-shaped values are opaque identity/render keys; consumer code must not dereference them
// as simulation records. Relationship targets are resolved through this same completed view.
struct BattlePresentationInputs {
    float velocity_x, velocity_y, velocity_z;
    std::uint32_t motion_98;
    float scalar_144, scalar_148, scalar_14c, scalar_150, scalar_154;
    std::uint32_t category_1b8, parameter_1bc, parameter_1c0, parameter_1c4;
    std::uint32_t parameter_1c8, parameter_1cc;
    float time_1e0, event_time_1e4;
    float normal[3];
    // The gate's mutable O/P sampler is evaluated at coherent capture, never by a visual worker.
    // normal_frame_token is retained only because the native Y slot publishes that opaque token.
    float orientation_quaternion[4];
    std::uint32_t normal_frame_token;
    std::uint32_t parent_serial, relation_serial;
    const void* parent_record;
    const void* relation_record;
    float attachment_position[3], attachment_vector[3];
    std::uint16_t attachment_heading;
    std::uint8_t flag_a0, flag_a1, flag_ec, orientation_gate_18;
    // Association with the last committed SIM state, not renderer registration/liveness authority.
    std::uint8_t relation_eligible, attachment_valid, reset_history, shared_battle_identity;
    // Native scalar793770: bit0=predicate, bit1=receiver+1D4!=0, bit2=receiver+1D8==4.
    // These addresses are opaque publication identities, never semantic/digest inputs.
    std::uint8_t scalar_flags;
    std::uint32_t scalar_target_20, scalar_receiver_8;
};

// One immutable completed generation (the pose set of exactly one committed native model tick).
// It is self-contained: it never reads BattleState or native memory after publication, so a
// snapshot task may use it while the simulation owner is inside any phase of the next tick.
// Only obtained from BattlePresentation::AcquireRead and only valid until ReleaseRead.
class BattlePresentationView {
public:
    // Exact semantic lookup: full serial AND the native record address published with that
    // row must both match (the native record is an opaque token here, never dereferenced).
    // nullptr: no row for this serial+record in THIS completed generation. In native mode rows are the
    // sparse completed render items (ctx+0x1C[slot], published by native setup after the item ctor
    // seeded its X/Y slots); an item/agent absent here was published later than this capture and the
    // snapshot consumer defers it (no X/Y write: the native constructor outputs stand) until a later
    // generation captures it. The private native-source incarnation below additionally rejects every
    // row of an old context after display replacement, even when its native addresses are reused.
    // Native capture admits a record only when record+2C==slot, so full_serial is a direct
    // sparse row index in native views. Standalone State views retain arbitrary serial lookup.
    const BattlePresentationPose* Find(std::uint32_t full_serial, const void* native_record) const;
    // Find plus the captured native item of this slot must equal `item` (completed-item tuple check).
    const BattlePresentationPose* FindPublished(std::uint32_t slot, const void* native_record,
                                                std::uint32_t item) const;
    // Native sparse registration presence, independent of record identity. An empty captured slot AND
    // an empty current slot is the legitimate stock "no render item" case, not a late/rebound item.
    bool HasPublishedSlot(std::uint32_t slot) const {
        return native_inputs_ && slot < entity_count_ && items_[slot] != 0;
    }
    const BattlePresentationInputs* Inputs(const BattlePresentationPose* pose) const;
    bool HasNativeInputs() const { return native_inputs_; }
    bool MatchesNativeLease(const kntwr_native_view::Lease& lease) const noexcept;
    // Deferral ledger shared by both generations (consumer-side, wait-free). A deferred item must be
    // captured by the next generation; NoteDeferred returns false (the consumer fails closed) when the
    // SAME item in the slot has stayed deferred for two model ticks, or the slot lies outside the
    // presentation capacity; a different item in the slot starts a fresh miss. NoteProduced (also used
    // when the slot is empty) clears the slot's miss record and only writes when one exists.
    bool NoteDeferred(std::uint32_t slot, std::uint32_t item) const;
    void NoteProduced(std::uint32_t slot) const;
    const BattlePresentationPose* Poses() const { return poses_; }
    // Last committed SIM occurrences -> presentation rows, duplicates preserved. A record absent
    // from the completed native item map has kNoBattleIndex; tail births add no SIM occurrences.
    const BattleIndex* Occurrences() const { return occurrences_; }
    std::uint32_t EntityCount() const { return entity_count_; }
    std::uint32_t OccurrenceCount() const { return occurrence_count_; }
    std::uint64_t LifetimeEpoch() const { return lifetime_epoch_; }
    std::uint64_t StorageEpoch() const { return storage_epoch_; }
    std::uint64_t ModelTick() const { return model_tick_; }
    std::uint64_t PhaseSequence() const { return phase_sequence_; }
    BattlePhase Phase() const { return phase_; }

private:
    friend class BattlePresentation;
    BattlePresentationPose* poses_ = nullptr;
    BattlePresentationInputs* inputs_ = nullptr;
    std::uint32_t* tokens_ = nullptr;
    std::uint32_t* items_ = nullptr;
    const void** records_ = nullptr;
    BattleIndex* index_ = nullptr; // Standalone State serials only; native views never read/build it.
    std::atomic<std::uint64_t>* deferred_ = nullptr;
    std::uint32_t slot_capacity_ = 0;
    BattleIndex* occurrences_ = nullptr;
    std::uint32_t index_capacity_ = 0, entity_count_ = 0, occurrence_count_ = 0;
    std::uint64_t lifetime_epoch_ = 0, storage_epoch_ = 0, model_tick_ = 0, phase_sequence_ = 0;
    BattlePhase phase_ = BattlePhase::None;
    bool native_inputs_ = false;
    kntwr_native_view::View native_view_{};
};

// Only Published installs a generation. Retired is the source's explicit end-of-lifetime verdict,
// not an empty frame or a capture failure; callers must retire their route without frame evidence.
enum class BattlePresentationResult : std::uint8_t { Published, Retired, Error };

// Two generations in the single Execution presentation lease (front = last completed, back =
// being replaced). Readers are wait-free against the simulation: BeginUpdate never blocks them
// and they never block the simulation owner except for the bounded drain of the BACK generation
// at the next publication (only a task that started more than one tick earlier can still hold it).
// The simulation owner (one thread at a time) calls Reset, BeginUpdate, Initialize/FinishUpdate,
// CancelUpdate; any thread may read.
class BattlePresentation {
public:
    BattlePresentation() = default;
    BattlePresentation(const BattlePresentation&) = delete;
    BattlePresentation& operator=(const BattlePresentation&) = delete;

    static BattleStorageRequirement StorageRequirement(std::uint32_t entity_capacity,
                                                       std::uint32_t occurrence_capacity);
    // Closes admission, drains every reader of both generations, then installs fresh empty
    // storage and clears a prior close. Requires no open update. No publication exists afterwards
    // until Initialize.
    bool Reset(BattleStorageLease lease, std::uint32_t entity_capacity,
               std::uint32_t occurrence_capacity);

    // Activation-only, after Reset and before Initialize. model is the native B2 data model
    // (root+8), image_base the actual PE base (not the relocation delta). Caches a source-authority
    // binding without walking native memory; Unobserved is not bootstrap authority or NativeEmpty.
    // Captures complete native inputs only while leasing the source's current display incarnation.
    bool ConfigureNative(std::uint32_t model, std::uint32_t image_base) noexcept;

    // Activation-only, after Reset and before Initialize. The same disjoint row body runs
    // for null-pool/qualification serial dispatch and all-or-none pool refusal.
    // Resolve, pose/input and lazy scalar capture share that row body; immutable State identity
    // lookups are safe until the join. Only the owner publishes maps/occurrences or closes on error.
    bool ConfigureSchedule(ntw_pool* pool, std::uint32_t partitions) noexcept;

    // Update bracket for one native tick: BeginUpdate before the first native/state writer and
    // exactly one of FinishUpdate/CancelUpdate after the last. It does not hide the last completed
    // generation from readers.
    bool BeginUpdate();
    // First generation after Reset only: a committed Preparation phase (activation capture).
    BattlePresentationResult Initialize(const BattleState& prepared);
    // After all native tail writers/barriers, publishes from committed Movement as the new front.
    // Native pose/inputs are fresh; State identity/occurrences remain the last completed SIM state.
    // It must belong to the front's lifetime/storage epochs with a strictly greater phase sequence
    // and non-decreasing native model tick. Error closes publication.
    // Retired ends the update without publishing or advancing frame evidence; the cached binding
    // remains available for a later real display publication. Only source Empty publishes empty.
    BattlePresentationResult FinishUpdate(const BattleState& completed);
    // Owner-only world-retirement closure before any post-native capture: ends the update without
    // publishing, failing, changing the front/generations, or dropping the source binding.
    void RetireUpdate() noexcept;
    // Aborts an open update (if any), PERMANENTLY closes publication until Reset and drains every
    // owned reader before dropping the source binding. Safe and idempotent with or without an open
    // update, from teardown; never called from inside an owned or native read lease.
    void CancelUpdate();

    // Wait-free lease on the front generation. nullptr: closed, resetting, or nothing published yet.
    // One lease spans a whole native snapshot task including its dispatch barrier. The view is
    // immutable and independent of State/native memory until ReleaseRead.
    const BattlePresentationView* AcquireRead() const;
    void ReleaseRead(const BattlePresentationView* view) const;
    bool Closed() const { return closed_.load(std::memory_order_acquire); }
    // Caller holds an owned-generation read lease while using this cached source binding.
    // expected_context is an opaque task context VALUE, never a reason to walk its memory.
    kntwr_native_view::Result AcquireNativeRead(std::uint32_t expected_context,
                                              kntwr_native_view::Lease& lease) const noexcept;
    // Cold classification when no completed generation exists. Pins binding access AND its local
    // lease against Reset/Cancel; no lease escapes and Live grants no right to walk or render.
    kntwr_native_view::Result ClassifyUnpublishedNative(std::uint32_t expected_context) const noexcept;

private:
    BattlePresentationResult Publish(const BattleState& state, bool initial);
    void Fail();

    mutable std::atomic<std::uint32_t> readers_[2]{};
    std::atomic<std::int32_t> front_{-1};
    std::atomic<bool> closed_{false};
    std::atomic<bool> resetting_{false};
    std::atomic<bool> update_open_{false};
    BattlePresentationView views_[2];
    std::uint32_t entity_capacity_ = 0, occurrence_capacity_ = 0;
    std::uint32_t native_model_ = 0, native_image_base_ = 0;
    ntw_pool* pool_ = nullptr;
    std::uint32_t partitions_ = 1;
    kntwr_native_view::Binding native_binding_;
};

} // namespace kntwr_battle
