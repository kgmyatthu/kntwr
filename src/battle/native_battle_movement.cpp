#include "native_battle_movement.h"

#include "native_battle_adapter.h"
#include "native_battle_schedule.h"

#include <windows.h>
#include <atomic>
#include <cstddef>
#include <limits>

namespace kntwr_battle {
// Sequence-stable, lifetime-cumulative P3 census (<II7Q>). Only the owner
// publishes, after the enclosing Movement phase commits successfully.
struct alignas(8) MovementCensusProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t occurrences = 0, owner_only = 0, fence_redo_candidates = 0;
    std::uint64_t publish_occurrence_qpc = 0, peek_needsfull_qpc = 0, flush_count = 0;
};
static_assert(sizeof(MovementCensusProbe) == 64 && alignof(MovementCensusProbe) == 8 &&
    offsetof(MovementCensusProbe, version) == 0 && offsetof(MovementCensusProbe, sequence) == 4 &&
    offsetof(MovementCensusProbe, completed) == 8 && offsetof(MovementCensusProbe, occurrences) == 16 &&
    offsetof(MovementCensusProbe, owner_only) == 24 && offsetof(MovementCensusProbe, fence_redo_candidates) == 32 &&
    offsetof(MovementCensusProbe, publish_occurrence_qpc) == 40 &&
    offsetof(MovementCensusProbe, peek_needsfull_qpc) == 48 &&
    offsetof(MovementCensusProbe, flush_count) == 56, "Movement census wire must stay exactly 64 bytes");
static_assert(std::atomic<std::uint32_t>::is_always_lock_free, "Movement census sequence must not add locks");
MovementCensusProbe g_movement_census_probe;

// Private bridge from the owner-only adapter Peek/NeedsFull boundaries.
std::uint64_t MovementPeekNeedsFullQpc() noexcept;

namespace {

struct MovementCensus {
    // Count successful occurrence publications, not speculative captures.
    std::uint64_t occurrences = 0;
    // Successful whole-row exact owner commits, not NeedsFull preview flags.
    std::uint64_t owner_only = 0;
    // Counted whole-row refusals plus unpublished actions invalidated by callbacks.
    std::uint64_t fence_redo_candidates = 0;
    // One gated pair per ordered replay, plus the joined lane gather interval.
    std::uint64_t publish_occurrence_qpc = 0, peek_needsfull_qpc = 0;
    // Nonempty whole-list sweeps; never one envelope per ready action.
    std::uint64_t flush_count = 0;
};
MovementCensus pending_movement_census{};
bool movement_census_pending = false;

struct MovementLayout {
    BattleMovementRoleStorage roles{};
    BattleMovementResult* results = nullptr;
    std::size_t bytes = 0;
};

template<class T>
bool Carve(std::byte* base, std::size_t count, std::size_t& offset, T*& result) noexcept {
    constexpr std::size_t maximum = (std::numeric_limits<std::size_t>::max)();
    const std::size_t padding = (alignof(T) - offset % alignof(T)) % alignof(T);
    if (padding > maximum - offset) return false;
    offset += padding;
    if (count > (maximum - offset) / sizeof(T)) return false;
    result = base ? reinterpret_cast<T*>(base + offset) : nullptr;
    offset += count * sizeof(T);
    return true;
}

bool Layout(const BattleStateCapacity& capacity, std::byte* base, MovementLayout& layout) noexcept {
    // Reserve source ordinals and compact publication results without level scaffolding.
    if (capacity.current_occurrences == kNoBattleIndex ||
        capacity.persistent_entities == kNoBattleIndex) return false;
    std::size_t offset = 0;
    const std::size_t occurrences = capacity.current_occurrences;
    if (!Carve(base, occurrences, offset, layout.roles.roles) ||
        !Carve(base, occurrences, offset, layout.results)) return false;
    layout.roles.entity_capacity = capacity.persistent_entities;
    layout.roles.occurrence_capacity = capacity.current_occurrences;
    layout.bytes = offset;
    return true;
}


struct MovementWork {
    BattleState* state;
    BattleMovementRoleStorage* roles;
    BattleMovementResult* results;
    std::uint32_t* completed;
    BattleMovementAdapter adapter{};
    MovementCensus census{};
};

std::uint32_t __cdecl CommitSweep(void* context) {
    auto& work = *static_cast<MovementWork*>(context);
    auto& state = *work.state;
    const auto sweep_begin = *work.completed;
    bool counted_sweep = false;
    LARGE_INTEGER begin{}, end{};
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    for (;;) {
        bool finished = false, ordered = false;
        BattleIndex existing_row = kNoBattleIndex;
        if (!work.adapter.PeekMovement(state, finished, ordered, existing_row)) return 1;
        if (finished) break;
        if (!counted_sweep) { ++work.census.flush_count; counted_sweep = true; }
        const auto occurrence = *work.completed;
        if (occurrence >= work.roles->occurrence_capacity ||
            !work.adapter.CaptureMovementOccurrence(state, occurrence, existing_row, ordered) ||
            state.TableCounts().occurrences != occurrence + 1 ||
            state.TableCounts().entities > work.roles->entity_capacity) return 2;
        const auto row = state.OccurrenceToSlot()[occurrence];
        if (row >= state.TableCounts().entities ||
            !AppendBattleMovementRole(*work.roles, occurrence, row, state.Hot().associations[row].parent,
                state.OccurrenceParents()[occurrence], state.Hot().capabilities[row])) return 3;
        const auto previous = work.roles->roles[occurrence].previous;
        const bool duplicate = previous != kNoBattleIndex && previous >= sweep_begin;
        // Repeated rows need fresh whole-row redo. The adapter authenticates
        // other publications against live sources after any opaque mutation.
        if (!work.adapter.CommitMovementPublication(state, work.results, occurrence, duplicate)) return 4;
        ++*work.completed;
        ++work.census.occurrences;
        work.adapter.AdvanceMovement();
    }
    if (BattleProbeTimingActive()) {
        QueryPerformanceCounter(&end);
        work.census.publish_occurrence_qpc += static_cast<std::uint64_t>(end.QuadPart - begin.QuadPart);
    }
    EstablishBattleFp();
    return 0;
}

} // namespace

// Called once by the invocation owner, after state.CommitPhase(Movement).
// Failed/partial runs never stage totals and therefore publish nothing.
void CommitMovementCensus() noexcept {
    if (!movement_census_pending) return;
    CommitBattleProbe(g_movement_census_probe, [](MovementCensusProbe& probe) noexcept {
        probe.occurrences += pending_movement_census.occurrences;
        probe.owner_only += pending_movement_census.owner_only;
        probe.fence_redo_candidates += pending_movement_census.fence_redo_candidates;
        probe.publish_occurrence_qpc += pending_movement_census.publish_occurrence_qpc;
        probe.peek_needsfull_qpc += pending_movement_census.peek_needsfull_qpc;
        probe.flush_count += pending_movement_census.flush_count;
    });
    movement_census_pending = false;
}

BattleStorageRequirement BattleMovement::StorageRequirement(const BattleStateCapacity& capacity) noexcept {
    MovementLayout layout{};
    if (!Layout(capacity, nullptr, layout)) return {0, alignof(BattleMovementResult), false};
    return {layout.bytes, alignof(BattleMovementResult), true};
}

bool BattleMovement::Reset(const BattleStorageLease& lease, const BattleStateCapacity& capacity) noexcept {
    const BattleStorageRequirement requirement = StorageRequirement(capacity);
    if (!requirement.valid || (requirement.bytes && !lease.data) || lease.bytes < requirement.bytes ||
        reinterpret_cast<std::uintptr_t>(lease.data) % requirement.alignment) return false;
    MovementLayout layout{};
    if (!Layout(capacity, lease.data, layout)) return false;
    capacity_ = capacity;
    roles_ = layout.roles;
    results_ = layout.results;
    completed_occurrences_ = 0;
    completed_ = false;
    attempted_ = false;
    ready_ = true;
    return true;
}

bool BattleMovement::Run(BattleState& state, ntw_pool* pool, std::uint32_t partitions,
    std::uint32_t manager) noexcept {
    struct Owner {
        BattleMovement* movement;
        BattleState* state;
        ntw_pool* pool;
        std::uint32_t partitions, manager;
    } owner{this, &state, pool, partitions, manager};
    const auto run = +[](void* context, std::uint32_t) -> std::uint32_t {
        Owner& owner = *static_cast<Owner*>(context);
        return owner.movement->RunOwner(*owner.state, owner.pool, owner.partitions, owner.manager) ? 0 : 1;
    };
    // One outer owner scope preserves the caller's complete FP/SIMD state and catches
    // faults. Inner envelopes are per whole movement sweep, never per ready action.
    const BattleSchedulePhase phase{static_cast<std::uint32_t>(BattlePhase::Movement), 0,
        nullptr, 0, run, &owner};
    BattleScheduleRequest request{};
    request.phases = &phase;
    request.phase_count = 1;
    return ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed;
}

bool BattleMovement::RunOwner(BattleState& state, ntw_pool* pool, std::uint32_t partitions,
    std::uint32_t manager) noexcept {
    movement_census_pending = false;
    if (!ready_ || !manager || partitions == 0 || partitions > kBattleScheduleMaxPartitions ||
        !state.PhaseActive() || state.Phase() != BattlePhase::Movement || state.InputsSealed() ||
        state.TableCounts().entities > capacity_.persistent_entities) return false;
    // Exact refusal publication advances PhaseSequence, so tick/epochs (not a stale
    // view) identify an attempted pass and prohibit any partial-work replay.
    if (attempted_ && attempted_lifetime_ == state.LifetimeEpoch() &&
        attempted_storage_ == state.StorageEpoch() && attempted_tick_ == state.NativeModelTick())
        return false;
    attempted_lifetime_ = state.LifetimeEpoch();
    attempted_storage_ = state.StorageEpoch();
    attempted_tick_ = state.NativeModelTick();
    attempted_ = true;
    completed_occurrences_ = 0;
    completed_ = false;
    roles_.last_occurrence = state.LatestOccurrence();
    MovementWork work{&state, &roles_, results_, &completed_occurrences_};
    if ((capacity_.persistent_entities && !roles_.last_occurrence) || !work.adapter.BeginMovement(state, manager)) return false;
    EstablishBattleFp();
    if (!work.adapter.ExecuteMovementSweep(state, pool, results_, &CommitSweep, &work)) return false;
    // One joined final native refresh catches opaque writes to prior/other rows.
    // No speculative suffix binding can survive an opaque callback.
    if (!state.SealPhaseInputs()) return false;
    completed_ = work.adapter.FinishMovement(state) && state.PublishPhaseOutputs();
    EstablishBattleFp();
    if (completed_) {
        const auto counts = work.adapter.MovementCommitCounts();
        work.census.owner_only = counts.owner_exact;
        work.census.fence_redo_candidates = counts.refused + counts.fence_redo;
        work.census.peek_needsfull_qpc = MovementPeekNeedsFullQpc();
        pending_movement_census = work.census;
        movement_census_pending = true;
    }
    return completed_;
}

} // namespace kntwr_battle
