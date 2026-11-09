#pragma once

#include <atomic>
#include <cstdint>
#include "../worker/native_worker_dispatch.h"

namespace kntwr_battle {

// Phase positions, not BattlePhase values, are dependency-mask bits. Keeping the
// schedule description independent of State allows every producer to use the same
// executor without including or copying State storage.
constexpr std::uint32_t kBattleScheduleMaxPhases = 32;
constexpr std::uint32_t kBattleScheduleMaxPartitions = 32;
constexpr std::uint32_t kBattleScheduleNoIndex = UINT32_MAX;

// Set by the activation owner before any battle work is dispatched.
inline bool g_battle_probe_timing_active = false;
inline bool BattleProbeTimingActive() noexcept { return g_battle_probe_timing_active; }

// Native-input gather is independent of the consuming State phase. A distinct
// stable ID keeps gather pool work out of Collision/Brain/Movement censuses.
constexpr std::uint32_t kBattleScheduleGatherPhase = 0x47415448u; // GATH

// Single-owner publication of the existing <II7Q> diagnostic wires. Add only
// interval deltas in add(); lanes never publish or touch this sequence.
// Keep the odd/fence/counters/even protocol identical for existing collectors.
template<class Probe, class Add>
inline void CommitBattleProbe(Probe& probe, Add add) noexcept {
    const auto sequence = probe.sequence.load(std::memory_order_relaxed);
    probe.sequence.store(sequence + 1u, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    ++probe.completed;
    add(probe);
    probe.sequence.store(sequence + 2u, std::memory_order_release);
}

// Presentation's joined owner stages c1 pose-window counters here; the adapter's
// probe commit consumes them. Lives beside the probe helper so every test image
// that links presentation resolves it without the adapter translation unit.
void SetPoseWindowC1(std::uint64_t eligible, std::uint64_t changed) noexcept;
void TakePoseWindowC1(std::uint64_t& eligible, std::uint64_t& changed) noexcept;

constexpr std::uint16_t kBattleX87Control = 0x027Fu;
constexpr std::uint32_t kBattleMxcsr = 0x1F80u;

// Reestablish after ordered native interactions before returning to owned math.
// Does not preserve the prior controls: the scheduler preserves the enclosing
// callback's complete FP/SIMD state separately.
void EstablishBattleFp() noexcept;
enum class BattleScheduleStatus : std::uint32_t {
    Completed = 0,
    InvalidArgument,
    InvalidPhase,
    InvalidRange,
    PoolUnavailable,
    PoolBusy,
    WorkFailed,
    WorkFault,
    CompletionFailed,
    CompletionFault,
};

// Work is called with ordinals in [ordinal_begin, ordinal_end), in increasing
// order inside each partition. Different partitions may run concurrently.
// Return zero on success. A nonzero result is reported verbatim in
// BattleScheduleResult::detail and prevents all dependent/later work.
// Callbacks must not throw C++ exceptions through the C worker dispatcher.
// Work may only write its disjoint unpublished outputs, never shared/native
// publication. A failed partition can leave scratch writes; they are not committed.
using BattleScheduleWorkFn = std::uint32_t(__cdecl*)(
    void* context,
    std::uint32_t phase_id,
    std::uint32_t range_index,
    std::uint32_t ordinal_begin,
    std::uint32_t ordinal_end);

struct BattleScheduleRange {
    std::uint32_t ordinal_begin;
    std::uint32_t ordinal_end;
    BattleScheduleWorkFn work; // Required when the range is nonempty.
    void* context;             // Caller-owned; never retained after Execute returns.
};

// Runs on the scheduling thread only after every range in this phase completed.
// This is the explicit visibility/commit seam (for example, State::CommitPhase).
// No later phase starts until this callback succeeds. It may be null when the
// caller publishes completion elsewhere using BattleScheduleResult.
// The caller must validate before publication: arbitrary external side effects
// made by a completion callback cannot be rolled back by the executor.
using BattleScheduleCompleteFn = std::uint32_t(__cdecl*)(
    void* context,
    std::uint32_t phase_id);

struct BattleSchedulePhase {
    std::uint32_t phase_id;          // Caller-visible BattlePhase value or other stable ID.
    std::uint32_t dependency_mask;   // Prior phase positions; self/forward bits are invalid.
    const BattleScheduleRange* ranges;
    std::uint32_t range_count;
    BattleScheduleCompleteFn complete;
    void* complete_context;
};

struct BattleScheduleRequest {
    ntw_pool* pool = nullptr;        // Null selects the identical owned algorithm serially.
    std::uint32_t partition_limit = 1; // Fixed for this invocation: 1..kBattleScheduleMaxPartitions.
    std::uint16_t x87_control = kBattleX87Control; // Only the canonical value is accepted.
    std::uint16_t reserved = 0;
    std::uint32_t mxcsr = kBattleMxcsr; // Only the canonical value is accepted.
    const BattleSchedulePhase* phases = nullptr;
    std::uint32_t phase_count = 0;    // 0..kBattleScheduleMaxPhases.
};

struct BattleScheduleResult {
    BattleScheduleStatus status;
    std::uint32_t detail;            // Callback result or NTW_POOL_E_* dispatch error.
    std::uint32_t exception_code;    // GetExceptionCode() for WorkFault/CompletionFault.
    std::uint32_t phase_index;       // Failed phase, or phase_count after complete success.
    std::uint32_t range_index;       // kBattleScheduleNoIndex when not range-specific.
    std::uint32_t partition;         // kBattleScheduleNoIndex when not partition-specific.
    std::uint32_t completed_phases;  // Prefix whose completion callbacks (if any) succeeded.
};

// Validates the entire request before invoking any caller work. Phases execute in
// array order and every range is a barrier. For a range containing N ordinals and
// P=min(partition_limit,N) partitions, partition c receives the contiguous span
// [c*(N/P)+min(c,N%P), (c+1)*(N/P)+min(c+1,N%P)) relative to ordinal_begin.
// The serial and pool paths use that exact formula and the same work body.
//
// An all-or-none pool refusal runs the identical partitions serially before any
// work began. A null pool is explicit serial selection. Neither path ever replays
// partially executed work. A failed range joins its already-running partitions,
// reports the lowest failed partition and never commits this phase or later work.
BattleScheduleResult ExecuteBattleSchedule(const BattleScheduleRequest& request) noexcept;

} // namespace kntwr_battle
