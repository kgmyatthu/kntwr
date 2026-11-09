#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <cstddef>
#include "native_battle_schedule.h"
#include "native_battle_state.h"

namespace kntwr_battle {

// P1 wire: one global, four independently sequence-stable <II7Q> rows.
// Row order is Gather (GATH), Collision (2), Brain (3), Movement (5). Readers
// use named_rva + 64*row; each row has the unchanged v1 probe prefix.
// completed counts successful scheduler phase commits, including empty phases;
// this is not a count of surrounding BattleState commits or elapsed ticks.
struct alignas(8) PoolPhaseProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t dispatches = 0, chunks = 0, cpu_qpc = 0;
    std::uint64_t wall_qpc = 0, max_chunk_qpc = 0, pooled_dispatches = 0;
};
static_assert(sizeof(PoolPhaseProbe) == 64 && alignof(PoolPhaseProbe) == 8 &&
    offsetof(PoolPhaseProbe, version) == 0 && offsetof(PoolPhaseProbe, sequence) == 4 &&
    offsetof(PoolPhaseProbe, completed) == 8 && offsetof(PoolPhaseProbe, dispatches) == 16 &&
    offsetof(PoolPhaseProbe, chunks) == 24 && offsetof(PoolPhaseProbe, cpu_qpc) == 32 &&
    offsetof(PoolPhaseProbe, wall_qpc) == 40 && offsetof(PoolPhaseProbe, max_chunk_qpc) == 48 &&
    offsetof(PoolPhaseProbe, pooled_dispatches) == 56, "Pool phase rows must stay exactly 64 bytes");
static_assert(std::atomic<std::uint32_t>::is_always_lock_free, "Pool phase probes must not add locks");
PoolPhaseProbe g_pool_phase_probe[4];
static_assert(sizeof(g_pool_phase_probe) == 256, "Pool phase probe rows must stay consecutive");

void EstablishBattleFp() noexcept {
    const unsigned short control = kBattleX87Control;
    __asm fnclex
    __asm fldcw control
    _mm_setcsr(kBattleMxcsr);
}

// Owner-only pose-window c1 staging (presentation writes, adapter commit consumes).
namespace { std::uint64_t g_pose_c1_eligible = 0, g_pose_c1_changed = 0; }
void SetPoseWindowC1(std::uint64_t eligible, std::uint64_t changed) noexcept {
    if (!BattleProbeTimingActive()) return;
    g_pose_c1_eligible = eligible; g_pose_c1_changed = changed;
}
void TakePoseWindowC1(std::uint64_t& eligible, std::uint64_t& changed) noexcept {
    eligible = g_pose_c1_eligible; changed = g_pose_c1_changed;
    g_pose_c1_eligible = 0; g_pose_c1_changed = 0;
}

namespace {
// All counters are owner-local until the phase completion callback succeeds.
// dispatches counts nonempty range executions, including null/refused-pool
// serial execution; chunks counts their canonical partitions. cpu_qpc sums
// elapsed work-envelope QPC (FP setup/work/fault handling, excluding fxsave/
// fxrstor), NOT thread CPU time: descheduling remains included. wall_qpc sums
// dispatch/serial execution through the join, excluding completion callbacks.
// max_chunk_qpc sums each dispatch's slowest chunk, so /dispatches is a mean
// straggler and cpu_qpc/chunks is a mean chunk. pooled_dispatches counts only
// accepted try_dispatch calls (even an initialized zero-worker pool can accept).
struct PoolPhaseCounters {
    std::uint64_t dispatches = 0, chunks = 0, cpu_qpc = 0;
    std::uint64_t wall_qpc = 0, max_chunk_qpc = 0, pooled_dispatches = 0;
};
std::uint32_t PoolPhaseIndex(std::uint32_t phase_id) noexcept {
    switch (phase_id) {
    case kBattleScheduleGatherPhase: return 0;
    case static_cast<std::uint32_t>(BattlePhase::Collision): return 1;
    case static_cast<std::uint32_t>(BattlePhase::Brain): return 2;
    case static_cast<std::uint32_t>(BattlePhase::Movement): return 3;
    default: return kBattleScheduleNoIndex;
    }
}
__forceinline std::uint64_t ReadPoolQpc() noexcept {
    LARGE_INTEGER value{};
    QueryPerformanceCounter(&value);
    return static_cast<std::uint64_t>(value.QuadPart);
}
void CommitPoolPhase(std::uint32_t index, const PoolPhaseCounters& counters) noexcept {
    CommitBattleProbe(g_pool_phase_probe[index], [&](PoolPhaseProbe& probe) {
        probe.dispatches += counters.dispatches;
        probe.chunks += counters.chunks;
        probe.cpu_qpc += counters.cpu_qpc;
        probe.wall_qpc += counters.wall_qpc;
        probe.max_chunk_qpc += counters.max_chunk_qpc;
        probe.pooled_dispatches += counters.pooled_dispatches;
    });
}
struct Outcome {
    std::uint32_t detail;
    std::uint32_t exception;
    bool fault;
};
// A lane writes one whole cache line; the owner reads only after the join.
struct alignas(64) PartitionOutcome {
    Outcome result;
    std::uint64_t cpu_qpc;
};
static_assert(sizeof(PartitionOutcome) == 64, "Pool census lanes must not share cache lines");
struct RangeJob {
    const BattleScheduleRange* range;
    std::uint32_t phase_id;
    std::uint32_t range_index;
    std::uint32_t partitions;
    bool measure;
    PartitionOutcome outcomes[kBattleScheduleMaxPartitions];
};

// Full saved FP/SIMD state, not merely controls: a faulting native interaction
// must not leak x87 stack/status or SIMD flags into the next partition/caller.
void __fastcall RunPartition(void* context, ntw_u32 partition) noexcept {
    auto& job = *static_cast<RangeJob*>(context);
    const auto& range = *job.range;
    const std::uint32_t count = range.ordinal_end - range.ordinal_begin;
    const std::uint32_t quotient = count / job.partitions;
    const std::uint32_t remainder = count % job.partitions;
    const std::uint32_t offset = partition * quotient + (partition < remainder ? partition : remainder);
    const std::uint32_t begin = range.ordinal_begin + offset;
    const std::uint32_t end = begin + quotient + (partition < remainder ? 1u : 0u);
    Outcome outcome{};
    __declspec(align(16)) unsigned char saved[512];
    __asm fxsave saved
    const auto cpu_begin = job.measure ? ReadPoolQpc() : 0;
    __try {
        EstablishBattleFp();
        outcome.detail = range.work(range.context, job.phase_id, job.range_index, begin, end);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        outcome.exception = GetExceptionCode();
        outcome.fault = true;
    }
    const auto cpu_qpc = job.measure ? ReadPoolQpc() - cpu_begin : 0;
    __asm fxrstor saved
    job.outcomes[partition].result = outcome;
    job.outcomes[partition].cpu_qpc = cpu_qpc;
}

Outcome RunCompletion(const BattleSchedulePhase& phase) noexcept {
    Outcome outcome{};
    __declspec(align(16)) unsigned char saved[512];
    __asm fxsave saved
    __try {
        EstablishBattleFp();
        outcome.detail = phase.complete(phase.complete_context, phase.phase_id);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        outcome.exception = GetExceptionCode();
        outcome.fault = true;
    }
    __asm fxrstor saved
    return outcome;
}

BattleScheduleResult InitialResult() noexcept {
    return {BattleScheduleStatus::Completed, 0, 0, kBattleScheduleNoIndex,
            kBattleScheduleNoIndex, kBattleScheduleNoIndex, 0};
}
}

BattleScheduleResult ExecuteBattleSchedule(const BattleScheduleRequest& request) noexcept {
    BattleScheduleResult result = InitialResult();
    if (!request.partition_limit || request.partition_limit > kBattleScheduleMaxPartitions ||
        request.x87_control != kBattleX87Control || request.mxcsr != kBattleMxcsr || request.reserved ||
        request.phase_count > kBattleScheduleMaxPhases || (request.phase_count && !request.phases)) {
        result.status = BattleScheduleStatus::InvalidArgument;
        return result;
    }
    // Validate every phase before the first work callback, so a malformed later
    // dependency/range cannot leave a successfully committed earlier prefix.
    std::uint32_t prior = 0;
    for (std::uint32_t p = 0; p < request.phase_count; ++p) {
        const auto& phase = request.phases[p];
        if ((phase.dependency_mask & ~prior) || (phase.range_count && !phase.ranges)) {
            result.status = BattleScheduleStatus::InvalidPhase;
            result.phase_index = p;
            return result;
        }
        for (std::uint32_t r = 0; r < phase.range_count; ++r) {
            const auto& range = phase.ranges[r];
            if (range.ordinal_begin > range.ordinal_end ||
                (range.ordinal_begin != range.ordinal_end && !range.work)) {
                result.status = BattleScheduleStatus::InvalidRange;
                result.phase_index = p;
                result.range_index = r;
                return result;
            }
        }
        prior |= std::uint32_t{1} << p;
    }
    for (std::uint32_t p = 0; p < request.phase_count; ++p) {
        const auto& phase = request.phases[p];
        const auto census_index = PoolPhaseIndex(phase.phase_id);
        const bool measure = census_index != kBattleScheduleNoIndex;
        PoolPhaseCounters counters{};
        for (std::uint32_t r = 0; r < phase.range_count; ++r) {
            const auto& range = phase.ranges[r];
            const std::uint32_t count = range.ordinal_end - range.ordinal_begin;
            if (!count) continue;
            // Every used outcome is written by RunPartition before the joined read.
            RangeJob job;
            job.range = &range;
            job.phase_id = phase.phase_id;
            job.range_index = r;
            job.partitions = count < request.partition_limit ? count : request.partition_limit;
            job.measure = measure && BattleProbeTimingActive();
            ntw_u32 dispatched = NTW_POOL_E_STATE;
            const auto wall_begin = job.measure ? ReadPoolQpc() : 0;
            // A single canonical partition already runs on this thread; retain
            // its full RunPartition envelope without entering pool bookkeeping.
            if (request.pool && job.partitions > 1) {
                dispatched = ntw_pool_try_dispatch(reinterpret_cast<ntw_u32>(request.pool),
                    reinterpret_cast<ntw_u32>(&RunPartition), job.partitions, &job);
            }
            if (dispatched != NTW_POOL_OK) {
                // try_dispatch guarantees no callback started on refusal. Only
                // here may the identical owned partitions run on this thread.
                for (std::uint32_t partition = 0; partition < job.partitions; ++partition)
                    RunPartition(&job, partition);
            }
            if (measure) {
                if (job.measure) counters.wall_qpc += ReadPoolQpc() - wall_begin;
                ++counters.dispatches;
                counters.chunks += job.partitions;
                if (dispatched == NTW_POOL_OK) ++counters.pooled_dispatches;
                std::uint64_t maximum = 0;
                for (std::uint32_t partition = 0; partition < job.partitions; ++partition) {
                    const auto cpu_qpc = job.outcomes[partition].cpu_qpc;
                    counters.cpu_qpc += cpu_qpc;
                    if (cpu_qpc > maximum) maximum = cpu_qpc;
                }
                counters.max_chunk_qpc += maximum;
            }
            // The pool barrier (or serial return) makes all outcomes visible.
            // Never race a first-failure CAS: choose semantic partition order.
            for (std::uint32_t partition = 0; partition < job.partitions; ++partition) {
                const auto& outcome = job.outcomes[partition].result;
                if (!outcome.fault && !outcome.detail) continue;
                result.status = outcome.fault ? BattleScheduleStatus::WorkFault : BattleScheduleStatus::WorkFailed;
                result.detail = outcome.detail;
                result.exception_code = outcome.exception;
                result.phase_index = p;
                result.range_index = r;
                result.partition = partition;
                return result;
            }
        }
        if (phase.complete) {
            const auto outcome = RunCompletion(phase);
            if (outcome.fault || outcome.detail) {
                result.status = outcome.fault ? BattleScheduleStatus::CompletionFault : BattleScheduleStatus::CompletionFailed;
                result.detail = outcome.detail;
                result.exception_code = outcome.exception;
                result.phase_index = p;
                return result;
            }
        }
        if (measure) CommitPoolPhase(census_index, counters);
        ++result.completed_phases;
    }
    result.phase_index = request.phase_count;
    return result;
}
} // namespace kntwr_battle
