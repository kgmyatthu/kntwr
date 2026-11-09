#pragma once

#include "native_battle_state.h"

struct ntw_pool;

namespace kntwr_battle {

enum class BattleStorageSlot : std::uint32_t {
    State, Units, Brain, Intent, Spatial, Collision, Movement, Roles, Adapter, Presentation, Formation, Count
};
constexpr std::size_t kBattleStorageSlots = static_cast<std::size_t>(BattleStorageSlot::Count);

struct BattleStoragePlan {
    BattleStorageRequirement slots[kBattleStorageSlots]{};
    // Borrowed only before initialization; the SAME arena covers both peaks.
    std::size_t activation_scratch_bytes = 0;
    // Already allocated shared Scene/Catalog/grid/pool authorities; never allocate copies here.
    std::size_t external_reserved_bytes = 0;
    std::size_t external_committed_bytes = 0;
    // A selected DOD activation must not retain the legacy speculation arena.
    std::size_t legacy_speculation_bytes = 0;
    BattleStoragePlan() noexcept {
        for (auto& slot : slots) slot = {0, 1, true};
    }
};

struct BattleStorageAccounting {
    std::size_t payload_bytes = 0;
    // Non-payload reservation: alignment/page slack and any scratch-only tail.
    // Scratch reuses the uninitialized prefix; payload + alignment = reservation.
    std::size_t alignment_bytes = 0;
    std::size_t arena_reserved_bytes = 0;
    std::size_t arena_committed_bytes = 0;
    std::size_t external_reserved_bytes = 0;
    std::size_t external_committed_bytes = 0;
    std::size_t total_reserved_bytes = 0;
    std::size_t total_committed_bytes = 0;
};

// Activation-only, scheduling-thread-owned and quiescent pool measurement.
// Counts retained caller-owned pool object bytes once and actual worker stack
// VA reservations/commit separately. Does not count unrelated shared heap pages.
// Null pool is valid serial execution; failure leaves both outputs unchanged.
bool MeasureBattlePoolStorage(const ntw_pool* pool, std::size_t& reserved,
                              std::size_t& committed) noexcept;

// One activation-owned arena. All methods are scheduling-thread-only; Release
// requires every callback/view to be quiescent. No tick operation allocates.
class BattleStorage {
public:
    BattleStorage() = default;
    ~BattleStorage() { Release(); }
    BattleStorage(const BattleStorage&) = delete;
    BattleStorage& operator=(const BattleStorage&) = delete;

    // Actual granularity-rounded arena reservation; no allocation/external/legacy accounting.
    // Same checked layout as Activate's page-rounded commit prefix; failure leaves bytes unchanged.
    static bool RequiredBytes(const BattleStoragePlan& plan, std::size_t& bytes) noexcept;

    // Empty -> candidate. Accounts actual memory, but exposes no final leases and
    // does not advance the epoch. A failed cleanup retains truthful ownership.
    bool Reserve(const BattleStoragePlan& plan) noexcept;
    // Candidate-only borrowed prefix, exactly activation_scratch_bytes long.
    // The caller restores every written byte to zero before Activate.
    BattleStorageLease Scratch() const noexcept;
    // Candidate -> active, without allocating. Slot/scratch layout must match
    // Reserve; already-allocated external accounting may be completed here.
    bool Activate(const BattleStoragePlan& plan) noexcept;
    // Failure retains actual allocation/accounting; never reports a false release.
    bool Release() noexcept;
    bool Reserved() const noexcept { return reserved_ && !active_; }
    BattleStorageLease Lease(BattleStorageSlot slot) const noexcept;
    const BattleStorageAccounting& Accounting() const noexcept { return accounting_; }
    bool Active() const noexcept { return active_; }
    std::uint64_t Epoch() const noexcept { return epoch_; }

private:
    void* allocation_ = nullptr;
    BattleStorageLease leases_[kBattleStorageSlots]{};
    std::size_t alignments_[kBattleStorageSlots]{};
    BattleStorageAccounting accounting_{};
    std::uint64_t epoch_ = 0;
    bool active_ = false;
    bool reserved_ = false;
    std::size_t scratch_bytes_ = 0;
};

} // namespace kntwr_battle
