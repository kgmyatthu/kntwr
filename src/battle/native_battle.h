#pragma once
#include <cstdint>
#include "../core/native_workload.h"
#include "../../include/kntwr_runtime.h"
struct ntw_pool;
namespace kntwr_loco { struct BattleActivationFailure; }
namespace kntwr_battle {
class BattlePresentation;
struct BattleBinding {
    std::uint32_t image_base;
    std::uint32_t manager;
    std::uint32_t model;
    ntw_pool* pool;
    std::uint32_t partitions;
    kntwr_workload::Capacity capacity;
    const volatile std::uint32_t* tick_owner;
    const volatile std::uint32_t* epoch_mask;
    std::uint32_t routed_mask;
    bool probe_timing = false;
};
bool Start(const BattleBinding&) noexcept;
// Called after all allocations and before normal initialization or route arming.
bool Activate(bool (*postallocationCheck)(void*), void* context) noexcept;
// TEMP admission decomposition; these are requested capacities, not allocations.
struct AdmissionParts {
    std::uint64_t arenaBytes;
    std::uint64_t sharedVirtualBytes;
    std::uint64_t sharedCRTBytes;
    std::uint64_t portsBytes;
};
// First source pass: no allocation; includes scratch in the final arena peak.
bool PrepareAdmission(std::uint64_t& arenaBytes, kntwr_loco::BattleActivationFailure&) noexcept;
// Reserve the SAME eventual arena, without exposing live State leases.
bool ReserveAdmission() noexcept;
// Second source pass/canonical union; remaining future shared allocations ONLY.
// Caller scratch is restored before this returns. The arena is already reserved.
bool RequiredRemainingBytes(std::uint64_t& remainingBytes, AdmissionParts& parts,
    kntwr_loco::BattleActivationFailure& failure) noexcept;
// One routed native invocation may be idle and run none of the owned phases.
bool BeginTick() noexcept;
bool BeginPreparation(std::uint64_t tick) noexcept;
bool FinishPreparation() noexcept;
bool Collision() noexcept;
bool Brain() noexcept;
// Completion is an invocation outcome, not an inferred rendered frame.
enum class BattleTickResult : std::uint8_t { Completed, Retired, Error };
BattleTickResult FinishTick() noexcept;
// A genuine native world retirement cancels the tail without reading its model.
BattleTickResult RetireTick() noexcept;
bool Movement() noexcept;
// Preflight before ANY other dependency is torn down; a refused restore retains ownership.
bool DisarmFormation() noexcept;
bool Stop() noexcept;
// Actual native call sites and already-emitted clone bindings share these routes.
void __fastcall FormationAssignGate(void*,void*,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t);
void __fastcall FormationCacheAssignGate(void*,void*,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t);
bool Active() noexcept;
const BattlePresentation* Presentation() noexcept;
// Existing status/receipt integration: completed phases and actual row execution, not selection.
constexpr std::uint32_t kBattleReceiptWords=KNTWR_BATTLE_WORDS;
void Snapshot(std::uint32_t* words) noexcept;
void ResetReceipt() noexcept; // new runtime session only, after previous owners have drained
// Called only after successful owned formation computation and native entry publication.
void RecordFormationAssignment(std::uint32_t solver_calls,std::uint32_t cost_rows,std::uint32_t entries) noexcept;
std::uint64_t StorageBytes() noexcept;
}
