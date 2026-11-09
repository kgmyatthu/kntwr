#pragma once

#include "native_battle_state.h"

struct ntw_pool;

namespace kntwr_battle {
namespace formation {

using NativeAssign = void(__fastcall*)(void*, void*, std::uint32_t,
    std::uint32_t, std::uint32_t, std::uint32_t);

struct Binding {
    std::uint32_t image_delta = 0;
    ntw_pool* pool = nullptr;
    std::uint32_t partitions = 1;
    const volatile std::uint32_t* tick_owner = nullptr;
    const volatile std::uint32_t* epoch_mask = nullptr;
    std::uint32_t routed_mask = 0;
};

// Native slot count/capacity are not clamped to 800. Only the source-reachable
// prefix (entry.slot=append ordinal, bounded by kMaxM) occupies numeric scratch.
BattleStorageRequirement StorageRequirement() noexcept;
// Stop must succeed before replacing/resetting this lease or releasing its arena.
// An empty lease unbinds. No memory is allocated by this module.
bool Reset(BattleStorageLease lease) noexcept;
bool Start(const Binding& binding) noexcept;
// Same-thread, non-mutating preflight before the runtime's atomic route restore.
bool CanStop() noexcept;
bool Stop() noexcept;
bool Started() noexcept;

// Authentic native assignment ABI: ECX=formation, four stack words, ret 0x10.
// Invoked after the REAL generator. Publishes the REAL supplied entry vector;
// native 555CA0/cache continuations retain downstream rebuild/stat authority.
// Runtime must not route here before the first successful Start: preactivation
// forwards use independently pinned runtime metadata, not this unbound adapter.
// While armed, wrong owner/epoch, reentry or compute failure is process-fatal:
// returning would let native continuation consume a stale/partial entry vector.
// Stopped late arrivals forward without touching the invalidatable arena.
void __fastcall AssignStockGate(void* formation, void* edx,
    std::uint32_t slot_vec, std::uint32_t flag, std::uint32_t entry_vec,
    std::uint32_t layout_index);
void __fastcall AssignOverlayGate(void* formation, void* edx,
    std::uint32_t slot_vec, std::uint32_t flag, std::uint32_t entry_vec,
    std::uint32_t layout_index);

} // namespace formation
} // namespace kntwr_battle
