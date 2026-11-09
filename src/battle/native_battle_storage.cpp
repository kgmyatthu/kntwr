#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <limits>
#include <algorithm>
#include "native_battle_storage.h"
#include "../worker/native_worker_dispatch.h"

namespace kntwr_battle {
namespace {
bool Add(std::size_t a, std::size_t b, std::size_t& result) noexcept {
    if (b > (std::numeric_limits<std::size_t>::max)() - a) return false;
    result = a + b;
    return true;
}
bool Align(std::size_t value, std::size_t alignment, std::size_t& result) noexcept {
    std::size_t sum;
    if (!alignment || (alignment & (alignment - 1)) || !Add(value, alignment - 1, sum)) return false;
    result = sum & ~(alignment - 1);
    return true;
}

struct ArenaLayout {
    SYSTEM_INFO system{};
    std::size_t offsets[kBattleStorageSlots]{};
    std::size_t used = 0;
    std::size_t payload = 0;
    std::size_t maximum_alignment = 1;
    std::size_t allocation_bytes = 0; // Page-rounded prefix actually committed.
    std::size_t reserved_bytes = 0;   // Whole allocation-granularity reservation.
};

bool CalculateArenaLayout(const BattleStoragePlan& plan, ArenaLayout& layout) noexcept {
    GetSystemInfo(&layout.system);
    if (!layout.system.dwPageSize || !layout.system.dwAllocationGranularity) return false;
    for (std::size_t i = 0; i < kBattleStorageSlots; ++i) {
        const auto& slot = plan.slots[i];
        if (!slot.valid || !slot.alignment || (slot.alignment & (slot.alignment - 1))) return false;
        if (!slot.bytes) continue;
        if (!Align(layout.used, slot.alignment, layout.offsets[i]) ||
            !Add(layout.offsets[i], slot.bytes, layout.used) ||
            !Add(layout.payload, slot.bytes, layout.payload)) return false;
        if (slot.alignment > layout.maximum_alignment) layout.maximum_alignment = slot.alignment;
    }
    // VirtualAlloc bases are allocation-granularity aligned. Only larger requested
    // alignments need leading slack; no second arena is ever held during activation.
    layout.allocation_bytes = layout.used;
    if (layout.used && layout.maximum_alignment > layout.system.dwAllocationGranularity &&
        !Add(layout.used, layout.maximum_alignment - layout.system.dwAllocationGranularity,
             layout.allocation_bytes)) return false;
    layout.allocation_bytes = (std::max)(layout.allocation_bytes,plan.activation_scratch_bytes);
    return Align(layout.allocation_bytes, layout.system.dwPageSize, layout.allocation_bytes) &&
           Align(layout.allocation_bytes, layout.system.dwAllocationGranularity, layout.reserved_bytes);
}

struct ThreadBasicInformation {
    LONG exit_status;
    void* teb;
    HANDLE process_id;
    HANDLE thread_id;
    ULONG_PTR affinity;
    LONG priority;
    LONG base_priority;
};
using QueryThreadInformation = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);

bool MeasureStack(QueryThreadInformation query, HANDLE thread,
                  std::size_t& reserved, std::size_t& committed,
                  std::uintptr_t& allocation_base) noexcept {
    ThreadBasicInformation basic{};
    if (query(thread, 0, &basic, sizeof(basic), nullptr) < 0 || !basic.teb) return false;
    NT_TIB tib{};
    SIZE_T copied = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), basic.teb, &tib, sizeof(tib), &copied) ||
        copied != sizeof(tib)) return false;
    const auto top = reinterpret_cast<std::uintptr_t>(tib.StackBase);
    if (!top) return false;
    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(reinterpret_cast<const void*>(top - 1), &region, sizeof(region)) ||
        !region.AllocationBase || region.Type != MEM_PRIVATE) return false;
    allocation_base = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
    std::size_t cursor = allocation_base;
    std::size_t stack_reserved = 0, stack_committed = 0;
    while (cursor < top) {
        if (!VirtualQuery(reinterpret_cast<const void*>(cursor), &region, sizeof(region)) ||
            reinterpret_cast<std::uintptr_t>(region.AllocationBase) != allocation_base ||
            reinterpret_cast<std::uintptr_t>(region.BaseAddress) != cursor ||
            !region.RegionSize || (region.State != MEM_RESERVE && region.State != MEM_COMMIT) ||
            region.Type != MEM_PRIVATE) return false;
        std::size_t next;
        if (!Add(cursor, region.RegionSize, next) || next > top ||
            !Add(stack_reserved, region.RegionSize, stack_reserved)) return false;
        if (region.State == MEM_COMMIT &&
            !Add(stack_committed, region.RegionSize, stack_committed)) return false;
        cursor = next;
    }
    return cursor == top && stack_reserved && stack_committed &&
           Add(reserved, stack_reserved, reserved) && Add(committed, stack_committed, committed);
}
}

bool MeasureBattlePoolStorage(const ntw_pool* pool, std::size_t& reserved,
                              std::size_t& committed) noexcept {
    if (!pool) {
        reserved = committed = 0;
        return true;
    }
    if ((reinterpret_cast<std::uintptr_t>(pool) & (NTW_POOL_ALIGN - 1)) ||
        pool->abi != NTW_POOL_ABI || pool->state != NTW_POOL_S_READY ||
        pool->workers > NTW_POOL_MAX_WORKERS || pool->outstanding) return false;
    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto query = ntdll ? reinterpret_cast<QueryThreadInformation>(
        GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (pool->workers && !query) return false;
    std::size_t measured_reserved = sizeof(*pool), measured_committed = sizeof(*pool);
    std::uintptr_t bases[NTW_POOL_MAX_WORKERS]{};
    for (ntw_u32 i = 0; i < pool->workers; ++i) {
        if (!pool->slots[i].thread || pool->slots[i].dead ||
            !MeasureStack(query, reinterpret_cast<HANDLE>(
                static_cast<std::uintptr_t>(pool->slots[i].thread)),
                measured_reserved, measured_committed, bases[i])) return false;
        for (ntw_u32 earlier = 0; earlier < i; ++earlier)
            if (bases[earlier] == bases[i]) return false;
    }
    reserved = measured_reserved;
    committed = measured_committed;
    return true;
}

bool BattleStorage::RequiredBytes(const BattleStoragePlan& plan, std::size_t& bytes) noexcept {
    ArenaLayout layout;
    if (!CalculateArenaLayout(plan, layout)) return false;
    bytes = layout.reserved_bytes;
    return true;
}

bool BattleStorage::Reserve(const BattleStoragePlan& plan) noexcept {
    if (reserved_ || active_ || epoch_ == (std::numeric_limits<std::uint64_t>::max)() ||
        plan.legacy_speculation_bytes || plan.external_committed_bytes > plan.external_reserved_bytes)
        return false;
    ArenaLayout layout;
    if (!CalculateArenaLayout(plan, layout)) return false;
    BattleStorageAccounting accounting{};
    accounting.payload_bytes=layout.payload;
    accounting.alignment_bytes=layout.reserved_bytes-layout.payload;
    accounting.arena_reserved_bytes=layout.reserved_bytes;
    accounting.external_reserved_bytes=plan.external_reserved_bytes;
    accounting.external_committed_bytes=plan.external_committed_bytes;
    if (!Add(layout.reserved_bytes,plan.external_reserved_bytes,accounting.total_reserved_bytes) ||
        !Add(layout.allocation_bytes,plan.external_committed_bytes,accounting.total_committed_bytes)) return false;
    const auto minimum=reinterpret_cast<std::uintptr_t>(layout.system.lpMinimumApplicationAddress);
    const auto maximum=reinterpret_cast<std::uintptr_t>(layout.system.lpMaximumApplicationAddress);
    if (maximum<minimum || accounting.total_reserved_bytes>maximum-minimum+1u) return false;
    MEMORYSTATUSEX memory{}; memory.dwLength=sizeof(memory);
    if (!GlobalMemoryStatusEx(&memory) || layout.reserved_bytes>memory.ullAvailVirtual) return false;
    void* allocation=nullptr;
    if (layout.reserved_bytes) {
        allocation=VirtualAlloc(nullptr,layout.reserved_bytes,MEM_RESERVE,PAGE_NOACCESS);
        if (!allocation) return false;
    }
    allocation_=allocation;
    reserved_=true;
    scratch_bytes_=plan.activation_scratch_bytes;
    accounting_=accounting;
    for(std::size_t i=0;i<kBattleStorageSlots;++i) alignments_[i]=plan.slots[i].alignment;
    // Publish each successful OS ownership step before a potentially refused
    // rollback. Candidate memory is real even though no State lease is visible.
    accounting_.total_committed_bytes=plan.external_committed_bytes;
    if (layout.reserved_bytes &&
        VirtualAlloc(allocation,layout.allocation_bytes,MEM_COMMIT,PAGE_READWRITE)!=allocation) {
        Release();
        return false;
    }
    accounting_.arena_committed_bytes=layout.allocation_bytes;
    accounting_.total_committed_bytes=accounting.total_committed_bytes;
    if (allocation) {
        std::size_t aligned_base;
        const auto address=reinterpret_cast<std::uintptr_t>(allocation);
        if (!Align(address,layout.maximum_alignment,aligned_base) ||
            aligned_base-address>layout.allocation_bytes ||
            layout.used>layout.allocation_bytes-(aligned_base-address)) {
            Release();
            return false;
        }
        for (std::size_t i=0;i<kBattleStorageSlots;++i)
            if (plan.slots[i].bytes)
                leases_[i]={reinterpret_cast<std::byte*>(aligned_base)+layout.offsets[i],plan.slots[i].bytes};
    }
    return true;
}

BattleStorageLease BattleStorage::Scratch() const noexcept {
    return reserved_ && !active_ ? BattleStorageLease{static_cast<std::byte*>(allocation_),scratch_bytes_} :
        BattleStorageLease{};
}

bool BattleStorage::Activate(const BattleStoragePlan& plan) noexcept {
    if (!reserved_ || active_ || epoch_==(std::numeric_limits<std::uint64_t>::max)() ||
        plan.legacy_speculation_bytes || plan.external_committed_bytes>plan.external_reserved_bytes ||
        plan.activation_scratch_bytes!=scratch_bytes_) return false;
    ArenaLayout layout;
    if (!CalculateArenaLayout(plan,layout) ||
        layout.reserved_bytes!=accounting_.arena_reserved_bytes ||
        layout.allocation_bytes!=accounting_.arena_committed_bytes ||
        layout.payload!=accounting_.payload_bytes) return false;
    std::size_t aligned_base=0;
    if (allocation_ && !Align(reinterpret_cast<std::uintptr_t>(allocation_),layout.maximum_alignment,aligned_base))
        return false;
    for (std::size_t i=0;i<kBattleStorageSlots;++i) {
        const auto* expected=plan.slots[i].bytes ?
            reinterpret_cast<std::byte*>(aligned_base)+layout.offsets[i] : nullptr;
        if (leases_[i].data!=expected || leases_[i].bytes!=plan.slots[i].bytes ||
            alignments_[i]!=plan.slots[i].alignment) return false;
    }
    auto accounting=accounting_;
    accounting.external_reserved_bytes=plan.external_reserved_bytes;
    accounting.external_committed_bytes=plan.external_committed_bytes;
    if (!Add(accounting.arena_reserved_bytes,plan.external_reserved_bytes,accounting.total_reserved_bytes) ||
        !Add(accounting.arena_committed_bytes,plan.external_committed_bytes,accounting.total_committed_bytes))
        return false;
    const auto minimum=reinterpret_cast<std::uintptr_t>(layout.system.lpMinimumApplicationAddress);
    const auto maximum=reinterpret_cast<std::uintptr_t>(layout.system.lpMaximumApplicationAddress);
    if (maximum<minimum || accounting.total_reserved_bytes>maximum-minimum+1u) return false;
    accounting_=accounting;
    ++epoch_;
    active_=true;
    return true;
}

bool BattleStorage::Release() noexcept {
    if (!reserved_) return true;
    if (allocation_ && !VirtualFree(allocation_,0,MEM_RELEASE)) return false;
    allocation_=nullptr;
    for (auto& lease:leases_) lease={};
    accounting_={};
    scratch_bytes_=0;
    reserved_=false;
    if (active_ && epoch_!=(std::numeric_limits<std::uint64_t>::max)()) ++epoch_;
    active_=false;
    return true;
}

BattleStorageLease BattleStorage::Lease(BattleStorageSlot slot) const noexcept {
    const auto index = static_cast<std::size_t>(slot);
    return active_ && index < kBattleStorageSlots ? leases_[index] : BattleStorageLease{};
}
} // namespace kntwr_battle
