#include "native_unit_neighbors.h"
#include "../core/kntwr_capacity_probe.h"
#include "clones/kntwr_clones.h"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <string.h>

namespace kntwr_unit_neighbors {
namespace {
using U = uint32_t;
constexpr U kCapacity = KNTWR_NEIGHBOR_CAPACITY;
constexpr U kInline = 100, kListOffset = 0xB8;
static_assert(kListOffset + kInline * sizeof(U) == 0x248);

// One reservation, zero-initialized by VirtualAlloc. One-based links leave
// zero as the end of both bucket chains and the recycled slot list.
struct Slot { U owner, next; };
struct Arena {
    U heads[kCapacity], used, recycled;
    Slot slots[kCapacity];
    U lists[kCapacity][kCapacity + 1];
};
Arena* arena;
SRWLOCK lock = SRWLOCK_INIT;
volatile LONG owners;
U resetResult;
U liveEntries;

void ObserveList(U before, U after) {
    liveEntries = liveEntries - before + after;
    const U issued = arena ? arena->used : 0;
    kntwr_capacity::Record(kntwr_capacity::Neighbors, arena, arena ? ReservationBytes() : 0,
        arena ? sizeof(Arena) : 0, kCapacity, sizeof(arena->lists[0]), issued, owners, liveEntries,
        after, (liveEntries + static_cast<U>(owners)) * sizeof(U), issued * sizeof(arena->lists[0]));
}

U* Update(U owner, U* source, U operation) {
    U* link = &arena->heads[(owner >> 4) % kCapacity];
    while (*link && arena->slots[*link - 1].owner != owner)
        link = &arena->slots[*link - 1].next;
    U index = *link;
    if (operation == 2) {
        // The constructor may be reusing an address with uninitialized bytes.
        if (index) {
            Slot& slot = arena->slots[index - 1];
            *link = slot.next;
            slot.next = arena->recycled;
            arena->recycled = index;
            _InterlockedDecrement(&owners);
            if (kntwr_capacity::active) ObserveList(arena->lists[index - 1][kCapacity], 0);
        }
        return &resetResult;
    }
    if (index && !operation) return arena->lists[index - 1];

    U* const native = reinterpret_cast<U*>(owner + kListOffset);
    const U inlineCount = index ? 0 : native[kInline];
    const U count = operation ? source[kCapacity] : inlineCount;
    if (inlineCount > kInline || count > kCapacity) return nullptr;
    if (!index) {
        if (arena->recycled) {
            index = arena->recycled;
            arena->recycled = arena->slots[index - 1].next;
        } else {
            if (arena->used == kCapacity) return nullptr;
            index = ++arena->used;
        }
    }
    U* const list = arena->lists[index - 1];
    // No callback under this lock. A nested replacement must update the same
    // address an outer native iterator already holds, including its live count.
    const U before = kntwr_capacity::active && *link ? list[kCapacity] : 0;
    if (count) memmove(list, operation ? source : native, count * sizeof(U));
    list[kCapacity] = count;
    if (!*link) {
        native[kInline] = 0;
        arena->slots[index - 1] = {owner, 0};
        *link = index;
        _InterlockedIncrement(&owners);
    }
    if (kntwr_capacity::active) ObserveList(before, count);
    return list;
}
}

uint32_t ReservationBytes() { return (sizeof(Arena) + 4095u) & ~4095u; }
uint32_t StorageBytes() { return arena ? ReservationBytes() : 0; }
bool Start() {
    if (arena) return false;
    arena = static_cast<Arena*>(VirtualAlloc(nullptr, ReservationBytes(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!arena) return false;
    liveEntries = 0;
    if (kntwr_capacity::active) ObserveList(0, 0);
    return true;
}
bool HasOwners() { return _InterlockedCompareExchange(&owners, 0, 0) != 0; }
bool Stop() {
    if (!arena) return true;
    if (HasOwners() || !VirtualFree(arena, 0, MEM_RELEASE)) return false;
    arena = nullptr;
    if (kntwr_capacity::active) ObserveList(0, 0);
    return true;
}
uint32_t* __cdecl Retain(uint32_t owner, uint32_t* source, uint32_t operation) {
    if (!arena || !owner || owner > UINT32_MAX - 0x24B || operation > 2 || (operation == 1 && !source))
        return nullptr;
    U* list = nullptr;
    AcquireSRWLockExclusive(&lock);
    __try { list = Update(owner, source, operation); }
    __finally { ReleaseSRWLockExclusive(&lock); }
    return list;
}
}
