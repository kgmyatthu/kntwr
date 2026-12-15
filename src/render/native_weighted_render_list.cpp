#include "native_weighted_render_list.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stddef.h>
#include <string.h>
#include <new>

namespace kntwr_weighted_render_list {
namespace {
static_assert(sizeof(void*) == 4, "native x86 render lists");
constexpr U kBase = 0x400000;
constexpr U kFailureDetail = 0xCA160009u;
constexpr U kPageSize = 128;
constexpr U kMaxItems = 256; // Native dispatch granularity, not a list capacity.

using Allocate = void* (__cdecl*)(U);
using Release = void (__cdecl*)(void*, U);
using Append = U (__thiscall*)(void*, void*);
struct Vtable;
struct Bindings {
    U base;
    Allocate allocate;
    Release release;
    Append append;
    const Vtable* baseTable;
    Failure failure;
};
Bindings native{};
SRWLOCK bindLock = SRWLOCK_INIT;
volatile LONG owners = 0;

[[noreturn]] void Exhausted() {
    if (native.failure) native.failure(kFailureDetail);
    EXCEPTION_RECORD record{};
    record.ExceptionCode = 0xE0421200u;
    record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    record.NumberParameters = 1;
    record.ExceptionInformation[0] = kFailureDetail;
    RaiseFailFastException(&record, nullptr, 0);
    __assume(0);
}

void* Storage(U bytes) {
    void* storage = native.allocate(bytes);
    if (!storage) Exhausted();
    return storage;
}

struct Buffer {
    Buffer* next;
    U capacity;
    U* Data() { return reinterpret_cast<U*>(this + 1); }
    static U Bytes(U capacity) { return sizeof(Buffer) + sizeof(U) * capacity; }
    void Free() { native.release(this, Bytes(capacity)); }
};

struct Group {
    U packet, mask;
    uint16_t count;
    bool exposed;
    Buffer* buffer;
    U local[2];
    U* Items() { return buffer ? buffer->Data() : local; }
};

// Pages never move: even the inline range of a singleton survives later adds.
struct Page {
    Page* next;
    Group groups[kPageSize];
};

// Within one mask boundary a newer group for P exists only when every older
// P is full. The latest group is therefore the only possible reverse-scan hit.
struct Slot {
    U epoch;
    Group* group;
};

struct PacketIndex {
    Group* delimiter; // Latest group for the delimiter's packet; no table for singleton runs.
    Slot* slots;
    U capacity, used, epoch;

    void Start(Group* first) {
        delimiter = first;
        used = 0;
        if (!++epoch) {
            if (slots) memset(slots, 0, capacity * sizeof(Slot));
            epoch = 1;
        }
    }

    Slot* Find(U packet) const {
        U hash = (packet ^ (packet >> 16)) * 0x7FEB352Du;
        hash = (hash ^ (hash >> 15)) * 0x846CA68Bu;
        U i = (hash ^ (hash >> 16)) & (capacity - 1);
        while (slots[i].epoch == epoch && slots[i].group->packet != packet)
            i = (i + 1) & (capacity - 1);
        return slots + i;
    }

    void Grow() {
        if (capacity > UINT32_MAX / sizeof(Slot) / 2) Exhausted();
        const U larger = capacity ? capacity * 2 : 16;
        Slot* old = slots;
        const U oldCapacity = capacity;
        slots = new (Storage(larger * sizeof(Slot))) Slot[larger]{};
        capacity = larger;
        for (U i = 0; i < oldCapacity; ++i)
            if (old[i].epoch == epoch) *Find(old[i].group->packet) = old[i];
        if (old) native.release(old, oldCapacity * sizeof(Slot));
    }
};

struct List {
    const Vtable* table;
    uint8_t empty;
    Page* first;
    Page* last;
    Page* current;
    U count;
    U visited;
    Buffer* retired;
    PacketIndex index;

    Group& Current() { return current->groups[(visited - 1) % kPageSize]; }
};
static_assert(offsetof(List, empty) == 4, "0x114449E reads this byte before Add");

void __fastcall Reset(List* list, void*) {
    while (list->retired) {
        Buffer* old = list->retired;
        list->retired = old->next;
        old->Free();
    }
    // Retain pages and each group's high-water buffer. Add initializes all
    // visible fields before making the slot active again.
    list->empty = 1;
    list->count = list->visited = 0;
    list->last = list->current = nullptr;
}

List* __fastcall Destroy(List* list, void*, U flags) {
    Reset(list, nullptr);
    while (list->first) {
        Page* page = list->first;
        list->first = page->next;
        for (Group& group : page->groups) if (group.buffer) group.buffer->Free();
        native.release(page, sizeof(Page));
    }
    if (list->index.slots) native.release(list->index.slots, list->index.capacity * sizeof(Slot));
    list->table = native.baseTable;
    if (flags & 1) native.release(list, sizeof(List));
    InterlockedDecrement(&owners);
    return list;
}

void AppendItem(List* list, Group& group, U item) {
    Buffer* old = group.buffer;
    const U capacity = old ? old->capacity : 2;
    if (group.count == capacity) {
        // Only groups below kMaxItems reach here. Capacity doubles up to 256.
        const U larger = capacity * 2;
        auto* replacement = new (Storage(Buffer::Bytes(larger))) Buffer{nullptr, larger};
        U* data = new (replacement + 1) U[larger];
        memcpy(data, group.Items(), sizeof(U) * capacity);
        group.buffer = replacement;
        if (old) {
            if (group.exposed) {
                // A native consumer may still hold the prior begin/end pair.
                old->next = list->retired;
                list->retired = old;
            } else {
                old->Free();
            }
        }
    }
    group.Items()[group.count++] = item;
}

void __fastcall Add(List* list, void*, U packet, U item, U mask) {
    list->empty = 0; // Even an ignored zero-mask first submission registers the list.
    PacketIndex& index = list->index;
    Slot* entry = nullptr;
    if (!mask) {
        if (!list->count) return;
        Group* match = index.delimiter;
        if (match->packet != packet) {
            if (!index.capacity) index.Grow();
            entry = index.Find(packet);
            match = entry->epoch == index.epoch ? entry->group : nullptr;
            if (!match && index.used == index.capacity / 2) {
                index.Grow();
                entry = index.Find(packet);
            }
        }
        if (match && match->count < kMaxItems) {
            AppendItem(list, *match, item);
            return;
        }
    }

    if (list->count == UINT32_MAX) Exhausted();
    const U slot = list->count % kPageSize;
    if (!slot) {
        Page*& next = list->last ? list->last->next : list->first;
        if (!next) next = new (Storage(sizeof(Page))) Page{};
        list->last = next;
    }
    Group& group = list->last->groups[slot];
    group.packet = packet;
    group.mask = mask;
    group.count = 1;
    group.exposed = false;
    group.Items()[0] = item;
    if (mask) {
        index.Start(&group);
    } else if (entry) {
        if (entry->epoch != index.epoch) ++index.used;
        *entry = {index.epoch, &group};
    } else {
        index.delimiter = &group;
    }
    ++list->count;
}

bool __fastcall Next(List* list, void*) {
    if (list->visited == list->count) return false;
    if (list->visited % kPageSize == 0)
        list->current = list->current ? list->current->next : list->first;
    ++list->visited;
    list->Current().exposed = true;
    return true;
}

U __fastcall Packet(List* list, void*) { return list->Current().packet; }
U* __fastcall Begin(List* list, void*) { return list->Current().Items(); }
U* __fastcall End(List* list, void*) {
    Group& group = list->Current();
    return group.Items() + group.count;
}
U __fastcall Mask(List* list, void*) { return list->Current().mask; }

// 0x14175A8..0x14175C7: preceding word is the previous table's code
// pointer (0x461180), not a complete-object locator. ECX=this, EDX unused.
struct Vtable {
    decltype(&Destroy) destroy;
    decltype(&Reset) reset;
    decltype(&Add) add;
    decltype(&Next) next;
    decltype(&Packet) packet;
    decltype(&Begin) begin;
    decltype(&End) end;
    decltype(&Mask) mask;
};
static_assert(sizeof(Vtable) == 0x20);
constexpr Vtable table{Destroy, Reset, Add, Next, Packet, Begin, End, Mask};
} // namespace

bool Bind(U imageBase, Failure failure) noexcept {
    if (!imageBase || imageBase > UINT32_MAX - (0x1319964 - kBase)) return false;
    AcquireSRWLockExclusive(&bindLock);
    if (!native.base) {
        const U delta = imageBase - kBase;
        native = {imageBase, reinterpret_cast<Allocate>(delta + 0x10D3140),
                  reinterpret_cast<Release>(delta + 0x126E016), reinterpret_cast<Append>(delta + 0x448B90),
                  reinterpret_cast<const Vtable*>(delta + 0x1319964), failure};
    }
    const bool same = native.base == imageBase && native.failure == failure;
    ReleaseSRWLockExclusive(&bindLock);
    return same;
}

U __fastcall Factory(U scheduler, U, U slot) noexcept {
    InterlockedIncrement(&owners);
    __try {
        auto* flags = *reinterpret_cast<uint8_t**>(scheduler + 0x28);
        flags[slot] = 1;
        auto* list = new (Storage(sizeof(List))) List{};
        list->table = &table;
        list->empty = 1;
        InterlockedIncrement(&owners);
        auto* lists = *reinterpret_cast<List***>(scheduler + 0x58);
        lists[slot] = list;
        return native.append(reinterpret_cast<void*>(scheduler + 0x3C), &lists[slot]);
    } __finally {
        InterlockedDecrement(&owners);
    }
}

bool CanStop() noexcept { return InterlockedCompareExchange(&owners, 0, 0) == 0; }
} // namespace kntwr_weighted_render_list
