#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include "native_army_regroup.h"
#include "clones/kntwr_clones.h"

namespace kntwr_army_regroup {
namespace {
using Native = void (__thiscall*)(void*);
U delta, cloneEntry;
bool (*ownerEpoch)();
Invocation* current;
Scratch scratch;
std::atomic<U> storage, sequence, counters[kWords];
static_assert(std::atomic<U>::is_always_lock_free);

// Single writer: the simulation owner (or quiescent Reset). Publish only after
// the invocation, including any native remainder, has left the clone.
void Publish(const Invocation* call) {
    const U start = sequence.load(std::memory_order_relaxed);
    sequence.store(start + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    if (!call) {
        for (auto& value : counters) value.store(0, std::memory_order_relaxed);
    } else {
        const U increments[] = {1, call->completed, call->refused};
        for (U i = 0; i < 3; ++i) {
            const U old = counters[i].load(std::memory_order_relaxed);
            const bool overflow = increments[i] > UINT32_MAX - old;
            counters[i].store(overflow ? UINT32_MAX : old + increments[i], std::memory_order_relaxed);
            if (overflow) counters[3].store(1, std::memory_order_relaxed);
        }
    }
    sequence.store(start + 2, std::memory_order_release);
}

bool Grow(U width) {
    if (!width || width > kMaxWidth) return false;
    if (width <= scratch.capacity) return true;
    U capacity = 64;
    while (capacity < width) capacity *= 2;
    if (capacity > kMaxWidth) capacity = kMaxWidth;
    static_assert(kMaxWidth <= UINT32_MAX / sizeof(Slot));
    const U bytes = capacity * sizeof(Slot);
    const DWORD error = GetLastError();
    auto* slots = static_cast<Slot*>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (slots) {
        if (scratch.slots) VirtualFree(scratch.slots, 0, MEM_RELEASE);
        scratch = {slots, capacity};
        storage.store(bytes, std::memory_order_relaxed);
    }
    SetLastError(error);
    return slots != nullptr;
}

// FF7F20/FF7EF0 use the original serialized process heap. The ordinary
// successful path has no game callbacks. Exceptional extension/OOM remains
// native: in particular an append can never be followed by a retry.
bool HeapReady(const Invocation& call) {
    const auto word = [&](U va) { return call.Global<volatile U>(va); };
    if (call.Global<volatile B>(0x1763C58) != 1 || word(0x1462D2C) != 4 || word(0x1462CE8) ||
        word(0x1462CFC) != delta + 0x1763A1C || word(0x1763A1C) != delta + 0x13EDE38 ||
        word(0x1763A20) != 3 || word(0x1763A24) != reinterpret_cast<U>(GetProcessHeap()) ||
        word(0x1763B00) != word(0x1763A24) || word(0x13EDE38) != delta + 0xFF7D30 ||
        word(0x13EDE3C) != delta + 0xFF8350 || word(0x13EDE40) != delta + 0xFF7FB0 ||
        word(0x13071A4) != reinterpret_cast<U>(&HeapAlloc) || word(0x13071A8) != reinterpret_cast<U>(&HeapFree) ||
        word(0x13071AC) != reinterpret_cast<U>(&GetProcessHeap)) return false;
    const auto epoch = static_cast<int32_t>(word(0x1763C54));
    const auto tls = reinterpret_cast<const U* const*>(__readfsdword(0x2c));
    const U index = word(0x1841BB8);
    return epoch < 0 && tls && index <= 0x10000 && tls[index] && static_cast<int32_t>(tls[index][2]) >= epoch;
}

struct Registers {
    Component* edi; Record* esi; U ebp, savedEsp; void* ebx; U edx, ecx, eax, flags, continuation;
};
static_assert(sizeof(Registers) == 40);
void __fastcall Discover(Registers* r, const B* fp) {
    auto& call = *current;
    const auto* frame = reinterpret_cast<const U*>(r + 1);
    // The saved frame includes the return PC pushed in place of the seed NOP.
    if (call.enabled && (fp[0] & 63) == 63 && !fp[4] && (Invocation::Read<U>(fp, 24) & 0x1f80) == 0x1f80 &&
        (call.completed || Grow(frame[0x38 / 4])) && HeapReady(call) &&
        call.Try(r->edi, r->esi, r->edx, r->ebx, frame)) {
        r->continuation = cloneEntry + KNTWR_ARMY_REGROUP_SUCCESS_OFFSET;
    } else {
        call.enabled = false;
        ++call.refused;
    }
}
__declspec(naked) void DiscoveryGate() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        sub esp, 512
        and esp, -16
        fxsave [esp]
        mov ecx, ebp
        mov edx, esp
        call Discover
        fxrstor [esp]
        mov esp, ebp
        popad
        popfd
        ret
    }
}

void __fastcall Run(void* unit) {
    if (!ownerEpoch()) {
        reinterpret_cast<Native>(delta + 0x57B0E0)(unit);
        return;
    }
    auto* outer = current;
    if (outer) outer->enabled = false;
    Invocation call{scratch, delta, unit, false};
    current = &call;
    __try {
        // Refused and nested calls still execute the full native body. The
        // disabled seam only counts seeds; it cannot touch active scratch.
        call.enabled = !outer && HeapReady(call);
        reinterpret_cast<Native>(cloneEntry)(unit);
    } __finally {
        current = outer;
        Publish(&call);
    }
}
} // namespace

void Bind(U imageDelta, U* bindings, bool (*epoch)()) {
    delta = imageDelta;
    ownerEpoch = epoch;
    bindings[KNTWR_BIND_ARMY_REGROUP] = reinterpret_cast<U>(&Run);
    bindings[KNTWR_BIND_ARMY_REGROUP_DISCOVERY] = reinterpret_cast<U>(&DiscoveryGate);
}
void Configure(U clone) { cloneEntry = clone; }
void Reset() { Publish(nullptr); }
void Stop() {
    if (scratch.slots) VirtualFree(scratch.slots, 0, MEM_RELEASE);
    scratch = {};
    storage.store(0, std::memory_order_relaxed);
}
U StorageBytes() { return storage.load(std::memory_order_relaxed); }
void Snapshot(volatile U* words) {
    const U start = sequence.load(std::memory_order_acquire);
    if (start & 1) return;
    U row[kWords];
    for (U i = 0; i < kWords; ++i) row[i] = counters[i].load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (sequence.load(std::memory_order_relaxed) != start) return;
    for (U i = 0; i < kWords; ++i) words[i] = row[i];
}
} // namespace kntwr_army_regroup
