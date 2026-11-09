// Legacy stock-IAT wait shim, retained independently of the native pool assistance.
// Installation alone does not prove this path is used: a ten-minute battle recorded
// calls_seen=0. Calls that do arrive consume the same event signal before native park.
#include "kntwr_tick_spin.h"
#include <intrin.h>
#include <emmintrin.h>

namespace kntwr_tick_spin {
namespace {
using WaitFunction = DWORD (WINAPI*)(HANDLE, DWORD);
using CounterFunction = BOOL (WINAPI*)(LARGE_INTEGER*);
using ProtectFunction = BOOL (WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
static_assert(sizeof(void*) == 4, "the stock IAT exchange is exactly four bytes");
volatile LONG g_words[kWords] = {};
volatile LONG g_tickActive = 0;
volatile LONG g_enabled = 0;
WaitFunction g_original = nullptr;
CounterFunction g_counter = &QueryPerformanceCounter;
uint64_t g_frequency = 0;
volatile LONG* g_slot = nullptr;
ProtectFunction g_protect = &VirtualProtect;
bool g_ownsSlot = false;
bool g_protectionDirty = false;
DWORD g_priorProtection = 0;

uint32_t Load(volatile LONG* value) {
    return static_cast<uint32_t>(_InterlockedCompareExchange(value, 0, 0));
}
void Store(Word word, uint32_t value) {
    _InterlockedExchange(&g_words[word], static_cast<LONG>(value));
}
void Count(Word word) { _InterlockedIncrement(&g_words[word]); }
void AddSpinTime(uint64_t ticks) {
    // Both the conversion and the concurrent sum saturate rather than wrapping.
    const uint64_t us = ticks > UINT64_MAX / 1000000u
        ? UINT64_MAX : ticks * 1000000u / g_frequency;
    const uint32_t add = us > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(us);
    uint32_t before = Load(&g_words[SpinUsTotal]);
    for (;;) {
        const uint32_t after = add > UINT32_MAX - before ? UINT32_MAX : before + add;
        const uint32_t found = static_cast<uint32_t>(_InterlockedCompareExchange(
            &g_words[SpinUsTotal], static_cast<LONG>(after), static_cast<LONG>(before)));
        if (found == before) return;
        before = found;
    }
}

DWORD WINAPI WaitShim(HANDLE handle, DWORD milliseconds) {
    Count(CallsSeen);
    if (milliseconds != INFINITE) {
        Count(FiniteTimeoutPassthrough);
        return g_original(handle, milliseconds);
    }
    if (!g_tickActive || !g_enabled) {
        Count(TickInactivePassthrough);
        return g_original(handle, milliseconds);
    }
    Count(SpinsEntered);
    LARGE_INTEGER start, now;
    g_counter(&start);
    for (;;) {
        const DWORD result = g_original(handle, 0);
        if (result != WAIT_TIMEOUT) {
            // QPC does not set last-error; neither atomics nor PAUSE touch it.
            // In particular WAIT_FAILED retains exactly the original wait's error.
            g_counter(&now);
            AddSpinTime(static_cast<uint64_t>(now.QuadPart - start.QuadPart));
            if (result == WAIT_OBJECT_0) Count(SpinHits);
            return result;
        }
        for (unsigned i = 0; i < 64; ++i) _mm_pause();
        g_counter(&now);
        const uint64_t elapsed = static_cast<uint64_t>(now.QuadPart - start.QuadPart);
        // Compare QPC ticks, not truncated microseconds: strictly greater than 40 us.
        if (elapsed > g_frequency * kSpinBudgetUs / 1000000u) {
            AddSpinTime(elapsed);
            Count(SpinFallbacks);
            return g_original(handle, INFINITE);
        }
    }
}

DWORD WritableProtection(DWORD protection) {
    const DWORD base = protection & 0xffu;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY
        ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
}
bool RestoreProtection() {
    if (!g_protectionDirty) return true;
    DWORD ignored = 0;
    if (!g_protect(const_cast<LONG*>(g_slot), 4, g_priorProtection, &ignored)) {
        Store(LastError, GetLastError());
        return false;
    }
    g_protectionDirty = false;
    return true;
}
// Compare/exchange both directions: never overwrite a hook installed by somebody else.
bool Swap(LONG expected, LONG replacement, bool installing, bool& exchanged) {
    exchanged = false;
    MEMORY_BASIC_INFORMATION page = {};
    if (!VirtualQuery(const_cast<LONG*>(g_slot), &page, sizeof(page))) {
        Store(LastError, GetLastError()); return false;
    }
    DWORD prior = 0;
    if (!g_protect(const_cast<LONG*>(g_slot), 4, WritableProtection(page.Protect), &prior)) {
        Store(LastError, GetLastError()); return false;
    }
    if (!g_protectionDirty) g_priorProtection = prior;
    g_protectionDirty = true;
    exchanged = _InterlockedCompareExchange(g_slot, replacement, expected) == expected;
    const DWORD exchangeError = exchanged ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    if (!RestoreProtection()) {
        const DWORD protectError = Load(&g_words[LastError]);
        // The page is still writable. Undo only our own exchange, never a newer owner.
        if (exchanged && installing) {
            _InterlockedCompareExchange(g_slot, expected, replacement);
            exchanged = Load(g_slot) == static_cast<uint32_t>(replacement);
        }
        // Retain the original protection/address independently of pointer ownership.
        // If this retry fails too, Remove must still retry a protection-only restore.
        (void)RestoreProtection();
        Store(LastError, protectError);
        return false;
    }
    if (!exchanged) Store(LastError, exchangeError);
    return exchanged;
}
bool InstallPreparedSlot(WaitFunction original) {
    const LONG stock = reinterpret_cast<LONG>(original);
    if (static_cast<uint32_t>(*g_slot) != static_cast<uint32_t>(stock)) {
        g_slot = nullptr;
        Store(InstallState, InstallRefused); Store(LastError, ERROR_INVALID_DATA); return false;
    }
    // Publish all shim inputs before the atomic IAT exchange admits any caller.
    g_original = original;
    _InterlockedExchange(&g_enabled, 1);
    bool exchanged = false;
    const bool ok = Swap(stock, reinterpret_cast<LONG>(&WaitShim), true, exchanged);
    g_ownsSlot = exchanged;
    if (!ok) {
        _InterlockedExchange(&g_enabled, 0);
        if (!g_ownsSlot && !g_protectionDirty) g_slot = nullptr;
        Store(InstallState, InstallRefused);
        return false;
    }
    Store(InstallState, Installed);
    return true;
}
} // namespace

void ResetRow() {
    for (uint32_t i = 0; i < kWords; ++i) _InterlockedExchange(&g_words[i], 0);
}

bool Install(uint32_t imageBase) {
    Store(Version, 1);
    Store(BudgetUs, kSpinBudgetUs);
    if (g_slot) { Store(InstallState, InstallRefused); Store(LastError, ERROR_ALREADY_EXISTS); return false; }
    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0 ||
        static_cast<uint64_t>(frequency.QuadPart) > UINT64_MAX / kSpinBudgetUs) {
        Store(InstallState, InstallRefused); Store(LastError, ERROR_NOT_SUPPORTED); return false;
    }
    g_frequency = static_cast<uint64_t>(frequency.QuadPart);
    g_counter = &QueryPerformanceCounter;
    g_protect = &VirtualProtect;
    const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    const auto original = kernel ? reinterpret_cast<WaitFunction>(GetProcAddress(kernel, "WaitForSingleObject")) : nullptr;
    if (!original) {
        Store(InstallState, InstallRefused); Store(LastError, ERROR_PROC_NOT_FOUND); return false;
    }
    g_slot = reinterpret_cast<volatile LONG*>(imageBase + kWaitIatVa - 0x400000u);
    return InstallPreparedSlot(original);
}

bool Remove() {
    _InterlockedExchange(&g_enabled, 0); // in-flight shims fall through to the native wait
    if (!g_slot) return true;
    bool ok;
    if (g_ownsSlot) {
        bool exchanged = false;
        ok = Swap(reinterpret_cast<LONG>(&WaitShim), reinterpret_cast<LONG>(g_original), false, exchanged);
        if (exchanged) g_ownsSlot = false; // never re-hook after a successful pointer restore
    } else {
        ok = RestoreProtection(); // install rollback/removal may already have restored the pointer
    }
    if (!g_ownsSlot && !g_protectionDirty) g_slot = nullptr;
    Store(InstallState, ok ? Removed : RemoveFailed);
    // g_original and code remain valid: runtime is process-lifetime pinned for this option.
    // A parked native wait can retain a shim return address even after successful removal.
    return ok;
}

void TickBegin() { if (g_enabled) g_tickActive = 1; }
void TickEnd() { g_tickActive = 0; }
void CopyWords(uint32_t* words) {
    for (uint32_t i = 0; i < kWords; ++i) words[i] = Load(&g_words[i]);
    words[TickActive] = static_cast<uint32_t>(g_tickActive);
}

#if defined(KNTWR_TICK_SPIN_TESTING)
namespace testing {
void Reset(WaitFunction original, CounterFunction counter, int64_t frequency) {
    ResetRow();
    g_original = original;
    g_counter = counter;
    g_frequency = static_cast<uint64_t>(frequency);
    g_tickActive = 0;
    _InterlockedExchange(&g_enabled, 1);
    Store(InstallState, Installed);
    Store(BudgetUs, kSpinBudgetUs);
    Store(Version, 1);
}
DWORD WINAPI Wait(HANDLE handle, DWORD milliseconds) { return WaitShim(handle, milliseconds); }
bool InstallSlot(volatile LONG* slot, WaitFunction original, ProtectFunction protect) {
    if (g_slot) return false;
    g_slot = slot;
    g_protect = protect;
    return InstallPreparedSlot(original);
}
} // namespace testing
#endif
} // namespace kntwr_tick_spin
