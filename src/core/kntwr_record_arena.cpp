#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <string.h>
#include "core/kntwr_record_arena.h"

namespace kntwr_record_arena {
volatile uint32_t Armed;
uintptr_t Begin, End;
namespace {
Bump bump;
uint32_t shiftValue, loadThread;
volatile uint32_t systemKey;
uint32_t modeValue;
volatile LONG windowOpen;
volatile LONG words[kWordCount];
bool destroyed;
uint32_t livePlaced, liveFreed; // current reservation: placed objects and arena frees seen so far
SRWLOCK lifecycle = SRWLOCK_INIT;
struct LifecycleScope {
    LifecycleScope() { AcquireSRWLockExclusive(&lifecycle); }
    ~LifecycleScope() { ReleaseSRWLockExclusive(&lifecycle); }
};
uint32_t Leftover() { return livePlaced - liveFreed; }
// Same-sized non-agent classes can be placed during load. Teardown frees every
// soldier, so a mismatch means some other object outlives SYSTEM: keep the
// reservation (counted in the receipt mode word) rather than free live memory.
bool ReleaseStorage() {
    if (!Begin) return true;
    if (Leftover() || !VirtualFree(reinterpret_cast<void*>(Begin), 0, MEM_RELEASE)) return false;
    Begin = End = 0;
    bump = {};
    livePlaced = liveFreed = 0;
    return true;
}

bool Reserve() {
    if (Begin) return true;
    void* memory = VirtualAlloc(nullptr, kReserveBytes, MEM_RESERVE, PAGE_READWRITE);
    if (!memory) return false;
    Initialize(bump, kReserveBytes, shiftValue);
    Begin = reinterpret_cast<uintptr_t>(memory);
    End = Begin + kReserveBytes;
    words[Reserved] = kReserveBytes;
    return true;
}
}

bool Configure(bool armed, uint32_t shift) {
    LifecycleScope hold;
    if (systemKey || Begin || shift > kMaxShift) return false;
    modeValue = 0;
    memset(const_cast<LONG*>(words), 0, sizeof(words));
    shiftValue = shift;
    destroyed = false;
    windowOpen = 0;
    if (armed && !Reserve()) return false;
    Armed = armed ? 1u : 0u;
    return true;
}
void Installed() { modeValue = Armed ? (1u | (shiftValue << 16)) : 0u; }

void BeginLoad(uint32_t system) {
    LifecycleScope hold;
    if (!Armed || !system || systemKey) return;
    // kntwr_arena_release::ObserveEmpty observes SYSTEM's native constructor
    // zero-store at 0x593DBC, before any soldier construction. TickGateBody
    // closes this window at the first simulation tick, even before activation.
    // This conservative load-only ownership is independent of monitor timing.
    systemKey = system;
    loadThread = GetCurrentThreadId();
    destroyed = false;
    // Later battles reserve at this same construction edge after teardown.
    if (!Reserve()) _InterlockedIncrement(&words[Refused]);
    _InterlockedExchange(&windowOpen, 1);
}

void EndLoad() {
    if (Armed && windowOpen) _InterlockedExchange(&windowOpen, 0);
}

uintptr_t Allocate(uint32_t size) {
    if (!FamilySize(size)) return 0;
    if (!windowOpen || GetCurrentThreadId() != loadThread) {
        _InterlockedIncrement(&words[Refused]);
        // These are family-sized allocation candidates, not proven soldier
        // births: another class can share a size. No extra callsite scan.
        if (systemKey && !windowOpen) _InterlockedIncrement(&words[BirthsAfterLoad]);
        return 0;
    }
    // Other classes can share these sizes during load. Layout is unchanged,
    // and every free is range-checked, so placement needs no type classifier.
    Plan plan{};
    if (!Begin || !Prepare(bump, size, plan)) {
        _InterlockedIncrement(&words[Refused]);
        return 0;
    }
    if (plan.commit > bump.committed) {
        const uint32_t bytes = plan.commit - bump.committed;
        if (!VirtualAlloc(reinterpret_cast<void*>(Begin + bump.committed), bytes, MEM_COMMIT, PAGE_READWRITE)) {
            _InterlockedIncrement(&words[Refused]);
            return 0;
        }
        bump.committed = plan.commit;
        if (plan.commit > static_cast<uint32_t>(words[Committed])) words[Committed] = static_cast<LONG>(plan.commit);
    }
    bump.used = plan.end;
    words[Placed] = words[Placed] + 1; // one deterministic load owner; no allocation-path lock
    ++livePlaced;
    return Begin + plan.offset;
}

void ObserveOwnedFree() {
    // Foreign to HeapFree: these pointers must never reach the native heap.
    // One counted no-op, without headers, a hash probe, or a free-list write.
    _InterlockedIncrement(&words[ForeignFree]);
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&liveFreed));
}

void ReleaseDestroyed() {
    LifecycleScope hold;
    if (destroyed) ReleaseStorage();
    // Receipt high-water reservation/commit totals survive wholesale release.
}

void EndSystem(uint32_t system) {
    LifecycleScope hold;
    if (!Armed || !system || system != systemKey) return;
    EndLoad();
    destroyed = true;
    ReleaseStorage(); // includes an aborted load that never activated modules
    systemKey = 0;
    loadThread = 0;
}

bool HasLiveSystem() { return Armed && systemKey != 0; }

bool Shutdown() {
    LifecycleScope hold;
    if (HasLiveSystem()) return false; // provider hooks cannot detach under live records
    windowOpen = 0;
    if (!ReleaseStorage()) return false; // surviving objects keep the provider hooks and reservation
    Armed = 0;
    return true;
}

bool HasLiveObjects() { return Armed && Begin && Leftover() != 0; }

void Snapshot(volatile uint32_t* out, volatile uint32_t* mode) {
    if (out) for (uint32_t i = 0; i < kWordCount; ++i) out[i] = static_cast<uint32_t>(words[i]);
    // Published only after the constructor/provider hooks install successfully.
    if (mode) {
        const uint32_t leftover = Leftover();
        *mode = modeValue | ((leftover > 0x7FFFu ? 0x7FFFu : leftover) << 1);
    }
    // No existing capture remembers +0x30 across ticks, so deaths are not
    // observed: deliberately zero rather than a new per-agent scan or table.
}
}
