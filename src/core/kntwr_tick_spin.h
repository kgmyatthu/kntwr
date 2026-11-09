#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <stdint.h>

namespace kntwr_tick_spin {
constexpr uint32_t kWords = 16;
constexpr uint32_t kWaitIatVa = 0x1307140u;
// Legacy IAT shim budget only; pool spins use bounded iteration counts below.
constexpr uint32_t kSpinBudgetUs = 40;
constexpr uint32_t kPoolBarrierSpins = 20000;
constexpr uint32_t kPoolWorkerPolls = 96;

enum Word : uint32_t {
    CallsSeen, SpinsEntered, SpinHits, SpinFallbacks, SpinUsTotal,
    TickInactivePassthrough, FiniteTimeoutPassthrough, InstallState,
    LastError, TickActive, BudgetUs, Version,
    PoolBarrierSpins, PoolBarrierHits, PoolWorkerPollHits, PoolWorkerPollFallbacks
};
enum State : uint32_t { Off, Installed, Removed, InstallRefused, RemoveFailed };

void ResetRow(); // monitor start, with the tick route closed
bool Install(uint32_t imageBase);
bool Remove(); // one restore attempt; never waits for a worker
void TickBegin(); // only the tick executor writes the active flag
void TickEnd();
void CopyWords(uint32_t* words);

#if defined(KNTWR_TICK_SPIN_TESTING)
namespace testing {
using WaitFunction = DWORD (WINAPI*)(HANDLE, DWORD);
using CounterFunction = BOOL (WINAPI*)(LARGE_INTEGER*);
using ProtectFunction = BOOL (WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
void Reset(WaitFunction original, CounterFunction counter, int64_t frequency);
DWORD WINAPI Wait(HANDLE handle, DWORD milliseconds);
bool InstallSlot(volatile LONG* slot, WaitFunction original, ProtectFunction protect);
}
#endif
} // namespace kntwr_tick_spin
