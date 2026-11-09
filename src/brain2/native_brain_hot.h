#pragma once
#include <stdint.h>

// Process-lifetime control for the six independent native brain entry candidates.
// Bind/Install/Remove run on the runtime monitor thread only; replacement entries have no wrapper or counters.
namespace kntwr_brain_hot {
using U = uint32_t;
enum Word : U {
    Version, Requested, Installed, Bound,
    BindFailMask, BindFailVa,
    InstallFailMask, InstallFailVa,
    RollbackRestoredMask, RollbackFailedMask,
    RestoreOkMask, RestoreFailMask, RestoreFailVa,
    InstallAttempts, RestoreAttempts, BoundImage,
    WordCount
};
constexpr U kVersion = 1;

// Binds each requested body at most once for the process. A different image after the first bind is refused.
bool Bind(U imageBase, U requested);
// Verifies every requested stock span and native entry before the first write. Any failed Swap8 rolls back in reverse order.
// Returns zero on success, otherwise the refusing site VA (UINT32_MAX for an invalid request/lifecycle state).
U Install(U requested);
// Restores every live patch in reverse priority order. Foreign bytes are left untouched and reported.
U Remove();
U InstalledMask();
U BoundMask();
void Snapshot(volatile U* words);
} // namespace kntwr_brain_hot
