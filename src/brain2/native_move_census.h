#pragma once
#include <cstdint>

namespace kntwr_move_census {
using U = uint32_t;
constexpr U ObservedRoute = 24;
struct Hooks {
    bool (*owner)();
    bool (*identify)(U manager, U generation, U& model, U& tick);
    void (*route)(U route);
};
// Owner-only while active. Snapshot can run concurrently on the monitor.
void Reset();
void Activate(U imageDelta, U generation, Hooks hooks);
U Entry(); // ECX = manager, plain RET
void EndTick(); // abandon an unfinished sweep after native unwinding
void Snapshot(volatile U* words);
} // namespace kntwr_move_census
