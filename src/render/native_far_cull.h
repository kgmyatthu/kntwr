#pragma once
#include <stdint.h>

namespace kntwr_far_cull {
using U = uint32_t;
enum Word : U {
    Version, Installed, ChecksLo, ChecksHi, CulledLo, CulledHi, Restored,
    StockHidden, StateResets, Refusals, Failures, LastRefusal, Words
};
// Counts are cumulative submission evaluations, not counts of unique actors.
U Install(U imageBase, U imageSize, U clonedVisibleManEntry);
U Remove();
void Snapshot(volatile U* words);
} // namespace kntwr_far_cull
