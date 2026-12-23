#pragma once
#include <stdint.h>

namespace kntwr_far_cull {
using U = uint32_t;
enum Word : U { Version, Installed, Failures, LastRefusal, Words };
U Install(U imageBase, U imageSize);
U Remove();
void Snapshot(volatile U* words);
} // namespace kntwr_far_cull
