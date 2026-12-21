#pragma once
#include <stdint.h>
namespace kntwr_alloc_census {

using U = uint32_t;

void Reset();
void Snapshot(volatile U* words);
void ReclaimTick(U model);
} // namespace kntwr_alloc_census
