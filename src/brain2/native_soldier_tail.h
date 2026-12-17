#pragma once
#include <cstdint>

namespace kntwr_soldier_tail {
// Run on the tick owner. The live list and all borrowed inputs expire at return.
void Run(uint32_t manager, uint32_t imageDelta, uint32_t pool, bool probe);
void Reset();
void Snapshot(volatile uint32_t* words, volatile uint32_t* heavy);
} // namespace kntwr_soldier_tail
