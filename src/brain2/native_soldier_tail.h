#pragma once
#include <cstdint>

namespace kntwr_soldier_tail {
// Optional tick-digest observer. UINT32_MAX denotes a phase-B invocation.
inline void (*observeIdle)(uint32_t actor, uint32_t refusal);
// Run on the tick owner. The live list and all borrowed inputs expire at return.
void Run(uint32_t manager, uint32_t imageDelta, uint32_t pool, bool probe);
void Reset();
void Snapshot(volatile uint32_t* words, volatile uint32_t* heavy, volatile uint32_t* watcher,
              volatile uint32_t* batch, volatile uint32_t* compact, volatile uint32_t* melee, volatile uint32_t* paths,
              volatile uint32_t* bursts, volatile uint32_t* windows, volatile uint32_t* ordered, volatile uint32_t* recovery,
              volatile uint32_t* gates, volatile uint32_t* detail, volatile uint32_t* rows, volatile uint32_t* links);
void BindNode(uint32_t delta, uint32_t body, uint32_t flags, uint32_t brainFlags, uint32_t search,
              const volatile uint32_t* candidates, volatile long* queryDepth, bool rosterWorkers, bool jitter = false);
void __fastcall CombatStep(uint32_t node);
uint32_t __fastcall NodeSearch(uint32_t list, uint32_t, uint32_t actor, uint32_t target);
void NodeSnapshot(volatile uint32_t* words);
} // namespace kntwr_soldier_tail
