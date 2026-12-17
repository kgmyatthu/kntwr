#pragma once
#include <cstdint>
struct kntwr_clone_set;

namespace kntwr_ai_ctrl_phases {
// Only Build can publish a diagnostic copy; the ordinary resident clones are never modified.
void Build(const kntwr_clone_set& clones, uint32_t delta);
void Reset();
void Tick();
uint32_t Rebuild(uint32_t original);
uint32_t Scorer(uint32_t original);
void Snapshot(volatile uint32_t* row);
}
