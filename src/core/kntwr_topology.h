// Pure decision rules for the tick CPU-class trace and the worker-pool clamp (kntwr_runtime.cpp CpuTopologyInit / StartImpl).
// Header-only and free of Win32 so tests/native_topology_oracle.cpp exercises the exact code the runtime runs.
#pragma once
#include <cstdint>

namespace kntwr_topology {

constexpr unsigned kCensusSlots = 64; // census table width: group-0 processor numbers 0..63
// Workers kept free for the tick and render threads.
constexpr unsigned kReservedLps = 2;

inline unsigned PopCount(uint32_t mask) {
    unsigned n = 0;
    for (; mask; mask &= mask - 1) ++n;
    return n;
}

// Pool/contact/class-wrapper worker count: min(configured, max(1, usableLps - kReservedLps)). Zero stays zero (no pool requested);
// usableLps == 0 (affinity unreadable) leaves the request unchanged.
inline uint32_t ClampWorkers(uint32_t configured, uint32_t usableLps) {
    if (!configured || !usableLps) return configured;
    const uint32_t cap = usableLps > kReservedLps + 1 ? usableLps - kReservedLps : 1u;
    return configured < cap ? configured : cap;
}

// The core-class census (cpuECore, indexed by GetCurrentProcessorNumber(), which is group-relative) is only meaningful when every
// entry belongs to group 0; any other group makes the current-processor number ambiguous, so the census stays off.
inline bool CensusUsable(bool sawGroup0, bool sawOtherGroup) { return sawGroup0 && !sawOtherGroup; }

} // namespace kntwr_topology
