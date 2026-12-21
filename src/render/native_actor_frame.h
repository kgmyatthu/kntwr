#pragma once
#include <stdint.h>

namespace kntwr_actor_frame {
using U = uint32_t;
enum Word : U {
    Version, Installed, PublicationUses, PublicationFallbacks, RopeUses, RopeFallbacks,
    Failures, LastRefusal, Words
};
// Installed bit 0: stock task CALL; bit 1: both rope slots. Version 2 counts
// completed fused corrections in RopeUses, not childless early returns.
// Publication and native fallback counts are dispatches. All are image-lifetime.
U Install(U base, U size, U mainTid);
U Remove();
void Snapshot(volatile U* out);
} // namespace kntwr_actor_frame
