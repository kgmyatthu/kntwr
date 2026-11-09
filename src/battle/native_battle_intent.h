#pragma once

#include "native_battle_state.h"

namespace kntwr_battle {

// Shared owned atan2(x,z) polynomial; radians before caller-specific full-turn scaling.
// Caller owns canonical x87 0x027F / MXCSR 0x1F80; zero vector returns +0.0f.
float ComputeBattleAtanRadians(float x, float z) noexcept;

// Owner-thread seam around the complete site-6 brain dispatch, including parked and
// capability callbacks. Begin requires an active Brain phase. End releases the binding
// even when it reports a stale phase or an earlier rejected receiver. Joined worker
// frontiers may seal/reopen inputs within the bracket; none may overlap a native call.
bool BattleIntentBegin(BattleState& state) noexcept;
bool BattleIntentEnd(BattleState& state) noexcept;
bool BattleIntentActive() noexcept;

// Successful finalizer recordings in the latest begun seam, including the +18C==1 arm.
// Resets only at successful Begin and remains readable after End for the phase receipt.
std::uint64_t BattleIntentRecords() noexcept;

// RunOwner publishes only its admitted occurrence, then clears with receiver==0.
// While bound, State identity/phase cannot change; native serial reuse still refuses.
void BattleIntentBindOccurrence(std::uint32_t receiver, std::uint32_t serial,
    BattleIndex row) noexcept;

// Frozen Brain scaffold spare lanes (g_brain_mask_histogram[42].values[4/5]):
// token_misses counts full Resolve attempts; envelope_skips counts canonical-entry
// FP envelopes and verified null/rest posture envelopes avoided by the finalizer.
struct BattleIntentScaffoldCounts {
    std::uint64_t token_misses = 0, envelope_skips = 0;
};
BattleIntentScaffoldCounts BattleIntentScaffoldCounters() noexcept;
void BattleIntentEnvelopeSkipped() noexcept;

// Validate before the finalizer's first live store. Full serial is read at native +0x2C;
// the current row must also bind this exact receiver. Failure is sticky until End.
bool BattleIntentValidate(void* receiver) noexcept;

// Count validated finalizer occurrences, including +18C==1 returns and duplicates.
// Native displacement remains authoritative; Brain never writes Hot Motion columns.
bool BattleIntentRecord(void* receiver) noexcept;

} // namespace kntwr_battle
