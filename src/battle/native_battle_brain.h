#pragma once

#include "native_battle_state.h"
#include "../worker/native_worker_dispatch.h"

namespace kntwr_battle {
// Pure compact kernels. Each row is independent and uses fixed-order scalar SSE2;
// caller/scheduler owns the canonical x87 0x027F / MXCSR 0x1F80 environment.
void ComputeBattleBrainMotion(const BattleBrainInput&, BattleBrainOutput&) noexcept;
void ComputeBattleBrainHeading(const BattleBrainInput&, BattleBrainOutput&) noexcept;

// Leaves Brain capture unsealed: the fused pass publishes no compact state output.
// One owner sweep envelope executes native actions in native order; only Motion is
// retained into Hot. Fatigue keeps genuine per-action ordered capture (its own
// callbacks are mutating; see native_unit_fatigue.cpp:252-321) — no capture-speedup claim.
// manager is the actual +260/+264 native dispatch list authority.
bool RunBattleBrain(BattleState&, std::uint32_t image_base, ntw_pool*,
                    std::uint32_t partitions, std::uint32_t manager) noexcept;
} // namespace kntwr_battle
