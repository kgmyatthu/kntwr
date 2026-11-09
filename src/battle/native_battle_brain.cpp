#include "native_battle_brain.h"
#include "native_battle_adapter.h"
#include "native_battle_intent.h"
#include "native_battle_identity.h"
#include "native_battle_schedule.h"
#include "../brain2/native_brain_hot_step.h"
#include <xmmintrin.h>

// Owner-only measurement hooks defined beside the ordered brain ports.
namespace kntwr_brain_hot_step {
void BeginCensus() noexcept;
void RecordCensusOccurrence(bool owned, bool commuting) noexcept;
void EndCensus(bool completed) noexcept;
}
#pragma fenv_access(on)

namespace kntwr_battle {
namespace {
using U = std::uint32_t;
struct BrainCensusInterval {
    bool completed = false;
    BrainCensusInterval() noexcept { kntwr_brain_hot_step::BeginCensus(); }
    ~BrainCensusInterval() { kntwr_brain_hot_step::EndCensus(completed); }
};
U Read(U address) noexcept { return *reinterpret_cast<const U*>(address); }
std::uint8_t Byte(U address) noexcept { return *reinterpret_cast<const std::uint8_t*>(address); }
float Add(float a, float b) noexcept { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Sub(float a, float b) noexcept { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Mul(float a, float b) noexcept { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Div(float a, float b) noexcept { return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a), _mm_set_ss(b))); }

struct OwnerSweep {
    BattleState& state;
    U manager;
};
U End(U manager) noexcept { return Read(manager + 0x264) + Read(manager + 0x260) * 4u; }
struct IntentOccurrence {
    IntentOccurrence(U receiver, U serial, BattleIndex row) noexcept {
        BattleIntentBindOccurrence(receiver, serial, row);
    }
    ~IntentOccurrence() { BattleIntentBindOccurrence(0, 0, kNoBattleIndex); }
};

// Owner completion, never lane work: native effects are immediate and ordered.
// The schedule supplies one full FP/SEH envelope, not one per numeric stage.
U __cdecl RunOwner(void* context, U) {
    const auto& sweep = *static_cast<const OwnerSweep*>(context);
    BattleState& state = sweep.state;
    // RunCompletion saves/restores the entire FP image (including on SEH).
    // The loop itself only reads/compares integer identity and cursor fields;
    // owned math and every native entry pay the shared pending reset on demand.
    kntwr_brain_hot_step::OrderedScope fp_scope;
    U cursor = Read(sweep.manager + 0x264);
    U end = End(sweep.manager);
    U actions = 0;
    while (cursor != end) {
        if (actions >= state.Capacity().current_occurrences) return 1;
        const U receiver = Read(cursor);
        const bool active = Byte(receiver + 0x30) == 1;
        const bool owned = active && kntwr_brain_hot_step::Owns(reinterpret_cast<void*>(receiver));
        // No read-ahead admission: the next receiver is read only after this
        // occurrence's final callback, including duplicate/rebound receivers.
        kntwr_brain_hot_step::RecordCensusOccurrence(owned, false);
        BattleIndex row;
        if (!BattleBrainAdmit(state, receiver, actions, &row)) return 1;
        const IntentOccurrence intent(receiver, Read(receiver + 0x2C), row);
        if (owned) {
            if (!kntwr_brain_hot_step::RunOrdered(reinterpret_cast<void*>(receiver), state, row)) return 1;
        } else if (active) {
            const U entry = Read(Read(receiver) + 0x0C);
            kntwr_brain_hot_step::PrepareForeignEntry();
            reinterpret_cast<void(__thiscall*)(U)>(entry)(receiver);
            kntwr_brain_hot_step::AfterForeignCall();
            const BattleIndex current = BattleIdentityFindCurrent(state, Read(receiver + 0x2C));
            if (current != row || current >= state.TableCounts().entities ||
                state.Bindings()[current].record != reinterpret_cast<void*>(receiver)) return 1;
        }
        ++actions;
        // 0x585D10 never rebases its original cursor after a callback repoints
        // manager data. Only an invoked callback reloads count/data for the end.
        if (active) end = End(sweep.manager);
        cursor += 4u;
    }
    return 0;
}

}

void ComputeBattleBrainMotion(const BattleBrainInput& input, BattleBrainOutput& output) noexcept {
    output.desired_x = input.x;
    output.desired_z = input.z;
    output.has_motion = 0;
    output.target_serial = 0x10000u;
    if (!input.has_motion) return;
    const float squared = Add(Mul(input.vector_x, input.vector_x), Mul(input.vector_z, input.vector_z));
    if (!(squared > input.length_epsilon)) return;
    const float length = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(squared)));
    const float inverse = Div(1.0f, length);
    float z = Mul(inverse, input.vector_z);
    float x = Mul(inverse, input.vector_x);
    z = Mul(z, input.speed);
    x = Mul(x, input.speed);
    z = Mul(z, input.step_scale);
    x = Mul(x, input.step_scale);
    output.desired_z = Add(z, input.z);
    output.desired_x = Add(x, input.x);
    output.has_motion = 1;
}

void ComputeBattleBrainHeading(const BattleBrainInput& input, BattleBrainOutput& output) noexcept {
    output.target_serial = 0x10000u;
    if (!input.has_target) return;
    const float dx = Sub(input.x, input.target_x);
    const float dz = Sub(input.z, input.target_z);
    const float angle = ComputeBattleAtanRadians(dx, dz);
    const float scaled = Mul(angle, input.angle_scale);
    const int heading = _mm_cvtss_si32(_mm_set_ss(scaled));
    const std::uint16_t difference = static_cast<std::uint16_t>(input.target_heading -
        static_cast<std::uint16_t>(heading) - input.angle_bias);
    const int signed_difference = static_cast<std::int16_t>(difference);
    const int magnitude = signed_difference < 0 ? -signed_difference : signed_difference;
    if (magnitude < input.angle_threshold) output.target_serial = input.target_serial;
}

bool RunBattleBrain(BattleState& state, U image_base, ntw_pool*, U partitions, U manager) noexcept {
    if (!image_base || !manager || state.Phase() != BattlePhase::Brain ||
        !state.CanCapture(kBattleFieldMotion) || !partitions ||
        partitions > kBattleScheduleMaxPartitions) return false;
    kntwr_brain_hot_step::Bind(image_base);
    BrainCensusInterval census;
    OwnerSweep sweep{state, manager};
    const BattleSchedulePhase phase{static_cast<U>(BattlePhase::Brain), 0, nullptr, 0, &RunOwner, &sweep};
    const BattleScheduleRequest request{nullptr, partitions, kBattleX87Control, 0, kBattleMxcsr, &phase, 1};
    const BattleScheduleResult result = ExecuteBattleSchedule(request);
    // No compact brain output exists to seal/publish. Movement owns its next
    // occurrence table; the registry table is deliberately left untouched here.
    census.completed = result.status == BattleScheduleStatus::Completed;
    return census.completed;
}
} // namespace kntwr_battle
