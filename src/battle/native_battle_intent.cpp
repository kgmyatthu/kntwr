#include "native_battle_intent.h"
#include "native_battle_identity.h"

#include <cstring>
#include <cstdlib>
#include <xmmintrin.h>

#pragma fenv_access(on)

namespace kntwr_battle {
namespace {
float Add(float a, float b) noexcept { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Sub(float a, float b) noexcept { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Mul(float a, float b) noexcept { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); }
float Div(float a, float b) noexcept { return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a), _mm_set_ss(b))); }

// Native site-6 dispatch and all of its capability interactions are owner-ordered.
// This holds only the active seam, not a second entity table or a receiver snapshot.
struct IntentContext {
    BattleState* state = nullptr;
    std::uint64_t lifetime_epoch = 0;
    std::uint64_t storage_epoch = 0;
    std::uint64_t native_model_tick = 0;
    bool failed = false;
    std::uint32_t receiver = 0, serial = 0;
    BattleIndex row = kNoBattleIndex;
};
IntentContext g_context;
std::uint64_t g_records = 0;
BattleIntentScaffoldCounts g_scaffold;

bool Current() noexcept {
    const BattleState* state = g_context.state;
    return state && state->PhaseActive() && state->Phase() == BattlePhase::Brain &&
           state->LifetimeEpoch() == g_context.lifetime_epoch &&
           state->StorageEpoch() == g_context.storage_epoch &&
           state->NativeModelTick() == g_context.native_model_tick;
}

BattleIndex Resolve(void* receiver) noexcept {
    if (!g_context.failed && receiver &&
        reinterpret_cast<std::uintptr_t>(receiver) == g_context.receiver) {
        std::uint32_t serial;
        std::memcpy(&serial, static_cast<const std::byte*>(receiver) + 0x2C, sizeof(serial));
        if (serial == g_context.serial) {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
            const BattleState& state = *g_context.state;
            if (!Current() || !state.CanCapture(kBattleFieldMotion) ||
                BattleIdentityFindCurrent(state, serial) != g_context.row ||
                g_context.row >= state.TableCounts().entities ||
                state.Bindings()[g_context.row].record != receiver) std::abort();
#endif
            return g_context.row;
        }
    }
    ++g_scaffold.token_misses;
    if (g_context.failed || !Current() || !receiver ||
        !g_context.state->CanCapture(kBattleFieldMotion)) {
        g_context.failed = true;
        return kNoBattleIndex;
    }
    std::uint32_t full_serial;
    std::memcpy(&full_serial, static_cast<const std::byte*>(receiver) + 0x2C,
                sizeof(full_serial));
    BattleState& state = *g_context.state;
    const BattleIndex row = BattleIdentityFindCurrent(state, full_serial);
    if (row == kNoBattleIndex || row >= state.TableCounts().entities ||
        state.Bindings()[row].record != receiver) {
        g_context.failed = true;
        return kNoBattleIndex;
    }
    return row;
}

} // namespace

// Owned atan2(x,z). Each arithmetic node rounds through one scalar SSE2 instruction;
// no CRT dispatch, x87 transcendental, reciprocal estimate or FMA is involved.
float ComputeBattleAtanRadians(float x, float z) noexcept {
    const float ax = x < 0.0f ? -x : x;
    const float az = z < 0.0f ? -z : z;
    if (ax == 0.0f && az == 0.0f) return 0.0f;
    const bool swapped = ax > az;
    const float t = swapped ? Div(az, ax) : Div(ax, az);
    const float t2 = Mul(t, t);
    float polynomial = Sub(Mul(0.0208351f, t2), 0.0851330f);
    polynomial = Add(Mul(polynomial, t2), 0.1801410f);
    polynomial = Sub(Mul(polynomial, t2), 0.3302995f);
    polynomial = Add(Mul(polynomial, t2), 0.9998660f);
    float angle = Mul(polynomial, t);
    if (swapped) angle = Sub(1.5707963267948966f, angle);
    if (z < 0.0f) angle = Sub(3.1415926535897932f, angle);
    if (x < 0.0f) angle = -angle;
    return angle;
}

bool BattleIntentBegin(BattleState& state) noexcept {
    if (g_context.state) {
        g_context.failed = true;
        return false;
    }
    if (!state.PhaseActive() || state.Phase() != BattlePhase::Brain ||
        !state.CanCapture(kBattleFieldMotion)) return false;
    g_context = IntentContext{&state, state.LifetimeEpoch(), state.StorageEpoch(),
                              state.NativeModelTick(), false};
    g_records = 0;
    g_scaffold = {};
    return true;
}

bool BattleIntentEnd(BattleState& state) noexcept {
    const bool valid = g_context.state == &state && !g_context.failed && Current();
    g_context = IntentContext{};
    return valid;
}

bool BattleIntentActive() noexcept { return g_context.state != nullptr; }
std::uint64_t BattleIntentRecords() noexcept { return g_records; }

void BattleIntentBindOccurrence(std::uint32_t receiver, std::uint32_t serial,
                               BattleIndex row) noexcept {
    if (!g_context.state) return;
    g_context.receiver = receiver;
    g_context.serial = serial;
    g_context.row = row;
}
BattleIntentScaffoldCounts BattleIntentScaffoldCounters() noexcept { return g_scaffold; }
void BattleIntentEnvelopeSkipped() noexcept {
    if (g_context.state) ++g_scaffold.envelope_skips;
}

bool BattleIntentValidate(void* receiver) noexcept {
    return Resolve(receiver) != kNoBattleIndex;
}

bool BattleIntentRecord(void* receiver) noexcept {
    if (Resolve(receiver) == kNoBattleIndex) return false;
    ++g_records;
    return true;
}

} // namespace kntwr_battle
