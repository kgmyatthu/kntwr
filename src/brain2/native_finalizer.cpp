#include "native_finalizer.h"
#include "battle/native_battle_intent.h"
#include <string.h>
#include <windows.h>
#include <xmmintrin.h>

#pragma fenv_access(on)

static_assert(sizeof(void*) == 4, "0x819770 is the pinned Win32 x86 original");
namespace kntwr_finalizer {
namespace {
U g_delta;
bool g_bound, g_shadow, g_shadowSticky;
U g_words[WordCount];
// Owner-only shadow copy; 819770 reaches no gated service, so it never nests.
alignas(16) uint8_t g_copy[kReceiverBytes];
U g_shadowReceiver;
inline U V(U va) { return va + g_delta; }
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline uint8_t B(U p) { return *reinterpret_cast<const uint8_t*>(p); }
inline uint16_t W(U p) { return *reinterpret_cast<const uint16_t*>(p); }
inline void Mix(U& h, U value) {
    for (U i = 0; i < 4; ++i) { h ^= (value >> (8 * i)) & 0xFF; h *= 16777619u; }
}
inline U Detail(Refusal r) { return kDetailBase + r; }
} // namespace

namespace {
// The hot body has process-lifetime binding: the mapped image and its native helpers remain
// callable after shadow/reset transitions.  These addresses deliberately do not use g_delta.
U s_hotBase, s_hotDelta;
using PostureStep = void (__thiscall*)(U fsm);
using SurfaceProbe = void (__thiscall*)(U model, const float* position, U surface);
PostureStep s_postureStep;
SurfaceProbe s_surfaceProbe;
bool s_postureStock;

inline U H(U va) { return va + s_hotDelta; }
inline float F(U p) { return *reinterpret_cast<const float*>(p); }
inline float& FR(U p) { return *reinterpret_cast<float*>(p); }
inline U& DR(U p) { return *reinterpret_cast<U*>(p); }
inline uint8_t& BR(U p) { return *reinterpret_cast<uint8_t*>(p); }
inline void StoreW(U p, uint16_t value) { *reinterpret_cast<uint16_t*>(p) = value; }
inline float Sqrt(float value) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(value))); }
inline float Min(float a, float b) { return _mm_cvtss_f32(_mm_min_ss(_mm_set_ss(a), _mm_set_ss(b))); }
inline float Max(float a, float b) { return _mm_cvtss_f32(_mm_max_ss(_mm_set_ss(a), _mm_set_ss(b))); }

__declspec(noreturn) void FailOwnedReceiver() {
    // An activated owned phase cannot fall back to the original after a stale binding.
    RaiseFailFastException(nullptr, nullptr, 0);
    __assume(0);
}

// The selected battle path uses a fixed SSE2 numerical environment. Native interactions
// are still real owner-thread calls, but cannot leave a different environment behind.
struct OwnedFp {
    bool restore;
    unsigned saved_mxcsr;
    unsigned short saved_x87;
    explicit OwnedFp(bool active) : restore(false), saved_mxcsr(0), saved_x87(0) {
        if (!active) return;
        saved_mxcsr = _mm_getcsr();
        unsigned short control;
        __asm { fnstcw control }
        saved_x87 = control;
        restore = control != 0x027f || (saved_mxcsr & 0xFFC0u) != 0x1f80;
        if (restore) Canonical();
        else kntwr_battle::BattleIntentEnvelopeSkipped();
    }
    static void Canonical() {
        const unsigned short control = 0x027f;
        _mm_setcsr(0x1f80);
        __asm { fldcw control }
    }
    ~OwnedFp() {
        if (!restore) return;
        _mm_setcsr(saved_mxcsr);
        const unsigned short control = saved_x87;
        __asm { fldcw control }
    }
};

// Only the hot pose/motion travels through the numerical kernel. Posture, attachments,
// terrain and animation remain explicit ordered native interactions, never a receiver copy.
struct CompactMotion {
    U receiver;
    bool owned;
    float x, y, z, dx, dy, dz;
    uint16_t heading;
    explicit CompactMotion(U r) : receiver(r), owned(kntwr_battle::BattleIntentActive()) {
        if (owned && !kntwr_battle::BattleIntentValidate(reinterpret_cast<void*>(r)))
            FailOwnedReceiver();
        Capture();
    }
    void Capture() {
        x = F(receiver + 0x48); y = F(receiver + 0x4C); z = F(receiver + 0x50);
        dx = F(receiver + 0xD4); dy = F(receiver + 0xD8); dz = F(receiver + 0xDC);
        heading = W(receiver + 0x64);
    }
    void Publish() const {
        FR(receiver + 0xD4) = dx;
        FR(receiver + 0xD8) = dy;
        FR(receiver + 0xDC) = dz;
    }
    ~CompactMotion() {
        if (owned && !kntwr_battle::BattleIntentRecord(reinterpret_cast<void*>(receiver)))
            FailOwnedReceiver();
        Publish();
    }
};

struct NativeInteraction {
    CompactMotion& motion;
    explicit NativeInteraction(CompactMotion& value) : motion(value) { motion.Publish(); }
    ~NativeInteraction() {
        if (motion.owned) {
            OwnedFp::Canonical();
            if (!kntwr_battle::BattleIntentValidate(reinterpret_cast<void*>(motion.receiver)))
                FailOwnedReceiver();
        }
        motion.Capture();
    }
};

uint16_t OwnedAtanHeading(float x, float z) {
    const float angle = kntwr_battle::ComputeBattleAtanRadians(x, z);
    const __m128 scaled = _mm_mul_ss(_mm_set_ss(angle), _mm_set_ss(10430.378350470453f));
    return static_cast<uint16_t>(_mm_cvtss_si32(scaled));
}
uint16_t AtanHeading(float deltaX, float deltaZ) {
    float angle, scaled;
    int32_t raw;
    U xBits, zBits;
    memcpy(&xBits, &deltaX, sizeof(xBits));
    memcpy(&zBits, &deltaZ, sizeof(zBits));
    // Only atan2(+/-0, +0) is exactly deltaX. Keep the signed-zero x87
    // load/store and the common scale/FISTP tail before any native callback.
    // Negative-zero Z and every nonzero operand retain the original FPATAN.
    if ((xBits & 0x7fffffffu) == 0 && zBits == 0) {
        __asm {
            fld dword ptr [deltaX]
            fstp dword ptr [angle]
        }
    } else {
        __asm {
            fld dword ptr [deltaX]
            fld dword ptr [deltaZ]
            fpatan
            fstp dword ptr [angle]
        }
    }
    scaled = angle * F(H(0x1325DAC));
    __asm {
        fld dword ptr [scaled]
        fistp dword ptr [raw]
    }
    return static_cast<uint16_t>(raw);
}

int32_t HalfIndex(float scale, float coordinate, bool owned) {
    const float product = scale * coordinate;
    const float negativeHalf = -0.5f;
    if (owned) return _mm_cvtss_si32(_mm_set_ss(product * 2.0f - 0.5f)) >> 1;
    int32_t index;
    __asm {
        fld dword ptr [product]
        fadd st(0), st(0)
        fadd dword ptr [negativeHalf]
        fistp dword ptr [index]
    }
    return index >> 1;
}

float ProbeSurface(U model, const float* position, U surface) {
    // The original returns ST0 and the caller immediately rounds it to a float.  Keeping the
    // mapped helper also lets a terrain implementation interpose on its ordinary call site.
    s_surfaceProbe(model, position, surface);
    float sample;
    __asm { fstp dword ptr [sample] }
    return sample;
}

void Transform(const U r, float* out) {
    const U frame = D(r + 0x170);
    const float x = F(r + 0x160), y = F(r + 0x164), z = F(r + 0x168);
    if (!frame) {
        out[0] = x; out[1] = y; out[2] = z;
        return;
    }
    // Inline 7F4950, retaining its multiply/add grouping and its unused y result.
    float ox = F(frame + 0xA0) * y;
    ox = ox + F(frame + 0x9C) * x;
    ox = ox + F(frame + 0xA4) * z;
    out[0] = ox + F(frame + 0x80);
    float oz = F(frame + 0xAC) * y;
    oz = oz + F(frame + 0xA8) * x;
    oz = oz + F(frame + 0xB0) * z;
    out[1] = oz + F(frame + 0x84);
    float oy = F(frame + 0xB8) * y;
    oy = oy + F(frame + 0xB4) * x;
    oy = oy + F(frame + 0xBC) * z;
    out[2] = oy + F(frame + 0x88);
}

void Posture(const U r, CompactMotion& motion) {
    const U state = D(r + 0xF8);
    if (s_postureStock && !state) {
        if (motion.owned) kntwr_battle::BattleIntentEnvelopeSkipped();
        return;
    }
    const U table = D(r + 0xF4);
    if (s_postureStock && state == H(0x1454198) && D(state) == H(0x1346A84) &&
        D(H(0x1346A84)) == H(0x44C230) && D(H(0x1346A84) + 8) == H(0x7DE750) &&
        table && D(table + 8) == H(0x5D66E0) && D(table + 0x3C) == H(0x5D6FB0)) {
        // The verified rest next/update/getter cycle is idempotent for every budget.
        FR(r + 0x148) = (B(r + 0x110) & 1) && B(r + 0x118) ? F(r + 0x10C) : 0.0f;
        StoreW(r + 0x140, W(H(0x150FB24)));
        if (motion.owned) kntwr_battle::BattleIntentEnvelopeSkipped();
        return;
    }
    NativeInteraction interaction(motion);
    s_postureStep(r + 0xF4);
}

void __fastcall FinalizerEntry(uint8_t* receiver, void*) {
    const U r = reinterpret_cast<U>(receiver);
    CompactMotion motion(r);
    OwnedFp fp(motion.owned);
    DR(r + 0x1A0) = 0;
    DR(r + 0x154) = 0;
    if (B(r + 0x18C) == 1) {
        DR(r + 0x154) = 1;
        return;
    }
    BR(r + 0x11A) = 0;
    BR(r + 0x131) = 0;
    BR(r + 0x198) = 0;

    const float posX = motion.x, posZ = motion.z;
    float transformed[3];
    Transform(r, transformed);
    const float outX = transformed[0], outZ = transformed[2];
    FR(r + 0x11C) = outX;
    FR(r + 0x120) = outZ;
    const U frame = D(r + 0x170);
    const uint16_t targetHeading = frame ? static_cast<uint16_t>(W(frame + 0x1E4) + W(r + 0x16C)) : W(r + 0x16C);
    const float dx = outX - posX, dz = outZ - posZ;
    uint16_t moveHeading = motion.owned ? OwnedAtanHeading(dx, dz) : AtanHeading(dx, dz);

    U attached = D(r + 0x18);
    if (attached) {
        BR(r + 0x130) = 1;
        uint16_t attachedHeading = W(H(0x150FB24));
        const U object = D(attached + 0x24);
        using AttachedHeading = uint8_t (__thiscall*)(U self, uint16_t* heading, float yaw);
        NativeInteraction interaction(motion);
        const uint8_t accepted = reinterpret_cast<AttachedHeading>(D(D(object) + 0x30))(
            object, &attachedHeading, F(r + 0x20));
        if (accepted == 1) moveHeading = attachedHeading;
    } else {
        BR(r + 0x130) = 0;
    }

    if (B(r + 0x110) & 3) {
        const U entry = H(0x176CFF8) + static_cast<U>(targetHeading) * 8;
        const float dot = F(entry + 4) * dz + F(entry) * dx;
        if (0.0f > dot) BR(r + 0x11A) = 1;
    }

    DR(r + 0x104) = D(r + 0x15C);
    if (D(D(r) + 0x84) == H(0x659220)) {
        if (D(r + 0x1B8) - 0x19u <= 1) DR(r + 0x104) = 0x40C90FDB;
    } else {
        using TurnRate = void (__thiscall*)(U self, U output);
        NativeInteraction interaction(motion);
        reinterpret_cast<TurnRate>(D(D(r) + 0x84))(r, r + 0x104);
    }

    const float distance = Sqrt(dx * dx + dz * dz);
    FR(r + 0x144) = distance;
    if (distance > 0.0f) StoreW(r + 0x124, static_cast<uint16_t>(moveHeading - motion.heading));
    else StoreW(r + 0x124, W(H(0x150FB24)));
    StoreW(r + 0x126, static_cast<uint16_t>(targetHeading - motion.heading));

    const float requested = F(r + 0x194), maximum = F(r + 0x10C);
    FR(r + 0x128) = 0.0f > requested ? 0.0f : requested > maximum ? maximum : requested;
    DR(r + 0x148) = 0;
    StoreW(r + 0x140, W(H(0x150FB24)));
    const int32_t tick = static_cast<int32_t>(D(D(D(r + 0x28) + 8) + 0x58));
    double modelTick = static_cast<double>(tick);
    modelTick += *reinterpret_cast<const double*>(H(0x1318130) + 8 * (static_cast<U>(tick) >> 31));
    float scaledTick = static_cast<float>(modelTick);
    scaledTick = scaledTick * F(H(0x131A7B0));
    BR(r + 0x13D) = F(r + 0x138) > scaledTick ? 1 : 0;
    Posture(r, motion);

    if (B(r + 0x117) == 0 || (B(r + 0x110) & 1)) DR(r + 0x154) = B(r + 0x119) == 1 ? 2 : 1;
    StoreW(r + 0xE0, static_cast<uint16_t>(W(r + 0xE0) + W(r + 0x140)));
    if (B(r + 0xB6) == 1 || D(r + 0x18)) BR(r + 0x131) = 0;

    float dirX = F(H(0x150FCA0)), dirZ = F(H(0x150FCA4));
    const bool headingMode = B(H(0x150FBA4)) != 0 || (B(r + 0x110) & 0x40) != 0 || B(r + 0x116) == 1;
    if (!headingMode) {
        const U index = static_cast<uint16_t>(W(r + 0xE0) + motion.heading);
        dirX = F(H(0x176CFF8) + index * 8);
        dirZ = F(H(0x176CFFC) + index * 8);
    } else if (F(r + 0x144) > 0.0f) {
        const float inverse = F(H(0x1318048)) / F(r + 0x144);
        dirX = dx * inverse;
        dirZ = dz * inverse;
    } else {
        const float vx = F(r + 0x8C), vz = F(r + 0x94);
        const float length2 = vz * vz + vx * vx;
        if (length2 > 0.0f) {
            const float inverse = F(H(0x1318048)) / Sqrt(length2);
            dirZ = inverse * vz;
            dirX = inverse * vx;
        }
    }

    const float s158 = F(r + 0x158);
    const U model = D(D(r + 0x28) + 8);
    const U surface = D(r + 0x10);
    U cellType;
    if (surface) cellType = D(surface + 0x5C);
    else if (D(r + 0x18)) cellType = 0x15;
    else {
        const U grid = D(model + 0xA0), bias = D(grid + 0x10), limit = D(grid + 0x14);
        const U row = bias + static_cast<U>(HalfIndex(F(grid + 0x24), posZ, motion.owned));
        const U column = bias + static_cast<U>(HalfIndex(F(grid + 0x24), posX, motion.owned));
        const U clippedRow = limit < row ? limit : row, clippedColumn = limit < column ? limit : column;
        const U index = (clippedRow << (B(grid + 8) & 31)) + clippedColumn;
        const U cell = D(D(grid) + index * 4);
        BR(r + 0x198) = static_cast<uint8_t>((cell >> 8) & 1);
        cellType = cell & 0xFF;
    }
    DR(r + 0x19C) = cellType;

    attached = D(r + 0x18);
    float stepScale;
    if (!attached) {
        const float step = (F(r + 0x128) + s158) * F(H(0x131A7B0));
        const float minimum = F(H(0x1318034)), maximumStep = F(r + 0x58);
        float probeDistance = minimum;
        if (!(minimum > step)) probeDistance = step > maximumStep ? maximumStep : step;
        const float probe[2] = {dirX * probeDistance + posX, posZ + dirZ * probeDistance};
        float sample;
        {
            NativeInteraction interaction(motion);
            sample = ProbeSurface(model, probe, surface);
        }
        const float slope = (sample - motion.y) / probeDistance;
        FR(r + 0x1A0) = slope;
        float base = F(H(0x1318048));
        if (slope > 0.0f) {
            float denominator = slope * F(H(0x1325D1C));
            denominator = denominator + base;
            base = base / denominator;
        } else if (0.0f > slope) {
            base = Min(base - slope, F(H(0x131A7B8)));
        }
        stepScale = base * F(r + 0x1A4);
        FR(r + 0x1A4) = stepScale;
    } else {
        stepScale = F(r + 0x1A4);
    }

    float scaledSpeed = stepScale * F(r + 0x148);
    FR(r + 0x148) = scaledSpeed;
    float finalSpeed = F(r + 0x128);
    const float speedBudget = stepScale * s158;
    if (B(r + 0xEC) == 1) {
        if (scaledSpeed > finalSpeed) {
            float slowdown = F(r + 0xBC) * dirZ;
            slowdown = slowdown + F(r + 0xB8) * dirX;
            slowdown = slowdown * F(r + 0x6C);
            slowdown = slowdown * F(H(0x1325CDC));
            if (0.0f > slowdown) slowdown = 0.0f;
            else if (slowdown > F(r + 0x10C)) slowdown = F(r + 0x10C);
            finalSpeed = Max(slowdown, finalSpeed);
        }
    } else {
        DR(r + 0x148) = 0;
        scaledSpeed = 0.0f;
    }
    if (scaledSpeed > finalSpeed) {
        float difference = scaledSpeed - finalSpeed;
        const float budget = speedBudget * F(H(0x131A7B0));
        difference = Min(difference, budget);
        finalSpeed = finalSpeed + difference;
    } else if (finalSpeed > scaledSpeed) {
        float difference = scaledSpeed - finalSpeed;
        const float floorSpeed = F(r + 0x100) * F(H(0x134958C));
        difference = Max(difference, floorSpeed);
        finalSpeed = finalSpeed + difference;
    }

    if (!D(r + 0x18)) {
        float displacementZ = finalSpeed * dirZ;
        displacementZ = displacementZ * F(H(0x131A7B0));
        displacementZ = displacementZ + motion.dz;
        float displacementX = finalSpeed * dirX;
        displacementX = displacementX * F(H(0x131A7B0));
        displacementX = displacementX + motion.dx;
        motion.dz = displacementZ;
        motion.dx = displacementX;
        if (B(r + 0x116) != 1) return;

        const float projectionBaseX = motion.x, projectionBaseZ = motion.z;
        const float projectX = F(r + 0x11C) - projectionBaseX, projectZ = F(r + 0x120) - projectionBaseZ;
        const float remainderX = (motion.x + motion.dx) - projectionBaseX;
        const float remainderZ = (motion.z + motion.dz) - projectionBaseZ;
        const float length2 = projectX * projectX + projectZ * projectZ;
        const float length = Sqrt(length2);
        float dot = 0.0f;
        if (length > 0.0f) {
            const float inverse = F(H(0x1318048)) / length;
            const float x = inverse * projectX, rx = inverse * remainderX;
            const float first = x * rx;
            const float z = inverse * projectZ, rz = inverse * remainderZ;
            const float second = z * rz;
            dot = first + second;
        }
        if (!(B(r + 0x110) & 1)) dot = Min(dot, F(H(0x1318048)));
        float finalX = dot * projectX;
        finalX = finalX + projectionBaseX;
        finalX = finalX - motion.x;
        float finalZ = dot * projectZ;
        finalZ = finalZ + projectionBaseZ;
        finalZ = finalZ - motion.z;
        motion.dz = finalZ;
        motion.dx = finalX;
        return;
    }

    const U object = D(D(r + 0x18) + 0x24);
    using AttachedDirections = const float* (__thiscall*)(U self, float yaw);
    const float* directions;
    {
        NativeInteraction interaction(motion);
        directions = reinterpret_cast<AttachedDirections>(D(D(object) + 0x2C))(object, F(r + 0x20));
    }
    const float attachedX = directions[3] - directions[0];
    const float attachedY = directions[4] - directions[1];
    const float attachedZ = directions[5] - directions[2];
    const float length2 = attachedX * attachedX + attachedY * attachedY + attachedZ * attachedZ;
    if (length2 > 0.0f) {
        const float inverse = F(H(0x1318048)) / Sqrt(length2);
        float x = inverse * attachedX, y = inverse * attachedY, z = inverse * attachedZ;
        x = x * finalSpeed;
        y = y * finalSpeed;
        z = z * finalSpeed;
        const float tenth = F(H(0x131A7B0));
        x = x * tenth;
        y = y * tenth;
        z = z * tenth;
        const float displacementY = y + motion.dy;
        const float displacementX = motion.dx + x;
        motion.dy = displacementY;
        motion.dx = displacementX;
        const float displacementZ = motion.dz + z;
        motion.dz = displacementZ;
    } else {
        float displacementZ = finalSpeed * dirZ;
        displacementZ = displacementZ * F(H(0x131A7B0));
        displacementZ = displacementZ + motion.dz;
        float displacementX = finalSpeed * dirX;
        displacementX = displacementX * F(H(0x131A7B0));
        displacementX = displacementX + motion.dx;
        motion.dz = displacementZ;
        motion.dx = displacementX;
    }
}

} // namespace

void Bind(U imageBase) {
    g_delta = imageBase - 0x400000;
    g_bound = imageBase != 0;
    if (!imageBase || s_hotBase) return;
    s_hotBase = imageBase;
    s_hotDelta = imageBase - 0x400000;
    s_postureStep = reinterpret_cast<PostureStep>(H(0x10FC370));
    s_surfaceProbe = reinterpret_cast<SurfaceProbe>(H(0x5574A0));
    s_postureStock = B(H(0x10FC370)) == 0x53 && B(H(0x10FBBD0)) == 0x56;
}

// Return a pinned-image entry with the original ECX=this, no-stack-argument ABI.
U NativeEntry() { return s_hotBase ? reinterpret_cast<U>(&FinalizerEntry) : 0; }

// Posture-FSM tables are accepted by content: every slot the closure reaches must hold a recovered target
// (native_finalizer.h, analysis/native-brain-unknowns.md §18). The 13 state singletons carry their image vtables
// (stride 0x14: next, enter, update, exit).
constexpr U kStates = 13, kStateFirst = 0x1454168, kStateRest = 0x1454198, kStateTables = 0x1346994;
constexpr U kGetters[kStates] = {0x5D6F60, 0x5D7000, 0x5D6FD0, 0x5D7060, 0x5D6FC0, 0x5D6F70, 0x5D6F80,
                                 0x5D7020, 0x5D7050, 0x5D7070, 0x5D7080, 0x5D7010, 0x5D6FB0};
bool PostureTable(U table) {
    // .rdata (vtables are never heap objects): the slot reads below are image reads.
    if (table < V(0x1307000) || table + 0x54 > V(0x1307000) + 0x146236) return false;
    if (D(table + 4) != V(0x5562A0) || D(table + 8) != V(0x5D66E0)) return false;
    for (U i = 0; i < kStates; ++i) if (D(table + 0xC + 4 * i) != V(kGetters[i])) return false;
    // +0x40/+0x48/+0x4C: the base selectors (0x66B7E0 / 0x462E90 / 0x5EE210) or the 0x132BBC0 reach family
    // (0x5FB920 / 0x5F8190 / 0x5EE220, analysis/native-brain-unknowns.md §19.1): own-field store R+0xE8 and the
    // reach float [[[[S]+0x1C]+0x44]+0x14] (kAnimReach).
    const U select = D(table + 0x40), select2 = D(table + 0x44), probe = D(table + 0x48), extent = D(table + 0x4C);
    return (select == V(0x66B7E0) || select == V(0x462E90) || select == V(0x5FB920)) &&
           (select2 == V(0x66B990) || select2 == V(0x47BA10)) && (probe == V(0x462E90) || probe == V(0x5F8190)) &&
           (extent == V(0x5EE210) || extent == V(0x5EE220)) && D(table + 0x50) == V(0x447880);
}
// The table reaches the animation set: 66B7E0 (directly or through 5FB920), 66B990, or the reach float readers.
bool ReadsSet(U table) {
    return D(table + 0x40) == V(0x66B7E0) || D(table + 0x40) == V(0x5FB920) || D(table + 0x44) == V(0x66B990) ||
           D(table + 0x48) == V(0x5F8190) || D(table + 0x4C) == V(0x5EE220);
}
bool ReadsReach(U table) {
    return D(table + 0x40) == V(0x5FB920) || D(table + 0x48) == V(0x5F8190) || D(table + 0x4C) == V(0x5EE220);
}
U PostureClosure(U r, U* detail) {
    U why = 0;
    Refusal result = Closed;
    if (const U state = D(r + 0xF8)) {
        const U table = D(r + 0xF4);
        if (!g_bound || !PostureTable(table)) { result = FsmTable; why = table; }
        else if (state - V(kStateFirst) > V(kStateRest) - V(kStateFirst) || (state - V(kStateFirst)) % 4) {
            result = FsmState; why = state;
        } else {
            for (U i = 0; i < kStates; ++i)
                if (D(V(kStateFirst) + 4 * i) != V(kStateTables) + 0x14 * i) { result = FsmState; why = state; break; }
        }
    }
    if (detail) *detail = result == Closed ? 0 : why ? why : Detail(result);
    return result;
}
// Callers reach these only after PostureClosure accepted the table (or with a null state, which short-circuits).
bool PostureAnimates(U r) {
    const U state = D(r + 0xF8);
    return state && state != V(kStateRest) && ReadsSet(D(r + 0xF4));
}
U AnimKey(U r) {
    U key = kNoAnimIndex;
    if (B(r + 0x458) == 1) {
        key = D(r + 0x1BC);
        if (key >= kAnimEntries) return ~0u;
    }
    if (static_cast<int32_t>(D(r + 0x1D8)) <= 3) key |= kAnimSelects;
    if (D(r + 0xF8) && ReadsReach(D(r + 0xF4))) key |= kAnimReach;
    return key;
}

U FinalizeClosure(U r, U* detail) {
    U why = 0;
    U result = Closed;
    if (!g_bound) result = World;
    else if (D(r + 0x18)) result = Attached;
    else if (D(r + 0x10)) result = Surface;
    else if (D(D(r) + 0x84) != V(0x659220)) { result = Heading; why = D(D(r) + 0x84); }
    else result = PostureClosure(r, &why);
    if (result == Closed) {
        const U root = D(r + 0x28), model = root ? D(root + 8) : 0;
        if (!model || !D(model + 0x9C) || !D(model + 0xA0)) result = World;
    }
    if (detail) *detail = result == Closed ? 0 : why && why < kDetailBase ? why : Detail(static_cast<Refusal>(result));
    return result;
}

bool TerrainHash(U root, U& hash) {
    if (!g_bound || !root) return false;
    const U model = D(root + 8);
    if (!model) return false;
    const U grid = D(model + 0xA0), field = D(model + 0x9C);
    if (!grid) return false;
    U h = 2166136261u;
    Mix(h, model); Mix(h, D(model + 0x58));
    for (U o = 0x84; o < 0x94; o += 4) Mix(h, D(model + o));
    Mix(h, grid); Mix(h, field);
    for (U o = 0; o < 0x28; o += 4) Mix(h, D(grid + o));
    if (field) for (U o = 0; o < 0x28; o += 4) Mix(h, D(field + o));
    Mix(h, B(V(0x150FBA4))); Mix(h, D(V(0x150FCA0))); Mix(h, D(V(0x150FCA4)));
    hash = h;
    return true;
}

U FrameHash(U frame) {
    U h = 2166136261u;
    Mix(h, frame);
    for (U o = 0x80; o < 0x8C; o += 4) Mix(h, D(frame + o));
    for (U o = 0x9C; o < 0xC0; o += 4) Mix(h, D(frame + o));
    Mix(h, W(frame + 0x1E4));
    return h;
}
U TransformHash(U frame) {
    U h = 2166136261u;
    Mix(h, frame);
    for (U o = 0x80; o < 0x8C; o += 4) Mix(h, D(frame + o));
    for (U o = 0x9C; o < 0xC0; o += 4) Mix(h, D(frame + o));
    return h;
}

namespace {
// 0x6616C0 (+4AC..+4F4) and 0x6618D0 (+50C..+584, +7C4..+83C): the database row-count words they test.
constexpr U kRowWords[] = {0x4AC, 0x4C4, 0x4DC, 0x4F4, 0x50C, 0x524, 0x53C, 0x554, 0x56C, 0x584,
                           0x7C4, 0x7DC, 0x7F4, 0x80C, 0x824, 0x83C};
// 0x7F1730 entry (null falls back to T[0], hashed separately), then 0x817CA0/0x7F16C0's [E+4]+0x44 chain.
void MixEntry(U& h, U table, U index) {
    const U entry = D(table + 4 * index);
    Mix(h, entry);
    if (!entry) return;
    const U animation = D(entry + 4);
    Mix(h, animation);
    if (!animation) return;
    const U data = D(animation + 0x44);
    Mix(h, data);
    if (!data) return;
    Mix(h, D(data + 0x4C)); Mix(h, D(data + 0x70));
}
} // namespace

bool AnimHash(U set, U key, U& hash) {
    const U index = key & 0xFFFF;
    if (!g_bound || !set || (key & ~(kAnimSelects | kAnimReach | 0xFFFF)) || (index != kNoAnimIndex && index >= kAnimEntries)) return false;
    const U database = D(set);
    const U rows = database ? D(database + 0x2C) : 0, table = D(set + 0x10);
    if (!rows || !table) return false;
    U h = 2166136261u;
    Mix(h, set); Mix(h, database); Mix(h, rows); Mix(h, table); Mix(h, key);
    for (U o : kRowWords) Mix(h, D(rows + o));
    MixEntry(h, table, 0);
    if (key & kAnimSelects) for (U i = 0x2F; i <= 0x34; ++i) MixEntry(h, table, i);
    if (index != kNoAnimIndex) MixEntry(h, table, index);
    if (key & kAnimReach) {
        // 0x10F1200 on [[S]+0x1C]: [+0x44]+0xC, then the float at +8 (0x5FB920, 0x5F8190, 0x5EE220).
        const U holder = D(database + 0x1C), block = holder ? D(holder + 0x44) : 0;
        if (!block) return false;
        Mix(h, holder); Mix(h, block); Mix(h, D(block + 0x14));
    }
    hash = h;
    return true;
}

void Configure(bool shadow) { g_shadow = shadow; g_shadowSticky = false; g_shadowReceiver = 0; }
bool ShadowEnabled() { return g_shadow && g_bound && !g_shadowSticky; }
void Reset() { memset(g_words, 0, sizeof(g_words)); g_shadowReceiver = 0; g_shadowSticky = false; }
U Counter(Word word) { return word < WordCount ? g_words[word] : 0; }

namespace {
bool RunCopy() {
    __try {
        reinterpret_cast<void (__thiscall*)(void*)>(V(0x819770))(g_copy);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// Owner thread only. The receiver's kReceiverBytes may extend past the end of the soldier's committed
// region (page-edge records): prove the range committed+readable before copying so no access violation
// is raised (the crash recorder reports even handled faults). Unprovable ranges skip the shadow.
bool ReceiverReadable(U receiver) {
    const U last = receiver + kReceiverBytes;
    if (!receiver || last < receiver) return false;
    for (U at = receiver; at < last;) {
        MEMORY_BASIC_INFORMATION m;
        if (!::VirtualQuery(reinterpret_cast<const void*>(static_cast<uintptr_t>(at)), &m, sizeof(m))) return false;
        if (m.State != MEM_COMMIT || (m.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || (m.Protect & 0xFF) == 0) return false;
        at = static_cast<U>(reinterpret_cast<uintptr_t>(m.BaseAddress)) + static_cast<U>(m.RegionSize);
    }
    return true;
}
} // namespace

void ShadowBefore(U receiver) {
    g_shadowReceiver = 0;
    if (!ShadowEnabled()) return;
    if (!ReceiverReadable(receiver)) { ++g_words[ShadowSkippedUnreadable]; return; }
    memcpy(g_copy, reinterpret_cast<const void*>(receiver), kReceiverBytes);
    if (!RunCopy()) { ++g_words[ShadowFaults]; g_shadowSticky = true; return; }
    g_shadowReceiver = receiver;
}

void ShadowAfter() {
    const U receiver = g_shadowReceiver;
    if (!receiver) return;
    g_shadowReceiver = 0;
    ++g_words[ShadowCalls];
    const uint8_t* live = reinterpret_cast<const uint8_t*>(receiver);
    for (U i = 0; i < kReceiverBytes; ++i) {
        if (live[i] == g_copy[i]) continue;
        if (!g_words[ShadowMismatches]) g_words[ShadowFirstOffset] = i;
        ++g_words[ShadowMismatches];
        return;
    }
}
} // namespace kntwr_finalizer
