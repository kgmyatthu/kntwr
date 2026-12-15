#pragma once
#include <cstdint>
#include <cstring>
#include <xmmintrin.h>
#include <emmintrin.h>

namespace kntwr_brain_hot_helpers {
namespace guard {
template<class T> __forceinline T Load(uint32_t address, uint32_t offset = 0) {
    T value;
    std::memcpy(&value, reinterpret_cast<const void*>(address + offset), sizeof(value));
    return value;
}
__forceinline float Add(float a, float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline float Sub(float a, float b) { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline float Mul(float a, float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline bool Above(float a, float b) {
    unsigned char result;
    __asm { movss xmm0, a }
    __asm { comiss xmm0, b }
    __asm { seta result }
    return result != 0;
}
__forceinline float UnsignedFloat(uint32_t value) {
    const __m128d n = _mm_cvtepi32_pd(_mm_cvtsi32_si128(static_cast<int>(value)));
    return _mm_cvtss_f32(_mm_cvtpd_ps(_mm_add_sd(n, _mm_set_sd(value >> 31 ? 4294967296.0 : 0.0))));
}

// 64F8F0 -> 55B0A0 -> 55AD60. Mode lookup is conditional on DA4.
template<class Mode>
inline bool First(uint32_t group, uint32_t threshold, Mode modeOf) {
    if (!group || Load<uint8_t>(group, 0xda4) == 1) return false;
    const uint32_t mode = modeOf(group);
    if (mode > 1 && Above(Load<float>(threshold), Load<float>(group, 0xda8))) return false;
    return Load<uint8_t>(group, 0xd9e) != 0;
}

// 807490 compares current foreign labels, not membership at stage start.
template<class Readable>
inline bool LabelsMatch(uint32_t holder, Readable readable, bool& changed) {
    using U = uint32_t;
    const U subjects = Load<U>(holder, 0x28), labels = Load<U>(holder, 0x4c);
    const U total = subjects + Load<U>(holder, 0x34);
    changed = false;
    for (U i = 0; i < total; ++i) {
        const U list = i < subjects ? holder + 0x18 : Load<U>(holder, 0x38);
        const U saved = i < labels ? holder + 0x3c : Load<U>(holder, 0x5c);
        const U s = i < subjects ? i : i - subjects, l = i < labels ? i : i - labels;
        if (s >= 0x40000000 || l >= 0x40000000 ||
            !readable(list, 4*s, 4) || !readable(saved, 4*l, 4)) return false;
        const U subject = Load<U>(list, 4*s);
        if (!readable(subject, 0x88, 4)) return false;
        if (Load<U>(subject, 0x88) != Load<U>(saved, 4*l)) { changed = true; break; }
    }
    return true;
}

// 7F1587/7F15B6: ambient x87 rounding, then unsigned bias and clamp.
inline uint32_t Cell(float scaled, uint32_t bias, uint32_t upper) {
    int v;
    const float half = -0.5f;
    __asm {
        fld scaled
        fadd st(0), st(0)
        fadd half
        fistp v
    }
    const uint32_t index = static_cast<uint32_t>(v >> 1) + bias;
    return index > upper ? upper : index;
}

// 7F14C0. Refuse negative/indefinite counts rather than truncating an unsigned loop.
template<class Readable>
inline bool TerrainProbe(uint32_t soldier, float scale, uint32_t delta, Readable readable, bool& blocked) {
    using U = uint32_t;
    const int count = _mm_cvtt_ss2si(_mm_set_ss(Mul(Load<float>(soldier, 0x4f0), scale)));
    blocked = false;
    if (!count) return true;
    if (count < 0) return false;
    const U model = Load<U>(Load<U>(soldier, 0x28), 8);
    if (!readable(model, 0x84, 0x20)) return false;
    const U terrain = Load<U>(model, 0xa0);
    const U angle = Load<uint16_t>(soldier, 0x64);
    const float dx = Load<float>(delta + 0x176cff8 + angle * 8), dz = Load<float>(delta + 0x176cffc + angle * 8);
    const float step = Load<float>(delta + 0x1325d20);
    float distance = step;
    for (int n = 0; n != count; ++n, distance = Add(distance, step)) {
        const float x = Add(Mul(dx, distance), Load<float>(soldier, 0x48));
        const float z = Add(Mul(dz, distance), Load<float>(soldier, 0x50));
        if (!(x >= Load<float>(model, 0x84)) || !(z >= Load<float>(model, 0x88)) ||
            !Above(Load<float>(model, 0x8c), x) || !Above(Load<float>(model, 0x90), z)) continue;
        if (!readable(terrain, 0, 0x28)) return false;
        const U ix = Cell(Mul(x, Load<float>(terrain, 0x24)), Load<U>(terrain, 0x10), Load<U>(terrain, 0x14));
        const U iz = Cell(Mul(z, Load<float>(terrain, 0x24)), Load<U>(terrain, 0x10), Load<U>(terrain, 0x14));
        const U cells = Load<U>(terrain), offset = 4 * (ix + (iz << (Load<U>(terrain, 8) & 31)));
        if (!readable(cells, offset, 4)) return false;
        if (Load<U>(cells, offset) & 0x100) { blocked = true; break; }
    }
    return true;
}
// Stock UCOMISS + LAHF + TEST AH,44 + JNP: ordered zero only.
__forceinline bool OrderedZero(float value) {
    unsigned char result;
    __asm { movss xmm1, value }
    __asm { xorps xmm0, xmm0 }
    __asm { ucomiss xmm1, xmm0 }
    __asm { lahf }
    __asm { test ah, 0x44 }
    __asm { setnp result }
    return result != 0;
}
// Exact 63C440 read-only prefix; the writable angle table is read live.
__forceinline bool AgentActive(uint32_t agent, float now, uint32_t table) {
    if (Load<uint8_t>(agent, 0xEC) != 1) return false;
    if (!Above(Load<float>(agent, 0x4EC), now) || !Load<uint32_t>(agent, 0x4E8)) return false;
    const float dz = Sub(Load<float>(agent, 0x1CC), Load<float>(agent, 0x50));
    const float dx = Sub(Load<float>(agent, 0x1C8), Load<float>(agent, 0x48));
    const uint32_t angle = Load<uint16_t>(agent, 0x64) * 8u;
    const float dot = Add(Mul(Load<float>(table + angle, 4), dz), Mul(dx, Load<float>(table + angle)));
    return Above(0.0f, dot);
}
}
}

// Native bodies for stock 0x602E00, 0x63C440 and the 0x64C5F0 terrain ABI.
// All entries are Win32 addresses; callers supply the original ECX/stack ABI.
namespace kntwr_brain_hot_helpers {
void Bind(uint32_t imageBase);
uint32_t ModifierEntry();
uint32_t AgentHelperEntry();
uint32_t TerrainEntry();
}
