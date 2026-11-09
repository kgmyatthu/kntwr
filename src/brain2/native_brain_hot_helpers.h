#pragma once
#include <cstdint>
#include <cstring>
#include <xmmintrin.h>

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
