#include "native_brain_hot_helpers.h"
#include "../loco/native_env.h"
#include <cstring>
#include <xmmintrin.h>
#include <emmintrin.h>
#pragma fenv_access(on)

// Stock image SHA256 44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054.
// The historical 13fcab62... image is used only as a mapped-original oracle.
namespace kntwr_brain_hot_helpers {
namespace {
using U = uint32_t;
using B = uint8_t;
static_assert(sizeof(void*) == 4, "brain hot helper ABI is Win32");

U image_delta, angle_table;
float tick_dt, short_period, long_period, clamp_max, clamp_min;
bool bound;

template<class T> U EntryAddress(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> T Load(U address, U offset = 0) {
    T value; std::memcpy(&value, reinterpret_cast<const B*>(static_cast<uintptr_t>(address)) + offset, sizeof(value)); return value;
}
template<class T> void Store(U address, U offset, T value) {
    std::memcpy(reinterpret_cast<B*>(static_cast<uintptr_t>(address)) + offset, &value, sizeof(value));
}
__forceinline float Mul(float a, float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline float UnsignedFloat(U value) {
    const __m128d n = _mm_cvtepi32_pd(_mm_cvtsi32_si128(static_cast<int>(value)));
    return _mm_cvtss_f32(_mm_cvtpd_ps(_mm_add_sd(n, _mm_set_sd(value >> 31 ? 4294967296.0 : 0.0))));
}

// The signed-dword conversion followed by this exact double bias is stock's
// uint32-to-float sequence, including its ambient MXCSR rounding behavior.
const double modifier_unsigned_bias[2] = {0.0, 4294967296.0};

// 0x602E00: ECX=modifier/timer, plain RET. One owned block is intentional:
// the C++/asm-predicate version emitted 436 bytes and retained saved `now` in
// volatile XMM2 across an inlined asm CALL. Keep `now` in the four-byte stack
// slot across arbitrary provider clobbers, and branch directly on COMISS.
// Only ESI needs callee-saved preservation; ST0 provider values are consumed
// after the SSE deadline addition, exactly as in stock.
__declspec(naked) void ModifierStep() {
    __asm {
        push ecx
        push esi
        mov esi, ecx
        mov eax, dword ptr [esi + 4]
        mov eax, dword ptr [eax + 8]
        mov eax, dword ptr [eax + 0x58]
        movd xmm0, eax
        cvtdq2pd xmm0, xmm0
        shr eax, 0x1F
        addsd xmm0, qword ptr [modifier_unsigned_bias + eax * 8]
        cvtpd2ps xmm0, xmm0
        mulss xmm0, dword ptr tick_dt
        comiss xmm0, dword ptr [esi + 8]
        movss dword ptr [esp + 4], xmm0
        jb modifier_second

        mov eax, dword ptr [esi]
        mov eax, dword ptr [eax]
        call eax
        movss xmm0, dword ptr [esp + 4]
        addss xmm0, dword ptr short_period
        fstp dword ptr [esi + 0x10]
        movss dword ptr [esi + 8], xmm0
        movss xmm0, dword ptr [esp + 4]

    modifier_second:
        comiss xmm0, dword ptr [esi + 0x0C]
        jb modifier_sum
        mov eax, dword ptr [esi]
        mov ecx, esi
        mov eax, dword ptr [eax + 4]
        call eax
        movss xmm0, dword ptr [esp + 4]
        addss xmm0, dword ptr long_period
        fstp dword ptr [esi + 0x18]
        movss dword ptr [esi + 0x0C], xmm0

    modifier_sum:
        movss xmm0, dword ptr [esi + 0x1C]
        addss xmm0, dword ptr [esi + 0x10]
        addss xmm0, dword ptr [esi + 0x18]
        addss xmm0, dword ptr [esi + 0x14]
        // Inline 0x5B7F20 without its call/argument spill. Both JBE branches
        // include unordered: a sum NaN reaches the pass-through FLD.
        comiss xmm0, dword ptr clamp_max
        jbe modifier_lower
        fld dword ptr clamp_max
        jmp modifier_store
    modifier_lower:
        movss xmm1, dword ptr clamp_min
        comiss xmm1, xmm0
        jbe modifier_passthrough
        fld dword ptr clamp_min
        jmp modifier_store
    modifier_passthrough:
        movss dword ptr [esp + 4], xmm0
        fld dword ptr [esp + 4]
    modifier_store:
        fstp dword ptr [esi + 0x20]
        pop esi
        pop ecx
        ret
    }
}

// 0x63C440, __thiscall(ECX = agent), plain RET.
void __fastcall AgentHelperStep(U agent) {
    if (Load<B>(agent, 0xEC) != 1) return;
    const U root = Load<U>(agent, 0x28), model = Load<U>(root, 8);
    const float now = Mul(UnsignedFloat(Load<U>(model, 0x58)), tick_dt);
    if (!guard::AgentActive(agent, now, angle_table)) return;
    const U receiver = Load<U>(agent, 0x4E8);

    using Callback = void(__thiscall*)(void*, U);
    reinterpret_cast<Callback>(Load<U>(Load<U>(receiver), 4))(reinterpret_cast<void*>(static_cast<uintptr_t>(receiver)), agent);
    // Deliberately after the callback: 0x63C4D9, not a speculative clear.
    Store<U>(agent, 0x4E8, 0);
}

extern "C" float kntwr_brain_hot_sample_terrain(U terrain, float x, float z) {
    return kntwr_env::SampleTerrain(terrain, x, z, false);
}
// 0x64C5F0 ABI adapter: ECX=heightfield, stack=point, RET 4, ST0=float.
// Raw dword pushes avoid quietening a signaling NaN while marshalling floats.
__declspec(naked) void TerrainStep() {
    __asm {
        mov eax, dword ptr [esp + 4]
        push dword ptr [eax + 4]
        push dword ptr [eax]
        push ecx
        call kntwr_brain_hot_sample_terrain
        add esp, 0x0C
        ret 4
    }
}
}

void Bind(uint32_t imageBase) {
    if (bound || !imageBase) return; // process-lifetime binding; same-base calls are true no-ops
    image_delta = imageBase - 0x400000u;
    tick_dt = Load<float>(image_delta + 0x131A7B0u);
    short_period = Load<float>(image_delta + 0x1325D20u);
    long_period = Load<float>(image_delta + 0x1331C10u);
    clamp_max = Load<float>(image_delta + 0x1318038u);
    clamp_min = Load<float>(image_delta + 0x1318034u);
    angle_table = image_delta + 0x176CFF8u;
    bound = true;
}
uint32_t ModifierEntry() { return EntryAddress(&ModifierStep); }
uint32_t AgentHelperEntry() { return EntryAddress(&AgentHelperStep); }
uint32_t TerrainEntry() { return EntryAddress(&TerrainStep); }
}
