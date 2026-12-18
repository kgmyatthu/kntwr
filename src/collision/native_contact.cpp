#include "native_contact.h"
#include "native_query_identity.h"
#include "../battle/native_battle_intent.h"
#include "../battle/native_battle_schedule.h"
#include <atomic>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <string.h>

// Legacy arithmetic is an exact transcription of the decided part of 0x64CAD0 and its pure
// callees. Selected battle stages reuse these decisions with shared fixed-SSE2 atan/full-turn
// conversion and owned oriented radii instead of x87 FPATAN. The enclosing battle schedule
// owns canonical controls and resets them after ordered native callbacks.
#pragma float_control(precise, on, push)
namespace kntwr_contact {
namespace {
using B = unsigned char;
U delta, mode;
// Single writer: activation, then the routed tick owner, then drained teardown.
// Sample may poll concurrently; each word is independent, not a coherent snapshot.
static_assert(std::atomic<U>::is_always_lock_free && sizeof(std::atomic<U>) == sizeof(U),
    "contact metrics require lock-free word loads and stores");
std::atomic<U> words[WordCount]{};
ULONGLONG portTicks, ownerTicks;
LARGE_INTEGER frequency;
U stageNumber;
constexpr U kEnlargedSlots = 16;
volatile LONG enlargedBlocks[kEnlargedSlots];
volatile LONG avoidAllocs, avoidFrees, avoidSerialRefusals, avoidActiveBytes;
volatile LONG avoidSerialHighWater;
U avoidModel, avoidModelBits; // owner-only binding; cleared before hooks may be restored
void (__cdecl* avoidCapacityFailure)(U);

void RecordEnlargedBlock(U block) {
    if (!block) return;
    for (U i = 0; i < kEnlargedSlots; ++i)
        if (static_cast<U>(_InterlockedCompareExchange(&enlargedBlocks[i], 0, 0)) == block) return;
    for (U i = 0; i < kEnlargedSlots; ++i)
        if (_InterlockedCompareExchange(&enlargedBlocks[i], static_cast<LONG>(block), 0) == 0) return;
    _InterlockedExchange(&enlargedBlocks[0], static_cast<LONG>(block));
}
bool ForgetEnlargedBlock(U block) {
    if (!block) return false;
    bool found = false;
    for (U i = 0; i < kEnlargedSlots; ++i)
        if (_InterlockedCompareExchange(&enlargedBlocks[i], 0, static_cast<LONG>(block)) == static_cast<LONG>(block)) found = true;
    return found;
}

template<class T> __forceinline T L(U address, U offset) { return *reinterpret_cast<const volatile T*>(address + offset); }
__forceinline U Va(U preferred) { return preferred + delta; }
// Never reuse a published address, even after a failed constructor or a registry reset.
U residentBits[kEnlargedSlots][kAvoidBitsetBytes / sizeof(U)];
std::atomic<U> residentModel[kEnlargedSlots]{}, reservedSlots{};
__forceinline U ResidentOffset(U bits) {
    return bits - static_cast<U>(reinterpret_cast<uintptr_t>(residentBits));
}
__forceinline bool ResidentAddress(U bits) { return ResidentOffset(bits) < sizeof(residentBits); }
// Caller checked the range. An interior address must neither authenticate nor reach native free.
std::atomic<U>* ResidentOwner(U bits) {
    const U offset = ResidentOffset(bits);
    return offset % kAvoidBitsetBytes ? nullptr : &residentModel[offset / kAvoidBitsetBytes];
}
bool ResidentBinding(U bits, U model, U avoid, U combat) {
    const auto* owner = ResidentOwner(bits);
    return owner && model && owner->load(std::memory_order_acquire) == model && avoid && combat &&
        L<U>(model, 0xc4) == bits && L<U>(model, 0xcc) == avoid && L<U>(model, 0xc8) == combat &&
        L<U>(avoid, 0x90) == bits && L<U>(combat, 0x90) == bits;
}
void ObserveAvoidSerials(U model) {
    __try {
        U manager = L<U>(model, 0xb0);
        if (!manager) return;
        U serial = L<U>(manager, 0x1f0);
        LONG before = _InterlockedCompareExchange(&avoidSerialHighWater, 0, 0);
        while (serial > static_cast<U>(before)) {
            LONG observed = _InterlockedCompareExchange(&avoidSerialHighWater, static_cast<LONG>(serial), before);
            if (observed == before) break;
            before = observed;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
void StampAvoidTrailer(void* p) {
    U addr = static_cast<U>(reinterpret_cast<uintptr_t>(p));
    volatile U* t = reinterpret_cast<volatile U*>(static_cast<B*>(p) + kAvoidBitsetBytes);
    t[0] = kAvoidTrailerMagic;
    t[1] = addr;
    t[2] = kAvoidBitsetBytes;
    t[3] = addr ^ kAvoidBitsetBytes ^ kAvoidTrailerXor;
}
void ScrubAvoidTrailer(U bits) {
    if (!bits) return;
    __try {
        volatile U* t = reinterpret_cast<volatile U*>(bits + kAvoidBitsetBytes);
        if (t[0] == kAvoidTrailerMagic && t[1] == bits && t[2] == kAvoidBitsetBytes &&
            t[3] == (bits ^ kAvoidBitsetBytes ^ kAvoidTrailerXor)) {
            t[0] = 0; t[1] = 0; t[2] = 0; t[3] = 0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
bool HasValidAvoidTrailer(U bits, U* native_callbacks) {
    if (!bits) return false;
    __try {
        // Resolve the CURRENT native page owner, not the default process heap: FF8350 may
        // fall back to HeapCreate. FF8950 returns {block,owner}; FF7FB0 frees owner+8.
        U allocation[2] = {};
        using ResolveOwner = void (__cdecl*)(U*, const void*);
        if (native_callbacks) ++*native_callbacks;
        reinterpret_cast<ResolveOwner>(Va(0xff8950))(allocation, reinterpret_cast<const void*>(bits));
        U owner = allocation[1];
        if (allocation[0] != bits || !owner || L<U>(owner, 0) != Va(0x13ede38) ||
            L<U>(owner, 4) > 255) return false;
        HANDLE heap = reinterpret_cast<HANDLE>(L<U>(owner, 8));
        if (!heap) return false;
        SIZE_T bytes = HeapSize(heap, 0, reinterpret_cast<const void*>(bits));
        if (bytes == static_cast<SIZE_T>(-1) || bytes < kAvoidAllocBytes) return false;
        const volatile U* t = reinterpret_cast<const volatile U*>(bits + kAvoidBitsetBytes);
        return t[0] == kAvoidTrailerMagic && t[1] == bits && t[2] == kAvoidBitsetBytes &&
               t[3] == (bits ^ kAvoidBitsetBytes ^ kAvoidTrailerXor);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool EnlargedBitset(U bits,U* native_callbacks) {
    if (!bits) return false;
    for (U i = 0; i < kEnlargedSlots; ++i)
        if (static_cast<U>(_InterlockedCompareExchange(&enlargedBlocks[i], 0, 0)) == bits)
            return HasValidAvoidTrailer(bits,native_callbacks);
    return false;
}
void RefreshAvoidActiveBytes() {
    U bytes = 0;
    for (U i = 0; i < kEnlargedSlots; ++i) {
        U block = static_cast<U>(_InterlockedCompareExchange(&enlargedBlocks[i], 0, 0));
        if (block && HasValidAvoidTrailer(block,nullptr)) { bytes = kAvoidBitsetBytes; break; }
    }
    if (!bytes) {
        const U count = reservedSlots.load(std::memory_order_relaxed);
        for (U i = 0; i < count; ++i)
            if (residentModel[i].load(std::memory_order_acquire)) { bytes = kAvoidBitsetBytes; break; }
    }
    _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(bytes));
}
__declspec(noreturn) void FailAvoidCapacity(U detail) {
    _InterlockedIncrement(&avoidSerialRefusals);
    if (avoidCapacityFailure) avoidCapacityFailure(detail);
    // A missing or returning handler is not permission to resume an unsafe native write.
    __fastfail(7);
}
__forceinline float Add(float a, float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline float Sub(float a, float b) { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b))); }
__forceinline float Mul(float a, float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b))); }
// COMISS a,b then JA / JAE: false for unordered operands.
__forceinline bool Greater(float a, float b) { return _mm_comigt_ss(_mm_set_ss(a), _mm_set_ss(b)) != 0; }
__forceinline bool GreaterEqual(float a, float b) { return _mm_comige_ss(_mm_set_ss(a), _mm_set_ss(b)) != 0; }
// FLD x; FLD z; FPATAN; FSTP dword: atan2(x, z) rounded by the x87 precision control, then spilled.
float Angle(float x, float z) {
    float result;
    __asm { fld x }
    __asm { fld z }
    __asm { fpatan }
    __asm { fstp result }
    return result;
}
// MULSS by the angle scale, spill, FLD, FISTP dword under the current rounding control.
int Quantize(float angle, float scale) {
    float scaled = Mul(angle, scale);
    int result;
    __asm { fld scaled }
    __asm { fistp result }
    return result;
}
uint16_t OwnedAngle(float x, float z) {
    // atan2(x,z): +Z=0, +X=16384, -Z=32768, -X=49152. Exact binary32 full-turn scale
    // (stock 0x4622F983), then CVTSS2SI nearest-even under the owned canonical MXCSR.
    const float radians = kntwr_battle::ComputeBattleAtanRadians(x, z);
    const __m128 scale = _mm_castsi128_ps(_mm_cvtsi32_si128(0x4622F983));
    return static_cast<uint16_t>(_mm_cvtss_si32(_mm_mul_ss(_mm_set_ss(radians), scale)));
}
U ContactAngle(const Stage& st, float x, float z) {
    return st.ownedArithmetic ? OwnedAngle(x, z) : static_cast<U>(Quantize(Angle(x, z), st.angleScale));
}
bool ShapeThresholdAngle(uint16_t bias, float& threshold, U shapeR, U shapeS,
    U angle, float rr, float rs, U headingR, U headingS) {
    if (!shapeR && !shapeS) return false;
    if (shapeR) {
        const U index = static_cast<uint16_t>(angle - headingR) >> 8;
        rr = Mul(L<float>(L<U>(shapeR, 0x18), index * 4), rr);
    }
    if (shapeS) {
        const U index = static_cast<uint16_t>(static_cast<uint16_t>(angle - headingS) + bias) >> 8;
        rs = Mul(L<float>(L<U>(shapeS, 0x18), index * 4), rs);
    }
    const float sum = Add(rr, rs);
    threshold = Mul(sum, sum);
    return true;
}
bool ShapeThreshold(uint16_t bias, float& threshold, U shapeR, U shapeS,
    float dx, float dz, float rr, float rs, U headingR, U headingS) {
    if (!shapeR && !shapeS) return false;
    return ShapeThresholdAngle(bias, threshold, shapeR, shapeS, OwnedAngle(dx, dz), rr, rs, headingR, headingS);
}
float AbsX87(float value) {
    __asm { fld value }
    __asm { fabs }
    __asm { fstp value }
    return value;
}
void Bump(U word, U amount = 1) {
    words[word].store(words[word].load(std::memory_order_relaxed) + amount, std::memory_order_relaxed);
}
ULONGLONG Clock() { LARGE_INTEGER v; QueryPerformanceCounter(&v); return static_cast<ULONGLONG>(v.QuadPart); }
U Micros(ULONGLONG ticks) { return frequency.QuadPart ? static_cast<U>(ticks * 1000000 / frequency.QuadPart) : 0; }

// 0x7FA690: low 16 bits of the difference -> |int16| (0x8000 stays +32768) -> one - 2*(n*factor).
float FacingImpl(const Stage& st, U difference) {
    uint16_t w = static_cast<uint16_t>(difference);
    if (static_cast<int16_t>(w) < 0) w = static_cast<uint16_t>(0u - w);
    int n = w == 0x8000 ? 0x8000 : static_cast<int>(static_cast<int16_t>(w));
    float f = _mm_cvtss_f32(_mm_cvtsi32_ss(_mm_setzero_ps(), n));
    f = Mul(f, st.headingFactor);
    f = Add(f, f);
    return Sub(st.one, f);
}
// Virtual stubs proven for the supported LAND tables / node classes: 0x462CB0 returns AL=0,
// 0x447880 returns AL=1, 0x5DB820 returns [this+0x67C]!=0. Anything else is unsupported.
U StubResult(const Stage& st, U slot, U self, bool& supported) {
    if (slot == st.stubFalse) return 0;
    if (slot == st.stubTrue) return 1;
    if (slot == st.stubOwner) return L<U>(self, 0x67C) != 0;
    if (st.ownedArithmetic && st.ownerCapabilities) {
        using Predicate = B (__thiscall*)(void*);
        ++*st.replayNativeCallbacks;
        const U result = reinterpret_cast<Predicate>(slot)(reinterpret_cast<void*>(self));
        kntwr_battle::EstablishBattleFp();
        return result;
    }
    supported = false;
    return 0;
}
U ManagerBit(U bits, U serial, U serialCap = kStockAvoidSerialCap) {
    return serial < serialCap ? ((L<U>(bits, (serial >> 5) * 4) >> (serial & 31)) & 1) : 0;
}
bool ContactSerialsFit(const Stage& st, U r, U s, const Plan* plan, U* native_callbacks = nullptr) {
    __try {
        const bool foreign = plan && (plan->kind == KindForeign || plan->kind == KindFault);
        if (ResidentAddress(st.avoidBits)) {
            if (!ResidentBinding(st.avoidBits, st.model, st.avoid, st.combat)) return false;
            if (foreign) return true; // Neither foreign nor faulted plans authorize LAND reads.
            const U sr = L<U>(r, 0x2c), ss = L<U>(s, 0x2c);
            const U manager = L<U>(st.model, 0xb0);
            return st.avoidSerialCap == kAvoidSerialCap && sr < kAvoidSerialCap && ss < kAvoidSerialCap &&
                (!plan || (sr == plan->keyR && ss == plan->keyS)) &&
                L<U>(L<U>(r, 0x28), 8) == st.model && L<U>(L<U>(s, 0x28), 8) == st.model &&
                (!manager || L<U>(manager, 0x1f0) <= kAvoidSerialCap);
        }
        if (foreign) return true;
        U sr = L<U>(r, 0x2c), ss = L<U>(s, 0x2c);
        U cap = st.avoidSerialCap ? st.avoidSerialCap : kStockAvoidSerialCap;
        if (sr >= cap || ss >= cap) return false;
        if (sr < kStockAvoidSerialCap && ss < kStockAvoidSerialCap) return true;
        U bits = L<U>(st.avoid, 0x90);
        return EnlargedBitset(bits,native_callbacks) && L<U>(st.model, 0xc4) == bits &&
            (!st.combat || L<U>(st.combat, 0x90) == bits);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
}

namespace port {
XZ SlotPosition(U p) {
    U m = L<U>(p, 0x10);
    if (!m) return { L<float>(p, 0), L<float>(p, 8) };
    float v0 = L<float>(p, 0), v1 = L<float>(p, 4), v2 = L<float>(p, 8);
    float x = Add(Add(Add(Mul(L<float>(m, 0xa0), v1), Mul(L<float>(m, 0x9c), v0)), Mul(L<float>(m, 0xa4), v2)), L<float>(m, 0x80));
    float z = Add(Add(Add(Mul(L<float>(m, 0xb8), v1), Mul(v0, L<float>(m, 0xb4))), Mul(L<float>(m, 0xbc), v2)), L<float>(m, 0x88));
    return { x, z };
}
bool Gate(U a) { return L<B>(a, 0x118) == 1 && ((L<B>(a, 0x110) & 1) || L<B>(a, 0x117) == 0); }
bool Blocks(const Stage& st, U x, U y) {
    if (L<B>(x, 0x117) || (L<B>(x, 0x110) & 1)) return false;
    XZ q = SlotPosition(x + 0x160);
    float xr = L<float>(x, 0x58), yr = L<float>(y, 0x58);
    float dx = Sub(L<float>(y, 0x48), q.x), dz = Sub(L<float>(y, 0x50), q.z);
    float sum = Add(xr, yr);
    float d2 = Add(Mul(dx, dx), Mul(dz, dz));
    if (!Greater(Mul(sum, sum), d2)) return false;
    U shape = L<U>(y, 0x60);
    if (!shape) return true;
    U angle = ContactAngle(st, dx, dz);
    U index = static_cast<uint16_t>(static_cast<uint16_t>(angle - L<uint16_t>(y, 0x64)) + st.headingBias) >> 8;
    float scaled = Add(Mul(L<float>(L<U>(shape, 0x18), index * 4), yr), xr);
    return Greater(Mul(scaled, scaled), d2);
}
bool BlocksUnlessLinked(const Stage& st, U x, U y) {
    if (y == L<U>(x, 0x1ec) || y == L<U>(x, 0x5b8)) return false;
    return Blocks(st, x, y);
}
uint16_t Heading(const Stage& st, U a) {
    if (L<B>(a, 0x117)) return L<uint16_t>(a, 0x64);
    XZ q = SlotPosition(a + 0x160);
    float dx = Sub(q.x, L<float>(a, 0x48)), dz = Sub(q.z, L<float>(a, 0x50));
    if (!Greater(Add(Mul(dx, dx), Mul(dz, dz)), st.minDistance)) return L<uint16_t>(a, 0x64);
    return static_cast<uint16_t>(ContactAngle(st, dx, dz));
}
bool Far(U a, float px, float pz) {
    if (L<B>(a, 0x118) != 1) return true;
    U bit = L<U>(a, 0x110) & 1;
    if (!bit && L<B>(a, 0x117) != 0) return true;
    if (bit) return false;
    float ax = L<float>(a, 0x48), az = L<float>(a, 0x50);
    XZ q = SlotPosition(a + 0x160);
    float sx = Sub(q.x, ax), sz = Sub(q.z, az), tx = Sub(px, ax), tz = Sub(pz, az);
    float slot = Add(Mul(sx, sx), Mul(sz, sz)), target = Add(Mul(tx, tx), Mul(tz, tz));
    return Greater(target, slot);
}
float Facing(const Stage& st, U difference) { return FacingImpl(st, difference); }
void Facings(const Stage& st, U r, U s, float out[4]) {
    out[0] = out[1] = out[2] = out[3] = -1.0f;
    bool gr = Gate(r), gs = Gate(s);
    if (!gr && !gs) return;
    float sx = L<float>(s, 0x48), sz = L<float>(s, 0x50), rx = L<float>(r, 0x48), rz = L<float>(r, 0x50);
    float dx = Sub(sx, rx), dz = Sub(sz, rz);
    const bool useR=gr && (gs || !Far(r,sx,sz)), useS=gs && (gr || !Far(s,rx,rz));
    if (st.fold && !useR && !useS) return;
    U angle = ContactAngle(st, dx, dz);
    U hr = useR || !st.fold ? Heading(st, r) : 0, hs = useS || !st.fold ? Heading(st, s) : 0;
    if (useR) out[2] = FacingImpl(st, hr - angle);
    if (useS) out[3] = FacingImpl(st, hs - static_cast<uint16_t>(angle + st.headingBias));
    if (gr && gs) {
        float v = FacingImpl(st, hr - hs);
        out[0] = _mm_cvtss_f32(_mm_xor_ps(_mm_set_ss(v), _mm_castsi128_ps(_mm_cvtsi32_si128(static_cast<int>(0x80000000u)))));
        float a = out[2], b = out[3];
        if ((Greater(a, 0) && Greater(b, 0)) || (Greater(0, a) && Greater(0, b))) out[1] = Mul(Add(a, b), st.half);
        else out[1] = Mul(a, b);
    } else if (gr) out[0] = out[1] = out[2];
    else out[0] = out[1] = out[3];
}
static U ClassifyPair(const Stage& st, U r, U s, bool& supported, bool known, bool bl, bool bh) {
    if (L<U>(r, 0x3c) == L<U>(s, 0x2c) || L<U>(s, 0x3c) == L<U>(r, 0x2c)) return 4;
    bool skipToR117 = false, skipToR458 = false;
    if (L<B>(r, 0x118) == 1) {
        if (L<B>(r, 0x110) & 1) skipToR117 = true;
        else if (L<B>(r, 0x117) == 0) skipToR458 = true;
    }
    if (!skipToR117 && !skipToR458) {
        if (L<B>(s, 0x118) != 1) return 4;
        if (!(L<B>(s, 0x110) & 1) && L<B>(s, 0x117) != 0) return 4;
    }
    if (skipToR458 || L<B>(r, 0x117) == 0) {
        if (L<B>(r, 0x458) == 1) return 4;
    }
    if (L<B>(s, 0x117) == 0 && L<B>(s, 0x458) == 1) return 4;
    if (L<U>(r, 0x1ec) == s && (Gate(s) || L<U>(s, 0x444) != 0)) return 4;
    if (L<U>(s, 0x1ec) == r && (Gate(r) || L<U>(r, 0x444) != 0)) return 4;
    if (!known) {
        bl = BlocksUnlessLinked(st, r, s);
        bh = BlocksUnlessLinked(st, s, r);
    }
    if (bl) { if (!Gate(s) || bh) return 4; }
    else if (bh && !Gate(r)) return 4;
    float o[4];
    U hr=0,hs=0;
    const bool dual=st.fold && Gate(r) && Gate(s);
    if (dual) {
        // Heading separation, the angular gate and speed dominance do
        // not need FPATAN of the contact vector. For opposing headings
        // the native mean/product is positive only for two positive facings.
        hr=Heading(st,r); hs=Heading(st,s);
        if (Greater(0,FacingImpl(st,hr-hs))) {
            const U angle=ContactAngle(st,Sub(L<float>(s,0x48),L<float>(r,0x48)),
                                          Sub(L<float>(s,0x50),L<float>(r,0x50)));
            return Greater(FacingImpl(st,hr-angle),0) &&
                   Greater(FacingImpl(st,hs-angle-st.headingBias),0) ? 1 : 4;
        }
    } else {
        Facings(st, r, s, o);
        if (Greater(o[0], 0)) return Greater(o[1], 0) ? 1 : 4;
        if (!Gate(r) || !Gate(s)) return 4;
    }
    uint16_t d = static_cast<uint16_t>(L<uint16_t>(r, 0x64) - L<uint16_t>(s, 0x64));
    if (static_cast<int16_t>(d) < 0) d = static_cast<uint16_t>(0u - d);
    int diff = d == 0x8000 ? 0x8000 : static_cast<int>(static_cast<int16_t>(d));
    uint16_t g = st.angleGate;
    int gate = g == 0x8000 ? 0x8000 : static_cast<int>(static_cast<int16_t>(g));
    if (diff >= gate) return 4;
    U unit = L<U>(r, 0x1f0);
    bool flag = true;
    if (unit && unit == L<U>(s, 0x1f0)) flag = StubResult(st, L<U>(L<U>(r, 0), 0xf0), r, supported) != 1;
    if (dual) {
        const float rv=L<float>(r,0x10c),sv=L<float>(s,0x10c);
        if (!Greater(rv,Mul(sv,st.dominance)) && !Greater(sv,Mul(rv,st.dominance))) return 4;
        const U angle=ContactAngle(st,Sub(L<float>(s,0x48),L<float>(r,0x48)),
                                      Sub(L<float>(s,0x50),L<float>(r,0x50)));
        o[2]=FacingImpl(st,hr-angle);
        o[3]=FacingImpl(st,hs-angle-st.headingBias);
    }
    if (Greater(o[2], 0)) {
        float rv = L<float>(r, 0x10c);
        if (!Greater(rv, Mul(L<float>(s, 0x10c), st.dominance))) return 4;
        if (!flag && L<B>(s, 0x458) != 0) return 4;
        if (L<B>(r, 0x117) == 1 || L<B>(s, 0x117) == 1) return 2;
        float lead = L<float>(r, 0x144);
        if (Greater(lead, L<float>(s, 0x144))) return 2;
        return Greater(lead, Mul(rv, st.lead)) ? 2 : 4;
    }
    if (!Greater(o[3], 0)) return 4;
    float sv = L<float>(s, 0x10c);
    if (!Greater(sv, Mul(L<float>(r, 0x10c), st.dominance))) return 4;
    if (!flag && L<B>(r, 0x458) != 0) return 4;
    if (L<B>(r, 0x117) == 1 || L<B>(s, 0x117) == 1) return 3;
    float lead = L<float>(s, 0x144);
    if (Greater(lead, L<float>(r, 0x144))) return 3;
    return Greater(lead, Mul(sv, st.lead)) ? 3 : 4;
}
U Classify(const Stage& st, U r, U s, bool& supported) {
    return ClassifyPair(st,r,s,supported,false,false,false);
}
bool Available(U manager, U a, U serialCap) {
    if (L<B>(a, 0xec) != 1 || L<B>(a, 0xb4) != 0 || L<U>(a, 0x18) != 0) return false;
    U serial = L<U>(a, 0x2c);
    if (serial >= serialCap || ManagerBit(L<U>(manager, 0x90), serial, serialCap)) return false;
    U state = L<U>(a, 0x224);
    if (state == 5) return (L<B>(a, 0xef) | L<B>(a, 0xee)) != 1;
    if ((state >= 0xe && state <= 0x14) || state == 4) return false;
    return true;
}
bool Overlap(const Stage& st, U r, U s) {
    using Radius = unsigned char (__cdecl*)(float*, U, U, float, float, float, float, U, U);
    float dz = Sub(L<float>(s, 0x50), L<float>(r, 0x50)), dx = Sub(L<float>(s, 0x48), L<float>(r, 0x48));
    float rr = L<float>(r, 0x58), rs = L<float>(s, 0x58);
    float sum = Add(rr, rs);
    float threshold = Mul(sum, sum);
    const bool shaped = st.ownedArithmetic
        ? ShapeThreshold(st.headingBias, threshold, L<U>(r, 0x60), L<U>(s, 0x60), dx, dz, rr, rs,
                         L<uint16_t>(r, 0x64), L<uint16_t>(s, 0x64))
        : reinterpret_cast<Radius>(st.leaf)(&threshold, L<U>(r, 0x60), L<U>(s, 0x60), dx, dz, rr, rs,
                                          L<uint16_t>(r, 0x64), L<uint16_t>(s, 0x64)) != 0;
    if (shaped) {
        if (!Greater(threshold, Add(Mul(dx, dx), Mul(dz, dz)))) return false;
    }
    float dy = Sub(L<float>(r, 0x4c), L<float>(s, 0x4c));
    float extent = Greater(0, dy) ? L<float>(r, 0x54) : L<float>(s, 0x54);
    return Greater(extent, AbsX87(dy));
}
static bool AvoidPair(const Stage& st, U manager, U r, U s, bool& supported, U serialCap,
                      bool known, bool blockR, bool blockS) {
    if (!Available(manager, r, serialCap) || !Available(manager, s, serialCap)) return false;
    if (L<U>(r, 0x1b8) == 0xd || L<U>(s, 0x1b8) == 0xd) return false;
    U group = L<U>(r, 0x178);
    if (group && group == L<U>(s, 0x178)) return false;
    U unit = L<U>(r, 0x1f0);
    if (unit && unit == L<U>(s, 0x1f0)) {
        if (StubResult(st, L<U>(L<U>(r, 0x22c), 0x20), r + 0x22c, supported) == 1) return false;
        if (StubResult(st, L<U>(L<U>(s, 0x22c), 0x20), s + 0x22c, supported) == 1) return false;
    }
    if (ClassifyPair(st,r,s,supported,known,blockR,blockS)==4) return false;
    return Overlap(st, r, s);
}
bool Avoid(const Stage& st, U manager, U r, U s, bool& supported, U serialCap) {
    return AvoidPair(st,manager,r,s,supported,serialCap,false,false,false);
}
bool TrackerDistance(const Stage& st, U a, U b) {
    float radius = Add(Add(L<float>(a, 0x58), L<float>(b, 0x58)), st.two);
    float dx = Sub(L<float>(a, 0x48), L<float>(b, 0x48)), dz = Sub(L<float>(a, 0x50), L<float>(b, 0x50));
    float d2 = Add(Mul(dx, dx), Mul(dz, dz));
    return GreaterEqual(Mul(radius, radius), d2); // COMISS radius2,d2; JB rejects (unordered too)
}
}

namespace {
void PredictDecisions(const Stage& st, Plan& p, U r, U s, uint16_t flags) {
    using namespace port;
    const U sr = L<U>(r, 0x2c), ss = L<U>(s, 0x2c);
    const U cap = st.avoidSerialCap ? st.avoidSerialCap : kStockAvoidSerialCap;
    if (L<U>(L<U>(r, 0x28), 8) != st.model) { p.flags = flags; p.kind = KindUnsupported; return; }
    if (ManagerBit(st.avoidBits, sr, cap)) flags |= FlagBitR;
    if (ManagerBit(st.avoidBits, ss, cap)) flags |= FlagBitS;
    bool supported = true;
    bool bh = BlocksUnlessLinked(st, r, s), al = BlocksUnlessLinked(st, s, r);
    bool bl = true, avoid = false;
    if (bh) {
        if (!Gate(s) || al) { flags |= FlagWriteR; bl = false; }
        else avoid = true;
    }
    if (!avoid) {
        if (al && (!Gate(r) || bh)) { flags |= FlagWriteS; bl = false; }
        else if (bl) avoid = true;
    }
    if (avoid) {
        flags |= FlagUsedAvail;
        // 64CAD0 already ran both 667260 tests. The worker prediction has no
        // intervening writes or virtual calls, unlike an owner continuation.
        if (AvoidPair(st,st.avoid,r,s,supported,cap,st.fold,bh,al)) {
            U fr = L<U>(r, 0x110), fs = L<U>(s, 0x110);
            bool writeS = false;
            if (!(fr & 1) && (fr & 0x800)) { flags |= FlagWriteR; bl = false; }
            if (!(fs & 1) && (fs & 0x800)) { flags |= FlagWriteS; writeS = true; }
            if (!writeS && bl) flags |= FlagAvoid;
        }
    }
    p.flags = flags; p.kind = supported ? KindPort : KindUnsupported;
}
void PredictBody(const Stage& st, Plan& p, U r, U s, bool deferFrames) {
    using namespace port;
    // Class identity first: a foreign receiver/argument may be a smaller object, so no LAND
    // field is read (no first-chance fault) unless both tables are the LAND pair.
    if (L<U>(L<U>(s, 0), 0x44) != st.thunk44 || L<U>(L<U>(r, 0), 0x40) != st.callback40) {
        p.kind = KindForeign; return;
    }
    // SlotPosition reads frame+80/+88, which can be another record's velocity and label.
    if (deferFrames && (L<U>(r, 0x170) || L<U>(s, 0x170))) { p.kind = KindDeferred; return; }
    U sr = L<U>(r, 0x2c), ss = L<U>(s, 0x2c), cap = st.avoidSerialCap ? st.avoidSerialCap : kStockAvoidSerialCap;
    // Different-team native predicates read this same full-serial bitmap.
    if (sr >= cap || ss >= cap) { p.kind = KindSerialOutOfBounds; return; }
    U tr = L<U>(r, 0x388), ts = L<U>(s, 0x388);
    p.trackerR = tr ? tr + 0x74c : 0; p.trackerS = ts ? ts + 0x74c : 0;
    p.keyR = sr; p.keyS = ss;
    uint16_t flags = 0;
    if (L<U>(r, 0x1f0)) flags |= FlagRUnit;
    if (L<U>(s, 0x1f0)) flags |= FlagSUnit;
    if (L<U>(r, 0x44) != L<U>(s, 0x44)) {
        // Distance flags serve legacy Shadow/oracle diagnostics only; owned replay runs the native trackers.
        if (!st.ownedArithmetic) {
            if (TrackerDistance(st, r, s)) flags |= FlagDistR;
            if (TrackerDistance(st, s, r)) flags |= FlagDistS;
        }
        p.flags = flags; p.kind = KindDiffTeam; return;
    }
    PredictDecisions(st, p, r, s, flags);
}
// Native storage remains a low-u16 clear list, not a result/identity vector.
// The same sidecar used by the original-entry clone makes the visited decision.
template<bool Logged = false>
bool TrackBound(U tracker, U serial, kntwr_query_identity::Bank* bank, U& native_callbacks) {
    const U key = static_cast<uint16_t>(serial);
    volatile U* word = reinterpret_cast<volatile U*>(tracker + 0x20 + (key >> 5) * 4);
    U bit = 1u << (key & 31);
    if (bank) {
        if (kntwr_query_identity::Seen(*bank, serial, true)) return false;
    } else if (*word & bit) return false;
    *word = *word | bit;
    if constexpr (Logged) {
        // 56EE84..56EE9F. Only growth enters the native allocator; the owner has
        // the sole write lease and the vector count is live, not predicted.
        const U count=L<U>(tracker,0x202c);
        if (count<L<U>(tracker,0x2028)) {
            reinterpret_cast<volatile uint16_t*>(L<U>(tracker,0x2030))[count]=static_cast<uint16_t>(key);
            *reinterpret_cast<volatile U*>(tracker+0x202c)=count+1;
            return true;
        }
    }
    using Append = void (__thiscall*)(void*, const void*);
    ++native_callbacks;
    reinterpret_cast<Append>(Va(0x56ee80))(reinterpret_cast<void*>(tracker + 0x2024), &key);
    return true;
}
bool Track(U tracker, U serial, U& native_callbacks) {
    auto* bank = kntwr_query_identity::FullSerials()
        ? &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(tracker + 0x20)) : nullptr;
    return TrackBound(tracker, serial, bank, native_callbacks);
}
void Mismatch(U index, U kind, U r, U s) {
    Bump(Mismatches);
    if (!words[FirstMismatchKind].load(std::memory_order_relaxed)) {
        words[FirstMismatchStage].store(stageNumber, std::memory_order_relaxed);
        words[FirstMismatchContact].store(index, std::memory_order_relaxed);
        words[FirstMismatchR].store(r - delta, std::memory_order_relaxed);
        words[FirstMismatchS].store(s - delta, std::memory_order_relaxed);
        words[FirstMismatchKind].store(kind, std::memory_order_relaxed);
    }
}
enum MismatchBit : U { MissWriteR = 1, MissWriteS = 2, MissAvoid = 4, MissTracker = 8, MissPair = 0x10 };
// One 0x52EDB0 side as observed around the original callback.
struct Side {
    U tracker, a, b, word, before, count, pairs, unit, slot, slotCount, key;
    B fiveEc; bool active, seen;
};
void CaptureSide(Side& side, U tracker, U a, U b, U key) {
    side = {};
    side.tracker = tracker; side.a = a; side.b = b;
    side.key = kntwr_query_identity::FullSerials() ? key : static_cast<uint16_t>(key);
    side.active = tracker != 0;
    if (!tracker) return;
    side.word = tracker + 0x20 + ((key & 0xFFFFu) >> 5) * 4;
    side.before = L<U>(side.word, 0);
    side.seen = kntwr_query_identity::FullSerials()
        ? kntwr_query_seen(reinterpret_cast<const U*>(tracker + 0x20), key, 0) != 0
        : (side.before & (1u << (key & 31))) != 0;
    side.count = L<U>(tracker, 0x2024 + 8);
    side.pairs = L<U>(tracker, 8);
    side.fiveEc = L<B>(a, 0x5ec);
    side.unit = L<U>(b, 0x1f0);
    side.slot = 0xffffffffu;
    U data = L<U>(tracker, 0xc);
    for (U n = 0; n < side.pairs; ++n) if (L<U>(data, n * 12) == side.unit) { side.slot = n; side.slotCount = L<U>(data, n * 12 + 4); break; }
}
}

void ConfigureAvoidHooks(U image_delta) { delta = image_delta; }
void SetAvoidCapacityFailure(void (__cdecl* failure)(U)) { avoidCapacityFailure = failure; }
void __cdecl CheckCreationSerial(U contextRef) {
    U detail = 0xca150001u;
    bool fits = false;
    __try {
        U env = L<U>(contextRef, 0), model = L<U>(env, 8), manager = L<U>(model, 0xb0);
        if (manager) {
            ObserveAvoidSerials(model);
            fits = L<U>(manager, 0x1f0) < kAvoidSerialCap;
            detail = 0xca150002u;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!fits) FailAvoidCapacity(detail);
}
void __cdecl CheckAvoidWrite(U group, U agent) {
    bool fits = false;
    __try {
        U manager = L<U>(group, 8), bits = L<U>(manager, 0x90), serial = L<U>(agent, 0x2c);
        if (ResidentAddress(bits)) {
            const U model = L<U>(L<U>(agent, 0x28), 8);
            const U avoid = L<U>(model, 0xcc), combat = L<U>(model, 0xc8);
            const U army = L<U>(model, 0xb0);
            fits = serial < kAvoidSerialCap && (manager == avoid || manager == combat) &&
                ResidentBinding(bits, model, avoid, combat) && (!army || L<U>(army, 0x1f0) <= kAvoidSerialCap);
        } else {
            fits = bits && serial < kAvoidSerialCap &&
                (serial < kStockAvoidSerialCap || EnlargedBitset(bits, nullptr));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!fits) FailAvoidCapacity(0xca150003u);
}
void ResetAvoidCounters() {
    _InterlockedExchange(&avoidAllocs, 0);
    _InterlockedExchange(&avoidFrees, 0);
    _InterlockedExchange(&avoidSerialRefusals, 0);
    _InterlockedExchange(&avoidSerialHighWater, 0);
    RefreshAvoidActiveBytes();
}
void ClearAvoidRegistry() {
    for (U i = 0; i < kEnlargedSlots; ++i) _InterlockedExchange(&enlargedBlocks[i], 0);
    avoidModel = avoidModelBits = 0;
}
bool IsEnlargedBitset(U bits) {
    if (!ResidentAddress(bits)) return EnlargedBitset(bits,nullptr);
    const auto* owner = ResidentOwner(bits);
    return owner && owner->load(std::memory_order_acquire) != 0;
}
void* TryIssueAvoidBitset(U model) {
    if (!model) return nullptr;
    U slot = reservedSlots.load(std::memory_order_relaxed);
    do {
        if (slot == kEnlargedSlots) return nullptr;
    } while (!reservedSlots.compare_exchange_weak(slot, slot + 1, std::memory_order_relaxed));
    // First and only publication of this zero-initialized BSS row.
    residentModel[slot].store(model, std::memory_order_release);
    _InterlockedIncrement(&avoidAllocs);
    _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(kAvoidBitsetBytes));
    return residentBits[slot];
}
void* __cdecl AllocBitset(U) {
    using AllocFn = void* (__cdecl*)(U);
    void* p = reinterpret_cast<AllocFn>(Va(0x10d3140))(kAvoidAllocBytes);
    if (p) {
        memset(p, 0, kAvoidBitsetBytes);
        StampAvoidTrailer(p);
        RecordEnlargedBlock(static_cast<U>(reinterpret_cast<uintptr_t>(p)));
        _InterlockedIncrement(&avoidAllocs);
        _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(kAvoidBitsetBytes));
    }
    return p;
}
void __cdecl FreeBitset(void* block, U, U stopped_native_free) {
    using FreeFn = void (__cdecl*)(void*, U);
    U addr = static_cast<U>(reinterpret_cast<uintptr_t>(block));
    if (ResidentAddress(addr)) {
        auto* owner = ResidentOwner(addr);
        if (!owner) {
            if (stopped_native_free) __fastfail(7); // no generation or failure callback is live
            FailAvoidCapacity(0xca150005u);
        }
        const U model = owner->exchange(0, std::memory_order_acq_rel);
        if (!model || stopped_native_free) return;
        ObserveAvoidSerials(model);
        _InterlockedIncrement(&avoidFrees);
        RefreshAvoidActiveBytes();
        return;
    }
    if (stopped_native_free) {
        // Exactly the unhooked destructor contract; native 126E016 ignores the size.
        reinterpret_cast<FreeFn>(stopped_native_free)(block, kStockAvoidBitsetBytes);
        return;
    }
    if (addr && addr == avoidModelBits) {
        // The model's bitmap is freed at 0x51F40E BEFORE G's destructor at 0x51F497.
        ObserveAvoidSerials(avoidModel);
        avoidModel = avoidModelBits = 0;
    }
    ForgetEnlargedBlock(addr);
    bool validTrailer = HasValidAvoidTrailer(addr,nullptr);
    if (validTrailer) ScrubAvoidTrailer(addr);
    // Neither a registry address nor the clone's passed size proves the current allocation.
    U bytes = validTrailer ? kAvoidAllocBytes : kStockAvoidBitsetBytes;
    reinterpret_cast<FreeFn>(Va(0x126e016))(block, bytes);
    if (block) _InterlockedIncrement(&avoidFrees);
    RefreshAvoidActiveBytes();
}
bool AdoptModelBitset(U model) {
    if (!model) return false;
    __try {
        ObserveAvoidSerials(model);
        U manager = L<U>(model, 0xb0);
        if (manager && L<U>(manager, 0x1f0) > kAvoidSerialCap) return false;
        U c4 = L<U>(model, 0xc4);
        if (!c4) return false;
        U c8 = L<U>(model, 0xc8), cc = L<U>(model, 0xcc);
        if (!cc || L<U>(cc, 0x90) != c4 || (c8 && L<U>(c8, 0x90) != c4)) return false;
        if (ResidentAddress(c4)) return ResidentBinding(c4, model, cc, c8);
        if (EnlargedBitset(c4, nullptr)) {
            _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(kAvoidBitsetBytes));
            if (_InterlockedCompareExchange(&avoidAllocs, 0, 0) == 0) _InterlockedIncrement(&avoidAllocs);
            avoidModel = model; avoidModelBits = c4; ObserveAvoidSerials(model);
            return true;
        }
        // A recycled address is never identity. A surviving valid trailer proves the previous
        // allocation's size and preserves its high bits; otherwise only the stock prefix exists.
        bool prevEnlarged = HasValidAvoidTrailer(c4,nullptr);
        using AllocFn = void* (__cdecl*)(U);
        using FreeFn = void (__cdecl*)(void*, U);
        void* fresh = reinterpret_cast<AllocFn>(Va(0x10d3140))(kAvoidAllocBytes);
        if (!fresh) return false;
        if (prevEnlarged) {
            memcpy(fresh, reinterpret_cast<const void*>(static_cast<uintptr_t>(c4)), kAvoidBitsetBytes);
            ScrubAvoidTrailer(c4);
        } else {
            memcpy(fresh, reinterpret_cast<const void*>(static_cast<uintptr_t>(c4)), kStockAvoidBitsetBytes);
            memset(static_cast<B*>(fresh) + kStockAvoidBitsetBytes, 0, kAvoidBitsetBytes - kStockAvoidBitsetBytes);
        }
        StampAvoidTrailer(fresh);
        U freshAddr = static_cast<U>(reinterpret_cast<uintptr_t>(fresh));
        ForgetEnlargedBlock(c4);
        RecordEnlargedBlock(freshAddr);
        *reinterpret_cast<volatile U*>(model + 0xc4) = freshAddr;
        *reinterpret_cast<volatile U*>(cc + 0x90) = freshAddr;
        if (c8) *reinterpret_cast<volatile U*>(c8 + 0x90) = freshAddr;
        reinterpret_cast<FreeFn>(Va(0x126e016))(reinterpret_cast<void*>(static_cast<uintptr_t>(c4)),
                                                prevEnlarged ? kAvoidAllocBytes : kStockAvoidBitsetBytes);
        _InterlockedIncrement(&avoidAllocs);
        _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(kAvoidBitsetBytes));
        avoidModel = model; avoidModelBits = freshAddr; ObserveAvoidSerials(model);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
void SampleAvoidWords(U& allocs, U& frees, U& serialRefusals, U& activeBytes) {
    allocs = static_cast<U>(_InterlockedCompareExchange(&avoidAllocs, 0, 0));
    frees = static_cast<U>(_InterlockedCompareExchange(&avoidFrees, 0, 0));
    serialRefusals = static_cast<U>(_InterlockedCompareExchange(&avoidSerialRefusals, 0, 0));
    activeBytes = static_cast<U>(_InterlockedCompareExchange(&avoidActiveBytes, 0, 0));
}
U AvoidSerialHighWater() { return static_cast<U>(_InterlockedCompareExchange(&avoidSerialHighWater, 0, 0)); }
void Start(U image_delta, U requested) {
    delta = image_delta; mode = requested;
    for (auto& word : words) word.store(0, std::memory_order_relaxed);
    words[Version].store(kVersion, std::memory_order_relaxed);
    words[ModeWord].store(requested, std::memory_order_relaxed);
    portTicks = ownerTicks = 0; stageNumber = 0;
    QueryPerformanceFrequency(&frequency);
}
U CurrentMode() { return mode; }
static bool BeginStageCore(Stage& st, void* modelPointer, bool owned) {
    if ((!owned && !mode) || !modelPointer) return false;
    ++stageNumber; Bump(Stages);
    memset(&st, 0, sizeof(st));
    st.delta = delta;
    st.ownedArithmetic = owned;
    st.model = static_cast<U>(reinterpret_cast<uintptr_t>(modelPointer));
    ObserveAvoidSerials(st.model);
    __try {
        U manager = L<U>(st.model, 0xb0);
        if (manager && L<U>(manager, 0x1f0) > kAvoidSerialCap) return false;
        st.avoid = L<U>(st.model, 0xcc); st.combat = L<U>(st.model, 0xc8);
        if (!st.avoid) return false;
        st.avoidBits = L<U>(st.avoid, 0x90);
        if (owned && !st.avoidBits) return false;
        const bool resident = ResidentAddress(st.avoidBits);
        if (resident && !ResidentBinding(st.avoidBits, st.model, st.avoid, st.combat)) return false;
        bool enlarged = resident || EnlargedBitset(st.avoidBits, nullptr);
        st.avoidSerialCap = enlarged ? kAvoidSerialCap : kStockAvoidSerialCap;
        _InterlockedExchange(&avoidActiveBytes, static_cast<LONG>(enlarged ? kAvoidBitsetBytes : (st.avoidBits ? kStockAvoidBitsetBytes : 0u)));
        U table = L<U>(st.avoid, 0);
        if (owned && (!table || !L<U>(table, 0x14))) return false;
        words[AvoidVtable].store(table - delta, std::memory_order_relaxed);
        words[AvoidSlot14].store(L<U>(table, 0x14) - delta, std::memory_order_relaxed);
        words[CombatVtable].store(st.combat ? L<U>(st.combat, 0) - delta : 0, std::memory_order_relaxed);
        // Legacy shadow pins the observable queue implementation. The selected owner invokes
        // the actual manager virtual as a capability; a different virtual never changes math.
        if (!owned && (table != Va(0x1334234) || L<U>(table, 0x14) != Va(0x629140))) { Bump(IdentityRefusals); return false; }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    st.callback40 = Va(0x64cad0); st.thunk44 = Va(0x64cc70);
    st.stubFalse = Va(0x462cb0); st.stubTrue = Va(0x447880); st.stubOwner = Va(0x5db820); st.leaf = Va(0x81a670);
    // Runtime .data/.bss words, sampled at stage entry and checked again in EndStage.
    st.headingBias = L<uint16_t>(Va(0x150fbc4), 0); st.angleGate = L<uint16_t>(Va(0x14d0844), 0);
    // File-backed .rdata constants (pinned by the generator).
    st.two = L<float>(Va(0x1325d14), 0); st.one = L<float>(Va(0x1318048), 0);
    st.angleScale = L<float>(Va(0x1325dac), 0); st.minDistance = L<float>(Va(0x131a7a4), 0);
    st.headingFactor = L<float>(Va(0x134955c), 0); st.half = L<float>(Va(0x1318038), 0);
    st.dominance = L<float>(Va(0x1325cf8), 0); st.lead = L<float>(Va(0x1325d24), 0);
    return true;
}
bool BeginStage(Stage& st, void* model) { return BeginStageCore(st, model, false); }
bool BeginOwnedStage(Stage& st, void* model) {
    return BeginStageCore(st, model, true);
}
bool OwnedShapeThreshold(U image_delta, float& threshold, U shapeR, U shapeS,
    float dx, float dz, float rr, float rs, U headingR, U headingS) noexcept {
    if (!shapeR && !shapeS) return false;
    return ShapeThreshold(L<uint16_t>(0x150fbc4u + image_delta, 0), threshold,
                          shapeR, shapeS, dx, dz, rr, rs, headingR, headingS);
}
void EndStage(Stage& st, U contacts) {
    if (L<uint16_t>(Va(0x150fbc4), 0) != st.headingBias || L<uint16_t>(Va(0x14d0844), 0) != st.angleGate) Bump(GlobalsChanged);
    if (contacts > words[MaxContacts].load(std::memory_order_relaxed))
        words[MaxContacts].store(contacts, std::memory_order_relaxed);
    words[PortCallbackUs].store(Micros(portTicks), std::memory_order_relaxed);
    words[OwnerCallbackUs].store(Micros(ownerTicks), std::memory_order_relaxed);
}
void Predict(const Stage& st, Plan& p, void* r, void* s, bool deferFrames) {
    p = {};
    __try { PredictBody(st, p, static_cast<U>(reinterpret_cast<uintptr_t>(r)), static_cast<U>(reinterpret_cast<uintptr_t>(s)), deferFrames); }
    __except (EXCEPTION_EXECUTE_HANDLER) { p.flags = 0; p.kind = KindFault; }
}
void CountPlan(const Plan& p) {
    Bump(Contacts);
    switch (p.kind) {
    case KindPort:
        Bump(PortContacts);
        if (p.flags & FlagWriteR) Bump(PredictedWriteR);
        if (p.flags & FlagWriteS) Bump(PredictedWriteS);
        if (p.flags & FlagAvoid) Bump(PredictedAvoid);
        break;
    case KindDiffTeam: Bump(OwnerDiffTeam); break;
    case KindForeign: Bump(OwnerForeignClass); break;
    case KindUnsupported: Bump(OwnerUnsupported); break;
    case KindSerialOutOfBounds: Bump(OwnerUnsupported); _InterlockedIncrement(&avoidSerialRefusals); break;
    default: Bump(OwnerFaults); break;
    }
}
void AddPlanTime(U wallUs, U threadUs) { Bump(PlanUs, wallUs); Bump(PlanThreadUs, threadUs); }

bool Shadow(const Stage& st, const Plan& p, U index, void* rp, void* sp, Original original, void* context) {
    if (p.kind == KindSerialOutOfBounds) return false;
    U r = static_cast<U>(reinterpret_cast<uintptr_t>(rp)), s = static_cast<U>(reinterpret_cast<uintptr_t>(sp));
    if (!ContactSerialsFit(st, r, s, &p)) return false;
    Side sides[2];
    B before13R = 0, before13S = 0;
    U avoidQueued = 0, combatQueued = 0;
    // Foreign/faulted plans are never compared: their records are not read at all.
    bool captured = p.kind != KindForeign && p.kind != KindFault;
    if (captured) { __try {
        CaptureSide(sides[0], p.trackerR, r, s, p.keyS);
        CaptureSide(sides[1], p.trackerS, s, r, p.keyR);
        before13R = L<B>(r, 0x13c); before13S = L<B>(s, 0x13c);
        // 0x629240 appends one {R, S, d2} record pointer to the queue at manager +0x10/+0x14/+0x18.
        avoidQueued = L<U>(st.avoid, 0x14);
        combatQueued = st.combat ? L<U>(st.combat, 0x14) : 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { captured = false; } }
    ULONGLONG start = Clock();
    bool ok = original(context, sp, rp);
    ULONGLONG elapsed = Clock() - start;
    if (p.kind == KindPort) { portTicks += elapsed; Bump(PortCallbacks); }
    else { ownerTicks += elapsed; Bump(OwnerKindCallbacks); }
    if (!ok) { Bump(CallbackFaults); return false; }
    if (!captured) return true;
    Bump(Compared);
    U miss = 0;
    __try {
        // Sequential 0x52EDB0 expectation over the two sides (they may share one tracker).
        bool diff = p.kind == KindDiffTeam;
        U expectedCount[2] = { sides[0].count, sides[1].count };
        U simulated[2] = { sides[0].before, sides[1].before };
        bool appended[2] = {};
        for (U k = 0; k < 2; ++k) {
            Side& side = sides[k];
            if (!side.active) continue;
            bool unit = (k == 0 ? (p.flags & FlagSUnit) : (p.flags & FlagRUnit)) != 0;
            if (k == 1 && sides[0].active && sides[0].tracker == side.tracker) {
                expectedCount[1] = expectedCount[0];
                if (sides[0].word == side.word) simulated[1] = simulated[0];
            }
            if (!unit) continue;
            U bit = 1u << (side.key & 31);
            const bool priorSameKey = k == 1 && sides[0].active && sides[0].tracker == side.tracker &&
                sides[0].key == side.key && appended[0];
            if (!side.seen && !priorSameKey) {
                simulated[k] |= bit; appended[k] = true; ++expectedCount[k];
                Bump(PredictedTrackerAppends);
                if (k == 0 && sides[1].active && sides[1].tracker == side.tracker) {
                    expectedCount[1] = expectedCount[0];
                    if (sides[1].word == side.word) simulated[1] = simulated[0];
                }
            }
        }
        for (U k = 0; k < 2; ++k) {
            Side& side = sides[k];
            if (!side.active) continue;
            bool shared = sides[0].active && sides[1].active && sides[0].tracker == sides[1].tracker;
            U finalCount = shared ? expectedCount[1] : expectedCount[k];
            U finalWord = (shared && sides[0].word == sides[1].word) ? simulated[1] : simulated[k];
            if (L<U>(side.word, 0) != finalWord || L<U>(side.tracker, 0x2024 + 8) != finalCount) miss |= MissTracker;
            if (appended[k]) {
                U data = L<U>(side.tracker, 0x2024 + 0xc);
                U position = (shared && k == 0 && appended[1]) ? finalCount - 2 : finalCount - 1;
                if (L<uint16_t>(data, position * 2) != static_cast<uint16_t>(side.key)) miss |= MissTracker;
            }
            bool distance = (k == 0 ? (p.flags & FlagDistR) : (p.flags & FlagDistS)) != 0;
            bool pairEvent = diff && appended[k] && distance;
            B fiveEc = L<B>(side.a, 0x5ec);
            if (pairEvent ? fiveEc != 1 : fiveEc != side.fiveEc) miss |= MissPair;
            if (!shared) {
                U pairs = L<U>(side.tracker, 8), data = L<U>(side.tracker, 0xc);
                if (!pairEvent) { if (pairs != side.pairs) miss |= MissPair; }
                else if (side.slot != 0xffffffffu) {
                    if (pairs != side.pairs || L<U>(data, side.slot * 12 + 4) != side.slotCount + 1) miss |= MissPair;
                } else if (pairs != side.pairs + 1 || L<U>(data, side.pairs * 12) != side.unit ||
                           L<U>(data, side.pairs * 12 + 4) != 1 || L<U>(data, side.pairs * 12 + 8) != 0) miss |= MissPair;
            }
        }
        B after13R = L<B>(r, 0x13c), after13S = L<B>(s, 0x13c);
        U avoidCount = L<U>(st.avoid, 0x14), avoided = avoidCount - avoidQueued;
        if (p.kind == KindPort) {
            if (before13R) Bump(Unobservable13C);
            else if ((after13R == 1) != ((p.flags & FlagWriteR) != 0) || after13R > 1) miss |= MissWriteR;
            if (before13S) Bump(Unobservable13C);
            else if ((after13S == 1) != ((p.flags & FlagWriteS) != 0) || after13S > 1) miss |= MissWriteS;
            U expected = (p.flags & FlagAvoid) ? 1u : 0u;
            if (avoided != expected) miss |= MissAvoid;
            else if (expected) {
                U entry = L<U>(L<U>(st.avoid, 0x18), (avoidCount - 1) * 4);
                if (L<U>(entry, 0) != r || L<U>(entry, 4) != s) miss |= MissAvoid;
            }
        } else {
            if ((!before13R && after13R) || (!before13S && after13S)) Bump(OwnerWrites13C);
            Bump(OwnerAvoidCalls, avoided);
            if (st.combat) Bump(CombatQueueAppends, L<U>(st.combat, 0x14) - combatQueued);
        }
        Bump(AvoidCalls, avoided);
    } __except (EXCEPTION_EXECUTE_HANDLER) { miss |= MissTracker; }
    if (miss) {
        if (miss & MissWriteR) Bump(MismatchWriteR);
        if (miss & MissWriteS) Bump(MismatchWriteS);
        if (miss & MissAvoid) Bump(MismatchAvoid);
        if (miss & MissTracker) Bump(MismatchTracker);
        if (miss & MissPair) Bump(MismatchContactPair);
        Mismatch(index, miss, r, s);
    }
    return true;
}
namespace {
void PublishTail(const Stage& st, const Plan& p, void* rp, void* sp,U& native_callbacks) {
    if (p.flags & FlagWriteR) static_cast<volatile B*>(rp)[0x13c] = 1;
    if (p.flags & FlagWriteS) static_cast<volatile B*>(sp)[0x13c] = 1;
    if (p.flags & FlagAvoid) {
        using Slot = U (__thiscall*)(void*, void*, void*);
        ++native_callbacks;
        reinterpret_cast<Slot>(L<U>(L<U>(st.avoid, 0), 0x14))(reinterpret_cast<void*>(st.avoid), rp, sp);
        if (st.ownedArithmetic) kntwr_battle::EstablishBattleFp();
    }
}
bool PublishPlan(const Stage& st, const Plan& p, void* rp, void* sp, bool trackers,U& native_callbacks) {
    __try {
        if (trackers && p.trackerR && (p.flags & FlagSUnit)) {
            if (Track(p.trackerR, p.keyS,native_callbacks)) Bump(TrackerReplays);
            if (st.ownedArithmetic) kntwr_battle::EstablishBattleFp();
        }
        if (trackers && p.trackerS && (p.flags & FlagRUnit)) {
            if (Track(p.trackerS, p.keyR,native_callbacks)) Bump(TrackerReplays);
            if (st.ownedArithmetic) kntwr_battle::EstablishBattleFp();
        }
        PublishTail(st,p,rp,sp,native_callbacks);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (st.ownedArithmetic) kntwr_battle::EstablishBattleFp();
        Bump(ReplayFaults); return false;
    }
    Bump(Replays);
    return true;
}
U OwnerObject(const Stage& st,U slot, U self) {
    using Get = U (__thiscall*)(void*);
    ++*st.replayNativeCallbacks;
    const U value = reinterpret_cast<Get>(slot)(reinterpret_cast<void*>(self));
    kntwr_battle::EstablishBattleFp();
    return value;
}
bool RelationshipFallback(const Stage& st,U r) {
    const U owner = OwnerObject(st,L<U>(L<U>(r, 0), 0x9c), r);
    if (!owner) return false;
    const U count = L<U>(owner, 0x66c), items = L<U>(owner, 0x670);
    for (U i = 0; i < count; ++i) if (L<B>(L<U>(items, i * 4), 0xec) == 1) return false;
    return true;
}
// 0x62F750: unit membership and slot/owner virtuals are ordered capabilities. All
// direction/projection/oriented-radius decisions stay on the selected SSE2 backend.
bool OwnedRelationship(const Stage& st, U r, U s) {
    const U unit = L<U>(r, 0x1f0);
    if (!unit) return RelationshipFallback(st,r);
    using Membership = B (__thiscall*)(void*, void*, void*);
    ++*st.replayNativeCallbacks;
    const U member = reinterpret_cast<Membership>(Va(0x535af0))(reinterpret_cast<void*>(unit + 0xa80),
        reinterpret_cast<void*>(r), reinterpret_cast<void*>(s));
    kntwr_battle::EstablishBattleFp();
    if (member != 1) return RelationshipFallback(st,r);
    const float rx = L<float>(r, 0x48), rz = L<float>(r, 0x50);
    const float sx = L<float>(s, 0x48), sz = L<float>(s, 0x50);
    float vx, vz, reach;
    U slot = 0;
    if (L<B>(r, 0x35b) == 1 && L<B>(r, 0x2e4) == 0) {
        const U node = OwnerObject(st,Va(0x7ff390), r + 0x2cc);
        slot = OwnerObject(st,L<U>(L<U>(node, 0), 0x3c), node);
        if (!slot) slot = OwnerObject(st,L<U>(L<U>(node, 0), 0x40), node);
    }
    if (slot) {
        const port::XZ q = port::SlotPosition(slot);
        vx = Sub(q.x, rx); vz = Sub(q.z, rz); reach = L<float>(slot, 0x20);
    } else if (!L<B>(r, 0x117)) {
        const port::XZ q = port::SlotPosition(r + 0x160);
        vx = Sub(q.x, rx); vz = Sub(q.z, rz); reach = L<float>(r, 0x148);
    } else {
        if (!port::Gate(r)) return RelationshipFallback(st,r);
        const U heading = L<uint16_t>(r, 0x64);
        vx = L<float>(Va(0x176cff8), heading * 8); vz = L<float>(Va(0x176cffc), heading * 8);
        reach = L<float>(r, 0x148);
    }
    bool supported = true;
    if (StubResult(st, L<U>(L<U>(r, 0), 0xf0), r, supported) == 1 &&
        StubResult(st, L<U>(L<U>(s, 0), 0xf0), s, supported) == 0) return true;
    float svx = L<float>(Va(0x14d0848), 0), svz = L<float>(Va(0x14d084c), 0), sreach = 0;
    bool sgate = false;
    if (!L<B>(s, 0x117)) {
        sgate = true;
        const port::XZ q = port::SlotPosition(s + 0x160);
        svx = Sub(q.x, sx); svz = Sub(q.z, sz); sreach = L<float>(s, 0x148);
    } else if (port::Gate(s)) {
        sgate = true;
        const U heading = L<uint16_t>(s, 0x64);
        svx = L<float>(Va(0x176cff8), heading * 8); svz = L<float>(Va(0x176cffc), heading * 8);
        sreach = L<float>(s, 0x148);
    }
    const float dx = Sub(rx, sx), dz = Sub(rz, sz);
    if (!Greater(Add(Mul(vx, dx), Mul(vz, dz)), 0) &&
        StubResult(st, L<U>(L<U>(r, 0), 0xf0), r, supported) != 1) {
        // The native projection is onto the forward ray, not a clamped segment.
        const float qx = Sub(Add(rx, vx), rx), qz = Sub(Add(rz, vz), rz);
        const float length = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(Add(Mul(qx, qx), Mul(qz, qz)))));
        float t = 0;
        if (Greater(length, 0)) {
            const float inverse = _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(st.one), _mm_set_ss(length)));
            t = Add(Mul(Mul(inverse, qx), Mul(inverse, Sub(sx, rx))),
                    Mul(Mul(inverse, qz), Mul(inverse, Sub(sz, rz))));
            if (Greater(0, t)) t = 0;
        }
        const float ax = Sub(sx, Add(rx, Mul(t, qx))), az = Sub(sz, Add(rz, Mul(t, qz)));
        const float rr = L<float>(r, 0x58), rs = L<float>(s, 0x58), sum = Add(rr, rs);
        float threshold = Mul(sum, sum);
        const U shapeR = L<U>(r, 0x60), shapeS = L<U>(s, 0x60);
        if (shapeR || shapeS) {
            const U angle = OwnedAngle(ax, az);
            // 62FBA4 stores the quantized angle in [esp+2c]; 62FC15 subtracts that
            // same value for R's shape (index zero). Preserve this native quirk.
            ShapeThresholdAngle(L<uint16_t>(Va(0x14d0650), 0), threshold, shapeR, shapeS,
                angle, rr, rs, angle, L<uint16_t>(s, 0x64));
        }
        if (!Greater(Add(Mul(ax, ax), Mul(az, az)), threshold)) return RelationshipFallback(st,r);
    }
    if (!sgate || GreaterEqual(0, Add(Mul(svx, dx), Mul(svz, dz))) || GreaterEqual(reach, sreach)) return true;
    return RelationshipFallback(st,r);
}
bool RebindOwnedStage(Stage& live, U model) {
    if (!model) return false;
    live.model = model; live.avoid = L<U>(model, 0xcc); live.combat = L<U>(model, 0xc8);
    if (!live.avoid) return false;
    live.avoidBits = L<U>(live.avoid, 0x90);
    if (!live.avoidBits || !L<U>(live.avoid, 0) || !L<U>(L<U>(live.avoid, 0), 0x14)) return false;
    live.avoidSerialCap = ResidentAddress(live.avoidBits) || EnlargedBitset(live.avoidBits,live.replayNativeCallbacks)
        ? kAvoidSerialCap : kStockAvoidSerialCap;
    const U manager = L<U>(model, 0xb0);
    return !manager || L<U>(manager, 0x1f0) <= kAvoidSerialCap;
}
// Only Replay grants virtual execution. Worker Predict merely identifies an owner continuation.
// Rebind/replan before any tracker/agent/queue effect; never switch to the old contact algorithm.
bool ReplayOwnedContinuation(const Stage& entry, U r, U s, Original original, void* context,U& native_callbacks) {
    __try {
        if (L<U>(L<U>(s, 0), 0x44) != entry.thunk44 || L<U>(L<U>(r, 0), 0x40) != entry.callback40) {
            if (ResidentAddress(entry.avoidBits) &&
                !ResidentBinding(entry.avoidBits, entry.model, entry.avoid, entry.combat)) return false;
            Bump(OwnerCallbacks);
            ++native_callbacks;
            const bool ok = original(context, reinterpret_cast<void*>(s), reinterpret_cast<void*>(r));
            kntwr_battle::EstablishBattleFp();
            return ok;
        }
        Stage live = entry;
        live.replayNativeCallbacks = &native_callbacks;
        if (ResidentAddress(entry.avoidBits)) {
            // A continuation may replan against changed bits, never against a new slot or model.
            if (!ContactSerialsFit(live, r, s, nullptr, &native_callbacks) ||
                !L<U>(live.avoid, 0) || !L<U>(L<U>(live.avoid, 0), 0x14)) return false;
        } else if (!RebindOwnedStage(live, L<U>(L<U>(r, 0x28), 8)) ||
            !ContactSerialsFit(live, r, s, nullptr, &native_callbacks)) return false;
        live.ownerCapabilities = true;
        const bool different = L<U>(r, 0x44) != L<U>(s, 0x44);
        if (different && !live.combat) return false;
        Plan fresh{};
        if (!different) {
            // Trackers precede opaque predicate virtuals in 0x64CAD0.
            U tr = L<U>(r, 0x388), ts = L<U>(s, 0x388);
            if (tr && L<U>(s, 0x1f0)) { if (Track(tr + 0x74c, L<U>(s, 0x2c),native_callbacks)) Bump(TrackerReplays); kntwr_battle::EstablishBattleFp(); }
            if (ts && L<U>(r, 0x1f0)) { if (Track(ts + 0x74c, L<U>(r, 0x2c),native_callbacks)) Bump(TrackerReplays); kntwr_battle::EstablishBattleFp(); }
        } else {
            // Ordered tracker/unit-pair append and shared combat-witness capabilities.
            using Tracker = void (__thiscall*)(void*, void*, void*);
            U tr = L<U>(r, 0x388), ts = L<U>(s, 0x388);
            if (tr) { ++native_callbacks; reinterpret_cast<Tracker>(Va(0x52edb0))(reinterpret_cast<void*>(tr + 0x74c), reinterpret_cast<void*>(r), reinterpret_cast<void*>(s)); kntwr_battle::EstablishBattleFp(); }
            if (ts) { ++native_callbacks; reinterpret_cast<Tracker>(Va(0x52edb0))(reinterpret_cast<void*>(ts + 0x74c), reinterpret_cast<void*>(s), reinterpret_cast<void*>(r)); kntwr_battle::EstablishBattleFp(); }
            using Witness = B (__thiscall*)(void*, void*, void*);
            ++native_callbacks;
            const U combat = reinterpret_cast<Witness>(Va(0x664100))(reinterpret_cast<void*>(live.combat), reinterpret_cast<void*>(r), reinterpret_cast<void*>(s));
            kntwr_battle::EstablishBattleFp();
            if (combat == 1) {
                using Queue = void (__thiscall*)(void*, void*, void*);
                ++native_callbacks;
                reinterpret_cast<Queue>(Va(0x629240))(reinterpret_cast<void*>(live.combat), reinterpret_cast<void*>(r), reinterpret_cast<void*>(s));
                kntwr_battle::EstablishBattleFp(); Bump(Replays); return true;
            }
            bool supported = true;
            bool sameArm = StubResult(live, L<U>(L<U>(r, 0), 0xec), r, supported) == 1 ||
                StubResult(live, L<U>(L<U>(s, 0), 0xec), s, supported) == 1 ||
                StubResult(live, L<U>(L<U>(r, 0), 0xe8), r, supported) == 1 ||
                StubResult(live, L<U>(L<U>(s, 0), 0xe8), s, supported) == 1;
            if (!sameArm) {
                sameArm = OwnedRelationship(live, r, s) || OwnedRelationship(live, s, r);
            }
            if (!sameArm) { Bump(Replays); return true; }
        }
        PredictDecisions(live, fresh, r, s, 0);
        if (fresh.kind != KindPort) return false;
        return PublishPlan(live, fresh, reinterpret_cast<void*>(r), reinterpret_cast<void*>(s), false,native_callbacks);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        kntwr_battle::EstablishBattleFp(); Bump(ReplayFaults); return false;
    }
}
}
bool BindTracker(Tracker& t, U address, bool full) {
    __try {
        const U capacity = L<U>(address, 0x2028);
        if (L<U>(address, 0x202c) > capacity || (capacity && !L<U>(address, 0x2030))) return false;
        t.address = address;
        t.bank = full ? &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(address + 0x20)) : nullptr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool TrackKey(const Tracker& tracker, U serial, U& appends) {
    __try {
        U callbacks = 0;
        if (TrackBound(tracker.address, serial, tracker.bank, callbacks)) ++appends;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool ReplayRemainder(const Stage& st, const Plan& p, void* r, void* s) {
    U callbacks = 0;
    return PublishPlan(st, p, r, s, false, callbacks);
}
void CountBatch(U completed, U appends, U trackerFaults) {
    Bump(Replays, completed);
    Bump(TrackerReplays, appends);
    Bump(ReplayFaults, trackerFaults);
}
static bool AvailabilityMatches(const Stage& st, const Plan& p, U sr, U ss, U cap) {
    const U bits = L<U>(st.avoid, 0x90);
    return bits == st.avoidBits && ManagerBit(bits, sr, cap) == ((p.flags & FlagBitR) ? 1u : 0u) &&
        ManagerBit(bits, ss, cap) == ((p.flags & FlagBitS) ? 1u : 0u);
}
bool CanValidateOnWorkers(const Stage& st) {
    return !st.ownedArithmetic && (st.avoidSerialCap == kStockAvoidSerialCap || ResidentAddress(st.avoidBits));
}
bool CanBatch(const Stage& st, const Plan& p, void* rp, void* sp) {
    if (p.kind != KindPort || st.ownedArithmetic) return false;
    const U r = reinterpret_cast<U>(rp), s = reinterpret_cast<U>(sp);
    if (!ContactSerialsFit(st, r, s, &p)) return false;
    // The pinned 629140 -> 629240 queue only reads availability. Any other
    // callback, including stale-plan recovery, must see the drained prefix.
    __try {
        if ((p.flags & FlagAvoid) && L<U>(L<U>(st.avoid, 0), 0x14) != Va(0x629140)) return false;
        return !(p.flags & FlagUsedAvail) ||
            AvailabilityMatches(st, p, L<U>(r, 0x2c), L<U>(s, 0x2c), st.avoidSerialCap);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// 6641C1 -> 67976A returns false before the owner walk when R+EC is the true
// stub. The very next test at 64CB4B picks the ordinary LAND decision arm.
void PredictEnemyArm(const Stage& st, Plan& p, void* rp, void* sp) {
    __try {
        const U r=reinterpret_cast<U>(rp),s=reinterpret_cast<U>(sp);
        if (st.ownedArithmetic || !st.combat || L<U>(L<U>(r,0),0xec)!=st.stubTrue ||
            L<U>(st.model,0xc8)!=st.combat || L<U>(st.model,0xcc)!=st.avoid ||
            L<U>(Va(0x664100),0)!=0x8b575653 || L<U>(st.combat,0x90)!=st.avoidBits ||
            !L<U>(st.combat,4) || L<U>(L<U>(st.combat,4),8)!=st.model) return;
        Plan arm=p;
        PredictDecisions(st,arm,r,s,p.flags);
        if (arm.kind==KindPort) p.flags=arm.flags|FlagEnemyArm;
    } __except (EXCEPTION_EXECUTE_HANDLER) {} // No effects; retain the original owner callback.
}
// The initial, fence-free stream is still inside the same read epoch. BeginStage
// pinned the queue slot, resident allocation and serial ceiling; Predict checked
// both keys and R's model, and sampled the unchanged availability bits. Only
// S's model remains to be proved for a resident bitmap. Never reuse this proof
// after a single owner callback (including an opaque prefix).
static bool OtherModel(const Stage& st, void* other) {
    __try { return L<U>(L<U>(reinterpret_cast<U>(other),0x28),8)==st.model; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
EffectLog LogEffects(const Stage& st,const EffectRow* rows,U count,EffectRun* runs) {
    if (!CanValidateOnWorkers(st)) return {};
    const bool resident=ResidentAddress(st.avoidBits);
    EffectLog log{};
    for (U n=0;n<count;++n) {
        const auto& row=rows[n];
        const Plan& p=*row.plan;
        if (p.kind==KindDiffTeam && (p.flags&FlagEnemyArm)) {
            // An opaque prefix may have changed either soldier since the initial prediction.
            Plan live;
            Predict(st,live,row.r,row.s);
            if (live.kind!=KindDiffTeam) return {};
            PredictEnemyArm(st,live,row.r,row.s);
            if (memcmp(&live,&p,sizeof(p))) return {};
            live.kind=KindPort;
            if (!CanBatch(st,live,row.r,row.s)) return {};
        } else if (st.fold && p.kind==KindPort) {
            if (resident && !OtherModel(st,row.s)) return {};
        } else if (!CanBatch(st,p,row.r,row.s)) return {};
        log.writeR+=(p.flags&FlagWriteR)!=0;
        log.writeS+=(p.flags&FlagWriteS)!=0;
        log.avoid+=(p.flags&FlagAvoid)!=0;
        const U r=(p.flags&FlagSUnit)?p.trackerR:0,s=(p.flags&FlagRUnit)?p.trackerS:0;
        if (!log.runs || runs[log.runs-1].trackerR!=r || runs[log.runs-1].trackerS!=s)
            runs[log.runs++]={r,s,n+1,0,p.flags,false};
        else {
            runs[log.runs-1].end=n+1;
            runs[log.runs-1].flags|=p.flags;
        }
    }
    return log;
}
void TrackRun(const Tracker& left,const Tracker& right,const EffectRow* rows,U count,EffectRun& run,U& appends) {
    const U a=left.address,b=right.address;
    U calls=0;
    __try {
        const U capacityA=a?L<U>(a,0x2028):0,capacityB=b && b!=a?L<U>(b,0x2028):0;
        for (;run.completed<count;++run.completed) {
            // Check both capacities before changing either bitmap. A shared destination
            // needs two free slots. Growth and the dependent suffix stay on the owner.
            if (a) {
                const U used=L<U>(a,0x202c);
                if (used>=capacityA || (a==b && capacityA-used<2)) break;
            }
            if (b && b!=a && L<U>(b,0x202c)>=capacityB) break;
            const Plan& p=*rows[run.completed].plan;
            if (a) appends+=TrackBound<true>(a,p.keyS,left.bank,calls);
            if (b) appends+=TrackBound<true>(b,p.keyR,right.bank,calls);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // A partial row cannot be retried, even if only the visited bit changed.
        run.fault=true;
    }
}
Visit TrackVisit(const Tracker& tracker,U serial,U member,U other) {
    if (!L<U>(other,0x1f0)) return Visit::Done;
    const U host=tracker.address;
    if (L<U>(host,0x202c)>=L<U>(host,0x2028)) return Visit::Original;
    U calls=0;
    if (!TrackBound<true>(host,serial,tracker.bank,calls) || L<U>(member,0x44)==L<U>(other,0x44))
        return Visit::Done;
    Stage stage{};
    stage.two=L<float>(Va(0x1325d14),0);
    return port::TrackerDistance(stage,member,other)?Visit::Unit:Visit::Done;
}
// 52EE68..52EF65. Only a first tracker visit passing the worker distance gate
// reaches the flag and pair vector. Both the slot search and growth need the live prefix.
void PublishUnitPair(U tracker,void* a,void* b) {
    struct Pair { U unit,count,aux; };
    const U unit=L<U>(reinterpret_cast<U>(b),0x1f0);
    static_cast<volatile B*>(a)[0x5ec]=1;
    auto& count=*reinterpret_cast<U*>(tracker+8);
    auto& data=*reinterpret_cast<Pair**>(tracker+12);
    for (U i=0;i<count;++i) if (data[i].unit==unit) { ++data[i].count; return; }
    auto& capacity=*reinterpret_cast<U*>(tracker+4);
    if (count==capacity) {
        using Allocate=Pair* (__cdecl*)(U,U);
        using Release=void (__cdecl*)(Pair*);
        Pair* previous=capacity?data:nullptr;
        capacity=capacity?2*capacity:1;
        data=reinterpret_cast<Allocate>(Va(0x445a50))(capacity,0);
        if (count) memcpy(data,previous,count*sizeof(Pair));
        if (previous) reinterpret_cast<Release>(Va(0xff7ef0))(previous);
    }
    data[count]={unit,1,0};
    ++count;
}
bool ApplyEffects(const Stage& st,const EffectRow* rows,const EffectRun* runs,const EffectLog& log,bool full,U& ops,U& tails) {
    U next=0,appends=0,faults=0,calls=0;
    for (U k=0;k<log.runs;++k) {
        const EffectRun& run=runs[k];
        const U a=run.trackerR,b=run.trackerS;
        ops+=(run.end-next)*(U(a!=0)+U(b!=0));
        const U published=next+run.completed;
        if (run.flags&(FlagWriteR|FlagWriteS|FlagAvoid)) {
            for (;next<published;++next) {
                const auto& row=rows[next];
                if (!(row.plan->flags&(FlagWriteR|FlagWriteS|FlagAvoid))) continue;
                ++tails;
                __try { PublishTail(st,*row.plan,row.r,row.s,calls); }
                __except (EXCEPTION_EXECUTE_HANDLER) { ++faults; }
            }
        } else next=published;
        if (run.fault) { ++next; ++faults; }
        // Resolve TLS banks on the owner only. The bitmap, its touched list and any
        // allocation are consumed R then S, including when both sides share a host.
        while (next<run.end) {
            __try {
                auto* left=full && a ? &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(a+0x20)) : nullptr;
                auto* right=b==a ? left : full && b ? &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(b+0x20)) : nullptr;
                for (;next<run.end;++next) {
                    const auto& row=rows[next];
                    const Plan& p=*row.plan;
                    if (a && TrackBound<true>(a,p.keyS,left,calls)) {
                        ++appends;
                        if (p.flags&FlagDistR) PublishUnitPair(a,row.r,row.s);
                    }
                    if (b && TrackBound<true>(b,p.keyR,right,calls)) {
                        ++appends;
                        if (p.flags&FlagDistS) PublishUnitPair(b,row.s,row.r);
                    }
                    if (p.flags&(FlagWriteR|FlagWriteS|FlagAvoid)) {
                        ++tails;
                        PublishTail(st,p,row.r,row.s,calls);
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                ++next; ++faults; // A side may have been published. Never replay this row.
            }
        }
    }
    // Count only admitted log chunks; refused windows take the ordinary row census.
    Bump(Contacts,next); Bump(PortContacts,next);
    Bump(PredictedWriteR,log.writeR); Bump(PredictedWriteS,log.writeS); Bump(PredictedAvoid,log.avoid);
    CountBatch(next-faults,appends,faults);
    return !faults;
}
bool Replay(const Stage& st, const Plan& p, void* rp, void* sp, Original original, void* context,U& native_callbacks) {
    native_callbacks = 0;
    if (st.ownedArithmetic && (st.callback40 != Va(0x64cad0) || st.thunk44 != Va(0x64cc70))) return false;
    U r = static_cast<U>(reinterpret_cast<uintptr_t>(rp)), s = static_cast<U>(reinterpret_cast<uintptr_t>(sp));
    if (st.ownedArithmetic && p.kind != KindPort) return ReplayOwnedContinuation(st, r, s, original, context,native_callbacks);
    if (st.ownedArithmetic && !ResidentAddress(st.avoidBits) && (L<U>(L<U>(r, 0x28), 8) != st.model ||
        L<U>(st.model, 0xcc) != st.avoid || L<U>(st.model, 0xc8) != st.combat))
        return ReplayOwnedContinuation(st, r, s, original, context,native_callbacks);
    if (p.kind == KindSerialOutOfBounds) return false;
    if (!ContactSerialsFit(st, r, s, &p, &native_callbacks)) return false;
    if (p.kind != KindPort) { Bump(OwnerCallbacks); ++native_callbacks; return original(context, sp, rp); }
    // Only the unselected legacy path may reuse the old body for a stale plan.
    // Selected replay rebinds/replans before effects; no out-of-contract native write is permitted.
    if (p.flags & FlagUsedAvail) {
        U cap = st.avoidSerialCap ? st.avoidSerialCap : kStockAvoidSerialCap;
        U sr = L<U>(r, 0x2c), ss = L<U>(s, 0x2c);
        if (sr >= cap || ss >= cap) return false;
        if (!AvailabilityMatches(st, p, sr, ss, cap)) {
            Bump(ReplayRevalidated);
            if (st.ownedArithmetic) return ReplayOwnedContinuation(st, r, s, original, context,native_callbacks);
            Bump(OwnerCallbacks); ++native_callbacks; return original(context, sp, rp);
        }
    }
    return PublishPlan(st, p, rp, sp, true,native_callbacks);
}
void Sample(U out[WordCount]) {
    for (U i = 0; i < WordCount; ++i) out[i] = words[i].load(std::memory_order_relaxed);
}
}
#pragma float_control(pop)
