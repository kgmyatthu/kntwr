#include "native_actor_frame.h"
#include "../core/kntwr_entry_patch.h"
#include <initializer_list>

namespace kntwr_actor_frame {
namespace {
static_assert(sizeof(void*) == 4 && Words == 8);
constexpr U Base = 0x400000, Call = 0x78bf70, Body = 0x79ff50, Scalar = 0x7a0434;
constexpr U SlotA = 0x1340f60, SlotB = 0x1340f88, Constraint = 0x74e080;
U image, imageSize, original, scalarTail, ropeOriginal, seamVector, angleFactor, duration, timeLimit;
const U one = 0x3f800000;
volatile LONG installed, failures, lastRefusal, generation;

// Each thread owns a cache line for the life of the pinned DLL. No interlocked
// operation per actor, nor any ownership to release on callback, SEH or restart.
struct alignas(64) Stripe { volatile U count[4]; };
constexpr LONG StripeCount = 256;
Stripe stripes[StripeCount];
volatile LONG nextStripe, overflow[4];
__declspec(thread) Stripe* mine;
__declspec(noinline) void __fastcall Count(U index) {
    if (!mine) {
        const LONG slot = InterlockedIncrement(&nextStripe);
        mine = slot > 0 && slot <= StripeCount ? stripes + slot - 1 : stripes + StripeCount;
    }
    if (mine == stripes + StripeCount) InterlockedIncrement(overflow + index);
    else ++mine->count[index];
}

// Only the stock task's 78BF70 call, not the prepared publication path. The
// task owns this registration through the 708A9B join. The ordinary branch of
// 76C580 is a pure zero return; 8175B0 is the two-tick test below. Until the
// virtual at 7A0434 there are no other observers on this branch. Publish X and
// the Y prefix directly, staging only inputs the native tail needs *after* the
// callback. Keep its real aligned frame, callbacks, reset, attachment and link
// code, even when a callback re-enters, mutates the agent or rebinds the item.
__declspec(naked) void Publication() {
    __asm {
        test dword ptr [installed], 1
        jz nativeBody
        mov edx, [esp+8]
        mov eax, [edx]
        cmp dword ptr [edx+0ch], 0
        jne stock
        cmp dword ptr [eax+18h], 0
        jne stock
        cmp dword ptr [eax+1d0h], 0
        jne stock
        cmp dword ptr [eax+1b8h], 18h
        je stock
        cmp [ecx+18h], edx
        jne stock
        cmp [ecx+8], eax
        jne stock
        mov eax, [esp+4]
        cmp [ecx+14h], eax
        jne stock

        push ebp
        mov ebp, esp
        and esp, -16
        sub esp, 1b8h
        push esi
        push edi
        mov [esp+2ch], ecx
        xor ecx, ecx
        call Count
        mov edi, [ebp+0ch]
        mov edx, [edi]
        mov [esp+28h], edx
        mov eax, seamVector
        movups xmm7, [eax]
        mov eax, [edx+10h]
        mov [esp+3ch], eax
        movups xmm5, [edx+144h]
        movq xmm6, qword ptr [edx+48h]
        mov eax, [edx+28h]
        mov eax, [eax+8]
        mov eax, [eax+58h]
        sub eax, [edx+9ch]
        cmp eax, 1
        setbe byte ptr [esp+18h]

        // FPATAN -> binary32 -> MULSS -> x87 FISTP, including caller rounding.
        movss xmm1, [edx+8ch]
        movss xmm0, [edx+94h]
        fld dword ptr [edx+8ch]
        fld dword ptr [edx+94h]
        fpatan
        mulss xmm0, xmm0
        mulss xmm1, xmm1
        addss xmm0, xmm1
        sqrtss xmm0, xmm0
        fstp dword ptr [esp+8]
        movss xmm1, [esp+8]
        mov eax, angleFactor
        mulss xmm1, [eax]
        movss [esp+8], xmm1
        fld dword ptr [esp+8]
        fistp dword ptr [esp+17ch]

        // Keep the actual comparisons and 45C180 x87 round trip even for
        // inactive events. Their fade still depends on this frame's time.
        xor ecx, ecx
        movss xmm1, [edx+1e4h]
        cmp byte ptr [edx+30h], 0
        je noEvent
        cmp byte ptr [edx+0a0h], 0
        je noEvent
        movss xmm2, [ebp+10h]
        comiss xmm2, xmm1
        seta cl
    noEvent:
        mov eax, duration
        fld dword ptr [eax]
        xorps xmm3, xmm3
        comiss xmm1, xmm3
        fstp dword ptr [esp+8]
        jbe fadeDone
        mov eax, timeLimit
        movss xmm4, [eax]
        movss xmm2, [ebp+10h]
        comiss xmm4, xmm2
        jbe fadeDone
        movss xmm4, [esp+8]
        comiss xmm4, xmm3
        jbe fadeDone
        subss xmm2, xmm1
        divss xmm2, xmm4
        movss xmm4, dword ptr [one]
        movaps xmm1, xmm4
        subss xmm1, xmm2
        comiss xmm3, xmm1
        ja fadeDone
        minss xmm1, xmm4
        movaps xmm3, xmm1
    fadeDone:
        mov eax, [edx+1b8h]
        mov [edi+4], eax
        mov si, [edx+64h]
        mov [edi+0ah], si
        mov eax, [ebp+8]
        push ebx
        mov ebx, [eax+5ch]
        inc dword ptr [eax+5ch]
        and ebx, 1
        lea ebx, [ebx+ebx*8]
        lea eax, [eax+ebx*4+60h]
        movq qword ptr [eax], xmm6
        mov ebx, [edx+50h]
        mov [eax+8], ebx
        mov byte ptr [eax+10h], 1
        mov ebx, [edx+1b8h]
        mov [eax+14h], ebx
        mov ebx, [edx+1bch]
        mov [eax+18h], ebx
        mov [eax+1ch], cl
        mov ebx, [edx+1c4h]
        mov [eax+20h], ebx
        movss [eax+0ch], xmm3
        mov [eax+12h], si
        pop ebx

        mov esi, [edi+28h]
        inc dword ptr [edi+28h]
        and esi, 1
        imul esi, esi, 68h
        lea ecx, [edi+esi+2ch]
        movhlps xmm1, xmm5
        movq qword ptr [ecx], xmm1
        movss [ecx+8], xmm0
        mov eax, [edx+90h]
        mov [ecx+0ch], eax
        mov ax, [esp+17ch]
        mov [ecx+10h], ax
        movups [ecx+14h], xmm7
        movss [ecx+24h], xmm5

        movq xmm1, qword ptr [edx+1c8h]
        movq qword ptr [esp+14ch], xmm1
        mov eax, [edx+1c0h]
        mov [esp+158h], eax
        mov eax, [edx+148h]
        mov [esp+154h], eax
        mov eax, [edx+154h]
        mov [esp+15ch], eax
        mov eax, [edx+98h]
        mov [esp+160h], eax
        mov al, [edx+0a1h]
        mov [esp+3bh], al
        mov eax, [edx+1e0h]
        mov [esp+14h], eax
        mov byte ptr [esp+13h], 0
        mov dword ptr [esp+6ch], 0
        xorps xmm0, xmm0
        movss xmm0, xmm5
        mov edx, [ebp+8]
        mov ecx, [esp+2ch]
        jmp dword ptr [scalarTail]
    stock:
        push ecx
        mov ecx, 1
        call Count
        pop ecx
    nativeBody:
        jmp dword ptr [original]
    }
}

// 7D5110 dispatches +10 in solver order, including from the rejoin clone's
// IMAGE:7D5570. For a childless rope no other code observes its private
// correction arrays. Fuse 74E080 -> 75E080 -> 75E250 and reuse (scale * delta)
// for both endpoint weights. Keep component order, two divides, and the first
// store before reading the second position again (the endpoints may alias).
__declspec(naked) void Rope() {
    __asm {
        test dword ptr [installed], 2
        jz nativeRope
        cmp dword ptr [ecx+28h], 0
        jne stock
        test dword ptr [ecx+3ch], 80000000h
        jnz stock
        // No stack frame or telemetry write for a slack constraint. Keep
        // both guards before the dot product so fallback does no extra FP.
        mov eax, [ecx+30h]
        mov edx, [ecx+34h]
        mov eax, [eax]
        mov edx, [edx]
        movss xmm1, [edx+0ch]
        movss xmm2, [edx+10h]
        subss xmm2, [eax+10h]
        subss xmm1, [eax+0ch]
        movss xmm0, [edx+14h]
        subss xmm0, [eax+14h]
        movaps xmm3, xmm2
        movaps xmm4, xmm1
        movaps xmm5, xmm0
        mulss xmm3, xmm3
        mulss xmm4, xmm4
        mulss xmm5, xmm5
        addss xmm3, xmm4
        addss xmm3, xmm5
        comiss xmm3, [ecx+3ch]
        ja adjust
        xor eax, eax
        ret 4
    adjust:
        push esi
        push edi
        mov esi, eax
        mov edi, edx
        mov eax, [ecx+30h]
        mov edx, [ecx+34h]

        // Ordered d2 > nonnegative rest squared implies sqrt(d2) > 0.
        sqrtss xmm3, xmm3
        xorps xmm4, xmm4
        comiss xmm3, xmm4
        movss xmm4, [eax+4]
        movss xmm5, [edx+4]
        addss xmm5, xmm4
        divss xmm4, xmm5
        movss xmm5, dword ptr [one]
        subss xmm5, xmm4
        movaps xmm6, xmm3
        subss xmm6, [ecx+38h]
        divss xmm6, xmm3
        mulss xmm1, xmm6
        movaps xmm3, xmm6
        mulss xmm3, xmm2
        mulss xmm6, xmm0
        movaps xmm2, xmm3
        mulss xmm2, xmm5
        movss xmm7, [esi+10h]
        addss xmm7, xmm2
        movaps xmm2, xmm6
        mulss xmm2, xmm5
        movss xmm0, [esi+14h]
        sub esp, 4
        movss [esp], xmm1
        mulss xmm1, xmm5
        addss xmm0, xmm2
        addss xmm1, [esi+0ch]
        unpcklps xmm1, xmm7
        movq qword ptr [esi+0ch], xmm1
        movss [esi+14h], xmm0
        movss xmm1, [esp]
        add esp, 4
        mulss xmm1, xmm4
        mulss xmm3, xmm4
        mulss xmm6, xmm4
        movss xmm0, [edi+0ch]
        subss xmm0, xmm1
        movss xmm1, [edi+10h]
        subss xmm1, xmm3
        movss xmm2, [edi+14h]
        subss xmm2, xmm6
        unpcklps xmm0, xmm1
        movq qword ptr [edi+0ch], xmm0
        movss [edi+14h], xmm2
        mov ecx, 2
        call Count
        pop edi
        pop esi
        xor eax, eax
        ret 4
    stock:
        push ecx
        mov ecx, 3
        call Count
        pop ecx
    nativeRope:
        jmp dword ptr [ropeOriginal]
    }
}

// FNV-1a of the exact PE ranges (44880ec1 and approved overlay 13fcab62
// agree). Subtract only the loader delta at each HIGHLOW operand.
constexpr uint16_t bodyRelocs[] = {
    0xf,0xee,0x228,0x247,0x255,0x300,0x66f,0x678,0x7d1,0x7fa,0xa54,0xa61,0xaa8,0xb74,
    0xd3f,0xda5,0xeaa,0xedf,0xf2b,0x10d3,0x111a,0x11e6,0x13af,0x150f,0x154a,0x1572,0x15a8,0xffff
};
constexpr uint16_t weightRelocs[] = {0x1c,0x23,0xffff};
struct Pin { U va, size; uint64_t hash; const uint16_t* relocs; };
constexpr Pin pins[] = {
    {0x78bf43,75,0xd657038de507f35dull,nullptr}, {Body,5840,0x3b382ab74d88d61eull,bodyRelocs},
    {0x76c580,36,0x891e990c737f882dull,nullptr}, {0x8175b0,30,0x4233c93f6c2ecf51ull,nullptr},
    {0x45c180,4,0xdae78581432898feull,nullptr}, {Constraint,550,0xaf868920988bd5dcull,nullptr},
    {0x75e080,459,0x2ee5941e7379eec2ull,weightRelocs}, {0x75e250,24,0xbad24ea65579dc41ull,nullptr},
    {0x779f68,5,0x51afa79ef550c833ull,nullptr}, {0x7d5707,5,0x9fb44a9e8220b9c7ull,nullptr},
    {0x7d5558,5,0xc8786e53af5f8053ull,nullptr}, {0x7d51d0,25,0x5a603ad832ba7800ull,nullptr}
};
U Authenticate(U delta) {
    U at = 0;
    __try {
        for (const Pin& pin : pins) {
            at = pin.va;
            auto* bytes = reinterpret_cast<const uint8_t*>(delta + at);
            auto* next = pin.relocs;
            uint64_t hash = 0xcbf29ce484222325ull;
            for (U i = 0; i < pin.size;) {
                if (next && i == *next) {
                    U word;
                    memcpy(&word, bytes + i, 4);
                    word -= delta;
                    for (U j = 0; j < 4; ++j) hash = (hash ^ static_cast<uint8_t>(word >> (8*j))) * 0x100000001b3ull;
                    ++next;
                    i += 4;
                } else hash = (hash ^ bytes[i++]) * 0x100000001b3ull;
            }
            if (hash != pin.hash) return at;
        }
        at = 0x1318048;
        if (*reinterpret_cast<const U*>(delta + at) != one) return at;
        at = 0x131a7a4;
        if (*reinterpret_cast<const U*>(delta + at) != 0) return at;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return at; }
    return 0;
}

constexpr LONG64 stockCall = static_cast<LONG64>(0xc5814700013fdbe8ull);
DWORD oldCall, oldSlots;
bool flush;
U Finish() {
    DWORD ignored;
    void* call = reinterpret_cast<void*>(image + Call - Base);
    if (flush && FlushInstructionCache(GetCurrentProcess(), call, 8)) flush = false;
    if (oldSlots && VirtualProtect(reinterpret_cast<void*>(image + SlotA - Base), SlotB - SlotA + 4, oldSlots, &ignored)) oldSlots = 0;
    if (oldCall && VirtualProtect(call, 8, oldCall, &ignored)) oldCall = 0;
    return oldSlots ? SlotA : oldCall || flush ? Call : 0;
}
U Swap(U base, U size, bool enable) {
    const U delta = base - Base;
    auto* call = reinterpret_cast<LONG64*>(delta + Call);
    auto* a = reinterpret_cast<U*>(delta + SlotA);
    auto* b = reinterpret_cast<U*>(delta + SlotB);
    const U native = delta + Constraint, hook = reinterpret_cast<U>(&Rope);
    const U rel = reinterpret_cast<U>(&Publication) - (delta + Call + 5);
    LONG64 routed = stockCall;
    memcpy(reinterpret_cast<uint8_t*>(&routed) + 1, &rel, 4);
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(delta + Call, 5, {})) return Call;
    if (enable) {
        if (const U error = Authenticate(delta)) return error;
    }
    // Both slots occupy one page. Validate all ownership before touching any
    // site. A parked gate always retains the same pinned native continuations.
    MEMORY_BASIC_INFORMATION m{};
    for (U va : {Call, SlotA}) {
        if (!VirtualQuery(reinterpret_cast<void*>(delta + va), &m, sizeof(m)) ||
            m.AllocationBase != reinterpret_cast<void*>(base) || m.State != MEM_COMMIT ||
            (m.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
            (va == Call && !(m.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))) return va;
    }
    if (*call != (enable ? stockCall : routed)) return Call;
    if (*a != (enable ? native : hook)) return SlotA;
    if (*b != (enable ? native : hook)) return SlotB;
    if (!image) {
        image = base; imageSize = size;
        original = delta + Body; scalarTail = delta + Scalar; ropeOriginal = native;
        seamVector = delta + 0x1453780; angleFactor = delta + 0x1325dac;
        duration = delta + 0x150ca7c; timeLimit = delta + 0x1325db4;
    }
    DWORD previous;
    if (!VirtualProtect(call, 8, PAGE_EXECUTE_READWRITE, &previous)) return Call;
    if (!oldCall) oldCall = previous;
    U error = 0;
    if (!VirtualProtect(a, SlotB - SlotA + 4, PAGE_READWRITE, &previous)) error = SlotA;
    else {
        if (!oldSlots) oldSlots = previous;
        const LONG64 from = enable ? stockCall : routed, to = enable ? routed : stockCall;
        if (InterlockedCompareExchange64(call, to, from) != from) error = Call;
        else {
            *a = *b = enable ? hook : native;
            flush = true;
            installed = enable ? 3 : 0;
        }
    }
    if (const U pending = Finish()) return pending;
    return error;
}
U Refuse(U reason) {
    InterlockedIncrement(&failures);
    InterlockedExchange(&lastRefusal, static_cast<LONG>(reason));
    return reason;
}
} // namespace

U Install(U base, U size, U mainTid) {
    InterlockedIncrement(&generation);
    if (!base || !mainTid || (base & 0xfff) || size < 0x150ca80 - Base || size > UINT32_MAX - base ||
        (image && (image != base || imageSize != size)) || installed || flush || oldCall || oldSlots) {
        Refuse(ERROR_INVALID_PARAMETER);
        InterlockedIncrement(&generation);
        return ERROR_INVALID_PARAMETER;
    }
    U error = Swap(base, size, true);
    if (error && installed) {
        if (const U rollback = Swap(base, size, false)) error = rollback;
    }
    if (error) Refuse(error);
    InterlockedIncrement(&generation);
    return error;
}
U Remove() {
    if (!installed && !oldCall && !oldSlots && !flush) return 0;
    InterlockedIncrement(&generation);
    const U error = installed ? Swap(image, imageSize, false) : Finish();
    if (error) Refuse(error);
    InterlockedIncrement(&generation);
    return error;
}
void Snapshot(volatile U* out) {
    for (;;) {
        const LONG before = generation;
        if (before & 1) { YieldProcessor(); continue; }
        U totals[4]{};
        const LONG count = nextStripe;
        for (LONG i = 0; i < count && i < StripeCount; ++i)
            for (U k = 0; k < 4; ++k) totals[k] += stripes[i].count[k];
        const U mask = installed, errors = failures, refusal = lastRefusal;
        for (U k = 0; k < 4; ++k) totals[k] += static_cast<U>(overflow[k]);
        if (generation != before) continue;
        out[Version] = 2;
        out[Installed] = mask;
        for (U k = 0; k < 4; ++k) out[PublicationUses + k] = totals[k];
        out[Failures] = errors;
        out[LastRefusal] = refusal;
        return;
    }
}
} // namespace kntwr_actor_frame
