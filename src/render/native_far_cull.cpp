#include "native_far_cull.h"
#include "../core/kntwr_entry_patch.h"
#include <cstring>

namespace kntwr_far_cull {
#ifdef KNTWR_FAR_CULL_ORACLE
bool failSecondSwap;
void (*park)();
#endif
namespace {
static_assert(sizeof(void*) == 4 && Words == 4);
constexpr U Base = 0x400000, Cached = 0x772600, Fresh = 0x7727d8;
U image, imageSize, forcedCache, returnTail, visibleBody, hiddenBody, normalReturn, cleanup;
volatile LONG installed, generation, failures, lastRefusal;

// EBP is 7725D0's frame. Both 789BD0 and BATCH_CALLEE return to the same
// CMP/JNZ sequence. Select its hidden edge for this call only: X+5, X+4 and
// the pose remain native for linked actors, forced refresh and later cameras.
__declspec(naked) void RedirectDraw() {
    __asm {
        mov eax, [ebp+4]
        cmp eax, dword ptr [normalReturn]
        je redirect
        // Only the generated copy shares the pinned predicate and cleanup
        // sequence, including its rebased call of the same native 7C4B20.
        cmp dword ptr [eax], 01057e80h
        jne done
        cmp word ptr [eax+4], 0850fh
        jne done
        cmp dword ptr [eax+6], 060eh
        jne done
        cmp dword ptr [eax+618h], 0a024b4ffh
        jne done
        cmp dword ptr [eax+61ch], 08b000000h
        jne done
        cmp word ptr [eax+620h], 056cbh
        jne done
        cmp byte ptr [eax+622h], 0e8h
        jne done
        add eax, [eax+623h]
        add eax, 627h
        cmp eax, dword ptr [cleanup]
        jne done
    redirect:
        // 78A23D consumes EBX/ESI and the unchanged draw stack, not flags.
        add dword ptr [ebp+4], 0618h
#ifdef KNTWR_FAR_CULL_ORACLE
        cmp dword ptr [park], 0
        je done
        call dword ptr [park]
#endif
    done:
        ret
    }
}

// Native TEST DL,DL immediately precedes this JZ. [ESP+10] holds the scalar
// sum from 772789..7727BC, even when the optional viewing cone was skipped.
// For nonnegative IEEE-754 bits, 1400^2 < d^2 < +infinity excludes all NaNs.
// Keep doing the native pose work: the early hidden tail would clear X+18.
__declspec(naked) void FreshGate() {
    __asm {
        jz hidden
        cmp dword ptr [esp+10h], 049ef4200h
        jbe proceed
        cmp dword ptr [esp+10h], 07f800000h
        jae proceed
        cmp byte ptr [ebp+14h], 0
        jne proceed
        push eax
        call RedirectDraw
        pop eax
    proceed:
        test dl, dl
        jmp dword ptr [visibleBody]
    hidden:
        jmp dword ptr [hiddenBody]
    }
}

// A normal cache hit skips all native distance math, including after a forced
// pose. Replay only its three scalar deltas, in native order, with this eye.
__declspec(naked) void CachedGate() {
    __asm {
        test al, al
        jnz forced
        cmp byte ptr [esi+5], 1
        jne finish
        push eax
        sub esp, 40
        movups [esp+8], xmm0
        movups [esp+24], xmm1
        stmxcsr [esp]
        mov eax, [esp]
        or eax, 01f80h
        mov [esp+4], eax
        ldmxcsr [esp+4]
        mov eax, [ebp+1ch]
        movss xmm0, [esi+0ach]
        subss xmm0, [eax+4]
        mulss xmm0, xmm0
        movss xmm1, [esi+0a8h]
        subss xmm1, [eax]
        mulss xmm1, xmm1
        addss xmm0, xmm1
        movss xmm1, [esi+0b0h]
        subss xmm1, [eax+8]
        mulss xmm1, xmm1
        addss xmm0, xmm1
        movd eax, xmm0
        cmp eax, 049ef4200h
        jbe restore
        cmp eax, 07f800000h
        jae restore
        call RedirectDraw
    restore:
        ldmxcsr [esp]
        movups xmm0, [esp+8]
        movups xmm1, [esp+24]
        add esp, 40
        pop eax
    finish:
        test al, al
        jmp dword ptr [returnTail]
    forced:
        jmp dword ptr [forcedCache]
    }
}

// Normalize exactly the PE HIGHLOW operands before comparing stock FNV-1a.
struct Pin { U va, size; uint64_t hash; uint16_t words[16]; };
constexpr Pin pins[] = {
    {0x7725d0,0x575,0x28a01707a098b8b6ull,{0x1f4,0x2e2,0x411,0x45f,0x4ee}},
    {0x752a20,0x179,0xb4a9871f9dd275c1ull,{0x17,0x66,0x8e}},
    {0x76dbc0,0x3f,0x9472352a1877f5baull,{0x2b}},
    {0x78c440,0xbc,0x4f6b19e4cb455edaull,{0x60,0x71}},
    {0x78c020,0x6a,0x12adc4471b63e062ull,{0x31,0x3d}},
    {0x7911e0,0xd0,0x19627d47d8eb7ce3ull,{0x4b,0x60}},
    {0x789bd0,0x9f6,0x0b858ccad5d8299bull,{0x119,0x226,0x37a,0x48e,0x5cc,0x6c8,0x746,0x78b,0x7ab,
        0x86b,0x8b8,0x8d8,0x934,0x981,0x9a1}},
    {0x7c4b20,0xcb,0x0b0b4d3ce19088cbull,{0x69}}
};
U Authenticate(U delta) {
    U at = 0;
    __try {
        for (const Pin& pin : pins) {
            at = pin.va;
            const auto* p = reinterpret_cast<const uint8_t*>(delta + at);
            const auto* next = pin.words;
            uint64_t hash = 0xcbf29ce484222325ull;
            for (U i = 0; i < pin.size;) {
                if (i == *next) {
                    U word;
                    std::memcpy(&word, p + i, 4);
                    word -= delta;
                    for (U j = 0; j < 4; ++j) hash = (hash ^ static_cast<uint8_t>(word >> (8*j))) * 0x100000001b3ull;
                    ++next;
                    i += 4;
                } else hash = (hash ^ p[i++]) * 0x100000001b3ull;
            }
            if (hash != pin.hash) return at;
        }
    } __except(GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return at; }
    return 0;
}

struct Patch {
    U va;
    LONG64* address;
    LONG64 original, routed;
    bool owned;
};
Patch patches[2];
DWORD protection;
bool flush;
void Prepare(Patch& patch, U va, uint64_t original, U hook) {
    const U address = image - Base + va;
    const uint64_t jump = 0xe9ull | (uint64_t(hook - (address + 5)) << 8);
    patch = {va, reinterpret_cast<LONG64*>(address), static_cast<LONG64>(original),
             static_cast<LONG64>((original & 0xffffff0000000000ull) | jump), false};
}
// Both aligned CAS windows live on the same page. Keep failed restoration
// obligations until a later Remove, even when no branch remains installed.
constexpr U Span = Fresh + 8 - Cached;
U Finish() {
    DWORD ignored;
    void* start = patches[0].address;
    if (flush && FlushInstructionCache(GetCurrentProcess(), start, Span)) flush = false;
    if (protection && VirtualProtect(start, Span, protection, &ignored)) protection = 0;
    return flush || protection ? Cached : 0;
}
bool Exchange(Patch& p, bool enable) {
    const LONG64 from = enable ? p.original : p.routed, to = enable ? p.routed : p.original;
    if (InterlockedCompareExchange64(p.address, to, from) != from) return false;
    p.owned = enable;
    flush = true;
    return true;
}
U Swap(bool enable) {
    kntwr_entry_patch::FrozenThreads peers;
    // Only the cache window displaces two instructions (TEST and JZ).
    if (!peers.Freeze(image - Base + Cached, 8, {})) return ERROR_BUSY;
    MEMORY_BASIC_INFORMATION m{};
    void* start = patches[0].address;
    if (!VirtualQuery(start, &m, sizeof(m)) || m.State != MEM_COMMIT || (m.Protect & PAGE_GUARD) ||
        !(m.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
        m.AllocationBase != reinterpret_cast<void*>(image)) return Cached;
    for (const Patch& p : patches) {
        if (!enable && !p.owned) continue;
        if (*p.address != (enable ? p.original : p.routed)) return p.va;
    }
    if (enable) if (const U reason = Authenticate(image - Base)) return reason;
    DWORD old;
    if (!VirtualProtect(start, Span, PAGE_EXECUTE_READWRITE, &old)) return Cached;
    if (!protection) protection = old;
    U error = 0;
    const bool swapFirst = enable || patches[0].owned;
    for (Patch& p : patches) {
        if (!enable && !p.owned) continue;
#ifdef KNTWR_FAR_CULL_ORACLE
        if (failSecondSwap && p.va == Fresh) error = Fresh;
#endif
        if (error || !Exchange(p, enable)) {
            error = p.va;
            if (swapFirst && &p == &patches[1] && !Exchange(patches[0], !enable)) error = Cached;
            break;
        }
    }
    installed = patches[0].owned || patches[1].owned;
    if (const U pending = Finish()) return pending;
    return error;
}
U Complete(U error) {
    if (error && error != ERROR_BUSY) { ++failures; lastRefusal = error; }
    InterlockedIncrement(&generation);
    return error;
}
} // namespace

U Install(U base, U size) {
    InterlockedIncrement(&generation);
    if (!base || (base & 0xfff) || size < 0x7c4beb - Base || size > UINT32_MAX - base ||
        (image && (base != image || size != imageSize)) || installed || flush || protection)
        return Complete(ERROR_INVALID_PARAMETER);
    // A nonstandard return is incompatible with a protected shadow stack.
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY policy{};
    if (GetProcessMitigationPolicy(GetCurrentProcess(), ProcessUserShadowStackPolicy, &policy, sizeof(policy))) {
        if (policy.EnableUserShadowStack) return Complete(ERROR_NOT_SUPPORTED);
    } else if (const DWORD error = GetLastError(); error != ERROR_INVALID_PARAMETER) {
        return Complete(error);
    }
    // Hooks may resume after removal. Their continuations never move or expire.
    if (!image) {
        image = base; imageSize = size;
        const U delta = base - Base;
        forcedCache = delta + 0x772608; returnTail = delta + 0x772b37;
        visibleBody = delta + 0x7727de; hiddenBody = delta + 0x772b27;
        normalReturn = delta + 0x789c25; cleanup = delta + 0x7c4b20;
        Prepare(patches[0], Cached, 0x0000052f840fc084ull, reinterpret_cast<U>(&CachedGate));
        Prepare(patches[1], Fresh, 0xf98300000349840full, reinterpret_cast<U>(&FreshGate));
    }
    U error = Swap(true);
    if (error && installed) if (const U rollback = Swap(false)) error = rollback;
    return Complete(error);
}
U Remove() {
    InterlockedIncrement(&generation);
    return Complete(installed ? Swap(false) : Finish());
}
void Snapshot(volatile U* out) {
    for (;;) {
        const LONG before = generation;
        if (before & 1) { YieldProcessor(); continue; }
        const U mask = installed, errors = failures, reason = lastRefusal;
        if (generation != before) continue;
        out[Version] = 2; out[Installed] = mask;
        out[Failures] = errors; out[LastRefusal] = reason;
        return;
    }
}
} // namespace kntwr_far_cull
