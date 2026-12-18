#include "native_effect_erase.h"
#include "../core/kntwr_entry_patch.h"
#include <limits.h>

namespace kntwr_effect_erase {
namespace {
static_assert(sizeof(void*) == 4);
constexpr U Base = 0x400000, Window = 0x124b232, Site = 0x124b241, Publish = 0x124b25a;
constexpr U OwnerSize = 0x78;
constexpr LONG Closed = LONG_MIN;
constexpr uint8_t stock[] = {
    0x8b,0x56,0x28,0x8b,0xcd,0x8b,0x46,0x2c,0x8d,0x04,0x90,0x3b,0xe8,0x74,0x19,
    0x8b,0xfb,0x2b,0xfd,0x8b,0x01,0x89,0x04,0x0f,0x83,0xc1,0x04,0x8b,0x56,0x28,
    0x8b,0x46,0x2c,0x8d,0x04,0x90,0x3b,0xc8,0x75,0xeb,
    0x8b,0x4c,0x24,0x10,0x8d,0x42,0xff,0x89,0x46,0x28
};
static_assert(Window + sizeof(stock) == 0x124b264);
U image, imageSize, publish;
bool owned, flush;
DWORD protection;
volatile LONG admission = Closed, generation, installed, attempts, uses, refusals, lastRefusal;
alignas(8) volatile LONG64 shiftedWords;

bool TryShift(U owner, U current, U next, U end) {
    if ((owner & 3) || owner > UINT32_MAX-OwnerSize) return false;
    const auto* header = reinterpret_cast<const U*>(owner);
    const U base = header[0x2c/4], count = header[0x28/4];
    if (((base | current) & 3) || count > (UINT32_MAX-base)/4 || end != base + count*4 ||
        current < base || current >= next || next != current+4 || next >= end ||
        (end > owner && base < owner+OwnerSize)) return false;

    // Only the call-free shift has a stable end. Keep each overlapping word
    // load/store in order; the original code publishes and destroys immediately.
    auto src = reinterpret_cast<volatile U*>(next);
    const auto stop = reinterpret_cast<volatile U*>(end);
    do {
        src[-1] = *src;
    } while (++src != stop);
    return true;
}

__declspec(noinline) bool __cdecl Shift(U owner, U current, U next, U end) {
    LONG active = admission;
    for (;;) {
        if (active < 0) return false;
        const LONG prior = InterlockedCompareExchange(&admission,active+1,active);
        if (prior == active) break;
        active = prior;
    }
    bool used;
    __try {
        used = TryShift(owner,current,next,end);
        // Reserve one publication; Uses or Refusals commits it after the payload.
        InterlockedIncrement(&attempts);
        if (used) {
            InterlockedExchangeAdd64(&shiftedWords,(end-next)/4);
            InterlockedIncrement(&uses);
        } else {
            InterlockedExchange(&lastRefusal,ERROR_INVALID_DATA);
            InterlockedIncrement(&refusals);
        }
    } __finally { InterlockedDecrement(&admission); }
    return used;
}

// Stock already skipped an empty suffix. EAX=end, EDX=count, EBX=current,
// ECX=EBP=next. Neither arm touches the saved receiver at [entry ESP+10h].
__declspec(naked) void Gate() {
    __asm {
        mov edi, eax
        sub edi, ebp
        cmp edi, 4096
        jb replay
        pushad
        mov edi, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        mov ecx, fs:[34h]
        mov [esp+512], ecx
        push eax
        push ebp
        push ebx
        push esi
        call Shift
        add esp, 16
        mov ecx, [esp+512]
        mov fs:[34h], ecx
        fxrstor [esp]
        test al, al
        mov esp, edi
        popad
        jz replay
        mov edi, -4
        mov ecx, eax
        cmp ecx, eax
        jmp dword ptr [publish]

        // The back edge at 124B258 targets 124B245, inside the six displaced
        // bytes. Replay the entire original loop in the pinned DLL.
    replay:
        mov edi, ebx
        sub edi, ebp
    copyWord:
        mov eax, [ecx]
        mov [edi+ecx], eax
        add ecx, 4
        mov edx, [esi+28h]
        mov eax, [esi+2ch]
        lea eax, [eax+edx*4]
        cmp ecx, eax
        jne copyWord
        jmp dword ptr [publish]
    }
}

bool Resident() { return owned || flush || protection; }
U Swap(U base, U size, bool install) {
    if (!install && !Resident()) return 0;
    const U site = base + (Site-Base);
    auto* p = reinterpret_cast<uint8_t*>(site);
    const auto* window = reinterpret_cast<const uint8_t*>(base + (Window-Base));
    const auto* original = stock + (Site-Window);
    uint8_t patch[] = {0xe9,0,0,0,0,0x90}; // MOV EDI,EBX; SUB EDI,EBP; MOV EAX,[ECX]
    const U rel = reinterpret_cast<U>(&Gate)-site-5;
    memcpy(patch+1,&rel,4);

    // A peer anywhere in the original loop can still branch into the patch.
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(site,Publish-Site,{})) return Site;
    MEMORY_BASIC_INFORMATION m{};
    if (!VirtualQuery(window,&m,sizeof(m)) || m.State != MEM_COMMIT ||
        m.AllocationBase != reinterpret_cast<void*>(base) || (m.Protect & PAGE_GUARD) ||
        !(m.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY | PAGE_EXECUTE_READWRITE)) ||
        reinterpret_cast<U>(window)-reinterpret_cast<U>(m.BaseAddress)+sizeof(stock) > m.RegionSize) return Site;
    U refused = 0;
    if (install) {
        if (memcmp(window,stock,sizeof(stock))) return Site;
    } else if (owned) {
        if (!memcmp(p,original,sizeof(patch))) owned = false;
        else if (memcmp(p,patch,sizeof(patch))) refused = Site;
    }
    DWORD old;
    if (!refused && (install || owned)) {
        if (!VirtualProtect(p,sizeof(patch),PAGE_EXECUTE_READWRITE,&old)) return Site;
        if (!protection) protection = old;
        // A parked gate can still forward after removal. Never retarget it.
        if (!image) {
            image = base;
            imageSize = size;
            publish = base + (Publish-Base);
        }
        memcpy(p,install ? patch : original,sizeof(patch));
        owned = install;
        flush = true;
    }
    if (flush && FlushInstructionCache(GetCurrentProcess(),p,sizeof(patch))) flush = false;
    if (protection && VirtualProtect(p,sizeof(patch),protection,&old)) protection = 0;
    return flush || protection ? Site : refused;
}
U Refuse(U reason) {
    InterlockedExchange(&lastRefusal,static_cast<LONG>(reason));
    return reason;
}
} // namespace

U Install(U base, U size) {
    if (!base || size < Window-Base+sizeof(stock) || size > UINT32_MAX-base ||
        (image && (image != base || imageSize != size)) || admission != Closed) return Refuse(ERROR_INVALID_PARAMETER);
    if (Resident()) return Refuse(Site);
    if (const U error = Swap(base,size,true)) {
        const U rollback = Remove();
        return Refuse(rollback ? rollback : error);
    }
    InterlockedIncrement(&generation);
    attempts = 0;
    uses = 0;
    refusals = 0;
    lastRefusal = 0;
    shiftedWords = 0;
    installed = 1;
    InterlockedIncrement(&generation);
    InterlockedExchange(&admission,0);
    return 0;
}
U Remove() {
    InterlockedOr(&admission,Closed);
    const ULONGLONG deadline = GetTickCount64()+15000;
    while (admission != Closed) {
        if (GetTickCount64() >= deadline) return Refuse(ERROR_TIMEOUT);
        Sleep(1);
    }
    if (const U error = Swap(image,imageSize,false)) return Refuse(error);
    installed = 0;
    return 0;
}
void Snapshot(volatile U* words) {
    for (;;) {
        const LONG before = generation;
        const U enabled = installed, total = attempts, accepted = uses, rejected = refusals;
        const auto moved = static_cast<uint64_t>(InterlockedCompareExchange64(&shiftedWords,0,0));
        const U reason = lastRefusal;
        // Multiple owners may publish concurrently. Never expose a partial sum
        // or a mix of generations across a restart.
        if ((before & 1) || total != accepted+rejected || total != static_cast<U>(attempts) || before != generation) {
            YieldProcessor();
            continue;
        }
        words[Version] = 1;
        words[Installed] = enabled;
        words[LargeAttempts] = total;
        words[Uses] = accepted;
        words[Refusals] = rejected;
        words[ShiftedWordsLo] = static_cast<U>(moved);
        words[ShiftedWordsHi] = static_cast<U>(moved >> 32);
        words[LastRefusal] = reason;
        return;
    }
}
} // namespace kntwr_effect_erase
