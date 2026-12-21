#include "native_render_diagnostics.h"
#include "core/kntwr_entry_patch.h"
#include "kntwr_runtime.h"

namespace kntwr_render_diagnostics {
namespace {
static_assert(sizeof(void*) == 4 && Words == KNTWR_RENDER_DIAGNOSTIC_WORDS);
using B = unsigned char;
constexpr U Base = 0x400000, WeightedTable = 0x142D6EC, RigidTable = 0x142D828;
U delta, words[Words];
SRWLOCK lock = SRWLOCK_INIT;
volatile LONG pending;
bool owned, recording;

U Load(U address) { return *reinterpret_cast<const U*>(address); }
Renderer Class(U table) {
    if (table == WeightedTable + delta && Load(table + 0x74) == 0x125C8D0 + delta) return Weighted;
    if (table == RigidTable + delta && Load(table + 0x74) == 0x125C7F0 + delta) return Rigid;
    return Unknown;
}
void Add(U& value, U n = 1) { value = n > UINT32_MAX - value ? UINT32_MAX : value + n; }

// Post-stdcall ESP is the entry of 12000D0. Validate each fixed caller before
// reading its frame. Never use a previous batch, thread-local tag or stack scan.
void Draw(const U* s, U result) {
    Renderer renderer = Unknown;
    Mode mode = Other;
    U count = 0;
    if (s[0] == 0x1167119 + delta && s[9] == 0x1195861 + delta &&
        (s[16] == 0x1194417 + delta || s[16] == 0x1194484 + delta)) {
        renderer = Class(Load(s[17]));
        mode = Stream;
        count = s[22];
    } else if (s[0] == 0x1163485 + delta || s[0] == 0x1163423 + delta) {
        // 116341E draws a quad without saving EBX; 1163480 saves it.
        const bool quad = s[0] == 0x1163423 + delta;
        const U* parent = s + (quad ? 9 : 10);
        if (parent[0] == 0x1193DA5 + delta) {
            const U caller = parent[8] - delta;
            const bool single = caller == 0x1194763 || caller == 0x11947D9;
            const bool replicated = caller == 0x11942A6 || caller == 0x1194316;
            // Only the per-entry executor can pass a nonzero low byte in arg 7.
            if ((single && parent[14] == 1 && bool(parent[15] & 0xFF) == quad) ||
                (!quad && (replicated || caller == 0x1194590 || caller == 0x1194606))) {
                renderer = Class(Load(parent[9]));
                mode = single ? Single : replicated ? Replicated : Other;
                count = parent[14];
            }
        }
    }
    U* row = words + Row(renderer, mode);
    Add(row[draw_calls]);
    Add(row[draw_instances], count);
    if (result & 0x80000000u) {
        Add(row[draw_failures]);
        row[draw_last_failure_hresult] = result;
        row[draw_last_failed_instances] = count;
        row[draw_last_failed_vertices] = s[4];
        row[draw_last_failed_primitives] = s[6];
    }
}

void Effect(const U* s, U result) {
    // 125C927 is the tagged +5704 upload in 125C8D0, not a generic effect update.
    if (s[0] != 0x125C92C + delta || s[3] != 0x7B0) {
        Add(words[other_effect_calls]);
        if (result & 0x80000000u) {
            Add(words[other_effect_failures]);
            words[other_effect_last_failure_hresult] = result;
        }
        return;
    }
    Add(words[weighted_upload_sequence]);
    words[weighted_upload_source] = s[2];
    words[weighted_upload_hresult] = result;
    if (result & 0x80000000u) {
        Add(words[weighted_upload_failures]);
        words[weighted_failure_sequence] = words[weighted_upload_sequence];
        words[weighted_failure_source] = s[2];
        words[weighted_failure_hresult] = result;
    } else {
        words[weighted_success_sequence] = words[weighted_upload_sequence];
        words[weighted_success_source] = s[2];
    }
}

enum Event { Submit, Consume, ConsumeSingle, Palette, Buffer, Bind, Indexed };
struct Saved {
    U edi, esi, ebp, esp, ebx, edx, ecx, eax, flags, resume, event;
};
void __cdecl Observe(const Saved* r) {
    const U* s = reinterpret_cast<const U*>(r + 1);
    AcquireSRWLockExclusive(&lock);
    if (recording) {
        switch (r->event) {
        case Submit: {
            const U renderer = Load(r->edx + 0xBC) == 0x1144450 + delta ? Class(r->edx) : Unknown;
            Add(words[weighted_submitted_at_12519d0 + renderer]);
            if (s[1] & 1) Add(words[weighted_tagged_at_12519d0 + renderer]);
            break;
        }
        case Consume:
        case ConsumeSingle: {
            // Both loop heads precede the pass loop. 1194700 walks individual
            // pointers, not the grouped iterator returned at 11941E0.
            const bool single = r->event == ConsumeSingle;
            const Mode mode = single ? Single : s[0x6C / 4] ? Replicated : (s[0x3C / 4] & 2) ? Stream : Other;
            U* row = words + Row(Class(Load(r->esi)), mode);
            const U n = single ? 1 : Load(Load(r->edi + 0xC) + 0x10);
            Add(row[consumed_groups]);
            Add(row[consumed_instances], n);
            if (n > row[max_group]) row[max_group] = n;
            break;
        }
        case Palette: Effect(s, r->eax); break;
        case Buffer:
        case Bind: {
            U* row = words + Row(Class(Load(r->esi)), Stream);
            const bool buffer = r->event == Buffer;
            Add(row[buffer ? buffer_calls : bind_calls]);
            if (!(r->eax & 0xFF)) {
                Add(row[buffer ? buffer_failures : bind_failures]);
                row[buffer ? buffer_last_failed_instances : bind_last_failed_instances] = s[0x34 / 4];
            }
            break;
        }
        case Indexed: Draw(s, r->eax); break;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    InterlockedDecrement(&pending);
}

// The original CALL sees the original ECX, stack and flags. Capture runs before
// submission/dispatch, after each result-bearing call. FS:34 is x86 LastErrorValue.
__declspec(naked) void Capture() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        push dword ptr fs:[34h]
        and esp, -16
        sub esp, 512
        fxsave [esp]
        cld
        push ebp
        call Observe
        add esp, 4
        fxrstor [esp]
        mov eax, [ebp-4]
        mov fs:[34h], eax
        mov esp, ebp
        popad
        popfd
        ret 4
    }
}
U submitNext, consumeNext, singleNext, effectCall, effectNext, bufferCall, bufferNext, bindCall, bindNext, drawNext;
#define ENTER_GATE __asm pushfd __asm lock inc dword ptr [pending] __asm popfd
__declspec(naked) void SubmitGate() {
    ENTER_GATE
    __asm {
        push Submit
        call Capture
        call dword ptr [edx+0BCh]
        jmp dword ptr [submitNext]
    }
}
__declspec(naked) void ConsumeGate() {
    ENTER_GATE
    __asm {
        push Consume
        call Capture
        cmp dword ptr [esp+6Ch], 0
        jmp dword ptr [consumeNext]
    }
}
__declspec(naked) void SingleGate() {
    ENTER_GATE
    __asm {
        push ConsumeSingle
        call Capture
        cmp dword ptr [esp+24h], 1
        jmp dword ptr [singleNext]
    }
}
__declspec(naked) void EffectGate() {
    ENTER_GATE
    __asm {
        call dword ptr [effectCall]
        push Palette
        call Capture
        jmp dword ptr [effectNext]
    }
}
__declspec(naked) void BufferGate() {
    ENTER_GATE
    __asm {
        call dword ptr [bufferCall]
        push Buffer
        call Capture
        jmp dword ptr [bufferNext]
    }
}
__declspec(naked) void BindGate() {
    ENTER_GATE
    __asm {
        call dword ptr [bindCall]
        push Bind
        call Capture
        jmp dword ptr [bindNext]
    }
}
__declspec(naked) void DrawGate() {
    ENTER_GATE
    __asm {
        call dword ptr [eax+148h]
        push Indexed
        call Capture
        jmp dword ptr [drawNext]
    }
}
#undef ENTER_GATE

struct Site {
    U va, size;
    B original[6];
    void (*gate)();
    U* next;
};
// Each span is one complete instruction; no peer can have a valid interior IP.
const Site sites[] = {
    {0x12519D0, 6, {0xFF,0x92,0xBC,0,0,0}, SubmitGate, &submitNext},
    {0x11941E0, 5, {0x83,0x7C,0x24,0x6C,0}, ConsumeGate, &consumeNext},
    {0x1194700, 5, {0x83,0x7C,0x24,0x24,1}, SingleGate, &singleNext},
    {0x11A2DAF, 5, {0xE8,0xEC,0xEC,0xF9,0xFF}, EffectGate, &effectNext},
    {0x11943BF, 5, {0xE8,0xEC,0x91,0x01,0}, BufferGate, &bufferNext},
    {0x11943DB, 5, {0xE8,0xC0,0x57,0x01,0}, BindGate, &bindNext},
    {0x12000FE, 6, {0xFF,0x90,0x48,0x01,0,0}, DrawGate, &drawNext}
};
constexpr U SiteCount = sizeof(sites) / sizeof(Site);
U Swap(bool install) {
    B jumps[SiteCount][6]{};
    DWORD protection[SiteCount];
    U low = UINT32_MAX, high = 0;
    for (U i = 0; i < SiteCount; ++i) {
        const Site& site = sites[i];
        U gate = reinterpret_cast<U>(site.gate);
        // Incremental links may give us an E9 thunk rather than the naked entry.
        if (*reinterpret_cast<const B*>(gate) == 0xE9) gate += 5 + Load(gate + 1);
        if (*reinterpret_cast<const B*>(gate) != 0x9C) return site.va;
        const U rel = gate - (site.va + delta + 5);
        jumps[i][0] = 0xE9;
        memcpy(jumps[i] + 1, &rel, 4);
        jumps[i][5] = 0x90;
        if (gate < low) low = gate;
        if (gate + 8 > high) high = gate + 8;
    }
    // Returning calls may outlive Remove. Targets stay immutable in the pinned DLL;
    // don't let an old gate publish into a later diagnostic session.
    kntwr_entry_patch::FrozenThreads peers;
    const kntwr_entry_patch::Guard guard = install ? kntwr_entry_patch::Guard(low, high, &pending) : kntwr_entry_patch::Guard();
    if (!peers.Freeze(0, 0, guard)) return sites[0].va;
    for (U i = 0; i < SiteCount; ++i) {
        const Site& site = sites[i];
        if (memcmp(reinterpret_cast<void*>(site.va + delta), install ? site.original : jumps[i], site.size)) return site.va;
    }
    // Obtain every page before publishing any redirect. Several sites share a
    // page, so undo protection changes in reverse order on every exit.
    U prepared = 0, refused = 0;
    for (; prepared < SiteCount; ++prepared) {
        const Site& site = sites[prepared];
        if (!VirtualProtect(reinterpret_cast<void*>(site.va + delta), site.size, PAGE_EXECUTE_READWRITE, &protection[prepared])) {
            refused = site.va;
            break;
        }
    }
    if (!refused) {
        for (U i = 0; i < SiteCount; ++i) {
            const Site& site = sites[i];
            memcpy(reinterpret_cast<void*>(site.va + delta), install ? jumps[i] : site.original, site.size);
        }
        if (!FlushInstructionCache(GetCurrentProcess(), nullptr, 0)) {
            for (U i = 0; i < SiteCount; ++i) {
                const Site& site = sites[i];
                memcpy(reinterpret_cast<void*>(site.va + delta), install ? site.original : jumps[i], site.size);
            }
            FlushInstructionCache(GetCurrentProcess(), nullptr, 0);
            refused = sites[0].va;
        } else owned = install;
    }
    while (prepared) {
        const Site& site = sites[--prepared];
        DWORD ignored;
        if (!VirtualProtect(reinterpret_cast<void*>(site.va + delta), site.size, protection[prepared], &ignored) && !refused)
            refused = site.va;
    }
    return refused;
}
} // namespace

U Install(U imageBase, U imageSize, U drawRefusal) {
    U refused = drawRefusal ? drawRefusal : sites[0].va;
    if (!drawRefusal && !owned && imageSize >= RigidTable + 0xC0 - Base && (!submitNext || delta == imageBase - Base)) {
        if (!submitNext) {
            delta = imageBase - Base;
            for (const auto& site : sites) *site.next = site.va + delta + site.size;
            effectCall = 0x1141AA0 + delta;
            bufferCall = 0x11AD5B0 + delta;
            bindCall = 0x11A9BA0 + delta;
        }
        refused = Swap(true);
    }
    AcquireSRWLockExclusive(&lock);
    memset(words, 0, sizeof(words));
    words[version] = 1;
    words[installed] = owned;
    words[refused_va] = refused;
    recording = !refused;
    ReleaseSRWLockExclusive(&lock);
    return refused;
}
U Remove() {
    if (!owned) return 0;
    const U refused = Swap(false);
    AcquireSRWLockExclusive(&lock);
    recording = false;
    words[installed] = owned;
    if (refused) words[refused_va] = refused;
    ReleaseSRWLockExclusive(&lock);
    return refused;
}
void Snapshot(volatile U* destination) {
    AcquireSRWLockShared(&lock);
    for (U i = 0; i < Words; ++i) destination[i] = words[i];
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_render_diagnostics
