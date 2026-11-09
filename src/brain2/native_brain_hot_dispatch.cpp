#include "native_brain_hot_dispatch.h"

static_assert(sizeof(void*) == 4, "0x585D10 is a Win32 x86 thiscall body");

namespace kntwr_brain_hot_dispatch {
namespace {
// Stock 0x585D10, with one narrowly proved removal of redundant work: a skipped
// receiver cannot mutate the manager between the preceding end calculation and this
// iteration, so only an invoked callback requires the stock count/data reload. EAX
// consequently remains the current end on every skipped iteration. No end/count/data
// is hoisted across a callback; the monotonically advancing ESI cursor is never
// rebased when a callback repoints the list.
//
// The naked body preserves the exact external ABI without a per-manager or per-child
// host thunk: ECX=manager, callee-saved ESI/EDI restored, no stack arguments, plain
// RET. Each child sees the stock ECX=receiver and direct CALL [vtable+0x0C]. There is
// no FP instruction, allocation, snapshot, worker, ordering change or fixed bound.
__declspec(naked) void __fastcall Dispatch(void*) {
    __asm {
        push esi
        push edi
        mov edi, ecx
        mov esi, dword ptr [edi + 264h]
        mov eax, dword ptr [edi + 260h]
        lea eax, [esi + eax*4]
        cmp esi, eax
        je done

    next:
        mov ecx, dword ptr [esi]
        cmp byte ptr [ecx + 30h], 1
        jne advance
        mov eax, dword ptr [ecx]
        call dword ptr [eax + 0Ch]

        // Exactly the stock post-callback loads at 0x585D34..0x585D43.
        mov ecx, dword ptr [edi + 260h]
        mov eax, dword ptr [edi + 264h]
        lea eax, [eax + ecx*4]

    advance:
        add esi, 4
        cmp esi, eax
        jne next

    done:
        pop edi
        pop esi
        ret
    }
}
} // namespace

void Bind(uint32_t) {}

uint32_t Entry() { return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&Dispatch)); }
} // namespace kntwr_brain_hot_dispatch
