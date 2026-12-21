#include "native_impostor_draw.h"
#include "../core/kntwr_entry_patch.h"

namespace kntwr_impostor_draw {
namespace {
constexpr U Base = 0x400000, Site = 0x1163480, Cycle = 65536/4;
constexpr unsigned char stock[] = {0xe8,0x4b,0xcc,9,0,0x5b,0x84,0xc0};
unsigned char patch[8];
U image, wrapper, chunkReturn;
volatile LONG installed;
U At(U va) { return image+va-Base; }
U Word(U address) { return *reinterpret_cast<const U*>(address); }

// Use the ordinary device wrapper, including its enabled test and HRESULT policy.
// Its real return PC also distinguishes chunks from stock stacks in both observers.
__declspec(naked) U __fastcall Issue(U, U, U, U) {
    __asm {
        test ecx, ecx
        jnz draw
        mov eax, offset returned
        ret 8
    draw:
        mov eax, [esp+4]
        shr eax, 1
        push eax
        push [esp+0ch]
        push [esp+0ch]
        push 0
        push edx
        push 4
        call dword ptr [wrapper]
    returned:
        ret 8
    }
}

// Only 1193D70's single-entry material passes, not a subrange, replicated
// draw, or another mesh that happens to have identical triangle counts.
bool Ordinary(const U* s) {
    __try {
        if (s[0] != At(Site+5) || s[10] != At(0x1193da5) || s[13] || s[14] != 4 || s[15] != 1 ||
            (s[16]&255) || (s[18] != At(0x1194763) && s[18] != At(0x11947d9))) return false;
        const U m = s[19], vb = s[11], ib = s[12];
        if (Word(m) != At(0x1425c14)) return false;
        const U d = Word(m+12), q = Word(m+0x60), capacity = Word(m+0x50);
        if (Word(d) != At(0x1407c90) || Word(d+8) != m || Word(d+16) != vb || Word(d+20) != ib ||
            q <= Cycle || q > capacity || capacity > UINT32_MAX/256 || Word(m+0x54) != capacity*4 ||
            Word(m+0x58) != capacity*6 || s[1] != 4 || s[2] || s[3] || s[4] != q*4 || s[6] != q*2 ||
            Word(vb+36) != q*4 || Word(vb+4) != 1 || Word(Word(vb)+8) != 64 ||
            Word(ib+4) != s[5] || Word(ib+8) != q*6 || Word(ib+12) != uint64_t(s[5])*2) return false;
        const U index = Word(ib);
        return Word(index) == At(0x1417338) && Word(index+8) &&
            uint64_t(Word(ib+12))+capacity*12 <= Word(index+12);
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}
U __fastcall Split(U graphics, const U* s) {
    if (!graphics || !Ordinary(s)) return 2;
    const U quads = s[4]/4;
    for (U done=0; done<quads; done+=Cycle) {
        const U n = quads-done < Cycle ? quads-done : Cycle;
        if (!(Issue(graphics,done*4,n*4,s[5]+done*6)&255)) return 0;
    }
    return 1;
}
__declspec(naked) void Gate() {
    __asm {
        cmp dword ptr [esp+10h], 10000h
        jbe forward
        cmp installed, 0
        je forward
        mov edx, esp
        push ecx
        call Split
        pop ecx
        cmp eax, 2
        je forward
        ret 18h
    forward:
        jmp dword ptr [wrapper]
    }
}
} // namespace

bool Chunk(U pc, U base, U vertices, U start, U primitives, U quads, U first, U done) {
    if (!chunkReturn || pc != chunkReturn || quads <= Cycle || done >= quads) return false;
    const U n = quads-done < Cycle ? quads-done : Cycle;
    return base == done*4 && vertices == n*4 && start == uint64_t(first)+done*6 && primitives == n*2;
}

U Install(U base, U size) {
    if (!base || (base&7) || size < 0x182ef70-Base || size > UINT32_MAX-base || (image && image != base))
        return ERROR_INVALID_PARAMETER;
    if (installed) return ERROR_BUSY;
    // The runtime pins the DLL before publication. A fetched gate can still
    // forward after Remove, so its image and native destinations never change.
    if (!image) {
        image = base;
        wrapper = At(0x12000d0);
        chunkReturn = Issue(0,0,0,0);
        memcpy(patch,stock,8);
        const U rel = reinterpret_cast<U>(Gate)-At(Site)-5;
        memcpy(patch+1,&rel,4);
    }
    constexpr U methods[][2] = {{0x38,0x4cdc70},{0x6c,0x47af90},{0x78,0x461180},{0xc4,0x1203180},{0xcc,0x461180}};
    for (const auto& m : methods) if (Word(At(0x1425c14+m[0])) != At(m[1])) return 0x1425c14+m[0];
    constexpr struct { U va, n; unsigned char bytes[12]; } pins[] = {
        {0x119475e,5,{0xe8,0x0d,0xf6,0xff,0xff}}, {0x11947d4,5,{0xe8,0x97,0xf5,0xff,0xff}},
        {0x1193da0,7,{0xe8,0xcb,0xf5,0xfc,0xff,0xb0,1}},
        {0x12000d0,9,{0x80,0xb9,0x30,0x0a,0,0,0,0x74,0x58}},
        {0x12000fe,8,{0xff,0x90,0x48,1,0,0,0x85,0xc0}},
        {0x12031a0,11,{0x0f,0xb7,0xd6,0x8d,0x49,0x0c,0x66,0x89,0x51,0xf4,0x47}},
        {0x115c06d,9,{0x6a,0x65,0x50,0xff,0x75,0x0c,0x57,0xff,0xd6}}
    };
    for (const auto& p : pins) if (memcmp(reinterpret_cast<void*>(At(p.va)),p.bytes,p.n)) return p.va;
    return kntwr_entry_patch::Swap8(At(Site),stock,patch,5,{},[]{ InterlockedExchange(&installed,1); }) ? 0 : Site;
}
U Remove() {
    if (!installed) return 0;
    return kntwr_entry_patch::Swap8(At(Site),patch,stock,5,{},[]{ InterlockedExchange(&installed,0); }) ? 0 : Site;
}
} // namespace kntwr_impostor_draw
