#include "native_cloth_stream.h"
#include "native_frame_phases.h"
#include "../core/kntwr_entry_patch.h"
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>

namespace kntwr_cloth_stream {
namespace {
constexpr U Base = 0x400000;
constexpr LONG Closed = LONG_MIN;
static_assert(sizeof(void*) == 4);
U image, imageSize, mainThread, clothTable;
U rendererFirst, rendererNext, createNext, deviceGlobal, releaseNext;
U nativeFill, nativeUpdate, nativeRebind, nativeDestroy, nativeReset, nativeLock, nativeRing, lockReturn;
volatile LONG admission = Closed, writers, poisoned;
volatile LONG sequence;
volatile U totals[Words] = {1};

// Only the admitted Renderer touches this table. The adapter is embedded at
// mesh+6A4, and offset/stride are fixed by admission (not variable key fields).
struct Key {
    U mesh, slot, provider, source, vertices, descriptor, vb, stream, wrapper, resource, initialized;
};
struct Entry { uint64_t epoch; Key key; };
Entry entries[4096];
uint64_t epoch;
struct Frame {
    U calls, reused, fills, unsupported, failures;
    uint64_t bytes;
    bool busy;
};
Frame frame;
volatile U expectedLock;

U Load(U p) { return *reinterpret_cast<const volatile U*>(p); }
bool Range(U p, U bytes) { return p >= 0x10000 && !(p & 3) && bytes <= UINT32_MAX-p; }
U At(U va) { return image + (va-Base); }

bool Identify(Key& k, const U* s) {
    __try {
        // 1193ED1 saves the descriptor at local +28h, 1193F43 loads its
        // VB. At gate entry there are five more arguments and the return PC.
        k.mesh = s[12]; k.vb = s[13]; k.descriptor = s[11+0x40/4];
        if (s[1] != k.mesh || !Range(k.mesh,0x6c0) || Load(k.mesh) != clothTable ||
            Load(k.mesh+0x10) != 0x71 || !Range(k.descriptor,0x1c) ||
            Load(k.descriptor) != At(0x1407c90) || Load(k.descriptor+8) != k.mesh ||
            Load(k.descriptor+0x10) != k.vb || (Load(k.descriptor+0x18)&0xff) ||
            !Range(k.vb,0x28) || Load(k.vb+4) != 1) return false;
        k.slot = Load(k.mesh+0x260);
        k.provider = Load(k.mesh+0x25c);
        k.source = Load(k.mesh+0x6b8);
        k.vertices = Load(k.mesh+0x50);
        if (k.slot >= _countof(entries) || !Range(k.provider,4) || Load(k.provider) != At(0x1341138) ||
            !k.vertices || k.vertices > UINT32_MAX/32 || !Range(k.source,k.vertices*32) ||
            Load(k.mesh+0x6a4) != At(0x140905c) || Load(k.mesh+0x6a8) != k.mesh ||
            Load(k.mesh+0x264) != At(0x1428f10) || Load(k.mesh+0x278) != 32) return false;
        k.stream = Load(k.vb);
        if (!Range(k.stream,0x1c) || Load(k.stream+4) || Load(k.stream+8) != 32) return false;
        k.wrapper = Load(k.stream);
        // 1122980 excludes supplied VBs (+18). 116C393 -> 11302F0 allocates
        // a fresh wrapper; +24 excludes it from both shared allocation loops.
        if (!Range(k.wrapper,0x34) || Load(k.wrapper) != At(0x141738c) || Load(k.wrapper+8) ||
            (Load(k.wrapper+0xc)&0xff) != 1 || (Load(k.wrapper+0x24)&0xffff) != 0x101 ||
            Load(k.wrapper+0x1c) || Load(k.wrapper+0x20) || Load(k.wrapper+0x30) != 0x71) return false;
        k.resource = Load(k.wrapper+0x10);
        k.initialized = Load(k.wrapper+0x18);
        return Range(k.resource,4) && k.initialized >= k.vertices*32 && Load(k.wrapper+0x14) == k.initialized;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}
bool Ready(const Key& k, bool afterUpload) {
    __try {
        // 11B0945 writes VB+24 even on fill=false; its incoming value is not stream content.
        return Load(k.stream+0xc) == k.vertices*32 && Load(k.stream+0x10) == 1 &&
            (!afterUpload || Load(k.vb+0x24) == k.vertices);
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}

// PUSHAD, flags, envelope return, operation, native return, native arguments.
struct Cpu { uint8_t fx[512]; U* regs; U lastError; };
static_assert(offsetof(Cpu,regs) == 512 && offsetof(Cpu,lastError) == 516);
enum Operation : U { Render, Fill, Update, Rebind, Destroy, CreateVB, ReleaseVB, Reset, OtherFill };
// Shapes are callee-pop argument counts, except 6: five arguments with only
// the low byte of the fourth changed on the private stack passed to 11AD560.
__declspec(naked) void __cdecl CallBody(Cpu*, U, U) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        mov eax, [esp+20]
        mov ebx, [esp+28]
        mov esi, [eax+512]
        push eax
        push dword ptr [esp+28]
        cmp ebx, 5
        jb shortArgs
        push dword ptr [esi+64]
        mov edx, [esi+60]
        je keepFill
        and edx, 0ffffff00h
    keepFill:
        push edx
        push dword ptr [esi+56]
    shortArgs:
        test ebx, ebx
        jz restore
        push dword ptr [esi+52]
        push dword ptr [esi+48]
    restore:
        sub esp, 36
        mov edi, esp
        mov ecx, 9
        rep movsd
        mov edx, [eax+516]
        mov fs:[34h], edx
        fxrstor [eax]
        test ebx, ebx
        jz noArgs
        cmp ebx, 2
        je twoArgs
        popad
        popfd
        call dword ptr [esp+20]
        jmp capture
    twoArgs:
        popad
        popfd
        call dword ptr [esp+8]
        jmp capture
    noArgs:
        popad
        popfd
        call dword ptr [esp]
    capture:
        pushfd
        pushad
        cld
        mov eax, [esp+40]
        fxsave [eax]
        mov edx, fs:[34h]
        mov [eax+516], edx
        mov edi, [eax+512]
        mov esi, esp
        mov ecx, 9
        rep movsd
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp, 48
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}

void Upload(Cpu* cpu) {
    const U* s = cpu->regs;
    const bool requested = (s[15]&0xff) == 1;
    ++frame.calls;
    const bool nested = frame.busy;
    if (nested) poisoned = 1;
    Key k;
    Entry* first = nullptr;
    bool hit = false;
    if (requested && !poisoned) {
        if (!Identify(k,s)) poisoned = 1;
        else {
            auto& e = entries[k.slot];
            if (e.epoch != epoch) first = &e;
            else if (memcmp(&e.key,&k,sizeof(k)) || !Ready(k,false)) poisoned = 1;
            else hit = true;
        }
    }
    if (poisoned) { hit = false; first = nullptr; }
    if (!hit && !first) ++frame.unsupported;
    if (requested && !hit) ++frame.fills;
    if (first) expectedLock = k.wrapper;
    frame.busy = true;
    __try {
        CallBody(cpu,nativeFill,hit ? 6 : 5);
    } __finally {
        frame.busy = nested;
        if (AbnormalTermination() || !(s[7]&0xff)) {
            poisoned = 1;
            ++frame.failures;
        } else if (hit) {
            ++frame.reused;
            frame.bytes += k.vertices*32;
        } else if (first) {
            // 11B0760's zero-byte/null-resource early successes never reach
            // LockGate. From the pinned +30 lock, AL=true requires a non-null
            // destination, the +C -> +108 copy and successful 11AD030 Unlock.
            Key after;
            if (expectedLock || poisoned || !Identify(after,s) || memcmp(&after,&k,sizeof(k)) || !Ready(k,true)) {
                poisoned = 1;
                ++frame.unsupported;
            } else {
                first->key = k;
                first->epoch = epoch;
            }
        }
        if (first) expectedLock = 0;
    }
}

void Publish(bool failed) {
    InterlockedIncrement(&sequence);
    totals[Renderers] += 1;
    totals[ClothCalls] += frame.calls;
    totals[ReusedUploads] += frame.reused;
    totals[NativeFillRequests] += frame.fills;
    totals[UnsupportedCalls] += frame.unsupported;
    totals[InvalidatedRenderers] += failed || poisoned;
    totals[Failures] += frame.failures + (failed && !frame.failures);
    const uint64_t bytes = (uint64_t(totals[BytesAvoidedHi])<<32) + totals[BytesAvoidedLo] + frame.bytes;
    totals[BytesAvoidedLo] = U(bytes);
    totals[BytesAvoidedHi] = U(bytes>>32);
    InterlockedIncrement(&sequence);
}

// The entry redirect spans the complete relative CALL. Replaying it here
// leaves a native return at 1163539 safe even across a frozen unpatch.
__declspec(naked) void RenderBody() {
    __asm {
        push ebx
        push esi
        mov esi, ecx
        call dword ptr [rendererFirst]
        jmp dword ptr [rendererNext]
    }
}
__declspec(naked) void CreateBody() {
    __asm {
        push ebx
        mov ebx, ecx
        cmp dword ptr [ebx+14h], 0
        jmp dword ptr [createNext]
    }
}
__declspec(naked) void ReleaseBody() {
    __asm {
        push esi
        mov esi, ecx
        mov ecx, deviceGlobal
        mov ecx, [ecx]
        jmp dword ptr [releaseNext]
    }
}
void __cdecl Dispatch(Cpu* cpu) {
    const U op = cpu->regs[10];
    if (op == Fill) { Upload(cpu); return; }
    if (op == Render && GetCurrentThreadId() == mainThread &&
        InterlockedCompareExchange(&admission,1,0) == 0) {
        ++epoch;
        frame = {};
        InterlockedExchange(&poisoned,0);
        if (writers) poisoned = 1;
        __try {
            CallBody(cpu,reinterpret_cast<U>(RenderBody),0);
        } __finally {
            Publish(AbnormalTermination() || !(cpu->regs[7]&0xff));
            InterlockedDecrement(&admission);
        }
        return;
    }
    // Includes nested and wrong-thread Renderers. A writer which began
    // before a Renderer and remains inside stock also excludes that Renderer.
    U body, args = 0;
    switch (op) {
    case Render: body = reinterpret_cast<U>(RenderBody); break;
    case Update: body = nativeUpdate; break;
    case Rebind: body = nativeRebind; args = 2; break;
    case Destroy: body = nativeDestroy; break;
    case CreateVB: body = reinterpret_cast<U>(CreateBody); break;
    case ReleaseVB: body = reinterpret_cast<U>(ReleaseBody); break;
    case Reset: body = nativeReset; break;
    default: body = nativeFill; args = 5; break;
    }
    InterlockedIncrement(&writers);
    poisoned = 1;
    __try { CallBody(cpu,body,args); }
    __finally { InterlockedDecrement(&writers); }
}
__declspec(naked) void Envelope() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        mov [esp+512], ebp
        mov eax, fs:[34h]
        mov [esp+516], eax
        cld
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp, 4
        mov eax, esp
        push eax
        call Dispatch
        add esp, 4
        mov eax, [esp+516]
        mov fs:[34h], eax
        fxrstor [esp]
        mov esp, ebp
        popad
        popfd
        ret 4
    }
}
#define GATE(name, op, bytes) \
    __declspec(naked) void name() { __asm push op __asm call Envelope __asm ret bytes }
GATE(RenderGate, Render, 0)
GATE(UpdateGate, Update, 0)
GATE(RebindGate, Rebind, 8)
GATE(DestroyGate, Destroy, 0)
GATE(ResetGate, Reset, 0)
#undef GATE

// Only wrappers constructed for the cloth category (mesh+10 -> VT+DC ->
// wrapper+30) can own one of our resources. Leave unrelated VBs on stock.
__declspec(naked) void CreateGate() {
    __asm {
        pushfd
        cmp dword ptr [ecx+30h], 71h
        jne forward
        popfd
        push CreateVB
        call Envelope
        ret
    forward:
        popfd
        jmp CreateBody
    }
}
__declspec(naked) void ReleaseGate() {
    __asm {
        pushfd
        cmp dword ptr [ecx+30h], 71h
        jne forward
        popfd
        push ReleaseVB
        call Envelope
        ret
    forward:
        popfd
        jmp ReleaseBody
    }
}
__declspec(naked) void RingGate() {
    __asm {
        pushfd
        cmp dword ptr [ecx+30h], 71h
        jne forward
        mov dword ptr [poisoned], 1
    forward:
        popfd
        jmp dword ptr [nativeRing]
    }
}
__declspec(naked) void LockGate() {
    __asm {
        pushfd
        push eax
        cmp dword ptr [ecx+30h], 71h
        jne forward
        mov eax, fs:[24h]
        cmp eax, mainThread
        jne unexpected
        cmp ecx, expectedLock
        jne unexpected
        mov eax, lockReturn
        cmp [esp+8], eax
        jne unexpected
        mov dword ptr [expectedLock], 0
        jmp forward
    unexpected:
        mov dword ptr [poisoned], 1
    forward:
        pop eax
        popfd
        jmp dword ptr [nativeLock]
    }
}
// The second native VB fill call also services unrelated, non-cloth work.
__declspec(naked) void OtherGate() {
    __asm {
        pushfd
        push eax
        mov eax, [esp+12]
        test eax, eax
        jz forward
        mov eax, [eax]
        cmp eax, clothTable
        jne forward
        pop eax
        popfd
        push OtherFill
        call Envelope
        ret 20
    forward:
        pop eax
        popfd
        jmp dword ptr [nativeFill]
    }
}
__declspec(naked) void FillGate() {
    __asm {
        pushfd
        push eax
        mov eax, [esp+12]
        test eax, eax
        jz forward
        mov eax, [eax]
        cmp eax, clothTable
        jne forward
        mov eax, fs:[24h]
        cmp eax, mainThread
        jne other
        cmp dword ptr [admission], 1
        jne forward
        pop eax
        popfd
        push Fill
        call Envelope
        ret 20
    other:
        pop eax
        popfd
        push OtherFill
        call Envelope
        ret 20
    forward:
        pop eax
        popfd
        jmp dword ptr [nativeFill]
    }
}

struct Code { U va; const char* bytes; U size; };
template<size_t N> constexpr Code Pin(U va, const char (&bytes)[N]) { return {va,bytes,N-1}; }
// Exact build-specific branches, not just entry prefixes: both success exits,
// the no-fill bypass, stream count/copy adapters, Lock, Unlock and HRESULTs.
// Relocated operands and the two diagnostic-owned CALLs are checked separately.
constexpr Code code[] = {
    Pin(0x0444b60,"\xc3"),
    Pin(0x0447880,"\xb0\x01\xc3"),
    Pin(0x044a500,"\x8b\x41\x10\xc3"),
    Pin(0x0461180,"\x33\xc0\xc3"),
    Pin(0x047af90,"\xb8\x01\x00\x00\x00\xc3"),
    Pin(0x04a4190,"\x8b\x41\x50\xc3"),
    Pin(0x04e74c0,"\x8b\x41\x14\xc3"),
    Pin(0x078cb40,"\x83\xec\x30\x8b\x54\x24\x34\x56\x8b\xf1\x89\x54\x24\x38\x33\xc9"),
    Pin(0x115c8d0,"\x53\x8b\xd9\x83\x7b\x14\x00\x76\x67\x8b\x03\x56\x57\xff\x50\x18\x8b\x35"),
    Pin(0x115c8e6,"\x8b\xf8\x8b\xce\x83\xcf\x08\xe8\x6e\x82\x2e\xff\x8b\x96\xb8\x07\x00\x00\x8d\x43\x10\x6a\x00\x50"
                  "\x6a\x00\x8b\x0a\x6a\x00\x57\xff\x73\x14\x52\xff\x51\x68\x5f\x5e\x85\xc0\x79\x28\x3d\x27\x08\x76"
                  "\x88\x74\x1d\x3d\x7c\x01\x76\x88\x74\x16\x3d\x0e\x00\x07\x80\x74\x0f\x6a\x00\x50\xe8\x91\x33\x00"
                  "\x00\x83\xc4\x08\x84\xc0\x75\x04\x32\xc0\x5b\xc3\x8b\x43\x14\x89\x43\x18\xc7\x43\x20\x00\x00\x00"
                  "\x00\xb0\x01\x5b\xc3"),
    Pin(0x115fcc0,"\x8b\x44\x24\x04\x85\xc0\x78\x03\xb0\x01\xc3\x3d\x18\x08\x76\x88\x7f\x4d\x74\x4b\x3d\x7c\x01\x76"
                  "\x88\x7f\x44\x74\x26\x3d\x05\x40\x00\x80\x74\x3b\x3d\x0e\x00\x07\x80\x75\x34\x80\x7c\x24\x08\x00"
                  "\x74\x2d\x50\x68"),
    Pin(0x115fcf8,"\xe8\x63\x4e\x36\xff\x83\xc4\x08\x32\xc0\xc3\x80\x7c\x24\x08\x00\x74\x15\x68\x7c\x01\x76\x88\x68"),
    Pin(0x115fd14,"\xe8\x47\x4e\x36\xff\x83\xc4\x08\x32\xc0\xc3\x50\x68"),
    Pin(0x115fd25,"\xe8\x36\x4e\x36\xff\x83\xc4\x08\x32\xc0\xc3"),
    Pin(0x11610f0,"\x56\x8b\xf1\x8b\x0d"),
    Pin(0x11610f9,"\xe8\x62\x3a\x2e\xff\x83\x7e\x10\x00\x74\x26\x8b\x0d"),
    Pin(0x116110a,"\xe8\x51\x3a\x2e\xff\x8b\x4e\x10\x6a\x01\x51\x8b\x01\xff\x50\x08\x50\xe8\x70\xc9\xff\xff\x83\xc4"
                  "\x08\xc7\x46\x10\x00\x00\x00\x00\x5e\xc3"),
    Pin(0x11616b0,"\x56\x8b\xf1\x83\x7e\x18\x00\x74\x05\x8b\x06\xff\x50\x24\xc7\x46\x18\x00\x00\x00\x00\xc7\x46\x1c"
                  "\x00\x00\x00\x00\xc7\x46\x20\x00\x00\x00\x00\x5e\xc3"),
    Pin(0x1163530,"\x53\x56\x8b\xf1\xe8\xf7\x5c\x02\x00\x8b\xce\xe8\xf0\x4f\x02\x00\x8b\x16\x8b\xce\x8a\xd8\xff\x52"
                  "\x60\x8b\xce\xe8\x40\x4e\x02\x00\x5e\x8a\xc3\x5b\xc3"),
    Pin(0x11696f0,"\x83\xec\x18\x53\x8b\x99\xc0\xfb\xff\xff\x55\x56\x8d\xa9\xc0\xfb\xff\xff\x57\x8b\x7c\x24\x34\x8b"
                  "\xcd\x8b\x37\xff\x13\x8b\x4c\x24\x30\x8b\x54\x24\x2c\xff\x74\x24\x38\x0f\xaf\xc1\x89\x6c\x24\x18"
                  "\x89\x6c\x24\x24\x89\x54\x24\x28\x03\xc6\x89\x44\x24\x14\x8d\x04\x0a\x89\x44\x24\x1c\x8b\xcd\x8b"
                  "\x07\x89\x44\x24\x20\x8d\x44\x24\x14\x50\x8d\x44\x24\x24\x50\xff\x53\x0c\x5f\x5e\x5d\x5b\x83\xc4"
                  "\x18\xc2\x10\x00"),
    Pin(0x1183460,"\x53\x8b\xd9\x55\x8b\x6c\x24\x14\x8b\x4b\x1c\x8d"),
    Pin(0x1183540,"\x53\x8b\x5c\x24\x0c\x55\x8b\x6c\x24\x14\x57\x8b\xf9\x8d\x04\x2b\x3b\x47\x14\x76\x17\x8b\x44\x24"
                  "\x10\x5f\x5d\x5b\xc7\x00\x00\x00\x00\x00\xc7\x40\x04\x00\x00\x00\x00\xc2\x10\x00\x56\xc7\x44\x24"
                  "\x18\x00\x00\x00\x00\xe8\xb6\x14\x00\x00\x80\x7f\x0c\x00\x8b\xf0\x74\x14\x80\x7f\x25\x00\x74\x08"
                  "\x81\xce\x00\x20\x00\x00\xeb\x06\x81\xce\x00\x10\x00\x00\x8b\x0d"),
    Pin(0x118359c,"\xe8\xbf\x15\x2c\xff\x8b\x4f\x10\x8d\x54\x24\x18\x56\x52\x53\x8b\x01\x55\x51\xff\x50\x2c\x5e\x85"
                  "\xc0\x78\x15\x8b\x4c\x24\x10\x8b\x44\x24\x14\x5f\x5d\x89\x01\x8b\xc1\x89\x59\x04\x5b\xc2\x10\x00"
                  "\x3d\x27\x08\x76\x88\x74\x1b\x3d\x7c\x01\x76\x88\x74\x14\x3d\x0e\x00\x07\x80\x74\x0d\x6a\x00\x50"
                  "\xe8\xd7\xc6\xfd\xff\x83\xc4\x08\xeb\x02\x32\xc0\x8b\x4c\x24\x10\x84\xc0\x75\xc3\x5f\x5d\xc7\x01"
                  "\x00\x00\x00\x00\x8b\xc1\xc7\x41\x04\x00\x00\x00\x00\x5b\xc2\x10\x00"),
    Pin(0x1185b40,"\x53\x8b\xd9\x83\x7b\x10\x00\x74\x62\x80\x7b\x0c\x00\x75\x5c"),
    Pin(0x1193ed1,"\x89\x5c\x24\x2c\x8b\x73\x08\x8b\x0e"),
    Pin(0x1193f43,"\x8b\x6c\x24\x28\x8b\x4d\x08\x8b\x5d\x10\x89\x5c\x24\x1c"),
    Pin(0x1194100,"\xff\x74\x24\x64\xff\x74\x24\x6c\xff\x74\x24\x20\x8b\x0d"),
    Pin(0x1194112,"\xff\x74\x24\x28\x56"),
    Pin(0x119411c,"\x84\xc0\x0f\x84\xc8\x07\x00\x00"),
    Pin(0x11ad030,"\x56\x8b\xf1\x83\x7e\x20\x00\x75\x40\x8b\x0d"),
    Pin(0x11ad03f,"\xe8\x1c\x7b\x29\xff\x8b\x46\x10\x50\x8b\x08\xff\x51\x30\x85\xc0\x79\x28\x3d\x27\x08\x76\x88\x74"
                  "\x1d\x3d\x7c\x01\x76\x88\x74\x16\x3d\x0e\x00\x07\x80\x74\x0f\x6a\x00\x50\xe8\x52\x2c\xfb\xff\x83"
                  "\xc4\x08\x84\xc0\x75\x04\x32\xc0\x5e\xc3\xb0\x01\x5e\xc3"),
    Pin(0x11ad560,"\x8b\x44\x24\x08\x56\x8b\xf1\x85\xc0\x74\x12\xff\x74\x24\x14\x50\xff\x74\x24\x10\xe8\x57\x33\x00"
                  "\x00\x84\xc0\x74\x1c\x8b\x44\x24\x10\x85\xc0\x74\x1a\xff\x74\x24\x18\x8b\xce\x50\xff\x74\x24\x10"
                  "\xe8\x9b\x0e\x00\x00\x84\xc0\x75\x06\x32\xc0\x5e\xc2\x14\x00\xb0\x01\x5e\xc2\x14\x00"),
    Pin(0x11ae650,"\x8b\x54\x24\x04\x8b\x0d"),
    Pin(0x11ae65a,"\x6a\x01\x6a\x00\x8b\x42\x0c\xff\x70\x14\x6a\x00\x52\xe8\xf4\xee\xff\xff\x84\xc0\x0f\x95\xc0\xc2"
                  "\x04\x00"),
    Pin(0x11b0760,"\x83\xec\x18\x53\x55\x56\x57\x8b\x7c\x24\x2c\x8b\xcf\x8b\x07\xff\x50\x44\x8b\x5c\x24\x34\x8b\xe8"
                  "\x0f\xaf\x6b\x08\xc7\x43\x10\x01\x00\x00\x00\x89\x6b\x0c\x85\xed\x0f\x84\x36\x01\x00\x00\x8b\x0d"),
    Pin(0x11b0794,"\x8b\x33\xe8\xc5\x43\x29\xff\x83\x7e\x10\x00\x0f\x84\x1f\x01\x00\x00\x8b\x07\x8b\xcf\x8b\x80\x9c"
                  "\x00\x00\x00\xff\xd0\x3c\x01\x75\x26\x8b\x07\x8b\xcf\x8b\x80\xb4\x00\x00\x00\xff\xd0\x84\xc0\x75"
                  "\x16\x8b\x0b\x8b\x01\x8b\x50\x2c\x8d\x43\x04\x50\x55\x55\x8d\x44\x24\x24\x50\xff\xd2\xeb\x12\x8b"
                  "\x0b\x8d\x54\x24\x20\x6a\x01\xff\x73\x04\x8b\x01\x55\x52\xff\x50\x30\x8b\x08\x8b\x40\x04\x89\x4c"
                  "\x24\x10\x89\x44\x24\x14\x85\xc9\x0f\x84\xb6\x00\x00\x00\x8b\x6c\x24\x30\x8b\xcf\x8b\x45\x00\x8b"
                  "\x70\x0c\x8b\x07\xff\x50\x44\x6a\x00\x8d\x4c\x24\x14\x51\x50\x6a\x00\x8b\xcd\xff\xd6\x8b\x07\x8b"
                  "\xcf\xff\x90\xcc\x00\x00\x00\xa8\x01\x74\x7e"),
    Pin(0x11b08ad,"\x8b\x0b\xe8\x7c\xc7\xff\xff\x84\xc0\x75\x0c\x5f\x5e\x5d\x32\xc0\x5b\x83\xc4\x18\xc2\x0c\x00\x5f"
                  "\x5e\x5d\xb0\x01\x5b\x83\xc4\x18\xc2\x0c\x00"),
    Pin(0x11b08d0,"\x51\x53\x55\x56\x8b\x74\x24\x14\x89\x4c\x24\x0c\x8b\xce\x57\x8b\x06\xff\x50\x44\x8b\x16\x8b\xce"
                  "\x8b\xf8\xff\x52\x3c\x3b\xf8\x77\x5f\x80\x7c\x24\x20\x01\x8b\x6c\x24\x1c\x75\x40\x8b\x06\x8b\xce"
                  "\x33\xff\xff\x50\x4c\x85\xc0\x74\x33\x33\xdb\x0f\x1f\x44\x00\x00\x8b\x06\x8b\xce\x57\xff\x50\x50"
                  "\x8b\x4d\x00\x03\xcb\x51\x8b\x4c\x24\x14\x50\x56"),
    Pin(0x11b0929,"\x84\xc0\x74\x23\x8b\x06\x8b\xce\x47\x83\xc3\x1c\xff\x50\x4c\x3b\xf8\x72\xd4\x8b\x06\x8b\xce\xff"
                  "\x50\x44\x5f\x5e\x89\x45\x24\xb0\x01\x5d\x5b\x59\xc2\x0c\x00\x5f\x5e\x5d\x32\xc0\x5b\x59\xc2\x0c"
                  "\x00"),
    Pin(0x11e3f70,"\x56\x8b\xf1\x8b\x8e\x54\x02\x00\x00"),
    Pin(0x11e3fc5,"\x8b\x86\xb8\x06\x00\x00\x5f\x85\xc0\x74\x09\x50\xe8\x1a\x3f\xe1\xff"),
    Pin(0x1204c40,"\x8b\x44\x24\x0c\xc1\xe0\x05\x50\xff\xb1\xb8\x06\x00\x00\xff\x74\x24\x0c"),
    Pin(0x1204c57,"\x83\xc4\x0c\xc2\x0c\x00"),
    Pin(0x1205520,"\x8b\x54\x24\x04\x53\x55\x56\x8b\x02\x8b\x72\x04\x89\x44\x24\x10\x8b\x44\x24\x14\x57\x8b\x7a\x08"
                  "\x8b\x58\x08\x8b\x81\x44\x04\x00\x00\x8b\xce\x89\x44\x24\x18\x8b\x00\x8b\xa8\x08\x01\x00\x00\x8b"
                  "\x06\xff\x10\x8b\x4c\x24\x18\x2b\xdf\x53\x50\xff\x74\x24\x1c\xff\xd5\x5f\x5e\x5d\x5b\xc2\x0c\x00"),
    Pin(0x1231380,"\x56\x8b\xf1\x83\xbe\xb8\x07\x00\x00\x00\x74\x29\xe8\x4f\xdf\xfc\xff\x8b\x96\xb8\x07\x00\x00\x8b"
                  "\x02\x8b\x48\x40\x8d\x86\x7c\x07\x00\x00\x50\x52\xff\xd1\x85\xc0\x78\x0b\x8b\xce\xe8\x7f\xdf\xfc"
                  "\xff\xb0\x01\x5e\xc3\x32\xc0\x5e\xc3"),
    Pin(0x12405c0,"\x8b\xd1\x8b\x8a\x5c\x02\x00\x00\xff\xb2\xbc\x06\x00\x00\xc6\x42\x4c\x01\x6a\x20\x8b\x01\xff\xb2"
                  "\xb8\x06\x00\x00\xff\x10\xc3"),
    Pin(0x124a8c0,"\x8b\x44\x24\x04\x89\x81\x5c\x02\x00\x00\xc2\x08\x00"),
    Pin(0x124df20,"\x8d\x81\xa4\x06\x00\x00\xc2\x04\x00"),
    Pin(0x12a3480,"\x57\x56\x8b\x74\x24\x10\x8b\x4c\x24\x14\x8b\x7c\x24\x0c\x8b\xc1"),
};
struct Pointer { U va, target; };
constexpr Pointer operands[] = {
    {0x115c8e2,0x182ef6c},
    {0x115fcf4,0x141704c},
    {0x115fd10,0x1417024},
    {0x115fd21,0x141704c},
    {0x11610f5,0x182ef6c},
    {0x1161106,0x182ef6c},
    {0x1183598,0x182ef6c},
    {0x119410e,0x182eb20},
    {0x11ad03b,0x182ef6c},
    {0x11ae656,0x182eb20},
    {0x11b0790,0x182ef6c},
};
constexpr Pointer slots[] = {
    {0x1341138,0x078cb40}, {0x1409068,0x11696f0}, {0x14173a8,0x115c8d0},
    {0x14173ac,0x11616b0}, {0x14173b0,0x11610f0}, {0x14173c0,0x1185b40},
    {0x1428f10,0x04e74c0}, {0x1428f1c,0x1205520}, {0x1429070,0x04a4190},
    {0x1429064,0x0461180}, {0x1429078,0x04a4190}, {0x1429080,0x047af90}, {0x1429084,0x124df20},
    {0x14290d0,0x0447880}, {0x14290e8,0x0447880}, {0x1429100,0x0461180},
    {0x1429110,0x044a500}, {0x142913c,0x1204c40}
};
constexpr DWORD Executable = PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY | PAGE_EXECUTE_READWRITE;
bool Page(U va, U size, DWORD protection) {
    if (size > imageSize || va-Base > imageSize-size) return false;
    MEMORY_BASIC_INFORMATION m{};
    const U p = At(va);
    return VirtualQuery(reinterpret_cast<void*>(p),&m,sizeof(m)) && m.State == MEM_COMMIT &&
        m.AllocationBase == reinterpret_cast<void*>(image) && !(m.Protect & PAGE_GUARD) &&
        (m.Protect & protection) && p-reinterpret_cast<U>(m.BaseAddress)+size <= m.RegionSize;
}
U Dependencies() {
    for (const auto& c : code) {
        if (!Page(c.va,c.size,Executable)) return c.va;
        const auto* actual = reinterpret_cast<const uint8_t*>(At(c.va));
        if (c.va == 0x1194112) {
            if (const U owner = kntwr_frame_phases::ClothGate(image,c.va)) {
                if (actual[0] != 0xe9 || At(c.va)+5+Load(At(c.va)+1) != owner) return c.va;
                continue;
            }
        }
        // Only the exact owned raw Unlock and vertex callback redirects may
        // replace stock bytes. Validate the full surrounding pin and padding.
        if (c.va == 0x11ad03f || c.va == 0x11b0794) {
            const U site = c.va == 0x11ad03f ? 0x11ad048 : 0x11b081b;
            if (const U owner = kntwr_frame_phases::ClothGate(image,site)) {
                const U offset = site-c.va, end = offset+(site == 0x11ad048 ? 5 : 6);
                if (memcmp(actual,c.bytes,offset) || actual[offset] != 0xe9 || At(site)+5+Load(At(site)+1) != owner ||
                    (end == offset+6 && actual[offset+5] != 0x90) ||
                    memcmp(actual+end,c.bytes+end,c.size-end)) return site;
                continue;
            }
        }
        if (memcmp(actual,c.bytes,c.size)) return c.va;
    }
    for (const auto& p : operands)
        if (!Page(p.va,4,Executable) || Load(At(p.va)) != At(p.target)) return p.va;
    for (const auto& p : slots)
        if (!Page(p.va,4,PAGE_READONLY) || Load(At(p.va)) != At(p.target)) return p.va;
    constexpr Pointer shared[] = {{0x140ce78,0x1163530},{0x11b0924,0x11b0760},{0x1204c52,0x12a3480}};
    for (const auto& p : shared) {
        const U owner = kntwr_frame_phases::ClothGate(image,p.va);
        const U target = owner ? owner : At(p.target);
        if (p.va == 0x140ce78) {
            if (!Page(p.va,4,PAGE_READONLY) || Load(At(p.va)) != target) return p.va;
        } else if (!Page(p.va,5,Executable) || *reinterpret_cast<const uint8_t*>(At(p.va)) != 0xe8 ||
                   At(p.va)+5+Load(At(p.va)+1) != target) return p.va;
    }
    return 0;
}

struct Site {
    U va, size;
    void (*gate)();
    uint8_t stock[9], patch[9]{};
    bool owned = false, flush = false;
    DWORD protection = 0;
};
// Sorted so a shared page needs only one protection change. The alternate
// 11AD64A call can fill a VB; 11AE667 is pinned above to a null VB (IB only).
Site sites[] = {
    {0x115c8d0,7,CreateGate, {0x53,0x8b,0xd9,0x83,0x7b,0x14,0}},
    {0x11610f0,9,ReleaseGate,{0x56,0x8b,0xf1,0x8b,0x0d}},
    {0x1163530,9,RenderGate, {0x53,0x56,0x8b,0xf1,0xe8,0xf7,0x5c,2,0}},
    {0x116cf26,5,ResetGate,  {0xe9,0x55,0x44,0x0c,0}},
    {0x1194117,5,FillGate,   {0xe8,0x44,0x94,1,0}},
    {0x11ad64a,5,OtherGate,  {0xe8,0x11,0xff,0xff,0xff}},
    {0x11eb400,5,DestroyGate,{0xe8,0x6b,0x8b,0xff,0xff}},
    {0x12257ae,5,RebindGate, {0xe8,0x0d,0x51,2,0}},
    {0x14173b8,4,RingGate,   {}},
    {0x14173bc,4,LockGate,   {}},
    {0x1429138,4,UpdateGate, {}}
};
void Prepare(U base, U size) {
    // These targets stay immutable across Remove: a peer may have fetched a
    // pointer into the pinned runtime before the transaction restored stock.
    image = base; imageSize = size;
    rendererFirst = At(0x1189230); rendererNext = At(0x1163539);
    createNext = At(0x115c8d7); releaseNext = At(0x11610f9); deviceGlobal = At(0x182ef6c);
    nativeFill = At(0x11ad560); nativeUpdate = At(0x12405c0); nativeRebind = At(0x124a8c0);
    nativeDestroy = At(0x11e3f70); nativeReset = At(0x1231380);
    nativeLock = At(0x1183540); nativeRing = At(0x1183460); lockReturn = At(0x11b07ed);
    clothTable = At(0x1429034);
    for (auto& s : sites) {
        const U gate = reinterpret_cast<U>(s.gate);
        if (s.size == 4) {
            const U body = s.gate == RingGate ? nativeRing : s.gate == LockGate ? nativeLock : nativeUpdate;
            memcpy(s.stock,&body,4);
            memcpy(s.patch,&gate,4);
        } else {
            if (s.gate == ReleaseGate) memcpy(s.stock+5,&deviceGlobal,4);
            const U rel = gate-At(s.va)-5;
            s.patch[0] = s.size == 5 ? s.stock[0] : 0xe9;
            memcpy(s.patch+1,&rel,4);
            memset(s.patch+5,0x90,s.size-5);
        }
    }
}
bool Resident(const Site& s) { return s.owned || s.flush || s.protection; }
U Swap(bool install) {
    bool selected[_countof(sites)]{};
    U any = 0;
    for (const auto& s : sites) if (install || Resident(s)) any = s.va;
    if (!any) return 0;
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{})) return any;
    for (U i=0; i<peers.count; ++i) {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i],&c)) return any;
        for (const auto& s : sites)
            if (s.size > 4 && c.Eip > At(s.va) && c.Eip < At(s.va)+s.size) return s.va;
    }
    U refused = 0;
    for (U i=0; i<_countof(sites); ++i) {
        auto& s = sites[i];
        if (!install && !s.owned) continue;
        const DWORD protection = s.size == 4 ? (install ? PAGE_READONLY : PAGE_READONLY | PAGE_READWRITE) : Executable;
        auto* p = reinterpret_cast<void*>(At(s.va));
        if (!Page(s.va,s.size,protection)) {
            if (install) return s.va;
            refused = s.va;
        } else if (!install && !memcmp(p,s.stock,s.size)) s.owned = false;
        else if (memcmp(p,install ? s.stock : s.patch,s.size)) {
            if (install) return s.va;
            refused = s.va; // Preserve a replacement and still restore our other sites.
        } else selected[i] = true;
    }
    if (install) if (const U bad = Dependencies()) return bad;
    U page = 0;
    bool ready = true;
    for (U i=0; i<_countof(sites); ++i) if (selected[i]) {
        auto& s = sites[i];
        if ((s.va&~0xfffu) == page) continue;
        page = s.va&~0xfffu;
        DWORD old;
        if (!VirtualProtect(reinterpret_cast<void*>(At(s.va)),s.size,
                s.size == 4 ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE,&old)) {
            ready = false; refused = s.va; break;
        }
        if (!s.protection) s.protection = old;
    }
    if (ready) for (U i=0; i<_countof(sites); ++i) if (selected[i]) {
        auto& s = sites[i];
        memcpy(reinterpret_cast<void*>(At(s.va)),install ? s.patch : s.stock,s.size);
        s.owned = install;
        s.flush = s.size != 4;
    }
    for (U i=_countof(sites); i; --i) {
        auto& s = sites[i-1];
        void* p = reinterpret_cast<void*>(At(s.va));
        DWORD old;
        if (s.flush && FlushInstructionCache(GetCurrentProcess(),p,s.size)) s.flush = false;
        if (s.protection && VirtualProtect(p,s.size,s.protection,&old)) s.protection = 0;
        if (s.flush || s.protection) refused = s.va;
    }
    return refused;
}
U Refuse(U reason) {
    totals[LastRefusal] = reason;
    return reason;
}
} // namespace

U Install(U base, U size, U tid) {
    if (!base || !tid || size < 0x182ef70-Base || size > UINT32_MAX-base ||
        (image && (image != base || imageSize != size)) || admission != Closed) return Refuse(ERROR_INVALID_PARAMETER);
    for (const auto& s : sites) if (Resident(s)) return Refuse(s.va);
    if (!image) Prepare(base,size);
    if (const U error = Swap(true)) {
        const U rollback = Remove();
        return Refuse(rollback ? rollback : error);
    }
    mainThread = tid;
    InterlockedIncrement(&sequence);
    for (U i=Renderers; i<Words; ++i) totals[i] = 0;
    totals[Installed] = 1;
    InterlockedIncrement(&sequence);
    InterlockedExchange(&admission,0);
    return 0;
}
U Remove() {
    InterlockedOr(&admission,Closed);
    const ULONGLONG deadline = GetTickCount64()+15000;
    while (admission != Closed || writers) {
        if (GetTickCount64() >= deadline) return Refuse(ERROR_TIMEOUT);
        Sleep(1);
    }
    const U error = Swap(false);
    if (error) return Refuse(error);
    totals[Installed] = 0;
    return 0;
}
void Snapshot(volatile U* words) {
    for (;;) {
        const LONG before = sequence;
        if (before&1) { YieldProcessor(); continue; }
        for (U i=0; i<Words; ++i) words[i] = totals[i];
        if (before == sequence) return;
    }
}
} // namespace kntwr_cloth_stream
