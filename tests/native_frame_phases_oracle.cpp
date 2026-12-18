// Private stock image only. The smoke mode uses the real provider, not the oracle observer.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "kntwr_runtime.h"
#include "native_image_relocation.h"
#include "render/native_frame_phases.h"

namespace p = kntwr_frame_phases;
using U = uint32_t;
using B = uint8_t;
using Effects = void (__fastcall *)(void*, void*, U, U);
constexpr U unknown = UINT32_MAX;
constexpr U slots[] = {0x1340aac,0x1340aa8,0x1341178,0x1426e44,0x132dce4,0x132dce0,0x140ce78,
                       0x140b3f0,0x1412f20,0x142ce60,0x140b900,0x1425ef8,0x132dd18};
struct Call { U va, target; B stock[5]; };
constexpr Call calls[] = {{0x1188680,0x1188aa0,{0xe8,0x1b,4,0,0}}, {0x11886be,0x1188f40,{0xe8,0x7d,8,0,0}},
                          {0x1188e64,0x1193db0,{0xe8,0x47,0xaf,0,0}},
                          {0x114be5f,0x1193db0,{0xe8,0x4c,0x7f,4,0}},
                          {0x114c54d,0x1193db0,{0xe8,0x5e,0x78,4,0}},
                          {0x11634ff,0x1193db0,{0xe8,0xac,0x08,3,0}},
                          {0x116dd8d,0x1193db0,{0xe8,0x1e,0x60,2,0}},
                          {0x119493f,0x1193db0,{0xe8,0x6c,0xf4,0xff,0xff}},
                          {0x1188e6f,0x11570d0,{0xe8,0x5c,0xe2,0xfc,0xff}},
                          {0x1188ea3,0x1189120,{0xe8,0x78,2,0,0}},
                          {0x1188eda,0x1189120,{0xe8,0x41,2,0,0}},
                          {0x11b0924,0x11b0760,{0xe8,0x37,0xfe,0xff,0xff}},
                          {0x1204c52,0x12a3480,{0xe8,0x29,0xe8,9,0}}};
constexpr U copyCall = 12;
constexpr U clothPins[] = {0x1429138,0x142913c,0x1409068,0x1428f1c,0x14173bc,0x1341138,
                           0x1429078,0x1429080,0x1429084,0x14290d0,0x14290e8,0x1428f10};
constexpr U cleanup = 8, frameSprites = 9, depthSprites = 10;
constexpr U CallCount = sizeof(calls)/sizeof(calls[0]);
constexpr U batchBegin = 0x1193eda, batchEnd = 0x1194873;
constexpr B beginBytes[] = {0x8b,0x91,0xfc,0,0,0}, endBytes[] = {0x8b,7,0x8b,0xcf,0x8b,0x40,0x0c};
constexpr U SlotCount = sizeof(slots) / sizeof(slots[0]);
U base, sizeOfImage, tid, originals[SlotCount], self[128], manager[64];
U At(U va) { return base + va - 0x400000; }
U Pointer(U va) { return *reinterpret_cast<const volatile U*>(At(va)); }
U Slot(p::Phase phase) { return Pointer(slots[phase-1]); } // first seven phases are all slots
U Destination(const Call& call) {
    return At(call.va)+5+Pointer(call.va+1);
}
void Check(bool ok, const char* what) {
    if (!ok) { std::fprintf(stderr,"FAIL: %s\n",what); std::exit(1); }
}
void ReadOnly(U va) {
    DWORD old;
    Check(VirtualProtect(reinterpret_cast<void*>(At(va)),4,PAGE_READONLY,&old) != 0,"read-only slot page");
}
void Foreign(U va, U value) {
    DWORD old;
    auto* slot = reinterpret_cast<U*>(At(va));
    Check(VirtualProtect(slot,4,PAGE_READWRITE,&old) != 0,"change private fixture slot");
    *slot = value;
    ReadOnly(va);
}
void Map(const char* path) {
    FILE* f = std::fopen(path,"rb");
    Check(f && !std::fseek(f,0,SEEK_END),"open stock image");
    const long n = std::ftell(f); std::rewind(f);
    Check(n > 0 && n < 256*1024*1024,"image extent");
    std::vector<B> bytes(n);
    Check(std::fread(bytes.data(),1,n,f) == bytes.size(),"read stock image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg; B hash[32]; char hex[65];
    Check(!BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0) &&
          !BCryptHash(alg,nullptr,0,bytes.data(),n,hash,32),"SHA-256");
    BCryptCloseAlgorithmProvider(alg,0);
    for (U i=0; i<32; ++i) std::snprintf(hex+2*i,3,"%02x",hash[i]);
    Check(!std::strcmp(hex,KNTWR_STOCK_IMAGE_SHA256),"exact stock image");
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data()+reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data())->e_lfanew);
    sizeOfImage = nt->OptionalHeader.SizeOfImage;
    auto* image = static_cast<B*>(VirtualAlloc(nullptr,sizeOfImage,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
    Check(image != nullptr,"private mapping"); base = reinterpret_cast<U>(image);
    std::memcpy(image,bytes.data(),nt->OptionalHeader.SizeOfHeaders);
    const auto* section = IMAGE_FIRST_SECTION(nt);
    for (U i=0; i<nt->FileHeader.NumberOfSections; ++i, ++section)
        std::memcpy(image+section->VirtualAddress,bytes.data()+section->PointerToRawData,
                    std::min(section->Misc.VirtualSize,section->SizeOfRawData));
    Check(RelocateNativeImage(image,sizeOfImage,nt,base-0x400000),"loader relocations");
    for (U i=0; i<SlotCount; ++i) { ReadOnly(slots[i]); originals[i] = Pointer(slots[i]); }
    for (U va : clothPins) ReadOnly(va);
    DWORD old;
    for (const auto& call : calls)
        Check(VirtualProtect(reinterpret_cast<void*>(At(call.va)),5,PAGE_EXECUTE_READ,&old) != 0,"RX call page");
    for (U va : {batchBegin,batchEnd})
        Check(VirtualProtect(reinterpret_cast<void*>(At(va)),7,PAGE_EXECUTE_READ,&old) != 0,"RX inline page");
    FlushInstructionCache(GetCurrentProcess(),image,sizeOfImage);
}

// Independent wire reader. Never use the producer's struct layout in the oracle.
struct Event { U version, phase, thread, sequence; uint64_t begin, end; U counts[3], flags; };
struct Typed {
    U version, thread, sequence, mesh;
    uint64_t begin, end, ticks;
    U view, calls, work, attempts, flags, unclosed;
};
struct UploadEvent {
    U version, thread, sequence, flags;
    uint64_t begin, end, ticks, repeatTicks, bytes, repeatBytes;
    U calls, copies, first, repeats, failures, early, changes, unqualified;
    U collisions, mismatches, samples, different, skipped, views, repeatViews, reserved;
};
Event events[384];
Typed typed[384];
UploadEvent upload;
U written, summaries, uploads;
void Observe(const void* data, U bytes) {
    if (bytes == 128) {
        ++uploads;
        std::memcpy(&upload,data,128);
        Check(written && upload.version == 1 && upload.thread == tid && upload.sequence == written+summaries+uploads &&
              !upload.reserved && events[written-1].phase == 7 && upload.begin == events[written-1].begin &&
              upload.end == events[written-1].end && upload.repeatTicks <= upload.ticks && upload.ticks <= upload.end-upload.begin,
              "128-byte upload witness follows matching renderer and typed summaries");
    } else if (bytes == 64) {
        Check(summaries < sizeof(typed)/sizeof(typed[0]) && written,"bounded summary follows a completion");
        auto& t = typed[summaries++]; std::memcpy(&t,data,64);
        const auto& outer = events[written-1];
        Check(t.version == 1 && t.thread == tid && t.sequence == written+summaries+uploads &&
              ((outer.phase == 7 && t.begin == outer.begin && t.end == outer.end && t.ticks <= t.end-t.begin) ||
               (outer.phase == 12 && (t.flags&8) && !t.begin && !t.end && !t.ticks)),"typed identity, bounds, sequence");
    } else {
        Check(bytes == 48 && written < sizeof(events)/sizeof(events[0]),"48-byte completion");
        auto& r = events[written++]; std::memcpy(&r,data,48);
        Check(r.version == 1 && r.thread == tid && r.sequence == written+summaries+uploads && r.begin && r.end >= r.begin,"completion header/order/QPC");
    }
    SetLastError(1234);
    __asm { fninit }
    __asm { pxor xmm7, xmm7 }
}
void Last(p::Phase phase, U c0=unknown, U c1=unknown, U c2=unknown, U flags=0) {
    Check(written != 0,"expected completion");
    const auto& e = events[written-1];
    Check(e.phase == phase && e.counts[0] == c0 && e.counts[1] == c1 && e.counts[2] == c2 && e.flags == flags,"phase, raw counts, flags");
}
void BypassAndNull() {
    self[0xf8/4] = 12345; self[0x130/4] = 1;
    p::InvokeOwner(self,nullptr,17,p::Verlet,reinterpret_cast<p::Body>(Slot(p::Verlet)));
    Check(!self[0x130/4],"untouched native Verlet bypass cleared once");
    self[0x54/4] = 0;
    reinterpret_cast<Effects>(Slot(p::BulkEffects))(self,nullptr,0x3f000000,77);
}
void __fastcall Nested(void* obj, void* edx, U arg) {
    Check(obj == self && edx == manager && arg == 19,"owner ECX, EDX and RET 4 argument");
    self[0x38/4] = 0;
    BypassAndNull();
}
void __fastcall Throw(void*, void*, U) { RaiseException(0xe0004321,0,0,nullptr); }
void Exceptional() {
    __try { p::InvokeOwner(self,nullptr,0,p::EntityDisplay,&Throw); Check(false,"native exception propagated"); }
    __except (GetExceptionCode() == 0xe0004321 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
}
void __fastcall One(void* obj, void* edx, U arg) {
    Check(obj == self && edx == manager && arg == 81,"one-argument parent");
    ++self[0x18/4];
}
void __fastcall Two(void* obj, void* edx, U a, U b) {
    Check(obj == self && edx == manager && a == 0x3f000000 && b == 77,"two-argument parent");
    ++manager[0xc8/4];
}
// Only after pin validation, stand in for bodies that require the full renderer/game heap.
struct Fixture {
    U address, size; B original[5];
    void Write(const B* bytes) {
        auto* code = reinterpret_cast<B*>(address);
        DWORD old, unused;
        Check(VirtualProtect(code,size,PAGE_EXECUTE_READWRITE,&old) != 0,"writable private code");
        std::memcpy(code,bytes,size);
        Check(FlushInstructionCache(GetCurrentProcess(),code,size) && VirtualProtect(code,size,old,&unused),"restore private code protection");
    }
    Fixture(U from, U to) : address(from), size(5) {
        std::memcpy(original,reinterpret_cast<void*>(address),size);
        B jump[5] = {0xe9};
        const U rel = to-from-5; std::memcpy(jump+1,&rel,4);
        Write(jump);
    }
    template<size_t N> Fixture(U from, const B (&bytes)[N]) : address(from), size(N) {
        static_assert(N <= 5);
        std::memcpy(original,reinterpret_cast<void*>(address),size);
        Write(bytes);
    }
    ~Fixture() { Write(original); }
};
alignas(16) B saved[512];
U before[5], after[6], marker=0x6789abcd, inputMx=0x3f80, outputMx=0x5f80;
__declspec(naked) void RenderBody() {
    __asm {
        mov before[0], ecx
        mov before[4], edx
        movd before[8], xmm7
        stmxcsr before[12]
        pushfd
        pop before[16]
        fld1
        ldmxcsr outputMx
        mov eax, 0A1B2C37Eh
        mov edx, 0BADF00Dh
        movd xmm7, eax
        mov dword ptr fs:[34h], 987
        stc
        ret
    }
}
__declspec(naked) void __cdecl RenderParent(U, U) {
    __asm {
        fxsave saved
        fninit
        ldmxcsr inputMx
        movd xmm7, marker
        mov ecx, 1234
        mov edx, 5678
        cmp dword ptr [esp+8], 0
        je noArgs
        push 192
        push 2
        push 1
        stc
        call dword ptr [esp+16]
        lea esp, [esp+12]
        jmp returned
    noArgs:
        stc
        call dword ptr [esp+4]
    returned:
        mov after[0], eax
        mov after[4], edx
        movd after[8], xmm7
        stmxcsr after[12]
        pushfd
        pop after[16]
        fstp dword ptr after[20]
        fxrstor saved
        ret
    }
}
void EffectCountFixture() {
    U owners[3][12]{}, nodes[3], children[17]{};
    const U sizes[] = {5,17,0};
    self[0x54/4] = reinterpret_cast<U>(manager);
    manager[0xc4/4] = 3;
    manager[0xcc/4] = reinterpret_cast<U>(nodes);
    for (U i=0; i<3; ++i) {
        nodes[i] = reinterpret_cast<U>(owners[i]);
        owners[i][0] = At(0x1426eac);
        owners[i][0x10/4] = reinterpret_cast<U>(manager);
        owners[i][0x24/4] = owners[i][0x28/4] = sizes[i];
        owners[i][0x2c/4] = sizes[i] ? reinterpret_cast<U>(children) : 0;
    }
    const auto census = [](U count,U sum=unknown,U largest=unknown) {
        manager[0xc8/4] = count;
        reinterpret_cast<Effects>(Slot(p::BulkEffects))(self,manager,0x3f000000,77);
        Last(p::BulkEffects,count,sum,largest,sum == unknown ? 1 : 0);
        Check(manager[0xc8/4] == count+1,"effect node count sampled before the unmodified parent call");
    };
    census(3,22,17);
    census(0,0,0);
    owners[2][0] = At(0x1426f18);
    census(3); // Never publish a prefix sum for a different owner type.
    owners[2][0] = At(0x1426eac);
    owners[1][0x28/4] = 18;
    census(3); // Exceeds capacity.
    owners[1][0x28/4] = 17;
    owners[2][0x10/4] = 0;
    census(3); // Foreign manager.
    nodes[2] = 0;
    census(3);
    manager[0xc4/4] = 4097;
    census(4097);
    manager[0xcc/4] = 0;
}
void Shapes() {
    Fixture publish(originals[1],reinterpret_cast<U>(&One)), update(originals[4],reinterpret_cast<U>(&One));
    Fixture display(originals[5],reinterpret_cast<U>(&One)), effects(originals[3],reinterpret_cast<U>(&Two));
    Fixture renderer(originals[6],reinterpret_cast<U>(&RenderBody));
    self[0x18/4] = 106;
    for (auto phase : {p::EntityPublication,p::BattleUiUpdate,p::BattleUiDisplay}) {
        reinterpret_cast<p::Body>(Slot(phase))(self,manager,81);
        Last(phase,phase == p::EntityPublication ? 106 : unknown);
    }
    Check(self[0x18/4] == 109,"all three bodies executed once");
    EffectCountFixture();
    self[0x54/4] = 1;
    reinterpret_cast<Effects>(Slot(p::BulkEffects))(self,manager,0x3f000000,77);
    Last(p::BulkEffects,unknown,unknown,unknown,1);
    Fixture copyBody(At(calls[copyCall].target),reinterpret_cast<U>(&RenderBody));
    for (U shape=0; shape<2; ++shape) {
        RenderParent(shape ? Destination(calls[copyCall]) : Slot(p::Renderer),shape);
        Check(GetLastError() == 987 && before[0] == 1234 && before[1] == 5678 && before[2] == marker &&
              before[3] == inputMx && (before[4]&1) && after[0] == 0xa1b2c37e && after[1] == 0xbadf00d &&
              after[2] == after[0] && after[3] == outputMx && (after[4]&1) && after[5] == 0x3f800000,
              "renderer/cdecl copy RET, AL/EAX, EDX, CF, XMM, MXCSR, x87 and LastError");
    }
    Last(p::Renderer);
}
using NoArg = void (__fastcall *)(void*,void*);
using Submit = U (__fastcall *)(void*,void*,U);
U view[0x8e4/4], queue[28], bins[3][4], active[] = {1,0,0x100};
U visits;
void __fastcall Visit(void* obj, void* edx) {
    Check(obj == view && edx == manager,"sweep receiver and EDX");
    ++visits;
}
// Enter each private redirected instruction with the original ESP-relative
// counter at +18/+14. A RET at its continuation returns to the fixture.
U beginSite, endSite, batchMesh[0x6c0/4], descriptor[3], iteratorObject[1], delta, skipEnd;
U seen[12];
__declspec(naked) void RunBatch() {
    __asm {
        pushad
        fxsave saved
        fninit
        fld1
        ldmxcsr inputMx
        movd xmm7, marker
        sub esp, 32
        mov dword ptr [esp+14h], 37
        mov dword ptr fs:[34h], 482
        lea esi, batchMesh
        lea ebx, descriptor
        lea edi, iteratorObject
        mov ecx, [esi]
        stc
        call dword ptr [beginSite]
        mov seen[0], edx
        mov seen[4], esi
        mov seen[8], ebx
        pushfd
        pop seen[12]
        cmp skipEnd, 0
        jne finish
        mov eax, delta
        add [esp+14h], eax
        lea esp, [esp+4]
        stc
        call dword ptr [endSite]
        lea esp, [esp-4]
        mov seen[16], eax
        mov seen[20], ecx
        mov seen[24], edi
        pushfd
        pop seen[28]
    finish:
        movd seen[32], xmm7
        stmxcsr seen[36]
        fstp dword ptr seen[40]
        mov eax, fs:[34h]
        mov seen[44], eax
        add esp, 32
        fxrstor saved
        popad
        ret
    }
}
void Batch(U table, U work, U attempts, bool unfinished = false) {
    batchMesh[0] = At(table);
    batchMesh[0x60/4] = batchMesh[0x80/4] = batchMesh[0x258/4] = 123;
    if (table == 0x1429034) {
        batchMesh[0x50/4] = 3*work;
        batchMesh[0x6bc/4] = work;
    } else if (table == 0x1425c14) batchMesh[0x60/4] = work;
    else if (table == 0x1426570) batchMesh[0x258/4] = work;
    else batchMesh[0x80/4] = work;
    descriptor[2] = reinterpret_cast<U>(batchMesh);
    iteratorObject[0] = At(0x140b38c);
    delta = attempts; skipEnd = unfinished;
    RunBatch();
    Check(seen[0] == Pointer(table+0xfc) && seen[1] == descriptor[2] && seen[2] == reinterpret_cast<U>(descriptor) &&
          (seen[3]&1) && (unfinished || (seen[4] == Pointer(0x140b38c+12) && seen[5] == reinterpret_cast<U>(iteratorObject) &&
          seen[6] == seen[5] && (seen[7]&1))) && seen[8] == marker && seen[9] == inputMx &&
          seen[10] == 0x3f800000 && seen[11] == 482,"displaced instructions, GPR, flags, XMM, MXCSR, x87, LastError");
}
enum class Scenario { Empty, Calibration, Unclosed, Exception, Overflow, Full, Nested, NestedRenderer, Clean, TwoViews, EmptyRenderer, Unbound, Cloth };
Scenario scenario;
U secondary;
void SubmitAt(U address);
void __cdecl NestedSubmission() {
    scenario = Scenario::Clean;
    SubmitAt(secondary);
}
// Exercise a secondary queue while a primary batch is still open. Each
// native invocation has its own draw counter, even though both use one view.
__declspec(naked) void OuterBatch() {
    __asm {
        pushad
        sub esp, 32
        lea esi, batchMesh
        lea ebx, descriptor
        lea edi, iteratorObject
        mov ecx, [esi]
        mov dword ptr [esp+14h], 3
        call dword ptr [beginSite]
        call NestedSubmission
        mov dword ptr [esp+14h], 5
        add esp, 4
        call dword ptr [endSite]
        add esp, 28
        popad
        ret
    }
}
U __fastcall SubmitBody(void* obj, void* edx, U arg) {
    Check(obj == queue && edx == manager && arg == reinterpret_cast<U>(view),"direct submission ECX, EDX and view");
    switch (scenario) {
    case Scenario::Calibration:
        Batch(0x142d6ec,100,1); Batch(0x142d6ec,200,2);
        Batch(0x1425c14,7,4); Batch(0x14149a4,123,0);
        break;
    case Scenario::Unclosed:
    case Scenario::Exception:
        Batch(0x142d828,14,0,true);
        if (scenario == Scenario::Exception) Throw(nullptr,nullptr,0);
        break;
    case Scenario::Overflow:
        for (U i=0; i<3; ++i) Batch(0x1429034,unknown/3,i == 2 ? unknown : 0);
        break;
    case Scenario::Full:
        for (U i=0; i<257; ++i) Batch(0x1400000+4*i,0,1);
        break;
    case Scenario::Nested:
        batchMesh[0] = At(0x142d828);
        batchMesh[0x80/4] = 73;
        OuterBatch();
        break;
    case Scenario::NestedRenderer:
        scenario = Scenario::EmptyRenderer;
        reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
        break;
    case Scenario::Cloth:
        Batch(0x1429034,11,1); Batch(0x1429034,13,1);
        break;
    case Scenario::TwoViews:
    case Scenario::Clean: Batch(0x1426570,31,5); break;
    case Scenario::Unbound:
    case Scenario::EmptyRenderer:
    case Scenario::Empty: break;
    }
    return 0x9abcde73;
}
void SubmitAt(U address) {
    Check(reinterpret_cast<Submit>(address)(queue,manager,reinterpret_cast<U>(view)) == 0x9abcde73,"submission RET 4, AL and EAX");
}
void ExceptionalSubmit() {
    __try { SubmitAt(At(calls[2].va)-4); Check(false,"submission exception propagated"); }
    __except (GetExceptionCode() == 0xe0004321 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
}
void __fastcall Prepare(void* obj, void* edx) {
    Check(obj == self && edx == manager,"preparation receiver");
    view[0x18/4] = 17; view[0x8dc/4] = 29;
    for (U i=7; i<=10; ++i) {
        view[0] = At(slots[i]-0x64);
        reinterpret_cast<NoArg>(Pointer(slots[i]))(view,manager);
    }
    view[0] = At(0x140b38c);
    queue[0x14/4] = 3;
    queue[0x38/4] = reinterpret_cast<U>(bins);
    queue[0x68/4] = reinterpret_cast<U>(active);
    bins[0][2] = 11; bins[1][2] = unknown; bins[2][2] = 7;
    SubmitAt(At(calls[2].va)-4);
}
void __fastcall Present(void* obj, void* edx) {
    Check(obj == self && edx == manager,"delayed present receiver");
    ++visits;
}
void __fastcall RenderViews(void* obj, void* edx) {
    for (U i=0; i<2; ++i) reinterpret_cast<NoArg>(At(calls[i].va))(obj,edx);
}
void __fastcall OnlySubmission(void*,void*) {
    if (scenario == Scenario::EmptyRenderer) return;
    if (scenario == Scenario::Unbound) {
        // The old diagnostic saw these begins with Renderer current but no Submission.
        for (U i=0; i<3; ++i) Batch(0x1426570,31,5);
        return;
    }
    if (scenario == Scenario::Exception) ExceptionalSubmit();
    else SubmitAt(scenario == Scenario::Clean ? secondary : At(calls[2].va)-4);
    if (scenario == Scenario::TwoViews) {
        view[0] = At(0x140b89c);
        SubmitAt(At(calls[2].va)-4);
        view[0] = At(0x140b38c);
    }
}
void TypedCases() {
    Fixture renderer(originals[6],reinterpret_cast<U>(&OnlySubmission));
    const auto run = [](Scenario which, U expected) {
        scenario = which;
        const U first = summaries;
        reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
        Check(summaries == first+expected,"exact typed summary cardinality");
        return typed+first;
    };
    for (auto which : {Scenario::Unclosed,Scenario::Exception,Scenario::NestedRenderer}) {
        const auto& loss = *run(which,1);
        Check(loss.flags == (which == Scenario::NestedRenderer ? 8u : 2u) && loss.unclosed == 1 && !loss.calls &&
              !loss.ticks && !loss.attempts && loss.mesh == unknown && loss.view == unknown && loss.work == unknown,
              "unfinished, unwound and nested scopes are not successful work");
    }
    const auto& unbound = *run(Scenario::Unbound,1);
    Check(unbound.flags == 8 && unbound.unclosed == 3 && !unbound.calls && !unbound.ticks,
          "unbound native batches remain visible and excluded");
    const auto& overflow = *run(Scenario::Overflow,1);
    Check(overflow.mesh == 0x1429034 && overflow.flags == 1 && overflow.work == unknown &&
          overflow.attempts == unknown && overflow.calls == 3,"cloth sum reaching unknown sentinel and draw wrap are flagged");
    const auto* full = run(Scenario::Full,257);
    Check(full[255].mesh == 0x14003fc && full[255].calls == 1 && full[256].flags == 4 &&
          full[256].unclosed == 1 && !full[256].ticks && !full[256].calls,"capacity overflow is explicit, never a fabricated duration");
    const B pushView[] = {0xff,0x74,0x24,0x04}, ret4[] = {0xc2,4,0};
    for (U i=3; i<cleanup; ++i) {
        secondary = At(calls[i].va)-4;
        Fixture caller(secondary,pushView), continuation(secondary+9,ret4);
        const U start = written;
        const auto& clean = *run(Scenario::Clean,1);
        Check(written == start+2 && events[start].phase == p::Submission && events[start].counts[2] == 0x140b38c &&
              clean.mesh == 0x1426570 && clean.calls == 1 && clean.work == 31 && clean.attempts == 5 &&
              !clean.flags && !clean.unclosed,"secondary E8 gets its own Submission and typed particle batch");
        if (i == 3) {
            const U nested = written;
            const auto* pair = run(Scenario::Nested,2);
            const auto& inner = events[nested];
            const auto& outer = events[nested+1];
            Check(inner.phase == 12 && outer.phase == 12 && outer.begin <= inner.begin && inner.end <= outer.end &&
                  pair[0].mesh == 0x1426570 && pair[0].attempts == 5 && pair[1].mesh == 0x142d828 &&
                  pair[1].attempts == 2 && pair[1].work == 73 && !pair[0].flags && !pair[1].flags &&
                  pair[1].ticks <= outer.end-outer.begin-(inner.end-inner.begin) && pair[0].ticks <= inner.end-inner.begin,
                  "nested calls retain independent counters and disjoint typed time");
        }
    }
    const auto& cloth = *run(Scenario::Cloth,1);
    Check(cloth.mesh == 0x1429034 && cloth.calls == 2 && cloth.work == 24 && cloth.attempts == 2 && !cloth.flags,
          "cloth work sums raw triangles per batch, not the threefold vertex count");
    const auto* pair = run(Scenario::TwoViews,2);
    Check(pair[0].view == 0x140b38c && pair[1].view == 0x140b89c && pair[0].mesh == pair[1].mesh &&
          pair[0].calls == 1 && pair[1].calls == 1,"same mesh in separate views remains distinct");
    run(Scenario::Empty,0);
}
void RendererSplit(bool smoke) {
    // Execute the actual redirected E8s on the private image. Supply only their
    // immediate caller/return and bodies that otherwise need a live D3D device.
    const B ret[] = {0xc3}, pushView[] = {0xff,0x74,0x24,0x04}, ret4[] = {0xc2,4,0};
    Fixture afterPresent(At(calls[0].va)+5,ret), afterPrepare(At(calls[1].va)+5,ret);
    Fixture beforeSubmit(At(calls[2].va)-4,pushView), afterSubmit(At(calls[2].va)+5,ret4);
    Fixture renderer(originals[6],reinterpret_cast<U>(&RenderViews)), present(At(calls[0].target),reinterpret_cast<U>(&Present));
    Fixture prepare(At(calls[1].target),reinterpret_cast<U>(&Prepare)), submit(At(calls[2].target),reinterpret_cast<U>(&SubmitBody));
    Fixture registered(originals[7],reinterpret_cast<U>(&Visit)), shadow(originals[10],reinterpret_cast<U>(&Visit));
    beginSite = At(batchBegin); endSite = At(batchEnd);
    Fixture beginReturn(beginSite+sizeof(beginBytes),ret), endReturn(endSite+sizeof(endBytes),ret);
    const U first = written;
    scenario = Scenario::Calibration;
    reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
    scenario = Scenario::Empty;
    Check(visits == 5,"delayed present and four sweeps exactly once");

    U meshes[2][25]{};
    U groups[2][3] = {{reinterpret_cast<U>(meshes[0]),0,5},{reinterpret_cast<U>(meshes[1]),0,8}};
    U list[] = {reinterpret_cast<U>(groups[0]),reinterpret_cast<U>(groups[1])};
    self[0x80/4] = 2; self[0x84/4] = reinterpret_cast<U>(list);
    reinterpret_cast<p::Body>(Pointer(slots[11]))(self,manager,0x3f000000);
    Check(!groups[0][2] && !groups[1][2] && meshes[0][24] == 5 && meshes[1][24] == 8 &&
          self[0x58/4] == 0x3f000000,"stock exchange publishes reserved impostor counts");
    if (smoke) return;

    const Event* e = events+first;
    Check(written == first+9 && e[0].phase == 8 && e[6].phase == 9 && e[7].phase == 7 && e[8].phase == 13 &&
          e[7].begin <= e[0].begin && e[0].end <= e[6].begin && e[6].end <= e[7].end &&
          e[7].end <= e[8].begin,"delayed present and view work inside Renderer, publication outside");
    for (U i=1; i<=5; ++i) {
        Check(e[6].begin <= e[i].begin && e[i].end <= e[6].end && !e[i].flags,"view contains sweeps and submission");
        if (i<=4) Check(e[i].phase == (i==4 ? 11u : 10u) && e[i].counts[0] == (i==4 ? 29u : 17u) &&
                        e[i].counts[1] == slots[6+i]-0x64 && e[i].counts[2] == unknown,"view identity and registered count");
    }
    Check(e[5].phase == 12 && e[5].counts[0] == 3 && e[5].counts[1] == 18 && e[5].counts[2] == 0x140b38c,
          "only active bins contribute queued records");
    Last(p::ImpostorPublication,13,2);
    Check(summaries == 3 && typed[0].mesh == 0x142d6ec && typed[0].calls == 2 && typed[0].work == 300 && typed[0].attempts == 3 &&
          typed[1].mesh == 0x1425c14 && typed[1].calls == 1 && typed[1].work == 7 && typed[1].attempts == 4 &&
          typed[2].mesh == 0x14149a4 && typed[2].calls == 1 && typed[2].work == unknown && !typed[2].attempts &&
          typed[0].ticks+typed[1].ticks+typed[2].ticks <= e[5].end-e[5].begin,"typed batches aggregate disjoint work in Submission");
    for (U i=0; i<3; ++i)
        Check(typed[i].view == 0x140b38c && !typed[i].flags && !typed[i].unclosed,"normalized view and clean typed scope");
    TypedCases();
    { Fixture throwing(At(calls[2].target),reinterpret_cast<U>(&Throw));
      ExceptionalSubmit(); Last(p::Submission,3,18,0x140b38c,2); }
    bins[0][2] = unknown-2;
    SubmitAt(At(calls[2].va)-4); Last(p::Submission,3,unknown,0x140b38c,1);
    queue[0x14/4] = 4097;
    SubmitAt(At(calls[2].va)-4); Last(p::Submission,4097,unknown,0x140b38c,1);
    queue[0x14/4] = 0; queue[0x38/4] = queue[0x68/4] = 0;
    SubmitAt(At(calls[2].va)-4); Last(p::Submission,0,0,0x140b38c);
    Check(typed[summaries-1].flags == 8 && typed[summaries-1].unclosed == 1,"outside-renderer Submission is explicit");
    Fixture publish(originals[11],reinterpret_cast<U>(&One));
    list[1] = 0;
    reinterpret_cast<p::Body>(Pointer(slots[11]))(self,manager,81);
    Last(p::ImpostorPublication,unknown,2,unknown,1);
    self[0x80/4] = 4097;
    reinterpret_cast<p::Body>(Pointer(slots[11]))(self,manager,81);
    Last(p::ImpostorPublication,unknown,4097,unknown,1);
}

// Keep the stock cleanup loop, both selector pushes, singleton lookup, listener
// iteration and DB2100 this-adjustment. Substitute only external/device/UI work.
U rendererData[0x69c14/4], battle[0xe0/4], released, callbacks, mode;
bool throwSprite;
void __fastcall ReleaseRecord(void*,void*) { ++released; }
void __fastcall SetMode(void* obj,void*,U value) {
    Check(obj == rendererData+0x1c/4 && value == mode,"native selector becomes mode 1/2");
}
B __fastcall DrawSprite(void* obj, void* edx, U a, U b, U enabled) {
    Check(obj == battle && edx == reinterpret_cast<void*>(At(0x132dd08)) && enabled == 1 &&
          a == reinterpret_cast<U>(rendererData+0x1c/4) && b == reinterpret_cast<U>(rendererData+0x699ac/4),
          "stock listener adjusted this, EDX and two sprite operands");
    ++callbacks;
    if (throwSprite) RaiseException(0xe0004321,0,0,nullptr);
    return 0x7e;
}
void OutsideSprite() {
    using Listener = B (__fastcall *)(void*,void*,U,U);
    const U first = written, visitsBefore = callbacks;
    const B al = reinterpret_cast<Listener>(Pointer(slots[12]))(battle+5,reinterpret_cast<void*>(At(0x132dd08)),
        reinterpret_cast<U>(rendererData+0x1c/4),reinterpret_cast<U>(rendererData+0x699ac/4));
    Check(al == 0x7e && callbacks == visitsBefore+1 && written == first,"outside dispatch forwards AL/RET8 without timing");
}
void DispatchSprites(U index) {
    mode = index == frameSprites ? 1 : 2;
    reinterpret_cast<NoArg>(At(calls[index].va)-4)(self,manager);
}
void ExceptionalSprite() {
    throwSprite = true;
    __try { DispatchSprites(frameSprites); Check(false,"sprite exception propagated"); }
    __except (GetExceptionCode() == 0xe0004321 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
    throwSprite = false;
}
void __fastcall PostSubmission(void*,void*) {
    reinterpret_cast<NoArg>(At(calls[cleanup].va))(queue,manager);
    DispatchSprites(frameSprites);
    DispatchSprites(depthSprites);
}
void __fastcall PostRenderer(void* obj,void* edx) {
    reinterpret_cast<NoArg>(At(calls[1].va))(obj,edx);
}
void SpriteCases(bool smoke) {
    const B ret[] = {0xc3}, ret8[] = {0xc2,8,0};
    Fixture renderer(originals[6],reinterpret_cast<U>(&PostRenderer)), afterPrepare(At(calls[1].va)+5,ret);
    Fixture prepare(At(calls[1].target),reinterpret_cast<U>(&PostSubmission)), afterCleanup(At(calls[cleanup].va)+5,ret);
    Fixture frameReturn(At(calls[frameSprites].va)+5,ret), depthReturn(At(calls[depthSprites].va)+5,ret);
    Fixture beginMarker(At(0x126dd9b),ret8), endMarker(At(0x126dda1),ret);
    Fixture setMode(At(0x1166600),reinterpret_cast<U>(&SetMode)), flush(At(0x1165d30),ret);
    Fixture draw(At(0xdb2730),reinterpret_cast<U>(&DrawSprite));
    U recordTable[] = {0,reinterpret_cast<U>(&ReleaseRecord)}, record = reinterpret_cast<U>(recordTable), records[11];
    for (auto& entry : records) entry = reinterpret_cast<U>(&record);
    for (auto& bin : bins) bin[3] = reinterpret_cast<U>(records);
    bins[0][2] = 11; bins[1][2] = 5; bins[2][2] = 7;
    queue[0x14/4] = 1; queue[0x34/4] = 3; queue[0x38/4] = reinterpret_cast<U>(bins);
    queue[0x68/4] = reinterpret_cast<U>(active);
    U listener = reinterpret_cast<U>(battle+5);
    battle[5] = At(0x132dd08); battle[0xac/4] = reinterpret_cast<U>(self);
    battle[(0x14+0xc4)/4] = reinterpret_cast<U>(manager); manager[0x24/4] = 0;
    self[0x8c/4] = 41;
    rendererData[0x69c0c/4] = 1; rendererData[0x69c10/4] = reinterpret_cast<U>(&listener);
    auto& singleton = *reinterpret_cast<U*>(At(0x182eb14));
    const U original = singleton, first = written;
    singleton = reinterpret_cast<U>(rendererData);
    reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
    Check(released == 23 && !bins[0][2] && !bins[1][2] && !bins[2][2] && callbacks == 2,"stock all-bin releases and both dispatches");
    if (!smoke) {
        const Event* e = events+first;
        Check(written == first+7 && e[0].phase == 14 && e[0].counts[0] == 3 && e[0].counts[1] == 23 &&
              e[0].counts[2] == unknown && !e[0].flags && e[5].phase == 9 && e[6].phase == 7 &&
              e[6].begin <= e[5].begin && e[5].begin <= e[0].begin && e[4].end <= e[5].end && e[5].end <= e[6].end,
              "post-submission cleanup counts inactive bins before native clearing");
        for (U i=0; i<2; ++i) {
            const auto& ui = e[1+i*2]; const auto& dispatch = e[2+i*2];
            Check(ui.phase == 16 && ui.counts[0] == 41 && ui.counts[1] == unknown && ui.counts[2] == unknown && !ui.flags &&
                  dispatch.phase == 15 && dispatch.counts[0] == i && dispatch.counts[1] == 1 && dispatch.counts[2] == unknown &&
                  !dispatch.flags && dispatch.begin <= ui.begin && ui.end <= dispatch.end,"raw selector and direct root span inside dispatch");
        }
        battle[0xac/4] = 0;
        DispatchSprites(frameSprites);
        const auto& missing = events[written-2];
        Check(missing.phase == 16 && missing.counts[0] == unknown && !missing.flags,"absent root is unknown, not empty");
        battle[0xac/4] = reinterpret_cast<U>(self);
        ExceptionalSprite();
        Last(p::SpriteDispatch,0,1,unknown,2);
        Check(events[written-2].phase == 16 && events[written-2].flags == 2,"abnormal listener completion propagates");
        OutsideSprite();
        Fixture skipCleanup(At(calls[cleanup].target),ret);
        queue[0x34/4] = 4097;
        reinterpret_cast<NoArg>(At(calls[cleanup].va))(queue,manager);
        Last(p::QueueCleanup,4097,unknown,unknown,1);
    }
    singleton = original;
}

// Execute the mapped 11B08D0 caller, VB upload, provider adapters, native
// memcpy and Unlock. Supply only the absent D3D resource and flag query.
enum class WriteCase { Normal, Rebind, Early, Failed, WrongCopy, Nested, Unwind, Collision,
                       Overflow, ChangedBytes, Oversize, OtherProvider, Empty };
WriteCase writeCase;
U cloth[2][0x6c0/4], *mesh, wrapper[10], streamData[7], vb[10], bodyProvider[2], resource[13], resourceTable;
U pass, locked, unlocked;
alignas(16) B source[2049*32], destination[sizeof(source)];
bool inLock;
B UploadOne() {
    using Fill = B (__fastcall *)(void*,void*,U*,U*,U);
    return reinterpret_cast<Fill>(At(0x11b08d0))(manager,self,mesh,vb,1);
}
HRESULT __stdcall Lock(U* obj, U offset, U bytes, void** dst, U flags) {
    Check(obj == &resourceTable && !offset && bytes == mesh[0x50/4]*32 && flags == 0x2000,"stock dedicated DISCARD lock");
    ++locked;
    if (writeCase == WriteCase::Nested && !pass && !inLock) {
        inLock = true;
        Check(UploadOne() == 1,"nested stock upload not skipped");
        inLock = false;
    }
    *dst = destination;
    return S_OK;
}
HRESULT __stdcall Unlock(U* obj) {
    Check(obj == &resourceTable,"same resource unlocked");
    ++unlocked;
    return writeCase == WriteCase::Failed && pass == 1 ? HRESULT(0x88760827) : S_OK;
}
void* __cdecl CopyFixture(void* dst,const void* src,U bytes) {
    if (writeCase == WriteCase::Unwind && !pass) RaiseException(0xe0004321,0,0,nullptr);
    std::memcpy(dst,src,bytes);
    return writeCase == WriteCase::WrongCopy && pass == 1 ? nullptr : dst;
}
void __cdecl FillCloth() {
    const B result = UploadOne();
    Check(result == (writeCase == WriteCase::Failed && pass == 1 ? 0 : 1),"stock AL success, failure and early return");
}
__declspec(naked) void RunCloth() {
    __asm {
        pushad
        sub esp, 32
        mov esi, mesh
        lea ebx, descriptor
        lea edi, iteratorObject
        mov ecx, [esi]
        mov dword ptr [esp+14h], 0
        call dword ptr [beginSite]
        call FillCloth
        mov dword ptr [esp+14h], 1
        add esp, 4
        call dword ptr [endSite]
        add esp, 28
        popad
        ret
    }
}
U __fastcall UploadSubmission(void*,void*,U) {
    mesh = cloth[writeCase == WriteCase::Collision && pass == 1];
    descriptor[2] = reinterpret_cast<U>(mesh);
    mesh[0x6a8/4] = descriptor[2];
    wrapper[0x10/4] = writeCase == WriteCase::Early && pass == 1 ? 0 : reinterpret_cast<U>(&resourceTable);
    if (writeCase == WriteCase::Rebind)
        mesh[0x25c/4] = reinterpret_cast<U>(&bodyProvider[pass == 1 || pass == 2]);
    if (writeCase == WriteCase::ChangedBytes && pass) source[191] ^= 1;
    RunCloth();
    return 0x9abcde73;
}
void __fastcall UploadRenderer(void*,void*) {
    if (writeCase == WriteCase::Empty) return;
    const U views[] = {0x140b38c,0x140b89c,0x140d73c,0x1410958};
    const U n = writeCase == WriteCase::Rebind ? 4 :
        writeCase == WriteCase::Early || writeCase == WriteCase::Failed || writeCase == WriteCase::WrongCopy ||
        writeCase == WriteCase::Collision ? 3 : 2;
    for (pass=0; pass<n; ++pass) {
        view[0] = At(views[pass]);
        if (writeCase == WriteCase::Unwind && !pass) ExceptionalSubmit();
        else SubmitAt(At(calls[2].va)-4);
    }
}
void UploadCases(bool smoke) {
    const B ret[] = {0xc3}, pushView[] = {0xff,0x74,0x24,4}, ret4[] = {0xc2,4,0}, zero[] = {0x33,0xc0,0xc3};
    Fixture renderer(originals[6],reinterpret_cast<U>(&UploadRenderer)), submit(At(calls[2].target),reinterpret_cast<U>(&UploadSubmission));
    Fixture beforeSubmit(At(calls[2].va)-4,pushView), afterSubmit(At(calls[2].va)+5,ret4);
    Fixture beginReturn(beginSite+sizeof(beginBytes),ret), endReturn(endSite+sizeof(endBytes),ret);
    Fixture query(At(0x1184a30),zero);
    queue[0x14/4] = 3; queue[0x38/4] = reinterpret_cast<U>(bins); queue[0x68/4] = reinterpret_cast<U>(active);
    bins[0][2] = 11; bins[1][2] = 5; bins[2][2] = 7;
    iteratorObject[0] = reinterpret_cast<U>(manager);
    resource[11] = reinterpret_cast<U>(&Lock); resource[12] = reinterpret_cast<U>(&Unlock);
    resourceTable = reinterpret_cast<U>(resource);
    wrapper[0] = At(0x141738c); wrapper[3] = 1; wrapper[9] = 0x100;
    streamData[0] = reinterpret_cast<U>(wrapper); streamData[2] = 32;
    vb[0] = reinterpret_cast<U>(streamData);
    source[0] = 0x9a; source[191] = 0x4d;
    U renderers = 0;
    const auto run = [smoke,&renderers](WriteCase which) {
        ++renderers;
        const U prior = uploads;
        writeCase = which; locked = unlocked = 0;
        bodyProvider[0] = bodyProvider[1] = At(which == WriteCase::OtherProvider ? 0x1429034 : 0x1341138);
        for (auto& item : cloth) {
            item[0] = At(0x1429034);
            item[0x25c/4] = reinterpret_cast<U>(bodyProvider);
            item[0x260/4] = which == WriteCase::Overflow ? 4096 : 13;
            item[0x264/4] = At(0x1428f10); item[0x278/4] = 32;
            item[0x6a4/4] = At(0x140905c); item[0x6b8/4] = reinterpret_cast<U>(source);
            item[0x6bc/4] = which == WriteCase::Oversize ? 683 : 2;
            item[0x50/4] = 3*item[0x6bc/4];
            wrapper[5] = wrapper[6] = 32*item[0x50/4];
        }
        destination[0] = 0;
        reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
        Check(destination[0] == source[0] && destination[191] == source[191] &&
              locked == pass+(which == WriteCase::Nested)-(which == WriteCase::Early) &&
              unlocked == locked-(which == WriteCase::Unwind),"actual copy, lock and unlock count, repeats never skipped");
        if (!smoke) Check(uploads == prior+1,"one witness per active renderer");
    };
    run(WriteCase::Normal);
    if (smoke) return;
    Check(!upload.flags && upload.calls == 2 && upload.copies == 2 && upload.first == 1 && upload.repeats == 1 &&
          upload.views == 3 && upload.repeatViews == 2 && upload.bytes == 384 && upload.repeatBytes == 192 &&
          !upload.unqualified && !upload.samples,"same-renderer compatible write and repeat bytes");
    run(WriteCase::Rebind);
    Check(upload.changes == 2 && upload.repeats == 1 && upload.repeatViews == 4 && upload.views == 15,
          "A B B A compares against the latest successful write only");
    run(WriteCase::Failed);
    Check(upload.failures == 1 && upload.first == 2 && !upload.repeats && upload.copies == 2,"failed Unlock invalidates candidate");
    run(WriteCase::Early);
    Check(upload.early == 1 && upload.first == 2 && !upload.repeats && upload.copies == 2,"early AL success is not materialization");
    {
        Fixture copy(At(calls[copyCall].target),reinterpret_cast<U>(&CopyFixture));
        run(WriteCase::WrongCopy);
        Check(upload.mismatches == 1 && !upload.repeats && upload.first == 2,"cdecl destination mismatch invalidates previous write");
        run(WriteCase::Unwind);
        Check((upload.flags&2) && upload.failures == 1 && !upload.repeats,"copy unwind propagates and clears pending upload");
    }
    run(WriteCase::Nested);
    Check((upload.flags&2) && !upload.repeats && upload.calls == 3,"nested upload unqualified");
    run(WriteCase::Collision);
    Check(upload.collisions == 1 && !upload.repeats && upload.unqualified == 2,"colliding mesh poisons slot");
    run(WriteCase::Overflow);
    Check((upload.flags&1) && !upload.repeats && upload.unqualified == 2,"slot range cannot wrap");
    run(WriteCase::OtherProvider);
    Check(!upload.copies && upload.unqualified == 2 && !upload.repeats,"only the proven body provider qualifies");
    // Exercise the actual 1:64 selection, including completely empty renderers.
    for (auto which : {WriteCase::Normal,WriteCase::ChangedBytes,WriteCase::Oversize}) {
        writeCase = WriteCase::Empty;
        while ((renderers+1) % 64) {
            reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
            ++renderers;
        }
        run(which);
        Check(upload.flags == 4 && !upload.ticks && !upload.repeatTicks &&
              upload.samples == (which != WriteCase::Oversize) && upload.different == (which == WriteCase::ChangedBytes) &&
              upload.skipped == (which == WriteCase::Oversize),"untimed validation match, mismatch and scratch bound");
    }
}
DWORD WINAPI OtherThread(void*) { BypassAndNull(); return 0; }
HANDLE stopThread;
DWORD WINAPI Stopper(void*) { return p::Stop(); }
void __fastcall Drain(void*, void*, U) {
    stopThread = CreateThread(nullptr,0,Stopper,nullptr,0,nullptr);
    Check(stopThread != nullptr,"stop thread");
    const auto deadline = GetTickCount64()+3000;
    while (p::Active() && GetTickCount64() < deadline) Sleep(1);
    Check(!p::Active() && WaitForSingleObject(stopThread,0) == WAIT_TIMEOUT && Slot(p::Renderer) != originals[6] &&
          Destination(calls[2]) != At(calls[2].target),
          "Stop closes admission but cannot unpatch pending parent");
}
void Join(HANDLE thread) {
    DWORD result;
    Check(thread && WaitForSingleObject(thread,5000) == WAIT_OBJECT_0 && GetExitCodeThread(thread,&result) && !result,"worker joined");
    CloseHandle(thread);
}
void Restored() {
    MEMORY_BASIC_INFORMATION m;
    for (U i=0; i<SlotCount; ++i) {
        Check(Pointer(slots[i]) == originals[i] && VirtualQuery(reinterpret_cast<void*>(At(slots[i])),&m,sizeof(m)) &&
              m.Protect == PAGE_READONLY,"original target and protection restored");
    }
    Check(!std::memcmp(reinterpret_cast<void*>(At(batchBegin)),beginBytes,sizeof(beginBytes)) &&
          !std::memcmp(reinterpret_cast<void*>(At(batchEnd)),endBytes,sizeof(endBytes)),"both stock batch spans restored");
    for (U va : {batchBegin,batchEnd})
        Check(VirtualQuery(reinterpret_cast<void*>(At(va)),&m,sizeof(m)) && m.Protect == PAGE_EXECUTE_READ,"batch RX protection restored");
    for (const auto& call : calls) {
        auto* site = reinterpret_cast<void*>(At(call.va));
        Check(!std::memcmp(site,call.stock,5) && Destination(call) == At(call.target) &&
              VirtualQuery(site,&m,sizeof(m)) && m.Protect == PAGE_EXECUTE_READ,"stock E8, destination and RX protection restored");
    }
}
int main(int argc, char** argv) {
    const bool smoke = argc == 3 && !std::strcmp(argv[1],"--emit");
    Check(smoke || argc == 2,"usage: native_frame_phases_oracle [--emit] <stock Napoleon.exe>");
    Map(argv[argc-1]); tid = GetCurrentThreadId();
    Restored();
    if (smoke) {
        Check(!p::Start(base,sizeOfImage,tid) && p::EnabledForTest(),"external ETW session must enable frame phases");
        BypassAndNull();
        LARGE_INTEGER freq, begin, end;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&begin);
        for (U i=0; i<32; ++i) BypassAndNull();
        QueryPerformanceCounter(&end);
        RendererSplit(true);
        SpriteCases(true);
        UploadCases(true);
        Check(!p::Stop(),"ETW unregister");
        Restored();
        std::printf("pid=%lu tid=%u version=1 flags=0 seq=1 phase=3 counts=12345,1,4294967295; seq=2 phase=4 counts=4294967295,4294967295,4294967295\n"
                    "batch_first=3 batch_last=66 pairs=32 outer_begin=%lld outer_end=%lld frequency=%lld\n"
                    "seq=67..74 phases=8,10,10,10,11,12,9,7 sweeps=17,17,17,29 views=140b38c,1412ebc,142cdfc,140b89c submission=3,18,0x140b38c\n"
                    "id=2 seq=75..77 view=0x140b38c mesh,calls,work,attempts=142d6ec,2,300,3;1425c14,1,7,4;14149a4,1,4294967295,0 flags=0 unclosed=0\n"
                    "id=1 seq=78 phase=13 reserved=13,2\n"
                    "id=1 seq=79..85 phases=14,16,15,16,15,9,7 cleanup=3,23 selectors=0,1 listeners=1 root_span=41\n"
                    "id=1 seq=86..88 phases=12,12,7 submission=3,18 views=140b38c,140b89c\n"
                    "id=2 seq=89..90 mesh=1429034 calls=1 work=2 attempts=1 views=140b38c,140b89c\n"
                    "id=3 seq=91 calls=2 copies=2 first=1 repeats=1 bytes=384 repeat_bytes=192 views=3 repeat_views=2 flags=0\n",
                    GetCurrentProcessId(),tid,begin.QuadPart,end.QuadPart,freq.QuadPart);
        return 0;
    }
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",nullptr); Check(!p::Requested(),"absent opt-in");
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"10"); Check(!p::Requested(),"exact opt-in only");
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"1"); Check(p::Requested(),"enabled diagnostic");
    Check(p::Start(base,sizeOfImage,0) != 0,"no implicit thread selection");
    Foreign(slots[6],123);
    Check(p::Start(base,sizeOfImage,tid) == slots[6] && Slot(p::Renderer) == 123,"refuse foreign owner");
    Foreign(slots[6],originals[6]);
    for (U i=7; i<SlotCount; ++i) {
        Foreign(slots[i],123);
        Check(p::Start(base,sizeOfImage,tid) == slots[i] && Pointer(slots[i]) == 123,"refuse foreign sweep/publication slot");
        Foreign(slots[i],originals[i]);
    }
    for (U va : clothPins) {
        const U savedTarget = Pointer(va);
        Foreign(va,123);
        Check(p::Start(base,sizeOfImage,tid) == va && Pointer(va) == 123,"refuse foreign cloth lineage");
        Foreign(va,savedTarget);
    }
    for (U va : {0x11b0760u,0x12a3480u,0x11ad030u,0x11ad044u,0x115fcc0u}) {
        const B bad[] = {0xcc};
        Fixture changed(At(va),bad);
        Check(p::Start(base,sizeOfImage,tid) == va,"refuse changed upload or unlock body");
    }
    for (const auto& call : calls) {
        const B changedRel[] = {0x55};
        Fixture changed(At(call.va)+1,changedRel);
        Check(p::Start(base,sizeOfImage,tid) == call.va && *reinterpret_cast<B*>(At(call.va)+1) == 0x55,
              "reject foreign E8 displacement without changing it");
    }
    for (U va : {batchBegin,batchEnd}) {
        const B bad[] = {0xcc};
        Fixture changed(At(va)+(va == batchBegin ? 5 : 6),bad);
        Check(p::Start(base,sizeOfImage,tid) == va,"refuse changed final byte of displaced span");
    }
    for (U va : {0x11570d0u,0x1189120u,0xdb2100u}) {
        const B bad[] = {0xcc};
        Fixture changed(At(va)+(va == 0x1189120 ? 13 : 11),bad);
        Check(p::Start(base,sizeOfImage,tid) == va,"refuse changed cleanup, sprite suffix or listener identity");
    }
    { Fixture changed(originals[0],reinterpret_cast<U>(&One));
      Check(p::Start(base,sizeOfImage,tid) == 0x770450,"reject changed native owner bytes"); }
    Restored();
    Check(!p::Start(base,sizeOfImage,tid) && !p::EnabledForTest(),"provider registered but no enabled ETW session");
    Check(Slot(p::Verlet) == originals[2] && Slot(p::EntityDisplay) == originals[0],"owner slots untouched");
    const U parked = Slot(p::BulkEffects);
    const U parkedSubmit = Destination(calls[2]);
    for (const auto& call : calls)
        Check(*reinterpret_cast<B*>(At(call.va)) == 0xe8 && Destination(call) != At(call.target),"whole CALL redirect installed");
    BypassAndNull();
    p::ObserveForTest(&Observe);
    Join(CreateThread(nullptr,0,OtherThread,nullptr,0,nullptr));
    Check(!written,"non-main thread excluded");
    self[0x38/4] = 13; self[0x48/4] = 23; self[0x58/4] = 37;
    p::InvokeOwner(self,manager,19,p::EntityDisplay,&Nested);
    Last(p::EntityDisplay,13,23,37);
    Check(written == 3 && events[0].phase == p::Verlet && events[0].counts[0] == 12345 && events[0].counts[1] == 1 &&
          events[1].phase == p::BulkEffects && events[1].counts[0] == unknown && !events[1].flags &&
          events[2].begin <= events[0].begin && events[2].end >= events[1].end,"inclusive nested completion order, bypass and null manager");
    Exceptional(); Last(p::EntityDisplay,0,23,37,2);
    Shapes();
    RendererSplit(false);
    SpriteCases(false);
    Check(!p::Stop() && !p::Start(base,sizeOfImage,tid),"restart with fresh witness epoch");
    UploadCases(false);
    p::InvokeOwner(self,nullptr,0,p::EntityDisplay,&Drain);
    Join(stopThread); Restored();
    const U prior = written;
    self[0x54/4] = 0;
    reinterpret_cast<Effects>(parked)(self,nullptr,0,0);
    { Fixture submit(At(calls[2].target),reinterpret_cast<U>(&SubmitBody)); SubmitAt(parkedSubmit); }
    Check(written == prior,"parked gate forwards after stop without publishing");
    Check(!p::Start(base,sizeOfImage,tid),"restart");
    BypassAndNull(); Check(written == prior+2,"restart emission");
    {
        const B foreignCall[] = {0xe8,1,0,0,0};
        Fixture foreign(At(calls[1].va),foreignCall);
        Check(p::Stop() == calls[1].va && Destination(calls[1]) == At(calls[1].va)+6 &&
              Destination(calls[0]) == At(calls[0].target) && Destination(calls[2]) == At(calls[2].target),
              "foreign CALL survives while other owned calls roll back");
    }
    Check(!p::Stop(),"finish CALL rollback"); Restored();
    Check(!p::Start(base,sizeOfImage,tid),"restart after CALL restoration");
    for (U i=3; i<CallCount; ++i) {
        {
            const B foreignCall[] = {0xe8,1,0,0,0};
            Fixture foreign(At(calls[i].va),foreignCall);
            Check(p::Stop() == calls[i].va && Destination(calls[i]) == At(calls[i].va)+6 &&
                  Destination(calls[2]) == At(calls[2].target),"foreign secondary CALL retained on rollback");
        }
        Check(!p::Stop(),"finish secondary rollback"); Restored();
        Check(!p::Start(base,sizeOfImage,tid),"restart after secondary rollback");
    }
    {
        const B bad[] = {0xcc};
        Fixture foreign(At(batchEnd)+6,bad);
        Check(p::Stop() == batchEnd && *reinterpret_cast<B*>(At(batchEnd)+6) == 0xcc &&
              !std::memcmp(reinterpret_cast<void*>(At(batchBegin)),beginBytes,sizeof(beginBytes)),"foreign inline patch survives rollback");
    }
    Check(!p::Stop(),"finish inline rollback"); Restored();
    Check(!p::Start(base,sizeOfImage,tid),"restart after inline restoration");
    Foreign(slots[12],456);
    Check(p::Stop() == slots[12] && Pointer(slots[12]) == 456 && Destination(calls[depthSprites]) == At(calls[depthSprites].target),
          "foreign listener retained while dispatch sites restored");
    Foreign(slots[12],originals[12]); Check(!p::Stop(),"finish listener rollback"); Restored();
    Check(!p::Start(base,sizeOfImage,tid),"restart after listener restoration");
    Foreign(slots[4],456);
    Check(p::Stop() == slots[4] && Slot(p::BattleUiUpdate) == 456 && Slot(p::Renderer) == originals[6],"foreign replacement retained on rollback");
    Foreign(slots[4],originals[4]); Check(!p::Stop(),"finish restored shutdown"); Restored();
    std::printf("frame phase oracle passed: %u completions\n",written);
    return 0;
}
