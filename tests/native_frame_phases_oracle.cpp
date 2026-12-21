// Private stock image only. The smoke mode uses the real provider, not the oracle observer.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <d3d9.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "kntwr_runtime.h"
#include "native_image_relocation.h"
#include "render/native_frame_phases.h"
#include "render/native_impostor_draw.h"

namespace p = kntwr_frame_phases;
namespace split = kntwr_impostor_draw;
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
    ReadOnly(0x1425bfc); ReadOnly(0x14173f0); ReadOnly(0x140c7b8);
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
struct ReuseEvent {
    U version, thread, sequence, flags;
    uint64_t begin, end;
    U period, ordinal, calls, first, repeats, equal, different, unknown, strict, disjoint;
    U overlap, discard, lifecycle, binding, writer, failure, capacity, scope;
    U locks, unlocks, successful, meshes, scratchUsed, reserved;
    uint64_t bytes, repeatBytes, equalBytes, strictBytes, disjointBytes, differentBytes, unknownBytes, scratchCapacity;
};
static_assert(sizeof(ReuseEvent) == 192);
struct WriterEvent {
    U version, thread, sequence, flags;
    uint64_t begin, end;
    U ordinal, index, count, lockSite, writerSite, target, mesh, provider;
    U calls, callbacks, completed, unproven, discard, overlap, lifecycle, cursor;
    U failed, unresolved, affected, reserved;
    uint64_t bytes, completedBytes;
};
static_assert(sizeof(WriterEvent) == 128);
WriterEvent writers[64];
U writerRows, writerCount;
bool afterReuse;
Event events[2048];
Typed typed[512];
UploadEvent upload;
ReuseEvent reuse;
U written, summaries, uploads, reuseRows;
void Observe(const void* data, U bytes) {
    // ID3 and ID5 are both 128 bytes. ID3 precedes the ID4 parent;
    // only ID5 can follow it before the next completion.
    if (bytes != 128) {
        Check(!afterReuse || !writerCount || writerCount == writers[0].count,"complete writer group");
        afterReuse = bytes == 192;
    }
    if (bytes == 192) {
        writerCount = 0;
        ++reuseRows;
        std::memcpy(&reuse,data,192);
        Check(written && reuse.version == 1 && reuse.thread == tid && reuse.sequence == written+summaries+uploads+reuseRows+writerRows &&
              !reuse.reserved && events[written-1].phase == 7 && reuse.begin == events[written-1].begin &&
              reuse.end == events[written-1].end && reuse.period == 16 && reuse.ordinal == reuseRows &&
              (reuse.flags&1) == (reuseRows%16 == 0) && reuse.scratchCapacity == 16*1024*1024 &&
              reuse.scratchUsed <= reuse.scratchCapacity && reuse.equal+reuse.different+reuse.unknown == reuse.repeats &&
              reuse.equalBytes+reuse.differentBytes+reuse.unknownBytes == reuse.repeatBytes &&
              reuse.strict+reuse.disjoint <= reuse.equal && reuse.strictBytes+reuse.disjointBytes <= reuse.equalBytes,
              "192-byte reuse row has exact parent, cadence, global sequence and source partition");
    } else if (bytes == 128 && afterReuse) {
        Check(writerCount < _countof(writers) && (reuse.flags&1),"bounded writers follow selected ID4 only");
        auto& w = writers[writerCount];
        std::memcpy(&w,data,sizeof(w));
        ++writerRows;
        Check(w.version == 1 && w.thread == tid && w.sequence == written+summaries+uploads+reuseRows+writerRows &&
              w.begin == reuse.begin && w.end == reuse.end && w.ordinal == reuse.ordinal && w.index == writerCount &&
              w.count == writers[0].count && w.index < w.count && w.count <= 64 && !w.reserved &&
              !!(w.flags&4) == !!(reuse.flags&~1u) && w.affected && w.affected <= reuse.repeats &&
              w.affected <= w.calls && w.completed <= w.callbacks && w.completed+w.failed <= w.calls &&
              w.completedBytes <= w.bytes,"writer associations follow the selected parent in the global sequence");
        ++writerCount;
    } else if (bytes == 128) {
        ++uploads;
        std::memcpy(&upload,data,128);
        Check(written && upload.version == 1 && upload.thread == tid && upload.sequence == written+summaries+uploads+reuseRows+writerRows &&
              !upload.reserved && events[written-1].phase == 7 && upload.begin == events[written-1].begin &&
              upload.end == events[written-1].end && upload.repeatTicks <= upload.ticks && upload.ticks <= upload.end-upload.begin,
              "128-byte upload witness follows matching renderer and typed summaries");
    } else if (bytes == 64) {
        Check(summaries < sizeof(typed)/sizeof(typed[0]) && written,"bounded summary follows a completion");
        auto& t = typed[summaries++]; std::memcpy(&t,data,64);
        const auto& outer = events[written-1];
        Check(t.version == 1 && t.thread == tid && t.sequence == written+summaries+uploads+reuseRows+writerRows &&
              ((outer.phase == 7 && t.begin == outer.begin && t.end == outer.end && t.ticks <= t.end-t.begin) ||
               (outer.phase == 12 && (t.flags&8) && !t.begin && !t.end && !t.ticks)),"typed identity, bounds, sequence");
    } else {
        Check(bytes == 48 && written < sizeof(events)/sizeof(events[0]),"48-byte completion");
        auto& r = events[written++]; std::memcpy(&r,data,48);
        Check(r.version == 1 && r.thread == tid && r.sequence == written+summaries+uploads+reuseRows+writerRows && r.begin && r.end >= r.begin,"completion header/order/QPC");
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
        mov eax, 7fffffffh
        add eax, 1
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
        xor eax, eax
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
          (seen[3]&0x8d5) == 0x895 && (unfinished || (seen[4] == Pointer(0x140b38c+12) &&
          seen[5] == reinterpret_cast<U>(iteratorObject) && seen[6] == seen[5] && (seen[7]&0x8c5) == 0x45)) &&
          seen[8] == marker && seen[9] == inputMx &&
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
// Mapped publication -> listener -> submission -> stock ring, writer, Unlock,
// VB/IB binding and indexed draw. Only the absent scheduler/device are supplied.
namespace imp {
enum class Case { Empty, Strict, OwnDiscard, Append, Changed, Overlap, Discard, Page, Offset, Reset, Unknown,
                  Partial, FailedLock, FailedUnlock, HandledError, FailedBind, FailedDraw, Zero, Overflow,
                  Capacity, Table, Nested, Foreign, Unwind, Regenerate, Third, Reservation, Early, Outstanding,
                  OtherWriter, OtherFailed, ManyWriters, SharedWriter, InstanceWriter, Wrap, Source, FirstLock,
                  InstanceSeparate, InstanceAlias, InstanceLockFailure, InstanceUnlockFailure,
                  FirstUnlock, FirstBind, FirstDraw, FirstHandled, FirstEarly, FirstUnwind, StopWhileActive, Republish, Resize,
                  Wide, BadIndexCapacity, BadIndexOffset, BadIndexFormat, ChangedIndex, BadVertexCapacity, DeviceLost,
                  Rect, RectWrongInner, RectWrongStride, RectSkipped, RectFailed,
                  Grid, GridSmall, GridAlias, GridOverflow, GridCount };
Case mode;
struct Item {
    U a[0x4b4/4], d[7], vb[16], ib[4], g[7], stream[7];
};
Item items[129], *item;
U impManager[0xb800f4/4], groups[_countof(items)], listener, device[105], graphics[0xa34/4], deviceVT, rangeSlot;
U ring[24], indexWrapper[8], pages[2], resourceVt[2], resources[13];
U auxMesh[0x864/4], auxStream[7], auxVB[10], otherFormatter[4];
U publish, visit, fill, bind, root, count, draws, binds, locks, unlocks, actualOffset, status, passIndex;
bool nested, probeState;
constexpr U pageBytes = 4*1024*1024;
alignas(16) B src[2*pageBytes+256], dest[4*pageBytes+1024];
enum class Bench { Off, Empty, Reserve, Edges, Streams, Draws, EarlyLocks, LateLocks, Writers, Instances, Tiny, Large, Mixed, Heavy, Refused };
Bench bench;
U background, checksum;
// Test-only counters at the actual mapped callees. Replay the displaced
// instructions without replacing the native writer or fill.
U writerBody, fillBody, copies, vertexFlag, indexFlag, fillFlags, fillError, fillEax, fillXmm, fillMx, fillX87;
__declspec(naked) void CountWriter() {
    __asm {
        pushfd
        inc copies
        popfd
        mov eax, [ecx+4]
        mov ecx, [esp+0ch]
        jmp dword ptr [writerBody]
    }
}
__declspec(naked) void ReadFlags() {
    __asm {
        pushfd
        pop fillFlags
        mov fillEax, eax
        mov eax, fs:[34h]
        mov fillError, eax
        movd fillXmm, xmm7
        stmxcsr fillMx
        fstp dword ptr fillX87
        mov eax, [esp+10h]
        mov vertexFlag, eax
        mov eax, [esp+14h]
        mov indexFlag, eax
        mov eax, [esp+8]
        push esi
        jmp dword ptr [fillBody]
    }
}
constexpr U halBytes = 3*256;
constexpr U highCounts[] = {32769,26512,23720,20904,19485,16385,16384,16383,1};
constexpr U ibStart = 1901889;
uint16_t wideWords[highCounts[0]*6];
U wideQ, submittedIndex, wideBlock, wideDone, wideOffset, wideCommits, wideLocks, wideIndex;
U effect[25], effectState[4], effectImpl[5], effectTable[66], effectCom;
U foreignTable[0xd0/4];
enum class Fault { None, Middle, Final, Handled, Missing, Foreign };
Fault fault;
IDirect3DDevice9* hal;
IDirect3DVertexBuffer9* vertices;
IDirect3DIndexBuffer9* indices;
constexpr uint16_t quad[] = {0,2,3,0,3,1};
struct Inputs { B vertex[256]; uint16_t index[6]; };
Inputs baseline[8];
bool optimized;
void D3D(HRESULT hr, const char* what) {
    if (hr != D3D_OK) { std::fprintf(stderr,"HAL %s: 0x%08x\n",what,U(hr)); std::exit(1); }
}
void CheckWideInputs(IDirect3DVertexBuffer9* vb, IDirect3DIndexBuffer9* ib, U offset, U stride) {
    // The first native draw has the largest count. Compare every byte of
    // both arms, including vertices beyond the first wrapped INDEX16 value.
    static std::vector<B> firstVB, firstIB;
    const U vbSize = wideQ*256, ibSize = wideQ*12;
    D3DINDEXBUFFER_DESC desc;
    D3D(ib->GetDesc(&desc),"IB format");
    Check(vb == vertices && ib == indices && stride == 64 && desc.Format == D3DFMT_INDEX16 &&
          offset == (optimized ? 0 : draws*vbSize) && item->vb[9] == wideQ*4 &&
          !item->ib[1] && item->ib[2] == wideQ*6 && indexWrapper[4] == ibSize,
          "original index-fill cursor and full logical counts despite 16-bit index wrap");
    void* ptr;
    D3D(vb->Lock(offset,vbSize,&ptr,D3DLOCK_READONLY),"wide VB readback");
    if (firstVB.empty()) firstVB.assign(static_cast<B*>(ptr),static_cast<B*>(ptr)+vbSize);
    Check(!std::memcmp(ptr,src,vbSize) && !std::memcmp(ptr,firstVB.data(),vbSize),"all wide bound VB bytes");
    D3D(vb->Unlock(),"wide VB Unlock");
    D3D(ib->Lock(0,ibSize,&ptr,D3DLOCK_READONLY),"wide IB readback");
    if (firstIB.empty()) firstIB.assign(static_cast<B*>(ptr),static_cast<B*>(ptr)+ibSize);
    Check(!std::memcmp(ptr,firstIB.data(),ibSize),"all wide bound IB bytes");
    for (U n=0; n<wideQ*6; ++n)
        Check(static_cast<uint16_t*>(ptr)[n] == uint16_t(4*(n/6)+quad[n%6]),"native INDEX16 truncation");
    D3D(ib->Unlock(),"wide IB Unlock");
}
void CheckInputs() {
    static const U nativeOffsets[] = {0,256,512,0,256,512,0,256};
    static const U reusedOffsets[] = {0,256,0,512,256,0,0,256};
    Check(draws < _countof(baseline),"eight ordered HAL draws");
    IDirect3DVertexBuffer9* vb;
    IDirect3DIndexBuffer9* ib;
    U offset, stride;
    D3D(hal->GetStreamSource(0,&vb,&offset,&stride),"GetStreamSource");
    D3D(hal->GetIndices(&ib),"GetIndices");
    if (mode == Case::Wide) {
        CheckWideInputs(vb,ib,offset,stride);
        ib->Release(); vb->Release();
        ++draws;
        return;
    }
    Check(vb == vertices && ib == indices,"real bound buffer identities");
    Check(stride == 64 && item->vb[9] == 4 && item->ib[2] == 6 && !item->ib[1],"real bound geometry");
    Check(offset == (optimized ? reusedOffsets : nativeOffsets)[draws],
          "real stream binding follows actual post-omission ring and DISCARD");
    Inputs inputs;
    void* data;
    D3D(vb->Lock(offset,sizeof(inputs.vertex),&data,D3DLOCK_READONLY),"readable VB Lock");
    std::memcpy(inputs.vertex,data,sizeof(inputs.vertex));
    D3D(vb->Unlock(),"VB Unlock");
    D3D(ib->Lock(0,sizeof(inputs.index),&data,D3DLOCK_READONLY),"IB readback");
    std::memcpy(inputs.index,data,sizeof(inputs.index));
    D3D(ib->Unlock(),"IB Unlock");
    ib->Release(); vb->Release();
    Check(!std::memcmp(inputs.vertex,reinterpret_cast<void*>(item->g[6]),sizeof(inputs.vertex)) &&
          !std::memcmp(inputs.index,quad,sizeof(quad)),"actual bound VB and native quad IB bytes");
    if (optimized) Check(!std::memcmp(&inputs,&baseline[draws],sizeof(inputs)),"all ordered HAL vertex/index inputs equal");
    else baseline[draws] = inputs;
    ++draws;
}
void __fastcall GenerateBody(void* m,void*) {
    Check(m == impManager,"generation manager");
    if (impManager[rangeSlot]) {
        __asm {
            push edi
            lea edi, impManager
            call dword ptr [root]
            pop edi
        }
    }
    reinterpret_cast<NoArg>(At(0x11fbaf0))(m,nullptr);
}
__declspec(naked) void Publish() {
    __asm {
        push edi
        lea edi, self
        lea ecx, impManager
        mov edx, [ecx]
        call arguments
        pop edi
        ret
    arguments:
        // The mapped CALL's RET 4 consumes the float, not our continuation.
        push 0
        jmp dword ptr [publish]
    }
}
__declspec(naked) void VisitView() {
    __asm {
        push ebp
        push esi
        push edi
        lea esi, listener
        lea ebp, view
        mov edi, ebp
        call dword ptr [visit]
        pop edi
        pop esi
        pop ebp
        ret
    }
}
HRESULT __stdcall LockPage(U* obj,U offset,U bytes,void** map,U flags) {
    if (obj == &wideIndex) {
        Check(offset == ibStart*2 && bytes == wideQ*12 && !wideLocks++,"stock nonzero INDEX16 window");
        *map = wideWords;
        return S_OK;
    }
    const U first = obj == resourceVt+1 ? 2*pageBytes : 0;
    Check((obj == resourceVt || obj == resourceVt+1) && bytes && offset <= sizeof(dest)-first &&
          bytes <= sizeof(dest)-first-offset && (flags == 0x1000 || flags == 0x2000),"original ring Lock range/flags");
    ++locks;
    actualOffset = offset;
    if (passIndex && mode == Case::GridCount && locks == 2) auxMesh[0x860/4] = 2;
    if (mode == (passIndex ? Case::Unwind : Case::FirstUnwind)) Throw(nullptr,nullptr,0);
    if (mode == (passIndex ? Case::FailedLock : Case::FirstLock)) return HRESULT(0x88760827);
    if (obj == resourceVt+1 && mode == Case::InstanceLockFailure) return HRESULT(0x88760827);
    *map = dest+first+offset;
    return S_OK;
}
// Check the actual post-COM continuation before stock TEST overwrites flags.
U lockResume, lockFailed;
__declspec(naked) void LockWithState() {
    __asm {
        push [esp+14h]
        push [esp+14h]
        push [esp+14h]
        push [esp+14h]
        push [esp+14h]
        call LockPage
        fxsave saved
        fninit
        fld1
        ldmxcsr outputMx
        movd xmm7, marker
        mov dword ptr fs:[34h], 987
        mov ecx, 1234
        mov edx, 7fffffffh
        add edx, 1
        stc
        ret 14h
    }
}
__declspec(naked) void LockReturned() {
    __asm {
        mov after[0], eax
        mov after[4], edx
        movd after[8], xmm7
        stmxcsr after[12]
        pushfd
        pop after[16]
        fstp dword ptr after[20]
        fxrstor saved
        mov before[0], ecx
        mov before[4], esi
        mov ecx, fs:[34h]
        mov before[8], ecx
        test eax, eax
        js failed
        mov ecx, [esp+18h]
        jmp dword ptr [lockResume]
    failed:
        jmp dword ptr [lockFailed]
    }
}
HRESULT __stdcall UnlockPage(U* obj) {
    if (obj == &wideIndex) return S_OK;
    Check(obj == resourceVt || obj == resourceVt+1,"native Unlock resource");
    ++unlocks;
    if (mode == (passIndex ? Case::FailedUnlock : Case::FirstUnlock) ||
        (obj == resourceVt+1 && mode == Case::InstanceUnlockFailure) ||
        ((mode == Case::OtherFailed || mode == Case::RectFailed) && unlocks == 2)) return HRESULT(0x88760827);
    if (mode == (passIndex ? Case::HandledError : Case::FirstHandled)) return E_FAIL;
    return S_OK;
}
HRESULT __stdcall BindPage(U* obj,U stream,U buffer,U offset,U stride) {
    Check(obj == &deviceVT && !stream && buffer == ring[4] && offset == item->stream[1] && stride == 64,
          "actual SetStreamSource arguments follow live descriptor");
    if (bench != Bench::Off) {
        // Same consumer work in both arms, including a retained binding.
        checksum = checksum*31 + dest[offset] + 257*dest[offset+item->a[24]*256-1];
    } else if (optimized && !(vertexFlag&255)) {
        Check(!std::memcmp(dest+offset,reinterpret_cast<void*>(item->g[6]),item->a[24]*256),
              "skipped draw consumes retained native bytes");
    } else Check(offset == actualOffset,"native draw consumes actual last Lock");
    wideOffset = offset;
    if (fault == Fault::Foreign) item->a[0] = reinterpret_cast<U>(foreignTable);
    ++binds;
    return mode == (passIndex ? Case::FailedBind : Case::FirstBind) ? HRESULT(0x88760827) : S_OK;
}
HRESULT __stdcall BindIndex(U* obj,U ib) {
    Check(obj == &deviceVT && ib == indexWrapper[2],"actual SetIndices");
    return S_OK;
}
HRESULT __stdcall Commit(U* obj) {
    Check(obj == &effectCom,"stock mesh effect");
    ++wideCommits;
    return S_OK;
}
HRESULT __stdcall Draw(U* obj,U type,U baseIndex,U minIndex,U vertices,U start,U primitives) {
    if (wideBlock && bench != Bench::Off) {
        const U n = std::min(16384u,item->a[24]-wideDone);
        Check(n && baseIndex == wideDone*4 && start == wideDone*6 && vertices == n*4 && primitives == n*2,
              "benchmark split geometry");
        wideDone += n;
        ++draws;
        return S_OK;
    }
    if (mode == Case::Wide) {
        ++draws;
        Check(obj == &deviceVT && type == 4 && !minIndex && wideOffset && wideOffset == item->stream[1] &&
              item->ib[1] == ibStart && item->ib[3] == 2*ibStart,"bound nonzero stream and index offsets");
        if (fault == Fault::Foreign) {
            Check(!baseIndex && start == ibStart && vertices == wideQ*4 && primitives == wideQ*2,
                  "same counts and wrapper, unrelated mesh not split");
            return S_OK;
        }
        const U n = std::min(16384u,wideQ-wideDone);
        Check(n && baseIndex == wideDone*4 && vertices == n*4 && start == ibStart+wideDone*6 &&
              primitives == n*2,"ordered draw within one INDEX16 cycle");
        for (U i=0; i<n*6; ++i) {
            const U raw = wideWords[start-ibStart+i];
            Check(raw < vertices,"index inside declared chunk");
            U tag;
            std::memcpy(&tag,dest+wideOffset+(baseIndex+raw)*64,sizeof tag);
            Check(tag == (wideDone+i/6)*4+quad[i%6],"both native triangles fetch each published quad in order");
        }
        wideDone += n;
        if (!passIndex) {
            if (fault == Fault::Missing && wideDone == 16384) graphics[0xa30/4] = 0;
            if (fault == Fault::Handled && wideDone == 32768) return E_FAIL;
            if ((fault == Fault::Middle && wideDone == 32768) || (fault == Fault::Final && wideDone == wideQ))
                return HRESULT(0x88760827);
        }
        return S_OK;
    }
    Check(obj == &deviceVT && type == 4 && !baseIndex && !minIndex && !start &&
          vertices == item->a[24]*4 && primitives == item->a[24]*2,"actual indexed draw consumes native VB/IB counts");
    ++draws;
    if (mode == Case::DeviceLost && draws == 2) return HRESULT(0x88760868);
    return mode == (passIndex ? Case::FailedDraw : Case::FirstDraw) ? HRESULT(0x88760827) : S_OK;
}
void __cdecl DrawBatch() {
    using Indexed = B (__fastcall *)(void*,void*,U*,U*,U,U,U,U);
    const auto ok = reinterpret_cast<Indexed>(At(0x1163370))(manager,nullptr,item->vb,item->ib,0,4,1,0);
    Check(ok == (mode != (passIndex ? Case::FailedDraw : Case::FirstDraw)),"native indexed HRESULT propagation");
    if (hal) CheckInputs();
}
__declspec(naked) void Batch() {
    __asm {
        pushad
        sub esp, 80h
        mov esi, item
        mov ebx, [esi+0ch]
        mov ecx, [esi]
        mov dword ptr [esp+14h], 0
        call dword ptr [beginSite]
        add esp, 4
        mov [esp+24h], ebx
        mov eax, [ebx+10h]
        mov [esp+18h], eax
        mov eax, [ebx+14h]
        mov [esp+14h], eax
        mov dword ptr [esp+38h], 0
        cmp background, 0
        je submit
        cmp background, 1
        je finish
        call dword ptr [bind]
        cmp background, 2
        je finish
        call DrawBatch
        jmp finish
    submit:
        mov eax, submittedIndex
        mov [esp+60h], eax
        mov dword ptr [esp+64h], 057aa5500h
        cmp fillBody, 0
        je plain
        fld1
        movd xmm7, marker
        stmxcsr [esp+70h]
        ldmxcsr inputMx
        mov dword ptr fs:[34h], 458
    plain:
        xor ebx, ebx
        mov eax, 0ac00ff01h
        call dword ptr [fill]
        cmp fillBody, 0
        je returned
        ldmxcsr [esp+70h]
    returned:
        movzx eax, al
        mov status, eax
        test al, al
        jz finish
        cmp dword ptr [esi+60h], 0
        je finish
        cmp dword ptr ring[10h], 0
        je finish
        call dword ptr [bind]
        test al, al
        jz finish
        cmp wideBlock, 0
        je direct
        lea eax, effect
        mov [esp+1ch], eax
        mov dword ptr [esp+54h], 0aacc5500h
        call dword ptr [wideBlock]
        movzx eax, al
        mov status, eax
        jmp finish
    direct:
        call DrawBatch
        inc dword ptr [esp+10h]
    finish:
        lea edi, iteratorObject
        call dword ptr [endSite]
        add esp, 7ch
        popad
        ret
    }
}
void One(U i) {
    item = items+i;
    submittedIndex = 0x79acce00 | U(mode == Case::Wide && !passIndex);
    wideBlock = mode == Case::Wide || (bench >= Bench::Heavy && !i) ? At(passIndex ? 0x11947b1 : 0x1194737) : 0;
    wideDone = 0;
    Batch();
    if (mode == Case::Wide) {
        graphics[0xa30/4] = 1;
        if (hal) CheckInputs();
        else if (fault == Fault::Foreign) item->a[0] = At(0x1425c14);
        else
            Check(wideDone == (!passIndex && fault == Fault::Missing ? 16384u :
                  !passIndex && fault == Fault::Middle ? 32768u : wideQ),"wrapper stops only on native AL failure");
    }
    const bool failed = mode == (passIndex ? Case::FailedLock : Case::FirstLock) ||
        mode == (passIndex ? Case::FailedUnlock : Case::FirstUnlock) || mode == Case::Overflow;
    Check(status == !failed,"stock AL failure, early success and error-handler outputs retained");
    if (optimized || hal)
        Check((vertexFlag&~1u) == 0x57aa5500 && indexFlag == submittedIndex && fillEax == 0xac00ff01 &&
              !(fillFlags&0x8c5) && fillError == 458 && fillXmm == marker && fillMx == inputMx && fillX87 == 0x3f800000,
              "pushed vfill low byte only: IB, EAX, TEST flags, XMM, MXCSR, x87 and LastError preserved");
}
void UnknownWrite() {
    U pair[2]{}, offset;
    using Lock = U* (__fastcall *)(U*,void*,U*,U,U,U*);
    Check(reinterpret_cast<Lock>(Pointer(0x14173f0))(ring,nullptr,pair,256,256,&offset) == pair && pair[0],
          "unknown caller still maps the ring");
    std::memset(reinterpret_cast<void*>(pair[0]),0xff,256);
    if (mode == Case::Outstanding) return;
    Check(reinterpret_cast<B (__fastcall *)(U*,void*)>(At(0x11ad030))(ring,nullptr) == 1,"unknown writer Unlock");
}
void OtherWrite(U index) {
    // Run the stock +2C -> +C -> Unlock on a separate stream outside the
    // impostor fill. Vary the actual loaded target while keeping both VTs
    // fixed. Each private relay tails into the real native bounded copy.
    const U site = 0x1146660+8*index;
    const U slot = 0x1425bfc, prior = Pointer(slot);
    Fixture relay(At(site),At(0x1205f40));
    Foreign(slot,At(site));
    U other[7] = {reinterpret_cast<U>(ring),0,64};
    using Upload = B (__fastcall *)(void*,void*,U*,U*,U*);
    const auto ok = reinterpret_cast<Upload>(At(0x11b0760))(impManager,nullptr,items[0].a,items[0].a+0x4ac/4,other);
    Foreign(slot,prior);
    Check(ok == (mode != Case::OtherFailed) && other[3] == 256 && dest[other[1]+255] == src[255],
          "unproven writer still executes actual native upload and propagates raw Unlock failure");
}
U __fastcall InstanceCount(U*,void*) { return 4; }
U* __fastcall InstanceProvider(U* mesh,void*) { return mesh+0x4ac/4; }
U instanceOffset;
void __fastcall InstanceCopy(U* obj,void*,U start,U* pair,U vertices,U instances) {
    Check(obj == items[0].a+0x4ac/4 && !start && vertices == 4 && instances == 4 && pair[1] == 256 &&
          pair[0] == reinterpret_cast<U>(dest+instanceOffset),"alternate +10 callback receives original native arguments");
    std::memset(reinterpret_cast<void*>(pair[0]),0x5c,pair[1]);
}
void InstanceWrite() {
    const U countSlot = 0x1425c14+0x6c, providerSlot = 0x1425c14+0x54, writerSlot = 0x1425bf0+0x10;
    const U oldCount = Pointer(countSlot), oldProvider = Pointer(providerSlot), oldWriter = Pointer(writerSlot);
    Fixture target(At(0x1146660),reinterpret_cast<U>(&InstanceCopy));
    Foreign(countSlot,reinterpret_cast<U>(&InstanceCount));
    Foreign(providerSlot,reinterpret_cast<U>(&InstanceProvider));
    Foreign(writerSlot,At(0x1146660));
    const bool original = mode == Case::InstanceWriter;
    const bool distinct = !original && mode != Case::InstanceAlias;
    U second[24];
    std::memcpy(second,ring,sizeof(second));
    second[4] = pages[distinct]; second[7] = 0;
    second[22] = reinterpret_cast<U>(pages+distinct);
    U stream[7] = {reinterpret_cast<U>(original ? ring : second),0,64}, vertices = 4;
    using Write = B (__fastcall *)(void*,void*,U*,U*,U,U*);
    const auto write = reinterpret_cast<Write>(At(0x11ad4c0));
    const bool failed = mode == Case::InstanceLockFailure || mode == Case::InstanceUnlockFailure;
    const U n = bench == Bench::Instances ? 460 : 1;
    for (U i=0; i<n; ++i) {
        instanceOffset = (distinct ? 2*pageBytes : 0)+(original ? 256 : i*256);
        dest[instanceOffset+255] = 0x79;
        const auto ok = write(impManager,nullptr,items[0].a,&vertices,4,stream);
        Check(ok == !failed && stream[1] == (original ? 256 : i*256) &&
              dest[instanceOffset+255] == (mode == Case::InstanceLockFailure ? 0x79 : 0x5c),
              "instance write preserves native offset, callback bytes and raw errors");
    }
    if (mode == Case::InstanceSeparate)
        Check(!after[0] && after[1] == 0x80000000 && after[2] == marker && after[3] == outputMx &&
              (after[4]&0x8d5) == 0x895 && after[5] == 0x3f800000 && before[0] == 1234 &&
              before[1] == reinterpret_cast<U>(second) && before[2] == 987,
              "Lock return preserves EAX, EDX, ECX, ESI, arithmetic flags, XMM, MXCSR, x87 and LastError");
    Foreign(writerSlot,oldWriter);
    Foreign(providerSlot,oldProvider);
    Foreign(countSlot,oldCount);
}
void AuxiliaryWrite() {
    const bool grid = mode >= Case::Grid;
    const U vertices = mode == Case::GridOverflow ? 0x20000004 : mode == Case::Grid ? 4096 :
        mode == Case::GridSmall ? 3 : 4;
    const U offset = grid ? 0x218 : 0x64;
    U* layout = auxMesh+offset/4;
    U* adapter = layout+0x440/4;
    auxMesh[0] = At(grid ? 0x140c7d0 : 0x1409080);
    layout[0] = At(grid ? 0x140c614 : 0x1409048);
    layout[5] = 24;
    adapter[0] = At(grid ? 0x140c7ac : 0x140905c);
    adapter[1] = reinterpret_cast<U>(auxMesh);
    if (mode == Case::RectWrongInner) {
        // Same working stride and leaf, but not the authenticated formatter.
        otherFormatter[0] = At(0x4e74c0);
        otherFormatter[3] = At(0x116ae00);
        layout[0] = reinterpret_cast<U>(otherFormatter);
    }
    auxMesh[0x860/4] = vertices;
    auxMesh[0x85c/4] = reinterpret_cast<U>(mode == Case::GridAlias ? dest+256 : src);
    auxStream[0] = reinterpret_cast<U>(ring);
    auxStream[2] = mode == Case::RectWrongStride ? 32 : 24;
    auxVB[0] = reinterpret_cast<U>(auxStream);
    auxVB[1] = 1;
    std::memset(dest+256,0x79,96);
    using Write = B (__fastcall *)(void*,void*,U*,U*,U);
    const auto write = reinterpret_cast<Write>(At(0x11b08d0));
    B ok;
    if (mode == Case::RectSkipped) {
        Fixture skip(At(0x11b0802),At(0x11b08ad));
        ok = write(impManager,nullptr,auxMesh,auxVB,1);
    } else ok = write(impManager,nullptr,auxMesh,auxVB,1);
    Check(ok == (mode != Case::RectFailed) && auxStream[1] == 256 && locks == 2 && unlocks == 2,
          "stock auxiliary stream materialized at native offset; raw failure preserved");
    if (!grid) Check(dest[351] == (mode == Case::RectSkipped ? 0x79 : 0xff),
                     "actual four-record rectangle formatter or deliberate missing callback");
    else if (mode != Case::GridAlias)
        Check(!std::memcmp(dest+256,src,auxMesh[0x860/4]*24),"actual grid copy for dynamic vertex count");
}
DWORD WINAPI Reserve(void*) {
    if (mode == Case::Foreign) reinterpret_cast<NoArg>(Pointer(0x1425f08))(impManager,nullptr);
    else reinterpret_cast<p::Body>(Pointer(0x1425f0c))(impManager,nullptr,1);
    return 0;
}
// Isolate the common native sites, not an emulation of game frame time.
// Use a valid bound stream for unrelated draws. Late traffic deliberately
// arrives after both passes so unknown writers never manufacture a hit.
void BenchSubmission() {
    if (bench <= Bench::Reserve) return;
    if (!passIndex && (bench == Bench::EarlyLocks || bench == Bench::Mixed))
        for (U i=0; i<460; ++i) UnknownWrite();
    for (U i=0; i<count; ++i) One(i);
    if (!passIndex && ((bench >= Bench::Edges && bench <= Bench::Draws) || bench == Bench::Mixed)) {
        background = bench == Bench::Edges ? 1 : bench == Bench::Streams ? 2 : 3;
        item->a[0] = At(0x1429034);
        for (U i=0; i<3150; ++i) Batch();
        item->a[0] = At(0x1425c14);
        background = 0;
    }
    if (!passIndex && bench == Bench::Instances) InstanceWrite();
    if (passIndex && bench == Bench::LateLocks)
        for (U i=0; i<460; ++i) UnknownWrite();
    if (passIndex && bench == Bench::Writers) {
        using Upload = B (__fastcall *)(void*,void*,U*,U*,U*);
        U stream[7] = {reinterpret_cast<U>(ring),0,64};
        const auto write = reinterpret_cast<Upload>(At(0x11b0760));
        for (U i=0; i<460; ++i)
            Check(write(impManager,nullptr,item->a,item->a+0x4ac/4,stream),"native intervening upload");
    }
}
U __fastcall Submission(void*,void*,U) {
    if (bench != Bench::Off) BenchSubmission();
    else if (mode == Case::Wrap) {
        if (!passIndex) { One(0); One(1); }
        else {
            // Skipping A postpones the wrap; C appends, B and A survive.
            // D now performs DISCARD, and A must be uploaded again.
            for (U i : {0u,2u,1u,0u,3u,0u}) One(i);
        }
    } else if (passIndex) {
        if (mode == Case::Partial) {
            const B three[] = {0x6a,3,0x58};
            Fixture shorter(At(0x11b0810),three);
            One(0);
        } else One(mode == Case::Capacity ? 4 : 0);
        if (mode == Case::SharedWriter) One(1);
    } else {
        if (mode == Case::Strict && optimized) ::Batch(0x1429034,11,1);
        for (U i=0; i<count; ++i) {
            if (i == 1 && mode == Case::Overlap) ring[7] = 0;
            if (i == 1 && mode == Case::Discard) ring[7] = ring[5];
            One(i);
        }
    }
    return 0x9abcde73;
}
U rawUnlock;
__declspec(naked) void StateProbe() {
    __asm {
        push esi
        lea esi, indexWrapper
        lea eax, resourceVt
        call dword ptr [rawUnlock]
        pop esi
        ret
    }
}
void __fastcall Renderer(void*,void*) {
    if (mode == Case::Empty || nested) return;
    if (probeState) {
        probeState = false;
        const B ret[] = {0xc3};
        Fixture continuation(At(0x11ad04d),ret);
        rawUnlock = At(0x11ad048);
        resources[12] = reinterpret_cast<U>(&RenderBody);
        RenderParent(reinterpret_cast<U>(&StateProbe),0);
        resources[12] = reinterpret_cast<U>(&UnlockPage);
        Check(GetLastError() == 987 && before[0] == reinterpret_cast<U>(resources) && before[1] == 5678 &&
              before[2] == marker && before[3] == inputMx && (before[4]&1) && after[0] == 0xa1b2c37e &&
              after[1] == 0xbadf00d && after[2] == after[0] && after[3] == outputMx && (after[4]&1) &&
              after[5] == 0x3f800000,"raw Unlock preserves COM inputs, EAX, EDX, XMM, x87, MXCSR, CF and LastError");
    }
    for (passIndex=0; passIndex<(mode == Case::Third ? 3u : 2u); ++passIndex) {
        if (passIndex) {
            if (mode == Case::Changed || mode == Case::Reservation) src[255] ^= 1;
            if (mode == Case::Source) {
                items[0].g[6] = reinterpret_cast<U>(src+256);
                src[511] = src[255]^1;
            }
            if (mode == Case::FirstEarly) ring[4] = pages[0];
            if (mode == Case::Republish) { items[0].g[2] = 1; Publish(); }
            if (mode == Case::Resize) ++items[0].g[4];
            if (mode == Case::BadIndexCapacity) --indexWrapper[3];
            if (mode == Case::BadIndexOffset) items[0].ib[3] = 1;
            if (mode == Case::BadIndexFormat) indexWrapper[0] = At(0x141738c);
            if (mode == Case::ChangedIndex) indexWrapper[2] = reinterpret_cast<U>(resourceVt);
            if (mode == Case::DeviceLost) DrawBatch(); // Unrelated draw, handled negative HRESULT.
            if (mode == Case::Offset) items[0].stream[1] += 64;
            if (mode == Case::Page) ring[4] = pages[1];
            if (mode == Case::Early) ring[4] = 0;
            if (mode == Case::Unknown || mode == Case::Outstanding) UnknownWrite();
            if (mode == Case::OtherWriter || mode == Case::OtherFailed || mode == Case::SharedWriter) OtherWrite(0);
            if (mode == Case::InstanceSeparate) {
                lockResume = At(0x1183323); lockFailed = At(0x1183350);
                Fixture returned(At(0x118331b),reinterpret_cast<U>(&LockReturned));
                resources[11] = reinterpret_cast<U>(&LockWithState);
                InstanceWrite();
                resources[11] = reinterpret_cast<U>(&LockPage);
            } else if (mode == Case::InstanceWriter || mode == Case::InstanceAlias ||
                       mode == Case::InstanceLockFailure || mode == Case::InstanceUnlockFailure) InstanceWrite();
            if (mode >= Case::Rect) AuxiliaryWrite();
            if (mode == Case::ManyWriters) for (U i=0; i<65; ++i) OtherWrite(i);
            if (mode == Case::Regenerate) impManager[rangeSlot] = 1;
            if (mode == Case::Reservation) Reserve(nullptr);
            if (mode == Case::Foreign) Join(CreateThread(nullptr,0,&Reserve,nullptr,0,nullptr));
            if (mode == Case::Nested) {
                nested = true;
                reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
                nested = false;
            }
            if (mode == Case::Reset) {
                const U cursor = ring[7];
                ring[6] = 0; // No release needed by the private fixture.
                reinterpret_cast<NoArg>(Pointer(0x14173e4))(ring,nullptr);
                ring[6] = ring[5]; ring[7] = cursor; // same COM pointer, cursor and layout (ABA)
            }
        }
        view[0] = At(passIndex ? 0x140b89c : 0x140b38c);
        visit = At(passIndex ? 0x11434f1 : 0x1143371);
        VisitView();
        if (mode == (passIndex ? Case::Unwind : Case::FirstUnwind)) ExceptionalSubmit();
        else SubmitAt(At(calls[2].va)-4);
        if (mode == Case::StopWhileActive && !passIndex) {
            stopThread = CreateThread(nullptr,0,Stopper,nullptr,0,nullptr);
            const auto deadline = GetTickCount64()+3000;
            while (p::ClothGate(base,0x1194112) && GetTickCount64() < deadline) Sleep(1);
            Check(!p::ClothGate(base,0x1194112) && WaitForSingleObject(stopThread,0) == WAIT_TIMEOUT &&
                  Slot(p::Renderer) != originals[6],"Stop drains admitted Renderer before removing decision hook");
        }
    }
}
void Run(Case which) {
    mode = which;
    count = which == Case::Wrap ? 4 : which == Case::Table ? _countof(items) : which == Case::Capacity ? 5 :
        which == Case::Append || which == Case::Overlap || which == Case::Discard || which == Case::SharedWriter ? 2 : 1;
    if (bench != Bench::Off) count = 7;
    const U maxQ = which == Case::Wide ? wideQ : which == Case::Capacity ? 16384 :
        bench >= Bench::Heavy ? 20904 : bench >= Bench::Large ? 4096 : 1;
    indexWrapper[0] = At(0x1417338);
    const bool tagged = which == Case::Wide && !hal;
    indexWrapper[2] = hal ? reinterpret_cast<U>(indices) : tagged ? reinterpret_cast<U>(&wideIndex) : reinterpret_cast<U>(indexWrapper);
    indexWrapper[4] = tagged ? ibStart*2 : 0;
    indexWrapper[3] = indexWrapper[4]+maxQ*12;
    wideCommits = wideLocks = 0;
    if (tagged) for (U i=0; i<maxQ*4; ++i) std::memcpy(src+64*i,&i,sizeof i);
    impManager[0x80/4] = count;
    impManager[rangeSlot] = 1;
    for (U i=0; i<count; ++i) {
        auto& x = items[i]; x = {};
        const U quads = bench >= Bench::Heavy && i ? 512 : maxQ;
        x.a[0] = At(0x1425c14); x.a[3] = reinterpret_cast<U>(x.d); x.a[4] = 0x87;
        x.a[20] = quads; x.a[21] = quads*4; x.a[22] = quads*6;
        x.a[23] = reinterpret_cast<U>(x.g+3);
        x.a[0x4ac/4] = At(0x1425bf0); x.a[0x4b0/4] = reinterpret_cast<U>(x.a);
        x.d[0] = At(0x1407c90); x.d[2] = reinterpret_cast<U>(x.a);
        x.d[4] = reinterpret_cast<U>(x.vb); x.d[5] = reinterpret_cast<U>(x.ib);
        x.vb[0] = reinterpret_cast<U>(x.stream); x.vb[1] = 1;
        x.stream[0] = reinterpret_cast<U>(ring); x.stream[2] = 64;
        x.ib[0] = reinterpret_cast<U>(indexWrapper);
        x.g[0] = reinterpret_cast<U>(x.a); x.g[4] = x.g[5] = quads*4;
        // Force just the large mesh through the native fallback to measure
        // the cost of a refused high-count repeat with identical draw work.
        if (which == Case::BadVertexCapacity || (bench == Bench::Refused && !i)) x.g[4] = 0x4000000;
        x.g[2] = which == Case::Zero ? 0 : which == Case::Overflow ? 0x1000000 : quads;
        x.g[6] = reinterpret_cast<U>(src+(hal ? i*256 : bench != Bench::Off ? (i%4)*256*quads : 0));
        groups[i] = reinterpret_cast<U>(x.g);
    }
    ring[4] = mode == Case::FirstEarly ? 0 : pages[0]; ring[7] = mode == Case::Discard || tagged ? 256 : 0;
    ring[5] = ring[6] = ring[18] = ring[23] = which == Case::Wide ? maxQ*512+ring[7] :
        hal ? halBytes : mode == Case::OwnDiscard ? 256 : bench != Bench::Off ? sizeof(dest) : pageBytes;
    locks = unlocks = draws = binds = copies = checksum = 0;
    if (bench == Bench::Reserve || bench == Bench::Mixed) {
        const auto reserve = reinterpret_cast<NoArg>(Pointer(0x1425efc));
        for (U i=0; i<25600; ++i) reserve(impManager,nullptr);
    }
    Publish();
    reinterpret_cast<NoArg>(Slot(p::Renderer))(self,manager);
    if (tagged) Check(wideLocks == 1 && wideCommits == 2,"one native IB fill, one commit per material pass");
}
HWND CreateHardware(U extra = 0) {
    D3DPRESENT_PARAMETERS params{};
    params.hDeviceWindow = CreateWindowExW(WS_EX_NOACTIVATE|WS_EX_TOOLWINDOW,L"STATIC",L"",WS_POPUP,
        0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    Check(params.hDeviceWindow && !IsWindowVisible(params.hDeviceWindow),"hidden nonactivating window");
    params.Windowed = TRUE; params.SwapEffect = D3DSWAPEFFECT_DISCARD;
    params.BackBufferHeight = params.BackBufferWidth = 32;
    auto* d3d = Direct3DCreate9(D3D_SDK_VERSION);
    Check(d3d != nullptr,"real D3D9 required");
    D3D(d3d->CreateDevice(D3DADAPTER_DEFAULT,D3DDEVTYPE_HAL,params.hDeviceWindow,
        D3DCREATE_HARDWARE_VERTEXPROCESSING|D3DCREATE_FPU_PRESERVE|extra,&params,&hal),"CreateDevice");
    d3d->Release();
    return params.hDeviceWindow;
}
void Hardware() {
    const HWND window = CreateHardware();
    D3D(hal->SetFVF(D3DFVF_XYZRHW|D3DFVF_TEX6),"SetFVF");
    D3D(hal->SetRenderState(D3DRS_LIGHTING,FALSE),"disable lighting");
    D3D(hal->CreateVertexBuffer(halBytes,D3DUSAGE_DYNAMIC,0,D3DPOOL_DEFAULT,&vertices,nullptr),"dynamic readable VB");
    D3D(hal->CreateIndexBuffer(sizeof(quad),0,D3DFMT_INDEX16,D3DPOOL_DEFAULT,&indices,nullptr),"readable IB");
    void* bytes;
    D3D(indices->Lock(0,sizeof(quad),&bytes,0),"IB write Lock");
    items[0].a[20] = 1;
    U pair[] = {reinterpret_cast<U>(bytes),sizeof(quad)};
    using Write = void (__fastcall *)(void*,void*,U*,U,U);
    reinterpret_cast<Write>(At(0x1203180))(items[0].a,nullptr,pair,0,0);
    D3D(indices->Unlock(),"IB write Unlock");
    for (U i=0; i<16; ++i) {
        const float v[16] = {2.f+float(i/4)+float(i%2)*16.f,2.f+float((i/2)%2)*16.f,0.5f,1.f};
        std::memcpy(src+64*i,v,sizeof(v));
    }
    const U mockPage = pages[0];
    pages[0] = reinterpret_cast<U>(vertices);
    indexWrapper[2] = reinterpret_cast<U>(indices);
    graphics[0x688/4] = 0; // A new HAL device cannot inherit the previous device's SetIndices cache.
    graphics[0x7b8/4] = reinterpret_cast<U>(hal);
    D3D(hal->BeginScene(),"BeginScene");
    Run(Case::Wrap);
    D3D(hal->EndScene(),"EndScene");
    Check(draws == 8 && copies == (optimized ? 5u : 8u),"eight real indexed draws; native copies 8 -> 5");
    for (U i=0; i<highCounts[0]*4; ++i) {
        const float v[16] = {0.f,0.f,0.5f,1.f,float(i)};
        std::memcpy(src+64*i,v,sizeof(v));
    }
    for (U q : highCounts) {
        wideQ = q;
        vertices->Release(); indices->Release();
        D3D(hal->CreateVertexBuffer(q*512,D3DUSAGE_DYNAMIC,0,D3DPOOL_DEFAULT,&vertices,nullptr),"wide VB");
        D3D(hal->CreateIndexBuffer(q*12,0,D3DFMT_INDEX16,D3DPOOL_DEFAULT,&indices,nullptr),"wide IB");
        pages[0] = reinterpret_cast<U>(vertices);
        // First draw requests the stock 11AE430 -> 11833B0 -> 1203180
        // index fill on this real buffer. The repeat requests no IB refill.
        D3D(hal->BeginScene(),"wide BeginScene");
        Run(Case::Wide);
        D3D(hal->EndScene(),"wide EndScene");
        Check(draws == 2 && copies == (optimized ? 1u : 2u),"wide HAL indexed draws, native copies 2 -> 1");
    }
    pages[0] = mockPage;
    indexWrapper[2] = reinterpret_cast<U>(indexWrapper);
    graphics[0x7b8/4] = reinterpret_cast<U>(&deviceVT);
    indices->Release(); vertices->Release(); hal->Release(); hal = nullptr;
    DestroyWindow(window);
}
void ProductionCases() {
    U before[p::ReuseWords], after[p::ReuseWords];
    p::ReuseSnapshot(before);
    Hardware();
    p::ReuseSnapshot(after);
    U wideBytes = 0;
    for (U q : highCounts) wideBytes += q*256;
    Check(after[p::ReuseCalls]-before[p::ReuseCalls] == 8+2*_countof(highCounts) &&
          after[p::ReuseHits]-before[p::ReuseHits] == 3+_countof(highCounts) &&
          after[p::ReuseBytesLo]-before[p::ReuseBytesLo] == 768+wideBytes && after[p::ReuseDiscards] &&
          !after[p::ReuseFailures],"HAL successful hits and actual downstream wrap refusal");
    for (U q : highCounts) {
        wideQ = q;
        p::ReuseSnapshot(before);
        Run(Case::Wide);
        p::ReuseSnapshot(after);
        Check(copies == 1 && locks == 1 && unlocks == 1 && binds == 2 && draws == 2*((q+16383)/16384) &&
              after[p::ReuseHits]-before[p::ReuseHits] == 1 &&
              after[p::ReuseBytesLo]-before[p::ReuseBytesLo] == q*256,"mapped full-count reuse across word wrap");
    }
    wideQ = highCounts[0];
    for (auto f : {Fault::Middle,Fault::Final,Fault::Handled,Fault::Missing}) {
        fault = f;
        p::ReuseSnapshot(before);
        Run(Case::Wide);
        p::ReuseSnapshot(after);
        Check(copies == 2 && locks == 2 && after[p::ReuseHits] == before[p::ReuseHits] &&
              after[p::ReuseFailures]-before[p::ReuseFailures] == (f != Fault::Missing) &&
              draws == (f == Fault::Middle ? 5u : f == Fault::Missing ? 4u : 6u),
              "incomplete or failed chunks invalidate the first fill despite shim success");
    }
    fault = Fault::None;
    for (auto c : {Case::InstanceSeparate,Case::InstanceAlias,Case::InstanceLockFailure,Case::InstanceUnlockFailure}) {
        p::ReuseSnapshot(before);
        Run(c);
        p::ReuseSnapshot(after);
        const bool alias = c == Case::InstanceAlias;
        Check(draws == 2 && binds == 2 && copies == 1+alias && locks == 2+alias &&
              unlocks == locks-(c == Case::InstanceLockFailure) &&
              after[p::ReuseHits]-before[p::ReuseHits] == !alias &&
              after[p::ReuseUnknownWriters]-before[p::ReuseUnknownWriters] == alias &&
              after[p::ReuseOverlaps]-before[p::ReuseOverlaps] == alias &&
              after[p::ReuseFailures]-before[p::ReuseFailures] == (c == Case::InstanceLockFailure || c == Case::InstanceUnlockFailure),
              "distinct ring: shared COM write invalidates; unrelated failures counted without damaging the first span");
    }
    probeState = true;
    for (auto c : {Case::Strict,Case::OwnDiscard,Case::Append,Case::Rect,Case::Grid,Case::GridSmall,
                   Case::BadIndexCapacity,Case::BadIndexOffset,Case::BadIndexFormat,Case::ChangedIndex,Case::BadVertexCapacity,
                   Case::DeviceLost,
                   Case::RectWrongInner,Case::RectWrongStride,Case::RectSkipped,Case::RectFailed,
                   Case::GridAlias,Case::GridOverflow,Case::GridCount,Case::Source,Case::Reset,Case::Reservation,
                   Case::Republish,Case::Resize,Case::Third,
                   Case::Foreign,Case::Nested,Case::Regenerate,Case::OtherWriter,Case::InstanceWriter,Case::Unknown,
                   Case::Outstanding,Case::Page,Case::Offset,Case::Overlap,Case::Discard,Case::Table,
                   Case::FirstLock,Case::FirstUnlock,Case::FirstHandled,Case::FirstBind,Case::FirstDraw,
                   Case::FirstEarly,Case::FirstUnwind,Case::FailedBind,Case::FailedDraw,Case::Zero,Case::Overflow}) {
        p::ReuseSnapshot(before);
        Run(c);
        p::ReuseSnapshot(after);
        const bool hit = c == Case::Strict || c == Case::OwnDiscard || c == Case::Append ||
            c == Case::Rect || c == Case::Grid || c == Case::GridSmall || c == Case::FailedDraw || c == Case::FailedBind ||
            c == Case::Third;
        const bool missing = c == Case::FirstLock || c == Case::FirstEarly || c == Case::FirstUnwind;
        const U expected = c == Case::Zero || c == Case::Overflow ? 0 :
            count+1-hit-missing+(c == Case::OtherWriter || c == Case::Third);
        if (copies != expected || after[p::ReuseHits]-before[p::ReuseHits] != U(hit)) {
            std::fprintf(stderr,"production case %u copies=%u expected=%u snapshot:",U(c),copies,expected);
            for (U x : after) std::fprintf(stderr," %u",x);
            std::fputc('\n',stderr);
        }
        Check(copies == expected && after[p::ReuseHits]-before[p::ReuseHits] == U(hit) &&
              after[p::ReuseCalls] == after[p::ReuseHits]+after[p::ReuseNativeFills] &&
              after[p::ReuseBytesLo]-before[p::ReuseBytesLo] == 256*hit && !after[p::ReuseBytesHi],
              "production copy counts, admission and receipt agree");
        if (c == Case::Reservation || c == Case::Source)
            Check(dest[actualOffset+255] == reinterpret_cast<B*>(items[0].g[6])[255],"new producer bytes reuploaded");
        if (c == Case::FirstLock || c == Case::FirstUnlock || c == Case::FirstHandled || c == Case::FirstDraw ||
            c == Case::FirstBind || c == Case::FirstUnwind || c == Case::FailedBind || c == Case::FailedDraw)
            Check(after[p::ReuseFailures] > before[p::ReuseFailures],"observed failure not hidden by AL");
        if (c == Case::Strict || c == Case::OwnDiscard || c == Case::Append)
            Check(locks == count && unlocks == count && binds == count+1 && draws == count+1 &&
                  !(vertexFlag&255),"native full first fills; repeat still bound and drawn");
    }
    Check(after[p::ReuseInvalidated] && after[p::ReuseUnknownWriters] && after[p::ReuseOverlaps] &&
          after[p::ReuseSourceInvalidations],"receipt separates ordinary conservative refusals");
    Run(Case::StopWhileActive);
    Join(stopThread);
    p::ReuseSnapshot(after);
    Check(copies == 2 && !after[p::ReuseInstalled] && after[p::ReuseHits] && after[p::ReuseBytesLo],
          "concurrent close forwards unadmitted submission and retains receipt");
}
void Benchmark() {
    // The pre-publication reservation body needs the game's allocator. Only
    // its dispatch cost is measured, not command construction.
    const B ret[] = {0xc3};
    Fixture reservation(At(0x1222ce0),ret);
    static const char* names[] = {"","scopes","reserve25600","edges3150","bind3150","draw3150",
        "earlyLock460","lateLock460","writer460","instance460","tiny7","large7","mixed","heavy20904","refuse20904"};
    static double native[_countof(names)];
    static U sums[_countof(names)];
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    for (U i=0; i<sizeof(src); ++i) src[i] = B(i^(i>>8)^(i>>20));
    for (U n=1; n<_countof(names); ++n) {
        bench = Bench(n);
        const U loops = bench >= Bench::Large ? 3 : bench == Bench::Empty || bench == Bench::Tiny ? 128 : 16;
        Run(Case::Strict);
        if (!optimized) sums[n] = checksum;
        const U requests = bench <= Bench::Reserve ? 0 : 14;
        Check(checksum == sums[n] && draws == requests + (bench >= Bench::Heavy ? 2 : 0) +
              (bench == Bench::Draws || bench == Bench::Mixed ? 3150 : 0) &&
              copies == (optimized ? requests/2+(bench == Bench::Refused) : requests) +
                        (bench == Bench::Writers ? 460 : 0) && locks == unlocks &&
              locks == copies + (bench == Bench::EarlyLocks || bench == Bench::LateLocks ||
                                 bench == Bench::Instances || bench == Bench::Mixed ? 460 : 0),
              "benchmark native checksum, draw, Lock, Unlock and copy parity");
        double us[7];
        for (auto& sample : us) {
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            for (U i=0; i<loops; ++i) Run(Case::Strict);
            QueryPerformanceCounter(&end);
            sample = (end.QuadPart-begin.QuadPart)*1e6/freq.QuadPart/loops;
        }
        std::sort(us,us+_countof(us));
        if (!optimized) native[n] = us[3];
        else std::printf("%-14s native=%8.2f guard=%8.2f delta=%+8.2f us  draws=%u copies=%u sum=%08x\n",
                         names[n],native[n],us[3],us[3]-native[n],draws,copies,checksum);
    }
    bench = Bench::Off;
}
enum class Arm { Passive, Native, Production };
void Cases(bool smoke, bool emitWriters = false, Arm arm = Arm::Passive) {
    const B ret[] = {0xc3}, ret4[] = {0xc2,4,0}, zero[] = {0x33,0xc0,0xc3}, yes[] = {0xb0,1,0xc3};
    const B yes4[] = {0xb0,1,0xc2,4,0}, leaveGeneration[] = {0x5f,0x5e,0xc2,4,0}, pushView[] = {0xff,0x74,0x24,4};
    Fixture renderer(originals[6],reinterpret_cast<U>(&Renderer)), submit(At(calls[2].target),reinterpret_cast<U>(&Submission));
    Fixture beforeSubmit(At(calls[2].va)-4,pushView), afterSubmit(At(calls[2].va)+5,ret4);
    beginSite = At(batchBegin); endSite = At(batchEnd);
    Fixture beginReturn(beginSite+sizeof(beginBytes),ret), endReturn(endSite+sizeof(endBytes),ret);
    Fixture afterPublish(At(0x76f8e6),ret), frame(At(0x1143379),ret), shadow(At(0x11434f9),ret);
    Fixture generate(At(0x121ed40),reinterpret_cast<U>(&GenerateBody)), afterGenerate(At(0x11f3b29),leaveGeneration);
    Fixture scheduler(At(0x11b5de0),ret), afterRoot(At(0x121eec3),ret);
    Fixture afterFill(At(0x119411c),ret), afterBind(At(0x11946ca),ret), query(At(0x45c190),zero);
    Fixture afterSingle(At(0x1194763),ret), afterPass(At(0x11947d9),ret);
    effect[24] = reinterpret_cast<U>(effectState); effectState[3] = reinterpret_cast<U>(effectImpl);
    effectImpl[4] = reinterpret_cast<U>(&effectCom); effectCom = reinterpret_cast<U>(effectTable);
    effectTable[0x104/4] = reinterpret_cast<U>(&Commit);
    Fixture pageLimit(At(0x527e70),zero), decl(At(0x1240500),yes4), frequency(At(0x123fd40),ret4);
    Fixture errorHandler(At(0x115fcc0),yes);
    publish = At(0x76f8e3); fill = At(0x11940de); bind = At(0x11946b7); root = At(0x121eebe);
    rangeSlot = Pointer(0x121edfe)/4;
    impManager[0] = At(0x1425e94); impManager[0x84/4] = reinterpret_cast<U>(groups);
    listener = reinterpret_cast<U>(impManager+0x88/4);
    impManager[0x88/4] = At(0x1425be0); impManager[0x90/4] = reinterpret_cast<U>(impManager);
    queue[0x14/4] = 0; iteratorObject[0] = At(0x140b38c);
    deviceVT = reinterpret_cast<U>(device);
    device[0x148/4] = reinterpret_cast<U>(&Draw); device[0x190/4] = reinterpret_cast<U>(&BindPage);
    device[0x1a0/4] = reinterpret_cast<U>(&BindIndex);
    graphics[0x7b8/4] = reinterpret_cast<U>(&deviceVT); graphics[0xa30/4] = 1;
    *reinterpret_cast<U*>(At(0x182ef6c)) = reinterpret_cast<U>(graphics);
    *reinterpret_cast<U*>(At(0x182eb20)) = reinterpret_cast<U>(impManager);
    indexWrapper[2] = reinterpret_cast<U>(indexWrapper);
    resources[11] = reinterpret_cast<U>(&LockPage); resources[12] = reinterpret_cast<U>(&UnlockPage);
    resourceVt[0] = resourceVt[1] = reinterpret_cast<U>(resources);
    wideIndex = resourceVt[0];
    pages[0] = reinterpret_cast<U>(resourceVt); pages[1] = reinterpret_cast<U>(resourceVt+1);
    ring[0] = At(0x14173c4); ring[2] = ring[3] = 1; ring[17] = ring[21] = 1; ring[22] = reinterpret_cast<U>(pages);
    src[0] = 0x3d; src[255] = 0xb1;
    if (arm != Arm::Passive) {
        writerBody = At(0x1205f47); fillBody = At(0x11ad565);
        Fixture countWriter(At(0x1205f40),reinterpret_cast<U>(&CountWriter));
        Fixture readFlags(At(0x11ad560),reinterpret_cast<U>(&ReadFlags));
        optimized = arm == Arm::Production;
        if (bench != Bench::Off) Benchmark();
        else if (optimized) ProductionCases();
        else Hardware();
        fillBody = 0;
        return;
    }
    probeState = !smoke;
    for (U i=0; i<16; ++i) {
        Run(emitWriters && i == 15 ? Case::Append : Case::Strict);
        if (!smoke && !i) Check(!reuse.flags && reuse.successful == 2 && reuse.bytes == 512 &&
              !reuse.repeats && !reuse.scratchUsed && !reuse.meshes,"unselected Renderer records census but no reuse");
    }
    if (emitWriters) {
        Check(locks == 3 && unlocks == 3 && binds == 3 && draws == 3 && dest[767] == src[255],
              "calibration executes intervening writer and mandatory repeat");
        return;
    }
    Check(locks == 2 && unlocks == 2 && binds == 2 && draws == 2 && dest[511] == src[255],
          "both mandatory stock writes, bindings and draws ran");
    if (smoke) return;
    Check(!writerRows && reuseRows == 16 && reuse.flags == 1 && reuse.calls == 2 && reuse.first == 1 && reuse.successful == 2 &&
          reuse.locks == 2 && reuse.unlocks == 2 && reuse.strict == 1 && reuse.equal == 1 && reuse.strictBytes == 256 &&
          reuse.repeatBytes == 256 && !reuse.disjoint && reuse.scratchUsed == 256,"exact untouched first copy survives");
    const auto sample = [](Case which) {
        while ((reuseRows+1)%16) Run(Case::Empty);
        Run(which);
    };
    wideQ = 26512;
    sample(Case::Wide);
    Check(draws == 4 && reuse.strict == 1 && reuse.strictBytes == wideQ*256 && !reuse.binding,
          "passive trace admits complete split draws without changing uploads");
    fault = Fault::Final;
    sample(Case::Wide);
    Check(!reuse.strict && reuse.failure && draws == 4,"passive trace rejects failed final chunk");
    fault = Fault::Foreign;
    std::memcpy(foreignTable,reinterpret_cast<void*>(At(0x1425c14)),sizeof(foreignTable));
    sample(Case::Wide);
    Check(draws == 2 && !reuse.strict,"different mesh vtable keeps the original draw");
    fault = Fault::None;
    sample(Case::OwnDiscard);
    Check(reuse.strict == 1 && !reuse.discard && locks == 2,"own mandatory DISCARD is later than the decision");
    sample(Case::Append);
    Check(reuse.disjoint == 1 && !reuse.strict && reuse.disjointBytes == 256 && reuse.successful == 3,
          "verified bounded synchronous append preserves the first range only in the extension");
    const auto& w = writers[0];
    Check(writerCount == 1 && !w.flags && w.lockSite == 0x11b07d7 && w.writerSite == 0x11b081f &&
          w.target == 0x1205f40 && w.mesh == 0x1425c14 && w.provider == 0x1425bf0 && w.calls == 1 &&
          w.callbacks == 1 && w.completed == 1 && w.affected == 1 && w.bytes == 256 && w.completedBytes == 256 &&
          !w.unproven && !w.discard && !w.overlap && !w.lifecycle && !w.cursor && !w.failed && !w.unresolved,
          "known append is one complete association; the repeat's own write and non-repeating meshes are absent");
    for (auto c : {Case::Rect,Case::Grid,Case::GridSmall,Case::RectWrongInner,Case::RectWrongStride,
                   Case::RectSkipped,Case::RectFailed,Case::GridAlias,Case::GridOverflow,Case::GridCount}) {
        sample(c);
        const bool grid = c >= Case::Grid;
        const bool bounded = c == Case::Rect || c == Case::Grid || c == Case::GridSmall;
        const U bytes = c == Case::Grid ? 98304 : c == Case::GridSmall ? 72 : c == Case::RectWrongStride ? 128 : 96;
        Check(reuse.calls == 2 && reuse.successful == 2 && reuse.bytes == 512 && reuse.scratchUsed == 256 &&
              reuse.first == 1 && reuse.meshes == 1 && reuse.equal == 1 && !reuse.strict && locks == 3 && unlocks == 3 &&
              draws == 2 && writerCount == 1 && w.calls == 1 && w.bytes == bytes && w.affected == 1 &&
              w.mesh == (grid ? 0x140c7d0 : 0x1409080) && w.lockSite == 0x11b07d7,
              "auxiliary observations do not enter impostor census, snapshots or draw counts");
        if (c != Case::RectSkipped)
            Check(w.target == (grid ? 0x116a8c0 : 0x11696f0) && w.provider == (grid ? 0x140c7ac : 0x140905c) &&
                  w.writerSite == 0x11b081f && w.callbacks == 1 && !w.unresolved,"observed provider and actual native callback");
        if (bounded)
            Check(reuse.disjoint == 1 && reuse.disjointBytes == 256 && !reuse.writer && !reuse.binding &&
                  w.completed == 1 && w.completedBytes == bytes && !w.unproven && !w.failed,
                  "proven disjoint rectangle and both aligned and fallback grid copies retain the first span");
        else
            Check(!reuse.disjoint && (reuse.writer || reuse.failure) && (w.unproven || w.failed),
                  "wrong formatter, stride, count, alias, wrapped product, missing callback or raw failure refuses reuse");
        if (c == Case::RectSkipped) Check(w.unresolved && !w.callbacks && !w.completed,"skipped body cannot certify a write");
        if (c == Case::RectFailed) Check(w.failed && !w.completed && reuse.failure,"failed rectangle Unlock not accepted");
    }
    sample(Case::OtherWriter);
    Check(reuse.equal == 1 && reuse.writer == 1 && !reuse.binding && !reuse.strict && !reuse.disjoint &&
          writerCount == 1 && !w.flags && w.target == 0x1146660 && w.mesh == 0x1425c14 && w.provider == 0x1425bf0 &&
          w.callbacks == 1 && w.completed == 1 && w.unproven == 1 && !w.cursor && !w.failed && w.completedBytes == 256,
          "actual target, not VT guess; successful unknown write advances only observed cursor, not eligibility");
    sample(Case::InstanceWriter);
    Check(reuse.writer && !reuse.binding && !reuse.disjoint && !reuse.strict && writerCount == 1 &&
          !w.flags && w.lockSite == 0x11ad513 && w.writerSite == 0x11ad530 && w.target == 0x1146660 &&
          w.mesh == 0x1425c14 && w.provider == 0x1425bf0 && w.unproven && w.completed && w.completedBytes == 256,
          "same target reached through alternate +10 site stays unproven despite normal callback and Unlock");
    sample(Case::OtherFailed);
    Check(reuse.writer && reuse.failure && reuse.binding && !reuse.disjoint && writerCount == 1 &&
          w.callbacks == 1 && w.failed == 1 && !w.completed && w.bytes == 256 && !w.completedBytes,
          "failed intervening Unlock does not advance trusted cursor or count as a completion");
    sample(Case::SharedWriter);
    Check(reuse.equal == 2 && reuse.writer == 2 && !reuse.binding && !reuse.disjoint && writerCount == 2 &&
          writers[1].target == 0x1146660 && writers[1].calls == 2 && writers[1].callbacks == 2 &&
          writers[1].affected == 2 && writers[1].unproven == 2 && writers[1].completedBytes == 512 && locks == 5,
          "one physical writer counts once per affected repeat, never twice on the same reference");
    sample(Case::ManyWriters);
    const auto& tail = writers[63];
    Check(reuse.writer && !reuse.binding && !reuse.disjoint && writerCount == 64 && writers[62].target == 0x1146850 &&
          tail.flags == 2 && !tail.lockSite && !tail.writerSite && !tail.target && !tail.mesh && !tail.provider &&
          tail.calls == 2 && tail.affected == 1 && tail.completed == 2 && tail.unproven == 2 && tail.completedBytes == 512,
          "overflow retains associations and reason counts without attributing them to an invented writer");
    sample(Case::Changed);
    Check(reuse.different == 1 && reuse.differentBytes == 256 && !reuse.equal && dest[511] == src[255],"one changed final byte");
    sample(Case::Third);
    Check(reuse.repeats == 2 && reuse.strict == 1 && !reuse.disjoint && reuse.binding && locks == 3,
          "third upload cannot refresh the first stream offset");
    for (auto c : {Case::Overlap,Case::Discard,Case::Page,Case::Offset,Case::Reset,Case::Unknown,Case::Partial,
                   Case::Early,Case::Outstanding,Case::FailedLock,Case::FailedUnlock,Case::HandledError,Case::FailedBind,Case::FailedDraw}) {
        sample(c);
        Check(reuse.repeats == 1 && !reuse.strict && !reuse.disjoint,"unsafe repeat cannot survive");
        if (c == Case::Overlap) Check(reuse.overlap && !reuse.discard && writerCount == 1 && w.overlap && !w.discard,
                                      "overlap despite NOOVERWRITE");
        if (c == Case::Discard) Check(reuse.discard && !reuse.overlap && writerCount == 1 && w.discard && !w.overlap,
                                      "DISCARD kills even a non-overlapping span");
        if (c == Case::Unknown) Check(!reuse.binding && writerCount == 1 && w.flags == 1 && w.unresolved == 1 &&
              !w.target && !w.lockSite && !w.callbacks && !w.completed && w.unproven && !w.failed && w.bytes == 256,
              "unhooked callback not invented from successful raw Lock and Unlock");
        if (c == Case::Page || c == Case::Offset) Check(reuse.binding,"page and offset mismatches");
        if (c == Case::Reset) Check(reuse.lifecycle,"ring reset rejects pointer ABA");
        if (c == Case::Unknown || c == Case::Partial) Check(reuse.writer,"unknown and partial writer excluded");
        if (c == Case::FailedLock || c == Case::FailedUnlock || c == Case::HandledError)
            Check(reuse.failure && reuse.successful == 1 && reuse.bytes == 256,"raw HRESULT required even on AL success");
        if (c == Case::FailedBind || c == Case::FailedDraw) Check(reuse.failure,"raw bind/draw failure");
        if (c == Case::Early) Check(reuse.successful == 1 && reuse.unknown == 1 && locks == 1,"AL success without a real lock");
        if (c == Case::Outstanding) Check(reuse.failure && reuse.locks == 3 && reuse.unlocks == 2,"outstanding lock refused");
    }
    for (auto c : {Case::Zero,Case::Overflow}) {
        sample(c);
        Check(!reuse.successful && !reuse.first && !reuse.repeats && reuse.failure && !locks,"zero/overflow not materialization");
    }
    sample(Case::Capacity);
    Check((reuse.flags&4) && reuse.capacity && reuse.scratchUsed == 16*1024*1024 && reuse.unknown == 1 &&
          reuse.unknownBytes == pageBytes && !reuse.equal,"scratch cap has no partial equality fallback");
    sample(Case::Table);
    Check((reuse.flags&4) && reuse.capacity && reuse.meshes == 128 && reuse.successful == 130,"bounded table overflow explicit");
    for (auto c : {Case::Nested,Case::Foreign,Case::Regenerate,Case::Reservation}) {
        sample(c);
        Check((reuse.flags&8) && reuse.scope && !reuse.strict && !reuse.disjoint,"foreign, nested or new producer work excluded");
    }
    sample(Case::Unwind);
    Check((reuse.flags&2) && !reuse.strict && !reuse.disjoint && reuse.failure,"native Lock exception propagated, not a success");
}
void DrawLifecycle() {
    constexpr U site = 0x1163480;
    const B bad[] = {0xcc};
    for (U va : {site,0x1193da0u,0x12000feu,0x12031a0u}) {
        Fixture changed(At(va),bad);
        Check(split::Install(base,sizeOfImage) == va && *reinterpret_cast<B*>(At(va)) == 0xcc,
              "refuse disputed draw code without touching it");
    }
    Check(!split::Install(base,sizeOfImage),"draw install");
    using Wrapper = B (__fastcall *)(U*,void*,U,U,U,U,U,U);
    const auto fetched = reinterpret_cast<Wrapper>(At(site)+5+Pointer(site+1));
    {
        Fixture changed(At(site+7),bad);
        Check(split::Remove() == site && *reinterpret_cast<B*>(At(site+7)) == 0xcc,
              "draw restoration cannot overwrite foreign continuation");
    }
    Check(!split::Remove() && At(site)+5+Pointer(site+1) == At(0x12000d0),"restore original wrapper");
    graphics[0x7b8/4] = 0;
    graphics[0xa30/4] = 1;
    Check(!fetched(graphics,nullptr,4,0,0,65540,0,32770),"fetched gate forwards missing device after removal");
    graphics[0xa30/4] = 0;
    Check(fetched(graphics,nullptr,4,0,0,65540,0,32770) == 1,"disabled native wrapper still succeeds");
}
} // namespace imp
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
namespace vs {
using imp::D3D;
using imp::hal;
struct Bin { U calls, vectors, compared, comparedVectors, equal, equalVectors; };
struct Event {
    U version, thread, sequence, flags;
    uint64_t begin, end;
    U ordinal, period, seed, calls, vectors, zero, foreignTid, otherDevice, otherRoute, recording, invalid, fault;
    U unlocked, eligible, eligibleVectors, skipped, skippedVectors, capped, cappedVectors;
    U compared, comparedVectors, equal, equalVectors, prefix, suffix, interior, changed, runs, single;
    U start, endRegister, largest;
    Bin bins[8];
};
static_assert(sizeof(Event) == 352);
Event row;
U rows;
void Observe(const void* payload,U bytes) {
    Check(bytes == sizeof(row),"VS diagnostic emits standalone ID6 only");
    const U seq = row.sequence;
    std::memcpy(&row,payload,bytes);
    Check(row.version == 1 && row.thread == tid && row.sequence && (!rows || row.sequence == seq+1) &&
          row.ordinal == ++rows && row.period == 16 && row.begin && row.end >= row.begin,"VS outer Renderer identity");
    if (row.ordinal%16) Check(!row.flags && !row.seed && !row.calls && row.start == unknown &&
                            !row.endRegister && !row.largest,"unselected coverage with no constants");
}
enum class Mode { Prime, Values, Budget, Boundaries, Foreign, Fault, Invalid, Reset, Lost, Nested, Empty };
Mode mode;
U data[4*256], gate, packet[5], context[0x3218/4], lostSite, lostTable[0x14c/4];
void DispatchTable(bool recording) {
    const auto* obj = reinterpret_cast<const U*>(hal);
    const U dll = gate-0x66891;
    const auto* vt = reinterpret_cast<const U*>(obj[0]);
    const bool wrapped = (obj[0x48/4]&4) != 0;
    Check(obj[0] == reinterpret_cast<U>(hal)+0x2f5c && obj[0x2f58/4] == dll+0x1008 &&
          !!obj[0x1c/4] == wrapped && !(obj[0x30/4]&2) && !!(obj[0x2bcc/4]&4) == recording &&
          vt[94] == dll+(wrapped || recording ? 0x11fcf0 : 0x66860) && vt[95] == dll+0x11c460 &&
          vt[139] == dll+0x66860 && vt[158] == dll+0x76280,"HAL private table and real stateblock transition");
}
void Set(U start,U count) {
    D3D(hal->SetVertexShaderConstantF(start,reinterpret_cast<float*>(data),count),"HAL SetVertexShaderConstantF");
}
void Read(U start,U count) {
    U out[4*256];
    D3D(hal->GetVertexShaderConstantF(start,reinterpret_cast<float*>(out),count),"HAL GetVertexShaderConstantF");
    Check(!std::memcmp(out,data,16*count),"HAL readback preserves every original raw bit");
    const U shadow = reinterpret_cast<U*>(hal)[0x2ef4/4];
    Check(!std::memcmp(out,reinterpret_cast<void*>(shadow+16*start),16*count),"actual Get vs shadow");
}
void Values() {
    // Recording dispatch and invalid range bypass the measured normal body.
    IDirect3DStateBlock9* block = nullptr;
    D3D(hal->BeginStateBlock(),"BeginStateBlock");
    DispatchTable(true);
    data[0] = 0x3f800000;
    Set(7,8);
    D3D(hal->EndStateBlock(&block),"EndStateBlock");
    DispatchTable(false);
    block->Release();
    data[0] = 0;
    Read(7,8);
    Check(hal->SetVertexShaderConstantF(UINT32_MAX,reinterpret_cast<float*>(data),1) == D3DERR_INVALIDCALL,
          "native invalid range error remains visible");
    Set(7,0);
    // Ordinal 16 compares positive calls 2, 7, 11 and 13. Different NaN
    // payloads and +0 versus -0 must count as changes, not FP equality.
    const U lengths[] = {1,8,2,3,4,5,8,9,16,17,8,65,8};
    for (U i=0; i<_countof(lengths); ++i) {
        if (i == 6) {
            data[4] = 0x80000000;
            data[11] = 0x3f000000;
            data[22] = 0x7fc00002;
        }
        if (i == 10) data[13] = 0x40800000;
        Set(7,lengths[i]);
        Read(7,lengths[i]);
    }
}
// In the private oracle only, return just after the two replayed instructions.
// Supply the actual gate with an independent EBP frame for refusals that a
// real normal D3D9 wrapper correctly prevents us from constructing.
__declspec(naked) void Probe() {
    __asm {
        push ebx
        push packet[16]
        push packet[12]
        push packet[8]
        push packet[4]
        push packet[0]
        push ebp
        mov ebp, esp
        mov ecx, [ebp+8]
        mov ebx, [ebp+0ch]
        mov dword ptr fs:[34h], 511
        fld1
        stc
        call dword ptr [gate]
        pop ebp
        lea esp, [esp+20]
        pop ebx
        ret
    }
}
DWORD WINAPI Worker(void*) { Probe(); return 0; }
void Packet() {
    RenderParent(reinterpret_cast<U>(&Probe),0);
    Check(GetLastError() == 511 && after[0] == packet[2] && after[1] == packet[4] && after[2] == marker &&
          after[3] == inputMx && (after[4]&1) && after[5] == 0x3f800000,
          "VS gate replays start/count, preserves flags, XMM, x87, MXCSR and LastError");
}
void Refusals() {
    const B ret[] = {0xc3};
    Fixture continuation(gate+5,ret);
    const U dll = gate-0x66891;
    packet[0] = reinterpret_cast<U>(&Probe);
    packet[1] = reinterpret_cast<U>(context);
    packet[2] = 3;
    packet[3] = reinterpret_cast<U>(data);
    packet[4] = 2;
    auto* table = context+0x2f5c/4;
    context[0] = reinterpret_cast<U>(table);
    context[0x2f58/4] = dll+0x1008;
    table[94] = table[139] = dll+0x66860;
    table[95] = dll+0x11c460;
    table[158] = dll+0x76280;
    context[0x2ed0/4] = 256;
    context[0x2ef4/4] = reinterpret_cast<U>(data);
    if (mode == Mode::Foreign) {
        context[0] += 4; Packet(); context[0] -= 4;
        context[0x2f58/4] = dll+0x2034;
        table[158] = dll+0x1201f0; Packet();
        context[0x2f58/4] = dll+0x1008;
        table[158] = dll+0x76280;
        for (U slot : {95u,139u,158u}) { ++table[slot]; Packet(); --table[slot]; }
        ++table[94]; Packet(); --table[94];
        table[94] = dll+0x11fcf0;
        context[0x2bcc/4] = 4; Packet(); context[0x2bcc/4] = 0;
        context[0x30/4] = 2; Packet(); context[0x30/4] = 0;
        context[0x1c/4] = 1;
        context[0x48/4] = 4; Packet(); context[0x48/4] = 0; // no wrapper return
        table[94] = dll+0x66860;
        Packet(); // direct slot with a nonzero critical-section mode
        context[0x1c/4] = 0;
        Packet();
        packet[1] = reinterpret_cast<U>(hal);
        Packet();
        Join(CreateThread(nullptr,0,&Worker,nullptr,0,nullptr));
    } else if (mode == Mode::Invalid) {
        packet[3] = 0xfffffff0;
        Packet();
    } else {
        // Ordinal 96 samples its first eligible call.
        void* inaccessible = VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
        Check(inaccessible != nullptr,"unreadable comparison fixture");
        packet[3] = reinterpret_cast<U>(inaccessible);
        Packet();
        VirtualFree(inaccessible,0,MEM_RELEASE);
    }
}
HRESULT __stdcall Lost() { return D3DERR_DEVICELOST; }
__declspec(naked) void DrawLost() {
    __asm {
        lea eax, lostTable
        call dword ptr [lostSite]
        ret
    }
}
void __fastcall Renderer(void*,void*) {
    const B ret[] = {0xc3};
    switch (mode) {
    case Mode::Prime: Set(7,8); break;
    case Mode::Values: Values(); break;
    case Mode::Budget:
        for (U i=0; i<6000; ++i) Set(0,256);
        Read(0,256);
        break;
    case Mode::Boundaries:
        for (U n : {1u,2u,3u,4u,5u,8u,9u,16u,17u,32u,33u,64u,65u,256u}) { Set(0,n); Read(0,n); }
        break;
    case Mode::Foreign: case Mode::Invalid: case Mode::Fault: Refusals(); break;
    case Mode::Reset: {
        Fixture end(At(0x116cf26),ret);
        reinterpret_cast<void (*)()>(At(0x116cf20))();
        break;
    }
    case Mode::Lost: {
        lostTable[0x148/4] = reinterpret_cast<U>(&Lost);
        lostSite = At(0x12000fe);
        Fixture end(lostSite+6,ret);
        DrawLost();
        break;
    }
    case Mode::Nested:
        mode = Mode::Empty;
        reinterpret_cast<void (__fastcall *)(void*,void*)>(Slot(p::Renderer))(self,manager);
        break;
    case Mode::Empty: break;
    }
}
void Selected(Mode which) {
    for (U i=1; i<=16; ++i) {
        mode = i == 16 ? which : Mode::Prime;
        reinterpret_cast<void (__fastcall *)(void*,void*)>(Slot(p::Renderer))(self,manager);
    }
}
void Cases(bool emit, bool wrapped = false) {
    rows = 0;
    std::memset(data,0,sizeof(data));
    const U dll = reinterpret_cast<U>(GetModuleHandleW(L"d3d9.dll"));
    const B stock[] = {0x8b,0x55,0x14,0x8b,0xc3}, bad[] = {0xcc};
    gate = dll+0x66891;
    Check(dll && !std::memcmp(reinterpret_cast<void*>(gate),stock,5),"unmodified pre-copy site before opt-in");
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",nullptr);
    SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",nullptr);
    SetEnvironmentVariableW(L"KNTWR_VS_CONSTANT_TRACE",L"1");
    if (!emit) p::ObserveForTest(&Observe);
    if (!emit && !wrapped) {
        SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",L"1");
        Check(p::StartReuse(base,sizeOfImage,tid) == ERROR_BUSY,"independent diagnostic requests cannot mix");
        SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",nullptr);
        Check(p::Start(base,sizeOfImage,tid) == ERROR_BUSY,"VS observation requires production owner");
        for (U site : {gate,dll+0x11fdf0,dll+0x668c1,dll+0x11c5c6,dll+0x8c6cf,dll+0x7d7f7,
                       dll+0x123df2,dll+0x124239,dll+0xe1239}) {
            Fixture foreign(site,bad);
            Check(p::StartReuse(base,sizeOfImage,tid) == 0x66891 && *reinterpret_cast<B*>(site) == 0xcc &&
                  Slot(p::Renderer) == originals[6],"live DLL dependency conflict is preserved");
        }
    }
    const HWND window = imp::CreateHardware(wrapped ? D3DCREATE_MULTITHREADED : 0);
    DispatchTable(false);
    Check(!p::StartReuse(base,sizeOfImage,tid) && !p::Active() && p::EnabledForTest() &&
          *reinterpret_cast<B*>(gate) == 0xe9 && p::ClothGate(base,0x1194112),"VS-only ETW on shared production gate");
    {
        Fixture renderer(originals[6],reinterpret_cast<U>(&Renderer));
        data[22] = 0x7fc00001;
        Selected(Mode::Values);
        if (!emit) {
            Check(row.flags == 1 && row.seed == 0xe3779b90 && row.calls == 14 && row.zero == 1 &&
                  row.unlocked == (wrapped ? 0u : 14u) &&
                  row.vectors == 154 && row.eligible == 13 && row.eligibleVectors == 154 &&
                  row.skipped == 9 && row.skippedVectors == 122 && row.compared == 4 && row.comparedVectors == 32 &&
                  row.equal == 2 && row.equalVectors == 16 && row.prefix == 4 && row.suffix == 6 && row.interior == 2 &&
                  row.changed == 4 && row.runs == 3 && row.single == 1 && row.start == 7 &&
                  row.endRegister == 72 && row.largest == 65 && row.bins[3].compared == 4 && row.bins[3].equal == 2 &&
                  !row.recording && !row.invalid,"pre-write equality, raw changes, disjoint runs, bypass and zero count");
        }
        if (!emit && !wrapped) {
            Selected(Mode::Budget);
            Check(row.flags == 1 && row.calls == 6000 && row.compared == 1024 && row.comparedVectors == 262144 &&
                  row.capped == 447 && row.cappedVectors == 447*256 && row.skipped == 4529 &&
                  row.bins[7].comparedVectors == 262144,"whole-call vector budget and independent random skips");
            Selected(Mode::Boundaries);
            const U vectors[] = {1,2,7,13,25,49,97,321};
            for (U i=0; i<8; ++i)
                Check(row.bins[i].calls == (i < 2 ? 1u : 2u) && row.bins[i].vectors == vectors[i],
                      "positive count histogram boundaries");
            Selected(Mode::Foreign);
            Check(row.flags == 9 && row.calls == 1 && row.unlocked == 1 && row.foreignTid == 1 &&
                  row.otherDevice == 6 && row.otherRoute == 4 && row.recording == 1,
                  "foreign context/thread contaminate only their Renderer; refusals invent no vectors");
            Selected(Mode::Invalid);
            Check(row.flags == 5 && row.invalid == 1 && !row.calls,"wrapped packets cannot be compared");
            Selected(Mode::Fault);
            Check(row.flags == 5 && row.fault == 1 && !row.calls && !row.compared,"read fault cannot produce partial evidence");
            Selected(Mode::Reset);
            Check(row.flags == 9 && !row.calls,"known device lifetime edge");
            Selected(Mode::Lost);
            Check(row.flags == 9 && !row.calls,"native device-lost HRESULT");
            Selected(Mode::Nested);
            Check(row.flags == 3 && row.ordinal == 144,"nested Renderer emits only a rejected outer row");
            Selected(Mode::Empty);
            Check(row.flags == 1 && !row.calls && row.start == unknown && !row.endRegister && !row.largest,
                  "empty Renderer cannot inherit prior contamination");
        }
    }
    if (!emit && !wrapped) {
        Fixture foreign(gate,bad);
        Check(p::Stop() == 0x66891 && *reinterpret_cast<B*>(gate) == 0xcc &&
              Slot(p::Renderer) == originals[6],"foreign DLL replacement survives rollback");
    }
    Check(!p::Stop() && !std::memcmp(reinterpret_cast<void*>(gate),stock,5),"restore entire native copy span");
    Restored();
    hal->Release(); hal = nullptr;
    DestroyWindow(window);
    SetEnvironmentVariableW(L"KNTWR_VS_CONSTANT_TRACE",nullptr);
    if (emit) std::printf("pid=%lu tid=%u id=6 rows=16 ordinal=16 calls=14 vectors=154 compared=4 compared_vectors=32 "
                          "whole_equal=2 whole_equal_vectors=16 prefix=4 suffix=6 interior=2 changed=4 runs=3 single=1\n",
                          GetCurrentProcessId(),tid);
}
} // namespace vs
void Production() {
    U words[p::ReuseWords];
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"1");
    Check(p::StartReuse(base,sizeOfImage,tid) == ERROR_BUSY && !p::Active(),"explicit refusal of requested diagnostic mode");
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",nullptr);
    SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",nullptr);
    const U prior = written;
    imp::Cases(false,false,imp::Arm::Native);
    for (U site : {0x1194112u,0x11b08f6u,0x11b093cu,0x12000feu,0x12031a0u,0x115c06du}) {
        const B bad[] = {0xcc};
        Fixture foreign(At(site),bad);
        Check(p::StartReuse(base,sizeOfImage,tid) == site && *reinterpret_cast<B*>(At(site)) == 0xcc &&
              Slot(p::Renderer) == originals[6] && Pointer(0x14173f0) == At(0x11831c0),"foreign production dependency retained");
        p::ReuseSnapshot(words);
        Check(words[p::ReuseVersion] == 1 && !words[p::ReuseInstalled] && words[p::ReuseLastRefusal] == site,
              "failed install receipt");
    }
    Check(!p::StartReuse(base,sizeOfImage,tid) && !p::Active() && p::Start(base,sizeOfImage,tid) == ERROR_BUSY &&
          p::ClothGate(base,0x1194112) && Destination(calls[copyCall]) == At(calls[copyCall].target) &&
          Destination(calls[11]) == At(calls[11].target) && Slot(p::BulkEffects) == originals[3],
          "production installs no diagnostics; cannot add passive owner");
    const U d3d = reinterpret_cast<U>(GetModuleHandleW(L"d3d9.dll"));
    Check(d3d && !std::memcmp(reinterpret_cast<void*>(d3d+0x66891),"\x8b\x55\x14\x8b\xc3",5),
          "default production never patches the D3D9 constant setter");
    imp::Cases(false,false,imp::Arm::Production);
    Restored();
    Check(written == prior && !p::StartReuse(base,sizeOfImage,tid),"production emits no observer records and restarts");
    p::ReuseSnapshot(words);
    Check(words[p::ReuseInstalled] && !words[p::ReuseRenderers] && !words[p::ReuseLastRefusal] && !words[p::ReuseBytesLo],
          "fresh guard receipt");
    {
        const B bad[] = {0xcc};
        Fixture foreign(At(0x1194112),bad);
        Check(p::Stop() == 0x1194112 && *reinterpret_cast<B*>(At(0x1194112)) == 0xcc &&
              Slot(p::Renderer) == originals[6] && Pointer(0x14173f0) == At(0x11831c0),
              "foreign decision survives while remaining hooks roll back");
        p::ReuseSnapshot(words);
        Check(words[p::ReuseLastRefusal] == 0x1194112 && p::StartReuse(base,sizeOfImage,tid) == ERROR_BUSY,
              "contested rollback cannot be replaced by a new owner");
    }
    Check(!p::Stop() && Pointer(0x1194112) == 0x282474ff,"finish decision rollback");
    Restored();
    std::puts("production D3D9 HAL: 8 wrap draws/arm (8 -> 5 copies), 18 wide batches/arm (18 -> 9 copies), identical VB and INDEX16 bytes");
}
int main(int argc, char** argv) {
    const bool smoke = argc == 3 && !std::strcmp(argv[1],"--emit");
    const bool emitVs = argc == 3 && !std::strcmp(argv[1],"--emit-vs");
    const bool emitWriters = argc == 3 && !std::strcmp(argv[1],"--emit-writers");
    const bool emitReuse = emitWriters || (argc == 3 && !std::strcmp(argv[1],"--emit-reuse"));
    const bool benchmark = argc == 3 && !std::strcmp(argv[1],"--bench-reuse");
    Check(smoke || emitVs || emitReuse || benchmark || argc == 2,
          "usage: native_frame_phases_oracle [--emit|--emit-vs|--emit-reuse|--emit-writers|--bench-reuse] <stock Napoleon.exe>");
    Map(argv[argc-1]); tid = GetCurrentThreadId();
    Restored();
    if (emitVs) { vs::Cases(true); return 0; }
    SetEnvironmentVariableW(L"KNTWR_VS_CONSTANT_TRACE",nullptr);
    SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",emitReuse ? L"1" : nullptr);
    if (benchmark) {
        SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",nullptr);
        Check(!split::Install(base,sizeOfImage),"benchmark draw install");
        imp::bench = imp::Bench::Empty;
        imp::Cases(false,false,imp::Arm::Native);
        Check(!p::StartReuse(base,sizeOfImage,tid),"benchmark guard install");
        imp::bench = imp::Bench::Empty;
        imp::Cases(false,false,imp::Arm::Production);
        Check(!p::Stop() && !split::Remove(),"benchmark guard restore");
        Restored();
        return 0;
    }
    if (emitReuse) {
        SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",L"1");
        Check(!p::Start(base,sizeOfImage,tid) && p::EnabledForTest(),"external ETW session must enable reuse trace");
        imp::Cases(true,emitWriters);
        Check(!p::Stop(),"reuse ETW unregister");
        Restored();
        if (emitWriters)
            std::printf("pid=%lu tid=%u id=4 rows=16 selected=1 ordinal=16 calls=3 first=2 successful=3 disjoint=1 disjoint_bytes=256\n"
                        "id=5 rows=1 ordinal=16 lock_site=11b07d7 writer_site=11b081f target=1205f40 mesh=1425c14 provider=1425bf0 "
                        "calls=1 writer_calls=1 completed=1 affected_repeats=1 lock_bytes=256 completed_bytes=256 flags=0\n",
                        GetCurrentProcessId(),tid);
        else
            std::printf("pid=%lu tid=%u id=4 rows=16 selected=1 ordinal=16 calls=2 first=1 successful=2 strict=1 strict_bytes=256\n",
                        GetCurrentProcessId(),tid);
        return 0;
    }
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
    Check(!reuseRows && Pointer(0x14173f0) == At(0x11831c0) && Pointer(0x1425bfc) == At(0x1205f40),
          "off by default: no extra hooks or rows");
    SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",L"1");
    {
        const B bad[] = {0xcc};
        Fixture foreign(At(0x12000fe),bad);
        Check(p::Start(base,sizeOfImage,tid) == 0x12000fe && *reinterpret_cast<B*>(At(0x12000fe)) == 0xcc,
              "foreign raw draw owner must not be overwritten");
    }
    for (U site : {0x11465b5u,0x11465ebu,0x11ad52du,0x11adea7u,0x11adf51u,0x11b081bu,0x11b0887u}) {
        const B bad[] = {0xcc};
        Fixture foreign(At(site),bad);
        Check(p::Start(base,sizeOfImage,tid) == site && *reinterpret_cast<B*>(At(site)) == 0xcc,
              "foreign writer call boundary refuses trace installation");
    }
    for (U body : {0x1169744u,0x116af68u,0x116a908u}) {
        const B bad[] = {0xcc};
        Fixture foreign(At(body),bad);
        Check(p::Start(base,sizeOfImage,tid) == body,"unapproved formatter or copy body refuses qualification");
    }
    const B ranges[] = {0xe8,0,8,0}, tasks[] = {0xec,0,0x34,0};
    Fixture consume(At(0x121edfe),ranges);
    Check(p::Start(base,sizeOfImage,tid) == 0x121edfe,"mixed command layouts refused");
    Fixture reserveRanges(At(0x11f4c0f),ranges), reserveTasks(At(0x11f4bf6),tasks);
    Fixture clearRanges(At(0x11fbaf4),ranges), clearTasks(At(0x11fbafe),tasks);
    Check(!p::Start(base,sizeOfImage,tid) && !p::Stop(),"canonical 65536-task layout still admitted");
    const B enlarged[] = {0xec,0,0xb8,0};
    Fixture reserveLarge(At(0x11f4bf6),enlarged), clearLarge(At(0x11fbafe),enlarged);
    imp::DrawLifecycle();
    Check(!split::Install(base,sizeOfImage),"install indexed impostor draw guard");
    Check(!p::Start(base,sizeOfImage,tid),"install passive trace on expanded command layout");
    Check(p::StartReuse(base,sizeOfImage,tid) == ERROR_BUSY && p::Active(),"cannot add production owner to passive trace");
    imp::Cases(false);
    Check(!p::Stop() && Pointer(0x14173f0) == At(0x11831c0) && Pointer(0x1425bfc) == At(0x1205f40) &&
          Pointer(0x11ad048) == 0x51ff088b && Pointer(0x1183318) == 0x852c50ff,"restore passive trace slots and inline spans");
    Restored();
    Production();
    Check(!split::Remove(),"restore indexed impostor draw guard");
    vs::Cases(false);
    vs::Cases(false,true);
    std::printf("frame phase oracle passed: %u completions\n",written);
    return 0;
}
