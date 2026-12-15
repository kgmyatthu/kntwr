// Offline native calibration and first-chance fault-contract falsifier. No product replacement is linked.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#pragma fenv_access(on)

using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "native Win32 ABI");
extern "C" unsigned long _tls_index;
static B* image;
static U delta, checks;
static const char* phase = "map";
static U Addr(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
template<class T> static T Get(const void* p, U off) { T v; memcpy(&v, static_cast<const B*>(p) + off, sizeof(v)); return v; }
template<class T> static void Put(void* p, U off, T v) { memcpy(static_cast<B*>(p) + off, &v, sizeof(v)); }
static void Check(bool ok, const char* text) {
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL [%s] %s\n", phase, text); fflush(nullptr); ExitProcess(1); }
}
static std::vector<B> ReadPinned(const char* path, const char* wanted) {
    FILE* f = fopen(path, "rb"); Check(f != nullptr, "open pinned input read-only");
    Check(fseek(f, 0, SEEK_END) == 0, "input seek"); long n = ftell(f); rewind(f);
    Check(n > 0 && n < 256 * 1024 * 1024, "bounded input");
    std::vector<B> b(static_cast<size_t>(n));
    Check(fread(b.data(), 1, b.size(), f) == b.size(), "complete input read"); fclose(f);
    BCRYPT_ALG_HANDLE h = nullptr; B hash[32];
    Check(BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Check(BCryptHash(h, nullptr, 0, b.data(), static_cast<ULONG>(b.size()), hash, 32) == 0, "SHA input");
    BCryptCloseAlgorithmProvider(h, 0);
    char hex[65]; for (U i = 0; i != 32; ++i) snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    Check(strcmp(hex, wanted) == 0, "approved input SHA-256"); return b;
}
static void Map(const char* path) {
    auto b = ReadPinned(path, "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(b.data());
    Check(b.size() >= sizeof(*dos) && dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= 0 &&
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) <= b.size(), "DOS/PE extent");
    const auto* pe = reinterpret_cast<const IMAGE_NT_HEADERS32*>(b.data() + dos->e_lfanew);
    Check(pe->Signature == IMAGE_NT_SIGNATURE && pe->FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
        pe->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && pe->OptionalHeader.ImageBase == 0x400000, "x86 image identity");
    const U size = pe->OptionalHeader.SizeOfImage;
    image = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Check(image != nullptr, "private mapped image"); delta = Addr(image) - 0x400000;
    Check(delta != 0, "exercise relocated native addresses");
    Check(pe->OptionalHeader.SizeOfHeaders <= b.size() && pe->OptionalHeader.SizeOfHeaders <= size, "header extent");
    memcpy(image, b.data(), pe->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(pe);
    Check(reinterpret_cast<const B*>(sections + pe->FileHeader.NumberOfSections) <= b.data() + b.size(), "section table extent");
    for (U i = 0; i != pe->FileHeader.NumberOfSections; ++i) {
        const auto& s = sections[i]; const U n = std::min(s.SizeOfRawData, s.Misc.VirtualSize);
        Check(s.VirtualAddress <= size && n <= size - s.VirtualAddress && s.PointerToRawData <= b.size() && n <= b.size() - s.PointerToRawData, "section extent");
        memcpy(image + s.VirtualAddress, b.data() + s.PointerToRawData, n);
    }
    Check(RelocateNativeImage(image, size, pe, delta), "relocate native image");
}
struct Tls {
    U previous = __readfsdword(0x2c);
    alignas(16) U slots[2048]{};
    U block[4]{};
    Tls() {
        Check(previous != 0 && _tls_index < 512, "known host TLS prefix");
        memcpy(slots, reinterpret_cast<void*>(previous), (_tls_index + 1) * sizeof(U));
        block[2] = 0x7fffffff; slots[512] = Addr(block);
        Put<U>(At(0x1841bb8), 0, 512);
        __writefsdword(0x2c, Addr(slots));
    }
    ~Tls() { __writefsdword(0x2c, previous); }
};
struct World {
    alignas(16) B aggregate[0x200]{}, root[0x20]{}, model[0x100]{}, side[0x3000]{};
    B memberVector[0x20]{}, navigation[0x40]{}, grid[0x80]{}, emptyCells[0x60]{};
    std::array<std::array<B, 0x640>, 800> members{};
    std::array<U, 800> pointers{};
    std::array<B, 800 * 28> records{};
    std::array<B, 800 * 4> distances{};
    void Reset() {
        memset(aggregate, 0, sizeof(aggregate)); memset(records.data(), 0xa5, records.size());
        memset(distances.data(), 0xa5, distances.size());
        Put<U>(aggregate, 0, Addr(root)); Put<U>(aggregate, 4, Addr(memberVector));
        Put<U>(root, 8, Addr(model)); Put<U>(model, 0x58, 101);
        Put<U>(model, 0xb0, Addr(side)); Put<U>(model, 0xb4, Addr(navigation)); Put<U>(model, 0xb8, Addr(grid));
        Put<U>(navigation, 0, Addr(root)); Put<U>(grid, 0x38, Addr(root)); Put<U>(grid, 0x3c, Addr(emptyCells));
        // Valid empty navigation fixture outside its bounds; downstream native calls still execute.
        for (U off : {0x74u, 0x78u, 0x7cu, 0x80u}) Put<float>(model, off, 10000.0f);
        Put<U>(memberVector, 0xc, 800); Put<U>(memberVector, 0x10, Addr(pointers.data()));
        Put<float>(aggregate, 0xc, 5.0f); Put<float>(aggregate, 0x10, -7.0f);
        Put<U>(aggregate, 0x48, 100); Put<U>(aggregate, 0x8c, 2); Put<U>(aggregate, 0x90, 1);
        for (U i = 0; i != 800; ++i) {
            auto* m = members[i].data(); memset(m, 0, members[i].size()); pointers[i] = Addr(m);
            const float x = 10.0f + static_cast<float>(i % 40) * 0.25f;
            const float z = 20.0f + static_cast<float>(i / 40) * 0.5f;
            Put<float>(m, 0x48, x); Put<float>(m, 0x50, z); Put<float>(m, 0x620, 0.5f);
            Put<B>(m, 0xb4, 1); Put<float>(m, 0x4f8, x); Put<float>(m, 0x500, z);
        }
        for (U va : {0x14a3ec4u, 0x14a3ed8u}) {
            memset(At(va), 0, 20); Put<U>(At(va), 4, 800);
            Put<U>(At(va), 0xc, Addr(va == 0x14a3ec4 ? distances.data() : records.data()));
        }
    }
};
struct alignas(16) Fp { B bytes[512]; };
static Fp entryFp, downstreamFp, returnFp;
static U captureTarget, downstreamTarget, secondTarget, thirdTarget;
static U events[3], eventCount, abiOk, entryStack, traceArmed, traceActive, traceStopped;
static U steps, captures, visits, additions, traceExceeded;
static U gatherBegin, gatherEnd, centroidBegin, centroidEnd;
struct Sums { U x, z; };
static Sums* injectedSums;
static U injectArithmetic;
__declspec(naked) static void TraceStop() { __asm ret }
// Seed deep unused stack; the saved-register area also supplies deterministic native padding.
__declspec(naked) static void SeedStack() {
    __asm {
        pushfd
        pushad
        sub esp, 0x1000
        mov dword ptr [esp], 0
        sub esp, 0x1000
        mov dword ptr [esp], 0
        sub esp, 0x1000
        mov dword ptr [esp], 0
        sub esp, 0x1000
        mov dword ptr [esp], 0
        mov edi, esp
        mov ecx, 0x1000
        mov eax, 0xa5a5a5a5
        rep stosd
        add esp, 0x4000
        popad
        popfd
        ret
    }
}
__declspec(naked) static void CaptureEntry() {
    __asm {
        cmp traceArmed, 0
        je captured
        mov traceArmed, 0
        mov traceActive, 1
        pushfd
        or dword ptr [esp], 0x100
        popfd
    captured:
        push dword ptr [esp + 4]
        call dword ptr [captureTarget]
        cmp injectArithmetic, 0
        je done
        mov edx, injectedSums
        movss xmm1, dword ptr [eax + 4]
        addss xmm1, dword ptr [edx]
        movss dword ptr [edx], xmm1
        movss xmm1, dword ptr [eax + 8]
        addss xmm1, dword ptr [edx + 4]
        movss dword ptr [edx + 4], xmm1
    done:
        ret 4
    }
}
__declspec(naked) static void FirstDownstream() {
    __asm {
        call TraceStop
        fxsave downstreamFp
        push eax
        mov eax, eventCount
        cmp eax, 3
        jae full
        mov dword ptr [events + eax * 4], 0x53a1d0
    full:
        inc eventCount
        pop eax
        call SeedStack
        jmp dword ptr [downstreamTarget]
    }
}
__declspec(naked) static void SecondDownstream() {
    __asm {
        push eax
        mov eax, eventCount
        cmp eax, 3
        jae full
        mov dword ptr [events + eax * 4], 0x53d1a0
    full:
        inc eventCount
        pop eax
        call SeedStack
        jmp dword ptr [secondTarget]
    }
}
__declspec(naked) static void ThirdDownstream() {
    __asm {
        push eax
        mov eax, eventCount
        cmp eax, 3
        jae full
        mov dword ptr [events + eax * 4], 0x53c3d0
    full:
        inc eventCount
        pop eax
        call SeedStack
        jmp dword ptr [thirdTarget]
    }
}
static U initialCsr = 0x1f80;
static uint16_t initialControl = 0x027f;
__declspec(naked) static void __cdecl CallChecked(U fn, U receiver) {
    __asm {
        push ebp
        mov ebp, esp
        push ebx
        push esi
        push edi
        mov ebx, 0x10293847
        mov esi, 0x13572468
        mov edi, 0x24681357
        call SeedStack
        fninit
        fldz
        fldz
        fldz
        fldz
        fldz
        fldz
        fldz
        fldz
        fninit
        fldcw word ptr [initialControl]
        ldmxcsr initialCsr
        xorps xmm0, xmm0
        xorps xmm1, xmm1
        xorps xmm2, xmm2
        xorps xmm3, xmm3
        xorps xmm4, xmm4
        xorps xmm5, xmm5
        xorps xmm6, xmm6
        xorps xmm7, xmm7
        fxsave entryFp
        mov entryStack, esp
        mov ecx, dword ptr [ebp + 12]
        push 1
        call dword ptr [ebp + 8]
        fxsave returnFp
        cmp esp, entryStack
        jne bad
        cmp ebx, 0x10293847
        jne bad
        cmp esi, 0x13572468
        jne bad
        cmp edi, 0x24681357
        jne bad
        lea eax, [esp + 12]
        cmp ebp, eax
        jne bad
        mov abiOk, 1
    bad:
        lea esp, [ebp - 12]
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
static U faultActive, vehCsr, filterCsr, faultEip, faultCode, faultAddress, faultWrites;
static U* scratchCount;
static LONG CALLBACK Observe(EXCEPTION_POINTERS* p) {
    const U code = p->ExceptionRecord->ExceptionCode;
    if (faultActive && code == EXCEPTION_ACCESS_VIOLATION) {
        // x86 CONTEXT stores the saved MXCSR in the FXSAVE image, not the handler's live CSR.
        vehCsr = Get<U>(p->ContextRecord->ExtendedRegisters, 24);
        faultEip = p->ContextRecord->Eip; faultCode = code;
        faultAddress = static_cast<U>(p->ExceptionRecord->ExceptionInformation[1]);
        faultWrites = *scratchCount;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION) {
        fprintf(stderr, "unexpected native fault phase=%s pc=%08x preferred=%08x address=%08x ecx=%08x\n",
            phase, p->ContextRecord->Eip, p->ContextRecord->Eip - delta,
            static_cast<U>(p->ExceptionRecord->ExceptionInformation[1]), p->ContextRecord->Ecx);
        fflush(stderr);
    }
    if (!traceActive || code != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    const U pc = p->ContextRecord->Eip;
    if (pc == Addr(reinterpret_cast<void*>(&TraceStop))) {
        p->ContextRecord->EFlags &= ~0x100u; traceActive = 0; traceStopped = 1;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (++steps > 100000) {
        traceExceeded = 1; p->ContextRecord->EFlags &= ~0x100u; traceActive = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (pc == captureTarget) ++captures;
    if (pc == Addr(At(0x53a3e0))) ++visits;
    const auto* bytes = reinterpret_cast<const B*>(pc);
    // Count executed scalar additions across the entire gather/centroid region, not only the retired PC.
    if (((pc >= gatherBegin && pc < gatherEnd) || (pc >= centroidBegin && pc < centroidEnd)) &&
        bytes[0] == 0xf3 && bytes[1] == 0x0f && bytes[2] == 0x58) ++additions;
    p->ContextRecord->EFlags |= 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void CallPatch(U site, U target) {
    Check(*At(site) == 0xe8, "native relative-call fixture anchor");
    Put<U>(At(site), 1, target - (Addr(At(site)) + 5));
    Check(FlushInstructionCache(GetCurrentProcess(), At(site), 5) != 0, "flush owned call observer");
}
struct Result {
    std::vector<B> aggregate, members, records, distances;
    Fp entry, downstream, returned;
    std::array<U, 3> calls;
    U count, scratch;
};
static Result Run(World& w, bool traced) {
    w.Reset(); eventCount = abiOk = 0; memset(events, 0, sizeof(events));
    captures = visits = additions = steps = traceExceeded = traceStopped = 0;
    traceArmed = traced; traceActive = 0;
    CallChecked(Addr(At(0x53c180)), Addr(w.aggregate));
    Check(abiOk == 1, "callee-save registers, EBP and ret-4 stack");
    Check(!traceExceeded && !traceActive && (!traced || traceStopped), "bounded explicit TF stop");
    Result r;
    r.entry = entryFp; r.downstream = downstreamFp; r.returned = returnFp;
    r.aggregate.assign(w.aggregate, w.aggregate + sizeof(w.aggregate));
    const auto* m = reinterpret_cast<const B*>(w.members.data()); r.members.assign(m, m + sizeof(w.members));
    r.records.assign(w.records.begin(), w.records.end()); r.distances.assign(w.distances.begin(), w.distances.end());
    std::copy(events, events + 3, r.calls.begin()); r.count = eventCount; r.scratch = *scratchCount;
    return r;
}
static void CompareFp(const Fp& a, const Fp& b, const char* name) {
    // FXSAVE's reserved bytes are not architectural state; compare all defined legacy x87/XMM fields.
    for (U i = 0; i != 288; ++i)
        if (i != 5 && (i < 32 || i >= 160 || (i - 32) % 16 < 10) && a.bytes[i] != b.bytes[i])
            fprintf(stderr, "%s FXSAVE byte %u: plain=%02x traced=%02x\n", name, i, a.bytes[i], b.bytes[i]);
    Check(!memcmp(a.bytes, b.bytes, 5) && !memcmp(a.bytes + 6, b.bytes + 6, 26), name);
    for (U i = 0; i != 8; ++i) Check(!memcmp(a.bytes + 32 + 16 * i, b.bytes + 32 + 16 * i, 10), name);
    Check(!memcmp(a.bytes + 160, b.bytes + 160, 128), name);
}
static void Compare(const Result& a, const Result& b) {
    Check(a.aggregate == b.aggregate, "all aggregate/history bytes");
    Check(a.members == b.members, "all member bytes and identities");
    Check(a.records == b.records, "all record bytes including padding/order");
    Check(a.distances == b.distances, "all downstream scratch bytes");
    const std::array<U, 3> expectedCalls{0x53a1d0, 0x53d1a0, 0x53c3d0};
    Check(a.calls == expectedCalls && b.calls == expectedCalls && a.count == 3 && b.count == 3,
        "three actual downstream calls in native order");
    Check(a.scratch == 0 && b.scratch == 0, "native final scratch reset");
    CompareFp(a.entry, b.entry, "entry-shim full FP state");
    CompareFp(a.downstream, b.downstream, "first-downstream entry full FP state");
    CompareFp(a.returned, b.returned, "return-shim full FP state");
}
static LONG FaultFilter(EXCEPTION_POINTERS* p) {
    filterCsr = Get<U>(p->ContextRecord->ExtendedRegisters, 24);
    return p->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
// Deliberately test the proposed save-once/restore-on-unwind mechanism, not a production implementation.
__declspec(noinline) static void FinallyProtected(U receiver) {
    const U saved = _mm_getcsr();
    __try { CallChecked(Addr(At(0x53c180)), receiver); }
    __finally { _mm_setcsr(saved); }
}
__declspec(noinline) static bool CatchGather(U receiver) {
    __try { FinallyProtected(receiver); }
    __except(FaultFilter(GetExceptionInformation())) { return true; }
    return false;
}
static void FaultCase(World& w) {
    phase = "first-chance gather fault";
    B* denied = static_cast<B*>(VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS));
    Check(denied != nullptr, "owned denied gather page");
    U seen[2]{}, filters[2]{};
    std::vector<B> partial;
    for (U candidate = 0; candidate != 2; ++candidate) {
        w.Reset(); Put<U>(w.members[0].data(), 0x48, 0x7f800001); // sNaN: native capture only moves these bits.
        w.pointers[1] = Addr(denied); Sums sums{}; injectedSums = &sums;
        std::array<B, sizeof(w.aggregate)> aggregateBefore;
        memcpy(aggregateBefore.data(), w.aggregate, sizeof(w.aggregate));
        injectArithmetic = candidate; faultActive = 1; traceArmed = traceActive = 0;
        vehCsr = filterCsr = faultEip = faultCode = faultAddress = faultWrites = 0;
        _mm_setcsr(initialCsr);
        const bool caught = CatchGather(Addr(w.aggregate));
        faultActive = injectArithmetic = 0; injectedSums = nullptr;
        Check(caught && faultCode == EXCEPTION_ACCESS_VIOLATION, "real gather AV propagated");
        Check(faultEip == Addr(At(0x519156)) && faultAddress == Addr(denied) + 0x48, "same original capture fault instruction/address");
        Check(faultWrites == 1 && *scratchCount == 1, "one original record appended before fault");
        Check(_mm_getcsr() == initialCsr, "finally restores live MXCSR after unwind");
        Check(!memcmp(aggregateBefore.data(), w.aggregate, sizeof(w.aggregate)),
            "gather fault leaves centroid, timestamp and complete aggregate unchanged");
        if (candidate == 0) partial.assign(w.records.begin(), w.records.end());
        else Check(std::equal(partial.begin(), partial.end(), w.records.begin()), "same native partial scratch effects");
        seen[candidate] = vehCsr; filters[candidate] = filterCsr;
        printf("gather fault early-add=%u: saved VEH MXCSR=%08x outer filter MXCSR=%08x after-unwind=%08x original-PC=%08x records=%u\n",
            candidate, vehCsr, filterCsr, _mm_getcsr(), faultEip - delta, faultWrites);
    }
    Check(VirtualFree(denied, 0, MEM_RELEASE) != 0, "release denied fixture page");
    Check(seen[0] == initialCsr && filters[0] == initialCsr, "native pre-reduction observer has no new invalid flag");
    Check(seen[1] == (initialCsr | 1) && filters[1] == (initialCsr | 1), "save-once/finally-restore does not hide early sticky flag from exception observers");
    puts("BLOCKER reproduced: unwind restoration is later than VEH and outer-filter observation.");
}
int main(int argc, char** argv) {
    if (argc != 4 || (strcmp(argv[3], "--baseline") && strcmp(argv[3], "--expect-retired") && strcmp(argv[3], "--fault-contract"))) {
        fprintf(stderr, "usage: oracle <approved patched image> <pinned angle table> --baseline|--expect-retired|--fault-contract\n"); return 2;
    }
    const U executableBase = Addr(GetModuleHandle(nullptr));
    printf("oracle code RVAs: CaptureEntry=%08x CallChecked=%08x FinallyProtected=%08x CatchGather=%08x FaultFilter=%08x\n",
        Addr(reinterpret_cast<void*>(&CaptureEntry)) - executableBase,
        Addr(reinterpret_cast<void*>(&CallChecked)) - executableBase,
        Addr(reinterpret_cast<void*>(&FinallyProtected)) - executableBase,
        Addr(reinterpret_cast<void*>(&CatchGather)) - executableBase,
        Addr(reinterpret_cast<void*>(&FaultFilter)) - executableBase);
    Map(argv[1]);
    auto angles = ReadPinned(argv[2], "405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581");
    Check(angles.size() == 65536 * 8, "angle table extent"); memcpy(At(0x176cff8), angles.data(), angles.size());
    captureTarget = Addr(At(0x519150)); downstreamTarget = Addr(At(0x53a1d0));
    secondTarget = Addr(At(0x53d1a0)); thirdTarget = Addr(At(0x53c3d0));
    gatherBegin = Addr(At(0x53c1f0)); gatherEnd = Addr(At(0x53c352));
    centroidBegin = Addr(At(0x53a390)); centroidEnd = Addr(At(0x53a41f));
    scratchCount = reinterpret_cast<U*>(At(0x14a3ee0));
    CallPatch(0x53c1f6, Addr(reinterpret_cast<void*>(&CaptureEntry)));
    CallPatch(0x53c365, Addr(reinterpret_cast<void*>(&FirstDownstream)));
    CallPatch(0x53c371, Addr(reinterpret_cast<void*>(&SecondDownstream)));
    CallPatch(0x53c37d, Addr(reinterpret_cast<void*>(&ThirdDownstream)));
    PVOID handler = AddVectoredExceptionHandler(1, Observe); Check(handler != nullptr, "test-only VEH observer");
    auto* world = new World;
    {
        Tls tls;
        if (!strcmp(argv[3], "--fault-contract")) FaultCase(*world);
        else {
            phase = "warm800 native baseline";
            const auto plain = Run(*world, false);
            const auto traced = Run(*world, true);
            Compare(plain, traced);
            printf("native warm800: captures=%u scalar additions=%u second-pass visits=%u steps=%u stop=%u base=%08x relocated-loop=%08x\n",
                captures, additions, visits, steps, traceStopped, Addr(image), Addr(At(0x53a3e0)));
            printf("native record padding bytes: %02x %02x\n", traced.records[14], traced.records[15]);
            Check(captures == 800 && additions == 1600, "calibrate capture and scalar-addition observations");
            if (!strcmp(argv[3], "--expect-retired"))
                Check(visits == 0, "RED: second centroid traversal must be retired (expected 0; native observed 800)");
            else Check(visits == 800, "calibrate native second-pass observations");
        }
    }
    delete world;
    Check(RemoveVectoredExceptionHandler(handler) != 0, "remove test observer");
    Check(VirtualFree(image, 0, MEM_RELEASE) != 0, "release private image");
    printf("native formation preparation calibration OK: %u checks; no production candidate\n", checks);
    return 0;
}
