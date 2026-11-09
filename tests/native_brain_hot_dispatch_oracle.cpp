// Differential oracle for the native 0x585D10 body replacement. Executes the
// untouched STOCK image against controlled receivers, then replays identical
// fixtures through kntwr_brain_hot_dispatch::Entry(). Vtable children mutate the
// live manager/list/receiver state and record ordering; they do not emulate the
// loop under test. No game process, detour, import call or TLS setup is used.
// Usage: native_brain_hot_dispatch_oracle.exe <stock Napoleon.exe>
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "brain2/native_brain_hot_dispatch.h"

static_assert(sizeof(void*) == 4, "native brain dispatch oracle requires x86");
namespace {
using U = uint32_t;
using B = uint8_t;

B* image;
U delta, checks, cases;
const char* current = "mapping";
const char* mode = "native";
U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> U Fn(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
B* At(U va) { return reinterpret_cast<B*>(va + delta); }

void Require(bool ok, const char* what) {
    ++checks;
    if (!ok) {
        std::fprintf(stderr, "FAIL [%s/%s] %s\n", current, mode, what);
        std::exit(1);
    }
}

void Map(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Require(f != nullptr, "open stock image read-only");
    Require(std::fseek(f, 0, SEEK_END) == 0, "seek image");
    const long n = std::ftell(f);
    std::rewind(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size");
    std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image");
    std::fclose(f);

    BCRYPT_ALG_HANDLE alg = nullptr;
    B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0,
            "hash stock image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") == 0,
            "authoritative stock image identity");

    // The exact digest authenticates the PE headers before they are interpreted.
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
                                        MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private image allocation");
    delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    }
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
                               reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta),
            "loader relocations");
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!(sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        DWORD old;
        Require(VirtualProtect(image + sections[i].VirtualAddress, sections[i].Misc.VirtualSize,
                               PAGE_EXECUTE_READ, &old) != 0, "protect original code read-only");
    }
    Require(FlushInstructionCache(GetCurrentProcess(), image, nt->OptionalHeader.SizeOfImage) != 0,
            "flush private image");

    static const B kDispatch[] = {
        0x56, 0x57, 0x8B, 0xF9, 0x8B, 0xB7, 0x64, 0x02, 0x00, 0x00,
        0x8B, 0x87, 0x60, 0x02, 0x00, 0x00, 0x8D, 0x04, 0x86, 0x3B,
        0xF0, 0x74, 0x23, 0x8B, 0x0E, 0x80, 0x79, 0x30, 0x01, 0x75,
        0x05, 0x8B, 0x01, 0xFF, 0x50, 0x0C, 0x8B, 0x8F, 0x60, 0x02,
        0x00, 0x00, 0x83, 0xC6, 0x04, 0x8B, 0x87, 0x64, 0x02, 0x00,
        0x00, 0x8D, 0x04, 0x88, 0x3B, 0xF0, 0x75, 0xDD, 0x5F, 0x5E,
        0xC3
    };
    static_assert(sizeof(kDispatch) == 0x585D4D - 0x585D10, "stock body extent");
    Require(std::memcmp(At(0x585D10), kDispatch, sizeof(kDispatch)) == 0,
            "exact stock 0x585D10 instruction bytes");
}

constexpr U kSlots = 16;
struct Manager {
    B pad[0x260];
    U count;
    U data;
};
struct Member {
    U vtable;
    U id;
    U calls;
    U action;
    U effect;
    B reserved[0x30 - 0x14];
    B active;
    B tail[3];
};
struct Fixture {
    Manager manager;
    U list[kSlots];
    Member member[kSlots];
    U vtable[2][4];
    U effect;
};
struct Event {
    U receiver, id, callee, effectBefore, callsBefore, active, count, data;
    U list[4];
};
struct Trace { U count; Event events[128]; };
static_assert(sizeof(Manager) == 0x268, "manager count/data offsets");
static_assert(offsetof(Member, active) == 0x30 && sizeof(Member) == 0x34, "receiver active offset");

Fixture fixture;
Trace trace;

enum Action : U {
    None, Grow, Shrink, RepointForward, RepointBackward, Empty, ReplaceNext,
    RetargetNext, DeactivateSelf, DeactivateNext, ActivateNext, RewriteCurrent
};

U __fastcall ChildA(void* receiver);
U __fastcall ChildB(void* receiver);
U Child(void* receiver, U callee) {
    // Bound a broken traversal rather than allowing an accidental cycle to hang CTest.
    Require(trace.count < 128, "bounded child trace");
    const U address = A(receiver), first = A(&fixture.member[0]);
    Require(address >= first && address - first < sizeof(fixture.member) &&
            (address - first) % sizeof(Member) == 0, "receiver is a fixture member");
    auto& m = *static_cast<Member*>(receiver);
    Require(m.id < kSlots && &fixture.member[m.id] == &m, "member identity");
    Event& e = trace.events[trace.count++];
    e.receiver = address;
    e.id = m.id;
    e.callee = callee;
    e.effectBefore = fixture.effect;
    e.callsBefore = m.calls;
    e.active = m.active;
    e.count = fixture.manager.count;
    e.data = fixture.manager.data;
    for (U i = 0; i < 4; ++i) e.list[i] = fixture.list[i];

    ++m.calls;
    fixture.effect = fixture.effect * 33u + m.id + callee * 0x101u;
    m.effect ^= fixture.effect;
    reinterpret_cast<U*>(&fixture.manager)[0x100 / 4] += fixture.effect;
    // Every mutation leaves a finite path through this backing array. Reallocation,
    // deletion and cross-thread mutation are deliberately not claimed by this oracle.
    switch (m.action) {
    case None: break;
    case Grow: fixture.manager.count = 4; break;
    case Shrink: fixture.manager.count = 1; break;
    case RepointForward:
        fixture.manager.data = A(&fixture.list[6]);
        fixture.manager.count = 1;
        break;
    case RepointBackward:
        fixture.manager.data = A(&fixture.list[2]);
        fixture.manager.count = 4;
        break;
    case Empty:
        fixture.manager.data = A(&fixture.list[1]);
        fixture.manager.count = 0;
        break;
    case ReplaceNext: fixture.list[1] = A(&fixture.member[10]); break;
    case RetargetNext: fixture.member[1].vtable = A(fixture.vtable[1]); break;
    case DeactivateSelf: m.active = 0; break;
    case DeactivateNext: fixture.member[1].active = 0; break;
    case ActivateNext: fixture.member[1].active = 1; break;
    case RewriteCurrent: fixture.list[0] = A(&fixture.member[12]); break;
    default: Require(false, "known mutation");
    }
    m.action = None;
    return fixture.effect; // deliberately ignored by the native caller
}
U __fastcall ChildA(void* receiver) { return Child(receiver, 1); }
U __fastcall ChildB(void* receiver) { return Child(receiver, 2); }

void Setup(U count) {
    std::memset(&fixture, 0, sizeof(fixture));
    fixture.effect = 0x12345678;
    fixture.vtable[0][3] = Fn(&ChildA);
    fixture.vtable[1][3] = Fn(&ChildB);
    fixture.manager.count = count;
    fixture.manager.data = A(&fixture.list[0]);
    for (U i = 0; i < kSlots; ++i) {
        Member& m = fixture.member[i];
        m.vtable = A(fixture.vtable[i & 1]);
        m.id = i;
        m.effect = 0xA5A50000u + i;
        m.active = 1;
        fixture.list[i] = A(&m);
    }
}

// thiscall(ECX) probe with sentinel callee-saved registers. Also checks balanced
// ESP, DF and x87 stack depth; CallChecked returns the target's original EAX.
U gEsp0, gEsp1, gEbx, gEsi, gEdi, gEbp, gFlags;
unsigned short gFsw;
__declspec(naked) U __cdecl CallChecked(U entry, U ecxIn) {
    __asm {
        push ebx
        push esi
        push edi
        push ebp
        mov eax, dword ptr [esp + 20]
        mov ecx, dword ptr [esp + 24]
        mov ebx, 11111111h
        mov esi, 22222222h
        mov edi, 33333333h
        mov ebp, 44444444h
        mov dword ptr [gEsp0], esp
        cld
        call eax
        mov dword ptr [gEsp1], esp
        mov dword ptr [gEbx], ebx
        mov dword ptr [gEsi], esi
        mov dword ptr [gEdi], edi
        mov dword ptr [gEbp], ebp
        fnstsw word ptr [gFsw]
        pushfd
        pop edx
        mov dword ptr [gFlags], edx
        pop ebp
        pop edi
        pop esi
        pop ebx
        ret
    }
}

struct FpState { U mxcsr; unsigned short control, status; };
void ResetFp() {
    unsigned short cw = 0x27F;
    __asm fninit
    __asm fldcw word ptr [cw]
    _mm_setcsr(0x1F80);
}
FpState CaptureFp() {
    unsigned short control, status;
    __asm fnstcw word ptr [control]
    __asm fnstsw word ptr [status]
    return {_mm_getcsr(), control, status};
}

U Execute(U entry) {
    U result;
    __try { result = CallChecked(entry, A(&fixture.manager)); }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        std::fprintf(stderr, "FAIL [%s/%s] exception=%08lX\n", current, mode, GetExceptionCode());
        std::exit(3);
    }
    Require(gEsp0 == gEsp1, "entry preserves ESP");
    Require(gEbx == 0x11111111 && gEsi == 0x22222222 && gEdi == 0x33333333 && gEbp == 0x44444444,
            "entry preserves all callee-saved registers");
    Require((gFlags & 0x400) == 0, "entry leaves direction flag clear");
    Require(((gFsw >> 11) & 7) == 0, "entry leaves x87 stack empty");
    const FpState fp = CaptureFp();
    Require(fp.mxcsr == 0x1F80 && fp.control == 0x27F && fp.status == 0,
            "entry preserves x87/MXCSR control and status");
    return result;
}

void Compare(const char* name, const std::vector<U>& expected, U nativeEntry, U candidate) {
    current = name;
    const Fixture initial = fixture; // test snapshots only; production never copies the list
    std::memset(&trace, 0, sizeof(trace));
    mode = "native";
    ResetFp();
    const U nativeReturn = Execute(nativeEntry);
    const Fixture nativeState = fixture;
    const Trace nativeTrace = trace;
    Require(trace.count == expected.size(), "stock reference child count");
    for (U i = 0; i < trace.count; ++i) Require(trace.events[i].id == expected[i], "stock reference order");

    mode = "candidate";
    fixture = initial;
    std::memset(&trace, 0, sizeof(trace));
    ResetFp();
    const U candidateReturn = Execute(candidate);
    Require(candidateReturn == nativeReturn, "return EAX/current end equals stock");
    Require(std::memcmp(&nativeTrace, &trace, sizeof(trace)) == 0,
            "receiver order, vtable targets and intermediate observations equal stock");
    Require(std::memcmp(&nativeState, &fixture, sizeof(fixture)) == 0,
            "manager, list, receiver, vtable and effects equal stock");
    ++cases;
}

void Cases(U nativeEntry, U candidate) {
    Setup(0); Compare("empty with allocated base", {}, nativeEntry, candidate);
    Setup(0); fixture.manager.data = 0; Compare("empty with null base", {}, nativeEntry, candidate);
    Setup(1); Compare("one active receiver", {0}, nativeEntry, candidate);
    Setup(kSlots);
    std::vector<U> all;
    for (U i = 0; i < kSlots; ++i) all.push_back(i);
    Compare("full ordered list", all, nativeEntry, candidate);

    Setup(kSlots);
    const B filtered[kSlots] = {0, 1, 2, 1, 255, 1, 0, 2, 1, 255, 0, 1, 2, 1, 0, 255};
    for (U i = 0; i < kSlots; ++i) fixture.member[i].active = filtered[i];
    Compare("activation is exactly byte value one", {1, 3, 5, 8, 11, 13}, nativeEntry, candidate);
    Setup(kSlots);
    for (U i = 0; i < kSlots; ++i) fixture.member[i].active = 0;
    Compare("all receivers skipped", {}, nativeEntry, candidate);

    Setup(2); fixture.list[1] = fixture.list[0];
    Compare("duplicate receiver visited twice", {0, 0}, nativeEntry, candidate);
    Setup(2); fixture.list[1] = fixture.list[0]; fixture.member[0].action = DeactivateSelf;
    Compare("callback deactivates current receiver before duplicate", {0}, nativeEntry, candidate);

    Setup(1); fixture.member[0].action = Grow;
    Compare("callback grows current list", {0, 1, 2, 3}, nativeEntry, candidate);
    Setup(4); fixture.member[0].action = Shrink;
    Compare("callback shrinks current list", {0}, nativeEntry, candidate);
    Setup(3); fixture.member[0].action = RepointForward;
    Compare("callback repoints data forward without cursor rebase", {0, 1, 2, 3, 4, 5, 6}, nativeEntry, candidate);
    Setup(3); fixture.member[0].action = RepointBackward;
    Compare("callback repoints data backward without cursor rebase", {0, 1, 2, 3, 4, 5}, nativeEntry, candidate);
    Setup(3); fixture.member[0].action = Empty;
    Compare("callback empties list at advanced cursor", {0}, nativeEntry, candidate);
    Setup(3); fixture.member[0].action = ReplaceNext;
    Compare("callback replaces next list receiver", {0, 10, 2}, nativeEntry, candidate);
    Setup(2); fixture.member[0].action = RetargetNext;
    Compare("callback replaces next receiver vtable", {0, 1}, nativeEntry, candidate);
    Require(trace.events[1].callee == 2, "replacement vtable slot was called");
    Setup(3); fixture.member[0].action = DeactivateNext;
    Compare("callback deactivates next receiver", {0, 2}, nativeEntry, candidate);
    Setup(2); fixture.member[1].active = 0; fixture.member[0].action = ActivateNext;
    Compare("callback activates next receiver", {0, 1}, nativeEntry, candidate);
    Setup(1); fixture.member[0].action = RewriteCurrent;
    Compare("callback rewrites current list slot", {0}, nativeEntry, candidate);
    Require(fixture.list[0] == A(&fixture.member[12]), "current-slot mutation committed");
}
} // namespace

int main(int argc, char** argv) {
    Require(argc == 2, "usage: native_brain_hot_dispatch_oracle <stock Napoleon.exe>");
    Map(argv[1]);
    const U imageBase = A(image);
    kntwr_brain_hot_dispatch::Bind(imageBase);
    const U candidate = kntwr_brain_hot_dispatch::Entry();
    Require(candidate != 0, "native candidate entry published");
    Require(candidate == kntwr_brain_hot_dispatch::Entry(), "entry address stable");
    kntwr_brain_hot_dispatch::Bind(imageBase); // same-base bind is explicitly idempotent
    Require(candidate == kntwr_brain_hot_dispatch::Entry(), "same-base bind leaves entry intact");
    Cases(0x585D10 + delta, candidate);
    std::printf("PASS: %u stock/native differential dispatch cases, %u checks; serial mutation, activation, "
                "duplicates, ordering, return EAX, ESP/callee-saved and FP ABI equal.\n", cases, checks);
    VirtualFree(image, 0, MEM_RELEASE);
    return 0;
}
