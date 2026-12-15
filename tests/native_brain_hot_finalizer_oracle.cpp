// Differential oracle for the complete stock 0x819770 finalizer and its native replacement.
// The approved image is privately mapped and relocated; no game process or image text patch is used.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>
#include "native_image_relocation.h"
#include "brain2/native_finalizer.h"
#pragma fenv_access(on)

using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "Win32 native ABI");
static B* image;
static U delta, checks, cases;
static const char* label = "map";
static U Addr(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> static U Fn(T f) { return static_cast<U>(reinterpret_cast<uintptr_t>(f)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
template<class T> static T Get(const void* p, U offset) { T v; memcpy(&v, static_cast<const B*>(p) + offset, sizeof(v)); return v; }
template<class T> static void Put(void* p, U offset, T value) { memcpy(static_cast<B*>(p) + offset, &value, sizeof(value)); }
[[noreturn]] static void Fail(const char* what) { std::fprintf(stderr, "FAIL [%s] case %u: %s\n", label, cases, what); std::exit(1); }
static void Require(bool ok, const char* what) { ++checks; if (!ok) Fail(what); }
static void ResetFp(uint16_t control = 0x027F, U csr = 0x1F80, uint16_t status = 0) {
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr(csr);
    if (status) {
        // 32-bit protected-mode x87 environment: status at byte 4, empty tags
        // retained from FNINIT. Tests seed masked sticky flags, never live values.
        alignas(4) B environment[28];
        __asm fnstenv environment
        memcpy(environment + 4, &status, sizeof(status));
        __asm fldenv environment
    }
}

static void Map(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open approved image read-only");
    Require(!std::fseek(f, 0, SEEK_END), "seek image"); long size = std::ftell(f); std::rewind(f);
    Require(size > 0 && size < 256 * 1024 * 1024, "bounded image size");
    std::vector<B> bytes(static_cast<size_t>(size));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE algorithm = nullptr; B hash[32];
    Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(algorithm, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), hash, 32) == 0, "SHA image");
    BCryptCloseAlgorithmProvider(algorithm, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", hash[i]);
    Require(!std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054"), "pinned stock image");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred base");
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private mapped image"); delta = Addr(image) - 0x400000;
    memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
            std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
        reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta), "relocate private image");
}

static void LoadAngles(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open authenticated angle table");
    Require(!std::fseek(f, 0, SEEK_END), "seek angle table"); const long size = std::ftell(f); std::rewind(f);
    Require(size == 65536 * 8, "angle table size");
    std::vector<B> bytes(static_cast<size_t>(size));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read angle table"); std::fclose(f);
    BCRYPT_ALG_HANDLE algorithm = nullptr; B hash[32];
    Require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "angle SHA provider");
    Require(BCryptHash(algorithm, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), hash, 32) == 0, "angle SHA");
    BCryptCloseAlgorithmProvider(algorithm, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", hash[i]);
    Require(!std::strcmp(hex, "405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581"), "authenticated stock angle table");
    memcpy(At(0x176CFF8), bytes.data(), bytes.size());
}

struct Event {
    U kind, a, b;
    bool operator==(const Event& o) const { return kind == o.kind && a == o.a && b == o.b; }
};
static std::vector<Event> trace;
static U FloatBits(float value) { U bits; memcpy(&bits, &value, 4); return bits; }

struct FpState { U csr; uint16_t control, status; };
static_assert(sizeof(FpState) == 8 && offsetof(FpState, control) == 4 &&
    offsetof(FpState, status) == 6, "callback-entry assembly layout");
// Fixed slots: these callbacks occur at most once per finalizer invocation.
// Naked entry shims sample before any compiler prologue, trace allocation or FP work.
static FpState headingEntryFp, turnEntryFp;
static U headingEntryCount, turnEntryCount;

struct World {
    alignas(16) B agent[0x700]{};
    alignas(16) B root[0x10]{};
    alignas(16) B model[0xB0]{};
    alignas(16) B grid[0x28]{};
    alignas(16) B field[0x28]{};
    alignas(16) B frame[0x1F0]{};
    alignas(16) B surface[0x60]{};
    alignas(16) B attached[0x28]{};
    alignas(16) B object[4]{};
    U agentVtable[0x88 / 4]{};
    U attachedVtable[0x34 / 4]{};
    B customState[0x10]{};
    U customStateVtable[4]{};
    U customFsmTable[0x54 / 4]{};
    std::vector<U> cells;
    std::vector<float> samples;
    float directions[6]{};
    uint16_t suppliedHeading = 0x3210;
    U headingResult = 1;
    U customTurnValue = 0x40C90FDB;
    bool mutatePosition = false;
};
static World* currentWorld;

static uint8_t __fastcall AttachedHeadingBody(void*, void*, uint16_t* heading, float yaw) {
    trace.push_back({1, *heading, FloatBits(yaw)});
    if (currentWorld->headingResult == 1) *heading = currentWorld->suppliedHeading;
    return static_cast<uint8_t>(currentWorld->headingResult);
}
__declspec(naked) static uint8_t __fastcall AttachedHeading(void*, void*, uint16_t*, float) {
    __asm {
        fnstcw word ptr [headingEntryFp + 4]
        fnstsw word ptr [headingEntryFp + 6]
        stmxcsr dword ptr [headingEntryFp]
        inc dword ptr [headingEntryCount]
        jmp AttachedHeadingBody
    }
}
static const float* __fastcall AttachedDirections(void*, void*, float yaw) {
    trace.push_back({2, FloatBits(yaw), 0});
    return currentWorld->directions;
}
static void __fastcall CustomTurnRateBody(void* receiver, void*, U output) {
    trace.push_back({3, Get<U>(reinterpret_cast<void*>(output), 0), currentWorld->customTurnValue});
    *reinterpret_cast<U*>(output) = currentWorld->customTurnValue;
    if (currentWorld->mutatePosition) {
        const float x = Get<float>(receiver, 0x48) + 0.75f;
        const float z = Get<float>(receiver, 0x50) - 0.5f;
        Put<float>(receiver, 0x48, x); Put<float>(receiver, 0x50, z);
        trace.push_back({9, FloatBits(x), FloatBits(z)});
    }
}
__declspec(naked) static void __fastcall CustomTurnRate(void*, void*, U) {
    __asm {
        fnstcw word ptr [turnEntryFp + 4]
        fnstsw word ptr [turnEntryFp + 6]
        stmxcsr dword ptr [turnEntryFp]
        inc dword ptr [turnEntryCount]
        jmp CustomTurnRateBody
    }
}
static U __fastcall CustomNext(void*, void*, void*) { trace.push_back({4, 0, 0}); return 0; }
static void __fastcall CustomEnter(void*, void*, void*) { trace.push_back({5, 0, 0}); }
static void __fastcall CustomUpdate(void*, void*, void* fsm) {
    trace.push_back({6, Get<U>(fsm, 0x54), 0});
    Put<U>(fsm, 0x54, Get<U>(fsm, 0x18));
    Put<uint16_t>(fsm, 0x4C, 0x2222);
}
static void __fastcall CustomExit(void*, void*, void*) { trace.push_back({7, 0, 0}); }
static U __fastcall CustomGetter(void*, void*) { trace.push_back({8, 0, 0}); return Addr(currentWorld->customState); }

struct Spec {
    U posture = 0;          // 0 null, 1 stock rest, 2 scripted non-rest FSM
    U support = 0;          // 0 terrain, 1 plane, 2 attachment, 3 plane+attachment
    U frame = 0;
    U flags110 = 0;
    U projection = 0;
    U inactive = 0;
    U ec = 0;
    U customTurn = 0;
    U customTurnValue = 0x40C90FDB;
    U headingResult = 1;
    U zeroDirections = 0;
    U zeroDistance = 0;
    U speedMode = 0;        // 0 ordinary, 1 below zero, 2 above cap
    U gridEdge = 0;
    U budget = 0;
    U variation = 0;
    bool mutatePosition = false;
};

static void InitWorld(World& w, const Spec& s) {
    w.customTurnValue = s.customTurnValue;
    w.mutatePosition = s.mutatePosition;
    w.cells.resize(256); w.samples.resize(512);
    for (U i = 0; i < 256; ++i) {
        w.cells[i] = (i & 0xFF) | ((i & 1) << 8);
        w.samples[i * 2] = 4.0f + static_cast<float>(i % 16) * 0.03125f + static_cast<float>(i / 16) * 0.015625f;
        w.samples[i * 2 + 1] = 0.0f;
    }
    Put<U>(w.root, 8, Addr(w.model));
    Put<U>(w.model, 0x58, static_cast<U>(100 + s.variation));
    Put<U>(w.model, 0x9C, Addr(w.field));
    Put<U>(w.model, 0xA0, Addr(w.grid));
    Put<U>(w.grid, 0, Addr(w.cells.data()));
    Put<U>(w.grid, 8, 4); Put<U>(w.grid, 0x10, 0); Put<U>(w.grid, 0x14, 15);
    Put<float>(w.grid, 0x24, 0.25f);
    Put<U>(w.field, 0, Addr(w.samples.data()));
    Put<U>(w.field, 8, 4); Put<U>(w.field, 0x10, 0); Put<U>(w.field, 0x14, 15);
    Put<float>(w.field, 0x1C, 0.0f); Put<float>(w.field, 0x20, 4.0f); Put<float>(w.field, 0x24, 0.25f);

    Put<U>(w.agent, 0, Addr(w.agentVtable));
    w.agentVtable[0x84 / 4] = s.customTurn ? Fn(&CustomTurnRate) : Addr(At(0x659220));
    Put<U>(w.agent, 0x28, Addr(w.root));
    const float x = s.gridEdge ? -100.0f : 10.25f + static_cast<float>(s.variation % 5) * 0.125f;
    const float z = s.gridEdge ? 1000.0f : 12.75f + static_cast<float>(s.variation % 7) * 0.125f;
    Put<float>(w.agent, 0x20, 0.3f); Put<float>(w.agent, 0x48, x); Put<float>(w.agent, 0x4C, 4.5f); Put<float>(w.agent, 0x50, z);
    Put<float>(w.agent, 0x58, 2.0f); Put<uint16_t>(w.agent, 0x64, 0x80);
    Put<float>(w.agent, 0x6C, 0.75f); Put<float>(w.agent, 0x8C, 0.3f); Put<float>(w.agent, 0x94, -0.4f);
    Put<float>(w.agent, 0xB8, 0.15f); Put<float>(w.agent, 0xBC, -0.25f);
    Put<float>(w.agent, 0xD4, 0.1f); Put<float>(w.agent, 0xD8, 0.2f); Put<float>(w.agent, 0xDC, -0.1f);
    Put<B>(w.agent, 0xB6, 0); Put<B>(w.agent, 0xEC, static_cast<B>(s.ec));
    Put<U>(w.agent, 0xF4, Addr(At(0x13338C4)));
    Put<U>(w.agent, 0xFC, s.budget);
    Put<float>(w.agent, 0x100, 0.5f); Put<float>(w.agent, 0x10C, 5.0f);
    Put<B>(w.agent, 0x110, static_cast<B>(s.flags110)); Put<B>(w.agent, 0x116, static_cast<B>(s.projection));
    Put<B>(w.agent, 0x117, static_cast<B>(s.variation % 5 == 4)); Put<B>(w.agent, 0x118, 1); Put<B>(w.agent, 0x119, static_cast<B>(s.variation & 1));
    Put<float>(w.agent, 0x138, 50.0f);
    Put<U>(w.agent, 0x154, 0xDEADBEEF); Put<float>(w.agent, 0x158, 0.25f);
    Put<float>(w.agent, 0x15C, 1.0f); Put<uint16_t>(w.agent, 0x16C, 0x20);
    const float tx = s.zeroDistance ? x : x + 2.0f + static_cast<float>(s.variation % 3) * 0.25f;
    const float tz = s.zeroDistance ? z : z - 1.5f;
    if (s.frame) {
        Put<U>(w.agent, 0x170, Addr(w.frame));
        Put<float>(w.frame, 0x9C, 1.0f); Put<float>(w.frame, 0xAC, 1.0f); Put<float>(w.frame, 0xBC, 1.0f);
        Put<float>(w.frame, 0xA0, 0.125f); Put<float>(w.frame, 0xA4, -0.0625f);
        Put<float>(w.frame, 0xA8, 0.25f); Put<float>(w.frame, 0xB0, 0.125f);
        Put<float>(w.frame, 0xB4, -0.125f); Put<float>(w.frame, 0xB8, 0.0625f);
        Put<float>(w.frame, 0x80, tx - x); Put<float>(w.frame, 0x88, tz - z);
        Put<uint16_t>(w.frame, 0x1E4, 0x100);
        Put<float>(w.agent, 0x160, x); Put<float>(w.agent, 0x164, 0.375f); Put<float>(w.agent, 0x168, z);
    } else {
        Put<float>(w.agent, 0x160, tx); Put<float>(w.agent, 0x164, 0.0f); Put<float>(w.agent, 0x168, tz);
    }
    Put<float>(w.agent, 0x194, s.speedMode == 1 ? -1.0f : s.speedMode == 2 ? 9.0f : 3.0f);
    Put<float>(w.agent, 0x1A0, 7.0f); Put<float>(w.agent, 0x1A4, 1.0f);
    Put<U>(w.agent, 0x1B8, s.variation % 4 == 0 ? 0x19u : s.variation % 4 == 1 ? 0x1Au : s.variation % 4 == 2 ? 0x18u : 0x10019u);
    Put<B>(w.agent, 0x18C, static_cast<B>(s.inactive));
    if (s.posture == 1) Put<U>(w.agent, 0xF8, Addr(At(0x1454198)));
    if (s.posture == 2) {
        w.customStateVtable[0] = Fn(&CustomNext); w.customStateVtable[1] = Fn(&CustomEnter);
        w.customStateVtable[2] = Fn(&CustomUpdate); w.customStateVtable[3] = Fn(&CustomExit);
        Put<U>(w.customState, 0, Addr(w.customStateVtable));
        w.customFsmTable[2] = Addr(At(0x5D66E0)); w.customFsmTable[0x3C / 4] = Fn(&CustomGetter);
        Put<U>(w.agent, 0xF4, Addr(w.customFsmTable)); Put<U>(w.agent, 0xF8, Addr(w.customState));
    }
    if (s.support & 1) {
        Put<U>(w.agent, 0x10, Addr(w.surface));
        Put<float>(w.surface, 0x30, 0.1f); Put<float>(w.surface, 0x34, 1.0f);
        Put<float>(w.surface, 0x38, 0.2f); Put<float>(w.surface, 0x3C, -4.0f);
        Put<U>(w.surface, 0x5C, 0x33);
    }
    if (s.support & 2) {
        Put<U>(w.agent, 0x18, Addr(w.attached)); Put<U>(w.attached, 0x24, Addr(w.object)); Put<U>(w.object, 0, Addr(w.attachedVtable));
        w.attachedVtable[0x30 / 4] = Fn(&AttachedHeading); w.attachedVtable[0x2C / 4] = Fn(&AttachedDirections);
        w.headingResult = s.headingResult;
        if (s.zeroDirections) {
            w.directions[0] = w.directions[3] = 1.0f; w.directions[1] = w.directions[4] = 2.0f; w.directions[2] = w.directions[5] = 3.0f;
        } else {
            w.directions[0] = 1.0f; w.directions[1] = 2.0f; w.directions[2] = 3.0f;
            w.directions[3] = 2.0f; w.directions[4] = 5.0f; w.directions[5] = 1.0f;
        }
    }
}

// Test-only instruction tracing: count executed FPATAN opcodes without adding
// a counter, callback or FP-environment save/restore to the production path.
// Windows restores the exception CONTEXT, including FP state, on continuation.
static volatile U instructionTrace, instructionStop, instructionSteps, fpatanCount;
static volatile U tracedHeadingEntries, tracedTurnEntries;
static LONG CALLBACK CountInstructions(EXCEPTION_POINTERS* exception) {
    if (!instructionTrace || exception->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;
    if (instructionStop) {
        exception->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    const B* next = reinterpret_cast<const B*>(exception->ContextRecord->Eip);
    ++instructionSteps;
    if (next == reinterpret_cast<const B*>(&AttachedHeading)) ++tracedHeadingEntries;
    if (next == reinterpret_cast<const B*>(&CustomTurnRate)) ++tracedTurnEntries;
    if (next[0] == 0xD9 && next[1] == 0xF3) ++fpatanCount;
    exception->ContextRecord->EFlags |= 0x100;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static U abiOk;
__declspec(naked) static void __cdecl CallChecked(U fn, U receiver) {
    __asm {
        push ebp
        mov ebp, esp
        push esi
        push edi
        push ebx
        mov esi, 0x13572468
        mov edi, 0x24681357
        mov ebx, 0x10293847
        mov ecx, dword ptr [ebp + 0x0C]
        mov instructionStop, 0
        cmp instructionTrace, 0
        je invoke
        pushfd
        or dword ptr [esp], 0x100
        popfd
    invoke:
        call dword ptr [ebp + 8]
        mov instructionStop, 1
        cmp esi, 0x13572468
        jne bad
        cmp edi, 0x24681357
        jne bad
        cmp ebx, 0x10293847
        jne bad
        mov abiOk, 1
        jmp done
    bad:
        mov abiOk, 0
    done:
        pop ebx
        pop edi
        pop esi
        pop ebp
        ret
    }
}
static FpState CaptureFp() {
    FpState f; uint16_t control, status;
    f.csr = _mm_getcsr();
    __asm fnstcw word ptr [control]
    __asm fnstsw word ptr [status]
    f.control = control; f.status = status;
    return f;
}
struct Result {
    std::vector<B> agent, root, model, grid, field, frame, surface, attached, object;
    std::vector<B> agentVtable, attachedVtable, customState, customStateVtable, customFsmTable, directions;
    std::vector<U> cells;
    std::vector<float> samples;
    std::vector<Event> events;
    FpState fp;
    FpState headingFp, turnFp;
    U headingCount, turnCount;
};
template<class T> static std::vector<B> Bytes(const T& value) {
    const B* p = reinterpret_cast<const B*>(&value);
    return std::vector<B>(p, p + sizeof(value));
}
static void NormalizePointer(std::vector<B>& bytes, U offset, U local, U tag) {
    if (Get<U>(bytes.data(), offset) == local) Put<U>(bytes.data(), offset, tag);
}
static void NormalizeFixturePointers(Result& r, const World& w) {
    NormalizePointer(r.agent, 0x00, Addr(w.agentVtable), 0x1001);
    NormalizePointer(r.agent, 0x10, Addr(w.surface), 0x1002);
    NormalizePointer(r.agent, 0x18, Addr(w.attached), 0x1003);
    NormalizePointer(r.agent, 0x28, Addr(w.root), 0x1004);
    NormalizePointer(r.agent, 0xF4, Addr(w.customFsmTable), 0x1005);
    NormalizePointer(r.agent, 0xF8, Addr(w.customState), 0x1006);
    NormalizePointer(r.agent, 0x170, Addr(w.frame), 0x1007);
    NormalizePointer(r.root, 8, Addr(w.model), 0x2001);
    NormalizePointer(r.model, 0x9C, Addr(w.field), 0x2002);
    NormalizePointer(r.model, 0xA0, Addr(w.grid), 0x2003);
    NormalizePointer(r.grid, 0, Addr(w.cells.data()), 0x2004);
    NormalizePointer(r.field, 0, Addr(w.samples.data()), 0x2005);
    NormalizePointer(r.attached, 0x24, Addr(w.object), 0x2006);
    NormalizePointer(r.object, 0, Addr(w.attachedVtable), 0x2007);
    NormalizePointer(r.customState, 0, Addr(w.customStateVtable), 0x2008);
}
static Result Run(World& w, U fn, uint16_t control, U csr, uint16_t status = 0) {
    currentWorld = &w; trace.clear(); abiOk = 0;
    headingEntryFp = {}; turnEntryFp = {}; headingEntryCount = turnEntryCount = 0;
    ResetFp(control, csr, status);
    const FpState initial = CaptureFp();
    Require(initial.control == control && initial.status == status && initial.csr == csr,
        "requested initial FP controls/sticky flags installed");
    CallChecked(fn, Addr(w.agent));
    Result r;
    r.fp = CaptureFp(); r.events = trace;
    r.headingFp = headingEntryFp; r.turnFp = turnEntryFp;
    r.headingCount = headingEntryCount; r.turnCount = turnEntryCount;
    r.agent = Bytes(w.agent); r.root = Bytes(w.root); r.model = Bytes(w.model); r.grid = Bytes(w.grid); r.field = Bytes(w.field);
    r.frame = Bytes(w.frame); r.surface = Bytes(w.surface); r.attached = Bytes(w.attached); r.object = Bytes(w.object);
    r.agentVtable = Bytes(w.agentVtable); r.attachedVtable = Bytes(w.attachedVtable);
    r.customState = Bytes(w.customState); r.customStateVtable = Bytes(w.customStateVtable); r.customFsmTable = Bytes(w.customFsmTable);
    r.directions = Bytes(w.directions);
    r.cells = w.cells; r.samples = w.samples;
    NormalizeFixturePointers(r, w);
    Require(abiOk == 1, "callee-saved register ABI");
    return r;
}
static void CompareEntryFp(const char* callback, const FpState& expected, const FpState& actual) {
    const bool equal = expected.csr == actual.csr && expected.control == actual.control && expected.status == actual.status;
    if (!equal) std::fprintf(stderr,
        "%s entry: stock CW=%04x SW=%04x MXCSR=%08x; native CW=%04x SW=%04x MXCSR=%08x\n",
        callback, expected.control, expected.status, expected.csr, actual.control, actual.status, actual.csr);
    Require(equal, callback);
}
static void Compare(const Result& expected, const Result& actual) {
    Require(expected.agent == actual.agent, "receiver bytes");
    Require(expected.root == actual.root && expected.model == actual.model, "world header writes");
    Require(expected.grid == actual.grid && expected.field == actual.field, "terrain headers");
    Require(expected.frame == actual.frame && expected.surface == actual.surface, "descriptor/surface");
    Require(expected.attached == actual.attached && expected.object == actual.object, "attachment state");
    Require(expected.agentVtable == actual.agentVtable && expected.attachedVtable == actual.attachedVtable, "virtual tables");
    Require(expected.customState == actual.customState && expected.customStateVtable == actual.customStateVtable &&
        expected.customFsmTable == actual.customFsmTable, "scripted FSM state");
    Require(expected.directions == actual.directions, "attached direction storage");
    Require(expected.cells == actual.cells && expected.samples == actual.samples, "terrain data");
    Require(expected.events == actual.events, "native callback/FSM trace");
    Require(expected.headingCount == actual.headingCount && expected.headingCount <= 1,
        "AttachedHeading entry count/fixed capacity");
    Require(expected.turnCount == actual.turnCount && expected.turnCount <= 1,
        "CustomTurnRate entry count/fixed capacity");
    if (expected.headingCount) CompareEntryFp("AttachedHeading", expected.headingFp, actual.headingFp);
    if (expected.turnCount) CompareEntryFp("CustomTurnRate", expected.turnFp, actual.turnFp);
    Require(expected.fp.csr == actual.fp.csr, "MXCSR status/control");
    Require(expected.fp.control == actual.fp.control && expected.fp.status == actual.fp.status, "x87 control/status");
}

static void RunCase(const Spec& s, uint16_t control = 0x027F, U csr = 0x1F80) {
    World expected, actual; InitWorld(expected, s); InitWorld(actual, s);
    const Result a = Run(expected, Addr(At(0x819770)), control, csr);
    const Result b = Run(actual, kntwr_finalizer::NativeEntry(), control, csr);
    Compare(a, b); ++cases;
}

static void RunZeroCase(U xBits, U zBits, uint16_t control = 0x027F, U csr = 0x1F80, uint16_t status = 0) {
    char name[112];
    std::snprintf(name, sizeof(name), "callback zeros x=%08x z=%08x CW=%04x SW=%04x MXCSR=%08x", xBits, zBits, control, status, csr);
    label = name;
    World expected, actual;
    const Spec zero{.support = 2, .customTurn = 1};
    InitWorld(expected, zero); InitWorld(actual, zero);
    for (World* w : {&expected, &actual}) {
        // Opposite input signs make each exact subtraction retain the requested zero
        // sign even under round-down: +0 - -0 = +0 and -0 - +0 = -0.
        Put<U>(w->agent, 0x48, xBits ^ 0x80000000u);
        Put<U>(w->agent, 0x50, zBits ^ 0x80000000u);
        Put<U>(w->agent, 0x160, xBits); Put<U>(w->agent, 0x168, zBits);
    }
    const Result a = Run(expected, Addr(At(0x819770)), control, csr, status);
    const Result b = Run(actual, kntwr_finalizer::NativeEntry(), control, csr, status);
    Require(a.headingCount == 1 && a.turnCount == 1, "zero fixture reaches both eager callbacks");
    Require(a.events.size() == 3 && a.events[0].kind == 1 && a.events[1].kind == 3 &&
        a.events[2].kind == 2, "zero fixture callback order heading/turn/directions");
    Compare(a, b); ++cases;
    label = "differential";
}

static void Scenarios() {
    for (U x : {0u, 0x80000000u}) for (U z : {0u, 0x80000000u})
        for (U x87Round = 0; x87Round != 4; ++x87Round)
            for (U sseRound = 0; sseRound != 4; ++sseRound)
                // C1 is also seeded: bypassing the entire heading helper must not
                // leak that incoming condition bit to the eager callbacks.
                for (U flags : {0u, 0x21u, 0x3fu, 0x221u})
                    RunZeroCase(x, z, static_cast<uint16_t>(0x027F | (x87Round << 10)),
                        0x1F80 | (sseRound << 13) | (flags & 0x3fu), static_cast<uint16_t>(flags));
    // First slice: raw signed-zero inputs, no frame, default x87/SSE controls.
    // FP mismatches are observable callback differences, not proof of gameplay failure.
    label = "callback-entry +0,-0 default";
    World expected, actual;
    const Spec zero{.support = 2, .customTurn = 1};
    InitWorld(expected, zero); InitWorld(actual, zero);
    for (World* w : {&expected, &actual}) {
        Put<U>(w->agent, 0x48, 0); Put<U>(w->agent, 0x50, 0);
        Put<U>(w->agent, 0x160, 0); Put<U>(w->agent, 0x168, 0x80000000);
    }
    const Result a = Run(expected, Addr(At(0x819770)), 0x027F, 0x1F80);
    const Result b = Run(actual, kntwr_finalizer::NativeEntry(), 0x027F, 0x1F80);
    Require(a.headingCount == 1 && a.turnCount == 1, "signed-zero fixture reaches both callbacks");
    const auto report = [](const char* callback, const FpState& stock, const FpState& native) {
        std::printf("%s [%s]: stock CW=%04x SW=%04x MXCSR=%08x; native CW=%04x SW=%04x MXCSR=%08x\n",
            callback, label, stock.control, stock.status, stock.csr, native.control, native.status, native.csr);
    };
    report("AttachedHeading", a.headingFp, b.headingFp);
    report("CustomTurnRate", a.turnFp, b.turnFp);
    Compare(a, b); ++cases;
    label = "differential";
    std::vector<Spec> specs;
    specs.push_back({.inactive = 1});
    specs.push_back({});
    specs.push_back({.posture = 1, .frame = 1, .flags110 = 0x41});
    specs.push_back({.posture = 2, .frame = 1, .flags110 = 1, .projection = 1});
    specs.push_back({.posture = 1, .support = 1, .frame = 1, .flags110 = 0x40});
    specs.push_back({.posture = 2, .support = 2, .frame = 1, .headingResult = 1});
    specs.push_back({.posture = 1, .support = 2, .headingResult = 0, .zeroDirections = 1});
    specs.push_back({.posture = 1, .support = 2, .headingResult = 2});
    specs.push_back({.posture = 1, .support = 3, .frame = 1, .flags110 = 3});
    specs.push_back({.posture = 1, .customTurn = 1, .customTurnValue = 0});
    specs.push_back({.posture = 1, .flags110 = 0, .projection = 1, .customTurn = 1, .mutatePosition = true});
    specs.push_back({.posture = 2, .flags110 = 1, .projection = 1, .customTurn = 1, .mutatePosition = true});
    specs.push_back({.posture = 1, .flags110 = 1, .projection = 1, .ec = 1});
    specs.push_back({.flags110 = 0x40, .zeroDistance = 1});
    specs.push_back({.posture = 1, .zeroDistance = 1});
    specs.push_back({.posture = 1, .speedMode = 1}); specs.push_back({.posture = 1, .speedMode = 2});
    specs.push_back({.posture = 1, .gridEdge = 1}); specs.push_back({.posture = 1, .flags110 = 1, .budget = 3});
    for (U i = 0; i < 48; ++i) {
        Spec s; s.posture = i % 3; s.support = i % 4; s.frame = (i >> 1) & 1; s.flags110 = (i * 5) & 0x43;
        s.projection = (i >> 2) & 1; s.ec = (i % 11) == 0; s.customTurn = (i % 13) == 0;
        s.headingResult = (i % 7) == 0 ? 0 : (i % 7) == 1 ? 2 : 1; s.zeroDirections = (i % 5) == 0;
        s.zeroDistance = (i % 9) == 0; s.speedMode = i % 3; s.budget = i % 4; s.variation = i + 1;
        specs.push_back(s);
    }
    for (const Spec& s : specs) RunCase(s);
    // Current x87 rounding and SSE exception environments are inputs, not normalized by the replacement.
    RunCase(specs[2], 0x0F7F, 0x1F80);
    RunCase(specs[4], 0x027F, 0x9F80);
    RunCase(specs[5], 0x0F7F, 0x9F80);
}

static void InstructionPath(U xBits, U zBits, bool baseline) {
    char name[96];
    std::snprintf(name, sizeof(name), "FPATAN instruction path x=%08x z=%08x", xBits, zBits);
    label = name;
    World stock, plain, traced;
    const Spec zero{.support = 2, .customTurn = 1, .zeroDistance = 1};
    InitWorld(stock, zero); InitWorld(plain, zero); InitWorld(traced, zero);
    for (World* w : {&stock, &plain, &traced}) {
        Put<U>(w->agent, 0x48, (xBits & 0x7fffffffu) ? 0u : xBits ^ 0x80000000u);
        Put<U>(w->agent, 0x50, (zBits & 0x7fffffffu) ? 0u : zBits ^ 0x80000000u);
        Put<U>(w->agent, 0x160, xBits); Put<U>(w->agent, 0x168, zBits);
    }
    const Result normal = Run(plain, kntwr_finalizer::NativeEntry(), 0x027F, 0x1F80);
    PVOID handler = AddVectoredExceptionHandler(1, CountInstructions);
    Require(handler != nullptr, "install test-only instruction observer");
    instructionSteps = 0; fpatanCount = 0; tracedHeadingEntries = 0; tracedTurnEntries = 0; instructionTrace = 1;
    const Result original = Run(stock, Addr(At(0x819770)), 0x027F, 0x1F80);
    instructionTrace = 0;
    const U stockCount = fpatanCount;
    Require(instructionSteps > 0 && stockCount == 1, "stock calibration executes one FPATAN");
    Require(tracedHeadingEntries == 1 && tracedTurnEntries == 1, "stock tracing reaches both callbacks");
    instructionSteps = 0; fpatanCount = 0; tracedHeadingEntries = 0; tracedTurnEntries = 0; instructionTrace = 1;
    const Result observed = Run(traced, kntwr_finalizer::NativeEntry(), 0x027F, 0x1F80);
    instructionTrace = 0;
    const U nativeCount = fpatanCount;
    Require(RemoveVectoredExceptionHandler(handler) != 0, "remove instruction observer");
    Require(instructionSteps > 0, "native instruction observer ran");
    Require(tracedHeadingEntries == 1 && tracedTurnEntries == 1, "native tracing reaches both callbacks");
    Compare(original, normal);
    Compare(normal, observed); // Prove tracing did not alter outputs, callbacks or FP state.
    const U wanted = !baseline && (xBits & 0x7fffffffu) == 0 && zBits == 0 ? 0u : 1u;
    std::printf("%s: stock=%u native=%u expected-native=%u\n", label, stockCount, nativeCount, wanted);
    Require(nativeCount == wanted, "bounded native FPATAN operation count");
    ++cases;
}

static double NsPerCall(const LARGE_INTEGER& begin, const LARGE_INTEGER& end, double frequency, U count) {
    return static_cast<double>(end.QuadPart - begin.QuadPart) * 1e9 / frequency / count;
}
static void Bench(U count) {
    struct alignas(16) BenchAgent { B bytes[0x700]; };
    std::unique_ptr<BenchAgent[]> original(new BenchAgent[count]), native(new BenchAgent[count]);
    World world; Spec s; s.posture = 1; s.frame = 1; s.flags110 = 0x41; InitWorld(world, s);
    for (U i = 0; i < count; ++i) {
        memcpy(original[i].bytes, world.agent, sizeof(world.agent)); memcpy(native[i].bytes, world.agent, sizeof(world.agent));
    }
    const U stock = Addr(At(0x819770)), replacement = kntwr_finalizer::NativeEntry();
    LARGE_INTEGER frequency, t0, t1, t2, t3; QueryPerformanceFrequency(&frequency);
    currentWorld = &world; trace.clear(); ResetFp();
    QueryPerformanceCounter(&t0);
    for (U i = 0; i < count; ++i) CallChecked(stock, Addr(original[i].bytes));
    QueryPerformanceCounter(&t1);
    ResetFp();
    QueryPerformanceCounter(&t2);
    for (U i = 0; i < count; ++i) CallChecked(replacement, Addr(native[i].bytes));
    QueryPerformanceCounter(&t3);
    for (U i = 0; i < count; ++i) Require(!memcmp(original[i].bytes, native[i].bytes, sizeof(world.agent)), "benchmark receiver equality");
    std::printf("finalizer bench (%u ground-active rest+frame calls): stock %.2f ns/call, native %.2f ns/call\n",
        count, NsPerCall(t0, t1, static_cast<double>(frequency.QuadPart), count),
        NsPerCall(t2, t3, static_cast<double>(frequency.QuadPart), count));
}

int main(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: native_brain_hot_finalizer_oracle <stock Napoleon.exe> <angle-table.bin> [--baseline-fpatan | --bench [calls]]\n"); return 2; }
    Map(argv[1]); LoadAngles(argv[2]); label = "bind";
    kntwr_finalizer::Bind(Addr(image));
    const U entry = kntwr_finalizer::NativeEntry(); Require(entry != 0, "bound native entry");
    kntwr_finalizer::Bind(0); Require(kntwr_finalizer::NativeEntry() == entry, "hot binding survives unbind/reset transitions");
    kntwr_finalizer::Bind(Addr(image)); Require(kntwr_finalizer::NativeEntry() == entry, "same-image binding idempotent");
    label = "differential"; Scenarios();
    // Diagnostic baseline mode changes only the operation-count expectation.
    // All byte, FP, callback and ABI comparisons remain mandatory.
    const bool baseline = argc >= 4 && !std::strcmp(argv[3], "--baseline-fpatan");
    for (U x : {0u, 0x80000000u}) for (U z : {0u, 0x80000000u}) InstructionPath(x, z, baseline);
    for (U nonzero : {0x3f800000u, 0xbf800000u}) {
        InstructionPath(nonzero, 0, baseline);
        InstructionPath(0, nonzero, baseline);
    }
    std::printf("native_brain_hot_finalizer_oracle OK: %u cases, %u checks\n", cases, checks);
    if (argc >= 4 && !std::strcmp(argv[3], "--bench")) {
        const U count = argc >= 5 ? static_cast<U>(std::strtoul(argv[4], nullptr, 0)) : 20000;
        Require(count != 0, "nonzero benchmark count"); label = "benchmark"; Bench(count);
    }
    return 0;
}
