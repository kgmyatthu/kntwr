// Win32 only. Both the original collectors and the emitted production x86 run
// against the same private relocated image. Never install hooks in a game.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <emmintrin.h>
#include <malloc.h>
#include <algorithm>
#include <barrier>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <thread>
#include <vector>
#include "army/native_unit_neighbors.h"
#include "clones/kntwr_clones.h"
#include "core/kntwr_capacity_probe.h"
#include "../include/kntwr_runtime.h"
#include "native_image_relocation.h"
#pragma fenv_access(on)
extern "C" unsigned long _tls_index;
__declspec(thread) static volatile int tlsPad[32];

namespace {
using U = uint32_t;
using B = uint8_t;
namespace retained = kntwr_unit_neighbors;
constexpr U cap = KNTWR_NEIGHBOR_CAPACITY, poison = 0xD3ADBA5E;
static_assert(sizeof(void*) == 4 && cap == 2048);
U site, count;
volatile LONG depth;
kntwr_clone_set clones{};
B* image;
[[noreturn]] void Fail(const char* message) {
    std::fprintf(stderr, "FAIL native_neighbor_capacity_oracle [%06X n=%u]: %s\n", site, count, message);
    std::exit(1);
}
void Require(bool ok, const char* message) { if (!ok) Fail(message); }
template<class T> U Addr(T* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
U F(float x) { return std::bit_cast<U>(x); }
U* At(U va) { return reinterpret_cast<U*>(image + (va - 0x400000)); }

void Map(const char* path, bool stockProbe) {
    FILE* file = std::fopen(path, "rb");
    Require(file && !std::fseek(file, 0, SEEK_END), "open pinned image read-only");
    const long size = std::ftell(file);
    Require(size > 0 && size < 256 * 1024 * 1024, "image size");
    std::rewind(file);
    std::vector<B> bytes(size);
    Require(std::fread(bytes.data(), 1, size, file) == bytes.size(), "read image");
    std::fclose(file);
    BCRYPT_ALG_HANDLE alg = nullptr;
    B digest[32]; char hex[65];
    Require(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
            !BCryptHash(alg, nullptr, 0, bytes.data(), size, digest, sizeof digest), "hash image");
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, KNTWR_IMAGE_SHA256) ||
            (stockProbe && !std::strcmp(hex, KNTWR_STOCK_IMAGE_SHA256)), "unapproved PE SHA-256");
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    const U length = nt->OptionalHeader.SizeOfImage;
    image = static_cast<B*>(VirtualAlloc(nullptr, length, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    Require(image && nt->OptionalHeader.ImageBase == 0x400000, "map private image");
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = sections[i];
        std::memcpy(image + s.VirtualAddress, bytes.data() + s.PointerToRawData,
                    std::min(s.SizeOfRawData, s.Misc.VirtualSize));
    }
    Require(RelocateNativeImage(image, length, reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew),
                                Addr(image) - 0x400000), "relocate image");
    *At(0x1841BB8) = _tls_index; tlsPad[0] = 0;
    *At(0x14D0A14) = 0x80000000; // 643270: native static initialization already completed.
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = sections[i]; DWORD old;
        if (s.Characteristics & IMAGE_SCN_MEM_EXECUTE)
            Require(VirtualProtect(image + s.VirtualAddress, s.Misc.VirtualSize, PAGE_EXECUTE_READ, &old) != 0,
                    "native code is read-only");
    }
    Require(FlushInstructionCache(GetCurrentProcess(), image, length) != 0, "flush mapped code");
}

// These helpers all use callee cleanup. Keep a stack self-pointer and distinct
// nonvolatile register canaries across the actual machine-code call.
[[noreturn]] void BadAbi() { Fail("ESP, stack canary, EBX, ESI, EDI or EBP damaged"); }
__declspec(naked) U __cdecl Raw(U, U, U, const U*) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        push esp
        mov eax, [esp+24]
        mov ecx, [esp+28]
        mov edx, [esp+32]
        mov esi, [esp+36]
        test edx, edx
        jz ready
    more:
        dec edx
        push dword ptr [esi+4*edx]
        jnz more
    ready:
        mov ebp, 11223344h
        mov ebx, 22334455h
        mov esi, 33445566h
        mov edi, 44556677h
        call eax
        lea ecx, [esp+4]
        cmp ecx, [esp]
        jne damaged
        cmp ebp, 11223344h
        jne damaged
        cmp ebx, 22334455h
        jne damaged
        cmp esi, 33445566h
        jne damaged
        cmp edi, 44556677h
        jne damaged
        add esp, 4
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    damaged:
        call BadAbi
    }
}
U fpStatus;
U Call(U entry, U self, std::initializer_list<U> args) {
    const LONG before = depth;
    uint16_t cw = 0x027F;
    U environment[7];
    __asm fninit
    __asm fldcw cw
    _mm_setcsr(0x1F80);
    const U value = Raw(entry, self, static_cast<U>(args.size()), args.begin());
    __asm {
        lea eax, environment
        fnstenv [eax]
    }
    const U sw = environment[1], mxcsr = _mm_getcsr();
    Require((environment[0] & 0xFFFF) == 0x027F && !(sw & 0x3840) &&
            (environment[2] & 0xFFFF) == 0xFFFF && (mxcsr & ~63u) == 0x1F80,
            "x87 stack/control or MXCSR changed");
    fpStatus = (sw & 63u) | ((mxcsr & 63u) << 8);
    Require(depth == before, "unbalanced root lease");
    return value;
}

// Intercept exactly two deliberate non-returning boundaries: the fatal capacity
// binding and the ctor's release, before unrelated native registration/allocation.
constexpr U overflow = 0xE0170101, constructorReset = 0xE0170102;
bool constructing;
U owner[0x260 / 4], operations[3];
[[noreturn]] void __cdecl CapacityFailure(U detail) {
    Require(detail == 0xCA160001, "wrong capacity failure detail");
    RaiseException(overflow, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    Fail("capacity failure returned");
}
U* __cdecl Retain(U key, U* source, U op) {
    Require(key == Addr(owner) && op <= 2 && depth > 0, "owner binding ABI or root lease");
    ++operations[op];
    U* list = retained::Retain(key, source, op);
    if (!list) CapacityFailure(0xCA160001);
    if (op == 2 && constructing) RaiseException(constructorReset, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    return list;
}
void ExpectTrap(U expected, U entry, U self, std::initializer_list<U> args) {
    const LONG before = depth;
    __try { Call(entry, self, args); }
    __except (GetExceptionCode() == expected ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        depth = before; // The intercepted call deliberately never runs its epilogue.
        return;
    }
    Fail("expected production guard or constructor reset was not reached");
}
void __cdecl UnexpectedBinding() { Fail("unrelated binding called"); }
void Emit() {
    U bindings[KNTWR_BIND_COUNT], detail = 0;
    for (U& binding : bindings) binding = Addr(&UnexpectedBinding);
    bindings[KNTWR_BIND_QUERY_DEPTH] = Addr(&depth);
    bindings[KNTWR_BIND_NEIGHBOR_FAILURE] = Addr(&CapacityFailure);
    bindings[KNTWR_BIND_NEIGHBOR_RETAIN] = Addr(&Retain);
    const U rc = kntwr_build_clones(Addr(image), bindings, &clones, &detail);
    if (rc) std::fprintf(stderr, "clone emitter rc=%u detail=%08X\n", rc, detail);
    Require(!rc, "emit production clones with pinned source verification");
}

// All headers below use native byte offsets. Units share geometry, not identity.
U units[cap + 1][0xAE0 / 4], source[cap + 1], actor[0xE40 / 4], winner[0xE40 / 4];
U army[0xF8 / 4], armies[1], group[0x50 / 4], route[0xDC / 4], context[3], model[0xB8 / 4], world[0x2708 / 4];
U geo[0x760 / 4], nearGeo[0x760 / 4], actorGeo[0x760 / 4], farGeo[0x760 / 4];
U extent[0x120 / 4], rangeInfo[0x64 / 4], unitVtable[1];
float point[2], rectangle[21] = {0, 0, 0, 2, 2, 1, 0, 0, 1}, cone[6] = {0, 0, 0, 1, 1, 0};
bool growSource;
U __fastcall Identity(void* self, void*) {
    if (growSource) { army[0xF0 / 4] = 115; growSource = false; }
    return Addr(self);
}
void SetCount(U n) { count = group[0x44 / 4] = army[0xF0 / 4] = n; }
void Setup() {
    // Two native header shapes: flat unit sequence and army -> unit sequence.
    group[0x20 / 4] = 1; group[0x24 / 4] = Addr(armies); armies[0] = Addr(army);
    army[0xF4 / 4] = group[0x48 / 4] = Addr(source);
    actor[0x1EC / 4] = Addr(route); route[0xD8 / 4] = Addr(group);
    context[2] = Addr(model); model[0xB0 / 4] = Addr(world); model[0x54 / 4] = 1;
    actor[0x14 / 4] = Addr(context); actor[0x2C / 4] = Addr(model); actor[0xADC / 4] = Addr(actorGeo);
    actor[0xD98 / 4] = 1u << 16; // 553880: eligible byte +D9A
    actor[0xDC0 / 4] = 14; actor[0xDC4 / 4] = Addr(rangeInfo);
    rangeInfo[0x24 / 4] = Addr(model); model[0x10 / 4] = 19; rangeInfo[0x60 / 4] = 8;
    extent[0x108 / 4] = extent[0x110 / 4] = F(-4); extent[0x114 / 4] = extent[0x11C / 4] = F(4);
    unitVtable[0] = Addr(&Identity); actor[0x10 / 4] = Addr(unitVtable);
    for (U i = 0; i <= cap; ++i) {
        units[i][0x10 / 4] = Addr(unitVtable); units[i][0xADC / 4] = Addr(geo);
        source[i] = Addr(units[i]);
    }
    std::swap(source[1], source[5]); source[7] = source[2];
    std::memcpy(geo + 0x644 / 4, rectangle, 9 * sizeof(float));
    std::memcpy(nearGeo, geo, sizeof geo); std::memcpy(actorGeo, geo, sizeof geo);
    std::memcpy(farGeo, geo, sizeof geo);
    geo[0x6DC / 4] = F(3); nearGeo[0x6DC / 4] = F(1); actorGeo[0x650 / 4] = F(8);
    farGeo[0x644 / 4] = farGeo[0x648 / 4] = farGeo[0x6DC / 4] = F(-100);
    winner[0xADC / 4] = Addr(nearGeo); winner[0xAA0 / 4] = winner[0x2CC / 4] = 1;
    winner[0xC00 / 4] = Addr(context);
    // Forward and quarter-turn directions normally initialized at startup.
    At(0x176CFF8)[1] = F(1); At(0x176CFF8)[2 * 0x4000] = F(1);
    *At(0x1508564) = 0x4000;
}

struct Output {
    U before = poison, list[cap + 1], after = poison;
    void Check(U limit, U n) const {
        Require(before == poison && after == poison && (limit == cap || list[101] == poison), "adjacent storage modified");
        Require(list[limit] == n, "candidate count");
        Require(!std::memcmp(list, source, n * sizeof(U)), "candidate order, duplicates or identity");
    }
};
Output original, expanded;
void StockOverflow(bool red) {
    site = 0x7011B0; SetCount(101);
    original.list[101] = poison;
    Call(Addr(At(site)), 0, {Addr(original.list), Addr(group), Addr(rectangle)});
    // Exactly 101 accepted entries: no subsequent append can index by the corrupted count.
    Require(original.list[100] == source[100] && original.list[101] == poison &&
            !std::memcmp(original.list, source, 100 * sizeof(U)), "expected stock count overwrite at candidate 101");
    std::printf("stock 7011B0: L[100]=%08X candidate[100]=%08X expected count=101; L[101] intact\n",
                original.list[100], source[100]);
    if (red) Require(original.list[100] == 101, "stock append replaced count with unit pointer");
}
struct Collector { U va, id; };
#define COLLECTOR(va) {0x##va, KNTWR_CLONE_NEIGHBOR_##va}
constexpr Collector collectors[] = {
    COLLECTOR(7011B0), COLLECTOR(7011E0), COLLECTOR(701140), COLLECTOR(701260), COLLECTOR(701310),
    COLLECTOR(701430), COLLECTOR(7015C0), COLLECTOR(6C9C60), COLLECTOR(6C9D50), COLLECTOR(6C9E40)
};
#undef COLLECTOR
void Collect(Collector c, bool emitted, bool trap = false) {
    const U entry = emitted ? clones.entries[c.id] : Addr(At(c.va));
    U* out = emitted ? expanded.list : original.list;
    const U result = Addr(out);
    auto run = [&](std::initializer_list<U> args) {
        if (trap) ExpectTrap(overflow, entry, 0, args);
        else {
            const U returned = Call(entry, 0, args);
            Require(c.va == 0x7011E0 || returned == result, "collector returned wrong output address");
        }
    };
    switch (c.va) {
    case 0x7011E0:
        out[emitted ? cap : 100] = 0;
        run({Addr(group), Addr(rectangle), result, 0}); break;
    case 0x7011B0: case 0x701140: run({result, Addr(group), Addr(rectangle)}); break;
    case 0x701260: case 0x6C9D50: run({result, Addr(group), Addr(point), F(8)}); break;
    case 0x701310: case 0x6C9E40: run({result, Addr(actor), F(8)}); break;
    case 0x701430: run({result, Addr(actor), Addr(extent), F(8)}); break;
    case 0x7015C0: run({result, Addr(group), Addr(cone)}); break;
    case 0x6C9C60: run({result, Addr(actor), Addr(rectangle)}); break;
    default: Fail("unknown collector");
    }
}
void Collectors() {
    for (Collector c : collectors) {
        site = c.va;
        for (U n : {0u, 1u, 99u, 100u, 101u, 115u, 200u, cap, 0u, 8u, cap + 1}) {
            SetCount(n);
            if (n <= 100) { Collect(c, false); original.Check(100, n); }
            const U stockFp = fpStatus;
            Collect(c, true, n > cap);
            expanded.Check(cap, std::min(n, cap));
            if (n <= 100) Require(fpStatus == stockFp, "different FP status from native collector");
        }
        // A filtered unit in the middle, rather than just a shorter input.
        SetCount(20); units[3][0xADC / 4] = Addr(farGeo);
        Collect(c, false); Collect(c, true);
        Require(original.list[100] == 19 && expanded.list[cap] == 19 &&
                !std::memcmp(original.list, expanded.list, 19 * sizeof(U)), "geometry rejection differential");
        units[3][0xADC / 4] = Addr(geo);
    }
    site = 0x7011E0; SetCount(200); expanded.list[cap] = 0;
    const U append = clones.entries[KNTWR_CLONE_NEIGHBOR_7011E0];
    for (int pass = 0; pass < 2; ++pass) {
        Call(append, 0, {Addr(group), Addr(rectangle), Addr(expanded.list), 1});
        Require(expanded.list[cap] == 199 && !std::memcmp(expanded.list, source, 7 * sizeof(U)) &&
                !std::memcmp(expanded.list + 7, source + 8, 192 * sizeof(U)), "append uniqueness across repeated walks");
    }
    // A full append must reject the next accepted entry without even changing the count.
    SetCount(1);
    std::memcpy(expanded.list, source, cap * sizeof(U));
    expanded.list[cap] = cap;
    ExpectTrap(overflow, append, 0, {Addr(group), Addr(rectangle), Addr(expanded.list), 0});
    expanded.Check(cap, cap);
    site = 0x6C9E40; growSource = true;
    Call(clones.entries[KNTWR_CLONE_NEIGHBOR_6C9E40], 0, {Addr(expanded.list), Addr(actor), F(8)});
    Require(!growSource, "native identity callback did not execute");
    expanded.Check(cap, 115);
}

// The dump's two-list root -> 7011B0 -> 7011E0 -> 552620. Make only the
// last candidate eligible, so a stale count or a truncated walk cannot win.
DWORD WINAPI CrashRoot(void*) {
    U self[8]{}, output[4] = {poison, poison, poison, poison};
    self[3] = Addr(context); self[4] = Addr(actor);
    auto* tib = reinterpret_cast<volatile NT_TIB*>(NtCurrentTeb());
    const U limit = Addr(tib->StackLimit);
    U stackPointer;
    __asm mov stackPointer, esp
    if (stackPointer - limit > 4096)
        *static_cast<volatile B*>(_alloca(stackPointer - limit - 4096)) = 0;
    const U result = Call(clones.entries[KNTWR_CLONE_NEIGHBOR_54C2B0], Addr(self), {Addr(output + 1)});
    Require(result == Addr(output + 1) && output[0] == poison && output[1] == Addr(winner) &&
            output[2] == 0 && output[3] == poison, "actual crash root failed to select last candidate");
    Require(Addr(tib->StackLimit) < limit, "expanded owner frame did not cross fresh stack guard");
    return 0;
}
void Roots() {
    site = 0x54C2B0; SetCount(115); source[count - 1] = Addr(winner);
    HANDLE thread = CreateThread(nullptr, 4096, CrashRoot, nullptr, 0, nullptr);
    Require(thread && WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "join fresh-stack owner");
    DWORD status;
    Require(GetExitCodeThread(thread, &status) && status == 0, "owner thread status");
    CloseHandle(thread);
    // 643270 must consume its local result and never use the 100-slot global.
    site = 0x643270;
    U self[7]{}, state[0x514 / 4]{}, first[0x1EC / 4]{}, angle[0x64 / 4]{}, head = Addr(first);
    self[1] = Addr(state); self[5] = Addr(context); self[6] = Addr(units[cap]);
    units[cap][0xADC / 4] = Addr(farGeo);
    state[0x18 / 4] = 1; state[0x1C / 4] = Addr(&head); state[0x510 / 4] = Addr(actor);
    first[0x1E8 / 4] = Addr(angle); first[0x64 / 4] = 0x2000; angle[0x60 / 4] = F(1.57079632679f);
    U* scratch = At(0x14D0880);
    std::fill_n(scratch, 100, poison); scratch[100] = 0;
    Require(Call(clones.entries[KNTWR_CLONE_NEIGHBOR_643270], Addr(self), {}) == Addr(winner), "local nearest candidate");
    Require(scratch[100] == 0 && std::all_of(scratch, scratch + 100, [](U v) { return v == poison; }),
            "643270 mutated native global result storage");
    units[cap][0xADC / 4] = Addr(geo); source[count - 1] = Addr(units[count - 1]);
}

U visits, direction[0x48 / 4], listener[0x24 / 4], listenerVtable[4];
U __fastcall Position(void* self, void*) {
    Require(depth == 1 && self == listener, "reader callback outside owner lease");
    if (++visits == 1) {
        // An outer reader already holds the list and must see the updated count.
        SetCount(200);
        Call(clones.entries[KNTWR_CLONE_NEIGHBOR_585EC0], Addr(owner), {});
    }
    return Addr(listener + 4);
}
kntwr_capacity::Probe probe{};
void NoRetainedUse() {
    kntwr_capacity::active = &probe;
    const auto& row = probe.data[kntwr_capacity::Neighbors];
    Require(retained::Start() && !retained::Start() && retained::StorageBytes() == retained::ReservationBytes() &&
            row.samples && row.base && row.bytes == retained::StorageBytes() && row.last[1] == cap &&
            row.last[2] == (cap + 1) * sizeof(U) && !row.last[3], "startup reserves the empty arena");
    Collectors(); Roots();
    owner[0x248 / 4] = poison;
    Require(retained::Retain(Addr(owner), nullptr, 2) && owner[0x248 / 4] == poison &&
            !retained::HasOwners() && retained::Stop() && !retained::Retain(Addr(owner), nullptr, 2) &&
            !row.bytes && row.peakBytes == retained::ReservationBytes(), "unused arena released at stop");
}
void Owners() {
    site = 0x585EC0;
    Require(retained::Start() && !retained::HasOwners(), "restart retained storage");
    const auto& row = probe.data[kntwr_capacity::Neighbors];
    const U base = row.base;
    owner[1] = Addr(context); owner[2] = Addr(actor); owner[0x58 / 4] = Addr(extent);
    owner[0x44 / 4] = owner[0x48 / 4] = Addr(owner + 0x4C / 4);
    const U key = Addr(owner);
    U& inlineCount = owner[0x248 / 4];
    inlineCount = 101;
    Require(!retained::Retain(key, nullptr, 0) && !retained::HasOwners() && inlineCount == 101,
            "refuse corrupt inline state before adoption");
    inlineCount = 100;
    std::memcpy(owner + 0xB8 / 4, source, 100 * sizeof(U));
    expanded.list[cap] = cap + 1;
    Require(!retained::Retain(key, expanded.list, 1) && !retained::HasOwners() && inlineCount == 100 &&
            !std::memcmp(owner + 0xB8 / 4, source, 100 * sizeof(U)), "invalid list changed native ownership");
    std::barrier start(2);
    U* other = nullptr;
    std::thread peer([&] { start.arrive_and_wait(); other = retained::Retain(key, nullptr, 0); });
    start.arrive_and_wait();
    U* first = retained::Retain(key, nullptr, 0);
    peer.join();
    Require(first && first == other && first[cap] == 100 &&
            !std::memcmp(first, source, 100 * sizeof(U)) && !inlineCount &&
            retained::StorageBytes() == retained::ReservationBytes() && base && row.base == base &&
            row.bytes == retained::StorageBytes() && row.last[3] == 1 && row.last[4] == 1 && row.last[5] == 100,
            "concurrent adoption must publish one stable list and one reservation");
    Require(!retained::Stop(), "must not discard a live owner on stop");
    for (U n : {cap, 0u, 115u}) {
        SetCount(n);
        Call(clones.entries[KNTWR_CLONE_NEIGHBOR_585EC0], key, {});
        Require(first == retained::Retain(key, nullptr, 0) && first[cap] == n && !inlineCount &&
                !std::memcmp(first, source, n * sizeof(U)), "writer preserves stable backing and order");
    }
    SetCount(cap + 1);
    ExpectTrap(overflow, clones.entries[KNTWR_CLONE_NEIGHBOR_585EC0], key, {});
    Require(first[cap] == 115 && !inlineCount && !std::memcmp(first, source, 115 * sizeof(U)),
            "failed production collection changed retained state");
    expanded.list[cap] = cap + 1; expanded.list[0] = poison;
    Require(!retained::Retain(key, expanded.list, 1) && first[cap] == 115 &&
            !std::memcmp(first, source, 115 * sizeof(U)), "invalid replacement mutated retained list");
    direction[0x28 / 4] = direction[0x2C / 4] = F(1); direction[0x30 / 4] = 2;
    listenerVtable[3] = Addr(&Position); listener[0] = Addr(listenerVtable); listener[3] = Addr(direction);
    site = 0x563AB0;
    Require((Call(clones.entries[KNTWR_CLONE_NEIGHBOR_563AB0], key, {Addr(direction)}) & 255) == 1,
            "retained eligibility reader ignored nonempty list");
    site = 0x5428A0; source[199] = Addr(winner);
    Require(Call(clones.entries[KNTWR_CLONE_NEIGHBOR_5428A0], key, {Addr(listener)}) == Addr(winner) &&
            visits == 200 && first[cap] == 200 && operations[0] >= 2 && operations[1] == 4,
            "nested publish did not reach live reader");
    site = 0x51FC30;
    Call(clones.entries[KNTWR_CLONE_NEIGHBOR_51FC30], key, {});
    Require(operations[2] == 1 && !retained::HasOwners(), "actual destructor must release owner");
    site = 0x513760;
    U* reused = retained::Retain(key, nullptr, 0);
    Require(reused && !reused[cap] && retained::HasOwners(), "released address inherited stale candidates");
    constructing = true;
    ExpectTrap(constructorReset, clones.entries[KNTWR_CLONE_NEIGHBOR_513760], key, {Addr(extent), Addr(actor), 1, 1});
    constructing = false;
    Require(operations[2] == 2 && !retained::HasOwners(), "constructor did not invalidate reused address");
    // Exhaust the owner table separately from each owner's candidate capacity.
    for (U i = 0; i < cap; ++i) {
        U* list = retained::Retain(Addr(units[i]), nullptr, 0);
        Require(list && list[cap] == 0, "new or recycled owner must start empty");
    }
    Require(!retained::Retain(Addr(units[cap]), nullptr, 0), "refuse owner table overflow");
    for (U i = 0; i < cap; ++i) Require(retained::Retain(Addr(units[i]), nullptr, 2) != nullptr, "release owner");
    Require(!retained::HasOwners() && retained::Stop() && !retained::StorageBytes() &&
            !row.base && !row.bytes && !row.last[3] && row.peak[3] == cap &&
            row.peakBytes == retained::ReservationBytes(), "drained stop preserves peaks but releases storage");
    Require(retained::Start() && retained::StorageBytes() == retained::ReservationBytes() &&
            row.base && !row.last[3], "restart after release");
    expanded.list[0] = source[0]; expanded.list[cap] = 1;
    U* fresh = retained::Retain(key, expanded.list, 1);
    Require(fresh && fresh[cap] == 1 && fresh[0] == source[0] &&
            retained::Retain(key, nullptr, 0) == fresh && retained::Retain(key, nullptr, 2) && retained::Stop(),
            "first replacement after restart must publish a fresh row");
}
} // namespace

int main(int argc, char** argv) {
    const bool red = argc == 3 && !std::strcmp(argv[1], "--stock-overflow-probe");
    Require(argc == 2 || red, "usage: native_neighbor_capacity_oracle [--stock-overflow-probe] <approved-patched.exe>");
    Map(argv[argc - 1], red); Setup(); StockOverflow(red);
    Emit(); NoRetainedUse(); Owners();
    VirtualFree(clones.allocation, 0, MEM_RELEASE); VirtualFree(image, 0, MEM_RELEASE);
    std::puts("PASS native_neighbor_capacity_oracle: 10 emitted collectors, stock 101 overwrite, 115/200/2048 ordered, "
              "2049 refused before mutation, stack-probed crash root, local and retained owners");
    return 0;
}
