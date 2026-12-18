// Private-image differential oracle for the collision contact-response port
// (src/collision/native_contact.cpp): the untouched type-8 callback 0x64CC70 -> 0x64CAD0 and its
// decision callees versus the port helpers, and full contact sequences run three ways from
// identical state: original callbacks, Plan+Replay (ModeWorkers), Plan+Shadow (ModeShadow).
//
// Private boundaries only (no game file is modified):
//  * allocator jumps 0xFF7F20/0xFF7EF0 -> CRT heap (tracker u16/pair vectors, avoidance pool);
//  * the two owner-original different-team predicates 0x664100 (combat witness walk) and
//    0x62F750 jump to deterministic fixture predicates, so different-team contacts are
//    reproducible; everything downstream of them (0x629240 on the combat manager, the
//    vt+0xE8/+0xEC stubs, the same-team arm) still executes as the original image code.
//  * fixture-owned recording stand-ins: a copied LAND table whose +0x40 is a foreign callback,
//    a copied LAND table whose +0xF0 is an unknown stub, and node tables (+0x22C) whose +0x20 is
//    one of the three proven stubs or an unknown stub.
// The avoidance manager uses the real vtable 0x1334234, so vt+0x14 is the original 0x629140 ->
// 0x629240 queue append in all three runs.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <array>
#include <thread>
#include <atomic>
#include <cstdarg>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <limits>
#include "native_image_relocation.h"
#include "native_contact.h"
#include "native_query_identity.h"
#include "../src/battle/native_battle_schedule.h"
#include "../src/battle/native_battle_shape.h"
#pragma fenv_access(on)
using U = uint32_t;
using B = unsigned char;
namespace C = kntwr_contact;
static C::U g_replayNativeCallbacks = 0;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static_assert(C::WordCount == 48 && C::OwnerKindCallbacks == 47 && C::IdentityRefusals == 42 &&
    C::AvoidVtable == 34 && C::CombatVtable == 36, "status words follow KNTWR_COLLIDE_CONTACT_WORD_LABELS");

static B* image;
static U delta, checks;
static const char* currentCase = "mapping";
[[noreturn]] static void Fail(const char* fmt, ...) {
    std::fprintf(stderr, "FAIL [%s]: ", currentCase);
    va_list ap; va_start(ap, fmt); std::vfprintf(stderr, fmt, ap); va_end(ap);
    std::fputc('\n', stderr); std::exit(1);
}
static void Require(bool ok, const char* what) { ++checks; if (!ok) Fail("%s", what); }
template<class T> static T Get(const void* p, size_t off) {
    T v; std::memcpy(&v, static_cast<const B*>(p) + off, sizeof(v)); return v;
}
template<class T> static void Put(void* p, size_t off, T v) { std::memcpy(static_cast<B*>(p) + off, &v, sizeof(v)); }
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> static U Fn(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* P(U address) { return reinterpret_cast<B*>(static_cast<uintptr_t>(address)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
static U Va(U va) { return va + delta; }
static bool SameBits(float a, float b) { return std::memcmp(&a, &b, sizeof(a)) == 0; }

struct FpEnv { unsigned short cw; U mxcsr; };
static FpEnv fp = { 0x27f, 0x1f80 };
static void InstallFp() {
    unsigned short cw = fp.cw;
    __asm { fninit }
    __asm { fldcw cw }
    _mm_setcsr(fp.mxcsr);
}
struct MappedHeapCost { U allocations, releases, bytes; };
static MappedHeapCost mappedHeap;
static void* __cdecl Allocate(size_t n, void*) {
    ++mappedHeap.allocations; mappedHeap.bytes += static_cast<U>(n);
    void* p = std::malloc(n ? n : 1); Require(p != nullptr, "private native heap allocation"); return p;
}
static void __cdecl Release(void* p) { ++mappedHeap.releases; std::free(p); }
static void Jump(U va, U target) { B* p = At(va); p[0] = 0xb8; Put(p, 1, target); p[5] = 0xff; p[6] = 0xe0; }

// Deterministic stand-ins for the owner-original different-team predicates (see header).
static U combatDecisions, engageDecisions, foreignCalls, oddCalls;
static bool __fastcall CombatDecide(void*, void*, void* r, void* s) {
    ++combatDecisions;
    return (Get<U>(r, 0x2c) * 31u + Get<U>(s, 0x2c)) % 5u == 0;
}
static bool __fastcall Engage(void* self, void*, void* other) {
    ++engageDecisions;
    return (Get<U>(self, 0x2c) + 3u * Get<U>(other, 0x2c)) % 7u == 0;
}
static void __fastcall ForeignContact(void* r, void*, void* s) {
    ++foreignCalls; Put<B>(r, 0x13c, 2); Put<B>(s, 0x5ec, 3);
}
static bool __fastcall OddStub(void*, void*) { ++oddCalls; return false; }

static U imageSize;
static B nativeCombatBytes[7], nativeRelationshipBytes[7];
static std::vector<U> landTables;
static void Map(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open supported image read-only");
    Require(!std::fseek(f, 0, SEEK_END), "seek image"); long n = std::ftell(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size"); std::rewind(f);
    std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0, "SHA image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4"), "supported image identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
    imageSize = nt->OptionalHeader.SizeOfImage;
    image = static_cast<B*>(VirtualAlloc(nullptr, imageSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private image mapping"); delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
            std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, imageSize, reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta),
        "image relocation");
    // Every LAND table: +0x40 = 0x64CAD0 and +0x44 = 0x64CC70 (analysis/native-contact-response.md).
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sections[i].Name, ".rdata", 7)) continue;
        for (U off = 0; off + 0x100 <= sections[i].Misc.VirtualSize; off += 4) {
            B* t = image + sections[i].VirtualAddress + off;
            if (Get<U>(t, 0x40) == Va(0x64cad0) && Get<U>(t, 0x44) == Va(0x64cc70)) landTables.push_back(A(t));
        }
    }
    // The 23 registry tables of analysis/native-agent-loop-structure.md all resolve both slots.
    if (landTables.size() != 23) Fail("expected 23 tables with +0x40=0x64CAD0/+0x44=0x64CC70, found %u", static_cast<U>(landTables.size()));
    for (U t : landTables)
        for (U slot : {0xe8u, 0xecu, 0xf0u}) {
            U target = Get<U>(P(t), slot);
            Require(target == Va(0x462cb0) || target == Va(0x447880) || target == Va(0x5db820),
                "LAND vt+0xE8/+0xEC/+0xF0 resolve to the three proven stubs");
        }
    Require(Get<U>(At(0x1334234), 0x14) == Va(0x629140) && At(0x629140)[0] == 0xe9, "avoidance vt+0x14 = 0x629140 jmp 0x629240");
    Jump(0xff7f20, Fn(&Allocate)); Jump(0xff7ef0, Fn(&Release));
    std::memcpy(nativeCombatBytes, At(0x664100), sizeof(nativeCombatBytes));
    std::memcpy(nativeRelationshipBytes, At(0x62f750), sizeof(nativeRelationshipBytes));
    Jump(0x664100, Fn(&CombatDecide)); Jump(0x62f750, Fn(&Engage));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "flush private seams");
}

// The mapper's supported-image SHA pins the entire unchanged builder. Also pin
// its relocated bytes locally, before installing tripwires outside that body.
static void PinShapeBuilder() {
    B normalized[0x149], digest[32];
    std::memcpy(normalized, At(0x10ddd40), sizeof(normalized));
    Put<U>(normalized, 0x1e, Get<U>(normalized, 0x1e) - delta);
    BCRYPT_ALG_HANDLE alg = nullptr;
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "shape SHA provider");
    Require(BCryptHash(alg, nullptr, 0, normalized, sizeof(normalized), digest, sizeof(digest)) == 0,
        "shape builder SHA");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, "eafdcb127b327a753437101e764585fc58add4f02762a6038300b345b4aac9f0"),
        "unchanged native 10DDD40 builder bytes");
    Require(Get<U>(At(0x1402f4c), 0) == 0x3cc90fdb, "native shape angle step");
}

struct ShapeGuarded {
    B* base = nullptr;
    B* page = nullptr;
    B* payload = nullptr;
    U pageSize = 0, size = 0;
    explicit ShapeGuarded(U n) : size(n) {
        SYSTEM_INFO si; GetSystemInfo(&si); pageSize = si.dwPageSize;
        Require(n + 128 < pageSize, "shape guarded payload fits");
        base = static_cast<B*>(VirtualAlloc(nullptr, pageSize * 3, MEM_RESERVE, PAGE_NOACCESS));
        Require(base != nullptr, "reserve shape guard pages");
        page = static_cast<B*>(VirtualAlloc(base + pageSize, pageSize, MEM_COMMIT, PAGE_READWRITE));
        Require(page != nullptr, "commit shape fixture page");
        payload = page + pageSize - n - 64;
    }
    void Reset() { std::memset(page, 0xcd, pageSize); }
    bool Canaries() const {
        for (U i = 0; i < pageSize; ++i)
            if ((page + i < payload || page + i >= payload + size) && page[i] != 0xcd) return false;
        return true;
    }
    ~ShapeGuarded() { if (base) VirtualFree(base, 0, MEM_RELEASE); }
};

static U shapeAllocationCalls, shapeReleaseCalls;
static void* __cdecl ShapeAllocationTrap(size_t, void*) {
    ++shapeAllocationCalls; Fail("pre-sized native shape attempted allocation"); return nullptr;
}
static void __cdecl ShapeReleaseTrap(void*) {
    ++shapeReleaseCalls; Fail("pre-sized native shape attempted release");
}

static void CanonicalShapeKernel() {
    currentCase = "canonical shape kernel vs unchanged mapped builder";
    PinShapeBuilder();
    B allocationBytes[7], releaseBytes[7];
    std::memcpy(allocationBytes, At(0x444b40), sizeof(allocationBytes));
    std::memcpy(releaseBytes, At(0xff7ef0), sizeof(releaseBytes));
    Jump(0x444b40, Fn(&ShapeAllocationTrap)); Jump(0xff7ef0, Fn(&ShapeReleaseTrap));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "flush shape tripwires");
    const FpEnv previous = fp;
    fp = {0x027f, 0x1f80};
    ShapeGuarded shape(0x1c), table(256 * 4);
    // Same raw-bit Cartesian corpus as the independent native capture. No
    // invented signalling NaN or negative-infinity coverage.
    static constexpr U params[] = {
        0x3f800000,0x3e800000,0x3ecccccd,0x40000000,
        0x00000000,0x80000000,0xbf800000,0xbe800000,0xbecccccd,0xc0000000,
        0x00000001,0x80000001,0x007fffff,0x00800000,0x7f7fffff,
        0x7fc00000,0xffc12345,0x7f800000
    };
    shapeAllocationCalls = shapeReleaseCalls = 0;
    U pairs = 0;
    for (U p1 : params) for (U p2 : params) {
        shape.Reset(); table.Reset();
        Put<U>(shape.payload, 0, 0);
        Put<U>(shape.payload, 4, p1); Put<U>(shape.payload, 8, p2);
        Put<U>(shape.payload, 0x10, 256); Put<U>(shape.payload, 0x14, 0);
        Put<U>(shape.payload, 0x18, A(table.payload));
        InstallFp();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x10ddd40))(shape.payload);
        Require(Get<U>(shape.payload, 0x10) == 256 && Get<U>(shape.payload, 0x14) == 256 &&
            Get<U>(shape.payload, 0x18) == A(table.payload), "native shape completes in provided cap256/count0 table");
        Require(Get<U>(shape.payload, 0) == 0 && Get<U>(shape.payload, 4) == p1 &&
            Get<U>(shape.payload, 8) == p2 && Get<U>(shape.payload, 0xc) == 0xcdcdcdcd,
            "native builder preserves shape inputs and unrelated field");
        Require(shape.Canaries() && table.Canaries(), "native shape/table guard canaries intact");
        kntwr_battle::BattleShapeParameters parameters;
        Put<U>(&parameters, 0, p1); Put<U>(&parameters, 4, p2);
        InstallFp();
        for (U i = 0; i < 256; ++i) {
            const float radius = kntwr_battle::BattleShapeRadius(parameters, static_cast<uint8_t>(i));
            if (Get<U>(&radius, 0) != Get<U>(table.payload, i * 4))
                Fail("shape p1=%08x p2=%08x index=%u: owned=%08x native=%08x "
                    "(fixed captured basis is not an all-CPU FSIN certificate)",
                    p1, p2, i, Get<U>(&radius, 0), Get<U>(table.payload, i * 4));
            ++checks; ++pairs;
        }
    }
    Require(!shapeAllocationCalls && !shapeReleaseCalls, "native shape executes without allocator calls");
    std::memcpy(At(0x444b40), allocationBytes, sizeof(allocationBytes));
    std::memcpy(At(0xff7ef0), releaseBytes, sizeof(releaseBytes));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "restore private allocator seams");
    fp = previous; InstallFp();
    std::printf("canonical shape: 324 cases, %u exact table entries, no allocator calls\n", pairs);
}

// ---------------------------------------------------------------------------------------------
// Fixture world: one arena restored byte-for-byte before every run; heap-backed vectors are
// re-created (fresh CRT blocks with identical contents) because the original may free them.
struct Rng {
    U s;
    U Next() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; }
    U Below(U n) { return Next() % n; }
    bool Chance(U percent) { return Below(100) < percent; }
    float Uniform(float lo, float hi) { return lo + (hi - lo) * float(Next() >> 8) / float(1u << 24); }
};
constexpr U kOwners = 12, kAgentBytes = 0x1000, kOwnerBytes = 0x2800, kArena = 4u << 20;
constexpr U kTracker = 0x74c, kBitsBytes = 0x2000;
struct HeapSeed { U field; std::vector<B> bytes; };
struct World {
    B* base = nullptr; U used = 0;
    std::vector<B*> agents;
    std::array<B*, kOwners> owners{};
    B *env = nullptr, *env2 = nullptr, *model = nullptr, *model2 = nullptr;
    B *avoid = nullptr, *avoid2 = nullptr, *combat = nullptr, *combat2 = nullptr;
    B *avoidBits = nullptr, *avoidBits2 = nullptr, *combatBits = nullptr, *spareBits = nullptr;
    std::array<B*, 2> shapes{};
    std::array<B*, 4> matrices{};
    std::array<B*, 4> nodeTables{};
    B *foreignTable = nullptr, *oddTable = nullptr;
    std::vector<HeapSeed> heaps;
    std::vector<B> snapshot;
    std::vector<std::array<B*, 2>> contacts; // {R (query record), S (neighbour)}
    B* Take(U bytes) {
        U at = (used + 15) & ~15u; Require(at + bytes <= kArena, "fixture arena capacity"); used = at + bytes; return base + at;
    }
};
static void SeedHeap(World& w, B* object, U field, const std::vector<B>& bytes) { w.heaps.push_back({ A(object) + field, bytes }); }
static void Reset(World& w) {
    std::memcpy(w.base, w.snapshot.data(), w.snapshot.size());
    for (const HeapSeed& h : w.heaps) {
        void* p = std::malloc(h.bytes.size()); Require(p != nullptr, "seed heap block");
        std::memcpy(p, h.bytes.data(), h.bytes.size());
        Put<U>(P(h.field), 0, A(p));
    }
}
static B* Manager(World& w, U vtable, B* bits) {
    B* m = w.Take(0x200); Put<U>(m, 0, vtable); Put<U>(m, 0x90, A(bits)); return m;
}
static void Build(World& w, U seed, U agentCount = 48) {
    if (!w.base) {
        w.base = static_cast<B*>(VirtualAlloc(nullptr, kArena, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        Require(w.base != nullptr, "fixture arena");
    }
    std::memset(w.base, 0, kArena); w.used = 0; w.heaps.clear(); w.contacts.clear();
    Rng rng{ seed * 2654435761u + 0x9e3779b9u };
    w.agents.resize(agentCount);
    for (B*& a : w.agents) a = w.Take(kAgentBytes);
    for (B*& o : w.owners) o = w.Take(kOwnerBytes);
    w.avoidBits = w.Take(kBitsBytes); w.avoidBits2 = w.Take(kBitsBytes);
    w.combatBits = w.Take(kBitsBytes); w.spareBits = w.Take(kBitsBytes);
    w.avoid = Manager(w, Va(0x1334234), w.avoidBits); w.avoid2 = Manager(w, Va(0x1334234), w.avoidBits2);
    w.combat = Manager(w, 0, w.combatBits); w.combat2 = Manager(w, 0, w.combatBits);
    w.model = w.Take(0x100); w.model2 = w.Take(0x100);
    Put<U>(w.model, 0xc8, A(w.combat)); Put<U>(w.model, 0xcc, A(w.avoid));
    Put<U>(w.model2, 0xc8, A(w.combat2)); Put<U>(w.model2, 0xcc, A(w.avoid2));
    w.env = w.Take(0x20); w.env2 = w.Take(0x20);
    Put<U>(w.env, 8, A(w.model)); Put<U>(w.env2, 8, A(w.model2));
    for (U k = 0; k < 2; ++k) {
        B* scales = w.Take(256 * 4);
        for (U i = 0; i < 256; ++i)
            Put<float>(scales, i * 4, k ? 0.25f + float((255 - i) % 13) / 16.0f : 0.125f + float(i % 17) / 16.0f);
        w.shapes[k] = w.Take(0x1c); Put<U>(w.shapes[k], 0x18, A(scales));
    }
    for (B*& m : w.matrices) {
        m = w.Take(0xc0);
        float angle = rng.Uniform(-3.1f, 3.1f), c = std::cos(angle), s = std::sin(angle);
        float rows[9] = { c, rng.Uniform(-0.1f, 0.1f), s, rng.Uniform(-0.1f, 0.1f), 1.0f, rng.Uniform(-0.1f, 0.1f), -s, rng.Uniform(-0.1f, 0.1f), c };
        for (U i = 0; i < 9; ++i) Put<float>(m, 0x9c + i * 4, rows[i]);
        Put<float>(m, 0x80, rng.Uniform(-1.0f, 1.0f)); Put<float>(m, 0x84, rng.Uniform(-0.2f, 0.2f)); Put<float>(m, 0x88, rng.Uniform(-1.0f, 1.0f));
    }
    const U nodeSlots[4] = { Va(0x462cb0), Va(0x447880), Va(0x5db820), Fn(&OddStub) };
    for (U k = 0; k < 4; ++k) { w.nodeTables[k] = w.Take(0x40); Put<U>(w.nodeTables[k], 0x20, nodeSlots[k]); }
    w.foreignTable = w.Take(0x204); w.oddTable = w.Take(0x204);
    std::memcpy(w.foreignTable, P(landTables[0]) - 4, 0x204); std::memcpy(w.oddTable, P(landTables[1]) - 4, 0x204);
    Put<U>(w.foreignTable + 4, 0x40, Fn(&ForeignContact)); Put<U>(w.oddTable + 4, 0xf0, Fn(&OddStub));
    // Agents: dense cluster so blocking/overlap/facing branches are all reached.
    for (U i = 0; i < agentCount; ++i) {
        B* a = w.agents[i];
        U table = landTables[rng.Below(static_cast<U>(landTables.size()))];
        U roll = rng.Below(100);
        if (roll < 3) table = A(w.foreignTable + 4); else if (roll < 6) table = A(w.oddTable + 4);
        Put<U>(a, 0, table);
        Put<U>(a, 0x18, rng.Chance(4) ? 1u : 0u);
        Put<U>(a, 0x28, A(rng.Chance(5) ? w.env2 : w.env));
        U serial = (i * 1361u + 7u + (rng.Chance(30) ? 32768u : 0u)) & 0xffffu;
        Put<U>(a, 0x2c, serial);
        Put<U>(a, 0x44, rng.Chance(78) ? 1u : 2u);
        float x = rng.Uniform(0.0f, 6.0f), z = rng.Uniform(0.0f, 6.0f);
        Put<float>(a, 0x48, x); Put<float>(a, 0x4c, rng.Uniform(0.0f, 0.6f)); Put<float>(a, 0x50, z);
        Put<float>(a, 0x54, rng.Uniform(0.3f, 2.0f)); Put<float>(a, 0x58, rng.Uniform(0.4f, 1.5f));
        Put<U>(a, 0x60, rng.Chance(25) ? A(w.shapes[rng.Below(2)]) : 0u);
        Put<uint16_t>(a, 0x64, static_cast<uint16_t>(rng.Next()));
        Put<B>(a, 0xb4, rng.Chance(4) ? 1 : 0);
        Put<B>(a, 0xec, rng.Chance(90) ? 1 : 0); Put<B>(a, 0xee, rng.Chance(30) ? 1 : 0); Put<B>(a, 0xef, rng.Chance(30) ? 1 : 0);
        Put<float>(a, 0x10c, rng.Uniform(0.0f, 3.0f)); Put<float>(a, 0x144, rng.Uniform(0.0f, 3.0f));
        U flags = rng.Next() & 0xfffff7feu;
        if (rng.Chance(20)) flags |= 1; if (rng.Chance(40)) flags |= 0x800;
        Put<U>(a, 0x110, flags);
        U r117 = rng.Below(100); Put<B>(a, 0x117, r117 < 70 ? 0 : r117 < 95 ? 1 : 2);
        U r118 = rng.Below(100); Put<B>(a, 0x118, r118 < 78 ? 1 : r118 < 96 ? 0 : 2);
        Put<B>(a, 0x13c, rng.Chance(15) ? 1 : 0);
        Put<float>(a, 0x160, x + rng.Uniform(-2.0f, 2.0f)); Put<float>(a, 0x164, rng.Uniform(-0.5f, 0.5f));
        Put<float>(a, 0x168, z + rng.Uniform(-2.0f, 2.0f));
        Put<U>(a, 0x170, rng.Chance(20) ? A(w.matrices[rng.Below(4)]) : 0u);
        Put<U>(a, 0x178, rng.Chance(40) ? 1 + rng.Below(4) : 0u);
        Put<U>(a, 0x1b8, rng.Chance(5) ? 0xdu : rng.Below(4));
        Put<U>(a, 0x1f0, rng.Chance(15) ? 0u : 0x1000u + 0x40u * rng.Below(6));
        static const U states[] = { 0, 1, 2, 3, 6, 7, 8, 0, 1, 2, 5, 5, 4, 0xe, 0xf, 0x10, 0x11, 0x12, 0x13, 0x14 };
        Put<U>(a, 0x224, states[rng.Below(20)]);
        U node = rng.Below(100);
        Put<U>(a, 0x22c, A(w.nodeTables[node < 70 ? 0 : node < 80 ? 1 : node < 95 ? 2 : 3]));
        Put<U>(a, 0x388, rng.Chance(85) ? A(w.owners[rng.Below(kOwners)]) : 0u);
        Put<U>(a, 0x444, rng.Below(2));
        Put<B>(a, 0x458, rng.Chance(20) ? 1 : 0);
        static const U owners67c[] = { 0, 1, 0x100, 0x10000 };
        Put<U>(a, 0x67c, owners67c[rng.Below(4)]); Put<U>(a, 0x22c + 0x67c, owners67c[rng.Below(4)]);
    }
    for (U i = 0; i < agentCount; ++i) {
        B* a = w.agents[i];
        Put<U>(a, 0x3c, rng.Chance(8) ? Get<U>(w.agents[rng.Below(agentCount)], 0x2c) : 0xffffffffu);
        Put<U>(a, 0x1ec, rng.Chance(6) ? A(w.agents[rng.Below(agentCount)]) : 0u);
        Put<U>(a, 0x5b8, rng.Chance(4) ? A(w.agents[rng.Below(agentCount)]) : 0u);
        if (rng.Chance(10)) Put<U>(w.avoidBits, (Get<U>(a, 0x2c) >> 5) * 4,
            Get<U>(w.avoidBits, (Get<U>(a, 0x2c) >> 5) * 4) | 1u << (Get<U>(a, 0x2c) & 31));
        if (rng.Chance(10)) Put<U>(w.combatBits, (Get<U>(a, 0x2c) >> 5) * 4,
            Get<U>(w.combatBits, (Get<U>(a, 0x2c) >> 5) * 4) | 1u << (Get<U>(a, 0x2c) & 31));
    }
    // Trackers: some keys already present; vectors empty (first append allocates) or seeded.
    for (U k = 0; k < kOwners; ++k) {
        B* t = w.owners[k] + kTracker;
        std::vector<uint16_t> keys;
        for (U n = rng.Below(4); n; --n) {
            uint16_t key = static_cast<uint16_t>(Get<U>(w.agents[rng.Below(agentCount)], 0x2c));
            U word = 0x20 + (key >> 5) * 4;
            if (Get<U>(t, word) & 1u << (key & 31)) continue;
            Put<U>(t, word, Get<U>(t, word) | 1u << (key & 31)); keys.push_back(key);
        }
        if (!keys.empty() || rng.Chance(30)) {
            U cap = static_cast<U>(keys.size()) + rng.Below(3) + (keys.empty() ? 1 : 0);
            std::vector<B> bytes(cap * 2, 0xcd);
            std::memcpy(bytes.data(), keys.data(), keys.size() * 2);
            Put<U>(t, 0x2024 + 4, cap); Put<U>(t, 0x2024 + 8, static_cast<U>(keys.size()));
            SeedHeap(w, t, 0x2024 + 0xc, bytes);
        }
        if (rng.Chance(40)) {
            U count = 1 + rng.Below(2), cap = count + rng.Below(2);
            std::vector<B> bytes(cap * 12, 0xcd);
            for (U n = 0; n < count; ++n) {
                Put<U>(bytes.data(), n * 12, 0x1000u + 0x40u * (n * 2 + rng.Below(2)));
                Put<U>(bytes.data(), n * 12 + 4, 1 + rng.Below(5)); Put<U>(bytes.data(), n * 12 + 8, 0);
            }
            Put<U>(t, 4, cap); Put<U>(t, 8, count);
            SeedHeap(w, t, 0xc, bytes);
        }
    }
    for (U n = 0; n < 2500; ++n) {
        U r = rng.Below(agentCount), s = rng.Below(agentCount - 1);
        if (s >= r) ++s;
        w.contacts.push_back({ w.agents[r], w.agents[s] });
    }
    w.snapshot.assign(w.base, w.base + w.used);
}

// Canonical post-run state: arena bytes with heap pointers replaced by their contents.
static void Append(std::vector<B>& out, const void* p, U bytes) {
    const B* b = static_cast<const B*>(p); out.insert(out.end(), b, b + bytes);
}
static void AppendQueue(std::vector<B>& out, B* manager) {
    U cap = Get<U>(manager, 0x10), count = Get<U>(manager, 0x14);
    Append(out, &cap, 4); Append(out, &count, 4);
    for (U n = 0; n < count; ++n) Append(out, P(Get<U>(P(Get<U>(manager, 0x18)), n * 4)), 12);
}
static std::vector<B> State(World& w) {
    std::vector<B> out;
    out.reserve(w.used);
    for (B* a : w.agents) Append(out, a, kAgentBytes);
    for (B* o : w.owners) {
        B* t = o + kTracker;
        std::vector<B> copy(o, o + kTracker + 0x2034);
        Put<U>(copy.data(), kTracker + 0xc, 0); Put<U>(copy.data(), kTracker + 0x2024 + 0xc, 0);
        out.insert(out.end(), copy.begin(), copy.end());
        if (Get<U>(t, 8)) Append(out, P(Get<U>(t, 0xc)), Get<U>(t, 8) * 12);
        if (Get<U>(t, 0x2024 + 8)) Append(out, P(Get<U>(t, 0x2024 + 0xc)), Get<U>(t, 0x2024 + 8) * 2);
    }
    for (B* m : { w.avoid, w.avoid2, w.combat, w.combat2 }) AppendQueue(out, m);
    for (B* bits : { w.avoidBits, w.avoidBits2, w.combatBits }) Append(out, bits, kBitsBytes);
    return out;
}

// ---------------------------------------------------------------------------------------------
using Callback = void (__thiscall*)(void*, void*);
static bool OriginalCallback(void*, void* s, void* r) {
    __try { reinterpret_cast<Callback>(Get<U>(P(Get<U>(s, 0)), 0x44))(s, r); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
static void SetGlobals(uint16_t bias, uint16_t gate) { Put<uint16_t>(At(0x150fbc4), 0, bias); Put<uint16_t>(At(0x14d0844), 0, gate); }

// Mapped originals of the decision helpers.
static bool OGate(B* a) { return reinterpret_cast<bool (__thiscall*)(void*)>(At(0x64caa0))(a); }
static bool OBlocks(B* x, B* y) { return reinterpret_cast<bool (__thiscall*)(void*, void*)>(At(0x817160))(x, y); }
static bool OLinked(B* x, B* y) { return reinterpret_cast<bool (__thiscall*)(void*, void*)>(At(0x667260))(x, y); }
static void OSlot(B* p, float out[3]) { reinterpret_cast<void* (__thiscall*)(void*, float*)>(At(0x80e9d0))(p, out); }
static uint16_t OHeading(B* a) { uint16_t h = 0x5a5a; reinterpret_cast<void* (__thiscall*)(void*, uint16_t*)>(At(0x80b5b0))(a, &h); return h; }
static bool OFar(B* a, float x, float z) { float p[2] = { x, z }; return reinterpret_cast<bool (__thiscall*)(void*, float*)>(At(0x81bd10))(a, p); }
static float OFacing(U a, U b) { return reinterpret_cast<float (__stdcall*)(U, U)>(At(0x7fa690))(a, b); }
static void OFacings(B* r, B* s, float out[4]) { reinterpret_cast<void* (__thiscall*)(float*, void*, void*)>(At(0x7e4bb0))(out, r, s); }
static U OClassify(B* r, B* s) { return reinterpret_cast<U (__cdecl*)(void*, void*, U)>(At(0x62f1a0))(r, s, 0); }
static bool OAvailable(B* m, B* a) { return reinterpret_cast<bool (__thiscall*)(void*, void*)>(At(0x6795d0))(m, a); }
static bool OOverlap(B* r, B* s) { return reinterpret_cast<bool (__thiscall*)(void*, void*)>(At(0x7fa590))(r, s); }
static bool OAvoid(B* m, B* r, B* s) { return reinterpret_cast<bool (__thiscall*)(void*, void*, void*)>(At(0x664010))(m, r, s); }

static U classified[5], avoidTrue, overlapTrue, blocksTrue;
static void CompareHelpers(World& w, const C::Stage& st) {
    currentCase = "helpers vs mapped originals";
    for (B* a : w.agents) {
        Require(C::port::Gate(A(a)) == OGate(a), "0x64CAA0 gate");
        float o[3]; OSlot(a + 0x160, o); C::port::XZ q = C::port::SlotPosition(A(a) + 0x160);
        Require(SameBits(q.x, o[0]) && SameBits(q.z, o[2]), "0x80E9D0 slot position");
        Require(C::port::Heading(st, A(a)) == OHeading(a), "0x80B5B0 heading");
        for (B* m : { w.avoid, w.combat }) Require(C::port::Available(A(m), A(a)) == OAvailable(m, a), "0x6795D0 availability");
    }
    U n = 0;
    for (const auto& c : w.contacts) {
        if (++n > 900) break;
        B *r = c[0], *s = c[1];
        for (int k = 0; k < 2; ++k) {
            B *x = k ? s : r, *y = k ? r : s;
            bool b = OBlocks(x, y); blocksTrue += b;
            Require(C::port::Blocks(st, A(x), A(y)) == b, "0x817160 blocking");
            Require(C::port::BlocksUnlessLinked(st, A(x), A(y)) == OLinked(x, y), "0x667260 linked blocking");
            Require(C::port::Far(A(x), Get<float>(y, 0x48), Get<float>(y, 0x50)) == OFar(x, Get<float>(y, 0x48), Get<float>(y, 0x50)), "0x81BD10 far");
        }
        float po[4], oo[4]; C::port::Facings(st, A(r), A(s), po); OFacings(r, s, oo);
        for (U i = 0; i < 4; ++i) Require(SameBits(po[i], oo[i]), "0x7E4BB0 facings");
        bool overlap = OOverlap(r, s); overlapTrue += overlap;
        Require(C::port::Overlap(st, A(r), A(s)) == overlap, "0x7FA590 overlap");
        bool supported = true;
        U kind = C::port::Classify(st, A(r), A(s), supported);
        U original = OClassify(r, s);
        auto folded=st;
        folded.fold=true;
        bool admitted=true;
        U fast=C::port::Classify(folded,A(r),A(s),admitted);
        Require(admitted==supported && (!admitted || fast==original),
                "gate-first classification preserves native heading, dominance and fallback");
        if (supported) {
            Require(kind == original, "0x62F1A0 classification");
            if (original < 5) ++classified[original];
        }
        for (B* m : { w.avoid, w.combat }) {
            supported = true;
            bool port = C::port::Avoid(st, A(m), A(r), A(s), supported);
            bool avoid = OAvoid(m, r, s);
            if (supported) { Require(port == avoid, "0x664010 avoidance predicate"); avoidTrue += avoid; }
        }
    }
}
static void CompareFacing(const C::Stage& st) {
    currentCase = "0x7FA690 exhaustive";
    for (U d = 0; d < 0x10000; ++d) {
        U high = (d * 2654435761u) & 0xffff0000u;
        Require(SameBits(C::port::Facing(st, d | high), OFacing(d | high, 0)), "facing over every low-16 difference");
        Require(SameBits(C::port::Facing(st, d - 0x1234u), OFacing(d, 0x1234u)), "facing of a wrapped difference");
    }
}

// ---------------------------------------------------------------------------------------------
struct RunResult { std::vector<B> state; U words[C::WordCount]; };
struct HighRun {
    B* bits;
    ULONGLONG plan, replay, whole;
    U callbacks, x87, mxcsr;
};
static U X87State();
static void BindCapacityBits(World& w, void* bits) {
    Put<U>(w.model, 0xc4, A(bits)); Put<U>(w.avoid, 0x90, A(bits)); Put<U>(w.combat, 0x90, A(bits));
}
// Fixture cost census (informational; not asserted): QPC ticks and contacts per run kind.
static ULONGLONG originalTicks, planTicks, replayTicks, timedContacts;
static ULONGLONG Ticks() { LARGE_INTEGER v; QueryPerformanceCounter(&v); return static_cast<ULONGLONG>(v.QuadPart); }
static void RunOriginal(World& w, RunResult& out) {
    Reset(w); InstallFp();
    ULONGLONG start = Ticks();
    for (const auto& c : w.contacts) Require(OriginalCallback(nullptr, c[1], c[0]), "original callback");
    originalTicks += Ticks() - start; timedContacts += w.contacts.size();
    out.state = State(w); std::memset(out.words, 0, sizeof(out.words));
}
static void Plan(const C::Stage& st, World& w, std::vector<C::Plan>& plans) {
    plans.assign(w.contacts.size(), C::Plan{});
    for (U i = 0; i < w.contacts.size(); ++i) C::Predict(st, plans[i], w.contacts[i][0], w.contacts[i][1]);
}
// mutate: optional change applied after planning and before replay (stale-plan tests).
static void RunPlanned(World& w, U mode, RunResult& out, std::vector<C::Plan>* keep = nullptr,
    void (*mutate)(World&) = nullptr, HighRun* high = nullptr) {
    Reset(w); InstallFp();
    if (high) {
        BindCapacityBits(w, high->bits);
        high->callbacks = 0;
        mappedHeap = {};
    }
    C::Start(delta, mode);
    const ULONGLONG stageStart = high ? Ticks() : 0;
    C::Stage st; Require(C::BeginStage(st, w.model), "stage admitted");
    ULONGLONG start = Ticks();
    std::vector<C::Plan> plans; Plan(st, w, plans);
    if (mode == C::ModeWorkers && !mutate) planTicks += Ticks() - start;
    if (mutate) mutate(w);
    start = Ticks();
    for (U i = 0; i < plans.size(); ++i) {
        B *r = w.contacts[i][0], *s = w.contacts[i][1];
        C::CountPlan(plans[i]);
        bool ok = mode == C::ModeShadow ? C::Shadow(st, plans[i], i, r, s, &OriginalCallback, nullptr)
                                        : C::Replay(st, plans[i], r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks);
        Require(ok, "planned contact completes");
        if (high) high->callbacks += g_replayNativeCallbacks;
    }
    if (mode == C::ModeWorkers && !mutate) replayTicks += Ticks() - start;
    C::EndStage(st, static_cast<U>(plans.size()));
    if (high) {
        high->whole += Ticks() - stageStart;
        high->plan += planTicks; high->replay += replayTicks;
        high->x87 = X87State(); high->mxcsr = _mm_getcsr();
    }
    out.state = State(w); C::Sample(out.words);
    if (keep) *keep = plans;
}
static void Census(const std::vector<C::Plan>& plans, U counts[16]) {
    for (const C::Plan& p : plans) {
        ++counts[p.kind];
        if (p.kind == C::KindPort) {
            if (p.flags & C::FlagWriteR) ++counts[8];
            if (p.flags & C::FlagWriteS) ++counts[9];
            if (p.flags & C::FlagAvoid) ++counts[10];
            if (p.flags & C::FlagUsedAvail) ++counts[11];
        }
        if (p.kind == C::KindDiffTeam && (p.flags & (C::FlagDistR | C::FlagDistS))) ++counts[12];
    }
}

static void BuildReplayWorld(World& w, bool high) {
    SetGlobals(0x4000, 0x1555); InstallFp();
    // Spread contacts over enough distinct tracker keys to exercise real appends, not just visited bits.
    Build(w, 7919u + 0x4000 + fp.cw, 432);
    for (U i = 0; i < w.agents.size(); ++i) {
        B* a = w.agents[i];
        Put<U>(a, 0, landTables[i % landTables.size()]);
        Put<U>(a, 0x28, A(w.env)); Put<U>(a, 0x44, 1);
        // Distinct low keys let the unchanged 52EDB0 serve as a differential reference.
        Put<U>(a, 0x2c, high ? C::kStockAvoidSerialCap + i * 123u : i);
        Put<U>(a, 0x1f0, 0x1000u + 0x40u * (i % 6));
        Put<U>(a, 0x22c, A(w.nodeTables[i % 3])); Put<U>(a, 0x388, A(w.owners[i % kOwners]));
    }
    // Reset must not reinstall Build's tiny heap blocks under the new vector capacities.
    w.heaps.clear();
    const U keys = static_cast<U>(w.agents.size());
    for (B* owner : w.owners) {
        std::memset(owner, 0, kOwnerBytes);
        if (high) continue; // Exercise native initial allocation and doubling on every batch.
        // One entry per distinct serial, so native append never grows or frees arena storage.
        B* list = owner + kTracker + 0x2024;
        Put<U>(list, 4, keys); Put<U>(list, 0xc, A(w.Take(keys * sizeof(uint16_t))));
    }
    std::memset(w.avoidBits, 0, kBitsBytes); std::memset(w.combatBits, 0, kBitsBytes);
    const U contacts = static_cast<U>(w.contacts.size());
    Put<U>(w.avoid, 0x10, contacts); Put<U>(w.avoid, 0x18, A(w.Take(contacts * sizeof(U))));
}
static void SplitEffects(World& w) {
    currentCase = "split tracker and sparse owner replay";
    BuildReplayWorld(w, false);
    w.snapshot.assign(w.base, w.base + w.used);
    RunResult serial;
    std::vector<C::Plan> plans;
    RunPlanned(w, C::ModeWorkers, serial, &plans);
    Require(serial.words[C::PredictedAvoid] && serial.words[C::TrackerReplays], "queue and tracker coverage");
    Reset(w); InstallFp();
    C::Start(delta, C::ModeWorkers);
    C::Stage st;
    Require(C::BeginStage(st, w.model) && C::CanValidateOnWorkers(st), "stock bitmap needs only read-only worker validation");
    U appended=0;
    for (U i=0;i<plans.size();++i) {
        const auto& p=plans[i];
        Require(C::CanBatch(st,p,w.contacts[i][0],w.contacts[i][1]), "port row admits split replay");
        C::Tracker a{},b{};
        Require(C::BindTracker(a,p.trackerR,false) && C::BindTracker(b,p.trackerS,false) &&
            C::TrackKey(a,p.keyS,appended) && C::TrackKey(b,p.keyR,appended),"both tracker sides complete");
    }
    for (U i=0;i<plans.size();++i)
        if (plans[i].flags & (C::FlagWriteR|C::FlagWriteS|C::FlagAvoid))
            Require(C::ReplayRemainder(st,plans[i],w.contacts[i][0],w.contacts[i][1]),"owner remainder completes");
    C::EndStage(st,static_cast<U>(plans.size()));
    Require(appended==serial.words[C::TrackerReplays] && State(w)==serial.state,
        "separated tracker writes preserve all ordered avoidance records and agent bytes");
    // Split the contact stream, not the soldiers. All chunks borrow the same
    // stage and shared trackers; no tracker or queue is writable before join.
    std::vector<C::EffectRow> rows(plans.size());
    std::vector<C::EffectRun> runs(plans.size());
    for (U i=0;i<plans.size();++i) rows[i]={&plans[i],w.contacts[i][0],w.contacts[i][1]};
    for (U workers:{1u,3u}) {
        Reset(w); InstallFp(); C::Start(delta,C::ModeWorkers);
        Require(C::BeginStage(st,w.model),"effect stage admits");
        st.fold=true;
        Plan(st,w,plans);
        for (U n=0;n<rows.size();++n) rows[n].plan=&plans[n];
        const auto before=State(w);
        std::array<C::EffectLog,3> logs{};
        std::vector<std::thread> threads;
        const U count=static_cast<U>(rows.size());
        for (U k=0;k<workers;++k) threads.emplace_back([&,k] {
            InstallFp();
            const U first=k*count/workers,end=(k+1)*count/workers;
            logs[k]=C::LogEffects(st,rows.data()+first,end-first,runs.data()+first);
        });
        for (auto& t:threads) t.join();
        Require(State(w)==before,"workers leave every shared effect untouched until the barrier");
        U ops=0,tails=0;
        for (U k=0;k<workers;++k) {
            const U first=k*count/workers;
            Require(logs[k].runs && C::ApplyEffects(st,rows.data()+first,runs.data()+first,logs[k],false,ops,tails),
                "owner drains worker log without a replay fault");
        }
        C::EndStage(st,count);
        U counters[C::WordCount]; C::Sample(counters);
        Require(ops==2*count && tails && counters[C::TrackerReplays]==appended &&
            counters[C::Replays]==count && counters[C::Contacts]==count &&
            counters[C::PredictedWriteR]==serial.words[C::PredictedWriteR] &&
            counters[C::PredictedWriteS]==serial.words[C::PredictedWriteS] &&
            counters[C::PredictedAvoid]==serial.words[C::PredictedAvoid] && State(w)==serial.state,
            "ordered logs preserve all soldier bytes, touched vectors and every queue entry");
    }
}
static void ReplayBenchmark(World& w) {
    currentCase = "batched same-team plan and owner replay";
    BuildReplayWorld(w, false);
    const U contacts = static_cast<U>(w.contacts.size());
    w.snapshot.assign(w.base, w.base + w.used);
    auto trackerSize = [&] {
        U count = 0;
        for (B* owner : w.owners) count += Get<U>(owner + kTracker, 0x202c);
        return count;
    };
    RunResult original, replay;
    RunOriginal(w, original);
    const U appends = trackerSize(), avoids = Get<U>(w.avoid, 0x14);
    std::vector<C::Plan> plans;
    RunPlanned(w, C::ModeWorkers, replay, &plans);
    U counts[16] = {}; Census(plans, counts);
    Require(counts[C::KindPort] == contacts && appends && counts[8] && counts[9] && avoids && counts[10] == avoids,
        "all contacts publish port plans with native tracker, byte and queue effects");
    U expected[C::WordCount] = {};
    expected[C::Version] = C::kVersion; expected[C::ModeWord] = C::ModeWorkers; expected[C::Stages] = 1;
    expected[C::Contacts] = expected[C::MaxContacts] = expected[C::PortContacts] = expected[C::Replays] = contacts;
    expected[C::PredictedWriteR] = counts[8]; expected[C::PredictedWriteS] = counts[9];
    expected[C::PredictedAvoid] = avoids; expected[C::TrackerReplays] = appends;
    expected[C::AvoidVtable] = 0x1334234; expected[C::AvoidSlot14] = 0x629140;
    expected[C::CombatVtable] = Get<U>(w.combat, 0) - delta;
    constexpr U batches = 27 * 16;
    planTicks = replayTicks = 0;
    for (U batch = 0; batch < batches; ++batch) {
        RunPlanned(w, C::ModeWorkers, replay);
        Require(replay.state == original.state, "batched replay matches original state and ordered queues");
        for (U i = 0; i < C::WordCount; ++i)
            if (replay.words[i] != expected[i]) Fail("batch %u word %u: %u != %u", batch, i, replay.words[i], expected[i]);
    }
    LARGE_INTEGER frequency; QueryPerformanceFrequency(&frequency);
    const double ns = 1e9 / double(frequency.QuadPart) / double(batches * contacts);
    std::printf("contact-replay batches=%u contacts=%u replays=%u tracker_replays=%u write_r=%u write_s=%u avoid=%u "
        "plan_ns_per_contact=%.2f count_replay_ns_per_contact=%.2f combined_ns_per_contact=%.2f\n",
        batches, batches * contacts, batches * expected[C::Replays], batches * appends, batches * counts[8],
        batches * counts[9], batches * avoids, double(planTicks) * ns, double(replayTicks) * ns, double(planTicks + replayTicks) * ns);
}

struct SampleJob {
    const U* bounds;
    HANDLE firstContact;
    std::atomic<bool> done{false};
};
static DWORD WINAPI SampleThread(void* context) {
    auto& job = *static_cast<SampleJob*>(context);
    U previous[C::WordCount] = {}, sample[C::WordCount];
    while (!job.done.load(std::memory_order_relaxed)) {
        C::Sample(sample);
        // No resets or wraps in this stage. Only compare each word with its own bounds.
        for (U i = 0; i < C::WordCount; ++i)
            if (sample[i] < previous[i] || sample[i] > job.bounds[i])
                Fail("sample word %u: %u outside [%u,%u]", i, sample[i], previous[i], job.bounds[i]);
        if (!previous[C::Contacts] && sample[C::Contacts]) SetEvent(job.firstContact);
        std::memcpy(previous, sample, sizeof(previous));
    }
    return 0;
}
static void ConcurrentSample(World& w, const std::vector<C::Plan>& plans, const RunResult& reference) {
    currentCase = "sample during serial contact replay";
    Reset(w); InstallFp();
    C::Start(delta, C::ModeWorkers);
    C::Stage st; Require(C::BeginStage(st, w.model), "sampled stage admitted");
    SampleJob job{reference.words, CreateEvent(nullptr, FALSE, FALSE, nullptr)};
    Require(job.firstContact != nullptr, "sample event");
    HANDLE thread = CreateThread(nullptr, 0, &SampleThread, &job, 0, nullptr);
    Require(thread != nullptr, "sample thread");
    for (U i = 0; i < plans.size(); ++i) {
        C::CountPlan(plans[i]);
        Require(C::Replay(st, plans[i], w.contacts[i][0], w.contacts[i][1], &OriginalCallback, nullptr,
            g_replayNativeCallbacks), "sampled replay completes");
        if (!i) Require(WaitForSingleObject(job.firstContact, 10000) == WAIT_OBJECT_0, "sample observes live stage");
    }
    C::EndStage(st, static_cast<U>(plans.size()));
    job.done.store(true, std::memory_order_relaxed);
    Require(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0, "sample thread joins");
    CloseHandle(thread); CloseHandle(job.firstContact);
    U words[C::WordCount]; C::Sample(words);
    Require(!std::memcmp(words, reference.words, sizeof(words)), "sampled and serial counter totals agree");
    Require(State(w) == reference.state, "sampled replay preserves native effects and queue order");
    C::AddPlanTime(UINT32_MAX, UINT32_MAX - 1);
    C::AddPlanTime(2, 5);
    C::Sample(words);
    Require(words[C::PlanUs] == 1 && words[C::PlanThreadUs] == 3, "time counters wrap modulo 2^32");
}

static U totals[16], wordTotals[C::WordCount];
static void Sequences(World& w) {
    currentCase = "original vs plan+replay vs shadow";
    RunResult original, replay, shadow;
    RunOriginal(w, original);
    std::vector<C::Plan> plans;
    RunPlanned(w, C::ModeWorkers, replay, &plans);
    Require(replay.state == original.state, "plan+replay final state equals original callbacks");
    RunPlanned(w, C::ModeShadow, shadow);
    Require(shadow.state == original.state, "shadow final state equals original callbacks");
    const U* sw = shadow.words; const U* rw = replay.words;
    if (sw[C::Mismatches])
        Fail("shadow mismatches=%u first kind=%u contact=%u", sw[C::Mismatches], sw[C::FirstMismatchKind], sw[C::FirstMismatchContact]);
    U contacts = static_cast<U>(w.contacts.size());
    Require(sw[C::Version] == C::kVersion && sw[C::ModeWord] == C::ModeShadow && sw[C::Stages] == 1, "shadow header words");
    Require(sw[C::Contacts] == contacts && rw[C::Contacts] == contacts, "every contact counted once");
    Require(sw[C::Compared] == contacts - sw[C::OwnerForeignClass] - sw[C::OwnerFaults], "every LAND contact compared");
    Require(sw[C::PortCallbacks] == sw[C::PortContacts] && sw[C::PortCallbacks] + sw[C::OwnerKindCallbacks] == contacts, "shadow runs every original");
    Require(rw[C::Replays] == rw[C::PortContacts] - rw[C::ReplayRevalidated] &&
        rw[C::Replays] + rw[C::OwnerCallbacks] == contacts, "replay partitions contacts");
    Require(rw[C::ReplayRevalidated] == 0 && rw[C::ReplayFaults] == 0 && sw[C::CallbackFaults] == 0, "unmutated stage needs no revalidation");
    Require(sw[C::AvoidVtable] == 0x1334234 && sw[C::AvoidSlot14] == 0x629140 && sw[C::IdentityRefusals] == 0, "manager identity words");
    Require(sw[C::PredictedAvoid] <= sw[C::AvoidCalls], "port avoidance calls observed in the queue");
    U counts[16] = {}; Census(plans, counts);
    for (U i = 0; i < 16; ++i) totals[i] += counts[i];
    for (U i = 0; i < C::WordCount; ++i) wordTotals[i] += sw[i];
    ConcurrentSample(w, plans, replay);
}

// Stale plans: the avoidance predicate's manager bitset changes after planning.
static B* staleAgent;
static void FlipBit(World& w) {
    U serial = Get<U>(staleAgent, 0x2c), at = (serial >> 5) * 4;
    Put<U>(w.avoidBits, at, Get<U>(w.avoidBits, at) ^ (1u << (serial & 31)));
}
static void MoveBits(World& w) {
    std::memcpy(w.spareBits, w.avoidBits, kBitsBytes); Put<U>(w.avoid, 0x90, A(w.spareBits));
}
static void StalePlans(World& w) {
    currentCase = "stale plan detection";
    RunResult replay, reference; std::vector<C::Plan> plans;
    RunPlanned(w, C::ModeWorkers, replay, &plans);
    // Choose an agent whose availability decided some planned avoidance.
    staleAgent = nullptr;
    for (U i = 0; i < plans.size() && !staleAgent; ++i)
        if (plans[i].kind == C::KindPort && (plans[i].flags & C::FlagAvoid)) staleAgent = w.contacts[i][0];
    Require(staleAgent != nullptr, "fixture plans an avoidance call");
    // Reference: the original callbacks with the bit already flipped at stage entry.
    Reset(w); FlipBit(w); InstallFp();
    for (const auto& c : w.contacts) Require(OriginalCallback(nullptr, c[1], c[0]), "original callback");
    reference.state = State(w);
    RunResult stale;
    RunPlanned(w, C::ModeWorkers, stale, nullptr, &FlipBit);
    Require(stale.words[C::ReplayRevalidated] > 0, "changed availability bit revalidates its plans");
    Require(stale.state == reference.state, "revalidated replay equals the original with the changed bit");
    // The stale plan really was wrong: replanning after the flip changes a decision.
    Reset(w); FlipBit(w); InstallFp();
    C::Start(delta, C::ModeWorkers); C::Stage st; Require(C::BeginStage(st, w.model), "stage admitted");
    std::vector<C::Plan> fresh; Plan(st, w, fresh); C::EndStage(st, 0);
    U changed = 0;
    for (U i = 0; i < plans.size(); ++i) changed += std::memcmp(&plans[i], &fresh[i], sizeof(C::Plan)) != 0;
    Require(changed > 0, "flipped bit changes at least one plan");
    // A moved bitset (same bits) revalidates every availability-dependent plan; state is unchanged.
    RunResult moved, original;
    RunOriginal(w, original);
    RunPlanned(w, C::ModeWorkers, moved, nullptr, &MoveBits);
    U used = 0; for (const C::Plan& p : plans) used += p.kind == C::KindPort && (p.flags & C::FlagUsedAvail);
    Require(moved.words[C::ReplayRevalidated] == used, "moved bitset revalidates every availability plan");
    // Only the manager's bitset pointer differs (outside the canonical state): equal final state.
    Require(moved.state == original.state, "moved bitset replay equals original");
}

struct ThreadJob { const C::Stage* st; World* w; C::Plan* plans; U first, stride; bool reverse; FpEnv env; };
static DWORD WINAPI PlanThread(void* context) {
    ThreadJob& j = *static_cast<ThreadJob*>(context);
    unsigned short cw = j.env.cw;
    __asm { fninit }
    __asm { fldcw cw }
    _mm_setcsr(j.env.mxcsr);
    U count = static_cast<U>(j.w->contacts.size());
    std::vector<U> mine;
    for (U i = j.first; i < count; i += j.stride) mine.push_back(i);
    if (j.reverse) std::reverse(mine.begin(), mine.end());
    for (U i : mine) C::Predict(*j.st, j.plans[i], j.w->contacts[i][0], j.w->contacts[i][1]);
    return 0;
}
static void ThreadDeterminism(World& w) {
    currentCase = "multithread plan determinism";
    Reset(w); InstallFp();
    C::Start(delta, C::ModeWorkers); C::Stage st; Require(C::BeginStage(st, w.model), "stage admitted");
    std::vector<C::Plan> reference; Plan(st, w, reference);
    for (U threads : { 2u, 3u, 5u, 8u }) for (U round = 0; round < 3; ++round) {
        std::vector<C::Plan> plans(w.contacts.size());
        std::memset(plans.data(), 0xcc, plans.size() * sizeof(C::Plan));
        std::vector<ThreadJob> jobs(threads); std::vector<HANDLE> handles(threads);
        for (U t = 0; t < threads; ++t) {
            jobs[t] = { &st, &w, plans.data(), t, threads, ((t + round) & 1) != 0, fp };
            handles[t] = CreateThread(nullptr, 0, &PlanThread, &jobs[t], 0, nullptr);
            Require(handles[t] != nullptr, "planner thread");
        }
        Require(WaitForMultipleObjects(threads, handles.data(), TRUE, 60000) == WAIT_OBJECT_0, "planner threads finish");
        for (HANDLE h : handles) CloseHandle(h);
        Require(std::memcmp(plans.data(), reference.data(), plans.size() * sizeof(C::Plan)) == 0, "worker plans equal owner plans");
    }
    C::EndStage(st, 0);
}

// 0x52EDB0 different-team distance gate: COMISS radius2,d2 / JB keeps equality and rejects NaN.
static void DistanceEdge(World& w) {
    currentCase = "0x52EDB0 distance gate edges";
    const float xs[3] = { 3.0f, 3.0000002f, std::numeric_limits<float>::quiet_NaN() };
    for (U k = 0; k < 3; ++k) for (U swap = 0; swap < 2; ++swap) {
        Reset(w); InstallFp();
        B *a = w.agents[2], *b = w.agents[3];
        Put<U>(a, 0, landTables[0]); Put<U>(b, 0, landTables[0]);
        Put<U>(a, 0x44, 1); Put<U>(b, 0x44, 2);
        Put<float>(a, 0x48, 0.0f); Put<float>(a, 0x50, 0.0f); Put<float>(b, 0x48, xs[k]); Put<float>(b, 0x50, 0.0f);
        Put<float>(a, 0x58, 0.5f); Put<float>(b, 0x58, 0.5f);
        Put<U>(a, 0x1f0, 0x1000); Put<U>(b, 0x1f0, 0x1040);
        Put<U>(a, 0x388, A(w.owners[0])); Put<U>(b, 0x388, A(w.owners[1]));
        for (B* x : { a, b }) for (B* o : { w.owners[0], w.owners[1] }) {
            U key = Get<U>(x, 0x2c) & 0xffff, at = kTracker + 0x20 + (key >> 5) * 4;
            Put<U>(o, at, Get<U>(o, at) & ~(1u << (key & 31)));
        }
        B *r = swap ? b : a, *s = swap ? a : b;
        C::Start(delta, C::ModeShadow); C::Stage st; Require(C::BeginStage(st, w.model), "stage admitted");
        C::Plan p; C::Predict(st, p, r, s); C::CountPlan(p);
        Require(p.kind == C::KindDiffTeam, "different teams stay owner-original");
        bool expect = k == 0;
        Require(((p.flags & C::FlagDistR) != 0) == expect && ((p.flags & C::FlagDistS) != 0) == expect, "distance gate edge");
        Require(C::Shadow(st, p, 0, r, s, &OriginalCallback, nullptr), "original callback");
        C::EndStage(st, 1);
        U words[C::WordCount]; C::Sample(words);
        Require(words[C::Compared] == 1 && words[C::Mismatches] == 0, "pair events agree with the original");
        Require(Get<B>(r, 0x5ec) == (expect ? 1 : 0) && Get<B>(s, 0x5ec) == (expect ? 1 : 0), "pair event observed");
    }
}
static void Refusals(World& w) {
    currentCase = "stage refusals and runtime words";
    Reset(w); InstallFp();
    C::Start(delta, C::ModeOff); C::Stage st;
    Require(!C::BeginStage(st, w.model), "mode off never plans");
    C::Start(delta, C::ModeShadow);
    Require(!C::BeginStage(st, nullptr), "missing model refused");
    Put<U>(w.avoid, 0, Va(0x1334234) + 4);
    Require(!C::BeginStage(st, w.model), "foreign avoidance vtable refused");
    Put<U>(w.avoid, 0, Va(0x1334234));
    U words[C::WordCount]; C::Sample(words);
    Require(words[C::IdentityRefusals] == 1, "identity refusal counted");
    Require(C::BeginStage(st, w.model), "pinned manager admitted");
    uint16_t bias = Get<uint16_t>(At(0x150fbc4), 0);
    Put<uint16_t>(At(0x150fbc4), 0, static_cast<uint16_t>(bias + 1));
    C::EndStage(st, 5);
    Put<uint16_t>(At(0x150fbc4), 0, bias);
    C::Sample(words);
    Require(words[C::GlobalsChanged] == 1 && words[C::MaxContacts] == 5, "runtime word change and maximum published");
    // A faulting read in Predict is a planned owner-original contact, never an escaped exception.
    B *r = w.agents[0], *s = w.agents[1];
    std::vector<B> saveR(r, r + kAgentBytes), saveS(s, s + kAgentBytes);
    Put<U>(r, 0, landTables[0]); Put<U>(s, 0, landTables[0]); Put<U>(r, 0x28, A(w.env)); Put<U>(s, 0x28, A(w.env));
    Put<U>(r, 0x44, 1); Put<U>(s, 0x44, 1); Put<B>(r, 0x117, 0); Put<U>(r, 0x110, 0);
    Put<U>(r, 0x1ec, 0); Put<U>(r, 0x5b8, 0);
    C::Plan plan;
    for (U mask : {1u, 2u, 3u}) {
        Put<U>(r, 0x170, mask & 1 ? 0x10u : 0u); Put<U>(s, 0x170, mask & 2 ? 0x10u : 0u);
        C::Predict(st, plan, r, s, true);
        Require(plan.kind == C::KindDeferred, "neither frame may be followed during redistribution");
    }
    C::Predict(st, plan, r, s);
    Require(plan.kind == C::KindFault, "faulting prediction is classified, not raised");
    C::CountPlan(plan); C::Sample(words);
    Require(words[C::OwnerFaults] == 1, "fault census");
    std::memcpy(r, saveR.data(), kAgentBytes); std::memcpy(s, saveS.data(), kAgentBytes);
}

// Capacity fixtures exercise the production public hooks and pinned native bitmap instructions.
// Only unrelated group-list unlinking is replaced; original 629180/65FF20/6795D0 stay executable.
static U capacityAllocBytes, capacityFreeBytes, capacityAllocCalls, capacityFreeCalls, capacityOriginalCalls;
static void* capacityFreed;
static bool capacityFailAlloc;
static HANDLE capacityHeap;
static U capacityFailureDetail;
static HANDLE CapacityHeapOf(void* p) {
    U owner[2] = {};
    using ResolveOwner = void (__cdecl*)(U*, void*);
    reinterpret_cast<ResolveOwner>(Va(0xff8950))(owner, p);
    return reinterpret_cast<HANDLE>(Get<U>(P(owner[1]), 8));
}
static void* __cdecl CapacityAllocate(U bytes) {
    capacityAllocBytes = bytes; ++capacityAllocCalls;
    if (capacityFailAlloc) { capacityFailAlloc = false; return nullptr; }
    HANDLE heap = capacityHeap ? capacityHeap : GetProcessHeap();
    void* p = HeapAlloc(heap, 0, bytes);
    Require(p != nullptr, "capacity native-provider heap allocation");
    // Execute real FF8950 against a fixture owner record/page map, exactly as FF7D50 publishes.
    U id = capacityHeap ? 241u : 240u;
    Put<B>(At(0x165f508), A(p) >> 12, static_cast<B>(id));
    B* owner = At(0x17639f8) + id * 12;
    Put<U>(owner, 0, Va(0x13ede38)); Put<U>(owner, 4, id); Put<U>(owner, 8, A(heap));
    return p;
}
static void __cdecl CapacityRelease(void* p, U bytes) {
    capacityFreed = p; capacityFreeBytes = bytes; ++capacityFreeCalls;
    if (p) Require(HeapFree(CapacityHeapOf(p), 0, p) != 0, "capacity owning-heap free");
}
static void __cdecl CapacityNativeRelease(void* p) {
    if (p) Require(HeapFree(CapacityHeapOf(p), 0, p) != 0, "original unsized native owning-heap free");
}
static void __fastcall CapacityUnlink(void*, void*, void*) {}
static bool CapacityOriginal(void*, void*, void*) { ++capacityOriginalCalls; return true; }
static void __cdecl CapacityFailure(U detail) {
    capacityFailureDetail = detail;
    ULONG_PTR arg = detail;
    RaiseException(0xe0421200u, 0, 1, &arg);
}
static bool CapacityCreationFits(U contextRef) {
    __try { C::CheckCreationSerial(contextRef); return true; }
    __except (GetExceptionCode() == 0xe0421200u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}
static bool CapacityWriteFits(U group, U agent) {
    __try { C::CheckAvoidWrite(group, agent); return true; }
    __except (GetExceptionCode() == 0xe0421200u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}
static void CapacityRefusal(C::Stage& st, B* r, B* s, U serial) {
    Put<U>(r, 0x2c, serial);
    C::Plan plan; C::Predict(st, plan, r, s); C::CountPlan(plan);
    Require(plan.kind == C::KindSerialOutOfBounds, "full-serial capacity violation classified");
    U before = capacityOriginalCalls;
    Require(!C::Replay(st, plan, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks), "capacity violation refuses owner replay");
    Require(!C::Shadow(st, plan, 0, r, s, &CapacityOriginal, nullptr), "capacity violation refuses original shadow");
    Require(capacityOriginalCalls == before, "capacity violation never invokes unsafe native fallback");
}
static void AvoidBitsetCapacity(World& w) {
    currentCase = "avoidance capacity and lifecycle";
    Reset(w); InstallFp();
    B nativeFree[16]; std::memcpy(nativeFree, At(0x126e016), sizeof(nativeFree));
    Jump(0x10d3140, Fn(&CapacityAllocate)); Jump(0x126e016, Fn(&CapacityRelease));
    Jump(0x63ce20, Fn(&CapacityUnlink));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "flush capacity seams");
    C::ConfigureAvoidHooks(delta); C::ClearAvoidRegistry(); C::ResetAvoidCounters();
    C::SetAvoidCapacityFailure(&CapacityFailure);
    void* zeroed = C::AllocBitset(C::kStockAvoidBitsetBytes);
    Require(capacityAllocBytes == C::kAvoidAllocBytes && C::IsEnlargedBitset(A(zeroed)), "constructor hook allocates validated full extent");
    for (U i = 0; i < C::kAvoidBitsetBytes; ++i) Require(static_cast<B*>(zeroed)[i] == 0, "constructor zeroes every bitmap byte");
    C::FreeBitset(zeroed, C::kStockAvoidBitsetBytes);
    Require(capacityFreeBytes == C::kAvoidAllocBytes, "constructor allocation uses matched destructor size");
    std::array<B, 0x200> manager{}; Put<U>(manager.data(), 0x1f0, 120001);
    Put<U>(w.model, 0xb0, A(manager.data()));
    U contextRef = A(w.env);
    for (U next : {65567u, 65568u, 65569u, 119999u, 120000u, C::kAvoidSerialCap - 1}) {
        Put<U>(manager.data(), 0x1f0, next);
        Require(CapacityCreationFits(A(&contextRef)) && Get<U>(manager.data(), 0x1f0) == next,
            "creation guard preserves every supported native next-serial before original increment");
    }
    Put<U>(manager.data(), 0x1f0, C::kAvoidSerialCap);
    Require(!CapacityCreationFits(A(&contextRef)) && capacityFailureDetail == 0xca150002u &&
        Get<U>(manager.data(), 0x1f0) == C::kAvoidSerialCap, "creation guard fails before unsupported serial increment");
    Require(!CapacityCreationFits(0) && capacityFailureDetail == 0xca150001u, "invalid creation context fails explicitly");
    C::ResetAvoidCounters(); Put<U>(manager.data(), 0x1f0, 120001);
    B *r = w.agents[0], *s = w.agents[1];
    std::memset(r, 0, kAgentBytes); std::memset(s, 0, kAgentBytes);
    for (B* a : {r, s}) {
        Put<U>(a, 0, landTables[0]); Put<U>(a, 0x28, A(w.env));
        Put<U>(a, 0x44, 1); Put<B>(a, 0xec, 1);
    }
    Put<U>(s, 0x2c, 101);
    void* stock = CapacityAllocate(C::kStockAvoidBitsetBytes);
    std::memset(stock, 0, C::kStockAvoidBitsetBytes); Put<U>(stock, 68, 0x13579bdf);
    BindCapacityBits(w, stock);
    C::Start(delta, C::ModeShadow); C::Stage st;
    Require(C::BeginStage(st, w.model) && st.avoidSerialCap == C::kStockAvoidSerialCap,
        "unadopted stock allocation retains its exact capacity");
    Put<U>(r, 0x2c, 65567); C::Plan stockPlan; C::Predict(st, stockPlan, r, s);
    Require(stockPlan.kind != C::KindSerialOutOfBounds, "stock last serial is in bounds");
    for (U serial : {65568u, 65569u, 119999u, 120000u}) {
        CapacityRefusal(st, r, s, serial);
        Put<U>(s, 0x44, 2); CapacityRefusal(st, r, s, serial); Put<U>(s, 0x44, 1);
    }
    // Adoption must be atomic with respect to all three owner pointers, including failure.
    Put<U>(w.combat, 0x90, A(stock) + 4);
    Require(!C::AdoptModelBitset(A(w.model)) && Get<U>(w.model, 0xc4) == A(stock), "inconsistent shared owner refused");
    Put<U>(w.combat, 0x90, A(stock)); capacityFailAlloc = true;
    Require(!C::AdoptModelBitset(A(w.model)) && Get<U>(w.model, 0xc4) == A(stock) &&
        Get<U>(w.avoid, 0x90) == A(stock) && Get<U>(w.combat, 0x90) == A(stock), "allocation failure leaves owners unchanged");
    Require(C::AdoptModelBitset(A(w.model)), "stock model adopted");
    B* bits = P(Get<U>(w.model, 0xc4));
    Require(bits != stock && capacityAllocBytes == C::kAvoidAllocBytes &&
        capacityFreed == stock && capacityFreeBytes == C::kStockAvoidBitsetBytes, "stock upgrade matches allocation/free sizes");
    Require(Get<U>(w.avoid, 0x90) == A(bits) && Get<U>(w.combat, 0x90) == A(bits), "all shared owners updated");
    Require(Get<U>(bits, 68) == 0x13579bdf, "stock low bits preserved");
    for (U i = C::kStockAvoidBitsetBytes; i < C::kAvoidBitsetBytes; ++i)
        Require(bits[i] == 0, "entire adopted high tail zeroed");
    U allocCalls = capacityAllocCalls;
    Require(C::AdoptModelBitset(A(w.model)) && capacityAllocCalls == allocCalls &&
        Get<U>(w.model, 0xc4) == A(bits), "same-generation adoption is idempotent");
    Require(C::AvoidSerialHighWater() == 120001, "native next-serial high water sampled");
    Require(C::BeginStage(st, w.model) && st.avoidSerialCap == C::kAvoidSerialCap, "adopted stage has full capacity");
    using NativeBit = bool (__thiscall*)(void*, void*);
    using NativeClear = void (__thiscall*)(void*, void*);
    auto available = reinterpret_cast<NativeBit>(Va(0x6795d0));
    auto insert = reinterpret_cast<NativeBit>(Va(0x629180));
    auto remove = reinterpret_cast<NativeClear>(Va(0x65ff20));
    struct Boundary { U serial, offset, mask; };
    const Boundary boundaries[] = {
        {65567, 0x2000, 0x80000000}, {65568, 0x2004, 1}, {65569, 0x2004, 2},
        {119999, 0x3a94, 0x80000000}, {120000, 0x3a98, 1}, {262175, 0x8000, 0x80000000}
    };
    std::array<B, 0x40> group{}; Put<U>(group.data(), 8, A(w.avoid)); Put<U>(group.data(), 0x28, 1);
    for (const Boundary& b : boundaries) {
        Put<U>(r, 0x2c, b.serial); Put<U>(bits, b.offset, 0); Put<U>(group.data(), 0x24, 0);
        Require(CapacityWriteFits(A(group.data()), A(r)), "native writer guard admits supported full-serial allocation");
        Require(available(w.avoid, r) && C::port::Available(A(w.avoid), A(r), C::kAvoidSerialCap),
            "original and port admit clear boundary bit");
        Require(insert(group.data(), r) && Get<U>(bits, b.offset) == b.mask, "original native BTS writes exact full-serial word");
        Require(!available(w.avoid, r) && !C::port::Available(A(w.avoid), A(r), C::kAvoidSerialCap),
            "original and port reject set boundary bit");
        remove(group.data(), r);
        Require(Get<U>(bits, b.offset) == 0 && available(w.avoid, r), "original native BTR clears exact full-serial word");
        Require(C::IsEnlargedBitset(A(bits)), "native boundary writes preserve allocation identity");
    }
    Put<U>(r, 0x2c, C::kAvoidSerialCap);
    Require(!CapacityWriteFits(A(group.data()), A(r)) && capacityFailureDetail == 0xca150003u,
        "native writer guard fails before the first unsupported enlarged bitmap word");
    CapacityRefusal(st, r, s, C::kAvoidSerialCap);
    Require(!C::port::Available(A(w.avoid), A(r), C::kAvoidSerialCap), "port never reads first unsupported word");
    Put<U>(r, 0x2c, 120000); C::Plan stale{}; stale.kind = C::KindPort;
    void* movedStock = CapacityAllocate(C::kStockAvoidBitsetBytes);
    std::memset(movedStock, 0, C::kStockAvoidBitsetBytes); BindCapacityBits(w, movedStock);
    std::array<B, 16> movedGroup{}; Put<U>(movedGroup.data(), 8, A(w.avoid));
    Require(!CapacityWriteFits(A(movedGroup.data()), A(r)) && capacityFailureDetail == 0xca150003u,
        "native writer guard fails before high-serial write into moved stock allocation");
    U originalCalls = capacityOriginalCalls;
    Require(!C::Replay(st, stale, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        !C::Shadow(st, stale, 0, r, s, &CapacityOriginal, nullptr) && capacityOriginalCalls == originalCalls,
        "stale enlarged plan cannot fall back through a moved stock bitmap");
    BindCapacityBits(w, bits); CapacityRelease(movedStock, C::kStockAvoidBitsetBytes);
    Put<U>(bits, 0x3a98, 1); Put<U>(bits, 68, 0x13579bdf);
    C::ClearAvoidRegistry(); C::ResetAvoidCounters();
    Require(!C::IsEnlargedBitset(A(bits)), "stopped generation registry not trusted");
    Require(C::AdoptModelBitset(A(w.model)), "surviving enlarged allocation readopted after restart");
    B* restarted = P(Get<U>(w.model, 0xc4));
    Require(restarted != bits && Get<U>(restarted, 0x3a98) == 1 && Get<U>(restarted, 68) == 0x13579bdf &&
        capacityFreeBytes == C::kAvoidAllocBytes, "restart preserves low and high bits and matches old enlarged free");
    Put<U>(manager.data(), 0x1f0, 120777);
    C::FreeBitset(restarted, C::kStockAvoidBitsetBytes); BindCapacityBits(w, nullptr);
    U allocs, frees, refusals, activeBytes; C::SampleAvoidWords(allocs, frees, refusals, activeBytes);
    Require(capacityFreeBytes == C::kAvoidAllocBytes && activeBytes == 0 && C::AvoidSerialHighWater() == 120777,
        "final free records peak native serial and zero surviving bitmap bytes");
    // Deterministically force the SAME address to become a stock-sized CURRENT heap allocation.
    // In-place shrinking avoids relying on nondeterministic HeapAlloc reuse; its old registry entry
    // and possible trailer remnants must not override the allocator's current live extent.
    void* reused = C::AllocBitset(C::kStockAvoidBitsetBytes);
    BindCapacityBits(w, reused);
    Require(C::BeginStage(st, w.model), "stage before same-address shrink");
    C::Predict(st, stale, r, s);
    Require(stale.kind == C::KindPort && C::Replay(st, stale, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks),
        "high-serial replay authenticates the live extent before shrink");
    void* smaller = HeapReAlloc(GetProcessHeap(), HEAP_REALLOC_IN_PLACE_ONLY, reused, C::kStockAvoidBitsetBytes);
    Require(smaller == reused && HeapSize(GetProcessHeap(), 0, reused) < C::kAvoidAllocBytes,
        "forced same-address stock allocation has authoritative stock extent");
    Require(!C::Replay(st, stale, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        capacityOriginalCalls == originalCalls, "same-stage shrink refuses replay before any native fallback");
    C::EndStage(st, 2);
    Require(!C::IsEnlargedBitset(A(reused)), "stale registry address cannot enlarge a stock current allocation");
    std::memset(reused, 0, C::kStockAvoidBitsetBytes); Put<U>(reused, 68, 0x2468ace0);
    Require(C::AdoptModelBitset(A(w.model)), "same-address stock replacement adopted as stock");
    B* replacement = P(Get<U>(w.model, 0xc4));
    Require(replacement != reused && Get<U>(replacement, 68) == 0x2468ace0 &&
        capacityFreeBytes == C::kStockAvoidBitsetBytes, "stale address neither copies high tail nor selects enlarged free size");
    for (U i = C::kStockAvoidBitsetBytes; i < C::kAvoidBitsetBytes; ++i)
        Require(replacement[i] == 0, "same-address replacement zeroes new high tail");
    Put<U>(manager.data(), 0x1f0, C::kAvoidSerialCap + 1);
    Require(!C::AdoptModelBitset(A(w.model)) && Get<U>(w.model, 0xc4) == A(replacement),
        "unsupported native next-serial high water refuses adoption without changing ownership");
    Require(!C::BeginStage(st, w.model), "unsupported native high water refuses contact stage");
    Put<U>(manager.data(), 0x1f0, 120777);
    C::FreeBitset(replacement, C::kAvoidBitsetBytes); BindCapacityBits(w, nullptr);
    C::SampleAvoidWords(allocs, frees, refusals, activeBytes);
    Require(activeBytes == 0, "same-address replacement free leaves no stale registered allocation");
    void* invalid = C::AllocBitset(C::kStockAvoidBitsetBytes); Put<U>(invalid, C::kAvoidBitsetBytes, 0);
    Require(!C::IsEnlargedBitset(A(invalid)), "invalid trailer overrides registry membership");
    C::FreeBitset(invalid, C::kAvoidBitsetBytes);
    Require(capacityFreeBytes == C::kStockAvoidBitsetBytes, "invalid identity never trusts stale registry or patched passed size");
    void* detached = C::AllocBitset(C::kStockAvoidBitsetBytes); C::ClearAvoidRegistry();
    C::FreeBitset(detached, C::kStockAvoidBitsetBytes);
    Require(capacityFreeBytes == C::kAvoidAllocBytes, "live allocation extent preserves matched free after registry clear");
    // A stopped block can be destroyed through the actual original unsized free ABI.
    void* stopped = C::AllocBitset(C::kStockAvoidBitsetBytes); C::ClearAvoidRegistry();
    std::memcpy(At(0x126e016), nativeFree, sizeof(nativeFree)); Jump(0xff7ef0, Fn(&CapacityNativeRelease));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "flush restored original free");
    using OriginalFree = void (__cdecl*)(void*, U);
    reinterpret_cast<OriginalFree>(Va(0x126e016))(stopped, C::kStockAvoidBitsetBytes);
    Jump(0x126e016, Fn(&CapacityRelease)); Jump(0xff7ef0, Fn(&Release));
    capacityHeap = HeapCreate(0, 0, 0); Require(capacityHeap != nullptr, "owned fallback native heap");
    void* fallbackStock = CapacityAllocate(C::kStockAvoidBitsetBytes);
    std::memset(fallbackStock, 0, C::kStockAvoidBitsetBytes); Put<U>(fallbackStock, 68, 0x55aaff00);
    BindCapacityBits(w, fallbackStock);
    Require(C::AdoptModelBitset(A(w.model)), "actual HeapCreate fallback owner is adopted");
    void* fallbackBits = P(Get<U>(w.model, 0xc4));
    Require(CapacityHeapOf(fallbackBits) == capacityHeap && C::IsEnlargedBitset(A(fallbackBits)) &&
        Get<U>(fallbackBits, 68) == 0x55aaff00, "extent validation resolves actual fallback heap before trailer");
    C::FreeBitset(fallbackBits, C::kStockAvoidBitsetBytes); BindCapacityBits(w, nullptr);
    Require(HeapDestroy(capacityHeap) != 0, "destroy empty owned fallback heap"); capacityHeap = nullptr;
    C::SetAvoidCapacityFailure(nullptr);
    C::ClearAvoidRegistry(); Put<U>(w.model, 0xb0, 0);
    std::printf("avoidance capacity: native BTS/BTR/read boundaries 65567/65568/65569/119999/120000/262175; lifecycle checked\n");
}

static void HighTrackerIdentity(World& w) {
    currentCase = "full-serial production contact replay";
    Reset(w); InstallFp(); C::Start(delta, C::ModeWorkers);
    C::Stage st; Require(C::BeginStage(st, w.model), "high-serial stage admitted");
    alignas(4) B agents[2][kAgentBytes]{}, owner[kOwnerBytes]{};
    uint16_t dirty[4]{}; B* tracker = owner + kTracker;
    Put<U>(tracker, 0x2028, 4); Put<U>(tracker, 0x2030, A(dirty));
    for (U i = 0; i < 2; ++i) {
        B* a = agents[i];
        Put<U>(a, 0, landTables[0]); Put<U>(a, 0x28, A(w.env));
        Put<U>(a, 0x2c, i ? 65537u : 1u); Put<U>(a, 0x3c, 0xffffffffu);
        Put<U>(a, 0x44, 1); Put<float>(a, 0x58, 1);
        Put<U>(a, 0x1f0, 0x1000 + i * 0x40); Put<U>(a, 0x388, A(owner));
    }
    C::Plan plan; C::Predict(st, plan, agents[0], agents[1]);
    Require(plan.kind == C::KindPort && plan.keyR == 1 && plan.keyS == 65537,
        "production plan retains both full serials");
    Require(!(plan.flags & C::FlagUsedAvail), "tracker fixture never falls back to native availability");
    U manager[0x1f4 / 4]{}; manager[0x1f0 / 4] = 65538;
    kntwr_query_identity::SetManager(manager);
    const U fallbackBefore = capacityOriginalCalls;
    for (U repeat = 0; repeat < 3; ++repeat) {
        Require(C::Replay(st, plan, agents[0], agents[1], &CapacityOriginal, nullptr, g_replayNativeCallbacks), "high contact replay succeeds");
        Require(Get<U>(tracker, 0x202c) == 2 && dirty[0] == 1 && dirty[1] == 1,
            "distinct full identities both append native low-u16 clearing entries");
    }
    using Clear = void (__thiscall*)(void*);
    reinterpret_cast<Clear>(Va(0x542aa0))(tracker + 0x20);
    Require(Get<U>(tracker, 0x202c) == 0, "actual native clear drains the sidecar lifetime boundary");
    C::Tracker bound{};
    Require(C::CanBatch(st,plan,agents[0],agents[1]) && C::BindTracker(bound,A(tracker),true),
        "owner lends full-serial tracker after native clear");
    U appended=0;
    bool ok=false;
    std::thread([&] { ok=C::TrackKey(bound,65537,appended); }).join();
    Require(ok && appended==1 && kntwr_query_seen(reinterpret_cast<U*>(tracker+0x20),65537,0) &&
        !kntwr_query_seen(reinterpret_cast<U*>(tracker+0x20),1,0),
        "owner sees only the worker's high page after an aliased low-bit reset");
    std::thread([&] {
        C::Tracker rebound{};
        ok=C::BindTracker(rebound,A(tracker),true) && C::TrackKey(rebound,65537,appended);
    }).join();
    Require(ok && appended==1 && Get<U>(tracker,0x202c)==1,
        "a later dispatch on a different owner rebinds the same high-serial mark");
    Require(C::Replay(st, plan, agents[0], agents[1], &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        Get<U>(tracker, 0x202c) == 2 && g_replayNativeCallbacks==1,
        "serial replay appends only the remaining alias after a worker visit");
    reinterpret_cast<Clear>(Va(0x542aa0))(tracker + 0x20);
    // Fault after setting the visited bit, once on each side. The third row
    // sees both visits and must finish without retrying either partial append.
    C::EffectRow rows[3];
    for (auto& row:rows) row={&plan,agents[0],agents[1]};
    C::EffectRun runs[3];
    const auto log=C::LogEffects(st,rows,3,runs);
    U ops=0,tails=0,before[C::WordCount],after[C::WordCount];
    // The run must leave a complete row for the owner if either append
    // could grow. Resume from the next untouched row with both aliases intact.
    C::EffectRun prefix=runs[0];
    U fastAppends=0;
    const U capacity=Get<U>(tracker,0x2028);
    Put<U>(tracker,0x2028,2);
    std::thread([&] { C::TrackRun(bound,bound,rows,3,prefix,fastAppends); }).join();
    Require(prefix.completed==1 && fastAppends==2 && !prefix.fault &&
        Get<U>(tracker,0x202c)==2,"in-capacity prefix stops before touching the next row");
    Put<U>(tracker,0x2028,capacity);
    Require(C::ApplyEffects(st,rows,&prefix,log,true,ops,tails) && Get<U>(tracker,0x202c)==2 && tails==3,
        "owner finishes the untouched suffix and publishes every tail exactly once");
    reinterpret_cast<Clear>(Va(0x542aa0))(tracker + 0x20);
    ops=tails=0;
    alignas(4) B second[0x2034]{};
    uint16_t secondKeys[2]{};
    Put<U>(second,0x2030,A(secondKeys));
    C::Tracker other{};
    Require(C::BindTracker(other,A(second),true),"bind independent second tracker");
    C::EffectRun cross=runs[0];
    fastAppends=0;
    std::thread([&] { C::TrackRun(bound,other,rows,3,cross,fastAppends); }).join();
    Require(!cross.completed && !fastAppends && !Get<U>(tracker,0x202c) && !Get<U>(tracker,0x20),
        "growth on the second host leaves the first bitmap and list untouched");
    Put<U>(second,0x2028,2);
    std::thread([&] { C::TrackRun(bound,other,rows,3,cross,fastAppends); }).join();
    Require(cross.completed==3 && fastAppends==2 && Get<U>(tracker,0x202c)==1 && Get<U>(second,0x202c)==1 &&
        kntwr_query_seen(reinterpret_cast<U*>(tracker+0x20),65537,0) &&
        kntwr_query_seen(reinterpret_cast<U*>(second+0x20),1,0),"exclusive cross-host chain preserves opposite full keys");
    reinterpret_cast<Clear>(Va(0x542aa0))(tracker + 0x20);
    reinterpret_cast<Clear>(Va(0x542aa0))(second + 0x20);
    // Model+CC leases a host to one worker. Consume the last free entry;
    // even a low-u16 alias must not be marked when handing growth to the owner.
    Put<U>(tracker,0x2028,1);
    Put<U>(agents[1],0x44,2);
    C::Visit visits[3];
    std::thread([&] {
        visits[0]=C::TrackVisit(bound,65537,A(agents[0]),A(agents[1]));
        visits[1]=C::TrackVisit(bound,1,A(agents[1]),A(agents[0]));
    }).join();
    Require(visits[0]==C::Visit::Unit && visits[1]==C::Visit::Original &&
        Get<U>(tracker,0x202c)==1 && !Get<B>(agents[0],0x5ec) &&
        !kntwr_query_seen(reinterpret_cast<U*>(tracker+0x20),1,0),
        "opposing visit defers its unit event; capacity stop leaves the colliding low id unseen");
    U pairs[6]{};
    Put<U>(tracker,4,2); Put<U>(tracker,12,A(pairs));
    C::PublishUnitPair(A(tracker),agents[0],agents[1]);
    Put<U>(tracker,0x2028,capacity);
    visits[2]=C::TrackVisit(bound,65537,A(agents[0]),A(agents[1]));
    Require(visits[2]==C::Visit::Done && pairs[0]==Get<U>(agents[1],0x1f0) && pairs[1]==1 &&
        Get<B>(agents[0],0x5ec)==1 && Get<U>(tracker,0x202c)==1,
        "first opposing visit publishes once and a repeated mark cannot republish it");
    Put<U>(agents[1],0x44,1);
    reinterpret_cast<Clear>(Va(0x542aa0))(tracker + 0x20);
    C::Sample(before); Put<U>(tracker,0x2030,0);
    Require(log.runs==1 && !C::ApplyEffects(st,rows,runs,log,true,ops,tails),"ordered log reports append faults");
    C::Sample(after);
    Require(after[C::ReplayFaults]==before[C::ReplayFaults]+2 && after[C::Replays]==before[C::Replays]+1 &&
        !Get<U>(tracker,0x202c) && Get<U>(tracker,0x20)==2 && tails==1,
        "partial tracker visits are neither lost nor repeated; the remaining row publishes its flags");
    Put<U>(tracker,0x2030,A(dirty)); Put<U>(tracker,0x20,0);
    manager[0x1f0 / 4] = 65536;
    Require(C::Replay(st, plan, agents[0], agents[1], &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        Get<U>(tracker, 0x202c) == 1, "legacy mode still aliases low-u16 serials exactly");
    Require(capacityOriginalCalls == fallbackBefore, "identity regression exercises owned replay, not callback echo");
    C::EndStage(st, 0); kntwr_query_identity::SetManager(nullptr); kntwr_query_identity::Stop();
}

static U X87State() {
    unsigned short cw, sw;
    __asm { fnstcw cw }
    __asm { fnstsw sw }
    return (U(cw) << 16) | sw;
}
static void MappedAppend(U* list, U key) {
    const U target = Va(0x56ee80);
    const bool inCapacity = list[2] < list[1];
    const U x87 = X87State(), mxcsr = _mm_getcsr();
    U before, after;
    __asm {
        mov before, esp
        mov ecx, list
        lea edx, key
        push edx
        call target
        mov after, esp
    }
    Require(before == after, "56EE80 thiscall returns with its single argument popped");
    if (inCapacity) Require(x87 == X87State() && mxcsr == _mm_getcsr(),
        "mapped in-capacity append preserves x87 and SSE controls and status");
}
static void CheckTrackerAppend(World& w, const C::Stage& st) {
    currentCase = "mapped u16 append vs ordered full-identity replay";
    alignas(4) B owner[kOwnerBytes]{};
    B* tracker = owner + kTracker;
    B* list = tracker + 0x2024;
    U reference[4] = {0x12345678, 3, 0, A(Allocate(6, nullptr))};
    std::memcpy(list, reference, sizeof(reference));
    Put<U>(list, 12, A(Allocate(6, nullptr)));
    const U initial = Get<U>(list, 12);
    const U serials[] = {65568, 65569, 131104, 131105};
    for (U i = 0; i < 4; ++i) {
        B* a = w.agents[i];
        Put<U>(a, 0x2c, serials[i]); Put<U>(a, 0x388, A(owner));
        Put<U>(a, 0x110, 1); Put<B>(a, 0xec, 0);
    }
    using Clear = void (__thiscall*)(void*);
    const auto clear = reinterpret_cast<Clear>(Va(0x542aa0));
    for (U pass = 0; pass < 2; ++pass) {
        for (U n = 0; n < 4; n += 2) {
            B* r = w.agents[n]; B* s = w.agents[n + 1];
            C::Plan p; C::Predict(st, p, r, s);
            Require(p.kind == C::KindPort && !(p.flags & C::FlagAvoid), "tracker-only high plan");
            const bool growth = reference[2] + 2 > reference[1];
            MappedAppend(reference, serials[n + 1]); MappedAppend(reference, serials[n]);
            const U x87 = X87State(), mxcsr = _mm_getcsr();
            Require(C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
                g_replayNativeCallbacks == 3, "two native appends plus high-serial authentication");
            if (!growth) Require(x87 == X87State() && mxcsr == _mm_getcsr(),
                "in-capacity replay preserves x87 and SSE controls and status");
            Require(!std::memcmp(list, reference, 12) && reference[2] == n + 2 &&
                !std::memcmp(P(Get<U>(list, 12)), P(reference[3]), reference[2] * 2),
                "R then S appends preserve native header and ordered duplicate low keys");
            Require(C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
                g_replayNativeCallbacks == 1 && Get<U>(list, 8) == n + 2,
                "visited full identities suppress both appends but not live validation");
            if (!pass && !n) Require(Get<U>(list, 12) == initial, "in-capacity append retains storage");
        }
        Require(reference[1] == 6 && Get<U>(list, 12) != initial && Get<U>(tracker, 0x24) == 3,
            "native growth replaces the full vector and preserves both low bits");
        clear(tracker + 0x20); reference[2] = 0;
        Require(!Get<U>(list, 8) && !Get<U>(tracker, 0x24), "native clear drains all aliased entries");
    }
    Release(P(Get<U>(list, 12))); Release(P(reference[3]));
    Put<U>(list, 12, 0);
    C::Plan fault; C::Predict(st, fault, w.agents[0], w.agents[1]);
    Require(!C::Replay(st, fault, w.agents[0], w.agents[1], &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        !Get<U>(list, 8) && Get<U>(tracker, 0x24) == 2,
        "failed u16 store leaves R's bit set, count unchanged and S untouched");
}
static void __fastcall MarkUnavailable(void*, void*, void* s) {
    B* model = P(Get<U>(P(Get<U>(s, 0x28)), 8));
    B* bits = P(Get<U>(model, 0xc4));
    const U serial = Get<U>(s, 0x2c), offset = (serial >> 5) * 4;
    Put<U>(bits, offset, Get<U>(bits, offset) | (1u << (serial & 31)));
}
static void __fastcall ShortContact(void* r, void*, void* s) {
    Put<U>(r, 4, Get<U>(r, 4) + 1);
    Put<U>(r, 8, A(s));
}
static void CheckOpaqueCallbacks(World& w, B* native, B* resident) {
    currentCase = "legacy fault and foreign callbacks with no accessible LAND fields";
    ShapeGuarded guard(16);
    B* s = guard.page + guard.pageSize - 16;
    B* r = s + 4;
    U table[0x44 / 4] = {};
    table[0x40 / 4] = Fn(&ShortContact);
    Put<U>(s, 0, landTables[0]); // real 64CC70 dispatches R's current +40 virtual
    for (B* bits : {native, resident}) {
        BindCapacityBits(w, bits);
        C::Stage st;
        Require(C::BeginStage(st, w.model) && st.avoidSerialCap == C::kAvoidSerialCap, "legacy enlarged stage");
        Require(C::CanValidateOnWorkers(st)==(bits==resident), "native heap reauthentication stays on the owner");
        for (auto kind : {C::KindForeign, C::KindFault}) {
            // With both LAND tables the first serial read faults on the guard page.
            // The owner then sees the live foreign virtual, not the planner's table.
            Put<U>(r, 0, kind == C::KindFault ? landTables[0] : A(table));
            C::Plan p; C::Predict(st, p, r, s, true);
            Require(p.kind == kind, "overlap checks class identity before reading inaccessible LAND frame fields");
            C::Predict(st, p, r, s);
            Require(p.kind == kind, "opaque plan classified before owner dispatch");
            Put<U>(r, 0, A(table)); Put<U>(r, 4, 0); Put<U>(r, 8, 0);
            Require(C::Shadow(st, p, 0, r, s, &OriginalCallback, nullptr) &&
                Get<U>(r, 4) == 1 && Get<U>(r, 8) == A(s), "shadow invokes the current virtual exactly once");
            Require(C::Replay(st, p, r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks) &&
                g_replayNativeCallbacks == 1 && Get<U>(r, 4) == 2 && Get<U>(r, 8) == A(s),
                "legacy replay invokes the same virtual without reading LAND fields");
            if (bits == resident) {
                Put<U>(w.combat, 0x90, A(native));
                Require(!C::Shadow(st, p, 0, r, s, &OriginalCallback, nullptr) &&
                    !C::Replay(st, p, r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks) &&
                    !g_replayNativeCallbacks && Get<U>(r, 4) == 2, "opaque callback still requires a live resident binding");
                Put<U>(w.combat, 0x90, A(bits));
            }
        }
        C::EndStage(st, 2);
    }
}
static bool CapacityFreeFits(B* bits) {
    __try { C::FreeBitset(bits, C::kStockAvoidBitsetBytes); return true; }
    __except (GetExceptionCode() == 0xe0421200u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return false; }
}
static void CheckResidentLifecycle(World& w, B* bits, B* r, B* s) {
    currentCase = "resident bitmap binding, retirement and exhaustion";
    Reset(w); InstallFp(); BindCapacityBits(w, bits);
    const U allocs = capacityAllocCalls, frees = capacityFreeCalls, originals = capacityOriginalCalls;
    const U model = A(w.model);
    C::SetAvoidCapacityFailure(&CapacityFailure);
    C::ClearAvoidRegistry(); C::ResetAvoidCounters(); C::ConfigureAvoidHooks(delta);
    Require(C::AdoptModelBitset(model) && Get<U>(w.model, 0xc4) == A(bits),
        "clearing the native registry neither retires nor copies a resident bitmap");
    U group[3] = {0, 0, A(w.avoid)};
    Require(CapacityWriteFits(A(group), A(r)), "live model owns the writer's manager");
    C::Stage st;
    Require(C::BeginOwnedStage(st, w.model) && st.avoidSerialCap == C::kAvoidSerialCap && !C::CanValidateOnWorkers(st),
        "owned continuation cannot enter the legacy split replay");
    Put<U>(r, 0x388, 0); Put<U>(s, 0x388, 0);
    const U serial = Get<U>(r, 0x2c), bitOffset = (serial >> 5) * 4;
    Put<U>(bits, bitOffset, 0);
    C::Plan p; C::Predict(st, p, r, s);
    Require(p.kind == C::KindPort && (p.flags & C::FlagAvoid), "resident pair planned before mutation");
    Put<U>(bits, bitOffset, 1u << (serial & 31));
    Require(C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
        !g_replayNativeCallbacks && !Get<U>(w.avoid, 0x14) && capacityOriginalCalls == originals,
        "selected resident replay replans a changed bit without a queue append or original callback");
    auto refuse = [&] {
        Require(!C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) &&
            !g_replayNativeCallbacks && !C::Shadow(st, p, 0, r, s, &CapacityOriginal, nullptr) &&
            capacityOriginalCalls == originals, "stale resident binding refused before original, tracker or queue effects");
    };
    auto stale = [&](B* object, U offset, U replacement) {
        const U before = Get<U>(object, offset);
        Put<U>(object, offset, replacement); refuse(); Put<U>(object, offset, before);
    };
    Put<U>(w.avoid2, 0x90, A(bits)); Put<U>(w.combat2, 0x90, A(bits)); Put<U>(w.model2, 0xc4, A(bits));
    C::Stage invalid;
    Require(!C::AdoptModelBitset(A(w.model2)) && !C::BeginOwnedStage(invalid, w.model2),
        "a second model cannot claim even three agreeing aliases");
    stale(r, 0x28, A(w.env2)); stale(s, 0x28, A(w.env2));
    stale(w.model, 0xc4, A(bits) + 4); stale(w.model, 0xc8, A(w.combat2)); stale(w.model, 0xcc, A(w.avoid2));
    stale(w.combat, 0x90, A(bits) + 4); stale(w.avoid, 0x90, A(bits) + 4);
    for (B* a : {r, s}) {
        stale(a, 0x2c, Get<U>(a, 0x2c) + 1);
        stale(a, 0x2c, C::kAvoidSerialCap);
    }
    B* army = P(Get<U>(w.model, 0xb0));
    const U nextSerial = Get<U>(army, 0x1f0);
    Put<U>(army, 0x1f0, C::kAvoidSerialCap + 1); refuse();
    Require(!CapacityWriteFits(A(group), A(r)), "private writer also refuses a manager above the serial limit");
    Put<U>(army, 0x1f0, nextSerial);
    for (U offset : {1u, 4u, C::kAvoidBitsetBytes - 1, C::kAvoidBitsetBytes}) {
        B* bad = P(A(bits) + offset); // Includes the next, still unissued slot.
        BindCapacityBits(w, bad);
        Require(!C::IsEnlargedBitset(A(bad)) && !C::AdoptModelBitset(model) &&
            !C::BeginOwnedStage(invalid, w.model) && !CapacityWriteFits(A(group), A(r)),
            "interior or unissued address cannot be adopted, staged or written");
        if (offset == C::kAvoidBitsetBytes)
            Require(CapacityFreeFits(bad), "an unissued exact slot cannot reach native free");
        else
            Require(!CapacityFreeFits(bad) && capacityFailureDetail == 0xca150005u,
                "an interior free fails closed before native dispatch");
        refuse();
    }
    BindCapacityBits(w, bits);
    Require(C::IsEnlargedBitset(A(bits)), "malformed frees leave the live slot intact");
    const U otherSerial = Get<U>(s, 0x2c);
    Put<U>(r, 0x2c, 1); Put<U>(s, 0x2c, 2);
    C::Plan low; C::Predict(st, low, r, s);
    Require(low.kind == C::KindPort, "in-range plan established while slot is live");
    Put<U>(r, 0x2c, serial); Put<U>(s, 0x2c, otherSerial);
    C::FreeBitset(bits, C::kStockAvoidBitsetBytes); C::FreeBitset(bits, C::kStockAvoidBitsetBytes);
    Require(!C::IsEnlargedBitset(A(bits)) && !C::AdoptModelBitset(model) &&
        !C::BeginOwnedStage(invalid, w.model) && !CapacityWriteFits(A(group), A(r)),
        "retirement remains terminal despite all three stale aliases");
    refuse();
    p.kind = C::KindUnsupported;
    Require(!C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) && !g_replayNativeCallbacks,
        "selected continuation also rejects a retired slot");
    Put<U>(r, 0x2c, 1); Put<U>(s, 0x2c, 2);
    p = low; refuse();
    Require(!CapacityWriteFits(A(group), A(r)), "low serials cannot bypass retirement");
    C::EndStage(st, 0);
    for (U i = 1; i < 16; ++i) {
        B* next = static_cast<B*>(C::TryIssueAvoidBitset(model));
        Require(next && A(next) == A(bits) + i * C::kAvoidBitsetBytes &&
            !Get<U>(next, C::kAvoidBitsetBytes - 4), "model address reuse gets distinct zeroed storage");
        BindCapacityBits(w, next);
        Require(C::AdoptModelBitset(model), "new model incarnation owns the fresh slot");
        refuse();
        Put<U>(next, C::kAvoidBitsetBytes - 4, i);
        C::FreeBitset(next, C::kStockAvoidBitsetBytes);
    }
    C::ClearAvoidRegistry(); C::ResetAvoidCounters(); C::ConfigureAvoidHooks(delta);
    Require(!C::TryIssueAvoidBitset(model) && !C::TryIssueAvoidBitset(model) &&
        capacityAllocCalls == allocs && capacityFreeCalls == frees, "saturated pool never wraps or calls native allocation/free");
    B* native = static_cast<B*>(C::AllocBitset(C::kStockAvoidBitsetBytes));
    BindCapacityBits(w, native); Put<U>(r, 0x2c, 120000);
    Require(C::BeginOwnedStage(st, w.model), "native fallback after exhaustion");
    C::Predict(st, p, r, s);
    Require(p.kind == C::KindPort && C::IsEnlargedBitset(A(native)), "native fallback has live heap authority");
    Require(HeapReAlloc(GetProcessHeap(), HEAP_REALLOC_IN_PLACE_ONLY, native, C::kStockAvoidBitsetBytes) == native &&
        !C::Replay(st, p, r, s, &CapacityOriginal, nullptr, g_replayNativeCallbacks) && g_replayNativeCallbacks == 1 &&
        capacityOriginalCalls == originals, "same-address native shrink still refused after pool exhaustion");
    C::EndStage(st, 0);
    C::FreeBitset(native, C::kStockAvoidBitsetBytes); BindCapacityBits(w, nullptr);
    Require(capacityFreeBytes == C::kStockAvoidBitsetBytes, "shrunk fallback receives stock free size");
    C::SetAvoidCapacityFailure(nullptr);
}
static void HighReplayBenchmark(World& w, U batches) {
    BuildReplayWorld(w, true);
    Jump(0x10d3140, Fn(&CapacityAllocate)); Jump(0x126e016, Fn(&CapacityRelease));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "flush bitmap allocator seams");
    C::ConfigureAvoidHooks(delta); C::ClearAvoidRegistry();
    B* bits = static_cast<B*>(C::AllocBitset(C::kStockAvoidBitsetBytes));
    BindCapacityBits(w, bits);
    B* manager = w.Take(0x200);
    Put<U>(manager, 0x1f0, 131106); Put<U>(w.model, 0xb0, A(manager));
    kntwr_query_identity::SetManager(manager);
    // Supply a reusable native queue pool page to 654F90, separate from the bitmap provider.
    B* page = w.Take(0x2ee8);
    Put<U>(w.avoid, 0x1c, A(page)); Put<U>(w.avoid, 0x20, A(page)); Put<U>(w.avoid, 0x24, 1);
    C::Start(delta, C::ModeWorkers);
    C::Stage st;
    Require(C::BeginStage(st, w.model) && st.avoidSerialCap == C::kAvoidSerialCap, "authenticated high stage");
    std::array<B*, 2> repeat{};
    for (const auto& c : w.contacts) {
        C::Plan p; C::Predict(st, p, c[0], c[1]);
        if (p.kind == C::KindPort && (p.flags & C::FlagAvoid)) { repeat = c; break; }
    }
    Require(repeat[0] != nullptr, "high-domain fixture reaches native avoidance");
    // A genuine foreign virtual changes a live high bit before the already-planned pair recurs.
    B* foreign = w.Take(kAgentBytes);
    Put<U>(foreign, 0, A(w.foreignTable + 4)); Put<U>(w.foreignTable + 4, 0x40, Fn(&MarkUnavailable));
    w.contacts.push_back({foreign, repeat[0]}); w.contacts.push_back(repeat);
    w.snapshot.assign(w.base, w.base + w.used);
    CheckTrackerAppend(w, st); C::EndStage(st, 9);
    currentCase = "high-domain plan and owner replay with growth and callback mutation";
    RunResult original, replay;
    mappedHeap = {};
    RunOriginal(w, original);
    const MappedHeapCost expectedHeap = mappedHeap;
    const std::vector<B> expectedBits(bits, bits + C::kAvoidBitsetBytes);
    const U contacts = static_cast<U>(w.contacts.size()), avoids = Get<U>(w.avoid, 0x14);
    const U serial = Get<U>(repeat[0], 0x2c);
    Require(Get<U>(bits, (serial >> 5) * 4) == (1u << (serial & 31)), "mapped callback mutates the high bit");
    auto drain = [&] {
        U count = 0;
        for (B* owner : w.owners) {
            B* tracker = owner + kTracker;
            count += Get<U>(tracker, 0x202c);
            Require(Get<U>(tracker, 0x2028) > 1, "each shared list grew natively");
            reinterpret_cast<void (__thiscall*)(void*)>(Va(0x542aa0))(tracker + 0x20);
            Release(P(Get<U>(tracker, 0x2030)));
        }
        return count;
    };
    const U appends = drain();
    Require(!C::TryIssueAvoidBitset(0), "null model cannot reserve a slot");
    B* resident = static_cast<B*>(C::TryIssueAvoidBitset(A(w.model)));
    Require(resident && !(A(resident) % alignof(U)) && C::IsEnlargedBitset(A(resident)), "issued aligned resident bitmap");
    for (U i = 0; i < C::kAvoidBitsetBytes; ++i) Require(!resident[i], "resident bitmap zeroed at birth");
    HighRun runs[2] = {{bits}, {resident}};
    U referenceWords[C::WordCount];
    const U allocs = capacityAllocCalls, frees = capacityFreeCalls;
    // Alternate which arm runs first. Time the complete stage; snapshot restore and differential checks stay outside.
    for (U batch = 0; batch < batches; ++batch) {
        for (U turn = 0; turn < 2; ++turn) {
            const U arm = (batch + turn) & 1;
            HighRun& run = runs[arm];
            std::memset(run.bits, 0, C::kAvoidBitsetBytes);
            planTicks = replayTicks = 0;
            RunPlanned(w, C::ModeWorkers, replay, nullptr, nullptr, &run);
            Require(replay.state == original.state && !std::memcmp(run.bits, expectedBits.data(), expectedBits.size()),
                "high replay matches mapped effects, full bitmap, lists and queue order");
            const U* words = replay.words;
            Require(words[C::PortContacts] == contacts - 1 && words[C::Replays] == contacts - 2 &&
                words[C::OwnerCallbacks] == 2 && words[C::ReplayRevalidated] == 1 && !words[C::ReplayFaults] &&
                words[C::TrackerReplays] == appends && words[C::PredictedAvoid] == avoids + 1 &&
                run.callbacks == appends + avoids + 2 + (arm ? 0 : contacts - 1),
                "only native owner resolution disappears; both original callbacks remain ordered");
            // Match RunOriginal's accounting window: drain itself releases one vector per owner.
            if (mappedHeap.allocations != expectedHeap.allocations || mappedHeap.releases != expectedHeap.releases ||
                mappedHeap.bytes != expectedHeap.bytes || capacityAllocCalls != allocs || capacityFreeCalls != frees)
                Fail("batch %u %s mapped alloc/free/bytes %u/%u/%u expected %u/%u/%u; bitmap alloc/free %u/%u expected %u/%u",
                    batch, arm ? "owned" : "native", mappedHeap.allocations, mappedHeap.releases, mappedHeap.bytes,
                    expectedHeap.allocations, expectedHeap.releases, expectedHeap.bytes, capacityAllocCalls, capacityFreeCalls,
                    allocs, frees);
            Require(drain() == appends, "high replay drains the same number of tracker entries as the original");
            if (!batch && !turn) std::memcpy(referenceWords, words, sizeof(referenceWords));
            else Require(!std::memcmp(referenceWords, words, sizeof(referenceWords)), "all contact counters agree");
        }
        Require(runs[0].x87 == runs[1].x87 && runs[0].mxcsr == runs[1].mxcsr &&
            (runs[0].x87 >> 16) == fp.cw && (runs[0].mxcsr & ~0x3fu) == fp.mxcsr,
            "both high replay arms preserve controls and match complete FP status");
    }
    kntwr_query_identity::Stop();
    CheckOpaqueCallbacks(w, bits, resident);
    C::FreeBitset(bits, C::kStockAvoidBitsetBytes);
    CheckResidentLifecycle(w, resident, repeat[0], repeat[1]);
    C::ClearAvoidRegistry();
    if (batches == 1) return;
    LARGE_INTEGER frequency; QueryPerformanceFrequency(&frequency);
    const double ns = 1e9 / double(frequency.QuadPart) / double(batches * contacts);
    for (const auto& run : runs)
        std::printf("contact-replay-high storage=%s batches=%u contacts=%u replays=%u tracker_replays=%u avoid=%u "
            "revalidated=%u callbacks=%u mapped_allocs=%u mapped_frees=%u mapped_bytes=%u x87=%08x mxcsr=%08x "
            "plan_ns_per_contact=%.2f count_replay_ns_per_contact=%.2f combined_ns_per_contact=%.2f whole_ns_per_contact=%.2f\n",
            run.bits == resident ? "owned" : "native", batches, batches * contacts, batches * replay.words[C::Replays],
            batches * appends, batches * avoids, batches * replay.words[C::ReplayRevalidated], batches * run.callbacks,
            batches * expectedHeap.allocations, batches * expectedHeap.releases, batches * expectedHeap.bytes,
            run.x87, run.mxcsr, double(run.plan) * ns, double(run.replay) * ns, double(run.plan + run.replay) * ns,
            double(run.whole) * ns);
}

// The selected consumer's seam is the real contact plan/replay under the same canonical
// owner schedule as BattleCollision::Run, not a second implementation of its angle helper.
static void OwnedPair(World& w, bool avoidance) {
    B* r = w.agents[0]; B* s = w.agents[1];
    for (B* a : { r, s }) {
        std::memset(a, 0, kAgentBytes);
        Put<U>(a, 0, landTables[0]); Put<U>(a, 0x28, A(w.env));
        Put<U>(a, 0x3c, 0xffffffffu); Put<U>(a, 0x44, 1);
        Put<float>(a, 0x54, 1.0f); Put<float>(a, 0x58, 1.0f);
        Put<B>(a, 0xec, avoidance ? 1 : 0);
        Put<B>(a, 0x118, avoidance ? 1 : 0);
        Put<B>(a, 0x117, avoidance ? 1 : 0);
        Put<U>(a, 0x110, avoidance ? 1u : 0u);
    }
    Put<U>(r, 0x2c, 1); Put<U>(s, 0x2c, 2);
    Put<float>(s, 0x48, 1.5f);
    Put<B>(s, 0x117, 1); // S never blocks R; the shaped R->S decision stays observable.
    Put<uint16_t>(r, 0x64, 0x4000); Put<uint16_t>(s, 0x64, 0xc000);
    std::memset(w.avoidBits, 0, kBitsBytes);
}
static void OwnedEffects(World& w, const C::Stage& st, bool write, bool avoid) {
    B* r = w.agents[0]; B* s = w.agents[1];
    C::Plan plan; C::Predict(st, plan, r, s);
    Require(plan.kind == C::KindPort, "owned shaped contact remains a native port decision");
    Require(bool(plan.flags & C::FlagWriteR) == write && !(plan.flags & C::FlagWriteS) &&
        bool(plan.flags & C::FlagAvoid) == avoid, "shaped contact selects actual blocking/avoidance effects");
    Require(C::Shadow(st, plan, 0, r, s, &OriginalCallback, nullptr),
        "owned shaped contact agrees with mapped native callback");
    U words[C::WordCount]; C::Sample(words);
    Require(words[C::Mismatches] == 0, "mapped contact effects agree, not only helper headings");
    const U before = Get<U>(w.avoid, 0x14);
    Put<B>(r, 0x13c, 0); Put<B>(s, 0x13c, 0);
    Require(C::Replay(st, plan, r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks), "owned shaped plan replays");
    Require(Get<B>(r, 0x13c) == (write ? 1 : 0) && Get<B>(s, 0x13c) == 0,
        "replay publishes the shaped blocking bytes");
    Require(Get<U>(w.avoid, 0x14) == before + (avoid ? 1u : 0u),
        "replay publishes exactly one ordered shaped avoidance action when accepted");
    if (avoid) {
        B* event = P(Get<U>(P(Get<U>(w.avoid, 0x18)), before * 4));
        Require(Get<U>(event, 0) == A(r) && Get<U>(event, 4) == A(s) &&
            SameBits(Get<float>(event, 8), 2.25f), "real avoidance queue retains pair order and distance");
    }
}
static void OwnedOrderedEffects(World& w, const C::Stage& st, const C::Plan& plan, B* manager, bool avoid) {
    B* r = w.agents[0]; B* s = w.agents[1];
    const U before = Get<U>(manager, 0x14);
    Require(OriginalCallback(nullptr, s, r), "real mapped owner contact completes");
    kntwr_battle::EstablishBattleFp();
    const B wr = Get<B>(r, 0x13c), ws = Get<B>(s, 0x13c);
    Require(Get<U>(manager, 0x14) == before + (avoid ? 1u : 0u),
        "mapped predicate changes the actual ordered avoidance queue");
    float distance = 0;
    if (avoid) distance = Get<float>(P(Get<U>(P(Get<U>(manager, 0x18)), before * 4)), 8);
    Put<B>(r, 0x13c, 0); Put<B>(s, 0x13c, 0); Put<U>(manager, 0x14, before);
    Require(C::Replay(st, plan, r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks), "owned continuation completes");
    Require(Get<B>(r, 0x13c) == wr && Get<B>(s, 0x13c) == ws &&
        Get<U>(manager, 0x14) == before + (avoid ? 1u : 0u), "owned continuation preserves real mapped contact effects");
    if (avoid) {
        B* event = P(Get<U>(P(Get<U>(manager, 0x18)), before * 4));
        Require(Get<U>(event, 0) == A(r) && Get<U>(event, 4) == A(s) &&
            SameBits(Get<float>(event, 8), distance), "owned continuation queues the real ordered pair and native distance");
    }
}
static void OwnedContinuations(World& w) {
    SetGlobals(0x8000, 0x1555);
    B* r = w.agents[0]; B* s = w.agents[1]; C::Stage st; C::Plan plan;
    currentCase = "owned admission does not select legacy fallback";
    U queueTable[6]; std::memcpy(queueTable, At(0x1334234), sizeof(queueTable));
    Put<U>(w.avoid, 0, A(queueTable));
    C::Start(delta, C::ModeWorkers);
    Require(!C::BeginStage(st, w.model), "legacy still refuses a different manager identity");
    C::Start(delta, C::ModeOff); OwnedPair(w, true);
    Require(C::BeginOwnedStage(st, w.model), "owned admission ignores legacy mode and uses the real queue virtual");
    C::Predict(st, plan, r, s); OwnedOrderedEffects(w, st, plan, w.avoid, true); C::EndStage(st, 1);
    Put<U>(w.avoid, 0, Va(0x1334234));

    currentCase = "owned refusal is effect-free";
    OwnedPair(w, true); const U admittedCount = Get<U>(w.avoid, 0x14);
    Put<U>(w.model, 0xcc, 0);
    Require(!C::BeginOwnedStage(st, w.model), "owned stage refuses missing manager before any contact work");
    plan = {}; plan.kind = C::KindUnsupported;
    Require(!C::Replay(st, plan, r, s, &OriginalCallback, nullptr, g_replayNativeCallbacks) &&
        Get<U>(w.avoid, 0x14) == admittedCount && !Get<B>(r, 0x13c) && !Get<B>(s, 0x13c),
        "refused stage cannot dispatch the old body or partially publish contact effects");
    Put<U>(w.model, 0xcc, A(w.avoid));

    currentCase = "owned stale availability uses same-backend replan";
    C::Start(delta, C::ModeWorkers); OwnedPair(w, true);
    Require(C::BeginOwnedStage(st, w.model), "owned stale stage admitted"); C::Predict(st, plan, r, s);
    Require(plan.kind == C::KindPort && (plan.flags & C::FlagAvoid), "pre-change plan would enqueue avoidance");
    std::memset(w.avoidBits2, 0, kBitsBytes); Put<U>(w.avoidBits2, 0, 2);
    Put<U>(w.avoid, 0x90, A(w.avoidBits2));
    U before[C::WordCount], after[C::WordCount]; C::Sample(before);
    OwnedOrderedEffects(w, st, plan, w.avoid, false); C::Sample(after);
    Require(after[C::ReplayRevalidated] == before[C::ReplayRevalidated] + 1 &&
        after[C::Stages] == before[C::Stages], "stale replan is observable without opening another stage");
    C::EndStage(st, 1); Put<U>(w.avoid, 0x90, A(w.avoidBits));

    currentCase = "owned model replacement preserves the live manager";
    OwnedPair(w, true); Require(C::BeginOwnedStage(st, w.model), "owned replacement stage admitted");
    C::Predict(st, plan, r, s); Put<U>(r, 0x28, A(w.env2));
    std::memset(w.avoidBits2, 0, kBitsBytes);
    const U oldCount = Get<U>(w.avoid, 0x14);
    OwnedOrderedEffects(w, st, plan, w.avoid2, true);
    Require(Get<U>(w.avoid, 0x14) == oldCount, "replacement does not publish to the stale manager"); C::EndStage(st, 1);

    currentCase = "owned unknown node predicates retain native owner actions";
    OwnedPair(w, true);
    U nodeTable[9] = {}; nodeTable[8] = Va(0x64caa0); // real agent Gate method, no stand-in callback
    for (B* a : {r, s}) { Put<U>(a, 0x1f0, A(w.owners[0])); Put<U>(a, 0x22c, A(nodeTable)); }
    Require(C::BeginOwnedStage(st, w.model), "owned predicate stage admitted"); C::Predict(st, plan, r, s);
    Require(plan.kind == C::KindUnsupported, "worker defers an actual non-whitelisted native predicate");
    OwnedOrderedEffects(w, st, plan, w.avoid, true); C::EndStage(st, 1);

    currentCase = "owned different-team angular boundary changes actual contact effects";
    const uint16_t previousBias = Get<uint16_t>(At(0x14d0650), 0);
    Put<uint16_t>(At(0x14d0650), 0, 0); SetGlobals(0x8000, 0x1555);
    U indexTable = Va(0x555df0); // real getter: null +8 object -> returns its +C identity field
    for (U side = 0; side < 3; ++side) {
        OwnedPair(w, true);
        U table = 0;
        for (U candidate : landTables)
            if (Get<U>(P(candidate), 0xe8) != Va(0x447880) && Get<U>(P(candidate), 0xec) != Va(0x447880)) { table = candidate; break; }
        Require(table != 0, "mapped LAND role reaches the relationship geometry");
        for (U i = 0; i < 2; ++i) {
            B* unit = w.owners[i]; std::memset(unit, 0, kOwnerBytes);
            Put<U>(unit, 0x10, A(&indexTable)); Put<U>(unit, 0xa94, A(unit + 0x200)); Put<U>(unit, 0xa98, 1);
            Put<U>(unit, 0x200, A(unit + 0x240)); Put<U>(unit, 0x244, i ? 0 : 4);
            B* a = w.agents[i]; Put<U>(a, 0, table); Put<U>(a, 0x1f0, A(unit));
            using Owner = U (__thiscall*)(void*);
            const U owner = reinterpret_cast<Owner>(Get<U>(P(table), 0x9c))(a);
            kntwr_battle::EstablishBattleFp();
            Require(!owner || (owner >= A(w.base) && owner + 0x674 <= A(w.base) + kArena), "real owner getter stays within fixture storage");
            if (owner) { Put<U>(P(owner), 0x66c, 1); Put<U>(P(owner), 0x670, A(unit + 0x300)); Put<U>(unit, 0x300, A(r)); }
        }
        Put<U>(s, 0x44, 2); Put<B>(r, 0x117, 0);
        Put<uint16_t>(r, 0x64, 0); Put<uint16_t>(s, 0x64, 0x8000);
        Put<float>(r, 0x58, 0.1f); Put<float>(s, 0x48, side == 1 ? 0.02455f : 0.02445f); Put<float>(s, 0x50, 1);
        if (side == 2) {
            currentCase = "owned moving-neighbor direction/reach rejects contact continuation";
            // Its slot points back toward R: positive directional dot, but S's reach
            // exceeds R's. Native falls through to the disabled-owner fallback.
            Put<B>(s, 0x117, 0); Put<float>(s, 0x148, 1);
        }
        U scales = Get<U>(w.shapes[0], 0x18);
        for (U i = 0; i < 256; ++i) Put<float>(P(scales), i * 4, 1);
        Put<float>(P(scales), 128 * 4, 0.25f); Put<U>(s, 0x60, A(w.shapes[0]));
        // Real 664100 refuses on its availability bitmap; real 535AF0 and 62F750
        // still decide whether the same-arm avoidance queue receives this pair.
        std::memset(w.combatBits, 0, kBitsBytes); Put<U>(w.combatBits, 0, 2);
        Require(C::BeginOwnedStage(st, w.model), "owned different-team stage admitted"); C::Predict(st, plan, r, s);
        Require(plan.kind == C::KindDiffTeam, "worker records the ordered different-team continuation");
        OwnedOrderedEffects(w, st, plan, w.avoid, side == 0); C::EndStage(st, 1);
    }
    Put<uint16_t>(At(0x14d0650), 0, previousBias);
}
static U __cdecl OwnedContactComplete(void* context, U) {
    World& w = *static_cast<World*>(context);
    std::memcpy(At(0x664100), nativeCombatBytes, sizeof(nativeCombatBytes));
    std::memcpy(At(0x62f750), nativeRelationshipBytes, sizeof(nativeRelationshipBytes));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "activate real owned capability oracles");
    currentCase = "owned full-turn contact headings";
    SetGlobals(0x8000, 0x1555); OwnedPair(w, false);
    C::Start(delta, C::ModeWorkers); C::Stage st;
    Require(C::BeginOwnedStage(st, w.model), "owned contact stage admitted");
    struct Direction { float x, z; uint16_t heading; };
    const Direction directions[] = {
        {0, 1, 0}, {1, 0, 0x4000}, {0, -1, 0x8000}, {-1, 0, 0xc000},
        {1, 1, 0x2000}, {1, -1, 0x6000}, {-1, -1, 0xa000}, {-1, 1, 0xe000},
        {-0.0f, 1, 0}, {1, -0.0f, 0x4000},
        // Straddle the high-byte radius-table boundary at heading 255.5.
        {0.02445f, 1, 255}, {0.02455f, 1, 256}
    };
    B* r = w.agents[0]; B* s = w.agents[1];
    for (const Direction& d : directions) {
        Put<float>(r, 0x160, d.x); Put<float>(r, 0x168, d.z);
        Require(C::port::Heading(st, A(r)) == d.heading, "owned axes/quadrants/full-turn scale and index boundary");
        Require(OHeading(r) == d.heading, "independent mapped heading confirms orientation/scale/boundary");
    }
    Put<float>(r, 0x160, 0); Put<float>(r, 0x168, -0.0f);
    Put<uint16_t>(r, 0x64, 0x1234);
    Require(C::port::Heading(st, A(r)) == 0x1234, "zero displacement retains the stored contact heading");

    currentCase = "owned shaped blocking and overlap decisions";
    for (bool avoidance : { false, true }) for (bool wide : { false, true }) {
        OwnedPair(w, avoidance);
        U scales = Get<U>(w.shapes[0], 0x18);
        for (U i = 0; i < 256; ++i) Put<float>(P(scales), i * 4, 0.25f);
        // R->S is +X. Blocking adds half a turn to S's heading; overlap uses the
        // identical neighbour orientation. All other table entries remain narrow.
        Put<U>(s, 0x60, A(w.shapes[0]));
        Put<float>(P(scales), 0, wide ? 1.0f : 0.25f);
        Put<uint16_t>(s, 0x64, 0xc000);
        OwnedEffects(w, st, !avoidance && wide, avoidance && wide);
        kntwr_battle::EstablishBattleFp();
    }

    currentCase = "owned wrapped shape indices and strict contact boundary";
    C::EndStage(st, 0);
    SetGlobals(0, 0x1555);
    Require(C::BeginOwnedStage(st, w.model), "owned zero-bias contact stage admitted");
    for (U side = 0; side < 2; ++side) {
        OwnedPair(w, false);
        Put<float>(r, 0x58, 0.1f);
        Put<float>(s, 0x48, side ? 0.02455f : 0.02445f); Put<float>(s, 0x50, 1.0f);
        Put<uint16_t>(s, 0x64, 0);
        U scales = Get<U>(w.shapes[0], 0x18);
        for (U i = 0; i < 256; ++i) Put<float>(P(scales), i * 4, 0.25f);
        Put<float>(P(scales), 4, 1.0f); Put<U>(s, 0x60, A(w.shapes[0]));
        OwnedEffects(w, st, side != 0, false);
        kntwr_battle::EstablishBattleFp();
    }
    OwnedPair(w, false);
    Put<float>(s, 0x48, 1.5f); Put<uint16_t>(s, 0x64, 0x4000);
    U scales = Get<U>(w.shapes[0], 0x18);
    Put<float>(P(scales), 0, 0.5f); Put<U>(s, 0x60, A(w.shapes[0]));
    OwnedEffects(w, st, false, false); // shaped sum 1.5: equality is not blocking.
    // One radius ULP is rounded away by the sum. The next representable SUM is decisive.
    Put<float>(P(scales), 0, std::nextafter(0.5f, 1.0f));
    OwnedEffects(w, st, false, false);
    Put<float>(P(scales), 0, 0.50000011920928955078125f);
    OwnedEffects(w, st, true, false);

    currentCase = "owned shape threshold real consumer";
    float unchanged = 17.0f;
    Require(!C::OwnedShapeThreshold(0, unchanged, 0, 0, 1, 0, 1, 1, 0, 0) &&
        SameBits(unchanged, 17.0f), "no shapes leave threshold untouched without an image/table read");
    const Direction axes[] = { {0, 1, 0}, {1, 0, 0x4000}, {0, -1, 0x8000}, {-1, 0, 0xc000} };
    for (const Direction& d : axes) for (U shapeMask = 0; shapeMask < 4; ++shapeMask) {
        const U shapeR = shapeMask & 1 ? A(w.shapes[0]) : 0;
        const U shapeS = shapeMask & 2 ? A(w.shapes[1]) : 0;
        for (U k = 0; k < 2; ++k) {
            U table = Get<U>(w.shapes[k], 0x18);
            for (U i = 0; i < 256; ++i) Put<float>(P(table), i * 4, k ? 0.25f : 0.5f);
            Put<float>(P(table), ((d.heading - (k ? 0xff00u : 0x0100u)) & 0xffffu) >> 8 << 2,
                k ? 0.75f : 1.25f);
        }
        float owned = 123.0f, original = 123.0f;
        using Radius = B (__cdecl*)(float*, U, U, float, float, float, float, U, U);
        const bool native = reinterpret_cast<Radius>(Va(0x81a670))(&original, shapeR, shapeS,
            d.x, d.z, 2.0f, 1.0f, 0x0100, 0xff00) != 0;
        const bool selected = C::OwnedShapeThreshold(delta, owned, shapeR, shapeS,
            d.x, d.z, 2.0f, 1.0f, 0x0100, 0xff00);
        const float sum = (shapeR ? 2.5f : 2.0f) + (shapeS ? 0.75f : 1.0f);
        Require(selected == native && SameBits(owned, original) &&
            SameBits(owned, shapeMask ? sum * sum : 123.0f),
            "owned shaped-radius result/empty-shape semantics match mapped leaf with wrapped headings");
    }
    C::EndStage(st, 0);
    OwnedContinuations(w);
    Jump(0x664100, Fn(&CombatDecide)); Jump(0x62f750, Fn(&Engage));
    Require(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "restore legacy predicate fixtures");
    return 0;
}
static void OwnedContact(World& w) {
    const FpEnv previous = fp;
    const FpEnv ambient[] = {
        {0x027f, 0x1f80}, {0x067f, 0x3f80}, {0x0a7f, 0x5f80}, {0x0e7f, 0xffc0}
    };
    for (const FpEnv& env : ambient) {
        Reset(w); fp = env; InstallFp();
        const U before = _mm_getcsr(); unsigned short cwBefore; __asm { fnstcw cwBefore }
        const kntwr_battle::BattleSchedulePhase phase{0, 0, nullptr, 0, &OwnedContactComplete, &w};
        kntwr_battle::BattleScheduleRequest request{};
        request.phases = &phase; request.phase_count = 1;
        const auto result = kntwr_battle::ExecuteBattleSchedule(request);
        unsigned short cwAfter; __asm { fnstcw cwAfter }
        Require(result.status == kntwr_battle::BattleScheduleStatus::Completed,
            "actual owner schedule completes shaped contact decisions under ambient FP");
        Require(cwAfter == cwBefore && _mm_getcsr() == before, "owner boundary restores ambient FP controls/status");
    }
    fp = previous; InstallFp();
}

int main(int argc, char** argv) {
    const bool benchmark = argc == 3 && !std::strcmp(argv[2], "--bench-replay");
    const bool high = argc == 3 && !std::strcmp(argv[2], "--bench-replay-high");
    if (argc != 2 && !benchmark && !high) {
        std::fprintf(stderr, "usage: native_contact_oracle <Napoleon.exe> [--bench-replay|--bench-replay-high]\n"); return 2;
    }
    Map(argv[1]);
    static World world;
    if (benchmark) { ReplayBenchmark(world); return 0; }
    if (high) { HighReplayBenchmark(world, 27 * 16); return 0; }
    CanonicalShapeKernel();
    const FpEnv envs[2] = { { 0x27f, 0x1f80 }, { 0x07f, 0x9fc0 } };
    const uint16_t globals[3][2] = { { 0x4000, 0x1555 }, { 0x8000, 0x8000 }, { 0x0000, 0x2000 } };
    U worlds = 0;
    for (const FpEnv& env : envs) for (const auto& g : globals) for (U seed = 1; seed <= 4; ++seed) {
        fp = env; SetGlobals(g[0], g[1]);
        Build(world, seed * 7919u + g[0] + env.cw);
        Reset(world); InstallFp();
        C::Start(delta, C::ModeShadow); C::Stage st; Require(C::BeginStage(st, world.model), "stage admitted");
        Require(st.headingBias == g[0] && st.angleGate == g[1], "runtime words sampled at stage entry");
        if (worlds == 0) CompareFacing(st);
        CompareHelpers(world, st);
        C::EndStage(st, 0);
        Sequences(world);
        if (seed == 1) { StalePlans(world); ThreadDeterminism(world); }
        ++worlds;
    }
    SplitEffects(world);
    Build(world, 101); OwnedContact(world);
    Build(world, 99); Refusals(world); DistanceEdge(world);
    HighTrackerIdentity(world);
    AvoidBitsetCapacity(world);
    currentCase = "coverage";
    std::printf("plans: port=%u diff=%u foreign=%u unsupported=%u fault=%u writeR=%u writeS=%u avoid=%u usedAvail=%u diffDistance=%u\n",
        totals[C::KindPort], totals[C::KindDiffTeam], totals[C::KindForeign], totals[C::KindUnsupported], totals[C::KindFault],
        totals[8], totals[9], totals[10], totals[11], totals[12]);
    std::printf("shadow: compared=%u avoidCalls=%u ownerAvoid=%u combatAppends=%u trackerAppends=%u unobservable13c=%u ownerWrites13c=%u\n",
        wordTotals[C::Compared], wordTotals[C::AvoidCalls], wordTotals[C::OwnerAvoidCalls], wordTotals[C::CombatQueueAppends],
        wordTotals[C::PredictedTrackerAppends], wordTotals[C::Unobservable13C], wordTotals[C::OwnerWrites13C]);
    std::printf("helpers: classify 1=%u 2=%u 3=%u 4=%u avoid=%u overlap=%u blocks=%u; fixtures: combat=%u engage=%u foreign=%u odd=%u\n",
        classified[1], classified[2], classified[3], classified[4], avoidTrue, overlapTrue, blocksTrue,
        combatDecisions, engageDecisions, foreignCalls, oddCalls);
    Require(totals[C::KindPort] && totals[C::KindDiffTeam] && totals[C::KindForeign] && totals[C::KindUnsupported],
        "every plan kind reached");
    Require(totals[8] && totals[9] && totals[10] && totals[11] && totals[12], "every predicted effect reached");
    Require(classified[1] && classified[2] && classified[3] && classified[4] && avoidTrue && overlapTrue && blocksTrue,
        "every classification outcome reached");
    Require(wordTotals[C::CombatQueueAppends] && wordTotals[C::OwnerAvoidCalls] && wordTotals[C::PredictedTrackerAppends] &&
        wordTotals[C::Unobservable13C] && wordTotals[C::OwnerWrites13C], "every observed owner effect reached");
    Require(combatDecisions && engageDecisions && foreignCalls && oddCalls, "every fixture seam reached");
    LARGE_INTEGER frequency; QueryPerformanceFrequency(&frequency);
    const double ns = 1e9 / double(frequency.QuadPart) / double(timedContacts);
    std::printf("fixture cost per contact (single thread, warm caches): original %.1f ns, plan %.1f ns, owner count+replay %.1f ns\n",
        double(originalTicks) * ns, double(planTicks) * ns, double(replayTicks) * ns);
    fp = {0x27f, 0x1f80};
    HighReplayBenchmark(world, 1);
    std::printf("native_contact_oracle: %u worlds, %u checks passed\n", worlds, checks);
    return 0;
}
