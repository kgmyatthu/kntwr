// Actual emitted seven-root query oracle. Geometry, cell walks, FIFO walks,
// dedup writes, result appends and 542AA0 resets execute as x86, not as a model.
// The two input files are read-only; only TLS/IAT and preallocated scratch DATA
// are published into private relocated mappings. No native .text is detoured.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <emmintrin.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <vector>
#include "../src/clones/kntwr_clones.h"
#include "../src/collision/native_query_identity.h"
#include "native_image_relocation.h"
#pragma comment(lib, "bcrypt.lib")
#pragma fenv_access(on)
static_assert(sizeof(void*) == 4, "native query oracle requires Win32");
extern "C" unsigned long _tls_index;
__declspec(thread) static volatile int tls_pad[32];

namespace {
using B = uint8_t;
using U = uint32_t;
using H = uint16_t;
const char* current = "startup";
U cases = 0;
volatile LONG query_depth = 0;
LONG callback_depth = 0;
U depth_getter_calls = 0;
[[noreturn]] void Fail(const char* what) {
    std::fprintf(stderr, "FAIL native_query_identity_oracle [%s]: %s\n", current, what);
    std::exit(1);
}
void Require(bool ok, const char* what) { if (!ok) Fail(what); }
template<class T> U Addr(T* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> void Put(void* p, U off, T value) { std::memcpy(static_cast<B*>(p) + off, &value, sizeof value); }
template<class T> T Get(const void* p, U off) { T value; std::memcpy(&value, static_cast<const B*>(p) + off, sizeof value); return value; }
void ResetFp() {
    H cw = 0x027F;
    __asm fninit
    __asm fldcw cw
    _mm_setcsr(0x1F80);
}
void __cdecl UnexpectedBinding() { Fail("unrelated clone binding executed"); }

// The backing arrays deliberately outlive every native vector header. Native
// containers never grow in these bounded fixtures, so there are no heap thunks.
struct Image {
    B* base = nullptr;
    U delta = 0;
    H touched[14][128]{};
    U queues[4][128]{};
    U gathered[2][256]{};
    static constexpr U banks[14] = {
        0x14D0A80, 0x14D2A94, 0x14D4AB0, 0x14D6AC4, 0x14D8AE0, 0x14DAAF4,
        0x14DCC60, 0x15095C8, 0x15ABB30, 0x15A3920, 0x15A5938, 0x15A7968,
        0x15A9998, 0x15A18F0
    };
    B* At(U va) const { return reinterpret_cast<B*>(static_cast<uintptr_t>(va + delta)); }
    void Map(const char* path, const char* sha) {
        FILE* file = std::fopen(path, "rb"); Require(file != nullptr, "open pinned image read-only");
        Require(!std::fseek(file, 0, SEEK_END), "seek image");
        const long length = std::ftell(file); std::rewind(file);
        Require(length > 0 && length < 256 * 1024 * 1024, "image length");
        std::vector<B> bytes(static_cast<size_t>(length));
        Require(std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size(), "read image");
        std::fclose(file);
        BCRYPT_ALG_HANDLE alg = nullptr; B digest[32];
        Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
        Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0, "SHA hash");
        BCryptCloseAlgorithmProvider(alg, 0);
        char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
        Require(!std::strcmp(hex, sha), "exact approved patched/stock image hash");
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
        Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
        base = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        Require(base != nullptr, "map private image"); delta = Addr(base) - 0x400000;
        std::memcpy(base, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
        const auto* sections = IMAGE_FIRST_SECTION(nt);
        for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
            std::memcpy(base + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
        Require(RelocateNativeImage(base, nt->OptionalHeader.SizeOfImage,
            reinterpret_cast<IMAGE_NT_HEADERS32*>(base + dos->e_lfanew), delta), "relocate private image");
        Put<U>(At(0x1841BB8), 0, _tls_index); tls_pad[0] = 0;
        Put<U>(At(0x1307178), 0, Addr(&GetCurrentThreadId));
        for (U i = 0; i < 14; ++i) {
            std::memset(At(banks[i]), 0, 0x2014);
            Put<U>(At(banks[i]), 0x2008, 128); Put<U>(At(banks[i]), 0x2010, Addr(touched[i]));
        }
        const U queue_va[4] = {0x15ADB48, 0x15A9980, 0x15AB9B0, 0x15A3908};
        for (U i = 0; i < 4; ++i) {
            std::memset(At(queue_va[i]), 0, 20);
            Put<U>(At(queue_va[i]), 0, 128); Put<U>(At(queue_va[i]), 4, Addr(queues[i]));
        }
        for (U i = 0; i < 2; ++i) {
            B* v = At(0x14DCB0C) + 16 * i; std::memset(v, 0, 16);
            Put<U>(v, 4, 128); Put<U>(v, 12, Addr(gathered[i]));
        }
        const U guards[] = {0x14D4AA8, 0x14D8AD8, 0x14DCB08, 0x14DCB2C, 0x14DEC74,
            0x150B5DC, 0x15ADB44, 0x15ADB5C, 0x15A5934, 0x15A794C, 0x15A7960,
            0x15A997C, 0x15A9994, 0x15AB9AC, 0x15AB9C4, 0x15A3904, 0x15A391C};
        for (U va : guards) Put<U>(At(va), 0, 0x80000000u);
        for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (!(sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            DWORD old = 0;
            Require(VirtualProtect(base + sections[i].VirtualAddress, sections[i].Misc.VirtualSize,
                PAGE_EXECUTE_READ, &old) != 0, "native code remains unmodified and read-only");
        }
        Require(FlushInstructionCache(GetCurrentProcess(), base, nt->OptionalHeader.SizeOfImage) != 0, "flush mapped code");
    }
    void Clean() const {
        Require(query_depth == 0, "all actual query RET/tail-clear exits release whole-call depth");
        for (U va : banks) {
            for (U off = 0; off < 0x2004; off += 4)
                Require(Get<U>(At(va), off) == 0, "native 542AA0 clears bitmap words");
            Require(Get<U>(At(va), 0x200C) == 0, "native 542AA0 drains dirty IDs");
        }
        for (U va : {0x15ADB48u, 0x15A9980u, 0x15AB9B0u, 0x15A3908u})
            Require(Get<U>(At(va), 8) == 0, "native FIFO drained");
        for (U i = 0; i < 2; ++i) Require(Get<U>(At(0x14DCB0C) + 16 * i, 8) == 0, "native gathered cells cleared");
    }
    ~Image() { if (base) VirtualFree(base, 0, MEM_RELEASE); }
};
constexpr U Image::banks[14];

kntwr_clone_set clones{};
void Emit(const Image& image) {
    U bindings[KNTWR_BIND_COUNT];
    for (U& binding : bindings) binding = Addr(&UnexpectedBinding);
    bindings[KNTWR_BIND_QUERY_MANAGER] = Addr(&kntwr_query_identity::manager);
    bindings[KNTWR_BIND_QUERY_SEEN] = Addr(&kntwr_query_seen);
    bindings[KNTWR_BIND_QUERY_DEPTH] = Addr(&query_depth);
    U detail = 0;
    const U rc = kntwr_build_clones(Addr(image.base), bindings, &clones, &detail);
    if (rc) std::fprintf(stderr, "clone emitter rc=%u detail=%08X\n", rc, detail);
    Require(rc == 0, "emit actual production query clones with pinned source validation");
}
struct Entry { U kind, serial, aux, object, reserved, next; };
static_assert(sizeof(Entry) == 0x18, "actual spatial entry");
struct Seg { U type; float p[6]; };
using Ray = B(__thiscall*)(void*, void*, const Seg*, U, U, const Seg*, U, void*, U, float);
struct Result {
    std::vector<U> pointers, entries, bits, effects;
    U value = 0;
    Result() { pointers.reserve(16); entries.reserve(16); bits.reserve(40); effects.reserve(8); }
    bool operator==(const Result& other) const {
        return value == other.value && pointers == other.pointers && entries == other.entries
            && bits == other.bits && effects == other.effects;
    }
};
Result* observed = nullptr;
void __fastcall Neighbor(void* receiver, void*, void* token);
B __fastcall AcceptDelta(void*, void*, const float*) { return 1; }
void __fastcall ProjectileHit(void*, void*, void* target) { observed->pointers.push_back(Addr(target)); }
B __fastcall Eligible(void* p, void*) { return Get<B>(p, 4); }
B __fastcall Policy(void* p, void*) { return Get<B>(p, 0x40); }
B __fastcall Capable(void* p, void*) { return Get<B>(p, 0x120); }
U __fastcall Identity(void* p, void*) { return Get<U>(p, 0x124); }
B __fastcall EdgeOpen(void*, void*) { return 1; }
B __fastcall EdgeBoundary(void*, void*) { return 0; }
void __fastcall Leave(void*, void*) { observed->effects.push_back(1); }
void __fastcall Land(void*, void*) { observed->effects.push_back(2); }
void __fastcall Secondary(void*, void*) { observed->effects.push_back(3); }
U __fastcall DepthGetter(void*, void*) {
    // The EIP is now in a virtual callback outside every emitted clone. Both
    // outer 649560 and inner QUERY_ID must still own their whole-call leases.
    Require(query_depth == 2, "nested native geometry callback retains both query-depth leases");
    ++depth_getter_calls;
    return 0;
}

// One real cell chain, repeated in multiple physical cells, has five valid
// neighbors, a geometry reject, and a duplicate entry for the same neighbor.
// In high mode neighbor 0 and 1 are physically distinct IDs 1 and 65537.
struct Fixture {
    B grid[0x60]{}, thread[0x20]{}, units[6][0x140]{}, owner[0x140]{}, projectile[0x60]{};
    U heads[64]{}, context[3]{}, model[64]{}, unit_vt[20]{}, projectile_vt[8]{};
    Entry nodes[7]{};
    Seg ray{2, {-8, 1, 0, 24, 1, 0}};
    U normal_cells[4]{}, normal_xy[2]{4, 4};
    B terrain[0x28]{}; float heights[128]{};
    B regions[6][0x60]{}, edges[6][4][0x50]{};
    U adjacency[6][4][2]{}, region_vt[10]{}, eligible_vt[1]{}, edge_vt[6]{}, agent_vt[28]{};
    B agent[0x140]{}, environment[0xFF0]{};
    U empty_list[5]{}, empty_data[1]{}, env_scratch[1]{}, token = 0x51A7;
    bool reverse = false;
    bool nonnull_getter = false;
    bool depth_getter = false;
    explicit Fixture(bool high, bool reversed = false) : reverse(reversed) {
        Put<U>(grid, 0, Addr(heads)); Put<U>(grid, 8, 3); Put<U>(grid, 0xC, 8);
        Put<U>(grid, 0x10, 4); Put<U>(grid, 0x14, 7);
        Put<float>(grid, 0x1C, 16); Put<float>(grid, 0x20, 16); Put<float>(grid, 0x24, 1.0f / 16);
        Put<float>(grid, 0x28, -64); Put<float>(grid, 0x2C, -64);
        Put<float>(grid, 0x30, 64); Put<float>(grid, 0x34, 64);
        Put<U>(thread, 4, GetCurrentThreadId()); Put<U>(grid, 0x38, Addr(thread));
        context[2] = Addr(model); model[0x94 / 4] = Addr(environment);
        model[0x9C / 4] = Addr(terrain); model[0xA4 / 4] = Addr(grid); model[0xA8 / 4] = Addr(grid);
        normal_cells[1] = 1; normal_cells[2] = 1; normal_cells[3] = Addr(normal_xy);
        Put<U>(owner, 0x28, Addr(context)); Put<U>(owner, 0x34, 3);
        Put<U>(owner, 0x44, 7); Put<float>(owner, 0x54, 2);
        unit_vt[0x48 / 4] = Addr(&Neighbor);
        projectile_vt[0x14 / 4] = Addr(&AcceptDelta); projectile_vt[0x1C / 4] = Addr(&ProjectileHit);
        Put<U>(projectile, 0, Addr(projectile_vt)); Put<U>(projectile, 4, Addr(context));
        Put<float>(projectile, 0x10, 30); Put<float>(projectile, 0x14, 100);
        Put<float>(projectile, 0x30, 1); Put<float>(projectile, 0x3C, 30);
        Put<U>(terrain, 0, Addr(heights)); Put<U>(terrain, 8, 3);
        Put<U>(terrain, 0x10, 4); Put<U>(terrain, 0x14, 7);
        Put<float>(terrain, 0x1C, 16); Put<float>(terrain, 0x20, 16); Put<float>(terrain, 0x24, 1.0f / 16);
        // Equal paired heights suppress terrain callbacks; radial object tests
        // still execute with the real projectile positions and squared radii.
        for (float& h : heights) h = 0;
        eligible_vt[0] = Addr(&Eligible); region_vt[0x24 / 4] = Addr(&Policy);
        edge_vt[0x10 / 4] = Addr(&EdgeOpen); edge_vt[0x14 / 4] = Addr(&EdgeBoundary);
        agent_vt[0x14 / 4] = Addr(&Identity); agent_vt[0x50 / 4] = Addr(&Capable);
        agent_vt[0x64 / 4] = Addr(&Leave); agent_vt[0x68 / 4] = Addr(&Land); agent_vt[0x6C / 4] = Addr(&Secondary);
        Put<U>(agent, 0, Addr(agent_vt)); Put<U>(agent, 0x28, Addr(context));
        Put<U>(agent, 0x124, Addr(agent)); Put<B>(agent, 0x120, 1);
        Put<float>(agent, 0x54, 2); Put<float>(agent, 0xD4, 1);
        empty_list[2] = 1; empty_list[4] = Addr(empty_data); env_scratch[0] = Addr(empty_list);
        const U high_ids[6] = {1, 65537, 65535, 65536, 119999, 7};
        const U low_ids[6] = {1, 2, 65535, 0, 120, 7};
        for (U i = 0; i < 6; ++i) {
            Put<U>(units[i], 0, Addr(unit_vt)); Put<B>(units[i], 0x30, 1); Put<B>(units[i], 0xEC, 1);
            Put<U>(units[i], 0x34, 0x1B); Put<U>(units[i], 0x44, 7);
            Put<float>(units[i], 0x48, 4.0f * i); Put<float>(units[i], 0x4C, i == 5 ? 40.0f : 0.0f);
            Put<float>(units[i], 0x54, 2); Put<float>(units[i], 0x58, 0.75f);
            Put<U>(regions[i], 0, Addr(region_vt)); Put<U>(regions[i], 8, Addr(edges[i][0]));
            Put<U>(regions[i], 0x1C, Addr(eligible_vt)); Put<B>(regions[i], 0x20, 1);
            Put<U>(regions[i], 0x2C, high ? high_ids[i] : low_ids[i]); Put<float>(regions[i], 0x34, 1);
            Put<float>(regions[i], 0x3C, i == 5 ? -40.0f : 0.0f);
            const float cx = i == 5 ? 1000.0f : 4.0f * i;
            Put<float>(regions[i], 0x44, cx - 2); Put<float>(regions[i], 0x4C, -2);
            Put<float>(regions[i], 0x50, cx + 2); Put<float>(regions[i], 0x58, 2);
            const float points[4][2] = {{cx - 2, -2}, {cx - 2, 2}, {cx + 2, 2}, {cx + 2, -2}};
            for (U edge = 0; edge < 4; ++edge) {
                Put<U>(edges[i][edge], 0, Addr(edge_vt)); Put<U>(edges[i][edge], 8, Addr(edges[i][(edge + 1) % 4]));
                std::memcpy(edges[i][edge] + 0xC, points[edge], 8);
                Put<U>(edges[i][edge], 0x48, Addr(adjacency[i][edge]));
            }
        }
        const U forward[7] = {0, 1, 2, 3, 4, 5, 1};
        const U backward[7] = {4, 3, 2, 1, 0, 5, 1};
        for (U n = 0; n < 7; ++n) {
            const U i = (reverse ? backward : forward)[n];
            nodes[n] = {8, high ? high_ids[i] : low_ids[i], 0, Addr(units[i]), 0,
                n == 6 ? 0u : Addr(&nodes[n + 1])};
        }
        for (U& head : heads) head = Addr(nodes);
        // A cyclic FIFO graph has a duplicated incoming route. Native edge
        // eligibility chooses the actual pair; the tests never emulate a walk.
        for (U i = 0; i < 5; ++i) Adj(i, 2, i + 1, 0);
        for (U i = 1; i < 5; ++i) Adj(i, 0, i - 1, 2);
        Adj(0, 3, 1, 0);
    }
    void Adj(U from, U edge, U to, U opposite) {
        Put<U>(edges[from][edge], 0x44, 1);
        adjacency[from][edge][0] = Addr(regions[to]); adjacency[from][edge][1] = Addr(edges[to][opposite]);
    }
    void Bind(const Image& image) {
        unit_vt[0x14 / 4] = Addr(image.At(0x4470B0)); // original leaf: return ECX
        unit_vt[0x18 / 4] = depth_getter ? Addr(&DepthGetter)
            : Addr(image.At(nonnull_getter ? 0x4470B0 : 0x461180));
    }
    std::vector<U> UnitPointers() const {
        std::vector<U> result;
        for (U i = 0; i < 5; ++i) result.push_back(Addr(units[reverse ? 4 - i : i]));
        return result;
    }
    std::vector<U> RegionPointers() const {
        std::vector<U> result; for (U i = 0; i < 5; ++i) result.push_back(Addr(regions[i])); return result;
    }
};

U Address(const Image& image, bool emitted, U id, U va) {
    const U address = emitted ? clones.entries[id] : Addr(image.At(va));
    Require(address != 0, "actual query clone entry present"); return address;
}
Result RunRayBody(const Image& image, bool emitted, Fixture& f, bool outer_live) {
    ResetFp(); f.Bind(image);
    U out[4] = {0, 32, 0, 0}; B records[32][0x1C]{}; out[3] = Addr(records);
    Result result;
    const LONG entry_depth = query_depth;
    result.value = reinterpret_cast<Ray>(Address(image, emitted, KNTWR_CLONE_QUERY_ID, 0x6392C0))(
        f.grid, out, &f.ray, 0, 8, nullptr, 0, nullptr, 0, 0);
    Require(query_depth == entry_depth, "ray return balances its own depth without draining a live outer query");
    Require(out[2] <= 7, "bounded actual ray records");
    for (U i = 0; i < out[2]; ++i) {
        const U entry = Get<U>(records[i], 0);
        Require(entry >= Addr(f.nodes) && entry < Addr(f.nodes + 7) && (entry - Addr(f.nodes)) % sizeof(Entry) == 0,
            "ray result is an actual spatial-entry POINTER, not a cleared-list ID");
        result.entries.push_back(entry);
        // This is the native hit-record consumer contract: dereference entry+C,
        // do not turn the low-u16 bookkeeping vector into output identities.
        result.pointers.push_back(Get<U>(reinterpret_cast<void*>(static_cast<uintptr_t>(entry)), 0xC));
        for (U off = 4; off < 24; off += 4) result.bits.push_back(Get<U>(records[i], off));
        result.bits.push_back(Get<B>(records[i], 24));
    }
    if (!outer_live) image.Clean();
    return result;
}
Result RunRay(const Image& image, bool emitted, Fixture& f) { return RunRayBody(image, emitted, f, false); }
const Image* nested_image = nullptr;
Fixture* nested_fixture = nullptr;
bool nested_emitted = false;
U nested_calls = 0;
void __fastcall Neighbor(void* receiver, void*, void* token) {
    Require(token != nullptr && *static_cast<U*>(token) == 0x51A7, "native normal-query callback argument");
    Require(query_depth == callback_depth, "native normal callback outside clone retains whole-query depth");
    observed->pointers.push_back(Addr(receiver));
    if (nested_fixture && nested_calls == 0) {
        ++nested_calls;
        // 649560 remains live in its own bank while 6392C0 uses/clears another
        // bank containing exactly the same full serials.
        const U outer_count = Get<U>(nested_image->At(0x14DCC60), 0x200C);
        const U outer_word = Get<U>(nested_image->At(0x14DCC60), 0);
        Require(outer_count != 0, "outer native visited bank is live at callback");
        const Result inner = RunRayBody(*nested_image, nested_emitted, *nested_fixture, true);
        Require(query_depth == 1, "nested query returns to live outer native callback depth");
        Require(Get<U>(nested_image->At(0x14DCC60), 0x200C) == outer_count
            && Get<U>(nested_image->At(0x14DCC60), 0) == outer_word,
            "inner native clear leaves live outer-bank state unchanged");
        Require(inner.pointers == nested_fixture->UnitPointers(), "nested ray actual pointer set");
    }
}
Result RunNormal(const Image& image, bool emitted, Fixture& f) {
    ResetFp(); f.Bind(image); Result result; observed = &result;
    callback_depth = emitted ? 1 : 0;
    reinterpret_cast<void(__thiscall*)(void*, void*, void*)>(Address(image, emitted, KNTWR_CLONE_QUERY_649560, 0x649560))(
        f.owner, &f.token, f.normal_cells);
    observed = nullptr; image.Clean(); return result;
}
Result RunProjectile(const Image& image, bool emitted, Fixture& f) {
    ResetFp(); f.Bind(image); Result result; observed = &result;
    Put<float>(f.projectile, 0x38, 0); Put<float>(f.projectile, 0x3C, 30);
    reinterpret_cast<void(__thiscall*)(void*)>(Address(image, emitted, KNTWR_CLONE_QUERY_6F6620, 0x6F6620))(f.projectile);
    observed = nullptr; image.Clean(); return result;
}
Result RunFlood(const Image& image, bool emitted, Fixture& f) {
    ResetFp(); B out[0x44]{};
    const float obb[9] = {8, 0, 0, 44, 12, 1, 0, 0, 1};
    Result result;
    result.value = reinterpret_cast<B(__cdecl*)(void*, void*, const float*)>(
        Address(image, emitted, KNTWR_CLONE_QUERY_7F1ED0, 0x7F1ED0))(out, f.regions[0], obb);
    const U count = Get<U>(out, 0x2C); Require(count <= 6 && Get<U>(out, 0x38) == 0, "actual inline region result");
    for (U i = 0; i < count; ++i) result.pointers.push_back(Get<U>(out, 4 + 4 * i));
    image.Clean(); return result;
}
Result RunBox(const Image& image, bool emitted, Fixture& f, bool two_seeds = false) {
    ResetFp(); U data[32]{}, out[4] = {0, 32, 0, Addr(data)}; B seeds[0x44]{};
    Put<U>(seeds, 4, Addr(f.regions[0])); Put<U>(seeds, 0x2C, two_seeds ? 2 : 1);
    if (two_seeds) Put<U>(seeds, 8, Addr(f.regions[1]));
    const float box[4] = {-4, -4, 20, 4};
    reinterpret_cast<void(__cdecl*)(void*, void*, const float*)>(
        Address(image, emitted, KNTWR_CLONE_QUERY_804690, 0x804690))(out, seeds, box);
    Require(out[2] <= 6, "bounded native box result"); Result result;
    for (U i = 0; i < out[2]; ++i) result.pointers.push_back(data[i]);
    image.Clean(); return result;
}
Result RunPlanes(const Image& image, bool emitted, Fixture& f, U mask) {
    ResetFp(); U data[3][32]{};
    U planes[5] = {0, 0, 32, 0, Addr(data[0])};
    U boxes[4] = {0, 32, 0, Addr(data[1])}, extras[4] = {0, 32, 0, Addr(data[2])};
    U scratch[3] = {Addr(planes), Addr(boxes), Addr(extras)};
    Entry nodes[7]{}; U saved_heads[64]; std::memcpy(saved_heads, f.heads, sizeof saved_heads);
    for (U n = 0; n < 7; ++n) {
        const U i = n == 6 ? 1 : n;
        nodes[n] = {0x40, 0, 0, Addr(f.regions[i]), 0, n == 6 ? 0u : Addr(&nodes[n + 1])};
    }
    for (U& head : f.heads) head = Addr(nodes);
    Put<U>(f.agent, 0x10, Addr(f.regions[0]));
    Put<float>(f.agent, 0x48, 0); Put<float>(f.agent, 0x4C, 0); Put<float>(f.agent, 0x50, 0);
    const float box[4] = {-4, -4, 20, 4};
    reinterpret_cast<void(__thiscall*)(void*, void*, const float*, U)>(
        Address(image, emitted, KNTWR_CLONE_QUERY_801140, 0x801140))(f.agent, scratch, box, mask);
    Require(planes[3] <= 6 && boxes[2] == 0 && extras[2] == 0, "actual plane result triplet");
    Result result; for (U i = 0; i < planes[3]; ++i) result.pointers.push_back(data[0][i]);
    std::memcpy(f.heads, saved_heads, sizeof saved_heads); image.Clean(); return result;
}
Result RunBoxes(const Image& image, bool emitted, Fixture& f) {
    ResetFp(); U data[3][32]{};
    U planes[5] = {0, 0, 32, 0, Addr(data[0])};
    U boxes[4] = {0, 32, 0, Addr(data[1])}, extras[4] = {0, 32, 0, Addr(data[2])};
    U scratch[3] = {Addr(planes), Addr(boxes), Addr(extras)};
    B saved_regions[sizeof f.regions], eligibility[6][0x20]{};
    std::memcpy(saved_regions, f.regions, sizeof saved_regions);
    Entry nodes[7]{}; U saved_heads[64]; std::memcpy(saved_heads, f.heads, sizeof saved_heads);
    // Kind-20 uses a different actual identity offset (+34), bank and result
    // header from kind-40. Reuse stable object storage, not region semantics.
    for (U i = 0; i < 6; ++i) {
        Put<U>(eligibility[i], 0xC, Addr(f.eligible_vt)); Put<B>(eligibility[i], 0x10, 1);
        Put<U>(f.regions[i], 0x34, Get<U>(f.regions[i], 0x2C));
        Put<U>(f.regions[i], 0x3C, Addr(eligibility[i])); Put<B>(f.regions[i], 0x48, i == 5 ? 1 : 0);
    }
    for (U n = 0; n < 7; ++n) {
        const U i = n == 6 ? 1 : n;
        nodes[n] = {0x20, 0, 0, Addr(f.regions[i]), 0, n == 6 ? 0u : Addr(&nodes[n + 1])};
    }
    for (U& head : f.heads) head = Addr(nodes);
    const float box[4] = {-4, -4, 20, 4};
    reinterpret_cast<void(__thiscall*)(void*, void*, const float*, U)>(
        Address(image, emitted, KNTWR_CLONE_QUERY_801140, 0x801140))(f.agent, scratch, box, 4);
    Require(boxes[2] <= 6 && planes[3] == 0 && extras[2] == 0, "actual kind-20 result triplet");
    Result result; for (U i = 0; i < boxes[2]; ++i) result.pointers.push_back(data[1][i]);
    std::memcpy(f.heads, saved_heads, sizeof saved_heads);
    std::memcpy(f.regions, saved_regions, sizeof saved_regions);
    image.Clean(); return result;
}
Result RunOwner(const Image& image, bool emitted, Fixture& f) {
    ResetFp(); Result result; observed = &result;
    Put<U>(f.agent, 0x10, Addr(f.regions[0])); Put<B>(f.agent, 0xB4, 0); Put<B>(f.agent, 0xB5, 0);
    Put<float>(f.agent, 0x48, 15); Put<float>(f.agent, 0x4C, 0); Put<float>(f.agent, 0x50, 0);
    // Empty fallback candidate list: only the actual native four-hop edge walk
    // can reach region 4. A low16 alias of region 0 and 1 cannot be hidden by a
    // later broad-phase candidate scan.
    reinterpret_cast<void(__thiscall*)(void*, void*)>(Address(image, emitted, KNTWR_CLONE_QUERY_81AE40, 0x81AE40))(
        f.agent, f.env_scratch);
    result.pointers.push_back(Get<U>(f.agent, 0x10));
    result.bits = {Get<B>(f.agent, 0xB4), Get<B>(f.agent, 0xB5)};
    observed = nullptr; image.Clean(); return result;
}

using Runner = Result(*)(const Image&, bool, Fixture&);
Result Box(const Image& i, bool e, Fixture& f) { return RunBox(i, e, f); }
Result Planes(const Image& i, bool e, Fixture& f) { return RunPlanes(i, e, f, 1); }
Result PlaneFlood(const Image& i, bool e, Fixture& f) { return RunPlanes(i, e, f, 8); }
struct Case { const char* name; Runner run; bool units; };
const Case roots[] = {
    {"QUERY_ID 6392C0 real ray", &RunRay, true},
    {"QUERY_649560 normal neighbor callbacks", &RunNormal, true},
    {"QUERY_6F6620 radial projectile callbacks", &RunProjectile, true},
    {"QUERY_7F1ED0 oriented-region FIFO", &RunFlood, false},
    {"QUERY_801140 plane geometry", &Planes, false},
    {"QUERY_801140 kind-20 identity offset and rejection", &RunBoxes, false},
    {"QUERY_801140 bounded-region FIFO", &PlaneFlood, false},
    {"QUERY_804690 bounding-box FIFO", &Box, false},
    {"QUERY_81AE40 retained-owner traversal", &RunOwner, false}
};
void NativeGetterGeometry(const Image& patched, const Image& stock, bool high) {
    current = "QUERY_ID native virtual getter controls grazing geometry";
    Fixture f(high); f.nonnull_getter = true; f.ray.type = 1;
    for (U i = 0; i < 6; ++i) {
        Put<float>(f.units[i], 0x50, 1.5f);
        // This is deliberately contradictory to the actual virtual getter:
        // UNIT_HIT's ballistic-snapshot clone reads +60 instead of calling
        // vt+18. Native 4470B0 returns nonnull ECX, while this snapshot is zero.
        Put<U>(f.units[i], 0x60, 0);
    }
    // Selector 1 with a nonnull native getter expands radius .75 -> 2.
    // At z=1.5 the native 809620 capsule math hits, while either bypassing
    // the getter or misrouting to the snapshot-only UNIT_HIT loses all hits.
    const Result original = RunRay(stock, false, f);
    const Result actual = RunRay(patched, true, f);
    Require(actual.pointers == f.UnitPointers(), "native virtual getter expands grazing capsule radius");
    if (high) Require(original.pointers != actual.pointers, "grazing native old path still exposes full-ID alias");
    else Require(original == actual, "native nonnull-getter geometry bits equal untouched stock");
    Require(RunRay(patched, true, f) == actual, "native getter result repeats after visited reset");
    ++cases;
    current = "QUERY_ID changed native getter rejects identical grazing geometry";
    f.nonnull_getter = false;
    const Result rejected_original = RunRay(stock, false, f);
    const Result rejected_actual = RunRay(patched, true, f);
    Require(rejected_original.pointers.empty() && rejected_actual.pointers.empty(),
        "zero native getter leaves radius .75 and genuinely rejects grazing neighbors");
    Require(rejected_original == rejected_actual, "changed-getter native reject matches stock without stale geometry");
    ++cases;
}
void LowDomain(const Image& patched, const Image& stock) {
    B manager[0x200]{}; Put<U>(manager, 0x1F0, 65536); kntwr_query_identity::SetManager(manager);
    Require(!kntwr_query_identity::FullSerials(), "mode OFF lowdomain remains original");
    Fixture f(false);
    for (const auto& root : roots) {
        current = root.name;
        const Result original = root.run(stock, false, f);
        const Result emitted = root.run(patched, true, f);
        Require(emitted == original, "lowdomain emitted result/geometry/order/effects equal untouched stock");
        const std::vector<U> expected = root.run == &RunOwner ? std::vector<U>{Addr(f.regions[4])}
            : root.units ? f.UnitPointers() : f.RegionPointers();
        Require(original.pointers == expected, "stock geometry fixture is nonvacuous with literal expected pointers");
        ++cases;
    }
    NativeGetterGeometry(patched, stock, false);
    kntwr_query_identity::SetManager(nullptr);
}
void HighDomain(const Image& patched, const Image& stock) {
    // This isolated mode-ON fixture has no serialized None/order fields. The
    // production helper's agreed activation contract is manager.nextserial;
    // the launch/schema mode is tested by the separate integration oracle.
    B manager[0x200]{}; Put<U>(manager, 0x1F0, 120000); kntwr_query_identity::SetManager(manager);
    Require(kntwr_query_identity::FullSerials(), "mode ON highdomain helper active");
    Fixture f(true);
    for (const auto& root : roots) {
        current = root.name;
        const std::vector<U> expected = root.run == &RunOwner ? std::vector<U>{Addr(f.regions[4])}
            : root.units ? f.UnitPointers() : f.RegionPointers();
        // Sensitivity witness: execute the old native low16 code on precisely
        // this high-ID geometry. It must differ, not merely produce some hits.
        const Result old = root.run(stock, false, f);
        Require(old.pointers != expected, "old low16 alias path demonstrably loses a real neighbor");
        const Result first = root.run(patched, true, f);
        Require(first.pointers == expected, "full serials preserve literal ordered actual pointer set");
        const Result again = root.run(patched, true, f);
        Require(again == first, "native reset permits identical repeated full-ID query");
        ++cases;
    }
    current = "QUERY_804690 repeated seeds and FIFO read/write gates";
    Require(RunBox(patched, true, f, true).pointers == f.RegionPointers(), "seed 1 and 65537 both survive; traversal dedups actual repeats"); ++cases;
    current = "different physical query context reuses full serials";
    Fixture other(true, true);
    for (Runner root : {&RunRay, &RunNormal, &RunProjectile}) {
        const Result result = root(patched, true, other);
        Require(result.pointers == other.UnitPointers(), "second context reverse order and different pointers are retained");
        Require(root(patched, true, f).pointers == f.UnitPointers(), "return to first context after native reset");
        ++cases;
    }
    current = "nested normal-query callback with ray reset in another native bank";
    nested_image = &patched; nested_fixture = &other; nested_emitted = true; nested_calls = 0;
    other.depth_getter = true; depth_getter_calls = 0;
    Require(RunNormal(patched, true, f).pointers == f.UnitPointers(), "nested reset cannot clear or alias live outer neighbor visitation");
    Require(nested_calls == 1, "nested actual query callback exercised once");
    Require(depth_getter_calls != 0, "nested native geometry callback depth actually observed");
    other.depth_getter = false;
    nested_fixture = nullptr; nested_image = nullptr; ++cases;
    NativeGetterGeometry(patched, stock, true);
    kntwr_query_identity::SetManager(nullptr);
}

// Real 52EDB0: the first visit wins even if it failed the distance test.
// The next tick's managers still observe those visits before 551B46 clears.
struct TrackerFixture {
    U tracker[0x2034/4]{}, pair[3]{};
    H dirty[16]{};
    B actor[0x600]{}, other[0x200]{};
    void Visit(U serial, float x) {
        Put<U>(other,0x2C,serial);
        Put<float>(other,0x48,x);
        reinterpret_cast<void (__thiscall*)(void*,void*,void*)>(clones.entries[KNTWR_CLONE_QUERY_52EDB0])(
            tracker,actor,other);
    }
    static DWORD WINAPI Next(void* value) {
        auto& f=*static_cast<TrackerFixture*>(value);
        ResetFp();
        f.Visit(65537,0); f.Visit(65538,0); // repeat the close and the far visit at close range
        f.Visit(1,0); f.Visit(2,0);         // low aliases are distinct
        f.Visit(65539,0);
        return 0;
    }
    void Run(bool migrate) {
        Put<U>(tracker,4,1); Put<U>(tracker,12,Addr(pair));
        Put<U>(tracker,0x2028,16); Put<U>(tracker,0x2030,Addr(dirty));
        Put<U>(other,0x1F0,194); Put<U>(other,0x44,1);
        ResetFp();
        Visit(65537,0); Visit(65538,100);
        Require(pair[1]==1 && Get<U>(tracker,0x202C)==2,"both first visits recorded, only the close one counted");
        if (migrate) {
            HANDLE thread=CreateThread(nullptr,0,&Next,this,0,nullptr);
            Require(thread && WaitForSingleObject(thread,60000)==WAIT_OBJECT_0,"second tracker owner finished");
            CloseHandle(thread);
        } else Next(this);
        Visit(65539,0);
        Require(query_depth==0 && Get<U>(tracker,8)==1 && pair[0]==194 && pair[1]==4 &&
                Get<U>(tracker,0x202C)==5,"repeat visits never increment the unit pair, even after owner handoff");
    }
};
void BenchmarkBanks() {
    // Cost to bind every host once, separate from the row loop using its borrowed bank.
    constexpr U hosts=512, passes=2048;
    std::vector<TrackerFixture> fixture(hosts);
    kntwr_query_identity::Bank* bound[hosts];
    for (U i=0;i<hosts;++i) {
        fixture[i].Run(false);
        bound[i]=&kntwr_query_identity::OwnerBank(fixture[i].tracker+8);
    }
    LARGE_INTEGER frequency,start,end;
    QueryPerformanceFrequency(&frequency);
    double times[9]{};
    for (double& ns:times) {
        U matches=0;
        QueryPerformanceCounter(&start);
        for (U p=0;p<passes;++p)
            for (U i=0;i<hosts;++i)
                matches+=&kntwr_query_identity::OwnerBank(fixture[i].tracker+8)==bound[i];
        QueryPerformanceCounter(&end);
        Require(matches==passes*hosts,"registry returns the same bank as each mapped tracker");
        ns=(end.QuadPart-start.QuadPart)*1e9/frequency.QuadPart/(passes*hosts);
    }
    std::sort(times,times+9);
    std::printf("OwnerBank: median %.2f ns/lookup, %.2f us/%u hosts (9 x %u lookups)\n",
                times[4],times[4]*hosts/1000,hosts,passes*hosts);
}
void TrackerHandoff(const Image& image, bool bench) {
    current="52EDB0 owner migration, pending unit pairs and native clear";
    U manager[0x200/4]{}; Put<U>(manager,0x1F0,120000);
    kntwr_query_identity::SetManager(manager);
    TrackerFixture serial, moved;
    serial.Run(false); moved.Run(true);
    Require(!memcmp(serial.pair,moved.pair,sizeof serial.pair) && !memcmp(serial.dirty,moved.dirty,sizeof serial.dirty) &&
            !memcmp(serial.actor,moved.actor,sizeof serial.actor) && !memcmp(serial.tracker+8,moved.tracker+8,8192),
            "serial and migrated tracker bytes, dirty order, flags and pending unit pairs agree");
    U* bitmap=moved.tracker+8;
    reinterpret_cast<void (__thiscall*)(void*)>(image.At(0x542AA0))(bitmap);
    moved.Visit(65537,0);
    Require(moved.pair[1]==5 && Get<U>(moved.tracker,0x202C)==1 && !kntwr_query_seen(bitmap,1,0),
            "native reset begins a new visit lifetime across all aliases");
    kntwr_query_identity::Release(bitmap);
    Require(!kntwr_query_seen(bitmap,65537,0) && kntwr_query_seen(bitmap,1,0),
            "recycled address reseeds its new page zero, not the released tracker's high page");
    if (bench) BenchmarkBanks();
    kntwr_query_identity::Stop();
    ++cases;
}

namespace bank_boundary {
constexpr U kMain = 600, kWorker = 300, kWorkers = 2, kTotal = kMain + kWorker * kWorkers, kWords = 2048;
std::vector<U> storage;
U* Bm(U i) { return storage.data() + static_cast<size_t>(i) * kWords; }
void NativeSet(U* bm, U serial) { bm[(serial & 0xFFFFu) >> 5] |= 1u << (serial & 31u); }
void NativeClear(U* bm, U serial) { bm[(serial & 0xFFFFu) >> 5] &= ~(1u << (serial & 31u)); }
U Peek(U* bm, U serial) { return kntwr_query_seen(bm, serial, 0); }
// Query-consumer contract: Seen(mark=1), then the native dedup write for a first visit.
U Visit(U* bm, U serial) {
    const U seen = kntwr_query_seen(bm, serial, 1);
    if (!seen) NativeSet(bm, serial);
    return seen;
}
// Disjoint low-u16 ranges per role; every bank owns one serial of each role.
U PreId(U i) { return 3000 + i; }                        // native page-zero bit set before first Seen
U QId(U i) { return 5000 + i; }                          // second preexisting page-zero bit
U UId(U i) { return ((1 + i % 5) << 16) | (10000 + i); } // high-page identity marked by Visit
U LId(U i) { return 20000 + i; }                         // reset-lifetime identity

void Prepare(U first, U count) {
    for (U i = first; i < first + count; ++i) { NativeSet(Bm(i), PreId(i)); NativeSet(Bm(i), QId(i)); }
}
// First Seen on a bank copies native page zero; a different high page with the same low alias is not seen.
void Create(U first, U count) {
    for (U i = first; i < first + count; ++i) {
        Require(Peek(Bm(i), PreId(i)) == 1, "preexisting native page-zero bit survives first bank creation");
        Require(Peek(Bm(i), QId(i)) == 1, "second preexisting page-zero bit survives first bank creation");
        Require(Peek(Bm(i), (1u << 16) | PreId(i)) == 0, "same low alias in another high page is not seen");
    }
}
void Cross(U first, U count) {
    for (U i = first; i < first + count; ++i) {
        for (U j = first; j < first + count; ++j) {
            Require((Peek(Bm(j), UId(i)) == 1) == (i == j), "bitmap banks never alias another bitmap's marks");
            Require((Peek(Bm(j), PreId(i)) == 1) == (i == j), "preexisting page-zero bits never alias another bitmap");
        }
        Require(Peek(Bm(i), (7u << 16) | (UId(i) & 0xFFFFu)) == 0, "unmarked high page with a marked low alias");
        Require(Peek(Bm(i), UId(i)) == 1, "own mark remains after every other bank was created and queried");
    }
}
void Marks(U first, U count) {
    for (U i = first; i < first + count; ++i) Require(Visit(Bm(i), UId(i)) == 0, "first visit of a high identity is unseen");
}
// A fresh generation: stale marks are gone, native page-zero bits are re-read, and Seen still works.
void FreshGeneration(U first, U count) {
    for (U i = first; i < first + count; ++i) {
        Require(Peek(Bm(i), UId(i)) == 0 && Peek(Bm(i), UId(i)) == 0, "Stop discards marks and unmarked Seen stays unmarked");
        Require(Peek(Bm(i), PreId(i)) == 1 && Peek(Bm(i), QId(i)) == 1, "new generation copies native page-zero bits");
    }
    Marks(first, count);
    Cross(first, count);
}
// Stock 542AA0 clears one low bit; the next zero-bit visit starts a fresh lifetime for ALL high pages.
void ResetLifetime(U first, U count) {
    static const U highs[] = {0, 1, 2, 5, 0xFFFF};
    for (U i = first; i < first + count; ++i) {
        U* bm = Bm(i);
        const U l = LId(i), neighbor = l ^ 1u, otherWord = l + 32;
        for (U h : highs) Require(Visit(bm, (h << 16) | l) == 0, "first visit per high page is unseen");
        for (U h : highs) Require(Visit(bm, (h << 16) | l) == 1, "second visit per high page is seen");
        Require(Visit(bm, neighbor) == 0 && Visit(bm, (2u << 16) | neighbor) == 0, "same-word alias marks");
        Require(Visit(bm, (1u << 16) | otherWord) == 0 && Visit(bm, (0xFFFFu << 16) | otherWord) == 0, "other-word marks");
        NativeClear(bm, l);
        Require(Visit(bm, (2u << 16) | l) == 0, "native clear starts a fresh lifetime for the marked page");
        for (U h : {0u, 1u, 5u, 0xFFFFu})
            Require(Peek(bm, (h << 16) | l) == 0, "native clear reset every other high page of that low alias");
        Require(Peek(bm, (2u << 16) | l) == 1, "re-marked page is seen after the reset");
        Require(Peek(bm, neighbor) == 1 && Peek(bm, (2u << 16) | neighbor) == 1, "native clear leaves adjacent-bit aliases");
        Require(Peek(bm, (1u << 16) | otherWord) == 1 && Peek(bm, (0xFFFFu << 16) | otherWord) == 1,
            "native clear leaves other-word marks");
        Require(Peek(bm, (3u << 16) | l) == 0, "never-marked page is not seen");
        // A copied page-zero bit follows the native bit: clear, then that identity is a fresh lifetime.
        NativeClear(bm, QId(i));
        Require(Peek(bm, QId(i)) == 0, "native clear resets a preexisting copied page-zero bit");
        Require(Peek(bm, PreId(i)) == 1, "other preexisting page-zero bit is unchanged by the reset");
        NativeSet(bm, QId(i)); // restore the native bit so a later generation copies it as page-zero state
    }
}

struct Worker {
    U first, count; HANDLE ready, go;
};
struct Probe { U* bm; U serial; U peek, visited, after; };
DWORD WINAPI ProbeMain(void* context) {
    Probe& p = *static_cast<Probe*>(context);
    p.peek = Peek(p.bm, p.serial); p.visited = Visit(p.bm, p.serial); p.after = Peek(p.bm, p.serial);
    return 0;
}
DWORD WINAPI WorkerMain(void* context) {
    Worker& w = *static_cast<Worker*>(context);
    Prepare(w.first, w.count); Create(w.first, w.count); Marks(w.first, w.count); Cross(w.first, w.count);
    SetEvent(w.ready);                                // alive but quiescent while Stop executes
    Require(WaitForSingleObject(w.go, 60000) == WAIT_OBJECT_0, "worker released after Stop");
    FreshGeneration(w.first, w.count);
    return 0;
}

void Run() {
    kntwr_query_identity::Stop();                     // quiescent: nothing else touches Seen here
    storage.assign(static_cast<size_t>(kTotal) * kWords, 0);
    current = "query bank lookup: >256 bitmaps, preexisting bits, resets";
    Worker workers[kWorkers]{};
    HANDLE threads[kWorkers]{};
    for (U t = 0; t < kWorkers; ++t) {
        workers[t] = {kMain + t * kWorker, kWorker, CreateEventW(nullptr, TRUE, FALSE, nullptr),
            CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        Require(workers[t].ready && workers[t].go, "worker events");
        threads[t] = CreateThread(nullptr, 0, &WorkerMain, &workers[t], 0, nullptr);
        Require(threads[t] != nullptr, "worker thread created");
    }
    Prepare(0, kMain); Create(0, kMain); Marks(0, kMain); Cross(0, kMain);
    ResetLifetime(0, kMain); ++cases;
    // Populate disjoint bitmaps concurrently, then join before changing owners.
    for (U t = 0; t < kWorkers; ++t)
        Require(WaitForSingleObject(workers[t].ready, 60000) == WAIT_OBJECT_0, "worker populated its banks");
    current = "query bank lookup: Stop with alive callers then reuse";
    kntwr_query_identity::Stop();
    FreshGeneration(0, kMain); ++cases;               // same alive caller thread, same bitmap addresses
    for (U t = 0; t < kWorkers; ++t) SetEvent(workers[t].go);
    Require(WaitForMultipleObjects(kWorkers, threads, TRUE, 60000) == WAIT_OBJECT_0, "workers finished");
    for (HANDLE h : threads) CloseHandle(h);
    for (const Worker& w : workers) { CloseHandle(w.ready); CloseHandle(w.go); }
    current = "query bank lookup: bitmap ownership follows the simulation, not the thread";
    for (U i = kMain; i < kTotal; ++i) {
        Require(Peek(Bm(i), UId(i)) == 1, "worker's high-page marks are visible to the next owner");
        Require(Peek(Bm(i), PreId(i)) == 1, "native page-zero bit is visible to every thread");
    }
    // And the reverse, with a live thread created after main's marks on the same bitmap address.
    Probe probe{Bm(0), (9u << 16) | LId(0), 0, 0, 0};
    Require(Visit(probe.bm, probe.serial) == 0 && Peek(probe.bm, probe.serial) == 1, "main marks its own bank");
    HANDLE other = CreateThread(nullptr, 0, &ProbeMain, &probe, 0, nullptr);
    Require(other != nullptr && WaitForSingleObject(other, 60000) == WAIT_OBJECT_0, "probe thread joined");
    CloseHandle(other);
    Require(probe.peek == 1 && probe.visited == 1 && probe.after == 1, "second owner sees the first owner's mark");
    Require(Peek(probe.bm, probe.serial) == 1, "handoff preserves the original mark");
    for (U i=0;i<kTotal;i+=2) kntwr_query_identity::Release(Bm(i));
    for (U i=0;i<kTotal;++i)
        Require(Peek(Bm(i), UId(i)) == (i&1), "retirement drops only the recycled bitmap's marks");
    ++cases;
    // Two Stops with no query between them, then reuse again with the same thread and bitmaps.
    current = "query bank lookup: repeated generations";
    kntwr_query_identity::Stop(); kntwr_query_identity::Stop();
    FreshGeneration(0, kMain); ++cases;
    kntwr_query_identity::Stop();
    storage.clear(); storage.shrink_to_fit();
}
} // namespace bank_boundary
} // namespace

int main(int argc, char** argv) {
    Require(argc == 3 || (argc==4 && !std::strcmp(argv[3],"--bench-banks")),
            "usage: native_query_identity_oracle <approved-patched.exe> <approved-stock.exe> [--bench-banks]");
    Image patched, stock;
    patched.Map(argv[1], "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4");
    stock.Map(argv[2], "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054");
    Emit(patched);
    LowDomain(patched, stock);
    HighDomain(patched, stock);
    TrackerHandoff(patched,argc==4);
    bank_boundary::Run();
    kntwr_query_identity::Stop();
    if (clones.allocation) VirtualFree(clones.allocation, 0, MEM_RELEASE);
    std::printf("PASS native_query_identity_oracle: %u actual emitted-root cases; stock lowdomain equivalence; "
        "full pointer identities 1/65535/65536/65537/119999; native geometry, order, reset, contexts and nested banks; "
        "52EDB0 owner migration, native-bit/high-page resets, bitmap release and Stop reuse\n", cases);
    return 0;
}
