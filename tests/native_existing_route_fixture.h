#pragma once
#define NOMINMAX
#include "support/native_image_relocation.h"
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdlib>
#include <new>
#include <array>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

extern "C" DWORD _tls_index;

namespace {

using U = uint32_t;
using B = uint8_t;
using W16 = uint16_t;

static B* image = nullptr;
static uintptr_t delta = 0;

inline void* At(U va) {
    return image + (va - 0x400000);
}

inline U A(const void* ptr) {
    return static_cast<U>(reinterpret_cast<uintptr_t>(ptr));
}

template <typename T>
inline T Get(const void* base, size_t offset) {
    T val{};
    std::memcpy(&val, static_cast<const B*>(base) + offset, sizeof(T));
    return val;
}

template <typename T>
inline void Put(void* base, size_t offset, const T& val) {
    std::memcpy(static_cast<B*>(base) + offset, &val, sizeof(T));
}

struct FpState {
    W16 x87_cw;
    W16 x87_sw;
    B x87_tag;
    U mxcsr;
};

inline FpState CaptureFp() {
    alignas(16) B snapshot[512];
    __asm {
        lea eax, snapshot
        fxsave [eax]
    }
    FpState s{};
    s.x87_cw = Get<W16>(snapshot, 0);
    s.x87_sw = Get<W16>(snapshot, 2);
    s.x87_tag = snapshot[4];
    s.mxcsr = Get<U>(snapshot, 24);
    return s;
}

inline void ResetFp() {
    __asm {
        fninit
        push 0x27F
        fldcw [esp]
        add esp, 4
    }
    _mm_setcsr(0x1F80);
}

inline void CompareFp(const FpState& expected, const FpState& actual, const char* label) {
    if (expected.x87_cw != actual.x87_cw || expected.x87_sw != actual.x87_sw ||
        expected.x87_tag != actual.x87_tag || expected.mxcsr != actual.mxcsr) {
        std::cerr << "[FAIL] FP mismatch in " << label
                  << ": CW exp=0x" << std::hex << expected.x87_cw
                  << " act=0x" << actual.x87_cw
                  << " SW exp=0x" << expected.x87_sw << " act=0x" << actual.x87_sw
                  << " TAG exp=0x" << static_cast<U>(expected.x87_tag)
                  << " act=0x" << static_cast<U>(actual.x87_tag)
                  << " MXCSR exp=0x" << expected.mxcsr
                  << " act=0x" << actual.mxcsr << std::dec << "\n";
        std::exit(1);
    }
}

void CompareBytes(const void* exp, const void* act, size_t size, const char* label) {
    const B* e = static_cast<const B*>(exp);
    const B* a = static_cast<const B*>(act);
    for (size_t i = 0; i < size; ++i) {
        if (e[i] != a[i]) {
            std::cerr << "[FAIL] Mismatch in " << label << " at offset 0x"
                      << std::hex << i << ": expected 0x" << static_cast<int>(e[i])
                      << " actual 0x" << static_cast<int>(a[i]) << std::dec << "\n";
            std::exit(1);
        }
    }
}

void Map(const char* path, const char* expectedImage = "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") {
    FILE* f = std::fopen(path, "rb");
    if (!f) {
        std::cerr << "[FAIL] Failed to open image at " << path << "\n";
        std::exit(1);
    }
    std::fseek(f, 0, SEEK_END);
    const long size = std::ftell(f);
    std::rewind(f);
    if (size <= 0 || size > 256 * 1024 * 1024) {
        std::cerr << "[FAIL] Invalid image file size\n";
        std::exit(1);
    }
    std::vector<B> bytes(static_cast<size_t>(size));
    if (std::fread(bytes.data(), 1, bytes.size(), f) != bytes.size()) {
        std::cerr << "[FAIL] Failed to read complete image\n";
        std::exit(1);
    }
    std::fclose(f);

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        std::cerr << "[FAIL] BCryptOpenAlgorithmProvider failed\n";
        std::exit(1);
    }

    B imageHash[32];
    if (BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), imageHash, 32) != 0) {
        std::cerr << "[FAIL] BCryptHash failed for image\n";
        std::exit(1);
    }

    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", imageHash[i]);
    if (std::strcmp(hex, expectedImage) != 0) {
        std::cerr << "[FAIL] Unsupported oracle image SHA-256: " << hex << "\n";
        std::exit(1);
    }

    // Verify raw un-relocated 2236-byte target step span from .text section (raw offset 0x26C200)
    BCRYPT_HASH_HANDLE stepHash = nullptr;
    if (BCryptCreateHash(alg, &stepHash, nullptr, 0, nullptr, 0, 0) != 0) {
        std::cerr << "[FAIL] BCryptCreateHash failed\n";
        std::exit(1);
    }
    if (BCryptHashData(stepHash, const_cast<UCHAR*>(bytes.data() + 0x26C200), 2236, 0) != 0) {
        std::cerr << "[FAIL] BCryptHashData failed for step span\n";
        std::exit(1);
    }
    B stepDigest[32];
    if (BCryptFinishHash(stepHash, stepDigest, sizeof(stepDigest), 0) != 0) {
        std::cerr << "[FAIL] BCryptFinishHash failed for step span\n";
        std::exit(1);
    }
    BCryptDestroyHash(stepHash);
    BCryptCloseAlgorithmProvider(alg, 0);

    const B expectedStepHash[32] = {
        0x84, 0xa2, 0x91, 0x21, 0x80, 0x8e, 0xfb, 0x0c,
        0x35, 0x87, 0xe9, 0x3d, 0x22, 0x2b, 0x15, 0x5f,
        0x81, 0x3d, 0x12, 0xac, 0x81, 0x67, 0x43, 0x73,
        0xc9, 0x36, 0xc8, 0xa5, 0xda, 0x08, 0xf8, 0xf8
    };

    if (std::memcmp(stepDigest, expectedStepHash, sizeof(stepDigest)) != 0) {
        std::cerr << "[FAIL] 0x66CE00 un-relocated 2236-byte span SHA-256 does not match authority\n";
        std::exit(1);
    }
    std::cout << "[PASS] 0x66CE00 2236-byte raw span pinned against stock SHA-256 authority\n";

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    if (nt->OptionalHeader.ImageBase != 0x400000) {
        std::cerr << "[FAIL] Expected image base 0x400000\n";
        std::exit(1);
    }

    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
                                         MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!image) {
        std::cerr << "[FAIL] VirtualAlloc failed for image\n";
        std::exit(1);
    }
    delta = A(image) - 0x400000;

    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    (std::min)(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    }

    if (!RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
                             reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta)) {
        std::cerr << "[FAIL] RelocateNativeImage failed\n";
        std::exit(1);
    }

    Put(At(0x1841BB8), 0, static_cast<U>(_tls_index));
}

struct Shared {
    std::array<B, 0x28200> root{};
    std::array<B, 0x2C> environment{};
    std::array<B, 0x1000> model{};
    std::array<B, 0x100> terrain{};
    float terrainData[32]{};
    std::array<B, 0x40> query{};
    std::array<B, 0x40> collisionGrid{};
    std::array<B, 0x54> emptyRegions{};
    std::array<B, 0x10> boundsOwner{};
    std::array<B, 0x84> boundsBuffer{};
    std::array<B, 0x2800> manager{};
    std::array<B, 0x100> state{};
    std::array<B, 0x100> stateTable{};
    std::array<B, 0x100> stateEntry{};
    std::array<B, 0x100> animationOwner{};
    std::array<B, 0x1000> animation{};
    std::array<B, 0x1000> warmStats{};
    std::array<B, 0x1000> warmClasses{};
    std::array<U, 1> warmClassPointers{};
    std::array<B, 0x24> warmClassRow{};
    std::array<B, 0x1000> group{};
    std::array<B, 0x600> followerData{};
    std::array<B, 0x40> followerObject{};
    std::array<U, 0x20> followerVt{};
    std::array<B, 0x100> clip{};
    std::array<B, 0x100> clipData{};
    std::array<std::array<B, 0x18>, 2> motionKeys{};
    std::array<U, 2> motionKeyPointers{};
    B grid[0x50]{}, field[0x28]{}, surface[0x20]{}, stats[0x100]{}, modifier[0x14]{};
    B speed[0x24]{}, subject[0x8C]{}, db[0x30]{}, rows[0x840]{}, slot[8]{};
    U surfaces[25]{}, cells[256]{}, slots[0x360]{}, animations[5]{};
    float samples[512]{};

    Shared() {
        Put(root.data(), 0x08, A(model.data()));
        Put(root.data(), 0x2804C, A(animationOwner.data()));
        Put(root.data(), 0x281AC, A(environment.data()));

        Put(model.data(), 0x00, A(root.data()));
        Put(model.data(), 0x58, 100);
        Put(model.data(), 0x64, A(terrain.data()));
        Put(model.data(), 0xB0, A(manager.data()));
        Put(model.data(), 0xB4, A(query.data()));
        Put(model.data(), 0xB8, A(collisionGrid.data()));
        Put(collisionGrid.data(), 0x38, A(boundsOwner.data()));
        Put(collisionGrid.data(), 0x3C, A(emptyRegions.data()));
        Put(boundsOwner.data(), 0x08, A(boundsBuffer.data()));
        Put(boundsBuffer.data(), 0x74, 1000.0f);
        Put(boundsBuffer.data(), 0x78, 1000.0f);
        Put(boundsBuffer.data(), 0x7C, 1001.0f);
        Put(boundsBuffer.data(), 0x80, 1001.0f);

        Put(terrain.data(), 0x00, A(terrainData));
        Put(terrain.data(), 0x08, static_cast<U>(1));
        Put(terrain.data(), 0x10, static_cast<U>(1));
        Put(terrain.data(), 0x14, static_cast<U>(1));
        Put(terrain.data(), 0x1C, 1.0f);
        Put(terrain.data(), 0x20, 1.0f);
        Put(terrain.data(), 0x24, 1.0f);

        Put(query.data(), 0x00, A(root.data()));

        Put(manager.data(), 0x198, A(state.data()));
        Put(state.data(), 0x10, A(stateTable.data()));
        Put(stateTable.data(), 0x00, A(stateEntry.data()));
        Put(stateEntry.data(), 0x10, 1);

        Put(animationOwner.data(), 0x10, A(animation.data()));
        Put(animation.data(), 0x6C0, A(warmStats.data()));
        Put(animation.data(), 0x2C0, A(warmClasses.data()));
        Put(warmClasses.data(), 0x0C, static_cast<U>(warmClassPointers.size()));
        Put(warmClasses.data(), 0x10, A(warmClassPointers.data()));
        warmClassPointers[0] = A(warmClassRow.data());
        Put(warmClassRow.data(), 0x20, static_cast<U>(3));

        for (size_t i = 0; i < warmStats.size(); i += 4) Put(warmStats.data(), i, 4);
        Put(warmStats.data(), 0x850 + 0x5C, 0);
        Put(warmStats.data(), 0xA90 + 0x5C, 100000);

        Put(group.data(), 0xC00, A(root.data()));
        Put(group.data(), 0x14, A(root.data()));
        Put(group.data(), 0xADC, A(followerData.data()));
        Put(followerData.data(), 0x420, A(followerObject.data()));
        Put(followerObject.data(), 0, A(followerVt.data()));

        Put(clip.data(), 0x44, A(clipData.data()));
        Put(clip.data(), 0x50, 100);

        Put(clipData.data(), 0x48, 1.0f);
        Put(clipData.data(), 0x88, static_cast<U>(2));
        Put(clipData.data(), 0x8C, A(motionKeyPointers.data()));
        for (U i = 0; i != 2; ++i) {
            motionKeyPointers[i] = A(motionKeys[i].data());
            Put(motionKeys[i].data(), 0x0C, 1.0f + 2.0f * i);
            Put(motionKeys[i].data(), 0x10, 0.0f);
            Put(motionKeys[i].data(), 0x14, 2.0f + 2.0f * i);
        }
        Put(clipData.data(), 0x4C, 0.5f);

        Put(group.data(), 0x2C, A(stats)); Put<B>(group.data(), 0xDA4, 1);
        Put(stats, 0xE4, A(modifier)); Put(modifier, 0x10, 1.0f);
        Put(speed, 0x20, 2.5f); Put(subject, 0x88, 73u);
        Put(model.data(), 0x9C, A(field)); Put(model.data(), 0xA0, A(grid));
        Put(model.data(), 0x8C, 64.0f); Put(model.data(), 0x90, 64.0f);
        for (B* p : {grid, field}) {
            Put(p, 8, 4u); Put(p, 0x14, 15u); Put(p, 0x20, 4.0f); Put(p, 0x24, 0.25f);
        }
        Put(field, 0, A(samples)); Put(grid, 0, A(cells)); Put(grid, 0x48, A(surfaces));
        Put(surface, 0x14, 1.0f); Put(surface, 0x18, 1.0f);
        for (auto& x : surfaces) x = A(surface);
        for (U i = 0; i < 256; ++i) {
            cells[i] = i % 7;
            samples[2*i] = 4.0f + (i % 16) * 0.03125f + (i / 16) * 0.015625f;
        }
        Put(db, 0x2C, A(rows)); Put(slot, 0, 2u); Put(slot, 4, A(clip.data()));
        for (U i = 0; i < sizeof(rows); i += 0x18) {
            Put(rows, i, A(clip.data())); Put(rows, i + 0x14, 1u);
        }
        for (auto& x : slots) x = A(slot);
        animations[0] = A(db); animations[4] = A(slots);
    }
};
Shared* world;
U imageSize;
const char* phase = "setup";

LONG WINAPI Fault(EXCEPTION_POINTERS* ep) {
    const auto& e = *ep->ExceptionRecord;
    if (e.ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    U target = e.ExceptionInformation[1], pc = A(e.ExceptionAddress);
    std::fprintf(stderr, "FATAL phase=%s thread=%lu pc=%08X nativeVA=%08X access=%u target=%08X imageVA=%08X sharedOffset=%08X\n",
        phase, GetCurrentThreadId(), pc, pc - A(image) < imageSize ? pc - delta : 0,
        U(e.ExceptionInformation[0]), target, target - A(image) < imageSize ? target - delta : 0,
        target - A(world) < sizeof(Shared) ? target - A(world) : ~0u);
    std::fflush(stderr);
    TerminateProcess(GetCurrentProcess(), 3); // Never replay a partly executed action.
    return EXCEPTION_CONTINUE_SEARCH;
}

void Seal(const char* table) {
    // Map authenticates the entire pre-relocation PE (tables and every callee) and 66CE00 separately.
    const auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    imageSize = reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew)->OptionalHeader.SizeOfImage;
    FILE* f = std::fopen(table, "rb"); assert(f);
    auto* headings = static_cast<B*>(At(0x176CFF8));
    constexpr U bytes = 65536 * 8;
    assert(std::fread(headings, 1, bytes, f) == bytes && std::fgetc(f) == EOF); std::fclose(f);
    B hash[32]; char hex[65]; BCRYPT_ALG_HANDLE alg{};
    assert(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0));
    assert(!BCryptHash(alg, nullptr, 0, headings, bytes, hash, sizeof(hash)));
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2*i, 3, "%02x", hash[i]);
    assert(!std::strcmp(hex, "405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581"));
    const U bindings[][3] = {
        {0x1333714,0x0C,0x66CE00}, {0x1333714,0x84,0x659220}, {0x1333714,0xA8,0x461180},
        {0x1333714,0x28,0x6387D0}, {0x1333714,0x30,0x663FF0},
        {0x1347B70,0xA8,0x4470B0}, {0x1347B70,0x1B0,0x4CDC90},
        {0x1333714,0xE8,0x462CB0}, {0x1333714,0xEC,0x462CB0}, {0x1333714,0xF0,0x462CB0},
        {0x1333714,0x108,0x670F40}, {0x1333714,0x1A4,0x6543D0}, {0x1348B44,8,0x819310},
        {0x1348B44,0x18,0x462CB0}, {0x1348B44,0x20,0x462CB0}, {0x13338C4,4,0x5562A0}
    };
    for (auto& s : bindings) assert(Get<U>(At(s[0]), s[1]) == A(At(s[2])));
    assert(!std::memcmp(At(0x66D43D), "\xFF\x90\x08\x01\x00\x00", 6)); // 670F40
    assert(!std::memcmp(At(0x66D4FD), "\xE8\xFE\x58\xF9\xFF", 5));     // 602E00
    assert(!std::memcmp(At(0x639200), "\x56\x8B\xF1\x0F\x57\xC0\x0F\x2F\x46\x4C\x72\x33", 12));
    for (U i = 0; i < 13; ++i) assert(Get<U>(At(0x1454168), i*4) == A(At(0x1346994 + i*0x14)));
    auto* memory = VirtualAlloc(nullptr, sizeof(Shared), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    assert(memory); world = new(memory) Shared;
    // Only these immutable fixture-owned roots are accepted; no gameplay object lookup.
    assert(Get<U>(world->animation.data(), 0x6C0) == A(world->warmStats.data()));
    assert(Get<U>(world->animation.data(), 0x2C0) == A(world->warmClasses.data()));
    assert(Get<U>(world->warmClasses.data(), 0x0C) == 1 && world->warmClassPointers[0] == A(world->warmClassRow.data()));
    assert(!Get<U>(world->manager.data(), 0x14) && !Get<U>(world->group.data(), 0xDB8));
    assert(Get<U>(world->group.data(), 0xADC) == A(world->followerData.data()) &&
           !Get<U>(world->followerData.data(), 0x460));
    assert(Get<U>(world->root.data(), 8) == A(world->model.data()) &&
           Get<U>(world->model.data(), 0) == A(world->root.data()) &&
           Get<U>(world->model.data(), 0x64) == A(world->terrain.data()) &&
           Get<U>(world->root.data(), 0x281AC) == A(world->environment.data()));
    assert(!Get<B>(world->group.data(), 0xD9D) && Get<B>(world->group.data(), 0xDA4) == 1);
    assert(!Get<B>(world->group.data(), 0xD48) && !Get<U>(world->group.data(), 0xC70));
    DWORD old;
    assert(VirtualProtect(world, sizeof(Shared), PAGE_READONLY, &old));
    assert(VirtualProtect(image, imageSize, PAGE_EXECUTE_READ, &old));
    assert(FlushInstructionCache(GetCurrentProcess(), image, imageSize));
}

struct alignas(U) Actor { B a[0x700], timer[0x40]; };
constexpr U poison = 0xBAD005F8;
void Init(Actor& row, U id, bool unsupported = false) {
    std::memset(&row, 0, sizeof(row));
    auto& w = *world; auto* a = row.a;
    Put(a, 0, A(At(0x1333714))); Put(a, 0x28, A(w.root.data())); Put(a, 0x2C, id + 1);
    Put(a, 0x34, 0x401u); Put(a, 0x38, 0x800u);
    const float x = 10.25f + (id % 7) * 0.125f;
    Put(a, 0x48, x); Put(a, 0x4C, 4.5f); Put(a, 0x50, 12.75f); Put(a, 0x58, 2.0f);
    Put<W16>(a, 0x64, static_cast<W16>(0x80 + id)); Put(a, 0x6C, 0.75f); Put<B>(a, 0xEC, 1);
    Put(a, 0xF4, A(At(0x13338C4))); Put(a, 0xF8, A(At(0x1454168)));
    Put(a, 0x100, 0.5f); Put(a, 0x138, 50.0f); Put(a, 0x158, 0.25f); Put(a, 0x15C, 1.0f);
    Put(a, 0x19C, id % 7); Put(a, 0x1A4, 0.75f); Put(a, 0x1B8, 1u); Put(a, 0x1D8, 4u);
    Put(a, 0x1E8, A(w.speed)); Put(a, 0x1F0, A(w.group.data())); Put(a, 0x218, A(w.animations));
    Put(a, 0x220, U(unsupported)); Put(a, 0x228, A(a)); Put(a, 0x2C8, A(w.root.data()));
    B descriptor[0x2A]{}; Put(descriptor, 0x18, 4u);
    reinterpret_cast<void*(__thiscall*)(void*,void*,void*)>(At(0x7E2C80))(a+0x22C, a+0x228, descriptor);
    Put<B>(a, 0x23C, 1); Put<B>(a, 0x618, 1);
    Put(a, 0x390, 4 + (id & 1));
    Put(a, 0x3AC, A(w.subject)); Put(a, 0x3BC, 1u); Put(a, 0x3D0, 73u); Put(a, 0x3E0, 1u);
    for (U p : {0x3F4u, 0x424u}) {
        Put(a, p, x+2.5f); Put(a, p+4, 4.5f); Put(a, p+8, 11.25f); Put<W16>(a, p+12, 0x1200);
    }
    Put(a, 0x40C, 3.0f); Put(a, 0x410, 5.0f); Put<B>(a, 0x414, 1); Put(a, 0x438, 0x11u);
    Put(a, 0x4F4, 100.0f); Put(a, 0x514, A(w.warmStats.data())); Put(a, 0x518, A(row.timer));
    Put(a, 0x5F8, poison); Put<B>(a, 0x61C, 0xDD);
    Put(row.timer, 0, A(At(0x132B308))); Put(row.timer, 4, A(w.root.data()));
    Put(row.timer, 8, 20.0f); Put(row.timer, 12, 21.0f);
    Put(row.timer, 0x14, 0.25f); Put(row.timer, 0x1C, 0.125f);
}

} // namespace
