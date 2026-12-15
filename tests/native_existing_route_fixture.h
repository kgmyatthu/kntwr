#pragma once
#define main static unused_hot_step_oracle_main
#include "native_brain_hot_step_oracle.cpp"
#undef main
#include <algorithm>
#include <new>


namespace {
struct Shared : World {
    B grid[0x50]{}, field[0x28]{}, surface[0x20]{}, stats[0x100]{}, modifier[0x14]{};
    B speed[0x24]{}, subject[0x8C]{}, db[0x30]{}, rows[0x840]{}, slot[8]{};
    U surfaces[25]{}, cells[256]{}, slots[0x360]{}, animations[5]{};
    float samples[512]{};

    Shared() {
        // Never call InitFixture (VirtualA8/E8/EC/F0/108/1A8 hooks). Remove World's
        // FollowerResult, HolderVirtual18, VirtualKind, MountedF0 and dummy node methods.
        followerVt.fill(0); holderVt.fill(0); relatedVt.fill(0); mountedVt.fill(0); nodeMethods.fill(0);
        Put(followerData.data(), 0x460, 0u);
        Put(environment.data(), 0x28, 0u); // Positive Y selects the finalizer's new 19C, not constant 0C.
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
