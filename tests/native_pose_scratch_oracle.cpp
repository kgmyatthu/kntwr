// Private relocated image only. Native allocation is exercised exclusively at normal sizes.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <barrier>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "render/kntwr_arena_release.h"

namespace kntwr_arena_release {
uint32_t ReleaseForOracle(uint32_t arena, uint32_t keep);
}

namespace {
namespace hooks = kntwr_arena_release;
using U = uint32_t;
using B = uint8_t;
constexpr U Payload = 1000000, NodeBytes = Payload + 8, Serial = 0x79AF00, Threaded = 0x10E9DC0;
constexpr U Entries[] = {Serial, Threaded, 0x10CD420, 0x770CBB, 0x770E57, 0x770FE4, 0x77148E, 0x771630, 0x7717E5};
constexpr U Joins[] = {0x770E3B, 0x770FD3, 0x771174, 0x771616, 0x7717D2, 0x77198C};
U base, delta, groupCall, resetTail, detachTail;
HANDLE heap;
void Require(bool ok, const char* message) {
    if (!ok) { std::fprintf(stderr, "pose scratch: %s\n", message); std::exit(1); }
}
template<class T> U Addr(T p) { return reinterpret_cast<U>(p); }
B* At(U va) { return reinterpret_cast<B*>(va + delta); }
void Redirect(U va, U target) {
    const U displacement = target - (va + delta + 5);
    At(va)[0] = 0xE9;
    std::memcpy(At(va) + 1, &displacement, 4);
}
void Flush() { Require(FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0, "publish private code"); }

struct Footer { B* next; U used; };
Footer& End(B* block) { return *reinterpret_cast<Footer*>(block + Payload); }
struct Arena {
    B* head;
    B* current;
    U count, reserved[4], threaded;
    U* provider;
    U vector[3];
    B** slots;
    CRITICAL_SECTION lock;
    B* workers[2]{};
    Arena() { reinterpret_cast<void (__thiscall*)(Arena*)>(At(0x61A700))(this); }
    ~Arena() { DeleteCriticalSection(&lock); }
    B* Get(U size, U exp, U site = Threaded) {
        return reinterpret_cast<B* (__thiscall*)(Arena*, U, U)>(At(site))(this, size, exp);
    }
    void Free() {
        while (head) {
            B* next = End(head).next;
            Require(HeapFree(heap, 0, head) != 0, "release owned node base");
            head = next;
        }
    }
};
static_assert(offsetof(Arena, lock) == 0x34 && sizeof(Footer) == 8);
__declspec(thread) U worker;
U __fastcall Slot(void*, void*) { return worker; }
U __fastcall Count(void*, void*) { return 2; }
U methods[] = {Addr(Count), Addr(Slot)}, provider = Addr(methods);
void Attach(Arena& arena) {
    arena.vector[1] = 2;
    arena.slots = arena.workers;
    reinterpret_cast<void (__thiscall*)(Arena*, U*)>(At(0x7C9350))(&arena, &provider);
    Require(arena.provider == &provider && arena.vector[2] == 2 && !arena.workers[0] && !arena.workers[1],
            "native provider initializes fresh slots in retained vector storage");
}
// Run the scene provider detach from 770450, returning before its context-specific siblings.
__declspec(naked) void __fastcall Detach(Arena*) {
    __asm {
        mov eax, ecx
        jmp dword ptr [detachTail]
    }
}
// Execute the actual rewind/clear-head tail of 1157140 without the scene callbacks.
__declspec(naked) void __fastcall Reset(Arena*) {
    __asm {
        mov eax, ecx
        jmp dword ptr [resetTail]
    }
}

B* pool[6];
U poolIndex, guardedSize;
B* guardedNode;
bool fixedPool, failAllocation;
B* __cdecl Backing(U size) {
    if (failAllocation) return nullptr;
    if (guardedNode) {
        Require(size == guardedSize, "exact jumbo allocation size");
        return guardedNode;
    }
    if (fixedPool) {
        Require(size == NodeBytes && poolIndex < 6, "normal backing request");
        return pool[poolIndex++];
    }
    auto* p = static_cast<B*>(HeapAlloc(heap, 0, size));
    Require(p != nullptr, "fixture heap allocation");
    // Use the mapped FF8950 page-owner resolver and the real Windows HeapSize.
    *At(0x165F508 + (Addr(p) >> 12)) = 0;
    return p;
}
void __cdecl Release(B* node) {
    Require(HeapFree(heap, 0, node) != 0, "release arena node base exactly once");
}
void Map(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Require(f && !std::fseek(f, 0, SEEK_END), "open pinned image");
    const long len = std::ftell(f);
    Require(len > 0 && len < 256 * 1024 * 1024, "image size");
    std::rewind(f);
    std::vector<B> data(len);
    Require(std::fread(data.data(), 1, data.size(), f) == data.size(), "read image");
    std::fclose(f);
    BCRYPT_ALG_HANDLE alg{};
    B digest[32];
    Require(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
            !BCryptHash(alg, nullptr, 0, data.data(), U(data.size()), digest, sizeof(digest)), "image digest");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2*i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, KNTWR_IMAGE_SHA256), "patched image SHA-256");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(data.data() + dos->e_lfanew);
    const U size = nt->OptionalHeader.SizeOfImage;
    auto* image = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image && nt->OptionalHeader.ImageBase == 0x400000, "private image");
    base = Addr(image); delta = base - 0x400000;
    std::memcpy(image, data.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, data.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, size, nt, delta), "relocate native image");
    heap = HeapCreate(0, 0, 0);
    Require(heap != nullptr, "private provider heap");
    *reinterpret_cast<HANDLE*>(At(0x17639F8 + 8)) = heap;
    *reinterpret_cast<U*>(At(0x13071BC)) = Addr(InitializeCriticalSectionAndSpinCount);
    *reinterpret_cast<U*>(At(0x13071B4)) = Addr(EnterCriticalSection);
    *reinterpret_cast<U*>(At(0x13071B8)) = Addr(LeaveCriticalSection);
    Redirect(0x10D3140, Addr(Backing));
    Redirect(0xFF7EF0, Addr(Release));
    detachTail = Addr(At(0x770ACF));
    *At(0x770AE1) = 0xC3;
    resetTail = Addr(At(0x115717D));
    groupCall = Addr(At(0x771460));
    Flush();
}

struct State {
    B* result;
    B* head;
    B* cursor;
    B* slots[2];
    U count;
    Footer nodes[6];
};
std::vector<State> Normal() {
    std::vector<State> states;
    fixedPool = true;
    for (U mode = 0; mode < 4; ++mode) {
        Arena arena;
        if (mode == 2) arena.threaded = 1;
        if (mode == 3) Attach(arena);
        poolIndex = 0;
        const auto take = [&](U size, U exp, U slot) {
            worker = slot;
            Require(size + (1u << exp) <= Payload, "normal requests only in differential");
            B* result = arena.Get(size, exp, mode ? Threaded : Serial);
            State s{result, arena.head, arena.current, {arena.workers[0], arena.workers[1]}, arena.count, {}};
            Require(s.count == poolIndex && !(Addr(result) & ((1u << exp) - 1)), "normal count/alignment");
            for (U i = 0; i < poolIndex; ++i) s.nodes[i] = End(pool[i]);
            states.push_back(s);
        };
        take(20833 * 48, 4, 0);
        take(1, 0, 0);
        take(17, 5, 0);
        take(37, 2, 1);
        take(20833 * 36, 2, 1);
        take(20833 * 48, 4, 0);
        if (mode == 3) Detach(&arena);
        Reset(&arena);
        if (mode == 3) Attach(arena);
        take(77, 3, 0);
        take(20833 * 48, 4, 1);
    }
    fixedPool = false;
    worker = 0;
    return states;
}

void Guarded(U count) {
    Arena arena;
    const U bytes = count * 48;
    guardedSize = NodeBytes + 15 + bytes;
    const U writable = (guardedSize + 64 + 4095) & ~4095u;
    auto* region = static_cast<B*>(VirtualAlloc(nullptr, writable + 4096, MEM_RESERVE, PAGE_NOACCESS));
    Require(region && VirtualAlloc(region, writable, MEM_COMMIT, PAGE_READWRITE), "guarded node pages");
    B* guard = region + writable;
    guardedNode = guard - ((guardedSize + 7) & ~7u);
    std::memset(region, 0xA5, writable);
    B* p = arena.Get(bytes, 4, count == 20834 ? Serial : Threaded);
    Require(arena.head == guardedNode && arena.current == guardedNode && arena.count == 1 &&
            p == reinterpret_cast<B*>((Addr(guardedNode) + NodeBytes + 15) & ~15u) &&
            p + bytes <= guardedNode + guardedSize, "aligned jumbo after footer");
    std::memset(p, 0x3C, bytes);
    const auto intact = [](B* a, B* b) { return std::all_of(a, b, [](B x) { return x == 0xA5; }); };
    Require(intact(region, guardedNode + Payload) && End(guardedNode).next == nullptr && End(guardedNode).used == Payload &&
            intact(guardedNode + NodeBytes, p) && intact(p + bytes, guard), "prefix, payload, footer and tail canaries");
    guardedNode = nullptr;
    VirtualFree(region, 0, MEM_RELEASE);
}

// Enter the actual CALL at 771460. Only its return continuation is redirected.
__declspec(naked) void __fastcall Group(U*, U, Arena*) {
    __asm {
        push dword ptr [esp+4]
        push edx
        jmp dword ptr [groupCall]
    }
}
void Groups() {
    B saved[3];
    std::memcpy(saved, At(0x771465), 3);
    std::memcpy(At(0x771465), "\xC2\x04\x00", 3);
    Flush();
    for (U count : {20834u, 120000u}) {
        Arena arena;
        U desc[4]{};
        Group(desc, count, &arena);
        const U matrices = desc[2], accessors = desc[3];
        Require(desc[1] == count && !(matrices & 15) && !(accessors & 3) && arena.count == 2 &&
                *reinterpret_cast<U*>(accessors + (count - 1) * 36 + 8) == matrices + (count - 1) * 48,
                "native 10CD420 builds every accessor");
        std::memset(reinterpret_cast<void*>(matrices), 0xAC, count * 48);
        Reset(&arena);
        Require(arena.current == arena.head && !End(arena.head).used, "native rewind");
        Group(desc, count, &arena);
        Require(desc[2] == matrices && desc[3] == accessors && arena.count == 2, "stable reset and lazy successor reuse");
        arena.Free();
    }
    std::memcpy(At(0x771465), saved, 3);
    Flush();
}
void Exhaustion(bool packed) {
    Arena arena;
    if (packed) Attach(arena);
    const U bytes = 20834 * 48;
    B* first = arena.Get(bytes, 4);
    B* second = arena.Get(bytes, 4);
    Require(first != second && arena.count == 2, "each jumbo tail is used once per epoch");
    if (packed) Detach(&arena);
    Reset(&arena);
    if (packed) Attach(arena);
    B* prefix = arena.Get(100, 2);
    std::memset(prefix, 0x39, 100);
    if (packed) worker = 1;
    Require(prefix == arena.head && arena.Get(bytes, 4) == first && arena.count == 2, "current tail survives prefix use");
    std::memset(first, 0xAC, bytes);
    Require(prefix[0] == 0x39 && prefix[99] == 0x39 && End(arena.head).used == Payload,
            "jumbo sealing does not overwrite live prefix");
    B* larger = arena.Get(120000 * 48, 4);
    Require(arena.count == 3 && larger != first && larger != second && End(arena.current).next &&
            arena.Get(bytes, 4) == second && arena.count == 3, "too-small successor retained behind new jumbo");
    if (packed) Detach(&arena);
    worker = 0;
    arena.Free();
}

U inlineTarget, inlineArena, inlineEax, inlineBytes, inline4C, inlineEdx, inlineEsi, frame[32], oldEsp;
__declspec(naked) void InlineReturn() {
    __asm {
        mov inlineEdx, edx
        mov inlineEsi, esi
        mov esi, esp
        mov edi, offset frame
        mov ecx, 32
        rep movsd
        mov esp, oldEsp
        popad
        ret
    }
}
__declspec(naked) void InlineCall() {
    __asm {
        pushad
        mov oldEsp, esp
        sub esp, 128
        mov esi, inlineArena
        mov eax, inlineEax
        mov ecx, inlineBytes
        mov [esp+10h], esi
        mov [esp+20h], ecx
        mov edx, inline4C
        mov [esp+4Ch], edx
        jmp dword ptr [inlineTarget]
    }
}
void InlineSites() {
    constexpr U output[] = {0x10, 0x2C, 0x20, 0x2C, 0x20, 0x10};
    for (U i = 0; i < 6; ++i) {
        Arena arena;
        B saved[5];
        std::memcpy(saved, At(Joins[i]), 5);
        Redirect(Joins[i], Addr(InlineReturn)); Flush();
        inlineTarget = Addr(At(Entries[i + 3])); inlineArena = Addr(&arena);
        inlineBytes = 20834 * 48; inlineEax = i < 4 ? inlineBytes : inlineArena;
        inline4C = i == 5 ? inlineBytes : 0;
        InlineCall();
        const U result = frame[output[i] / 4];
        Require(arena.count == 1 && result == Addr(arena.head) + NodeBytes && End(arena.head).used == Payload &&
                HeapSize(heap, 0, arena.head) == NodeBytes + 3 + inlineBytes, "inline size, result slot and footer");
        if (i == 0 || i == 3 || i == 4)
            Require(frame[(i == 0 ? 0x14 : i == 3 ? 0x44 : 0x4C) / 4] == inlineBytes, "inline size spill");
        if (i == 2 || i == 5) Require(inlineEdx == result, "inline EDX result");
        if (i == 3) Require(inlineEsi == result, "inline ESI result");
        std::memcpy(At(Joins[i]), saved, 5); Flush();
        arena.Free();
    }
}

constexpr U PerSlot = Payload / (2 * (64 + 16));
struct Work {
    Arena* arena;
    U index;
    std::barrier<>* sync;
    B* small[PerSlot + 1];
    B* jumbo;
    B* last;
};
DWORD WINAPI RunSlot(void* arg) {
    auto& w = *static_cast<Work*>(arg);
    worker = w.index;
    for (U i = 0; i <= PerSlot; ++i) {
        // Race both first publication and rollover from an exactly-full node.
        if (i == 0 || i == PerSlot) w.sync->arrive_and_wait();
        w.small[i] = w.arena->Get(64, 4);
        std::memset(w.small[i], 0x50 + worker, 64);
    }
    w.sync->arrive_and_wait();
    w.jumbo = w.arena->Get(20834 * 48, 4);
    std::memset(w.jumbo, 0x60 + worker, 20834 * 48);
    w.sync->arrive_and_wait();
    w.last = w.arena->Get(64, 4);
    std::memset(w.last, 0x70 + worker, 64);
    return 0;
}
void Concurrent() {
    Arena arena; Attach(arena);
    std::barrier<> sync(2);
    Work work[2] = {{&arena, 0, &sync}, {&arena, 1, &sync}};
    HANDLE threads[2] = {CreateThread(nullptr, 0, RunSlot, work, 0, nullptr), CreateThread(nullptr, 0, RunSlot, work + 1, 0, nullptr)};
    Require(WaitForMultipleObjects(2, threads, TRUE, 5000) == WAIT_OBJECT_0, "parallel workers finish");
    B* second = End(arena.head).next;
    Require(arena.count == 5 && End(arena.head).used == Payload && second && End(second).used == 160 &&
            End(arena.current).used == 160 && arena.workers[0] != arena.workers[1],
            "packed first block, shared rollover, two jumbo tails, shared successor, exclusive native slots");
    bool occupied[2 * PerSlot]{};
    for (const auto& w : work) {
        const U i = w.index;
        for (U j = 0; j <= PerSlot; ++j) {
            B* p = w.small[j];
            B* block = j == PerSlot ? second : arena.head;
            const U offset = Addr(p) - ((Addr(block) + 15) & ~15u);
            Require(offset % 80 == 0 && offset < (j == PerSlot ? 160 : Payload) &&
                    p[0] == 0x50 + i && p[63] == 0x50 + i, "aligned shared range with intact contents");
            if (j != PerSlot) {
                Require(!occupied[offset / 80], "every small reservation is disjoint");
                occupied[offset / 80] = true;
            }
        }
        Require(!((Addr(w.jumbo) | Addr(w.last)) & 15) &&
                Addr(w.last) - ((Addr(arena.current) + 15) & ~15u) < 160 &&
                w.jumbo[0] == 0x60 + i && w.jumbo[20834*48-1] == 0x60 + i &&
                w.last[63] == 0x70 + i, "aligned jumbo and packed successor retain both workers' writes");
        CloseHandle(threads[i]);
    }
    Require(Addr(work[0].jumbo) + 20834*48 <= Addr(work[1].jumbo) || Addr(work[1].jumbo) + 20834*48 <= Addr(work[0].jumbo),
            "distinct worker tail intervals");
    Require(!hooks::ReleaseForOracle(Addr(&arena), 0) && !hooks::ReleaseForOracle(Addr(&arena), 2),
            "attached workers exclude trim and teardown");
    Detach(&arena);
    Require(!arena.provider && !arena.vector[2] && End(arena.current).used == 160 &&
            !hooks::ReleaseForOracle(Addr(&arena), 2), "detach preserves live prefix and refuses early trim");
    Reset(&arena);
    Attach(arena);
    worker = 1;
    B* reused = arena.Get(Payload - 16, 4);
    worker = 0;
    B* after = arena.Get(64, 4);
    Require(Addr(reused) == ((Addr(arena.head) + 15) & ~15u) && arena.current == second &&
            Addr(after) == ((Addr(second) + 15) & ~15u) && End(second).used == 80 && arena.count == 5,
            "rewind and slot reuse ignore stale cursors beyond head");
    Detach(&arena);
    Require(hooks::ReleaseForOracle(Addr(&arena), 2) == 3 && arena.count == 2 && !End(second).next &&
            End(arena.head).used == Payload && End(second).used == 80, "trim frees only the unused suffix");
    Require(hooks::ReleaseForOracle(Addr(&arena), 0) == 2 && !arena.head && !arena.current && !arena.count &&
            !hooks::ReleaseForOracle(Addr(&arena), 0), "teardown releases the packed chain exactly once");
}

// Diagnostic only: same private-image call sites, provider, barriers and writes.
struct Trial {
    Arena arena;
    std::barrier<> sync{2};
};
constexpr U Rounds = 32, Items = 1024;
void BenchRound(Trial& t) {
    constexpr U sizes[] = {64, 144, 256, 576};
    t.sync.arrive_and_wait();
    for (U i = 0; i < Items; ++i) t.arena.Get(sizes[i % 4], 4)[0] = static_cast<B>(worker);
    t.sync.arrive_and_wait();
}
DWORD WINAPI BenchWorker(void* arg) {
    worker = 1;
    for (U round = 0; round <= Rounds; ++round) BenchRound(*static_cast<Trial*>(arg));
    return 0;
}
U Benchmark(const char* name) {
    Trial t;
    worker = 0;
    HANDLE other = CreateThread(nullptr, 0, BenchWorker, &t, 0, nullptr);
    Require(other != nullptr, "start benchmark worker");
    LARGE_INTEGER freq{}, begin{}, end{};
    QueryPerformanceFrequency(&freq);
    for (U round = 0; round <= Rounds; ++round) {
        if (round == 1) QueryPerformanceCounter(&begin);
        Reset(&t.arena);
        Attach(t.arena);
        BenchRound(t);
        Detach(&t.arena);
    }
    QueryPerformanceCounter(&end);
    Require(WaitForSingleObject(other, 3000) == WAIT_OBJECT_0, "join benchmark worker");
    CloseHandle(other);
    const U blocks = t.arena.count;
    std::printf("pose %s: %u small claims, 2 workers, %.1f ns/claim incl. barriers, %u retained blocks\n",
                name, 2 * Items * Rounds, 1e9 * (end.QuadPart - begin.QuadPart) / freq.QuadPart / (2 * Items * Rounds), blocks);
    t.arena.Free();
    return blocks;
}

void RestoreWithLiveSlots() {
    Arena arena; Attach(arena);
    worker = 0;
    B* first = arena.Get(64, 4);
    worker = 1;
    B* second = arena.Get(64, 4);
    Require(arena.count == 1 && arena.workers[0] == arena.head && !arena.workers[1], "one native owner of packed block");
    std::memset(first, 1, 64);
    std::memset(second, 2, 64);
    Require(hooks::StopObservers() && !hooks::ObserversInstalled(), "restore all owned sites");
    B* third = arena.Get(64, 4);
    worker = 0;
    B* fourth = arena.Get(64, 4);
    std::memset(third, 3, 64);
    std::memset(fourth, 4, 64);
    Require(first[63] == 1 && second[63] == 2 && third[63] == 3 && fourth[63] == 4 &&
            arena.workers[0] != arena.workers[1] && End(arena.head).used == 240,
            "stock can safely resume using exclusive slots after packed claims");
    Detach(&arena);
    arena.Free();
}

Arena* failingArena;
B* originalNode;
B* retained;
U expectedFailure;
void Fatal(U detail) {
    const Arena* a = failingArena;
    const bool intact = a && detail == expectedFailure && a->head == originalNode && a->current == originalNode &&
                        a->count == (retained ? 2u : 1u) && a->workers[0] == (retained ? nullptr : originalNode) &&
                        !a->workers[1] && End(originalNode).used == 80 && End(originalNode).next == retained &&
                        (!retained || (End(retained).used == Payload && !End(retained).next)) && !a->lock.RecursionCount;
    ExitProcess(intact ? 42 : 43);
}
void __fastcall UnexpectedSystem(void*, void*) { ExitProcess(44); }
bool Install() { return hooks::StartObservers(base, Fatal, UnexpectedSystem); }
void FailureCase(const char* mode) {
    Arena arena; Attach(arena);
    failingArena = &arena;
    arena.Get(64, 4);
    originalNode = arena.head;
    if (!std::strcmp(mode, "oom")) {
        arena.Get(Payload - 16, 4);
        retained = arena.current;
        Detach(&arena); Reset(&arena); Attach(arena);
        arena.Get(64, 4);
        expectedFailure = 0x10D3140;
        failAllocation = true;
        arena.Get(20834 * 48, 4);
    } else if (!std::strcmp(mode, "rollover")) {
        expectedFailure = 0x10D3140;
        failAllocation = true;
        worker = 1;
        arena.Get(Payload - 16, 4);
    } else if (!std::strcmp(mode, "exponent")) {
        expectedFailure = 0x79AF00;
        arena.Get(1, 32);
    } else if (!std::strcmp(mode, "overflow")) {
        expectedFailure = 0x79AF00;
        arena.Get(UINT32_MAX, 4);
    } else {
        expectedFailure = 0x10CD420;
        U desc[4]{};
        reinterpret_cast<void (__thiscall*)(U*, U, Arena*)>(At(0x10CD420))(desc, UINT32_MAX / 48 + 1, &arena);
    }
    Require(false, "failure returned to the caller");
}
void Child(const char* exe, const char* image, const char* mode) {
    char line[4096];
    const int n = std::snprintf(line, sizeof(line), "\"%s\" \"%s\" %s", exe, image, mode);
    STARTUPINFOA startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    Require(n > 0 && n < int(sizeof(line)) && CreateProcessA(exe, line, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &info), "start isolated refusal");
    DWORD code = 0;
    Require(WaitForSingleObject(info.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(info.hProcess, &code) && code == 42, mode);
    CloseHandle(info.hProcess); CloseHandle(info.hThread);
}
} // namespace

int main(int argc, char** argv) {
    Require(argc == 2 || argc == 3, "expected pinned patched image");
    Map(argv[1]);
    if (argc == 3) { Require(Install(), "install child gates"); FailureCase(argv[2]); return 1; }
    for (auto& p : pool) p = Backing(NodeBytes);
    const auto before = Normal();
    const U stockBlocks = Benchmark("stock native");
    B original[9][8];
    for (U i = 0; i < 9; ++i) std::memcpy(original[i], At(Entries[i]), 8);
    const auto pristine = [&] {
        for (U i = 0; i < 9; ++i) Require(!std::memcmp(original[i], At(Entries[i]), 8), "partial site mutation");
    };
    for (U site : Entries) {
        *At(site + 7) ^= 1;
        Require(!Install() && !hooks::ObserversInstalled(), "mismatched site refused");
        *At(site + 7) ^= 1;
        pristine();
    }
    *At(0x77198C) ^= 1;
    Require(!Install() && !hooks::ObserversInstalled(), "mismatched continuation refused");
    *At(0x77198C) ^= 1;
    pristine();
    Require(Install(), "install production observer transaction");
    for (U site : Entries) Require(*At(site) == 0xE9, "all gates installed before jumbo cases");
    const auto after = Normal();
    const size_t perMode = before.size() / 4;
    Require(before.size() == after.size() && !std::memcmp(before.data(), after.data(), 3 * perMode * sizeof(State)),
            "stock serial, unthreaded and critical-section pointers, cursors, links, counts and usage");
    for (size_t i = 0; i < perMode; ++i) {
        const State& packed = after[3 * perMode + i];
        const State& serial = before[i];
        Require(packed.result == serial.result && packed.head == serial.head && packed.cursor == serial.cursor &&
                packed.count == serial.count && !std::memcmp(packed.nodes, serial.nodes, sizeof(serial.nodes)) &&
                (!packed.slots[0] || packed.slots[0] != packed.slots[1]), "worker sequence packs like stock serial");
    }
    for (auto* p : pool) HeapFree(heap, 0, p);
    Guarded(20834); Guarded(120000);
    Groups(); Exhaustion(false); Exhaustion(true); InlineSites(); Concurrent();
    Require(Benchmark("packed") == 1 && stockBlocks > 1, "same small worker load retains one packed block");
    U visual[32]{};
    hooks::SamplePose(visual);
    Require(visual[KNTWR_POSE_GROUP_PEAK] == 120000 && visual[KNTWR_POSE_REQUEST_PEAK] == 120000 * 48 &&
            visual[KNTWR_POSE_JUMBO_ALLOCS] == 2 + 3 + 2 * 3 + 6 + 2, "group peak, request peak and fresh jumbo count");
    RestoreWithLiveSlots();
    pristine();
    for (const char* mode : {"oom", "rollover", "exponent", "overflow", "count"}) Child(argv[0], argv[1], mode);
    HeapDestroy(heap);
    VirtualFree(reinterpret_cast<void*>(base), 0, MEM_RELEASE);
    std::puts("PASS pose scratch: native normal parity, guarded 20834/120000, six joins, reuse, slots, failure atomicity and pins");
    return 0;
}
