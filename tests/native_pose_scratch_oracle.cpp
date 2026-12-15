// Private relocated image only. Native allocation is exercised exclusively at normal sizes.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "render/kntwr_arena_release.h"

namespace {
namespace hooks = kntwr_arena_release;
using U = uint32_t;
using B = uint8_t;
constexpr U Payload = 1000000, NodeBytes = Payload + 8, Serial = 0x79AF00, Threaded = 0x10E9DC0;
constexpr U Entries[] = {Serial, Threaded, 0x10CD420, 0x770CBB, 0x770E57, 0x770FE4, 0x77148E, 0x771630, 0x7717E5};
constexpr U Joins[] = {0x770E3B, 0x770FD3, 0x771174, 0x771616, 0x7717D2, 0x77198C};
U base, delta, groupCall, resetTail;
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
    arena.threaded = 1;
    arena.provider = &provider;
    arena.slots = arena.workers;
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
        Reset(&arena);
        arena.workers[0] = arena.workers[1] = nullptr;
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
void Exhaustion() {
    Arena arena;
    const U bytes = 20834 * 48;
    B* first = arena.Get(bytes, 4);
    B* second = arena.Get(bytes, 4);
    Require(first != second && arena.count == 2, "each jumbo tail is used once per epoch");
    Reset(&arena);
    B* prefix = arena.Get(100, 2);
    Require(prefix == arena.head && arena.Get(bytes, 4) == first && arena.count == 2, "current tail survives prefix use");
    B* larger = arena.Get(120000 * 48, 4);
    Require(arena.count == 3 && larger != first && larger != second && End(arena.current).next &&
            arena.Get(bytes, 4) == second && arena.count == 3, "too-small successor retained behind new jumbo");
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

struct Work { Arena* arena; U index; HANDLE ready, other; B* first; B* jumbo; B* last; };
DWORD WINAPI RunSlot(void* arg) {
    auto& w = *static_cast<Work*>(arg);
    worker = w.index;
    w.first = w.arena->Get(64, 4);
    std::memset(w.first, U(0x50 + worker), 64);
    SetEvent(w.ready);
    Require(WaitForSingleObject(w.other, 3000) == WAIT_OBJECT_0, "worker rendezvous");
    w.jumbo = w.arena->Get(20834 * 48, 4);
    std::memset(w.jumbo, U(0x60 + worker), 20834 * 48);
    w.last = w.arena->Get(64, 4);
    std::memset(w.last, U(0x70 + worker), 64);
    return 0;
}
void Concurrent() {
    Arena arena; Attach(arena);
    HANDLE events[2] = {CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Work work[2] = {{&arena, 0, events[0], events[1]}, {&arena, 1, events[1], events[0]}};
    HANDLE threads[2] = {CreateThread(nullptr, 0, RunSlot, work, 0, nullptr), CreateThread(nullptr, 0, RunSlot, work + 1, 0, nullptr)};
    Require(WaitForMultipleObjects(2, threads, TRUE, 5000) == WAIT_OBJECT_0, "parallel workers finish");
    Require(arena.count == 6, "one standard, jumbo and successor per slot");
    for (const auto& w : work) {
        const U i = w.index;
        Require(!((Addr(w.first) | Addr(w.jumbo) | Addr(w.last)) & 15) &&
                ((Addr(arena.workers[i]) + 15) & ~15u) == Addr(w.last) &&
                w.first[63] == 0x50 + i && w.jumbo[0] == 0x60 + i && w.jumbo[20834*48-1] == 0x60 + i &&
                w.last[63] == 0x70 + i, "slot alignment, current node and retained contents");
        CloseHandle(events[i]); CloseHandle(threads[i]);
    }
    Require(Addr(work[0].jumbo) + 20834*48 <= Addr(work[1].jumbo) || Addr(work[1].jumbo) + 20834*48 <= Addr(work[0].jumbo),
            "distinct worker tail intervals");
    arena.Free();
}

Arena* failingArena;
B* originalNode;
U expectedFailure;
void Fatal(U detail) {
    const Arena* a = failingArena;
    const bool intact = a && detail == expectedFailure && a->head == originalNode && a->current == originalNode &&
                        a->count == 1 && a->workers[0] == originalNode && !a->workers[1] &&
                        End(originalNode).used == 80 && !End(originalNode).next;
    ExitProcess(intact ? 42 : 43);
}
void __fastcall UnexpectedSystem(void*, void*) { ExitProcess(44); }
bool Install() { return hooks::StartObservers(base, Fatal, UnexpectedSystem, false); }
void FailureCase(const char* mode) {
    Arena arena; Attach(arena);
    failingArena = &arena;
    originalNode = arena.Get(64, 4);
    if (!std::strcmp(mode, "oom")) {
        expectedFailure = 0x10D3140;
        failAllocation = true;
        arena.Get(20834 * 48, 4);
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
    Require(before.size() == after.size() && !std::memcmp(before.data(), after.data(), before.size() * sizeof(State)),
            "stock versus repaired normal pointers, cursors, links, counts and usage");
    for (auto* p : pool) HeapFree(heap, 0, p);
    Guarded(20834); Guarded(120000);
    Groups(); Exhaustion(); InlineSites(); Concurrent();
    U visual[32]{};
    hooks::SamplePose(visual);
    Require(visual[KNTWR_POSE_GROUP_PEAK] == 120000 && visual[KNTWR_POSE_REQUEST_PEAK] == 120000 * 48 &&
            visual[KNTWR_POSE_JUMBO_ALLOCS] == 2 + 3 + 3 + 6 + 2, "group peak, request peak and fresh jumbo count");
    Require(hooks::StopObservers() && !hooks::ObserversInstalled(), "restore all owned sites");
    pristine();
    for (const char* mode : {"oom", "overflow", "count"}) Child(argv[0], argv[1], mode);
    HeapDestroy(heap);
    VirtualFree(reinterpret_cast<void*>(base), 0, MEM_RELEASE);
    std::puts("PASS pose scratch: native normal parity, guarded 20834/120000, six joins, reuse, slots, failure atomicity and pins");
    return 0;
}
