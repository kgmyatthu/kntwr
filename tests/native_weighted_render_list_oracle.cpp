// Private x86 image only. Both supported images have the same vtable, but
// the patched executable already widens the original 8192 slots to 65536.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "kntwr_runtime.h"
#include "render/native_weighted_render_list.h"
#pragma comment(lib, "bcrypt.lib")

namespace {
namespace weighted = kntwr_weighted_render_list;
using U = uint32_t;
using B = uint8_t;
static_assert(sizeof(void*) == 4);
B* image;
U delta, limit, liveBytes, allocations;
bool failNext;

void Require(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "FAIL weighted render list: %s\n", message);
        std::exit(1);
    }
}

template<class T> U Address(T p) { return reinterpret_cast<U>(p); }

// Only the heap boundary is substituted. The native factories, scheduler
// ownership append, list methods and scalar deleting destructor all execute.
struct Allocation { U size, tag; };
void* __cdecl Allocate(U size) {
    if (failNext) {
        failNext = false;
        return nullptr;
    }
    auto* header = static_cast<Allocation*>(HeapAlloc(GetProcessHeap(), 0, sizeof(Allocation) + size));
    Require(header != nullptr, "fixture allocation");
    *header = {size, 0x1234ABCD};
    liveBytes += size;
    ++allocations;
    return header + 1;
}
void* __cdecl VectorAllocate(U size, U) { return Allocate(size); }
void __cdecl Release(void* p, U size) {
    auto* header = static_cast<Allocation*>(p) - 1;
    Require(header->tag == 0x1234ABCD && header->size == size, "matching sized delete");
    liveBytes -= size;
    std::memset(p, 0xDD, size);
    Require(HeapFree(GetProcessHeap(), 0, header) != 0, "fixture release");
}
void Redirect(U va, U target) {
    auto* code = reinterpret_cast<B*>(va + delta);
    const U displacement = target - (va + delta + 5);
    code[0] = 0xE9;
    std::memcpy(code + 1, &displacement, sizeof(displacement));
}

void Map(const char* path) {
    FILE* file = std::fopen(path, "rb");
    Require(file && !std::fseek(file, 0, SEEK_END), "open owned image");
    const long n = std::ftell(file);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size");
    std::rewind(file);
    std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size(), "read image");
    std::fclose(file);
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    B digest[32];
    Require(!BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0), "SHA provider");
    Require(!BCryptHash(algorithm, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32), "image SHA");
    BCryptCloseAlgorithmProvider(algorithm, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    if (!std::strcmp(hex, KNTWR_IMAGE_SHA256)) limit = 65536;
    else if (!std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054")) limit = 8192;
    else Require(false, "unsupported executable identity");

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    const U size = nt->OptionalHeader.SizeOfImage;
    image = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image && nt->OptionalHeader.ImageBase == 0x400000, "private mapping");
    delta = Address(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, size, reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta),
            "native relocation");
    Redirect(0x10D3140, Address(Allocate));
    Redirect(0x126E016, Address(Release));
    Redirect(0xFF7F20, Address(VectorAllocate));
    Require(FlushInstructionCache(GetCurrentProcess(), image, size) != 0, "private instruction cache");
}

// Use the caller's thiscall view of every entry, not the implementation's
// fastcall C++ signature. In particular Next returns AL, not all of EAX.
struct List {
    struct Table {
        List* (__thiscall* destroy)(List*, U);
        void (__thiscall* reset)(List*);
        void (__thiscall* add)(List*, U, U, U);
        bool (__thiscall* next)(List*);
        U (__thiscall* packet)(List*);
        U* (__thiscall* begin)(List*);
        U* (__thiscall* end)(List*);
        U (__thiscall* mask)(List*);
    };
    const Table* table;
    B empty;
    void Reset() { table->reset(this); }
    void Add(U p, U i, U m) { table->add(this, p, i, m); }
    bool Next() { return table->next(this); }
    U Packet() { return table->packet(this); }
    U Mask() { return table->mask(this); }
    U* Begin() { return table->begin(this); }
    U* End() { return table->end(this); }
};

struct Scheduler {
    U data[0x6C / 4]{};
    List* slots[3]{};
    B flags[3]{};
    Scheduler() {
        data[0x28 / 4] = Address(flags);
        data[0x58 / 4] = Address(slots);
    }
    List* Create(bool original) {
        using Factory = U (__thiscall*)(void*, U);
        const U target = original ? delta + 0x1167370 : Address(weighted::Factory);
        const U result = reinterpret_cast<Factory>(target)(data, 1);
        auto* owners = reinterpret_cast<List**>(data[0x48 / 4]);
        Require(flags[1] == 1 && !flags[0] && !flags[2] && slots[1] && !slots[0] && !slots[2], "slot publication");
        Require(data[0x44 / 4] == 1 && owners && owners[0] == slots[1], "native ownership vector");
        // With no initial capacity 0x448B90 returns the new vector, not the list.
        Require(result == Address(owners) && result != Address(slots[1]), "factory preserves append EAX");
        Require(slots[1]->empty == 1 && !slots[1]->Next(), "initial cursor/flag");
        Require((Address(slots[1]->table) == delta + 0x14175A8) == original, "vtable identity");
        if (!original) Require(!weighted::CanStop(), "live owner pins module");
        return slots[1];
    }
    void Destroy(U flagsArg = 1) {
        List* list = slots[1];
        Require(list->table->destroy(list, flagsArg) == list, "scalar destructor EAX");
        if (!(flagsArg & 1)) {
            Require(Address(list->table) == delta + 0x1319964, "non-deleting destructor restores base");
            Release(list, (reinterpret_cast<Allocation*>(list) - 1)->size);
        }
        Release(reinterpret_cast<void*>(data[0x48 / 4]), sizeof(List*));
    }
};

void CompareGroup(List* a, List* b) {
    Require(a->Packet() == b->Packet() && a->Mask() == b->Mask(), "packet/mask order");
    const auto count = a->End() - a->Begin();
    Require(count >= 1 && count <= 256 && b->End() - b->Begin() == count, "item count");
    Require(!std::memcmp(a->Begin(), b->Begin(), count * sizeof(U)), "ordered item range");
}

void Differential(List* a, List* b) {
    auto submit = [=](U p, U i, U m) { a->Add(p, i, m); b->Add(p, i, m); };
    auto compare = [=]() {
        Require(!a->empty && !b->empty, "Add clears flag including empty zero");
        while (a->Next()) {
            Require(b->Next(), "missing group");
            CompareGroup(a, b);
        }
        Require(!b->Next() && !a->Next() && !b->Next(), "stable iteration end");
        a->Reset(); b->Reset();
        Require(a->empty == 1 && b->empty == 1 && !a->Next() && !b->Next(), "reset cursor and flag");
    };
    submit(5, 1, 0); compare();
    submit(1, 1, 1); submit(2, 2, 0); submit(1, 3, 0); compare();
    submit(1, 1, 1); submit(2, 2, 1); submit(1, 3, 0); submit(1, 4, 1); submit(1, 5, 1); compare();
    for (U n : {255u, 256u, 257u, 513u}) {
        for (U i = 0; i < n; ++i) {
            submit(0, i, i ? 0 : 0x80000000u);
            submit(0xFFFFFFFFu, i + 1000, 0);
        }
        compare();
    }
    for (U round = 1; round <= 4; ++round) {
        // Many aligned keys in one run force index growth and collisions.
        for (U i = 0; i < 1024; ++i) submit(i << 12, i, i ? 0 : round);
        for (U i = 1024; i; --i) submit((i - 1) << 12, i + 5000, 0);
        U state = round;
        for (U i = 0; i < 5000; ++i) {
            state = state * 1664525u + 1013904223u;
            submit((state >> 24) << 4, i, i % 113 ? 0 : state);
        }
        compare();
    }
}

void Boundary(List* a, List* b) {
    for (U i = 1; i <= limit; ++i) {
        a->Add(i, i + 10, i); b->Add(i, i + 10, i);
        if (i == limit - 1) { a->Add(i, 77, 0); b->Add(i, 77, 0); }
    }
    for (U i = 1; i <= limit; ++i) {
        Require(a->Next() && b->Next(), "before native group limit");
        CompareGroup(a, b);
    }
    Require(!a->Next() && !b->Next(), "exact native group limit");
    a->Add(limit, 88, 0); b->Add(limit, 88, 0);
    Require(a->End() - a->Begin() == 1 && b->End() - b->Begin() == 2 && b->Begin()[1] == 88,
            "matching zero at full group capacity");
    a->Add(limit + 1, 99, 3); b->Add(limit + 1, 99, 3);
    Require(!a->Next() && b->Next() && b->Packet() == limit + 1 && b->Mask() == 3 && *b->Begin() == 99,
            "new nonzero at full group capacity");
    for (U i = limit + 2; i <= 70000; ++i) b->Add(i, i + 10, 0);
    for (U i = limit + 2; i <= 70000; ++i)
        Require(b->Next() && b->Packet() == i && !b->Mask() && b->End() - b->Begin() == 1 && *b->Begin() == i + 10,
                "all overflow groups emitted in order");
    Require(!b->Next(), "overflow end");
    a->Reset(); b->Reset();
}

void StableRanges(List* list) {
    list->Add(1, 11, 1);
    Require(list->Next(), "expose inline range");
    U* first = list->Begin();
    U* firstEnd = list->End();
    for (U i = 2; i <= 4; ++i) list->Add(1, i + 10, 0);
    U* four = list->Begin();
    U* fourEnd = list->End();
    for (U i = 5; i <= 256; ++i) list->Add(1, i + 10, 0);
    for (U i = 2; i <= 1024; ++i) list->Add(i, i, 0);
    Require(firstEnd == first + 1 && *first == 11 && fourEnd == four + 4, "old ranges survive list growth");
    for (U i = 0; i < 4; ++i) Require(four[i] == i + 11, "exposed heap range survives item growth");
    Require(list->End() - list->Begin() == 256 && list->Begin()[255] == 266, "current expanded range");
    list->Reset();
    const U calls = allocations;
    for (U i = 1; i <= 256; ++i) list->Add(1, i + 10, i == 1);
    for (U i = 2; i <= 1024; ++i) list->Add(i, i, 0);
    Require(allocations == calls && list->Next() && list->End() - list->Begin() == 256, "high-water reuse");
    list->Reset();
}

// The publisher normally terminates. A private SEH code lets this oracle
// inspect the last complete group and owner vector at the failure boundary.
constexpr U kFault = 0xE042BA01;
void Failure(U detail) {
    Require(detail == 0xCA160009u, "typed allocation failure");
    RaiseException(kFault, EXCEPTION_NONCONTINUABLE, 0, nullptr);
}
void ExpectFailure(Scheduler& scheduler, List* list, U packet, U mask) {
    failNext = true;
    __try {
        if (list) list->Add(packet, 999, mask);
        else scheduler.Create(false);
    } __except(GetExceptionCode() == kFault ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        Require(!failNext, "allocation actually attempted");
        return;
    }
    Require(false, "silent allocation failure");
}
void Failures() {
    Scheduler failed;
    ExpectFailure(failed, nullptr, 0, 0);
    Require(!failed.slots[1] && !failed.data[0x44 / 4] && weighted::CanStop(), "no owner published on failed creation");
    Scheduler scheduler;
    List* list = scheduler.Create(false);
    ExpectFailure(scheduler, list, 1, 1);
    Require(!list->Next(), "page failure leaves no partial group");
    list->Add(1, 11, 1);
    list->Add(1, 12, 0);
    ExpectFailure(scheduler, list, 1, 0);
    ExpectFailure(scheduler, list, 2, 0);
    Require(list->Next() && list->Packet() == 1 && list->End() - list->Begin() == 2 && list->Begin()[1] == 12 &&
            !list->Next(), "item/index failures preserve previous submissions");
    scheduler.Destroy(0);
    Require(!liveBytes && weighted::CanStop(), "non-deleting destructor releases backing");
}

U Cycle(List* list, U submissions, bool distinct) {
    for (U i = 0; i < submissions; ++i) list->Add(distinct ? (i << 4) : 1, i, i == 0);
    U digest = 0;
    while (list->Next()) {
        digest += list->Packet() + list->Mask();
        const U* end = list->End();
        for (const U* p = list->Begin(); p != end; ++p) digest += *p;
    }
    list->Reset();
    return digest;
}
U Benchmark(bool original, U submissions, bool distinct, U rounds) {
    Scheduler scheduler;
    const U before = allocations;
    List* list = scheduler.Create(original);
    U digest = Cycle(list, submissions, distinct);
    const U warmed = allocations;
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    for (U i = 0; i < rounds; ++i) digest += Cycle(list, submissions, distinct);
    const double us = std::chrono::duration<double, std::micro>(Clock::now() - start).count() / rounds;
    Require(allocations == warmed, "steady-state allocations");
    std::printf("%s %s submissions=%u rounds=%u add+iterate+reset=%.2f us retained=%u bytes cold_allocs=%u checksum=%08X\n",
                original ? "native" : "grown", distinct ? "unique" : "matching", submissions, rounds, us,
                liveBytes, warmed - before, digest);
    scheduler.Destroy();
    Require(!liveBytes && weighted::CanStop(), "benchmark releases all storage");
    return digest;
}
} // namespace

int main(int argc, char** argv) {
    Require(argc == 2, "expected one pinned executable path");
    Map(argv[1]);
    Require(!weighted::Bind(0, Failure) && weighted::Bind(Address(image), Failure) &&
            weighted::Bind(Address(image), Failure) && !weighted::Bind(Address(image), nullptr) &&
            !weighted::Bind(Address(image) + 1, Failure), "immutable binding");
    Failures();
    Scheduler native, replacement;
    List* a = native.Create(true);
    List* b = replacement.Create(false);
    StableRanges(b);
    Differential(a, b);
    Boundary(a, b);
    native.Destroy();
    Require(!weighted::CanStop(), "native deletion does not unpin replacement");
    replacement.Destroy();
    Require(!liveBytes && weighted::CanStop(), "balanced destruction");
    for (bool distinct : {false, true}) {
        const U rounds = distinct ? 5 : 100;
        const U reference = Benchmark(true, 4096, distinct, rounds);
        Require(Benchmark(false, 4096, distinct, rounds) == reference, "benchmark traversal parity");
    }
    Benchmark(false, 70000, true, 10);
    Require(VirtualFree(image, 0, MEM_RELEASE) != 0, "release private image");
    std::printf("PASS weighted render list: native limit=%u, replacement through 70000 groups\n", limit);
    return 0;
}
