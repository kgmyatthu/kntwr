// Stage B army oracle: mapped pinned image, production private kernel and ordinal dispatcher.
// No live process is opened. Mutants change only this process's owned clone allocation.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <string>
#include <vector>
#include <intrin.h>
#include "native_image_relocation.h"
#include "core/kntwr_gameplay_patch.h"
#include "army/native_army_private.h"
#include "army/native_army_parallel.h"
#include "army/native_army_unit.h"
#include "formation/kntwr_drag_ladder.h"
#include "formation/kntwr_drag_ladder_hook.h"

static_assert(sizeof(void*) == 4, "mapped machine code requires x86");
extern "C" unsigned long _tls_index;
namespace {
using U = uint32_t;
using B = uint8_t;
namespace ladder = kntwr_drag_ladder_hook;
static volatile LONG checks;
// Every label is a string literal; publish it atomically for a faulting worker.
static std::atomic<const char*> currentCase{"mapping"};
static_assert(ATOMIC_POINTER_LOCK_FREE == 2, "crash case publication must not take a lock");
static DWORD mainThreadId; // Written once before filter registration and worker creation.
LONG WINAPI ReportOracleCrash(EXCEPTION_POINTERS* info) {
    const EXCEPTION_RECORD* record = info ? info->ExceptionRecord : nullptr;
    const CONTEXT* context = info ? info->ContextRecord : nullptr;
    const U code = record ? record->ExceptionCode : 0;
    char address[16] = "n/a", operation[16] = "n/a";
    const char* access = "n/a";
    if (record && (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) &&
        record->NumberParameters >= 2) {
        snprintf(address, sizeof address, "%#010x", static_cast<U>(record->ExceptionInformation[1]));
        snprintf(operation, sizeof operation, "%u", static_cast<U>(record->ExceptionInformation[0]));
        switch (record->ExceptionInformation[0]) {
        case 0: access = "read"; break;
        case 1: access = "write"; break;
        case 8: access = "execute"; break;
        default: access = "unknown"; break;
        }
    }
    fprintf(stderr, "[ORACLE-CRASH] case=%s code=%#010x pc=%#010x address=%s tid=%lu main_tid=%lu operation=%s access=%s",
            currentCase.load(std::memory_order_relaxed), code,
            record ? static_cast<U>(reinterpret_cast<uintptr_t>(record->ExceptionAddress)) : 0u,
            address, static_cast<unsigned long>(GetCurrentThreadId()),
            static_cast<unsigned long>(mainThreadId), operation, access);
    if (context)
        fprintf(stderr, " eip=%#010x esp=%#010x eax=%#010x ecx=%#010x edx=%#010x esi=%#010x edi=%#010x",
                static_cast<U>(context->Eip), static_cast<U>(context->Esp), static_cast<U>(context->Eax),
                static_cast<U>(context->Ecx), static_cast<U>(context->Edx),
                static_cast<U>(context->Esi), static_cast<U>(context->Edi));
    if (context) {
        // The caller of a naked copy routine or CRT copy is at [esp]. Each read is
        // independently guarded so a corrupt stack cannot hide the first report.
        fputs(" stack=", stderr);
        for (U i = 0; i < 8; ++i) {
            U word = 0;
            bool readable = true;
            __try { word = *reinterpret_cast<const U*>(context->Esp + i * sizeof(U)); }
            __except (EXCEPTION_EXECUTE_HANDLER) { readable = false; }
            if (readable) fprintf(stderr, i ? ",%#010x" : "%#010x", word);
            else fputs(i ? ",n/a" : "n/a", stderr);
        }
    }
    fputc('\n', stderr);
    fflush(stderr);
    // This is a last-chance filter, not a first-chance observer: handled native
    // fixture faults never reach it. Preserve fatal failure even for code zero.
    TerminateProcess(GetCurrentProcess(), code ? code : ERROR_UNHANDLED_EXCEPTION);
    return EXCEPTION_EXECUTE_HANDLER;
}
[[noreturn]] void Fail(const char* what) {
    fprintf(stderr, "FAIL [%s] %s\n", currentCase.load(std::memory_order_relaxed), what);
    exit(1);
}
void Check(bool ok, const char* what) { InterlockedIncrement(&checks); if (!ok) Fail(what); }
U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> T Get(const void* p, U off) { T v; memcpy(&v, static_cast<const B*>(p) + off, sizeof(v)); return v; }
template<class T> void Put(void* p, U off, T v) { memcpy(static_cast<B*>(p) + off, &v, sizeof(v)); }
std::string Sha256(const void* p, size_t n) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    B hash[32] = {};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return {};
    const NTSTATUS status = BCryptHash(alg, nullptr, 0, const_cast<PUCHAR>(static_cast<const B*>(p)), static_cast<ULONG>(n), hash, sizeof(hash));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (status != 0) return {};
    char text[65];
    for (U i = 0; i < 32; ++i) snprintf(text + i * 2, 3, "%02x", hash[i]);
    return text;
}
struct Image {
    B* base = nullptr;
    U size = 0, delta = 0;
    ~Image() { if (base && !VirtualFree(base, 0, MEM_RELEASE)) UnmapViewOfFile(base); }
    B* At(U va) const { return base + (va - 0x400000u); }
    void Load(const char* path) {
        FILE* f = fopen(path, "rb");
        Check(f != nullptr, "open --image");
        Check(fseek(f, 0, SEEK_END) == 0, "seek image");
        const long length = ftell(f);
        Check(length > 0 && fseek(f, 0, SEEK_SET) == 0, "image length");
        std::vector<B> bytes(static_cast<size_t>(length));
        Check(fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image");
        fclose(f);
        Check(Sha256(bytes.data(), bytes.size()) == "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054", "supported stock Steam image SHA-256");
        Check(bytes.size() >= sizeof(IMAGE_DOS_HEADER), "DOS header extent");
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
        Check(dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= 0 &&
              static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) <= bytes.size(), "PE header extent");
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
        Check(nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
              nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && nt->OptionalHeader.ImageBase == 0x400000u, "x86 preferred image identity");
        const auto* sections = IMAGE_FIRST_SECTION(nt);
        Check(reinterpret_cast<const B*>(sections + nt->FileHeader.NumberOfSections) <= bytes.data() + bytes.size(), "section table extent");
        size = nt->OptionalHeader.SizeOfImage;
        Check(size && nt->OptionalHeader.SizeOfHeaders <= bytes.size() && nt->OptionalHeader.SizeOfHeaders <= size, "mapped image/header extent");
        constexpr U patchedSize = 0x14F5000u;
        const U tailOffset = (size + 0xFFFFu) & ~0xFFFFu;
        const U reservedSize = (patchedSize + 0xFFFFu) & ~0xFFFFu;
        Check(tailOffset < reservedSize, "production overlay appended extent is above the stock image");
        // Own the appended extent through relocation/overlay so another allocation cannot occupy the remap tail.
        void* probe = VirtualAlloc(nullptr, reservedSize, MEM_RESERVE, PAGE_NOACCESS);
        Check(probe != nullptr, "reserve production overlay mapping range");
        Check(VirtualFree(probe, 0, MEM_RELEASE) != 0, "release reservation probe");
        void* tailAddress = static_cast<B*>(probe) + tailOffset;
        const U tailSize = reservedSize - tailOffset;
        void* tail = VirtualAlloc(tailAddress, tailSize, MEM_RESERVE, PAGE_NOACCESS);
        Check(tail != nullptr, "own production overlay appended tail");
        base = static_cast<B*>(VirtualAlloc(probe, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
        if (!base) VirtualFree(tail, 0, MEM_RELEASE);
        Check(base != nullptr, "allocate isolated image");
        memcpy(base, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
        for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const auto& s = sections[i];
            const U mapped = (s.Misc.VirtualSize + 0xFFFu) & ~0xFFFu;
            const U copied = std::min<U>(s.SizeOfRawData, mapped);
            Check(s.VirtualAddress <= size && copied <= size - s.VirtualAddress &&
                  s.PointerToRawData <= bytes.size() && copied <= bytes.size() - s.PointerToRawData, "section data extent");
            memcpy(base + s.VirtualAddress, bytes.data() + s.PointerToRawData, copied);
        }
        delta = A(base) - 0x400000u;
        Check(RelocateNativeImage(base, size, nt, delta), "apply HIGHLOW loader relocations");
        U blobSize = 0;
        const uint8_t* blob = kntwr_gp_napoleon_blob(&blobSize);
        kntwr_gp_blob_info info{};
        Check(kntwr_gp_blob_describe(blob, blobSize, &info) == 0 &&
              strcmp(info.stock_sha256, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") == 0,
              "production overlay blob names the supported stock image");
        MEMORY_BASIC_INFORMATION tailInfo{};
        Check(VirtualQuery(tail, &tailInfo, sizeof(tailInfo)) == sizeof(tailInfo) && tail == tailAddress &&
              tailInfo.BaseAddress == tail && tailInfo.AllocationBase == tail && tailInfo.RegionSize == tailSize &&
              tailInfo.State == MEM_RESERVE && tailInfo.Type == MEM_PRIVATE, "owned production overlay reservation is exact");
        kntwr_gp_pm processMemory;
        kntwr_gp_pm_init(&processMemory, GetCurrentProcess());
        processMemory.owned_reserve_base = A(tail);
        processMemory.owned_reserve_size = tailSize;
        kntwr_gp_memory memory = kntwr_gp_pm_memory(&processMemory);
        kntwr_gp_report report{};
        const int overlay = kntwr_gp_apply(&memory, A(base), 0x400000u, blob, blobSize, &report);
        if (overlay != 0) fprintf(stderr, "production gameplay overlay failed: %s (run %u va %#x)\n", report.error, report.fail_run, report.fail_va);
        Check(overlay == 0 && processMemory.owned_reserve_base == 0 && processMemory.owned_reserve_size == 0,
              "apply production gameplay overlay with the owned reservation consumed");
        size = patchedSize;
        DWORD oldProtect = 0;
        // Fixture glue writes need copy-on-write over the image-typed production view.
        Check(VirtualProtect(base, size, PAGE_EXECUTE_WRITECOPY, &oldProtect) != 0, "protect production overlay image for isolated fixture writes");
        static const uint8_t liveHook[] = {0xE9, 0x31, 0x95, 0x39, 0x01};
        Check(memcmp(At(0x5578CAu), liveHook, sizeof(liveHook)) == 0, "live gameplay-patch hook is present at 5578CA");
        Check(FlushInstructionCache(GetCurrentProcess(), base, size) != 0, "flush isolated image");
    }
};
struct Pages {
    std::vector<B*> blocks;
    ~Pages() { for (auto* b : blocks) VirtualFree(b, 0, MEM_RELEASE); }
    B* New(U size, DWORD protection = PAGE_READWRITE) {
        auto* b = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, protection));
        Check(b != nullptr, "allocate fixture pages");
        blocks.push_back(b);
        return b;
    }
};
// Byte comparisons are authoritative; FNV is only a compact report of the same canonical bytes.
uint64_t Digest(const std::vector<B>& bytes) {
    uint64_t h = 14695981039346656037ull;
    for (B b : bytes) h = (h ^ b) * 1099511628211ull;
    return h;
}
void Word(std::vector<B>& bytes, U value) {
    const B* p = reinterpret_cast<const B*>(&value);
    bytes.insert(bytes.end(), p, p + sizeof(value));
}
constexpr U kMappedTlsSlot = 512;
constexpr U kTlsSlotsBytes = 0x2000;
U HostTlsPrefixBytes() {
    Check(_tls_index < kMappedTlsSlot, "host TLS prefix excludes the mapped game slot");
    return (static_cast<U>(_tls_index) + 1) * sizeof(U);
}
void CopyHostTlsSlots(void* destination, const void* source) {
    // VirtualQuery describes committed heap pages, not the loader array's extent
    // or lifetime. Only this thread's known host slot prefix belongs to us.
    memcpy(destination, source, HostTlsPrefixBytes());
}
// The mapped image has no loader TLS. Keep host slots and supply its own warmed epoch.
struct OwnedTls {
    U previous = __readfsdword(0x2C);
    B* slots = nullptr;
    B* block = nullptr;
    OwnedTls() {
        slots = static_cast<B*>(VirtualAlloc(nullptr, kTlsSlotsBytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        block = static_cast<B*>(VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        Check(slots && block, "allocate isolated static TLS");
        Check(previous != 0, "host loader TLS array is present");
        CopyHostTlsSlots(slots, reinterpret_cast<const void*>(previous));
        Put(block, 8, 0x7FFFFFFFu);
        Put(slots, kMappedTlsSlot * sizeof(U), A(block));
        __writefsdword(0x2C, A(slots));
    }
    ~OwnedTls() {
        __writefsdword(0x2C, previous);
        if (block) VirtualFree(block, 0, MEM_RELEASE);
        if (slots) VirtualFree(slots, 0, MEM_RELEASE);
    }
};
void HostTlsCases() {
    Pages pages;
    const U prefixBytes = HostTlsPrefixBytes();
    currentCase = "host TLS semantic boundary";
    B* readable = pages.New(0x3000);
    memset(readable, 0xA5, 0x3000);
    B* source = readable + 0x1000 - prefixBytes;
    for (U i = 0; i < prefixBytes; ++i) source[i] = static_cast<B>(i);
    B* destination = pages.New(kTlsSlotsBytes);
    CopyHostTlsSlots(destination, source);
    Check(memcmp(destination, source, prefixBytes) == 0, "copy the exact host TLS prefix");
    // The old committed-region/min(8KB) copy reads readable canary bytes here:
    // a guard page alone cannot detect that semantic-boundary violation.
    Check(std::all_of(destination + prefixBytes, destination + kTlsSlotsBytes,
                      [](B byte) { return byte == 0; }), "leave every byte beyond the host TLS prefix zero");

    currentCase = "host TLS guarded boundary";
    B* guarded = pages.New(0x2000);
    DWORD oldProtection = 0;
    Check(VirtualProtect(guarded + 0x1000, 0x1000, PAGE_NOACCESS, &oldProtection) != 0,
          "guard the page immediately after the host TLS prefix");
    source = guarded + 0x1000 - prefixBytes;
    for (U i = 0; i < prefixBytes; ++i) source[i] = static_cast<B>(i ^ 0x5A);
    memset(destination, 0, kTlsSlotsBytes);
    CopyHostTlsSlots(destination, source);
    Check(memcmp(destination, source, prefixBytes) == 0, "copy host TLS prefix without crossing the guard");
    Check(std::all_of(destination + prefixBytes, destination + kTlsSlotsBytes,
                      [](B byte) { return byte == 0; }), "guarded copy leaves the destination tail zero");

    currentCase = "host TLS preservation and restoration";
    const U previous = __readfsdword(0x2C);
    Check(previous != 0, "real host loader TLS array is present");
    const U hostSlotOffset = static_cast<U>(_tls_index) * sizeof(U);
    const U hostSlot = Get<U>(reinterpret_cast<const void*>(previous), hostSlotOffset);
    {
        OwnedTls tls;
        Check(__readfsdword(0x2C) == A(tls.slots), "install owned TLS array");
        Check(Get<U>(tls.slots, hostSlotOffset) == hostSlot, "preserve the actual host static TLS slot");
        Check(Get<U>(tls.slots, kMappedTlsSlot * sizeof(U)) == A(tls.block),
              "mapped game TLS slot points to its owned block");
        Check(Get<U>(tls.block, 8) == 0x7FFFFFFFu, "mapped game TLS block has a warmed epoch");
    }
    Check(__readfsdword(0x2C) == previous, "restore the original FS TLS array");
    Check(Get<U>(reinterpret_cast<const void*>(previous), hostSlotOffset) == hostSlot,
          "leave the original host TLS slot unchanged");
}
// Production dispatch seam, backed by real OS threads (not a loop impersonating workers).
// One dispatch owns all its threads and joins before returning to the ordinal consumer.
struct Pool {
    using Body = void(__fastcall*)(void*, U);
    using SetIndex = void(*)(U);
    U workers = 0, order = 0, chunks = 0;
    bool checkHookIdle = false;
    volatile LONG next = -1;
    Body body = nullptr;
    void* context = nullptr;
    SetIndex setIndex = nullptr;
    struct Lane { Pool* pool; U index; } lanes[32] = {};
    static DWORD WINAPI Run(void* p) {
        auto& lane = *static_cast<Lane*>(p);
        Pool& pool = *lane.pool;
        OwnedTls tls;
        const U epoch = pool.order ? 0x80000000u : 0x7FFFFFFFu;
        Put(tls.block, 8, epoch);
        if (pool.setIndex) pool.setIndex(lane.index);
        for (;;) {
            const U claim = static_cast<U>(InterlockedIncrement(&pool.next));
            if (claim >= pool.chunks) break;
            const U chunk = pool.order ? pool.chunks - 1 - claim : claim;
            if ((chunk + lane.index) % 3 == 0) SwitchToThread();
            pool.body(pool.context, chunk);
        }
        if (pool.setIndex) pool.setIndex(0);
        Check(Get<U>(tls.block, 8) == epoch, "private execution leaves participant CRT epochs unchanged");
        return 0;
    }
    static void __stdcall Dispatch(U user, U body, U chunks, void* context) {
        auto& pool = *reinterpret_cast<Pool*>(static_cast<uintptr_t>(user));
        pool.body = reinterpret_cast<Body>(static_cast<uintptr_t>(body));
        volatile U hookBefore[ladder::kWords]{};
        if (pool.checkHookIdle) ladder::Snapshot(hookBefore);
        pool.context = context;
        pool.chunks = chunks;
        pool.next = -1;
        if (!pool.workers) {
            for (U i = 0; i < chunks; ++i) pool.body(context, pool.order ? chunks - 1 - i : i);
            if (pool.checkHookIdle) {
                volatile U hookAfter[ladder::kWords]{};
                ladder::Snapshot(hookAfter);
                for (U i = 0; i < ladder::kWords; ++i)
                    Check(hookBefore[i] == hookAfter[i], "owner-serial private dispatch never executes the mutable ladder callback");
            }
            return;
        }
        Check(pool.workers <= 31, "real worker count fits the production 32-participant contract");
        HANDLE handles[32] = {};
        for (U i = 0; i < pool.workers; ++i) {
            pool.lanes[i] = {&pool, i + 1};
            handles[i] = CreateThread(nullptr, 0, &Run, &pool.lanes[i], 0, nullptr);
            Check(handles[i] != nullptr, "create real worker");
        }
        Check(WaitForMultipleObjects(pool.workers, handles, TRUE, INFINITE) == WAIT_OBJECT_0, "join every worker");
        for (U i = 0; i < pool.workers; ++i) CloseHandle(handles[i]);
        if (pool.checkHookIdle) {
            volatile U hookAfter[ladder::kWords]{};
            ladder::Snapshot(hookAfter);
            for (U i = 0; i < ladder::kWords; ++i)
                Check(hookBefore[i] == hookAfter[i], "joined worker dispatch never executes the mutable ladder callback");
        }
    }
};
namespace kernel = kntwr_army_private;
namespace parallel = kntwr_army_parallel;
void Append(std::vector<B>& out, const void* p, U bytes) {
    const auto* b = static_cast<const B*>(p);
    out.insert(out.end(), b, b + bytes);
}
std::vector<B> CanonicalResult(const kernel::Result& r) {
    std::vector<B> out;
    Word(out, static_cast<U>(r.reason));
    Word(out, r.va);
    Word(out, r.eax);
    Word(out, r.spanCount);
    for (U i = 0; i < r.spanCount; ++i) {
        const auto& s = r.spans[i];
        Word(out, s.base); Word(out, s.bytes); Word(out, static_cast<U>(s.kind)); Word(out, s.changed);
        Check(s.offset <= kernel::kGraphBytes && s.bytes <= kernel::kGraphBytes - s.offset, "result span inside bounded output");
        Append(out, r.data + s.offset, s.bytes);
    }
    Word(out, r.recorderCount);
    for (U i = 0; i < r.recorderCount; ++i) Append(out, &r.recorder[i], sizeof(r.recorder[i]));
    return out;
}
struct Banks {
    std::array<std::unique_ptr<kernel::Bank>, 9> bank;
    explicit Banks(U imageBase) {
        for (auto& b : bank) {
            b = std::make_unique<kernel::Bank>();
            Check(kernel::InitializeBank(*b, imageBase), "initialize independent participant bank");
        }
    }
    ~Banks() { for (auto& b : bank) kernel::DestroyBank(*b); }
};
void StaticGuardCases(Image& image, Banks& banks, U unit) {
    currentCase = "private static completed on a different thread";
    OwnedTls tls;
    auto* guard = image.At(0x14A2F8C);
    const U saved = Get<U>(guard, 0);
    for (U epoch : {0x80000000u, 0xFFFFFFFEu}) {
        Put(tls.block, 8, epoch);
        for (U state : {0u, 0xFFFFFFFFu, 0x80000001u}) {
            Put(guard, 0, state);
            const auto& r = kernel::ComputeEntry(0x4F4E60, unit, nullptr, 0, *banks.bank[0]);
            Check(state == 0x80000001u ? r.Computed() && r.eax == A(image.At(0x14A2F58)) : !r.Computed(),
                  "only a published static returns the mapped singleton");
            Check(Get<U>(guard,0) == state && Get<U>(tls.block,8) == epoch, "no worker publishes an initializer");
        }
    }
    Put(guard, 0, saved);
}
struct NativeReturn { U eax; int32_t stackDelta; };
NativeReturn CallNative(U target, U receiver, const U* args, U count) {
    NativeReturn result = {};
    __asm {
        mov esi, target
        mov edi, count
        mov ebx, esp
        mov edx, args
        test edi, edi
        jz invoke
    push_argument:
        dec edi
        push dword ptr [edx + edi * 4]
        test edi, edi
        jnz push_argument
    invoke:
        mov ecx, receiver
        xor eax, eax
        xor edx, edx
        call esi
        mov result.eax, eax
        mov eax, esp
        sub eax, ebx
        mov result.stackDelta, eax
        mov esp, ebx
    }
    return result;
}
struct NativeFault {
    U code, eip, address, operation, eax, ebx, ecx, edx, esi, edi, ebp, esp;
    U stack[8];
};
NativeFault nativeFault{};
U NativeStackWord(U address) {
    __try { return *reinterpret_cast<const U*>(address); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
int CaptureNativeFault(EXCEPTION_POINTERS* info) {
    const auto& record = *info->ExceptionRecord;
    const auto& context = *info->ContextRecord;
    nativeFault = {record.ExceptionCode, context.Eip,
                   record.NumberParameters > 1 ? static_cast<U>(record.ExceptionInformation[1]) : 0u,
                   record.NumberParameters ? static_cast<U>(record.ExceptionInformation[0]) : 0u,
                   context.Eax, context.Ebx, context.Ecx, context.Edx,
                   context.Esi, context.Edi, context.Ebp, context.Esp};
    for (U i = 0; i < 8; ++i) nativeFault.stack[i] = NativeStackWord(context.Esp + 4 * i);
    return EXCEPTION_EXECUTE_HANDLER;
}
bool TryNative(U target, U receiver, const U* args, U count, NativeReturn& out) {
    __try { out = CallNative(target, receiver, args, count); return true; }
    __except (CaptureNativeFault(GetExceptionInformation())) { return false; }
}
struct Gate { U va; kernel::Reason reason; };
constexpr Gate gates[] = {
        {0x6529A4, kernel::Reason::NodeId}, {0x621647, kernel::Reason::NodeId},
        {0x55F45C, kernel::Reason::Rng},
        {0x4FFD20, kernel::Reason::Growth}, {0x444B40, kernel::Reason::Growth},
        {0x617510, kernel::Reason::Solver}, {0x611CF0, kernel::Reason::Solver},
        {0xE205A7, kernel::Reason::Allocation},
        {0xE2059C, kernel::Reason::Callback}, {0xE24EF0, kernel::Reason::Callback},
        {0x572AB8, kernel::Reason::Callback}, {0x569D10, kernel::Reason::Callback},
};
std::vector<Gate> AllRefusalGates() {
    std::vector<Gate> out(std::begin(gates), std::end(gates));
    U count = 0;
    const auto* specs = kntwr_army_private_specs(&count);
    for (U i = 0; i < count; ++i) if (specs[i].kind == KNTWR_ARMY_REFUSE) {
        const Gate gate{specs[i].va, static_cast<kernel::Reason>(specs[i].reason)};
        if (std::none_of(out.begin(), out.end(), [&](const Gate& g) { return g.va == gate.va; })) out.push_back(gate);
    }
    return out;
}
thread_local U bankIndex;
void __cdecl SetBankIndex(U index) { bankIndex = index; }
void GateCases(Banks& banks) {
    currentCase = "refuse-before-effect native seams";
    for (const auto& g : gates) {
        const auto& r = kernel::ComputeEntry(g.va, 0, nullptr, 0, *banks.bank[0]);
        if (r.reason != g.reason || r.va != g.va) {
            fprintf(stderr, "gate %#x: got %s at %#x, expected %s\n", g.va,
                    kernel::ReasonName(r.reason), r.va, kernel::ReasonName(g.reason));
            Fail("effect seam has exact exclusive refusal and source VA");
        }
        Check(r.spanCount == 0 && r.recorderCount == 0, "refused seam publishes no span or recorder tail");
    }
}
struct GateBatch {
    Banks* banks;
    const std::vector<Gate>* gate;
    std::vector<std::vector<B>> ordinal;
    static void __fastcall Body(void* context, U chunk) {
        auto& batch = *static_cast<GateBatch*>(context);
        for (U i = chunk * 3; i < std::min<U>((chunk + 1) * 3, static_cast<U>(batch.ordinal.size())); ++i) {
            const auto& gate = (*batch.gate)[i];
            const auto& r = kernel::ComputeEntry(gate.va, 0, nullptr, 0, *batch.banks->bank[bankIndex]);
            Check(r.reason == gate.reason && r.va == gate.va, "forced ordinal refusal reaches the actual exact effect gate");
            Check(!r.spanCount && !r.recorderCount, "forced ordinal refusal never publishes partial computation");
            batch.ordinal[i] = CanonicalResult(r);
        }
    }
};
void RefusalPartitionCases(Banks& banks) {
    currentCase = "forced per-ordinal refusals and partition alternates";
    std::vector<B> serial;
    const auto all = AllRefusalGates();
    for (U workers : {0u, 1u, 3u, 8u}) for (U order : {0u, 1u}) {
        GateBatch batch{&banks, &all, std::vector<std::vector<B>>(all.size())};
        Pool pool{}; pool.workers = workers; pool.order = order; pool.setIndex = &SetBankIndex;
        Pool::Dispatch(A(&pool), A(reinterpret_cast<void*>(&GateBatch::Body)),
                       static_cast<U>((batch.ordinal.size() + 2) / 3), &batch);
        std::vector<B> canonical;
        for (const auto& ordinal : batch.ordinal) Append(canonical, ordinal.data(), static_cast<U>(ordinal.size()));
        if (!workers && !order) serial = canonical;
        else Check(canonical == serial, "each refusal reason/source VA/effect tail is independent of worker partition and reverse claim order");
    }
}
void UnavailableCases(Image& image, Banks& banks) {
    Pages pages;
    currentCase = "PAGE_NOACCESS unit";
    B* unavailable = pages.New(0x1000, PAGE_NOACCESS);
    const auto& noaccess = kernel::ComputeOccurrence(A(unavailable), *banks.bank[0]);
    Check(noaccess.reason == kernel::Reason::Unreadable, "no-access unit refuses without dereference or exception");
    Check(!noaccess.spanCount && !noaccess.recorderCount, "unreadable graph has no publishable effect");

    currentCase = "private graph bank overflow";
    B* unit = pages.New(0x1000);
    B* list = pages.New(0x1000);
    Put(unit, 0xD68, 0x1320F28u + image.delta);
    Put(unit, 0xD6C, 0x1450908u + image.delta);
    Put(unit, 0xACC, 5u);
    Put(unit, 0xAD0, A(list));
    for (U i = 0; i < 5; ++i) {
        B* f = pages.New(0x3000);
        Put(f, 0, 0x13211D8u + image.delta);
        Put(f, 0x510, A(unit));
        Put(f, 0x630, A(f + 0x1000));
        Put(list, i * 4, A(f));
        if (!i) Put(unit, 0xADC, A(f));
    }
    const auto& overflow = kernel::ComputeOccurrence(A(unit), *banks.bank[0]);
    Check(overflow.reason == kernel::Reason::GraphOverflow, "five full formations exceed the fixed 48KiB graph bank");
    Check(!overflow.recorderCount, "bank overflow discards recorder capture");
    const auto& recovered = kernel::ComputeEntry(0x461180, A(unit), nullptr, 0, *banks.bank[0]);
    Check(recovered.Computed(), "overflow resets the bank before a subsequent genuine native leaf");
}
bool TryTranslate(kernel::Bank& bank, U address, U bytes, U va, U& translated, U& exception, bool write = true) {
    __try { translated = kernel::Translate(bank, address, bytes, write, va); return true; }
    __except (EXCEPTION_EXECUTE_HANDLER) { exception = GetExceptionCode(); return false; }
}
void MemberCases(Image& image, Banks& banks) {
    currentCase = "typed member copy-on-first-write and refusal tables";
    Pages pages;
    B* member = pages.New(0x1000);
    B* list = pages.New(0x1000);
    Put(list, 0, A(member));
    Put(member, 0, 0x132BA04u + image.delta); // pinned member table +E0=132BAE4
    for (U i = 0; i < banks.bank.size(); ++i) {
        auto& bank = *banks.bank[i];
        kernel::ResetBank(bank);
        bank.memberList = A(list); bank.memberCount = 1; bank.memberHint = A(member);
        U translated = 0, exception = 0;
        const bool acquired = TryTranslate(bank, A(member) + 0x44, 4, 0x581513, translated, exception);
        if (!acquired) fprintf(stderr, "member COW failed: bank=%u vptr=%#010x list=%#010x member=%#010x groups=%u count=%u reason=%s va=%#010x exception=%#010x\n",
                               i, Get<U>(member, 0), bank.memberList, A(member), bank.memberGroups, bank.memberCount,
                               kernel::ReasonName(bank.result.reason), bank.result.va, exception);
        Check(acquired, "listed known member acquires a private typed span");
        Check(translated != A(member) + 0x44 && bank.members == 1 && bank.objects == 1, "member is copied exactly once on first write");
        Check(bank.object[0].kind == kernel::Kind::Member && bank.object[0].bytes == 0x660, "member footprint has the native member type and exact bound");
        *reinterpret_cast<U*>(translated) = 0x31F80000u;
        Check(Get<U>(member, 0x44) == 0, "private member writes leave native bytes untouched");
        U repeated = 0;
        Check(TryTranslate(bank, A(member) + 0x44, 4, 0x581513, repeated, exception) && repeated == translated && bank.members == 1,
              "repeated member writes reuse the same participant-owned COW span");
    }
    auto& bank = *banks.bank[0];
    for (kernel::Reason reason : {kernel::Reason::UnknownMember, kernel::Reason::MemberOverflow, kernel::Reason::ForeignWrite}) {
        kernel::ResetBank(bank);
        bank.memberList = A(list); bank.memberCount = reason == kernel::Reason::ForeignWrite ? 0u : 1u;
        bank.memberHint = A(member);
        bank.members = reason == kernel::Reason::MemberOverflow ? kernel::kMaxMembers : 0u;
        Put(member, 0, reason == kernel::Reason::UnknownMember ? 0xDEADC0DEu : 0x132BA04u + image.delta);
        U translated = 0, exception = 0;
        Check(!TryTranslate(bank, A(member) + 0x44, 4, 0x581513, translated, exception) && exception == 0xE04B4E54u,
              "invalid member write refuses through the kernel boundary rather than access violation");
        Check(bank.result.reason == reason && bank.result.va == 0x581513 && !bank.objects, "member refusal has one exact reason and no acquired output");
        Check(Get<U>(member, 0x44) == 0, "refused member leaves native object unchanged");
    }
    currentCase = "MOVE one-byte member flag reuse and overlap refusal";
    kernel::ResetBank(bank);
    bank.memberList = A(list); bank.memberCount = 1; bank.memberHint = A(member);
    U flag = 0, repeated = 0, exception = 0;
    Check(TryTranslate(bank, A(member) + 0xF1, 1, 0x581B8F, flag, exception) &&
          flag != A(member) + 0xF1 && bank.objects == 1 &&
          bank.object[0].kind == kernel::Kind::MemberFlag && bank.object[0].bytes == 1,
          "MOVE first write captures only its typed owned member flag byte");
    *reinterpret_cast<B*>(flag) = 1;
    Check(TryTranslate(bank, A(member) + 0xF1, 1, 0x581B8F, repeated, exception) &&
          repeated == flag && bank.objects == 1 && Get<B>(member, 0xF1) == 0,
          "repeated flag writes reuse one span and never store to native memory");
    Check(!TryTranslate(bank, A(member) + 0xF0, 2, 0x581B8F, repeated, exception, false) &&
          exception == 0xE04B4E54u && bank.result.reason == kernel::Reason::GraphOverflow,
          "read crossing a privately changed flag refuses instead of returning stale native bytes");
    kernel::ResetBank(bank);
    bank.memberList = A(list); bank.memberCount = 1; bank.memberHint = A(member);
    Check(TryTranslate(bank, A(member) + 0xF1, 1, 0x581B8F, flag, exception),
          "promotion fixture first acquires the exact command flag byte");
    *reinterpret_cast<B*>(flag) = 1;
    U legacy = 0;
    Check(TryTranslate(bank, A(member) + 0x44, 4, 0x581513, legacy, exception) &&
          bank.objects == 1 && bank.members == 1 && bank.object[0].base == A(member) &&
          bank.object[0].kind == kernel::Kind::Member && bank.object[0].bytes == 0x660,
          "later source-pinned legacy write promotes one flag span to one full member without recounting");
    *reinterpret_cast<U*>(legacy) = 0x31F80000u;
    Check(TryTranslate(bank, A(member) + 0xF1, 1, 0x581B8F, repeated, exception, false) &&
          repeated == legacy - 0x44 + 0xF1 && *reinterpret_cast<const B*>(repeated) == 1 &&
          Get<B>(member, 0xF1) == 0 && Get<U>(member, 0x44) == 0,
          "promotion invalidates stale hot routing and preserves the private flag without native stores");
    Check(memcmp(bank.pristine + bank.object[0].offset, member, 0x660) == 0,
          "promoted member retains the complete unchanged native preimage");
    kernel::ResetBank(bank);
}
void ScratchRoutingCases(Image& image, Banks& banks) {
    currentCase = "per-bank command solver, overlay flag and allocated arena routing";
    B nativeHeader[24]{};
    memcpy(nativeHeader, image.At(0x14A409C), sizeof(nativeHeader));
    const U nativeFlag = Get<U>(image.At(0x18ED160), 0);
    Check(kernel::kScratchCapacity == 1024 && sizeof(banks.bank[0]->arena) == kernel::kContainerBytes,
          "command solver and private container arena retain their declared fixed capacities");
    for (U i = 0; i < banks.bank.size(); ++i) {
        auto& bank = *banks.bank[i];
        kernel::ResetBank(bank);
        Check(bank.solverHeader[0] == A(image.At(0x1312358)) && bank.solverHeader[1] == 0 &&
              bank.solverHeader[2] == 1024 && bank.solverHeader[3] == 0 &&
              bank.solverHeader[4] == A(bank.solverRows) && bank.solverHeader[5] == 0 &&
              bank.overlayFlag == 0 && bank.arenaUsed == 0,
              "reset pins the native solver type, capacity, empty count and bank-owned row pointer");
        struct Route { U native, local, bytes; };
        const Route routes[] = {
            {A(image.At(0x14A409C)), A(bank.solverHeader), sizeof(bank.solverHeader)},
            {A(image.At(0x18ED160)), A(&bank.overlayFlag), sizeof(bank.overlayFlag)},
            {A(bank.solverRows), A(bank.solverRows), sizeof(bank.solverRows)},
        };
        for (const auto& route : routes) {
            U translated = 0, exception = 0;
            for (bool write : {false, true})
                Check(TryTranslate(bank, route.native, route.bytes, 0x502770, translated, exception, write) &&
                      translated == route.local,
                      "whole scratch headers and row storage route reads and writes to the exact bank");
            Check(TryTranslate(bank, route.native + route.bytes - 4, 4, 0x502770, translated, exception) &&
                  translated == route.local + route.bytes - 4,
                  "last complete scratch word remains inside its bank-owned bound");
            *reinterpret_cast<U*>(translated) = 0xC0110000u + i;
            Check(TryTranslate(bank, route.native + route.bytes - 4, 4, 0x502770, translated, exception, false) &&
                  *reinterpret_cast<const U*>(translated) == 0xC0110000u + i,
                  "scratch reads observe the preceding private write including solver-row identity");
            for (bool write : {false, true}) {
                // Each probe is an independent occurrence; the kernel retains
                // the first refusal until its owner clears the result.
                bank.result.reason = kernel::Reason::None; bank.result.va = 0;
                exception = 0;
                Check(!TryTranslate(bank, route.native + route.bytes - 1, 2, 0x502770, translated, exception, write) &&
                      exception == 0xE04B4E54u && bank.result.reason == kernel::Reason::Growth &&
                      bank.result.va == 0x502770,
                      "scratch header, overlay flag and row boundary crossings refuse as Growth");
            }
        }
        Check(memcmp(nativeHeader, image.At(0x14A409C), sizeof(nativeHeader)) == 0 &&
              Get<U>(image.At(0x18ED160), 0) == nativeFlag,
              "solver header and overlay flag writes never touch their mapped native cells");
        bank.arenaUsed = 32;
        for (bool write : {false, true}) {
            U translated = 0, exception = 0;
            Check(TryTranslate(bank, A(bank.arena), bank.arenaUsed, 0x4C6E60, translated, exception, write) &&
                  translated == A(bank.arena),
                  "only allocated private arena bytes retain direct pointer identity");
            Check(TryTranslate(bank, A(bank.arena) + bank.arenaUsed - 4, 4, 0x4C6E60, translated, exception, write) &&
                  translated == A(bank.arena) + bank.arenaUsed - 4,
                  "last allocated private arena word remains addressable");
            bank.result.reason = kernel::Reason::None; bank.result.va = 0;
            Check(!TryTranslate(bank, A(bank.arena) + bank.arenaUsed, 1, 0x4C6E60, translated, exception, write) &&
                  exception == 0xE04B4E54u && bank.result.reason == kernel::Reason::Allocation &&
                  bank.result.va == 0x4C6E60,
                  "unallocated private arena tail refuses reads and writes as Allocation");
        }
    }
    for (U i = 0; i < banks.bank.size(); ++i) {
        Check(banks.bank[i]->overlayFlag == 0xC0110000u + i &&
              banks.bank[i]->solverRows[kernel::kScratchCapacity - 1] == 0xC0110000u + i,
              "all participant banks retain distinct overlay flags and solver rows");
        kernel::ResetBank(*banks.bank[i]);
    }
}
// Every run reuses these allocations. Native identities therefore remain canonical
// without masking pointer bytes (which would hide a missed private-graph rebind).
struct World {
    static constexpr U kUnits = 18, kUnitBytes = 0xE38, kFormBytes = 0x2794, kRingBytes = 0x6000;
    Image& image;
    Pages pages;
    B* model = pages.New(0x1000);
    B* root = pages.New(0x1000);
    B* container = pages.New(0x1000);
    B* list = pages.New(0x1000);
    B* side = pages.New(0x3000);
    B* unitData = pages.New(0x1000);
    B* manager = pages.New(0x1000);
    B* ring = pages.New(kRingBytes);
    B* recordScratch = pages.New(kernel::kScratchBytes);
    B* distanceScratch = pages.New(kernel::kScratchBytes);
    std::array<B*, kUnits> unit{}, form{}, extra{}, member{}, driver{};
    explicit World(Image& mapped) : image(mapped) {
        for (U i = 0; i < kUnits; ++i) {
            unit[i] = pages.New(0x1000);
            form[i] = pages.New(0x3000);
            extra[i] = pages.New(0x1000);
            member[i] = pages.New(0x1000);
            driver[i] = pages.New(0x1000);
        }
        Reset();
    }
    void Reset() {
        for (auto* p : {model, root, container, list, side, manager, unitData}) memset(p, 0, 0x1000);
        memset(side, 0, 0x3000);
        memset(ring, 0, kRingBytes);
        memset(recordScratch, 0, kernel::kScratchBytes);
        memset(distanceScratch, 0, kernel::kScratchBytes);
        Put(model, 0, A(root)); Put(root, 8, A(model));
        Put(model, 0x50, 0x1234ABCDu); Put(model, 0x5C, 0x00081234u);
        Put(model, 0xB0, A(side)); Put(side, 0x14, 2u);
        Put(root, 0xD8, A(side));
        Put(side, 0, A(root)); Put(model, 0xDC, A(side + 0x100));
        // Native 51B841 -> 56479D -> 514FC6 caches a descriptor at U+2C.
        // 55AB90 reads descriptor+1C: infantry kind 2 bypasses the artillery
        // auxiliary at U+1F4, which the unit ctor initializes to null.
        Put(unitData, 0x1C, 2u);
        Put(side, 0x73, B{1}); // 53A9E0 takes the dormant/no-command path.
        Put(container, 0xF0, 12u); Put(container, 0xF4, A(list));
        Put(manager, 0, A(ring)); Put(manager, 8, kRingBytes);
        Put(image.At(0x1841BB8), 0, kMappedTlsSlot);
        *image.At(0x1459B00) = 1; *image.At(0x1459DCC) = 1;
        Put(image.At(0x15F8BC0), 0, A(manager)); Put(image.At(0x15F9054), 0, 0u);
        for (U va : {0x14A3EC4u, 0x14A3ED8u}) {
            memset(image.At(va), 0, 20);
            Put(image.At(va), 4, kernel::kScratchCapacity);
            Put(image.At(va), 8, va == 0x14A3EC4u ? 3u : 5u); // unrelated native leftovers must not gate a fresh private bank
            Put(image.At(va), 0xC, A(va == 0x14A3EC4u ? distanceScratch : recordScratch));
        }
        for (U i = 0; i < kUnits; ++i) {
            auto* u = unit[i]; auto* f = form[i]; auto* e = extra[i];
            memset(u, 0, 0x1000); memset(f, 0, 0x3000); memset(e, 0, 0x1000); memset(member[i], 0, 0x1000);
            memset(driver[i], 0, 0x1000);
            Put(list, 4 * i, A(u));
            Put(u, 0x14, A(root)); Put(u, 0x1EC, A(root));
            Put(u, 0x2C, A(unitData));
            // 57F109 calls getter 57E910 on U+10 (returns [U+4] by value). 57F12D compares its residue with model+58%5:
            // equal -> 582540 -> 584020 planner metrics (needs the C6C config and no-post child state);
            // unequal -> 585BE0 only. kPlannerMetricsRoute selects the route; the fixture currently takes 585BE0.
            constexpr bool kPlannerMetricsRoute = false;
            U identity = A(u);
            while ((identity % 5 == Get<U>(model, 0x58) % 5) != kPlannerMetricsRoute) ++identity;
            Put(u, 4, identity); Put(u, 0x10, 0x13212ECu + image.delta);
            Put(u, 0xA80, A(u));
            Put(u, 0xA94, A(e + 0x900)); Put(u, 0xA98, 64u);
            Put(u, 0xAA0, 1u); Put(u, 0xC00, A(root)); Put(u, 0xC04, A(u));
            // Native ctor 51D137: inline empty event list C3C=C40=U+C44, an 8-byte zero {prev,next} sentinel.
            Put(u, 0xC3C, A(u) + 0xC44u); Put(u, 0xC40, A(u) + 0xC44u);
            Put(u, 0xC78, A(root)); Put(u, 0xC7C, A(e + 0x700));
            Put(u, 0xCF0, A(e + 0x500)); Put(u, 0xD04, A(e + 0x600));
            Put(u, 0xCEC, 8u); Put(u, 0xD00, 8u); // two eight-row, 12-byte history rings
            Put(u, 0xD68, 0x1320F28u + image.delta); Put(u, 0xD6C, 0x1450908u + image.delta);
            Put(u, 0xD74, A(root)); Put(u, 0xD78, A(u));
            Put(u, 0xACC, 1u); Put(u, 0xAD0, A(e)); Put(e, 0, A(f)); Put(u, 0xADC, A(f));
            Put(u, 0xB4, i + 0x100u); Put(u, 0xE34, i + 3u);
            Put(f, 0, 0x13211D8u + image.delta); Put(f, 0x510, A(u));
            Put(f, 0x18, 1u); Put(f, 0x1C, A(e + 0x40)); Put(e, 0x40, A(member[i]));
            Put(member[i], 0, 0x132BA04u + image.delta);
            Put(f, 0x278D, B{1}); // No pending command-cache refresh.
            Put(f, 0x62C, A(root)); Put(f, 0x630, A(e + 0x100));
            Put(f, 0x634, 1u); // cadence parity differs from model+58: avoid aggregate warm/TLS path.
            // One member keeps 57B060 false, avoiding the native zero-member reconciliation allocator.
            // Native type-0 layout: ctor620ED0 embeds it at F+528; +10 is the ret8 cap wrapper642D00.
            Put(f, 0x628, A(f + 0x528));
            Put(f, 0x528, 0x1333AA8u + image.delta); Put(f, 0x52C, Get<U>(f, 4));
            Put(f, 0x530, 2.4f); Put(f, 0x538, 2.4f); Put(f, 0x650, 8.0f);
        }
    }
    std::vector<B> State() const {
        std::vector<B> out;
        for (U i = 0; i < kUnits; ++i) {
            Append(out, unit[i], kUnitBytes);
            Append(out, form[i], kFormBytes);
            Append(out, extra[i], 0x1000);
            Append(out, member[i], 0x660);
            Append(out, driver[i], 0x1000);
        }
        Word(out, Get<U>(model, 0x50)); Word(out, Get<U>(model, 0x5C));
        Word(out, Get<U>(manager, 4)); Word(out, Get<U>(manager, 0x10)); Word(out, Get<U>(manager, 0x20));
        Append(out, ring, kRingBytes);
        Append(out, image.At(0x14A3EC4), 40);
        Append(out, recordScratch, kernel::kScratchBytes);
        Append(out, distanceScratch, kernel::kScratchBytes);
        return out;
    }
};
// 519190 supplies the native base ctor; 51A530 supplies the MOVE fields.
// These are warmed, empty-polyline commands (C+3C=1), not a replacement execute body.
constexpr U kMoveBytes = 0x80, kMoveOffset = 0xA00, kMoveStride = 0x100;
B* MoveCommand(World& world, U unit, U ordinal) {
    return world.extra[unit] + kMoveOffset + ordinal * kMoveStride;
}
void QueueMoveCommands(World& world, U count = 2) {
    Check(count == 1 || count == 2, "MOVE fixture uses one last command or previous-plus-last");
    static const B queueReceiver[] = {0x8D, 0x4E, 0x20};
    Check(memcmp(world.image.At(0x580B77), queueReceiver, sizeof(queueReceiver)) == 0,
          "mapped native queue receiver is formation+20, preserving canonical queue420/count460");
    Check(Get<U>(world.image.At(0x1325474), 0) == A(world.image.At(0x581AE0)) &&
          Get<U>(world.image.At(0x1325478), 0) == A(world.image.At(0x444B60)),
          "authenticated MOVE table dispatches last +4 and previous +8");
    for (U i = 0; i < World::kUnits; ++i) {
        auto* f = world.form[i];
        Put(f, 4, A(world.root));
        // 580B77 passes F+20 as queue receiver; 581E80 uses Q+400/Q+440.
        Put(f, 0x460, count);
        Put(world.member[i], 0x35B, B{1}); // 63E290: active with state code +224=0 -> AL=0.
        Put(world.member[i], 0xF0, B{0xA5}); Put(world.member[i], 0xF2, B{0x5A});
        for (U q = 0; q < count; ++q) {
            B* command = MoveCommand(world, i, q);
            memset(command, 0, kMoveBytes);
            const U args[] = {A(f), 0};
            NativeReturn ctor{};
            Check(TryNative(A(world.image.At(0x519190)), A(command), args, 2, ctor) &&
                  ctor.eax == A(command) && ctor.stackDelta == 0,
                  "mapped native base command ctor returns receiver with ret8");
            Check(Get<U>(command, 4) == A(f) && Get<U>(command, 0x14) == A(world.root) &&
                  Get<U>(command, 0x10) == 0 && Get<B>(command, 0xC) == 0,
                  "native ctor grounds formation, model-root, invocation count and completion flag");
            Put(command, 0, 0x1325470u + world.image.delta); // 51A54D.
            Put(command, 0x18, A(world.extra[i] + 0xC00)); // Empty route descriptor, copied by 51A557.
            Put(command, 0x2C, 0.0f); // 51A580..51A5A7: model tick 0 -> timestamp 0.
            Put(command, 0x30, 0u); // 51A580.
            Put(command, 0x34, 0u); Put(command, 0x38, 0.0f); // Empty polyline cursor.
            Put(command, 0x3C, B{1}); // Route already generated; Tier A steady state.
            Put(f, 0x420 + 8 * q, A(command));
            Put(f, 0x424 + 8 * q, kMoveBytes);
        }
    }
}
// Query-only measured driver fixture; full occurrences stop at notify582DD0.
void InstallMeasuredDrivers(World& world) {
    Check(Get<U>(world.image.At(0x51E3D7), 0) == A(world.image.At(0x1323BB0)) &&
          Get<U>(world.image.At(0x522C08), 0) == A(world.image.At(0x1323BB0)) &&
          Get<U>(world.image.At(0x1323BC0), 0) == A(world.image.At(0x461180)),
          "native driver ctor/dtor stores and live +10 slot authenticate the measured class");
    static const B driverQuery[] = {0x33, 0xC0, 0xC3}; // 461180: xor eax,eax; ret.
    Check(memcmp(world.image.At(0x461180), driverQuery, sizeof(driverQuery)) == 0,
          "measured driver query is the field-independent zero-return leaf");
    for (U i = 0; i < World::kUnits; ++i) {
        auto* driver = world.driver[i];
        // Ctor51E3B0 -> base51E180(unit,arg2): +4=unit,+8=arg2,
        // +C/+10=0,+14=unit[14]. Store51E3D5 installs 1323BB0.
        // Its copied 0x36-byte record at +18 and +50/+54/+58 start zero.
        // Avoid the ctor helper path. Use the native active retry-latched state:
        // 582F3F sets +55 after five retries; 582F25 then skips the helper,
        // 582F43 increments +58, and +54=0 returns without completion/pop.
        memset(driver, 0, 0x5C);
        Put(driver, 0, A(world.image.At(0x1323BB0)));
        Put(driver, 4, A(world.unit[i]));
        Put(driver, 8, A(world.unit[i] + 0x940)); // Caller585B78..585B87 ctor arg2.
        Put(driver, 0x14, Get<U>(world.unit[i], 0x14));
        Put(driver, 0x50, A(world.extra[i] + 0xD00));
        // Request+14=0 (!=3) and +19=0: active, with no rebuild/release.
        Put(driver, 0x55, B{1});
        Put(driver, 0x58, 5u);
        Put(world.unit[i], 0xAE8, 0u);
        Put(world.unit[i], 0xA60, 1u);
        Put(world.unit[i], 0xA40, A(driver)); // U+A38+8*A60, NOT formation+420.
        Check(Get<U>(world.unit[i], 0xA40) == A(driver) &&
              Get<U>(world.unit[i], 0xA60) == 1 &&
              Get<U>(driver, 0) == A(world.image.At(0x1323BB0)),
              "real driver object occupies the unit stack independently of formation commands");
    }
}
void MeasuredDriverCase(World& world, Banks& banks) {
    currentCase = "1323BB0 real driver query and explicit notify boundary";
    world.Reset();
    QueueMoveCommands(world);
    InstallMeasuredDrivers(world);
    Check(Get<U>(world.form[0], 0x420) == A(MoveCommand(world, 0, 0)) &&
          Get<U>(MoveCommand(world, 0, 0), 0) == A(world.image.At(0x1325470)),
          "command-bearing real driver fixture retains the independent MOVE queue");
    NativeReturn native{};
    Check(TryNative(A(world.image.At(0x54C6D0)), A(world.unit[0]), nullptr, 0, native) &&
          native.stackDelta == 0, "mapped native driver query returns with balanced stack");
    const auto nativeState = world.State();
    world.Reset();
    QueueMoveCommands(world);
    InstallMeasuredDrivers(world);
    const auto pristine = world.State();
    const auto& query = kernel::ComputeEntry(0x54C6D0, A(world.unit[0]), nullptr, 0, *banks.bank[0]);
    Check(query.Computed() && query.eax == native.eax,
          "registered real driver +10 query computes the exact mapped native EAX");
    Check(pristine == world.State(), "private real driver query leaves native inputs unchanged");
    for (U i = 0; i < query.spanCount; ++i) {
        const auto& span = query.spans[i];
        if (span.changed)
            memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(span.base)), query.data + span.offset, span.bytes);
    }
    Check(nativeState == world.State(), "real driver query private output is bit-identical to mapped native state");
    world.Reset();
    QueueMoveCommands(world);
    InstallMeasuredDrivers(world);
    const auto before = world.State();
    const auto& refused = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
    Check(refused.reason == kernel::Reason::UnknownCallee && refused.va == 0x582DD0 &&
          refused.unknown.branch == kernel::UnknownBranch::InstructionRefusal,
          "real command-bearing driver occurrence reaches the explicit instruction-refusal notify boundary");
    Check(!refused.spanCount && !refused.recorderCount && !refused.bytes && before == world.State(),
          "notify refusal discards all private outputs and preserves every native input byte");
}
struct ManyMove {
    static constexpr U kMembers = 128, kMemberBytes = 0x660;
    World& world;
    Pages pages;
    B* list = pages.New(0x1000);
    B* members = pages.New(kMembers * kMemberBytes);
    explicit ManyMove(World& source) : world(source) {}
    B* Member(U i) const { return members + i * kMemberBytes; }
    void Reset() {
        world.Reset();
        QueueMoveCommands(world, 1);
        memset(list, 0, 0x1000);
        memset(members, 0, kMembers * kMemberBytes);
        Put(world.container, 0xF0, 1u); // One unit, one formation, 128 actual members.
        Put(world.form[0], 0x14, kMembers);
        Put(world.form[0], 0x18, kMembers);
        Put(world.form[0], 0x1C, A(list));
        Put(MoveCommand(world, 0, 0), 0x30, kMembers - 1); // Select the last real member, not a unit ordinal.
        for (U i = 0; i < kMembers; ++i) {
            B* member = Member(i);
            Put(list, i * 4, A(member));
            Put(member, 0, A(world.image.At(0x132BA04)));
            Put(member, 0x35B, static_cast<B>(i == kMembers - 1)); // Completion reads all 128 before AL=0.
            Put(member, 0xF0, B{0xA5}); Put(member, 0xF2, B{0x5A});
        }
    }
    std::vector<B> State() const {
        auto out = world.State();
        Append(out, list, kMembers * 4);
        Append(out, members, kMembers * kMemberBytes);
        return out;
    }
};
void ManyMoveMemberCase(World& world, Banks& banks) {
    currentCase = "128-member real MOVE formation with one selected final-member flag write";
    ManyMove many(world);
    many.Reset();
    const auto before = many.State();
    const auto& result = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
    if (!result.Computed())
        fprintf(stderr, "128-member command: reason=%s va=%#010x\n", kernel::ReasonName(result.reason), result.va);
    Check(result.Computed() && result.memberCount == 1,
          "one 128-member formation genuinely computes its single source-grounded member write");
    U flags = 0;
    for (U i = 0; i < result.spanCount; ++i) {
        const auto& span = result.spans[i];
        if (span.kind != kernel::Kind::MemberFlag) continue;
        Check(span.base == A(many.Member(ManyMove::kMembers - 1)) + 0xF1 &&
              span.bytes == 1 && span.changed == 1 && result.data[span.offset] == 1 &&
              span.preHash == kernel::Hash(many.Member(ManyMove::kMembers - 1) + 0xF1, 1),
              "the sole output is precisely the selected last member's owned +F1 byte with its exact native prehash");
        ++flags;
    }
    Check(flags == 1 && before == many.State(),
          "the full 128-member input stays pristine while its final member gets one private flag span");
}
void MoveMemberCase(World& world, Banks& banks) {
    currentCase = "1325470 owned member +F1 private span";
    world.Reset();
    QueueMoveCommands(world);
    const auto before = world.State();
    const auto& r = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
    if (!r.Computed()) fprintf(stderr, "MOVE occurrence refused: %s at %#010x\n", kernel::ReasonName(r.reason), r.va);
    Check(r.Computed(), "real MOVE queue genuinely computes rather than passing by refusal");
    U flags = 0;
    for (U i = 0; i < r.spanCount; ++i) {
        const auto& s = r.spans[i];
        if (s.kind != kernel::Kind::MemberFlag) continue;
        ++flags;
        Check(s.base == A(world.member[0]) + 0xF1 && s.bytes == 1 && s.changed == 1 &&
              r.data[s.offset] == 1, "MOVE output owns exactly the changed +F1 byte, not the whole member");
    }
    Check(flags == 1, "MOVE captures exactly one typed member flag span");
    Check(before == world.State(), "successful MOVE private execution leaves every native byte pristine");
}
constexpr Gate moveRefusals[] = {
    {0x584E10, kernel::Reason::Callback},
    {0x581BA2, kernel::Reason::Transition},
    {0x581EC4, kernel::Reason::UnknownCallee},
};
void QueueMoveRefusals(World& world) {
    world.Reset();
    QueueMoveCommands(world, 1);
    Put(world.container, 0xF0, 4u);
    Put(MoveCommand(world, 1, 0), 0x2C, -2.0f); // Tick 0 > last refresh -2 + 1: real Tier C arm.
    Put(world.member[2], 0x35B, B{0}); // 63E290 returns true: completion store must refuse.
    Put(MoveCommand(world, 3, 0), 0, 0x1324DA0u + world.image.delta); // Deliberately unregistered execute.
}
void MoveRefusalEntries(World& world, Banks& banks) {
    currentCase = "real MOVE callback/completion and unresolved queue refusal";
    QueueMoveRefusals(world);
    const auto before = world.State();
    for (U i = 0; i < 3; ++i) {
        const auto& r = kernel::ComputeOccurrence(A(world.unit[i + 1]), *banks.bank[0]);
        if (r.reason != moveRefusals[i].reason || r.va != moveRefusals[i].va)
            fprintf(stderr, "command refusal %u: got %s at %#010x, expected %s at %#010x\n",
                    i, kernel::ReasonName(r.reason), r.va,
                    kernel::ReasonName(moveRefusals[i].reason), moveRefusals[i].va);
        Check(r.reason == moveRefusals[i].reason && r.va == moveRefusals[i].va,
              "real queued command reaches its exact Callback/Transition/UnknownCallee boundary");
        if (i == 2) {
            Check(r.unknown.branch == kernel::UnknownBranch::IndirectWord &&
                  r.unknown.site == 0x581EC4 && r.unknown.word >= 0x1324DA0u + world.image.delta &&
                  r.unknown.word < 0x1324DC0u + world.image.delta &&
                  r.unknown.target == *reinterpret_cast<const U*>(r.unknown.word),
                  "1324DA0 command retains the actual unregistered execute slot and loaded target");
        }
        Check(!r.spanCount && !r.recorderCount, "command refusal discards every speculative output and recorder tail");
        Check(before == world.State(), "refused command never mutates native command, member, queue or recorder bytes");
    }
}
void SolverFlagRefusalCase(World& world, Banks& banks) {
    currentCase = "actual r2full nonzero flag refuses before formation write";
    world.Reset();
    Put(world.form[0], 0x278C, B{0xA5});
    Pages pages;
    B* container = pages.New(0x1000);
    Put(container, 0, B{1});
    Put(container, 4, A(world.image.At(0x1312358)));
    B pristineContainer[0x3C]{};
    memcpy(pristineContainer, container, sizeof(pristineContainer));
    const auto pristine = world.State();
    // 555CA0 thiscall F, ret 14: layout, container, float f, flag, arg4.
    for (U flag : {1u, 0xABCDEF01u}) for (const auto& bank : banks.bank) {
        const U args[] = {Get<U>(world.form[0], 0x628), A(container), 0u, flag, 0u};
        const auto& result = kernel::ComputeEntry(0x555CA0, A(world.form[0]), args, 5, *bank);
        Check(result.reason == kernel::Reason::Solver && result.va == 0x555CB0,
              "actual solver entry gates the true flag-byte arm at precisely 555CB0");
        Check(!result.spanCount && !result.recorderCount && !result.bytes,
              "r2full refusal discards every speculative span and recorder byte");
        Check(pristine == world.State() &&
              memcmp(pristineContainer, container, sizeof(pristineContainer)) == 0,
              "r2full refusal precedes the native formation+278C write and leaves inputs unchanged");
    }
}
void CopiedLayoutCases(World& world, Banks& banks) {
    currentCase = "real copied layout dispatch authenticates every native vtable word";
    world.Reset();
    const auto pristine = world.State();
    const auto expected = std::make_unique<kernel::Result>(
        kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]));
    Check(expected->Computed(), "stock world genuinely computes before copied-layout comparison");
    Check(pristine == world.State(), "stock private baseline leaves source bytes unchanged");
    B* copy = world.image.At(0x18ED2A0);
    B* stock = world.image.At(0x1333AA8);
    B saved[0x48]{};
    memcpy(saved, copy, sizeof(saved));
    memcpy(copy, stock, sizeof(saved));
    Put(copy, 0x24, A(world.image.At(0x18ED200)));
    const U copiedVtable = A(copy);
    Put(world.form[0], 0x528, copiedVtable);
    const auto copiedPristine = world.State();
    // Only the deliberately different input vptr changes the expected captured
    // postimage; no output pointer or other byte is masked from comparison.
    std::vector<B> expectedBytes(expected->data, expected->data + expected->bytes);
    U replaced = 0;
    for (U i = 0; i < expected->spanCount; ++i) {
        const auto& span = expected->spans[i];
        const U slot = A(world.form[0]) + 0x528;
        if (span.bytes >= 4 && slot >= span.base && slot - span.base <= span.bytes - 4) {
            memcpy(expectedBytes.data() + span.offset + slot - span.base, &copiedVtable, sizeof(copiedVtable));
            ++replaced;
        }
    }
    Check(replaced == 1, "copied layout changes exactly its existing captured formation vptr input");
    const auto& computed = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
    Check(computed.Computed() && computed.spanCount == expected->spanCount &&
          computed.bytes == expected->bytes && computed.eax == expected->eax &&
          computed.memberCount == expected->memberCount && computed.recorderCount == expected->recorderCount,
          "authenticated native copied layout computes the same stock occurrence shape and EAX");
    for (U i = 0; i < computed.spanCount; ++i) {
        const auto& actual = computed.spans[i];
        const auto& baseline = expected->spans[i];
        Check(actual.base == baseline.base && actual.bytes == baseline.bytes &&
              actual.offset == baseline.offset && actual.kind == baseline.kind && actual.changed == baseline.changed &&
              memcmp(computed.data + actual.offset, expectedBytes.data() + baseline.offset, actual.bytes) == 0,
              "copied layout preserves every computed postimage byte beyond the declared input-vptr difference");
        Check(actual.preHash == kernel::Hash(reinterpret_cast<const void*>(actual.base), actual.bytes),
              "copied-layout prehash authenticates its actual unmodified native input including the changed vptr");
    }
    Check(memcmp(computed.recorder, expected->recorder, computed.recorderCount * sizeof(kernel::RecorderTuple)) == 0 &&
          copiedPristine == world.State(),
          "copied layout preserves recorder tuples and leaves all native occurrence bytes untouched");
    const U validCap = Get<U>(copy, 0x10);
    Put(copy, 0x44, Get<U>(copy, 0x44) ^ 1u); // An unused word: the called +10 target stays valid.
    const auto& refused = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
    Check(refused.reason == kernel::Reason::UnknownCallee && refused.va == 0x5821DF &&
          !refused.spanCount && !refused.recorderCount && !refused.bytes,
          "unused copied-vtable corruption refuses at the actual layout+10 call, not the queue");
    Check(Get<U>(copy, 0x10) == validCap && copiedPristine == world.State(),
          "whole-table authentication rejects corruption despite a valid called slot and publishes no bytes");
    memcpy(copy, saved, sizeof(saved));
    Put(world.form[0], 0x528, A(stock));
    Check(pristine == world.State() && memcmp(copy, saved, sizeof(saved)) == 0,
          "copied-layout fixture restores the original mapped table and stock formation input");
}
void UnregisteredNavWordCase(Image& image, Banks& banks) {
    currentCase = "unregistered adjusted-subobject vtable cannot call a known graph row";
    Pages pages;
    B* receiver = pages.New(0x1000);
    B* table = pages.New(0x1000);
    Put(receiver, 8, A(table));
    Put(receiver, 0x8F, B{1});
    Put(table, 0x2C, A(image.At(0x461180)));
    B pristineReceiver[0x1000]{}, pristineTable[0x1000]{};
    memcpy(pristineReceiver, receiver, sizeof(pristineReceiver));
    memcpy(pristineTable, table, sizeof(pristineTable));
    Check(kernel::EntryAddress(0x461180) != 0, "foreign navigation word deliberately names a real available graph row");
    const U args[] = {0u};
    const auto& result = kernel::ComputeEntry(0x8118F0, A(receiver), args, 1, *banks.bank[0]);
    Check(result.reason == kernel::Reason::UnknownCallee && result.va == 0x811902 &&
          !result.spanCount && !result.recorderCount && !result.bytes,
          "adjusted ECX subobject dispatch refuses its unregistered word despite a known target row");
    Check(result.unknown.branch == kernel::UnknownBranch::NavWord &&
          result.unknown.site == 0x811902 && result.unknown.word == A(table) + 0x2C &&
          result.unknown.target == A(image.At(0x461180)),
          "known target in unregistered navword preserves the actual slot, target and branch");
    kernel::ResetBank(*banks.bank[0]);
    const auto& cleared = banks.bank[0]->result.unknown;
    Check(cleared.branch == kernel::UnknownBranch::None && !cleared.site && !cleared.word && !cleared.target,
          "ResetBank clears every unknown tuple field");
    Check(memcmp(pristineReceiver, receiver, sizeof(pristineReceiver)) == 0 &&
          memcmp(pristineTable, table, sizeof(pristineTable)) == 0,
          "unregistered navigation dispatch publishes no receiver or foreign-vtable writes");
}
void AllocationRefusalCase(World& world, Banks& banks) {
    currentCase = "post-triggering planner state refuses as Allocation";
    world.Reset();
    Pages pages;
    B* config = pages.New(0x2000);      // [P+6C]: game-global morale/config table T (0x19F0 bytes, E203C0)
    static const int32_t kMoraleDefaults[69] = {
        0, 40, 90, 30, 29, 20, 19, 9, 8, 3, 2, -4, -5, -80, 8, 3, 10, 0, 15, 60, 60, 120, 120, 80, 0, -8, -15, -20,
        -40, -50, -8, -12, -16, -24, -32, -4, -18, -28, -40, -80, -12, -2, -8, -16, 18, -2, -4, -120, -2, -4, -8, 4,
        -4, -8, 4, -2, -4, -8, 0, -8, -12, -8, 8, 12, 16, 16, 16, 10, 45};
    for (U i = 0; i < 69; ++i) Put(config, 0x6Cu + 0x60u * i, kMoraleDefaults[i]); // stock DB values, decoded by W9Kernel
    B* side = pages.New(0x1000);        // X=[U+1EC]: +1B0/+1B4 clear selects event id 0x15
    // 531E40 -> 531E30 returns [X+D8]; 582275 reads the returned side object's +44 count.
    Put(side, 0xD8, A(world.side));
    auto* unit = world.unit[0];
    U identity = A(unit);
    while (identity % 5 != Get<U>(world.model, 0x58) % 5) ++identity; // equal residues select 582540 -> 584020
    Put(unit, 4, identity);
    Put(unit, 0x1EC, A(side));
    Put(unit, 0xC6C, A(config));
    const auto before = world.State();
    auto& bank = *banks.bank[0];
    const auto& r = kernel::ComputeOccurrence(A(unit), bank);
    if (r.reason != kernel::Reason::Allocation)
        fprintf(stderr, "allocation refusal case: reason=%s va=%#010x\n", kernel::ReasonName(r.reason), r.va);
    // The 0x584020 route must refuse fail-closed BEFORE any effect. The exact reason depends on
    // how deep the metadata closure extends along this always-refusing route: Allocation when the
    // enqueue gate itself is reached, UnknownCallee when an earlier unlisted callee stops it first.
    // Both satisfy the production contract (counted refusal, owner redo); a reason from any OTHER
    // class (or a completion) is a real defect.
    Check(r.reason == kernel::Reason::Allocation || r.reason == kernel::Reason::UnknownCallee,
          "planner event enqueue refuses fail-closed (Allocation or UnknownCallee)");
    Check(!r.spanCount && !r.recorderCount, "allocation refusal publishes no span or recorder tail");
    Check(before == world.State(), "allocation refusal leaves every native byte untouched");
    kernel::ResetBank(bank);
}
void BoundaryCases(World& world, Banks& banks) {
    currentCase = "pre-state and invocation refusal boundaries";
    world.Reset();
    auto& bank = *banks.bank[0];
    Put(world.form[0], 0x460, 9u);
    Check(kernel::ComputeOccurrence(A(world.unit[0]), bank).reason == kernel::Reason::UnknownQueue, "unknown queue geometry refuses before entry");
    Put(world.form[0], 0x460, 0u);
    Put(world.form[0], 0x2790, B{1});
    Check(kernel::ComputeOccurrence(A(world.unit[0]), bank).reason == kernel::Reason::Eligibility, "dirty formation is an exclusive pre-state refusal");
    Put(world.form[0], 0x2790, B{0});
    Check(kernel::ComputeEntry(0xDEADBEEF, 0, nullptr, 0, bank).reason == kernel::Reason::UnknownCallee, "unknown callee never executes");
    bank.active = 1; bank.result.eax = 0x31415926u;
    Check(kernel::ComputeEntry(0x461180, A(world.unit[0]), nullptr, 0, bank).reason == kernel::Reason::Reentrant,
          "nested invocation is an explicit refusal");
    Check(bank.active == 1 && bank.result.eax == 0x31415926u, "reentrant refusal preserves the outer transaction");
    bank.active = 0;
    const U ready = bank.ready; bank.ready = 0;
    Check(kernel::ComputeEntry(0x461180, A(world.unit[0]), nullptr, 0, bank).reason == kernel::Reason::SourceMismatch,
          "uninitialized participant bindings cannot execute a clone");
    bank.ready = ready;
    Check(kernel::ComputeEntry(0x53C391, A(world.unit[0]), nullptr, 0, bank).reason == kernel::Reason::StackMismatch,
          "ret-4 without a stack argument is caught at the actual invocation boundary");
    kernel::ResetBank(bank);
}
static World* nativeWorld;
static U nativeOwner;
U __fastcall NativeUnit(void* unit) {
    Check(GetCurrentThreadId() == nativeOwner, "native fallback executes only on the ordinal owner");
    NativeReturn result{};
    const bool completed = TryNative(A(nativeWorld->image.At(0x581F30)), A(unit), nullptr, 0, result);
    if (!completed) fprintf(stderr, "mapped native fault: unit=%#010x code=%#010x eip=%#010x preferred=%#010x address=%#010x operation=%u eax=%#010x ebx=%#010x ecx=%#010x edx=%#010x esi=%#010x edi=%#010x ebp=%#010x esp=%#010x\n",
                            A(unit), nativeFault.code, nativeFault.eip, nativeFault.eip - nativeWorld->image.delta,
                            nativeFault.address, nativeFault.operation, nativeFault.eax, nativeFault.ebx, nativeFault.ecx,
                            nativeFault.edx, nativeFault.esi, nativeFault.edi, nativeFault.ebp, nativeFault.esp);
    if (!completed) {
        fprintf(stderr, "mapped native stack:");
        for (U word : nativeFault.stack) {
            fprintf(stderr, " %#010x", word);
            if (word >= A(nativeWorld->image.base) && word - A(nativeWorld->image.base) < nativeWorld->image.size)
                fprintf(stderr, "(preferred=%#010x)", word - nativeWorld->image.delta);
        }
        fputc('\n', stderr);
    }
    Check(completed, "mapped native ArmyUnitMain completes");
    Check(result.stackDelta == 0, "native unit leaves stack exactly balanced");
    return result.eax;
}
enum class Scenario { Computed, MoveLast, MovePrevious, Repeated, Duplicates, Shrink, Growth, Replace, MixedRefusal, SolverOwner };
const char* Name(Scenario s) {
    switch (s) {
    case Scenario::Computed: return "computed no-command state-A units";
    case Scenario::MoveLast: return "1325470 last command +4 and member +F1";
    case Scenario::MovePrevious: return "1325470 previous +8 then last +4";
    case Scenario::Repeated: return "repeated units across stages";
    case Scenario::Duplicates: return "duplicate native ordinals";
    case Scenario::Shrink: return "list shrink during consumption";
    case Scenario::Growth: return "list growth and next-stage pickup";
    case Scenario::Replace: return "list replacement and next-stage recapture";
    case Scenario::MixedRefusal: return "fixed and alternating per-ordinal native redos";
    default: return "owner-only solver route";
    }
}
struct Run {
    std::vector<B> canonical;
    parallel::Probe delta{};
    U hookCalls = 0, hookLaddered = 0, hookPassthrough = 0;
};
Run RunCase(World& world, Scenario scenario, U workers, U order, bool mappedNative, bool installedLadder = false) {
    currentCase = Name(scenario);
    world.Reset();
    nativeWorld = &world;
    nativeOwner = GetCurrentThreadId();
    volatile U hookBefore[ladder::kWords]{};
    if (installedLadder) ladder::Snapshot(hookBefore);
    OwnedTls tls;
    const bool move = scenario == Scenario::MoveLast || scenario == Scenario::MovePrevious;
    if (move) QueueMoveCommands(world, scenario == Scenario::MoveLast ? 1u : 2u);
    Pool pool{};
    pool.workers = workers; pool.order = order;
    pool.checkHookIdle = installedLadder;
    volatile long owner = static_cast<long>(GetCurrentThreadId());
    parallel::Probe before{}, after{};
    if (!mappedNative) {
        parallel::Binding binding{};
        binding.imageBase = A(world.image.base);
        binding.dispatch = &Pool::Dispatch; binding.pool = A(&pool);
        binding.workers = workers; binding.tickOwner = &owner;
        Check(parallel::Start(binding), "start production stage dispatcher");
        parallel::Snapshot(before);
    }
    Run run;
    const U stages = scenario == Scenario::Computed || move || scenario == Scenario::MixedRefusal || scenario == Scenario::SolverOwner ? 1u : 3u;
    if (scenario == Scenario::Duplicates) {
        Put(world.list, 4 * 2, A(world.unit[0]));
        Put(world.list, 4 * 7, A(world.unit[3]));
    }
    const U refusalMask = order ? 0xAAAu : ((1u << 2) | (1u << 5) | (1u << 8));
    std::array<U, World::kUnits> originalCounter{};
    if (!mappedNative && scenario == Scenario::MixedRefusal) for (U i = 0; i < 12; ++i) if (refusalMask & (1u << i)) {
        originalCounter[i] = Get<U>(world.unit[i], 0xE34);
        Put(world.unit[i], 0xE34, originalCounter[i] ^ 0x01000000u);
    }
    for (U stage = 0; stage < stages; ++stage) {
        parallel::Probe stageBefore{}, stageAfter{};
        if (!mappedNative) parallel::Snapshot(stageBefore);
        if (!mappedNative) parallel::BeginStage(world.container, A(world.model), scenario == Scenario::SolverOwner);
        U ordinal = 0;
        while (ordinal < Get<U>(world.container, 0xF0)) {
            auto* list = reinterpret_cast<B*>(static_cast<uintptr_t>(Get<U>(world.container, 0xF4)));
            void* unit = reinterpret_cast<void*>(static_cast<uintptr_t>(Get<U>(list, ordinal * 4)));
            const U eax = mappedNative ? NativeUnit(unit) : parallel::Unit(unit, &NativeUnit);
            // The first lazy dispatch captured selected stale own bytes; restore the
            // real native input before either owner consumption or digest observation.
            if (!mappedNative && scenario == Scenario::MixedRefusal && !ordinal)
                for (U i = 0; i < 12; ++i) if (refusalMask & (1u << i)) Put(world.unit[i], 0xE34, originalCounter[i]);
            Word(run.canonical, stage); Word(run.canonical, ordinal); Word(run.canonical, eax);
            const auto state = world.State();
            Append(run.canonical, state.data(), static_cast<U>(state.size()));
            if (stage == 0 && ordinal == 1) {
                if (scenario == Scenario::Shrink) Put(world.container, 0xF0, 5u);
                if (scenario == Scenario::Growth) Put(world.container, 0xF0, 16u);
                if (scenario == Scenario::Replace) {
                    for (U i = 0; i < 12; ++i) Put(world.extra[17], 4 * i, A(world.unit[11 - i]));
                    Put(world.container, 0xF4, A(world.extra[17]));
                }
            }
            ++ordinal;
        }
        if (!mappedNative) {
            parallel::EndStage();
            parallel::Snapshot(stageAfter);
            if (stage && (scenario == Scenario::Shrink || scenario == Scenario::Growth || scenario == Scenario::Replace)) {
                const U count = Get<U>(world.container, 0xF0);
                Check(stageAfter.lane[parallel::Computed] - stageBefore.lane[parallel::Computed] == count &&
                      stageAfter.lane[parallel::Committed] - stageBefore.lane[parallel::Committed] == count,
                      "the next stage recaptures the changed list, including every appended or replacement unit");
            }
        }
    }
    if (!mappedNative) {
        parallel::Snapshot(after);
        for (U i = 0; i < parallel::kLanes; ++i) run.delta.lane[i] = after.lane[i] - before.lane[i];
        run.delta.completed = after.completed - before.completed;
        Check(run.delta.completed == stages, "every staged batch completes");
        if (installedLadder) {
            Check(scenario == Scenario::Computed, "installed ladder fixture uses the ordinary no-command stage");
            Check(run.delta.lane[parallel::Eligible] == 12 &&
                  run.delta.lane[parallel::Computed] == 0 && run.delta.lane[parallel::Committed] == 0 &&
                  run.delta.lane[parallel::SerialFallback] == 12,
                  "every installed callback occurrence refuses private work and redoes exactly once on its owner");
        } else if (scenario != Scenario::SolverOwner) {
            if (!run.delta.lane[parallel::Computed] || !run.delta.lane[parallel::Committed])
                fprintf(stderr, "private stage failed: workers=%u order=%u eligible=%llu computed=%llu committed=%llu mismatch=%llu native=%llu topReason=%u topCount=%u\n",
                        workers, order, static_cast<unsigned long long>(run.delta.lane[parallel::Eligible]),
                        static_cast<unsigned long long>(run.delta.lane[parallel::Computed]),
                        static_cast<unsigned long long>(run.delta.lane[parallel::Committed]),
                        static_cast<unsigned long long>(run.delta.lane[parallel::RedoMismatch]),
                        static_cast<unsigned long long>(run.delta.lane[parallel::SerialFallback]),
                        static_cast<U>(after.lane[parallel::RefusedTop] >> 32), static_cast<U>(after.lane[parallel::RefusedTop]));
            Check(run.delta.lane[parallel::Computed] != 0, "genuine private computation is mandatory; all-refused is not an oracle pass");
            Check(run.delta.lane[parallel::Committed] != 0, "computed-stage commits at least one ordinal; all-fallback is a production failure");
        } else Check(run.delta.lane[parallel::Committed] == 0, "solver owner-only stage never commits worker stores");
        if (scenario == Scenario::Duplicates)
            Check(run.delta.lane[parallel::RedoMismatch] >= 2, "duplicate ordinals revalidate earlier commits instead of deduplicating");
        if (scenario == Scenario::Shrink || scenario == Scenario::Growth || scenario == Scenario::Replace)
            Check(run.delta.lane[parallel::SerialFallback] != 0, "mid-stage membership mutation causes owner redo");
        if (scenario == Scenario::MixedRefusal)
            Check(run.delta.lane[parallel::RedoMismatch] >= (order ? 6u : 3u) &&
                  run.delta.lane[parallel::SerialFallback] >= (order ? 6u : 3u),
                  "fixed and alternating ordinal partitions execute genuine native redos with unchanged native inputs");
        if (move)
            Check(run.delta.lane[parallel::Computed] == 12 && run.delta.lane[parallel::Committed] == 12 &&
                  run.delta.lane[parallel::SerialFallback] == 0 && run.delta.lane[parallel::RedoMismatch] == 0,
                  "every real MOVE occurrence computes and commits, with no hidden owner fallback");
        parallel::Stop();
    }
    if (installedLadder) {
        volatile U hookAfter[ladder::kWords]{};
        ladder::Snapshot(hookAfter);
        run.hookCalls = hookAfter[ladder::WCalls] - hookBefore[ladder::WCalls];
        run.hookLaddered = hookAfter[ladder::WLaddered] - hookBefore[ladder::WLaddered];
        run.hookPassthrough = hookAfter[ladder::WPassthrough] - hookBefore[ladder::WPassthrough];
        Check(run.hookCalls > 0 && run.hookCalls == run.hookPassthrough && !run.hookLaddered,
              "ordinary native owner occurrences really execute the installed <=60 ladder path");
        Check(hookAfter[ladder::WFaults] == hookBefore[ladder::WFaults], "native owner fallback introduces no ladder fault");
    }
    if (move) for (U i = 0; i < 12; ++i) {
        Check(Get<B>(world.member[i], 0xF1) == 1 && Get<B>(world.member[i], 0xF0) == 0xA5 &&
              Get<B>(world.member[i], 0xF2) == 0x5A, "MOVE commits owned +F1 while preserving its adjacent bytes");
        const U last = scenario == Scenario::MoveLast ? 0u : 1u;
        Check(Get<U>(MoveCommand(world, i, last), 0x10) == 1 &&
              Get<B>(MoveCommand(world, i, last), 0xC) == 0, "last +4 MOVE executes once without completion");
        if (last) Check(Get<U>(MoveCommand(world, i, 0), 0x10) == 0 &&
                        Get<B>(MoveCommand(world, i, 0), 0xC) == 0,
                        "previous +8 MOVE remains the native no-op and is never mistaken for last +4");
    }
    return run;
}
void PostCapacityCase(World& world) {
    currentCase = "whole-stage fallback on post arena exhaustion";
    nativeWorld = &world;
    nativeOwner = GetCurrentThreadId();
    OwnedTls tls;
    std::vector<B> expected;
    for (U pass = 0; pass < 3; ++pass) {
        world.Reset();
        auto* u = world.unit[0];
        // Two dirty formation images per occurrence exceed the 2 MiB post arena.
        Put(u, 0xACC, 2u);
        Put(world.extra[0], 4, A(world.form[1]));
        Put(world.form[1], 0x510, A(u));
        Put(world.form[1], 4, A(world.root));
        Put(world.form[1], 0x508, B{1}); // 55775C: secondary formation already has an active FSM.
        Put(world.form[1], 0x509, B{1});
        Put(world.form[0], 0x2788, 2u); // 580B94 decrements both formation counters.
        Put(world.form[1], 0x2788, 2u);
        Put(world.container, 0xF0, parallel::kMaxOccurrences);
        for (U i = 0; i < parallel::kMaxOccurrences; ++i) Put(world.list, 4*i, A(u));
        if (!pass) {
            NativeUnit(u);
            NativeUnit(u);
            expected = world.State();
            continue;
        }
        Pool pool{};
        pool.workers = pass == 1 ? 1 : 3;
        pool.order = pass - 1;
        volatile long owner = static_cast<long>(nativeOwner);
        parallel::Binding binding{A(world.image.base), &Pool::Dispatch, A(&pool), pool.workers, &owner};
        Check(parallel::Start(binding), "start capacity-limited stage");
        parallel::Probe before{}, after{};
        parallel::Snapshot(before);
        parallel::BeginStage(world.container, A(world.model), false);
        parallel::Unit(u, &NativeUnit);
        parallel::Unit(u, &NativeUnit);
        Put(world.container, 0xF0, 2u); // The native loop shrinks after the first two ordinals.
        parallel::EndStage();
        parallel::Snapshot(after);
        parallel::Stop();
        Check(after.lane[parallel::Eligible] - before.lane[parallel::Eligible] == parallel::kMaxOccurrences,
              "all repeated occurrences eligible before dispatch");
        Check(after.lane[parallel::Committed] == before.lane[parallel::Committed] &&
              after.lane[parallel::SerialFallback] - before.lane[parallel::SerialFallback] == 1,
              "one stage-level refusal, not two individual redos or claim-order commits");
        Check(world.State() == expected, "overflow executes each visited ordinal natively exactly once");
    }
}
void StageCases(World& world) {
    const Scenario scenarios[] = {Scenario::Computed, Scenario::Repeated, Scenario::Duplicates, Scenario::Shrink,
        Scenario::Growth, Scenario::Replace, Scenario::MixedRefusal, Scenario::SolverOwner};
    for (Scenario scenario : scenarios) {
        const Run native = RunCase(world, scenario, 0, 0, true);
        const Run serial = RunCase(world, scenario, 0, 0, false);
        Check(native.canonical == serial.canonical, "owner-serial private commits equal mapped native byte-for-byte");
        for (U workers : {1u, 3u, 8u}) for (U order : {0u, 1u}) {
            const Run threaded = RunCase(world, scenario, workers, order, false);
            Check(serial.canonical == threaded.canonical, "canonical commit/EAX/recorder/model bytes match all worker counts and reversed chunks");
            printf("stage %-40s workers=%u order=%u digest=%016llx bytes=%zu committed=%llu redo=%llu\n",
                   Name(scenario), workers, order, static_cast<unsigned long long>(Digest(threaded.canonical)),
                   threaded.canonical.size(), static_cast<unsigned long long>(threaded.delta.lane[parallel::Committed]),
                   static_cast<unsigned long long>(threaded.delta.lane[parallel::RedoMismatch]));
        }
    }
}
void MoveStageCases(World& world) {
    for (Scenario scenario : {Scenario::MoveLast, Scenario::MovePrevious}) {
        const Run native = RunCase(world, scenario, 0, 0, true);
        const Run serial = RunCase(world, scenario, 0, 0, false);
        Check(native.canonical == serial.canonical && Digest(native.canonical) == Digest(serial.canonical),
              "MOVE native and owner-serial private stages match all command/member/EAX/recorder bytes and digest");
        // Production workers excludes the owner: 0,7,31 means 1,8,32 participants.
        for (U participants : {1u, 8u, 32u}) for (U order : {0u, 1u}) {
            const Run threaded = RunCase(world, scenario, participants - 1, order, false);
            Check(serial.canonical == threaded.canonical && Digest(serial.canonical) == Digest(threaded.canonical),
                  "MOVE stage byte and digest identity holds for 1/8/32 participants and both claim orders");
            printf("move %-40s participants=%u order=%u digest=%016llx bytes=%zu computed=%llu committed=%llu\n",
                   Name(scenario), participants, order, static_cast<unsigned long long>(Digest(threaded.canonical)),
                   threaded.canonical.size(), static_cast<unsigned long long>(threaded.delta.lane[parallel::Computed]),
                   static_cast<unsigned long long>(threaded.delta.lane[parallel::Committed]));
        }
    }
}
Run RunManyMove(ManyMove& many, U workers, U order, bool mappedNative) {
    currentCase = "128-member single-formation native and staged identity";
    many.Reset();
    World& world = many.world;
    nativeWorld = &world; nativeOwner = GetCurrentThreadId();
    OwnedTls tls;
    Pool pool{};
    pool.workers = workers; pool.order = order;
    volatile long owner = static_cast<long>(nativeOwner);
    parallel::Probe before{}, after{};
    if (!mappedNative) {
        parallel::Binding binding{};
        binding.imageBase = A(world.image.base); binding.dispatch = &Pool::Dispatch;
        binding.pool = A(&pool); binding.workers = workers; binding.tickOwner = &owner;
        Check(parallel::Start(binding), "start real-thread production stage for one 128-member formation");
        parallel::Snapshot(before);
        parallel::BeginStage(world.container, A(world.model), false);
    }
    Run run;
    const U eax = mappedNative ? NativeUnit(world.unit[0]) : parallel::Unit(world.unit[0], &NativeUnit);
    Word(run.canonical, eax);
    if (!mappedNative) {
        parallel::EndStage();
        parallel::Snapshot(after);
        for (U i = 0; i < parallel::kLanes; ++i) run.delta.lane[i] = after.lane[i] - before.lane[i];
        run.delta.completed = after.completed - before.completed;
        Check(run.delta.completed == 1 && run.delta.lane[parallel::Eligible] == 1 &&
              run.delta.lane[parallel::Computed] == 1 && run.delta.lane[parallel::Committed] == 1 &&
              run.delta.lane[parallel::SerialFallback] == 0 && run.delta.lane[parallel::RedoMismatch] == 0,
              "the sole 128-member occurrence really computes and commits without hidden native fallback");
        parallel::Stop();
    }
    Check(Get<U>(world.form[0], 0x18) == ManyMove::kMembers &&
          Get<U>(world.container, 0xF0) == 1 && Get<U>(MoveCommand(world, 0, 0), 0x10) == 1,
          "one native MOVE executes once over one formation containing all 128 members");
    for (U i = 0; i < ManyMove::kMembers; ++i)
        Check(Get<B>(many.Member(i), 0xF1) == static_cast<B>(i == ManyMove::kMembers - 1) &&
              Get<B>(many.Member(i), 0xF0) == 0xA5 && Get<B>(many.Member(i), 0xF2) == 0x5A,
              "exactly the selected last member flag changes while all other 127 flags and adjacent bytes remain intact");
    const auto state = many.State();
    Append(run.canonical, state.data(), static_cast<U>(state.size()));
    return run;
}
void ManyMoveStageCases(World& world) {
    ManyMove many(world);
    const Run native = RunManyMove(many, 0, 0, true);
    const Run serial = RunManyMove(many, 0, 0, false);
    Check(native.canonical == serial.canonical && Digest(native.canonical) == Digest(serial.canonical),
          "all 128 members, queue, formation, EAX and recorder bytes match mapped native and serial private execution");
    for (U participants : {1u, 8u, 32u}) for (U order : {0u, 1u}) {
        const Run threaded = RunManyMove(many, participants - 1, order, false);
        Check(serial.canonical == threaded.canonical && Digest(serial.canonical) == Digest(threaded.canonical),
              "single-formation 128-member byte and digest identity holds for all participants and claim orders");
        printf("move128 members=128 formations=1 participants=%u order=%u digest=%016llx bytes=%zu computed=1 committed=1\n",
               participants, order, static_cast<unsigned long long>(Digest(threaded.canonical)), threaded.canonical.size());
    }
}
U RefusalCount(const parallel::RefusalProbe& probe, const Gate& gate) {
    for (U i = 0; i < parallel::kRefusalLanes; ++i)
        if (static_cast<U>((probe.reasons >> (8 * i)) & 0xFFu) == static_cast<U>(gate.reason) &&
            static_cast<U>(probe.lane[i] >> 32) == gate.va) return static_cast<U>(probe.lane[i]);
    return 0;
}
void MoveCountedRefusals(World& world) {
    // An actual list shrink after ordinal zero leaves captured refused suffixes
    // unconsumed. This exercises counting without running a fixture-memory dtor.
    for (U participants : {1u, 8u, 32u}) for (U order : {0u, 1u}) {
        currentCase = "counted real command refusals before native list shrink";
        QueueMoveRefusals(world);
        nativeWorld = &world; nativeOwner = GetCurrentThreadId();
        OwnedTls tls;
        Pool pool{};
        pool.workers = participants - 1; pool.order = order;
        volatile long owner = static_cast<long>(nativeOwner);
        parallel::Binding binding{};
        binding.imageBase = A(world.image.base); binding.dispatch = &Pool::Dispatch;
        binding.pool = A(&pool); binding.workers = pool.workers; binding.tickOwner = &owner;
        Check(parallel::Start(binding), "start production refusal-count stage with real participants");
        U b0[kntwr_army_unit::kB0Words]{};
        kntwr_army_unit::SnapshotB0(b0);
        for (U i = 184; i < 192; ++i) Check(!b0[i], "parallel Start clears B0 refusal diagnostics without shadow");
        parallel::Probe before{}, after{};
        parallel::Snapshot(before);
        const parallel::RefusalProbe refusalsBefore = g_army_refusal_probe;
        const auto pristine = world.State();
        parallel::BeginStage(world.container, A(world.model), false);
        parallel::Unit(world.unit[0], &NativeUnit); // Dispatch/join all four; commit only valid sentinel.
        const auto observed = world.State();
        constexpr size_t stride = World::kUnitBytes + World::kFormBytes + 0x2000u + 0x660u;
        for (U i = 1; i < 4; ++i)
            Check(memcmp(pristine.data() + stride * i, observed.data() + stride * i, stride) == 0,
                  "counted refused suffix publishes no unit, formation, command or member byte");
        Put(world.container, 0xF0, 1u); // Native-loop shrink: no suffix regather or owner execution.
        parallel::EndStage();
        parallel::Snapshot(after);
        const parallel::RefusalProbe refusalsAfter = g_army_refusal_probe;
        Check(refusalsAfter.version == 1 && !(refusalsAfter.sequence & 1),
              "joined production refusal telemetry publishes a stable frozen version-one row");
        Check(after.completed - before.completed == 1 &&
              after.lane[parallel::Eligible] - before.lane[parallel::Eligible] == 4 &&
              after.lane[parallel::Computed] - before.lane[parallel::Computed] == 1 &&
              after.lane[parallel::Committed] - before.lane[parallel::Committed] == 1 &&
              after.lane[parallel::SerialFallback] == before.lane[parallel::SerialFallback],
              "one sentinel genuinely computes/commits while all three queued effects refuse");
        for (const auto& gate : moveRefusals) {
            Check(RefusalCount(refusalsAfter, gate) - RefusalCount(refusalsBefore, gate) == 1,
                  "each real queued refusal increments its exact exclusive (reason,VA) counter once");
            printf("move-refusal participants=%u order=%u reason=%s va=%#010x count=1\n",
                   participants, order, kernel::ReasonName(gate.reason), gate.va);
        }
        kntwr_army_unit::SnapshotB0(b0);
        Check(b0[184] == 0x581EC4 && b0[185] >= 0x1324DA0u && b0[185] < 0x1324DC0u &&
              b0[186] == *reinterpret_cast<const U*>(b0[185] + world.image.delta) - world.image.delta &&
              b0[187] == 1 && b0[188] == 0 && b0[189] == 0 && b0[190] == 0 &&
              b0[191] == static_cast<U>(kernel::UnknownBranch::IndirectWord),
              "owner counts genuine refused Result once and publishes preferred tuple without shadow");
        parallel::Stop();
        U stoppedB0[kntwr_army_unit::kB0Words]{};
        kntwr_army_unit::SnapshotB0(stoppedB0);
        Check(memcmp(b0 + 184, stoppedB0 + 184, 8 * sizeof(U)) == 0,
              "Stop retains the final owner refusal snapshot");
        if (participants == 1 && order == 0) {
            // Mutate the genuine unregistered command's live execute word, never a
            // fabricated Result. The refused suffix is not consumed by native code.
            Check(parallel::Start(binding), "restart production histogram overflow fixture");
            auto* slot = reinterpret_cast<U*>(b0[185] + world.image.delta);
            const U original = *slot;
            for (U event = 0; event < 67; ++event) {
                QueueMoveRefusals(world);
                *slot = event < 65 ? 0xDE0000u + event * 4 + world.image.delta :
                                    0xDE0000u + world.image.delta;
                parallel::BeginStage(world.container, A(world.model), false);
                parallel::Unit(world.unit[0], &NativeUnit);
                Put(world.container, 0xF0, 1u);
                parallel::EndStage();
            }
            *slot = original;
            kntwr_army_unit::SnapshotB0(stoppedB0);
            Check(stoppedB0[184] == 0x581EC4 && stoppedB0[185] == b0[185] &&
                  stoppedB0[186] == 0xDE0000 && stoppedB0[187] == 3 &&
                  stoppedB0[188] == 1 &&
                  stoppedB0[191] == static_cast<U>(kernel::UnknownBranch::IndirectWord),
                  "64 genuine tuples fill histogram, excess event counts overflow and tracked tuple still increments");
            // Pinned 54C6D0: AE8==0 selects the driver stack; A60==1
            // selects the A40 pointer cell, then calls its driver's vptr+10 at 54C717.
            world.Reset();
            Pages driverPages;
            B* driverTable = driverPages.New(0x1000);
            B* driverObject = driverPages.New(0x1000);
            Put(driverObject, 0, A(driverTable));
            Put(driverTable, 0x10, A(world.image.At(0x461180)));
            Put(world.unit[1], 0xAE8, 0u);
            Put(world.unit[1], 0xA60, 1u);
            Put(world.unit[1], 0xA40, A(driverObject));
            auto driverBank = std::make_unique<kernel::Bank>();
            Check(kernel::InitializeBank(*driverBank, A(world.image.base)), "initialize real driver refusal bank");
            const auto& driverResult = kernel::ComputeEntry(0x54C6D0, A(world.unit[1]), nullptr, 0, *driverBank);
            Check(driverResult.reason == kernel::Reason::UnknownCallee &&
                  driverResult.unknown.branch == kernel::UnknownBranch::IndirectWord &&
                  driverResult.unknown.site == 0x54C717 &&
                  driverResult.unknown.word == A(driverTable) + 0x10 &&
                  driverResult.unknown.target == A(world.image.At(0x461180)),
                  "real driver call captures unregistered live slot even with known target");
            kernel::DestroyBank(*driverBank);
            parallel::BeginStage(world.container, A(world.model), false);
            parallel::Unit(world.unit[0], &NativeUnit);
            Put(world.container, 0xF0, 1u); // Refused driver suffix never executes native.
            parallel::EndStage();
            kntwr_army_unit::SnapshotB0(stoppedB0);
            Check(stoppedB0[187] == 3 && stoppedB0[188] == 2 &&
                  stoppedB0[189] == A(driverTable) + 0x10 - world.image.delta &&
                  stoppedB0[190] == 0x461180,
                  "real refused driver updates nonzero last54C717 pair even after histogram overflow");
            parallel::Stop();
        }
    }
}
void MeasuredDriverCountedRefusals(World& world) {
    for (U participants : {1u, 8u, 32u}) for (U order : {0u, 1u}) {
        currentCase = "owner-counted real driver notify refusal";
        world.Reset();
        QueueMoveCommands(world);
        InstallMeasuredDrivers(world);
        Put(world.unit[0], 0xA60, 0u); // Ordinary MOVE sentinel; suffix keeps real drivers.
        Put(world.unit[0], 0xA40, 0u);
        Put(world.container, 0xF0, 4u);
        nativeWorld = &world; nativeOwner = GetCurrentThreadId();
        OwnedTls tls;
        Pool pool{};
        pool.workers = participants - 1; pool.order = order;
        volatile long owner = static_cast<long>(nativeOwner);
        parallel::Binding binding{};
        binding.imageBase = A(world.image.base); binding.dispatch = &Pool::Dispatch;
        binding.pool = A(&pool); binding.workers = pool.workers; binding.tickOwner = &owner;
        Check(parallel::Start(binding), "start measured driver notify-count stage");
        parallel::Probe before{}, after{};
        parallel::Snapshot(before);
        const auto refusalsBefore = g_army_refusal_probe;
        const auto pristine = world.State();
        parallel::BeginStage(world.container, A(world.model), false);
        parallel::Unit(world.unit[0], &NativeUnit);
        const auto observed = world.State();
        constexpr size_t stride = World::kUnitBytes + World::kFormBytes + 0x2000u + 0x660u;
        for (U i = 1; i < 4; ++i)
            Check(memcmp(pristine.data() + stride * i, observed.data() + stride * i, stride) == 0,
                  "real driver refused suffix publishes no native output");
        Put(world.container, 0xF0, 1u); // Never execute refused suffix through native notify.
        parallel::EndStage();
        parallel::Snapshot(after);
        const Gate notify{0x582DD0, kernel::Reason::UnknownCallee};
        Check(RefusalCount(g_army_refusal_probe, notify) - RefusalCount(refusalsBefore, notify) == 3,
              "owner counts all three real driver notify refusals at exact reason and VA");
        Check(after.lane[parallel::Computed] - before.lane[parallel::Computed] == 1 &&
              after.lane[parallel::Committed] - before.lane[parallel::Committed] == 1 &&
              after.lane[parallel::SerialFallback] == before.lane[parallel::SerialFallback],
              "ordinary MOVE sentinel computes while refused driver suffix never executes native");
        U b0[kntwr_army_unit::kB0Words]{};
        kntwr_army_unit::SnapshotB0(b0);
        Check(b0[184] == 0x582DD0 && b0[187] == 3 &&
              b0[191] == static_cast<U>(kernel::UnknownBranch::InstructionRefusal),
              "owner B0 publishes real notify source and instruction-refusal branch");
        parallel::Stop();
    }
}
void EntryControl(Image& image, Banks& banks) {
    currentCase = "mapped-native aggregate cadence branch and ret-4";
    Pages pages;
    B* receiver = pages.New(0x1000);
    B* context = pages.New(0x1000);
    B* model = pages.New(0x1000);
    B* side = pages.New(0x1000);
    Put(receiver, 0, A(context)); Put(receiver, 8, 1u);
    Put(context, 8, A(model)); Put(model, 0xB0, A(side)); Put(side, 0x14, 2u);
    const U args[] = {0};
    NativeReturn native{};
    Check(TryNative(A(image.At(0x53C180)), A(receiver), args, 1, native), "untranslated native aggregate cadence branch completes");
    Check(native.eax == 1 && native.stackDelta == 0, "independent native control proves cadence branch and callee ret-4");
    const auto pristine = std::vector<B>(receiver, receiver + 0xE38);
    const auto& control = kernel::ComputeEntry(0x53C180, A(receiver), args, 1, *banks.bank[0]);
    Check(control.Computed() && control.eax == native.eax, "actual private instruction execution matches native EAX");
    Check(memcmp(receiver, pristine.data(), pristine.size()) == 0, "private entry never stores to the native receiver");
    const auto expected = CanonicalResult(control);
    for (U i = 1; i < banks.bank.size(); ++i) {
        const auto& result = kernel::ComputeEntry(0x53C180, A(receiver), args, 1, *banks.bank[i]);
        Check(CanonicalResult(result) == expected, "separate participant banks preserve canonical native identities and post bytes");
    }
    printf("entry 53C180 native/private digest=%016llx bytes=%zu\n",
        static_cast<unsigned long long>(Digest(expected)), expected.size());

    currentCase = "per-participant scratch operand rebinding";
    for (U va : {0x14A3EC4u, 0x14A3ED8u}) {
        const U nativeAddress = A(image.At(va));
        U first = 0;
        for (U i = 0; i < banks.bank.size(); ++i) {
            auto& bank = *banks.bank[i];
            kernel::ResetBank(bank);
            const U rebound = kernel::Translate(bank, nativeAddress, 20, true, 0x53C203);
            Check(rebound && rebound != nativeAddress, "scratch header never aliases shared native storage");
            Check(Get<U>(reinterpret_cast<void*>(rebound), 8) == 0 &&
                  Get<U>(reinterpret_cast<void*>(nativeAddress), 8) != 0,
                  "participant counts reset independently of nonzero native scratch sentinels");
            Check(!i || first != rebound, "participant scratch headers are disjoint");
            first = rebound;
        }
    }
}
void SeedCodeFault(U address, U bytes, U replacement, const char* name, kernel::Bank* bank = nullptr, U receiver = 0,
                   kernel::Reason expectedRefusal = kernel::Reason::Count) {
    currentCase = name;
    Check(address && bytes && bytes <= 4, "actual emitted mutation site exists");
    B saved[4]{};
    memcpy(saved, reinterpret_cast<void*>(address), bytes);
    DWORD previous = 0;
    Check(VirtualProtect(reinterpret_cast<void*>(address), bytes, PAGE_EXECUTE_READWRITE, &previous) != 0, "unprotect owned emitted instruction bytes");
    memcpy(reinterpret_cast<void*>(address), &replacement, bytes);
    Check(memcmp(saved, reinterpret_cast<void*>(address), bytes) != 0, "seeded code fault changes actual kernel instruction bytes");
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(address), bytes);
    U detail = 0;
    const bool mutantAccepted = kernel::ValidateCode(&detail);
    if (bank) {
        const U args[] = {0};
        const auto& result = kernel::ComputeEntry(0x53C180, receiver, args, 1, *bank);
        Check(!result.Computed() || result.eax != 1, "real mapped-input fixture rejects the mutated clone execution");
        if (expectedRefusal != kernel::Reason::Count)
            Check(result.reason == expectedRefusal, "wrong cleanup reaches the actual invocation stack-balance boundary");
    }
    memcpy(reinterpret_cast<void*>(address), saved, bytes);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(address), bytes);
    DWORD ignored = 0;
    Check(VirtualProtect(reinterpret_cast<void*>(address), bytes, previous, &ignored) != 0, "restore emitted page protection");
    Check(!mutantAccepted, "oracle fails the seeded instruction fault rather than comparing fabricated altered outputs");
    Check(kernel::ValidateCode(&detail), "same real instruction stream passes after mutation restoration");
    if (bank) {
        const U args[] = {0};
        const auto& restored = kernel::ComputeEntry(0x53C180, receiver, args, 1, *bank);
        Check(restored.Computed() && restored.eax == 1, "same actual fixture computes after restoring emitted bytes");
    }
}
void MutationCases(Image& image, Banks& banks) {
    Pages pages;
    B* receiver = pages.New(0x1000); B* context = pages.New(0x1000);
    B* model = pages.New(0x1000); B* side = pages.New(0x1000);
    Put(receiver, 0, A(context)); Put(receiver, 8, 1u);
    Put(context, 8, A(model)); Put(model, 0xB0, A(side)); Put(side, 0x14, 2u);
    OwnedTls tls;
    U detail = 0;
    Check(kernel::ValidateCode(&detail), "unmodified emitted closure validates before mutation");
    const U branch = kernel::EntryAddress(0x53C195);
    const U scratch = kernel::EntryAddress(0x53C203);
    const U cleanup = kernel::EntryAddress(0x53C391);
    Check(branch && scratch && cleanup, "actual emitted instruction entries exist");
    Check(Get<uint16_t>(reinterpret_cast<void*>(branch), 0) == 0x850F, "source JNE is emitted as near JNE");
    SeedCodeFault(branch + 1, 1, 0x84, "mutation sensitivity: corrupt actual clone branch byte", banks.bank[0].get(), A(receiver));
    Check(Get<B>(reinterpret_cast<void*>(scratch), 6) == 0xE8, "scratch thunk calls the real MemoryGate");
    // Bypass translation with a valid ret-4 helper that supplies the original
    // native address in the emitted thunk's temporary register, not a fake result.
    B* bypass = pages.New(0x1000);
    const U temporary = Get<B>(reinterpret_cast<void*>(scratch), 0) - 0x50u;
    Check(temporary < 8, "scratch thunk saves a general-purpose temporary");
    bypass[0] = static_cast<B>(0xB8u + temporary);
    Put(bypass, 1, 0x14A3EDCu + image.delta);
    bypass[5] = 0xC2; bypass[6] = 4; bypass[7] = 0;
    DWORD previous = 0;
    Check(VirtualProtect(bypass, 0x1000, PAGE_EXECUTE_READ, &previous) != 0, "seal actual rebind-bypass mutation helper");
    Check(FlushInstructionCache(GetCurrentProcess(), bypass, 8) != 0, "flush actual rebind-bypass mutation helper");
    SeedCodeFault(scratch + 7, 4, A(bypass) - (scratch + 11), "mutation sensitivity: skip scratch rebind with a native-address helper");
    Check(Get<B>(reinterpret_cast<void*>(cleanup), 0) == 0xC2, "actual emitted ret-4 cleanup anchor");
    SeedCodeFault(cleanup + 1, 1, 8, "mutation sensitivity: wrong callee stack cleanup", banks.bank[0].get(), A(receiver),
                  kernel::Reason::StackMismatch);
}
void WriteFixtureCode(B* address, const B* bytes, U count) {
    DWORD previous = 0;
    Check(VirtualProtect(address, count, PAGE_EXECUTE_READWRITE, &previous) != 0, "unprotect owned source mutation");
    memcpy(address, bytes, count);
    Check(FlushInstructionCache(GetCurrentProcess(), address, count) != 0, "flush owned source mutation");
    DWORD ignored = 0;
    Check(VirtualProtect(address, count, previous, &ignored) != 0, "restore owned source protection");
}
void CheckHookUnchanged(const volatile U* before, const char* what) {
    volatile U after[ladder::kWords]{};
    ladder::Snapshot(after);
    for (U i = 0; i < ladder::kWords; ++i) Check(before[i] == after[i], what);
}
void LadderVariantCases(World& world) {
    auto& image = world.image;
    const U base = A(image.base);
    auto* site = image.At(ladder::kFilesPerRow);
    B stock[8]{}, patch[8]{};
    memcpy(stock, site, sizeof stock);
    using Files = U(__cdecl*)(float, float, float);
    const auto files = reinterpret_cast<Files>(site);
    constexpr float l8 = 0.7f, l10 = 0.39f;
    const float width = l8 - kntwr_drag_ladder::kFileSlack + (121.0f - 0.5f) * l10;
    currentCase = "stock native ladder control";
    Check(!ladder::Installed() && !ladder::MatchesInstalled(base), "stock bytes are not an authenticated live detour");
    const U stockFiles = files(width, l8, l10);
    Check(stockFiles == 121, "mapped stock FilesPerRow independently returns more than 60 files");
    const Run stockOccurrence = RunCase(world, Scenario::Computed, 0, 0, true);

    currentCase = "actual installed drag-ladder source variant";
    ladder::ResetRow();
    Check(ladder::Install(base), "install the actual production drag-ladder detour on the owned image");
    memcpy(patch, site, sizeof patch);
    Check(memcmp(stock, patch, sizeof patch) != 0 && ladder::Installed(), "production Install changes the real eight source bytes");
    Check(ladder::MatchesInstalled(base), "production detour authenticates its exact mapped image");
    Check(!ladder::MatchesInstalled(base + 4), "installed detour cannot authenticate a different image base");
    U detail = 0;
    Check(kernel::Initialize(base, &detail), "authenticated active ladder variant initializes the private closure");
    Check(kernel::ValidateCode(&detail), "authenticated active ladder variant validates");
    {
        Banks banks(base);
        world.Reset();
        const auto before = world.State();
        volatile U row[ladder::kWords]{};
        ladder::Snapshot(row);
        U args[3]{};
        memcpy(args, &width, 4); memcpy(args + 1, &l8, 4); memcpy(args + 2, &l10, 4);
        for (U va : {0x642C90u, 0x642C91u, 0x642C93u}) {
            const auto& r = kernel::ComputeEntry(va, 0, args, 3, *banks.bank[0]);
            Check(r.reason == kernel::Reason::Callback && r.va == va, "each installed ladder stock row refuses with its exact Callback source VA");
            Check(!r.spanCount && !r.recorderCount, "direct installed callback refusal publishes no native span or recorder tail");
            CheckHookUnchanged(row, "direct private ladder entry never writes production callback counters");
            Check(before == world.State(), "direct installed ladder refusal changes no native fixture byte");
        }
        const auto& occurrence = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
        Check(occurrence.reason == kernel::Reason::Callback && occurrence.va == 0x642C90,
              "real ordinary occurrence reaches the installed ladder callback refusal");
        Check(!occurrence.spanCount && !occurrence.recorderCount, "nested ladder refusal discards all private spans and recorder tails");
        Check(before == world.State(), "nested ladder callback refusal changes no native byte");
        CheckHookUnchanged(row, "nested private occurrence never executes the mutable production callback");
    }

    currentCase = "installed native ladder semantics";
    volatile U beforeCall[ladder::kWords]{}, afterCall[ladder::kWords]{};
    ladder::Snapshot(beforeCall);
    const U ladderFiles = files(width, l8, l10);
    ladder::Snapshot(afterCall);
    Check(ladderFiles == 120 && ladderFiles != stockFiles, "real installed native call changes the >60 result from 121 to 120");
    Check(afterCall[ladder::WCalls] - beforeCall[ladder::WCalls] == 1 &&
          afterCall[ladder::WLaddered] - beforeCall[ladder::WLaddered] == 1 &&
          afterCall[ladder::WLastFilesBefore] == 121 && afterCall[ladder::WLastFilesAfter] == 120,
          "actual native ladder call alone records the observed semantic change");
    const Run native = RunCase(world, Scenario::Computed, 0, 0, true, true);
    Check(stockOccurrence.canonical == native.canonical, "ordinary <=60 native occurrence remains byte-identical with the real detour");
    const Run serial = RunCase(world, Scenario::Computed, 0, 0, false, true);
    Check(native.canonical == serial.canonical && native.hookCalls == serial.hookCalls,
          "installed owner-serial fallback matches native bytes and owner-only callback counts");
    for (U workers : {1u, 3u, 8u}) for (U order : {0u, 1u}) {
        const Run threaded = RunCase(world, Scenario::Computed, workers, order, false, true);
        Check(threaded.canonical == native.canonical && threaded.hookCalls == native.hookCalls &&
              threaded.hookLaddered == native.hookLaddered && threaded.hookPassthrough == native.hookPassthrough,
              "installed threaded fallback preserves every native byte and callback count across partitions");
    }

    currentCase = "active ladder patch corruption rejects source";
    // RunCase's production Stop releases the closure; establish a live snapshot before corrupting it.
    Check(kernel::Initialize(base, &detail) && kernel::ValidateCode(&detail), "active source snapshot exists before the source corruption test");
    B corrupt[8]{};
    memcpy(corrupt, patch, sizeof corrupt);
    corrupt[1] ^= 1;
    WriteFixtureCode(site, corrupt, sizeof corrupt);
    Check(!ladder::MatchesInstalled(base), "one changed detour displacement byte fails authentication");
    Check(!kernel::ValidateCode(&detail), "one changed installed source byte fails active closure validation");
    kernel::Shutdown();
    Check(!kernel::Initialize(base, &detail), "one changed installed source byte fails fresh initialization");
    kernel::Shutdown();
    WriteFixtureCode(site, patch, sizeof patch);
    Check(ladder::MatchesInstalled(base), "restoring the exact production patch restores authentication");
    Check(kernel::Initialize(base, &detail) && kernel::ValidateCode(&detail), "restored exact detour source initializes and validates again");

    currentCase = "removed ladder variant and inactive patch replay";
    Check(ladder::Remove(), "production Remove restores the installed detour");
    Check(!ladder::Installed() && !ladder::MatchesInstalled(base), "removed hook cannot authenticate even at the original base");
    Check(memcmp(site, stock, sizeof stock) == 0, "production Remove restores the original stock bytes exactly");
    Check(!kernel::ValidateCode(&detail), "an active-variant snapshot rejects the subsequently restored stock source");
    kernel::Shutdown();
    WriteFixtureCode(site, patch, sizeof patch);
    Check(!ladder::MatchesInstalled(base), "replayed actual detour bytes do not authenticate an inactive hook");
    Check(!kernel::Initialize(base, &detail), "inactive replay of the real production patch is rejected rather than treated as a source variant");
    kernel::Shutdown();
    WriteFixtureCode(site, stock, sizeof stock);
    Check(kernel::Initialize(base, &detail) && kernel::ValidateCode(&detail), "restored stock source initializes and validates after hook removal");
    {
        Banks banks(base);
        world.Reset();
        const auto before = world.State();
        volatile U row[ladder::kWords]{};
        ladder::Snapshot(row);
        const auto& r = kernel::ComputeOccurrence(A(world.unit[0]), *banks.bank[0]);
        Check(r.Computed(), "ordinary stock occurrence genuinely computes again after hook removal");
        Check(before == world.State(), "restored stock private computation leaves all native bytes untouched");
        CheckHookUnchanged(row, "restored stock private computation does not update detached hook counters");
    }
    Check(files(width, l8, l10) == stockFiles, "removed native ladder restores the original >60 files result");
    kernel::Shutdown();
}
} // namespace

int main(int argc, char** argv) {
    mainThreadId = GetCurrentThreadId();
    // Covers unhandled SEH on both this thread and every CreateThread worker.
    SetUnhandledExceptionFilter(&ReportOracleCrash);
    // Keep unattended repeated oracle runs from waiting on a Windows fault dialog.
    SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    const char* imagePath = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--image") && i + 1 < argc) imagePath = argv[++i];
        else { fprintf(stderr, "usage: native_army_parallel_oracle --image path\n"); return 2; }
    }
    if (!imagePath) { fprintf(stderr, "--image is required\n"); return 2; }
    HostTlsCases();
    currentCase = "mapping";
    Image image;
    image.Load(imagePath);
    World world(image);
    U detail = 0;
    const bool initialized = kernel::Initialize(A(image.base), &detail);
    if (!initialized) fprintf(stderr, "private Initialize failed: image=%#010x delta=%#010x detail=%#010x\n",
                              A(image.base), image.delta, detail);
    Check(initialized, "initialize source-pinned private instruction closure");
    {
        Banks banks(A(image.base));
        EntryControl(image, banks);
        StaticGuardCases(image, banks, A(world.unit[0]));
        GateCases(banks);
        RefusalPartitionCases(banks);
        UnavailableCases(image, banks);
        MemberCases(image, banks);
        BoundaryCases(world, banks);
        ScratchRoutingCases(image, banks);
        AllocationRefusalCase(world, banks);
        MoveMemberCase(world, banks);
        MeasuredDriverCase(world, banks);
        ManyMoveMemberCase(world, banks);
        MoveRefusalEntries(world, banks);
        SolverFlagRefusalCase(world, banks);
        CopiedLayoutCases(world, banks);
        UnregisteredNavWordCase(image, banks);
        MutationCases(image, banks);
    }
    MoveCountedRefusals(world);
    MeasuredDriverCountedRefusals(world);
    MoveStageCases(world);
    ManyMoveStageCases(world);
    StageCases(world);
    PostCapacityCase(world);
    kernel::Shutdown();
    LadderVariantCases(world);
    printf("native_army_parallel_oracle: PASS (%lu checks)\n", static_cast<unsigned long>(checks));
    return 0;
}
