// Chain oracle for the --army-solver-memo / --army-solver-shadow SOLVER_* clone family (src/army/native_army_solver.{h,cpp}).
//
// Maps the SHA-pinned STOCK Napoleon.exe and applies the REAL production gameplay overlay (ALL or SKIP{15}) before
// building the REAL production clone set (kntwr_build_clones, same source-hash pins). Binds the real host gates through
// kntwr_army_solver::Bind and activated through kntwr_army_solver::Start with the private image's delta), and runs twin fixtures:
//   twin A: the ORIGINAL 0x18F0A00 (+ 0x18F0200 / 0x5373F0 / 0x18F0D00 trampoline / 0x502770 / 0x18F1200) of the same image;
//   twin B: AssignGate -> CLONE_SOLVER_18F0A00 -> {CLONE_SOLVER_5373F0 -> SolveShim, CLONE_SOLVER_18F1200 -> SolveGate} in the module modes
//           forward (every solve native; oracle-only mode), memo (kernel replaces the solver) and shadow (native authoritative, kernel compared).
// Compared per case and mode: the normalised byte image of every mock object the chain can touch (formation 0x2800, unit, side, layout, men
// 0x700 each, member array, slot vector/records, tick objects, the assignment vector header and its entries; object pointers are replaced
// by (object, offset) tags because the twins live at different heap addresses), the global list 0x14A40A4/A8 (cap, count; data pointer
// non-null iff cap; the list CONTENTS are dead data the kernel does not replicate), the allocator call sequence (sizes, free ordinals),
// EBX/ESI/EDI/EBP/ESP, MXCSR control and the x87 control word. The SolveShim's suppress/forward counts are checked EXACTLY, per case and
// per mode, against the counts of the ORIGINAL trampoline 0x18F0D00 observed in the native twin: observation-only hooks replace its two
// exits (`pop eax; popfd; ret 0x10` at 0x18F0D1D = suppress, `pop eax; popfd; jmp 0x502770` at 0x18F0D22 = forward) by a jump to a host stub
// that counts and then performs the identical exit (the call/pop PIC test above them is untouched). No heuristic expectation is used: the
// pre-step result alone does NOT decide suppression, because 0x5373F0 only reaches the trampoline (call at 0x53765A) when it left men
// unpushed (0x537613 `cmp eax, edx; jbe 0x537779`), e.g. never when every man is pushed by its first pass (unit predicate set / anchored men).
//
// Glue patches of the private copy (everything else is original bytes; clones are built BEFORE the patches): 0x00FF7F20 / 0x00FF7EF0
// (game heap) -> logging host malloc/free, 0x0054C8B0 (unit predicate used by 0x5373F0) -> `mov eax, <case flag>; ret`, [0x14A40B0] = INT_MIN,
// [0x1841BB8] = this process' _tls_index, angle table at 0x176CFF8.
// Not covered: slot records with a parent pose (0x7F4950 transform path), covered by the kernel oracle (native_formation_solver_oracle).
// Cache extension: native 57AC10 vs CLONE_SOLVER_57AC10 includes the real 539C90/4B4A50 assignment
// path and native map writeback/free, in off/forward/memo/shadow. Direct 539C90 twins test finite flags.
// 584E10's enclosing update is not executed: it needs the wider live cache/update object graph. Its
// incoming calls and 585269 -> 57AC10 edge are checked below and its production clone hash is pinned.
// Cache solver context is natively fixed to {0, FLT_MAX}; hostile-context kernel fallback coverage
// remains in native_formation_solver_oracle, not a patched/artificial cache instruction stream.
//
// Run: native_army_solver_chain_oracle.exe --image "<stock Napoleon.exe>" --table native-formation-angle-table-28252.bin [--cases 300] [--seed 1] [--skip-cache-overlay 1]
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <float.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <array>
#include <string>
#include <map>
#include <malloc.h>
#include <algorithm>
#include <vector>
#include <cmath>
#include <limits>
#include "army/native_army_solver.h"
#include "formation/native_formation_solver.h"
#include "formation/experimental_formation_rank.h"
#include "clones/kntwr_clones.h"
#include "native_image_relocation.h"
#include "core/kntwr_gameplay_patch.h"

#pragma comment(lib, "bcrypt.lib")
static_assert(sizeof(void*) == 4, "x86 build required: the native code is 32-bit");
extern "C" unsigned long _tls_index;
__declspec(thread) static volatile int g_tlsPad[32];

namespace {
namespace as = kntwr_army_solver;
using U = uint32_t;

constexpr U kImageBase = 0x400000;
constexpr const char* kImageSha = "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054";
constexpr const char* kTableSha = "405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581";
constexpr U kAngleTableVa = 0x176CFF8;
uintptr_t g_delta;
uint8_t* g_base;
bool g_skipCacheOverlay;
U NativeAddress(U preferred) { return preferred + static_cast<U>(g_delta); }
U Addr(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }

std::string Sha256(const void* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    uint8_t out[32] = {};
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "";
    BCryptHash(alg, nullptr, 0, (PUCHAR)data, (ULONG)len, out, 32);
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (int i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", out[i]);
    return hex;
}
bool ReadAll(const std::string& path, std::vector<uint8_t>& out) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    out.resize((size_t)n);
    bool ok = n == 0 || std::fread(out.data(), 1, (size_t)n, f) == (size_t)n;
    std::fclose(f);
    return ok;
}

// ---- logging game heap
struct HeapEvent { int kind; U value; };       // kind 0 allocate (value = size), 1 free (value = allocation ordinal in this run, or 0xFFFFFFFF)
std::vector<HeapEvent> g_heapLog;
std::map<void*, U> g_heapOrdinal;
U g_heapNext;
extern "C" void* __cdecl HostAlloc(size_t size, void*) {
    void* p = std::malloc(size ? size : 1);
    g_heapLog.push_back({0, (U)size});
    g_heapOrdinal[p] = g_heapNext++;
    return p;
}
extern "C" void __cdecl HostFree(void* p) {
    auto it = g_heapOrdinal.find(p);
    g_heapLog.push_back({1, it == g_heapOrdinal.end() ? 0xFFFFFFFFu : it->second});
    if (it != g_heapOrdinal.end()) g_heapOrdinal.erase(it);
    std::free(p);
}
void PatchJump(U va, const void* target) {
    uint8_t* p = (uint8_t*)(uintptr_t)NativeAddress(va);
    p[0] = 0xB8;
    U t = Addr(target);
    std::memcpy(p + 1, &t, 4);
    p[5] = 0xFF;
    p[6] = 0xE0;
}

// ---- mapped image + production clones
U g_bindings[KNTWR_BIND_COUNT];
U g_queryManager, g_queryDepth;
kntwr_clone_set g_clones;

bool CheckCall(U site, U target) {
    const uint8_t* p = (const uint8_t*)(uintptr_t)NativeAddress(site);
    int32_t rel = 0;
    std::memcpy(&rel, p + 1, 4);
    if (p[0] == 0xE8 && NativeAddress(site + 5) + rel == NativeAddress(target)) return true;
    std::fprintf(stderr, "call identity mismatch at %#x (expected %#x)\n", site, target);
    return false;
}
bool MapImage(const std::vector<uint8_t>& file, const std::vector<uint8_t>& table) {
    auto* dos = (const IMAGE_DOS_HEADER*)file.data();
    auto* nt = (const IMAGE_NT_HEADERS32*)(file.data() + dos->e_lfanew);
    if (nt->OptionalHeader.ImageBase != kImageBase) return false;
    const SIZE_T size = nt->OptionalHeader.SizeOfImage;
    constexpr U patchedSize = 0x14F5000;
    const U tailOffset = (static_cast<U>(size) + 0xFFFFu) & ~0xFFFFu;
    const U reservedSize = (patchedSize + 0xFFFFu) & ~0xFFFFu;
    if (tailOffset >= reservedSize) return false;
    // Keep the appended extent owned throughout relocation and overlay preparation. Merely probing
    // then releasing it allows this process's later allocations to occupy the remapper's required tail.
    void* probe = VirtualAlloc(nullptr, reservedSize, MEM_RESERVE, PAGE_NOACCESS);
    if (!probe) return false;
    if (!VirtualFree(probe, 0, MEM_RELEASE)) return false;
    void* tailAddress = static_cast<uint8_t*>(probe) + tailOffset;
    const U tailSize = reservedSize - tailOffset;
    void* tail = VirtualAlloc(tailAddress, tailSize, MEM_RESERVE, PAGE_NOACCESS);
    if (!tail) return false; // No retries and no release of somebody else's reservation.
    g_base = static_cast<uint8_t*>(VirtualAlloc(probe, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!g_base) { VirtualFree(tail, 0, MEM_RELEASE); return false; }
    g_delta = reinterpret_cast<uintptr_t>(g_base) - kImageBase;
    std::memcpy(g_base, file.data(), nt->OptionalHeader.SizeOfHeaders);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const U mapped = (sec[i].Misc.VirtualSize + 0xFFFu) & ~0xFFFu;
        U n = sec[i].SizeOfRawData < mapped ? sec[i].SizeOfRawData : mapped;
        std::memcpy(g_base + sec[i].VirtualAddress, file.data() + sec[i].PointerToRawData, n);
    }
    if (!RelocateNativeImage(g_base, size, nt, g_delta)) return false;
    if (!CheckCall(0x539CA5, 0x5373F0) || !CheckCall(0x53765A, 0x502770)) return false;
    U blobSize = 0;
    const uint8_t* blob = kntwr_gp_napoleon_blob(&blobSize);
    kntwr_gp_blob_info info{};
    if (kntwr_gp_blob_describe(blob, blobSize, &info) != 0 || std::strcmp(info.stock_sha256, kImageSha) != 0) return false;
    kntwr_gp_pm pm;
    kntwr_gp_pm_init(&pm, GetCurrentProcess());
    // Same guarded owned-reservation contract as native_gameplay_patch_oracle's process fixture.
    // The backend rechecks ownership and releases it only at the actual remap, never at preflight.
    MEMORY_BASIC_INFORMATION tailInfo{};
    if (VirtualQuery(tail, &tailInfo, sizeof(tailInfo)) != sizeof(tailInfo) ||
        tail != tailAddress || tailInfo.BaseAddress != tail || tailInfo.AllocationBase != tail ||
        tailInfo.RegionSize != tailSize || tailInfo.State != MEM_RESERVE || tailInfo.Type != MEM_PRIVATE) return false;
    pm.owned_reserve_base = Addr(tail);
    pm.owned_reserve_size = tailSize;
    kntwr_gp_memory memory = kntwr_gp_pm_memory(&pm);
    kntwr_gp_filter filter{};
    if (g_skipCacheOverlay) { filter.mode = KNTWR_GP_SKIP; filter.runs[0] = 1u << 15; }
    kntwr_gp_report report{};
    if (kntwr_gp_apply_filtered(&memory, Addr(g_base), kImageBase, blob, blobSize, &filter, &report) != 0) {
        std::fprintf(stderr, "production overlay failed: %s (run %u va %#x)\n", report.error, report.fail_run, report.fail_va);
        return false;
    }
    if (pm.owned_reserve_base != 0 || pm.owned_reserve_size != 0) return false;
    if (report.runs_skipped != (g_skipCacheOverlay ? 1u : 0u) ||
        !CheckCall(0x539CA5, g_skipCacheOverlay ? 0x5373F0 : 0x18F0A00) ||
        !CheckCall(0x53765A, 0x18F0D00) || !CheckCall(0x555CEB, 0x18F0A00) ||
        !CheckCall(0x57AC3B, 0x539C90) || !CheckCall(0x585269, 0x57AC10) ||
        !CheckCall(0x51A8FD, 0x584E10) || !CheckCall(0x581B81, 0x584E10)) return false;
    static const uint8_t getter[] = {0x8B, 0x41, 0x04, 0xC3};
    if (std::memcmp((const void*)(uintptr_t)NativeAddress(0x4B4A50), getter, sizeof(getter)) != 0) return false;
    DWORD oldProtect;
    // The production remapper replaces the reservation with a SEC_IMAGE view; glue writes must be COW.
    if (!VirtualProtect(g_base, patchedSize, PAGE_EXECUTE_WRITECOPY, &oldProtect)) return false;
    std::printf("baseline: stock SHA %s + production overlay (%s); cache assignment target %#x\n",
                kImageSha, g_skipCacheOverlay ? "SKIP{15}" : "ALL", g_skipCacheOverlay ? 0x5373F0 : 0x18F0A00);
    std::memcpy((void*)(uintptr_t)NativeAddress(kAngleTableVa), table.data(), table.size());
    // Production clones from the pristine relocated image (all source-span hash pins), BEFORE any glue patch.
    for (U& b : g_bindings) b = NativeAddress(0x6dca08); // unreached bindings: valid image addresses, never executed here
    as::Bind(static_cast<U>(g_delta), g_bindings);
    g_bindings[KNTWR_BIND_QUERY_MANAGER] = Addr(&g_queryManager);
    g_bindings[KNTWR_BIND_QUERY_DEPTH] = Addr(&g_queryDepth);
    U detail = 0;
    const U rc = kntwr_build_clones(Addr(g_base), g_bindings, &g_clones, &detail);
    if (rc != 0) { std::fprintf(stderr, "kntwr_build_clones failed: error %u detail %#x\n", rc, detail); return false; }
    PatchJump(0x00FF7F20, (const void*)&HostAlloc);
    PatchJump(0x00FF7EF0, (const void*)&HostFree);
    *(int32_t*)(uintptr_t)NativeAddress(0x14A40B0) = (int32_t)0x80000000;
    *(U*)(uintptr_t)NativeAddress(0x1841BB8) = _tls_index;
    g_tlsPad[0] = 0;
    return FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0;
}
void SetUnitPredicate(U v) {                  // 0x54C8B0: mov eax, imm32 ; ret
    uint8_t* p = (uint8_t*)(uintptr_t)NativeAddress(0x54C8B0);
    p[0] = 0xB8;
    std::memcpy(p + 1, &v, 4);
    p[5] = 0xC3;
    if (!FlushInstructionCache(GetCurrentProcess(), p, 6)) std::exit(2);
}
void ResetList() {                            // global list 0x14A40A4 cap / A8 count / AC data: every run starts from the empty list
    U* l = (U*)(uintptr_t)NativeAddress(0x14A40A4);
    l[0] = 0; l[1] = 0; l[2] = 0;
    g_heapLog.clear(); g_heapOrdinal.clear(); g_heapNext = 0;
}

// ---- observation hooks on the ORIGINAL trampoline 0x18F0D00 (native twin only; clones were built before and never call it)
volatile U g_nativeSuppress, g_nativeForward, g_native502770, g_native502776, g_nativeSolverEntries;
__declspec(naked) void NativeSuppressStub() {
    __asm {
        inc dword ptr [g_nativeSuppress]
        pop eax
        popfd
        ret 0x10
    }
}
__declspec(naked) void NativeForwardStub() {
    __asm {
        inc dword ptr [g_nativeForward]
        pop eax
        popfd
        jmp dword ptr [g_native502770]
    }
}
__declspec(naked) void NativeSolverEntryStub() {          // 0x502770: count the entry, run the displaced `mov eax, fs:[2C]`, resume at 0x502776
    __asm {
        inc dword ptr [g_nativeSolverEntries]
        mov eax, dword ptr fs:[0x2C]
        jmp dword ptr [g_native502776]
    }
}
// Hooks are applied only around the native twin runs and removed again before any chain mode (kntwr_army_solver::Start verifies the pristine
// 0x502770 prologue, and the chain must run against the unhooked image).
struct HookSite { U va; size_t len; uint8_t original[8]; };
HookSite g_hookSites[3] = {{0x18F0D1D, 5, {}}, {0x18F0D22, 7, {}}, {0x502770, 6, {}}};
bool InstallHooks(bool on) {
    static const uint8_t expect[3][8] = {{0x58, 0x9D, 0xC2, 0x10, 0x00},                      // pop eax; popfd; ret 0x10            (suppress exit)
                                         {0x58, 0x9D, 0xE9, 0x47, 0x1A, 0xC1, 0xFE},           // pop eax; popfd; jmp 0x502770       (forward exit)
                                         {0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00}};                // mov eax, fs:[2C]                   (0x502770 entry)
    const void* const stubs[3] = {(const void*)&NativeSuppressStub, (const void*)&NativeForwardStub, (const void*)&NativeSolverEntryStub};
    g_native502770 = NativeAddress(0x502770);
    g_native502776 = NativeAddress(0x502776);
    for (int k = 0; k < 3; ++k) {
        uint8_t* at = (uint8_t*)(uintptr_t)NativeAddress(g_hookSites[k].va);
        const size_t len = g_hookSites[k].len;
        if (on) {
            if (std::memcmp(at, expect[k], len) != 0) return false;
            std::memcpy(g_hookSites[k].original, at, len);
            at[0] = 0xE9;
            const U rel = Addr(stubs[k]) - (Addr(at) + 5);
            std::memcpy(at + 1, &rel, 4);
            for (size_t i = 5; i < len; ++i) at[i] = 0x90;
        } else {
            std::memcpy(at, g_hookSites[k].original, len);
        }
    }
    return FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0;
}

// ---- fixtures (the slot harness' mock objects with the exact native offsets)
struct Rng {
    U s;
    U next() { s ^= s << 13; s ^= s >> 17; s ^= s << 5; return s; }
    U below(U n) { return n ? next() % n : 0; }
    float unit() { return (float)(next() >> 8) / 16777216.0f; }
};
enum ManClass : uint8_t { kNormal = 0, kAnchored = 1, kOfficer = 2 };
struct Case {
    U n = 0, m = 0;
    uint8_t unitFlag = 0;
    U flagParam = 0;
    int32_t layoutIndex = -1;
    U modBreak = 0;                           // 0 none, 1 layout vtable, 2 side!=2, 3 no side object
    std::vector<float> x, z;
    std::vector<uint16_t> ang;
    std::vector<uint8_t> cls, skip;
    std::vector<U> id;
    std::vector<float> sx, sz;
    std::vector<uint16_t> sang;
    std::string label;
};
uint8_t* AllocZ(size_t n) {
    uint8_t* p = (uint8_t*)_aligned_malloc(n, 16);
    std::memset(p, 0, n);
    return p;
}
template <typename T> void Put(uint8_t* base, U off, T v) { std::memcpy(base + off, &v, sizeof(T)); }
template <typename T> T Get(const uint8_t* base, U off) { T v; std::memcpy(&v, base + off, sizeof(T)); return v; }

// Host slot generator standing in for the layout object of 0x555CA0's `call [layout->vtbl+0x24]`:
// thiscall(layout; out*, container, float, memberCount), callee pops 0x10. It fills the case's slot records into a HostAlloc'd block that
// 0x555CA0 frees through the (host) game heap, exactly as the real generator hands over a heap-owned vector.
const uint8_t* g_genRecs;
U g_genM;
void* g_genBlock;                             // the block of the latest generated slot vector (null outside the command route)
U __fastcall GenSlots(void*, void*, U* out, void*, float, U) {
    uint8_t* p = (uint8_t*)HostAlloc((size_t)g_genM * 36, nullptr);
    g_genBlock = p;
    if (g_genM) std::memcpy(p, g_genRecs, (size_t)g_genM * 36);
    out[0] = 0; out[1] = g_genM; out[2] = g_genM; out[3] = Addr(p); out[4] = 0;
    return 0;
}

struct Mock {
    std::vector<uint8_t*> men;
    uint8_t* menArray = nullptr;
    uint8_t* formation = nullptr;
    uint8_t* unit = nullptr;
    uint8_t* side = nullptr;
    uint8_t* layout = nullptr;
    U* layoutVtbl = nullptr;
    uint8_t* slotRecs = nullptr;
    U slotVec[6] = {};
    U assignVec[4] = {};
    uint8_t* tickObj = nullptr;
    uint8_t* tickObj2 = nullptr;
    uint8_t cache[0x80] = {};
    std::vector<U> cacheMap;
    uint8_t* cmdObj = nullptr;                 // command object `this` of 0x57B000 ([+4] = formation, read by 0x4B4A50)
    uint8_t* genLayout = nullptr;              // arg0 of 0x555CA0; its vtable [+0x24] is GenSlots
    U* genVtbl = nullptr;
    U n = 0, m = 0;
    Mock() = default;
    Mock(const Mock&) = delete;
    ~Mock() {
        for (auto* p : men) _aligned_free(p);
        if (formation) {                       // blocks the native code left in the formation (rebuilt man array, assignment entries)
            const U fm = Get<U>(formation, 0x1C), fd = Get<U>(formation, 0x524);
            if (fm && fm != Addr(menArray)) std::free((void*)(uintptr_t)fm);
            if (fd) std::free((void*)(uintptr_t)fd);
        }
        std::free(menArray);
        _aligned_free(formation); _aligned_free(unit); _aligned_free(side); _aligned_free(layout);
        std::free(layoutVtbl); std::free(slotRecs); _aligned_free(tickObj); _aligned_free(tickObj2);
        _aligned_free(cmdObj); _aligned_free(genLayout); std::free(genVtbl);
        if (assignVec[3]) std::free((void*)(uintptr_t)assignVec[3]);
    }
};
void Build(const Case& c, Mock& k) {
    k.n = c.n; k.m = c.m;
    k.men.resize(c.n);
    k.menArray = (uint8_t*)std::malloc(c.n * 4 + 4);
    for (U i = 0; i < c.n; ++i) {
        uint8_t* m = AllocZ(0x700);
        U vt = c.cls[i] == kOfficer ? 0x134841Cu : (c.cls[i] == kAnchored ? 0x13477F8u : 0x1333714u);
        Put<U>(m, 0, NativeAddress(vt));
        Put<float>(m, 0x48, c.x[i]);
        Put<float>(m, 0x50, c.z[i]);
        Put<uint16_t>(m, 0x64, c.ang[i]);
        Put<U>(m, 0x66C, c.id[i]);
        Put<uint8_t>(m, 0x1A8, c.skip[i]);
        k.men[i] = m;
        Put<U>(k.menArray, i * 4, Addr(m));
    }
    k.formation = AllocZ(0x2800);
    k.unit = AllocZ(0x1000);
    k.side = AllocZ(0x100);
    k.layout = AllocZ(0x40);
    k.layoutVtbl = (U*)std::calloc(0x40, 4);
    k.tickObj = AllocZ(0x100);
    k.tickObj2 = AllocZ(0x100);
    Put<U>(k.tickObj2, 0x58, 777);
    Put<U>(k.tickObj, 8, Addr(k.tickObj2));
    Put<U>(k.formation, 4, Addr(k.tickObj));
    Put<U>(k.formation, 0x18, c.n);
    Put<U>(k.formation, 0x1C, Addr(k.menArray));
    Put<U>(k.formation, 0x510, Addr(k.unit));
    Put<U>(k.formation, 0x628, Addr(k.layout));
    Put<U>(k.layout, 0, Addr(k.layoutVtbl));
    k.layoutVtbl[0x24 / 4] = NativeAddress((c.modBreak == 1) ? 0x62FD60u : 0x18ED200u);
    k.cmdObj = AllocZ(0x100);
    Put<U>(k.cmdObj, 4, Addr(k.formation));
    k.genLayout = AllocZ(0x40);
    k.genVtbl = (U*)std::calloc(0x40, 4);
    k.genVtbl[0x24 / 4] = Addr((const void*)&GenSlots);
    Put<U>(k.genLayout, 0, Addr(k.genVtbl));
    if (c.modBreak != 3) Put<U>(k.unit, 0x2C, Addr(k.side));
    Put<U>(k.side, 0x1C, c.modBreak == 2 ? 1u : 2u);
    k.slotRecs = (uint8_t*)std::calloc(c.m ? c.m : 1, 36);
    for (U i = 0; i < c.m; ++i) {
        uint8_t* r = k.slotRecs + 36 * i;
        Put<float>(r, 4, c.sx[i]);
        Put<float>(r, 8, 0.0f);
        Put<float>(r, 0xC, c.sz[i]);
        Put<U>(r, 0x14, 0);
        Put<uint16_t>(r, 0x18, c.sang[i]);
    }
    k.slotVec[1] = c.m; k.slotVec[2] = c.m;
    k.slotVec[3] = Addr(k.slotRecs);
    k.cacheMap.assign(c.n + 2, 0xCACECAFEu);
    Put<U>(k.cache, 4, Addr(k.formation));
    std::memcpy(k.cache + 0x48, k.slotVec, sizeof(k.slotVec));
    Put<U>(k.cache, 0x68, Addr(k.cacheMap.data() + 1));
    for (U i = 0; i < c.n; ++i) Put<U>(k.men[i], 0x1F4, i);
}

// ---- normalised dump: object pointers become (region, offset) tags, everything else raw
struct Region { U base, size; U id; };
struct Dumper {
    std::vector<Region> regions;
    std::string firstTag;
    void Add(const void* p, U size, U id) { regions.push_back({Addr(p), size, id}); }
    uint64_t Norm(U w) const {
        for (const Region& r : regions) if (w >= r.base && w < r.base + r.size) return (1ull << 63) | ((uint64_t)r.id << 32) | (w - r.base);
        for (const Region& r : regions) if (w == r.base + r.size) return (1ull << 62) | ((uint64_t)r.id << 32) | (w - r.base);
        return w;
    }
};
struct DumpResult {
    std::vector<std::pair<std::string, uint64_t>> hashes;   // region label -> FNV-1a over the normalised 32-bit words
    std::vector<uint64_t> entries;                           // assignment entries, normalised words (man, slot, cost bits)
    uint64_t eax = 0;
    U listCap = 0, listCount = 0; bool listData = false;
    size_t liveAllocations = 0;
    std::vector<HeapEvent> heap;
    U ebx = 0, esi = 0, edi = 0, ebp = 0, espDelta = 0, csr = 0, cw = 0;
    bool faulted = false;
};
uint64_t HashWords(const Dumper& d, const uint8_t* p, U bytes) {
    uint64_t h = 0xCBF29CE484222325ull;
    for (U i = 0; i + 4 <= bytes; i += 4) {
        const uint64_t w = d.Norm(Get<U>(p, i));
        h = (h ^ w) * 0x100000001B3ull;
        h = (h ^ (w >> 32)) * 0x100000001B3ull;
    }
    return h;
}
void MakeDumper(const Mock& k, Dumper& d) {
    for (U i = 0; i < k.men.size(); ++i) d.Add(k.men[i], 0x700, 1000 + i);
    d.Add(k.menArray, k.n * 4 + 4, 1); d.Add(k.formation, 0x2800, 2); d.Add(k.unit, 0x1000, 3); d.Add(k.side, 0x100, 4);
    d.Add(k.layout, 0x40, 5); d.Add(k.layoutVtbl, 0x100, 6); d.Add(k.slotRecs, (k.m ? k.m : 1) * 36, 7);
    d.Add(k.tickObj, 0x100, 8); d.Add(k.tickObj2, 0x100, 9); d.Add(k.slotVec, sizeof(k.slotVec), 10); d.Add(k.assignVec, sizeof(k.assignVec), 11);
    if (k.assignVec[3]) d.Add((void*)(uintptr_t)k.assignVec[3], std::max<U>(k.assignVec[1], k.assignVec[2]) * 12 + 4, 12);
    d.Add(k.cache, sizeof(k.cache), 13);
    d.Add(k.cacheMap.data(), static_cast<U>(k.cacheMap.size() * sizeof(U)), 14);
    {                                          // formation-owned blocks (zero in every non-command case)
        const U fcnt = Get<U>(k.formation, 0x520), fdata = Get<U>(k.formation, 0x524), fmen = Get<U>(k.formation, 0x1C);
        if (fdata && fdata != k.assignVec[3]) d.Add((void*)(uintptr_t)fdata, fcnt * 12 + 4, 15);
        if (fmen && fmen != Addr(k.menArray)) d.Add((void*)(uintptr_t)fmen, (std::max<U>)(Get<U>(k.formation, 0x14), Get<U>(k.formation, 0x18)) * 4 + 4, 16);
        if (g_genBlock) d.Add(g_genBlock, g_genM * 36 + 1, 17);     // the (already freed) slot block of the command route: entries point into it
    }
}
void Capture(const Mock& k, DumpResult& r) {
    Dumper d; MakeDumper(k, d);
    for (U i = 0; i < k.men.size(); ++i) r.hashes.push_back({"man" + std::to_string(i), HashWords(d, k.men[i], 0x700)});
    r.hashes.push_back({"menArray", HashWords(d, k.menArray, k.n * 4)});
    r.hashes.push_back({"formation", HashWords(d, k.formation, 0x2800)});
    r.hashes.push_back({"unit", HashWords(d, k.unit, 0x1000)});
    r.hashes.push_back({"side", HashWords(d, k.side, 0x100)});
    r.hashes.push_back({"layout", HashWords(d, k.layout, 0x40)});
    r.hashes.push_back({"layoutVtbl", HashWords(d, (uint8_t*)k.layoutVtbl, 0x100)});
    r.hashes.push_back({"slotRecs", HashWords(d, k.slotRecs, k.m * 36)});
    r.hashes.push_back({"tickObj", HashWords(d, k.tickObj, 0x100)});
    r.hashes.push_back({"tickObj2", HashWords(d, k.tickObj2, 0x100)});
    r.hashes.push_back({"slotVec", HashWords(d, (const uint8_t*)k.slotVec, sizeof(k.slotVec))});
    r.hashes.push_back({"assignVec", HashWords(d, (const uint8_t*)k.assignVec, sizeof(k.assignVec))});
    r.hashes.push_back({"cache", HashWords(d, k.cache, sizeof(k.cache))});
    r.hashes.push_back({"cacheMap", HashWords(d, reinterpret_cast<const uint8_t*>(k.cacheMap.data()), static_cast<U>(k.cacheMap.size() * sizeof(U)))});
    if (Get<U>(k.formation, 0x1C)) r.hashes.push_back({"formationMen", HashWords(d, (const uint8_t*)(uintptr_t)Get<U>(k.formation, 0x1C), Get<U>(k.formation, 0x18) * 4)});
    const U cnt = k.assignVec[2];
    const uint8_t* data = (const uint8_t*)(uintptr_t)k.assignVec[3];
    for (U i = 0; data && i < cnt; ++i) {
        r.entries.push_back(d.Norm(Get<U>(data, 12 * i)));
        r.entries.push_back(d.Norm(Get<U>(data, 12 * i + 4)));
        r.entries.push_back(Get<U>(data, 12 * i + 8));
    }
    if (!data) {                               // command route: the assignment vector is the formation's own (0x520 count, 0x524 data)
        const U fc = Get<U>(k.formation, 0x520);
        const uint8_t* fd = (const uint8_t*)(uintptr_t)Get<U>(k.formation, 0x524);
        for (U i = 0; fd && i < fc; ++i) {
            r.entries.push_back(d.Norm(Get<U>(fd, 12 * i)));
            r.entries.push_back(d.Norm(Get<U>(fd, 12 * i + 4)));
            r.entries.push_back(Get<U>(fd, 12 * i + 8));
        }
    }
    const U* l = (const U*)(uintptr_t)NativeAddress(0x14A40A4);
    r.listCap = l[0]; r.listCount = l[1]; r.listData = l[2] != 0;
    r.heap = g_heapLog;
    r.liveAllocations = g_heapOrdinal.size();
}

// ---- call stub: callee-saved sentinels, native stack arguments and callee cleanup
U s_fn, s_F, s_a[5], s_eax, s_ebx, s_esi, s_edi, s_ebp, s_espBefore, s_espAfter;
U s_argCount = 4;
__declspec(naked) void ChainStub() {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        mov dword ptr [s_espBefore], esp
        mov ebx, 0x0BADB001
        mov esi, 0x0BADBEE5
        mov edi, 0x0BADD00D
        mov ebp, 0x0BADFACE
        cmp dword ptr [s_argCount], 0
        je arguments_done
        cmp dword ptr [s_argCount], 5
        jne four_arguments
        push dword ptr [s_a + 16]
    four_arguments:
        cmp dword ptr [s_argCount], 3
        je three_arguments
        push dword ptr [s_a + 12]
    three_arguments:
        push dword ptr [s_a + 8]
        push dword ptr [s_a + 4]
        push dword ptr [s_a]
    arguments_done:
        mov ecx, dword ptr [s_F]
        mov edx, 0x0DEDEDED
        call dword ptr [s_fn]
        mov dword ptr [s_eax], eax
        mov dword ptr [s_ebx], ebx
        mov dword ptr [s_esi], esi
        mov dword ptr [s_edi], edi
        mov dword ptr [s_ebp], ebp
        mov dword ptr [s_espAfter], esp
        mov esp, dword ptr [s_espBefore]
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
bool GuardedStub() {                    // no C++ objects here: __try needs a function without unwinding
    __try { ChainStub(); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// route 0: ordinary assignment; 1: complete cache writeback; 2: the cache assignment wrapper alone.
bool RunStub(U fn, Mock& k, const Case& c, DumpResult& r, U route = 0) {
    s_fn = fn; s_F = Addr(k.formation);
    s_a[0] = Addr(k.slotVec); s_a[1] = c.flagParam; s_a[2] = Addr(k.assignVec); s_a[3] = (U)c.layoutIndex;
    g_genBlock = nullptr;
    s_argCount = route == 1 ? 0 : route == 2 ? 3 : 4;
    if (route == 3) {                          // the command entry 0x57B000 (thiscall, ECX = command object): layout, container, float, flag
        s_F = Addr(k.cmdObj); s_a[0] = Addr(k.genLayout); s_a[1] = Addr(k.tickObj2);
        const float one = 1.0f; std::memcpy(&s_a[2], &one, 4); s_a[3] = c.flagParam;
        g_genRecs = k.slotRecs; g_genM = k.m;
    } else if (route == 4) { // Full native layout/assignment/member-rebuild/queue/free continuation.
        s_F = Addr(k.formation); s_argCount = 5;
        s_a[0] = Addr(k.genLayout); s_a[1] = Addr(k.tickObj2);
        const float one = 1.0f; std::memcpy(&s_a[2], &one, 4);
        s_a[3] = c.flagParam; s_a[4] = static_cast<U>(c.layoutIndex);
        g_genRecs = k.slotRecs; g_genM = k.m;
    } else if (route) { s_F = Addr(k.cache); s_a[0] = Addr(k.cache + 0x48); }
    const U csrBefore = _mm_getcsr() & ~0x3Fu, cwBefore = _control87(0, 0);
    const bool ok = GuardedStub();
    if (!ok) { r.faulted = true; return false; }
    r.ebx = s_ebx; r.esi = s_esi; r.edi = s_edi; r.ebp = s_ebp; r.espDelta = s_espBefore - s_espAfter;
    r.csr = (_mm_getcsr() & ~0x3Fu) ^ csrBefore; r.cw = _control87(0, 0) ^ cwBefore;   // net change of the control state (must be zero)
    Dumper d; MakeDumper(k, d);
    r.eax = d.Norm(s_eax);
    Capture(k, r);
    return true;
}
bool CallPre(void* formation, void* slotVec, void* scratch, U* v) {
    typedef U(__thiscall* PreFn)(void*, void*, void*);
    PreFn fn = (PreFn)(uintptr_t)NativeAddress(0x18F0200);
    __try { *v = fn(formation, slotVec, scratch); return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool ProbePrestep(const Case& c, int* out) {       // original 0x18F0200 on its own fixture: thiscall(F; slotVec, scratch), returns the pre-step flag
    Mock k; Build(c, k);
    uint8_t scratch[0x80] = {};
    U v = 0;
    if (!CallPre(k.formation, k.slotVec, scratch, &v)) return false;
    *out = (int)(v & 0xFF);
    return true;
}

// ---- cases
void MakeSlots(Case& c, Rng& r, bool sameAngle, bool lattice) {
    c.m = c.n + (r.below(4) == 0 ? r.below(5) : 0);
    U files = 2 + r.below(40);
    float spacing = lattice ? 1.0f : 0.8f + 0.6f * r.unit();
    float ox = (r.unit() - 0.5f) * 300.0f, oz = (r.unit() - 0.5f) * 300.0f;
    uint16_t a0 = (uint16_t)r.next();
    for (U i = 0; i < c.m; ++i) {
        float fx = (float)(i % files) - 0.5f * (float)(files - 1);
        float fz = (float)(i / files);
        c.sx.push_back(ox + fx * spacing);
        c.sz.push_back(oz - fz * spacing);
        c.sang.push_back(sameAngle ? a0 : (uint16_t)(a0 + (r.below(25) == 0 ? 1 : 0)));
    }
}
Case MakeCase(Rng& r, U idx, U forcedN, int forcedFlag, int forcedLayout, int forcedMod) {
    Case c;
    c.n = forcedN ? forcedN : 2 + r.below(r.below(5) == 0 ? 320 : 90);
    bool lattice = r.below(3) == 0;
    for (U i = 0; i < c.n; ++i) {
        float gx = lattice ? (float)(r.below(40)) : r.unit() * 40.0f;
        float gz = lattice ? (float)(r.below(8)) : r.unit() * 12.0f;
        c.x.push_back(gx); c.z.push_back(gz);
        c.ang.push_back(r.below(3) == 0 ? (uint16_t)r.next() : (uint16_t)(idx * 977));
        c.cls.push_back(kNormal);
        c.skip.push_back(r.below(40) == 0);
        c.id.push_back(0);
    }
    U anchored = r.below(3) == 0 ? 0 : r.below(10);
    for (U a = 0; a < anchored && a < c.n; ++a) c.cls[r.below(c.n)] = kAnchored;
    U officers = r.below(5);
    for (U a = 0; a < officers; ++a) {
        U i = r.below(c.n);
        c.cls[i] = kOfficer;
        c.id[i] = 0x57460000u + (r.below(6) == 0 ? 3 + r.below(3) : r.below(3));
    }
    c.unitFlag = r.below(4) == 0;
    c.flagParam = (uint8_t)(r.below(8) == 0 ? 2 + r.below(3) : r.below(2));
    c.layoutIndex = r.below(5) == 0 ? (int32_t)r.below(c.n) : -1;
    c.modBreak = r.below(4) == 0 ? 1u + r.below(3) : 0u;
    if (forcedFlag >= 0) c.flagParam = (uint8_t)forcedFlag;
    if (forcedLayout != -2) c.layoutIndex = forcedLayout == -3 ? (int32_t)(c.n - 1) : forcedLayout;
    if (forcedMod >= 0) c.modBreak = (U)forcedMod;
    MakeSlots(c, r, r.below(8) != 0, lattice);
    c.label = "case#" + std::to_string(idx) + " n=" + std::to_string(c.n) + " flag=" + std::to_string(c.flagParam) + " idx=" +
              std::to_string(c.layoutIndex) + " mod=" + std::to_string(c.modBreak) + " unit=" + std::to_string(c.unitFlag);
    return c;
}

// Hand-built deterministic case (no RNG): n men on a line, m == n slots (the pre-step 0x18F0200 requires slot count == member count, a layout
// vtable [+0x24] == 0x18ED200, side [+0x1C] == 2, at least one officer 0x134841C with id k in {1,2}, and distinct left/right extreme slots).
struct Named { int pre, suppress, forward, direct; const char* why; };
Case HandCase(const char* name, std::vector<uint8_t> cls, uint8_t unitFlag, uint8_t flag, int32_t layoutIndex, U modBreak) {
    Case c;
    c.n = c.m = (U)cls.size();
    c.cls = cls;
    for (U i = 0; i < c.n; ++i) {
        c.x.push_back(1.5f * (float)i); c.z.push_back(0.25f * (float)i); c.ang.push_back((uint16_t)(1000 + 37 * i));
        c.skip.push_back(0); c.id.push_back(c.cls[i] == kOfficer ? 0x57460001u : 0u);   // officer id k = 1: the pre-step 0x18F0200 needs one with k in {1, 2}
        c.sx.push_back(1.5f * (float)(c.n - 1 - i)); c.sz.push_back(0.0f); c.sang.push_back(0);   // slots on one line perpendicular to the slot angle, first slot at one end
    }
    c.unitFlag = unitFlag; c.flagParam = flag; c.layoutIndex = layoutIndex; c.modBreak = modBreak;
    c.label = std::string("hand:") + name;
    return c;
}

// ---- comparison
std::string Diff(const DumpResult& a, const DumpResult& b) {
    char buf[256];
    if (a.hashes.size() != b.hashes.size()) return "region count differs";
    for (size_t i = 0; i < a.hashes.size(); ++i)
        if (a.hashes[i].second != b.hashes[i].second) return "object image differs: " + a.hashes[i].first;
    if (a.entries != b.entries) {
        size_t at = 0;
        while (at < a.entries.size() && at < b.entries.size() && a.entries[at] == b.entries[at]) ++at;
        std::snprintf(buf, sizeof buf, "assignment entries differ (native %zu words, chain %zu words, first diff word %zu)", a.entries.size(), b.entries.size(), at);
        return buf;
    }
    // EAX of the wrapper 0x18F0A00 is NOT compared: it is the leftover EAX of 0x5373F0's tail (stale heap-pointer bits of the solver's list
    // growth, different per heap state even native-vs-native) and 0x555CEB's continuation overwrites it first (`mov ebp,[esi+524]; ...
    // mov eax,[esi+520]`). Each kernel solve's own EAX is compared against native inside the shadow gate (mismatch_eax must stay 0).
    if (a.ebx != b.ebx || a.esi != b.esi || a.edi != b.edi || a.ebp != b.ebp) return "callee-saved register differs";
    if (a.ebx != 0x0BADB001 || a.esi != 0x0BADBEE5 || a.edi != 0x0BADD00D || a.ebp != 0x0BADFACE) return "native callee-saved sentinel not preserved";
    if (b.ebx != 0x0BADB001 || b.esi != 0x0BADBEE5 || b.edi != 0x0BADD00D || b.ebp != 0x0BADFACE) return "chain callee-saved sentinel not preserved";
    if (a.espDelta != 0 || b.espDelta != 0) return "ESP not balanced (callee pops 0x10)";
    if (a.csr || b.csr || a.cw || b.cw) return "MXCSR control or x87 control word changed";
    if (a.listCap != b.listCap || a.listCount != b.listCount || a.listData != b.listData) {
        std::snprintf(buf, sizeof buf, "global list native cap/count %u/%u data %d, chain %u/%u data %d", a.listCap, a.listCount, a.listData, b.listCap, b.listCount, b.listData);
        return buf;
    }
    if (a.liveAllocations != b.liveAllocations) return "native allocation lifetime differs";
    if (a.heap.size() != b.heap.size()) return "allocator call sequence length differs";
    for (size_t i = 0; i < a.heap.size(); ++i)
        if (a.heap[i].kind != b.heap[i].kind || a.heap[i].value != b.heap[i].value) {
            std::snprintf(buf, sizeof buf, "allocator call %zu differs (native %d/%u chain %d/%u)", i, a.heap[i].kind, a.heap[i].value, b.heap[i].kind, b.heap[i].value);
            return buf;
        }
    return "";
}

struct Stats { int cases = 0, runs = 0, failures = 0, suppressed = 0, forwarded = 0, kernel = 0, shadowCompares = 0, fallbacks = 0, flag0 = 0, flag1 = 0, direct = 0, skipped = 0; };

// Limited-solve timing sink under test: counts calls only (never compares elapsed time).
U g_sinkCalls = 0;
void LimitedSink(unsigned long long) { ++g_sinkCalls; }

const char* ModeName(as::Mode m) { return m == as::ModeForward ? "forward" : m == as::ModeMemo ? "memo" : "shadow"; }

struct NativeRun { DumpResult r; int pre = -1; bool preOk = true; U sup = 0, fwd = 0, solverEntries = 0; };   // sup/fwd: exits of the ORIGINAL trampoline 0x18F0D00 observed in the native twin

bool CheckCounters(const Case& c, as::Mode mode, const NativeRun& nat, const U* w, std::string& why, Stats& st, bool cache = false) {
    char buf[320];
    const U seen = w[as::SolvesSeen], flag1 = w[as::SolvesFlag1], flag0 = w[as::Flag0Native], sup = w[as::ShimSuppressed], fwd = w[as::ShimForwarded];
    const U direct = w[as::Direct18F12AA];
    st.suppressed += sup; st.forwarded += fwd; st.kernel += w[as::SolvedKernel]; st.shadowCompares += w[as::ShadowCompares];
    st.flag0 += flag0; st.flag1 += flag1; st.direct += direct;
    const U fb = w[as::FbTooLarge] + w[as::FbRange] + w[as::FbListState] + w[as::FbGuard] + w[as::FbEnv] + w[as::FbFpEnv] + w[as::FbCtx];
    st.fallbacks += fb;
    if (w[as::AssignCalls] != 1) { why = "assign_calls != 1"; return false; }
    if (w[as::CacheAssignCalls] != (cache ? 1u : 0u) ||
        w[as::CacheSolvedKernel] != (cache ? w[as::SolvedKernel] : 0u)) { why = "cache-origin counters disagree with assignment/solve scope"; return false; }
    if (w[as::ForeignNative] != 0) { why = "foreign_native != 0 inside the occurrence"; return false; }
    if (seen != flag0 + flag1 || seen != direct + fwd) {
        std::snprintf(buf, sizeof buf, "gate entry accounting: seen %u flag0 %u flag1 %u direct %u forwarded %u", seen, flag0, flag1, direct, fwd);
        why = buf; return false;
    }
    if (sup + fwd > 1) { why = "shim saw the trampoline call more than once"; return false; }
    // Exact expectation: the shim must take the same exit as the original trampoline in the native twin (observation hooks on 0x18F0D00).
    if (sup != nat.sup || fwd != nat.fwd) {
        std::snprintf(buf, sizeof buf, "shim exits (suppressed %u, forwarded %u) != original trampoline exits (suppressed %u, forwarded %u); pre-step %d, n=%u unit=%u", sup, fwd, nat.sup, nat.fwd, nat.pre, c.n, c.unitFlag);
        why = buf; return false;
    }
    if (nat.sup && nat.pre != 1) { why = "native suppressed although the pre-step did not return 1 (oracle fixture bug)"; return false; }
    // Every native entry of 0x502770 is either the trampoline's forward exit or the direct 18F12AA call, and the gate sees exactly those.
    if (seen != nat.solverEntries || direct != nat.solverEntries - nat.fwd) {
        std::snprintf(buf, sizeof buf, "gate entries (seen %u, direct %u) != native 0x502770 entries %u (of which %u via the trampoline)", seen, direct, nat.solverEntries, nat.fwd);
        why = buf; return false;
    }
    if (direct && nat.pre != 1) { why = "post-step 18F1200 solved without a pre-step result of 1"; return false; }
    const U empty = w[as::EmptyNative];
    if (mode == as::ModeForward) {
        if (w[as::SolvedKernel] != 0 || w[as::ShadowCompares] != 0 || fb != 0) { why = "forward mode used the kernel"; return false; }
    } else {
        // every flag=1 solve is exactly one of: solved by the kernel (shadow: compared), kernel fallback, or empty range (native)
        const U solved = mode == as::ModeMemo ? w[as::SolvedKernel] : w[as::ShadowCompares];
        if (solved + fb + empty != flag1) {
            std::snprintf(buf, sizeof buf, "flag=1 accounting: kernel/compared %u + fallbacks %u + empty %u != %u", solved, fb, empty, flag1);
            why = buf; return false;
        }
        // m = the entry rows of a solve (men without a row, e.g. anchored ones, make m < n): max_m decides whether a too_large fallback is due
        if (w[as::MaxM] > ntw_solver::kMaxM) {
            if (w[as::FbTooLarge] == 0 || w[as::FbTooLarge] != fb) { why = "max_m > kMaxM must fall back (too_large) and only that"; return false; }
        } else if (fb != 0) {
            std::snprintf(buf, sizeof buf, "unexpected kernel fallback (tl %u range %u list %u guard %u env %u fpenv %u ctx %u)", w[as::FbTooLarge], w[as::FbRange], w[as::FbListState], w[as::FbGuard], w[as::FbEnv], w[as::FbFpEnv], w[as::FbCtx]);
            why = buf; return false;
        }
        if (mode == as::ModeShadow && (w[as::ShadowMismatchSolves] != 0 || w[as::MismatchEntries] != 0 || w[as::MismatchEax] != 0)) { why = "shadow: kernel disagrees with native"; return false; }
    }
    return true;
}

bool RefuseUnknownCacheWrapper() {
    // Both accepted forms are tested by the two ctest invocations. Every byte of the 29-byte wrapper is
    // admission-critical, not only the call displacement. No fixture or native allocation is allowed here.
    auto* wrapper = (uint8_t*)(uintptr_t)NativeAddress(0x539C90);
    const as::Binding b = {static_cast<U>(g_delta), as::ModeMemo,
                          g_clones.entries[KNTWR_CLONE_SOLVER_18F0A00], g_clones.entries[KNTWR_CLONE_SOLVER_5373F0]};
    for (U i = 0; i < 0x1D; ++i) {
        const uint8_t saved = wrapper[i];
        wrapper[i] ^= 0x80;
        const bool admitted = as::Start(b);
        wrapper[i] = saved;
        if (admitted || as::Started() || as::StorageBytes() != 0) {
            as::Stop();
            std::fprintf(stderr, "FAIL unknown cache wrapper byte +%#x was admitted or retained workspace\n", i);
            return false;
        }
    }
    return FlushInstructionCache(GetCurrentProcess(), wrapper, 0x1D) != 0;
}
// Complete native cache consumer: stack-local assignment vector, indexed writeback and final free.
// Wrapper-only cases exercise finite flags that 57AC10 (always flag 1) cannot supply.
int RunCacheCases() {
    struct Scenario { Case c; U route; bool duplicateIndex; };
    std::vector<Scenario> scenarios;
    scenarios.push_back({HandCase("cache-normal", {kNormal, kNormal, kNormal}, 0, 1, -1, 0), 1, false});
    scenarios.push_back({HandCase("cache-overlay-prestep", {kOfficer, kNormal, kNormal}, 0, 1, -1, 0), 1, false});
    scenarios.push_back({HandCase("cache-duplicate-index", {kNormal, kNormal, kNormal}, 0, 1, -1, 0), 1, true});
    scenarios.push_back({HandCase("cache-all-anchored", {kOfficer, kAnchored}, 0, 1, -1, 0), 1, false});
    scenarios.push_back({HandCase("cache-empty", {}, 0, 1, -1, 1), 1, false});
    scenarios.push_back({HandCase("cache-wrapper-finite", {kNormal, kNormal, kNormal}, 0, 0, -1, 0), 2, false});
    scenarios.push_back({HandCase("cache-wrapper-nonboolean-finite", {kNormal, kNormal, kNormal}, 0, 2, -1, 0), 2, false});
    // No officers or anchored rows: all kMaxM+1 entries reach the native unlimited solver.
    // Broken pre-step eligibility keeps the overlay and SKIP{15} cases on the same full-size solve.
    scenarios.push_back({HandCase("cache-overbound-native", std::vector<uint8_t>(ntw_solver::kMaxM + 1, kNormal),
                                  0, 1, -1, 1), 1, false});
    auto build = [](const Scenario& s, Mock& k) {
        Build(s.c, k);
        if (s.duplicateIndex) for (auto* man : k.men) Put<U>(man, 0x1F4, 0);
        SetUnitPredicate(s.c.unitFlag);
        ResetList();
    };
    std::vector<NativeRun> native(scenarios.size());
    int failures = 0;
    if (!InstallHooks(true)) return 1;
    for (size_t i = 0; i < scenarios.size(); ++i) {
        const Scenario& s = scenarios[i];
        NativeRun& n = native[i];
        if (!g_skipCacheOverlay && !ProbePrestep(s.c, &n.pre)) {
            n.r.faulted = true; ++failures; continue;
        }
        Mock k; build(s, k);
        g_nativeSuppress = g_nativeForward = g_nativeSolverEntries = 0;
        if (!RunStub(NativeAddress(s.route == 1 ? 0x57AC10 : 0x539C90), k, s.c, n.r, s.route)) {
            ++failures; std::fprintf(stderr, "FAIL native %s faulted\n", s.c.label.c_str()); continue;
        }
        n.sup = g_nativeSuppress; n.fwd = g_nativeForward; n.solverEntries = g_nativeSolverEntries;
        if (s.route == 1) {
            const bool guards = k.cacheMap.front() == 0xCACECAFEu && k.cacheMap.back() == 0xCACECAFEu;
            U writes = 0;
            for (U j = 1; j <= k.n; ++j) writes += k.cacheMap[j] != 0xCACECAFEu;
            const bool freed = n.r.liveAllocations == (n.r.listData ? 1u : 0u);
            if (!guards || !freed || (k.n && !writes) || (s.duplicateIndex && writes != 1)) {
                ++failures;
                std::fprintf(stderr, "FAIL native %s: cache guards=%d writes=%u assignment freed=%d\n", s.c.label.c_str(), guards, writes, freed);
            }
        }
    }
    if (!InstallHooks(false)) return failures + 1;
    for (int pass = 0; pass < 8; ++pass) {   // passes 0-3: sink null (Off/Forward/Memo/Shadow); 4-7: sink wired
        const as::Mode mode = std::array<as::Mode, 4>{as::ModeOff, as::ModeForward, as::ModeMemo, as::ModeShadow}[pass % 4];
        const bool wired = pass >= 4;
        U sinkTotal = 0;
        if (mode != as::ModeOff) {
            const as::Binding binding{static_cast<U>(g_delta), mode, g_clones.entries[KNTWR_CLONE_SOLVER_18F0A00],
                                      g_clones.entries[KNTWR_CLONE_SOLVER_5373F0], wired ? &LimitedSink : nullptr};
            if (!as::Start(binding)) return failures + 1;
        }
        Stats st;
        U finite = 0;
        for (size_t i = 0; i < scenarios.size(); ++i) {
            if (native[i].r.faulted) continue;
            const Scenario& s = scenarios[i];
            Mock k; build(s, k);
            as::Reset();
            g_sinkCalls = 0;
            DumpResult result;
            const U fn = s.route == 1 ? g_clones.entries[KNTWR_CLONE_SOLVER_57AC10] : g_bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN];
            if (!RunStub(fn, k, s.c, result, s.route)) {
                ++failures; std::fprintf(stderr, "FAIL cache mode %u %s faulted\n", static_cast<U>(mode), s.c.label.c_str()); continue;
            }
            std::string why = Diff(native[i].r, result);
            as::TickEnd(777); // publish top-solve rows before checking their cache-origin flags
            U w[as::kWords]; as::Snapshot(w);
            if (mode == as::ModeOff) {
                if (w[as::AssignCalls] || w[as::CacheAssignCalls] || w[as::SolvesSeen] || w[as::CacheSolvedKernel] || as::StorageBytes())
                    why = "off-state cache passthrough acquired counters or workspace";
            } else if (why.empty()) {
                if (!CheckCounters(s.c, mode, native[i], w, why, st, true)) why = "counters: " + why;
                if (s.route == 2) {
                    finite += w[as::Flag0Native];
                    if (g_sinkCalls != (wired ? w[as::Flag0Native] : 0u)) why = "cache limited sink call count disagrees with flag0 solves";
                    sinkTotal += g_sinkCalls;
                    if (!w[as::Flag0Native] || w[as::SolvesFlag1] || w[as::SolvedKernel] || w[as::ShadowCompares])
                        why = "finite-limit cache wrapper did not stay entirely native";
                }
                if (s.route == 1 && s.c.n > ntw_solver::kMaxM) {
                    const U expectedFallback = mode == as::ModeForward ? 0u : 1u;
                    if (w[as::CacheAssignCalls] != 1 || w[as::CacheSolvedKernel] != 0 ||
                        w[as::SolvedKernel] != 0 || w[as::ShadowCompares] != 0 ||
                        w[as::SolvesFlag1] != 1 || w[as::FbTooLarge] != expectedFallback ||
                        (mode != as::ModeForward && w[as::MaxM] != s.c.n))
                        why = "overbound cache assignment did not preserve native-only solve/fallback accounting";
                }
                if ((w[as::SolvedKernel] || w[as::ShadowCompares] || w[as::FbTooLarge]) && !(w + as::SolveTable)[as::SFlags])
                    why = "cache solve missing from published receipt";
                for (U row = 0; row < as::kTop; ++row) {
                    const U* e = w + as::SolveTable + row * as::kSolveWords;
                    if (e[as::SFlags] && !(e[as::SFlags] & (1u << 9))) why = "cache solve lacks origin bit 9";
                }
            }
            if (!why.empty()) {
                ++failures; std::fprintf(stderr, "FAIL cache mode %u %s: %s\n", static_cast<U>(mode), s.c.label.c_str(), why.c_str());
            }
        }
        if (mode != as::ModeOff && finite != 2) { ++failures; std::fprintf(stderr, "FAIL cache finite-limit cases were not exercised\n"); }
        if (sinkTotal != (wired ? finite : 0u)) { ++failures; std::fprintf(stderr, "FAIL cache mode %u limited sink calls %u != %u\n", static_cast<U>(mode), sinkTotal, wired ? finite : 0u); }
        if ((mode == as::ModeMemo && !st.kernel) || (mode == as::ModeShadow && !st.shadowCompares)) {
            ++failures; std::fprintf(stderr, "FAIL cache kernel coverage is vacuous in mode %u\n", static_cast<U>(mode));
        }
        std::printf("cache mode %u: kernel=%d shadow_compares=%d fallbacks=%d finite_native=%u\n",
                    static_cast<U>(mode), st.kernel, st.shadowCompares, st.fallbacks, finite);
        as::Stop();
    }
    std::printf("cache chain: %zu scenarios x off/forward/memo/shadow, overlay=%s, failures=%d\n",
                scenarios.size(), g_skipCacheOverlay ? "SKIP{15}" : "ALL", failures);
    return failures;
}

// ---- command route: native 0x57B000 -> (call site 0x57B021) -> 0x555CA0 -> 0x555CEB -> 0x18F0A00.
// Twin A is the unpatched native entry (observation hooks on the original trampoline / 0x502770). Twin B is the same entry with 0x57B021
// rewritten onto the gate, which tail-jumps to CLONE_SOLVER_555CA0 (whose 0x555CEB call is the AssignGate) on the tick owner in a routed epoch
// and to native 0x555CA0 otherwise. Both run the real 0x555CA0 body (slot generation by the host stub, entry rebuild of the man array, 0x557C80)
// on the same fixtures; the whole man/formation/entry state, callee-saved registers, ESP discipline and the allocator call sequence must match.
volatile long g_cmdTickOwner;
volatile U g_cmdEpochMask;
constexpr U kCmdRouted = 0x10;
const uint8_t kCmdSiteOriginal[8] = {0xE8, 0x7A, 0xAC, 0xFD, 0xFF, 0xC2, 0x10, 0x00};   // 0x57B021: call 0x555CA0 ; ret 0x10

as::Binding CommandBinding(as::Mode mode, bool command) {
    as::Binding b = {static_cast<U>(g_delta), mode, g_clones.entries[KNTWR_CLONE_SOLVER_18F0A00], g_clones.entries[KNTWR_CLONE_SOLVER_5373F0], nullptr};
    if (command) {
        b.cloneCommandAssign = g_clones.entries[KNTWR_CLONE_SOLVER_555CA0];
        b.tickOwner = &g_cmdTickOwner; b.epochMask = &g_cmdEpochMask; b.routedMask = kCmdRouted;
    }
    return b;
}
bool SiteIsOriginal() { return std::memcmp((const void*)(uintptr_t)NativeAddress(0x57B021), kCmdSiteOriginal, 8) == 0; }

int QueuePackCases() {
    as::Binding binding = CommandBinding(as::ModeMemo, false);
    binding.queuePack = true;
    if (!as::Start(binding)) return 1;
    int failures = 0;
    auto compare = [&](const Case& c, bool pack, bool warm = true) {
        DumpResult result[2];
        as::Reset();
        for (U i = 0; i < 2; ++i) {
            Mock m; Build(c, m); SetUnitPredicate(c.unitFlag); ResetList();
            Put<U>(m.formation, 0x14, c.n);
            if (warm) {
                Put<U>(m.formation, 0x51C, c.n);
                Put<U>(m.formation, 0x524, Addr(std::calloc(c.n, 12)));
            }
            if (!RunStub(i ? g_clones.entries[KNTWR_CLONE_SOLVER_555CA0] : NativeAddress(0x555CA0), m, c, result[i], 4)) {
                std::fprintf(stderr, "FAIL %s: 555CA0 faulted, clone=%u\n", c.label.c_str(), i);
                ++failures;
                return;
            }
        }
        U counts[2]; as::QueuePackSnapshot(counts);
        const auto why = Diff(result[0], result[1]);
        if (!why.empty() || counts[0] != U(pack) || counts[1] != U(!pack)) {
            std::fprintf(stderr, "FAIL %s: unit=%u selected=%d uses=%u fallbacks=%u %s\n",
                         c.label.c_str(), c.unitFlag, c.layoutIndex, counts[0], counts[1], why.c_str());
            ++failures;
        }
    };
    for (uint8_t tail = 0; tail < 2; ++tail) {
        for (int selected : {-1, 0, 1, 4})
            compare(HandCase("queue-mixed", {kAnchored, kNormal, kAnchored, kNormal, kNormal}, tail, 0, selected, 0), true);
        compare(HandCase("queue-all-anchored", {kAnchored, kAnchored}, tail, 0, -1, 0), true);
    }
    auto c = HandCase("queue-overlay", {kOfficer, kNormal, kNormal, kNormal}, 0, 0, -1, 0);
    compare(c, false);
    c.id[0] = 0;
    compare(c, true);
    compare(c, false, false);
    compare(HandCase("queue-cap", std::vector<uint8_t>(ntw_solver::kMaxM, kNormal), 0, 0, -1, 1), true);
    compare(HandCase("queue-over", std::vector<uint8_t>(ntw_solver::kMaxM + 1, kNormal), 0, 0, -1, 1), false);
    as::Stop();
    return failures;
}

int RunCommandCases(const std::vector<Case>& all) {
    int failures = 0;
    std::vector<size_t> sel;                   // 0x57B000 always passes layout index -1; its callers push flag = 1 (flag 0 is covered too)
    for (size_t i = 0; i < all.size(); ++i) if (all[i].layoutIndex == -1 && all[i].flagParam <= 1) sel.push_back(i);
    if (!SiteIsOriginal()) { std::fprintf(stderr, "FAIL command route: 0x57B021 is not the pinned stock call before the test\n"); return 1; }
    std::vector<NativeRun> nat(sel.size());
    size_t withEntries = 0;
    if (!InstallHooks(true)) { std::fprintf(stderr, "command oracle: native hooks refused\n"); return 1; }
    for (size_t k = 0; k < sel.size(); ++k) {
        const Case& c = all[sel[k]];
        NativeRun& n = nat[k];
        int pre = 0; n.preOk = ProbePrestep(c, &pre); n.pre = n.preOk ? pre : -1;
        if (!n.preOk) { ++failures; std::fprintf(stderr, "FAIL command pre-step probe faulted: %s\n", c.label.c_str()); n.r.faulted = true; continue; }
        Mock m; Build(c, m);
        SetUnitPredicate(c.unitFlag);
        ResetList();
        g_nativeSuppress = 0; g_nativeForward = 0; g_nativeSolverEntries = 0;
        if (!RunStub(NativeAddress(0x57B000), m, c, n.r, 3)) { ++failures; std::fprintf(stderr, "FAIL command native twin faulted: %s\n", c.label.c_str()); continue; }
        n.sup = g_nativeSuppress; n.fwd = g_nativeForward; n.solverEntries = g_nativeSolverEntries;
        if (!n.r.entries.empty()) ++withEntries;
    }
    if (!InstallHooks(false)) return failures + 1;
    if (withEntries == 0) { ++failures; std::fprintf(stderr, "FAIL command oracle is vacuous: no native case produced assignment entries\n"); }

    for (int pass = 0; pass < 3; ++pass) {
        const as::Mode mode = pass == 0 ? as::ModeForward : pass == 1 ? as::ModeMemo : as::ModeShadow;
        g_cmdTickOwner = (long)GetCurrentThreadId(); g_cmdEpochMask = kCmdRouted | 1u;
        if (!as::Start(CommandBinding(mode, true))) { std::fprintf(stderr, "FAIL command route: Start refused (%s)\n", ModeName(mode)); return failures + 1; }
        const uint8_t* site = (const uint8_t*)(uintptr_t)NativeAddress(0x57B021);
        int32_t rel = 0; std::memcpy(&rel, site + 1, 4);
        if (!as::CommandRouteInstalled() || site[0] != 0xE8 || site[5] != 0xC2 || site[6] != 0x10 || site[7] != 0x00 || SiteIsOriginal() ||
            NativeAddress(0x57B026) + rel == NativeAddress(0x555CA0)) { ++failures; std::fprintf(stderr, "FAIL [%s] command route: 0x57B021 was not rewritten onto the gate\n", ModeName(mode)); }
        Stats st;
        int eaxDiffs = 0;
        U cmdSolved = 0;
        for (size_t k = 0; k < sel.size(); ++k) {
            const Case& c = all[sel[k]];
            if (nat[k].r.faulted) continue;
            ++st.cases; ++st.runs;
            Mock m; Build(c, m);
            SetUnitPredicate(c.unitFlag);
            ResetList();
            as::Reset();
            g_sinkCalls = 0;
            DumpResult r;
            if (!RunStub(NativeAddress(0x57B000), m, c, r, 3)) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command chain faulted: %s\n", ModeName(mode), c.label.c_str()); continue; }
            std::string why = Diff(nat[k].r, r);
            U w[as::kWords];
            as::Snapshot(w);
            if (why.empty()) { std::string cw; if (!CheckCounters(c, mode, nat[k], w, cw, st)) why = "counters: " + cw; }
            if (why.empty() && (w[as::CmdAssignCalls] != 1 || w[as::CmdSolvedKernel] != w[as::SolvedKernel] || w[as::CmdGateNative] != 0))
                why = "command-route counters: cmd_assign_calls != 1, cmd_solved_kernel != solved_kernel or gate_native != 0";
            if (why.empty() && nat[k].r.eax != r.eax) { ++eaxDiffs; why = "EAX of 0x57B000 differs from native"; }
            cmdSolved += w[as::CmdSolvedKernel];
            if (!why.empty()) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command %s: %s\n", ModeName(mode), c.label.c_str(), why.c_str()); }
        }
        // Foreign thread / unrouted epoch: the gate must forward to the NATIVE 0x555CA0 (native result, not counted as an assignment).
        U foreignRuns = 0;
        for (int variant = 0; variant < 2; ++variant) {
            g_cmdTickOwner = variant == 0 ? 0 : (long)GetCurrentThreadId();
            g_cmdEpochMask = variant == 1 ? 0 : (kCmdRouted | 1u);
            size_t used = 0;
            for (size_t k = 0; k < sel.size() && used < 8; ++k) {
                const Case& c = all[sel[k]];
                if (nat[k].r.faulted || c.n < 3) continue;
                ++used; ++foreignRuns;
                Mock m; Build(c, m);
                SetUnitPredicate(c.unitFlag);
                ResetList();
                as::Reset();
                DumpResult r;
                if (!RunStub(NativeAddress(0x57B000), m, c, r, 3)) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command (foreign %d) faulted: %s\n", ModeName(mode), variant, c.label.c_str()); continue; }
                std::string why = Diff(nat[k].r, r);
                U w[as::kWords];
                as::Snapshot(w);
                if (why.empty() && (w[as::CmdGateNative] != 1 || w[as::CmdAssignCalls] != 0 || w[as::AssignCalls] != 0 || w[as::SolvesSeen] != 0))
                    why = "foreign entry was not forwarded to the native 0x555CA0 (gate_native != 1 or the solver chain counted it)";
                if (why.empty() && nat[k].r.eax != r.eax) why = "EAX of the forwarded 0x57B000 differs from native";
                if (!why.empty()) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command (foreign %d) %s: %s\n", ModeName(mode), variant, c.label.c_str(), why.c_str()); }
            }
        }
        g_cmdTickOwner = (long)GetCurrentThreadId(); g_cmdEpochMask = kCmdRouted | 1u;
        if (!as::Stop()) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command route: Stop refused the restore\n", ModeName(mode)); }
        if (as::CommandRouteInstalled() || !SiteIsOriginal()) { ++st.failures; std::fprintf(stderr, "FAIL [%s] command route: 0x57B021 bytes were not restored exactly\n", ModeName(mode)); }
        std::printf("command %-7s: cases=%d failures=%d cmd_solved_kernel=%u kernel=%d shadow_compares=%d fallbacks=%d eax_diffs=%d foreign_runs=%u\n",
                    ModeName(mode), st.cases, st.failures, cmdSolved, st.kernel, st.shadowCompares, st.fallbacks, eaxDiffs, foreignRuns);
        failures += st.failures;
        if (mode == as::ModeMemo && st.kernel == 0) { ++failures; std::fprintf(stderr, "FAIL command memo never reached the kernel (oracle would be vacuous)\n"); }
        if (mode == as::ModeShadow && st.shadowCompares == 0) { ++failures; std::fprintf(stderr, "FAIL command shadow never compared a solve\n"); }
    }

    // Admission: every pinned byte of 0x57B000 and the call displacement gate the rewrite; a refusal leaves the image and the module untouched.
    for (U off : {0x03u, 0x0Au, 0x12u, 0x21u, 0x22u, 0x26u, 0x28u}) {
        uint8_t* p = (uint8_t*)(uintptr_t)NativeAddress(0x57B000 + off);
        const uint8_t saved = *p;
        *p ^= 0x40;
        const bool admitted = as::Start(CommandBinding(as::ModeMemo, true));
        const bool untouched = *p == (uint8_t)(saved ^ 0x40) && !as::CommandRouteInstalled() && !as::Started();
        *p = saved;
        if (admitted || !untouched) { ++failures; std::fprintf(stderr, "FAIL command route: altered 0x57B000+%#x was admitted or left state behind\n", off); as::Stop(); }
    }
    if (!SiteIsOriginal()) { ++failures; std::fprintf(stderr, "FAIL command route: image not pristine after the admission probes\n"); }
    if (!as::Start(CommandBinding(as::ModeMemo, false)) || as::CommandRouteInstalled() || !SiteIsOriginal()) { ++failures; std::fprintf(stderr, "FAIL command route: a binding without cloneCommandAssign touched 0x57B021\n"); }
    as::Stop();
    std::printf("command route oracle: %zu cases, native cases with entries %zu, failures=%d\n", sel.size(), withEntries, failures);
    return failures;
}


int RunRankTracer() {
    // The public opt-in mode must reach the real native outer assignment, not a detached kernel.
    as::Binding b = CommandBinding(as::ModeRank, false);
    b.tickOwner = &g_cmdTickOwner; b.epochMask = &g_cmdEpochMask; b.routedMask = kCmdRouted;
    g_cmdTickOwner = static_cast<long>(GetCurrentThreadId()); g_cmdEpochMask = kCmdRouted;
    if (!as::Start(b)) { std::fprintf(stderr, "FAIL rank: opt-in Start refused\n"); return 1; }
    Case c = HandCase("rank-selected-prefix", {kNormal, kNormal, kNormal, kNormal}, 0, 1, 1, 0);
    Mock k; Build(c, k);
    SetUnitPredicate(0); ResetList();
    DumpResult r;
    as::RankRoute2Enter();
    const bool ran = RunStub(g_bindings[KNTWR_BIND_SOLVER_ASSIGN], k, c, r);
    as::RankRoute2Leave();
    U w[as::kWords]; as::Snapshot(w);
    const U* rank = w + 534;
    const auto* entries = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
    const bool prefix = ran && k.assignVec[2] == 4 && entries[0].man == Addr(k.men[1]) &&
                        entries[0].slot == Addr(k.slotRecs);
    const bool committed = as::kWords >= 566 && rank[7] == 1 && rank[8] == 3 && rank[9] == 1 &&
                           rank[10] == 0 && rank[12] == 3 && rank[15] == 0;
    const bool clean = !as::CommandRouteInstalled() && r.espDelta == 0 && !r.csr && !r.cw;
    as::Stop();
    if (!ran || !prefix || !committed || !clean) {
        std::fprintf(stderr, "FAIL rank selected-prefix: ran=%d prefix=%d committed=%d clean=%d\n", ran, prefix, committed, clean);
        return 1;
    }
    std::printf("rank tracer: actual assignment commit=1 members=3 bypassed_search=1 old_solver_calls=0 selected_prefix=preserved\n");
    return 0;
}

struct RankScenario {
    Case c;
    bool candidate;
    U mutation = 0, route = 0, scope = 1, epoch = 0, refusalReason = 0;
};
void MutateRank(Mock& k, U mutation) {
    if (mutation == 1) Put<U>(k.menArray, 4, Addr(k.men[0]));
    if (mutation == 2) {
        k.layoutVtbl[0xF4 / 4] = NativeAddress(0x64FA80);
        k.layoutVtbl[0xA8 / 4] = NativeAddress(0x461180);
        Put<U>(k.men[0], 0, Addr(k.layoutVtbl));
    }
}
bool RunScopedRank(Mock& k, const RankScenario& s, DumpResult& result) {
    for (U i = 0; i < s.scope; ++i) as::RankRoute2Enter();
    const bool ok = RunStub(s.route ? g_bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN] : g_bindings[KNTWR_BIND_SOLVER_ASSIGN],
                            k, s.c, result, s.route ? 2 : 0);
    for (U i = 0; i < s.scope; ++i) as::RankRoute2Leave();
    return ok;
}
bool RankPermutationAndCosts(const Mock& k, const Case& c) {
    if (k.assignVec[2] != c.n) return false;
    std::vector<U> men;
    using Cost = float (__stdcall*)(const void*, const void*);
    const auto cost = reinterpret_cast<Cost>(static_cast<uintptr_t>(NativeAddress(0x5281D0)));
    const auto* rows = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
    for (U i = 0; i < c.n; ++i) {
        if (rows[i].slot != Addr(k.slotRecs + i * 36)) return false;
        men.push_back(rows[i].man);
        U index = 0;
        while (index < c.n && Addr(k.men[index]) != rows[i].man) ++index;
        if (index == c.n) return false;
        if (c.cls[index] == kNormal && static_cast<int32_t>(index) != c.layoutIndex) {
            const float expected = cost(k.men[index], k.slotRecs + i * 36);
            if (std::memcmp(&expected, &rows[i].cost, 4)) return false;
        }
    }
    std::sort(men.begin(), men.end());
    return std::adjacent_find(men.begin(), men.end()) == men.end();
}
struct Quality { double total = 0, maximum = 0; U churn = 0, crossings = 0; };
Quality RankQuality(const Mock& k, const Case& c) {
    Quality q;
    const auto* rows = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
    auto identity = [&](U row) { U i = 0; while (i < c.n && Addr(k.men[i]) != rows[row].man) ++i; return i; };
    auto orient = [](double ax, double az, double bx, double bz, double cx, double cz) {
        return (bx - ax) * (cz - az) - (bz - az) * (cx - ax);
    };
    for (U i = 0; i < c.n; ++i) {
        const U a = identity(i);
        const double distance = std::hypot(static_cast<double>(c.sx[i]) - c.x[a], static_cast<double>(c.sz[i]) - c.z[a]);
        q.total += distance; q.maximum = (std::max)(q.maximum, distance); q.churn += a != i;
        for (U j = 0; j < i; ++j) {
            const U b = identity(j);
            const double p = orient(c.x[a], c.z[a], c.sx[i], c.sz[i], c.x[b], c.z[b]);
            const double r = orient(c.x[a], c.z[a], c.sx[i], c.sz[i], c.sx[j], c.sz[j]);
            const double s = orient(c.x[b], c.z[b], c.sx[j], c.sz[j], c.x[a], c.z[a]);
            const double t = orient(c.x[b], c.z[b], c.sx[j], c.sz[j], c.sx[i], c.sz[i]);
            q.crossings += p * r < 0 && s * t < 0;
        }
    }
    return q;
}
// Fault injection uses only the private image and a dedicated entry allocation, never a game process.
using RankCost = float (__stdcall*)(const void*, const void*);
RankCost g_rankOriginalCost;
U g_rankCostCalls;
void* g_rankProtectedPage;
U g_rankContinuation, g_rankSolverEax, g_rankContinueTarget;
__declspec(naked) void RankContinuationStub() {
    __asm {
        pushfd
        push eax
        mov dword ptr [g_rankSolverEax], eax
        inc dword ptr [g_rankContinuation]
        pop eax
        popfd
        cmp dword ptr [esp + 0x24], 1
        jmp dword ptr [g_rankContinueTarget]
    }
}
bool ObserveRankContinuation(bool enable) {
    // Observe only the private clone's pinned first instruction after the solver call.
    auto* site = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g_clones.entries[KNTWR_CLONE_SOLVER_5373F0] + 0x26F));
    static const uint8_t original[] = {0x83, 0x7C, 0x24, 0x24, 0x01};
    if (enable && std::memcmp(site, original, sizeof(original))) return false;
    DWORD oldProtect;
    if (!VirtualProtect(site, sizeof(original), PAGE_EXECUTE_READWRITE, &oldProtect)) return false;
    if (enable) {
        g_rankContinueTarget = Addr(site + 5);
        site[0] = 0xE9; const U rel = Addr(reinterpret_cast<const void*>(&RankContinuationStub)) - Addr(site + 5);
        std::memcpy(site + 1, &rel, 4);
    } else std::memcpy(site, original, sizeof(original));
    DWORD ignored;
    const bool restored = VirtualProtect(site, sizeof(original), oldProtect, &ignored) != 0;
    return restored && FlushInstructionCache(GetCurrentProcess(), site, sizeof(original)) != 0;
}
float __stdcall RankFaultCost(const void* man, const void* slot) {
    const float value = g_rankOriginalCost(man, slot);
    if (++g_rankCostCalls == 4) {
        DWORD old;
        if (!VirtualProtect(g_rankProtectedPage, 4096, PAGE_READONLY, &old)) std::exit(2);
    }
    return value;
}
int RankPublicationFault(const as::Binding& binding) {
    if (!as::Start(binding)) return 1;
    Case c = HandCase("rank-publication-fault", {kNormal, kNormal, kNormal, kNormal}, 0, 1, -1, 1);
    if (binding.mode == as::ModeRankLimited) {
        c.flagParam = 0x12345600u; c.x = {0, 1, 2, 3}; c.z = {0, 0, 0, 0};
        c.sx = {3, 2, 1, 0}; c.ang = {0, 0, 0, 0};
    }
    Mock k; Build(c, k); SetUnitPredicate(0); ResetList();
    auto* memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    auto* trampoline = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!memory || !trampoline) std::exit(2);
    auto* cost = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(NativeAddress(0x5281D0)));
    uint8_t saved[7]; std::memcpy(saved, cost, sizeof(saved)); std::memcpy(trampoline, saved, sizeof(saved));
    trampoline[7] = 0xE9; const U back = Addr(cost + 7) - (Addr(trampoline) + 12); std::memcpy(trampoline + 8, &back, 4);
    g_rankOriginalCost = reinterpret_cast<RankCost>(trampoline); g_rankCostCalls = 0;
    g_rankProtectedPage = memory + 4096;
    k.assignVec[1] = 4; k.assignVec[3] = Addr(memory + 4096 - 12);
    PatchJump(0x5281D0, reinterpret_cast<const void*>(&RankFaultCost));
    if (!FlushInstructionCache(GetCurrentProcess(), nullptr, 0)) std::exit(2);
    RankScenario scenario{c, false};
    DumpResult result;
    const bool ran = RunScopedRank(k, scenario, result);
    U words[as::kWords]; as::Snapshot(words); const U* row = words + as::kRankBase;
    const auto* entries = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
    const bool partial = entries[0].man == Addr(k.men[3]);
    const bool refusedReplay = !ran && partial && row[as::RankFaults] == 1 && !row[as::RankPending] &&
                              !row[as::RankCommits] && !row[as::RankOldSolverCalls];
    const bool censusFault = !binding.admissionCensus ||
        (words[as::kCensusBase + 2] == 1 && !words[as::kCensusBase + 3] &&
         !words[as::kCensusBase + 5] && words[as::kCensusBase + 11] == 1);
    DWORD old; VirtualProtect(memory + 4096, 4096, PAGE_READWRITE, &old);
    std::memcpy(cost, saved, sizeof(saved)); FlushInstructionCache(GetCurrentProcess(), cost, sizeof(saved));
    k.assignVec[3] = 0; VirtualFree(memory, 0, MEM_RELEASE); VirtualFree(trampoline, 0, MEM_RELEASE);
    // The assignment's exception finally must close depth; a new valid occurrence can commit without restart.
    RankScenario valid{c, true}; Mock next; Build(c, next); ResetList();
    DumpResult nextResult;
    const bool resumed = RunScopedRank(next, valid, nextResult);
    as::Snapshot(words);
    const bool closed = resumed && words[as::kRankBase + as::RankCommits] == 1 && !words[as::kRankBase + as::RankPending];
    as::Stop();
    const U* census = words + as::kCensusBase;
    const bool censusClosed = !binding.admissionCensus ||
        (census[2] == 2 && census[3] == 1 && census[5] == 1 && census[11] == 1 &&
         census[104 + ntw_rank::ValidBits] == 2047u && census[104 + ntw_rank::AdmissionReason] == ntw_rank::Ok);
    if (!refusedReplay || !closed || !censusFault || !censusClosed)
        std::fprintf(stderr, "FAIL rank fault: no-replay=%d scope-closed=%d census-fault=%d census-closed=%d\n",
                     refusedReplay, closed, censusFault, censusClosed);
    return !refusedReplay || !closed || !censusFault || !censusClosed;
}
int RankStorageOrder(const as::Binding& binding) {
    if (!as::Start(binding)) return 1;
    Case c = HandCase("rank-storage-order", std::vector<uint8_t>(17, kNormal), 0, 1, -1, 1);
    if (binding.mode == as::ModeRankLimited) c.flagParam = 0x12345600u;
    std::vector<std::pair<float, float>> targets[2];
    int failures = 0;
    for (U pass = 0; pass < 2; ++pass) {
        Mock k; Build(c, k); SetUnitPredicate(0); ResetList(); as::Reset();
        if (pass) {
            for (U i = 0; i < c.n; ++i) Put<U>(k.menArray, i * 4, Addr(k.men[c.n - 1 - i]));
            for (U i = 0; i < c.n / 2; ++i)
                for (U byte = 0; byte < 36; ++byte) std::swap(k.slotRecs[i * 36 + byte], k.slotRecs[(c.n - 1 - i) * 36 + byte]);
        }
        RankScenario scenario{c, true}; DumpResult result;
        if (!RunScopedRank(k, scenario, result)) { ++failures; continue; }
        U words[as::kWords]; as::Snapshot(words);
        if (words[as::kRankBase + as::RankCommits] != 1) ++failures;
        targets[pass].resize(c.n);
        const auto* entries = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
        for (U i = 0; i < c.n; ++i) {
            U id = 0; while (id < c.n && Addr(k.men[id]) != entries[i].man) ++id;
            if (id == c.n || entries[i].slot != Addr(k.slotRecs + 36 * i)) { ++failures; continue; }
            targets[pass][id] = {Get<float>(k.slotRecs, 36 * i + 4), Get<float>(k.slotRecs, 36 * i + 12)};
        }
    }
    if (targets[0] != targets[1]) { ++failures; std::fprintf(stderr, "FAIL rank storage order changed identity-to-target mapping\n"); }
    as::Stop(); return failures;
}

int RankFpAndScopeFaults(const as::Binding& binding) {
    if (!as::Start(binding)) return 1;
    int failures = 0;
    Case c = HandCase("rank-fp-refusal", {kNormal, kNormal, kNormal, kNormal}, 0, 1, -1, 1);
    if (binding.mode == as::ModeRankLimited) c.flagParam = 0x12345600u;
    DumpResult nativeResult, rankResult;
    const U csr = _mm_getcsr();
    _mm_setcsr((csr & ~0x6000u) | 0x2000u);
    {
        Mock k; Build(c, k); SetUnitPredicate(0); ResetList();
        if (!RunStub(NativeAddress(0x18F0A00), k, c, nativeResult)) ++failures;
    }
    {
        Mock k; Build(c, k); ResetList();
        RankScenario s{c, false};
        if (!RunScopedRank(k, s, rankResult) || !Diff(nativeResult, rankResult).empty()) ++failures;
    }
    _mm_setcsr(csr);
    U words[as::kWords]; as::Snapshot(words);
    if (words[as::kRankBase + as::RankReasonFp] != 1 || words[as::kRankBase + as::RankCommits]) ++failures;
    as::Reset();
    // A native outer-assignment fault happens before SolveGate; its finally must still restore assignment depth.
    {
        Mock k; Build(c, k); ResetList(); Put<U>(k.men[0], 0, 0);
        RankScenario s{c, false}; DumpResult result;
        if (RunScopedRank(k, s, result)) ++failures;
    }
    {
        Mock k; Build(c, k); ResetList(); RankScenario s{c, true}; DumpResult result;
        if (!RunScopedRank(k, s, result)) ++failures;
    }
    as::Snapshot(words);
    if (words[as::kRankBase + as::RankCommits] != 1 || words[as::kRankBase + as::RankPending]) ++failures;
    // Leave one nested scope; the outer R2 scope must remain usable without Reset.
    as::RankRoute2Enter(); as::RankRoute2Enter(); as::RankRoute2Leave();
    {
        Mock k; Build(c, k); ResetList(); RankScenario s{c, true, 0, 0, 0}; DumpResult result;
        if (!RunScopedRank(k, s, result)) ++failures;
    }
    as::RankRoute2Leave(); as::Snapshot(words);
    if (words[as::kRankBase + as::RankCommits] != 2) ++failures;
    as::RankRoute2Enter(); as::Reset();
    {
        Mock k; Build(c, k); ResetList(); RankScenario s{c, false, 0, 0, 0}; DumpResult result;
        if (!RunScopedRank(k, s, result)) ++failures;
    }
    as::Snapshot(words);
    if (words[as::kRankBase + as::RankCommits] || words[as::kRankBase + as::RankReasonRoute] != 1) ++failures;
    as::Stop();
    if (failures) std::fprintf(stderr, "FAIL rank FP/exception/nested/Reset scenarios=%d\n", failures);
    return failures;
}

U g_rankQueueCalls;
U __fastcall RankQueueContinue(void* formation, void* edx, U slots, float scale) {
    ++g_rankQueueCalls;
    using Queue = U (__fastcall*)(void*, void*, U, float);
    return reinterpret_cast<Queue>(static_cast<uintptr_t>(NativeAddress(0x557C80)))(formation, edx, slots, scale);
}
int RankFullContinuation(const as::Binding& binding) {
    if (!as::Start(binding)) return 1;
    auto* site = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(g_clones.entries[KNTWR_CLONE_SOLVER_555CA0] + 0x12C));
    U saved; std::memcpy(&saved, site + 1, 4);
    if (site[0] != 0xE8 || Addr(site + 5) + saved != NativeAddress(0x557C80)) { as::Stop(); return 1; }
    DWORD oldProtect;
    if (!VirtualProtect(site, 5, PAGE_EXECUTE_READWRITE, &oldProtect)) { as::Stop(); return 1; }
    const U replacement = Addr(reinterpret_cast<const void*>(&RankQueueContinue)) - Addr(site + 5);
    std::memcpy(site + 1, &replacement, 4);
    DWORD ignored;
    if (!VirtualProtect(site, 5, oldProtect, &ignored)) std::exit(2);
    if (!FlushInstructionCache(GetCurrentProcess(), site, 5)) std::exit(2);
    Case c = HandCase("limited-full-layout-queue-free", {kNormal, kNormal}, 0, 0, -1, 1);
    c.flagParam = 0x12345600u; c.x = {0, 2}; c.z = {0, 0}; c.sx = {2, 0}; c.ang = {0, 0};
    Mock k; Build(c, k); SetUnitPredicate(0); ResetList(); DumpResult result;
    g_rankQueueCalls = 0;
    as::RankRoute2Enter();
    const bool ran = RunStub(g_clones.entries[KNTWR_CLONE_SOLVER_555CA0], k, c, result, 4);
    as::RankRoute2Leave();
    U words[as::kWords]; as::Snapshot(words);
    U frees = 0;
    for (const HeapEvent& event : g_heapLog) if (event.kind == 1 && event.value == 0) ++frees;
    const auto* members = reinterpret_cast<const U*>(static_cast<uintptr_t>(Get<U>(k.formation, 0x1C)));
    const bool ok = ran && g_rankQueueCalls == 1 && frees == 1 && !g_heapLog.empty() &&
        g_heapLog[0].kind == 0 && g_heapLog[0].value == 72 && Get<U>(k.formation, 0x18) == 2 &&
        members[0] == Addr(k.men[1]) && members[1] == Addr(k.men[0]) &&
        words[as::kRankBase + as::RankCommits] == 1 && !words[as::Flag0Native] &&
        result.espDelta == 0 && !result.csr && !result.cw;
    if (!VirtualProtect(site, 5, PAGE_EXECUTE_READWRITE, &ignored)) std::exit(2);
    std::memcpy(site + 1, &saved, 4);
    if (!VirtualProtect(site, 5, oldProtect, &ignored) || !FlushInstructionCache(GetCurrentProcess(), site, 5)) std::exit(2);
    as::Stop();
    if (!ok) std::fprintf(stderr, "FAIL limited full native queue/free continuation\n");
    return !ok;
}

U g_rankSeamLimit = 1, g_rankSeamPrefix, g_rankSeamEax;
float g_rankSeamThreshold = 16.0f;
U __fastcall RankSeamAssign(void*, void*, U, U, U entries, U) {
    auto* header = reinterpret_cast<U*>(static_cast<uintptr_t>(entries));
    auto* begin = reinterpret_cast<ntw_solver::Entry12*>(static_cast<uintptr_t>(header[3]));
    const float context[] = {0.0f, FLT_MAX};
    using Solve = U (__fastcall*)(const float*, void*, ntw_solver::Entry12*, ntw_solver::Entry12*, U, float);
    g_rankSeamEax = reinterpret_cast<Solve>(g_bindings[KNTWR_BIND_SOLVER_SOLVE])(
        context, nullptr, begin + g_rankSeamPrefix, begin + header[2], g_rankSeamLimit, g_rankSeamThreshold);
    return g_rankSeamEax;
}
int RunRankLimitedEdges(const as::Binding& binding) {
    int failures = 0;
    struct Edge { Case c; std::vector<U> men; U done, costs, prefix = 0; };
    std::vector<Edge> edges;
    auto add = [&](const char* name, std::vector<float> x, std::vector<float> slots, std::vector<U> men, U done, U costs) {
        Case c = HandCase(name, std::vector<uint8_t>(x.size(), kNormal), 0, 0, -1, 1);
        c.flagParam = 0x12345600u; c.x = x; c.sx = slots;
        c.z.assign(x.size(), 0); c.ang.assign(x.size(), 0);
        edges.push_back({c, men, done, costs});
    };
    add("limited-several-one-swap", {0, 1, 2, 3}, {3, 2, 1, 0}, {3, 1, 2, 0}, 0, 6);
    add("limited-no-eligible", {0, 1}, {10, 11}, {0, 1}, 1, 2);
    add("limited-one-eligible", {0, 1}, {0, 11}, {0, 1}, 0, 2);
    add("limited-at-threshold-inert", {0, 2, 100}, {2, 0, 100}, {1, 0, 2}, 0, 5);
    edges.back().c.sz[2] = 4.0f; // Angle0 faces +z: incumbent cost exactly16, hence inert.
    add("limited-equal-proposal", {-1, 1}, {0, 0}, {0, 1}, 0, 4);
    edges.back().c.sz = {1, -1};
    add("limited-worse-proposal", {0.02f, 0.01f}, {0, 0}, {0, 1}, 0, 4);
    edges.back().c.z = edges.back().c.sz = {0, 2};
    add("limited-prefix", {100, 0, 2}, {104, 2, 0}, {0, 2, 1}, 0, 4);
    edges.back().prefix = 1;
    auto seam = binding; seam.cloneAssign = Addr(reinterpret_cast<const void*>(&RankSeamAssign));
    for (const auto& edge : edges) {
        if (!as::Start(seam)) return failures + 1;
        Mock k; Build(edge.c, k); ResetList();
        k.assignVec[1] = k.assignVec[2] = edge.c.n;
        auto* rows = static_cast<ntw_solver::Entry12*>(std::calloc(edge.c.n, sizeof(ntw_solver::Entry12)));
        k.assignVec[3] = Addr(rows);
        for (U i = 0; i < edge.c.n; ++i) rows[i] = {Addr(k.men[i]), Addr(k.slotRecs + i * 36), 91.0f};
        g_rankSeamLimit = 1; g_rankSeamThreshold = 16; g_rankSeamPrefix = edge.prefix;
        RankScenario scenario{edge.c, true}; DumpResult result;
        bool ok = RunScopedRank(k, scenario, result) && g_rankSeamEax == edge.done;
        U words[as::kWords]; as::Snapshot(words); const U* row = words + as::kRankBase;
        ok = ok && row[as::RankCommits] == 1 && !row[as::RankOldSolverCalls] && !words[as::Flag0Native] &&
             row[as::RankPairCostCalls] == edge.costs && !as::StorageBytes();
        for (U i = 0; i < edge.c.n; ++i) {
            ok = ok && rows[i].man == Addr(k.men[edge.men[i]]) && rows[i].slot == Addr(k.slotRecs + i * 36);
            if (i < edge.prefix) ok = ok && rows[i].cost == 91.0f;
            else {
                const auto cost = reinterpret_cast<RankCost>(static_cast<uintptr_t>(NativeAddress(0x5281D0)));
                const float value = cost(k.men[edge.men[i]], k.slotRecs + i * 36);
                ok = ok && rows[i].cost == value;
            }
        }
        if (edge.c.label == "hand:limited-at-threshold-inert") ok = ok && rows[2].cost == 16.0f;
        if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s budget/completion/mapping/cost\n", edge.c.label.c_str()); }
        as::Stop();
    }
    // Unknown budgets and thresholds must forward before any validation, costing, or publication.
    for (U variant = 0; variant < 3; ++variant) {
        if (!as::Start(seam)) return failures + 1;
        const Case& c = edges.front().c; Mock k; Build(c, k); ResetList();
        k.assignVec[1] = k.assignVec[2] = c.n;
        auto* rows = static_cast<ntw_solver::Entry12*>(std::calloc(c.n, sizeof(ntw_solver::Entry12)));
        k.assignVec[3] = Addr(rows);
        for (U i = 0; i < c.n; ++i) rows[i] = {Addr(k.men[i]), Addr(k.slotRecs + i * 36), 91.0f};
        g_rankSeamPrefix = 0; g_rankSeamLimit = variant == 0 ? 0 : variant == 1 ? 2 : 1;
        g_rankSeamThreshold = variant == 2 ? 15.0f : 16.0f;
        RankScenario scenario{c, false}; DumpResult result;
        const bool ran = RunScopedRank(k, scenario, result);
        U words[as::kWords]; as::Snapshot(words); const U* row = words + as::kRankBase;
        if (!ran || row[as::RankReasonLimit] != 1 || row[as::RankOldSolverCalls] != 1 ||
            row[as::RankCommits] || row[as::RankValidationMembers] || row[as::RankPairCostCalls] ||
            words[as::Flag0Native] != (g_rankSeamLimit ? 1u : 0u)) ++failures;
        as::Stop();
    }
    std::vector<RankScenario> routes;
    routes.push_back({HandCase("limited-anchored-selected", {kAnchored, kNormal, kNormal, kNormal}, 0, 0, 2, 1), true});
    routes.push_back({HandCase("limited-officer", {kOfficer, kNormal, kNormal, kNormal}, 0, 0, -1, 0), true});
    routes.push_back({edges.front().c, false, 0, 1}); // cache
    routes.push_back({edges.front().c, false, 0, 0, 2}); // nested
    routes.push_back({edges.front().c, false, 0, 0, 1, 1}); // foreign owner
    routes.push_back({edges.front().c, false, 0, 0, 0}); // no R2 scope
    for (auto scenario : routes) {
        scenario.c.flagParam = 0x12345600u;
        DumpResult nativeResult;
        {
            Mock k; Build(scenario.c, k); SetUnitPredicate(0); ResetList();
            if (!RunStub(NativeAddress(scenario.route ? 0x539C90 : 0x18F0A00), k, scenario.c, nativeResult,
                         scenario.route ? 2 : 0)) ++failures;
        }
        if (!as::Start(binding)) return failures + 1;
        g_cmdTickOwner = scenario.epoch ? 0 : static_cast<long>(GetCurrentThreadId());
        Mock k; Build(scenario.c, k); SetUnitPredicate(0); ResetList(); DumpResult result;
        const bool ran = RunScopedRank(k, scenario, result);
        U words[as::kWords]; as::Snapshot(words); const U* row = words + as::kRankBase;
        bool ok = ran && row[as::RankCommits] == static_cast<U>(scenario.candidate) &&
                  row[as::RankOldSolverCalls] == static_cast<U>(!scenario.candidate) && !row[as::RankPending];
        if (!scenario.candidate) ok = ok && Diff(nativeResult, result).empty() && row[as::RankReasonRoute] == 1;
        else {
            ok = ok && RankPermutationAndCosts(k, scenario.c) &&
                 row[as::RankPairCostCalls] <= row[as::RankMembers] + 2;
            for (U id = 0; id < scenario.c.n; ++id) if (scenario.c.cls[id] != kNormal || static_cast<int32_t>(id) == scenario.c.layoutIndex) {
                const uint64_t tag = (1ull << 63) | (static_cast<uint64_t>(1000 + id) << 32);
                for (size_t j = 0; j + 2 < nativeResult.entries.size(); j += 3)
                    if (nativeResult.entries[j] == tag)
                        ok = ok && std::equal(nativeResult.entries.begin() + j, nativeResult.entries.begin() + j + 3, result.entries.begin() + j);
            }
        }
        if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s route/prefix preservation\n", scenario.c.label.c_str()); }
        as::Stop(); g_cmdTickOwner = static_cast<long>(GetCurrentThreadId());
    }
    auto command = binding; command.cloneCommandAssign = g_clones.entries[KNTWR_CLONE_SOLVER_555CA0];
    if (as::Start(command) || as::Started() || as::CommandRouteInstalled()) ++failures;
    as::Stop();
    // The unsupported command origin still executes the untouched native wrapper and continuation.
    Case commandCase = edges.front().c;
    DumpResult commandNative;
    {
        Mock k; Build(commandCase, k); SetUnitPredicate(0); ResetList();
        if (!RunStub(NativeAddress(0x57B000), k, commandCase, commandNative, 3)) ++failures;
    }
    if (!as::Start(binding)) return failures + 1;
    {
        Mock k; Build(commandCase, k); SetUnitPredicate(0); ResetList(); DumpResult result;
        if (!RunStub(NativeAddress(0x57B000), k, commandCase, result, 3) || !Diff(commandNative, result).empty()) ++failures;
        U words[as::kWords]; as::Snapshot(words);
        if (words[as::kRankBase + as::RankAssignmentEntries] || words[as::kRankBase + as::RankCommits]) ++failures;
    }
    as::Stop();
    if (!as::Start(binding)) return failures + 1;
    as::RankRoute2Enter(); as::Stop();
    if (!as::Start(binding)) return failures + 1;
    {
        Mock k; Build(edges.front().c, k); SetUnitPredicate(0); ResetList(); DumpResult result;
        RankScenario scenario{edges.front().c, false, 0, 0, 0};
        if (!RunScopedRank(k, scenario, result)) ++failures;
        U words[as::kWords]; as::Snapshot(words);
        if (words[as::kRankBase + as::RankCommits] || words[as::kRankBase + as::RankReasonRoute] != 1) ++failures;
    }
    as::Stop();
    return failures;
}

int RunRankRecovery() {
    int failures = 0;
    Case limited = HandCase("recovery-real-flag0-limit1-threshold16", {kNormal, kNormal}, 0, 0, -1, 1);
    limited.flagParam = 0x12345600u; // R2 writes only the incoming DWORD's low byte.
    limited.x = {0.0f, 2.0f}; limited.z = {0.0f, 0.0f};
    limited.sx = {2.0f, 0.0f}; limited.ang = {0, 0};
    DumpResult nativeResult;
    {
        Mock k; Build(limited, k); SetUnitPredicate(0); ResetList();
        if (!RunStub(NativeAddress(0x18F0A00), k, limited, nativeResult)) return 1;
    }
    auto binding = CommandBinding(as::ModeRank, false);
    binding.tickOwner = &g_cmdTickOwner; binding.epochMask = &g_cmdEpochMask; binding.routedMask = kCmdRouted;
    g_cmdTickOwner = static_cast<long>(GetCurrentThreadId()); g_cmdEpochMask = kCmdRouted;
    // Policy1 must reproduce the observed refusal, not turn the limited case into uncapped work.
    for (U policy : {1u, 2u}) {
        binding.mode = policy == 1 ? as::ModeRank : as::ModeRankLimited;
        if (!as::Start(binding)) {
            std::fprintf(stderr, "FAIL recovery policy%u: Start refused\n", policy); ++failures; continue;
        }
        if (!ObserveRankContinuation(true)) { as::Stop(); return failures + 1; }
        g_rankContinuation = g_rankSolverEax = 0;
        Mock k; Build(limited, k); SetUnitPredicate(0); ResetList();
        RankScenario s{limited, policy == 2}; DumpResult result;
        const bool ran = RunScopedRank(k, s, result);
        U words[as::kWords]; as::Snapshot(words); const U* row = words + as::kRankBase;
        bool ok = ran && g_rankContinuation == 1 && words[as::ShimForwarded] == 1 &&
                  !words[as::ShimSuppressed] && !words[as::SolvesFlag1];
        if (policy == 1) {
            ok = ok && Diff(nativeResult, result).empty() && row[as::RankReasonLimit] == 1 &&
                 row[as::RankRefused] == 1 && row[as::RankOldSolverCalls] == 1 && !row[as::RankCommits] &&
                 words[as::Flag0Native] == 1 && !row[as::RankPairCostCalls];
        } else {
            const auto* entries = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
            ok = ok && k.assignVec[2] == 2 && entries[0].man == Addr(k.men[1]) && entries[1].man == Addr(k.men[0]) &&
                 entries[0].cost == 0.0f && entries[1].cost == 0.0f && row[as::RankPolicyVersion] == 2 &&
                 row[as::RankCommits] == 1 && row[as::RankBypassedSearch] == 1 && !row[as::RankOldSolverCalls] &&
                 !words[as::Flag0Native] && row[as::RankPairCostCalls] == 4 && g_rankSolverEax == 0;
        }
        if (!ok) { std::fprintf(stderr, "FAIL recovery policy%u real limited adapter\n", policy); ++failures; }
        else std::printf("recovery policy%u: real garbage-high flag0 -> limited route %s\n", policy,
                         policy == 1 ? "refused(limit), native once" : "one improving swap, native bypassed");
        if (!ObserveRankContinuation(false)) ++failures;
        as::Stop();
    }
    // Independent ABI regression: only low-byte1 selects policy1's existing uncapped domain.
    binding.mode = as::ModeRank;
    if (!as::Start(binding)) return failures + 1;
    Case uncapped = limited; uncapped.flagParam = 0x12345601u;
    Mock k; Build(uncapped, k); SetUnitPredicate(0); ResetList();
    RankScenario s{uncapped, true}; DumpResult result;
    const bool ran = RunScopedRank(k, s, result);
    U words[as::kWords]; as::Snapshot(words);
    if (!ran || words[as::kRankBase + as::RankCommits] != 1 ||
        words[as::kRankBase + as::RankReasonLimit] || words[as::kRankBase + as::RankOldSolverCalls]) {
        std::fprintf(stderr, "FAIL recovery policy1 garbage-high low-byte1 ABI\n"); ++failures;
    }
    as::Stop();
    binding.mode = as::ModeRankLimited;
    failures += RunRankLimitedEdges(binding);
    failures += RankFullContinuation(binding);
    failures += RankPublicationFault(binding);
    failures += RankFpAndScopeFaults(binding);
    failures += RankStorageOrder(binding);
    return failures;
}

// Real assignment/solve gates, with an inert counted fallback in the private mapped image.
U g_censusFallbacks, g_censusCsr = 0x3F80u, g_censusLimit = 1, g_censusThreshold = 0x41800000u;
U g_censusSolve, g_censusPending, g_censusAbi, g_censusResult, g_censusFaults, g_censusFaultIp, g_censusFaultCode;
uint16_t g_censusCw = 0x067Fu;
ntw_solver::Entry12* g_censusBegin;
ntw_solver::Entry12* g_censusEnd;
float g_censusContext[2] = {0.0f, 1.0f};
const float* g_censusContextPointer = g_censusContext;
struct __declspec(align(16)) CensusFp { uint8_t bytes[512]; };
CensusFp g_censusSavedFp, g_censusBeforeFp, g_censusAfterFp;
uint8_t g_censusEnvironment[28];
U __fastcall CensusNativeFallback(const float*, void*, ntw_solver::Entry12*, ntw_solver::Entry12*, U, float) {
    ++g_censusFallbacks;
    return 0x12345678u;
}
__declspec(naked) U __fastcall CensusAssignFixture(void*, void*, U, U, U, U) {
    __asm {
        push ebp
        mov ebp, esp
        push ebx
        push esi
        push edi
        mov ebx, 0x10293847
        mov esi, 0x13572468
        mov edi, 0x24681357
        fxsave g_censusSavedFp
        fninit
        fld1
        fldpi
        fnstenv g_censusEnvironment
        mov ax, g_censusCw
        mov word ptr [g_censusEnvironment], ax
        cmp g_censusPending, 0
        je ready
        or word ptr [g_censusEnvironment + 4], 0x8081
    ready:
        fldenv g_censusEnvironment
        ldmxcsr g_censusCsr
        fxsave g_censusBeforeFp
        push dword ptr [g_censusThreshold]
        push dword ptr [g_censusLimit]
        push dword ptr [g_censusEnd]
        push dword ptr [g_censusBegin]
        mov ecx, g_censusContextPointer
        xor edx, edx
        call dword ptr [g_censusSolve]
        mov g_censusResult, eax
        fxsave g_censusAfterFp
        fxrstor g_censusSavedFp
        cmp ebx, 0x10293847
        jne bad
        cmp esi, 0x13572468
        jne bad
        cmp edi, 0x24681357
        jne bad
        lea eax, [ebp - 12]
        cmp esp, eax
        jne bad
        mov g_censusAbi, 1
    bad:
        lea esp, [ebp - 12]
        pop edi
        pop esi
        pop ebx
        pop ebp
        mov eax, g_censusResult
        ret 0x10
    }
}
LONG CALLBACK CensusFirstChance(EXCEPTION_POINTERS* exception) {
    ++g_censusFaults;
    g_censusFaultIp = Addr(exception->ExceptionRecord->ExceptionAddress);
    g_censusFaultCode = exception->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_SEARCH;
}
bool CensusInvoke(U* formation, U slots, U entries, U flag, U selected) {
    g_censusAbi = g_censusFallbacks = g_censusFaults = g_censusFaultIp = g_censusFaultCode = 0;
    bool returned = false;
    __try {
        g_censusResult = reinterpret_cast<as::NativeAssign>(g_bindings[KNTWR_BIND_SOLVER_ASSIGN])(
            formation, nullptr, slots, flag, entries, selected);
        returned = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        __asm { fnclex }
        __asm { fxrstor g_censusSavedFp }
    }
    return returned;
}
bool CensusSameFp(const CensusFp& left, const CensusFp& right) {
    const auto* before = left.bytes; const auto* after = right.bytes;
    if (std::memcmp(before, after, 5) || std::memcmp(before + 24, after + 24, 4)) return false;
    for (U i = 0; i < 8; ++i) if (std::memcmp(before + 32 + i * 16, after + 32 + i * 16, 10)) return false;
    return true;
}
U g_censusRecurse;
U __fastcall CensusNestedAssignFixture(void* formation, void* edx, U slots, U flag, U entries, U selected) {
    if (g_censusRecurse) {
        g_censusRecurse = 0;
        return reinterpret_cast<as::NativeAssign>(g_bindings[KNTWR_BIND_SOLVER_ASSIGN])(
            formation, edx, slots, flag, entries, selected);
    }
    return CensusAssignFixture(formation, edx, slots, flag, entries, selected);
}
struct CensusOwnerWorker {
    U* formation;
    U slots, entries;
    bool returned = false;
    U lastError = 0;
};
DWORD WINAPI CensusOwnerWorkerMain(void* parameter) {
    auto& worker = *static_cast<CensusOwnerWorker*>(parameter);
    as::RankRoute2Enter();
    SetLastError(0x61726384u);
    worker.returned = CensusInvoke(worker.formation, worker.slots, worker.entries, 0x12345600u, 0xFFFFFFFFu);
    worker.lastError = GetLastError();
    as::RankRoute2Leave();
    return 0;
}
int RunRankCensus() {
    using namespace ntw_rank;
    auto binding = CommandBinding(as::ModeRankLimited, false);
    binding.cloneAssign = Addr(reinterpret_cast<const void*>(&CensusAssignFixture));
    binding.cloneStockAssign = binding.cloneAssign;
    binding.tickOwner = &g_cmdTickOwner; binding.epochMask = &g_cmdEpochMask; binding.routedMask = kCmdRouted;
    g_censusSolve = g_bindings[KNTWR_BIND_SOLVER_SOLVE];
    g_cmdTickOwner = static_cast<long>(GetCurrentThreadId()); g_cmdEpochMask = kCmdRouted;
    auto* native = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(NativeAddress(0x502770)));
    uint8_t original[7]; std::memcpy(original, native, sizeof(original));
    auto restore = [&] {
        std::memcpy(native, original, sizeof(original));
        FlushInstructionCache(GetCurrentProcess(), native, sizeof(original));
    };
    auto start = [&](bool enabled) {
        restore(); binding.admissionCensus = enabled ? 1u : 0u;
        if (!as::Start(binding)) return false;
        PatchJump(0x502770, reinterpret_cast<const void*>(&CensusNativeFallback));
        return FlushInstructionCache(GetCurrentProcess(), native, sizeof(original)) != 0;
    };
    int failures = 0;
    auto check = [&](bool ok, const char* label, U scenario) {
        if (!ok) { ++failures; std::fprintf(stderr, "FAIL rank census %s scenario=%u\n", label, scenario); }
    };
    PVOID handler = AddVectoredExceptionHandler(1, &CensusFirstChance);
    if (!handler) return 1;
    auto* contextPages = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    DWORD oldProtect;
    if (!contextPages || !VirtualProtect(contextPages + 4096, 4096, PAGE_NOACCESS, &oldProtect)) {
        if (contextPages) VirtualFree(contextPages, 0, MEM_RELEASE);
        RemoveVectoredExceptionHandler(handler); return 1;
    }
    const U contextNan = 0x7FC12345u; std::memcpy(contextPages + 4092, &contextNan, 4);
    auto* const f4Slot = reinterpret_cast<U*>(NativeAddress(0x1333714u + 0xF4u));
    auto* const a8Slot = reinterpret_cast<U*>(NativeAddress(0x1333714u + 0xA8u));
    const U originalF4 = *f4Slot, originalA8 = *a8Slot;
    U formation[8] = {}, entries[4] = {}, slots[4] = {}, men[2] = {1, 1}, members[2] = {Addr(men), Addr(men + 1)};
    uint8_t slotRecords[72] = {};
    std::vector<ntw_solver::Entry12> rows(802);
    auto defaults = [&] {
        formation[6] = 802; formation[7] = Addr(members);
        men[0] = men[1] = 1;
        entries[1] = entries[2] = slots[1] = slots[2] = 802;
        entries[3] = Addr(rows.data()); slots[3] = Addr(slotRecords);
        rows[0] = {members[0], Addr(slotRecords), 0.0f}; rows[1] = {members[1], Addr(slotRecords + 36), 0.0f};
        g_censusBegin = rows.data() + 2; g_censusEnd = rows.data() + 802;
        g_censusCw = 0x067Fu; g_censusCsr = 0x3F80u; g_censusLimit = 1;
        g_censusThreshold = 0x41800000u; g_censusPending = 0;
        g_censusContext[0] = 0.0f; g_censusContext[1] = 1.0f; g_censusContextPointer = g_censusContext;
    };
    defaults();
    if (start(true)) {
        U before[as::kWords]; as::Snapshot(before);
        U expected[as::kCensusWords];
        std::memcpy(expected, before + as::kCensusBase, sizeof(expected));
        const auto beforeRows = rows;
        CensusOwnerWorker worker{formation, Addr(slots), Addr(entries)};
        DWORD workerTid = 0;
        // RunAssign makes this worker g_ownerTid, but the bound tick owner remains main.
        HANDLE thread = CreateThread(nullptr, 0, &CensusOwnerWorkerMain, &worker, 0, &workerTid);
        if (!thread || WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0) {
            std::fprintf(stderr, "FAIL rank census owner worker create/join\n");
            std::exit(2); // Do not inspect shared globals if the worker has not joined.
        }
        CloseHandle(thread);
        check(workerTid != GetCurrentThreadId() && g_cmdTickOwner == static_cast<long>(GetCurrentThreadId()) &&
              g_cmdEpochMask == kCmdRouted, "real tick owner differs from assignment owner", 30);
        for (U scenario = 0; scenario < 3; ++scenario) {
            bool returned = worker.returned;
            U lastError = worker.lastError;
            if (scenario) {
                as::RankRoute2Enter();
                g_censusAbi = g_censusFallbacks = g_censusFaults = 0;
                if (scenario == 2) g_cmdEpochMask = 1u; // Same thread owns assignment, but not a routed epoch.
                SetLastError(0x61726384u);
                if (scenario == 1) {
                    // No new assignment: g_ownerTid still names the joined worker.
                    g_censusResult = CensusAssignFixture(nullptr, nullptr, 0, 0, 0, 0);
                    returned = true;
                } else {
                    returned = CensusInvoke(formation, Addr(slots), Addr(entries), 0x12345600u, 0xFFFFFFFFu);
                }
                lastError = GetLastError();
                as::RankRoute2Leave();
            }
            U words[as::kWords]; as::Snapshot(words);
            const U* census = words + as::kCensusBase;
            const U* rank = words + as::kRankBase;
            const U count = scenario + 1;
            expected[2] = expected[11] = expected[12] = count;
            const char* label = scenario == 0 ? "worker assignment owner is not tick owner" :
                scenario == 1 ? "different thread rejects stale assignment owner" : "same thread rejects epoch mask mismatch";
            check(std::memcmp(census, expected, sizeof(expected)) == 0, label, 30 + scenario);
            check(census[2] == count && !census[3] && census[11] == count && census[12] == count,
                  "exactly one atomic unowned skip per solve", 30 + scenario);
            check(rank[as::RankAssignmentEntries] == (scenario == 2 ? 2u : 1u) &&
                  rank[as::RankSolveEntries] == count && rank[as::RankRefused] == count &&
                  rank[as::RankReasonRoute] == count && rank[as::RankOldSolverCalls] == count &&
                  words[as::SolvesSeen] == count && words[as::Flag0Native] == count &&
                  !rank[as::RankCommits] && !rank[as::RankEligible] && !rank[as::RankPending] &&
                  !rank[as::RankFaults] && !rank[as::RankValidationMembers] && !rank[as::RankPairCostCalls],
                  "route refusal/native accounting unchanged", 30 + scenario);
            check(returned && g_censusResult == 0x12345678u && g_censusFallbacks == 1 &&
                  g_censusAbi == 1 && !g_censusFaults && lastError == 0x61726384u &&
                  CensusSameFp(g_censusBeforeFp, g_censusAfterFp) &&
                  std::memcmp(rows.data(), beforeRows.data(), rows.size() * sizeof(rows[0])) == 0,
                  "owner mismatch native once/FP/ABI/output/LastError", 30 + scenario);
        }
        g_cmdEpochMask = kCmdRouted;
        as::Stop();
    } else ++failures;
    for (U scenario = 0; scenario < 22; ++scenario) {
        U offRank[as::kRankWords] = {}, offFaultIp = 0, offFaultCode = 0, offFaults = 0, offResult = 0;
        bool offReturned = false;
        CensusFp offFp = {};
        for (U enabled = 0; enabled < 2; ++enabled) {
            defaults();
            if ((scenario >= 4 && scenario <= 11) || scenario >= 20) {
                formation[6] = entries[1] = entries[2] = slots[1] = slots[2] = 2;
                g_censusBegin = rows.data(); g_censusEnd = rows.data() + 2;
            }
            U slotArgument = Addr(slots), entryArgument = Addr(entries), scope = 1;
            Reason reason = Capacity; U validity = 63;
            if (scenario == 1) { g_censusBegin = rows.data(); entryArgument = slotArgument = 1; validity = 7; }
            if (scenario == 2) { g_censusEnd = reinterpret_cast<ntw_solver::Entry12*>(Addr(g_censusBegin) + 1); reason = Range; validity = 5; }
            if (scenario == 3) { slotArgument = 0; reason = Null; validity = 7; }
            if (scenario == 4 || scenario == 5) {
                reason = Fp;
                if (scenario == 5) { g_censusCsr = 0x1F80u; g_censusContextPointer = reinterpret_cast<const float*>(1); }
            }
            if (scenario == 6) { g_censusLimit = 17; g_censusThreshold = 0x7F800001u; reason = Limit; validity = 7; }
            if (scenario == 7) { scope = 2; reason = Route; validity = 7; }
            if (scenario == 8 || scenario == 9 || scenario == 10) {
                g_censusCw = 0x027Fu; g_censusCsr = 0x1F80u;
                reason = Context; validity = scenario == 8 ? 127u : 255u;
                if (scenario == 8) g_censusContextPointer = reinterpret_cast<const float*>(contextPages + 4092);
                if (scenario == 9) g_censusContext[1] = -2.0f;
                if (scenario == 10) { reason = Role; validity = 511; }
            }
            if (scenario == 11) { entryArgument = 1; reason = Fault; validity = 7; }
            if (scenario == 12) { entries[2] = 0xFFFFFFFFu; validity = 31; }
            if (scenario == 13) { entries[3] = Addr(g_censusBegin) + 12; validity = 31; }
            if (scenario == 14) { g_censusThreshold = 0x41A00000u; reason = Limit; validity = 7; }
            if (scenario == 15) { scope = 0; reason = Route; validity = 7; }
            if (scenario == 16) { slotArgument = 1; reason = Fault; validity = 47; }
            if (scenario == 17) g_censusCsr = 0x3F81u;
            if (scenario == 18 || scenario == 19) {
                g_censusCw = 0x027Eu; g_censusCsr = 0x1F80u;
                if (scenario == 19) g_censusPending = 1;
            }
            if (scenario >= 20) {
                g_censusCw = 0x027Fu; g_censusCsr = 0x1F80u; men[0] = NativeAddress(0x1333714u);
                reason = Role; validity = scenario == 20 ? 1023u : 2047u;
            }
            if (!start(enabled != 0)) { ++failures; break; }
            if (scenario == 20) *f4Slot = 0x12345678u;
            if (scenario == 21) *a8Slot = 0x23456789u;
            const auto beforeRows = rows;
            ResetList();
            for (U i = 0; i < scope; ++i) as::RankRoute2Enter();
            SetLastError(0x61726384u);
            const bool returned = CensusInvoke(formation, slotArgument, entryArgument, 0x12345600u, 0xFFFFFFFFu);
            const U lastError = GetLastError();
            for (U i = 0; i < scope; ++i) as::RankRoute2Leave();
            U words[as::kWords]; as::Snapshot(words);
            const U* const census = words + as::kCensusBase;
            const U* const tuple = census + 104;
            if (!enabled) {
                std::memcpy(offRank, words + as::kRankBase, sizeof(offRank));
                offFaultIp = g_censusFaultIp; offFaultCode = g_censusFaultCode; offFaults = g_censusFaults;
                offReturned = returned; offResult = g_censusResult;
                offFp = g_censusAfterFp;
                check(census[0] == 1 && !census[1] && !census[2] && !census[3] && !census[5] && !census[9], "OFF empty", scenario);
            } else {
                check(std::memcmp(offRank, words + as::kRankBase, sizeof(offRank)) == 0 &&
                      offReturned == returned && offFaults == g_censusFaults && offFaultCode == g_censusFaultCode &&
                      offFaultIp == g_censusFaultIp && (!returned || offResult == g_censusResult), "OFF/ON decisions/faults", scenario);
                if (returned) check(CensusSameFp(offFp, g_censusAfterFp), "OFF/ON raw FP status/live stack", scenario);
                check(census[0] == 1 && census[1] == 1 && census[2] == 1 && census[9] == 1 &&
                      census[64] == g_censusCw && census[65] == (g_censusCsr & 0xFFC0u) &&
                      census[66] == g_censusCsr && census[67] == (g_censusCsr & 0x3Fu) && census[68] == 1, "raw FP mode", scenario);
                if (scenario == 19) {
                    check(!returned && g_censusFaults == 1 && !g_censusFallbacks &&
                          !census[3] && !census[5] && census[11] == 1, "pending unmasked incomplete", scenario);
                } else {
                    check(census[3] == 1 && census[4] == (validity == 2047u ? 0u : 1u) && census[5] == 1 && !census[11] &&
                          tuple[Occurrences] == 1 && tuple[AdmissionReason] == reason && tuple[ValidBits] == validity &&
                          tuple[CwRaw] == g_censusCw && tuple[MxcsrRaw] == g_censusCsr &&
                          tuple[KernelCapacity] == 800 && tuple[LimitRaw] == g_censusLimit &&
                          tuple[ThresholdBits] == g_censusThreshold && tuple[FlagLow] == 0 &&
                          tuple[OriginRaw] == 0 && tuple[AssignmentDepth] == 1 && tuple[Route2Depth] == scope &&
                          tuple[ImageDelta] == static_cast<U>(g_delta) && tuple[SelectedIndexRaw] == 0xFFFFFFFFu, "tuple scalars/validity", scenario);
                    const U fields[4] = {SuffixCount, MemberCount, EntryCount, SlotCount};
                    const U bits[4] = {HasSuffix, HasMembers, HasEntries, HasSlots};
                    for (U i = 0; i < 4; ++i) {
                        const U* stats = census + 16 + i * 10;
                        const bool valid = (validity & bits[i]) != 0;
                        check(stats[0] == (valid ? 1u : 0u) && stats[1] == (valid ? 0u : 1u), "size availability", scenario);
                        if (valid) {
                            const U value = tuple[fields[i]];
                            const U bucket = value == 0 ? 0 : value <= 64 ? 1 : value <= 256 ? 2 : value <= 800 ? 3 : value <= 1600 ? 4 : 5;
                            check(stats[2] == value && stats[3] == value && stats[4 + bucket] == 1, "size bucket/min/max", scenario);
                        }
                    }
                    if (scenario == 0) check(tuple[SuffixCount] == 800 && tuple[MemberCount] == 802 &&
                        tuple[EntryCount] == 802 && tuple[SlotCount] == 802 && tuple[PrefixCount] == 2, "total vs suffix/prefix", scenario);
                    if (scenario == 1) check(tuple[SuffixCount] == 802 && tuple[MemberCount] == 802 &&
                        !tuple[EntryCount] && !tuple[SlotCount], "over800 no rejected header probes", scenario);
                    if (scenario == 8) check(tuple[Context0Bits] == 0x7FC12345u && !tuple[Context1Bits], "context short circuit", scenario);
                    if (scenario == 9) check(tuple[Context1Bits] == 0xC0000000u, "context raw bits", scenario);
                    if (scenario == 10) check(tuple[VtableRuntime] == 1 && !tuple[F4Runtime] && !tuple[A8Runtime], "role short circuit", scenario);
                    if (scenario == 20) check(tuple[VtableRuntime] == NativeAddress(0x1333714u) &&
                        tuple[F4Runtime] == 0x12345678u && !tuple[A8Runtime], "F4 stops before A8", scenario);
                    if (scenario == 21) check(tuple[VtableRuntime] == NativeAddress(0x1333714u) &&
                        tuple[F4Runtime] == originalF4 && tuple[A8Runtime] == 0x23456789u, "A8 actual runtime", scenario);
                    if (scenario == 12) check(tuple[EntryCount] == 0xFFFFFFFFu && !tuple[PrefixCount], "checked prefix overflow", scenario);
                    check(census[56] == ((validity & HasPrefix) ? 1u : 0u) &&
                        census[57] == ((validity & HasPrefix) ? 0u : 1u), "prefix availability", scenario);
                }
            }
            if (scenario != 19) check(returned && g_censusResult == 0x12345678u && g_censusFallbacks == 1 &&
                g_censusAbi == 1 && lastError == 0x61726384u &&
                std::memcmp(rows.data(), beforeRows.data(), rows.size() * sizeof(rows[0])) == 0, "native once/ABI/output/LastError", scenario);
            *f4Slot = originalF4; *a8Slot = originalA8;
            const U observed = census[2]; as::Stop(); as::Snapshot(words);
            check(!words[as::kCensusBase + 1] && words[as::kCensusBase + 2] == observed, "Stop effective/retains", scenario);
        }
    }
    defaults();
    if (start(true)) {
        auto invoke = [&] {
            as::RankRoute2Enter();
            const bool ok = CensusInvoke(formation, Addr(slots), Addr(entries), 0x12345600u, 0xFFFFFFFFu);
            as::RankRoute2Leave(); check(ok && g_censusFallbacks == 1, "aggregate fallback", 20);
        };
        invoke(); invoke(); g_censusCsr = 0x3F81u; invoke();
        U words[as::kWords]; as::Snapshot(words); const U* census = words + as::kCensusBase;
        check(census[2] == 3 && census[3] == 3 && census[4] == 3 && census[5] == 2 && census[9] == 1 &&
            census[66] == 0x3F80u && census[67] == 1 && census[68] == 3 && census[104] == 2 &&
            census[16] == 3 && census[23] == 3 && census[26] == 3 && census[34] == 3 &&
            census[56] == 3 && census[58] == 2 && census[59] == 2, "dedup/sticky/size totals", 20);
        as::Reset(); g_censusCsr = 0x1F80u;
        for (U i = 0; i < 18; ++i) { g_censusLimit = i + 2; invoke(); }
        g_censusLimit = 2; invoke(); g_censusLimit = 19; invoke(); as::Snapshot(words);
        check(census[2] == 20 && census[3] == 20 && census[5] == 16 && census[6] == 3 &&
              census[104] == 2 && !census[7], "tuple bound/repeated omitted sample", 21);
        as::Reset(); g_censusLimit = 2;
        const uint16_t modes[9] = {0x007F, 0x027F, 0x037F, 0x047F, 0x067F, 0x077F, 0x087F, 0x0A7F, 0x0B7F};
        for (uint16_t mode : modes) { g_censusCw = mode; invoke(); }
        as::Snapshot(words);
        check(census[2] == 9 && census[3] == 9 && census[9] == 8 && census[10] == 1 && census[5] == 9, "FP mode bound", 22);
        as::Stop(); as::Snapshot(words);
        check(!census[1] && census[2] == 9 && census[3] == 9, "Stop retains", 22);
    } else ++failures;
    restore(); binding.admissionCensus = 1;
    for (as::Mode mode : {as::ModeForward, as::ModeMemo, as::ModeShadow}) {
        binding.mode = mode; check(!as::Start(binding) && !as::Started(), "nonrank rejected", mode);
    }
    binding.mode = as::ModeRankLimited;
    if (as::Start(binding)) {
        U words[as::kWords]; as::Snapshot(words);
        check(words[as::kCensusBase + 1] == 1 && !words[as::kCensusBase + 2] &&
              !words[as::kCensusBase + 5] && !words[as::kCensusBase + 9], "restart reset", 23);
        defaults();
        PatchJump(0x502770, reinterpret_cast<const void*>(&CensusNativeFallback));
        FlushInstructionCache(GetCurrentProcess(), native, sizeof(original));
        g_censusFallbacks = g_censusAbi = 0;
        SetLastError(0x61726384u);
        const U unownedResult = CensusAssignFixture(nullptr, nullptr, 0, 0, 0, 0);
        const U unownedError = GetLastError();
        as::Snapshot(words);
        check(unownedResult == 0x12345678u && g_censusFallbacks == 1 && g_censusAbi == 1 &&
            unownedError == 0x61726384u && CensusSameFp(g_censusBeforeFp, g_censusAfterFp) &&
            words[as::kCensusBase + 2] == 1 && !words[as::kCensusBase + 3] &&
            !words[as::kCensusBase + 5] && !words[as::kCensusBase + 9] &&
            words[as::kCensusBase + 11] == 1 && words[as::kCensusBase + 12] == 1 &&
            words[as::kRankBase + as::RankReasonRoute] == 1, "pre-assignment unowned no table mutation", 24);
        restore();
        as::Stop();
    } else ++failures;
    RemoveVectoredExceptionHandler(handler);
    VirtualFree(contextPages, 0, MEM_RELEASE);
    restore();
    defaults();
    if (start(true)) {
        U cache[2] = {0, Addr(formation)};
        using CacheAssign = U (__fastcall*)(void*, void*, U, U, U);
        g_censusFallbacks = 0; as::RankRoute2Enter();
        const U cacheResult = reinterpret_cast<CacheAssign>(g_bindings[KNTWR_BIND_SOLVER_CACHE_ASSIGN])(
            cache, nullptr, Addr(slots), 0xABCDEF07u, Addr(entries));
        as::RankRoute2Leave();
        U words[as::kWords]; as::Snapshot(words); const U* tuple = words + as::kCensusBase + 104;
        check(cacheResult == 0x12345678u && g_censusFallbacks == 1 &&
            tuple[AdmissionReason] == Route && tuple[ValidBits] == 7 && tuple[OriginRaw] == 1 &&
            tuple[FlagLow] == 7 && tuple[SelectedIndexRaw] == 0xFFFFFFFFu, "cache origin/raw low flag", 26);
        as::Stop();
    } else ++failures;
    restore();
    defaults(); binding.cloneAssign = Addr(reinterpret_cast<const void*>(&CensusNestedAssignFixture));
    if (start(true)) {
        g_censusRecurse = 1; as::RankRoute2Enter();
        const bool nested = CensusInvoke(formation, Addr(slots), Addr(entries), 0x12345600u, 0xFFFFFFFFu);
        const bool outer = CensusInvoke(formation, Addr(slots), Addr(entries), 0x12345600u, 0xFFFFFFFFu);
        as::RankRoute2Leave();
        U words[as::kWords]; as::Snapshot(words); const U* census = words + as::kCensusBase;
        check(nested && outer && census[2] == 2 && census[3] == 2 && census[5] == 2 &&
            census[104 + AdmissionReason] == Route && census[104 + AssignmentDepth] == 2 &&
            census[128 + AdmissionReason] == Capacity && census[128 + AssignmentDepth] == 1,
            "nested assignment restores outer scope", 25);
        as::Stop();
    } else ++failures;
    restore();
    binding = CommandBinding(as::ModeRankLimited, false);
    binding.tickOwner = &g_cmdTickOwner; binding.epochMask = &g_cmdEpochMask; binding.routedMask = kCmdRouted;
    binding.admissionCensus = 1;
    failures += RankPublicationFault(binding);
    failures += RankFpAndScopeFaults(binding);
    binding.mode = as::ModeRank;
    failures += RankFpAndScopeFaults(binding);
    U policy1Words[as::kWords]; as::Snapshot(policy1Words);
    check(policy1Words[as::kCensusBase + 2] > 0 && policy1Words[as::kCensusBase + 3] > 0 &&
          policy1Words[as::kCensusBase + 5] > 0 && !policy1Words[as::kCensusBase + 1], "policy1 collects/Stop", 25);
    std::printf("rank census: OFF/ON owner/epoch/raw/size/validity/fault/FP/ABI/LastError/bounds/Stop failures=%d\n", failures);
    return failures;
}

int RunRankCases() {
    int failures = RunRankTracer();
    std::vector<RankScenario> cases;
    auto add = [&](const char* name, U n, bool commit) {
        cases.push_back({HandCase(name, std::vector<uint8_t>(n, kNormal), 0, 1, -1, 1), commit});
    };
    add("rank-empty", 0, false); add("rank-single", 1, true); add("rank-typical", 32, true);
    add("rank-capacity800", 800, true); add("rank-capacity801", 801, false);
    cases.push_back({HandCase("rank-anchored-prefix", {kAnchored, kNormal, kNormal, kNormal}, 0, 1, 2, 1), true});
    cases.push_back({HandCase("rank-officer-posthook", {kOfficer, kNormal, kNormal, kNormal}, 0, 1, -1, 0), true});
    add("rank-limited", 4, false); cases.back().c.flagParam = 0;
    add("rank-cache", 4, false); cases.back().route = 1;
    add("rank-no-scope", 4, false); cases.back().scope = 0;
    add("rank-nested-scope", 4, false); cases.back().scope = 2;
    add("rank-foreign-owner", 4, false); cases.back().epoch = 1;
    add("rank-unrouted", 4, false); cases.back().epoch = 2;
    add("rank-duplicate-member", 4, false); cases.back().mutation = 1;
    add("rank-unknown-role", 4, false); cases.back().mutation = 2;
    add("rank-ambiguous-men", 4, false); cases.back().c.x[1] = cases.back().c.x[0]; cases.back().c.z[1] = cases.back().c.z[0];
    add("rank-ambiguous-slots", 4, false); cases.back().c.sx[1] = cases.back().c.sx[0];
    add("rank-nan", 4, false); cases.back().c.x[1] = std::numeric_limits<float>::quiet_NaN();
    add("rank-extreme", 4, false); cases.back().c.x[1] = FLT_MAX;
    add("rank-finite-large", 4, true); cases.back().c.x[1] = 1.0e14f;
    add("rank-invalid-selected", 4, false); cases.back().c.layoutIndex = 99;
    cases.push_back({HandCase("rank-all-anchored", {kAnchored, kAnchored}, 0, 1, -1, 1), false});
    cases.push_back({HandCase("rank-selected-only", {kNormal}, 0, 1, 0, 1), false});
    add("rank-noisy-z-veto", 4, false);
    cases.back().refusalReason = as::RankReasonCost;
    for (U i = 0; i < 4; ++i) {
        auto& c = cases.back().c;
        c.x[i] = 0.01f * static_cast<float>(4 - i); c.z[i] = static_cast<float>(i * 10);
        c.sx[i] = 0.0f; c.sz[i] = c.z[i];
    }
    add("rank-steady-z-equal-cost", 4, true);
    for (U i = 0; i < 4; ++i) {
        auto& c = cases.back().c;
        c.x[i] = c.sx[i] = 0.0f; c.z[i] = c.sz[i] = static_cast<float>(i * 10);
    }
    std::vector<DumpResult> native(cases.size());
    std::vector<U> nativeSearches(cases.size());
    Quality nativeQuality;
    if (!InstallHooks(true)) return failures + 1;
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& s = cases[i]; Mock k; Build(s.c, k); MutateRank(k, s.mutation);
        SetUnitPredicate(s.c.unitFlag); ResetList();
        g_nativeSolverEntries = 0;
        if (!RunStub(NativeAddress(s.route ? 0x539C90 : 0x18F0A00), k, s.c, native[i], s.route ? 2 : 0)) ++failures;
        nativeSearches[i] = g_nativeSolverEntries;
        if (i == 2) nativeQuality = RankQuality(k, s.c);
    }
    if (!InstallHooks(false)) return failures + 1;
    auto binding = CommandBinding(as::ModeRank, false);
    binding.tickOwner = &g_cmdTickOwner; binding.epochMask = &g_cmdEpochMask; binding.routedMask = kCmdRouted;
    if (!as::Start(binding)) return failures + 1;
    if (!InstallHooks(true)) return failures + 1;
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& s = cases[i]; Mock k; Build(s.c, k); MutateRank(k, s.mutation);
        SetUnitPredicate(s.c.unitFlag); ResetList(); as::Reset();
        g_cmdTickOwner = s.epoch == 1 ? 0 : static_cast<long>(GetCurrentThreadId());
        g_cmdEpochMask = s.epoch == 2 ? 0 : kCmdRouted;
        g_nativeSolverEntries = 0;
        DumpResult result;
        const bool ran = RunScopedRank(k, s, result);
        U words[as::kWords]; as::Snapshot(words); const U* r = words + as::kRankBase;
        std::string why;
        if (!ran) why = "actual adapter chain faulted";
        else if (r[as::RankCommits] != static_cast<U>(s.candidate) ||
                 r[as::RankBypassedSearch] != r[as::RankCommits] ||
                 r[as::RankMaterializedEntries] != r[as::RankMembers] ||
                 r[as::RankPending] || r[as::RankFaults] || r[as::RankOverflow] ||
                 r[as::RankSolveEntries] != r[as::RankCommits] + r[as::RankRefused] ||
                 r[as::RankOldSolverCalls] != r[as::RankRefused] ||
                 r[as::RankOldSolverCalls] != g_nativeSolverEntries || (s.candidate && nativeSearches[i] != 1) || as::StorageBytes())
            why = "commit/refusal/work accounting or allocation";
        else if (!s.candidate) why = Diff(native[i], result);
        else if (!RankPermutationAndCosts(k, s.c)) why = "coverage/slot-pointer/exact native cost";
        if (s.refusalReason && r[s.refusalReason] != 1) why = "expected refusal reason not counted";
        if (s.candidate && s.c.layoutIndex >= 0 && s.c.cls[0] == kAnchored) {
            const auto* rows = reinterpret_cast<const ntw_solver::Entry12*>(static_cast<uintptr_t>(k.assignVec[3]));
            if (rows[0].man != Addr(k.men[0]) || rows[1].man != Addr(k.men[s.c.layoutIndex]) ||
                rows[0].cost != 0.0f || rows[1].cost != 0.0f) why = "anchored/selected prefix changed";
        }
        if (s.candidate) {
            for (U id = 0; id < s.c.n; ++id) if (s.c.cls[id] != kNormal) {
                const uint64_t tag = (1ull << 63) | (static_cast<uint64_t>(1000 + id) << 32);
                for (size_t j = 0; j + 2 < native[i].entries.size(); j += 3)
                    if (native[i].entries[j] == tag && (j + 2 >= result.entries.size() ||
                        !std::equal(native[i].entries.begin() + j, native[i].entries.begin() + j + 3, result.entries.begin() + j)))
                        why = "native anchored/officer row or cost changed";
            }
        }
        if (i == 2 && ran) {
            const Quality q = RankQuality(k, s.c);
            std::printf("rank quality proxy n32: native travel=%.9g max=%.9g churn=%u crossings=%u; rank travel=%.9g max=%.9g churn=%u crossings=%u (no gameplay/performance verdict)\n",
                nativeQuality.total, nativeQuality.maximum, nativeQuality.churn, nativeQuality.crossings,
                q.total, q.maximum, q.churn, q.crossings);
        }
        if (!why.empty()) { ++failures; std::fprintf(stderr, "FAIL %s: %s\n", s.c.label.c_str(), why.c_str()); }
    }
    if (!InstallHooks(false)) return failures + 1;
    as::RankRoute2Enter(); as::Stop();
    g_cmdTickOwner = static_cast<long>(GetCurrentThreadId()); g_cmdEpochMask = kCmdRouted;
    if (!as::Start(binding)) return failures + 1;
    // Stop/restart must not retain the old R2 scope.
    RankScenario noScope{HandCase("rank-restart-no-scope", {kNormal, kNormal}, 0, 1, -1, 1), false, 0, 0, 0};
    Mock restarted; Build(noScope.c, restarted); SetUnitPredicate(0); ResetList();
    DumpResult restartResult;
    if (!RunScopedRank(restarted, noScope, restartResult)) ++failures;
    U words[as::kWords]; as::Snapshot(words);
    if (words[as::kRankBase + as::RankCommits] || words[as::kRankBase + as::RankReasonRoute] != 1) ++failures;
    as::Stop();
    failures += RankStorageOrder(binding);
    failures += RankPublicationFault(binding);
    failures += RankFpAndScopeFaults(binding);
    // Default/control mode must not touch the rank row or replace the old solver.
    auto control = binding; control.mode = as::ModeForward;
    if (!as::Start(control)) return failures + 1;
    {
        Mock k; Build(cases[2].c, k); SetUnitPredicate(0); ResetList(); DumpResult result;
        if (!RunStub(g_bindings[KNTWR_BIND_SOLVER_ASSIGN], k, cases[2].c, result) || !Diff(native[2], result).empty()) ++failures;
        as::Snapshot(words);
        for (U i = 0; i < as::kRankWords; ++i) if (words[as::kRankBase + i]) ++failures;
    }
    as::Stop();
    std::printf("rank adapter scenarios=%zu failures=%d\n", cases.size(), failures);
    return failures;
}

// ---- FP-PC-ADMIT-1: x87 precision-control admission differential for the rank guard.
// Contract under test: the rank admission guard accepts MXCSR control 0x1F80 with x87 CW 0x027F (PC=53) AND CW 0x007F (PC=24),
// and nothing else. Identical admitted fixtures are run under both control words and must produce bit-identical results (entries, costs as
// integer bit patterns, EAX, Reason, rank/census words, allocator/list state, net control-state change). Every negative environment must
// still be refused with Reason Fp. The environment is installed explicitly before every case, read back, and restored on every exit.
struct PcEnv { const char* name; uint16_t cw; U csr; uint16_t sw; };   // sw: seeded masked x87 sticky status (low six bits)
CensusFp g_pcSaved;
uint8_t g_pcEnvImage[28];
uint16_t g_pcCw, g_pcSw, g_pcCwRead, g_pcSwRead;
U g_pcCsr, g_pcCsrRead;
float g_pcThree = 3.0f;
float g_pcTerms[1024];
uint64_t g_pcOut;
void PcSave() { __asm { fxsave g_pcSaved } }
void PcRestore() { __asm { fnclex } __asm { fxrstor g_pcSaved } }   // non-waiting clear first: negatives leave unmasked bits behind
void PcRead() { __asm { fnstcw g_pcCwRead } __asm { fnstsw g_pcSwRead } __asm { stmxcsr g_pcCsrRead } }
void PcInstall(const PcEnv& e) {
    g_pcCw = e.cw; g_pcSw = e.sw; g_pcCsr = e.csr;
    __asm {
        fnclex
        fnstenv g_pcEnvImage
        mov ax, g_pcCw
        mov word ptr [g_pcEnvImage], ax
        mov ax, g_pcSw
        mov word ptr [g_pcEnvImage + 4], ax
        fldenv g_pcEnvImage
        ldmxcsr g_pcCsr
    }
}
struct PcRec { std::string name, assertion, detail; bool ok; };
std::vector<PcRec> g_pcRecs;
struct PcRunRec { std::string name, env; std::string json; };
std::vector<PcRunRec> g_pcRunRecs;
int g_pcFailures;
void PcCheck(bool ok, const std::string& name, const char* assertion, const std::string& detail = std::string()) {
    g_pcRecs.push_back({name, assertion, detail, ok});
    if (!ok) { ++g_pcFailures; std::fprintf(stderr, "FAIL fp-pc [%s] %s%s%s\n", name.c_str(), assertion, detail.empty() ? "" : ": ", detail.c_str()); }
}
std::string PcHex(unsigned long long v, int digits = 8) { char b[40]; std::snprintf(b, sizeof b, "0x%0*llX", digits, v); return b; }
const char* PcReasonName(U r) {
    static const char* const names[] = {"Ok", "Range", "Capacity", "Route", "Limit", "Null", "Identity", "Role", "Geometry", "Fp",
                                        "Context", "List", "Overlap", "Cost", "Fault"};
    return r < 15 ? names[r] : "Unknown";
}
struct PcRun {
    bool ran = false;
    DumpResult r;
    U rank[as::kRankWords] = {}, census[as::kCensusWords] = {};
    uint16_t cwOrig = 0, swOrig = 0, cwIn = 0, swIn = 0, cwOut = 0, swOut = 0, cwRest = 0;
    U csrOrig = 0, csrIn = 0, csrOut = 0, csrRest = 0;
    bool coverage = true;
    bool addressWords = false; // fixture mutates a vtable: census VtableRuntime/F4/A8 hold per-run heap addresses
};
// Reason of one solve: Ok iff a commit happened, else the single non-zero RankReason* counter (99 = none/ambiguous).
U PcObservedReason(const PcRun& run) {
    if (run.rank[as::RankCommits]) return ntw_rank::Ok;
    U found = 99, count = 0;
    for (U reason = ntw_rank::Range; reason <= ntw_rank::Cost; ++reason)
        if (run.rank[as::RankReasonRange + reason - 1]) { found = reason; ++count; }
    return count == 1 ? found : 99u;
}
uint64_t PcEntriesHash(const DumpResult& r) {
    uint64_t h = 0xCBF29CE484222325ull;
    for (uint64_t w : r.entries) { h = (h ^ (w & 0xFFFFFFFFull)) * 0x100000001B3ull; h = (h ^ (w >> 32)) * 0x100000001B3ull; }
    return h;
}
constexpr U kPcCensusFpCw = as::kCensusHeaderWords;                      // first FP-mode row: raw CW (CW-dependent by definition)
constexpr U kPcCensusTupleCw = as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords + ntw_rank::CwRaw;
// Row 0 of the FP-mode histogram: {raw CW, MXCSR & 0xFFC0, first raw MXCSR, OR of raw MXCSR & 0x3F over solves, solve count}.
constexpr U kPcCensusHistCtl = as::kCensusHeaderWords + 1, kPcCensusHistRaw = as::kCensusHeaderWords + 2,
            kPcCensusHistStatus = as::kCensusHeaderWords + 3, kPcCensusHistCount = as::kCensusHeaderWords + 4;
constexpr U kPcCensusTupleBase = as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords;
constexpr U kPcCensusTupleMxcsr = kPcCensusTupleBase + ntw_rank::MxcsrRaw;
// ---- Fault injection (default OFF; --fp-pc-perturb <name>): corrupts the census words of selected REAL runs after capture, then the unchanged
// workflow (per-run validation + pairwise comparisons) must fail. Used to prove the oracle cannot miss census corruption in the fields the
// sticky/clean and repeat comparisons exclude. Each name corrupts exactly the target runs and nothing else.
std::string g_pcInject;
int g_pcInjectApplied = 0;
void PcApplyInjection(const std::string& label, const PcEnv& env, PcRun& run) {
    if (g_pcInject.empty() || !run.ran) return;
    const U tupleBase = as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords;
    const bool typical = label.compare(0, 19, "rank-typical-hand32") == 0 && std::strncmp(env.name, "NEG-", 4) != 0;   // every admitted-environment run of the fixture
    const bool repeat = label == "rank-typical-hand32#repeat";
    const bool sticky = label == "rank-typical-hand32" && env.sw == 0x3F;
    const bool sticky53 = sticky && env.cw == 0x027F;
    bool hit = true;
    if (g_pcInject == "repeat-hist-cw") { if (repeat) run.census[kPcCensusFpCw] = 0x037F; else hit = false; }
    else if (g_pcInject == "repeat-tuple-cw") { if (repeat) run.census[kPcCensusTupleCw] = 0x037F; else hit = false; }
    else if (g_pcInject == "sticky-tuple-mxcsr-control") { if (sticky53) run.census[tupleBase + ntw_rank::MxcsrRaw] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "sticky-hist-mxcsr-control") { if (sticky53) run.census[as::kCensusHeaderWords + 2] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "sticky-tuple-mxcsr-status-clear") { if (sticky53) run.census[tupleBase + ntw_rank::MxcsrRaw] &= ~0x1u; else hit = false; }
    else if (g_pcInject == "sticky-hist-count68") { if (sticky53) run.census[as::kCensusHeaderWords + 4] += 1; else hit = false; }
    else if (g_pcInject == "sticky-common-hist-count68") { if (sticky) run.census[as::kCensusHeaderWords + 4] += 1; else hit = false; }
    else if (g_pcInject == "sticky-hist-unused-row") { if (sticky53) run.census[as::kCensusHeaderWords + 3 * as::kCensusFpWords + 1] = 0x1F80; else hit = false; }
    else if (g_pcInject == "all-hist-unused-row") { if (typical) run.census[as::kCensusHeaderWords + 5 * as::kCensusFpWords + 4] = 3; else hit = false; }
    else if (g_pcInject == "all-hist-count68") { if (typical) run.census[as::kCensusHeaderWords + 4] += 1; else hit = false; }
    else if (g_pcInject == "sticky-common-tuple-mxcsr-control") { if (sticky) run.census[tupleBase + ntw_rank::MxcsrRaw] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "sticky-common-hist-mxcsr-control") { if (sticky) run.census[as::kCensusHeaderWords + 2] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "sticky-common-tuple-mxcsr-status-clear") { if (sticky) run.census[tupleBase + ntw_rank::MxcsrRaw] &= ~0x1u; else hit = false; }
    else if (g_pcInject == "sticky-common-hist-unused-row") { if (sticky) run.census[as::kCensusHeaderWords + 3 * as::kCensusFpWords + 1] = 0x1F80; else hit = false; }
    else if (g_pcInject == "all-tuple-mxcsr-control") { if (typical) run.census[tupleBase + ntw_rank::MxcsrRaw] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "all-hist-mxcsr-control") { if (typical) run.census[as::kCensusHeaderWords + 2] ^= 0x2000u; else hit = false; }
    else if (g_pcInject == "all-hist-mxcsr-status-extra") { if (typical) run.census[as::kCensusHeaderWords + 3] |= 0x20u; else hit = false; }
    else { std::fprintf(stderr, "unknown --fp-pc-perturb name '%s'\n", g_pcInject.c_str()); ++g_pcFailures; return; }
    if (hit) ++g_pcInjectApplied;
}
// Bit-exact comparison; returns the first difference ("" when identical). Sticky flags are reported elsewhere, never compared here.
// Only census words fixed by the installed environment are excluded, and only when the two read-back environments differ (see below);
// everything else - histogram counts, unused rows, every other census/tuple word - is compared. Raw CW/MXCSR words are validated per run.
std::string PcDiff(const PcRun& a, const PcRun& b) {
    char buf[200];
    if (a.ran != b.ran) return "fault/no-fault differs";
    if (!a.ran) return "";
    if (a.r.hashes.size() != b.r.hashes.size()) return "region count differs";
    for (size_t i = 0; i < a.r.hashes.size(); ++i)
        if (a.r.hashes[i].second != b.r.hashes[i].second) return "object image differs: " + a.r.hashes[i].first;
    if (a.r.entries != b.r.entries) {
        size_t at = 0;
        while (at < a.r.entries.size() && at < b.r.entries.size() && a.r.entries[at] == b.r.entries[at]) ++at;
        std::snprintf(buf, sizeof buf, "assignment entries/cost bits differ (%zu vs %zu words, first diff word %zu)", a.r.entries.size(), b.r.entries.size(), at);
        return buf;
    }
    if (a.r.eax != b.r.eax) return "EAX differs (normalised " + PcHex(a.r.eax, 16) + " vs " + PcHex(b.r.eax, 16) + ")";
    if (a.r.ebx != b.r.ebx || a.r.esi != b.r.esi || a.r.edi != b.r.edi || a.r.ebp != b.r.ebp || a.r.espDelta != b.r.espDelta) return "callee-saved/ESP differs";
    if (a.r.csr != b.r.csr || a.r.cw != b.r.cw) return "net control-state change differs";
    if (a.r.listCap != b.r.listCap || a.r.listCount != b.r.listCount || a.r.listData != b.r.listData) return "global list state differs";
    if (a.r.liveAllocations != b.r.liveAllocations || a.r.heap.size() != b.r.heap.size()) return "allocator sequence differs";
    for (size_t i = 0; i < a.r.heap.size(); ++i)
        if (a.r.heap[i].kind != b.r.heap[i].kind || a.r.heap[i].value != b.r.heap[i].value) return "allocator call differs";
    for (U i = 0; i < as::kRankWords; ++i)
        if (a.rank[i] != b.rank[i]) { std::snprintf(buf, sizeof buf, "rank word %u differs (%u vs %u)", i, a.rank[i], b.rank[i]); return buf; }
    const U tupleBase = as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords;
    // Exclusions are limited to the words whose value is DETERMINED BY THE INSTALLED ENVIRONMENT and only when the two runs' read-back
    // environments actually differ. Each excluded word is independently validated per run (including repeats) by PcCensusEnvCheck.
    const bool cwDiffers = a.cwIn != b.cwIn;                                  // raw CW words (row 0 word 0, tuple CwRaw)
    const bool csrDiffers = a.csrIn != b.csrIn;                               // raw MXCSR (row 0 word 2), accumulated status (word 3), tuple MxcsrRaw
    const bool csrCtlDiffers = ((a.csrIn ^ b.csrIn) & 0xFFC0u) != 0;          // masked MXCSR controls (row 0 word 1)
    for (U i = 0; i < as::kCensusWords; ++i) {
        if (cwDiffers && (i == kPcCensusFpCw || i == kPcCensusTupleCw)) continue;
        if (csrDiffers && (i == kPcCensusHistRaw || i == kPcCensusHistStatus || i == kPcCensusTupleMxcsr)) continue;
        if (csrCtlDiffers && i == kPcCensusHistCtl) continue;
        // Per-run heap addresses of a mutated vtable (address-independent comparison preserved: only these three tuple words).
        if ((a.addressWords || b.addressWords) && i >= tupleBase + ntw_rank::VtableRuntime && i <= tupleBase + ntw_rank::A8Runtime) continue;
        if (a.census[i] != b.census[i]) { std::snprintf(buf, sizeof buf, "census word %u differs (%u vs %u)", i, a.census[i], b.census[i]); return buf; }
    }
    if (PcObservedReason(a) != PcObservedReason(b)) return "reason differs";
    if ((a.swOut & 0x3800) != (b.swOut & 0x3800)) return "x87 stack depth (SW.TOP) differs";
    if (a.cwOut != a.cwIn || b.cwOut != b.cwIn || ((a.csrOut ^ a.csrIn) & ~0x3Fu) || ((b.csrOut ^ b.csrIn) & ~0x3Fu)) return "net CW/MXCSR control change nonzero";
    return "";
}
// Independent per-run validation of EVERY census word that PcDiff may exclude (and the surrounding histogram/tuple invariants) against the
// installed environment and its read-back. Applied to every run: baseline, repeat, CW 0x007F, sticky, and every negative.
//   raw CW words (row 0 word 0, tuple CwRaw)       == installed CW == read-back CW (16-bit, zero-extended by the capture).
//   row 0 word 1 (controls)                        == read-back MXCSR & 0xFFC0.
//   raw MXCSR (row 0 word 2 == tuple MxcsrRaw)     : == read-back MXCSR == installed MXCSR (all 32 bits incl. seeded status bits; observed exact in
//                                                    every run of the pinned fixture set, see run JSON censusHistRawMxcsr vs csrIn).
//   row 0 word 3 (accumulated status)              == raw MXCSR & 0x3F (exactly one solve per run).
//   row 0 word 4 (count)                           == census solve count == 1; census FP-mode rows used == 1, overflow == 0;
//   rows 1..7 (all words)                          == 0; tuples used == 1, tuple occurrences == 1, tuples 1..15 (all words) == 0.
std::string PcCensusEnvCheck(const PcRun& run, const PcEnv& env) {
    if (!run.ran) return "";
    char buf[220];
    const U* c = run.census;
    if (c[2] != 1) { std::snprintf(buf, sizeof buf, "census solves %u != 1", c[2]); return buf; }
    if (c[9] != 1 || c[10] != 0) { std::snprintf(buf, sizeof buf, "FP-mode rows used/overflow %u/%u != 1/0", c[9], c[10]); return buf; }
    if (c[5] != 1 || c[6] != 0) { std::snprintf(buf, sizeof buf, "tuples used/overflow %u/%u != 1/0", c[5], c[6]); return buf; }
    if (c[kPcCensusFpCw] != env.cw || c[kPcCensusFpCw] != run.cwIn) { std::snprintf(buf, sizeof buf, "histogram raw CW 0x%X != installed 0x%X / read-back 0x%X", c[kPcCensusFpCw], env.cw, run.cwIn); return buf; }
    if (c[kPcCensusTupleCw] != env.cw || c[kPcCensusTupleCw] != run.cwIn) { std::snprintf(buf, sizeof buf, "tuple raw CW 0x%X != installed 0x%X / read-back 0x%X", c[kPcCensusTupleCw], env.cw, run.cwIn); return buf; }
    if (c[kPcCensusHistCtl] != (run.csrIn & 0xFFC0u) || c[kPcCensusHistCtl] != (env.csr & 0xFFC0u)) { std::snprintf(buf, sizeof buf, "histogram MXCSR controls 0x%X != read-back 0x%X", c[kPcCensusHistCtl], run.csrIn & 0xFFC0u); return buf; }
    const U raw = c[kPcCensusHistRaw];
    if (c[kPcCensusTupleMxcsr] != raw) { std::snprintf(buf, sizeof buf, "tuple raw MXCSR 0x%X != histogram raw MXCSR 0x%X", c[kPcCensusTupleMxcsr], raw); return buf; }
    if (raw != run.csrIn || raw != env.csr) { std::snprintf(buf, sizeof buf, "raw MXCSR 0x%X != read-back 0x%X / installed 0x%X", raw, run.csrIn, env.csr); return buf; }
    if (c[kPcCensusHistStatus] != (raw & 0x3Fu)) { std::snprintf(buf, sizeof buf, "histogram accumulated status 0x%X != raw status 0x%X", c[kPcCensusHistStatus], raw & 0x3Fu); return buf; }
    if (c[kPcCensusHistCount] != 1) { std::snprintf(buf, sizeof buf, "histogram row 0 count %u != 1", c[kPcCensusHistCount]); return buf; }
    for (U i = kPcCensusHistCount + 1; i < kPcCensusTupleBase; ++i)
        if (c[i]) { std::snprintf(buf, sizeof buf, "unused histogram word %u = 0x%X, expected 0", i, c[i]); return buf; }
    if (c[kPcCensusTupleBase + ntw_rank::Occurrences] != 1) { std::snprintf(buf, sizeof buf, "tuple 0 occurrences %u != 1", c[kPcCensusTupleBase + ntw_rank::Occurrences]); return buf; }
    for (U i = kPcCensusTupleBase + as::kCensusTupleWords; i < as::kCensusWords; ++i)
        if (c[i]) { std::snprintf(buf, sizeof buf, "unused tuple word %u = 0x%X, expected 0", i, c[i]); return buf; }
    return "";
}
bool PcRunOnce(const Case& c, U mutation, const PcEnv& env, PcRun& out) {
    Mock k; Build(c, k); MutateRank(k, mutation);
    SetUnitPredicate(c.unitFlag); ResetList(); as::Reset();
    g_cmdTickOwner = static_cast<long>(GetCurrentThreadId()); g_cmdEpochMask = kCmdRouted;
    RankScenario scenario{c, true, mutation};
    DumpResult result;
    PcSave(); PcRead();
    out.cwOrig = g_pcCwRead; out.swOrig = g_pcSwRead; out.csrOrig = g_pcCsrRead;
    PcInstall(env); PcRead();                       // environment is read back before the call; nothing else runs in between
    out.cwIn = g_pcCwRead; out.swIn = g_pcSwRead; out.csrIn = g_pcCsrRead;
    out.ran = RunScopedRank(k, scenario, result);
    PcRead();
    out.cwOut = g_pcCwRead; out.swOut = g_pcSwRead; out.csrOut = g_pcCsrRead;
    PcRestore(); PcRead();                          // every exit (fault included) restores the exact original environment
    out.cwRest = g_pcCwRead; out.csrRest = g_pcCsrRead;
    out.r = result;
    out.addressWords = mutation != 0;
    U words[as::kWords]; as::Snapshot(words);
    std::memcpy(out.rank, words + as::kRankBase, sizeof(out.rank));
    std::memcpy(out.census, words + as::kCensusBase, sizeof(out.census));
    if (out.ran && out.rank[as::RankCommits]) out.coverage = RankPermutationAndCosts(k, c);
    return out.ran;
}
void PcRecordRun(const std::string& name, const PcEnv& env, const PcRun& run) {
    char buf[1200];
    std::snprintf(buf, sizeof buf,
        "{\"case\":\"%s\",\"env\":\"%s\",\"ran\":%d,\"reason\":\"%s\",\"commits\":%u,\"refused\":%u,\"oldSolverCalls\":%u,"
        "\"entriesFnv\":\"%016llX\",\"entryWords\":%zu,\"eaxNorm\":\"%016llX\",\"cwOrig\":\"0x%04X\",\"cwIn\":\"0x%04X\",\"cwOut\":\"0x%04X\",\"cwRestored\":\"0x%04X\","
        "\"csrOrig\":\"0x%08X\",\"csrIn\":\"0x%08X\",\"csrOut\":\"0x%08X\",\"csrRestored\":\"0x%08X\",\"swIn\":\"0x%04X\",\"swOut\":\"0x%04X\","
        "\"netCwChange\":%u,\"netCsrControlChange\":%u,\"stackTopOut\":%u,\"costsMatchNative\":%d,"
        "\"censusHistCw\":\"0x%04X\",\"censusTupleCw\":\"0x%04X\",\"censusHistCtl\":\"0x%08X\",\"censusHistRawMxcsr\":\"0x%08X\",\"censusTupleRawMxcsr\":\"0x%08X\","
        "\"censusHistStatus\":\"0x%08X\",\"censusHistCount\":%u}",
        name.c_str(), env.name, run.ran, PcReasonName(PcObservedReason(run)), run.rank[as::RankCommits], run.rank[as::RankRefused],
        run.rank[as::RankOldSolverCalls], static_cast<unsigned long long>(PcEntriesHash(run.r)), run.r.entries.size(),
        static_cast<unsigned long long>(run.r.eax), run.cwOrig, run.cwIn, run.cwOut, run.cwRest, run.csrOrig, run.csrIn, run.csrOut, run.csrRest,
        run.swIn, run.swOut, static_cast<unsigned>(run.cwOut ^ run.cwIn), (run.csrOut ^ run.csrIn) & ~0x3Fu, (run.swOut >> 11) & 7u, run.coverage ? 1 : 0,
        run.census[kPcCensusFpCw], run.census[kPcCensusTupleCw], run.census[kPcCensusHistCtl], run.census[kPcCensusHistRaw], run.census[kPcCensusTupleMxcsr],
        run.census[kPcCensusHistStatus], run.census[kPcCensusHistCount]);
    g_pcRunRecs.push_back({name, env.name, buf});
}
// Runs one case under one environment and asserts harness-level facts that must hold for every environment, admitted or not.
bool PcCase(const std::string& label, const Case& c, U mutation, const PcEnv& env, PcRun& run) {
    const std::string tag = label + "|" + env.name;
    const bool ran = PcRunOnce(c, mutation, env, run);
    PcApplyInjection(label, env, run);
    PcRecordRun(label, env, run);
    PcCheck(run.cwIn == env.cw && (run.csrIn & 0xFFC0u) == (env.csr & 0xFFC0u) && (run.csrIn & 0x3Fu) == (env.csr & 0x3Fu) &&
            (run.swIn & 0x3Fu) == (env.sw & 0x3Fu) && !(run.swIn & 0x3800u),
            tag, "environment installed (fnstcw/stmxcsr/fnstsw readback)",
            "cw=" + PcHex(run.cwIn, 4) + " csr=" + PcHex(run.csrIn) + " sw=" + PcHex(run.swIn, 4));
    PcCheck(ran, tag, "chain returned without fault");
    PcCheck(run.cwOut == run.cwIn && ((run.csrOut ^ run.csrIn) & ~0x3Fu) == 0 && !run.r.csr && !run.r.cw,
            tag, "net CW/MXCSR control change is zero",
            "cw " + PcHex(run.cwIn, 4) + "->" + PcHex(run.cwOut, 4) + " csr " + PcHex(run.csrIn) + "->" + PcHex(run.csrOut));
    PcCheck(run.cwRest == run.cwOrig && run.csrRest == run.csrOrig, tag, "original FP environment restored",
            "cw " + PcHex(run.cwOrig, 4) + "->" + PcHex(run.cwRest, 4) + " csr " + PcHex(run.csrOrig) + "->" + PcHex(run.csrRest));
    PcCheck(!ran || (run.r.ebx == 0x0BADB001 && run.r.esi == 0x0BADBEE5 && run.r.edi == 0x0BADD00D && run.r.ebp == 0x0BADFACE && !run.r.espDelta),
            tag, "ABI: callee-saved registers and ESP preserved");
    const std::string censusEnv = PcCensusEnvCheck(run, env);
    PcCheck(!ran || censusEnv.empty(), tag, "census CW/MXCSR words match installed+read-back controls; histogram count/unused rows/tuples exact", censusEnv);
    return ran;
}
// Expected-admitted assertion: Reason must be `expected` (Ok = commit) and must not be Fp.
void PcExpectReason(const std::string& label, const PcEnv& env, const PcRun& run, U expected) {
    const std::string tag = label + "|" + env.name;
    const U observed = PcObservedReason(run);
    const U tupleReason = run.census[as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords + ntw_rank::AdmissionReason];
    const U tupleCw = run.census[kPcCensusTupleCw], fpCw = run.census[kPcCensusFpCw];
    PcCheck(observed == expected, tag, expected == ntw_rank::Ok ? "ADMITTED: rank commit, Reason Ok" : "post-guard Reason preserved",
            std::string("expected ") + PcReasonName(expected) + ", observed " + PcReasonName(observed) +
            " (RankReasonFp=" + std::to_string(run.rank[as::RankReasonFp]) + " commits=" + std::to_string(run.rank[as::RankCommits]) +
            " refused=" + std::to_string(run.rank[as::RankRefused]) + " oldSolverCalls=" + std::to_string(run.rank[as::RankOldSolverCalls]) + ")");
    PcCheck(!run.rank[as::RankReasonFp], tag, "no Reason Fp refusal at the CW/MXCSR guard");
    PcCheck(tupleReason == expected && run.census[2] == 1, tag, "census tuple AdmissionReason matches",
            std::string("tuple reason ") + PcReasonName(tupleReason) + " census solves " + std::to_string(run.census[2]));
    PcCheck(tupleCw == env.cw && fpCw == env.cw, tag, "census raw CW words equal installed CW", PcHex(tupleCw, 4) + "/" + PcHex(fpCw, 4));
    if (expected == ntw_rank::Ok) PcCheck(run.coverage && run.rank[as::RankCommits] == 1 && !run.rank[as::RankOldSolverCalls], tag,
                                          "commit published with costs bit-equal to native 0x5281D0 (coverage/slot/cost)");
}
// Self-checks that the differential and the CW installation can actually detect a difference.
void PcSelfChecks() {
    const PcEnv pc53 = {"cw027F-csr1F80", 0x027F, 0x1F80, 0}, pc24 = {"cw007F-csr1F80", 0x007F, 0x1F80, 0};
    for (U i = 0; i < 1024; ++i) g_pcTerms[i] = 0.1f * static_cast<float>(i % 13 + 1) + 1.0e-3f * static_cast<float>(i % 7);
    uint64_t third[2], sum87[2], sumSse[2];
    double sseVolatile = 0.0;
    for (int which = 0; which < 2; ++which) {
        const PcEnv& e = which ? pc24 : pc53;
        PcSave(); PcInstall(e); PcRead();
        const bool installed = g_pcCwRead == e.cw && (g_pcCsrRead & 0xFFC0u) == 0x1F80u;
        __asm {
            fld1
            fdiv dword ptr [g_pcThree]
            fstp qword ptr [g_pcOut]
        }
        third[which] = g_pcOut;
        __asm {
            fldz
            mov ecx, 1024
            mov esi, offset g_pcTerms
        again:
            fadd dword ptr [esi]
            add esi, 4
            dec ecx
            jnz again
            fstp qword ptr [g_pcOut]
        }
        sum87[which] = g_pcOut;
        double s = 0.0;
        for (U i = 0; i < 1024; ++i) s += static_cast<double>(g_pcTerms[i]);
        std::memcpy(&sumSse[which], &s, 8); sseVolatile = s;
        PcRestore();
        PcCheck(installed, "self|x87-probe", which ? "probe CW 0x007F installed" : "probe CW 0x027F installed");
    }
    (void)sseVolatile;
    PcCheck(third[0] == 0x3FD5555555555555ull && third[1] == 0x3FD5555560000000ull, "self|x87-1/3", "x87 1/3 differs by PC with exact expected patterns",
            PcHex(third[0], 16) + " vs " + PcHex(third[1], 16));
    PcCheck(sum87[0] != sum87[1], "self|x87-sum1024", "x87 1024-term sum differs between CW 0x027F and 0x007F (detector is live)",
            PcHex(sum87[0], 16) + " vs " + PcHex(sum87[1], 16));
    PcCheck(sumSse[0] == sumSse[1] && sumSse[0] == sum87[0], "self|sse-sum1024", "compiled double sum is CW-independent and equals x87@PC53",
            PcHex(sumSse[0], 16) + " / " + PcHex(sumSse[1], 16) + " / x87 " + PcHex(sum87[0], 16));
    // Comparator sensitivity on a synthetic pair.
    PcRun base; base.ran = true; base.r.entries = {1, 2, 0x3F800000u}; base.r.hashes = {{"x", 1}};
    base.rank[as::RankCommits] = 1; base.census[5] = 1; base.cwIn = base.cwOut = 0x027F; base.csrIn = base.csrOut = 0x1F80;
    PcRun copy = base;
    PcCheck(PcDiff(base, copy).empty(), "self|diff", "comparator accepts identical runs");
    copy = base; copy.r.entries[2] ^= 1u;
    PcCheck(!PcDiff(base, copy).empty(), "self|diff", "comparator detects 1-ulp cost bit flip");
    copy = base; copy.rank[as::RankPairCostCalls] = 1;
    PcCheck(!PcDiff(base, copy).empty(), "self|diff", "comparator detects rank-row change");
    copy = base; copy.census[5] = 2;
    PcCheck(!PcDiff(base, copy).empty(), "self|diff", "comparator detects census change");
    copy = base; copy.r.eax = 7;
    PcCheck(!PcDiff(base, copy).empty(), "self|diff", "comparator detects EAX change");
    copy = base; copy.cwOut = 0x007F;
    PcCheck(!PcDiff(base, copy).empty(), "self|diff", "comparator detects net CW change");
    copy = base; copy.census[kPcCensusTupleCw] = 0x027F; copy.census[kPcCensusFpCw] = 0x027F;
    PcRun other = base; other.census[kPcCensusTupleCw] = 0x007F; other.census[kPcCensusFpCw] = 0x007F;
    PcCheck(!PcDiff(copy, other).empty(), "self|diff", "comparator flags differing raw-CW census words when the installed CWs are the SAME (repeat/determinism)");
    other.cwIn = other.cwOut = 0x007F;
    PcCheck(PcDiff(copy, other).empty(), "self|diff", "comparator excludes the two raw-CW census words only when the installed CWs differ");
    copy.census[kPcCensusHistCount] = 2;
    PcCheck(!PcDiff(copy, other).empty(), "self|diff", "comparator still detects a histogram count change when the installed CWs differ");
    copy = base; copy.cwIn = copy.cwOut = 0x027F; other = copy; other.cwIn = other.cwOut = 0x007F;
    copy.census[as::kCensusHeaderWords + 3 * as::kCensusFpWords + 1] = 1;
    PcCheck(!PcDiff(copy, other).empty(), "self|diff", "comparator detects a nonzero unused histogram row when the installed CWs differ");
    copy = base; other = base; copy.census[kPcCensusTupleMxcsr] = 0x1FBF; copy.census[kPcCensusHistRaw] = 0x1FBF; copy.census[kPcCensusHistStatus] = 0x3F;
    PcCheck(!PcDiff(copy, other).empty(), "self|diff", "comparator flags differing raw MXCSR census words when the installed MXCSRs are the SAME");
    copy.csrIn = copy.csrOut = 0x1FBF;
    PcCheck(PcDiff(copy, other).empty(), "self|diff", "comparator excludes raw MXCSR/status census words only when the installed MXCSRs differ");
    copy.census[kPcCensusHistCount] = 2;
    PcCheck(!PcDiff(copy, other).empty(), "self|diff", "comparator still detects a histogram count change when the installed MXCSRs differ");
    copy = base; copy.swOut = 0x0020; other = base; other.swOut = 0x0000;
    PcCheck(PcDiff(copy, other).empty(), "self|diff", "sticky x87 status alone is not a failure");
}
// Real-run sensitivity of the per-run census validation: corrupt copies of REAL admitted runs, in the fields PcDiff excludes, and require
// detection. The common-mode cases corrupt BOTH runs of a pair identically, so the pairwise comparison is blind by construction and only
// the independent validation can catch them (this is the property a missed-exclusion oracle lacks).
void PcCensusSensitivityChecks(const std::string& f, const PcEnv& e53, const PcEnv& e24, const PcEnv& s53e, const PcEnv& s24e,
                               const PcRun& base, const PcRun& repeat, const PcRun& pc24Run, const PcRun& s53, const PcRun& s24) {
    const std::string tag = "self|census-perturb|" + f;
    PcCheck(PcCensusEnvCheck(base, e53).empty() && PcCensusEnvCheck(repeat, e53).empty() && PcCensusEnvCheck(pc24Run, e24).empty() &&
            PcCensusEnvCheck(s53, s53e).empty() && PcCensusEnvCheck(s24, s24e).empty(),
            tag, "unperturbed real runs pass the census validation (control)", PcCensusEnvCheck(repeat, e53));
    auto mutate = [](const PcRun& r, std::initializer_list<std::pair<U, U>> sets) { PcRun m = r; for (auto& s : sets) m.census[s.first] = s.second; return m; };
    auto xorWord = [](const PcRun& r, U word, U mask) { PcRun m = r; m.census[word] ^= mask; return m; };
    // Single-run corruptions of excluded fields (validation alone must flag them).
    PcRun m = mutate(repeat, {{kPcCensusFpCw, 0x037F}});
    PcCheck(!PcCensusEnvCheck(m, e53).empty(), tag, "repeat run: corrupt histogram raw CW detected");
    m = mutate(repeat, {{kPcCensusTupleCw, 0x037F}});
    PcCheck(!PcCensusEnvCheck(m, e53).empty(), tag, "repeat run: corrupt tuple raw CW detected");
    // Common-mode corruptions: both runs of the pair corrupted identically, pairwise equal, validation must still flag them.
    auto common = [&](const char* what, const PcRun& a, const PcEnv& ea, const PcRun& b, const PcEnv& eb, auto&& corrupt) {
        PcRun ma = corrupt(a), mb = corrupt(b);
        PcCheck(PcDiff(ma, mb).empty(), tag, (std::string(what) + ": pairwise comparison alone is blind (control)").c_str(), PcDiff(ma, mb));
        PcCheck(!PcCensusEnvCheck(ma, ea).empty() && !PcCensusEnvCheck(mb, eb).empty(), tag, (std::string(what) + ": per-run validation detects both").c_str(),
                PcCensusEnvCheck(ma, ea));
    };
    common("sticky raw MXCSR (tuple) control bit", s53, s53e, s24, s24e, [&](const PcRun& r) { return xorWord(r, kPcCensusTupleMxcsr, 0x2000u); });
    common("sticky raw MXCSR (histogram) control bit", s53, s53e, s24, s24e, [&](const PcRun& r) { return xorWord(r, kPcCensusHistRaw, 0x2000u); });
    common("sticky raw MXCSR seeded status bit cleared (tuple)", s53, s53e, s24, s24e,
           [&](const PcRun& r) { return mutate(r, {{kPcCensusTupleMxcsr, r.census[kPcCensusTupleMxcsr] & ~0x1u}}); });
    common("sticky histogram count (word 68)", s53, s53e, s24, s24e, [&](const PcRun& r) { return mutate(r, {{kPcCensusHistCount, r.census[kPcCensusHistCount] + 1}}); });
    common("sticky unused histogram row", s53, s53e, s24, s24e, [&](const PcRun& r) { return mutate(r, {{as::kCensusHeaderWords + 3 * as::kCensusFpWords + 1, 0x1F80}}); });
    common("clean/repeat histogram count (word 68)", base, e53, repeat, e53, [&](const PcRun& r) { return mutate(r, {{kPcCensusHistCount, 2}}); });
    common("clean/repeat unused histogram row", base, e53, repeat, e53, [&](const PcRun& r) { return mutate(r, {{as::kCensusHeaderWords + 5 * as::kCensusFpWords + 4, 3}}); });
    common("clean/repeat raw MXCSR status extra", base, e53, repeat, e53, [&](const PcRun& r) { return mutate(r, {{kPcCensusHistStatus, 0x20}}); });
}
struct PcFixture { std::string name; Case c; U mutation; as::Mode mode; U expected; bool sticky; };
Case PcRandomCase(const char* name, U n, U seed, float scale, float offset, float spacing, U files) {
    Case c = HandCase(name, std::vector<uint8_t>(n, kNormal), 0, 1, -1, 1);
    Rng rng{seed};
    const uint16_t a0 = static_cast<uint16_t>(rng.next());
    for (U i = 0; i < n; ++i) {
        c.x[i] = offset + scale * 40.0f * rng.unit();
        c.z[i] = offset + scale * 12.0f * rng.unit();
        c.ang[i] = static_cast<uint16_t>(rng.next());
        c.sx[i] = offset + scale * spacing * (static_cast<float>(i % files) - 0.5f * static_cast<float>(files - 1));
        c.sz[i] = offset - scale * spacing * static_cast<float>(i / files);
        c.sang[i] = a0;
    }
    return c;
}
int RunRankFpPcAdmission(const char* jsonPath) {
    g_pcRecs.clear(); g_pcRunRecs.clear(); g_pcFailures = 0;
    using ntw_rank::Ok;
    PcSelfChecks();
    // ---- fixtures where a PC-sensitive (x87) accumulation would differ: irrational spacings, many terms, ulp-scale offsets.
    std::vector<PcFixture> fixtures;
    auto add = [&](const char* name, Case c, U mutation, as::Mode mode, U expected, bool sticky = false) {
        fixtures.push_back({name, std::move(c), mutation, mode, expected, sticky});
    };
    add("rank-typical-hand32", HandCase("pc-typical32", std::vector<uint8_t>(32, kNormal), 0, 1, -1, 1), 0, as::ModeRank, Ok, true);
    add("rank-jitter32", PcRandomCase("pc-jitter32", 32, 0x20261201u, 1.0f, 0.0f, 1.1f, 8), 0, as::ModeRank, Ok, true);
    add("rank-jitter100", PcRandomCase("pc-jitter100", 100, 0x1BADB002u, 1.0f, 0.0f, 0.93f, 10), 0, as::ModeRank, Ok);
    add("rank-capacity800-jitter", PcRandomCase("pc-jitter800", 800, 0x0DEC0DEu, 1.0f, 0.0f, 0.8123f, 40), 0, as::ModeRank, Ok);
    add("rank-ulp-offset-262144", PcRandomCase("pc-ulp18", 64, 0x5EED0001u, 1.0f, 262144.0f, 0.7f, 8), 0, as::ModeRank, Ok);
    add("rank-ulp-offset-1000003", PcRandomCase("pc-ulp1e6", 64, 0x5EED0002u, 1.0f, 1000003.0f, 0.9f, 8), 0, as::ModeRank, Ok);
    add("rank-small-scale-1e-3", PcRandomCase("pc-small", 48, 0x5EED0003u, 1.0e-3f, 0.0f, 1.3f, 8), 0, as::ModeRank, Ok);
    add("rank-anchored-prefix", HandCase("pc-anchored", {kAnchored, kNormal, kNormal, kNormal}, 0, 1, 2, 1), 0, as::ModeRank, Ok);
    add("rank-officer-posthook", HandCase("pc-officer", {kOfficer, kNormal, kNormal, kNormal}, 0, 1, -1, 0), 0, as::ModeRank, Ok);
    {   // Admitted past the FP guard, then vetoed by the cost check: Reason must stay Cost, not Fp.
        Case veto = HandCase("pc-noisy-z-veto", std::vector<uint8_t>(4, kNormal), 0, 1, -1, 1);
        for (U i = 0; i < 4; ++i) { veto.x[i] = 0.01f * static_cast<float>(4 - i); veto.z[i] = static_cast<float>(i * 10); veto.sx[i] = 0.0f; veto.sz[i] = veto.z[i]; }
        add("rank-noisy-z-cost-veto", veto, 0, as::ModeRank, ntw_rank::Cost);
    }
    add("rank-unknown-role-refusal", HandCase("pc-role", std::vector<uint8_t>(4, kNormal), 0, 1, -1, 1), 2, as::ModeRank, ntw_rank::Role);
    {
        Case amb = HandCase("pc-ambiguous-men", std::vector<uint8_t>(4, kNormal), 0, 1, -1, 1);
        amb.x[1] = amb.x[0]; amb.z[1] = amb.z[0];
        add("rank-ambiguous-men-refusal", amb, 0, as::ModeRank, ntw_rank::Geometry);
    }
    {
        Case limitedAnchored = HandCase("pc-limited-anchored", {kAnchored, kNormal, kNormal, kNormal}, 0, 0, 2, 1);
        limitedAnchored.flagParam = 0x12345600u;
        add("limited-anchored-selected", limitedAnchored, 0, as::ModeRankLimited, Ok, true);
        Case limitedOfficer = HandCase("pc-limited-officer", {kOfficer, kNormal, kNormal, kNormal}, 0, 0, -1, 0);
        limitedOfficer.flagParam = 0x12345600u;
        add("limited-officer", limitedOfficer, 0, as::ModeRankLimited, Ok);
        Case limitedJitter = PcRandomCase("pc-limited-jitter16", 16, 0x20261202u, 1.0f, 0.0f, 1.05f, 4);
        limitedJitter.flagParam = 0x12345600u;
        add("limited-jitter16", limitedJitter, 0, as::ModeRankLimited, Ok);
    }
    const PcEnv pc53 = {"cw027F-csr1F80", 0x027F, 0x1F80, 0}, pc24 = {"cw007F-csr1F80", 0x007F, 0x1F80, 0};
    const PcEnv pc53Sticky = {"cw027F-csr1FBF-sw3F", 0x027F, 0x1FBF, 0x3F}, pc24Sticky = {"cw007F-csr1FBF-sw3F", 0x007F, 0x1FBF, 0x3F};
    bool sensitivityDone = false;   // real-run census perturbation self-checks run once, on the first sticky fixture
    for (as::Mode mode : {as::ModeRank, as::ModeRankLimited}) {
        auto binding = CommandBinding(mode, false);
        binding.tickOwner = &g_cmdTickOwner; binding.epochMask = &g_cmdEpochMask; binding.routedMask = kCmdRouted;
        binding.admissionCensus = 1;
        if (!as::Start(binding)) { PcCheck(false, "setup", "as::Start refused", mode == as::ModeRank ? "rank" : "rank-limited"); continue; }
        for (const PcFixture& f : fixtures) {
            if (f.mode != mode) continue;
            PcRun base, repeat, pc24Run;
            const bool a = PcCase(f.name, f.c, f.mutation, pc53, base);
            const bool r = PcCase(f.name + "#repeat", f.c, f.mutation, pc53, repeat);
            const bool b = PcCase(f.name, f.c, f.mutation, pc24, pc24Run);
            // Calibrate: the CW 0x027F baseline must itself be admitted/expected and reproducible before CW 0x007F is judged against it.
            PcExpectReason(f.name, pc53, base, f.expected);
            PcCheck(a && r && PcDiff(base, repeat).empty(), f.name + "|control 027F vs 027F", "baseline is reproducible (harness determinism)", PcDiff(base, repeat));
            // The new contract: CW 0x007F is admitted exactly like CW 0x027F.
            PcExpectReason(f.name, pc24, pc24Run, f.expected);
            PcCheck(a && b && PcDiff(base, pc24Run).empty(), f.name + "|027F vs 007F", "bit-identical entries/costs/EAX/Reason/rank+census words/net FP change", PcDiff(base, pc24Run));
            if (f.sticky) {
                PcRun s53, s24;
                PcCase(f.name, f.c, f.mutation, pc53Sticky, s53); PcCase(f.name, f.c, f.mutation, pc24Sticky, s24);
                PcExpectReason(f.name, pc53Sticky, s53, f.expected); PcExpectReason(f.name, pc24Sticky, s24, f.expected);
                PcCheck(PcDiff(s53, s24).empty(), f.name + "|sticky 027F vs 007F", "sticky-flag-seeded environments: identical outputs", PcDiff(s53, s24));
                PcCheck(PcDiff(base, s53).empty(), f.name + "|sticky vs clean 027F", "sticky seeds do not change admitted outputs", PcDiff(base, s53));
                if (!sensitivityDone) { sensitivityDone = true; PcCensusSensitivityChecks(f.name, pc53, pc24, pc53Sticky, pc24Sticky, base, repeat, pc24Run, s53, s24); }
            }
        }
        // ---- negatives: nothing but the two allowed control words (with MXCSR control 0x1F80) may pass the guard.
        const PcFixture* negFixture = nullptr;
        for (const PcFixture& f : fixtures) if (f.mode == mode && f.expected == Ok && !negFixture) negFixture = &f;
        std::vector<PcEnv> negatives;
        static char names[96][40]; U nameIndex = 0;
        auto addNeg = [&](uint16_t cw, U csr) {
            std::snprintf(names[nameIndex], sizeof names[0], "NEG-cw%04X-csr%04X", cw, csr);
            negatives.push_back({names[nameIndex++], cw, csr, 0});
        };
        const uint16_t badCw[] = {0x027E, 0x007E, 0x027B, 0x027D, 0x0277, 0x026F, 0x025F, 0x0A7F, 0x067F, 0x0E7F, 0x047F, 0x087F, 0x0C7F,
                                  0x0B7F, 0x077F, 0x037F, 0x017F, 0x127F, 0x107F};
        const U badCsr[] = {0x3F80, 0x5F80, 0x7F80, 0x9F80, 0x1FC0, 0xDFC0, 0x1F00, 0x1E80};
        if (mode == as::ModeRank) {
            for (uint16_t cw : badCw) addNeg(cw, 0x1F80);
            for (U csr : badCsr) { addNeg(0x027F, csr); addNeg(0x007F, csr); }
        } else {
            for (uint16_t cw : {0x027E, 0x0A7F, 0x047F, 0x037F, 0x017F, 0x007E}) addNeg(cw, 0x1F80);
            for (U csr : {0x3F80u, 0x9F80u, 0x1FC0u}) { addNeg(0x027F, csr); addNeg(0x007F, csr); }
        }
        if (negFixture) for (const PcEnv& env : negatives) {
            PcRun run;
            PcCase(negFixture->name, negFixture->c, negFixture->mutation, env, run);
            const std::string tag = negFixture->name + "|" + env.name;
            const U tupleCw = run.census[kPcCensusTupleCw];
            const U tupleCsr = run.census[as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords + ntw_rank::MxcsrRaw];
            PcCheck(PcObservedReason(run) == ntw_rank::Fp && run.rank[as::RankReasonFp] == 1 && !run.rank[as::RankCommits] &&
                    run.rank[as::RankRefused] == 1 && run.rank[as::RankOldSolverCalls] == 1, tag, "NEGATIVE refused with Reason Fp (native solver runs once)",
                    std::string("observed ") + PcReasonName(PcObservedReason(run)) + " commits=" + std::to_string(run.rank[as::RankCommits]));
            PcCheck(run.census[as::kCensusHeaderWords + as::kCensusFpModes * as::kCensusFpWords + ntw_rank::AdmissionReason] == ntw_rank::Fp &&
                    tupleCw == env.cw && tupleCsr == env.csr, tag, "census tuple records Reason Fp with the raw CW/MXCSR",
                    PcHex(tupleCw, 4) + "/" + PcHex(tupleCsr));
        }
        as::Stop();
    }
    int allowed = 0;
    for (const auto& rec : g_pcRecs) allowed += rec.ok;
    std::printf("fp-pc admission oracle: assertions=%zu passed=%d failed=%d fixtures=%zu runs=%zu\n", g_pcRecs.size(), allowed, g_pcFailures, fixtures.size(), g_pcRunRecs.size());
    if (!g_pcInject.empty()) std::printf("fp-pc perturbation '%s': corrupted census of %d real run(s); a detecting oracle exits non-zero\n", g_pcInject.c_str(), g_pcInjectApplied);
    if (jsonPath && *jsonPath) {
        if (FILE* f = std::fopen(jsonPath, "wb")) {
            auto esc = [](const std::string& s) { std::string o; for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; if (static_cast<unsigned char>(ch) >= 0x20) o += ch; } return o; };
            std::fprintf(f, "{\"assertions\":%zu,\"failed\":%d,\"fixtures\":[", g_pcRecs.size(), g_pcFailures);
            for (size_t i = 0; i < fixtures.size(); ++i)
                std::fprintf(f, "%s{\"name\":\"%s\",\"mode\":\"%s\",\"members\":%u,\"expectedReason\":\"%s\"}", i ? "," : "", esc(fixtures[i].name).c_str(),
                             fixtures[i].mode == as::ModeRank ? "rank" : "rank-limited", fixtures[i].c.n, PcReasonName(fixtures[i].expected));
            std::fprintf(f, "],\"runs\":[");
            for (size_t i = 0; i < g_pcRunRecs.size(); ++i) std::fprintf(f, "%s%s", i ? "," : "", g_pcRunRecs[i].json.c_str());
            std::fprintf(f, "],\"results\":[");
            for (size_t i = 0; i < g_pcRecs.size(); ++i)
                std::fprintf(f, "%s{\"case\":\"%s\",\"assertion\":\"%s\",\"ok\":%s,\"detail\":\"%s\"}", i ? "," : "", esc(g_pcRecs[i].name).c_str(),
                             esc(g_pcRecs[i].assertion).c_str(), g_pcRecs[i].ok ? "true" : "false", esc(g_pcRecs[i].detail).c_str());
            std::fprintf(f, "]}\n");
            std::fclose(f);
        } else { std::fprintf(stderr, "cannot write %s\n", jsonPath); ++g_pcFailures; }
    }
    return g_pcFailures ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    std::string image, tablePath;
    int cases = 300;
    U seed = 1;
    U overbound = 0;                       // 0: kMaxM + 100; a value reproduces an older case list (the size of the two 'm > kMaxM' cases)
    bool rankOnly = false, rankRecovery = false, rankCensus = false, rankFpPc = false;
    std::string fpPcJson;
    for (int i = 1; i + 1 < argc; i += 2) {
        std::string a = argv[i];
        if (a == "--image") image = argv[i + 1];
        else if (a == "--table") tablePath = argv[i + 1];
        else if (a == "--cases") cases = std::atoi(argv[i + 1]);
        else if (a == "--seed") seed = (U)std::strtoul(argv[i + 1], nullptr, 10);
        else if (a == "--skip-cache-overlay") g_skipCacheOverlay = std::atoi(argv[i + 1]) != 0;
        else if (a == "--overbound") overbound = (U)std::strtoul(argv[i + 1], nullptr, 10);
        else if (a == "--rank-only") rankOnly = std::atoi(argv[i + 1]) != 0;
        else if (a == "--rank-recovery") rankRecovery = std::atoi(argv[i + 1]) != 0;
        else if (a == "--rank-census") rankCensus = std::atoi(argv[i + 1]) != 0;
        else if (a == "--rank-fp-pc") rankFpPc = std::atoi(argv[i + 1]) != 0;
        else if (a == "--fp-pc-json") fpPcJson = argv[i + 1];
        else if (a == "--fp-pc-perturb") g_pcInject = argv[i + 1];   // default off: census fault injection (see PcApplyInjection)
    }
    std::vector<uint8_t> file, table;
    if (image.empty() || tablePath.empty() || !ReadAll(image, file) || !ReadAll(tablePath, table)) {
        std::fprintf(stderr, "usage: --image <stock Napoleon.exe> --table angle-table.bin [--cases N] [--seed S] [--overbound N] [--skip-cache-overlay 1]\n");
        return 2;
    }
    if (Sha256(file.data(), file.size()) != kImageSha) { std::fprintf(stderr, "image SHA-256 mismatch\n"); return 2; }
    if (table.size() != 65536 * 8 || Sha256(table.data(), table.size()) != kTableSha) { std::fprintf(stderr, "angle table mismatch\n"); return 2; }
    if (!MapImage(file, table)) return 2;
    if (!RefuseUnknownCacheWrapper()) return 2;
    if (rankFpPc) return RunRankFpPcAdmission(fpPcJson.c_str());
    if (rankCensus) return RunRankCensus();
    if (rankRecovery) return RunRankRecovery();
    if (rankOnly) return RunRankCases();

    // case list: a size/flag/layout/mod matrix (including m > kMaxM) plus random cases
    Rng rng{seed ? seed : 1};
    std::vector<Case> all;
    U idx = 0;
    static const U sizes[] = {2, 3, 4, 5, 8, 17, 33, 64, 129, 257, 404, ntw_solver::kMaxM, ntw_solver::kMaxM + 1};
    for (U n : sizes)
        for (int flag = 0; flag <= 1; ++flag)
            for (int layout : {-1, 0, -3})
                for (int mod : {0, 1}) all.push_back(MakeCase(rng, idx++, n, flag, layout, mod));
    for (int flag = 0; flag <= 1; ++flag) all.push_back(MakeCase(rng, idx++, overbound ? overbound : ntw_solver::kMaxM + 100, flag, -1, 0));    // m > kMaxM: kernel fallback
    for (int i = 0; i < cases; ++i) all.push_back(MakeCase(rng, idx++, 0, -1, -2, -1));
    // Hand-built permanent cases (appended after the random ones, so the seeded stream above is unchanged). The expectation is the behaviour of the
    // ORIGINAL code, pinned from disassembly: 0x5373F0 calls the trampoline at 0x53765A only when men remain unpushed after its first pass
    // (0x537613), the trampoline suppresses iff the call came from 0x18F0A00's return address AND the pre-step flag [ebp-8] == 1, and the post-step
    // 0x18F1200 runs iff the pre-step returned 1 and makes its direct 0x18F12AA solver call only when unpushed rows remain.
    std::vector<Named> named(all.size(), Named{-9, 0, 0, 0, nullptr});
    auto addHand = [&](Case c, Named e) { all.push_back(std::move(c)); named.push_back(e); };
    const uint8_t A = kAnchored, N = kNormal, O = kOfficer;
    addHand(HandCase("n2-all-anchored-pre1-no-trampoline", {O, A}, 0, 1, -1, 0), {1, 0, 0, 0, "every man pushed by the first pass: 0x5373F0 never calls the trampoline (0x537613) and the post-step 0x18F1200 finds no unpushed rows (`cmp edi, [ebp-1C]; jae 0x18F12AF`), so 0x502770 is never entered although the pre-step returned 1 (the case that broke the pre-step-based expectation)"});
    addHand(HandCase("n3-one-anchored-pre1-suppressed", {O, N, N}, 0, 1, -1, 0), {1, 1, 0, 1, "men left unpushed: trampoline entered, suppressed by the pre-step flag, post-step solves"});
    addHand(HandCase("n4-unit-predicate-pre1-suppressed", {O, N, N, N}, 1, 1, -1, 0), {1, 1, 0, 1, "unit predicate set: first pass skipped, trampoline entered and suppressed"});
    addHand(HandCase("n3-layout-vtable-broken-pre0-forwarded", {O, N, N}, 0, 1, -1, 1), {0, 0, 1, 0, "pre-step returns 0: trampoline forwards to 0x502770, no post-step"});
    addHand(HandCase("n3-layout-index-forwarded", {O, N, N}, 0, 1, 1, 0), {-1, 0, 1, 0, "layout index >= 0: pre-step not run, flag byte 0: forwarded"});

    // twin A: the ORIGINAL 0x18F0A00 once per case, plus the native pre-step probe
    std::vector<NativeRun> nat(all.size());
    int failures = QueuePackCases();
    if (!InstallHooks(true)) { std::fprintf(stderr, "original trampoline 0x18F0D00 / solver 0x502770 do not have the pinned bytes\n"); return 2; }
    for (size_t i = 0; i < all.size(); ++i) {
        const Case& c = all[i];
        NativeRun& n = nat[i];
        if (c.layoutIndex == -1) {
            int pre = 0; n.preOk = ProbePrestep(c, &pre); n.pre = n.preOk ? pre : -1;
            if (!n.preOk) { ++failures; std::fprintf(stderr, "FAIL pre-step probe faulted: %s\n", c.label.c_str()); n.r.faulted = true; continue; }
        }
        Mock k; Build(c, k);
        SetUnitPredicate(c.unitFlag);
        ResetList();
        g_nativeSuppress = 0; g_nativeForward = 0; g_nativeSolverEntries = 0;
        const bool ranNative = RunStub(NativeAddress(0x18F0A00), k, c, n.r);
        n.sup = g_nativeSuppress; n.fwd = g_nativeForward; n.solverEntries = g_nativeSolverEntries;
        if (!ranNative) { ++failures; std::fprintf(stderr, "FAIL native twin faulted: %s\n", c.label.c_str()); }
    }
    if (!InstallHooks(false)) return 2;
    for (size_t i = 0; i < all.size(); ++i) {
        if (!named[i].why) continue;
        const NativeRun& n = nat[i];
        const U direct = n.solverEntries - n.fwd;
        if (n.r.faulted || n.pre != named[i].pre || (int)n.sup != named[i].suppress || (int)n.fwd != named[i].forward || (int)direct != named[i].direct) {
            ++failures;
            std::fprintf(stderr, "FAIL %s: native twin pre %d suppress %u forward %u direct %u, expected pre %d suppress %d forward %d direct %d (%s)\n", all[i].label.c_str(), n.pre, n.sup, n.fwd, direct,
                         named[i].pre, named[i].suppress, named[i].forward, named[i].direct, named[i].why);
        }
    }
    int expectedSuppress = 0, expectedForward = 0, pre1NoTrampoline = 0, pre1 = 0;
    for (size_t i = 0; i < nat.size(); ++i) {
        const NativeRun& n = nat[i];
        expectedSuppress += n.sup; expectedForward += n.fwd;
        if (n.pre == 1) {
            ++pre1;
            if (!n.sup && !n.fwd) {
                ++pre1NoTrampoline;
                U anchored = 0;
                for (uint8_t cl : all[i].cls) anchored += cl != kNormal;
                std::printf("  pre-step 1 without a trampoline entry: %s (men %u, anchored/officer %u): every man was pushed by 0x5373F0's first pass, so 0x537613 (`cmp eax, edx; jbe 0x537779`) skips the call at 0x53765A\n", all[i].label.c_str(), all[i].n, anchored);
            }
        }
    }

    for (int pass = 0; pass < 6; ++pass) {
        const as::Mode mode = pass % 3 == 0 ? as::ModeForward : pass % 3 == 1 ? as::ModeMemo : as::ModeShadow;
        const bool wired = pass >= 3;   // passes 0-2: sink null (no QPC path); 3-5: sink wired
        U sinkTotal = 0;
        as::Binding b = {static_cast<U>(g_delta), mode, g_clones.entries[KNTWR_CLONE_SOLVER_18F0A00],
                         g_clones.entries[KNTWR_CLONE_SOLVER_5373F0], wired ? &LimitedSink : nullptr};
        if (!as::Start(b)) { std::fprintf(stderr, "kntwr_army_solver::Start refused (%s)\n", ModeName(mode)); return 2; }
        Stats st;
        for (size_t i = 0; i < all.size(); ++i) {
            const Case& c = all[i];
            if (nat[i].r.faulted) continue;
            ++st.cases;
            Mock k; Build(c, k);
            SetUnitPredicate(c.unitFlag);
            ResetList();
            as::Reset();
            g_sinkCalls = 0;
            DumpResult r;
            ++st.runs;
            if (!RunStub(g_bindings[KNTWR_BIND_SOLVER_ASSIGN], k, c, r)) { ++st.failures; std::fprintf(stderr, "FAIL [%s] chain faulted: %s\n", ModeName(mode), c.label.c_str()); continue; }
            std::string why = Diff(nat[i].r, r);
            U w[as::kWords];
            as::Snapshot(w);
            if (why.empty()) { std::string cw; if (!CheckCounters(c, mode, nat[i], w, cw, st)) why = "counters: " + cw; }
            // The sink fires exactly once per eligible limited native call and never when unwired; Diff above proves output/order/EAX equal the native twin either way.
            if (why.empty() && g_sinkCalls != (wired ? w[as::Flag0Native] : 0u)) why = "limited sink call count disagrees with flag0 solves";
            sinkTotal += g_sinkCalls;
            if (!why.empty()) { ++st.failures; std::fprintf(stderr, "FAIL [%s] %s: %s\n", ModeName(mode), c.label.c_str(), why.c_str()); }
        }
        as::Stop();
        std::printf("%-7s sink=%s: cases=%d failures=%d suppressed=%d forwarded=%d direct_18f12aa=%d solves flag1=%d flag0=%d kernel=%d shadow_compares=%d fallbacks=%d sink_calls=%u\n",
                    ModeName(mode), wired ? "wired" : "null", st.cases, st.failures, st.suppressed, st.forwarded, st.direct, st.flag1, st.flag0, st.kernel, st.shadowCompares, st.fallbacks, sinkTotal);
        failures += st.failures;
        if (st.suppressed != expectedSuppress || st.forwarded != expectedForward) {
            ++failures;
            std::fprintf(stderr, "FAIL [%s] total shim exits (suppressed %d, forwarded %d) != original trampoline exits (suppressed %d, forwarded %d)\n", ModeName(mode), st.suppressed, st.forwarded, expectedSuppress, expectedForward);
        }
        if (mode != as::ModeForward && st.fallbacks == 0 && (!overbound || overbound > ntw_solver::kMaxM)) { ++failures; std::fprintf(stderr, "FAIL [%s] no too_large fallback was exercised (n=kMaxM+100 case)\n", ModeName(mode)); }
        if (mode == as::ModeMemo && st.kernel == 0) { ++failures; std::fprintf(stderr, "FAIL memo never reached the kernel (oracle would be vacuous)\n"); }
        if (mode == as::ModeShadow && st.shadowCompares == 0) { ++failures; std::fprintf(stderr, "FAIL shadow never compared a solve\n"); }
        if (st.suppressed == 0 || st.forwarded == 0 || st.direct == 0) { ++failures; std::fprintf(stderr, "FAIL [%s] suppression/forward/direct paths not all exercised\n", ModeName(mode)); }
        if (sinkTotal != (wired ? static_cast<U>(st.flag0) : 0u)) { ++failures; std::fprintf(stderr, "FAIL [%s] limited sink calls %u != %s\n", ModeName(mode), sinkTotal, wired ? "eligible limited solves" : "0 (sink unwired)"); }
    }
    std::printf("original trampoline 0x18F0D00 in the native twin: %d suppress exits, %d forward exits over %zu cases; pre-step returned 1 in %d cases, %d of them never entered the trampoline; image delta %#llx\n",
                expectedSuppress, expectedForward, all.size(), pre1, pre1NoTrampoline, (unsigned long long)g_delta);
    failures += RunCacheCases();
    failures += RunCommandCases(all);
    std::printf("army solver chain oracle: failures=%d\n", failures);
    return failures ? 1 : 0;
}
