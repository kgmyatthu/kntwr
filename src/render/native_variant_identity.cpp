#include "native_variant_identity.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include <string.h>
#include "../core/kntwr_entry_patch.h"

namespace kntwr_variant_identity {

Limits GetLimits(Mode mode) {
    return mode == Mode::large
        ? Limits{0x0FFFu, 0x000FFFFFu, kInvalidHandle}
        : Limits{0xFFFFu, 0x0000FFFFu, kInvalidHandle};
}

bool Encode(Mode mode, Parts parts, U* handle) {
    if (!handle || (mode != Mode::stock && mode != Mode::large)) return false;
    const Limits limits = GetLimits(mode);
    if (parts.selector > limits.max_selector || parts.record > limits.max_record) return false;
    const U shift = mode == Mode::large ? 12u : 16u;
    const U encoded = (parts.record << shift) | parts.selector;
    if (encoded == limits.invalid_handle) return false;
    *handle = encoded;
    return true;
}

Parts Decode(Mode mode, U handle) {
    const U shift = mode == Mode::large ? 12u : 16u;
    const U mask = (1u << shift) - 1u;
    return Parts{handle & mask, handle >> shift};
}

bool IsValid(Mode mode, U handle) {
    return (mode == Mode::stock || mode == Mode::large) && handle != kInvalidHandle;
}

MintResult MintAppend(Mode mode, U selector, U record_count) {
    MintResult result{kInvalidHandle, record_count, false};
    U handle = 0;
    if (!Encode(mode, Parts{selector, record_count}, &handle)) return result;
    result.handle = handle;
    result.ok = true;
    return result;
}

MintResult MintDedup(Mode mode, U selector, U found_index) {
    return MintAppend(mode, selector, found_index);
}

bool Resolve(Mode mode, U handle, U record_base, U record_count, U* record_address) {
    if (!record_address || !IsValid(mode, handle)) return false;
    const Parts parts = Decode(mode, handle);
    if (parts.record >= record_count || parts.record > (0xFFFFFFFFu - record_base) / 16u) return false;
    *record_address = record_base + parts.record * 16u;
    return true;
}

namespace {

constexpr U kStockBase = 0x400000;
constexpr U kFailureDetail = 0xCA160004u;
constexpr U kMaximumSites = 32;

enum class Target : U { none, appendFirst, appendSecond, pack, split };
struct SiteDef {
    U va;
    unsigned char length;
    Target target;
    unsigned char stock[9];
    unsigned char patched[9];
    bool largeOnly;
};
struct Site { U address; const SiteDef* def; DWORD protection; };

void __stdcall AdmitAppend(U count, U selector);
void AppendFirst();
void AppendSecond();
U __stdcall PackHook(uint16_t selector, U record);
void __stdcall SplitHook(U handle, uint16_t* selector, U* record);

#define B5(...) {__VA_ARGS__}
// Large mode widens record-index consumers, not selector reads. In particular,
// 0x1252D86 must retain MOVZX WORD [ESP]: SplitHook leaves the selector slot's
// upper WORD untouched. Ordinary mode keeps the legacy WORD record consumers
// and needs only the append guards, full-width dedup indices and pack guard.
// 0x1251280 and 0x1251320 reuse incoming argument slots for split outputs.
// The first no longer needs the overwritten argument values. In the second,
// F=S0-0x14 and the record output is F+0x2C (incoming
// argument 6). Native saves that argument's original pointer in EBX at
// 0x125133E and later pushes [EBX] at 0x125139F, preserving the original packed
// handle; the separately widened record is read at 0x12513A8.
const SiteDef kDefs[] = {
    {0x1251CC4,5,Target::appendFirst,B5(0xE8,0x07,0xCB,0x90,0xFF),B5(0)},
    {0x1251E62,5,Target::appendFirst,B5(0xE8,0x69,0xC9,0x90,0xFF),B5(0)},
    {0x1251F36,5,Target::appendSecond,B5(0xE8,0x95,0xC8,0x90,0xFF),B5(0)},
    {0x1251CC9,9,Target::none,B5(0x66,0x8B,0x45,0x64,0x66,0x48,0x0F,0xB7,0xC0),B5(0x8B,0x45,0x64,0x48,0x90,0x90,0x90,0x90,0x90),true},
    {0x1251E67,9,Target::none,B5(0x66,0x8B,0x45,0x64,0x66,0x48,0x0F,0xB7,0xC0),B5(0x8B,0x45,0x64,0x48,0x90,0x90,0x90,0x90,0x90),true},
    {0x1251F3B,9,Target::none,B5(0x66,0x8B,0x45,0x64,0x66,0x48,0x0F,0xB7,0xC0),B5(0x8B,0x45,0x64,0x48,0x90,0x90,0x90,0x90,0x90),true},
    // After PUSH EAX, ESP=B-4. SplitHook's WORD selector is B+0x10;
    // B+0x2C is the incoming packed handle, not a selector in 20/12 mode.
    // PackHook's uint16_t ABI ignores the untouched upper WORD of this local.
    {0x1251F45,4,Target::none,B5(0xFF,0x74,0x24,0x30),B5(0xFF,0x74,0x24,0x14),true},
    {0x1251CFD,3,Target::none,B5(0x0F,0xB7,0xC7),B5(0x8B,0xC7,0x90)},
    {0x1251E9B,3,Target::none,B5(0x0F,0xB7,0xC7),B5(0x8B,0xC7,0x90)},
    {0x1251F6F,3,Target::none,B5(0x0F,0xB7,0xC7),B5(0x8B,0xC7,0x90)},
    {0x12522A0,5,Target::pack,B5(0x0F,0xB7,0x44,0x24,0x08),B5(0)},
    {0x1252270,8,Target::split,B5(0x8B,0x44,0x24,0x08,0x8B,0x4C,0x24,0x04),B5(0),true},
    {0x125003E,5,Target::none,B5(0x0F,0xB7,0x44,0x24,0x10),B5(0x8B,0x44,0x24,0x10,0x90),true},
    {0x12500C8,5,Target::none,B5(0x0F,0xB7,0x44,0x24,0x10),B5(0x8B,0x44,0x24,0x10,0x90),true},
    {0x12512E1,5,Target::none,B5(0x0F,0xB7,0x44,0x24,0x2C),B5(0x8B,0x44,0x24,0x2C,0x90),true},
    {0x12513A8,5,Target::none,B5(0x0F,0xB7,0x44,0x24,0x40),B5(0x8B,0x44,0x24,0x40,0x90),true},
    {0x1251D86,5,Target::none,B5(0x0F,0xB7,0x4C,0x24,0x10),B5(0x8B,0x4C,0x24,0x10,0x90),true},
    {0x1251EE0,5,Target::none,B5(0x0F,0xB7,0x4C,0x24,0x1C),B5(0x8B,0x4C,0x24,0x1C,0x90),true},
    {0x125252E,5,Target::none,B5(0x0F,0xB7,0x74,0x24,0x08),B5(0x8B,0x74,0x24,0x08,0x90),true},
    {0x125438E,5,Target::none,B5(0x0F,0xB7,0x74,0x24,0x08),B5(0x8B,0x74,0x24,0x08,0x90),true},
};
#undef B5
constexpr U kSiteCount = sizeof(kDefs) / sizeof(kDefs[0]);
static_assert(kSiteCount <= kMaximumSites, "variant patch site storage");

Site g_sites[kSiteCount]{};
U g_count = 0, g_base = 0, g_appendOriginal = 0;
std::atomic<U> g_mode{0};
std::atomic<U> g_error{0};
bool g_installed = false, g_large = false;
Failure g_failure = nullptr;
volatile LONG g_hookDepth = 0;
SRWLOCK g_lock = SRWLOCK_INIT;

struct HookScope {
    HookScope() { _InterlockedIncrement(&g_hookDepth); }
    ~HookScope() { _InterlockedDecrement(&g_hookDepth); }
};

void* P(U address) { return reinterpret_cast<void*>(static_cast<uintptr_t>(address)); }
U Fn(const void* address) { return static_cast<U>(reinterpret_cast<uintptr_t>(address)); }
bool Error(U error) { g_error.store(error, std::memory_order_relaxed); return false; }
Mode CurrentMode() { return g_mode.load(std::memory_order_relaxed) ? Mode::large : Mode::stock; }

bool Read(U address, U& value) {
    __try { value = *static_cast<const volatile U*>(P(address)); return true; }
    __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

__declspec(noreturn) void Fail() {
    // Publish through the runtime when monitoring owns the failure channel.
    // Early bootstrap and rollback failures use the same typed noncontinuable
    // fail-fast exception before any runtime publisher is available.
    if (g_failure) g_failure(kFailureDetail);
    EXCEPTION_RECORD record{};
    record.ExceptionCode = 0xE0421200u;
    record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    record.NumberParameters = 1;
    record.ExceptionInformation[0] = kFailureDetail;
    RaiseFailFastException(&record, nullptr, 0);
    __assume(0);
}

void __stdcall AdmitAppend(U count, U selector) {
    if (!MintAppend(CurrentMode(), selector, count).ok) Fail();
}

// ECX is outer+0x5C and the single stack argument is the record part to append.
// At wrapper entry the first two mints' selector argument is at +0x2C.
// The late mint's already decoded WORD selector is at B+0x10, where B is
// its body ESP. Its argument push, CALL and our saved EDI put that at +0x1C.
// Read that local in both modes; only legacy mode can treat a raw handle's
// low WORD as the selector. Saving EDI puts the first mints' argument at +0x30.
__declspec(naked) void AppendFirst() {
    __asm {
        pushfd
        lock inc dword ptr [g_hookDepth]
        popfd
        push edi
        mov edi, ecx
        mov eax, dword ptr [edi+8]
        movzx edx, word ptr [esp+0x30]
        push edx
        push eax
        call AdmitAppend
        mov ecx, edi
        push dword ptr [esp+8]
        call dword ptr [g_appendOriginal]
        pop edi
        pushfd
        lock dec dword ptr [g_hookDepth]
        popfd
        ret 4
    }
}

__declspec(naked) void AppendSecond() {
    __asm {
        pushfd
        lock inc dword ptr [g_hookDepth]
        popfd
        push edi
        mov edi, ecx
        mov eax, dword ptr [edi+8]
        movzx edx, word ptr [esp+0x1C]
        push edx
        push eax
        call AdmitAppend
        mov ecx, edi
        push dword ptr [esp+8]
        call dword ptr [g_appendOriginal]
        pop edi
        pushfd
        lock dec dword ptr [g_hookDepth]
        popfd
        ret 4
    }
}

U __stdcall PackHook(uint16_t selector, U record) {
    const HookScope scope;
    const Mode mode = CurrentMode();
    // The stock engine uses all-ones as a nonmutating sentinel. Public fallible
    // helpers reject it, but the installed legacy entrypoints must preserve it.
    if (mode == Mode::stock && selector == 0xFFFFu && record == 0xFFFFu) return kInvalidHandle;
    U handle = kInvalidHandle;
    if (!Encode(mode, Parts{selector, record}, &handle)) Fail();
    return handle;
}

void __stdcall SplitHook(U handle, uint16_t* selector, U* record) {
    const HookScope scope;
    if (!selector || !record) Fail();
    const Mode mode = CurrentMode();
    if (mode == Mode::stock && handle == kInvalidHandle) {
        *selector = 0xFFFFu;
        *record = 0xFFFFu;
        return;
    }
    if (!IsValid(mode, handle)) Fail();
    const Parts parts = Decode(mode, handle);
    *selector = static_cast<uint16_t>(parts.selector);
    *record = parts.record;
}

U TargetAddress(Target target) {
    switch (target) {
        case Target::appendFirst: return Fn(&AppendFirst);
        case Target::appendSecond: return Fn(&AppendSecond);
        case Target::pack: return Fn(&PackHook);
        case Target::split: return Fn(&SplitHook);
        default: return 0;
    }
}

unsigned char ByteAt(const Site& site, U index, bool patched) {
    const SiteDef& def = *site.def;
    if (!patched) return def.stock[index];
    if (def.target == Target::none) return def.patched[index];
    if (index == 0) return (def.target == Target::appendFirst || def.target == Target::appendSecond) ? 0xE8 : 0xE9;
    if (index >= 5) return 0x90;
    const U displacement = TargetAddress(def.target) - (site.address + 5);
    return static_cast<unsigned char>(displacement >> (8u * (index - 1)));
}

bool Pin(const Site& site, bool patched) {
    __try {
        const auto* bytes = static_cast<const unsigned char*>(P(site.address));
        for (U i = 0; i < site.def->length; ++i)
            if (bytes[i] != ByteAt(site, i, patched)) return false;
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool PeersOutsideSites(const kntwr_entry_patch::FrozenThreads& peers) {
    for (U i = 0; i < peers.count; ++i) {
        CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i], &context)) return false;
        for (U j = 0; j < g_count; ++j) {
            const U end = g_sites[j].address + g_sites[j].def->length;
            if (context.Eip > g_sites[j].address && context.Eip < end) return false;
        }
    }
    return true;
}

bool RuntimeCodeRange(U& begin, U& end) {
    MEMORY_BASIC_INFORMATION memory{};
    if (VirtualQuery(P(Fn(&AppendFirst)), &memory, sizeof(memory)) != sizeof(memory) ||
        !memory.AllocationBase) return false;
    const auto* baseBytes = static_cast<const unsigned char*>(memory.AllocationBase);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(baseBytes);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(baseBytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        !nt->OptionalHeader.SizeOfCode) return false;
    const U base = static_cast<U>(reinterpret_cast<uintptr_t>(memory.AllocationBase));
    begin = base + nt->OptionalHeader.BaseOfCode;
    const U size = nt->OptionalHeader.SizeOfCode;
    if (begin < base || size > 0xFFFFFFFFu - begin) return false;
    end = begin + size;
    const U hooks[] = {Fn(&AppendFirst), Fn(&AppendSecond), Fn(&PackHook), Fn(&SplitHook)};
    for (U hook : hooks) if (hook < begin || hook >= end) return false;
    return true;
}

bool ChangeSchema(bool toPatched) {
    kntwr_entry_patch::FrozenThreads peers;
    kntwr_entry_patch::Guard guard;
    if (!toPatched) {
        U begin = 0, end = 0;
        if (!RuntimeCodeRange(begin, end)) return Error(3);
        // The depth increment itself has a prologue. Reject every frozen EIP in
        // this DLL's code so no peer can already be on its way into a hook.
        guard = kntwr_entry_patch::Guard(begin, end, nullptr);
    }
    const bool frozen = peers.Freeze(0, 0, guard);
    if (!frozen || !PeersOutsideSites(peers)) {
        if (!toPatched && _InterlockedCompareExchange(&g_hookDepth, 0, 0) != 0) return Error(8);
        return Error(3);
    }
    // Peers cannot enter a hook while frozen. A nonzero depth therefore keeps
    // every callback, original append helper and DLL-owned global alive.
    if (!toPatched && _InterlockedCompareExchange(&g_hookDepth, 0, 0) != 0) return Error(8);
    if (toPatched && g_mode.load(std::memory_order_relaxed)) {
        U engine = 0, root = 0;
        if (!Read(g_base + 0x14A418C - kStockBase, engine) ||
            (engine && (!Read(engine + 0xF8, root) || root))) return Error(6);
    }
    for (U i = 0; i < g_count; ++i) if (!Pin(g_sites[i], !toPatched)) return Error(2);
    U writable = 0;
    for (; writable < g_count; ++writable) {
        Site& site = g_sites[writable];
        if (!VirtualProtect(P(site.address), site.def->length, PAGE_EXECUTE_READWRITE, &site.protection)) break;
    }
    if (writable != g_count) {
        while (writable) {
            Site& site = g_sites[--writable]; DWORD ignored;
            VirtualProtect(P(site.address), site.def->length, site.protection, &ignored);
        }
        return Error(4);
    }
    for (U i = 0; i < g_count; ++i) {
        const Site& site = g_sites[i];
        auto* out = static_cast<volatile unsigned char*>(P(site.address));
        for (U byte = 0; byte < site.def->length; ++byte) out[byte] = ByteAt(site, byte, toPatched);
    }
    bool ok = FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0;
    for (U i = g_count; i; --i) {
        Site& site = g_sites[i-1]; DWORD ignored;
        if (!VirtualProtect(P(site.address), site.def->length, site.protection, &ignored)) ok = false;
    }
    if (ok) return true;
    for (U i = 0; i < g_count; ++i) {
        DWORD ignored;
        if (!VirtualProtect(P(g_sites[i].address), g_sites[i].def->length, PAGE_EXECUTE_READWRITE, &ignored)) {
            Fail();
        }
    }
    for (U i = 0; i < g_count; ++i) {
        const Site& site = g_sites[i];
        auto* out = static_cast<volatile unsigned char*>(P(site.address));
        for (U byte = 0; byte < site.def->length; ++byte) out[byte] = ByteAt(site, byte, !toPatched);
    }
    bool rolledBack = FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0;
    for (U i = g_count; i; --i) {
        Site& site = g_sites[i-1]; DWORD ignored;
        if (!VirtualProtect(P(site.address), site.def->length, site.protection, &ignored)) rolledBack = false;
    }
    if (!rolledBack) Fail();
    return Error(4);
}

} // namespace

bool Install(U imageBase, bool largeBattle) {
    AcquireSRWLockExclusive(&g_lock);
    if (g_installed) {
        const bool same = imageBase == g_base && largeBattle == g_large;
        if (!same) Error(5);
        ReleaseSRWLockExclusive(&g_lock);
        return same;
    }
    if (!imageBase) { ReleaseSRWLockExclusive(&g_lock); return Error(1); }
    g_base = imageBase;
    g_appendOriginal = imageBase + 0xB5E7D0 - kStockBase;
    g_count = 0;
    g_error.store(0, std::memory_order_relaxed);
    for (U i = 0; i < kSiteCount; ++i) {
        if (!largeBattle && kDefs[i].largeOnly) continue;
        g_sites[g_count++] = {imageBase + kDefs[i].va - kStockBase, &kDefs[i], 0};
    }
    for (U i = 0; i < g_count; ++i) {
        if (!Pin(g_sites[i], false)) {
            g_count = 0; ReleaseSRWLockExclusive(&g_lock); return Error(2);
        }
    }
    g_mode.store(largeBattle ? 1u : 0u, std::memory_order_relaxed);
    const bool changed = ChangeSchema(true);
    if (changed) { g_installed = true; g_large = largeBattle; }
    else g_count = 0;
    ReleaseSRWLockExclusive(&g_lock);
    return changed;
}

bool Restore() {
    AcquireSRWLockExclusive(&g_lock);
    if (!g_installed) { ReleaseSRWLockExclusive(&g_lock); return true; }
    if (g_large) {
        ReleaseSRWLockExclusive(&g_lock);
        return Error(7);
    }
    const bool restored = ChangeSchema(false);
    if (restored) {
        g_installed = false; g_large = false; g_count = 0; g_base = 0; g_appendOriginal = 0;
        g_mode.store(0, std::memory_order_relaxed);
        g_error.store(0, std::memory_order_relaxed);
    }
    ReleaseSRWLockExclusive(&g_lock);
    return restored;
}

bool LargeSchema() { return g_installed && g_large; }
U LastError() { return g_error.load(std::memory_order_relaxed); }
void SetFailure(Failure failure) { g_failure = failure; }

} // namespace kntwr_variant_identity
