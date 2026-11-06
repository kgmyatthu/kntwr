#include "native_exclusion_identity.h"
#include "../core/kntwr_entry_patch.h"
#include <atomic>

namespace kntwr_exclusion_identity {
namespace {
using U = uint32_t;
constexpr U kStockBase = 0x400000, kLegacyNone = 0x10000, kFullNone = 0xffffffffu;
constexpr U kFailureDetail = 0xca150004u, kMaximumSites = 256;
struct SourceSite { U va; unsigned char length, immediate; unsigned char bytes[10]; };
// These are the actual producers and validity classifiers. Target writes remain full dword
// copies with their existing state/angle guards; neither the query nor solver guesses at +658.
constexpr SourceSite kSources[] = {
    {0x66ce08,7,3,{0xc7,0x47,0x3c,0,0,1,0}},
    {0x7eb6b1,7,3,{0xc7,0x46,0x3c,0,0,1,0}},
    {0x672aff,5,1,{0x68,0,0,1,0}},
    {0x672ddb,5,1,{0x68,0,0,1,0}},
    {0x673971,5,1,{0x68,0,0,1,0}},
    {0x61c704,10,6,{0xc7,0x85,0xe4,3,0,0,0,0,1,0}},
    {0x660a17,10,6,{0xc7,0x86,0xe4,3,0,0,0,0,1,0}},
    {0x67a4f9,5,1,{0x3d,0,0,1,0}},
    {0x660871,5,1,{0x3d,0,0,1,0}},
    {0x6237d4,5,1,{0x3d,0,0,1,0}},
};
constexpr U kSourceCount = sizeof(kSources)/sizeof(kSources[0]);
struct Site { U address, source; DWORD protection; };
Site g_sites[kMaximumSites]{};
U g_count = 0, g_base = 0;
// The publication monitor and native creation guard can observe the manager concurrently.
std::atomic<U> g_world{0}, g_error{0};
bool g_installed = false, g_large = false;
Failure g_failure = nullptr;
SRWLOCK g_lock = SRWLOCK_INIT;

void* P(U address) { return reinterpret_cast<void*>(static_cast<uintptr_t>(address)); }
const SourceSite* Source(U va) {
    for (const auto& source : kSources) if (source.va == va) return &source;
    return nullptr;
}
bool Error(U error) { g_error.store(error,std::memory_order_relaxed); return false; }
bool Read(U address, U& value) {
    __try { value = *static_cast<const volatile U*>(P(address)); return true; }
    __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool Pin(const Site& site, bool full) {
    const SourceSite* source = Source(site.source);
    __try {
        const auto* bytes = static_cast<const unsigned char*>(P(site.address));
        for (U i = 0; i < source->length; ++i) {
            const unsigned char expected = full && i >= source->immediate && i < source->immediate+4
                ? 0xff : source->bytes[i];
            if (bytes[i] != expected) return false;
        }
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool PeersOutsideSites(const kntwr_entry_patch::FrozenThreads& peers) {
    for (U i = 0; i < peers.count; ++i) {
        CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i], &context)) return false;
        for (U j = 0; j < g_count; ++j) {
            const U end = g_sites[j].address + Source(g_sites[j].source)->length;
            if (context.Eip > g_sites[j].address && context.Eip < end) return false;
        }
    }
    return true;
}
// All pages become writable before the first mutation. Protection/cache failures roll all
// immediates back while peers remain frozen. No heap/loader/CRT calls occur under this freeze.
bool ChangeSchema(bool toFull, U imageBase) {
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,kntwr_entry_patch::Guard{}) || !PeersOutsideSites(peers)) return Error(3);
    if (toFull) {
        // Any battle root, including a partially published model, is too late: an earlier
        // constructor may already have written the legacy numeric sentinel.
        U engine = 0, root = 0;
        if (!Read(imageBase + 0x14a418c - kStockBase,engine) ||
            (engine && (!Read(engine+0xf8,root) || root))) return Error(6);
    }
    for (U i = 0; i < g_count; ++i) if (!Pin(g_sites[i],!toFull)) return Error(2);
    U writable = 0;
    for (; writable < g_count; ++writable) {
        Site& site = g_sites[writable];
        if (!VirtualProtect(P(site.address),Source(site.source)->length,PAGE_EXECUTE_READWRITE,&site.protection)) break;
    }
    if (writable != g_count) {
        while (writable) { Site& site = g_sites[--writable]; DWORD ignored;
            VirtualProtect(P(site.address),Source(site.source)->length,site.protection,&ignored); }
        return Error(4);
    }
    const U value = toFull ? kFullNone : kLegacyNone;
    for (U i = 0; i < g_count; ++i) {
        const Site& site = g_sites[i];
        auto* out = static_cast<volatile unsigned char*>(P(site.address + Source(site.source)->immediate));
        for (U byte = 0; byte < 4; ++byte) out[byte] = static_cast<unsigned char>(value >> (8*byte));
    }
    bool ok = FlushInstructionCache(GetCurrentProcess(),nullptr,0) != 0;
    // Restore in reverse order: multiple sites can share a page and therefore protection history.
    for (U i = g_count; i; --i) { Site& site = g_sites[i-1]; DWORD ignored;
        if (!VirtualProtect(P(site.address),Source(site.source)->length,site.protection,&ignored)) ok = false; }
    if (ok) return true;
    // A failed protection restore may have left some pages read-only. Reopen every site before rollback.
    for (U i = 0; i < g_count; ++i) { DWORD ignored;
        if (!VirtualProtect(P(g_sites[i].address),Source(g_sites[i].source)->length,PAGE_EXECUTE_READWRITE,&ignored)) {
            // Continuing with a mixed schema is unsafe even before publication.
            TerminateProcess(GetCurrentProcess(),kFailureDetail);
            __fastfail(7);
        }
    }
    const U previous = toFull ? kLegacyNone : kFullNone;
    for (U i = 0; i < g_count; ++i) {
        const Site& site = g_sites[i];
        auto* out = static_cast<volatile unsigned char*>(P(site.address + Source(site.source)->immediate));
        for (U byte = 0; byte < 4; ++byte) out[byte] = static_cast<unsigned char>(previous >> (8*byte));
    }
    bool rolledBack = FlushInstructionCache(GetCurrentProcess(),nullptr,0) != 0;
    for (U i = g_count; i; --i) { Site& site = g_sites[i-1]; DWORD ignored;
        if (!VirtualProtect(P(site.address),Source(site.source)->length,site.protection,&ignored)) rolledBack = false; }
    if (!rolledBack) { TerminateProcess(GetCurrentProcess(),kFailureDetail); __fastfail(7); }
    return Error(4);
}
__declspec(noreturn) void Fail() {
    if (g_failure) g_failure(kFailureDetail);
    TerminateProcess(GetCurrentProcess(),kFailureDetail);
    __fastfail(7);
}
}

bool Install(U imageBase, const CloneSite* sites, U count, bool largeBattle) {
    AcquireSRWLockExclusive(&g_lock);
    if (g_installed) {
        bool same = imageBase == g_base && largeBattle == g_large && count+kSourceCount == g_count;
        for (U i = 0; same && i < count; ++i)
            same = sites && sites[i].address == g_sites[kSourceCount+i].address && sites[i].source_va == g_sites[kSourceCount+i].source;
        if (!same) Error(5);
        ReleaseSRWLockExclusive(&g_lock); return same;
    }
    if (!imageBase || count > kMaximumSites-kSourceCount || (count && !sites)) {
        ReleaseSRWLockExclusive(&g_lock); return Error(1);
    }
    g_count = 0; g_error = 0;
    for (const auto& source : kSources) g_sites[g_count++] = {imageBase+source.va-kStockBase,source.va,0};
    bool valid = true;
    for (U i = 0; valid && i < count; ++i) {
        valid = sites[i].address != 0 && Source(sites[i].source_va) != nullptr;
        for (U j = 0; valid && j < g_count; ++j) valid = sites[i].address != g_sites[j].address;
        if (valid) g_sites[g_count++] = {sites[i].address,sites[i].source_va,0};
    }
    for (U i = 0; valid && i < g_count; ++i) valid = Pin(g_sites[i],false);
    if (!valid) { g_count = 0; ReleaseSRWLockExclusive(&g_lock); return Error(2); }
    const bool changed = !largeBattle || ChangeSchema(true,imageBase);
    if (changed) { g_installed = true; g_large = largeBattle; g_base = imageBase; g_world.store(0,std::memory_order_relaxed); }
    else g_count = 0;
    ReleaseSRWLockExclusive(&g_lock); return changed;
}
void SetFailure(Failure failure) { g_failure = failure; }
bool SetWorld(U manager) {
    AcquireSRWLockExclusive(&g_lock);
    U next = 0, primary = 0, secondary = 0;
    bool valid = g_installed && manager && Read(manager+0x1f0,next)
        && Read(manager+0x24c,primary) && Read(manager+0x278,secondary);
    if (valid) valid = g_large
        ? g_world.load(std::memory_order_relaxed) == manager || (next == 0 && primary == 0 && secondary == 0)
        : next <= kLegacyNone;
    if (valid) g_world.store(manager,std::memory_order_relaxed);
    else Error(6);
    ReleaseSRWLockExclusive(&g_lock); return valid;
}
bool BeforeCreation(U manager) {
    if (!g_installed || (g_world.load(std::memory_order_relaxed) != manager && !SetWorld(manager))) return Error(6);
    U next = 0;
    if (!Read(manager+0x1f0,next)) return Error(6);
    if (next == kFullNone || (!g_large && next >= kLegacyNone)) return Error(7);
    return true;
}
void __cdecl CheckBeforeCreation(U manager) { if (!BeforeCreation(manager)) Fail(); }
bool FullSchema() { return g_installed && g_large; }
U LastError() { return g_error.load(std::memory_order_relaxed); }
bool Restore(bool worldDestroyed) {
    AcquireSRWLockExclusive(&g_lock);
    if (!g_installed) { ReleaseSRWLockExclusive(&g_lock); return true; }
    if (g_large && !worldDestroyed) { ReleaseSRWLockExclusive(&g_lock); return Error(6); }
    const bool restored = !g_large || ChangeSchema(false,g_base);
    if (restored) {
        g_installed = false; g_large = false; g_count = 0; g_base = 0;
        g_world.store(0,std::memory_order_relaxed); g_error.store(0,std::memory_order_relaxed);
    }
    ReleaseSRWLockExclusive(&g_lock); return restored;
}
}
