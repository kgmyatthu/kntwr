#include "native_far_cull.h"
#include "../core/kntwr_entry_patch.h"
#include "../core/kntwr_capacity_probe.h"
#include <emmintrin.h>

extern "C" IMAGE_DOS_HEADER __ImageBase;

namespace kntwr_far_cull {
#ifdef KNTWR_FAR_CULL_ORACLE
bool failAllocation;
void (*park)();
U parkEdge;
#endif
namespace {
static_assert(sizeof(void*) == 4 && Words == 12);
constexpr U Base = 0x400000, Body = 0x789bd0, Size = 0x9f6, Branch = 0x789c25;
constexpr U Bind = 0x78b900, Destroy = 0x73a970;
U image, imageSize, bindTail, destroyTail;
volatile LONG installed, generation, failures, lastRefusal;

// One worker owns each stripe. The extra stripe serializes only thread churn
// beyond the pinned DLL's first 512 workers. No shared RMW on the steady path.
struct alignas(64) Stripe {
    volatile LONG active;
    volatile U sequence;
    volatile uint64_t checks, culled;
    volatile U restored, stockHidden, resets, refusals;
};
constexpr LONG Workers = 512;
Stripe stripes[Workers + 1];
volatile LONG nextWorker;
__declspec(thread) Stripe* local;

#ifdef KNTWR_FAR_CULL_ORACLE
__declspec(noinline) void __fastcall ParkEdge(U edge) {
    if (park && parkEdge == edge) park();
}
#endif
Stripe& Enter() {
    if (!local) {
        const LONG n = InterlockedIncrement(&nextWorker);
        local = &stripes[n > 0 && n <= Workers ? n - 1 : Workers];
    }
    if (local != stripes + Workers) local->active = 1;
    else while (InterlockedCompareExchange(&local->active, 1, 0)) YieldProcessor();
    return *local;
}

// Only hidden actors occupy nodes. A bucket collision walks exact keys; an
// exhausted shard refuses a new hide, never evicts an unrelated actor. Slot,
// bank address and list order aren't identities. All borrowed pointers are
// compared as values only. Never dereference a previous frame's registration.
struct Node { volatile U actor, manager, record, next; };
struct Shard {
    volatile LONG version;
    U used, free;
    volatile U heads[128];
    Node nodes[256];
};
struct Table { Shard shards[1024]; };
Table* volatile table;
// Only real membership changes, not every visibility check, update these.
volatile LONG liveNodes, peakNodes, issuedNodes, fullestShard;
void RaisePeak(volatile LONG& peak, LONG value) {
    LONG old = peak;
    while (value > old) {
        const LONG before = InterlockedCompareExchange(&peak, value, old);
        if (before == old) break;
        old = before;
    }
}
Table* Allocate() {
#ifdef KNTWR_FAR_CULL_ORACLE
    if (failAllocation) return nullptr;
#endif
    return static_cast<Table*>(VirtualAlloc(nullptr, sizeof(Table), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
}
constexpr U Outer = 0x49ef4200, Inner = 0x49d7ee20; // 1400² and 1330², positive binary32

// Native tasks may share a shard, not a mutable registration. Versioned
// readers take no lock; a change revalidates the entire chain before writing.
bool Hidden(Table& state, Stripe& stats, U actor, U manager, U record, U distance) {
    U hash = actor * 0x9e3779b1u;
    hash = (hash ^ (hash >> 16)) * 0x85ebca6bu;
    Shard& shard = state.shards[hash >> 22];
    for (;;) {
        const U stamp = shard.version;
        if (stamp & 1) { YieldProcessor(); continue; }
        volatile U* link = &shard.heads[(hash >> 15) & 127];
        U index = *link;
        while (index && shard.nodes[index - 1].actor != actor) {
            if (static_cast<U>(shard.version) != stamp) break;
            link = &shard.nodes[index - 1].next;
            index = *link;
        }
        Node* node = index ? &shard.nodes[index - 1] : nullptr;
        const bool same = node && node->manager == manager && node->record == record;
        const bool hide = record && (distance > Outer || (same && distance >= Inner));
        if (static_cast<U>(shard.version) != stamp) continue;
        if ((!node && !hide) || (same && hide)) return hide;
        if (static_cast<U>(InterlockedCompareExchange(&shard.version, stamp + 1, stamp)) != stamp) continue;
        if (node) {
            if (!same) ++stats.resets;
            else ++stats.restored;
            if (!hide) {
                *link = node->next;
                node->next = shard.free;
                shard.free = index;
                if (kntwr_capacity::active) InterlockedDecrement(&liveNodes);
            }
        } else {
            if (shard.free) {
                index = shard.free;
                shard.free = shard.nodes[index - 1].next;
            } else if (shard.used < 256) {
                index = ++shard.used;
                if (kntwr_capacity::active) {
                    InterlockedIncrement(&issuedNodes);
                    RaisePeak(fullestShard, index);
                }
            } else {
                shard.version = stamp + 2;
                ++stats.refusals;
                lastRefusal = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            node = &shard.nodes[index - 1];
            node->actor = actor;
            node->next = 0;
            *link = index;
            if (kntwr_capacity::active) RaisePeak(peakNodes, InterlockedIncrement(&liveNodes));
        }
        if (hide) { node->manager = manager; node->record = record; }
        shard.version = stamp + 2;
        return hide;
    }
}

U Read(U p) { return *reinterpret_cast<const U*>(p); }
int InspectionFault(DWORD code) {
    return code == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
// 78BBE0 selects both actor and X by index. 717B3F/4D/5B seeds XYZ at
// construction; 7726A5/AD refreshes it *before* any hidden decision. A
// same-frame cached pose (including 791271/7912A2) therefore has XYZ too.
bool Inspect(U manager, U actor, U x, U camera, U& record, U& distance) {
    __try {
        const U bank = Read(manager + 0x28c), yBank = Read(manager + 0x290), items = Read(manager + 0x1c);
        if (!bank || !yBank || !items || x < bank || (x - bank) % 0xf0 || !camera) return false;
        const U slot = (x - bank) / 0xf0;
        if (slot >= Read(manager + 0x18) || slot > (UINT32_MAX - yBank) / 0xfc ||
            slot > (UINT32_MAX - items) / 4 || Read(items + 4 * slot) != actor || Read(actor + 0x14) != x) return false;
        const U y = yBank + 0xfc * slot;
        record = Read(actor + 8);
        if (!record || Read(actor + 0x18) != y || Read(y) != record) return false;
        const float* p = reinterpret_cast<const float*>(x + 0xa8);
        const float* eye = reinterpret_cast<const float*>(camera);
        const __m128 dx = _mm_sub_ss(_mm_load_ss(p), _mm_load_ss(eye));
        const __m128 dy = _mm_sub_ss(_mm_load_ss(p + 1), _mm_load_ss(eye + 1));
        const __m128 dz = _mm_sub_ss(_mm_load_ss(p + 2), _mm_load_ss(eye + 2));
        const __m128 xy = _mm_add_ss(_mm_mul_ss(dy, dy), _mm_mul_ss(dx, dx));
        distance = _mm_cvtsi128_si32(_mm_castps_si128(_mm_add_ss(xy, _mm_mul_ss(dz, dz))));
        return distance < 0x7f800000u;
    } __except(InspectionFault(GetExceptionCode())) { return false; }
}

__declspec(noinline) U __fastcall Submit(U manager, U actor, U x, U camera, U flags) {
    const bool nativeHidden = !(flags & 0x40); // ZF from the displaced JNZ's CMP
    Stripe& stats = Enter();
    Table* state = table;
    bool hide = false;
    if (state) {
#ifdef KNTWR_FAR_CULL_ORACLE
        ParkEdge(0);
#endif
        U record, distance;
        if (Inspect(manager, actor, x, camera, record, distance))
            hide = Hidden(*state, stats, actor, manager, record, distance);
        else {
            Hidden(*state, stats, actor, 0, 0, 0);
            ++stats.refusals;
            lastRefusal = ERROR_INVALID_DATA;
        }
        ++stats.sequence;
        ++stats.checks;
        if (nativeHidden) ++stats.stockHidden;
        else if (hide) ++stats.culled;
        ++stats.sequence;
    }
    stats.active = 0;
    return nativeHidden || hide;
}
__declspec(noinline) void __fastcall Reset(U actor) {
    Stripe& stats = Enter();
    if (Table* state = table) Hidden(*state, stats, actor, 0, 0, 0);
    stats.active = 0;
}

// The CALL replaces only the JNZ following stock CMP [esi+5],1. Relative
// return offsets follow the executing body, never a mutable clone pointer.
// Both the DLL and published clone arena live until process exit. A parked
// pre-Enter gate borrows no table; after release it uses only saved context.
// Preserve even volatile registers, x87, MXCSR (mask FP exceptions for the
// added math), flags and TEB.LastErrorValue across the private helpers.
const U cleanCsr = 0x1f80;
#define SAVE_CONTEXT \
    __asm pushfd \
    __asm pushad \
    __asm mov edi, esp \
    __asm and esp, -16 \
    __asm sub esp, 200h \
    __asm fxsave [esp] \
    __asm ldmxcsr [cleanCsr] \
    __asm push dword ptr fs:[34h]
#define RESTORE_CONTEXT \
    __asm pop dword ptr fs:[34h] \
    __asm fxrstor [esp] \
    __asm mov esp, edi \
    __asm popad \
    __asm popfd
__declspec(naked) void Gate() {
    SAVE_CONTEXT
#ifdef KNTWR_FAR_CULL_ORACLE
    __asm mov ecx, 1
    __asm call ParkEdge
#endif
    __asm {
        push dword ptr [edi+20h]
        push dword ptr [edi+0c0h] // saved frame (40) + camera at original esp+98h
        push esi
        mov edx, ebx
        mov ecx, ebp
        call Submit
        test eax, eax
        jz visible
        add dword ptr [edi+24h], 60fh // 78A23D: 7C4B20 cleanup, then native overlays
        jmp resume
    visible:
        inc dword ptr [edi+24h]      // 789C2F: both impostor and mesh paths
    resume:
    }
#ifdef KNTWR_FAR_CULL_ORACLE
    __asm mov ecx, 2
    __asm call ParkEdge
#endif
    RESTORE_CONTEXT
    __asm ret
}
// All three render subclasses call 7179B0. Its sole call to 78B900 at
// 7179F5 has EBX=actor, ECX=manager, [esp+4]=record serial. Reset even
// identical-address rebirth, before any native slot becomes observable.
__declspec(naked) void Rebind() {
    SAVE_CONTEXT
    __asm mov ecx, ebx
    __asm call Reset
    RESTORE_CONTEXT
    __asm imul eax, dword ptr [esp+4], 0f0h
    __asm jmp dword ptr [bindTail]
}
// 73E6D0/73E700/73E730/73E760 all converge on 73A970, including the
// manager's 73A7AE teardown walk. Replay the original release arguments.
__declspec(naked) void Retire() {
    SAVE_CONTEXT
    __asm call Reset
    RESTORE_CONTEXT
    __asm push 0
    __asm push dword ptr [ecx+14h]
    __asm jmp dword ptr [destroyTail]
}
#undef RESTORE_CONTEXT
#undef SAVE_CONTEXT

// Normalize exactly the PE HIGHLOW operands before comparing stock FNV-1a.
constexpr uint16_t bodyWords[] = {0x119,0x226,0x37a,0x48e,0x5cc,0x6c8,0x746,0x78b,0x7ab,
    0x86b,0x8b8,0x8d8,0x934,0x981,0x9a1,0xffff};
constexpr uint16_t destroyWords[] = {7,0xffff}, ctorWords[] = {8,0xffff}, cleanupWords[] = {0x69,0xffff};
struct Pin { U va, size; uint64_t hash; const uint16_t* words; };
constexpr Pin pins[] = {
    {Body,Size,0x0b858ccad5d8299bull,bodyWords}, {Bind,0x11,0x53539d08db458b54ull,nullptr},
    {Destroy,0x11,0x2d5f45ad48c18cd1ull,destroyWords}, {0x7179d0,0x33,0xd125361614a17710ull,ctorWords},
    {0x78bbe0,0x44,0xe6c89d94f419dbb2ull,nullptr}, {0x7725d0,0xf0,0x0fe58faeabedb074ull,nullptr},
    {0x772789,0x37,0x12fd63b0c9334d16ull,nullptr}, {0x7c4b20,0xcb,0x0b0b4d3ce19088cbull,cleanupWords},
    {0x791244,0x6c,0x762dcdc838b6f056ull,nullptr}
};
// BATCH_CALLEE copies every internal branch unchanged. Check the *entire*
// emitted body, including three RET 1Ch edits and both append bindings.
constexpr uint16_t calls[] = {
    0x51,0x8e,0x96,0xb0,0x13a,0x152,0x184,0x18d,0x19d,0x1be,0x1ff,0x22f,0x237,0x278,0x29e,
    0x2b9,0x2ca,0x2d1,0x2f1,0x311,0x318,0x383,0x38b,0x392,0x40f,0x426,0x467,0x497,0x49f,0x4e0,
    0x506,0x521,0x532,0x539,0x559,0x579,0x580,0x5d5,0x5dd,0x5e4,0x632,0x678,0x737,0x73e,0x794,
    0x79c,0x7a3,0x7f2,0x85c,0x863,0x8c1,0x8c9,0x8d0,0x925,0x92c,0x98a,0x992,0x999,0x9e8,0xffff
};
U Authenticate(U delta, U clone, U append) {
    U at = Branch;
    __try {
        for (const Pin& pin : pins) {
            at = pin.va == Body ? Branch : pin.va;
            const auto* p = reinterpret_cast<const uint8_t*>(delta + pin.va);
            const auto* next = pin.words;
            uint64_t hash = 0xcbf29ce484222325ull;
            for (U i = 0; i < pin.size;) {
                if (next && i == *next) {
                    const U word = Read(delta + pin.va + i) - delta;
                    for (U j = 0; j < 4; ++j) hash = (hash ^ static_cast<uint8_t>(word >> (8*j))) * 0x100000001b3ull;
                    ++next;
                    i += 4;
                } else hash = (hash ^ p[i++]) * 0x100000001b3ull;
            }
            if (hash != pin.hash) return at;
        }
        if (!clone) return 0;
        at = Branch;
        if (!append) return at;
        auto* next = calls;
        const U stock = delta + Body;
        for (U i = 0; i < Size;) {
            if (i == *next) {
                const U target = i == 0x13a || i == 0x19d ? append : stock + i + 4 + Read(stock + i);
                if (clone + i + 4 + Read(clone + i) != target) return at;
                ++next;
                i += 4;
            } else {
                const U value = i == 0x8b5 || i == 0x97e || i == 0x9f4 ? 0x1c : *reinterpret_cast<const uint8_t*>(stock + i);
                if (*reinterpret_cast<const uint8_t*>(clone + i++) != value) return at;
            }
        }
    } __except(InspectionFault(GetExceptionCode())) { return at; }
    return 0;
}

struct Patch {
    U va, address;
    LONG64 original, routed;
    DWORD protection;
    bool owned, flush;
};
Patch patches[4];
U patchCount;
void Prepare(U va, U address, uint64_t original, U hook) {
    Patch& patch = patches[patchCount++];
    patch = {va,address,static_cast<LONG64>(original),static_cast<LONG64>(original),0,false,false};
    auto* code = reinterpret_cast<uint8_t*>(&patch.routed);
    const U offset = va == Branch ? 1 : 0;
    code[offset] = va == Branch ? 0xe8 : 0xe9;
    const U rel = hook - (address + offset + 5);
    memcpy(code + offset + 1, &rel, 4);
    if (va == Branch) code[6] = 0x90;
}
U Finish() {
    U error = 0;
    for (U i = 0; i < patchCount; ++i) {
        Patch& p = patches[i];
        auto* address = reinterpret_cast<void*>(p.address);
        DWORD ignored;
        if (p.flush && FlushInstructionCache(GetCurrentProcess(), address, 8)) p.flush = false;
        if (p.protection && VirtualProtect(address, 8, p.protection, &ignored)) p.protection = 0;
        if (p.flush || p.protection) error = p.va;
    }
    return error;
}
bool Exchange(Patch& p, bool enable) {
    const LONG64 from = enable ? p.original : p.routed, to = enable ? p.routed : p.original;
    if (InterlockedCompareExchange64(reinterpret_cast<LONG64*>(p.address), to, from) != from) return false;
    p.owned = enable;
    p.flush = true;
    return true;
}
U Swap(bool enable, Table* state, U clone, U append) {
    const U delta = image - Base;
    kntwr_entry_patch::FrozenThreads peers;
    // The destructor's two PUSHes are the only displaced pair. IMUL and
    // JNZ are each a single instruction; Gate never returns into their span.
    if (!peers.Freeze(delta + Destroy, 5, {})) return ERROR_BUSY;
    for (const Stripe& stripe : stripes) if (stripe.active) return ERROR_BUSY;
    for (U i = 0; i < patchCount; ++i) {
        const Patch& p = patches[i];
        if (!enable && !p.owned) continue;
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<void*>(p.address), &m, sizeof(m)) || m.State != MEM_COMMIT ||
            (m.Protect & PAGE_GUARD) || !(m.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
            (i < 3 ? m.AllocationBase != reinterpret_cast<void*>(image) : m.Type != MEM_PRIVATE) ||
            *reinterpret_cast<const LONG64*>(p.address) != (enable ? p.original : p.routed) ||
            (p.va == Branch && Read(p.address - 3) != 0x01057e80u)) return p.va;
    }
    if (enable) if (const U reason = Authenticate(delta, clone, append)) return reason;
    U error = 0;
    for (U i = 0; i < patchCount; ++i) {
        Patch& p = patches[i];
        if (!enable && !p.owned) continue;
        DWORD old;
        if (!VirtualProtect(reinterpret_cast<void*>(p.address), 8, PAGE_EXECUTE_READWRITE, &old)) { error = p.va; break; }
        if (!p.protection) p.protection = old;
    }
    if (!error) {
        for (U i = 0; i < patchCount; ++i) {
            Patch& p = patches[i];
            if (!enable && !p.owned) continue;
            if (!Exchange(p, enable)) {
                error = p.va;
                if (enable) while (i) { Patch& prior = patches[--i]; if (!Exchange(prior, false)) error = prior.va; }
                break;
            }
        }
        bool owned = false;
        for (U i = 0; i < patchCount; ++i) owned |= patches[i].owned;
        installed = owned;
        table = owned && enable && !error ? state : nullptr;
    }
    if (const U pending = Finish()) return pending;
    return error;
}
U Complete(U error) {
    if (error && error != ERROR_BUSY) { ++failures; lastRefusal = error; }
    InterlockedIncrement(&generation);
    return error;
}
} // namespace

U Install(U base, U size, U clone) {
    InterlockedIncrement(&generation);
    if (!base || (base & 0xfff) || size < 0x7912b0 - Base || size > UINT32_MAX - base ||
        (image && (base != image || size != imageSize)) || patchCount ||
        (clone && ((clone & 15) || clone > UINT32_MAX - Size || (clone >= base && clone < base + size))))
        return Complete(ERROR_INVALID_PARAMETER);
    const U append = clone ? reinterpret_cast<U>(GetProcAddress(reinterpret_cast<HMODULE>(&__ImageBase), "append_vec3")) : 0;
    Table* state = Allocate();
    if (!state) return Complete(ERROR_NOT_ENOUGH_MEMORY);
    if (kntwr_capacity::active) {
        liveNodes = 0;
        peakNodes = 0;
        issuedNodes = 0;
        fullestShard = 0;
    }
    image = base; imageSize = size;
    const U delta = base - Base;
    bindTail = delta + Bind + 8;
    destroyTail = delta + Destroy + 5;
    Prepare(Bind, delta + Bind, 0x000000f004244469ull, reinterpret_cast<U>(&Rebind));
    Prepare(Destroy, delta + Destroy, 0x1001c71471ff006aull, reinterpret_cast<U>(&Retire));
    Prepare(Branch, delta + Branch + 3, 0x830000060e850f01ull, reinterpret_cast<U>(&Gate));
    if (clone) Prepare(Branch, clone + 0x58, 0x830000060e850f01ull, reinterpret_cast<U>(&Gate));
    U error = Swap(true, state, clone, append);
    if (error && installed) if (const U rollback = Swap(false, nullptr, 0, 0)) error = rollback;
    if (!table) VirtualFree(state, 0, MEM_RELEASE);
    if (!installed && !Finish()) patchCount = 0;
    return Complete(error);
}
U Remove() {
    if (!patchCount) return 0;
    InterlockedIncrement(&generation);
    Table* state = table;
    const U error = installed ? Swap(false, nullptr, 0, 0) : Finish();
    if (state && !table) VirtualFree(state, 0, MEM_RELEASE);
    if (!error) patchCount = 0;
    return Complete(error);
}
void Snapshot(volatile U* out) {
    for (;;) {
        const LONG before = generation;
        if (before & 1) { YieldProcessor(); continue; }
        uint64_t checks = 0, culled = 0;
        U restored = 0, stock = 0, resets = 0, refused = 0;
        for (const Stripe& stripe : stripes) {
            for (;;) {
                const U seq = stripe.sequence;
                if (seq & 1) { YieldProcessor(); continue; }
                const uint64_t c = stripe.checks, h = stripe.culled;
                const U r = stripe.restored, s = stripe.stockHidden, b = stripe.resets, f = stripe.refusals;
                if (seq != stripe.sequence) continue;
                checks += c; culled += h; restored += r; stock += s; resets += b; refused += f;
                break;
            }
        }
        const U mask = installed, errors = failures, reason = lastRefusal;
        if (generation != before) continue;
        out[Version] = 1; out[Installed] = mask;
        out[ChecksLo] = static_cast<U>(checks); out[ChecksHi] = static_cast<U>(checks >> 32);
        out[CulledLo] = static_cast<U>(culled); out[CulledHi] = static_cast<U>(culled >> 32);
        out[Restored] = restored; out[StockHidden] = stock; out[StateResets] = resets;
        out[Refusals] = refused; out[Failures] = errors; out[LastRefusal] = reason;
        if (kntwr_capacity::active && table) {
            const U live = liveNodes;
            kntwr_capacity::Record(kntwr_capacity::FarCull, table, sizeof(Table),
                1024, 256, sizeof(Node), sizeof(Table)-1024*256*sizeof(Node),
                live, peakNodes, issuedNodes, fullestShard, live*sizeof(Node));
        }
        return;
    }
}
} // namespace kntwr_far_cull
