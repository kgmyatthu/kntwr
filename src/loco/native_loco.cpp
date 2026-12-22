#include <windows.h>
#include <psapi.h>
#include <intrin.h>
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>
#include <emmintrin.h>
#include <malloc.h>
#include <stdlib.h>
#include <algorithm>
#include <bit>
#include <new>
#include <array>
#include <utility>
#include "clones/kntwr_clones.h"
#include "native_loco.h"
#include "native_sweep.h"
#include "native_resolve.h"
#include "native_env.h"
#include "native_move_delta.h"
#include "../worker/kntwr_pool_observer.h"
#include "../core/kntwr_capacity_probe.h"
#include "../core/kntwr_attribution.h"

static_assert(sizeof(void*) == 4, "native locomotion is a Win32 x86 adapter");

namespace kntwr_loco {
namespace {
using U = uint32_t;
using TC0 = void (__thiscall*)(void*);
using Free = void (__cdecl*)(void*);
U g_delta;
Binding g_binding;
U g_words[WordCount];
U g_gateWords[GateWordCount];
U g_generation;
bool g_started;
bool g_stage;
U g_runDepth;
LARGE_INTEGER g_frequency;
// 14543B4 has a polymorphic 20-byte vector header. The other two objects are
// zero-constructed 16-byte headers, NOT embedded backing arrays. 801140 owns
// their growth via 444B40/FF7EF0. See the pinned cold tails/destructor sources.
alignas(16) U g_scratchFirst[5];
alignas(16) U g_scratchSecond[4];
alignas(16) U g_scratchThird[4];
U g_guards[3];
U g_serviceTargets[ServiceCount];
constexpr U kTraceCapacity = 256;
ServiceRecord g_trace[kTraceCapacity];
U g_traceCount;
U g_entityServices;
constexpr U kServiceFrames = 64;
struct ServiceFrame { U returnAddress, service; LARGE_INTEGER start; };
ServiceFrame g_serviceFrames[kServiceFrames];
U g_serviceDepth;
bool g_timingEnabled;
U g_timingWords[ServiceWordCount];
struct TimingTotals {
    unsigned long long cloneWall, serviceUnion;
    unsigned long long service[ServiceCount], maximum[ServiceCount];
} g_timingTotals;
volatile LONG g_timingSequence; // owner writes; monitor snapshots must not tear 64-bit QPC totals

// Sanity ceilings for ActivateOwned arguments ONLY: nothing is reserved at these sizes. Every real buffer is
// derived from the activation Capacity (movement slots from capacity.primary, grid from records/cells/memberships)
// and from the actual workers+caller count.
constexpr U kMaxPrimary = 131072, kMaxRecords = 262144, kMaxCells = 1048576, kMaxMembers = 2097152;
constexpr U kParallelRun = 256, kParallelChunks = 32, kPrivateBytes = 0x1DC;
// Owned-grid build geometry. The native cell id is (z << shift) + x, so z rows are contiguous cell ranges. The z rows
// are split into at most kGridStrips equal strips; a strip is the unit of ownership of both the per-chunk membership
// accounting (dispatch 1) and the cell scan/scatter (dispatch 2). Cells carry bit 31 while they hold a build tally.
constexpr U kGridStrips = 64, kGridMaxTasks = 2 * kParallelChunks, kGridTag = 0x80000000u, kNoSlot = ~0u;
U g_gridWords[GridWordCount], g_gridV2Words[GridV2WordCount], g_gridBuildWords[GridBuildWordCount], g_parallelWords[ParallelWordCount];
LONGLONG g_gridBuildTicks[4]; // registry, capture wall, plan, build wall: owner QPC ticks summed over successful builds
// Cross-epoch identity (the only per-record state the NEXT capture reads from the previous one). Double buffered
// and flipped; everything else in the published view is single-buffered and rewritten in place, because a view
// is invalid from Stage entry / grid capture entry onward.
struct GridIdentity {
    U count, occupied, memberships, epoch, reg; // reg: index of the registry buffer pair (record array + hash) this identity uses
    U *record, *serial, *incarnation, *active, *inserted, *hash;
};
struct alignas(64) GridChunkStat {
    U committed, fromRecord, births, reused, deactivations, removals;
    U birthBase, removed, multis, changed, tallied;
    U world, inactive;
};
// Everything besides the record bytes themselves that a published rectangle and a native cell address depend on. An
// incremental build requires it to equal the previous publication's, rounding control included.
struct GridGeometry { U shift, origin, maximum, nativeCells, model, scaleBits, bumpBits, mxcsr, cw; };
struct GridStore {
    kntwr_workload::Capacity cap;
    U chunks, hashSize, rowCap, slotMask;
    unsigned char* base;
    size_t bytes, allocBytes;
    GridIdentity id[2];
    U current; // index of the identity holding the last publication
    // Registry buffers: record array + identity hash in two pairs. Each identity points into one pair. A build whose primary
    // and secondary registry arrays are word-identical to the last publication's (regValid) shares that pair, so the
    // serial hash construction and every identity lookup disappear; a changed registry builds into the other pair.
    U *regRecord[2], *regHash[2], *rawSecondary;
    U regPrimary, regSecondary;
    bool regValid;
    U *team, *flags, *nodeType, *left, *right, *top, *bottom;
    float *x, *z, *y, *extent, *radius;
    // dense: published cell -> row+1; during a build the same words hold the bit-31 tagged membership tally.
    // fill: per-row scatter cursor. stripMembers/stripRows: chunk-major [chunks][kGridStrips] build accounting.
    U *committed, *dense, *cellIds, *offsets, *occupants, *fill, *stripMembers, *stripRows;
    // Per chunk: sorted strip buckets, then the sorted wide-record tail.
    U *buckets, *bucketStart, bucketCap;
    GridChunkStat* stats;
    // Incremental state (arrays carved only with grid_incremental): cnt = members per native cell of the published CSR (the
    // dense map cannot carry it: it must hold row+1); sig* = the +A8/+B0/+5C inputs of the build that last wrote each
    // record's rectangle; totals = members/rows per z strip of the publication. incValid: all of it, the published rects
    // and the dense map describe the same publication, so the next build may patch instead of recount.
    U *cnt, *sigNodes, *sigCap, *sigBump;
    U totalMembers[kGridStrips], totalRows[kGridStrips];
    GridGeometry geometry;
    bool incremental, incValid, mapped;
    U hold, holdLevel; // full builds still to run after an incremental build whose change share was too high; backoff level
    // Dense-map invariant: every word outside a live strip is zero. Dirty = a build started and never completed, so
    // the map may hold residual tallies anywhere and the next build clears all of it before counting.
    bool denseDirty;
    bool stripLive[kGridStrips];
    U liveStripHeight, liveShift; // geometry the live strips were published under
};
GridStore g_gridStore;
GridStore* g_grid; // null until ActivateOwned allocates the block
U g_gridModel;
U g_incarnation, g_storageBytes;
U g_storageWords[StorageWordCount]; // cached allocation breakdown; first eight words sum to g_storageBytes
U g_catalogStorage[CatalogStorageWordCount]; // cached catalog geometry breakdown; first five sum to StorageCatalog
static_assert(CatalogStorageWordCount == kntwr_resolve::CatalogStorageWordCount, "catalog breakdown width");
bool g_gridValid, g_gridCommittedReady;
GridView g_gridView;
struct PublicationEvent { U entity, which, receiver; }; // all four native link services are thiscall/no stack args
struct WorkerOccurrence {
    U entity, serial, ordinal, state, eventCount, queryCount;
    bool wrapper;
    alignas(16) unsigned char input[kPrivateBytes], output[kPrivateBytes];
    PublicationEvent events[4];
};
struct WorkerArena { WorkerOccurrence occurrences[kParallelRun]; };
WorkerArena* g_workers;
__declspec(thread) WorkerOccurrence* g_workerOccurrence;
U g_parallelInFlight;

// 0x6C0: the phase-2 LOCO_CLASS_WRAP clone reads the private receiver's +688 (pre-step word, always zero) past the 0x680 mover footprint.
constexpr U kOwnedBytes = 0x6C0, kOwnedPrefix = 0x200, kNoOccurrence = ~0u;
constexpr U kOwnedChunkMin = 32, kOwnedChunkMax = 256, kOwnedHistogram = 8;
constexpr U kOwnedClasses = 13, kOwnedVirtualWords = 0xF4 / 4;
constexpr DWORD kOwnedUnsupported = 0xE042B201;
enum OwnedState : unsigned char {
    OwnedUnprocessed, OwnedComputed, OwnedVerified, OwnedRefused, OwnedSkipped, OwnedCommitted,
    OwnedStored, OwnedStoredRelink
};
template <class T> inline T Raw(const unsigned char* p) { T v; memcpy(&v, p, sizeof(v)); return v; }
// Compact movement slot, one per worklist ordinal. The private receiver uses native offsets, but
// the slot retains only the audited footprint of the closed mover closure (all offsets are native receiver offsets):
//  * GUARD = every receiver byte the closure can read before writing it (live-in): MOVE 7F08F0 and WRAP 7F0260
//    operands, vf+74 (64C780 -> +1D8), 80DBF0 (+44), 80E9D0 (+160..+16B,+170), 814AA0 (+110,+116), the resolve/
//    sweep/env port views (+10,+18,+48..+5C,+60,+64,+D4..+DC,+110,+117,+13C,+174..+176,+188,+199,+1A8,+1F0,+B4..+B6),
//    the class predicate slots (+0 vptr, +67C handled separately) and the admission reads of OwnedReason (+0,+10,+18,
//    +28,+2C,+30,+A1,+A8,+B0,+B4,+B5,+EC,+170,+628). Compared again against the live receiver at commit.
//    +4 is guarded only for an admitted 54E920 receiver predicate; other links, +98, +AC and +5ED are owned/overwritten
//    by native service replay or latch rollover, not movement inputs.
//  * OUTPUT = every receiver dword the closure can write. A written dword is either guarded (so writing back an
//    unchanged value is exact) or rewritten on every committed path (ALWAYS_WRITTEN: +54,+B8,+BC,+C8,+CC).
//    The wrapper-only dwords (+14C,+150,+190,+1A4) are written by WRAP on every path and by MOVE never, so
//    they are stored in their own group and committed only for wrapper slots.
//  * Other padding and unread fields are untouched; the separately handled latch at +5EC and predicate at +67C
//    are described below. The +1D8 receiver is included despite lying beyond the bulk movement fields.
#ifdef KNTWR_LOCO_ORACLE
using Span = OwnedSpanForTest;
#else
struct Span { U offset, bytes; };
#endif
constexpr Span kGuardSpans[] = {
    {0x000, 4}, {0x010, 4}, {0x018, 4}, {0x028, 20}, {0x040, 8}, {0x048, 12}, {0x058, 64}, {0x0A0, 12},
    {0x0B0, 8}, {0x0C0, 8}, {0x0D0, 36}, {0x110, 8}, {0x12C, 4}, {0x13C, 4}, {0x160, 12}, {0x170, 8},
    {0x188, 8}, {0x194, 8}, {0x1A8, 4}, {0x1D8, 4}, {0x1F0, 4}, {0x628, 4}
};
constexpr Span kOutputSpans[] = {
    {0x010, 4}, {0x038, 4}, {0x040, 4}, {0x048, 16}, {0x064, 4}, {0x070, 40}, {0x0A0, 4}, {0x0B4, 56},
    {0x0F0, 4}, {0x13C, 4}, {0x174, 4}, {0x18C, 4}, {0x194, 8}, {0x1A8, 4}
};
constexpr Span kWrapperSpans[] = {{0x14C, 8}, {0x190, 4}, {0x1A4, 4}};
constexpr U kAlwaysWritten[] = {0x54, 0xB8, 0xBC, 0xC8, 0xCC};
constexpr size_t kGuardSpanCount = sizeof(kGuardSpans) / sizeof(Span), kOutputSpanCount = sizeof(kOutputSpans) / sizeof(Span),
                 kWrapperSpanCount = sizeof(kWrapperSpans) / sizeof(Span), kAlwaysWrittenCount = sizeof(kAlwaysWritten) / sizeof(U);
template <size_t N> constexpr U SpanTotal(const Span (&spans)[N]) { U total = 0; for (const Span& s : spans) total += s.bytes; return total; }
template <size_t N> constexpr std::array<U, N> SpanStarts(const Span (&spans)[N]) {
    std::array<U, N> starts{}; U total = 0;
    for (size_t i = 0; i < N; ++i) { starts[i] = total; total += spans[i].bytes; }
    return starts;
}
// Packed byte position of a receiver offset inside one span table; ~0u when the table does not cover it.
template <size_t N> constexpr U PackedOffset(const Span (&spans)[N], U offset) {
    U packed = 0;
    for (const Span& s : spans) { if (offset >= s.offset && offset < s.offset + s.bytes) return packed + offset - s.offset; packed += s.bytes; }
    return ~0u;
}
constexpr U kGuardBytes = SpanTotal(kGuardSpans), kOutputBytes = SpanTotal(kOutputSpans), kWrapperBytes = SpanTotal(kWrapperSpans);
constexpr auto kGuardStart = SpanStarts(kGuardSpans);
constexpr auto kOutputStart = SpanStarts(kOutputSpans);
constexpr auto kWrapperStart = SpanStarts(kWrapperSpans);
// Spans ascend, are disjoint, dword aligned and stay below `limit`; only the final guard span (+628) lies past the copied prefix.
template <size_t N> constexpr bool SpansOrdered(const Span (&spans)[N], U lastLimit, bool lastBeyondPrefix) {
    U end = 0;
    for (size_t i = 0; i < N; ++i) {
        const Span& s = spans[i];
        if (!s.bytes || ((s.offset | s.bytes) & 3) || s.offset < end) return false;
        end = s.offset + s.bytes;
        if (end > (i + 1 == N && lastBeyondPrefix ? lastLimit : kOwnedPrefix)) return false;
    }
    return true;
}
template <size_t N> constexpr bool SpansCover(const Span (&spans)[N], U offset) { return PackedOffset(spans, offset) != ~0u; }
constexpr bool OutputsProtected() {
    for (const Span& s : kOutputSpans) for (U at = s.offset; at < s.offset + s.bytes; at += 4) {
        bool always = false;
        for (U w : kAlwaysWritten) always |= w == at;
        if (!SpansCover(kGuardSpans, at) && !always) return false;
    }
    return true;
}
constexpr bool WrapperGroupsDisjoint() {
    for (const Span& w : kWrapperSpans) for (U at = w.offset; at < w.offset + w.bytes; at += 4)
        if (SpansCover(kOutputSpans, at)) return false;
    return true;
}
static_assert(SpansOrdered(kGuardSpans, 0x62C, true) && SpansOrdered(kOutputSpans, 0, false) && SpansOrdered(kWrapperSpans, 0, false),
              "movement footprint spans are ordered, dword aligned and inside the copied prefix");
static_assert(OutputsProtected(), "every committed dword is guarded or rewritten on every committed path");
static_assert(WrapperGroupsDisjoint(), "wrapper-only outputs never overlap the common outputs");
// Only used after an opaque callback has changed the list. No worker result is then a grid source.
struct ReplayVisit { U entity, serial, next, expected; };
struct OwnedSlot {
    U entity, services, inputPredicate;
    unsigned char reason, detail, serviceCount, active, wrapper, readsPredicate, inputLatch, resultLatches[2], readsLinkByte, inputLinkByte, classWrapper;
    unsigned char guard[kGuardBytes];
    union {
        unsigned char output[kOutputBytes + kWrapperBytes];
        ReplayVisit visit;
    };
};
template <size_t N, class F> __forceinline void EachSpanOf(F&& fn) {
    [&]<size_t... I>(std::index_sequence<I...>) { (fn(std::integral_constant<size_t, I>{}), ...); }(std::make_index_sequence<N>{});
}
template <U Offset> inline U GuardWord(const OwnedSlot& s) {
    constexpr U at = PackedOffset(kGuardSpans, Offset);
    static_assert(at != ~0u, "offset is outside the guard footprint");
    return Raw<U>(s.guard + at);
}
template <U Offset> inline unsigned char GuardByte(const OwnedSlot& s) {
    constexpr U at = PackedOffset(kGuardSpans, Offset);
    static_assert(at != ~0u, "offset is outside the guard footprint");
    return s.guard[at];
}
template <U Offset> inline U OutputWord(const OwnedSlot& s) {
    constexpr U at = PackedOffset(kOutputSpans, Offset);
    static_assert(at != ~0u, "offset is outside the output footprint");
    return Raw<U>(s.output + at);
}
template <U Bytes> inline U SpanDiff(const unsigned char* a, const unsigned char* b) {
    U diff = 0, i = 0;
    for (; i + 16 <= Bytes; i += 16)
        diff |= static_cast<U>(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(a + i)),
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(b + i)))) ^ 0xFFFF);
    for (; i < Bytes; i += 4) diff |= Raw<U>(a + i) ^ Raw<U>(b + i);
    return diff;
}
// `live` is the native receiver (guard reads +628 beyond the copied prefix); work is the private 0x680 receiver.
inline void GatherGuard(OwnedSlot& slot, const unsigned char* live) {
    EachSpanOf<kGuardSpanCount>([&](auto i) {
        constexpr Span s = kGuardSpans[decltype(i)::value];
        memcpy(slot.guard + kGuardStart[decltype(i)::value], live + s.offset, s.bytes);
    });
}
// The private vptr and selector latches are installed separately. Keep native
// offsets for the clone and its ports without copying padding or cold tails.
inline void GatherReceiver(unsigned char* work, const unsigned char* live) {
    memcpy(work + 0x10, live + 0x10, 12);
    memcpy(work + 0x28, live + 0x28, 0xF4 - 0x28);
    EachSpanOf<kGuardSpanCount>([&](auto i) {
        constexpr Span s = kGuardSpans[decltype(i)::value];
        if constexpr (s.offset >= 0x110 && s.offset < kOwnedPrefix)
            memcpy(work + s.offset, live + s.offset, s.bytes);
    });
}
inline void StoreReceiver(unsigned char* live, const unsigned char* work, bool wrapper) {
    EachSpanOf<kOutputSpanCount>([&](auto i) {
        constexpr Span s = kOutputSpans[decltype(i)::value];
        memcpy(live + s.offset, work + s.offset, s.bytes);
    });
    if (wrapper) EachSpanOf<kWrapperSpanCount>([&](auto i) {
        constexpr Span s = kWrapperSpans[decltype(i)::value];
        memcpy(live + s.offset, work + s.offset, s.bytes);
    });
    memcpy(live + 0x5EC, work + 0x5EC, 2);
}
inline void GatherOutput(OwnedSlot& slot, const unsigned char* work) {
    EachSpanOf<kOutputSpanCount>([&](auto i) {
        constexpr Span s = kOutputSpans[decltype(i)::value];
        memcpy(slot.output + kOutputStart[decltype(i)::value], work + s.offset, s.bytes);
    });
    EachSpanOf<kWrapperSpanCount>([&](auto i) {
        constexpr Span s = kWrapperSpans[decltype(i)::value];
        memcpy(slot.output + kOutputBytes + kWrapperStart[decltype(i)::value], work + s.offset, s.bytes);
    });
}
// True when every byte the worker could have read still holds the value it read (branch-free over the footprint).
inline bool OwnedGuardMatches(const OwnedSlot& slot, const unsigned char* live) {
    U diff = 0;
    EachSpanOf<kGuardSpanCount>([&](auto i) {
        constexpr Span s = kGuardSpans[decltype(i)::value];
        diff |= SpanDiff<s.bytes>(live + s.offset, slot.guard + kGuardStart[decltype(i)::value]);
    });
    diff |= static_cast<U>(live[0x5EC] ^ slot.inputLatch);
    if (slot.readsPredicate) diff |= Raw<U>(live + 0x67C) ^ slot.inputPredicate;
    if (slot.readsLinkByte) diff |= static_cast<U>(live[4] ^ slot.inputLinkByte);
    // 62A2B8 reads +62C only for parked non-battle receivers. Only equality to 4 matters.
    if (!slot.wrapper && GuardWord<0x628>(slot) && Raw<U>(live + 0x62C) == 4) return false;
    return diff == 0;
}
// Writes exactly the proven footprint; links/+98/+A8/+AC belong to the replayed native services.
inline void CommitOwnedFields(const OwnedSlot& slot) {
    unsigned char* const native = reinterpret_cast<unsigned char*>(static_cast<uintptr_t>(slot.entity));
    EachSpanOf<kOutputSpanCount>([&](auto i) {
        constexpr Span s = kOutputSpans[decltype(i)::value];
        memcpy(native + s.offset, slot.output + kOutputStart[decltype(i)::value], s.bytes);
    });
    if (slot.wrapper) EachSpanOf<kWrapperSpanCount>([&](auto i) {
        constexpr Span s = kWrapperSpans[decltype(i)::value];
        memcpy(native + s.offset, slot.output + kOutputBytes + kWrapperStart[decltype(i)::value], s.bytes);
    });
    memcpy(native + 0x5EC, slot.resultLatches, 2);
}
// The occurrence a participant is executing right now (service gates read it through TLS).
struct OwnedCurrent {
    U entity, ordinal, serial, services;
    unsigned char reason, detail, serviceCount;
    kntwr_env::Result environment;
};
// Heavy per-participant worker contexts. Created by ActivateOwned only, one per ACTUAL participant.
struct OwnedContexts {
    kntwr_sweep::WorkerContext sweep;
    kntwr_resolve::WorkerContext resolve;
    kntwr_env::WorkerContext env;
};
// Class-wrapper phase 2: one entry per real child of a worker-computed 0x132BA04 wrapper (pooled per stage, ordinal order
// via OwnedArena::cwInfo). Prefilled at gather (child, vtable, list, state); the proxy child's slot 0x36 records the
// 0x14A51A0 word it served, slot 1 records the 0x80BAC0 arguments (pose, heading dword) and sets `submitted`.
constexpr U kCwMaxChildren = 8, kCwChildTable = 0x1333714, kCwChildSlots = 0xD8 / 4 + 1;
struct CwEvent {
    U child, vtable, list, state;
    float pose[3];
    U heading;
    unsigned short word;
    unsigned char submitted, served;
};
constexpr U kTileTasks = 32, kTileShift = 3;
constexpr U kParent = 0x40, kWorld = 0x80;
static_assert(OwnedStoredRelink + kTileTasks < kParent);
struct StoreTotals {
    U records, active, wrapper, battle, f0, initialA3, services, skipped;
    U parkedDirect, parkedWrap;
    U headUses, headFallbacks, headChanges;
    U tileUses, tileFallbacks, tileCrossings;
    U unsubmitted, cancelled;
    U gates[GateWordCount];
};
// The soft-grid node pool is disjoint from the movement receiver. Confirm
// every native +18 head in a dense pass over independent addresses before
// leaving this chunk; links cannot run until all chunks have joined.
struct HeadBatch {
    struct Item { U node, expected, ordinal; } items[kOwnedChunkMax * 4];
    unsigned char changed[kOwnedChunkMax * 4];
    // Count changes already require a relink. The other end of the array
    // holds their old nodes, which only need a same-tile test.
    U size = 0, tiles = 0, heads, tileMask;
};
struct OwnedParticipant {
    kntwr_clone_set clones{};
    U first[5]{}, second[4]{}, third[4]{};
    OwnedContexts* ctx = nullptr;
    OwnedCurrent current{};
    LONGLONG maximum = 0;
    LONGLONG longestStart = 0, unwindStart = 0, unwindMax = 0;
    U longestIndex = 0, thread = 0, unwinds = 0;
    size_t scratchBytes = 0;
    ULONGLONG cpu100ns = 0, cpuAtMaximum100ns = 0;
    // Per-dispatch chunk accounting, written only by the thread that acquired this participant and folded by PrepareOwned after
    // the join (no locked operation per chunk). Timing/CPU/histogram are measured only outside --loco-quiet.
    U computed = 0, refused = 0, chunks = 0, inlineChunks = 0, chunkTimeUs = 0, histogram[8] = {};
    U narrow = 0;
    U emptySweeps = 0, emptyResolves = 0, emptyEnv = 0, geometryFallbacks = 0;
    U groundMoving = 0, groundStill = 0;
    bool emptyGeometry = false;
    LONGLONG started = 0, finished = 0;
    ULONGLONG firstCpu = 0, runCpu = 0;
    U lane = 0;
    bool isOwner = false;
    volatile LONG storeHead = 0; // 1-based stack of this participant's kernel chunks
    StoreTotals stores{};
    HeadBatch heads;
    // Class-wrapper phase 2: first pooled event of the current occurrence, selector inputs for OwnedSelect, proxy children
    // ({private child vtable, child index}) and the private child array installed at work+0x670.
    U cwBase = 0;
    bool cwWrapper = false, cwInitialA3 = false;
    U cwProxy[kCwMaxChildren][2]{};
    U cwList[kCwMaxChildren]{};
    // Private receiver. Bytes outside the copied prefix/latches/+67C are never read by the closed closure and stay zero
    // (a phase-2 class wrapper sets +224/+66C/+670 for its own call and clears them afterwards).
    alignas(64) unsigned char work[kOwnedBytes]{};
};
struct OwnedArena {
    kntwr_sweep::WorkerScene scene;
    kntwr_resolve::WorkerCatalog catalog;
    OwnedParticipant* participants[kParallelChunks]{}; // only participantsCount entries are ever allocated
    U virtualTables[kOwnedClasses][kOwnedVirtualWords];
    bool classRoute[kOwnedClasses]{}, predicate67C[kOwnedClasses]{}, predicateLinkByte[kOwnedClasses]{};
    bool groundRoute = false, groundRects = false;
    unsigned char* movement = nullptr; // one block: slots | worklist | states [| cwInfo | cwEvents], all sized by capacity.primary
    U movementBytes = 0;
    OwnedSlot* slots = nullptr;
    unsigned char* states = nullptr;
    U slotCapacity = 0;
    U* worklist = nullptr;
    unsigned char groundRow[kMaxPrimary]{}; // Packed ground pose instead of a full receiver guard.
    // One bit per 1 KiB of x86 address space. Aliases can only cause an extra full guard.
    U touched[1u << 17];
    U excluded[1u << 17]; // repeated receivers during kernels; add relocation targets only after the join
    U storeNext[(kMaxPrimary + kOwnedChunkMin - 1) / kOwnedChunkMin];
    void Exclude(U entity) { excluded[entity >> 15] |= 1u << ((entity >> 10) & 31); }
    bool Excluded(U entity) const { return (excluded[entity >> 15] & (1u << ((entity >> 10) & 31))) != 0; }
    bool Touch(U entity) {
        U& word = touched[entity >> 15];
        const U bit = 1u << ((entity >> 10) & 31);
        const U old = word;
        word |= bit;
        return (old & bit) != 0;
    }
    U* cwInfo = nullptr;       // per ordinal: children << 24 | first pooled event (phase-2 class wrappers only, else 0)
    CwEvent* cwEvents = nullptr; // capacity.primary entries; exhaustion refuses the occurrence (needs_capacity)
    volatile LONG cwNext = 0;
    U activationModel = 0;
    bool activated = false;
    U list = 0, count = 0, participantsCount = 0, owner = 0, mxcsr = 0, chunkSize = 0, chunks = 0;
    U uniqueCount = 0;
    U failureReason = OwnedNeedsUnit;
    unsigned short cw = 0;
    bool valid = false, fused = false, narrow = false, unique = false;
    bool sparse = false;
    volatile LONG epoch = 0, nextParticipant = 0, overflow = 0;
};
static_assert(sizeof(OwnedSlot) == kOwnedSlotBytes, "published movement slot width");
OwnedArena* g_owned;
U g_ownedWords[OwnedWordCount], g_locoBindings[KNTWR_BIND_COUNT];
U g_ownedDetails[OwnedDetailWordCount], g_ownedPhase[OwnedPhaseWordCount];
U g_storeWords[StoreWordCount];
U g_tickPass[TickPassWordCount];
U g_fusion[FusionWordCount];
U g_repeat[RepeatWordCount];
U g_gridMap[GridMapWordCount];
U g_steady[SteadyWordCount];
U g_ground[GroundWordCount];
U g_motion[MotionWordCount];
U g_stream[StreamWordCount];
U g_tail[TailWordCount];
U g_stalls[StallWordCount];
U g_ownedLoad[OwnedLoadWordCount];
LONGLONG g_replayCommitTicks, g_replayFallbackTicks;
U g_ownedReplaySeq, g_ownedFallbackSeq;
bool g_quiet;
// Class-wrapper phase 2: 0 off, 2 live. g_cwChildSlots: the World agent table really has 80BAC0/5E4C60 at +4/+D8.
U g_cwMode;
bool g_cwChildSlots;
U g_cwChildTable[kCwChildSlots];
U g_stageEntity, g_stageOrdinal;
__declspec(thread) OwnedCurrent* g_ownedOccurrence;
__declspec(thread) OwnedParticipant* g_ownedParticipant;
__declspec(thread) LONG g_ownedEpoch;
#ifdef KNTWR_LOCO_ORACLE
OwnedServiceObserverForTest g_ownedObserver;
void ObserveOwned(U entity, U service, U ordinal, OwnedTestPhase phase) {
    if (g_ownedObserver) g_ownedObserver(entity, static_cast<Service>(service), ordinal, phase);
}
#endif
U g_stageGatherTarget, g_stageResetTarget, g_stagingReturn;
LONGLONG g_stagingStart;
bool g_stagingActive;
enum OccurrenceState : U { Ready, Computed, Faulted };
struct ParallelJob { U count, chunks, owner, mxcsr; unsigned short cw; };
enum GridPhase : U { GridPhaseCapture, GridPhaseBuild };
// Contiguous run of active strips owned by one build task: it scans those strips' cells, assigns rows and
// membership offsets from the exact bases the owner computed, and scatters the records that touch them.
struct GridTask { U first, last, rowBase, rowEnd, memberBase, memberEnd; };
// A publication uses two dispatches:
//   1. capture (record chunks): snapshot, identity, node validation, bounds, per-cell tally, per-chunk strip totals,
//      committed-ordinal -> slot mapping;
//   2. build (tasks, then record chunks): per-strip cell scan -> rows/offsets/dense, in-order scatter, and
//      the incarnation/accounting finish.
// No chunk waits for another chunk of the same dispatch. Every cross-chunk dependency (strip totals, row and
// offset bases, birth prefix) is resolved by the owner between the dispatches, so serial, reversed and concurrent
// dispatchers publish identical output.
struct GridJob {
    GridStore* store;
    GridIdentity* next;
    const GridIdentity* old;
    U phase, chunks, tasks, members, rows, incarnationBase, committedCount;
    U shift, origin, maximum, cells, nativeCells, mxcsr, stripHeight, strips, activeStrips;
    float scale, bump;
    U stable, stripBits; // stable: registry shared with the previous publication; stripBits: log2(stripHeight), 32 if not a power of two
    CoverGeometry geometry;
    U incremental; // Patch the previous publication’s counts.
    bool alignedList, map, mapped, ground;
    unsigned short cw;
    volatile LONG failure, mismatches, unsupported;
    LONGLONG wallTicks[2]; // Capture and build dispatches.
    U active[kGridStrips], stripRows[kGridStrips], stripMembers[kGridStrips];
    GridTask task[kGridMaxTasks];
};

inline U Address(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
inline void* P(U address) { return reinterpret_cast<void*>(static_cast<uintptr_t>(address)); }
inline U V(U va) { return va + g_delta; }
inline U D(U address) { return *reinterpret_cast<const U*>(static_cast<uintptr_t>(address)); }
inline uint8_t B(U address) { return *reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(address)); }
inline void Call(U address, U receiver) { reinterpret_cast<TC0>(address)(P(receiver)); }
inline void Max(U word, U value) { if (g_words[word] < value) g_words[word] = value; }
inline LONGLONG Now() {
    if (!kntwr_attribution::enabled) return 0;
    LARGE_INTEGER value;
    QueryPerformanceCounter(&value);
    return value.QuadPart;
}
inline U Microseconds(LONGLONG ticks) {
    if (!ticks) return 0;
    return static_cast<U>((static_cast<unsigned long long>(ticks) * 1000000ull) /
                          static_cast<unsigned long long>(g_frequency.QuadPart));
}

// Clock pairs belong to one thread. Never subtract cycles across lanes or
// convert them to time using a presumed CPU frequency.
struct Stamp { LONGLONG wall; ULONGLONG cycles; };
enum GapKind : U { PhaseBody, ToFirstClaim, InChunk, BetweenClaims, DispatchReturn, NoClaim };
struct Gap {
    LONGLONG ticks;
    ULONGLONG cycles;
    U phase, kind, chunk;
    void Observe(Stamp a, Stamp b, U where, U what, U index = ~0u) {
        if (b.wall - a.wall > ticks)
            *this = {b.wall - a.wall, a.cycles && b.cycles >= a.cycles ? b.cycles - a.cycles : 0, where, what, index};
    }
    void Write(U* out) const {
        out[0] = phase; out[1] = kind; out[2] = chunk; out[3] = Microseconds(ticks);
        memcpy(out + 4, &cycles, sizeof(cycles));
    }
};
struct alignas(64) ClaimClock {
    Stamp first, last;
    Gap gap;
    U thread, priority, disabled, chunk;
};
struct StageClock {
    Stamp start, edge, post;
    Gap gap;
    U phase;
    volatile LONG claims, failures;
    ClaimClock lanes[kParallelChunks];
    Stamp elapsed[ClockPhaseCount];
    void Account(U which, Stamp a, Stamp b) {
        elapsed[which].wall += b.wall - a.wall;
        if (a.cycles && b.cycles >= a.cycles) elapsed[which].cycles += b.cycles - a.cycles;
    }
};
StageClock g_clock;
U g_clocks[ClockWordCount], g_clockSnapshot[ClockWordCount];
volatile LONG g_clockSequence;
U g_worst[WorstWordCount];
volatile LONG g_worstSequence;
bool g_measure;
ULONGLONG g_dispatchSerial;
__declspec(thread) ULONGLONG g_claimSerial;
__declspec(thread) ClaimClock* g_claim;

Stamp ReadStamp() {
    Stamp s{Now()};
    if (!QueryThreadCycleTime(GetCurrentThread(), &s.cycles)) _InterlockedIncrement(&g_clock.failures);
    return s;
}
void Priority(U& priority, U& disabled) {
    BOOL noBoost;
    priority = static_cast<U>(GetThreadPriority(GetCurrentThread()));
    disabled = GetThreadPriorityBoost(GetCurrentThread(), &noBoost) ? static_cast<U>(noBoost) : ~0u;
    if (disabled == ~0u || priority == THREAD_PRIORITY_ERROR_RETURN) _InterlockedIncrement(&g_clock.failures);
}
void MarkPhase(U phase) {
    if (!g_measure) return;
    const Stamp at = ReadStamp();
    g_clock.Account(phase, g_clock.edge, at);
    g_clock.gap.Observe(g_clock.edge, at, phase, PhaseBody);
    g_clock.edge = at;
}
void PostDispatch(U phase, U preceding) {
    if (!g_measure) return;
    ++g_dispatchSerial;
    g_clock.claims = 0;
    g_clock.phase = phase;
    MarkPhase(preceding);
    g_clock.post = g_clock.edge;
}
// Only the first claim on a lane reserves a row.
inline void BeginClaim(U chunk) {
    if (!g_measure) return;
    const Stamp at = ReadStamp();
    if (g_claimSerial != g_dispatchSerial) {
        g_claimSerial = g_dispatchSerial;
        const U i = static_cast<U>(_InterlockedIncrement(&g_clock.claims) - 1);
        if (i >= kParallelChunks) { g_claim = nullptr; _InterlockedIncrement(&g_clock.failures); return; }
        g_claim = &g_clock.lanes[i];
        g_claim->thread = GetCurrentThreadId();
        g_claim->first = at;
        g_claim->gap = {};
        Priority(g_claim->priority, g_claim->disabled);
    } else if (g_claim) g_claim->gap.Observe(g_claim->last, at, g_clock.phase, BetweenClaims, chunk);
    if (g_claim) { g_claim->last = at; g_claim->chunk = chunk; }
}
inline void EndClaim() {
    if (!g_measure || !g_claim) return;
    const Stamp at = ReadStamp();
    g_claim->gap.Observe(g_claim->last, at, g_clock.phase, InChunk, g_claim->chunk);
    g_claim->last = at;
}
U ClockBin(U us) { return us < 1000 ? 0 : us < 5000 ? 1 : us < 20000 ? 2 : us < 50000 ? 3 : 4; }
void AddCycles(U* out, ULONGLONG delta) {
    ULONGLONG sum;
    memcpy(&sum, out, sizeof(sum));
    sum += delta;
    memcpy(out, &sum, sizeof(sum));
}
ULONGLONG Cycles(Stamp a, Stamp b) { return a.cycles && b.cycles >= a.cycles ? b.cycles - a.cycles : 0; }
void FinishDispatch() {
    if (!g_measure) return;
    const Stamp end = ReadStamp(), post = g_clock.post;
    g_clock.edge = end;
    const U phase = g_clock.phase, us = Microseconds(end.wall - post.wall);
    const ULONGLONG cycles = Cycles(post, end);
    g_clock.Account(phase, post, end);
    U* row = g_clocks + ClockRows + 7 * (phase - 1);
    ++row[0]; row[1] += us; AddCycles(row + 2, cycles);
    if (row[0] == 1 || us > row[4]) { row[4] = us; memcpy(row + 5, &cycles, sizeof(cycles)); }
    ++g_clocks[ClockDispatches];
    const U used = (std::min)(kParallelChunks, static_cast<U>(g_clock.claims));
    const ClaimClock *owner = nullptr, *last = nullptr;
    U wake = 0;
    for (U i = 0; i < used; ++i) {
        const ClaimClock& lane = g_clock.lanes[i];
        if (lane.thread == g_words[OwnerThread]) owner = &lane;
        else wake = (std::max)(wake, Microseconds(lane.first.wall - post.wall));
        if (!last || lane.last.wall > last->last.wall) last = &lane;
    }
    // The shared dispatcher exposes no barrier hook. This is an upper bound:
    // last owner body to return, or the entire dispatch if it claimed no work.
    Gap gap{};
    if (owner) {
        gap = owner->gap;
        gap.Observe(post, owner->first, phase, ToFirstClaim);
        gap.Observe(owner->last, end, phase, DispatchReturn, owner->chunk);
    } else gap.Observe(post, end, phase, NoClaim);
    if (gap.ticks > g_clock.gap.ticks) g_clock.gap = gap;
    const U tail = owner ? Microseconds(end.wall - owner->last.wall) : us;
    ++g_clocks[ClockWakeHistogram + ClockBin(wake)];
    ++g_clocks[ClockTailHistogram + ClockBin(tail)];
    if (g_clocks[ClockDispatchStage] && us <= g_clocks[ClockDispatchUs]) return;
    g_clocks[ClockDispatchStage] = g_words[Calls];
    g_clocks[ClockDispatchPhase] = phase;
    g_clocks[ClockPostUs] = Microseconds(post.wall - g_clock.start.wall);
    g_clocks[ClockDispatchUs] = us;
    memcpy(g_clocks + ClockDispatchCycles, &cycles, sizeof(cycles));
    g_clocks[ClockOwner] = g_words[OwnerThread];
    g_clocks[ClockClaims] = used;
    g_clocks[ClockWakeUs] = wake;
    g_clocks[ClockTailUs] = tail;
    gap.Write(g_clocks + ClockOwnerGap);
    memset(g_clocks + ClockLastThread, 0, (ClockRows - ClockLastThread) * sizeof(U));
    for (U i = 0; i < used; ++i) {
        const ClaimClock& lane = g_clock.lanes[i];
        U* out = g_clocks + ClockLanes + 5 * i;
        out[0] = lane.thread; out[1] = lane.priority; out[2] = lane.disabled;
        out[3] = Microseconds(lane.first.wall - post.wall); out[4] = Microseconds(lane.last.wall - post.wall);
        if (&lane != last) continue;
        g_clocks[ClockLastThread] = lane.thread;
        g_clocks[ClockFirstUs] = out[3]; g_clocks[ClockFinishUs] = out[4];
        AddCycles(g_clocks + ClockLastCycles, Cycles(lane.first, lane.last));
        lane.gap.Write(g_clocks + ClockLastGap);
    }
}
void FinishClock(U us) {
    MarkPhase(ClockCleanup);
    g_measure = false;
    const ULONGLONG cycles = Cycles(g_clock.start, g_clock.edge);
    ++g_clocks[ClockStages];
    g_clocks[ClockStageUs] += us;
    AddCycles(g_clocks + ClockStageCycles, cycles);
    const U gapUs = Microseconds(g_clock.gap.ticks);
    ++g_clocks[ClockHistogram + ClockBin(gapUs)];
    if (gapUs >= 20000) ++g_clocks[ClockSlowGaps + g_clock.gap.phase];
    if (!g_clocks[ClockPeakStage] || us > g_clocks[ClockPeakUs]) {
        g_clocks[ClockPeakStage] = g_words[Calls];
        g_clocks[ClockPeakUs] = us;
        memcpy(g_clocks + ClockPeakCycles, &cycles, sizeof(cycles));
        g_clocks[ClockPeakThread] = g_words[OwnerThread];
        g_clocks[ClockProcessClass] = GetPriorityClass(GetCurrentProcess());
        if (!g_clocks[ClockProcessClass]) ++g_clock.failures;
        Priority(g_clocks[ClockPriority], g_clocks[ClockBoostDisabled]);
        g_clock.gap.Write(g_clocks + ClockPeakGap);
    }
    g_clocks[ClockFailures] += g_clock.failures;
    _InterlockedIncrement(&g_clockSequence);
    memcpy(g_clockSnapshot, g_clocks, sizeof(g_clocks));
    _InterlockedIncrement(&g_clockSequence);
}

inline float Float(U address) { return *reinterpret_cast<const float*>(static_cast<uintptr_t>(address)); }
inline U GridStripOf(const GridJob& job, U z) { return job.stripBits < 32 ? z >> job.stripBits : z / job.stripHeight; }
inline bool SameWords(const void* a, const void* b, U words) { return !words || !memcmp(a, b, static_cast<size_t>(words) * sizeof(U)); }
void Prefault(void* base, size_t bytes);
// Hash capacity: power of two, at most 2/3 loaded at full record capacity.
U HashSizeFor(U records) { U size = 16; while (size < records + records / 2 + 1) size <<= 1; return size; }
// Smallest b >= 1 with 2^b >= values.
U BitsFor(U values) { U bits = 1; while (bits < 31 && (1u << bits) < values) ++bits; return bits; }
bool ValidCapacity(const kntwr_workload::Capacity& c) {
    return c.primary && c.primary <= kMaxPrimary && c.records >= c.primary && c.cells && c.memberships &&
        c.records <= kMaxRecords && c.cells <= kMaxCells && c.memberships <= kMaxMembers;
}
// Carves (or, with base==null, only sizes) the single grid block. Each array is padded to 64 bytes.
// words: identity 2*4R | registry 2*(R+H) | rawSecondary R | view 12R | committed R | dense C | cellIds Q | offsets Q+1 |
// occupants M | fill Q | stripMembers chunks*64 | stripRows chunks*64 | buckets 2*chunks*ceil(R/chunks) + chunks*65 |
// stats chunks*64B, with R=records, H=HashSizeFor(R), Q=min(cells,memberships), M=memberships, C=cells.
struct GridCarve {
    unsigned char* base;
    unsigned long long offset;
    template <class T> T* Take(unsigned long long count) {
        T* const p = base ? reinterpret_cast<T*>(base + offset) : nullptr;
        offset += (count * sizeof(T) + 63) & ~63ull;
        return p;
    }
};
unsigned long long CarveGrid(const kntwr_workload::Capacity& c, U chunks, GridStore& s, unsigned char* base, bool incremental) {
    GridCarve m = {base, 0};
    const U R = c.records, H = HashSizeFor(R), C = c.cells, M = c.memberships, Q = (std::min)(C, M);
    s.cap = c; s.chunks = chunks; s.hashSize = H; s.rowCap = Q;
    s.slotMask = (1u << BitsFor(R + 1)) - 1; // identity hash entries carry slot+1 in the low bits and a hash tag above
    for (GridIdentity& id : s.id) {
        id.serial = m.Take<U>(R); id.incarnation = m.Take<U>(R); id.active = m.Take<U>(R); id.inserted = m.Take<U>(R);
    }
    for (U k = 0; k < 2; ++k) { s.regRecord[k] = m.Take<U>(R); s.regHash[k] = m.Take<U>(H); }
    s.rawSecondary = m.Take<U>(R);
    for (U k = 0; k < 2; ++k) { s.id[k].record = s.regRecord[k]; s.id[k].hash = s.regHash[k]; s.id[k].reg = k; }
    s.team = m.Take<U>(R); s.flags = m.Take<U>(R); s.nodeType = m.Take<U>(R);
    s.left = m.Take<U>(R); s.right = m.Take<U>(R); s.top = m.Take<U>(R); s.bottom = m.Take<U>(R);
    s.x = m.Take<float>(R); s.z = m.Take<float>(R); s.y = m.Take<float>(R); s.extent = m.Take<float>(R); s.radius = m.Take<float>(R);
    s.committed = m.Take<U>(R); s.dense = m.Take<U>(C);
    s.cellIds = m.Take<U>(Q); s.offsets = m.Take<U>(Q + 1ull);
    s.occupants = m.Take<U>(M); s.fill = m.Take<U>(Q);
    s.stripMembers = m.Take<U>(static_cast<unsigned long long>(chunks) * kGridStrips);
    s.stripRows = m.Take<U>(static_cast<unsigned long long>(chunks) * kGridStrips);
    s.bucketCap = 2 * ((R + chunks - 1) / chunks);
    s.buckets = m.Take<U>(static_cast<unsigned long long>(chunks) * s.bucketCap);
    s.bucketStart = m.Take<U>(static_cast<unsigned long long>(chunks) * (kGridStrips + 1));
    s.stats = m.Take<GridChunkStat>(chunks);
    s.incremental = incremental;
    if (incremental) { s.cnt = m.Take<U>(C); s.sigNodes = m.Take<U>(R); s.sigCap = m.Take<U>(R); s.sigBump = m.Take<U>(R); }
    return m.offset;
}
// Reserves, carves and prefaults one store (page-rounded single block).
bool AllocateStore(GridStore& store, const kntwr_workload::Capacity& c, U chunks, bool incremental) {
    GridStore plan = {};
    const unsigned long long bytes = CarveGrid(c, chunks, plan, nullptr, incremental);
    if (bytes > 0x7FFFFFFFull) return false;
    const unsigned long long allocation = (bytes + 4095) & ~4095ull;
    unsigned char* const base = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, static_cast<SIZE_T>(allocation), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!base) return false;
    store = GridStore{};
    CarveGrid(c, chunks, store, base, incremental);
    store.base = base; store.bytes = static_cast<size_t>(bytes);
    store.allocBytes = static_cast<size_t>(allocation);
    Prefault(base, static_cast<size_t>(allocation)); // every page, before hook publication
    return true;
}
void ReleaseGrid() {
    if (g_gridStore.base) VirtualFree(g_gridStore.base, 0, MEM_RELEASE);
    g_gridStore = GridStore{};
    g_grid = nullptr;
}
// Record chunks of the grid dispatches: several per participant, claimed dynamically, so a participant that is slow (shared
// core, descheduled, cold lines) does not decide the wall time of the whole dispatch.
constexpr U kGridChunksPerParticipant = 3;
U GridChunkCount() { return (std::min)(kParallelChunks, (std::max)(1u, g_binding.workers + 1) * kGridChunksPerParticipant); }
bool AllocateGrid(const kntwr_workload::Capacity& c) {
    const U chunks = GridChunkCount();
    if (!AllocateStore(g_gridStore, c, chunks, g_binding.grid_incremental)) return false;
    g_grid = &g_gridStore;
    g_gridWords[GridBytes] = static_cast<U>(g_gridStore.bytes);
    return true;
}
bool GridCovers(const kntwr_workload::Capacity& c) {
    const kntwr_workload::Capacity& a = g_gridStore.cap;
    return c.primary <= a.primary && c.records <= a.records && c.cells <= a.cells && c.memberships <= a.memberships;
}
U SaturatedWord(unsigned long long value) { return value > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<U>(value); }
// Every owned allocation, retained capacities included, split into the cached breakdown. Called once per
// activation event, never per tick. The first eight words sum to the returned total (barring saturation).
U ComputeStorage() {
    unsigned long long movement = 0, grid = 0, scene = 0, catalog = 0, participants = 0, sweep = 0, resolve = 0, env = 0;
    memset(g_storageWords, 0, sizeof(g_storageWords)); memset(g_catalogStorage, 0, sizeof(g_catalogStorage));
    if (g_workers) participants += sizeof(WorkerArena);
    if (g_grid) grid = g_gridStore.allocBytes;
    if (g_owned) {
        const OwnedArena& arena = *g_owned;
        participants += sizeof(OwnedArena);
        movement = arena.movementBytes;
        scene = kntwr_sweep::HeapBytes(arena.scene); catalog = kntwr_resolve::HeapBytes(arena.catalog);
        kntwr_resolve::SampleCatalogStorage(arena.catalog, g_catalogStorage);
        for (U i = 0; i < arena.participantsCount; ++i) {
            const OwnedParticipant* participant = arena.participants[i];
            if (!participant) continue;
            participants += sizeof(OwnedParticipant) + participant->clones.allocation_bytes;
            if (participant->ctx) {
                participants += sizeof(OwnedContexts);
                sweep += kntwr_sweep::HeapBytes(participant->ctx->sweep);
                resolve += kntwr_resolve::HeapBytes(participant->ctx->resolve);
                env += kntwr_env::HeapBytes(participant->ctx->env);
            }
        }
        kntwr_sweep::SampleCounts(arena.scene, g_storageWords + StorageSceneNodes);
    }
    g_storageWords[StorageMovement] = SaturatedWord(movement); g_storageWords[StorageGrid] = SaturatedWord(grid);
    g_storageWords[StorageScene] = SaturatedWord(scene); g_storageWords[StorageCatalog] = SaturatedWord(catalog);
    g_storageWords[StorageParticipants] = SaturatedWord(participants); g_storageWords[StorageSweep] = SaturatedWord(sweep);
    g_storageWords[StorageResolve] = SaturatedWord(resolve); g_storageWords[StorageEnv] = SaturatedWord(env);
    return SaturatedWord(movement + grid + scene + catalog + participants + sweep + resolve + env);
}
inline U GridHash(U record) { return (record >> 4) * 2654435761u; }
// Identity hash entry = (high product bits & ~slotMask) | (slot + 1): a non-matching probe is rejected by the tag
// without touching the record array; a tag match is always confirmed against the full record address.
U GridSlot(const GridStore& s, const GridIdentity& id, U record) {
    const U product = GridHash(record), mask = s.hashSize - 1, tagMask = ~s.slotMask;
    for (U h = product & mask;; h = (h + 1) & mask) {
        const U entry = id.hash[h];
        if (!entry) return kNoSlot;
        if (!((entry ^ product) & tagMask)) {
            const U slot = (entry & s.slotMask) - 1;
            if (id.record[slot] == record) return slot;
        }
    }
}
// Atomic maximum: duplicate occurrences of one record keep the highest committed ordinal, like the old serial scan.
inline void GridRaiseCommitted(U& word, U value) {
    volatile LONG* const target = reinterpret_cast<volatile LONG*>(&word);
    LONG current = _InterlockedCompareExchange(target, 0, 0);
    while (current < static_cast<LONG>(value)) {
        const LONG seen = _InterlockedCompareExchange(target, static_cast<LONG>(value), current);
        if (seen == current) break;
        current = seen;
    }
}
void GridFail(GridJob& job) { _InterlockedExchange(&job.failure, 1); }
void GridMismatch(GridJob& job) { _InterlockedIncrement(&job.mismatches); GridFail(job); }
inline void GridRange(U n, U chunks, U chunk, U& begin, U& end) {
    const U size = (n + chunks - 1) / chunks;
    begin = (std::min)(n, chunk * size); end = (std::min)(n, begin + size);
}
// First touch of a cell in this build replaces whatever the previous publication left there with tag|1; later touches
// add one. Exactly one caller observes the first touch (true), whichever chunk it is, so the per-strip row counts the
// owner derives are exact and schedule independent. Nothing reads a tally before the dispatch has joined.
inline bool GridTally(U& word) {
    volatile LONG* const target = reinterpret_cast<volatile LONG*>(&word);
    LONG current = *target;
    for (;;) {
        const LONG next = (static_cast<U>(current) & kGridTag) ? current + 1 : static_cast<LONG>(kGridTag | 1u);
        const LONG seen = _InterlockedCompareExchange(target, next, current);
        if (seen == current) return !(static_cast<U>(current) & kGridTag);
        current = seen;
    }
}
// Dispatch 1 (record chunks): snapshot, identity, node validation, bounds, per-cell tally, per-chunk strip totals.
void GridCaptureRecord(GridJob& job, U i, U chunk) {
    GridStore& s = *job.store;
    GridIdentity& b = *job.next;
    const GridIdentity& old = *job.old;
    GridChunkStat& stat = s.stats[chunk];
    const U record = b.record[i];
    s.left[i] = s.right[i] = s.top[i] = s.bottom[i] = b.inserted[i] = s.nodeType[i] = 0;
    if (!record) { b.serial[i] = b.incarnation[i] = s.team[i] = s.flags[i] = b.active[i] = 0;
        s.x[i] = s.y[i] = s.z[i] = s.extent[i] = s.radius[i] = 0; return; }
    b.serial[i] = D(record + 0x2C); s.team[i] = D(record + 0x44); s.flags[i] = D(record + 0x38);
    b.active[i] = B(record + 0x30); b.inserted[i] = D(record + 0xAC);
    const U previous = job.stable ? i : GridSlot(s, old, record); // a shared registry keeps every record at its slot
    if (previous < old.count && old.serial[previous] == b.serial[i]) {
        b.incarnation[i] = old.incarnation[previous];
        stat.deactivations += old.active[previous] && !b.active[i];
        stat.removals += old.inserted[previous] && !b.inserted[i];
    } else {
        // The finish phase assigns births in record order from the owner's per-chunk prefix.
        b.incarnation[i] = 0; ++stat.births;
        stat.reused += previous < old.count;
    }
    const unsigned char* const pose = static_cast<const unsigned char*>(P(record + 0x48));
    memcpy(&s.x[i], pose, sizeof(float)); memcpy(&s.y[i], pose + 4, sizeof(float));
    memcpy(&s.z[i], pose + 8, sizeof(float)); memcpy(&s.extent[i], pose + 12, sizeof(float));
    memcpy(&s.radius[i], pose + 16, sizeof(float));
    if (!b.inserted[i]) return; // AC, not activity/A1, owns grid absence.
    const U nodes = D(record + 0xA8), cap = D(record + 0xB0);
    const bool bump = B(record + 0x5C) == 1;
    const CoverRect rect = CoverRecord(s.x[i], s.z[i], s.radius[i], bump, job.geometry);
    const U left = rect.left, right = rect.right, top = rect.top, bottom = rect.bottom;
    // Grid admission bounds area by job.cells (a U): width*height <=
    // (maximum+1)^2 <= (maximum<<shift)+maximum+1. No 64-bit product needed.
    if (!nodes || left > right || top > bottom || b.inserted[i] > cap ||
        (right - left + 1) * (bottom - top + 1) != b.inserted[i]) {
        GridMismatch(job); return;
    }
    s.left[i] = left; s.right[i] = right; s.top[i] = top; s.bottom[i] = bottom;
    s.nodeType[i] = D(nodes);
    if (s.sigNodes) { s.sigNodes[i] = nodes; s.sigCap[i] = cap; s.sigBump[i] = bump; } // inputs of this rectangle
    U* const stripMembers = s.stripMembers + static_cast<size_t>(chunk) * kGridStrips;
    U* const stripRows = s.stripRows + static_cast<size_t>(chunk) * kGridStrips;
    U n = 0;
    for (U z = top; z <= bottom; ++z) {
        U fresh = 0;
        for (U x = left; x <= right; ++x, ++n) {
            const U node = nodes + n * 0x1C, cell = (z << job.shift) + x;
            if (D(node) != 8 || D(node + 4) != b.serial[i] || D(node + 8) != record + 0x30 ||
                D(node + 12) != record || D(node + 24) != job.nativeCells + 4 * cell) {
                _InterlockedIncrement(&job.unsupported); GridMismatch(job); return;
            }
            fresh += GridTally(s.dense[cell]);
        }
        const U strip = GridStripOf(job, z);
        stripMembers[strip] += right - left + 1; stripRows[strip] += fresh;
    }
}
struct GridRect { U left, right, top, bottom; };
// Incremental tally: adds d (+1/-1) to the member count of every cell of `r` that is not inside `other` (the other half of a
// rectangle change applies the opposite sign there, so shared cells need no traffic). The count before the atomic add says
// whether the cell appeared (0 -> 1, a new row) or disappeared (1 -> 0). Summed over any interleaving those events are
// exactly [count after > 0] - [count before > 0] per cell (counts never go negative: every removal belongs to a record that
// was a member), so the per-strip row and member deltas are schedule independent.
void GridDeltaRect(const GridJob& job, GridStore& s, U chunk, const GridRect& r, const GridRect* other, LONG d) {
    U* const members = s.stripMembers + static_cast<size_t>(chunk) * kGridStrips;
    U* const rows = s.stripRows + static_cast<size_t>(chunk) * kGridStrips;
    for (U z = r.top; z <= r.bottom; ++z) {
        const bool shared = other && z >= other->top && z <= other->bottom;
        LONG moved = 0, events = 0;
        for (U x = r.left; x <= r.right; ++x) {
            if (shared && x >= other->left && x <= other->right) { x = other->right; continue; }
            const LONG before = _InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(&s.cnt[(z << job.shift) + x]), d);
            moved += d; events += d > 0 ? (before == 0) : -(before == 1);
        }
        const U strip = GridStripOf(job, z);
        members[strip] += static_cast<U>(moved); rows[strip] += static_cast<U>(events);
    }
}
inline void GridStoreChanged(U& word, U value) { if (word != value) word = value; }
inline void GridStoreBitsChanged(float& word, U bits) { U current; memcpy(&current, &word, sizeof(U)); if (current != bits) memcpy(&word, &bits, sizeof(U)); }
// Ground rows occupy the same slot, but need only an undo journal and a
// compact publication proof, not a full read set. On revocation reconstruct
// the normal guard before the first native replay can change any inputs.
constexpr unsigned char kGroundRow = 3;
struct GroundPose {
    U x, y, z, extent, serial, radius, horizontal, vertical;
};
static_assert(offsetof(GroundPose, serial) == PackedOffset(kGuardSpans, 0x2C)); // ReplayRescan
constexpr Span kGroundUndo[] = {{0x38, 100}, {0xB4, 64}, {0x14C, 8}, {0x174, 4}, {0x18C, 28}, {0x5EC, 2}};
static_assert(sizeof(GroundPose) + SpanTotal(kGroundUndo) <= kGuardBytes);
constexpr auto kGroundStart = SpanStarts(kGroundUndo);
inline bool StoredPose(U i, U serial, const U pose[5]) {
    const auto& slot = g_owned->slots[i];
    if (g_owned->groundRow[i] == kGroundRow) {
        const GroundPose p = Raw<GroundPose>(slot.guard);
        return p.serial == serial && p.x == pose[0] && p.y == pose[1] && p.z == pose[2] && p.extent == pose[3] && p.radius == pose[4];
    }
    return GuardWord<0x2C>(slot) == serial && OutputWord<0x48>(slot) == pose[0] && OutputWord<0x4C>(slot) == pose[1] &&
        OutputWord<0x50>(slot) == pose[2] && OutputWord<0x54>(slot) == pose[3] && GuardWord<0x58>(slot) == pose[4];
}
// Dispatch 1, incremental form (registry shared with the previous publication, same geometry): every record is re-read, but
// only a record whose rectangle inputs changed pays for coverage, node validation and the delta tally. A record whose
// coverage inputs (identity, +AC, x/z/radius, +5C, +A8, +B0) equal the ones its rectangle was built from keeps rectangle,
// node type and memberships: the node chain is a function of those inputs (a mismatch refuses the full build as well).
void GridCaptureRecordDelta(GridJob& job, U i, U chunk) {
    GridStore& s = *job.store;
    GridIdentity& b = *job.next;
    const GridIdentity& old = *job.old;
    GridChunkStat& stat = s.stats[chunk];
    const U record = b.record[i];
    if (!record) { b.serial[i] = b.incarnation[i] = b.active[i] = b.inserted[i] = 0; return; } // slot was empty in both publications
    const U serial = D(record + 0x2C), inserted = D(record + 0xAC), oldInserted = old.inserted[i];
    const uint8_t activity = B(record + 0x30);
    b.serial[i] = serial; b.active[i] = activity; b.inserted[i] = inserted;
    GridStoreChanged(s.team[i], D(record + 0x44)); GridStoreChanged(s.flags[i], D(record + 0x38));
    const bool sameIdentity = old.serial[i] == serial;
    if (sameIdentity) {
        b.incarnation[i] = old.incarnation[i];
        stat.deactivations += old.active[i] && !activity;
        stat.removals += old.inserted[i] && !inserted;
    } else { b.incarnation[i] = 0; ++stat.births; ++stat.reused; } // the slot held this record before: an address reuse
    U pose[5], was[3];
    memcpy(pose, P(record + 0x48), sizeof(pose)); // x, y, z, extent, radius
    memcpy(&was[0], &s.x[i], 4); memcpy(&was[1], &s.z[i], 4); memcpy(&was[2], &s.radius[i], 4);
    // Single-buffered snapshot arrays are only written where the value moved: lines nobody changed stay clean and shared.
    GridStoreBitsChanged(s.x[i], pose[0]); GridStoreBitsChanged(s.y[i], pose[1]); GridStoreBitsChanged(s.z[i], pose[2]);
    GridStoreBitsChanged(s.extent[i], pose[3]); GridStoreBitsChanged(s.radius[i], pose[4]);
    const U nodes = D(record + 0xA8), cap = D(record + 0xB0);
    const bool bump = B(record + 0x5C) == 1;
    bool hinted = false;
    if (job.ground) {
        if (g_owned->states[i] == OwnedCommitted && StoredPose(i, serial, pose)) {
            ++stat.committed;
            hinted = g_owned->groundRow[i] == kGroundRow && (g_owned->slots[i].inputPredicate != 0) == bump;
        } else ++stat.fromRecord;
    }
    if (!inserted) { // AC, not activity/A1, owns grid absence
        if (oldInserted) {
            const GridRect prior = {s.left[i], s.right[i], s.top[i], s.bottom[i]};
            GridDeltaRect(job, s, chunk, prior, nullptr, -1);
            s.left[i] = s.right[i] = s.top[i] = s.bottom[i] = s.nodeType[i] = 0;
            ++stat.changed; ++stat.tallied;
        }
        return;
    }
    if (sameIdentity && inserted == oldInserted && pose[0] == was[0] && pose[2] == was[1] && pose[4] == was[2] &&
        bump == (s.sigBump[i] != 0) && nodes == s.sigNodes[i] && cap == s.sigCap[i]) return;
    ++stat.changed;
    CoverRect rect;
    if (hinted) {
        const auto p = Raw<GroundPose>(g_owned->slots[i].guard);
        const U x = p.horizontal, z = p.vertical;
        rect = {x & 65535u, x >> 16, z & 65535u, z >> 16};
        ++stat.world;
    } else rect = CoverRecord(s.x[i], s.z[i], s.radius[i], bump, job.geometry);
    const U left = rect.left, right = rect.right, top = rect.top, bottom = rect.bottom;
    // As in GridCaptureRecord, the admitted U cell count bounds this product.
    if (!nodes || left > right || top > bottom || inserted > cap ||
        (right - left + 1) * (bottom - top + 1) != inserted) {
        GridMismatch(job); return;
    }
    U n = 0;
    for (U z = top; z <= bottom; ++z) for (U x = left; x <= right; ++x, ++n) {
        const U node = nodes + n * 0x1C, cell = (z << job.shift) + x;
        if (D(node) != 8 || D(node + 4) != serial || D(node + 8) != record + 0x30 ||
            D(node + 12) != record || D(node + 24) != job.nativeCells + 4 * cell) {
            _InterlockedIncrement(&job.unsupported); GridMismatch(job); return;
        }
    }
    const GridRect fresh = {left, right, top, bottom};
    if (oldInserted) {
        const GridRect prior = {s.left[i], s.right[i], s.top[i], s.bottom[i]};
        if (prior.left != left || prior.right != right || prior.top != top || prior.bottom != bottom) {
            GridDeltaRect(job, s, chunk, prior, &fresh, -1); GridDeltaRect(job, s, chunk, fresh, &prior, 1); ++stat.tallied;
        }
    } else { GridDeltaRect(job, s, chunk, fresh, nullptr, 1); ++stat.tallied; }
    s.left[i] = left; s.right[i] = right; s.top[i] = top; s.bottom[i] = bottom;
    s.nodeType[i] = D(nodes);
    s.sigNodes[i] = nodes; s.sigCap[i] = cap; s.sigBump[i] = bump;
}
// Bucket both strips of a boundary record instead of scanning it on every
// strip. Wider records go once in the tail, so two words per slot suffice.
void GridBucketChunk(GridJob& job, U chunk, U begin, U end) {
    GridStore& s = *job.store;
    const GridIdentity& b = *job.next;
    U* const start = s.bucketStart + static_cast<size_t>(chunk) * (kGridStrips + 1);
    U* const slots = s.buckets + static_cast<size_t>(chunk) * s.bucketCap;
    const U extra = g_binding.use_owned_services && !g_binding.no_compact_walk ? 1 : 0;
    U cursor[kGridStrips + 1];
    memset(start, 0, sizeof(cursor));
    for (U i = begin; i < end; ++i) {
        if (!b.inserted[i]) continue;
        const U first = GridStripOf(job, s.top[i]), last = GridStripOf(job, s.bottom[i]);
        if (last > first + extra) continue;
        ++start[first + 1];
        if (last != first) ++start[last + 1];
    }
    for (U k = 0; k < kGridStrips; ++k) start[k + 1] += start[k];
    memcpy(cursor, start, sizeof(cursor));
    U wide = start[kGridStrips];
    for (U i = begin; i < end; ++i) {
        if (!b.inserted[i]) continue;
        const U first = GridStripOf(job, s.top[i]), last = GridStripOf(job, s.bottom[i]);
        if (last > first + extra) { slots[wide++] = i; continue; }
        slots[cursor[first]++] = i;
        if (last != first) slots[cursor[last]++] = i;
    }
    s.stats[chunk].multis = wide - start[kGridStrips];
}
#ifdef KNTWR_LOCO_ORACLE // bench-only per-chunk CPU accounting for the oracle's --grid-bench; compiled out of the runtime
LONGLONG g_dbg[8];
#define GRID_PROF_MARK(v) const LONGLONG v = Now()
#define GRID_PROF_ADD(slot, since) do { if (kntwr_attribution::enabled) InterlockedExchangeAdd64(&g_dbg[slot], Now() - (since)); } while (0)
#else
#define GRID_PROF_MARK(v)
#define GRID_PROF_ADD(slot, since)
#endif
struct PublishedInput {
    U x, y, z, extent, radius;
    U nodes, cap, bump;
};
void CaptureGroundRange(GridJob& job, U chunk, U begin, U end) {
    GridStore& s = *job.store;
    auto& next = *job.next;
    const auto& old = *job.old;
    auto& stat = s.stats[chunk];
    const auto& arena = *g_owned;
    PublishedInput live[32];
    while (begin < end) {
        const U last = (std::min)(end, begin + static_cast<U>(std::size(live)));
        for (U i = begin; i < last; ++i) {
            const U a = next.record[i];
            if (!a) continue;
            next.serial[i] = D(a + 0x2C);
            next.active[i] = B(a + 0x30);
            next.inserted[i] = D(a + 0xAC);
            s.team[i] = D(a + 0x44);
            s.flags[i] = D(a + 0x38);
            auto& row = live[i - begin];
            memcpy(&row.x, P(a + 0x48), 20);
            row.nodes = D(a + 0xA8);
            row.cap = D(a + 0xB0);
            row.bump = B(a + 0x5C) == 1;
        }
        for (U i = begin; i < last; ++i) {
            if (!next.record[i] || arena.groundRow[i] != kGroundRow || arena.states[i] != OwnedCommitted) {
                GridCaptureRecordDelta(job, i, chunk);
                continue;
            }
            const auto& slot = arena.slots[i];
            const auto p = Raw<GroundPose>(slot.guard);
            const auto& row = live[i - begin];
            const U changed = (old.serial[i] ^ p.serial) | (next.serial[i] ^ p.serial) |
                (s.sigNodes[i] ^ row.nodes) | (s.sigCap[i] ^ row.cap) | (s.sigBump[i] ^ row.bump) |
                (slot.inputPredicate ^ row.bump) | (row.x ^ p.x) | (row.y ^ p.y) | (row.z ^ p.z) |
                (row.extent ^ p.extent) | (row.radius ^ p.radius);
            if (changed || !old.inserted[i] || next.inserted[i] != old.inserted[i] ||
                (s.left[i] | (s.right[i] << 16)) != p.horizontal || (s.top[i] | (s.bottom[i] << 16)) != p.vertical) {
                GridCaptureRecordDelta(job, i, chunk);
                continue;
            }
            const U moved = (row.x ^ std::bit_cast<U>(s.x[i])) | (row.z ^ std::bit_cast<U>(s.z[i])) |
                            (row.radius ^ std::bit_cast<U>(s.radius[i]));
            stat.changed += moved != 0; stat.world += moved != 0;
            next.incarnation[i] = old.incarnation[i];
            memcpy(&s.x[i], &row.x, 4); memcpy(&s.y[i], &row.y, 4); memcpy(&s.z[i], &row.z, 4);
            memcpy(&s.extent[i], &row.extent, 4); memcpy(&s.radius[i], &row.radius, 4);
            stat.deactivations += old.active[i] && !next.active[i];
            ++stat.committed; ++stat.inactive;
        }
        begin = last;
    }
}
// The stored ground pose proves the exact footprint of a sub-cell move.
inline bool GridKeepFootprint(GridJob& job, U i, U chunk) {
    GridStore& s = *job.store;
    auto& next = *job.next;
    const auto& old = *job.old;
    const auto& arena = *g_owned;
    if (arena.groundRow[i] != kGroundRow || arena.states[i] != OwnedCommitted) return false;
    const auto& slot = arena.slots[i];
    const auto p = Raw<GroundPose>(slot.guard);
    const U a = next.record[i];
    if (old.serial[i] != p.serial || D(a + 0x2C) != p.serial || !old.inserted[i] ||
        D(a + 0xAC) != old.inserted[i] || D(a + 0xA8) != s.sigNodes[i] || D(a + 0xB0) != s.sigCap[i] ||
        (B(a + 0x5C) == 1) != slot.inputPredicate || slot.inputPredicate != s.sigBump[i] ||
        D(a + 0x48) != p.x || D(a + 0x4C) != p.y || D(a + 0x50) != p.z ||
        D(a + 0x54) != p.extent || D(a + 0x58) != p.radius ||
        (s.left[i] | (s.right[i] << 16)) != p.horizontal || (s.top[i] | (s.bottom[i] << 16)) != p.vertical)
        return false;
    auto& stat = s.stats[chunk];
    if (p.x != std::bit_cast<U>(s.x[i]) || p.z != std::bit_cast<U>(s.z[i]) || p.radius != std::bit_cast<U>(s.radius[i])) {
        ++stat.changed; ++stat.world;
    }
    next.serial[i] = p.serial;
    next.incarnation[i] = old.incarnation[i];
    next.inserted[i] = old.inserted[i];
    next.active[i] = B(a + 0x30);
    GridStoreChanged(s.team[i], D(a + 0x44));
    GridStoreChanged(s.flags[i], D(a + 0x38));
    memcpy(&s.x[i], &p.x, 4); memcpy(&s.y[i], &p.y, 4); memcpy(&s.z[i], &p.z, 4);
    GridStoreBitsChanged(s.extent[i], p.extent); GridStoreBitsChanged(s.radius[i], p.radius);
    stat.deactivations += old.active[i] && !next.active[i];
    ++stat.committed; ++stat.inactive;
    return true;
}
void GridCapturePhase(GridJob& job, U chunk) {
    GridStore& s = *job.store;
    const GridIdentity& b = *job.next;
    U begin, end;
    GRID_PROF_MARK(p0);
    GridRange(b.count, job.chunks, chunk, begin, end);
    if (job.ground && !g_binding.no_steady_move && !g_binding.no_stream_move)
        CaptureGroundRange(job, chunk, begin, end);
    else for (U i = begin; i < end && !job.failure; ++i) {
        if (job.ground && !g_binding.no_steady_move && GridKeepFootprint(job, i, chunk)) continue;
        if (job.incremental) GridCaptureRecordDelta(job, i, chunk); else GridCaptureRecord(job, i, chunk);
    }
    if (!job.failure) GridBucketChunk(job, chunk, begin, end);
    GRID_PROF_ADD(0, p0); GRID_PROF_MARK(p1);
    // Committed ordinals -> registry slots, split by worklist range. The registry hash is complete and read-only
    // during this dispatch; s.committed is read only by the build dispatch's finish chunks, after the join.
    if (job.committedCount && !job.alignedList && !job.mapped) {
        const OwnedArena& arena = *g_owned;
        GridRange(job.committedCount, job.chunks, chunk, begin, end);
        for (U ordinal = begin; ordinal < end; ++ordinal) {
            if (!job.map && arena.states[ordinal] != OwnedCommitted) continue;
            const U slot = GridSlot(s, b, arena.worklist[ordinal]);
            if (slot >= b.count) continue;
            if (job.map) s.committed[slot] = ordinal + 1;
            else GridRaiseCommitted(s.committed[slot], ordinal + 1);
        }
    }
    GRID_PROF_ADD(1, p1);
}
// Dispatch 2, one task per run of active strips. Scan the run's cells in ascending order, turning each tallied cell
// into a row (consecutive offsets from the owner's exact bases) and zeroing stale entries of the previous publication;
// then scatter, in ascending record slot, every record that touches the run's z range. Rows and positions are owned
// by exactly one task, so each row's occupants ascend by slot whatever the chunk or task count.
void GridBuildTask(GridJob& job, U task) {
    GridStore& s = *job.store;
    const GridTask& t = job.task[task];
    const __m128i zero = _mm_setzero_si128();
    GRID_PROF_MARK(q0);
    U row = t.rowBase, position = t.memberBase;
    for (U a = t.first; a < t.last; ++a) {
        const U firstRow = job.active[a] * job.stripHeight;
        const U begin = firstRow << job.shift;
        const U end = (std::min)((std::min)(firstRow + job.stripHeight, job.maximum + 1) << job.shift, job.cells);
        if (job.incremental) { // counts are persistent (cnt); dense only gets the new row numbers and loses emptied cells
            for (U cell = begin; cell < end;) {
                if (cell + 4 <= end &&
                    _mm_movemask_epi8(_mm_and_si128(
                        _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(s.cnt + cell)), zero),
                        _mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(s.dense + cell)), zero))) == 0xFFFF) {
                    cell += 4; continue;
                }
                const U count = s.cnt[cell];
                if (count) {
                    if (row >= t.rowEnd || position + count > t.memberEnd) { GridFail(job); return; }
                    s.cellIds[row] = cell; s.offsets[row] = position; s.fill[row] = position;
                    s.dense[cell] = row + 1; ++row; position += count;
                } else if (s.dense[cell]) s.dense[cell] = 0;
                ++cell;
            }
            continue;
        }
        for (U cell = begin; cell < end;) {
            if (cell + 4 <= end &&
                _mm_movemask_epi8(_mm_cmpeq_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(s.dense + cell)), zero)) == 0xFFFF) {
                cell += 4; continue;
            }
            const U value = s.dense[cell];
            if (value & kGridTag) {
                const U count = value & ~kGridTag;
                if (row >= t.rowEnd || position + count > t.memberEnd) { GridFail(job); return; }
                s.cellIds[row] = cell; s.offsets[row] = position; s.fill[row] = position;
                s.dense[cell] = row + 1; ++row; position += count;
                if (s.cnt) s.cnt[cell] = count; // an incremental store keeps the counts for the next build
            } else if (value) { s.dense[cell] = 0; if (s.cnt) s.cnt[cell] = 0; }
            ++cell;
        }
    }
    GRID_PROF_ADD(2, q0); GRID_PROF_MARK(q1);
    if (row != t.rowEnd || position != t.memberEnd) { GridFail(job); return; }
    const U cap = s.bucketCap;
    for (U a = t.first; a < t.last; ++a) {
        const U strip = job.active[a], zLo = strip * job.stripHeight;
        const U zHi = (std::min)(zLo + job.stripHeight, job.maximum + 1) - 1;
        for (U c = 0; c < job.chunks; ++c) { // chunks ascend by record slot, and so do both lists inside a chunk
            const U* const start = s.bucketStart + static_cast<size_t>(c) * (kGridStrips + 1);
            const U* const slots = s.buckets + static_cast<size_t>(c) * cap;
            const U* single = slots + start[strip];
            const U* const singleEnd = slots + start[strip + 1];
            const U* multi = slots + start[kGridStrips];
            const U* const multiEnd = multi + s.stats[c].multis;
            for (;;) {
                while (multi != multiEnd && (s.bottom[*multi] < zLo || s.top[*multi] > zHi)) ++multi;
                U i;
                if (single != singleEnd && (multi == multiEnd || *single < *multi)) i = *single++;
                else if (multi != multiEnd) i = *multi++;
                else break;
                const U last = (std::min)(s.bottom[i], zHi);
                for (U z = (std::max)(s.top[i], zLo); z <= last; ++z) for (U x = s.left[i]; x <= s.right[i]; ++x) {
                    const U r = s.dense[(z << job.shift) + x] - 1;
                    if (r < t.rowBase || r >= t.rowEnd) { GridFail(job); return; }
                    const U to = s.fill[r]++;
                    if (to >= t.memberEnd) { GridFail(job); return; }
                    s.occupants[to] = i;
                }
            }
        }
    }
    GRID_PROF_ADD(3, q1);
}
// Owner step between the dispatches: per-chunk strip totals -> exact membership and row totals -> active strips (new
// members or stale rows of the previous publication) -> weight-balanced tasks, each with exact row/offset bases.
// O(chunks * strips) words. False = capacity refusal or inconsistent totals, before anything is published.
bool GridPlan(GridJob& job) {
    const GridStore& s = *job.store;
    long long members = 0, rows = 0;
    for (U k = 0; k < job.strips; ++k) {
        // An incremental build's chunk tables are signed deltas on top of the previous publication's strip totals.
        long long m = job.incremental ? s.totalMembers[k] : 0, r = job.incremental ? s.totalRows[k] : 0;
        for (U c = 0; c < job.chunks; ++c) {
            m += static_cast<LONG>(s.stripMembers[c * kGridStrips + k]); r += static_cast<LONG>(s.stripRows[c * kGridStrips + k]);
        }
        if (m < 0 || r < 0) return false;
        job.stripMembers[k] = static_cast<U>(m); job.stripRows[k] = static_cast<U>(r); members += m; rows += r;
    }
    if (members > s.cap.memberships || rows > s.rowCap) return false;
    job.members = static_cast<U>(members); job.rows = static_cast<U>(rows);
    const unsigned long long scanWeight = ((static_cast<unsigned long long>(job.stripHeight) << job.shift) >> 5) + 1;
    unsigned long long cumulative[kGridStrips + 1], weight = 0;
    U count = 0;
    for (U k = 0; k < job.strips; ++k) {
        if (!job.stripMembers[k] && !s.stripLive[k]) continue;
        job.active[count] = k; cumulative[count++] = weight; weight += job.stripMembers[k] + scanWeight;
    }
    cumulative[count] = weight;
    const U tasks = (std::min)(count, (std::min)(kGridMaxTasks, 2 * job.chunks));
    U cut[kGridMaxTasks + 1];
    cut[0] = 0;
    for (U g = 1; g < tasks; ++g) { // non-empty groups; each cut at the first strip reaching g/tasks of the weight
        U position = cut[g - 1] + 1;
        const unsigned long long target = weight * g / tasks;
        while (position < count - (tasks - g) && cumulative[position] < target) ++position;
        cut[g] = position;
    }
    cut[tasks] = count;
    U rowBase = 0, memberBase = 0;
    for (U g = 0; g < tasks; ++g) {
        GridTask& t = job.task[g];
        t.first = cut[g]; t.last = cut[g + 1]; t.rowBase = rowBase; t.memberBase = memberBase;
        for (U a = t.first; a < t.last; ++a) { rowBase += job.stripRows[job.active[a]]; memberBase += job.stripMembers[job.active[a]]; }
        t.rowEnd = rowBase; t.memberEnd = memberBase;
    }
    job.tasks = tasks; job.activeStrips = count;
    return true;
}
// Build dispatch, record-chunk tasks: birth incarnations in record order, registry removals and source accounting.
void GridFinishPhase(GridJob& job, U chunk) {
    GridStore& s = *job.store;
    GridIdentity& b = *job.next;
    const GridIdentity& old = *job.old;
    GridChunkStat& stat = s.stats[chunk];
    U begin, end;
    GridRange(b.count, job.chunks, chunk, begin, end);
    U incarnation = job.incarnationBase + stat.birthBase;
    if (job.ground) {
        if (stat.births) for (U i = begin; i < end; ++i)
            if (b.record[i] && !b.incarnation[i]) b.incarnation[i] = ++incarnation;
        return;
    }
    // Births take incarnations in record order. Result-buffer vs live-record read accounting rides the same pass: pose
    // values published by capture always come from the live record, and a committed result counts as "direct" only
    // while the record still equals the worker's stored pose (and serial).
    for (U i = begin; i < end; ++i) {
        if (!b.record[i]) continue;
        if (!b.incarnation[i]) b.incarnation[i] = ++incarnation;
        const U ordinal = job.alignedList ? i + 1 : s.committed[i];
        const U committed = ordinal && (job.alignedList || job.map) && g_owned->states[ordinal - 1] != OwnedCommitted ? 0 : ordinal;
        bool direct = false;
        if (committed && g_owned) {
            U pose[5];
            memcpy(&pose[0], &s.x[i], sizeof(U)); memcpy(&pose[1], &s.y[i], sizeof(U)); memcpy(&pose[2], &s.z[i], sizeof(U));
            memcpy(&pose[3], &s.extent[i], sizeof(U)); memcpy(&pose[4], &s.radius[i], sizeof(U));
            direct = StoredPose(committed - 1, b.serial[i], pose);
        }
        if (direct) ++stat.committed; else ++stat.fromRecord;
    }
    GridRange(old.count, job.chunks, chunk, begin, end);
    U removed = 0;
    for (U i = begin; i < end; ++i) if (old.record[i]) {
        if (job.stable) { removed += b.serial[i] != old.serial[i]; continue; } // same slot, same record
        const U slot = GridSlot(s, b, old.record[i]);
        removed += slot == kNoSlot || b.serial[slot] != old.serial[i];
    }
    stat.removed = removed;
}
void __fastcall GridChunk(void* context, U chunk) {
    BeginClaim(chunk);
    GridJob& job = *static_cast<GridJob*>(context);
    // Only capture touches floating point (native FISTP cell bounds follow the owner's rounding mode).
    const bool floating = job.phase == GridPhaseCapture;
    const U saved = _mm_getcsr(); unsigned short cw = 0, ownerCw = job.cw;
    if (floating) {
        __asm { fnstcw cw }
        _mm_setcsr(job.mxcsr);
        __asm { fldcw ownerCw }
    }
    __try {
        __try {
            switch (job.phase) {
            case GridPhaseCapture: GridCapturePhase(job, chunk); break;
            case GridPhaseBuild:
                if (chunk < job.tasks) GridBuildTask(job, chunk); else GridFinishPhase(job, chunk - job.tasks);
                break;
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_gridWords[GridFaults]));
            _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_gridV2Words[GridV2Faults])); GridFail(job);
        }
    } __finally {
        if (floating) {
            __asm { fnclex }
            __asm { fldcw cw }
            _mm_setcsr(saved);
        }
    }
    EndClaim();
}
void GridDispatch(GridJob& job, U phase, U count) {
    job.phase = phase;
    ++g_gridV2Words[GridV2Dispatches]; ++g_gridBuildWords[GridBuildDispatches];
    const LONGLONG start = Now();
    PostDispatch(ClockGridCapture + phase, phase == GridPhaseCapture ? ClockRegistry : ClockPlan);
    if (g_binding.dispatch) g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&GridChunk)), count, &job);
    else for (U i = 0; i < count; ++i) GridChunk(&job, i);
    FinishDispatch();
    job.wallTicks[phase] += Now() - start;
}
// Serial identity pass for a changed registry: primary slots keep their registry index (null holes included), unique
// secondary records follow. Fills the next identity's record array and open-addressed hash. False = refusal.
bool GridRegistryPass(GridStore& s, GridIdentity& next, U primaryBase, U primary, U secondaryBase, U secondary) {
    memset(next.hash, 0, static_cast<size_t>(s.hashSize) * sizeof(U));
    const U hashMask = s.hashSize - 1, tagMask = ~s.slotMask;
    U* const hash = next.hash;
    for (U domain = 0; domain < 2; ++domain) {
        const U count = domain ? secondary : primary, records = domain ? secondaryBase : primaryBase;
        for (U n = 0; n < count; ++n) {
            const U record = D(records + n * 4);
            if (!record) { // primary null holes keep their registry index; secondary holes are skipped
                if (domain) continue;
                if (next.count == s.cap.records) return false;
                const U i = next.count++;
                next.record[i] = 0;
                continue;
            }
            // One probe both finds an existing identity and locates the insertion slot.
            const U product = GridHash(record);
            U h = product & hashMask;
            bool duplicate = false;
            for (U entry; (entry = hash[h]) != 0; h = (h + 1) & hashMask)
                if (!((entry ^ product) & tagMask) && next.record[(entry & s.slotMask) - 1] == record) { duplicate = true; break; }
            if (duplicate) { if (!domain) return false; continue; }
            if (next.count == s.cap.records) return false;
            const U i = next.count++;
            next.record[i] = record;
            hash[h] = (product & tagMask) | (i + 1);
        }
    }
    return true;
}
struct GridRegistryInput { U primary, secondary, primaryBase, secondaryBase; };
bool GridReadRegistry(const GridStore& s, U manager, GridRegistryInput& input) {
    input.primary = D(manager + 0x24C); input.secondary = D(manager + 0x278);
    // Fixed capacities: refuse before collecting either registry.
    if (input.primary > s.cap.primary || input.secondary > s.cap.records) return false;
    input.primaryBase = D(manager + 0x250); input.secondaryBase = D(manager + 0x27C);
    return true;
}
bool GridRegistryStable(const GridStore& s, const GridRegistryInput& input) {
    const GridIdentity& old = s.id[s.current];
    return s.regValid && input.primary == s.regPrimary && input.secondary == s.regSecondary &&
        SameWords(P(input.primaryBase), old.record, input.primary) &&
        SameWords(P(input.secondaryBase), s.rawSecondary, input.secondary);
}
bool GridCollectRegistry(GridStore& s, GridIdentity& next, const GridRegistryInput& input, bool stable) {
    const GridIdentity& old = s.id[s.current];
    if (stable) {
        next.reg = old.reg; next.record = old.record; next.hash = old.hash; next.count = old.count;
        return true;
    }
    // Both identities may alias the current pair after a stable full build.
    // Always select the other registry pair explicitly, never next.record/hash.
    next.reg = old.reg ^ 1; next.record = s.regRecord[next.reg]; next.hash = s.regHash[next.reg]; next.count = 0;
    return GridRegistryPass(s, next, input.primaryBase, input.primary, input.secondaryBase, input.secondary);
}
enum GridFallback : U { FallbackNone, FallbackFirst, FallbackRegistry, FallbackGeometry, FallbackShare };
// Break-even of the incremental build (percent of records whose cell rectangle changed in one stage); calibrated with the
// realistic fixture of the oracle (--grid-bench). Above it the next build or builds run in full, with exponential backoff.
constexpr U kGridIncrementalMaxPercent = 35;
struct GridBuildReport { U births, removed, reused, deactivations, removals, committed, fromRecord, changed, tallied; };
void ClearGridTallies(GridStore& s) {
    memset(s.stats, 0, static_cast<size_t>(s.chunks) * sizeof(GridChunkStat));
    memset(s.stripMembers, 0, static_cast<size_t>(s.chunks) * kGridStrips * sizeof(U));
    memset(s.stripRows, 0, static_cast<size_t>(s.chunks) * kGridStrips * sizeof(U));
}
// A refusal or failed build leaves the previous publication invalid.
bool CaptureGridImpl(U manager) {
    GridStore& s = *g_grid;
    GridIdentity& old = s.id[s.current];
    GridIdentity& next = s.id[s.current ^ 1];
    const LONGLONG captureStart = Now();
    GridJob job = {}; job.store = &s; job.next = &next; job.old = &old;
    const U root = D(manager), model = root ? D(root + 8) : 0, grid = model ? D(model + 0xA4) : 0;
    if (!grid || model != g_gridModel) return false;
    job.shift = D(grid + 8); job.origin = D(grid + 0x10); job.maximum = D(grid + 0x14);
    if (job.shift > 20 || job.maximum >= (1u << job.shift)) return false;
    const unsigned long long cells = (static_cast<unsigned long long>(job.maximum) << job.shift) + job.maximum + 1;
    if (cells > s.cap.cells) return false;
    job.cells = static_cast<U>(cells); job.nativeCells = D(grid); job.scale = Float(grid + 0x24);
    job.bump = Float(V(0x1318038)); job.mxcsr = _mm_getcsr(); unsigned short cw;
    __asm { fnstcw cw }
    job.cw = cw; job.chunks = s.chunks;
    job.geometry = {job.scale, job.bump, job.origin, job.maximum};
    GridGeometry geometry = {job.shift, job.origin, job.maximum, job.nativeCells, model, 0, 0, job.mxcsr & 0xFFC0u, job.cw};
    memcpy(&geometry.scaleBits, &job.scale, sizeof(U)); memcpy(&geometry.bumpBits, &job.bump, sizeof(U));
    GridRegistryInput registry;
    if (!GridReadRegistry(s, manager, registry)) return false;
    const U primary = registry.primary, secondary = registry.secondary;
    const U primaryBase = registry.primaryBase, secondaryBase = registry.secondaryBase;
    next.count = next.memberships = next.occupied = 0; next.epoch = old.epoch + 1;
    job.stable = GridRegistryStable(s, registry);
    if (!job.stable) {
        s.regValid = false; // restored only by a completed publication
        s.regPrimary = primary; s.regSecondary = secondary;
        if (secondary) memcpy(s.rawSecondary, P(secondaryBase), static_cast<size_t>(secondary) * sizeof(U));
    }
    if (!GridCollectRegistry(s, next, registry, job.stable)) return false;
    job.committedCount = g_stage && g_gridCommittedReady && g_owned && g_owned->count <= g_owned->slotCapacity ? g_owned->count : 0;
    // A primary registry is unique. When its order equals the worklist, ordinal == slot:
    // no hash probes, per-record atomic maximum or committed-array initialization.
    job.alignedList = job.committedCount && job.committedCount == next.count &&
        SameWords(g_owned->worklist, next.record, next.count);
    // A unique permutation needs just one hash pass. Keep the reverse map in
    // committed[] and recheck this stage's commit state in GridFinishPhase.
    job.map = !g_binding.no_ordinal_map && !job.alignedList && job.committedCount &&
        job.committedCount == next.count && g_owned->unique && g_owned->valid && s.incremental;
    job.mapped = job.map && job.stable && s.mapped;
    s.mapped = false;
    if (!job.alignedList && !job.mapped) memset(s.committed, 0, static_cast<size_t>(next.count) * sizeof(U));
    const LONGLONG registryEnd = Now();
    job.incarnationBase = g_incarnation;
    job.stripHeight = (job.maximum + 1 + kGridStrips - 1) / kGridStrips;
    job.strips = (job.maximum + job.stripHeight) / job.stripHeight;
    { unsigned long bit; job.stripBits = (job.stripHeight & (job.stripHeight - 1)) == 0 && _BitScanForward(&bit, job.stripHeight) ? bit : 32u; }
    // Incremental or full: the patch needs the previous publication's counts, rectangles and dense map to be intact, the same
    // registry slots, the same geometry and rounding, and a recent change share below the break-even.
    U reason = FallbackNone;
    if (s.incremental) {
        if (!s.incValid) reason = FallbackFirst;
        else if (!job.stable) reason = FallbackRegistry;
        else if (memcmp(&geometry, &s.geometry, sizeof(geometry)) != 0) reason = FallbackGeometry;
        else if (s.hold) { --s.hold; reason = FallbackShare; }
        job.incremental = reason == FallbackNone;
        job.ground = job.incremental && job.alignedList && g_owned->groundRects;
    }
    s.incValid = false; // restored only by a completed publication
    // Dense-map invariant: words outside the previous publication's live strips are zero. An interrupted build or a
    // different strip geometry voids it, so the map is cleared whole (rare; never on the normal path).
    bool anyLive = false;
    for (const bool live : s.stripLive) anyLive |= live;
    if (s.denseDirty || (anyLive && (s.liveStripHeight != job.stripHeight || s.liveShift != job.shift))) {
        memset(s.dense, 0, static_cast<size_t>(s.cap.cells) * sizeof(U));
        if (s.cnt) memset(s.cnt, 0, static_cast<size_t>(s.cap.cells) * sizeof(U));
        memset(s.stripLive, 0, sizeof(s.stripLive));
    }
    s.denseDirty = true; // from here the map holds tallies; only a completed publication clears this
    ClearGridTallies(s);
    const U captureUs = Microseconds(Now() - captureStart);
    g_gridWords[GridCaptureUs] += captureUs; g_parallelWords[ParallelCaptureUs] += captureUs;
    GridDispatch(job, GridPhaseCapture, job.chunks);
    if (!job.failure) {
        U births = 0;
        for (U c = 0; c < job.chunks; ++c) { s.stats[c].birthBase = births; births += s.stats[c].births; }
        if (!GridPlan(job)) GridFail(job); // fixed capacity: refuse, publish nothing
        else {
            next.memberships = job.members;
            GridDispatch(job, GridPhaseBuild, job.tasks + (job.ground && !births && job.tasks ? 0 : job.chunks));
            if (!job.failure) { s.offsets[job.rows] = job.members; next.occupied = job.rows; }
        }
    }
    const LONGLONG buildTicks = Now() - captureStart;
    const U buildUs = Microseconds(buildTicks);
    GridBuildReport report = {};
    for (U c = 0; c < job.chunks; ++c) {
        const GridChunkStat& stat = s.stats[c];
        report.committed += stat.committed; report.fromRecord += stat.fromRecord; report.births += stat.births;
        report.reused += stat.reused; report.deactivations += stat.deactivations; report.removals += stat.removals;
        report.removed += job.ground ? stat.reused : stat.removed;
        report.changed += stat.changed; report.tallied += stat.tallied;
        if (job.ground) {
            g_ground[GroundRects] += stat.world;
            g_ground[GroundRectMisses] += stat.changed - stat.world;
            g_motion[MotionRetained] += stat.inactive;
            g_motion[MotionChecked] += stat.committed + stat.fromRecord - stat.inactive;
        }
        if (!job.failure && g_binding.use_owned_services && !g_binding.no_compact_walk)
            g_steady[CompactWideRows] += stat.multis;
    }
    g_gridV2Words[GridV2BuildUs] += buildUs;
    g_gridV2Words[GridV2MaxBuildUs] = (std::max)(g_gridV2Words[GridV2MaxBuildUs], buildUs);
    const U csrUs = buildUs > captureUs ? buildUs - captureUs : 0; // dispatches plus the owner step between them
    g_gridWords[GridCsrUs] += csrUs; g_parallelWords[ParallelCsrUs] += csrUs;
    g_gridWords[GridMismatches] += static_cast<U>(job.mismatches);
    g_gridWords[GridUnsupported] += static_cast<U>(job.unsupported);
    g_gridV2Words[GridV2VerifyMismatches] += static_cast<U>(job.mismatches);
    g_gridV2Words[GridV2CommittedRecords] += report.committed; g_gridV2Words[GridV2RecordReads] += report.fromRecord;
    g_gridWords[GridBirths] += report.births; g_gridWords[GridReused] += report.reused;
    g_gridWords[GridDeactivations] += report.deactivations; g_gridWords[GridMembershipRemovals] += report.removals;
    if (job.failure) return false;
    s.regValid = true;
    s.mapped = job.map;
    if (!g_binding.no_ordinal_map && s.incremental && job.committedCount) {
        // Identity is the cheapest successful ordinal map: slot i needs no reverse lookup.
        ++g_gridMap[job.alignedList || job.mapped ? GridMapUses : GridMapFallbacks];
        g_tail[TailIdentity] += job.alignedList;
    }
    s.denseDirty = false; s.liveStripHeight = job.stripHeight; s.liveShift = job.shift;
    for (U k = 0; k < kGridStrips; ++k) s.stripLive[k] = k < job.strips && job.stripRows[k] != 0;
    if (s.incremental) { // the next build may patch: counts, rectangles, totals and geometry all describe this publication
        memcpy(s.totalMembers, job.stripMembers, sizeof(s.totalMembers)); memcpy(s.totalRows, job.stripRows, sizeof(s.totalRows));
        s.geometry = geometry; s.incValid = true;
        if (job.incremental) {
            if (static_cast<unsigned long long>(report.tallied) * 100 > static_cast<unsigned long long>(kGridIncrementalMaxPercent) * next.count) {
                s.holdLevel = (std::min)(s.holdLevel + 1, 4u); s.hold = (1u << s.holdLevel) - 1;
            } else s.holdLevel = s.hold = 0;
        }
    }
    g_gridBuildWords[GridBuildRegistryReuses] += job.stable;
    g_gridBuildTicks[0] += registryEnd - captureStart; g_gridBuildTicks[1] += job.wallTicks[GridPhaseCapture];
    g_gridBuildTicks[3] += job.wallTicks[GridPhaseBuild];
    g_gridBuildTicks[2] += buildTicks - (registryEnd - captureStart) - job.wallTicks[GridPhaseCapture] - job.wallTicks[GridPhaseBuild];
    if (job.incremental) { ++g_gridBuildWords[GridBuildIncremental]; g_gridBuildWords[GridBuildChanged] += report.tallied; }
    else {
        ++g_gridBuildWords[GridBuildFull];
        if (s.incremental) { ++g_gridBuildWords[GridBuildFallbacks]; g_gridBuildWords[GridBuildFallbackReason] = reason; }
    }
    g_incarnation += report.births; // numbers are consumed only by a publication that actually happens
    g_gridWords[GridRemovals] += report.removed;
    ++g_gridWords[GridCaptures]; g_gridWords[GridRecords] += next.count;
    g_gridWords[GridPrimary] += primary; g_gridWords[GridSecondary] += next.count - primary;
    g_gridWords[GridMemberships] += next.memberships; g_gridWords[GridCells] += next.occupied;
    g_gridWords[GridMaxRecords] = (std::max)(g_gridWords[GridMaxRecords], next.count);
    g_gridWords[GridMaxMemberships] = (std::max)(g_gridWords[GridMaxMemberships], next.memberships);
    if (kntwr_capacity::active)
        kntwr_capacity::Record(kntwr_capacity::Grid, s.base, s.allocBytes, s.bytes, s.cap.records,
            s.cap.memberships, s.cap.cells, s.rowCap, s.hashSize, next.count, next.memberships,
            next.occupied, secondary, s.incremental, job.incremental, s.chunks, job.stable);
    ++g_gridV2Words[GridV2Builds]; g_gridV2Words[GridV2Records] += next.count;
    g_gridV2Words[GridV2Memberships] += next.memberships; g_gridV2Words[GridV2Epoch] = next.epoch;
    g_gridWords[GridEpoch] = next.epoch;
    s.current ^= 1;
    g_gridView = {g_generation, next.epoch, next.count, next.occupied, next.memberships,
        next.record, next.serial, next.incarnation, s.team, s.flags,
        s.x, s.z, s.y, s.extent, s.radius, s.left, s.right, s.top, s.bottom,
        next.inserted, s.cellIds, s.offsets, s.occupants, next.active,
        manager, model, D(model + 0x58), primary, secondary, primaryBase, secondaryBase,
        grid, job.nativeCells, job.cells, job.shift, job.origin, job.maximum, job.scale, s.dense, s.nodeType,
        s.incValid ? s.sigNodes : nullptr, s.incValid ? s.sigCap : nullptr, s.incValid ? s.sigBump : nullptr,
        geometry.bumpBits, geometry.mxcsr, geometry.cw};
    return true;
}

// Only integer operations: the service thunks preserve flags and ALL integer
// registers, and neither this recorder nor its callees touch x87/MXCSR/XMM.
// In particular, no arbitrary observer callback can perturb live mover values.
__declspec(naked) void __stdcall RecordService(U, U) {
    __asm {
        mov eax, dword ptr [esp + 4]
        inc dword ptr [g_words + ServiceCalls * 4]
        inc dword ptr [g_words + eax * 4 + ServiceUnlinkGrid * 4]
        inc dword ptr [g_entityServices]
        mov edx, dword ptr [g_traceCount]
        cmp edx, 256
        jae trace_full
        lea ecx, [g_trace + edx * 8]
        mov dword ptr [ecx], eax
        mov eax, dword ptr [esp + 8]
        mov dword ptr [ecx + 4], eax
        inc dword ptr [g_traceCount]
        ret 8
    trace_full:
        inc dword ptr [g_words + TraceOverflow * 4]
        ret 8
    }
}

void ServiceExit(); // defined below as a naked function (the attribute belongs on the definition only)
__declspec(noinline) void __stdcall BeginService(U service, U* returnSlot, U receiver) {
#ifdef KNTWR_LOCO_ORACLE
    ObserveOwned(g_stageEntity ? g_stageEntity : receiver - (service == WrapperQuery ? 0xF4 : 0),
        service, g_stageOrdinal, OwnedTestSerial);
#endif
    if (g_serviceDepth == kServiceFrames) {
        ++g_timingWords[TimingOverflows];
        return; // no return-address substitution: execute the original exactly once
    }
    ServiceFrame& frame = g_serviceFrames[g_serviceDepth];
    frame.returnAddress = *returnSlot;
    frame.service = service;
    if (!QueryPerformanceCounter(&frame.start)) {
        ++g_timingWords[TimingQpcFailures];
        return;
    }
    ++g_serviceDepth;
    if (g_serviceDepth > g_timingWords[TimingMaxDepth]) g_timingWords[TimingMaxDepth] = g_serviceDepth;
    *returnSlot = Address(reinterpret_cast<void*>(&ServiceExit));
}
__declspec(noinline) U __stdcall EndService() {
    LARGE_INTEGER end;
    const bool clockOk = QueryPerformanceCounter(&end) != FALSE;
    const ServiceFrame frame = g_serviceFrames[--g_serviceDepth];
    if (clockOk && end.QuadPart >= frame.start.QuadPart) {
        const auto ticks = static_cast<unsigned long long>(end.QuadPart - frame.start.QuadPart);
        _InterlockedIncrement(&g_timingSequence);
        ++g_timingWords[TimingCalls];
        ++g_timingWords[TimingServiceCalls + frame.service];
        g_timingTotals.service[frame.service] += ticks;
        if (ticks > g_timingTotals.maximum[frame.service]) g_timingTotals.maximum[frame.service] = ticks;
        if (!g_serviceDepth) g_timingTotals.serviceUnion += ticks;
        _InterlockedIncrement(&g_timingSequence);
    } else ++g_timingWords[TimingQpcFailures];
    return frame.returnAddress;
}
// Same post-cleanup return-slot technique as runtime SiteExit/SITE_THUNK.
// Preserve every native result register, EFLAGS, x87 stack/control and SSE state.
// The original callee, not this trampoline, still performs its RET n cleanup.
__declspec(naked) void ServiceExit() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call EndService
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
void AbandonServiceFrames(U base) {
    // An exception may unwind past a substituted return. Discard those timer
    // frames at the enclosing invocation's finally seam; never replay services.
    if (g_serviceDepth > base) {
        g_timingWords[TimingAbandoned] += g_serviceDepth - base;
        g_serviceDepth = base;
    }
}
void RecordCloneTime(LONGLONG ticks) {
    if (!g_timingEnabled) return;
    if (ticks < 0) { ++g_timingWords[TimingQpcFailures]; return; }
    _InterlockedIncrement(&g_timingSequence);
    g_timingTotals.cloneWall += static_cast<unsigned long long>(ticks);
    _InterlockedIncrement(&g_timingSequence);
}
#define LOCO_SERVICE(name, index, offset) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm pushad \
        __asm push ecx \
        __asm push index \
        __asm call RecordService \
        __asm cmp byte ptr [g_timingEnabled], 0 \
        __asm je name##Untimed \
        __asm cmp dword ptr [g_runDepth], 0 \
        __asm je name##Untimed \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm lea eax, [ebp+36] \
        __asm push dword ptr [ebp+24] \
        __asm push eax \
        __asm push index \
        __asm call BeginService \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm name##Untimed: \
        __asm popad \
        __asm popfd \
        __asm jmp dword ptr [g_serviceTargets + offset] \
    }
LOCO_SERVICE(UnlinkGridGate, 0, 0)
LOCO_SERVICE(UnlinkOwnerGate, 1, 4)
LOCO_SERVICE(InsertOwnerGate, 2, 8)
LOCO_SERVICE(InsertGridGate, 3, 12)
LOCO_SERVICE(SweepGate, 4, 16)
LOCO_SERVICE(ResolveGate, 5, 20)
LOCO_SERVICE(HeightOwnerGate, 6, 24)
LOCO_SERVICE(WrapperQueryGate, 7, 28)
#undef LOCO_SERVICE

void RefuseOwned(U reason, U detail = 0) {
    g_ownedOccurrence->reason = reason;
    g_ownedOccurrence->detail = detail;
    if (!g_binding.no_stall_sampling) g_ownedParticipant->unwindStart = Now();
    RaiseException(kOwnedUnsupported, EXCEPTION_NONCONTINUABLE, 0, nullptr);
}
// The native MOVE decides whether F0 actually clamps the integrated position.
// Refuse only its reached +70 callback, before the unclosed holder/NODE effects.
void __fastcall OwnedClamp(void*, void*) {
    RefuseOwned(OwnedNeedsStaging, OwnedDetailClampCallback);
}
// Class-wrapper phase 2. The participant's LOCO_CLASS_WRAP clone calls this instead of the selector 0x62A290: the private
// MOVE/WRAP clone, then the selector's post-move A3 test (zero would stage: refused before the child loop).
void __fastcall OwnedSelect(void* receiver, void*) {
    OwnedParticipant& participant = *g_ownedParticipant;
    Call(participant.clones.entries[participant.cwWrapper ? KNTWR_CLONE_LOCO_WRAP : KNTWR_CLONE_LOCO_MOVE], Address(receiver));
    if (!static_cast<const unsigned char*>(receiver)[0xA3])
        RefuseOwned(OwnedNeedsStaging, participant.cwInitialA3 ? OwnedDetailResultA3 : OwnedDetailInitialA3);
}
// Proxy child slot 0x36 (thiscall, 1 arg, RET 4): exactly 0x5E4C60 (word [arg0] = word [0x14A51A0], returns arg0); the
// served word is recorded and re-checked at commit.
U __fastcall OwnedChildHeading(const U* proxy, void*, unsigned short* out) {
    CwEvent& event = g_owned->cwEvents[g_ownedParticipant->cwBase + proxy[1]];
    const unsigned short word = *reinterpret_cast<const unsigned short*>(static_cast<uintptr_t>(V(0x14A51A0)));
    event.word = word; event.served = 1;
    *out = word;
    return Address(out);
}
// Proxy child slot 1 (thiscall, 2 args, RET 8): records the 0x80BAC0 arguments; the owner replays the native call.
void __fastcall OwnedChildSubmit(const U* proxy, void*, const float* pose, U heading) {
    CwEvent& event = g_owned->cwEvents[g_ownedParticipant->cwBase + proxy[1]];
    if (event.submitted) RefuseOwned(OwnedNeedsClassWrapper);
    memcpy(event.pose, pose, sizeof(event.pose));
    event.heading = heading; event.submitted = 1;
}
// Every other proxy slot: never reached by 0x5B2CA0's general/skip arms; refuse rather than guess.
void __fastcall OwnedChildTrap(void*, void*) { RefuseOwned(OwnedNeedsClassWrapper); }
// Participant clone calls obey the original thiscall ABI. No blanket register/FP save is needed:
// these are real replacement callees, not instrumentation inserted into an instruction stream.
__forceinline void OwnedService(Service service, void* receiver) {
    OwnedCurrent& occurrence = *g_ownedOccurrence;
    if (occurrence.serviceCount == 8 ||
        Address(receiver) != Address(g_ownedParticipant->work) + (service == WrapperQuery ? 0xF4 : 0))
        RefuseOwned(OwnedNeedsCapacity);
    occurrence.services |= service << (4 * occurrence.serviceCount++);
#ifdef KNTWR_LOCO_ORACLE
    ObserveOwned(occurrence.entity, service, occurrence.ordinal, OwnedTestPort);
#endif
}
template <Service service> void __fastcall OwnedLink(void* agent, void*) {
    OwnedService(service, agent);
    if (service == UnlinkOwner) *reinterpret_cast<U*>(static_cast<unsigned char*>(agent) + 0x98) = 0;
}
U __fastcall OwnedQuery(void* descriptor, void*) {
    OwnedService(WrapperQuery, descriptor);
    return reinterpret_cast<U (__thiscall*)(void*)>(g_serviceTargets[WrapperQuery])(descriptor);
}
void __fastcall OwnedSweep(void* agent, void*, void* scratch, const kntwr_sweep::Aabb* box, U mode) {
    OwnedService(Sweep, agent);
    if (mode & 8) RefuseOwned(OwnedNeedsEnv);
    // The immutable scene's nativeNodes includes every grid and tree link.
    // No links, no graph expansion, and per-occurrence zeroed scratch counts:
    // the three native output lists are already the exact result.
    if (g_ownedParticipant->emptyGeometry) { ++g_ownedParticipant->emptySweeps; return; }
    if (!g_binding.no_empty_geometry) ++g_ownedParticipant->geometryFallbacks;
    if (!kntwr_sweep::WorkerSweep(g_ownedParticipant->ctx->sweep, agent,
        g_ownedOccurrence->entity, scratch, *box, mode)) RefuseOwned(OwnedNeedsSweep);
}
uint8_t __fastcall OwnedResolve(void* agent, void*, void* scratch, const kntwr_resolve::Aabb* box) {
    OwnedService(Resolve, agent);
    if (g_ownedParticipant->emptyGeometry) {
        // 80F290 always calls the pure policy, even with no shape response.
        // Preserve the call and the ordinary refusal/fault boundary. The empty
        // resolver otherwise copies dx/dz and the six flag bytes onto themselves.
        const U a = Address(agent), table = D(a), policy = D(table + 0x3C);
        if (D(table + 0x5C) != V(0x808570) || D(table + 0x60) != V(0x7FFE30) ||
            !kntwr_sweep::PureAgentTarget(a, policy, g_delta)) RefuseOwned(OwnedNeedsResolve);
        reinterpret_cast<uint8_t (__thiscall*)(void*)>(policy)(agent);
        ++g_ownedParticipant->emptyResolves;
        return 0;
    }
    if (!g_binding.no_empty_geometry) ++g_ownedParticipant->geometryFallbacks;
    uint8_t result = 0;
    if (!kntwr_resolve::WorkerResolve(g_ownedParticipant->ctx->resolve, agent,
        g_ownedOccurrence->entity, scratch, *box, result)) RefuseOwned(OwnedNeedsResolve);
    return result;
}
void __fastcall OwnedEnvironment(void* agent, void*, void* scratch) {
    OwnedService(HeightOwner, agent);
    // Only the owner-free, grounded branch is empty. MOVE still calls the
    // live bilinear height sampler at 7F114C after returning from this port.
    if (g_ownedParticipant->emptyGeometry && !B(Address(agent) + 0xB4) && !D(Address(agent) + 0x10)) {
        ++g_ownedParticipant->emptyEnv;
        return;
    }
    if (!g_binding.no_empty_geometry) ++g_ownedParticipant->geometryFallbacks;
    if (!kntwr_env::WorkerEnv(g_ownedParticipant->ctx->env, agent,
        g_ownedOccurrence->entity, scratch, g_ownedOccurrence->environment)) RefuseOwned(OwnedNeedsEnv);
    // Buildings/owner graph and transition callbacks have not had a live oracle
    // replay. Preserve owner execution rather than extrapolate the flat-terrain proof.
    if (g_ownedOccurrence->environment.event_count || D(Address(agent) + 0x10))
        RefuseOwned(OwnedNeedsEnv);
}
// Worker gates never enter native mutation/scratch closures. Four link services
// have no stack arguments or meaningful return value; their receiver is the
// entire argument contract. The admitted A1==0 closure normally emits none.
U __stdcall WorkerServiceTarget(U service, U receiver, U ownerGate) {
    WorkerOccurrence* occurrence = g_workerOccurrence;
    if (!occurrence) return ownerGate;
    if (service == WrapperQuery) { ++occurrence->queryCount; return g_serviceTargets[service]; }
    if (service >= Sweep || receiver != Address(occurrence->output) || occurrence->eventCount == 4)
        RaiseException(ERROR_INVALID_STATE, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    occurrence->events[occurrence->eventCount++] = {occurrence->entity, service, occurrence->entity};
    return 0;
}
#define LOCO_RECORDING_GATE(name, index, ownerGate) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm cmp dword ptr [g_parallelInFlight], 0 \
        __asm jne name##Worker \
        __asm cmp byte ptr [g_quiet], 0 \
        __asm je name##Owner \
        __asm popfd \
        __asm jmp dword ptr [g_serviceTargets + index * 4] \
        __asm name##Owner: \
        __asm popfd \
        __asm jmp ownerGate \
        __asm name##Worker: \
        __asm popfd \
        __asm lea esp, [esp-4] \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm push offset ownerGate \
        __asm push ecx \
        __asm push index \
        __asm call WorkerServiceTarget \
        __asm mov dword ptr [ebp+36], eax \
        __asm test eax, eax \
        __asm jz name##Recorded \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm ret \
        __asm name##Recorded: \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm lea esp, [esp+4] \
        __asm ret \
    }
LOCO_RECORDING_GATE(RecordUnlinkGridGate, 0, UnlinkGridGate)
LOCO_RECORDING_GATE(RecordUnlinkOwnerGate, 1, UnlinkOwnerGate)
LOCO_RECORDING_GATE(RecordInsertOwnerGate, 2, InsertOwnerGate)
LOCO_RECORDING_GATE(RecordInsertGridGate, 3, InsertGridGate)
LOCO_RECORDING_GATE(RecordSweepGate, 4, SweepGate)
LOCO_RECORDING_GATE(RecordResolveGate, 5, ResolveGate)
LOCO_RECORDING_GATE(RecordHeightOwnerGate, 6, HeightOwnerGate)
LOCO_RECORDING_GATE(RecordWrapperQueryGate, 7, WrapperQueryGate)
#undef LOCO_RECORDING_GATE
U g_relinkNative[2];
void StagingExit();
void __stdcall BeginStaging(U*) {
    g_stagingActive = kntwr_attribution::enabled && !g_quiet && g_stage && g_binding.use_parallel;
    if (g_stagingActive) g_stagingStart = Now();
}
void __stdcall FinishStagingAfterReturn(U* returnSlot) {
    if (!g_stagingActive) return;
    g_stagingReturn = *returnSlot;
    *returnSlot = Address(reinterpret_cast<void*>(&StagingExit));
}
U __stdcall EndStaging() {
    g_parallelWords[ParallelStagingUs] += Microseconds(Now() - g_stagingStart);
    g_stagingActive = false;
    return g_stagingReturn;
}
__declspec(naked) void StagingExit() {
    __asm lea esp, [esp-4]
    __asm pushfd
    __asm pushad
    __asm mov ebp, esp
    __asm sub esp, 528
    __asm and esp, -16
    __asm fxsave [esp]
    __asm cld
    __asm call EndStaging
    __asm mov dword ptr [ebp+36], eax
    __asm fxrstor [esp]
    __asm mov esp, ebp
    __asm popad
    __asm popfd
    __asm ret
}
#define LOCO_STAGING_GATE(name, helper, target) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, -16 \
        __asm fxsave [esp] \
        __asm cld \
        __asm lea eax, [ebp+36] \
        __asm push eax \
        __asm call helper \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm jmp dword ptr [target] \
    }
LOCO_STAGING_GATE(StageGatherGate, BeginStaging, g_stageGatherTarget)
LOCO_STAGING_GATE(StageResetGate, FinishStagingAfterReturn, g_stageResetTarget)
#undef LOCO_STAGING_GATE

constexpr U kTables[] = {
    0x1333714, 0x13473D0, 0x13475E4, 0x13477F8, 0x13479B4,
    0x1347B70, 0x1347D2C, 0x1347EE8, 0x13480A4, 0x1348260,
    0x134841C, 0x132B7D8, 0x132BA04
};
static_assert(sizeof(kTables) / sizeof(kTables[0]) == kOwnedClasses, "private worker vtable inventory");
bool Candidate(U table, U* index = nullptr) {
    for (U i = 0; i < kOwnedClasses; ++i)
        if (table == V(kTables[i])) { if (index) *index = i; return true; }
    return false;
}
bool Stub(U target) {
    return target == V(0x444B60) || target == V(0x461180) ||
           target == V(0x462CB0) || target == V(0x447880) || target == V(0x62DF00);
}
bool Holder(U holder) {
    if (B(holder + 0x8F) != 1) return true;
    const U table = D(holder + 8);
    return table && Stub(D(table + 0xC)) && Stub(D(table + 0x14)) &&
           Stub(D(table + 0x24)) && Stub(D(table + 0x28));
}
bool ReferenceNode(U a) {
    if (B(a + 0x2C4) != 1) return true;
    const U n = a + 0x22C;
    if (D(n) != V(0x1334180) || D(n + 4) != a || !D(n + 0x14) || !D(n + 0x1C)) return false;
    static const U slots[13] = {
        0x624F80, 0x6666B0, 0x66E670, 0x461180, 0x461180, 0x461180,
        0x447880, 0x462CB0, 0x462CB0, 0x462CB0, 0x462CB0, 0x447880, 0x462CB0
    };
    for (U i = 0; i < 13; ++i) if (D(D(n) + i * 4) != V(slots[i])) return false;
    return D(D(n + 0x14) + 8) != 0;
}
bool ClassSlotsOk(U table) {
    return D(table + 0x10) == V(table == V(0x132BA04) ? 0x5B2CA0 : 0x62A290) &&
        D(table + 0x74) == V(0x64C780) && D(table + 0x70) == V(0x63D5B0) &&
        D(table + 0x64) == V(0x66B0F0);
}
bool ClassRouteOk(U a) {
    const U table = D(a);
    U index;
    if (!Candidate(table, &index)) return false;
    return g_owned && g_owned->activated ? g_owned->classRoute[index] : ClassSlotsOk(table);
}
U ContextModel(U a) {
    __try { const U context = D(a + 0x28); return context ? D(context + 8) : 0; }
    __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
bool EnvironmentOk(U a, U model) {
    __try {
        if (!B(a + 0xA1)) return true;
        return model && D(model + 0xA4) && D(model + 0xA8) &&
            D(a + 0xA8) && D(a + 0xB0) && D(a + 0xAC) <= D(a + 0xB0);
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
U ClassifyImpl(U a) {
    if (!g_started || !a) return Lifetime;
    if (!ClassRouteOk(a)) return Class;
    const U model = ContextModel(a);
    if (!model) return Lifetime;
    if (D(a + 0x628)) return Parked;
    if (D(a + 0x18)) return Pending;
    if (!EnvironmentOk(a, model)) return Environment;
    // This is an instruction-identical, serial OWNER mover, not an owned NODE
    // or worker kernel. Activity, order, fire, target and holder state do not
    // authorize a different mover implementation. All native helper effects,
    // selector latches/staging and class-wrapper work retain their exact order.
    return Eligible;
}
bool NodeDiagnosticOk(U a, U gate, bool& fault) {
    // Borrowed NODE/holder shapes are diagnostic only. An unsupported shape
    // must not turn a valid owner-thread MOVE into a lifetime refusal.
    __try {
        switch (gate) {
        case GateReferenceNode: return ReferenceNode(a);
        case GateHolder2CC: return Holder(a + 0x2CC);
        case GateHolder51C: return Holder(a + 0x51C);
        default: {
            const U row = D(a + 0x444);
            if (!row || !D(row + 4) || D(a + 0x1C0) >= D(D(row + 4) + 0x50)) return false;
            return D(row) != 0x5D && D(row) != 0x5E;
        }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) { fault = true; return false; }
}
inline U GateBit(U reason) { return 1u << (reason - 1); }
void CensusImpl(U a, U& reason, U* gates) {
    auto Detail = [gates](U word, bool failed) {
        if (failed) ++gates[word];
        return failed;
    };
    if (!Candidate(D(a))) {
        ++gates[GateClass];
        ++gates[GateUnclassified];
        reason = Class;
        return; // no soldier-layout reads on unrelated classes
    }
    ++gates[GateCandidates];
    U failed = ClassRouteOk(a) ? 0 : GateBit(Class);
    const U model = ContextModel(a);
    if (!model) failed |= GateBit(Lifetime);
    if (D(a + 0x628)) failed |= GateBit(Parked);
    if (D(a + 0x18)) failed |= GateBit(Pending);
    if (!EnvironmentOk(a, model)) failed |= GateBit(Environment);
    // Compute admission once from the enforced gates, before examining any
    // diagnostic-only borrowed node/holder state.
    reason = Eligible;
    if (failed) for (U i = 0; i < 10; ++i) if (failed & (1u << i)) { reason = i + 1; break; }

    // Evaluate every old proof gate independently, including when an earlier
    // gate failed. These counters describe the intersection, not first-fail
    // attribution. The four detailed charge/fire words identify the exact
    // DWORD fields; the byte latches below were never the old fire predicate.
    const U activity = D(a + 0x1B8);
    U activityWord = GateActivityOther;
    switch (activity) {
    case 0: activityWord = GateActivity0; break;
    case 1: activityWord = GateActivity1; break;
    case 9: activityWord = GateActivity9; break;
    case 0x1D: activityWord = GateActivity1D; break;
    case 0x23: activityWord = GateActivity23; break;
    case 0xC: activityWord = GateActivity0C; break;
    }
    ++gates[activityWord];
    if (activity != 1 && activity != 9 && activity != 0x1D) failed |= GateBit(Activity);
    if (D(a + 0x1EC)) failed |= GateBit(Target);
    const bool charge = Detail(GateCharge4E8, D(a + 0x4E8) != 0);
    const bool fire = Detail(GateFire390, D(a + 0x390) != 0);
    const bool watchA = Detail(GateFire3BC, D(a + 0x3BC) != 0);
    const bool watchB = Detail(GateFire3C8, D(a + 0x3C8) != 0);
    if (charge || fire || watchA || watchB) failed |= GateBit(ChargeFire);
    const bool posture = Detail(GatePosture220, D(a + 0x220) != 0);
    const U order = D(a + 0x1D8);
    const bool orderFailed = Detail(GateOrder,
        ((activity == 1 || activity == 9) && order != 4) ||
        (activity == 0x1D && order != 0 && order != 4));
    if (posture || orderFailed) failed |= GateBit(PostureOrder);
    bool diagnosticFault = false;
    const bool row = Detail(GateSlotRow, activity == 0x1D &&
        !NodeDiagnosticOk(a, GateSlotRow, diagnosticFault));
    const bool node = Detail(GateReferenceNode, !NodeDiagnosticOk(a, GateReferenceNode, diagnosticFault));
    const bool holderA = Detail(GateHolder2CC, !NodeDiagnosticOk(a, GateHolder2CC, diagnosticFault));
    const bool holderB = Detail(GateHolder51C, !NodeDiagnosticOk(a, GateHolder51C, diagnosticFault));
    if (row || node || holderA || holderB) failed |= GateBit(Node);
    Detail(GateLatch618, B(a + 0x618) != 0);
    Detail(GateLatch619, B(a + 0x619) != 0);
    Detail(GateLatchF1, B(a + 0xF1) != 0);
    Detail(GateLatch5AB, B(a + 0x5AB) != 0);
    if (diagnosticFault) ++gates[GateDiagnosticFaults];
    for (U i = 0; i < 10; ++i) if (failed & (1u << i)) ++gates[GateClass + i];
    if (!failed) ++gates[GateLegacyAdmitted];
    if (reason == Eligible && failed) ++gates[GateNewlyAdmitted];
}
U Census(U a, U* gates = g_gateWords) {
    ++gates[GateEntities];
    U reason = Lifetime;
    __try { CensusImpl(a, reason, gates); }
    __except(EXCEPTION_EXECUTE_HANDLER) { ++gates[GateDiagnosticFaults]; }
    if (reason == Eligible) ++gates[GateAdmitted];
    return reason;
}
void FinishServices() {
    Max(MaxEntityServices, g_entityServices);
    if (g_entityServices) ++g_words[ServicedEntities];
}

U WorkerReason(U a) {
    if (Classify(P(a)) != Eligible) return ParallelNeedsAdmission;
    if (D(a) == V(0x132BA04)) return ParallelNeedsClassWrapper;
    // Even motionless in-bounds A1!=0 reaches the unclosed 81AE40 closure.
    if (B(a + 0xA1)) return ParallelNeedsEnv;
    if (D(a + 0x10) || D(a + 0x18) || D(a + 0x170)) return ParallelNeedsRelationship;
    if (!B(a + 0xA3)) return ParallelNeedsStaging;
    return 0;
}
U CountEntity(U a) {
    ++g_words[Entities];
    const U reason = g_quiet ? Classify(P(a)) : Census(a);
    ++g_words[reason ? Rejected : Admitted];
    if (reason) ++g_words[RejectClass + reason - 1];
    if (Candidate(D(a))) {
        if (g_binding.use_owned_services) {
            if (B(a + 0xA1)) ++g_ownedWords[OwnedActiveEntities];
            if (B(a + 0xF0)) ++g_ownedDetails[OwnedDetailObservedF0];
            if (!B(a + 0xA3)) ++g_ownedDetails[OwnedDetailObservedInitialA3];
        }
        if (B(a + 0xEC) == 1) ++g_words[WrapperBattle];
        else if (D(a + 0x628) && D(a + 0x62C) == 4) {
            ++g_words[WrapperAlternate];
            if (g_binding.use_owned_services) ++g_ownedDetails[OwnedDetailAlternate];
        }
        else ++g_words[Direct];
        if (D(a) == V(0x132BA04)) {
            ++g_words[ClassWrapper];
            if (g_binding.use_owned_services) ++g_ownedDetails[OwnedDetailClassWrapper];
        }
    } else if (g_binding.use_owned_services) ++g_ownedDetails[OwnedDetailOtherClass];
    return reason;
}
int WorkerFault(WorkerOccurrence& occurrence, EXCEPTION_POINTERS* exception) {
    occurrence.state = Faulted; occurrence.eventCount = 0;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_parallelWords[ParallelFaults]));
    if (!_InterlockedCompareExchange(reinterpret_cast<volatile LONG*>(&g_parallelWords[ParallelSticky]), 1, 0)) {
        g_parallelWords[ParallelLastException] = exception->ExceptionRecord->ExceptionCode;
        g_parallelWords[ParallelLastEntity] = occurrence.entity;
        g_parallelWords[ParallelLastOrdinal] = occurrence.ordinal;
        g_parallelWords[ParallelLastEip] = exception->ContextRecord->Eip;
        const U code = exception->ExceptionRecord->ExceptionCode;
        g_parallelWords[ParallelLastAccess] = (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) &&
            exception->ExceptionRecord->NumberParameters >= 2
            ? static_cast<U>(exception->ExceptionRecord->ExceptionInformation[1]) : 0;
        g_parallelWords[ParallelLastSerial] = occurrence.serial;
    }
    return EXCEPTION_EXECUTE_HANDLER;
}
void __fastcall ParallelChunk(void* context, U chunk) {
    ParallelJob& job = *static_cast<ParallelJob*>(context);
    const U saved = _mm_getcsr(); unsigned short cw, ownerCw = job.cw;
    __asm { fnstcw cw }
    _mm_setcsr(job.mxcsr);
    __asm { fldcw ownerCw }
    const U size = (job.count + job.chunks - 1) / job.chunks;
    U i = chunk * size;
    __try {
        __try {
            for (; i < (std::min)(job.count, (chunk + 1) * size); ++i) {
                WorkerOccurrence& occurrence = g_workers->occurrences[i];
                g_workerOccurrence = &occurrence;
                Call(occurrence.wrapper ? g_binding.wrap_clone : g_binding.move_clone, Address(occurrence.output));
                // The closed early-return path has no publication. A recorded
                // link here is a proof violation, never permission to continue.
                if (occurrence.eventCount) RaiseException(ERROR_INVALID_STATE, EXCEPTION_NONCONTINUABLE, 0, nullptr);
                occurrence.state = Computed; g_workerOccurrence = nullptr;
            }
        } __except(WorkerFault(g_workers->occurrences[(std::min)(i, job.count - 1)], GetExceptionInformation())) {}
    } __finally {
        g_workerOccurrence = nullptr;
        __asm { fnclex }
        __asm { fldcw cw }
        _mm_setcsr(saved);
    }
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_parallelWords[
        GetCurrentThreadId() == job.owner ? ParallelInlineChunks : ParallelChunks]));
}
void CommitWorker(WorkerOccurrence& occurrence) {
    unsigned char* native = static_cast<unsigned char*>(P(occurrence.entity));
    const unsigned char* result = occurrence.output;
    // Exact A1==0 footprint, not whole-agent scatter or a shallow graph copy.
    static const U ranges[][2] = {{0x38,4},{0x54,4},{0x80,8},{0x88,4},{0xB8,24}};
    native[0x5ED] = native[0x5EC]; native[0x5EC] = 0;
    for (const auto& range : ranges) memcpy(native + range[0], result + range[0], range[1]);
    if (occurrence.wrapper) {
        static const U wrapperRanges[][2] = {
            {0x190,8},{0x1A4,4},{0x174,3},{0x199,1},{0x150,4},{0x14C,4},{0x18C,1}
        };
        for (const auto& range : wrapperRanges) memcpy(native + range[0], result + range[0], range[1]);
    }
}
U ParallelRun(U manager, U cursor, U end) {
    if (!g_binding.use_parallel || g_parallelWords[ParallelSticky]) return 0;
    const U list = D(manager + 0x264), count = D(manager + 0x260);
    U ready = 0;
    __try {
        for (U next = cursor; next != end && ready < kParallelRun; next += 4) {
            const U a = D(next);
            if (B(a + 0x30) != 1 || WorkerReason(a)) break;
            bool duplicate = false;
            for (U i = 0; i < ready; ++i) if (g_workers->occurrences[i].entity == a) { duplicate = true; break; }
            if (duplicate) { ++g_parallelWords[ParallelNeedsDuplicate]; break; }
            WorkerOccurrence& occurrence = g_workers->occurrences[ready++];
            occurrence.entity = a; occurrence.serial = D(a + 0x2C); occurrence.ordinal = (next - list) / 4;
            occurrence.wrapper = B(a + 0xEC) == 1;
            occurrence.state = Ready; occurrence.eventCount = occurrence.queryCount = 0;
            memcpy(occurrence.input, P(a), kPrivateBytes);
            memcpy(occurrence.output, occurrence.input, kPrivateBytes);
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        ++g_parallelWords[ParallelInvalidated]; return 0;
    }
    if (!ready) return 0;
    ParallelJob job = {ready, (std::min)(ready, (std::min)(kParallelChunks, (std::max)(1u, g_binding.workers + 1))),
        GetCurrentThreadId(), _mm_getcsr(), 0};
    unsigned short cw;
    __asm { fnstcw cw }
    job.cw = cw;
    const LONGLONG start = Now();
    g_parallelInFlight = 1;
    __try {
        if (g_binding.dispatch) g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&ParallelChunk)), job.chunks, &job);
        else for (U i = 0; i < job.chunks; ++i) ParallelChunk(&job, i);
    } __finally { g_parallelInFlight = 0; }
    const LONGLONG elapsed = Now() - start;
    g_parallelWords[ParallelKernelUs] += Microseconds(elapsed);
    if (g_parallelWords[ParallelSticky]) return 0;
    // Every destination is revalidated before the first irreversible store.
    if (D(manager + 0x264) != list || D(manager + 0x260) != count) {
        ++g_parallelWords[ParallelInvalidated]; return 0;
    }
    for (U i = 0; i < ready; ++i) {
        const WorkerOccurrence& occurrence = g_workers->occurrences[i];
        if (occurrence.state != Computed || D(cursor + i * 4) != occurrence.entity ||
            memcmp(P(occurrence.entity), occurrence.input, kPrivateBytes) || WorkerReason(occurrence.entity)) {
            ++g_parallelWords[ParallelInvalidated]; return 0;
        }
    }
    const LONGLONG replayStart = Now();
    for (U i = 0; i < ready; ++i) {
        WorkerOccurrence& occurrence = g_workers->occurrences[i];
        CountEntity(occurrence.entity); CommitWorker(occurrence); ++g_words[Cloned];
        ResetServiceTrace();
        for (U n = 0; n < occurrence.queryCount; ++n) RecordService(WrapperQuery, occurrence.entity + 0xF4);
        FinishServices();
        ++g_parallelWords[ParallelWorkerEntities]; ++g_parallelWords[ParallelCommitted];
    }
    g_parallelWords[ParallelReplayUs] += Microseconds(Now() - replayStart);
    g_parallelWords[ParallelMaxWorkerRun] = (std::max)(g_parallelWords[ParallelMaxWorkerRun], ready);
    g_words[AdmittedUs] += Microseconds(elapsed); RecordCloneTime(elapsed);
    return ready;
}

void DestroyOwned() {
    if (!g_owned) return;
    OwnedArena* arena = g_owned;
    g_owned = nullptr;
    for (OwnedParticipant*& participant : arena->participants) {
        if (!participant) continue;
        if (participant->clones.allocation) VirtualFree(participant->clones.allocation, 0, MEM_RELEASE);
        delete participant->ctx;
        participant->~OwnedParticipant();
        _aligned_free(participant);
        participant = nullptr;
    }
    if (arena->movement) VirtualFree(arena->movement, 0, MEM_RELEASE);
    arena->~OwnedArena();
    _aligned_free(arena);
}
// Start: only the small per-participant state and its private clone pair exist. The heavy sweep/resolve/environment
// contexts and every capacity-sized buffer are created by ActivateOwned from the actual workers+caller count.
bool CreateOwned() {
    if (!g_binding.use_owned_services) return true;
    void* const raw = _aligned_malloc(sizeof(OwnedArena), 64);
    if (!raw) return false;
    g_owned = new (raw) OwnedArena;
    for (U i = 0; i < kOwnedClasses; ++i) {
        const U table = V(kTables[i]);
        g_owned->classRoute[i] = ClassSlotsOk(table);
        if (table == V(kCwChildTable))
            g_owned->groundRoute = g_owned->classRoute[i] && D(table + 0x5C) == V(0x808570) &&
                D(table + 0x60) == V(0x7FFE30) && D(table + 0x3C) == V(0x62A620) &&
                D(table + 0xE8) == V(0x462CB0) && D(table + 0xEC) == V(0x462CB0) && D(table + 0xF0) == V(0x462CB0);
        g_owned->predicate67C[i] = D(table + 0xE8) == V(0x5DB820) ||
            D(table + 0xEC) == V(0x5DB820) || D(table + 0xF0) == V(0x5DB820);
        g_owned->predicateLinkByte[i] = D(table + 0x3C) == V(0x54E920) || D(table + 0x50) == V(0x54E920);
        memcpy(g_owned->virtualTables[i], P(V(kTables[i])), sizeof(g_owned->virtualTables[i]));
        g_owned->virtualTables[i][0x70 / 4] = Address(reinterpret_cast<void*>(&OwnedClamp));
    }
    // Phase 2 proxy children share one private table: slot 1 = submit, slot 0x36 = heading, everything else traps.
    g_cwChildSlots = D(V(kCwChildTable) + 4) == V(0x80BAC0) && D(V(kCwChildTable) + 0xD8) == V(0x5E4C60);
    for (U& slot : g_cwChildTable) slot = Address(reinterpret_cast<void*>(&OwnedChildTrap));
    g_cwChildTable[1] = Address(reinterpret_cast<void*>(&OwnedChildSubmit));
    g_cwChildTable[0xD8 / 4] = Address(reinterpret_cast<void*>(&OwnedChildHeading));
    g_owned->participantsCount = (std::min)(kParallelChunks, (std::max)(1u, g_binding.workers + 1));
    for (U i = 0; i < g_owned->participantsCount; ++i) {
        void* const memory = _aligned_malloc(sizeof(OwnedParticipant), 64);
        if (!memory) { DestroyOwned(); return false; }
        OwnedParticipant& participant = *new (memory) OwnedParticipant;
        g_owned->participants[i] = &participant;
        U bindings[KNTWR_BIND_COUNT];
        memcpy(bindings, g_locoBindings, sizeof(bindings));
        participant.first[0] = V(0x1312358);
        bindings[KNTWR_BIND_LOCO_SCRATCH_14543B4] = Address(participant.first);
        bindings[KNTWR_BIND_LOCO_SCRATCH_15A1888] = Address(participant.second);
        bindings[KNTWR_BIND_LOCO_SCRATCH_15A189C] = Address(participant.third);
        bindings[KNTWR_BIND_LOCO_SERVICE_811ED0] = Address(reinterpret_cast<void*>(&OwnedLink<UnlinkGrid>));
        bindings[KNTWR_BIND_LOCO_SERVICE_811D50] = Address(reinterpret_cast<void*>(&OwnedLink<UnlinkOwner>));
        bindings[KNTWR_BIND_LOCO_SERVICE_7EFDD0] = Address(reinterpret_cast<void*>(&OwnedLink<InsertOwner>));
        bindings[KNTWR_BIND_LOCO_SERVICE_7EFA80] = Address(reinterpret_cast<void*>(&OwnedLink<InsertGrid>));
        bindings[KNTWR_BIND_LOCO_SERVICE_801140] = Address(reinterpret_cast<void*>(&OwnedSweep));
        bindings[KNTWR_BIND_LOCO_SERVICE_80F290] = Address(reinterpret_cast<void*>(&OwnedResolve));
        bindings[KNTWR_BIND_LOCO_SERVICE_81AE40] = Address(reinterpret_cast<void*>(&OwnedEnvironment));
        bindings[KNTWR_BIND_LOCO_SERVICE_814AA0] = Address(reinterpret_cast<void*>(&OwnedQuery));
        for (U k = 0; k < kCwMaxChildren; ++k) {
            participant.cwProxy[k][0] = Address(g_cwChildTable); participant.cwProxy[k][1] = k;
            participant.cwList[k] = Address(participant.cwProxy[k]);
        }
        if (kntwr_build_loco_participant(g_binding.wrap_clone, g_binding.move_clone, g_cwMode ? g_binding.class_wrap_clone : 0,
                g_cwMode ? Address(reinterpret_cast<void*>(&OwnedSelect)) : 0, bindings, &participant.clones)) {
            DestroyOwned(); return false;
        }
    }
    return true;
}
// Phase-2 gate for a 0x132BA04 receiver with a pre-step or children: 0 admissible, CwRefusedClass (a child is not a World
// agent 0x1333714) or CwRefusedGate (mode off, pre-step, aim state 9, >8 children, null/self child, unproven slots).
// Reads only the receiver's own +224/+66C/+670/+688, its child array and each child's word 0.
U CwGate(U a) {
    const U count = D(a + 0x66C), list = D(a + 0x670);
    if (!g_cwMode || !g_cwChildSlots || D(a + 0x688) || D(a + 0x224) == 9 || count > kCwMaxChildren || !list) return CwRefusedGate;
    U refusal = 0;
    for (U k = 0; k < count; ++k) {
        const U child = D(list + 4 * k);
        if (!child || child == a) return CwRefusedGate;
        if (D(child) != V(kCwChildTable)) refusal = CwRefusedClass;
    }
    return refusal;
}
inline bool CwAdmissible(U a) { return !CwGate(a); }
// Worker-side classification: reads only this entity's own cache lines plus static class/context state.
U OwnedReason(U a, U& classIndex) {
    if (!Candidate(D(a), &classIndex) || !g_owned->classRoute[classIndex]) return OwnedNeedsUnit;
    // 0x5B2CA0 with no pre-step (+688 == 0, 0x5F3040 not entered) and an empty child array (+66C == 0) is exactly its 0x62A290 selector
    // call (prologue/epilogue have no other effect): admitted. Children are admitted only by phase 2 (CwAdmissible: World agent
    // children replayed through native 0x80BAC0 on the owner); pre-step and the aim arm stay refused.
    if (D(a) == V(0x132BA04) && (D(a + 0x688) || D(a + 0x66C)) && !CwAdmissible(a)) return OwnedNeedsClassWrapper;
    if (B(a + 0xEC) != 1 && D(a + 0x628) && D(a + 0x62C) == 4) return OwnedNeedsAlternateWrapper;
    if (D(a + 0x18)) return OwnedNeedsPending;
    if (D(a + 0x170)) return OwnedNeedsForeignTransform;
    if (D(a + 0x10)) return OwnedNeedsEnv;
    const U model = ContextModel(a);
    // 62A293..62A2C8: +628 is only a selector input, not a MOVE/WRAP operand.
    // Alternate WRAP was refused above; all port, clamp and post-A3 gates still apply.
    if (!model || (g_binding.no_parked_workers && D(a + 0x628)) || !EnvironmentOk(a, model)) return OwnedNeedsUnit;
    // The alternative secondary terrain vtable is not the proven bilinear sampler.
    if (B(a + 0xB4) && B(a + 0xB5) && D(model + 0xE0)) return OwnedNeedsEnv;
    return 0;
}
int OwnedFilter(OwnedCurrent& current, EXCEPTION_POINTERS* exception) {
    if (exception->ExceptionRecord->ExceptionCode == kOwnedUnsupported && current.reason)
        return EXCEPTION_EXECUTE_HANDLER;
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_ownedWords[OwnedFaults]));
    WorkerOccurrence fault{};
    fault.entity = current.entity; fault.serial = current.serial; fault.ordinal = current.ordinal;
    return WorkerFault(fault, exception);
}
__declspec(noinline) void OwnedRaiseFault(OwnedCurrent& current) {
    __try { RaiseException(ERROR_INVALID_STATE, EXCEPTION_NONCONTINUABLE, 0, nullptr); }
    __except(OwnedFilter(current, GetExceptionInformation())) {}
}
bool CwStillMatches(const OwnedArena& arena, U a, U info);
void StoreVerified(OwnedArena& arena, U i, StoreTotals& totals, const unsigned char* work = nullptr);
void SaveGroundInputs(OwnedSlot& slot, const unsigned char* live);
void StoreGround(OwnedArena& arena, U i, OwnedParticipant& p);
void CheckStoredHeads(OwnedArena& arena, OwnedParticipant& p);
// 7F03B8..7F03E2 rounds twice to single before converting the target angle with
// the caller's x87 control word. The table index, not a libm approximation, is observable.
unsigned short TargetHeading(float x, float z) {
    float radians;
    __asm {
        fld x
        fld z
        fpatan
        fstp radians
    }
    const float scaled = radians * Float(V(0x1325DAC));
    int heading;
    __asm {
        fld scaled
        fistp heading
    }
    return static_cast<unsigned short>(heading);
}
template<class T> inline void WriteField(unsigned char* work, U offset, T value) {
    memcpy(work + offset, &value, sizeof(value));
}
// sqrtf can select the x87 library path under non-default control words;
// MOVE and WRAP round each magnitude with SQRTSS.
inline float GroundRoot(float square) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(square))); }
// Exact closed WRAP -> MOVE for an active, grounded World receiver on an empty
// obstacle scene. Compute from this step's orders, impulses and terrain, never a
// previous row or tick. No scratch list, sweep bounds or private port dispatch.
#pragma float_control(precise, on, push)
bool GroundStep(OwnedParticipant& p, OwnedArena& arena, U i, U& provenUnit) {
    OwnedSlot& slot = arena.slots[i];
    const U a = slot.entity;
    unsigned char* const work = static_cast<unsigned char*>(P(a));
    const unsigned short turn = Raw<unsigned short>(work + 0xE0);
    if (turn && (D(a + 0xE4) || D(a + 0xE8))) return false; // pivot rotation (7F0CEF)
    const U model = D(D(a + 0x28) + 8);
    const float zeroX = Float(V(0x150FCA0)), zeroZ = Float(V(0x150FCA4));
    const U countdown = D(a + 0x88);
    float previousX = Float(a + 0x80), previousZ = Float(a + 0x84);
    float correctionX = countdown ? previousX - Float(a + 0xC0) : zeroX;
    float correctionZ = countdown ? previousZ - Float(a + 0xC4) : zeroZ;
    const float stepX = Float(a + 0xD4), stepZ = Float(a + 0xDC);
    const float pushX = Float(a + 0x70), pushZ = Float(a + 0x74);
    float dx = pushX * .1f + stepX, dy = Float(a + 0xD8), dz = pushZ * .1f + stepZ;
    bool damped = false;
    const float push = pushZ * pushZ + pushX * pushX;
    if (push > 0) {
        const float absoluteX = Float(a + 0x78), absoluteZ = Float(a + 0x7C);
        const float ratio = GroundRoot(absoluteX * absoluteX + absoluteZ * absoluteZ) * (1.f / GroundRoot(push));
        if (ratio > 3.f) {
            if (B(a + 0xD0) == 1) {
                const float factor = (std::max)(3.f / ratio, .1f);
                dx *= factor; dz *= factor;
            }
            previousX = correctionX = zeroX; previousZ = correctionZ = zeroZ;
            damped = true;
        }
    }
    const float inverse = Float(a + 0x6C) * .1f;
    dx = (inverse * correctionX) * .7f + dx;
    dz += (inverse * correctionZ) * .7f;
    float x = Float(a + 0x48), z = Float(a + 0x50);
    const bool moving = dx * dx + dy * dy + dz * dz > 0;
    if (moving) {
        const float planar = dx * dx + dz * dz;
        if (planar > 4.f) {
            const float reciprocal = 1.f / GroundRoot(planar);
            const float factor = reciprocal + reciprocal;
            dx *= factor; dy *= factor; dz *= factor;
        }
        x = dx + x; z = dz + z;
    }
    const float radius = Float(a + 0x58);
    if (!(x + radius <= Float(model + 0x7C) && Float(model + 0x74) <= x - radius &&
          z + radius <= Float(model + 0x80) && Float(model + 0x78) <= z - radius)) return false;
    if (B(a + 0xF0) == 1 && (Float(model + 0x84) > x || x > Float(model + 0x8C) ||
        Float(model + 0x88) > z || z > Float(model + 0x90))) return false;
    // ClassSlotsOk proves vf+74. Keep the native x87 multiply, including
    // non-default extent categories and the caller's precision/rounding.
    const float extent = reinterpret_cast<float (__thiscall*)(void*)>(V(0x64C780))(P(a));
    const float scaleFactor = Float(a + 0xA4);
    float scaled;
    __asm {
        fld extent
        fmul scaleFactor
        fstp scaled
    }
    const float xz[] = {x, z};
    if (moving) {
        // The three World predicates are constant false. 62A620 then
        // either returns true or tail-calls 532320 on +1F0: it only reads
        // the unit and its ability list (57ACA0). With no contacts the
        // result is unused. Preserve the first read/fault per unit run.
        const U unit = D(a + 0x1F0);
        if (unit && unit != provenUnit) {
            reinterpret_cast<uint8_t (__thiscall*)(void*)>(V(0x62A620))(P(a));
            provenUnit = unit;
        }
    }
    using Height = float (__thiscall*)(void*, const float*);
    const float height = reinterpret_cast<Height>(V(0x64C5F0))(P(D(model + 0x9C)), xz);
    const unsigned short heading = static_cast<unsigned short>(Raw<unsigned short>(work + 0x64) + turn);
    const float vx = dx * 10.f, vz = dz * 10.f;
    const auto project = [&](unsigned short direction) {
        const U entry = V(0x176CFF8) + direction * 8;
        return Float(entry + 4) * vz + Float(entry) * vx;
    };
    const bool query = !work[0x13D] && !work[0x18C];
    float speed, forward;
    if (work[0x13D]) speed = forward = Float(a + 0x12C);
    else {
        forward = project(heading);
        if (work[0x18C]) speed = GroundRoot(vx * vx + vz * vz);
        else if (B(V(0x150FBA4)) || (work[0x110] & 0x40) || work[0x116] == 1) {
            const float tx = Float(a + 0x160) - x, tz = Float(a + 0x168) - z;
            speed = tx * tx + tz * tz > 0 ? project(TargetHeading(tx, tz)) : GroundRoot(vx * vx + vz * vz);
        } else speed = forward;
    }
    // 7F090B..7F09E4 and 7F12A2..7F13F7: feedback is based on the
    // uncorrected order, velocity on the corrected (possibly limited) step.
    U flags = D(a + 0x34);
    if (work[0xB5] == 1) flags &= ~3u;
    if (work[0xF1] == 1) flags &= ~1u;
    if (work[0xF2] == 1) flags &= ~2u;
    if (work[0xF3] == 1) flags &= ~4u;
    // No refusal point remains. A child relocation or a later worker fault
    // can still revoke this store, so retain the live inputs before mutation.
    if (!arena.sparse || g_binding.no_stream_move) SaveGroundInputs(slot, work);
    arena.groundRow[i] = kGroundRow;
    arena.states[i] = OwnedCommitted; // also revocable if a later FP instruction faults
    work[0x5ED] = work[0x5EC];
    work[0x5EC] = 0;
    WriteField(work, 0x98, 0u);
    if (moving) { ++p.emptySweeps; ++p.emptyResolves; ++p.groundMoving; }
    else ++p.groundStill;
    ++p.emptyEnv;
    WriteField(work, 0x38, flags);
    work[0x40] = 0;
    WriteField(work, 0x48, x); WriteField(work, 0x4C, height); WriteField(work, 0x50, z);
    WriteField(work, 0x54, scaled); WriteField(work, 0x64, heading);
    memset(work + 0x70, 0, 16);
    const float mass = Float(a + 0x68) * 10.f;
    WriteField(work, 0x80, stepX * mass); WriteField(work, 0x84, stepZ * mass);
    WriteField(work, 0x88, countdown ? countdown - 1 : 0);
    WriteField(work, 0x8C, vx); WriteField(work, 0x90, dy * 10.f); WriteField(work, 0x94, vz);
    work[0xB6] = damped;
    WriteField(work, 0xB8, previousX); WriteField(work, 0xBC, previousZ);
    memcpy(work + 0xC0, work + 0x80, 8);
    WriteField(work, 0xC8, correctionX); WriteField(work, 0xCC, correctionZ);
    work[0xD0] = 1;
    memcpy(work + 0xD4, P(V(0x150FCA8)), 12);
    memcpy(work + 0xE0, P(V(0x150FB24)), 2);
    memcpy(work + 0xE4, P(V(0x150FCA0)), 8);
    memset(work + 0xF0, 0, 4);
    WriteField(work, 0x14C, forward > 0 ? forward : 0.f);
    const int signedTurn = turn > 0x8000 ? int(turn) - 65536 : int(turn);
    WriteField(work, 0x150, signedTurn * Float(V(0x1349564)));
    memset(work + 0x174, 0, 3);
    work[0x18C] = 0; work[0x199] = 0;
    WriteField(work, 0x190, D(a + 0x194));
    WriteField(work, 0x194, speed > 0 ? speed : 0.f);
    WriteField(work, 0x1A4, 1.f);
    slot.services = UnlinkGrid | (UnlinkOwner << 4);
    slot.serviceCount = 2;
    if (moving) { slot.services |= (Sweep << 8) | (Resolve << 12); slot.serviceCount += 2; }
    slot.services |= (HeightOwner | (InsertOwner << 4) | (InsertGrid << 8)) << (4 * slot.serviceCount);
    slot.serviceCount += 3;
    if (query) { slot.services |= WrapperQuery << (4 * slot.serviceCount); ++slot.serviceCount; }
    return true;
}
#pragma float_control(pop)
// One worklist ordinal. Returns false only after a REAL fault (sticky is set; the chunk stops, the entity stays
// Unprocessed and every later one runs natively). Refusals are per entity and never touch siblings.
bool OwnedRunEntity(OwnedArena& arena, OwnedParticipant& participant, U index) {
    OwnedSlot& slot = arena.slots[index];
    OwnedCurrent& current = participant.current;
    const U a = arena.worklist[index];
    arena.groundRow[index] = 0;
    if (B(a + 0x30) != 1) { slot.entity = a; arena.states[index] = OwnedSkipped; return true; }
    current.entity = a; current.ordinal = index; current.serial = D(a + 0x2C);
    current.services = 0; current.serviceCount = 0; current.reason = 0; current.detail = 0;
    current.environment = {};
    U classIndex = kNoOccurrence;
    const U reason = OwnedReason(a, classIndex);
    slot.entity = a;
    if (reason) {
        slot.reason = static_cast<unsigned char>(reason); slot.detail = 0;
        arena.states[index] = OwnedRefused; return true;
    }
    slot.active = B(a + 0xA1) != 0; slot.wrapper = B(a + 0xEC) == 1; slot.classWrapper = D(a) == V(0x132BA04);
    // A unique receiver cannot be mutated by another kernel. Until this call
    // returns all links, callbacks and child writes are behind the join.
    const bool narrow = arena.narrow && !arena.Excluded(a) && !arena.predicateLinkByte[classIndex];
    const unsigned char* const live = static_cast<const unsigned char*>(P(a));
    unsigned char* const work = participant.work;
    if (narrow) GatherReceiver(work, live); else memcpy(work, live, kOwnedPrefix);
    GatherGuard(slot, live);
    slot.inputLatch = live[0x5EC];
    slot.readsPredicate = slot.active && arena.predicate67C[classIndex];
    slot.inputPredicate = slot.readsPredicate ? D(a + 0x67C) : 0;
    slot.readsLinkByte = slot.active && arena.predicateLinkByte[classIndex];
    slot.inputLinkByte = slot.readsLinkByte ? live[4] : 0;
    const bool initialA3 = work[0xA3] != 0;
    // The private vptr never reaches native memory: every slot equals the class table except +70 (clamp trap).
    const U privateTable = Address(arena.virtualTables[classIndex]);
    memcpy(work, &privateTable, sizeof(privateTable));
    work[0x5ED] = slot.inputLatch; work[0x5EC] = 0; // selector latch rollover
    memcpy(work + 0x67C, &slot.inputPredicate, sizeof(slot.inputPredicate));
    // Headers are participant-private; a refused call can have left a count behind.
    participant.first[3] = participant.second[2] = participant.third[2] = 0;
    // Phase 2: children (admitted by CwGate) run through the participant LOCO_CLASS_WRAP clone with proxy children; their
    // events are pooled per stage and the owner replays native 0x80BAC0 per submitted child at this ordinal.
    const U children = slot.classWrapper ? D(a + 0x66C) : 0;
    if (slot.classWrapper && arena.cwInfo) arena.cwInfo[index] = 0;
    if (children) {
        const U base = static_cast<U>(_InterlockedExchangeAdd(&arena.cwNext, static_cast<LONG>(children)));
        if (base + children > arena.slotCapacity) {
            slot.reason = OwnedNeedsCapacity; slot.detail = 0;
            arena.states[index] = OwnedRefused; return true;
        }
        const U list = D(a + 0x670), state = D(a + 0x224);
        for (U k = 0; k < children; ++k) {
            CwEvent& event = arena.cwEvents[base + k];
            event.child = D(list + 4 * k); event.vtable = D(event.child); event.list = list; event.state = state;
            event.heading = 0; event.word = 0; event.submitted = event.served = 0;
        }
        participant.cwBase = base; participant.cwWrapper = slot.wrapper != 0; participant.cwInitialA3 = initialA3;
        memcpy(work + 0x224, &state, sizeof(state));
        memcpy(work + 0x66C, &children, sizeof(children));
        const U privateList = Address(participant.cwList);
        memcpy(work + 0x670, &privateList, sizeof(privateList));
        arena.cwInfo[index] = children << 24 | base;
    }
    bool ok = false;
    __try {
        Call(children ? participant.clones.entries[KNTWR_CLONE_LOCO_CLASS_WRAP] :
            participant.clones.entries[slot.wrapper ? KNTWR_CLONE_LOCO_WRAP : KNTWR_CLONE_LOCO_MOVE], Address(work));
        // 62A290 tests the POST-MOVE A3 byte: zero really does stage. Never inverted.
        if (!work[0xA3])
            RefuseOwned(OwnedNeedsStaging, initialA3 ? OwnedDetailResultA3 : OwnedDetailInitialA3);
        ok = true;
    } __except(OwnedFilter(current, GetExceptionInformation())) {}
    if (children) memset(work + 0x224, 0, 4), memset(work + 0x66C, 0, 8);
    if (!ok) {
        // A refusal/fault unwound out of the middle of the private mover: its x87 stack is unknown.
        const unsigned short controlWord = arena.cw;
        __asm { fninit }
        __asm { fldcw controlWord }
        if (current.reason) {
            // The private wrapper's proxy calls were never published. Its
            // native fallback will observe and apply the child exactly once.
            if (children && arena.sparse && !g_binding.no_stream_move) participant.stores.cancelled += children;
            if (!g_binding.no_stall_sampling) {
                ++participant.unwinds;
                participant.unwindMax = (std::max)(participant.unwindMax, Now() - participant.unwindStart);
            }
            slot.reason = current.reason; slot.detail = current.detail;
            arena.states[index] = OwnedRefused; return true;
        }
        arena.states[index] = OwnedUnprocessed; return false;
    }
    slot.reason = 0; slot.detail = 0;
    slot.services = current.services; slot.serviceCount = current.serviceCount;
    slot.resultLatches[0] = work[0x5EC]; slot.resultLatches[1] = work[0x5ED];
    // A revocation gathers the full result before undo.
    if (narrow && !Raw<U>(work + 0x10) &&
        (!slot.classWrapper || CwStillMatches(arena, a, children ? arena.cwInfo[index] : 0))) {
        memcpy(slot.output + PackedOffset(kOutputSpans, 0x48), work + 0x48, 16);
        memcpy(slot.output + PackedOffset(kOutputSpans, 0x64), work + 0x64, 4);
        arena.states[index] = OwnedVerified;
        StoreVerified(arena, index, participant.stores, work);
        if (arena.states[index] != OwnedVerified) { ++participant.narrow; return true; }
    }
    GatherOutput(slot, work);
    // The child gate reads only vptrs; relocation never targets a class wrapper. A +4 predicate
    // still needs an ordinal guard because an earlier child's owner unlink can splice its neighbour.
    if (!g_binding.no_worker_stores && arena.Excluded(a)) slot.detail = OwnerDuplicate;
    arena.states[index] = !slot.readsLinkByte &&
        (!slot.classWrapper || (arena.fused && CwStillMatches(arena, a, children ? arena.cwInfo[index] : 0))) &&
        OwnedGuardMatches(slot, live) ? OwnedVerified : OwnedComputed;
    return true;
}
// Kernel chunks are contiguous worklist ranges claimed atomically by the pool.
ULONGLONG ThreadCpu100ns() {
    FILETIME created, exited, kernel, user;
    if (!GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user)) return 0;
    return (static_cast<ULONGLONG>(kernel.dwHighDateTime) << 32) + kernel.dwLowDateTime +
           (static_cast<ULONGLONG>(user.dwHighDateTime) << 32) + user.dwLowDateTime;
}
// Pack only exceptions at the back of their own chunk. A later forward
// pass can replace each entry with an ordinal link without clobbering the
// next entry (ordinal <= packed position). No other kernel uses touched[].
void PackMovement(OwnedArena& arena, U chunk, U begin, U end) {
    U at = end, events = 0, parents = 0;
    for (U i = end; i-- > begin;) {
        const U state = arena.states[i];
        if ((state & ~kWorld) == OwnedCommitted) continue;
        if (state & kParent) {
            ++parents;
            const U info = arena.cwInfo[i], count = info >> 24;
            const CwEvent* const children = arena.cwEvents + (info & 0xFFFFFF);
            for (U k = 0; k < count; ++k) {
                const U child = children[k].child;
                if (!children[k].submitted) {
                    ++g_ownedParticipant->stores.unsubmitted;
                    continue;
                }
                // Never accept a stale registry index on its own. An earlier
                // occurrence in the unique worklist proves no later store
                // needs revocation for this event.
                if (i && arena.worklist[i - 1] == child) continue;
                const U index = GridSlot(*g_grid, g_grid->id[g_grid->current], child);
                if (index >= i || arena.worklist[index] != child) return;
            }
            events += count;
        } else if (state == OwnedVerified || state == OwnedComputed || state == OwnedUnprocessed) return;
        arena.touched[--at] = (state << 24) | i;
    }
    // Ten bits each for length+1 and parents, twelve for event slots.
    static_assert(kOwnedChunkMax + 1 < 1024 && kOwnedChunkMax * kCwMaxChildren < 4096);
    arena.storeNext[chunk] = 1u + end - at + (parents << 10) + (events << 20);
}
inline bool GroundEligible(const OwnedArena& arena, U a) {
    return D(a) == V(kCwChildTable) && B(a + 0x30) == 1 && B(a + 0xEC) == 1 &&
        B(a + 0xA1) && B(a + 0xA3) && !B(a + 0xB4) && !D(a + 0x10) && !D(a + 0x18) &&
        !D(a + 0x170) && (arena.unique || !arena.Excluded(a)) &&
        ContextModel(a) == arena.activationModel &&
        D(arena.activationModel + 0xA4) && D(arena.activationModel + 0xA8) &&
        D(a + 0xA8) && D(a + 0xB0) && D(a + 0xAC) <= D(a + 0xB0);
}
// A unique list and frozen scene let one bounded work packet gather its
// rollback journals before any receiver in the packet is modified.
void GatherGround(OwnedArena& arena, U begin, U end) {
    for (U i = begin; i < end; ++i) {
        const U a = arena.worklist[i];
        const bool ground = GroundEligible(arena, a);
        arena.groundRow[i] = ground;
        if (ground) {
            auto& slot = arena.slots[i];
            SaveGroundInputs(slot, static_cast<const unsigned char*>(P(a)));
            slot.inputLatch = D(a + 0x628) != 0;
        }
    }
}
void __fastcall OwnedChunk(void* context, U chunk) {
    OwnedArena& arena = *static_cast<OwnedArena*>(context);
    if (g_parallelWords[ParallelSticky]) return; // untouched ordinals stay Unprocessed and run natively
    if (g_ownedEpoch != arena.epoch) {
        g_ownedEpoch = arena.epoch; g_ownedParticipant = nullptr;
        const LONG slotIndex = _InterlockedIncrement(&arena.nextParticipant) - 1;
        if (static_cast<U>(slotIndex) < arena.participantsCount) {
            OwnedParticipant& acquired = *arena.participants[slotIndex];
            acquired.first[2] = acquired.first[3] = acquired.first[4] = 0;
            acquired.second[1] = acquired.second[2] = acquired.second[3] = 0;
            acquired.third[1] = acquired.third[2] = acquired.third[3] = 0;
            acquired.maximum = acquired.longestStart = 0;
            acquired.narrow = 0;
            acquired.emptySweeps = acquired.emptyResolves = acquired.emptyEnv = acquired.geometryFallbacks = 0;
            acquired.groundMoving = acquired.groundStill = 0;
            acquired.cpu100ns = acquired.cpuAtMaximum100ns = 0;
            acquired.computed = acquired.refused = acquired.chunks = acquired.inlineChunks = acquired.chunkTimeUs = 0;
            memset(acquired.histogram, 0, sizeof(acquired.histogram));
            acquired.thread = GetCurrentThreadId();
            acquired.isOwner = acquired.thread == arena.owner;
            acquired.unwinds = 0; acquired.unwindMax = 0;
            acquired.storeHead = 0;
            acquired.lane = static_cast<U>(slotIndex);
            if (arena.fused) acquired.stores = {};
            g_ownedParticipant = &acquired;
        }
    }
    OwnedParticipant* const participant = g_ownedParticipant;
    if (!participant) { _InterlockedIncrement(&arena.overflow); return; }
    BeginClaim(chunk);
    if (!arena.fused) {
        arena.storeNext[chunk] = static_cast<U>(participant->storeHead);
        participant->storeHead = static_cast<LONG>(chunk + 1);
    }
    const U begin = chunk * arena.chunkSize;
    const U end = (std::min)(arena.count, begin + arena.chunkSize);
    const U savedCsr = _mm_getcsr();
    unsigned short savedCw, installedCw, ownerCw = arena.cw;
    __asm { fnstcw savedCw }
    g_ownedOccurrence = &participant->current;
    U computed = 0, refused = 0, provenUnit = 0;
    const bool ground = arena.narrow && arena.groundRoute && participant->emptyGeometry && !g_binding.no_ground_step &&
        g_quiet && !g_binding.no_parked_workers
#ifdef KNTWR_LOCO_ORACLE
        && !g_ownedObserver
#endif
        ;
    const bool timed = kntwr_attribution::enabled && !g_quiet;
    const bool track = timed || !g_binding.no_stall_sampling;
    const bool timeFused = kntwr_attribution::enabled && arena.fused;
    const LONGLONG start = track || timeFused ? Now() : 0;
    const ULONGLONG cpuStart = timed || (timeFused && !participant->started) ? ThreadCpu100ns() : 0;
    if (timeFused && !participant->started) {
        participant->started = start;
        participant->firstCpu = cpuStart;
    }
    __try {
        // Full controls, not just rounding: FTZ, DAZ and x87 precision all participate in the native arithmetic.
        _mm_setcsr(arena.mxcsr);
        __asm { fnclex }
        __asm { fldcw ownerCw }
        __asm { fnstcw installedCw }
        if (_mm_getcsr() != arena.mxcsr || installedCw != ownerCw) {
            participant->current.entity = arena.worklist[begin]; participant->current.ordinal = begin;
            participant->current.serial = 0; participant->current.reason = 0;
            OwnedRaiseFault(participant->current);
        } else {
            const bool stream = ground && arena.sparse && !g_binding.no_stream_move;
            for (U i = begin; i < end; ++i) {
                if (g_parallelWords[ParallelSticky]) break;
                if (ground) {
                    constexpr U block = 32;
                    if (stream && (i - begin) % block == 0) GatherGround(arena, i, (std::min)(end, i + block));
                    const U a = arena.worklist[i];
                    if (stream ? arena.groundRow[i] != 0 : GroundEligible(arena, a)) {
                        OwnedSlot& slot = arena.slots[i];
                        slot.entity = a; slot.active = slot.wrapper = 1; slot.classWrapper = 0;
                        auto& current = participant->current;
                        current.entity = a; current.ordinal = i; current.serial = D(a + 0x2C); current.reason = 0;
                        __try {
                            if (GroundStep(*participant, arena, i, provenUnit)) {
                                StoreGround(arena, i, *participant);
                                ++computed;
                                continue;
                            }
                        } __except(OwnedFilter(current, GetExceptionInformation())) {
                            __asm { fninit }
                            __asm { fldcw ownerCw }
                            break;
                        }
                    }
                }
                if (!OwnedRunEntity(arena, *participant, i)) break;
                const unsigned char state = arena.states[i];
                if (state == OwnedRefused) ++refused;
                else if (state != OwnedSkipped) ++computed;
                if (arena.fused && state == OwnedVerified) StoreVerified(arena, i, participant->stores);
            }
            if (participant->heads.size || participant->heads.tiles) CheckStoredHeads(arena, *participant);
            if (arena.sparse && !g_parallelWords[ParallelSticky]) PackMovement(arena, chunk, begin, end);
        }
    } __finally {
        g_ownedOccurrence = nullptr;
        __asm { fnclex }
        __asm { fldcw savedCw }
        _mm_setcsr(savedCsr);
    }
    participant->computed += computed; participant->refused += refused;
    ++(participant->isOwner ? participant->inlineChunks : participant->chunks);
    EndClaim();
    if (!track && !timeFused) return;
    const LONGLONG finish = Now();
    const ULONGLONG cpuEnd = timed || timeFused ? ThreadCpu100ns() : 0;
    if (timeFused) {
        participant->finished = finish;
        if (cpuEnd >= participant->firstCpu) participant->runCpu = cpuEnd - participant->firstCpu;
    }
    if (!track) return;
    const LONGLONG ticks = finish - start;
    const bool longest = ticks > participant->maximum || !participant->longestStart;
    if (longest) {
        participant->maximum = ticks;
        participant->longestStart = start;
        participant->longestIndex = chunk;
    }
    if (!timed) return;
    const ULONGLONG cpu = cpuStart && cpuEnd >= cpuStart ? cpuEnd - cpuStart : 0;
    participant->cpu100ns += cpu;
    const U us = Microseconds(ticks);
    participant->chunkTimeUs += us;
    ++participant->histogram[us <= 16 ? 0 : us <= 32 ? 1 : us <= 64 ? 2 : us <= 128 ? 3 :
        us <= 256 ? 4 : us <= 512 ? 5 : us <= 1024 ? 6 : 7];
    if (longest) participant->cpuAtMaximum100ns = cpu;
}
// Activation only: full scene/catalog construction and participant scratch preparation.
struct OwnedCapture {
    U model, sceneUs = 0, catalogUs = 0;
    bool ready = false;
};
int ActivationException(EXCEPTION_POINTERS* exception) {
    g_ownedLoad[OwnedLoadException] = exception->ExceptionRecord->ExceptionCode;
    if (exception->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        exception->ExceptionRecord->NumberParameters >= 2)
        g_ownedLoad[OwnedLoadDetail] = static_cast<U>(exception->ExceptionRecord->ExceptionInformation[1]);
    return EXCEPTION_EXECUTE_HANDLER;
}
void CaptureOwnedPorts(OwnedCapture& capture) {
    OwnedArena& arena = *g_owned;
    LONGLONG t = Now();
    g_ownedLoad[OwnedLoadFailureReason] = ActivationSceneCapture;
    bool ok = kntwr_sweep::PrepareScene(arena.scene, capture.model, g_delta, g_generation);
    LONGLONG next = Now(); capture.sceneUs = Microseconds(next - t); t = next;
    if (ok) {
        g_ownedLoad[OwnedLoadFailureReason] = ActivationCatalog;
        ok = kntwr_resolve::PrepareCatalog(arena.catalog, arena.scene);
        capture.catalogUs = Microseconds(Now() - t);
    }
    if (!ok) {
        if (arena.scene.failure == kntwr_sweep::SceneVerificationFailure)
            g_ownedLoad[OwnedLoadFailureReason] = ActivationSceneVerification;
        else if (arena.scene.failure == kntwr_sweep::SceneIdentityFailure)
            g_ownedLoad[OwnedLoadFailureReason] = ActivationSceneIdentity;
        g_ownedLoad[OwnedLoadDetail] = arena.scene.failureAddress;
        g_ownedLoad[OwnedLoadActual] = arena.scene.failureActual;
    }
    capture.ready = ok;
}
void CaptureOwnedPortsCatching(OwnedCapture& capture) {
    try { CaptureOwnedPorts(capture); }
    catch (const std::bad_alloc&) { g_ownedLoad[OwnedLoadException] = ERROR_NOT_ENOUGH_MEMORY; }
}
void CaptureOwnedPortsGuarded(void* context) {
    OwnedCapture& capture = *static_cast<OwnedCapture*>(context);
    __try { CaptureOwnedPortsCatching(capture); }
    __except(ActivationException(GetExceptionInformation())) { capture.ready = false; }
}
bool PrepareOwnedWorkers() {
    OwnedArena& arena = *g_owned;
    for (U i = 0; i < arena.participantsCount; ++i) {
        OwnedParticipant& participant = *arena.participants[i];
        g_ownedLoad[OwnedLoadFailureReason] = ActivationSweepWorker;
        if (!participant.ctx) {
            participant.ctx = new (std::nothrow) OwnedContexts;
            if (!participant.ctx) { g_ownedLoad[OwnedLoadException] = ERROR_NOT_ENOUGH_MEMORY; return false; }
        }
        OwnedContexts& context = *participant.ctx;
        if (!kntwr_sweep::PrepareWorker(context.sweep, arena.scene)) return false;
        g_ownedLoad[OwnedLoadFailureReason] = ActivationResolveWorker;
        if (!kntwr_resolve::PrepareWorker(context.resolve, arena.catalog)) return false;
        g_ownedLoad[OwnedLoadFailureReason] = ActivationEnvWorker;
        if (!kntwr_env::PrepareWorker(context.env, arena.scene)) return false;
        participant.emptyGeometry = !g_binding.no_empty_geometry && !arena.scene.topology.nativeNodes;
        context.sweep.fp = context.resolve.fp = context.env.fp = {arena.mxcsr, arena.cw};
        context.sweep.fp_managed = context.resolve.fp_managed = context.env.fp_managed = true;
    }
    return true;
}
bool PrepareOwnedWorkersCatching() {
    try { return PrepareOwnedWorkers(); }
    catch (const std::bad_alloc&) { g_ownedLoad[OwnedLoadException] = ERROR_NOT_ENOUGH_MEMORY; return false; }
}
// Touch every page so the first tick never takes a demand-zero fault (VirtualAlloc pages are already zero).
void Prefault(void* base, size_t bytes) {
    volatile unsigned char* const page = static_cast<volatile unsigned char*>(base);
    for (size_t offset = 0; offset < bytes; offset += 4096) page[offset] = 0;
}
// One block: slots[capacity] | worklist[capacity] | states[capacity]. capacity is the PRIMARY occurrence capacity.
// Phase 2 adds cwInfo[capacity] | cwEvents[capacity] (+CwBytesPerOrdinal per ordinal) behind the states.
constexpr U kCwBytesPerOrdinal = sizeof(U) + sizeof(CwEvent);
bool AllocateOwnedSlots(OwnedArena& arena, U capacity) {
    const unsigned long long slotBytes = static_cast<unsigned long long>(capacity) * sizeof(OwnedSlot),
        listBytes = static_cast<unsigned long long>(capacity) * sizeof(U), stateBytes = g_cwMode ? (capacity + 3ull) & ~3ull : capacity,
        cwBytes = g_cwMode ? static_cast<unsigned long long>(capacity) * kCwBytesPerOrdinal : 0,
        total = slotBytes + listBytes + stateBytes + cwBytes;
    if (total > 0x7FFFFFFFull) return false;
    unsigned char* const block = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, static_cast<SIZE_T>(total), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!block) return false;
    arena.movement = block; arena.movementBytes = static_cast<U>(total);
    arena.slots = reinterpret_cast<OwnedSlot*>(block);
    arena.worklist = reinterpret_cast<U*>(block + slotBytes);
    arena.states = block + slotBytes + listBytes; // zero == OwnedUnprocessed
    unsigned char* const cw = block + slotBytes + listBytes + stateBytes;
    arena.cwInfo = g_cwMode ? reinterpret_cast<U*>(cw) : nullptr;
    arena.cwEvents = g_cwMode ? reinterpret_cast<CwEvent*>(cw + static_cast<size_t>(capacity) * sizeof(U)) : nullptr;
    Prefault(block, static_cast<size_t>(total));
    arena.slotCapacity = capacity;
    return true;
}
void WarmOwnedClones(U model) {
    alignas(16) unsigned char fp[512];
    __asm { fxsave fp }
    __try {
        U context[3] = {0, 0, model};
        for (U i = 0; i < g_owned->participantsCount; ++i) {
            OwnedParticipant& p = *g_owned->participants[i];
            memset(p.work, 0, sizeof(p.work));
            *reinterpret_cast<U*>(p.work) = Address(g_owned->virtualTables[0]);
            *reinterpret_cast<U*>(p.work + 0x28) = Address(context);
            p.work[0xA3] = p.work[0xEC] = p.work[0x13D] = 1;
            // A1==0: private arithmetic only; +13D bypasses descriptor queries in the wrapper.
            Call(p.clones.entries[KNTWR_CLONE_LOCO_WRAP], Address(p.work));
            memset(p.work, 0, sizeof(p.work));
        }
    } __finally {
        __asm { fxrstor fp }
    }
}
// 811ED0 unsplices the +A8 nodes; 7EFA80 prepends them row-major. Compare the *actual*
// +18 head pointers, not a rectangle inferred from the input pose (which can be stale).
U StoredGridState(const OwnedArena& arena, const OwnedSlot& slot, CoverRect& r, HeadBatch* batch, U ordinal) {
    constexpr U serial = OwnedStoredRelink + kTileTasks;
    const bool direct = arena.groundRow[ordinal] == kGroundRow;
    const U grid = direct ? D(arena.activationModel + 0xA4) : D(D(GuardWord<0x28>(slot) + 8) + 0xA4);
    const U heads = D(grid), shift = D(grid + 8);
    const CoverGeometry geometry{Float(grid + 0x24), Float(V(0x1318038)), D(grid + 0x10), D(grid + 0x14)};
    const U nodes = D(slot.entity + 0xA8);
    const U oldCount = D(slot.entity + 0xAC);
    if (shift >= 32 || geometry.maximum >= (1u << shift)) return serial;
    r = CoverRecord(direct ? Float(slot.entity + 0x48) : std::bit_cast<float>(OutputWord<0x48>(slot)),
        direct ? Float(slot.entity + 0x50) : std::bit_cast<float>(OutputWord<0x50>(slot)),
        Float(slot.entity + 0x58), B(slot.entity + 0x5C) == 1, geometry);
    if (r.top > r.bottom || r.left > r.right) return oldCount ? serial : OwnedStored;
    const uint64_t count = uint64_t(r.right - r.left + 1) * (r.bottom - r.top + 1);
    if (count == oldCount) {
        if (batch && count <= 4) {
            U node = nodes;
            for (U z = r.top; z <= r.bottom; ++z)
                for (U x = r.left; x <= r.right; ++x, node += 0x1C)
                    batch->items[batch->size++] = {node, heads + 4 * ((z << shift) + x), ordinal};
            return OwnedStored;
        }
        U node = nodes;
        for (U z = r.top; z <= r.bottom; ++z)
            for (U x = r.left; x <= r.right; ++x, node += 0x1C)
                if (D(node + 0x18) != heads + 4 * ((z << shift) + x)) goto changed;
        return OwnedStored;
    }
changed:
    // Only a single 8x8 tile can own BOTH native calls. Check every real old head:
    // a stale footprint must not let a task splice another task's chain.
    if (g_binding.no_tile_relinks ||
        grid != D(arena.activationModel + 0xA4) || count > D(slot.entity + 0xB0) ||
        ((r.left ^ r.right) | (r.top ^ r.bottom)) >> kTileShift) return serial;
    const U xMask = (1u << shift) - 1;
    const U task = OwnedStoredRelink + (((r.left >> kTileShift) + 7 * (r.top >> kTileShift)) % kTileTasks);
    if (batch && !g_binding.no_batch_tiles && oldCount <= 4) {
        // The activation grid was checked above; all tile jobs use its heads and shift.
        if (!batch->tiles) {
            batch->heads = heads;
            constexpr U high = ~0u << kTileShift;
            batch->tileMask = (xMask & high) | (high << shift);
        }
        for (U i = 0; i < oldCount; ++i)
            batch->items[std::size(batch->items) - ++batch->tiles] = {nodes + 0x1C * i, (r.top << shift) + r.left, ordinal};
        return task;
    }
    for (U i = 0; i < oldCount; ++i) {
        const U cell = (D(nodes + 0x1C * i + 0x18) - heads) >> 2;
        if ((((cell & xMask) ^ r.left) | ((cell >> shift) ^ r.top)) >> kTileShift) return serial;
    }
    return task;
}
void CheckStoredHeads(OwnedArena& arena, OwnedParticipant& p) {
    HeadBatch& batch = p.heads;
    for (U j = 0; j < batch.size; ++j)
        batch.changed[j] = D(batch.items[j].node + 0x18) != batch.items[j].expected;
    const U first = static_cast<U>(std::size(batch.items)) - batch.tiles;
    for (U j = first; j < std::size(batch.items); ++j) {
        const U cell = (D(batch.items[j].node + 0x18) - batch.heads) >> 2;
        batch.changed[j] = ((cell ^ batch.items[j].expected) & batch.tileMask) != 0;
    }
    for (U j = first; j < std::size(batch.items); ++j) {
        if (!batch.changed[j]) continue;
        auto& state = arena.states[batch.items[j].ordinal];
        const U serial = OwnedStoredRelink + kTileTasks;
        if ((state & ~(kParent | kWorld)) != serial) ++p.stores.tileCrossings;
        state = static_cast<unsigned char>(serial | (state & (kParent | kWorld)));
    }
    batch.tiles = 0;
    U last = ~0u;
     for (U j = 0; j < batch.size; ++j) {
        if (!batch.changed[j]) continue;
        const U i = batch.items[j].ordinal;
        if (last == i) continue;
        last = i;
        CoverRect rect{};
        const U state = StoredGridState(arena, arena.slots[i], rect, nullptr, i);
        arena.states[i] = static_cast<unsigned char>(state | (arena.states[i] & (kParent | kWorld)));
        --p.stores.skipped;
        ++p.stores.headChanges;
    }
    batch.size = 0;
}
// No movement output is read by another kernel. Sweep queries the obstacle grid (+A8),
// not the soft grid (+A4); type 8 tests +30. Owner predicates, child vptrs and links
// stay live, but none is written here. The join can still revoke a speculative store.
struct StoreUndo {
    U always[kAlwaysWrittenCount], owner;
    unsigned char wrapper[kWrapperBytes], latch;
};
constexpr U kUndoOffset = PackedOffset(kOutputSpans, 0x70);
static_assert(kUndoOffset + sizeof(StoreUndo) == PackedOffset(kOutputSpans, 0xB4));
// The grid publisher only retains output +48..54 and +64.
// Reuse dead output bytes for the few original words not covered by the guard.
StoreUndo SaveUndo(const OwnedSlot& slot) {
    const auto* live = static_cast<const unsigned char*>(P(slot.entity));
    StoreUndo undo{};
    for (U j = 0; j < kAlwaysWrittenCount; ++j) undo.always[j] = Raw<U>(live + kAlwaysWritten[j]);
    if (slot.active) undo.owner = Raw<U>(live + 0x98);
    if (slot.wrapper) for (U j = 0; j < kWrapperSpanCount; ++j)
        memcpy(undo.wrapper + kWrapperStart[j], live + kWrapperSpans[j].offset, kWrapperSpans[j].bytes);
    undo.latch = live[0x5ED];
    return undo;
}
void SaveGroundInputs(OwnedSlot& slot, const unsigned char* live) {
    EachSpanOf<std::size(kGroundUndo)>([&](auto i) {
        constexpr U j = decltype(i)::value;
        memcpy(slot.guard + sizeof(GroundPose) + kGroundStart[j], live + kGroundUndo[j].offset, kGroundUndo[j].bytes);
    });
}
void RestoreStore(OwnedArena& arena, U i) {
    OwnedSlot& slot = arena.slots[i];
    unsigned char* const live = static_cast<unsigned char*>(P(slot.entity));
    const bool direct = arena.groundRow[i] == kGroundRow;
    arena.groundRow[i] = 0;
    if (direct) {
        GatherOutput(slot, live);
        EachSpanOf<std::size(kGroundUndo)>([&](auto span) {
            constexpr U j = decltype(span)::value;
            memcpy(live + kGroundUndo[j].offset, slot.guard + sizeof(GroundPose) + kGroundStart[j], kGroundUndo[j].bytes);
        });
        slot.inputLatch = live[0x5EC];
        slot.resultLatches[0] = 0; slot.resultLatches[1] = slot.inputLatch;
        slot.readsPredicate = slot.readsLinkByte = 0;
        GatherGuard(slot, live);
        return;
    }
    const StoreUndo undo = Raw<StoreUndo>(slot.output + kUndoOffset);
    GatherOutput(slot, live); // a late child can still pass its guard and need this result
    EachSpanOf<kOutputSpanCount>([&](auto i) {
        constexpr Span s = kOutputSpans[decltype(i)::value];
        EachSpanOf<s.bytes / 4>([&](auto j) {
            constexpr U at = s.offset + 4 * decltype(j)::value;
            constexpr U pos = PackedOffset(kGuardSpans, at);
            if constexpr (pos != ~0u) memcpy(live + at, slot.guard + pos, 4);
        });
    });
    for (U j = 0; j < kAlwaysWrittenCount; ++j) memcpy(live + kAlwaysWritten[j], &undo.always[j], 4);
    if (slot.active) memcpy(live + 0x98, &undo.owner, 4);
    if (slot.wrapper) for (U j = 0; j < kWrapperSpanCount; ++j)
        memcpy(live + kWrapperSpans[j].offset, undo.wrapper + kWrapperStart[j], kWrapperSpans[j].bytes);
    live[0x5EC] = slot.inputLatch; live[0x5ED] = undo.latch;
}
template<bool undo, bool ground = false> void CountStore(const OwnedSlot& slot, U state, StoreTotals& totals) {
    constexpr U n = undo ? ~0u : 1u;
    if (!g_quiet) {
        if constexpr (undo) {
            U gates[GateWordCount]{};
            Census(slot.entity, gates);
            for (U j = 0; j < GateWordCount; ++j) totals.gates[j] -= gates[j];
        } else Census(slot.entity, totals.gates);
    }
    totals.records += n;
    totals.active += n * slot.active;
    totals.wrapper += n * slot.wrapper;
    totals.battle += n * (slot.active && slot.wrapper);
    totals.services += n * slot.serviceCount;
    if constexpr (ground) {
        totals.f0 += slot.guard[sizeof(GroundPose) + PackedOffset(kGroundUndo, 0xF0)] != 0;
        totals.parkedWrap += slot.inputLatch;
    } else {
        totals.f0 += n * (GuardByte<0xF0>(slot) != 0);
        totals.initialA3 += n * !GuardByte<0xA3>(slot);
        if (GuardWord<0x628>(slot)) (slot.wrapper ? totals.parkedWrap : totals.parkedDirect) += n;
    }
    totals.skipped += n * (slot.active && (state == OwnedStored || state == OwnedCommitted));
}
U CheckGridPair(OwnedArena& arena, U i, StoreTotals& totals, CoverRect& rect) {
    HeadBatch* batch = arena.fused && !g_binding.no_batch_heads ? &g_ownedParticipant->heads : nullptr;
    const U before = batch ? batch->size : 0, tiles = batch ? batch->tiles : 0;
    const U state = StoredGridState(arena, arena.slots[i], rect, batch, i);
    if (batch) {
        if (before != batch->size) ++totals.headUses;
        else if (tiles != batch->tiles) { ++totals.headUses; ++totals.tileUses; }
        else {
            ++totals.headFallbacks;
            if (!g_binding.no_batch_tiles && state != OwnedStored) ++totals.tileFallbacks;
        }
    }
    return state;
}
void StoreGround(OwnedArena& arena, U i, OwnedParticipant& p) {
    OwnedSlot& slot = arena.slots[i];
    slot.reason = static_cast<unsigned char>(p.lane); slot.detail = 0;
    CoverRect rect{};
    U state = CheckGridPair(arena, i, p.stores, rect);
    const U a = slot.entity;
    const GroundPose pose{D(a + 0x48), D(a + 0x4C), D(a + 0x50), D(a + 0x54), D(a + 0x2C), D(a + 0x58),
                          rect.left | (rect.right << 16), rect.top | (rect.bottom << 16)};
    memcpy(slot.guard, &pose, sizeof(pose));
    slot.inputPredicate = B(a + 0x5C) == 1;
    if (!arena.sparse || g_binding.no_stream_move) slot.inputLatch = D(a + 0x628) != 0;
    CountStore<false, true>(slot, state, p.stores);
    if (state == OwnedStored) state = OwnedCommitted;
    arena.states[i] = static_cast<unsigned char>(state | (arena.cwInfo ? kWorld : 0));
    ++p.narrow;
}
void StoreVerified(OwnedArena& arena, U i, StoreTotals& totals, const unsigned char* work) {
    if (arena.states[i] != OwnedVerified) return;
    OwnedSlot& slot = arena.slots[i];
    if (slot.detail == OwnerDuplicate || (!work && OutputWord<0x10>(slot))) return;
    if (!arena.fused && arena.Excluded(slot.entity)) { slot.detail = OwnerChild; return; }
    U state = OwnedStored;
    if (slot.active) {
        // MOVE emits exactly one unlink pair and one insert pair, then WRAP may query.
        const U n = slot.serviceCount;
        if (n < 4 || (slot.services & 0xFF) != (UnlinkGrid | (UnlinkOwner << 4))) return;
        const U last = n - ((slot.services >> (4 * (n - 1))) == WrapperQuery);
        if (((slot.services >> (4 * (last - 2))) & 0xFF) != (InsertOwner | (InsertGrid << 4))) return;
        CoverRect rect{};
        state = CheckGridPair(arena, i, totals, rect);
    } else if (slot.serviceCount && (slot.serviceCount != 1 || slot.services != WrapperQuery)) return;

    CountStore<false>(slot, state, totals);
    if (arena.fused) {
        const StoreUndo undo = SaveUndo(slot);
        if (work) StoreReceiver(static_cast<unsigned char*>(P(slot.entity)), work, slot.wrapper);
        else CommitOwnedFields(slot);
        memcpy(slot.output + kUndoOffset, &undo, sizeof(undo));
        slot.reason = static_cast<unsigned char>(g_ownedParticipant->lane);
    } else CommitOwnedFields(slot);
    // OwnedReason proves +10/+18 null. 811D50 only clears +98; 7EFDD0 is a no-op.
    if (slot.active) *static_cast<U*>(P(slot.entity + 0x98)) = 0;
    if (state == OwnedStored && g_quiet) state = OwnedCommitted;
    if (arena.fused && arena.cwInfo) {
        if (slot.classWrapper && arena.cwInfo[i]) state |= kParent;
        else if (D(slot.entity) == V(kCwChildTable)) state |= kWorld;
    }
    arena.states[i] = static_cast<unsigned char>(state);
}
// Pool chunk numbers are dynamic, not thread identities. Each returning thread claims its own
// entire chain (hottest chunk first). A missing participant's chain can be claimed once by a
// spare thread, including an inline pool fallback; no barrier waits for a particular thread.
void __fastcall StoreOwnedChunks(void* context, U task) {
    BeginClaim(task);
    OwnedArena& arena = *static_cast<OwnedArena*>(context);
    OwnedParticipant* lane = g_ownedEpoch == arena.epoch ? g_ownedParticipant : nullptr;
    LONG head = lane ? _InterlockedExchange(&lane->storeHead, 0) : 0;
    if (!head) {
        const U used = (std::min)(arena.participantsCount, static_cast<U>(arena.nextParticipant));
        do {
            lane = arena.participants[task];
            head = _InterlockedExchange(&lane->storeHead, 0);
            if (++task == used) task = 0;
        } while (!head);
    }
    StoreTotals& totals = lane->stores;
    totals = {};
    const U saved = _mm_getcsr();
    unsigned short savedCw, cw = arena.cw;
    __asm { fnstcw savedCw }
    _mm_setcsr(arena.mxcsr);
    __asm { fnclex }
    __asm { fldcw cw }
    for (U link = static_cast<U>(head); link; link = arena.storeNext[link - 1]) {
        const U begin = (link - 1) * arena.chunkSize;
        const U end = (std::min)(arena.count, begin + arena.chunkSize);
        for (U i = begin; i < end; ++i) StoreVerified(arena, i, totals);
    }
    __asm { fnclex }
    __asm { fldcw savedCw }
    _mm_setcsr(saved);
    EndClaim();
}
void StoreOwned(OwnedArena& arena, U used) {
    if (static_cast<U>(arena.cwNext) <= arena.slotCapacity)
        for (LONG i = 0; i < arena.cwNext; ++i)
            if (arena.cwEvents[i].submitted) arena.Exclude(arena.cwEvents[i].child);
    const LONGLONG start = Now();
    g_parallelInFlight = 1;
    PostDispatch(ClockStores, ClockFold);
    if (g_binding.dispatch)
        g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&StoreOwnedChunks)), used, &arena);
    else StoreOwnedChunks(&arena, 0);
    FinishDispatch();
    g_parallelInFlight = 0;
    g_storeWords[StoreDispatchUs] += Microseconds(Now() - start);
}
void FoldStores(OwnedArena& arena, U used) {
    for (U i = 0; i < used; ++i) {
        const StoreTotals& t = arena.participants[i]->stores;
        if (!t.records) continue;
        g_storeWords[StoreWorkerRecords] += t.records;
        if (arena.fused) g_fusion[FusionStored] += t.records;
        g_tail[TailHeadUses] += t.headUses;
        g_tail[TailHeadFallbacks] += t.headFallbacks;
        g_tail[TailHeadChanges] += t.headChanges;
        g_stalls[TileHeadUses] += t.tileUses;
        g_stalls[TileHeadFallbacks] += t.tileFallbacks;
        g_stalls[TileHeadCrossings] += t.tileCrossings;
        g_storeWords[StoreGridSkipped] += t.skipped;
        g_tickPass[TickParkedDirect] += t.parkedDirect;
        g_tickPass[TickParkedWrap] += t.parkedWrap;
        g_words[Entities] += t.records; g_words[Admitted] += t.records; g_words[Cloned] += t.records;
        g_words[WrapperBattle] += t.wrapper; g_words[Direct] += t.records - t.wrapper;
        g_parallelWords[ParallelWorkerEntities] += t.records; g_parallelWords[ParallelCommitted] += t.records;
        g_parallelWords[ParallelReplayedServices] += t.services;
        g_ownedWords[OwnedActiveEntities] += t.active;
        g_ownedWords[OwnedWorkerDirect] += t.active - t.battle;
        g_ownedWords[OwnedWorkerBattle] += t.battle;
        g_ownedWords[OwnedWorkerInactive] += t.records - t.active;
        g_ownedDetails[OwnedDetailObservedF0] += t.f0; g_ownedDetails[OwnedDetailWorkerF0] += t.f0;
        g_ownedDetails[OwnedDetailObservedInitialA3] += t.initialA3;
        g_ownedPhase[OwnedPhaseUnguardedCommits] += t.records;
        if (!g_quiet) for (U j = 0; j < GateWordCount; ++j) g_gateWords[j] += t.gates[j];
        g_gridCommittedReady = true;
    }
}
// The worklist order, never the order of cwEvents allocation, decides whether a World
// mover sees a prior relocation. No grid or owner links have run yet, so a late mover
// can be put back exactly and use the normal guarded ordinal replay.
void JoinFused(OwnedArena& arena) {
    if (g_parallelWords[ParallelSticky]) {
        for (U i = 0; i < arena.count; ++i) {
            const U state = arena.states[i] & ~(kWorld | kParent);
            if (state != OwnedCommitted && state < OwnedStored) continue;
            RestoreStore(arena, i);
            ++g_fusion[FusionRestored];
        }
        return;
    }
    if (arena.sparse) {
        U parents = 0, events = 0;
        arena.sparse = !arena.overflow;
        for (U c = 0; c < arena.chunks && arena.sparse; ++c) {
            const U packed = arena.storeNext[c];
            if (!packed) { arena.sparse = false; break; }
            parents += (packed >> 10) & 1023u;
            events += packed >> 20;
        }
        U cancelled = 0;
        if (arena.sparse) for (U i = 0; i < static_cast<U>(arena.nextParticipant); ++i)
            cancelled += arena.participants[i]->stores.cancelled;
        if (arena.sparse && events + cancelled == static_cast<U>(arena.cwNext) &&
            events + cancelled <= arena.slotCapacity) {
            // Inactive wrappers can reserve a slot without relocating the child.
            for (U i = 0; i < static_cast<U>(arena.nextParticipant); ++i)
                events -= arena.participants[i]->stores.unsubmitted;
            g_stream[StreamCancelled] += cancelled;
            g_stream[StreamRecovered] += cancelled != 0;
            g_fusion[FusionParents] += parents;
            g_fusion[FusionEarlyChildren] += events;
            return;
        }
        arena.sparse = false;
    }
    if (!arena.cwNext) return;
    const bool overflow = static_cast<U>(arena.cwNext) > arena.slotCapacity;
    // touched now means "submitted anywhere", excluded means "duplicate or submitted earlier".
    memset(arena.touched, 0, sizeof(arena.touched));
    if (!overflow) for (LONG i = 0; i < arena.cwNext; ++i)
        if (arena.cwEvents[i].submitted) arena.Touch(arena.cwEvents[i].child);
    for (U i = 0; i < arena.count; ++i) {
        const U state = arena.states[i];
        if (!(state & (kWorld | kParent)) && state != OwnedComputed && state != OwnedVerified) continue;
        // Stream the compact worklist and event indices, not the cold per-mover guard/output slots.
        const U entity = arena.worklist[i];
        OwnedSlot& slot = arena.slots[i];
        if (state & kWorld) {
            const bool submitted = (arena.touched[entity >> 15] & (1u << ((entity >> 10) & 31))) != 0;
            if (!arena.Excluded(entity)) {
                if (submitted) ++g_fusion[FusionEarlyChildren];
                continue;
            }
            slot.detail = OwnerChild;
        } else {
            const U info = (state & kParent) || slot.classWrapper ? arena.cwInfo[i] : 0;
            if (info && !overflow) {
                const CwEvent* events = arena.cwEvents + (info & 0xFFFFFF);
                for (U k = 0; k < (info >> 24); ++k) if (events[k].submitted) arena.Exclude(events[k].child);
            }
            if (!(state & kParent)) {
                if (!slot.detail && arena.Excluded(entity)) slot.detail = OwnerChild;
                continue;
            }
            if (!overflow) { ++g_fusion[FusionParents]; continue; }
        }
        RestoreStore(arena, i);
        CountStore<true>(slot, state & ~(kWorld | kParent), arena.participants[slot.reason]->stores);
        slot.reason = 0;
        arena.states[i] = OwnedVerified;
        ++g_fusion[FusionRestored];
    }
}
size_t ScratchBytes(const OwnedParticipant& p) {
    return kntwr_sweep::HeapBytes(p.ctx->sweep) + kntwr_resolve::HeapBytes(p.ctx->resolve) + kntwr_env::HeapBytes(p.ctx->env);
}
LONG g_ownedEpochCounter; // never reset: stale thread-local participants cannot match a recreated arena
void PrepareOwned(U manager) {
    if (!g_owned || g_parallelWords[ParallelSticky]) return;
    OwnedArena& arena = *g_owned;
    arena.valid = false; arena.failureReason = OwnedNeedsUnit;
    const LONGLONG begin = Now();
    arena.list = D(manager + 0x264); arena.count = D(manager + 0x260);
    if (!arena.count) return;
    if (!arena.activated || arena.count > arena.slotCapacity) {
        ++g_ownedLoad[OwnedLoadCapacityRefusals]; arena.failureReason = OwnedNeedsCapacity; return;
    }
    const U model = D(D(manager) + 8);
    if (model != arena.activationModel) {
        ++g_ownedLoad[OwnedLoadModelChanges]; arena.failureReason = OwnedNeedsSweep; return;
    }
    const bool stores = !g_binding.no_worker_stores;
    arena.fused = stores && !g_binding.no_fused_stores;
    bool unique = true;
    // The duplicate mask is a function of the ordered pointer words, not
    // serials or object state. Only an exact match can reuse an empty mask.
    const bool stable = stores && !g_binding.no_compact_walk && arena.uniqueCount == arena.count &&
        SameWords(P(arena.list), arena.worklist, arena.count);
    if (!stable && g_grid && g_grid->mapped && (g_grid->id[g_grid->current].count != arena.count ||
        !SameWords(P(arena.list), arena.worklist, arena.count))) g_grid->mapped = false;
    if (stores && !g_binding.no_compact_walk) ++g_steady[stable ? CompactLists : CompactFallbacks];
    if (stores) memset(arena.excluded, 0, sizeof(arena.excluded));
    if (stores && !stable) {
        memset(arena.touched, 0, sizeof(arena.touched));
        for (U i = 0; i < arena.count; ++i) {
            const U a = arena.worklist[i] = D(arena.list + 4 * i);
            if (arena.Touch(a)) { unique = false; arena.Exclude(a); } // exclude *all* occurrences, including the first
        }
    } else if (!stores) memcpy(arena.worklist, P(arena.list), arena.count * sizeof(U));
    arena.unique = stores && unique;
    arena.uniqueCount = arena.unique ? arena.count : 0;
    memset(arena.states, OwnedUnprocessed, arena.count);
    arena.mxcsr = _mm_getcsr();
    unsigned short cw; __asm { fnstcw cw }
    arena.cw = cw; arena.owner = GetCurrentThreadId();
    arena.narrow = arena.fused && !g_binding.no_narrow_stores;
    arena.groundRects = false;
    if (arena.narrow && !g_binding.no_ground_step &&
        g_grid && g_grid->incValid && g_grid->geometry.maximum < 65536u) {
        const GridGeometry& prior = g_grid->geometry;
        const U grid = D(model + 0xA4);
        arena.groundRects = grid && D(grid + 0x10) == prior.origin && D(grid + 0x14) == prior.maximum &&
            D(grid + 8) == prior.shift && D(grid + 0x24) == prior.scaleBits && D(V(0x1318038)) == prior.bumpBits &&
            (arena.mxcsr & 0xFFC0u) == prior.mxcsr && cw == prior.cw;
    }
    const U participants = arena.participantsCount;
    U size = arena.count / (participants * 32);
    size = (std::max)(kOwnedChunkMin, (std::min)(kOwnedChunkMax, (size + 7) & ~7u));
    arena.chunkSize = size; arena.chunks = (arena.count + size - 1) / size;
    arena.sparse = !g_binding.no_steady_move && arena.groundRects && g_grid->regValid &&
        arena.unique && g_quiet && !g_binding.no_compact_walk;
    if (arena.sparse) memset(arena.storeNext, 0, arena.chunks * sizeof(U));
    arena.epoch = ++g_ownedEpochCounter; arena.nextParticipant = 0; arena.overflow = 0; arena.cwNext = 0;
    const LONGLONG identityStart = Now();
    // Already activated: PrepareScene performs only fixed-size identity/header checks.
    const bool ready = kntwr_sweep::PrepareScene(arena.scene, model, g_delta, g_generation);
    const U sceneUs = Microseconds(Now() - identityStart), catalogUs = 0;
    const LONGLONG fpStart = Now();
    for (U i = 0; i < participants; ++i) {
        OwnedParticipant& p = *arena.participants[i];
        p.ctx->sweep.fp = p.ctx->resolve.fp = p.ctx->env.fp = {arena.mxcsr, arena.cw};
        p.maximum = 0; p.cpu100ns = p.cpuAtMaximum100ns = 0;
        p.started = p.finished = 0; p.runCpu = 0;
        if (!g_binding.no_stall_sampling) p.scratchBytes = ScratchBytes(p);
    }
    const U workerUs = Microseconds(Now() - fpStart);
    const U prepareUs = Microseconds(Now() - begin);
    g_ownedWords[OwnedCaptureUs] += prepareUs;
    g_ownedPhase[OwnedPhaseIndexUs] += prepareUs - (std::min)(prepareUs, sceneUs + catalogUs + workerUs);
    g_ownedPhase[OwnedPhaseScenePrepareUs] += sceneUs;
    g_ownedPhase[OwnedPhaseCatalogPrepareUs] += catalogUs;
    g_ownedPhase[OwnedPhaseWorkerPrepareUs] += workerUs;
    g_ownedPhase[OwnedPhaseListEntities] += arena.count;
    if (!ready) { ++g_ownedLoad[OwnedLoadModelChanges]; arena.failureReason = OwnedNeedsSweep; return; }
    arena.valid = true;
    const LONGLONG kernel = Now();
    g_parallelInFlight = 1;
    // Grid chains, child operations and service publication remain behind the join.
    PostDispatch(ClockKernel, ClockPrepare);
    // Publish the actual chunks. An outer pump draining the arena on its
    // first inline claim leaves no suffix when a contended pool becomes free.
    if (g_binding.dispatch)
        g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&OwnedChunk)), arena.chunks, &arena);
    else for (U i = 0; i < arena.chunks; ++i) OwnedChunk(&arena, i);
    g_parallelInFlight = 0;
    const LONGLONG joined = Now();
    FinishDispatch();
    if (arena.fused) JoinFused(arena);
    if (arena.fused && !g_parallelWords[ParallelSticky]) ++g_motion[arena.sparse ? MotionPacked : MotionFallback];
    if (arena.fused && !g_parallelWords[ParallelSticky])
        ++g_stream[arena.sparse && !g_binding.no_stream_move ? StreamUses : StreamFallbacks];
    MarkPhase(ClockJoin);
    const LONGLONG folded = Now();
    const U elapsed = Microseconds(folded - kernel);
    LONGLONG last = kernel;
    g_ownedWords[OwnedKernelUs] += elapsed; g_parallelWords[ParallelKernelUs] += elapsed;
    g_ownedPhase[OwnedPhaseDispatchWallUs] += elapsed;
    ++g_ownedPhase[OwnedPhaseDispatches];
    g_ownedPhase[OwnedPhaseChunks] += arena.chunks;
    g_ownedWords[OwnedChunks] += arena.chunks;
    g_ownedPhase[OwnedPhaseChunkSizeLast] = arena.chunkSize;
    g_ownedPhase[OwnedPhaseMaxChunkEntities] = (std::max)(g_ownedPhase[OwnedPhaseMaxChunkEntities],
        (std::min)(arena.chunkSize, arena.count));
    // Fold the per-participant chunk accounting (acquired participants only; the rest were reset or never ran).
    U computed = 0, refused = 0, chunkTimeUs = 0;
    U minChunks = arena.chunks, maxChunks = 0, busy = 0, owner = 0;
    for (U i = 0; i < (std::min)(participants, static_cast<U>(arena.nextParticipant)); ++i) {
        const OwnedParticipant& p = *arena.participants[i];
        computed += p.computed; refused += p.refused;
        g_ground[GroundMoving] += p.groundMoving;
        g_ground[GroundStill] += p.groundStill;
        g_ground[GroundFallbacks] += p.computed + p.refused - p.groundMoving - p.groundStill;
        g_steady[EmptySweeps] += p.emptySweeps;
        g_steady[EmptyResolves] += p.emptyResolves;
        g_steady[EmptyEnvironments] += p.emptyEnv;
        g_steady[GeometryFallbacks] += p.geometryFallbacks;
        if (arena.narrow) {
            g_repeat[NarrowStores] += p.narrow;
            g_repeat[NarrowFallbacks] += p.computed + p.refused - p.narrow;
        }
        g_parallelWords[ParallelChunks] += p.chunks; g_parallelWords[ParallelInlineChunks] += p.inlineChunks;
        if (arena.fused) {
            minChunks = (std::min)(minChunks, p.chunks + p.inlineChunks);
            maxChunks = (std::max)(maxChunks, p.chunks + p.inlineChunks);
        }
        if (!kntwr_attribution::enabled) continue;
        if (p.started) {
            const U active = Microseconds(p.finished - p.started);
            busy += active;
            if (p.isOwner) owner = active;
            last = (std::max)(last, p.finished);
            g_repeat[RepeatCpuUs] += static_cast<U>(p.runCpu / 10);
        }
        if (!g_quiet) {
            chunkTimeUs += p.chunkTimeUs;
            for (U b = 0; b < kOwnedHistogram; ++b) g_ownedPhase[OwnedPhaseChunkLe16 + b] += p.histogram[b];
        }
    }
    const U lanes = (std::min)(participants, arena.chunks);
    if (arena.fused) {
        g_repeat[PumpMinChunks] += static_cast<U>(arena.nextParticipant) < lanes ? 0 : minChunks;
        g_repeat[PumpMaxChunks] += maxChunks;
    }
    if (kntwr_attribution::enabled && arena.fused) {
        const U poolUs = Microseconds(joined - kernel), workUs = Microseconds(last - kernel);
        g_repeat[PumpCapacityUs] += lanes * poolUs;
        g_repeat[PumpIdleUs] += lanes * poolUs - busy;
        g_repeat[PumpOwnerUs] += owner;
        g_repeat[PumpOwnerIdleUs] += poolUs - owner;
        g_repeat[RepeatPoolUs] += workUs;
        g_repeat[RepeatBarrierUs] += poolUs - workUs;
        g_repeat[RepeatJoinUs] += elapsed - poolUs;
    }
    g_ownedWords[OwnedWorkerTimeUs] += chunkTimeUs;
    g_ownedPhase[OwnedPhaseChunkTimeSumUs] += chunkTimeUs;
    g_ownedPhase[OwnedPhaseComputed] += computed;
    g_ownedPhase[OwnedPhaseWorkerRefused] += refused;
    g_ownedPhase[OwnedPhaseParticipantOverflow] += static_cast<U>(arena.overflow);
    g_ownedPhase[OwnedPhaseParticipantsUsed] += (std::min)(participants, static_cast<U>(arena.nextParticipant));
    if (kntwr_attribution::enabled && !g_quiet) for (U i = 0; i < participants; ++i) {
        const OwnedParticipant& p = *arena.participants[i];
        const U wall = Microseconds(p.maximum);
        g_ownedWords[OwnedMaxChunkUs] = (std::max)(g_ownedWords[OwnedMaxChunkUs], wall);
        g_ownedLoad[OwnedLoadChunkCpuUs] += static_cast<U>(p.cpu100ns / 10);
        if (wall > g_ownedLoad[OwnedLoadChunkWallMaxUs]) {
            g_ownedLoad[OwnedLoadChunkWallMaxUs] = wall;
            g_ownedLoad[OwnedLoadChunkCpuAtWallMaxUs] = static_cast<U>(p.cpuAtMaximum100ns / 10);
        }
    }
    U unprocessed = 0;
    if (!arena.sparse || g_parallelWords[ParallelSticky])
        for (U i = 0; i < arena.count; ++i) unprocessed += arena.states[i] == OwnedUnprocessed;
    g_ownedPhase[OwnedPhaseUnprocessed] += unprocessed;
    if (stores && computed && !g_parallelWords[ParallelSticky]) {
        const U used = (std::min)(participants, static_cast<U>(arena.nextParticipant));
        if (!arena.fused) StoreOwned(arena, used);
        FoldStores(arena, used);
    }
    if (kntwr_attribution::enabled && arena.fused) g_repeat[RepeatFoldUs] += Microseconds(Now() - folded);
    if (kntwr_capacity::active) {
        const U events = arena.cwEvents ? static_cast<U>(arena.cwNext) : 0;
        const U eventBytes = arena.cwEvents ? sizeof(CwEvent) : 0;
        const U ordinals = sizeof(OwnedSlot) + sizeof(U) + 1 + (arena.cwInfo ? sizeof(U) : 0);
        kntwr_capacity::Record(kntwr_capacity::Movement, arena.movement, arena.movementBytes,
            arena.slotCapacity, ordinals, eventBytes, arena.count,
            events, events > arena.slotCapacity, arena.count * ordinals + events * eventBytes,
            computed, arena.sparse);
    }
}
void CountCommitted(const OwnedSlot& slot) {
    ++g_words[Entities]; ++g_words[Admitted];
    if (slot.active) ++g_ownedWords[OwnedActiveEntities];
    if (GuardByte<0xF0>(slot)) ++g_ownedDetails[OwnedDetailObservedF0];
    if (!GuardByte<0xA3>(slot)) ++g_ownedDetails[OwnedDetailObservedInitialA3];
    ++g_words[slot.wrapper ? WrapperBattle : Direct];
}
// Class-wrapper census (CwWord): what the refused 0x132BA04 occurrences look like at the moment the owner replays them.
U g_cwWords[CwWordCount];
void CensusClassWrapper(U a) {
    __try {
        ++g_cwWords[CwOccurrences];
        if (g_cwMode) { const U gate = CwGate(a); ++g_cwWords[gate ? gate : CwRefusedGate]; }
        const U pre = D(a + 0x688), count = D(a + 0x66C), list = D(a + 0x670), state = D(a + 0x224);
        if (pre) ++g_cwWords[CwPreStep];
        ++g_cwWords[state == 9 ? CwState9 : state == 8 ? CwState8 : CwStateOther];
        if (count > 4096) { ++g_cwWords[CwUnreadable]; return; }
        ++g_cwWords[count == 0 ? CwKids0 : count == 1 ? CwKids1 : CwKids2Plus];
        if (count > g_cwWords[CwKidsMax]) g_cwWords[CwKidsMax] = count;
        if (!pre && !count) ++g_cwWords[CwEmpty];
        if (!pre && count) ++g_cwWords[CwWithKidsNoPre];
        g_cwWords[CwChildrenTotal] += count;
        for (U i = 0; i < count; ++i) {
            const U child = D(list + 4 * i);
            if (!child) { ++g_cwWords[CwNullChildren]; continue; }
            const U vt = D(child);
            U k = 0;
            while (k < CwVtEntries && g_cwWords[CwVtBase + 2 * k] && g_cwWords[CwVtBase + 2 * k] != vt) ++k;
            if (k == CwVtEntries) { ++g_cwWords[CwVtOverflow]; continue; }
            g_cwWords[CwVtBase + 2 * k] = vt; ++g_cwWords[CwVtBase + 2 * k + 1];
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) { ++g_cwWords[CwUnreadable]; }
}
// Phase 2 commit re-check: the live wrapper still has no pre-step, the same child count, list, aim state and child
// objects/vtables, and the 0x14A51A0 word every proxy heading served is unchanged. Any difference = native run.
bool CwStillMatches(const OwnedArena& arena, U a, U info) {
    const U children = info >> 24;
    if (D(a + 0x688) || D(a + 0x66C) != children) return false;
    if (!children) return true;
    const CwEvent* const events = arena.cwEvents + (info & 0xFFFFFF);
    if (D(a + 0x670) != events[0].list || D(a + 0x224) != events[0].state) return false;
    const unsigned short word = *reinterpret_cast<const unsigned short*>(static_cast<uintptr_t>(V(0x14A51A0)));
    for (U k = 0; k < children; ++k) {
        const CwEvent& event = events[k];
        if (D(event.list + 4 * k) != event.child || D(event.child) != event.vtable) return false;
        if (event.served && event.word != word) return false;
    }
    return true;
}
// Live: the recorded child relocations, in child order, through the real 0x80BAC0 (reads the child's +28 context and the
// live model, calls the native link services directly).
void CwReplay(OwnedArena& arena, U info) {
    const U children = info >> 24;
    const CwEvent* const events = arena.cwEvents + (info & 0xFFFFFF);
    using Relocate = void (__thiscall*)(void*, const float*, U);
    for (U k = 0; k < children; ++k) {
        const CwEvent& event = events[k];
        if (!event.submitted) continue;
        arena.Touch(event.child);
        reinterpret_cast<Relocate>(V(0x80BAC0))(P(event.child), event.pose, event.heading);
        ++g_cwWords[CwEvents];
    }
}
inline void ReplayLink(U service, U entity) {
    Call(g_serviceTargets[service], entity);
    ++g_ownedWords[OwnedReplayUnlinkGrid + service];
    if (service == InsertGrid) ++g_storeWords[StoreGridRelinks];
}
void FinishStored(OwnedArena& arena, U index, bool relink) {
    const OwnedSlot& slot = arena.slots[index];
    if (!g_quiet) {
        ResetServiceTrace();
        for (U i = 0; i < slot.serviceCount; ++i) {
            const U service = (slot.services >> (4 * i)) & 15;
            RecordService(service, slot.entity + (service == WrapperQuery ? 0xF4 : 0));
        }
        FinishServices();
    }
    if (relink) {
        ReplayLink(UnlinkGrid, slot.entity);
        ReplayLink(InsertGrid, slot.entity);
    }
    arena.states[index] = OwnedCommitted;
}
struct TileBatch {
    OwnedArena* arena;
    U head[kTileTasks + 1], tail[kTileTasks + 1];
    U workers, owner;
};
// GroundStep already computed 7EFA80's exact footprint under the owner's
// rounding. No callback runs between that proof and the closed relinks.
// Preserve 6E8400's unlink order and 69E680's row-major head prepends.
inline void RelinkGround(U entity, const GroundPose& pose, U heads, U shift) {
    const U nodes = D(entity + 0xA8), old = D(entity + 0xAC);
    auto link = [](U p) -> U& { return *static_cast<U*>(P(p)); };
    U node = nodes;
    for (U i = 0; i < old; ++i, node += 0x1C) {
        const U head = D(node + 0x18);
        if (!head) continue;
        const U prev = D(node + 0x10), next = D(node + 0x14);
        link(prev ? prev + 0x14 : head) = next;
        if (next) link(next + 0x10) = prev;
        memset(P(node + 0x10), 0, 12);
    }
    node = nodes;
    U inserted = 0;
    for (U z = pose.vertical & 65535u; z <= (pose.vertical >> 16); ++z)
        for (U x = pose.horizontal & 65535u; x <= (pose.horizontal >> 16); ++x) {
            const U head = heads + 4 * ((z << shift) + x), next = D(head);
            link(node + 0x14) = next;
            if (next) link(next + 0x10) = node;
            link(node + 0x18) = head;
            link(head) = node;
            node += 0x1C;
            ++inserted;
        }
    link(entity + 0xAC) = inserted;
}
// A tile owns each head and every prev/next word in its chains. Each receiver's entire
// old and new footprint is in that tile; cross-tile pairs run after the join.
void __fastcall RelinkTiles(void* context, U task) {
    const TileBatch& batch = *static_cast<TileBatch*>(context);
    const OwnedArena& arena = *batch.arena;
    const U saved = _mm_getcsr();
    unsigned short savedCw, cw = arena.cw;
    __asm { fnstcw savedCw }
    _mm_setcsr(arena.mxcsr);
    __asm { fnclex }
    __asm { fldcw cw }
    const U grid = arena.groundRects ? D(arena.activationModel + 0xA4) : 0;
    for (U link = batch.head[task]; link; link = arena.touched[link - 1]) {
        const U entity = arena.worklist[link - 1];
        if (grid && arena.groundRow[link - 1] == kGroundRow)
            RelinkGround(entity, Raw<GroundPose>(arena.slots[link - 1].guard), D(grid), D(grid + 8));
        else {
            Call(g_relinkNative[0], entity);
            Call(g_relinkNative[1], entity);
        }
    }
    __asm { fnclex }
    __asm { fldcw savedCw }
    _mm_setcsr(saved);
}
void __fastcall RelinkTask(void* context, U task) {
    BeginClaim(task);
    RelinkTiles(context, task);
    EndClaim();
}
// After the first tile wave, the owner used to run every remaining relink,
// then every closed child in roster order. Each operation joins the set of
// all tiles it can splice. Components therefore own disjoint heads (and
// every prev/next in each chain). No writes until the whole plan succeeds.
struct GroupKey {
    unsigned short key[8];
};
struct GroupJob {
    OwnedArena* arena;
    U* op;
    GroupKey* keys;
    U count, heads, shift;
    CoverGeometry geometry;
    U head[kTileTasks], refused[kTileTasks];
    bool ready;
};
U GroupCoverage(GroupJob& job, U i) {
    auto& arena = *job.arena;
    const U op = job.op[i];
    const auto* event = (op & kGridTag) ? arena.cwEvents + (op & ~kGridTag) : nullptr;
    const U a = event ? event->child : arena.worklist[op];
    const U old = D(a + 0xAC), nodes = D(a + 0xA8);
    // 80BAC0's 811D50 has no list operation only when both owner
    // links are null. Its bounds miss may omit the planned inserts.
    if (event && (D(a + 0x10) || D(a + 0x18))) return GroupOwner;
    if (ContextModel(a) != arena.activationModel) return GroupGrid;
    if (!nodes || old > D(a + 0xB0)) return GroupNodes;
    const auto rect = CoverRecord(event ? event->pose[0] : Float(a + 0x48),
        event ? event->pose[2] : Float(a + 0x50), Float(a + 0x58), B(a + 0x5C) == 1, job.geometry);
    if (rect.left > rect.right || rect.top > rect.bottom ||
        (rect.right - rect.left + 1) * (rect.bottom - rect.top + 1) > D(a + 0xB0)) return GroupBounds;
    auto& out = job.keys[i];
    // Shift the partition so the first wave's seams go through tile interiors.
    U at = 0;
    auto add = [&](U x, U z) {
        const auto id = static_cast<unsigned short>(x + 129 * z);
        if (at && out.key[at - 1] == id) return true;
        if (at == std::size(out.key)) {
            for (auto key : out.key) if (key == id) return true;
            return false;
        }
        out.key[at++] = id;
        return true;
    };
    // Multiple events for a receiver (including its primary relink) all
    // share its original key, even if it started without a grid membership.
    if (!old) out.key[at++] = 0;
    for (U k = 0; k < old; ++k) {
        const U offset = D(nodes + k * 0x1C + 0x18) - job.heads;
        const U cell = offset >> 2, x = cell & ((1u << job.shift) - 1), z = cell >> job.shift;
        if ((offset & 3) || x > job.geometry.maximum || z > job.geometry.maximum) return GroupNodes;
        if (!add((x + 4) >> 3, (z + 4) >> 3)) return GroupNodes;
    }
    for (U z = (rect.top + 4) >> 3; z <= (rect.bottom + 4) >> 3; ++z)
        for (U x = (rect.left + 4) >> 3; x <= (rect.right + 4) >> 3; ++x)
            if (!add(x, z)) return GroupBounds;
    while (at < 8) out.key[at++] = out.key[0];
    return 0;
}
void __fastcall GroupChunk(void* context, U task) {
    auto& job = *static_cast<GroupJob*>(context);
    auto& arena = *job.arena;
    const U saved = _mm_getcsr();
    unsigned short savedCw, cw = arena.cw;
    __asm { fnstcw savedCw }
    _mm_setcsr(arena.mxcsr);
    __asm { fnclex }
    __asm { fldcw cw }
    if (!job.ready) {
        U begin, end;
        GridRange(job.count, kTileTasks, task, begin, end);
        for (U i = begin; i < end; ++i) {
            const U reason = GroupCoverage(job, i);
            if (reason) { job.refused[task] = reason; break; }
        }
    } else for (U j = job.head[task]; j; j = arena.touched[j - 1]) {
        const U op = job.op[j - 1];
        if (op & kGridTag) {
            const auto& event = arena.cwEvents[op & ~kGridTag];
            using Relocate = void (__thiscall*)(void*, const float*, U);
            reinterpret_cast<Relocate>(V(0x80BAC0))(P(event.child), event.pose, event.heading);
        } else {
            const U entity = arena.worklist[op];
            if (arena.groundRow[op] == kGroundRow)
                RelinkGround(entity, Raw<GroundPose>(arena.slots[op].guard), job.heads, job.shift);
            else {
                Call(g_relinkNative[0], entity);
                Call(g_relinkNative[1], entity);
            }
        }
    }
    __asm { fnclex }
    __asm { fldcw savedCw }
    _mm_setcsr(saved);
}
bool GroupRelinks(TileBatch& batch, U& pending) {
    auto& arena = *batch.arena;
    auto fallback = [](U reason) { ++g_stream[reason]; return false; };
    if (g_binding.no_stream_move || g_binding.no_tile_relinks || !arena.sparse || !arena.cwInfo)
        return fallback(GroupNotPacked);
    const U grid = D(arena.activationModel + 0xA4);
    GroupJob job{};
    job.arena = &arena;
    job.heads = D(grid); job.shift = D(grid + 8);
    job.geometry = {Float(grid + 0x24), Float(V(0x1318038)), D(grid + 0x10), D(grid + 0x14)};
    if (job.shift > 10 || job.geometry.maximum >= (1u << job.shift)) return fallback(GroupGrid);
    // Sparse implies no grid projection: the strip buckets are dead until
    // the next grid capture. Pack one operation and eight 16-bit keys each.
    constexpr U words = 1 + sizeof(GroupKey) / sizeof(U);
    const U cap = g_grid->bucketCap * g_grid->chunks / words;
    if (pending + batch.owner > cap || pending + batch.owner > std::size(arena.touched))
        return fallback(GroupCapacity);
    job.op = g_grid->buckets;
    job.keys = reinterpret_cast<GroupKey*>(job.op + cap);
    for (U link = batch.head[kTileTasks]; link; link = arena.touched[link - 1])
        job.op[job.count++] = link - 1;
    U parents = 0;
    for (U j = 0; j < pending; ++j) {
        const U i = arena.excluded[j];
        if (arena.states[i] != OwnedCommitted) continue;
        ++parents;
        const U info = arena.cwInfo[i], slot = info & 0xFFFFFF;
        for (U k = 0; k < (info >> 24); ++k) if (arena.cwEvents[slot + k].submitted) {
            if (job.count == cap || job.count == std::size(arena.touched)) return fallback(GroupParent);
            job.op[job.count++] = (slot + k) | kGridTag;
        }
    }
    auto dispatch = [&]() {
        if (g_binding.dispatch)
            g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&GroupChunk)), kTileTasks, &job);
        else for (U task = 0; task < kTileTasks; ++task) GroupChunk(&job, task);
    };
    dispatch();
    for (U reason : job.refused) if (reason) return fallback(reason);
    // Only now may the old owner chain be overwritten: rejection above
    // leaves both it and the pending callbacks untouched.
    U* roots = arena.touched;
    memset(roots, 0, 129 * 129 * sizeof(U));
    const auto root = [&](U v) {
        while (roots[v]) {
            const U next = roots[v] - 1;
            if (roots[next]) roots[v] = roots[next];
            v = next;
        }
        return v;
    };
    for (U i = 0; i < job.count; ++i) {
        const auto& ids = job.keys[i].key;
        U x = root(ids[0]);
        for (U k = 1; k < 8; ++k) if (ids[k] != ids[0]) {
            const U y = root(ids[k]);
            if (x != y) roots[y] = x + 1;
        }
    }
    for (U i = 0; i < job.count; ++i)
        job.keys[i].key[0] = static_cast<unsigned short>(root(job.keys[i].key[0]));
    for (U j = job.count; j; --j) {
        const U task = job.keys[j - 1].key[0] % kTileTasks;
        arena.touched[j - 1] = job.head[task]; job.head[task] = j;
    }
    job.ready = true;
    dispatch();
    ++g_stream[GroupUses];
    g_stream[GroupRelinksDone] += batch.owner;
    g_stream[GroupChildren] += job.count - batch.owner;
    U n = 0;
    for (U j = 0; j < pending; ++j) if (arena.states[arena.excluded[j]] != OwnedCommitted) arena.excluded[n++] = arena.excluded[j];
    pending = n;
    g_cwWords[CwAdmitted] += parents;
    g_cwWords[CwEvents] += job.count - batch.owner;
    return true;
}
inline LONGLONG TickPart(U part, U records, LONGLONG begin) {
    const LONGLONG end = Now();
    g_tickPass[part] += records;
    g_tickPass[part + 1] += Microseconds(end - begin);
    return end;
}
U ScheduleStored(OwnedArena& arena, U& entities, LONGLONG& edge) {
    // Reuse the dead duplicate masks: one next link per ordinal and one dense owner list.
    static_assert(sizeof(arena.touched) / sizeof(U) >= kMaxPrimary && sizeof(arena.excluded) >= sizeof(arena.touched));
    TileBatch batch{};
    batch.arena = &arena;
    U pending = 0;
    if (arena.sparse) {
        memset(arena.states, OwnedCommitted, arena.count);
        entities += arena.count;
        for (U c = 0; c < arena.chunks; ++c) {
            const U end = (std::min)(arena.count, (c + 1) * arena.chunkSize);
            for (U j = end - ((arena.storeNext[c] & 1023u) - 1); j < end; ++j) {
                const U item = arena.touched[j], i = item & 0xFFFFFF;
                const U state = (item >> 24) & ~(kParent | kWorld);
                if (item >> 24 & kParent) arena.excluded[pending++] = i;
                if (state == OwnedCommitted) continue;
                if (state < OwnedStored) {
                    --entities;
                    arena.states[i] = static_cast<unsigned char>(state);
                    arena.excluded[pending++] = i;
                    continue;
                }
                if (state == OwnedStored) continue;
                const U task = state - OwnedStoredRelink;
                ++(task == kTileTasks ? batch.owner : batch.workers);
                U& tail = batch.tail[task];
                if (tail) arena.touched[tail - 1] = i + 1;
                else batch.head[task] = i + 1;
                tail = i + 1;
                arena.touched[i] = 0;
            }
        }
    } else for (U i = 0; i < arena.count; ++i) {
        const U state = arena.states[i] & ~(kParent | kWorld);
        // Parents need only the native child call in the ordered pass, not a second store.
        if (arena.states[i] & kParent) arena.excluded[pending++] = i;
        if (state == OwnedCommitted) { arena.states[i] = OwnedCommitted; ++entities; continue; }
        if (state < OwnedStored) { arena.excluded[pending++] = i; continue; }
        if (!g_quiet) FinishStored(arena, i, false);
        else arena.states[i] = OwnedCommitted;
        ++entities;
        if (state == OwnedStored) continue;
        const U task = state - OwnedStoredRelink;
        ++(task == kTileTasks ? batch.owner : batch.workers);
        U& tail = batch.tail[task];
        if (tail) arena.touched[tail - 1] = i + 1;
        else batch.head[task] = i + 1;
        tail = i + 1;
        arena.touched[i] = 0;
    }
    edge = TickPart(TickWalk, arena.count, edge);
    const LONGLONG start = edge;
    if (batch.workers) {
        g_parallelInFlight = 1;
        PostDispatch(ClockRelinks, ClockWalk);
        if (g_binding.dispatch)
            g_binding.dispatch(g_binding.pool, Address(reinterpret_cast<void*>(&RelinkTask)), kTileTasks, &batch);
        else for (U i = 0; i < kTileTasks; ++i) RelinkTask(&batch, i);
        FinishDispatch();
        g_parallelInFlight = 0;
        edge = TickPart(TickWorkerRelinks, batch.workers, edge);
    }
    if (!batch.workers) MarkPhase(ClockWalk);
    if (batch.owner) {
        if (!GroupRelinks(batch, pending)) RelinkTiles(&batch, kTileTasks);
        edge = TickPart(TickOwnerRelinks, batch.owner, edge);
        MarkPhase(ClockOwnerRelinks);
    }
    const U pairs = batch.workers + batch.owner;
    g_storeWords[StoreGridRelinks] += pairs;
    g_ownedWords[OwnedReplayUnlinkGrid] += pairs;
    g_ownedWords[OwnedReplayInsertGrid] += pairs;
    g_tickPass[TickRelinks] += pairs;
    g_tickPass[TickRelinksUs] += Microseconds(edge - start);
    return pending;
}
bool CommitOwned(OwnedArena& arena, U cursor, U index) {
    const unsigned char state = arena.states[index];
    if (state == OwnedSkipped) return false;
    // Never inspect the slot of an ordinal no worker reached: its contents are stale.
    if (state == OwnedUnprocessed) {
        if (B(D(cursor) + 0x30) == 1) ++g_ownedWords[OwnedNeedsCapacity];
        return false;
    }
    OwnedSlot& slot = arena.slots[index];
    if (state == OwnedRefused) {
        ++g_ownedWords[slot.reason];
        if (slot.reason == OwnedNeedsClassWrapper) CensusClassWrapper(slot.entity);
        if (slot.detail) ++g_ownedDetails[slot.detail];
        return false;
    }
    if (state != OwnedComputed && state != OwnedVerified) { ++g_ownedWords[OwnedNeedsCapacity]; return false; }
    const bool sample = kntwr_attribution::enabled && !g_quiet && !(++g_ownedReplaySeq & 15);
    const LONGLONG sampleStart = sample ? Now() : 0;
    const unsigned char* const live = static_cast<const unsigned char*>(P(slot.entity));
    // The dispatch has joined. Before the first fallback, only earlier receivers and 80BAC0 children can
    // have changed guard bytes: grid neighbours are separate nodes, and +4 predicates always use the guard.
    const U cwInfo = slot.classWrapper && arena.cwInfo ? arena.cwInfo[index] : 0;
    // If the shared event pool overflowed, which wrappers obtained space depends on claim order.
    if (cwInfo && static_cast<U>(arena.cwNext) > arena.slotCapacity) {
        ++g_ownedWords[OwnedNeedsCapacity];
        return false;
    }
    const bool guarded = arena.Touch(slot.entity) || state != OwnedVerified;
    const bool guardOk = !guarded || OwnedGuardMatches(slot, live);
    const bool valid = guardOk && (!slot.classWrapper || CwStillMatches(arena, slot.entity, cwInfo));
    if (!valid) {
        ++g_ownedWords[OwnedNeedsUnit]; ++g_ownedWords[OwnedDuplicateRefusals];
        ++g_ownedPhase[OwnedPhaseValidationRefusals]; ++g_parallelWords[ParallelInvalidated];
        if (guardOk && cwInfo) ++g_cwWords[CwRecheckFallbacks];
        return false;
    }
    if (cwInfo) ++g_cwWords[CwAdmitted];
    if (g_quiet) CountCommitted(slot); else CountEntity(slot.entity);
    if (!g_quiet) ResetServiceTrace();
    // Unlinks see the native pre-step receiver and live chain links. The result footprint is installed only
    // between unlink and insert; links, soft nodes, counts and owner masks are never copied from a stale snapshot.
    bool committed = false;
    for (U i = 0; i < slot.serviceCount; ++i) {
        const U service = (slot.services >> (4 * i)) & 15;
        if (service == InsertOwner || service == InsertGrid) {
            if (!committed) { CommitOwnedFields(slot); committed = true; }
        }
#ifdef KNTWR_LOCO_ORACLE
        ObserveOwned(slot.entity, service, index, OwnedTestReplay);
#endif
        if (!g_quiet) RecordService(service, slot.entity + (service == WrapperQuery ? 0xF4 : 0));
        if (service < Sweep) ReplayLink(service, slot.entity);
        ++g_parallelWords[ParallelReplayedServices];
    }
    if (!committed) CommitOwnedFields(slot);
    if (cwInfo) CwReplay(arena, cwInfo);
    arena.states[index] = OwnedCommitted;
    ++g_storeWords[StoreTickCommits];
    ++g_fusion[slot.detail == OwnerDuplicate ? OwnerDuplicate : cwInfo ? OwnerRelocating :
        slot.detail == OwnerChild ? OwnerChild : guarded ? OwnerGuarded : OwnerOther];
    if (arena.fused) ++g_fusion[FusionFallbacks];
    if (GuardWord<0x628>(slot)) ++g_tickPass[slot.wrapper ? TickParkedWrap : TickParkedDirect];
    ++g_ownedPhase[guarded ? OwnedPhaseGuardedCommits : OwnedPhaseUnguardedCommits];
    g_gridCommittedReady = true;
    // Predicted transition events are env_untested and refuse before commit. No staging transaction is admitted.
    if (!g_quiet) FinishServices();
    ++g_words[Cloned]; ++g_parallelWords[ParallelWorkerEntities]; ++g_parallelWords[ParallelCommitted];
    ++g_ownedWords[slot.active ? (slot.wrapper ? OwnedWorkerBattle : OwnedWorkerDirect) : OwnedWorkerInactive];
    if (GuardByte<0xF0>(slot)) ++g_ownedDetails[OwnedDetailWorkerF0];
    if (sample) {
        g_replayCommitTicks += Now() - sampleStart;
        g_ownedPhase[OwnedPhaseReplayCommitEstUs] = Microseconds(g_replayCommitTicks * 16);
        ++g_ownedPhase[OwnedPhaseReplaySamples];
    }
    return true;
}
// A callback can erase, reallocate or replace the worklist. Reconcile the new order with one entry
// per completed occurrence, never by dereferencing an old receiver. The common path never builds this map.
struct ReplayRescan {
    U list, count, visited, extraCapacity;
    ReplayVisit* extra;
    bool active, forwardOnly;

    ReplayVisit& At(OwnedArena& arena, U i) {
        return i < arena.slotCapacity ? arena.slots[i].visit : extra[i - arena.slotCapacity];
    }
    bool Reserve(const OwnedArena& arena, U n) {
        if (n <= arena.slotCapacity + extraCapacity) return true;
        const U more = (std::max)(n - arena.slotCapacity, 2 * extraCapacity + 16);
        if (more > SIZE_MAX / sizeof(ReplayVisit)) return false;
        void* p = realloc(extra, more * sizeof(ReplayVisit));
        if (!p) return false;
        extra = static_cast<ReplayVisit*>(p);
        extraCapacity = more;
        return true;
    }
    void Remember(OwnedArena& arena, U entity, U serial) {
        if (!Reserve(arena, visited + 1)) { forwardOnly = true; return; }
        ReplayVisit& entry = At(arena, visited++);
        entry.entity = entity;
        entry.serial = serial;
    }
    void Restart(OwnedArena& arena, U firstUnvisited, U base, U length) {
        if (!active) {
            active = true;
            g_gridCommittedReady = false; // reuse spent output storage; grid publication reads live records
            memset(arena.groundRow, 0, arena.slotCapacity);
            for (U i = 0; i < arena.count; ++i) {
                const OwnedSlot& slot = arena.slots[i];
                if (arena.states[i] == OwnedCommitted)
                    Remember(arena, slot.entity, GuardWord<0x2C>(slot));
                else if (i < firstUnvisited)
                    Remember(arena, arena.worklist[i], slot.inputPredicate);
            }
        }
        ++g_ownedDetails[OwnedDetailListChangeRescans];
        memset(arena.touched, 0, sizeof(arena.touched));
        for (U i = 0; i < visited; ++i) {
            ReplayVisit& entry = At(arena, i);
            U& head = arena.touched[GridHash(entry.entity) >> 15];
            entry.next = head;
            head = i + 1;
        }
        list = base; count = length;
        // If an exceptional expansion cannot be journalled, finish the live list forward, consuming
        // only proven visits and running every unmatched occurrence through the full owner path.
        if (!Reserve(arena, count)) { forwardOnly = true; return; }
        for (U i = 0; i < count; ++i) At(arena, i).expected = D(list + 4 * i);
    }
    bool Consume(OwnedArena& arena, U entity, U serial) {
        U* link = &arena.touched[GridHash(entity) >> 15];
        while (*link) {
            ReplayVisit& entry = At(arena, *link - 1);
            if (entry.entity == entity && entry.serial == serial) { *link = entry.next; return true; }
            link = &entry.next;
        }
        return false;
    }
};
void FreeScratch(U* header, bool polymorphic) {
    const U data = header[polymorphic ? 4 : 3];
    // 444B60 is the pinned one-byte RET element destructor; no pointee owns
    // storage. Only the native allocator's backing buffer needs destruction.
    if (data) reinterpret_cast<Free>(V(0xFF7EF0))(P(data));
    memset(header, 0, (polymorphic ? 5 : 4) * sizeof(U));
    if (polymorphic) header[0] = V(0x1312358);
}
} // namespace

void Bind(U image_delta, U* bindings) {
    g_delta = image_delta;
    g_stageGatherTarget = V(0x7FC120); g_stageResetTarget = V(0x7F7140);
    bindings[KNTWR_BIND_LOCO_STAGE_GATHER] = Address(reinterpret_cast<void*>(&StageGatherGate));
    bindings[KNTWR_BIND_LOCO_STAGE_RESET] = Address(reinterpret_cast<void*>(&StageResetGate));
    bindings[KNTWR_BIND_LOCO_SCRATCH_14543B4] = Address(g_scratchFirst);
    bindings[KNTWR_BIND_LOCO_SCRATCH_15A1888] = Address(g_scratchSecond);
    bindings[KNTWR_BIND_LOCO_SCRATCH_15A189C] = Address(g_scratchThird);
    bindings[KNTWR_BIND_LOCO_GUARD_15A1884] = Address(&g_guards[0]);
    bindings[KNTWR_BIND_LOCO_GUARD_15A1898] = Address(&g_guards[1]);
    bindings[KNTWR_BIND_LOCO_GUARD_15A18AC] = Address(&g_guards[2]);
    bindings[KNTWR_BIND_LOCO_SERVICE_811ED0] = Address(reinterpret_cast<void*>(&RecordUnlinkGridGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_811D50] = Address(reinterpret_cast<void*>(&RecordUnlinkOwnerGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_7EFDD0] = Address(reinterpret_cast<void*>(&RecordInsertOwnerGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_7EFA80] = Address(reinterpret_cast<void*>(&RecordInsertGridGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_801140] = Address(reinterpret_cast<void*>(&RecordSweepGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_80F290] = Address(reinterpret_cast<void*>(&RecordResolveGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_81AE40] = Address(reinterpret_cast<void*>(&RecordHeightOwnerGate));
    bindings[KNTWR_BIND_LOCO_SERVICE_814AA0] = Address(reinterpret_cast<void*>(&RecordWrapperQueryGate));
    const U targets[ServiceCount] = {0x811ED0, 0x811D50, 0x7EFDD0, 0x7EFA80, 0x801140, 0x80F290, 0x81AE40, 0x814AA0};
    for (U i = 0; i < ServiceCount; ++i) g_serviceTargets[i] = V(targets[i]);
    memcpy(g_locoBindings, bindings, sizeof(g_locoBindings));
}
bool Start(const Binding& binding) {
    if (g_started || g_stage || g_runDepth || binding.image_delta != g_delta ||
        (kntwr_attribution::enabled && (!QueryPerformanceFrequency(&g_frequency) || g_frequency.QuadPart <= 0))) return false;
    if (binding.use_clone && (!binding.wrap_clone || !binding.move_clone ||
        !binding.selector_clone || !binding.class_wrap_clone)) return false;
    if (binding.use_parallel && !binding.use_clone) return false;
    if (binding.use_owned_services && !binding.use_parallel) return false;
    if ((binding.use_quiet || binding.use_cw_workers || binding.no_worker_stores || binding.no_tile_relinks ||
         binding.no_parked_workers || binding.no_fused_stores) && !binding.use_owned_services) return false;
    g_grid = nullptr; g_gridModel = 0; g_storageBytes = 0;
    memset(g_storageWords, 0, sizeof(g_storageWords)); memset(g_catalogStorage, 0, sizeof(g_catalogStorage));
    g_workers = nullptr;
    // Only the legacy contiguous-run path uses the 256-occurrence arena; owned execution never touches it.
    if (binding.use_parallel && !binding.use_owned_services) {
        g_workers = static_cast<WorkerArena*>(VirtualAlloc(nullptr, sizeof(WorkerArena), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!g_workers) return false;
    }
    g_incarnation = 0; g_gridValid = false;
    memset(&g_gridView, 0, sizeof(g_gridView));
    memset(g_gridWords, 0, sizeof(g_gridWords));
    memset(g_gridV2Words, 0, sizeof(g_gridV2Words));
    g_gridV2Words[GridV2Version] = 2;
    g_gridV2Words[GridV2Enabled] = binding.use_grid;
    memset(g_gridBuildWords, 0, sizeof(g_gridBuildWords)); memset(g_gridBuildTicks, 0, sizeof(g_gridBuildTicks));
    g_gridBuildWords[GridBuildVersion] = 1;
    g_gridBuildWords[GridBuildMode] = binding.grid_incremental && binding.use_grid ? 1u : 0u;
    memset(g_parallelWords, 0, sizeof(g_parallelWords));
    memset(g_ownedWords, 0, sizeof(g_ownedWords));
    g_ownedWords[OwnedVersion] = 1;
    g_ownedWords[OwnedEnabled] = binding.use_owned_services ? 1 : 0;
    memset(g_ownedDetails, 0, sizeof(g_ownedDetails));
    g_quiet = binding.use_quiet;
    g_ownedDetails[OwnedDetailVersion] = 1;
    g_ownedDetails[OwnedDetailQuiet] = g_quiet ? 1 : 0;
    memset(g_ownedPhase, 0, sizeof(g_ownedPhase));
    memset(g_storeWords, 0, sizeof(g_storeWords));
    memset(g_tickPass, 0, sizeof(g_tickPass));
    memset(g_fusion, 0, sizeof(g_fusion));
    memset(g_repeat, 0, sizeof(g_repeat));
    memset(g_gridMap, 0, sizeof(g_gridMap));
    memset(g_tail, 0, sizeof(g_tail));
    memset(g_stalls, 0, sizeof(g_stalls));
    memset(g_clocks, 0, sizeof(g_clocks));
    memset(g_clockSnapshot, 0, sizeof(g_clockSnapshot));
    memset(g_worst, 0, sizeof(g_worst));
    memset(g_steady, 0, sizeof(g_steady));
    memset(g_ground, 0, sizeof(g_ground));
    memset(g_motion, 0, sizeof(g_motion));
    memset(g_stream, 0, sizeof(g_stream));
    g_ownedPhase[OwnedPhaseVersion] = binding.use_owned_services ? 1 : 0;
    memset(g_ownedLoad, 0, sizeof(g_ownedLoad));
    g_ownedLoad[OwnedLoadVersion] = binding.use_owned_services ? 1 : 0;
    g_replayCommitTicks = g_replayFallbackTicks = 0;
    g_ownedReplaySeq = g_ownedFallbackSeq = 0;
    // Grid off: every grid word except the version stays zero (generation/bytes belong to a running grid).
    g_gridWords[GridVersion] = 1;
    g_parallelWords[ParallelVersion] = 1;
    g_parallelWords[ParallelEnabled] = binding.use_parallel ? 1 : 0;
    g_binding = binding;
    if (!kntwr_attribution::enabled) g_binding.no_stall_sampling = true;
    g_binding.grid_incremental = binding.grid_incremental && g_binding.use_grid;
    memset(g_cwWords, 0, sizeof(g_cwWords)); g_cwWords[CwVersion] = 2;
    g_cwMode = binding.use_cw_workers ? 2u : 0u;
    g_cwWords[CwMode] = g_cwMode;
    kntwr_pool_observer::Name(&GridChunk, "locogrid");
    kntwr_pool_observer::Name(&ParallelChunk, "locopar");
    kntwr_pool_observer::Name(&OwnedChunk, "locoown");
    kntwr_pool_observer::Name(&RelinkTask, "locorelink");
    kntwr_pool_observer::Name(&GroupChunk, "locogrp");
    kntwr_pool_observer::Name(&RelinkTiles, "locotile");
    g_relinkNative[0] = V(0x811ED0); g_relinkNative[1] = V(0x7EFA80);
    memset(g_words, 0, sizeof(g_words));
    memset(g_gateWords, 0, sizeof(g_gateWords));
    g_gateWords[GateVersion] = 1;
    g_gateWords[GateEnforcedMask] = kMoveGateMask;
    memset(g_timingWords, 0, sizeof(g_timingWords));
    memset(&g_timingTotals, 0, sizeof(g_timingTotals));
    g_timingSequence = 0;
    g_serviceDepth = 0;
    g_timingEnabled = kntwr_attribution::enabled && binding.use_clone && !g_quiet;
    g_timingWords[TimingVersion] = 1;
    g_timingWords[TimingEnabled] = g_timingEnabled ? 1u : 0u;
    memset(g_scratchFirst, 0, sizeof(g_scratchFirst));
    memset(g_scratchSecond, 0, sizeof(g_scratchSecond));
    memset(g_scratchThird, 0, sizeof(g_scratchThird));
    g_scratchFirst[0] = V(0x1312358);
    // Guards are bound for census completeness, but every TLS init check and
    // cold registration path was removed from the private mover by pinned rewrites.
    g_guards[0] = g_guards[1] = g_guards[2] = 0x80000000u;
    ResetServiceTrace();
    g_words[Version] = 1;
    g_words[Generation] = ++g_generation;
    if (g_binding.use_grid) g_gridWords[GridGeneration] = g_generation;
    g_words[CloneEnabled] = binding.use_clone ? 1u : 0u;
    g_words[CloneBytes] = binding.clone_bytes;
    g_parallelInFlight = 0; g_stagingActive = false;
    if (!CreateOwned()) {
        DestroyOwned();
        ReleaseGrid();
        if (g_workers) VirtualFree(g_workers, 0, MEM_RELEASE);
        g_workers = nullptr;
        return false;
    }
    g_started = true;
    g_storageBytes = ComputeStorage();
    return true;
}
bool ActivateOwned(void* model, const kntwr_workload::Capacity& capacity) {
    if (!g_started) { g_ownedLoad[OwnedLoadFailureReason] = ActivationNotStarted; return false; }
    if (!g_owned && !g_binding.use_grid) { g_ownedLoad[OwnedLoadFailureReason] = ActivationDisabled; return false; }
    if (g_stage || g_runDepth) { g_ownedLoad[OwnedLoadFailureReason] = ActivationBusy; return false; }
    if (!model) { g_ownedLoad[OwnedLoadFailureReason] = ActivationBadModel; return false; }
    if (!ValidCapacity(capacity)) { g_ownedLoad[OwnedLoadFailureReason] = ActivationBadCapacity; return false; }
    if (g_gridModel && g_gridModel != Address(model)) {
        g_ownedLoad[OwnedLoadFailureReason] = ActivationModelMismatch; return false;
    }
    if (g_binding.use_grid) {
        if (!g_grid) {
            // This is battle activation, never a tick or collision-entry lazy build.
            if (!AllocateGrid(capacity)) {
                g_ownedLoad[OwnedLoadFailureReason] = ActivationGridAllocation;
                g_storageBytes = ComputeStorage(); return false;
            }
            g_gridModel = Address(model);
        } else if (!GridCovers(capacity)) {
            g_ownedLoad[OwnedLoadFailureReason] = ActivationBadCapacity; return false;
        }
    }
    if (!g_owned) { g_storageBytes = ComputeStorage(); return true; } // grid-only mode does not prepare sweep/environment scenes
    OwnedArena& arena = *g_owned;
    if (arena.activated) {
        const bool same = arena.activationModel == Address(model) && capacity.primary <= arena.slotCapacity;
        g_ownedLoad[OwnedLoadFailureReason] = same ? ActivationOk : ActivationModelMismatch;
        return same;
    }
    // An unsuccessful attempt is not retried inside a generation.
    if (g_ownedLoad[OwnedLoadCalls]) { g_ownedLoad[OwnedLoadFailureReason] = ActivationAlreadyAttempted; return false; }
    ++g_ownedLoad[OwnedLoadCalls];
    const LONGLONG start = Now();
    OwnedCapture capture = {Address(model)};
    U workerUs = 0;
    g_ownedLoad[OwnedLoadException] = g_ownedLoad[OwnedLoadDetail] = g_ownedLoad[OwnedLoadActual] = 0;
    arena.mxcsr = _mm_getcsr();
    unsigned short cw; __asm { fnstcw cw }
    arena.cw = cw;
    bool ready = false;
    __try {
        const LONGLONG allocation = Now();
        g_ownedLoad[OwnedLoadFailureReason] = ActivationSlotAllocation;
        // Movement slots are sized by the PRIMARY occurrence capacity, never by primary+secondary records.
        ready = AllocateOwnedSlots(arena, capacity.primary);
        g_ownedLoad[OwnedLoadArenaUs] = Microseconds(Now() - allocation);
        if (ready) {
            // Warmup only runs inactive clones; it does not need the captured scene.
            // Keep this and every large arena/participant prefault off the tick owner.
            g_ownedLoad[OwnedLoadFailureReason] = ActivationWarmup;
            WarmOwnedClones(Address(model));
            g_ownedLoad[OwnedLoadFailureReason] = ActivationOwnerUnavailable;
            const bool captured = g_binding.capture_at_tick ?
                g_binding.capture_at_tick(&CaptureOwnedPortsGuarded, &capture) :
                (CaptureOwnedPortsGuarded(&capture), true);
            ready = captured && capture.ready;
        }
        if (ready) {
            const LONGLONG participants = Now();
            ready = PrepareOwnedWorkersCatching();
            workerUs = Microseconds(Now() - participants);
        }
    } __except(ActivationException(GetExceptionInformation())) { ready = false; }
    g_ownedLoad[OwnedLoadSceneUs] = capture.sceneUs;
    g_ownedLoad[OwnedLoadCatalogUs] = capture.catalogUs;
    g_ownedLoad[OwnedLoadParticipantsUs] = workerUs;
    g_ownedLoad[OwnedLoadUs] = Microseconds(Now() - start);
    if (ready) {
        arena.activationModel = Address(model); arena.activated = true;
        g_ownedLoad[OwnedLoadFailureReason] = ActivationOk;
    }
    g_storageBytes = ComputeStorage(); // vector capacities are final here: never iterated again per tick
    return ready;
}
void Stop() {
    if (!g_started) return;
    // Runtime drains the owner before stopping; never clean a published call
    // while it is running, nor rerun it after an exception.
    FreeScratch(g_scratchFirst, true);
    FreeScratch(g_scratchSecond, false);
    FreeScratch(g_scratchThird, false);
    DestroyOwned();
    g_gridValid = false; g_gridModel = 0;
    ReleaseGrid();
    if (g_workers) VirtualFree(g_workers, 0, MEM_RELEASE);
    g_workers = nullptr;
    g_storageBytes = 0; memset(g_storageWords, 0, sizeof(g_storageWords)); memset(g_catalogStorage, 0, sizeof(g_catalogStorage));
    g_started = false;
    g_timingEnabled = false; // retain the published generation's metadata/counters
}
U Classify(void* entity) {
    __try { return ClassifyImpl(Address(entity)); }
    __except(EXCEPTION_EXECUTE_HANDLER) { return Lifetime; }
}
void ResetServiceTrace() { g_traceCount = 0; g_entityServices = 0; }
const ServiceRecord* ServiceTrace(U* count) { if (count) *count = g_traceCount; return g_trace; }
void Run(void* entity, bool wrapper) {
    if (!g_started || g_runDepth || !(wrapper ? g_binding.wrap_clone : g_binding.move_clone))
        RaiseException(ERROR_INVALID_STATE, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    ++g_runDepth;
    ResetServiceTrace();
    const U frameBase = g_serviceDepth;
    const LONGLONG start = g_timingEnabled ? Now() : 0;
    __try { Call(wrapper ? g_binding.wrap_clone : g_binding.move_clone, Address(entity)); }
    __finally {
        if (g_timingEnabled) RecordCloneTime(Now() - start);
        AbandonServiceFrames(frameBase);
        FinishServices();
        --g_runDepth;
    }
}
static U NamedStageUs() {
    return g_ownedWords[OwnedCaptureUs] + g_ownedWords[OwnedKernelUs] + g_storeWords[StoreDispatchUs] +
        g_storeWords[StoreTickUs] + g_gridV2Words[GridV2BuildUs];
}
// Sample cumulative owner counters, not clocks in worker hot paths. Subtraction
// is modulo 2^32. The slow-stage cohort also captures smaller contributing phases.
struct StageTimes {
    U phase[TailPhases];
    U clamps, opaque, full, cpu, closed, children, relinks, computed;
};
static StageTimes StageSnapshot() {
    return {{
        g_tickPass[TickStageUs], g_ownedWords[OwnedCaptureUs], g_ownedWords[OwnedKernelUs],
        g_repeat[RepeatPoolUs], g_repeat[RepeatBarrierUs], g_repeat[RepeatJoinUs],
        g_repeat[RepeatFoldUs], g_repeat[PumpOwnerUs], g_repeat[PumpOwnerIdleUs],
        g_storeWords[StoreDispatchUs], g_storeWords[StoreTickUs], g_tickPass[TickWalkUs],
        g_tickPass[TickRelinksUs], g_tickPass[TickWorkerRelinksUs], g_tickPass[TickOwnerRelinksUs],
        g_tickPass[TickClosedUs], g_tickPass[TickOpaqueUs], g_tickPass[TickMixedUs],
        g_gridV2Words[GridV2BuildUs], Microseconds(g_gridBuildTicks[0]), Microseconds(g_gridBuildTicks[1]),
        Microseconds(g_gridBuildTicks[2]), Microseconds(g_gridBuildTicks[3]), 0,
        g_tickPass[TickOtherUs]
    }, g_ownedDetails[OwnedDetailClampCallback], g_tickPass[TickOpaque], g_gridBuildWords[GridBuildFull], g_repeat[RepeatCpuUs],
        g_tickPass[TickClosed], g_cwWords[CwEvents], g_tickPass[TickRelinks], g_ownedPhase[OwnedPhaseComputed]};
}
struct StallStart {
    ULONGLONG cpu;
    U dispatches, faults, records;
    bool valid;
};
static bool PageFaults(U& out) {
    PROCESS_MEMORY_COUNTERS counters;
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) return false;
    out = counters.PageFaultCount;
    return true;
}
// Preserve one correlated peak (and the independent grid-capture peak), not
// a set of unrelated maxima. The page-fault count covers the whole process;
// thread times are scheduler-accounted CPU and may advance in coarse quanta.
static void RecordStall(const StallStart& start, const StageTimes& before, const StageTimes& after, U us) {
    const U capture = after.phase[20] - before.phase[20];
    const bool peak = !g_stalls[StallStage] || us > g_stalls[StallWallUs];
    const bool gridPeak = capture > g_stalls[StallGridMaxUs];
    ++g_stalls[StallSamples];
    const bool retain = !g_worst[WorstWordCount - WorstStride] || us > g_worst[WorstWordCount - WorstStride + WorstUs];
    if (us <= 20000 && !peak && !gridPeak && !retain) return;
    const ULONGLONG cpu = ThreadCpu100ns();
    const U tickCpu = cpu >= start.cpu ? static_cast<U>((cpu - start.cpu) / 10) : 0;
    U faults = 0;
    const bool valid = start.valid && PageFaults(faults);
    if (valid) faults -= start.faults;
    else ++g_stalls[StallUnavailable];
    if (gridPeak) {
        g_stalls[StallGridStage] = g_words[Calls];
        g_stalls[StallGridMaxUs] = capture;
        g_stalls[StallGridFull] = after.full - before.full;
        g_stalls[StallGridFaults] = faults;
        g_stalls[StallGridFaultsValid] = valid;
        g_stalls[StallGridCpuUs] = tickCpu;
    }
    if (!peak && us <= 20000 && !retain) return;
    const U used = g_owned && start.dispatches != g_ownedPhase[OwnedPhaseDispatches] ?
        (std::min)(g_owned->participantsCount, static_cast<U>(g_owned->nextParticipant)) : 0;
    const OwnedParticipant *owner = nullptr, *longest = nullptr;
    LONGLONG lastWorker = 0, unwindMax = 0;
    U chunks = 0, growth = 0, unwinds = 0, overlap = 0;
    for (U i = 0; i < used; ++i) {
        const auto& p = *g_owned->participants[i];
        if (p.isOwner) owner = &p;
        else lastWorker = (std::max)(lastWorker, p.finished);
        if (!longest || p.maximum > longest->maximum) longest = &p;
        chunks += p.chunks + p.inlineChunks;
        growth += ScratchBytes(p) > p.scratchBytes;
        unwinds += p.unwinds;
        unwindMax = (std::max)(unwindMax, p.unwindMax);
    }
    if (retain) {
        U index = 0;
        while (g_worst[index] && g_worst[index + WorstUs] >= us) index += WorstStride;
        U* row = g_worst + index;
        _InterlockedIncrement(&g_worstSequence);
        memmove(row + WorstStride, row, (WorstWordCount - WorstStride - index) * sizeof(U));
        row[WorstStage] = g_words[Calls]; row[WorstUs] = us;
        const auto cycles = Cycles(g_clock.start, g_clock.edge);
        memcpy(row + WorstCycles, &cycles, sizeof(cycles));
        row[WorstThread] = g_words[OwnerThread]; row[WorstParticipants] = used;
        row[WorstChunks] = chunks; row[WorstInline] = owner ? owner->inlineChunks : 0;
        row[WorstRecords] = start.records; row[WorstClosed] = after.closed - before.closed;
        row[WorstChildren] = after.children - before.children; row[WorstOpaque] = after.opaque - before.opaque;
        row[WorstUnwinds] = unwinds; row[WorstFull] = after.full - before.full;
        row[WorstClamps] = after.clamps - before.clamps; row[WorstRelinks] = after.relinks - before.relinks;
        row[WorstSticky] = g_parallelWords[ParallelSticky]; row[WorstComputed] = after.computed - before.computed;
        for (U phase = 1; phase < ClockPhaseCount; ++phase) {
            U* out = row + WorstPhases + 3 * (phase - 1);
            out[0] = Microseconds(g_clock.elapsed[phase].wall);
            memcpy(out + 1, &g_clock.elapsed[phase].cycles, sizeof(ULONGLONG));
        }
        _InterlockedIncrement(&g_worstSequence);
    }
    // Count other participants whose longest chunk overlapped the worst
    // chunk by >=10ms. Distinguishes a team-wide stall from a single late lane.
    if (longest && Microseconds(longest->maximum) >= 10000) {
        for (U i = 0; i < used; ++i) {
            const auto& p = *g_owned->participants[i];
            if (&p == longest) continue;
            const LONGLONG begin = (std::max)(p.longestStart, longest->longestStart);
            const LONGLONG end = (std::min)(p.longestStart + p.maximum, longest->longestStart + longest->maximum);
            overlap += end > begin && Microseconds(end - begin) >= 10000;
        }
    }
    if (us > 20000) {
        g_stalls[StallSlowCpuUs] += tickCpu;
        g_stalls[StallSlowFaults] += faults;
        g_stalls[StallSlowGrowth] += growth;
        g_stalls[StallSlowOverlap] += overlap != 0;
    }
    if (!peak) return;
    g_stalls[StallStage] = g_words[Calls];
    g_stalls[StallWallUs] = us;
    g_stalls[StallTickCpuUs] = tickCpu;
    g_stalls[StallPoolUs] = after.phase[3] - before.phase[3];
    g_stalls[StallOwnerUs] = after.phase[7] - before.phase[7];
    g_stalls[StallOwnerCpuUs] = owner ? static_cast<U>(owner->runCpu / 10) : 0;
    g_stalls[StallOwnerThread] = g_words[OwnerThread];
    g_stalls[StallOwnerChunks] = owner ? owner->inlineChunks : 0;
    g_stalls[StallOwnerMaxUs] = owner ? Microseconds(owner->maximum) : 0;
    g_stalls[StallChunkUs] = longest ? Microseconds(longest->maximum) : 0;
    g_stalls[StallChunkThread] = longest ? longest->thread : 0;
    g_stalls[StallChunkIndex] = longest ? longest->longestIndex : 0;
    g_stalls[StallChunks] = chunks;
    g_stalls[StallParticipants] = used;
    g_stalls[StallParticipantCpuUs] = after.cpu - before.cpu;
    g_stalls[StallOverlap] = overlap;
    g_stalls[StallGrowth] = growth;
    g_stalls[StallFaults] = faults;
    g_stalls[StallFaultsValid] = valid;
    g_stalls[StallGridCaptureUs] = capture;
    g_stalls[StallSticky] = g_parallelWords[ParallelSticky];
    g_stalls[StallUnwinds] = unwinds;
    g_stalls[StallUnwindMaxUs] = Microseconds(unwindMax);
    g_stalls[StallLastWorkerUs] = owner && lastWorker && owner->finished > lastWorker ?
        Microseconds(owner->finished - lastWorker) : 0;
}
static void RecordTail(const StageTimes& before, U us, const StallStart& start) {
    const StageTimes after = StageSnapshot();
    for (U i = 0; i < TailPhases; ++i) {
        U* row = g_tail + TailPhaseBase + 3 * i;
        const U elapsed = after.phase[i] - before.phase[i];
        row[0] = (std::max)(row[0], elapsed);
        row[1] += elapsed > 20000;
        if (us > 20000) row[2] += elapsed;
    }
    if (us > 20000) {
        g_tail[TailSlowClamps] += after.clamps - before.clamps;
        g_tail[TailSlowOpaque] += after.opaque - before.opaque;
        g_tail[TailSlowFullGrids] += after.full - before.full;
        g_tail[TailSlowCpuUs] += after.cpu - before.cpu;
    }
    if (!g_binding.no_stall_sampling) RecordStall(start, before, after, us);
}
U __fastcall Stage(void* manager) {
    const U m = Address(manager);
    if (!g_started || g_stage || g_runDepth) {
        if (g_started) ++g_words[ReentryRefusals];
        Call(V(0x531AF0), m);
        return D(m + 0x264) + 4 * D(m + 0x260);
    }
    // Epoch authorization belongs to the runtime's current tick, not the
    // first thread seen in this battle. A quiescent tick-owner handoff must
    // not disable all later serial occurrences on the new owner.
    g_words[OwnerThread] = GetCurrentThreadId();
    g_stage = true;
    ++g_words[Calls];
    const LONGLONG dispatchStart = Now();
    const bool timeOwned = kntwr_attribution::enabled && g_binding.use_owned_services;
    const U namedBefore = timeOwned ? NamedStageUs() : 0;
    const StageTimes tailBefore = timeOwned ? StageSnapshot() : StageTimes{};
    StallStart stall{};
    g_measure = g_binding.use_owned_services && !g_binding.no_stall_sampling;
    if (g_measure) {
        g_clock.gap = {};
        memset(g_clock.elapsed, 0, sizeof(g_clock.elapsed));
        stall.records = D(m + 0x260);
        g_clock.failures = 0;
        g_clock.start = g_clock.edge = ReadStamp();
        stall.dispatches = g_ownedPhase[OwnedPhaseDispatches];
        stall.cpu = ThreadCpu100ns();
        stall.valid = PageFaults(stall.faults);
        MarkPhase(ClockSamples);
    }
    g_gridValid = false; g_gridCommittedReady = false; // publication occurs only after replay
    U entities = 0;
    ReplayRescan rescan{};
    U cursor = D(m + 0x264);
    U end = cursor + 4 * D(m + 0x260);
    __try {
        PrepareOwned(m);
        MarkPhase(ClockFold);
        const LONGLONG replayStart = g_binding.use_owned_services ? Now() : 0;
        const U first = cursor;
        OwnedArena* const split = g_owned && g_owned->valid && !g_parallelWords[ParallelSticky] ?
            g_owned : nullptr;
        U ordinal = 0, opaque = 0, nextOpaque = 0;
        LONGLONG edge = replayStart;
        const U beforeOpaque = g_ownedWords[OwnedFallbackEntities];
        if (split) {
            const U beforeClosed = g_storeWords[StoreTickCommits];
            const bool grouped = !g_binding.no_worker_stores;
            const U pending = grouped ? ScheduleStored(*split, entities, edge) : split->count;
            memset(split->touched, 0, sizeof(split->touched));
            // No native fallback can run in this pass. Both the ordinal and the closed receiver stay live.
            for (U entry = 0; entry < pending; ++entry) {
                const U i = grouped ? split->excluded[entry] : entry;
                const unsigned char state = split->states[i];
                if (state == OwnedCommitted) {
                    if (grouped) {
                        ++g_cwWords[CwAdmitted];
                        CwReplay(*split, split->cwInfo[i]);
                    } else ++entities;
                    continue;
                }
                if (state >= OwnedStored) {
                    FinishStored(*split, i, state >= OwnedStoredRelink);
                    ++entities;
                    continue;
                }
                const U at = first + 4 * i;
                if (CommitOwned(*split, at, i)) ++entities;
                else if (grouped && !g_binding.no_compact_walk) split->excluded[opaque++] = i;
            }
            if (entities == split->count) ordinal = split->count;
            edge = TickPart(TickClosed, g_storeWords[StoreTickCommits] - beforeClosed, edge);
            MarkPhase(ClockClosed);
        }
        for (;;) {
            if (split) {
                const U list = D(m + 0x264), count = D(m + 0x260);
                end = list + 4 * count;
                const U expectedList = rescan.active ? rescan.list : split->list;
                const U expectedCount = rescan.active ? rescan.count : split->count;
                if (!rescan.forwardOnly && (list != expectedList || count != expectedCount ||
                    (ordinal < count && D(list + ordinal * 4) != (rescan.active ?
                        rescan.At(*split, ordinal).expected : split->worklist[ordinal])))) {
                    rescan.Restart(*split, ordinal, list, count);
                    ordinal = 0;
                }
                if (ordinal >= count) break;
                if (opaque && !rescan.active) {
                    // Only committed ordinals lie between pending callbacks. A callback
                    // can replace any list entry, so compare that entire run before
                    // skipping it. A mismatch enters the ordinary incarnation rescan.
                    const U until = nextOpaque == opaque ? count : split->excluded[nextOpaque++];
                    if (!SameWords(P(list + 4 * ordinal), split->worklist + ordinal, until - ordinal + (until != count))) {
                        ++g_steady[CompactRescans];
                        rescan.Restart(*split, ordinal, list, count);
                        ordinal = 0;
                        continue;
                    }
                    g_steady[CompactSkipped] += until - ordinal;
                    ordinal = until;
                    if (ordinal == count) break;
                }
                cursor = list + 4 * ordinal;
                if (rescan.active) {
                    ++g_words[ListRescanRecords];
                    const U a = D(cursor), serial = D(a + 0x2C);
                    if (rescan.Consume(*split, a, serial)) { ++ordinal; continue; }
                    if (!rescan.forwardOnly) rescan.Remember(*split, a, serial);
                } else {
                    // A committed ordinal has passed: same-address replacements there first step next tick.
                    if (split->states[ordinal] == OwnedCommitted) { ++ordinal; continue; }
                    OwnedSlot& slot = split->slots[ordinal];
                    slot.inputPredicate = D(D(cursor) + 0x2C); // retain the visited incarnation across a callback
                }
                ++ordinal;
            } else {
                if (cursor == end) break;
                if (g_owned && !g_parallelWords[ParallelSticky] && !g_owned->valid && B(D(cursor) + 0x30) == 1)
                    ++g_ownedWords[g_owned->failureReason];
                const U parallel = g_binding.use_owned_services ? 0 : ParallelRun(m, cursor, end);
                if (parallel) {
                    entities += parallel; cursor += parallel * 4;
                    end = D(m + 0x264) + 4 * D(m + 0x260);
                    continue;
                }
            }
            const U a = D(cursor);
            g_stageEntity = a; g_stageOrdinal = (cursor - D(m + 0x264)) / 4;
            if (B(a + 0x30) == 1) {
                ++entities;
                if (split) ++g_ownedDetails[OwnedDetailFinalPassRecords];
                const U reason = CountEntity(a);
                const bool selector = Candidate(D(a));
                if (g_binding.use_parallel) {
                    ++g_parallelWords[ParallelOwnerEntities];
                    const U needs = g_binding.use_owned_services ? 0 : WorkerReason(a);
                    if (needs) ++g_parallelWords[needs];
                    if (needs == ParallelNeedsEnv) {
                        ++g_parallelWords[ParallelNeedsSweep]; ++g_parallelWords[ParallelNeedsResolve];
                    }
                    if (g_parallelWords[ParallelSticky]) ++g_parallelWords[ParallelNativeFallbacks];
                    if (g_binding.use_owned_services) ++g_ownedWords[OwnedFallbackEntities];
                }
                const bool timed = kntwr_attribution::enabled && !g_quiet;
                const LONGLONG start = timed ? Now() : 0;
                const bool sampleFallback = timed && g_binding.use_owned_services && !(++g_ownedFallbackSeq & 15);
                const LONGLONG fallbackStart = sampleFallback ? Now() : 0;
                LONGLONG elapsed = 0;
                if (!reason && g_binding.use_clone && !g_parallelWords[ParallelSticky]) {
                    ++g_words[Cloned];
                    ++g_runDepth;
                    ResetServiceTrace();
                    const U frameBase = g_serviceDepth;
                    __try { Call(D(a) == V(0x132BA04) ? g_binding.class_wrap_clone : g_binding.selector_clone, a); }
                    __finally {
                        if (timed) {
                            elapsed = Now() - start;
                            RecordCloneTime(elapsed);
                        }
                        AbandonServiceFrames(frameBase);
                        FinishServices();
                        --g_runDepth;
                    }
                } else {
                    ++g_words[Native];
                    Call(D(D(a) + 0x10), a);
                    if (timed) elapsed = Now() - start;
                }
                if (sampleFallback) {
                    g_replayFallbackTicks += Now() - fallbackStart;
                    g_ownedPhase[OwnedPhaseReplayFallbackEstUs] = Microseconds(g_replayFallbackTicks * 16);
                }
                if (timed) {
                    const U us = Microseconds(elapsed);
                    const U sum = reason ? RejectedUs : AdmittedUs;
                    g_words[sum] += us;
                    Max(sum + 1, us);
                }
                // Selector tests A3 AFTER integrating; the pre-call value can
                // differ at map bounds. No staging callback is replayed here.
                const bool stillHere = g_stageOrdinal < D(m + 0x260) && D(D(m + 0x264) + 4 * g_stageOrdinal) == a;
                if (selector && stillHere && B(a + 0xA3) == 0) ++g_words[Staging];
                if (split && !stillHere && !rescan.forwardOnly) {
                    rescan.Restart(*split, ordinal, D(m + 0x264), D(m + 0x260));
                    ordinal = 0;
                }
            } else ++g_words[Filtered];
            if (split) continue;
            // Exact 531AF0 semantics: keep the absolute cursor; reload BOTH
            // list base and count after each occurrence (including filtered).
            cursor += 4;
            end = D(m + 0x264) + 4 * D(m + 0x260);
        }
        if (g_binding.use_owned_services) {
            const LONGLONG replayEnd = TickPart(split ? TickOpaque : TickMixed,
                split ? g_ownedWords[OwnedFallbackEntities] - beforeOpaque : entities, edge);
            const LONGLONG replayTicks = replayEnd - replayStart;
            const U replayUs = Microseconds(replayTicks);
            g_storeWords[StoreTickUs] += replayUs;
            g_ownedWords[OwnedReplayUs] += replayUs;
            g_ownedPhase[OwnedPhaseReplayLoopUs] += replayUs;
            g_parallelWords[ParallelReplayUs] += replayUs;
        }
        MarkPhase(ClockOpaque);
        if (g_binding.use_grid) CaptureGrid(manager); // one end-of-site-13 publication for following collision
        MarkPhase(ClockPublish);
    } __finally {
        if (rescan.extra) free(rescan.extra);
        const U us = Microseconds(Now() - dispatchStart);
        if (g_measure) FinishClock(us);
        if (g_binding.use_owned_services) {
            g_tickPass[TickStage] += entities;
            ++g_tickPass[TickOther];
            if (timeOwned) {
                const U named = NamedStageUs() - namedBefore;
                g_tickPass[TickStageUs] += us;
                if (us > named) g_tickPass[TickOtherUs] += us - named;
                RecordTail(tailBefore, us, stall);
            }
        }
        g_words[DispatchUs] += us;
        Max(DispatchMaxUs, us);
        Max(MaxEntities, entities);
        g_stage = false;
        g_stagingActive = false;
        g_stageEntity = g_stageOrdinal = 0;
        g_parallelInFlight = 0;
        if (g_owned) g_owned->valid = false;
    }
    return end;
}
void Sample(U words[WordCount]) { memcpy(words, g_words, sizeof(g_words)); }
void SampleGates(U words[GateWordCount]) { memcpy(words, g_gateWords, sizeof(g_gateWords)); }
void SampleGrid(U words[GridWordCount]) { memcpy(words, g_gridWords, sizeof(g_gridWords)); }
void SampleGridV2(U words[GridV2WordCount]) { memcpy(words, g_gridV2Words, sizeof(g_gridV2Words)); }
void SampleGridBuild(U words[GridBuildWordCount]) {
    memcpy(words, g_gridBuildWords, sizeof(g_gridBuildWords));
    for (U phase = 0; phase < 4; ++phase) words[GridBuildRegistryUs + phase] = Microseconds(g_gridBuildTicks[phase]);
}
#ifdef KNTWR_LOCO_ORACLE
void DebugGrid(long long* out) { for (int i = 0; i < 8; ++i) { out[i] = g_dbg[i]; g_dbg[i] = 0; } }
#endif
void SampleParallel(U words[ParallelWordCount]) { memcpy(words, g_parallelWords, sizeof(g_parallelWords)); }
void SampleClassWrapper(U words[CwWordCount]) { memcpy(words, g_cwWords, sizeof(g_cwWords)); }
void SampleOwned(U words[OwnedWordCount]) { memcpy(words, g_ownedWords, sizeof(g_ownedWords)); }
void SampleOwnedDetails(U words[OwnedDetailWordCount]) { memcpy(words, g_ownedDetails, sizeof(g_ownedDetails)); }
void SampleOwnedPhase(U words[OwnedPhaseWordCount], U stores[StoreWordCount], U tick[TickPassWordCount], U fusion[FusionWordCount],
                      U repeat[RepeatWordCount], U gridMap[GridMapWordCount]) {
    memcpy(words, g_ownedPhase, sizeof(g_ownedPhase));
    if (stores) memcpy(stores, g_storeWords, sizeof(g_storeWords));
    if (tick) memcpy(tick, g_tickPass, sizeof(g_tickPass));
    if (fusion) memcpy(fusion, g_fusion, sizeof(g_fusion));
    if (repeat) memcpy(repeat, g_repeat, sizeof(g_repeat));
    if (gridMap) memcpy(gridMap, g_gridMap, sizeof(g_gridMap));
}
void SampleOwnedLoad(U words[OwnedLoadWordCount]) { memcpy(words, g_ownedLoad, sizeof(g_ownedLoad)); }
void SampleTail(U words[TailWordCount]) { memcpy(words, g_tail, sizeof(g_tail)); }
void SampleSteady(U words[SteadyWordCount]) { memcpy(words, g_steady, sizeof(g_steady)); }
void SampleGround(U words[GroundWordCount]) { memcpy(words, g_ground, sizeof(g_ground)); }
void SampleMotion(U words[MotionWordCount]) { memcpy(words, g_motion, sizeof(g_motion)); }
void SampleStream(U words[StreamWordCount]) { memcpy(words, g_stream, sizeof(g_stream)); }
 void SampleStalls(U words[StallWordCount]) { memcpy(words, g_stalls, sizeof(g_stalls)); }
void SampleClocks(U words[ClockWordCount]) {
    for (;;) {
        const LONG sequence = g_clockSequence;
        if (sequence & 1) continue;
        _ReadWriteBarrier();
        memcpy(words, g_clockSnapshot, sizeof(g_clockSnapshot));
        _ReadWriteBarrier();
        if (sequence == g_clockSequence) return;
    }
}
void SampleWorst(U words[WorstWordCount]) {
    for (;;) {
        const LONG sequence = g_worstSequence;
        if (sequence & 1) continue;
        _ReadWriteBarrier();
        memcpy(words, g_worst, sizeof(g_worst));
        _ReadWriteBarrier();
        if (sequence == g_worstSequence) return;
    }
}
U StorageBytes() { return g_storageBytes; }
void SampleStorage(U words[StorageWordCount]) { memcpy(words, g_storageWords, sizeof(g_storageWords)); }
void SampleCatalogStorage(U words[CatalogStorageWordCount]) { memcpy(words, g_catalogStorage, sizeof(g_catalogStorage)); }
U EstimateActivationBytes(const kntwr_workload::Capacity& capacity) {
    if (!g_started || !ValidCapacity(capacity)) return 0xFFFFFFFFu;
    unsigned long long total = 0;
    if (g_binding.use_grid && !g_grid) {
        GridStore plan = {};
        const U chunks = GridChunkCount();
        total += (CarveGrid(capacity, chunks, plan, nullptr, g_binding.grid_incremental) + 4095) & ~4095ull;
    }
    if (g_owned && !g_owned->activated) {
        total += static_cast<unsigned long long>(capacity.primary) * (sizeof(OwnedSlot) + sizeof(U) + 1);
        if (g_cwMode) total += ((capacity.primary + 3ull) & ~3ull) - capacity.primary +
            static_cast<unsigned long long>(capacity.primary) * kCwBytesPerOrdinal;
        for (U i = 0; i < g_owned->participantsCount; ++i)
            if (g_owned->participants[i] && !g_owned->participants[i]->ctx) total += sizeof(OwnedContexts);
    }
    return total >= 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<U>(total);
}
bool CaptureGrid(void* manager) {
    if (!g_started || !g_binding.use_grid) return false;
    g_gridValid = false;
    bool captured = false;
    __try { captured = g_grid && CaptureGridImpl(Address(manager)); }
    __except(EXCEPTION_EXECUTE_HANDLER) { ++g_gridWords[GridFaults]; ++g_gridV2Words[GridV2Faults]; }
    if (!captured) { ++g_gridWords[GridRefusals]; ++g_gridV2Words[GridV2Refusals]; }
    g_gridValid = captured;
    return captured;
}
const GridView* ReadGrid() { return g_started && g_gridValid ? &g_gridView : nullptr; }
const GridView* ReadGridForCollision(void* manager) {
    const GridView* view = ReadGrid();
    // Collision site 5 precedes movement site 13 on the first generation tick. Import the
    // real registry once, before any movement stage; stale or refused views are never retried
    // here every tick (the collision guard supplies the independent safe fallback).
    if (!view && !g_stage && g_grid && !g_gridWords[GridCaptures] && !g_gridWords[GridRefusals]) {
        CaptureGrid(manager); view = ReadGrid();
    }
    if (!view || g_stage || view->manager != Address(manager)) return nullptr;
    __try {
        const U m = Address(manager), root = D(m), model = root ? D(root + 8) : 0;
        if (model != view->model || D(model + 0xA4) != view->grid ||
            D(m + 0x24C) != view->primary_count || D(m + 0x278) != view->secondary_count ||
            D(m + 0x250) != view->primary_registry || D(m + 0x27C) != view->secondary_registry) return nullptr;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
    // The collision adapter additionally checks every identity and live geometry
    // before any solver writes; later reads never rebuild an existing publication.
    return view;
}
void SampleServices(U words[ServiceWordCount]) {
    TimingTotals totals;
    for (;;) {
        const LONG before = _InterlockedCompareExchange(&g_timingSequence, 0, 0);
        if (before & 1) { YieldProcessor(); continue; }
        memcpy(&totals, &g_timingTotals, sizeof(totals));
        memcpy(words, g_timingWords, sizeof(g_timingWords));
        if (_InterlockedCompareExchange(&g_timingSequence, 0, 0) == before) break;
    }
    if (!words[TimingEnabled] || g_frequency.QuadPart <= 0) return;
    const auto frequency = static_cast<unsigned long long>(g_frequency.QuadPart);
    const auto us = [frequency](unsigned long long ticks) {
        return static_cast<U>((ticks / frequency) * 1000000ull + ((ticks % frequency) * 1000000ull) / frequency);
    };
    words[TimingCloneWallUs] = us(totals.cloneWall);
    words[TimingUnionUs] = us(totals.serviceUnion);
    // Compare raw totals before wrapping the public cumulative u32 words.
    words[TimingOutsideUs] = totals.cloneWall >= totals.serviceUnion
        ? words[TimingCloneWallUs] - words[TimingUnionUs] : 0;
    for (U i = 0; i < ServiceCount; ++i) {
        words[TimingServiceUs + i] = us(totals.service[i]);
        words[TimingServiceMaxUs + i] = us(totals.maximum[i]);
    }
}
#ifdef KNTWR_LOCO_ORACLE
U SetServiceTargetForTest(Service service, U address) {
    if (service >= ServiceCount || !address || g_runDepth || g_serviceDepth) return 0;
    const U old = g_serviceTargets[service];
    g_serviceTargets[service] = address;
    return old;
}
OwnedLayoutForTest OwnedLayout() {
    return {static_cast<U>(sizeof(OwnedSlot)), kGuardBytes, kOutputBytes, kWrapperBytes,
        static_cast<U>(kGuardSpanCount), static_cast<U>(kOutputSpanCount), static_cast<U>(kWrapperSpanCount), static_cast<U>(kAlwaysWrittenCount),
        kGuardSpans, kOutputSpans, kWrapperSpans, kAlwaysWritten};
}
OwnedServiceObserverForTest SetOwnedServiceObserverForTest(OwnedServiceObserverForTest observer) {
    if (g_stage || g_runDepth || g_parallelInFlight) return g_ownedObserver;
    const auto previous = g_ownedObserver; g_ownedObserver = observer; return previous;
}
#endif
} // namespace kntwr_loco
