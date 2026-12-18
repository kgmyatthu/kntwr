#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "native_soldier_tail.h"
#include "native_brain_hot_helpers.h"
#include "native_move_guard.h"
#include "../collision/native_query_identity.h"
#include "../worker/native_worker_dispatch.h"
#include "../worker/kntwr_pool_census.h"
#include <array>
#include <cmath>
#include <bit>
#include <intrin.h>
#include <vector>
#include "kntwr_runtime.h"

#pragma fenv_access(on)
extern "C" void __stdcall ntw_pool_dispatch(uint32_t, uint32_t, uint32_t, void*);

namespace kntwr_soldier_tail {
namespace {
using U = uint32_t;
using B = uint8_t;
inline U& D(U p) { return *reinterpret_cast<U*>(p); }
inline B& Byte(U p) { return *reinterpret_cast<B*>(p); }
namespace g = kntwr_brain_hot_helpers::guard;
using Step = void(__thiscall*)(U);
static_assert(sizeof(void*) == 4);
constexpr U Chunk = 256;
// 126DF40: 0 = cold, -1 = constructing. 126DEF6 publishes a completed
// negative epoch. A lagging thread's CRT epoch would only force the slow
// header to refresh its TLS; it must not select the native vs private RNG.
// Freeze these decisions before dispatch, including for ordered callbacks.
struct StaticGuards {
    bool combat, grid, lookup, roster, fire, radial[2], impulse[2];
} stageGuards;
StaticGuards CaptureGuards(U delta) {
    const auto ready = [delta](U va) { return *reinterpret_cast<const volatile LONG*>(delta + va) < -1; };
    const bool radial = ready(0x14dec88);
    return {ready(0x14def78) && ready(0x14def7c), ready(0x14dec9c) && ready(0x14dec74),
            ready(0x14d0a7c), ready(0x14a3e74), ready(0x14decb0),
            {radial && ready(0x14df040), radial && ready(0x14defb0)},
            {ready(0x14df0b8), ready(0x14df028)}};
}
enum Mode : U { Stock, TwoPhase };
struct ModeTotals { uint64_t stages, stage, admitted, phaseA, duplicateCheck, phaseB, phaseC; };
static_assert(sizeof(ModeTotals) == KNTWR_SOLDIER_TAIL_MODE_WORDS * sizeof(U));
SRWLOCK lock = SRWLOCK_INIT;
ModeTotals modes[2];
using Batch = uint64_t[KNTWR_BATCH_COUNT];
Batch stageBatch, totals[2];
using Compact = uint64_t[KNTWR_COMPACT_COUNT];
Compact stageCompact, compactTotals;
using Paths = uint64_t[KNTWR_PATH_COUNT];
Paths stagePaths, pathTotals[2];
uint64_t linkTotals[2];
using Burst = U[KNTWR_BURST_COUNT];
Burst stageBurst;
uint64_t burstTotals[2][KNTWR_BURST_COUNT];
struct Worst {
    uint64_t duration;
    U data[KNTWR_SOLDIER_WORST_STRIDE];
};
Worst worst[KNTWR_SOLDIER_WORST_ROWS];
uint64_t frequency;
struct Participants {
    U count, ids[NTW_POOL_MAX_WORKERS + 1];
    void Add(U id) {
        for (U i = 0; i < count; ++i) if (ids[i] == id) return;
        ids[count++] = id;
    }
};
void MergePaths(Paths& into, const Paths& from) {
    for (U k = 0; k < KNTWR_PATH_COUNT; ++k) {
        if (k < KNTWR_PATH_target_va) into[k] += from[k];
        else if (from[k]) into[k] = from[k];
    }
}
bool IsTable(U field) {
    return field == KNTWR_COMPACT_node_va || field == KNTWR_COMPACT_queue_va || field == KNTWR_COMPACT_watcher_va ||
           field == KNTWR_COMPACT_predicate_va || field == KNTWR_COMPACT_provider_va;
}
namespace guard = kntwr_move_guard;
static_assert(KNTWR_TAIL_watcher_begin_1348ea4 == KNTWR_SOLDIER_TAIL_BASE_REASONS);
struct Visit {
    U cell, link, serial, other, identity, reverseOwner;
    B duplicate : 1, unitless : 1, group : 1, unmounted : 1, nearPair : 1;
    B obstruction;
    // Low byte: visit offset. Upper bits: ordered forward/reverse effects.
    uint16_t action;
    B dependency;
};
struct Approach {
    U target, serial;
    float x, z, endX, endZ;
    float distance, speed;
    B distant, destination, blocked, clear;
    B left, right, closeLeft, closeRight;
    U regionId;
    bool resolved, reachable;
};
struct RosterRank {
    U best, index, serial, score, admitted;
    float distance;
};
struct RosterChoice : RosterRank {
    U unit, count, members, last, bounds;
};
enum class Lane : B { Hold, Turn, Back, Side, Request, Strike, TurnClip, Stop };
struct Acquisition {
    U previous, region, action;
    Lane lane;
    bool resetLatch, engage, roster, failedSearch, complete;
    uint16_t heading;
    float x, z;
    LONG unchanged;
};
struct MeleeCounts {
#define MELEE_FIELD(name) U name;
    KNTWR_SOLDIER_MELEE_FIELDS(MELEE_FIELD)
#undef MELEE_FIELD
};
MeleeCounts stageMelee;
uint64_t meleeTotals[sizeof(MeleeCounts)/sizeof(U)];
struct Search {
    U actor, identity, unit, mode, elapsed, route, team, mask, grid, first, end, contacts, best;
    float distance;
    bool full, expand, installing, clearTracker, groups, queryOnly, opaque, rider, lost, fromWatcher;
    U transition;
    B order, slot;
    bool queued;
    U bestGroup, memberIndex, memberSerial;
    Acquisition acquired;
    U refusal, facingUnit, orderedReason;
    uint16_t facing;
    Approach approach;
    RosterChoice roster;
    U checks, owner, actions, prior, folded, ordinal;
    mutable U covered;
    uint64_t gridTicks, expansionTicks, reachTicks;
};
struct ContactKey { U owner, serial; };
struct PriorContact { ContactKey key; U ordinal; };
constexpr U Forward = 256, Reverse = 512, MarkOnly = 1024;
struct Begin {
    U watcher, unit, order, radius, scale, heading, request[16];
    U reuse, polygon, lastId, previous[16];
    U fresh, old;
    B slot;
    bool used, installing, recycled, extended, boundary, change, forced, differentPolygon, descriptor, disarm;
    bool quiet, clearsTerrain;
};
struct Ray {
    U kind;
    float from[3], to[3];
};
struct RayHit { U link; float xyz[3], fraction; U object, flags; };
static_assert(sizeof(RayHit) == 28);
// Keep a watcher replacement from interpreting a shot as a melee search.
constexpr U FireIndex = 0x8000;
struct Rays {
    struct Cell { U x, z; };
    std::vector<Cell> raster;
    std::vector<RayHit> hits;
    U candidates;
};
enum class FireGate : B { Ray, Wait, Reload, Turn, Finish };
struct Fire {
    Ray ray;
    U actor, watcher, first, end, state;
    const Rays* rays;
    // A cache entry is not a hit. 63D2F6 retests the old capsule on a
    // changed ray; on a miss 63D22D clears the link before the full query.
    U cached, blocker;
    bool same, refresh;
    FireGate gate;
    uint16_t heading, bearing;
    float point[3];
};
struct Mark { U stage, serial, watcher; };
std::vector<Mark> lastLinked;
using Linked = uint64_t[KNTWR_LINKED_COUNT];
Linked linked[3]; // all, heavy, last
U stageId;
struct WorkerTotals { uint64_t uses, fallbacks, hits, rebuilds; };
WorkerTotals workerTotals, publishedWorkers;
// A worker owns a complete tracker, including its native dirty list,
// full-serial bank and engagement vector. References use the same partition.
struct Effect {
    U actor, other, serial;
    Search* source; // null for a signed reference delta
    bool nearPair;
};
struct EffectGroup {
    U owner;
    kntwr_query_identity::Bank* bank;
    EffectGroup* next;
    EffectGroup* tail;
    U resume, contacts, pairs, changes, thread;
    std::vector<Effect> effects;
};
struct Nearby {
    struct Span { U cell, first, end; };
    // Spans borrow the chunk's existing Visit rows. Only cache a complete
    // cell, never one whose links were deduplicated against earlier cells.
    U grid, count, cells[64], first, end, hits, misses;
    Span spans[64];
};
struct RosterMember {
    U actor, index;
    float x, y, z, cost;
};
struct PackedRoster {
    U key;
    std::vector<RosterMember> live;
};
struct Shove {
    U first, end, hits, contacts;
    U direction[3];
    bool executed, response;
};
struct Late {
#define FIELD(name) U name;
    KNTWR_SOLDIER_LATE_FIELDS(FIELD)
#undef FIELD
};
struct Sample { uint64_t count, ticks; };
struct alignas(64) ChunkResult {
    uint64_t ticks[2];
    U counts[KNTWR_TAIL_REASON_COUNT];
    Sample costs[KNTWR_GATE_COUNT-KNTWR_GATE_a_guard];
    Compact compact;
    Paths paths;
    Burst burst;
    U thread[2];
    U releaseCount, serialCount;
    std::vector<U> disarmed;
    B serialSlots[Chunk];
    U candidates, newCount, leaves, reissues, adjusted, repeated, sameWatcher, retired;
    // Reissue: prepared begin index. Other leaves: worker receipt field.
    B slot[Chunk];
    U refused[KNTWR_COMMIT_leaf_refused_overlap - KNTWR_COMMIT_leaf_refused_control + 1];
    U detail[KNTWR_COMMIT_node_timed - KNTWR_COMMIT_reissue_prefix + 1];
    U& Detail(U field) { return detail[field - KNTWR_COMMIT_reissue_prefix]; }
    // The alias pass consumes newSlots before phase B can emit a rider.
    union { B newSlots[Chunk]; B riderSlots[Chunk]; };
    B leafSlots[Chunk];
    U riders;
    std::vector<U> facing;
    struct Weights { U target, count, pairs[22]; };
    std::vector<Weights> weights;
    std::vector<Search> searches;
    std::vector<Begin> begins;
    std::vector<B> requests;
    struct { U head, tail, count, reused, recycled, lastId; } links;
    struct Formation { U unit, count; };
    std::vector<Formation> formations;
    std::vector<Fire> fire;
    Rays rays;
    U freshRays;
    std::vector<U> expandedMembers;
    struct Pair { U a, target; };
    std::vector<Pair> pairs;
    std::vector<Visit> visits;
    Nearby nearby;
    PackedRoster roster;
    U rosterRows, deferred, scoreFirst, moves, moveCandidates, fireTerminals, fireFallbacks;
    std::vector<Shove> shoves;
    std::vector<U> shoveNeighbors[2];
    MeleeCounts melee;
    Late late;
    U owners, expanded, region, folded, blocked, contactCount, visited, groupSearches, attacks, recovered;
    U secondary, routes;
    std::vector<EffectGroup> groups;
    std::vector<uint16_t> touched;
    std::vector<U> neighbors;
    U touchedCount, neighborCount, rosterCount, rosterMembers, rosterLast, turnClips, mountedQueries;
    bool opaque;
    void Detach(U a, B offset) {
        releases[releaseCount++] = {D(a + 0x39c), D(a + 0x3c8), offset, B(D(a + 0x3bc))};
        D(a + 0x39c) = D(a + 0x3bc) = D(a + 0x3c8) = 0;
    }
    EffectGroup& GroupFor(U owner) {
        U i = 0;
        while (i < owners && groups[i].owner != owner) ++i;
        if (i == owners) {
            if (i == groups.size()) groups.emplace_back();
            groups[i].owner = owner;
            groups[i].effects.clear();
            ++owners;
        }
        return groups[i];
    }
    struct Release { U request, overflow; B slot, subjects; } releases[Chunk];
};
static_assert(Chunk <= 256);
std::vector<ChunkResult> byChunk;
uint64_t rejected[KNTWR_TAIL_REASON_COUNT];
bool orderedTiming;
Sample gateTotals[4][KNTWR_GATE_COUNT];
Sample detailTotals[4][KNTWR_DETAIL_COUNT];
U selected[KNTWR_SOLDIER_SELECTED_ROWS][KNTWR_SOLDIER_SELECTED_STRIDE];
U requestedTicks[KNTWR_SOLDIER_SELECTED_ROWS], requestedCount, selectedCount;
enum : U { NoActive=1, NoAttack=2, NoFormation=4, NoLost=8 };
U disabled;
Sample orderedTotals[4][KNTWR_ORDERED_COUNT];
struct Recovery { U lostUses, lostFallbacks, releaseUses, releaseFallbacks; };
Recovery recovery[4];
using Samples = Sample[KNTWR_TAIL_REASON_COUNT];
struct StageWork {
    U tick, reissues, retained, refreshed, stale, roster, turnClips, mountedQueries, spilled, links;
    uint64_t volleyTicks;
    uint64_t pursuit, shove, firing, orders;
    Late late;
    Participants a, b, effects;
    Sample serial[KNTWR_TAIL_REASON_COUNT + 1]; // last: overlap, append or replacement
    Sample ordered[KNTWR_ORDERED_COUNT];
    Sample gates[KNTWR_GATE_COUNT];
    Sample detail[KNTWR_DETAIL_COUNT];
    Recovery recovery;
} work;

// Same inclusive tick ranges as the 1500-tick battle reports. Unlike the
// top rows, these include every stage. Fire time is part of watcher_begin.
uint64_t windows[4][KNTWR_WINDOW_COUNT];
void RecordWindow(const ModeTotals& row) {
    const U window = work.tick < 1002 ? 0 : work.tick < 2502 ? 1 : work.tick < 4002 ? 2 : 3;
    auto& totalsRow = windows[window];
    recovery[window].lostUses += work.recovery.lostUses;
    recovery[window].lostFallbacks += work.recovery.lostFallbacks;
    recovery[window].releaseUses += work.recovery.releaseUses;
    recovery[window].releaseFallbacks += work.recovery.releaseFallbacks;
    for (U i=0;i<KNTWR_GATE_COUNT;++i) {
        gateTotals[window][i].count += work.gates[i].count;
        gateTotals[window][i].ticks += work.gates[i].ticks;
    }
    for (U i=0; i<KNTWR_DETAIL_COUNT; ++i) {
        detailTotals[window][i].count += work.detail[i].count;
        detailTotals[window][i].ticks += work.detail[i].ticks;
    }
    for (U i = orderedTiming ? 0u : U(KNTWR_ORDERED_active_uses); i < KNTWR_ORDERED_COUNT; ++i) {
        orderedTotals[window][i].count += work.ordered[i].count;
        orderedTotals[window][i].ticks += work.ordered[i].ticks;
    }
    const auto us = [](uint64_t q) { return q * 1000000 / frequency; };
    const auto& melee = work.serial[KNTWR_TAIL_node_1333e3c];
    const auto& watcher = work.serial[KNTWR_TAIL_watcher_begin];
    const uint64_t fields[]{1, us(row.stage), us(row.phaseA), us(row.duplicateCheck), us(row.phaseB), us(row.phaseC),
        us(stageBatch[KNTWR_BATCH_publish_us]), us(stageBatch[KNTWR_BATCH_walk_us]), us(stageBatch[KNTWR_BATCH_callback_us]),
        stageMelee.uses, melee.count, us(melee.ticks), work.roster, work.turnClips, work.mountedQueries,
        watcher.count, us(watcher.ticks), stagePaths[KNTWR_PATH_watch_fire], us(stagePaths[KNTWR_PATH_watch_fire_us]),
        stageBurst[KNTWR_BURST_fire_uses], stageBurst[KNTWR_BURST_fire_fallbacks],
        work.retained, work.refreshed, work.stale, work.spilled, us(work.volleyTicks),
        us(work.serial[KNTWR_TAIL_node_other].ticks), us(work.serial[KNTWR_TAIL_driver_secondary].ticks),
        us(work.serial[KNTWR_TAIL_foreign_group].ticks), us(work.pursuit), us(work.shove), us(work.firing), us(work.orders),
#define FIELD(name) work.late.name,
        KNTWR_SOLDIER_LATE_FIELDS(FIELD)
#undef FIELD
    };
    static_assert(std::size(fields) == KNTWR_WINDOW_COUNT);
    for (U i = 0; i < std::size(fields); ++i) totalsRow[i] += fields[i];
}

void WriteStage(const ModeTotals& row, U* dest) {
    const auto us = [](uint64_t q) { return U(q * 1000000 / frequency); };
    const auto& other = work.serial[KNTWR_TAIL_REASON_COUNT];
    const U fields[]{work.tick, stageId, us(row.stage), us(row.phaseA), us(row.duplicateCheck), us(row.phaseB),
        us(row.phaseC), us(stageBatch[KNTWR_BATCH_publish_us]), us(stageBatch[KNTWR_BATCH_walk_us]),
        us(stageBatch[KNTWR_BATCH_callback_us]), us(stageBatch[KNTWR_BATCH_cleanup_us]),
        work.a.count, work.b.count, work.effects.count, U(row.admitted), U(stageBatch[KNTWR_BATCH_serial]),
        work.reissues, stageMelee.uses, U(stagePaths[KNTWR_PATH_reuse]), U(stagePaths[KNTWR_PATH_prefix]),
        U(stagePaths[KNTWR_PATH_watch_fire]), us(stagePaths[KNTWR_PATH_watch_fire_us]), U(other.count), us(other.ticks)};
    static_assert(std::size(fields) == KNTWR_WORST_COUNT);
    for (U v : fields) *dest++ = v;
    for (U k = 0; k < KNTWR_TAIL_REASON_COUNT; ++k) {
        *dest++ = U(work.serial[k].count);
        *dest++ = us(work.serial[k].ticks);
    }
    std::memcpy(dest, stageBurst, sizeof(stageBurst));
}
void RecordWorst(const ModeTotals& row) {
    for (U i=0; i<requestedCount; ++i) if (requestedTicks[i]==work.tick) {
        requestedTicks[i]=requestedTicks[--requestedCount];
        U* dest=selected[selectedCount++];
        WriteStage(row,dest);
        dest+=KNTWR_SOLDIER_WORST_STRIDE;
        const auto append=[&](const auto& samples) {
            for (const auto& s : samples) {
                *dest++=U(s.count);
                *dest++=U(s.ticks*1000000/frequency);
            }
        };
        append(work.gates);
        append(work.ordered);
        append(work.detail);
        break;
    }
    if (row.stage <= worst[std::size(worst)-1].duration) return;
    U i = U(std::size(worst)-1);
    while (i && row.stage > worst[i-1].duration) {
        worst[i] = worst[i-1];
        --i;
    }
    worst[i].duration = row.stage;
    WriteStage(row,worst[i].data);
}
struct {
    uint64_t stages, admitted, phaseC, rejected[KNTWR_TAIL_REASON_COUNT];
    Samples serial, lightSerial;
} heavy;
static_assert(KNTWR_TAIL_watcher_begin_13493b8_allocate == KNTWR_SOLDIER_HEAVY_REASONS);
static_assert(sizeof(heavy) + sizeof(rejected) + sizeof(WorkerTotals) ==
              (KNTWR_SOLDIER_HEAVY_WORDS + KNTWR_SOLDIER_LINKED_BASE + 2*KNTWR_SOLDIER_TAIL_BASE_REASONS) * sizeof(U));
uint64_t heavyThreshold;

U Group(const guard::Result& result, U a, U delta) {
    using R = guard::Reason;
    switch (result.reason) {
    case R::ForeignEntry:
        switch (g::Load<U>(g::Load<U>(a), 0xc) - delta) {
        case 0x5fceb0: return KNTWR_TAIL_foreign_mounted;
        case 0x6f4660: return KNTWR_TAIL_foreign_group;
        default: return KNTWR_TAIL_foreign_entry;
        }
    case R::ForeignSlot: case R::UnknownKind: case R::Type6: return KNTWR_TAIL_foreign_slot;
    case R::WrongNode:
        if (result.flags & guard::IdleDraw) return KNTWR_TAIL_idle_rng;
        switch (g::Load<U>(a, 0x22c) - delta) {
        case 0x1348b44: return KNTWR_TAIL_node_move;
        case 0x133405c: return KNTWR_TAIL_node_idle;
        case 0x1347270: return KNTWR_TAIL_node_1347270;
        case 0x1333e3c: return KNTWR_TAIL_node_1333e3c;
        default: return KNTWR_TAIL_node_other;
        }
    case R::Inactive: return KNTWR_TAIL_inactive;
    case R::ForeignAttachment: return KNTWR_TAIL_foreign_attachment;
    case R::WrongRoute: return KNTWR_TAIL_wrong_route;
    case R::Phase: return KNTWR_TAIL_driver_phase;
    case R::Driver:
        if (result.flags & guard::DriverOwner) return KNTWR_TAIL_driver_owner;
        if (result.flags & guard::DriverFrame) return KNTWR_TAIL_driver_frame;
        if (result.flags & guard::DriverSecondary) return KNTWR_TAIL_driver_secondary;
        return KNTWR_TAIL_driver_setup;
    case R::Watcher:
        if (g::Load<U>(a, 0x224) || g::Load<B>(a, 0x35c) || g::Load<B>(a, 0x2e4)) return KNTWR_TAIL_watcher;
        if (result.flags & guard::BeginReceiver) return KNTWR_TAIL_watcher_begin_foreign_call;
        if (result.flags & guard::BeginNode) return KNTWR_TAIL_watcher_begin_old_node;
        if (result.flags & guard::BeginOrder) return KNTWR_TAIL_watcher_begin_stop_order;
        if (result.flags & guard::BeginSubjects) return KNTWR_TAIL_watcher_begin_stop_subjects;
        if (result.flags & guard::BeginController) return KNTWR_TAIL_watcher_begin_stop_controller;
        switch (g::Load<U>(a, 0x2d4) - delta) {
        case 0x1348e5c: // 7FF3D0 queries the foreign target's virtual position.
            return !g::Load<B>(a, 0x300) ? KNTWR_TAIL_watcher_begin_foreign_call : KNTWR_TAIL_watcher_begin;
        case 0x1348ea4: return KNTWR_TAIL_watcher_begin_1348ea4;
        case 0x13472a4: return KNTWR_TAIL_watcher_begin_13472a4_route;
        case 0x13493b8:
            // 6596EE may reuse a linked request. 65970C can allocate one;
            // 659719 consumes it immediately, so neither path is deferred.
            if ((g::Load<B>(a, 0x35d) == 1 && g::Load<U>(a, 0x2d0) != a + 0x228) ||
                !g::Load<U>(a, 0x2dc) || g::Load<U>(g::Load<U>(a, 0x2dc)) != a ||
                g::Load<U>(a, 0x2e0) != a + 0x228 || g::Load<U>(g::Load<U>(a), 0x188) != delta + 0x650dc0)
                return KNTWR_TAIL_watcher_begin_foreign_call;
            return g::Load<U>(a, 0x39c) ? KNTWR_TAIL_watcher_begin_13493b8_linked :
                                          KNTWR_TAIL_watcher_begin_13493b8_allocate;
        default: return KNTWR_TAIL_watcher_begin;
        }
    case R::Order: case R::ChangedOrder: return KNTWR_TAIL_order;
    case R::TimerDue: return KNTWR_TAIL_timer_due;
    case R::AgentActive: case R::EffectsActive: return KNTWR_TAIL_activity;
    case R::LabelsChanged: return KNTWR_TAIL_path_labels;
    case R::Reset: return KNTWR_TAIL_path_reset;
    case R::Gather: return g::Load<B>(a, 0x3a4) == 1 ? KNTWR_TAIL_path_release : KNTWR_TAIL_path_gather;
    case R::Unlink: return KNTWR_TAIL_path_unlink;
    case R::Controller: case R::Singleton: return KNTWR_TAIL_tail_controller;
    case R::TerrainUnknown: case R::TerrainBlocked: return KNTWR_TAIL_terrain;
    case R::UnresolvedCommand: case R::UnresolvedQueue: return KNTWR_TAIL_command;
    default: return KNTWR_TAIL_tail;
    }
}
U nextStage;
bool running;

uint64_t Qpc() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

struct NodePart {
    uint64_t samples, ticks, items;
    void Add(uint64_t duration, uint64_t count) {
        ++samples;
        ticks += duration;
        items += count;
    }
};
struct NodeTotals {
    uint64_t uses, fallbacks;
    NodePart parts[KNTWR_NODE_PART_COUNT];
};
static_assert(sizeof(NodeTotals) == KNTWR_SOLDIER_NODE_WORDS * sizeof(U));
NodeTotals nodeTotals, publishedNode;
struct AfterSearch {
    uint64_t uses, fallbacks;
    NodePart parts[KNTWR_AFTER_COUNT];
};
AfterSearch afterSearch, publishedAfter;
uint64_t commit[KNTWR_COMMIT_COUNT], publishedCommit[KNTWR_COMMIT_COUNT];
static_assert(sizeof(linked) + sizeof(AfterSearch) + sizeof(commit) ==
              (KNTWR_SOLDIER_WATCHER_WORDS - KNTWR_SOLDIER_LINKED_BASE) * sizeof(U));
U afterSequence, linkedSequence, actionSequence, soldierFlags, trackedTick;
U pendingReason;
uint64_t outerStart, outerEnd;
U classSequence;
uint64_t classStart, classFinish;
U nodeDelta, nodeBody, nodeContinue, nodeFlags, nodeSequence, searchEntry, queryEntry;
const volatile U* cullCandidates;
volatile LONG* queryDepth;
bool phaseC, samplingNode, rosterEnabled, jitterEnabled;

// 676FD0's frame at 6771D6. EDI and [esp+10] carry the winner to the
// tracker and mode-2 arms respectively. The original epilogue undoes this.
__declspec(naked) void __fastcall FinishCombat(U /*node*/, U /*best*/) {
    __asm {
        sub esp, 98h
        push ebx
        mov ebx, ecx
        push esi
        push edi
        mov edi, edx
        mov [esp+10h], edx
        jmp dword ptr [nodeContinue]
    }
}

// Mode 2 destination arm: 639C10 returns speed in ST(0), distance and the
// near/far decision through two stack locals. Rejoin before action/RNG.
__declspec(naked) void __fastcall FinishDestination(U /*node*/, const Approach* /*decision*/) {
    __asm {
        sub esp, 98h
        push ebx
        push esi
        push edi
        mov ebx, ecx
        mov eax, [ebx+4]
        mov ecx, [eax+178h]
        or ecx, [eax+18h]
        setnz byte ptr [esp+0dh]
        mov cl, [edx+20h]
        mov [esp+0eh], cl
        mov ecx, [edx+18h]
        mov [esp+14h], ecx
        fld dword ptr [edx+1ch]
        lea esi, [ebx+30h]
        movzx edi, word ptr [ebx+44h]
        mov eax, nodeBody
        add eax, 479h
        jmp eax
    }
}
static_assert(offsetof(Approach, distant) == 0x20 && offsetof(Approach, distance) == 0x18);

// 67797B consumes the segment and clear-lane flags. All calls with shared
// effects, including the installed tracker tick, still run in roster order.
__declspec(naked) void __fastcall FinishLane(U /*node*/, const Approach* /*decision*/, U /*target*/, U /*best*/) {
    __asm {
        call lane
        ret 8
    lane:
        sub esp, 98h
        push ebx
        push esi
        push edi
        mov ebx, ecx
        mov edi, [esp+0b0h]
        mov eax, [ebx+4]
        mov ecx, [eax+178h]
        or ecx, [eax+18h]
        mov dword ptr [esp+0ch], 10001h
        setnz byte ptr [esp+0dh]
        test edx, edx
        jnz clearLane
        mov eax, [esp+0ach]
        mov ecx, nodeBody
        add ecx, 5f9h
        jmp ecx
    clearLane:
        mov esi, [edx]
        mov [esp+58h], esi
        test edi, edi
        jnz onPath
        mov byte ptr [esp+0eh], 0
        mov ecx, nodeBody
        add ecx, 62eh
        jmp ecx
    onPath:
        movups xmm0, [edx+8]
        movups [esp+30h], xmm0
        mov al, [edx+24h]
        mov [esp+0ch], al
        mov al, [edx+25h]
        mov [esp+44h], al
        mov al, [edx+26h]
        mov [esp+0fh], al
        mov al, [edx+27h]
        mov [esp+2eh], al
        movzx edx, byte ptr [edx+23h]
        mov eax, nodeBody
        add eax, 9abh
        jmp eax
    }
}
static_assert(offsetof(Approach, x) == 8 && offsetof(Approach, endZ) == 20 &&
              offsetof(Approach, clear) == 0x23 && offsetof(Approach, closeRight) == 0x27);
// 6497D0 -> 649560. Claim the same whole-query lease as the capacity
// clone, but resolve the full-serial bank once, not once per cell link.
// Native callbacks, low-word dirty list and clear delimit its lifetime.
bool Grid(U a, U neighbors, U arc) {
    const U delta = nodeDelta;
    if (queryEntry != delta + 0x6497d0 || !stageGuards.grid) return false;
    if (!(Byte(a + 0x34) & 3)) return true;
    _InterlockedIncrement(queryDepth);
    if (!kntwr_query_identity::FullSerials()) {
        _InterlockedDecrement(queryDepth);
        return false;
    }
    const U cells = delta + 0x14dec8c, bitmap = delta + 0x14dcc60;
    const U model = D(D(a + 0x28) + 8);
    const U pos[] = {D(a + 0x48), D(a + 0x50)};
    using Sector = void(__thiscall*)(U,const U*,float,U,U,U);
    reinterpret_cast<Sector>(delta + 0x64ed10)(D(model + 0xa4), pos, 3.f, g::Load<uint16_t>(a, 0x64), arc, cells);
    auto& bank = kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(bitmap));
    for (U i = 0; i < D(cells + 8); ++i) {
        const U p = D(cells + 12) + 8*i, grid = D(model + 0xa4);
        const U index = D(p) + (D(p + 4) << (D(grid + 8) & 31));
        for (U link = D(D(grid) + 4*index); link; link = D(link + 0x14)) {
            if (D(link) != 8) continue;
            const U serial = D(link + 4);
            if (kntwr_query_identity::Seen(bank, serial, true)) continue;
            const U id = uint16_t(serial);
            D(bitmap + 4*(id >> 5)) |= 1u << (id & 31);
            reinterpret_cast<void(__thiscall*)(U,const U*)>(delta + 0x56ee80)(bitmap + 0x2004, &id);
            const U other = D(link + 12);
            if (other == a || Byte(other + 0xec) != 1) continue;
            const U mask = D(a + 0x44) == D(other + 0x44) ? 1 : 2;
            if (!(Byte(a + 0x34) & Byte(other + 0x34) & mask)) continue;
            const float dy = g::Sub(g::Load<float>(a, 0x4c), g::Load<float>(other, 0x4c));
            if (!g::Above(g::Load<float>(g::Above(0.f, dy) ? a : other, 0x54), std::fabs(dy))) continue;
            reinterpret_cast<void(__thiscall*)(U,U)>(D(D(other) + 0x48))(other, neighbors);
        }
    }
    reinterpret_cast<Step>(delta + 0x542aa0)(bitmap);
    D(cells + 8) = 0;
    _InterlockedDecrement(queryDepth);
    return true;
}

inline void Contact(U a, U other, U delta) {
    const U owner = D(a + 0x388);
    if (owner) reinterpret_cast<void(__thiscall*)(U,U,U)>(delta + 0x52edb0)(owner + 0x74c, a, other);
}

// Same scalar sequence and strict COMISS as 677139..67717C (first tie wins).
inline float Distance2(U c, U a) {
    const auto square = [=](U offset) {
        const float d = g::Sub(g::Load<float>(c, offset), g::Load<float>(a, offset));
        return g::Mul(d, d);
    };
    return g::Add(g::Add(square(0x48), square(0x4c)), square(0x50));
}

void RememberDestination(U node, U a, U delta) {
    if (D(a + 0x390) - 4 <= 1) {
        U point[3];
        Byte(node + 0x68) = 1;
        const U p = reinterpret_cast<U(__thiscall*)(U,U*)>(delta + 0x80e9d0)(a + 0x424, point);
        D(node + 0x60) = D(p);
        D(node + 0x64) = D(p + 8);
    }
}

// Phase A only: phase B writes +34 and can change motion inputs used by
// 62F750. Only constant soldier virtuals, unit IDs and descriptor getters
// may be reached here. 679750 also reads +1F8 -> +20F8 -> +50 (6E9DA0).
bool PureCandidate(U a, U c, U delta) {
    const U table = D(c);
    // 132BA04: +EC=5DB820, +9C=self, +94=5B4120. 6797B8
    // and 62FD10 only count living members; +F0 is constant true.
    const bool rider = table == delta + 0x132ba04 && !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT);
    if (rider) {
        if (!D(c + 0x1e8) || (D(c + 0x66c) && !D(c + 0x670)) ||
            (D(D(a) + 0xf0) != delta + 0x462cb0 && D(a) != delta + 0x132ba04)) return false;
    } else if (D(table + 0xec) != delta + 0x462cb0 || D(table + 0xe8) != delta + 0x462cb0 ||
               D(table + 0x9c) != delta + 0x461180 || D(table + 0xf0) != delta + 0x462cb0) return false;
    const U unit = D(a + 0x1f0), other = D(c + 0x1f0);
    if (!unit || !other) return true;
    const auto idGetter = [=](U u) {
        const U vt = D(u + 0x10);
        return vt && D(vt) == delta + 0x57e910;
    };
    if (!idGetter(unit) || !idGetter(other)) return false;
    if (Byte(c + 0x35b) == 1 && !Byte(c + 0x2e4)) {
        const U watcher = D(c + 0x2d4);
        const auto getter = [=](U off) {
            const U fn = D(watcher + off) - delta;
            return fn == 0x461180 || fn == 0x6da680;
        };
        if (!watcher || !getter(0x3c) || !getter(0x40)) return false;
    }
    return true;
}

U UniformPolygon(U model, const U* point, U& id);

// 63E2E0 already passed the vertical test in PrepareSearch. 659480 ->
// 7FCFF0 (mode 3) keeps the unframed x/z. A uniform, walkable pair
// with identical +20 regions returns true at 63E3A4 without 7F6F90.
U LanePolygon(U a, U model, U& id) {
    if (!D(a + 0x1f0) || D(a + 0x10) || D(a + 0x18) || D(D(a + 0x28) + 8) != model) return 0;
    // 81C05D directly returns the cached polygon without touching scratch.
    if (Byte(a + 0xb4) == 1) return D(a + 0x504) ? D(D(a + 0x504) + 0x40) : 0;
    if (!D(model + 0xb4) || D(D(D(model + 0xb4)) + 8) != model) return 0;
    const U point[]{D(a + 0x48), 0, D(a + 0x50), 0, 0};
    const U polygon = UniformPolygon(model, point, id);
    return polygon && D(polygon + 0x18) != 1 ? polygon : 0;
}

enum : B { Block = 1, BlockLeft = 2, BlockRight = 4, Close = 8, Beyond = 16 };
void Obstruct(Approach& lane, B flags) {
    if (flags & BlockLeft) { lane.left = 0; lane.closeLeft |= (flags & Close) != 0; }
    if (flags & BlockRight) { lane.right = 0; lane.closeRight |= (flags & Close) != 0; }
    if (flags & Beyond) lane.clear = 0;
}
void PrepareLane(Search& s, Visit* visits) {
    auto& p = s.approach;
    const float radius = g::Load<float>(s.actor, 0x58);
    const float dx = g::Sub(p.endX, p.x), dz = g::Sub(p.endZ, p.z);
    const float length = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(g::Add(g::Mul(dx, dx), g::Mul(dz, dz)))));
    const float inv = g::Above(length, 0.f) ? _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(1.f), _mm_set_ss(length))) : 0.f;
    for (U i = s.first; i < s.end; ++i) {
        const U c = visits[i].other;
        if (!c || D(c + 0x44) != s.team) continue;
        const float x = g::Load<float>(c, 0x48), z = g::Load<float>(c, 0x50);
        const float t = g::Add(g::Mul(g::Mul(inv, dz), g::Mul(inv, g::Sub(z, p.z))),
                               g::Mul(g::Mul(inv, dx), g::Mul(inv, g::Sub(x, p.x))));
        if (!(t >= 0.f && t <= 1.f)) continue;
        const float ex = g::Sub(g::Add(p.x, g::Mul(t, dx)), x);
        const float ez = g::Sub(g::Add(p.z, g::Mul(t, dz)), z);
        const float r = g::Add(g::Load<float>(c, 0x58), radius);
        if (!g::Above(g::Mul(r, r), g::Add(g::Mul(ex, ex), g::Mul(ez, ez)))) continue;
        p.blocked = 1;
        B flags = Block;
        if (s.mode && !D(s.actor + 0x254)) {
            const float sx = g::Sub(x, p.x), sz = g::Sub(z, p.z);
            const float d = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(g::Add(g::Mul(sx,sx), g::Mul(sz,sz)))));
            if (g::Above(g::Add(r, g::Load<float>(nodeDelta + 0x1325d14)), d)) {
                flags |= g::Sub(g::Mul(dz, sx), g::Mul(dx, sz)) >= 0.f ? BlockLeft : BlockRight;
                // 6778AB: a rider blocks the same side but never backs up
                // for two very close neighbours.
                if (!s.rider && g::Above(g::Add(r, g::Load<float>(nodeDelta + 0x1335a2c)), d)) flags |= Close;
            }
            const float ox = g::Sub(g::Add(p.x, g::Mul(t, dx)), p.x);
            const float oz = g::Sub(g::Add(p.z, g::Mul(t, dz)), p.z);
            if (g::Above(g::Add(g::Mul(ox,ox), g::Mul(oz,oz)), g::Mul(radius,radius))) flags |= Beyond;
        }
        visits[i].obstruction = flags;
    }
    if (!p.blocked || !s.unit) return;
    const U model = D(D(s.actor + 0x28) + 8);
    p.regionId = UINT32_MAX;
    const U own = LanePolygon(s.actor, model, p.regionId);
    if (!own) return;
    const U ownId = p.regionId;
    if (p.target != s.best) {
        // Retained tracker targets need 6775F2's reach test as well as
        // the friendly blockers. They need not have been in this sector.
        const float dy = g::Sub(g::Load<float>(s.actor, 0x4c), g::Load<float>(p.target, 0x4c));
        if (g::Above(g::Load<float>(g::Above(0.f, dy) ? s.actor : p.target, 0x54), std::fabs(dy))) {
            U id = ownId;
            const U target = LanePolygon(p.target, model, id);
            if (target && D(target + 0x20) == D(own + 0x20)) {
                p.reachable = true;
                p.regionId = id;
            }
        }
    }
    for (U i = s.first; i < s.end; ++i) {
        const auto& v = visits[i];
        if (!v.obstruction) continue;
        if (ownId != UINT32_MAX) p.regionId = ownId;
        const U polygon = LanePolygon(v.other, model, p.regionId);
        if (!polygon || D(polygon + 0x20) != D(own + 0x20)) return;
        if (!s.mode) break;
        Obstruct(p, v.obstruction);
    }
    p.resolved = true;
}

// 66D47C and 6781BE use the current x87 precision and rounding mode.
uint16_t Bearing(float x, float z, U delta) {
    float angle;
    int bearing;
    __asm {
        fld x
        fld z
        fpatan
        fstp angle
    }
    angle = g::Mul(angle, g::Load<float>(delta + 0x1325dac));
    __asm {
        fld angle
        fistp bearing
    }
    return uint16_t(bearing);
}

U FollowSerial(U a, U delta) {
    const U target = D(a + 0x5b8);
    if (!(Byte(target + 0x34) & 3)) return 0x10000;
    const uint16_t direction = Bearing(g::Sub(g::Load<float>(a, 0x48), g::Load<float>(target, 0x48)),
        g::Sub(g::Load<float>(a, 0x50), g::Load<float>(target, 0x50)), delta);
    const int16_t turn = int16_t(g::Load<uint16_t>(target, 0x64) - direction - g::Load<uint16_t>(delta + 0x14d05ac));
    const int16_t arc = g::Load<int16_t>(delta + 0x14d0844);
    return std::abs(int(turn)) < (arc == INT16_MIN ? 32768 : int(arc)) ? D(target + 0x2c) : 0x10000;
}

U PrepareApproach(Search& s, Visit* visits) {
    const U a = s.actor, node = a + 0x22c;
    auto& p = s.approach;
    if (s.mode == 2) {
        if (s.installing || D(node + 0x40)) return KNTWR_COMMIT_approach_refused_frame;
        if (!D(a + 0x1e8)) return KNTWR_COMMIT_approach_refused_speed;
        if (s.best) {
            const float dx = g::Sub(g::Load<float>(node, 0x30), g::Load<float>(a, 0x48));
            const float dz = g::Sub(g::Load<float>(node, 0x38), g::Load<float>(a, 0x50));
            if (g::Above(1.f, g::Add(g::Mul(dx,dx), g::Mul(dz,dz)))) return KNTWR_COMMIT_approach_refused_winner;
        }
        p.speed = reinterpret_cast<float(__thiscall*)(U,U,B*,float*)>(nodeDelta + 0x639c10)(
            node, node + 0x30, &p.distant, &p.distance);
        return 0;
    }
    // 677574..5BE: a clear preceding an assignment is subsumed by
    // 662960's own clear. Mode zero always drops a missing winner.
    s.clearTracker = !s.best && (!s.mode || (!s.installing && (!D(node + 0x28) || s.route == 7) &&
        !D(node + 0x24) && !((D(D(D(node + 0x14) + 8) + 0x58) ^ s.identity) & 63)));
    p.target = s.best ? s.best : s.clearTracker || s.installing ? 0 : D(node + 0x58);
    // 6671B4 validates even during cooldown. 6671BF releases a lost
    // reference before searching again, distinct from the periodic clear
    // at 67759C. Never fold a loss into a clear on the jittered owner arm.
    if (rosterEnabled && !(soldierFlags & KNTWR_NO_SOLDIER_BATCH) && !s.best && p.target &&
        (!Byte(p.target+0xec) || (PureCandidate(a,p.target,nodeDelta) &&
         !reinterpret_cast<B(__thiscall*)(U,U)>(nodeDelta+0x6795a0)(node+0x48,a)))) {
        s.lost = true;
        p.target = 0;
    }
    if (!p.target && s.acquired.roster) p.target = s.roster.best;
    if (!p.target) {
        // 678195 -> 654A80 -> 53FBE0: an unframed unit destination
        // provides a private heading. The owner still draws and submits.
        const U unit = s.mode == 1 ? D(a + (s.installing ? 0x2f8 : 0x24c)) : 0;
        if (unit && !D(a + 0x178) && !D(a + 0x18) && !D(a + 0x444) && D(unit + 0xadc)) {
            const U point = D(unit + 0xadc) + 0x62c + 0xb0;
            if (!D(point + 0x10)) {
                s.facingUnit = unit;
                s.facing = Bearing(g::Sub(g::Load<float>(point), g::Load<float>(a, 0x48)),
                    g::Sub(g::Load<float>(point, 8), g::Load<float>(a, 0x50)), nodeDelta);
            }
        }
        return 0;
    }
    p.clear = p.left = p.right = 1;
    p.serial = D(p.target + 0x2c);
    p.x = g::Load<float>(a, 0x48);
    p.z = g::Load<float>(a, 0x50);
    if (s.installing || p.target != D(node + 0x6c) || (s.route - 4 > 1 && Byte(node + 0x68) != 1)) {
        p.endX = g::Load<float>(p.target, 0x48);
        p.endZ = g::Load<float>(p.target, 0x50);
        return 0;
    }
    if (s.route - 4 <= 1 && D(a + 0x434)) return KNTWR_COMMIT_approach_refused_frame;
    const U point = s.route - 4 <= 1 ? a + 0x424 : node + 0x60;
    p.destination = 1;
    p.endX = g::Load<float>(point);
    p.endZ = g::Load<float>(point, s.route - 4 <= 1 ? 8 : 4);
    PrepareLane(s, visits);
    return 0;
}

// 553420 scans the same roster for every contact. Only a strictly wider
// bound can change the winner. Bit 0 means there was a scan (including a
// zero-radius scan); 5359E0 gives the other bounds: 3, 15, 100, FLT_MAX.
U RosterBounds(U list, U target, U delta) {
    U bounds = 0;
    for (U i = 0; i < D(list + 12); ++i) {
        const U contact = D(list + 16) + 16*i, kind = D(contact + 4);
        if (!kind || kind == 4) continue;
        const U unit = D(contact);
        if (D(D(unit + 16)) != delta + 0x57e910 || D(D(target + 16)) != delta + 0x57e910) return 0;
        const U bit = D(unit + 4) == D(target + 4) ? 16 : kind <= 3 ? 16 >> kind : 1;
        if (bit > bounds) bounds |= bit | 1;
    }
    return bounds;
}

U AdmittingBounds(float distance) {
    return distance < 3.f ? 30 : distance < 15.f ? 28 : distance < 100.f ? 24 : 16;
}

// One unit can trigger a whole 256-slot chunk of due trackers. The
// expensive part is attackers x target rows, not the number of attackers.
// Keep small searches in A and split excess scores before the alias barrier.
constexpr U RosterRows = 4096;
bool Better(const RosterRank& rank, U score, U admitted) {
    return !rank.best || score < rank.score || (score == rank.score && admitted > rank.admitted);
}

bool RankRows(const Search& s, const RosterChoice& r, const PackedRoster& pack,
              U first, U end, RosterRank& rank) {
    const U a = s.actor, delta = nodeDelta;
    const float x = g::Load<float>(a,0x48), y = g::Load<float>(a,0x4c), z = g::Load<float>(a,0x50);
    const bool packed = pack.key == r.unit;
    for (U i = first; i < end; ++i) {
        RosterMember row;
        if (packed) row = pack.live[i];
        else {
            const U c = D(r.members+4*i);
            if (D(D(c)+0xb4) != delta+0x62a230 && (D(c) != delta+0x132ba04 || D(c+0x67c))) return false;
            if (!Byte(c+0xec)) continue;
            row = {c,i,g::Load<float>(c,0x48),g::Load<float>(c,0x4c),g::Load<float>(c,0x50),
                   g::Mul(g::UnsignedFloat(D(c+0x474)),10.f)};
        }
        const float dx = g::Sub(row.x,x), dy = g::Sub(row.y,y), dz = g::Sub(row.z,z);
        const float squared = g::Add(g::Add(g::Mul(dx,dx),g::Mul(dy,dy)),g::Mul(dz,dz));
        const float distance = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(squared)));
        const U eligible = r.bounds ? r.bounds & AdmittingBounds(distance) : 16;
        const U score = U(_mm_cvttss_si32(_mm_set_ss(g::Add(row.cost,distance))));
        // 5536C6 compares against the truncated incumbent. Equal scores
        // prefer the first admitting contact, then the first roster row.
        if (!eligible || !Better(rank,score,eligible)) continue;
        const U c = row.actor;
        if (!PureCandidate(a,c,delta)) return false;
        if (reinterpret_cast<B(__thiscall*)(U)>(delta+0x679750)(c) != 1 ||
            reinterpret_cast<B(__thiscall*)(U,U)>(delta+0x679700)(c,a) != 1) continue;
        rank = {c,row.index,D(c+0x2c),score,eligible,distance};
    }
    return true;
}
void PrepareRoster(Search& s, ChunkResult& out) {
    const U a = s.actor, delta = nodeDelta;
    if (!s.unit || s.mode == 2 || s.best || s.expand || s.approach.target ||
        (!s.installing && D(a + 0x288) > 1) || !D(s.unit + 0xa8c)) return;
    const U key = D(a + (s.installing ? 0x2f8 : 0x274));
    if (!key || !D(key + 0x2cc)) return;
    RosterChoice r{};
    r.unit = key;
    r.count = D(key+0x2cc);
    r.members = D(key+0x2d0);
    r.last = D(r.members + 4*(r.count-1));
    if (!(soldierFlags & KNTWR_NO_SOLDIER_BATCH)) {
        r.bounds = RosterBounds(s.unit + 0xa80, key, delta);
        if (!r.bounds) return;
    }
    // Several due attackers in one chunk can all search the same 750
    // soldiers. Materialize only live rows once, in native roster order.
    auto& pack = out.roster;
    if (!(soldierFlags & KNTWR_NO_SOLDIER_COMPACT) && s.ordinal &&
        (out.deferred || r.count > RosterRows - out.rosterRows)) {
        if (!out.deferred++) out.scoreFirst = U(out.searches.size());
        ++(pack.key == key ? out.late.roster_uses : out.late.roster_fallbacks);
        s.queued = true;
        s.roster = r;
        return;
    }
    out.rosterRows += r.count;
    if (pack.key != key) {
        ++out.late.roster_fallbacks;
        pack.key = 0;
        pack.live.clear();
        for (U i = 0; i < r.count; ++i) {
            const U c = D(r.members + 4*i);
            if (D(D(c)+0xb4) != delta+0x62a230 && (D(c) != delta+0x132ba04 || D(c+0x67c))) return;
            if (Byte(c+0xec))
                pack.live.push_back({c,i,g::Load<float>(c,0x48),g::Load<float>(c,0x4c),g::Load<float>(c,0x50),
                                     g::Mul(g::UnsignedFloat(D(c+0x474)),10.f)});
        }
    } else ++out.late.roster_uses;
    pack.key = key;
    if (RankRows(s,r,pack,0,U(pack.live.size()),r)) s.roster = r;
    if (soldierFlags & KNTWR_NO_SOLDIER_COMPACT) pack.key = 0;
}

// 52EE05 is monotone until the next unit pass. Group repeated forward
// contacts by tracker/full identity, retaining the first *roster* occurrence.
// The owner only trusts the compact list after every dependency committed.
void PlanContacts(Search& s, ChunkResult& out, PriorContact* prior) {
    const U ordinal = s.ordinal = U(out.searches.size()) + 1;
    if (ordinal == 1) std::memset(prior, 0, 256 * sizeof(*prior));
    if (s.expand) return;
    s.owner = D(s.actor + 0x388);
    for (U i = s.first; i < s.end; ++i) {
        auto& v = out.visits[i];
        if (!v.other) continue;
        U action = v.reverseOwner && !v.duplicate ? Reverse : 0;
        if (s.owner && !D(v.other + 0x1f0)) v.unitless = 1;
        else if (s.owner) {
            auto& p = prior[B(v.identity ^ (s.owner >> 5))];
            if (p.ordinal != ordinal && p.key.owner == s.owner && p.key.serial == v.identity) {
                if (s.prior < ordinal - p.ordinal) s.prior = ordinal - p.ordinal;
                v.dependency = B(ordinal - p.ordinal);
                ++s.folded;
            } else action |= Forward;
            p = {{s.owner, v.identity}, ordinal};
        }
        if (!action && !v.dependency) continue;
        if (!(soldierFlags & KNTWR_NO_SOLDIER_COMPACT)) {
            // 52EE23/62: same team or outside the combined radii still
            // dirties the tracker, but cannot emit an engaged pair.
            if (D(v.other + 0x44) == s.team) action |= MarkOnly;
            else {
                const float dx = g::Sub(g::Load<float>(s.actor, 0x48), g::Load<float>(v.other, 0x48));
                const float dz = g::Sub(g::Load<float>(s.actor, 0x50), g::Load<float>(v.other, 0x50));
                const float range = g::Add(g::Add(g::Load<float>(s.actor, 0x58), g::Load<float>(v.other, 0x58)),
                                           g::Load<float>(nodeDelta + 0x1325d14));
                if (_mm_comilt_ss(_mm_set_ss(g::Mul(range, range)), _mm_set_ss(g::Add(g::Mul(dx, dx), g::Mul(dz, dz)))))
                    action |= MarkOnly;
                else v.nearPair = 1;
            }
        }
        if (action & (Forward | Reverse)) out.visits[s.first + s.actions++].action = uint16_t(action | (i - s.first));
    }
}

// 5B8FC0 delegates to the mount (+90 = 5B4120); 5B8EF0 and
// 6BA6B0 append the whole +670 span in order, with no filtering.
U MemberGroup(U other, U delta) {
    U table = D(other);
    if (table == delta + 0x132ba04) {
        other = D(other + 0x67c);
        if (!other) return 0;
        table = D(other);
    }
    const U push = D(table + 0xb4) - delta;
    return push == 0x5b8ef0 || push == 0x6ba6b0 ? other : 0;
}

// 649560 is shared by radial and facing queries. Reuse only an exact
// ordered cell sequence; eligibility, height and self tests are per actor.
// Store offsets, not pointers: growing visits can move its backing.
template<bool radial>
U Gather(Search& s, ChunkResult& out, bool ordered = false) {
    const U a = s.actor, delta = nodeDelta;
    const U grid = s.grid = D(D(D(a+0x28)+8)+0xa4);
    const float radius = radial ? g::Add(g::Load<float>(a,0x58),g::Load<float>(delta+0x1318038)) : 3.f;
    U coords[64][2], cells[]{0,64,0,reinterpret_cast<U>(coords)};
    const float scale = g::Load<float>(grid,0x24);
    const U bias = D(grid+0x10), limit = D(grid+0x14);
    if (limit == UINT32_MAX) return KNTWR_COMMIT_bounds;
    const auto width = [&](float x) {
        const U lo = g::Cell(g::Mul(g::Sub(x,radius),scale),bias,limit);
        const U hi = g::Cell(g::Mul(g::Add(x,radius),scale),bias,limit);
        return lo > hi ? 0u : hi-lo+1;
    };
    if (uint64_t(width(g::Load<float>(a,0x48)))*width(g::Load<float>(a,0x50)) > 64) return KNTWR_COMMIT_bounds;
    const U pos[]{D(a+0x48),D(a+0x50)};
    if (radial) reinterpret_cast<void(__thiscall*)(U,const U*,float,U*)>(delta+0x64ea30)(grid,pos,radius,cells);
    else reinterpret_cast<void(__thiscall*)(U,const U*,float,U,U,U*)>(delta+0x64ed10)(
        grid,pos,radius,g::Load<uint16_t>(a,0x64),g::Load<uint16_t>(delta+0x14d0840),cells);
    auto& last = out.nearby;
    const U count = cells[2], shift = D(grid+8)&31;
    const bool cache = !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT);
    if (cache && last.grid != grid) std::memset(last.spans,0,sizeof(last.spans));
    bool match = cache && last.grid == grid && last.count == count;
    for (U i=0;i<count;++i) {
        const U key = coords[i][0]+(coords[i][1]<<shift);
        if (match && last.cells[i] != key) match = false;
        last.cells[i] = key;
    }
    if (match) {
        ++out.late.nearby_uses;
        for (U i=last.first;i<last.end;++i) {
            const auto& v = out.visits[i];
            out.visits.push_back({v.cell,v.link,v.serial});
        }
    } else {
        ++out.late.nearby_fallbacks;
        last.grid = 0;
        B seen[256]{};
        for (U i=0;i<count;++i) {
            const U cell = last.cells[i];
            bool complete = true;
            const auto append = [&](U link, U serial) {
                B slot = B(serial ^ (serial>>8) ^ (serial>>16));
                while (seen[slot] && out.visits[s.first+seen[slot]-1].serial != serial) ++slot;
                if (seen[slot]) { complete = false; return true; }
                if (out.visits.size()-s.first >= 255) return false;
                out.visits.push_back({cell,link,serial});
                seen[slot] = B(out.visits.size()-s.first);
                return true;
            };
            auto& span = last.spans[(cell ^ (coords[i][1]*17)) & 63];
            if (cache && span.end && span.cell==cell) {
                ++last.hits;
                for (U j=span.first; j<span.end; ++j) {
                    const auto& entry = out.visits[j];
                    if (!append(entry.link,entry.serial)) return KNTWR_COMMIT_density;
                }
                continue;
            }
            ++last.misses;
            const U first = U(out.visits.size());
            for (U link = D(D(grid)+4*cell);link;link = D(link+0x14)) {
                if (D(link) != 8) continue;
                const U serial = D(link+4) & (s.full ? UINT32_MAX : 0xffffu);
                if (!append(link,serial)) return KNTWR_COMMIT_density;
            }
            if (cache && complete) span={cell,first,U(out.visits.size())};
        }
        last.count = count;
        last.first = s.first;
        last.end = U(out.visits.size());
    }
    s.end = U(out.visits.size());
    const float y = g::Load<float>(a,0x4c), height = g::Load<float>(a,0x54);
    U owners[8]{};
    for (U i=s.first;i<s.end;++i) {
        auto& v = out.visits[i];
        const U other = D(v.link+12);
        if (other == a || Byte(other+0xec) != 1) continue;
        const U mask = s.team == D(other+0x44) ? 1 : 2;
        if (!(s.mask & Byte(other+0x34) & mask)) continue;
        const float dy = g::Sub(y,g::Load<float>(other,0x4c));
        if (!g::Above(g::Above(0.f,dy) ? height : g::Load<float>(other,0x54),std::fabs(dy))) continue;
        const U table = D(other);
        if (D(table+0x48) != delta+0x62a230) return KNTWR_COMMIT_provider;
        v.other = other;
        ++s.contacts;
        if constexpr (!radial) {
            // Resolve both providers while the link and actor are in hand.
            if (D(table+0xb4) != delta+0x62a230) {
                if (soldierFlags & KNTWR_NO_SOLDIER_APPROACH) return KNTWR_COMMIT_provider;
                if (ordered && MemberGroup(other, delta)) {
                    v.group = 1;
                    s.groups = true;
                } else if (ordered && cache && table == delta+0x132ba04 && !D(other+0x67c)) {
                    v.unmounted = 1; // 5B8FD1: the null mount delegates to 62A230.
                } else {
                    out.compact[KNTWR_COMPACT_provider_va] = table - delta;
                    s.expand = s.opaque = true;
                }
            }
            const U owner = D(other+0x388);
            auto& previous = owners[(owner >> 5) & 7];
            v.reverseOwner = owner;
            v.duplicate = owner == previous;
            previous = owner;
            v.identity = D(other+0x2c);
        }
    }
    last.grid = grid;
    return KNTWR_COMMIT_COUNT;
}

U PrepareSearch(U a, bool full, ChunkResult& out, bool installing, PriorContact* prior) {
    const U delta = nodeDelta;
    // 665860 begins the embedded node on the owner before 66D750.
    // Its order may change; ConsumeSearch rechecks the inputs at dispatch.
    const bool queryOnly = !installing && (Byte(a + 0x2c4) != 1 || Byte(a + 0x234));
    if (!installing && !D(a+0x224) && Byte(a+0x35b)==1 && !Byte(a+0x35c) && !Byte(a+0x2e4) &&
        (D(a+0x2d4)==delta+0x13472a4 || D(a+0x2d4)==delta+0x13493b8)) return KNTWR_COMMIT_entry;
    if (!installing && (Byte(a + 0x29d) || (queryOnly && !prior) ||
        (!Byte(a + 0x23c) && (soldierFlags & KNTWR_NO_SOLDIER_APPROACH)) || D(a + 0x230) != a))
        return KNTWR_COMMIT_entry;
    // The rider's +F0 is the true leaf. 6497D0 and 677080..6771D6
    // still use the same query; 6778AB differs in the *lane* continuation.
    const bool mounted = prior && !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT) && D(a) == delta+0x132ba04;
    if (Byte(a + 0xec) != 1 || (!mounted && D(D(a) + 0xf0) != delta + 0x462cb0)) return KNTWR_COMMIT_entry;
    const bool measure = nodeFlags & KNTWR_SOLDIER_NODE_PHASES;
    const auto start = measure ? Qpc() : 0;
    Search s{};
    s.actor = a;
    s.identity = D(a + 0x2c);
    s.unit = D(a + 0x1f0);
    // 1348EEC -> 7FF490 -> 6502C0 -> 61D420 installs a fresh melee
    // descriptor from watcher+20. The old embedded node is unrelated.
    s.installing = installing;
    s.rider = mounted;
    s.queryOnly = queryOnly;
    s.mode = D(a + (installing ? 0x2f4 : 0x248));
    s.elapsed = installing ? 0 : D(a + 0x238);
    s.route = D(a + 0x390);
    s.team = D(a + 0x44);
    s.mask = Byte(a + 0x34) & 3;
    s.full = full;
    s.first = U(out.visits.size());
    if (s.mask) {
        const U reason = Gather<false>(s,out,prior != nullptr);
        if (reason != KNTWR_COMMIT_COUNT) return reason;
    }
    const auto queried = measure ? Qpc() : 0;
    s.end = U(out.visits.size());
    for (U i = s.first; !s.expand && i < s.end; ++i) {
        const auto& v = out.visits[i];
        if (!v.other) continue;
        const U group = v.group ? MemberGroup(v.other, delta) : 0;
        const U count = group ? D(group + 0x66c) : 1;
        for (U j = 0; j < count; ++j) {
            const U c = group ? D(D(group + 0x670) + 4*j) : v.other;
            if (D(c + 0x44) == s.team) continue;
            const float distance = Distance2(c, a);
            if (s.best && !g::Above(s.distance, distance)) continue;
            if (!PureCandidate(a, c, delta)) {
                if (soldierFlags & KNTWR_NO_SOLDIER_APPROACH) return KNTWR_COMMIT_predicate;
                out.compact[KNTWR_COMPACT_predicate_va] = D(c) - delta;
                s.expand = true;
                break;
            }
            if (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(c) != 1) continue;
            const auto before = measure ? Qpc() : 0;
            const B valid = reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x679700)(c, a);
            if (measure) { s.reachTicks += Qpc() - before; ++s.checks; }
            if (valid == 1) {
                s.best = c;
                s.distance = distance;
                s.bestGroup = group ? i + 1 : 0;
                if (group) {
                    s.memberIndex = j;
                    s.memberSerial = D(c + 0x2c);
                }
            }
        }
    }
    if (measure) {
        s.gridTicks = queried - start;
        s.expansionTicks = Qpc() - queried - s.reachTicks;
    }
    s.refusal = (soldierFlags & KNTWR_NO_SOLDIER_APPROACH) || s.queryOnly ? KNTWR_COMMIT_approach_refused_disabled :
                s.expand ? KNTWR_COMMIT_approach_refused_provider : PrepareApproach(s, out.visits.data());
    if (mounted) ++out.mountedQueries;
    if (prior) PlanContacts(s, out, prior);
    if (rosterEnabled && (!s.queryOnly || (!D(a+0x284) && !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT))))
        PrepareRoster(s,out);
    out.searches.push_back(s);
    return KNTWR_COMMIT_COUNT;
}

// 580B85 -> 551B46 clears a unit's tracker outside 585D10. During the
// soldier walk 52EE05 only adds identities. Keep the last *full* identity
// for hot owner/serial pairs; a low bit alone never proves a repeat.
ContactKey recentContacts[512];
// Banks are TLS-owned and stable for one stage. Avoid the interlocked
// generation probe on every switch between forward and reverse trackers.
struct OwnerBankSlot { U bits; kntwr_query_identity::Bank* bank; };
OwnerBankSlot contactBanks[256];
struct Tracker {
    U bitmap = 0;
    kntwr_query_identity::Bank* bank = nullptr;
    U hits = 0, misses = 0;
    bool complete = true;
    U Apply(U owner, U a, U other, U serial, bool full, bool cache, bool markOnly = false) {
        if (!owner) return 0;
        const U bits = owner + 0x76c;
        const bool marked = (D(bits + 4*(uint16_t(serial) >> 5)) & (1u << (serial & 31))) != 0;
        auto& key = recentContacts[(serial ^ (owner >> 5)) & 511];
        if (marked && cache && key.owner == owner && key.serial == serial) {
            ++hits;
            return 0;
        }
        if (!D(other + 0x1f0)) {
            complete = false;
            return 0;
        }
        if (cache) { key = {owner, serial}; ++misses; }
        if (marked && !full) return 0;
        const U dirty = bits + 0x2004;
        const bool direct = markOnly && D(dirty + 8) < D(dirty + 4);
        if (full && (marked || direct)) {
            if (bitmap != bits) {
                bitmap = bits;
                auto& slot = contactBanks[B((bits * 2654435761u) >> 24)];
                if (slot.bits != bits) slot = {bits, &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(bits))};
                bank = slot.bank;
            }
            if (kntwr_query_identity::Seen(*bank, serial, direct)) return 0;
        }
        if (direct) {
            // Full-page state must be updated before setting the native
            // bit. A full dirty vector still needs the original allocator.
            D(bits + 4*(uint16_t(serial) >> 5)) |= 1u << (serial & 31);
            reinterpret_cast<uint16_t*>(D(dirty + 12))[D(dirty + 8)++] = uint16_t(serial);
            return 1;
        }
        reinterpret_cast<void(__thiscall*)(U,U,U)>(nodeDelta + 0x52edb0)(owner + 0x74c, a, other);
        return 1;
    }
};

const Search* pending;
const Search* resolving;
bool timeRoster;
const Visit* pendingVisits;

void ApproachRefusal(U reason) {
    ++commit[KNTWR_COMMIT_approach_fallbacks];
    ++commit[reason];
}

void ContinueSearch(const Search& s, U node, U best, uint64_t start) {
    const U refusal = s.refusal ? s.refusal : best != s.best ? KNTWR_COMMIT_approach_refused_winner : 0;
    if (refusal) ApproachRefusal(refusal);
    if (s.mode == 2) {
        if (refusal) return FinishCombat(node, best);
        ++commit[KNTWR_COMMIT_approach_uses];
        return FinishDestination(node, &s.approach);
    }
    if (refusal == KNTWR_COMMIT_approach_refused_disabled) return FinishCombat(node, best);
    // 677574..5C9. Clear and assign share the same reference release.
    // Never replay the bound tracker, even on a failed prediction.
    const U a = s.actor, tracker = node + 0x48;
    if (best) reinterpret_cast<void(__thiscall*)(U,U)>(nodeDelta + 0x662960)(tracker, best);
    else if (refusal ? (!s.mode || ((!D(node + 0x28) || s.route == 7) && !D(node + 0x24) &&
             !((D(D(D(node + 0x14) + 8) + 0x58) ^ s.identity) & 63))) : s.clearTracker)
        reinterpret_cast<Step>(nodeDelta + 0x63ce00)(tracker);
    resolving = &s;
    timeRoster = start != 0;
    const U target = reinterpret_cast<U(__thiscall*)(U,U)>(trackedTick)(tracker, a);
    resolving = nullptr;
    timeRoster = false;
    if (start) {
        ++commit[KNTWR_COMMIT_tracker_samples];
        commit[KNTWR_COMMIT_tracker_us] += Qpc() - start;
    }
    if (refusal) return FinishLane(node, nullptr, target, best);
    const auto& p = s.approach;
    if (target != p.target || (target && D(target + 0x2c) != p.serial)) {
        ApproachRefusal(KNTWR_COMMIT_approach_refused_target);
        return FinishLane(node, nullptr, target, best);
    }
    if (!target) {
        ++commit[KNTWR_COMMIT_approach_uses];
        ++commit[KNTWR_COMMIT_approach_empty];
        if (s.facingUnit && D(node + 0x20) == s.facingUnit && !D(a + 0x178) && !D(a + 0x18)) {
            if (D(node + 0x6c)) {
                Byte(node + 0x68) = 0;
                D(node + 0x6c) = 0;
            }
            reinterpret_cast<Step>(nodeDelta + 0x659da0)(node);
            if (!D(a + 0x444)) {
                U pose[]{D(a + 0x48), D(a + 0x4c), D(a + 0x50), s.facing, D(a + 0x98)};
                reinterpret_cast<Step>(nodeDelta + 0x7f6720)(reinterpret_cast<U>(pose));
                reinterpret_cast<void(__thiscall*)(U,U*,U)>(nodeDelta + 0x66b9d0)(a, pose, 0);
            }
            D(nodeDelta + 0x14525b0) = 0;
            return;
        }
        return FinishLane(node, nullptr, 0, best);
    }
    if ((D(node + 0x6c) == target && Byte(node + 0x68) == 1) != bool(p.destination)) {
        ApproachRefusal(KNTWR_COMMIT_approach_refused_route);
        return FinishLane(node, nullptr, target, best);
    }
    if (D(node + 0x6c) != target) {
        Byte(node + 0x68) = 0;
        D(node + 0x6c) = target;
    }
    ++commit[KNTWR_COMMIT_approach_uses];
    const auto reachable = reinterpret_cast<B(__thiscall*)(U,U)>(nodeDelta + 0x63e2e0);
    const bool resolved = p.resolved && (p.regionId == UINT32_MAX ||
        (stageGuards.lookup && D(nodeDelta + 0x14d0a70) && !D(nodeDelta + 0x14d0a74)));
    if (target != best && !(resolved && p.reachable) && !reachable(a, target)) {
        ++commit[KNTWR_COMMIT_approach_unreachable];
        return FinishLane(node, &p, target, 0);
    }
    if (!p.blocked) return FinishLane(node, &p, target, 1);
    ++commit[KNTWR_COMMIT_approach_blocked];
    const auto stop = [&] {
        // 6777FE -> 678287 completes immediately; no subsequent queries.
        reinterpret_cast<void(__thiscall*)(U,U)>(nodeDelta + 0x6669b0)(a, 0);
        Byte(node + 8) = 1;
        D(nodeDelta + 0x14525b0) = 0;
    };
    if (resolved) {
        ++commit[KNTWR_COMMIT_lane_uses];
        if (p.regionId != UINT32_MAX) D(D(nodeDelta + 0x14d0a78)) = p.regionId;
        if (!s.mode) return stop();
        return FinishLane(node, &p, target, 1);
    }
    ++commit[KNTWR_COMMIT_lane_fallbacks];
    Approach lane = p;
    lane.left = lane.right = lane.clear = 1;
    lane.closeLeft = lane.closeRight = 0;
    for (U i = s.first; i < s.end; ++i) {
        const auto& v = pendingVisits[i];
        const B flags = v.obstruction;
        if (!flags || reachable(a, v.other) != 1) continue;
        if (!s.mode) return stop();
        Obstruct(lane, flags);
    }
    FinishLane(node, &lane, target, 1);
}

// Only the provider and winner tests need replay when one neighbor has a
// composite +B4 or the stage-entry winner fails its live path predicate.
U Reselect(U a, U other, U scratch, U best, float& distance) {
    reinterpret_cast<void(__thiscall*)(U,U)>(D(D(other) + 0xb4))(other, scratch);
    for (U j = 0; j < D(scratch + 12); ++j) {
        const U c = D(D(scratch + 16) + 4*j);
        if (D(c + 0x44) == D(a + 0x44)) continue;
        const float d = Distance2(c, a);
        if (best && !g::Above(distance, d)) continue;
        if (reinterpret_cast<B(__thiscall*)(U)>(nodeDelta + 0x679750)(c) != 1 ||
            reinterpret_cast<B(__thiscall*)(U,U)>(nodeDelta + 0x679700)(c, a) != 1 ||
            reinterpret_cast<B(__thiscall*)(U,U)>(nodeDelta + 0x63e2e0)(a, c) != 1) continue;
        best = c;
        distance = d;
    }
    D(scratch + 12) = 0;
    return best;
}

U ConsumeSearch(const Search& s, U node, bool measure) {
    const bool split = !(afterSequence & 15);
    const bool parts = split || classStart;
    const bool timed = measure || parts;
    const auto entered = parts ? Qpc() : 0;
    const U delta = nodeDelta, a = s.actor, neighbors = delta + 0x14525a4, scratch = delta + 0x14525b8;
    const U bitmap = delta + 0x14dcc60;
    // Positions, heading and reach intentionally come from stage entry.
    // Confirm identity and the acquisition arm again at the actual +08 call.
    if (node != a + 0x22c || D(node) != delta + 0x1333e3c || D(node + 4) != a ||
        D(a + 0x2c) != s.identity || Byte(a + 0xec) != 1 || Byte(a + 0x29d) || D(a + 0x1f0) != s.unit ||
        D(a + 0x44) != s.team || (Byte(a + 0x34) & 3u) != s.mask) return KNTWR_COMMIT_changed;
    // 676FD0..6771D6 has no mode, elapsed or route dependency except
    // RememberDestination, which reads the live route below. A changed
    // begin must invalidate the continuation, not repeat the whole grid.
    const bool newOrder = s.queryOnly || Byte(a + 0x234) || Byte(a + 0x2c4) != 1 || !Byte(a + 0x23c) ||
        D(a + 0x248) != s.mode || D(a + 0x238) != s.elapsed || D(a + 0x390) != s.route;
    if (newOrder && !s.ordinal) return KNTWR_COMMIT_changed;
    if (D(neighbors + 12) || s.contacts > D(neighbors + 8) || (s.contacts && !D(scratch + 8)))
        return KNTWR_COMMIT_capacity;
    if (s.mask && (!stageGuards.grid ||
        D(bitmap + 0x200c) || D(delta + 0x14dec94) || D(D(D(a + 0x28) + 8) + 0xa4) != s.grid ||
        s.full != kntwr_query_identity::FullSerials())) return KNTWR_COMMIT_grid;
    // Reacquire through the live cell before dereferencing any saved actor:
    // earlier stock callbacks can unlink or replace an object.
    U link = 0, cell = UINT32_MAX, liveCount = 0;
    U neighborsLive[255];
    bool unchangedOwners = !(soldierFlags & KNTWR_NO_SOLDIER_APPROACH);
    bool dependencies = true;
    for (U i = s.first; i < s.end; ++i) {
        const auto& v = pendingVisits[i];
        if (!v.other) continue;
        if (v.cell != cell) {
            cell = v.cell;
            link = D(D(s.grid) + 4*cell);
        }
        while (link && link != v.link) link = D(link + 0x14);
        if (!link || D(link) != 8 || D(link + 12) != v.other || (D(link + 4) & (s.full ? UINT32_MAX : 0xffffu)) != v.serial ||
            D(v.other + 0x2c) != v.identity) return KNTWR_COMMIT_link;
        if (Byte(v.other + 0xec) != 1) return KNTWR_COMMIT_dead;
        if (v.unmounted && D(v.other + 0x67c)) return KNTWR_COMMIT_provider;
        if (v.dependency && !(&s - v.dependency)->covered) dependencies = false;
        if (D(v.other + 0x388) != v.reverseOwner || (v.unitless && D(v.other + 0x1f0))) unchangedOwners = false;
        if (v.group && !s.expand) {
            const U group = MemberGroup(v.other, delta);
            if (!group) return KNTWR_COMMIT_provider;
            const U count = D(group + 0x66c);
            if (count > D(scratch + 8)) return KNTWR_COMMIT_capacity;
            if (s.bestGroup == i + 1 && (s.memberIndex >= count ||
                D(D(group + 0x670) + 4*s.memberIndex) != s.best || D(s.best + 0x2c) != s.memberSerial))
                return KNTWR_COMMIT_link;
        }
        neighborsLive[liveCount++] = v.other;
        link = D(link + 0x14);
    }
    const auto start = timed ? Qpc() : 0;
    // 63E2E0 -> 67A790 uses the shared polygon scratch at 14D0A6C.
    // The nearest reachable candidate wins iff it passes this last test.
    const bool failed = !s.expand && s.best && (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(s.best) != 1 ||
        reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x63e2e0)(a, s.best) != 1);
    if (failed && (soldierFlags & KNTWR_NO_SOLDIER_APPROACH)) return KNTWR_COMMIT_path;
    const bool replay = s.expand || failed;
    U best = replay ? 0 : s.best;
    float distance = 0;
    if (replay) ++commit[s.expand ? KNTWR_COMMIT_expanded : KNTWR_COMMIT_reselected];
    const auto checked = timed ? Qpc() : 0;
    ++afterSequence;
    RememberDestination(node, a, delta);
    auto marked = checked;
    if (s.mask) {
        _InterlockedIncrement(queryDepth);
        const U count = s.end - s.first;
        // The private search already deduplicated by full serial. No
        // observers between marking and 542AA0: preserve the u16 backing,
        // not the transient bits. Seen resets all pages on a zero low bit.
        if (count <= D(bitmap + 0x2008)) {
            ++afterSearch.uses;
            auto* ids = reinterpret_cast<uint16_t*>(D(bitmap + 0x2010));
            for (U i = 0; i < count; ++i) ids[i] = uint16_t(pendingVisits[s.first + i].serial);
        } else {
            ++afterSearch.fallbacks;
            auto* bank = s.full ? &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(bitmap)) : nullptr;
            for (U i = s.first; i < s.end; ++i) {
                const auto& v = pendingVisits[i];
                if (bank) kntwr_query_identity::Seen(*bank, v.serial, true);
                const U id = uint16_t(v.serial);
                D(bitmap + 4*(id >> 5)) |= 1u << (id & 31);
                reinterpret_cast<void(__thiscall*)(U,const U*)>(delta + 0x56ee80)(bitmap + 0x2004, &id);
            }
            reinterpret_cast<Step>(delta + 0x542aa0)(bitmap);
        }
        marked = parts ? Qpc() : 0;
        Tracker own, reverse;
        const bool cache = !replay && !(soldierFlags & KNTWR_NO_SOLDIER_APPROACH);
        const U ownTracker = D(a + 0x388);
        U previousOwner = 0, n = 0, calls = 0;
        auto* list = reinterpret_cast<U*>(D(neighbors + 16));
        const U covered = s.ordinal > 1 ? (&s - 1)->covered : 0;
        const bool validPlan = cache && s.ordinal && unchangedOwners && ownTracker == s.owner;
        // Unrelated missing queries need not break the chain: every folded
        // pair names its actual producer in the same ordered chunk.
        if (validPlan && (soldierFlags & KNTWR_NO_SOLDIER_COMPACT ? s.prior <= covered : dependencies)) {
            ++stageBatch[KNTWR_BATCH_uses];
            stageBatch[KNTWR_BATCH_folded] += s.folded;
            n = liveCount;
            if (n) std::memcpy(list, neighborsLive, n * sizeof(U));
            own.hits = s.folded;
            for (U j = 0; j < s.actions; ++j) {
                const U action = pendingVisits[s.first + j].action;
                const auto& v = pendingVisits[s.first + B(action)];
                const bool markOnly = (action & MarkOnly) != 0;
                if (action & Forward) calls += own.Apply(ownTracker, a, v.other, v.identity, s.full, true, markOnly);
                if (action & Reverse) calls += reverse.Apply(v.reverseOwner, v.other, a, s.identity, s.full, true, markOnly);
            }
        } else {
            ++stageBatch[KNTWR_BATCH_fallbacks];
            ++stageCompact[s.expand ? s.opaque ? KNTWR_COMPACT_batch_provider : KNTWR_COMPACT_batch_predicate :
                failed ? KNTWR_COMPACT_batch_reselect : !cache || !s.ordinal ? KNTWR_COMPACT_batch_disabled :
                !validPlan ? KNTWR_COMPACT_batch_owner : KNTWR_COMPACT_batch_dependency];
            for (U i = s.first; i < s.end; ++i) {
                const auto& v = pendingVisits[i];
                const U other = v.other;
                if (!other) continue;
                list[n++] = other;
                // Rebuild a broken dependency without invalidating the
                // next occurrence for known, still unitless neighbors.
                if (!validPlan || !v.unitless)
                    calls += own.Apply(replay ? D(a + 0x388) : ownTracker, a, other,
                                       replay ? D(other + 0x2c) : v.identity, s.full, cache);
                // 52EDE2 tests the same actor against this unit's tracker;
                // 52EE05 marks it even when no pair is emitted.
                const U owner = unchangedOwners && !replay ? v.reverseOwner : D(other + 0x388);
                if (owner != previousOwner && !(unchangedOwners && !replay && v.duplicate))
                    calls += reverse.Apply(owner, other, a, replay ? D(a + 0x2c) : s.identity, s.full, cache);
                previousOwner = owner;
                if (replay) best = Reselect(a, other, scratch, best, distance);
            }
        }
        if (validPlan && own.complete) s.covered = covered + 1;
        commit[KNTWR_COMMIT_contact_hits] += own.hits + reverse.hits;
        commit[KNTWR_COMMIT_contact_misses] += own.misses + reverse.misses;
        commit[KNTWR_COMMIT_contact_calls] += calls;
        commit[KNTWR_COMMIT_contact_skips] += 2*n - calls;
        D(neighbors + 12) = n;
        if (n && !replay) {
            const U backing = D(scratch + 16);
            if (!s.groups) D(backing) = list[n-1];
            else {
                // The count is zero on return; longer earlier lists still
                // leave a suffix in the native scratch vector.
                ++stageBatch[KNTWR_BATCH_group_search];
                U written = 0;
                for (U i = s.end; i > s.first; --i) {
                    const auto& v = pendingVisits[i-1];
                    if (!v.other) continue;
                    if (!v.group) {
                        if (!written) { D(backing) = v.other; written = 1; }
                    } else {
                        const U group = MemberGroup(v.other, delta), members = D(group + 0x66c);
                        if (written >= members) continue;
                        std::memcpy(reinterpret_cast<U*>(backing) + written,
                                    reinterpret_cast<U*>(D(group + 0x670)) + written, 4*(members-written));
                        written = members;
                    }
                }
            }
        }
        _InterlockedDecrement(queryDepth);
    }
    const auto selected = timed ? Qpc() : 0;
    const auto rosterStart = nodeTotals.parts[KNTWR_NODE_roster].ticks;
    samplingNode = measure;
    const auto priorTracker = commit[KNTWR_COMMIT_tracker_us];
    if (!s.installing) ++stageCompact[KNTWR_COMPACT_melee_publish];
    if (newOrder) {
        ++stageBatch[KNTWR_BATCH_order_search];
        ApproachRefusal(KNTWR_COMMIT_approach_refused_route);
        // Order changes invalidate the approach, not the stage-entry
        // roster. NodeSearch still checks the actual key, bounds and winner.
        if (s.roster.unit) resolving = &s;
        FinishCombat(node, best);
        resolving = nullptr;
    } else ContinueSearch(s, node, best, parts ? selected : 0);
    samplingNode = false;
    const auto finished = timed ? Qpc() : 0;
    if (classStart && !classFinish) {
        const auto tracker = commit[KNTWR_COMMIT_tracker_us] - priorTracker;
        commit[KNTWR_COMMIT_class_before_us] += entered - classStart;
        commit[KNTWR_COMMIT_class_validate_us] += start - entered;
        commit[KNTWR_COMMIT_class_path_us] += checked - start;
        commit[KNTWR_COMMIT_class_visited_us] += marked - checked;
        commit[KNTWR_COMMIT_class_contacts_us] += selected - marked;
        commit[KNTWR_COMMIT_class_tracker_us] += tracker;
        commit[KNTWR_COMMIT_class_continuation_us] += finished - selected - tracker;
        classFinish = finished;
    }
    if (split) {
        commit[KNTWR_COMMIT_continuation_us] += finished - selected - (commit[KNTWR_COMMIT_tracker_us] - priorTracker);
        auto* p = afterSearch.parts;
        p[KNTWR_AFTER_validate].Add(start - entered, s.contacts);
        p[KNTWR_AFTER_path].Add(checked - start, s.best != 0);
        p[KNTWR_AFTER_visited].Add(marked - checked, s.end - s.first);
        p[KNTWR_AFTER_contacts].Add(selected - marked, s.contacts);
        p[KNTWR_AFTER_continuation].Add(finished - selected, 1);
    }
    if (measure) {
        auto* p = nodeTotals.parts;
        p[KNTWR_NODE_grid].Add(s.gridTicks, s.contacts);
        p[KNTWR_NODE_neighbors].Add(s.expansionTicks + selected - checked, s.contacts);
        p[KNTWR_NODE_reach].Add(s.reachTicks, s.checks);
        p[KNTWR_NODE_path].Add(checked - start, s.best != 0);
        p[KNTWR_NODE_finish].Add(finished - selected - (p[KNTWR_NODE_roster].ticks - rosterStart), 1);
    }
    return KNTWR_COMMIT_COUNT;
}

template<bool reduce, bool measure>
void Nearest(U node) {
    const U delta = nodeDelta, a = D(node + 4);
    const U neighbors = delta + 0x14525a4, scratch = delta + 0x14525b8;
    const auto start = measure ? Qpc() : 0;
    RememberDestination(node, a, delta);
    const U arc = g::Load<uint16_t>(delta + 0x14d0840);
    if (!reduce || !Grid(a, neighbors, arc))
        reinterpret_cast<void(__thiscall*)(U,U,float,U)>(queryEntry)(a, neighbors, 3.f, arc);
    const auto queried = measure ? Qpc() : 0;
    const U count = D(neighbors + 12);
    U best = 0, candidates = 0, checks = 0, paths = 0;
    float distance = 0;
    uint64_t reachTicks = 0, pathTicks = 0;
    for (U i = 0; i < count; ++i) {
        const U other = D(D(neighbors + 16) + 4*i);
        Contact(a, other, delta);
        Contact(other, a, delta);
        const U push = D(D(other) + 0xb4);
        // 62A230 -> 483D40 appends self. Keep the native scratch residue;
        // cold/growing lists and multi-agent providers use the real push.
        if (reduce && push == delta + 0x62a230 && D(scratch + 8) && !D(scratch + 12)) {
            D(D(scratch + 16)) = other;
            D(scratch + 12) = 1;
        } else reinterpret_cast<void(__thiscall*)(U,U)>(push)(other, scratch);
        for (U j = 0; j < D(scratch + 12); ++j) {
            const U c = D(D(scratch + 16) + 4*j);
            if constexpr (measure) ++candidates;
            // Same pure alive/reach predicates as target cull. 67970E
            // rejects friends unconditionally; no non-improver can win.
            float d;
            if constexpr (reduce) {
                if (D(c + 0x44) == D(a + 0x44)) continue;
                d = Distance2(c, a);
                if (best && !g::Above(distance, d)) continue;
            }
            if (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(c) != 1) continue;
            const auto before = measure ? Qpc() : 0;
            const B valid = reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x679700)(c, a);
            if constexpr (measure) { reachTicks += Qpc() - before; ++checks; }
            if (valid != 1) continue;
            if constexpr (!reduce) {
                d = Distance2(c, a);
                if (best && !g::Above(distance, d)) continue;
            }
            const auto pathStart = measure ? Qpc() : 0;
            const B samePath = reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x63e2e0)(a, c);
            if constexpr (measure) { pathTicks += Qpc() - pathStart; ++paths; }
            if (samePath == 1) {
                best = c;
                distance = d;
            }
        }
        D(scratch + 12) = 0;
    }
    const auto selected = measure ? Qpc() : 0;
    const auto rosterStart = nodeTotals.parts[KNTWR_NODE_roster].ticks;
    if constexpr (measure) samplingNode = true;
    FinishCombat(node, best);
    if constexpr (measure) {
        samplingNode = false;
        const auto finished = Qpc();
        auto* parts = nodeTotals.parts;
        parts[KNTWR_NODE_grid].Add(queried - start, count);
        parts[KNTWR_NODE_neighbors].Add(selected - queried - reachTicks - pathTicks, candidates);
        parts[KNTWR_NODE_reach].Add(reachTicks, checks);
        parts[KNTWR_NODE_path].Add(pathTicks, paths);
        parts[KNTWR_NODE_finish].Add(finished - selected - (parts[KNTWR_NODE_roster].ticks - rosterStart), 1);
    }
}

// 6543D0's first two pushes are its local and saved ESI. Resume after
// 659600, not at the entry: no second sequencer pass or shared effects.
__declspec(naked) void __fastcall Motion(U /*actor*/, U /*continuation*/) {
    __asm {
        push ecx
        push esi
        mov esi, ecx
        jmp edx
    }
}

// 659600 local frame at 659A28: saved EBX, EDI, ESI and a false
// "new destination" latch in DH. The executable owns the complete commit.
__declspec(naked) void __fastcall CommitRoute(U /*actor*/, U /*continuation*/) {
    __asm {
        sub esp, 80h
        push ebx
        push edi
        push esi
        mov edi, ecx
        mov eax, edx
        xor edx, edx
        jmp eax
    }
}

// 639200 on a frameless, unattached receiver. Before motion, the terrain
// branch needs the cell 819C35 WILL write, whereas the
// scale calculation at 654422 still needs the old +19C. Neither depends on
// the new posture: 819B8B indexes the grid at the original +48/+50.
void Material(U a, U delta) {
    const U model = D(D(a + 0x28) + 8);
    if (Byte(a + 0x18c) == 1 || _mm_comige_ss(_mm_setzero_ps(), _mm_set_ss(g::Load<float>(a, 0x4c))) ||
        D(D(D(model) + 0x281ac) + 0x28) == 1) {
        reinterpret_cast<Step>(delta + 0x639200)(a);
        return;
    }
    const U grid = D(model + 0xa0), bias = D(grid + 0x10), limit = D(grid + 0x14);
    const float scale = g::Load<float>(grid, 0x24);
    const U x = g::Cell(g::Mul(scale, g::Load<float>(a, 0x48)), bias, limit);
    const U z = g::Cell(g::Mul(scale, g::Load<float>(a, 0x50)), bias, limit);
    D(a + 0x5f8) = Byte(D(grid) + 4 * (x + (z << (Byte(grid + 8) & 31))));
}

// 80B6E0 for the certified unframed quiet step. 7ED1D0 only decides
// whether to clear these two latches: when both are zero, even the
// same-point test is dead. 7F7380 cannot unlink on an admitted commit.
void QuietDestination(U a, U delta, U flags) {
    if ((Byte(a+0x13c) || Byte(a+0x1a8)) && ((flags & 0x200) ||
        !reinterpret_cast<B(__thiscall*)(U,U)>(delta+0x7ed1d0)(a+0x424,a+0x160)))
        Byte(a+0x13c) = Byte(a+0x1a8) = 0;
    D(a+0x108) = D(a+0x188) = 0;
    std::memcpy(reinterpret_cast<void*>(a+0x160),reinterpret_cast<const void*>(a+0x424),20);
    D(a+0x10c) = D(a+0x40c);
    D(a+0x110) = flags;
    // TailInputs certified all thirteen singleton vtables. Inline the
    // +0C exits at 806510..806580 and state zero's +04 entry, 805AA0.
    const U initial = delta + 0x1454168;
    if (const U previous = D(a+0xf8)) {
        switch ((previous-initial)/4) {
        case 1: Byte(a+0x119)=0; [[fallthrough]];
        case 4: Byte(a+0x115)=0; [[fallthrough]];
        case 5: case 9: Byte(a+0x114)=0; break;
        case 3: case 7: Byte(a+0x116)=0; break;
        case 12: Byte(a+0x117)=0; break;
        }
    }
    D(a+0xf8) = initial;
    if (flags & 0x100) D(a+0x134)=0;
}

void QuietFinalizer(U a, U delta) {
    Byte(a + 0x365) = 0;
    if (Byte(a + 0xa1) == 1) {
        const U unit = D(a + 0x1f0);
        const auto active = reinterpret_cast<B(__thiscall*)(U)>(delta + 0x53eee0);
        Byte(a + 0xf0) = !active(unit) && D(unit + 0xaa0) != 0;
    }
    Byte(a + 0x5c) = 0;
    const U following = D(a + 0x1f8);
    if (following && D(following + 0x20f8) && D(D(following + 0x20f8) + 0x50) == 5)
        Byte(a + 0xf2) = 1;
    Material(a, delta);
    Byte(a + 0x61c) = 0;
}

void QuietActivity(U a, bool clearsTerrain) {
    static constexpr B activity[]{0, 5, 6, 7, 1, 2};
    ++D(a + 0x238);
    D(a + 0x1b8) = activity[D(a + 0x1d8)];
    if (clearsTerrain) D(a + 0x1c4) = 1;
    Byte(a + 0xef) = D(a + 0x1c4) != 1;
}

// SplitCandidate proves the quiet 66CE00 -> 658C50 branch. 63C440,
// 62DFF0 and 6718F0 have no effects. The watcher can only observe this
// receiver's move node. Its slot +0C returns zero, so only the direct
// (no watcher) arm runs 66B080. Both arms step an already begun node.
void DecideAndFinish(U a, U delta, bool clearsTerrain) {
    D(a + 0x3c) = 0x10000;
    D(a + 0x34) |= 0x20;
    Byte(a + 0x4b4) = 0;
    if (Byte(a + 0x35b) == 1) {
        Byte(a + 0x619) = 1;
        reinterpret_cast<Step>(delta + 0x66e780)(a + 0x2cc);
        Byte(a + 0x364) = 0;
    } else {
        Byte(a + 0x5ac) = Byte(a + 0x35c) = Byte(a + 0x364) = 0;
        Byte(a + 0xf1) = 1;
    }
    if (soldierFlags & KNTWR_NO_SOLDIER_COMPACT) {
        reinterpret_cast<Step>(delta + 0x819310)(a + 0x22c);
        ++D(a + 0x238);
        reinterpret_cast<Step>(delta + 0x663730)(a);
        reinterpret_cast<Step>(delta + 0x659600)(a);
    } else {
        // 819310 can only resubmit the same order and cannot complete a
        // tracking route. 663730 has a constant result for each quiet order.
        // Phase A did 807490, the reset test and 7F14C0 already. The
        // blocked-but-not-due branch (62F115) preserves the old +1C4.
        QuietActivity(a,clearsTerrain);
        // 63AF99 returns +40C without using the distance or 63F040's
        // speed cap when the time budget is exhausted.
        if (!g::Above(g::Sub(g::Load<float>(a, 0x410), g::Load<float>(a, 0x43c)), 0.f)) {
            const U flags = D(a + 0x438);
            if (!(flags & 1)) Byte(a + 0x440) = 1;
            QuietDestination(a,delta,flags);
            D(a + 0x43c) = std::bit_cast<U>(g::Add(g::Load<float>(a, 0x43c), g::Load<float>(delta + 0x131a7b0)));
        } else CommitRoute(a, delta + 0x659a28);
    }

    // 658FA1 has no action. Order 0..5 and stance 0/1/3 give activity
    // 0..2,5..C,17h or 18h: neither engaged nor label D is possible.
    // 805880 and +22C.vt18 are false. 55C2E0 is absent or queue-empty.
    QuietFinalizer(a,delta);
}

// 654440 and 670F40 resolve the same unit-wide terrain column, weather
// and fatigue class on every soldier. Nothing in phase B changes them.
struct QuietUnit {
    U unit, root, material, stats, rest, bonus;
    float now;
    void Refresh(U a, U delta) {
        unit = D(a + 0x1f0);
        root = D(a + 0x28);
        const auto test = [&](U fn) { return reinterpret_cast<B(__thiscall*)(U)>(delta + fn)(unit); };
        if (test(0x55ab90)) {
            const U type = D(D(unit + 0x2c) + 0x20);
            material = type == 1 ? 0xc : type == 2 ? 0x10 : 0;
        } else if (test(0x55abf0)) material = test(0x55c2a0) ? 0x14 : 0x18;
        else material = test(0x55c1c0) ? 0x18 : 0;
        const U model = D(root + 8), climate = D(D(model + 0xb0) + 0x198);
        now = g::Mul(g::UnsignedFloat(D(model + 0x58)), g::Load<float>(delta + 0x131a7b0));
        const U weather = D(D(D(climate + 0x10) + D(climate + 0x24)*8) + 0x10);
        stats = D(D(D(root + 0x2804c) + 0x10) + 0x6c0);
        rest = weather <= 1 ? D(stats + 0xd0 + weather*0x60 + 0x5c) : 0;
        const U classes = D(D(D(D(model) + 0x2804c) + 0x10) + 0x2c0);
        bonus = D(D(D(classes + 0x10) + 4*Byte(unit + 0xd48)) + 0x20) - (Byte(unit + 0x18e) == 1);
        if (Byte(unit + 0x18f) != 1) bonus += D(climate + 0x2c);
        if (Byte(unit + 0x190) != 1) bonus += D(climate + 0x30);
    }

    // 602E00. Both providers in 132B308 return zero. The other
    // providers are needed only at a deadline, never between updates.
    void Timer(U t, U delta) const {
        const bool due8 = _mm_comige_ss(_mm_set_ss(now), _mm_set_ss(g::Load<float>(t, 8)));
        const bool dueC = _mm_comige_ss(_mm_set_ss(now), _mm_set_ss(g::Load<float>(t, 12)));
        if (D(t + 4) != root || ((due8 || dueC) && D(t) != delta + 0x132b308))
            return reinterpret_cast<Step>(delta + 0x602e00)(t);
        if (due8) {
            D(t + 0x10) = 0;
            D(t + 8) = std::bit_cast<U>(g::Add(now, g::Load<float>(delta + 0x1325d20)));
        }
        if (dueC) {
            D(t + 0x18) = 0;
            D(t + 12) = std::bit_cast<U>(g::Add(now, g::Load<float>(delta + 0x1331c10)));
        }
        const float sum = g::Add(g::Add(g::Add(g::Load<float>(t, 0x1c), g::Load<float>(t, 0x10)),
                                         g::Load<float>(t, 0x18)), g::Load<float>(t, 0x14));
        const float lo = g::Load<float>(delta + 0x1318034), hi = g::Load<float>(delta + 0x1318038);
        D(t + 0x20) = std::bit_cast<U>(g::Above(sum, hi) ? hi : g::Above(lo, sum) ? lo : sum);
    }
    void Advance(U a, U delta) {
        if (unit != D(a + 0x1f0) || root != D(a + 0x28)) Refresh(a, delta);
        D(a + 0x44c) = D(a + 0x454) = D(a + 0x1bc);
        D(a + 0x450) = D(a + 0x1c0);
        float scale = g::Load<float>(delta + 0x1318048);
        if (material) {
            const U grid = D(D(root + 8) + 0xa0);
            scale = g::Load<float>(D(D(grid + 0x48) + 4*D(a + 0x19c)), material);
        }
        if (D(a + 0x220)) {
            const U modifier = D(D(unit + 0x2c) + 0xe4 + 4*D(unit + 0xc70));
            if (modifier) scale = g::Mul(g::Load<float>(modifier, 0x10), scale);
        }
        const float speed = g::Mul(scale, g::Load<float>(a, 0x1a4));
        std::memcpy(reinterpret_cast<void*>(a + 0x1a4), &speed, sizeof(speed));
        Motion(a, delta + 0x654513);

        // 586430 is just +5C. Keep low-word multiplication before the
        // signed division, and test the old band before clamping fatigue.
        const U activity = D(a + 0x1b8), values = D(a + 0x514) + 0x5c;
        U fatigue = activity < 8 ? D(values + 0x10) + rest :
                    D(values + (activity == 11 || activity == 12 ? 0x4f0 : 0x3d0));
        if (Byte(a + 0x118) == 1 && ((D(a + 0x110) & 1) || !Byte(a + 0x117))) {
            const float travel = g::Load<float>(a, 0x1a0);
            const U factor = g::Above(travel, g::Load<float>(delta + 0x1325ca8)) ? 0xbb0 :
                             g::Above(travel, g::Load<float>(delta + 0x131a7b0)) ? 0xb50 :
                             g::Above(travel, g::Load<float>(delta + 0x1325c88)) ? 0xaf0 : 0;
            if (factor) fatigue = U(int32_t(fatigue * D(stats + factor + 0x5c)) / 100);
        }
        const auto level = int32_t(D(a + 0x370) + fatigue + bonus);
        const U band = D(a + 0x374);
        if (band <= 5) {
            if (band && level < int32_t(D(values + 0x850 + 0x60*band))) D(a + 0x374) = band - 1;
            else if (band < 5 && level > int32_t(D(values + 0x8b0 + 0x60*band))) D(a + 0x374) = band + 1;
        }
        const auto low = int32_t(D(values + 0x850)), high = int32_t(D(values + 0xa90));
        D(a + 0x370) = U(level < low ? low : level > high ? high : level);
    }
};

// Full allocation extents from the tables' sized deleting destructors.
uint16_t ActorBytes(U table) {
    switch (table) {
    case 0x1333714: return 0x660;
    case 0x13475e4: return 0x670;
    case 0x132b7d8: return 0x674;
    case 0x132ba04: return 0x69c;
    case 0x132c0c8: case 0x132c2f0: case 0x132c528: return 0x6c8;
    case 0x13394c0: return 0x75c;
    case 0x13396e4: return 0x7bc;
    case 0x1339924: return 0x7d0;
    case 0x1339b64: return 0x7c0;
    case 0x1339da4: return 0x7c4;
    case 0x133af78: return 0x7d4;
    default: return 0x66c;
    }
}
struct Item {
    U serial;
    union { U timer, rejection; };
    union { uint16_t actorBytes, search; };
    uint16_t timerBytes;
};
struct Footprint {
    U actor, timer;
    uint16_t actorBytes, timerBytes;
    bool Covers(U a, const Item& item) const {
        return actor == a && actorBytes == item.actorBytes &&
            (!item.timer || (timer == item.timer && timerBytes == item.timerBytes));
    }
};
std::vector<Footprint> certified;
struct Streams { U model, seed, tick; };
struct Job {
    const U* roster;
    Item* items;
    B* admitted;
    U count, delta, csr;
    unsigned short cw;
    Streams streams;
    bool cache, search, full, melee;
};
enum : B { Refused, Conflict, Quiet, QuietBlocked, Native, Idle, RebuildIdle, StopWithReleases, Death, Follow, Reissue, Melee, Pursue, InstallIdle, DrawInstall, RebuildInstall, InstallPose, Shoving, Disarm };

bool SoldierEntry(U entry) {
    return entry == 0x66ce00 || entry == 0x6f50f0 || entry == 0x602eb0 || entry == 0x5fceb0;
}

// Redirect only the lifetime of the idle node's +08 call. The outer step,
// including stop/begin, motion and timers, still sees the real world.
struct IdleDispatch {
    U slots[13]; // 133405C .. 133408C
    U original, seed;
    bool redirectActor;
    U refusal;
};
void __fastcall PrivateIdle(U node) {
    const auto& dispatch = *reinterpret_cast<const IdleDispatch*>(D(node));
    D(node) = dispatch.original;
    const U a = D(node + 4);
    const U root = D(a + 0x28), nodeRoot = D(node + 0x14), weightsRoot = D(a + 0x45c);
    if (observeIdle) observeIdle(a, dispatch.refusal);
    // 66DD10 and 6631A0 only use these roots for the mode (+B0) and
    // random word. 80E028 and the transition picker 817BD6 must share
    // the same word as the three calls to 5FC070, in native draw order.
    U model[0xb4/4], local[3];
    model[0x50/4] = dispatch.seed;
    model[0xb0/4] = D(D(root + 8) + 0xb0);
    local[2] = reinterpret_cast<U>(model);
    D(node + 0x14) = D(a + 0x45c) = reinterpret_cast<U>(local);
    if (dispatch.redirectActor) D(a + 0x28) = reinterpret_cast<U>(local);
    reinterpret_cast<Step>(D(dispatch.original + 8))(node);
    if (dispatch.redirectActor) D(a + 0x28) = root;
    D(a + 0x45c) = weightsRoot;
    D(node + 0x14) = nodeRoot;
}

void StepIdle(U a, U serial, const Streams& streams, Step step, IdleDispatch& dispatch, bool redirectActor,
              U refusal = UINT32_MAX) {
    if (!dispatch.original) {
        dispatch.original = D(a + 0x22c);
        std::memcpy(dispatch.slots, reinterpret_cast<const void*>(dispatch.original), sizeof(dispatch.slots));
        dispatch.slots[2] = reinterpret_cast<U>(&PrivateIdle);
    }
    dispatch.redirectActor = redirectActor;
    dispatch.refusal = refusal;
    dispatch.seed = guard::IdleSeed(streams.seed, streams.tick, serial);
    D(a + 0x22c) = reinterpret_cast<U>(&dispatch);
    step(a);
    // An owner-side watcher may replace the node or bypass it entirely.
    if (D(a + 0x22c) == reinterpret_cast<U>(&dispatch)) D(a + 0x22c) = dispatch.original;
}

// 677BEF..677DF4: the rank is too far behind the line between the two
// units. Both centers must be unframed. Preserve the scalar reduction order.
bool SideStep(const Search& s, Acquisition& m) {
    const U other = D(s.approach.target + 0x388);
    if (!s.unit || !s.owner || !other || !D(s.approach.target + 0x1f0)) return false;
    const U start = s.owner + 0x6dc, end = other + 0x6dc;
    const auto div = [](float a, float b) { return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a), _mm_set_ss(b))); };
    const auto root = [](float v) { return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(v))); };
    const float width = g::Load<float>(s.unit, 0x2f0), depth = g::Load<float>(s.unit, 0x2f4);
    const float rank = div(g::UnsignedFloat(D(s.owner + 0x18)), g::Mul(div(g::Load<float>(nodeDelta + 0x131804c), width), depth));
    const float x = g::Load<float>(start), z = g::Load<float>(start, 8);
    const float dx = g::Sub(g::Load<float>(end), x), dz = g::Sub(g::Load<float>(end, 8), z);
    const float length2 = g::Add(g::Mul(dx, dx), g::Mul(dz, dz));
    if (!g::Above(length2, 0.f)) return false;
    const float scale = div(1.f, root(length2));
    const float nx = g::Mul(dx, scale), nz = g::Mul(dz, scale);
    const float ax = g::Sub(s.approach.x, x), az = g::Sub(s.approach.z, z);
    if (!g::Above(-g::Add(g::Mul(nx, ax), g::Mul(nz, az)), g::Mul(g::Mul(root(rank), depth), .5f))) return false;
    const bool left = g::Above(g::Add(g::Mul(nx, az), g::Mul(-nz, ax)), 0.f);
    m.x = g::Add(s.approach.x, g::Mul(width, left ? -nz : nz));
    m.z = g::Add(s.approach.z, g::Mul(width, left ? nx : -nx));
    m.heading = Bearing(nx, nz, nodeDelta);
    m.lane = Lane::Side;
    return true;
}

bool PreparePursuit(U a, U target, const Job& job, Begin& b, bool melee);
void StartPursuit(U a, Begin& b, bool melee, ChunkResult& out);

// 659B70 and 659DA0 -> 666730 share 661180's equal-weight selection.
// Neither private draw needs the model seed or a shared clip vector.
U MeleeClip(U a, U delta, U& seed, bool turn) {
    if (D(a + 0x444) || Byte(a + 0x458)) return 0;
    seed = guard::NextSeed(seed);
    const float scale = g::Load<float>(delta + 0x131a7ac);
    if (!g::Above(g::Load<float>(delta + (turn ? 0x131a7b0 : 0x1318038)), g::Mul(float(seed >> 16), scale))) return 0;
    seed = guard::NextSeed(seed);
    const U list = delta + (turn ? 0x14521b8 : 0x1452100);
    const U start = D(list), count = D(list+4);
    if (!count) return 0;
    const U clips = D(D(D(a + 0x218)) + 0x2c);
    U n = 0;
    for (U i = 0; i < count; ++i) n += D(clips + (start+i)*24 + 20) != 0;
    if (!n) return 0;
    const float threshold = g::Mul(float(n), g::Mul(float(seed >> 16), scale));
    U rank = 0;
    for (U i = 0; i < count; ++i)
        if (D(clips + (start+i)*24 + 20) && !g::Above(threshold, float(++rank))) return start+i;
    return 0;
}

// 66D3E0 routes these phases unconditionally through 64DE80. 66B080
// clears the watcher latch; it does not begin or replace the embedded node.
// E/11/12 may install a replacement at 64DFA7 and are excluded here.
bool DirectPhase(U phase) {
    return phase == 5 || phase == 0xf || phase == 0x10 || phase == 0x13 || phase == 0x14;
}

// 811870 returns zero for 1348EEC: the pending descriptor replaces the
// old melee node at 66E7BF, before reaching 66D750 in the same step.
bool PendingAttack(U a, U delta) {
    return Byte(a+0x35b)==1 && !Byte(a+0x35c) && !Byte(a+0x2e4) &&
        (!D(a+0x224) || D(a+0x224)==0xc) && D(a+0x2d4)==delta+0x1348eec &&
        D(D(a)+0x110)==delta+0x6502c0 && (D(a+0x2dc)==a+0x2cc || D(a+0x2dc)==a+0x228) &&
        D(a+0x2cc)==a && D(a+0x2e0)==a+0x228;
}

bool Replaceable(U a, U delta);

// 665860 -> 6631A0: 8 and A have no weight table. Resolve 817BB0 on
// the soldier stream before deciding whether +444 suppresses motion. Only
// the chosen clip is published; there is no second draw at the +04 call.
bool LocalAttackBegin(Search& s, U delta, U& seed) {
    const U a=s.actor;
    if (!PendingAttack(a,delta) || D(a)!=delta+0x1333714 || Byte(a+0xb4) ||
        D(a+0x2c8)!=D(a+0x28) || (Byte(a+0x35d)==1 && D(a+0x2d0)!=a+0x228)) return false;
    if (!Replaceable(a,delta) && !(D(a+0x230)==a && D(a+0x22c)==delta+0x1333e3c)) return false;
    const U old=D(a+0x1d8);
    if (old-0x3e<=2) return true;
    if (!D(a+0x218) || old>=0x49) return false;
    s.order=reinterpret_cast<B(__thiscall*)(U,U)>(delta+0x664b40)(a,10) ? 10 : 8;
    if (old==s.order) return true;
    if (!D(a+0x21c)) return false;
    const U choice=reinterpret_cast<U(__thiscall*)(U,U,U,U*)>(delta+0x817bb0)(D(a+0x21c),old,s.order,&seed);
    const U clip=D(choice);
    if (clip==0x360 || (Byte(choice+4) && !D(D(D(D(a+0x218))+0x2c)+24*clip+20))) return true;
    const auto skip=reinterpret_cast<B(__thiscall*)(U,U,U)>(delta+0x66af60);
    if (Byte(a+0x118)==1 && ((D(a+0x110)&1) || !Byte(a+0x117)) &&
        D(D(D(D(a+0x28)+8)+0xb0)+0x14)>1 && skip(a,clip,old)) return true;
    if (D(a+0x444) && !skip(a,D(D(a+0x444)),s.order)) return true;
    if (D(a+0x628)) return false;
    s.transition=reinterpret_cast<U(__thiscall*)(U,U)>(delta+0x7f1730)(D(a+0x218),clip);
    return s.transition!=0;
}

bool StopAttack(U a, U delta, guard::Stage& cache, guard::Result& result) {
    if (D(a)!=delta+0x1333714 || D(a+0x224) || Byte(a+0x35b)!=1 || Byte(a+0x35c) ||
        Byte(a+0x2e4) || Byte(a+0x2c4)!=1 || Byte(a+0x234) || !Byte(a+0x23c) ||
        Byte(a+0x5c0) || Byte(a+0x5ab) || D(a+0x1ec) || D(a+0x5b8) || !Byte(a+0x619)) return false;
    const U kind = D(a+0x2d4)-delta;
    if (kind!=0x1349054 && kind!=0x1349250 && kind!=0x1349298) return false;
    cache.acquired = cache.stoppingAttack = true;
    result = guard::SplitCandidate(a,delta,cache);
    cache.acquired = cache.stoppingAttack = false;
    return result.reason==guard::Reason::LocalQuiet &&
        (result.flags & ~(guard::DeferSubjects | guard::DeferRequest))==guard::NativeStep;
}

U AttackGate(U a, U delta, const Search* search) {
    if ((disabled & NoAttack) || (soldierFlags & KNTWR_NO_SOLDIER_COMPACT)) return KNTWR_GATE_attack_disabled;
    switch (D(a+0x2d4)-delta) {
    case 0x1348eec: break;
    case 0x13493b8: case 0x13472a4: return KNTWR_GATE_attack_move;
    case 0x1348640: return KNTWR_GATE_attack_fire;
    case 0x1348f7c: return KNTWR_GATE_attack_follow;
    case 0x1349054: case 0x1349250: case 0x1349298: return KNTWR_GATE_attack_stop;
    default: return KNTWR_GATE_attack_other;
    }
    if (Byte(a+0x2e4)) return KNTWR_GATE_attack_done;
    if (D(a+0x224)) return KNTWR_GATE_attack_phase;
    if (!PendingAttack(a,delta)) return KNTWR_GATE_attack_receiver;
    if (!search || !search->installing) return KNTWR_GATE_attack_search;
    if (search->orderedReason == KNTWR_ORDERED_driver_pending)
        return D(a)!=delta+0x1333714 || Byte(a+0xb4) || Byte(a+0x2c4)!=1 || D(a+0x230)!=a ||
            D(a+0x2c8)!=D(a+0x28) || (Byte(a+0x35d)==1 && D(a+0x2d0)!=a+0x228)
            ? KNTWR_GATE_attack_actor : KNTWR_GATE_attack_order;
    if (search->orderedReason >= KNTWR_ORDERED_tracker_mode && search->orderedReason <= KNTWR_ORDERED_tracker_setup)
        return KNTWR_GATE_attack_tracker;
    return search->orderedReason ? KNTWR_GATE_attack_driver : KNTWR_GATE_attack_tail;
}

U SecondaryGate(U a, U delta) {
    if (Byte(a+0x5ab)==1 && !Byte(a+0x534)) return KNTWR_GATE_secondary_watcher;
    if (D(a+0x22c)!=delta+0x1348b44 && D(a+0x22c)!=delta+0x133405c) return KNTWR_GATE_secondary_node;
    if (D(D(a)+0x138)!=delta+0x650650 || D(a+0x2c8)!=D(a+0x28) || D(a+0x1ec)) return KNTWR_GATE_secondary_actor;
    if (D(a+0x39c)) return KNTWR_GATE_secondary_request;
    if (D(a+0x3bc) || D(a+0x3c8)) return KNTWR_GATE_secondary_subjects;
    if (D(a+0x178)) return KNTWR_GATE_secondary_unlink;
    if (!D(a+0xf8) || D(a+0x444) || D(a+0x170)) return KNTWR_GATE_secondary_controller;
    return D(a+0x1d8)==5 ? KNTWR_GATE_secondary_order : KNTWR_GATE_secondary_draw;
}

U RouteGate(U a) {
    const U order = D(a+0x1d8), unit = D(a+0x1f0);
    if (D(a+0x304)) return KNTWR_GATE_route_frame;
    if (D(a+0x310)>1) return KNTWR_GATE_route_phase;
    if (Byte(a+0x118)==1 && ((D(a+0x110)&1) || !Byte(a+0x117))) return KNTWR_GATE_route_controller;
    if (!D(a+0x308)) return KNTWR_GATE_route_kind;
    if (order==10 || order!=D(a+0x308)) return KNTWR_GATE_route_order;
    if (order!=D(a+0x30c)) return KNTWR_GATE_route_change;
    if (!unit || Byte(unit+0xda4)!=1) return KNTWR_GATE_route_unit;
    if (Byte(a+0x31d)!=1 || Byte(a+0x31a)==1) return KNTWR_GATE_route_heading;
    return KNTWR_GATE_route_far;
}

// Admit a complete +08 occurrence, not just a speculative query. A failed
// proof leaves the original prepared search available to the ordered step.
bool PrepareMelee(Search& s, const Job& job, guard::Stage& cache, guard::Result& result, ChunkResult& out) {
    const U a = s.actor, delta = job.delta;
    auto& counts = out.melee;
    const auto reject = [](U& counter) { ++counter; return false; };
    if (!job.melee || !s.ordinal || s.contacts > D(delta + 0x14525ac) || (s.contacts && !D(delta + 0x14525c0)) ||
        s.end - s.first > D(delta + 0x14dec68)) return reject(counts.disabled);
    const auto tracker = [&](U why) {
        s.orderedReason = KNTWR_ORDERED_tracker_mode + (why - KNTWR_PATH_tracker_mode);
        ++out.paths[why];
        return reject(counts.tracker);
    };
    U seed = guard::IdleSeed(job.streams.seed, job.streams.tick, s.identity);
    if (s.installing && !LocalAttackBegin(s,delta,seed)) {
        s.orderedReason = KNTWR_ORDERED_driver_pending;
        return reject(counts.driver);
    }
    const U key = D(a+(s.installing ? 0x2f8 : 0x274));
    const bool destination = s.mode == 2;
    if (destination && (s.refusal || D(a + 0x444) ||
        !g::Above(s.approach.distance, g::Load<float>(delta + 0x1335a08)))) return tracker(KNTWR_PATH_tracker_mode);
    if (s.refusal || (!s.installing && !Byte(a + 0x23c)) || (!s.unit && (destination || s.approach.target || key)) ||
        (!s.installing && (!D(a+0x240) || D(D(a+0x240)+8) != job.streams.model)) ||
        D(D(a + 0x28) + 8) != job.streams.model) return tracker(KNTWR_PATH_tracker_setup);
    if (s.groups) for (U i = s.first; i < s.end; ++i) {
        const auto& v = out.visits[i];
        if (v.group && D(MemberGroup(v.other, delta) + 0x66c) > D(delta + 0x14525c0))
            return tracker(KNTWR_PATH_tracker_group);
    }
    auto& m = s.acquired;
    if (s.lost && (jitterEnabled || (disabled & NoLost))) return tracker(KNTWR_PATH_tracker_missing);
    // 6671CA: 659480 is a read-only projection for an unframed actor
    // or a copy of the cached, unframed +4F8 pose.
    // Publish the assignment and 553590 scratch tail with the other groups.
    if (!destination && !s.approach.target && s.roster.bounds &&
        (s.installing || ((!D(a+0x284) || s.clearTracker || s.lost) && D(a+0x288) <= 1)) &&
        (Byte(a+0xb4)==1 ? !D(a+0x504) : !D(a+0x10) && !D(a+0x18)) &&
        stageGuards.roster && D(delta+0x1450ce8) && !D(delta+0x1450cec)) {
        m.roster = true;
        if (s.roster.best) {
            s.refusal = PrepareApproach(s, out.visits.data());
            if (s.refusal) return tracker(KNTWR_PATH_tracker_setup);
        }
    }
    const U target = s.approach.target;
    if (!destination && !target) {
        // 6671BD..230. An explicit clear is not a jittered loss. A
        // cooldown, empty dispatch, or empty primary roster has no scan.
        ++out.late.empty_fallbacks;
        if (!s.installing && D(a+0x284) && !s.clearTracker && !s.lost) return tracker(KNTWR_PATH_tracker_missing);
        if (!m.roster && (s.installing || D(a+0x288) <= 1)) {
            const U keys = a+(s.installing ? 0x2f8 : 0x274);
            if (key ? (D(key+0x2cc) && D(s.unit+0xa8c)) || Byte(a+0xb4) :
                D(keys+4) || D(keys+8)) return tracker(KNTWR_PATH_tracker_missing);
            m.failedSearch = true;
        }
        if (s.mode == 1 && D(a+(s.installing ? 0x2f8 : 0x24c))) {
            if (D(a+0x178) || (!s.facingUnit && !D(a+0x444))) return tracker(KNTWR_PATH_tracker_missing);
        } else {
            // 678250..291: no facing unit. The third-key arm checks
            // group morale after stopping, not a second search.
            m.lane = Lane::Stop;
            const U group = D(a+0x1f8);
            m.complete = s.mode != 1 || !D(a+(s.installing ? 0x300 : 0x254)) || (group && (Byte(group+0x20de) == 1 ||
                reinterpret_cast<B(__thiscall*)(U)>(delta+0x6d03b0)(group+0x1ef4) == 1));
        }
    }
    if (target && !s.best && !m.roster && (!PureCandidate(a, target, delta) ||
        !reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x6795a0)(a + 0x274, a))) return tracker(KNTWR_PATH_tracker_invalid);
    // 66C160 or 658F7D, with no installer, parent or secondary watcher.
    // 6F50F0 jumps directly to 66CE00; 5FCEB0 wraps the same step.
    // SplitCandidate checks that the latter has no queued command, pose
    // transfer or chain and that its controller suffix is private.
    const U entry = D(D(a)+0xc)-delta;
    if ((entry != 0x66ce00 && entry != 0x6f50f0 && entry != 0x5fceb0 && !s.rider) ||
        Byte(a + 0xb5) || D(a + 0x628) || D(a + 0x1ec) ||
        D(a + 0x10) || D(a + 0x18) || D(a + 0x5b8) || Byte(a + 0x5c0) ||
        (Byte(a + 0x5ab) == 1 && !Byte(a + 0x534)) ||
        (Byte(a + 0xb4) ? (D(a + 0x224) != 0x12 && !Byte(a + 0x4b4)) :
         D(a + 0x224) ? !s.installing && !DirectPhase(D(a+0x224)) &&
             !(D(a+0x224)==1 && D(a+0x2d4)==delta+0x1348eec && Byte(a+0x35b)==1) :
         Byte(a + 0x35b) == 1 ? (!s.installing && !Byte(a + 0x35c)) || Byte(a + 0x2e4) :
                                Byte(a + 0x619) || !Byte(a + 0x618))) return reject(counts.driver);
    const auto& p = s.approach;
    m.previous = Byte(a+0x2c4)==1 && D(a+0x22c)==delta+0x1333e3c ? D(a+0x284) : 0;
    m.region = UINT32_MAX;
    if (p.blocked && !p.resolved) return reject(counts.reach);
    if (p.blocked && !s.mode) {
        m.lane = Lane::Stop;
        m.complete = true;
    }
    if (target && (s.best || !p.reachable)) {
        const float dy = g::Sub(g::Load<float>(a, 0x4c), g::Load<float>(target, 0x4c));
        if (!g::Above(g::Load<float>(dy < 0.f ? a : target, 0x54), std::fabs(dy))) return reject(counts.reach);
        const U own = LanePolygon(a, job.streams.model, m.region);
        const U other = LanePolygon(target, job.streams.model, m.region);
        if (!own || !other || D(own + 0x20) != D(other + 0x20)) return reject(counts.reach);
    }
    if (p.blocked && p.regionId != UINT32_MAX) m.region = p.regionId;
    if (m.region != UINT32_MAX && (!stageGuards.lookup || !D(delta + 0x14d0a70) || D(delta + 0x14d0a74)))
        return reject(counts.reach);
    const float dx = g::Sub(p.endX, p.x), dz = g::Sub(p.endZ, p.z);
    const float distance = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(g::Add(g::Mul(dx, dx), g::Mul(dz, dz)))));
    const bool close = target && !D(a + 0x178) && g::Above(g::Load<float>(delta + 0x1325d1c), distance);
    if (close && p.clear && m.lane != Lane::Stop) {
        const U vt = D(target), mount = D(vt + 0x9c) - delta;
        ++out.paths[mount == 0x461180 ? KNTWR_PATH_close_actor : mount == 0x4470b0 ?
                    KNTWR_PATH_close_mount : KNTWR_PATH_close_other];
        out.paths[KNTWR_PATH_target_va] = vt - delta;
        if (Byte(target + 0x35b) == 1 && !Byte(target + 0x2e4) && D(target + 0x2d4)) {
            const U watcher = D(target + 0x2d4);
            ++out.paths[D(watcher + 0x3c) == delta + 0x461180 ? KNTWR_PATH_watcher_null : KNTWR_PATH_watcher_other];
            out.paths[KNTWR_PATH_watcher_va] = watcher - delta;
        }
        if (!s.transition) m.action = MeleeClip(a, delta, seed, false);
        if (m.action) m.lane = Lane::Strike;
        else m.engage = true;
    }
    const bool playing = s.transition || D(a+0x444);
    if (destination) m.lane = Lane::Request;
    else if (m.lane == Lane::Stop) {
        if (playing && !s.transition) return reject(counts.submit);
    } else if (!target) {
        m.lane = playing ? Lane::Hold : Lane::Turn;
    } else if (m.lane == Lane::Strike || (!s.installing && Byte(a + 0x29c)) || playing ||
               (!Byte(a + 0x117) && Byte(a + 0x458) == 1)) {
        m.resetLatch = Byte(a + 0x117) == 1;
    } else if (p.closeLeft && p.closeRight) {
        m.lane = Lane::Back;
        m.heading = Bearing(dx, dz, delta);
        m.x = g::Sub(p.x, dx);
        m.z = g::Sub(p.z, dz);
    } else if (!p.left && !p.right) {
        const U other = D(target + 0x388);
        if (s.mode == 1 && s.owner && other && D(target + 0x1f0) &&
            (D(s.owner + 0x6ec) || D(other + 0x6ec))) return reject(counts.submit);
        if (s.mode != 1 || !SideStep(s, m)) m.lane = Lane::Turn;
    } else if (close) {
        if (g::Above(g::Load<float>(delta + 0x1331bc4), distance)) {
            const U slot = D(D(a) + 0xf0) - delta;
            if (slot != 0x462cb0 && slot != 0x447880) return reject(counts.close);
            if (slot == 0x462cb0) {
                m.lane = Lane::Back;
                m.heading = Bearing(dx, dz, delta);
                m.x = g::Sub(p.x, dx);
                m.z = g::Sub(p.z, dz);
            } else m.lane = Lane::Turn;
        } else m.lane = Lane::Turn;
    } else if (!p.destination || (!D(a + 0x254) && !D(a + 0x250)) || !s.route || s.route - 6 <= 1) {
        m.lane = Lane::Request;
    }
    if (m.lane != Lane::Hold) {
        if (D(a + 0x178) || D(a + 0x98) || D(a + 0x170) || !D(a + 0xf8) || Byte(a + 0xb4) ||
            D(a + 0x3bc) > 4 || (D(a + 0x3bc) && !D(a + 0x398)) ||
            (D(a + 0x3c8) && (!D(a + 0x3bc) || !D(a + 0x3cc)))) return reject(counts.submit);
        if (m.lane == Lane::Turn) {
            m.action = MeleeClip(a, delta, seed, true);
            if (m.action) m.lane = Lane::TurnClip;
            else m.heading = target ? Bearing(dx, dz, delta) : s.facing;
        }
    }
    cache.acquired = true;
    cache.installingAttack = s.installing;
    cache.clearsHolder = m.lane != Lane::Hold;
    cache.submitting = m.lane == Lane::Request;
    result = guard::SplitCandidate(a, delta, cache);
    cache.installingAttack = cache.acquired = cache.clearsHolder = cache.submitting = false;
    if (result.reason != guard::Reason::LocalQuiet || result.flags != guard::NativeStep) return reject(counts.tail);
    if (m.lane == Lane::Request) {
        auto& b = out.begins.emplace_back();
        if (!PreparePursuit(a, target, job, b, true)) {
            out.begins.pop_back();
            ++out.paths[KNTWR_PATH_fallbacks];
            return reject(counts.submit);
        }
        m.action = U(out.begins.size()) - 1;
    }
    m.unchanged = !s.installing && m.lane == Lane::Hold && m.previous == target && D(a + 0x298) == target &&
                  !(m.resetLatch && Byte(a + 0x29c)) && Byte(a + 0x294) == p.destination &&
                  (!p.destination || (D(a + 0x28c) == std::bit_cast<U>(p.endX) && D(a + 0x290) == std::bit_cast<U>(p.endZ)));
    ++counts.overlap;
    return true;
}

// 66E050 and 66E210 gather the radial neighbours and project onto the action
// vector at stage entry. An impulse can replace the recipient's embedded
// node (650753), so only the owner's ordered pass may apply it.
bool PrepareShove(U a, const Job& job, guard::Stage& cache, guard::Result& result, ChunkResult& out) {
    ++out.late.shove_fallbacks;
    const U delta = job.delta;
    const bool response = D(a+0x22c) == delta+0x13340e4;
    const U list = delta+(response ? 0x14525cc : 0x14525e0);
    if (!job.melee || D(a) != delta+0x1333714 || D(a+0x224) != (response ? 0x10u : 0x11u) || !D(a+0x444) ||
        !Byte(a+0x23c) || D(a+0x240) != D(a+0x28) || D(D(a+0x28)+8) != job.streams.model ||
        !stageGuards.radial[response] || D(list+12) || D(delta+0x14dec80)) return false;
    cache.acquired = true;
    result = guard::SplitCandidate(a,delta,cache);
    cache.acquired = false;
    if (result.reason != guard::Reason::LocalQuiet || result.flags != guard::NativeStep) return false;
    Search s{};
    s.actor = a;
    s.mask = Byte(a+0x34)&3;
    s.team = D(a+0x44);
    s.full = job.full;
    s.first = s.end = U(out.visits.size());
    if (s.mask && (Gather<true>(s,out) != KNTWR_COMMIT_COUNT || s.contacts > D(list+8) ||
                   s.end-s.first > D(delta+0x14dec68))) {
        out.nearby.grid = 0;
        out.visits.resize(s.first);
        return false;
    }
    const float radius = g::Add(g::Load<float>(a,0x58),g::Load<float>(delta+0x1318038));
    const float x = g::Load<float>(a,0x48), z = g::Load<float>(a,0x50);
    auto& plan = out.shoves.emplace_back();
    plan.response = response;
    plan.first = s.first;
    plan.end = s.end;
    plan.contacts = s.contacts;
    std::memcpy(plan.direction,reinterpret_cast<void*>(a+0x248),12);
    for (U i=s.first;i<s.end;++i) {
        auto& v = out.visits[i];
        if (!v.other) continue;
        const float dx = g::Sub(g::Load<float>(v.other,0x48),x), dz = g::Sub(g::Load<float>(v.other,0x50),z);
        const float forward = g::Add(g::Mul(g::Load<float>(a,0x248),dx),g::Mul(g::Load<float>(a,0x250),dz));
        if (!g::Above(forward,0.f)) continue;
        const float r = g::Add(g::Load<float>(v.other,0x58),radius);
        if (_mm_comige_ss(_mm_set_ss(g::Mul(r,r)),_mm_set_ss(g::Add(g::Mul(dx,dx),g::Mul(dz,dz)))))
            out.visits[s.first+plan.hits++].action = uint16_t(i-s.first);
    }
    if (plan.hits && !stageGuards.impulse[response]) {
        out.shoves.pop_back();
        return false;
    }
    return true;
}

struct ShoveDispatch { U slots[13]; Shove* plan; };
void __fastcall PrivateShove(U node) {
    auto& dispatch = *reinterpret_cast<ShoveDispatch*>(D(node));
    D(node) = nodeDelta+(dispatch.plan->response ? 0x13340e4 : 0x1334118);
    if (D(D(node+4)+0x444)) dispatch.plan->executed = true;
    else reinterpret_cast<Step>(D(D(node)+8))(node); // timer or completion only
}

void StepShove(U a, ChunkResult& out, Shove& plan) {
    ShoveDispatch dispatch;
    std::memcpy(dispatch.slots,reinterpret_cast<void*>(D(a+0x22c)),sizeof(dispatch.slots));
    dispatch.slots[2] = reinterpret_cast<U>(&PrivateShove);
    dispatch.plan = &plan;
    D(a+0x22c) = reinterpret_cast<U>(&dispatch);
    reinterpret_cast<Step>(nodeDelta+0x66ce00)(a);
    if (D(a+0x22c) == reinterpret_cast<U>(&dispatch)) D(a+0x22c) = nodeDelta+(plan.response ? 0x13340e4 : 0x1334118);
    --out.counts[KNTWR_TAIL_node_other];
    if (!plan.executed) return;
    ++out.late.shove_uses;
    --out.late.shove_fallbacks;
    out.late.shove_targets += plan.hits;
    const U visited = plan.end-plan.first;
    if (out.touched.size() < visited) out.touched.resize(visited);
    if (out.touchedCount < visited) out.touchedCount = visited;
    auto& neighbors = out.shoveNeighbors[plan.response];
    if (neighbors.size() < plan.contacts) neighbors.resize(plan.contacts);
    U n=0;
    for (U i=plan.first;i<plan.end;++i) {
        const auto& v = out.visits[i];
        out.touched[i-plan.first] = uint16_t(v.serial);
        if (v.other) neighbors[n++] = v.other;
    }
}

void PublishShoves(const ChunkResult& out, U delta) {
    for (U i=0;i<2;++i) {
        const auto& list = out.shoveNeighbors[i];
        if (!list.empty()) std::memcpy(reinterpret_cast<void*>(D(delta+(i ? 0x14525dc : 0x14525f0))),list.data(),4*list.size());
    }
    for (const auto& plan : out.shoves) if (plan.executed) {
        const U scratch = delta+(plan.response ? 0x14defb8 : 0x14df048);
        const auto apply = reinterpret_cast<void(__thiscall*)(U,U,const U*)>(delta+(plan.response ? 0x7f1c60 : 0x7f1900));
        for (U i=0;i<plan.hits;++i) {
            const U target = out.visits[plan.first+out.visits[plan.first+i].action].other;
            reinterpret_cast<void(__thiscall*)(U,U)>(delta+0x7fc120)(scratch,target);
            apply(scratch,0,plan.direction);
            reinterpret_cast<Step>(delta+0x7f7140)(scratch);
        }
    }
}

struct MeleeDispatch { U slots[13]; Search* search; ChunkResult* out; B slot; U watcher[18]; };
void __fastcall AttackBegin(U watcher) {
    auto* dispatch = reinterpret_cast<MeleeDispatch*>(D(watcher)-offsetof(MeleeDispatch,watcher));
    D(watcher) = nodeDelta+0x1348eec;
    reinterpret_cast<Step>(nodeDelta+0x7ff490)(watcher);
    D(dispatch->search->actor+0x22c) = reinterpret_cast<U>(dispatch);
}
void __fastcall AttackOrder(U node) {
    const auto& s=*reinterpret_cast<const MeleeDispatch*>(D(node))->search;
    const U a=s.actor;
    D(a+0x220)=0;
    if (s.order && D(a+0x1d8)!=s.order) {
        D(a+0x468)=D(a+0x470)=0;
        D(a+0x1d8)=s.order;
        if (s.transition) {
            D(a+0x444)=s.transition;
            D(a+0x448)=0x3f800000;
            D(a+0x1c0)=0;
        }
    }
    if (s.mode) Byte(a+0x478)=0;
}
void __fastcall PrivateMelee(U node) {
    auto& dispatch = *reinterpret_cast<MeleeDispatch*>(D(node));
    const auto& s = *dispatch.search;
    dispatch.search = nullptr;
    const auto& m = s.acquired;
    const U a = s.actor, delta = nodeDelta;
    D(node) = delta + 0x1333e3c;
    if (s.route - 4 <= 1) {
        Byte(node + 0x68) = 1;
        D(node + 0x60) = D(a + 0x424);
        D(node + 0x64) = D(a + 0x42c);
    }
    // 6771F2 -> 677427 bypasses the tracker even when a query won.
    if (s.mode == 2) return StartPursuit(a, dispatch.out->begins[m.action], true, *dispatch.out);
    // Valid branch of 6671A0. The reference delta is published separately.
    if (m.roster || m.failedSearch || s.best) {
        D(node + 0x58) = s.approach.target;
        D(node + 0x5c) = s.approach.target ? 0 : 40 + (s.identity & 15);
    } else {
        if (s.clearTracker || s.lost) D(node + 0x58) = 0;
        if (D(node + 0x5c)) --D(node + 0x5c);
    }
    if (D(node + 0x6c) != s.approach.target) {
        D(node + 0x6c) = s.approach.target;
        Byte(node + 0x68) = 0;
    }
    if (m.resetLatch) Byte(node + 0x70) = 0;
    if (m.engage) dispatch.out->pairs.push_back({a, s.approach.target});
    if (m.lane == Lane::Hold) return;
    if (m.lane == Lane::Request) return StartPursuit(a, dispatch.out->begins[m.action], true, *dispatch.out);
    // 66B9D0 and 655B80 both run 6595A0 -> 8120F0. Defer only
    // the intrusive releases; native clears the holder and both labels.
    if (D(a + 0x39c) || D(a + 0x3bc)) dispatch.out->Detach(a, dispatch.slot);
    if (m.lane == Lane::Stop) {
        reinterpret_cast<void(__thiscall*)(U,U)>(delta+0x6669b0)(a,0);
        if (m.complete) Byte(node+8) = 1;
        return;
    }
    if (m.lane == Lane::Strike || m.lane == Lane::TurnClip) {
        reinterpret_cast<void(__thiscall*)(U,U,U,U,float)>(delta + 0x6666e0)(a, m.action, 1, 0, 1.f);
        if (m.lane == Lane::Strike) *reinterpret_cast<uint16_t*>(node + 0x71) = 1;
        return;
    }
    U pose[]{D(a + 0x48), D(a + 0x4c), D(a + 0x50), m.heading, 0};
    if (m.lane == Lane::Turn)
        return reinterpret_cast<void(__thiscall*)(U,U*,U)>(delta + 0x66b9d0)(a, pose, 0);
    const float point[]{m.x, m.z};
    reinterpret_cast<void(__thiscall*)(U,U*,const float*,U)>(delta + 0x56de10)(D(D(a + 0x28) + 8), pose, point, 0);
    const bool side = m.lane == Lane::Side;
    reinterpret_cast<void(__thiscall*)(U,U*,float,U)>(delta + 0x655b80)(a, pose, 1.f, side ? 0x4040 : 0x4041);
    if (side) Byte(node + 0x70) = 1;
}

// Every worker writes its own compact lists. Preserve the last write to
// each byte in the three native temporary vectors, including old suffixes.
void StepMelee(Search& s, ChunkResult& out, MeleeDispatch& dispatch, B slot) {
    const U a = s.actor;
    const auto& m = s.acquired;
    if (!dispatch.slots[2]) {
        std::memcpy(dispatch.slots, reinterpret_cast<void*>(nodeDelta+0x1333e3c), sizeof(dispatch.slots));
        dispatch.slots[1] = reinterpret_cast<U>(&AttackOrder);
        dispatch.slots[2] = reinterpret_cast<U>(&PrivateMelee);
    }
    dispatch.search = &s;
    dispatch.out = &out;
    dispatch.slot = slot;
    if (s.installing) {
        // Leave the old vtable in place for 624DD0. Its 63CE00 decrement
        // is folded with the new assignment below, never sent twice.
        if (m.previous) D(a+0x284) = 0;
        if (!dispatch.watcher[1]) {
            std::memcpy(dispatch.watcher,reinterpret_cast<void*>(D(a+0x2d4)),sizeof(dispatch.watcher));
            dispatch.watcher[1] = reinterpret_cast<U>(&AttackBegin);
        }
        D(a+0x2d4) = reinterpret_cast<U>(dispatch.watcher);
    } else D(a + 0x22c) = reinterpret_cast<U>(&dispatch);
    reinterpret_cast<Step>(D(D(a) + 0xc))(a);
    auto& counts = out.melee;
    --counts.overlap;
    --out.counts[s.fromWatcher ? KNTWR_TAIL_watcher_begin : KNTWR_TAIL_node_1333e3c];
    if (dispatch.search) {
        // A watcher can finish without invoking the embedded +08 slot.
        if (D(a + 0x22c) == reinterpret_cast<U>(&dispatch)) D(a + 0x22c) = nodeDelta + 0x1333e3c;
        ++counts.driver;
        ++counts.fallbacks;
        return;
    }
    ++counts.uses;
    out.attacks += s.installing;
    out.recovered += s.lost;
    counts.unchanged += m.unchanged;
    if (s.rider) {
        ++out.late.rider_uses;
        --out.late.rider_fallbacks;
    }
    switch (m.lane) {
    case Lane::Hold: ++counts.held; break;
    case Lane::Turn: ++counts.turns; break;
    case Lane::Back: ++counts.backs; break;
    case Lane::Side: ++counts.sides; break;
    case Lane::Request: ++out.paths[KNTWR_PATH_melee]; break;
    case Lane::Strike: ++out.paths[KNTWR_PATH_near]; break;
    case Lane::TurnClip: ++out.turnClips; ++counts.turns; break;
    case Lane::Stop: break;
    }
    if (m.roster) {
        ++out.rosterCount;
        out.rosterMembers += s.roster.count;
        out.rosterLast = s.roster.last;
    }
    // The unit key only partitions work. A null unit still has a single
    // owner, and no target count is read during the publication dispatch.
    if (!s.approach.target && s.mode != 2) {
        ++out.paths[KNTWR_PATH_cooldown];
        ++out.late.empty_uses;
        --out.late.empty_fallbacks;
    }
    if (s.mode != 2 && s.approach.target != m.previous) {
        const auto reference = [&](U who, U change) {
            out.GroupFor(D(who + 0x1f0) | 1).effects.push_back({who, 0, change, nullptr});
            ++counts.references;
        };
        if (m.previous) reference(m.previous, UINT32_MAX);
        if (s.approach.target) reference(s.approach.target, 1);
    }
    if (m.region != UINT32_MAX) out.region = m.region;
    out.blocked += s.approach.blocked;
    if (!s.mask) return;
    ++out.visited;
    out.contactCount += s.contacts;
    const U visited = s.end - s.first;
    if (out.touched.size() < visited) out.touched.resize(visited);
    if (out.neighbors.size() < s.contacts) out.neighbors.resize(s.contacts);
    if (out.touchedCount < visited) out.touchedCount = visited;
    if (out.neighborCount < s.contacts) out.neighborCount = s.contacts;
    U n = 0;
    for (U i = s.first; i < s.end; ++i) {
        const auto& v = out.visits[i];
        out.touched[i - s.first] = uint16_t(v.serial);
        if (!v.other) continue;
        out.neighbors[n++] = v.other;
        if (s.owner && !v.unitless) {
            if (v.dependency && (&s - v.dependency)->covered) ++out.folded;
            else out.GroupFor(s.owner).effects.push_back({a, v.other, v.identity, &s, bool(v.nearPair)});
        }
        if (s.unit && v.reverseOwner && !v.duplicate)
            out.GroupFor(v.reverseOwner).effects.push_back({v.other, a, s.identity, &s, bool(v.nearPair)});
    }
    if (s.groups) {
        ++out.groupSearches;
        U written = 0;
        for (U i = s.end; i > s.first; --i) {
            const auto& v = out.visits[i-1];
            if (!v.other) continue;
            const U group = v.group ? MemberGroup(v.other, nodeDelta) : 0;
            const U count = group ? D(group + 0x66c) : 1;
            if (written >= count) continue;
            if (out.expandedMembers.size() < count) out.expandedMembers.resize(count);
            const U* source = group ? reinterpret_cast<const U*>(D(group + 0x670)) : &v.other;
            std::memcpy(out.expandedMembers.data() + written, source + written, 4*(count-written));
            out.expanded = out.expandedMembers[0];
            written = count;
        }
    } else if (n) out.expanded = out.neighbors[n-1];
    s.covered = 1;
}

// 52EDB0. Stop *before* a vector needs the game allocator. The owner
// finishes only that suffix, with no repeated mark or engagement.
void ApplyEffects(EffectGroup& group, bool ordered) {
    const U owner = group.owner;
    if (owner & 1) {
        for (const auto& e : group.effects) D(e.actor + 0x474) += e.serial;
        group.resume = U(group.effects.size());
        return;
    }
    const U tracker = owner + 0x74c, bits = owner + 0x76c, dirty = bits + 0x2004;
    for (; group.resume < group.effects.size(); ++group.resume) {
        const auto& e = group.effects[group.resume];
        const U serial = e.serial, bit = 1u << (serial & 31);
        auto& word = D(bits + 4*(uint16_t(serial) >> 5));
        if ((word & bit) && (!group.bank || kntwr_query_identity::Seen(*group.bank, serial, false))) continue;
        U pair = 0, unit = 0;
        if (e.nearPair) {
            unit = D(e.other + 0x1f0);
            for (U i = 0; i < D(tracker + 8); ++i) {
                const U p = D(tracker + 12) + 12*i;
                if (D(p) == unit) { pair = p; break; }
            }
        }
        if (D(dirty + 8) == D(dirty + 4) || (unit && !pair && D(tracker + 8) == D(tracker + 4))) {
            if (!ordered) return;
            reinterpret_cast<void(__thiscall*)(U,U,U)>(nodeDelta + 0x52edb0)(tracker, e.actor, e.other);
        } else {
            if (group.bank) kntwr_query_identity::Seen(*group.bank, serial, true);
            word |= bit;
            reinterpret_cast<uint16_t*>(D(dirty + 12))[D(dirty + 8)++] = uint16_t(serial);
            if (unit) {
                Byte(e.actor + 0x5ec) = 1;
                if (!pair) {
                    pair = D(tracker + 12) + 12*D(tracker + 8)++;
                    D(pair) = unit;
                    D(pair + 4) = D(pair + 8) = 0;
                }
                ++D(pair + 4);
            }
        }
        ++group.contacts;
        group.pairs += unit != 0;
        group.changes += InterlockedExchange(&e.source->acquired.unchanged, 0);
    }
}

std::vector<EffectGroup*> effectHeads;
void __fastcall PublishOwner(void*, U index) {
    effectHeads[index]->thread = GetCurrentThreadId();
    for (auto* p = effectHeads[index]; p; p = p->next) {
        ApplyEffects(*p, false);
        if (p->resume != p->effects.size()) break;
    }
}

void PublishMelee(U pool, const Job& job) {
    effectHeads.clear();
    U folded = 0, contacts = 0, blocked = 0;
    for (auto& out : byChunk) {
        if (!out.melee.uses) continue;
        folded += out.folded;
        contacts += out.contactCount;
        blocked += out.blocked;
        afterSearch.uses += out.visited;
        stageBatch[KNTWR_BATCH_group_search] += out.groupSearches;
        if (out.neighborCount) {
            std::memcpy(reinterpret_cast<void*>(D(nodeDelta + 0x14525b4)), out.neighbors.data(), 4*out.neighborCount);
            auto* expanded = reinterpret_cast<U*>(D(nodeDelta + 0x14525c8));
            if (out.expanded) expanded[0] = out.expanded;
            if (out.expandedMembers.size() > 1)
                std::memcpy(expanded+1, out.expandedMembers.data()+1, (out.expandedMembers.size()-1)*4);
        }
        if (out.region != UINT32_MAX) D(D(nodeDelta + 0x14d0a78)) = out.region;
        if (out.rosterCount) {
            D(D(nodeDelta+0x1450cf0)) = out.rosterLast;
            commit[KNTWR_COMMIT_roster_uses] += out.rosterCount;
            commit[KNTWR_COMMIT_roster_members] += out.rosterMembers;
        }
        for (U j = 0; j < out.owners; ++j) {
            auto& g = out.groups[j];
            g.next = nullptr;
            g.resume = g.contacts = g.pairs = g.changes = 0;
            auto it = effectHeads.begin();
            while (it != effectHeads.end() && (*it)->owner != g.owner) ++it;
            if (it == effectHeads.end()) {
                g.tail = &g;
                g.bank = job.full && !(g.owner & 1) ?
                    &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(g.owner + 0x76c)) : nullptr;
                effectHeads.push_back(&g);
            } else {
                g.bank = (*it)->bank;
                (*it)->tail->next = &g;
                (*it)->tail = &g;
            }
        }
    }
    stageMelee.groups = U(effectHeads.size());
    if (!effectHeads.empty()) ntw_pool_dispatch(pool, reinterpret_cast<U>(&PublishOwner), stageMelee.groups, nullptr);
    U attempts = 0;
    for (auto* head : effectHeads) {
        work.effects.Add(head->thread);
        for (auto* p = head; p; p = p->next) {
            if (p->resume != p->effects.size()) {
                ++stageMelee.growth;
                ApplyEffects(*p, true);
            }
            if (!(p->owner & 1)) attempts += U(p->effects.size());
            stageMelee.contacts += p->contacts;
            stageMelee.pairs += p->pairs;
            stageMelee.unchanged -= p->changes;
        }
    }
    workerTotals.uses += stageMelee.uses;
    nodeTotals.uses += stageMelee.uses;
    commit[KNTWR_COMMIT_approach_uses] += stageMelee.uses;
    commit[KNTWR_COMMIT_approach_blocked] += blocked;
    commit[KNTWR_COMMIT_lane_uses] += blocked;
    commit[KNTWR_COMMIT_contact_calls] += stageMelee.contacts;
    commit[KNTWR_COMMIT_contact_skips] += 2*contacts - stageMelee.contacts;
    commit[KNTWR_COMMIT_contact_hits] += folded + attempts - stageMelee.contacts;
    commit[KNTWR_COMMIT_contact_misses] += stageMelee.contacts;
    stageBatch[KNTWR_BATCH_uses] += stageMelee.uses;
    stageBatch[KNTWR_BATCH_folded] += folded;
}
U ProjectionHeading(U a) {
    return Byte(a + 0x31d) ? uint16_t(g::Load<uint16_t>(a, 0x5cc) + g::Load<uint16_t>(a, 0x64)) : UINT32_MAX;
}

U RequestPolygon(U model, const U* point, U mode, Begin& b);

// Only the 1333714 receiver reaches this cache. 63B3E0 sees no parent
// and three false type leaves; 62A620 calls 532320 on the same unit.
// Keep the lazy radius lookup behind the original settings checks.
struct MoveUnit {
    U key;
    bool forced, eligible, sampled;
    float radius;
    float Radius(U delta) {
        if (!sampled) {
            radius = reinterpret_cast<float(__thiscall*)(U)>(delta+0x57e1f0)(key);
            sampled = true;
        }
        return radius;
    }
};

// 66AD00 -> 7FD070 projects in mode 3. Only take an unframed,
// walkable polygon containing BOTH points: the native queue drains
// in one pop, even when the stencil starts with an invalid ID.
bool Project(U a, U delta, U model, U unit, U heading, U* output, Begin& b, MoveUnit& move) {
    // Leave first-use initialization and nonempty native scratch alone.
    if (!D(delta + 0x15adb74) || D(delta + 0x15adb7c) || !D(delta + 0x15afb94) || D(delta + 0x15afb98) ||
        !D(delta + 0x14d0a70)) return false;
    const U root = D(a + 0x28), owner = D(root + 0x2804c);
    if (D(unit + 0x14) != root || !owner || !D(owner + 0x10) || !D(D(owner + 0x10) + 0x6bc) ||
        D(a + 0x300) || D(a + 0x304)) return false;
    const float x = g::Load<float>(a, 0x2f4), z = g::Load<float>(a, 0x2fc);
    const U polygon = RequestPolygon(model, reinterpret_cast<const U*>(a + 0x2f4), 3, b);
    if (!polygon || D(polygon + 0x24)) return false;
    const U getter = D(D(polygon + 12)) - delta;
    if (getter != 0x447880 && (getter != 0x7ff170 || Byte(polygon + 0x10) != 1)) return false;
    const float offset = g::Mul(move.Radius(delta), g::Load<float>(a, 0x5d0));
    const U angle = delta + 0x176cff8 + 8*heading;
    const float from[]{x, z}, to[]{g::Add(g::Mul(g::Load<float>(angle), offset), x),
                                  g::Add(g::Mul(g::Load<float>(angle, 4), offset), z)};
    const auto contains = reinterpret_cast<B(__thiscall*)(U,const float*,float)>(delta + 0x10e73f0);
    if (contains(D(polygon + 8), from, 0) != 1) return false;
    const float dx = g::Sub(to[0], x), dz = g::Sub(to[1], z);
    if (!g::Above(g::Add(g::Mul(dx, dx), g::Mul(dz, dz)), 0.f)) {
        std::memcpy(output, reinterpret_cast<const void*>(a + 0x2f4), 20);
        return true;
    }
    if (contains(D(polygon + 8), to, 0) != 1) return false;
    reinterpret_cast<U(__thiscall*)(U,U*,const float*,U)>(delta + 0x57e870)(model, output, to, 0);
    output[3] = output[4] = 0;
    return true;
}

bool QuietBegin(U a, U delta) {
    const auto speed2 = [a](U offset) {
        const float v = g::Mul(g::Load<float>(a, offset), g::Load<float>(a, 0x6c));
        return g::Mul(v, v);
    };
    return !D(a + 0x4e8) && (D(a + 0x1b8) == 0xd ||
        !g::Above(g::Add(speed2(0xc8), speed2(0xcc)), g::Load<float>(delta + 0x1325d20)));
}

// Recheck the branch before publishing anything. The old node destructor
// 623A70 and the pre-begin hook only touch this soldier on this arm.
bool MoveBegin(U a, U delta, bool descriptor = false) {
    return D(a) == delta + 0x1333714 && Byte(a + 0xec) == 1 && !g::Load<uint16_t>(a, 0xb4) &&
        !D(a + 0x628) && !D(a + 0x1ec) && !D(a + 0x18) && !D(a + 0x10) && !D(a + 0x224) &&
        !Byte(a + 0x5c0) && !(Byte(a + 0x5ab) == 1 && !Byte(a + 0x534)) &&
        Byte(a + 0x35b) == 1 && !Byte(a + 0x35c) && !Byte(a + 0x2e4) &&
        D(a + 0x2d4) == delta + (descriptor ? 0x13472a4 : 0x13493b8) &&
        (D(a + 0x2dc) == a + 0x2cc || (descriptor && D(a + 0x2dc) == a + 0x228)) &&
        D(a + 0x2cc) == a && D(a + 0x2e0) == a + 0x228 && D(a + 0x228) == a &&
        (Byte(a + 0x35d) != 1 || D(a + 0x2d0) == a + 0x228) && QuietBegin(a, delta);
}

// 650DE4 calls the embedded destructor with flags=1 (never delete).
// No installed node means no destructor; the idle and timed nodes share
// 623A70, and 7EC8B0 clears the fire state before its base destructor.
bool Replaceable(U a, U delta) {
    if (Byte(a + 0x2c4) != 1) return true;
    if (D(a + 0x230) != a) return false;
    switch (D(a + 0x22c) - delta) {
    case 0x1348b44: case 0x133405c: case 0x1348d2c: case 0x13488ec:
    case 0x13487b8: case 0x1348738: case 0x1347270: case 0x1334028:
    case 0x1333ea4: case 0x1334118: case 0x13340e4: case 0x133414c: return true;
    default: return false;
    }
}

// 67A790 -> 6498B0: a uniform 2x2 stencil contributes exactly one id, no
// boundary list or point-in-polygon calls. Mode 0 accepts every polygon.
U UniformPolygon(U model, const U* point, U& id) {
    if (point[3] || point[4]) return 0;
    const U grid = D(model + 0xb8);
    const float x = std::bit_cast<float>(point[0]), z = std::bit_cast<float>(point[2]);
    if (!grid || D(D(grid + 0x38) + 8) != model ||
        !(x >= g::Load<float>(model, 0x74) && x <= g::Load<float>(model, 0x7c) &&
          z >= g::Load<float>(model, 0x78) && z <= g::Load<float>(model, 0x80))) return 0;
    const auto cell = [grid](float v) {
        return g::Cell(g::Mul(v, g::Load<float>(grid, 0x24)), D(grid + 0x10), D(grid + 0x14));
    };
    const U ix = cell(x), iz = cell(z), size = D(grid + 12);
    if (ix >= size || iz >= size) return 0;
    const U stride = 8u << (D(grid + 8) & 31), p = D(grid) + iz*stride + ix*8 + 4;
    id = g::Load<uint16_t>(p);
    if (id >= 0xfffe || (ix+1 < size && g::Load<uint16_t>(p+8) != id) ||
        (iz+1 < size && (g::Load<uint16_t>(p+stride) != id ||
                         (ix+1 < size && g::Load<uint16_t>(p+stride+8) != id)))) return 0;
    return D(D(D(grid + 0x3c) + 0x50) + 4*id);
}

// 67A790's nonuniform stencil, in 6498B0 encounter order. Do not borrow
// the shared vector or grow it on a worker. The exhaustive miss stays native.
U RequestPolygon(U model, const U* point, U mode, Begin& b) {
    if (const U p = UniformPolygon(model, point, b.lastId)) {
        if (!mode || mode > 5 || D(p + 0x18) != U(mode != 2)) return p;
        return 0;
    }
    if ((soldierFlags & KNTWR_NO_SOLDIER_COMPACT) || point[3] || point[4]) return 0;
    const U grid = D(model + 0xb8);
    const float pos[]{std::bit_cast<float>(point[0]), std::bit_cast<float>(point[2])};
    if (!grid || D(D(grid + 0x38) + 8) != model ||
        !(pos[0] >= g::Load<float>(model,0x74) && pos[0] <= g::Load<float>(model,0x7c) &&
          pos[1] >= g::Load<float>(model,0x78) && pos[1] <= g::Load<float>(model,0x80))) return 0;
    const auto cell = [grid](float v) {
        return g::Cell(g::Mul(v, g::Load<float>(grid,0x24)), D(grid+0x10), D(grid+0x14));
    };
    const U x = cell(pos[0]), z = cell(pos[1]), size = D(grid+12);
    if (x >= size || z >= size) return 0;
    U ids[16], count = 0;
    const auto add = [&](U id) {
        for (U j = 0; j < count; ++j) if (ids[j] == id) return true;
        if (count == std::size(ids) || count >= D(nodeDelta + 0x14d0a70)) return false;
        ids[count++] = id;
        return true;
    };
    for (U r = z; r < z+2 && r < size; ++r) for (U c = x; c < x+2 && c < size; ++c) {
        const U p = D(grid) + 8*(c + (r << (D(grid+8) & 31)));
        const U id = g::Load<uint16_t>(p,4);
        if (id != 0xfffe) {
            if (!add(id)) return 0;
        } else for (U l = D(p); l; l = D(l+0x14))
            if (D(l) == 0x100 && !add(D(D(l+12)+0x1c))) return 0;
    }
    const auto contains = reinterpret_cast<B(__thiscall*)(U,const float*,float)>(nodeDelta + 0x10e73f0);
    for (U j = 0; j < count; ++j) {
        if (ids[j] >= 0xfffe) continue;
        const U p = D(D(D(grid+0x3c)+0x50) + 4*ids[j]);
        if (mode && mode <= 5 && D(p+0x18) == U(mode != 2)) continue;
        if (contains(D(p+8), pos, 0) == 1) {
            b.lastId = ids[0];
            b.boundary = true;
            return p;
        }
    }
    return 0;
}

bool OutsideReuse(const U* prior, const U* next) {
    for (U i : {1u, 6u}) for (U j = i; j < i+3; ++j)
        if (!(std::fabs(g::Sub(std::bit_cast<float>(next[j]), std::bit_cast<float>(prior[j]))) <= 50.f)) return true;
    return false;
}

// 7FC030's five lookups, before the first manager write at 7FC085.
void PrepareReuse(U a, U model, Begin& b) {
    const U old = D(a + 0x39c), paths = D(model + 0xb4);
    if (!old || Byte(old + 0x20) != 1 || Byte(old + 0x21) != 1 || !paths || D(D(paths) + 8) != model) return;
    const U* prior = reinterpret_cast<const U*>(old + 0x24);
    const U* next = b.request;
    if (prior[14] != next[14] || B(prior[13]) != B(next[13]) || B(prior[15]) != B(next[15]) ||
        !(std::bit_cast<float>(prior[11]) >= std::bit_cast<float>(next[11]))) return;
    if (OutsideReuse(prior, next)) return;
    const U end = RequestPolygon(model, next + 6, next[14], b);
    if (!end || end != D(old + 0x68)) return;
    // Uniform lookup selected the sole polygon even in the stricter mode.
    // Reuse it for mode zero and preserve the last stencil ID for publish.
    const U endId = b.lastId;
    const bool uniform = !b.boundary;
    for (U i : {1u, 6u}) {
        const U polygon = RequestPolygon(model, prior + i, 0, b);
        if (!polygon) return;
        const U replacement = i==6 && uniform ? end : RequestPolygon(model, next + i, 0, b);
        if (i==6 && uniform) b.lastId=endId;
        if (polygon != replacement) {
            b.differentPolygon = replacement != 0;
            return;
        }
    }
    b.polygon = end;
    b.reuse = old;
    std::memcpy(b.previous, prior, sizeof(b.previous));
}

// 8021E0 -> 8022B5 produces an immediately completed, edge-free root.
// A failed reuse proof is not itself evidence that 7FC030 would fail.
bool DirectRequest(U a, const Job& job, Begin& b) {
    const U model = job.streams.model, delta = job.delta;
    if (!model || D(D(a + 0x28) + 8) != model || Byte(model + 0x54) ||
        (soldierFlags & (KNTWR_NO_SOLDIER_COMPACT | KNTWR_NO_SOLDIER_REUSE)) ||
        !stageGuards.lookup || !D(delta + 0x14d0a70) || D(delta + 0x14d0a74)) return false;
    const U paths = D(model + 0xb4), old = b.old = D(a + 0x39c);
    if (!paths || D(paths) != D(a + 0x28) || (old && D(old + 4) != D(paths))) return false;
    if (b.reuse) {
        if (D(old + 0x64)) return false;
        if (const U parent = D(old + 12)) {
            if (D(parent + 12) || D(parent + 4) != D(paths) || D(parent + 0x64) ||
                D(parent + 0x68) != b.polygon) return false;
            // 801FA0 always references the root, not the previous child.
            b.reuse = parent;
        }
        return true;
    }
    const U polygon = RequestPolygon(model, b.request + 1, b.request[14], b);
    if (!polygon || polygon != RequestPolygon(model, b.request + 6, b.request[14], b) || D(polygon + 0x24) ||
        D(polygon + 0x18) == 1 || !D(polygon + 12)) return false;
    const U predicate = D(D(polygon + 12)) - delta;
    if (predicate != 0x447880 && (predicate != 0x7ff170 || Byte(polygon + 0x10) != 1)) return false;
    if (old && Byte(old + 0x20) == 1 && Byte(old + 0x21) == 1 && D(old + 0x68) == polygon &&
        D(old + 0x5c) == b.request[14] && Byte(old + 0x58) == B(b.request[13]) &&
        Byte(old + 0x60) == B(b.request[15]) &&
        g::Load<float>(old, 0x50) >= std::bit_cast<float>(b.request[11]) &&
        !b.differentPolygon && !OutsideReuse(reinterpret_cast<const U*>(old + 0x24), b.request)) return false;
    b.polygon = polygon;
    return true;
}

// 678077 and 66D8BD read the other soldier twice. Snapshot the one
// unframed point, speed and 63EFA0 request together before motion starts.
bool PreparePursuit(U a, U target, const Job& job, Begin& b, bool melee) {
    const U delta = job.delta;
    // 63EFA0 samples the same +3C getter on all the supported wrappers.
    if (D(D(a)+0x3c) != delta+0x62a620 || !D(a + 0x44) || Byte(a + 0x174) ||
        D(a + 0x3bc) > 4 || (D(a + 0x3bc) && !D(a + 0x398)) ||
        (D(a + 0x3c8) && (!D(a + 0x3bc) || !D(a + 0x3cc))) ||
        (target && (D(target + 0x10) || D(target + 0x18) || D(D(target + 0x28) + 8) != job.streams.model)) ||
        (Byte(a + 0x35b) == 1 && !Byte(a + 0x2e4) && D(D(a + 0x2d4) + 0x14) != delta + 0x462cb0)) return false;
    U point[5];
    if (target) reinterpret_cast<U(__thiscall*)(U,U*)>(delta + 0x659480)(target, point);
    else std::memcpy(point, reinterpret_cast<void*>(a + 0x25c), sizeof(point));
    if (point[3] || point[4]) return false;
    reinterpret_cast<U(__thiscall*)(U,U*,const U*,U,U)>(delta + 0x63efa0)(a, b.request, point, 0, 3);
    bool changed = false;
    if (D(a + 0x3bc) && !g::LabelsMatch(a + 0x394, [](U base,U,U) { return base != 0; }, changed)) return false;
    if (!changed) PrepareReuse(a, job.streams.model, b);
    if (!DirectRequest(a, job, b)) return false;
    const float dx = g::Sub(g::Load<float>(a, 0x48), std::bit_cast<float>(point[0]));
    const float dz = g::Sub(g::Load<float>(a, 0x50), std::bit_cast<float>(point[2]));
    const bool nearPoint = g::Above(g::Load<float>(delta + 0x1325d54), g::Add(g::Mul(dx, dx), g::Mul(dz, dz)));
    b.scale = D(D(a + 0x1e8) + (melee ? nearPoint ? 0x1c : 0x20 : 0x2c));
    if (!target) b.heading = 1 | (U(g::Load<uint16_t>(a, 0x270)) << 16) | (U(nearPoint) << 8);
    return true;
}

bool PrepareBegin(U a, U delta, ChunkResult& out, MoveUnit& move, bool descriptor) {
    const auto refuse = [&](U reason) { ++out.burst[reason]; return false; };
    if (!MoveBegin(a, delta, descriptor) || !D(a + 0x44)) return refuse(KNTWR_BURST_prefix_actor);
    const bool extend = !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT);
    const bool replace = D(a+0x22c) != delta + 0x1348b44 || Byte(a+0x2c4) != 1;
    const bool disarm = extend && !(disabled & NoAttack) && Byte(a+0x2c4)==1 &&
                        D(a+0x22c)==delta+0x1333e3c && D(a+0x230)==a;
    if ((replace && !extend) || (!disarm && !Replaceable(a, delta))) return refuse(KNTWR_BURST_prefix_node);
    const U unit = D(a + 0x1f0), model = D(D(a + 0x28) + 8);
    const U heading = ProjectionHeading(a);
    const bool adjust = heading != UINT32_MAX;
    if (move.key != unit || !extend || !unit) {
        move.key = unit;
        move.sampled = false;
        move.forced = reinterpret_cast<B(__thiscall*)(U)>(delta+0x64f8f0)(a) != 0;
        move.eligible = reinterpret_cast<B(__thiscall*)(U)>(delta+0x62a620)(a) != 0;
    }
    // 7FF680 -> 650860 -> 816080: the first order is +308, not
    // the completion order at +30C. A close projected destination instead
    // turns or completes immediately at 816173, before any submission.
    if (descriptor) {
        // 818601 would schedule a second, timed route with shared callbacks.
        if (!extend || D(a+0x300) || D(a+0x304) || D(a+0x328) || D(a+0x2c8)!=D(a+0x28) ||
            (!Byte(a+0x31c) && D(a+0x1d8)-0x3e<=2)) return false;
        if (adjust && unit && !(Byte(a+0x118)==1 && ((D(a+0x110)&1) || !Byte(a+0x117)))) {
            const U root=D(a+0x28), owner=D(root+0x2804c);
            if (D(unit+0x14)!=root || !owner || !D(owner+0x10) || !D(D(owner+0x10)+0x6bc)) return false;
            const float radius = move.Radius(delta);
            const float dx=g::Sub(g::Load<float>(a,0x2f4),g::Load<float>(a,0x48));
            const float dz=g::Sub(g::Load<float>(a,0x2fc),g::Load<float>(a,0x50));
            float squared;
            __asm fld radius
            __asm fmul radius
            __asm fstp squared
            if (g::Above(squared,g::Add(g::Mul(dz,dz),g::Mul(dx,dx)))) return false;
        }
    }
    U order = D(a + (descriptor ? 0x308 : 0x30c));
    const bool forced = move.forced;
    if (forced) order = 5;
    else if (adjust && !order && unit && D(a+0x310)<=1 &&
             int32_t(D(unit+0x194)) >= int32_t(3+D(a+0x310)) &&
             D(D(D(D(a+0x218))+0x2c)+0x59c)) order=4; // 66AE10 -> 586400
    const U prior = D(a+0x1d8);
    if (order == 10) return refuse(KNTWR_BURST_prefix_order);
    if (order != prior) {
        // 817BCC draws and may run 6666E0 only for a nonempty transition.
        static constexpr U ranges[]{0x14520b0,0x14520c0,0x14520c8,0x14520d0,0x14520b8,0x14520e8};
        if (!extend || order >= std::size(ranges) || prior >= 0x49 || D(a+0x310) > 1 ||
            (!forced && (!D(a+0x21c) || D(delta+0x1454398)!=0x360 ||
                (!disarm && D(D(a+0x21c)+(prior*0x49+order)*28+24))))) return refuse(KNTWR_BURST_prefix_order);
        const U limit = D(delta+ranges[order]+4);
        if (limit > 11 || D(a+0x464) < limit || !D(a+0x46c)) return refuse(KNTWR_BURST_prefix_order);
    }
    U projected[5];
    auto& b = out.begins.emplace_back();
    const U* point = reinterpret_cast<const U*>(a + 0x2f4);
    if (adjust && unit) {
        if (!Project(a, delta, model, unit, heading, projected, b, move)) {
            out.begins.pop_back();
            return refuse(KNTWR_BURST_prefix_projection);
        }
        point = projected;
    }
    // 63EFA0: 62A620 -> read-only unit predicates; 659480 -> 5473B0
    // builds the start on unframed terrain. 7EC050 writes only our record.
    b.watcher = D(a + 0x2d8);
    b.descriptor = descriptor;
    b.disarm = disarm;
    b.extended = replace || order != prior;
    b.change = order != prior;
    b.forced = forced;
    b.unit = unit;
    b.order = order;
    b.radius = D(a + 0x58);
    b.scale = D(a + 0x5d0);
    b.heading = heading;
    U start[5];
    reinterpret_cast<U(__thiscall*)(U,U*)>(delta+0x659480)(a,start);
    const float radius = std::bit_cast<float>(b.radius);
    reinterpret_cast<U(__thiscall*)(U*,U,const U*,const U*,float,U,U,U)>(delta+0x7ec050)(
        b.request,D(a+0x44),start,point,g::Add(radius,radius),descriptor ? D(a+0x320) : 0,
        move.eligible,descriptor && Byte(a+0x31c)==1 ? 4 : 3);
    if (!(soldierFlags & KNTWR_NO_SOLDIER_REUSE)) PrepareReuse(a, model, b);
    return true;
}

// 7EBF3D and 811954 are the matched live-wrapper increments/decrements,
// not a generation. Only a completed, exclusively held direct child outside
// the secondary queue can be rewritten without changing any reference.
bool ExclusiveChild(U old, U paths) {
    if (D(old + 8) != 1 || D(old + 4) != D(paths) || Byte(D(D(paths) + 8) + 0x54) ||
        D(old + 0x18) || D(old + 0x1c) || D(paths + 0x164) == old || D(paths + 0x168) == old ||
        D(paths + 0x16c) == old) return false;
    const U parent = D(old + 12);
    return parent && !D(parent + 12) && D(parent + 4) == D(paths) &&
           D(parent + 0x64) == D(old + 0x64) && D(parent + 0x68) == D(old + 0x68) &&
           Byte(parent + 0x6c) == Byte(old + 0x6c);
}

void WriteRequest(U wrapper, const U* request) {
    // 7EBE50 writes only the two low bool bytes, not wrapper padding.
    std::memcpy(reinterpret_cast<void*>(wrapper + 0x24), request, 0x34);
    Byte(wrapper + 0x58) = B(request[13]);
    D(wrapper + 0x5c) = request[14];
    Byte(wrapper + 0x60) = B(request[15]);
}

// 659600's request is a 64-byte stack local. Only the allocator and
// complex gather branches require the original transaction.
__declspec(naked) void __fastcall Submit(U /*a*/, const U* /*request*/, U /*labels*/, U /*resume*/) {
    __asm {
        mov eax, [esp+8]
        movups xmm0, [edx]
        movups xmm1, [edx+10h]
        movups xmm2, [edx+20h]
        movups xmm3, [edx+30h]
        mov edx, [esp+4]
        call route
        ret 8
    route:
        sub esp, 80h
        push ebx
        push edi
        push esi
        mov edi, ecx
        lea ebx, [edi+394h]
        mov esi, 3
        mov [esp+0fh], dl
        mov dh, 1 // 65994C: first post-gather commit even when +414 is zero
        // 80DB77 writes a 16-bit heading. The next two bytes are
        // padding, but 6598A3 and 80B742 copy them to both destinations.
        mov word ptr [esp+46h], 0
        movups [esp+4ch], xmm0
        movups [esp+5ch], xmm1
        movups [esp+6ch], xmm2
        movups [esp+7ch], xmm3
        jmp eax
    }
}

// 658F73 sets the node-start latch, steps it and does motion; 66D407
// performs the remaining activity test, finalizer and timer exactly once.
__declspec(naked) void __fastcall FinishBegin(U /*a*/, U /*delta*/) {
    __asm {
        sub esp, 40h
        push edi
        push ebx
        push esi
        mov byte ptr [esp+0fh], 0
        mov ebx, 8000h
        mov edi, ecx
        lea esi, [edx+66d407h]
        lea eax, [edx+658f73h]
        push 0
        call driver
        jmp esi
    driver:
        sub esp, 9ch
        push esi
        push edi
        mov esi, edi
        add edi, 22ch
        jmp eax
    }
}

// 7FE270 / 7ED150 / 811D20, transferring the child's parent reference.
// In a reservation pass the first pending append is the logical successor
// of the old tail, but does not become visible until after the worker join.
void UnlinkChild(U paths, U old, U successor = 0) {
    D(old + 8) = 0;
    const U prev = D(old + 0x10), next = D(old + 0x14);
    if (D(paths + 0x15c) == old) D(paths + 0x15c) = next;
    if (prev) D(prev + 0x14) = next;
    if (next) D(next + 0x10) = prev;
    else {
        D(paths + 0x160) = prev;
        D(old + 0x14) = successor;
    }
    const U before = D(old + 0x18), after = D(old + 0x1c);
    if (D(paths + 0x164) == old) D(paths + 0x164) = after;
    if (D(paths + 0x168) == old) D(paths + 0x168) = before;
    if (D(paths + 0x16c) == old) D(paths + 0x16c) = before;
    if (before) D(before + 0x1c) = after;
    if (after) D(after + 0x18) = before;
    D(old + 0x18) = D(old + 0x1c) = 0;
}

// One owner batch, streamed through Walk's live roster loop. A separate
// pass would reorder releases across stock callbacks and miss rebased slots.
// 7FC085 -> 7EBE50 -> 801FA0 -> 811930. The new wrapper references the
// root, not its predecessor. Transfer that reference when the old wrapper
// is the sole direct child being retired, avoiding two entire path walks.
struct RequestBatch {
    U delta;

    bool Append(U paths, U old, U holder, const U* request) const {
        const U fresh = D(paths + 0x170);
        if (!fresh) return false; // 7FC096 grows the slab using the game heap.
        const U model = D(D(paths) + 8);
        if (D(model + 0xb4) != paths || D(old + 4) != D(paths)) return false;
        const U tail = D(paths + 0x160), parent = D(old + 12);
        U root = old;
        while (D(root + 12)) root = D(root + 12);
        ++D(paths + 0x6f8);
        D(paths + 0x170) = D(fresh);
        D(fresh + 4) = D(paths);
        D(fresh + 8) = 1;
        D(fresh + 12) = root;
        D(fresh + 0x10) = tail;
        D(fresh + 0x14) = D(fresh + 0x18) = D(fresh + 0x1c) = 0;
        *reinterpret_cast<uint16_t*>(fresh + 0x20) = 0x101;
        WriteRequest(fresh, request);
        D(fresh + 0x64) = D(root + 0x64);
        D(fresh + 0x68) = D(root + 0x68);
        Byte(fresh + 0x6c) = Byte(root + 0x6c);
        if (tail) D(tail + 0x14) = fresh;
        if (!D(paths + 0x15c)) D(paths + 0x15c) = fresh;
        D(paths + 0x160) = fresh;
        if (parent == root && D(old + 8) == 1 && !Byte(model + 0x54)) {
            UnlinkChild(paths, old);
            D(old) = D(paths + 0x170);
            D(paths + 0x170) = old;
        } else {
            ++D(paths + 0x708);
            if (parent || Byte(model + 0x54)) {
                // Shared child, multi-hop chain or deferred destruction.
                reinterpret_cast<Step>(delta + 0x7ee6f0)(root);
                reinterpret_cast<Step>(delta + 0x811930)(old);
            }
            // old == root in the normal epoch: its refcount and every
            // subject +4C increment are canceled by the matching release.
        }
        D(holder + 8) = fresh;
        return true;
    }
};

void InstallBegin(U a, U delta, const Begin& b) {
    D(a + 0x3c) = 0x10000;
    D(a + 0x34) |= 0x20;
    Byte(a + 0x4b4) = 0;
    Byte(a + 0x619) = 1;
    if (b.descriptor) {
        // Let the native observer perform its pre-begin hook and copy
        // 7E2040's non-contiguous descriptor. Only 816080 is replaced.
        reinterpret_cast<Step>(delta + 0x66e780)(a + 0x2cc);
        Byte(a + 0x364) = 0;
        D(a + 0x220) = D(a + 0x264);
        if (!b.change) reinterpret_cast<Step>(delta + 0x6543b0)(a);
        const bool heading = Byte(a + 0x26e) != 0;
        std::memcpy(reinterpret_cast<void*>(a + 0x3f4), b.request + 6, 20);
        D(a + 0x408) = heading ? 1 : Byte(a + 0x270);
        D(a + 0x40c) = D(a + 0x268);
        D(a + 0x410) = 0;
        D(a + 0x414) = U(g::Load<uint16_t>(heading ? a + 0x26c : delta + 0x150fb24)) << 16;
        D(a + 0x418) = heading ? 0x10100 | (U(Byte(a + 0x26f)) << 24) : 0x100;
        D(a + 0x41c) = D(a + 0x274);
        D(a + 0x420) = D(a + 0x43c) = 0;
        D(a + 0x390) = 1;
        Byte(a + 0x440) = Byte(a + 0x441) = 0;
        Byte(a + 0xef) = D(a + 0x1c4) != 1;
        return;
    }
    // 66E7AF or 650DE4 destroys an installed embedded node exactly once.
    // 7FF9E0 copies the descriptor verbatim; 8056D0 sees the new node
    // unfinished, so the only watcher writes are the latch and first tick.
    if (Byte(a + 0x2c4) == 1)
        reinterpret_cast<U(__thiscall*)(U,U)>(D(D(a+0x22c)))(a + 0x22c, 1);
    reinterpret_cast<U(__thiscall*)(U,U,U)>(delta + 0x7e2c80)(a + 0x22c, a + 0x228, a + 0x2f4);
    Byte(a + 0x35c) = 1;
    D(a + 0x2e8) = 1;
    Byte(a + 0x364) = 0;
    D(a + 0x220) = D(a + 0x264);
    if (!b.change) reinterpret_cast<Step>(delta + 0x6543b0)(a);
    // 8169B1..816A41 overlays its options on the projected descriptor.
    const bool heading = Byte(a + 0x270) == 1;
    std::memcpy(reinterpret_cast<void*>(a + 0x3f4), b.request + 6, 20);
    D(a + 0x408) = (b.request[6] & ~255u) | U(heading);
    D(a + 0x40c) = D(a + 0x268);
    D(a + 0x410) = D(a + 0x26c);
    D(a + 0x414) = 1 | (b.request[9] & 0xff00u) |
        (U(g::Load<uint16_t>(heading ? a + 0x25c : delta + 0x150fb24)) << 16);
    D(a + 0x418) = heading ? 0x10100 : 0x100;
    D(a + 0x41c) = D(a + 0x420) = D(a + 0x43c) = 0;
    D(a + 0x390) = 1;
    Byte(a + 0x440) = Byte(a + 0x441) = 0;
    Byte(a + 0xef) = D(a + 0x1c4) != 1;
}

// Each reserved wrapper is private through the B join. Only the owner
// changes the free/active lists, manager counters and old references.
void FillRequest(U a, Begin& b) {
    const U w = b.fresh;
    D(w + 4) = D(a + 0x28);
    D(w + 8) = 1;
    D(w + 12) = b.reuse;
    D(w + 0x18) = D(w + 0x1c) = D(w + 0x64) = 0;
    *reinterpret_cast<uint16_t*>(w + 0x20) = 0x101;
    WriteRequest(w, b.request);
    D(w + 0x68) = b.polygon;
    Byte(w + 0x6c) = b.reuse ? Byte(b.reuse + 0x6c) : 0;
    D(a + 0x39c) = w;
    b.used = true;
}

// 80BFFA -> 80DA94: a path without intervening edges selects the
// unframed endpoint. No subjects, queue, callback or shared polygon scratch.
bool DirectRoute(U a, U delta, Begin& b) {
    if (b.fresh) FillRequest(a, b);
    else WriteRequest(b.reuse, b.request);
    D(a + 0x3a0) = D(a + 0x3a8) = 0;
    Byte(a + 0x3a4) = 1;
    const bool heading = Byte(a + 0x41a) || Byte(a + 0x418);
    D(a + 0x424) = b.request[6];
    D(a + 0x428) = b.request[7];
    D(a + 0x42c) = b.request[8];
    D(a + 0x430) = heading ? g::Load<uint16_t>(a, 0x416) :
        Bearing(g::Sub(std::bit_cast<float>(b.request[6]), g::Load<float>(a, 0x48)),
                g::Sub(std::bit_cast<float>(b.request[8]), g::Load<float>(a, 0x50)), delta);
    D(a + 0x434) = 0;
    // The native post-gather suffix applies the full option set, including
    // 677473's mode-2 final-facing and short-destination flags.
    Submit(a, b.request, 0, delta + 0x659945);
    D(a + 0x43c) = 0;
    // +184==2 alone is not a gather. 659779 also needs the stopped
    // latch, which the preceding controller exit may have cleared.
    // With no edges +3A4 is set, so 6597B2 just clears the holder.
    // Detach the wrapper there and retire it in roster order on the owner.
    const bool retire = Byte(a + 0x117) == 1 && D(a + 0x184) == 2;
    if (retire) D(a + 0x39c) = 0;
    return retire;
}

void StartPursuit(U a, Begin& b, bool melee, ChunkResult& out) {
    reinterpret_cast<Step>(nodeDelta + 0x6543b0)(a);
    std::memcpy(reinterpret_cast<void*>(a + 0x3f4), b.request + 6, 20);
    D(a + 0x408) = D(a + 0x410) = D(a + 0x41c) = D(a + 0x420) = D(a + 0x43c) = 0;
    D(a + 0x40c) = b.scale;
    D(a + 0x414) = U(g::Load<uint16_t>(nodeDelta + 0x14d05b0)) << 16;
    D(a + 0x418) = melee ? U(D(a + 0x254) || D(a + 0x250)) : 0x100;
    if (b.heading) {
        // 677488 sets the low byte of +420 from !distant, and the
        // remaining options are the two fixed final-facing flags.
        D(a + 0x408) = 1;
        D(a + 0x414) = b.heading & 0xffff0000;
        D(a + 0x418) = 0x1010000;
        Byte(a + 0x420) = B(b.heading >> 8);
    }
    Byte(a + 0x440) = Byte(a + 0x441) = 0;
    Byte(a + 0xef) = D(a + 0x1c4) != 1;
    const U subjects = D(a + 0x3bc), overflow = D(a + 0x3c8);
    D(a + 0x3bc) = D(a + 0x3c8) = D(a + 0x3e0) = D(a + 0x3ec) = 0;
    const bool retire = DirectRoute(a, nodeDelta, b);
    if (retire || subjects) out.releases[out.releaseCount++] = {retire ? b.fresh : 0, overflow, b.slot, B(subjects)};
}

// 1348F7C -> 6503B0 -> 665910 -> 66D7E0. A first pursuit also
// queues a pair; only its allocator/eligibility transaction stays ordered.
bool PrepareFollow(U a, const Job& job, bool installing, guard::Stage& cache, guard::Result& result, ChunkResult& out) {
    const U delta = job.delta;
    const U phase = D(a+0x224);
    if (cache.noCompact || cache.noLeaves || nodeDelta != delta || !job.streams.model ||
        (installing && D(a) != delta + 0x1333714) || Byte(a + 0xec) != 1 || g::Load<uint16_t>(a, 0xb4) ||
        D(a + 0x628) || D(a + 0x1ec) || D(a + 0x10) || D(a + 0x18) || (phase && (installing || !DirectPhase(phase))) ||
        D(a + 0x178) || D(a + 0x170) || D(a + 0x98) || D(a + 0x5b8) || Byte(a + 0x5c0) ||
        (Byte(a + 0x5ab) == 1 && !Byte(a + 0x534)) || D(a + 0x230) != a || Byte(a + 0x2c4) != 1) return false;
    if (installing) {
        const U previous = D(a + 0x22c) - delta;
        if ((previous != 0x1348b44 && previous != 0x1333ea4 && previous != 0x133405c) || !QuietBegin(a, delta) ||
            D(a + 0x2cc) != a || D(a + 0x228) != a || D(a + 0x2dc) != a + 0x2cc ||
            D(a + 0x2e0) != a + 0x228 || D(a + 0x2c8) != D(a + 0x28) ||
            (Byte(a + 0x35d) == 1 && D(a + 0x2d0) != a + 0x228)) return false;
        if (const U order = D(a + 0x1d8)) {
            // 66593F -> 663223 rebuilds order-zero weights. 817BCC
            // skips the model RNG only for an empty transition row.
            if (order >= 0x49 || !D(a + 0x21c) || D(D(a + 0x21c) + order*0x49*28 + 24) ||
                D(delta + 0x1454398) != 0x360 || D(delta + 0x14520b4) > 11 ||
                D(a + 0x464) < D(delta + 0x14520b4) || !D(a + 0x46c)) return false;
        }
    } else if (Byte(a + 0x234) || !Byte(a + 0x23c) || D(a + 0x240) != D(a + 0x28) ||
               (!phase && (Byte(a + 0x35b) == 1 ? !Byte(a + 0x35c) || Byte(a + 0x2e4) : Byte(a + 0x619) || !Byte(a + 0x618))))
        return false;
    const U target = D(a + (installing ? 0x2f4 : 0x248));
    if (!target) return false;
    const bool started = !installing && Byte(a + 0x254);
    const float dx = g::Sub(g::Load<float>(a, 0x48), g::Load<float>(target, 0x48));
    const float dz = g::Sub(g::Load<float>(a, 0x50), g::Load<float>(target, 0x50));
    const bool submit = !started || g::Above(g::Add(g::Mul(dx, dx), g::Mul(dz, dz)), g::Load<float>(delta + 0x1325d48));
    // 66D98C stops and releases the holder, including a just-filled request
    // whose parent reference has not yet been published. Keep that step ordered.
    if (!installing && (submit || D(a + 0x390) - 6 > 1) && guard::FollowTimeout(a, delta)) return false;
    cache.acquired = true;
    cache.submitting = submit;
    // A live rider has already installed the pursuit. 5DCE70 would also
    // replace the held members' nodes on a fresh begin, so never split it.
    cache.deferRider = D(a) == delta+0x132ba04;
    result = installing ? guard::ReissueTail(a, delta, cache) : guard::SplitCandidate(a, delta, cache);
    cache.acquired = cache.submitting = cache.deferRider = false;
    if (result.reason != guard::Reason::LocalQuiet) return false;
    auto& b = out.begins.emplace_back();
    b.installing = installing;
    if (submit && !PreparePursuit(a, target, job, b, false)) {
        out.begins.pop_back();
        return false;
    }
    return true;
}

struct FollowDispatch { U slots[13]; Begin* begin; ChunkResult* out; };
void __fastcall PrivateFollow(U node) {
    const auto& dispatch = *reinterpret_cast<const FollowDispatch*>(D(node));
    const U a = D(node + 4), target = D(node + 0x1c);
    D(node) = nodeDelta + 0x1333ea4;
    if (dispatch.begin->fresh) StartPursuit(a, *dispatch.begin, false, *dispatch.out);
    if (!Byte(node + 0x28)) {
        dispatch.out->pairs.push_back({a, target});
        Byte(node + 0x28) = 1;
    } else if (D(a + 0x390) - 6 <= 1) Byte(node + 8) = 1;
    // 66D92C timeout suffix, with no further target query or submit.
    D(node + 0x1c) = 0;
    reinterpret_cast<Step>(nodeDelta + 0x66d7e0)(node);
    D(node + 0x1c) = target;
}

void StepFollow(U a, U delta, Begin& b, ChunkResult& out, FollowDispatch& dispatch) {
    if (b.installing) {
        D(a + 0x3c) = 0x10000;
        D(a + 0x34) |= 0x20;
        Byte(a + 0x4b4) = 0;
        Byte(a + 0x619) = 1;
        reinterpret_cast<Step>(delta + 0x66e780)(a + 0x2cc);
        Byte(a + 0x364) = 0;
        if (D(a + 0x1d8)) {
            auto& weights = out.weights.emplace_back();
            weights.target = D(a + 0x46c);
            D(a + 0x46c) = reinterpret_cast<U>(weights.pairs);
            reinterpret_cast<Step>(delta + 0x665910)(a + 0x22c);
            D(a + 0x46c) = weights.target;
            weights.count = D(a + 0x468);
        } else reinterpret_cast<Step>(delta + 0x665910)(a + 0x22c);
    }
    if (!dispatch.slots[2]) {
        std::memcpy(dispatch.slots, reinterpret_cast<void*>(delta + 0x1333ea4), sizeof(dispatch.slots));
        dispatch.slots[2] = reinterpret_cast<U>(&PrivateFollow);
    }
    dispatch.begin = &b;
    dispatch.out = &out;
    D(a + 0x22c) = reinterpret_cast<U>(&dispatch);
    if (b.installing) FinishBegin(a, delta);
    else if (D(a) == delta+0x132ba04) {
        reinterpret_cast<Step>(delta+0x6f50f0)(a);
        out.riderSlots[out.riders++] = b.slot;
    } else reinterpret_cast<Step>(D(D(a)+0xc))(a);
    if (D(a + 0x22c) == reinterpret_cast<U>(&dispatch)) D(a + 0x22c) = delta + 0x1333ea4;
    --out.counts[b.installing ? KNTWR_TAIL_watcher_begin : KNTWR_TAIL_node_other];
    ++out.paths[KNTWR_PATH_follow];
}

// Resume 602EB0 just after its 6F50F0 call. Activity D can reach
// 5CB830; 5B7B20 can draw the model seed and replace the embedded node.
// Both must run on the owner, in roster order, before the next live step.
__declspec(naked) void __fastcall FinishRider(U /*a*/, U /*delta*/) {
    __asm {
        sub esp, 0ch
        push esi
        mov esi, ecx
        lea eax, [edx+602ebbh]
        jmp eax
    }
}

bool ConsumeBegin(U a, U delta, const Begin& b, const RequestBatch& batch) {
    const bool sample = !(linkedSequence++ & 15);
    const auto start = sample ? Qpc() : 0;
    // 6533E0 gives each replacement descriptor a fresh ID. Earlier
    // callbacks can also move this actor without replacing its watcher.
    if (b.change || !MoveBegin(a, delta) || !Replaceable(a, delta) ||
        D(a + 0x2d8) != b.watcher || D(a + 0x1f0) != b.unit ||
        D(a + 0x1d8) != b.order || D(a + 0x44) != b.request[0] || D(a + 0x58) != b.radius ||
        D(a + 0x48) != b.request[1] || D(a + 0x50) != b.request[3] ||
        ProjectionHeading(a) != b.heading || (b.heading != UINT32_MAX && D(a + 0x5d0) != b.scale)) return false;
    const auto checked = sample ? Qpc() : 0;
    InstallBegin(a, delta, b);
    const B labels = reinterpret_cast<B(__thiscall*)(U)>(delta + 0x807490)(a + 0x394);
    const U old = D(a + 0x39c);
    const bool reuse = labels != 1 && b.reuse && b.reuse == old && Byte(old + 0x20) == 1 &&
        Byte(old + 0x21) == 1 && D(old + 0x68) == b.polygon &&
        !std::memcmp(reinterpret_cast<const void*>(old + 0x24), b.previous, sizeof(b.previous)) &&
        stageGuards.lookup && D(delta + 0x14d0a70) && !D(delta + 0x14d0a74);
    const U paths = D(D(D(a + 0x28) + 8) + 0xb4);
    const bool inplace = reuse && ExclusiveChild(old, paths);
    if (inplace) {
        WriteRequest(old, b.request);
        ++D(paths + 0x6f8);
        ++commit[KNTWR_COMMIT_inplace_uses];
    }
    const bool submitted = inplace || (reuse && batch.Append(paths, old, a + 0x394, b.request));
    if (submitted) D(D(delta + 0x14d0a78)) = b.lastId;
    ++commit[submitted ? KNTWR_COMMIT_reuse_uses : KNTWR_COMMIT_reuse_fallbacks];
    if (!inplace) ++commit[submitted ? KNTWR_COMMIT_batch_uses : KNTWR_COMMIT_batch_fallbacks];
    Submit(a, b.request, labels, delta + (submitted ? 0x6597f8 : 0x6596d5));
    D(a + 0x43c) = 0;
    FinishBegin(a, delta);
    if (sample) {
        ++commit[KNTWR_COMMIT_linked_samples];
        commit[KNTWR_COMMIT_linked_validate_us] += checked - start;
        commit[KNTWR_COMMIT_linked_transaction_us] += Qpc() - checked;
    }
    return true;
}

// First failed predicate, plus independent counts for co-occurring
// barriers on otherwise exclusive wrappers. All writes are chunk-local.
U ReissueGuard(U a, Begin& b, const Job& job, guard::Stage& cache, guard::Result& result, ChunkResult& out) {
    if (!job.streams.model || D(D(a + 0x28) + 8) != job.streams.model) return KNTWR_COMMIT_reissue_model;
    const U manager = D(job.streams.model + 0xb4), old = D(a + 0x39c);
    if (b.descriptor || !b.reuse || !ExclusiveChild(b.reuse, manager)) {
        if (!b.reuse) ++out.paths[old && Byte(old + 0x20) != 1 ? KNTWR_PATH_pending : KNTWR_PATH_reuse];
        else if (D(old + 0x64)) ++out.paths[KNTWR_PATH_complex];
        else if (!D(old + 12)) ++out.paths[KNTWR_PATH_root];
        else if (D(old + 0x18) || D(old + 0x1c) || D(manager + 0x164) == old ||
                 D(manager + 0x168) == old || D(manager + 0x16c) == old) ++out.paths[KNTWR_PATH_secondary];
        else ++out.paths[KNTWR_PATH_shared];
        if (!DirectRequest(a, job, b)) return b.reuse ? KNTWR_COMMIT_reissue_shared : KNTWR_COMMIT_reissue_reuse;
    }
    const bool edges = b.reuse && D(b.reuse + 0x64) != 0;
    const bool subjects = D(a + 0x3bc) || D(a + 0x3c8);
    out.Detail(KNTWR_COMMIT_reissue_has_edges) += edges;
    out.Detail(KNTWR_COMMIT_reissue_has_subjects) += subjects;
    out.Detail(KNTWR_COMMIT_reissue_has_reset) += Byte(a + 0x174) != 0;
    out.Detail(KNTWR_COMMIT_reissue_has_gather) += D(a + 0x184) == 2;
    out.Detail(KNTWR_COMMIT_reissue_has_unlink) += D(a + 0x178) != 0;
    out.Detail(KNTWR_COMMIT_reissue_has_order) += D(a + 0x310) > 1;
    out.Detail(KNTWR_COMMIT_reissue_has_follow) += D(a + 0x5b8) != 0;
    if (edges) return KNTWR_COMMIT_reissue_edges;
    if (b.request[9] || b.request[10]) return KNTWR_COMMIT_reissue_frame;
    if (subjects) return KNTWR_COMMIT_reissue_subjects;
    if (D(a + 0x3e0) || D(a + 0x3ec)) return KNTWR_COMMIT_reissue_labels;
    result = guard::ReissueTail(a, job.delta, cache);
    using R = guard::Reason;
    switch (result.reason) {
    case R::LocalQuiet:
        b.quiet = !cache.noCompact && !b.descriptor && !b.change && b.order<=5 &&
                  !(result.flags & guard::NativeStep);
        b.clearsTerrain = cache.clearsTerrain;
        return 0;
    case R::Order: case R::ChangedOrder: return KNTWR_COMMIT_reissue_order;
    case R::TerrainUnknown: case R::TerrainBlocked: return KNTWR_COMMIT_reissue_terrain;
    case R::UnresolvedCommand: case R::UnresolvedQueue: return KNTWR_COMMIT_reissue_command;
    default:
        if (cache.refusal) return cache.refusal;
        out.Detail(KNTWR_COMMIT_reissue_tail_reason) = U(result.reason);
        return KNTWR_COMMIT_reissue_tail;
    }
}

U NodeRefusal(U node, ChunkResult& out) {
    switch (node) {
    case 0x13488ec: return KNTWR_COMMIT_node_timed;
    case 0x1333ea4: return KNTWR_COMMIT_node_target;
    case 0x1333ed8: return KNTWR_COMMIT_node_contact;
    case 0x1333f0c: case 0x1333f74: return KNTWR_COMMIT_node_deadline;
    case 0x1334180: case 0x13472ec: return KNTWR_COMMIT_node_follow;
    case 0x1348cf8: case 0x13485d8: case 0x1347320: case 0x1348704: case 0x1348920:
    case 0x1348bf4: return KNTWR_COMMIT_node_order;
    case 0x1333e08: case 0x1333e70: case 0x13488b8: case 0x1348738: case 0x13487b8:
    case 0x1348838: case 0x13340e4: case 0x1334118: case 0x133414c:
    case 0x134860c: case 0x1348954: case 0x1348988:
        out.Detail(KNTWR_COMMIT_node_action_va) = node;
        return KNTWR_COMMIT_node_action;
    default:
        out.Detail(KNTWR_COMMIT_node_other_va) = node;
        return KNTWR_COMMIT_node_other;
    }
}

// Start dense searches first, using the previous dispatch's visit count
// only as a cost estimate. A/B still join at the global overlap check;
// every chunk retains its original slots, RNG keys and publish order.
std::vector<U> searchOrder;

void CountRefusal(Compact& counters, U category, U a, U delta, guard::Reason reason) {
    switch (category) {
    case KNTWR_TAIL_node_other:
        switch (const U va = D(a + 0x22c) - delta) {
        case 0x1348d2c: ++counters[KNTWR_COMPACT_node_1348d2c]; break;
        case 0x13487b8: ++counters[KNTWR_COMPACT_node_13487b8]; break;
        case 0x1348738: ++counters[KNTWR_COMPACT_node_1348738]; break;
        case 0x1348838: ++counters[KNTWR_COMPACT_node_1348838]; break;
        case 0x1333ea4: ++counters[KNTWR_COMPACT_node_1333ea4]; break;
        default: ++counters[KNTWR_COMPACT_node_other]; counters[KNTWR_COMPACT_node_va] = va;
        }
        break;
    case KNTWR_TAIL_node_1333e3c:
        ++counters[Byte(a + 0x29d) ? KNTWR_COMPACT_melee_strike : !Byte(a + 0x23c) ? KNTWR_COMPACT_melee_install :
                   Byte(a + 0x234) || !Byte(a + 0x2c4) ? KNTWR_COMPACT_melee_guard : KNTWR_COMPACT_melee_acquire];
        break;
    case KNTWR_TAIL_command:
        ++counters[reason == guard::Reason::UnresolvedQueue ? KNTWR_COMPACT_command_queue : KNTWR_COMPACT_command_ring];
        if (reason == guard::Reason::UnresolvedQueue && D(a + 0x1f0)) {
            const U entries = D(D(a + 0x1f0) + 0xadc);
            const U count = entries ? D(entries + 0x460) : 0;
            if (count && count <= 8) {
                const U top = D(entries + 0x418 + 8*count);
                if (top) counters[KNTWR_COMPACT_queue_va] = D(top) - delta;
            }
        }
        break;
    case KNTWR_TAIL_watcher:
        ++counters[D(a + 0x224) ? KNTWR_COMPACT_watcher_phase : Byte(a + 0x2e4) ? KNTWR_COMPACT_watcher_done :
                   KNTWR_COMPACT_watcher_pending];
        counters[KNTWR_COMPACT_watcher_va] = D(a + 0x2d4) - delta;
        break;
    case KNTWR_TAIL_order:
        ++counters[reason == guard::Reason::ChangedOrder ? KNTWR_COMPACT_order_change :
                   D(a + 0x220) > 1 ? KNTWR_COMPACT_order_stance : KNTWR_COMPACT_order_invalid];
        break;
    case KNTWR_TAIL_idle_rng:
        ++counters[D(a + 0x24c) == 0x49 && !Byte(a + 0x250) ? KNTWR_COMPACT_idle_transition :
                   D(a + 0x468) ? KNTWR_COMPACT_idle_clip : KNTWR_COMPACT_idle_other];
        break;
    }
}

bool FireCapsule(U actor, U delta) {
    const U table = D(actor), getter = D(table+0x18) - delta;
    // Mounted 5DB820 is just +67C != 0; +F0 returns true otherwise.
    if (getter == 0x461180 || table == delta + 0x132ba04) return true;
    if (getter != 0x4470b0) return false;
    for (U slot : {0xec,0xf0,0xe8}) {
        const U fn = D(table+slot) - delta;
        if (fn != 0x462cb0 && fn != 0x447880) return false;
    }
    return true;
}

using Capsule = B(__thiscall*)(U,const float*,U,float*,U,float);
void HitPosition(float* point, const Ray& ray, float t) {
    for (U k = 0; k < 3; ++k)
        point[k] = g::Add(ray.from[k],g::Mul(g::Sub(ray.to[k],ray.from[k]),t));
}

bool ProbeFireCache(Fire& shot, U delta) {
    const U a = shot.actor, link = shot.cached;
    const auto matches = [](const float* p, U q) {
        for (U i = 0; i < 3; ++i)
            if (!(std::fabs(g::Sub(p[i],g::Load<float>(q,4*i))) <= .1f)) return false;
        return true;
    };
    shot.same = matches(shot.ray.from,a+0x47c) && matches(shot.ray.to,a+0x488);
    if (D(link) != 8) return true; // static exclusions are resolved by 805980
    const U c = D(link+12);
    if (!FireCapsule(c,delta)) return false;
    if (shot.same && (!matches(reinterpret_cast<const float*>(c+0x48),a+0x498) ||
        g::Load<float>(c,0x54) != g::Load<float>(a,0x4a4))) return true;
    // 679660 excludes self, dead, hostile and the shooter's mount. +24
    // of 805980's query is always zero and this shooter is unmounted.
    if (a == c || !Byte(c+0xec) || D(a+0x44) != D(c+0x44)) return true;
    if (D(D(c)+0x18) == delta+0x4470b0) {
        const U fn = D(D(c)+0x8c)-delta;
        if (fn != 0x461180 && fn != 0x4470b0) return false;
    }
    if (!shot.same) {
        float t;
        if (reinterpret_cast<Capsule>(delta+0x809620)(c,shot.ray.from,0,&t,3,0) != 1) return true;
        HitPosition(shot.point,shot.ray,t);
        shot.refresh = true;
    }
    shot.blocker = c;
    return true;
}

// 53C060 -> 6392C0, selector 3. Raster, visited keys and append storage
// belong to the chunk. No native TLS bitmap, growth or callbacks here.
bool FireHits(const Job& job, Rays& out, const Ray& ray) {
    const U grid = D(job.streams.model + 0xa4);
    if (!grid) return false;
    Ray clipped = ray;
    if (!reinterpret_cast<B(__thiscall*)(float*,U,U)>(job.delta + 0x10dad10)(clipped.from, grid + 0x28, 0)) return true;
    const auto cell = [grid](float x) {
        return g::Cell(g::Mul(x, g::Load<float>(grid,0x24)), D(grid+0x10), D(grid+0x14));
    };
    const U x = cell(clipped.from[0]), z = cell(clipped.from[2]);
    const U tx = cell(clipped.to[0]), tz = cell(clipped.to[2]), size = D(grid+12);
    if (x >= size || z >= size || tx >= size || tz >= size) return false;
    const U dx = x < tx ? tx-x : x-tx, dz = z < tz ? tz-z : z-tz;
    // 10D5610 emits the centre and two neighbours for radius 1.
    const U capacity = 3*((dx > dz ? dx : dz) + 1);
    if (out.raster.size() < capacity) out.raster.resize(capacity);
    U cells[]{0, capacity, 0, reinterpret_cast<U>(out.raster.data())};
    reinterpret_cast<void(__thiscall*)(U*,U,U,U,U,U)>(job.delta + 0x10eed80)(cells, x, z, tx, tz, 1);
    U keys[1024], used[32]{}, unique = 0;
    const auto capsule = reinterpret_cast<Capsule>(job.delta + 0x809620);
    for (U i = 0; i < cells[2]; ++i) {
        const auto c = out.raster[i];
        if (c.x >= size || c.z >= size) continue;
        for (U link = D(D(grid) + 4*(c.x + (c.z << (D(grid+8)&31)))); link; link = D(link+20)) {
            if (!(D(link) & 0x408)) continue;
            if (D(link) != 8) return false; // 6F06A0 allocates box results
            const U actor = D(link+12);
            if (!Byte(actor+0x30)) continue;
            const U key = job.full ? D(link+4) : g::Load<uint16_t>(link,4);
            U pos = (key * 2654435761u) >> 22;
            while ((used[pos >> 5] & (1u << (pos&31))) && keys[pos] != key) pos = (pos+1)&1023;
            if (used[pos >> 5] & (1u << (pos&31))) continue;
            if (++unique == std::size(keys)) return false;
            keys[pos] = key;
            used[pos >> 5] |= 1u << (pos&31);
            if (!(Byte(actor+0x34)&8)) continue;
            if (!FireCapsule(actor,job.delta)) return false;
            ++out.candidates;
            float t = 0;
            if (capsule(actor, ray.from, 0, &t, 3, 0) != 1) continue;
            auto& hit = out.hits.emplace_back();
            hit.link = link;
            hit.fraction = t;
            HitPosition(hit.xyz,ray,t);
        }
    }
    return true;
}

bool CastFire(const Job& job, Rays& out, Fire& shot) {
    shot.first = U(out.hits.size());
    if (!FireHits(job,out,shot.ray)) {
        out.hits.resize(shot.first);
        return false;
    }
    shot.rays = &out;
    shot.end = U(out.hits.size());
    return true;
}

constexpr U RayBatch = 8;
bool FireActor(U a, U delta) {
    // Both install 13487B8 via +168 = 650B30 and use +C8 = 65AF30.
    const U table = D(a) - delta;
    return table == 0x1333714 || table == 0x132b7d8;
}
U PrepareFire(U a, const Job& job, ChunkResult& out, bool active = false) {
    if (soldierFlags & KNTWR_NO_SOLDIER_COMPACT) return 0;
    const auto reject = [](U& count) { ++count; return 0u; };
    if (nodeDelta != job.delta || !job.streams.model || D(D(a+0x28)+8) != job.streams.model ||
        D(a+0x1ec) || !FireActor(a,job.delta)) return reject(out.late.fire_reject_actor);
    Fire shot{};
    bool release = false;
    if (active) {
        if ((disabled & NoActive) || !Byte(a+0x23c) || D(a+0x230) != a || D(a+0x240) != D(a+0x28) || D(a+0x444) ||
            !D(a+0x248) || D(D(a+0x248)+8) != job.delta+0x807e40 || D(a+0x1d8)-26 <= 1) return 0;
        shot.state = D(a+0x24c);
        switch (shot.state-job.delta) {
        case 0x14542e8: case 0x14542ec: case 0x14542f0: case 0x1454308: break;
        case 0x1454304:
            // 806540 changes the order before selecting again. 8 and
            // 9 have no weights; 817BB0 must not start a transition.
            if (const U order = 8u+(D(a+0x278)==1); D(a+0x1d8)!=order &&
                (D(a+0x18) || D(a+0x1d8)>=0x49 || !D(a+0x21c) ||
                 D(D(a+0x21c)+(D(a+0x1d8)*0x49+order)*28+24) || D(job.delta+0x1454398)!=0x360)) return 0;
            break;
        case 0x14542fc: case 0x1454300:
            // 7DED40: the misfire draw and the ammunition transaction
            // remain ordered. Only a successful release uses the second ray.
            if (D(a+0x274) == 3 || D(a+0x274) == 6) return 0;
            release = true;
            break;
        default: return 0;
        }
    } else {
        if (D(a+0x2dc) != a+0x2cc || D(a+0x2cc) != a) return reject(out.late.fire_reject_actor);
        const U ref = D(a+0x328);
        // 7FF7DF selects +16C instead, installing 13488B8 (not a ray).
        if (ref && !Byte(D(ref)+0x24) && D(D(ref)+4) == 2) return reject(out.late.fire_reject_node);
    }
    // 806070 chooses order 8 or 9 (or keeps E/F/10/11), which
    // 64A210 maps to clip 82 or 85. Check the actual muzzle at commit.
    shot.ray.kind = 3;
    shot.actor = a;
    shot.watcher = D(a+0x2d8);
    // 7DEA90/7DEB10: a delayed shot, reload or turn never asks the
    // collision managers for a ray. Decide before allocating ray scratch.
    const U aim = a + (active ? 0x258 : 0x2f8);
    if (!active && (!Byte(a+0x117) || D(a+0x444) || g::Load<float>(a,0x31c) > 0)) shot.gate = FireGate::Wait;
    else if (!release && g::Above(g::Load<float>(a,0x368),g::Load<float>(job.delta+0x131a7a4))) shot.gate = FireGate::Reload;
    else if (!release && (D(aim+0x1c) == 6 || D(aim+0x1c) == 4)) shot.gate = FireGate::Finish;
    else {
        reinterpret_cast<U(__thiscall*)(U,float*)>(job.delta+0x817350)(aim,shot.ray.to);
        shot.heading = g::Load<uint16_t>(a,0x64);
    }
    if (!release && shot.gate == FireGate::Ray) {
        shot.bearing = Bearing(g::Sub(shot.ray.to[0],g::Load<float>(a,0x48)),
            g::Sub(shot.ray.to[2],g::Load<float>(a,0x50)),job.delta);
        const int16_t angle = int16_t(shot.bearing - shot.heading);
        if (!g::Above(g::Load<float>(job.delta+0x1349570),
            g::Mul(float(std::abs(int(angle))),g::Load<float>(job.delta+0x1325c60)))) shot.gate = FireGate::Turn;
    }
    if (shot.gate != FireGate::Ray) {
        out.fire.push_back(shot);
        ++out.burst[KNTWR_BURST_fire_plans];
        return U(out.fire.size());
    }
    if (!D(a+0x218) || !D(D(a+0x218)+16) || !stageGuards.fire)
        return reject(out.late.fire_reject_cold);
    const U clip = active ? reinterpret_cast<U(__thiscall*)(U,const float*)>(job.delta+0x64a210)(a,shot.ray.to) :
                            D(a+0x318) == 1 ? 0x85 : 0x82;
    reinterpret_cast<U(__thiscall*)(U,float*,U)>(job.delta+0x65af30)(a,shot.ray.from,clip);
    shot.cached = D(a+0x494);
    if (shot.cached) ++out.burst[KNTWR_BURST_fire_cached];
    if ((shot.cached && !ProbeFireCache(shot,job.delta)) ||
        (!shot.blocker && ++out.freshRays <= RayBatch && !CastFire(job,out.rays,shot))) {
        ++out.burst[KNTWR_BURST_fire_opaque];
        return reject(out.late.fire_reject_ray);
    }
    if (shot.blocker || shot.rays) ++out.burst[KNTWR_BURST_fire_plans];
    out.fire.push_back(shot);
    return U(out.fire.size());
}

// A blocked 6D6577 requeues all four firing bits, including the turn
// before the query. 6FEC29 acknowledges an aligned turn and falls through
// to the next row in this very invocation. Do not stop on that first row.
U FormationRow(U a, U delta, U& gate) {
    const auto stop = [&](U reason) { gate=reason; return 0u; };
    const U current = D(a+0x6e0), requested = D(a+0x6ec) & ~D(a+0x6e4);
    if (!Byte(a+0x6ac)) return stop(KNTWR_GATE_formation_idle);
    if (D(D(a)+0x1bc)!=delta+0x6ca770 ||
        reinterpret_cast<B(__thiscall*)(U)>(delta+0x6ca770)(a)) return stop(KNTWR_GATE_formation_wait);
    if (current & 0x1000000) return stop(KNTWR_GATE_formation_reset);
    if (current != D(a+0x6e4)) return stop(KNTWR_GATE_formation_active);
    if (current == D(a+0x6e8)) return stop(KNTWR_GATE_formation_done);
    if (!requested) return stop(KNTWR_GATE_formation_idle);
    const U table = D(a+0x6dc);
    U acknowledged = current;
    for (U i = 0; i < D(table+4); ++i) {
        const U row = D(table) + 12*i, mask = D(row);
        if (acknowledged & mask) continue;
        if (!(requested & mask)) return stop(KNTWR_GATE_formation_cancel);
        // 6C29E0 can retract bit 1; never speculate through that case.
        if (mask != 1 && (mask & 0x10004) && reinterpret_cast<B(__thiscall*)(U)>(delta+0x6cfed0)(a)) {
            acknowledged |= mask;
            continue;
        }
        if (D(row+4)!=0x12) return stop(KNTWR_GATE_formation_other);
        // Leave duplicate orders and 6D63D5 virtual cleanup on the owner.
        for (U j=0; j<D(a+0x690); ++j) {
            const U old = D(D(D(a+0x694)+4*j)+0x18);
            if (old == mask) return stop(KNTWR_GATE_formation_duplicate);
            if ((acknowledged & old) != old) return stop(KNTWR_GATE_formation_cleanup);
        }
        gate = D(a+0x494) ? KNTWR_GATE_formation_cached : KNTWR_GATE_formation_query;
        return i+1;
    }
    return stop(acknowledged == current ? KNTWR_GATE_formation_done : KNTWR_GATE_formation_turn);
}

// 63D066 and 63D2F6 apply the same capsule test to a formation,
// but 6796A2 also excludes its own unit. 63D1B9 retains a static
// box only for the same ray and a different excluded object.
bool FormationCache(Fire& shot, U delta) {
    if (!ProbeFireCache(shot,delta)) return false;
    const U link=shot.cached, a=shot.actor;
    if (D(link)==0x400) {
        const U box=D(link+12);
        if (shot.same && box && D(box+0x14)!=D(a+0x6d0)) shot.blocker=box;
    } else if (D(link)!=8) return false;
    else if (shot.blocker && D(D(shot.blocker)+0x18)==delta+0x4470b0 &&
             ((D(a+0x1f0) && D(a+0x1f0)==D(shot.blocker+0x1f0)) ||
              (D(a+0x1ec)==shot.blocker && D(D(shot.blocker)+0x8c)==delta+0x4470b0))) shot.blocker=0;
    return true;
}

void RefreshBlocker(U a, const Fire& shot) {
    std::memcpy(reinterpret_cast<void*>(a+0x47c),shot.ray.from,24);
    std::memcpy(reinterpret_cast<void*>(a+0x498),reinterpret_cast<void*>(shot.blocker+0x48),16);
    std::memcpy(reinterpret_cast<void*>(a+0x4a8),shot.point,12);
}

U PrepareFormation(U a, const Job& job, ChunkResult& out) {
    U gate;
    if ((disabled & NoFormation) || soldierFlags & (KNTWR_NO_SOLDIER_COMPACT | KNTWR_NO_SOLDIER_BATCH) ||
        !stageGuards.fire || !Byte(a+0xec) || !job.streams.model ||
        D(D(a+0x28)+8)!=job.streams.model || !FormationRow(a,job.delta,gate)) return 0;
    Fire shot{};
    shot.actor = a;
    shot.ray.kind = 3;
    std::memcpy(shot.ray.from,reinterpret_cast<void*>(a+0x48),12);
    reinterpret_cast<U(__thiscall*)(U,float*)>(job.delta+0x817350)(a+0x6b0,shot.ray.to);
    shot.cached = D(a+0x494);
    if (shot.cached && !FormationCache(shot,job.delta)) return 0;
    if (!shot.blocker && ++out.freshRays <= RayBatch && !CastFire(job,out.rays,shot)) return 0;
    out.fire.push_back(shot);
    return U(out.fire.size());
}

// Return through 63CE30's original hit filter, blocker cache and debug
// draw. Only the miss edge can reach 63D282; it never uses cached locals.
__declspec(naked) B __fastcall FilterFire(U /*actor*/, const U* /*query*/, U /*resume*/) {
    __asm {
        mov eax, [esp+4]
        sub esp, 84h
        push ebx
        push ebp
        push esi
        push edi
        mov edi, ecx
        mov esi, edx
        jmp eax
    }
}

bool PublishRay(U a, const Fire& shot, const U* query, U delta) {
    const U service = D(D(D(a+0x28)+8)+0xb0), hits = delta+0x14deca0;
    std::memcpy(reinterpret_cast<void*>(a+0x47c),query,24);
    D(a+0x494) = 0;
    for (U i = shot.first; i < shot.end; ++i)
        reinterpret_cast<void(__thiscall*)(U,const RayHit*)>(delta+0x5ef540)(hits,&shot.rays->hits[i]);
    // 53C075/53C0E8: clearing bit 8 skips only the dynamic grid.
    reinterpret_cast<void(__thiscall*)(U,U,const Ray*,U,U,U,U)>(delta+0x53c060)(service,hits,&shot.ray,0,1,0x400,0);
    return FilterFire(a,query,delta+0x63d282) != 0;
}

struct FireDispatch {
    U watcher[17], node[29];
    const Fire* shot;
    bool consumed;
};

bool FireClear(U node, FireDispatch& hook) {
    const U a = D(node+4), delta = nodeDelta;
    const auto& shot = *hook.shot;
    const auto native = [&] { return reinterpret_cast<B(__thiscall*)(U)>(delta+0x805980)(node) != 0; };
    const U hits = delta + 0x14deca0;
    if (D(a+0x494) != shot.cached || D(hits+8) || D(a+0x1ec) || D(a+0x1d8) - 26 <= 1) return native();
    const U clip = reinterpret_cast<U(__thiscall*)(U,const float*)>(delta+0x64a210)(a,shot.ray.to);
    float from[3];
    reinterpret_cast<U(__thiscall*)(U,float*,U)>(delta+0x65af30)(a,from,clip);
    if (std::memcmp(from,shot.ray.from,sizeof(from))) {
        ++stageBurst[KNTWR_BURST_fire_changed];
        return native();
    }
    const U service = D(D(D(a+0x28)+8)+0xb0);
    if (shot.blocker) {
        if (D(shot.cached) != 8 || D(shot.cached+12) != shot.blocker || !Byte(shot.blocker+0xec) ||
            D(shot.blocker+0x44) != D(a+0x44) || Byte(service+0x2924)) return native();
        if (shot.refresh) {
            ++work.refreshed;
            RefreshBlocker(a,shot);
        } else ++work.retained;
        hook.consumed = true;
        return false;
    }
    U query[10];
    std::memcpy(query,shot.ray.from,24);
    query[6] = D(node+0x60);
    query[7] = D(node+0x64);
    query[8] = 0x408;
    query[9] = 0;
    if (const U exclude = reinterpret_cast<U(__thiscall*)(U)>(delta+0x808e90)(node+0x2c)) {
        if (!query[7]) query[7] = exclude;
        else if (!query[6]) query[6] = D(exclude+0x14);
    }
    if (shot.same && D(shot.cached) == 0x400) {
        const U box = D(shot.cached+12);
        if (D(box+0x14) != query[6] && box != query[7]) return native();
    }
    if (shot.cached) ++work.stale;
    hook.consumed = true;
    return PublishRay(a,shot,query,delta);
}

// 7DEB10 after the first transition. The waiting and aiming states
// both tick through 44A780 and neither is the terminal state.
U SelectFire(U n, FireDispatch& hook) {
    const U delta = nodeDelta;
    const auto test = [&](U va) { return reinterpret_cast<B(__thiscall*)(U)>(delta+va)(n) != 0; };
    const auto next = [&](U offset) { return reinterpret_cast<U(__thiscall*)(U)>(D(D(n)+offset))(n); };
    const auto& shot = *hook.shot;
    const auto gate = [&](U offset) {
        ++work.late.fire_selector;
        hook.consumed = true;
        return next(offset);
    };
    if (test(0x8063c0)) return gate(0x5c);
    if (test(0x8067a0)) return gate(0x54);
    if (test(0x805970)) return gate(0x48);
    if ((shot.gate == FireGate::Ray || shot.gate == FireGate::Turn) &&
        shot.heading == g::Load<uint16_t>(shot.actor,0x64)) {
        if (shot.gate == FireGate::Turn) {
            ++work.late.fire_turns;
            hook.consumed = true;
            return next(0x3c);
        }
    } else if (test(0x8066e0)) return next(0x3c);
    if (shot.gate == FireGate::Ray ? FireClear(n,hook) : test(0x805980)) return next(0x40);
    if (test(0x806490)) return next(0x5c);
    return 0;
}

void __fastcall FireStep(U n) {
    auto* hook = reinterpret_cast<FireDispatch*>(D(n) - offsetof(FireDispatch,node));
    const U delta = nodeDelta;
    D(n) = delta+0x13487b8;
    const auto stock = reinterpret_cast<Step>(delta+0x818cc0);
    const U state = D(n+0x20);
    if (hook->shot->state && state != hook->shot->state) return stock(n);
    if (state == delta+0x14542e8) {
        // 818CCD skips the state machine while playing. In the initial
        // state the no-transition tick is 44A780 and it isn't terminal.
        if (D(D(n+4)+0x444) || !reinterpret_cast<B(__thiscall*)(U)>(delta+0x8062e0)(n)) {
            ++work.late.fire_waits;
            hook->consumed = true;
            return;
        }
    } else if (!hook->shot->state || D(D(n+4)+0x444)) return stock(n);
    // 7DEBD0, 7DEDF0 and 7DEE40 transition to 14542EC (+38).
    // Match 818CDE: don't re-run a tick that did not change state.
    if (state != delta+0x14542ec) {
        reinterpret_cast<Step>(delta+0x10fbbd0)(n+0x1c);
        if (D(n+0x20) == state) return;
        if (D(n+0x20) != delta+0x14542ec) return stock(n);
    }
    if (D(D(n+4)+0x444)) return;
    const U target = SelectFire(n,*hook);
    if (!target) return;
    Byte(n+0x6d) = 0; // 7DEAF0 -> 8065B0 exit
    D(n+0x20) = target;
    if (target == delta+0x14542f0 && hook->consumed && hook->shot->gate == FireGate::Turn) {
        // 7DEBB0 -> 806210. The point is unframed. Initialize the
        // padding above the heading, unlike the native stack temporary.
        const U a = D(n+4);
        U pose[]{D(a+0x48),D(a+0x4c),D(a+0x50),hook->shot->bearing,0};
        reinterpret_cast<void(__thiscall*)(U,U*,U)>(delta+0x66b9d0)(a,pose,0);
    } else reinterpret_cast<void(__thiscall*)(U,U)>(D(D(target)+4))(target,n+0x1c);
    stock(n);
}
// 805B80 has only initialized +80 and checked the line of fire at
// 805B9D. Keep native projectile, ammo, event, timer and animation order.
__declspec(naked) void __fastcall EmitShot(U /*node*/, U /*resume*/) {
    __asm {
        sub esp, 9ch
        push ebx
        mov ebx, ecx
        jmp edx
    }
}
void __fastcall ReleaseShot(U n) {
    auto* hook = reinterpret_cast<FireDispatch*>(D(n) - offsetof(FireDispatch,node));
    D(n) = nodeDelta+0x13487b8;
    Byte(n+0x80) = 1;
    if (FireClear(n,*hook)) EmitShot(n,nodeDelta+0x805b9d);
    else Byte(n+0x6c) = 1;
}
bool ActiveFire(U a, U delta, Step step, const ChunkResult& out, U index, U& detail) {
    if (!index || index > out.fire.size()) return false;
    const auto& shot = out.fire[index-1];
    if (a != shot.actor || !shot.state || D(a+0x24c) != shot.state || D(a+0x230) != a ||
        D(a+0x2d8) != shot.watcher || D(a+0x1ec) || !FireActor(a,delta) ||
        (shot.gate == FireGate::Ray && !shot.blocker && !shot.rays)) return false;
    FireDispatch hook;
    hook.shot = &shot;
    hook.consumed = false;
    std::memcpy(hook.node,reinterpret_cast<void*>(delta+0x13487b8),sizeof(hook.node));
    const bool release = shot.state == delta+0x14542fc || shot.state == delta+0x1454300;
    if (release) hook.node[0x6c/4] = reinterpret_cast<U>(&ReleaseShot);
    else hook.node[2] = reinterpret_cast<U>(&FireStep);
    D(a+0x22c) = reinterpret_cast<U>(hook.node);
    step(a);
    if (D(a+0x22c) == reinterpret_cast<U>(hook.node)) D(a+0x22c) = delta+0x13487b8;
    ++work.ordered[hook.consumed ? KNTWR_ORDERED_active_uses : KNTWR_ORDERED_active_fallbacks].count;
    if (release) ++(hook.consumed ? work.recovery.releaseUses : work.recovery.releaseFallbacks);
    if (!hook.consumed) detail=release ? KNTWR_DETAIL_release_wait : KNTWR_DETAIL_active_wait;
    return true;
}

void __fastcall FireBegin(U w) {
    auto* hook = reinterpret_cast<FireDispatch*>(D(w));
    const U a = D(D(w+8));
    D(w) = nodeDelta+0x1348640;
    reinterpret_cast<Step>(nodeDelta+0x7ff7c0)(w);
    if (D(a+0x22c) == nodeDelta+0x13487b8) D(a+0x22c) = reinterpret_cast<U>(hook->node);
}

bool FireWatcher(U a, U delta, Step step, const ChunkResult& out, U index) {
    if (!index || index > out.fire.size() || a != out.fire[index-1].actor ||
        D(a+0x2d8) != out.fire[index-1].watcher || !FireActor(a,delta) ||
        D(a+0x2dc) != a+0x2cc || D(a+0x2cc) != a || Byte(a+0x35c) || Byte(a+0x2e4)) {
        step(a);
        return false;
    }
    FireDispatch hook;
    hook.shot = &out.fire[index-1];
    if (hook.shot->gate == FireGate::Ray && !hook.shot->blocker && !hook.shot->rays) {
        step(a);
        return false;
    }
    hook.consumed = false;
    std::memcpy(hook.watcher,reinterpret_cast<void*>(delta+0x1348640),sizeof(hook.watcher));
    std::memcpy(hook.node,reinterpret_cast<void*>(delta+0x13487b8),sizeof(hook.node));
    hook.watcher[1] = reinterpret_cast<U>(&FireBegin);
    hook.node[2] = reinterpret_cast<U>(&FireStep);
    D(a+0x2d4) = reinterpret_cast<U>(hook.watcher);
    step(a);
    if (D(a+0x2d4) == reinterpret_cast<U>(hook.watcher)) D(a+0x2d4) = delta+0x1348640;
    if (D(a+0x22c) == reinterpret_cast<U>(hook.node)) D(a+0x22c) = delta+0x13487b8;
    if (!hook.consumed) ++stageBurst[KNTWR_BURST_fire_skipped];
    return hook.consumed;
}

U WorkerClass(U a, U delta, B path) {
    if (path == Quiet || path == QuietBlocked) return KNTWR_COMPACT_b_quiet;
    if (path == Reissue) return KNTWR_COMPACT_b_reissue;
    if (!Byte(a + 0xec)) return KNTWR_COMPACT_b_dead;
    if (D(a + 0x628)) return KNTWR_COMPACT_b_control;
    if (g::Load<uint16_t>(a, 0xb4) || D(a + 0x1ec)) return KNTWR_COMPACT_b_attached;
    const U node = D(a + 0x22c) - delta;
    return node == 0x1348b44 ? KNTWR_COMPACT_b_move :
           node == 0x133405c ? KNTWR_COMPACT_b_idle : KNTWR_COMPACT_b_other;
}

// The caller claims work too. Don't leak scheduling-dependent x87 or
// SSE status into the serial pass, including when the pool is busy.
struct WorkerFp {
    U savedCsr;
    unsigned short env[14];
    explicit WorkerFp(const Job& job) : savedCsr(_mm_getcsr()) {
        const unsigned short cw = job.cw;
        auto* saved = env;
        __asm {
            mov eax, saved
            fnstenv [eax]
            fldcw cw
        }
        _mm_setcsr(job.csr);
    }
    ~WorkerFp() {
        _mm_setcsr(savedCsr);
        auto* saved = env;
        __asm {
            mov eax, saved
            fldenv [eax]
        }
    }
};

// A single formation can fire 750 times on one tick. Keep a small
// volley local; divide dense volleys by *rays*, not by 256 actor slots.
// Join before phase B can mutate the geometry. Results stay in roster order.
std::vector<Fire*> pendingRays;
struct alignas(64) Volley {
    Rays rays;
    U plans;
    uint64_t ticks;
};
std::vector<Volley> volleys;
void __fastcall ComputeVolley(void* context, U batch) {
    const auto started = Qpc();
    const auto& job = *static_cast<const Job*>(context);
    WorkerFp fp(job);
    auto& v = volleys[batch];
    v.rays.hits.clear();
    v.plans = v.rays.candidates = 0;
    for (U i = batch*RayBatch; i < (batch+1)*RayBatch && i < pendingRays.size(); ++i)
        v.plans += CastFire(job,v.rays,*pendingRays[i]);
    v.ticks = Qpc()-started;
}

void ResolveVolley(Job& job, U pool) {
    pendingRays.clear();
    for (auto& out : byChunk) {
        if (out.freshRays <= RayBatch) continue;
        for (auto& shot : out.fire)
            if (shot.gate == FireGate::Ray && !shot.blocker && !shot.rays) pendingRays.push_back(&shot);
    }
    if (pendingRays.empty()) return;
    const auto start = Qpc();
    work.spilled = U(pendingRays.size());
    const U batches = (work.spilled + RayBatch - 1)/RayBatch;
    if (volleys.size() < batches) volleys.resize(batches);
    ntw_pool_dispatch(pool,reinterpret_cast<U>(&ComputeVolley),batches,&job);
    U plans = 0;
    for (U b = 0; b < batches; ++b) {
        const auto& v = volleys[b];
        plans += v.plans;
        stageBurst[KNTWR_BURST_fire_candidates] += v.rays.candidates;
        stageBurst[KNTWR_BURST_fire_hits] += U(v.rays.hits.size());
        stageBatch[KNTWR_BATCH_a_busy_us] += v.ticks;
    }
    stageBurst[KNTWR_BURST_fire_plans] += plans;
    stageBurst[KNTWR_BURST_fire_opaque] += work.spilled-plans;
    work.volleyTicks = Qpc()-start;
}

struct RowWork {
    U local, scattered, callbacks, scans, moves, moveFallbacks, fireTerminals, fireFallbacks;
};
RowWork rowTotals, stageRows;
struct ScoreTask {
    Search* search;
    const PackedRoster* pack;
    U first, end;
    RosterRank rank;
    bool safe;
    uint64_t elapsed;
};
// Single-owner stage, fixed-size waves. Workers only read stage-entry rows
// and write their own rank. A single large roster may span several waves.
ScoreTask scores[512];
void __fastcall ScoreRoster(void* context, U index) {
    auto& task = scores[index];
    const auto start = Qpc();
    WorkerFp fp(*static_cast<Job*>(context));
    task.safe = RankRows(*task.search,task.search->roster,*task.pack,task.first,task.end,task.rank);
    task.elapsed = Qpc()-start;
}

void ResolveRosters(Job& job, U pool) {
    U tasks = 0;
    const auto run = [&] {
        if (!tasks) return;
        ntw_pool_dispatch(pool,reinterpret_cast<U>(&ScoreRoster),tasks,&job);
        stageRows.callbacks += tasks;
        for (U i = 0; i < tasks; ++i) {
            const auto& task = scores[i];
            auto& r = task.search->roster;
            stageBatch[KNTWR_BATCH_a_busy_us] += task.elapsed;
            if (!task.safe) r = {};
            else if (r.unit && task.rank.best && Better(r,task.rank.score,task.rank.admitted))
                static_cast<RosterRank&>(r) = task.rank;
        }
        tasks = 0;
    };
    for (auto& out : byChunk) {
        stageRows.local += out.rosterRows;
        if (!out.deferred) continue;
        stageRows.scans += out.deferred;
        for (U j = out.scoreFirst; j < out.searches.size(); ++j) {
            auto& s = out.searches[j];
            if (!s.queued) continue;
            const U n = out.roster.key == s.roster.unit ? U(out.roster.live.size()) : s.roster.count;
            stageRows.scattered += n;
            for (U first = 0; first < n; ) {
                const U end = n-first > RosterRows ? first+RosterRows : n;
                scores[tasks++] = {&s,&out.roster,first,end};
                first = end;
                if (tasks == std::size(scores)) {
                    run();
                    if (!s.roster.unit) break;
                }
            }
        }
    }
    if (!stageRows.scans) return;
    run();
    // Admission and all request reservations stay in original slot order,
    // including intervening route requests that were already planned in A.
    if (!job.melee) return;
    WorkerFp fp(job);
    for (U chunk = 0; chunk < byChunk.size(); ++chunk) {
        auto& out = byChunk[chunk];
        if (!out.deferred) continue;
        guard::Stage cache{};
        cache.noLeaves = (soldierFlags & KNTWR_NO_SOLDIER_LEAVES) != 0;
        for (U j = out.scoreFirst; j < out.searches.size(); ++j) {
            auto& s = out.searches[j];
            if (!s.queued || (s.fromWatcher && (disabled & NoAttack))) continue;
            guard::Result result{};
            if (!PrepareMelee(s,job,cache,result,out)) continue;
            const U i = chunk*Chunk+s.slot;
            auto& item = job.items[i];
            out.slot[s.slot] = B(j);
            if (s.acquired.lane == Lane::Request) {
                const U index = s.acquired.action;
                out.begins[index].slot = s.slot;
                auto pos = out.requests.end();
                while (pos != out.requests.begin() && out.begins[pos[-1]].slot > s.slot) --pos;
                out.requests.insert(pos,B(index));
            }
            item.timer = result.timer;
            item.actorBytes = ActorBytes(D(s.actor)-job.delta);
            item.timerBytes = item.timer && D(item.timer)==job.delta+0x132b300 ? 0x3c : 0x40;
            ++out.candidates;
            if (job.cache && !certified[i].Covers(s.actor,item)) out.newSlots[out.newCount++] = s.slot;
            job.admitted[i] = Melee;
        }
    }
}
// Only private reservations may be linked before the join. Keep the owner
// exceptions in the existing roster-ordered index: a skipped watcher returns
// its reservation, and a non-transferred reference still needs native calls.
void LinkRequests(ChunkResult& out) {
    auto& chain = out.links;
    U exceptions = 0;
    for (B index : out.requests) {
        const auto& b = out.begins[index];
        if (!b.fresh) continue;
        if (!b.used) {
            out.requests[exceptions++] = index;
            continue;
        }
        if (chain.tail) {
            D(chain.tail + 0x14) = b.fresh;
            D(b.fresh + 0x10) = chain.tail;
        } else chain.head = b.fresh;
        chain.tail = b.fresh;
        chain.lastId = b.lastId;
        ++chain.count;
        chain.reused += b.reuse != 0;
        chain.recycled += b.recycled;
        if (b.reuse != b.old && !b.recycled) out.requests[exceptions++] = index;
    }
    out.requests.resize(exceptions);
}

template<bool classify>
void __fastcall Compute(void* context, U chunk) {
    const auto started = Qpc();
    const auto& job = *static_cast<const Job*>(context);
    // Both phases pay for dense searches. Start these chunks before
    // quiet work; effects and publication still use original slot order.
    if (!searchOrder.empty()) chunk = searchOrder[chunk];
    const U first = chunk * Chunk, end = first + Chunk < job.count ? first + Chunk : job.count;
    WorkerFp fp(job);
    guard::Stage cache{};
    cache.noLeaves = (soldierFlags & KNTWR_NO_SOLDIER_LEAVES) != 0;
    cache.noCompact = (soldierFlags & KNTWR_NO_SOLDIER_COMPACT) != 0;
    IdleDispatch dispatch{};
    QuietUnit quiet{};
    MoveUnit move{};
    MeleeDispatch melee{};
    FollowDispatch pursue{};
    PriorContact prior[256];
    auto& output = byChunk[chunk];
    output.thread[classify ? 0 : 1] = GetCurrentThreadId();
    if constexpr (classify) {
        std::memset(output.burst, 0, sizeof(output.burst));
        if (orderedTiming) std::memset(output.costs,0,sizeof(output.costs));
        std::memset(output.counts, 0, sizeof(output.counts));
        output.releaseCount = output.serialCount = output.secondary = output.routes = output.riders = 0;
        output.melee = {};
        output.late = {};
        output.attacks = output.recovered = output.owners = output.folded = output.blocked = output.contactCount = output.visited = 0;
        output.neighborCount = output.touchedCount = 0;
        output.rosterCount = output.rosterMembers = output.rosterLast = output.turnClips = output.mountedQueries = 0;
        output.rosterRows = output.deferred = 0;
        output.moves = output.moveCandidates = output.fireTerminals = output.fireFallbacks = 0;
        output.opaque = false;
        output.region = UINT32_MAX;
        std::memset(output.compact, 0, sizeof(output.compact));
        std::memset(output.paths, 0, sizeof(output.paths));
        output.candidates = output.newCount = output.leaves = 0;
        output.reissues = output.adjusted = output.repeated = output.sameWatcher = output.retired = 0;
        std::memset(output.refused, 0, sizeof(output.refused));
        std::memset(output.detail, 0, sizeof(output.detail));
        output.searches.clear();
        output.begins.clear();
        output.requests.clear();
        output.links = {};
        output.formations.clear();
        output.fire.clear();
        output.rays.hits.clear();
        output.freshRays = output.rays.candidates = 0;
        output.pairs.clear();
        output.disarmed.clear();
        output.expandedMembers.clear();
        output.expanded = output.groupSearches = 0;
        output.visits.clear();
        output.nearby.grid = output.nearby.hits = output.nearby.misses = output.roster.key = 0;
        output.shoves.clear();
        for (auto& list : output.shoveNeighbors) list.clear();
        output.facing.clear();
        output.weights.clear();
    }
    for (U i = first; i < end; ++i) {
        const U a = job.roster[i];
        auto& item = job.items[i];
        ULONG64 cpuStart;
        U sample = 0;
        if constexpr (!classify) {
            if (job.admitted[i] < Quiet) {
                if (!(soldierFlags & KNTWR_NO_SOLDIER_COMPACT)) output.serialSlots[output.serialCount++] = B(i - first);
                continue;
            }
            if (job.admitted[i]==Native && D(a+0x22c)==job.delta+0x13487b8 && D(a+0x24c)==job.delta+0x14542f8)
                ++output.fireTerminals;
            // Rotate within every 128-slot window, independent of worker assignment.
            if (!((i + stageId) & 127)) {
                const U field = WorkerClass(a, job.delta, job.admitted[i]);
                if (QueryThreadCycleTime(GetCurrentThread(), &cpuStart)) sample = field;
            }
        }
        // Time the same rotating slots as the B cycle sample. The scope
        // also closes on early refusal and fresh allocation.
        struct Cost {
            Sample* rows;
            U kind;
            uint64_t start;
            void Finish() {
                auto& row=rows[kind-KNTWR_GATE_a_guard];
                const auto end=Qpc();
                row.ticks+=end-start;
                ++row.count;
                start=end;
            }
            ~Cost() { if (start) Finish(); }
        } cost{output.costs,KNTWR_GATE_a_guard,0};
        if (orderedTiming && !((i+stageId)&127)) {
            if constexpr (!classify) {
                const B path = job.admitted[i];
                cost.kind = path == Quiet || path == QuietBlocked ? KNTWR_GATE_b_quiet :
                    path == Reissue ? KNTWR_GATE_b_reissue : path == Melee ? KNTWR_GATE_b_melee :
                    path == Idle || path == RebuildIdle || (path >= InstallIdle && path <= RebuildInstall) ?
                    KNTWR_GATE_b_idle : KNTWR_GATE_b_other;
            }
            cost.start=Qpc();
        }
        if constexpr (classify) {
            job.admitted[i] = Refused;
            if (Byte(a + 0x30) != 1) {
                item.rejection = KNTWR_TAIL_REASON_COUNT;
                continue;
            }
            item.serial = D(a + 0x2c);
            auto result = guard::SplitCandidate(a, job.delta, cache);
            if (D(a+0x22c)==job.delta+0x13487b8 && D(a+0x24c)==job.delta+0x14542f8)
                ++output.fireFallbacks;
            if (cost.start) { cost.Finish(); cost.kind=KNTWR_GATE_a_other; }
            bool direct = false, acquired = false, pursuing = false, shoving = false, stopping = false;
            const bool otherModel = (result.flags & (guard::IdleDraw | guard::DeathDraw)) &&
                                    D(D(a + 0x28) + 8) != job.streams.model;
            if (otherModel || result.reason != guard::Reason::LocalQuiet) {
                item.rejection = otherModel ? KNTWR_TAIL_node_idle : Group(result, a, job.delta);
                // 66E7BF installs the pending attack before the old node
                // can run. Classify that occurrence, not the stale pursuit.
                if (item.rejection==KNTWR_TAIL_node_other && job.melee && !(disabled&NoAttack) &&
                    PendingAttack(a,job.delta)) item.rejection=KNTWR_TAIL_watcher_begin;
                // 66E7BF dispatches the fresh watcher, not the old melee
                // query. Reuse the normal move proof and ordered path list.
                if (D(a+0x22c)==job.delta+0x1333e3c && Byte(a+0x35b)==1 && !Byte(a+0x35c) &&
                    (D(a+0x2d4)==job.delta+0x13472a4 || D(a+0x2d4)==job.delta+0x13493b8)) {
                    ++output.moveCandidates;
                    if (item.rejection==KNTWR_TAIL_node_1333e3c && !cache.noCompact &&
                        !(disabled & NoAttack) && !D(a+0x224) && !Byte(a+0x2e4))
                        item.rejection = D(a+0x2d4)==job.delta+0x13472a4 ? KNTWR_TAIL_watcher_begin_13472a4_route :
                            D(a+0x39c) ? KNTWR_TAIL_watcher_begin_13493b8_linked : KNTWR_TAIL_watcher_begin_13493b8_allocate;
                }
                if (cost.start) {
                    if (item.rejection==KNTWR_TAIL_node_1333e3c) cost.kind=KNTWR_GATE_a_melee;
                    if (item.rejection==KNTWR_TAIL_watcher_begin_13472a4_route) cost.kind=KNTWR_GATE_a_reissue;
                    if (item.rejection==KNTWR_TAIL_watcher_begin_13493b8_linked ||
                        item.rejection==KNTWR_TAIL_watcher_begin_13493b8_allocate) cost.kind=KNTWR_GATE_a_reissue;
                }
                ++output.counts[item.rejection];
                CountRefusal(output.compact, item.rejection, a, job.delta, result.reason);
                U reason = 0;
                switch (item.rejection) {
                case KNTWR_TAIL_foreign_group:
                    item.search = uint16_t(PrepareFormation(a,job,output));
                    break;
                case KNTWR_TAIL_foreign_entry:
                    if (!SoldierEntry(D(D(a) + 0xc) - job.delta)) output.opaque = true;
                    break;
                case KNTWR_TAIL_inactive:
                    reason = D(a + 0x628) ? KNTWR_COMMIT_leaf_refused_control :
                        !Byte(a + 0xec) ? KNTWR_COMMIT_leaf_refused_death : KNTWR_COMMIT_leaf_refused_stationary;
                    break;
                case KNTWR_TAIL_command:
                    reason = result.reason == guard::Reason::UnresolvedQueue ?
                        KNTWR_COMMIT_leaf_refused_queue : KNTWR_COMMIT_leaf_refused_command;
                    break;
                case KNTWR_TAIL_foreign_attachment:
                    reason = D(a + 0x5b8) ? KNTWR_COMMIT_leaf_refused_follow : KNTWR_COMMIT_leaf_refused_attachment;
                    break;
                case KNTWR_TAIL_node_other:
                    reason = !Byte(a + 0x23c) ? KNTWR_COMMIT_leaf_refused_begin : KNTWR_COMMIT_leaf_refused_node;
                    break;
                }
                if (reason) ++output.refused[reason - KNTWR_COMMIT_leaf_refused_control];
                if (cache.refusal >= KNTWR_COMMIT_control_reset && cache.refusal <= KNTWR_COMMIT_control_unlink &&
                    reason != KNTWR_COMMIT_leaf_refused_control) ++output.Detail(cache.refusal);
                if (reason == KNTWR_COMMIT_leaf_refused_control) {
                    ++output.Detail(cache.refusal ? cache.refusal : KNTWR_COMMIT_control_stationary);
                    if (cache.refusal == KNTWR_COMMIT_control_owner)
                        output.Detail(KNTWR_COMMIT_control_owner_va) = D(D(a + 0x628)) - job.delta;
                } else if (reason == KNTWR_COMMIT_leaf_refused_node)
                    ++output.Detail(cache.refusal ? cache.refusal : NodeRefusal(D(a + 0x22c) - job.delta, output));
                const bool installing = item.rejection == KNTWR_TAIL_watcher_begin;
                if (installing) item.search = 0;
                if (item.rejection==KNTWR_TAIL_node_1333e3c && job.melee && !(disabled & NoAttack) &&
                    StopAttack(a,job.delta,cache,result)) {
                    direct = stopping = true;
                    output.slot[i-first] = (result.flags & (guard::DeferSubjects | guard::DeferRequest)) != 0;
                } else if (item.rejection == KNTWR_TAIL_node_other && D(a+0x22c) == job.delta+0x13487b8) {
                    item.search = uint16_t(PrepareFire(a,job,output,true));
                } else if (item.rejection == KNTWR_TAIL_node_other &&
                    (D(a+0x22c) == job.delta+0x1334118 || D(a+0x22c) == job.delta+0x13340e4)) {
                    direct = shoving = PrepareShove(a,job,cache,result,output);
                    if (direct) output.slot[i-first] = B(output.shoves.size()-1);
                } else if ((installing && D(a + 0x2d4) == job.delta + 0x1348f7c) ||
                    (item.rejection == KNTWR_TAIL_node_other && D(a + 0x22c) == job.delta + 0x1333ea4)) {
                    direct = pursuing = PrepareFollow(a, job, installing, cache, result, output);
                    if (direct) {
                        auto& b = output.begins.back();
                        b.slot = B(i - first);
                        output.slot[i - first] = B(output.begins.size() - 1);
                        if (b.polygon) output.requests.push_back(output.slot[i - first]);
                    } else ++output.paths[KNTWR_PATH_fallbacks];
                } else if (item.rejection == KNTWR_TAIL_node_1333e3c || installing) {
                    item.search = 0;
                    item.timerBytes = KNTWR_COMMIT_disabled;
                    if (installing && D(a+0x2d4) == job.delta+0x1348640)
                        item.search = uint16_t(FireIndex | PrepareFire(a,job,output));
                    if (job.search && (!installing || (!(soldierFlags & KNTWR_NO_SOLDIER_APPROACH) &&
                        D(a + 0x2d4) == job.delta + 0x1348eec && D(D(a) + 0x110) == job.delta + 0x6502c0))) {
                        const auto firstVisit = output.visits.size();
                        const bool replacing = !installing && !cache.noCompact && !(disabled & NoAttack) &&
                            PendingAttack(a,job.delta);
                        item.timerBytes = uint16_t(PrepareSearch(a, job.full, output, installing || replacing,
                            soldierFlags & (KNTWR_NO_SOLDIER_APPROACH | KNTWR_NO_SOLDIER_BATCH) ? nullptr : prior));
                        if (item.timerBytes == KNTWR_COMMIT_COUNT) {
                            item.search = uint16_t(output.searches.size());
                            // The old vtable cannot identify a replacement of the same node.
                            output.searches.back().fromWatcher = installing;
                            if (!installing || (job.melee && !(disabled & NoAttack))) {
                                ++output.compact[KNTWR_COMPACT_melee_workers];
                                output.late.rider_fallbacks += output.searches.back().rider;
                                if (output.searches.back().queued) {
                                    output.searches.back().slot = B(i-first);
                                    continue;
                                }
                                direct = acquired = PrepareMelee(output.searches.back(), job, cache, result, output);
                                if (orderedTiming && !direct && !output.searches.back().orderedReason) {
                                    const U va = D(D(a)+0xc)-job.delta;
                                    output.searches.back().orderedReason =
                                        (va != 0x66ce00 && va != 0x6f50f0 && va != 0x5fceb0 && !output.searches.back().rider)
                                        ? KNTWR_ORDERED_driver_entry : Byte(a+0xb5) ? KNTWR_ORDERED_driver_attachment :
                                        D(a+0x628) ? KNTWR_ORDERED_driver_control : D(a+0x1ec) ? KNTWR_ORDERED_driver_parent :
                                        D(a+0x10) || D(a+0x18) ? KNTWR_ORDERED_driver_frame : D(a+0x5b8) ? KNTWR_ORDERED_driver_follow :
                                        Byte(a+0x5c0) ? KNTWR_ORDERED_driver_secondary :
                                        Byte(a+0x5ab) == 1 && !Byte(a+0x534) ? KNTWR_ORDERED_driver_leader :
                                        Byte(a+0xb4) ? KNTWR_ORDERED_driver_mounted :
                                        D(a+0x224) && !DirectPhase(D(a+0x224)) ? KNTWR_ORDERED_driver_phase :
                                        Byte(a+0x35b) == 1 && !Byte(a+0x35c) ? KNTWR_ORDERED_driver_pending :
                                        Byte(a+0x35b) == 1 && Byte(a+0x2e4) ? KNTWR_ORDERED_driver_done :
                                        Byte(a+0x35b) != 1 && Byte(a+0x619) ? KNTWR_ORDERED_driver_restart :
                                        Byte(a+0x35b) != 1 && !Byte(a+0x618) ? KNTWR_ORDERED_driver_stopped :
                                        KNTWR_ORDERED_melee_other;
                                }
                                if (direct) {
                                    output.slot[i - first] = B(item.search - 1);
                                    const auto& m = output.searches.back().acquired;
                                    if (m.lane == Lane::Request) {
                                        output.begins[m.action].slot = B(i - first);
                                        output.requests.push_back(B(m.action));
                                    }
                                }
                            }
                        }
                        else {
                            output.nearby.grid = 0;
                            output.visits.resize(firstVisit);
                        }
                    }
                } else if (item.rejection == KNTWR_TAIL_watcher_begin_13493b8_linked ||
                           item.rejection == KNTWR_TAIL_watcher_begin_13493b8_allocate ||
                           item.rejection == KNTWR_TAIL_watcher_begin_13472a4_route) {
                    const bool descriptor = item.rejection == KNTWR_TAIL_watcher_begin_13472a4_route;
                    const bool hasOld = item.rejection == KNTWR_TAIL_watcher_begin_13493b8_linked;
                    item.search = !(nodeFlags & KNTWR_NO_SOLDIER_LINKED_PREFIX) && PrepareBegin(a, job.delta, output, move, descriptor)
                        ? uint16_t(output.begins.size()) : 0;
                    const U refusal = item.search ? ReissueGuard(a, output.begins.back(), job, cache, result, output)
                                                  : KNTWR_COMMIT_reissue_prefix;
                    if (refusal) {
                        if (hasOld) ++output.Detail(refusal);
                        if (!item.search) ++output.paths[KNTWR_PATH_prefix];
                        else if (refusal != KNTWR_COMMIT_reissue_shared && refusal != KNTWR_COMMIT_reissue_reuse)
                            ++output.paths[KNTWR_PATH_tail];
                        ++output.paths[KNTWR_PATH_fallbacks];
                        continue;
                    }
                    if (hasOld) ++output.Detail(KNTWR_COMMIT_reissue_overlap);
                    output.slot[i - first] = B(item.search - 1);
                    auto& b = output.begins.back();
                    if (b.old || !b.reuse) {
                        b.slot = B(i - first);
                        output.requests.push_back(B(item.search - 1));
                    }
                    direct = true;
                }
                if (!direct) continue;
            }
            if (!direct && cache.leaf) {
                static_assert(KNTWR_COMMIT_timed_workers <= UINT8_MAX);
                output.leafSlots[output.leaves++] = B(i - first);
                const B field = result.flags & guard::RouteMotion ? KNTWR_COMMIT_control_route_workers :
                    (result.flags & guard::PoseInstall) && !D(a + 0x628) ? KNTWR_COMMIT_timed_workers : 0;
                output.slot[i - first] = field;
                if (field) ++output.Detail(field);
            }
            item.timer = result.timer;
            item.actorBytes = ActorBytes(D(a) - job.delta);
            item.timerBytes = item.timer && D(item.timer) == job.delta + 0x132b300 ? 0x3c : 0x40;
            ++output.candidates;
            if (job.cache && !certified[i].Covers(a, item))
                output.newSlots[output.newCount++] = B(i - first);
            if (result.flags & guard::FollowPose) {
                if (output.facing.empty()) output.facing.resize(end - first);
                output.facing[i - first] = FollowSerial(a, job.delta);
            }
            job.admitted[i] = stopping ? Disarm : acquired ? Melee : pursuing ? Pursue : shoving ? Shoving : direct ? Reissue :
                              result.flags & guard::DeathDraw ? Death : result.flags & guard::FollowPose ? Follow :
                              result.flags & (guard::DeferSubjects | guard::DeferRequest) ? StopWithReleases :
                              result.flags & guard::IdleInstall ? (result.flags & guard::RebuildIdle ? RebuildInstall :
                                  result.flags & guard::IdleDraw ? DrawInstall : InstallIdle) :
                              result.flags & guard::PoseInstall ? InstallPose :
                              result.flags & guard::RebuildIdle ? RebuildIdle : result.flags & guard::IdleDraw ? Idle :
                              result.flags & guard::NativeStep ? Native : cache.clearsTerrain ? Quiet : QuietBlocked;
        } else if (job.admitted[i] == Shoving) {
            StepShove(a,output,output.shoves[output.slot[i-first]]);
        } else if (job.admitted[i] == Melee) {
            StepMelee(output.searches[output.slot[i - first]], output, melee, B(i - first));
        } else if (job.admitted[i] == Pursue) {
            StepFollow(a, job.delta, output.begins[output.slot[i - first]], output, pursue);
        } else if (job.admitted[i] == Reissue) {
            auto& b = output.begins[output.slot[i - first]];
            if (b.disarm) {
                // 624DD6 would decrement a potentially shared target.
                // The same ordered reduction as Disarm owns that write.
                if (D(a+0x284)) {
                    output.disarmed.push_back(D(a+0x284));
                    D(a+0x284)=0;
                }
                ++output.moves;
                ++output.attacks;
            }
            InstallBegin(a, job.delta, b);
            if (b.change) {
                auto& w = output.weights.emplace_back();
                w.target = D(a+0x46c);
                D(a+0x46c) = reinterpret_cast<U>(w.pairs);
                // 663381 and 6633DE read only the RNG word and the mode
                // manager through this root. Keep the native transition,
                // including its skip predicates, on the actor's own stream.
                U root = D(a+0x28), local[3], model[0xb4/4];
                if (b.disarm) {
                    local[2] = reinterpret_cast<U>(model);
                    model[0x50/4] = guard::IdleSeed(job.streams.seed,job.streams.tick,item.serial);
                    model[0xb0/4] = D(job.streams.model+0xb0);
                    D(a+0x28) = reinterpret_cast<U>(local);
                }
                reinterpret_cast<void(__thiscall*)(U,U,U,U)>(job.delta+0x6631a0)(a, b.order, b.forced, 0);
                D(a+0x28) = root;
                // 659520 clears an interruptible clip *after* changing order.
                reinterpret_cast<Step>(job.delta+0x6543b0)(a);
                D(a+0x46c) = w.target;
                w.count = D(a+0x468);
            }
            if (output.formations.empty() || output.formations.back().unit != b.unit)
                output.formations.push_back({b.unit, 0});
            ++output.formations.back().count;
            ++output.burst[KNTWR_BURST_uses];
            output.burst[KNTWR_BURST_prefix_uses] += b.extended;
            output.burst[KNTWR_BURST_fresh_uses] += !b.reuse;
            output.burst[KNTWR_BURST_boundary_uses] += b.boundary;
            const bool retire = DirectRoute(a, job.delta, b);
            if (b.quiet && !retire) {
                // 819310 cannot change the just-installed order or finish
                // route 4/5. 659A28 sees the same destination, clock and
                // speed as the first commit. Bit 0 clear suppresses it;
                // otherwise reapplying singleton zero has no further effect.
                Byte(a+0x23c) = 1;
                QuietActivity(a,b.clearsTerrain);
                D(a+0x43c) = D(job.delta+0x131a7b0);
                QuietFinalizer(a,job.delta);
                quiet.Advance(a,job.delta);
                if (item.timer) quiet.Timer(item.timer,job.delta);
            } else FinishBegin(a, job.delta);
            if (retire) output.releases[output.releaseCount++] = {b.fresh ? b.fresh : b.reuse, 0, B(i - first), 0};
            if (b.descriptor) {
                ++output.routes;
                --output.counts[KNTWR_TAIL_watcher_begin_13472a4_route];
                if (!b.fresh) ++output.paths[KNTWR_PATH_uses];
                continue;
            }
            if (b.fresh && !b.old) {
                ++output.paths[KNTWR_PATH_allocated];
                --output.counts[KNTWR_TAIL_watcher_begin_13493b8_allocate];
                continue;
            }
            if (b.fresh) ++output.paths[b.reuse ? KNTWR_PATH_children : KNTWR_PATH_replaced];
            auto& mark = lastLinked[i];
            if (mark.stage && mark.stage + 1 == stageId && mark.serial == item.serial) {
                ++output.repeated;
                output.sameWatcher += mark.watcher == b.watcher;
            }
            mark = {stageId, item.serial, b.watcher};
            ++output.reissues;
            --output.Detail(KNTWR_COMMIT_reissue_overlap);
            output.adjusted += b.heading != UINT32_MAX;
            --output.counts[KNTWR_TAIL_watcher_begin_13493b8_linked];
            if (retire && !b.fresh) ++output.retired;
        } else if (job.admitted[i] == Disarm) {
            if (D(a+0x284)) {
                output.disarmed.push_back(D(a+0x284));
                D(a+0x284)=0; // suppress only 624DD6's reference decrement
            }
            if (output.slot[i-first]) output.Detach(a,B(i-first));
            reinterpret_cast<Step>(D(D(a)+0xc))(a);
            --output.counts[KNTWR_TAIL_node_1333e3c];
            ++output.attacks;
        } else if (job.admitted[i] == StopWithReleases) {
            // 8120F0 clears the request; 811970 trims counts, not the
            // pointer storage. Leave the label clear on the worker.
            output.Detach(a, B(i - first));
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
        } else if (job.admitted[i] == Idle || job.admitted[i] == RebuildIdle ||
                   job.admitted[i] == DrawInstall || job.admitted[i] == RebuildInstall) {
            ++output.compact[KNTWR_COMPACT_idle_workers];
            const bool rebuild = job.admitted[i] == RebuildIdle || job.admitted[i] == RebuildInstall;
            if (job.admitted[i] >= DrawInstall) {
                // No target/observer or attached driver reads the old node.
                // Install before entry so StepIdle can redirect 66DD10, and
                // +364 makes 658E46 skip this same installation in the step.
                const U descriptor[]{0,0x49};
                reinterpret_cast<void(__thiscall*)(U,const U*)>(job.delta + 0x650650)(a,descriptor);
                if (D(a + 0x39c) || D(a + 0x3bc)) output.Detach(a,B(i-first));
                ++output.secondary;
            }
            // An order change clears the old distribution before appending.
            // Keep backing writes ordered even for shared storage.
            const U order = D(a + 0x1d8);
            if (rebuild) {
                auto& w = output.weights.emplace_back();
                w.target = D(a + 0x46c);
                D(a + 0x46c) = reinterpret_cast<U>(w.pairs);
            }
            StepIdle(a, item.serial, job.streams, reinterpret_cast<Step>(D(D(a) + 0xc)), dispatch, rebuild);
            if (rebuild) {
                auto& w = output.weights.back();
                D(a + 0x46c) = w.target;
                if (D(a + 0x1d8) == order) output.weights.pop_back();
                else w.count = D(a + 0x468);
            }
        } else if (job.admitted[i] == Death) {
            // Only 80E020 reads the clip picker root during 67951A.
            U model[0x54/4], local[3];
            model[0x50/4] = guard::IdleSeed(job.streams.seed, job.streams.tick, item.serial);
            local[2] = reinterpret_cast<U>(model);
            const U root = D(a + 0x45c);
            D(a + 0x45c) = reinterpret_cast<U>(local);
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
            D(a + 0x45c) = root;
        } else if (job.admitted[i] == Follow) {
            const U target = D(a + 0x5b8);
            D(a + 0x5b8) = 0;
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
            D(a + 0x5b8) = target;
            D(a + 0x3c) = output.facing[i - first];
        } else if (job.admitted[i] == Native || job.admitted[i] >= InstallIdle) {
            if (job.admitted[i] == InstallIdle && (D(a+0x39c) || D(a+0x3bc))) output.Detach(a,B(i-first));
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
            // 818E4F and 61E9C4 set 16-bit headings. 80B742 and
            // 817C4A also copy the next two bytes of stack padding.
            if (job.admitted[i] == InstallPose && (D(a + 0x110) == 0x41 || D(a + 0x108) == 1))
                Byte(a + 0x16e) = Byte(a + 0x16f) = 0;
            // 658E5E fills only the order; 61D92A copies the preceding
            // unused stack word into the idle descriptor as well.
            if (job.admitted[i] == InstallIdle) {
                ++output.secondary;
                D(a + 0x248) = 0;
            }
        } else if (job.admitted[i] == Quiet || job.admitted[i] == QuietBlocked) {
            // 807490 reads other actors' +88. Only activity D writes it
            // (66D5D9); none of the admitted orders and stances produces D.
            DecideAndFinish(a, job.delta, job.admitted[i] == Quiet);
            if (cache.noCompact) {
                ++output.compact[KNTWR_COMPACT_quiet_fallbacks];
                Motion(a, job.delta + 0x654400);
                reinterpret_cast<Step>(job.delta + 0x670f40)(a);
                if (item.timer) reinterpret_cast<Step>(job.delta + 0x602e00)(item.timer);
            } else {
                ++output.compact[KNTWR_COMPACT_quiet_workers];
                quiet.Advance(a, job.delta);
                if (item.timer) quiet.Timer(item.timer, job.delta);
            }
        }
        if constexpr (!classify) if (sample) {
            ULONG64 cpuEnd;
            if (QueryThreadCycleTime(GetCurrentThread(), &cpuEnd)) {
                ++output.compact[sample];
                output.compact[sample + 1] += cpuEnd - cpuStart;
            }
        }
    }
    if constexpr (!classify)
        if (!output.requests.empty() && !(soldierFlags & KNTWR_NO_SOLDIER_LINKS)) LinkRequests(output);
    output.ticks[classify ? 0 : 1] = Qpc() - started;
}

// An overlap can start in the preceding bin or any bin touched by the query.
// Separate 2 KiB and 64-byte bins keep densely packed timers out of actor chains.
template<U Shift>
struct Ranges {
    struct Span { U start, bytes, position, next; };
    std::vector<U> heads;
    std::vector<Span> spans;
    U mask;

    void Clear(U n) {
        mask = std::bit_ceil(n) - 1;
        heads.assign(mask + 1, 0);
        spans.clear();
        spans.reserve(n);
    }
    void Add(U start, U bytes, U position) {
        U& head = heads[(start >> Shift) & mask];
        spans.push_back({start, bytes, position, head});
        head = static_cast<U>(spans.size());
    }
    template<bool probe = false>
    bool Check(const Job& job, U i, U start, U bytes) const {
        for (U bin = (start >> Shift) - 1, end = ((start + bytes - 1) >> Shift) + 1; bin != end; ++bin) {
            for (U j = heads[bin & mask]; j; j = spans[j-1].next) {
                const auto& s = spans[j-1];
                if (start - s.start >= s.bytes && s.start - start >= bytes) continue;
                if constexpr (probe) return false;
                job.admitted[i] = job.admitted[s.position] = Conflict;
                // The existing identical span already covers every other intersection.
                if (start == s.start && bytes == s.bytes) return false;
            }
        }
        return true;
    }
};

std::vector<U> roster;
std::vector<Item> items;
std::vector<B> admitted;
Ranges<11> actors;
Ranges<6> timers;

// The certificate contains only addresses and lengths, never game reads
// carried across ticks. Every subset stays disjoint. New slots must pass
// both indexes (including their own timer); any ambiguity rebuilds exactly.
bool ExtendCertificate(const Job& job) {
    for (U chunk = 0; chunk < byChunk.size(); ++chunk) {
        const auto& out = byChunk[chunk];
        for (U j = 0; j < out.newCount; ++j) {
            const U i = chunk * Chunk + out.newSlots[j], a = job.roster[i];
            const auto& item = job.items[i];
            const auto& old = certified[i];
            if (old.actor) {
                if (old.actor != a || old.actorBytes != item.actorBytes || old.timer) return false;
            } else {
                if (!actors.Check<true>(job, i, a, item.actorBytes) ||
                    !timers.Check<true>(job, i, a, item.actorBytes)) return false;
                actors.Add(a, item.actorBytes, i);
            }
            if (item.timer) {
                if (!actors.Check<true>(job, i, item.timer, item.timerBytes) ||
                    !timers.Check<true>(job, i, item.timer, item.timerBytes)) return false;
                timers.Add(item.timer, item.timerBytes, i);
            }
            certified[i] = {a, item.timer, item.actorBytes, item.timerBytes};
        }
    }
    return true;
}

U ExcludeOverlaps(const Job& job) {
    U candidates = 0;
    for (const auto& chunk : byChunk) candidates += chunk.candidates;
    if (job.cache && ExtendCertificate(job)) {
        ++workerTotals.hits;
        return candidates;
    }
    ++workerTotals.rebuilds;
    certified.clear();
    actors.Clear(job.count);
    timers.Clear(job.count);
    for (U i = 0; i < job.count; ++i) {
        if (!job.admitted[i]) continue;
        const U a = job.roster[i], bytes = job.items[i].actorBytes;
        if (actors.Check(job, i, a, bytes)) actors.Add(a, bytes, i);
    }
    // Keep rejected spans indexed: A touching B and B touching C excludes all three.
    for (U i = 0; i < job.count; ++i) {
        if (!job.admitted[i]) continue;
        const auto& item = job.items[i];
        if (!item.timer) continue;
        actors.Check(job, i, item.timer, item.timerBytes);
        if (timers.Check(job, i, item.timer, item.timerBytes)) timers.Add(item.timer, item.timerBytes, i);
    }
    U count = 0;
    for (U i = 0; i < job.count; ++i) count += job.admitted[i] >= Quiet;
    if (candidates != count) {
        for (U i = 0; i < byChunk.size(); ++i) {
            auto& out = byChunk[i];
            U conflicts = 0;
            for (U j = 0; j < out.leaves; ++j) {
                const B slot = out.leafSlots[j];
                if (job.admitted[i * Chunk + slot] != Conflict) continue;
                if (out.slot[slot]) --out.Detail(out.slot[slot]);
                ++conflicts;
            }
            out.leaves -= conflicts;
            out.refused[KNTWR_COMMIT_leaf_refused_overlap - KNTWR_COMMIT_leaf_refused_control] += conflicts;
        }
    } else if (!(nodeFlags & KNTWR_NO_SOLDIER_SPAN_CACHE)) {
        certified.resize(job.count);
        for (const auto& span : actors.spans) {
            const auto& item = job.items[span.position];
            certified[span.position] = {span.start, item.timer, item.actorBytes, item.timerBytes};
        }
    }
    return count;
}

// Phase C reuses the actor index. New stock entries store the serial instead
// of a span length. Never dereference a saved actor after a stock callback.
bool AlreadyStepped(const Job& job, U a, U serial) {
    constexpr U StockStep = UINT32_MAX;
    for (U j = actors.heads[(a >> 11) & actors.mask]; j; j = actors.spans[j-1].next) {
        auto& s = actors.spans[j-1];
        if (s.start != a) continue;
        if (s.position == StockStep) {
            if (s.bytes == serial) return true;
        } else if (job.admitted[s.position] >= Quiet && job.items[s.position].serial == serial) return true;
    }
    actors.Add(a, serial, StockStep);
    return false;
}

// 6F4FD0 asks 659480 for a terrain height before testing the member's
// formation slot. In the common unframed case 57E870 keeps X and Z, so
// either horizontal miss proves the full 81BDD0 comparison false.
void MemberReady(U m, U agent, U delta) {
    if (Byte(m + 0x53) == 1) {
        Byte(m + 0x51) = Byte(m + 0x52) = 1;
        return;
    }
    if (!D(m + 0x2c) && Byte(agent + 0xb4) != 1 && !D(agent + 0x10) && !D(agent + 0x18) &&
        (std::fabs(g::Sub(g::Load<float>(agent,0x48), g::Load<float>(m,0x1c))) > .25f ||
         std::fabs(g::Sub(g::Load<float>(agent,0x50), g::Load<float>(m,0x24))) > .25f)) {
        Byte(m + 0x51) = 0;
        const auto turn = int16_t(g::Load<uint16_t>(m,0x30) - g::Load<uint16_t>(agent,0x64));
        Byte(m + 0x52) = g::Above(g::Load<float>(delta + 0x1335a0c),
            g::Mul(float(std::abs(int(turn))), g::Load<float>(delta + 0x1325c60)));
        return;
    }
    reinterpret_cast<void(__thiscall*)(U,U)>(delta + 0x6f4fd0)(m + 0x10, agent);
}

// Return from 6D6390 to the following row, preserving 6FEA90's saved
// original order mask and byte index. The argument is consumed by RET 4.
__declspec(naked) void __fastcall NextOrder(U /*actor*/, U /*mask*/, U /*index*/) {
    __asm {
        push ebx
        push ebp
        push esi
        push edi
        mov esi,ecx
        mov ebx,edx
        xor ebp,ebp
        mov edi,[esp+14h]
        lea edi,[edi+edi*2]
        mov eax,nodeDelta
        add eax,6fec8dh
        jmp eax
    }
}

bool FormationOrder(U a, U delta, const Fire* shot, U& gate) {
    const U index = FormationRow(a,delta,gate);
    if (!index || !shot || (!shot->rays && !shot->blocker) || shot->actor!=a || D(a+0x494)!=shot->cached) return false;
    gate = KNTWR_GATE_formation_recheck;
    if (D(delta+0x14deca8) || std::memcmp(shot->ray.from,reinterpret_cast<void*>(a+0x48),12)) return false;
    float aim[3];
    reinterpret_cast<U(__thiscall*)(U,float*)>(delta+0x817350)(a+0x6b0,aim);
    if (std::memcmp(aim,shot->ray.to,12)) return false;
    if (shot->cached) {
        Fire live{};
        live.cached=shot->cached; live.actor=a; live.ray=shot->ray;
        if (!FormationCache(live,delta) || live.blocker!=shot->blocker || live.refresh!=shot->refresh) return false;
        if (live.blocker) {
            if (live.refresh) RefreshBlocker(a,live);
            else if (Byte(D(D(D(a+0x28)+8)+0xb0)+0x2924)) return false;
            ++work.detail[KNTWR_DETAIL_cache_uses].count;
        }
    }
    const U current = D(a+0x6e0), rows = D(D(a+0x6dc)), mask = D(rows+12*(index-1));
    D(a+0x6ec) &= ~current;
    gate = KNTWR_GATE_formation_query;
    for (U j=0; j+1<index; ++j) {
        const U prior=D(rows+12*j);
        if (!(D(a+0x6e4)&prior)) {
            gate = KNTWR_GATE_formation_turn;
            D(a+0x6e4) |= prior;
            reinterpret_cast<void(__thiscall*)(U,U)>(delta+0x6c29e0)(a,prior);
        }
        D(a+0x6ec) &= ~prior;
    }
    D(a+0x6ec) &= ~mask;
    D(a+0x6e4) |= mask;
    U query[10];
    std::memcpy(query,shot->ray.from,24);
    query[6] = D(a+0x6d0);
    query[7] = 0;
    query[8] = 0x408;
    query[9] = 1; // unlike an individual shot, ignore the same unit
    if (!shot->blocker && PublishRay(a,*shot,query,delta)) {
        reinterpret_cast<void(__thiscall*)(U,U)>(delta+0x6c29e0)(a,mask);
        NextOrder(a,current,index-1);
    } else {
        D(a+0x6e4) &= 0xfff0ffff;
        D(a+0x6e0) &= 0xfff0ffff;
        D(a+0x6ec) |= D(a+0x6f0) & 0xf0000;
    }
    return true;
}

// 6FEE40 normally calls 6F48F0 with a 0x460-byte frame for every member.
// Inline only the cached arm (6F4F92). The first dirty member still goes
// through the original builder, including its path and allocation effects.
void GroupStep(U a, U delta, const Fire* shot) {
    auto time = orderedTiming ? Qpc() : 0;
    const auto part = [&](U kind) {
        if (!orderedTiming) return;
        const auto end = Qpc();
        ++work.ordered[kind].count;
        work.ordered[kind].ticks += end - time;
        time = end;
    };
    reinterpret_cast<Step>(delta + 0x6fa2d0)(a);
    part(KNTWR_ORDERED_group_pose);
    if (Byte(a + 0xec) == 1) {
        const B special = D(a + 0x1d8) == 0x1d;
        if (Byte(a + 0x6fa) != special || D(a + 0x6a4) < D(a + 0x66c)) {
            ++stageBatch[KNTWR_BATCH_group_fallbacks];
            reinterpret_cast<Step>(delta + 0x6fee40)(a);
        } else {
            if (special && D(a + 0x6f4) == 2) D(a + 0x6f4) = 0;
            for (U i = 0; i < D(a + 0x6a4); ++i) {
                const U m = D(D(a + 0x6a8) + 4*i);
                const B ready = reinterpret_cast<B(__thiscall*)(U)>(delta + 0x6edf30)(a);
                Byte(m + 0x55) = ready;
                const U mode = D(a + 0x1d8);
                const bool fixed = mode != 0x1d && Byte(m + 0x58);
                const bool cached = !ready || (D(m + 0x4c) && !Byte(m + 0x57) && mode == D(m + 0x74) &&
                    (fixed || (Byte(m + 0x56) && g::Load<uint16_t>(a,0x748) == g::Load<uint16_t>(m,0x70) &&
                     reinterpret_cast<B(__thiscall*)(U,U,U,float)>(delta + 0x81bdd0)(
                        a + 0x734, D(D(D(a + 0x28) + 8) + 0xb4), m + 0x5c, 0.01f))));
                ++stageBatch[KNTWR_BATCH_members];
                if (cached) {
                    ++stageBatch[KNTWR_BATCH_group_uses];
                    D(m + 0x48) = 0;
                    ++D(m + 0x4c);
                    D(m + 0x74) = mode;
                    Byte(m + 0x56) = ready;
                } else {
                    ++stageBatch[KNTWR_BATCH_group_fallbacks];
                    const auto before = orderedTiming ? Qpc() : 0;
                    reinterpret_cast<void(__thiscall*)(U,U,U)>(delta + 0x6f48f0)(m + 0x10, a, 0);
                    if (orderedTiming) {
                        ++work.ordered[KNTWR_ORDERED_group_dirty].count;
                        work.ordered[KNTWR_ORDERED_group_dirty].ticks += Qpc() - before;
                    }
                }
                if (const U agent = D(m + 8)) {
                    Byte(agent + 0xf1) = Byte(agent + 0xf3) = 1;
                    MemberReady(m, agent, delta);
                }
            }
        }
        part(KNTWR_ORDERED_group_roster);
        U gate;
        if (FormationOrder(a,delta,shot,gate)) ++work.ordered[KNTWR_ORDERED_formation_uses].count;
        else {
            // 6FEABD, 6FEBC9 and 6FEBD7 never request a ray.
            const U cached = gate>=KNTWR_GATE_formation_cached ? D(a+0x494) : 0;
            const U detail = gate==KNTWR_GATE_formation_recheck ? KNTWR_DETAIL_formation_changed :
                !cached ? KNTWR_DETAIL_formation_empty :
                D(cached)==8 ? KNTWR_DETAIL_formation_blocker : KNTWR_DETAIL_formation_static;
            reinterpret_cast<void(__thiscall*)(U,U)>(delta + 0x6fea90)(a,0);
            if (gate >= KNTWR_GATE_formation_cleanup) {
                ++work.ordered[KNTWR_ORDERED_formation_fallbacks].count;
                if (cached) ++work.detail[KNTWR_DETAIL_cache_fallbacks].count;
                ++work.detail[detail].count;
                if (orderedTiming) work.detail[detail].ticks+=Qpc()-time;
            }
        }
        ++work.gates[gate].count;
        if (orderedTiming) work.gates[gate].ticks += Qpc()-time;
        part(KNTWR_ORDERED_group_orders);
        reinterpret_cast<Step>(delta + 0x6fb740)(a);
        part(KNTWR_ORDERED_group_fire);
    }
    reinterpret_cast<Step>(delta + 0x6f50f0)(a);
    ++D(a + 0x718);
    part(KNTWR_ORDERED_group_tail);
}

// Windows charges user + kernel time in 100 ns units, with coarse
// accounting quanta. Compare only aggregates, not individual stages.
uint64_t TeamCpu(const ntw_pool* team) {
    uint64_t total = 0;
    for (U i = 0; i <= (team ? team->workers : 0); ++i) {
        HANDLE thread = i ? reinterpret_cast<HANDLE>(team->slots[i-1].thread) : GetCurrentThread();
        FILETIME created, exited, kernel, user;
        if (!GetThreadTimes(thread, &created, &exited, &kernel, &user)) return UINT64_MAX;
        total += std::bit_cast<uint64_t>(kernel) + std::bit_cast<uint64_t>(user);
    }
    return total;
}

// 7FC08B / 8022BB pop the same manager's +170 chain. One roster pass
// after the alias barrier reserves exactly the admitted occurrences, never
// speculative candidates. There is no per-wrapper ID: +6F8 counts reuses.
void ReservePaths(const Job& job, ModeTotals& row) {
    const U model = job.streams.model, delta = job.delta;
    U paths = 0, free = 0, first = 0;
    for (U chunk = 0; chunk < byChunk.size(); ++chunk) {
        auto& out = byChunk[chunk];
        for (B index : out.requests) {
            auto& b = out.begins[index];
            const U i = chunk*Chunk + b.slot;
            if (job.admitted[i] < Quiet) continue;
            if (!paths) {
                paths = D(model + 0xb4);
                free = D(paths + 0x170);
            }
            if (!free) {
                // Same slab constructor as 7FC0BB, on the allocator owner.
                const U size = D(paths + 0x178);
                if (!size) {
                    auto& item = job.items[i];
                    if (job.admitted[i] == Melee) {
                        item.rejection = out.searches[out.slot[b.slot]].fromWatcher ?
                            KNTWR_TAIL_watcher_begin : KNTWR_TAIL_node_1333e3c;
                        --out.melee.overlap;
                        ++out.melee.submit;
                    } else if (job.admitted[i] == Pursue)
                        item.rejection = b.installing ? KNTWR_TAIL_watcher_begin : KNTWR_TAIL_node_other;
                    else if (b.descriptor) item.rejection = KNTWR_TAIL_watcher_begin_13472a4_route;
                    else {
                        item.rejection = b.old ? KNTWR_TAIL_watcher_begin_13493b8_linked : KNTWR_TAIL_watcher_begin_13493b8_allocate;
                        if (b.old) {
                            --out.Detail(KNTWR_COMMIT_reissue_overlap);
                            ++out.Detail(b.reuse ? KNTWR_COMMIT_reissue_shared : KNTWR_COMMIT_reissue_reuse);
                        }
                    }
                    item.search = uint16_t(out.slot[b.slot]+1);
                    job.admitted[i] = Refused;
                    ++out.paths[KNTWR_PATH_fallbacks];
                    --row.admitted;
                    continue;
                }
                const U slab = reinterpret_cast<U(__cdecl*)(U,U)>(delta + 0xff7f20)(8, D(delta + 0x1462cfc));
                const U previous = D(paths + 0x174);
                D(paths + 0x174) = slab;
                reinterpret_cast<U(__thiscall*)(U,U,U)>(delta + 0x7e1630)(slab, size, previous);
                free = D(slab);
                ++stagePaths[KNTWR_PATH_slabs];
            }
            b.fresh = free;
            if (!first) first = free;
            free = D(free);
            if (job.admitted[i] == Reissue && b.reuse && b.reuse != b.old && D(b.old + 8) == 1) {
                // Installation is unconditional. The next reservation can
                // use this exact child, even if it was on a second list.
                UnlinkChild(paths, b.old, first);
                D(b.old) = free;
                free = b.old;
                b.recycled = true;
            }
        }
    }
    if (paths) D(paths + 0x170) = free;
}

// Join the private chains in roster order. Retain every new parent before
// the first old release; replacing a root with its child transfers the
// holder reference exactly (+1 at 7EE6F0, -1 at 811933), even if shared.
void PublishPaths(const Job& job) {
    U manager = 0, tail = 0, fresh = 0, reuse = 0, recycled = 0, lastId = 0;
    for (auto& out : byChunk) {
        const auto& chain = out.links;
        if ((soldierFlags & KNTWR_NO_SOLDIER_LINKS) && !out.requests.empty()) LinkRequests(out);
        if (!chain.head && out.requests.empty()) continue;
        if (!manager) {
            manager = D(job.streams.model + 0xb4);
            tail = D(manager + 0x160);
        }
        if (chain.head) {
            D(chain.head + 0x10) = tail;
            if (tail) D(tail + 0x14) = chain.head;
            else D(manager + 0x15c) = chain.head;
            tail = chain.tail;
            lastId = chain.lastId;
            fresh += chain.count;
            reuse += chain.reused;
            recycled += chain.recycled;
        }
        for (B index : out.requests) {
            const auto& b = out.begins[index];
            if (!b.used) {
                D(b.fresh) = D(manager + 0x170);
                D(manager + 0x170) = b.fresh;
            } else if (b.reuse) reinterpret_cast<Step>(job.delta + 0x7ee6f0)(b.reuse);
        }
    }
    if (!fresh) return;
    D(tail + 0x14) = 0;
    D(manager + 0x160) = tail;
    D(manager + 0x708) += fresh - recycled;
    D(manager + 0x6f8) += reuse;
    D(manager + 0x6e4) += fresh - reuse;
    D(manager + 0x6e8) += fresh - reuse;
    D(D(job.delta + 0x14d0a78)) = lastId;
    stagePaths[KNTWR_PATH_uses] += fresh;
    work.links = fresh;
}

void Walk(U manager, U delta, U pool, ModeTotals& row, Samples& samples, Linked& stats, uint64_t start) {
    const U count = D(manager + 0x260);
    if (!count) {
        byChunk.clear();
        row.stage = row.phaseA = Qpc() - start;
        return;
    }
    const auto* base = reinterpret_cast<const U*>(D(manager + 0x264));
    roster.assign(base, base + count);
    items.resize(count);
    admitted.resize(count);
    lastLinked.resize(count);
    unsigned short cw;
    __asm fnstcw cw
    Job job{roster.data(), items.data(), admitted.data(), count, delta, _mm_getcsr(), cw, {},
            certified.size() == count && !(nodeFlags & KNTWR_NO_SOLDIER_SPAN_CACHE),
            queryEntry == delta + 0x6497d0 && !(nodeFlags & (KNTWR_NO_SOLDIER_SEARCH_WORKERS | KNTWR_NO_SOLDIER_NODE)),
            kntwr_query_identity::FullSerials()};
    // Site 6 is a single battle model. Bind before phase A and reserve
    // exactly one LCG step regardless of draws, overlap or fallback.
    for (U a : roster) {
        if (Byte(a + 0x30) != 1 || !SoldierEntry(D(D(a) + 0xc) - delta)) continue;
        const U model = D(D(a + 0x28) + 8);
        job.streams = {model, D(model + 0x50), D(model + 0x58)};
        work.tick = job.streams.tick;
        break;
    }
    if (job.search && !(soldierFlags & (KNTWR_NO_SOLDIER_APPROACH | KNTWR_NO_SOLDIER_BATCH | KNTWR_NO_SOLDIER_COMPACT)) &&
        !(nodeFlags & KNTWR_SOLDIER_NODE_PHASES)) {
        job.melee = stageGuards.combat && stageGuards.grid &&
            !D(delta + 0x14525c4) && !D(delta + 0x14525b0) && !D(delta + 0x14dec6c) && !D(delta + 0x14dec94);
    }
    const U chunks = (count + Chunk - 1) / Chunk;
    byChunk.resize(chunks);
    searchOrder.clear();
    if (chunks > 1 && !(soldierFlags & KNTWR_NO_SOLDIER_BATCH)) {
        searchOrder.resize(chunks);
        U first = 0, end = chunks;
        for (U i = 0; i < chunks; ++i) {
            if (byChunk[i].visits.size() >= Chunk) searchOrder[first++] = i;
            else searchOrder[--end] = i;
        }
        if (!first) searchOrder.clear();
        stageBatch[KNTWR_BATCH_prioritized] = first;
    }
    const auto* team = reinterpret_cast<const ntw_pool*>(pool);
    const auto cpuStartA = TeamCpu(team);
    const auto dispatched = Qpc();
    ntw_pool_dispatch(pool, reinterpret_cast<U>(&Compute<true>), chunks, &job);
    ResolveRosters(job,pool);
    ResolveVolley(job,pool);
    const auto classified = Qpc();
    const auto cpuEndA = TeamCpu(team);
    row.admitted = ExcludeOverlaps(job);
    // An opaque step may destroy a target or replace the roster. Keep
    // these acquisitions on the live, link-validating continuation.
    if (job.melee) for (const auto& out : byChunk) if (out.opaque) {
        for (U i = 0; i < count; ++i) if (job.admitted[i] == Shoving) {
            job.admitted[i] = Refused;
            items[i].rejection = KNTWR_TAIL_node_other;
            --row.admitted;
        } else if (job.admitted[i] == Melee) {
            job.admitted[i] = Refused;
            auto& src = byChunk[i / Chunk];
            items[i].search = uint16_t(src.slot[i % Chunk] + 1);
            items[i].rejection = src.searches[items[i].search-1].fromWatcher ?
                KNTWR_TAIL_watcher_begin : KNTWR_TAIL_node_1333e3c;
            --src.melee.overlap;
            ++src.melee.disabled;
            --row.admitted;
        }
        break;
    }
    ReservePaths(job, row);
    const auto cpuStartB = row.admitted ? TeamCpu(team) : cpuEndA;
    const auto checked = Qpc();
    if (row.admitted) ntw_pool_dispatch(pool, reinterpret_cast<U>(&Compute<false>), chunks, &job);
    for (const auto& out : byChunk) {
        auto values = std::bit_cast<std::array<U, std::size(meleeTotals)>>(stageMelee);
        const auto fields = std::bit_cast<decltype(values)>(out.melee);
        for (U k = 0; k < values.size(); ++k) values[k] += fields[k];
        stageMelee = std::bit_cast<MeleeCounts>(values);
        stageMelee.fallbacks += out.counts[KNTWR_TAIL_node_1333e3c];
    }
    if (stageMelee.uses) PublishMelee(pool, job);
    const auto cpuEndB = row.admitted ? TeamCpu(team) : cpuStartB;
    const auto computed = Qpc();
    if (row.admitted) PublishPaths(job);
    if (cpuStartA != UINT64_MAX && cpuEndA != UINT64_MAX && cpuStartB != UINT64_MAX && cpuEndB != UINT64_MAX) {
        ++stageBatch[KNTWR_BATCH_cpu_stages];
        stageBatch[KNTWR_BATCH_a_cpu_us] = cpuEndA - cpuStartA;
        stageBatch[KNTWR_BATCH_b_cpu_us] = cpuEndB - cpuStartB;
    }
    const U lanes = team ? team->workers + 1 : 1;
    stageBatch[KNTWR_BATCH_lanes] = lanes;
    stageBatch[KNTWR_BATCH_chunks] = chunks;
    stageBatch[KNTWR_BATCH_a_wall_us] = classified - dispatched;
    stageBatch[KNTWR_BATCH_b_wall_us] = row.admitted ? computed - checked : 0;
    const auto release = reinterpret_cast<void(__thiscall*)(U, U)>(delta + 0x6e8810);
    static std::vector<ChunkResult::Formation> units;
    units.clear();
    for (U chunk = 0; chunk < chunks; ++chunk) {
        const auto& output = byChunk[chunk];
        work.a.Add(output.thread[0]);
        stageRows.moves += output.moves;
        stageRows.moveFallbacks += output.moveCandidates - output.moves;
        stageRows.fireTerminals += output.fireTerminals;
        stageRows.fireFallbacks += output.fireFallbacks-output.fireTerminals;
        if (row.admitted) work.b.Add(output.thread[1]);
        work.reissues += output.reissues;
        work.ordered[KNTWR_ORDERED_attack_uses].count += output.attacks;
        work.recovery.lostUses += output.recovered;
        work.gates[KNTWR_GATE_secondary_uses].count += output.secondary;
        work.gates[KNTWR_GATE_route_uses].count += output.routes;
        work.detail[KNTWR_DETAIL_replace_uses].count += output.attacks;
        work.detail[KNTWR_DETAIL_follow_uses].count += output.paths[KNTWR_PATH_follow];
        work.detail[KNTWR_DETAIL_gather_uses].count += output.nearby.hits;
        work.detail[KNTWR_DETAIL_gather_fallbacks].count += output.nearby.misses;
        if (orderedTiming) for (U i=KNTWR_GATE_a_guard;i<KNTWR_GATE_COUNT;++i) {
            work.gates[i].count+=output.costs[i-KNTWR_GATE_a_guard].count;
            work.gates[i].ticks+=output.costs[i-KNTWR_GATE_a_guard].ticks;
        }
        work.roster += output.rosterCount;
        work.turnClips += output.turnClips;
        work.mountedQueries += output.mountedQueries;
        if (output.touchedCount)
            std::memcpy(reinterpret_cast<void*>(D(delta+0x14dec70)),output.touched.data(),2*output.touchedCount);
        if (output.late.shove_uses) PublishShoves(output,delta);
#define FIELD(name) work.late.name += output.late.name;
        KNTWR_SOLDIER_LATE_FIELDS(FIELD)
#undef FIELD
        stageBurst[KNTWR_BURST_fire_candidates] += output.rays.candidates;
        stageBurst[KNTWR_BURST_fire_hits] += U(output.rays.hits.size());
        stageBurst[KNTWR_BURST_fallbacks] += output.counts[KNTWR_TAIL_watcher_begin_13493b8_allocate] +
                                             output.counts[KNTWR_TAIL_watcher_begin_13493b8_linked];
        for (auto rowUnit : output.formations) {
            auto it = units.begin();
            while (it != units.end() && it->unit != rowUnit.unit) ++it;
            if (it == units.end()) units.push_back(rowUnit);
            else it->count += rowUnit.count;
        }
        for (U j = 0; j < KNTWR_BURST_COUNT; ++j) stageBurst[j] += output.burst[j];
        stageBatch[KNTWR_BATCH_releases] += output.releaseCount;
        MergePaths(stagePaths, output.paths);
        for (const auto& w : output.weights)
            std::memcpy(reinterpret_cast<void*>(w.target), w.pairs, 8*w.count);
        for (U j = 0; j < KNTWR_COMPACT_COUNT; ++j) if (output.compact[j]) {
            if (IsTable(j)) stageCompact[j] = output.compact[j];
            else stageCompact[j] += output.compact[j];
        }
        for (U p = 0; p < (row.admitted ? 2u : 1u); ++p) {
            stageBatch[KNTWR_BATCH_a_busy_us + 4*p] += output.ticks[p];
            auto& slowest = stageBatch[KNTWR_BATCH_a_slowest_us + 4*p];
            if (slowest < output.ticks[p]) slowest = output.ticks[p];
        }
        if (const U n = output.reissues) {
            const U children = U(output.paths[KNTWR_PATH_children]), replaced = U(output.paths[KNTWR_PATH_replaced]);
            const U inplace = n - children - replaced;
            D(D(job.streams.model + 0xb4) + 0x6f8) += inplace;
            commit[KNTWR_COMMIT_inplace_uses] += inplace;
            commit[KNTWR_COMMIT_inplace_fallbacks] += n - inplace;
            commit[KNTWR_COMMIT_batch_uses] += children;
            commit[KNTWR_COMMIT_batch_fallbacks] += replaced;
            commit[KNTWR_COMMIT_reissue_workers] += n;
            commit[KNTWR_COMMIT_reuse_uses] += n - replaced;
            commit[KNTWR_COMMIT_reuse_fallbacks] += replaced;
            stats[KNTWR_LINKED_steps] += n;
            stats[KNTWR_LINKED_repeated] += output.repeated;
            stats[KNTWR_LINKED_same_watcher] += output.sameWatcher;
            stats[KNTWR_LINKED_reissued] += output.repeated - output.sameWatcher;
            stats[KNTWR_LINKED_adjusted] += output.adjusted;
            stats[KNTWR_LINKED_uses] += n;
            stats[KNTWR_LINKED_installed] += n;
            stats[KNTWR_LINKED_reused] += n - replaced;
            stats[KNTWR_LINKED_allocated] += replaced;
            stats[KNTWR_LINKED_released] += output.retired + n - inplace;
            commit[KNTWR_COMMIT_reissue_retired] += output.retired;
            stats[KNTWR_LINKED_succeeded] += n;
        }
        commit[KNTWR_COMMIT_leaf_uses] += output.leaves;
        for (U j = 0; j < std::size(output.detail); ++j) {
            if (!output.detail[j]) continue;
            const U field = KNTWR_COMMIT_reissue_prefix + j;
            if (field < KNTWR_COMMIT_control_owner_va || field > KNTWR_COMMIT_reissue_tail_reason) commit[field] += output.detail[j];
            else commit[field] = output.detail[j]; // last observed image-relative table or guard reason
        }
        for (U j = 0; j < std::size(output.refused); ++j) {
            commit[KNTWR_COMMIT_leaf_refused_control + j] += output.refused[j];
            commit[KNTWR_COMMIT_leaf_fallbacks] += output.refused[j];
        }
        for (B index : output.requests) {
            const auto& b = output.begins[index];
            if (b.used && b.old) {
                reinterpret_cast<Step>(delta + 0x811930)(b.old);
                ++stagePaths[KNTWR_PATH_released];
            }
        }
        for (U target : output.disarmed) --D(target+0x474);
        for (const auto& p : output.pairs) {
            const U engagement = D(job.streams.model + 0xc8);
            using Check = B(__thiscall*)(U,U,U);
            if (reinterpret_cast<Check>(delta + 0x664100)(engagement, p.a, p.target))
                reinterpret_cast<void(__thiscall*)(U,U,U)>(delta + 0x629240)(engagement, p.a, p.target);
        }
        for (U j = 0; j < output.releaseCount; ++j) {
            const auto entry = output.releases[j];
            const U a = job.roster[chunk * Chunk + entry.slot];
            if (entry.request) reinterpret_cast<Step>(delta + 0x811930)(entry.request);
            for (U k = 0; k < entry.subjects; ++k) release(D(a + 0x3ac + 4*k), D(a + 0x398));
            for (U k = 0; k < entry.overflow; ++k) release(D(D(a + 0x3cc) + 4*k), D(a + 0x398));
        }
    }
    stageBurst[KNTWR_BURST_units] = U(units.size());
    for (const auto& unit : units) if (unit.count > stageBurst[KNTWR_BURST_largest_unit])
        stageBurst[KNTWR_BURST_largest_unit] = unit.count;
    if (job.streams.model) D(job.streams.model + 0x50) = guard::NextSeed(job.streams.seed);
    if (work.detail[KNTWR_DETAIL_follow_uses].count) for (U chunk=0; chunk<chunks; ++chunk) {
        const auto& out = byChunk[chunk];
        for (U j=0; j<out.riders; ++j) FinishRider(job.roster[chunk*Chunk + out.riderSlots[j]], delta);
    }
    for (U p = 0; p < 2; ++p)
        stageBatch[KNTWR_BATCH_a_idle_us + 4*p] = lanes * stageBatch[KNTWR_BATCH_a_wall_us + 4*p] -
                                                       stageBatch[KNTWR_BATCH_a_busy_us + 4*p];
    const auto published = Qpc();

    // Reload both live operands after each callback, including a rebased append.
    IdleDispatch dispatch{};
    U serialSteps = 0;
    const auto savedSpans = actors.spans.size();
    std::memset(recentContacts, 0, sizeof(recentContacts));
    std::memset(contactBanks, 0, sizeof(contactBanks));
    phaseC = true;
    const RequestBatch batch{delta};
    // An all-volley stage can have plans but no phase-B slots. The plans
    // remain valid until an opaque callback can invalidate a grid link.
    bool fireSafe = true;
    bool compact = row.admitted && !(soldierFlags & KNTWR_NO_SOLDIER_COMPACT);
    ++stageCompact[compact ? KNTWR_COMPACT_uses : KNTWR_COMPACT_fallbacks];
    U nextChunk = 0, nextSlot = 0;
    // Phase B emits ascending offsets, including conflicts and disabled
    // actors (an earlier callback may enable them). Native steps keep the
    // roster stable. Resume the full live walk on an opaque callback, a
    // changed list or a changed pending identity, without replaying a step.
    for (U i = 0; i < D(manager + 0x260); ++i) {
        if (compact && (D(manager + 0x260) != count || D(manager + 0x264) != reinterpret_cast<U>(base))) {
            ++stageCompact[KNTWR_COMPACT_rebases];
            compact = false;
        }
        if (compact) {
            while (nextChunk < chunks && nextSlot == byChunk[nextChunk].serialCount) {
                ++nextChunk;
                nextSlot = 0;
            }
            const U next = nextChunk == chunks ? count : nextChunk * Chunk + byChunk[nextChunk].serialSlots[nextSlot++];
            stageCompact[KNTWR_COMPACT_skipped] += next - i;
            if (next == count) break;
            i = next;
        }
        const U a = D(D(manager + 0x264) + 4*i);
        if (compact && job.roster[i] != a) compact = false;
        if (Byte(a + 0x30) != 1) continue;
        const U serial = D(a + 0x2c);
        if (i < count && job.admitted[i] >= Quiet && job.roster[i] == a && job.items[i].serial == serial) continue;
        if (AlreadyStepped(job, a, serial)) continue;
        const U entry = D(D(a) + 0xc);
        if (fireSafe && !SoldierEntry(entry - delta) && entry != delta + 0x6f4660) {
            if (compact) ++stageCompact[KNTWR_COMPACT_rebases];
            fireSafe = compact = false;
        }
        const auto step = reinterpret_cast<Step>(entry);
        const bool privateIdle = job.streams.model && SoldierEntry(entry - delta) && D(a + 0x22c) == delta + 0x133405c &&
            Byte(a + 0x2c4) == 1 && !Byte(a + 0x234) && D(a + 0x230) == a &&
            D(a + 0x240) == D(a + 0x28) && D(D(a + 0x28) + 8) == job.streams.model;
        // Never charge an overlap, append or replacement to a stale phase-A refusal.
        const bool sample = !(++serialSteps & 63) && i < count && job.admitted[i] == Refused &&
            job.roster[i] == a && job.items[i].rejection < KNTWR_TAIL_REASON_COUNT && job.items[i].serial == serial;
        const auto before = Qpc();
        pendingReason = KNTWR_COMMIT_unprepared;
        const bool classifiedHere = i < count && job.admitted[i] == Refused &&
            job.roster[i] == a && job.items[i].serial == serial;
        // Same population and boundaries for every part, including calls
        // that never enter the node or have to replay the stock search.
        if (classifiedHere && job.items[i].rejection == KNTWR_TAIL_node_1333e3c && !(classSequence++ & 15))
            classStart = before;
        const bool watcher = classifiedHere && job.items[i].rejection == KNTWR_TAIL_watcher_begin;
        const bool melee = watcher && D(a + 0x2d4) == delta + 0x1348eec;
        if (classifiedHere && (job.items[i].rejection == KNTWR_TAIL_node_1333e3c || melee)) {
            const auto& out = byChunk[i / Chunk];
            if (job.items[i].search && !(job.items[i].search & FireIndex)) {
                pending = &out.searches[job.items[i].search - 1];
                work.recovery.lostFallbacks += pending->lost;
                pendingVisits = out.visits.data();
                if (!(afterSequence & 15)) outerStart = Qpc();
            } else pendingReason = job.items[i].timerBytes;
        }
        const bool linkedBegin = classifiedHere && job.items[i].rejection == KNTWR_TAIL_watcher_begin_13493b8_linked;
        U gate = KNTWR_GATE_COUNT;
        if (melee) ++work.detail[KNTWR_DETAIL_replace_fallbacks].count;
        if (classifiedHere && job.items[i].rejection == KNTWR_TAIL_node_1333e3c &&
            Byte(a+0x35b)==1 && !Byte(a+0x35c)) {
            ++work.ordered[KNTWR_ORDERED_attack_fallbacks].count;
            gate = AttackGate(a,delta,pending);
            if (D(a+0x2d4)==delta+0x1348eec || gate==KNTWR_GATE_attack_stop)
                ++work.detail[KNTWR_DETAIL_replace_fallbacks].count;
        } else if (classifiedHere && job.items[i].rejection == KNTWR_TAIL_driver_secondary) {
            gate = SecondaryGate(a,delta);
        } else if (classifiedHere && job.items[i].rejection == KNTWR_TAIL_watcher_begin_13472a4_route) {
            gate = RouteGate(a);
            work.gates[KNTWR_GATE_route_requests].count += D(a+0x39c)!=0;
            work.gates[KNTWR_GATE_route_subjects].count += D(a+0x3bc)!=0;
        }
        U detail = KNTWR_DETAIL_COUNT;
        if (gate == KNTWR_GATE_attack_move)
            detail = D(a+0x2d4)==delta+0x13472a4 ? KNTWR_DETAIL_move_descriptor :
                D(a+0x39c) ? KNTWR_DETAIL_move_linked : KNTWR_DETAIL_move_fresh;
        if (gate == KNTWR_GATE_attack_stop)
            detail = Byte(a+0x619) ? KNTWR_DETAIL_stop_busy : KNTWR_DETAIL_stop_restart;
        U ordered = KNTWR_ORDERED_COUNT, transition = KNTWR_ORDERED_COUNT;
        if (orderedTiming && classifiedHere) {
            if (job.items[i].rejection == KNTWR_TAIL_node_1333e3c)
                ordered = pending && pending->orderedReason ? pending->orderedReason : U(KNTWR_ORDERED_melee_other);
            else if (job.items[i].rejection == KNTWR_TAIL_node_other) {
                switch (const U va = D(a+0x22c) - delta) {
                case 0x13487b8: case 0x1348838: {
                    ordered = va == 0x13487b8 ? KNTWR_ORDERED_node_13487b8 : KNTWR_ORDERED_node_1348838;
                    const U state = D(a+0x24c) - delta - 0x14542e8;
                    transition = !Byte(a+0x23c) ? U(KNTWR_ORDERED_fire_install) :
                        state <= 40 && !(state & 3) ? KNTWR_ORDERED_fire_2e8 + state/4 : U(KNTWR_ORDERED_fire_other);
                    break;
                }
                case 0x1333ea4: ordered = KNTWR_ORDERED_node_1333ea4; break;
                case 0x1348d2c: ordered = KNTWR_ORDERED_node_1348d2c; break;
                case 0x1348688: ordered = KNTWR_ORDERED_node_1348688; break;
                case 0x13340e4: ordered = KNTWR_ORDERED_node_13340e4; break;
                case 0x1334118: ordered = KNTWR_ORDERED_node_1334118; break;
                case 0x133414c: ordered = KNTWR_ORDERED_node_133414c; break;
                default: ordered = KNTWR_ORDERED_node_other;
                }
            }
        }
        const auto stock = [&] {
            if (privateIdle) StepIdle(a, serial, job.streams, step, dispatch, true,
                                      classifiedHere ? job.items[i].rejection : U(KNTWR_TAIL_REASON_COUNT));
            else if (entry == delta + 0x6f4660 && !(soldierFlags & KNTWR_NO_SOLDIER_BATCH)) {
                const U index = fireSafe && classifiedHere && job.items[i].rejection == KNTWR_TAIL_foreign_group ?
                    job.items[i].search : 0;
                GroupStep(a,delta,index ? &byChunk[i/Chunk].fire[index-1] : nullptr);
            }
            else step(a);
        };
        if (watcher) {
            const U table = D(a + 0x2d4) - delta;
            const U kind = melee ? KNTWR_PATH_watch_melee : table == 0x1348f7c ? KNTWR_PATH_watch_follow :
                table == 0x1348640 ? KNTWR_PATH_watch_fire : table == 0x1348e5c ? KNTWR_PATH_watch_move : KNTWR_PATH_watch_other;
            if (kind == KNTWR_PATH_watch_other) stagePaths[KNTWR_PATH_begin_va] = table;
            gate = melee ? KNTWR_GATE_begin_attack : kind==KNTWR_PATH_watch_fire ? KNTWR_GATE_begin_fire :
                kind==KNTWR_PATH_watch_follow ? KNTWR_GATE_begin_follow : KNTWR_GATE_begin_other;
            if (orderedTiming) {
                if (melee) {
                    const U old = D(a+0x22c)-delta;
                    detail = !PendingAttack(a,delta) ? KNTWR_DETAIL_begin_receiver :
                        D(a)!=delta+0x1333714 || Byte(a+0xb4) ? KNTWR_DETAIL_begin_rider :
                        !pending ? KNTWR_DETAIL_begin_no_search :
                        pending->orderedReason==KNTWR_ORDERED_driver_pending ? KNTWR_DETAIL_begin_transition :
                        pending->orderedReason>=KNTWR_ORDERED_tracker_mode && pending->orderedReason<=KNTWR_ORDERED_tracker_setup ?
                        KNTWR_DETAIL_begin_tracker : KNTWR_DETAIL_begin_tail;
                    ++work.detail[old==0x1333e3c ? KNTWR_DETAIL_begin_old_melee :
                        old==0x1347270 ? KNTWR_DETAIL_begin_old_move : old==0x133405c ? KNTWR_DETAIL_begin_old_idle :
                        old==0x13487b8 ? KNTWR_DETAIL_begin_old_fire : KNTWR_DETAIL_begin_old_other].count;
                } else detail = kind==KNTWR_PATH_watch_fire ? KNTWR_DETAIL_begin_fire :
                    kind==KNTWR_PATH_watch_follow ? KNTWR_DETAIL_begin_follow :
                    kind==KNTWR_PATH_watch_move ? KNTWR_DETAIL_begin_move : KNTWR_DETAIL_begin_other;
            }
            if (kind==KNTWR_PATH_watch_follow) ++work.detail[KNTWR_DETAIL_follow_fallbacks].count;
            const auto begin = Qpc(), uses = workerTotals.uses;
            if (kind == KNTWR_PATH_watch_fire && fireSafe && job.items[i].search > FireIndex) {
                const bool consumed = FireWatcher(a,delta,step,byChunk[i/Chunk],job.items[i].search - FireIndex);
                ++stageBurst[consumed ? KNTWR_BURST_fire_uses : KNTWR_BURST_fire_fallbacks];
                if (!consumed) ++work.late.fire_replay;
            } else {
                if (kind == KNTWR_PATH_watch_fire) {
                    ++stageBurst[KNTWR_BURST_fire_fallbacks];
                    ++work.late.fire_unprepared;
                }
                stock();
            }
            const auto elapsed = Qpc() - begin;
            ++stagePaths[kind];
            stagePaths[kind + KNTWR_PATH_watch_melee_us - KNTWR_PATH_watch_melee] += elapsed;
            ++commit[melee ? KNTWR_COMMIT_watcher_melee : KNTWR_COMMIT_watcher_other];
            commit[melee ? KNTWR_COMMIT_watcher_melee_us : KNTWR_COMMIT_watcher_other_us] += elapsed;
            ++commit[uses != workerTotals.uses ? KNTWR_COMMIT_watcher_uses : KNTWR_COMMIT_watcher_fallbacks];
        } else if (classifiedHere && job.items[i].rejection == KNTWR_TAIL_node_other) {
            const U vt = D(a+0x22c) - delta;
            if (vt == 0x13487b8) {
                if (!fireSafe || !ActiveFire(a,delta,step,byChunk[i/Chunk],job.items[i].search,detail)) {
                    const U state=D(a+0x24c)-delta;
                    const bool releasing=state==0x14542fc || state==0x1454300;
                    detail = D(a+0x1ec) || !FireActor(a,delta) || !Byte(a+0x23c) || D(a+0x230)!=a ||
                        D(a+0x240)!=D(a+0x28) || !D(a+0x248) || D(D(a+0x248)+8)!=delta+0x807e40 ||
                        D(a+0x1d8)-26<=1 ? KNTWR_DETAIL_active_actor :
                        D(a+0x444) ? KNTWR_DETAIL_active_playing :
                        releasing && (D(a+0x274)==3 || D(a+0x274)==6) ? KNTWR_DETAIL_active_selector :
                        !releasing && state!=0x14542e8 && state!=0x14542ec && state!=0x14542f0 && state!=0x1454308 ?
                        KNTWR_DETAIL_active_state : !job.items[i].search ? KNTWR_DETAIL_active_unprepared :
                        !fireSafe ? KNTWR_DETAIL_active_ray : KNTWR_DETAIL_active_changed;
                    if (releasing) detail+=KNTWR_DETAIL_release_actor-KNTWR_DETAIL_active_actor;
                    ++work.ordered[KNTWR_ORDERED_active_fallbacks].count;
                    if (D(a+0x24c)==delta+0x14542fc || D(a+0x24c)==delta+0x1454300)
                        ++work.recovery.releaseFallbacks;
                    stock();
                }
            } else {
                if (vt==0x1333ea4) ++work.detail[KNTWR_DETAIL_follow_fallbacks].count;
                if (orderedTiming && vt==0x1333ea4) {
                    const U phase=D(a+0x224);
                    detail = g::Load<uint16_t>(a,0xb4) || D(a+0x628) || D(a+0x1ec) || D(a+0x178) || D(a+0x170) ||
                        D(a+0x98) || D(a+0x5b8) || Byte(a+0x5c0) ? KNTWR_DETAIL_follow_actor :
                        phase && !DirectPhase(phase) ? KNTWR_DETAIL_follow_phase :
                        Byte(a+0x234) || !Byte(a+0x23c) || (!phase && (Byte(a+0x35b)==1 ?
                        !Byte(a+0x35c) || Byte(a+0x2e4) : Byte(a+0x619) || !Byte(a+0x618))) ? KNTWR_DETAIL_follow_pending :
                        !D(a+0x248) ? KNTWR_DETAIL_follow_target :
                        guard::FollowTimeout(a,delta) ? KNTWR_DETAIL_follow_timeout :
                        D(a+0x39c) ? KNTWR_DETAIL_follow_route : KNTWR_DETAIL_follow_tail;
                } else if (orderedTiming && (vt==0x13340e4 || vt==0x1334118 || vt==0x133414c)) {
                    detail = vt==0x133414c ? KNTWR_DETAIL_shove_other :
                        D(a)!=delta+0x1333714 ? KNTWR_DETAIL_shove_actor :
                        D(a+0x224)!=(vt==0x13340e4 ? 0x10u : 0x11u) ? KNTWR_DETAIL_shove_phase :
                        !D(a+0x444) ? KNTWR_DETAIL_shove_action : KNTWR_DETAIL_shove_tail;
                }
                stock();
            }
            switch (vt) {
            case 0x1333ea4: work.pursuit += Qpc()-before; break;
            case 0x13340e4: case 0x1334118: case 0x133414c: work.shove += Qpc()-before; break;
            case 0x13487b8: case 0x1348838: work.firing += Qpc()-before; break;
            case 0x1348d2c: case 0x1348688: work.orders += Qpc()-before; break;
            }
        } else if (!linkedBegin) stock();
        else {
            ++stats[KNTWR_LINKED_steps];
            // 7E3A6A/70 assigns a new watcher identity even when 65340D
            // replaces the same class with the same destination.
            const U id = D(a + 0x2d8);
            auto& mark = lastLinked[i];
            if (mark.stage && mark.stage + 1 == stageId && mark.serial == serial) {
                ++stats[KNTWR_LINKED_repeated];
                ++stats[mark.watcher == id ? KNTWR_LINKED_same_watcher : KNTWR_LINKED_reissued];
            }
            mark = {stageId, serial, id};
            stats[KNTWR_LINKED_adjusted] += Byte(a + 0x31d) != 0;
            const U paths = D(D(D(a + 0x28) + 8) + 0xb4), old = D(a + 0x39c);
            // Native route manager counts: 7FC085 reuse, 8021F4 attempt,
            // 802673 and 802685 null returns. Pointer equality alone misses
            // both reuse (which builds a new wrapper) and free-list recycling.
            const U reuse = D(paths + 0x6f8), attempts = D(paths + 0x6e4);
            const U nulls = D(paths + 0x6f4) + D(paths + 0x700);
            const auto kept = commit[KNTWR_COMMIT_inplace_uses];
            ++commit[KNTWR_COMMIT_reissue_fallbacks];
            const U index = job.items[i].search;
            if (index && ConsumeBegin(a, delta, byChunk[i / Chunk].begins[index - 1], batch)) ++stats[KNTWR_LINKED_uses];
            else {
                ++stats[KNTWR_LINKED_fallbacks];
                stock();
            }
            const U reused = D(paths + 0x6f8) - reuse, attempted = D(paths + 0x6e4) - attempts;
            stats[KNTWR_LINKED_reused] += reused;
            stats[KNTWR_LINKED_allocated] += attempted - (D(paths + 0x6f4) + D(paths + 0x700) - nulls);
            const bool live = i < D(manager + 0x260) && D(D(manager + 0x264) + 4*i) == a && D(a + 0x2c) == serial;
            const bool installed = live && Byte(a + 0x35b) == 1 && Byte(a + 0x35c) == 1 &&
                D(a + 0x2d4) == delta + 0x13493b8 && D(a + 0x2d8) == id;
            ++stats[installed ? KNTWR_LINKED_installed : KNTWR_LINKED_not_installed];
            if (kept == commit[KNTWR_COMMIT_inplace_uses]) {
                ++commit[KNTWR_COMMIT_inplace_fallbacks];
                stats[KNTWR_LINKED_released] += old && (reused || attempted || (live && D(a + 0x39c) != old));
            }
            if (!live || !(reused || attempted)) ++stats[KNTWR_LINKED_no_submission];
            else {
                const U route = D(a + 0x390);
                ++stats[route == 7 ? KNTWR_LINKED_failed : route == 2 ? KNTWR_LINKED_pending : KNTWR_LINKED_succeeded];
            }
        }
        pending = nullptr;
        if (outerEnd) {
            commit[KNTWR_COMMIT_after_node_us] += Qpc() - outerEnd;
            outerEnd = 0;
        }
        outerStart = 0;
        const auto end = Qpc();
        stageBatch[KNTWR_BATCH_callback_us] += end - before;
        auto& actual = work.serial[classifiedHere ? job.items[i].rejection : U(KNTWR_TAIL_REASON_COUNT)];
        ++actual.count;
        actual.ticks += end - before;
        if (detail != KNTWR_DETAIL_COUNT) {
            ++work.detail[detail].count;
            work.detail[detail].ticks+=end-before;
        }
        if (gate != KNTWR_GATE_COUNT) {
            ++work.gates[gate].count;
            work.gates[gate].ticks += end-before;
        }
        if (ordered != KNTWR_ORDERED_COUNT) {
            ++work.ordered[ordered].count;
            work.ordered[ordered].ticks += end - before;
            if (transition != KNTWR_ORDERED_COUNT) {
                ++work.ordered[transition].count;
                work.ordered[transition].ticks += end - before;
            }
        }
        if (classStart) {
            ++commit[KNTWR_COMMIT_class_samples];
            commit[KNTWR_COMMIT_class_us] += end - classStart;
            if (classFinish) commit[KNTWR_COMMIT_class_after_us] += end - classFinish;
            else commit[KNTWR_COMMIT_class_other_us] += end - classStart;
            classStart = classFinish = 0;
        }
        if (sample) {
            auto& s = samples[job.items[i].rejection];
            s.ticks += end - before;
            ++s.count;
        }
    }
    const auto walked = Qpc();
    phaseC = false;
    // Pop phase-C identities in reverse insertion order; the persistent
    // index must contain only the proven non-overlapping phase-A spans.
    while (actors.spans.size() > savedSpans) {
        const auto& span = actors.spans.back();
        actors.heads[(span.start >> 11) & actors.mask] = span.next;
        actors.spans.pop_back();
    }
    const auto finished = Qpc();
    row.phaseA = classified - start;
    row.duplicateCheck = checked - classified;
    row.phaseB = computed - checked;
    row.phaseC = finished - computed;
    stageBatch[KNTWR_BATCH_serial] = serialSteps;
    stageBatch[KNTWR_BATCH_publish_us] = published - computed;
    stageBatch[KNTWR_BATCH_walk_us] = walked - published - stageBatch[KNTWR_BATCH_callback_us];
    stageBatch[KNTWR_BATCH_cleanup_us] = finished - walked;
    row.stage = finished - start;
}
} // namespace

void BindNode(U delta, U body, U flags, U brainFlags, U search, const volatile U* candidates, volatile LONG* depth,
              bool rosterWorkers, bool jitter) {
    kntwr_pool_census::Name(&Compute<true>, "soldA");
    kntwr_pool_census::Name(&ScoreRoster, "soldRank");
    kntwr_pool_census::Name(&ComputeVolley, "soldRay");
    kntwr_pool_census::Name(&Compute<false>, "soldB");
    kntwr_pool_census::Name(&PublishOwner, "soldFx");
    rosterEnabled = rosterWorkers;
    jitterEnabled = jitter;
    queryDepth = depth;
    soldierFlags = brainFlags;
    trackedTick = body + 0x5f9 + g::Load<U>(body, 0x5f5);
    nodeDelta = delta;
    nodeBody = body;
    nodeFlags = flags;
    nodeContinue = body + (0x6771d6 - 0x676fd0);
    // Follow the clone's actual reader edge (including grid census).
    queryEntry = body + 0x82 + g::Load<U>(body, 0x7e);
    searchEntry = search;
    cullCandidates = candidates;
}

// 675710 is the *other* arm of 66D750, never reached from 676FD0.
// Separate sampling avoids charging a strike to an acquisition. Keep the
// stock 5CB830 query, shared draw and event submission on the roster thread.
static void SampleAction(U node) {
    const auto start = Qpc();
    const U a = D(node + 4), action = D(a + 0x444);
    ++commit[KNTWR_COMMIT_action_samples];
    if (!action) Byte(node + 0x71) = 0;
    else if (!Byte(node + 0x72)) {
        const U desc = D(action + 4);
        const float now = g::Mul(g::UnsignedFloat(D(a + 0x1c0)), g::Load<float>(nodeDelta + 0x131a7b0));
        if (_mm_comige_ss(_mm_set_ss(now), _mm_set_ss(g::Load<float>(desc, 0x6c)))) {
            const float x = g::Load<float>(desc, 0x9c), z = g::Load<float>(desc, 0xa4);
            const float len2 = g::Add(g::Mul(z,z), g::Mul(x,x));
            float nx = 0, nz = 1;
            if (g::Above(len2, 0.f)) {
                const float inv = _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(1.f), _mm_sqrt_ss(_mm_set_ss(len2))));
                nx = g::Mul(x, inv);
                nz = g::Mul(z, inv);
            }
            const auto heading = g::Load<int16_t>(a, 0x64);
            const float angle = g::Mul(float(heading == INT16_MIN ? 32768 : heading), g::Load<float>(nodeDelta + 0x1325c60));
            float sine, cosine;
            __asm {
                fld angle
                fsincos
                fstp cosine
                fstp sine
            }
            const float reach = g::Load<float>(nodeDelta + 0x1325d20);
            const float dx = g::Add(g::Mul(nx, cosine), g::Mul(nz, sine));
            const float dz = g::Sub(g::Mul(nz, cosine), g::Mul(nx, sine));
            const U receiver = reinterpret_cast<U(__thiscall*)(U)>(D(D(a) + 0x98))(a);
            const float height = g::Mul(g::Add(g::Mul(dz,dz), g::Mul(dx,dx)), g::Load<float>(nodeDelta + 0x1325d48));
            const float point[]{g::Mul(dx,reach), _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(height))), g::Mul(dz,reach)};
            const auto query = Qpc();
            reinterpret_cast<void(__thiscall*)(U,const float*,float,float,float)>(nodeDelta + 0x5cb830)(
                receiver, point, 3.f, 1.5f, .2f);
            const auto end = Qpc();
            Byte(node + 0x72) = 1;
            ++commit[KNTWR_COMMIT_strike_samples];
            commit[KNTWR_COMMIT_action_prefix_us] += query - start;
            commit[KNTWR_COMMIT_strike_us] += end - query;
            commit[KNTWR_COMMIT_action_rest_us] += Qpc() - end;
            return;
        }
    }
    commit[KNTWR_COMMIT_action_prefix_us] += Qpc() - start;
}

void __fastcall CombatStep(U node) {
    if (Byte(node + 0x71)) {
        if (phaseC && !(actionSequence++ & 15)) return SampleAction(node);
        return reinterpret_cast<Step>(nodeDelta + 0x675710)(node);
    }
    const auto original = reinterpret_cast<Step>(nodeBody);
    if (!phaseC) return original(node);
    const Search* prepared = pending;
    pending = nullptr;
    const bool reduce = !(nodeFlags & KNTWR_NO_SOLDIER_NODE);
    const bool measure = (nodeFlags & KNTWR_SOLDIER_NODE_PHASES) && !(nodeSequence++ & 15);
    if ((!reduce && !measure) || !stageGuards.combat || D(nodeDelta + 0x14525c4)) {
        ++commit[!reduce && !measure ? KNTWR_COMMIT_disabled : KNTWR_COMMIT_scratch];
        ++workerTotals.fallbacks;
        ++nodeTotals.fallbacks;
        return original(node);
    }
    const auto entered = outerStart ? Qpc() : 0;
    const U reason = prepared ? ConsumeSearch(*prepared, node, measure) : pendingReason;
    if (reason == KNTWR_COMMIT_COUNT) {
        if (entered) {
            ++commit[KNTWR_COMMIT_step_samples];
            commit[KNTWR_COMMIT_before_node_us] += entered - outerStart;
            outerEnd = Qpc();
        }
        ++workerTotals.uses;
        ++nodeTotals.uses;
        return;
    }
    ++commit[reason];
    ++workerTotals.fallbacks;
    if (reduce) {
        ++nodeTotals.uses;
        if (measure) Nearest<true,true>(node);
        else Nearest<true,false>(node);
    } else {
        ++nodeTotals.fallbacks;
        Nearest<false,true>(node);
    }
}

// The tracker still clears, assigns and updates all reference counts on
// the owner. Only the 553590 roster walk uses the stage-entry geometry.
static bool UseRoster(U list, U actor, U target) {
    const auto& r = resolving->roster;
    if (r.unit != target || resolving->actor != actor || D(target + 0x2cc) != r.count ||
        D(target + 0x2d0) != r.members || D(r.members + 4*(r.count-1)) != r.last ||
        (Byte(actor + 0xb4) == 1 ? D(actor + 0x504) : D(actor + 0x10) || D(actor + 0x18))) return false;
    const U delta = nodeDelta;
    if (!stageGuards.roster || !D(delta + 0x1450ce8) || D(delta + 0x1450cec)) return false;
    if (r.best && (D(r.members + 4*r.index) != r.best || D(r.best + 0x2c) != r.serial ||
        reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(r.best) != 1 ||
        reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x679700)(r.best, actor) != 1)) return false;
    const U bounds = RosterBounds(list, target, delta);
    if (r.bounds ? bounds != r.bounds : !bounds || (r.best && !(bounds & AdmittingBounds(r.distance)))) return false;
    // 553449 observes attachment state before scanning. Preserve the
    // terrain query here; rejected cases above haven't touched scratch.
    U point[5];
    reinterpret_cast<void(__thiscall*)(U,U*)>(delta + 0x659480)(actor, point);
    D(D(delta + 0x1450cf0)) = r.last;
    commit[KNTWR_COMMIT_roster_members] += r.count;
    return true;
}

U __fastcall NodeSearch(U list, U, U actor, U target) {
    const auto search = reinterpret_cast<U(__thiscall*)(U,U,U)>(searchEntry);
    if (!resolving && !samplingNode) return search(list, actor, target);
    const U before = samplingNode && cullCandidates ? *cullCandidates : 0;
    const auto start = samplingNode || timeRoster ? Qpc() : 0;
    const bool use = resolving && UseRoster(list, actor, target);
    const U result = use ? resolving->roster.best : search(list, actor, target);
    const auto elapsed = start ? Qpc() - start : 0;
    ++commit[use ? KNTWR_COMMIT_roster_uses : KNTWR_COMMIT_roster_fallbacks];
    if (timeRoster) {
        ++commit[KNTWR_COMMIT_roster_samples];
        commit[KNTWR_COMMIT_roster_us] += elapsed;
    }
    if (!samplingNode) return result;
    uint64_t visits = 0;
    if (use) visits = resolving->roster.count;
    else if (cullCandidates) visits = *cullCandidates - before;
    else {
        for (U i = 0; i < D(list + 12); ++i) {
            const U kind = D(D(list + 16) + 16*i + 4);
            if (kind && kind != 4) visits += D(target + 0x2cc);
        }
    }
    nodeTotals.parts[KNTWR_NODE_roster].Add(elapsed, visits);
    return result;
}

void NodeSnapshot(volatile U* words) {
    AcquireSRWLockShared(&lock);
    const auto put = [&](uint64_t value) { *words++ = U(value); *words++ = U(value >> 32); };
    put(publishedNode.uses);
    put(publishedNode.fallbacks);
    for (const auto& part : publishedNode.parts) { put(part.samples); put(part.ticks); put(part.items); }
    ReleaseSRWLockShared(&lock);
}

void Run(U manager, U delta, U pool, bool probe) {
    const auto stockLoop = reinterpret_cast<Step>(delta + 0x585d10);
    if (running) {
        stockLoop(manager);
        return;
    }
    running = true;
    const Mode mode = probe && !(nextStage++ & 1) ? Stock : TwoPhase;
    ++stageId;
    ModeTotals row{};
    Linked stats{};
    Samples samples{};
    const auto start = Qpc();
    if (mode == Stock) {
        stockLoop(manager);
        row.stage = Qpc() - start;
    } else {
        stageGuards = CaptureGuards(delta);
        stageMelee = {};
        work = {};
        stageRows = {};
        std::memset(stageBurst, 0, sizeof(stageBurst));
        std::memset(stageBatch, 0, sizeof(stageBatch));
        std::memset(stageCompact, 0, sizeof(stageCompact));
        std::memset(stagePaths, 0, sizeof(stagePaths));
        ++stageBatch[KNTWR_BATCH_stages];
        Walk(manager, delta, pool, row, samples, stats, start);
    }
    running = false;
    AcquireSRWLockExclusive(&lock);
    publishedNode = nodeTotals;
    publishedWorkers = workerTotals;
    publishedAfter = afterSearch;
    std::memcpy(publishedCommit, commit, sizeof(commit));
    auto& m = modes[mode];
    ++m.stages;
    m.stage += row.stage;
    m.admitted += row.admitted;
    m.phaseA += row.phaseA;
    m.duplicateCheck += row.duplicateCheck;
    m.phaseB += row.phaseB;
    m.phaseC += row.phaseC;
    if (mode == TwoPhase) {
        const bool slow = row.phaseC > heavyThreshold;
        const auto alone = [](const Participants& p) { return p.count == 1 && p.ids[0] == GetCurrentThreadId(); };
        stageBurst[KNTWR_BURST_a_no_helpers] = alone(work.a);
        stageBurst[KNTWR_BURST_b_no_helpers] = alone(work.b);
        stageBurst[KNTWR_BURST_effects_no_helpers] = alone(work.effects);
        RecordWindow(row);
        auto rowCounts=std::bit_cast<std::array<U,8>>(rowTotals);
        const auto rowDelta=std::bit_cast<decltype(rowCounts)>(stageRows);
        for (U i=0;i<rowCounts.size();++i) rowCounts[i]+=rowDelta[i];
        rowTotals=std::bit_cast<RowWork>(rowCounts);
        RecordWorst(row);
        for (U j = 0; j < KNTWR_BURST_COUNT; ++j) {
            auto& total = burstTotals[slow][j];
            if (j != KNTWR_BURST_largest_unit) total += stageBurst[j];
            else if (stageBurst[j] > total) total = stageBurst[j];
        }
        linkTotals[(soldierFlags & KNTWR_NO_SOLDIER_LINKS) != 0] += work.links;
        MergePaths(pathTotals[slow], stagePaths);
        const auto fields = std::bit_cast<std::array<U, std::size(meleeTotals)>>(stageMelee);
        for (U j = 0; j < fields.size(); ++j) meleeTotals[j] += fields[j];
        for (U i = 0; i < KNTWR_BATCH_COUNT; ++i) totals[slow][i] += stageBatch[i];
        for (U i = 0; i < KNTWR_COMPACT_COUNT; ++i) if (stageCompact[i]) {
            if (IsTable(i)) compactTotals[i] = stageCompact[i];
            else compactTotals[i] += stageCompact[i];
        }
        for (U j = 0; j < KNTWR_LINKED_COUNT; ++j) {
            linked[0][j] += stats[j];
            if (slow) linked[1][j] += stats[j];
            linked[2][j] = stats[j];
        }
        if (slow) {
            ++heavy.stages;
            heavy.admitted += row.admitted;
            heavy.phaseC += row.phaseC;
        }
        auto& serial = slow ? heavy.serial : heavy.lightSerial;
        U counts[KNTWR_TAIL_REASON_COUNT]{};
        for (const auto& chunk : byChunk)
            for (U j = 0; j < KNTWR_TAIL_REASON_COUNT; ++j) counts[j] += chunk.counts[j];
        for (U j = 0; j < KNTWR_TAIL_REASON_COUNT; ++j) {
            rejected[j] += counts[j];
            if (slow) heavy.rejected[j] += counts[j];
            serial[j].count += samples[j].count;
            serial[j].ticks += samples[j].ticks;
        }
    }
    ReleaseSRWLockExclusive(&lock);
}

void Reset() {
    AcquireSRWLockExclusive(&lock);
    std::memset(modes, 0, sizeof(modes));
    rowTotals = {};
    linkTotals[0] = linkTotals[1] = 0;
    std::memset(rejected, 0, sizeof(rejected));
    heavy = {};
    std::memset(totals, 0, sizeof(totals));
    std::memset(compactTotals, 0, sizeof(compactTotals));
    std::memset(meleeTotals, 0, sizeof(meleeTotals));
    std::memset(pathTotals, 0, sizeof(pathTotals));
    std::memset(worst, 0, sizeof(worst));
    std::memset(windows, 0, sizeof(windows));
    std::memset(orderedTotals, 0, sizeof(orderedTotals));
    std::memset(recovery, 0, sizeof(recovery));
    std::memset(gateTotals, 0, sizeof(gateTotals));
    std::memset(detailTotals,0,sizeof(detailTotals));
    selectedCount=requestedCount=0;
    wchar_t ticks[11*KNTWR_SOLDIER_SELECTED_ROWS];
    const DWORD len=GetEnvironmentVariableW(L"KNTWR_SOLDIER_TICKS",ticks,std::size(ticks));
    if (len && len<std::size(ticks)) {
        wchar_t* p=ticks;
        while (*p && requestedCount<std::size(requestedTicks)) {
            wchar_t* end;
            requestedTicks[requestedCount++]=wcstoul(p,&end,10);
            if (*end!=L',') break;
            p=end+1;
        }
    }
    wchar_t timing[2];
    orderedTiming = GetEnvironmentVariableW(L"KNTWR_SOLDIER_ORDERED",timing,2) == 1 && timing[0] == L'1';
    disabled = GetEnvironmentVariableW(L"KNTWR_SOLDIER_DISABLE",timing,2)==1 ? wcstoul(timing,nullptr,16) : 0;
    std::memset(burstTotals, 0, sizeof(burstTotals));
    nodeTotals = publishedNode = {};
    workerTotals = publishedWorkers = {};
    afterSearch = publishedAfter = {};
    std::memset(linked, 0, sizeof(linked));
    lastLinked.clear();
    stageId = afterSequence = linkedSequence = actionSequence = classSequence = 0;
    std::memset(commit, 0, sizeof(commit));
    std::memset(publishedCommit, 0, sizeof(publishedCommit));
    certified.clear();
    nodeSequence = 0;
    LARGE_INTEGER hz;
    QueryPerformanceFrequency(&hz);
    frequency = hz.QuadPart;
    heavyThreshold = frequency / 25;
    nextStage = 0;
    ReleaseSRWLockExclusive(&lock);
}
void Snapshot(volatile U* words, volatile U* heavyWords, volatile U* watcherWords, volatile U* batchWords,
              volatile U* compactWords, volatile U* meleeWords, volatile U* pathWords, volatile U* burstWords,
              volatile U* windowWords, volatile U* orderedWords, volatile U* recoveryWords, volatile U* gateWords,
              volatile U* detailWords, volatile U* rowWords, volatile U* linkWords) {
    AcquireSRWLockShared(&lock);
    const auto write64 = [&](uint64_t value) {
        *words++ = static_cast<U>(value);
        *words++ = static_cast<U>(value >> 32);
    };
    for (const auto& m : modes) {
        write64(m.stages); write64(m.stage); write64(m.admitted);
        write64(m.phaseA); write64(m.duplicateCheck); write64(m.phaseB); write64(m.phaseC);
    }
    for (U i = 0; i < KNTWR_SOLDIER_TAIL_BASE_REASONS; ++i) write64(rejected[i]);
    words = heavyWords;
    write64(heavy.stages); write64(heavy.admitted); write64(heavy.phaseC);
    for (U i = KNTWR_SOLDIER_TAIL_BASE_REASONS; i < KNTWR_SOLDIER_HEAVY_REASONS; ++i) write64(rejected[i]);
    for (U i = 0; i < KNTWR_SOLDIER_HEAVY_REASONS; ++i) write64(heavy.rejected[i]);
    const auto sample = [&](const Sample& s) { write64(s.count); write64(s.ticks); };
    for (U i = 0; i < KNTWR_SOLDIER_HEAVY_REASONS; ++i) sample(heavy.serial[i]);
    for (U i = 0; i < KNTWR_SOLDIER_HEAVY_REASONS; ++i) sample(heavy.lightSerial[i]);
    words = watcherWords;
    for (U i = KNTWR_SOLDIER_HEAVY_REASONS; i < KNTWR_TAIL_REASON_COUNT; ++i) {
        write64(rejected[i]); write64(heavy.rejected[i]);
        sample(heavy.serial[i]); sample(heavy.lightSerial[i]);
    }
    write64(publishedWorkers.uses); write64(publishedWorkers.fallbacks);
    write64(publishedWorkers.hits); write64(publishedWorkers.rebuilds);
    for (const auto& row : linked) for (auto value : row) write64(value);
    write64(publishedAfter.uses); write64(publishedAfter.fallbacks);
    for (const auto& part : publishedAfter.parts) {
        write64(part.samples); write64(part.ticks); write64(part.items);
    }
    for (auto value : publishedCommit) write64(value);
    words = batchWords;
    for (const auto& row : totals) for (auto value : row) write64(value);
    words = compactWords;
    for (auto value : compactTotals) write64(value);
    words = meleeWords;
    for (auto value : meleeTotals) write64(value);
    words = pathWords;
    for (const auto& row : pathTotals) for (auto value : row) write64(value);
    words = burstWords;
    for (const auto& row : burstTotals) for (auto value : row) write64(value);
    for (const auto& row : worst) for (U value : row.data) *words++ = value;
    words = windowWords;
    for (const auto& row : windows) for (auto value : row) write64(value);
    words = orderedWords;
    for (const auto& row : orderedTotals) for (const auto& part : row) {
        write64(part.count);
        write64(part.ticks ? part.ticks * 1000000 / frequency : 0);
    }
    static_assert(sizeof(recovery) == sizeof(U)*KNTWR_SOLDIER_RECOVERY_WORDS);
    for (const auto& row : recovery) {
        *recoveryWords++ = row.lostUses;
        *recoveryWords++ = row.lostFallbacks;
        *recoveryWords++ = row.releaseUses;
        *recoveryWords++ = row.releaseFallbacks;
    }
    words = gateWords;
    for (const auto& row : gateTotals) for (const auto& part : row) {
        write64(part.count);
        write64(part.ticks ? part.ticks * 1000000 / frequency : 0);
    }
    words=detailWords;
    for (const auto& row : detailTotals) for (const auto& part : row) {
        write64(part.count);
        write64(part.ticks ? part.ticks * 1000000 / frequency : 0);
    }
    for (U i=0;i<selectedCount;++i) for (U value : selected[i]) *words++=value;
    if (selectedCount<KNTWR_SOLDIER_SELECTED_ROWS) words[KNTWR_WORST_ordinal]=0;
    for (U v : std::bit_cast<std::array<U,KNTWR_SOLDIER_ROW_WORDS>>(rowTotals)) *rowWords++=v;
    words = linkWords;
    for (const auto count : linkTotals) write64(count);
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_soldier_tail
