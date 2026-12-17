#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "native_soldier_tail.h"
#include "native_brain_hot_helpers.h"
#include "native_move_guard.h"
#include "../collision/native_query_identity.h"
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
namespace g = kntwr_brain_hot_helpers::guard;
using Step = void(__thiscall*)(U);
static_assert(sizeof(void*) == 4);
constexpr U Chunk = 256;
enum Mode : U { Stock, TwoPhase };
struct ModeTotals { uint64_t stages, stage, admitted, phaseA, duplicateCheck, phaseB, phaseC; };
static_assert(sizeof(ModeTotals) == KNTWR_SOLDIER_TAIL_MODE_WORDS * sizeof(U));
SRWLOCK lock = SRWLOCK_INIT;
ModeTotals modes[2];
namespace guard = kntwr_move_guard;
static_assert(KNTWR_TAIL_watcher_begin_1348ea4 == KNTWR_SOLDIER_TAIL_BASE_REASONS);
struct Visit {
    U cell, link, serial, other, identity;
};
struct Search {
    U actor, identity, unit, mode, elapsed, route, team, mask, grid, first, end, contacts, best;
    float distance;
    bool full;
    U checks;
    uint64_t gridTicks, expansionTicks, reachTicks;
};
struct Begin {
    U watcher, unit, order, radius, scale, heading, request[16];
};
struct Mark { U stage, serial, watcher; };
std::vector<Mark> lastLinked;
using Linked = uint64_t[KNTWR_LINKED_COUNT];
Linked linked[3]; // all, heavy, last
U stageId;
struct WorkerTotals { uint64_t uses, fallbacks, hits, rebuilds; };
WorkerTotals workerTotals, publishedWorkers;
struct alignas(64) ChunkResult {
    U counts[KNTWR_TAIL_REASON_COUNT];
    U releaseCount;
    U candidates, newCount;
    B newSlots[Chunk];
    std::vector<Search> searches;
    std::vector<Begin> begins;
    std::vector<Visit> visits;
    struct Release { U request, overflow; B slot, subjects; } releases[Chunk];
};
static_assert(Chunk <= 256);
std::vector<ChunkResult> byChunk;
uint64_t rejected[KNTWR_TAIL_REASON_COUNT];
struct Sample { uint64_t count, ticks; };
using Samples = Sample[KNTWR_TAIL_REASON_COUNT];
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
inline U& D(U p) { return *reinterpret_cast<U*>(p); }
inline B& Byte(U p) { return *reinterpret_cast<B*>(p); }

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
static_assert(sizeof(linked) + sizeof(AfterSearch) ==
              (KNTWR_SOLDIER_WATCHER_WORDS - KNTWR_SOLDIER_LINKED_BASE) * sizeof(U));
U afterSequence;
U nodeDelta, nodeBody, nodeContinue, nodeFlags, nodeSequence, searchEntry, queryEntry;
const volatile U* cullCandidates;
volatile LONG* queryDepth;
bool phaseC, samplingNode;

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

// 6497D0 -> 649560. Claim the same whole-query lease as the capacity
// clone, but resolve the full-serial bank once, not once per cell link.
// Native callbacks, low-word dirty list and clear delimit its lifetime.
bool Grid(U a, U neighbors, U arc, int epoch) {
    const U delta = nodeDelta;
    if (queryEntry != delta + 0x6497d0 || g::Load<int>(delta + 0x14dec9c) > epoch ||
        g::Load<int>(delta + 0x14dec74) > epoch) return false;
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
    if (D(table + 0xec) != delta + 0x462cb0 || D(table + 0xe8) != delta + 0x462cb0 ||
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

bool PrepareSearch(U a, bool full, ChunkResult& out) {
    const U delta = nodeDelta;
    if (Byte(a + 0x29d) || Byte(a + 0x2c4) != 1 || Byte(a + 0x234) || !Byte(a + 0x23c) ||
        D(a + 0x230) != a || Byte(a + 0xec) != 1 || D(D(a) + 0xf0) != delta + 0x462cb0) return false;
    const bool measure = nodeFlags & KNTWR_SOLDIER_NODE_PHASES;
    const auto start = measure ? Qpc() : 0;
    Search s{};
    s.actor = a;
    s.identity = D(a + 0x2c);
    s.unit = D(a + 0x1f0);
    s.mode = D(a + 0x248);
    s.elapsed = D(a + 0x238);
    s.route = D(a + 0x390);
    s.team = D(a + 0x44);
    s.mask = Byte(a + 0x34) & 3;
    s.full = full;
    s.first = U(out.visits.size());
    if (s.mask) {
        const U grid = D(D(D(a + 0x28) + 8) + 0xa4);
        s.grid = grid;
        // Bound 64ED10's rectangle before passing a private vector: its
        // capacity branch at 64F06F would allocate and free game storage.
        U coords[64][2], cells[]{0, 64, 0, reinterpret_cast<U>(coords)};
        const float scale = g::Load<float>(grid, 0x24);
        const U bias = D(grid + 0x10), limit = D(grid + 0x14);
        if (limit == UINT32_MAX) return false;
        const auto width = [&](float x) {
            const U lo = g::Cell(g::Mul(g::Sub(x, 3.f), scale), bias, limit);
            const U hi = g::Cell(g::Mul(g::Add(x, 3.f), scale), bias, limit);
            return lo > hi ? 0u : hi - lo + 1;
        };
        if (uint64_t(width(g::Load<float>(a, 0x48))) * width(g::Load<float>(a, 0x50)) > 64) return false;
        const U pos[]{D(a + 0x48), D(a + 0x50)};
        using Sector = void(__thiscall*)(U,const U*,float,U,U,U);
        reinterpret_cast<Sector>(delta + 0x64ed10)(grid, pos, 3.f, g::Load<uint16_t>(a, 0x64),
            g::Load<uint16_t>(delta + 0x14d0840), reinterpret_cast<U>(cells));
        B seen[256]{};
        for (U i = 0; i < cells[2]; ++i) {
            const U cell = coords[i][0] + (coords[i][1] << (D(grid + 8) & 31));
            for (U link = D(D(grid) + 4*cell); link; link = D(link + 0x14)) {
                if (D(link) != 8) continue;
                const U serial = D(link + 4) & (full ? UINT32_MAX : 0xffffu);
                B slot = B(serial ^ (serial >> 8) ^ (serial >> 16));
                while (seen[slot] && out.visits[s.first + seen[slot] - 1].serial != serial) ++slot;
                if (seen[slot]) continue;
                if (out.visits.size() - s.first >= 128) return false;
                out.visits.push_back({cell, link, serial, 0, 0});
                seen[slot] = B(out.visits.size() - s.first);
                const U other = D(link + 12);
                if (other == a || Byte(other + 0xec) != 1) continue;
                const U mask = s.team == D(other + 0x44) ? 1 : 2;
                if (!(s.mask & Byte(other + 0x34) & mask)) continue;
                const float dy = g::Sub(g::Load<float>(a, 0x4c), g::Load<float>(other, 0x4c));
                if (!g::Above(g::Load<float>(g::Above(0.f, dy) ? a : other, 0x54), std::fabs(dy))) continue;
                // 62A230 appends self. An opaque or multi-member provider
                // must expand into the native vector on the owner instead.
                if (D(D(other) + 0x48) != delta + 0x62a230 || D(D(other) + 0xb4) != delta + 0x62a230) return false;
                auto& v = out.visits.back();
                v.other = other;
                v.identity = D(other + 0x2c);
                ++s.contacts;
            }
        }
    }
    const auto queried = measure ? Qpc() : 0;
    s.end = U(out.visits.size());
    for (U i = s.first; i < s.end; ++i) {
        const U c = out.visits[i].other;
        if (!c || D(c + 0x44) == s.team) continue;
        const float distance = Distance2(c, a);
        if (s.best && !g::Above(s.distance, distance)) continue;
        if (!PureCandidate(a, c, delta)) return false;
        if (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(c) != 1) continue;
        const auto before = measure ? Qpc() : 0;
        const B valid = reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x679700)(c, a);
        if (measure) { s.reachTicks += Qpc() - before; ++s.checks; }
        if (valid == 1) {
            s.best = c;
            s.distance = distance;
        }
    }
    if (measure) {
        s.gridTicks = queried - start;
        s.expansionTicks = Qpc() - queried - s.reachTicks;
    }
    out.searches.push_back(s);
    return true;
}

// 52EDB9/E2: most neighboring men have already been visited by this
// unit. Avoid entering the capacity clone for those no-op calls. Never
// infer a full-serial hit from the native low bit alone.
struct Tracker {
    U bitmap = 0;
    kntwr_query_identity::Bank* bank = nullptr;
    void Apply(U a, U other, bool full) {
        const U owner = D(a + 0x388);
        if (!owner || !D(other + 0x1f0)) return;
        const U bits = owner + 0x74c + 0x20, serial = D(other + 0x2c);
        if (D(bits + 4*(uint16_t(serial) >> 5)) & (1u << (serial & 31))) {
            if (!full) return;
            if (bitmap != bits) {
                bitmap = bits;
                bank = &kntwr_query_identity::OwnerBank(reinterpret_cast<const U*>(bits));
            }
            if (kntwr_query_identity::Seen(*bank, serial, false)) return;
        }
        Contact(a, other, nodeDelta);
    }
};

const Search* pending;
const Visit* pendingVisits;

bool ConsumeSearch(const Search& s, U node, int epoch, bool measure) {
    const bool split = !(afterSequence & 15);
    const bool timed = measure || split;
    const auto entered = split ? Qpc() : 0;
    const U delta = nodeDelta, a = s.actor, neighbors = delta + 0x14525a4, scratch = delta + 0x14525b8;
    const U bitmap = delta + 0x14dcc60;
    // Positions, heading and reach intentionally come from stage entry.
    // Confirm identity and the acquisition arm again at the actual +08 call.
    if (node != a + 0x22c || D(node) != delta + 0x1333e3c || D(node + 4) != a ||
        D(a + 0x2c) != s.identity || Byte(a + 0xec) != 1 || Byte(a + 0x29d) || Byte(a + 0x234) ||
        Byte(a + 0x2c4) != 1 || !Byte(a + 0x23c) || D(a + 0x1f0) != s.unit ||
        D(a + 0x248) != s.mode || D(a + 0x238) != s.elapsed || D(a + 0x390) != s.route ||
        D(a + 0x44) != s.team || (Byte(a + 0x34) & 3u) != s.mask || D(neighbors + 12) ||
        s.contacts > D(neighbors + 8) || (s.contacts && !D(scratch + 8))) return false;
    if (s.mask && (g::Load<int>(delta + 0x14dec9c) > epoch || g::Load<int>(delta + 0x14dec74) > epoch ||
        D(bitmap + 0x200c) || D(delta + 0x14dec94) || D(D(D(a + 0x28) + 8) + 0xa4) != s.grid ||
        s.full != kntwr_query_identity::FullSerials())) return false;
    // Reacquire through the live cell before dereferencing any saved actor:
    // earlier stock callbacks can unlink or replace an object.
    U link = 0, cell = UINT32_MAX;
    for (U i = s.first; i < s.end; ++i) {
        const auto& v = pendingVisits[i];
        if (!v.other) continue;
        if (v.cell != cell) {
            cell = v.cell;
            link = D(D(s.grid) + 4*cell);
        }
        while (link && link != v.link) link = D(link + 0x14);
        if (!link || D(link) != 8 || D(link + 12) != v.other || (D(link + 4) & (s.full ? UINT32_MAX : 0xffffu)) != v.serial ||
            D(v.other + 0x2c) != v.identity || Byte(v.other + 0xec) != 1) return false;
        link = D(link + 0x14);
    }
    const auto start = timed ? Qpc() : 0;
    // 63E2E0 -> 67A790 uses the shared polygon scratch at 14D0A6C.
    // The nearest reachable candidate wins iff it passes this last test.
    if (s.best && (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x679750)(s.best) != 1 ||
        reinterpret_cast<B(__thiscall*)(U,U)>(delta + 0x63e2e0)(a, s.best) != 1)) return false;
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
        marked = split ? Qpc() : 0;
        Tracker own, reverse;
        U previousOwner = 0, n = 0;
        auto* list = reinterpret_cast<U*>(D(neighbors + 16));
        for (U i = s.first; i < s.end; ++i) {
            const U other = pendingVisits[i].other;
            if (!other) continue;
            list[n++] = other;
            own.Apply(a, other, s.full);
            // 52EDE2 tests the same actor against this unit's tracker;
            // 52EE05 marks it even when no pair is emitted.
            const U owner = D(other + 0x388);
            if (owner != previousOwner) {
                reverse.Apply(other, a, s.full);
                previousOwner = owner;
            }
        }
        D(neighbors + 12) = n;
        if (n) D(D(scratch + 16)) = list[n-1];
        _InterlockedDecrement(queryDepth);
    }
    const auto selected = timed ? Qpc() : 0;
    const auto rosterStart = nodeTotals.parts[KNTWR_NODE_roster].ticks;
    samplingNode = measure;
    FinishCombat(node, s.best);
    samplingNode = false;
    const auto finished = timed ? Qpc() : 0;
    if (split) {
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
    return true;
}

template<bool reduce, bool measure>
void Nearest(U node, int epoch) {
    const U delta = nodeDelta, a = D(node + 4);
    const U neighbors = delta + 0x14525a4, scratch = delta + 0x14525b8;
    const auto start = measure ? Qpc() : 0;
    RememberDestination(node, a, delta);
    const U arc = g::Load<uint16_t>(delta + 0x14d0840);
    if (!reduce || !Grid(a, neighbors, arc, epoch))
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

// SplitCandidate proves the quiet 66CE00 -> 658C50 branch. 63C440,
// 62DFF0 and 6718F0 have no effects. The watcher can only observe this
// receiver's move node. Its slot +0C returns zero, so only the direct
// (no watcher) arm runs 66B080. Both arms step an already begun node.
void DecideAndFinish(U a, U delta) {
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
    reinterpret_cast<Step>(delta + 0x819310)(a + 0x22c);
    ++D(a + 0x238);
    reinterpret_cast<Step>(delta + 0x663730)(a);
    reinterpret_cast<Step>(delta + 0x659600)(a);

    // 658FA1 has no action. Order 0..5 and stance 0..1 give activity
    // 0..2,5..C,17h or 18h: neither engaged nor label D is possible.
    // 805880 and +22C.vt18 are false. 55C2E0 is absent or queue-empty.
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
    bool cache, search, full;
};
enum : B { Refused, Conflict, Quiet, Native, Idle, StopWithReleases };

bool SoldierEntry(U entry) {
    return entry == 0x66ce00 || entry == 0x6f50f0 || entry == 0x602eb0 || entry == 0x5fceb0;
}

// Redirect only the lifetime of the idle node's +08 call. The outer step,
// including stop/begin, motion and timers, still sees the real world.
struct IdleDispatch {
    U slots[13]; // 133405C .. 133408C
    U original, seed;
    bool owner;
};
void __fastcall PrivateIdle(U node) {
    const auto& dispatch = *reinterpret_cast<const IdleDispatch*>(D(node));
    D(node) = dispatch.original;
    const U a = D(node + 4);
    const U root = D(a + 0x28), nodeRoot = D(node + 0x14), weightsRoot = D(a + 0x45c);
    // 66DD10 and 6631A0 only use these roots for the mode (+B0) and
    // random word. 80E028 and the transition picker 817BD6 must share
    // the same word as the three calls to 5FC070, in native draw order.
    U model[0xb4/4], local[3];
    model[0x50/4] = dispatch.seed;
    model[0xb0/4] = D(D(root + 8) + 0xb0);
    local[2] = reinterpret_cast<U>(model);
    D(node + 0x14) = D(a + 0x45c) = reinterpret_cast<U>(local);
    // Only the fallback can pass the changed-order check at 663217.
    if (dispatch.owner) D(a + 0x28) = reinterpret_cast<U>(local);
    reinterpret_cast<Step>(D(dispatch.original + 8))(node);
    if (dispatch.owner) D(a + 0x28) = root;
    D(a + 0x45c) = weightsRoot;
    D(node + 0x14) = nodeRoot;
}

void StepIdle(U a, U serial, const Streams& streams, Step step, IdleDispatch& dispatch, bool owner) {
    if (!dispatch.original) {
        dispatch.original = D(a + 0x22c);
        std::memcpy(dispatch.slots, reinterpret_cast<const void*>(dispatch.original), sizeof(dispatch.slots));
        dispatch.slots[2] = reinterpret_cast<U>(&PrivateIdle);
        dispatch.owner = owner;
    }
    dispatch.seed = guard::IdleSeed(streams.seed, streams.tick, serial);
    D(a + 0x22c) = reinterpret_cast<U>(&dispatch);
    step(a);
    // An owner-side watcher may replace the node or bypass it entirely.
    if (D(a + 0x22c) == reinterpret_cast<U>(&dispatch)) D(a + 0x22c) = dispatch.original;
}

U ProjectionHeading(U a) {
    return Byte(a + 0x31d) ? uint16_t(g::Load<uint16_t>(a, 0x5cc) + g::Load<uint16_t>(a, 0x64)) : UINT32_MAX;
}

// 66AD00 -> 7FD070. The first cell of 6498B0's 2x2 walk is also
// 67A790's first candidate. Only take an unframed, walkable polygon
// containing BOTH points: the native queue then drains in one pop.
bool Project(U a, U delta, U model, U unit, U heading, U* output) {
    // Leave first-use initialization and nonempty native scratch alone.
    if (!D(delta + 0x15adb74) || D(delta + 0x15adb7c) || !D(delta + 0x15afb94) || D(delta + 0x15afb98) ||
        !D(delta + 0x14d0a70)) return false;
    const U root = D(a + 0x28), owner = D(root + 0x2804c);
    if (D(unit + 0x14) != root || !owner || !D(owner + 0x10) || !D(D(owner + 0x10) + 0x6bc) ||
        D(a + 0x300) || D(a + 0x304)) return false;
    const U grid = D(model + 0xb8);
    const float x = g::Load<float>(a, 0x2f4), z = g::Load<float>(a, 0x2fc);
    if (!grid || D(D(grid + 0x38) + 8) != model ||
        !(x >= g::Load<float>(model, 0x74) && x <= g::Load<float>(model, 0x7c) &&
          z >= g::Load<float>(model, 0x78) && z <= g::Load<float>(model, 0x80))) return false;
    const auto cell = [grid](float value) {
        return g::Cell(g::Mul(value, g::Load<float>(grid, 0x24)), D(grid + 0x10), D(grid + 0x14));
    };
    const U ix = cell(x), iz = cell(z);
    if (ix >= D(grid + 12) || iz >= D(grid + 12)) return false;
    const U id = g::Load<uint16_t>(D(grid), 8*(ix + (iz << (D(grid + 8) & 31))) + 4);
    if (id >= 0xfffe) return false;
    const U polygon = D(D(D(grid + 0x3c) + 0x50) + 4*id);
    if (D(polygon + 0x18) == 1 || D(polygon + 0x24)) return false;
    const U getter = D(D(polygon + 12)) - delta;
    if (getter != 0x447880 && (getter != 0x7ff170 || Byte(polygon + 0x10) != 1)) return false;
    const float radius = reinterpret_cast<float(__thiscall*)(U)>(delta + 0x57e1f0)(unit);
    const float offset = g::Mul(radius, g::Load<float>(a, 0x5d0));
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

// Recheck the branch before publishing anything. The old node destructor
// 623A70 and the pre-begin hook only touch this soldier on this arm.
bool MoveBegin(U a, U delta) {
    const auto speed2 = [a](U offset) {
        const float v = g::Mul(g::Load<float>(a, offset), g::Load<float>(a, 0x6c));
        return g::Mul(v, v);
    };
    return D(a) == delta + 0x1333714 && Byte(a + 0xec) == 1 && !g::Load<uint16_t>(a, 0xb4) &&
        !D(a + 0x628) && !D(a + 0x1ec) && !D(a + 0x18) && !D(a + 0x10) && !D(a + 0x224) &&
        !Byte(a + 0x5c0) && !(Byte(a + 0x5ab) == 1 && !Byte(a + 0x534)) &&
        Byte(a + 0x35b) == 1 && !Byte(a + 0x35c) && !Byte(a + 0x2e4) &&
        D(a + 0x2d4) == delta + 0x13493b8 && D(a + 0x2dc) == a + 0x2cc &&
        D(a + 0x2cc) == a && D(a + 0x2e0) == a + 0x228 && D(a + 0x228) == a &&
        (Byte(a + 0x35d) != 1 || D(a + 0x2d0) == a + 0x228) &&
        D(a + 0x22c) == delta + 0x1348b44 && D(a + 0x230) == a && Byte(a + 0x2c4) == 1 &&
        D(a + 0x39c) && !D(a + 0x4e8) && (D(a + 0x1b8) == 0xd ||
        !g::Above(g::Add(speed2(0xc8), speed2(0xcc)), g::Load<float>(delta + 0x1325d20)));
}

bool PrepareBegin(U a, U delta, ChunkResult& out) {
    if (!MoveBegin(a, delta) || !D(a + 0x44)) return false;
    const U unit = D(a + 0x1f0), model = D(D(a + 0x28) + 8);
    const U heading = ProjectionHeading(a);
    const bool adjust = heading != UINT32_MAX;
    U order = D(a + 0x30c);
    if (reinterpret_cast<B(__thiscall*)(U)>(delta + 0x64f8f0)(a)) order = 5;
    else if (adjust) order = reinterpret_cast<U(__thiscall*)(U,U,U)>(delta + 0x66ae10)(a, order, D(a + 0x310));
    // 663217: unchanged order. Neither transition draws nor their effects
    // can be elided on a real change.
    if (order == 10 || order != D(a + 0x1d8)) return false;
    U projected[5];
    const U* point = reinterpret_cast<const U*>(a + 0x2f4);
    if (adjust && unit) {
        if (!Project(a, delta, model, unit, heading, projected)) return false;
        point = projected;
    }
    // 63EFA0: 62A620 -> read-only unit predicates; 659480 -> 5473B0
    // builds the start on unframed terrain. 7EC050 writes only our record.
    auto& b = out.begins.emplace_back();
    b.watcher = D(a + 0x2d8);
    b.unit = unit;
    b.order = order;
    b.radius = D(a + 0x58);
    b.scale = D(a + 0x5d0);
    b.heading = heading;
    reinterpret_cast<U(__thiscall*)(U,U*,const U*,U,U)>(delta + 0x63efa0)(a, b.request, point, 0, 3);
    return true;
}

// 659600's request is a 64-byte stack local. Leave the entire shared
// transaction, including the allocator-result branches, on its native path.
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

bool ConsumeBegin(U a, U delta, const Begin& b) {
    // 6533E0 gives each replacement descriptor a fresh ID. Earlier
    // callbacks can also move this actor without replacing its watcher.
    if (!MoveBegin(a, delta) || D(a + 0x2d8) != b.watcher || D(a + 0x1f0) != b.unit ||
        D(a + 0x1d8) != b.order || D(a + 0x44) != b.request[0] || D(a + 0x58) != b.radius ||
        D(a + 0x48) != b.request[1] || D(a + 0x50) != b.request[3] ||
        ProjectionHeading(a) != b.heading || (b.heading != UINT32_MAX && D(a + 0x5d0) != b.scale)) return false;
    D(a + 0x3c) = 0x10000;
    D(a + 0x34) |= 0x20;
    Byte(a + 0x4b4) = 0;
    Byte(a + 0x619) = 1;
    // 66E7AF or 650DE4 destroys this same embedded move exactly once.
    // 7FF9E0 copies the descriptor verbatim; 8056D0 sees the new node
    // unfinished, so the only watcher writes are the latch and first tick.
    reinterpret_cast<Step>(delta + 0x623a70)(a + 0x22c);
    reinterpret_cast<U(__thiscall*)(U,U,U)>(delta + 0x7e2c80)(a + 0x22c, a + 0x228, a + 0x2f4);
    Byte(a + 0x35c) = 1;
    D(a + 0x2e8) = 1;
    Byte(a + 0x364) = 0;
    D(a + 0x220) = D(a + 0x264);
    reinterpret_cast<Step>(delta + 0x6543b0)(a);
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
    const B labels = reinterpret_cast<B(__thiscall*)(U)>(delta + 0x807490)(a + 0x394);
    Byte(a + 0xef) = D(a + 0x1c4) != 1;
    Submit(a, b.request, labels, delta + 0x6596d5);
    D(a + 0x43c) = 0;
    FinishBegin(a, delta);
    return true;
}

template<bool classify>
void __fastcall Compute(void* context, U chunk) {
    const auto& job = *static_cast<const Job*>(context);
    const U first = chunk * Chunk, end = first + Chunk < job.count ? first + Chunk : job.count;
    const U savedCsr = _mm_getcsr();
    const unsigned short cw = job.cw;
    // The owner claims chunks too. Neither guard arithmetic nor native motion
    // may leak the FP status of a scheduling-dependent subset into phase C.
    unsigned short savedEnv[14];
    __asm {
        lea eax, savedEnv
        fnstenv [eax]
        fldcw cw
    }
    _mm_setcsr(job.csr);
    guard::Stage cache{};
    IdleDispatch dispatch{};
    auto& output = byChunk[chunk];
    if constexpr (classify) {
        std::memset(output.counts, 0, sizeof(output.counts));
        output.releaseCount = 0;
        output.candidates = output.newCount = 0;
        output.searches.clear();
        output.begins.clear();
        output.visits.clear();
    }
    for (U i = first; i < end; ++i) {
        const U a = job.roster[i];
        auto& item = job.items[i];
        if constexpr (classify) {
            job.admitted[i] = Refused;
            if (Byte(a + 0x30) != 1) {
                item.rejection = KNTWR_TAIL_REASON_COUNT;
                continue;
            }
            item.serial = D(a + 0x2c);
            const auto result = guard::SplitCandidate(a, job.delta, cache);
            const bool otherModel = (result.flags & guard::IdleDraw) && D(D(a + 0x28) + 8) != job.streams.model;
            if (otherModel || result.reason != guard::Reason::LocalQuiet) {
                item.rejection = otherModel ? KNTWR_TAIL_node_idle : Group(result, a, job.delta);
                ++output.counts[item.rejection];
                if (item.rejection == KNTWR_TAIL_node_1333e3c) {
                    item.search = 0;
                    if (job.search) {
                        const auto firstVisit = output.visits.size();
                        if (PrepareSearch(a, job.full, output)) item.search = uint16_t(output.searches.size());
                        else output.visits.resize(firstVisit);
                    }
                } else if (item.rejection == KNTWR_TAIL_watcher_begin_13493b8_linked) {
                    item.search = !(nodeFlags & KNTWR_NO_SOLDIER_LINKED_PREFIX) && PrepareBegin(a, job.delta, output)
                        ? uint16_t(output.begins.size()) : 0;
                }
                continue;
            }
            item.timer = result.timer;
            item.actorBytes = ActorBytes(D(a) - job.delta);
            item.timerBytes = item.timer && D(item.timer) == job.delta + 0x132b300 ? 0x3c : 0x40;
            ++output.candidates;
            if (job.cache && !certified[i].Covers(a, item))
                output.newSlots[output.newCount++] = B(i - first);
            job.admitted[i] = result.flags & (guard::DeferSubjects | guard::DeferRequest) ? StopWithReleases :
                              result.flags & guard::IdleDraw ? Idle : result.flags & guard::NativeStep ? Native : Quiet;
        } else if (job.admitted[i] == StopWithReleases) {
            // 8120F0 clears the request; 811970 trims counts, not the
            // pointer storage. Leave the label clear on the worker.
            output.releases[output.releaseCount++] = {D(a + 0x39c), D(a + 0x3c8), B(i - first), B(D(a + 0x3bc))};
            D(a + 0x39c) = D(a + 0x3bc) = D(a + 0x3c8) = 0;
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
        } else if (job.admitted[i] == Idle) {
            StepIdle(a, item.serial, job.streams, reinterpret_cast<Step>(D(D(a) + 0xc)), dispatch, false);
        } else if (job.admitted[i] == Native) {
            reinterpret_cast<Step>(D(D(a) + 0xc))(a);
        } else if (job.admitted[i] == Quiet) {
            // 807490 reads other actors' +88. Only activity D writes it
            // (66D5D9); none of the admitted orders and stances produces D.
            DecideAndFinish(a, job.delta);
            Motion(a, job.delta + 0x654400);
            reinterpret_cast<Step>(job.delta + 0x670f40)(a);
            if (item.timer) reinterpret_cast<Step>(job.delta + 0x602e00)(item.timer);
        }
    }
    _mm_setcsr(savedCsr);
    __asm {
        lea eax, savedEnv
        fldenv [eax]
    }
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
    if (candidates == count && !(nodeFlags & KNTWR_NO_SOLDIER_SPAN_CACHE)) {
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
        break;
    }
    const U chunks = (count + Chunk - 1) / Chunk;
    byChunk.resize(chunks);
    ntw_pool_dispatch(pool, reinterpret_cast<U>(&Compute<true>), chunks, &job);
    const auto classified = Qpc();
    row.admitted = ExcludeOverlaps(job);
    const auto checked = Qpc();
    if (row.admitted) ntw_pool_dispatch(pool, reinterpret_cast<U>(&Compute<false>), chunks, &job);
    const auto computed = Qpc();
    const auto release = reinterpret_cast<void(__thiscall*)(U, U)>(delta + 0x6e8810);
    for (U chunk = 0; chunk < chunks; ++chunk) {
        const auto& output = byChunk[chunk];
        for (U j = 0; j < output.releaseCount; ++j) {
            const auto entry = output.releases[j];
            const U a = job.roster[chunk * Chunk + entry.slot];
            if (entry.request) reinterpret_cast<Step>(delta + 0x811930)(entry.request);
            for (U k = 0; k < entry.subjects; ++k) release(D(a + 0x3ac + 4*k), D(a + 0x398));
            for (U k = 0; k < entry.overflow; ++k) release(D(D(a + 0x3cc) + 4*k), D(a + 0x398));
        }
    }
    if (job.streams.model) D(job.streams.model + 0x50) = guard::NextSeed(job.streams.seed);

    // Reload both live operands after each callback, including a rebased append.
    IdleDispatch dispatch{};
    U serialSteps = 0;
    const auto savedSpans = actors.spans.size();
    phaseC = true;
    for (U i = 0; i < D(manager + 0x260); ++i) {
        const U a = D(D(manager + 0x264) + 4*i);
        if (Byte(a + 0x30) != 1) continue;
        const U serial = D(a + 0x2c);
        if (i < count && job.admitted[i] >= Quiet && job.roster[i] == a && job.items[i].serial == serial) continue;
        if (AlreadyStepped(job, a, serial)) continue;
        const U entry = D(D(a) + 0xc);
        const auto step = reinterpret_cast<Step>(entry);
        const bool privateIdle = job.streams.model && SoldierEntry(entry - delta) && D(a + 0x22c) == delta + 0x133405c &&
            Byte(a + 0x2c4) == 1 && !Byte(a + 0x234) && D(a + 0x230) == a &&
            D(a + 0x240) == D(a + 0x28) && D(D(a + 0x28) + 8) == job.streams.model;
        // Never charge an overlap, append or replacement to a stale phase-A refusal.
        const bool sample = !(++serialSteps & 63) && i < count && job.admitted[i] == Refused &&
            job.roster[i] == a && job.items[i].rejection < KNTWR_TAIL_REASON_COUNT && job.items[i].serial == serial;
        const auto before = sample ? Qpc() : 0;
        if (i < count && job.admitted[i] == Refused && job.items[i].rejection == KNTWR_TAIL_node_1333e3c &&
            job.items[i].search && job.roster[i] == a && job.items[i].serial == serial) {
            const auto& out = byChunk[i / Chunk];
            pending = &out.searches[job.items[i].search - 1];
            pendingVisits = out.visits.data();
        }
        const bool linkedBegin = i < count && job.admitted[i] == Refused && job.roster[i] == a &&
            job.items[i].rejection == KNTWR_TAIL_watcher_begin_13493b8_linked && job.items[i].serial == serial;
        const auto stock = [&] {
            if (privateIdle) StepIdle(a, serial, job.streams, step, dispatch, true);
            else step(a);
        };
        if (!linkedBegin) stock();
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
            const U index = job.items[i].search;
            if (index && ConsumeBegin(a, delta, byChunk[i / Chunk].begins[index - 1])) ++stats[KNTWR_LINKED_uses];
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
            stats[KNTWR_LINKED_released] += old && (reused || attempted || (live && D(a + 0x39c) != old));
            if (!live || !(reused || attempted)) ++stats[KNTWR_LINKED_no_submission];
            else {
                const U route = D(a + 0x390);
                ++stats[route == 7 ? KNTWR_LINKED_failed : route == 2 ? KNTWR_LINKED_pending : KNTWR_LINKED_succeeded];
            }
        }
        pending = nullptr;
        if (sample) {
            auto& s = samples[job.items[i].rejection];
            s.ticks += Qpc() - before;
            ++s.count;
        }
    }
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
    row.stage = finished - start;
}
} // namespace

void BindNode(U delta, U body, U flags, U search, const volatile U* candidates, volatile LONG* depth) {
    queryDepth = depth;
    nodeDelta = delta;
    nodeBody = body;
    nodeFlags = flags;
    nodeContinue = body + (0x6771d6 - 0x676fd0);
    // Follow the clone's actual reader edge (including grid census).
    queryEntry = body + 0x82 + g::Load<U>(body, 0x7e);
    searchEntry = search;
    cullCandidates = candidates;
}

void __fastcall CombatStep(U node) {
    const auto original = reinterpret_cast<Step>(nodeBody);
    if (!phaseC) return original(node);
    const Search* prepared = pending;
    pending = nullptr;
    const bool reduce = !(nodeFlags & KNTWR_NO_SOLDIER_NODE);
    const bool measure = (nodeFlags & KNTWR_SOLDIER_NODE_PHASES) && !(nodeSequence++ & 15);
    // Native must initialize both static vectors, including CRT thread
    // epochs and atexit registration, before any part of our prefix runs.
    const U tls = D(__readfsdword(0x2c) + 4*D(nodeDelta + 0x1841bb8));
    const int epoch = g::Load<int>(tls, 8);
    if ((!reduce && !measure) || g::Load<int>(nodeDelta + 0x14def78) > epoch ||
        g::Load<int>(nodeDelta + 0x14def7c) > epoch || D(nodeDelta + 0x14525c4)) {
        ++workerTotals.fallbacks;
        ++nodeTotals.fallbacks;
        return original(node);
    }
    if (prepared && ConsumeSearch(*prepared, node, epoch, measure)) {
        ++workerTotals.uses;
        ++nodeTotals.uses;
        return;
    }
    ++workerTotals.fallbacks;
    if (reduce) {
        ++nodeTotals.uses;
        if (measure) Nearest<true,true>(node, epoch);
        else Nearest<true,false>(node, epoch);
    } else {
        ++nodeTotals.fallbacks;
        Nearest<false,true>(node, epoch);
    }
}

U __fastcall NodeSearch(U list, U, U actor, U target) {
    const auto search = reinterpret_cast<U(__thiscall*)(U,U,U)>(searchEntry);
    if (!samplingNode) return search(list, actor, target);
    const U before = cullCandidates ? *cullCandidates : 0;
    const auto start = Qpc();
    const U result = search(list, actor, target);
    const auto elapsed = Qpc() - start;
    uint64_t visits = 0;
    if (cullCandidates) visits = *cullCandidates - before;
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
    } else Walk(manager, delta, pool, row, samples, stats, start);
    running = false;
    AcquireSRWLockExclusive(&lock);
    publishedNode = nodeTotals;
    publishedWorkers = workerTotals;
    publishedAfter = afterSearch;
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
    std::memset(rejected, 0, sizeof(rejected));
    heavy = {};
    nodeTotals = publishedNode = {};
    workerTotals = publishedWorkers = {};
    afterSearch = publishedAfter = {};
    std::memset(linked, 0, sizeof(linked));
    lastLinked.clear();
    stageId = afterSequence = 0;
    certified.clear();
    nodeSequence = 0;
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    heavyThreshold = frequency.QuadPart / 25;
    nextStage = 0;
    ReleaseSRWLockExclusive(&lock);
}
void Snapshot(volatile U* words, volatile U* heavyWords, volatile U* watcherWords) {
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
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_soldier_tail
