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
struct alignas(64) ChunkResult {
    U counts[KNTWR_TAIL_REASON_COUNT];
    U releaseCount;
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
static_assert(sizeof(heavy) + sizeof(rejected) ==
              (KNTWR_SOLDIER_HEAVY_WORDS + KNTWR_SOLDIER_WATCHER_WORDS + 2*KNTWR_SOLDIER_TAIL_BASE_REASONS) * sizeof(U));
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

template<bool reduce, bool measure>
void Nearest(U node, int epoch) {
    const U delta = nodeDelta, a = D(node + 4);
    const U neighbors = delta + 0x14525a4, scratch = delta + 0x14525b8;
    const auto start = measure ? Qpc() : 0;
    if (D(a + 0x390) - 4 <= 1) {
        U point[3];
        Byte(node + 0x68) = 1;
        const U p = reinterpret_cast<U(__thiscall*)(U,U*)>(delta + 0x80e9d0)(a + 0x424, point);
        D(node + 0x60) = D(p);
        D(node + 0x64) = D(p + 8);
    }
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
    uint16_t actorBytes, timerBytes;
};
struct Streams { U model, seed, tick; };
struct Job {
    const U* roster;
    Item* items;
    B* admitted;
    U count, delta, csr;
    unsigned short cw;
    Streams streams;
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
                continue;
            }
            item.timer = result.timer;
            item.actorBytes = ActorBytes(D(a) - job.delta);
            item.timerBytes = item.timer && D(item.timer) == job.delta + 0x132b300 ? 0x3c : 0x40;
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
    bool Check(const Job& job, U i, U start, U bytes) const {
        for (U bin = (start >> Shift) - 1, end = ((start + bytes - 1) >> Shift) + 1; bin != end; ++bin) {
            for (U j = heads[bin & mask]; j; j = spans[j-1].next) {
                const auto& s = spans[j-1];
                if (start - s.start >= s.bytes && s.start - start >= bytes) continue;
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

U ExcludeOverlaps(const Job& job) {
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
        } else if (job.items[s.position].serial == serial) {
            if (job.admitted[s.position] >= Quiet) return true;
            s.position = StockStep;
            s.bytes = serial;
            return false;
        }
    }
    actors.Add(a, serial, StockStep);
    return false;
}

void Walk(U manager, U delta, U pool, ModeTotals& row, Samples& samples, uint64_t start) {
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
    unsigned short cw;
    __asm fnstcw cw
    Job job{roster.data(), items.data(), admitted.data(), count, delta, _mm_getcsr(), cw, {}};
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
        if (privateIdle) StepIdle(a, serial, job.streams, step, dispatch, true);
        else step(a);
        if (sample) {
            auto& s = samples[job.items[i].rejection];
            s.ticks += Qpc() - before;
            ++s.count;
        }
    }
    phaseC = false;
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
    const bool reduce = !(nodeFlags & KNTWR_NO_SOLDIER_NODE);
    const bool measure = (nodeFlags & KNTWR_SOLDIER_NODE_PHASES) && !(nodeSequence++ & 15);
    // Native must initialize both static vectors, including CRT thread
    // epochs and atexit registration, before any part of our prefix runs.
    const U tls = D(__readfsdword(0x2c) + 4*D(nodeDelta + 0x1841bb8));
    const int epoch = g::Load<int>(tls, 8);
    if ((!reduce && !measure) || g::Load<int>(nodeDelta + 0x14def78) > epoch ||
        g::Load<int>(nodeDelta + 0x14def7c) > epoch || D(nodeDelta + 0x14525c4)) {
        ++nodeTotals.fallbacks;
        return original(node);
    }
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
    ModeTotals row{};
    Samples samples{};
    const auto start = Qpc();
    if (mode == Stock) {
        stockLoop(manager);
        row.stage = Qpc() - start;
    } else Walk(manager, delta, pool, row, samples, start);
    running = false;
    AcquireSRWLockExclusive(&lock);
    publishedNode = nodeTotals;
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
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_soldier_tail
