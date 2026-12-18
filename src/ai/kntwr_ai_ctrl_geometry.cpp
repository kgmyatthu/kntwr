// See kntwr_ai_ctrl_geometry.h.  x86 MSVC host code (naked trampolines + inline asm), owner thread only.
#include "kntwr_ai_ctrl_geometry.h"
#include "kntwr_ai_ctrl_batch.h"
#include "clones/kntwr_clones.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <intrin.h>
#include <xmmintrin.h>

namespace kntwr_ai_ctrl_geometry {
namespace {
using U = uint32_t;

struct Entry {          // one slot per list index; valid only for the V it was filled for
    U v;
    U idStamp, id;      // id(V+0x10), valid when idStamp == g_gen
    U poseStamp, px, pz;  // world X/Z bits of V's pose (80E9D0 out[0], out[2]), valid when poseStamp == g_gen
    U distStamp, dist;  // 0x76DCD0(R, pose) bits, valid when distStamp == g_dgen
};
struct Pair { U r, u, stamp; };
struct ById {
    U id, distance;
    bool operator<(const ById& b) const {
        return id < b.id || (id == b.id && distance < b.distance);
    }
};
// Only the geometric addend survives a refresh. The histogram, membership and shifts can change every round.
constexpr U kRoundUnits = 256, kRoundRegions = 16;
struct RoundRank {
    U pass, c, list, count, r, rx, rz, cw, mxControl, sticky;
    struct Input { U v, id, px, pz; } inputs[kRoundUnits];
    U sorted[kRoundUnits];
    ById byId[kRoundUnits];
    U rectangle[9]; // R+20 through R+40, inclusive
    U addend[kRoundUnits]; // zero = unobserved; minimum valid value is 20
    U scoreSticky;
};
RoundRank g_rounds[kRoundRegions];
// Last fully validated roster in this assignment round. Other nodes may
// have different target rectangles, but the same input positions.
const RoundRank* g_validated;
U g_validRoster;
U g_scorer, g_ordinal, g_hits, g_misses;
U g_assignmentReturn, g_runHits, g_termHits;
bool g_terms;
bool g_range;
U g_rangeHits;
bool g_memo;
struct Rank {
    U list, count, cw, mxControl, sticky, gathered, expected;
    bool ready, rejected, scanning, checking, bypass;
    RoundRank* reused;
    RoundRank* scoreRow;
    U excluded;
    bool tried, deferred;
    bool integerRun;
    // Assignment's candidate loop mutates only the top-two result. These
    // node terms and membership entries cannot change until the next retire.
    U base, memberCount, members;
    bool eligible, cavalry, shift;
};
constexpr U kScan = ~0u;
Rank g_rank;
U g_sorted[kCapacity];
ById g_byId[kCapacity];

constexpr U kPairSlots = 4096;
constexpr U kPairProbe = 16;
constexpr U kModeCensus = 1, kModeLive = 2, kModeVerify = 4;

Entry g_e[kCapacity];
Pair g_pairs[kPairSlots];
Status g_st;
U g_mode, g_off;
U g_epoch = ~0u, g_revision;
U g_gen = 1, g_dgen = 1, g_pairGen = 1; // geometry inputs, geometry + R, and batch-wide census respectively
U g_rValid, g_r, g_rx, g_rz;  // the R the distance stamps belong to (pointer + its center words)
U g_candGen, g_candThis, g_candId;
U g_imageBase, g_getter, g_f53fbe0, g_f80e9d0, g_f76dcd0;

inline U Rd(U address) { return *reinterpret_cast<const U*>(address); }

using SlotFn = U(__thiscall*)(U);
using LeaFn = U(__thiscall*)(U);
using PoseFn = U(__thiscall*)(U, float*);
using DistFn = float(__thiscall*)(U, const float*);

void Bump() {
    if (++g_gen == 0) { std::memset(g_e, 0, sizeof g_e); g_gen = 1; }
    if (++g_dgen == 0) { std::memset(g_e, 0, sizeof g_e); g_dgen = 1; }
    g_rValid = 0; g_candGen = 0;
    g_rank = {};
}
void Retire(uint32_t) { g_epoch = ~0u; Bump(); }

// Open batch with a valid cache generation.
inline bool Ensure() {
    const AiCtrlBatch* b = ai_ctrl_batch_current();
    if (!b->open) return false;
    if (b->epoch != g_epoch || b->listRevision != g_revision) {
        if (b->epoch != g_epoch && ++g_pairGen == 0) { std::memset(g_pairs, 0, sizeof g_pairs); g_pairGen = 1; }
        g_epoch = b->epoch; g_revision = b->listRevision; Bump();
    }
    return true;
}

// ---- native references (same order and instructions the clone's original span executes) ----
inline U NativeId(U object) {   // call [[object]] with ecx = object
    const U target = Rd(Rd(object));
    // An arbitrary getter can write planner inputs, even with only histogram reuse enabled.
    if (target != g_getter) ai_ctrl_batch_end(AI_CTRL_END_CALLBACK);
    return reinterpret_cast<SlotFn>(target)(object);
}
// 0x7B1497..0x7B14B3: F=[V+ADC]; Q=53FBE0(F+62C); 80E9D0(Q,out) -> pointer to out; X=out[0], Z=out[2].
inline void NativePose(U v, U& px, U& pz) {
    float out[3];
    const U q = reinterpret_cast<LeaFn>(g_f53fbe0)(Rd(v + 0xADC) + 0x62C);
    const U p = reinterpret_cast<PoseFn>(g_f80e9d0)(q, out);
    px = Rd(p); pz = Rd(p + 8);
}
inline U NativeDistanceBits(U v, U r) {
    U px, pz; NativePose(v, px, pz);
    float pt[2]; std::memcpy(&pt[0], &px, 4); std::memcpy(&pt[1], &pz, 4);
    const float d = reinterpret_cast<DistFn>(g_f76dcd0)(r, pt);
    U bits; std::memcpy(&bits, &d, 4); return bits;
}

inline Entry* Slot(U i, U v) {
    Entry* e = &g_e[i];
    if (e->v != v) {
        if (e->idStamp == g_gen || e->distStamp == g_dgen) g_rank.rejected = true;
        std::memset(e, 0, sizeof *e); e->v = v;
    }
    return e;
}
inline void Mismatch() { ++g_st.dist_mismatch; g_off = 1; }

// Census: (R, U) pairs scored in one batch (region-boundary 0x5C3250 reuse key; count only).
void NotePair(U r, U u) {
    const U h = ((r >> 4) * 2654435761u) ^ ((u >> 4) * 40503u);
    for (U k = 0; k < kPairProbe; ++k) {
        Pair& p = g_pairs[(h + k) & (kPairSlots - 1)];
        if (p.stamp != g_pairGen) { p.r = r; p.u = u; p.stamp = g_pairGen; return; }
        if (p.r == r && p.u == u) { ++g_st.boundary_repeat; return; }
    }
}

void Region(U r) {
    const U rx = Rd(r + 8), rz = Rd(r + 0xC);
    if (g_rValid && g_r == r && g_rx == rx && g_rz == rz) return;
    g_r = r; g_rx = rx; g_rz = rz; g_rValid = 1;
    if (++g_dgen == 0) { std::memset(g_e, 0, sizeof g_e); g_dgen = 1; }
    g_rank.gathered = 0; g_rank.ready = g_rank.rejected = false;
    g_rank.scoreRow = g_rank.reused = nullptr; g_rank.tried = false;
}

// Positive normal binary32 has unsigned bit order; both zero encodings have the same rank.
inline bool Ordered(U bits) {
    return !(bits & 0x7fffffffu) || (bits >= 0x00800000u && bits < 0x7f800000u);
}
bool BuildRank() {
    for (U i = 0; i < g_rank.count; ++i) {
        const Entry& e = g_e[i];
        if (e.idStamp != g_gen || e.distStamp != g_dgen || e.v != Rd(g_rank.list + 4 * i) || !Ordered(e.dist))
            return false;
        g_sorted[i] = e.dist & 0x7fffffffu;
        g_byId[i] = {e.id, g_sorted[i]};
    }
    std::sort(g_sorted, g_sorted + g_rank.count);
    std::sort(g_byId, g_byId + g_rank.count);
    return true;
}

inline U Sticky(U sw, U mx) { return ((sw & 0x3fu) << 6) | (mx & 0x3fu); }
struct alignas(16) Fx {
    unsigned short cw, sw;
    unsigned char tags, reserved[19];
    U mx;
    unsigned char rest[484];
};
static_assert(sizeof(Fx) == 512 && offsetof(Fx, mx) == 24, "FXSAVE layout");

RoundRank& RoundSlot(U r) {
    const U start = ((r >> 4) * 2654435761u) >> 28;
    if (!g_memo) return g_rounds[start];
    const U pass = ai_ctrl_batch_current()->pass;
    for (U i = 0; i < kRoundRegions; ++i) {
        RoundRank& row = g_rounds[(start + i) % kRoundRegions];
        if (!row.count || row.pass != pass || row.r == r) return row;
    }
    return g_rounds[start];
}
void ResetAddends(RoundRank& row) {
    std::memcpy(row.rectangle, reinterpret_cast<void*>(row.r + 0x20), sizeof row.rectangle);
    std::memset(row.addend, 0, row.count * sizeof(U));
    row.scoreSticky = 0;
}
void SaveRound(U c) {
    if (g_rank.count > kRoundUnits) return;
    RoundRank& row = RoundSlot(g_r);
    if (g_validated==&row) g_validated=nullptr;
    row.pass = ai_ctrl_batch_current()->pass;
    row.c = c; row.list = g_rank.list; row.count = g_rank.count;
    row.r = g_r; row.rx = g_rx; row.rz = g_rz;
    row.cw = g_rank.cw; row.mxControl = g_rank.mxControl; row.sticky = g_rank.sticky;
    for (U i = 0; i < row.count; ++i) {
        const Entry& e = g_e[i];
        row.inputs[i] = {e.v, e.id, e.px, e.pz};
    }
    std::memcpy(row.sorted, g_sorted, row.count * sizeof(U));
    std::memcpy(row.byId, g_byId, row.count * sizeof(ById));
    if (g_memo) {
        ResetAddends(row);
        g_rank.scoreRow = &row;
        g_rank.deferred = false; // a complete new gather supersedes a partially matched row
    }
}
// 7B1495 skips equal IDs before touching V+ADC. Validate those poses only when first needed.
bool MatchRound(const RoundRank& row, U id, bool deferred) {
    const U roster=ai_ctrl_batch_current()->roster;
    if (!deferred && g_validated && roster==g_validRoster && row.count==g_validated->count &&
        row.cw==g_validated->cw && row.mxControl==g_validated->mxControl &&
        !std::memcmp(row.inputs,g_validated->inputs,row.count*sizeof(row.inputs[0]))) return true;
    for (U i = 0; i < row.count; ++i) {
        const auto& in = row.inputs[i];
        if (deferred) {
            if (in.id != g_rank.excluded) continue;
        } else {
            if (Rd(row.list + i * 4) != in.v || Rd(Rd(in.v + 0x10)) != g_getter || Rd(in.v + 4) != in.id)
                return false;
            if (in.id == id) { g_rank.deferred = true; continue; }
        }
        // 53FBE0 / 80E9D0: direct X/Z or the full 7F4950 parent transform under current MXCSR.
        const U q = Rd(in.v + 0xADC) + 0x6DC;
        U x, z;
        if (Rd(q + 0x10)) NativePose(in.v, x, z);
        else { x = Rd(q); z = Rd(q + 8); }
        if (x != in.px || z != in.pz) return false;
    }
    // A changed parent can yield the same X/Z but raise a new exception computing Y.
    if (_mm_getcsr() & 0x3fu & ~g_rank.sticky) return false;
    if (!g_rank.deferred) { g_validated=&row; g_validRoster=roster; }
    return true;
}
void TryRound(U c, U id, U sticky) {
    if (g_rank.tried) {
        if (g_rank.reused && g_rank.deferred && id != g_rank.excluded) {
            g_rank.deferred = false;
            if (!MatchRound(*g_rank.reused, id, true)) {
                g_rank.scoreRow = g_rank.reused = nullptr;
                ++g_st.round_misses;
            }
        }
        return;
    }
    g_rank.tried = true;
    if (g_rank.count > kRoundUnits) { ++g_st.round_fallbacks; return; }
    RoundRank& row = RoundSlot(g_r);
    g_rank.sticky |= sticky;
    g_rank.excluded = id; g_rank.deferred = false;
    if (row.count != g_rank.count || row.pass != ai_ctrl_batch_current()->pass || row.c != c ||
        row.list != g_rank.list || row.r != g_r || row.rx != g_rx || row.rz != g_rz ||
        row.cw != g_rank.cw || row.mxControl != g_rank.mxControl || (row.sticky & ~sticky) ||
        !MatchRound(row, id, false)) {
        ++g_st.round_misses;
        return;
    }
    g_rank.reused = &row;
    g_rank.sticky |= row.sticky;
    if (g_memo) {
        if (std::memcmp(row.rectangle, reinterpret_cast<void*>(row.r + 0x20), sizeof row.rectangle))
            ResetAddends(row);
        g_rank.scoreRow = &row;
    }
}
U RankFor(U c, U uThis, U r, U t, const Fx& fx) {
    const U count = c && c == reinterpret_cast<U>(ai_ctrl_batch_current()->C) ? Rd(c + 0xC) : 0;
    // Native 0x76DCD0 and its consumer use a balanced fld/fstp, exact for admitted
    // distances. Only skip with empty x87, C1 already clear and all exceptions masked.
    if (!count || count > kCapacity ||
        fx.tags || (fx.sw & 0x3a40u) || (fx.cw & 0x3fu) != 0x3fu || (fx.mx & 0x1f80u) != 0x1f80u) {
        Bump(); g_rank.bypass = true; ++g_st.round_fallbacks;
        return kScan;
    }
    const U list = Rd(c + 0x10), mxControl = fx.mx & ~0x3fu;
    // Pose transforms also depend on MXCSR. If any gathered sticky bit was cleared,
    // recompute the actual operands instead of replaying flags from a different candidate.
    if (g_rank.count != count || g_rank.list != list || g_rank.cw != fx.cw ||
        g_rank.mxControl != mxControl || (g_rank.sticky & ~Sticky(fx.sw, fx.mx)) || g_rank.scanning) {
        Bump();
        g_rank.count = count; g_rank.list = list; g_rank.cw = fx.cw; g_rank.mxControl = mxControl;
    }
    Region(r);
    g_rank.bypass = false;
    if (!Ordered(t) || g_rank.rejected || Rd(Rd(uThis)) != g_getter) {
        g_rank.bypass = true; ++g_st.round_fallbacks;
        return kScan;
    }
    const U id = Rd(uThis - 0xC);
    TryRound(c, id, Sticky(fx.sw, fx.mx));
    g_rank.scanning = true;
    if (!g_rank.reused && g_rank.gathered != count) return kScan;
    if (!g_rank.reused && !g_rank.ready) {
        if (!BuildRank()) { g_rank.rejected = true; g_rank.bypass = true; return kScan; }
        g_rank.ready = true;
        SaveRound(c);
    }
    t &= 0x7fffffffu;
    if (g_rank.reused) ++g_st.round_hits;
    const U* sorted = g_rank.reused ? g_rank.reused->sorted : g_sorted;
    const ById* byId = g_rank.reused ? g_rank.reused->byId : g_byId;
    const U closer = static_cast<U>(std::lower_bound(sorted, sorted + count, t) - sorted);
    const ById* begin = std::lower_bound(byId, byId + count, ById{id, 0});
    const ById* end = std::lower_bound(begin, byId + count, ById{id, t});
    const U result = count - closer + static_cast<U>(end - begin);
    RoundRank* row = g_rank.scoreRow;
    if (row && !g_rank.deferred && g_ordinal < count && row->inputs[g_ordinal].v == uThis - 0x10) {
        // 7B1430/40: ordered T > 40000, else T > 10000. Save flags raised by this rectangle too.
        row->addend[g_ordinal] = result + (t > 0x471c4000u ? 20 : t > 0x461c4000u ? 40 : 60);
        row->scoreSticky |= Sticky(fx.sw, fx.mx);
    }
    if (g_mode & kModeVerify) {
        g_rank.expected = result; g_rank.checking = true;
        return kScan;
    }
    g_rank.scanning = false;
    NotePair(r, uThis - 0x10);
    ai_ctrl_batch_set_region(reinterpret_cast<void*>(r));
    return result;
}

// 7B12CA..7B13E6 and 7B1514..7B154C. Match the native modular additions (including
// duplicate members), signed comparisons and logical shifts, not a signed C++ sum.
U Score(U n, U u, const U* hist, U addend, bool reuse) {
    if (!reuse) {
        const U a = Rd(n + 0x144), b = Rd(n + 0x140), x = Rd(n + 0x12C), y = Rd(n + 0x130);
        g_rank.base = Rd(n + 0x138);
        g_rank.memberCount = Rd(n + 0x28);
        g_rank.members = Rd(n + 0x2C);
        g_rank.eligible = int32_t(a) > int32_t(x) && (hist[4] || hist[5]);
        g_rank.cavalry = int32_t(b) > int32_t(y) && (hist[6] || hist[2]);
        g_rank.shift = int32_t(x + y) > int32_t(2 * (a + b));
    } else ++g_termHits;
    U score = g_rank.base + addend;
    for (U i = 0; i < g_rank.memberCount; ++i)
        score += Rd(g_rank.members + 4 * i) == u ? 60u : 0u;
    using Eligible = unsigned char(__thiscall*)(U);
    if (g_rank.eligible && reinterpret_cast<Eligible>(g_imageBase + 0x15ABF0)(u)) score += 40;
    if (g_rank.cavalry && Rd(Rd(u + 0x2C) + 0x20) == 8) score += 40;
    if (*reinterpret_cast<const unsigned char*>(Rd(u + 0xADC) + 0x278D)) score >>= 2;
    if (g_rank.shift) score >>= 2;
    return score;
}

// Stack at the cloned 7491AE call, preceded by the gate's three saves.
// Consume only an uninterrupted integer suffix. The clone still retires
// its final result and handles a miss or callback at the precise next slot.
struct ScoreFrame {
    U candidate, ordinal, result, address, u, c, locals[5], best, unused, score;
    struct Top { U first, score, second, runner; } *top;
};
static_assert(offsetof(ScoreFrame,top)==6*4+0x20);
bool __fastcall ScoreSuffix(U n, U ordinal, ScoreFrame* f) {
    const RoundRank* row = g_rank.scoreRow;
    if (f->address != g_assignmentReturn || !g_rank.integerRun || !row || ordinal >= row->count ||
        !row->addend[ordinal] || row->inputs[ordinal].v != f->u) return false;
    const U* hist = kntwr_ai_ctrl::CurrentHistogram(f->c);
    if (!hist) return false;
    // 7CF3F0 clears B44 on every winner. If all current members were
    // assigned, none can occur among the candidates still to be scored.
    if (g_rank.memberCount && g_rank.memberCount<=row->count) {
        U i=0;
        while (i<g_rank.memberCount && !*reinterpret_cast<const unsigned char*>(Rd(g_rank.members+4*i)+0xB44)) ++i;
        if (i==g_rank.memberCount) g_rank.memberCount=0;
    }
    U candidate = f->u, result = Score(n, candidate, hist, row->addend[ordinal], true), served = 1;
    auto& top = *f->top;
    for (++ordinal; ordinal < row->count; ++ordinal) {
        const U u = row->inputs[ordinal].v;
        // 749166..749199, 55CBD0 and 55AB80. The list and every slot
        // identity were checked when the current round was admitted.
        if (!*reinterpret_cast<const unsigned char*>(u + 0xB41) ||
            !*reinterpret_cast<const unsigned char*>(u + 0xB44) ||
            *reinterpret_cast<const unsigned char*>(Rd(u + 0xADC) + 0x278D) ||
            !Rd(u + 0xAA0) || Rd(u + 0xAA0) == 2 || !Rd(u + 0x2CC) || Rd(u + 0xB34) == 6) continue;
        if (!row->addend[ordinal]) break;
        // 7CDFC0 followed by the global best: strict signed comparisons
        // preserve the first winner and allow a tied runner.
        if (int32_t(result) > int32_t(top.score)) {
            top.second = top.first; top.runner = top.score;
            top.first = candidate; top.score = result;
        } else if (int32_t(result) > int32_t(top.runner)) {
            top.second = candidate; top.runner = result;
        }
        if (int32_t(result) > int32_t(f->score)) { f->best = candidate; f->score = result; }
        candidate = u;
        result = Score(n, u, hist, row->addend[ordinal], true);
        ++served;
    }
    f->candidate = candidate; f->ordinal = ordinal - 1; f->result = result;
    g_hits += served; g_runHits += served; g_rangeHits += served;
    kntwr_ai_ctrl::CountScoreRange(served - 1);
    return true;
}

U __fastcall MemoScore(U n, U ordinal, U u, U c) {
    // After each refresh the first native clone call resolves R and validates every slot.
    // A different ID must also have forced validation of the excluded poses. From then to
    // the next retire the only intervening calls are read-only filters and private top-two.
    const RoundRank* row = g_rank.scoreRow;
    if (row && !g_rank.deferred && !g_rank.rejected && !g_off && ordinal < row->count &&
        row->addend[ordinal] && row->inputs[ordinal].v == u && ai_ctrl_batch_current()->N == reinterpret_cast<void*>(n)) {
        // The cloned 7491AE call returns to assignment+120. Until the next
        // scorer its only calls are integer top-two 7CDFC0 and filter 55CBD0.
        // Score's only callee is the integer eligibility test 55ABF0. Thus
        // x87 stack, masks and sticky bits survive an uninterrupted hit run.
        const bool assignment = reinterpret_cast<U>(_ReturnAddress()) == g_assignmentReturn;
        bool valid = assignment && g_rank.integerRun;
        if (!valid) {
            Fx fx;
            _fxsave(reinterpret_cast<unsigned char*>(&fx));
            valid = !fx.tags && !(fx.sw & 0x3a40u) && fx.cw == row->cw &&
                (fx.mx & ~0x3fu) == row->mxControl && !((row->sticky | row->scoreSticky) & ~Sticky(fx.sw, fx.mx));
        }
        if (valid) {
            if (const U* hist = kntwr_ai_ctrl::CurrentHistogram(c)) {
                const bool continued=assignment && g_rank.integerRun;
                if (continued) ++g_runHits;
                g_rank.integerRun = assignment;
                ++g_hits;
                return Score(n, u, hist, row->addend[ordinal], continued && g_terms);
            }
        }
    }
    g_rank.integerRun = false;
    ++g_misses;
    g_ordinal = ordinal;
    return reinterpret_cast<U(__thiscall*)(U,U,U)>(g_scorer)(n, u, c);
}
__declspec(naked) void RangeGate() {
    __asm {
        push eax
        push edi
        push esi
        push ecx
        push edx
        lea eax, [esp+8]
        push eax
        call ScoreSuffix
        test al,al
        pop edx
        pop ecx
        pop esi
        pop edi
        pop eax
        jz miss
        ret 8
    miss:
        jmp MemoScore
    }
}
}  // namespace

uint32_t Scorer(U clone, bool memo, U assignment) {
    g_assignmentReturn = memo && assignment ? assignment + 0x120 : 0;
    g_scorer = clone;
    g_memo = memo;
    if (g_assignmentReturn && g_range && g_terms) return reinterpret_cast<U>(&RangeGate);
    return memo ? reinterpret_cast<U>(&MemoScore) : clone;
}
void ScoreRange(bool enabled) { g_range=enabled; g_rangeHits=0; g_validated=nullptr; }
void ScoreRangeCounts(volatile U* row) {
    row[0]=g_rangeHits;
    row[1]=g_hits+g_misses-g_rangeHits;
}
void ScoreTerms(bool enabled) { g_terms=enabled; g_termHits=0; }
void ScoreTermCounts(volatile U* row) {
    row[0]=g_termHits;
    row[1]=g_hits+g_misses-g_termHits;
}
void ScoreRunCounts(volatile U* row) {
    row[0] = g_runHits;
    row[1] = g_hits - g_runHits + g_misses;
}
void ScoreCounts(volatile U* row) {
    row[0] = g_memo;
    row[1] = g_hits;
    row[2] = g_misses;
}

uint32_t __fastcall RankStep(uint32_t c, uint32_t uThis, uint32_t r, uint32_t thresholdBits) {
    if (!(g_mode & kModeLive) || g_off) return kScan;
    Fx fx;
    _fxsave(reinterpret_cast<unsigned char*>(&fx));
    const U result = Ensure() ? RankFor(c, uThis, r, thresholdBits, fx) : kScan;
    _fxrstor(reinterpret_cast<unsigned char*>(&fx));
    return result;
}

void __fastcall RankEndStep(uint32_t actual) {
    g_rank.bypass = false;
    if (!g_rank.scanning || g_off || !Ensure()) return;
    unsigned short sw;
    __asm { fnstsw sw }
    g_rank.sticky |= Sticky(sw, _mm_getcsr());
    if (g_rank.checking && actual != g_rank.expected) Mismatch();
    g_rank.scanning = g_rank.checking = false;
}

uint32_t PointDistanceBits(uint32_t rx, uint32_t rz, uint32_t px, uint32_t pz) {
    uint32_t result;
    __asm {
        movss xmm1, dword ptr [rx]
        movss xmm0, dword ptr [rz]
        subss xmm1, dword ptr [px]
        subss xmm0, dword ptr [pz]
        mulss xmm1, xmm1
        mulss xmm0, xmm0
        addss xmm1, xmm0
        movss dword ptr [result], xmm1
    }
    return result;
}

uint32_t __fastcall IdentityStep(uint32_t v, uint32_t uThis, uint32_t i, uint32_t r, uint32_t* idU) {
    if (!g_mode || g_off) { *idU = NativeId(uThis); return NativeId(v + 0x10); }
    ++g_st.id_calls;
    const bool open = Ensure();
    if (open && i == 0) { NotePair(r, uThis - 0x10); ai_ctrl_batch_set_region(reinterpret_cast<void*>(r)); }
    if (!(g_mode & kModeLive) || !open || g_rank.bypass || i >= kCapacity || Rd(Rd(uThis)) != g_getter) {
        *idU = NativeId(uThis);
        return NativeId(v + 0x10);
    }
    if (g_candGen != g_gen || g_candThis != uThis) {
        g_candGen = g_gen; g_candThis = uThis; g_candId = Rd(uThis - 0xC);
    }
    *idU = g_candId;
    if (g_mode & kModeVerify) {
        const U nat = NativeId(uThis);
        if (nat != *idU) { Mismatch(); *idU = nat; return NativeId(v + 0x10); }
    }
    const U vThis = v + 0x10;
    if (Rd(Rd(vThis)) != g_getter) return NativeId(vThis);
    Entry* e = Slot(i, v);
    if (e->idStamp != g_gen) {
        e->id = Rd(vThis - 0xC); e->idStamp = g_gen;
        return e->id;
    }
    if (g_mode & kModeVerify) {
        const U nat = NativeId(vThis);
        if (nat != e->id) { Mismatch(); return nat; }
    }
    ++g_st.id_served;
    return e->id;
}

uint32_t __fastcall DistanceStep(uint32_t v, uint32_t r, uint32_t i) {
    if (!g_mode || g_off) return NativeDistanceBits(v, r);
    ++g_st.dist_calls;
    const bool open = Ensure();
    if (!open || g_rank.bypass || i >= kCapacity) return NativeDistanceBits(v, r);
    Region(r);
    Entry* e = Slot(i, v);
    if (!(g_mode & kModeLive)) {                      // census: native executes, keys are only counted
        const U bits = NativeDistanceBits(v, r);
        if (e->distStamp != g_dgen) { e->distStamp = g_dgen; ++g_st.distinct_rv; }
        return bits;
    }
    U bits;
    if (e->distStamp == g_dgen) {
        bits = e->dist;
        ++g_st.dist_served; ++g_st.pose_served;
    } else {
        U px, pz;
        if (e->poseStamp == g_gen) { px = e->px; pz = e->pz; ++g_st.pose_served; }
        else { NativePose(v, px, pz); e->px = px; e->pz = pz; e->poseStamp = g_gen; }
        bits = PointDistanceBits(g_rx, g_rz, px, pz);
        e->dist = bits; e->distStamp = g_dgen;
        if (g_rank.scanning && i < g_rank.count && e->idStamp == g_gen) ++g_rank.gathered;
        ++g_st.distinct_rv;
    }
    if (g_mode & kModeVerify) {
        const U nat = NativeDistanceBits(v, r);
        if (nat != bits) { Mismatch(); return nat; }
    }
    return bits;
}

// The clone chooses the native scan (~0u) or reconstructs its live-out state from EAX.
__declspec(naked) static void RankBinding() {
    __asm {
        pushfd
        push edx
        push ecx
        mov edx, [ebp + 8]
        add edx, 0x10
        push dword ptr [esp + 0x2C]  // T
        push dword ptr [esp + 0x2C]  // R
        call RankStep
        pop ecx
        pop edx
        popfd
        ret
    }
}
__declspec(naked) static void RankEndBinding() {
    __asm {
        pushfd
        push eax
        push ecx
        push edx
        mov ecx, eax
        call RankEndStep
        pop edx
        pop ecx
        pop eax
        popfd
        ret
    }
}
// In EAX=V, EDX=ECX=U+0x10, EBX=i, caller [ESP+0x18]=R (at entry [ESP+0x1C]).  Out EDI=V+0x10, ESI=id(U), EAX=id(V).
__declspec(naked) static void IdentityBinding() {
    __asm {
        lea edi, [eax + 0x10]
        mov ecx, eax
        mov esi, dword ptr [esp + 0x1C]
        push 0
        lea eax, [esp]
        push eax
        push esi
        push ebx
        call IdentityStep
        pop esi
        ret
    }
}
// In EBX=i, caller [ESP+0x24]=V, [ESP+0x18]=R (at entry +4).  Out ST(0) = distance float32.
__declspec(naked) static void DistanceBinding() {
    __asm {
        mov ecx, dword ptr [esp + 0x28]
        mov edx, dword ptr [esp + 0x1C]
        push ebx
        call DistanceStep
        push eax
        fld dword ptr [esp]
        add esp, 4
        ret
    }
}
void* RankBindingAddress() { return reinterpret_cast<void*>(&RankBinding); }
void* RankEndBindingAddress() { return reinterpret_cast<void*>(&RankEndBinding); }
void* IdentityBindingAddress() { return reinterpret_cast<void*>(&IdentityBinding); }
void* DistanceBindingAddress() { return reinterpret_cast<void*>(&DistanceBinding); }

bool Bind(uint32_t imageBase, uint32_t* bindings) {
    if (!imageBase) return false;
    g_imageBase = imageBase;
    const U d = imageBase - 0x400000u;
    g_getter = 0x57E910u + d; g_f53fbe0 = 0x53FBE0u + d; g_f80e9d0 = 0x80E9D0u + d; g_f76dcd0 = 0x76DCD0u + d;
    bindings[KNTWR_BIND_AI_CTRL_RANK_PRE] = reinterpret_cast<U>(&RankBinding);
    bindings[KNTWR_BIND_AI_CTRL_RANK_POST] = reinterpret_cast<U>(&RankEndBinding);
    bindings[KNTWR_BIND_AI_CTRL_IDENTITY] = reinterpret_cast<U>(&IdentityBinding);
    bindings[KNTWR_BIND_AI_CTRL_POINT_DISTANCE] = reinterpret_cast<U>(&DistanceBinding);
    return true;
}
void Configure(bool census, bool live, bool verify) {
    g_mode = (census ? kModeCensus : 0u) | (live ? kModeLive : 0u) | ((live && verify) ? kModeVerify : 0u);
    g_off = 0; g_epoch = ~0u;
    for (auto& row : g_rounds) row.count = 0;
    Bump();
    if (g_mode) ai_ctrl_batch_register_retire(&Retire);
}
void Reset() {
    g_hits = g_misses = g_assignmentReturn = g_runHits = 0; g_memo = false;
    std::memset(&g_st, 0, sizeof g_st); std::memset(g_e, 0, sizeof g_e); std::memset(g_pairs, 0, sizeof g_pairs);
    g_off = 0; g_epoch = ~0u; g_gen = 1; g_dgen = 1; g_rValid = 0; g_candGen = 0;
    for (auto& row : g_rounds) row.count = 0;
    g_rank = {};
}
void FillStatus(uint32_t words[kStatusWords]) { std::memcpy(words, &g_st, sizeof g_st); }
bool Latched() { return g_off != 0; }
bool CachedPose(uint32_t i, uint32_t v, uint32_t* px, uint32_t* pz) {
    if (!Ensure() || i >= kCapacity || g_e[i].v != v || g_e[i].poseStamp != g_gen) return false;
    *px = g_e[i].px; *pz = g_e[i].pz; return true;
}

}  // namespace kntwr_ai_ctrl_geometry
