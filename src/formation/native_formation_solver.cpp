// See native_formation_solver.h.  Every block cites the native VA it replaces.  Algorithm = ntw_formation::Solver
// (native_formation_slot.cpp, bit-exact against the original machine code in tests/native_formation_slot_harness.cpp)
// re-expressed over a one-shot gather, with the 0x5281D0 cost inlined in its exact SSE operation order.  Loops:
//   RunScalar  scalar loop, cost recomputed per call (limit != 0, census mode, oracle reference)
//   RunSimd    limit == 0 first-improvement solver over eager cost tables, list-order SoA, packed candidate scans (AVX2 8 lanes with
//              runtime dispatch, else SSE 4 lanes) and a tournament tree for the worst-cost scan
#include "native_formation_solver.h"
#include "../core/kntwr_capacity_probe.h"
#include "../core/kntwr_attribution.h"

#include <algorithm>
#include <cfloat>
#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <intrin.h>
#include <limits>
#include <malloc.h>
#include <new>
#include <immintrin.h>
#include <xmmintrin.h>

namespace ntw_solver {

namespace {

struct ManRec { float x, z, t0, t1; };    // man+0x48, man+0x50, angleTable[2a], angleTable[2a+1]   (a = u16 at man+0x64)
struct SlotRec { float x, z; };           // out3[0], out3[2] of 0x80E9D0(slot+4)

struct Totals {
    uint32_t evals = 0, distinct = 0, iter = 0, done = 0, swaps = 0, removals = 0, scans = 0;
    uint64_t fillTicks = 0;
};

bool CanonicalOwnedFp() {
    uint16_t controlWord = 0;
    __asm { fnstcw controlWord }
    return controlWord == 0x027Fu && (_mm_getcsr() & 0xFFC0u) == 0x1F80u;
}

// 0x5281D0 after the pose call, in its exact SSE operation order and OPERAND order (every step is the same scalar SSE
// instruction the original executes: subss, mulss x2, addss | comiss | sqrtss, divss | mulss x2, mulss x2, addss | minss |
// subss, mulss, addss).  Written with scalar intrinsics and forced inline: a non-inlined float-returning function would
// hand its result back in ST0 and the compiler then finishes the last add in x87 (53-bit control word, CW rounding instead
// of MXCSR), which is NOT bit-identical under non-default MXCSR rounding.
__forceinline float PairCost(const ManRec& a, const SlotRec& s, __m128 vzero, __m128 vone, __m128 vpw) {
    const __m128 dx = _mm_sub_ss(_mm_set_ss(s.x), _mm_set_ss(a.x));        // SUBSS XMM3(slot x), man x
    const __m128 dz = _mm_sub_ss(_mm_set_ss(s.z), _mm_set_ss(a.z));        // SUBSS XMM4(slot z), man z
    const __m128 dx2 = _mm_mul_ss(dx, dx);                                // MULSS XMM5(dx), XMM3
    const __m128 dz2 = _mm_mul_ss(dz, dz);                                // MULSS XMM0(dz), XMM4
    const __m128 d2 = _mm_add_ss(dx2, dz2);                               // ADDSS XMM5, XMM0
    if (_mm_comigt_ss(d2, vzero)) {                                       // COMISS d2, [0x131A7A4]; JBE -> return d2
        const __m128 root = _mm_sqrt_ss(d2);                              // SQRTSS
        const __m128 inv = _mm_div_ss(vone, root);                        // DIVSS 1.0, root
        const __m128 nx = _mm_mul_ss(dx, inv);                            // MULSS XMM3, XMM1
        const __m128 nz = _mm_mul_ss(dz, inv);                            // MULSS XMM4, XMM1
        const __m128 t0nx = _mm_mul_ss(_mm_set_ss(a.t0), nx);             // MULSS XMM0(t0), XMM3
        const __m128 t1nz = _mm_mul_ss(_mm_set_ss(a.t1), nz);             // MULSS XMM1(t1), XMM4
        __m128 dot = _mm_add_ss(t1nz, t0nx);                              // ADDSS XMM1, XMM0
        dot = _mm_min_ss(dot, vone);                                      // MINSS XMM1, 1.0 (NaN -> 1.0)
        const __m128 r = _mm_add_ss(_mm_mul_ss(_mm_sub_ss(vone, dot), vpw), d2);   // SUBSS, MULSS pw, ADDSS d2
        return _mm_cvtss_f32(r);
    }
    // d2 <= 0 or NaN: 0x5281D0 returns d2 as ADDSS computed it.  With two NaN operands x86 returns the FIRST one (dx*dx),
    // with one NaN operand that one; the compiler may swap a commutative add, so state the operand order explicitly here.
    if (_mm_comineq_ss(d2, d2)) {                                         // d2 is NaN
        if (_mm_comineq_ss(dx2, dx2)) return _mm_cvtss_f32(dx2);
        return _mm_cvtss_f32(dz2);
    }
    return _mm_cvtss_f32(d2);
}

// Packed PairCost: every lane executes the same IEEE operations in the same order as the scalar PairCost (packed SSE ops are
// per-lane IEEE-exact; min/compare semantics are identical).  Its results are only ever COMPARED (never stored), see RunSimd.
__forceinline __m128 Select(__m128 mask, __m128 a, __m128 b) { return _mm_or_ps(_mm_and_ps(mask, a), _mm_andnot_ps(mask, b)); }
__forceinline __m128 PairCostPs(__m128 sx, __m128 sz, __m128 mx, __m128 mz, __m128 t0, __m128 t1, __m128 vzero, __m128 vone,
                                __m128 vpw) {
    const __m128 dx = _mm_sub_ps(sx, mx);
    const __m128 dz = _mm_sub_ps(sz, mz);
    const __m128 d2 = _mm_add_ps(_mm_mul_ps(dx, dx), _mm_mul_ps(dz, dz));
    const __m128 pos = _mm_cmpgt_ps(d2, vzero);                      // lanes with d2 > 0 (false for NaN)
    const __m128 inv = _mm_div_ps(vone, _mm_sqrt_ps(d2));
    const __m128 nx = _mm_mul_ps(dx, inv);
    const __m128 nz = _mm_mul_ps(dz, inv);
    __m128 dot = _mm_add_ps(_mm_mul_ps(t1, nz), _mm_mul_ps(t0, nx));
    dot = _mm_min_ps(dot, vone);
    const __m128 r = _mm_add_ps(_mm_mul_ps(_mm_sub_ps(vone, dot), vpw), d2);
    return Select(pos, r, d2);
}

// 502A43, specialized for limit=1 with def=0. Strict comparisons select
// the same first worst row and first most-negative delta, including ties.
__forceinline ManRec StepMan(const StepRow& r, const float* angles) {
    return {r.x, r.z, angles[2*r.angle], angles[2*r.angle+1]};
}
constexpr uint8_t kPop4[16] = {0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4};
inline uint32_t Pop8(uint32_t b) { return kPop4[b & 15u] + kPop4[(b >> 4) & 15u]; }

}  // namespace

StepResult LimitedStep(StepRow* rows, const float* xz, uint32_t n, const float* angles, float threshold) {
    const auto zero = _mm_setzero_ps(), one = _mm_set_ss(1), weight = _mm_set_ss(0.5f);
    uint32_t worst = n;
    for (uint32_t i = 0; i < n; ++i) {
        rows[i].cost = PairCost(StepMan(rows[i], angles), {xz[2*i], xz[2*i+1]}, zero, one, weight);
        if (threshold > rows[i].cost && (worst == n || rows[i].cost > rows[worst].cost)) worst = i;
    }
    if (worst == n) return {};
    const auto man = StepMan(rows[worst], angles);
    const SlotRec slot{xz[2*worst], xz[2*worst+1]};
    uint32_t best = worst;
    float delta = 0, a = 0, b = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (i == worst || !(threshold > rows[i].cost)) continue;
        const float t1 = PairCost(StepMan(rows[i], angles), slot, zero, one, weight);
        const float t2 = PairCost(man, {xz[2*i], xz[2*i+1]}, zero, one, weight);
        const float d = (t2 + t1) - (rows[i].cost + rows[worst].cost);
        if (delta > d) { best = i; delta = d; a = t1; b = t2; }
    }
    if (best != worst) { rows[worst].cost = a; rows[best].cost = b; }
    return {worst, best};
}

constexpr uint32_t kPad = kMaxTargets + 8;
constexpr uint32_t Padded(uint32_t n) { return (n + 4u) & ~3u; } // include the null sentinel
constexpr uint32_t TableBytes(uint32_t rows) { return 2u * sizeof(float) * Padded(rows) * Padded(rows); }
constexpr uint32_t kS = Padded(kMaxTargets);
constexpr uint32_t kP = 4096;                   // leaves of the worst-scan tournament tree
static_assert(kP >= kMaxTargets && (kP & (kP - 1)) == 0, "tournament tree capacity");
static_assert(kMaxM < 65535u, "list positions / tournament-tree entries are uint16_t");

struct Workspace {
    uint32_t avx2;                       // Avx2Supported() at CreateWorkspace
    // kSimd list-order SoA (position u of the private 0x14A40AC list), 32-byte aligned for the 8-lane packed loads.
    alignas(32) float lcost[kPad];       // raw cost of the entry at list position u
    alignas(32) float leff[kPad];        // slot != null ? cost : def; +inf at dead / padding positions (and at the worst while it is scanned)
    alignas(32) float lkey[kP];          // worst-scan key: cost when (man != null && thr > cost), else -inf (kP leaves)
    alignas(32) uint32_t lman[kPad];     // current man id at the entry (the null man is id m)
    alignas(32) uint32_t lslot[kPad];    // slot index (== entry position at solve start) of the entry at list position u
    alignas(32) uint32_t lhasMan[kPad];  // all-ones when the entry's man is non-null
    alignas(32) uint32_t lhasSlot[kPad]; // all-ones when the entry's slot is non-null
    uint16_t tree[2 * kP];               // worst-scan tournament tree over list positions
    // kSimd gather SoA: by man id and by slot
    alignas(16) float gmx[kS], gmz[kS], gt0[kS], gt1[kS];
    alignas(16) float gsx[kS], gsz[kS];
    alignas(16) uint32_t ghs[kS];
    // shared scalar / SIMD state
    uint32_t manPtr[kMaxTargets];
    ManRec man[kMaxTargets];
    SlotRec slot[kMaxTargets];
    int32_t curMan[kMaxTargets];
    float cost[kMaxTargets];
    float eff[kMaxM];             // slot != null ? cost : def (the value both scalar solver passes read)
    uint8_t hasSlot[kMaxTargets];
    uint16_t list[kMaxM];         // private copy of the 0x14A40AC list (entry positions), scalar loop
    uint32_t valid[(kMaxM * kMaxM + 31u) / 32u];   // census: distinct-pair bitset, key = a * m + s (scalar loop)
    float *table, *tableT;
    uint32_t capacity;
    // Immutable row-fill description while the synchronous dispatcher is running.
    uint32_t rowM, rowStride, manStride, rowBlocks, nullMan;
    float rowZero, rowOne, rowWeight, rowDefault;
    bool rowOwned, targets, compact;
    float facing[kMaxTargets];
    uint8_t moved[(kMaxTargets+7)/8]; // list blocks whose slot order changed on swap-removal
    uint8_t rowDone[kS / 4];

    Workspace(uint32_t rows, bool avx)
        : avx2(avx), table(reinterpret_cast<float*>(this+1)), tableT(table + Padded(rows)*Padded(rows)),
          capacity(rows), rowBlocks(0) {}
};
constexpr size_t Bytes(uint32_t rows) { return sizeof(Workspace) + TableBytes(rows); }
static_assert(Bytes(kMaxM) <= 12u * 1024u * 1024u, "workspace budget");
static_assert(alignof(Workspace) <= 64, "caller workspace alignment");

bool Avx2Supported() {
    int r[4] = {0, 0, 0, 0};
    __cpuid(r, 0);
    if (r[0] < 7) return false;
    __cpuid(r, 1);
    if ((r[2] & (1 << 27)) == 0 || (r[2] & (1 << 28)) == 0) return false;   // OSXSAVE (XGETBV usable) and AVX
    if ((_xgetbv(0) & 6u) != 6u) return false;                               // the OS saves XMM and YMM state
    __cpuidex(r, 7, 0);
    return (r[1] & (1 << 5)) != 0;                                           // AVX2
}

static Workspace* Create(uint32_t capacity) {
    void* p = _aligned_malloc(Bytes(capacity), 64);
    return p ? new (p) Workspace(capacity, Avx2Supported()) : nullptr;
}
void DestroyWorkspace(Workspace* w) { _aligned_free(w); }
Workspace* CreateWorkspace() { return Create(kMaxM); }
Workspace* CreateTargetWorkspace() { return Create(kMaxTargets); }
uint64_t WorkspaceBytes() { return Bytes(kMaxM); }
uint64_t TargetWorkspaceBytes() { return Bytes(kMaxTargets); }
uint32_t WorkspaceAlignment() { return 64; }

Workspace* BindWorkspace(void* memory, uint64_t bytes) {
    const uintptr_t address = reinterpret_cast<uintptr_t>(memory);
    if (!memory || bytes < Bytes(kMaxM) || (address & (WorkspaceAlignment() - 1u)) != 0 ||
        address > std::numeric_limits<uintptr_t>::max() - Bytes(kMaxM)) return nullptr;
    return new (memory) Workspace(kMaxM, false);
}

bool FillCostRowBlocks(Workspace& w, uint32_t beginBlock, uint32_t endBlock) {
    if (w.rowBlocks == 0 || beginBlock > endBlock || endBlock > w.rowBlocks) return false;
    if (w.rowOwned && !CanonicalOwnedFp()) return false;
    const uint32_t m = w.rowM, S = w.rowStride;
    const __m128 vz = _mm_set1_ps(w.rowZero), vo = _mm_set1_ps(w.rowOne), vw = _mm_set1_ps(w.rowWeight);
    const __m128 vdef = _mm_set1_ps(w.rowDefault);
    float* const T = w.table;
    float* const TT = w.tableT;
    for (uint32_t block = beginBlock; block < endBlock; ++block) {
        const uint32_t rb = block * 4u;
        for (uint32_t a = rb; a < rb + 4u; ++a) {
            float* const row = T + static_cast<size_t>(a) * S;
            if (a < m && w.manPtr[a]) {
                const __m128 bx = _mm_set1_ps(w.gmx[a]), bz = _mm_set1_ps(w.gmz[a]);
                const __m128 b0 = _mm_set1_ps(w.gt0[a]), b1 = _mm_set1_ps(w.gt1[a]);
                if (w.targets) {
                    // 5280D0: double distance outside the firing arc, then
                    // square the rounded distance (not the original d²).
                    const auto facing = _mm_set1_ps(w.facing[a]);
                    for (uint32_t s0 = 0; s0 < S; s0 += 4) {
                        const auto dx = _mm_sub_ps(_mm_load_ps(w.gsx+s0), bx);
                        const auto dz = _mm_sub_ps(_mm_load_ps(w.gsz+s0), bz);
                        const auto d = _mm_sqrt_ps(_mm_add_ps(_mm_mul_ps(dx,dx),_mm_mul_ps(dz,dz)));
                        const auto inv = _mm_div_ps(vo, d);
                        const auto dot = _mm_add_ps(_mm_mul_ps(b1,_mm_mul_ps(inv,dz)),_mm_mul_ps(b0,_mm_mul_ps(inv,dx)));
                        const auto penalty = _mm_and_ps(_mm_cmpgt_ps(d,vz),_mm_cmpgt_ps(facing,dot));
                        const auto distance = Select(penalty,_mm_add_ps(d,d),d);
                        _mm_store_ps(row+s0, Select(_mm_castsi128_ps(_mm_load_si128(
                            reinterpret_cast<const __m128i*>(w.ghs+s0))),_mm_mul_ps(distance,distance),vdef));
                    }
                } else for (uint32_t s0 = 0; s0 < S; s0 += 4) {
                    const __m128 c = PairCostPs(_mm_load_ps(w.gsx + s0), _mm_load_ps(w.gsz + s0),
                                               bx, bz, b0, b1, vz, vo, vw);
                    _mm_store_ps(row + s0, Select(
                        _mm_castsi128_ps(_mm_load_si128(reinterpret_cast<const __m128i*>(w.ghs + s0))), c, vdef));
                }
            } else {
                for (uint32_t s0 = 0; s0 < S; s0 += 4) _mm_store_ps(row + s0, vdef);
            }
        }
        // Only these four T rows are read; their matching TT columns are disjoint from every other block's writes.
        for (uint32_t cb = 0; cb < S; cb += 4) {
            __m128 r0 = _mm_load_ps(T + static_cast<size_t>(rb + 0) * S + cb);
            __m128 r1 = _mm_load_ps(T + static_cast<size_t>(rb + 1) * S + cb);
            __m128 r2 = _mm_load_ps(T + static_cast<size_t>(rb + 2) * S + cb);
            __m128 r3 = _mm_load_ps(T + static_cast<size_t>(rb + 3) * S + cb);
            _MM_TRANSPOSE4_PS(r0, r1, r2, r3);
            _mm_store_ps(TT + static_cast<size_t>(cb + 0) * w.manStride + rb, r0);
            _mm_store_ps(TT + static_cast<size_t>(cb + 1) * w.manStride + rb, r1);
            _mm_store_ps(TT + static_cast<size_t>(cb + 2) * w.manStride + rb, r2);
            _mm_store_ps(TT + static_cast<size_t>(cb + 3) * w.manStride + rb, r3);
        }
        w.rowDone[block] = 1;
    }
    return true;
}

bool ListInitialized(const Env& env) {
    // 126DEF6 publishes a completed static below -1. A new owner's cached
    // epoch can lag that publication; 126DF40 would only refresh its TLS.
    return env.listGuard && *env.listGuard < -1;
}

namespace {

// Gather: man (x, z, angle) read directly, slot world (x, z) through the NATIVE 0x80E9D0 once per entry.
void Gather(Workspace& w, const Env& env, const Entry12* e, uint32_t m) {
    for (uint32_t i = 0; i < m; ++i) {
        const uint32_t mp = e[i].man;
        w.manPtr[i] = mp;
        if (mp) {
            const uint8_t* o = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(mp));
            ManRec& r = w.man[i];
            std::memcpy(&r.x, o + 0x48, 4);
            std::memcpy(&r.z, o + 0x50, 4);
            uint16_t ang;
            std::memcpy(&ang, o + 0x64, 2);
            r.t0 = env.angleTable[2u * ang];
            r.t1 = env.angleTable[2u * ang + 1u];
            w.curMan[i] = static_cast<int32_t>(i);
        } else {
            w.curMan[i] = -1;
        }
        const uint32_t sp = e[i].slot;
        w.hasSlot[i] = sp != 0;
        if (sp) {
            float out[3];
            env.pose(reinterpret_cast<void*>(static_cast<uintptr_t>(sp + 4u)), nullptr, out);   // 0x5281D0: ECX = slot + 4
            w.slot[i].x = out[0];
            w.slot[i].z = out[2];
        }
    }
}

bool GatherTargets(Workspace& w, const Env& env, const Entry12* e, uint32_t m) {
    auto real = [](uint32_t address) { return *reinterpret_cast<const float*>(address); };
    auto word = [](uint32_t address) { return *reinterpret_cast<const uint32_t*>(address); };
    for (uint32_t i = 0; i < m; ++i) {
        const uint32_t a = e[i].man, b = e[i].slot;
        w.hasSlot[i] = b != 0;
        if (b) {
            w.slot[i] = {real(b+0x48),real(b+0x50)};
            if (!std::isfinite(w.slot[i].x) || !std::isfinite(w.slot[i].z)) return false;
        }
        w.manPtr[i] = a;
        w.curMan[i] = a ? int32_t(i) : -1;
        if (!a) continue; // more targets than shooters
        const uint32_t pose = word(a+0x388), unit = word(a+0x1F0);
        if (!pose || !unit) return false;
        w.man[i] = {real(a+0x48),real(a+0x50),real(pose+0x668),real(pose+0x66C)};
        if (!std::isfinite(w.man[i].x) || !std::isfinite(w.man[i].z)) return false;
        if (word(unit+0xDC0) == 14) w.facing[i] = env.angleTable[2*4096+1];
        else {
            const uint32_t weapon = word(unit+0xE30);
            if (!weapon) return false;
            w.facing[i] = real(weapon+0x64);
        }
    }
    return true;
}

// The worker form gathers the same SoA without dereferencing a native object. Entry ids are 1-based; zero is null.
void GatherSnapshot(Workspace& w, const Snapshot& s, const Entry12* e, uint32_t m) {
    for (uint32_t i = 0; i < m; ++i) {
        const uint32_t mp = e[i].man;
        w.manPtr[i] = mp;
        if (mp) {
            const uint32_t a = mp - 1;
            ManRec& r = w.man[i];
            r.x = s.manX[a];
            r.z = s.manZ[a];
            const uint16_t ang = s.manAngle[a];
            r.t0 = s.angleTable[2u * ang];
            r.t1 = s.angleTable[2u * ang + 1u];
            w.curMan[i] = static_cast<int32_t>(i);
        } else {
            w.curMan[i] = -1;
        }
        const uint32_t sp = e[i].slot;
        w.hasSlot[i] = sp != 0;
        if (sp) {
            const uint32_t slot = sp - 1;
            w.slot[i].x = s.slotX[slot];
            w.slot[i].z = s.slotZ[slot];
        }
    }
}

// 0x502770 phase 2 over the gathered state (scalar).  Count adds the `valid` bitset to count distinct (man, slot) pairs.
template <bool Count>
void RunScalar(Workspace& w, const Env& env, const float def, const float nos, const uint32_t m, const uint32_t limit,
               const float thr, Totals& tot) {
    const __m128 vzero = _mm_set_ss(env.zero), vone = _mm_set_ss(env.one), vpw = _mm_set_ss(env.pairWeight);
    int32_t* const curMan = w.curMan;
    float* const cost = w.cost;
    float* const eff = w.eff;
    const uint8_t* const hasSlot = w.hasSlot;
    uint16_t* const list = w.list;
    const ManRec* const man = w.man;
    const SlotRec* const slot = w.slot;
    uint32_t* const valid = w.valid;
    uint32_t evals = 0, distinct = 0;

    if constexpr (Count) std::memset(valid, 0, ((static_cast<size_t>(m) * m + 31u) / 32u) * sizeof(uint32_t));

    // 0x5281D0 (man a at slot entry s), native-equivalent call counted.
    auto C = [&](uint32_t a, uint32_t s) [[msvc::forceinline]] -> float {
        ++evals;
        if constexpr (Count) {
            const uint32_t k = a * m + s;
            const uint32_t bit = 1u << (k & 31u);
            uint32_t& word = valid[k >> 5];
            distinct += (word & bit) ? 0u : 1u;
            word |= bit;
        }
        return PairCost(man[a], slot[s], vzero, vone, vpw);
    };

    // 0x5027B0 phase 1: cost = def; if (man) cost = slot ? 5281D0 : nos; list = all entries.
    uint32_t ln = 0;
    for (uint32_t i = 0; i < m; ++i) {
        float c = def;
        if (curMan[i] >= 0) c = hasSlot[i] ? C(static_cast<uint32_t>(curMan[i]), i) : nos;
        cost[i] = c;
        eff[i] = hasSlot[i] ? c : def;
        list[ln++] = static_cast<uint16_t>(i);
    }

    uint32_t iter = 0, done = 0, swaps = 0, removals = 0, scans = 0;
    while (limit == 0 || iter < limit) {                      // 0x502887
        if (ln == 0) { done = 1; ++iter; break; }             // 0x502BC2
        scans += ln;
        int32_t worst = -1;                                   // 0x5028C0 worst-cost scan
        uint32_t widx = 0;
        float worstCost = def;
        for (uint32_t i = 0; i < ln; ++i) {
            const uint32_t e = list[i];
            if (curMan[e] >= 0) {
                const float cst = cost[e];
                if (thr > cst && (worst < 0 || cst > worstCost)) {
                    worst = static_cast<int32_t>(e);
                    worstCost = cst;
                    widx = i;
                }
            }
        }
        if (worst < 0) { done = 1; ++iter; break; }           // 0x502BBE
        const uint32_t W = static_cast<uint32_t>(worst);
        const bool wSlot = hasSlot[W] != 0;
        const int32_t wm = curMan[W];
        bool swapped = false;
        if (limit == 0) {                                     // first-improvement pass 0x502910
            const float cA = eff[W];
            if (thr > cA) {
                for (uint32_t u = 0; u < ln; ++u) {
                    if (u == widx) continue;
                    const uint32_t o = list[u];
                    const float cB = eff[o];
                    if (!(thr > cB)) continue;
                    const float orig = cB + cA;
                    const int32_t om = curMan[o];
                    const bool oSlot = hasSlot[o] != 0;
                    // 0x57CBC0: exchange the men, refresh both costs with the same rule.
                    float t1 = def;
                    if (om >= 0) t1 = wSlot ? C(static_cast<uint32_t>(om), W) : nos;
                    float t2 = def;
                    if (wm >= 0) t2 = oSlot ? C(static_cast<uint32_t>(wm), o) : nos;
                    const float nA = wSlot ? t1 : def;
                    const float nB = oSlot ? t2 : def;
                    if (orig > nB + nA) {                     // 0x5029DF accept: swap men, recost = the two values just computed
                        curMan[W] = om;
                        curMan[o] = wm;
                        cost[W] = t1;
                        eff[W] = wSlot ? t1 : def;
                        cost[o] = t2;
                        eff[o] = oSlot ? t2 : def;
                        evals += (om >= 0 && wSlot ? 1u : 0u) + (wm >= 0 && oSlot ? 1u : 0u);   // native recost calls 5281D0 again
                        swapped = true;
                        break;
                    }
                }
            }
        } else {                                              // best-improvement pass 0x502A43
            int32_t best = -1;
            float bestDelta = def;
            float bt1 = 0.0f, bt2 = 0.0f;
            const float cA = eff[W];
            for (uint32_t u = 0; u < ln; ++u) {
                if (u == widx) continue;
                const uint32_t o = list[u];
                if (!(thr > cost[o])) continue;
                const float cB = eff[o];
                const float orig = cB + cA;
                const int32_t om = curMan[o];
                const bool oSlot = hasSlot[o] != 0;
                float t1 = def;
                if (om >= 0) t1 = wSlot ? C(static_cast<uint32_t>(om), W) : nos;
                float t2 = def;
                if (wm >= 0) t2 = oSlot ? C(static_cast<uint32_t>(wm), o) : nos;
                const float nA = wSlot ? t1 : def;
                const float nB = oSlot ? t2 : def;
                const float delta = (nB + nA) - orig;
                if (bestDelta > delta) {
                    best = static_cast<int32_t>(o);
                    bestDelta = delta;
                    bt1 = t1;
                    bt2 = t2;
                }
            }
            if (best >= 0) {                                  // 0x502B33
                const uint32_t o = static_cast<uint32_t>(best);
                if (env.observeSwap) env.observeSwap(W, o);
                const bool oSlot = hasSlot[o] != 0;
                const int32_t om = curMan[o];
                curMan[W] = om;
                curMan[o] = wm;
                cost[W] = bt1;
                eff[W] = wSlot ? bt1 : def;
                cost[o] = bt2;
                eff[o] = oSlot ? bt2 : def;
                evals += (om >= 0 && wSlot ? 1u : 0u) + (wm >= 0 && oSlot ? 1u : 0u);
                swapped = true;
            }
        }
        if (swapped) {
            ++swaps;
        } else {                                              // 0x502B98: list[widx] = list[--count]
            list[widx] = list[--ln];
            ++removals;
        }
        ++iter;
    }
    tot.evals = evals;
    tot.distinct = distinct;
    tot.iter = iter;
    tot.done = done;
    tot.swaps = swaps;
    tot.removals = removals;
    tot.scans = scans;
}

constexpr uint32_t kNoAccept = 0xFFFFFFFFu;

// First-improvement candidate scan of 0x502910 (the worst entry W at list position widx against every later/earlier list entry o):
// returns the list position of the FIRST candidate in list order that is eligible (thr > cB) and improves the pair
// (cB + cA > nB + nA), or kNoAccept.  Eligibility needs no index masking: leff holds +inf at every dead / padding position and at the
// worst's own position (RunSimd writes the sentinel before the scan), and thr > +inf is false for every thr.  With Tel it also adds the
// native-equivalent 0x5281D0 call count of every scanned candidate up to and including the accepted one.  Per-lane IEEE ops only (add,
// ordered signalling greater-than == CMPPS lt with swapped operands, the same predicate _mm_cmpgt_ps compiles to); no FMA, no
// reassociation: the decision is bit-for-bit the scalar `orig > nB + nA`.
template <bool Tel, bool Indexed>
__forceinline uint32_t ScanSse(const Workspace& w, const float* rowT, const float* rowTT, uint32_t ln, float thr, float cA, bool wSlot,
                               bool wmNon, uint32_t& evals, uint32_t first) {
    const __m128 vthr = _mm_set1_ps(thr), vcA = _mm_set1_ps(cA);
    for (uint32_t u0 = first; u0 < ln; u0 += 4) {
        const __m128 cB = _mm_load_ps(w.leff + u0);
        const __m128 act = _mm_cmpgt_ps(vthr, cB);
        const int actBits = _mm_movemask_ps(act);
        if (!actBits) continue;
        const uint32_t* const ps = w.lslot + u0;
        const uint32_t* const pm = w.lman + u0;
        const __m128 nB = Indexed && !w.moved[u0/8] ? _mm_load_ps(rowT+u0) :
            _mm_set_ps(rowT[ps[3]], rowT[ps[2]], rowT[ps[1]], rowT[ps[0]]);
        const __m128 nA = _mm_set_ps(rowTT[pm[3]], rowTT[pm[2]], rowTT[pm[1]], rowTT[pm[0]]); // man o at the worst's slot
        const __m128 orig = _mm_add_ps(cB, vcA);      // cB + cA
        const __m128 sum = _mm_add_ps(nB, nA);        // nB + nA
        const int accBits = _mm_movemask_ps(_mm_and_ps(act, _mm_cmpgt_ps(orig, sum)));
        unsigned long kk = 0;
        if (accBits) _BitScanForward(&kk, static_cast<unsigned long>(accBits));
        if constexpr (Tel) {                              // native-equivalent 5281D0 calls: every scanned o up to and including the accepted one
            const uint32_t counted = static_cast<uint32_t>(accBits ? (actBits & ((2 << kk) - 1)) : actBits);
            if (wSlot) evals += kPop4[counted & static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(_mm_load_si128(reinterpret_cast<const __m128i*>(w.lhasMan + u0)))))];
            if (wmNon) evals += kPop4[counted & static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(_mm_load_si128(reinterpret_cast<const __m128i*>(w.lhasSlot + u0)))))];
        }
        if (accBits) return u0 + static_cast<uint32_t>(kk);
    }
    return kNoAccept;
}

// The same scan eight lanes at a time with AVX2 (masked 32-bit gathers for nB / nA: only the eligible lanes touch the tables).  Runtime
// dispatched (Workspace::avx2).  Not inlined on purpose: the 256-bit state is dirtied only inside, and the explicit VZEROUPPER keeps the
// legacy-SSE scalar PairCost code of the caller free of transition penalties.  Needs 32-byte aligned SoA arrays and eight readable lanes
// past ln (kPad; RunSimd pads to a multiple of eight).
template <bool Tel, bool Indexed>
__declspec(noinline) uint32_t ScanAvx2(const Workspace& w, const float* rowT, const float* rowTT, uint32_t ln, float thr, float cA,
                                       bool wSlot, bool wmNon, uint32_t& evals, uint32_t first) {
    const __m256 vthr = _mm256_set1_ps(thr), vcA = _mm256_set1_ps(cA), vzero = _mm256_setzero_ps();
    uint32_t found = kNoAccept, ev = 0;
    for (uint32_t u0 = first; u0 < ln; u0 += 8) {
        const __m256 cB = _mm256_load_ps(w.leff + u0);
        const __m256 act = _mm256_cmp_ps(vthr, cB, _CMP_GT_OS);
        const int actBits = _mm256_movemask_ps(act);
        if (!actBits) continue;
        // An active man has id < m, so even the last partial 8-lane
        // load can only overlap the sentinel row. Ineligible lanes are masked.
        const __m256 nB = Indexed && !w.moved[u0/8] ? _mm256_loadu_ps(rowT+u0) :
            _mm256_mask_i32gather_ps(vzero, rowT, _mm256_load_si256(reinterpret_cast<const __m256i*>(w.lslot + u0)), act, 4);
        const __m256 nA = _mm256_mask_i32gather_ps(vzero, rowTT, _mm256_load_si256(reinterpret_cast<const __m256i*>(w.lman + u0)), act, 4);
        const __m256 orig = _mm256_add_ps(cB, vcA);   // cB + cA
        const __m256 sum = _mm256_add_ps(nB, nA);     // nB + nA
        const int accBits = _mm256_movemask_ps(_mm256_and_ps(act, _mm256_cmp_ps(orig, sum, _CMP_GT_OS)));
        unsigned long kk = 0;
        if (accBits) _BitScanForward(&kk, static_cast<unsigned long>(accBits));
        if constexpr (Tel) {
            const uint32_t counted = static_cast<uint32_t>(accBits ? (actBits & ((2 << kk) - 1)) : actBits);
            if (wSlot) ev += Pop8(counted & static_cast<uint32_t>(_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_load_si256(reinterpret_cast<const __m256i*>(w.lhasMan + u0))))));
            if (wmNon) ev += Pop8(counted & static_cast<uint32_t>(_mm256_movemask_ps(_mm256_castsi256_ps(_mm256_load_si256(reinterpret_cast<const __m256i*>(w.lhasSlot + u0))))));
        }
        if (accBits) { found = u0 + static_cast<uint32_t>(kk); break; }
    }
    _mm256_zeroupper();
    if constexpr (Tel) evals += ev;
    (void)wSlot; (void)wmNon;
    return found;
}

// Prepare immutable SoA once on the owner before dispatching disjoint four-row blocks.
void PrepareCostRows(Workspace& w, const Env& env, float def, uint32_t m, bool owned) {
    const uint32_t S = Padded(m);
    w.rowM = m;
    w.rowStride = S;
    // Ranged callers pad the shooter tail to the target count. One sentinel
    // column in TT represents every absent shooter, even in a wide solve.
    w.nullMan = m;
    if (w.targets) while (w.nullMan && !w.manPtr[w.nullMan-1]) --w.nullMan;
    w.manStride = Padded(w.nullMan);
    w.rowBlocks = w.manStride / 4u;
    w.rowZero = env.zero;
    w.rowOne = env.one;
    w.rowWeight = env.pairWeight;
    w.rowDefault = def;
    w.rowOwned = owned;
    std::memset(w.rowDone, 0, w.rowBlocks);
    for (uint32_t i = 0; i < m; ++i) {
        const bool hm = w.manPtr[i] != 0, hs = w.hasSlot[i] != 0;
        w.gmx[i] = hm ? w.man[i].x : 0.0f;  w.gmz[i] = hm ? w.man[i].z : 0.0f;
        w.gt0[i] = hm ? w.man[i].t0 : 0.0f; w.gt1[i] = hm ? w.man[i].t1 : 0.0f;
        w.gsx[i] = hs ? w.slot[i].x : 0.0f; w.gsz[i] = hs ? w.slot[i].z : 0.0f;
        w.ghs[i] = hs ? 0xFFFFFFFFu : 0u;
    }
    for (uint32_t i = m; i < S; ++i) {
        w.gmx[i] = w.gmz[i] = w.gt0[i] = w.gt1[i] = w.gsx[i] = w.gsz[i] = 0.0f;
        w.ghs[i] = 0u;
    }
}

// Pair location quantiles on the longer axis of each slot rectangle.
// Index is the final tie-breaker, never a game pointer or worker ordinal.
static void MatchRegions(const Workspace& w, uint32_t* men, uint32_t* slots, uint32_t n, bool joint) {
    while (n > 1) {
        auto lo = w.slot[*slots], hi = lo;
        for (uint32_t i=1; i<n; ++i) {
            const auto& s=w.slot[slots[i]];
            if (s.x < lo.x) lo.x=s.x;
            if (s.z < lo.z) lo.z=s.z;
            if (s.x > hi.x) hi.x=s.x;
            if (s.z > hi.z) hi.z=s.z;
        }
        bool alongX = hi.x-lo.x >= hi.z-lo.z;
        if (joint) {
            // A narrow rank turning across the long axis of its destination
            // may have effectively no spread along that axis. For squared
            // distance the gain from swapping a pair is twice the dot
            // product of the two displacements. Split on shared spread.
            auto a=w.man[*men], b=a;
            for (uint32_t i=1;i<n;++i) {
                const auto& p=w.man[men[i]];
                if (p.x<a.x) a.x=p.x;
                if (p.z<a.z) a.z=p.z;
                if (p.x>b.x) b.x=p.x;
                if (p.z>b.z) b.z=p.z;
            }
            alongX=(hi.x-lo.x)*(b.x-a.x)>=(hi.z-lo.z)*(b.z-a.z);
        }
        const uint32_t half=n/2;
        auto split = [&](uint32_t* ids, const auto* points) {
            std::nth_element(ids, ids+half, ids+n, [=](uint32_t a, uint32_t b) {
                const auto& p=points[a]; const auto& q=points[b];
                if (alongX && p.x!=q.x) return p.x<q.x;
                if (p.z!=q.z) return p.z<q.z;
                if (p.x!=q.x) return p.x<q.x;
                return a<b;
            });
        };
        split(men,w.man);
        split(slots,w.slot);
        MatchRegions(w,men,slots,half,joint);
        men+=half; slots+=half; n-=half;
    }
}
__forceinline float PosedCost(const Workspace& w,uint32_t man,uint32_t slot) {
    return PairCost(w.man[man],w.slot[slot],_mm_set_ss(w.rowZero),_mm_set_ss(w.rowOne),_mm_set_ss(w.rowWeight));
}
static SeedResult Seed(Workspace& w, uint32_t m, bool joint) {
    // Reuse list scratch before RunSimd initializes it. A null slot's
    // effective and raw costs differ; keep native initialization there.
    auto* men=w.lman;
    auto* slots=w.lslot;
    uint32_t n=0;
    for (uint32_t i=0;i<m;++i) {
        if (!w.hasSlot[i]) return SeedSparse;
        if (!std::isfinite(w.slot[i].x) || !std::isfinite(w.slot[i].z)) return SeedNonfinite;
        if (!w.manPtr[i]) continue;
        if (!std::isfinite(w.man[i].x) || !std::isfinite(w.man[i].z)) return SeedNonfinite;
        men[n++]=i;
    }
    if (n<2) return SeedTooFew;
    for (uint32_t i=0;i<m;++i) slots[i]=i;
    if (n<m) {
        // Select the n target slots with lowest attainable cost. The
        // unselected slots remain eligible partners in the stock scan.
        for (uint32_t i=0;i<m;++i) {
            const auto* row=w.tableT+i*w.manStride;
            float best=FLT_MAX;
            for (uint32_t k=0;k<n;++k) if (row[men[k]]<best) best=row[men[k]];
            w.cost[i]=best;
        }
        std::nth_element(slots,slots+n,slots+m,[&](uint32_t a,uint32_t b) {
            return w.cost[a]==w.cost[b] ? a<b : w.cost[a]<w.cost[b];
        });
    }
    for (bool retry=false;;retry=true) {
        MatchRegions(w,men,slots,n,retry);
        double original=0, candidate=0;
        bool identity=true;
        for (uint32_t i=0;i<n;++i) {
            const auto* row=w.table+men[i]*w.rowStride;
            original+=w.compact ? PosedCost(w,men[i],men[i]) : row[men[i]];
            candidate+=w.compact ? PosedCost(w,men[i],slots[i]) : row[slots[i]];
            identity &= men[i]==slots[i];
        }
        if (candidate<original) {
            for (uint32_t i=0;i<n;++i) w.curMan[slots[i]]=men[i];
            for (uint32_t i=n;i<m;++i) w.curMan[slots[i]]=-1;
            return retry ? SeedRecovered : SeedAccepted;
        }
        if (!joint || retry || !original)
            return identity ? SeedIdentity : candidate==original ? SeedEqual : SeedHigher;
        // Both subsets remain intact. The second split needs neither a
        // second cost-table fill nor another padded target selection.
    }
}

// Dense formation only: the facing penalty is nonnegative. In list order,
// test both squared distances with the same binary32 operations as PairCost.
// Only survivors need the two normalizations. Keep positions in list order
// through swaps/removals so the scan never indexes either m-by-m table.
static uint32_t CompactScan(const Workspace& w,uint32_t worst,uint32_t n,bool steep,float& a,float& b) {
    const auto mx=_mm_set1_ps(w.gmx[worst]),mz=_mm_set1_ps(w.gmz[worst]);
    const auto sx=_mm_set1_ps(w.gsx[worst]),sz=_mm_set1_ps(w.gsz[worst]);
    const auto cost=_mm_set1_ps(w.lcost[worst]);
    const auto distance=[](__m128 x,__m128 z,const float* xx,const float* zz) {
        const auto dx=_mm_sub_ps(x,_mm_load_ps(xx)),dz=_mm_sub_ps(z,_mm_load_ps(zz));
        return _mm_add_ps(_mm_mul_ps(dx,dx),_mm_mul_ps(dz,dz));
    };
    uint32_t result=kNoAccept;
    float gain=0;
    for (uint32_t i=0;i<n;i+=4) {
        const auto other=_mm_load_ps(w.leff+i);
        const auto d0=distance(sx,sz,w.gmx+i,w.gmz+i);
        const auto d1=distance(mx,mz,w.gsx+i,w.gsz+i);
        unsigned mask=_mm_movemask_ps(_mm_and_ps(_mm_cmplt_ps(other,_mm_set1_ps(FLT_MAX)),
            _mm_cmpgt_ps(_mm_add_ps(cost,other),_mm_add_ps(d0,d1))));
        while (mask) {
            unsigned long bit;
            _BitScanForward(&bit,mask);
            const uint32_t j=i+bit;
            if (j>=n) break;
            const float ca=PosedCost(w,w.lman[j],w.lslot[worst]),cb=PosedCost(w,w.lman[worst],w.lslot[j]);
            const float delta=(w.lcost[worst]+w.leff[j])-(ca+cb);
            if (delta>gain) {
                a=ca; b=cb;
                if (!steep) return j;
                if (result==kNoAccept && j+64<n) n=j+64;
                gain=delta; result=j;
            }
            mask&=mask-1;
        }
    }
    return result;
}

// RunSimd = the first-improvement solver (limit == 0) re-expressed over
//   * two eager cost tables T[man id][slot] and TT[slot][man id] (cost, or `def` for a null man / null slot, so a pair's
//     nA / nB values are plain lookups; the man id of a null man is `m`, a row/column that is all `def`), filled with the
//     packed PairCostPs (the same IEEE operations per lane as the scalar cost),
//   * list-order SoA arrays (position u of the private 0x14A40AC list) scanned eight (Avx2) or four lanes at a time, and
//   * a tournament tree over the list positions for the worst-cost scan (first maximal key in list order).
// Accept/reject decisions only compare VALUES (NaN compares false exactly like COMISS); every cost that is STORED is
// recomputed with the scalar PairCost so NaN payload bits match the native x87 round trip.
// Tel = count Totals::evals / scans (hoisted out of the loop at compile time: two instantiations, no per-iteration branch).
// Preconditions (checked by the caller): limit == 0, all MXCSR exception masks set, def/nos >= -FLT_MAX (so -inf is a safe
// "not eligible" key), pairWeight >= 0 (so every PairCost >= 0 or NaN).  Writes w.curMan / w.cost (entry indexed) and Totals.
template <bool Avx2, bool Tel, bool Prune = false, bool Indexed = false, bool Compact = false>
void RunSimd(Workspace& w, const Env& env, const float def, const float nos, const uint32_t m, const float thr, Totals& tot) {
    const float kNegInf = -std::numeric_limits<float>::infinity();
    const float kPosInf = std::numeric_limits<float>::infinity();
    const __m128 vzs = _mm_set_ss(env.zero), vos = _mm_set_ss(env.one), vws = _mm_set_ss(env.pairWeight);   // scalar PairCost
    const ManRec* const man = w.man;
    const SlotRec* const slot = w.slot;
    float* const lcost = w.lcost; float* const leff = w.leff; float* const lkey = w.lkey;
    uint32_t* const lman = w.lman; uint32_t* const lslot = w.lslot;
    uint32_t* const lhasMan = w.lhasMan; uint32_t* const lhasSlot = w.lhasSlot;
    uint16_t* const tree = w.tree;
    float* const T = w.table; float* const TT = w.tableT;
    const uint32_t S = w.rowStride;
    uint32_t evals = 0;


    // ---- 0x5027B0 phase 1 (scalar, native-exact costs, m evaluations); list order == entry order ----
    for (uint32_t i = 0; i < m; ++i) {
        const bool mnNon = w.curMan[i] >= 0, hs = w.hasSlot[i] != 0;
        float c = def;
        if (mnNon) {
            if (hs) {
                if constexpr (Tel) ++evals;
                c = w.targets ? T[w.curMan[i]*S+i] : PairCost(man[w.curMan[i]], slot[i], vzs, vos, vws);
            }
            else c = nos;
        }
        lcost[i] = c;
        leff[i] = hs ? c : def;
        lkey[i] = (mnNon && thr > c) ? c : kNegInf;
        lman[i] = mnNon ? static_cast<uint32_t>(w.curMan[i]) : w.nullMan;
        lslot[i] = i;
        if constexpr (Compact) { w.gmx[i]=man[lman[i]].x; w.gmz[i]=man[lman[i]].z; }
        lhasMan[i] = mnNon ? 0xFFFFFFFFu : 0u;
        lhasSlot[i] = hs ? 0xFFFFFFFFu : 0u;
    }
    const uint32_t m8 = (m + 7u) & ~7u;
    for (uint32_t i = m; i < m8; ++i) {                      // padding of the last 8-lane block: never eligible (+inf leff), indices stay valid
        lcost[i] = 0.0f; leff[i] = kPosInf; lkey[i] = kNegInf; lman[i] = w.nullMan; lslot[i] = 0; lhasMan[i] = 0u; lhasSlot[i] = 0u;
    }

    // ---- tournament tree over list positions (leaves tree[P + u]); winner = greater key, ties -> smaller position ----
    uint32_t P = 2;
    while (P < m) P <<= 1;
    for (uint32_t u = m; u < P; ++u) lkey[u] = kNegInf;      // leaves beyond the list (lkey has kP entries)
    for (uint32_t u = 0; u < P; ++u) tree[P + u] = static_cast<uint16_t>(u);
    for (uint32_t i = P - 1; i >= 1; --i) {
        const uint16_t l = tree[2 * i], r = tree[2 * i + 1];
        tree[i] = lkey[r] > lkey[l] ? r : l;
    }
    auto Update = [&](uint32_t u) [[msvc::forceinline]] {
        for (uint32_t i = (P + u) >> 1; i >= 1; i >>= 1) {
            const uint16_t l = tree[2 * i], r = tree[2 * i + 1];
            tree[i] = lkey[r] > lkey[l] ? r : l;
        }
    };
    // Both leaf keys are final. Fold the equal-depth paths bottom-up, then fold their shared ancestors once.
    // Each node uses Update's strict comparison, preserving the first maximal position on ties.
    auto Update2 = [&](uint32_t a, uint32_t b) [[msvc::forceinline]] {
        uint32_t ia = (P + a) >> 1, ib = (P + b) >> 1;
        while (ia != ib) {
            const uint16_t la = tree[2 * ia], ra = tree[2 * ia + 1];
            tree[ia] = lkey[ra] > lkey[la] ? ra : la;
            const uint16_t lb = tree[2 * ib], rb = tree[2 * ib + 1];
            tree[ib] = lkey[rb] > lkey[lb] ? rb : lb;
            ia >>= 1; ib >>= 1;
        }
        for (uint32_t i = ia; i >= 1; i >>= 1) {
            const uint16_t l = tree[2 * i], r = tree[2 * i + 1];
            tree[i] = lkey[r] > lkey[l] ? r : l;
        }
    };

    // Slot ids stay in their original order until swap-removal. For this
    // prefix T is contiguous, and nA >= 0, so reject whole blocks without
    // gathering either permutation. Retain exact list order thereafter.
    uint32_t ordered = m & ~7u;
    if constexpr (Indexed) std::memset(w.moved,0,m8/8);
    uint32_t ln = m, iter = 0, done = 0, swaps = 0, removals = 0, scans = 0;
    for (;;) {                                               // 0x502887 with limit == 0
        if (ln == 0) { done = 1; ++iter; break; }            // 0x502BC2
        if constexpr (Tel) scans += ln;
        // 0x5028C0 worst scan: first maximal eligible key in list order == tournament-tree root
        const uint32_t widx = tree[1];
        if (!(lkey[widx] > kNegInf)) { done = 1; ++iter; break; }   // 0x502BBE: no eligible worst
        const uint32_t W = lslot[widx];
        const bool wSlot = lhasSlot[widx] != 0, wmNon = lhasMan[widx] != 0;
        const uint32_t wm = lman[widx];
        const float cA = leff[widx];
        bool swapped = false;
        if (thr > cA) {                                      // 0x502910 first-improvement pass
            leff[widx] = kPosInf;                            // the worst is not its own candidate; rewritten below however the iteration ends
            const float* const rowT = T + static_cast<size_t>(wm) * S;
            const float* const rowTT = TT + static_cast<size_t>(W) * w.manStride;
            uint32_t oPos = kNoAccept;
            uint32_t first = 0;
            float directA=0,directB=0;
            if constexpr (Compact)
                oPos=CompactScan(w,widx,ln,env.steep && swaps>=m,directA,directB);
            if constexpr (Prune) {
                const auto base = _mm_set1_ps(cA), limit = _mm_set1_ps(thr);
                for (; first < ordered; first += 8) {
                    const auto lo = _mm_load_ps(leff + first), hi = _mm_load_ps(leff + first + 4);
                    const auto p = _mm_and_ps(_mm_cmpgt_ps(limit, lo), _mm_cmpgt_ps(_mm_add_ps(lo, base), _mm_load_ps(rowT + first)));
                    const auto q = _mm_and_ps(_mm_cmpgt_ps(limit, hi), _mm_cmpgt_ps(_mm_add_ps(hi, base), _mm_load_ps(rowT + first + 4)));
                    if (_mm_movemask_ps(_mm_or_ps(p, q))) break;
                }
            }
            if constexpr (Avx2) oPos = ScanAvx2<Tel,Indexed>(w, rowT, rowTT, ln, thr, cA, wSlot, wmNon, evals, first);
            else if constexpr (!Compact) oPos = ScanSse<Tel,Indexed>(w, rowT, rowTT, ln, thr, cA, wSlot, wmNon, evals, first);
            if (oPos != kNoAccept) {
                // 0x5029DF accept: exchange the men and recost both entries.  The recost values ARE the table entries the scan just compared
                // (T[wm][O] = rowT[O], T[om][W] = rowTT[om]; the packed fill executes the scalar PairCost's IEEE operations per lane), so
                // non-NaN values are read back instead of re-running the sqrt/div chain; a NaN entry is recomputed with the scalar cost so
                // its payload bits match the native x87 round trip.
                // A long run of near-tied first improvements can move the
                // same man one slot at a time. Once a solve has made a full
                // roster's worth of exchanges, inspect the next window for
                // a larger strict reduction. Preserve the first tie. Never
                // change whether this worst row is retired or exchanged.
                if (!Compact && env.steep && !w.targets && m>=128 && swaps>=m) {
                    const uint32_t end=oPos+64<ln ? oPos+64 : ln;
                    float gain=(leff[oPos]+cA)-(rowT[lslot[oPos]]+rowTT[lman[oPos]]);
                    for (uint32_t u=oPos+1;u<end;++u) {
                        if (!(thr>leff[u])) continue;
                        const float delta=(leff[u]+cA)-(rowT[lslot[u]]+rowTT[lman[u]]);
                        if (delta>gain) { gain=delta; oPos=u; }
                    }
                }
                const uint32_t O = lslot[oPos];
                if (env.observeSwap) env.observeSwap(W, O);
                const uint32_t om = lman[oPos];
                const bool omNon = lhasMan[oPos] != 0, oSlot = lhasSlot[oPos] != 0;
                float t1 = def, t2 = def;
                if constexpr (Compact) {
                    t1=directA; t2=directB;
                    w.gmx[widx]=man[om].x; w.gmz[widx]=man[om].z;
                    w.gmx[oPos]=man[wm].x; w.gmz[oPos]=man[wm].z;
                } else if (omNon) {
                    if (wSlot) { t1 = rowTT[om]; if (t1 != t1) t1 = PairCost(man[om], slot[W], vzs, vos, vws); }
                    else t1 = nos;
                }
                if (!Compact && wmNon) {
                    if (oSlot) { t2 = rowT[O]; if (t2 != t2) t2 = PairCost(man[wm], slot[O], vzs, vos, vws); }
                    else t2 = nos;
                }
                if constexpr (Tel) evals += (omNon && wSlot ? 1u : 0u) + (wmNon && oSlot ? 1u : 0u);   // native recost calls 5281D0 again
                lman[widx] = om;  lman[oPos] = wm;
                lhasMan[widx] = omNon ? 0xFFFFFFFFu : 0u;  lhasMan[oPos] = wmNon ? 0xFFFFFFFFu : 0u;
                lcost[widx] = t1; leff[widx] = wSlot ? t1 : def; lkey[widx] = (omNon && thr > t1) ? t1 : kNegInf;
                lcost[oPos] = t2; leff[oPos] = oSlot ? t2 : def; lkey[oPos] = (wmNon && thr > t2) ? t2 : kNegInf;
                Update2(widx, oPos);
                swapped = true;
            }
        }
        if (swapped) {
            ++swaps;
        } else {                                             // 0x502B98: list[widx] = list[--count]; the worst entry is final
            w.curMan[W] = wmNon ? static_cast<int32_t>(wm) : -1;
            w.cost[W] = lcost[widx];
            const uint32_t last = ln - 1;
            // Swaps exchange men, never slots. A removal dirties only the
            // containing block; all other blocks retain direct table indexing.
            if constexpr (Indexed) w.moved[widx/8] = 1;
            if constexpr (Prune) {
                if (widx < ordered) ordered = widx & ~7u;
                if (last < ordered) ordered = last & ~7u;
            }
            if (widx != last) {
                if constexpr (Compact) {
                    w.gmx[widx]=w.gmx[last]; w.gmz[widx]=w.gmz[last];
                    w.gsx[widx]=w.gsx[last]; w.gsz[widx]=w.gsz[last];
                }
                lslot[widx] = lslot[last]; lcost[widx] = lcost[last]; leff[widx] = leff[last]; lkey[widx] = lkey[last];
                lman[widx] = lman[last]; lhasMan[widx] = lhasMan[last]; lhasSlot[widx] = lhasSlot[last];
            }
            lkey[last] = kNegInf; leff[last] = kPosInf; lhasMan[last] = 0u; lhasSlot[last] = 0u; lman[last] = w.nullMan;
            if (widx != last) Update2(widx, last); else Update(last);
            --ln;
            ++removals;
        }
        ++iter;
    }
    for (uint32_t u = 0; u < ln; ++u) {                      // entries still in the list: final man / cost
        w.curMan[lslot[u]] = lhasMan[u] ? static_cast<int32_t>(lman[u]) : -1;
        w.cost[lslot[u]] = lcost[u];
    }
    tot.evals = evals;
    tot.distinct = 0;
    tot.iter = iter;
    tot.done = done;
    tot.swaps = swaps;
    tot.removals = removals;
    tot.scans = scans;
}

// 0x5027D9..0x502854 for m pushes starting from count == 0: cap 0 -> alloc(1,0); count >= cap -> cap *= 2, alloc(cap,0),
// release(old).  Contents (the entry pointers) are dead data, so they are not written.
void ReplicateListGrowth(const Env& env, uint32_t m) {
    if (m == 0) return;
    uint32_t* const L = env.listGlobal;
    uint32_t cap = L[0];
    if (cap == 0) {
        L[0] = 1;
        L[2] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(env.alloc(1, 0)));
        cap = 1;
    }
    while (cap < m) {
        const uint32_t old = L[2];
        cap *= 2;
        L[0] = cap;
        L[2] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(env.alloc(cap, 0)));
        if (old) env.release(reinterpret_cast<void*>(static_cast<uintptr_t>(old)));
    }
}

Outcome Fail(Counters* c, FallbackReason r) {
    if (c) c->fallback = r;
    return kFallback;
}

// Argument validation; returns kReasonNone and m on success.
FallbackReason Check(const Env& env, const float* ctx, const Entry12* begin, const Entry12* end, uint32_t* m,
                     bool gathered = false, uint32_t capacity = kMaxM) {
    if (!ctx || !begin || !end || !env.angleTable || (!env.pose && !gathered)) return kReasonEnv;
    const uintptr_t b = reinterpret_cast<uintptr_t>(begin), e = reinterpret_cast<uintptr_t>(end);
    if (e < b || (e - b) % sizeof(Entry12) != 0) return kReasonRange;
    const size_t n = (e - b) / sizeof(Entry12);
    if (n > capacity) return kReasonTooLarge;
    *m = static_cast<uint32_t>(n);
    return kReasonNone;
}

// Only army-owned workspaces are registered. Partial writes from failed dispatches do not count as occupancy.
void RecordTables(const Workspace& w, uint32_t m, bool simd, uint32_t filledRows, bool completed) {
    for (uint32_t lane=0; lane<32; ++lane) if (kntwr_capacity::workspaces[lane]==&w) {
        const uint32_t bytes=TableBytes(w.capacity);
        const uint32_t index=kntwr_capacity::Matrix+lane;
        if (!completed) _InterlockedIncrement(&kntwr_capacity::active->data[index].invalid);
        kntwr_capacity::Record(index,&w,sizeof(Workspace)+bytes,
            w.capacity,bytes,m,filledRows,simd ? w.rowStride : 0,
            filledRows ? 8*filledRows*w.rowStride : 0,simd && w.compact,w.targets,completed,
            reinterpret_cast<uint32_t>(w.table),sizeof(Workspace));
        break;
    }
}

Outcome SolveImpl(Policy policy, bool replicate, Workspace& w, const Env& env, const float* ctx, Entry12* begin,
                  Entry12* end, uint32_t limit, float thr, uint32_t* eax, Counters* counters,
                  const Snapshot* snapshot = nullptr,
                  CostRowDispatcher dispatch = nullptr, void* dispatchContext = nullptr, bool owned = false, bool targets = false) {
    const bool timed = kntwr_attribution::enabled && counters;
    const uint64_t t0 = timed ? __rdtsc() : 0;
    const bool census = counters && counters->profile != 0;
    const bool tel = counters && counters->telemetry != 0;   // INPUT flag: survives the clear below
    if (counters) {
        std::memset(counters, 0, sizeof(*counters));
        counters->profile = census ? 1u : 0u;
        counters->telemetry = tel ? 1u : 0u;
    }
    uint32_t m = 0;
    if (!eax) return Fail(counters, kReasonEnv);
    // 50009D / 5003BD pass two null pointers for an empty list. The
    // native loop still visits its static guard and reports completion.
    const bool emptyTargets = targets && !begin && !end && ctx;
    if (!emptyTargets) {
        if (const FallbackReason r = Check(env, ctx, begin, end, &m, snapshot != nullptr, targets ? w.capacity : kMaxM))
            return Fail(counters, r);
    }
    if (replicate) {
        if (!env.listGlobal || !env.alloc || !env.release || !env.listGuard) return Fail(counters, kReasonEnv);
        if (!ListInitialized(env)) return Fail(counters, kReasonGuard);
        if (env.listGlobal[1] != 0) return Fail(counters, kReasonListState);
    }
    const float def = ctx[0], nos = ctx[1];
    const bool simd = (policy == kSimd || policy == kSimdSse || policy == kSimdAvx2 || policy == kPruned || policy == kIndexed) && limit == 0 && !census;
    const bool useAvx2 = policy != kSimdSse && w.avx2 != 0;
    if (simd) {                                              // packed path preconditions: nothing written yet on failure
        if ((_mm_getcsr() & 0x1F80u) != 0x1F80u) return Fail(counters, kReasonFpEnv);   // an unmasked exception could trap in garbage lanes
        if (!(def >= -FLT_MAX) || !(nos >= -FLT_MAX) || !(env.pairWeight >= 0.0f)) return Fail(counters, kReasonCtx);
    }

    w.targets = targets;
    if (targets) {
        // x87 squares a binary32 input. With round-to-nearest, its exact
        // product is representable in 53 bits, then rounded once to float.
        uint16_t cw;
        __asm fnstcw cw
        if ((cw & 0xC3F) != 0x3F || (_mm_getcsr() & 0xE040u)) return Fail(counters,kReasonFpEnv);
        if (!simd || !GatherTargets(w,env,begin,m)) return Fail(counters,kReasonEnv);
    } else if (snapshot) GatherSnapshot(w, *snapshot, begin, m);
    else Gather(w, env, begin, m);
    const uint64_t t1 = timed ? __rdtsc() : 0;
    Totals tot;
    uint32_t filledRows = 0;
    if (simd) {
        const uint64_t f0 = timed ? __rdtsc() : 0;
        PrepareCostRows(w, env, def, m, owned);
        w.compact=env.compactPairs && !targets && !owned && !snapshot && !dispatch && !env.rows && !tel &&
            policy==kIndexed && m>=128 && def==0 && thr==FLT_MAX && env.one==1.f && !(_mm_getcsr()&0xE040u);
        if (w.compact) for (uint32_t i=0;i<m;++i) if (!w.manPtr[i] || !w.hasSlot[i]) { w.compact=false; break; }
        if (env.rows && !owned && !snapshot && m >= 128) {
            dispatch = env.rows;
            dispatchContext = env.rowContext;
        }
        if (w.compact || (!m && !dispatch)) {
            w.rowBlocks = 0;
            if (counters) counters->compactPairs = w.compact;
        }
        bool filled = !w.rowBlocks || (dispatch ? dispatch(dispatchContext, w, w.rowBlocks) : FillCostRowBlocks(w, 0, w.rowBlocks));
        if (filled) {
            for (uint32_t block = 0; block < w.rowBlocks; ++block)
                if (!w.rowDone[block]) { filled = false; break; }
        }
        filledRows = w.rowBlocks * 4u;
        w.rowBlocks = 0;
        if (owned && !CanonicalOwnedFp()) return Fail(counters, kReasonFpEnv);
        if (!filled) {
            if (kntwr_capacity::active) RecordTables(w, m, true, 0, false);
            return Fail(counters, kReasonDispatch);
        }
        if (timed) tot.fillTicks = __rdtsc() - f0;
        if (env.spatialSeed && !owned && !snapshot && m>=128 && def==0 && thr==FLT_MAX) {
            const auto seed=Seed(w,m,env.jointSeed);
            if (counters) {
                counters->seedResult=seed;
                counters->seeded=seed>=SeedAccepted;
            }
            // The command just materialized these slots. No other unit
            // can observe a partial permutation during this synchronous pass.
            // A null target is a native no-slot penalty, not a geometric
            // candidate. Keep the original sequence on sparse slot sets.
            if (env.searchGroups && m>=384 && !std::memchr(w.hasSlot,0,m)) {
                const uint32_t groups=(m+95)/96;
                env.searchGroups(env.rowContext,w,groups);
                if (counters) counters->grouped=true;
            }
        }
    }
    if (simd) {
        if (w.compact) RunSimd<false,false,false,false,true>(w,env,def,nos,m,thr,tot);
        else if (policy == kIndexed && !tel && def >= 0 && env.one == 1.0f) {
            if (useAvx2) RunSimd<true, false, true, true>(w, env, def, nos, m, thr, tot);
            else RunSimd<false, false, true, true>(w, env, def, nos, m, thr, tot);
        } else if (policy == kPruned && !tel && def >= 0 && env.one == 1.0f) {
            if (useAvx2) RunSimd<true, false, true>(w, env, def, nos, m, thr, tot);
            else RunSimd<false, false, true>(w, env, def, nos, m, thr, tot);
        }
        else if (useAvx2) { if (tel) RunSimd<true, true>(w, env, def, nos, m, thr, tot); else RunSimd<true, false>(w, env, def, nos, m, thr, tot); }
        else { if (tel) RunSimd<false, true>(w, env, def, nos, m, thr, tot); else RunSimd<false, false>(w, env, def, nos, m, thr, tot); }
    }
    else if (census) RunScalar<true>(w, env, def, nos, m, limit, thr, tot);
    else RunScalar<false>(w, env, def, nos, m, limit, thr, tot);
    const uint64_t t2 = timed ? __rdtsc() : 0;
    if (kntwr_capacity::active) RecordTables(w, m, simd, filledRows, true);

    if (replicate) ReplicateListGrowth(env, m);              // same allocator calls, same order as the native pushes
    for (uint32_t i = 0; i < m; ++i) {                       // commit: slots never change
        begin[i].man = w.curMan[i] >= 0 ? w.manPtr[w.curMan[i]] : 0u;
        begin[i].cost = w.cost[i];
    }
    *eax = (tot.iter & 0xFFFFFF00u) | tot.done;              // 0x502BD5: MOV AL,[done] over EAX = iter
    if (counters) {
        counters->m = m;
        counters->evals = tot.evals;
        counters->distinct = tot.distinct;
        counters->iterations = tot.iter;
        counters->swaps = tot.swaps;
        counters->steep = env.steep && !targets && simd && m>=128 && tot.swaps>m;
        counters->removals = tot.removals;
        counters->scans = tot.scans;
        if (timed) {
            counters->gatherTicks = t1 - t0;
            counters->fillTicks = tot.fillTicks;
            counters->loopTicks = t2 - t1;                   // kSimd: includes its table fill
            counters->totalTicks = __rdtsc() - t0;
        }
    }
    return kSolved;
}

}  // namespace

// Each job owns every slot with one fixed residue, independent of pool
// size. Best positive gain wins; equal gains retain the first candidate.
// RunSimd subsequently resolves exchanges between groups, using the same
// cost table and strict acceptance rule. No cross-group writes or merges.
void SearchGroup(Workspace& w,uint32_t group,uint32_t groups) {
    const uint32_t n=w.rowM, stride=w.rowStride;
    if (w.compact) {
        // The group owns this residue. Keep the current costs local to
        // its slots rather than filling the unrelated cross-group pairs.
        for (uint32_t i=group;i<n;i+=groups) w.cost[i]=PosedCost(w,w.curMan[i],i);
        for (uint32_t i=group;i<n;i+=groups) {
            const auto a=w.curMan[i];
            const float cost=w.cost[i];
            if (!(cost>0 && cost<FLT_MAX)) continue;
            uint32_t winner=i;
            float gain=0,left=0,right=0;
            for (uint32_t j=group;j<n;j+=groups) {
                const auto b=w.curMan[j];
                if (i==j || !(w.cost[j]<FLT_MAX)) continue;
                const float ax=w.slot[j].x-w.man[a].x,az=w.slot[j].z-w.man[a].z;
                const float bx=w.slot[i].x-w.man[b].x,bz=w.slot[i].z-w.man[b].z;
                const float before=cost+w.cost[j];
                if (!(before>((ax*ax+az*az)+(bx*bx+bz*bz)))) continue;
                const float l=PosedCost(w,b,i),r=PosedCost(w,a,j),delta=before-(l+r);
                if (delta>gain) { gain=delta; winner=j; left=l; right=r; }
            }
            if (winner!=i) {
                w.curMan[i]=w.curMan[winner]; w.curMan[winner]=a;
                w.cost[i]=left; w.cost[winner]=right;
            }
        }
        return;
    }
    for (uint32_t i=group;i<n;i+=groups) {
        const auto a=w.curMan[i];
        if (a<0 || !w.hasSlot[i]) continue;
        const auto* row=w.table+a*stride;
        const auto* column=w.tableT+i*w.manStride;
        const float cost=row[i];
        if (!(cost>0 && cost<FLT_MAX)) continue;
        float gain=0;
        uint32_t winner=i;
        for (uint32_t j=group;j<n;j+=groups) {
            const auto b=w.curMan[j];
            if (b<0 || j==i || !w.hasSlot[j]) continue;
            const float other=w.table[b*stride+j];
            if (!(other<FLT_MAX)) continue;
            const float improvement=(cost+other)-(row[j]+column[b]);
            if (improvement>gain) { gain=improvement; winner=j; }
        }
        if (winner!=i) {
            w.curMan[i]=w.curMan[winner];
            w.curMan[winner]=a;
        }
    }
}

Outcome SolveTargets(Policy policy, Workspace& w, const Env& env, const float* ctx, Entry12* begin, Entry12* end,
                     uint32_t* eax, Counters* counters) {
    return SolveImpl(policy, true, w, env, ctx, begin, end, 0, FLT_MAX, eax, counters, nullptr, nullptr, nullptr, false, true);
}

Outcome Solve(Workspace& w, const Env& env, const float* ctx, Entry12* begin, Entry12* end, uint32_t limit, float thr,
              uint32_t* eax, Counters* counters) {
    return SolveImpl(kSimd, true, w, env, ctx, begin, end, limit, thr, eax, counters);
}

Outcome SolveCopy(Workspace& w, const Env& env, const float* ctx, Entry12* copyBegin, Entry12* copyEnd, uint32_t limit,
                  float thr, uint32_t* eax, Counters* counters) {
    return SolveImpl(kSimd, false, w, env, ctx, copyBegin, copyEnd, limit, thr, eax, counters);
}

Outcome SolveGathered(Workspace& w, const Snapshot& snapshot, const float* ctx, Entry12* begin, Entry12* end,
                      uint32_t limit, float thr, uint32_t* eax, Counters* counters) {
    if (!snapshot.manX || !snapshot.manZ || !snapshot.manAngle || !snapshot.slotX || !snapshot.slotZ ||
        !snapshot.angleTable) return kFallback;
    Env env = {};
    env.angleTable = snapshot.angleTable;
    env.zero = snapshot.zero;
    env.one = snapshot.one;
    env.pairWeight = snapshot.pairWeight;
    return SolveImpl(kSimd, false, w, env, ctx, begin, end, limit, thr, eax, counters, &snapshot);
}

Outcome SolveGatheredOwned(Workspace& w, const Snapshot& snapshot, uint32_t manCount, uint32_t slotCount,
                           const float* ctx, Entry12* begin, Entry12* end, uint32_t limit, float thr,
                           uint32_t* eax, CostRowDispatcher dispatch, void* dispatchContext, Counters* counters) {
    if (manCount > kMaxM) return Fail(counters, kReasonTooLarge);
    if (!snapshot.manX || !snapshot.manZ || !snapshot.manAngle || !snapshot.slotX || !snapshot.slotZ ||
        !snapshot.angleTable) return Fail(counters, kReasonEnv);
    Env env = {};
    env.angleTable = snapshot.angleTable;
    env.zero = snapshot.zero;
    env.one = snapshot.one;
    env.pairWeight = snapshot.pairWeight;
    uint32_t m = 0;
    if (const FallbackReason r = Check(env, ctx, begin, end, &m, true)) return Fail(counters, r);
    for (uint32_t i = 0; i < m; ++i)
        if (begin[i].man > manCount || begin[i].slot > slotCount) return Fail(counters, kReasonShape);
    if (!CanonicalOwnedFp()) return Fail(counters, kReasonFpEnv);
    return SolveImpl(kSimdSse, false, w, env, ctx, begin, end, limit, thr, eax, counters,
                     &snapshot, dispatch, dispatchContext, true);
}

Outcome SolveWith(Policy policy, bool replicateList, Workspace& w, const Env& env, const float* ctx, Entry12* begin,
                  Entry12* end, uint32_t limit, float thr, uint32_t* eax, Counters* counters) {
    return SolveImpl(policy, replicateList, w, env, ctx, begin, end, limit, thr, eax, counters);
}

}  // namespace ntw_solver
