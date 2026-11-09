#include "native_brain_hot_step.h"
#include "native_brain_hot_helpers.h"
#include "../battle/native_battle_state.h"
#include "../battle/native_battle_brain.h"
#include "../battle/native_battle_intent.h"
#include "../battle/native_battle_schedule.h"
#include "../battle/native_battle_identity.h"
#include "../formation/native_formation_layout.h"

#if !defined(_M_IX86)
#error "native_brain_hot_step must be built for Win32 x86"
#endif

#include <emmintrin.h>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cstdlib>

namespace kntwr_battle {
// Owner-only census; the six payload counters follow the collision-stream wire.
struct alignas(8) BrainCensusProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t occurrences = 0, canreadahead_pass = 0, first_fail_clauses = 0;
    std::uint64_t pure_arm_eligible = 0, opaque_rng_arms = 0, owner_ordered_arms = 0;
};
static_assert(sizeof(BrainCensusProbe) == 64 && alignof(BrainCensusProbe) == 8 &&
    offsetof(BrainCensusProbe, version) == 0 && offsetof(BrainCensusProbe, sequence) == 4 &&
    offsetof(BrainCensusProbe, completed) == 8 && offsetof(BrainCensusProbe, occurrences) == 16 &&
    offsetof(BrainCensusProbe, canreadahead_pass) == 24 && offsetof(BrainCensusProbe, first_fail_clauses) == 32 &&
    offsetof(BrainCensusProbe, pure_arm_eligible) == 40 && offsetof(BrainCensusProbe, opaque_rng_arms) == 48 &&
    offsetof(BrainCensusProbe, owner_ordered_arms) == 56, "Brain census wire must stay exactly 64 bytes");
static_assert(std::atomic<std::uint32_t>::is_always_lock_free, "Brain census sequence must not add locks");
BrainCensusProbe g_brain_census_probe;

// C4 diagnostics use separate, frozen <II7Q> wires; never extend the census.
struct alignas(8) BrainScaffoldProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t values[6]{};
};
static_assert(sizeof(BrainScaffoldProbe) == 64 && alignof(BrainScaffoldProbe) == 8 &&
    offsetof(BrainScaffoldProbe, version) == 0 && offsetof(BrainScaffoldProbe, sequence) == 4 &&
    offsetof(BrainScaffoldProbe, completed) == 8 && offsetof(BrainScaffoldProbe, values) == 16,
    "Brain scaffold wires must stay exactly 64 bytes");
BrainScaffoldProbe g_brain_reestablish_by_site[4];
BrainScaffoldProbe g_brain_vtable_targets[16];
BrainScaffoldProbe g_brain_leaf_probe;
BrainScaffoldProbe g_brain_callee_probe;
BrainScaffoldProbe g_brain_mask_probe;
BrainScaffoldProbe g_brain_mask_histogram[43];
BrainScaffoldProbe g_brain_mask_callees[11];
BrainScaffoldProbe g_brain_draw_probe[40];
}

#pragma fenv_access(on)

namespace kntwr_brain_hot_step {
namespace {

using U = uint32_t;
using B = unsigned char;

struct Addresses {
    U image_base;
    U fn_679300;
    U fn_63c440;
    U fn_679c50;
    U fn_66eeb0;
    U fn_e5f760;
    U fn_10f1160;
    U fn_659480;
    U fn_7fd070;
    U fn_80e9d0;
    U fn_66c160;
    U fn_663730;
    U fn_62dff0;
    U fn_6666e0;
    U fn_6718f0;
    U fn_658c50;
    U fn_64de80;
    U fn_602e00;
    U fn_805880;
    U fn_53eee0;
    U fn_6e9da0;
    U fn_639200;
    U fn_55ac60;
    U false_byte, null_word, identity, true_byte;
    uint8_t leaf_proof;
    bool mode_proof, item_proof, getter_proof;
    uint8_t guard_proof;
    bool owner_proof, holder_proof, unit_proof, holder_byte_proof, loader_proof;
    bool bound;
};

Addresses g{};
bool g_ordered = false;

struct CensusCounters {
    uint64_t occurrences = 0, canreadahead_pass = 0, pure_arm_eligible = 0;
    uint64_t opaque_rng_arms = 0, owner_ordered_arms = 0;
    uint8_t first_fail[6]{};
};
CensusCounters g_census{};
bool g_census_active = false;
// Last predicate result is consumed only when the owner admits that occurrence.
// Speculative scans that break before admission therefore never count twice.
U g_first_fail = 6;

// Flatten g_brain_reestablish_by_site's four six-counter payloads in this order.
// Lane 22 is pass-end materialization; lane 23 counts AllQuiet memo misses.
enum class FpSite : U {
    Scope, CallVoid, CallByte, CallWord, CallOne, CallTwo, CallWordTwo,
    TerrainHeightNative, TerrainHeightTail, TerrainQuery, TerrainInteraction,
    TerrainAdjust, ClipVector, DriverAnimation, BeforeContinue, BeforeFatigue,
    FatigueNative, BeforeHeading, BeforeFinish, ForeignEntry, ForeignReturn, DeferredLeaf, PassEnd,
    AllQuietMemoMiss, Count
};
static_assert(static_cast<U>(FpSite::Count) <= 24, "FP sites must fit the frozen scaffold wires");
struct ScaffoldCounters {
    uint64_t reestablish[24]{};
    // Slots E8, EC, F0, 108, A8; payload = total, false, null, identity,
    // owned-fatigue (670F40), other. Only authenticated leaves enter leaf bins.
    uint64_t targets[16][6]{};
    // AllQuiet invocations, AllQuiet sites, AllQuiet leaf hits,
    // all void-leaf hits, all byte-leaf hits, all word-leaf hits.
    uint64_t leaves[6]{};
    uint64_t guard_canonical_skips = 0, allquiet_memo_hits = 0;
};
ScaffoldCounters g_scaffold{};
bool g_scaffold_active = false;
struct MaskBucket { U mask = 0, count = 0; };
static_assert(sizeof(MaskBucket) * 256 == 2048, "P2b histogram is exactly 2KB");
struct MaskCounters {
    MaskBucket histogram[256]{};
    uint64_t called[32]{}, quiet[32]{}, native[32]{}, draws[40][5]{};
    uint64_t occurrences = 0, all_quiet = 0, all_four = 0, riders = 0, overflow = 0;
    uint64_t unclassified = 0, true_native = 0;
};
MaskCounters g_masks{};
U g_occ_mask = 0, g_quiet_mask = 0, g_nonquiet_mask = 0, g_pending_mask = 0, g_soldier = 0;
bool g_occ_live = false, g_rider = false, g_kernel_shadow = false;
bool g_now_valid = false;
U g_now_tick = 0, g_now_dt = 0;
float g_now_value = 0.0f;
KernelDiagnostics g_kernel_diagnostics{};
constexpr U kCalleeVas[16] = {0x63C440, 0x62DFF0, 0x6718F0, 0x658C50,
    0x602E00, 0x805880, 0x53EEE0, 0x6E9DA0, 0x639200, 0x55AC60,
    0xE202F0, 0xE31490, 0, 0, 0x64DE80, 0};
constexpr U kSmallMask = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 4);
// One owner-pass debt bit for native tails, elided leaves and owned FP status.
// No native entry or owned numeric frontier may execute with debt outstanding.
bool g_fp_dirty = false;
inline void CountFp(FpSite site) {
    if (g_scaffold_active) ++g_scaffold.reestablish[static_cast<U>(site)];
}
bool ReadAheadFailure(U clause) {
    g_first_fail = clause;
    return false;
}
void Reestablish(FpSite site) {
    if (!g_ordered) return;
    CountFp(site);
    const uint16_t control = 0x027F;
    __asm {
        fnclex
        fldcw word ptr [control]
    }
    _mm_setcsr(0x1F80);
    g_fp_dirty = false;
}
inline void DeferFpReset() {
    if (g_ordered) g_fp_dirty = true;
}
inline void AuditFpFrontier() {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!g_ordered) return;
    uint16_t control;
    __asm { fnstcw word ptr [control] }
    if (control != 0x027F || (_mm_getcsr() & 0xFFC0u) != 0x1F80u) std::abort();
#endif
}
inline void PrepareFp(FpSite site) {
    if (g_fp_dirty) Reestablish(site);
    // Elided regions may retain status debt, never control debt past the next
    // ordered native/owned frontier (including OrderedScope's pass-end frontier).
    AuditFpFrontier();
}
inline void PrepareNativeEntry() {
    PrepareFp(FpSite::DeferredLeaf);
}

// Guards need canonical SSE controls, not fresh sticky flags. A canonical
// owner envelope therefore needs no LDMXCSR pair; defer any new status to the
// next ordered frontier. Outside that envelope, probes restore the full image.
struct GuardMxcsr {
    const U saved = _mm_getcsr();
    const bool skip = g_ordered && (saved & 0xFFC0u) == 0x1F80u;
    GuardMxcsr() {
        if (!skip) _mm_setcsr(0x1F80);
        else if (g_scaffold_active) ++g_scaffold.guard_canonical_skips;
    }
    ~GuardMxcsr() {
        if (!skip) _mm_setcsr(saved);
        else DeferFpReset();
    }
};

inline U V(U address) { return address + g.image_base - 0x400000u; }
inline U& D(U address) { return *reinterpret_cast<U*>(address); }
inline uint16_t& W(U address) { return *reinterpret_cast<uint16_t*>(address); }
inline B& Byte(U address) { return *reinterpret_cast<B*>(address); }
inline float& F(U address) { return *reinterpret_cast<float*>(address); }

enum class Leaf : uint8_t { None, FalseByte, NullWord, Identity, TrueByte };
inline Leaf AuthenticatedLeaf(U fn) {
    if (fn == g.false_byte && (g.leaf_proof & 1u)) return Leaf::FalseByte;
    if (fn == g.null_word && (g.leaf_proof & 2u)) return Leaf::NullWord;
    if (fn == g.identity && (g.leaf_proof & 4u)) return Leaf::Identity;
    if (fn == g.true_byte && (g.leaf_proof & 8u)) return Leaf::TrueByte;
    return Leaf::None;
}

// A sweep-local, bounded memo of fully authenticated immutable vtables only.
// Unknown/native targets never enter it: their calls may mutate later slots.
struct AllQuietMemo {
    U table = 0;
    U targets[3]{};
    Leaf leaves[3]{};
};
AllQuietMemo g_allquiet_memo[32]{};
inline void ElideLeaf(U result_kind) {
    if (g_scaffold_active) ++g_scaffold.leaves[result_kind];
}
inline void CountVirtual(U offset, U fn) {
    if (!g_scaffold_active) return;
    U slot;
    switch (offset) {
    case 0xE8: slot = 0; break;
    case 0xEC: slot = 1; break;
    case 0xF0: slot = 2; break;
    case 0x108: slot = 3; break;
    case 0xA8: slot = 4; break;
    default: return;
    }
    auto& counts = g_scaffold.targets[slot];
    ++counts[0];
    const Leaf leaf = AuthenticatedLeaf(fn);
    const U bucket = leaf == Leaf::TrueByte ? 5u :
        leaf != Leaf::None ? static_cast<U>(leaf) : fn == V(0x670F40) ? 4u : 5u;
    ++counts[bucket];
}
// Rows 5..15 are frontier identities, never claims of nested dispatch.
void SampleSlot(U row, U receiver, U offset) {
    if (!receiver) return;
    const U table = D(receiver), address = table + offset;
    const U begin = V(0x1307000), end = begin + 0x146236;
    auto& counts = g_scaffold.targets[row];
    if (address < table || address < begin || address > end - 4u) { ++counts[5]; return; }
    const Leaf leaf = AuthenticatedLeaf(D(address));
    const U bucket = leaf == Leaf::FalseByte ? 0u : leaf == Leaf::NullWord ? 1u :
        leaf == Leaf::Identity ? 2u : leaf == Leaf::TrueByte ? 3u : 4u;
    ++counts[bucket];
}
void SampleFrontier(U fn, U receiver) {
    if (fn == g.fn_639200) {
        SampleSlot(7, receiver, 0x30);
        SampleSlot(8, receiver, 0x28);
    } else if (fn == g.fn_658c50) {
        SampleSlot(9, receiver, 0x138);
        SampleSlot(10, receiver, 0x150);
        SampleSlot(11, receiver, 0x128);
        SampleSlot(12, receiver, 0x12C);
        SampleSlot(13, D(receiver + 0x1EC), 0x98);
    } else if (fn == g.fn_602e00) {
        SampleSlot(14, receiver, 0);
        SampleSlot(15, receiver, 4);
    }
}
inline U SlotMask(U offset, bool node = false) {
    if (node) {
        switch (offset) {
        case 0x18: return 1u << 23;
        case 0x20: return 1u << 24;
        case 0x30: return 1u << 25;
        case 0x28: return 1u << 26;
        default: break;
        }
    }
    switch (offset) {
    case 0xA8: return 1u << 12;
    case 0x0C: return 1u << 13;
    case 0xE8: return 1u << 16;
    case 0xEC: return 1u << 17;
    case 0xF0: return 1u << 18;
    case 0x108: return 1u << 19;
    case 0x1A8: return 1u << 20;
    case 0x138: return 1u << 21;
    case 0x150: return 1u << 22;
    case 0x1B0: return 1u << 27;
    case 0x1A4: return 1u << 28;
    case 0x128: return 1u << 29;
    case 0x12C: return 1u << 30;
    default: return 1u << 31;
    }
}
inline U CalleeMask(U fn) {
    for (U bit = 0; bit < 16; ++bit)
        if (kCalleeVas[bit] && fn == V(kCalleeVas[bit])) return 1u << bit;
    return 0;
}
void FoldOccurrence() {
    if (!g_occ_live) return;
    g_quiet_mask &= ~g_nonquiet_mask;
    ++g_masks.occurrences;
    if ((g_occ_mask & ~g_quiet_mask) == 0) ++g_masks.all_quiet;
    if ((g_occ_mask & kSmallMask) == kSmallMask &&
        (g_quiet_mask & kSmallMask) == kSmallMask) ++g_masks.all_four;
    if (g_rider) ++g_masks.riders;
    U slot = (g_occ_mask * 2654435761u) >> 24;
    for (U n = 0; n < 256; ++n, slot = (slot + 1) & 255u) {
        auto& bucket = g_masks.histogram[slot];
        if (!bucket.count || bucket.mask == g_occ_mask) {
            bucket.mask = g_occ_mask;
            if (bucket.count != 0xFFFFFFFFu) ++bucket.count;
            else ++g_masks.overflow;
            return;
        }
    }
    ++g_masks.overflow;
}
inline float ProbeNow(U root) {
    const U tick = D(D(root + 8) + 0x58);
    const U dt = D(V(0x131A7B0));
    if (g_now_valid && tick == g_now_tick && dt == g_now_dt) return g_now_value;
    const __m128d n = _mm_cvtepi32_pd(_mm_cvtsi32_si128(static_cast<int>(tick)));
    const float time = _mm_cvtss_f32(_mm_cvtpd_ps(_mm_add_sd(n,
        _mm_set_sd(tick >> 31 ? 4294967296.0 : 0.0))));
    g_now_tick = tick;
    g_now_dt = dt;
    g_now_valid = true;
    g_now_value = _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(time), _mm_set_ss(F(V(0x131A7B0)))));
    return g_now_value;
}
inline bool Above(float a, float b) {
    B result;
    __asm { movss xmm0, a }
    __asm { comiss xmm0, b }
    __asm { seta result }
    return result != 0;
}
inline bool AboveEqual(float a, float b) {
    B result;
    __asm { movss xmm0, a }
    __asm { comiss xmm0, b }
    __asm { setae result }
    return result != 0;
}
inline bool SlotTarget(U receiver, U offset, U target) {
    const U table = D(receiver), address = table + offset;
    const U begin = V(0x1307000), end = begin + 0x146236;
    return address >= table && address >= begin && address <= end - 4u &&
        D(address) == V(target);
}
// region-misc-630000-6b0000.asm:8367-8427. M=[[A+28]+8]:
// only +5F8 is owned; selector bodies are pinned at Bind, live slots here.
bool OwnerState(U receiver, U& result) {
    if (!g_ordered || !g.owner_proof || D(receiver + 0x10) ||
        !SlotTarget(receiver, 0x30, 0x663FF0) ||
        !SlotTarget(receiver, 0x28, 0x6387D0)) return false;
    const GuardMxcsr fp;
    const bool ground = AboveEqual(0.0f, F(receiver + 0x4C));
    const U model = D(D(receiver + 0x28) + 8);
    result = ground ? (Byte(D(model + 0x64) + 0x2C) == 0 ? 0x14u : 0x11u) :
        D(D(D(model) + 0x281AC) + 0x28) == 1 ? 0xCu : D(receiver + 0x19C);
    return true;
}
// region-unit-520000-5c0000.asm:35284-35309,68633-68659,68897-68910.
// 55AB80 uses SETA after CMP DWORD,0: unsigned nonzero, not signed >0.
bool OwnedPredicate(U fn, U receiver, B& result) {
    if (!g_ordered) return false;
    if (fn == g.fn_805880 && g.holder_proof) {
        result = 0;
        if (Byte(receiver + 0x8F) != 1 || Byte(receiver + 0x18) != 0) return true;
        if ((g.leaf_proof & 2u) && SlotTarget(receiver + 8, 0x14, 0x461180)) return true;
        if (g.holder_byte_proof && SlotTarget(receiver + 8, 0x14, 0x55C3E0)) {
            result = Byte(receiver + 0x50);
            return true;
        }
    } else if (fn == g.fn_53eee0 && g.unit_proof && !D(receiver + 0x930)) {
        const U state = D(receiver + 0xAA0);
        bool f = state != 0 && state != 2;
        if (f) {
            const U mode = D(receiver + 0xC2C);
            const U manager = D(D(D(receiver + 0xC00) + 8) + 0xB0);
            f = !(Byte(manager + 0x2704) != 0 && (mode == 2 || mode == 3)) &&
                mode != 4 && D(receiver + 0x2CC) != 0;
        }
        result = !f && state != 0;
        return true;
    }
    return false;
}
// Probe-only guards restore the complete MXCSR outside an ordered owner scope.
// Inside one, canonical controls permit status debt until the next frontier.
bool GuardQuiet(U fn, U receiver, bool elided, U& arm) {
    if (elided) return true;
    if (fn == g.fn_6718f0) {
        const U state = D(receiver + 0x224);
        return (state != 0 && state != 0xC) || (state == 0 && Byte(receiver + 0x5C0) == 0);
    }
    if (fn != g.fn_63c440 && fn != g.fn_62dff0 && fn != g.fn_602e00) return false;
    if (fn == g.fn_63c440 && Byte(receiver + 0xEC) != 1) return true;
    if (fn == g.fn_62dff0 && (D(receiver + 0x1B8) == 0xD || D(receiver + 0x18) != 0)) return true;
    const GuardMxcsr fp;
    bool quiet = false;
    if (fn == g.fn_63c440) {
        const float now = ProbeNow(D(receiver + 0x28));
        quiet = !Above(F(receiver + 0x4EC), now) || D(receiver + 0x4E8) == 0;
        if (!quiet) {
            const U table = reinterpret_cast<U>(ntw_formation_layout::NativeAngleTable(g.image_base));
            const U angle = W(receiver + 0x64) * 8u;
            const __m128 dz = _mm_sub_ss(_mm_set_ss(F(receiver + 0x1CC)), _mm_set_ss(F(receiver + 0x50)));
            const __m128 dx = _mm_sub_ss(_mm_set_ss(F(receiver + 0x1C8)), _mm_set_ss(F(receiver + 0x48)));
            const __m128 dot = _mm_add_ss(_mm_mul_ss(_mm_set_ss(F(table + angle + 4)), dz),
                _mm_mul_ss(dx, _mm_set_ss(F(table + angle))));
            quiet = !Above(0.0f, _mm_cvtss_f32(dot));
        }
    } else if (fn == g.fn_62dff0) {
        const __m128 scale = _mm_set_ss(F(receiver + 0x6C));
        const __m128 x = _mm_mul_ss(_mm_set_ss(F(receiver + 0xC8)), scale);
        const __m128 z = _mm_mul_ss(_mm_set_ss(F(receiver + 0xCC)), scale);
        const float speed = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(x, x), _mm_mul_ss(z, z)));
        quiet = kntwr_brain_hot_helpers::guard::OrderedZero(speed) ||
            !(Above(speed, F(V(0x1335A54))) || Above(speed, F(V(0x1335A44))) ||
              Above(speed, F(V(0x1325D48))) || Above(speed, F(V(0x1325D20))));
    } else {
        const float now = ProbeNow(D(receiver + 4));
        // COMISS/JB skips providers on unordered as well as ordered-less.
        const bool first = _mm_comige_ss(_mm_set_ss(now), _mm_set_ss(F(receiver + 8))) != 0;
        const bool second = _mm_comige_ss(_mm_set_ss(now), _mm_set_ss(F(receiver + 0xC))) != 0;
        arm = 36u + static_cast<U>(first) + 2u * static_cast<U>(second);
        quiet = !first && !second;
    }
    return quiet;
}
inline U LcgAddress() {
    if (!g_soldier) return 0;
    const U root = D(g_soldier + 0x28);
    const U model = root ? D(root + 8) : 0;
    return model ? model + 0x50 : 0;
}
struct CallProbe {
    U mask = 0, lcg = 0, before = 0, arm = 40;
    explicit CallProbe(U fn, U receiver, bool elided, U argument = 0) {
        if (!g_scaffold_active) { g_pending_mask = 0; return; }
        SampleFrontier(fn, receiver);
        if (fn == g.true_byte && !elided) ++g_masks.true_native;
        mask = CalleeMask(fn) | g_pending_mask;
        g_pending_mask = 0;
        if (!mask) { mask = 1u << 15; ++g_masks.unclassified; }
        if (fn == g.fn_658c50) arm = 32u + 2u * (argument != 0) + (D(receiver + 0x1EC) != 0);
        const bool quiet = GuardQuiet(fn, receiver, elided, arm);
        g_occ_mask |= mask;
        if (quiet) g_quiet_mask |= mask;
        if (!quiet) g_nonquiet_mask |= mask;
        // A repeated bit is quiet only if EVERY invocation was quiet.
        for (U bit = 0; bit < 32; ++bit) if (mask & (1u << bit)) {
            ++g_masks.called[bit];
            if (quiet) ++g_masks.quiet[bit];
            if (!elided) ++g_masks.native[bit];
        }
        if (!elided) {
            lcg = LcgAddress();
            if (lcg) before = D(lcg);
        }
    }
    void Finish() const {
        if (!mask) return;
        U bin = 4;
        if (lcg) {
            const U after = D(lcg);
            U state = before;
            for (U n = 0; n <= 8; ++n) {
                if (state == after) { bin = n < 3 ? n : 3; break; }
                state = state * 0x343FDu + 0x269EC3u;
            }
        }
        for (U bit = 0; bit < 32; ++bit)
            if (mask & (1u << bit)) ++g_masks.draws[bit][bin];
        if (arm < 40) ++g_masks.draws[arm][bin];
    }
};
void ShadowFailure() {
    ++g_kernel_diagnostics.shadow_mismatches;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    std::abort();
#endif
}
// Qualification oracle also covers K1. Snapshot after the owned timer write:
// rerunning stock must reproduce that value and leave every other byte intact.
template<class Invoke> void ShadowElision(U receiver, Invoke invoke, U expected, bool byte_result) {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!g_kernel_shadow) return;
    B row[0x700];
    const U soldier = g_soldier ? g_soldier : receiver;
    std::memcpy(row, reinterpret_cast<const void*>(soldier), sizeof(row));
    B timer_before[0x40];
    const U timer = g_soldier ? D(g_soldier + 0x518) : 0;
    if (timer) std::memcpy(timer_before, reinterpret_cast<const void*>(timer), sizeof(timer_before));
    const U lcg = LcgAddress(), before = lcg ? D(lcg) : 0;
    PrepareNativeEntry();
    const U result = invoke();
    ++g_kernel_diagnostics.shadow_checks;
    if (std::memcmp(row, reinterpret_cast<const void*>(soldier), sizeof(row)) ||
        (timer && std::memcmp(timer_before, reinterpret_cast<const void*>(timer), sizeof(timer_before))) ||
        (lcg && before != D(lcg)) || (byte_result ? B(result) != B(expected) : result != expected))
        ShadowFailure();
    uint16_t cw;
    __asm { fnstcw word ptr [cw] }
    if (cw != 0x027F || (_mm_getcsr() & ~0x3Fu) != 0x1F80) ShadowFailure();
    // Native oracle execution is qualification-only and must not leak flags.
    Reestablish(FpSite::DeferredLeaf);
#else
    (void)receiver; (void)invoke; (void)expected; (void)byte_result;
#endif
}
inline void CountKernel(bool elided) {
    if (g_scaffold_active || g_kernel_shadow) {
        if (elided) ++g_kernel_diagnostics.elided;
        else ++g_kernel_diagnostics.native_calls;
    }
}
// Owner-inline K1. Evaluate with canonical SSE controls without materializing
// x87 debt; newly generated sticky flags share the pass's deferred-reset debt.
__forceinline bool SmallQuiet(U fn, U receiver, float& timer_value) {
    if (!g_ordered) return false; // K1 belongs only to the canonical owner pass.
    const U bit = fn == g.fn_63c440 ? 1u : fn == g.fn_62dff0 ? 2u :
        fn == g.fn_6718f0 ? 4u : fn == g.fn_602e00 ? 8u : 0u;
    if (!(g.guard_proof & bit)) return false;
    if (bit == 4u) {
        const U state = D(receiver + 0x224);
        return (state != 0 && state != 0xC) || (!state && !Byte(receiver + 0x5C0));
    }
    if (bit == 1u && Byte(receiver + 0xEC) != 1) return true;
    if (bit == 2u && (D(receiver + 0x1B8) == 0xD || D(receiver + 0x18) != 0)) return true;
    const GuardMxcsr fp;
    bool quiet;
    if (bit == 1u) {
        quiet = !kntwr_brain_hot_helpers::guard::AgentActive(receiver,
            ProbeNow(D(receiver + 0x28)), V(0x176CFF8));
    } else if (bit == 2u) {
        namespace G = kntwr_brain_hot_helpers::guard;
        const float x = G::Mul(F(receiver + 0xC8), F(receiver + 0x6C));
        const float z = G::Mul(F(receiver + 0xCC), F(receiver + 0x6C));
        const float speed = G::Add(G::Mul(x, x), G::Mul(z, z));
        // UCOMISS/LAHF/TEST AH,44 returns only on ordered equality.
        // NaN falls through and each COMISS/JBE threshold rejects it.
        const bool zero = G::OrderedZero(speed);
        quiet = zero || !(Above(speed, F(V(0x1335A54))) ||
            Above(speed, F(V(0x1335A44))) || Above(speed, F(V(0x1325D48))) ||
            Above(speed, F(V(0x1325D20))));
    } else {
        const float now = ProbeNow(D(receiver + 4));
        // COMISS/JB includes unordered; conservatively keep NaN deadlines native.
        quiet = Above(F(receiver + 8), now) && Above(F(receiver + 0xC), now);
        if (quiet) {
            namespace G = kntwr_brain_hot_helpers::guard;
            timer_value = G::Add(G::Add(G::Add(F(receiver + 0x1C), F(receiver + 0x10)),
                F(receiver + 0x18)), F(receiver + 0x14));
            const float upper = F(V(0x1318038)), lower = F(V(0x1318034));
            if (Above(timer_value, upper)) timer_value = upper;
            else if (Above(lower, timer_value)) timer_value = lower;
            U bits;
            std::memcpy(&bits, &timer_value, sizeof(bits));
            // Finite binary32 survives stock's FLD/FSTP unchanged. Nonfinite
            // output (including NaN payload handling) is left to native.
            quiet = (bits & 0x7F800000u) != 0x7F800000u;
        }
    }
    return quiet;
}
inline void Call0(U fn, U receiver) {
    float timer_value = 0.0f;
    U owner_state = 0;
    const bool owner = fn == g.fn_639200 && OwnerState(receiver, owner_state);
    const bool small = SmallQuiet(fn, receiver, timer_value);
    const bool elided = owner || small || AuthenticatedLeaf(fn) != Leaf::None;
    CallProbe probe(fn, receiver, elided);
    CountKernel(elided);
    if (elided) {
        if (owner) D(receiver + 0x5F8) = owner_state;
        if (small && fn == g.fn_602e00) F(receiver + 0x20) = timer_value;
        ShadowElision(receiver, [=]() { reinterpret_cast<void(__thiscall*)(U)>(fn)(receiver); return 0u; }, 0, false);
        if (!small && !owner) ElideLeaf(3);
        return;
    }
    PrepareNativeEntry();
    reinterpret_cast<void(__thiscall*)(U)>(fn)(receiver);
    probe.Finish();
    DeferFpReset();
}
inline B CallByte0(U fn, U receiver, bool all_quiet = false,
                  void (*beforeNative)(bool) = nullptr, void (*afterNative)() = nullptr,
                  Leaf known_leaf = Leaf::None) {
    const Leaf leaf = known_leaf != Leaf::None ? known_leaf : AuthenticatedLeaf(fn);
    const bool mode = fn == g.fn_55ac60 && g.mode_proof;
    const bool item = fn == g.fn_6e9da0 && g.item_proof;
    B owned_result = 0;
    const bool owned = OwnedPredicate(fn, receiver, owned_result);
    const bool elided = leaf != Leaf::None || mode || item || owned;
    CallProbe probe(fn, receiver, elided);
    CountKernel(elided);
    if (g_scaffold_active && all_quiet) {
        ++g_scaffold.leaves[1];
        if (leaf != Leaf::None) ++g_scaffold.leaves[2];
    }
    if (elided) {
        const B result = owned ? owned_result : mode ? static_cast<U>(D(receiver + 0x14) - 2u) <= 3u :
            item ? D(receiver + 0x50) == 5 :
            leaf == Leaf::Identity ? static_cast<B>(receiver) : leaf == Leaf::TrueByte ? B(1) : B(0);
        ShadowElision(receiver, [=]() { return reinterpret_cast<B(__thiscall*)(U)>(fn)(receiver); }, result, true);
        ElideLeaf(4);
        return result;
    }
    if (beforeNative) beforeNative(false);
    PrepareNativeEntry();
    const B result = reinterpret_cast<B(__thiscall*)(U)>(fn)(receiver);
    probe.Finish();
    if (afterNative) afterNative();
    DeferFpReset();
    return result;
}
inline U CallWord0(U fn, U receiver, void (*beforeNative)(bool) = nullptr,
                   void (*afterNative)() = nullptr, bool owned_fp = false) {
    const Leaf leaf = AuthenticatedLeaf(fn);
    const bool loaded = fn == V(0xE31490) && g.getter_proof && D(receiver + 0x2C0) != 0;
    const bool loader = fn == V(0xE202F0) && g.loader_proof && D(receiver + 0x6C0) != 0;
    const bool elided = leaf == Leaf::NullWord || leaf == Leaf::Identity || loaded || loader;
    CallProbe probe(fn, receiver, elided);
    CountKernel(elided);
    if (elided) {
        const U result = loader ? D(receiver + 0x6C0) : loaded ? D(receiver + 0x2C0) : leaf == Leaf::Identity ? receiver : 0u;
        ShadowElision(receiver, [=]() { return reinterpret_cast<U(__thiscall*)(U)>(fn)(receiver); }, result, false);
        ElideLeaf(5);
        return result;
    }
    if (beforeNative) beforeNative(owned_fp);
    PrepareNativeEntry();
    const U result = reinterpret_cast<U(__thiscall*)(U)>(fn)(receiver);
    probe.Finish();
    if (afterNative) afterNative();
    DeferFpReset();
    return result;
}
inline void Call1(U fn, U receiver, U a0) {
    CallProbe probe(fn, receiver, false, a0);
    CountKernel(false);
    PrepareNativeEntry();
    reinterpret_cast<void(__thiscall*)(U, U)>(fn)(receiver, a0);
    probe.Finish();
    DeferFpReset();
}
inline void Call2(U fn, U receiver, U a0, U a1) {
    CallProbe probe(fn, receiver, false);
    CountKernel(false);
    PrepareNativeEntry();
    reinterpret_cast<void(__thiscall*)(U, U, U)>(fn)(receiver, a0, a1);
    probe.Finish();
    DeferFpReset();
}
inline U CallWord2(U fn, U receiver, U a0, U a1) {
    CallProbe probe(fn, receiver, false);
    CountKernel(false);
    PrepareNativeEntry();
    const U result = reinterpret_cast<U(__thiscall*)(U, U, U)>(fn)(receiver, a0, a1);
    probe.Finish();
    DeferFpReset();
    return result;
}

inline U Virtual(U receiver, U offset) { return D(D(receiver) + offset); }
inline U VirtualCallTarget(U receiver, U offset) {
    const U target = Virtual(receiver, offset);
    CountVirtual(offset, target);
    if (g_scaffold_active && g_soldier && receiver == g_soldier + 0x22C)
        SampleSlot(offset == 0x18 ? 5u : 6u, receiver, offset);
    if (g_scaffold_active) g_pending_mask = SlotMask(offset, g_soldier && receiver == g_soldier + 0x22C);
    return target;
}
inline B VirtualByte(U receiver, U offset, bool all_quiet = false) {
    return CallByte0(VirtualCallTarget(receiver, offset), receiver, all_quiet);
}

// Stock 0x5B77A0. Keep callback order and short circuiting. Memoise only complete
// leaf classes in stock .rdata during one owner sweep; never cache a native edge.
__forceinline bool AllQuiet(U soldier) {
    if (g_scaffold_active) ++g_scaffold.leaves[0];
    const U table = D(soldier);
    auto& memo = g_allquiet_memo[((table >> 4) ^ (table >> 12)) & 31u];
    const bool memo_enabled = g_ordered && g_census_active && g.bound;
    if (memo_enabled && table != 0 && memo.table == table) {
        if (g_scaffold_active) ++g_scaffold.allquiet_memo_hits;
    } else {
        CountFp(FpSite::AllQuietMemoMiss);
        const U begin = V(0x1307000), end = begin + 0x146236;
        if (!memo_enabled || table < begin || table > end - 0xF4u) {
            if (VirtualByte(soldier, 0xEC, true) != 0) return false;
            if (VirtualByte(soldier, 0xF0, true) != 0) return false;
            return VirtualByte(soldier, 0xE8, true) == 0;
        }
        const U targets[3] = {D(table + 0xEC), D(table + 0xF0), D(table + 0xE8)};
        const Leaf leaves[3] = {AuthenticatedLeaf(targets[0]), AuthenticatedLeaf(targets[1]),
                                AuthenticatedLeaf(targets[2])};
        if (leaves[0] == Leaf::None || leaves[1] == Leaf::None || leaves[2] == Leaf::None) {
            if (VirtualByte(soldier, 0xEC, true) != 0) return false;
            if (VirtualByte(soldier, 0xF0, true) != 0) return false;
            return VirtualByte(soldier, 0xE8, true) == 0;
        }
        memo.table = table;
        for (U slot = 0; slot < 3; ++slot) {
            memo.targets[slot] = targets[slot];
            memo.leaves[slot] = leaves[slot];
        }
    }
    const U offsets[3] = {0xEC, 0xF0, 0xE8};
    for (U slot = 0; slot < 3; ++slot) {
        CountVirtual(offsets[slot], memo.targets[slot]);
        if (g_scaffold_active) g_pending_mask = SlotMask(offsets[slot]);
        if (CallByte0(memo.targets[slot], soldier, true, nullptr, nullptr, memo.leaves[slot]) != 0)
            return false;
    }
    return true;
}

inline void OrState(U soldier, U bits) { D(soldier + 0x34) |= bits; }
inline void ClearState(U soldier, U bits) {
    const U mask = ~bits;
    D(soldier + 0x34) &= mask;
    D(soldier + 0x38) &= mask;
}

// Stock 0x66B080 for its sole argument value in this body (1).
inline void ResetActivity(U soldier) {
    Byte(soldier + 0x5AC) = 0;
    Byte(soldier + 0x35C) = 0;
    Byte(soldier + 0x364) = 0;
    Byte(soldier + 0x618) = 0;
}

inline void SinCos(float angle, float& sine, float& cosine) {
    float a = angle;
    // Heading conversion bounds angle to +/-pi; both fstp outputs are written
    // before use, with the original x87 exception/rounding behavior.
    float s;
    float c;
    __asm {
        fld a
        fsincos
        fstp c
        fstp s
    }
    sine = s;
    cosine = c;
}

inline float AbsX87(float value) {
    float v = value;
    // The inline x87 sequence always writes this slot before the return.
    float result;
    __asm {
        fld v
        fabs
        fstp result
    }
    return result;
}

inline float SqrtScalar(float value) {
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(value)));
}
inline float Add(float a, float b) {
    return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b)));
}
inline float Sub(float a, float b) {
    return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b)));
}
inline float Mul(float a, float b) {
    return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a), _mm_set_ss(b)));
}
inline float Div(float a, float b) {
    return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a), _mm_set_ss(b)));
}

// 66EEB0 is a local animation delta, not a capability callback. The selected
// path uses the existing heading table instead of CPU-dependent FSIN/FCOS.
void ApplyAnimationMotion(U soldier, U slot, U frame) {
    U node = D(slot + 8);
    if (node == 0 || frame >= D(D(slot + 4) + 0x50)) return;
    if (frame == 0) {
        W(soldier + 0xE0) = static_cast<uint16_t>(W(soldier + 0xE0) + W(node + 0x14));
        node = D(slot + 8);
    }
    const U sample = D(node + 0x38) + frame * 0x1C;
    const uint16_t delta = W(sample + 0x0C);
    const uint16_t heading = static_cast<uint16_t>(W(soldier + 0x64) + delta);
    const float* angles = ntw_formation_layout::NativeAngleTable(g.image_base) + U(heading) * 2u;
    const float sine = angles[0], cosine = angles[1];
    const float x = F(sample + 0x10), y = F(sample + 0x14), z = F(sample + 0x18);
    const float scale = F(soldier + 0x448);
    W(soldier + 0xE0) = static_cast<uint16_t>(W(soldier + 0xE0) + delta);
    PrepareFp(FpSite::BeforeContinue);
    F(soldier + 0xD4) = Add(F(soldier + 0xD4),
        Mul(Add(Mul(z, sine), Mul(x, cosine)), scale));
    F(soldier + 0xD8) = Add(F(soldier + 0xD8), Mul(y, scale));
    F(soldier + 0xDC) = Add(F(soldier + 0xDC),
        Mul(Sub(Mul(z, cosine), Mul(x, sine)), scale));
    DeferFpReset();
}

// 0x679C50 returns ST(0). Subtract before rounding the return to a C++
// temporary, exactly as the original inline x87 sequence does.
inline bool TerrainHeightAbove(U soldier) {
    PrepareNativeEntry();
    U model = D(soldier + 0x28);
    U receiver = D(D(model + 8) + 0x9C);
    CallProbe probe(g.fn_679c50, receiver, false);
    float position[3] = {F(soldier + 0x48), F(soldier + 0x50), F(soldier + 0x4C)};
    float adjusted;
    bool above;
    const U fifteen_address = V(0x1325D44);
    const U function = g.fn_679c50;
    const U ordered = g_ordered ? 1u : 0u;
    if (g_ordered) CountFp(FpSite::TerrainHeightNative);
    const uint16_t canonical_control = 0x027F;
    const U canonical_mxcsr = 0x1F80;
    __asm {
        mov ecx, receiver
        lea eax, position
        push eax
        call function
        cmp ordered, 0
        je original_precision
        fnclex
        fldcw word ptr [canonical_control]
        ldmxcsr dword ptr [canonical_mxcsr]
    original_precision:
        mov eax, fifteen_address
        fsub dword ptr [eax]
        fstp adjusted
        mov edx, soldier
        movss xmm0, adjusted
        comiss xmm0, dword ptr [edx + 0x4C]
        seta al
        mov above, al
    }
    probe.Finish();
    DeferFpReset();
    return above;
}

__declspec(noinline) int __fastcall HeadingTargetAngle(U soldier, U target) {
    PrepareFp(FpSite::BeforeHeading);
    const float delta_x = Sub(F(soldier + 0x48), F(target + 0x48));
    const float delta_z = Sub(F(soldier + 0x50), F(target + 0x50));
    float angle;
    float scaled;
    int result;
    const U scale_address = V(0x1325DAC);
    __asm {
        fld dword ptr [delta_x]
        fld dword ptr [delta_z]
        fpatan
        fstp angle
        movss xmm0, angle
        mov eax, scale_address
        mulss xmm0, dword ptr [eax]
        movss scaled, xmm0
        fld scaled
        fistp result
    }
    DeferFpReset();
    return result;
}

inline int SpecialShortMagnitude(int16_t value) {
    const uint16_t bits = static_cast<uint16_t>(value);
    if (bits == 0x8000u) return 0x8000;
    if ((bits & 0x8000u) != 0) return static_cast<int16_t>(static_cast<uint16_t>(0u - bits));
    return value;
}

struct MotionLocals {
    // These fields intentionally alias as they do on the stock stack: the
    // desired pointer passed to 0x7FD070 points at desired_x and also covers
    // query[0..2] after 0x659480 has filled query.
    float desired_x;
    float desired_z;
    float query[5];
    float result[5];
};

struct StateJumpTable {
    uint8_t slot[65];
    constexpr StateJumpTable() : slot{} {
        slot[0x00] = 0; // 0x0E
        slot[0x01] = 0; // 0x0F
        slot[0x02] = 0; // 0x10
        slot[0x3E] = 0; // 0x4C
        slot[0x3F] = 0; // 0x4D
        slot[0x40] = 0; // 0x4E
        for (U i = 0; i < 65; ++i) {
            if (i != 0 && i != 1 && i != 2 && i != 0x3E && i != 0x3F && i != 0x40)
                slot[i] = 1;
        }
    }
};
constexpr StateJumpTable kStateJumpTable{};

inline void ApplyStateSwitch(U soldier, uint8_t& engaged) {
    const U state_index = D(soldier + 0x1B8) - 0x0E;
    if (state_index <= 0x40 && kStateJumpTable.slot[state_index] == 0) engaged = 1;
}

void TerrainInteraction(U soldier, MotionLocals& locals) {
    const U model = D(soldier + 0x28);
    const U terrain = D(D(model + 8) + 0xB4);
    CallProbe query_probe(g.fn_659480, soldier, false);
    PrepareNativeEntry();
    float* query = reinterpret_cast<float*(__thiscall*)(U, float*)>(
        g.fn_659480)(soldier, locals.query);
    query_probe.Finish();
    DeferFpReset();
    CallProbe interaction_probe(g.fn_7fd070, terrain, false);
    PrepareNativeEntry();
    reinterpret_cast<void(__thiscall*)(U, float*, float*, float*, U, U)>(
        g.fn_7fd070)(terrain, locals.result, &locals.desired_x, query, 3, 0);
    interaction_probe.Finish();
    DeferFpReset();
    CallProbe adjust_probe(g.fn_80e9d0, reinterpret_cast<U>(locals.result), false);
    PrepareNativeEntry();
    float* adjusted = reinterpret_cast<float*(__thiscall*)(U, float*)>(
        g.fn_80e9d0)(reinterpret_cast<U>(locals.result), query);
    adjust_probe.Finish();
    DeferFpReset();
    PrepareFp(FpSite::TerrainAdjust);
    const float abs_x = AbsX87(Sub(locals.desired_x, adjusted[0]));
    const float epsilon = F(V(0x1318034));
    if (!(epsilon >= abs_x)) {
        Byte(soldier + 0xA0) = 0;
    } else {
        const float abs_z = AbsX87(Sub(locals.desired_z, adjusted[2]));
        if (!(epsilon >= abs_z)) Byte(soldier + 0xA0) = 0;
    }
    DeferFpReset();
}

// Keep the animation/terrain arrays and x87 assembly off the ordinary live
// soldier path. Otherwise MSVC gives every Body call their stack frame and
// security-cookie work, even when this initial-step branch is not taken.
__declspec(noinline) void __fastcall InitialStep(
    U soldier, kntwr_battle::BattleBrainInput* compact) {
    U next_state = 0x2A;
    if (Byte(soldier + 0xB5) != 0 && AllQuiet(soldier)) next_state = 0x34;
    D(soldier + 0x1B8) = next_state;

    PrepareFp(FpSite::BeforeContinue);
    F(soldier + 0x1E4) = Add(F(soldier + 0x1E4), F(V(0x131A7B0)));
    DeferFpReset();
    if (VirtualByte(soldier, 0xEC) != 0 && TerrainHeightAbove(soldier))
        Byte(soldier + 0x30) = 0;

    ClearState(soldier, 0x10);
    PrepareFp(FpSite::BeforeContinue);
    if (Byte(soldier + 0x37A) == 1 || F(soldier + 0x1E4) > F(V(0x1318048)))
        ClearState(soldier, 0x0B);
    DeferFpReset();

    U slot = D(soldier + 0x444);
    if (slot != 0) {
        if (compact) ApplyAnimationMotion(soldier, slot, D(soldier + 0x1C0));
        else Call2(g.fn_66eeb0, soldier, slot, D(soldier + 0x1C0));
        slot = D(soldier + 0x444);
    }
    const U frame = D(soldier + 0x1C0) + 1;
    D(soldier + 0x1C0) = frame;
    if (slot != 0 && frame >= D(D(slot + 4) + 0x50)) D(soldier + 0x444) = 0;

    if (Byte(soldier + 0x5EE) == 0) {
        const U animation_id = D(soldier + 0x1BC);
        const U animation = D(D(soldier + 0x218));
        const U animation_set = D(animation + 0x2C);
        bool finish_frame = false;
        if (D(animation_set + animation_id * 0x18 + 0x14) == 0) {
            finish_frame = true;
        } else {
            const U clip = CallWord2(g.fn_e5f760, animation, animation_id,
                                     D(soldier + 0x1E0));
            if (D(soldier + 0x1C0) < D(clip + 0x50)) return;

            float dx = F(V(0x14D0848));
            float dz = F(V(0x14D084C));
            const U kind = D(clip + 0x1C);
            if (kind == 0x14 || kind == 0x15) {
                const U clip_data = D(clip + 0x44);
                float vector[3];
                CallProbe clip_probe(g.fn_10f1160, clip_data, false);
                PrepareNativeEntry();
                float* returned = reinterpret_cast<float*(__thiscall*)(U, float*, float)>(
                    g.fn_10f1160)(clip_data, vector, F(clip_data + 0x4C));
                clip_probe.Finish();
                DeferFpReset();
                PrepareFp(FpSite::ClipVector);
                const float v0 = returned[0];
                const float v2 = returned[2];
                int heading = static_cast<int16_t>(W(soldier + 0x64));
                if (heading == -0x8000) heading = 0x8000;
                float sine, cosine;
                if (compact) {
                    const float* table = ntw_formation_layout::NativeAngleTable(g.image_base);
                    sine = table[static_cast<U>(W(soldier + 0x64)) * 2];
                    cosine = table[static_cast<U>(W(soldier + 0x64)) * 2 + 1];
                } else {
                    const float angle = Mul(static_cast<float>(heading), F(V(0x1325C60)));
                    SinCos(angle, sine, cosine);
                }
                const float v2_cos = Mul(v2, cosine);
                const float v2_sin = Mul(v2, sine);
                const float cos_v0 = Mul(cosine, v0);
                const float sin_v0 = Mul(sine, v0);
                dx = Add(v2_sin, cos_v0);
                dz = Sub(v2_cos, sin_v0);
            } else if (kind == 0x0F) {
                PrepareFp(FpSite::BeforeContinue);
                dx = Sub(F(soldier + 0x5F0), F(soldier + 0x48));
                dz = Sub(F(soldier + 0x5F4), F(soldier + 0x50));
            }
            DeferFpReset();
            if (compact) {
                compact->x = F(soldier + 0x48);
                compact->z = F(soldier + 0x50);
                compact->vector_x = dx;
                compact->vector_z = dz;
                compact->speed = F(soldier + 0xA4);
                compact->step_scale = F(V(0x1325CE0));
                compact->length_epsilon = F(V(0x131A7A4));
                compact->has_motion = 1;
                compact->continuation |= 4u;
                return;
            }

            PrepareFp(FpSite::BeforeContinue);
            const float length_squared = Add(Mul(dx, dx), Mul(dz, dz));
            DeferFpReset();
            if (length_squared > F(V(0x131A7A4))) {
                const float inverse_length = Div(F(V(0x1318048)), SqrtScalar(length_squared));
                const float speed = F(soldier + 0xA4);
                float z = Mul(inverse_length, dz);
                float x = Mul(inverse_length, dx);
                z = Mul(z, speed);
                x = Mul(x, speed);
                z = Mul(z, F(V(0x1325CE0)));
                x = Mul(x, F(V(0x1325CE0)));
                MotionLocals locals;
                locals.desired_z = Add(z, F(soldier + 0x50));
                locals.desired_x = Add(x, F(soldier + 0x48));

                TerrainInteraction(soldier, locals);
            }
            finish_frame = true;
        }
        if (finish_frame) Byte(soldier + 0x5EE) = 1;
    }
}

void NonInitial(U soldier, uint8_t& engaged) {
    if (g_census_active && g_ordered) ++g_census.owner_ordered_arms;
    uint8_t driver_flag = 0;
    if (Byte(soldier + 0xB5) == 1) {
        D(soldier + 0x1B8) = AllQuiet(soldier) ? 0x33 : 0;
        D(soldier + 0x1BC) = 1;
        ResetActivity(soldier);
    } else if (Byte(soldier + 0xB4) == 1) {
        if (D(soldier + 0x224) == 0x12) {
            Call0(g.fn_66c160, soldier + 0x228);
            Call0(g.fn_663730, soldier);
        } else if (Byte(soldier + 0x4B4) == 0) {
            D(soldier + 0x1B8) = AllQuiet(soldier) ? D(soldier + 0x50C) : 0;
            D(soldier + 0x1BC) = 1;
            if (Byte(soldier + 0x4B4) == 0) ResetActivity(soldier);
            else Call0(g.fn_66c160, soldier + 0x228);
        } else {
            Call0(g.fn_66c160, soldier + 0x228);
        }
    } else if (D(soldier + 0x628) == 0) {
        Call0(g.fn_62dff0, soldier);
        U mounted = D(soldier + 0x1EC);
        if (mounted != 0 && VirtualByte(mounted, 0xF0) == 1) {
            driver_flag = 1;
            mounted = D(soldier + 0x1EC);
            if (D(mounted + 0x628) != 0 && D(mounted + 0x66C) > 0 &&
                D(D(mounted + 0x670)) == soldier && D(mounted + 0x630) != 0x14) {
                const U order = D(mounted + 0x634);
                if (order != 1 && order != 0x360 && D(mounted + 0x638) == 0) {
                    const U animation = D(D(soldier + 0x218));
                    const U animation_set = D(animation + 0x2C);
                    if (D(animation_set + order * 0x18 + 0x14) != 0) {
                        const U clip = CallWord2(g.fn_e5f760, animation, order,
                                                 D(soldier + 0x1E0));
                        if (D(clip + 0x1C) != 0x0F) {
                            CallProbe animation_probe(g.fn_6666e0, soldier, false);
                            PrepareNativeEntry();
                            reinterpret_cast<void(__thiscall*)(U, U, U, U, float)>(
                                g.fn_6666e0)(soldier, D(D(soldier + 0x1EC) + 0x634),
                                             1, 0, 1.0f);
                            animation_probe.Finish();
                            DeferFpReset();
                        }
                    }
                }
            }
        }
        Call0(g.fn_6718f0, soldier);
        bool primary = D(soldier + 0x224) == 0;
        if (!primary && (Byte(soldier + 0x5AB) != 1 || Byte(soldier + 0x534) == 1))
            primary = CallByte0(g.fn_805880, soldier + 0x2CC) == 1;
        const U order = D(soldier + 0x224);
        // No RNG draw is visible in this port: these two opaque native arms
        // are only a draw-capable invocation surrogate, NOT a draw count or
        // evidence that any particular invocation actually draws. Other opaque
        // callbacks (including foreign +0x0C entries) are not covered.
        if (g_census_active && g_ordered) ++g_census.opaque_rng_arms;
        if (primary && order != 5 && static_cast<U>(order - 0x0E) > 6)
            Call1(g.fn_658c50, soldier, driver_flag);
        else
            Call0(g.fn_64de80, soldier);
        ApplyStateSwitch(soldier, engaged);
    } else {
        Call1(VirtualCallTarget(soldier, 0x1A8), soldier, reinterpret_cast<U>(&engaged));
    }
}

void Finish(U soldier, uint8_t engaged) {
    const U timer = D(soldier + 0x518);
    if (timer != 0) Call0(g.fn_602e00, timer);

    if (Byte(soldier + 0xEC) == 1 && Byte(soldier + 0xA1) == 1 &&
        D(soldier + 0x1F0) != 0 && D(soldier + 0x1EC) == 0) {
        if (VirtualByte(soldier + 0x22C, 0x18) == 0) {
            if (CallByte0(g.fn_805880, soldier + 0x2CC) != 0) {
                Byte(soldier + 0xF0) = 0;
            } else {
                const B alive = CallByte0(g.fn_53eee0, D(soldier + 0x1F0));
                Byte(soldier + 0xF0) =
                    alive == 0 && D(D(soldier + 0x1F0) + 0xAA0) != 0 ? 1 : 0;
            }
        }
    }

    if (!AllQuiet(soldier)) engaged = 0;
    Byte(soldier + 0x5C) = engaged;

    if (D(soldier + 0x1B8) == 0x0D && Byte(soldier + 0xEC) == 1)
        D(soldier + 0x88) = D(V(0x14D060C));

    const U following = D(soldier + 0x1F8);
    if (following != 0) {
        const U item = D(following + 0x20F8);
        if (item != 0 && CallByte0(g.fn_6e9da0, item) == 1) Byte(soldier + 0xF2) = 1;
    }

    if (Byte(soldier + 0xEC) != 0) Call0(g.fn_639200, soldier);

    bool follower_active = false;
    if (D(soldier + 0x1F0) != 0) {
        const U model = D(soldier + 0x28);
        if (CallByte0(g.fn_55ac60, D(D(model + 8) + 0xB0)) != 0 &&
            CallWord0(VirtualCallTarget(soldier, 0xA8), soldier) != 0) {
            U related = CallWord0(VirtualCallTarget(soldier, 0xA8), soldier);
            U kind = CallWord0(VirtualCallTarget(related, 0x1B0), related);
            bool eligible = kind == 5;
            if (!eligible) {
                related = CallWord0(VirtualCallTarget(soldier, 0xA8), soldier);
                kind = CallWord0(VirtualCallTarget(related, 0x1B0), related);
                eligible = kind == 7;
                if (!eligible) {
                    related = CallWord0(VirtualCallTarget(soldier, 0xA8), soldier);
                    kind = CallWord0(VirtualCallTarget(related, 0x1B0), related);
                    eligible = kind == 6;
                }
            }
            if (eligible) {
                const U formation = D(D(soldier + 0x1F0) + 0xADC);
                // Read the live queue at Finish's source frontier; the command
                // virtual is the getter's only opaque edge, not a State mirror.
                const U command_index = D(formation + 0x460);
                if (command_index != 0) {
                    const U command = D(formation + 0x418 + command_index * 8u);
                    follower_active = CallByte0(VirtualCallTarget(command, 0x0C), command) != 0;
                }
            }
        }
    }
    Byte(soldier + 0x61C) = follower_active ? 1 : 0;
}

void __fastcall Body(U soldier, void*) {
    uint8_t engaged = 0;
    // Cold state/role interactions are shared with the ordered DOD adapters below.

    D(soldier + 0x3C) = 0x10000;
    OrState(soldier, 0x20);

    if (Byte(soldier + 0xEC) == 0 && D(soldier + 0x1B8) == 0x4B && AllQuiet(soldier)) {
        Call0(g.fn_679300, soldier);
        return;
    }

    if (Byte(soldier + 0xB4) == 0) Byte(soldier + 0x4B4) = 0;
    Call0(g.fn_63c440, soldier);

    if (Byte(soldier + 0xEC) == 0 &&
        (Byte(soldier + 0x37A) == 0 || D(soldier + 0x628) == 0)) {
        InitialStep(soldier, nullptr);
    } else {
        NonInitial(soldier, engaged);
    }


    Call0(VirtualCallTarget(soldier, 0x108), soldier);
    Byte(soldier + 0x365) = 0;

    U target = D(soldier + 0x5B8);
    if (target != 0 && (Byte(target + 0x34) & 3) != 0) {
        const int angle = HeadingTargetAngle(soldier, target);
        const uint16_t difference = static_cast<uint16_t>(W(target + 0x64) -
            static_cast<uint16_t>(angle) - W(V(0x14D05AC)));
        const int magnitude = SpecialShortMagnitude(static_cast<int16_t>(difference));
        int threshold = static_cast<int16_t>(W(V(0x14D0844)));
        if (threshold == -0x8000) threshold = 0x8000;
        target = D(soldier + 0x5B8);
        if (magnitude < threshold) D(soldier + 0x3C) = D(target + 0x2C);
    }
    Finish(soldier, engaged);

}

__declspec(naked) void EntryThunk() {
    __asm {
        xor edx, edx
        jmp Body
    }
}

} // namespace

OrderedScope::OrderedScope() noexcept
    : mxcsr_(_mm_getcsr()), previous_(g_ordered), previous_dirty_(g_fp_dirty) {
    uint16_t saved;
    __asm { fnstcw word ptr [saved] }
    control_ = saved;
    g_ordered = true;
    Reestablish(FpSite::Scope);
}
OrderedScope::~OrderedScope() noexcept {
    PrepareFp(FpSite::PassEnd);
    const uint16_t saved = control_;
    __asm { fldcw word ptr [saved] }
    _mm_setcsr(mxcsr_);
    g_ordered = previous_;
    g_fp_dirty = previous_dirty_;
}
void PrepareForeignEntry() noexcept {
    PrepareFp(FpSite::ForeignEntry);
}
void AfterForeignCall() noexcept {
    DeferFpReset();
}

// Internal cross-TU owner hooks, deliberately not part of the hot-step API.
void BeginCensus() noexcept {
    g_census = {};
    g_first_fail = 6; // Production's fused owner pass never speculates.
    g_census_active = true;
    g_scaffold_active = kntwr_battle::BattleProbeTimingActive();
    g_occ_live = false;
    g_occ_mask = g_quiet_mask = g_nonquiet_mask = g_pending_mask = g_soldier = 0;
    g_rider = false;
    for (auto& memo : g_allquiet_memo) memo.table = 0;
    if (g_scaffold_active) g_masks = {};
    if (g_scaffold_active) g_scaffold = {};
}


void RecordCensusOccurrence(bool owned, bool commuting) noexcept {
    if (g_scaffold_active) {
        FoldOccurrence();
        g_occ_mask = g_quiet_mask = g_nonquiet_mask = g_pending_mask = g_soldier = 0;
        g_occ_live = owned;
        g_rider = false;
    }
    ++g_census.occurrences; // Includes inactive and foreign occurrences.
    if (!owned) return; // Their CanReadAhead predicate was never evaluated.
    if (commuting) {
        ++g_census.canreadahead_pass;
        // Conservative completed-initial-path candidate, exactly the existing
        // CanReadAhead proof. This is NOT certification of future RNG-free arms.
        ++g_census.pure_arm_eligible;
    } else if (g_first_fail < 6 && g_census.first_fail[g_first_fail] != 0xFF) {
        ++g_census.first_fail[g_first_fail];
    }
}

void EndCensus(bool completed) noexcept {
    g_census_active = false;
    const bool scaffold = g_scaffold_active;
    if (scaffold) FoldOccurrence();
    g_occ_live = false;
    g_soldier = g_pending_mask = 0;
    g_scaffold_active = false;
    // A native SEH fault may bypass C++ scope unwinding. The enclosing schedule
    // restored the full FP image; do not leak ordered-mode state after refusal.
    g_ordered = false;
    g_fp_dirty = false;
    if (!completed) return; // Refused/partial intervals never enter the wire.
    kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_census_probe, [](auto& probe) noexcept {
        probe.occurrences += g_census.occurrences;
        probe.canreadahead_pass += g_census.canreadahead_pass;
        // Byte lanes [7:0]..[47:40], first failing existing return site:
        // 0 initial gate (+EC/state/+37A,+628/+5EE/age/+518/+1F8);
        // 1 non-false E8/EC/F0 virtual leaf; 2 unknown +108 update;
        // 3 unknown fatigue +22C/+20 predicate; 4 missing shared fatigue stat;
        // 5 follower mode 2..5 with nonzero-capable A8. High 16 bits reserved zero.
        // Each byte is a cumulative SATURATING count (255), with no cross-lane
        // carry. Once saturated it is a lower bound, not a subtractable rate.
        uint64_t histogram = 0;
        for (U clause = 0; clause < 6; ++clause) {
            const U shift = clause * 8u;
            const U previous = static_cast<U>((probe.first_fail_clauses >> shift) & 0xFFu);
            const U total = previous + g_census.first_fail[clause];
            histogram |= static_cast<uint64_t>(total > 0xFFu ? 0xFFu : total) << shift;
        }
        probe.first_fail_clauses = histogram;
        probe.pure_arm_eligible += g_census.pure_arm_eligible;
        probe.opaque_rng_arms += g_census.opaque_rng_arms;
        // Actual early-0x679300 and NonInitial arm invocations, not all
        // occurrences lacking a CanReadAhead proof and not individual callbacks.
        probe.owner_ordered_arms += g_census.owner_ordered_arms;
    });
    if (scaffold) {
        const auto intent = kntwr_battle::BattleIntentScaffoldCounters();
        for (U wire = 0; wire < 4; ++wire)
            kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_reestablish_by_site[wire],
                [wire](auto& probe) noexcept {
                    for (U lane = 0; lane < 6; ++lane)
                        probe.values[lane] += g_scaffold.reestablish[wire * 6u + lane];
                });
        for (U slot = 0; slot < 16; ++slot)
            kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_vtable_targets[slot],
                [slot](auto& probe) noexcept {
                    for (U lane = 0; lane < 6; ++lane)
                        probe.values[lane] += g_scaffold.targets[slot][lane];
                });
        kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_leaf_probe, [](auto& probe) noexcept {
            for (U lane = 0; lane < 6; ++lane) probe.values[lane] += g_scaffold.leaves[lane];
        });
        kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_mask_probe, [](auto& probe) noexcept {
            probe.values[0] = g_masks.occurrences;
            probe.values[1] = g_masks.all_quiet;
            probe.values[2] = g_masks.all_four;
            probe.values[3] = g_masks.riders;
            probe.values[4] = g_masks.overflow;
            probe.values[5] = g_masks.unclassified;
        });
        for (U row = 0; row < 43; ++row)
            kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_mask_histogram[row], [row, intent](auto& probe) noexcept {
                for (U lane = 0; lane < 6; ++lane) {
                    const U index = row * 6u + lane;
                    probe.values[lane] = index < 256 ?
                        (static_cast<uint64_t>(g_masks.histogram[index].mask) << 32) |
                            g_masks.histogram[index].count :
                        index == 256 ? intent.token_misses : intent.envelope_skips;
                }
            });
        for (U row = 0; row < 11; ++row)
            kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_mask_callees[row], [row](auto& probe) noexcept {
                for (U lane = 0; lane < 6; ++lane) {
                    const U index = row * 6u + lane, bit = index / 2u;
                    probe.values[lane] = bit < 32 ? (index & 1u ? g_masks.quiet[bit] : g_masks.called[bit]) :
                        index == 64 ? g_scaffold.guard_canonical_skips : g_scaffold.allquiet_memo_hits;
                }
            });
        for (U row = 0; row < 40; ++row)
            kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_draw_probe[row], [row](auto& probe) noexcept {
                uint64_t total = 0;
                for (U bin = 0; bin < 5; ++bin) {
                    probe.values[bin] = g_masks.draws[row][bin];
                    total += probe.values[bin];
                }
                probe.values[5] = row < 32 ? g_masks.native[row] : total;
            });
        kntwr_battle::CommitBattleProbe(kntwr_battle::g_brain_callee_probe, [](auto& probe) noexcept {
            const U bits[6] = {0, 1, 2, 3, 4, 18};
            for (U lane = 0; lane < 6; ++lane) {
                const U bit = bits[lane];
                const uint64_t count = lane == 5 ? g_masks.true_native : g_masks.native[bit];
                const U va = lane == 5 ? g.true_byte : V(kCalleeVas[bit]);
                probe.values[lane] = count ? (static_cast<uint64_t>(va) << 32) |
                    (count > 0xFFFFFFFFu ? 0xFFFFFFFFu : static_cast<U>(count)) : 0;
            }
        });
    }
}

// Byte-for-byte native guard authentication, relocating only enumerated absolute
// operands. Relative branches/calls and quiet return epilogues are pinned too.
bool AuthenticateGuard(U address, const B* bytes, U size, const U* relocations) {
    for (U offset = 0; offset < size;) {
        if (offset == *relocations) {
            U expected;
            std::memcpy(&expected, bytes + offset, sizeof(expected));
            if (D(address + offset) != V(expected)) return false;
            offset += 4;
            ++relocations;
        } else if (Byte(address + offset) != bytes[offset]) return false;
        else ++offset;
    }
    return true;
}
void Bind(uint32_t imageBase) {
    if (g.bound && g.image_base == imageBase) return;
    for (auto& memo : g_allquiet_memo) memo.table = 0;
    g.image_base = imageBase;
    g.fn_679300 = V(0x679300);
    g.fn_63c440 = V(0x63C440);
    g.fn_679c50 = V(0x679C50);
    g.fn_66eeb0 = V(0x66EEB0);
    g.fn_e5f760 = V(0xE5F760);
    g.fn_10f1160 = V(0x10F1160);
    g.fn_659480 = V(0x659480);
    g.fn_7fd070 = V(0x7FD070);
    g.fn_80e9d0 = V(0x80E9D0);
    g.fn_66c160 = V(0x66C160);
    g.fn_663730 = V(0x663730);
    g.fn_62dff0 = V(0x62DFF0);
    g.fn_6666e0 = V(0x6666E0);
    g.fn_6718f0 = V(0x6718F0);
    g.fn_658c50 = V(0x658C50);
    g.fn_64de80 = V(0x64DE80);
    g.fn_602e00 = V(0x602E00);
    g.fn_805880 = V(0x805880);
    g.fn_53eee0 = V(0x53EEE0);
    g.fn_6e9da0 = V(0x6E9DA0);
    g.fn_639200 = V(0x639200);
    g.fn_55ac60 = V(0x55AC60);
    g.false_byte = V(0x462CB0);
    g.null_word = V(0x461180);
    g.identity = V(0x4470B0);
    g.true_byte = V(0x447880);
    // Bound image text is immutable for this activation. Authenticate once, not
    // at each virtual frontier; a mismatch keeps the original opaque call.
    static const B kFalseByte[3] = {0x32, 0xC0, 0xC3};
    static const B kNullWord[3] = {0x33, 0xC0, 0xC3};
    static const B kIdentity[3] = {0x8B, 0xC1, 0xC3};
    static const B kTrueByte[3] = {0xB0, 0x01, 0xC3};
    static const B kMode[29] = {0x8B,0x41,0x14,0x83,0xF8,0x02,0x74,0x12,
        0x83,0xF8,0x03,0x74,0x0D,0x83,0xF8,0x04,0x74,0x08,0x83,0xF8,
        0x05,0x74,0x03,0x32,0xC0,0xC3,0xB0,0x01,0xC3};
    static const B kItem[8] = {0x83,0x79,0x50,0x05,0x0F,0x94,0xC0,0xC3};
    // Pin every instruction executed by the loaded arm, including its JNE
    // displacement. The opaque loader body is never elided or authenticated.
    static const B kGetterHead[25] = {0x83,0xEC,0x64,0x53,0x57,0x8B,0xF9,
        0x33,0xDB,0x89,0x5C,0x24,0x0C,0x39,0x9F,0xC0,0x02,0x00,0x00,
        0x0F,0x85,0x97,0x00,0x00,0x00};
    static const B kGetterTail[12] = {0x8B,0x87,0xC0,0x02,0x00,0x00,
        0x5F,0x5B,0x83,0xC4,0x64,0xC3};
    g.mode_proof = std::memcmp(reinterpret_cast<const void*>(g.fn_55ac60), kMode, sizeof(kMode)) == 0;
    g.item_proof = std::memcmp(reinterpret_cast<const void*>(g.fn_6e9da0), kItem, sizeof(kItem)) == 0;
    g.getter_proof = std::memcmp(reinterpret_cast<const void*>(V(0xE31490)), kGetterHead, sizeof(kGetterHead)) == 0 &&
        std::memcmp(reinterpret_cast<const void*>(V(0xE31540)), kGetterTail, sizeof(kGetterTail)) == 0;
    g.leaf_proof = static_cast<uint8_t>(
        (std::memcmp(reinterpret_cast<const void*>(g.false_byte), kFalseByte, 3) == 0 ? 1u : 0u) |
        (std::memcmp(reinterpret_cast<const void*>(g.null_word), kNullWord, 3) == 0 ? 2u : 0u) |
        (std::memcmp(reinterpret_cast<const void*>(g.identity), kIdentity, 3) == 0 ? 4u : 0u) |
        (std::memcmp(reinterpret_cast<const void*>(g.true_byte), kTrueByte, 3) == 0 ? 8u : 0u));
    // K2/K3: pin complete integer bodies and both null-owner forwarders.
    static const B kOwner[] = {
        0x56,0x8B,0xF1,0x0F,0x57,0xC0,0x0F,0x2F,0x46,0x4C,0x72,0x33,0x8B,0x46,0x28,0x8B,
        0x40,0x08,0x8B,0x40,0x64,0x80,0x78,0x2C,0x00,0x74,0x17,0x8B,0x06,0xFF,0x50,0x30,
        0xF7,0xD8,0x1B,0xC0,0x83,0xE0,0x09,0x83,0xC0,0x11,0x89,0x86,0xF8,0x05,0x00,0x00,
        0x5E,0xC3,0xB8,0x14,0x00,0x00,0x00,0x89,0x86,0xF8,0x05,0x00,0x00,0x5E,0xC3,0x8B,
        0x06,0xFF,0x50,0x30,0x85,0xC0,0x74,0x0C,0xC7,0x86,0xF8,0x05,0x00,0x00,0x15,0x00,
        0x00,0x00,0x5E,0xC3,0x8B,0x46,0x28,0x8B,0x40,0x08,0x8B,0x00,0x8B,0x80,0xAC,0x81,
        0x02,0x00,0x83,0x78,0x28,0x01,0x75,0x0C,0xC7,0x86,0xF8,0x05,0x00,0x00,0x0C,0x00,
        0x00,0x00,0x5E,0xC3,0x8B,0x06,0x8B,0xCE,0xFF,0x50,0x28,0x85,0xC0,0x74,0x28,0x8B,
        0xC8,0xE8,0xFA,0x29,0x07,0x00,0x8B,0x40,0x54,0x8B,0x40,0x70,0x83,0xE8,0x00,0x74,
        0x0A,0x83,0xE8,0x01,0x74,0xB2,0x83,0xE8,0x01,0x75,0xAD,0xC7,0x86,0xF8,0x05,0x00,
        0x00,0x0D,0x00,0x00,0x00,0x5E,0xC3,0x8B,0x86,0x9C,0x01,0x00,0x00,0x89,0x86,0xF8,
        0x05,0x00,0x00,0x5E,0xC3,
    };
    static const B kHolder[] = {
        0x80,0xB9,0x8F,0x00,0x00,0x00,0x01,0x75,0x12,0x8A,0x41,0x18,0x84,0xC0,0x75,0x0B,
        0x8B,0x41,0x08,0x83,0xC1,0x08,0x8B,0x40,0x14,0xFF,0xE0,0x32,0xC0,0xC3,
    };
    static const B kUnit[] = {
        0x56,0x8B,0xF1,0x83,0xBE,0x30,0x09,0x00,0x00,0x00,0x74,0x23,0x8B,0x86,0x34,0x09,
        0x00,0x00,0x8D,0x8E,0x98,0x03,0x00,0x00,0x8D,0x04,0xC0,0xC1,0xE0,0x04,0x03,0xC8,
        0x8B,0x01,0x8B,0x40,0x34,0xFF,0xD0,0x84,0xC0,0x74,0x04,0xB0,0x01,0x5E,0xC3,0x8B,
        0xCE,0xE8,0x6A,0xD5,0x01,0x00,0x84,0xC0,0x74,0x09,0x83,0xBE,0xA0,0x0A,0x00,0x00,
        0x00,0x75,0xE8,0x32,0xC0,0x5E,0xC3,
    };
    static const B kUnitF[] = {
        0x56,0x8B,0xF1,0x8B,0x86,0xA0,0x0A,0x00,0x00,0x85,0xC0,0x74,0x2C,0x83,0xF8,0x02,
        0x74,0x27,0x8D,0x8E,0x00,0x0C,0x00,0x00,0xE8,0x23,0x03,0x00,0x00,0x84,0xC0,0x75,
        0x18,0x83,0xBE,0x2C,0x0C,0x00,0x00,0x04,0x74,0x0F,0x8B,0xCE,0xE8,0x0F,0xE7,0xFF,
        0xFF,0x84,0xC0,0x74,0x04,0xB0,0x01,0x5E,0xC3,0x32,0xC0,0x5E,0xC3,
    };
    static const B kUnitNot[] = {
        0xE8,0xBB,0xFF,0xFF,0xFF,0x34,0x01,0xC3,
    };
    static const B kUnitMode[] = {
        0x8B,0x01,0x8B,0x40,0x08,0x8B,0x80,0xB0,0x00,0x00,0x00,0x80,0xB8,0x04,0x27,0x00,
        0x00,0x00,0x74,0x10,0x8B,0x41,0x2C,0x83,0xF8,0x02,0x74,0x05,0x83,0xF8,0x03,0x75,
        0x03,0xB0,0x01,0xC3,0x32,0xC0,0xC3,
    };
    static const B kUnitCount[] = {
        0x83,0xB9,0xCC,0x02,0x00,0x00,0x00,0x0F,0x97,0xC0,0xC3,
    };
    static const B kSel30[] = {
        0x8B,0x49,0x10,0x85,0xC9,0x74,0x05,0x8B,0x01,0xFF,0x60,0x14,0x33,0xC0,0xC3,
    };
    static const B kSel28[] = {
        0x8B,0x49,0x10,0x85,0xC9,0x74,0x05,0x8B,0x01,0xFF,0x60,0x1C,0x33,0xC0,0xC3,
    };
    static const B kHolderByte[] = {
        0x8A,0x41,0x48,0xC3,
    };
    static const B kLoaderHead[] = {
        0x83,0xEC,0x6C,0x53,0x56,0x8B,0xF1,0x33,0xDB,0x89,0x5C,0x24,0x08,0x39,0x9E,0xC0,
        0x06,0x00,0x00,0x0F,0x85,0xA2,0x00,0x00,0x00,
    };
    static const B kLoaderTail[] = {
        0x8B,0x86,0xC0,0x06,0x00,0x00,0x5E,0x5B,0x83,0xC4,0x6C,0xC3,
    };
    const auto exact = [](U va, const B* bytes, U size) {
        return std::memcmp(reinterpret_cast<const void*>(V(va)), bytes, size) == 0;
    };
    g.owner_proof = exact(0x639200, kOwner, sizeof(kOwner)) && exact(0x663FF0, kSel30, sizeof(kSel30)) && exact(0x6387D0, kSel28, sizeof(kSel28));
    g.holder_proof = exact(0x805880, kHolder, sizeof(kHolder));
    g.holder_byte_proof = exact(0x55C3E0, kHolderByte, sizeof(kHolderByte));
    g.unit_proof = exact(0x53EEE0, kUnit, sizeof(kUnit)) && exact(0x55C440, kUnitF, sizeof(kUnitF)) && exact(0x55C480, kUnitNot, sizeof(kUnitNot)) && exact(0x55C780, kUnitMode, sizeof(kUnitMode)) && exact(0x55AB80, kUnitCount, sizeof(kUnitCount));
    g.loader_proof = exact(0xE202F0, kLoaderHead, sizeof(kLoaderHead)) && exact(0xE203AB, kLoaderTail, sizeof(kLoaderTail));
    static const B kAgent[] = {
        0x56,0x8B,0xF1,0x80,0xBE,0xEC,0x00,0x00,0x00,0x01,0x0F,0x85,0x90,0x00,0x00,0x00,
        0x8B,0x46,0x28,0x8B,0x40,0x08,0x8B,0x40,0x58,0x66,0x0F,0x6E,0xC0,0xF3,0x0F,0xE6,
        0xC0,0xC1,0xE8,0x1F,0xF2,0x0F,0x58,0x04,0xC5,0x30,0x81,0x31,0x01,0x66,0x0F,0x5A,
        0xC8,0xF3,0x0F,0x10,0x86,0xEC,0x04,0x00,0x00,0xF3,0x0F,0x59,0x0D,0xB0,0xA7,0x31,
        0x01,0x0F,0x2F,0xC1,0x76,0x5A,0x8B,0x8E,0xE8,0x04,0x00,0x00,0x85,0xC9,0x74,0x50,
        0xF3,0x0F,0x10,0x86,0xCC,0x01,0x00,0x00,0xF3,0x0F,0x10,0x96,0xC8,0x01,0x00,0x00,
        0x0F,0xB7,0x46,0x64,0xF3,0x0F,0x5C,0x46,0x50,0xF3,0x0F,0x5C,0x56,0x48,0xF3,0x0F,
        0x10,0x0C,0xC5,0xFC,0xCF,0x76,0x01,0xF3,0x0F,0x59,0xC8,0x0F,0x57,0xC0,0xF3,0x0F,
        0x59,0x14,0xC5,0xF8,0xCF,0x76,0x01,0xF3,0x0F,0x58,0xCA,0x0F,0x2F,0xC1,0x76,0x10,
        0x8B,0x01,0x56,0xFF,0x50,0x04,0xC7,0x86,0xE8,0x04,0x00,0x00,0x00,0x00,0x00,0x00,
        0x5E,0xC3,
    };
    static const U kAgentRelocs[] = {41,61,115,131,4294967295};
    static const B kEffects[] = {
        0x83,0xEC,0x30,0x57,0x8B,0xF9,0x83,0xBF,0xB8,0x01,0x00,0x00,0x0D,0x0F,0x84,0x3E,
        0x02,0x00,0x00,0x83,0x7F,0x18,0x00,0x0F,0x85,0x34,0x02,0x00,0x00,0xF3,0x0F,0x10,
        0x97,0xC8,0x00,0x00,0x00,0xF3,0x0F,0x10,0x9F,0xCC,0x00,0x00,0x00,0xF3,0x0F,0x59,
        0x57,0x6C,0xF3,0x0F,0x59,0x5F,0x6C,0x0F,0x28,0xCA,0xF3,0x0F,0x11,0x54,0x24,0x08,
        0xF3,0x0F,0x59,0xCA,0x0F,0x28,0xC3,0xF3,0x0F,0x11,0x5C,0x24,0x0C,0xF3,0x0F,0x59,
        0xC3,0xF3,0x0F,0x58,0xC8,0x0F,0x57,0xC0,0x0F,0x2E,0xC8,0xF3,0x0F,0x11,0x4C,0x24,
        0x10,0x9F,0xF6,0xC4,0x44,0x0F,0x8B,0xE6,0x01,0x00,0x00,0x0F,0x2F,0x0D,0x54,0x5A,
        0x33,0x01,0x56,0x76,0x07,0xBE,0x04,0x00,0x00,0x00,0xEB,0x32,0x0F,0x2F,0x0D,0x44,
        0x5A,0x33,0x01,0x76,0x07,0xBE,0x03,0x00,0x00,0x00,0xEB,0x22,0x0F,0x2F,0x0D,0x48,
        0x5D,0x32,0x01,0x76,0x07,0xBE,0x02,0x00,0x00,0x00,0xEB,0x12,0x0F,0x2F,0x0D,0x20,
        0x5D,0x32,0x01,0x0F,0x86,0xA7,0x01,0x00,0x00,
    };
    static const U kEffectsRelocs[] = {110,127,143,159,4294967295};
    static const B kEffectsRet[] = {
        0x5E,0x5F,0x83,0xC4,0x30,0xC3,
    };
    static const U kEffectsRetRelocs[] = {4294967295};
    static const B kTarget[] = {
        0x83,0xEC,0x24,0x56,0x8B,0xF1,0x57,0x8B,0x86,0x24,0x02,0x00,0x00,0x85,0xC0,0x0F,
        0x85,0xC5,0x01,0x00,0x00,0x38,0x86,0xC0,0x05,0x00,0x00,0x0F,0x84,0x4E,0x01,0x00,
        0x00,
    };
    static const U kTargetRelocs[] = {4294967295};
    static const B kTargetRet[] = {
        0x5F,0x5E,0x83,0xC4,0x24,0xC3,
    };
    static const U kTargetRetRelocs[] = {4294967295};
    static const B kTargetState[] = {
        0x83,0xF8,0x0C,0x75,0x90,
    };
    static const U kTargetStateRelocs[] = {4294967295};
    static const B kTimer[] = {
        0x51,0x56,0x8B,0xF1,0x8B,0x46,0x04,0x8B,0x40,0x08,0x8B,0x40,0x58,0x66,0x0F,0x6E,
        0xC0,0xF3,0x0F,0xE6,0xC0,0xC1,0xE8,0x1F,0xF2,0x0F,0x58,0x04,0xC5,0x30,0x81,0x31,
        0x01,0x66,0x0F,0x5A,0xC0,0xF3,0x0F,0x59,0x05,0xB0,0xA7,0x31,0x01,0x0F,0x2F,0x46,
        0x08,0xF3,0x0F,0x11,0x44,0x24,0x04,0x72,0x22,0x8B,0x06,0x8B,0x00,0xFF,0xD0,0xF3,
        0x0F,0x10,0x44,0x24,0x04,0xF3,0x0F,0x58,0x05,0x20,0x5D,0x32,0x01,0xD9,0x5E,0x10,
        0xF3,0x0F,0x11,0x46,0x08,0xF3,0x0F,0x10,0x44,0x24,0x04,0x0F,0x2F,0x46,0x0C,0x72,
        0x1F,0x8B,0x06,0x8B,0xCE,0x8B,0x40,0x04,0xFF,0xD0,0xF3,0x0F,0x10,0x44,0x24,0x04,
        0xF3,0x0F,0x58,0x05,0x10,0x1C,0x33,0x01,0xD9,0x5E,0x18,0xF3,0x0F,0x11,0x46,0x0C,
        0xF3,0x0F,0x10,0x46,0x1C,0xF3,0x0F,0x58,0x46,0x10,0x51,0x8B,0xCE,0xF3,0x0F,0x58,
        0x46,0x18,0xF3,0x0F,0x58,0x46,0x14,0xF3,0x0F,0x11,0x04,0x24,0xE8,0x7F,0x50,0xFB,
        0xFF,0xD9,0x5E,0x20,0x5E,0x59,0xC3,
    };
    static const U kTimerRelocs[] = {29,41,73,116,4294967295};
    static const B kClamp[] = {
        0xF3,0x0F,0x10,0x4C,0x24,0x04,0x0F,0x2F,0x0D,0x38,0x80,0x31,0x01,0x76,0x09,0xD9,
        0x05,0x38,0x80,0x31,0x01,0xC2,0x04,0x00,0xF3,0x0F,0x10,0x05,0x34,0x80,0x31,0x01,
        0x0F,0x2F,0xC1,0x76,0x09,0xD9,0x05,0x34,0x80,0x31,0x01,0xC2,0x04,0x00,0xD9,0x44,
        0x24,0x04,0xC2,0x04,0x00,
    };
    static const U kClampRelocs[] = {9,17,28,39,4294967295};
    g.guard_proof = static_cast<uint8_t>(
        (AuthenticateGuard(V(0x63C440), kAgent, sizeof(kAgent), kAgentRelocs) ? 1u : 0u) |
        (AuthenticateGuard(V(0x62DFF0), kEffects, sizeof(kEffects), kEffectsRelocs) && AuthenticateGuard(V(0x62E240), kEffectsRet, sizeof(kEffectsRet), kEffectsRetRelocs) ? 2u : 0u) |
        (AuthenticateGuard(V(0x6718F0), kTarget, sizeof(kTarget), kTargetRelocs) && AuthenticateGuard(V(0x671A5F), kTargetRet, sizeof(kTargetRet), kTargetRetRelocs) && AuthenticateGuard(V(0x671ACA), kTargetState, sizeof(kTargetState), kTargetStateRelocs) ? 4u : 0u) |
        (AuthenticateGuard(V(0x602E00), kTimer, sizeof(kTimer), kTimerRelocs) && AuthenticateGuard(V(0x5B7F20), kClamp, sizeof(kClamp), kClampRelocs) ? 8u : 0u));
    g_now_valid = false;
    g.bound = true;
}
void ResetAuthentication() noexcept {
    g.bound = false;
    for (auto& memo : g_allquiet_memo) memo.table = 0;
    g.leaf_proof = 0;
    g.guard_proof = 0;
    g_now_valid = false;
    g.mode_proof = g.item_proof = g.getter_proof = false;
    g.owner_proof = g.holder_proof = g.unit_proof = g.holder_byte_proof = g.loader_proof = false;
}
void SetKernelShadow(bool enabled) noexcept {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    g_kernel_shadow = enabled;
#else
    (void)enabled;
    g_kernel_shadow = false;
#endif
}
KernelDiagnostics ReadKernelDiagnostics() noexcept {
    KernelDiagnostics result = g_kernel_diagnostics;
    result.fp_dirty = g_fp_dirty;
    return result;
}
void SetCensusReceiver(U receiver) noexcept {
    g_soldier = receiver;
    if (g_scaffold_active) g_rider = D(receiver + 0x1EC) != 0;
}
B CapturePredicate(U fn, U receiver, U slot_bit, void (*beforeNative)(bool), void (*afterNative)()) {
    if (g_scaffold_active && slot_bit < 32) g_pending_mask = 1u << slot_bit;
    if (g_scaffold_active && slot_bit == 24) SampleSlot(6, receiver, 0x20);
    return CallByte0(fn, receiver, false, beforeNative, afterNative);
}
U CaptureGetter(U fn, U receiver, void (*beforeNative)(bool), void (*afterNative)(), bool owned_fp) {
    return CallWord0(fn, receiver, beforeNative, afterNative, owned_fp);
}
void CaptureDriver(U fn, U receiver, U driver_flag) { Call1(fn, receiver, driver_flag); }

uint32_t Entry() { return reinterpret_cast<uint32_t>(&EntryThunk); }

bool Owns(void* receiver) {
    const U soldier = reinterpret_cast<U>(receiver);
    const U entry = Virtual(soldier, 0x0C);
    // 6F50F0 is exactly JMP 66CE00; it neither adjusts this nor runs a suffix.
    return entry == V(0x66CE00) || entry == V(0x6F50F0) || entry == Entry();
}
bool CanReadAhead(void* receiver) {
    const U soldier = reinterpret_cast<U>(receiver);
    // 66CE00's completed initial-state path has no terrain, driver, timer,
    // following-object or formation-command callback. Its remaining writes are
    // local and do not overlap another receiver's prefix reads.
    if (Byte(soldier + 0xEC) != 0 || D(soldier + 0x1B8) == 0x4B ||
        (Byte(soldier + 0x37A) != 0 && D(soldier + 0x628) != 0) ||
        Byte(soldier + 0x5EE) != 1 || Byte(soldier + 0x37A) == 1 ||
        !(Add(F(soldier + 0x1E4), F(V(0x131A7B0))) <= F(V(0x1318048))) ||
        D(soldier + 0x518) != 0 || D(soldier + 0x1F8) != 0) return ReadAheadFailure(0);
    const U false_byte = V(0x462CB0); // decomp-00401490.c:32314, return BYTE(0).
    if (Virtual(soldier, 0xE8) != false_byte ||
        Virtual(soldier, 0xEC) != false_byte ||
        Virtual(soldier, 0xF0) != false_byte) return ReadAheadFailure(1);
    const U update = Virtual(soldier, 0x108);
    if (update != V(0x4470B0) && update != V(0x461180) && update != false_byte) {
        // The owned numeric update itself cannot mutate the dispatch list.
        // Only authenticated predicate leaves and already-loaded shared records
        // may commute across receivers; all other rows use an ordered singleton.
        if (update != V(0x670F40)) return ReadAheadFailure(2);
        const U predicate = Virtual(soldier + 0x22C, 0x20);
        if (predicate != false_byte && predicate != V(0x461180) &&
            predicate != V(0x447880)) return ReadAheadFailure(3);
        if (!kntwr_unit_fatigue::BattleSharedStat(soldier)) return ReadAheadFailure(4);
    }
    if (D(soldier + 0x1F0) != 0) {
        // 55AC60 is a mode-byte getter. Only its true branch calls A8; a
        // DWORD-zero leaf excludes all related-object/formation callbacks.
        const U model = D(soldier + 0x28);
        const U mode = D(D(D(model + 8) + 0xB0) + 0x14);
        if (mode >= 2 && mode <= 5 && Virtual(soldier, 0xA8) != V(0x461180))
            return ReadAheadFailure(5);
    }
    g_first_fail = 6;
    return true;
}

namespace {
void Begin(void* receiver, kntwr_battle::BattleBrainInput& input) {
    const U soldier = reinterpret_cast<U>(receiver);
    // Only control fields have a default. Every numerical operand is gathered
    // at its own source frontier before use; do not clear the old State row's
    // now-unused fatigue grouping/link payload on every action.
    input.continuation = 0;
    input.has_motion = input.engaged = 0;
    D(soldier + 0x3C) = 0x10000;
    OrState(soldier, 0x20);
    if (Byte(soldier + 0xEC) == 0 && D(soldier + 0x1B8) == 0x4B && AllQuiet(soldier)) {
        if (g_census_active) ++g_census.owner_ordered_arms;
        Call0(g.fn_679300, soldier);
        input.continuation = 1u;
        return;
    }
    if (Byte(soldier + 0xB4) == 0) Byte(soldier + 0x4B4) = 0;
    // 63C440's entire body is guarded by byte+EC==1 (original 63760-63769).
    if (Byte(soldier + 0xEC) == 1) Call0(g.fn_63c440, soldier);
    if (Byte(soldier + 0xEC) == 0 &&
        (Byte(soldier + 0x37A) == 0 || D(soldier + 0x628) == 0)) {
        input.continuation = 2u;
        InitialStep(soldier, &input);
    }
}

void Continue(void* receiver, kntwr_battle::BattleBrainInput& input,
              const kntwr_battle::BattleBrainOutput& output) {
    if (input.continuation & 1u) return;
    const U soldier = reinterpret_cast<U>(receiver);
    if (input.continuation & 2u) {
        if (output.has_motion) {
            MotionLocals locals;
            locals.desired_x = output.desired_x;
            locals.desired_z = output.desired_z;
            TerrainInteraction(soldier, locals);
        }
        if (input.continuation & 4u) Byte(soldier + 0x5EE) = 1;
    } else {
        NonInitial(soldier, input.engaged);
    }
    const U update = VirtualCallTarget(soldier, 0x108);
    input.fatigue.owned = update == V(0x670F40);
    if (!input.fatigue.owned) Call0(update, soldier);
}

void Complete(void* receiver, kntwr_battle::BattleBrainInput& input,
              const kntwr_battle::BattleBrainOutput& output) {
    if (input.continuation & 1u) return;
    const U soldier = reinterpret_cast<U>(receiver);
    if (input.fatigue.owned) {
        D(soldier + 0x370) = static_cast<U>(output.fatigue.acc);
        D(soldier + 0x374) = output.fatigue.level;
    }
    Byte(soldier + 0x365) = 0;
    const U target = D(soldier + 0x5B8);
    input.has_target = target != 0 && (Byte(target + 0x34) & 3) != 0;
    input.x = F(soldier + 0x48);
    input.z = F(soldier + 0x50);
    input.angle_scale = F(V(0x1325DAC));
    input.angle_bias = W(V(0x14D05AC));
    const int threshold = static_cast<int16_t>(W(V(0x14D0844)));
    input.angle_threshold = threshold == -0x8000 ? 0x8000 : threshold;
    if (input.has_target) {
        input.target_x = F(target + 0x48);
        input.target_z = F(target + 0x50);
        input.target_heading = W(target + 0x64);
        input.target_serial = D(target + 0x2C);
    }
}

void End(void* receiver, const kntwr_battle::BattleBrainInput& input,
         const kntwr_battle::BattleBrainOutput& output) {
    if (input.continuation & 1u) return;
    const U soldier = reinterpret_cast<U>(receiver);
    D(soldier + 0x3C) = output.target_serial;
    Finish(soldier, input.engaged);
}

bool StillCurrent(kntwr_battle::BattleState& state, U row, void* receiver, U serial) {
    const bool current = state.CanCapture(kntwr_battle::kBattleFieldMotion) &&
        D(reinterpret_cast<U>(receiver) + 0x2C) == serial;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    // State cannot change inside one admitted occurrence. Keep the complete old
    // predicate as an audit; a native serial rewrite makes BOTH results false
    // and is an ordinary refusal, never an audit failure.
    const bool full = state.CanCapture(kntwr_battle::kBattleFieldMotion) &&
        D(reinterpret_cast<U>(receiver) + 0x2C) == serial &&
        kntwr_battle::BattleIdentityFindCurrent(state, serial) == row &&
        row < state.TableCounts().entities && state.Bindings()[row].record == receiver;
    if (full != current) std::abort();
#else
    (void)row;
#endif
    return current;
}

void AfterFatigueNative() {
    // Integer operand capture can continue with debt outstanding. The next
    // native entry or speed-comparison frontier materializes it exactly once.
    DeferFpReset();
}

void BeforeFatigueOwnedFp() {
    PrepareFp(FpSite::FatigueNative);
}

void BeforeFatigueNative(bool owned_fp) {
    (void)owned_fp; // Pure comparisons do not create FP-control debt.
    PrepareNativeEntry();
}
} // namespace

bool RunOrdered(void* receiver, kntwr_battle::BattleState& state, U row) {
    SetCensusReceiver(reinterpret_cast<U>(receiver));
    const U serial = D(reinterpret_cast<U>(receiver) + 0x2C);
    kntwr_battle::BattleBrainInput input;
    kntwr_battle::BattleBrainOutput output;
    Begin(receiver, input);
    if (input.continuation & 1u) return StillCurrent(state, row, receiver, serial);
    output.has_motion = 0;
    if (input.has_motion) {
        // Begin may finish with opaque clip/terrain work or owned animation.
        PrepareFp(FpSite::BeforeContinue);
        kntwr_battle::ComputeBattleBrainMotion(input, output);
        DeferFpReset();
    }
    Continue(receiver, input, output);
    if (!StillCurrent(state, row, receiver, serial)) return false;
    if (input.fatigue.owned) {
        // Capture's before hook owns its first native-entry frontier.
        kntwr_unit_fatigue::Inputs fatigue;
        kntwr_unit_fatigue::State before;
        // These are source-ordered interactions, not a phase-epoch cache:
        // +22C/+20 and the E202F0/E31490 loaders can change the controller,
        // activity, speed thresholds and +514 between operand reads. An opaque
        // arm's completion does not make the fatigue seam immutable.
        kntwr_unit_fatigue::CaptureBattleSingle(reinterpret_cast<U>(receiver),
            g.image_base, fatigue, before, &AfterFatigueNative, &BeforeFatigueNative,
            &BeforeFatigueOwnedFp);
        if (!StillCurrent(state, row, receiver, serial)) return false;
        // ClassRate only performs FP comparisons when the speed gate is set;
        // the ungated rate, hysteresis and publication are entirely integer.
        if (fatigue.speedGate) PrepareFp(FpSite::BeforeFatigue);
        output.fatigue = kntwr_unit_fatigue::Step(fatigue, before);
    }
    // Complete only copies operands and publishes integer fatigue state.
    Complete(receiver, input, output);
    if (input.has_target) {
        PrepareFp(FpSite::BeforeHeading);
        kntwr_battle::ComputeBattleBrainHeading(input, output);
        DeferFpReset();
    } else {
        output.target_serial = 0x10000u;
    }
    // Read the live formation command at its actual source frontier rather
    // than maintaining the discarded per-action State association snapshot.
    End(receiver, input, output);
    return StillCurrent(state, row, receiver, serial);
}

} // namespace kntwr_brain_hot_step
