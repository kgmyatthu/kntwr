#include "native_move_guard.h"
#include "../army/native_command_predicate.h"
#include "native_brain_hot_helpers.h"
#include "native_region_table.h"
#include "kntwr_runtime.h"
#include <intrin.h>
#include <cmath>
#pragma fenv_access(on)

namespace kntwr_move_guard {
namespace {
using U = uint32_t;
using B = uint8_t;
namespace g = kntwr_brain_hot_helpers::guard;
using g::Load;
using g::Above;
using g::Mul;
static_assert(sizeof(void*) == 4, "movement guard requires Win32");

__forceinline Reason Activity(U a, float now, U delta) noexcept {
    if (g::AgentActive(a, now, delta + 0x176cff8)) return Reason::AgentActive;
    if (Load<U>(a, 0x1b8) != 0xd) {
        const float scale = Load<float>(a, 0x6c);
        const float x = Mul(Load<float>(a, 0xc8), scale), z = Mul(Load<float>(a, 0xcc), scale);
        if (Above(g::Add(Mul(x, x), Mul(z, z)), Load<float>(delta + 0x1325d20))) return Reason::EffectsActive;
    }
    return Reason::LocalQuiet;
}

template<bool live, class Readable>
__forceinline Reason Timer(U timer, U root, float now, U delta, Readable can) noexcept {
    if (!timer) return Reason::LocalQuiet;
    if (!can(timer, 4, 12)) return Reason::Unreadable;
    const U timerRoot = Load<U>(timer, 4);
    if constexpr (live) {
        // 602E3D/68: both providers are read-only (5B6B30 or 5B7010/5B6B40).
        // Only 602E00 stores, inside the full record indexed by ExcludeOverlaps.
        const U table = Load<U>(timer) - delta;
        if (table == 0x132b308 || table == 0x132b300)
            return timerRoot == root || (timerRoot && Load<U>(timerRoot, 8)) ? Reason::LocalQuiet : Reason::Unreadable;
    }
    if (timerRoot != root) {
        if (!can(timerRoot, 8, 4)) return Reason::Unreadable;
        const U model = Load<U>(timerRoot, 8);
        if (!can(model, 0x58, 4)) return Reason::Unreadable;
        now = Mul(g::UnsignedFloat(Load<U>(model, 0x58)), Load<float>(delta + 0x131a7b0));
    }
    // COMISS/JB skips each provider on less OR unordered; equality is due.
    const __m128 t = _mm_set_ss(now);
    if (_mm_comige_ss(t, _mm_set_ss(Load<float>(timer, 8))) ||
        _mm_comige_ss(t, _mm_set_ss(Load<float>(timer, 12)))) return Reason::TimerDue;
    return Reason::LocalQuiet;
}

template<bool live, class Readable>
__forceinline Reason TailInputs(U a, U delta, U unit, U root, U model, bool commit,
                                Readable can, Stage* cache, bool same, bool motion = true) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    if constexpr (live) {
        if (!d(0x514) || !d(0x218) || !d(0x1e8) || d(0x19c) >= 25) return Reason::TerrainUnknown;
        if (!same && (!Load<U>(model, 0x9c) || !Load<U>(model, 0xa0))) return Reason::TerrainUnknown;
    }
    if (motion && (commit || d(0xf8))) {
        const U controller = d(0xf4) - delta;
        if (controller != 0x13338c4 && controller != 0x134758c) {
            // +04..+3C are identical singleton getters. 5FB947 writes only
            // actor+E8. 5ECF3A skips the mounted chain with no +678.
            if (!live || (controller != 0x132b9ac && controller != 0x13477a0 &&
                !(controller == 0x132bbc0 && d(0) == delta + 0x132ba04) &&
                !(controller == 0x132c298 && (d(0) == delta + 0x132c0c8 || d(0) == delta + 0x132c2f0 ||
                                             d(0) == delta + 0x132c528) && !d(0x678)))) return Reason::Controller;
        }
        const U state = d(0xf8) - (delta + 0x1454168);
        if (d(0xf8) && (state > 48 || (state & 3))) return Reason::Singleton;
        if (!live || !cache->singletons) {
            for (U i = 0; i < 13; ++i)
                if (Load<U>(delta + 0x1454168, 4*i) != delta + 0x1346994 + 0x14*i) return Reason::Singleton;
            if constexpr (live) cache->singletons = true;
        }
    }
    if (same) return Reason::LocalQuiet;
    // 670F40 sees new movement latches. Prove both possible lazy loads warm.
    const auto config = [&](U r, U offset, U& result) {
        if (!can(r, 0x2804c, 4)) return false;
        const U owner = Load<U>(r, 0x2804c);
        if (!can(owner, 0x10, 4)) return false;
        const U manager = Load<U>(owner, 0x10);
        if (!can(manager, offset, 4)) return false;
        result = Load<U>(manager, offset);
        return true;
    };
    U stats, classes;
    if (!config(root, 0x6c0, stats)) return Reason::Unreadable;
    if (!stats) return Reason::ColdStats;
    if constexpr (live) if (!unit) return Reason::LocalQuiet; // 67112E skips the class lookup.
    if (!can(model, 0, 4) || !config(Load<U>(model), 0x2c0, classes)) return Reason::Unreadable;
    if (!classes) return Reason::ColdClasses;
    if (!can(unit, 0xd48, 1) || !can(classes, 0xc, 8)) return Reason::Unreadable;
    const U index = Load<B>(unit, 0xd48);
    if (index >= Load<U>(classes, 0xc)) return Reason::BonusRow;
    const U rows = Load<U>(classes, 0x10);
    if (!can(rows, 4*index, 4)) return Reason::Unreadable;
    if (!Load<U>(rows, 4*index)) return Reason::BonusRow;

    return Reason::LocalQuiet;
}

template<bool live, class Readable>
Reason Dispatch(U table, U delta, Readable can, bool& queueKind) noexcept {
    const auto slot = [=](U o) { return Load<U>(table, o) - delta; };
    if (slot(0xa8) != 0x461180) {
        if (slot(0xa8) != 0x4470b0) return Reason::ForeignSlot;
        if (!can(table, 0x1b0, 4)) return Reason::Unreadable;
        switch (slot(0x1b0)) {
        case 0x461180: case 0x47af90: case 0x4cdc40: case 0x4cdc50: case 0x4cdc70: case 0x66ba90: break;
        case 0x4cdc60: case 0x4cdc80: case 0x4cdc90:
            if constexpr (!live) if (slot(0x1b0) == 0x4cdc90) return Reason::Type6;
            queueKind = true; // 66D688 joins kinds 5 and 7 at the same queue test.
            break;
        default: return Reason::UnknownKind;
        }
    }
    if (slot(0x28) != 0x6387d0 || slot(0x30) != 0x663ff0 || slot(0x84) != 0x659220 ||
        slot(0xe8) != 0x462cb0 || slot(0xec) != 0x462cb0 || slot(0xf0) != 0x462cb0 ||
        slot(0x108) != 0x670f40 || slot(0x1a4) != 0x6543d0) return Reason::ForeignSlot;
    return Reason::LocalQuiet;
}

// Diagnostic reads never carry page evidence across occurrences. The live
// walk has typed, resident objects, but only after the direct entry test.
constexpr auto resident = [](U base, U, U) { return base != 0; };

// 6A7DD0 stops at the first non-null +A8. Only null/self leaves followed by
// a constant kind are stable while other soldiers are advancing.
bool Members(U a, U delta, bool& queueKind) noexcept {
    const U count = Load<U>(a, 0x66c), members = Load<U>(a, 0x670);
    if (!members) return !count;
    for (U i = 0; i < count; ++i) {
        const U table = Load<U>(Load<U>(members, 4*i));
        const U get = Load<U>(table, 0xa8) - delta;
        if (get == 0x461180) continue;
        if (get != 0x4470b0) return false;
        return Dispatch<true>(table, delta, resident, queueKind) == Reason::LocalQuiet;
    }
    return true;
}

// 670F65 always calls +20, even when 658F55/64DEE7 skip the node.
bool LocalTailSlot(U node, U delta) noexcept {
    if (node - delta < 0x1307000 || node - delta >= 0x144b000) return false;
    const U slot = Load<U>(node, 0x20) - delta;
    return slot == 0x462cb0 || slot == 0x447880;
}

// 646C20, also inlined at 818C31 and 818867.
bool Stopped(U a, U delta) noexcept {
    return Load<B>(a, 0x117) == 1 && Above(Load<float>(delta + 0x1318034), std::fabs(Load<float>(a, 0x194)));
}

// Begun +08 methods. Admit only the part before a target access, order
// change, event emission or controller dispatch. The prefix never changes +444.
bool LocalNode(U a, U node, U delta, Stage& stage) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    const auto f = [a](U o) { return Load<float>(a, o); };
    const bool playing = d(0x444) != 0;
    const auto waiting = [&](U elapsed, U duration) {
        return !_mm_comige_ss(_mm_set_ss(g::Add(f(elapsed), Load<float>(delta + 0x131a7b0))), _mm_set_ss(f(duration)));
    };
    switch (node) {
    case 0x1348d2c: { // 818330: parent's stance, unit command and controller select 17..19.
        const U parent = d(0x1ec), unit = d(0x1f0);
        if (stage.noCompact || !parent) return false;
        const U stance = Load<U>(parent, 0x220);
        U requested = stance == 2 ? 0x19 : 0x18;
        if (stance != 2 && stance != 3) {
            if (!unit) return false;
            bool command = false;
            if (Load<U>(unit, 0x930)) {
                const U head = Load<U>(unit, 0x934);
                if (head >= 10) return false;
                const U table = Load<U>(unit, 0x398 + 0x90*head);
                if (table - delta - 0x1307000 > 0x144d400 - 0x1307000 - 0x30) return false;
                const U slot = Load<U>(table, 0x2c) - delta;
                if (slot != 0x447880 && slot != 0x462cb0 && slot != 0x461180) return false;
                command = slot == 0x447880;
            }
            if (!command) {
                const U controller = Load<U>(parent, 0x628);
                const U slot = controller ? Load<U>(Load<U>(controller)) - delta : 0x461180;
                if (slot != 0x461180 && slot != 0x4470b0) return false;
                requested = slot == 0x461180 ? 0x17 : 0x18;
            }
        }
        return d(0x1d8) == requested;
    }
    case 0x1347270: // 818550/81865E: no retarget with null frame, +10 and +18.
        return d(0x390) - 6 > 1 && (b(0x280) == 1 || b(0x117) != 1) &&
               (!d(0x278) || (!d(0x254) && d(0x240) == d(0x28)));
    case 0x1348c28: case 0x1348c5c: case 0x1348c90: case 0x1348cc4:
    case 0x13336b0: case 0x13341b4: return true; // begun +08 = 444B60
    case 0x1333f40: case 0x1333ff4: case 0x1334028: case 0x1348df4:
        return true; // 66DC30/D0/F0 and 818490 only mark local completion.
    case 0x1333e08: return playing || b(0x24c) != 1; // 66D71D/22
    case 0x1333e3c: // 675710: no action, already emitted, or before its trigger.
        return b(0x29d) && (!playing || b(0x29e) ||
            !_mm_comige_ss(_mm_set_ss(Mul(g::UnsignedFloat(d(0x1c0)), Load<float>(delta + 0x131a7b0))),
                           _mm_set_ss(Load<float>(Load<U>(d(0x444), 4), 0x6c))));
    case 0x1333e70: case 0x13488b8: return playing; // 66D770/818D30 skip foreign +24 stores.
    case 0x1348738: case 0x13487b8: case 0x1348838: {
        if (playing) return true; // 818CCD skips 10FBBD0.
        if (stage.noCompact || !b(0x23c) || d(0x240) != d(0x28) || !d(0x240)) return false;
        // In 14542FC, 806970 may latch the receiver's own start time.
        const U base = d(0x248);
        if (!base || Load<U>(base, 8) != delta + 0x807e40) return false;
        switch (d(0x24c) - delta) {
        case 0x14542e8: return !reinterpret_cast<B(__thiscall*)(U)>(delta + 0x8062e0)(a + 0x22c);
        case 0x14542f0: return !b(0x117);
        case 0x14542f8:
            // 7DEC90 -> 1454310. 805AC0 clears stance and selects 8/9.
            // Neither builds weights; only an empty 817BB0 row is local.
            // Exclude completion (818D11 -> 8196F7).
            if (node != 0x13487b8 || d(0x274)==6 || d(0x1b8)-0xe<=1 || d(0x18)) return false;
            if (d(0x1d8)==8u+(d(0x278)==1)) return true;
            return !stage.noLeaves && d(0x1d8)<0x49 && d(0x21c) && Load<U>(delta+0x1454398)==0x360 &&
                !Load<U>(d(0x21c), (d(0x1d8)*0x49+8+(d(0x278)==1))*28+24);
        case 0x14542fc: return !reinterpret_cast<B(__thiscall*)(U)>(delta + 0x805920)(a + 0x22c);
        case 0x1454308: // 7DEE50 false: 49DE60 only decrements +368.
            return Load<U>(d(0), 0xdc) == delta + 0x5f1320 && Load<U>(d(0), 0xcc) == delta + 0x660020 &&
                   Above(f(0x368), Load<float>(delta + 0x131a7a4));
        case 0x1454310: return true;
        default: return false;
        }
    }
    case 0x1333ea4: // 66D7EC -> 66D92C: no target; stop only on timeout.
        if (stage.noLeaves || d(0x248) || FollowTimeout(a, delta)) return false;
        stage.leaf = true;
        return true;
    case 0x1333ed8: // 66D9B3/DB/DA22: no begin, target query or contact.
        if (b(0x264) && !b(0x26a)) return playing;
        return b(0x268) || (!b(0x26b) && (b(0x269) ? b(0x117) != 1 : d(0x390) - 6 > 1));
    case 0x1333f0c: { // 66DAF3/66DB60: independent action and event deadlines.
        if (b(0x25c) && b(0x25d)) return true;
        if (stage.noLeaves || !d(0x240) || d(0x240) != d(0x28) || !Load<U>(d(0x240), 8)) return false;
        const float now = Mul(g::UnsignedFloat(Load<U>(Load<U>(d(0x240), 8), 0x58)), Load<float>(delta + 0x131a7b0));
        const float event = g::Sub(g::Add(f(0x264), f(0x260)), Load<float>(delta + 0x13359fc));
        if ((!b(0x25c) && !Above(f(0x260), now)) || (!b(0x25d) && !Above(event, now))) return false;
        stage.leaf = true;
        return true;
    }
    case 0x1333f74: return d(0x250) || b(0x24d); // 66DCA8 countdown
    case 0x13340e4: return !playing || stage.acquired; // 66E060 or private radial query
    case 0x1334118: return (!playing || stage.acquired) && d(0x240) == d(0x28); // 66E220 or private radial query
    case 0x133414c: return b(0x260) && d(0x240) == d(0x28); // 66E5B5
    case 0x1334180: return d(0x248) && !Load<B>(d(0x248), 0xec); // 6758E2
    case 0x13472ec: return d(0x248) && d(0x390) != 6; // 818832, 81884E
    case 0x13485d8: case 0x1348cf8: { // 818AED/81831D: not due or unchanged order.
        if (d(0x240) != d(0x28) || !d(0x240) || !Load<U>(d(0x240), 8)) return false;
        const float now = Mul(g::UnsignedFloat(Load<U>(Load<U>(d(0x240), 8), 0x58)), Load<float>(delta + 0x131a7b0));
        return !_mm_comige_ss(_mm_set_ss(now), _mm_set_ss(f(0x250))) ||
            (node == 0x1348cf8 ? d(0x1d8) == 0x17 : !d(0x1d8) && Load<U>(d(0), 0xa8) == delta + 0x461180);
    }
    case 0x1347320: // 8188AA: moving in battle; otherwise 8188D5/8FA/91F compare the current order.
        if (d(0x240) != d(0x28) || !d(0x240) || !Load<U>(d(0x240), 8)) return false;
        return d(0x248) > 2 || d(0x1d8) == 0x3e + d(0x248) ||
               (!Stopped(a, delta) && Load<U>(Load<U>(Load<U>(d(0x240), 8), 0xb0), 0x14) > 1);
    case 0x1347358: return b(0x117) == 1; // 818962
    case 0x1348704: return d(0x240) == d(0x28); // 818C00: check order after mode lookup.
    case 0x13488ec:
        // 818DA0: expire into 6669B0 or sample the terrain (64C5F0)
        // and set a private 0x41 destination. Both paths clear route
        // ownership before resetting the controller, including on begin.
        if (stage.noLeaves || d(0x240) != d(0x28) || d(0x10) || d(0x18) || d(0x98) || d(0x170) ||
            !d(0xf8) || d(0x178) || d(0x39c) || d(0x3bc) || d(0x3c8) || d(0x5b8)) return false;
        stage.leaf = true;
        return true;
    case 0x134738c: return !d(0x254) || d(0x250) > 3 || waiting(0x24c, 0x248); // 818A46
    case 0x13489bc: case 0x1348a14: case 0x1348a6c:
        return d(0x254) > 4 || waiting(0x250, 0x24c); // 819009
    case 0x134860c: case 0x1348954: case 0x1348988:
        return playing || (b(0x118) == 1 && ((d(0x110) & 1) || !b(0x117)));
    case 0x1348920: return b(0x117) != 1 || (d(0x248) && d(0x248) != 10 && d(0x248) == d(0x1d8));
    case 0x1348bc0: return !b(0x117) || b(0x250) || !d(0x24c) || Load<U>(d(0), 0x90) == delta + 0x461180;
    case 0x1348bf4: return d(0x240) == d(0x28) && d(0x250) && d(0x250) != 10 && d(0x250) == d(0x1d8);
    default: return false;
    }
}

// 7FF680 -> 816080/8163C0: only a close unframed destination without
// a heading completes before the route submission or controller change.
bool CloseDescriptor(U a, U unit, U root, U table, U delta) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    const U order = d(0x1d8);
    if (!unit || b(0x31d) != 1 || b(0x31a) == 1 || d(0x304) || d(0x310) > 1 ||
        (b(0x118) == 1 && ((d(0x110) & 1) || !b(0x117))) || !d(0x308)) return false;
    if (!b(0x31c) && order - 0x3e <= 2) {
        if (Load<U>(table, 0x194) != delta + 0x650900) return false;
    } else if (Load<U>(table, 0x150) != delta + 0x650860 || order == 10 ||
               order != d(0x308) || order != d(0x30c) || Load<B>(unit, 0xda4) != 1) return false;
    // 57E1F0 reads the unit's mode list and radius. E1BBD0 must not lazy-load it.
    const U owner = Load<U>(root, 0x2804c);
    if (Load<U>(unit, 0x14) != root || !owner || !Load<U>(owner, 0x10) ||
        !Load<U>(Load<U>(owner, 0x10), 0x6bc)) return false;
    const float radius = reinterpret_cast<float(__thiscall*)(U)>(delta + 0x57e1f0)(unit);
    float squared;
    __asm fld radius
    __asm fmul radius
    __asm fstp squared
    const float x = g::Sub(Load<float>(a, 0x2f4), Load<float>(a, 0x48));
    const float z = g::Sub(Load<float>(a, 0x2fc), Load<float>(a, 0x50));
    return Above(squared, g::Add(Mul(z, z), Mul(x, x)));
}

// 66E780: +8 observer reads this actor's node, not another soldier's.
// Deleting with flag 1 only restores 1321210 in these embedded destructors.
bool LocalWatcher(U a, U base, U delta) noexcept {
    const U wt = Load<U>(base, 8);
    if (!wt) return false;
    if (Load<B>(base, 0x92)) {
        switch (Load<U>(wt) - delta) {
        case 0x7edd90: case 0x7eddc0: case 0x7eddf0: case 0x7ede20: case 0x7ede50:
        case 0x7ede80: case 0x7edeb0: case 0x7edee0: case 0x7edf10: case 0x7edf70: case 0x529db0: case 0x529cc0: break;
        default: return false;
        }
    }
    if (Load<B>(base, 0x18)) return true;
    if (Load<U>(wt, 0x14) != delta + 0x462cb0 && wt != delta + 0x13472a4) return false;
    if (!Load<B>(base, 0x90)) {
        if (Load<B>(base, 0x91) == 1) return false; // 66E7AF pre-begin hook
        switch (wt - delta) {
        case 0x1348ac8: case 0x13490e8: // 7FF9D4 / 7FF62A
            if (!Load<B>(base, 0x40)) return false;
            break;
        case 0x1348e5c: // 7FF3AA
            if (!Load<B>(base, 0x34)) return false;
            break;
        case 0x1349328: { // 7FF9BC completes without calling 80A170
            const U unit = Load<U>(base, 0x28);
            if (!unit) return false;
            const U link = Load<U>(unit, 0x20f8);
            return !link || Load<U>(link, 0x44) != unit;
        }
        default: return false;
        }
    }
    if (wt == delta + 0x13492e0) return true; // +08 = 444B60
    if (Load<U>(base, 0x14) != a + 0x228) return false;
    const U step = Load<U>(wt, 8) - delta;
    if (step == 0x819430) { // 64F940 is false without either attachment.
        const U owner = Load<U>(base, 0x10);
        return owner && Load<U>(owner) == a;
    }
    if (step == 0x819740) return Load<U>(base, 0x28) != 0; // unit +20F8 / +44, then own node
    return step == 0x819690 || step == 0x8196b0 || step == 0x8196d0;
}

template<class Readable>
__forceinline Reason Track(U a, U delta, float now, Readable can, Stage* stage = nullptr) noexcept {
    bool changed;
    if (!g::LabelsMatch(a + 0x394, can, changed)) return Reason::Unreadable;
    if (changed) return Reason::LabelsChanged;
    const auto f = [a](U offset) { return Load<float>(a, offset); };
    if (!Above(f(0x4f4), f(0x148)) && !Above(f(0x4f4), f(0x14c))) {
        bool blocked;
        if (!g::TerrainProbe(a, Load<float>(delta + 0x1325cac), delta, can, blocked)) return Reason::TerrainUnknown;
        if (blocked && !Above(f(0x5d4), now)) return Reason::TerrainBlocked;
        if (stage) stage->clearsTerrain = !blocked;
    } else if (stage) stage->clearsTerrain = true;
    if (Load<B>(a, 0x174) && !Load<B>(a, 0x117) && (!Load<B>(a, 0x3a4) || !Load<B>(a, 0x13c)))
        return Reason::Reset;
    return Reason::LocalQuiet;
}

// 67A050: verified +628 providers return null or the immutable action owner.
// 67A272 copies pose into this soldier; 67A529 samples owner/clip into +5F0/4.
bool Controlled(U a, U delta, Stage& stage, bool& motion) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    const auto refuse = [&](U reason) { stage.refusal = reason; return false; };
    if (d(0x10) || d(0x18)) return refuse(KNTWR_COMMIT_control_attachment);
    if (Load<U>(d(0), 0x1a8) != delta + 0x67a050 ||
        (Load<U>(d(0), 0xfc) != delta + 0x447880 && Load<U>(d(0), 0xfc) != delta + 0x5b3280))
        return refuse(KNTWR_COMMIT_control_dispatch);
    if (d(0x1ec)) {
        // 66D42A bypasses the parent's driver entirely. 5B3280 only
        // observes its +E8 leaf, and 66D51D bypasses the command test.
        if (stage.noLeaves || Load<U>(d(0), 0xc) != delta + 0x66ce00 ||
            Load<U>(Load<U>(d(0x1ec)), 0xe8) != delta + 0x462cb0) return refuse(KNTWR_COMMIT_control_parent);
        stage.leaf = true;
    }
    const U owner = d(0x628), vt = Load<U>(owner) - delta;
    if (vt == 0x1334250) {
        if (Load<U>(owner, 0x64) && Load<B>(owner, 0x9c) == 1 && Load<U>(owner, 0x78)) {
            // 65A866/62F5E5 read the frame matrix and yaw, returning
            // stack temporaries. 67A718/20 write only this actor's pose.
            if (stage.noLeaves) return refuse(KNTWR_COMMIT_control_frame);
            stage.leaf = true;
        }
        if (!d(0x224) && b(0x478) == 1 && b(0x35b) == 1 && b(0x2e4) != 1) {
            // 646C05 tests only whether the embedded descriptor exists.
            const U getter = d(0x2d4) ? Load<U>(d(0x2d4), 0x38) - delta : 0;
            if (getter != 0x461180) {
                if (stage.noLeaves || getter != 0x6da680) return refuse(KNTWR_COMMIT_control_watcher);
                stage.leaf = true;
            }
        }
    } else if (vt != 0x1334218) {
        // Same null provider and zero phase as 1334218.
        if (stage.noLeaves || vt != 0x13341e8) return refuse(KNTWR_COMMIT_control_owner);
        stage.leaf = true;
    }
    const U kind = d(0x62c);
    if (kind == 2) {
        // 67A112 rounds 910.222 to at least 910. Within that wrapped arc
        // 67A153 jumps to the pose copy, never the reset at 67A1A3.
        const uint16_t turn = Load<uint16_t>(a, 0x64) - Load<uint16_t>(a, 0x648);
        if (turn <= 910 || turn >= 65536 - 910)
            return !b(0xec) || d(0x630) != 0xd || refuse(KNTWR_COMMIT_control_pose);
        // 67A17B -> 817C10 sets a private destination, then falls
        // through to the kind 3/4 motion. 7F7380 must not unlink.
        if (stage.noLeaves || !b(0xec) || d(0x178) || d(0x98) || !d(0xf8) || d(0x630) == 0xd)
            return refuse(KNTWR_COMMIT_control_turn);
        stage.leaf = true;
    }
    if (kind < 2) return !b(0xec) || kind == 1 || d(0x630) != 0xd || refuse(KNTWR_COMMIT_control_pose);
    if (kind > 4) return !b(0xec) || d(0x1b8) != 0xd || refuse(KNTWR_COMMIT_control_pose);
    // Dead kind 4 calls 819770, but 819797 exits after three private stores.
    if (!b(0xec)) return kind == 3 || b(0x18c) == 1 || refuse(KNTWR_COMMIT_control_dead);
    // 67A1D5 -> 6597D5: completed paths and pending, unfinished
    // requests take the same private motion tail as route zero.
    motion = true;
    const U route = d(0x390);
    if (route) {
        if (stage.noLeaves || route > 7) return refuse(KNTWR_COMMIT_control_route);
        if (route == 1) return refuse(KNTWR_COMMIT_control_submit);
        if (route == 2 && (!d(0x39c) || Load<B>(d(0x39c), 0x20) == 1)) return refuse(KNTWR_COMMIT_control_pending);
        // A far turn may first reset the +117 latch at 806520.
        if (kind == 2 && route - 4 <= 1 && (b(0x174) || d(0x184) == 2)) return refuse(KNTWR_COMMIT_control_turn);
        stage.leaf = true;
    }
    if (d(0x170) || d(0x1d8) > 0x48 || (d(0x220) > 1 && (stage.noLeaves || d(0x220) != 3)))
        return refuse(KNTWR_COMMIT_control_motion);
    if (d(0x220) == 3) stage.leaf = true;
    if (d(0x444) && Load<U>(d(0), 0xcc) != delta + 0x660020) return refuse(KNTWR_COMMIT_control_action);
    return vt != 0x1334250 || d(0x220) || (d(0x1e8) && Load<U>(d(0x1e8), 0x18) != 1) ||
           refuse(KNTWR_COMMIT_control_allocate);
}

// Live only: 53EF0B returns true without consulting the unit's state.
bool TrueCommand(U unit, U count, U delta) noexcept {
    if (count > 10) return false;
    const U head = Load<U>(unit, 0x934);
    if (head >= 10) return false;
    const U vt = Load<U>(unit, 0x398 + head*0x90), va = vt - delta;
    return !(va & 3) && va >= 0x1307000 && va <= 0x144d400 - 0x38 && Load<U>(vt, 0x34) == delta + 0x447880;
}

// 55C2E0 dispatches through the top entry; these slots are constant or
// compare the entry's own state (+1C) to three immutable singleton addresses.
bool LocalQueue(U entries, U count, U delta) noexcept {
    if (count > 8) return false;
    const U top = Load<U>(entries, 0x418 + count*8);
    if (!top || !Load<U>(top)) return false;
    switch (Load<U>(Load<U>(top), 0xc) - delta) {
    case 0x462cb0: case 0x461180: case 0x447880: case 0x55c300: return true;
    default: return false;
    }
}

bool LocalBegin(U node, U order) noexcept {
    // 815FC0/D0/E0 -> 662E70: unchanged orders return at 66342E.
    return node == 0x13336b0 || node == 0x13488ec || (node == 0x1348c28 && order == 0x18) ||
           (node == 0x1348c5c && order == 0x19) || (node == 0x1348c90 && order == 0x17);
}

// 66CEA8 and 66D1D5 bypass the sequencer and motion. E5F760 selects a
// read-only clip by variant; never follow a completed displacement into 7FD070.
Reason Stationary(U a, U delta, bool queueKind, bool specialTable, Result& out, Stage& stage) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    out.flags = NativeStep;
    bool motion = false;
    if (d(0x628) && !Load<uint16_t>(a, 0xb4) &&
        (b(0xec) == 1 || (b(0x37a) && (specialTable || d(0x1b8) != 0x4b)))) {
        if (!Controlled(a, delta, stage, motion)) return Reason::Inactive;
    } else if (!b(0xec)) {
        const auto clip = [&]() -> U {
            const U db = Load<U>(d(0x218)), rows = Load<U>(db, 0x2c);
            if (!Load<U>(rows, 24*d(0x1bc) + 0x14)) return 0;
            return reinterpret_cast<U(__thiscall*)(U, U, U)>(delta + 0xe5f760)(db, d(0x1bc), d(0x1e0));
        };
        if (!specialTable && d(0x1b8) == 0x4b) {
            // 679300 returns before the timer; outside the clip only 67950A
            // avoids both order changes and the weighted draw at 67952C.
            const U action = d(0x444);
            if (action && d(0x1c0) <= Load<U>(Load<U>(action, 4), 0x50)) return Reason::LocalQuiet;
            if (d(0x1d8) - 0x3c <= 1) {
                // 67951A skips the order change. 6595A0 clears only local
                // fields when there is no route ownership or controller exit.
                if (stage.noLeaves || Load<U>(d(0), 0xc) != delta + 0x66ce00 || !d(0x218) ||
                    !d(0x28) || d(0x45c) != d(0x28) || d(0x39c) || d(0x3bc) || d(0x3c8) ||
                    (b(0x118) == 1 && ((d(0x110) & 1) || !b(0x117)))) return Reason::Inactive;
                stage.leaf = true;
                out.flags |= DeathDraw;
                return Reason::LocalQuiet;
            }
            if (d(0x1bc) - 0x32a <= 4 || !d(0x218) || d(0x1bc) >= 0x360) return Reason::Inactive;
            const U row = clip();
            if (!row || (Load<B>(row, 0x60) && (Load<U>(row, 0x5c) || Load<U>(row, 0x54))))
                return Reason::Inactive;
            return Reason::LocalQuiet;
        }
        if (b(0x37a) && d(0x628)) return Reason::Inactive;
        if (!b(0x5ee)) {
            if (!d(0x218) || d(0x1bc) >= 0x360) return Reason::Inactive;
            // Empty clip row: 66CFEA jumps directly to the private +5EE store.
            const U row = clip();
            if (row && d(0x1c0) + 1 >= Load<U>(row, 0x50)) {
                // 66D00B..DF: only F uses a destination, 14/15 sample a curve.
                const U kind = Load<U>(row, 0x1c);
                if (kind - 0x14 <= 1) return Reason::Inactive;
                const float x = kind == 0xf ? g::Sub(Load<float>(a, 0x5f0), Load<float>(a, 0x48)) : Load<float>(delta + 0x14d0848);
                const float z = kind == 0xf ? g::Sub(Load<float>(a, 0x5f4), Load<float>(a, 0x50)) : Load<float>(delta + 0x14d084c);
                if (Above(g::Add(Mul(x, x), Mul(z, z)), Load<float>(delta + 0x131a7a4))) return Reason::Inactive;
            }
        }
    } else {
        if (b(0xec) != 1) return Reason::Inactive;
        if (b(0xb5) != 1) {
            if (b(0xb4) != 1) return Reason::Inactive;
            if (d(0x224) == 0x12 || b(0x4b4)) {
                // 66C160 skips absent/completed nodes. Otherwise use a pure +08.
                if (b(0x2c4) == 1 && !b(0x234)) {
                    if (d(0x230) != a) return Reason::Inactive;
                    const U node = d(0x22c) - delta;
                    if (!b(0x23c)) {
                        if (stage.noLeaves || !LocalBegin(node, d(0x1d8))) return Reason::Inactive;
                        stage.leaf = true;
                    }
                    if (node == 0x1333e3c && !b(0x29d)) {
                        if (!stage.acquired) return Reason::WrongNode; // 66D2CE -> 66C160 -> 66D750
                    } else if (node == 0x1348b44) {
                        // 55B0AA and 81933D bypass both order submissions.
                        if (d(0x1d8) == 5 || (d(0x1f0) && Load<B>(d(0x1f0), 0xda4) != 1)) {
                            if (stage.noLeaves) return Reason::Inactive;
                            // If First is false, 819346 resubmits only order five,
                            // and only when node+45 does not request a remap.
                            const bool first = reinterpret_cast<B(__thiscall*)(U)>(delta + 0x64f8f0)(a) &&
                                               reinterpret_cast<B(__thiscall*)(U)>(delta + 0x63b3e0)(a);
                            if (first ? d(0x1d8) != 5 : d(0x1d8) == 5 && (d(0x260) != 5 || b(0x271)))
                                return Reason::Inactive;
                            stage.leaf = true;
                        }
                    } else if (node == 0x1347270 || node == 0x1348704 || !LocalNode(a, node, delta, stage)) return Reason::Inactive;
                    if (node == 0x13488ec) out.flags |= PoseInstall;
                }
                if (d(0x224) == 0x12 ? d(0x1d8) > 0x48 : d(0x1b8) == 0xd) return Reason::Inactive;
            } else if (!specialTable && d(0x50c) == 0xd) return Reason::Inactive;
        }
        if (d(0x10)) {
            // With no motion, only 639200's material getters can observe the attachment.
            const U vt = Load<U>(d(0x10));
            if (stage.noLeaves || !vt || Load<U>(vt, 0x14) != delta + 0x461180 ||
                Load<U>(vt, 0x1c) != delta + 0x461180) return Reason::ForeignAttachment;
            stage.leaf = true;
        }
    }
    if (d(0x5b8)) {
        // Only 66D443 observes the followed actor in these two stationary
        // arms. Use the phase-A pose, never another worker's live position.
        if (stage.noLeaves || motion || b(0xec) != 1 || !Load<uint16_t>(a, 0xb4) ||
            Load<U>(d(0), 0xc) != delta + 0x66ce00) return Reason::ForeignAttachment;
        out.flags |= FollowPose;
        stage.leaf = true;
    }
    if (!LocalTailSlot(d(0x22c), delta)) return Reason::WrongNode;
    const U root = d(0x28), unit = d(0x1f0);
    if (b(0xec) == 1 && b(0xa1) == 1 && unit && !d(0x1ec)) {
        // 66D535 and 805880 must be leaves, then only a read-only command
        // and the short 55C440 state test precede the private +F0 store.
        const U slot = Load<U>(d(0x22c), 0x18) - delta;
        if (slot != 0x447880) {
            if (slot != 0x462cb0) return Reason::Inactive;
            if (b(0x35b) == 1 && !b(0x2e4)) {
                if (!d(0x2d4)) return Reason::Inactive;
                const U getter = Load<U>(d(0x2d4), 0x14) - delta;
                if (getter != 0x462cb0) {
                    if (stage.noLeaves || (getter != 0x447880 && getter != 0x55c3e0)) return Reason::Inactive;
                    stage.leaf = true;
                }
            }
            const U count = Load<U>(unit, 0x930), state = Load<U>(unit, 0xaa0);
            if (count && !kntwr_command::ActiveReturnsFalse(unit, count, delta, resident)) {
                if (stage.noLeaves || !TrueCommand(unit, count, delta)) return Reason::UnresolvedCommand;
                stage.leaf = true;
            } else if (state && state != 2) {
                // 55C780/55AB80 read manager mode and unit count only.
                const U context = Load<U>(unit, 0xc00);
                if (stage.noLeaves || !context || !Load<U>(context, 8) || !Load<U>(Load<U>(context, 8), 0xb0))
                    return Reason::UnresolvedCommand;
                stage.leaf = true;
            }
        }
    }
    if (!root || !Load<U>(root, 8)) return Reason::Unreadable;
    const U model = Load<U>(root, 8);
    const float now = Mul(g::UnsignedFloat(Load<U>(model, 0x58)), Load<float>(delta + 0x131a7b0));
    if (b(0xec) && g::AgentActive(a, now, delta + 0x176cff8)) return Reason::AgentActive;
    if (motion) {
        // 67A1D5 calls the same 659600 as the ordinary move; +390 is
        // not itself a reason to serialize a controller.
        const U route = d(0x390);
        if (d(0x62c) == 2) out.flags |= PoseInstall;
        if (route) out.flags |= RouteMotion;
        if (route - 4 <= 1) {
            const auto reason = Track(a, delta, now, resident);
            if (reason != Reason::LocalQuiet) {
                stage.refusal = reason == Reason::Reset ? KNTWR_COMMIT_control_reset :
                    reason == Reason::LabelsChanged ? KNTWR_COMMIT_control_labels : KNTWR_COMMIT_control_terrain;
                return reason;
            }
        }
        if (route == 3 || (route - 4 <= 1 && d(0x184) == 2 && (b(0x117) == 1 || d(0x3a8)))) {
            if (b(0x3a4) != 1 || d(0x3bc) > 4 || (d(0x3bc) && !d(0x398)) ||
                (d(0x3c8) && (!d(0x3bc) || !d(0x3cc)))) {
                stage.refusal = KNTWR_COMMIT_control_gather;
                return Reason::Gather;
            }
            if (d(0x39c)) out.flags |= DeferRequest;
            if (d(0x3bc)) out.flags |= DeferSubjects;
        } else if (route - 4 <= 1 && !d(0x3a8) && b(0x414) == 1 && ((d(0x438) & 1) || !b(0x440))) {
            if (d(0x404) || d(0x434)) return Reason::Driver;
            if (d(0x178) && !(d(0x438) & 4)) {
                stage.refusal = KNTWR_COMMIT_control_unlink;
                return Reason::Unlink;
            }
        }
    }
    if (unit && queueKind && Load<U>(Load<U>(model, 0xb0), 0x14) - 2 <= 3) {
        const U entries = Load<U>(unit, 0xadc), count = Load<U>(entries, 0x460);
        if (count && (stage.noCompact || !LocalQueue(entries, count, delta))) return Reason::UnresolvedQueue;
    }
    out.timer = d(0x518);
    const auto timed = Timer<true>(out.timer, root, now, delta, resident);
    if (timed != Reason::LocalQuiet) return timed;
    // Only 67A1D5 reaches movement; a stopped/dead actor goes straight to 670F40.
    return TailInputs<true>(a, delta, unit, root, model, false, resident, &stage, false, motion);
}

// Read-only 66DD10 preflight. 5FC070 scales the high half by 1/65535;
// these integer cutoffs are exact even with directed single-precision rounding.
Reason Idle(U a, U root, U unit, U mode, U order, bool first, U delta, Result& out, bool compact,
            bool installing = false) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    if (!installing && d(0x240) != root) return Reason::WrongNode;
    if (d(0x444) || (mode > 1 && (b(0x18c) || (b(0x118) == 1 && ((d(0x110) & 1) || !b(0x117))))))
        return Reason::LocalQuiet;
    // 658E5E -> 61D92D/36: the replacement is always unlatched 49h.
    const U descriptor = installing ? 0x49 : d(0x24c);
    const bool latched = !installing && b(0x250) != 0;
    const auto unchanged = [&](U requested) {
        // 6631E1 can remap zero to four on related kinds 0/1.
        return requested == order && order != 10 && (order || Load<U>(d(0), 0xa8) == delta + 0x461180);
    };
    if (!first && !latched && descriptor != 0x49)
        return unchanged(descriptor) ? Reason::LocalQuiet : Reason::ChangedOrder;
    const U model = Load<U>(root, 8);
    U state = IdleSeed(Load<U>(model, 0x50), Load<U>(model, 0x58), d(0x2c));
    const auto draw = [&] {
        out.flags |= IdleDraw;
        state = NextSeed(state);
        return state >> 16;
    };
    const auto refuse = [&] { return out.flags & IdleDraw ? Reason::WrongNode : Reason::ChangedOrder; };
    const auto change = [&](U requested) {
        // 663300 adds at most one weight per row. 7EE7AB grows the array
        // only when the existing capacity cannot fit the whole range.
        constexpr U ranges[]{0x14520b0,0x14520c0,0x14520c8,0x14520d0,0x14520b8,0x14520e8,0x14520d8,0x14520e0};
        if (!compact || requested > 7 || (!installing && !(out.flags & IdleDraw)) || !d(0x21c) ||
            d(0x45c) != root || Load<U>(d(0), 0xa8) != delta + 0x461180 ||
            Load<U>(d(0), 0xcc) != delta + 0x660020) return refuse();
        const U limit = Load<U>(delta + ranges[requested], 4);
        if (!d(0x46c) || limit > d(0x464) || limit > 11) return refuse();
        out.flags |= IdleDraw | RebuildIdle;
        return Reason::LocalQuiet;
    };
    if (!first && descriptor == 0x49 && (!latched || draw() <= 65)) { // 66DE62
        if (b(0x378))
            return order - 0x14 <= 2 || order == 6 || order == 7 ? Reason::LocalQuiet : change(7);
        if (unit && Load<int32_t>(unit, 0x194) >= 3 && Load<U>(Load<U>(Load<U>(d(0x218)), 0x2c), 0x59c))
            return order == 4 ? Reason::LocalQuiet : change(4);
        if (order) return change(0);
        const U roll = draw(); // 66DF04 precedes even the +F0 override.
        if (!unchanged(0)) return refuse();
        if (Load<U>(d(0), 0xf0) == delta + 0x462cb0) {
            const auto available = reinterpret_cast<B(__thiscall*)(U, U)>(delta + 0x664b40);
            for (U k = 1; k <= 3; ++k)
                if (roll < k * 16384 && available(a, k)) return change(k);
        }
        return Reason::LocalQuiet;
    }
    // PrivateIdle redirects both draws. 66E03F can start a clip, so the
    // 6595A0 reset must own no request, subjects or controller exit.
    if (draw() > 655 || !d(0x468)) return Reason::LocalQuiet;
    return compact && d(0x45c) == root && !d(0x39c) && !d(0x3bc) && !d(0x3c8) &&
           !(b(0x118) == 1 && ((d(0x110) & 1) || !b(0x117))) &&
           Load<U>(d(0), 0xcc) == delta + 0x660020 ? Reason::LocalQuiet : refuse();
}

template<bool live, class Readable>
__forceinline Reason Observe(U a, U delta, Result& out, Stage* stage, Readable can, bool reissue = false) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    if (!can(a, 0, 4)) return Reason::Unreadable;
    const U table = d(0);
    if (!can(table, 0xc, 4)) return Reason::Unreadable;
    const bool knownTable = live && table == stage->table;
    const U type = table - delta;
    const bool extended = live && type == 0x132ba04;
    const bool mounted = live && (type == 0x132c0c8 || type == 0x132c2f0 || type == 0x132c528);
    const bool group = live && (type == 0x13394c0 || type == 0x13396e4 || type == 0x1339924 ||
                                type == 0x1339b64 || type == 0x1339da4 || type == 0x133af78);
    const bool wrapper = live && (type == 0x132b7d8 || extended || mounted || group);
    if (!knownTable && !wrapper && Load<U>(table, 0xc) != delta + 0x66ce00) return Reason::ForeignEntry;
    if constexpr (!live) out.flags |= DirectEntry;
    if (!can(a, 0, 0x62c) || !can(table, 0x28, 0x180)) return Reason::Unreadable;
    const bool stationary = live && (b(0xec) != 1 || Load<uint16_t>(a, 0xb4) || d(0x628));
    const U node = d(0x22c) - delta;
    const bool running = live && !stationary && b(0x2c4) == 1 && !b(0x234);
    const bool idle = running && node == 0x133405c && !mounted;
    const bool move = running && (node == 0x1348b44 || node == 0x1347270);
    const bool replacingMove = (reissue && !stage->acquired) || (live && stage->installingAttack);
    bool beginIdle = idle && !b(0x23c) && !replacingMove;
    bool attachedDriver = false;
    bool watcherStop = false;
    U deferred = 0;
    bool replaceNode = false;
    bool queueKind = false;
    if constexpr (live) {
        // 6F466F skips member updates when dead. Empty 6FB080 reads no
        // other actor's +370/+374; the unframed 6FA2E7 uses only terrain.
        if (group && (b(0xec) || d(0x66c) || d(0x1ec) || d(0x18) || d(0x10) ||
                      (b(0xb4) == 1 && d(0x508)) || (b(0x37a) && d(0x628)))) return Reason::ForeignEntry;
        if (wrapper && d(0x66c) && !Members(a, delta, queueKind)) return Reason::ForeignEntry;
        // 602EC7 cannot see activity D. Dead or attached actors also bypass 5B7B20.
        if (extended && (!d(0x1e8) || (!stage->deferRider && b(0xec) && !d(0x1ec) && (d(0x698) & 0x7fffffff) &&
            Load<U>(d(0x1e8), 0x18) == 1))) return Reason::ForeignEntry;
        // 5FCEB0: no pending command, pose copy, chain or constraints. The
        // suffix only clears +69C and copies +58 to +620 (610752/60754C).
        if (mounted && (d(0x674) || d(0x684) || b(0x69c) == 1 ||
            (b(0xec) == 1 && ((!b(0xb4) && !d(0x628) && !d(0x224) && (d(0x6a0) || b(0x6a6) == 1)) ||
                               (b(0x69d) == 1 && d(0x6a8)))))) return Reason::ForeignEntry;
        if (!stationary && !replacingMove) {
            if (running && d(0x230) != a) { stage->refusal = KNTWR_COMMIT_node_receiver; return Reason::WrongNode; }
            if (running && !b(0x23c) && !beginIdle) {
                if (stage->noLeaves || (!LocalBegin(node, d(0x1d8)) && (stage->noCompact || node != 0x1348d2c)))
                    return Reason::WrongNode;
                stage->leaf = true;
            }
            if (node != 0x1348b44 && node != 0x133405c && !(stage->acquired && (node == 0x1333e3c || node == 0x1333ea4)) &&
                (running ? !LocalNode(a, node, delta, *stage) : !LocalTailSlot(d(0x22c), delta))) {
                if (!running) stage->refusal = KNTWR_COMMIT_node_tail;
                return Reason::WrongNode;
            }
            if (b(0xa1) == 1 && Load<U>(d(0x22c), 0x18) != delta + 0x462cb0 &&
                Load<U>(d(0x22c), 0x18) != delta + 0x447880) {
                stage->refusal = KNTWR_COMMIT_node_command;
                return Reason::WrongNode;
            }
            if (!running || node != 0x1348b44) out.flags = NativeStep;
        }
    }
    const auto local = [&] {
        if (b(0xec) != 1 || Load<uint16_t>(a, 0xb4) || d(0x628)) return Reason::Inactive;
        if (d(0x1ec) || d(0x18) || d(0x10) || d(0x444) || d(0x5b8)) return Reason::ForeignAttachment;
        return Reason::LocalQuiet;
    };
    if constexpr (live) {
        if (!stationary) {
            if (d(0x18) || d(0x10)) return Reason::ForeignAttachment;
            // A false +F0 leaf bypasses 66D313. A dead reference is cleared
            // at 659110 before the angle read. No admitted path writes +EC.
            if (d(0x1ec) && Load<U>(Load<U>(d(0x1ec)), 0xf0) != delta + 0x462cb0) {
                // 66D31D skips the parent's clip. 658E74 visits only the
                // secondary watcher; 658E8D must skip both node installers.
                if (stage->noLeaves || wrapper || Load<U>(d(0x1ec)) != delta + 0x132ba04 ||
                    Load<U>(d(0x1ec), 0x628) || d(0x224) || b(0x5bc) == 1 ||
                    b(0x5ab) == 1 || b(0x5c0) || b(0x35b) == 1) return Reason::ForeignAttachment;
                attachedDriver = stage->leaf = true;
            }
            if (d(0x5b8) && Load<B>(d(0x5b8), 0xec) == 1) return Reason::ForeignAttachment;
            if (d(0x444) && Load<U>(table, 0xcc) != delta + 0x660020) return Reason::ForeignSlot;
            if (wrapper || d(0x444) || d(0x1ec) || d(0x5b8)) out.flags = NativeStep;
        }
    }
    if (knownTable) queueKind = stage->queueKind;
    else if (!wrapper) {
        const auto reason = Dispatch<live>(table, delta, can, queueKind);
        if (reason != Reason::LocalQuiet) return reason;
        if constexpr (live) {
            stage->table = table;
            stage->queueKind = queueKind;
        }
    }
    if constexpr (live) if (stationary) return Stationary(a, delta, queueKind, extended || mounted || group, out, *stage);
    if constexpr (!live) {
        const auto reason = local();
        if (reason != Reason::LocalQuiet) return reason;
    }
    const U unit = d(0x1f0), root = d(0x28);
    if (!unit) {
        // 659017, 654463/49A/4C3, 671134, 66D51B and 66D619 skip the
        // unit dependencies. 649535 may still use an alternate stats holder.
        if constexpr (live) out.flags = NativeStep;
        else return Reason::MissingUnit;
    }
    if (!can(root, 8, 4)) return Reason::Unreadable;
    const bool same = live && unit == stage->unit && root == stage->root;
    const U model = same ? stage->model : Load<U>(root, 8);
    if (!can(model, 0x58, 4)) return Reason::Unreadable;
    const float now = same ? stage->now :
        Mul(g::UnsignedFloat(Load<U>(model, 0x58)), Load<float>(delta + 0x131a7b0));
    if constexpr (!live) {
        const auto reason = Activity(a, now, delta);
        if (reason != Reason::LocalQuiet) return reason;
    }
    if constexpr (!live) if (node != 0x1348b44 || d(0x230) != a || b(0x234) || !b(0x23c) || b(0x2c4) != 1)
        return Reason::WrongNode;
    if constexpr (!live) out.flags |= MoveNode;
    const U route = d(0x390);
    if constexpr (!live) {
        if (route - 4 > 1) return Reason::WrongRoute;
        out.flags |= route == 4 ? Route4 : Route5;
    }
    // 671B21 clears phase C for a pending 1348EEC (both getters null).
    const U phase = live && stage->installingAttack ? 0 : d(0x224);
    if constexpr (live) {
        if (d(0x228) != a) { out.flags = DriverOwner; return Reason::Driver; }
        if (phase && d(0x5b8)) return Reason::ForeignAttachment;
        if (phase) out.flags = NativeStep;
    }
    if (phase == 2) return Reason::Phase;
    if (phase == 0xc) {
        // 671B08/17 retain C only for a pending observer with an embedded
        // descriptor. Otherwise 671B21 resets +618 and re-enters 658C50.
        if constexpr (live) {
            const U wt = d(0x2d4);
            if (b(0x35b) != 1 || b(0x2e4) || !wt || (wt == delta + 0x13472a4 && b(0x31c)) ||
                (Load<U>(wt, 0x3c) != delta + 0x6da680 &&
                 (Load<U>(wt, 0x3c) != delta + 0x461180 || Load<U>(wt, 0x40) != delta + 0x6da680)))
                return Reason::Phase;
        } else return Reason::Phase;
    }
    const auto watcher = [&] { return d(0x2d4) == delta + 0x13493b8 || d(0x2d4) == delta + 0x1349054; };
    if (!phase) {
        const bool secondary = b(0x5ab) == 1 && !b(0x534);
        if (unit && !can(unit, 0xd9d, 1)) return Reason::Unreadable;
        const bool leader = unit && Load<B>(unit, 0xd9d) && !b(0x36c);
        if constexpr (live) {
            const bool primary = b(0x35b) == 1;
            const U wt = d(0x2d4);
            // 67191E: an empty target with a pending watcher returns at 671A75.
            // An existing target with no pending watcher returns at 671939/46.
            if (b(0x5c0)) {
                const bool target = d(0x5c4) && Load<U>(d(0x5c4));
                const bool pending = primary && !b(0x2e4);
                // 671AA0 skips node replacement for an existing 1348704 descriptor.
                if (!target && !pending && (node != 0x1348704 || d(0x248) != 1 || b(0x24c))) return Reason::Driver;
                if (target && pending && !(wt == delta + 0x13472a4 && b(0x31c)) &&
                    (!wt || Load<U>(wt, 0x14) != delta + 0x462cb0 ||
                     Load<U>(wt, 0x3c) != delta + 0x461180 || Load<U>(wt, 0x40) != delta + 0x461180)) return Reason::Driver;
                out.flags = NativeStep;
            }
            if (leader) {
                // 809D10 replaces a simple embedded node with 7E2D30. The
                // other +128 (650560) draws the model seed at 61D896.
                if (Load<U>(table, 0x128) != delta + 0x809d10 || d(0x5b8) ||
                    (b(0x2c4) == 1 && (d(0x230) != a || (!move && !idle))) || !d(0x2c8)) {
                    return Reason::Driver;
                }
                out.flags = NativeStep;
            }
            if (secondary) {
                if (!LocalWatcher(a, a + 0x51c, delta) || (primary && !b(0x2e4) &&
                    (!wt || Load<U>(wt, 0x14) != delta + 0x462cb0))) {
                    out.flags = DriverSecondary;
                    return Reason::Driver;
                }
                out.flags = NativeStep;
            } else if (attachedDriver) {
                if (leader) return Reason::Driver;
            } else if (reissue) {
                if (leader || d(0x5b8) || d(0x178) || b(0x174)) {
                    stage->refusal = leader ? KNTWR_COMMIT_reissue_leader : d(0x5b8) ? KNTWR_COMMIT_reissue_follow :
                        d(0x178) ? KNTWR_COMMIT_reissue_unlink : KNTWR_COMMIT_reissue_reset;
                    return Reason::Driver;
                }
            } else if (primary) {
                const U kind = wt - delta;
                if (stage->installingAttack) {
                    // PrepareMelee proved the destructor, watcher and 665860 order.
                    if (leader) return Reason::Driver;
                    replaceNode = true;
                    out.flags = NativeStep;
                } else if (!b(0x35c) && !b(0x2e4) && (kind == 0x1349054 || kind == 0x1349250 ||
                    kind == 0x1349298 || kind == 0x13472a4)) {
                    const auto refuse = [&](U flag) { out.flags = flag; return Reason::Watcher; };
                    // 63CDD0 and the installer can both destroy the old embedded node.
                    if ((b(0x35d) == 1 && d(0x2d0) != a + 0x228) || !d(0x2dc) ||
                        Load<U>(d(0x2dc)) != a || d(0x2e0) != a + 0x228) return refuse(BeginReceiver);
                    if (leader || (b(0x2c4) == 1 && (d(0x230) != a || (!stage->stoppingAttack &&
                        node != 0x1348b44 && node != 0x1347270 && node != 0x133405c && node != 0x1334028))))
                        return refuse(BeginNode);
                    if (kind == 0x13472a4) {
                        if (!CloseDescriptor(a, unit, root, table, delta)) return Reason::Watcher;
                    } else if (kind == 0x1349054) {
                        if (Load<U>(table, 0x134) != delta + 0x650600) return refuse(BeginReceiver);
                        watcherStop = !Stopped(a, delta); // 665E42 can finish before 665E48.
                    } else {
                        // 7FF800/820 -> 650C30/80 -> 665E60. 818E93 must retain
                        // the order; 818F32 finishes order 9 without submitting one.
                        if (kind == 0x1349250) {
                            if (Load<U>(table, 0x174) != delta + 0x650c30) return refuse(BeginReceiver);
                            if (!d(0x2f4) || d(0x2f4) == 10 || d(0x2f4) != d(0x1d8)) return refuse(BeginOrder);
                        } else {
                            if (Load<U>(table, 0x178) != delta + 0x650c80) return refuse(BeginReceiver);
                            if (d(0x1d8) != 9) return refuse(BeginOrder);
                        }
                        watcherStop = true;
                    }
                    if (watcherStop) {
                        if (d(0x178) || !d(0xf8) || d(0x444) || d(0x170)) return refuse(BeginController);
                        if (d(0x3bc) > 4 || (d(0x3bc) && !d(0x398)) ||
                            (d(0x3c8) && (!d(0x3bc) || !d(0x3cc)))) return refuse(BeginSubjects);
                        if (d(0x3bc)) deferred |= DeferSubjects;
                        if (d(0x39c)) deferred |= DeferRequest;
                    }
                    replaceNode = true;
                    beginIdle = false;
                    out.flags = NativeStep;
                } else if ((wt == delta + 0x13486bc || (!stage->noCompact && wt == delta + 0x1348640)) && !b(0x619)) {
                    // +0C = 47AF90: 658CA8 takes the direct driver instead.
                    if (!b(0x618) || !running) return Reason::Driver;
                    out.flags = NativeStep;
                } else if (!stage->noCompact && wt == delta + 0x1348640 && b(0x35c) && b(0x619)) {
                    // 7FF330 must return this actor's own node. 8196F7
                    // starts a new shared transaction only on completion.
                    if (b(0x35e) || !d(0x2dc) || Load<U>(d(0x2dc)) != a || !running ||
                        (Load<U>(table, 0xf0) != delta + 0x462cb0 && !(extended && !d(0x67c))) ||
                        (b(0x33c) && !b(0x33e) && Load<U>(d(0x22c), 0x1c) != delta + 0x808bb0 &&
                         Load<U>(d(0x22c), 0x1c) != delta + 0x462cb0)) return Reason::Watcher;
                    out.flags = NativeStep;
                } else {
                    if (!wt || (!b(0x619) && Load<U>(wt, 0xc) != delta + 0x461180) ||
                        !LocalWatcher(a, a + 0x2cc, delta)) return Reason::Watcher;
                    // 55C3E0 reads descriptor+48. Unlike a constant-false
                    // watcher it can suppress 66D550, so use the native step.
                    if (wt == delta + 0x13472a4) out.flags = NativeStep;
                }
            } else if (b(0x619)) {
                if (!b(0x364)) {
                    if ((!move && !idle) || Load<U>(table, 0x138) != delta + 0x650650 ||
                        d(0x2c8) != root || d(0x1ec) || leader) { out.flags = DriverSecondary; return Reason::Driver; }
                    replaceNode = beginIdle = true;
                }
                out.flags = NativeStep;
            } else if (!b(0x618) || !running) return Reason::Driver;
        } else {
            if (b(0x5c0) || secondary || leader) return Reason::Driver;
            if (b(0x35b) == 1) {
                if (!b(0x35c) || b(0x2e4) || d(0x2e0) != a + 0x228 || !watcher()) return Reason::Watcher;
                out.flags |= ZeroWatcher;
            } else {
                if (b(0x619) || !b(0x618)) return Reason::Driver;
                out.flags |= ZeroDirect;
            }
        }
    } else if constexpr (live) {
        if (b(0x35b) == 1) {
            const U wt = d(0x2d4);
            const bool descriptor = wt == delta + 0x13472a4 &&
                (b(0x2e4) || b(0x31c) != 1 || phase == 5 || phase - 0xe <= 6 || (b(0x5ab) == 1 && b(0x534) != 1));
            if (!wt || (!descriptor && Load<U>(wt, 0x14) != delta + 0x462cb0) || Load<U>(wt, 0x28) != delta + 0x47ba10 ||
                (phase == 1 && Load<U>(wt, 0x24) != delta + 0x462cb0 && Load<U>(wt, 0x24) != delta + 0x8058f0))
                return Reason::Watcher;
        }
        // 650799 installs phase 11. At 64DF13 an already playing
        // 66E210 takes the radial arm and cannot complete the node.
        const bool shoving = stage->acquired && running && node == 0x1334118 && phase == 0x11 && d(0x444);
        if (!shoving && (!running || node != 0x1348b44 || route - 6 <= 1) && (phase == 0xe || phase == 0x11 || phase == 0x12)) {
            stage->refusal = KNTWR_COMMIT_node_phase;
            return Reason::WrongNode; // 64DFA7 can replace a newly completed node.
        }
    } else {
        if (b(0x35b) == 1 && !watcher()) return Reason::Watcher;
        out.flags |= NonzeroPhase;
    }
    const U order = d(0x1d8);
    const U stance = reissue ? (stage->acquired ? 2 : d(0x310)) :
                     live && stage->installingAttack ? 0 : d(0x220);
    // 654658 can select D and write +88. A pursued actor with no +98
    // table cannot be a label subject: 69FBB0 requires it on every attach.
    // A mounted D reaches 5CB830 at 602F2E, or the group scan
    // at 5B7B9B. Never transfer that shared event to a private lane.
    if constexpr (live) if (extended && stage->acquired && !stage->deferRider && stance == 2 && order <= 5)
        return Reason::Order;
    if (order > (live ? 0x48u : 5u) || (stance > 1 && (!live || stage->noCompact ||
        stance > 3 || (stance == 2 && order <= 5 && (!stage->acquired || d(0x98) || d(0x9c)))))) return Reason::Order;
    if constexpr (live) if (order > 5) out.flags = NativeStep;
    if constexpr (live) {
        out.timer = d(0x518);
        const auto timed = Timer<true>(out.timer, root, now, delta, can);
        if (timed != Reason::LocalQuiet) return timed;
        const auto active = Activity(a, now, delta);
        if (active != Reason::LocalQuiet) return active;
    }
    const auto modeOf = [&](U m, U& mode) {
        if (!can(m, 0xb0, 4)) return false;
        const U manager = Load<U>(m, 0xb0);
        if (!can(manager, 0x14, 4)) return false;
        mode = Load<U>(manager, 0x14);
        return true;
    };
    if (unit && !can(unit, 0xd9e, 0xe)) return Reason::Unreadable;
    bool known = true;
    const bool first = same ? stage->first : g::First(unit, delta + 0x1325d24, [&](U u) {
        U mode = 0;
        if (!can(u, 0x14, 4)) { known = false; return mode; }
        const U context = Load<U>(u, 0x14);
        known = can(context, 8, 4) && modeOf(Load<U>(context, 8), mode);
        return mode;
    });
    if (!known) return Reason::Unreadable;
    const bool special = first && !extended && !mounted && !d(0x1ec);
    // 818536 selects the alternate move's first order from node+30, not +34.
    if (!reissue && !replaceNode && (!live || move || idle) && (special ? order != 5 : order == 5 && (idle ||
        d(node == 0x1347270 ? 0x25c : 0x260) != 5))) return Reason::ChangedOrder;

    // 665E60 resets the route before 659600. 807490 always reads labels,
    // but 659629 discards its result outside routes 4/5; 65975D skips all
    // gather/commit work for zero, completed routes and a pending request.
    const bool direct = reissue || (live && stage->submitting);
    const U path = direct ? 4 : beginIdle || watcherStop || (live && stage->clearsHolder) ||
                   (running && node == 0x13488ec) ? 0 : route;
    const bool tracking = path - 4 <= 1;
    if (tracking) {
        const auto reason = Track(a, delta, now, can, stage);
        if (reason != Reason::LocalQuiet) return reason;
    } else if (path == 1 || path > 7 || (path == 2 && (!d(0x39c) || Load<B>(d(0x39c), 0x20) == 1))) {
        return Reason::WrongRoute;
    }
    // DirectBegin installs +3A4=1, +3A8=0 and handles the actual
    // post-commit +117 latch, not the stale, pre-install holder.
    const bool gather = path == 3 || (!direct && tracking && d(0x184) == 2 && (b(0x117) == 1 || d(0x3a8)));
    // 6597B2 only clears the local holder if neither a request (811933)
    // nor subjects (6E881D) need releasing. 6597B7 then selects route 6.
    if (gather && (!live || b(0x3a4) != 1 || d(0x39c) || d(0x3bc) || d(0x3c8))) return Reason::Gather;
    const bool commit = direct || (tracking && !gather && !d(0x3a8) && b(0x414) == 1 && ((d(0x438) & 1) || !b(0x440)));
    if constexpr (live) {
        if (!direct && (commit ? d(0x404) || (d(0x434) && b(0x18c) != 1) : d(0x170) && b(0x18c) != 1)) {
            out.flags = DriverFrame;
            return Reason::Driver;
        }
        if (!commit) out.flags = NativeStep;
    }
    if (commit) {
        if constexpr (!live) {
            out.flags |= Commit;
            if (d(0x404)) out.flags |= CommitFrame;
        }
        if (d(0x178) && !(d(0x438) & 4)) return Reason::Unlink;
    }
    if constexpr (!live) {
        // Commit substitutes 434 and singleton zero, even with a null old F8.
        if (d(commit ? 0x434 : 0x170)) out.flags |= FinalizerFrame;
    }
    const Reason tail = TailInputs<live>(a, delta, unit, root, model, commit, can, stage, same);
    if (tail != Reason::LocalQuiet) return tail;
    if constexpr (!live) {
        out.timer = d(0x518);
        if (out.timer) out.flags |= HasTimer;
        const auto reason = Timer<false>(out.timer, root, now, delta, can);
        if (reason != Reason::LocalQuiet) return reason;
    }
    const bool command = unit && b(0xa1) == 1 && !d(0x1ec);
    bool commandLeaf = same && stage->commandLeaf;
    if (command && (!same || !stage->commandChecked)) {
        if constexpr (!live) out.flags |= CommandReached;
        if (!can(unit, 0x930, 4)) return Reason::Unreadable;
        const U count = Load<U>(unit, 0x930);
        commandLeaf = count && !kntwr_command::ActiveReturnsFalse(unit, count, delta, can);
        if (commandLeaf && (!live || stage->noLeaves || !TrueCommand(unit, count, delta)))
            return Reason::UnresolvedCommand;
        // Empty and false both reach 55C480 -> 55C440. A true leaf
        // returns directly, without requiring a populated mode context.
        if (!commandLeaf && !can(unit, 0xaa0, 4)) return Reason::Unreadable;
        const U state = commandLeaf ? 0 : Load<U>(unit, 0xaa0);
        if (state && state != 2) {
            if (!can(unit, 0xc00, 4)) return Reason::Unreadable;
            const U context = Load<U>(unit, 0xc00);
            if (!can(context, 8, 4)) return Reason::Unreadable;
            const U commandModel = Load<U>(context, 8);
            if (!can(commandModel, 0xb0, 4)) return Reason::Unreadable;
            const U manager = Load<U>(commandModel, 0xb0);
            if (!can(manager, 0x2704, 1) || !can(unit, 0xc2c, 4)) return Reason::Unreadable;
            const U mode = Load<U>(unit, 0xc2c);
            if (!(Load<B>(manager, 0x2704) && mode - 2 <= 1) && mode != 4 && !can(unit, 0x2cc, 4))
                return Reason::Unreadable;
        }
    }
    U mode;
    if (same) mode = stage->mode;
    else if (!modeOf(model, mode)) return Reason::Unreadable;
    const bool queue = unit && mode - 2 <= 3 && queueKind;
    bool queueNative = same && stage->queueNative;
    if (queue && (!same || !stage->queueChecked)) {
        if constexpr (!live) out.flags |= QueueReached;
        if (!can(unit, 0xadc, 4)) return Reason::Unreadable;
        const U entries = Load<U>(unit, 0xadc);
        if (!can(entries, 0x460, 4)) return Reason::Unreadable;
        if (const U count = Load<U>(entries, 0x460)) {
            if (!live || stage->noCompact || !LocalQueue(entries, count, delta)) return Reason::UnresolvedQueue;
            queueNative = true;
        }
    }
    if constexpr (live) {
        if (queue && queueNative) out.flags |= NativeStep;
        if (running && node == 0x1348704) {
            // 818C27/8D/A6 submit 5, 9 or 8. All must hit 663217 unchanged.
            if (special ? order != 5 : (Stopped(a, delta) || mode <= 1) && d(0x248) <= 1 &&
                order != 8 + d(0x248)) return Reason::ChangedOrder;
        } else if (idle && !replaceNode && extended && d(0x67c)) {
            // 5DB820 true: 66DD52 submits zero (or 1D for an attachment)
            // directly, before the ordinary idle checks. Exclude the kind remap.
            if (beginIdle || d(0x240) != root || (d(0x1ec) ? order != 0x1d : order || d(0x66c)))
                return Reason::ChangedOrder;
        } else if (beginIdle) {
            // 665E60 -> 6669B0: no request, subjects or attached list for
            // 8120F0/811970/7F7380 to release. 816F10 resets +110 before 66DDE2.
            const bool release = d(0x39c) || d(0x3bc) || d(0x3c8);
            if ((release && (!replaceNode || stage->noCompact || d(0x3bc) > 4 ||
                 (d(0x3bc) && !d(0x398)) || (d(0x3c8) && (!d(0x3bc) || !d(0x3cc))))) ||
                d(0x178) || !d(0xf8) || d(0x444) ||
                d(0x170) || (!replaceNode && d(0x240) != root) || (special ? order != 5 : order == 5)) {
                if (!replaceNode) return Reason::WrongNode;
                out.flags = DriverSecondary;
                return Reason::Driver;
            }
            // +110 becomes zero and the controller exit may clear +117.
            // Unless the mode gate definitely skips, preflight the draw arm.
            if (mode <= 1 || (!b(0x18c) && (b(0x118) != 1 || b(0x117)))) {
                if (replaceNode && (stage->noCompact || type != 0x1333714 || b(0x5c0) ||
                    Idle(a, root, unit, 0, order, special, delta, out, true, true) != Reason::LocalQuiet)) {
                    out.flags = DriverSecondary;
                    return Reason::Driver;
                }
                if (!replaceNode) {
                    const auto reason = Idle(a, root, unit, 0, order, special, delta, out, !stage->noCompact);
                    if (reason != Reason::LocalQuiet) return reason;
                }
            }
        } else if (idle && !replaceNode && !replacingMove) {
            const auto reason = Idle(a, root, unit, mode, order, special, delta, out, !stage->noCompact);
            if (reason != Reason::LocalQuiet) return reason;
        }
        if (replaceNode && beginIdle) out.flags |= IdleInstall;
        if (running && node == 0x13488ec) out.flags |= PoseInstall;
        out.flags |= deferred;
        stage->commandLeaf = commandLeaf;
        stage->queueNative = queueNative;
        stage->leaf |= command && commandLeaf;
        if (!same) {
            stage->unit = unit;
            stage->root = root;
            stage->model = model;
            stage->now = now;
            stage->mode = mode;
            stage->first = first;
            stage->commandChecked = command;
            stage->queueChecked = queue;
        } else {
            if (command) stage->commandChecked = true;
            if (queue) stage->queueChecked = true;
        }
    }
    return Reason::LocalQuiet;
}
} // namespace

Result Classify(U actor, U imageDelta) noexcept {
    alignas(16) B state[512];
    _fxsave(state);
    unsigned short control;
    std::memcpy(&control, state, 2);
    control |= 0x3f;
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr((_mm_getcsr() | 0x1f80) & ~0x3fu);
    // Keep this 32 KiB diagnostic table out of the live call frame: even
    // an unused capture made MSVC probe eight stack pages per soldier.
    kntwr_region::Table pages;
    pages.Clear();
    U queries = 0;
    const auto readable = [&](U base, U offset, U bytes) {
        return base && base + offset >= base && pages.Readable(base + offset, bytes, queries);
    };
    Result result{};
    result.reason = Observe<false>(actor, imageDelta, result, nullptr, readable);
    _fxrstor(state);
    return result;
}
bool FollowTimeout(U a, U delta) noexcept {
    const float limit = Load<float>(delta + 0x1318038);
    const float elapsed = g::Add(Load<float>(a, 0x258), Load<float>(delta + 0x131a7b0));
    if (!(elapsed >= limit)) return false;
    const float distance = Load<float>(a, 0x148);
    const float difference = g::Sub(distance, limit);
    const float bound = Above(difference, limit) ? Load<float>(delta + 0x1331f68) : difference;
    return distance >= limit && Above(bound, Load<float>(a, 0x14c));
}
Result ReissueTail(U actor, U imageDelta, Stage& stage) noexcept {
    Result result{};
    result.reason = Observe<true>(actor, imageDelta, result, &stage, resident, true);
    return result;
}
Result SplitCandidate(U actor, U imageDelta, Stage& stage) noexcept {
    Result result{};
    stage.leaf = false;
    stage.refusal = 0;
    result.reason = Observe<true>(actor, imageDelta, result, &stage, resident);
    return result;
}
} // namespace kntwr_move_guard
