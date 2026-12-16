#include "native_move_guard.h"
#include "../army/native_command_predicate.h"
#include "native_brain_hot_helpers.h"
#include "native_region_table.h"
#include <intrin.h>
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

template<class Readable>
__forceinline Reason Timer(U timer, U root, float now, U delta, Readable can) noexcept {
    if (!timer) return Reason::LocalQuiet;
    if (!can(timer, 4, 12)) return Reason::Unreadable;
    const U timerRoot = Load<U>(timer, 4);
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
                                Readable can, Stage* cache, bool same) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    if constexpr (live) {
        if (!d(0x514) || !d(0x218) || !d(0x1e8) || d(0x19c) >= 25) return Reason::TerrainUnknown;
        if (!same && (!Load<U>(model, 0x9c) || !Load<U>(model, 0xa0))) return Reason::TerrainUnknown;
    }
    if (commit || d(0xf8)) {
        if (d(0xf4) != delta + 0x13338c4 && d(0xf4) != delta + 0x134758c) return Reason::Controller;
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

template<class Readable>
Reason Dispatch(U table, U delta, Readable can, bool& queueKind) noexcept {
    const auto slot = [=](U o) { return Load<U>(table, o) - delta; };
    if (slot(0xa8) != 0x461180) {
        if (slot(0xa8) != 0x4470b0) return Reason::ForeignSlot;
        if (!can(table, 0x1b0, 4)) return Reason::Unreadable;
        switch (slot(0x1b0)) {
        case 0x461180: case 0x47af90: case 0x4cdc40: case 0x4cdc50: case 0x4cdc70: case 0x66ba90: break;
        case 0x4cdc60: case 0x4cdc80: queueKind = true; break;
        case 0x4cdc90: return Reason::Type6;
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

template<bool live, class Readable>
__forceinline Reason Observe(U a, U delta, Result& out, Stage* stage, Readable can) noexcept {
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    const auto f = [a](U o) { return Load<float>(a, o); };
    if (!can(a, 0, 4)) return Reason::Unreadable;
    const U table = d(0);
    if (!can(table, 0xc, 4)) return Reason::Unreadable;
    const bool knownTable = live && table == stage->table;
    if (!knownTable && Load<U>(table, 0xc) != delta + 0x66ce00) return Reason::ForeignEntry;
    if constexpr (!live) out.flags |= DirectEntry;
    if (!can(a, 0, 0x62c) || !can(table, 0x28, 0x180)) return Reason::Unreadable;
    if constexpr (live) {
        if (d(0x22c) != delta + 0x1348b44) return Reason::WrongNode;
    }
    const auto local = [&] {
        if (b(0xec) != 1 || Load<uint16_t>(a, 0xb4) || d(0x628)) return Reason::Inactive;
        if (d(0x1ec) || d(0x18) || d(0x10) || d(0x444) || d(0x5b8)) return Reason::ForeignAttachment;
        return Reason::LocalQuiet;
    };
    if constexpr (live) {
        const auto reason = local();
        if (reason != Reason::LocalQuiet) return reason;
    }
    bool queueKind = false;
    if (knownTable) queueKind = stage->queueKind;
    else {
        const auto reason = Dispatch(table, delta, can, queueKind);
        if (reason != Reason::LocalQuiet) return reason;
        if constexpr (live) {
            stage->table = table;
            stage->queueKind = queueKind;
        }
    }
    if constexpr (!live) {
        const auto reason = local();
        if (reason != Reason::LocalQuiet) return reason;
    }
    const U unit = d(0x1f0), root = d(0x28);
    if (!unit) return Reason::MissingUnit;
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
    if ((!live && d(0x22c) != delta + 0x1348b44) || d(0x230) != a || b(0x234) || !b(0x23c) || b(0x2c4) != 1)
        return Reason::WrongNode;
    if constexpr (!live) out.flags |= MoveNode;
    const U route = d(0x390);
    if (route - 4 > 1) return Reason::WrongRoute;
    if constexpr (!live) out.flags |= route == 4 ? Route4 : Route5;
    const U phase = d(0x224);
    if constexpr (live) {
        // 6718F0 must return directly. 658FA1 must not replace the node.
        if (phase || d(0x228) != a || d(0x3a8) || b(0x414) != 1 ||
            (!(d(0x438) & 1) && b(0x440)) || d(0x434) || d(0x404))
            return Reason::Driver;
    }
    if (phase == 2 || phase == 0xc) return Reason::Phase;
    const auto watcher = [&] { return d(0x2d4) == delta + 0x13493b8 || d(0x2d4) == delta + 0x1349054; };
    if (!phase) {
        if (b(0x5c0) || (b(0x5ab) == 1 && !b(0x534))) return Reason::Driver;
        if (!can(unit, 0xd9d, 1)) return Reason::Unreadable;
        if (Load<B>(unit, 0xd9d) && !b(0x36c)) return Reason::Driver;
        if (b(0x35b) == 1) {
            if (!b(0x35c) || b(0x2e4) || d(0x2e0) != a + 0x228 || !watcher()) return Reason::Watcher;
            if constexpr (!live) out.flags |= ZeroWatcher;
        } else {
            if (b(0x619) || !b(0x618)) return Reason::Driver;
            if constexpr (!live) out.flags |= ZeroDirect;
        }
    } else {
        if (b(0x35b) == 1 && !watcher()) return Reason::Watcher;
        if constexpr (!live) out.flags |= NonzeroPhase;
    }
    const U order = d(0x1d8);
    if (order > 5 || d(0x220) > 1) return Reason::Order;
    if constexpr (live) {
        out.timer = d(0x518);
        const auto timed = Timer(out.timer, root, now, delta, can);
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
    if (!can(unit, 0xd9e, 0xe)) return Reason::Unreadable;
    bool known = true;
    const bool first = same ? stage->first : g::First(unit, delta + 0x1325d24, [&](U u) {
        U mode = 0;
        if (!can(u, 0x14, 4)) { known = false; return mode; }
        const U context = Load<U>(u, 0x14);
        known = can(context, 8, 4) && modeOf(Load<U>(context, 8), mode);
        return mode;
    });
    if (!known) return Reason::Unreadable;
    if (first ? order != 5 : order == 5 && d(0x260) != 5) return Reason::ChangedOrder;

    bool changed;
    if (!g::LabelsMatch(a + 0x394, can, changed)) return Reason::Unreadable;
    if (changed) return Reason::LabelsChanged;
    if (!Above(f(0x4f4), f(0x148)) && !Above(f(0x4f4), f(0x14c))) {
        bool blocked;
        if (!g::TerrainProbe(a, Load<float>(delta + 0x1325cac), delta, can, blocked)) return Reason::TerrainUnknown;
        if (blocked && !Above(f(0x5d4), now)) return Reason::TerrainBlocked;
    }
    if (b(0x174) && !b(0x117) && (!b(0x3a4) || !b(0x13c))) return Reason::Reset;
    if (d(0x184) == 2 && (b(0x117) == 1 || d(0x3a8))) return Reason::Gather;
    const bool commit = live || (!d(0x3a8) && b(0x414) == 1 && ((d(0x438) & 1) || !b(0x440)));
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
        const auto reason = Timer(out.timer, root, now, delta, can);
        if (reason != Reason::LocalQuiet) return reason;
    }
    const bool command = b(0xa1) == 1;
    if (command && (!same || !stage->commandChecked)) {
        if constexpr (!live) out.flags |= CommandReached;
        if (!can(unit, 0x930, 4)) return Reason::Unreadable;
        const U count = Load<U>(unit, 0x930);
        if (count && !kntwr_command::ActiveReturnsFalse(unit, count, delta, can)) return Reason::UnresolvedCommand;
        // Empty and false both reach 55C480 -> 55C440. Neither branch
        // dispatches again; 66D555 consumes AL and writes only actor+F0.
        if (!can(unit, 0xaa0, 4)) return Reason::Unreadable;
        const U state = Load<U>(unit, 0xaa0);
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
    const bool queue = mode - 2 <= 3 && queueKind;
    if (queue && (!same || !stage->queueChecked)) {
        if constexpr (!live) out.flags |= QueueReached;
        if (!can(unit, 0xadc, 4)) return Reason::Unreadable;
        const U entries = Load<U>(unit, 0xadc);
        if (!can(entries, 0x460, 4)) return Reason::Unreadable;
        if (Load<U>(entries, 0x460)) return Reason::UnresolvedQueue;
    }
    if constexpr (live) {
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
bool SplitCandidate(U actor, U imageDelta, Stage& stage, U& timer) noexcept {
    Result result{};
    if (Observe<true>(actor, imageDelta, result, &stage, resident) != Reason::LocalQuiet) return false;
    timer = result.timer;
    return true;
}
} // namespace kntwr_move_guard
