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

// Never carry readability evidence past this occurrence. No object lifetime or
// cross-receiver alias guarantees follow from committed readable pages.
__declspec(noinline) Reason Observe(U a, U delta, Result& out) noexcept {
    kntwr_region::Table pages;
    pages.Clear();
    U queries = 0;
    const auto can = [&](U base, U offset, U bytes) {
        return base && base + offset >= base && pages.Readable(base + offset, bytes, queries);
    };
    const auto d = [a](U o) { return Load<U>(a, o); };
    const auto b = [a](U o) { return Load<B>(a, o); };
    const auto f = [a](U o) { return Load<float>(a, o); };
    if (!can(a, 0, 4)) return Reason::Unreadable;
    const U table = d(0);
    if (!can(table, 0xc, 4)) return Reason::Unreadable;
    const auto slot = [=](U o) { return Load<U>(table, o) - delta; };
    if (slot(0xc) != 0x66ce00) return Reason::ForeignEntry;
    out.flags |= DirectEntry;
    if (!can(a, 0, 0x62c) || !can(table, 0x28, 0x180)) return Reason::Unreadable;
    bool queueKind = false;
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
    if (b(0xec) != 1 || b(0xb4) || b(0xb5) || d(0x628)) return Reason::Inactive;
    if (d(0x1ec) || d(0x18) || d(0x10) || d(0x444) || d(0x5b8)) return Reason::ForeignAttachment;
    const U unit = d(0x1f0), root = d(0x28);
    if (!unit) return Reason::MissingUnit;
    if (!can(root, 8, 4)) return Reason::Unreadable;
    const U model = Load<U>(root, 8);
    if (!can(model, 0x58, 4)) return Reason::Unreadable;
    const float dt = Load<float>(delta + 0x131a7b0);
    const auto time = [dt](U m) { return Mul(g::UnsignedFloat(Load<U>(m, 0x58)), dt); };
    const float now = time(model);
    if (g::AgentActive(a, now, delta + 0x176cff8)) return Reason::AgentActive;
    if (d(0x1b8) != 0xd) {
        const float x = Mul(f(0xc8), f(0x6c)), z = Mul(f(0xcc), f(0x6c));
        if (Above(g::Add(Mul(x, x), Mul(z, z)), Load<float>(delta + 0x1325d20))) return Reason::EffectsActive;
    }
    if (d(0x22c) != delta + 0x1348b44 || d(0x230) != a || b(0x234) || !b(0x23c) || b(0x2c4) != 1)
        return Reason::WrongNode;
    out.flags |= MoveNode;
    const U route = d(0x390);
    if (route - 4 > 1) return Reason::WrongRoute;
    out.flags |= route == 4 ? Route4 : Route5;
    const U phase = d(0x224);
    if (phase == 2 || phase == 0xc) return Reason::Phase;
    const auto watcher = [&] { return d(0x2d4) == delta + 0x13493b8 || d(0x2d4) == delta + 0x1349054; };
    if (!phase) {
        if (b(0x5c0) || (b(0x5ab) == 1 && !b(0x534))) return Reason::Driver;
        if (!can(unit, 0xd9d, 1)) return Reason::Unreadable;
        if (Load<B>(unit, 0xd9d) && !b(0x36c)) return Reason::Driver;
        if (b(0x35b) == 1) {
            if (!b(0x35c) || b(0x2e4) || d(0x2e0) != a + 0x228 || !watcher()) return Reason::Watcher;
            out.flags |= ZeroWatcher;
        } else {
            if (b(0x619) || !b(0x618)) return Reason::Driver;
            out.flags |= ZeroDirect;
        }
    } else {
        if (b(0x35b) == 1 && !watcher()) return Reason::Watcher;
        out.flags |= NonzeroPhase;
    }
    const U order = d(0x1d8);
    if (order > 5 || d(0x220) > 1) return Reason::Order;
    const auto modeOf = [&](U m, U& mode) {
        if (!can(m, 0xb0, 4)) return false;
        const U manager = Load<U>(m, 0xb0);
        if (!can(manager, 0x14, 4)) return false;
        mode = Load<U>(manager, 0x14);
        return true;
    };
    if (!can(unit, 0xd9e, 0xe)) return Reason::Unreadable;
    bool known = true;
    const bool first = g::First(unit, delta + 0x1325d24, [&](U u) {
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
    const bool commit = !d(0x3a8) && b(0x414) == 1 && ((d(0x438) & 1) || !b(0x440));
    if (commit) {
        out.flags |= Commit;
        if (d(0x404)) out.flags |= CommitFrame;
        if (d(0x178) && !(d(0x438) & 4)) return Reason::Unlink;
    }
    // Commit substitutes 434 and singleton zero, even with a null old F8.
    if (d(commit ? 0x434 : 0x170)) out.flags |= FinalizerFrame;
    if (commit || d(0xf8)) {
        if (d(0xf4) != delta + 0x13338c4 && d(0xf4) != delta + 0x134758c) return Reason::Controller;
        const U state = d(0xf8) - (delta + 0x1454168);
        if (d(0xf8) && (state > 48 || (state & 3))) return Reason::Singleton;
        for (U i = 0; i < 13; ++i)
            if (Load<U>(delta + 0x1454168, 4*i) != delta + 0x1346994 + 0x14*i) return Reason::Singleton;
    }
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

    out.timer = d(0x518);
    if (out.timer) {
        out.flags |= HasTimer;
        if (!can(out.timer, 4, 12)) return Reason::Unreadable;
        const U timerRoot = Load<U>(out.timer, 4);
        if (!can(timerRoot, 8, 4)) return Reason::Unreadable;
        const U timerModel = Load<U>(timerRoot, 8);
        if (!can(timerModel, 0x58, 4)) return Reason::Unreadable;
        const __m128 t = _mm_set_ss(time(timerModel));
        // COMISS/JB skips each provider on less OR unordered; equality is due.
        if (_mm_comige_ss(t, _mm_set_ss(Load<float>(out.timer, 8))) ||
            _mm_comige_ss(t, _mm_set_ss(Load<float>(out.timer, 12)))) return Reason::TimerDue;
    }
    if (b(0xa1) == 1) {
        out.flags |= CommandReached;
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
    if (!modeOf(model, mode)) return Reason::Unreadable;
    if (mode - 2 <= 3 && queueKind) {
        out.flags |= QueueReached;
        if (!can(unit, 0xadc, 4)) return Reason::Unreadable;
        const U queue = Load<U>(unit, 0xadc);
        if (!can(queue, 0x460, 4)) return Reason::Unreadable;
        if (Load<U>(queue, 0x460)) return Reason::UnresolvedQueue;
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
    Result result{};
    result.reason = Observe(actor, imageDelta, result);
    _fxrstor(state);
    return result;
}
} // namespace kntwr_move_guard
