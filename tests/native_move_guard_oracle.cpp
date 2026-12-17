#include "native_existing_route_fixture.h"
#include "brain2/native_move_guard.h"
#include <intrin.h>

namespace {
namespace guard = kntwr_move_guard;
using guard::Reason;
struct Extra {
    B timerRoot[12]{}, timerModel[0x60]{}, frame[0x100]{};
    U subject{}, label{};
};
Extra* extra;
Actor row;
B* const a = row.a;
U passed, refused;

void Protect(DWORD mode) {
    DWORD old;
    assert(VirtualProtect(world, sizeof(*world), mode, &old));
    assert(VirtualProtect(extra, sizeof(*extra), mode, &old));
}
void Start(const char* name, U id = 0) {
    phase = name;
    Protect(PAGE_READWRITE);
    ResetFp();
    Init(row, id);
}

void CleanFp(bool directed) {
    ResetFp();
    if (directed) {
        W16 cw = 0x0b7f; // extended precision, round up
        __asm fldcw cw
        _mm_setcsr(0xbfc0); // round down, DAZ and FTZ
    }
}

void Expect(Reason reason, U required = 0, U excluded = 0, bool directed = false) {
    Protect(PAGE_READONLY);
    const Actor before = row;
    CleanFp(directed);
    // Check dirty stack and sticky flags independently from the clean native runs.
    __asm fld1
    _mm_setcsr(_mm_getcsr() | 5);
    alignas(16) B saved[512], after[512];
    // Sample at RET, before MSVC copies the 12-byte C++ return via volatile XMM0.
    // Win32 cdecl passes the hidden result pointer as the first stack argument.
    static_assert(sizeof(guard::Result) == 12);
    volatile guard::Result storage{Reason::Count, ~0u, ~0u};
    const volatile guard::Result* returned;
    const U actor = A(a), relocation = delta;
    const auto classify = &guard::Classify;
    __asm {
        lea eax, saved
        fxsave [eax]
        mov ecx, relocation
        mov edx, actor
        lea eax, storage
        mov esi, classify
        push ecx
        push edx
        push eax
        call esi
        add esp, 12
        mov returned, eax
        lea eax, after
        fxsave [eax]
    }
    ResetFp();
    assert(returned == &storage);
    const guard::Result result{storage.reason, storage.flags, storage.timer};
    assert(!std::memcmp(saved, after, 5) && Get<U>(saved, 24) == Get<U>(after, 24));
    for (U i = 0; i < 8; ++i) assert(!std::memcmp(saved + 32 + i*16, after + 32 + i*16, 10));
    assert(!std::memcmp(saved + 160, after + 160, 8 * 16));
    assert(!std::memcmp(&before, &row, sizeof(row)));
    if (result.reason != reason || (result.flags & required) != required || (result.flags & excluded)) {
        std::fprintf(stderr, "%s: expected %u, got %u flags=%x\n", phase, U(reason), U(result.reason), result.flags);
        std::abort();
    }
    if (reason != Reason::LocalQuiet) { ++refused; return; }
    assert(result.timer == Get<U>(a, 0x518));
    const U order = Get<U>(a, 0x1d8), elapsed = Get<U>(a, 0x238);
    const U frame = Get<U>(a, result.flags & guard::Commit ? 0x434 : 0x170);
    // No redirected callees or fake slots. Compare at identical addresses, with the
    // same initial state, so even embedded receiver pointers compare byte-for-byte.
    const auto step = reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00));
    CleanFp(directed);
    step(a);
    const Actor expected = row;
    const auto fp = CaptureFp();
    row = before;
    CleanFp(directed);
    const auto clean = guard::Classify(A(a), delta);
    assert(clean.reason == reason && clean.flags == result.flags && clean.timer == result.timer);
    step(a);
    CompareFp(fp, CaptureFp(), phase);
    assert(!std::memcmp(&expected, &row, sizeof(row)));
    assert(Get<U>(a, 0x1d8) == order && Get<U>(a, 0x238) == elapsed + 1);
    assert(Get<U>(a, 0x170) == frame && Get<U>(a, 0x5f8) != poison);
    assert(!result.timer || Get<U>(row.timer, 0x20) == 0x3ec00000);
    ++passed;
}
void Drivers() {
    for (U order = 0; order <= 5; ++order) {
        Start("stable order", order);
        Put(a, 0x1d8, order); Put(a, 0x260, order); Put(a, 0x220, order & 1);
        Expect(Reason::LocalQuiet, guard::ZeroDirect | (order & 1 ? guard::Route5 : guard::Route4));
    }
    Start("order change"); Put(a, 0x1d8, 5u); a[0x271] = 1; Put(a, 0x260, 0u); Expect(Reason::ChangedOrder);
    auto* group = world->group.data();
    Start("first changes order"); group[0xda4] = 0; group[0xd9e] = 1; Expect(Reason::ChangedOrder);
    Start("first preserves five"); Put(a, 0x1d8, 5u); Expect(Reason::LocalQuiet);
    Start("unordered first"); Put(world->manager.data(), 0x14, 3u); Put(group, 0xda8, 0x7fc00001u);
    Put(a, 0x1d8, 5u); Expect(Reason::LocalQuiet);
    Start("below first threshold"); Put(group, 0xda8, 4.75f); Expect(Reason::LocalQuiet);
    Start("nonzero disabled"); group[0xda4] = 1; group[0xd9e] = 0; Put(world->manager.data(), 0x14, 0u);
    Put(a, 0x224, 1u); a[0x35c] = 1; Expect(Reason::LocalQuiet, guard::NonzeroPhase); assert(!a[0x35c] && !a[0x618]);
    for (U p : {5u, 0x12u}) {
        Start("nonzero phase"); Put(a, 0x224, p); Expect(Reason::LocalQuiet, guard::NonzeroPhase);
    }
    for (U table : {0x13493b8u, 0x1349054u}) for (U driver : {0u, 1u}) {
        Start("watcher"); Put(a, 0x224, driver); a[0x35b] = a[0x35c] = 1;
        if (!driver && table == 0x1349054) a[0x619] = 1;
        Put(a, 0x2d4, A(At(table))); Put(a, 0x2e0, A(a + 0x228));
        Expect(Reason::LocalQuiet, driver ? guard::NonzeroPhase : guard::ZeroWatcher);
        if (driver) assert(!a[0x35c] && !a[0x618]);
        else assert(Get<U>(a, 0x2e8) == 1 && a[0x619]);
    }
    for (U p : {2u, 12u}) { Start("excluded phase"); Put(a, 0x224, p); Expect(Reason::Phase); }
    Start("unbegun watcher"); a[0x35b] = 1; Expect(Reason::Watcher);
    Start("foreign watcher"); a[0x35b] = a[0x35c] = 1; Put(a, 0x2e0, A(a + 0x228)); Expect(Reason::Watcher);
    Start("secondary"); a[0x619] = 1; Expect(Reason::Driver);
    Start("leader"); group[0xd9d] = 1; Expect(Reason::Driver);
    Start("leader suppressed"); a[0x36c] = 1; Expect(Reason::LocalQuiet);
    Start("missing node"); group[0xd9d] = 0; a[0x23c] = 0; Expect(Reason::WrongNode);
    Start("wrong route"); Put(a, 0x390, 6u); Expect(Reason::WrongRoute);
    Start("wrong stance"); Put(a, 0x220, 2u); Expect(Reason::Order);
}
void Traffic() {
    Start("scale boundary"); Put(a, 0x6c, 2.0f); Put(a, 0xc8, 1.0f); Expect(Reason::LocalQuiet);
    Start("above boundary"); Put(a, 0x6c, 2.125f); Put(a, 0xc8, 1.0f); Expect(Reason::EffectsActive);
    Start("old D bypass"); Put(a, 0x1b8, 13u); Put(a, 0xc8, 9.0f); Expect(Reason::LocalQuiet);
    Start("unordered effects"); Put(a, 0xc8, 0x7fc00000u); Expect(Reason::LocalQuiet);
    Start("agent active"); Put(a, 0x4e8, 1u); Put(a, 0x4ec, 11.0f); Put<W16>(a, 0x64, 0);
    Put(a, 0x1c8, Get<float>(a, 0x48) - Get<float>(At(0x176cff8), 0));
    Put(a, 0x1cc, Get<float>(a, 0x50) - Get<float>(At(0x176cff8), 4)); Expect(Reason::AgentActive);
    Start("inline mismatch"); Put(a, 0x3d0, 74u); Expect(Reason::LabelsChanged);
    for (U label : {73u, 74u}) {
        Start("spill"); extra->subject = A(world->subject); extra->label = label;
        Put(a, 0x3c8, 1u); Put(a, 0x3cc, A(&extra->subject)); Put(a, 0x3f0, A(&extra->label));
        Expect(label == 73 ? Reason::LocalQuiet : Reason::LabelsChanged);
    }
    Start("bad subject"); Put(a, 0x3ac, 1u); Expect(Reason::Unreadable);
    Start("reset"); a[0x174] = 1; Expect(Reason::Reset);
    Start("gather"); Put(a, 0x184, 2u); a[0x117] = 1; Expect(Reason::Gather);
    Start("unknown terrain"); Put(a, 0x4f4, 0x7fc00000u); Put(a, 0x4f0, 0x7fc00001u); Expect(Reason::TerrainUnknown);
    for (U trial = 0; trial < 3; ++trial) {
        Start("terrain deadline"); Put(a, 0x4f4, 0.0f); Put(a, 0x4f0, 8.0f);
        for (auto& cell : world->cells) cell = (cell & 0xff) | (trial ? 0x100 : 0);
        Put(a, 0x5d4, trial == 2 ? 10.5f : 10.0f);
        Expect(trial == 1 ? Reason::TerrainBlocked : Reason::LocalQuiet);
    }
    Start("threshold bypass"); for (auto& cell : world->cells) cell &= 0xff;
    Put(a, 0x148, 110.0f); Put(a, 0x4f0, 0x7fc00001u); Expect(Reason::LocalQuiet);
}
void CellRounding() {
    for (bool commit : {false, true}) for (bool directed : {false, true}) for (bool future : {false, true}) {
        Start("cell rounding");
        // One sample at (11.5,12): doubled x minus half is 5.25. FISTP
        // selects column 2 at nearest or 3 upward; z selects row 3 in both.
        Put<W16>(a, 0x64, 0);
        Put(a, 0x48, 11.5f - 4.0f * Get<float>(At(0x176cff8), 0));
        Put(a, 0x50, 12.0f - 4.0f * Get<float>(At(0x176cff8), 4));
        Put(a, 0x4f0, 1.5f / Get<float>(At(0x1325cac), 0));
        Put(a, 0x4f4, 0.0f); Put(a, 0x5d4, future ? 11.0f : 10.0f);
        world->cells[3*16 + 3] |= 0x100;
        a[0x414] = commit;
        const bool blocked = directed && !future;
        Expect(blocked ? Reason::TerrainBlocked : Reason::LocalQuiet,
               !blocked && commit ? guard::Commit : 0u, !commit ? guard::Commit : 0u, directed);
        if (!blocked) assert(Get<U>(a, 0x1c4) == (directed ? 0u : 1u));
    }
    Protect(PAGE_READWRITE);
    world->cells[3*16 + 3] &= ~0x100u;
}
void CommitAndFatigue() {
    Start("unlatched commit"); Put(a, 0x438, 0x10u); a[0x440] = 0;
    Expect(Reason::LocalQuiet, guard::Commit); assert(a[0x440] == 1);
    Start("unlink"); Put(a, 0x178, 1u); Expect(Reason::Unlink);
    Start("null old controller"); Put(a, 0xf8, 0u); Put(a, 0xf4, 1u); Expect(Reason::Controller);
    Start("bad singleton"); Put(a, 0xf8, A(At(0x1454169))); Expect(Reason::Singleton);
    for (U state = 0; state <= 13; ++state) {
        Start("commit exits"); Put(a, 0xf8, state == 13 ? 0u : A(At(0x1454168 + 4*state)));
        if (state == 12) a[0x117] = 1;
        Expect(Reason::LocalQuiet, guard::Commit);
        assert(Get<U>(a, 0xf8) && Get<U>(a, 0x110) == 0x11 && Get<U>(a, 0x370));
        if (state == 12) assert(!a[0x117]);
    }
    Start("alternate controller"); Put(a, 0xf4, A(At(0x134758c))); Expect(Reason::LocalQuiet);
    Start("commit replaces frame");
    for (U off : {0x9cu, 0xacu, 0xbcu}) Put(extra->frame, off, 1.0f);
    Put(a, 0x170, 1u); Put(a, 0x404, A(extra->frame)); Put(a, 0x434, A(extra->frame));
    Expect(Reason::LocalQuiet, guard::Commit | guard::CommitFrame | guard::FinalizerFrame);
    Start("no commit keeps frame"); a[0x414] = 0; Put(a, 0x170, A(extra->frame)); Put(a, 0x434, 1u);
    Expect(Reason::LocalQuiet, guard::FinalizerFrame, guard::Commit | guard::CommitFrame);
    Start("commit drops frame"); Put(a, 0x170, 1u); Expect(Reason::LocalQuiet, guard::Commit, guard::FinalizerFrame);
    Start("cold stats"); Put(world->animation.data(), 0x6c0, 0u); Expect(Reason::ColdStats);
    Start("cold class after latch replacement"); Put(world->animation.data(), 0x6c0, A(world->warmStats.data()));
    Put(world->animation.data(), 0x2c0, 0u); Put(a, 0xf8, 0u); Expect(Reason::ColdClasses);
    Start("bonus index"); Put(world->animation.data(), 0x2c0, A(world->warmClasses.data()));
    world->group[0xd48] = 1; Expect(Reason::BonusRow);
    Start("bonus row"); world->group[0xd48] = 0; world->warmClassPointers[0] = 0; Expect(Reason::BonusRow);
    Start("no timer"); world->warmClassPointers[0] = A(world->warmClassRow.data()); Put(a, 0x518, 0u);
    Expect(Reason::LocalQuiet, 0, guard::HasTimer);
}
void Commands() {
    assert(!std::memcmp(At(0x66d550), "\xe8\x8b\x19\xed\xff\x84\xc0\x75\x19", 9));
    assert(!std::memcmp(At(0x53ef00), "\x8b\x01\x8b\x40\x34\xff\xd0\x84\xc0\x74\x04", 11));
    assert(!std::memcmp(At(0x462cb0), "\x32\xc0\xc3", 3));
    assert(!std::memcmp(At(0x461180), "\x33\xc0\xc3", 3));
    assert(!std::memcmp(At(0x447880), "\xb0\x01\xc3", 3));
    assert(!std::memcmp(At(0x582d60), "\xc6\x41\x0c\x01\xc3", 5));
    auto* unit = world->group.data();
    const auto command = [&](U count, U index, U slot) {
        Start("active command");
        a[0xa1] = 1;
        a[0xf0] = 0xdd;
        Put(unit, 0x930, count); Put(unit, 0x934, index);
        if (index < 10) Put(unit, 0x398 + index * 0x90, A(At(slot - 0x34)));
    };
    // Constructor-referenced stock tables; exercise their real +34 entries.
    constexpr U falseAl = 0x1321250, falseEax = 0x1312ba0;
    for (U slot : {falseAl, falseEax}) {
        assert(Get<U>(At(slot), 0) == A(At(slot == falseAl ? 0x462cb0 : 0x461180)));
        for (U index : {0u, 4u, 9u}) {
            command(index == 4 ? 10u : 1u, index, slot);
            Put(unit, 0xaa0, 1u); Put(unit, 0x2cc, 1u); Put(unit, 0xc2c, 0u);
            Expect(Reason::LocalQuiet, guard::CommandReached, 0, index == 9);
            assert(a[0xf0] == 1);
        }
    }
    command(1, 9, falseAl); Put(unit, 0xc2c, 4u);
    Expect(Reason::LocalQuiet, guard::CommandReached); assert(!a[0xf0]);
    command(1, 9, falseAl); Put(unit, 0xc00, 1u);
    Expect(Reason::Unreadable, guard::CommandReached);
    Start("restore command context");
    Put(unit, 0xc00, A(world->root.data())); Put(unit, 0xc2c, 0u);
    Put(unit, 0x2cc, 0u); Put(unit, 0xaa0, 0u);
    assert(Get<U>(At(0x131238c), 0) == A(At(0x447880)));
    assert(Get<U>(At(0x1323bfc), 0) == A(At(0x582d60)));
    for (U slot : {0x131238cu, 0x1323bfcu, 0x13121ccu, 0x1307030u, 0x144d400u, falseAl + 1}) {
        command(1, 9, slot); Expect(Reason::UnresolvedCommand, guard::CommandReached);
    }
    command(11, 0, falseAl); Expect(Reason::UnresolvedCommand);
    command(1, 10, falseAl); Expect(Reason::UnresolvedCommand);
    command(1, 9, falseEax);
    DWORD old, ignored;
    assert(VirtualProtect(At(falseEax), 4, PAGE_NOACCESS, &old));
    Expect(Reason::UnresolvedCommand, guard::CommandReached);
    assert(VirtualProtect(At(falseEax), 4, old, &ignored));
    Start("clear command");
    Put(unit, 0x930, 0u); Put(unit, 0x934, 0u);
    for (U index : {0u, 4u, 9u}) Put(unit, 0x398 + index * 0x90, 0u);
}
// A cold class/row must not reach native 671168. Exercise these refusals
// without dispatching them, starting a fresh classification chunk after each change.
void SharedChanges() {
    Start("same-unit changes");
    Actor next;
    Init(next, 1);
    a[0xa1] = next.a[0xa1] = 1;
    auto* unit = world->group.data();
    auto* manager = world->manager.data();
    auto* animation = world->animation.data();
    auto* queue = world->followerData.data();
    U table[0x1b4 / 4];
    std::memcpy(table, At(0x1333714), sizeof(table));
    Put(table, 0xa8, A(At(0x4470b0))); Put(table, 0x1b0, A(At(0x4cdc60)));
    Put(a, 0, A(table)); Put(next.a, 0, A(table));
    Put(manager, 0x14, 2u);
    Put(unit, 0x930, 1u); Put(unit, 0x398, A(At(0x1321250 - 0x34)));
    const auto change = [&](void* base, U offset, U value, Reason expected) {
        guard::Stage stage{};
        assert(guard::SplitCandidate(A(a), delta, stage).reason == Reason::LocalQuiet);
        const U old = Get<U>(base, offset);
        Put(base, offset, value);
        guard::Stage nextChunk{};
        assert(guard::Classify(A(next.a), delta).reason == expected);
        assert(guard::SplitCandidate(A(next.a), delta, nextChunk).reason == expected);
        Put(base, offset, old);
    };
    change(table, 0x28, A(At(0x461180)), Reason::ForeignSlot);
    change(animation, 0x6c0, 0, Reason::ColdStats);
    change(animation, 0x2c0, 0, Reason::ColdClasses);
    change(unit, 0xd48, 1, Reason::BonusRow);
    change(world->warmClassPointers.data(), 0, 0, Reason::BonusRow);
    change(unit, 0x398, A(At(0x1323bfc - 0x34)), Reason::UnresolvedCommand);
    Put(unit, 0x398, A(At(0x131238c - 0x34)));
    guard::Stage command{};
    assert(guard::SplitCandidate(A(next.a), delta, command).reason == Reason::LocalQuiet && command.leaf);
    assert(guard::SplitCandidate(A(a), delta, command).reason == Reason::LocalQuiet && command.leaf);
    command = {};
    command.noLeaves = true;
    assert(guard::SplitCandidate(A(next.a), delta, command).reason == Reason::UnresolvedCommand);
    Put(unit, 0x398, A(At(0x1321250 - 0x34)));
    change(queue, 0x460, 1, Reason::UnresolvedQueue);
    Put(manager, 0x14, 0u); Put(queue, 0x460, 1u);
    change(manager, 0x14, 2, Reason::UnresolvedQueue);
    Put(queue, 0x460, 0u);
    unit[0xda4] = 0;
    change(unit, 0xd9e, 1, Reason::ChangedOrder);
    unit[0xda4] = 1;
    Put(next.timer, 0, A(At(0x132b310))); // Unknown providers still require future deadlines.
    change(world->model.data(), 0x58, 1000, Reason::TimerDue);
    Put(unit, 0x930, 0u); Put(unit, 0x398, 0u);
}
void LiveGuard() {
    const auto check = [](Reason expected) {
        guard::Stage stage{};
        auto result = guard::SplitCandidate(A(a), delta, stage);
        if (result.reason != expected) {
            std::fprintf(stderr, "%s: expected %u, got %u\n", phase, U(expected), U(result.reason));
            std::abort();
        }
        return result;
    };
    for (U table : {0x132b308u, 0x132b300u, 0x132b310u}) {
        Start("due provider table");
        Put(row.timer, 0, A(At(table)));
        Put(row.timer, 8, 10.0f); Put(row.timer, 12, 0.0f);
        check(table == 0x132b310 ? Reason::TimerDue : Reason::LocalQuiet);
    }
    Start("latched idle draw");
    Put(a, 0x22c, A(At(0x133405c))); Put(a, 0x240, A(world->root.data()));
    Put(a, 0x24c, 0x49u); a[0x250] = 1;
    Put(world->model.data(), 0x50, 0x76432501u);
    assert(check(Reason::LocalQuiet).flags & guard::IdleDraw);
    Put(a, 0x2c, 40u); Put(a, 0x468, 2u); // high halves 62638, 362: weighted action
    const auto before = row;
    assert(check(Reason::WrongNode).flags & guard::IdleDraw);
    assert(!std::memcmp(&before, &row, sizeof(row)));
    Put(a, 0x468, 0u); assert(check(Reason::LocalQuiet).flags & guard::IdleDraw);
    Put(a, 0x2c, 534u); // 53: reconsider the current order
    assert(check(Reason::WrongNode).flags & guard::IdleDraw);
    a[0x250] = 0; check(Reason::ChangedOrder);
    Put(a, 0x1d8, 0u); Put(a, 0x2c, 2u); // 59534: retain zero
    assert(check(Reason::LocalQuiet).flags & guard::IdleDraw);
    Start("watcher stop reset");
    a[0x35b] = 1; Put(a, 0x2d4, A(At(0x1349054))); Put(a, 0x2dc, A(a + 0x228)); Put(a, 0x2e0, A(a + 0x228));
    check(Reason::Watcher);
    Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u); check(Reason::LocalQuiet);
    Put(a, 0x178, 1u); check(Reason::Watcher);
    Put(a, 0x178, 0u); Put(a, 0x39c, A(extra)); assert(check(Reason::LocalQuiet).flags & guard::DeferRequest);
    Put(a, 0x39c, 0u); a[0x35d] = 1; check(Reason::Watcher);
    Put(a, 0x2d0, A(a + 0x228)); check(Reason::LocalQuiet);
    Put(a, 0x398, A(world->group.data())); Put(a, 0x3bc, 4u);
    assert(check(Reason::LocalQuiet).flags & guard::DeferSubjects);
    Put(a, 0x3c8, 1u); check(Reason::Watcher);
    Put(a, 0x3cc, A(extra)); Put(a, 0x39c, A(extra));
    assert((check(Reason::LocalQuiet).flags & (guard::DeferSubjects | guard::DeferRequest)) ==
           (guard::DeferSubjects | guard::DeferRequest));
    Put(a, 0x3c8, 0u); Put(a, 0x39c, 0u);
    for (U type : {0x1349250u, 0x1349298u}) {
        Put(a, 0x2d4, A(At(type))); Put(a, 0x1d8, 9u); Put(a, 0x2f4, 9u);
        assert(check(Reason::LocalQuiet).flags & guard::DeferSubjects);
        Put(a, 0x1d8, 4u); assert(check(Reason::Watcher).flags & guard::BeginOrder);
    }
    Put(a, 0x3bc, 1u); Put(a, 0x3e0, 1u);
    Put(a, 0x2d4, A(At(0x13472a4))); a[0x31d] = 1;
    Put(a, 0x308, 4u); Put(a, 0x30c, 4u);
    Put(a, 0x2f4, Get<float>(a, 0x48)); Put(a, 0x2fc, Get<float>(a, 0x50));
    check(Reason::Watcher); // cold radius metadata
    U radii[24]{}; radii[23] = A(extra); Put(extra, 0xc, 1.5f);
    Put(world->animation.data(), 0x6bc, A(radii));
    check(Reason::LocalQuiet);
    Put(a, 0x2f4, Get<float>(a, 0x48) + 1.5f); check(Reason::Watcher);
    Put(world->animation.data(), 0x6bc, 0u);
    Put(a, 0x39c, 0u); Put(a, 0x2d4, A(At(0x1348ea4))); Put(a, 0x2f4, 2u);
    check(Reason::Watcher);
    Put(a, 0x1d8, 0u); check(Reason::Watcher);
    Start("watcher teardown");
    a[0x35b] = a[0x35e] = a[0x2e4] = 1; Put(a, 0x2d4, A(At(0x13493b8)));
    check(Reason::LocalQuiet);
    a[0x2e4] = 0; check(Reason::Watcher);
    Start("bypassed route with stale labels"); Put(a, 0x390, 0u); Put(a, 0x3d0, 74u);
    check(Reason::LocalQuiet);
    Start("bypassed route with reset"); Put(a, 0x390, 0u); a[0x174] = 1; check(Reason::LocalQuiet);
    Start("bypassed route with gather"); Put(a, 0x390, 0u); Put(a, 0x184, 2u); a[0x117] = 1;
    check(Reason::LocalQuiet);
    Start("route four stale labels"); Put(a, 0x3d0, 74u); check(Reason::LabelsChanged);
    Start("route four reset"); a[0x174] = 1; check(Reason::Reset);
    Start("route four gather"); Put(a, 0x184, 2u); a[0x117] = 1; check(Reason::Gather);
    a[0x3a4] = 1; Put(a, 0x39c, 1u); check(Reason::Gather);
    Put(a, 0x39c, 0u); check(Reason::Gather);
    Put(a, 0x3bc, 0u); check(Reason::LocalQuiet);
    Start("route five unlink", 1); Put(a, 0x178, 1u); check(Reason::Unlink);
    Start("legacy pending self observer with teardown"); a[0x35b] = a[0x35c] = a[0x35e] = 1;
    Put(a, 0x2d4, A(At(0x13493b8))); Put(a, 0x2e0, A(a + 0x228)); check(Reason::LocalQuiet);
    Start("descriptor watcher"); a[0x35b] = a[0x35c] = a[0x31c] = 1;
    Put(a, 0x2d4, A(At(0x13472a4))); Put(a, 0x2e0, A(a+0x228));
    assert(check(Reason::LocalQuiet).flags & guard::NativeStep);
    Start("null unit no attachment"); Put(a, 0x1f0, 0u); check(Reason::LocalQuiet);
    Start("extended idle retained order"); Put(a, 0, A(At(0x132ba04))); Put(a, 0x67c, 1u);
    Put(a, 0x22c, A(At(0x133405c))); Put(a, 0x1d8, 0u); check(Reason::LocalQuiet);
    Put(a, 0x1d8, 4u); check(Reason::ChangedOrder);
    Start("alternate move retarget"); Put(a, 0x22c, A(At(0x1347270)));
    Put(a, 0x278, 1u); Put(a, 0x254, 1u); check(Reason::WrongNode);
    Put(a, 0x278, 0u); a[0x117] = 1; check(Reason::WrongNode);
    a[0x280] = 1; check(Reason::LocalQuiet);
    Start("foreign completion store"); Put(a, 0x22c, A(At(0x1333e70))); check(Reason::WrongNode);
    Start("timed dispatch"); Put(a, 0x22c, A(At(0x13489bc))); Put(a, 0x24c, 0.1f);
    check(Reason::WrongNode);
    Start("controller phase"); Put(a, 0x224, 2u); check(Reason::Phase);
    Start("controller reset"); a[0x618] = 0; check(Reason::Driver);
    Start("secondary replacement"); a[0x619] = 1; assert(check(Reason::Driver).flags & guard::DriverSecondary);
    Start("target replacement"); a[0x5c0] = 1; check(Reason::Driver);
    Put(a, 0x22c, A(At(0x133405c))); Put(a, 0x248, 1u); Put(a, 0x24c, 0u); check(Reason::Driver);
    Put(a, 0x22c, A(At(0x1348704))); a[0x117] = 1; check(Reason::ChangedOrder);
    Start("mounted pose read"); Put(a, 0, A(At(0x132c0c8))); a[0x69d] = 1; Put(a, 0x6a8, A(a));
    check(Reason::ForeignEntry);
    Start("mounted chain"); Put(a, 0, A(At(0x132c528))); Put(a, 0x674, A(a)); check(Reason::ForeignEntry);
    Start("group updates"); Put(a, 0, A(At(0x13394c0))); check(Reason::ForeignEntry);
    Start("unknown action provider"); Put(a, 0x628, A(a)); check(Reason::Inactive);
    Start("action label write"); U action = A(At(0x1334218)); Put(a, 0x628, A(&action));
    Put(a, 0x630, 0xdu); check(Reason::Inactive);
    Put(a, 0x630, 7u); Put(a, 0x62c, 2u);
    Put<W16>(a, 0x648, W16(Get<W16>(a, 0x64) - 910)); check(Reason::LocalQuiet);
    Put<W16>(a, 0x648, W16(Get<W16>(a, 0x64) + 911)); check(Reason::LocalQuiet);
    Put(a, 0x184, 2u); check(Reason::Inactive);
    Put(a, 0x62c, 4u); a[0xec] = 0; a[0x37a] = 1; check(Reason::Inactive);
    a[0x18c] = 1; check(Reason::LocalQuiet);
    Start("stationary acquisition"); a[0xb4] = a[0x4b4] = 1;
    Put(a, 0x22c, A(At(0x1333e3c))); check(Reason::WrongNode);
    a[0x29d] = 1; check(Reason::LocalQuiet);
    Start("stationary move order"); a[0xb4] = a[0x4b4] = 1; check(Reason::LocalQuiet);
    Put(a, 0x1d8, 5u); check(Reason::Inactive);
    Put(a, 0x260, 5u); check(Reason::LocalQuiet);
    a[0x271] = 1; check(Reason::Inactive);
    Start("stationary command"); a[0xa1] = 1; Put(a, 0x628, A(&action)); check(Reason::LocalQuiet);
    Put(world->group.data(), 0x930, 1u); check(Reason::UnresolvedCommand);
    Put(a, 0x628, 0u); a[0xb5] = 1; check(Reason::UnresolvedCommand);
    Put(world->group.data(), 0x398, A(At(0x131238c - 0x34))); check(Reason::LocalQuiet);
    Put(world->group.data(), 0x398, 0u);
    Put(world->group.data(), 0x930, 0u); check(Reason::LocalQuiet);
    Start("live reference"); Put(a, 0x5b8, A(a)); check(Reason::ForeignAttachment);
    a[0xb5] = 1; assert(check(Reason::LocalQuiet).flags & guard::FollowPose);
    guard::Stage disabled{}; disabled.noLeaves = true;
    assert(guard::SplitCandidate(A(a), delta, disabled).reason == Reason::ForeignAttachment);
    Start("attached target"); Put(a, 0, A(At(0x132ba04))); Put(a, 0x1ec, A(a)); check(Reason::ForeignAttachment);
    Start("attached parent transfer");
    U parent[0x630/4]{A(At(0x132ba04))};
    Put(a, 0x1ec, A(parent)); check(Reason::LocalQuiet);
    a[0x5bc] = 1; check(Reason::ForeignAttachment);
    a[0x5bc] = 0; Put(parent, 0x628, A(&action)); check(Reason::ForeignAttachment);
    Start("controller live route"); Put(a, 0x628, A(&action)); Put(a, 0x62c, 3u);
    Put(a, 0x390, 1u); check(Reason::Inactive);
    Put(a, 0x390, 4u); Put(a, 0x184, 2u); check(Reason::LocalQuiet);
    a[0x117] = 1; check(Reason::Gather);
    Start("timed destination release"); Put(a, 0x22c, A(At(0x13488ec)));
    Put(a, 0x3bc, 0u); check(Reason::LocalQuiet);
    Put(a, 0x178, 1u); check(Reason::WrongNode);
    Start("action before event"); Put(a, 0x22c, A(At(0x1333f0c)));
    Put(a, 0x260, 10000.f); Put(a, 0x264, 5.f); check(Reason::LocalQuiet);
    Put(a, 0x260, 0.f); check(Reason::WrongNode);
    Start("wrapper members"); Put(a, 0, A(At(0x132b7d8))); Put(a, 0x66c, 1u); check(Reason::ForeignEntry);
    Start("wrapper effects"); Put(a, 0, A(At(0x132ba04))); Put(world->speed, 0x18, 1u);
    Put(a, 0x698, 1.0f); check(Reason::ForeignEntry);
    Put(world->speed, 0x18, 0u);
    Start("inactive displacement"); a[0xec] = 0; Put(a, 0x1c0, 99u); check(Reason::LocalQuiet);
    Put(world->clip.data(), 0x1c, 0xfu); check(Reason::Inactive);
    Put(a, 0x5f0, Get<float>(a, 0x48)); Put(a, 0x5f4, Get<float>(a, 0x50)); check(Reason::LocalQuiet);
    Put(world->clip.data(), 0x1c, 0u);
    Put(a, 0x1b8, 0x4bu); Put(a, 0x1d8, 0x3cu); check(Reason::Inactive);
    Put(a, 0x45c, A(world->root.data())); Put(a, 0x3bc, 0u);
    assert(check(Reason::LocalQuiet).flags & guard::DeathDraw);
    Put(a, 0x39c, A(a)); check(Reason::Inactive);
    Start("type six queue"); Put(a, 0, A(At(0x1347b70))); Put(world->manager.data(), 0x14, 2u);
    Put(world->followerData.data(), 0x460, 1u); check(Reason::UnresolvedQueue);
    U top[8]{A(At(0x1325048))};
    Put(world->followerData.data(), 0x420, A(top)); check(Reason::LocalQuiet);
    guard::Stage noCompact{}; noCompact.noCompact = true;
    assert(guard::SplitCandidate(A(a), delta, noCompact).reason == Reason::UnresolvedQueue);
    Put(world->followerData.data(), 0x420, 0u);
    Put(world->manager.data(), 0x14, 0u); Put(world->followerData.data(), 0x460, 0u);
    Start("stop writes label"); a[0xb4] = 1; Put(a, 0x50c, 0xdu); check(Reason::Inactive);
    Start("uncommitted frame"); Put(a, 0x390, 0u); Put(a, 0x170, 1u); check(Reason::Driver);
}
void Suffix() {
    for (U off : {8u, 12u}) {
        Start("timer equality"); Put(row.timer, off, 10.0f); Expect(Reason::TimerDue, guard::HasTimer);
        Start("timer unordered"); Put(row.timer, off, 0x7f800001u); Expect(Reason::LocalQuiet, guard::HasTimer);
    }
    for (U tick : {1u, 200u, 0xffffffffu}) {
        Start("timer own model"); Put(extra->timerRoot, 8, A(extra->timerModel)); Put(extra->timerModel, 0x58, tick);
        Put(row.timer, 4, A(extra->timerRoot)); Put(row.timer, 8, 5.0f);
        Expect(tick == 1 ? Reason::LocalQuiet : Reason::TimerDue);
    }
    Start("empty command"); a[0xa1] = 1; Expect(Reason::LocalQuiet, guard::CommandReached);
    Start("unknown command"); a[0xa1] = 1; Put(world->group.data(), 0x930, 1u); Expect(Reason::UnresolvedCommand);
    Start("unknown entry"); Put(world->group.data(), 0x930, 0u); Put(a, 0, A(At(0x13338c4))); Expect(Reason::ForeignEntry);
    // Refusal-only synthetic tables. No such table is ever dispatched.
    U table[0x1b4 / 4]; std::memcpy(table, At(0x1333714), sizeof(table));
    Start("bad slot"); Put(a, 0, A(table)); Put(table, 0x28, 1u); Expect(Reason::ForeignSlot);
    Put(table, 0x28, A(At(0x6387d0))); Put(table, 0xa8, A(At(0x4470b0)));
    Start("unknown kind"); Put(a, 0, A(table)); Put(table, 0x1b0, A(At(0x12a32f9))); Expect(Reason::UnknownKind);
    Start("type six"); Put(a, 0, A(At(0x1347b70))); Expect(Reason::Type6);
    for (U kind : {0x4cdc60u, 0x4cdc80u}) {
        Start("unresolved queue"); Put(a, 0, A(table)); Put(table, 0x1b0, A(At(kind)));
        Put(world->manager.data(), 0x14, 2u); Put(world->followerData.data(), 0x460, 1u);
        Expect(Reason::UnresolvedQueue, guard::QueueReached);
    }
    Start("null getter skips related slot"); Expect(Reason::LocalQuiet, 0, guard::QueueReached);
    Start("unreadable timer"); Put(a, 0x518, 1u); Expect(Reason::Unreadable);
    Start("foreign attachment"); Put(a, 0x10, 1u); Expect(Reason::ForeignAttachment);
    Start("missing unit"); Put(a, 0x1f0, 0u); Expect(Reason::MissingUnit);
    Start("inactive"); a[0xec] = 0; Expect(Reason::Inactive);
    // +C is the last accessible slot. A foreign entry must not probe its siblings.
    auto* boundary = static_cast<B*>(VirtualAlloc(nullptr, 8192, MEM_RESERVE, PAGE_NOACCESS));
    assert(boundary && VirtualAlloc(boundary, 4096, MEM_COMMIT, PAGE_READWRITE));
    Start("foreign short table"); Put(a, 0, A(boundary + 4096 - 16)); Expect(Reason::ForeignEntry);
    assert(VirtualFree(boundary, 0, MEM_RELEASE));
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    Map(argv[1]); AddVectoredExceptionHandler(1, Fault); Seal(argv[2]);
    auto* memory = VirtualAlloc(nullptr, sizeof(Extra), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    assert(memory); extra = new(memory) Extra;
    Drivers(); Traffic(); CellRounding(); CommitAndFatigue(); Commands(); SharedChanges(); LiveGuard(); Suffix();
    std::printf("move guard: %u authentic steps, %u refusals\n", passed, refused);
    return 0;
}
