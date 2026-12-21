#include "native_existing_route_fixture.h"
#include "brain2/native_move_guard.h"

namespace {
namespace guard = kntwr_move_guard;
using guard::Reason;
alignas(4) B extra[0x100]{};
Actor row;
B* const a = row.a;

void Start(const char* name, U id = 0) {
    phase = name;
    ResetFp();
    Init(row, id);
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
    Put(world->followerData.data(), 0x420, 0u);
    Put(world->manager.data(), 0x14, 0u); Put(world->followerData.data(), 0x460, 0u);
    Start("stop writes label"); a[0xb4] = 1; Put(a, 0x50c, 0xdu); check(Reason::Inactive);
    Start("uncommitted frame"); Put(a, 0x390, 0u); Put(a, 0x170, 1u); check(Reason::Driver);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    Map(argv[1]); AddVectoredExceptionHandler(1, Fault); Seal(argv[2]);
    // These classification-only cases mutate shared inputs between calls.
    DWORD old;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    SharedChanges();
    LiveGuard();
    return 0;
}
