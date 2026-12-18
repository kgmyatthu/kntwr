#include "native_existing_route_fixture.h"
#include "brain2/native_soldier_tail.h"
#include "brain2/native_move_guard.h"
#include "collision/native_query_identity.h"
#include "worker/native_worker_dispatch.h"
#include "kntwr_runtime.h"
#include <unordered_map>

extern "C" ntw_u32 __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
extern "C" ntw_u32 __stdcall ntw_pool_shutdown(ntw_pool*);
extern "C" ntw_u32 __stdcall ntw_pool_worker_start(void*);
extern "C" unsigned long _tls_index;
__declspec(thread) static volatile U nodeTls[16];

namespace {
alignas(64) ntw_pool pool{};
struct Stats : std::array<U, KNTWR_SOLDIER_TAIL_WORDS> {
    U heavy[KNTWR_SOLDIER_HEAVY_WORDS];
    U watcher[KNTWR_SOLDIER_WATCHER_WORDS];
    U batch[KNTWR_SOLDIER_BATCH_WORDS], compact[KNTWR_SOLDIER_COMPACT_WORDS], melee[KNTWR_SOLDIER_MELEE_WORDS];
    U paths[KNTWR_SOLDIER_PATH_WORDS], bursts[KNTWR_SOLDIER_BURST_WORDS];
    U windows[KNTWR_SOLDIER_WINDOW_WORDS], ordered[KNTWR_SOLDIER_ORDERED_WORDS];
    U recovery[KNTWR_SOLDIER_RECOVERY_WORDS];
    U gates[KNTWR_SOLDIER_GATE_WORDS];
    static inline U detail[KNTWR_SOLDIER_DETAIL_WORDS];
    U rows[KNTWR_SOLDIER_ROW_WORDS];
    U links[KNTWR_SOLDIER_LINK_WORDS];
    void Read() {
        kntwr_soldier_tail::Snapshot(data(), heavy, watcher, batch, compact, melee, paths, bursts, windows, ordered, recovery, gates, detail, rows, links);
        const U* row = watcher + KNTWR_SOLDIER_COMMIT_BASE;
        const auto reasons = [&](U first, U last) {
            U n = 0;
            for (U i = first; i <= last; ++i) n += row[2*i];
            return n;
        };
        assert(reasons(KNTWR_COMMIT_approach_refused_disabled, KNTWR_COMMIT_approach_refused_route) ==
               row[2*KNTWR_COMMIT_approach_fallbacks]);
        assert(reasons(KNTWR_COMMIT_leaf_refused_control, KNTWR_COMMIT_leaf_refused_overlap) ==
               row[2*KNTWR_COMMIT_leaf_fallbacks]);
    }
};
constexpr U Two = KNTWR_SOLDIER_TAIL_MODE_WORDS;
DWORD owner;
U seedWrites;
bool writingSeed;

// Keep the whole world read-only, granting exactly one instruction on the
// owner for each model seed write. Any worker store goes to Fault instead.
LONG WINAPI SeedWrite(EXCEPTION_POINTERS* ep) {
    const auto& e = *ep->ExceptionRecord;
    if (GetCurrentThreadId() != owner) return EXCEPTION_CONTINUE_SEARCH;
    B* word = world->model.data() + 0x50;
    DWORD old;
    if (e.ExceptionCode == EXCEPTION_SINGLE_STEP && writingSeed) {
        assert(VirtualProtect(word, 4, PAGE_READONLY, &old));
        writingSeed = false;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (e.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || e.ExceptionInformation[0] != 1 ||
        e.ExceptionInformation[1] != A(word)) return EXCEPTION_CONTINUE_SEARCH;
    assert(!writingSeed && VirtualProtect(word, 4, PAGE_READWRITE, &old));
    ep->ContextRecord->EFlags |= 0x100;
    writingSeed = true;
    ++seedWrites;
    return EXCEPTION_CONTINUE_EXECUTION;
}

void CheckRejections(const Stats& words, U order, U entry = 0) {
    assert(!words.heavy[KNTWR_SOLDIER_EXTRA_REJECT_BASE]);
    for (U i = 0; i < KNTWR_SOLDIER_TAIL_BASE_REASONS; ++i) {
        const U index = KNTWR_SOLDIER_TAIL_REJECT_BASE + i*2;
        assert(words[index] == (i == KNTWR_TAIL_order ? order : i == KNTWR_TAIL_foreign_entry ? entry : 0));
        assert(!words[index + 1]);
    }
}

void StartPool(U workers) {
    ntw_pool_config config{}; config.abi = NTW_POOL_ABI; config.workers = workers;
    config.api = {reinterpret_cast<U>(&CreateEventW), reinterpret_cast<U>(&CloseHandle), reinterpret_cast<U>(&SetEvent),
        reinterpret_cast<U>(&WaitForSingleObject), reinterpret_cast<U>(&CreateThread), reinterpret_cast<U>(&ntw_pool_worker_start)};
    assert(ntw_pool_init(&pool, &config) == NTW_POOL_OK);
    kntwr_soldier_tail::Reset();
    ResetFp();
}

void Run(U count) {
    std::vector<Actor> actors(count);
    auto fatigue = world->warmStats;
    Put(fatigue.data(), 0x10 + 0x5c, -7);
    Put(fatigue.data(), 0x3d0 + 0x5c, 5u);
    Put(fatigue.data(), 0x4f0 + 0x5c, 17u);
    for (U i = 0; i < 7; ++i) Put(fatigue.data(), 0x850 + 0x5c + 0x60*i, 10*i);
    std::vector<U> entries(count);
    for (U i = 0; i < count; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a);
        a[0x30] = 1;
        a[0xa1] = i & 1;
        Put(a, 0x19c, 24u);
        Put(a, 0x1d8, i % 6); Put(a, 0x260, i % 6); Put(a, 0x220, i & 1);
        Put(a, 0x514, A(fatigue.data()));
        if (i % 11 == 2) {
            Put(a, 0x43c, 6.f);
            Put(a, 0x438, 0x10u);
            if (i != count-4) { // reserve the stance-D actor's original controller below
                Put(a, 0x438, 0x110u | (i&1 ? 0x200u : 0));
                Put(a, 0xf8, A(At(0x1454168 + 4*(i%13))));
                Put(a, 0x114, 0x01010101u); a[0x119]=1; Put(a,0x134,7u);
                if (i%3) {
                    a[0x13c]=a[0x1a8]=1;
                    if (i%3==1) std::memcpy(a+0x160,a+0x424,20);
                }
            }
            Put(actors[i].timer, 8, 0.f); Put(actors[i].timer, 12, 0.f);
            Put(actors[i].timer, 0x10, .0625f); Put(actors[i].timer, 0x18, .03125f);
        }
        Put(a, 0x370, i % 65); Put(a, 0x374, i % 6);
        if (i % 3) {
            a[0x35b] = a[0x35c] = 1;
            Put(a, 0x2d4, A(At(i % 3 == 1 ? 0x13493b8 : 0x1349054)));
            Put(a, 0x2e0, A(a + 0x228));
        }
        // Cross-chunk label dependency: a quiet step cannot change +88.
        Put(a, 0x3ac, A(actors[count-1].a)); Put(a, 0x3d0, 0u);
    }
    actors[1].a[0x30] = 0;
    U originals = 1;
    for (U i = 7; i < count - 4; i += 7) {
        Put(actors[i].a, 0x220, 2u);
        ++originals;
    }
    auto* rejected = actors[count - 4].a;
    Put(rejected, 0x220, 2u);
    rejected[0x18c] = rejected[0x118] = 1;
    B manager[0x268]{};
    Put(manager, 0x260, count); Put(manager, 0x264, A(entries.data()));
    const auto initial = actors;
    ResetFp();
    phase = "native list";
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(manager);
    const auto original = actors;
    assert(Get<U>(actors[0].a, 0x5f8) < 7 && Get<U>(actors[0].a, 0x5f8) == Get<U>(actors[0].a, 0x19c));
    assert(!std::memcmp(&actors[1], &initial[1], sizeof(Actor)));
    assert(Get<U>(rejected, 0x1b8) == 0xd && Get<U>(rejected, 0x88) == Get<U>(At(0x14d060c), 0));
    const U quiet = count - originals - 1;
    std::vector<Actor> one;
    for (U workers : {1u, 3u}) {
        phase = workers == 1 ? "one worker" : "three workers";
        std::memcpy(actors.data(), initial.data(), count * sizeof(Actor));
        StartPool(workers);
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        Stats words{};
        words.Read();
        assert(!words[0] && words[Two] == 1 && words[Two+4] == quiet && words[Two+2]);
        assert(words[Two+2] == words[Two+6] + words[Two+8] + words[Two+10] + words[Two+12]);
        assert(words.heavy[KNTWR_SOLDIER_LIGHT_SERIAL_BASE + 4*KNTWR_TAIL_order] +
               words.heavy[KNTWR_SOLDIER_HEAVY_SERIAL_BASE + 4*KNTWR_TAIL_order] == originals / 64);
        CheckRejections(words, originals);
        const U* batch = words.batch + (words.heavy[0] ? 2*KNTWR_BATCH_COUNT : 0);
        assert(batch[2*KNTWR_BATCH_cpu_stages] == 1 && batch[2*KNTWR_BATCH_serial] == originals &&
               batch[2*KNTWR_BATCH_publish_us] + batch[2*KNTWR_BATCH_walk_us] +
               batch[2*KNTWR_BATCH_callback_us] + batch[2*KNTWR_BATCH_cleanup_us] == words[Two+12]);
        for (U p : {KNTWR_BATCH_a_wall_us, KNTWR_BATCH_b_wall_us})
            assert(batch[2*p]*(workers+1) == batch[2*(p+1)] + batch[2*(p+2)]);
        assert(count <= 256 || pool.st_team == 2);
        assert(!pool.st_wake_fail && !pool.st_inline);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        for (U i = 0; i < count; ++i) {
            CompareBytes(original[i].a, actors[i].a, sizeof(actors[i].a), phase);
            CompareBytes(original[i].timer, actors[i].timer, sizeof(actors[i].timer), phase);
        }
        if (workers == 1) one = actors;
        else assert(!std::memcmp(one.data(), actors.data(), count * sizeof(Actor)));
    }

    StartPool(3);
    phase = "alternating probe";
    for (U stage = 0; stage < 4; ++stage) {
        std::memcpy(actors.data(), initial.data(), count * sizeof(Actor));
        ResetFp();
        const U teams = pool.st_team;
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), true);
        assert(!std::memcmp(original.data(), actors.data(), count * sizeof(Actor)));
        if (count > 256) assert(pool.st_team - teams == (stage & 1 ? 2u : 0u));
        Stats words{};
        words.Read();
        assert(words[0] == stage / 2 + 1 && !words[4] && words[2]);
        const U* m = words.data() + Two;
        assert(m[0] == (stage + 1) / 2 && m[4] == m[0] * quiet);
        CheckRejections(words, m[0] * originals);
        assert(m[2] == m[6] + m[8] + m[10] + m[12]);
        if (stage && count > 256) assert(m[6] && m[8] && m[10] && m[12]);
    }
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
}

// Keep the timer outside even the longest group object (69D0C0).
struct LargeActor { Actor base; B extra[0x94]; B timer[0x40]; };

void FormationMembers() {
    phase = "cached formation members";
    struct Group {
        LargeActor soldier;
        B slots[2][0x78], rider[0x100];
        Actor distant;
    } group{};
    Init(group.soldier.base, 0);
    auto* a = group.soldier.base.a;
    Put(a, 0, A(At(0x13394c0)));
    a[0x30] = a[0xb4] = 1;
    Put(a, 0x518, 0u);
    U slots[]{A(group.slots[0]), A(group.slots[1])};
    Put(a, 0x6a4, 2u); Put(a, 0x6a8, A(slots));
    for (auto& slot : group.slots) {
        slot[0x58] = 1;
        Put(slot, 0x48, 7u); Put(slot, 0x4c, 3u); Put(slot, 0x74, Get<U>(a,0x1d8));
    }
    Put(group.slots[0], 8, A(group.rider));
    group.slots[0][0x53] = 1;
    Init(group.distant, 1);
    Put(group.slots[1], 8, A(group.distant.a));
    group.slots[1][0x51] = 1;
    B manager[0x268]{};
    const U entry = A(a);
    Put(manager, 0x260, 1u); Put(manager, 0x264, A(&entry));
    const auto initial = group;
    ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(manager);
    const auto expected = group;
    assert(group.rider[0xf1] && group.rider[0xf3] && group.slots[0][0x52] && Get<U>(group.slots[1], 0x4c) == 4);
    assert(!group.slots[1][0x51] && group.slots[1][0x52] && group.distant.a[0xf3]);
    for (U workers : {1u,3u}) {
        group = initial;
        StartPool(workers);
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        Stats stats{};
        stats.Read();
        assert(stats.batch[2*KNTWR_BATCH_group_uses] + stats.batch[2*(KNTWR_BATCH_COUNT+KNTWR_BATCH_group_uses)] == 2);
        CompareBytes(&expected, &group, sizeof(Group), phase);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
}

// Step each occurrence alone at its original address, then restore the whole
// roster. World and image remain read-only, including the model RNG word.
void ClosedArms() {
    DWORD old;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->manager.data(), 0x14, 2u);
    Put(world->group.data(), 0x194, 3u);
    Put(world->db, 0x1c, A(world->clip.data()));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    const U action[] = {0x5d, A(world->clip.data()), 0};
    const U nullOwner = A(At(0x1334218)), alternateOwner = A(At(0x13341e8));
    const U observer[0x20fc/4]{};
    U provider[0x100/4]{A(At(0x1334250))};
    Put(provider, 0x2c, 4.0f);
    const U mounted[] = {0x132c0c8, 0x132c2f0, 0x132c528};
    const U groups[] = {0x13394c0, 0x13396e4, 0x1339924, 0x1339b64, 0x1339da4, 0x133af78};
    const U nodes[] = {0x1333f40, 0x1333ff4, 0x1334028, 0x1348df4, 0x1333e08, 0x1333e3c, 0x1333e70,
        0x13488b8, 0x1348738, 0x13487b8, 0x1348838, 0x1333ed8, 0x1333f0c, 0x1333f74, 0x13340e4,
        0x1334118, 0x133414c, 0x1334180, 0x1347358, 0x134738c, 0x13489bc, 0x1348a14, 0x1348a6c,
        0x134860c, 0x1348954, 0x1348988, 0x1348920, 0x1348bc0, 0x1348bf4, 0x1347320,
        0x1348c90, 0x1348cc4, 0x13336b0, 0x1348c28, 0x1348c5c, 0x13341b4, 0x1333ea4};
    constexpr U arms = 125 + std::size(nodes), count = 13 * arms;
    U command[8]{A(At(0x1325048))};
    command[7] = A(At(0x1450c24));
    auto queue = world->followerData;
    Put(queue.data(), 0x460, 1u); Put(queue.data(), 0x420, A(command));
    auto queued = world->group;
    Put(queued.data(), 0xadc, A(queue.data()));
    struct { U clip; float weight; } draw{2, 1.f};
    Actor followed{};
    Init(followed, 0x3141);
    Put(followed.a, 0x50, 10.f);
    Put<W16>(followed.a, 0x64, Get<W16>(At(0x14d05ac), 0));
    assert(VirtualProtect(At(0x14d0844), 2, PAGE_READWRITE, &old));
    Put<W16>(At(0x14d0844), 0, 0x4000);
    assert(VirtualProtect(At(0x14d0844), 2, old, &old));
    U emptyAttachmentSlots[8]{}, attachment = A(emptyAttachmentSlots);
    emptyAttachmentSlots[5] = emptyAttachmentSlots[7] = A(At(0x461180));
    std::vector<LargeActor> actors(count);
    U entries[count];
    B manager[0x268]{};
    Put(manager, 0x260, count); Put(manager, 0x264, A(entries));
    const U members[] = {A(actors[0].base.a), A(actors[17].base.a)};
    auto leader = world->group;
    leader[0xd9d] = 1;
    U typeOne[10]{}; Put(typeOne, 0x18, 1u); Put(typeOne, 0x20, 2.5f);
    U emptyRows[6]{}, emptyDb[12]{}, emptySet[]{A(emptyDb)};
    Put(emptyDb, 0x2c, A(emptyRows));
    for (U i = 0; i < count; ++i) {
        Init(actors[i].base, i);
        auto* a = actors[i].base.a;
        auto* t = actors[i].timer;
        std::memcpy(t, actors[i].base.timer, 0x40);
        Put(a, 0x518, A(t));
        entries[i] = A(a); a[0x30] = 1;
        if (i & 1) {
            Put(t, 0, A(At(0x132b300))); Put(t, 0x38, 1u + i%3);
            if (i & 2) Put(t, 0x2c, A(world->manager.data()));
            else Put(t, 0x28, A(world->group.data()));
        }
        if (i % 3 != 1) Put(t, 8, 10.0f);
        if (i % 3 != 2) Put(t, 12, 0.0f);
        Put(t, 0x10, -1.0f); Put(t, 0x18, -1.0f);
        const U arm = i % arms;
        const auto watch = [&](U table) {
            a[0x35b] = a[0x35c] = 1; Put(a, 0x2d4, A(At(table))); Put(a, 0x2e0, A(a + 0x228));
        };
        switch (arm) {
        case 0: break;
        case 1: a[0xec] = 0; a[0x5ee] = 1; break;
        case 2: a[0xec] = 0; a[0x5ee] = 1; Put(a, 0x1f0, 0u); Put(a, 0x444, A(action)); break;
        case 3: a[0xec] = 0; Put(a, 0x1b8, 0x4bu); Put(a, 0x444, A(action)); break;
        case 4: a[0xb4] = 1; Put(a, 0x50c, 7u); break;
        case 5: a[0xb5] = 1; break;
        case 6: Put(a, 0x444, A(action)); Put(a, 0x368, 2.0f); break;
        case 7: Put(a, 0x1ec, A(actors[0].base.a)); a[0xa1] = 1; break;
        case 8: Put(a, 0x5b8, A(actors[1].base.a)); break;
        case 9: Put(a, 0, A(At(0x132b7d8))); break;
        case 10: Put(a, 0, A(At(0x132ba04))); Put(a, 0x698, 1.0f); break;
        case 11: a[0x35b] = a[0x2e4] = 1; Put(a, 0x2d4, A(At(0x1349054))); break;
        case 12: a[0x35b] = a[0x35c] = 1; Put(a, 0x2d4, A(At(0x1348ac8))); Put(a, 0x2e0, A(a + 0x228)); break;
        case 13: Put(a, 0x224, 1u); a[0x35b] = 1; Put(a, 0x2d4, A(At(0x13493b8))); break;
        case 14: a[0x414] = 0; break;
        case 15: a[0xec] = 0; Put(a, 0x1c0, 98u); break;
        case 16: a[0xec] = 0; Put(a, 0x1b8, 0x4bu); break;
        case 17: Put(a, 0, A(At(0x1347b70))); break;
        case 18: Put(a, 0, A(At(0x132ba04))); Put(a, 0x1e8, A(typeOne)); break;
        case 19: case 20: case 21: case 22:
            Put(a, 0x22c, A(At(0x133405c))); Put(a, 0x240, A(world->root.data()));
            Put(a, 0x390, 0u); Put(a, 0x24c, arm == 19 ? 4u : 0x49u); a[0x250] = 0;
            if (arm == 21) { a[0x250] = 1; Put(a, 0x444, A(action)); }
            if (arm == 22) { a[0x250] = 1; a[0x18c] = 1; }
            break;
        case 23: Put(a, 0x22c, A(At(0x1347270))); a[0x280] = 1; break;
        case 24: Put(a, 0x3a8, 1u); Put(a, 0x178, 1u); break;
        case 25: a[0x619] = a[0x364] = 1; break;
        case 26: watch(0x1348ea4); break;
        case 27: watch(0x13493b8); a[0x2e4] = a[0x35e] = 1; break;
        case 28: watch(0x1348ac8); a[0x35c] = 0; a[0x30c] = 1; break;
        case 29: watch(0x1348eec); Put(a, 0x224, 1u); Put(a, 0x2f4, 2u); break;
        case 30: watch(0x1349054); a[0x5c0] = 1; break;
        case 31: a[0x5c0] = 1; Put(a, 0x5c4, A(members)); break;
        case 32: a[0x5ab] = a[0x5ac] = 1; Put(a, 0x524, A(At(0x1349054))); Put(a, 0x530, A(a+0x228)); break;
        case 33: watch(0x1349054); a[0x234] = 1; a[0x35e] = 1; break;
        case 34: a[0x2c4] = 0; Put(a, 0x224, 1u); break;
        case 35: a[0xec] = 0; Put(a, 0x1c0, 99u); Put(a, 0x22c, A(At(0x1333e3c))); break;
        case 36: a[0xb4] = 1; Put(a, 0x224, 0x12u); Put(a, 0x22c, A(At(0x1333ff4))); break;
        case 37: a[0xb4] = a[0x4b4] = a[0x234] = 1; break;
        case 38: Put(a, 0, A(At(0x132ba04))); a[0xec] = 0; a[0x5ee] = 1; Put(a, 0x698, 1.f); break;
        case 39: Put(a, 0, A(At(0x132b7d8))); Put(a, 0x66c, 2u); Put(a, 0x670, A(members)); break;
        case 40: Put(a, 0, A(At(mounted[(i/arms)%3]))); break;
        case 41: Put(a, 0, A(At(groups[(i/arms)%6]))); a[0xec] = 0; a[0x5ee] = 1; break;
        case 42: case 43: case 44: case 45: case 46: case 47:
            Put(a, 0x628, arm == 43 ? A(&nullOwner) : A(provider)); Put(a, 0x62c, arm-42);
            Put(a, 0x630, 7u); Put(a, 0x390, 0u); Put<W16>(a, 0x648, Get<W16>(a, 0x64));
            a[0x478] = 1; break;
        case 48: Put(a, 0x390, 0u); Put(a, 0xf8, A(At(0x1454168 + 4*(i/arms)))); break;
        case 49: a[0x18c] = 1; Put(a, 0x434, A(world->subject)); break;
        case 50: Put(a, 0, A(At(0x13475e4))); Put(a, 0x1f0, A(leader.data())); break;
        case 51: watch(0x1348e5c); Put(a, 0x2dc, A(a + 0x228)); a[0x35e] = 1; break;
        case 52: watch(0x1349328); Put(a, 0x2f4, A(observer)); break;
        case 53: watch(0x1349054); a[0x35c] = 0; a[0x117] = 1; Put(a, 0x2dc, A(a + 0x228)); break;
        case 54: watch(0x1349054); a[0x5c0] = 1; Put(a, 0x5c4, A(members)); break;
        case 55: case 56:
            if (arm == 55) { Put(a, 0x22c, A(At(0x133405c))); a[0x23c] = 0; }
            else a[0x619] = 1;
            Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u); Put(a, 0x390, 0u); a[0x18c] = 1; break;
        case 57: Put(a, 0x22c, A(At(0x13472ec))); Put(a, 0x248, A(members)); break;
        case 58: Put(a, 0x22c, A(At(0x13485d8))); Put(a, 0x1d8, 0u); break;
        case 59: Put(a, 0x22c, A(At(0x1348cf8))); Put(a, 0x1d8, 0x17u); break;
        case 60: Put(a, 0x22c, A(At(0x1347270))); Put(a, 0x278, A(provider)); break;
        case 61: watch(0x13493b8); Put(a, 0x224, 0xcu); break;
        case 62: Put(a, 0x390, 0u); Put(a, 0x3d0, 74u); break;
        case 63: Put(a, 0x390, 0u); a[0x174] = 1; break;
        case 64: Put(a, 0x390, 0u); Put(a, 0x184, 2u); a[0x117] = 1; break;
        case 65: Put(a, 0x390, 0u); Put(a, 0x184, 2u); Put(a, 0x3a8, A(provider)); break;
        case 66: case 67: Put(a, 0x390, arm-60); Put(a, 0x3d0, 74u); a[0x174] = a[0x270] = 1; break;
        case 68: Put(a, 0x390, 2u); Put(a, 0x39c, A(provider)); a[0x174] = 1; break;
        case 69: case 70:
            if (arm == 69) Put(a, 0x390, 3u);
            a[0x3a4] = a[0x117] = 1; Put(a, 0x184, 2u); Put(a, 0x3bc, 0u); Put(a, 0x178, A(provider)); break;
        case 71: watch(0x13472a4); a[0x31c] = a[0xa1] = 1; break;
        case 72: watch(0x13472a4); Put(a, 0x224, 0xcu); break;
        case 73: watch(0x13486bc); break;
        case 74: watch(0x13490e8); a[0x35c] = 0; a[0x30c] = 1; break;
        case 75: Put(a, 0x1f0, 0u); a[0xa1] = 1; break;
        case 76: Put(a, 0, A(At(0x132ba04))); Put(a, 0x67c, 1u); Put(a, 0x22c, A(At(0x133405c)));
            Put(a, 0x1d8, 0u); break;
        case 77: Put(a, 0, A(At(0x132b7d8))); Put(a, 0xf4, A(At(0x132b9ac))); break;
        case 78: Put(a, 0, A(At(0x132ba04))); Put(a, 0xf4, A(At(0x132bbc0))); break;
        case 79: Put(a, 0, A(At(0x132c0c8))); Put(a, 0xf4, A(At(0x132c298))); break;
        case 80: Put(a, 0, A(At(0x13477f8))); Put(a, 0xf4, A(At(0x13477a0))); break;
        case 81: a[0xb5] = 1; Put(a, 0xf4, 0u); Put(a, 0xf8, 0x1234u); break;
        case 82: watch(0x1348e5c); a[0x35c] = 0; a[0x300] = 1; Put(a, 0x2dc, A(a+0x228)); break;
        case 83: watch(0x1349328); a[0x35c] = 0; Put(a, 0x2f4, A(observer)); break;
        case 84: watch(0x13492e0); Put(a, 0x2e0, 0u); break;
        case 85: watch(0x13472a4); a[0x31c] = a[0x5c0] = 1; Put(a, 0x5c4, A(members)); break;
        case 86: Put(a, 0x22c, A(At(0x1348704))); a[0x5c0] = 1;
            Put(a, 0x248, 1u); Put(a, 0x24c, 0u);
            if ((i/arms) & 1) { a[0x117] = 1; Put(a, 0x1d8, 9u); }
            break;
        case 87: case 88:
            watch(0x1349054); a[0x35c] = 0; Put(a, 0x2dc, A(a + 0x228));
            Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u);
            if (arm == 88) { a[0x35d] = 1; Put(a, 0x2d0, A(a + 0x228)); }
            break;
        case 89: a[0xec] = 0; Put(a, 0x218, A(emptySet)); break;
        case 90: Put(a, 0x628, A(&nullOwner)); Put(a, 0x62c, 2u); Put(a, 0x630, 7u);
            Put<W16>(a, 0x648, W16(Get<W16>(a, 0x64) - 910)); break;
        case 91: a[0xec] = 0; a[0x37a] = a[0x18c] = 1; Put(a, 0x628, A(&nullOwner)); Put(a, 0x62c, 4u); break;
        case 92: a[0xb4] = a[0x4b4] = 1; break;
        case 93: a[0xa1] = 1; a[0xf0] = 0xdd; Put(a, 0x628, A(&nullOwner)); Put(a, 0x62c, 1u); break;
        case 94: a[0xb5] = a[0xa1] = 1; a[0xf0] = 0xdd; break;
        case 95: a[0xb4] = a[0x4b4] = 1; Put(a, 0x1d8, 5u); Put(a, 0x260, 5u); break;
        case 96: a[0x23c] = 0; Put(a, 0x22c, A(At(0x13336b0))); break;
        case 97: a[0xb5] = 1; Put(a, 0x10, A(&attachment)); break;
        case 98: a[0x23c] = 0; Put(a, 0x22c, A(At(0x1348c28))); Put(a, 0x1d8, 0x18u); break;
        case 99:
            a[0xb5] = 1; Put(a, 0x5b8, A(followed.a)); Put(a, 0x48, Get<float>(followed.a, 0x48)); break;
        case 100:
            a[0xec] = 0; Put(a, 0x1b8, 0x4bu); Put(a, 0x1d8, 0x3cu);
            Put(a, 0x45c, A(world->root.data())); Put(a, 0x468, 1u);
            Put(a, 0x46c, A(&draw)); Put(a, 0x470, 1.f); Put(a, 0x3bc, 0u); break;
        case 101: Put(a, 0x1ec, A(actors[10].base.a)); break;
        case 102: Put(a, 0x1ec, A(actors[10].base.a)); Put(a, 0x628, A(provider)); Put(a, 0x62c, 1u); break;
        case 103: Put(a, 0x22c, A(At(0x1333f0c))); Put(a, 0x260, 10000.f); Put(a, 0x264, 3.f); break;
        case 104: Put(a, 0x22c, A(At(0x1333ea4))); Put(a, 0x148, 1.f); Put(a, 0x14c, 1.f); break;
        case 105: Put(a, 0x628, A(&nullOwner)); Put(a, 0x62c, 2u); Put(a, 0x390, 0u);
            Put<W16>(a, 0x648, W16(Get<W16>(a, 0x64) - 4096)); break;
        case 106: case 107: case 108:
            Put(a, 0x628, A(&alternateOwner)); Put(a, 0x62c, 3u);
            Put(a, 0x390, arm == 106 ? 2u : arm - 101); Put(a, 0x220, 3u);
            if (arm == 106) Put(a, 0x39c, A(provider));
            break;
        case 109:
            Put(a, 0x628, A(provider)); Put(a, 0x62c, 1u); a[0x478] = 1; watch(0x1348eec); break;
        case 110: case 111:
            Put(a, 0x628, A(provider)); Put(a, 0x62c, 3u); Put(a, 0x390, arm-106);
            Put(a, 0x184, 2u); break;
        case 112: case 113: case 114:
            Put(a, 0x22c, A(At(0x13488ec))); Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u);
            Put(a, 0x254, arm == 113 ? 0.f : 10000.f); Put(a, 0x258, 1.f);
            if (arm == 114) a[0x23c] = 0;
            break;
        case 115: case 116:
            Put(a, 0x1ec, A(actors[10].base.a)); Put(a, 0x22c, A(At(0x1348d2c)));
            Put(a, 0x1d8, 0x17u); Put(a, 0x220, 2u);
            if (arm == 116) a[0x23c] = 0;
            break;
        case 117: case 118: case 119: case 124:
            Put(a, 0x22c, A(At(0x13487b8))); Put(a, 0x248, A(At(0x134882c)));
            Put(a, 0x24c, A(At(arm == 117 ? 0x14542e8 : arm == 118 ? 0x14542fc : arm == 119 ? 0x1454310 : 0x1454308)));
            if (arm == 124) Put(a, 0x368, 2.f);
            Put(a, 0x240, A(world->root.data())); break;
        case 120: case 121:
            watch(0x1348640); Put(a, 0x2dc, A(a + 0x228)); a[0x619] = arm == 120;
            break;
        case 122: Put(a, 0, A(At(0x1347b70))); Put(a, 0x1f0, A(queued.data())); break;
        case 123: Put(a, 0x220, 3u); break;
        default: {
            const U node = nodes[arm - 125];
            Put(a, 0x22c, A(At(node)));
            if (node == 0x1333e3c) a[0x29d] = 1;
            if (node == 0x1333e70 || node == 0x13488b8 || node == 0x1348738 || node == 0x13487b8 ||
                node == 0x1348838 || node == 0x134860c || node == 0x1348954 || node == 0x1348988) {
                Put(a, 0x444, A(action)); Put(a, 0x1d8, 8u);
            }
            if (node == 0x1333f0c) a[0x25c] = a[0x25d] = 1;
            if (node == 0x1333f74) Put(a, 0x250, 1u);
            if (node == 0x133414c) a[0x260] = 1;
            if (node == 0x1334180) Put(a, 0x248, A(actors[1].base.a));
            if (node == 0x1347358) a[0x117] = 1;
            if (node == 0x134738c) { Put(a, 0x254, 1u); Put(a, 0x248, 2.f); }
            if (node == 0x13489bc || node == 0x1348a14 || node == 0x1348a6c) Put(a, 0x24c, 1.f);
            if (node == 0x1348bc0) { a[0x117] = 1; Put(a, 0x24c, 1u); }
            if (node == 0x1348bf4) Put(a, 0x250, 4u);
            break;
        }
        }
    }
    const auto initial = actors;
    ResetFp();
    phase = "individual stock arm";
    for (auto& actor : actors)
        reinterpret_cast<void(__thiscall*)(void*)>(Get<U>(reinterpret_cast<void*>(Get<U>(actor.base.a, 0)), 0xc))(actor.base.a);
    // 61E9C4 / 818E4F leave only the two post-heading stack bytes unspecified.
    for (U i = 0; i < count; i += arms) {
        for (U arm : {105u, 112u, 114u}) Put<W16>(actors[i+arm].base.a, 0x16e, 0);
        Put(actors[i+56].base.a, 0x248, 0u); // 61D92A copies an uninitialized descriptor word.
    }
    const auto expected = actors;
    assert(Get<float>(expected[0].timer, 0x10) == 0 && Get<float>(expected[0].timer, 0x18) == 0);
    assert(Get<float>(expected[1].timer, 0x18) != -1 && Get<float>(expected[5].timer, 0x10) != -1);
    assert(Get<U>(expected[6].base.a, 0x1b8) == 0x1d && !Get<U>(expected[10].base.a, 0x698));
    assert(!expected[27].base.a[0x35b] && expected[35].base.a[0x5ee]);
    assert(Get<U>(expected[42].base.a, 0x1b8) == 7 && Get<U>(expected[42].base.a, 0x224) == 2);
    assert(Get<U>(expected[50].base.a, 0x22c) == A(At(0x1348bf4)));
    assert(Get<U>(expected[53].base.a, 0x22c) == A(At(0x1334028)) && expected[53].base.a[0x234]);
    assert(Get<U>(expected[56].base.a, 0x22c) == A(At(0x133405c)) && expected[56].base.a[0x23c]);
    assert(Get<U>(expected[61].base.a, 0x224) == 0xc);
    for (U i : {66u, 67u}) assert(expected[i].base.a[0x234]);
    for (U i : {69u, 70u}) {
        assert(Get<U>(expected[i].base.a, 0x390) == 6);
        assert(Get<U>(expected[i].base.a, 0x178) == A(provider));
    }
    assert(!expected[73].base.a[0x35c] && Get<U>(expected[74].base.a, 0x2e8) == 1);
    assert(expected[82].base.a[0x2e4] && expected[83].base.a[0x2e4] && !expected[84].base.a[0x2e4]);
    for (U i : {87u, 88u}) {
        assert(Get<U>(expected[i].base.a, 0x22c) == A(At(0x1334028)));
        assert(!Get<U>(expected[i].base.a, 0x390) && Get<U>(expected[i].base.a, 0x108) == 2);
    }
    assert(expected[89].base.a[0x5ee]);
    assert(Get<U>(expected[90].base.a, 0x1b8) == 7 && Get<U>(expected[91].base.a, 0x154) == 1);
    assert(Get<U>(expected[92].base.a, 0x238) == 1 && !expected[93].base.a[0xf0] && !expected[94].base.a[0xf0]);
    assert(Get<U>(expected[99].base.a, 0x3c) == Get<U>(followed.a, 0x2c));
    assert(Get<U>(expected[100].base.a, 0x444) == A(world->slot));
    assert(Get<U>(expected[112].base.a, 0x110) == 0x41 && expected[113].base.a[0x234]);
    assert(expected[114].base.a[0x23c] && Get<U>(expected[114].base.a, 0x110) == 0x41);
    assert(Get<U>(expected[115].base.a, 0x238) == 1 && expected[116].base.a[0x23c]);
    assert(expected[118].base.a[0x2a4] && Get<U>(expected[120].base.a, 0x2e8) == 1);
    assert(!expected[121].base.a[0x35c] && expected[122].base.a[0x61c] == 1);
    assert(Get<float>(expected[124].base.a, 0x368) < 2.f);
    std::vector<LargeActor> one;
    for (U workers : {1u, 3u}) {
        phase = "closed worker arms";
        std::memcpy(actors.data(), initial.data(), sizeof(LargeActor)*count);
        StartPool(workers);
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        Stats words{};
        words.Read();
        if (words[Two+4] != count) {
            for (U j = 0; j < KNTWR_SOLDIER_TAIL_BASE_REASONS; ++j)
                if (const U n = words[KNTWR_SOLDIER_TAIL_REJECT_BASE + 2*j])
                    std::fprintf(stderr, "rejected bucket %u: %u\n", j, n);
            std::abort();
        }
        CheckRejections(words, 0);
        assert(words.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_leaf_uses] >= 4*13);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        for (U i = 0; i < count; ++i)
            CompareBytes(&expected[i], &actors[i], sizeof(LargeActor), phase);
        if (workers == 1) one = actors;
        else assert(!std::memcmp(one.data(), actors.data(), sizeof(LargeActor)*count));
    }
}
void WatcherReleases() {
    constexpr U count = 515;
    std::vector<Actor> actors(count);
    U entries[count+1], subject[0xa0/4]{}, refs[3]{}, holders[2][5]{};
    U overflow[]{A(subject), A(subject)}, radii[24]{};
    float radius[4]{0, 0, 0, 1.5f};
    radii[23] = A(radius);
    DWORD old;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    const U oldKind = Get<U>(world->group.data(), 0x194);
    Put(world->group.data(), 0x194, 0u);
    Put(world->animation.data(), 0x6bc, A(radii));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    struct Path {
        U root[3], model[0xb8/4], manager[0x70c/4], requests[2][0x70/4];
    } path{};
    path.root[2] = A(path.model); Put(path.model, 0xb4, A(path.manager));
    Put(path.manager, 0x708, 2u);
    Put(path.manager, 0x15c, A(path.requests[0])); Put(path.manager, 0x160, A(path.requests[1]));
    Put(path.requests[0], 0x14, A(path.requests[1])); Put(path.requests[1], 0x10, A(path.requests[0]));
    for (auto& request : path.requests) request[1] = A(path.root);
    B manager[0x268]{};
    Put(manager, 0x264, A(entries));
    Put(subject, 0x98, A(refs));
    holders[0][4] = 1; holders[1][4] = 2;
    for (U i = 0; i < count; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a);
        a[0x30] = a[0x35b] = 1; a[0x35d] = (i >> 2) & 1;
        Put(a, 0x2d0, A(a + 0x228)); Put(a, 0x2dc, A(a + 0x228)); Put(a, 0x2e0, A(a + 0x228));
        if (i % 5 >= 3) {
            Put(a, 0x2d4, A(At(0x13472a4))); a[0x31d] = 1;
            Put(a, 0x308, 4u); Put(a, 0x30c, 4u);
            Put(a, 0x2f4, Get<float>(a, 0x48) + 0.5f); Put(a, 0x2fc, Get<float>(a, 0x50));
            if (i % 5 == 3) Put(a, 0x1d8, 0x3eu);
            continue;
        }
        Put(a, 0x2d4, A(At(i % 5 == 0 ? 0x1349250 : i % 5 == 1 ? 0x1349054 : 0x1349298)));
        if (i % 5 == 2) Put(a, 0x1d8, 9u);
        Put(a, 0x2f4, 4u);
        if (i != 1) {
            auto& request = path.requests[i & 1];
            ++request[2]; Put(a, 0x39c, A(request));
        }
        if (i % 4 == 3) { Put(a, 0x3c8, 2u); Put(a, 0x3cc, A(overflow)); }
        Put(a, 0x398, A(holders[i & 1]));
        Put(a, 0x3bc, i % 4 + 1); Put(a, 0x3e0, i % 4 + 1);
        for (U j = 0; j <= i % 4; ++j) Put(a, 0x3ac + 4*j, A(subject));
    }
    entries[count] = entries[1];
    const auto initial = actors;
    phase = "shared watcher releases";
    const auto initialPath = path;
    const auto reset = [&] { path = initialPath; refs[1] = refs[2] = 2000; Put(subject, 0x9c, 4000u); };
    reset();
    Put(manager, 0x260, count);
    ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(manager);
    const auto expected = actors;
    const U first = refs[1], second = refs[2];
    assert(first < 2000 && second < 2000 && Get<U>(subject, 0x9c) == first + second);
    assert(Get<U>(actors[1].a, 0x22c) == A(At(0x1334028)) && !Get<U>(actors[1].a, 0x3bc));
    const auto expectedPath = path;
    assert(!Get<U>(path.manager, 0x708) && !Get<U>(path.manager, 0x15c) && !Get<U>(path.manager, 0x160));
    assert(Get<U>(actors[0].a, 0x22c) == A(At(0x1348920)) && Get<U>(actors[2].a, 0x22c) == A(At(0x1348954)));
    assert(Get<U>(actors[3].a, 0x22c) == A(At(0x1347358)) && actors[3].a[0x234]);
    assert(Get<U>(actors[4].a, 0x22c) == A(At(0x1347270)) && actors[4].a[0x234]);
    for (U workers : {1u, 3u}) for (U duplicate : {0u, 1u}) {
        std::memcpy(actors.data(), initial.data(), count * sizeof(Actor));
        reset();
        Put(manager, 0x260, count + duplicate);
        StartPool(workers);
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        Stats words{};
        words.Read();
        assert(words[Two+4] == count - duplicate);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        assert(first == refs[1] && second == refs[2] && Get<U>(subject, 0x9c) == first + second);
        CompareBytes(&expectedPath, &path, sizeof(Path), phase);
        for (U i = 0; i < count; ++i) CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
    }
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->group.data(), 0x194, oldKind);
    Put(world->animation.data(), 0x6bc, 0u);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
}

void __fastcall MoveNext(B* actor, void*) {
    assert(GetCurrentThreadId() == owner);
    Put(reinterpret_cast<B*>(Get<U>(actor, 4)), 0x48, 14.5f);
}

void LinkedBegins(U n) {
    phase = "linked watcher reissue and rejected route";
    std::vector<Actor> actors(n);
    std::vector<U> entries(n);
    U paths[0x710/4]{}, grid[16]{}, polygons[24]{}, request[0x70/4]{};
    B list[0x268]{};
    Put(list, 0x260, n); Put(list, 0x264, A(entries.data()));
    paths[0] = request[1] = A(world->root.data());
    Put(grid, 0x38, paths[0]); Put(grid, 0x3c, A(polygons));
    DWORD old;
    for (U va : {0x1841bb8u, 0x14d0a6cu}) assert(VirtualProtect(At(va), 32, PAGE_READWRITE, &old));
    nodeTls[0] = 1;
    Put(At(0x1841bb8), 0, U(_tls_index));
    Put(At(0x14d0a7c), 0, 0x80000000u);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->model.data(), 0xb4, A(paths)); Put(world->model.data(), 0xb8, A(grid));
    for (U i = 0; i < n; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a);
        a[0x30] = 1;
        Put(a, 0x44, A(paths)); Put(a, 0x394, paths[0]); Put(a, 0x39c, A(request));
        Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u);
        Put(a, 0x184, 2u);
        Put(a, 0x2cc, A(a)); Put(a, 0x2d0, A(a + 0x228));
        a[0x35d] = i & 1;
        B descriptor[0x2c]{};
        Put(descriptor, 0, 12.25f); Put(descriptor, 4, 4.f); Put(descriptor, 8, 11.f);
        Put(descriptor, 0x14, 0x1234u); Put(descriptor, 0x18, 4u); Put(descriptor, 0x1c, i & 1);
        Put(descriptor, 0x20, 1.f); Put(descriptor, 0x24, 5.f); descriptor[0x28] = (i >> 1) & 1;
        reinterpret_cast<void(__thiscall*)(B*,B*)>(At(0x6533e0))(a, descriptor);
    }
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    const auto initial = actors;
    const auto reset = [&] {
        std::memcpy(actors.data(), initial.data(), sizeof(Actor)*n);
        request[2] = n + 1;
        Put(paths, 0x6e4, 0u); Put(paths, 0x700, 0u);
        ResetFp();
    };
    reset();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    const auto expected = actors;
    assert(request[2] == 1 && Get<U>(paths, 0x700) == n && Get<U>(actors[0].a, 0x390) == 7);
    assert(actors[0].a[0x35c] == 1 && actors[0].a[0x234] == 1);
    for (U workers : {1u, 3u}) for (U flags : {0u, KNTWR_NO_SOLDIER_LINKED_PREFIX}) {
        StartPool(workers);
        volatile LONG depth = 0;
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), flags, 0, A(At(0x553420)), nullptr, &depth, false);
        for (U stage = 0; stage < 3; ++stage) {
            reset();
            if (stage == 1) {
                Put(actors[0].a, 0x2d8, n + 1);
                Put(actors[1].a, 0x2c, n + 2);
            }
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{};
            words.Read();
            const auto* w = words.watcher + KNTWR_SOLDIER_LINKED_BASE + 4*KNTWR_LINKED_COUNT;
            assert(w[2*KNTWR_LINKED_steps] == n && w[2*KNTWR_LINKED_installed] == n);
            assert(w[2*KNTWR_LINKED_repeated] == (stage ? n-1 : 0));
            assert(w[2*KNTWR_LINKED_reissued] == (stage ? 1u : 0u));
            assert(w[2*KNTWR_LINKED_same_watcher] == (stage ? n-2 : 0));
            assert(w[2*KNTWR_LINKED_uses] == (flags ? 0 : n) && w[2*KNTWR_LINKED_fallbacks] == (flags ? n : 0));
            assert(w[2*KNTWR_LINKED_failed] == n && w[2*KNTWR_LINKED_released] == n && !w[2*KNTWR_LINKED_allocated]);
            assert(request[2] == 1 && Get<U>(paths, 0x700) == n && Get<U>(paths, 0x6e4) == n);
            for (U i = stage == 1 ? 2 : 0; i < n; ++i) {
                // 816A05 defines only the low byte of the final options word.
                std::memcpy(actors[i].a + 0x421, expected[i].a + 0x421, 3);
                CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
            }
        }
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    // A preceding opaque call can change a request input after phase A
    // without changing the soldier serial or the watcher's generation.
    U table[]{0, 0, 0, reinterpret_cast<U>(&MoveNext)};
    for (U workers : {1u, 3u}) {
        reset();
        Put(actors[0].a, 0, A(table)); Put(actors[0].a, 4, entries[1]);
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, nullptr, false);
        kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
        Stats words{};
        words.Read();
        const auto* w = words.watcher + KNTWR_SOLDIER_LINKED_BASE;
        assert(w[2*KNTWR_LINKED_uses] == n-2 && w[2*KNTWR_LINKED_fallbacks] == 1);
        assert(actors[1].a[0x35c] && Get<U>(paths, 0x700) == n-1 && request[2] == 2);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    // Native 67A790 lookup, 7FD070 projection and 8022B5 same-cell
    // allocation. A second stock pass reuses the first pass's requests.
    phase = "linked adjusted destination, allocation and reuse";
    U queue[1]{}, dirty{}, hits[4]{}, lookup[32*32*2]{}, ring[24]{}, polygon[48]{}, cell=A(polygon);
    U methods[] = {A(At(0x7ff170))}, coefficient[4]{}, classes[32]{};
    assert(VirtualProtect(At(0x15adb74), 0x2030, PAGE_READWRITE, &old));
    Put(At(0x15adb74), 0, 1u); Put(At(0x15adb78), 0, A(queue));
    Put(At(0x15afb94), 0, 1u); Put(At(0x15afb9c), 0, A(&dirty));
    Put(At(0x15adb88), 0, 0x80000000u); Put(At(0x15afba0), 0, 0x80000000u);
    Put(At(0x14d0a70), 0, 4u); Put(At(0x14d0a78), 0, A(hits));
    Put(grid, 0, A(lookup)); Put(grid, 8, 5u); Put(grid, 12, 32u);
    Put(grid, 0x10, 16u); Put(grid, 0x14, 31u); Put(grid, 0x24, 0.25f);
    Put(polygon, 8, A(ring)); Put(polygon, 12, A(methods)); Put(polygon, 16, 1u);
    Put(ring, 8, A(ring)); Put(polygons, 0x4c, 1u); Put(polygons, 0x50, A(&cell));
    Put(coefficient, 12, 1.75f); Put(classes, 0x5c + Get<U>(world->group.data(), 0x194)*4, A(coefficient));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->animation.data(), 0x6bc, A(classes));
    Put(world->model.data(), 0x7c, 64.f); Put(world->model.data(), 0x80, 64.f);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    using Wrapper = std::array<U, 0x70/4>;
    std::vector<Wrapper> fresh(n), prior(n);
    for (bool reuse : {false, true}) {
        const auto prepare = [&] {
            reset();
            std::memset(paths + 1, 0, sizeof(paths) - 4);
            Put(paths, 0x170, A(fresh.data()));
            for (U i = 0; i < n; ++i) {
                auto* a = actors[i].a;
                a[0x31d] = 1;
                Put(a, 0x5d0, 2.5f);
                fresh[i] = {};
                fresh[i][0] = i + 1 < n ? A(&fresh[i+1]) : 0;
                if (reuse) Put(a, 0x39c, A(&prior[i]));
            }
        };
        prepare();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
        const auto submitted = actors;
        const auto requests = fresh;
        assert(Get<U>(paths, 0x708) == n && Get<U>(paths, reuse ? 0x6f8 : 0x6e8) == n);
        assert(Get<float>(actors[0].a, 0x3f4) != 12.25f && Get<U>(actors[0].a, 0x390) != 7);
        for (U workers : {1u, 3u}) for (U flags : {KNTWR_NO_SOLDIER_REUSE, 0u}) {
            if (!reuse && flags) continue;
            StartPool(workers);
            prepare();
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, flags, A(At(0x553420)), nullptr, nullptr, false);
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{};
            words.Read();
            const auto* w = words.watcher + KNTWR_SOLDIER_LINKED_BASE;
            assert(w[2*KNTWR_LINKED_adjusted] == n && w[2*KNTWR_LINKED_uses] == n);
            assert(w[2*KNTWR_LINKED_succeeded] == n && w[2*KNTWR_LINKED_released] == n);
            assert(w[2*KNTWR_LINKED_allocated] == (reuse ? 0 : n) && w[2*KNTWR_LINKED_reused] == (reuse ? n : 0));
            const auto* commit = words.watcher + KNTWR_SOLDIER_COMMIT_BASE;
            assert(commit[2*KNTWR_COMMIT_reuse_uses] == (reuse && !flags ? n : 0));
            assert(commit[2*KNTWR_COMMIT_reuse_fallbacks] == (reuse && !flags ? 0 : n));
            assert(commit[2*KNTWR_COMMIT_batch_uses] == (reuse && !flags ? n : 0));
            const auto* pathsRow = words.paths + (words.heavy[0] ? 2*KNTWR_PATH_COUNT : 0);
            assert(pathsRow[2*KNTWR_PATH_uses] == (flags ? 0 : n));
            assert(pathsRow[2*(reuse ? KNTWR_PATH_children : KNTWR_PATH_replaced)] == (flags ? 0 : n));
            assert(commit[2*KNTWR_COMMIT_linked_samples] == (flags ? (n+15)/16 : 0));
            if (flags) {
                LARGE_INTEGER hz;
                QueryPerformanceFrequency(&hz);
                const double scale = 1e6 / hz.QuadPart / commit[2*KNTWR_COMMIT_linked_samples];
                std::printf("linked workers=%u reuse=%s samples=%u validation=%.3f transaction=%.3f us\n",
                    workers, flags ? "native" : "prepared", commit[2*KNTWR_COMMIT_linked_samples],
                    scale * commit[2*KNTWR_COMMIT_linked_validate_us],
                    scale * commit[2*KNTWR_COMMIT_linked_transaction_us]);
            }
            assert(Get<U>(paths, 0x15c) == A(&fresh.front()) && Get<U>(paths, 0x160) == A(&fresh.back()));
            assert(Get<U>(paths, 0x708) == n && request[2] == (reuse ? n+1 : 1));
            assert(fresh == requests);
            for (U i = 0; i < n; ++i) {
                // 80DB77 and 816A05 leave padding undefined on stock's
                // stack; the worker path always initializes it.
                for (U pad : {0x16eu, 0x432u, 0x421u}) {
                    const U bytes = pad == 0x421 ? 3 : 2;
                    for (U j = 0; j < bytes; ++j) assert(!actors[i].a[pad + j]);
                    std::memcpy(actors[i].a + pad, submitted[i].a + pad, bytes);
                }
                CompareBytes(&submitted[i], &actors[i], sizeof(Actor), phase);
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        if (!reuse) {
            prior = fresh;
            continue;
        }
        phase = "formation starts and far replacements across boundary cells";
        // Every 2x2 stencil requires containment, with the invalid ID
        // before or after the valid one according to the starting cell.
        for (U j = 3; j < std::size(lookup); j += 4) lookup[j] = 0xffff;
        const auto firstRoot = prior[0];
        const auto startFormation = [&] {
            prepare();
            for (U i = 0; i < n; ++i) {
                auto* a = actors[i].a;
                Put(a,0x22c,A(At(0x133405c)));
                if (i & 1) Put(a,0x39c,0u);
                else {
                    Put(a,0x39c,A(&prior[0]));
                    Put(prior[0].data(),0x3c,100.f);
                }
            }
            prior[0][2] = n + 1;
        };
        startFormation();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
        const auto moved = actors;
        const auto replacements = fresh;
        assert(Get<U>(paths,0x6e8) == n && !Get<U>(paths,0x6f8));
        for (U workers : {1u,3u}) {
            startFormation();
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,nullptr,false);
            kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
            Stats words{}; words.Read();
            const U* top = words.bursts + 4*KNTWR_BURST_COUNT;
            const U* work = top + KNTWR_WORST_COUNT + 2*KNTWR_TAIL_REASON_COUNT;
            assert(top[KNTWR_WORST_admitted] == n && !top[KNTWR_WORST_serial]);
            assert(work[KNTWR_BURST_fresh_uses] == n && work[KNTWR_BURST_prefix_uses] == n);
            assert(work[KNTWR_BURST_boundary_uses] == n);
            assert(work[KNTWR_BURST_units] == 1 && work[KNTWR_BURST_largest_unit] == n);
            assert(fresh == replacements && prior[0][2] == n+1-(n+1)/2);
            for (U i = 0; i < n; ++i) {
                for (U pad : {0x16eu,0x432u,0x421u})
                    std::memcpy(actors[i].a+pad,moved[i].a+pad,pad == 0x421 ? 3 : 2);
                CompareBytes(&moved[i],&actors[i],sizeof(Actor),phase);
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        std::memset(lookup,0,sizeof(lookup));
        prior[0] = firstRoot;
        phase = "13472A4 replaces attacking order through a populated transition row";
        Actor priorTarget{};
        U animDb[12]{}, anim[5]{}, clip[]{0x167,A(world->clip.data()),0};
        std::vector<U> transition(9*0x49*7), clips(0x360*6), slots(0x360);
        std::vector<std::array<U,22>> weights(n);
        U* change = transition.data() + (8*0x49+4)*7;
        change[0]=0x167; change[6]=1;
        clips[0x167*6+5]=1; slots[0x167]=A(clip);
        animDb[11]=A(clips.data()); anim[0]=A(animDb); anim[4]=A(slots.data());
        assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
        const auto route = [&] {
            prepare();
            Put(priorTarget.a,0x474,n);
            Put(world->model.data(),0x50,0x51a3c74du);
            for (U i=0;i<n;++i) {
                auto* a=actors[i].a;
                Put(a,0x2d4,A(At(0x13472a4))); Put(a,0x308,4u); Put(a,0x30c,4u);
                Put(a,0x22c,A(At(0x1333e3c))); Put(a,0x284,A(priorTarget.a));
                weights[i]={};
                Put(a,0x1d8,8u); Put(a,0x21c,A(transition.data())); Put(a,0x218,A(anim));
                Put(a,0x464,11u); Put(a,0x46c,A(weights[i].data()));
                Put(a,0x318,0x3456u); a[0x31a]=i&1; a[0x31b]=(i>>1)&1;
                a[0x31c]=a[0x118]=0; a[0x619]=1;
                Put(a,0x110,1u); Put(a,0x328,0u);
                Put(a,0x39c,A(&prior[0]));
            }
            prior[0][2]=n+1;
        };
        route();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
        const auto routed = actors;
        const auto liveWeights = weights;
        const auto liveRequests = fresh;
        assert(Get<float>(routed[0].a,0x448)==1.f && Get<U>(routed[0].a,0x1d8)==4);
        assert(Get<U>(paths,0x708)==n && Get<U>(paths,0x6f8)==n);
        for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
            route();
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
            kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
            Stats words{}; words.Read();
            assert(words.gates[4*KNTWR_GATE_route_uses]==(flags?0:n));
            assert(words.rows[4]==(flags?0:n) && !Get<U>(priorTarget.a,0x474));
            assert(weights==liveWeights);
            assert(Get<U>(paths,0x708)==n && Get<U>(paths,0x6f8)==n && fresh==liveRequests);
            for (U i=0;i<n;++i) {
                auto* a=actors[i].a;
                for (U pad : {0x16eu,0x432u,0x409u,0x415u,0x421u})
                    std::memcpy(a+pad,routed[i].a+pad,pad==0x415?1:pad==0x409||pad==0x421?3:2);
                CompareBytes(&routed[i],&actors[i],sizeof(Actor),phase);
            }
            assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
        }
        // An already-emitted attack passes LocalNode. The pending move is
        // then classified by its watcher, not as a rejected melee query.
        route();
        for (auto& actor : actors) {
            actor.a[0x29d] = 1;
            Put(actor.a,0x2d4,A(At(0x13493b8)));
        }
        StartPool(1);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
        Stats moveStats{}; moveStats.Read();
        assert(moveStats.rows[4] == n && !moveStats.rows[5]);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
        assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
        prior[0]=firstRoot;
        phase = "route burst: shared root across chunks, retained child in the middle chunk";
        Wrapper root{}, held{};
        // A holder outside the stepping roster keeps the old shared child
        // live. Every slot in chunk 1 must retain root and release held.
        Actor other{};
        Put(other.a,0x39c,A(&held));
        const auto burst = [&] {
            prepare();
            root = held = firstRoot;
            root[2] = n-256+1;
            root[4] = held[5] = 0;
            root[5] = A(&held);
            held[2] = 257;
            held[3] = held[4] = A(&root);
            Put(paths,0x15c,A(&root)); Put(paths,0x160,A(&held)); Put(paths,0x708,2u);
            for (U i=0; i<n; ++i) Put(actors[i].a,0x39c,i/256==1 ? A(&held) : A(&root));
        };
        burst();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
        const auto expectedPaths = std::to_array(paths);
        const auto expectedFresh = fresh;
        const auto expectedRoot = root, expectedHeld = held;
        assert(root[2] == n+1 && held[2] == 1 && held[3] == A(&root) && !root[3]);
        assert(Get<U>(paths,0x708)==n+2 && !Get<U>(paths,0x170));
        for (U workers : {0u,1u,3u,8u}) for (U flags : {KNTWR_NO_SOLDIER_LINKS,0u}) {
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
            const U passes = workers==3 && n>513 ? 24 : 1;
            for (U pass=0; pass<passes; ++pass) {
                burst();
                kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
                assert(std::to_array(paths)==expectedPaths && root==expectedRoot && held==expectedHeld);
                assert(fresh==expectedFresh && Get<U>(other.a,0x39c)==A(&held));
                for (U i=0; i<n; ++i) {
                    assert(Get<U>(actors[i].a,0x39c)==A(&fresh[i]));
                    assert(fresh[i][2]==1 && fresh[i][3]==A(&root));
                }
            }
            Stats stats{}; stats.Read();
            assert(stats.links[flags ? 2 : 0]==passes*n && !stats.links[flags ? 0 : 2]);
            const U* row = stats.paths;
            assert(row[2*KNTWR_PATH_released]+row[2*(KNTWR_PATH_COUNT+KNTWR_PATH_released)]==passes*256);
            if (passes>1) {
                const auto us = [&](U field) { return double(stats.windows[2*field])/passes; };
                std::printf("route burst n=%u workers=%u link_uses=%u link_fallbacks=%u publish=%.2f B=%.2f total=%.2f us\n",
                    n,workers,stats.links[0],stats.links[2],us(KNTWR_WINDOW_publish_us),us(KNTWR_WINDOW_b_us),us(KNTWR_WINDOW_stage_us));
            }
            assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
        }
        phase = "one shared root, alternating children and unlinked first submissions";
        for (U workers : {1u, 3u}) {
            prepare();
            prior[0][2] = (n+1)/2;
            prior[0][4] = prior[0][5] = 0;
            Put(paths, 0x15c, A(&prior[0])); Put(paths, 0x160, A(&prior[0])); Put(paths, 0x708, 1u);
            for (U i = 0; i < n; ++i) Put(actors[i].a, 0x39c, i&1 ? 0u : A(&prior[0]));
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, nullptr, false);
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{}; words.Read();
            const auto* row = words.paths + (words.heavy[0] ? 2*KNTWR_PATH_COUNT : 0);
            assert(row[2*KNTWR_PATH_children] == (n+1)/2 && row[2*KNTWR_PATH_allocated] == n/2);
            assert(prior[0][2] == (n+1)/2 && prior[0][5] == A(&fresh[0]));
            assert(Get<U>(paths, 0x160) == A(&fresh.back()) && Get<U>(paths, 0x708) == n+1);
            for (U i = 0; i < n; ++i) {
                assert(Get<U>(actors[i].a, 0x39c) == A(&fresh[i]));
                assert(fresh[i][3] == (i&1 ? 0u : A(&prior[0])));
                assert(fresh[i][4] == (i ? A(&fresh[i-1]) : A(&prior[0])));
                assert(fresh[i][5] == (i+1 < n ? A(&fresh[i+1]) : 0u));
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        prior[0][2] = 1;
        // A third submission retires direct children, splices their secondary
        // list and immediately reuses each free wrapper on the next occurrence.
        phase = "batch child transfer, secondary list and free list";
        std::vector<Wrapper> children(n);
        const auto resetChildren = [&] {
            prepare();
            children = requests;
            Put(paths, 0x15c, A(&prior.front())); Put(paths, 0x160, A(&children.back()));
            Put(paths, 0x164, A(&children.front())); Put(paths, 0x168, A(&children.back()));
            Put(paths, 0x16c, A(&children[n/2])); Put(paths, 0x708, 2*n);
            for (U i = 0; i < n; ++i) {
                Put(actors[i].a, 0x39c, A(&children[i]));
                prior[i][4] = i ? A(&prior[i-1]) : 0;
                prior[i][5] = i+1 < n ? A(&prior[i+1]) : A(&children[0]);
                children[i][4] = i ? A(&children[i-1]) : A(&prior.back());
                children[i][5] = children[i][7] = i+1 < n ? A(&children[i+1]) : 0;
                children[i][6] = i ? A(&children[i-1]) : 0;
            }
        };
        resetChildren();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
        const auto expectedChildren = children, expectedRoots = prior, expectedFree = fresh;
        const auto expectedManager = std::to_array(paths);
        assert(Get<U>(paths, 0x170) == A(&children.back()) && Get<U>(paths, 0x708) == 2*n);
        for (U workers : {0u, 1u, 3u, 8u}) {
            resetChildren();
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, nullptr, false);
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{};
            words.Read();
            assert(words.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_batch_uses] == n);
            assert(words.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_reissue_workers] == n);
            assert(std::to_array(paths) == expectedManager && prior == expectedRoots);
            assert(children == expectedChildren && fresh == expectedFree);
            for (U i = 0; i < n; ++i)
                assert(Get<U>(actors[i].a, 0x39c) == (i ? A(&children[i-1]) : A(&fresh[0])));
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        phase = "exclusive child reissue without relinking";
        for (U workers : {1u, 3u}) {
            resetChildren();
            Put(paths, 0x164, 0u); Put(paths, 0x168, 0u); Put(paths, 0x16c, 0u);
            for (auto& wrapper : children) {
                wrapper[6] = wrapper[7] = 0;
                Put(&wrapper, 0x3c, 12.f); // distinct previous endpoint in the same cell
            }
            const auto before = std::to_array(paths);
            const auto freeBefore = fresh, rootsBefore = prior;
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, nullptr, false);
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{};
            words.Read();
            const auto* counters = words.watcher + KNTWR_SOLDIER_COMMIT_BASE;
            assert(counters[2*KNTWR_COMMIT_inplace_uses] == n && counters[2*KNTWR_COMMIT_reissue_workers] == n);
            assert(counters[2*KNTWR_COMMIT_reissue_has_gather] == n && !counters[2*KNTWR_COMMIT_reissue_gather]);
            assert(Get<U>(paths, 0x6f8) == n);
            Put(paths, 0x6f8, 0u);
            assert(std::to_array(paths) == before && fresh == freeBefore && prior == rootsBefore);
            for (U i = 0; i < n; ++i) {
                auto* a = actors[i].a;
                assert(Get<U>(a, 0x39c) == A(&children[i]));
                assert(children[i][4] == (i ? A(&children[i-1]) : A(&prior.back())));
                assert(children[i][5] == (i+1 < n ? A(&children[i+1]) : 0));
                CompareBytes(children[i].data()+8, requests[i].data()+8, 0x50, phase);
                Put(a, 0x39c, A(&fresh[i]));
                for (U pad : {0x16eu, 0x432u, 0x421u})
                    std::memcpy(a + pad, submitted[i].a + pad, pad == 0x421 ? 3 : 2);
                CompareBytes(&submitted[i], &actors[i], sizeof(Actor), phase);
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        phase = "stopped reissue ordered retirement";
        for (U workers : {1u, 3u}) {
            resetChildren();
            Put(paths, 0x164, 0u); Put(paths, 0x168, 0u); Put(paths, 0x16c, 0u);
            for (U i = 0; i < n; ++i) {
                children[i][6] = children[i][7] = 0;
                prior[i][2] = 2;
                actors[i].a[0x117] = 1;
                Put(actors[i].a, 0xf8, A(At(0x1454168)));
            }
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, nullptr, false);
            kntwr_soldier_tail::Run(A(list), delta, A(&pool), false);
            Stats words{};
            words.Read();
            assert(words.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_reissue_workers] == n);
            assert(words.watcher[KNTWR_SOLDIER_LINKED_BASE + 2*KNTWR_LINKED_released] == n);
            assert(Get<U>(paths, 0x708) == n && Get<U>(paths, 0x6f8) == n);
            assert(Get<U>(paths, 0x170) == A(&children.back()) && Get<U>(paths, 0x160) == A(&prior.back()));
            for (U i = 0; i < n; ++i) {
                assert(Get<U>(actors[i].a, 0x390) == 6 && !Get<U>(actors[i].a, 0x39c));
                assert(prior[i][2] == 1 && children[i][0] == (i ? A(&children[i-1]) : A(&fresh[0])));
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
    }
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->model.data(), 0xb4, 0u); Put(world->model.data(), 0xb8, 0u);
    Put(world->animation.data(), 0x6bc, 0u);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
}

void __fastcall SlowStock(B* a, void*) {
    assert(GetCurrentThreadId() == owner);
    Sleep(75);
    Put(a, 0, A(At(0x1333714)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00))(a);
}

void HeavySamples() {
    phase = "phase C serial sample attribution";
    constexpr U count = 194;
    std::vector<Actor> actors(count);
    U entries[count], slow[]{0, 0, 0, reinterpret_cast<U>(&SlowStock)};
    const U action[]{2, A(world->clip.data()), 0};
    const U slots[]{0, 0, A(action)}, animations[]{A(world->db), 0, 0, 0, A(slots)};
    B manager[0x268]{};
    Put(manager, 0x260, count); Put(manager, 0x264, A(entries));
    for (U i = 0; i < count; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a); a[0x30] = 1;
        if (i == 1) a[0x30] = 0;
        else if (i == 65) Put(a, 0, A(slow));
        else if (i == 129) {
            a[0x35b] = 1;
            Put(a, 0x2d4, A(At(0x1348ea4))); Put(a, 0x2dc, A(a + 0x228)); Put(a, 0x2e0, A(a + 0x228));
            Put(a, 0x1d8, 0u); Put(a, 0x2f4, 2u); Put(a, 0x218, A(animations));
            Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u);
        } else if (i == 193) {
            a[0x35b] = 1;
            Put(a, 0x2d4, A(At(0x1349054))); Put(a, 0x2dc, A(a + 0x228)); Put(a, 0x2e0, A(actors[0].a + 0x228));
            Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u);
        } else if (i) Put(a, 0x220, 2u);
    }
    StartPool(3);
    kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
    Stats words{};
    words.Read();
    const U* h = words.heavy;
    const U* serial = h + KNTWR_SOLDIER_HEAVY_SERIAL_BASE;
    assert(h[0] == 1 && h[2] == 1 && h[4] == words[Two+12]);
    assert(h[KNTWR_SOLDIER_HEAVY_REJECT_BASE + 2*KNTWR_TAIL_order] == 189);
    const U* foreign = words.watcher + KNTWR_SOLDIER_WATCHER_STRIDE *
        (KNTWR_TAIL_watcher_begin_foreign_call - KNTWR_SOLDIER_HEAVY_REASONS);
    assert(foreign[0] == 1 && foreign[2] == 1 && foreign[4] == 1 && !foreign[8]);
    assert(h[KNTWR_SOLDIER_EXTRA_REJECT_BASE] == 1 && h[KNTWR_SOLDIER_HEAVY_REJECT_BASE + 2*KNTWR_TAIL_watcher_begin_1348ea4] == 1);
    assert(serial[4*KNTWR_TAIL_foreign_entry] == 1 && serial[4*KNTWR_TAIL_watcher_begin_1348ea4] == 1);
    assert(Get<U>(actors[129].a, 0x444) == A(action));
    LARGE_INTEGER hz;
    assert(QueryPerformanceFrequency(&hz) && serial[4*KNTWR_TAIL_foreign_entry+2] > hz.QuadPart/25);
    for (U i = KNTWR_SOLDIER_LIGHT_SERIAL_BASE; i < KNTWR_SOLDIER_HEAVY_WORDS; ++i) assert(!h[i]);
    for (U i = 0; i < count; ++i) assert(Get<U>(actors[i].a, 0x238) == (i != 1));
    kntwr_soldier_tail::Reset();
    words.Read();
    for (U word : words.heavy) assert(!word);
    for (U word : words.watcher) assert(!word);
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
}
// A disallowed owner, a foreign node receiver and a nonlocal frame are all
// valid stock inputs. Cross chunk boundaries to exercise the receipt reduction.
void SplitRejections() {
    constexpr U count = 514;
    std::vector<Actor> actors(count);
    U entries[count];
    B manager[0x268]{}, frame[0x200]{};
    Put(manager, 0x260, count); Put(manager, 0x264, A(entries));
    for (U i = 0; i < count; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a); a[0x30] = 1;
        switch (i % 4) {
        case 0: Put(a, 0x228, A(actors[i+1].a)); break;
        case 1: Put(a, 0x230, A(actors[i-1].a)); break;
        case 2: Put(a, 0x404, A(frame)); break;
        case 3: Put(a, 0x22c, A(At(0x1347270))); Put(a, 0x230, A(actors[i-1].a)); break;
        }
    }
    phase = "split refusal counters";
    StartPool(3);
    kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
    Stats words{};
    words.Read();
    assert(!words[Two+4]);
    const U* r = words.data() + KNTWR_SOLDIER_TAIL_REJECT_BASE;
    assert(r[2*KNTWR_TAIL_driver_owner] == 129 && r[2*KNTWR_TAIL_node_move] == 129);
    assert(r[2*KNTWR_TAIL_driver_frame] == 128 && r[2*KNTWR_TAIL_node_1347270] == 128);
    for (const auto& actor : actors) assert(Get<U>(actor.a, 0x238) == 1);
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
}
constexpr U N = 515;
Actor live[N+1];
B manager[0x268];
U rebased[N+4], observedTable[0x1b4/4], calls[N+1];

void __fastcall ObserveStock(B* a, void*) {
    assert(GetCurrentThreadId() == owner);
    const U id = Get<U>(a, 0x2c) - 1;
    assert(id <= N && ++calls[id] == 1);
    Put(a, 0, A(At(0x1333714)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00))(a);
}

void __fastcall ChangeRoster(void*, void*) {
    assert(GetCurrentThreadId() == owner && ++calls[0] == 1);
    // The first opaque call must see every quiet step finished, and both
    // ends of every conflict untouched. Observe the actual fallback thread.
    for (U i : {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, N}) {
        assert(!Get<U>(live[i].a, 0x238));
        Put(live[i].a, 0, A(observedTable));
    }
    assert(Get<U>(live[300].a, 0x238) == 1 && Get<float>(live[300].timer, 0x20) == 0.375f);
    Put(live[300].timer, 8, 0.0f);
    Put(live[300].a, 0x220, 2u);
    // Replace the backing store, move an already-stepped soldier, append
    // a new soldier and repeat both a stock and a quiet identity.
    std::swap(rebased[2], rebased[300]);
    rebased[N+1] = A(live[N].a);
    rebased[N+2] = A(live[300].a);
    rebased[N+3] = A(live[N].a);
    Put(manager, 0x264, A(rebased)); Put(manager, 0x260, N+4);
}

void LiveChanges() {
    phase = "duplicates, shared and partially overlapping spans, live append";
    U mutator[]{0, 0, 0, reinterpret_cast<U>(&ChangeRoster)};
    std::memcpy(observedTable, At(0x1333714), sizeof(observedTable));
    observedTable[3] = reinterpret_cast<U>(&ObserveStock);
    U entries[N+1];
    B timers[0xa0]{};
    std::vector<Actor> one;
    for (U workers : {1u, 3u}) {
        std::memset(calls, 0, sizeof(calls));
        for (U i = 0; i <= N; ++i) {
            Init(live[i], i);
            live[i].a[0x30] = 1;
            entries[i] = A(live[i].a);
        }
        Put(live[0].a, 0, A(mutator));
        entries[N] = A(live[1].a);
        Put(live[2].timer, 0, A(At(0x132b300)));
        Put(live[2].timer, 8, 0.0f); Put(live[2].timer, 12, 0.0f);
        Put(live[3].a, 0x518, A(live[2].timer));
        // Both verified tables are due. The tails overlap despite disjoint stores.
        for (U i = 4; i <= 6; ++i) {
            B* t = timers + (i-4)*0x30;
            std::memcpy(t, live[i].timer, 0x40);
            if (i == 5) Put(t, 0, A(At(0x132b300)));
            Put(t, 8, 10.0f);
            Put(live[i].a, 0x518, A(t));
        }
        // The tail of a 0x660-byte actor overlaps another actor's timer.
        std::memcpy(live[7].a + 0x630, live[8].timer, 0x40);
        Put(live[8].a, 0x518, A(live[7].a + 0x630));
        std::memcpy(rebased, entries, sizeof(entries));
        Put(manager, 0x260, N+1); Put(manager, 0x264, A(entries));
        StartPool(workers);
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        Stats words{};
        words.Read();
        assert(words[Two+4] == N-9 && calls[0] == 1 && calls[N] == 1);
        CheckRejections(words, 0, 1); // Phase A only: spans and appends are not guard refusals.
        for (U i = 1; i <= 8; ++i) assert(calls[i] == 1);
        for (U i = 1; i <= N; ++i) assert(Get<U>(live[i].a, 0x238) == 1);
        assert(Get<float>(live[300].timer, 8) == 0.0f);
        assert(Get<float>(live[2].timer, 8) > 10.0f && Get<float>(live[2].timer, 12) > 10.0f);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        if (workers == 1) one.assign(live, live + N+1);
        else assert(!std::memcmp(one.data(), live, sizeof(live)));
    }
}

void SpanChanges() {
    phase = "cached spans: subset, new slots, alias and partial overlap";
    constexpr U n = 258;
    std::vector<Actor> actors(n);
    U entries[n];
    for (U i = 0; i < n; ++i) entries[i] = A(actors[i].a);
    Put(manager, 0x260, n); Put(manager, 0x264, A(entries));
    volatile LONG depth = 0;
    std::vector<Actor> expected;
    for (U workers : {1u, 3u}) for (U flags : {KNTWR_NO_SOLDIER_SPAN_CACHE, 0u}) {
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), flags, 0, A(At(0x553420)), nullptr, &depth, false);
        for (U stage = 0; stage < 6; ++stage) {
            for (U i = 0; i < n; ++i) {
                Init(actors[i], i);
                actors[i].a[0x30] = 1;
            }
            if (!stage) actors[n-1].a[0x30] = 0;
            if (stage == 1) actors[2].a[0x30] = 0;
            if (stage == 3) Put(actors[n-1].a, 0x518, A(actors[0].timer));
            if (stage == 5) {
                std::memcpy(actors[0].a + 0x630, actors[n-1].timer, 0x40);
                Put(actors[n-1].a, 0x518, A(actors[0].a + 0x630));
            }
            kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
            if (workers == 1 && flags) expected.insert(expected.end(), actors.begin(), actors.end());
            else assert(!std::memcmp(expected.data() + stage*n, actors.data(), n*sizeof(Actor)));
        }
        Stats stats{};
        stats.Read();
        const U* worker = stats.watcher + KNTWR_SOLDIER_WORKER_BASE;
        assert(stats[Two+4] == n*6 - 6);
        assert(worker[4] == (flags ? 0u : 2u) && worker[6] == (flags ? 6u : 4u));
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
}

constexpr U DrawCount = 521;
struct DrawingActor { Actor actor; U weights[32]; };
DrawingActor drawing[DrawCount];
const DrawingActor* pristine;
bool appendDraws;

void __fastcall BeforeDrawFallback(void*, void*) {
    assert(GetCurrentThreadId() == owner && seedWrites == 1);
    assert(Get<U>(world->model.data(), 0x50) == 0xe23473c0);
    // Includes the timer, latch and distribution backing, not just the elapsed word.
    if (appendDraws) assert(!std::memcmp(drawing, pristine, 2 * sizeof(DrawingActor)));
    else {
        assert(Get<U>(drawing[0].actor.a, 0x1d8) == 1 && drawing[0].weights[0] == 0xd2);
        assert(Get<U>(drawing[1].actor.a, 0x444) == world->slots[2]);
    }
    assert(Get<U>(drawing[2].actor.a, 0x238) == 1);
    if (appendDraws) Put(manager, 0x260, DrawCount + 1);
    else assert(Get<U>(drawing[DrawCount-1].actor.a, 0x238) == 1);
}

void Draws() {
    constexpr U seed = 0x76432501;
    DWORD old;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->group.data(), 0x194, 0u);
    U slotA[]{2, A(world->clip.data()), 0}, slotB[]{3, A(world->clip.data()), 0};
    U transitions[7*4]{};
    transitions[7] = 2; transitions[9] = 3; transitions[13] = 2; // old 0 -> new 1
    std::vector<U> rows(0x360 * 6);
    rows[0xd0 * 6 + 5] = 1; // 664B40 offers order 1
    rows[0xd2 * 6 + 5] = 1; // 663346 rebuilds into the actor's own backing
    Put(world->db, 0x2c, A(rows.data()));
    world->slots[2] = A(slotA); world->slots[3] = A(slotB);
    // Independent SplitMix64 vectors for tick 100. Include a hidden transition
    // draw, weighted selection, empty weighted table, zero retention and +378.
    constexpr U serials[]{10, 299, 52, 2, 534};
    constexpr U starts[]{0xdf5b2543, 0xfe87a270, 0xf1bdceb3, 0xe15e2d7a, 0x8c47da4e};
    for (U i = 0; i < DrawCount; ++i) {
        auto& item = drawing[i];
        Init(item.actor, i);
        auto* a = item.actor.a;
        a[0x30] = a[0x250] = 1;
        Put(a, 0x2c, i < std::size(serials) ? serials[i] : 10000u + i);
        Put(a, 0x22c, A(At(0x133405c))); Put(a, 0x240, A(world->root.data()));
        Put(a, 0x24c, i == 2 ? 4u : 0x49u); Put(a, 0x390, 0u);
        Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u); Put(a, 0x45c, A(world->root.data()));
        Put(a, 0x21c, A(transitions)); Put(a, 0x464, 16u); Put(a, 0x46c, A(item.weights));
        if (i == 0 || i == 3) { a[0x250] = 0; Put(a, 0x1d8, 0u); }
        if (i == 1) {
            Put(a, 0x468, 2u); Put(a, 0x470, 2.f);
            Put(item.weights, 0, 2u); Put(item.weights, 4, 1.f);
            Put(item.weights, 8, 3u); Put(item.weights, 12, 2.f);
        }
        if (i == 4) { a[0x378] = 1; Put(a, 0x1d8, 7u); }
        if (i == 5) a[0x23c] = 0; // begin: unlinked, no subjects or request
    }
    const std::vector<DrawingActor> initial(drawing, drawing + DrawCount);
    pristine = initial.data();
    phase = "native private reference";
    ResetFp();
    for (U i = 0; i < DrawCount; ++i) {
        // Filler entries use the ordinary 49h latched no-op decision.
        Put(world->model.data(), 0x50, i < std::size(starts) ? starts[i] : starts[3]);
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00))(drawing[i].actor.a);
    }
    assert(Get<U>(drawing[0].actor.a, 0x1d8) == 1 && Get<U>(drawing[0].actor.a, 0x444) == A(slotB));
    assert(Get<U>(drawing[0].actor.a, 0x468) == 1 && drawing[0].weights[0] == 0xd2);
    assert(Get<U>(drawing[1].actor.a, 0x444) == A(slotA));
    assert(drawing[5].actor.a[0x23c] && Get<U>(drawing[5].actor.a, 0x108) == 2);
    assert(!Get<U>(drawing[2].actor.a, 0x444) && drawing[3].actor.a[0x250]);
    const std::vector<DrawingActor> expected(drawing, drawing + DrawCount);
    U observer[]{0, 0, 0, reinterpret_cast<U>(&BeforeDrawFallback)};
    Actor probe{}; Put(probe.a, 0, A(observer)); probe.a[0x30] = 1;
    U entries[DrawCount+1]{A(probe.a)};
    Put(manager, 0x264, A(entries));
    for (U workers : {1u, 3u}) for (U mode : {0u, 1u, 2u}) {
        phase = "private draws, reorder and forced live fallback";
        std::memcpy(drawing, initial.data(), sizeof(drawing));
        for (U i = 0; i < DrawCount; ++i) entries[i+1] = A(drawing[(i+2)%DrawCount].actor.a);
        if (mode == 1) std::reverse(entries+1, entries+DrawCount+1);
        appendDraws = mode == 2;
        Put(manager, 0x260, appendDraws ? 2u : DrawCount + 1);
        assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
        Put(world->model.data(), 0x50, seed);
        assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
        StartPool(workers);
        seedWrites = 0;
        kntwr_soldier_tail::Run(A(manager), delta, A(&pool), false);
        assert(seedWrites == 1 && Get<U>(world->model.data(), 0x50) == 0xe23473c0);
        Stats words{};
        words.Read();
        assert(words[Two+4] == (appendDraws ? 1u : DrawCount));
        assert(!words[KNTWR_SOLDIER_TAIL_REJECT_BASE + 2*KNTWR_TAIL_idle_rng]);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        for (U i = 0; i < DrawCount; ++i)
            CompareBytes(&expected[i], &drawing[i], sizeof(DrawingActor), phase);
    }
}

void Secondary() {
    phase = "simultaneous watcher completion releases shared paths into idle";
    U entries[DrawCount], request[0x70/4]{}, list[0x268/4]{};
    U table[7*0x49*5]{}, seed=0x76432501;
    Put(list,0x260,DrawCount); Put(list,0x264,A(entries));
    request[1]=A(world->root.data());
    DWORD old;
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    std::vector<U> rows(0x360*6);
    Put(world->db,0x2c,A(rows.data()));
    for (U i=0;i<DrawCount;++i) {
        auto& man=drawing[i];
        Init(man.actor,i);
        auto* a=man.actor.a;
        entries[i]=A(a);
        a[0x30]=a[0x619]=1;
        Put(a,0x3bc,0u); Put(a,0x3e0,0u);
        if (!(i&1)) Put(a,0x39c,A(request));
        Put(a,0x45c,A(world->root.data())); Put(a,0x21c,A(table));
        Put(a,0x464,16u); Put(a,0x46c,A(man.weights));
    }
    const std::vector<DrawingActor> initial(drawing,drawing+DrawCount);
    const auto prepare = [&] {
        request[2]=DrawCount;
        std::memcpy(drawing,initial.data(),sizeof drawing);
        Put(world->model.data(),0x50,seed);
        ResetFp();
    };
    prepare();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    const std::vector<DrawingActor> expected(drawing,drawing+DrawCount);
    assert(request[2]==DrawCount/2 && Get<U>(drawing[0].actor.a,0x22c)==A(At(0x133405c)));
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        prepare();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(request[2]==DrawCount/2 && stats.gates[4*KNTWR_GATE_secondary_uses]==(flags?0:DrawCount));
        for (U i=0;i<DrawCount;++i) {
            Put(drawing[i].actor.a,0x248,Get<U>(expected[i].actor.a,0x248));
            CompareBytes(&expected[i],&drawing[i],sizeof(DrawingActor),phase);
        }
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
}
void __fastcall FinishCombatInit(void*, void*) {
    // Earlier native row completes a static which was cold at stage entry.
    Put(At(0x14def78),0,0x80000000u);
}
B* victim;
void __fastcall KillTarget(void*, void*) {
    assert(GetCurrentThreadId() == owner && victim[0xec] == 1);
    victim[0xec] = 0;
}

// Timings are observations only. Reset the same mapped input between
// passes, and exclude thread startup and the input copy from each sample.
template<class Prepare>
void TimeClass(const char* name, U manager, U n, volatile LONG* depth, Prepare prepare) {
    for (U flags : {KNTWR_NO_SOLDIER_COMPACT, 0u}) {
        StartPool(3);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,depth,true);
        constexpr U passes = 16;
        for (U k = 0; k < passes; ++k) {
            prepare();
            kntwr_soldier_tail::Run(manager,delta,A(&pool),false);
        }
        Stats stats{}; stats.Read();
        const auto us = [&](U field) { return double(stats.windows[2*field]) / (n*passes); };
        std::printf("%s compact=%u per actor us: A=%.3f B=%.3f C=%.3f total=%.3f\n",name,!flags,
            us(KNTWR_WINDOW_a_us),us(KNTWR_WINDOW_b_us),us(KNTWR_WINDOW_c_us),us(KNTWR_WINDOW_stage_us));
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
}
void FireVolley() {
    phase = "fire watcher blocked by a friendly soldier";
    DWORD old;
    for (const U va : {0x1307178u,0x1841bb8u,0x14deca0u})
        assert(VirtualProtect(At(va),64,PAGE_READWRITE,&old));
    assert(VirtualProtect(At(0x14d0a80),0xc0b0,PAGE_READWRITE,&old));
    assert(VirtualProtect(At(0x15afe84),0xc0d0,PAGE_READWRITE,&old));
    Put(At(0x1307178),0,reinterpret_cast<U>(&GetCurrentThreadId));
    Put(At(0x1841bb8),0,U(_tls_index));
    nodeTls[0] = 1;
    for (U va : {0x14decb0u,0x14d4aa8u,0x14d8ad8u,0x14dcb08u,0x14dcb2cu,
                 0x15afeb8u,0x15b3ee8u,0x15b7f18u,0x15bbf48u,0x15afe94u})
        Put(At(va),0,0x80000000u);
    U bitmap[8]{}, raster[256]{}, hits[7*8]{};
    Put(At(0x14d0a80),0x2008,8u); Put(At(0x14d0a80),0x2010,A(bitmap));
    Put(At(0x14dcb0c),4,128u); Put(At(0x14dcb0c),12,A(raster));
    Put(At(0x14deca0),4,8u); Put(At(0x14deca0),12,A(hits));
    Actor blocker{};
    Init(blocker,1);
    blocker.a[0x30] = 1;
    Put(blocker.a,0x34,8u); Put(blocker.a,0x48,10.f); Put(blocker.a,0x50,18.f);
    Put(blocker.a,0x4c,0.f); Put(blocker.a,0x54,12.f); Put(blocker.a,0x58,1.f);
    Actor moved = blocker;
    Put(moved.a,0x48,27.f);
    U stale[]{8,18,0,A(moved.a),0,0};
    U entry[]{8,17,0,A(blocker.a),0,0}, grid[16]{}, cells[256]{};
    for (auto& v : cells) v = A(entry);
    U staticRoot[9]{}, spatial[20]{}, service[0x2a00/4]{};
    spatial[0] = A(world->root.data());
    spatial[0x24/4] = A(spatial);
    spatial[0x1c/4] = A(staticRoot);
    for (U k = 1; k <= 6; ++k) Put(staticRoot,4*k,100.f);
    Put(grid,0,A(cells)); Put(grid,8,4u); Put(grid,12,16u); Put(grid,0x14,15u);
    Put(grid,0x20,2.f); Put(grid,0x24,.5f);
    Put(grid,0x30,32.f); Put(grid,0x34,32.f); Put(grid,0x38,A(world->root.data()));
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    Put(world->root.data(),4,U(owner));
    Put(world->model.data(),0xa4,A(grid)); Put(world->model.data(),0xbc,A(spatial));
    std::memcpy(service,world->manager.data(),world->manager.size());
    service[0] = A(world->root.data());
    Put(world->model.data(),0xb0,A(service));
    for (U k : {0x7cu,0x80u,0x84u}) Put(world->clip.data(),k,0u);
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    constexpr U n = 1025;
    std::vector<Actor> actors(n);
    U entries[n], list[0x268/4]{};
    Put(list,0x260,n); Put(list,0x264,A(entries));
    for (U i = 0; i < n; ++i) {
        Init(actors[i],i);
        auto* a = actors[i].a;
        entries[i] = A(a);
        a[0x30] = 1;
        Put(a,0x390,0u); Put(a,0x3bc,0u); Put(a,0x3e0,0u);
        Put(a,0x1d8,8u); Put(a,0x48,10.f); Put<W16>(a,0x64,0);
        if (i&2) Put(a,0,A(At(0x132b7d8)));
        Put(a,0x2cc,A(a)); Put(a,0x2d0,A(a+0x228));
        Put(a,0x2d4,A(At(0x1348640))); Put(a,0x2d8,i+1); Put(a,0x2dc,A(a+0x2cc));
        Put(a,0x2e0,A(a+0x228)); Put(a,0x2ec,A(world->root.data()));
        Put(a,0x2f8,10.f); Put(a,0x2fc,4.5f); Put(a,0x300,26.f);
        Put(a,0x314,2u);
        a[0x35b] = a[0x619] = a[0x117] = 1;
    }
    const auto initial = actors;
    ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    assert(Get<U>(actors[0].a,0x494) == A(entry));
    auto cached = initial;
    // Same endpoints with a retained or moved blocker; changed endpoints
    // that still intersect the old capsule or need a full fresh ray.
    for (U i = 0; i < n; ++i) {
        auto* a = cached[i].a;
        if (!(i % 5)) continue;
        std::memcpy(a+0x47c,actors[i].a+0x47c,0x38);
        if (i % 5 >= 3) Put(a,0x47c,35.f);
        if (!(i % 5 & 1)) Put(a,0x494,A(stale));
        if (i % 5 == 3) Put(a,0x4a8,-2.f);
    }
    std::memcpy(actors.data(),cached.data(),n*sizeof(Actor));
    ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    const auto expected = actors;
    for (auto& actor : actors) assert(Get<U>(actor.a,0x494) == A(entry));
    for (U workers : {1u,3u}) for (U legacy : {0u,1u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        std::memcpy(actors.data(),cached.data(),n*sizeof(Actor));
        StartPool(workers);
        pool.no_rejoin = legacy;
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        const auto* top = stats.bursts + 4*KNTWR_BURST_COUNT;
        const auto* detail = top + KNTWR_WORST_COUNT + 2*KNTWR_TAIL_REASON_COUNT;
        assert(detail[KNTWR_BURST_fire_uses] == (flags ? 0 : n));
        assert(detail[KNTWR_BURST_fire_fallbacks] == (flags ? n : 0));
        constexpr U perKind = n/5;
        assert(detail[KNTWR_BURST_fire_cached] == (flags ? 0u : 4*perKind));
        assert(detail[KNTWR_BURST_fire_candidates] == (flags ? 0u : 3*perKind));
        assert(stats.windows[2*KNTWR_WINDOW_cache_retained] == (flags ? 0u : perKind));
        assert(stats.windows[2*KNTWR_WINDOW_cache_refreshed] == (flags ? 0u : perKind));
        assert(stats.windows[2*KNTWR_WINDOW_cache_stale] == (flags ? 0u : 2*perKind));
        // Four full chunks keep eight rays each; the odd tail keeps one.
        assert(stats.windows[2*KNTWR_WINDOW_rays_split] == (flags ? 0u : 3*perKind-4*8-1));
        assert(top[KNTWR_WORST_fire] == n && top[KNTWR_WORST_COUNT+2*KNTWR_TAIL_watcher_begin] == n);
        assert(!Get<U>(At(0x14deca0),8));
        for (U i = 0; i < n; ++i) CompareBytes(&expected[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    phase = "continuing and releasing a blocked shot";
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    const U seed=Get<U>(world->model.data(),0x50);
    const auto active = [&] {
        ResetFp();
        Put(world->model.data(),0x50,seed);
        std::memcpy(actors.data(),expected.data(),n*sizeof(Actor));
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            assert(Get<U>(a,0x22c)==A(At(0x13487b8)) && Get<U>(a,0x24c)==A(At(0x14542ec)));
            if (!(i%3)) Put(a,0x494,0u);
            if (i&1) {
                Put(a,0x24c,A(At(i&2 ? 0x1454304 : 0x14542f0)));
                a[0x117]=1;
            } else if (!(i%4)) {
                Put(a,0x24c,A(At((i&4) ? 0x1454300 : 0x14542fc)));
                a[0x2a4]=1;
                Put(a,0x2a0,-1.f);
                Put(actors[i].timer,0x20,-1.f); // draw, never misfire
            }
        }
    };
    active();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    const auto continued=actors;
    const U drawn=Get<U>(world->model.data(),0x50);
    assert(drawn!=seed && continued[0].a[0x2ac] && continued[0].a[0x298]);
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        active();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.ordered[4*KNTWR_ORDERED_active_uses]==(flags ? 0 : n));
        assert(stats.recovery[2]==(flags ? 0 : n/4+1) && stats.recovery[3]==(flags ? n/4+1 : 0));
        // Walk reserves one LCG step before the ordered native release draws.
        assert(Get<U>(world->model.data(),0x50)==kntwr_move_guard::NextSeed(drawn) && !Get<U>(At(0x14deca0),8));
        for (U i=0;i<n;++i) CompareBytes(&continued[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    Put(world->model.data(),0x50,seed);
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    phase = "formation submits a clear or obstructed order";
    constexpr U formations = 257;
    std::vector<LargeActor> groups(formations);
    U rows[]{0x20,0x14,0, 0x10000,0x10,0, 0x20000,0x12,0, 0x40,0x14,0}, table[]{A(rows),4};
    U members[formations+1], army[0x268/4]{};
    Actor infantry{};
    Init(infantry,formations);
    infantry.a[0x30]=1;
    members[formations]=A(infantry.a);
    Put(army,0x260,formations+1); Put(army,0x264,A(members));
    for (U i=0;i<formations;++i) {
        Init(groups[i].base,i);
        // Offsets +700..73F hold the group's mount and frame, not a timer.
        std::memset(groups[i].base.timer,0,sizeof groups[i].base.timer);
        auto* a=groups[i].base.a;
        members[i]=A(a);
        Put(a,0,A(At(0x13394c0))); Put(a,0x518,0u);
        a[0x30]=a[0xb4]=a[0x6ac]=1;
        Put(a,0x48,10.f); Put(a,0x6b0,10.f); Put(a,0x6b4,4.5f); Put(a,0x6b8,26.f);
        Put(a,0x6dc,A(table)); Put(a,0x6e0,0x20u); Put(a,0x6e4,0x20u);
        Put<W16>(a,0x64,0); // 6CFED0: already facing the target, then the actual ray
        Put(a,0x6e8,0x30060u); Put(a,0x6ec,0x30060u); Put(a,0x6f0,0x30000u);
        if (i&1) Put(a,0x44,1u);
        else Put(a,0x1f0,0u);
    }
    const auto orders = groups;
    ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(army);
    const auto submitted = groups;
    assert(Get<U>(groups[0].base.a,0x494)==A(entry) && Get<U>(groups[0].base.a,0x6ec)==0x30040);
    assert(!Get<U>(groups[1].base.a,0x494) && Get<U>(groups[1].base.a,0x6e0)==0x30060);
    // Only the blocked half must reissue the turn + firing row on tick two.
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(army);
    const auto retained = groups;
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        Init(infantry,formations);
        infantry.a[0x30]=1;
        std::memcpy(groups.data(),orders.data(),formations*sizeof(LargeActor));
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(army),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.ordered[4*KNTWR_ORDERED_formation_uses]==(flags ? 0 : formations));
        assert(stats.gates[4*KNTWR_GATE_formation_turn]==(flags ? 0 : formations));
        for (U i=0;i<formations;++i) CompareBytes(&submitted[i],&groups[i],sizeof(LargeActor),phase);
        kntwr_soldier_tail::Run(A(army),delta,A(&pool),false);
        Stats again{}; again.Read();
        assert(again.ordered[4*KNTWR_ORDERED_formation_uses]==stats.ordered[4*KNTWR_ORDERED_formation_uses]+(flags ? 0 : (formations+1)/2));
        assert(again.ordered[4*KNTWR_ORDERED_formation_fallbacks]==stats.ordered[4*KNTWR_ORDERED_formation_fallbacks]+(flags ? (formations+1)/2 : 0));
        assert(again.gates[4*KNTWR_GATE_formation_cached]==(flags ? (formations+1)/2 : 0));
        assert(again.gates[4*KNTWR_GATE_formation_done]==formations/2);
        for (U i=0;i<formations;++i) CompareBytes(&retained[i],&groups[i],sizeof(LargeActor),"retained formation order");
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    phase = "fire watcher delay and turn before ray";
    const auto prepare = [&] {
        std::memcpy(actors.data(),initial.data(),n*sizeof(Actor));
        ResetFp();
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            Put(a,0xf8,A(At(0x1454198))); // stopped; 806520 clears +117 on turn
            if (i&1) Put(a,0x31c,10.f);
            else Put<W16>(a,0x64,0x4000);
        }
    };
    prepare();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(list);
    auto turned = actors;
    for (U i=0;i<n;i+=2) Put<W16>(turned[i].a,0x16e,0); // 8062AC only initializes the low half
    for (U workers : {1u,3u}) {
        prepare();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,nullptr,false);
        kntwr_soldier_tail::Run(A(list),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.windows[2*KNTWR_WINDOW_fire_turns]==(n+1)/2 && stats.windows[2*KNTWR_WINDOW_fire_waits]==n/2);
        assert(stats.windows[2*KNTWR_WINDOW_fire_uses]==n && !stats.windows[2*KNTWR_WINDOW_rays_split]);
        for (U i=0;i<n;++i) CompareBytes(&turned[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    TimeClass("fire delay/turn",A(list),n,nullptr,prepare);
}
void Combat() {
    phase = "combat node";
    DWORD old;
    for (U va : {0x1841bb8u,0x14def78u,0x14dec74u,0x14dcc60u,0x14ddc60u,0x14525a4u,0x14d0840u,0x1333e44u})
        assert(VirtualProtect(At(va), 128, PAGE_READWRITE, &old));
    nodeTls[0] = 1;
    Put(At(0x1841bb8), 0, U(_tls_index));
    for (U va : {0x14def78u,0x14def7cu,0x14dec74u,0x14dec9cu}) Put(At(va), 0, 0x80000000u);
    Put<W16>(At(0x14d0840), 0, 0x8000);
    U neighbors[16]{}, expanded[4]{}, touched[16]{}, coords[128]{};
    Put(At(0x14525a4), 8, 16u); Put(At(0x14525a4), 16, A(neighbors));
    Put(At(0x14525b8), 8, 4u); Put(At(0x14525b8), 16, A(expanded));
    Put(At(0x14dec64), 4, 16u); Put(At(0x14dec64), 12, A(touched));
    Put(At(0x14dec8c), 4, 64u); Put(At(0x14dec8c), 12, A(coords));
    Actor targets[5]{};
    U links[5][6]{}, cells[256]{}, grid[16]{}, path[20]{};
    path[16] = A(path);
    for (U i = 0; i < 5; ++i) {
        Init(targets[i], 0x200+i);
        B* c = targets[i].a;
        c[0xb4] = 1;
        Put(c, 0x34, 3u); Put(c, 0x44, U(i != 0)); Put(c, 0x1f0, 0u);
        Put(c, 0x48, i == 1 || i == 2 ? 11.f : 12.f); Put(c, 0x54, 3.f); Put(c, 0x504, A(path));
        Put(links[i], 0, 8u); Put(links[i], 4, i+1); Put(links[i], 12, A(c));
        if (i < 4) Put(links[i], 20, A(links[i+1]));
    }
    for (auto& cell : cells) cell = A(links);
    Put(grid, 0, A(cells)); Put(grid, 8, 4u); Put(grid, 0x14, 15u);
    Put(grid, 0x20, 2.f); Put(grid, 0x24, .5f);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->model.data(), 0xa4, A(grid));
    const U getter = A(At(0x57e910));
    Put(world->group.data(), 0x10, A(&getter));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    constexpr U n = 1025, chunks = (n + 255) / 256;
    struct TrackerImage { B owner[0x2800]; W16 dirty[n+1]; U pairs[3]; };
    TrackerImage trackers[2]{};
    Put(targets[0].a, 0x1f0, A(world->group.data()));
    Put(targets[0].a, 0x48, 10.5f); Put(targets[0].a, 0x58, .3f);
    Put(targets[1].a, 0x1f0, A(world->group.data()));
    Put(targets[3].a, 0x388, A(trackers[1].owner));
    Put(targets[4].a, 0x388, A(trackers[1].owner));
    std::vector<Actor> actors(n);
    U entries[n]{};
    for (U i = 0; i < n; ++i) {
        Init(actors[i], i);
        B* a = actors[i].a;
        a[0x30] = a[0xb4] = a[0x4b4] = a[0x2c4] = a[0x29c] = 1;
        Put(a, 0x34, 3u); Put(a, 0x48, 10.f); Put(a, 0x54, 3.f); Put(a, 0x504, A(path));
        Put(a, 0x22c, A(At(0x1333e3c))); Put(a, 0x230, A(a)); Put(a, 0x240, A(world->root.data()));
        Put(a, 0x248, 1u); Put(a, 0x178, 1u); Put(a, 0x390, 0u);
        Put(a, 0x388, A(trackers[0].owner));
        if (i & 1) {
            // Returning to a known target exercises the friendly-lane loop.
            Put(a, 0x298, A(targets[1].a)); a[0x294] = 1;
            Put(a, 0x28c, 11.f); Put(a, 0x290, Get<float>(a, 0x50));
        }
        entries[i] = A(a);
    }
    B combatManager[0x268]{};
    Put(combatManager, 0x260, n); Put(combatManager, 0x264, A(entries));
    const auto initial = actors;
    const auto reset = [&] {
        std::memcpy(actors.data(), initial.data(), n*sizeof(Actor));
        for (auto& t : targets) { Put(t.a, 0x474, 0u); t.a[0x5ec] = 0; }
        for (auto& t : trackers) {
            std::memset(&t, 0, sizeof(t));
            B* tr = t.owner + 0x74c;
            Put(tr, 4, 1u); Put(tr, 12, A(t.pairs));
            Put(tr, 0x2028, n+1); Put(tr, 0x2030, A(t.dirty));
        }
        // Nonempty scratch on first occurrence must take the original body.
        expanded[0] = A(targets[4].a);
        Put(At(0x14525c4), 0, 1u);
        ResetFp();
    };
    reset();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto expected = actors;
    assert(Get<U>(targets[1].a, 0x474) == n && Get<U>(actors[0].a, 0x284) == A(targets[1].a));
    const auto expectedTrackers = std::array{trackers[0], trackers[1]};
    assert(Get<U>(trackers[0].owner, 0x74c + 0x202c) == 2 && trackers[0].pairs[1] == 1 && trackers[1].pairs[1] == n);
    Put(At(0x1333e44), 0, reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    volatile LONG depth = 0;
    kntwr_query_identity::SetManager(combatManager);
    for (U workers : {1u, 3u}) for (U flags : {0u, KNTWR_NO_SOLDIER_SEARCH_WORKERS, KNTWR_SOLDIER_NODE_PHASES, KNTWR_SOLDIER_NODE_PHASES | KNTWR_NO_SOLDIER_NODE}) {
        reset(); StartPool(workers);
        // Real full-serial domain: the first enemy and the friendly share
        // their low word. Stock with distinct IDs above is the reference.
        const bool high = flags == KNTWR_SOLDIER_NODE_PHASES;
        Put(combatManager, 0x1f0, high ? 120000u : 10u);
        links[1][1] = high ? 0x10001u : 2u;
        if (high) Put(At(0x14525c4), 0, 0u);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), flags, 0, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        U words[KNTWR_SOLDIER_NODE_WORDS]{};
        kntwr_soldier_tail::NodeSnapshot(words);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        const bool off = flags & KNTWR_NO_SOLDIER_NODE;
        assert(depth == 0 && !Get<U>(At(0x14dec64), 8) && !Get<U>(At(0x14dec8c), 8));
        assert(words[0] == (off ? 0 : high ? n : n-1) && words[2] == (off ? n : high ? 0 : 1));
        Stats stats{};
        stats.Read();
        const U* worker = stats.watcher + KNTWR_SOLDIER_WORKER_BASE;
        assert(worker[0] == (off || flags == KNTWR_NO_SOLDIER_SEARCH_WORKERS ? 0 : high ? n : n-1));
        assert(worker[0] + worker[2] == n);
        const auto* commit = stats.watcher + KNTWR_SOLDIER_COMMIT_BASE;
        assert(commit[2*KNTWR_COMMIT_approach_uses] == worker[0]);
        assert(commit[2*KNTWR_COMMIT_lane_uses] == (worker[0] ? n/2 : 0));
        assert(commit[2*KNTWR_COMMIT_class_samples] == (n+15)/16);
        uint64_t parts = 0;
        for (U part = KNTWR_COMMIT_class_validate_us; part <= KNTWR_COMMIT_class_other_us; ++part)
            parts += commit[2*part] + (uint64_t(commit[2*part+1]) << 32);
        assert(parts == commit[2*KNTWR_COMMIT_class_us] + (uint64_t(commit[2*KNTWR_COMMIT_class_us+1]) << 32));
        assert(commit[2*KNTWR_COMMIT_contact_calls] + commit[2*KNTWR_COMMIT_contact_skips] == worker[0] * 10);
        if (worker[0]) {
            const U* batch = stats.batch + (stats.heavy[0] ? 2*KNTWR_BATCH_COUNT : 0);
            assert(batch[2*KNTWR_BATCH_folded] == (n-chunks-!high)*2);
            assert(batch[2*KNTWR_BATCH_fallbacks] == !high);
            assert(commit[2*KNTWR_COMMIT_contact_hits] > worker[0]);
            assert(commit[2*KNTWR_COMMIT_contact_misses] >= worker[0]);
        }
        if (!flags) {
            LARGE_INTEGER hz;
            QueryPerformanceFrequency(&hz);
            const double scale = 1e6 / hz.QuadPart / commit[2*KNTWR_COMMIT_step_samples];
            std::printf("melee workers=%u samples=%u before=%.3f after=%.3f us contacts=%u skipped=%u\n",
                workers, commit[2*KNTWR_COMMIT_step_samples], scale * commit[2*KNTWR_COMMIT_before_node_us],
                scale * commit[2*KNTWR_COMMIT_after_node_us], commit[2*KNTWR_COMMIT_contact_calls],
                commit[2*KNTWR_COMMIT_contact_skips]);
        }
        const U* after = stats.watcher + KNTWR_SOLDIER_AFTER_SEARCH_BASE;
        assert(after[0] == worker[0] && !after[2]);
        for (U j = 0; j < KNTWR_AFTER_COUNT; ++j) assert(after[4 + 6*j] == (worker[0] + 15)/16);
        assert(after[8 + 6*KNTWR_AFTER_visited] == 5 * after[4]);
        assert(after[8 + 6*KNTWR_AFTER_contacts] == 5 * after[4]);
        assert(Get<W16>(touched, 0) == 1 && Get<W16>(touched, 2) == (high ? 1 : 2));
        const U samples = high ? (n+15)/16 : flags & KNTWR_SOLDIER_NODE_PHASES ? (n-1)/16 : 0;
        assert(words[4] == samples && words[8] == samples*5);
        assert(words[8 + 6*KNTWR_NODE_reach] == samples*(off ? 5 : 1));
        assert(words[8 + 6*KNTWR_NODE_path] == samples);
        assert(!Get<U>(At(0x14525b0), 0) && !Get<U>(At(0x14525c4), 0) && expanded[0] == A(targets[4].a));
        for (U i = 0; i < n; ++i) CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
        for (U i = 0; i < 5; ++i) assert(Get<U>(targets[i].a, 0x474) == (i == 1 ? n : 0));
        assert(targets[3].a[0x5ec] && !targets[4].a[0x5ec] &&
               !std::memcmp(trackers, expectedTrackers.data(), sizeof(trackers)));
    }
    phase = "grouped melee and retained lanes";
    for (U workers : {1u, 3u}) for (U flags : {KNTWR_NO_SOLDIER_COMPACT, 0u}) {
        reset(); StartPool(workers);
        Put(At(0x14525c4), 0, 0u);
        Put(combatManager, 0x1f0, 120000u);
        links[1][1] = 0x10001u;
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, flags, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        Stats stats{}; stats.Read();
        assert(stats.compact[2*KNTWR_COMPACT_melee_publish] == (flags ? n : 0));
        assert(stats.melee[2*KNTWR_MELEE_uses] == (flags ? 0 : n));
        assert(stats.melee[2*KNTWR_MELEE_fallbacks] == (flags ? n : 0));
        assert(stats.melee[2*KNTWR_MELEE_references] == (flags ? 0 : n));
        assert(stats.melee[2*KNTWR_MELEE_contacts] == (flags ? 0 : n+2));
        for (U i = 0; i < n; ++i) CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
        assert(Get<U>(targets[1].a, 0x474) == n && !std::memcmp(trackers, expectedTrackers.data(), sizeof(trackers)));
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        stats.Read();
        assert(stats.melee[2*KNTWR_MELEE_unchanged] == (flags ? 0 : n));
        assert(Get<U>(targets[1].a, 0x474) == n && !std::memcmp(trackers, expectedTrackers.data(), sizeof(trackers)));
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    links[1][1] = 2;
    Put(combatManager, 0x1f0, 10u);
    // The common in-motion 1348EEC watcher sees its own live descriptor.
    // Put two friendlies inside the remembered lane. Vary their distance
    // to exercise a turn, a backstep and the held, already-routed arm.
    phase = "moving melee watcher";
    U lookup[2]{}, terrain[16]{}, polygons[24]{}, hit{}, cell=A(path), routes[0x710/4]{A(world->root.data())};
    assert(VirtualProtect(At(0x14d0a70), 16, PAGE_READWRITE, &old));
    Put(At(0x14d0a70), 0, 1u); Put(At(0x14d0a78), 0, A(&hit)); Put(At(0x14d0a7c), 0, 0x80000000u);
    Put(terrain, 0, A(lookup)); Put(terrain, 12, 1u);
    Put(terrain, 0x38, A(world->root.data())); Put(terrain, 0x3c, A(polygons));
    Put(polygons, 0x4c, 1u); Put(polygons, 0x50, A(&cell));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->model.data(), 0xb4, A(routes)); Put(world->model.data(), 0xb8, A(terrain));
    Put(world->model.data(), 0x7c, 64.f); Put(world->model.data(), 0x80, 64.f);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    const auto priorTargets = std::array{targets[0],targets[2]};
    U subject[0xa0/4]{}, subjectType[5]{}, subjectRefs{};
    subject[0x98/4] = A(&subjectRefs);
    for (U arm : {KNTWR_MELEE_held, KNTWR_MELEE_turns, KNTWR_MELEE_backs, KNTWR_MELEE_sides}) {
        const auto moving = [&] {
            reset();
            Put(At(0x14525c4), 0, 0u);
            Put(targets[2].a, 0x474, n);
            subjectRefs = subject[0x9c/4] = n;
            if (arm == KNTWR_MELEE_sides) {
                Put(targets[1].a, 0x388, A(trackers[1].owner));
                Put(trackers[0].owner, 0x6dc, 15.f); Put(trackers[1].owner, 0x6dc, 18.f);
                assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
                Put(world->group.data(), 0x2f0, 1.f); Put(world->group.data(), 0x2f4, 1.f);
                assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
            }
            for (U j : {0u,2u}) {
                auto* c = targets[j].a;
                Put(c, 0x44, 0u); Put(c, 0x58, .3f); Put(c, 0x1f0, A(world->group.data()));
                Put(c, 0x48, arm == KNTWR_MELEE_turns || arm == KNTWR_MELEE_sides ? 12.4f : 11.f);
                Put(c, 0x50, j ? 12.65f : 12.85f);
            }
            for (auto& actor : actors) {
                auto* a = actor.a;
                a[0xb4] = a[0x29c] = 0;
                a[0x35b] = a[0x35c] = a[0x619] = a[0x294] = 1;
                Put(a, 0x2cc, A(a)); Put(a, 0x2d0, A(a + 0x228)); Put(a, 0x2d4, A(At(0x1348eec)));
                Put(a, 0x2dc, A(a+0x2cc)); Put(a, 0x2e0, A(a+0x228));
                Put(a, 0x178, 0u); Put(a, 0x58, .25f); Put(a, 0x3d0, 0u);
                Put(a, 0x398, A(subjectType)); Put(a, 0x3ac, A(subject));
                Put(a, 0x284, A(targets[2].a)); Put(a, 0x298, A(targets[1].a));
                Put(a, 0x28c, 14.5f); Put(a, 0x290, 12.75f);
                Put(a, 0x254, arm == KNTWR_MELEE_held ? 1u : 0u);
                Put(a, 0x390, arm == KNTWR_MELEE_held ? 4u : 0u);
                Put(a, 0x424, 14.5f); Put(a, 0x42c, 12.75f);
                a[0x117] = a[0x458] = 1;
            }
        };
        Put(At(0x1333e44), 0, A(At(0x66d750)));
        moving();
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
        auto mobile = actors;
        // 61E9C4/677B2B write a 16-bit heading; 817C4A/80B742
        // also copy the uninitialized padding above it. Require zero.
        if (arm != KNTWR_MELEE_held) for (auto& actor : mobile) Put<W16>(actor.a, 0x16e, 0);
        const auto mobileTrackers = std::array{trackers[0], trackers[1]};
        Put(At(0x1333e44), 0, reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
        for (U workers : {1u, 3u}) {
            moving(); StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, &depth, false);
            kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
            Stats stats{}; stats.Read();
            assert(stats.melee[2*arm] == n && stats.melee[2*KNTWR_MELEE_references] == 2*n);
            assert(subjectRefs == (arm == KNTWR_MELEE_held ? n : 0) && subjectRefs == subject[0x9c/4]);
            assert(Get<U>(targets[1].a, 0x474) == n && !Get<U>(targets[2].a, 0x474));
            assert(!std::memcmp(trackers,mobileTrackers.data(),sizeof(trackers)));
            for (U i = 0; i < n; ++i) CompareBytes(&mobile[i], &actors[i], sizeof(Actor), phase);
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
    }
    targets[0] = priorTargets[0]; targets[2] = priorTargets[1];
    Put(targets[1].a, 0x388, 0u);
    // 602EB0 shares the acquisition query but branches at 6778AB.
    phase = "mounted acquisition with native lane continuation";
    const auto watcherReady = [&](bool riding) {
        reset();
        Put(At(0x14525c4),0,0u);
        for (auto& actor : actors) {
            auto* a = actor.a;
            if (riding) {
                Put(a,0,A(At(0x132ba04)));
                Put(a,0x694,1000.f);
            }
            a[0xb4] = 0;
            a[0x35b] = a[0x35c] = a[0x619] = 1;
            Put(a,0x2cc,A(a)); Put(a,0x2d0,A(a+0x228)); Put(a,0x2d4,A(At(0x1348eec)));
            Put(a,0x2dc,A(a+0x2cc)); Put(a,0x2e0,A(a+0x228));
        }
    };
    watcherReady(true);
    Put(At(0x1333e44),0,A(At(0x66d750)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto mountedReference = actors;
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u,3u}) {
        watcherReady(true); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.windows[2*KNTWR_WINDOW_mounted_queries]==n);
        assert(stats.windows[2*KNTWR_WINDOW_rider_uses]==n);
        assert(stats.watcher[KNTWR_SOLDIER_WORKER_BASE]==n && Get<U>(targets[1].a,0x474)==n);
        for (U i=0;i<n;++i) CompareBytes(&mountedReference[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    TimeClass("rider melee",A(combatManager),n,&depth,[&] { watcherReady(true); });
    phase = "no unit to face after losing a melee target";
    const auto empty = [&] {
        watcherReady(false);
        Put(targets[1].a,0x474,n);
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            Put(a,0x34,0u); Put(a,0x248,0u); Put(a,0x178,0u);
            if (i&1) Put(a,0x1f0,0u);
            if (i%3==1) Put(a,0,A(At(0x132b7d8)));
            if (i%3==2) Put(a,0,A(At(0x132c0c8)));
            if (i&4) Put(a,0x224,5u);
            Put(a,0x284,A(targets[1].a)); Put(a,0x288,i&1 ? 8u : 1u);
            Put(a,0x3bc,0u); Put(a,0x3c8,0u);
        }
    };
    empty();
    Put(At(0x1333e44),0,A(At(0x66d750)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto stopped=actors;
    assert(!Get<U>(targets[1].a,0x474));
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u,3u}) {
        empty();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.windows[2*KNTWR_WINDOW_empty_uses]==n && !Get<U>(targets[1].a,0x474));
        for (U i=0;i<n;++i) CompareBytes(&stopped[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    TimeClass("empty melee",A(combatManager),n,&depth,empty);
    phase = "active shove: shared target, opposite directions";
    assert(VirtualProtect(At(0x14df040),128,PAGE_READWRITE,&old));
    assert(VirtualProtect(At(0x14defb0),128,PAGE_READWRITE,&old));
    for (U va : {0x14defb0u,0x14df028u,0x14df040u,0x14df0b8u,0x14dec88u}) Put(At(va),0,0x80000000u);
    U radials[16]{},single{},all{},playing[32]{},action[]{0,A(playing),0};
    Put(playing,0x50,128u);
    Put(At(0x14dec78),4,64u); Put(At(0x14dec78),12,A(coords));
    U responses[16]{},replySingle{},replyAll{};
    Put(At(0x14525cc),8,16u); Put(At(0x14525cc),16,A(responses));
    Put(At(0x14defb8),0x14,1u); Put(At(0x14defb8),0x1c,A(&replySingle));
    Put(At(0x14defb8),0x64,1u); Put(At(0x14defb8),0x6c,A(&replyAll));
    Put(At(0x14525e0),8,16u); Put(At(0x14525e0),16,A(radials));
    Put(At(0x14df048),0x14,1u); Put(At(0x14df048),0x1c,A(&single));
    Put(At(0x14df048),0x64,1u); Put(At(0x14df048),0x6c,A(&all));
    const auto recipient = targets[0];
    const U next = links[0][5];
    links[0][5] = 0;
    const auto shove = [&] {
        reset();
        Put(At(0x14525c4),0,0u);
        targets[0] = recipient;
        Put(targets[0].a,0x2c4,0u);
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            a[0xb4]=0;
            Put(a,0x22c,A(At(i&2 ? 0x13340e4 : 0x1334118))); Put(a,0x224,i&2 ? 0x10u : 0x11u);
            Put(a,0x444,A(action)); Put(a,0x178,0u);
            Put(a,0x248,i&1 ? -1.f : 1.f); Put(a,0x250,0u);
        }
    };
    shove();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto shoved=actors;
    const auto pushed=targets[0];
    assert(Get<U>(pushed.a,0x224)==0x10 && Get<U>(pushed.a,0x22c)==A(At(0x13340e4)));
    for (U workers : {1u,3u}) {
        shove();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.windows[2*KNTWR_WINDOW_shove_uses]==n && stats.windows[2*KNTWR_WINDOW_shove_targets]==(n+1)/2);
        assert(stats.windows[2*KNTWR_WINDOW_nearby_uses]==n-chunks);
        assert(responses[0]==A(targets[0].a) && radials[0]==A(targets[0].a));
        CompareBytes(&pushed,&targets[0],sizeof(Actor),phase);
        for (U i=0;i<n;++i) CompareBytes(&shoved[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    // The radial action never initializes the acquisition vectors. Their
    // completed state, not the caller's last observed CRT epoch, determines
    // admission of all 257 occurrences in both chunks.
    phase = "cold or completed melee scratch";
    for (U guard : {0u, UINT32_MAX, 0x80000001u}) {
        shove();
        StartPool(3);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        Put(At(0x14def78),0,guard);
        auto& epoch = reinterpret_cast<U**>(__readfsdword(0x2c))[_tls_index][2];
        const U saved = epoch;
        epoch = 0x80000000u;
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        epoch = saved;
        Stats stats{}; stats.Read();
        const U admitted = guard == 0x80000001u ? n : 0;
        assert(stats.windows[2*KNTWR_WINDOW_shove_uses] == admitted);
        assert(stats.windows[2*KNTWR_WINDOW_shove_fallbacks] == n - admitted);
        CompareBytes(&pushed,&targets[0],sizeof(Actor),phase);
        for (U i=0;i<n;++i) CompareBytes(&shoved[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    Put(At(0x14def78),0,0x80000000u);
    TimeClass("shove",A(combatManager),n,&depth,shove);
    targets[0] = recipient;
    links[0][5] = next;
    // No local candidate. The due primary tracker must acquire a roster
    // member and publish exactly one reference for each matching actor.
    phase = "worker roster assignment on a due tracker";
    assert(VirtualProtect(At(0x14a3e74), 4, PAGE_READWRITE, &old));
    assert(VirtualProtect(At(0x1450ce0), 24, PAGE_READWRITE, &old));
    U last = 0, memberList[]{A(targets[1].a)}, contact[]{A(world->group.data()),1,0,0};
    Put(At(0x14a3e74),0,0x80000000u);
    Put(At(0x1450ce0),8,1u); Put(At(0x1450ce0),16,A(&last));
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    Put(world->group.data(),0xa8c,1u); Put(world->group.data(),0xa90,A(contact));
    Put(world->group.data(),0x2cc,1u); Put(world->group.data(),0x2d0,A(memberList));
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    const auto roster = [&] {
        watcherReady(false);
        last = 0;
        for (auto& actor : actors) {
            auto* a = actor.a;
            Put(a,0x34,0u); Put(a,0x24c,A(world->group.data()));
            Put(a,0x274,A(world->group.data())); Put(a,0x288,1u);
        }
    };
    roster();
    Put(At(0x1333e44),0,A(At(0x66d750)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto assigned = actors;
    assert(Get<U>(targets[1].a,0x474)==n && last==memberList[0]);
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u,3u}) {
        roster(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.windows[2*KNTWR_WINDOW_rosters]==n && stats.melee[2*KNTWR_MELEE_references]==n);
        assert(stats.windows[2*KNTWR_WINDOW_roster_uses]==n-chunks && stats.windows[2*KNTWR_WINDOW_roster_fallbacks]==chunks);
        assert(Get<U>(targets[1].a,0x474)==n && last==memberList[0] && !Get<U>(At(0x1450cec),0));
        for (U i=0;i<n;++i) CompareBytes(&assigned[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    phase = "dead retained target released before primary re-acquisition";
    Actor lost{};
    const auto lose = [&] {
        roster();
        Put(lost.a,0x474,n);
        for (auto& actor : actors) {
            Put(actor.a,0x284,A(lost.a));
            Put(actor.a,0x250,1u); // suppress 67759C's periodic clear
        }
    };
    lose();
    Put(At(0x1333e44),0,A(At(0x66d750)));
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto reacquired = actors;
    assert(!Get<U>(lost.a,0x474) && Get<U>(targets[1].a,0x474)==n);
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        lose(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.recovery[0]==(flags ? 0 : n) && stats.recovery[1]==(flags ? n : 0));
        assert(!Get<U>(lost.a,0x474) && Get<U>(targets[1].a,0x474)==n && last==memberList[0]);
        for (U i=0;i<n;++i) CompareBytes(&reacquired[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    // A full target unit. Each attacker sees the same stage-entry reference
    // counts; unlike the stock walk, earlier assignments cannot bias later
    // attackers. The scratch tail still names the final roster row.
    std::vector<Actor> opponents(749);
    U members[750]{A(targets[1].a)};
    for (U i=1;i<std::size(members);++i) {
        auto& enemy = opponents[i-1];
        Init(enemy,0x1000+i);
        enemy.a[0xb4] = 1;
        Put(enemy.a,0x44,1u); Put(enemy.a,0x1f0,A(world->group.data()));
        Put(enemy.a,0x48,15.f + i%50); Put(enemy.a,0x50,12.75f + i/50);
        Put(enemy.a,0x54,3.f); Put(enemy.a,0x504,A(path));
        members[i] = A(enemy.a);
    }
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    Put(world->group.data(),0x2cc,U(std::size(members))); Put(world->group.data(),0x2d0,A(members));
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    const auto fullRoster = [&] {
        roster();
        for (auto& enemy : opponents) Put(enemy.a,0x474,0u);
    };
    for (U workers : {1u,3u}) {
        fullRoster(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats rows{}; rows.Read();
        assert(rows.rows[0]+rows.rows[1]==n*750 && rows.rows[2]>0 && rows.rows[2]==rows.rows[3]);
        assert(Get<U>(targets[1].a,0x474)==n && last==members[749]);
        for (const auto& actor : actors) assert(Get<U>(actor.a,0x284)==members[0]);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    TimeClass("roster 750",A(combatManager),n,&depth,fullRoster);
    // Equal scores straddling a work boundary must preserve slot order;
    // an earlier wave's winner is not necessarily the final minimum.
    phase = "target competition across roster work blocks";
    U splitMembers[4097];
    for (auto& m : splitMembers) m=A(lost.a);
    splitMembers[0]=members[0];
    splitMembers[4096]=members[1];
    opponents[0]=targets[1];
    Put(opponents[0].a,0x2c,0xfedcba98u);
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    Put(world->group.data(),0x2cc,U(std::size(splitMembers))); Put(world->group.data(),0x2d0,A(splitMembers));
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    Put(lost.a,0,A(At(0x1333714)));
    for (U workers : {1u,3u}) for (U penalty : {0u,1u}) {
        fullRoster(); StartPool(workers);
        Put(targets[1].a,0x474,penalty);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,true);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats rows{}; rows.Read();
        assert(rows.rows[1]==n*4097 && rows.rows[2]==n*2 && rows.rows[3]==n);
        assert(Get<U>(targets[1].a,0x474)==(penalty ? 1 : n) && Get<U>(opponents[0].a,0x474)==(penalty ? n : 0));
        for (const auto& actor : actors) assert(Get<U>(actor.a,0x284)==members[penalty]);
        assert(last==members[1] && ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    Put(world->group.data(),0xa8c,0u); Put(world->group.data(),0xa90,0u);
    Put(world->group.data(),0x2cc,0u); Put(world->group.data(),0x2d0,0u);
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    // Three call sites feed the same 8022B5 request transaction. Compare
    // every actor, free/active link and path counter with a stock walk.
    const Actor opponent = targets[1];
    const U oldNext = links[1][5], oldFirst = cells[0];
    using Wrapper = std::array<U, 0x70/4>;
    std::vector<Wrapper> wrappers(n);
    U blocked[32], engagement[0x94/4]{}, methods[]{A(At(0x7ff170))};
    std::memset(blocked, 255, sizeof(blocked));
    engagement[0x90/4] = A(blocked);
    path[3] = A(methods); path[4] = 1;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    const U oldEngagement = Get<U>(world->model.data(), 0xc8);
    Put(world->model.data(), 0xc8, A(engagement));
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    links[1][5] = 0;
    for (U& c : cells) c = A(links[1]);
    U picker[10]{}, animations[5]{}, classes[12]{}, strikeSlot[]{0x167, A(world->clip.data()), 0};
    std::vector<U> clips(0x360*6), slots(0x360), transitions(0x49*7*5);
    std::vector<std::array<U,22>> weights(n);
    clips[0x8b*6+5] = 1;
    clips[0x167*6+5] = 1; slots[0x167] = A(strikeSlot);
    U turnSlot[]{0x13f, A(world->clip.data()), 0};
    clips[0x13f*6+5] = 1; slots[0x13f] = A(turnSlot);
    animations[0] = A(classes); animations[4] = A(slots.data()); classes[11] = A(clips.data());
    Put(At(0x14def80), 4, 5u); Put(At(0x14def80), 12, A(picker)); Put(At(0x14def80), 20, 0x80000000u);
    U turnPicker[20]{};
    Put(At(0x14dcc44),4,10u); Put(At(0x14dcc44),12,A(turnPicker)); Put(At(0x14dcc44),20,0x80000000u);
    for (U test = 0; test < 7; ++test) {
        phase = test == 0 ? "melee direct request" : test == 1 ? "pursuit request" :
                test == 2 ? "watcher installs pursuit" : test == 3 ? "clear close backstep" :
                test == 4 ? "direct destination" : test == 5 ? "close strike clip" : "turn after a declined strike";
        const bool combat = !test || test >= 3;
        auto prepare = [&] {
            reset();
            Put(At(0x14525c4), 0, 0u);
            std::memset(routes + 1, 0, sizeof(routes)-4);
            Put(routes, 0x170, A(wrappers.data()));
            targets[1].a[0xb4] = 0;
            Put(targets[1].a, 0x48, test == 6 ? 12.75f : test == 3 || test == 5 ? 11.f : 17.f);
            for (U i = 0; i < n; ++i) {
                auto* a = actors[i].a;
                a[0xb4] = a[0x29c] = a[0x294] = 0;
                a[0x35b] = a[0x619] = a[0x117] = a[0x458] = 1;
                a[0x35c] = test != 2;
                Put(a, 0x44, A(routes)); Put(a, 0x178, 0u); Put(a, 0x394, routes[0]);
                Put(a, 0x3bc, 0u); Put(a, 0x3e0, 0u); Put(a, 0x388, 0u);
                Put(a, 0x2cc, A(a)); Put(a, 0x2d0, A(a + 0x228));
                Put(a, 0x2d4, A(At(combat ? 0x1348eec : 0x1348f7c)));
                Put(a, 0x2dc, A(a+0x2cc)); Put(a, 0x2e0, A(a+0x228));
                if (test >= 5) {
                    a[0x458] = 0;
                    Put(a, 0x218, A(animations));
                } else if (test == 4) {
                    Put(a, 0x248, 2u); Put(a, 0x25c, 17.f); Put(a, 0x260, 4.5f); Put(a, 0x264, 12.75f);
                    Put(a, 0x26c, 0u); Put(a, 0x270, 0x1200u);
                } else if (!combat) {
                    Put(a, 0x22c, A(At(test == 2 ? 0x1348b44 : 0x1333ea4)));
                    Put(a, 0x248, A(targets[1].a)); Put(a, 0x2f4, A(targets[1].a));
                    Put(a, 0x1d8, 0u); Put(a, 0x220, 2u);
                    if (test == 1 && (i & 1)) Put(a,0,A(At(0x132c0c8)));
                    if (test == 1 && !(i&3)) {
                        Put(a,0,A(At(0x132ba04)));
                        Put(a,0x694,1000.f); Put(a,0x698,1.f);
                    }
                    if (test == 1 && (i & 2)) Put(a,0x224,5u);
                    if (test == 2 && (i & 1)) {
                        weights[i] = {};
                        Put(a, 0x1d8, 4u); Put(a, 0x21c, A(transitions.data()));
                        Put(a, 0x218, A(animations)); Put(a, 0x464, 11u); Put(a, 0x46c, A(weights[i].data()));
                    }
                    a[0x254] = 1;
                }
                wrappers[i] = {};
                wrappers[i][0] = i+1 < n ? A(&wrappers[i+1]) : 0u;
            }
        };
        Put(At(0x1333e44), 0, A(At(0x66d750)));
        prepare();
        constexpr U strikeSeed = 0x76432501;
        U strikes = 0, turnClips = 0;
        if (test >= 5) {
            // Native selection uses the model's stream; compare with the
            // same individual draws the worker receives for each actor.
            assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
            for (auto& actor : actors) {
                Put(world->model.data(), 0x50, kntwr_move_guard::IdleSeed(strikeSeed,
                    Get<U>(world->model.data(), 0x58), Get<U>(actor.a, 0x2c)));
                reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00))(actor.a);
                strikes += actor.a[0x29d] != 0;
                turnClips += actor.a[0x29d] == 0 && Get<U>(actor.a,0x444) != 0;
            }
            assert(strikes > 0 && strikes < n);
            assert(test == 6 ? turnClips > 0 : !turnClips && picker[0] == 0x167);
        } else reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
        auto stock = actors;
        const auto stockPaths = std::to_array(routes);
        const auto stockWrappers = wrappers;
        Put(At(0x1333e44), 0, reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
        for (U workers : {1u, 3u}) {
            prepare();
            if (test >= 5) Put(world->model.data(), 0x50, strikeSeed);
            StartPool(workers);
            kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, &depth, false);
            kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
            Stats stats{}; stats.Read();
            const U* row = stats.paths + (stats.heavy[0] ? 2*KNTWR_PATH_COUNT : 0);
            if (test >= 5) {
                assert(row[2*KNTWR_PATH_near] == strikes && !row[2*KNTWR_PATH_uses]);
                assert(stats.windows[2*KNTWR_WINDOW_turn_clips] == turnClips);
            } else if (test != 3) assert(row[2*(combat ? KNTWR_PATH_melee : KNTWR_PATH_follow)] == n && row[2*KNTWR_PATH_uses] == n);
            else assert(row[2*KNTWR_PATH_close_actor] == n && stats.melee[2*KNTWR_MELEE_backs] == n);
            assert(stockPaths == std::to_array(routes) && wrappers == stockWrappers);
            if (test == 2) assert(weights[1][0] == 0x8b && weights[1][1] == 0x3f800000);
            for (U i = 0; i < n; ++i) {
                // Native writes only the low byte of option booleans.
                for (U pad : {0x16eu,0x432u,0x409u,0x415u,0x421u})
                    std::memcpy(stock[i].a + pad, actors[i].a + pad,
                                pad == 0x415 ? 1 : pad == 0x409 || pad == 0x421 ? 3 : 2);
                CompareBytes(&stock[i], &actors[i], sizeof(Actor), phase);
            }
            assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        }
        if (test == 1) {
            TimeClass("pursuit",A(combatManager),n,&depth,prepare);
            phase = "pursuit timeout with an exclusive child and a pending parent transfer";
            Wrapper root{}, child{};
            const auto check = [&] {
                const auto wrapper = [](U w) -> const Wrapper& { return *reinterpret_cast<const Wrapper*>(w); };
                std::unordered_map<U,U> refs;
                for (const auto& actor : actors)
                    if (const U w = Get<U>(actor.a,0x39c)) ++refs[w];
                U tail = 0, count = 0;
                for (U w = Get<U>(routes,0x15c); w; w = wrapper(w)[5]) {
                    assert(++count <= n+2 && wrapper(w)[4] == tail && wrapper(w)[2]);
                    tail = w;
                    if (const U parent = wrapper(w)[3]) {
                        assert(!wrapper(parent)[3]); // All requests point straight to the root.
                        ++refs[parent];
                    }
                }
                assert(count == Get<U>(routes,0x708) && tail == Get<U>(routes,0x160));
                assert(count == refs.size());
                for (U w = Get<U>(routes,0x15c); w; w = wrapper(w)[5])
                    assert(refs.at(w) == wrapper(w)[2]);
                for (U w = Get<U>(routes,0x170); w; w = wrapper(w)[0])
                    assert(++count <= n+2 && !refs.contains(w));
                assert(count == n+2);
            };
            const auto timeout = [&] {
                prepare();
                root = child = stockWrappers.back();
                root[4] = child[5] = 0;
                root[5] = A(&child);
                child[3] = child[4] = A(&root);
                Put(routes,0x15c,A(&root)); Put(routes,0x160,A(&child)); Put(routes,0x708,2u);
                Put(actors.back().a,0x39c,A(&child));
                // Both clocks reach 0.5. Only the last rider satisfies 66D971.
                for (U i : {0u,n-1}) {
                    Put(actors[i].a,0x148,1.f); Put(actors[i].a,0x14c,i ? 0.f : 0.5f);
                    Put(actors[i].a,0x258,0.4f);
                }
                check();
            };
            timeout();
            reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
            check();
            const auto expected = std::to_array(routes);
            assert(Get<U>(routes,0x6f8) == 1 && Get<U>(routes,0x708) == n-1);
            for (U workers : {0u,1u,3u,8u}) {
                timeout();
                StartPool(workers);
                kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,false);
                kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
                check();
                assert(actors.back().a[0x234] && !Get<U>(actors.back().a,0x39c));
                assert(std::to_array(routes) == expected);
                Stats stats{}; stats.Read();
                const U* row = stats.paths + (stats.heavy[0] ? 2*KNTWR_PATH_COUNT : 0);
                assert(row[2*KNTWR_PATH_follow] == n-1);
                assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
            }
        }
    }
    targets[1] = opponent;
    links[1][5] = oldNext;
    for (U& c : cells) c = oldFirst;
    assert(VirtualProtect(world, sizeof(*world), PAGE_READWRITE, &old));
    Put(world->model.data(), 0xc8, oldEngagement);
    assert(VirtualProtect(world, sizeof(*world), PAGE_READONLY, &old));
    // A plain combat watcher installs a fresh node, begins its order and
    // searches for a target in this very step, not on the following tick.
    phase = "watcher installs melee and searches";
    const auto second = links[0][5];
    links[0][5] = 0; // one friendly, no eligible opponent or path request
    const auto install = [&] {
        reset();
        Put(At(0x14525c4), 0, 0u);
        for (auto& actor : actors) {
            auto* a = actor.a;
            a[0xb4] = a[0x35c] = a[0x2e4] = 0;
            a[0x35b] = 1;
            Put(a, 0x178, 0u); Put(a, 0x1d8, 0x3eu); Put(a, 0x1f0, 0u); Put(a, 0x3bc, 0u);
            Put(a, 0x22c, A(At(0x1348b44)));
            Put(a, 0x2c8, A(world->root.data()));
            Put(a, 0x2cc, A(a)); Put(a, 0x2d0, A(a + 0x228));
            Put(a, 0x2d4, A(At(0x1348eec))); Put(a, 0x2dc, A(a + 0x2cc));
            Put(a, 0x2e0, A(a + 0x228)); Put(a, 0x2f4, 1u);
        }
    };
    Put(At(0x1333e44), 0, A(At(0x66d750)));
    install();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto installed = actors;
    assert(installed[0].a[0x35c] && Get<U>(installed[0].a, 0x22c) == A(At(0x1333e3c)));
    Put(At(0x1333e44), 0, reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u, 3u}) {
        install();
        StartPool(workers);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        Stats stats{};
        stats.Read();
        const U* row = stats.watcher + KNTWR_SOLDIER_COMMIT_BASE;
        assert(stats.ordered[4*KNTWR_ORDERED_attack_uses]==n && !row[2*KNTWR_COMMIT_watcher_melee]);
        for (U i = 0; i < n; ++i) CompareBytes(&installed[i], &actors[i], sizeof(Actor), phase);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    phase = "pending melee replaces a live tracker";
    const auto replace = [&] {
        install();
        Put(targets[1].a,0x474,n);
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            Put(a,0x22c,A(At(0x1333e3c))); Put(a,0x284,A(targets[1].a));
            Put(a,0x288,22u); Put(a,0x238,77u); Put(a,0x2e8,8u);
            Put(a,0x248,2u); a[0x35d]=B(i&1);
            if (i&1) Put(a,0x224,0xcu); // 671B21 resets the phase before installation
            if (i&2) Put(a,0x2dc,A(a+0x228));
            if (i&4) {
                Put(a,0x1d8,4u); Put(a,0x21c,A(transitions.data())); Put(a,0x218,A(animations));
            }
        }
    };
    Put(At(0x1333e44),0,A(At(0x66d750)));
    replace();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto replaced=actors;
    assert(!Get<U>(targets[1].a,0x474) && Get<U>(actors[0].a,0x238)==1);
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        replace(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,&depth,false);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.ordered[4*KNTWR_ORDERED_attack_uses]==(flags ? 0 : n));
        assert(!Get<U>(targets[1].a,0x474));
        for (U i=0;i<n;++i) CompareBytes(&replaced[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    phase="formation attack replaces pursuit with a weighted order transition";
    assert(VirtualProtect(world,sizeof(*world),PAGE_READWRITE,&old));
    constexpr U attackSeed=0x721a9541;
    for (U next : {8u,10u}) {
        auto* row=transitions.data()+(4*0x49+next)*7;
        row[0]=0x167; row[2]=0x360; row[6]=2;
    }
    const auto charge=[&] {
        install();
        Put(world->model.data(),0x50,attackSeed);
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            Put(a,0x22c,A(At(i&1 ? 0x1333ea4 : 0x1348b44)));
            Put(a,0x248,A(targets[1].a));
            Put(a,0x1d8,4u); Put(a,0x21c,A(transitions.data())); Put(a,0x218,A(animations));
            a[0x35d]=B(i&1);
        }
    };
    Put(At(0x1333e44),0,A(At(0x66d750)));
    charge();
    U animated=0;
    for (auto& actor:actors) {
        Put(world->model.data(),0x50,kntwr_move_guard::IdleSeed(attackSeed,
            Get<U>(world->model.data(),0x58),Get<U>(actor.a,0x2c)));
        reinterpret_cast<void(__thiscall*)(void*)>(At(0x66ce00))(actor.a);
        // The no-target stop cancels +444 but preserves the transition
        // speed written by 66670E for a selected clip.
        animated+=Get<float>(actor.a,0x448)==1.f;
    }
    assert(animated && animated<n);
    const auto charged=actors;
    Put(At(0x1333e44),0,reinterpret_cast<U>(&kntwr_soldier_tail::CombatStep));
    for (U workers:{1u,3u}) {
        charge(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,false);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.detail[4*KNTWR_DETAIL_replace_uses]==n && !stats.melee[2*KNTWR_MELEE_fallbacks]);
        assert(Get<U>(world->model.data(),0x50)==kntwr_move_guard::NextSeed(attackSeed));
        for (U i=0;i<n;++i) CompareBytes(&charged[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    for (U next : {8u,10u}) transitions[(4*0x49+next)*7+6]=0;
    assert(VirtualProtect(world,sizeof(*world),PAGE_READONLY,&old));
    phase="pending stop supersedes an attack and releases its target";
    const auto disarm=[&] {
        replace();
        for (U i=0;i<n;++i) {
            auto* a=actors[i].a;
            Put(a,0x2d4,A(At(i&1?0x1349250:0x1349298)));
            Put(a,0x224,0u); Put(a,0x1d8,9u); Put(a,0x2f4,9u);
            a[0x619]=1;
        }
    };
    disarm();
    reinterpret_cast<void(__thiscall*)(void*)>(At(0x585d10))(combatManager);
    const auto disarmed=actors;
    assert(!Get<U>(targets[1].a,0x474));
    for (U workers : {1u,3u}) for (U flags : {0u,KNTWR_NO_SOLDIER_COMPACT}) {
        disarm(); StartPool(workers);
        kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,flags,A(At(0x553420)),nullptr,&depth,false);
        kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
        Stats stats{}; stats.Read();
        assert(stats.ordered[4*KNTWR_ORDERED_attack_uses]==(flags ? 0 : n));
        assert(!Get<U>(targets[1].a,0x474));
        for (U i=0;i<n;++i) CompareBytes(&disarmed[i],&actors[i],sizeof(Actor),phase);
        assert(ntw_pool_shutdown(&pool)==NTW_POOL_OK);
    }
    links[0][5] = second;
    // 5B8EF0 expands a mounted neighbor. A later single agent overwrites
    // only the first scratch entry. Check both the winner and the suffix.
    LargeActor mounted{};
    Init(mounted.base, 0x200);
    B* mount = mounted.base.a;
    const U member = A(targets[0].a);
    const U riders[]{member, A(targets[1].a)};
    Put(mount, 0, A(At(0x132c0c8))); Put(mount, 0x66c, 2u); Put(mount, 0x670, A(riders));
    Put(mount, 0x34, 3u); Put(mount, 0x44, 0u); Put(mount, 0x48, 12.f); Put(mount, 0x54, 3.f);
    links[0][3] = A(mount);
    for (U workers : {1u, 3u}) for (U flags : {0u, KNTWR_NO_SOLDIER_APPROACH, KNTWR_NO_SOLDIER_BATCH}) {
        reset(); StartPool(workers);
        expanded[1] = 0;
        Put(At(0x14525c4), 0, 0u);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, flags, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        Stats stats{};
        stats.Read();
        const auto* commit = stats.watcher + KNTWR_SOLDIER_COMMIT_BASE;
        assert(commit[2*KNTWR_COMMIT_expanded] == (flags == KNTWR_NO_SOLDIER_BATCH ? n : 0));
        assert(commit[2*KNTWR_COMMIT_approach_refused_provider] == (flags == KNTWR_NO_SOLDIER_BATCH ? n : 0));
        assert(commit[2*KNTWR_COMMIT_provider] == (flags == KNTWR_NO_SOLDIER_APPROACH ? n : 0));
        assert(commit[2*KNTWR_COMMIT_approach_uses] == (flags ? 0 : n));
        const U* batch = stats.batch + (stats.heavy[0] ? 2*KNTWR_BATCH_COUNT : 0);
        assert(batch[2*KNTWR_BATCH_group_search] == (flags ? 0 : n));
        assert(expanded[0] == A(targets[4].a) && expanded[1] == riders[1] && !Get<U>(At(0x14525c4), 0));
        for (U i = 0; i < n; ++i) CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
        assert(Get<U>(targets[1].a, 0x474) == n && !std::memcmp(trackers, expectedTrackers.data(), sizeof(trackers)));
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    links[0][3] = member;
    // The unmounted 132BA04 neighbor expands to itself. With no living
    // members it fails 679750 without forcing every neighbor into replay.
    Put(targets[2].a, 0, A(At(0x132ba04)));
    Put(targets[2].a, 0x48, 10.25f);
    for (U workers : {1u, 3u}) for (U flags : {0u, KNTWR_NO_SOLDIER_COMPACT}) {
        reset(); StartPool(workers);
        Put(At(0x14525c4), 0, 0u);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, flags, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        Stats stats{}; stats.Read();
        assert(stats.compact[2*KNTWR_COMPACT_batch_provider] == (flags ? n : 0));
        assert(!stats.compact[2*KNTWR_COMPACT_batch_predicate]);
        assert(Get<U>(targets[1].a, 0x474) == n && !Get<U>(targets[2].a, 0x474));
        for (U i = 0; i < n; ++i) CompareBytes(&expected[i], &actors[i], sizeof(Actor), phase);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    Put(targets[2].a, 0, A(At(0x1333714)));
    Put(targets[2].a, 0x48, 11.f);
    U kill[]{0,0,0,reinterpret_cast<U>(&KillTarget)};
    Actor mutator{};
    Put(mutator.a, 0, A(kill)); mutator.a[0x30] = 1;
    entries[0] = A(mutator.a);
    phase = "one guard snapshot across ordered rows";
    kill[3] = reinterpret_cast<U>(&FinishCombatInit);
    reset(); StartPool(3);
    Put(At(0x14def78),0,0u);
    Put(At(0x14525c4),0,0u);
    kntwr_soldier_tail::BindNode(delta,A(At(0x676fd0)),0,0,A(At(0x553420)),nullptr,&depth,false);
    kntwr_soldier_tail::Run(A(combatManager),delta,A(&pool),false);
    Stats cold{}; cold.Read();
    assert(cold.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_scratch] == n-1);
    assert(cold.melee[2*KNTWR_MELEE_disabled] == n-1 && Get<U>(targets[1].a,0x474) == n-1);
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    phase = "target dies after worker search";
    kill[3] = reinterpret_cast<U>(&KillTarget);
    victim = targets[1].a;
    for (U workers : {1u, 3u}) {
        reset(); StartPool(workers);
        victim[0xec] = 1;
        Put(At(0x14525c4), 0, 0u);
        kntwr_soldier_tail::BindNode(delta, A(At(0x676fd0)), 0, 0, A(At(0x553420)), nullptr, &depth, false);
        kntwr_soldier_tail::Run(A(combatManager), delta, A(&pool), false);
        Stats stats{};
        stats.Read();
        const U* worker = stats.watcher + KNTWR_SOLDIER_WORKER_BASE;
        assert(!worker[0] && worker[2] == n-1 && !Get<U>(victim, 0x474));
        assert(stats.watcher[KNTWR_SOLDIER_COMMIT_BASE + 2*KNTWR_COMMIT_dead] == n-1);
        assert(Get<U>(targets[2].a, 0x474) == n-1);
        for (U i = 1; i < n; ++i) assert(Get<U>(actors[i].a, 0x284) == A(targets[2].a));
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    }
    kntwr_query_identity::Stop();
}
} // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    _set_error_mode(_OUT_TO_STDERR);
    const bool combat = argc == 4 && !std::strcmp(argv[3], "--combat");
    if (argc == 3 || combat) Map(argv[1], KNTWR_IMAGE_SHA256);
    else if (argc == 4 && !std::strcmp(argv[3], "--stock")) Map(argv[1]);
    else return 2;
    AddVectoredExceptionHandler(1, Fault); Seal(argv[2]);
    owner = GetCurrentThreadId();
    assert(AddVectoredExceptionHandler(1, SeedWrite));
    if (combat) { LinkedBegins(4097); Combat(); FireVolley(); std::puts("PASS linked route burst, combat node and fire volley"); return 0; }
    Run(17); Run(3079); LiveChanges(); ClosedArms(); WatcherReleases(); HeavySamples(); SplitRejections(); Draws(); Secondary(); SpanChanges(); FormationMembers(); LinkedBegins(513);
    std::puts("PASS native, 1 and 3 workers: two-phase bytes, exact overlaps, owner-only fallback and live append");
    return 0;
}
