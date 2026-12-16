#include "native_existing_route_fixture.h"
#include "brain2/native_soldier_tail.h"
#include "worker/native_worker_dispatch.h"
#include "kntwr_runtime.h"

extern "C" ntw_u32 __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
extern "C" ntw_u32 __stdcall ntw_pool_shutdown(ntw_pool*);
extern "C" ntw_u32 __stdcall ntw_pool_worker_start(void*);

namespace {
alignas(64) ntw_pool pool{};
using Stats = std::array<U, KNTWR_SOLDIER_TAIL_WORDS>;
constexpr U Two = KNTWR_SOLDIER_TAIL_MODE_WORDS;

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
    std::vector<U> entries(count);
    for (U i = 0; i < count; ++i) {
        Init(actors[i], i);
        auto* a = actors[i].a;
        entries[i] = A(a);
        a[0x30] = 1;
        a[0xa1] = i & 1;
        Put(a, 0x19c, 24u);
        Put(a, 0x1d8, i % 6); Put(a, 0x260, i % 6); Put(a, 0x220, i & 1);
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
        kntwr_soldier_tail::Snapshot(words.data());
        assert(!words[0] && words[Two] == 1 && words[Two+4] == quiet && !words[Two+2]);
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
        kntwr_soldier_tail::Snapshot(words.data());
        assert(words[0] == stage / 2 + 1 && !words[4] && words[2]);
        const U* m = words.data() + Two;
        assert(m[0] == (stage + 1) / 2 && m[4] == m[0] * quiet);
        assert(m[2] == m[6] + m[8] + m[10] + m[12]);
        if (stage && count > 256) assert(m[6] && m[8] && m[10] && m[12]);
    }
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
}

constexpr U N = 515;
Actor live[N+1];
B manager[0x268];
U rebased[N+4], observedTable[0x1b4/4], calls[N+1];
DWORD owner;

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
    owner = GetCurrentThreadId();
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
        Put(live[3].a, 0x518, A(live[2].timer));
        // Three 0x40-byte timers in a chain. Their accessed prefixes do not overlap.
        for (U i = 4; i <= 6; ++i) {
            B* t = timers + (i-4)*0x30;
            std::memcpy(t, live[i].timer, 0x40);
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
        kntwr_soldier_tail::Snapshot(words.data());
        assert(words[Two+4] == N-9 && calls[0] == 1 && calls[N] == 1);
        for (U i = 1; i <= 8; ++i) assert(calls[i] == 1);
        for (U i = 1; i <= N; ++i) assert(Get<U>(live[i].a, 0x238) == 1);
        assert(Get<float>(live[300].timer, 8) == 0.0f);
        assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
        if (workers == 1) one.assign(live, live + N+1);
        else assert(!std::memcmp(one.data(), live, sizeof(live)));
    }
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 3) Map(argv[1], KNTWR_IMAGE_SHA256);
    else if (argc == 4 && !std::strcmp(argv[3], "--stock")) Map(argv[1]);
    else return 2;
    AddVectoredExceptionHandler(1, Fault); Seal(argv[2]);
    Run(17); Run(3079); LiveChanges();
    std::puts("PASS native, 1 and 3 workers: two-phase bytes, exact overlaps, owner-only fallback and live append");
    return 0;
}
