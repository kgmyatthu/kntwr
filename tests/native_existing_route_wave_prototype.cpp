// Throwaway x86 oracle. No game patch, no translated callbacks, no stage-coverage inference.
#include "native_existing_route_fixture.h"
#include "worker/native_worker_dispatch.h"

extern "C" ntw_u32 __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
extern "C" ntw_u32 __stdcall ntw_pool_shutdown(ntw_pool*);
extern "C" ntw_u32 __stdcall ntw_pool_worker_start(void*);

namespace {
// Fixture only: phase-zero fast driver, no gather, support/transport, linked list or
// timer providers. Also allow a completed initial step to witness the EC-zero skip.
bool Admit(const Actor& row) {
    const auto& w = *world; auto* a = row.a;
    auto d = [a](U n){ return Get<U>(a,n); };
    const U state = d(0xF8) - A(At(0x1454168));
    if (d(0) != A(At(0x1333714)) || d(0x28) != A(w.root.data()) || a[0xEC] > 1 ||
        (!a[0xEC] && (a[0x5EE] != 1 || a[0x37A] || d(0x1B8) == 0x4B)) ||
        a[0xB4] || a[0xB5] || a[0xA1] || d(0x10) || d(0x18) || d(0x628) || d(0x1EC) ||
        d(0x444) || d(0x5B8) || d(0x4E8) || d(0x1F8) || d(0xC8) || d(0xCC) || d(0x6C) != 0x3F400000 ||
        d(0x224) || a[0x5C0] || a[0x619] || !a[0x618] || a[0x5AB] || a[0x35B] || d(0x220) ||
        d(0x1D8) != 4 || d(0x1F0) != A(w.group.data()) || d(0x1E8) != A(w.speed) ||
        d(0x228) != A(a) || d(0x22C) != A(At(0x1348B44)) || d(0x230) != A(a) ||
        d(0x240) != A(w.root.data()) || a[0x234] || !a[0x23C] || a[0x2C4] != 1) return false;
    if (d(0x390)-4 > 1 || a[0x174] || d(0x184) == 2 || d(0x3A8) || d(0x178) ||
        d(0x3BC) != 1 || d(0x3C8) || d(0x3E0) != 1 || d(0x3AC) != A(w.subject) ||
        d(0x3D0) != Get<U>(w.subject, 0x88) || !(Get<float>(a,0x4F4) > Get<float>(a,0x148)) ||
        d(0x170) || d(0x404) || d(0x434) || a[0x414] > 1 || d(0x438) != 0x11 ||
        d(0x19C) >= 25 || a[0x18C] || d(0xF4) != A(At(0x13338C4)) || state > 48 || (state & 3) ||
        d(0x218) != A(w.animations) || d(0x1BC) >= 0x360 || d(0x514) != A(w.warmStats.data()) ||
        d(0x374) > 5 || d(0x518) != A(row.timer) || Get<U>(row.timer,4) != A(w.root.data())) return false;
    const float now = Get<U>(w.model.data(),0x58) * 0.1f;
    return Get<float>(row.timer,8) > now && Get<float>(row.timer,12) > now;
}

using Step = void(__thiscall*)(void*);
Step step, material;
alignas(64) ntw_pool pool{};
constexpr U chunkSize = 64;
struct Occurrence { Actor* actor; bool reached; };
__declspec(thread) Occurrence* current;

// Only the untimed barrier witness records owner calls (high bit = native fallback).
struct Audit {
    U owner, log[6]{}, count{}, published{};
    void Note(void* a, bool fallback) {
        const U id = Get<U>(a, 0x2C)-1;
        assert(GetCurrentThreadId() == owner && count < 6 && id < 5);
        log[count++] = id | (fallback ? 0x80000000u : 0);
        published |= 1u << id;
    }
};
Audit* audit;

void __fastcall MaterialSite(void* a) {
    if (!current) {
        if (audit) audit->Note(a, true);
        material(a); // Unsupported owner occurrence: original call, at the original frontier.
        return;
    }
    assert(current->actor->a == a && !current->reached);
    current->reached = true;
}

// Only the authenticated private mapping, between joined trials, before dispatch.
// Never modify 639200, a vtable, or code while any participant can execute it.
void Route(bool deferred) {
    static bool installed;
    static const B original[] = {0x80,0xBF,0xEC,0,0,0,0,0x74,7,0x8B,0xCF,0xE8,0xEE,0xBB,0xFC,0xFF};
    auto* p = static_cast<B*>(At(0x66D602));
    const U redirect = reinterpret_cast<U>(&MaterialSite) - A(p+16);
    assert(pool.state != NTW_POOL_S_BUSY && !current);
    assert(!std::memcmp(p, original, installed ? 12 : sizeof(original)));
    assert(Get<U>(p,12) == (installed ? redirect : Get<U>(original,12)));
    if (installed == deferred) return;
    DWORD old;
    assert(VirtualProtect(p+12, 4, PAGE_READWRITE, &old) && old == PAGE_EXECUTE_READ);
    Put(p, 12, deferred ? redirect : Get<U>(original,12));
    assert(VirtualProtect(p+12, 4, PAGE_EXECUTE_READ, &old));
    assert(FlushInstructionCache(GetCurrentProcess(), p+12, 4));
    installed = deferred;
}

// Protected-mode FNSTENV layout: control, status and tag at byte offsets 0, 4 and 8.
// All stacks here are empty and exceptions masked. No x87 data registers are transferred.
struct Env { W16 x87[14]; U csr; };
void Save(Env& out) {
    Env* p = &out;
    __asm {
        mov eax, p
        fnstenv [eax]
        fldenv [eax]
    }
    out.csr = _mm_getcsr();
    assert((out.x87[0] & 63) == 63 && out.x87[4] == 0xFFFF && (out.csr & 0x1F80) == 0x1F80);
}
void Load(const Env& in) {
    const Env* p = &in;
    __asm {
        mov eax, p
        fldenv [eax]
    }
    _mm_setcsr(in.csr);
}
struct Wave { Occurrence* items; U count; Env owner; Env* results; };
void __fastcall Compute(void* context, U chunk) {
    const auto& wave = *static_cast<Wave*>(context);
    Env saved; Save(saved); Load(wave.owner);
    const U end = (std::min)(wave.count, (chunk+1)*chunkSize);
    for (U i = chunk*chunkSize; i < end; ++i) {
        current = &wave.items[i];
        step(current->actor->a);
    }
    current = nullptr;
    Save(wave.results[chunk]); Load(saved);
}
U Publish(const Occurrence* items, U count, Env& owner) {
    U published = 0;
    for (U i = 0; i < count; ++i) if (items[i].reached) {
        if (audit) audit->Note(items[i].actor->a, false);
        material(items[i].actor->a);
        ++published;
    }
    Save(owner); // Include the deferred COMISS flags in the next wave's entry state.
    return published;
}
struct Receipt { U waves{}, owner{}, admitted{}, published{}; };
Receipt Run(Actor* rows, U n, const std::vector<U>& order, U* seen, Occurrence* items, Env* results,
            bool witness = false) {
    std::memset(seen, 0, n * sizeof(U));
    Receipt r;
    Wave wave{items, 0, {}, results};
    Save(wave.owner); // Guard arithmetic is not part of the native FP trace.
    auto flush = [&] {
        if (!wave.count) return;
        const U chunks = (wave.count+chunkSize-1)/chunkSize;
        const U status = ntw_pool_try_dispatch(A(&pool), reinterpret_cast<U>(&Compute), chunks, &wave);
        if (status != NTW_POOL_OK) std::abort();
        // Last logical chunk supplies the nonsticky x87 status, not the last thread to finish.
        Env& joined = results[chunks-1];
        for (U i = 0; i < chunks; ++i) {
            assert(results[i].x87[0] == wave.owner.x87[0] && !((results[i].csr ^ wave.owner.csr) & ~63u));
            joined.x87[2] |= results[i].x87[2] & 63;
            joined.csr |= results[i].csr & 63;
        }
        joined.x87[2] |= wave.owner.x87[2] & 63;
        joined.csr |= wave.owner.csr & 63;
        Load(joined);
        if (audit || (witness && !r.waves)) for (U i = 0; i < wave.count; ++i) {
            const auto& item = items[i];
            const auto& row = *item.actor;
            const U id = Get<U>(row.a,0x2C)-1;
            assert(item.reached == !!row.a[0xEC]);
            const bool repeated = audit && (audit->published & (1u << id));
            assert(Get<U>(row.a,0x5F8) == (repeated ? Get<U>(row.a,0x19C) : poison));
            // 670F40 and 602E00 ran before the site. Only the closed 61C suffix follows it.
            assert(Get<U>(row.a,0x370) && Get<U>(row.timer,0x20) == 0x3EC00000 && !row.a[0x61C]);
        }
        r.published += Publish(items, wave.count, wave.owner);
        ++r.waves; r.admitted += wave.count; wave.count = 0;
    };
    for (U id : order) {
        assert(id < n);
        if (seen[id] == r.waves+1) flush(); // Publish before even re-reading the repeat.
        if (!Admit(rows[id])) {
            flush(); Load(wave.owner);
            step(rows[id].a); ++r.owner;
            Save(wave.owner);
        } else {
            seen[id] = r.waves+1;
            items[wave.count++] = {&rows[id], false};
        }
    }
    flush(); return r;
}

// Independent, live oracle and candidate rows; check each self-link in its own address space.
void Parity(const Actor& control, const Actor& candidate) {
    U start = 0;
    for (U offset : {0x228u, 0x230u, 0x518u}) {
        CompareBytes(control.a+start, candidate.a+start, offset-start, phase);
        for (const auto* row : {&control, &candidate})
            assert(Get<U>(row->a,offset) == A(offset == 0x518 ? row->timer : row->a));
        start = offset+4;
    }
    CompareBytes(control.a+start, candidate.a+start, sizeof(control.a)-start, phase);
    CompareBytes(control.timer, candidate.timer, sizeof(control.timer), phase);
}

void SelectorOracle() {
    phase = "direct-639200";
    Actor row; Init(row, 5);
    std::vector<B> root(0x281B0);
    B model[0x68]{}, terrain[0x30]{}, config[0x2C]{};
    Put(row.a,0x28,A(root.data())); Put(root.data(),8,A(model)); Put(model,0,A(root.data()));
    Put(model,0x64,A(terrain)); Put(root.data(),0x281AC,A(config));
    for (U mode : {0u,1u}) for (B flag : {0,1}) for (U daz : {0u,0x40u}) {
        Put(config,0x28,mode); terrain[0x2C] = flag;
        for (U y : {0u,0x80000000u,1u,0x80000001u,0x3F800000u,0xBF800000u,0x7FC00001u,0x7F800001u}) {
            const U magnitude = y & 0x7FFFFFFF;
            const bool nan = magnitude > 0x7F800000;
            const bool denormal = magnitude && magnitude < 0x800000;
            const bool above = nan || (!(y >> 31) && magnitude && !(denormal && daz));
            const U expected = above ? (mode ? 0xCu : 5u) : (flag ? 0x11u : 0x14u);
            Put(row.a,0x4C,y);
            ResetFp(); _mm_setcsr(0x1F84 | daz);
            material(row.a);
            const auto serial = CaptureFp();
            assert(Get<U>(row.a,0x5F8) == expected);
            assert(serial.mxcsr == (0x1F84 | daz | (nan ? 1 : denormal && !daz ? 2 : 0)));
            Put(row.a,0x5F8,poison);
            ResetFp(); _mm_setcsr(0x1F84 | daz);
            const Occurrence reached{&row,true};
            Env next;
            assert(Publish(&reached,1,next) == 1 && Get<U>(row.a,0x5F8) == expected);
            CompareFp(serial, CaptureFp(), phase);
            ResetFp(); Load(next);
            CompareFp(serial, CaptureFp(), phase);
        }
    }
    ResetFp();
}

void BarrierOracle() {
    phase = "owner-publication-witness";
    constexpr U n = 5;
    Actor control[n], rows[n];
    const std::vector<U> order{3,1,0,3,2,4,0};
    for (auto* set : {control, rows}) {
        for (U i = 0; i < n; ++i) Init(set[i], i, i == 2);
        Put(set[0].a,0x19C,24u); // Grid contains only 0..6.
        set[1].a[0xEC] = 0; set[1].a[0x5EE] = 1;
        set[3].a[0x414] = 0; // No 80B6E0 commit; the finalizer and material still run.
    }
    Env initial; ResetFp(); Save(initial);
    initial.x87[0] |= 0x400; initial.x87[2] |= 4; initial.csr = 0xBFC4;
    Route(false); Load(initial);
    for (U id : order) step(control[id].a);
    const auto serial = CaptureFp();
    assert(Get<U>(control[0].a,0x19C) < 7 && Get<U>(control[0].a,0x5F8) == Get<U>(control[0].a,0x19C));
    assert(Get<U>(control[1].a,0x5F8) == poison && !Get<U>(control[3].a,0x160));
    Audit trace{GetCurrentThreadId()};
    Occurrence work[n]; Env result[1]; U seen[n];
    Route(true); audit = &trace; Load(initial);
    const auto r = Run(rows, n, order, seen, work, result);
    CompareFp(serial, CaptureFp(), phase);
    audit = nullptr;
    const U expected[]{3,0,3,0x80000002u,4,0};
    assert(r.waves == 3 && r.owner == 1 && r.admitted == 6 && r.published == 5);
    assert(trace.count == 6 && !std::memcmp(trace.log, expected, sizeof(expected)));
    for (U i = 0; i < n; ++i) Parity(control[i], rows[i]);
    ResetFp();
    std::puts("PASS 639200 direct=64 poison/order/duplicate/fallback/EC-zero/no-commit/actor+timer/FP");
}

void Exercise(bool mixed) {
    constexpr U n = 4096, trials = 11;
    std::vector<Actor> control(n), rows(n);
    std::vector<U> order, seen(n);
    std::vector<Occurrence> work(n);
    Env results[(n+chunkSize-1)/chunkSize];
    for (U pass = 0; pass < 2; ++pass)
        for (U i = 0; i < n; ++i) order.push_back(i);
    LARGE_INTEGER freq; QueryPerformanceFrequency(&freq);
    double times[2][trials]{}; Receipt r;
    for (U trial = 0; trial <= trials; ++trial) {
        FpState fp[2];
        for (U k = 0; k < 2; ++k) {
            const bool wave = (k ^ trial) & 1;
            auto& set = wave ? rows : control;
            for (U i = 0; i < n; ++i) Init(set[i], i, mixed && i % 1024 == 512);
            if (!trial) Put(set[0].timer,0x10,1u); // DE from 602E00 in a non-final chunk.
            phase = wave ? "guarded-wave" : "ordered-native";
            Route(wave);
            ResetFp(); LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
            if (wave) r = Run(rows.data(), n, order, seen.data(), work.data(), results, !trial);
            else for (U i : order) step(control[i].a);
            QueryPerformanceCounter(&t1);
            fp[wave] = CaptureFp();
            if (trial) times[wave][trial-1] = 1.e6 * (t1.QuadPart-t0.QuadPart) / freq.QuadPart;
        }
        CompareFp(fp[0],fp[1],phase);
        if (!trial) assert(fp[0].mxcsr & 2);
        for (U i = 0; i < n; ++i) {
            const auto& row = control[i];
            if (!trial) {
                assert(Get<U>(row.a,0x238) == 2 && Get<float>(row.a,0x43C) == 0.2f);
                assert(Get<float>(row.timer,0x20) == 0.375f && Get<U>(row.a,0x160) == Get<U>(row.a,0x424));
                assert(Get<U>(row.a,0x5F8) == Get<U>(row.a,0x19C));
            }
            Parity(row,rows[i]);
        }
        assert(r.published == r.admitted && r.owner == (mixed ? 8u : 0u) &&
               r.admitted + r.owner == order.size() && r.waves == (mixed ? 9u : 2u));
    }
    for (auto& t : times) std::sort(t, t+trials);
    std::printf("synthetic mapped 66CE00 n=%u occurrences=%u waves=%u guarded=%u owner=%u published=%u median_us ordered=%.2f guard_dispatch_direct_commit_join_owner_publish=%.2f\n",
        n, U(order.size()), r.waves, r.admitted, r.owner, r.published, times[0][trials/2], times[1][trials/2]);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3) { std::fprintf(stderr, "usage: route-wave <stock Napoleon.exe> <angle-table.bin>\n"); return 2; }
    Map(argv[1]); AddVectoredExceptionHandler(1, Fault); Seal(argv[2]);
    step = reinterpret_cast<Step>(At(0x66CE00)); material = reinterpret_cast<Step>(At(0x639200));
    Route(false); SelectorOracle();
    phase = "protected-owner-warmup";
    Actor check[2]; Init(check[0], 0); Init(check[1], 1);
    assert(Admit(check[0]) && Admit(check[1]));
    Put(check[0].a, 0x518, A(check[1].timer)); assert(!Admit(check[0]));
    Put(check[0].a, 0x518, A(check[0].timer)); Put(check[0].timer, 8, 10.0f); assert(!Admit(check[0]));
    Put(check[0].timer, 8, 20.0f); Put(check[0].a, 0x3D0, 72u); assert(!Admit(check[0]));
    Put(check[0].a, 0x3D0, 73u); Put(check[0].a, 0x178, A(check[1].a)); assert(!Admit(check[0]));
    Put(check[0].a, 0x178, 0u); assert(Admit(check[0]));
    Put(check[0].a, 0x10, A(check[1].a)); assert(!Admit(check[0]));
    Put(check[0].a, 0x10, 0u); Put(check[0].a, 0, A(At(0x1347B70)));
    assert(reinterpret_cast<U(__thiscall*)(void*)>(At(0x4CDC90))(check[0].a) == 6 && !Admit(check[0]));
    Put(check[0].a, 0, A(At(0x13338C4))); // Foreign +28/+30 slots; reject without invocation.
    assert(!Admit(check[0]));
    Put(check[0].a, 0, A(At(0x1333714)));
    Put(check[0].a, 0x218, A(check[1].a)); assert(!Admit(check[0]));
    Put(check[0].a, 0x218, A(world->animations)); assert(Admit(check[0]));
    for (auto& row : check) { step(row.a); assert(Admit(row)); step(row.a); }
    ntw_pool_config cfg{}; cfg.abi = NTW_POOL_ABI; cfg.workers = 3;
    cfg.api = {reinterpret_cast<U>(&CreateEventW), reinterpret_cast<U>(&CloseHandle), reinterpret_cast<U>(&SetEvent),
               reinterpret_cast<U>(&WaitForSingleObject), reinterpret_cast<U>(&CreateThread), reinterpret_cast<U>(&ntw_pool_worker_start)};
    assert(ntw_pool_init(&pool, &cfg) == NTW_POOL_OK);
    BarrierOracle(); Exercise(false); Exercise(true);
    Route(false);
    U workerChunks = 0; for (U i = 0; i < cfg.workers; ++i) workerChunks += pool.slots[i].chunks;
    std::printf("worker_chunks=%u main_chunks=%u team_dispatches=%u\n", workerChunks, pool.st_main_chunks, pool.st_team);
    std::fflush(stdout);
    assert(workerChunks && pool.st_team && !pool.st_inline && !pool.st_wake_fail);
    assert(ntw_pool_shutdown(&pool) == NTW_POOL_OK);
    return 0;
}
