#pragma once
#include "kntwr_runtime.h"
#include <windows.h>
#include <atomic>
#include <initializer_list>
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>

// Site 18, immediately before its first 581F30: workers see one immutable
// pre-movement sample. Commands, list changes, notifications and navigation
// still run on the owner. Never apply a sample to a different ordered roster.
namespace kntwr_army_samples {
using U = uint32_t;
using Dispatch = void (__stdcall*)(U,U,U,void*);
using Method = void (__thiscall*)(void*, void*);
enum Word : U { Bounds, BoundsFallback, Fatigue, FatigueFallback, Aggregate, AggregateFallback,
    Distance, DistanceFallback, Assignment, AssignmentFallback, OtherTable, OtherMen, OtherSlot,
    FsmTable, FsmMen, RelayoutTable, RelayoutMen, OtherSolveUs, OtherIterations,
    FsmSolveUs, FsmIterations, RelayoutSolveUs, RelayoutIterations,
    OtherTick, OtherType, OtherUs, OtherOutside, FsmTick, FsmType, FsmUs, FsmOutside,
    RelayoutTick, RelayoutType, RelayoutUs, RelayoutOutside, Histogram,
    Search = Histogram + 15, SearchFallback, Limited, LimitedFallback,
    DistanceNoVector, DistanceOrder, DistanceEnvironment, Target, TargetFallback, Index, IndexFallback,
    OtherChild, OtherChildUs, RelayoutChild, RelayoutChildUs, Dominant,
    Ordinary = Dominant + 2*KNTWR_ARMY_DOMINANT_ROWS*KNTWR_ARMY_DOMINANT_STRIDE,
    Reissues = Ordinary + 18, ReissueMen, ReissueUs, ReissueUsHi, Requests,
    Batch, BatchFallback, Packed, PackedFallback, ParallelRows, SerialRows, WideTargets, WideFallback,
    TargetReason, LargestTarget = TargetReason + 10, Words };
static_assert(Words == KNTWR_ARMY_SAMPLE_WORDS);
inline std::atomic<U> counts[Words];
inline void Add(Word w) {
    const U value = counts[w].load(std::memory_order_relaxed);
    if (value != UINT32_MAX) counts[w].store(value + 1, std::memory_order_relaxed);
}
inline void Snapshot(volatile U* out) {
    for (U i = 0; i < Words; ++i) out[i] = counts[i].load(std::memory_order_relaxed);
}
inline U tick;
inline uint64_t frequency, duration[5];
inline U calls[5];
inline uint64_t Micros(uint64_t q) { return q / frequency * 1000000 + q % frequency * 1000000 / frequency; }
struct SlowRow { U va, n, men; uint64_t q, solver; };
inline SlowRow slow[2][KNTWR_ARMY_DOMINANT_ROWS];
enum Part : U { CheckBounds, CheckFatigue, Geometry, Slots, R2, Fsm, Command, Reissue, Other, Parts };
inline uint64_t current[Parts], ordinary[Parts], reissueTicks;
inline bool batch;
inline uint64_t Clock() { LARGE_INTEGER now; QueryPerformanceCounter(&now); return now.QuadPart; }
inline void BeginUnit() { memset(current,0,sizeof current); }
inline void UnitDuration(uint64_t q, U va, U men, uint64_t solver) {
    const auto scaled = q * 10000;
    const U i = scaled < frequency ? 0 : scaled < frequency*10 ? 1 : scaled < frequency*100 ? 2 : scaled < frequency*500 ? 3 : 4;
    ++calls[i];
    duration[i] += q;
    if (i < 2) {
        uint64_t left = q;
        for (U k=0; k<Other; ++k) {
            const auto part = current[k] < left ? current[k] : left;
            ordinary[k] += part;
            left -= part;
        }
        ordinary[Other] += left;
        return;
    }
    auto& rows = slow[i >= 3];
    U k = 0;
    while (k < _countof(rows)-1 && rows[k].n && rows[k].va != va) ++k;
    auto& row = rows[k];
    // 0 means no nested callback. Reserve the last slot for all excess VAs.
    row.va = k == _countof(rows)-1 ? UINT32_MAX : va;
    ++row.n;
    row.q += q;
    row.solver += solver;
    row.men += men;
}
inline void PublishDurations() {
    auto storeTime = [](U at, uint64_t q) {
        const auto us = Micros(q);
        counts[at].store(U(us),std::memory_order_relaxed);
        counts[at+1].store(U(us>>32),std::memory_order_relaxed);
    };
    for (U k=0; k<Parts; ++k) storeTime(Ordinary+2*k,ordinary[k]);
    storeTime(ReissueUs,reissueTicks);
    for (U i = 0; i < 5; ++i) {
        const uint64_t us = Micros(duration[i]);
        counts[Histogram+3*i].store(calls[i], std::memory_order_relaxed);
        counts[Histogram+3*i+1].store(static_cast<U>(us), std::memory_order_relaxed);
        counts[Histogram+3*i+2].store(static_cast<U>(us >> 32), std::memory_order_relaxed);
    }
    for (U bucket = 0; bucket < 2; ++bucket) {
        for (U k = 0; k < KNTWR_ARMY_DOMINANT_ROWS; ++k) {
            const auto& row = slow[bucket][k];
            if (!row.n) break;
            const U base = Dominant + (bucket*KNTWR_ARMY_DOMINANT_ROWS+k)*KNTWR_ARMY_DOMINANT_STRIDE;
            const uint64_t us = Micros(row.q), nested = Micros(row.solver);
            const U data[] = {row.va,row.n,U(us),U(us>>32),U(nested),U(nested>>32),row.men};
            for (U j=0; j<_countof(data); ++j) counts[base+j].store(data[j],std::memory_order_relaxed);
        }
    }
}
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline float F(U p) { return *reinterpret_cast<const float*>(p); }
inline uint16_t Control() {
    uint16_t cw;
    __asm fnstcw cw
    return cw;
}
constexpr U maxJobs = 256, maxMen = 800, geometrySize = 0x1051;
struct Roster {
    U data, n, men[maxMen];
    bool Read(U list) {
        n = D(list); data = D(list + 4);
        if (!n || n > maxMen || !data) return false;
        memcpy(men, reinterpret_cast<void*>(data), n * 4);
        return true;
    }
    bool Matches(U list) const {
        return D(list) == n && D(list + 4) == data && !memcmp(men, reinterpret_cast<void*>(data), n * 4);
    }
};
struct Unit {
    Roster roster;
    U model, limits[4], sumA, sumB;
    U formEnd, slotEnd;
    bool inside, getters;
};
struct Record { U man, x, z, angle, radius, a, b; };
static_assert(sizeof(Record) == 28);
struct Formation {
    Roster roster;
    U before[0x98/4], after[0x98/4], tick;
    Record records[maxMen];
    float distances[maxMen];
    bool ready;
};
struct Storage { Unit units[maxJobs]; Formation formations[maxJobs]; };
inline Storage* storage;
inline Method geometry;
inline U delta, pending, unitCount, formCount, unitKeys[maxJobs], formKeys[maxJobs], mxcsr;
inline uint16_t control;
inline bool Start(U imageDelta, bool enabled) {
    for (auto& c : counts) c.store(0, std::memory_order_relaxed);
    delta = imageDelta;
    LARGE_INTEGER hz;
    QueryPerformanceFrequency(&hz);
    frequency = hz.QuadPart;
    memset(calls, 0, sizeof calls);
    memset(duration, 0, sizeof duration);
    memset(slow, 0, sizeof slow);
    memset(ordinary, 0, sizeof ordinary);
    reissueTicks = 0;
    batch = false;
    tick = 0;
    if (enabled) storage = static_cast<Storage*>(VirtualAlloc(nullptr, sizeof(Storage), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    return !enabled || storage;
}
inline void End() { pending = unitCount = formCount = 0; }
inline void Stop() {
    End();
    if (storage) VirtualFree(storage, 0, MEM_RELEASE);
    storage = nullptr;
    geometry = nullptr;
}
// 53D1A0's argument is a private vector. Its unused first word holds the
// fixed-size distance buffer. No TLS initialization, game heap or draw calls.
template<class Body> bool BindGeometry(const Body& b) {
    constexpr uint16_t rel[] = {0x64,0x6d,0x80,0xd4,0xdc,0x11b,0x145,0x167,0x17e,0x18d,0x1a1,0x1ae,0x1b5,0x1c5,
        0x1e2,0x1f9,0x1ff,0x229,0x230,0x277,0x321,0x339,0x4e9,0x4f5,0x517,0x537,0x541,0x56e,0x594,0x5d6,0x5ea,
        0x73b,0x756,0x7a9,0x7d7,0x800,0x80a,0x9d3,0xa21,0xb74,0xb7d,0xb87,0xca1,0xd6f,0xde7,0xe5c,0xee9,0xefa,
        0xf4c,0xf5a,0xf62,0xf73,0xf7b,0x1007,0x1016,0x1020};
    if (!b.Pin(geometrySize, 0x0FA0F1AE149E351Cull, rel, _countof(rel))) return false;
    auto at = [&](U va) { return b.copy + (va - b.va); };
    memset(at(0x53D26C), 0x90, 0x20);
    memcpy(at(0x53D2B9), "\x33\xd2\x90\x90\x90\x90", 6); // xor edx,edx
    memset(at(0x53D2E4), 0x90, 5);
    memset(at(0x53D302), 0x90, 4); // count <= maxMen; no growth
    memcpy(at(0x53D306), "\x8b\x45\x08\x8b\x00", 5); // eax = **(ebp+8)
    memset(at(0x53D3C7), 0x90, 6); // keep inc edx; drop both global accesses
    memset(at(0x53D3CE), 0x90, 6);
    for (U site : {0x53D415u,0x53D732u,0x53D788u})
        memcpy(at(site), "\x8b\x55\x08\x8b\x12\x90", 6);
    *at(0x53DD6E) = 0xE9;
    b.Redirect(0x53DD6E, reinterpret_cast<U>(at(0x53E1AF)));
    geometry = reinterpret_cast<Method>(b.copy);
    return true;
}
inline bool Environment() { return (_mm_getcsr() & ~63u) == mxcsr && Control() == control; }
inline void SampleUnit(Unit& j, U unit) {
    j.getters = j.inside = false;
    if (!j.roster.Read(unit + 0x2CC) || !D(unit + 0x14)) return;
    j.model = D(D(unit + 0x14) + 8);
    if (!j.model) return;
    memcpy(j.limits, reinterpret_cast<void*>(j.model + 0x84), sizeof j.limits);
    const U lo = j.model + 0x84;
    U a = 0, b = 0;
    j.inside = j.getters = true;
    for (U i = 0; i < j.roster.n; ++i) {
        const U m = j.roster.men[i], vt = D(m);
        const float x = F(m + 0x48), z = F(m + 0x50), r = F(m + 0x58);
        j.inside &= F(lo) <= x-r && F(lo+4) <= z-r && x+r <= F(lo+8) && z+r <= F(lo+12);
        if (j.getters && (D(vt + 0xE4) != delta + 0x5CCF00 || D(vt + 0xE0) != delta + 0x5CCF10)) j.getters = false;
        if (j.getters) { a += D(m + 0x370); b += D(m + 0x374); }
    }
    j.sumA = a / j.roster.n;
    j.sumB = b / j.roster.n;
}
inline void SampleFormation(Formation& j, U agg) {
    j.ready = false;
    const U members = D(agg + 4);
    if (!members || !D(agg) || !D(D(agg) + 8)) return;
    const U model = D(D(agg) + 8), manager = D(model + 0xB0);
    j.tick = D(model + 0x58);
    // 53C183..53C1AE: roughly half the formations skip this tick. If a
    // command changes the decision, the intact owner branch runs it natively.
    if (!manager || (!*reinterpret_cast<const uint8_t*>(agg - 0x62C + 0x514) &&
        D(manager + 0x14) > 1 && ((D(agg + 8) ^ j.tick) & 1))) return;
    if (!j.roster.Read(members + 0xC) || j.roster.n < 2 || D(agg + 0x8C) > 7 || D(agg + 0x90) >= 7) return;
    memcpy(j.before, reinterpret_cast<void*>(agg), sizeof j.before);
    memcpy(j.after, j.before, sizeof j.after);
    for (U i = 0; i < j.roster.n; ++i) {
        const U m = j.roster.men[i];
        j.records[i] = {m, D(m+0x48), D(m+0x50), *reinterpret_cast<const uint16_t*>(m+0x64), D(m+0x620), D(m+0x10), D(m+0x18)};
    }
    U vector[] = {reinterpret_cast<U>(j.distances), maxMen, j.roster.n, reinterpret_cast<U>(j.records)};
    reinterpret_cast<Method>(delta + 0x53A390)(j.after, vector);
    reinterpret_cast<Method>(delta + 0x53A1D0)(j.after, vector);
    geometry(j.after, vector);
    j.ready = true;
}
inline void __fastcall Compute(void*, U i) {
    const U saved = _mm_getcsr();
    const uint16_t cw = Control();
    _mm_setcsr(mxcsr);
    __asm fldcw control
    if (i < unitCount) SampleUnit(storage->units[i], unitKeys[i]);
    else SampleFormation(storage->formations[i-unitCount], formKeys[i-unitCount]);
    __asm fldcw cw
    _mm_setcsr(saved);
}
inline void Prepare(U army) {
    End();
    mxcsr = _mm_getcsr() & ~63u; control = Control();
    if ((mxcsr & 0x1F80) != 0x1F80 || (control & 63) != 63) return;
    for (U list : {0xF0u, 0x1A4u}) {
        const U n = D(army + list), units = D(army + list + 4);
        for (U i = 0; i < n && unitCount < maxJobs; ++i) {
            const U unit = D(units + 4*i);
            unitKeys[unitCount++] = unit;
            for (U off : {0xAB0u, 0xACCu}) {
                const U size = D(unit + off), data = D(unit + off + 4);
                for (U k = 0; k < size && formCount < maxJobs; ++k) {
                    const U f = D(data + 4*k);
                    if (f && D(f) == delta + 0x13211D8 && D(f + 0x18)) formKeys[formCount++] = f + 0x62C;
                }
            }
            storage->units[unitCount-1].formEnd = formCount;
        }
    }
}
inline void Begin(U army, Dispatch dispatch, U pool) {
    Prepare(army);
    if (unitCount) dispatch(pool, reinterpret_cast<U>(&Compute), unitCount + formCount, storage);
}
inline Unit* FindUnit(U u) {
    for (U i = 0; i < unitCount; ++i) if (unitKeys[i] == u) return &storage->units[i];
    return nullptr;
}
inline bool Inside(U u) {
    Unit* j = FindUnit(u);
    const bool hit = j && j->inside && D(u + 0xAA0) && D(D(u + 0x14) + 8) == j->model &&
        !memcmp(j->limits, reinterpret_cast<void*>(j->model + 0x84), sizeof j->limits) && Environment() && j->roster.Matches(u + 0x2CC);
    Add(hit ? Bounds : BoundsFallback);
    return hit;
}
// Cover the native reset branch and the full on-miss getter loop too.
inline uint64_t fatigueBegin;
inline void __fastcall BeginFatigue(U unit) {
    fatigueBegin = Clock();
    *reinterpret_cast<U*>(unit+0xC74)=0;
}
inline void EndFatigue() {
    current[CheckFatigue] += Clock()-fatigueBegin;
}
inline __declspec(naked) void FatigueExit() {
    __asm {
        call EndFatigue
        cmp dword ptr [ebx + 0x930], 0
        ret
    }
}
inline bool __fastcall Average(U u) {
    Unit* j = FindUnit(u);
    if (j && j->getters && j->roster.Matches(u + 0x2CC)) {
        *reinterpret_cast<U*>(u + 0xC74) = j->sumA;
        *reinterpret_cast<U*>(u + 0xC70) = j->sumB;
        j->getters = false;
        Add(Fatigue);
        return true;
    }
    Add(FatigueFallback);
    return false;
}
// 57F15E is reached only on the nonempty, non-reset branch. On a miss
// replay the three displaced zeroes; the native getter loop remains intact.
inline U fatigueDone, fatigueLoop;
inline __declspec(naked) void FatigueEntry() {
    __asm {
        mov ecx, ebx
        call Average
        test al, al
        jz missed
        jmp dword ptr [fatigueDone]
    missed:
        xor ecx, ecx
        xor ebp, ebp
        xor esi, esi
        jmp dword ptr [fatigueLoop]
    }
}
inline bool __fastcall Apply(U agg, U padding) {
    auto* vector = reinterpret_cast<U*>(delta + 0x14A3ED8);
    for (U i = 0; i < formCount; ++i) if (formKeys[i] == agg) {
        Formation& j = storage->formations[i];
        if (!j.ready || vector[2] || vector[1] < j.roster.n || !Environment() ||
            memcmp(j.before, reinterpret_cast<void*>(agg), sizeof j.before)) break;
        const U model = D(D(agg) + 8), manager = D(model + 0xB0);
        if (D(model + 0x58) != j.tick || !manager || *reinterpret_cast<const uint8_t*>(manager + 0x2B44) ||
            !j.roster.Matches(D(agg + 4) + 0xC)) break;
        j.ready = false;
        // 519150 writes only the low word of the stack temporary's angle.
        auto* out = reinterpret_cast<Record*>(vector[3]);
        for (U k = 0; k < j.roster.n; ++k) {
            out[k] = j.records[k];
            out[k].angle |= padding << 16;
        }
        vector[2] = j.roster.n;
        memcpy(reinterpret_cast<void*>(agg + 12), j.after + 3, sizeof j.after - 12);
        Add(Aggregate);
        return true;
    }
    Add(AggregateFallback);
    return false;
}
} // namespace kntwr_army_samples
