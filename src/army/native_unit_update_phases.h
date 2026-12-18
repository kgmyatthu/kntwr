#pragma once
#include <windows.h>
#include <float.h>
#include <intrin.h>
#include <atomic>
#include <initializer_list>
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"
#include "clones/kntwr_clones.h"
#include "native_formation_queue.h"
#include "native_army_samples.h"
#include "native_army_queue_slots.h"
#include "native_army_settled.h"
#include "native_unit_order_trace.h"

namespace kntwr_unit_phases {
using U = uint32_t;
struct Row { uint64_t calls, total, peak; };
inline Row totals[KNTWR_UNIT_PHASE_COUNT];
inline uint8_t* code;
namespace samples = kntwr_army_samples;
inline bool timingEnabled;

// Only the tick owner enters the private copy. Publish once per tick, never
// rounding individual calls to microseconds or exposing torn pairs to the monitor.
constexpr U phaseWords = KNTWR_UNIT_PHASE_WORDS + KNTWR_QUEUE_PHASE_WORDS;
inline std::atomic<U> sequence, published[phaseWords];
inline void Publish() {
    U words[phaseWords];
    static_assert(sizeof words == sizeof totals && std::atomic<U>::is_always_lock_free);
    memcpy(words, totals, sizeof words);
    const U seq = sequence.load(std::memory_order_relaxed);
    sequence.store(seq + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    for (U i = 0; i < phaseWords; ++i) published[i].store(words[i], std::memory_order_relaxed);
    sequence.store(seq + 2, std::memory_order_release);
}
inline void Snapshot(volatile U* out, volatile U* queue) {
    const U seq = sequence.load(std::memory_order_acquire);
    if (seq & 1) return;
    U words[phaseWords];
    for (U i = 0; i < phaseWords; ++i) words[i] = published[i].load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (seq != sequence.load(std::memory_order_relaxed)) return;
    memcpy(const_cast<U*>(out), words, KNTWR_UNIT_PHASE_WORDS * sizeof(U));
    memcpy(const_cast<U*>(queue), words + KNTWR_UNIT_PHASE_WORDS, KNTWR_QUEUE_PHASE_WORDS * sizeof(U));
}

inline void Record(kntwr_unit_phase phase, uint64_t elapsed) {
    auto& row = totals[phase];
    ++row.calls;
    row.total += elapsed;
    if (elapsed > row.peak) row.peak = elapsed;
}

using Native = U (__fastcall*)(void*);
inline U imageDelta;
inline bool inQueue;
// Snapshot cumulative solver ticks before dispatch: nested calls belong to
// this callback, not to the independently slowest solve in the receipt.
struct SolveCost { uint64_t q; U iterations; };
inline SolveCost solves, queueStart;
inline U queueFormation, queueMen, queueType;
inline uint64_t peaks[3];
struct Longest {
    U va, men;
    uint64_t elapsed;
    void Note(U address, uint64_t q, U n = 0) {
        if (q > elapsed) *this = {address, n, q};
    }
};
inline Longest dominant, child;
inline uint64_t membersBegin;
inline uint64_t queueChildren;
inline void Peak(U kind, U table, U type, U men, U slot, uint64_t elapsed, SolveCost before) {
    dominant.Note(type, elapsed, men);
    samples::Callback(type,elapsed,solves.q-before.q);
    if (elapsed <= peaks[kind]) return;
    peaks[kind] = elapsed;
    const U index = kind == 0 ? samples::OtherTable : kind == 1 ? samples::FsmTable : samples::RelayoutTable;
    const U cost = samples::OtherSolveUs + 2*kind, detail = samples::OtherTick + 4*kind;
    const U total = static_cast<U>(samples::Micros(elapsed));
    const U nested = static_cast<U>(samples::Micros(solves.q - before.q));
    samples::counts[index] = table;
    samples::counts[index+1] = men;
    if (!kind) samples::counts[samples::OtherSlot] = slot;
    samples::counts[cost] = nested;
    samples::counts[cost+1] = solves.iterations - before.iterations;
    samples::counts[detail] = samples::tick;
    samples::counts[detail+1] = type;
    samples::counts[detail+2] = total;
    samples::counts[detail+3] = total >= nested ? total - nested : 0;
    if (kind != 1) {
        const U base = kind ? samples::RelayoutChild : samples::OtherChild;
        samples::counts[base] = child.va;
        samples::counts[base+1] = U(samples::Micros(child.elapsed));
    }
}
inline void QueueEnd(U table, U slot, unsigned long long elapsed, bool, U) {
    const U vt = table - imageDelta;
    const auto phase = slot != kntwr_formation_queue::kSlotLast ? KNTWR_FORM_PHASE_queue_other :
           vt == 0x1325470 ? KNTWR_FORM_PHASE_queue_r2 :
           vt == 0x1325428 ? KNTWR_FORM_PHASE_queue_command_fsm :
           vt == 0x13239F0 ? KNTWR_FORM_PHASE_queue_relayout :
           vt == 0x1324B54 ? KNTWR_FORM_PHASE_queue_order : KNTWR_FORM_PHASE_queue_other;
    const uint64_t nested = samples::current[samples::Slots]+samples::current[samples::Reissue]-queueChildren;
    samples::current[phase == KNTWR_FORM_PHASE_queue_r2 ? samples::R2 : samples::Command] +=
        elapsed >= nested ? elapsed-nested : 0;
    if (phase!=KNTWR_FORM_PHASE_queue_r2 && elapsed>=nested)
        samples::detailTime[samples::DetailIndex(phase==KNTWR_FORM_PHASE_queue_relayout ? 0x581200 : queueType)]+=elapsed-nested;
    if (phase == KNTWR_FORM_PHASE_queue_relayout) Peak(2, vt, 0x581200, queueMen, slot, elapsed, queueStart);
    else Peak(0, vt, phase == KNTWR_FORM_PHASE_queue_r2 ? 0x581AE0 : queueType, queueMen, slot, elapsed, queueStart);
    if (timingEnabled) Record(phase, elapsed);
}
inline U TimedEntry(U callback);
inline void RunQueue(void* queue, kntwr_formation_queue::EraseFn erase, kntwr_formation_queue::Probe probe) {
    const bool saved = inQueue;
    const U prior = queueMen, parent = queueFormation, type = queueType;
    const SolveCost before = queueStart;
    const auto priorChild = child;
    const auto priorMembers = membersBegin;
    const auto priorChildren = queueChildren;
    queueFormation = reinterpret_cast<U>(queue) - 0x20;
    probe.timedEntry = &TimedEntry;
    inQueue = timingEnabled;
    __try { kntwr_formation_queue::Run(queue, erase, &probe); }
    __finally {
        inQueue = saved; queueMen = prior; queueFormation = parent; queueStart = before; queueType = type;
        child = priorChild; membersBegin = priorMembers;
        queueChildren = priorChildren;
    }
}
inline U __fastcall Queue(void* queue, void*) {
    const kntwr_formation_queue::Probe probe{0, 0, nullptr, &QueueEnd};
    RunQueue(queue, reinterpret_cast<kntwr_formation_queue::EraseFn>(kntwr_formation_queue::kNativeEraseVa + imageDelta), probe);
    return 0; // EAX dead at 580B7F.
}
constexpr U prepOffset = 0x280, formOffset = 0x510, aggregateOffset = 0x6F0;
inline U Aggregate() { return reinterpret_cast<U>(code + aggregateOffset); }

// Entries used by both stock and patched images. Normalize HIGHLOW words just
// for the source pin; the copy itself retains live addresses.
struct Body {
    U va, source;
    uint8_t* copy;
    bool Pin(U size, uint64_t expected, const uint16_t* relocations = nullptr, U count = 0, U delta = imageDelta) const {
        memcpy(copy, reinterpret_cast<const void*>(source), size);
        uint64_t hash = 0xcbf29ce484222325ull;
        for (U i = 0; i < size;) {
            const bool absolute = count && *relocations == i;
            U word = copy[i];
            if (absolute) {
                memcpy(&word, copy + i, sizeof word);
                word -= delta;
                ++relocations;
                --count;
            }
            const U bytes = absolute ? 4 : 1;
            for (U j = 0; j < bytes; ++j) {
                hash = (hash ^ static_cast<uint8_t>(word)) * 0x100000001b3ull;
                word >>= 8;
            }
            i += bytes;
        }
        return !count && hash == expected;
    }
    U Target(U site) const {
        const U at = source + (site - va);
        U rel;
        memcpy(&rel, reinterpret_cast<const void*>(at + 1), sizeof rel);
        return at + 5 + rel;
    }
    void Redirect(U site, U target) const {
        uint8_t* p = copy + (site - va);
        const U rel = target - (reinterpret_cast<U>(p) + 5);
        memcpy(p + 1, &rel, sizeof rel);
    }
};

inline const kntwr_clone_set* widened;
// Optional site-38 diagnostics. The +10 generators run on the owner in
// the same live manager loop, including objectives added during that loop.
// The clean route uses the same authenticated row loops without any clocks.
namespace generation {
inline bool enabled, objectives;
constexpr U traceBytes=0x19B0, bytes=traceBytes+0x2E0;
inline U CodeSize() { return objectives ? bytes : enabled ? traceBytes : 0; }
enum Metric : U { Melee, Missile, Flank, Support, Fifth, Sixth, Native,
    MeleeRows, MissileRows, FlankRows, Primary, MeleeEligible, MissileEligible,
    FlankEligible, Engagement, ExactPolygon, Metrics };
inline uint64_t elapsed[Metrics];
inline U calls[Metrics], targets[9];
inline std::atomic<U> words[4+Metrics*2];
inline void Record(Metric which,uint64_t start) {
    elapsed[which]+=samples::Clock()-start;
    ++calls[which];
}
inline void Publish() {
    for (U i=0;i<Metrics;++i) {
        words[4+2*i]=calls[i];
        words[5+2*i]=U(samples::Micros(elapsed[i]));
    }
}
// 74A8B0 emits up to three objectives for each enemy. The prefix of
// 798800 is shared, but 790C70 reads the objective's own XZ (+58,+5C),
// not the enemy centre. Keep the order-sensitive tail (including the
// alternative route and its writes to the bid) on every invocation.
enum Stat : U { PrefixHit, PrefixMiss, GeometryHit, GeometryMiss, EnemyScan, NativeScan,
    MeleeReject, MeleeNative, MissileReject, MissileNative, GroupLookup, GroupReuse,
    FlankCalls, FlankNative, ObjectiveWords };
inline std::atomic<U> totals[ObjectiveWords];
inline U counts[ObjectiveWords], flank, epoch;
struct Centre { float x,z; };
struct Candidate {
    U stamp,unit,formation;
    Centre pose;
    U group,enemy,pairGroup;
    float distance;
    bool located,knownGroup,blocked,hasRange,canShoot;
    float range;
    U endX,endZ;
    bool queried,clear;
};
inline Candidate allies[512], opponents[512];
inline void NextObjective() {
    if (++epoch) return;
    memset(allies,0,sizeof allies);
    memset(opponents,0,sizeof opponents);
    ++epoch;
}
inline Candidate& Lookup(Candidate* table,U unit) {
    U slot=(unit*0x9e3779b9u)>>23;
    for (U i=0;i<8;++i) {
        if (table[slot].stamp!=epoch) break;
        if (table[slot].unit==unit) return table[slot];
        if (i!=7) slot=(slot+1)&511;
    }
    auto& row=table[slot];
    row={};
    row.stamp=epoch;
    row.unit=unit;
    row.formation=samples::D(unit+0xADC);
    return row;
}
inline Centre Pose(Candidate& row) {
    if (!row.located) {
        reinterpret_cast<Centre* (__thiscall*)(U,Centre*)>(imageDelta+0x654A80)(row.unit,&row.pose);
        row.located=true;
    }
    return row.pose;
}
inline bool Live(U unit) {
    const U state=samples::D(unit+0xAA0);
    return state && state!=2 && samples::D(unit+0x2CC);
}
inline bool Common(U unit,U enemy) {
    return Live(unit) && !*reinterpret_cast<const uint8_t*>(samples::D(unit+0xADC)+0x278D) &&
           Live(enemy) && samples::D(unit+0xB34)!=5;
}
inline bool Standard(U self) {
    const U vt=samples::D(self);
    return samples::D(vt)==imageDelta+0x7CF570 && samples::D(vt+4)==imageDelta+0x7CD6E0;
}
inline U __fastcall FlankPrefix(U self,float* distance,U unit,U enemy) {
    using samples::D;
    auto& a=Lookup(allies,unit);
    if (a.enemy==enemy) {
        ++counts[PrefixHit];
        *distance=a.distance;
        return a.pairGroup;
    }
    ++counts[PrefixMiss];
    a.enemy=enemy;
    a.pairGroup=UINT32_MAX;
    if (!Common(unit,enemy)) return UINT32_MAX;
    auto& b=Lookup(opponents,enemy);
    if (!a.located) {
        a.blocked=reinterpret_cast<bool (__thiscall*)(U)>(imageDelta+0x54EE90)(unit) ||
                  D(D(unit+0x2C)+0x1C)==1;
        if (a.blocked) return UINT32_MAX;
    }
    if (a.blocked || *reinterpret_cast<const uint8_t*>(b.formation+0x278D)) return UINT32_MAX;
    const auto src=Pose(a),dst=Pose(b);
    const float dx=dst.x-src.x,dz=dst.z-src.z;
    a.distance=dx*dx+dz*dz;
    if (a.distance>64800.f) return UINT32_MAX;
    const U map=D(D(D(self+4)+8)+0xB4);
    const auto region=reinterpret_cast<U (__thiscall*)(U,U)>(imageDelta+0x7F1CF0);
    // 7F1CF0 may enter 81C080's mutable navigation scratch. If either
    // endpoint needs that lookup, execute it on every native invocation.
    const auto resident=[](U f) {
        const U link=D(f+0x62C+0x11C),cell=link ? D(link+0x14) : 0;
        return cell && !*reinterpret_cast<const uint8_t*>(cell+0x232);
    };
    if (!resident(a.formation) || !resident(b.formation)) a.enemy=0;
    const U left=region(map,unit),right=region(map,enemy);
    if (D(left+8)!=D(right+8)) return UINT32_MAX;
    if (!a.knownGroup) {
        const U groups=D(D(self+0x18)+0xC);
        const U id=reinterpret_cast<U (__thiscall*)(U,U)>(imageDelta+0x7914B0)(groups,unit);
        a.group=reinterpret_cast<U (__thiscall*)(U,U)>(imageDelta+0x754690)(groups,id);
        a.knownGroup=true;
        ++counts[GroupLookup];
    } else ++counts[GroupReuse];
    *distance=a.distance;
    return a.pairGroup=a.group;
}
inline bool __fastcall Direct(U self,U,U unit,const U* end) {
    auto& a=Lookup(allies,unit);
    if (a.queried && a.endX==end[0] && a.endZ==end[1]) {
        ++counts[GeometryHit];
        return a.clear;
    }
    ++counts[GeometryMiss];
    a.endX=end[0]; a.endZ=end[1]; a.queried=true;
    return a.clear=reinterpret_cast<bool (__thiscall*)(U,U,const U*)>(
        widened->entries[KNTWR_CLONE_NEIGHBOR_790C70])(self,unit,end);
}
// Far-away melee/missile pairs used to walk the same ability lists and
// transform the same poses for every opponent. Reject only on a stock
// negative test. Keep the virtual policy, navigation, logging and mask
// operations intact for all surviving pairs and unusual formations.
inline bool RejectMelee(U self,U unit,U enemy) {
    using samples::D;
    if (!Common(unit,enemy)) return true;
    if (D(enemy+0xAE8)) return false; // 55B140 can call the formation.
    auto& a=Lookup(allies,unit);
    if (!a.hasRange) {
        const U front=a.formation+0x62C+0x9C;
        float v[3];
        reinterpret_cast<void (__thiscall*)(U,float*)>(imageDelta+0x80E9D0)(front,v);
        a.pose={v[0],v[2]};
        a.range=reinterpret_cast<float (__thiscall*)(U,U)>(imageDelta+0x79BEE0)(self,unit);
        a.hasRange=true;
    }
    const auto dst=Pose(Lookup(opponents,enemy));
    const float dx=a.pose.x-dst.x,dz=a.pose.z-dst.z;
    return dx*dx+dz*dz>a.range;
}
inline bool RejectMissile(U unit,U enemy) {
    using samples::D;
    if (!Common(unit,enemy)) return true;
    if (D(unit+0xAE8)) return false;
    auto& a=Lookup(allies,unit);
    if (!a.hasRange) {
        using Test=bool (__thiscall*)(U);
        a.canShoot=reinterpret_cast<Test>(imageDelta+0x53EFE0)(unit) &&
                   !reinterpret_cast<Test>(imageDelta+0x55C230)(unit);
        if (a.canShoot) {
            if (reinterpret_cast<Test>(imageDelta+0x56AE70)(a.formation+0x62C)) return false;
            // 798294 multiplies the unrounded x87 result before fstp.
            const U get=imageDelta+0x5646A0,multiplier=imageDelta+0x1325CF8;
            float range;
            __asm {
                mov ecx,unit
                call get
                mov edx,multiplier
                fmul dword ptr [edx]
                fstp range
            }
            a.range=range;
        }
        a.hasRange=true;
    }
    if (!a.canShoot) return true;
    // 55B220: centre distance beyond the sum of both rectangular spans.
    const U src=a.formation+0x644,dst=D(enemy+0xADC)+0x644;
    using samples::F;
    const float dx=F(src)-F(dst),dz=F(src+4)-F(dst+4);
    const float span=(F(dst+12)+F(dst+16))+(F(src+16)+F(src+12))+a.range;
    return dz*dz+dx*dx>span*span && a.range>=0 && F(src+12)>=0 && F(src+16)>=0 &&
           F(dst+12)>=0 && F(dst+16)>=0 && !*reinterpret_cast<const uint8_t*>(imageDelta+0x150CEAC);
}
inline U __cdecl PrimaryTest(U a,U b) {
    using samples::D;
    const auto start=enabled ? samples::Clock() : 0;
    // 7D061E checks all the target's contact lists, then 7D0673 the
    // source's current order. In the common empty case both are false.
    const bool empty=objectives && D(a+0xAF4+0x20)!=b && !D(b+0xACC) && D(b+0xAB0)==1 &&
                     !D(D(D(b+0xAB4))+0x74C+0x18);
    const U value=empty ? 0 : reinterpret_cast<decltype(&PrimaryTest)>(imageDelta+0x7D05F0)(a,b);
    if (enabled) Record(Primary,start);
    return value;
}
inline U __cdecl Engage(U out,U unit,U target,U mode) {
    const auto start=samples::Clock();
    const U value=reinterpret_cast<decltype(&Engage)>(imageDelta+0x7C7600)(out,unit,target,mode);
    Record(Engagement,start);
    return value;
}
inline U __fastcall MeleeTest(U self,U,U a,U b) {
    const auto start=enabled ? samples::Clock() : 0;
    const U method=samples::D(samples::D(self)+8);
    const bool skip=objectives && method==imageDelta+0x7980E0 && Standard(self) && RejectMelee(self,a,b);
    if (objectives) ++counts[skip ? MeleeReject : MeleeNative];
    const U value=skip ? 0 : reinterpret_cast<U (__thiscall*)(U,U,U)>(method)(self,a,b);
    if (enabled) Record(MeleeEligible,start);
    return value;
}
inline U __fastcall MissileTest(U self,U method,U a,U b) {
    const auto start=enabled ? samples::Clock() : 0;
    const bool skip=objectives && method==imageDelta+0x798230 && Standard(self) && RejectMissile(a,b);
    if (objectives) ++counts[skip ? MissileReject : MissileNative];
    const U value=skip ? 0 : reinterpret_cast<U (__thiscall*)(U,U,U)>(method)(self,a,b);
    if (enabled) Record(MissileEligible,start);
    return value;
}
// 79248E: EAX = target, [esp+14h] = unit, EBX = policy, ESI = +8.
__declspec(naked) inline void MissileGate() {
    __asm {
        push eax
        push dword ptr [esp+1Ch]
        mov ecx,ebx
        mov edx,esi
        call MissileTest
        ret
    }
}
inline U __fastcall FlankTest(U self,U,U a,U b,U c) {
    const auto start=enabled ? samples::Clock() : 0;
    const bool fast=objectives && flank && widened && Standard(self);
    if (objectives) ++counts[fast ? FlankCalls : FlankNative];
    const U value=reinterpret_cast<U (__thiscall*)(U,U,U,U)>(fast ? flank : imageDelta+0x798800)(self,a,b,c);
    if (enabled) Record(FlankEligible,start);
    return value;
}
template<Metric M,class... Args> U __fastcall Rows(U self,U,Args... args) {
    const auto start=samples::Clock();
    const U value=reinterpret_cast<U (__thiscall*)(U,Args...)>(targets[6+M-MeleeRows])(self,args...);
    Record(M,start);
    return value;
}
inline void __fastcall Generate(U manager) {
    using samples::D;
    constexpr U va[]={0x749E90,0x74A090,0x74A8B0,0x74AE10,0x74A260,0x74A4A0};
    for (U i=0;i<D(manager+0x80);++i) {
        const U self=D(D(manager+0x84)+4*i),method=D(D(self)+0x10);
        U slot=0;
        while (slot<_countof(va) && method!=imageDelta+va[slot]) ++slot;
        if (slot==Native || !targets[slot]) {
            slot=Native;
            if (objectives) samples::policyCounters[samples::GeneratorFallback].fetch_add(1,std::memory_order_relaxed);
        }
        if (objectives) NextObjective();
        const auto start=enabled ? samples::Clock() : 0;
        reinterpret_cast<void (__thiscall*)(U)>(slot==Native ? method : targets[slot])(self);
        if (enabled) Record(Metric(slot),start);
    }
    if (enabled) Publish();
}
inline void Bind(const Body& outer,uint8_t* dst) {
    U offset=0,index=0;
    memset(elapsed,0,sizeof elapsed);
    memset(calls,0,sizeof calls);
    const auto Pin=[&](U va,U size,uint64_t hash,std::initializer_list<uint16_t> rel,std::initializer_list<uint16_t> callsAt) {
        const Body b{va,imageDelta+va,dst+offset};
        offset+=(size+15)&~15u;
        const U id=index++;
        targets[id]=0;
        if (offset>traceBytes || !b.Pin(size,hash,rel.begin(),U(rel.size()))) return;
        for (U at:callsAt) b.Redirect(va+at,b.Target(va+at));
        targets[id]=reinterpret_cast<U>(b.copy);
    };
    Pin(0x749E90,0x1FF,0xFF8C611CFD58DDEDull,
        {0x2A, 0x88, 0xCA, 0xDC, 0xED, 0x139},
        {0x21, 0x63, 0x91, 0xA2, 0xBD, 0xC4, 0xCE, 0xF2, 0x13E, 0x14C, 0x155, 0x171, 0x192, 0x1C4, 0x1DD});
    Pin(0x74A090,0x1C3,0x9538C7CBA1F3988Eull,
        {0x51, 0x96, 0xA8, 0xB9, 0x105},
        {0x30, 0x5A, 0x6B, 0x86, 0x90, 0x9A, 0xBE, 0x10A, 0x118, 0x121, 0x13D, 0x15E, 0x18A, 0x1A1});
    Pin(0x74A8B0,0x559,0xCD582FE91DB33720ull,
        {0x8C, 0x9B, 0xD9, 0xE9, 0xFA, 0x15C, 0x1AB, 0x260, 0x270, 0x28D, 0x2E3, 0x332, 0x411, 0x41F, 0x477, 0x4C5},
        {0x3B, 0x54, 0x60, 0xC0, 0x18A, 0x1B4, 0x1C5, 0x1DF, 0x1E9, 0x214, 0x21E, 0x23E, 0x311, 0x33B, 0x34C, 0x366, 0x370, 0x39B, 0x3A5, 0x3C5, 0x3DA, 0x4A4, 0x4CE, 0x4DF, 0x4F9, 0x503, 0x52E, 0x538});
    Pin(0x74AE10,0x1D7,0x194BE974DE09C0C0ull,
        {0x9F},
        {0x5D, 0xA8, 0xB9, 0xD7, 0xE0, 0xF6, 0x10F, 0x11A, 0x125, 0x163, 0x173});
    Pin(0x74A260,0x23A,0x7034D91740E9E630ull,
        {0x28, 0x57, 0x87, 0xC0, 0x1B5},
        {0x2F, 0x46, 0x4E, 0x79, 0x8B, 0xA3, 0xC9, 0xDA, 0xF1, 0xF8, 0x104, 0x10D, 0x144, 0x155, 0x164, 0x16F, 0x198, 0x1BE, 0x1CF, 0x1E6, 0x1F6, 0x1FF});
    Pin(0x74A4A0,0x40B,0xCA058ADFF9488054ull,
        {0x6F, 0x8D, 0x9C, 0x145, 0x183, 0x1F9, 0x21F, 0x229, 0x24E, 0x258, 0x29C, 0x2CB, 0x2F7, 0x300, 0x318, 0x380},
        {0x38, 0x48, 0xF8, 0x347, 0x35F, 0x389, 0x39A, 0x3B1, 0x3C1, 0x3CD});
    Pin(0x791FD0,0x46E,0xDBA09F7228DA5F07ull,
        {0x204, 0x22C, 0x23E, 0x255, 0x2B3, 0x312, 0x324, 0x33B, 0x38A},
        {0x49, 0x6D, 0x92, 0xDE, 0xF8, 0x10F, 0x129, 0x15E, 0x183, 0x192, 0x1C5, 0x1D4, 0x230, 0x25A, 0x2B8, 0x2C9, 0x2D5, 0x2EB, 0x316, 0x340, 0x38F, 0x3A0, 0x3AC, 0x3C0, 0x3D2, 0x3E0, 0x401, 0x436});
    Pin(0x792440,0x1DD,0x01B9882CFF215024ull,
        {0x60, 0x72, 0x83, 0xCD},
        {0x29, 0x64, 0x88, 0xD2, 0xE0, 0xE9, 0xFD, 0x117, 0x138, 0x166, 0x18A, 0x19D});
    Pin(0x792620,0x1FA,0x653DAD451C05C692ull,
        {0xE2},
        {0x2C, 0x7A, 0x9A, 0xA6, 0x100, 0x118, 0x139, 0x167, 0x182, 0x19C});
    // A changed inner body rejects its entire parent; no partial copy.
    for (U i=0;i<3;++i) if (!targets[6+i]) targets[i]=0;
    const auto redirect=[](U id,U original,U site,U method,U span=5) {
        if (!targets[id]) return;
        Body b{original,0,reinterpret_cast<uint8_t*>(targets[id])};
        auto* p=b.copy+(site-original);
        *p=0xE8;
        if (span>5) memset(p+5,0x90,span-5);
        b.Redirect(site,method);
    };
    redirect(0,0x749E90,0x74A06D,enabled ? reinterpret_cast<U>(&Rows<MeleeRows,U,U>) : targets[6]);
    redirect(1,0x74A090,0x74A231,enabled ? reinterpret_cast<U>(&Rows<MissileRows,U>) : targets[7]);
    for (U site:{0x74AACEu,0x74AC55u,0x74ADE8u})
        redirect(2,0x74A8B0,site,enabled ? reinterpret_cast<U>(&Rows<FlankRows,U,U>) : targets[8]);
    redirect(6,0x791FD0,0x7920AE,reinterpret_cast<U>(&PrimaryTest));
    if (enabled) for (U site:{0x79212Eu,0x792406u}) redirect(6,0x791FD0,site,reinterpret_cast<U>(&Engage));
    redirect(6,0x791FD0,0x7922D4,reinterpret_cast<U>(&MeleeTest));
    redirect(7,0x792440,0x79248E,reinterpret_cast<U>(&MissileGate),9);
    redirect(8,0x792620,0x79269A,reinterpret_cast<U>(&FlankTest));
    U mask=0;
    for(U i=0;i<_countof(targets);++i) if(targets[i]) mask|=1u<<i;
    flank=0;
    if (objectives) {
        const Body policy{0x798800,imageDelta+0x798800,dst+traceBytes};
        constexpr uint16_t rel[]={0x9D,0x11B,0x17B};
        if (policy.Pin(0x2E0,0x3B2F8B3ECA5A5AC5ull,rel,_countof(rel))) {
            for (U at:{0x132u,0x140u,0x1DFu,0x22Eu,0x23Cu,0x250u,0x26Bu})
                policy.Redirect(policy.va+at,policy.Target(policy.va+at));
            // Two arguments already pushed. EDX points to the distance
            // at [esp+18h] after ret 8. Missing group (0) is NOT rejection.
            memcpy(policy.copy+0x18,"\x8D\x54\x24\x20\xE8\0\0\0\0\x83\xF8\xFF"
                "\x0F\x84\xAC\x02\0\0\xE9\xD0\0\0\0",23);
            policy.Redirect(0x79881C,reinterpret_cast<U>(&FlankPrefix));
            policy.Redirect(0x798A13,reinterpret_cast<U>(&Direct));
            flank=reinterpret_cast<U>(policy.copy);
        }
    }
    if (enabled) { words[0]=CodeSize(); words[1]=mask; }
    // The validated 7DB41A..43B only iterates +80/+84, then reloads ECX.
    memcpy(outer.copy+0xBA,"\x8B\xCE\xE8\0\0\0\0\xEB\x18",9);
    outer.Redirect(0x7DB41C,reinterpret_cast<U>(&Generate));
}
} // namespace generation
namespace corridor {
// Only the generation loop (7DB41A..43B), before commitments and orders.
// Neither map occupancy nor terrain changes here. No planner code is run
// on a helper; no cached pointer or result crosses a generation.
struct Position { U stamp,map,mode,args[15],result[5]; };
inline Position positions[1024];
inline void ResetTrace() {
    for(auto& word:generation::words) word=0;
    memset(generation::counts,0,sizeof generation::counts);
    for(auto& word:generation::totals) word=0;
    generation::words[2]=sizeof positions;
    generation::words[3]=sizeof generation::words+sizeof generation::targets+
                         sizeof generation::elapsed+sizeof generation::calls;
}
inline U stamp;
inline std::atomic<U> owner;
inline uint64_t endpointQ,routeQ,collectQ;
inline bool Generating() {
    return owner.load(std::memory_order_relaxed)==GetCurrentThreadId();
}
inline void Begin() {
    if (!samples::regeneration || !widened) return;
    if (!++stamp) { memset(positions,0,sizeof positions); ++stamp; }
    endpointQ=routeQ=collectQ=0;
    owner.store(GetCurrentThreadId(),std::memory_order_relaxed);
}
inline void End() {
    if (!Generating()) return;
    owner.store(0,std::memory_order_relaxed);
    if (generation::objectives)
        for (U i=0;i<generation::ObjectiveWords;++i)
            generation::totals[i].store(generation::counts[i],std::memory_order_relaxed);
    if (!generation::enabled) return;
    samples::RecordRegen(samples::EndpointsUs,U(samples::Micros(endpointQ)));
    samples::RecordRegen(samples::RoutesUs,U(samples::Micros(routeQ)));
    samples::RecordRegen(samples::CollectUs,U(samples::Micros(collectQ)));
}
inline U __fastcall PositionAt(U map,U edx,U out,const U* args,U mode) {
    const auto native=reinterpret_cast<decltype(&PositionAt)>(imageDelta+0x7FCA40);
    if (!Generating() || args[4] || args[6]) return native(map,edx,out,args,mode);
    const auto start=generation::enabled ? samples::Clock() : 0;
    const U hash=(args[0]*0x9e3779b9u+args[1]*0x85ebca6bu)>>22;
    auto& e=positions[hash];
    // The two 7CFA50 call sites initialize 39h bytes, with byte and word
    // fields at +14, +20, +30, +38. Never key on stack padding.
    U key[15];
    memcpy(key,args,0x38);
    key[5]&=255; key[8]&=65535; key[12]&=255;
    key[14]=reinterpret_cast<const uint8_t*>(args)[0x38];
    if (e.stamp==stamp && e.map==map && e.mode==mode && !memcmp(key,e.args,sizeof key)) {
        memcpy(reinterpret_cast<void*>(out),e.result,sizeof e.result);
        samples::RecordRegen(samples::PositionHit);
    } else {
        native(map,edx,out,args,mode);
        e.stamp=stamp; e.map=map; e.mode=mode;
        memcpy(e.args,key,sizeof key);
        memcpy(e.result,reinterpret_cast<void*>(out),sizeof e.result);
        samples::RecordRegen(samples::PositionMiss);
    }
    if (generation::enabled) endpointQ+=samples::Clock()-start;
    return out;
}
inline U __fastcall Reachable(U state,U edx,U from,U to,U context) {
    const auto native=reinterpret_cast<decltype(&Reachable)>(imageDelta+0x7F6E80);
    if (!Generating()) return native(state,edx,from,to,context);
    const auto start=generation::enabled ? samples::Clock() : 0;
    const U result=native(state,edx,from,to,context);
    if (generation::enabled) routeQ+=samples::Clock()-start;
    samples::RecordRegen(from==to ? samples::SameCell : samples::FindRoute);
    return result;
}
} // namespace corridor

// 7496E0 commits one bid at a time, then revisits every unassigned unit.
// Preserve its native top-two scan, ties, eligibility, commits and retries.
// Scores are rounded to float at 74987C. Only reuse within this one call:
// poses, orders and abilities are invariant until the later 75CBB0/752190.
namespace bids {
using ScoreFn=float (__thiscall*)(U,U,U);
using ResolveFn=void (__thiscall*)(U);
struct Inputs {
    U bid, unit, objective, method, mask, power, priority, assigned, required, enabled, engaged, flank;
};
struct Entry { U generation; Inputs key; float score; };
inline Entry entries[16384];
inline U generation, entry, resolve, hits, misses;
inline volatile LONG active;
inline Inputs Key(U objective,U method,U bid,U unit) {
    using samples::D;
    const bool melee=method==imageDelta+0x7D0D10;
    const U target=melee ? D(objective+0x5C) : 0;
    return {bid,unit,objective,method,D(bid+4),D(bid+0x38),D(objective+0x34),D(objective+0x38),
        D(objective+0x3C),D(objective+8),target ? D(target+0xB60) : 0,
        melee ? U(*reinterpret_cast<const uint8_t*>(objective+0x74)) : 0};
}
inline Entry& Cache(U bid) { return entries[(bid*2654435761u)>>18]; }
// No worker touches the resolver hash, logger or commit callbacks. Evaluate
// into unique rows, then merge on the owner in offer order. A newly added
// bid or changed pressure/mask must go through Score again.
struct Batch {
    Entry rows[4096];
    U csr;
    uint16_t control;
};
inline Batch batch;
inline void __fastcall Evaluate(void* context,U i) {
    auto& work=*static_cast<Batch*>(context);
    auto& row=work.rows[i];
    const auto& k=row.key;
    const U csr=_mm_getcsr();
    const uint16_t old=samples::Control(), desired=work.control;
    _mm_setcsr(work.csr);
    __asm fldcw desired
    row.score=reinterpret_cast<ScoreFn>(k.method)(k.objective,k.bid,k.unit);
    __asm fldcw old
    _mm_setcsr(csr);
}
inline bool Prime(U manager) {
    using samples::D;
    const auto& route=kntwr_army_queue_slots::solverRows;
    if (!route.dispatch || D(manager+0x6C)>samples::maxJobs) return false;
    U n=0;
    for (U i=0;i<D(manager+0x6C);++i) {
        const U row=D(D(manager+0x70)+4*i);
        if (*reinterpret_cast<const uint8_t*>(row+0x69)) continue;
        const U unit=D(row+0x60);
        for (U k=0;k<D(row+0x10);++k) {
            const U bid=D(D(row+0x14)+4*k), obj=D(bid), vt=D(obj), method=D(vt+0x14);
            switch (vt-imageDelta) {
            case 0x1343FE4: if (method!=imageDelta+0x7D0D10) return false; break;
            case 0x1344058: if (method!=imageDelta+0x7D1510) return false; break;
            case 0x13440CC: if (method!=imageDelta+0x7D1D80) return false; break;
            case 0x1344140: case 0x13441B4: case 0x1344228: continue;
            default: return false;
            }
            if (n==_countof(batch.rows)) return false;
            batch.rows[n++]={generation,Key(obj,method,bid,unit),0};
        }
    }
    if (n<16) return false;
    batch.control=samples::Control();
    batch.csr=_mm_getcsr()&~63u;
    if ((batch.control&63)!=63 || (batch.csr&0x1F80)!=0x1F80) return false;
    route.dispatch(route.pool,reinterpret_cast<U>(&Evaluate),n,&batch);
    for (U i=0;i<n;++i) Cache(batch.rows[i].key.bid)=batch.rows[i];
    return true;
}
inline float Score(U objective,U method,U bid,U unit) {
    const auto fn=reinterpret_cast<ScoreFn>(method);
    const U vt=samples::D(objective)-imageDelta;
    const bool melee=vt==0x1343FE4 && method==imageDelta+0x7D0D10;
    const bool missile=vt==0x1344058 && method==imageDelta+0x7D1510;
    const bool support=vt==0x13440CC && method==imageDelta+0x7D1D80;
    if (!melee && !missile && !support) {
        // Known constant scorers need no caching. An unknown objective can
        // have an arbitrary commit method: discard the current pass.
        if (vt!=0x1344140 && vt!=0x13441B4 && vt!=0x1344228) ++generation;
        ++misses;
        return fn(objective,bid,unit);
    }
    // 7CF5A0 may change *other* objectives via 78B250 and add new bids.
    // Check the actual pressure and engagement mask, not just the winner.
    const Inputs key=Key(objective,method,bid,unit);
    auto& e=Cache(bid);
    if (e.generation==generation && !memcmp(&e.key,&key,sizeof key)) {
        ++hits;
        return e.score;
    }
    ++misses;
    const float score=fn(objective,bid,unit);
    e={generation,key,score};
    return score;
}
// 749700..749C74, logger off. Each accepted row takes its preferred
// objective. Resolve the row with the most to lose from its second choice
// first, keeping the first bid and first row on equal scores and gaps.
inline void __fastcall Match(U manager) {
    using samples::D;
    using Eligible=bool (__thiscall*)(U,U,U,float);
    using Commit=void (__thiscall*)(U,U,U,U);
    // A 7CF7C0 commit only adds pressure (+38) and increments a count
    // (+48). None of the four classes using that commit reads either
    // field, and the pressure-sensitive classes belong to other objects.
    // Keep entire top-two results through such a run; any other commit
    // may also change the set of offers and must rescan the rows.
    struct Choice { U bid; float gap; };
    Choice choices[samples::maxJobs];
    bool reuse=false;
    for (;;) {
        U winner=0, offer=0;
        float gap=-1;
        bool stable=D(manager+0x6C)<=_countof(choices);
        for (U i=0; i<D(manager+0x6C); ++i) {
            const U row=D(D(manager+0x70)+4*i);
            if (*reinterpret_cast<const uint8_t*>(row+0x69)) continue;
            if (reuse) {
                const auto& c=choices[i];
                hits+=D(row+0x10);
                if (c.bid && c.gap>gap) { gap=c.gap; winner=row; offer=c.bid; }
                continue;
            }
            const U unit=D(row+0x60);
            float best=0, next=0;
            U choice=0;
            for (U k=0; k<D(row+0x10); ++k) {
                const U bid=D(D(row+0x14)+4*k), obj=D(bid), vt=D(obj);
                const U fn=D(vt+0x14), eligible=D(vt+0x18);
                const U table=vt-imageDelta;
                if (table!=0x1343FE4 && table!=0x1344058 && table!=0x13440CC &&
                    table!=0x1344140 && table!=0x13441B4 && table!=0x1344228) stable=false;
                const float score=fn==imageDelta+0x7D1D60 ? samples::F(imageDelta+0x1325D1C) :
                    fn==imageDelta+0x7D1D70 ? samples::F(imageDelta+0x1325D14) :
                    Score(obj,fn,bid,unit);
                if (eligible!=imageDelta+0x5D7BF0 && !reinterpret_cast<Eligible>(eligible)(obj,unit,bid,score)) continue;
                if (score>best) { next=best; best=score; choice=bid; }
                else if (score>next) next=score;
            }
            if (stable) choices[i]={choice,best-next};
            if (choice && best-next>gap) { gap=best-next; winner=row; offer=choice; }
        }
        if (!winner) return;
        *reinterpret_cast<U*>(winner+0x5C)=offer;
        *reinterpret_cast<uint8_t*>(winner+0x69)=1;
        const U obj=D(offer);
        const U commit=D(D(obj)+0x1C);
        reuse=stable && commit==imageDelta+0x7CF7C0;
        reinterpret_cast<Commit>(commit)(obj,offer,D(winner+0x60),0);
        --*reinterpret_cast<U*>(manager+0x90);
    }
}
inline void __fastcall Resolve(U manager) {
    if (*reinterpret_cast<const uint8_t*>(imageDelta+0x150CEAC) || _InterlockedCompareExchange(&active,1,0)) {
        samples::Count(samples::ResolveFallback);
        reinterpret_cast<ResolveFn>(imageDelta+0x7496E0)(manager);
        return;
    }
    __try {
        if (!++generation) { memset(entries,0,sizeof entries); ++generation; }
        hits=misses=0;
        const auto start=samples::Clock();
        if (samples::projected) samples::Note(Prime(manager) ? samples::BidBatch : samples::BidSerial);
        reinterpret_cast<ResolveFn>(resolve)(manager);
        samples::Note(samples::PlannerResolve,U(samples::Micros(samples::Clock()-start)));
        samples::Count(samples::ResolveCalls);
        samples::Count(samples::BidHits,hits);
        samples::Count(samples::BidMiss,misses);
    } __finally { _InterlockedExchange(&active,0); }
}
inline U planner;
inline uint64_t started, sum;
inline U __fastcall Plan(U manager) {
    const auto start=samples::Clock();
    const U result=reinterpret_cast<U (__thiscall*)(U)>(planner)(manager);
    const auto elapsed=samples::Clock()-start;
    sum+=elapsed;
    const auto us=samples::Micros(sum);
    samples::Note(samples::PlannerCalls);
    samples::projection[samples::PlannerSumLo]=U(us);
    samples::projection[samples::PlannerSumHi]=U(us>>32);
    const U duration=U(samples::Micros(elapsed));
    if (duration>samples::projection[samples::PlannerMax]) samples::projection[samples::PlannerMax]=duration;
    return result;
}
template<U Va,samples::Projection Metric> U __fastcall Phase(U self) {
    const auto begin=samples::Clock();
    if constexpr (Va==0x7492A0) {
        corridor::End();
        samples::Note(samples::PlannerGenerate,U(samples::Micros(begin-started)));
    }
    const U result=reinterpret_cast<U (__thiscall*)(U)>(imageDelta+Va)(self);
    const auto end=samples::Clock();
    if constexpr (Va==0x7C53F0) { started=end; corridor::Begin(); }
    samples::Note(Metric,U(samples::Micros(end-begin)));
    return result;
}
constexpr U bytes=0x220+0x6A8;
inline void Bind(uint8_t* base) {
    const Body outer{0x7DB360,imageDelta+0x7DB360,base};
    const Body inner{0x7496E0,imageDelta+0x7496E0,base+0x220};
    constexpr uint16_t outerRel[]={0x40,0x4E,0x5F,0x8F,0x103,0x111,0x122,0x14C};
    constexpr uint16_t innerRel[]={0x24,0x57,0x6C,0x7D,0xB7,0xE5,0xF7,0x108,0x128,0x198,0x1C4,0x1CB,
        0x1D2,0x1D9,0x1EB,0x1FC,0x24B,0x29F,0x2AD,0x2BE,0x2DA,0x317,0x325,0x336,0x352,0x3A2,
        0x3B0,0x3C1,0x3DD,0x44C,0x45A,0x46B,0x487,0x509,0x51B,0x52C,0x568,0x595,0x5A3,0x5B4,0x5E1,0x63C};
    if (!outer.Pin(0x218,0x488090BE37A3F2C2ull,outerRel,_countof(outerRel)) ||
        !inner.Pin(0x6A8,0xD2BA8A9BDC2A3CC5ull,innerRel,_countof(innerRel))) {
        samples::Count(samples::ResolveFallback);
        return;
    }
    for (U s:{0x7DB3A4u,0x7DB3C4u,0x7DB3F4u,0x7DB402u,0x7DB40Bu,0x7DB415u,0x7DB43Du,0x7DB44Bu,0x7DB456u,
              0x7DB45Du,0x7DB467u,0x7DB487u,0x7DB4B1u,0x7DB4BFu,0x7DB4C8u,0x7DB4FAu,0x7DB505u,0x7DB54Au,0x7DB555u})
        outer.Redirect(s,outer.Target(s));
    // Leave the manager stack frame and secondary artillery pass intact.
    // ECX still contains the manager after the original prologue.
    inner.copy[0x20]=0xE8;
    inner.Redirect(0x749700,reinterpret_cast<U>(&Match));
    inner.copy[0x25]=0xE9;
    inner.Redirect(0x749705,reinterpret_cast<U>(inner.copy)+0x608);
    outer.Redirect(0x7DB444,reinterpret_cast<U>(&Resolve));
    if (generation::CodeSize()) generation::Bind(outer,base+bytes);
    resolve=reinterpret_cast<U>(inner.copy);
    outer.Redirect(0x7DB415,reinterpret_cast<U>(&Phase<0x7C53F0,samples::PlannerReset>));
    outer.Redirect(0x7DB43D,reinterpret_cast<U>(&Phase<0x7492A0,samples::PlannerLocked>));
    outer.Redirect(0x7DB44B,reinterpret_cast<U>(&Phase<0x76D9E0,samples::PlannerValidate>));
    outer.Redirect(0x7DB456,reinterpret_cast<U>(&Phase<0x75CBB0,samples::PlannerOrders>));
    outer.Redirect(0x7DB45D,reinterpret_cast<U>(&Phase<0x752190,samples::PlannerOrders>));
    sum=0;
    planner=reinterpret_cast<U>(outer.copy);
    entry=reinterpret_cast<U>(&Plan);
}
} // namespace bids

template<U Site, kntwr_unit_phase Phase, class... Args> struct Call {
    using TargetFn = U (__fastcall*)(void*, void*, Args...);
    static inline TargetFn target;
    static U __fastcall Gate(void* self, void* edx, Args... args) {
        U table = 0, men = 0, type = 0;
        SolveCost before{};
        uint64_t children=0;
        if constexpr (Phase == KNTWR_FORM_PHASE_fsm) {
            before = solves;
            children=samples::current[samples::Slots]+samples::current[samples::Reissue];
            const U state = reinterpret_cast<U>(self);
            // 580990: inactive storage has no live vtable. Never read it
            // after dispatch; the native state may delete itself.
            if (*reinterpret_cast<const uint8_t*>(state + 0x88) == 1) {
                const U vt = samples::D(state + 8);
                table = vt - imageDelta;
                type = samples::D(vt + (*reinterpret_cast<const uint8_t*>(state + 0x89) ? 8 : 4)) - imageDelta;
                men = samples::D(state - 0x480 + 0x18);
            }
        }
        LARGE_INTEGER begin, end;
        QueryPerformanceCounter(&begin);
        const U result = target(self, edx, args...);
        QueryPerformanceCounter(&end);
        const uint64_t elapsed = end.QuadPart - begin.QuadPart;
        if constexpr (Site==0x57F08E || Site==0x57F099 || Site==0x57F138 || Site==0x580B85 ||
                      Site==0x582002 || Site==0x58202E || Site==0x58214A) {
            constexpr U index=Site==0x57F08E ? 0 : Site==0x57F099 ? 1 : Site==0x57F138 ? 2 :
                              Site==0x580B85 ? 3 : Site==0x582002 ? 4 : Site==0x58202E ? 5 : 6;
            samples::detailTime[index]+=elapsed;
            if (!timingEnabled) return result;
        }
        if constexpr (Phase == KNTWR_FORM_PHASE_fsm) {
            const auto nested=samples::current[samples::Slots]+samples::current[samples::Reissue]-children;
            samples::current[samples::Fsm] += elapsed-nested;
            if (table) Peak(1, table, type, men, 0, elapsed, before);
            if (!timingEnabled) return result;
        }
        if constexpr (Phase == KNTWR_FORM_PHASE_aggregate) {
            samples::current[samples::Geometry] += elapsed;
            if (!timingEnabled) return result;
        }
        if constexpr (Site == 0x581235) {
            child.Note(0x57AFC0, elapsed);
            if (!timingEnabled) return result;
        }
        Record(Phase, elapsed);
        return result;
    }
    static bool Bind(const Body& body, U entry = 0) {
        if (body.copy[Site - body.va] != (Site == 0x57F2F5 ? 0xE9 : 0xE8)) return false;
        target = reinterpret_cast<TargetFn>(entry ? entry : body.Target(Site));
        body.Redirect(Site, reinterpret_cast<U>(&Gate));
        return true;
    }
};

inline uint64_t Clock() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

inline uint64_t gatherStart, rebuildStart;
inline U gatherDone, gatherLoop;
inline bool __fastcall BeginGather(U agg, U padding) {
    if (samples::storage && samples::Apply(agg, padding)) return true;
    if (timingEnabled) gatherStart = Clock();
    return false;
}
// At 53C1D4 all volatile registers are dead. Replay the two displaced loads.
inline __declspec(naked) void GatherEntry() {
    __asm {
        mov ecx, edi
        movzx edx, word ptr [esp+0x1E]
        call BeginGather
        test al, al
        jz gather
        jmp dword ptr [gatherDone]
    gather:
        mov eax, [edi+4]
        mov esi, [eax+0x10]
        jmp dword ptr [gatherLoop]
    }
}
inline U __fastcall EndGather(void* self, void* edx, U records) {
    Record(KNTWR_FORM_PHASE_aggregate_gather, Clock() - gatherStart);
    return reinterpret_cast<U (__fastcall*)(void*,void*,U)>(0x53A390 + imageDelta)(self, edx, records);
}

constexpr U r2Offset = aggregateOffset + 0x250, pathOffset = r2Offset + 0xD0;
constexpr U helperOffset = pathOffset + 0x70, applyOffset = helperOffset + 0x40, relayoutOffset = applyOffset + 0x150;
inline uint64_t R2Children() {
    uint64_t sum = 0;
    for (U i = KNTWR_FORM_PHASE_r2_path; i < KNTWR_FORM_PHASE_r2_other; ++i) sum += totals[i].total;
    return sum;
}
inline U __fastcall R2(void* command) {
    const uint64_t before = R2Children(), begin = Clock();
    const U result = reinterpret_cast<Native>(code + r2Offset)(command);
    const uint64_t elapsed = Clock() - begin, children = R2Children() - before;
    Record(KNTWR_FORM_PHASE_r2_other, elapsed >= children ? elapsed - children : 0);
    return result;
}
// 564870 has one direct call: preserve the native state-machine dispatch,
// including the live transition, exit, enter and tick methods.
inline U __fastcall CommandTick(void* command) {
    const U p = reinterpret_cast<U>(command);
    const auto begin = Clock();
    const U result = reinterpret_cast<Native>(imageDelta + 0x10FBBD0)(reinterpret_cast<void*>(p + 0x18));
    child.Note(0x10FBBD0, Clock() - begin);
    const uint8_t done = !static_cast<uint8_t>(result);
    *reinterpret_cast<uint8_t*>(p + 0xC) = done;
    return (result & ~255u) | done;
}
inline U __fastcall FindOrder(void* command) {
    using samples::D;
    const U cmd=reinterpret_cast<U>(command), f=D(cmd+4), unit=D(f+0x510);
    const auto* j=samples::FindUnit(unit);
    if (j) {
        const auto& c=j->candidates;
        if (c.order==cmd && c.formation==f && D(cmd+0x30)==c.prior && samples::CurrentEnemies(c,unit) &&
            D(f+0x670)==c.radius && !memcmp(c.box,reinterpret_cast<void*>(f+0x644),sizeof c.box) &&
            samples::CurrentGeometry(c,false,true)) {
            unit_orders::Target(unit,c.prior,c.chosen,true);
            *reinterpret_cast<U*>(cmd+0x30)=c.chosen;
            samples::Note(samples::Orders);
            return CommandTick(command);
        }
    }
    samples::Note(samples::OrdersMiss);
    const U before=D(cmd+0x30);
    const U result=reinterpret_cast<Native>(imageDelta+0x5819D0)(command);
    unit_orders::Target(unit,before,D(cmd+0x30),false);
    return result;
}
inline U __fastcall ObserveOrder(void* command) {
    const U cmd=reinterpret_cast<U>(command);
    const U before=samples::D(cmd+0x30), unit=samples::D(samples::D(cmd+4)+0x510);
    const U result=reinterpret_cast<Native>(unit_orders::delta+0x5819D0)(command);
    unit_orders::Target(unit,before,samples::D(cmd+0x30),false);
    return result;
}
inline U TimedEntry(U callback) {
    queueStart = solves;
    queueChildren = samples::current[samples::Slots]+samples::current[samples::Reissue];
    child = {};
    membersBegin = 0;
    queueMen = samples::D(queueFormation + 0x18);
    queueType = callback==reinterpret_cast<U>(&ObserveOrder) ? 0x5819D0 : callback-imageDelta;
    if (queueType == 0x564870) return reinterpret_cast<U>(&CommandTick);
    if (queueType == 0x5819D0 && samples::projected) return reinterpret_cast<U>(&FindOrder);
    if (queueType == 0x581200) {
        kntwr_army_queue_slots::Invalidate(queueFormation);
        return reinterpret_cast<U>(code + relayoutOffset);
    }
    if (timingEnabled && queueType == 0x581AE0) return reinterpret_cast<U>(&R2);
    return callback; // In particular, keep the solver/census owner gate.
}
using Generator = U (__fastcall*)(void*,void*,U,U,U,U);
inline Generator consume;
inline U __fastcall Generate(void* layout, void* edx, U out, U container, U width, U men) {
    const auto generator = consume ? consume : (*reinterpret_cast<Generator**>(layout))[9];
    const uint64_t begin = Clock();
    const U result = generator(layout, edx, out, container, width, men);
    const auto elapsed = Clock() - begin;
    samples::current[samples::Slots] += elapsed;
    if (timingEnabled) Record(KNTWR_FORM_PHASE_r2_generate, elapsed);
    return result;
}
using Assignment = Call<0x555CEB, KNTWR_FORM_PHASE_r2_assign, U,U,U,U>;
inline U __fastcall Assign(void* formation, void* edx, U slots, U flag, U entries, U selected) {
    const U result = Assignment::Gate(formation, edx, slots, flag, entries, selected);
    rebuildStart = Clock();
    return result;
}
using Distance = Call<0x555DCC, KNTWR_FORM_PHASE_r2_distance, U,U>;
inline U __fastcall Scan(void* formation, void* edx, U slots, U threshold) {
    Record(KNTWR_FORM_PHASE_r2_rebuild, Clock() - rebuildStart);
    return Distance::Gate(formation, edx, slots, threshold);
}
inline U __cdecl FreeSlots(U data) {
    const uint64_t begin = Clock();
    const U result = reinterpret_cast<U (__cdecl*)(U)>(0xFF7EF0 + imageDelta)(data);
    Record(KNTWR_FORM_PHASE_r2_free, Clock() - begin);
    return result;
}
// No clocks inside the member loop. Attribute its entire interval separately
// from slot construction and the virtual tail which assigns ranged targets.
// 57E1F0 returns a stored float selected by unit ability 4 and the
// unit type. Reuse that lookup within this command, never across calls.
inline U thresholdUnit;
inline float threshold;
inline float __fastcall RelayoutThreshold(U unit) {
    if (thresholdUnit!=unit) {
        threshold=reinterpret_cast<float (__thiscall*)(U)>(imageDelta+0x57E1F0)(unit);
        thresholdUnit=unit;
        samples::Count(samples::ThresholdMiss);
    } else samples::Count(samples::Threshold);
    return threshold;
}
inline U __fastcall RelayoutGenerate(void* layout, void* edx, U out, U container, U width, U men) {
    const auto fn = (*reinterpret_cast<Generator**>(layout))[9];
    const auto start = Clock();
    const U result = fn(layout, edx, out, container, width, men);
    thresholdUnit=0;
    if (unit_orders::stream && men && queueFormation)
        unit_orders::Issue(queueFormation,0x13239F0,OrderRelayout,0x581353);
    membersBegin = Clock();
    child.Note(reinterpret_cast<U>(fn)-imageDelta, membersBegin-start);
    return result;
}
inline U __cdecl RelayoutFree(U data) {
    const auto start = Clock();
    child.Note(0x581353, start-membersBegin);
    membersBegin = 0;
    const U result = reinterpret_cast<U (__cdecl*)(U)>(0xFF7EF0 + imageDelta)(data);
    child.Note(0xFF7EF0, Clock()-start);
    return result;
}
template<U Slot> U __fastcall RelayoutMethod(void* command) {
    const auto fn = (*reinterpret_cast<Native**>(command))[Slot];
    const auto start = Clock();
    if constexpr (Slot == 14) {
        // 581541 skips Free on an empty vector.
        if (membersBegin) child.Note(0x581353, start-membersBegin);
    }
    const U result = fn(command);
    child.Note(reinterpret_cast<U>(fn)-imageDelta, Clock()-start);
    return result;
}
inline U __fastcall Periodic(void* self, void* edx, U path, U width) {
    const auto start = Clock();
    const U result = reinterpret_cast<U (__fastcall*)(void*,void*,U,U)>(imageDelta+0x557BC0)(self, edx, path, width);
    child.Note(0x557BC0, Clock()-start);
    return result;
}
// 555CF0..555DBC: no growth, callbacks or destructors when capacity
// suffices. Publish rows once and keep the original distance/free tail.
inline U rebuildDone, rebuildNative;
inline bool __fastcall Rebuild(U f) {
    auto* form = reinterpret_cast<U*>(f);
    const U n = form[0x520/4];
    if (n > form[0x14/4]) return false;
    auto* men = reinterpret_cast<U*>(form[0x1C/4]);
    const auto* entries = reinterpret_cast<const U*>(form[0x524/4]);
    for (U i=0; i<n; ++i) men[i] = entries[3*i];
    form[0x18/4] = n;
    return true;
}
inline __declspec(naked) void RebuildEntry() {
    __asm {
        mov ecx, esi
        call Rebuild
        test al, al
        jnz done
        mov ebp, [esi+0x524]
        jmp dword ptr [rebuildNative]
    done:
        jmp dword ptr [rebuildDone]
    }
}
constexpr U ordersOffset = relayoutOffset + 0x380;
inline U submit, submissions, fastSubmissions;
inline uint64_t orderBegin;
inline void __fastcall BeginOrders(U n) {
    samples::Add(samples::Reissues);
    samples::counts[samples::ReissueMen].fetch_add(n,std::memory_order_relaxed);
    submissions = fastSubmissions = 0;
    orderBegin = Clock();
}
inline U orderDone;
// 6533E0, 7E40F0 and 7E3A50 immediately replace a movement request.
// 7EDF70(1) only writes a vtable that the constructor overwrites again.
// Other request types still own their destructor and stay fully native.
inline U __fastcall SubmitEntry(U man,U edx,U order) {
    ++submissions;
    auto* bytes=reinterpret_cast<uint8_t*>(man);
    auto* request=reinterpret_cast<U*>(man+0x2D4);
    if (!samples::settled || (bytes[0x35B]==1 && *request!=0x13493B8+imageDelta)) {
        return reinterpret_cast<U(__fastcall*)(U,U,U)>(submit)(man,edx,order);
    }
    ++fastSubmissions;
    const U latch=man+0x2CC;
    const U model=samples::D(samples::D(latch)+0x28);
    auto& sequence=*reinterpret_cast<U*>(samples::D(model+8)+0x5C);
    request[0]=0x13493B8+imageDelta; request[1]=sequence++;
    request[2]=latch; request[3]=samples::D(latch+4);
    bytes[0x2E4]=0; request[5]=0; request[6]=model; request[7]=0;
    // Leave the native padding following request+10 and +34 untouched.
    memcpy(request+8,reinterpret_cast<void*>(order),0x16);
    memcpy(request+14,reinterpret_cast<void*>(order+0x18),0x12);
    bytes[0x35B]=1; bytes[0x35C]=0;
    return reinterpret_cast<U>(request);
}
// Consume only a straight run with no callbacks or path-list writes.
// Resume at the first region lookup, request virtual, diagnostic display
// or actual cache assignment. Keep the selected cursor move in order.
inline U __fastcall StraightOrders(U command,U* frame) {
    const U n=frame[0x8C/4];
    unit_orders::Path(command,frame);
    BeginOrders(n);
    const auto* c=reinterpret_cast<const uint8_t*>(command);
    const bool directed=samples::D(command+0x20)!=0;
    if (!samples::settled || (directed && !samples::ringMoves) ||
        *reinterpret_cast<uint8_t*>(samples::D(samples::D(samples::D(command+0x14)+8)+0xB0)+0x23A0)) return 0;
    // 5516D0 tests the same terminal segment and length for every slot.
    // Leave the first actual cache assignment and every later effect in
    // native order. The selected man's update writes command+34, not node.
    const U node=frame[0xD0/4];
    const bool terminal=directed && node && !samples::D(node+8);
    const float terminalDistance=terminal ? samples::F(command+0x40) : 0.f;
    if (directed && (!node || !samples::D(command+0x78) ||
        (terminal && (samples::F(reinterpret_cast<U>(frame)+0xD4)>=1 ||
            terminalDistance>reinterpret_cast<float (__thiscall*)(U)>(imageDelta+0x7FE8A0)(node))))) return 0;
    const U selected=c[0x3C] ? n : samples::D(command+0x30);
    const bool force=(frame[0xF8/4]&255)!=0;
    const auto* men=reinterpret_cast<const U*>(samples::D(samples::D(command+4)+0x1C));
    U order[11]{};
    order[5]=frame[0x70/4]; order[7]=samples::D(command+0x24);
    order[8]=frame[0xE0/4]; order[9]=frame[0x60/4];
    order[10]=0x100;
    if (c[0x28] && frame[0xD0/4] && !samples::D(frame[0xD0/4]+8) && samples::F(reinterpret_cast<U>(frame)+0xD4)>=1)
        order[10]=0x101;
    U i=0;
    for (;i<n;++i) {
        const U man=men[i];
        const auto* m=reinterpret_cast<const uint8_t*>(man);
        if (!force) {
            if (m[0x35B]==1 && m[0x2E4]!=1) {
                if (samples::D(man+0x224)) break; // 8118F0 may call virtual +2C
            } else if (c[0x3C] || !m[0x35B] || samples::D(man+0x2F0)!=1) continue;
        }
        const U slot=frame[0x48/4]+i*36;
        if (!*reinterpret_cast<const uint8_t*>(slot) || samples::D(slot+0x14) ||
            (m[0x35B]==1 && samples::D(man+0x2D4)!=imageDelta+0x13493B8)) break;
        if (directed) {
            if (*reinterpret_cast<uint8_t*>(samples::D(command+0x78)+samples::D(man+0x1F4))) break;
            if (terminal) {
                const float x=samples::F(slot+4)-samples::F(node+0x8C);
                const float z=samples::F(slot+12)-samples::F(node+0x90);
                if (z*(-samples::F(node+0x98))+x*(-samples::F(node+0x94))>=terminalDistance) break;
            }
        }
        memcpy(order,reinterpret_cast<const void*>(slot+4),20);
        SubmitEntry(man,0,reinterpret_cast<U>(order));
        if (i==selected) {
            // 58565A..5856F2. With no parent frame the transformed point
            // is the slot itself. 7E3AA0 just set the request mode to 0.
            const float x=samples::F(slot+4)-samples::F(man+0x48);
            const float z=samples::F(slot+12)-samples::F(man+0x50);
            const float radius=samples::F(reinterpret_cast<U>(frame)+0x5C)*0.25f;
            if (radius*radius>x*x+z*z)
                reinterpret_cast<void (__thiscall*)(U,U,U)>(imageDelta+0x7F0790)(command+0x34,order[8],0);
        }
    }
    if (directed && fastSubmissions) {
        samples::Ring(samples::StraightUnits);
        samples::Ring(samples::StraightMen,fastSubmissions);
    }
    return i;
}
inline __declspec(naked) void OrderEntry() {
    __asm {
        mov ecx,edi
        lea edx,[esp+4]
        call StraightOrders
        mov esi,eax
        mov [esp+0xf0],eax
        cmp eax,[esp+0x90]
        je done
        imul eax,eax,36
        mov [esp+0xdc],eax
        ret
    done:
        add esp,4
        jmp dword ptr [orderDone]
    }
}
inline U __cdecl EndOrders(U data) {
    if (orderBegin) {
        const auto q = Clock()-orderBegin;
        orderBegin = 0;
        samples::reissueTicks += q;
        samples::current[samples::Reissue] += q;
        samples::counts[samples::Requests].fetch_add(submissions,std::memory_order_relaxed);
        samples::Accumulate(samples::OrderFast,fastSubmissions);
        samples::Accumulate(samples::OrderNative,submissions-fastSubmissions);
    }
    return reinterpret_cast<U(__cdecl*)(U)>(0xFF7EF0+imageDelta)(data);
}
// 584EF4..F8 used to load the generator into ESI and set ECX=EDI.
// The virtual call still receives its four original stack arguments.
inline __declspec(naked) void FirstGenerator() {
    using kntwr_army_settled::FirstSlots;
    __asm {
        mov ecx,edi
        mov edx,[esp+0x100]
        jmp FirstSlots
    }
}
inline U cacheAssignment;
inline __declspec(naked) void CrossingEntry() {
    using kntwr_army_settled::Threshold;
    __asm {
        lea edx,[esp+4]
        call Threshold
        mov ecx,edi
        jmp dword ptr [cacheAssignment]
    }
}
inline void BindOrders(const Body& r2) {
    // Authenticated SOLVER_584E10. Keep its native virtual calls and its
    // private 585269 cache-assignment target. Never time individual men.
    const Body b{0x584E10,r2.Target(0x581B81),code+ordersOffset};
    memcpy(b.copy,reinterpret_cast<const void*>(b.source),0x927);
    for (U site : {0x584E21u,0x584E2Du,0x584E4Fu,0x584E91u,0x584E9Du,0x584EABu,0x584EB8u,0x584ED4u,
                   0x584F85u,0x584F94u,0x584FD9u,0x584FE5u,0x584FFAu,0x585001u,0x58503Cu,0x585054u,
                   0x585068u,0x585070u,0x585081u,0x585095u,0x5850F2u,0x585110u,0x58511Bu,0x5851BBu,
                   0x5851F4u,0x585209u,0x585221u,0x585254u,0x585269u,0x585294u,0x58529Fu,0x585374u,
                   0x58537Fu,0x585482u,0x58551Eu,0x58554Eu,0x585613u,0x58565Au,0x5856A5u,0x5856F2u})
        b.Redirect(site,b.Target(site));
    submit = b.Target(0x585602);
    if (samples::bursts) {
        cacheAssignment=b.Target(0x585269);
        b.Redirect(0x585269,reinterpret_cast<U>(&CrossingEntry));
    }
    b.copy[0x584EF4-0x584E10]=0xBE;
    const U first=reinterpret_cast<U>(&FirstGenerator);
    memcpy(b.copy+(0x584EF5-0x584E10),&first,4);
    orderDone=reinterpret_cast<U>(b.copy)+0x58571B-0x584E10;
    orderBegin = 0;
    memcpy(b.copy+0x2D3,"\xE8\0\0\0\0\x90\x90",7);
    b.Redirect(0x5850E3,reinterpret_cast<U>(&OrderEntry));
    b.Redirect(0x585602,reinterpret_cast<U>(&SubmitEntry));
    b.Redirect(0x585724,reinterpret_cast<U>(&EndOrders));
}
// The first reissue is in 51A530 itself, before the R2 queue gets a
// turn. Rebase its three authenticated, immutable solver bodies privately.
constexpr U enterOffset=ordersOffset+0x930;
inline __declspec(naked) void TerminalGenerator() {
    using kntwr_army_settled::TerminalSlots;
    __asm {
        mov edx,esi
        jmp TerminalSlots
    }
}
inline void BindEnter(U enter) {
    const Body state{0x617510,enter,code+enterOffset};
    const Body start{0x65D740,state.Target(0x61751D),state.copy+0x20};
    const Body ctor{0x51A530,start.Target(0x65D7C2),state.copy+0xB0};
    memcpy(state.copy,reinterpret_cast<void*>(state.source),0x15);
    memcpy(start.copy,reinterpret_cast<void*>(start.source),0x8C);
    memcpy(ctor.copy,reinterpret_cast<void*>(ctor.source),0x3DC);
    state.Redirect(0x61751D,reinterpret_cast<U>(start.copy));
    for (U site:{0x65D74Du,0x65D75Fu,0x65D773u,0x65D780u,0x65D78Bu,0x65D79Au,0x65D7A7u})
        start.Redirect(site,start.Target(site));
    start.Redirect(0x65D7C2,reinterpret_cast<U>(ctor.copy));
    for (U site:{0x51A544u,0x51A5D0u,0x51A606u,0x51A637u,0x51A673u,0x51A713u,0x51A721u,0x51A797u,
                 0x51A7CBu,0x51A872u,0x51A87Fu,0x51A8ADu,0x51A8F4u})
        ctor.Redirect(site,ctor.Target(site));
    if (samples::farMoves) {
        // 51A703: preserve push edx and the saved width; replace only
        // the generator dispatch. 523440 and FF7EF0 still own the vector.
        memcpy(ctor.copy+0x1D3,"\x52\xF3\x0F\x11\x44\x24\x78\xE8",8);
        ctor.Redirect(0x51A70A,reinterpret_cast<U>(&TerminalGenerator));
    }
    ctor.Redirect(0x51A8E3,reinterpret_cast<U>(code+pathOffset));
    ctor.Redirect(0x51A8FD,reinterpret_cast<U>(code+ordersOffset));
}
inline bool BindQueue(U solver, bool timed, U forced, U distance) {
    // Follow the authenticated solver chain when present: retain its 584E10
    // cache route and 555CEB assignment gate, including any worker/rank scope.
    const Body r2{0x581AE0, solver ? solver : 0x581AE0 + imageDelta, code + r2Offset};
    const Body path{0x576B30, r2.Target(0x581B38), code + pathOffset};
    const Body helper{0x57AFC0, path.Target(0x576B7D), code + helperOffset};
    const Body apply{0x555CA0, helper.Target(0x57AFF3), code + applyOffset};
    const Body relayout{0x581200, 0x581200 + imageDelta, code + relayoutOffset};
    constexpr uint16_t r2Rel[] = {0x76,0x87,0x8F};
    constexpr uint16_t relayoutRel[] = {0x56,0x62,0xB8,0xD0,0xDE,0x1C1,0x20C,0x2C5};
    if (!relayout.Pin(0x371, 0x8203BF6F0BC63264ull, relayoutRel, _countof(relayoutRel))) return false;
    if (solver) {
        memcpy(r2.copy, reinterpret_cast<void*>(r2.source), 0xC8);
        memcpy(path.copy, reinterpret_cast<void*>(path.source), 0x6D);
        memcpy(helper.copy, reinterpret_cast<void*>(helper.source), 0x3D);
        memcpy(apply.copy, reinterpret_cast<void*>(apply.source), 0x14B);
    } else if (!r2.Pin(0xC8, 0x2E012FB63A74C2BDull, r2Rel, _countof(r2Rel)) ||
               !path.Pin(0x6D, 0xCD3E809253DC3D05ull) || !helper.Pin(0x3D, 0x423CEE938E286A5Dull) ||
               (!apply.Pin(0x14B, 0x5667EBBFA2AFD54Eull) && !apply.Pin(0x14B, 0xB9CDCB77D83F228Bull))) return false;
    for (U site : {0x581AE4u,0x581AEBu,0x581AF8u,0x581B11u,0x581B88u,0x581B96u}) r2.Redirect(site, r2.Target(site));
    if (samples::reads) r2.Redirect(0x581AEB,reinterpret_cast<U>(&kntwr_army_queue_slots::ProjectCursor));
    for (U site : {0x576B5Cu,0x576B88u,0x576B90u}) path.Redirect(site, path.Target(site));
    for (U site : {0x57AFC4u,0x57AFCDu}) helper.Redirect(site, helper.Target(site));
    for (U site : {0x555D38u,0x555D56u,0x555D84u}) apply.Redirect(site, apply.Target(site));
    for (U site : {0x581208u,0x58127Au,0x581281u,0x581288u,0x581295u,0x581311u,0x58133Fu,0x581381u,
                   0x5813A9u,0x5813B4u,0x581410u,0x581417u,0x5814D0u,0x581529u,0x581544u})
        relayout.Redirect(site, relayout.Target(site));
    if (!Call<0x581235, KNTWR_FORM_PHASE_queue_relayout_forced, U,U,U,U>::Bind(relayout, forced)) return false;
    relayout.Redirect(0x581281, reinterpret_cast<U>(&Periodic));
    if (samples::stageRows) relayout.Redirect(0x5813B4,reinterpret_cast<U>(&RelayoutThreshold));
    relayout.copy[0x131] = 0x50; // mov edx,[ecx]; push eax; call [edx+24] -> push eax; call
    relayout.copy[0x132] = 0xE8;
    relayout.Redirect(0x581332, reinterpret_cast<U>(&RelayoutGenerate));
    relayout.Redirect(0x581544, reinterpret_cast<U>(&RelayoutFree));
    // mov eax,[ebx]; mov ecx,ebx; mov eax,[eax+38]; call eax
    // -> nop; nop; mov ecx,ebx; call RelayoutMethod<14>
    relayout.copy[0x34C] = relayout.copy[0x34D] = 0x90;
    relayout.copy[0x350] = 0xE8;
    relayout.Redirect(0x581550, reinterpret_cast<U>(&RelayoutMethod<14>));
    relayout.copy[0x36E] = 0xE9; // private copy includes padding for the longer jump
    relayout.Redirect(0x58156E, reinterpret_cast<U>(&RelayoutMethod<15>));
    r2.Redirect(0x581B38, reinterpret_cast<U>(path.copy));
    path.Redirect(0x576B7D, reinterpret_cast<U>(helper.copy));
    helper.Redirect(0x57AFF3, reinterpret_cast<U>(apply.copy));
    // 555CD2: mov eax,[ecx]; push edx; call [eax+24] -> push edx; call Generate.
    apply.copy[0x32] = 0x52;
    apply.copy[0x33] = 0xE8;
    apply.Redirect(0x555CD3, reinterpret_cast<U>(&Generate));
    if (samples::batch) {
        rebuildNative = reinterpret_cast<U>(apply.copy)+0x56;
        rebuildDone = reinterpret_cast<U>(apply.copy)+0x11D;
        apply.copy[0x50] = 0xE9;
        apply.Redirect(0x555CF0,reinterpret_cast<U>(&RebuildEntry));
    }
    const U periodic = samples::storage && solver ? reinterpret_cast<U>(code+ordersOffset) : r2.Target(0x581B81);
    if (samples::storage && solver) BindOrders(r2);
    if (!timed) {
        r2.Redirect(0x581B81,periodic);
        r2.Redirect(0x581B9D,r2.Target(0x581B9D));
        path.Redirect(0x576B3D, path.Target(0x576B3D));
        for (U site : {0x555CEBu,0x555DCCu,0x555DDDu}) apply.Redirect(site, apply.Target(site));
        if (distance) apply.Redirect(0x555DCC, distance);
        return true;
    }
    if (!Call<0x581B81, KNTWR_FORM_PHASE_r2_periodic, U>::Bind(r2,periodic) ||
        !Call<0x581B9D, KNTWR_FORM_PHASE_r2_finished>::Bind(r2) ||
        !Call<0x576B3D, KNTWR_FORM_PHASE_r2_path, U,U>::Bind(path) ||
        !Assignment::Bind(apply) || !Distance::Bind(apply, distance)) return false;
    apply.Redirect(0x555CEB, reinterpret_cast<U>(&Assign));
    apply.Redirect(0x555DCC, reinterpret_cast<U>(&Scan));
    apply.Redirect(0x555DDD, reinterpret_cast<U>(&FreeSlots));
    return true;
}

inline U __cdecl Recorder(U a, U b, U c, U d, U e) {
    LARGE_INTEGER begin, end;
    QueryPerformanceCounter(&begin);
    const U result = reinterpret_cast<U (__cdecl*)(U,U,U,U,U)>(0xDACDC0 + imageDelta)(a,b,c,d,e);
    QueryPerformanceCounter(&end);
    Record(KNTWR_FORM_PHASE_recorder, end.QuadPart - begin.QuadPart);
    return result;
}

// 585D50 keeps the cursor but reloads both end operands after each callback.
template<class Visit> inline void Walk(U unit, U loop, Visit visit) {
    const U list = unit + (loop ? 0xAD0 : 0xAB4);
    U cursor = *reinterpret_cast<const volatile U*>(list);
    U end = cursor + 4 * *reinterpret_cast<const volatile U*>(list - 4);
    while (cursor != end) {
        const U obj = *reinterpret_cast<const volatile U*>(cursor);
        const U callee = *reinterpret_cast<const U*>(*reinterpret_cast<const U*>(obj) + 0xC);
        visit(callee, reinterpret_cast<void*>(obj), loop);
        const U count = *reinterpret_cast<const volatile U*>(list - 4);
        cursor += 4;
        end = *reinterpret_cast<const volatile U*>(list) + 4 * count;
    }
}
inline void Member(U callee, U loop, uint64_t elapsed) {
    Record(loop ? KNTWR_FORM_PHASE_list_ad0 : KNTWR_FORM_PHASE_list_ab4, elapsed);
    if (callee == 0x580A30 + imageDelta) Record(KNTWR_FORM_PHASE_infantry, elapsed);
}
inline U __fastcall Formation(void* unit) {
    for (U i = 0; i < 2; ++i) {
        Walk(reinterpret_cast<U>(unit), i, [](U callee, void* obj, U loop) {
            const U entry = callee == 0x580A30 + imageDelta ? reinterpret_cast<U>(code + formOffset) : callee;
            if (!timingEnabled) { reinterpret_cast<Native>(entry)(obj); return; }
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            reinterpret_cast<Native>(entry)(obj);
            QueryPerformanceCounter(&end);
            Member(callee, loop, end.QuadPart - begin.QuadPart);
        });
    }
    return 0; // EAX dead at 5820E3.
}

using Regroup = Call<0x57F07A, KNTWR_PREP_PHASE_regroup, U>;
using Bounds = Call<0x57F081, KNTWR_PREP_PHASE_bounds>;
inline U __fastcall CheckBounds(void* unit) {
    const uint64_t begin = Clock();
    if (!samples::Inside(reinterpret_cast<U>(unit))) Bounds::target(unit, nullptr);
    const auto elapsed = Clock() - begin;
    samples::current[samples::CheckBounds] += elapsed;
    if (timingEnabled) Record(KNTWR_PREP_PHASE_bounds, elapsed);
    return 0;
}
inline U __fastcall UntimedRegroup(void* unit, void* edx, U arg) { return Regroup::target(unit, edx, arg); }
inline Native Preparation(U prefix) {
    // These are the only two calls replaced in ARMY_PREP_BOUNDS. Select
    // their real targets at the same owner-epoch decision as the untimed path.
    const Body first{0x57F070, prefix, nullptr};
    Regroup::target = reinterpret_cast<Regroup::TargetFn>(first.Target(0x57F07A));
    Bounds::target = reinterpret_cast<Bounds::TargetFn>(first.Target(0x57F081));
    return reinterpret_cast<Native>(code + prepOffset);
}
inline void Stop() {
    timingEnabled = false;
    bids::entry=bids::resolve=0;
    if (code) VirtualFree(code, 0, MEM_RELEASE);
    code = nullptr;
}
// Split 53C3D0 immediately before its first navigation query. Preserve the
// four ordered ties and floating point results by running its own prefix.
inline U navigationTail, candidateOriginal, candidateFiltered;
inline __declspec(naked) void SaveNearest() {
    __asm {
        mov eax, [esp+0x80]
        mov edi, [eax]
        lea esi, [esp+0x30]
        mov ecx, 19
        rep movsd
        pop edi
        pop esi
        add esp, 0x74
        ret 4
    }
}
inline __declspec(naked) void __fastcall ApplyNearest(U, U*, U) {
    __asm {
        sub esp, 0x74
        push esi
        push edi
        mov eax, ecx
        lea edi, [esp+0x30]
        mov esi, edx
        mov ecx, 19
        rep movsd
        mov edi, eax
        mov eax, [edi]
        mov ecx, [esp+0x78]
        jmp dword ptr [navigationTail]
    }
}
inline void __fastcall Navigate(U agg, U, U vector) {
    auto* frame=samples::navigationFrame;
    samples::navigationFrame=nullptr;
    samples::Add(frame ? samples::Nearest : samples::NearestFallback);
    if (frame) ApplyNearest(agg,frame,vector);
    else reinterpret_cast<void (__thiscall*)(U,U)>(imageDelta+0x53C3D0)(agg,vector);
}
// 582275: the native list reset and own-center calculation are complete.
// The original continuation is valid on a miss; both paths preserve the
// ordered updates, allocations, pruning and side-index rebuild after 5822FB.
inline __declspec(naked) void ChooseCandidates() {
    using samples::SelectCandidates;
    __asm {
        mov ecx, [esi]
        mov edx, esp
        call SelectCandidates
        test eax, eax
        jz missed
        mov edi, eax
        mov [esp+0x24], eax
        jmp dword ptr [candidateFiltered]
    missed:
        jmp dword ptr [candidateOriginal]
    }
}
inline bool BindReads(const Body& prep, const Body& agg, uint8_t* extra) {
    const Body nav{0x53C3D0,0x53C3D0+imageDelta,extra};
    constexpr uint16_t navRel[]={7,0xC0};
    if (nav.Pin(0x22F,0x90D1F4F8F2602056ull,navRel,_countof(navRel))) {
        nav.copy[0x22F]=0xE9;
        nav.Redirect(0x53C5FF,reinterpret_cast<U>(&SaveNearest));
        samples::nearest=reinterpret_cast<samples::Method>(nav.copy);
        navigationTail=0x53C5FF+imageDelta;
        const Body tail{0x53C5FF,navigationTail,extra+0x5C0};
        if (tail.Pin(0x11C,0x46A9554A3804D018ull,nullptr,0)) {
            for (U site : {0x53C60Du,0x53C623u,0x53C64Fu,0x53C665u,0x53C691u,0x53C6A7u,0x53C6D3u,0x53C6E9u})
                tail.Redirect(site,tail.Target(site));
            tail.Redirect(0x53C70E,reinterpret_cast<U>(&samples::PublishRegions));
            navigationTail=reinterpret_cast<U>(tail.copy);
        }
        agg.Redirect(0x53C37D,reinterpret_cast<U>(&Navigate));
    }
    const Body scan{0x5821B0,0x5821B0+imageDelta,extra+0x240};
    constexpr uint16_t rel[]={0xD8};
    samples::filter=scan.Pin(0x37E,0x7342865CBB11289Aull,rel,1);
    if (samples::filter) {
        for (U site : {0x582218u,0x582231u,0x58224Eu,0x582255u,0x582326u,0x582335u,0x58234Bu,
                       0x582373u,0x5823D3u,0x582474u,0x582488u,0x5824B8u,0x58251Au}) scan.Redirect(site,scan.Target(site));
        // Use the now redundant radius expansion for the private loop test.
        candidateOriginal=0x582275+imageDelta;
        candidateFiltered=reinterpret_cast<U>(scan.copy)+0xCE;
        memcpy(scan.copy+0xCE,"\x39\x5F\x44\x0F\x86",5);
        scan.Redirect(0x582282,reinterpret_cast<U>(scan.copy)+0x26A);
        scan.copy[0xD7]=0xE9;
        scan.Redirect(0x582287,reinterpret_cast<U>(scan.copy)+0xE2);
        scan.copy[0xC5]=0xE9;
        scan.Redirect(0x582275,reinterpret_cast<U>(&ChooseCandidates));
        scan.copy[0xE8]=0xE9;
        scan.Redirect(0x582298,reinterpret_cast<U>(scan.copy)+0x14B);
        Call<0x57F08E,KNTWR_PREP_PHASE_candidates>::Bind(prep,reinterpret_cast<U>(scan.copy));
    }
    return samples::filter && samples::nearest;
}
// The 7CFA50 corridor collectors pass (unit box, corridor, 0) to 55A1B0.
// Keep its four actual corners rather than assuming ideal orthogonal axes.
// Each lane handles one edge of a cyclic quad in native endpoint order.
namespace corridor {
inline std::atomic<U> uses, fallbacks;
struct Box { float x,z; U angle; float width,depth,ux,uz,vx,vz; };
struct Quad { __m128 x,z; };
inline __m128 Corners(float center,float u,float v) {
    const float nearSide=center+v, farSide=center-v;
    return _mm_setr_ps(nearSide-u,nearSide+u,farSide+u,farSide-u);
}
inline Quad Vertices(const Box& box) {
    return {Corners(box.x,box.ux*box.width*.5f,box.vx*box.depth*.5f),
            Corners(box.z,box.uz*box.width*.5f,box.vz*box.depth*.5f)};
}
inline __m128 Within(__m128 x,__m128 z,float u,float v,float extent) {
    const auto dot=_mm_add_ps(_mm_mul_ps(z,_mm_set1_ps(v)),_mm_mul_ps(x,_mm_set1_ps(u)));
    return _mm_cmple_ps(_mm_andnot_ps(_mm_set1_ps(-0.f),dot),_mm_set1_ps(extent*.5f));
}
inline bool Contains(const Box& box,Quad p) {
    const auto x=_mm_sub_ps(p.x,_mm_set1_ps(box.x)), z=_mm_sub_ps(p.z,_mm_set1_ps(box.z));
    return _mm_movemask_ps(_mm_and_ps(Within(x,z,box.ux,box.uz,box.width),
                                     Within(x,z,box.vx,box.vz,box.depth)))!=0;
}
inline __m128 Next(__m128 v) { return _mm_shuffle_ps(v,v,_MM_SHUFFLE(0,3,2,1)); }
inline __m128 UnitInterval(__m128 v) {
    return _mm_and_ps(_mm_cmpnlt_ps(v,_mm_setzero_ps()),_mm_cmpngt_ps(v,_mm_set1_ps(1.f)));
}
// Cheap separating-axis certificate, not a replacement overlap test.
// Restrict to the native orthogonal sin/cos basis. Under round-to-nearest
// each constructed vertex differs by <.002 per coordinate in this domain.
// Nonzero edges >=.5 then have direction errors <.012. Excluding ideal
// cross/dot below 1/16 keeps |det| > .03 * |a| * |b| for each nonzero
// edge pair. At |point delta| < 35000, the four rounded products,
// subtraction and reciprocal in 559C10 can displace either intersection
// by < 2 world units. Leave 8 for both edges, corners and projection.
// Zero edges have det=0; anything near a boundary still runs 55A1B0.
inline bool Regular(const Box& b) {
    const float norm=b.ux*b.ux+b.uz*b.uz;
    return b.ux==b.vz && b.uz==-b.vx && norm>=.99999f && norm<=1.00001f &&
           fabsf(b.x)<=8192 && fabsf(b.z)<=8192 &&
           (b.width==0 || (b.width>=.5f && b.width<=4096)) &&
           (b.depth==0 || (b.depth>=.5f && b.depth<=4096));
}
inline bool Separated(const Box& b,const Box& q) {
    const float x=b.x-q.x,z=b.z-q.z;
    const float span=(b.width+b.depth)*.5f+8.f;
    if (!(fabsf(x*q.ux+z*q.uz)>span+q.width*.5f ||
          fabsf(x*q.vx+z*q.vz)>span+q.depth*.5f)) return false;
    return fabsf(b.ux*q.ux+b.uz*q.uz)>.0625f && fabsf(b.ux*q.vx+b.uz*q.vz)>.0625f && Regular(b);
}
inline const Box* fastQuery;
inline bool regularQuery;
inline U tested, rejected;
// 701140 and 6C9C60 read the same boxes throughout each generator.
// Four independent applications of Separated use the same rounding and
// strict inequalities. Survivors still run ExactOverlap in native order.
inline bool ExactOverlap(const Box*,const Box*);
struct BoxSet {
    static constexpr U limit=KNTWR_NEIGHBOR_CAPACITY;
    U epoch,side,vector,n;
    U units[limit];
    Box boxes[limit];
    float x[limit],z[limit],ux[limit],uz[limit],span[limit];
};
inline BoxSet enemies,allied;
inline U alliedIds[BoxSet::limit];
constexpr U objectiveStorage=sizeof(enemies)+sizeof(allied)+sizeof(alliedIds)+
    sizeof(generation::allies)+sizeof(generation::opponents)+sizeof(generation::totals)+
    sizeof(generation::counts)+sizeof(samples::policyCounters);
inline void Append(BoxSet& e,U unit) {
    const U i=e.n++;
    e.units[i]=unit;
    auto& b=e.boxes[i];
    memcpy(&b,reinterpret_cast<const void*>(samples::D(unit+0xADC)+0x644),sizeof b);
    e.x[i]=b.x; e.z[i]=b.z; e.ux[i]=b.ux; e.uz[i]=b.uz;
    e.span[i]=Regular(b) ? (b.width+b.depth)*.5f+8.f : FLT_MAX;
}
inline bool Gather(U side) {
    auto& e=enemies;
    const U n=samples::D(side+0x44),vec=samples::D(side+0x48);
    if (n>e.limit) return false;
    if (e.epoch==generation::epoch && e.side==side && e.vector==vec && e.n==n) return true;
    e.epoch=generation::epoch; e.side=side; e.vector=vec; e.n=0;
    for (U i=0;i<n;++i) Append(e,samples::D(vec+4*i));
    return true;
}
// The two 6C9C60 virtual getters are 57E910: mov eax,[ecx-0Ch]; ret.
// Validate the method and bytes, and compare IDs (not unit addresses).
// Other implementations and oversized rosters keep both native calls.
inline bool NativeId(U unit) {
    const U get=imageDelta+0x57E910,vt=samples::D(unit+0x10);
    return vt && samples::D(vt)==get && samples::D(get)==0xC3F4418B;
}
inline bool GatherAllies(U unit) {
    using samples::D;
    if (!NativeId(unit)) return false;
    const U side=D(D(unit+0x1EC)+0xD8);
    auto& e=allied;
    if (e.epoch==generation::epoch && e.side==side) return true;
    e.side=e.n=0;
    for (U i=0;i<D(side+0x20);++i) {
        const U army=D(D(side+0x24)+4*i),n=D(army+0xF0);
        if (n>e.limit-e.n) return false;
        for (U j=0;j<n;++j) {
            const U other=D(D(army+0xF4)+4*j);
            if (!NativeId(other)) return false;
            alliedIds[e.n]=D(other+4);
            Append(e,other);
        }
    }
    e.epoch=generation::epoch; e.side=side;
    return true;
}
template<bool Ally> inline U Scan(U* list,const Box& q,U source) {
    const auto& e=Ally ? allied : enemies;
    const U id=Ally ? samples::D(source+4) : 0;
    U count=0;
    const auto magnitude=[](__m128 v) { return _mm_andnot_ps(_mm_set1_ps(-0.f),v); };
    const auto dot=[](__m128 x,__m128 z,float ux,float uz) {
        return _mm_add_ps(_mm_mul_ps(x,_mm_set1_ps(ux)),_mm_mul_ps(z,_mm_set1_ps(uz)));
    };
    tested=rejected=e.n;
    for (U i=0;i<e.n;i+=4) {
        const auto x=_mm_sub_ps(_mm_loadu_ps(e.x+i),_mm_set1_ps(q.x));
        const auto z=_mm_sub_ps(_mm_loadu_ps(e.z+i),_mm_set1_ps(q.z));
        const auto span=_mm_loadu_ps(e.span+i);
        const auto outside=_mm_or_ps(
            _mm_cmpgt_ps(magnitude(dot(x,z,q.ux,q.uz)),_mm_add_ps(span,_mm_set1_ps(q.width*.5f))),
            _mm_cmpgt_ps(magnitude(dot(x,z,q.vx,q.vz)),_mm_add_ps(span,_mm_set1_ps(q.depth*.5f))));
        const auto a=_mm_loadu_ps(e.ux+i),b=_mm_loadu_ps(e.uz+i),limit=_mm_set1_ps(.0625f);
        const auto stable=_mm_and_ps(_mm_cmpgt_ps(magnitude(dot(a,b,q.ux,q.uz)),limit),
                                     _mm_cmpgt_ps(magnitude(dot(a,b,q.vx,q.vz)),limit));
        U mask=U(_mm_movemask_ps(_mm_and_ps(outside,stable)))^15;
        const U lanes=i+4>e.n ? (1u<<(e.n-i))-1 : 15;
        mask&=lanes;
        if constexpr (Ally) {
            const auto ids=_mm_loadu_si128(reinterpret_cast<const __m128i*>(alliedIds+i));
            U same=lanes & U(_mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(ids,_mm_set1_epi32(id)))));
            mask&=~same;
            for (;same;same&=same-1) { --tested; --rejected; }
        }
        while (mask) {
            unsigned long lane;
            _BitScanForward(&lane,mask);
            mask&=mask-1;
            const U k=i+lane;
            const auto start=generation::enabled ? samples::Clock() : 0;
            const bool hit=ExactOverlap(e.boxes+k,&q);
            if (generation::enabled) generation::Record(generation::ExactPolygon,start);
            if (hit) list[count++]=e.units[k];
            --rejected;
        }
    }
    list[KNTWR_NEIGHBOR_CAPACITY]=count;
    return reinterpret_cast<U>(list);
}
template<bool Ally> U __fastcall Collect(U self,U edx,U* list,U source,const Box* query) {
    const U id=Ally ? KNTWR_CLONE_NEIGHBOR_6C9C60 : KNTWR_CLONE_NEIGHBOR_701140;
    const auto native=reinterpret_cast<U (__fastcall*)(U,U,U*,U,const Box*)>(widened->entries[id]);
    if (!Generating()) return native(self,edx,list,source,query);
    const auto start=generation::enabled ? samples::Clock() : 0;
    tested=rejected=0;
    fastQuery=query;
    regularQuery=(_mm_getcsr()&0x7F80)==0x1F80 && Regular(*query);
    const bool scan=generation::objectives && regularQuery && (Ally ? GatherAllies(source) : Gather(source));
    if (!Ally && generation::objectives) ++generation::counts[scan ? generation::EnemyScan : generation::NativeScan];
    const U result=scan ? Scan<Ally>(list,*query,source) : native(self,edx,list,source,query);
    fastQuery=nullptr;
    uses.fetch_add(tested,std::memory_order_relaxed);
    samples::RecordRegen(samples::Culled,rejected);
    samples::RecordRegen(samples::Exact,tested-rejected);
    samples::RecordRegen(samples::Queries);
    if (generation::enabled) collectQ+=samples::Clock()-start;
    return result;
}
inline bool __fastcall Intersects(const Box* self,U unused,const Box* other,float epsilon) {
    if (epsilon!=0 || (_mm_getcsr()&0x1F80)!=0x1F80) {
        ++fallbacks;
        return reinterpret_cast<decltype(&Intersects)>(imageDelta+0x55A1B0)(self,unused,other,epsilon);
    }
    if (other==fastQuery) {
        ++tested;
        if (regularQuery && Separated(*self,*other)) { ++rejected; return false; }
        if (generation::enabled) {
            const auto start=samples::Clock();
            const bool result=ExactOverlap(self,other);
            generation::Record(generation::ExactPolygon,start);
            return result;
        }
    } else ++uses;
    return ExactOverlap(self,other);
}
inline bool ExactOverlap(const Box* self,const Box* other) {
    const Quad a=Vertices(*self), b=Vertices(*other);
    if (Contains(*self,b) || Contains(*other,a)) return true;
    const auto bx=_mm_sub_ps(Next(b.x),b.x), bz=_mm_sub_ps(Next(b.z),b.z);
    // 559C10 rounds 1/determinant before multiplying. Do not divide
    // either numerator directly or turn the comparisons into an SAT test.
    Quad p=a;
    const auto one=_mm_set1_ps(1.f);
    for (U edge=0;edge<4;++edge) {
        const Quad q={Next(p.x),Next(p.z)};
        const auto ax=_mm_set1_ps(_mm_cvtss_f32(_mm_sub_ss(q.x,p.x)));
        const auto az=_mm_set1_ps(_mm_cvtss_f32(_mm_sub_ss(q.z,p.z)));
        const auto det=_mm_sub_ps(_mm_mul_ps(bz,ax),_mm_mul_ps(bx,az));
        const auto valid=_mm_cmpgt_ps(_mm_andnot_ps(_mm_set1_ps(-0.f),det),_mm_setzero_ps());
        const auto x=_mm_sub_ps(_mm_set1_ps(_mm_cvtss_f32(p.x)),b.x);
        const auto z=_mm_sub_ps(_mm_set1_ps(_mm_cvtss_f32(p.z)),b.z);
        const auto inv=_mm_div_ps(one,_mm_or_ps(_mm_and_ps(valid,det),_mm_andnot_ps(valid,one)));
        const auto t=_mm_mul_ps(_mm_sub_ps(_mm_mul_ps(z,bx),_mm_mul_ps(x,bz)),inv);
        const auto hit=_mm_and_ps(valid,UnitInterval(t));
        if (_mm_movemask_ps(hit)) {
            const auto u=_mm_mul_ps(_mm_sub_ps(_mm_mul_ps(z,ax),_mm_mul_ps(x,az)),inv);
            if (_mm_movemask_ps(_mm_and_ps(hit,UnitInterval(u)))) return true;
        }
        p=q;
    }
    return false;
}
} // namespace corridor

// Only the ordered owner enters a widened body. Workers build plain
// per-unit geometry, never a native collector or a depth-bearing frame.
inline const kntwr_clone_set* nativeLists;
// 584020 calls both scans at 160 and again at 100. Workers already
// projected the two distances for 5821B0 and 554E40. Keep the exact
// live ID exclusion and native order; never call an ID getter on a worker.
template<bool Ally> U __fastcall ControllerList(U self,U unused,U* out,U unit,float radius) {
    using samples::D;
    const auto* j=samples::FindUnit(unit);
    if (j && j->flankSide && samples::CurrentEnemies(j->candidates,unit) &&
        (!Ally || samples::CurrentAllies(j->candidates))) {
        const auto& c=j->candidates;
        const U n=Ally ? c.allySize : c.header[0];
        const U* units=Ally ? c.allyRoster : c.original;
        // Validation previously walked the whole roster, then walked it
        // again to emit the result (or called the stock scan on any motion).
        // With enough output space, consume the live distances directly.
        // No fallback after the first virtual ID read.
        auto id=[](U u) { return reinterpret_cast<U (__thiscall*)(U)>(D(D(u+0x10)))(u+0x10); };
        if (samples::bursts && n<=samples::resultCapacity) {
            float own[3];
            const auto* center=samples::Center(c.formation,own);
            const float reach=samples::F(c.formation+0x670)+radius;
            U count=0;
            for (U i=0;i<n;++i) {
                if constexpr (Ally) {
                    const U mine=id(unit);
                    if (mine==id(units[i])) continue;
                }
                const U form=D(units[i]+0xADC);
                float peer[3];
                const auto* p=D(form+0x6EC) ? samples::Center(form,peer) : reinterpret_cast<const float*>(form+0x6DC);
                const float dx=p[0]-center[0],dz=p[2]-center[2],r=reach+samples::F(form+0x670);
                if (r*r>dx*dx+dz*dz) out[count++]=units[i];
            }
            out[samples::resultCapacity]=count;
            samples::Note(samples::Decay);
            return reinterpret_cast<U>(out);
        }
        if (!samples::CurrentGeometry(c,Ally)) goto native;
        const float* dist=Ally ? c.allyD2 : c.enemyD2;
        const float* radii=Ally ? c.allyRadius : c.enemyRadius;
        float temp[3];
        const auto* p=samples::Center(c.formation,temp);
        const float reach=samples::F(c.formation+0x670)+radius;
        // Bound the result before calling either virtual ID getter. A
        // refusal must not replay a partially evaluated allied scan.
        bool fits=true;
        if (n>samples::resultCapacity) {
            U possible=0;
            for (U i=0;i<n;++i) {
                const float r=reach+radii[i];
                if (r*r>dist[i] && ++possible>samples::resultCapacity) { fits=false; break; }
            }
        }
        if (fits && !memcmp(p,&c.x,4) && !memcmp(p+2,&c.z,4)) {
            U count=0;
            for (U i=0;i<n;++i) {
                if constexpr (Ally) {
                    const U mine=id(unit);
                    if (mine==id(units[i])) continue;
                }
                const float r=reach+radii[i];
                if (r*r>dist[i]) out[count++]=units[i];
            }
            out[samples::resultCapacity]=count;
            samples::Note(samples::Decay);
            return reinterpret_cast<U>(out);
        }
    }
native:
    samples::Note(samples::DecayMiss);
    const U fallback=nativeLists ? nativeLists->entries[Ally ? KNTWR_CLONE_NEIGHBOR_6C9E40 : KNTWR_CLONE_NEIGHBOR_701310]
                                 : imageDelta+(Ally ? 0x6C9E40 : 0x701310);
    return reinterpret_cast<decltype(&ControllerList<Ally>)>(fallback)(self,unused,out,unit,radius);
}
inline kntwr_army_projection_routes ProjectionRoutes() {
    return {reinterpret_cast<U>(&samples::FlankList<true>),reinterpret_cast<U>(&samples::FlankList<false>),
            reinterpret_cast<U>(&ControllerList<true>),reinterpret_cast<U>(&ControllerList<false>),
            reinterpret_cast<U>(&corridor::Intersects),reinterpret_cast<U>(&corridor::Collect<false>),
            reinterpret_cast<U>(&corridor::Collect<true>),reinterpret_cast<U>(&corridor::PositionAt),
            reinterpret_cast<U>(&corridor::Reachable)};
}
inline U controller;
inline U __fastcall ControllerTick(void* self,void* edx,U force,U update) {
    if (!(force&255) && (update&255)==1)
        return reinterpret_cast<Native>(controller)(self);
    return reinterpret_cast<decltype(&ControllerTick)>(imageDelta+0x582540)(self,edx,force,update);
}
inline void BindProjections(uint8_t* base) {
    const Body flanks{0x554E40,imageDelta+0x554E40,base};
    constexpr uint16_t rel[]={0x65,0xC8,0xD9,0x2B6,0x2CD,0x305,0x32F,0x383,0x39A,0x3D2,
        0x3F7,0x431,0x446,0x638,0x651,0x678,0x6ED,0x706,0x72D,0x78A};
    if (widened) samples::classifier=widened->entries[KNTWR_CLONE_NEIGHBOR_554E40];
    else {
        if (!flanks.Pin(0x99E,0x1843BA2FE5CB8E22ull,rel,_countof(rel))) return;
        for (U site:{0x554F69u,0x55507Du,0x55531Eu,0x555402u}) flanks.Redirect(site,flanks.Target(site));
        flanks.Redirect(0x554F98,reinterpret_cast<U>(&samples::FlankList<true>));
        flanks.Redirect(0x55534A,reinterpret_cast<U>(&samples::FlankList<false>));
        samples::classifier=reinterpret_cast<U>(base);
    }
    // Don't replace a controller entry redirected by another binding.
    const Body wrapper{0x582540,imageDelta+0x582540,base+0x10D0};
    if (!wrapper.Pin(0x3F,0xBE234302BECA8CC7ull)) return;
    const Body prefix{0x584020,imageDelta+0x584020,base+0x9A0};
    const Body farScan{0x53CBD0,imageDelta+0x53CBD0,base+0xA40};
    const Body nearScan{0x53B970,imageDelta+0x53B970,base+0xF00};
    const uint16_t farRel=0x20A;
    if (!prefix.Pin(0x93,0xFB6F056EF132CB56ull)) return;
    for (U s:{0x58402Du,0x584068u,0x584073u,0x58408Bu,0x584099u,0x5840A0u,0x5840A7u}) prefix.Redirect(s,prefix.Target(s));
    for (U s:{0x58403Cu,0x584046u,0x584050u,0x58405Au}) prefix.Redirect(s+1,imageDelta+0x58486B);
    prefix.copy[0x93]=0xE9;
    prefix.Redirect(0x5840B3,imageDelta+0x5840B3);
    if (widened) {
        prefix.Redirect(0x584092,widened->entries[KNTWR_CLONE_NEIGHBOR_53CBD0]);
        prefix.Redirect(0x5840AE,widened->entries[KNTWR_CLONE_NEIGHBOR_53B970]);
        controller=reinterpret_cast<U>(prefix.copy);
        return;
    }
    if (!farScan.Pin(0x4BB,0xD405B40A5A40D914ull,&farRel,1) ||
        !nearScan.Pin(0x1C8,0x96509F801BD0E1B6ull)) return;
    prefix.Redirect(0x584092,reinterpret_cast<U>(farScan.copy));
    prefix.Redirect(0x5840AE,reinterpret_cast<U>(nearScan.copy));
    for (U s:{0x53CC10u,0x53CC17u,0x53CC74u,0x53CC87u,0x53CC93u,0x53CCCFu,0x53CCD8u,
            0x53CD05u,0x53CD11u,0x53CDA4u,0x53CDC2u,0x53CDC9u,0x53CDF7u,0x53CE18u,0x53CE21u,0x53CE57u,
            0x53CE60u,0x53CE77u,0x53CE84u,0x53CE91u,0x53CECBu,0x53CED7u,0x53CF07u,0x53CF13u,0x53CF97u,
            0x53CFBAu,0x53CFC6u,0x53D048u,0x53D05Du,0x53D069u,0x53D07Bu}) farScan.Redirect(s,farScan.Target(s));
    for (U s:{0x53B9E5u,0x53BA0Fu,0x53BAA4u,0x53BADDu,0x53BAE9u,0x53BAFEu,0x53BB0Au,0x53BB1Cu,0x53BB28u})
        nearScan.Redirect(s,nearScan.Target(s));
    farScan.Redirect(0x53CC48,reinterpret_cast<U>(&ControllerList<true>));
    farScan.Redirect(0x53CD73,reinterpret_cast<U>(&ControllerList<false>));
    nearScan.Redirect(0x53BA62,reinterpret_cast<U>(&ControllerList<true>));
    nearScan.Redirect(0x53B9AB,reinterpret_cast<U>(&ControllerList<false>));
    controller=reinterpret_cast<U>(prefix.copy);
}
// Only the owner reaches the oriented-move constructor. Keep all native
// terrain, allocation and reference effects; associate the completed result
// with the pre-existing command before 538000 takes possession of it.
inline U moveEntry, moveType;
inline U __stdcall BuildDestination(U move,U manager,U request) {
    const U container=reinterpret_cast<U (__thiscall*)(U,U)>(imageDelta+0x7F2680)(manager,request);
    kntwr_army_settled::Admit(move,request,container);
    return container;
}
__declspec(naked) inline void DestinationGate() {
    __asm {
        push dword ptr [esp+4]
        push ecx
        push esi
        call BuildDestination
        ret 4
    }
}
__declspec(naked) inline void ActionGate() {
    __asm {
        cmp edx, dword ptr [moveType]
        jne ordinary
        call dword ptr [moveEntry]
        jmp resume
    ordinary:
        call dword ptr [edx+4]
    resume:
        cmp byte ptr [edi+131h], 0
        ret
    }
}
inline bool BindDestination(const Body& unit,uint8_t* target) {
    const Body action{0x582DD0,0x582DD0+imageDelta,target};
    if (!action.Pin(0x18E,0xCA9625658145F947ull) ||
        memcmp(unit.copy+0x151,"\xFF\x52\x04\x80\xBF\x31\x01\x00\x00\x00",10)) return false;
    for (U s:{0x582DEAu,0x582E1Au,0x582E30u,0x582E41u,0x582EB4u,0x582ED4u,0x582EE7u,
             0x582EEEu,0x582F05u,0x582F18u,0x582F3Au,0x582F4Eu}) action.Redirect(s,action.Target(s));
    action.Redirect(0x582ECD,reinterpret_cast<U>(&DestinationGate));
    moveType=0x1323BB0+imageDelta;
    moveEntry=reinterpret_cast<U>(target);
    unit.copy[0x151]=0xE8;
    memset(unit.copy+0x156,0x90,5);
    unit.Redirect(0x582081,reinterpret_cast<U>(&ActionGate));
    return true;
}
// Keep 582680's update, queue-pop and destructor logic in place. Only
// +4 of a real ring move needs to identify the 550D20 constructor call.
inline U ringEntry, ringType, ringEnter;
inline U __fastcall ConstructMove(U move,U cmd,U owner,U queue,U args) {
    const U result=reinterpret_cast<U (__thiscall*)(U,U,U,U)>(imageDelta+0x51E3B0)(move,owner,queue,args);
    kntwr_army_settled::OnIssue(cmd,move,owner,queue,args);
    return result;
}
__declspec(naked) inline void IssueGate() {
    __asm {
        mov edx,edi
        jmp ConstructMove
    }
}
__declspec(naked) inline void RingGate() {
    __asm {
        cmp eax,dword ptr [ringType]
        jne ordinary
        call dword ptr [ringEnter]
        jmp resume
    ordinary:
        call dword ptr [eax+4]
    resume:
        mov byte ptr [esi+89h],1
        ret
    }
}
constexpr U ringBytes=0xF0+0x32C;
inline bool BindRing(uint8_t* target) {
    const Body ring{0x582680,imageDelta+0x582680,target};
    const Body enter{0x550A00,imageDelta+0x550A00,target+0xF0};
    constexpr uint16_t rel[]={0x210,0x2AA};
    if (!ring.Pin(0xE9,0xC403473958C49F1Eull) || !enter.Pin(0x32C,0x036918E4D9813323ull,rel,2) ||
        samples::D(imageDelta+0x1321CA8)!=imageDelta+0x550A00) return false;
    for (U site:{0x5826A6u,0x5826E8u,0x582757u}) ring.Redirect(site,ring.Target(site));
    for (U site:{0x550A52u,0x550A67u,0x550B0Eu,0x550B5Fu,0x550BA5u,0x550BB1u,0x550BD2u,
                 0x550C35u,0x550C4Au,0x550CECu,0x550D10u}) enter.Redirect(site,enter.Target(site));
    ringEntry=reinterpret_cast<U>(ring.copy);
    ringType=imageDelta+0x1321CA4;
    ringEnter=reinterpret_cast<U>(enter.copy);
    memset(ring.copy+0x78,0x90,10);
    ring.copy[0x78]=0xE8;
    ring.Redirect(0x5826F8,reinterpret_cast<U>(&RingGate));
    enter.Redirect(0x550D20,reinterpret_cast<U>(&IssueGate));
    return true;
}
inline U Start(U resident, U delta, U solver = 0, bool timed = true, Generator slots = nullptr, U forced = 0, U distance = 0,
               U enter=0) {
    const U geometryOffset = enterOffset+(enter ? 0x490 : 0);
    const U extra=geometryOffset+samples::geometrySize;
    const U planner = samples::storage ? extra+(samples::reads ? 0x6DC : 0) : geometryOffset;
    corridor::ResetTrace();
    const U projection=planner+(samples::bidCache ? bids::bytes+generation::CodeSize() : 0);
    const U moveOffset=projection+(samples::projected ? 0x1110 : 0);
    const U ringOffset=moveOffset+(samples::destinations ? 0x190 : 0);
    const U size=ringOffset+(samples::ringMoves ? ringBytes : 0);
    controller=samples::classifier=0;
    samples::resultCapacity=nativeLists ? KNTWR_NEIGHBOR_CAPACITY : 100;
    code = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return 0;
    imageDelta = delta;
    ringEntry=0;
    if (samples::ringMoves && !BindRing(code+ringOffset)) { Stop(); return 0; }
    LARGE_INTEGER hz;
    QueryPerformanceFrequency(&hz);
    samples::frequency = hz.QuadPart;
    memset(peaks, 0, sizeof peaks);
    solves = {};
    consume = slots;
    if ((timed || slots || samples::storage) && !BindQueue(solver, timed, forced, distance)) { Stop(); return 0; }
    if (enter) BindEnter(enter);
    DWORD old;
    if (!timed && !samples::storage) {
        if (!VirtualProtect(code, size, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), code, size)) {
            Stop();
            return 0;
        }
        return resident;
    }
    const Body unit{0x581F30, resident, code};
    const Body prep{0x57F070, 0x57F070 + delta, code + prepOffset};
    const Body form{0x580A30, 0x580A30 + delta, code + formOffset};
    const Body agg{0x53C180, 0x53C180 + delta, code + aggregateOffset};
    constexpr uint16_t formRel[] = {0x1CC};
    constexpr uint16_t aggRel[] = {
        0x3C,0x44,0x7D,0x84,0x92,0xC7,0xD6,0xDE,0x10C,0x117,0x127,0x138,
        0x169,0x16F,0x1B8,0x1D3,0x1DF,0x1EB,0x1F7,0x204,0x215,0x223,0x22F,0x239
    };
    if (!prep.Pin(0x28A, 0xDC488FFCB0E29DA7ull) ||
        !form.Pin(0x1DF, 0x6930AC89DE68DCC9ull, formRel, _countof(formRel)) ||
        !agg.Pin(0x24A, 0xBFFF5B12D16F0241ull, aggRel, _countof(aggRel))) {
        Stop();
        return 0;
    }
    if (samples::storage) {
        const Body geo{0x53D1A0, 0x53D1A0 + delta, code + geometryOffset};
        if (!samples::BindGeometry(geo)) { Stop(); return 0; }
        // 57F13D stores zero to [ebx+C74], 57F1F9 compares [ebx+930]
        // before pop edi / je. Keep that comparison live across the return.
        memcpy(prep.copy+0xCD,"\x8B\xCB\xE8\0\0\0\0\x90\x90\x90",10);
        prep.Redirect(0x57F13F,reinterpret_cast<U>(&samples::BeginFatigue));
        memcpy(prep.copy+0x189,"\xE8\0\0\0\0\x90\x90",7);
        prep.Redirect(0x57F1F9,reinterpret_cast<U>(&samples::FatigueExit));
        samples::fatigueDone = reinterpret_cast<U>(prep.copy) + 0x189;
        samples::fatigueLoop = reinterpret_cast<U>(prep.copy) + 0xF4;
        prep.copy[0xEE] = 0xE9;
        prep.copy[0xF3] = 0x90;
        prep.Redirect(0x57F15E, reinterpret_cast<U>(&samples::FatigueEntry));
    }
    if (!timed) {
        for (U site : {0x57F08Eu,0x57F099u,0x57F0A4u,0x57F0C0u,0x57F138u,0x57F232u,0x57F286u,0x57F28Eu,
                       0x57F2B3u,0x57F2E4u,0x57F2F5u}) prep.Redirect(site, prep.Target(site));
        prep.Redirect(0x57F07A, reinterpret_cast<U>(&UntimedRegroup));
        for (U site : {0x580A3Fu,0x580A56u,0x580AFAu,0x580B34u,0x580B85u,0x580C00u})
            form.Redirect(site, form.Target(site));
        if (!Call<0x580AB5, KNTWR_FORM_PHASE_fsm>::Bind(form)) { Stop(); return 0; }
        form.Redirect(0x580B7A, reinterpret_cast<U>(&Queue));
        if (!Call<0x580A7C, KNTWR_FORM_PHASE_aggregate, U>::Bind(form,Aggregate())) { Stop(); return 0; }
        agg.Redirect(0x53C371, agg.Target(0x53C371));
    } else {
    // ARMY_UNIT is already authenticated by the clone builder. Keep its three
    // runtime gates; a stock image has no gates, and enters our copies directly.
    memcpy(code, reinterpret_cast<const void*>(resident), 0x277);
    const bool stock = resident == 0x581F30 + delta;
    if (!Call<0x581F67, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581F9B, KNTWR_UNIT_PHASE_command_pop>::Bind(unit) ||
        !Call<0x581FBF, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581FCB, KNTWR_UNIT_PHASE_command_check, U>::Bind(unit) ||
        !Call<0x581FD6, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581FFB, KNTWR_UNIT_PHASE_preparation>::Bind(unit, stock ? reinterpret_cast<U>(prep.copy) : 0) ||
        !Call<0x582002, KNTWR_UNIT_PHASE_post_preparation>::Bind(unit) ||
        !Call<0x58202E, KNTWR_UNIT_PHASE_fsm>::Bind(unit) ||
        !Call<0x58203A, KNTWR_UNIT_PHASE_commands>::Bind(unit,ringEntry) ||
        !Call<0x5820A0, KNTWR_UNIT_PHASE_driver_remove, U>::Bind(unit) ||
        !Call<0x5820DE, KNTWR_UNIT_PHASE_formations>::Bind(unit, stock ? reinterpret_cast<U>(&Formation) : 0) ||
        !Call<0x582112, KNTWR_UNIT_PHASE_attachment_remove, U>::Bind(unit) ||
        !Call<0x582125, KNTWR_UNIT_PHASE_unit_flags>::Bind(unit) ||
        !Call<0x582134, KNTWR_UNIT_PHASE_controller_dc8>::Bind(unit) ||
        !Call<0x582143, KNTWR_UNIT_PHASE_controller_dcc>::Bind(unit) ||
        !Call<0x58214A, KNTWR_UNIT_PHASE_engagement>::Bind(unit) ||
        !Call<0x582187, KNTWR_UNIT_PHASE_bookkeeping>::Bind(unit) ||

        !Regroup::Bind(prep) ||
        !Bounds::Bind(prep) ||
        !Call<0x57F08E, KNTWR_PREP_PHASE_candidates>::Bind(prep) ||
        !Call<0x57F099, KNTWR_PREP_PHASE_controller_c78>::Bind(prep) ||
        !Call<0x57F0A4, KNTWR_PREP_PHASE_other>::Bind(prep) ||
        !Call<0x57F0C0, KNTWR_PREP_PHASE_transition, U,U,U,U,U>::Bind(prep) ||
        !Call<0x57F138, KNTWR_PREP_PHASE_controller_c00, U,U>::Bind(prep) ||
        !Call<0x57F232, KNTWR_PREP_PHASE_reset_formation>::Bind(prep) ||
        !Call<0x57F286, KNTWR_PREP_PHASE_other>::Bind(prep) ||
        !Call<0x57F28E, KNTWR_PREP_PHASE_order, U,U,U,U,U,U>::Bind(prep) ||
        !Call<0x57F2B3, KNTWR_PREP_PHASE_command, U>::Bind(prep) ||
        !Call<0x57F2E4, KNTWR_PREP_PHASE_attachment, U,U>::Bind(prep) ||
        !Call<0x57F2F5, KNTWR_PREP_PHASE_other>::Bind(prep) || // E9 tail; same plain ret

        !Call<0x580A3F, KNTWR_FORM_PHASE_dirty_a>::Bind(form) ||
        !Call<0x580A56, KNTWR_FORM_PHASE_dirty_b>::Bind(form) ||
        !Call<0x580A7C, KNTWR_FORM_PHASE_aggregate, U>::Bind(form, Aggregate()) ||
        !Call<0x580AB5, KNTWR_FORM_PHASE_fsm>::Bind(form) ||
        !Call<0x580AFA, KNTWR_FORM_PHASE_command_predicate, U>::Bind(form) ||
        !Call<0x580B34, KNTWR_FORM_PHASE_command_constructor, U,U,U>::Bind(form) ||
        !Call<0x580B7A, KNTWR_FORM_PHASE_queue>::Bind(form, reinterpret_cast<U>(&Queue)) ||
        !Call<0x580B85, KNTWR_FORM_PHASE_tail>::Bind(form) ||
        !Call<0x53C371, KNTWR_FORM_PHASE_geometry, U>::Bind(agg)) {
        Stop();
        return 0;
    }
        form.Redirect(0x580C00, reinterpret_cast<U>(&Recorder));
    }
    if (samples::storage) prep.Redirect(0x57F081, reinterpret_cast<U>(&CheckBounds));
    for (U site : {0x580B05u,0x580B1Fu,0x580BADu,0x580BB4u}) form.Redirect(site, form.Target(site));

    gatherDone = Aggregate() + 0x1F6; // 53C376: owner navigation and scratch clear
    gatherLoop = Aggregate() + 0x5A;
    agg.copy[0x54] = 0xE9;
    agg.copy[0x59] = 0x90;
    agg.Redirect(0x53C1D4, reinterpret_cast<U>(&GatherEntry));
    agg.Redirect(0x53C359, timed ? reinterpret_cast<U>(&EndGather) : agg.Target(0x53C359));
    for (U site : {0x53C19Du,0x53C1F6u,0x53C24Fu,0x53C2A0u,0x53C327u,
                   0x53C365u,0x53C37Du,0x53C399u,0x53C3B3u,0x53C3BDu}) agg.Redirect(site, agg.Target(site));

    const bool flanks=samples::reads && samples::stageRows;
    if ((flanks || samples::destinations) && !timed) {
        memcpy(unit.copy,reinterpret_cast<const void*>(resident),0x277);
        for (U site : {0x581F67u,0x581F9Bu,0x581FBFu,0x581FCBu,0x581FD6u,0x581FFBu,0x58203Au,
                       0x5820A0u,0x5820DEu,0x582112u,0x582125u,0x582134u,0x582143u,0x582187u})
            unit.Redirect(site,unit.Target(site));
        if (ringEntry) unit.Redirect(0x58203A,ringEntry);
        if (!flanks) unit.Redirect(0x582002,unit.Target(0x582002));
        Call<0x58202E,KNTWR_UNIT_PHASE_fsm>::Bind(unit);
        Call<0x58214A,KNTWR_UNIT_PHASE_engagement>::Bind(unit);
    }
    if (flanks) Call<0x582002,KNTWR_UNIT_PHASE_post_preparation>::Bind(unit,reinterpret_cast<U>(&samples::PublishFlanks));
    if (samples::destinations && !BindDestination(unit,code+moveOffset)) { Stop(); return 0; }
    if (samples::bidCache) bids::Bind(code+planner);
    if (samples::projected && flanks) BindProjections(code+projection);
    if (!timed) {
        Call<0x57F08E,KNTWR_PREP_PHASE_candidates>::Bind(prep);
        Call<0x57F099,KNTWR_PREP_PHASE_controller_c78>::Bind(prep);
        Call<0x57F138,KNTWR_PREP_PHASE_controller_c00,U,U>::Bind(prep,controller ? reinterpret_cast<U>(&ControllerTick) : 0);
        Call<0x580B85,KNTWR_FORM_PHASE_tail>::Bind(form);
    }
    if (samples::reads) BindReads(prep,agg,code+extra);
    if (!VirtualProtect(code, size, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), code, size)) {
        Stop();
        return 0;
    }
    memset(totals, 0, sizeof totals);
    Publish();
    timingEnabled = timed;
    return timed || flanks || samples::destinations ? reinterpret_cast<U>(code) : resident;
}
} // namespace kntwr_unit_phases
