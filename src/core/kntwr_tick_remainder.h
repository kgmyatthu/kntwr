#pragma once
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"
#include "kntwr_avoidance.h"
#include "kntwr_tick_clocks.h"

namespace kntwr_tick_remainder {
using U = uint32_t;
#define KNTWR_PART(name) name,
enum Part : U { KNTWR_TICK_REMAINDER_ITEMS(KNTWR_PART) Count };
#undef KNTWR_PART
struct Row { uint64_t calls, ticks, peak; };
static_assert(Count<=32 && sizeof(Row)*Count==4*KNTWR_TICK_REMAINDER_WORDS,"tick remainder layout");

// Each labelled top-level call occurs at most once in the straight-line TICK.
// Charge only completed owner invocations. Keep sub-microsecond intervals in QPC
// units, including the phase timers, until the launcher serializes the receipt.
struct Frame {
    LONGLONG start, covered, ticks[Count];
    U seen;
    kntwr_tick_clock* clock;
    U tick;
    void Add(Part part,LONGLONG elapsed) {
        ticks[part]=elapsed;
        seen|=1u<<part;
        covered+=elapsed;
    }
};
static __declspec(thread) Frame* current;
static Row totals[Count];
static volatile U sequence;
inline LONGLONG Now() {
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    return q.QuadPart;
}
template<class F> inline void Measure(Part part,F call) {
    if(!current->clock) { call(); return; }
    const LONGLONG start=Now();
    call();
    current->Add(part,Now()-start);
}
inline void Finish(Frame& frame,LONGLONG end) {
    frame.Add(unattributed,end-frame.start-frame.covered);
    ++sequence;
    _ReadWriteBarrier();
    for(U i=0;i<Count;++i) if(frame.seen&(1u<<i)) {
        Row& r=totals[i];
        const uint64_t elapsed=frame.ticks[i];
        ++r.calls; r.ticks+=elapsed;
        if(elapsed>r.peak) r.peak=elapsed;
    }
    _ReadWriteBarrier();
    ++sequence;
}
inline void Snapshot(volatile U* dst) {
    // Single tick writer. A concurrent monitor retains its last complete row.
    const U before=sequence;
    if(before&1) return;
    _ReadWriteBarrier();
    U copy[KNTWR_TICK_REMAINDER_WORDS];
    memcpy(copy,totals,sizeof copy);
    _ReadWriteBarrier();
    if(sequence==before) memcpy(const_cast<U*>(dst),copy,sizeof copy);
}

using Receiver = void (__fastcall*)(void*);
using Curve = U (__fastcall*)(void*,void*,U,U);
static U targets[Count];
template<Part part> void __fastcall Gate(void* self) {
    Frame* frame=current;
    auto* clock=frame ? frame->clock : nullptr;
    const LONGLONG begin=clock ? Now() : 0;
    // Original instructions at DFA8/DFB3 load the current receiver's vtable,
    // not a target learned at installation. All receiver return values are dead.
    if constexpr(part==model_cc) {
        if(clock) kntwr_tick_clocks::Edge(*clock,KNTWR_CLOCK_AVOIDANCE,true);
        if(!frame || !kntwr_avoidance::Run(reinterpret_cast<U>(self),frame->tick)) (*static_cast<Receiver**>(self))[1](self);
    } else if constexpr(part==model_c8) {
        if(!frame || !kntwr_avoidance::Combat(reinterpret_cast<U>(self),frame->tick)) (*static_cast<Receiver**>(self))[1](self);
    }
    else reinterpret_cast<Receiver>(targets[part])(self);
    if(!clock) return;
    const LONGLONG end=Now();
    if constexpr(part==call_6063c0) frame->Add(entry,begin-frame->start-frame->covered);
    if constexpr(part==model_cc) kntwr_tick_clocks::Edge(*clock,KNTWR_CLOCK_AVOIDANCE,false);
    frame->Add(part,end-begin);
}
template<Part part> U __fastcall CurveGate(void* self,void* edx,U output,U timeBits) {
    Frame* frame=current;
    const bool timed=frame && frame->clock;
    const LONGLONG begin=timed ? Now() : 0;
    const U result=reinterpret_cast<Curve>(targets[part])(self,edx,output,timeBits);
    if(timed) frame->Add(part,Now()-begin);
    return result; // EAX is consumed; callee pops the hidden result pointer and float.
}

// The builder has authenticated the complete source span on the live image.
// Check relocated destinations before modifying the unpublished clone.
inline int Install(uint8_t* tick,U bytes,U delta) {
    if(bytes!=0x1C5) return 0;
    struct Site { U offset; Part part; U expected,gate; };
    const Site sites[]={
        {0x05D,call_6063c0,0x6063C0+delta,reinterpret_cast<U>(&Gate<call_6063c0>)},
        {0x068,model_c8,0,reinterpret_cast<U>(&Gate<model_c8>)},
        {0x073,model_cc,0,reinterpret_cast<U>(&Gate<model_cc>)},
        {0x07E,call_6f73c0,0x6F73C0+delta,reinterpret_cast<U>(&Gate<call_6f73c0>)},
        {0x09F,spatial_817d20,0x817D20+delta,reinterpret_cast<U>(&Gate<spatial_817d20>)},
        {0x0C0,call_6f3d00,0x6F3D00+delta,reinterpret_cast<U>(&Gate<call_6f3d00>)},
        {0x0CB,call_600910,0x600910+delta,reinterpret_cast<U>(&Gate<call_600910>)},
        {0x112,curve_57e052,0x10E21F0+delta,reinterpret_cast<U>(&CurveGate<curve_57e052>)},
        {0x164,curve_57e0a4,0x10E21F0+delta,reinterpret_cast<U>(&CurveGate<curve_57e0a4>)}
    };
    const uint8_t loadAndCall[]={0x8B,0x01,0xFF,0x50,0x04};
    for(const Site& site:sites) {
        const uint8_t* p=tick+site.offset;
        if(!site.expected) {
            if(memcmp(p,loadAndCall,sizeof loadAndCall)) return 0;
        } else {
            U rel; memcpy(&rel,p+1,4);
            if(*p!=0xE8 || reinterpret_cast<U>(p+5)+rel!=site.expected) return 0;
        }
    }
    for(const Site& site:sites) {
        targets[site.part]=site.expected;
        uint8_t* p=tick+site.offset;
        const U rel=site.gate-reinterpret_cast<U>(p+5);
        *p=0xE8; memcpy(p+1,&rel,4);
    }
    return 1;
}
} // namespace kntwr_tick_remainder
