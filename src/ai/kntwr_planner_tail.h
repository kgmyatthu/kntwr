#pragma once
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"

// Tick owner only: compare native execution with the time in the site-34
// wrapper (including the synchronous worker handoff, if any). Keep the
// largest site-24 residuals, not the largest controller or objective calls.
namespace kntwr_planner_tail {
using U=uint32_t;
struct Work { U local, handed, think, barrier; };
inline Work current;
inline U words[KNTWR_PLANNER_TAIL_WORDS];
// Isolate the caller from the native think's floating-point side effects,
// just as the separate worker did. Same x87 control word, empty stack,
// unchanged MXCSR on entry. We are already on the source CRT TLS thread.
inline void Run(U original,U planner,U flag) {
    __declspec(align(16)) unsigned char state[512];
    __asm {
        fxsave state
        fninit
        fldcw word ptr state
    }
    reinterpret_cast<void (__thiscall*)(void*,U)>(original)(reinterpret_cast<void*>(planner),flag);
    __asm fxrstor state
}
inline void Finish(const kntwr_trace_entry& e) {
    const auto* us=e.site_us;
    const auto* calls=e.site_calls;
    if (!calls[24]) return;
    const U other=us[33]+us[38];
    const U residual=us[24]>other?us[24]-other:0;
    constexpr U stride=KNTWR_PLANNER_TAIL_STRIDE;
    auto* rows=words+4;
    U i=KNTWR_PLANNER_TAIL_ROWS;
    while (i && residual>rows[(i-1)*stride+1]) --i;
    if (i==KNTWR_PLANNER_TAIL_ROWS) return;
    U* out=rows+i*stride;
    if (i+1<KNTWR_PLANNER_TAIL_ROWS)
        memmove(out+stride,out,(KNTWR_PLANNER_TAIL_ROWS-1-i)*stride*sizeof(U));
    const U row[]={e.tick,residual,us[2],us[18],us[24],us[27],us[33],us[34],us[38],
                   calls[27],calls[33],calls[34],calls[38],current.local,current.handed,current.think,current.barrier,
                   calls[40],calls[41]};
    static_assert(sizeof row==stride*sizeof(U),"planner tail row");
    memcpy(out,row,sizeof row);
}
}
