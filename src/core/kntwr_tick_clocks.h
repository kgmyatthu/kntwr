#pragma once
#include <windows.h>
#include <psapi.h>
#include "kntwr_runtime.h"

namespace kntwr_tick_clocks {
using U = uint32_t;

inline bool Faults(U& count) {
    PROCESS_MEMORY_COUNTERS m;
    if(!GetProcessMemoryInfo(GetCurrentProcess(),&m,sizeof m)) return false;
    count=m.PageFaultCount;
    return true;
}
inline void Begin(kntwr_tick_clock& c) {
    c={};
    if(Faults(c.faults)) c.valid|=KNTWR_CLOCK_FAULTS;
    if(QueryThreadCycleTime(GetCurrentThread(),&c.cycles)) c.valid|=KNTWR_CLOCK_CYCLES;
}
inline void End(kntwr_tick_clock& c) {
    uint64_t cycles;
    if(QueryThreadCycleTime(GetCurrentThread(),&cycles) && cycles>=c.cycles) c.cycles=cycles-c.cycles;
    else c.valid&=~KNTWR_CLOCK_CYCLES;
    U faults;
    if(Faults(faults)) c.faults=faults-c.faults; // DWORD rollover
    else c.valid&=~KNTWR_CLOCK_FAULTS;
}
inline void ObserveThread(kntwr_clock_thread& thread,U tid) {
    if(!thread.id) {
        thread.priority=GetThreadPriority(GetCurrentThread());
        BOOL disabled;
        thread.boost_disabled=GetThreadPriorityBoost(GetCurrentThread(),&disabled) ? disabled : -1;
        thread.process_class=GetPriorityClass(GetCurrentProcess());
        thread.id=tid;
    } else if(thread.id!=tid) thread.changed=1;
}
// Subtract on entry and add on return. Unsigned accumulation also handles
// repeated and nested calls, exactly like the inclusive site_us counters.
inline void Edge(kntwr_tick_clock& c,U index,bool entering) {
    uint64_t cycles;
    if(QueryThreadCycleTime(GetCurrentThread(),&cycles)) {
        if(entering) c.stage_cycles[index]-=cycles;
        else c.stage_cycles[index]+=cycles;
    } else c.stage_failed|=1u<<index;
}
inline void Site(kntwr_tick_clock* c,U site,bool entering) {
    if(!c) return;
    switch(site) {
#define KNTWR_CLOCK_EDGE(id) case id: Edge(*c,KNTWR_CLOCK_SITE_##id,entering); break;
        KNTWR_CLOCK_SITES(KNTWR_CLOCK_EDGE)
#undef KNTWR_CLOCK_EDGE
    }
}
} // namespace kntwr_tick_clocks
