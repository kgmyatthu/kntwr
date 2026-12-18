#pragma once
#include "unit_order_stream.h"
#include <stdlib.h>

typedef struct UnitOrderStats {
    uint32_t battle,unit,alliance,orders,actions,moves,transitions,targets,issues,stutters;
    uint32_t last_move,halt,capacity,*intervals;
    BOOL halted,repeat,dirty,have_goal;
    float x,z,halt_x,halt_z;
} UnitOrderStats;
typedef struct UnitOrderCollector {
    HANDLE owner;
    OrderStream* stream;
    FILE* file;
    wchar_t path[MAXP+24];
    UnitOrderStats* rows;
    uint32_t size, capacity, events;
    BOOL failed;
} UnitOrderCollector;
static BOOL order_open(UnitOrderCollector* c,DWORD pid,const wchar_t* receipt) {
    if (swprintf_s(c->path,_countof(c->path),L"%ls.unit-orders.csv",receipt)<0) return FALSE;
    c->stream=order_stream_open(pid,&c->owner);
    if (!c->stream || _wfopen_s(&c->file,c->path,L"wb")) return FALSE;
    return fprintf(c->file,"battle,tick,unit,alliance,ai,event,command_type_va,issuer_return_va,issuer_class,constructor_return_va,previous_target,target,projected,trigger,members,x,z,moving\n")>0;
}
static void order_close(UnitOrderCollector* c) {
    if (c->file) fclose(c->file);
    if (c->stream) UnmapViewOfFile(c->stream);
    if (c->owner) CloseHandle(c->owner);
    for (uint32_t i=0;i<c->size;++i) free(c->rows[i].intervals);
    free(c->rows);
    memset(c,0,sizeof *c);
}
static const char* order_issuer(const OrderEvent* e) {
    const uint32_t va=e->caller;
    if (e->kind==OrderIssue) return "unit_reissue";
    if (e->kind==OrderAction) return va==0x585B8C ? "unit_reissue" : "unit_action";
    if (e->kind!=OrderPush) return "";
    // Attribution is the direct issuing code, not an inference from ownership.
    if (va>=0x837000 && va<0x860000) return "player_replay";
    if (va>=0x6C0000 && va<0x6E0000) return "group_formation";
    if ((va>=0x7C8000 && va<0x7CFA50) || (va>=0x799000 && va<0x79A000)) return "ai_controller";
    if (va>=0x740000 && va<0x7E0000) return "planner";
    if (va>=0x510000 && va<0x5A0000) return "unit_reissue";
    return "other";
}
static BOOL order_add(UnitOrderCollector* c,const OrderEvent* e) {
    static const char* const kind[]={"initial","order","action","move","halt","target","reissue"};
    static const char* const trigger[]={"","initial_path","periodic_path","layout","relayout"};
    const BOOL move=e->type==0x1321CA4 && e->kind==OrderPush;
    if (e->kind>=OrderKinds || (e->kind==OrderIssue && e->trigger>=_countof(trigger))) return FALSE;
    if (fprintf(c->file,"%u,%u,%u,%u,%u,%s,0x%08X,0x%08X,%s,0x%08X,%u,%u,%u,%s,%u,%.9g,%.9g,%u\n",
          e->battle,e->tick,e->unit,e->alliance,e->ai,kind[e->kind],e->type,e->caller,order_issuer(e),
          e->kind==OrderTarget ? 0:e->origin,e->kind==OrderTarget ? e->origin:0,e->target,
          e->kind==OrderTarget ? e->trigger:0,e->kind==OrderIssue ? trigger[e->trigger]:"",e->members,
          e->x,e->z,e->kind==OrderInitial || e->kind==OrderMove ? e->trigger:0)<0) return FALSE;
    ++c->events;
    if (!e->ai) return TRUE;
    uint32_t i=0;
    while (i<c->size && (c->rows[i].unit!=e->unit || c->rows[i].battle!=e->battle)) ++i;
    if (i==c->size) {
        if (c->size==c->capacity) {
            const uint32_t n=c->capacity ? c->capacity*2 : 128;
            UnitOrderStats* p=(UnitOrderStats*)realloc(c->rows,n*sizeof(*p));
            if (!p) return FALSE;
            c->capacity=n; c->rows=p;
        }
        memset(c->rows+i,0,sizeof *c->rows);
        c->rows[i].battle=e->battle; c->rows[i].unit=e->unit; c->rows[i].alliance=e->alliance;
        ++c->size;
    }
    UnitOrderStats* u=c->rows+i;
    if (e->kind==OrderPush) ++u->orders;
    if (e->kind==OrderAction) ++u->actions;
    if (e->kind==OrderTarget) ++u->targets;
    if (e->kind==OrderIssue) ++u->issues;
    if (move) {
        if (u->moves) {
            const uint32_t n=u->moves-1;
            if (n==u->capacity) {
                const uint32_t next=n ? n*2 : 16;
                uint32_t* p=(uint32_t*)realloc(u->intervals,next*sizeof(*p));
                if (!p) return FALSE;
                u->intervals=p; u->capacity=next;
            }
            u->intervals[n]=e->tick-u->last_move;
            u->dirty=TRUE;
            // Compare to the last goal *before* the halt, not a second
            // push to an unrelated destination while still stationary.
            if (u->halted && u->have_goal) {
                const float dx=e->x-u->halt_x,dz=e->z-u->halt_z;
                u->repeat=dx*dx+dz*dz<=25.f;
            }
        }
        ++u->moves; u->x=e->x; u->z=e->z; u->last_move=e->tick;
    } else if (e->kind==OrderHalt) {
        ++u->transitions; u->halt=e->tick; u->halted=TRUE;
        u->have_goal=u->moves!=0; u->halt_x=u->x; u->halt_z=u->z; u->repeat=FALSE;
    } else if (e->kind==OrderMove) {
        ++u->transitions;
        if (u->halted && e->tick-u->halt<30 && u->repeat) ++u->stutters;
        u->halted=FALSE;
    }
    return TRUE;
}
static BOOL order_drain(UnitOrderCollector* c) {
    if (!c->stream || !c->file || c->failed) return FALSE;
    OrderStream* s=c->stream;
    uint32_t i=(uint32_t)s->read, end=(uint32_t)InterlockedCompareExchange(&s->written,0,0);
    if (end-i>ORDER_EVENT_CAPACITY) c->failed=TRUE;
    while (i!=end && !c->failed) {
        OrderEvent event=s->events[i%ORDER_EVENT_CAPACITY];
        if (!order_add(c,&event)) c->failed=TRUE;
        else ++i;
    }
    InterlockedExchange(&s->read,(LONG)i);
    if (fflush(c->file)) c->failed=TRUE;
    return !c->failed;
}
static int order_delta_compare(const void* lhs,const void* rhs) {
    const uint32_t a=*(const uint32_t*)lhs,b=*(const uint32_t*)rhs;
    return (a>b)-(a<b);
}
