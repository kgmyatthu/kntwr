#pragma once
#include "unit_order_stream.h"
#include "core/kntwr_entry_patch.h"
#include "clones/kntwr_clones.h"
#include <intrin.h>

// Observation only. The command and issue probes see short-lived pushes that
// a ring snapshot would miss. Unit movement is sampled at simulation boundaries.
namespace unit_orders {
using U = uint32_t;
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline U delta, battle, refusal;
inline volatile LONG tick, busy;
inline OrderStream* stream;
inline SRWLOCK writer = SRWLOCK_INIT;
inline void Emit(OrderEvent e) {
    if (!stream || !e.unit) return;
    const U army=D(e.unit+0x1EC), side=army ? D(army+0xD8) : 0;
    if (!side) return;
    e.battle=battle; e.tick=U(tick); e.alliance=D(side+0x10); e.ai=D(side+0xC)!=0;
    AcquireSRWLockExclusive(&writer);
    const U n=U(stream->written);
    if (n-U(stream->read)>=ORDER_EVENT_CAPACITY) InterlockedIncrement(&stream->dropped);
    else {
        stream->events[n%ORDER_EVENT_CAPACITY]=e;
        InterlockedExchange(&stream->written,LONG(n+1));
    }
    ReleaseSRWLockExclusive(&writer);
}
inline void Target(U unit,U before,U after,bool projected) {
    if (!stream || before==after) return;
    OrderEvent e{};
    e.unit=unit; e.kind=OrderTarget; e.target=after; e.origin=before;
    e.type=0x1324B54; e.caller=0x581ACC; e.trigger=projected;
    Emit(e);
}
inline void Issue(U f,U type,U trigger,U origin) {
    if (!stream || !f || !D(f+0x18)) return;
    OrderEvent e{};
    e.kind=OrderIssue; e.unit=D(f+0x510); e.type=type; e.trigger=trigger;
    e.caller=origin; e.members=D(f+0x18);
    Emit(e);
}
inline void Path(U cmd,const U* frame) {
    if (!stream) return;
    const bool enter=(frame[0xF8/4]&255)!=0;
    Issue(D(cmd+4),D(cmd)-delta,enter ? OrderEnter : OrderPeriodic,enter ? 0x51A902 : 0x581B86);
}
struct State { U unit, moving; };
inline State units[4096];
inline void Observe(U model,U now) {
    if (!stream) return;
    InterlockedExchange(&tick,LONG(now));
    const U manager=D(model+0xB0);
    if (!manager) return;
    for (U s=0;s<D(manager+0x84);++s) {
        const U side=D(D(manager+0x88)+4*s);
        for (U a=0;a<D(side+0x20);++a) {
            const U army=D(D(side+0x24)+4*a);
            for (U i=0;i<D(army+0xF0);++i) {
                const U u=D(D(army+0xF4)+4*i);
                if (!u || !D(u+0x2CC) || !D(u+0xADC) || D(u+0xAA0)==2) continue;
                // Native 55C320: active formation override +A4, otherwise
                // 55C2E0 tests the top formation command's +C virtual.
                const U moving=reinterpret_cast<unsigned char (__thiscall*)(U)>(delta+0x55C320)(u)!=0;
                U h=(u>>4)%_countof(units), j=0;
                for (;j<_countof(units) && units[h].unit && units[h].unit!=u;++j) h=(h+1)%_countof(units);
                if (j==_countof(units)) { InterlockedIncrement(&stream->faults); return; }
                auto& prev=units[h];
                if (prev.unit && prev.moving==moving) continue;
                OrderEvent e{};
                e.unit=u; e.kind=!prev.unit ? OrderInitial : moving ? OrderMove : OrderHalt;
                e.trigger=moving; e.members=D(u+0x2CC); e.caller=0x55C320;
                const U f=D(u+0xADC), n=D(f+0x460);
                if (n && n<=8 && D(f+0x418+8*n)) e.type=D(D(f+0x418+8*n))-delta;
                prev={u,moving};
                Emit(e);
            }
        }
    }
}

// Verified frame sizes at the 20 unit enqueue sites (not the group rings
// which also use 56EAD0). Never search unrelated stack words for a caller.
inline U Issuer(U ret,const U* frame) {
    U saved;
    switch (ret) {
    case 0x55F8A1: case 0x560A21: case 0x560AD6: saved=8; break;
    case 0x55F92F: case 0x55FA3F: case 0x55FB4F: case 0x55FD64: saved=0x34; break;
    case 0x56025A: saved=4; break;
    case 0x5604E1: case 0x560514: case 0x560D91: case 0x560DC4: saved=0x6C; break;
    case 0x56070F: case 0x56091B: saved=0xC0; break;
    case 0x560B80: saved=0x34; break;
    case 0x561138: saved=0xC8; break;
    case 0x56124D: case 0x561517: case 0x56158D: saved=0x30; break;
    case 0x56144F: saved=0x9C; break;
    default: return ret;
    }
    return frame[4+saved/4]-delta;
}
inline void Push(const U* stack,bool action) {
    struct Type { U ret, vt, caller; };
    static constexpr Type types[]={
        {0x51D420,0x1323CBC,4},{0x51D444,0x1323D00,13},{0x51D4D0,0x1323F08,4},{0x51D550,0x1323EC4,4},
        {0x51D5E0,0x1324080,4},{0x51D620,0x1324184,4},{0x51D650,0x1322FFC,4},{0x51D680,0x132456C,4},
        {0x51D700,0x13245B0,4},{0x51D720,0x13245F4,4},{0x51D760,0x1324638,4},{0x51D780,0x1321CA4,4},
        {0x51D8B0,0x132467C,4},{0x51D920,0x1323858,4},{0x51D950,0x132389C,4},{0x51D990,0x1324B10,4},
        {0x51E1C0,0x1323BE0,4},{0x51E1F0,0x1323B98,4},{0x51E250,0x1323BF8,4},{0x51E271,0x1323C10,5},
        {0x51E2F1,0x1323C48,5},{0x51E342,0x1323C74,5},{0x51E371,0x1323C8C,5},{0x51E3CB,0x1323BB0,36},
        {0x51E5F6,0x1323BC8,8},{0x855E06,0x134AEDC,8}};
    const U slot=stack[1], u=action ? slot : D(slot);
    if (!u) return;
    // Temporary commands on the stack are not pushes.
    if (action ? stack[2]!=u+0x940 : (slot-(u+0x390)>=10*0x90 || (slot-u-0x390)%0x90)) return;
    const U ret=stack[0]-delta;
    for (const auto& t:types) if (ret==t.ret) {
        const U* caller=stack+t.caller;
        OrderEvent e{};
        e.unit=u; e.kind=action ? OrderAction : OrderPush; e.type=t.vt;
        e.origin=*caller-delta; e.caller=action ? e.origin : Issuer(e.origin,caller);
        if (t.vt==0x1321CA4 || t.vt==0x1323BB0) {
            float temp[3];
            const auto* pos=reinterpret_cast<const float* (__thiscall*)(U,float*)>(delta+0x80E9D0)(caller[3],temp);
            e.x=pos[0]; e.z=pos[2];
        }
        Emit(e);
        return;
    }
    InterlockedIncrement(&stream->faults);
}

// Preserve the complete integer, FP and flag state across each observation.
// The displaced spans contain no relative operands. A shared busy guard
// covers the out-of-line helper; each gate range covers its own entry/exit.
inline U resume[7], baseVt;
inline void __fastcall Record(const U* regs,U id) {
    __declspec(align(16)) unsigned char fp[512];
    _fxsave(fp);
    const U* frame=regs+9;
    if (id<2) Push(frame,id==1);
    else if (id<4) Path(regs[0],frame); // EDI = command
    else if (id<6) Issue(regs[0],0x13254D8,OrderLayout,frame[0x6C/4]-delta);
    else Issue(D(regs[4]+4),D(regs[4])-delta,OrderRelayout,0x581353); // EBX = command
    _fxrstor(fp);
}
#define ORDER_PROBE(n) __asm pushfd \
    __asm lock inc dword ptr [busy] \
    __asm pushad \
    __asm mov ecx,esp \
    __asm mov edx,n \
    __asm call Record \
    __asm popad \
    __asm lock dec dword ptr [busy] \
    __asm popfd
inline __declspec(naked) void OrderGate() {
    ORDER_PROBE(0)
    __asm push esi
    __asm mov esi,[baseVt]
    __asm mov [ecx],esi
    __asm mov esi,[esp]
    __asm push edi
    __asm jmp dword ptr [resume]
}
inline __declspec(naked) void ActionGate() {
    ORDER_PROBE(1)
    __asm mov edx,[esp+4]
    __asm mov eax,[esp+8]
    __asm jmp dword ptr [resume+4]
}
#define ORDER_PATH(n,name) inline __declspec(naked) void name() { \
    ORDER_PROBE(n) \
    __asm mov [esp+0xd8],esi \
    __asm jmp dword ptr [resume+4*n] \
}
#define ORDER_LAYOUT(n,name,offset) inline __declspec(naked) void name() { \
    ORDER_PROBE(n) \
    __asm xor ecx,ecx \
    __asm mov [esp+offset],ecx \
    __asm jmp dword ptr [resume+4*n] \
}
ORDER_PATH(2,PathGate)
ORDER_PATH(3,ClonePathGate)
ORDER_LAYOUT(4,LayoutGate,12)
ORDER_LAYOUT(5,CloneLayoutGate,12)
ORDER_LAYOUT(6,RelayoutGate,16)
#undef ORDER_PROBE
#undef ORDER_PATH
#undef ORDER_LAYOUT
struct Patch { U site,span,begin,end; uint8_t stock[8], live[8]; };
inline Patch patches[7];
inline bool Stop() {
    bool ok=true;
    for (auto& p:patches) if (p.site) {
        const kntwr_entry_patch::Guard guard(p.begin,p.end,&busy);
        if (!kntwr_entry_patch::Swap8(p.site,p.live,p.stock,p.span,guard,[&]{ p.site=0; })) ok=false;
    }
    if (ok && stream) { UnmapViewOfFile(stream); stream=nullptr; }
    return ok;
}
inline bool Start(U imageDelta,const kntwr_clone_set& clones) {
    delta=imageDelta;
    refusal=KNTWR_UNIT_ORDER_TRACE;
    stream=order_stream_open(GetCurrentProcessId(),nullptr);
    if (!stream) return false;
    battle=U(InterlockedIncrement(&stream->battles)); tick=0;
    memset(units,0,sizeof units);
    baseVt=delta+0x1321210;
    const U sites[]={delta+0x51D250,delta+0x51E180,delta+0x5850E3,clones.entries[KNTWR_CLONE_SOLVER_584E10]+0x2D3,
        delta+0x51A9FC,clones.entries[KNTWR_CLONE_SOLVER_51A9A0]+0x5C,
        delta+0x58134D}; // FORM_COMMAND rejoins native at 58123C, before this loop.
    const U spans[]={8,8,7,7,6,6,6};
    const char* pins[]={"\x56\xc7\x01\x10\x12\x32\x01\x57","\x8b\x54\x24\x04\x8b\x44\x24\x08",
        "\x89\xb4\x24\xd8\x00\x00\x00\x66","\x33\xc9\x89\x4c\x24\x0c\x39\x4f","\x33\xc9\x89\x4c\x24\x10\x8b\x40"};
    void (*const gates[])()={OrderGate,ActionGate,PathGate,ClonePathGate,LayoutGate,CloneLayoutGate,RelayoutGate};
    for (U i=0;i<_countof(sites);++i) {
        auto& p=patches[i];
        refusal=(i&1 && i>1) ? sites[i] : sites[i]-delta;
        p.begin=reinterpret_cast<U>(gates[i]); p.span=spans[i]; p.end=0;
        for (U j=0;j<88;++j) if (*reinterpret_cast<const uint16_t*>(p.begin+j)==0x25FF &&
            D(p.begin+j+2)==reinterpret_cast<U>(resume+i)) { p.end=p.begin+j+6; break; }
        if (!p.end || sites[i]<0x10000) { Stop(); return false; }
        resume[i]=sites[i]+spans[i];
        memcpy(p.stock,pins[i<2 ? i : i/2+1],8);
        if (!i) memcpy(p.stock+3,&baseVt,4);
        memcpy(p.live,p.stock,8); p.live[0]=0xE9;
        const U rel=p.begin-sites[i]-5;
        memcpy(p.live+1,&rel,4);
        if (!kntwr_entry_patch::Swap8(sites[i],p.stock,p.live,p.span,{},[&]{ p.site=sites[i]; })) {
            Stop(); return false;
        }
    }
    return true;
}
} // namespace unit_orders
