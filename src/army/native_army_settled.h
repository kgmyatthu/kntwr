#pragma once
#include "native_army_queue_slots.h"
#include <float.h>
#include <cmath>

// The owner already has a unit move, formation FSM, ready path with its
// initial cursor (51A5AC), or an explicit queued layout. No speculative commands,
// native allocation, request publication or list growth run in this pass.
namespace kntwr_army_settled {
namespace qs=kntwr_army_queue_slots;
namespace sm=kntwr_army_samples;
namespace ns=ntw_solver;
namespace nf=ntw_formation_layout;
using sm::D;
using sm::U;
constexpr U maxBatch=32;
struct Approach {
    U cap[0xA4/4], corridor[0xA4/4], path[0x90/4], move[0x5C/4];
    U ring, serial, source;
    qs::Job *slots, *follow;
    qs::Crossing crossing;
    bool matched, dirty;
};
struct Slot { U flag,x,y,z,cell,frame; uint16_t angle; U a,b; };
static_assert(sizeof(Slot)==36);
struct Job {
    U f, layout, owner, command, serial, type, source, width, cursor[2], query;
    U issuer, progress;
    U ring, ringCount, ringSerial, ringArgs[15];
    bool ringRejected;
    const qs::Job* r2;
    U selected;
    // 582ECC passes a stack copy of these exact inputs to 7F2680.
    U destination[5], moveAngle, moveWidth, moveRadius, moveCount, layoutFields[4], generated;
    nf::Piece line;
    sm::DestinationWord failure;
    bool oriented, cached, queued, farForced, lazy, implicit, proven;
    Approach* approach;
    const sm::Roster* postR2;
    U cap[0xA4/4], corridor[0xA4/4];
    sm::StageWord kind;
    sm::Roster roster;
    U x[ns::kMaxM],z[ns::kMaxM],angle[ns::kMaxM];
    Slot slots[ns::kMaxM];
    ns::Entry12 before[ns::kMaxM],after[ns::kMaxM];
    U first, n, eax;
    bool ready, consumed, pending, surfaces;
    ns::Counters counters;
};
struct Batch {
    Job jobs[maxBatch];
    // Distinguish a newly issued command from an ineligible one, even
    // when all solve lanes are full or the formation is outside 128..800.
    struct Move { U command,path; } moves[sm::maxJobs];
    U moveCount;
    struct Entry { U owner,head,serial,ready; } entry[sm::maxJobs];
    U entryCount, destinationCount;
    qs::Job* destinations[qs::maxJobs];
    ns::Workspace* workspace[maxBatch];
    U lanes, active, count, approachCount;
    U order[maxBatch];
    volatile LONG next;
    Approach approaches[qs::maxJobs];
    ns::Env env;
    ns::Policy policy;
};
inline Batch* batch;
inline U Lanes(U workers) {
    const U cap=sm::bursts ? maxBatch : 4;
    return workers<cap ? workers+1 : cap;
}
inline bool Byte(U p) { return *reinterpret_cast<const uint8_t*>(p)!=0; }
inline U Width(U state,U owner) {
    if (sm::F(state+0x48)>0) return D(state+0x48);
    const U layout=D(owner+0x384);
    return layout ? D(layout+0x24) : 0;
}
inline U Current(U f) {
    const U n=D(f+0x460);
    return n && n<=8 ? D(f+0x420+(n-1)*8) : 0;
}
inline bool Path(Job& j,U path) {
    if (!Byte(path+0x8C) || !D(path+0x84) || !D(path+0x54)) return false;
    j.kind=sm::PathHit; j.source=path; j.width=D(path+0x54);
    memcpy(j.cursor,reinterpret_cast<void*>(path+0x84),8);
    return true;
}
inline U MemberCount(U owner) {
    return reinterpret_cast<U (__thiscall*)(U)>(qs::delta+0x5698A0)(owner);
}
inline bool Near(Job& j);
inline U Head(U owner);
// 8102F0 can splice an extra arc only at a separated joint with a
// coincident left or right edge. Refuse both branches before touching
// 7F8DD0 (surface search, shared native scratch).
inline bool Seam(const U* a,const U* b) {
    const auto* p=reinterpret_cast<const float*>(a);
    const auto* q=reinterpret_cast<const float*>(b);
    if (std::fabs(q[7]-p[5])<=.01f && std::fabs(q[8]-p[6])<=.01f) return false;
    for (const float side:{-.5f,.5f}) {
        const float x=p[5]+p[26]*p[30]*side,z=p[6]+p[27]*p[30]*side;
        if (std::fabs((q[7]+q[28]*q[31]*side)-x)<=.01f &&
            std::fabs((q[8]+q[29]*q[31]*side)-z)<=.01f) return true;
    }
    return false;
}
inline U Heading(float x,float z) {
    // 810F01..810F76 rounds fpatan to float before scaling.
    const float scale=sm::F(qs::delta+0x1325DAC);
    U result;
    __asm {
        fld x
        fld z
        fpatan
        fstp x
        movss xmm0,x
        mulss xmm0,scale
        movss x,xmm0
        fld x
        fistp result
    }
    return uint16_t(result);
}
// An already-issued, forward order also needs its first advanced slots
// before 584E10 can decide whether it needs a terminal assignment. Keep
// the two generated nodes private, including their links to this path.
inline void Forward(const Job& j) {
    if (!sm::bursts || !sm::issue || !batch || !qs::jobs ||
        qs::count+batch->destinationCount+batch->approachCount>=qs::maxJobs) return;
    auto& a=batch->approaches[batch->approachCount++];
    a.slots=&qs::jobs[qs::maxJobs-batch->approachCount-batch->destinationCount];
    a.follow=nullptr;
    // 53804C/53805A clear the old queues first. 521F94 leaves a
    // forced assignment due when the displaced R2 filled its cache.
    const U old=Current(j.f);
    a.dirty=!D(j.f+0x2788) && (Byte(j.f+0x278C) ||
        (old && D(old)==qs::delta+0x1325470 && Byte(old+0x44)));
    a.ring=j.ring; a.serial=j.ringSerial; a.source=0; a.matched=false;
    memcpy(a.cap+3,j.cap+3,sizeof a.cap-12);
    memcpy(a.corridor+3,j.corridor+3,sizeof a.corridor-12);
    a.cap[0]=a.corridor[0]=reinterpret_cast<U>(a.path);
    a.cap[1]=a.corridor[2]=0;
    a.cap[2]=reinterpret_cast<U>(a.corridor);
    a.corridor[1]=reinterpret_cast<U>(a.cap);
    a.path[0x30/4]=1;
    memcpy(a.path+0x40/4,j.destination,20);
    a.path[0x54/4]=j.width;
    a.path[0x80/4]=a.cap[2];
    a.move[0x40/4]=j.moveAngle<<16;
    a.slots->formation=j.f;
}
inline void __fastcall ProjectApproach(void* context,U k) {
    auto& a=static_cast<Approach*>(context)[k];
    auto& q=*a.slots;
    q.ready=q.lazy=false;
    const U f=q.formation;
    if (!D(D(D(f+0x1C))+0x1E8)) return;
    const U saved=_mm_getcsr();
    const uint16_t cw=qs::Control(), desired=sm::control;
    _mm_setcsr(sm::mxcsr);
    __asm fldcw desired
    auto* initial=a.path+0x84/4;
    reinterpret_cast<U (__thiscall*)(U,U*,U,U*)>(qs::delta+0x555EA0)(f,initial,0,a.corridor);
    U prefix[0x80/4]{};
    prefix[1]=f; prefix[6]=reinterpret_cast<U>(a.path);
    prefix[8]=1; prefix[9]=*reinterpret_cast<const uint8_t*>(a.ring+0x59);
    prefix[10]=1; prefix[13]=initial[0]; prefix[14]=initial[1];
    q.initial=true;
    if (qs::Project(q,f,reinterpret_cast<U>(prefix),a.ring)) {
        q.command=reinterpret_cast<U>(a.move);
        q.ready=nf::Generate(q.input,q.slots,q.input.men,&q.result)==nf::kOk && q.result.count==q.input.men;
        q.lazy=sm::lazyMoves && q.ready && qs::InitialCrossing(q,&a.crossing);
        // 51A8F4 starts with the first member. 581AE4 then clamps
        // the selected index and 581AEB reprojects without the 584E91
        // speed advance. Keep the two cursors and row buffers distinct.
        if (a.follow && q.ready && !q.lazy) {
            auto& next=*a.follow;
            reinterpret_cast<void (__thiscall*)(U*)>(qs::delta+0x531A70)(prefix);
            next.command=reinterpret_cast<U>(prefix);
            next.formation=f;
            next.initial=false;
            qs::Compute(&next,0);
            next.issued=true;
            next.command=0;
            next.initial=true; // not addressable until the owner installs the new command
        }
    }
    __asm fldcw cw
    _mm_setcsr(saved);
}
// Project the *first* 7FC950 probe, not the terrain search. Never enter
// 56CF70/7FCA90. A moved probe, non-straight route or delayed query is
// rejected against the real path at issue, before any result can publish.
inline bool FarPath(Job& j) {
    const U agg=j.f+0x62C, center=agg+0x9C;
    if (D(center+0x10) || !D(j.owner+0x14)) { sm::Far(sm::FarOrigin); return false; }
    const U model=D(D(j.owner+0x14)+8);
    const float cx=sm::F(center),cz=sm::F(center+8);
    float front[]={cx,cz};
    if (const U leader=D(agg+0xEC)) {
        const U row=D(agg+0x11C), selected=row ? D(row+0x14) : 0;
        const U m=selected && !Byte(selected+0x231) ? selected : leader;
        for (U i=0;i<2;++i) {
            const float a=sm::F(m+0x108+8*i);
            front[i]=a+(sm::F(m+0x114+8*i)-a)*.5f;
        }
    }
    const float x=sm::F(j.ring+0x24), z=sm::F(j.ring+0x2C);
    if (Byte(j.ring+0x4C)) {
        const float ax=sm::F(j.ring+0x38),az=sm::F(j.ring+0x40);
        const float dx=ax-front[0],dz=az-front[1];
        if (dx*(x-ax)+dz*(z-az)>=0) {
            if (dx*dx+dz*dz>=25.f || D(j.ring+0x48)) { sm::Far(sm::FarOrigin); return false; }
            front[0]=ax; front[1]=az;
        }
    }
    const float dx=x-front[0],dz=z-front[1], width=sm::F(reinterpret_cast<U>(&j.width));
    if (!model || !(std::fabs(dx)>.01f || std::fabs(dz)>.01f)) { sm::Far(sm::FarOrigin); return false; }
    const U angle=Heading(dx,dz);
    // Direct 8110A7 and 8111D6. These constructors write only caller
    // storage; both surface sets start and remain empty.
    U box[9];
    using Piece=U (__cdecl*)(U*,U,U*);
    const auto piece=reinterpret_cast<Piece>(qs::delta+0x7FC790);
    reinterpret_cast<U (__cdecl*)(U*,U,U,float*,U,float)>(qs::delta+0x7FC920)(
        box,j.moveCount,j.layout,front,angle,width);
    piece(j.cap+3,model,box);
    const float midpoint[]={(x+front[0])*.5f,(z+front[1])*.5f};
    reinterpret_cast<U (__thiscall*)(U*,const float*,U,float,float)>(qs::delta+0x721180)(
        box,midpoint,angle,width,std::sqrt(dx*dx+dz*dz));
    piece(j.corridor+3,model,box);
    // 810C89 loads the third argument (the terminal corridor, not
    // the starting cap) for both 555EA0 and the 810D3A facing test.
    const float* start=reinterpret_cast<float*>(j.corridor+0x84/4);
    const float dot=(start[1]-cz)*sm::F(agg+0x38)+(start[0]-cx)*sm::F(agg+0x34);
    if (Seam(j.cap,j.corridor)) { sm::Far(sm::FarSeam); return false; }
    if (!(dot<0)) {
        sm::Far(sm::FarForward);
        if (!j.implicit) Forward(j);
        return false;
    }
    j.cap[0]=j.cap[1]=j.corridor[0]=j.corridor[2]=0;
    j.cap[2]=reinterpret_cast<U>(j.corridor); j.corridor[1]=reinterpret_cast<U>(j.cap);
    j.farForced=true; j.kind=sm::PathHit;
    sm::Far(sm::FarSelected);
    return true;
}
inline bool SameNode(const U* expected,U actual) {
    // Ignore linkage and uninitialized padding, compare every geometric
    // field copied by 61E0A0, including the projected cursor endpoints.
    return actual && !D(actual+0x50) && !D(actual+0x5C) &&
        !memcmp(expected+3,reinterpret_cast<void*>(actual+12),6) &&
        !memcmp(expected+5,reinterpret_cast<void*>(actual+20),20) &&
        !memcmp(expected+25,reinterpret_cast<void*>(actual+0x64),2) &&
        !memcmp(expected+26,reinterpret_cast<void*>(actual+0x68),0x34) &&
        *reinterpret_cast<const uint8_t*>(actual+0x9C)==*reinterpret_cast<const uint8_t*>(expected+39);
}
inline bool AdmitFar(Job& j) {
    const U path=j.source;
    if (!qs::Complete(path)) { sm::Far(sm::FarDeferred); return false; }
    if (!Byte(path+0x8C)) { sm::Far(sm::FarNotForced); return false; }
    const U route=D(path+0x80),cap=route ? D(route+4) : 0;
    if (D(path+0x54)!=j.width || D(path+0x34)!=j.owner || !SameNode(j.cap,cap) ||
        !SameNode(j.corridor,route) || D(cap+4) || D(cap+8)!=route || D(route+8)) {
        sm::Far(sm::FarGeometry); return false;
    }
    if (D(path+0x84)!=(j.generated ? j.cursor[0] : j.cursor[0]==reinterpret_cast<U>(j.cap) ? cap : route) ||
        D(path+0x88)!=j.cursor[1]) { sm::Far(sm::FarCursor); return false; }
    j.cursor[0]=D(path+0x84);
    return true;
}
// 51A70D creates the destination slot vector even when the assignment
// is lazy. Reuse the unused tail of this pass's slot arena, not the solve
// lanes. This does not issue a path, advance a command or run a solve.
inline void Terminal(Job& j) {
    if (!batch || !qs::jobs || qs::count+batch->destinationCount+batch->approachCount>=qs::maxJobs) return;
    const U gen=D(D(j.layout)+0x24);
    if (gen!=qs::delta+qs::va::kGeneratorStock && gen!=qs::delta+qs::va::kGeneratorMod) return;
    const U world=D(j.owner+0x14),model=world ? D(world+8) : 0;
    const U map=model ? D(model+0xB4) : 0, link=map ? D(map) : 0;
    const U terrain=link ? D(link+8) : 0, height=terrain ? D(terrain+0x9C) : 0;
    if (!height) return;
    auto& d=qs::jobs[qs::maxJobs-1-batch->destinationCount-batch->approachCount];
    auto& in=d.input;
    in={};
    if (!qs::Terrain(d,height)) return;
    d.ready=false; d.initial=true; d.layout=j.layout; d.generator=gen;
    d.owner=j.owner; d.command=j.ring; d.ringSerial=j.ringSerial; d.formation=j.f; d.mxcsr=sm::mxcsr;
    in.pieces=d.pieces; in.pieceCount=1; d.pieces[0]=j.line;
    in.men=D(j.f+0x18); in.origin.frame=-1;
    memcpy(&in.origin.x,j.destination,12); memcpy(&in.f,&j.width,4);
    memcpy(&in.layout8,j.layoutFields,16);
    in.fpuControlWord=sm::control; in.modActive=gen==qs::delta+qs::va::kGeneratorMod;
    batch->destinations[batch->destinationCount++]=&d;
}
inline void __fastcall GenerateTerminal(void* context,U k) {
    auto& d=*static_cast<qs::Job**>(context)[k];
    const U saved=_mm_getcsr();
    _mm_setcsr(d.mxcsr);
    d.ready=nf::Generate(d.input,d.slots,d.input.men,&d.result)==nf::kOk;
    _mm_setcsr(saved);
}
inline U __fastcall TerminalSlots(U layout,U command,U out,U container,U width,U men) {
    if (batch && sm::farMoves) {
        for (U i=0;i<batch->destinationCount;++i) {
            auto& d=*batch->destinations[i];
            if (D(command+4)!=d.formation) continue;
            const bool ok=d.ready && Head(d.owner)==d.command && D(d.command)==qs::delta+0x1321CA4 &&
                D(d.command+4)==d.ringSerial && D(command+0x20)==container && qs::Matches(d,layout,container,width,men);
            d.ready=false;
            if (ok) {
                qs::EmitSlots(d,out,men); sm::Far(sm::FarSlots);
                return out;
            }
            break;
        }
        sm::Far(sm::FarSlotMiss);
    }
    return reinterpret_cast<decltype(&TerminalSlots)>(D(D(layout)+0x24))(layout,command,out,container,width,men);
}
inline bool Destination(Job& j,U point,U angle,U width,U path) {
    // 65D740 uses path width; 65D7D0 uses move width. A world cell is
    // not a parent. Admit compares the complete post-7FF280 request.
    if (!sm::destinations || !width || D(point+0x10) || (path && width!=D(path+0x54)) ||
        D(D(j.layout)+0xC)!=qs::delta+0x63A1D0 || D(D(j.layout)+0x10)!=qs::delta+0x642D00 ||
        D(D(j.layout)+0x14)!=qs::delta+0x642B50) return false;
    j.moveCount=MemberCount(j.owner);
    if (!j.moveCount) return false;
    j.source=path; j.moveWidth=j.width=width;
    j.moveRadius=D(j.owner+0x2EC);
    j.moveAngle=angle;
    memcpy(j.destination,reinterpret_cast<void*>(point),sizeof j.destination);
    memcpy(j.layoutFields,reinterpret_cast<void*>(j.layout+8),sizeof j.layoutFields);
    if (sm::ringMoves && !Near(j)) {
        sm::Ring(j.ring ? sm::RingFar : sm::ReadyFar);
        if (!j.ring) {
            if (sm::lazyMoves) for (U i=0;i<qs::count;++i) {
                const auto& q=qs::jobs[i];
                if (q.initial && q.ready && q.lazy && q.command==j.issuer && q.path==path &&
                    q.formation==j.f && q.layout==j.layout) {
                    j.oriented=j.lazy=true; j.kind=sm::LayoutHit;
                    sm::LazyCount(sm::LazyReady);
                    return true;
                }
            }
            return false;
        }
        if (!sm::farMoves) return false;
        if (j.line.dir[0] || j.line.dir[1]) Terminal(j);
        return FarPath(j);
    }
    j.oriented=true;
    j.kind=sm::LayoutHit;
    sm::Destination(sm::DestSelected);
    return true;
}
// 582680 calls the head's +4 once, before advancing the internal action
// queue at 582081. 51D250 assigns a serial even when a slot is recycled.
inline U Head(U owner) {
    const U count=D(owner+0x930), head=D(owner+0x934);
    return count && count<=10 && head<10 ? owner+0x398+0x90*head : 0;
}
inline bool Pending(U cmd) {
    return Byte(cmd+0x80) && !Byte(cmd+0x81) && !Byte(cmd+0x10) && !Byte(cmd+0x1D);
}
inline bool Line(Job& j,nf::Input& in);
inline bool HasRing(Job& j,Approach* approach=nullptr) {
    const U u=j.owner, cmd=Head(u);
    if (!cmd || D(cmd)!=qs::delta+0x1321CA4 || !Pending(cmd) ||
        D(cmd+8)!=cmd-8 || D(cmd-8)!=u || D(cmd+12)!=u+0x940) return false;
    j.implicit=!Byte(cmd+0x50);
    if (j.implicit ? !sm::bursts || !sm::farMoves || approach : !Byte(cmd+0x5A)) return false;
    const U previous=D(u+0x384);
    const U width=Byte(cmd+0x58) ? D(cmd+0x54) : previous ? D(previous+0x24) : 0;
    j.ring=cmd;
    j.ringCount=D(u+0x930);
    j.ringSerial=D(cmd+4);
    memcpy(j.ringArgs,reinterpret_cast<void*>(cmd+0x24),sizeof j.ringArgs);
    j.command=j.f+0x488; j.type=qs::delta+0x1333D6C;
    if (j.implicit) {
        // 550B94 computes a heading for 537FD0, but both move constructors
        // pass the neutral angle and force a route (550CA8 / 51E5AD).
        if (!width || D(cmd+0x34) || D(D(j.layout)+0xC)!=qs::delta+0x63A1D0 ||
            D(D(j.layout)+0x10)!=qs::delta+0x642D00 || D(D(j.layout)+0x14)!=qs::delta+0x642B50) return false;
        j.moveCount=MemberCount(u);
        j.moveWidth=j.width=width;
        return j.moveCount && FarPath(j);
    }
    if (approach) {
        if (!approach->slots->lazy) {
            // The native 581B38 gate is still authoritative. The command
            // does not have an address until FirstSlots sees the real path.
            j.ring=0;
            j.kind=sm::QueueHit;
            j.type=qs::delta+0x1325470;
            j.r2=approach->follow;
            j.width=width;
            j.source=0;
            return true;
        }
        j.approach=approach; j.oriented=j.lazy=true; j.kind=sm::LayoutHit;
        j.moveCount=MemberCount(u); j.moveWidth=j.width=width; j.moveRadius=D(u+0x2EC);
        j.moveAngle=*reinterpret_cast<uint16_t*>(cmd+0x4E);
        memcpy(j.destination,j.ringArgs,sizeof j.destination);
        memcpy(j.layoutFields,reinterpret_cast<void*>(j.layout+8),sizeof j.layoutFields);
        nf::Input in{};
        memcpy(&in.f,&width,4);
        memcpy(&in.layout8,j.layoutFields,16);
        return Line(j,in);
    }
    if (!Destination(j,cmd+0x24,*reinterpret_cast<uint16_t*>(cmd+0x4E),width,0)) return false;
    if (!j.farForced) sm::Ring(sm::RingSelected);
    return true;
}
inline bool CheckRing(Job& j,bool issued) {
    if (j.ringRejected) return false;
    const U head=Head(j.owner);
    sm::RingWord miss;
    if (!head) miss=sm::RingCancelled;
    else if (head!=j.ring || D(j.owner+0x930)!=j.ringCount) miss=sm::RingReordered;
    else if (D(head)!=qs::delta+0x1321CA4 || D(head+4)!=j.ringSerial ||
             D(head+8)!=head-8 || D(head-8)!=j.owner || D(head+12)!=j.owner+0x940 ||
             memcmp(j.ringArgs,reinterpret_cast<void*>(head+0x24),sizeof j.ringArgs))
        miss=sm::RingReplaced;
    else if (!Byte(head+0x80) || Byte(head+0x10) || Byte(head+0x1D) ||
             Byte(head+0x81)!=issued) miss=sm::RingCancelled;
    else return true;
    if (j.farForced) sm::Far(sm::FarChanged); else sm::Ring(miss);
    j.ringRejected=true;
    return false;
}
inline void OnIssue(U cmd,U move,U owner,U queue,U args) {
    if (!batch || !sm::insideUnit) return;
    for (U i=0;i<batch->approachCount;++i) {
        auto& a=batch->approaches[i];
        if (a.ring!=cmd || a.serial!=D(cmd+4) || !a.slots->ready) continue;
        const U path=D(move+0x50);
        if (qs::Complete(path) && !Byte(path+0x8C) && D(path+0x34)==owner) a.source=path;
        break;
    }
    for (U i=0;i<batch->count;++i) {
        auto& j=batch->jobs[i];
        if (!j.ring || j.owner!=owner || j.issuer || !j.ready) continue;
        if (!CheckRing(j,false)) return;
        const auto* issued=reinterpret_cast<const uint8_t*>(args);
        const auto* order=reinterpret_cast<const uint8_t*>(j.ringArgs);
        if (cmd!=j.ring || queue!=owner+0x940 || qs::UnitCommand(owner)!=move ||
            D(move)!=qs::delta+0x1323BB0 || D(move+4)!=owner || D(move+8)!=queue ||
            memcmp(order,issued,20) || issued[0x28]!=order[0x28] ||
            (issued[0x28] && memcmp(issued+0x14,order+0x14,20)) ||
            D(args+0x30)!=j.moveWidth || issued[0x34]!=order[0x35] || !issued[0x35] ||
            (j.implicit ? (issued[0x2C] || *reinterpret_cast<const uint16_t*>(issued+0x2A)!=
                *reinterpret_cast<const uint16_t*>(qs::delta+0x14A3498)) : memcmp(issued+0x2A,order+0x2A,3))) {
            j.ringRejected=true;
            if (j.farForced) sm::Far(sm::FarChanged); else sm::Ring(sm::RingMismatch);
            return;
        }
        j.issuer=move; j.progress=D(move+0x10); j.source=D(move+0x50);
        if (j.farForced) {
            sm::Far(sm::FarIssued);
            j.ringRejected=!AdmitFar(j);
            if (!j.ringRejected && j.implicit) j.generated=j.source;
            return;
        }
        sm::Ring(sm::RingIssued);
        if (!qs::Complete(j.source)) { j.ringRejected=true; sm::Ring(sm::RingWaiting); }
        return;
    }
}
inline U __fastcall FirstSlots(U layout,U cmd,U out,U container,U width,U men) {
    if (batch && batch->approachCount && !D(cmd+0x10)) {
        // 522D70 can recycle a sampled R2's address even if the new
        // projection fails validation. Retire its slots AND rows; a zero
        // command is a real lookup key outside StormRoute2Gate.
        for (U k=0;k<qs::count;++k) {
            auto& old=qs::jobs[k];
            if (!old.initial && old.command==cmd) qs::Retire(old);
        }
        for (U i=0;i<batch->approachCount;++i) {
            auto& a=batch->approaches[i];
            auto& q=*a.slots;
            if (q.formation!=D(cmd+4) || !a.source || a.source!=D(cmd+0x18)) continue;
            if (!q.ready || q.owner!=D(q.formation+0x510) || Head(q.owner)!=a.ring ||
                D(a.ring+4)!=a.serial || !qs::Matches(q,layout,container,width,men)) {
                sm::CountBurst(sm::ApproachMiss);
                break;
            }
            qs::EmitSlots(q,out,men);
            a.matched=true;
            if (a.follow && a.follow->ready) {
                auto& next=*a.follow;
                const U node=D(a.source+0x80),cap=node ? D(node+4) : 0;
                if (SameNode(a.corridor,node) && SameNode(a.cap,cap) && D(cap+8)==node &&
                    !D(node+8) && !D(cap+4) && D(a.source+0x54)==width) {
                    const auto live=[&](U p) { return p==reinterpret_cast<U>(a.cap) ? cap : node; };
                    next.cursor[0]=live(next.cursor[0]);
                    next.prior[0]=live(next.prior[0]);
                    next.path=a.source; next.command=cmd; next.initial=false;
                    next.mode=D(cmd+0x20);
                    qs::Add(qs::Precomputed);
                    if (a.dirty) for (U k=0;k<batch->count;++k) {
                        auto& j=batch->jobs[k];
                        if (j.r2!=&next) continue;
                        j.command=cmd; j.serial=D(cmd+8); j.source=a.source;
                        break;
                    }
                }
            }
            sm::CountBurst(sm::ApproachUsed);
            return out;
        }
    }
    return qs::FirstSlots(layout,cmd,out,container,width,men);
}
// 585269 is entered only after the live 5516D0 returned true. Compare
// the actual witness, not just the fact that *some* man crossed. A
// changed target/cursor, marker, limit or pose never commits a stale solve.
inline void __fastcall Threshold(U cmd,const U* frame) {
    if (!batch || !sm::insideUnit) return;
    for (U i=0;i<batch->count;++i) {
        auto& j=batch->jobs[i];
        if (!j.approach || j.f!=D(cmd+4) || j.consumed || !j.ready) continue;
        const auto& a=*j.approach;
        const auto& c=a.crossing;
        const U path=D(cmd+0x18),node=frame[0xD0/4],slot=frame[0xE4/4],man=frame[0xF0/4];
        if (a.matched && path==a.source && path==j.source && node && node==D(path+0x80) &&
            !D(node+8) && SameNode(a.corridor,node) && frame[0xD4/4]==a.slots->cursor[1] &&
            D(cmd+0x20)==j.generated && D(cmd+0x40)==c.limit && man==c.man && D(man+0x1F4)==c.id &&
            D(cmd+0x78) && !Byte(D(cmd+0x78)+c.id) && frame[0xD8/4]==36*c.index &&
            slot && !D(slot+0x10) && frame[0x84/4]==c.x && frame[0x88/4]==c.z) {
            j.approach=nullptr;
            j.proven=true;
        } else {
            sm::CountBurst(sm::CrossingStale);
        }
        return;
    }
}
inline bool Queue(Job& j) {
    const U cmd=Current(j.f);
    if (!cmd || D(cmd+4)!=j.f) return false;
    j.command=cmd; j.type=D(cmd); j.serial=D(cmd+8); j.kind=sm::QueueHit;
    if (j.type==qs::delta+0x13239F0 && Byte(j.f+0x278C) && !D(j.f+0x2788)) {
        j.source=D(cmd+0x18); j.width=D(cmd+0x1C);
    } else if (j.type==qs::delta+0x1325428 && Byte(cmd+0x35) && D(cmd+0x24)==j.layout) {
        j.source=D(cmd+0x28); j.width=D(cmd+0x2C);
        // 51B3A2 already materialized the complete terrain-correct poses.
        j.cached=sm::destinations && D(cmd+0x40)==D(j.f+0x18) && D(cmd+0x44);
        if (sm::ringMoves) {
            // Only entering 1450C88 calls 4F84CD→5736B0. An active
            // request with no target makes 63E290 return false at once.
            if (D(cmd+0x1C)!=qs::delta+0x1450C84) { sm::Ring(sm::CachePast); return false; }
            const U members=D(j.f+0x1C);
            for (U i=0;i<D(j.f+0x18);++i) {
                const U man=D(members+4*i);
                if (*reinterpret_cast<const uint8_t*>(man+0x35B)==1 &&
                    *reinterpret_cast<const uint8_t*>(man+0x2E4)!=1 && !D(man+0x224)) {
                    sm::Ring(sm::CacheBusy); return false;
                }
            }
        }
    } else if (sm::destinations && j.type==qs::delta+0x1325470 && Byte(j.f+0x278C) && !D(j.f+0x2788)) {
        // 581B38 forces the projected R2. 576B42 fixes the chosen man
        // ahead of the active suffix on all but the first invocation.
        for (U k=0;k<qs::count;++k) {
            const auto& q=qs::jobs[k];
            if (q.initial || !q.ready || q.command!=cmd || q.formation!=j.f ||
                q.result.count!=D(j.f+0x18)) continue;
            if (Byte(cmd+0x7C)) {
                if (Byte(j.f+0x734)) return false;
                j.selected=q.selected;
            }
            j.r2=&q; j.source=q.path; j.width=D(q.path+0x54);
            break;
        }
        if (!j.r2) return false;
        j.queued=true;
    } else if (sm::lazyMoves && j.type==qs::delta+0x1325470 && !Byte(cmd+0x44)) {
        for (U i=0;i<qs::count;++i) {
            const auto& q=qs::jobs[i];
            if (q.initial || !q.ready || !q.lazy || q.command!=cmd || q.formation!=j.f) continue;
            j.lazy=true;
            j.source=D(cmd+0x54); j.width=D(q.path+0x54);
            if (!Byte(cmd+0x3C) && (!Byte(cmd+0x7C) || !Byte(j.f+0x734))) j.postR2=&q.roster;
            sm::LazyCount(sm::LazySelected);
            return true;
        }
        return false;
    } else if (sm::destinations && j.type==qs::delta+0x13250D0 && Byte(cmd+0x15D)) {
        const U query=D(cmd+0x13C);
        if (!query || !Byte(query+8) ||
            (Byte(cmd+0x138) && D(cmd+0x134) && D(cmd+0x134)!=j.layout)) return false;
        j.source=D(query+0x48); j.width=D(cmd+0x158);
        j.queued=true;
    } else return false;
    return j.source && j.width;
}
inline bool Select(Job& j,U f,Approach* approach=nullptr) {
    const U n=D(f+0x18);
    if (n<128 || n>ns::kMaxM) return false;
    j.f=f; j.owner=D(f+0x510); j.layout=D(f+0x628);
    if (!j.owner || !j.layout) return false;
    const U state=f+0x488;
    j.ring=j.issuer=j.query=0; j.ringRejected=false;
    j.r2=nullptr; j.selected=UINT32_MAX;
    j.pending=j.surfaces=false;
    j.oriented=j.cached=j.queued=j.farForced=j.lazy=j.implicit=false;
    j.approach=nullptr; j.proven=false;
    j.postR2=nullptr;
    j.generated=0;
    if (sm::ringMoves && D(j.owner+0xADC)==f && HasRing(j,approach)) return true;
    if (approach) return false;
    if (j.ring) return false;
    // 582081 invokes 582DD0 before it visits this unit's formation list.
    // A ready movement order replaces even an active FSM at 582F18. Never
    // follow the cancelled path that 582DEA releases and requests afresh.
    if (const U move=qs::ReadyMove(j.owner,f)) {
        j.issuer=move; j.progress=D(move+0x10);
        j.command=state; j.query=0; j.type=qs::delta+0x1333D6C;
        const U path=D(move+0x50);
        return Byte(path+0x8C) ? Path(j,path) :
            Byte(move+0x44) && Destination(j,move+0x18,*reinterpret_cast<uint16_t*>(move+0x42),D(move+0x48),path);
    }
    if (Byte(f+0x508) && D(state)==qs::delta+0x1333D6C && !Byte(state+0x10)) {
        j.command=state; j.type=D(state); j.serial=D(state+4); j.query=0;
        const U phase=Byte(f+0x509) ? D(state+0x20)-qs::delta : 0;
        // 617430 can now drain to 617490 and 617510 in this very
        // 10FC370 call, provided 617470 won't need to issue a layout query.
        if (phase==0x14523F8) {
            const U path=D(state+0x50);
            j.pending=true;
            if (!D(state+0x44) || !qs::Complete(path)) return false;
            if (Byte(path+0x8C)) return Path(j,path);
            if (!sm::destinations || !Byte(state+0x40)) return false;
            j.kind=sm::LayoutHit; j.source=D(state+0x44); j.width=D(path+0x54);
            return j.width!=0;
        }
        if (phase && phase!=0x14523FC && phase!=0x1452400) return sm::destinations && Queue(j);
        if (phase && !D(state+0x44)) {
            j.query=D(state+0x54);
            if (!j.query || !Byte(j.query+8)) return false;
        }
        // 659450 uses the original path or the completed 617430 result.
        const U path=D(state+0x28) ? D(state+0x28) : phase==0x14523FC ? D(state+0x50) : 0;
        if (phase==0x14523FC && !path) return false;
        if (path && phase!=0x1452400) {
            if (Byte(path+0x8C)) return Path(j,path);
            if (!sm::destinations || !Byte(state+0x40)) return false;
            j.kind=sm::LayoutHit; j.source=j.query ? D(j.query+0x48) : D(state+0x44); j.width=D(path+0x54);
        } else {
            // 649B30 and 655BC0. Do not follow a path search whose
            // completion would construct the container later in the tick.
            j.kind=sm::LayoutHit; j.source=j.query ? D(j.query+0x48) : D(state+0x44); j.width=Width(state,j.owner);
        }
    } else return Queue(j);
    return j.source && j.width;
}
inline bool CurrentCommand(const Job& j) {
    const U cmd=j.command;
    if (j.owner!=D(j.f+0x510) || j.layout!=D(j.f+0x628)) return false;
    if (j.kind==sm::QueueHit) {
        if (!j.source || cmd!=Current(j.f) || D(cmd)!=j.type || D(cmd+4)!=j.f || D(cmd+8)!=j.serial) return false;
        if (j.lazy) return !Byte(cmd+0x44) && D(cmd+0x54)==j.source && D(cmd+0x50)==j.roster.n;
        if (j.r2)
            return D(cmd+0x18)==j.source && D(j.source+0x54)==j.width &&
                (j.selected==UINT32_MAX || D(cmd+0x30)==j.selected) &&
                !memcmp(j.r2->cursor,reinterpret_cast<void*>(cmd+0x34),8);
        if (j.queued) {
            const U q=D(cmd+0x13C);
            return q && Byte(q+8) && D(q+0x48)==j.source && D(cmd+0x158)==j.width;
        }
        const U off=j.type==qs::delta+0x13239F0 ? 0x18 : 0x28;
        return D(cmd+off)==j.source && D(cmd+off+4)==j.width;
    }
    if (!Byte(j.f+0x508) || D(cmd)!=j.type || D(cmd+8)!=j.f+0x480 || D(j.f+0x480)!=j.f) return false;
    if (j.issuer) {
        const U move=qs::UnitCommand(j.owner);
        if (move!=j.issuer || D(move)!=qs::delta+0x1323BB0 || D(move+4)!=j.owner ||
            D(move+0x50)!=j.source || !Byte(move+0x54) || D(move+0x10)!=j.progress+1 ||
            D(j.owner+0xADC)!=j.f || D(cmd+0x28)!=j.source) return false;
    } else if (D(cmd+4)!=j.serial) return false;
    if (j.query && (D(cmd+0x54)!=j.query || !Byte(j.query+8) || D(cmd+0x44))) return false;
    if (j.oriented) {
        const U phase=D(cmd+0x20)-qs::delta;
        return j.generated && D(cmd+0x44)==j.generated && D(j.source+0x54)==j.width &&
               (phase==0x1452404 || (phase==0x1452408 && Width(cmd,j.owner)==j.width));
    }
    if (j.kind==sm::PathHit)
        return D(cmd+0x20)==qs::delta+0x1452404 && (D(cmd+0x28) ? D(cmd+0x28) : D(cmd+0x50))==j.source &&
            D(j.source+0x54)==j.width && !memcmp(j.cursor,reinterpret_cast<void*>(j.source+0x84),8);
    if ((j.query ? D(j.query+0x48) : D(cmd+0x44))!=j.source) return false;
    if (sm::destinations && D(cmd+0x20)==qs::delta+0x1452404 && Byte(cmd+0x40)) {
        const U path=D(cmd+0x28) ? D(cmd+0x28) : D(cmd+0x50);
        return path && D(path+0x54)==j.width;
    }
    return D(cmd+0x20)==qs::delta+0x1452408 && Width(cmd,j.owner)==j.width;
}
// 7F2B54's straight branch. Use the native order of subtraction and
// normalization (especially at nonzero world origins). The owner rejects
// any other route, including a surface-bearing or parented container.
inline bool Line(Job& j,nf::Input& in) {
    auto& p=j.line;
    memset(&p,0,sizeof p);
    const U files=nf::FilesPerRow(in.f,in.layout8,in.layout10);
    if (!files) return false;
    const float depth=float((j.moveCount-1)/files)*in.layout14+in.layoutC;
    const float* direction=reinterpret_cast<const float*>(qs::delta+0x176CFF8+8*j.moveAngle);
    p.angle=uint16_t(j.moveAngle); p.width=in.f;
    in.origin.x=p.p0[0]=sm::F(reinterpret_cast<U>(j.destination));
    in.origin.z=p.p0[1]=sm::F(reinterpret_cast<U>(j.destination+2));
    p.p1[0]=p.p0[0]-depth*direction[0];
    p.p1[1]=p.p0[1]-depth*direction[1];
    const float dx=p.p1[0]-p.p0[0],dz=p.p1[1]-p.p0[1];
    const float length=std::sqrt(dz*dz+dx*dx);
    if (!(length>0)) return false;
    p.dir[0]=dx/length; p.dir[1]=dz/length;
    p.step[0]=-p.dir[1]; p.step[1]=p.dir[0];
    in.pieces=&p; in.pieceCount=1;
    return true;
}
// 6642C0 uses the bounding box of the destination, not the distance to
// its first slot. A distant move with +8C clear normally just reissues
// orders; 585269 does not need its assignment until a terminal approach.
inline bool Near(Job& j) {
    nf::Input in{};
    memcpy(&in.f,&j.width,4);
    memcpy(&in.layout8,j.layoutFields,16);
    if (!Line(j,in)) return false;
    const auto& p=j.line;
    float child[0x78/4],box[4];
    memcpy(child+3,p.p0,8); memcpy(child+5,p.p1,8);
    memcpy(child+24,p.step,8); memcpy(child+26,p.step,8);
    child[28]=child[29]=p.width;
    reinterpret_cast<void (__thiscall*)(float*,float*)>(qs::delta+0x63E4B0)(child,box);
    const float dx=box[2]-box[0],dz=box[3]-box[1];
    const float radius=std::sqrt((dx*dx+dz*dz)*.25f)+sm::F(j.f+0x670);
    const float range=radius>.01f ? radius : .01f;
    float center[3];
    reinterpret_cast<void (__thiscall*)(U,float*)>(qs::delta+0x80E9D0)(j.f+0x6DC,center);
    const float x=center[0]-(box[0]+dx*.5f), z=center[2]-(box[1]+dz*.5f);
    return range*range>x*x+z*z;
}
inline bool PoseMatches(const Job& j) {
    for (U i=0;i<j.roster.n;++i) {
        const U m=j.roster.men[i];
        if (D(m+0x48)!=j.x[i] || D(m+0x50)!=j.z[i] || *reinterpret_cast<const uint16_t*>(m+0x64)!=j.angle[i])
            return false;
    }
    return true;
}
inline void Admit(U move,U request,U container) {
    if (!batch || !sm::insideUnit || !sm::destinations) return;
    for (U i=0;i<batch->count;++i) {
        auto& j=batch->jobs[i];
        if (j.issuer!=move || j.source!=D(move+0x50)) continue;
        if ((!j.oriented && !j.farForced) || !j.ready || j.generated) return;
        if (j.ring && !CheckRing(j,true)) return;
        const float radius=sm::F(j.owner+0x2EC)*2.f;
        if (j.owner!=D(request) || D(request+4) || D(request+8) || D(request+0x2C)!=UINT32_MAX ||
            memcmp(&radius,reinterpret_cast<void*>(request+0x28),4) ||
            qs::UnitCommand(j.owner)!=move || D(move)!=qs::delta+0x1323BB0 ||
            D(move+4)!=j.owner || D(move+0x10)!=j.progress || !Byte(move+0x44) ||
            !qs::Complete(j.source) || D(j.source+0x54)!=j.width ||
            D(j.owner+0xADC)!=j.f || D(j.f+0x628)!=j.layout || MemberCount(j.owner)!=j.moveCount ||
            memcmp(j.layoutFields,reinterpret_cast<void*>(j.layout+8),sizeof j.layoutFields) ||
            memcmp(j.destination,reinterpret_cast<void*>(request+0xC),sizeof j.destination) ||
            *reinterpret_cast<const uint16_t*>(request+0x20)!=j.moveAngle || D(request+0x24)!=j.moveWidth ||
            D(j.owner+0x2EC)!=j.moveRadius || !j.roster.Matches(j.f+0x18) || !PoseMatches(j) || !sm::Environment()) {
            if (j.farForced) sm::Far(sm::FarChanged); else sm::Destination(sm::DestChanged);
            return;
        }
        if (j.farForced) {
            // 576B30(1) uses the path, not the terminal layout.
            if (container) { j.generated=container; sm::Far(sm::FarAdmitted); }
            return;
        }
        nf::Piece p{};
        if (!container || D(container+0x10)!=1 || D(container+0x28) ||
            D(container+0x18)!=j.destination[0] || D(container+0x20)!=j.destination[2] ||
            !qs::ReadPiece(D(D(container+0x14)),p) || memcmp(&p,&j.line,sizeof p)) {
            sm::Destination(sm::DestContainer); return;
        }
        j.generated=container;
        if (j.ring) sm::Ring(sm::RingGate);
        sm::Destination(sm::DestGate);
        return;
    }
    for (U i=0;i<batch->moveCount;++i) {
        const auto& issued=batch->moves[i];
        if (issued.command==move && issued.path==D(move+0x50)) return;
    }
    sm::Destination(sm::DestLate);
}
inline void CopySlots(Job& j,const nf::Slot* slots) {
    for (U i=0;i<j.roster.n;++i) {
        const auto& s=slots[i];
        j.slots[i]={s.flag,D(reinterpret_cast<U>(&s.x)),0,D(reinterpret_cast<U>(&s.z)),0,0,s.angle,0,0};
    }
}
inline bool Geometry(Job& j) {
    if (j.r2) {
        CopySlots(j,j.r2->slots);
        return true;
    }
    if (j.cached || (j.lazy && !j.issuer && !j.approach)) {
        memcpy(j.slots,reinterpret_cast<void*>(j.lazy ? j.source : D(j.command+0x44)),sizeof(Slot)*j.roster.n);
        return true;
    }
    nf::Input in{};
    in.men=j.roster.n;
    const U fn=D(D(j.layout)+0x24)-qs::delta;
    if (fn!=qs::va::kGeneratorStock && fn!=qs::va::kGeneratorMod) return false;
    in.modActive=fn==qs::va::kGeneratorMod;
    memcpy(&in.f,&j.width,4);
    memcpy(&in.layout8,reinterpret_cast<void*>(j.layout+8),16);
    in.fpuControlWord=sm::control;
    nf::Piece pieces[qs::maxPieces];
    in.pieces=pieces;
    in.origin.frame=-1;
    if (j.oriented) {
        if (sm::ringMoves) {
            in.origin.x=j.line.p0[0]; in.origin.z=j.line.p0[1];
            in.pieces=&j.line; in.pieceCount=1;
        } else if (!Line(j,in)) return false;
    } else if (j.kind==sm::PathHit) {
        if (j.farForced) {
            // 810C9C: the native projection reads only the ordered roster
            // and the two linked records; cursor storage is worker-private.
            reinterpret_cast<U (__thiscall*)(U,U*,U,U*)>(qs::delta+0x555EA0)(j.f,j.cursor,0,j.corridor);
            if (!j.cursor[0]) return false;
        }
        for (U node=j.cursor[0];node;node=D(node+4)) {
            if (in.pieceCount==qs::maxPieces) return false;
            // 61E0A0 copies the node's surface list at 624030. Neither its
            // allocation nor any height/region lookup belongs on a worker.
            U child[0xA4/4],piece[0x94/4];
            memcpy(piece,reinterpret_cast<const void*>(node+0xC),sizeof piece);
            j.surfaces|=piece[0x44/4] || piece[0x50/4];
            piece[0x44/4]=piece[0x50/4]=0;
            const U ctor=piece[0] ? 0x61DEC0 : 0x61DEA0;
            reinterpret_cast<void (__thiscall*)(void*,U*)>(qs::delta+ctor)(child,piece);
            if (!qs::ReadPiece(reinterpret_cast<U>(child),pieces[in.pieceCount++])) return false;
        }
        // 80AEA0 projects XZ before the final 80DE00 terrain query.
        // Validate rejects any parent frame or changed world coordinates.
        const U p=j.cursor[0];
        const float t=sm::F(reinterpret_cast<U>(j.cursor+1)),x=sm::F(p+0x8C),z=sm::F(p+0x90);
        in.origin.x=x+(sm::F(p+0x84)-x)*t;
        in.origin.z=z+(sm::F(p+0x88)-z)*t;
    } else {
        const U source=j.source;
        in.pieceCount=D(source+0x10);
        if (!in.pieceCount || in.pieceCount>qs::maxPieces || D(source+0x28)) return false;
        for (U i=0;i<in.pieceCount;++i) {
            const U child=D(D(source+0x14)+4*i);
            if (!qs::ReadPiece(child,pieces[i],true)) return false;
            j.surfaces|=D(child+0x48) || D(child+0x54);
        }
        memcpy(&in.origin.x,reinterpret_cast<void*>(source+0x18),12);
    }
    // Only world X/Z and the overlay angle enter the solve; do not sample
    // terrain or replace the engine's later, terrain-correct slot vector.
    nf::Slot slots[ns::kMaxM];
    nf::Result result;
    if (nf::Generate(in,slots,in.men,&result)!=nf::kOk || result.count!=in.men) return false;
    CopySlots(j,slots);
    return true;
}
inline bool Pack(Job& j) {
    j.failure=sm::DestGeometry;
    if (j.postR2) {
        j.roster.data=j.postR2->data; j.roster.n=j.postR2->n;
        memcpy(j.roster.men,j.postR2->men,4*j.roster.n);
    } else if (!j.roster.Read(j.f+0x18)) return false;
    if (!Geometry(j)) return false;
    j.failure=sm::DestRole;
    const U n=j.roster.n;
    const bool tail=reinterpret_cast<U (__thiscall*)(U)>(qs::delta+0x54C8B0)(j.owner)!=0;
    U anchors[ns::kMaxM], free[ns::kMaxM], fixed=0, active=0, chosen=0;
    for (U i=0;i<n;++i) {
        const U m=j.roster.men[i];
        bool anchor,mounted=false;
        if (!qs::Role(m,D(m),anchor,mounted)) return false;
        if (anchor) anchors[fixed++]=m;
        else if (i==j.selected) chosen=m;
        else free[active++]=m;
        j.x[i]=D(m+0x48); j.z[i]=D(m+0x50); j.angle[i]=*reinterpret_cast<const uint16_t*>(m+0x64);
    }
    if (active<128) { j.failure=sm::DestSmall; return false; }
    U at=0;
    auto add=[&](U man) { j.before[at]={man,reinterpret_cast<U>(j.slots+at),0}; ++at; };
    if (!tail) for (U i=0;i<fixed;++i) add(anchors[i]);
    if (chosen) add(chosen);
    j.first=at; j.n=active;
    for (U i=0;i<active;++i) add(free[i]);
    if (tail) for (U i=0;i<fixed;++i) add(anchors[i]);
    // 18F0200 reads formation and generated poses, writing only its
    // caller-owned marker block. Reproduce 18F12EC/18F1349's partition
    // on private rows. The original later makes all live overlay writes.
    U marker[8]{}, vector[4]={0,n,n,reinterpret_cast<U>(j.slots)};
    if (fixed && j.selected==UINT32_MAX &&
        reinterpret_cast<U (__thiscall*)(U,U*,U*)>(qs::delta+0x18F0200)(j.f,vector,marker)==1) {
        for (U k=0;k<2;++k) if (marker[k]) {
            U src=n, dst=n;
            for (U i=0;i<n;++i) {
                if (j.before[i].man==marker[k]) src=i;
                if (j.before[i].slot==marker[k+3]) dst=i;
            }
            if (src==n || dst==n) return false;
            auto& other=j.before[dst].man;
            if (other==marker[0] || other==marker[1] || (dst>=j.first && dst<j.first+active)) {
                const U tmp=other; other=j.before[src].man; j.before[src].man=tmp;
            }
        }
        U first=0;
        for (U i=0;i<n;++i) {
            bool anchor,mounted=false;
            const U m=j.before[i].man;
            if (!qs::Role(m,D(m),anchor,mounted)) return false;
            if (anchor) {
                const auto tmp=j.before[first]; j.before[first++]=j.before[i]; j.before[i]=tmp;
            }
        }
        j.first=first;
    }
    memcpy(j.after,j.before+j.first,active*sizeof(ns::Entry12));
    j.failure=sm::DestSolve;
    return true;
}
inline void Groups(void*,ns::Workspace& ws,U groups) {
    for (U i=0;i<groups;++i) ns::SearchGroup(ws,i,groups);
}
inline void __fastcall Execute(void* context,U lane) {
    auto& b=*static_cast<Batch*>(context);
    const U saved=_mm_getcsr();
    const uint16_t cw=qs::Control(), desired=sm::control;
    _mm_setcsr(sm::mxcsr);
    __asm fldcw desired
    const float ctx[]={0,FLT_MAX};
    for (U i=lane;i<b.count;i=sm::bursts ? U(InterlockedIncrement(&b.next)-1) : i+b.active) {
        auto& j=b.jobs[b.order[i]];
        j.consumed=false; j.counters={};
        j.ready=Pack(j) && ns::SolveWith(b.policy,false,*b.workspace[lane],b.env,ctx,j.after,j.after+j.n,0,
            FLT_MAX,&j.eax,&j.counters)==ns::kSolved;
    }
    __asm fldcw cw
    _mm_setcsr(saved);
}
inline sm::StageWord Validate(const Job& j,const ns::Entry12* begin,U n) {
    if (!CurrentCommand(j)) return sm::Replaced;
    if (!j.roster.Matches(j.f+0x18) || n!=j.n) return sm::Membership;
    for (U i=0;i<n;++i) {
        const auto& expected=j.before[j.first+i];
        if (begin[i].man!=expected.man) return sm::Membership;
        const U slot=begin[i].slot;
        const auto& s=*reinterpret_cast<const Slot*>(expected.slot);
        if (!slot || D(slot+0x14) || D(slot+4)!=s.x || D(slot+12)!=s.z ||
            *reinterpret_cast<const uint16_t*>(slot+0x18)!=s.angle) return sm::SlotsChanged;
    }
    return PoseMatches(j) ? sm::Published : sm::PoseChanged;
}
inline bool ForcedPath(U f) {
    if (!sm::farMoves || !f || !Byte(f+0x508) || D(f+0x488)!=qs::delta+0x1333D6C ||
        D(f+0x4A8)!=qs::delta+0x1452404) return false;
    const U source=D(f+0x4B0) ? D(f+0x4B0) : D(f+0x4D8);
    if (!source || !Byte(source+0x8C)) return false;
    const U owner=D(f+0x510);
    for (U i=0;i<batch->entryCount;++i) {
        const auto& e=batch->entry[i];
        if (e.owner!=owner) continue;
        if (e.head && Head(owner)==e.head && D(e.head+4)==e.serial) { ++sm::cost.forcedRing; return true; }
        if (e.ready==source) { ++sm::cost.forcedReady; return true; }
        break;
    }
    ++sm::cost.forcedOther;
    return true;
}
inline bool Consume(U f,const ns::Env& env,const float* ctx,ns::Entry12* begin,U m,float thr,U& eax,ns::Counters& c,bool cache) {
    if (!batch || m<128 || !sm::insideUnit) return false;
    const bool forced=ForcedPath(f);
    for (U k=0;k<batch->count;++k) {
        auto& j=batch->jobs[k];
        if (j.f!=f || j.consumed || !j.ready || (j.lazy && !cache)) continue;
        j.consumed=true;
        if (j.approach || (j.ring && (!CheckRing(j,true) || !j.issuer || !j.generated))) {
            if (j.approach || j.proven) sm::CountBurst(sm::CrossingMiss);
            if (j.implicit) sm::CountBurst(sm::ImplicitMiss);
            sm::Accumulate(sm::Replaced); return false;
        }
        if (j.farForced && (!forced || !AdmitFar(j))) {
            if (j.implicit) sm::CountBurst(sm::ImplicitMiss);
            sm::Accumulate(sm::Replaced); return false;
        }
        const auto reason=ctx[0]!=0 || ctx[1]!=FLT_MAX || thr!=FLT_MAX || c.telemetry ||
            (_mm_getcsr()&~63u)!=sm::mxcsr || qs::Control()!=sm::control ||
            !ns::ListInitialized(env) || env.listGlobal[1] || env.listGlobal[0]<m ? sm::PolicyChanged : Validate(j,begin,m);
        sm::Accumulate(reason);
        if (reason!=sm::Published) {
            if (j.proven) sm::CountBurst(sm::CrossingMiss);
            if (j.implicit) sm::CountBurst(sm::ImplicitMiss);
            if (j.oriented && !j.lazy && j.generated) sm::Destination(sm::DestRows);
            if (j.farForced) sm::Far(sm::FarRows);
            return false;
        }
        for (U i=0;i<m;++i) { begin[i].man=j.after[i].man; begin[i].cost=j.after[i].cost; }
        c=j.counters; eax=j.eax;
        const bool path=j.kind==sm::LayoutHit && D(j.command+0x20)==qs::delta+0x1452404;
        sm::Accumulate(path ? sm::PathHit : j.kind); ++sm::cost.published;
        if (j.proven) sm::CountBurst(sm::CrossingUsed);
        else if (j.lazy) sm::LazyCount(j.issuer ? sm::LazyReadyPublished : sm::LazyPublished);
        else if (j.oriented) sm::Destination(path ? sm::DestPath : sm::DestLayout);
        else if (path) sm::Destination(sm::ExistingPublished);
        if (j.cached) sm::Destination(sm::CachedPublished);
        if (j.queued) sm::Destination(sm::QueuePublished);
        if (j.r2 && j.r2->issued) sm::RecordRegen(sm::R2ForcedUsed);
        if (j.issuer) sm::NoteIssue(sm::UnitPublished);
        if (forced) ++sm::cost.forcedPublished;
        if (j.implicit) sm::CountBurst(sm::ImplicitUsed);
        if (j.farForced) { sm::Far(sm::FarPublished); ++sm::cost.farPublished; }
        else if (j.ring && !j.proven) sm::Ring(sm::RingPublished);
        if (j.pending) sm::NoteIssue(sm::PendingPublished);
        if (j.surfaces) sm::NoteIssue(sm::SurfacePublished);
        return true;
    }
    sm::Accumulate(sm::Missing);
    if (sm::bursts && !cache) {
        const U cmd=f ? Current(f) : 0;
        if (sm::regeneration && !forced && cmd && D(cmd)==qs::delta+0x1325470) {
            sm::RecordRegen(D(cmd+0x10) ? sm::R2Other : sm::R2Late);
            // The top command is not necessarily the issuer. An earlier
            // command can force another solve while R2 is still on top.
            const auto source=qs::command==cmd ? qs::emitted : sm::R2Outside;
            sm::policyCounters[source].fetch_add(1,std::memory_order_relaxed);
        }
        sm::CountBurst(forced ? sm::NativePath : cmd && D(cmd)==qs::delta+0x1325470 ? sm::NativeR2 :
            f && Byte(f+0x508) && D(f+0x4A8)==qs::delta+0x1452408 ? sm::NativeLayout : sm::NativeOther);
    }
    if (f && Byte(f+0x508) && D(f+0x488)==qs::delta+0x1333D6C) {
        const U phase=D(f+0x4A8)-qs::delta;
        sm::NoteIssue(phase==0x1452404 ? sm::MissingPath : phase==0x1452408 ? sm::MissingLayout : sm::MissingQueue);
    } else sm::NoteIssue(sm::MissingQueue);
    return false;
}
} // namespace kntwr_army_settled
