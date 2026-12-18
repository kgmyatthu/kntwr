#pragma once
#include "native_army_queue_slots.h"
#include <float.h>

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
constexpr U maxLanes=4, maxBatch=32;
struct Slot { U flag,x,y,z,cell,frame,angle,a,b; };
static_assert(sizeof(Slot)==36);
struct Job {
    U f, layout, owner, command, serial, type, source, width, cursor[2], query;
    U issuer, progress;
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
    ns::Workspace* workspace[maxLanes];
    U lanes, active, count;
    ns::Env env;
    ns::Policy policy;
};
inline Batch* batch;
inline U Lanes(U workers) { return workers<maxLanes ? workers+1 : maxLanes; }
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
inline bool Select(Job& j,U f) {
    const U n=D(f+0x18);
    if (n<128 || n>ns::kMaxM) return false;
    j.f=f; j.owner=D(f+0x510); j.layout=D(f+0x628);
    if (!j.owner || !j.layout) return false;
    const U state=f+0x488;
    j.issuer=0;
    j.pending=j.surfaces=false;
    // 582081 invokes 582DD0 before it visits this unit's formation list.
    // A ready movement order replaces even an active FSM at 582F18. Never
    // follow the cancelled path that 582DEA releases and requests afresh.
    if (const U move=qs::ReadyMove(j.owner,f)) {
        j.issuer=move; j.progress=D(move+0x10);
        j.command=state; j.query=0; j.type=qs::delta+0x1333D6C;
        return Path(j,D(move+0x50));
    }
    if (Byte(f+0x508) && D(state)==qs::delta+0x1333D6C && !Byte(state+0x10)) {
        j.command=state; j.type=D(state); j.serial=D(state+4); j.query=0;
        const U phase=Byte(f+0x509) ? D(state+0x20)-qs::delta : 0;
        // 617430 can now drain to 617490 and 617510 in this very
        // 10FC370 call, provided 617470 won't need to issue a layout query.
        if (phase==0x14523F8) {
            const U path=D(state+0x50);
            j.pending=true;
            return D(state+0x44) && qs::Complete(path) && Path(j,path);
        }
        if (phase && phase!=0x14523FC && phase!=0x1452400) return false;
        if (phase && !D(state+0x44)) {
            j.query=D(state+0x54);
            if (!j.query || !Byte(j.query+8)) return false;
        }
        // 659450 uses the original path or the completed 617430 result.
        const U path=D(state+0x28) ? D(state+0x28) : phase==0x14523FC ? D(state+0x50) : 0;
        if (phase==0x14523FC && !path) return false;
        if (path && phase!=0x1452400) {
            return Path(j,path);
        } else {
            // 649B30 and 655BC0. Do not follow a path search whose
            // completion would construct the container later in the tick.
            j.kind=sm::LayoutHit; j.source=j.query ? D(j.query+0x48) : D(state+0x44); j.width=Width(state,j.owner);
        }
    } else {
        const U cmd=Current(f);
        if (!cmd || D(cmd+4)!=f) return false;
        j.command=cmd; j.type=D(cmd); j.serial=D(cmd+8); j.kind=sm::QueueHit;
        if (j.type==qs::delta+0x13239F0 && Byte(f+0x278C) && !D(f+0x2788)) {
            j.source=D(cmd+0x18); j.width=D(cmd+0x1C);
        } else if (j.type==qs::delta+0x1325428 && Byte(cmd+0x35) && D(cmd+0x24)==j.layout) {
            j.source=D(cmd+0x28); j.width=D(cmd+0x2C);
        } else return false;
    }
    return j.source && j.width;
}
inline bool CurrentCommand(const Job& j) {
    const U cmd=j.command;
    if (j.owner!=D(j.f+0x510) || j.layout!=D(j.f+0x628)) return false;
    if (j.kind==sm::QueueHit) {
        if (cmd!=Current(j.f) || D(cmd)!=j.type || D(cmd+4)!=j.f || D(cmd+8)!=j.serial) return false;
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
    if (j.kind==sm::PathHit)
        return D(cmd+0x20)==qs::delta+0x1452404 && (D(cmd+0x28) ? D(cmd+0x28) : D(cmd+0x50))==j.source &&
            D(j.source+0x54)==j.width && !memcmp(j.cursor,reinterpret_cast<void*>(j.source+0x84),8);
    return D(cmd+0x20)==qs::delta+0x1452408 && (j.query ? D(j.query+0x48) : D(cmd+0x44))==j.source &&
        Width(cmd,j.owner)==j.width;
}
inline bool Geometry(Job& j) {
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
    if (j.kind==sm::PathHit) {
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
    for (U i=0;i<in.men;++i) {
        const auto& s=slots[i];
        j.slots[i]={s.flag,D(reinterpret_cast<U>(&s.x)),0,D(reinterpret_cast<U>(&s.z)),0,0,s.angle,0,0};
    }
    return true;
}
inline bool Pack(Job& j) {
    if (!j.roster.Read(j.f+0x18) || !Geometry(j)) return false;
    const U n=j.roster.n;
    const bool tail=reinterpret_cast<U (__thiscall*)(U)>(qs::delta+0x54C8B0)(j.owner)!=0;
    U anchors[ns::kMaxM], free[ns::kMaxM], fixed=0, active=0;
    for (U i=0;i<n;++i) {
        const U m=j.roster.men[i];
        bool anchor,mounted=false;
        if (!qs::Role(m,D(m),anchor,mounted)) return false;
        if (anchor) anchors[fixed++]=m; else free[active++]=m;
        j.x[i]=D(m+0x48); j.z[i]=D(m+0x50); j.angle[i]=*reinterpret_cast<const uint16_t*>(m+0x64);
    }
    if (active<128) return false;
    U at=0;
    auto add=[&](U man) { j.before[at]={man,reinterpret_cast<U>(j.slots+at),0}; ++at; };
    if (!tail) for (U i=0;i<fixed;++i) add(anchors[i]);
    j.first=at; j.n=active;
    for (U i=0;i<active;++i) add(free[i]);
    if (tail) for (U i=0;i<fixed;++i) add(anchors[i]);
    // 18F0200 reads formation and generated poses, writing only its
    // caller-owned marker block. Reproduce 18F12EC/18F1349's partition
    // on private rows. The original later makes all live overlay writes.
    U marker[8]{}, vector[4]={0,n,n,reinterpret_cast<U>(j.slots)};
    if (fixed && reinterpret_cast<U (__thiscall*)(U,U*,U*)>(qs::delta+0x18F0200)(j.f,vector,marker)==1) {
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
    for (U i=lane;i<b.count;i+=b.active) {
        auto& j=b.jobs[i];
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
    for (U i=0;i<j.roster.n;++i) {
        const U m=j.roster.men[i];
        if (D(m+0x48)!=j.x[i] || D(m+0x50)!=j.z[i] || *reinterpret_cast<const uint16_t*>(m+0x64)!=j.angle[i])
            return sm::PoseChanged;
    }
    return sm::Published;
}
inline bool Consume(U f,const ns::Env& env,const float* ctx,ns::Entry12* begin,U m,float thr,U& eax,ns::Counters& c) {
    if (!batch || m<128 || !sm::insideUnit) return false;
    for (U k=0;k<batch->count;++k) {
        auto& j=batch->jobs[k];
        if (j.f!=f || j.consumed || !j.ready) continue;
        j.consumed=true;
        const auto reason=ctx[0]!=0 || ctx[1]!=FLT_MAX || thr!=FLT_MAX || c.telemetry ||
            (_mm_getcsr()&~63u)!=sm::mxcsr || qs::Control()!=sm::control ||
            env.listGlobal[1] || env.listGlobal[0]<m || !ns::ListInitialized(env) ? sm::PolicyChanged : Validate(j,begin,m);
        sm::Accumulate(reason);
        if (reason!=sm::Published) return false;
        for (U i=0;i<m;++i) { begin[i].man=j.after[i].man; begin[i].cost=j.after[i].cost; }
        c=j.counters; eax=j.eax;
        sm::Accumulate(j.kind); ++sm::cost.published;
        if (j.issuer) sm::NoteIssue(sm::UnitPublished);
        if (j.pending) sm::NoteIssue(sm::PendingPublished);
        if (j.surfaces) sm::NoteIssue(sm::SurfacePublished);
        return true;
    }
    sm::Accumulate(sm::Missing);
    if (f && Byte(f+0x508) && D(f+0x488)==qs::delta+0x1333D6C) {
        const U phase=D(f+0x4A8)-qs::delta;
        sm::NoteIssue(phase==0x1452404 ? sm::MissingPath : phase==0x1452408 ? sm::MissingLayout : sm::MissingQueue);
    } else sm::NoteIssue(sm::MissingQueue);
    return false;
}
} // namespace kntwr_army_settled
