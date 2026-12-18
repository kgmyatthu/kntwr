#pragma once
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include "kntwr_tick_draws.h"
#include "brain2/native_soldier_tail.h"
#include "army/native_army_settled.h"
#include "kntwr_runtime.h"

// --tick-digest: observation on the tick owner only. Index pointers for equality,
// never for ordering or hashing simulation state. No engine calls or FP arithmetic.
namespace tick_digest {
using U = uint32_t;
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline U B(U p) { return *reinterpret_cast<const unsigned char*>(p); }
inline U W(U p) { return *reinterpret_cast<const uint16_t*>(p); }
struct Hash {
    U lo=2166136261u, hi=0x9e3779b9u;
    void Add(U word) {
        lo=(lo^word)*16777619u;
        hi=(hi+word)*0x85ebca6bu;
        hi=(hi>>13)|(hi<<19);
    }
    void XYZ(U p) { Add(D(p)); Add(D(p+4)); Add(D(p+8)); }
    uint64_t Value() const { return (uint64_t(hi)<<32)|lo; }
};
struct Record { Hash poses, state, targets, commands, rng, predicate, orders, avoidance, contacts, pending, published; };
struct Trigger {
    U da4, da8, d9e, formation;
    uint64_t orders, avoidance, contacts, pending, published;
};
enum : U { UnknownUnit=4096, Worker=KNTWR_TAIL_REASON_COUNT+1, Caller, Busy, Routes };
struct Unit { U address, count, men; };
struct Identity { U actor, unit, slot; };
// 18-bit battle serial capacity; cache the pointer -> roster identity index
// across sites only when every unit boundary and every slot still match.
struct Index {
    Unit units[4096];
    Trigger triggers[4096], prior[4096];
    LONG idle[UnknownUnit+1][Routes];
    U previous;
    U slots[1u<<18];
    Identity ids[1u<<19];
    U count;
    Identity& Lookup(U actor) {
        U i=((actor>>3)*2654435761u)>>13;
        while (ids[i].actor && ids[i].actor!=actor) i=(i+1)&(_countof(ids)-1);
        return ids[i];
    }
    void Target(Hash& h,U actor) {
        if (!actor) { h.Add(0); return; }
        const auto& id=Lookup(actor);
        if (!id.actor) { h.Add(UINT32_MAX); return; } // e.g. a retired target outside the active roster
        h.Add(id.unit+1); h.Add(id.slot);
    }
    bool Gather(U manager) {
        U n=0, total=0;
        bool changed=false;
        if (manager) for (U s=0;s<D(manager+0x84);++s) {
            const U side=D(D(manager+0x88)+4*s);
            for (U a=0;a<D(side+0x20);++a) {
                const U army=D(D(side+0x24)+4*a);
                for (U i=0;i<D(army+0xf0);++i) {
                    const U u=D(D(army+0xf4)+4*i);
                    const U size=u ? D(u+0x2cc) : 0, data=size ? D(u+0x2d0) : 0;
                    if (n==_countof(units) || size>_countof(slots)-total) return false;
                    if (!changed && (n>=count || size!=units[n].count ||
                        (size && memcmp(slots+total,reinterpret_cast<const void*>(data),4*size)))) changed=true;
                    units[n++]={u,size,data}; total+=size;
                }
            }
        }
        if (!changed && count==n) return true;
        count=n;
        memset(ids,0,sizeof(ids));
        U pos=0;
        for (U i=0;i<count;++i) for (U j=0;j<units[i].count;++j) {
            const U actor=D(units[i].men+4*j);
            slots[pos++]=actor;
            if (!actor) continue;
            auto& id=Lookup(actor);
            if (!id.actor) id={actor,i,j};
        }
        return true;
    }
};
inline Index* index;
inline HANDLE file=INVALID_HANDLE_VALUE;
inline U relocation;
inline bool failed, endOnly;
inline U sitesFrom;
inline bool Sites(U tick) { return !endOnly || (sitesFrom && tick>=sitesFrom); }
inline bool Detailed() { return index && !endOnly; }
// The first differing roster ordinal in capture 56. Keep the expensive
// controller inputs and cumulative-counter deltas local to this unit.
constexpr U watched=193;
inline U updating;
inline U Ordinal(U address) {
    for (U i=0;i<index->count;++i) if (index->units[i].address==address) return i;
    return UnknownUnit;
}
inline void FormationInputs(tick_draws::Table& out,U unit,U va,U f) {
    if (!f) return;
    out.Emit("decision,%u,%08x,formation,n=%u,x=%08x,z=%08x,angle=%04x,width=%08x,depth=%08x,"
             "vx=%08x,vz=%08x,speed=%08x,72c=%u,72d=%u,734=%u,request=%08x,started=%u,depthQ=%u,top=%08x\n",
             unit,va,D(f+0x18),D(f+0x644),D(f+0x648),W(f+0x64c),D(f+0x650),D(f+0x654),
             D(f+0x678),D(f+0x67c),D(f+0x6c0),B(f+0x72c),B(f+0x72d),B(f+0x734),
             B(f+0x508) ? D(f+0x488)-relocation : 0,B(f+0x509),D(f+0x460),
             kntwr_army_settled::Current(f) ? D(kntwr_army_settled::Current(f))-relocation : 0);
}
inline void UnitInputs(tick_draws::Table& out,U unit,U va) {
    const U ordinal=Ordinal(unit);
    const U n=D(unit+0x930),head=D(unit+0x934);
    const U c=n && head<10 ? unit+0x398+head*0x90 : 0;
    out.Emit("decision,%u,%08x,unit,command=%08x,head=%u,n=%u,191=%u,194=%u,d9b=%u,d9e=%u,da4=%u,da5=%u,"
             "da8=%08x,controller=%u,d5c=%08x,d60=%08x,d64=%08x,contacts=%u,active=%u\n",
             ordinal,va,c ? D(c)-relocation : 0,head,n,B(unit+0x191),D(unit+0x194),B(unit+0xd9b),
             B(unit+0xd9e),B(unit+0xda4),B(unit+0xda5),D(unit+0xda8),D(unit+0xc2c),
             D(unit+0xd5c),D(unit+0xd60),D(unit+0xd64),D(unit+0xa8c),D(unit+0xaa0));
    FormationInputs(out,ordinal,va,D(unit+0xadc));
    for (U i=0;i<D(unit+0xa8c);++i) {
        const U row=D(unit+0xa90)+16*i;
        out.Emit("decision,%u,%08x,contact,index=%u,target=%u,kind=%u,age=%u,flag=%u\n",
                 ordinal,va,i,Ordinal(D(row)),D(row+4),D(row+8),B(row+12));
    }
}
inline void Route(tick_draws::Table& out,U unit,bool end) {
    namespace sm=kntwr_army_samples;
    static U before[256];
    U at=0;
    const auto sample=[&](const char* label,U value) {
        if (!end) before[at]=value;
        else if (value!=before[at]) out.Emit("route,%u,%s,%u\n",watched,label,value-before[at]);
        ++at;
    };
#define TAKE(array,key) sample(#key,sm::array[sm::key].load(std::memory_order_relaxed))
    TAKE(counts,Bounds); TAKE(counts,BoundsFallback); TAKE(counts,Fatigue); TAKE(counts,FatigueFallback);
    TAKE(counts,Aggregate); TAKE(counts,AggregateFallback); TAKE(counts,Distance); TAKE(counts,DistanceFallback);
    TAKE(counts,Assignment); TAKE(counts,AssignmentFallback); TAKE(counts,Target); TAKE(counts,TargetFallback);
    TAKE(counts,Nearby); TAKE(counts,NearbyFallback); TAKE(counts,Nearest); TAKE(counts,NearestFallback);
    TAKE(counts,Regions); TAKE(counts,RegionsFallback); TAKE(counts,Cursor); TAKE(counts,CursorFallback);
    TAKE(counts,Seed); TAKE(counts,SeedFallback); TAKE(counts,TargetSeed); TAKE(counts,TargetSeedFallback);
    TAKE(counts,Search); TAKE(counts,SearchFallback); TAKE(counts,Limited); TAKE(counts,LimitedFallback);
    TAKE(counts,ParallelRows); TAKE(counts,SerialRows); TAKE(counts,DistanceNoVector);
    TAKE(counts,DistanceOrder); TAKE(counts,DistanceEnvironment); TAKE(counts,WideTargets); TAKE(counts,WideFallback);
    TAKE(tail,SnapshotRows); TAKE(tail,SnapshotMiss); TAKE(tail,BidHits); TAKE(tail,BidMiss);
    TAKE(tail,Flanks); TAKE(tail,FlankMiss); TAKE(tail,Threshold); TAKE(tail,ThresholdMiss);
    TAKE(projection,FlankSide); TAKE(projection,FlankCapacity); TAKE(projection,FlankStructure);
    TAKE(projection,FlankChanged); TAKE(projection,FlankLegacy); TAKE(projection,RowMissing);
    TAKE(projection,RowRole); TAKE(projection,RowSelected); TAKE(projection,RowChanged);
    TAKE(projection,RowOverlay); TAKE(projection,RowList); TAKE(projection,RowTail);
    TAKE(projection,Orders); TAKE(projection,OrdersMiss); TAKE(projection,Decay); TAKE(projection,DecayMiss);
    TAKE(projection,BidBatch); TAKE(projection,BidSerial); TAKE(projection,LocalSearch); TAKE(projection,LocalMiss);
    TAKE(stageWords,Published); TAKE(stageWords,Missing); TAKE(stageWords,Replaced); TAKE(stageWords,Membership);
    TAKE(stageWords,PoseChanged); TAKE(stageWords,SlotsChanged); TAKE(stageWords,PolicyChanged);
    TAKE(stageWords,PathHit); TAKE(stageWords,LayoutHit); TAKE(stageWords,QueueHit);
    TAKE(stageWords,OrderFast); TAKE(stageWords,OrderNative); TAKE(stageWords,FormationHigher); TAKE(stageWords,RangedFew);
#undef TAKE
    const auto group=[&](const std::atomic<U>* words, std::initializer_list<const char*> names) {
        for (auto name:names) sample(name,(words++)->load(std::memory_order_relaxed));
    };
    group(sm::counts+sm::TargetReason,{"targetArguments","targetTooLarge","targetRange","targetBusy",
        "targetCold","targetInput","targetFP","targetContext","targetDispatch","targetOther"});
    group(sm::costs,{"formationIneligible","formationSparse","formationNonfinite","formationTooFew",
        "formationIdentity","formationEqual","formationHigher","formationPrimary","formationJoint",
        "targetIneligible","targetSparse","targetNonfinite","targetTooFew","targetIdentity",
        "targetEqual","targetHigher","targetPrimary","targetJoint"});
    group(sm::ringWords,{"ringSelected","ringIssued","ringGate","ringPublished","ringCancelled",
        "ringReordered","ringReplaced","ringWaiting","ringMismatch","ringFar","readyFar",
        "cachePast","cacheBusy","straightUnits","straightMen","ringUnused"});
    group(sm::destinationWords,{"destSelected","destPrepared","destGate","destPath","destLayout",
        "destLate","destChanged","destContainer","destUnused","destRows","destGeometry","destRole",
        "destSmall","destSolve","cachedVector","cachedPublished","queueReady","queuePublished","existingPublished"});
    group(sm::issueWords,{"unitPaths","unitPublished","surfacePaths","surfacePublished","slotJobs",
        "slotReady","slotUsed","slotMiss","pendingPaths","pendingPublished","stageFsm","stageMove",
        "stageOther","missingPath","missingLayout","missingQueue"});
    if (auto* b=kntwr_army_settled::batch; b && sm::settled) for (U i=0;i<b->count;++i) {
        const auto& j=b->jobs[i];
        if (j.owner==unit) out.Emit("decision,%u,%08x,settled,kind=%u,ring=%u,destination=%u,ready=%u,used=%u,"
            "failure=%u,rejected=%u,source=%08x\n",watched,end ? 0x5821a6 : 0x581f30,U(j.kind),
            U(j.ring!=0),U(j.oriented),U(j.ready),U(j.consumed),U(j.failure),U(j.ringRejected),j.type-relocation);
    }
}
inline void UnitGate(U unit,bool end) {
    if (index->count<=watched || unit!=index->units[watched].address) return;
    AcquireSRWLockExclusive(&tick_draws::lock);
    auto& out=tick_draws::tables[tick_draws::current];
    updating=end ? 0 : unit;
    UnitInputs(out,unit,end ? 0x5821a6 : 0x581f30);
    Route(out,unit,end);
    ReleaseSRWLockExclusive(&tick_draws::lock);
}
inline void Install(tick_draws::Table& out,const tick_draws::Frame& f) {
    // 652180 saves EBX/ESI/EDI, then tests [actor+35B] at 652185.
    const U actor=f.Reg(7), payload=f.stack[4], prior=B(actor+0x35b)==1 ? D(actor+0x2d4)-relocation : 0;
    const auto& id=index->Lookup(actor);
    const U request=D(payload+4) ? D(payload+4) : D(payload+8) ? D(payload+8) : D(payload+12);
    const auto& target=index->Lookup(request);
    const U unit=target.actor ? target.unit : Ordinal(request);
    const U* frame=f.stack+3;
    const U source=tick_draws::Origin(*frame);
    // Saved registers + local space + the one pushed argument and return.
    // The ten direct callers have fixed stack frames at their call sites.
    U offset=0;
    switch (source) {
    case 0x53ff01: offset=0x4c; break;
    case 0x55dcd5: case 0x55dd67: offset=0x38; break;
    case 0x55dfc4: offset=0x60; break;
    case 0x55f6cc: case 0x55f7e8: offset=0x40; break;
    case 0x580e6f: offset=0x44; break;
    case 0x581e43: offset=0x54; break;
    case 0x58328f: offset=0x50; break;
    case 0x6b2aac: offset=0x64; break;
    }
    U chain[4]{};
    if (offset) {
        frame+=2+offset/4;
        chain[0]=tick_draws::Origin(*frame);
        // Older native frames can be virtual or tail-called. Report only
        // code addresses preceded by calls, as candidates, not an unwind.
        const U limit=__readfsdword(4);
        for (U i=1,n=1;i<=192 && n<4 && reinterpret_cast<U>(frame+i)<limit;++i) {
            const U ip=frame[i];
            if (ip-relocation<0x401008 || ip-relocation>=0x13058fc) continue;
            if (B(ip-5)==0xe8 || (B(ip-2)==0xff && (B(ip-1)&0x38)==0x10) ||
                (B(ip-3)==0xff && (B(ip-2)&0xf8)==0x50) || (B(ip-6)==0xff && (B(ip-5)&0x38)==0x10))
                chain[n++]=ip-relocation;
        }
    }
    static constexpr const char* role[]={"tick","main","pool","planner","other"};
    out.Emit("install,%u,%u,%s,%08x,%08x,%08x,%08x,%08x,%08x,01348eec,%u,%u,%u,%u,%u,%u\n",
             id.actor ? id.unit : UnknownUnit,id.actor ? id.slot : UINT32_MAX,
             role[tick_draws::RoleOf(GetCurrentThreadId())],source,chain[0],chain[1],chain[2],chain[3],prior,
             unit,target.actor ? target.slot : UINT32_MAX,D(payload),B(actor+0x35c),B(actor+0x2e4),B(actor+0x619));
}
inline void Probe(tick_draws::Table& out,U va,const tick_draws::Frame& f) {
    if (va==0x652185) { Install(out,f); return; }
    if (!updating || GetCurrentThreadId()!=*tick_draws::owner) return;
    const U esi=f.Reg(6);
    if (va==0x54ae2e) {
        const U entry=f.Reg(3);
        out.Emit("decision,%u,%08x,classification,target=%u,count=%u,threshold=%u,commanded=%u,c28=%u\n",
                 watched,va,Ordinal(D(entry)),f.Reg(0),f.stack[6],f.stack[5]&255,D(updating+0xc28));
        return;
    }
    if (va==0x580993) {
        const U form=esi-0x480;
        FormationInputs(out,watched,va,form);
        return;
    }
    if (va==0x53fb66) {
        out.Emit("decision,%u,%08x,strength,self=%08x,enemy=%08x\n",watched,va,f.stack[1],f.stack[2]);
        return;
    }
    if (va==0x54eff3) {
        const U enemy=f.Reg(1);
        out.Emit("decision,%u,%08x,target,unit=%u,controller=%u,enabled=%u\n",watched,va,Ordinal(enemy),
                 D(enemy+0xc2c),B(D(tick_draws::model+0xb0)+0x2704));
        return;
    }
    const U cmd=va==0x537860 ? f.Reg(1) : va==0x53fd40 ? f.Reg(3) : esi;
    const U enemy=D(cmd+0x24), ordinal=Ordinal(enemy);
    out.Emit("decision,%u,%08x,attack,command=%08x,enemy=%u,order=%u,phase=%u,age=%u,arg=%08x\n",
             watched,va,D(cmd)-relocation,ordinal,B(cmd+0x2c),D(cmd+0x50),D(cmd+0x54),
             va==0x54ef45 ? f.stack[1] : va==0x57a186 ? (f.stack[5]&255) : 0);
    if (ordinal==UnknownUnit) return;
    FormationInputs(out,watched,va,D(cmd+4));
    FormationInputs(out,ordinal,va,D(enemy+0xadc));
}
inline void Idle(U actor,U refusal) {
    const auto& id=index->Lookup(actor);
    if (refusal==UINT32_MAX) {
        // A normally acquired dispatch also executes chunks on its caller.
        // ntw_busy executes the prefix before the caller owns the pool.
        const U self=GetCurrentThreadId();
        refusal=self!=*tick_draws::owner ? Worker : tick_draws::team->holder_thread==self ? Caller : Busy;
    }
    InterlockedIncrement(&index->idle[id.actor ? id.unit : UnknownUnit][refusal]);
}
inline void Stop() {
    kntwr_soldier_tail::observeIdle=nullptr;
    if (file!=INVALID_HANDLE_VALUE) CloseHandle(file);
    file=INVALID_HANDLE_VALUE;
    if (index) VirtualFree(index,0,MEM_RELEASE);
    index=nullptr;
}
inline bool Write(const char* text,U size) {
    DWORD written;
    return WriteFile(file,text,size,&written,nullptr) && written==size;
}
inline bool Start(U delta) {
    if (index) return true; // a second battle in this installation appends
    wchar_t path[4096];
    const DWORD n=GetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_CSV",path,_countof(path));
    if (!n) return true;
    if (n>=_countof(path)) return false;
    file=CreateFileW(path,GENERIC_WRITE,FILE_SHARE_READ,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if (file==INVALID_HANDLE_VALUE) return false;
    index=static_cast<Index*>(VirtualAlloc(nullptr,sizeof(Index),MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    constexpr char header[]="tick,site,poses,state,targets,commands,rng,predicate,orders,avoidance,contacts,pending,published\n";
    if (!index || !Write(header,sizeof(header)-1)) { Stop(); return false; }
    relocation=delta; failed=false;
    wchar_t mode[2];
    endOnly=GetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_END",mode,_countof(mode))==1 && mode[0]==L'1';
    wchar_t start[16];
    const auto length=GetEnvironmentVariableW(L"KNTWR_TICK_DIGEST_SITES",start,_countof(start));
    sitesFrom=length && length<_countof(start) ? wcstoul(start,nullptr,10) : 0;
    if (!endOnly) {
        kntwr_soldier_tail::observeIdle=&Idle;
        tick_draws::probe=&Probe;
    }
    return true;
}
inline void Command(Hash& h,U unit) {
    const U count=D(unit+0x930), head=D(unit+0x934);
    h.Add(count);
    if (!count || head>=10) return;
    const U cmd=unit+0x398+head*0x90, type=D(cmd)-relocation;
    h.Add(head); h.Add(type);
    // 51D4D4 stores two points, 51D554 one, 51D784 the move pose.
    // Other variants can hold object references in the very same bytes.
    if (type==0x1321ca4 || type==0x1323ec4 || type==0x1323f08) h.XYZ(cmd+0x24);
    if (type==0x1323f08) h.XYZ(cmd+0x38);
    if (type==0x1321ca4) h.Add(W(cmd+0x4e));
}
inline void OrderInputs(Hash& h,U a,U node) {
    // 658C50 chooses secondary vs primary; 66E780 starts/steps the watcher.
    h.Add((D(a+0x18)!=0) | ((D(a+0x1ec)!=0)<<1) | (B(a+0x618)<<8) | (B(a+0x619)<<16) | (B(a+0x364)<<24));
    for (U holder : {a+0x2cc,a+0x51c}) {
        if (B(holder+0x8f)!=1) { h.Add(0); continue; }
        const U w=holder+8, type=D(w)-relocation;
        h.Add(type); h.Add(B(w+0x10) | (B(holder+0x90)<<8) | (B(holder+0x91)<<16) | (B(holder+0x92)<<24));
        if (type==0x1348f34) { h.Add(D(w+0x20)); h.Add(W(w+0x24)); }
        if (type==0x13493b8) {
            h.XYZ(w+0x20); h.Add(W(w+0x34)); h.Add(D(w+0x38)); h.Add(D(w+0x3c)); h.Add(W(w+0x48));
        }
    }
    if (!node) return;
    h.Add(B(a+0x234) | (B(a+0x23c)<<8));
    if (node==0x1348b44) { // 819310: restore requested order when leaving order 5
        h.Add(D(a+0x260)); h.Add(D(a+0x264)); h.Add(W(a+0x270)); h.Add(D(a+0x390));
    } else if (node==0x133405c) { // 66DD10: idle order, latch, movement and clip gates
        h.Add(D(a+0x24c)); h.Add(B(a+0x250) | (B(a+0x378)<<8) | (B(a+0x18c)<<16) | (B(a+0x110)&1)<<24);
        h.Add(W(a+0x117)); h.Add(D(a+0x444)!=0);
    }
}
inline void Avoidance(Hash& h,U a) {
    // 672B2C -> 662E90. No controller addresses, padding or stale destinations.
    h.Add(D(a+0x628)!=0);
    if (!D(a+0x628)) return;
    h.Add(D(a+0x62c)); h.Add(D(a+0x630)); h.Add(D(a+0x634)); h.Add(D(a+0x638));
    h.XYZ(a+0x63c); h.Add(W(a+0x648)); h.XYZ(a+0x64c); h.Add(D(a+0x658));
    h.Add(W(a+0x65c)|(B(a+0x65e)<<16));
}
// 629240 appends these rows in simulation order. The next tick's 6196D0
// sorts by distance, so preserve both the original order and exact priority.
inline void CombatQueue(Hash& h,U manager) {
    if (!manager || D(manager)!=relocation+0x1334274) return;
    const U count=D(manager+0x14), rows=D(manager+0x18);
    h.Add(count);
    for (U i=0;i<count;++i) {
        const U pair=D(rows+4*i);
        for (U offset:{0u,4u}) {
            const U a=D(pair+offset);
            const auto& id=index->Lookup(a);
            h.Add(id.actor ? id.unit : UnknownUnit);
            h.Add(id.actor ? id.slot : a ? D(a+0x2c) : UINT32_MAX);
        }
        h.Add(D(pair+8));
    }
}
// 5821B0 refreshes 16-byte unit relationships from the previous formation
// tracker snapshot. 580B85 publishes the next snapshot later in the same
// unit update. Keep both 12-byte pair vectors distinct from the queue.
inline void Contacts(U i,U unit,Trigger& t,Record& r,tick_draws::Table& out) {
    Hash queue;
    const auto& old=index->prior[i];
    const U count=D(unit+0xa8c), rows=D(unit+0xa90);
    queue.Add(count);
    for (U j=0;j<count;++j) {
        const U p=rows+16*j;
        queue.Add(Ordinal(D(p))); queue.Add(D(p+4)); queue.Add(D(p+8)); queue.Add(B(p+12));
    }
    t.contacts=queue.Value();
    r.contacts.Add(queue.lo); r.contacts.Add(queue.hi);
    if (!endOnly && (i>=index->previous ? count!=0 : t.contacts!=old.contacts)) {
        out.Emit("queue,%u,contacts,%u\n",i,count);
        for (U j=0;j<count;++j) {
            const U p=rows+16*j;
            out.Emit("entry,%u,contacts,%u,%u,%u,%u\n",i,Ordinal(D(p)),D(p+4),D(p+8),B(p+12));
        }
    }
    for (U bank=0;bank<2;++bank) {
        Hash pairs;
        U n=0;
        const auto walk=[&](bool emit) {
            U slot=0;
            for (U list:{unit+0xab0,unit+0xacc}) for (U j=0;j<D(list);++j,++slot) {
                const U tracker=D(D(list+4)+4*j)+0x74c+16*bank;
                for (U k=0;k<D(tracker+8);++k) {
                    const U p=D(tracker+12)+12*k;
                    const U target=Ordinal(D(p));
                    if (emit) out.Emit("entry,%u,%s,%u,%u,%u,%u\n",i,bank?"published":"pending",
                                       slot,target,D(p+4),D(p+8));
                    else {
                        pairs.Add(slot); pairs.Add(target); pairs.Add(D(p+4)); pairs.Add(D(p+8));
                        ++n;
                    }
                }
            }
        };
        walk(false);
        pairs.Add(n);
        auto& digest=bank?r.published:r.pending;
        auto& value=bank?t.published:t.pending;
        value=pairs.Value();
        digest.Add(pairs.lo); digest.Add(pairs.hi);
        if (!endOnly && (i>=index->previous ? n!=0 : value!=(bank?old.published:old.pending))) {
            out.Emit("queue,%u,%s,%u\n",i,bank?"published":"pending",n);
            walk(true);
        }
    }
}
inline bool Capture(U model,Record& r,tick_draws::Table& out) {
    bool gathered=false;
    AcquireSRWLockExclusive(&tick_draws::lock);
    __try { gathered=index->Gather(D(model+0xb0)); }
    __finally { ReleaseSRWLockExclusive(&tick_draws::lock); }
    if (!gathered) return false;
    r.rng.Add(D(model+0x50)); // 80E028 / 817BD6, also the seed for private keyed draws
    r.commands.Add(index->count);
    r.predicate.Add(D(model+0xb0) ? D(D(model+0xb0)+0x14) : 0); // 55AD60
    U pos=0;
    for (U i=0;i<index->count;++i) {
        const auto& row=index->units[i];
        r.state.Add(row.count); r.poses.Add(row.count); r.targets.Add(row.count);
        auto& t=index->triggers[i];
        t={};
        r.commands.Add(row.address!=0);
        if (!row.address) continue;
        // 819310 -> 64F8F0 -> 55B0A0, and 66AE10 -> 586400.
        t.da4=B(row.address+0xda4); t.da8=D(row.address+0xda8);
        t.d9e=B(row.address+0xd9e); t.formation=D(row.address+0x194);
        r.predicate.Add(t.da4); r.predicate.Add(t.da8); r.predicate.Add(t.d9e); r.predicate.Add(t.formation);
        Hash orders,avoidance;
        Command(r.commands,row.address);
        Contacts(i,row.address,t,r,out);
        r.state.Add(D(row.address+0xaa0));
        r.state.Add(D(row.address+0x204)); // 616F5D number_of_men_alive
        r.state.Add(D(row.address+0xe10)); // 61706D ammo_left
        for (U j=0;j<row.count;++j) {
            const U a=index->slots[pos++];
            r.state.Add(a!=0);
            if (!a) continue;
            r.poses.XYZ(a+0x48); r.poses.Add(W(a+0x64)); r.poses.XYZ(a+0x8c);
            r.state.Add(B(a+0x30)|(B(a+0xec)<<8)|(B(a+0x384)<<16)|(B(a+0x619)<<24));
            r.state.Add(D(a+0x1b8)); r.state.Add(D(a+0x1bc)); r.state.Add(D(a+0x1d8));
            r.state.Add(D(a+0x220)); r.state.Add(D(a+0x224));
            const U posture=D(a+0xf8)-relocation-0x1454168;
            r.state.Add(posture<13*4 ? posture/4 : UINT32_MAX);
            const U node=B(a+0x2c4)==1 ? D(a+0x22c)-relocation : 0;
            r.state.Add(node);
            OrderInputs(orders,a,node);
            Avoidance(avoidance,a);
            index->Target(r.targets,D(a+0x1ec));
            index->Target(r.targets,D(a+0x5b8));
            if (node==0x1333e3c) {
                r.state.Add(D(a+0x248)); // acquisition mode, not a soldier reference
                index->Target(r.targets,D(a+0x284)); // tracker +10
                index->Target(r.targets,D(a+0x298)); // approach target
            } else if (node==0x1333ea4) index->Target(r.targets,D(a+0x248));
        }
        t.orders=orders.Value(); t.avoidance=avoidance.Value();
        r.orders.Add(orders.lo); r.orders.Add(orders.hi);
        r.avoidance.Add(avoidance.lo); r.avoidance.Add(avoidance.hi);
    }
    return true;
}
inline bool WriteDraws(tick_draws::Table& table) {
    if (table.overflow) return false;
    if (table.bytes && !Write(table.events,table.bytes)) return false;
    table.bytes=0;
    static constexpr const char* roles[]={"tick","main","pool","planner","other"};
    static constexpr const char* seeds[]={"model+50","model+fb8","other","register","private"};
#define DIGEST_REASON(name) #name,
    static constexpr const char* routes[]={KNTWR_SOLDIER_TAIL_REASONS(DIGEST_REASON)
                                           "overlap","worker","caller","busy"};
#undef DIGEST_REASON
    static_assert(_countof(routes)==Routes);
    char block[4096];
    U used=0;
    const auto room=[&] {
        if (used>sizeof(block)-128) {
            if (!Write(block,used)) return false;
            used=0;
        }
        return true;
    };
    for (auto& e:table.rows) if (e.count) {
        if (!room()) return false;
        used+=snprintf(block+used,sizeof(block)-used,"draw,%s,%08x,%08x,%s,%u\n",
                       roles[e.role],e.va,e.caller,seeds[e.seed],e.count);
        e.count=0;
    }
    for (U i=0;i<table.size;++i) {
        if (!room()) return false;
        const auto& order=table.transitions[i];
        const auto& id=index->Lookup(order.actor);
        used+=snprintf(block+used,sizeof(block)-used,"order,%u,%u,%08x,%u,%u,%s\n",
            id.actor ? id.unit : UnknownUnit,id.actor ? id.slot : UINT32_MAX,
            order.source,order.before,order.after,seeds[order.seed]);
    }
    table.size=0;
    for (U i=0;i<=index->count;++i) {
        const U unit=i==index->count ? UnknownUnit : i;
        for (U j=0;j<Routes;++j) if (LONG n=index->idle[unit][j]) {
            if (!room()) return false;
            used+=snprintf(block+used,sizeof(block)-used,"idle,%u,%s,%ld\n",unit,routes[j],n);
            index->idle[unit][j]=0;
        }
        if (unit==UnknownUnit) break;
        auto& t=index->triggers[i];
        if (i<index->previous && !memcmp(&t,&index->prior[i],sizeof t)) continue;
        if (!room()) return false;
        used+=snprintf(block+used,sizeof(block)-used,"unit,%u,%u,%08x,%u,%u,%016llx,%016llx\n",
                      i,t.da4,t.da8,t.d9e,t.formation,t.orders,t.avoidance);
        index->prior[i]=t;
    }
    index->previous=index->count;
    return !used || Write(block,used);
}
inline void Observe(U model,U tick,U site) {
    if (failed) return;
    auto& draws=endOnly ? tick_draws::tables[0] : tick_draws::Boundary();
    Record r;
    bool ok;
    __try {
        ok=Capture(model,r,draws);
        if (ok && !site) CombatQueue(r.pending,D(model+0xc8));
    }
    __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { ok=false; }
    char line[224];
    if (Sites(tick)) ok=ok && WriteDraws(draws);
    const int n=ok ? snprintf(line,sizeof(line),"%u,%u,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx,%016llx\n",
        tick,site,r.poses.Value(),r.state.Value(),r.targets.Value(),r.commands.Value(),r.rng.Value(),
        r.predicate.Value(),r.orders.Value(),r.avoidance.Value(),r.contacts.Value(),r.pending.Value(),r.published.Value()) :
        snprintf(line,sizeof(line),"%u,%u,error\n",tick,site);
    failed=!Write(line,U(n)) || !ok;
}
} // namespace tick_digest
