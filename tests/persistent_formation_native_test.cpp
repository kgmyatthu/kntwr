// Reuse authenticated image/ABI fixtures, not the stopped predicate experiment.
#define main ExistingChainOracleMain
#include "native_army_solver_chain_oracle.cpp"
#undef main
#include "../src/formation/persistent_formation_plan.h"
#include <cmath>
#include <climits>

namespace {
namespace pp = ntw_formation_plan;
unsigned checks;
void Require(bool ok, const char* message) {
    ++checks;
    if (!ok) { std::printf("FAIL: %s\n", message); std::exit(1); }
}
struct Plan {
    std::vector<pp::Binding> bindings[2];
    std::vector<pp::Slot> slots[2];
    std::vector<pp::Target> targets[2];
    std::vector<pp::Member> members;
    std::vector<pp::Slot> inputSlots;
    std::vector<U> order, owners, nativeMembers, publishedMembers, rankMembers, rankSlots;
    std::vector<pp::Projection> projections;
    std::vector<float> publishedCosts;
    pp::State state;
    pp::Scratch scratch;
    pp::Counts total{};
    pp::Key key{{1,1},{2,1},1};
    float translation = 0;
    U lastSlotData = 0, requests = 0;
    bool candidate = false, expectFull = true, expectQuality = false;
    U statCalls=0, generatedFrees=0;
    explicit Plan(U n) : members(n), inputSlots(n), order(n), owners(n), nativeMembers(n),
        publishedMembers(n), rankMembers(n), rankSlots(n), projections(n), publishedCosts(n) {
        for (unsigned b=0;b<2;++b) { bindings[b].resize(n); slots[b].resize(n); targets[b].resize(n); }
        state.bindings=bindings[0].data(); state.slots=slots[0].data(); state.targets=targets[0].data(); state.capacity=n;
        scratch.bindings=bindings[1].data(); scratch.slots=slots[1].data(); scratch.targets=targets[1].data();
        scratch.order=order.data(); scratch.owners=owners.data(); scratch.capacity=n;
        scratch.rankMembers=rankMembers.data(); scratch.rankSlots=rankSlots.data(); scratch.projections=projections.data();
    }
};
Plan* active;
using Assign = void(__thiscall*)(void*,U,U,U,U);
using PairCost = float(__stdcall*)(const void*,const void*);
using Predicate = uint8_t(__thiscall*)(void*);
void __fastcall PlanGate(void* formation, void*, U slotVec, U flag, U entryVec, U layoutIndex) {
    auto& p=*active;
    auto* f=static_cast<uint8_t*>(formation);
    const U n=Get<U>(f,0x18), data=*reinterpret_cast<U*>(slotVec+12);
    Require(n==p.members.size() && *reinterpret_cast<U*>(slotVec+8)==n, "authentic complete generated shape");
    Require(layoutIndex==UINT32_MAX && flag==1, "ordinary static-role request only");
    const U layout=Get<U>(f,0x628);
    Require(*reinterpret_cast<U*>(Get<U>(reinterpret_cast<uint8_t*>(layout),0)+0x24)==NativeAddress(0x62fd60),
        "fixture excludes overlay and unsupported generators");
    using UnitPredicate=U(__thiscall*)(void*);
    Require(reinterpret_cast<UnitPredicate>(NativeAddress(0x54c8b0))(
        reinterpret_cast<void*>(Get<U>(f,0x510)))==0,"controlled unit predicate is ordinary");
    p.lastSlotData=data;
    std::fill(p.owners.begin(),p.owners.end(),0);
    const U manData=Get<U>(f,0x1c);
    for(U i=0;i<n;++i) {
        auto* m=reinterpret_cast<uint8_t*>(*reinterpret_cast<U*>(manData+4*i));
        Require(Get<U>(m,0)==NativeAddress(0x1333714), "authenticated ordinary member class");
        const auto predicate=reinterpret_cast<Predicate>(*reinterpret_cast<U*>(Get<U>(m,0)+0xf4));
        Require(predicate(m)==0, "real native static ordinary-role predicate");
        const U serial=Get<U>(m,0x2c);
        Require(serial && serial<=n, "test-owned serial at real native offset");
        Require(!p.owners[serial-1],"native fixture serials unique"); p.owners[serial-1]=1;
        p.nativeMembers[serial-1]=Addr(m);
        p.members[i]={{serial,1},Get<float>(m,0x48),Get<float>(m,0x50)};
        auto* slot=reinterpret_cast<uint8_t*>(data+36*i);
        Require(Get<U>(slot,0x14)==0, "fixture slots have no parent frame");
        p.inputSlots[i]={i+1,Get<float>(slot,4)-p.translation,Get<float>(slot,0xc)};
    }
    if(p.candidate) {
        pp::Request request{p.key,p.members.data(),p.inputSlots.data(),n};
        request.frame.x=p.translation;
        pp::Counts c;
        Require(pp::Prepare(p.state,request,p.scratch,&c)==pp::Result::Ready, "core accepts authenticated generated fixture");
        Require(c.fullSolves==(p.expectFull?1u:0u),"per-request full solve policy");
        if(!p.expectFull) Require(c.candidatePairs==0 && c.repairs==0 &&
            c.changedAssignments==(p.expectQuality?2u:0u) && c.qualityRepairMembers==(p.expectQuality?2u:0u),
            "retained native request uses bounded quality repair, not nearest-free search");
        Require(c.projectionVisits==n && c.rankPairVisits==n && c.incumbentFloatCosts==n &&
            c.qualityDistanceEvaluations==(p.expectQuality?4u:0u) && c.qualityFloatCosts==(p.expectQuality?2u:0u) &&
            c.roleDecisions==1 && c.acceptedRoles==(p.expectQuality?1u:0u) && c.rejectedRoles==0,
            "mapped quality gate counts exact unchanged and changed work");
        U capacity=*reinterpret_cast<U*>(entryVec+4), entries=*reinterpret_cast<U*>(entryVec+12);
        const U oldEntries=entries;
        const bool grow=capacity<n || !entries;
        // Every fallible computation/authentication precedes the first native write.
        for(U i=0;i<n;++i) {
            const auto& target=p.scratch.targets[i];
            Require(target.member.serial && target.member.serial<=n, "complete target identity");
            const U man=p.nativeMembers[target.member.serial-1];
            auto* slot=reinterpret_cast<uint8_t*>(data+36*i);
            Require(target.x==Get<float>(slot,4) && target.z==Get<float>(slot,0xc), "test-owned frame projects current native target");
            p.publishedMembers[i]=man;
            p.publishedCosts[i]=reinterpret_cast<PairCost>(NativeAddress(0x5281d0))(
                reinterpret_cast<void*>(man),slot);
            Require(std::isfinite(p.publishedCosts[i]), "fresh native matched-pair cost");
        }
        if(grow) {
            if(!capacity) capacity=1;
            while(capacity<n) { Require(capacity<=UINT32_MAX/2,"entry growth overflow"); capacity*=2; }
            Require(capacity<=INT_MAX/12,"entry byte extent");
            using Allocate=void*(__cdecl*)(int,int);
            entries=Addr(reinterpret_cast<Allocate>(NativeAddress(0x445a50))(static_cast<int>(capacity),0));
            Require(entries!=0,"native entry allocation before publication");
        }
        for(U i=0;i<n;++i) {
            auto* e=reinterpret_cast<uint8_t*>(entries+12*i);
            Put<U>(e,0,p.publishedMembers[i]); Put<U>(e,4,data+36*i); Put<float>(e,8,p.publishedCosts[i]);
        }
        if(grow) { *reinterpret_cast<U*>(entryVec+4)=capacity; *reinterpret_cast<U*>(entryVec+12)=entries; }
        *reinterpret_cast<U*>(entryVec+8)=n;
        Require(pp::Commit(p.state,p.scratch), "commit after complete native publication");
        if(grow && oldEntries) reinterpret_cast<void(__cdecl*)(void*)>(NativeAddress(0xff7ef0))(reinterpret_cast<void*>(oldEntries));
        p.expectFull=false;
        p.expectQuality=false;
        p.total.fullSolves+=c.fullSolves; p.total.repairs+=c.repairs;
        p.total.candidatePairs+=c.candidatePairs; p.total.changedAssignments+=c.changedAssignments;
        p.total.memberVisits+=c.memberVisits; p.total.slotVisits+=c.slotVisits; p.total.publicationVisits+=c.publicationVisits;
        p.total.sortComparisons+=c.sortComparisons; p.total.memberProbes+=c.memberProbes; p.total.slotProbes+=c.slotProbes;
        p.total.projectionVisits+=c.projectionVisits; p.total.rankSortComparisons+=c.rankSortComparisons;
        p.total.rankPairVisits+=c.rankPairVisits; p.total.qualityDistanceEvaluations+=c.qualityDistanceEvaluations;
        p.total.qualityRepairMembers+=c.qualityRepairMembers;
        p.total.incumbentFloatCosts+=c.incumbentFloatCosts;p.total.qualityFloatCosts+=c.qualityFloatCosts;
        p.total.roleDecisions+=c.roleDecisions;p.total.acceptedRoles+=c.acceptedRoles;p.total.rejectedRoles+=c.rejectedRoles;
        p.total.qualityApplyVisits+=c.qualityApplyVisits;
    } else {
        reinterpret_cast<Assign>(NativeAddress(0x18f0a00))(formation,slotVec,flag,entryVec,layoutIndex);
        const U entries=*reinterpret_cast<U*>(entryVec+12);
        Require(*reinterpret_cast<U*>(entryVec+8)==n,"native control complete entries");
        for(U i=0;i<n;++i) {
            auto* e=reinterpret_cast<uint8_t*>(entries+12*i);
            Require(Get<U>(e,4)==data+36*i,"native control publication order");
            p.publishedMembers[i]=Get<U>(e,0); p.publishedCosts[i]=Get<float>(e,8);
        }
    }
    ++p.requests;
}
void SetCall(U site,U target) {
    auto* at=reinterpret_cast<uint8_t*>(NativeAddress(site));
    at[0]=0xe8; const U displacement=target-(Addr(at)+5); std::memcpy(at+1,&displacement,4);
    Require(FlushInstructionCache(GetCurrentProcess(),at,5)!=0,"flush private assignment seam");
}
void __fastcall CountStat(void* formation,void*,U slots,float distance) {
    ++active->statCalls;
    using Stat=void(__thiscall*)(void*,U,float);
    reinterpret_cast<Stat>(NativeAddress(0x557c80))(formation,slots,distance);
}
void __cdecl CountGeneratedFree(void* pointer) {
    Require(Addr(pointer)==active->lastSlotData,"ordinary continuation frees its current generated buffer");
    ++active->generatedFrees;
    reinterpret_cast<void(__cdecl*)(void*)>(NativeAddress(0xff7ef0))(pointer);
}
// Same concrete line/flat-terrain object graph as native_battle_consumers, using the authenticated image's constants.
struct Geometry {
    U child[0x98/4]{},children[1]{},container[0x3c/4]{};
    U x[0xb8/4]{},t[2]{},u[4]{},q[0xa0/4]{},h[0x28/4]{};
    float samples[128]{};
    explicit Geometry(Mock& m) {
        m.layoutVtbl[0x24/4]=NativeAddress(0x62fd60);
        for(U off:{8u,12u,16u,20u}) Put<float>(m.layout,off,1.0f);
        child[0]=NativeAddress(0x1333944); children[0]=Addr(child);
        container[0x10/4]=1; container[0x14/4]=Addr(children);
        Put<float>(reinterpret_cast<uint8_t*>(child),0x14,120);
        Put<float>(reinterpret_cast<uint8_t*>(child),0x60,1);
        Put<float>(reinterpret_cast<uint8_t*>(child),0x70,120);
        Put<float>(reinterpret_cast<uint8_t*>(child),0x8c,1);
        child[0x1c/4]=Addr(x); x[0xb4/4]=Addr(t); t[0]=Addr(u); u[8/4]=Addr(q); q[0x9c/4]=Addr(h);
        h[0]=Addr(samples); h[8/4]=1; h[0x14/4]=1;
        for(U off:{0x1cu,0x20u,0x24u}) Put<float>(reinterpret_cast<uint8_t*>(h),off,1);
    }
    void Translate(float dx) {
        Put<float>(reinterpret_cast<uint8_t*>(child),0x0c,dx);
        Put<float>(reinterpret_cast<uint8_t*>(child),0x14,120+dx);
        Put<float>(reinterpret_cast<uint8_t*>(container),0x18,dx);
    }
};
bool Apply(Mock& m, Geometry& geometry) {
    using Fn=void(__thiscall*)(void*,void*,void*,float,U,U);
    __try {
        reinterpret_cast<Fn>(NativeAddress(0x555ca0))(m.formation,m.layout,geometry.container,500.0f,1,UINT32_MAX);
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        std::printf("native fault=%08lx\n",GetExceptionCode()); return false;
    }
}
struct TravelMetric { double squared=0, maximum=0, nativeCost=0; U crossings=0, churn=0; };
std::map<U,std::array<TravelMetric,4>> nativeMetrics;
void Sequence(U n,bool candidate) {
    Case c; c.n=c.m=n; c.flagParam=1; c.modBreak=1;
    c.x.resize(n); c.z.resize(n); c.ang.resize(n); c.cls.resize(n); c.skip.resize(n); c.id.resize(n);
    c.sx.resize(n); c.sz.resize(n); c.sang.resize(n);
    Mock m; Build(c,m); Geometry geometry(m); Plan p(n); active=&p; p.candidate=candidate;
    Put<U>(m.formation,0x14,n); // Reserve native member storage; continuation still owns its order.
    // Exercise empty-vector allocation and one undersized-vector growth/free.
    U smallEntry=0;
    if(candidate && n==16) {
        using Allocate=void*(__cdecl*)(int,int);
        smallEntry=Addr(reinterpret_cast<Allocate>(NativeAddress(0x445a50))(1,0));
        Require(smallEntry!=0,"native undersized entry vector fixture");
        Put<U>(m.formation,0x51c,1); Put<U>(m.formation,0x524,smallEntry);
    }
    for(U i=0;i<n;++i) Put<U>(m.men[i],0x2c,i+1);
    SetUnitPredicate(0);
    // Seed members from REAL native generation, reversed, rather than invented slot geometry.
    U generated[6]{};
    using Generator=U(__thiscall*)(void*,void*,void*,float,U);
    reinterpret_cast<Generator>(NativeAddress(0x62fd60))(m.layout,generated,geometry.container,500.0f,n);
    Require(generated[2]==n && generated[3],"real native line generator fixture");
    for(U i=0;i<n;++i) {
        auto* slot=reinterpret_cast<uint8_t*>(generated[3]+36*(n-1-i));
        Put<float>(m.men[i],0x48,Get<float>(slot,4)); Put<float>(m.men[i],0x50,Get<float>(slot,0xc));
        Put<uint16_t>(m.men[i],0x64,Get<uint16_t>(slot,0x18));
    }
    HostFree(reinterpret_cast<void*>(generated[3]));
    g_nativeSolverEntries=0;
    struct Path { double x,z,tx,tz; };
    std::vector<Path> paths(n);
    std::vector<U> previous(n,UINT32_MAX);
    for(U step=0;step<4;++step) {
        p.translation=0.25f*step; geometry.Translate(p.translation);
        p.expectQuality=step==2;
        if(step==2) {
            std::vector<U> ranks(n);
            for(U i=0;i<n;++i) {
                ranks[i]=i;
                auto* man=reinterpret_cast<uint8_t*>(p.publishedMembers[i]);
                Put<float>(man,0x48,p.inputSlots[i].x+p.translation);
                Put<float>(man,0x50,p.inputSlots[i].z);
            }
            std::sort(ranks.begin(),ranks.end(),[&](U a,U b) {
                const auto& x=p.inputSlots[a];const auto& y=p.inputSlots[b];
                return x.x!=y.x?x.x<y.x:x.z!=y.z?x.z<y.z:a<b;
            });
            bool swapped=false;
            for(U i=1;i<n && !swapped;++i) {
                const U a=ranks[i-1],b=ranks[i];
                const auto x=p.inputSlots[a],y=p.inputSlots[b];
                const float d2=(x.x-y.x)*(x.x-y.x)+(x.z-y.z)*(x.z-y.z);
                if(!(d2>0 && d2<256)) continue;
                auto* ma=reinterpret_cast<uint8_t*>(p.publishedMembers[a]);
                auto* mb=reinterpret_cast<uint8_t*>(p.publishedMembers[b]);
                Put<float>(ma,0x48,y.x+p.translation);Put<float>(ma,0x50,y.z);
                Put<float>(mb,0x48,x.x+p.translation);Put<float>(mb,0x50,x.z);
                swapped=true;
            }
            Require(swapped,"real generated geometry supplies a local identity permutation");
        }
        Put<U>(m.formation,0x2784,0xdeadbeef);
        Require(Apply(m,geometry),"real 555CA0 generator/entry consumer/stat continuation executes");
        Require(p.statCalls==step+1 && p.generatedFrees==step+1,"exactly one real statistic and generated-buffer free per request");
        if(!step && smallEntry) Require(g_heapOrdinal.find(reinterpret_cast<void*>(smallEntry))==g_heapOrdinal.end(),
            "growth frees old native entry block after publication");
        Require(Get<U>(m.formation,0x18)==n && Get<U>(m.formation,0x520)==n,"native continuation retains every member");
        const U members=Get<U>(m.formation,0x1c),entries=Get<U>(m.formation,0x524);
        std::vector<bool> seen(n,false);
        TravelMetric metric;
        for(U i=0;i<n;++i) {
            const U man=*reinterpret_cast<U*>(members+4*i);
            const U serial=Get<U>(reinterpret_cast<uint8_t*>(man),0x2c);
            Require(serial && serial<=n && !seen[serial-1],"native rebuilt member order unique complete"); seen[serial-1]=true;
            auto* entry=reinterpret_cast<uint8_t*>(entries+12*i);
            Require(man==p.publishedMembers[i] && Get<U>(entry,0)==man && Get<U>(entry,4)==p.lastSlotData+36*i,
                "native continuation consumed dense current slot order");
            Require(Get<float>(entry,8)==p.publishedCosts[i],"native cost publication complete");
            metric.nativeCost+=p.publishedCosts[i];
            const double x=Get<float>(reinterpret_cast<uint8_t*>(man),0x48),z=Get<float>(reinterpret_cast<uint8_t*>(man),0x50);
            const double tx=p.inputSlots[i].x+p.translation,tz=p.inputSlots[i].z;
            const double d2=(tx-x)*(tx-x)+(tz-z)*(tz-z);
            metric.squared+=d2; metric.maximum=(std::max)(metric.maximum,std::sqrt(d2));
            paths[i]={x,z,tx,tz};
            if(previous[serial-1]!=UINT32_MAX && previous[serial-1]!=i) ++metric.churn;
            previous[serial-1]=i;
        }
        Require(Get<U>(m.formation,0x2784)==777,"real native refresh overwrites sentinel with current tick");
        if(step==2 && candidate) Require(metric.squared==0 && p.total.qualityRepairMembers==2,
            "real mapped quality repair removes unnecessary geometric travel");
        auto side=[](const Path& a,double x,double z){return (a.tx-a.x)*(z-a.z)-(a.tz-a.z)*(x-a.x);};
        for(U i=0;i<n;++i) for(U j=0;j<i;++j) {
            const auto a=paths[i],b=paths[j];
            if(side(a,b.x,b.z)*side(a,b.tx,b.tz)<0 && side(b,a.x,a.z)*side(b,a.tx,a.tz)<0) ++metric.crossings;
        }
        if(!candidate) nativeMetrics[n][step]=metric;
        const auto baseline=nativeMetrics[n][step];
        std::printf("mapped mode=%s n=%u step=%u native_cost=%.9g travel_squared=%.9g max=%.9g crossings=%u churn=%u baseline_travel=%.9g baseline_crossings=%u full=%llu repairs=%llu\n",
            candidate?"persistent":"control",n,step,metric.nativeCost,metric.squared,metric.maximum,metric.crossings,
            metric.churn,baseline.squared,baseline.crossings,p.total.fullSolves,p.total.repairs);
    }
    Require(p.requests==4,"all native requests observed");
    if(candidate) {
        Require(p.total.fullSolves==1 && g_nativeSolverEntries==0,"candidate bypasses native solver and performs one initial core plan");
        Require(p.total.memberVisits==4*n && p.total.publicationVisits==4*n,"core initial-authentication and staged-publication N visits");
        const auto committed=pp::Digest(p.state);
        pp::Request abandoned{p.key,p.members.data(),p.inputSlots.data(),n};
        abandoned.frame.x=p.translation;
        Require(pp::Prepare(p.state,abandoned,p.scratch)==pp::Result::Ready,"stage mapped proposal before owner refuses publication");
        Require(pp::Digest(p.state)==committed,"abandoned proposal leaves committed state digest unchanged");
        pp::Reset(p.state,p.scratch);
        Require(!pp::Commit(p.state,p.scratch),"mapped owner reset rejects stale proposal");
        p.expectFull=true;
        Put<U>(m.formation,0x2784,0xdeadbeef);
        Require(Apply(m,geometry) && p.total.fullSolves==2 && Get<U>(m.formation,0x2784)==777,
            "real native request after reset performs cold plan and continuation");
        Require(p.statCalls==5 && p.generatedFrees==5,"exactly-once continuation also holds after reset");
        Require(Get<U>(m.formation,0x18)==n && Get<U>(m.formation,0x520)==n && g_nativeSolverEntries==0,
            "reset continuation preserves complete count without native solver");
        const U resetMembers=Get<U>(m.formation,0x1c),resetEntries=Get<U>(m.formation,0x524);
        for(U i=0;i<n;++i) {
            auto* entry=reinterpret_cast<uint8_t*>(resetEntries+12*i);
            Require(*reinterpret_cast<U*>(resetMembers+4*i)==p.publishedMembers[i] &&
                Get<U>(entry,0)==p.publishedMembers[i] && Get<U>(entry,4)==p.lastSlotData+36*i &&
                Get<float>(entry,8)==p.publishedCosts[i],"reset native order and complete fresh publication");
        }
    } else Require(g_nativeSolverEntries==4,"actual native control performs four complete solves");
    std::printf("mapped operations mode=%s n=%u native_solves=%u full=%llu pairs=%llu auth=%llu publication=%llu\n",
        candidate?"persistent":"control",n,g_nativeSolverEntries,p.total.fullSolves,p.total.candidatePairs,
        p.total.memberVisits,p.total.publicationVisits);
    std::printf("mapped core lookup costs sort=%llu member_probes=%llu slot_probes=%llu; candidate adapter per request: N predicates + N native pair costs + N entry writes\n",
        p.total.sortComparisons,p.total.memberProbes,p.total.slotProbes);
    std::printf("mapped_quality projection=%llu rank_sort=%llu rank_pairs=%llu distances=%llu accepted_members=%llu stat_calls=%u generated_frees=%u\n",
        p.total.projectionVisits,p.total.rankSortComparisons,p.total.rankPairVisits,p.total.qualityDistanceEvaluations,
        p.total.qualityRepairMembers,p.statCalls,p.generatedFrees);
    std::printf("mapped_quality_costs incumbent_float=%llu candidate_float=%llu roles=%llu accepted=%llu rejected=%llu apply_visits=%llu\n",
        p.total.incumbentFloatCosts,p.total.qualityFloatCosts,p.total.roleDecisions,p.total.acceptedRoles,
        p.total.rejectedRoles,p.total.qualityApplyVisits);
    active=nullptr;
}
}
int main(int argc,char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(argc!=3) return 2;
    std::vector<uint8_t> image,table;
    Require(ReadAll(argv[1],image) && ReadAll(argv[2],table),"read pinned inputs");
    Require(Sha256(image.data(),image.size())==kImageSha && table.size()==65536*8 &&
        Sha256(table.data(),table.size())==kTableSha,"authenticate image/table");
    Require(MapImage(image,table),"production overlay and clone source authentication");
    _mm_setcsr(0x1f80); _control87(_PC_53|_RC_NEAR|_MCW_EM,_MCW_PC|_MCW_RC|_MCW_EM);
    Require(InstallHooks(true),"observe actual native solver entries");
    Require(CheckCall(0x555dcc,0x557c80) && CheckCall(0x555ddd,0xff7ef0),"authenticate real continuation observation sites");
    SetCall(0x555ceb,Addr(reinterpret_cast<void*>(&PlanGate)));
    SetCall(0x555dcc,Addr(reinterpret_cast<void*>(&CountStat)));
    SetCall(0x555ddd,Addr(reinterpret_cast<void*>(&CountGeneratedFree)));
    for(U n:{16u,800u,850u}) { Sequence(n,false); Sequence(n,true); }
    SetCall(0x555ceb,NativeAddress(0x18f0a00));
    SetCall(0x555dcc,NativeAddress(0x557c80));SetCall(0x555ddd,NativeAddress(0xff7ef0));
    Require(InstallHooks(false),"restore private observation hooks");
    std::printf("PASS mapped checks=%u; real 62FD60 -> 555CA0 -> 557C80; test-owned IDs/events only\n",checks);
    return 0;
}
