#define main ExistingChainOracleMain
#include "native_army_solver_chain_oracle.cpp"
#undef main
#include "../src/formation/formation_lifetime_native.h"
#include "../src/collision/native_contact.h"
#include "../src/collision/native_exclusion_identity.h"
#include <array>

namespace {
unsigned lifetimeChecks, lifetimeFailures;
namespace lf=ntw_formation_lifetime;
namespace ln=ntw_formation_lifetime::native;
lf::Record lifetimeStorage[2048];
lf::Registry lifetime;
lf::Registry* observing=&lifetime;
kntwr_clone_set birthClones{};
bool observationControl,throwFromOwner,stopFromOwner;
U caughtException,ownerThread;
lf::Token boundLease;
ntw_formation_plan::State boundPlan;
ntw_formation_plan::Scratch boundScratch;
void LifetimeCheck(bool condition,const char* label) {
    ++lifetimeChecks;
    if(!condition) { ++lifetimeFailures; std::printf("FAIL: %s\n",label); }
}
// Negative control: SourceMap::Find preserves an observed address's generation
// until a sweep observes absence (native_battle_adapter.cpp:336-378).
U observedAddress, observedBirth, nextObservedBirth;
U ObserveAddress(U address) {
    if(observedAddress!=address) { observedAddress=address; observedBirth=++nextObservedBirth; }
    return observedBirth;
}
U currentFormation;
unsigned pendingRefusals, retirementRefusals, ctorObservers, cleanupObservers;
bool inDestructor;
U ObservationLookup() {
    if(observationControl) return observedAddress==currentFormation?observedBirth:0;
    if(!observing) return 0;
    lf::Token token;
    return observing->Lookup(currentFormation,lf::Kind::Formation,0,0x13211d8,ownerThread,token)?token.id.birth:0;
}
U __fastcall OwnerCapability(void*,void*) {
    ++ctorObservers;
    if(!ObservationLookup()) ++pendingRefusals;
    if(stopFromOwner) LifetimeCheck(!ln::Stop(),"reentrant Stop cannot release hook-visible storage");
    if(throwFromOwner) RaiseException(0xe04c4902,EXCEPTION_NONCONTINUABLE,0,nullptr);
    return 0;
}
void __cdecl LifetimeHeapFree(void* pointer) {
    if(inDestructor) {
        ++cleanupObservers;if(!ObservationLookup()) ++retirementRefusals;
        if(!observationControl && observing && boundLease.id.birth) {
            LifetimeCheck(!ln::ValidatePlan(*observing,&boundLease,1,ownerThread,boundPlan,boundScratch) &&
                !boundPlan.valid && !boundScratch.ready,"real cleanup callback sees lifetime-invalidated owned plan");
        }
    }
    HostFree(pointer);
}
bool CallCtor(U formation,U args) {
    using Ctor=void*(__thiscall*)(void*,const void*);
    __try {
        if(!observationControl) return Addr(ln::FormationConstruct(reinterpret_cast<void*>(formation),nullptr,reinterpret_cast<void*>(args)))==formation;
        return Addr(reinterpret_cast<Ctor>(NativeAddress(0x518dc0))(reinterpret_cast<void*>(formation),reinterpret_cast<void*>(args)))==formation;
    } __except(EXCEPTION_EXECUTE_HANDLER) { caughtException=GetExceptionCode();return false; }
}
bool CallDtor(U formation) {
    using Dtor=void(__thiscall*)(void*);
    __try {
        if(observationControl) reinterpret_cast<Dtor>(NativeAddress(0x521930))(reinterpret_cast<void*>(formation));
        else ln::FormationDestroy(reinterpret_cast<void*>(formation),nullptr);
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { caughtException=GetExceptionCode();return false; }
}
ln::Binding NativeBinding() {
    return {Addr(g_base),birthClones.entries[KNTWR_CLONE_QUERY_CREATE_7EB610],Addr(birthClones.allocation),
        birthClones.allocation_bytes,&g_queryDepth};
}
void Open(U root) {
    LifetimeCheck(lifetime.BeginEpoch(root,ownerThread),"explicit test epoch opens before native construction");
    LifetimeCheck(ln::Start(lifetime,NativeBinding()),"authenticated callable lifetime adapters start");
}
void Finish(U root) {
    LifetimeCheck(ln::Stop(),"quiescent Stop detaches registry lease");
    LifetimeCheck(lifetime.EndEpoch(root,ownerThread),"matching explicit test epoch ends after quiescence");
}
void ReuseFalsifier() {
    auto* formation=AllocZ(0x2800);auto* owner=AllocZ(0x400);
    U ownerVtable[]={Addr(reinterpret_cast<void*>(&OwnerCapability))};
    U rootObject[4]{},rootHandle=Addr(rootObject),args[]={Addr(rootObject),Addr(owner),UINT32_MAX,0};
    Put<U>(owner,0x10,Addr(ownerVtable));Put<U>(owner,0x14,rootHandle);Put<U>(owner,0x2cc,4);
    currentFormation=Addr(formation);
    if(!observationControl) Open(rootHandle);
    U births[2]{};
    for(unsigned i=0;i<2;++i) {
        LifetimeCheck(CallCtor(currentFormation,Addr(args)),"real 518DC0 normal completion");
        LifetimeCheck(Get<U>(formation,0)==NativeAddress(0x13211d8) && Get<U>(formation,0x510)==Addr(owner),
            "native constructor publishes authenticated class and owner");
        births[i]=observationControl?ObserveAddress(currentFormation):ObservationLookup();
        if(!observationControl) {
            LifetimeCheck(lifetime.Lookup(currentFormation,lf::Kind::Formation,0,0x13211d8,ownerThread,boundLease),"event-produced formation identity");
            boundPlan.valid=true;boundScratch.ready=true;
        }
        inDestructor=true;
        LifetimeCheck(CallDtor(currentFormation),"real 521930 and base destructor complete");
        inDestructor=false;
        LifetimeCheck(Get<U>(formation,0)==NativeAddress(0x13211c8),"native base destructor changed class");
    }
    std::printf("real_ctor_calls=2 real_dtor_calls=2 observation_ids=%u,%u ctor_observers=%u pending_refusals=%u cleanup_observers=%u retirement_refusals=%u\n",
        births[0],births[1],ctorObservers,pendingRefusals,cleanupObservers,retirementRefusals);
    LifetimeCheck(births[0] && births[1] && births[0]!=births[1],"same-address native reuse requires distinct event-owned birth IDs");
    LifetimeCheck(ctorObservers==2 && pendingRefusals==2,"construction callbacks cannot borrow pending identities");
    LifetimeCheck(cleanupObservers==2 && retirementRefusals==2,"retirement precedes native cleanup observer");
    if(!observationControl) Finish(rootHandle);
    _aligned_free(formation);_aligned_free(owner);
}
[[noreturn]] void __cdecl GuardFailure(U detail) {
    ULONG_PTR parameter=detail;
    RaiseException(0xe04c4901,EXCEPTION_NONCONTINUABLE,1,&parameter);
    std::abort();
}
void __cdecl CreationGuard(U context) {
    LifetimeCheck(g_queryDepth==1,"existing clone entry depth covers creation guard");
    kntwr_contact::CheckCreationSerial(context);
}
void __cdecl SchemaGuard(U manager) {
    LifetimeCheck(g_queryDepth==1,"existing clone entry depth covers schema guard");
    kntwr_exclusion_identity::CheckBeforeCreation(manager);
}
void BuildBirthClones() {
    g_bindings[KNTWR_BIND_QUERY_CREATION_GUARD]=Addr(reinterpret_cast<void*>(&CreationGuard));
    g_bindings[KNTWR_BIND_QUERY_SCHEMA_GUARD]=Addr(reinterpret_cast<void*>(&SchemaGuard));
    U detail=0;
    LifetimeCheck(kntwr_build_clones(Addr(g_base),g_bindings,&birthClones,&detail)==0,"existing production clone builder authenticates guarded creation body");
    kntwr_contact::ConfigureAvoidHooks(static_cast<U>(g_delta));
    kntwr_contact::SetAvoidCapacityFailure(&GuardFailure);
    kntwr_exclusion_identity::SetFailure(&GuardFailure);
    U count=0;const auto* sites=kntwr_exclusion_clone_sites(&count);
    std::vector<kntwr_exclusion_identity::CloneSite> mapped;
    for(U i=0;i<count;++i) mapped.push_back({birthClones.entries[sites[i].clone]+sites[i].offset,sites[i].source_va});
    LifetimeCheck(kntwr_exclusion_identity::Install(Addr(g_base),mapped.data(),count,false),"retain ordinary production schema guard without code changes");
}
struct BirthFixture {
    std::array<U,16> root{};
    std::array<U,0x300/4> manager{};
    std::array<U,0xc8/4> model{};
    std::array<U,4> environment{};
    std::array<U,16> grid{};
    std::array<U,32> records{};
    U reference;
    BirthFixture() {
        reference=Addr(environment.data());environment[2]=Addr(model.data());model[0]=Addr(root.data());
        model[0xb0/4]=Addr(manager.data());model[0xa4/4]=Addr(grid.data());
        grid[0x24/4]=0x3f800000;manager[0x248/4]=static_cast<U>(records.size());manager[0x250/4]=Addr(records.data());
        g_queryManager=Addr(manager.data());
    }
};
bool CreateMember(U record,U reference,bool privateRoute) {
    __try {
        const auto fn=privateRoute?&ln::PrivateBaseMemberConstruct:&ln::BaseMemberConstruct;
        return fn(reinterpret_cast<void*>(record),nullptr,reference,0,0x3f800000,0x3f800000,0x3f800000,0,0)==record;
    } __except(EXCEPTION_EXECUTE_HANDLER) {caughtException=GetExceptionCode();return false;}
}
void MemberBirths(bool refusalOnly) {
    BirthFixture fixture;auto* member=AllocZ(0x700);const U root=Addr(fixture.root.data()),address=Addr(member);
    Open(root);
    if(refusalOnly) {
        fixture.manager[0x1f0/4]=UINT32_MAX;
        Put<U>(member,0x2c,0xaaaaaaaau);caughtException=0;
        LifetimeCheck(!CreateMember(address,Addr(&fixture.reference),true) && caughtException==0xe04c4901,
            "active clone preserves real near-wrap capacity refusal and native exception propagation");
        LifetimeCheck(Get<U>(member,0x2c)==0xaaaaaaaau && fixture.manager[0x1f0/4]==UINT32_MAX,
            "guard refusal occurs before native serial side effects");
        LifetimeCheck(!lifetime.Open() && lifetime.ActiveBodies()==0 && ln::ActiveCalls()==0 && g_queryDepth==1,
            "abort closes identity admission but preserves existing nonreturning clone depth hold");
        LifetimeCheck(!ln::Stop(),"existing clone depth prevents Stop/releasing metadata after refusal");
        std::printf("clone_refusal code=%08x clone_depth=%u resident_closed=1\n",caughtException,g_queryDepth);
        return; // Process-owned registry/image stay resident until this isolated test exits.
    }
    U previousBirth=0;
    for(bool privateRoute:{false,true}) {
        const U serials[]={0,17,UINT32_MAX-1,UINT32_MAX,0};
        for(U serial:serials) {
            if(privateRoute && serial>17) continue; // Real guard refusal has its own isolated case.
            fixture.manager[0x1f0/4]=serial;
            LifetimeCheck(CreateMember(address,Addr(&fixture.reference),privateRoute),"real original/private base constructor returns");
            lf::Token token;
            LifetimeCheck(Get<U>(member,0x2c)==serial && fixture.manager[0x1f0/4]==serial+1,
                "native full serial including zero/wrap is retained without rewriting");
            LifetimeCheck(lifetime.Lookup(address,lf::Kind::BaseMember,serial,0x1346ff4,ownerThread,token) &&
                token.id.birth>previousBirth,"base completion publishes new owned birth ID, not native serial or address");
            previousBirth=token.id.birth;
            lf::Token ordinary;
            LifetimeCheck(!lifetime.Lookup(address,lf::Kind::OrdinaryMember,serial,0x1333714,ownerThread,ordinary),
                "base completion cannot manufacture ordinary-member outer completion");
            reinterpret_cast<void(__thiscall*)(void*)>(NativeAddress(0x811d50))(member);
            LifetimeCheck(lifetime.Current(token,ownerThread),"ungated native movement unlink executed; installed retirement coverage NOT proven");
            ln::BaseMemberDestroy(member,nullptr);
            LifetimeCheck(Get<U>(member,0)==NativeAddress(0x132be34) && !lifetime.Current(token,ownerThread),
                "real base destructor retires before returning, stale birth lease invalid");
            LifetimeCheck(g_queryDepth==0,"guarded creation retains balanced production depth on normal return");
            std::printf("base_birth private=%u native_serial=%08x logical_birth=%u epoch=%u\n",privateRoute,serial,token.id.birth,token.id.epoch);
        }
    }
    Finish(root);_aligned_free(member);
}
void ConstructorAbortAndStop() {
    auto* formation=AllocZ(0x2800);auto* owner=AllocZ(0x400);
    U vt[]={Addr(reinterpret_cast<void*>(&OwnerCapability))},root[4]{};
    U args[]={Addr(root),Addr(owner),UINT32_MAX,0};
    Put<U>(owner,0x10,Addr(vt));Put<U>(owner,0x14,Addr(root));Put<U>(owner,0x2cc,4);
    currentFormation=Addr(formation);boundLease={};Open(Addr(root));
    throwFromOwner=true;caughtException=0;
    LifetimeCheck(!CallCtor(currentFormation,Addr(args)) && caughtException==0xe04c4902,"native construction callback SEH propagates unchanged");
    throwFromOwner=false;
    LifetimeCheck(!lifetime.Open() && lifetime.ActiveBodies()==0 && ln::ActiveCalls()==0 && !ObservationLookup(),
        "aborted constructor burns ID and closes admission without a pending-body leak");
    LifetimeCheck(Get<U>(formation,0)==NativeAddress(0x13211d8) && Get<U>(formation,0x524)!=0,
        "native partial constructor writes/allocation are preserved");
    LifetimeCheck(CallDtor(currentFormation),"real partial-object cleanup remains callable");Finish(Addr(root));
    Open(Addr(root));stopFromOwner=true;
    LifetimeCheck(CallCtor(currentFormation,Addr(args)),"Stop request does not skip native constructor");
    stopFromOwner=false;
    LifetimeCheck(!ObservationLookup(),"Stop during body prevents identity publication");
    LifetimeCheck(ln::Stop(),"Stop succeeds only after wrapper quiescence");
    LifetimeCheck(lifetime.EndEpoch(Addr(root),ownerThread),"closed stopped test epoch ends");
    observing=nullptr;
    LifetimeCheck(CallDtor(currentFormation),"late stopped destructor forwards without registry");
    LifetimeCheck(CallCtor(currentFormation,Addr(args)) && CallDtor(currentFormation),"late stopped constructor/destructor remain native");
    observing=&lifetime;
    _aligned_free(owner);_aligned_free(formation);
}

alignas(16) unsigned char faultInput[512],faultOutput[512],faultContext[512];
U faultCode,faultIp;
__declspec(naked) void __cdecl CallFpBody(U,U,U) {
    __asm mov eax,[esp+4]
    __asm mov ecx,[esp+8]
    __asm push dword ptr [esp+12]
    __asm fxrstor faultInput
    __asm call eax
    __asm fxsave faultOutput
    __asm fninit
    __asm push 1f80h
    __asm ldmxcsr [esp]
    __asm add esp,4
    __asm ret
}
int FaultFilter(EXCEPTION_POINTERS* info) {
    std::memcpy(faultContext,info->ContextRecord->ExtendedRegisters,512);
    faultCode=info->ExceptionRecord->ExceptionCode;faultIp=info->ContextRecord->Eip;
    return EXCEPTION_EXECUTE_HANDLER;
}
bool ObserveFp(U target,U address,U args) {
    __try { CallFpBody(target,address,args);return true; }
    __except(FaultFilter(GetExceptionInformation())) {
        __asm fxsave faultOutput
        __asm fninit
        __asm push 1f80h
        __asm ldmxcsr [esp]
        __asm add esp,4
        return false;
    }
}
bool SameFp(const unsigned char* a,const unsigned char* b) {
    if(std::memcmp(a,b,5) || std::memcmp(a+24,b+24,4)) return false;
    for(U i=0;i<8;++i) if(std::memcmp(a+32+16*i,b+32+16*i,10)) return false;
    return true;
}
alignas(16) unsigned char changedFaultFp[512];
void* protectedFormation;
bool protectionChanged;
void __cdecl ProtectFaultObject() {
    DWORD old=0;
    protectionChanged=VirtualProtect(protectedFormation,0x3000,PAGE_NOACCESS,&old)!=0;
}
__declspec(naked) U __fastcall ChangingOwnerCapability(void*,void*) {
    __asm call ProtectFaultObject
    __asm fxrstor changedFaultFp
    __asm xor eax,eax
    __asm ret
}
void FaultAfterCallbackFp() {
    protectedFormation=VirtualAlloc(nullptr,0x3000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    LifetimeCheck(protectedFormation!=nullptr,"changing-FP native continuation fixture allocates private pages");
    if(!protectedFormation) return;
    auto* owner=AllocZ(0x400);
    U root[4]{},vt[]={Addr(reinterpret_cast<void*>(&ChangingOwnerCapability))};
    U args[]={Addr(root),Addr(owner),UINT32_MAX,0};
    Put<U>(owner,0x10,Addr(vt));Put<U>(owner,0x14,Addr(root));Put<U>(owner,0x2cc,4);
    __asm fninit
    __asm fld1
    __asm fldpi
    __asm fxsave faultInput
    __asm fninit
    *reinterpret_cast<unsigned short*>(faultInput)=0x027f;
    *reinterpret_cast<U*>(faultInput+24)=0x1f80;
    std::memcpy(changedFaultFp,faultInput,512);
    *reinterpret_cast<unsigned short*>(changedFaultFp)=0x067e;
    *reinterpret_cast<unsigned short*>(changedFaultFp+2)|=0x8081;
    *reinterpret_cast<U*>(changedFaultFp+24)=0x3fa1;
    unsigned char raw[512],context[512];
    U rawIp=0;
    for(bool wrapped:{false,true}) {
        if(wrapped) Open(Addr(root));
        faultCode=0;protectionChanged=false;
        const U target=wrapped?Addr(reinterpret_cast<void*>(&ln::FormationConstruct)):NativeAddress(0x518dc0);
        const bool returned=ObserveFp(target,Addr(protectedFormation),Addr(args));
        DWORD old=0;
        LifetimeCheck(VirtualProtect(protectedFormation,0x3000,PAGE_READWRITE,&old)!=0,"restore private fixture protection after native AV");
        LifetimeCheck(!returned&&protectionChanged&&faultCode==EXCEPTION_ACCESS_VIOLATION&&faultIp==NativeAddress(0x518fb1),
            "native subconstructor continuation faults after environment callback changes live FP");
        if(!wrapped) {
            std::memcpy(raw,faultOutput,512);std::memcpy(context,faultContext,512);rawIp=faultIp;
            LifetimeCheck(!SameFp(raw,faultInput)&&SameFp(raw,changedFaultFp),"raw unwind state differs from constructor-entry image");
        } else {
            LifetimeCheck(faultIp==rawIp&&SameFp(context,faultContext),"post-callback first-pass native fault context matches");
            LifetimeCheck(SameFp(raw,faultOutput)&&!SameFp(faultInput,faultOutput),
                "exceptional bookkeeping restores changed unwind state, not entry image");
            LifetimeCheck(!lifetime.Open()&&lifetime.ActiveBodies()==0&&ln::ActiveCalls()==0,"post-callback native abort drains ownership");
        }
        reinterpret_cast<void(__thiscall*)(void*)>(NativeAddress(0x521930))(protectedFormation);
        if(wrapped) Finish(Addr(root));
    }
    std::printf("changed_native_fault_fp raw_cw=%04x wrapped_cw=%04x raw_sw=%04x wrapped_sw=%04x raw_mx=%08x wrapped_mx=%08x ip=%08x\n",
        *reinterpret_cast<unsigned short*>(raw),*reinterpret_cast<unsigned short*>(faultOutput),
        *reinterpret_cast<unsigned short*>(raw+2),*reinterpret_cast<unsigned short*>(faultOutput+2),
        *reinterpret_cast<U*>(raw+24),*reinterpret_cast<U*>(faultOutput+24),faultIp);
    VirtualFree(protectedFormation,0,MEM_RELEASE);protectedFormation=nullptr;_aligned_free(owner);
}
void NativeFaultFp() {
    auto* inaccessible=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    LifetimeCheck(inaccessible!=nullptr,"native AV fixture reserves inaccessible object");
    if(!inaccessible) return;
    U root[4]{},args[]={Addr(root),0,UINT32_MAX,0};
    for(bool pending:{false,true}) {
        __asm fninit
        __asm fld1
        __asm fldpi
        __asm fxsave faultInput
        __asm fninit
        *reinterpret_cast<unsigned short*>(faultInput)=pending?0x067e:0x067f;
        if(pending) *reinterpret_cast<unsigned short*>(faultInput+2)|=0x8081;
        *reinterpret_cast<U*>(faultInput+24)=0x3fa1;
        unsigned char raw[512],context[512];
        faultCode=0;
        LifetimeCheck(!ObserveFp(NativeAddress(0x518dc0),Addr(inaccessible),Addr(args)) &&
            faultCode==EXCEPTION_ACCESS_VIOLATION,"raw real formation constructor raises native AV");
        const U rawIp=faultIp;
        std::memcpy(raw,faultOutput,512);std::memcpy(context,faultContext,512);
        Open(Addr(root));faultCode=0;
        LifetimeCheck(!ObserveFp(Addr(reinterpret_cast<void*>(&ln::FormationConstruct)),Addr(inaccessible),Addr(args)) &&
            faultCode==EXCEPTION_ACCESS_VIOLATION && faultIp==rawIp,"wrapper propagates same actual native fault");
        LifetimeCheck(SameFp(context,faultContext),"first-pass native exception context remains unchanged");
        LifetimeCheck(SameFp(raw,faultOutput),"unwind handler observes raw native x87 control/status/stack and MXCSR");
        std::printf("native_fault_fp pending=%u raw_cw=%04x wrapped_cw=%04x raw_sw=%04x wrapped_sw=%04x raw_mx=%08x wrapped_mx=%08x ip=%08x\n",
            pending,*reinterpret_cast<unsigned short*>(raw),*reinterpret_cast<unsigned short*>(faultOutput),
            *reinterpret_cast<unsigned short*>(raw+2),*reinterpret_cast<unsigned short*>(faultOutput+2),
            *reinterpret_cast<U*>(raw+24),*reinterpret_cast<U*>(faultOutput+24),faultIp);
        LifetimeCheck(!lifetime.Open() && lifetime.ActiveBodies()==0 && ln::ActiveCalls()==0,"native fault drains wrapper and poisons admission");
        Finish(Addr(root));
    }
    VirtualFree(inaccessible,0,MEM_RELEASE);
    auto* formation=AllocZ(0x2800);auto* owner=AllocZ(0x400);
    U vt[]={Addr(reinterpret_cast<void*>(&OwnerCapability))};
    args[1]=Addr(owner);
    Put<U>(owner,0x10,Addr(vt));Put<U>(owner,0x14,Addr(root));Put<U>(owner,0x2cc,4);
    *reinterpret_cast<unsigned short*>(faultInput)=0x067f;
    *reinterpret_cast<unsigned short*>(faultInput+2)&=static_cast<unsigned short>(~0x8081);
    unsigned char normal[512];
    observing=nullptr;
    LifetimeCheck(ObserveFp(NativeAddress(0x518dc0),Addr(formation),Addr(args)),"raw native normal constructor with live x87 stack");
    std::memcpy(normal,faultOutput,512);
    reinterpret_cast<void(__thiscall*)(void*)>(NativeAddress(0x521930))(formation);
    observing=&lifetime;Open(Addr(root));
    LifetimeCheck(ObserveFp(Addr(reinterpret_cast<void*>(&ln::FormationConstruct)),Addr(formation),Addr(args)),
        "wrapped native normal constructor with live x87 stack");
    LifetimeCheck(SameFp(normal,faultOutput),"normal path preserves native output, not bookkeeping sandbox");
    ln::FormationDestroy(formation,nullptr);Finish(Addr(root));
    _aligned_free(owner);_aligned_free(formation);
}

void RegistryChurn() {
    constexpr U cap=32,owner=1,tag=0x1346ff4;
    lf::Record storage[cap];lf::Registry r;
    LifetimeCheck(r.Bind(storage,cap)&&r.BeginEpoch(1,owner),"churn epoch starts");
    std::array<lf::Token,cap> tokens{};
    // Last-bucket collisions wrap the old linear table; the stable-row index follows chains instead.
    for(U i=0;i<cap;++i) {
        tokens[i]=r.Begin((15+i*cap)*8,lf::Kind::BaseMember,owner);
        LifetimeCheck(r.Complete(tokens[i],i,tag,owner),"fill collision cluster without moving leased rows");
    }
    for(U i=1;i<cap;i+=2) LifetimeCheck(r.Retired(r.Retire((15+i*cap)*8,owner),owner),"remove alternating full-table collision members");
    for(U i=0;i<cap;i+=2) {
        lf::Token live;
        LifetimeCheck(r.Lookup((15+i*cap)*8,lf::Kind::BaseMember,i,tag,owner,live)&&live.slot==tokens[i].slot&&
            live.id==tokens[i].id,"mixed live/dead collision chains retain leased rows");
    }
    for(U i=2;i<cap;i+=2) LifetimeCheck(r.Retired(r.Retire((15+i*cap)*8,owner),owner),"remove remaining collision members except stable survivor");
    lf::Token found;
    auto before=r.Statistics().probes;
    LifetimeCheck(!r.Lookup((15+cap*cap)*8,lf::Kind::BaseMember,0,tag,owner,found),"colliding unknown lookup after formerly-full retirement");
    const auto afterFull=r.Statistics().probes-before;
    LifetimeCheck(afterFull<=2,"formerly-full table miss visits only live collision chain");
    for(U i=0;i<cap*4;++i) {
        const U address=0x100000+i*8;
        auto token=r.Begin(address,lf::Kind::BaseMember,owner);
        LifetimeCheck(r.Complete(token,0,tag,owner)&&r.Retired(r.Retire(address,owner),owner),"distinct-address churn recycles metadata");
        LifetimeCheck(r.Current(tokens[0],owner),"live slot lease stable across deletion/churn");
    }
    before=r.Statistics().probes;
    LifetimeCheck(!r.Lookup((15+cap*cap)*8,lf::Kind::BaseMember,0,tag,owner,found),"colliding unknown after many distinct addresses");
    const auto afterChurn=r.Statistics().probes-before;
    LifetimeCheck(afterChurn<=2,"historical address churn cannot saturate miss probes");
    LifetimeCheck(r.Lookup(15*8,lf::Kind::BaseMember,0,tag,owner,found)&&found.slot==tokens[0].slot&&found.id==tokens[0].id,
        "live lookup retains original record slot and identity");
    auto old=tokens[0];LifetimeCheck(r.Retired(r.Retire(15*8,owner),owner),"retire last live record");
    auto fresh=r.Begin(15*8,lf::Kind::BaseMember,owner);
    LifetimeCheck(r.Complete(fresh,0,tag,owner)&&fresh.id!=old.id&&!r.Current(old,owner),"same address/full serial gets new birth, old lease stale");
    std::printf("churn formerly_full_miss_probes=%llu distinct_churn_miss_probes=%llu record_bytes=%zu\n",afterFull,afterChurn,sizeof(lf::Record));
}

void RegistryContracts() {
    constexpr U owner=1,tag=0x1346ff4;
    lf::Record rows[8];lf::Registry r;lf::Token out;
    LifetimeCheck(r.Bind(rows,8)&&r.BeginEpoch(0x10,owner),"contract epoch begins");
    LifetimeCheck(!r.Lookup(0x80,lf::Kind::BaseMember,0,tag,owner,out)&&r.Open(),"late activation never adopts observed address");
    auto pending=r.Begin(0x80,lf::Kind::BaseMember,owner);
    LifetimeCheck(!r.Lookup(0x80,lf::Kind::BaseMember,0,tag,owner,out)&&!r.Current(pending,owner),
        "pending constructor never publishes identity or lease");
    LifetimeCheck(!r.EndEpoch(0x10,owner),"epoch cannot end while constructor pending");
    LifetimeCheck(r.Complete(pending,0,tag,owner)&&r.Lookup(0x80,lf::Kind::BaseMember,0,tag,owner,out),
        "full native serial zero is valid metadata");
    lf::Token lease[]={pending};
    LifetimeCheck(lf::CurrentLease(r,lease,1,owner),"completed lease can be consumed");
    auto retiring=r.Retire(0x80,owner);
    LifetimeCheck(!lf::CurrentLease(r,lease,1,owner)&&r.ActiveBodies()==1,"retirement invalidates lease before cleanup");
    auto duplicate=r.Retire(0x80,owner);
    LifetimeCheck(duplicate.id==retiring.id&&r.ActiveBodies()==1,"nested backstop does not count a second retirement");
    LifetimeCheck(r.Retired(retiring,owner)&&r.Retired(duplicate,owner)&&r.ActiveBodies()==0,"duplicate retirement completion is idempotent");
    LifetimeCheck(!r.Retire(0x80,owner).id.birth&&r.Open(),"removed address is unknown to later backstop");
    auto reused=r.Begin(0x80,lf::Kind::BaseMember,owner);
    LifetimeCheck(r.Complete(reused,UINT32_MAX,tag,owner)&&reused.id!=pending.id&&!r.Current(pending,owner),
        "full serial max and reused address cannot revive stale lease");
    LifetimeCheck(!r.Retired(retiring,owner)&&r.Open(),"old retirement completion cannot free a reused live row");
    LifetimeCheck(r.CloseEpoch(0x10,owner)&&!r.Current(reused,owner)&&r.EndEpoch(0x10,owner),"close invalidates committed lease before detached epoch");
    LifetimeCheck(r.BeginEpoch(0x20,owner)&&!r.Current(reused,owner),"fresh epoch cannot revive prior slot token");
    auto aborted=r.Begin(0x80,lf::Kind::BaseMember,owner);r.Abort(aborted,owner);
    LifetimeCheck(r.Reason()==lf::Refusal::Abort&&!r.Current(aborted,owner)&&r.ActiveBodies()==0,"abort burns birth and drains pending body");
    LifetimeCheck(r.EndEpoch(0x20,owner)&&r.BeginEpoch(0x30,owner),"proven teardown permits fresh epoch after abort");
    auto next=r.Begin(0x80,lf::Kind::BaseMember,owner);
    LifetimeCheck(next.id.birth>aborted.id.birth&&r.Complete(next,0,tag,owner),"aborted birth ordinal is never reused");
    LifetimeCheck(!r.Lookup(0x80,lf::Kind::BaseMember,1,tag,owner,out)&&r.Reason()==lf::Refusal::Authentication,
        "full serial mismatch closes ownership");
    LifetimeCheck(r.EndEpoch(0x30,owner)&&r.BeginEpoch(0x40,owner),"serial mismatch teardown");
    pending=r.Begin(0x80,lf::Kind::BaseMember,owner);
    LifetimeCheck(!r.Begin(0x88,lf::Kind::BaseMember,owner).id.birth&&r.Reason()==lf::Refusal::Reentry,
        "unknown nested birth refuses deterministic ownership");
    LifetimeCheck(!r.Complete(pending,0,tag,owner)&&r.ActiveBodies()==0,"closed pending completion drains without publication");
    LifetimeCheck(r.EndEpoch(0x40,owner)&&r.BeginEpoch(0x50,owner),"reentry teardown");
    const auto entries=r.Statistics().entries;
    LifetimeCheck(!r.Begin(0x80,lf::Kind::BaseMember,owner+1).id.birth&&r.Reason()==lf::Refusal::Owner&&
        r.Statistics().entries==entries,"foreign producer only closes admission");
    LifetimeCheck(r.EndEpoch(0x50,owner)&&r.BeginEpoch(0x60,owner),"owner teardown");
    for(U i=0;i<8;++i) LifetimeCheck(r.Complete(r.Begin(0x80+i*8,lf::Kind::BaseMember,owner),i,tag,owner),"capacity admits every available row");
    LifetimeCheck(!r.Begin(0x100,lf::Kind::BaseMember,owner).id.birth&&r.Reason()==lf::Refusal::Capacity&&r.ActiveBodies()==0,
        "capacity refuses metadata without pending/native population truncation");
    LifetimeCheck(r.EndEpoch(0x60,owner)&&r.SetHighWater(UINT32_MAX-1,UINT32_MAX-1)&&r.BeginEpoch(0x70,owner),"import monotonic high-water near limits");
    auto last=r.Begin(0x80,lf::Kind::BaseMember,owner);
    LifetimeCheck(last.id.birth==UINT32_MAX&&last.id.epoch==UINT32_MAX&&r.Complete(last,0,tag,owner),"last nonzero ordinal/epoch admitted exactly once");
    LifetimeCheck(!r.Begin(0x88,lf::Kind::BaseMember,owner).id.birth&&r.Reason()==lf::Refusal::BirthOverflow,"birth ordinal never wraps");
    LifetimeCheck(r.EndEpoch(0x70,owner)&&!r.SetHighWater(0,0)&&!r.BeginEpoch(0x80,owner)&&r.Reason()==lf::Refusal::EpochOverflow,
        "epoch never wraps and high-water cannot rewind");
    lf::Record otherRows[4];lf::Registry other;
    LifetimeCheck(other.Bind(otherRows,4)&&other.BeginEpoch(1,owner),"stale proposal epoch opens");
    auto a=other.Begin(8,lf::Kind::BaseMember,owner);other.Abort(a,owner);
    LifetimeCheck(other.EndEpoch(1,owner)&&other.BeginEpoch(2,owner),"stale proposal crosses epoch");
    auto b=other.Begin(8,lf::Kind::BaseMember,owner);
    LifetimeCheck(!other.Complete(a,0,tag,owner)&&other.Reason()==lf::Refusal::Contradiction&&other.ActiveBodies()==1,
        "stale completion cannot consume current pending proposal");
    other.Abort(b,owner);LifetimeCheck(other.ActiveBodies()==0,"matching abort still drains after stale completion");
    lf::Record singleRow[1];lf::Registry single;
    LifetimeCheck(single.Bind(singleRow,1)&&single.BeginEpoch(1,owner),"one-row table binds");
    for(U i=0;i<4;++i) {
        auto t=single.Begin(8+i*8,lf::Kind::BaseMember,owner);
        LifetimeCheck(single.Complete(t,i,tag,owner)&&single.Lookup(8+i*8,lf::Kind::BaseMember,i,tag,owner,out)&&
            single.Retired(single.Retire(8+i*8,owner),owner),"bucket-head row may also hold its own chain payload");
    }
    LifetimeCheck(!single.CloseEpoch(2,owner)&&single.Reason()==lf::Refusal::EpochOrder&&
        !single.EndEpoch(2,owner)&&single.EndEpoch(1,owner),"mismatched epoch root never detaches current epoch");
}

bool CallOrdinaryDiagnostic(U member,U reference,U descriptor,U text) {
    using Ctor=U(__thiscall*)(void*,U,U,U,U,U,U,U,U,U,U);
    __try {
        return reinterpret_cast<Ctor>(NativeAddress(0x61cb90))(reinterpret_cast<void*>(member),
            reference,descriptor,0,0,text,text,0,0,0x3f800000,0)==member;
    } __except(FaultFilter(GetExceptionInformation())) {return false;}
}
bool DestroyOrdinaryDiagnostic(U member) {
    __try {
        reinterpret_cast<void(__thiscall*)(void*)>(NativeAddress(0x623960))(reinterpret_cast<void*>(member));
        return true;
    } __except(FaultFilter(GetExceptionInformation())) {return false;}
}
LONG CALLBACK OrdinaryFaultLog(EXCEPTION_POINTERS* info) {
    std::fprintf(stderr,"ordinary_fault code=%08lx source_ip=%08x address=%08x eax=%08lx ecx=%08lx edx=%08lx\n",
        info->ExceptionRecord->ExceptionCode,info->ContextRecord->Eip-static_cast<U>(g_delta),
        info->ExceptionRecord->NumberParameters>1?static_cast<U>(info->ExceptionRecord->ExceptionInformation[1]):0,
        info->ContextRecord->Eax,info->ContextRecord->Ecx,info->ContextRecord->Edx);
    return EXCEPTION_CONTINUE_SEARCH;
}
void OrdinaryDiagnostic() {
    void* const handler=AddVectoredExceptionHandler(1,&OrdinaryFaultLog);
    std::array<U,0x28050/4> root{};
    std::array<U,0x320/4> manager{};
    std::array<U,0x100/4> model{};
    std::array<U,0x6c4/4> dbOwner{};
    std::array<U,0x74/4> descriptor{};
    std::array<U,0x48/4> publication{};
    std::array<U,0x20/4> actionTable{};
    std::array<U,0xe10/4> actionRows{};
    std::array<U,0x30/4> actionData{};
    U environment[4]{},grid[16]{},records[32]{},service[5]{},fatigueCache=0;
    U reference=Addr(environment),ordinarySlots[2]{};
    U cachedObject[]={0,0x3f800000,0x3f800000},cachedPointer=Addr(cachedObject);
    unsigned short terminator=0;
    U text[]={0,0,Addr(&terminator)},keySlot[7]={0,0,Addr(&terminator),0,0,0,0};
    U publicationSlots[]={UINT32_MAX,0,UINT32_MAX,0};
    U actionRecord=Addr(actionData.data()),actionRecordPointer=Addr(&actionRecord);
    environment[2]=Addr(model.data());model[0]=Addr(root.data());
    model[0xa4/4]=Addr(grid);model[0xb0/4]=Addr(manager.data());
    model[0xdc/4]=Addr(publication.data());model[0xf0/4]=Addr(actionTable.data());
    grid[0x24/4]=0x3f800000;
    manager[0x248/4]=32;manager[0x250/4]=Addr(records);
    manager[0x94/4]=2;manager[0x9c/4]=Addr(ordinarySlots);
    manager[0x314/4]=1;manager[0x318/4]=1;manager[0x31c/4]=Addr(&cachedPointer);
    descriptor[0x18/4]=2;descriptor[0x50/4]=2;
    for(U offset:{0x24u,0x28u,0x4cu,0x54u,0x58u,0x5cu,0x6cu}) descriptor[offset/4]=0x3f800000;
    root[0x2804c/4]=Addr(service);service[0x10/4]=Addr(dbOwner.data());dbOwner[0x6c0/4]=Addr(&fatigueCache);
    publication[0x30/4]=Addr(publicationSlots);publication[0x34/4]=2;
    publication[0x38/4]=UINT32_MAX;publication[0x3c/4]=UINT32_MAX-1;
    actionTable[0xc/4]=1;actionTable[0x10/4]=Addr(&actionRecordPointer);
    actionTable[0x14/4]=Addr(keySlot);actionTable[0x18/4]=1;
    actionData[0x2c/4]=Addr(actionRows.data());
    g_queryManager=Addr(manager.data());
    auto* member=AllocZ(0x700);
    auto* baseEntry=reinterpret_cast<unsigned char*>(NativeAddress(0x7eb610));
    unsigned char original[9];std::memcpy(original,baseEntry,9);
    for(bool privateRoute:{false,true}) {
        if(privateRoute) {
            PatchJump(0x7eb610,reinterpret_cast<void*>(birthClones.entries[KNTWR_CLONE_QUERY_CREATE_7EB610]));
            std::memset(baseEntry+7,0x90,2);FlushInstructionCache(GetCurrentProcess(),baseEntry,9);
        }
        faultCode=0;faultIp=0;
        const bool constructed=CallOrdinaryDiagnostic(Addr(member),Addr(&reference),Addr(descriptor.data()),Addr(text));
        std::fflush(stdout);
        std::printf("ordinary_native_diagnostic private_base=%u constructed=%u code=%08x source_ip=%08x class=%08x serial=%08x base_count=%u ordinary_count=%u\n",
            privateRoute,constructed,faultCode,faultIp?faultIp-static_cast<U>(g_delta):0,
            Get<U>(member,0)-static_cast<U>(g_delta),Get<U>(member,0x2c),manager[0x24c/4],manager[0x98/4]);
        LifetimeCheck(constructed,"direct real ordinary constructor completes; NOT authoritative callsite ownership");
        if(!constructed) break;
        LifetimeCheck(Get<U>(member,0)==NativeAddress(0x1333714)&&Get<U>(member,0x2c)==static_cast<U>(privateRoute),
            "unchanged ordinary native body produces class and full serial");
        LifetimeCheck(records[privateRoute]==Addr(member)&&ordinarySlots[privateRoute]==Addr(member)&&
            manager[0x24c/4]==1+static_cast<U>(privateRoute)&&manager[0x98/4]==1+static_cast<U>(privateRoute),
            "real native base/ordinary publication vectors receive each birth");
        const bool destroyed=DestroyOrdinaryDiagnostic(Addr(member));
        LifetimeCheck(destroyed&&g_queryDepth==0,"real derived destruction completes and original clone guard depth balances");
        if(!destroyed) {std::printf("ordinary_destroy code=%08x source_ip=%08x\n",faultCode,faultIp-static_cast<U>(g_delta));break;}
        std::memset(member,0,0x700);
    }
    std::memcpy(baseEntry,original,9);FlushInstructionCache(GetCurrentProcess(),baseEntry,9);
    _aligned_free(member);
    RemoveVectoredExceptionHandler(handler);
}
}
int main(int argc,char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(argc<3 || argc>4) return 2;
    observationControl=argc==4 && !std::strcmp(argv[3],"--observation-control");
    const bool refusalOnly=argc==4 && !std::strcmp(argv[3],"--clone-refusal");
    const bool ordinaryDiagnostic=argc==4 && !std::strcmp(argv[3],"--ordinary-diagnostic");
    std::vector<uint8_t> image,table;
    if(!ReadAll(argv[1],image)||!ReadAll(argv[2],table)||Sha256(image.data(),image.size())!=kImageSha||
        table.size()!=65536*8||Sha256(table.data(),table.size())!=kTableSha||!MapImage(image,table)) return 2;
    ownerThread=GetCurrentThreadId();
    LifetimeCheck(lifetime.Bind(lifetimeStorage,2048),"caller-owned bounded event storage binds");
    BuildBirthClones();
    PatchJump(0xff7ef0,reinterpret_cast<void*>(&LifetimeHeapFree));
    FlushInstructionCache(GetCurrentProcess(),nullptr,0);
    _mm_setcsr(0x1f80);_control87(_PC_53|_RC_NEAR|_MCW_EM,_MCW_PC|_MCW_RC|_MCW_EM);
    if(ordinaryDiagnostic) OrdinaryDiagnostic();
    else if(refusalOnly) MemberBirths(true);
    else {
        ReuseFalsifier();
        if(!observationControl) {MemberBirths(false);ConstructorAbortAndStop();NativeFaultFp();RegistryChurn();RegistryContracts();}
        if(!observationControl) FaultAfterCallbackFp();
    }
    const auto& stats=lifetime.Statistics();
    std::printf("registry events=%llu completed=%llu aborted=%llu retired=%llu lookup_visits=%llu hash_probes=%llu refused=%llu unknown=%llu record_bytes=%zu registry_bytes=%zu\n",
        stats.entries,stats.completions,stats.aborts,stats.retirements,stats.lookups,stats.probes,stats.refused,stats.unknown,sizeof(lf::Record),sizeof(lf::Registry));
    std::printf("lifetime checks=%u failures=%u\n",lifetimeChecks,lifetimeFailures);
    return lifetimeFailures?1:0;
}
