// Runs inside the private stock image oracle, through the installed entry
// patches. Only game inputs and test observation boundaries are changed.
namespace compact_test {
using Totals=std::array<U,erase::CompactWords>;
Totals Snapshot() {
    Totals s{};
    erase::SnapshotCompact(s.data());
    Check(s[erase::CompactVersion]==1 && !s[erase::Reserved],"compact snapshot layout");
    return s;
}
constexpr U Both=erase::EnableErase|erase::EnableCompact, Head=0x14a2f90;
void Start(U mask) {
    Check(!erase::Install(At(0x400000),extent,mask) &&
          ReadStatus()[erase::Installed]==!!(mask&erase::EnableErase) &&
          Snapshot()[erase::CompactInstalled]==!!(mask&erase::EnableCompact),"independent hook ownership");
}
void Stop() {
    Check(!erase::Remove() && !Snapshot()[erase::CompactInstalled] && Restored() &&
          !std::memcmp(original,reinterpret_cast<void*>(stock),0x124b2c7-0x124b1e0),"all entry and interior gates restored");
}
void Manager() {
    PrepareManager();
    _mm_setcsr(0x1f80); SetLastError(0x12345678);
    Invoke(Addr(&ManagerInvocation),Owner());
    Check(esp0==esp1 && ebxOut==0x11111111 && esiOut==0x22222222 && ediOut==0x33333333 &&
          ebpOut==0x44444444 && GetLastError()==0x12345678 && _mm_getcsr()==0x1f80 &&
          Word(Owner(),0x54)==31 && !Word(w.item[Max].backend,0x14),"native finalizer, registers, FP, error");
}
void Batch(U mask,U deaths,bool birth,bool different=false,U first=3) {
    Setup(Max,None);
    if (birth) Born();
    for (U i=0;i<deaths;++i) Word(w.slots[first+i],0x70)=Now;
    U custom[5];
    if (different) {
        std::memcpy(custom,reinterpret_cast<void*>(Word(w.slots[first+2],0x14)),sizeof custom);
        Word(w.slots[first+2],0x14)=Addr(custom);
    }
    const auto before=Snapshot();
    Manager();
    const auto after=Snapshot();
    Check(Count()==Max-deaths && w.slots[Max]==Canary && w.slots[Max+1]==Canary,"native dense extent");
    for (U i=0;i<Max;++i)
        Check(w.slots[i]==w.item[i<first?i:std::min(Max-1,i+deaths)].child,"all live and stale words");
    if (mask&erase::EnableCompact) {
        const bool opens=birth && deaths>=2 && Max-first-2>=1024;
        const U logical=opens ? (different ? 1 : deaths-1) : 0;
        uint64_t bypass=0;
        for (U i=1;i<=logical;++i) bypass+=Max-first-i-1;
        const auto words=[](const Totals& s,U lo){return (uint64_t(s[lo+1])<<32)|s[lo];};
        Check(after[erase::Scopes]==before[erase::Scopes]+1 &&
              after[erase::UnknownOwners]==before[erase::UnknownOwners]+!birth &&
              after[erase::CompactUses]==before[erase::CompactUses]+opens &&
              after[erase::Normalizations]==before[erase::Normalizations]+opens &&
              after[erase::LogicalErases]==before[erase::LogicalErases]+logical &&
              words(after,erase::BypassedWordsLo)-words(before,erase::BypassedWordsLo)==bypass &&
              words(after,erase::MaterializedWordsLo)-words(before,erase::MaterializedWordsLo)==(opens?Max-first-2:0),
              "actual per-scope count, suffix words and materialized stores");
    }
    Cleanup();
    if (birth) DestroyOwner();
}
void FailedBirth() {
    Setup(Max,None);
    const OwnerState prior=w.state;
    auto* page=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
    Check(page!=nullptr,"faulting constructor input");
    U caught=0;
    __try {
        using Ctor=U (__thiscall*)(U,U,U,U,U,U);
        reinterpret_cast<Ctor>(At(0x11dc2a0))(Owner(),Addr(page),Addr(page),Addr(page),Addr(page),Addr(page));
    } __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        ++caught;
    }
    w.state=prior;
    VirtualFree(page,0,MEM_RELEASE);
    Word(w.slots[3],0x70)=Word(w.slots[4],0x70)=Now;
    const auto before=Snapshot();
    Manager();
    Check(caught && Snapshot()[erase::UnknownOwners]==before[erase::UnknownOwners]+1 && Count()==Max-2,
          "escaping constructor never confers birth");
    Cleanup();
}

enum Transfer : U { Continue, Escape, Draw, OtherDraw, Busy, Opaque, AppendOne, Grow };
B savedEntry;
Transfer transfer;
U names[4],sentinel,seen,escaped,notifications,side,oldBacking,producer;
constexpr U calls[]={0x1246419,0x1231b56,0x11ff3d0,0x121bbcb,0x121bae0};
U Expected(U i,U removed=2) { return w.item[i<3 ? i : std::min(i+removed,Max-1)].child; }
void Dense(U removed=2) {
    for (U i=0;i<Max;++i) Check(w.slots[i]==Expected(i,removed),"full dense raw sequence and stale tail");
}
void Api(U shifted=2) {
    const U view=Owner()+4;
    Check(reinterpret_cast<U(__thiscall*)(U)>(Slot(view,4))(view)==Max-2,"real count view");
    for (U i:{0u,2u,3u,4u,5u,Max/2,Max-3})
        Check(reinterpret_cast<U(__thiscall*)(U,U)>(Slot(view,8))(view,i)==Expected(i,shifted),"real index and QI");
}
void __fastcall Notice(U,U,U view,U child) {
    Check(view==Owner()+4 && (child==w.item[4].child || child==w.item[5].child) && !notifications,
          "listener called at first notification after registration");
    notifications=child==w.item[4].child ? 2 : 3;
    // Stock rechecks the registry end after the callback; unregister only in Cleanup.
    Dense(notifications);
    Append(w.spare);
}
U table[]={0,0,0,Addr(&Notice)},listenerObject=Addr(table),recipients=Addr(&listenerObject);
// Exercise the actual five CALL instructions; only their enclosing producer's
// continuation is shortened to RET, after the native helper has consumed its argument.
__declspec(naked) void __cdecl Producer(U,U) {
    __asm mov ecx,[esp+4]
    __asm push dword ptr [esp+8]
    __asm jmp dword ptr [producer]
}
void Produce(U index,U child) {
    producer=At(calls[index]);
    const B byte=*reinterpret_cast<B*>(producer+5);
    ChangeByte(producer+5,0xc3);
    Producer(Owner()+0x20,Addr(&child));
    ChangeByte(producer+5,byte);
}
int Filter(EXCEPTION_POINTERS* e) {
    auto* r=e->ExceptionRecord;
    if (transfer==Grow && r->ExceptionCode==EXCEPTION_BREAKPOINT && Addr(r->ExceptionAddress)==At(UpdateSite)) {
        const auto& c=*e->ContextRecord;
        Check(c.Ebx==oldBacking+12 && c.Ebp==oldBacking+16 && Word(c.Esp,0x10)==w.item[4].child,
              "absolute native dense cursors and saved receiver after growth");
        ChangeByte(At(UpdateSite),savedEntry);
        return EXCEPTION_EXECUTE_HANDLER;
    }
    if (r->ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION || r->NumberParameters<2 || r->ExceptionInformation[1]!=At(Head))
        return EXCEPTION_CONTINUE_SEARCH;
    const DWORD error=GetLastError();
    Check(!seen++ && Addr(r->ExceptionAddress)==At(0x4f5619) && !Word(names[0],0xc) &&
          Word(names[0],0x14)==1 && Global(Head)==sentinel,"native singleton XCHG before publication");
    Api();
    if (transfer==Draw || transfer==OtherDraw) {
        if (transfer==Draw) ForeignDraw(nullptr);
        else {
            HANDLE thread=CreateThread(nullptr,0,ForeignDraw,nullptr,0,nullptr);
            Check(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0,"foreign draw drains");
            CloseHandle(thread);
        }
        Dense();
    }
    if (transfer==Busy && side) {
        Check(erase::Remove()==ERROR_BUSY && Snapshot()[erase::BusyStops]==1 && Snapshot()[erase::CompactInstalled] &&
              erase::Install(At(0x400000),extent,Both)!=0,"stop closes admission but keeps all live gates");
        Api();
    }
    if (transfer==Opaque) { Global(0x1832e94)=Addr(&recipients); Global(0x1832e90)=1; }
    if (transfer==AppendOne || transfer==Grow) {
        Produce(0,w.spare);
        Check(Count()==Max-1 && w.slots[Max-2]==w.spare && w.slots[3]==Expected(3),"producer normalized before append");
        if (transfer==Grow) {
            for (U i=1;i<5;++i) Produce(i,w.item[Max+2+i].child);
            w.slots=reinterpret_cast<U*>(Word(Owner(),0x2c));
            Check(Addr(w.slots)!=oldBacking && Count()==Max+3 && Word(Owner(),0x24)==2*Max,"real native growth");
            for (U i=0;i<Max-2;++i) Check(w.slots[i]==Expected(i),"growth copies only the dense prefix");
            for (U i=0;i<5;++i) Check(w.slots[Max-2+i]==w.item[Max+2+i].child,"native append order");
            // Trap before the stock loop can dereference its freed old cursor.
            savedEntry=*reinterpret_cast<B*>(At(UpdateSite));
            ChangeByte(At(UpdateSite),0xcc);
        }
    }
    SetLastError(error);
    return transfer==Escape ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_EXECUTION;
}
void GuardedManager() {
    __try { Invoke(Addr(&ManagerInvocation),Owner()); }
    __except(Filter(GetExceptionInformation())) {
        ++escaped;
        if (transfer!=Grow) { Dense(); Api(); }
    }
}
struct Outcome {
    U count, head, tail, refs, queued, link, escaped, notifications, error, mxcsr;
    U eax, ecx, edx, flags, secondary, final;
} baseline;
void OpenNames() {
    Global(0x18427b8)=Addr(GetProcessHeap());
    Global(0x146d88c)=Global(0x183b9d8)=0x80000000u;
    reinterpret_cast<Method>(At(0x4f0330))(At(0x183b9c8),At(0x1427270));
    sentinel=reinterpret_cast<U(__cdecl*)()>(At(0x4f5360))();
    Global(Head)=Global(Head+4)=sentinel;
    NativeNames(names);
}
void CloseNames() {
    reinterpret_cast<void(__thiscall*)(U)>(At(0x4f6000))(At(Head));
    reinterpret_cast<void(__cdecl*)()>(At(0x13055b0))();
}
void Interrupt() {
    seen=escaped=notifications=0;
    Start(side ? Both : 0);
    Setup(Max,None); Born(); PrepareManager();
    OpenNames();
    Word(w.slots[3],0x70)=Word(w.slots[4],0x70)=Now;
    if (transfer==Opaque) Word(w.slots[5],0x70)=Now;
    if (transfer>=Opaque) w.spare=Make(false);
    if (transfer==Grow) {
        for (U i=0;i<4;++i) Make(false);
        oldBacking=Alloc(Max*4);
        std::memcpy(reinterpret_cast<void*>(oldBacking),w.slots,Max*4);
        w.slots=reinterpret_cast<U*>(oldBacking);
        Word(Owner(),0x2c)=oldBacking; Word(Owner(),0x24)=Max;
    }
    DWORD old;
    Check(VirtualProtect(reinterpret_cast<void*>(At(Head)),4,PAGE_READWRITE|PAGE_GUARD,&old)!=0,"arm singleton XCHG");
    _mm_setcsr(0x1f80); SetLastError(0x12345678);
    GuardedManager();
    const DWORD error=GetLastError(); const U mxcsr=_mm_getcsr();
    Check(seen==1 && escaped==(transfer==Escape || transfer==Grow) && !!notifications==(transfer==Opaque),"exact native transfer");
    if (transfer<Opaque) Dense();
    else if (transfer!=Grow) Check(w.slots[Count()-1]==w.spare,"raw listener or producer append retained");
    Check(Global(Head)==(transfer==Escape ? sentinel : transfer==Opaque ? names[1] : names[0]) && Global(Head+4)==sentinel &&
          !Word(names[0],0xc) && Word(names[0],0x14)==1 && Word(names[0],8)==(transfer==Escape ? 0 : sentinel),
          "unpublished descriptor not repaired; completed descriptor linked once");
    if (transfer==Opaque) Check(Word(names[1],8)==names[0],"singleton queue order");
    if (!escaped) Check(esp0==esp1 && ebxOut==0x11111111 && esiOut==0x22222222 && ediOut==0x33333333 &&
                         ebpOut==0x44444444,"continued native nonvolatiles and stack");
    Outcome out={Count(),Global(Head)==names[0],Global(Head+4)==sentinel,Word(names[0],0xc),Word(names[0],0x14),
        Word(names[0],8)==sentinel,escaped,notifications,error,mxcsr,escaped?0:eaxOut,escaped?0:ecxOut,escaped?0:edxOut,
        escaped?0:flagsOut&0xcd5,Word(w.item[Max].backend,0x14),Word(Owner(),0x54)};
    if (!side) baseline=out;
    else {
        Check(!std::memcmp(&baseline,&out,sizeof out),"stock and installed transfer state");
        const Totals t=Snapshot();
        Check(t[erase::CompactUses]==1 && t[erase::Normalizations]==1 && t[erase::LogicalErases]==(notifications==3?2u:1u),
              "real scope opened and drained once");
    }
    Stop();
    Cleanup();
    if (transfer==Grow) reinterpret_cast<void(__cdecl*)(U)>(At(0xff7ef0))(Addr(w.slots));
    DestroyOwner();
    CloseNames();
}
constexpr DWORD AllocationFailure=0xe0414444;
LPVOID WINAPI RejectGrowth(HANDLE,DWORD,SIZE_T) {
    RaiseException(AllocationFailure,0,0,nullptr);
    return nullptr;
}
void AllocationUnwind() {
    Setup(4,None); Born();
    w.spare=Make(false);
    Word(Owner(),0x24)=4;
    const B byte=*reinterpret_cast<B*>(At(calls[1]+5));
    const U heap=Global(0x13071a4);
    Global(0x13071a4)=Addr(&RejectGrowth);
    U caught=0;
    __try { Produce(1,w.spare); }
    __except(GetExceptionCode()==AllocationFailure ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { ++caught; }
    ChangeByte(At(calls[1]+5),byte);
    Global(0x13071a4)=heap;
    Check(caught && Count()==4 && Word(Owner(),0x2c)==Addr(w.storage),"growth allocation exception escapes before publication");
    for (U i=0;i<4;++i) Check(w.slots[i]==w.item[i].child,"allocation failure retains original storage");
    Call(w.spare,0x20,1);
    Cleanup(); DestroyOwner();
}
void TailDeath() {
    Setup(Max,None); Born();
    Word(w.slots[3],0x70)=Word(w.slots[4],0x70)=Word(w.slots[Max-1],0x70)=Now;
    const auto before=Snapshot();
    Manager();
    const auto after=Snapshot();
    Check(Count()==Max-3 && after[erase::LogicalErases]==before[erase::LogicalErases]+2 &&
          after[erase::BypassedWordsLo]-before[erase::BypassedWordsLo]==Max-5 &&
          w.slots[Max]==Canary && w.slots[Max+1]==Canary,"zero-suffix erase while mapped");
    Dense(); // The removed last child remains in all three stale slots.
    Cleanup(); DestroyOwner();
}

enum class Access { AdvanceRead, AdvanceWrite, RetireRead, RetireWrite, Publish, Leave, Index };
Access access;
bool escaping;
U trap, hits, faults, caught;
B opcode;
void Protect(U address,DWORD protection) {
    DWORD old;
    Check(VirtualProtect(reinterpret_cast<void*>(address),4,protection,&old)!=0,"protect private game word");
}
void Trap(U site) {
    trap=At(site);
    opcode=*reinterpret_cast<B*>(trap);
    ChangeByte(trap,0xcc);
}
void Queue(bool third) {
    Check(Global(Head)==names[third] && Global(Head+4)==sentinel && Word(names[0],8)==sentinel &&
          !Word(names[0],0xc) && Word(names[0],0x14)==1 && Word(names[1],8)==(third ? names[0] : 0) &&
          Word(names[1],0xc)==!third && Word(names[1],0x14)==U(third) &&
          Word(names[2],0xc)==1 && !Word(names[2],0x14) && Word(names[3],0xc)==1 && !Word(names[3],0x14),
          "native queue, links and exact release counts");
}
int CopyFault(EXCEPTION_POINTERS* e) {
    const auto& r=*e->ExceptionRecord;
    if (r.ExceptionCode!=EXCEPTION_ACCESS_VIOLATION && r.ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    const DWORD error=GetLastError();
    Check(r.NumberParameters>=2,"fault address available");
    const U address=r.ExceptionInformation[1];
    if (access==Access::AdvanceRead && address==Addr(w.slots+131)) {
        // The last validation read of the 128-word run arms its first copy read.
        Protect(Addr(w.slots+4),PAGE_READWRITE|PAGE_GUARD);
        SetLastError(error);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    const bool publish=access==Access::Publish;
    const bool store=publish || access==Access::AdvanceWrite || access==Access::RetireWrite;
    const U index=access==Access::RetireWrite ? 131 : store ? 3 : 4;
    Check(!faults++ && r.ExceptionInformation[0]==U(store) &&
          address==(publish ? Owner()+0x28 : Addr(w.slots+index)),"fault at exact mapped word and direction");
    Protect(address,PAGE_READWRITE);
    const U shifted=publish ? 3 : 2;
    if (publish) {
        Queue(false);
        Check(!Word(w.item[5].backend,0x14),"third RESET completed before publication");
    }
    Api(shifted);
    if (!escaping || publish) {
        // A foreign reader must finish while this filter is still on the stack.
        HANDLE worker=CreateThread(nullptr,0,ForeignDraw,nullptr,0,nullptr);
        Check(worker && WaitForSingleObject(worker,1500)==WAIT_OBJECT_0,"SEH filter can wait for foreign draw");
        CloseHandle(worker);
        ForeignDraw(nullptr);
        Dense(shifted); Api(shifted);
    }
    SetLastError(error);
    return escaping ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_EXECUTION;
}
DWORD WINAPI FaultingDraw(void*) {
    __try { ForeignDraw(nullptr); }
    __except(CopyFault(GetExceptionInformation())) { ++caught; }
    return 0;
}
struct {
    U index, child;
    HANDLE paused, resume, worker;
} query;
int PauseIndex(EXCEPTION_POINTERS* e) {
    const auto& r=*e->ExceptionRecord;
    if (r.ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    Check(!faults++ && r.NumberParameters>=2 && !r.ExceptionInformation[0] &&
          r.ExceptionInformation[1]==Addr(w.slots+query.index+side),"index paused at stock or mapped source");
    Check(SetEvent(query.paused) && WaitForSingleObject(query.resume,5000)==WAIT_OBJECT_0,
          "owner erased while foreign index was in its stack filter");
    return EXCEPTION_CONTINUE_EXECUTION;
}
DWORD WINAPI FaultingIndex(void*) {
    const U view=Owner()+4;
    __try { query.child=reinterpret_cast<U(__thiscall*)(U,U)>(Slot(view,8))(view,query.index); }
    __except(PauseIndex(GetExceptionInformation())) { __assume(0); }
    return 0;
}
void IndexStep() {
    // Two further erases move the old last live index past the backing end
    // if the resumed read applies the new gap without checking the stale tail.
    if (hits==4) {
        Check(Count()==Max-2,"index starts after two deletions");
        Protect(Addr(w.slots+query.index+side),PAGE_READWRITE|PAGE_GUARD);
        query.worker=CreateThread(nullptr,0,FaultingIndex,nullptr,0,nullptr);
        Check(query.worker && WaitForSingleObject(query.paused,5000)==WAIT_OBJECT_0,"index reached guarded read");
    }
    if (hits==7) {
        Check(Count()==Max-4 && SetEvent(query.resume) && WaitForSingleObject(query.worker,5000)==WAIT_OBJECT_0,
              "index returned before the owner advanced past the fourth deletion");
        CloseHandle(query.worker);
    } else Trap(hits&1 ? UpdateSite : End);
}
int ArmCopy(EXCEPTION_POINTERS* e) {
    const auto& r=*e->ExceptionRecord;
    if (access==Access::RetireRead && escaping && r.ExceptionCode==STATUS_GUARD_PAGE_VIOLATION &&
        r.NumberParameters>=2 && r.ExceptionInformation[1]==At(0x142728c)) {
        // Interrupt Support after the candidate check. A failed nested drain
        // must be joined before the next iteration can replay a physical read.
        const DWORD error=GetLastError();
        Protect(Addr(w.slots+4),PAGE_READWRITE|PAGE_GUARD);
        FaultingDraw(nullptr);
        SetLastError(error);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (r.ExceptionCode!=EXCEPTION_BREAKPOINT || Addr(r.ExceptionAddress)!=trap)
        return access==Access::Leave ? EXCEPTION_CONTINUE_SEARCH : CopyFault(e);
    const DWORD error=GetLastError();
    ChangeByte(trap,opcode);
    e->ContextRecord->Eip=trap;
    ++hits;
    // Stop at original deletion boundaries and their following iterations.
    // No destructor or RESET has to be replaced or called by the fixture.
    if (access==Access::Index) IndexStep();
    else if (hits==1 || hits==3) Trap(UpdateSite);
    else if (hits==2) Trap(End);
    else if (hits==4 && access==Access::RetireWrite && escaping) Trap(Window);
    else {
        Check(Count()==Max-2 && w.slots[3]==w.item[side ? 4 : 5].child,"two native deletions, stock or mapped");
        Api();
        if (access==Access::Leave) {
            Protect(Addr(w.slots+4),PAGE_NOACCESS);
            return EXCEPTION_EXECUTE_HANDLER;
        }
        if (access==Access::Publish) Protect(Owner()+0x28,PAGE_READONLY);
        else if (access==Access::AdvanceRead) Protect(Addr(w.slots+131),PAGE_READWRITE|PAGE_GUARD);
        else if (access==Access::AdvanceWrite) Protect(Addr(w.slots+3),PAGE_READONLY);
        else if (access==Access::RetireRead && escaping) Protect(At(0x142728c),PAGE_READWRITE|PAGE_GUARD);
        else {
            if (access==Access::RetireRead) Protect(Addr(w.slots+4),PAGE_READWRITE|PAGE_GUARD);
            else Protect(Addr(w.slots+131),PAGE_READONLY);
            if (access==Access::RetireRead) FaultingDraw(nullptr);
            else {
                HANDLE worker=CreateThread(nullptr,0,FaultingDraw,nullptr,0,nullptr);
                Check(worker && WaitForSingleObject(worker,3000)==WAIT_OBJECT_0,"foreign retirement returns or unwinds");
                CloseHandle(worker);
            }
        }
    }
    SetLastError(error);
    return EXCEPTION_CONTINUE_EXECUTION;
}
void FaultManager() {
    __try { Invoke(Addr(&ManagerInvocation),Owner()); }
    __except(ArmCopy(GetExceptionInformation())) { ++caught; }
}
U IndexCase(U index,bool compact) {
    access=Access::Index; side=compact; hits=faults=caught=0;
    Start(compact ? Both : 0);
    Setup(Max,None); Born(); PrepareManager();
    for (U i=3;i<7;++i) Word(w.slots[i],0x70)=Now;
    query={index,0,CreateEventW(nullptr,FALSE,FALSE,nullptr),CreateEventW(nullptr,FALSE,FALSE,nullptr)};
    Check(query.paused && query.resume,"index handoff events");
    Trap(End);
    FaultManager();
    CloseHandle(query.paused); CloseHandle(query.resume);
    Check(hits==7 && faults==1 && !caught && Count()==Max-4,"one index continuation and four erases");
    if (compact) Check(Snapshot()[erase::LogicalErases]==3,"map stayed open through both intervening erases");
    const U id=Id(query.child);
    Dense(4);
    Cleanup(); DestroyOwner(); Stop();
    return id;
}
OwnerState publishedState;
void CheckPublication(bool compact,bool escape,U constructed74) {
    Queue(!escape);
    Check(Word(Owner(),0x2c)==Addr(w.slots) && w.state.name[3]==Max-2 &&
          w.state.secondary[0]==w.item[Max].child && w.state.secondary[1]==w.item[Max+1].child &&
          Word(w.item[Max].backend,0x14)==U(escape) && Word(w.item[Max+1].backend,0x14)==1,
          "stock primary releases and secondary continuation");
    Check(constructed74 && Word(Owner(),0x74)==constructed74,"owner retains its constructor pointer at +74");
    OwnerState state=w.state;
    state.owner[0x74/4]=state.owner[0x2c/4]=state.secondary[0]=state.secondary[1]=0; // identities checked above
    if (!compact) publishedState=state;
    else Check(!std::memcmp(&publishedState,&state,sizeof state),"stock owner state before fixture cleanup");
}
void CopyCase(Access where,bool escape,bool compact=true) {
    access=where; escaping=escape; hits=faults=caught=0; side=compact;
    const bool leave=where==Access::Leave;
    const bool publish=where==Access::Publish;
    const bool third=publish || (where==Access::RetireWrite && escape);
    Start(compact ? Both : 0);
    Setup(Max,None); Born(); PrepareManager();
    const U constructed74=Word(Owner(),0x74);
    if (publish) OpenNames();
    auto* pages=static_cast<U*>(VirtualAlloc(nullptr,(Max+1024)*4,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(pages!=nullptr,"page-aligned copy fixture");
    U* split=pages+1024-131;
    std::copy_n(w.slots,Max+2,split);
    w.slots=split; Word(Owner(),0x2c)=Addr(split);
    Word(w.slots[3],0x70)=Word(w.slots[4],0x70)=Now;
    if (third) Word(w.slots[5],0x70)=Now;
    Trap(End);
    _mm_setcsr(0x1f80); SetLastError(0x12345678);
    __try { FaultManager(); }
    __except(leave && GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION &&
             GetExceptionInformation()->ExceptionRecord->ExceptionInformation[1]==Addr(split+4) ?
             EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        ++caught;
        Protect(Addr(split+4),PAGE_READWRITE);
    }
    const auto t=Snapshot();
    Check(hits==(where==Access::RetireWrite && escape ? 5u : 4u) && caught==U(escape) &&
          faults==U(!leave) && split[Max]==Canary && split[Max+1]==Canary,"one transfer and intact guards");
    if (compact) Check(t[erase::Scopes]==1 && t[erase::CompactUses]==1 && !t[erase::NativeFallbacks] &&
          t[erase::LogicalErases]==1+U(publish && !escape) &&
          t[erase::BypassedWordsLo]==Max-5+(publish && !escape ? Max-6 : 0),
          "balanced primary scope and actual logical shifts");
    if (leave) {
        Check(t[erase::Failures]==1 && t[erase::CompactLastRefusal]==ERROR_PARTIAL_COPY &&
              !t[erase::Normalizations] && !t[erase::MaterializedWordsLo] && split[3]==w.item[4].child,
              "failed final copy reported, not silently repaired");
        // This fixture owns the now-inaccessible vector. Restore it only after
        // observing the incomplete prefix, before testing generation revocation.
        for (U i=0;i<Max;++i) split[i]=Expected(i);
        Manager();
        Check(Snapshot()[erase::UnknownOwners]==1,"failed owner needs a fresh constructor");
        Stop();
        Start(Both);
    } else {
        const U removed=third && !(publish && escape) ? 3 : 2;
        Check(Count()==Max-removed,"count committed only after successful store");
        if (publish) CheckPublication(compact,escape,constructed74);
        else Check(w.state.name[3]==Max+3-removed,"one release per deleted child");
        const U resumedStore=!escape && (where==Access::AdvanceWrite || where==Access::RetireWrite);
        if (compact) Check(t[erase::Normalizations]==1 && !t[erase::Failures] &&
                           t[erase::MaterializedWordsLo]==Max-5+resumedStore,
                           "actual physical writes include the completed interrupted store");
        Dense(third ? 3 : 2);
        if (escape && publish) {
            Api(3);
            Check(!Word(w.item[5].backend,0x14),"RESET completed but unpublished child was not destroyed");
            // Stock left a detached child and a duplicate tail. Give the
            // fixture back ownership of both only after observing that state.
            --Word(Owner(),0x28);
            Call(w.item[5].child,0x20,1);
        }
    }
    Cleanup(); DestroyOwner();
    if (publish) CloseNames();
    VirtualFree(pages,0,MEM_RELEASE);
    Stop();
}
void RunAll() {
    scenario="compact installation transaction";
    Global(0x14a08d0)=0x80000000u;
    std::memcpy(&Global(0x14a08c0),&Global(0x1318140),16);
    SetEnvironmentVariableW(TraceVariable,L"1");
    Check(erase::Install(At(0x400000),extent,Both)==ERROR_INVALID_DATA && Restored(),"trace cannot compete for hooks");
    SetEnvironmentVariableW(TraceVariable,nullptr);
    for (U site:{0x11dc2a0u,0x11b1f50u,0x121bae0u}) {
        const B old=*reinterpret_cast<B*>(At(site));
        ChangeByte(At(site),0xcc);
        Check(erase::Install(At(0x400000),extent,Both)==site && Restored() && *reinterpret_cast<B*>(At(site))==0xcc,
              "late foreign patch rolls back all earlier sites");
        ChangeByte(At(site),old);
    }
    scenario="compact mode matrix";
    for (U mask=0;mask<=Both;++mask) {
        Start(mask);
        const U prior=ReadStatus()[erase::Uses];
        Batch(mask,8,true);
        Check(ReadStatus()[erase::Uses]-prior==(mask==Both ? 1u : mask==erase::EnableErase ? 8u : 0u),"independent ordered-copy fallback");
        Stop();
    }
    Start(Both);
    Batch(Both,1,true); Batch(Both,2,true,false,Max-1025); Batch(Both,2,true,false,Max-1026);
    Batch(Both,128,true); Batch(Both,4,false); Batch(Both,8,true,true);
    Setup(Max,None); Born();
    Stop();
    Start(Both);
    Word(w.slots[3],0x70)=Word(w.slots[4],0x70)=Now;
    Manager();
    Check(Snapshot()[erase::UnknownOwners]==1 && !Snapshot()[erase::CompactUses] && Count()==Max-2,
          "a completed constructor from the stopped generation is never admitted");
    Cleanup(); DestroyOwner();
    FailedBirth();
    AllocationUnwind();
    Batch(Both,4,true);
    TailDeath();
    Stop();
    scenario="mapped backing and count SEH transfers";
    const char* cases[]={"Advance read","Advance store","Retire read","Retire store","count publication"};
    for (auto where:{Access::AdvanceRead,Access::AdvanceWrite,Access::RetireRead,Access::RetireWrite,Access::Publish})
        for (bool escape:{false,true}) {
            scenario=cases[U(where)];
            if (where==Access::Publish) CopyCase(where,escape,false);
            CopyCase(where,escape);
        }
    scenario="foreign index resumed after two more erases";
    for (U index:{Max/2,Max-4,Max-3}) {
        const U native=IndexCase(index,false);
        Check(native==std::min(index+5,Max) && IndexCase(index,true)==native,"stock live or stale child identity");
    }
    scenario="escaping last-chance write-back";
    CopyCase(Access::Leave,true);
    scenario="native queue continuation and escaping unwind";
    for (U c=Continue;c<=Grow;++c) for (side=0;side<2;++side) { transfer=Transfer(c); Interrupt(); }
}
} // namespace compact_test
