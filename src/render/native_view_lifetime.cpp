#include "native_view_lifetime.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>
#include <new>
#include <limits>
#include <cassert>

namespace kntwr_native_view {
namespace {
using U=std::uint32_t;
constexpr U kClosed=0x80000000u,kReaders=0x7fffffffu;
constexpr ULONGLONG kDrainMilliseconds=15000;
enum State:LONG { Unknown,Live,Empty,Closing,Retired,Ended };
struct Allocation { Allocation* next; std::uint64_t bytes; };
SRWLOCK registry=SRWLOCK_INIT;
Allocation* allocations=nullptr;
Record* systems=nullptr;
volatile LONG enabled=0;
__declspec(align(8)) volatile LONG64 storage_bytes=0;
std::uint64_t next_generation=0;
Failure failure=nullptr;
thread_local Lease* thread_leases=nullptr;
LONG Load(const volatile LONG* p) noexcept {
    return _InterlockedCompareExchange(const_cast<volatile LONG*>(p),0,0);
}
void AddStorage(LONG64 value) noexcept {
    LONG64 before=_InterlockedCompareExchange64(&storage_bytes,0,0);
    for(;;) {
        const LONG64 prior=_InterlockedCompareExchange64(&storage_bytes,before+value,before);
        if(prior==before) return;
        before=prior;
    }
}
[[noreturn]] void Fail(U detail) noexcept {
    if(failure) failure(detail);
    RaiseFailFastException(nullptr,nullptr,0);
    TerminateProcess(GetCurrentProcess(),detail);
    __assume(0);
}
std::uint64_t GenerationLocked() noexcept {
    if(next_generation==(std::numeric_limits<std::uint64_t>::max)()) {
        ReleaseSRWLockExclusive(&registry); Fail(0xD0D01101u);
    }
    return ++next_generation;
}
template<class T> T* AllocateLocked() noexcept {
    const SIZE_T requested=sizeof(Allocation)+sizeof(T);
    auto* block=static_cast<Allocation*>(HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,requested));
    if(!block) return nullptr;
    block->next=allocations;block->bytes=requested;allocations=block;
    AddStorage(static_cast<LONG64>(requested));
    const SIZE_T actual=HeapSize(GetProcessHeap(),0,block);
    if(actual==static_cast<SIZE_T>(-1)) {
        ReleaseSRWLockExclusive(&registry);Fail(0xD0D01102u);
    }
    block->bytes=actual;
    AddStorage(static_cast<LONG64>(actual)-static_cast<LONG64>(requested));
    return new(block+1) T{};
}
template<class T> bool FreeLocked(T* value) noexcept {
    auto* block=reinterpret_cast<Allocation*>(value)-1;
    Allocation** link=&allocations;
    while(*link && *link!=block) link=&(*link)->next;
    if(!*link) {ReleaseSRWLockExclusive(&registry);Fail(0xD0D01103u);}
    Allocation* next=block->next;const auto bytes=block->bytes;
    if(!HeapFree(GetProcessHeap(),0,block)) return false;
    *link=next;
    AddStorage(-static_cast<LONG64>(bytes));
    return true;
}
U Native(U base,U offset) noexcept {
    return *reinterpret_cast<const U*>(static_cast<std::uintptr_t>(base)+offset);
}
void NativeStore(U system,U outer) noexcept {
    *reinterpret_cast<volatile U*>(static_cast<std::uintptr_t>(system)+0x28200u)=outer;
}
Result StateResult(LONG state) noexcept {
    return state==Live ? Result::Live : state==Empty ? Result::Empty :
           state==Unknown ? Result::Unobserved : Result::Retired;
}
}

// System records are stable cached bindings. Observations of one native context
// incarnation share a gate; creating B never drains a getter executing on A.
struct Record {
    Record* next=nullptr;
    Record* parent=nullptr;
    Record* gate=nullptr;
    Record* contexts=nullptr;
    Record* current=nullptr;
    View view{};
    volatile LONG readers=static_cast<LONG>(kClosed);
    volatile LONG references=0;
    volatile LONG state=Live; // unused on aliases; admission belongs to gate
    U writer=0,writer_depth=0;
    LONG resume_state=Unknown;
    bool retiring=false,ended=false;
};

namespace {
Record* Gate(Record* observation) noexcept {
    Record* gate=observation->gate;
    // All state/readers/writer access goes through this checked leader. Only
    // references and the immutable view belong to an individual observation.
    assert(gate && gate->gate==gate);
    return gate;
}
Record* FindSystemLocked(U system,std::uint64_t incarnation=0) noexcept {
    for(Record* s=systems;s;s=s->next)
        if(s->view.system==system && (!incarnation || s->view.system_generation==incarnation)) return s;
    return nullptr;
}
Record* NewSystemLocked(U system,U model) noexcept {
    Record* s=AllocateLocked<Record>();
    if(!s) return nullptr;
    s->gate=s;
    s->view.system=system;s->view.model=model;
    s->view.system_generation=GenerationLocked();
    s->next=systems;systems=s;
    Record* gate=Gate(s);gate->state=Empty;gate->readers=0;
    return s;
}
Record* FindContextLocked(Record* s,U context) noexcept {
    if(s->current && s->current->view.context==context) return s->current;
    for(Record* c=s->contexts;c;c=c->next) if(c->view.context==context) return c;
    return nullptr;
}
bool Quiet(Record* r) noexcept {
    Record* gate=Gate(r);
    return !Load(&r->references) && !gate->writer && !(static_cast<U>(Load(&gate->readers))&kReaders);
}
bool ReclaimLocked(Record* s) noexcept {
    if(!s->ended || !Quiet(s)) return true;
    for(Record* c=s->contexts;c;c=c->next) if(!Quiet(c)) return true;
    // Newest-first observations place every alias before its leader, so even a
    // partial HeapFree failure cannot retain an alias whose gate was freed.
    Record** child=&s->contexts;
    while(*child) {
        Record* c=*child;Record* next=c->next;
        const bool current=s->current==c;
        if(!FreeLocked(c)) return false;
        if(current) s->current=nullptr;
        *child=next;
    }
    // The latest ended incarnation is death authority, not disposable cache.
    // Only a real new-system marker or full observer stop supersedes it.
    if(Load(&enabled) && FindSystemLocked(s->view.system)==s) return true;
    Record** link=&systems;
    while(*link && *link!=s) link=&(*link)->next;
    Record* next=s->next;
    if(!FreeLocked(s)) return false;
    *link=next;
    return true;
}
void Reference(Record* r) noexcept {_InterlockedIncrement(&r->references);}
void Unreference(Record* r) noexcept {
    if(Load(&r->references)<=0) {
        ReleaseSRWLockExclusive(&registry);
        Fail(0xD0D01104u);
    }
    _InterlockedDecrement(&r->references);
}
void Drain(Record* r) noexcept {
    r=Gate(r);
    const ULONGLONG deadline=GetTickCount64()+kDrainMilliseconds;
    while(static_cast<U>(Load(&r->readers))&kReaders) {
        if(GetTickCount64()>=deadline) Fail(0xD0D0110Au);
        Sleep(1);
    }
}
void ObserveLocked(U system,U model,U outer,U context,bool new_system,bool native_store) noexcept {
    Record* s=new_system ? nullptr : FindSystemLocked(system);
    if(!s) s=NewSystemLocked(system,model);
    if(!s) {ReleaseSRWLockExclusive(&registry);Fail(0xD0D01105u);}
    if(s->ended) {
        if(native_store) NativeStore(system,outer);
        return;
    }
    if(new_system) for(Record* old=s->next;old;) {
        Record* next=old->next;
        if(old->view.system==system) (void)ReclaimLocked(old);
        old=next;
    }
    if(outer && model && s->view.model && s->view.model!=model) {
        ReleaseSRWLockExclusive(&registry);Fail(0xD0D0110Du);
    }
    Record* lead=nullptr;
    if(context && !s->retiring) {
        Record* latest=FindContextLocked(s,context);
        if(latest) {
            Record* gate=Gate(latest);
            const LONG state=Load(&gate->state);
            if(state==Live || state==Closing) lead=gate;
        }
    }
    Record* c=AllocateLocked<Record>();
    if(!c) {ReleaseSRWLockExclusive(&registry);Fail(0xD0D01106u);}
    c->parent=s;
    c->view={system,model,outer,context,s->view.system_generation,GenerationLocked()};
    c->gate=lead ? lead : c;
    if(!lead) {
        Record* gate=Gate(c);
        gate->state=s->retiring ? Retired : (context ? Live : Empty);
        gate->readers=s->retiring ? static_cast<LONG>(kClosed) : 0;
    }
    c->next=s->contexts;s->contexts=c;
    // No old-context reader is invalidated by the source slot replacement.
    if(native_store) NativeStore(system,outer);
    // The constructor's early empty store precedes model construction; a
    // completed authoritative birth fills that missing association.
    if(outer && model && !s->view.model) s->view.model=model;
    s->current=c;
}
}

bool Start(Failure on_failure) noexcept {
    if(!on_failure) return false;
    AcquireSRWLockExclusive(&registry);
    if(Load(&enabled) || systems || allocations) {ReleaseSRWLockExclusive(&registry);return false;}
    failure=on_failure;_InterlockedExchange(&enabled,1);
    ReleaseSRWLockExclusive(&registry);return true;
}
bool Active() noexcept {return Load(&enabled)!=0;}
std::uint64_t StorageBytes() noexcept {
    return static_cast<std::uint64_t>(_InterlockedCompareExchange64(&storage_bytes,0,0));
}
bool CanStop() noexcept {
    AcquireSRWLockShared(&registry);
    bool quiet=true;
    for(Record* s=systems;s;s=s->next) {
        if(!Quiet(s)) quiet=false;
        for(Record* c=s->contexts;c;c=c->next) if(!Quiet(c)) quiet=false;
    }
    ReleaseSRWLockShared(&registry);return quiet;
}
bool Stop() noexcept {
    AcquireSRWLockExclusive(&registry);
    for(Record* s=systems;s;s=s->next) {
        if(!Quiet(s)) {ReleaseSRWLockExclusive(&registry);return false;}
        for(Record* c=s->contexts;c;c=c->next)
            if(!Quiet(c)) {ReleaseSRWLockExclusive(&registry);return false;}
    }
    _InterlockedExchange(&enabled,0);
    bool released=true;
    for(Record* s=systems;s;) {
        Record* next=s->next;s->ended=s->retiring=true;Gate(s)->state=Ended;
        if(!ReclaimLocked(s)) released=false;
        s=next;
    }
    ReleaseSRWLockExclusive(&registry);return released;
}

Result Binding::BindModel(U model) noexcept {
    Reset();if(!model) return Result::Unobserved;
    AcquireSRWLockExclusive(&registry);
    Record* found=nullptr;
    if(Load(&enabled)) {
        for(Record* s=systems;s;s=s->next)
            if(s->view.model==model && !s->ended && !s->retiring) {found=s;break;}
        // Cold association only: the observed common SYSTEM destructor closes
        // this same registry before its body/free. Unknown systems are not read.
        if(!found) for(Record* s=systems;s;s=s->next) {
            if(s->view.model || s->ended || s->retiring || !s->current ||
               Load(&Gate(s)->state)!=Empty || Load(&Gate(s->current)->state)!=Empty ||
               FindSystemLocked(s->view.system)!=s) continue;
            if(Native(s->view.system,8)!=model) continue;
            const U outer=s->current->view.outer;
            ObserveLocked(s->view.system,model,outer,0,false,false);
            if(!s->view.model) s->view.model=model;
            found=s;break;
        }
    }
    if(!found) {ReleaseSRWLockExclusive(&registry);return Result::Unobserved;}
    Reference(found);record_=found;system_generation_=found->view.system_generation;
    Result result=found->current ? StateResult(Load(&Gate(found->current)->state)) : Result::Empty;
    ReleaseSRWLockExclusive(&registry);return result;
}
void Binding::Reset() noexcept {
    AcquireSRWLockExclusive(&registry);
    Record* s=record_;record_=nullptr;system_generation_=0;
    if(s) {Unreference(s);(void)ReclaimLocked(s);}
    ReleaseSRWLockExclusive(&registry);
}
Result Binding::Acquire(U expected_context,Lease& lease) const noexcept {
    lease.Release();AcquireSRWLockShared(&registry);
    Record* s=record_;
    if(!s || !Load(&enabled)) {ReleaseSRWLockShared(&registry);return Result::Unobserved;}
    Record* owner=s;
    Record* c=expected_context ? FindContextLocked(s,expected_context) : s->current;
    if(expected_context) {
        // The newest observed incarnation owns this address. A selected-system
        // tombstone or closed admission cannot hide its foreign replacement.
        for(Record* other=systems;other;other=other->next) {
            if(other==s) continue;
            Record* candidate=FindContextLocked(other,expected_context);
            if(candidate && (!c || candidate->view.generation>c->view.generation)) {
                c=candidate;owner=other;
            }
        }
        if(c && owner!=s) {
            const Result result=(!owner->retiring && !owner->ended && Load(&Gate(c)->state)==Live) ?
                Result::Foreign : Result::Retired;
            ReleaseSRWLockShared(&registry);return result;
        }
    }
    Record* system_gate=Gate(s);
    if(s->ended || s->retiring || s->view.system_generation!=system_generation_ ||
       (static_cast<U>(Load(&system_gate->readers))&kClosed)) {
        ReleaseSRWLockShared(&registry);return Result::Retired;
    }
    if(!c) {ReleaseSRWLockShared(&registry);return Result::Unobserved;}
    Record* gate=Gate(c);
    const Result result=StateResult(Load(&gate->state));
    if((result!=Result::Live && result!=Result::Empty) ||
       (static_cast<U>(Load(&gate->readers))&kClosed)) {
        ReleaseSRWLockShared(&registry);return result==Result::Unobserved ? result : Result::Retired;
    }
    if((static_cast<U>(Load(&gate->readers))&kReaders)==kReaders ||
       (static_cast<U>(Load(&system_gate->readers))&kReaders)==kReaders) {
        ReleaseSRWLockShared(&registry);Fail(0xD0D01107u);
    }
    Reference(c);_InterlockedIncrement(&gate->readers);_InterlockedIncrement(&system_gate->readers);
    lease.record_=c;lease.view_=&c->view;lease.owner_=GetCurrentThreadId();
    lease.previous_=nullptr;lease.next_=thread_leases;
    if(thread_leases) thread_leases->previous_=&lease;
    thread_leases=&lease;
    ReleaseSRWLockShared(&registry);return result;
}
void Lease::Release() noexcept {
    if(!record_) return;
    if(owner_!=GetCurrentThreadId()) Fail(0xD0D01108u);
    if(previous_) previous_->next_=next_;else thread_leases=next_;
    if(next_) next_->previous_=previous_;
    Record* c=record_;Record* s=c->parent;
    record_=nullptr;previous_=next_=nullptr;owner_=0;view_=nullptr;
    _InterlockedDecrement(&Gate(c)->readers);_InterlockedDecrement(&Gate(s)->readers);Unreference(c);
}

bool Mutation::Begin(U system,U context,bool retire) noexcept {
    Finish();if(!system || !Active()) return false;
    const U self=GetCurrentThreadId();
    const ULONGLONG deadline=GetTickCount64()+kDrainMilliseconds;
    AcquireSRWLockExclusive(&registry);
    Record* s=FindSystemLocked(system);
    if(!Load(&enabled) || !s) {ReleaseSRWLockExclusive(&registry);return false;}
    Record* r=context ? FindContextLocked(s,context) : s;
    if(!r) {ReleaseSRWLockExclusive(&registry);return false;}
    r=Gate(r);
    for(Lease* held=thread_leases;held;held=held->next_) {
        if(Gate(held->record_)==r || (!context && held->record_->parent==s)) {
            ReleaseSRWLockExclusive(&registry);Fail(0xD0D01109u);
        }
    }
    // Pin both identities before yielding. A retry may validate these records,
    // but can never redirect this outstanding operation to an address reuse.
    Reference(s);if(r!=s) Reference(r);
    const bool retired_system=!context && s->retiring;
    const bool retired_context=context && Load(&r->state)==Retired;
    bool waited=false;
    for(;;) {
        Record* latest=context && waited ? FindContextLocked(s,context) : nullptr;
        if(waited && (!Load(&enabled) || s->ended || FindSystemLocked(system)!=s ||
           (context && (!latest || Gate(latest)!=r ||
                        (!retired_context && Load(&r->state)==Retired && r->writer!=self))) ||
           (!context && !retired_system && s->retiring && r->writer!=self))) {
            if(r!=s) Unreference(r);
            Unreference(s);(void)ReclaimLocked(s);
            ReleaseSRWLockExclusive(&registry);Fail(0xD0D0110Cu);
        }
        if(!r->writer || r->writer==self) {
            const bool first=!r->writer;
            if(r!=s) Unreference(s); // the child reference now retains its parent
            r->writer=self;++r->writer_depth;
            record_=r;view_=r->parent ? r->view : (s->current ? s->current->view : s->view);
            owner_=self;covers_context_=!context || r->view.context==context;
            reopen_=first && !retire && (Load(&r->state)==Live || Load(&r->state)==Empty);
            if(first) r->resume_state=Load(&r->state);
            _InterlockedOr(&r->readers,static_cast<LONG>(kClosed));
            if(retire) _InterlockedExchange(&r->state,Retired);
            else if(first && reopen_) _InterlockedExchange(&r->state,Closing);
            ReleaseSRWLockExclusive(&registry);
            Drain(r);return true;
        }
        ReleaseSRWLockExclusive(&registry);
        if(GetTickCount64()>=deadline) Fail(0xD0D0110Au);
        Sleep(1);
        waited=true;
        AcquireSRWLockExclusive(&registry);
    }
}
void Mutation::Finish() noexcept {
    if(!record_) return;
    AcquireSRWLockExclusive(&registry);Record* r=Gate(record_);
    if(r->writer!=owner_ || !r->writer_depth || owner_!=GetCurrentThreadId()) {
        ReleaseSRWLockExclusive(&registry);Fail(0xD0D0110Bu);
    }
    --r->writer_depth;
    if(!r->writer_depth) {
        if(reopen_ && Load(&r->state)==Closing) _InterlockedExchange(&r->state,r->resume_state);
        Record* s=r->parent ? r->parent : r;
        const LONG state=Load(&r->state);
        if(!s->retiring && !s->ended && (state==Live || state==Empty)) _InterlockedAnd(&r->readers,static_cast<LONG>(kReaders));
        r->writer=0;
    }
    Record* s=r->parent ? r->parent : r;
    Unreference(r);record_=nullptr;view_={};owner_=0;covers_context_=reopen_=false;
    (void)ReclaimLocked(s);
    ReleaseSRWLockExclusive(&registry);
}

void StoreEmptySystem(U system) noexcept {
    if(!Active()) {NativeStore(system,0);return;}
    const U model=Native(system,8); // source constructor owns this new system
    AcquireSRWLockExclusive(&registry);
    if(!Load(&enabled)) {ReleaseSRWLockExclusive(&registry);NativeStore(system,0);return;}
    ObserveLocked(system,model,0,0,true,true);
    ReleaseSRWLockExclusive(&registry);
}
void StoreDisplay(U system,U outer) noexcept {
    if(!Active()) {NativeStore(system,outer);return;}
    const U context=outer ? Native(outer,0x70) : 0;
    const U model=outer ? Native(outer,0x1C) : Native(system,8);
    AcquireSRWLockExclusive(&registry);
    if(!Load(&enabled)) {ReleaseSRWLockExclusive(&registry);NativeStore(system,outer);return;}
    ObserveLocked(system,model,outer,context,false,true);
    ReleaseSRWLockExclusive(&registry);
}
void AdoptLive(U system,U model,U outer,U context) noexcept {
    AcquireSRWLockExclusive(&registry);
    if(Load(&enabled)) {
        Record* s=FindSystemLocked(system);
        if(s && (s->retiring || s->ended)) {ReleaseSRWLockExclusive(&registry);return;}
        // Common destruction coverage protects this scalar alias read. Absence
        // of recorded death does not establish pre-observation SYSTEM liveness.
        if(Native(system,0x28200)==outer &&
           (!s || !s->current || s->current->view.outer!=outer || s->current->view.context!=context))
            ObserveLocked(system,model,outer,context,false,false);
    }
    ReleaseSRWLockExclusive(&registry);
}
std::uint64_t RetireSystem(U system) noexcept {
    if(!system) return 0;
    AcquireSRWLockExclusive(&registry);
    if(!Load(&enabled)) {ReleaseSRWLockExclusive(&registry);return 0;}
    if(!FindSystemLocked(system)) {
        Record* dead=NewSystemLocked(system,0);
        if(!dead) {ReleaseSRWLockExclusive(&registry);Fail(0xD0D01105u);}
        dead->retiring=true;
        Record* gate=Gate(dead);gate->state=Retired;gate->readers=static_cast<LONG>(kClosed);
        const auto incarnation=dead->view.system_generation;
        ReleaseSRWLockExclusive(&registry);return incarnation;
    }
    ReleaseSRWLockExclusive(&registry);
    Mutation mutation;if(!mutation.Begin(system,0,true)) return 0;
    const auto incarnation=mutation.Get().system_generation;
    AcquireSRWLockExclusive(&registry);
    Record* s=FindSystemLocked(system,incarnation);
    if(s) s->retiring=true;
    ReleaseSRWLockExclusive(&registry);
    return incarnation;
}
void EndSystem(U system,std::uint64_t incarnation) noexcept {
    if(!incarnation) return;
    AcquireSRWLockExclusive(&registry);
    Record* s=FindSystemLocked(system,incarnation);
    if(s) {
        s->ended=s->retiring=true;
        Record* gate=Gate(s);_InterlockedExchange(&gate->state,Ended);
        _InterlockedOr(&gate->readers,static_cast<LONG>(kClosed));(void)ReclaimLocked(s);
    }
    ReleaseSRWLockExclusive(&registry);
}
}
