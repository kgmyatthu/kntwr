// Included by the sole patch owner, after the passive decoder and Hook.
namespace compact {
using trace::Read;
using trace::delta;
using trace::startResume;
using trace::drawingResume;
using trace::clearingResume;
using trace::retireResume;
using trace::ctorResume;
using trace::indexResume;
using trace::appendReturn;
using trace::eraseResume;
using trace::secondary;
using trace::finalizer;
enum Kind : U { Primary, Drawing, Clearing, Destroying, Constructor, Appending, Indexing, Listener };
struct Registers {
    U edi, esi, ebp, sp, ebx, edx, ecx, eax, flags, ret, arg;
};
static_assert(offsetof(Registers,arg)==40);
struct Walk {
    U owner, base, capacity, initial, cursor, end, gap, last, deaths, writes, paused;
    uint64_t bypassed;
    volatile bool candidate;
    bool unknown, retired;
};
struct Owner {
    U address, active;
    bool born, constructing;
    Walk* walk;
};
// An entry remains occupied through the last physical return, including an
// escaping unwind. Never recycle a slot with a live reader or constructor.
Owner owners[1024];
struct Scope {
    Owner* slot;
    Walk walk;
    Scope* prior;
    U kind, epoch;
    bool birth, tracked;
};
__declspec(thread) Scope* current;
SRWLOCK guard = SRWLOCK_INIT;
__declspec(thread) U depth;
void Lock() { if (!depth++) AcquireSRWLockExclusive(&guard); }
void Unlock() { if (!--depth) ReleaseSRWLockExclusive(&guard); }
volatile LONG accepting, enabled, busy, failures, refusal;
U epoch, active, opaque, unregistered;
volatile LONG maps;
U totals[CompactWords], published[2][CompactWords];
volatile LONG sequence;
void PublishTotals() {
    const U next = U(sequence)+1;
    memcpy(published[next&1],totals,sizeof totals);
    InterlockedExchange(&sequence,LONG(next));
}
void AddWords(U lo, uint64_t value) {
    value += (uint64_t(totals[lo+1])<<32) | totals[lo];
    totals[lo]=U(value); totals[lo+1]=U(value>>32);
}
void Fail(U error) {
    InterlockedIncrement(&failures);
    InterlockedExchange(&refusal,LONG(error));
}
void Start() {
    Lock();
    memset(owners,0,sizeof owners);
    memset(totals,0,sizeof totals);
    PublishTotals();
    busy=failures=refusal=0;
    ++epoch;
    enabled=1;
    InterlockedExchange(&accepting,1);
    Unlock();
}
bool Stop() {
    InterlockedExchange(&accepting,0);
    if (!enabled) return true;
    if (!depth && TryAcquireSRWLockExclusive(&guard)) {
        const bool drained = !active && !maps;
        ReleaseSRWLockExclusive(&guard);
        if (drained) return true;
    }
    InterlockedIncrement(&busy);
    return false;
}
void Store(U address,U value) { *reinterpret_cast<volatile U*>(address)=value; }

// Drop the metadata lock before *outer stack filters* run. A paused foreign
// reader pins the primary's stack walk through both continuation and unwind.
// First-chance vectored handlers run before this filter, not inside this protocol.
CONDITION_VARIABLE resumed=CONDITION_VARIABLE_INIT;
int Pause(Walk& w,volatile bool& paused) {
    if (!paused) {
        paused=true;
        ++w.paused;
        Unlock();
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
template<class F> bool Access(Walk& w,F operation) {
    volatile bool paused=false;
    __try {
        __try { operation(paused); }
        __except (Pause(w,paused)) { __assume(0); }
    } __finally {
        if (paused) {
            Lock();
            if (!--w.paused) WakeAllConditionVariable(&resumed);
        }
    }
    return paused;
}
void WaitForReaders(Walk& w) {
    while (w.paused) SleepConditionVariableSRW(&resumed,&guard,INFINITE,0);
}

// A continued read may now be behind another reader's frontier. Only retry
// idempotent copy progress, never a native callback or count publication.
void Copy(Walk& w,U limit) {
    while (w.gap && w.cursor<limit) {
        U writes=0;
        __try {
            Access(w,[&](const volatile bool& paused) {
                while (w.cursor<limit) {
                    const U to=w.cursor;
                    const U value=to<w.end-w.gap ? Read(to+w.gap) : w.last;
                    if (paused) return;
                    Store(to,value);
                    ++writes;
                    if (paused) return;
                    w.cursor=to+4;
                }
            });
        } __finally { w.writes+=writes; } // Access has reacquired the lock, even on unwind.
    }
}
void Retire(Walk& w) {
    w.candidate=false;
    if (!w.gap) return;
    Copy(w,w.end-4);
    if (!w.gap) return;
    w.gap=0;
    w.retired=true;
    InterlockedDecrement(&maps);
}
void Join(Walk& w) {
    Lock();
    __try {
        WaitForReaders(w);
        Retire(w);
    } __finally { Unlock(); }
}
Owner* Find(U o, bool create) {
    Owner* freeSlot=nullptr;
    for (auto& slot: owners) {
        if (slot.address==o) return &slot;
        if (!slot.address && !freeSlot) freeSlot=&slot;
    }
    if (!create || !freeSlot) return nullptr;
    freeSlot->address=o;
    return freeSlot;
}
U qiResume, deleteResume, listenerReturn;
__declspec(naked) void NativePrimary() {
    __asm push ecx
    __asm push ebx
    __asm push esi
    __asm mov esi,ecx
    __asm jmp dword ptr [startResume]
}
__declspec(naked) void NativeDraw() {
    __asm push ebx
    __asm push esi
    __asm mov esi,ecx
    __asm push edi
    __asm jmp dword ptr [drawingResume]
}
__declspec(naked) void NativeClear() {
    __asm push ecx
    __asm push ebx
    __asm push ebp
    __asm push esi
    __asm mov esi,ecx
    __asm jmp dword ptr [clearingResume]
}
__declspec(naked) void NativeDestroy() {
    __asm push esi
    __asm mov esi,ecx
    __asm mov ecx,[esi+64h]
    __asm jmp dword ptr [retireResume]
}
__declspec(naked) void NativeConstructor() {
    __asm mov eax,[esp+8]
    __asm push esi
    __asm jmp dword ptr [ctorResume]
}
__declspec(naked) void NativeIndex() {
    __asm mov ecx,[ecx+28h]
    __asm mov eax,[esp+4]
    __asm jmp dword ptr [indexResume]
}
__declspec(naked) void MappedIndex() {
    __asm push edi
    __asm mov edi,eax
    __asm jmp dword ptr [qiResume]
}
template<class T> U Address(T p) { return reinterpret_cast<U>(p); }
// Copy the original arguments beneath a real SEH frame. Native RET n pops
// precisely that copy; the unmodified caller frame survives both transfers.
__declspec(naked) void __cdecl Invoke(Registers*,U,U) {
    __asm {
        pushfd
        pushad
        mov eax,[esp+40]
        mov ecx,[eax+12]
        fxrstor [ecx]
        mov ecx,[esp+48]
        push dword ptr [esp+44]
        push eax
        mov edx,esp
        test ecx,ecx
        jz ready
    argument:
        push dword ptr [eax+36+ecx*4]
        dec ecx
        jnz argument
    ready:
        push dword ptr [eax+32]
        popfd
        mov edi,[eax]
        mov esi,[eax+4]
        mov ebp,[eax+8]
        mov ebx,[eax+16]
        mov ecx,[eax+24]
        mov eax,[eax+28]
        push dword ptr [edx+4]
        mov edx,[edx]
        mov edx,[edx+20]
        // CALL through the consumed temporary, without an extra argument.
        lea esp,[esp+4]
        call dword ptr [esp-4]
        pushfd
        pushad
        mov edi,[esp+36]
        mov eax,[edi+12]
        fxsave [eax]
        mov eax,[esp+20]
        mov [edi+20],eax
        mov eax,[esp+24]
        mov [edi+24],eax
        mov eax,[esp+28]
        mov [edi+28],eax
        mov eax,[esp+32]
        mov [edi+32],eax
        add esp,44
        popad
        popfd
        ret
    }
}
U Enter(Scope& s,Registers& f,U target) {
    const U kind=s.kind;
    const U o=f.ecx-(kind==Indexing ? 4 : kind==Appending ? 0x20 : 0);
    Walk& w=s.walk;
    w.owner=o;
    Lock();
    __try {
        if (!enabled || (!accepting && !active)) return target;
        ++active; s.tracked=true; s.epoch=epoch;
        if (kind==Listener) {
            ++opaque;
            for (auto& slot:owners) if (slot.walk) Retire(*slot.walk);
            return target;
        }
        Owner* slot=s.slot=Find(o,accepting!=0);
        if (!slot) {
            ++unregistered;
            if (kind==Constructor && accepting) Fail(ERROR_NOT_ENOUGH_MEMORY);
            w.unknown=true;
            return target;
        }
        const bool first=slot->active++==0;
        if (kind==Constructor || kind==Destroying) {
            slot->born=false;
            slot->constructing=s.birth=kind==Constructor && first && accepting && !unregistered;
        }
        if (kind==Indexing && slot->walk && slot->walk->gap) {
            Walk& map=*slot->walk;
            if (f.arg<(map.end-map.gap-map.base)/4) {
                const U ptr=map.base+4*f.arg;
                for (;;) {
                    const U source=ptr+(ptr>=map.cursor ? map.gap : 0);
                    if (!Access(map,[&](const volatile bool&) { f.eax=Read(source); }))
                        return Address(&MappedIndex);
                    // While paused, the owner can grow the gap or a reader can move the frontier.
                    if (ptr>=map.end-map.gap) break; // Stale tail: take the normal physical index path.
                    if (source==ptr+(ptr>=map.cursor ? map.gap : 0)) return Address(&MappedIndex);
                }
            }
        }
        if (slot->walk) Retire(*slot->walk);
        if (kind!=Primary) return target;
        w.unknown=!slot->born;
        if (!first || !slot->born || opaque || !accepting || f.ret!=delta+0x124ac87) return target;
        slot->walk=&w;
        w.candidate=true;
    } __finally { Unlock(); }
    // A barrier during validation clears candidate permanently for this walk.
    const U count=Read(o,0x28), base=Read(o,0x2c), capacity=Read(o,0x24);
    const bool valid=count>=16384 && trace::Valid(o,base,count,capacity) && trace::Owner(o);
    Lock();
    w.initial=count; w.base=base; w.capacity=capacity;
    if (!valid) w.candidate=false;
    Unlock();
    return target;
}
void Leave(Scope& s,bool completed) {
    if (!s.tracked) return;
    auto& w=s.walk;
    Lock();
    __try {
        if (s.slot && s.slot->walk==&w) Retire(w);
    } __finally {
        if (s.kind==Listener) --opaque;
        if (Owner* slot=s.slot) {
            if (slot->walk==&w) {
                WaitForReaders(w);
                if (w.gap) {
                    InterlockedDecrement(&maps);
                    slot->born=false;
                    Fail(ERROR_PARTIAL_COPY);
                }
                slot->walk=nullptr;
            }
            if (s.birth) {
                slot->born=completed && slot->constructing && slot->active==1 && accepting && epoch==s.epoch;
                slot->constructing=false;
            }
            if (!--slot->active && !slot->born) *slot={};
        } else if (s.kind!=Listener) --unregistered;
        if (s.kind==Primary) {
            ++totals[Scopes];
            totals[UnknownOwners]+=w.unknown;
            totals[CompactUses]+=w.deaths>1;
            totals[LogicalErases]+=w.deaths ? w.deaths-1 : 0;
            totals[NativeFallbacks]+=w.deaths<=1;
            totals[Normalizations]+=w.retired;
            AddWords(BypassedWordsLo,w.bypassed);
            AddWords(MaterializedWordsLo,w.writes);
            PublishTotals();
        }
        --active;
        Unlock();
    }
}
void __cdecl Dispatch(Registers* f,U kind) {
    const DWORD saved=GetLastError();
    Scope s{};
    s.prior=current; s.kind=kind; current=&s;
    bool completed=false;
    __try {
        const U targets[]={Address(&NativePrimary),Address(&NativeDraw),Address(&NativeClear),
            Address(&NativeDestroy),Address(&NativeConstructor),trace::appendCall,Address(&NativeIndex)};
        const U target=Enter(s,*f,kind==Listener ? Read(f->eax,0xc) : targets[kind]);
        SetLastError(saved);
        Invoke(f,target,kind==Constructor ? 5 : kind==Listener ? 2 : kind==Clearing || kind==Destroying ? 0 : 1);
        completed=kind!=Constructor || (f->eax==s.walk.owner && trace::Owner(f->eax));
    } __finally {
        const DWORD error=GetLastError();
        current=s.prior;
        Leave(s,completed);
        SetLastError(error);
    }
}
#define COMPACT_ENTRY(name,kind,popBytes) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm pushad \
        __asm mov edi,esp \
        __asm sub esp,528 \
        __asm and esp,-16 \
        __asm mov [edi+12],esp \
        __asm fxsave [esp] \
        __asm push kind \
        __asm push edi \
        __asm call Dispatch \
        __asm add esp,8 \
        __asm fxrstor [esp] \
        __asm mov esp,edi \
        __asm popad \
        __asm popfd \
        __asm ret popBytes \
    }
COMPACT_ENTRY(UpdateEntry,Primary,4)
COMPACT_ENTRY(DrawEntry,Drawing,4)
COMPACT_ENTRY(ClearEntry,Clearing,0)
COMPACT_ENTRY(DestroyEntry,Destroying,0)
COMPACT_ENTRY(CtorEntry,Constructor,20)
COMPACT_ENTRY(IndexEntry,Indexing,4)
COMPACT_ENTRY(AppendEntry,Appending,4)
COMPACT_ENTRY(NotifyEntry,Listener,8)
#undef COMPACT_ENTRY
__declspec(naked) void Notify() {
    __asm mov ecx,[esi]
    __asm push edi
    __asm push ebx
    __asm mov eax,[ecx]
    __asm push dword ptr [listenerReturn]
    __asm jmp NotifyEntry
}
#define COMPACT_APPEND(name,index) \
    __declspec(naked) void name() { \
        __asm push dword ptr [appendReturn + 4*index] \
        __asm jmp AppendEntry \
    }
COMPACT_APPEND(Append0,0)
COMPACT_APPEND(Append1,1)
COMPACT_APPEND(Append2,2)
COMPACT_APPEND(Append3,3)
COMPACT_APPEND(Append4,4)
#undef COMPACT_APPEND

// The native loop owns the real stack, all reset/delete calls and their exact
// continuations. Only the after-reset shift and authenticated live runs differ.
struct Edge {
    U edi, esi, ebp, target, ebx, edx, ecx, eax, flags;
    U saved[4], child, ret, now;
};
static_assert(offsetof(Edge,child)==52 && offsetof(Edge,now)==60);
__declspec(naked) void ReplayReset() {
    __asm mov edx,[esi+28h]
    __asm mov ecx,ebp
    __asm jmp dword ptr [eraseResume]
}
__declspec(naked) void ReplayChild() {
    __asm mov eax,[ebx]
    __asm movss xmm0,[esp+18h]
    __asm jmp dword ptr [updateResume]
}
__declspec(naked) void LoadChild() {
    __asm movss xmm0,[esp+18h]
    __asm jmp dword ptr [updateResume]
}
__declspec(naked) void Deleted() {
    __asm cmp eax,eax
    __asm jmp dword ptr [deleteResume]
}
bool Matches(const Walk& w,U count) {
    return Read(w.owner,0x28)==count && Read(w.owner,0x24)==w.capacity && Read(w.owner,0x2c)==w.base;
}
void Erase(Edge& f,Walk& w,U mxcsr) {
    Lock();
    const U gap=w.gap, cursor=w.cursor;
    Unlock();
    const U count=w.initial-w.deaths, end=w.base+4*count;
    const bool valid=(mxcsr&0x1f80)==0x1f80 && Matches(w,count) &&
        f.ebx>=w.base && f.ebx<end && !((f.ebx-w.base)&3) && f.ebp==f.ebx+4 &&
        (!gap || f.ebx==cursor) && w.candidate && Read(f.ebx+gap)==f.child &&
        !trace::Support(w.owner,f.child,trace::Erase);
    const U last=valid && w.candidate && w.deaths==1 ? Read(end-4) : 0;
    Lock();
    __try {
        if (!valid || !accepting || !w.candidate) { Retire(w); return; }
        if (!w.deaths) { ++w.deaths; return; }
        if (!w.gap && end-f.ebp<4096) { Retire(w); return; }
        // Stock shifts before publishing count. A count-store fault must
        // expose that shifted sequence under the old count, including its tail.
        if (!w.gap) {
            w.end=end; w.cursor=f.ebx; w.last=last;
            InterlockedIncrement(&maps);
        }
        w.gap+=4;
        const bool paused=Access(w,[&](const volatile bool&) { Store(f.esi+0x28,count-1); });
        // Only a completed count store commits an erase to the savings counters.
        ++w.deaths;
        w.bypassed+=(end-f.ebp)/4;
        if (paused && !w.candidate) {
            WaitForReaders(w);
            Retire(w);
        }
        if (end!=f.ebp) f.edi=U(-4);
        f.eax=count-1; f.edx=count; f.ecx=f.child;
        f.target=Address(&Deleted);
    } __finally { Unlock(); }
}
// COMISS, not a C++ float comparison: retain unordered fall-through and the
// native sticky status. The last survivor is dispatched by the native loop.
__forceinline bool Live(U p,U now) {
    BYTE result;
    __asm {
        mov ecx,p
        movss xmm1,now
        movss xmm0,[ecx+70h]
        comiss xmm0,xmm1
        ja alive
        cmp byte ptr [ecx+80h],0
        jne alive
        movss xmm0,[ecx+78h]
        comiss xmm0,xmm1
        ja alive
        xor al,al
        jmp finish
    alive:
        mov al,1
    finish:
        mov result,al
    }
    return result!=0;
}
void Advance(Edge& f,Walk& w,U* fx) {
    for (;;) {
        Lock();
        const U gap=w.gap, end=w.end-gap, cursor=w.cursor;
        Unlock();
        if (!gap) return;
        U next=f.ebx, child=0;
        bool known=accepting && (fx[6]&0x1f80)==0x1f80 &&
            Matches(w,w.initial-w.deaths) && next==cursor && next<end &&
            !memcmp(reinterpret_cast<void*>(childUpdate),updateBody,sizeof updateBody) &&
            Read(emptyLeaf)==0xcc0004c2;
        const U limit=next+((end-next)>512 ? 512 : end-next);
        while (known && next!=limit) {
            if (!w.candidate) { Join(w); return; }
            child=Read(next+gap);
            known=w.candidate && !trace::Support(w.owner,child,trace::Child);
            if (!known || next+4==end || !Live(child,f.now)) break;
            next+=4;
        }
        // Before a possible native RESET authenticate the entire callback
        // chain. A foreign reader can invalidate this chunk during validation.
        if (known && next!=limit) known=w.candidate && !trace::Support(w.owner,child,trace::Reset);
        fx[6]|=_mm_getcsr()&0x3f;
        Lock();
        __try {
            if (!w.gap) return;
            if (next!=f.ebx) {
                // The first real erase has already traversed this writable
                // suffix. The one-way copy never destroys an unread source.
                Copy(w,next);
                f.ebx=next; f.ebp=next+4;
                // Next iteration inherits CMP end,cursor. The native MOVSS
                // overwrites XMM0, but an opaque callee can consume XMM1.
                fx[44]=f.now; fx[45]=fx[46]=fx[47]=0;
                U condition;
                const U boundary=end;
                __asm mov eax,boundary
                __asm cmp eax,next
                __asm pushfd
                __asm pop condition
                f.flags=(f.flags&~0x8d5u)|(condition&0x8d5u);
            }
            if (!known || !accepting || !w.candidate || !w.gap) { Retire(w); return; }
            if (next!=limit) {
                f.eax=child; f.target=Address(&LoadChild);
                return;
            }
        } __finally { Unlock(); }
    }
}
void __cdecl AtEdge(Edge* f,U* fx,U action) {
    if (action!=2) f->target=action ? Address(&ReplayReset) : Address(&ReplayChild);
    Scope* s=current;
    if (!s || s->kind!=Primary || s->walk.owner!=f->esi) return;
    Walk& w=s->walk;
    if (action==2) Join(w);
    else if (action) {
        if (w.candidate) Erase(*f,w,fx[6]);
        else if (w.deaths) Join(w);
    } else Advance(*f,w,fx);
}
#define COMPACT_EDGE(action) \
    __asm pushfd \
    __asm pushad \
    __asm mov edi,esp \
    __asm sub esp,528 \
    __asm and esp,-16 \
    __asm fxsave [esp] \
    __asm mov eax,fs:[34h] \
    __asm mov [esp+512],eax \
    __asm mov eax,esp \
    __asm push action \
    __asm push eax \
    __asm push edi \
    __asm call AtEdge \
    __asm add esp,12 \
    __asm mov eax,[esp+512] \
    __asm mov fs:[34h],eax \
    __asm fxrstor [esp] \
    __asm mov esp,edi \
    __asm popad \
    __asm popfd
__declspec(naked) void EraseEdge() {
    COMPACT_EDGE(1)
    __asm jmp dword ptr [esp-24]
}
__declspec(naked) void ChildEdge() {
    __asm pushfd
    __asm cmp maps,0
    __asm jne mapped
    __asm cmp installed,0
    __asm je native
    __asm popfd
    __asm jmp UpdateGate
    __asm native:
    __asm popfd
    __asm jmp ReplayChild
    __asm mapped:
    __asm popfd
    COMPACT_EDGE(0)
    __asm jmp dword ptr [esp-24]
}
__declspec(naked) void PrimaryEnd() {
    COMPACT_EDGE(2)
    __asm cmp dword ptr [esi+38h],0
    __asm je finish
    __asm jmp dword ptr [secondary]
    __asm finish:
    __asm jmp dword ptr [finalizer]
}
#undef COMPACT_EDGE

struct Binding { U probe; void (*gate)(); };
constexpr Binding bindings[]={
    {0,UpdateEntry},{1,PrimaryEnd},{3,EraseEdge},{7,DestroyEntry},
    {8,Notify},{9,DrawEntry},{11,ClearEntry},{13,IndexEntry},
    {16,Append0},{17,Append1},{18,Append2},{19,Append3},{20,Append4},
    {4,CtorEntry}
};
Hook extra[_countof(bindings)]{};
void Bind() {
    if (qiResume) return;
    for (U i=0;i<_countof(bindings);++i) {
        auto& h=extra[i];
        h=trace::extra[bindings[i].probe];
        h.gate=bindings[i].gate;
        if (h.site==Window) h.bytes=stock;
        if (h.gate==Notify) {
            h.bytes="\x8b\x0e\x57\x53\x8b\x01\xff\x50\x0c";
            h.length=9;
        }
    }
    qiResume=delta+0x11fb0db;
    deleteResume=delta+0x124b264;
    listenerReturn=delta+0x11b1f59;
}
} // namespace compact
