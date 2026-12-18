#pragma once
#include "clones/kntwr_clones.h"
#include "kntwr_entry_patch.h"
#include "worker/native_worker_dispatch.h"

// Diagnostic only. Both pinned images contain the same 731 complete IMULs;
// 71AF8F is a call displacement, not a draw. Instrument the instruction, not
// the following store: the compiler sometimes chains draws in a register.
namespace tick_draws {
using U = uint32_t;
using B = unsigned char;
inline U D(const void* p) { U x; memcpy(&x,p,4); return x; }
inline void Put(B* p,U value) { memcpy(p,&value,4); }
struct Site {
    B* address;
    U va, size;
    B original[11], jump[5];
};
struct Frame {
    U regs[8], flags, continuation, index, stack[1];
    U Reg(U r) const { return r==4 ? reinterpret_cast<U>(stack) : regs[7-r]; }
};
enum Seed : U { Model, Visual, Other, Register, Private };
enum Role : U { Tick, Main, Pool, Planner, Foreign };
struct Entry { U va, caller, role, seed, count; };
struct Transition { U actor, source, before, after, seed; };
struct Table {
    Entry rows[4096];
    char* events;
    U bytes, reserved;
    template<class... Args> void Emit(const char* format,Args... args) {
        if (overflow) return;
        if (reserved-bytes<1024) {
            const U n=reserved ? 2*reserved : 8192;
            auto* p=static_cast<char*>(events ? HeapReAlloc(GetProcessHeap(),0,events,n) :
                                              HeapAlloc(GetProcessHeap(),0,n));
            if (!p) { overflow=true; return; }
            events=p; reserved=n;
        }
        const int used=snprintf(events+bytes,1024,format,args...);
        if (used<0 || used>=1024) overflow=true;
        else bytes+=U(used);
    }
    Transition* transitions;
    U size, capacity;
    void Order(Transition order) {
        if (size==capacity) {
            const U n=capacity ? 2*capacity : 1024;
            auto* p=static_cast<Transition*>(transitions ?
                HeapReAlloc(GetProcessHeap(),0,transitions,n*sizeof(order)) :
                HeapAlloc(GetProcessHeap(),0,n*sizeof(order)));
            if (!p) { overflow=true; return; }
            transitions=p; capacity=n;
        }
        transitions[size++]=order;
    }
    bool overflow;
    void Add(U va,U caller,U role,U seed) {
        U key=((va^caller)*2654435761u+role*31+seed*17)>>20;
        for (U i=0;i<_countof(rows);++i) {
            auto& e=rows[(key+i)&(_countof(rows)-1)];
            if (!e.count) { e={va,caller,role,seed,1}; return; }
            if (e.va==va && e.caller==caller && e.role==role && e.seed==seed) { ++e.count; return; }
        }
        overflow=true;
    }
};
inline Site sites[2048];
inline U count, delta, model, mainId, poolIds[NTW_POOL_MAX_WORKERS], workers;
inline const volatile U *owner, *planner;
inline const ntw_pool* team;
inline const kntwr_clone_set* copies;
inline B* code;
inline bool armed;
inline Table tables[2];
inline void (*probe)(Table&,U,const Frame&);
inline U current;
inline SRWLOCK lock=SRWLOCK_INIT;
inline U RoleOf(U id) {
    if (id==*owner) return Tick;
    if (id==mainId) return Main;
    if (id==*planner) return Planner;
    for (U i=0;i<workers;++i) if (poolIds[i]==id) return Pool;
    return Foreign;
}
inline U SeedOf(const Site& s,const Frame& f) {
    U address;
    const U m=s.original[1], mod=m>>6, base=m&7;
    if (mod==3) {
        // Register-forwarded second draw or rejection loop. The first draw's
        // receiver survives in these registers (or in one saved stack slot).
        switch(s.va) {
        case 0x56b2d0: address=f.Reg(7)+0x50; break;
        case 0x581c3f: address=f.Reg(3)+0x50; break;
        case 0x5d7df0: address=f.Reg(5)+0x50; break;
        case 0x5d81c0: address=f.stack[4]+0x50; break;
        case 0x6a5bf3: address=f.Reg(7); break;
        case 0x6af43a: address=f.Reg(6); break;
        default: return Register;
        }
    } else {
        if (base==5 && !mod) return Other; // absolute CRT/global seed
        address=f.Reg(base);
        if (mod==1) address+=static_cast<signed char>(s.original[s.size-5]);
        if (mod==2) address+=D(s.original+s.size-8);
    }
    if (address==model+0x50) return Model;
    if (address==model+0xfb8) return Visual;
    // PrivateIdle redirects all three seed paths to the active invocation's stack.
    return address>=__readfsdword(8) && address<__readfsdword(4) ? Private : Other;
}
inline U Origin(U ip) {
    if (ip-delta>=0x401000 && ip-delta<0x18f5000) return ip-delta;
    return kntwr_clone_origin(copies,ip,nullptr);
}
inline U Caller(const Site& s,const Frame& f) {
    // The shared helpers have a proven return slot. Inlined draws have no
    // call instruction: report their continuation, not a guessed stack IP.
    U ip;
    switch (s.va) {
    case 0x5f0880: case 0x5f08c0: case 0x6d8825: case 0x7add80: case 0x7adda0:
    case 0x8b943b: case 0xa05744: case 0xa9d9c0: case 0xa9da10: case 0xbbd6a0:
    case 0xbbd6e0: case 0x12230e0: case 0x127fb2d: ip=f.stack[0]; break;
    case 0x5f083c: case 0x5f0851: case 0x5fc071: case 0x80e028:
    case 0xb14571: case 0xddff59: case 0xf548d9: ip=f.stack[1]; break;
    case 0x817bd6: case 0x8c89d9: case 0x8c8a69: case 0xb27400: ip=f.stack[2]; break;
    case 0x6af408: case 0x6af43a: case 0x8b45f7: ip=f.stack[3]; break;
    case 0x6a5c66: case 0x6a5c9d: ip=f.stack[5]; break;
    case 0xa1e915: ip=f.stack[6]; break;
    case 0x6a5bde: case 0x6a5bf3: ip=f.stack[7]; break;
    case 0xeaf55c: ip=D(reinterpret_cast<const void*>(f.Reg(5)+4)); break;
    default: return s.va+s.size;
    }
    return Origin(ip);
}
__declspec(noinline) inline void __stdcall Count(const Frame* f) {
    AcquireSRWLockExclusive(&lock);
    if (armed) {
        const auto& s=sites[f->index];
        if (s.original[0]!=0x69) {
            probe(tables[current],s.va,*f);
            ReleaseSRWLockExclusive(&lock);
            return;
        }
        const U caller=Caller(s,*f),seed=SeedOf(s,*f);
        tables[current].Add(s.va,caller,RoleOf(GetCurrentThreadId()),seed);
        if (s.va==0x817bd6 && caller==0x663398) {
            // 817BD2 saved ESI (actor); 6631A0 keeps its caller in [EBP+4].
            // 662E73 tail-jumps, so this identifies the actual order source.
            const U source=Origin(D(reinterpret_cast<const void*>(f->Reg(5)+4)));
            tables[current].Order({f->stack[0],source,f->stack[3],f->stack[4],seed});
        }
    }
    ReleaseSRWLockExclusive(&lock);
}
// Preserve the entire native machine state, including a nonempty x87 stack.
// The bridge executes the one original IMUL on the untouched original ESP.
__declspec(naked) inline void Gate() {
    __asm {
        pushfd
        pushad
        mov ebx, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        push ebx
        call Count
        fxrstor [esp]
        mov esp, ebx
        popad
        popfd
        ret 4
    }
}
inline bool AddSite(B* p,U va,U size) {
    if (count==_countof(sites)) return false;
    Site& s=sites[count];
    s.address=p; s.va=va; s.size=size;
    memcpy(s.original,p,size);
    B* stub=code+32*count;
    stub[0]=0x68; Put(stub+1,count);
    stub[5]=0xe8; Put(stub+6,reinterpret_cast<U>(&Gate)-reinterpret_cast<U>(stub+10));
    memcpy(stub+10,p,size);
    stub[10+size]=0xe9; Put(stub+11+size,reinterpret_cast<U>(p)-reinterpret_cast<U>(stub+15));
    s.jump[0]=0xe9; Put(s.jump+1,reinterpret_cast<U>(stub)-reinterpret_cast<U>(p+5));
    ++count;
    return true;
}
// The same one-instruction displacement rule as the draws: no relative
// operands and no frozen peer can be in the interior of the patched bytes.
template<U N> inline bool Probe(U va,const char (&bytes)[N]) {
    static_assert(N>=6 && N<=12);
    auto* p=reinterpret_cast<B*>(delta+va);
    return !memcmp(p,bytes,N-1) && AddSite(p,va,N-1);
}
inline bool OrderSites() {
    return Probe(0x652185,"\x80\xbf\x5b\x03\x00\x00\x01") && // watcher installation
           Probe(0x580993,"\x80\xbe\x88\x00\x00\x00\x01") && // formation FSM
           Probe(0x54ae2e,"\x80\x7c\x24\x14\x00") &&         // published pair count vs rank threshold
           Probe(0x53fd40,"\x8b\x8f\x40\x04\x00\x00") &&     // contact queue entry
           Probe(0x54eff3,"\x81\xc1\x00\x0c\x00\x00") &&     // target controller
           Probe(0x54ef14,"\xc7\x44\x24\x04\x00\x00\x00\x00") &&
           Probe(0x54ef45,"\xf3\x0f\x10\x44\x24\x04") &&     // contact threshold
           Probe(0x57a186,"\x80\xbf\x34\x07\x00\x00\x00") && // 20/40 range
           Probe(0x57a1f4,"\xf3\x0f\x10\x87\xc0\x06\x00\x00") &&
           Probe(0x57a21c,"\xc7\x04\x24\x00\x00\x20\x42") &&
           Probe(0x53fb66,"\x0f\x2f\x44\x24\x08") &&         // compared strengths
           Probe(0x537860,"\x81\xec\x80\x00\x00\x00") &&     // FSM result +50
           Probe(0x535a6b,"\xb9\x14\x00\x00\x00");           // 20-tick reissue gate
}
inline bool Scan(B* first,U bytes,bool clone) {
    U fingerprint=2166136261u;
    for (B* p=first;p+11<=first+bytes;++p) {
        if (*p!=0x69) continue;
        const U m=p[1], mod=m>>6, base=m&7;
        const U size=6+(mod==3 ? 0 : (base==4 ? 1 : 0)+(mod==1 ? 1 : mod==2 || base==5 ? 4 : 0));
        if (D(p+size-4)!=0x343fd) continue;
        const U va=clone ? kntwr_clone_origin(copies,reinterpret_cast<U>(p),nullptr) : reinterpret_cast<U>(p)-delta;
        if (!va || count==_countof(sites) || (base==4 && mod!=3 && p[2]!=0x24)) return false;
        if (clone && memcmp(p,reinterpret_cast<void*>(va+delta),size)) return false;
        fingerprint=((fingerprint^va)*16777619u^m)*16777619u;
        if (!AddSite(p,va,size)) return false;
    }
    return clone || (count==731 && fingerprint==0x92d73096);
}
inline bool Swap(bool install) {
    // No thread can park inside a single instruction. Preflight all sites
    // before changing any; both code and the DLL are process-lifetime pinned.
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{})) return false;
    DWORD protections[_countof(sites)];
    U writable=0;
    for (;writable<count;++writable) {
        auto& s=sites[writable];
        if (memcmp(s.address,install ? s.original : s.jump,5) ||
            !VirtualProtect(s.address,5,PAGE_EXECUTE_READWRITE,protections+writable)) break;
    }
    const bool ready=writable==count;
    if (ready) for (U i=0;i<count;++i) {
        auto& s=sites[i];
        memcpy(s.address,install ? s.jump : s.original,5);
    }
    while (writable) {
        --writable;
        DWORD ignored;
        VirtualProtect(sites[writable].address,5,protections[writable],&ignored);
    }
    if (ready) FlushInstructionCache(GetCurrentProcess(),nullptr,0);
    return ready;
}
inline bool Start(U relocation,U battle,const kntwr_clone_set& arena,U mainThread,const volatile U* tick,
                  const volatile U* ai,const ntw_pool& pool) {
    if (!code) {
        delta=relocation; copies=&arena;
        const U bytes=32*_countof(sites);
        code=static_cast<B*>(VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        DWORD old;
        if (!code || !Scan(reinterpret_cast<B*>(delta+0x401000),0xf058fc,false) ||
            !Scan(static_cast<B*>(arena.allocation),arena.allocation_bytes,true) ||
            !OrderSites() ||
            !VirtualProtect(code,bytes,PAGE_EXECUTE_READ,&old) || !FlushInstructionCache(GetCurrentProcess(),code,bytes)) {
            if (code) VirtualFree(code,0,MEM_RELEASE);
            code=nullptr; count=0;
            return false;
        }
    }
    if (!armed && !Swap(true)) return false;
    AcquireSRWLockExclusive(&lock);
    model=battle; mainId=mainThread; owner=tick; planner=ai; workers=pool.workers;
    team=&pool;
    for (U i=0;i<workers;++i) poolIds[i]=GetThreadId(reinterpret_cast<HANDLE>(pool.slots[i].thread));
    armed=true;
    ReleaseSRWLockExclusive(&lock);
    return true;
}
inline bool Stop() {
    if (!armed) return true;
    AcquireSRWLockExclusive(&lock);
    armed=false;
    ReleaseSRWLockExclusive(&lock);
    if (!Swap(false)) return false;
    for (auto& t:tables) if (t.transitions) HeapFree(GetProcessHeap(),0,t.transitions);
    for (auto& t:tables) if (t.events) HeapFree(GetProcessHeap(),0,t.events);
    memset(tables,0,sizeof(tables));
    return true;
}
inline Table& Boundary() {
    AcquireSRWLockExclusive(&lock);
    auto& completed=tables[current];
    current^=1;
    ReleaseSRWLockExclusive(&lock);
    return completed;
}
} // namespace tick_draws
