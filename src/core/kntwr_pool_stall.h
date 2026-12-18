#pragma once
#include <windows.h>
#include <winternl.h>
#include <wct.h>
#include "kntwr_runtime.h"
#include "worker/native_worker_dispatch.h"

// Never hold a participant at the barrier to observe that same barrier.
// A diagnostic thread samples the owner after the first lane drains.
namespace kntwr_pool_stall {
using U=uint32_t;
enum : LONG { Between=0, Leaving=-1, Waiting=-2, Returned=-3 };
struct Watch {
    HANDLE stop,thread,chain;
    LONG chainSequence;
    U chainRow;
    const ntw_pool* team;
    U helpers[NTW_POOL_MAX_WORKERS],main;
    volatile LONG *visual,*tickOwner;
    const char* (*label)(U);
    U runtime;
    volatile LONG sequence,phase,drain,leaves;
    volatile U owner,body,tick;
    alignas(8) volatile LONGLONG start;
    LONGLONG frequency;
};
struct Join { U phase,outstanding,drained,releasing,ready,waiting,running; };
struct Module { U base,size; };
struct Point { U elapsed,state,reason,hard,switches; };
struct Row {
    U tick,body,label[2],owner,observer,index,idle,points;
    Point point[3];
    U eip,module,rva,callers[4],lockThread,lockRole,queryStatus,contextError,chainError;
};
struct Data { U count,unavailable; Row rows[32]; };
static_assert(sizeof(Data)==KNTWR_POOL_STALL_WORDS*sizeof(U));
static_assert(sizeof(SYSTEM_PROCESS_INFORMATION)==184 && sizeof(SYSTEM_THREAD_INFORMATION)==64 &&
              offsetof(SYSTEM_THREAD_INFORMATION,ThreadState)==52);
using Query=NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS,PVOID,ULONG,PULONG);
inline Query query;
inline Data data;
inline Join joins[KNTWR_POOL_STALL_ROWS][3];
static_assert(sizeof(joins)==KNTWR_POOL_JOIN_WORDS*sizeof(U));
inline Module modules[5];
inline SRWLOCK lock=SRWLOCK_INIT;
inline LONG active;
inline volatile LONG sampling;
inline constexpr U bytes=8u<<20;
inline unsigned char* buffer;

inline void Reset() {
    memset(&data,0,sizeof(data));
    sampling=0;
}
inline void Resources(bool start,HMODULE runtime) {
    if(!start) {
        if(!--active && buffer) { VirtualFree(buffer,0,MEM_RELEASE); buffer=nullptr; }
        return;
    }
    if(active++) return;
    HMODULE images[]={GetModuleHandleW(nullptr),runtime,GetModuleHandleW(L"ntdll.dll"),
                      GetModuleHandleW(L"kernelbase.dll"),GetModuleHandleW(L"kernel32.dll")};
    for(U i=0;i<_countof(images);++i) {
        auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(images[i]);
        if(!dos) continue;
        auto nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(dos)+dos->e_lfanew);
        modules[i]={reinterpret_cast<U>(dos),nt->OptionalHeader.SizeOfImage};
    }
    query=reinterpret_cast<Query>(GetProcAddress(images[2],"NtQuerySystemInformation"));
    buffer=static_cast<unsigned char*>(VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if(!query || !buffer) ++data.unavailable;
}
inline U ModuleId(U ip) {
    for(U i=0;i<_countof(modules);++i) if(ip-modules[i].base<modules[i].size) return i+1;
    return 0;
}
// Capture only integer addresses. Do not acquire loader/heap locks or
// symbolize while suspended. Stack hits are candidates, not an unwind.
inline void Location(Row& row) {
    HANDLE thread=OpenThread(THREAD_GET_CONTEXT|THREAD_SUSPEND_RESUME,FALSE,row.owner);
    if(!thread) { row.contextError=GetLastError(); return; }
    CONTEXT c{};
    c.ContextFlags=CONTEXT_CONTROL;
    if(SuspendThread(thread)==DWORD(-1)) row.contextError=GetLastError();
    else {
        __try {
            if(!GetThreadContext(thread,&c)) row.contextError=GetLastError();
            else {
                row.eip=c.Eip; row.module=ModuleId(c.Eip);
                if(row.module) row.rva=c.Eip-modules[row.module-1].base;
                const U* stack=reinterpret_cast<const U*>(c.Esp);
                const U words=(4096-(c.Esp&4095))/4;
                U n=0;
                __try {
                    for(U i=0;i<words && i<128 && n<_countof(row.callers);++i) {
                        const U id=ModuleId(stack[i]);
                        if(id && id<=2) row.callers[n++]=stack[i];
                    }
                } __except(EXCEPTION_EXECUTE_HANDLER) { row.contextError=GetExceptionCode(); }
            }
        } __finally { ResumeThread(thread); }
    }
    CloseHandle(thread);
}
inline bool State(Watch& w,Row& row,Point& point,Join& join) {
    ULONG used=0;
    row.queryStatus=static_cast<U>(query(SystemProcessInformation,buffer,bytes,&used));
    if(row.queryStatus || used>bytes) return false;
    for(U offset=0;offset+sizeof(SYSTEM_PROCESS_INFORMATION)<=used;) {
        const auto& p=*reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buffer+offset);
        const U size=p.NextEntryOffset ? p.NextEntryOffset : used-offset;
        if(size<sizeof(p) || size>used-offset) break;
        if(reinterpret_cast<U>(p.UniqueProcessId)==GetCurrentProcessId()) {
            if(p.NumberOfThreads>(size-sizeof(p))/sizeof(SYSTEM_THREAD_INFORMATION)) break;
            const auto* threads=reinterpret_cast<const SYSTEM_THREAD_INFORMATION*>(&p+1);
            bool found=false;
            for(U i=0;i<p.NumberOfThreads;++i) {
                const U id=reinterpret_cast<U>(threads[i].ClientId.UniqueThread);
                const U state=threads[i].ThreadState;
                if(id==row.owner) {
                    point.state=state;
                    point.reason=static_cast<U>(threads[i].WaitReason);
                    // Public winternl.h reserves these two documented layout slots.
                    memcpy(&point.hard,buffer+offset+16,4);
                    memcpy(&point.switches,reinterpret_cast<const BYTE*>(threads+i)+48,4);
                    found=true;
                }
                for(U k=0;k<w.team->workers;++k) if(id==w.helpers[k]) {
                    if(state==1 || state==3 || state==7) join.ready|=1u<<k;
                    if(state==5) join.waiting|=1u<<k;
                    if(state==2) join.running|=1u<<k;
                }
            }
            if(found) return true;
            break;
        }
        if(!p.NextEntryOffset) break;
        offset+=size;
    }
    row.queryStatus=ERROR_NOT_FOUND;
    return false;
}
// Windows Wait Chain Traversal identifies the owning TID without guessing
// a CRITICAL_SECTION pointer from an arbitrary wait frame.
inline void Chain(Row& row) {
    const auto session=OpenThreadWaitChainSession(0,nullptr);
    if(!session) { row.chainError=GetLastError(); return; }
    WAITCHAIN_NODE_INFO nodes[WCT_MAX_NODE_COUNT]{};
    DWORD count=_countof(nodes); BOOL cycle=FALSE;
    if(!GetThreadWaitChain(session,0,0,row.owner,&count,nodes,&cycle)) row.chainError=GetLastError();
    else if(count>=3 && nodes[1].ObjectType==WctCriticalSectionType && nodes[2].ObjectType==WctThreadType &&
            nodes[2].ThreadObject.ProcessId==GetCurrentProcessId()) row.lockThread=nodes[2].ThreadObject.ThreadId;
    CloseThreadWaitChainSession(session);
}
// Synchronous WCT can take hundreds of ms even for an unowned event.
// Do not let it blind the sampler to the next dispatch or hold a pool token.
inline DWORD WINAPI ResolveWait(void* context) {
    auto& w=*static_cast<Watch*>(context);
    Row result{};
    Row& row=data.rows[w.chainRow];
    result.owner=row.owner;
    if(w.sequence==w.chainSequence) Chain(result);
    else result.chainError=ERROR_RETRY;
    if(result.lockThread) {
        if(result.lockThread==w.main) result.lockRole=*w.visual ? 1u : 2u;
        else if(result.lockThread==static_cast<U>(*w.tickOwner)) result.lockRole=4;
        else for(U k=0;k<w.team->workers;++k) if(result.lockThread==w.helpers[k]) result.lockRole=3;
    }
    AcquireSRWLockExclusive(&lock);
    row.lockThread=result.lockThread; row.lockRole=result.lockRole; row.chainError=result.chainError;
    ReleaseSRWLockExclusive(&lock);
    return 0;
}
inline U Elapsed(Watch& w) {
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    return static_cast<U>((q.QuadPart-InterlockedCompareExchange64(&w.start,0,0))*1000000/w.frequency);
}
inline void Capture(Watch& w,LONG seq,U drained) {
    Row row{}; Join samples[3]{};
    row.idle=drained;
    row.tick=w.tick; row.owner=w.owner; row.observer=GetCurrentThreadId();
    const U body=w.body;
    row.body=body-w.runtime;
    if(const char* label=w.label(body)) memcpy(row.label,label,8);
    for(auto& point:row.point) {
        if(row.points && WaitForSingleObject(w.stop,3)!=WAIT_TIMEOUT) break;
        Join& j=samples[row.points];
        point.elapsed=Elapsed(w);
        j.phase=w.phase; j.drained=w.leaves;
        j.outstanding=reinterpret_cast<const volatile ntw_pool*>(w.team)->outstanding;
        for(U k=0;k<w.team->workers;++k)
            if(reinterpret_cast<const volatile ntw_pool*>(w.team)->slots[k].releasing) j.releasing|=1u<<k;
        if(w.sequence!=seq || !State(w,row,point,j) || w.sequence!=seq) break;
        if(!row.points++) {
            row.index=static_cast<LONG>(j.phase)>0 ? j.phase-1 : ~0u;
            if(point.state==5 && j.phase!=static_cast<U>(Waiting)) Location(row);
        }
    }
    if(!row.points) return;
    const bool blocked=row.point[row.points-1].state==5 && w.sequence==seq && w.phase!=Waiting;
    if(blocked && w.chain && WaitForSingleObject(w.chain,0)==WAIT_OBJECT_0) {
        CloseHandle(w.chain);
        w.chain=nullptr;
    }
    if(blocked) row.chainError=w.chain ? ERROR_BUSY : ERROR_IO_PENDING;
    AcquireSRWLockExclusive(&lock);
    const U index=data.count;
    if(index<_countof(data.rows)) {
        memcpy(joins[index],samples,sizeof(samples));
        data.rows[data.count++]=row;
    }
    ReleaseSRWLockExclusive(&lock);
    if(blocked && !w.chain && index<_countof(data.rows)) {
        w.chainRow=index; w.chainSequence=seq;
        w.chain=CreateThread(nullptr,0,ResolveWait,&w,0,nullptr);
        if(!w.chain) {
            const U error=GetLastError();
            AcquireSRWLockExclusive(&lock);
            data.rows[index].chainError=error;
            ReleaseSRWLockExclusive(&lock);
        }
    }
}
inline DWORD WINAPI Monitor(void* context) {
    auto& w=*static_cast<Watch*>(context);
    LONG sampled=0;
    while(WaitForSingleObject(w.stop,2)==WAIT_TIMEOUT) {
        const LONG seq=w.sequence,drain=w.drain;
        if(!seq || seq==sampled || !drain || Elapsed(w)<static_cast<U>(drain-1)+5000 || w.sequence!=seq) continue;
        if(InterlockedCompareExchange(&sampling,1,0)) continue;
        if(w.sequence==seq) {
            Capture(w,seq,drain-1);
            sampled=seq;
        }
        const bool full=data.count>=_countof(data.rows);
        InterlockedExchange(&sampling,0);
        if(full) break;
    }
    return 0;
}
inline void Pool(Watch& w,ntw_pool* team,bool start,HMODULE runtime) {
    if(!start) {
        if(w.thread) {
            SetEvent(w.stop);
            WaitForSingleObject(w.thread,INFINITE);
            CloseHandle(w.thread);
            w.thread=nullptr;
        }
        if(w.chain) {
            WaitForSingleObject(w.chain,INFINITE);
            CloseHandle(w.chain);
            w.chain=nullptr;
        }
        if(w.stop) { CloseHandle(w.stop); w.stop=nullptr; }
        Resources(false,runtime);
        return;
    }
    Resources(true,runtime);
    if(!query || !buffer) return;
    w.team=team; w.sequence=0; w.runtime=reinterpret_cast<U>(runtime);
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency); w.frequency=frequency.QuadPart;
    for(U k=0;k<team->workers;++k) w.helpers[k]=GetThreadId(reinterpret_cast<HANDLE>(team->slots[k].thread));
    w.stop=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(w.stop) w.thread=CreateThread(nullptr,0,Monitor,&w,0,nullptr);
    if(w.thread) team->observe_owner=1;
    else ++data.unavailable;
}
inline void Publish(volatile U* out,volatile U* join) {
    AcquireSRWLockShared(&lock);
    const auto* src=reinterpret_cast<const U*>(&data);
    for(U i=0;i<2+data.count*(sizeof(Row)/4);++i) out[i]=src[i];
    src=reinterpret_cast<const U*>(joins);
    for(U i=0;i<data.count*(sizeof(joins[0])/4);++i) join[i]=src[i];
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_pool_stall
