#pragma once
#include <windows.h>
#include <winternl.h>
#include <wct.h>
#include "kntwr_runtime.h"
#pragma comment(lib, "Synchronization.lib")

// Diagnostic only. One helper that failed to claim more work watches the
// outstanding owner chunk. Ending that chunk cancels the wait immediately.
namespace kntwr_pool_stall {
using U=uint32_t;
struct Watch { volatile LONG chunk,claimed; };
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
inline void Pool(bool start,HMODULE runtime) {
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
inline void End(Watch& w) {
    _InterlockedExchange(&w.chunk,0);
    if(w.claimed) WakeByAddressSingle(const_cast<LONG*>(&w.chunk));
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
inline bool State(Row& row,Point& point) {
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
            for(U i=0;i<p.NumberOfThreads;++i) if(reinterpret_cast<U>(threads[i].ClientId.UniqueThread)==row.owner) {
                point.state=threads[i].ThreadState;
                point.reason=static_cast<U>(threads[i].WaitReason);
                // Public winternl.h reserves these two documented layout slots.
                memcpy(&point.hard,buffer+offset+16,4);
                memcpy(&point.switches,reinterpret_cast<const BYTE*>(threads+i)+48,4);
                return true;
            }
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
inline bool Waiting(Watch& w,LONG token,U ms) {
    if(w.chunk!=token) return false;
    WaitOnAddress(&w.chunk,&token,sizeof(token),ms);
    return w.chunk==token;
}
template<class Elapsed,class Role>
void Idle(Watch& w,U owner,U tick,U body,const char* label,Elapsed elapsed,Role role) {
    const LONG token=w.chunk;
    if(!token || !query || !buffer || _InterlockedCompareExchange(&w.claimed,1,0)) return;
    AcquireSRWLockShared(&lock);
    const bool full=data.count>=_countof(data.rows);
    ReleaseSRWLockShared(&lock);
    if(full) return;
    Row row{};
    row.idle=elapsed();
    do {
        if(!Waiting(w,token,5)) return;
    } while(elapsed()-row.idle<5000);
    if(_InterlockedCompareExchange(&sampling,1,0)) return;
    row.tick=tick; row.owner=owner; row.observer=GetCurrentThreadId(); row.index=token-1; row.body=body;
    if(label) memcpy(row.label,label,8);
    for(auto& point:row.point) {
        if(w.chunk!=token || (row.points && !Waiting(w,token,3))) break;
        point.elapsed=elapsed();
        if(!State(row,point)) break;
        ++row.points;
        if(row.points==1 && w.chunk==token) Location(row);
    }
    if(row.points && row.point[row.points-1].state==5 && w.chunk==token) Chain(row);
    if(row.lockThread) row.lockRole=role(row.lockThread);
    AcquireSRWLockExclusive(&lock);
    if(data.count<_countof(data.rows)) data.rows[data.count++]=row;
    ReleaseSRWLockExclusive(&lock);
    _InterlockedExchange(&sampling,0);
}
inline void Publish(volatile U* out) {
    AcquireSRWLockShared(&lock);
    const auto* src=reinterpret_cast<const U*>(&data);
    for(U i=0;i<2+data.count*(sizeof(Row)/4);++i) out[i]=src[i];
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_pool_stall
