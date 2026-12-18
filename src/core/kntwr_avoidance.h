#pragma once
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"
#include "worker/native_worker_dispatch.h"
#include "worker/kntwr_pool_census.h"
#include "collision/native_contact.h"
#include "collision/native_query_identity.h"
#include "collision/native_exclusion_identity.h"
extern "C" void __stdcall ntw_pool_dispatch(uint32_t,uint32_t,uint32_t,void*);

namespace kntwr_avoidance {
using U=uint32_t;
using Q=uint64_t;
using Byte=uint8_t;
template<class T=U> inline T& At(U object,U offset=0) { return *reinterpret_cast<T*>(object+offset); }
static U delta,pool,workers;
static bool enabled,authenticated;
inline U V(U address) { return address+delta; }
template<class T> inline T Native(U address) { return reinterpret_cast<T>(V(address)); }
using Method=void (__thiscall*)(U);
using Predicate=Byte (__thiscall*)(U);
using WithMember=void (__thiscall*)(U,U);
using Eligibility=U (__cdecl*)(U,U,U);
using TryJoin=Byte (__thiscall*)(U,U,U);

// These are the translated spans and the numerical closure dispatched below, not
// the owner's allocator or its routing patches. Both supported PE files agree.
// Normalize HIGHLOW operands before checking the loaded bytes at activation.
struct Span { U va,size; };
inline bool Verify(const Span* spans,U count,const U* reloc,U expected) {
    U hash=2166136261u,index=0;
    for(U i=0;i<count;++i) for(U p=spans[i].va;p<spans[i].va+spans[i].size;) {
        if(p==reloc[index]) {
            const U word=At(V(p))-delta;
            for(U n=0;n<32;n+=8) hash=(hash^Byte(word>>n))*16777619u;
            ++index; p+=4;
        } else hash=(hash^At<Byte>(V(p++)))*16777619u;
    }
    return hash==expected && !reloc[index];
}
inline bool PairImageMatches() {
    static constexpr Span spans[]={
        {0x63EB20,0x61},{0x61A8C0,0x7E},{0x61DBC0,0x44},{0x664BE0,0x296},
        {0x6666C0,0x20},{0x629150,0x2E},{0x6438A0,0x56},{0x8113C0,0x1E}
    };
    static constexpr U reloc[]={0x63EB30,0x61A8DE,0x61A8FE,0x61A906,0x61A90E,
        0x61DBD7,0x664C27,0x664C3D,0x664C45,0};
    return Verify(spans,_countof(spans),reloc,0x2edd8332u);
}
inline bool ImageMatches() {
    static constexpr Span spans[]={
        {0x66E770,0x10},{0x6602D0,0x54E},{0x6291E0,0x55},{0x6792B0,0x47},
        {0x66C250,0x9F},{0x66E680,0xE7},{0x672580,0x5C2},{0x662E90,0xCC},
        {0x654140,0x57},{0x62F1A0,0x3F5},{0x808C30,0x9C},{0x638E10,0x1F8},
        {0x639CB0,0x18B},{0x62DF40,0xA5},{0x664A50,0x26},{0x4470B0,3},
        {0x462CB0,3},{0x447880,3},{0x5DB820,0xB},{0x664B40,0x93},
        {0x80E9D0,0x39},{0x7F4950,0xBE},{0x7F2220,0x2C},{0x7F48A0,0x16},
        {0x64CAA0,0x21},{0x62DF10,0xB},{0x667260,0x22},{0x817160,0xF3},
        {0x7E4BB0,0x3F1},{0x80B5B0,0xBE},{0x81BD10,0xB7},{0x7FA690,0x54},{0x63AFA0,0xA}
    };
    static constexpr U reloc[]={
        0x660356,0x66C26E,0x66C27A,0x672664,0x67266C,0x672674,0x67267C,0x672684,
        0x6726BE,0x6726D4,0x672720,0x672731,0x6729A8,0x672A1C,0x672A25,0x672A4F,
        0x672A58,0x672A7F,0x672ACF,0x62F336,0x62F39C,0x62F3F4,0x62F428,0x62F47D,
        0x808CA1,0x808CB2,0x638E17,0x638E35,0x638E42,0x638FB2,0x639CD0,0x639D3D,
        0x639E06,0x664B69,0x664B70,0x664BB0,0x664BB4,0x664BB8,0x664BBC,0x664BC0,
        0x664BC4,0x817201,0x81721E,0x7E4C5A,0x7E4D69,0x7E4DE6,0x7E4E1C,0x7E4F15,
        0x80B619,0x80B637,0x7FA6BC,0x7FA6CB,0
    };
    // Full-schema installation changes the PUSH NONE at 672AFF from
    // 00010000 to FFFFFFFF before activation. Pin the complete installed
    // variant rather than accepting a stock producer in a large world.
    const U expected=kntwr_exclusion_identity::FullSchema() ? 0x2f5809c5u : 0x3554181au;
    return Verify(spans,_countof(spans),reloc,expected);
}
#define KNTWR_NAME(name) name,
enum Phase : U { KNTWR_AVOIDANCE_PHASES(KNTWR_NAME) PhaseCount };
#undef KNTWR_NAME
struct Row { Q calls,ticks,peak,items,maxItems,itemsAtPeak; };
struct Refusals {
#define KNTWR_REASON(name) Q name;
    KNTWR_AVOIDANCE_REFUSALS(KNTWR_REASON)
#undef KNTWR_REASON
    Q ticks,peak;
};
static_assert(sizeof(Refusals)==4*KNTWR_AVOIDANCE_REFUSAL_WORDS,"avoidance refusal layout");
struct Totals {
#define KNTWR_COUNTER(name) Q name;
    KNTWR_AVOIDANCE_COUNTERS(KNTWR_COUNTER)
#undef KNTWR_COUNTER
    Row rows[PhaseCount];
};
static_assert(sizeof(Totals)==4*KNTWR_AVOIDANCE_WORDS,"avoidance status layout");
static Totals totals;
static Refusals refused;
struct TrackerStats {
    Q uses,fallbacks,hosts,workerRows,ownerRows,unitPairs,growthStops;
};
static_assert(sizeof(TrackerStats)==4*KNTWR_AVOIDANCE_TRACKER_WORDS,"avoidance tracker layout");
static TrackerStats trackerStats;
struct GroupWindow {
    Q c8Calls,c8Ticks,c8Pairs,c8Groups,c8ActiveTicks,ccCalls,ccTicks,ccPairs,ccGroups,ccActiveTicks;
};
struct GroupStats {
    Q uses,fallbacks,prepared,combatUses,combatFallbacks,combatSkipped,combatSerial;
    GroupWindow windows[3];
};
static GroupStats groupStats;
static GroupWindow warmup;
// --soldier-ordered only. Keep combinations, not just marginal totals:
// an animation can be both running and a two-member group with no reserves.
struct CombatStrata {
    struct Sample { Q groups,ticks; } shape[65]; // 64: unknown virtual
    Q limit[8]; // [group+28], last bin is >=7
};
static CombatStrata combatStrata[4];
static bool combatTiming;
static bool compactCombat;
struct CombatTotals { U uses,fallbacks,unitHits,visits,repeated,original; };
static CombatTotals combatTotals;
inline void EnableCombat(bool selected) {
    static constexpr Span spans[]={{0x66C3B0,0x254},{0x566A70,0x11C},{0x55AC40,0x18}};
    static constexpr U reloc[]={0x66C436,0x66C480,0x66C48F,0x66C518,0x66C52E,0x66C5DA,0x66C5E6,0};
    compactCombat=selected && authenticated && Verify(spans,_countof(spans),reloc,0xa760111fu);
    combatTotals={};
}
static bool fastGroups;
static void __fastcall PreparePairs(void*,U);
inline GroupWindow& Window(U tick) {
    return tick<1002 ? warmup : groupStats.windows[tick>=4002 ? 2 : tick>=2502 ? 1 : 0];
}
static bool batchTrackers;
static volatile U sequence;
inline Q Now() { LARGE_INTEGER q; QueryPerformanceCounter(&q); return q.QuadPart; }
inline void Charge(Phase phase,U count,Q& start) {
    const Q end=Now(),elapsed=end-start;
    Row& row=totals.rows[phase];
    ++row.calls; row.ticks+=elapsed; row.items+=count;
    if(count>row.maxItems) row.maxItems=count;
    if(elapsed>row.peak) { row.peak=elapsed; row.itemsAtPeak=count; }
    start=end;
}
template<bool move> static void __fastcall Work(void* context,U chunk);
inline void Reset(U imageDelta,U team,U workerCount,bool selected,bool trackerWorkers) {
    kntwr_pool_census::Name(&Work<false>,"avcheck");
    kntwr_pool_census::Name(&Work<true>,"avmove");
    batchTrackers=trackerWorkers;
    delta=imageDelta; pool=team; workers=workerCount; enabled=selected;
    authenticated=enabled && ImageMatches();
    memset(&totals,0,sizeof totals);
    refused={};
    trackerStats={};
    groupStats={};
    warmup={};
    memset(combatStrata,0,sizeof combatStrata);
    wchar_t diagnostic[2];
    combatTiming=GetEnvironmentVariableW(L"KNTWR_SOLDIER_ORDERED",diagnostic,2)==1 && diagnostic[0]==L'1';
    fastGroups=false;
}
inline void EnableGroups(bool selected) {
    fastGroups=selected && authenticated && PairImageMatches();
    if(fastGroups) kntwr_pool_census::Name(&PreparePairs,"avbirth");
}
inline void Snapshot(volatile U* dst,volatile U* reasons,volatile U* trackers,volatile U* groups) {
    static_assert(sizeof(GroupStats)==4*KNTWR_GROUP_WORDS);
    const U before=sequence;
    if(before&1) return;
    _ReadWriteBarrier();
    const Totals copy=totals;
    const Refusals failures=refused;
    const TrackerStats hostStats=trackerStats;
    const GroupStats births=groupStats;
    _ReadWriteBarrier();
    if(before==sequence) {
        memcpy(const_cast<U*>(dst),&copy,sizeof copy);
        memcpy(const_cast<U*>(reasons),&failures,sizeof failures);
        memcpy(const_cast<U*>(trackers),&hostStats,sizeof hostStats);
        memcpy(const_cast<U*>(groups),&births,sizeof births);
    }
}

// Recreate only the two original prologues. The engine's own epilogues restore
// these registers. Keep publication, both block rewinds, growth and secondary
// construction inside the original code, without re-sorting the primary queue.
__declspec(naked) static void __fastcall Publish(U,U) {
    __asm {
        sub esp,8
        push ebx
        push ebp
        mov ebx,ecx
        push esi
        push edi
        jmp edx
    }
}
__declspec(naked) static void __fastcall Secondary(U,U) {
    __asm {
        push ecx
        push ebx
        push ebp
        push esi
        push edi
        mov edi,ecx
        jmp edx
    }
}
inline bool Busy(const U* bits,U member) {
    const U id=At(member,0x2C);
    return (bits[id>>5]&(1u<<(id&31)))!=0;
}
constexpr U MaxGroups=65536,Grain=64;
inline bool KnownMember(U member);
static Byte deferred[MaxGroups];
// 6438A0 delegates to 8113C0. Its only virtual arm is deliberately
// outside the index: preserve every probe and its possible side effects.
inline bool Opaque(U member) {
    return At<Byte>(member,0x35B)==1 && !At<Byte>(member,0x2E4);
}
inline bool PairBatch(U manager) {
    const U count=At(manager,0x14);
    if(!fastGroups || !workers || count<2*Grain || count>MaxGroups || At(V(0x1334218),8)!=V(0x664BE0)) return false;
    for(U i=0;i<count;++i) {
        const U pair=At<U*>(manager,0x18)[i];
        if(!KnownMember(At(pair)) || !KnownMember(At(pair,4))) return false;
    }
    return true;
}
// Split 63EB67/61A8C0 at the numerical classifier. The pool pop and
// native 61DBC0 (including both guarded bitmap writes) stay on the owner.
// Subsequent matching reads only the vtable and +10..28, never +2C..4C.
inline U NewPair(U manager,U a,U b) {
    const U group=At(manager,0xF4);
    At(manager,0xF4)=At(group);
    Native<U (__thiscall*)(U,U,U,U,U)>(0x61DBC0)(group,manager,a,b,2);
    At(group)=V(0x1334218);
    return group;
}
template<bool combat=false> inline void Match(U manager,bool prepare=false) {
    using Available=Byte (__thiscall*)(U,U);
    using Create=U (__thiscall*)(U,U,U);
    // 6291E0 calls the separately authenticated 629180 capacity guard only
    // for a member match. Index full pairs by serial; still execute that one
    // call. Pending slots are append-only. Stale indices cannot match another
    // tick's member because both bounds and pointer identity are checked.
    static U pending[kntwr_contact::kAvoidSerialCap];
    bool indexed=true;
    for(U i=0;i<At(manager,0x14);++i) {
        const U pair=At<U*>(manager,0x18)[i],a=At(pair),b=At(pair,4);
        const auto bits=At<U*>(manager,0x90);
        const bool left=Busy(bits,a),right=Busy(bits,b);
        if(left && right) continue;
        if(left || right) {
            const U occupant=left ? a : b,id=At(occupant,0x2C),n=At(manager,0x88);
            if(combat && indexed && (Opaque(a) || Opaque(b))) indexed=false;
            if(indexed && id<_countof(pending)) {
                U skipped=n;
                if(pending[id]<n) {
                    const U group=At<U*>(manager,0x8C)[pending[id]];
                    for(U m=0;m<At(group,0x24);++m) if(At(group,0x10+4*m)==occupant) {
                        if(At<TryJoin>(At(group),0x10)(group,a,b)==1 && combat) {
                            const U added=At(left?b:a,0x2C);
                            if(added<_countof(pending)) pending[added]=pending[id];
                            else indexed=false;
                            skipped=pending[id]+1;
                        }
                        --skipped;
                        break;
                    }
                }
                if(combat) groupStats.combatSkipped+=skipped;
                else { ++totals.skipped_scans; totals.skipped_probes+=skipped; }
            } else for(U k=0;k<At(manager,0x88);++k) {
                const U group=At<U*>(manager,0x8C)[k];
                if(combat) ++groupStats.combatSerial;
                else ++totals.serial_probes;
                if(At<TryJoin>(At(group),0x10)(group,a,b)==1) break;
            }
        } else if(Native<Available>(0x6795D0)(manager,a)==1 && Native<Available>(0x6795D0)(manager,b)==1) {
            const bool split=prepare && At(manager,0xF4) && At(a,0x2C)!=At(b,0x2C);
            if(prepare) deferred[At(manager,0x88)]=split;
            const U group=split ? NewPair(manager,a,b) : Native<Create>(combat?0x63EB90:0x63EB20)(manager,a,b);
            Native<WithMember>(0x62DF40)(group,manager+0x80);
            if(indexed) {
                const U x=At(a,0x2C),y=At(b,0x2C);
                if(At(group)!=V(combat?0x1334250:0x1334218) || At(group,0x24)!=2 || At(group,0x28)!=(combat?5u:2u) ||
                   x>=_countof(pending) || y>=_countof(pending)) indexed=false;
                else pending[x]=pending[y]=At(manager,0x88)-1;
            }
        }
    }
}

// 66C250/66E680. Planning never writes game state. +4C is the other
// participant in a one-member avoidance group, not a second writable member.
struct Plan {
    U id[2],host[2],next[2];
    kntwr_contact::Visit visit[2];
    bool retire;
};
constexpr U NoMember=~0u,InvalidGroup=~1u,InvalidMember=~2u;
static Plan plans[MaxGroups];
static U claimed[kntwr_contact::kAvoidBitsetBytes/4];
struct Batch { const U* groups; U count,csr,hosts; unsigned short cw; };
// Every prepared pair has acquired both distinct serials before the join.
// 664BE0 writes only group private data and (via 672580) its two members.
// 66072B still consumes pending slots in sorted order. Its vt+8 immediately
// returns false on +C==1 or true on +2C==4; it never repeats a transform.
static void __fastcall PreparePairs(void* context,U chunk) {
    const Batch& job=*static_cast<Batch*>(context);
    const U saved=_mm_getcsr();
    unsigned short before,desired=job.cw;
    __asm fnstcw before
    __asm fldcw desired
    _mm_setcsr(job.csr);
    const U begin=chunk*Grain,end=begin+Grain<job.count ? begin+Grain : job.count;
    for(U i=begin;i<end;++i) if(deferred[i]) {
        const U group=job.groups[i];
        At(group,0x2C)=Native<Eligibility>(0x62F1A0)(At(group,0x10),At(group,0x14),0);
        At(group,0x30)=0;
        memcpy(reinterpret_cast<void*>(group+0x34),reinterpret_cast<void*>(V(0x14D0850)),12);
        At<Byte>(group,0x40)=1;
        At(group,0x44)=At(group,0x48)=At(group,0x4C)=0;
        Native<Predicate>(0x664BE0)(group);
    }
    _mm_setcsr(saved);
    __asm fldcw before
}
constexpr U MaxHosts=16384;
struct Host { kntwr_contact::Tracker tracker; U first; bool growth; };
static Host hosts[MaxHosts];
inline U LinkTrackers(U count) {
    // Prepend in the inverse of 6792B0's native order. Group i side 0
    // precedes side 1 even when both soldiers share their parent tracker.
    static U slots[2*MaxHosts];
    memset(slots,0,sizeof slots);
    const bool full=kntwr_query_identity::FullSerials();
    U used=0;
    for(U i=0;i<count;++i) {
        Plan& p=plans[i];
        for(U side=2;side--;) if(p.host[side]) {
            const U tracker=p.host[side]+0x74C;
            U slot=(tracker*2654435761u)>>17;
            while(slots[slot] && hosts[slots[slot]-1].tracker.address!=tracker)
                slot=(slot+1)%_countof(slots);
            if(!slots[slot]) {
                if(used==MaxHosts || !kntwr_contact::BindTracker(hosts[used].tracker,tracker,full)) {
                    ++trackerStats.fallbacks;
                    return 0; // No bit, vector, plan outcome or game byte has changed.
                }
                hosts[used].first=NoMember;
                hosts[used].growth=false;
                slots[slot]=++used;
            }
            Host& h=hosts[slots[slot]-1];
            p.next[side]=h.first;
            h.first=2*i+side;
        }
    }
    if(used) ++trackerStats.uses;
    trackerStats.hosts+=used;
    return used;
}
inline void VisitHost(const Batch& job,Host& h) {
    for(U row=h.first;row!=NoMember;) {
        const U side=row&1u,i=row>>1,group=job.groups[i];
        Plan& p=plans[i];
        p.visit[side]=kntwr_contact::TrackVisit(h.tracker,p.id[1-side],At(group,0x10+4*side),At(group,0x14-4*side));
        if(p.visit[side]==kntwr_contact::Visit::Original) {
            h.growth=true;
            break; // Only the owner can grow. Leave this host's suffix in native order.
        }
        row=p.next[side];
    }
}
inline bool KnownMember(U member) {
    const U table=At(member);
    if(!table || At(table,0x18)!=V(0x4470B0)) return false; // returns this
    const U e8=At(table,0xE8)-delta,ec=At(table,0xEC)-delta,f0=At(table,0xF0)-delta;
    return (e8==0x462CB0 || e8==0x447880) && (ec==0x462CB0 || ec==0x447880 || ec==0x5DB820) &&
           (f0==0x462CB0 || f0==0x447880);
}
inline bool Inspect(U group,Plan& p) {
    if(At(group)!=V(0x1334218)) return false;
    const U n=At(group,0x24),other=At(group,0x4C);
    if(n!=(other ? 1u : 2u)) return false;
    const U a=At(group,0x10),b=other ? other : At(group,0x14);
    p.id[0]=At(a,0x2C); p.id[1]=other ? NoMember : At(b,0x2C);
    p.retire=true; p.host[0]=p.host[1]=0;
    p.visit[0]=p.visit[1]=kntwr_contact::Visit::Original;
    const U tick=At(At(At(group,4),8),0x58);
    if(static_cast<float>(tick)*At<float>(V(0x131A7B0))>=At<float>(group,0x30)) return true;
    if(!KnownMember(a) || !KnownMember(b)) { p.id[0]=InvalidMember; return true; }
    if(Native<Predicate>(0x808C30)(a)==1 || (!other && Native<Predicate>(0x808C30)(b)==1) ||
       Native<Eligibility>(other ? 0x62F510 : 0x62F1A0)(a,b,At(group,0x2C))==4) return true;
    for(U j=0;j<n;++j) {
        const U member=At(group,0x10+j*4);
        if(n==2) p.host[j]=Native<U (__thiscall*)(U)>(0x664A50)(member);
        if(At(member,0x18) || At<Byte>(member,0xB4)==1 ||
           (!At<Byte>(member,0xEC) && !At<Byte>(member,0x37A)) || At(member,0x224)==0x14) return true;
    }
    p.retire=false;
    return true;
}
template<bool move> static void __fastcall Work(void* context,U chunk) {
    const Batch& job=*static_cast<Batch*>(context);
    const U begin=chunk*Grain,end=begin+Grain<job.count ? begin+Grain : job.count;
    const U saved=_mm_getcsr();
    unsigned short before,desired=job.cw;
    __asm fnstcw before
    __asm fldcw desired
    _mm_setcsr(job.csr);
    if constexpr(move) {
        // Host writes (bitmap and clear list) are disjoint from each other
        // and from every move. No dependency requires a third pool join.
        const U stride=(job.count+Grain-1)/Grain;
        for(U h=chunk;h<job.hosts;h+=stride) VisitHost(job,hosts[h]);
    }
    for(U i=begin;i<end;++i) {
        if constexpr(move) {
            // 672580 writes only group+34..3F and its members' +628..65E.
            // No transform, predicate, tracker or other group reads these bytes.
            if(!plans[i].retire) Native<Method>(0x672580)(job.groups[i]);
        } else if(!Inspect(job.groups[i],plans[i])) plans[i].id[0]=InvalidGroup;
    }
    _mm_setcsr(saved);
    __asm fldcw before
}
inline bool Claim(U id) {
    if(id>=kntwr_contact::kAvoidSerialCap) return false;
    U& word=claimed[id>>5];
    const U bit=1u<<(id&31);
    if(word&bit) return false;
    word|=bit;
    return true;
}
inline void Active(U manager,Q& start) {
    U& count=At(manager,0x74);
    U* const groups=At<U*>(manager,0x78);
    const U n=count;
    bool eligible=workers && n>=Grain && n<=MaxGroups;
    Batch job{groups,n,_mm_getcsr(),0,0};
    unsigned short cw;
    __asm fnstcw cw
    job.cw=cw;
    const U chunks=(n+Grain-1)/Grain;
    U surviving=0;
    if(eligible) {
        ntw_pool_dispatch(pool,reinterpret_cast<U>(&Work<false>),chunks,&job);
        Charge(active_plan,n,start);
        memset(claimed,0,sizeof claimed);
        for(U i=0;i<n;++i) {
            const Plan& p=plans[i];
            if(!Claim(p.id[0]) || (p.id[1]!=NoMember && !Claim(p.id[1]))) {
                if(p.id[0]==InvalidGroup) ++refused.active_group;
                else if(p.id[0]==InvalidMember) ++refused.active_member;
                else ++refused.active_identity;
                eligible=false;
                break;
            }
            surviving+=!p.retire;
        }
        if(eligible && batchTrackers) job.hosts=LinkTrackers(n);
        Charge(active_check,n,start);
    } else if(n) {
        if(!workers) ++refused.active_no_workers;
        else if(n<Grain) ++refused.active_small;
        else ++refused.active_limit;
    }
    if(!eligible) {
        if(n) ++totals.active_fallbacks;
        Native<Method>(0x6792B0)(manager);
        Charge(active_serial,n,start);
        return;
    }
    ++totals.active_uses;
    if(surviving || job.hosts) ntw_pool_dispatch(pool,reinterpret_cast<U>(&Work<true>),chunks,&job);
    for(U h=0;h<job.hosts;++h) trackerStats.growthStops+=hosts[h].growth;
    Charge(active_move,surviving,start);
    // 6792B0 visits backwards. Swap removal only overwrites the current
    // element, so every later plan still refers to the original group.
    for(U i=n;i--;) {
        const U group=groups[i];
        const Plan& p=plans[i];
        for(U j=0;j<2;++j) if(p.host[j]) {
            ++totals.tracker_calls;
            if(p.visit[j]==kntwr_contact::Visit::Original) {
                ++trackerStats.ownerRows;
                Native<void (__thiscall*)(U,U,U)>(0x52EDB0)(p.host[j]+0x74C,At(group,0x10+j*4),At(group,0x14-j*4));
            } else {
                ++trackerStats.workerRows;
                if(p.visit[j]==kntwr_contact::Visit::Unit) {
                    ++trackerStats.unitPairs;
                    kntwr_contact::PublishUnitPair(p.host[j]+0x74C,reinterpret_cast<void*>(At(group,0x10+j*4)),
                                                  reinterpret_cast<void*>(At(group,0x14-j*4)));
                }
            }
        }
        if(p.retire) {
            Native<WithMember>(0x643210)(manager,group);
            groups[i]=groups[count-1]; --count;
        }
    }
    totals.retired+=n-surviving;
    Charge(active_commit,n,start);
}
inline Q* Refusal(U manager,U table) {
    if(!authenticated) return &refused.image;
    if(table!=V(0x1334234)) return &refused.manager_table;
    if(At(table,4)!=V(0x66E770) || At(table,8)!=V(0x63EB20) ||
       At(table,0xC)!=V(0x643210) || At(table,0x10)!=V(0x6602D0)) return &refused.manager_slots;
    const U group=V(0x1334218);
    if(At(group,0xC)!=V(0x66C250) || At(group,0x10)!=V(0x6291E0) ||
       At(group,0x14)!=V(0x624670) || At(group,0x18)!=V(0x672580)) return &refused.group_slots;
    return At(manager,0x88) ? &refused.pending : nullptr;
}
// 566A70 always rearms the unit timeout. 55AC40 is a pure getter; an
// already active notification cannot reach the battle event virtual.
inline void TouchUnit(U unit) {
    if(At<Byte>(unit,0xC78+0xB4)) {
        At<U>(unit,0xC78+0x10)=50;
        ++combatTotals.unitHits;
    } else Native<Method>(0x566A70)(unit+0xC78);
}
// 66E680. Visit the members in native order, once per distinct (host,other)
// in this group. After a successful visit 52EDB0 exits at its bitmap test on
// every repeat. Neither the unit notification nor a movement runs in this loop.
inline bool CombatVisits(U group,bool full) {
    using namespace kntwr_contact;
    const U n=At(group,0x24);
    if(n>5) return Native<Predicate>(0x66E680)(group)==1;
    U hosts[5],seen[5]={},used=0;
    Tracker trackers[5]={};
    for(U i=0;i<n;++i) {
        const U member=At(group,0x10+4*i),host=Native<U(__thiscall*)(U)>(0x664A50)(member);
        if(host) {
            U index=0;
            while(index<used && hosts[index]!=host) ++index;
            if(index==used) hosts[used++]=host;
            auto& tracker=trackers[index];
            for(U k=0;k<n;++k) if(k!=i) {
                const U bit=1u<<k;
                if(seen[index]&bit) { ++combatTotals.repeated; continue; }
                const U other=At(group,0x10+4*k);
                if(!At(other,0x1F0)) continue;
                const Visit result=(tracker.address || BindTracker(tracker,host+0x74C,full)) ?
                    TrackVisit(tracker,At(other,0x2C),member,other):Visit::Original;
                if(result==Visit::Original) {
                    Native<void(__thiscall*)(U,U,U)>(0x52EDB0)(host+0x74C,member,other);
                    ++combatTotals.original;
                } else if(result==Visit::Unit)
                    PublishUnitPair(tracker.address,reinterpret_cast<void*>(member),reinterpret_cast<void*>(other));
                seen[index]|=bit;
                ++combatTotals.visits;
            }
        }
        if(At(member,0x18) || At<Byte>(member,0xB4)==1 ||
           (!At<Byte>(member,0xEC) && !At<Byte>(member,0x37A)) || At(member,0x224)==0x14) return true;
    }
    At<Method>(At(group),0x18)(group);
    return false;
}
// Both live primary slots, the native animation, movement, reserve retirement
// and event stay in their original order. Only the nested scans are shortened.
inline bool CombatStep(U g,bool full) {
    if(At<Byte>(g,0x3F4)==1) {
        const U a=At(g,0x30),b=At(g,0x34);
        const auto expired=Native<Byte(__thiscall*)(U,U)>(0x62F750);
        if(At(a,0x44)!=At(b,0x44) && (expired(a,b)==1 || expired(b,a)==1)) return true;
    }
    const float step=At<float>(V(0x131A7B0));
    const auto elapsed=_mm_add_ss(_mm_set_ss(At<float>(g,0xE0)),_mm_set_ss(step));
    At<float>(g,0xE0)=_mm_cvtss_f32(_mm_min_ss(_mm_set_ss(At<float>(g,0x3E8)),elapsed));
    if(Native<Predicate>(At(g,0x64)?0x6752E0:0x674FC0)(g)==1) return true;
    At<Byte>(g,0x3EC)=0;
    memcpy(reinterpret_cast<void*>(g+0xAC),reinterpret_cast<void*>(V(0x14D0850)),12);
    for(U i=0;i<At(g,0x38);++i) {
        const U member=At(g,0x30+4*i),unit=At(member,0x1F0);
        if(unit) {
            TouchUnit(unit);
            At<Byte>(At(At(member,0x1F0),0x1E8),0x5F)=1;
        }
        At<float>(g,0xAC)+=At<float>(member,0x48);
        At<float>(g,0xB0)=At<float>(member,0x4C)+At<float>(g,0xB0);
        At<float>(g,0xB4)=At<float>(member,0x50)+At<float>(g,0xB4);
    }
    const float inv=At<float>(V(0x1318048))/float(At(g,0x38));
    At<float>(g,0xAC)*=inv; At<float>(g,0xB0)*=inv; At<float>(g,0xB4)*=inv;
    for(U i=0;i<At(g,0x48);++i)
        if(const U unit=At(At(g,0x3C+4*i),0x1F0)) TouchUnit(unit);
    if(CombatVisits(g,full)) return true;
    if(At<Byte>(g,0x9C)==1 && !At<Byte>(g,0x9E) &&
       float(At(At(At(g,4),8),0x58))*step>=At<float>(g,0xA4)) Native<Method>(0x62E2A0)(g);
    return false;
}
inline void ActiveCombat(U manager,U tick) {
    const bool full=kntwr_query_identity::FullSerials();
    CombatStrata& sample=combatStrata[tick>=4002 ? 3 : tick>=2502 ? 2 : tick>=1002 ? 1 : 0];
    // 6792B0 reloads both vector and count after the release virtual.
    U& count=At(manager,0x74);
    for(U i=count-1;i<count;--i) {
        const U group=At<U*>(manager,0x78)[i],table=At(group);
        U mask=64;
        if(combatTiming && table==V(0x1334250)) {
            mask=(At(group,0x64)!=0) | ((At<Byte>(group,0x9C)!=0)<<1) |
                 ((At(group,0x38)==2)<<2) | ((At(group,0x48)==0)<<3) |
                 ((At<Byte>(group,0x3F4)==1)<<4) | ((At<Byte>(group,0x3EE)!=0)<<5);
            const U limit=At(group,0x28);
            ++sample.limit[limit<7 ? limit : 7];
        }
        const Q begin=combatTiming?Now():0;
        const bool direct=compactCombat && table==V(0x1334250) && At(table,0xC)==V(0x66C3B0) && At(group,0x38)==2;
        if(direct) ++combatTotals.uses; else ++combatTotals.fallbacks;
        if(direct ? CombatStep(group,full) : At<Predicate>(table,0xC)(group)==1) {
            At<WithMember>(At(manager),0xC)(manager,group);
            U* groups=At<U*>(manager,0x78);
            groups[i]=groups[count-1];
            --count;
        }
        if(combatTiming) {
            sample.shape[mask].ticks+=Now()-begin;
            ++sample.shape[mask].groups;
        }
    }
}
inline void SnapshotCombat(volatile U* words) {
    const U before=sequence;
    if(before&1) return;
    _ReadWriteBarrier();
    CombatStrata copy[4];
    memcpy(copy,combatStrata,sizeof copy);
    _ReadWriteBarrier();
    if(before==sequence) memcpy(const_cast<U*>(words),copy,sizeof copy);
}
inline bool Combat(U manager,U tick) {
    if(!fastGroups) return false;
    ++sequence;
    _ReadWriteBarrier();
    const Q start=Now();
    const U table=At(manager);
    if(table!=V(0x1334274) || At(table,4)!=V(0x66E770) || At(table,8)!=V(0x63EB90) ||
       At(table,0xC)!=V(0x643240) || At(table,0x10)!=V(0x660560) ||
       At(V(0x1334250),0x10)!=V(0x629150) || At(manager,0x88)) {
        ++groupStats.combatFallbacks;
        _ReadWriteBarrier();
        ++sequence;
        return false;
    }
    ++groupStats.combatUses;
    auto& window=Window(tick);
    const U count=At(manager,0x14),pairs=At(manager,0x18);
    if(count>1) Native<void (__cdecl*)(U,U,U,U)>(0x6196D0)(pairs,pairs+4*count,count,0);
    Match<true>(manager);
    Publish(manager,V(0x66072B));
    ++window.c8Calls;
    window.c8Pairs+=count;
    window.c8Groups+=At(manager,0x74);
    const Q active=Now();
    ActiveCombat(manager,tick);
    const Q end=Now();
    window.c8Ticks+=end-start; window.c8ActiveTicks+=end-active;
    _ReadWriteBarrier();
    ++sequence;
    return true;
}
inline bool Run(U manager,U tick) {
    if(!enabled) return false;
    ++sequence;
    _ReadWriteBarrier();
    Q start=Now();
    const U table=At(manager);
    if(Q* reason=Refusal(manager,table)) {
        ++*reason;
        ++totals.fallbacks;
        // Unknown virtuals must remain opaque: do not jump into the middle
        // of a routine whose layout or receiver failed admission.
        At<Method>(table,4)(manager);
        const Q elapsed=Now()-start;
        refused.ticks+=elapsed;
        if(elapsed>refused.peak) refused.peak=elapsed;
        _ReadWriteBarrier();
        ++sequence;
        return true;
    }
    ++totals.uses;
    const Q begin=start;
    const U count=At(manager,0x14),pairs=At(manager,0x18);
    if(count>1) Native<void (__cdecl*)(U,U,U,U)>(0x6196D0)(pairs,pairs+4*count,count,0);
    Charge(pair_sort,count,start);
    const bool prepare=PairBatch(manager);
    Match(manager,prepare);
    Charge(pair_match,count,start);
    const U pending=At(manager,0x88);
    if(prepare && pending) {
        Batch job{At<U*>(manager,0x8C),pending,_mm_getcsr(),0,0};
        unsigned short cw;
        __asm fnstcw cw
        job.cw=cw;
        ntw_pool_dispatch(pool,reinterpret_cast<U>(&PreparePairs),(pending+Grain-1)/Grain,&job);
        ++groupStats.uses;
        for(U i=0;i<pending;++i) groupStats.prepared+=deferred[i];
    } else ++groupStats.fallbacks;
    Publish(manager,V(0x66072B));
    Charge(pair_publish,pending,start);
    const U secondaryCount=At(manager,0xA0);
    Secondary(manager,V(0x6602DC));
    Charge(secondary_queue,secondaryCount,start);
    auto& window=Window(tick);
    ++window.ccCalls;
    window.ccPairs+=count;
    window.ccGroups+=At(manager,0x74);
    const Q active=start;
    Active(manager,start);
    window.ccTicks+=start-begin; window.ccActiveTicks+=start-active;
    _ReadWriteBarrier();
    ++sequence;
    return true;
}
} // namespace kntwr_avoidance
