#include "native_collision_solver.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <algorithm>
#include <stddef.h>
#include <string.h>
#include "loco/native_owned_grid.h"
#include "native_contact.h"
#include "native_query_identity.h"
#include "../worker/kntwr_pool_observer.h"
#include "../core/kntwr_attribution.h"
#include "../core/kntwr_capacity_probe.h"

#pragma float_control(precise, on, push)
namespace kntwr_collide {
namespace {
using U = uint32_t;
using B = unsigned char;
Binding binding;
constexpr U kChunks=32;
// At most one unfinished packet tile per chunk. The logical contact limit
// remains exact; unused tail slots are never included in measured demand.
constexpr U kTile=32;
U PacketTile(U contacts) {
    // Cap padding at one eighth of even a small activation seed.
    return binding.no_pipeline?1u:(std::min)(kTile,1+contacts/(8*kChunks));
}
U PacketSlots(U contacts) {
    return contacts+kChunks*(PacketTile(contacts)-1);
}
constexpr U kSecondaryRegistrySlots=131072;
// Minimum contacts per plan chunk (~10 us of Predict) so per-chunk dispatch cost stays small.
constexpr U kPlanGrain=128;
constexpr U kPacketFlagMask=3u,kNoPacket=0x3fffffffu;
// Accepted contacts have a measured, owner-grown arena. Candidate counts allocate
// nothing; actual packet indices must fit below the separate 30-bit link sentinel.
// At most kChunks increments can race its first refusal, all still positive LONGs.
static_assert(kNoPacket+kChunks<0x7fffffffu,"contact count must not wrap a signed LONG");
U kRecords,kPrimary,kCells,kMembers,kPairs,kHash,kContacts,kLanes;
struct Limits { U records,primary,cells,members,pairs,hash,contacts,lanes; };
struct Packet { U other, flags; float px,pz,nx,nz,dx,dz; };
// Geometry, duplicate elimination, rank and mask in one record. First shared
// cell needs only 10 bits per axis (Prepare checks maximum <= 1023).
constexpr U kAdjusted=1u<<23,kDone=1u<<24;
// Projected queries retain only the flags used after Gather. The packet
// weight tests fixed==1; redistribution separately tests fixed!=0.
constexpr U kFixedOne=0x100,kFixedAny=0x200,kHasShape=0x400;
struct PacketRow {
    float x,z,radius;
    U cell,rank,team;
    bool adjusted() const { return (cell&kAdjusted)!=0; }
};
static_assert(sizeof(PacketRow)==6*sizeof(U));
enum Phase : U { GatherPhase, AuditPhase, CachePhase,
    NativeClassifyPhase, PacketPhase, IncomingFillPhase, ReducePhase,
    CommitPhase, LabelCommitPhase, ContactPlanPhase, TrackerPhase, ValidationPhase, RunPhase };
static_assert(DispatchDetail+3*(RunPhase+1)==PipelineWordCount,"per-dispatch receipt");
static_assert(DispatchCpu+RunPhase+1==OrderWordCount,"per-dispatch CPU");
struct Arena {
    B** rec;
    // Raw registry order, including nulls and duplicates; not the merged destination list.
    B** secondarySnapshot;
    U *pointerHash,*order,*seen,*rank;
    B *done,*labelDirty;
    U *auditSerial,*exclusion,*team,*shape,*flags,*heading,*active,*adjust,*fixed;
    const U* serial;
    // Read-only aliases: borrowed publication in owned mode, private audit snapshot otherwise.
    const float *x,*y,*z,*extent,*radius;
    const U *left,*right,*top,*bottom; // Inclusive bounds in both modes.
    float *mass,*inverse,*auditX,*auditY,*auditZ,*auditExtent,*auditRadius;
    U *auditLeft,*auditRight,*auditTop,*auditBottom;
    U *first,*span,*nativeRecord;
    U *accepted,*acceptedFirst,*incomingFirst,*incomingCount,*incomingCursor,*shaped,*labels;
    float *sum70,*sum74,*sum78,*sum7c;
    // Shared cell-order geometry; native audit remains available after owned-view retirement/refusal.
    float *cellX,*cellZ,*cellRadius;
    Packet* packets;
    U *outgoing,*incoming,*stamps,*epochs;
    // Native-chain audit storage is activation-sized even when owned mode is bound.
    U *counts,*starts,*cellDense,*csr,*cellTeam,*cellFlags;
    U *badCell,*firstRecord,*occupied,*badList;
    U occupiedCount;
    volatile LONG badCount;
    U* scratch;
    uint16_t* ids;
    // Contact-response plans (native_contact.h), one per accepted contact at acceptedFirst[i]+n;
    // reserved only when a contact mode is bound.
    kntwr_contact::Plan* plans;
};
Arena storage;
B *allocation,*contactAllocation;
U storageBytes,contactBytes;
bool contactPlansReserved;
void* activationManager;
template<class T> void Reserve(T*& field,U count,B* base,ULONGLONG& bytes) {
    bytes=(bytes+alignof(T)-1)&~ULONGLONG(alignof(T)-1);
    field=base?reinterpret_cast<T*>(base+static_cast<size_t>(bytes)):nullptr;
    bytes+=static_cast<ULONGLONG>(count)*sizeof(T);
}
ULONGLONG Layout(Arena& a,B* base,const Limits& limits) {
    ULONGLONG bytes=0;
#define BUFFER(field,count) Reserve(a.field,count,base,bytes)
#define RECORD(field) BUFFER(field,limits.records)
    RECORD(rec); BUFFER(pointerHash,limits.hash); BUFFER(order,limits.primary);
    BUFFER(secondarySnapshot,kSecondaryRegistrySlots);
    BUFFER(seen,(limits.records+31)/32); RECORD(rank); RECORD(done); RECORD(labelDirty);
    RECORD(auditSerial); RECORD(exclusion); RECORD(team); RECORD(shape); RECORD(flags);
    RECORD(heading); RECORD(active); RECORD(adjust); RECORD(fixed);
    RECORD(mass); RECORD(inverse);
    BUFFER(first,limits.primary); BUFFER(span,limits.primary); BUFFER(accepted,limits.primary);
    BUFFER(acceptedFirst,limits.primary); BUFFER(shaped,limits.primary);
    BUFFER(nativeRecord,limits.records);
    RECORD(incomingFirst); RECORD(incomingCount); RECORD(incomingCursor); RECORD(labels);
    RECORD(sum70); RECORD(sum74); RECORD(sum78); RECORD(sum7c);
    // In owned mode the sum columns are dead until Reduce and the native
    // query stamps are unused. PacketRows borrow the first six columns.
    BUFFER(stamps,limits.lanes*limits.records); BUFFER(epochs,limits.lanes);
    BUFFER(cellX,limits.members); BUFFER(cellZ,limits.members); BUFFER(cellRadius,limits.members);
    RECORD(auditX); RECORD(auditY); RECORD(auditZ); RECORD(auditExtent); RECORD(auditRadius);
    RECORD(auditLeft); RECORD(auditRight); RECORD(auditTop); RECORD(auditBottom);
    a.x=a.auditX; a.y=a.auditY; a.z=a.auditZ; a.extent=a.auditExtent; a.radius=a.auditRadius;
    a.left=a.auditLeft; a.right=a.auditRight; a.top=a.auditTop; a.bottom=a.auditBottom;
    U dense=(std::min)(limits.cells,limits.members);
    BUFFER(counts,dense); BUFFER(starts,dense); BUFFER(firstRecord,dense);
    BUFFER(cellDense,limits.cells); BUFFER(csr,limits.members);
    BUFFER(cellTeam,limits.members); BUFFER(cellFlags,limits.members);
    BUFFER(badCell,limits.cells); BUFFER(occupied,limits.cells); BUFFER(badList,limits.cells);
    BUFFER(scratch,0x2014/4); BUFFER(ids,65536);
#undef RECORD
#undef BUFFER
    return bytes;
}
ULONGLONG ContactLayout(Arena& a,B* base,U contacts,bool plans) {
    ULONGLONG bytes=0;
    Reserve(a.packets,PacketSlots(contacts),base,bytes);
    Reserve(a.outgoing,contacts,base,bytes);
    Reserve(a.incoming,contacts,base,bytes);
    Reserve(a.plans,plans?contacts:0,base,bytes);
    if (!plans) a.plans=nullptr;
    return bytes;
}
U RoundedReservation(ULONGLONG bytes) {
    // Check the full layout before any x86 pointer offset is formed or VA is reserved.
    if (bytes>0xffffffffu-65535u) return 0xffffffffu;
    return static_cast<U>((bytes+65535)&~ULONGLONG(65535));
}
U ContactReservationBytes(U contacts,bool plans) {
    Arena descriptor{};
    return RoundedReservation(ContactLayout(descriptor,nullptr,contacts,plans));
}
void* AllocateContacts(U bytes) {
    return binding.allocate_contacts?binding.allocate_contacts(bytes):
        VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
}
bool CapacityLimits(const kntwr_workload::Capacity& capacity,Limits& limits,U workers) {
    if (capacity.primary>131072 || capacity.records<capacity.primary || capacity.records>262144 ||
        !capacity.cells || capacity.cells>1048576 ||
        capacity.memberships>2097152) return false;
    limits.primary=capacity.primary; limits.records=capacity.records; limits.cells=capacity.cells;
    limits.members=capacity.memberships; limits.pairs=capacity.pairs;
    limits.lanes=(std::min)(kChunks-1,workers)+1;
    limits.hash=1; while (limits.hash<2*limits.records) limits.hash<<=1;
    // Modest activation seed only. A complete read-only overflow traversal measures
    // accepted demand before an owner-boundary replacement, never a fixed multiplier cap.
    limits.contacts=(std::min)(2*limits.primary,limits.pairs);
    return true;
}
U ReservationBytes(const Limits& limits) {
    Arena descriptor{};
    return RoundedReservation(Layout(descriptor,nullptr,limits));
}
struct Job {
    U count, primaryCount, workCount, cells, shift, origin, maximum, chunkSize, chunks;
    U owner, mxcsr, phase, totalPairs;
    volatile LONG contactCount;
    U auditCount,nativeQueries;
    volatile LONG auditVisits,changes;
    const U* inserted;
    bool repair,partition,balanced;
    PacketRow* rows;
    U packetStart[kChunks+1];
    // The two ordered chunks consume the same immutable outgoing packet list.
    ULONGLONG workerCpu,chunkCpu[kChunks+2];
    bool fold;
    float *vx,*vz;
    U* sparse;
    // PacketPhase candidate totals. Chunk n is the sole writer of chunkPairs[n] (one store at chunk end); the
    // owner folds them into totalPairs after the dispatch barrier.
    U chunkPairs[kChunks],unused[kChunks],rankRejects[kChunks],chunkContacts[kChunks],chunkShaped[kChunks];
    ULONGLONG chunkEnd[kChunks+2],chunkStart[kChunks+2],launch;
    bool firstClaim[kChunks+2];
    U tile,packetSlots;
    struct StreamChunk {
        U first,eligible,pairs,fences,tracker,writes,avoid,enemy,opaque,unsupported;
    } streamChunk[kChunks];
    U orderMiss[kChunks],rankHits[kChunks];
    U mirrors[kChunks];
    ULONGLONG membership[kChunks];
    bool reciprocal,linked,permuted[kChunks];
    bool project,direct;
    U reused[kChunks],recomputed[kChunks],eligible[kChunks];
    bool stream,clean,prepareStream,nonPort[kChunks],enemyFence[kChunks],opaque[kChunks];
    // Contact-plan dispatch: accepted contacts of the stage (dense plan rows), contact-range
    // chunk count, per-chunk QPC occupancy ticks (plan_thread_us; GetThreadTimes is 15.6 ms
    // quanta) and per-chunk Predict calls (oracle seam ContactPlans).
    U acceptedTotal,planChunks,chunkPlanned[kChunks],chunkDeferred[kChunks];
    U planRecord[kChunks+1],planOffset[kChunks+1];
    ULONGLONG chunkBusy[kChunks],chunkPlanEnd[kChunks];
    bool chunkWorker[kChunks+2],overlap,dense,validate,effects,fusedGather;
    unsigned short cw, headingBias;
    bool rebuild,slotOrder,owned,fullIdentity,forceNative;
    B* manager;
    // Borrowed owned-grid publication; null on the native-chain-audit path.
    const kntwr_loco::GridView* view;
    // Admitted contact-response stage of this Apply (null: every contact runs the original callback).
    const kntwr_contact::Stage* contact;
    U* work;
    U* nativeCells;
    float scale, bump, one, weightR, weightS, crossover, farScale;
    volatile LONG failure,terminal;
    // Only the thread winning failure's existing CAS writes this bounded receipt.
    ULONGLONG refusalObserved;
    U refusalReason,refusalBound,refusalRecord,refusalDetail;
};
Arena* arena;
// Bounded staging, not a workload limit: a full batch is joined before the next
// contact. The stage owner is the only producer; no bank outlives this dispatch.
constexpr U kBatchRows=8192, kHosts=2048, kEnd=0xffffffffu;
struct TrackerBatch {
    struct Host { kntwr_contact::Tracker tracker; U count,first,parent; bool blocked; };
    struct Op { U host,key,row; };
    struct Remainder { const kntwr_contact::Plan* plan; B *r,*s; U row; };
    kntwr_contact::EffectRow localRows[kBatchRows],*pending;
    U pendingCount,offset[kChunks];
    kntwr_contact::EffectLog logs[kChunks];
    bool valid[kChunks];
    Host hosts[kHosts];
    U slots[kHosts*2];
    struct RunLink { U first,count,next,left,right; };
    static_assert(sizeof(RunLink)<=sizeof(Packet),"ordered links reuse retired packets");
    union { Op ops[2*kBatchRows]; RunLink localLinks[kBatchRows]; };
    // Log validation and the opt-out bucket scatter never overlap.
    union { Op sorted[2*kBatchRows]; kntwr_contact::EffectRun localRuns[kBatchRows]; };
    RunLink* links;
    kntwr_contact::EffectRun* runs;
    U cross[kChunks],growth[kChunks],enemy[kChunks];
    Remainder remainder[kBatchRows];
    volatile LONG failed[kBatchRows],faults;
    U rows,hostCount,opCount,remainderCount,chunks,appends[kChunks];
    U processed[kChunks];
    bool full;
};
TrackerBatch batch;
void TrackChunk(U chunk) {
    U appends=0;
    for (U i=chunk;i<batch.hostCount;i+=batch.chunks) {
        const auto& host=batch.hosts[i];
        for (U n=host.first;n<host.first+host.count;++n) {
            const auto& op=batch.sorted[n];
            if (!kntwr_contact::TrackKey(host.tracker,op.key,appends) &&
                !_InterlockedExchange(&batch.failed[op.row],1))
                _InterlockedIncrement(&batch.faults);
        }
    }
    batch.appends[chunk]=appends;
}
void TrackRuns(U chunk) {
    U appends=0,completed=0,cross=0,growth=0,enemy=0;
    for (U i=chunk;i<batch.hostCount;i+=batch.chunks) {
        const auto& host=batch.hosts[i];
        if (!host.count) continue;
        for (U n=host.first;n!=kEnd;n=batch.links[n].next) {
            auto& run=batch.runs[n];
            const auto& link=batch.links[n];
            auto& left=batch.hosts[link.left];
            auto& right=batch.hosts[link.right];
            // A stop propagates only when a subsequent row actually touches
            // a blocked host. Unrelated branches of the component can continue.
            if (run.flags&kntwr_contact::FlagEnemyArm) enemy+=link.count;
            else if (!left.blocked && !right.blocked) {
                const kntwr_contact::Tracker empty{};
                kntwr_contact::TrackRun(run.trackerR?left.tracker:empty,run.trackerS?right.tracker:empty,
                    batch.pending+link.first,link.count,run,appends);
                completed+=run.completed;
                if (link.left!=link.right) cross+=run.completed;
                if (run.completed==link.count) continue;
                if (!run.fault) ++growth;
            }
            left.blocked=right.blocked=true;
        }
    }
    batch.cross[chunk]=cross; batch.growth[chunk]=growth; batch.enemy[chunk]=enemy;
    batch.appends[chunk]=appends;
    batch.processed[chunk]=completed;
}
// The descriptor is fixed small state; all pointed-to storage belongs to one activation.
U words[WordCount];
U sourceWords[SourceWordCount];
U phaseWords[PhaseWordCount];
U effectWords[EffectWordCount];
U pipelineWords[PipelineWordCount];
U tailWords[TailWordCount];
U orderWords[OrderWordCount];
U stallWords[StallWordCount],stageStalls[StallWordCount/2];
U worstWords[WorstWordCount],stageRecord[WorstStride],stageInline[13],stageTick;
U packetWords[PacketWordCount];
U foldWords[FoldWordCount];
U reciprocalWords[ReciprocalWordCount];
U projectionWords[ProjectionWordCount];
// Cost hints only. Packet lengths and stable outgoing prefixes are always
// measured afresh. No remembered count can admit, skip or duplicate a row.
constexpr U kBlock=64;
U blockCost[131072/kBlock],blockContacts[131072/kBlock],previousPrimary;
volatile LONG diagnosticClaim;
// Most recent stage's plan rows and Predict calls (ContactPlans); reset at every stage entry.
U planRows,planPredicted;
U registryMapBuilds,registryMapHits;
struct RegistryMapCache {
    bool valid;
    void* manager;
    B **primary,**secondary;
    U primaryCount,secondaryCount,mergedCount;
} registryMap;
bool faulted;
LARGE_INTEGER frequency;

template<class T> T& At(void* p,U offset) { return *reinterpret_cast<T*>(static_cast<B*>(p)+offset); }
U Address(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
U V(U p) { return p+binding.image_delta; }
__forceinline float Add(float a,float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a),_mm_set_ss(b))); }
__forceinline float Sub(float a,float b) { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a),_mm_set_ss(b))); }
__forceinline float Mul(float a,float b) { return _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(a),_mm_set_ss(b))); }
__forceinline float Div(float a,float b) { return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a),_mm_set_ss(b))); }
float Abs(float value) {
    __asm { fld value }
    __asm { fabs }
    __asm { fstp value }
    return value;
}
// COMISS/JA is false for unordered inputs, exactly as the native rejection branches.
__forceinline bool Greater(float a,float b) {
    return _mm_comigt_ss(_mm_set_ss(a),_mm_set_ss(b))!=0;
}
U Cell(float value,Job& j) {
    float scaled=Mul(j.scale,value), half=-0.5f;
    int rounded;
    __asm { fld scaled }
    __asm { fadd st(0),st(0) }
    __asm { fadd half }
    __asm { fistp rounded }
    // Native SAR followed by unsigned ADD/CMOVAE: negative overflow clamps high.
    U coordinate=static_cast<U>(rounded>>1)+j.origin;
    return coordinate<j.maximum ? coordinate : j.maximum;
}
U Slot(B* rec) {
    U h=(Address(rec)>>4)*2654435761u & (kHash-1);
    while (arena->pointerHash[h]) {
        U slot=arena->pointerHash[h]-1;
        if (arena->rec[slot]==rec) return slot;
        h=(h+1)&(kHash-1);
    }
    return kRecords;
}
void Fail(Job& j,U reason) { _InterlockedCompareExchange(&j.failure,static_cast<LONG>(reason),0); }
void RefuseCapacity(Job& j,U reason,ULONGLONG observed,U bound,U record=0xffffffffu,U detail=0xffffffffu) {
    if (_InterlockedCompareExchange(&j.failure,CapacityFallbacks,0)) return;
    j.refusalReason=reason; j.refusalObserved=observed; j.refusalBound=bound;
    j.refusalRecord=record; j.refusalDetail=detail;
}
void ResetDiagnostic() {
    diagnosticClaim=0;
    for (U i=DiagnosticReason;i<=DiagnosticExpectedRecord;++i) words[i]=0;
}
void PublishRefusal(const Job& j,bool auditRetried) {
    const U nodeIssue=words[DiagnosticReason];
    words[DiagnosticReason]=0;
    words[DiagnosticRecord]=j.refusalReason?j.refusalRecord:0xffffffffu;
    words[DiagnosticNode]=static_cast<U>((std::min)(j.refusalObserved,ULONGLONG(0xffffffffu)));
    words[DiagnosticType]=j.refusalBound;
    words[DiagnosticVtable]=j.refusalReason?j.refusalDetail:0xffffffffu;
    words[DiagnosticOwner]=j.phase;
    words[DiagnosticPayload]=(j.fullIdentity?RefusalFullIdentity:0u) |
        (j.terminal?RefusalTerminal:0u) | (j.owned?RefusalOwned:0u) |
        (j.forceNative?RefusalNativeRequested:0u) | (auditRetried?RefusalAuditRetried:0u) |
        (j.rebuild?RefusalRebuild:0u) | (j.refusalObserved>0xffffffffu?RefusalCountSaturated:0u);
    words[DiagnosticId]=static_cast<U>(j.failure);
    words[DiagnosticCell]=j.owned?SourceOwned:SourceNativeAudit;
    words[DiagnosticExpectedRecord]=nodeIssue;
    // Dispatch has drained: no worker can still be filling this attempt's receipt.
    words[DiagnosticReason]=j.refusalReason?j.refusalReason:StagePrewriteRefusal;
}
int Fault(Job& j,U code) {
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&words[Faults]));
    _InterlockedExchange(reinterpret_cast<volatile LONG*>(&words[LastException]),static_cast<LONG>(code));
    Fail(j,StickyFallbacks);
    return EXCEPTION_EXECUTE_HANDLER;
}
ULONGLONG Clock() {
    if (!kntwr_attribution::enabled) return 0;
    LARGE_INTEGER value; QueryPerformanceCounter(&value); return value.QuadPart;
}
U Micros(ULONGLONG start) {
    if (!kntwr_attribution::enabled) return 0;
    return static_cast<U>((Clock()-start)*1000000/frequency.QuadPart);
}
// Owner-only stage clock. Difference cumulative microseconds rather than
// rounding each interval; nested dispatches are removed once, including joins.
struct OwnerClock {
    ULONGLONG start;
    U dispatch,mark;
    PipelineWord part;
    void Finish(U elapsed) {
        const U exclusive=elapsed-(pipelineWords[DispatchUs]-dispatch);
        pipelineWords[part]+=exclusive-mark;
        mark=exclusive;
    }
    void Next(PipelineWord next) {
        if (!kntwr_attribution::enabled) return;
        Finish(Micros(start)); part=next;
    }
} ownerClock;
ULONGLONG ThreadClock() {
    if (!kntwr_attribution::enabled) return 0;
    FILETIME created,exited,kernel,user;
    if (!GetThreadTimes(GetCurrentThread(),&created,&exited,&kernel,&user)) {
        _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&words[ThreadClockFailures]));
        return 0;
    }
    return (static_cast<ULONGLONG>(kernel.dwHighDateTime)<<32)+kernel.dwLowDateTime+
        (static_cast<ULONGLONG>(user.dwHighDateTime)<<32)+user.dwLowDateTime;
}
struct Timing { ULONGLONG wall,cpu,workers; };
Timing Begin(Job& j) { return {Clock(),ThreadClock(),j.workerCpu}; }
void End(Job& j,const Timing& t,U wall,U cpu) {
    if (!kntwr_attribution::enabled) return;
    words[wall]+=Micros(t.wall);
    ULONGLONG now=ThreadClock();
    if (now>=t.cpu) words[cpu]+=static_cast<U>((now-t.cpu+j.workerCpu-t.workers)/10);
}
void Diagnose(U reason,U record,B* node,U cell) {
    if (_InterlockedCompareExchange(&diagnosticClaim,1,0)) return;
    B* r=record<kRecords?arena->rec[record]:nullptr;
    words[DiagnosticRecord]=record;
    words[DiagnosticNode]=Address(node);
    words[DiagnosticType]=node?At<U>(node,0):0;
    words[DiagnosticVtable]=r?At<U>(r,0):0;
    words[DiagnosticOwner]=node?At<U>(node,12):0;
    words[DiagnosticPayload]=node?At<U>(node,8):0;
    words[DiagnosticId]=node?At<U>(node,4):0;
    words[DiagnosticCell]=cell;
    words[DiagnosticExpectedRecord]=Address(r);
    // Publish the first complete node diagnostic of this attempt.
    _InterlockedExchange(reinterpret_cast<volatile LONG*>(&words[DiagnosticReason]),static_cast<LONG>(reason));
}
U NodeCell(Job& j,B* node) {
    U offset=At<U>(node,24)-Address(j.nativeCells);
    return !(offset&3) && offset/4<j.cells?offset/4:0xffffffffu;
}
void MarkCell(Job& j,U cell) {
    if (cell<j.cells && !_InterlockedExchange(reinterpret_cast<volatile LONG*>(&arena->badCell[cell]),1)) {
        U at=static_cast<U>(_InterlockedIncrement(&arena->badCount))-1;
        arena->badList[at]=cell;
    }
}
void CheckNodes(Job& j,U i,B* r,B* nodes,U l,U rgt,U t,U b) {
    Arena& a=*arena;
    U n=0;
    for (U y=t;y<=b;++y) for (U x=l;x<=rgt;++x,++n) {
        U cell=(y<<j.shift)+x; B* node=nodes+n*0x1c; U reason=0;
        if (At<U>(node,0)!=8) reason=OwnType;
        else if (At<U>(node,4)!=a.serial[i]) reason=OwnId;
        else if (At<B*>(node,8)!=r+0x30) reason=OwnPayload;
        else if (At<B*>(node,12)!=r) reason=OwnOwner;
        else if (At<U*>(node,24)!=j.nativeCells+cell) reason=OwnCell;
        if (reason) {
            if (j.owned) { Diagnose(reason,i,node,cell); Fail(j,LayoutFallbacks); return; }
            a.nativeRecord[i]=1; Diagnose(reason,i,node,cell);
            MarkCell(j,cell); MarkCell(j,NodeCell(j,node));
        }
    }
}
void Gather(Job& j,U i,U& reused,U& recomputed) {
    Arena& a=*arena; B* r=a.rec[i];
    if (!j.owned) {
        a.auditLeft[i]=a.auditTop[i]=1; a.auditRight[i]=a.auditBottom[i]=0; // Empty inclusive rectangle.
        a.nativeRecord[i]=0;
    }
    if (!j.project) {
        if (i<j.primaryCount)
            a.first[i]=a.span[i]=a.nativeRecord[i]=a.accepted[i]=a.shaped[i]=0;
        a.incomingCount[i]=0;
        a.labelDirty[i]=0;
    }
    a.rank[i]=0xffffffffu;
    // Owned CSR slots are positional: the merged registry slot must still hold the published record.
    if (j.owned && j.view->record[i]!=Address(r)) { Diagnose(OwnOwner,i,nullptr,0xffffffffu); Fail(j,LayoutFallbacks); return; }
    if (!r) {
        a.active[i]=a.flags[i]=0;
        if (j.rows) j.rows[i]={};
        return;
    }
    const U serial=At<U>(r,0x2c);
    a.exclusion[i]=At<U>(r,0x3c);
    if (serial>=kntwr_contact::kAvoidSerialCap) {
        _InterlockedExchange(&j.terminal,1);
        RefuseCapacity(j,CapacityRecordSerial,serial,kntwr_contact::kAvoidSerialCap-1,i); return;
    }
    const B active=At<B>(r,0x30);
    const U flags=At<U>(r,0x38);
    // Inactive records are never queries. The legacy target path also
    // checks active==1 before consuming flags; projected targets use cell.
    if (!j.project) {
        a.auditSerial[i]=serial; a.active[i]=active;
        a.flags[i]=active?flags:0;
    }
    const B done=At<B>(r,0x40);
    if (!j.rows) a.done[i]=done;
    a.labels[i]=At<U>(r,0x88);
    U count=At<U>(r,0xac);
    // Identity/membership are validated; eligibility and numerics below are captured live.
    bool changed=j.owned && j.view->inserted[i]!=count;
    if (j.owned && (j.view->serial[i]!=serial || (changed && !j.repair))) {
        Diagnose(j.view->serial[i]!=serial?OwnId:OwnCoverage,i,nullptr,0xffffffffu);
        Fail(j,LayoutFallbacks); return;
    }
    if (j.rows && !count) j.rows[i]={};
    if (!count) {
        if (j.project) a.flags[i]=active ? flags&0x27 : 0;
        if (changed) a.incomingFirst[_InterlockedIncrement(&j.changes)-1]=i;
        return;
    }
    const U team=At<U>(r,0x44);
    const B adjust=At<B>(r,0x5c);
    if (!j.rows) { a.team[i]=team; a.adjust[i]=adjust; }
    const U shape=At<U>(r,0x60);
    const B fixed=At<B>(r,0x66);
    if (j.project) {
        // No independent active, fixed, or unshaped metadata columns. A
        // nonzero active byte admits a query, but only 1 admits a target.
        a.flags[i]=(active ? flags&0x27 : 0) | (fixed ? kFixedAny : 0) |
                   (fixed==1 ? kFixedOne : 0) | (shape ? kHasShape : 0);
    } else a.fixed[i]=fixed;
    if (!j.project || shape) {
        a.shape[i]=shape;
        a.heading[i]=At<uint16_t>(r,0x64);
    }
    float x=At<float>(r,0x48), y=At<float>(r,0x4c), z=At<float>(r,0x50);
    float extent=At<float>(r,0x54), baseRadius=At<float>(r,0x58);
    a.mass[i]=At<float>(r,0x68); a.inverse[i]=At<float>(r,0x6c);
    if (count>kMembers) { RefuseCapacity(j,CapacityRecordMemberships,count,kMembers,i); return; }
    if (j.owned && j.view->inserted[i] && j.view->node_type[i]!=8) { Diagnose(OwnType,i,nullptr,0xffffffffu); Fail(j,LayoutFallbacks); return; }
    // A high-serial world may refresh changed rows, but never a different identity.
    if (j.owned) {
        const kntwr_loco::GridView& v=*j.view;
        if (memcmp(&x,&v.x[i],sizeof(float)) || memcmp(&y,&v.y[i],sizeof(float)) ||
            memcmp(&z,&v.z[i],sizeof(float)) || memcmp(&extent,&v.extent[i],sizeof(float)) ||
            memcmp(&baseRadius,&v.radius[i],sizeof(float))) {
            if (!j.repair) { Diagnose(OwnCoverage,i,nullptr,0xffffffffu); Fail(j,LayoutFallbacks); return; }
            changed=true;
        }
    } else {
        a.auditX[i]=x; a.auditY[i]=y; a.auditZ[i]=z;
        a.auditExtent[i]=extent; a.auditRadius[i]=baseRadius;
    }
    B* nodes=At<B*>(r,0xa8);
    const U cap=At<U>(r,0xb0);
    U l,rgt,t,b;
    // The incremental publication already rounded this exact pose with
    // the same grid, bump and FP controls. It never authorizes node memory;
    // the live header audit below runs for every inserted row.
    const bool reuse=j.project && !changed && j.view->sig_bump[i]==U(adjust==1) &&
        j.view->sig_nodes[i]==Address(nodes) && j.view->sig_cap[i]==cap && nodes;
    if (reuse) {
        l=a.left[i]; rgt=a.right[i]; t=a.top[i]; b=a.bottom[i];
        ++reused;
    } else {
        float radius=adjust==1 ? Add(baseRadius,j.bump) : baseRadius;
        l=Cell(Sub(x,radius),j); rgt=Cell(Add(x,radius),j);
        t=Cell(Sub(z,radius),j); b=Cell(Add(radius,z),j);
        ++recomputed;
    }
    if (l>rgt || t>b || rgt>j.maximum || b>j.maximum || count>cap ||
        (rgt-l+1)*(b-t+1)!=count) {
        if (j.owned) { Diagnose(OwnCoverage,i,nodes,0xffffffffu); Fail(j,LayoutFallbacks); return; }
        a.nativeRecord[i]=1; Diagnose(OwnCoverage,i,nodes,NodeCell(j,nodes));
        // A lagging/mismatched geometry snapshot must not hide contacts in its actual native cells.
        for (U n=0;n<count;++n) MarkCell(j,NodeCell(j,nodes+n*0x1c));
        return;
    }
    if (j.rows) {
        const U mask=active==1 ? flags&7 : 0;
        const U packed=l|(t<<10)|(mask<<20)|(adjust==1?kAdjusted:0)|(done?kDone:0);
        j.rows[i]={x,z,baseRadius,packed,0xffffffffu,team};
        // Compact rows retire the team and adjustment columns. Capture the
        // velocity alongside the label instead of fetching each soldier again.
        if (j.fold) { j.vx[i]=At<float>(r,0x80); j.vz[i]=At<float>(r,0x84); }
    }
    // The published inclusive bounds must equal the live geometry, or the borrowed CSR is stale.
    if (j.owned && !reuse && (j.view->left[i]!=l || j.view->right[i]!=rgt || j.view->top[i]!=t || j.view->bottom[i]!=b)) {
        if (!j.repair) { Diagnose(OwnCoverage,i,nodes,0xffffffffu); Fail(j,LayoutFallbacks); return; }
        changed=true;
    }
    if (changed) {
        a.incomingFirst[_InterlockedIncrement(&j.changes)-1]=i;
        a.auditX[i]=x; a.auditY[i]=y; a.auditZ[i]=z;
        a.auditExtent[i]=extent; a.auditRadius[i]=baseRadius;
    }
    if (!j.owned || changed) {
        a.auditLeft[i]=l; a.auditRight[i]=rgt; a.auditTop[i]=t; a.auditBottom[i]=b;
    }
    CheckNodes(j,i,r,nodes,l,rgt,t,b);
}
// Phase B selection and packet numerics consume one immutable dispatch snapshot.
struct Input {
    U slot;
#define COLLIDE_INPUT(name, type, field, offset) \
    __forceinline type name() const { return static_cast<type>(arena->field[slot]); }
    COLLIDE_INPUT(active,B,active,0x30)
    COLLIDE_INPUT(exclusion,U,exclusion,0x3c)
    COLLIDE_INPUT(flags,U,flags,0x38)
    COLLIDE_INPUT(team,U,team,0x44)
    COLLIDE_INPUT(shape,U,shape,0x60)
    COLLIDE_INPUT(adjust,B,adjust,0x5c)
    COLLIDE_INPUT(fixed,B,fixed,0x66)
    COLLIDE_INPUT(heading,uint16_t,heading,0x64)
    COLLIDE_INPUT(x,float,x,0x48)
    COLLIDE_INPUT(y,float,y,0x4c)
    COLLIDE_INPUT(z,float,z,0x50)
    COLLIDE_INPUT(extent,float,extent,0x54)
    COLLIDE_INPUT(radius,float,radius,0x58)
    COLLIDE_INPUT(mass,float,mass,0x68)
    COLLIDE_INPUT(inverse,float,inverse,0x6c)
#undef COLLIDE_INPUT
};
struct PacketCursor { U next,end,rejected,mirrors; };
template<bool Compact> __forceinline U MakePacket(Job& j,PacketCursor& cursor,U i,U s,U cell,U querySerial) {
    Arena& a=*arena; Input r={i}, n={s};
    if (!Compact && ((n.active()!=1) | (r.exclusion()==a.serial[s]) | (n.exclusion()==querySerial))) return 0xffffffffu;
    U rt=Compact?j.rows[i].team:r.team(),st=Compact?j.rows[s].team:j.owned?n.team():a.cellTeam[cell];
    bool both=(rt!=0)&(st!=0),different=both&(rt!=st);
    U mask=both?(different?2u:1u):4u;
    const U otherFlags=Compact?j.rows[s].cell>>20:j.owned?n.flags():a.cellFlags[cell];
    if (!(r.flags()&otherFlags&mask)) return 0xffffffffu;
    float rr=Compact?j.rows[i].radius:r.radius(), rs=Compact?j.rows[s].radius:a.cellRadius[cell];
    if (different) {
        if (Compact?j.rows[i].adjusted():r.adjust()==1) rr=Add(rr,j.bump);
        if (Compact?j.rows[s].adjusted():n.adjust()==1) rs=Add(rs,j.bump);
    }
    float dx=Sub(Compact?j.rows[s].x:a.cellX[cell],Compact?j.rows[i].x:r.x());
    float dz=Sub(Compact?j.rows[s].z:a.cellZ[cell],Compact?j.rows[i].z:r.z());
    float sum=Add(rs,rr), threshold=Mul(sum,sum);
    // Squared-axis AABB rejection is conservative even for negative radii, overflow,
    // subnormals and unordered values. Keep the native MUL/ADD order for admitted pairs.
    float dx2=Mul(dx,dx),dz2=Mul(dz,dz);
    if (!Compact && (Greater(dx2,threshold) || Greater(dz2,threshold))) return 0xffffffffu;
    float distance=Add(dz2,dx2);
    if (!Greater(threshold,distance)) return 0xffffffffu;
    // Masked MXCSR and per-chunk restoration make these speculative plane
    // tests unobservable. Pull the cold serial columns only on an overlap.
    if (Compact && ((r.exclusion()==a.serial[s]) | (n.exclusion()==querySerial))) return 0xffffffffu;
    float dy=Sub(r.y(),n.y());
    if (!Greater(Greater(0,dy)?r.extent():n.extent(),Abs(dy))) return 0xffffffffu;
    // With two null shapes the original leaf returns zero without touching the threshold.
    const U shapeR=j.project && !(r.flags()&kHasShape)?0:r.shape();
    const U shapeS=j.project && !(n.flags()&kHasShape)?0:n.shape();
    if (shapeR | shapeS) {
        ++a.shaped[i];
        using Radius = unsigned char (__cdecl*)(float*,U,U,float,float,float,float,U,U);
        // 81A6B1, 81A712 and 81A738 consume a heading only for a non-null shape.
        if (reinterpret_cast<Radius>(V(0x81a670))(&threshold,shapeR,shapeS,dx,dz,rr,rs,
                shapeR?r.heading():0,shapeS?n.heading():0) &&
            !Greater(threshold,distance)) return 0xffffffffu;
    }
    if (cursor.next==cursor.end) {
        cursor.next=static_cast<U>(_InterlockedExchangeAdd(&j.contactCount,static_cast<LONG>(j.tile)));
        cursor.end=cursor.next+j.tile;
    }
    U index=cursor.next++;
    if (index>=kNoPacket+kChunks*(kTile-1)) {
        _InterlockedExchange(&j.terminal,1);
        RefuseCapacity(j,CapacityContactLinks,static_cast<ULONGLONG>(index)+1,kNoPacket,i,s);
        return 0xffffffffu;
    }
    // Finish acceptance counting on overflow, but never touch a packet beyond the
    // admitted arena. The owner reports the exact demand after the dispatch barrier
    // and candidate-bound fold; no incoming/reduction/Apply phase can run on this pass.
    if (index>=j.packetSlots) return 0xffffffffu;
    Packet& p=a.packets[index]; p.other=s;
    float weight=Mul(r.inverse(),n.mass());
    if (j.project ? (n.flags()&kFixedOne)!=0 : n.fixed()==1) weight=j.one;
    else if (different) {
        if (Compact?j.rows[i].adjusted():r.adjust()==1) weight=Mul(weight,j.weightR);
        if (Compact?j.rows[s].adjusted():n.adjust()==1) weight=Mul(weight,j.weightS);
    }
    float q=Sub(Greater(distance,j.crossover)?Div(threshold,distance):Mul(threshold,j.farScale),j.one);
    float minimum=_mm_cvtss_f32(_mm_min_ss(_mm_set_ss(weight),_mm_set_ss(j.one)));
    float maximum=_mm_cvtss_f32(_mm_max_ss(_mm_set_ss(weight),_mm_set_ss(j.one)));
    float owner=Mul(minimum,q), neighbor=Div(q,maximum);
    p.px=Mul(owner,dx); p.pz=Mul(owner,dz); p.nx=Mul(neighbor,dx); p.nz=Mul(neighbor,dz);
    p.dx=dx; p.dz=dz; p.flags=(kNoPacket<<2)|1|(different?2:0);
    return index;
}
bool Seen(U id) { return (arena->seen[id>>5]&(1u<<(id&31)))!=0; }
void See(U id) { arena->seen[id>>5]|=1u<<(id&31); }
bool Enqueue(Job& j,U id,U& queued) {
    if (id>=j.primaryCount || Seen(id)) return true;
    if (queued>=j.workCount || !arena->rec[id]) { Fail(j,LayoutFallbacks); return false; }
    See(id); arena->order[queued++]=id;
    return true;
}
// Pair accounting is never a shared atomic: the owner's running total (serial native-record counts, then the
// per-chunk totals folded after the PacketPhase barrier) and each chunk's private tally are plain words with a
// single writer. `total` never exceeds kPairs on entry, so the subtraction cannot wrap; exactly kPairs is accepted.
bool AccountCandidates(Job& j,U& total,U count,U reason,U record,U detail) {
    if (count>kPairs-total) {
        RefuseCapacity(j,reason,static_cast<ULONGLONG>(total)+count,kPairs,record,detail); return false;
    }
    total+=count;
    return true;
}
// The rebuild instantiation runs on the owner, before ranks exist; the packet instantiation
// streams each query once in parallel. Compile-time selection adds no per-pair indirect call.
// `tally`: rebuild = BFS queue length; packet = candidate total of the calling chunk only (its sole writer),
// bounded by kPairs; every owner addition is checked before it can wrap.
template<bool Rebuild,bool Compact=false,bool Reciprocal=false> bool Enumerate(Job& j,U chunk,U i,U& tally,PacketCursor* cursor=nullptr) {
    Arena& a=*arena;
    if (!Rebuild) a.first[i]=kNoPacket;
    if (!a.rec[i] || !(a.flags[i]&3) || a.nativeRecord[i] ||
        (j.owned && !j.inserted[i])) { a.span[i]=0; return true; }
    U epoch=0;
    U* stamps=nullptr;
    if (!j.owned) {
        epoch=++a.epochs[chunk]; stamps=a.stamps+chunk*kRecords;
        if (!epoch) { memset(stamps,0,kRecords*sizeof(U)); epoch=++a.epochs[chunk]; }
    }
    U count=0,previous=kNoPacket;
    for (U y=a.top[i];y<=a.bottom[i];++y) for (U x=a.left[i];x<=a.right[i];++x) {
        const U cell=(y<<j.shift)+x;
        U first,last; const U* occupant;
        if (j.owned && (!j.changes || !a.cellDense[cell])) {
            // Borrowed CSR, read-only: compact cell -> [offsets[k],offsets[k+1]) of view slot indices.
            const kntwr_loco::GridView& v=*j.view;
            const U dense=v.cell_dense[cell];
            if (!dense || dense>v.cells) { Fail(j,LayoutFallbacks); a.span[i]=0; return false; }
            first=v.offsets[dense-1]; last=v.offsets[dense]; occupant=v.occupants;
            if (last<first || last>v.memberships) { Fail(j,LayoutFallbacks); a.span[i]=0; return false; }
        } else {
            const U dense=a.cellDense[cell]-1;
            first=a.starts[dense]; last=first+a.counts[dense]; occupant=a.csr;
        }
        // In the first column (row), every occupant qualifies along x (y).
        // In later cells only a neighbour beginning at this coordinate can
        // first meet us. Test the two packed fields with one masked compare.
        const U axes=Compact ? ((x==a.left[i]?0u:1023u)|(y==a.top[i]?0u:1023u<<10)) : 0;
        const U key=x|(y<<10);
        for (U n=first;n<last;++n) {
            U s=occupant[n];
            // Gather already checked every borrowed occupant, and RepairView
            // admits only audited live slots. With registry ranks, a ranked
            // lower slot owns both visits. Holes and unranked destinations
            // are never queried, so still test those in either direction.
            if (!Reciprocal && s>=j.count) { Fail(j,LayoutFallbacks); a.span[i]=0; return false; }
            if (Reciprocal ? (s<=i && a.rank[s]!=kEnd) : s==i) continue;
            if (Compact) {
                if ((key^j.rows[s].cell)&axes) continue;
            } else if (j.owned) {
                // Validated memberships are rectangles. Their first shared cell in row-major
                // query order is max(left),max(top): exactly the old first-seen dedup, without
                // a random epoch-table write for every visited neighbor.
                if (x!=(std::max)(a.left[i],a.left[s]) || y!=(std::max)(a.top[i],a.top[s])) continue;
            } else {
                if (stamps[s]==epoch) continue;
                stamps[s]=epoch;
            }
            if (Reciprocal) {
                // Both rectangles have the same first shared cell. Account
                // the reverse even if the forward packet fails eligibility.
                const U mirror=j.rows[s].rank!=kEnd;
                cursor->mirrors+=mirror;
                count+=1+mirror;
            } else if (++count>kPairs) { RefuseCapacity(j,CapacityQueryPairs,count,kPairs,i,chunk); return false; }
            if (Rebuild) {
                if (!Enqueue(j,j.fullIdentity?s:(a.serial[s]&0xffff),tally)) return false;
            } else {
                // Count even ineligible/rejected candidates, but never allocate storage for them.
                const bool reject=Compact?((j.rows[s].cell&kDone)!=0 || (!Reciprocal && j.rows[s].rank<a.rank[i])):
                    (a.done[s] || a.rank[s]<a.rank[i]);
                if ((!Reciprocal && a.rank[i]==0xffffffffu) || reject) { ++cursor->rejected; continue; }
                U index=MakePacket<Compact>(j,*cursor,i,s,n,a.serial[i]);
                if (j.failure) return false;
                if (index==0xffffffffu) continue;
                if (previous==kNoPacket) a.first[i]=index;
                else a.packets[previous].flags=(a.packets[previous].flags&kPacketFlagMask)|(index<<2);
                previous=index;
                ++a.accepted[i];
                if (j.linked && !j.project) _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&a.incomingCount[s]));
            }
        }
    }
    a.span[i]=count;
    return Rebuild || AccountCandidates(j,tally,count,CapacityChunkPairs,i,chunk);
}
void Reduce(Job& j,U i) {
    Arena& a=*arena;
    U accepted=i<j.primaryCount?a.accepted[i]:0;
    if (!a.rec[i] || (!accepted && !a.incomingCount[i])) return;
    B* r=a.rec[i];
    float x=At<float>(r,0x70),z=At<float>(r,0x74),ax=At<float>(r,0x78),az=At<float>(r,0x7c);
    // Private per-record registers; deterministic outgoing-first, then incoming candidate order.
    for (U n=0;n<accepted;++n) {
        const Packet& p=a.packets[a.outgoing[a.acceptedFirst[i]+n]];
        x=Sub(x,p.px); z=Sub(z,p.pz); ax=Add(ax,Abs(p.px)); az=Add(az,Abs(p.pz));
    }
    const auto add=[&](U packet) {
        const Packet& p=a.packets[packet];
        x=Add(x,p.nx); z=Add(z,p.nz); ax=Add(ax,Abs(p.nx)); az=Add(az,Abs(p.nz));
    };
    if (j.project && j.linked) {
        // The last ordinal + 1 identifies both the tail and a nonempty chain.
        const U tail=a.incomingCount[i];
        if (tail) for (U n=a.incomingFirst[i];;n=a.incoming[n]) {
            add(a.outgoing[n]);
            if (n+1==tail) break;
        }
    } else for (U n=0;n<a.incomingCount[i];++n) add(a.incoming[a.incomingFirst[i]+n]);
    if (j.fold) {
        At<float>(r,0x70)=x; At<float>(r,0x74)=z;
        At<float>(r,0x78)=ax; At<float>(r,0x7c)=az;
        return;
    }
    a.sum70[i]=x; a.sum74[i]=z; a.sum78[i]=ax; a.sum7c[i]=az;
    // Packet generation has consumed all geometry. The private audit columns (never
    // the borrowed grid) now hold velocity for the ordered redistribution pass.
    if (j.dense) { a.auditX[i]=At<float>(r,0x80); a.auditZ[i]=At<float>(r,0x84); }
}
void RedistributeAll(Job& j);
// Leave smaller ranges for late claims without paying for extra dispatches.
// The cumulative fraction t*(3-t)/2 ends at exactly 1. Only the boundaries
// change, never packet visitation, plan indexing or publication order.
ULONGLONG ChunkPrefix(const Job& j,U chunk,U chunks,ULONGLONG total) {
    if (j.rows && !binding.no_tail && chunks>=3*kLanes)
        return total*chunk*(3*chunks-chunk)/(2*chunks*chunks);
    return total*chunk/chunks;
}
// Split the dense record-order prefix sum by contacts, not records: melee runs cluster.
U PlanStart(const Job& j,U chunk) {
    if (j.linked) return j.planOffset[chunk];
    return static_cast<U>(ChunkPrefix(j,chunk,j.planChunks,j.acceptedTotal));
}
void PlanRange(Job& j,U chunk) {
    Arena& a=*arena;
    U at=PlanStart(j,chunk),end=PlanStart(j,chunk+1);
    if (at>=end) return;
    U i=j.linked ? j.planRecord[chunk] :
        static_cast<U>(std::upper_bound(a.acceptedFirst,a.acceptedFirst+j.primaryCount,at)-a.acceptedFirst)-1;
    // Use a private sparse range so the owner need not rescan unframed contacts.
    U* rows=j.sparse+at;
    U planned=0,deferred=0;
    bool nonPort=false,enemyFence=false,opaque=false;
    // In slot order these are exactly the final callback ordinals. Emit
    // directly from the two live pointers instead of decoding the outgoing
    // links and registry again during the label pass.
    U front=at,back=end,writes=0,avoid=0;
    for (;at<end && !j.failure;++i) {
        U last=j.linked ? at+a.accepted[i] : (std::min)(a.acceptedFirst[i]+a.accepted[i],end);
        if (at>=last) continue;
        if (!a.nativeRecord[i] && (a.flags[i]&3)) {
            B* r=a.rec[i];
            U packet=a.first[i];
            for (U n=at;n<last;++n) {
                auto& plan=a.plans[n];
                const Packet& pair=a.packets[j.linked?packet:a.outgoing[n]];
                U other=pair.other;
                if (j.linked) packet=pair.flags>>2;
                kntwr_contact::Predict(*j.contact,plan,r,a.rec[other],j.overlap);
                if ((j.effects || j.prepareStream) && plan.kind==kntwr_contact::KindDiffTeam)
                    kntwr_contact::PredictEnemyArm(*j.contact,plan,r,a.rec[other]);
                nonPort|=plan.kind!=kntwr_contact::KindPort;
                if (plan.kind==kntwr_contact::KindDiffTeam)
                    enemyFence|=!(plan.flags&kntwr_contact::FlagEnemyArm);
                else if (plan.kind!=kntwr_contact::KindPort) opaque=true;
                if (j.direct) {
                    using namespace kntwr_contact;
                    if (plan.kind==KindDiffTeam) batch.pending[--back]={&plan,r,a.rec[other]};
                    else {
                        batch.pending[front++]={&plan,r,a.rec[other]};
                        avoid+=(plan.flags&FlagAvoid)!=0;
                        writes+=!(plan.flags&FlagAvoid) && (plan.flags&(FlagWriteR|FlagWriteS));
                    }
                }
                if (plan.kind==kntwr_contact::KindDeferred) {
                    // The unfinished row holds registry slots until Predict replaces it.
                    plan.keyR=i; plan.keyS=other;
                    rows[deferred++]=n;
                }
            }
            planned+=last-at;
        }
        at=last;
    }
    if (j.direct) {
        auto& out=j.streamChunk[chunk];
        out.fences=end-back; out.writes=writes; out.avoid=avoid;
        out.tracker=front-j.planOffset[chunk]-writes-avoid;
    }
    j.nonPort[chunk]=nonPort;
    j.enemyFence[chunk]=enemyFence;
    j.opaque[chunk]=opaque;
    j.chunkPlanned[chunk]=planned-deferred;
    j.chunkDeferred[chunk]=deferred;
}
void AuditCell(Job& j,U cell);
void Commit(Job& j,U i,bool labels) {
    Arena& a=*arena; B* r=a.rec[i];
    if (!r) return;
    if (labels) {
        if (a.labelDirty[i]) {
            if (j.dense) { At<float>(r,0x80)=j.vx[i]; At<float>(r,0x84)=j.vz[i]; }
            At<U>(r,0x88)=a.labels[i];
        }
        if (a.rank[i]!=0xffffffffu) At<B>(r,0x40)=1;
    }
    if (j.fold) Reduce(j,i);
    else if ((i<j.primaryCount && a.accepted[i]) || a.incomingCount[i]) {
        At<float>(r,0x70)=a.sum70[i]; At<float>(r,0x74)=a.sum74[i];
        At<float>(r,0x78)=a.sum78[i]; At<float>(r,0x7c)=a.sum7c[i];
    }
}
// Reduce sees final packet counts for every query. Count by worklist chunk,
// not registry slot: the small chunk prefix then gives each commit job an
// exclusive interval of the original callback order.
void CountStream(Job& j,U chunk,U start,U end) {
    Arena& a=*arena;
    auto& out=j.streamChunk[chunk];
    for (U n=start;n<end && n<j.workCount;++n) {
        const U i=a.order[n];
        if (a.rank[i]==kEnd) continue;
        ++out.eligible;
        out.pairs+=a.span[i];
        out.first+=a.accepted[i];
    }
}
void BuildStream(Job& j,U chunk,U start,U end) {
    using namespace kntwr_contact;
    Arena& a=*arena;
    auto& out=j.streamChunk[chunk];
    U at=out.first;
    if (j.direct) at+=out.tracker+out.writes+out.avoid;
    else for (U n=start;n<end && n<j.workCount;++n) {
        const U i=a.order[n],first=a.acceptedFirst[i];
        for (U p=first;p<first+a.accepted[i];++p) {
            const auto& plan=a.plans[p];
            const bool defer=j.partition && plan.kind==KindDiffTeam;
            // Pack ordinary rows forward and enemy rows backward inside this
            // fixed work-order interval. Reverse traversal restores enemy order.
            const U limit=chunk+1<j.chunks?j.streamChunk[chunk+1].first:j.acceptedTotal;
            const U slot=defer ? limit-1-out.fences : at;
            batch.pending[slot]={&plan,a.rec[i],a.rec[a.packets[a.outgoing[p]].other]};
            if (plan.kind==KindPort) {
                if (plan.flags&FlagAvoid) ++out.avoid;
                else if (plan.flags&(FlagWriteR|FlagWriteS)) ++out.writes;
                else ++out.tracker;
            } else {
                if (defer) { ++out.fences; continue; }
                if (plan.kind==KindDiffTeam) ++out.enemy;
                else if (plan.kind==KindForeign) ++out.opaque;
                else ++out.unsupported;
                if (!(plan.flags&FlagEnemyArm)) j.sparse[out.first+out.fences++]=at;
            }
            ++at;
        }
    }
    // Only pure LAND rows can be checked concurrently with commit: CanBatch
    // reads identity and availability, never velocities, labels or processed bytes.
    if (j.clean && j.validate) {
        const U first=out.first;
        batch.offset[chunk]=first;
        batch.logs[chunk]=LogEffects(*j.contact,batch.pending+first,at-first,batch.runs+first);
        batch.valid[chunk]=at==first || batch.logs[chunk].runs!=0;
    }
}
void Body(Job& j,U chunk) {
    Arena& a=*arena;
    if (j.phase==TrackerPhase) { TrackChunk(chunk); return; }
    if (j.phase==RunPhase) { TrackRuns(chunk); return; }
    if (j.phase==ValidationPhase) {
        const U first=static_cast<U>(ULONGLONG(chunk)*batch.pendingCount/batch.chunks);
        const U last=static_cast<U>(ULONGLONG(chunk+1)*batch.pendingCount/batch.chunks);
        batch.offset[chunk]=first;
        if (j.effects) {
            batch.logs[chunk]=kntwr_contact::LogEffects(*j.contact,batch.pending+first,last-first,batch.runs+first);
            batch.valid[chunk]=batch.logs[chunk].runs!=0;
            return;
        }
        U n=first;
        for (;n<last;++n) {
            const auto& item=batch.pending[n];
            if (!kntwr_contact::CanBatch(*j.contact,*item.plan,item.r,item.s)) break;
        }
        batch.valid[chunk]=n==last;
        return;
    }
    // The borrowed CSR and its geometry are immutable before Gather. Cache writes
    // only this chunk's membership slots, never any gathered record column.
    if (j.phase==CachePhase || (j.phase==GatherPhase && j.fusedGather)) {
        U size=(j.view->memberships+j.chunks-1)/j.chunks;
        U first=chunk*size,last=(std::min)(first+size,j.view->memberships);
        for (U n=first;n<last;++n) {
            U s=j.view->occupants[n];
            if (s>=j.count) { Fail(j,LayoutFallbacks); return; }
            if (!j.rows) { a.cellX[n]=a.x[s]; a.cellZ[n]=a.z[s]; a.cellRadius[n]=a.radius[s]; }
        }
        if (j.phase==CachePhase) return;
    }
    if (j.phase==AuditPhase) {
        U size=(j.auditCount+j.chunks-1)/j.chunks,start=chunk*size,end=(std::min)(start+size,j.auditCount);
        for (U n=start;n<end && !j.failure;++n) AuditCell(j,a.occupied[n]);
        return;
    }
    if (j.phase==ContactPlanPhase) {
        if (j.linked && j.prepareStream && !j.direct) {
            const U start=chunk*j.chunkSize;
            CountStream(j,chunk,start,(std::min)(start+j.chunkSize,j.count));
        }
        PlanRange(j,chunk);
        return;
    }
    U start=chunk*j.chunkSize,end=(std::min)(start+j.chunkSize,j.count);
    if (j.prepareStream && j.phase==(j.fold?IncomingFillPhase:ReducePhase)) CountStream(j,chunk,start,end);
    if (j.balanced && (j.phase==PacketPhase || j.phase==IncomingFillPhase)) {
        start=j.packetStart[chunk]; end=j.packetStart[chunk+1];
    }
    if (j.phase==LabelCommitPhase && j.stream) BuildStream(j,chunk,start,end);
    if (j.phase==GatherPhase && !binding.no_stream) {
        U misses=0;
        if (!j.rebuild) for (U n=start;n<end && n<j.workCount;++n) {
            B* record=reinterpret_cast<B*>(j.work[n]);
            U previous=a.order[n];
            if (!binding.no_pipeline && previous<j.primaryCount && record && a.rec[previous]==record) continue;
            ++misses;
            const U slot=Slot(record);
            if (slot>=j.primaryCount) { Fail(j,LayoutFallbacks); return; }
            a.order[n]=slot;
        }
        j.orderMiss[chunk]=misses;
    }
    // Packet publishes per-chunk totals. Incoming expands the chunk prefix
    // directly into the dense outgoing list, including zero-contact records.
    U pairs=0,shaped=0,contacts=j.phase==IncomingFillPhase?j.chunkContacts[chunk]:0;
    U hits=0,cost=0,blockCount=0;
    U reused=0,recomputed=0,eligible=0;
    if (j.phase==GatherPhase && j.project && start<end) {
        const U bytes=(end-start)*sizeof(U);
        memset(a.incomingCount+start,0,bytes);
        memset(a.labelDirty+start,0,end-start);
        memset(a.nativeRecord+start,0,bytes);
        if (start<j.primaryCount) {
            const U primaryBytes=((std::min)(end,j.primaryCount)-start)*sizeof(U);
            memset(a.accepted+start,0,primaryBytes);
            memset(a.shaped+start,0,primaryBytes);
        }
    }
    ULONGLONG membership=0;
    bool permuted=false;
    PacketCursor cursor{};
    for (U i=start;i<end && !j.failure;++i) {
        // Query metadata is primary-sized; secondary registry records are destinations only.
        if (i>=j.primaryCount && (j.phase==NativeClassifyPhase ||
            j.phase==PacketPhase || j.phase==IncomingFillPhase)) continue;
        if (j.phase==GatherPhase) {
            Gather(j,i,reused,recomputed);
            // For complete full-ID rebuilds the registry is already a unique
            // permutation. Assign both directions in the same gather chunk;
            // the old work vector is output-only until numeric admission.
            if (j.slotOrder && i<j.primaryCount) {
                if (!a.rec[i]) { Fail(j,LayoutFallbacks); return; }
                a.order[i]=i;
                if ((a.flags[i]&3)) a.rank[i]=i;
            }
            // The previous scatter cursor is an inverse-rank hint only. Check
            // against today's work pointer, not an order slot another lane writes.
            else if (!binding.no_stream && !j.rebuild && i<j.primaryCount && a.rec[i]) {
                const U n=a.incomingCursor[i];
                if (n<j.workCount && j.work[n]==Address(a.rec[i])) {
                    ++hits;
                    if ((a.flags[i]&3)) a.rank[i]=n;
                }
            }
            if (j.rows) {
                j.rows[i].rank=a.rank[i];
                if (a.rec[i]) membership+=j.view->inserted[i];
                if (!j.rebuild && i<j.workCount && a.order[i]!=i) permuted=true;
            }
        }
        else if (j.phase==PacketPhase) {
            if (a.nativeRecord[i]) continue;
            if (j.reciprocal) {
                eligible+=a.rank[i]!=kEnd;
                Enumerate<false,true,true>(j,chunk,i,pairs,&cursor);
            }
            else if (j.rows) Enumerate<false,true>(j,chunk,i,pairs,&cursor);
            else Enumerate<false>(j,chunk,i,pairs,&cursor);
            if (j.balanced) {
                cost+=2+a.span[i]+4*a.accepted[i];
                blockCount+=a.accepted[i];
                if ((i+1)%kBlock==0 || i+1==j.primaryCount) {
                    blockCost[i/kBlock]=cost;
                    blockContacts[i/kBlock]=blockCount;
                    cost=blockCount=0;
                }
            }
            if (!binding.no_stream) {
                contacts+=a.accepted[i];
                shaped+=a.shaped[i];
            }
        }
        else if (j.phase==IncomingFillPhase) {
            if (!binding.no_stream) {
                a.acceptedFirst[i]=contacts;
                contacts+=a.accepted[i];
            }
            if (a.nativeRecord[i] || !a.accepted[i]) continue;
            U at=a.acceptedFirst[i],index=a.first[i];
            for (U n=0;n<a.accepted[i];++n) {
                if (index>=j.packetSlots) { Fail(j,LayoutFallbacks); return; }
                const Packet& packet=a.packets[index];
                a.outgoing[at++]=index;
                if (!j.linked || j.project) _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&a.incomingCount[packet.other]));
                index=packet.flags>>2;
            }
            if (index!=kNoPacket) { Fail(j,LayoutFallbacks); return; }
        } else if (j.phase==ReducePhase) {
            Reduce(j,i);
            if (!binding.no_stream && i<j.workCount) a.incomingCursor[a.order[i]]=i;
        }
        else if (j.phase==CommitPhase || j.phase==LabelCommitPhase) {
            Commit(j,i,j.phase==LabelCommitPhase);
            if (j.fold && i<j.workCount) a.incomingCursor[a.order[i]]=i;
            if (j.rebuild && !binding.no_stream && i<j.workCount) j.work[i]=Address(a.rec[a.order[i]]);
        }
        else if (j.phase==NativeClassifyPhase) {
            for (U y=a.top[i];y<=a.bottom[i];++y) for (U x=a.left[i];x<=a.right[i];++x)
                if (a.badCell[(y<<j.shift)+x]) a.nativeRecord[i]=1;
        }
    }
    if (j.phase==GatherPhase) {
        if (j.project) {
            j.reused[chunk]=reused;
            j.recomputed[chunk]=recomputed;
        }
        j.rankHits[chunk]=hits;
        j.membership[chunk]=membership;
        j.permuted[chunk]=permuted;
    }
    // One store per chunk, read by the owner only after the dispatch barrier.
    if (j.phase==PacketPhase) {
        j.chunkPairs[chunk]=pairs;
        j.eligible[chunk]=eligible;
        j.chunkContacts[chunk]=contacts;
        j.chunkShaped[chunk]=shaped;
        j.unused[chunk]=cursor.end-cursor.next;
        j.rankRejects[chunk]=cursor.rejected+cursor.mirrors;
        j.mirrors[chunk]=cursor.mirrors;
    }
}
void Scatter(const Job& j) {
    if (j.project && j.linked) {
        // One writer walks the already-ordered links. Use dense outgoing
        // ordinals (not packet tile addresses) as next links, so neither
        // per-contact atomic counts nor a registry-wide prefix is needed.
        Arena& a=*arena;
        U at=0;
        for (U i=0;i<j.primaryCount;++i) {
            a.acceptedFirst[i]=at;
            for (U n=a.first[i];n!=kNoPacket;n=a.packets[n].flags>>2) {
                const U target=a.packets[n].other;
                U& tail=a.incomingCount[target];
                if (tail) a.incoming[tail-1]=at;
                else a.incomingFirst[target]=at;
                a.outgoing[at]=n;
                tail=++at;
            }
        }
        return;
    }
    U incoming=0;
    for (U i=0;i<j.count;++i) {
        arena->incomingFirst[i]=arena->incomingCursor[i]=incoming;
        incoming+=arena->incomingCount[i];
    }
    // Stable record/candidate order, independent of packet allocation/worker completion.
    if (j.linked) {
        U at=0;
        for (U i=0;i<j.primaryCount;++i) {
            arena->acceptedFirst[i]=at;
            for (U n=arena->first[i];n!=kNoPacket;n=arena->packets[n].flags>>2) {
                arena->outgoing[at++]=n;
                arena->incoming[arena->incomingCursor[arena->packets[n].other]++]=n;
            }
        }
        return;
    }
    for (U n=0;n<j.acceptedTotal;++n) {
        U index=arena->outgoing[n],other=arena->packets[index].other;
        arena->incoming[arena->incomingCursor[other]++]=index;
    }
}
void __fastcall Chunk(void* context,U chunk) {
    Job& j=*static_cast<Job*>(context);
    bool worker=GetCurrentThreadId()!=j.owner;
    // First body entry of each participant, not a presumed lane number. A
    // helper which never claims a chunk is not counted as a participant.
    const ULONGLONG busy=Clock();
    if (kntwr_attribution::enabled) {
        static __declspec(thread) ULONGLONG lastLaunch;
        j.chunkStart[chunk]=busy;
        j.firstClaim[chunk]=worker && lastLaunch!=j.launch;
        lastLaunch=j.launch;
    }
    ULONGLONG cpu=worker?ThreadClock():0;
    bool redistribute=j.phase==ContactPlanPhase && j.overlap && chunk==0;
    bool scatter=j.phase==ContactPlanPhase && j.fold && chunk==1;
    bool plan=j.phase==ContactPlanPhase && !redistribute && !scatter;
    U index=plan && j.overlap?chunk-1-j.fold:chunk;
    U previous=_mm_getcsr(); unsigned short cw;
    __asm { fnstcw cw }
    _mm_setcsr(j.mxcsr);
    unsigned short ownerCw=j.cw;
    __asm { fldcw ownerCw }
    __try {
        // Never catch a store fault as a restartable preparation/plan fault.
        if (redistribute) RedistributeAll(j);
        else if (scatter) {
            Scatter(j);
            foldWords[FoldScatterUs]+=Micros(busy);
        }
        else {
            __try { Body(j,index); }
            __except((j.phase==CommitPhase || j.phase==LabelCommitPhase || j.phase==TrackerPhase || j.phase==RunPhase)?EXCEPTION_CONTINUE_SEARCH:Fault(j,GetExceptionCode())) {}
        }
    } __finally {
        _mm_setcsr(previous);
        __asm { fldcw cw }
    }
    j.chunkWorker[chunk]=worker;
    if (!kntwr_attribution::enabled) return;
    if (plan || j.phase==PacketPhase) {
        j.chunkPlanEnd[index]=Clock();
        j.chunkBusy[index]=j.chunkPlanEnd[index]-busy;
    }
    ULONGLONG end=worker?ThreadClock():0;
    j.chunkCpu[chunk]=end>=cpu?end-cpu:0;
    j.chunkEnd[chunk]=Clock();
}
void Dispatch(Job& j,U phase) {
    j.phase=phase;
    U chunks=(phase==TrackerPhase || phase==ValidationPhase || phase==RunPhase)?batch.chunks:phase==ContactPlanPhase?j.planChunks+j.overlap+j.fold:j.chunks;
    const auto ownerCpu=ThreadClock(),workers=j.workerCpu;
    const auto begin=j.launch=Clock();
    if (binding.workers) binding.dispatch(binding.pool,Address(reinterpret_cast<const void*>(&Chunk)),chunks,&j);
    else for (U n=0;n<chunks;++n) Chunk(&j,n); // mandatory high-ID safety without an optional pool
    const auto end=Clock(),ownerEnd=ThreadClock();
    ++pipelineWords[Dispatches];
    U* detail=pipelineWords+DispatchDetail+3*phase;
    ++detail[0]; detail[2]+=chunks;
    if (!kntwr_attribution::enabled) {
        for (U n=0;n<chunks;++n) ++words[j.chunkWorker[n]?WorkerChunks:InlineChunks];
        return;
    }
    auto lastOwner=begin,lastBody=begin,lastWake=begin;
    ULONGLONG bodies=0,longestBody=0;
    U* const stalls=stageStalls+phase*StallStride;
    const U priorLanes=stalls[StallLanes];
    for (U n=0;n<chunks;++n) {
        j.workerCpu+=j.chunkCpu[n]; ++words[j.chunkWorker[n]?WorkerChunks:InlineChunks];
        if (!j.chunkWorker[n]) lastOwner=(std::max)(lastOwner,j.chunkEnd[n]);
        if (j.firstClaim[n]) {
            ++stalls[StallLanes];
            lastWake=(std::max)(lastWake,j.chunkStart[n]);
        }
        lastBody=(std::max)(lastBody,j.chunkEnd[n]);
        const auto body=j.chunkEnd[n]-j.chunkStart[n];
        bodies+=body;
        longestBody=(std::max)(longestBody,body);
    }
    // GetThreadTimes is in 100 ns units, quantized across many dispatches.
    const U cpu=ownerEnd>=ownerCpu?static_cast<U>((ownerEnd-ownerCpu+j.workerCpu-workers)/10):0;
    orderWords[DispatchCpu+phase]+=cpu;
    const U elapsed=static_cast<U>((end-begin)*1000000/frequency.QuadPart);
    pipelineWords[DispatchUs]+=elapsed;
    const U helpers=stalls[StallLanes]-priorLanes, ordinal=stageRecord[4]++;
    if (!helpers) { ++stageInline[phase]; ++stageRecord[5]; }
    if (ordinal<WorstDispatches) {
        U* const row=stageRecord+6+ordinal*4;
        row[0]=phase; row[1]=helpers; row[2]=elapsed; row[3]=chunks;
    }
    detail[1]+=elapsed;
    // Owner tail includes the pool join/return. If no chunk ran inline the
    // entire dispatch was spent waiting/launching from the owner's viewpoint.
    const U tail=static_cast<U>((end-lastOwner)*1000000/frequency.QuadPart);
    pipelineWords[BarrierUs]+=tail;
    const auto us=[](ULONGLONG ticks) { return static_cast<U>(ticks*1000000/frequency.QuadPart); };
    const U wake=us(lastWake-begin);
    ++stalls[StallCalls]; stalls[StallWall]+=elapsed; stalls[StallCpu]+=cpu;
    stalls[StallWake]+=wake; stalls[StallWait]+=tail;
    stalls[StallOwnerIdle]+=lastOwner==begin;
    stalls[StallJoin]+=us(end-lastBody); stalls[StallBodies]+=us(bodies);
    stalls[StallWakeMax]=(std::max)(stalls[StallWakeMax],wake);
    stalls[StallWaitMax]=(std::max)(stalls[StallWaitMax],tail);
    stalls[StallBodyMax]=(std::max)(stalls[StallBodyMax],us(longestBody));
    if (phase==PacketPhase || phase==ContactPlanPhase) {
        const bool packet=phase==PacketPhase;
        const U count=packet?chunks:j.planChunks;
        ULONGLONG total=0,longest=0;
        for (U i=0;i<count;++i) {
            total+=j.chunkBusy[i];
            longest=(std::max)(longest,j.chunkBusy[i]);
        }
        tailWords[packet?PacketMeanUs:PlanMeanUs]+=static_cast<U>(total*1000000/frequency.QuadPart/count);
        tailWords[packet?PacketLongestUs:PlanLongestUs]+=static_cast<U>(longest*1000000/frequency.QuadPart);
        tailWords[packet?PacketTailUs:PlanTailUs]+=tail;
    }
    if (phase==ValidationPhase) pipelineWords[ValidationUs]+=elapsed;
    if (phase==TrackerPhase || phase==RunPhase) pipelineWords[TrackerDispatchUs]+=elapsed;
}
// Disjoint cells, read-only game accesses under the active epoch with AI parked.
// Any chunk fault is handled before the first game write; ORIGINAL can still run once.
void AuditCell(Job& j,U cell) {
    Arena& a=*arena;
    U dense=a.cellDense[cell],expected=dense?a.counts[dense-1]:0;
    U found=0,record=dense?a.firstRecord[dense-1]-1:kRecords;
    B* previous=nullptr;
    for (B* node=reinterpret_cast<B*>(j.nativeCells[cell]);node;node=At<B*>(node,20)) {
        if (++found>kMembers) { RefuseCapacity(j,CapacityCellChainMemberships,found,kMembers,record,cell); return; }
        U reason=0,slot=kRecords;
        if (At<U>(node,0)!=8) reason=ChainType;
        else if (At<B*>(node,16)!=previous) reason=ChainPrevious;
        else if (At<U*>(node,24)!=j.nativeCells+cell) reason=ChainCell;
        else {
            B* owner=At<B*>(node,12); U s=slot=Slot(owner);
            if (s==kRecords) reason=ChainOwner;
            else if (At<B*>(node,8)!=owner+0x30) reason=ChainPayload;
            else if (At<U>(node,4)!=a.serial[s]) reason=ChainId;
            else {
                U offset=Address(node)-At<U>(owner,0xa8);
                if (offset%0x1c || offset/0x1c>=At<U>(owner,0xac)) reason=ChainArray;
            }
        }
        if (reason) { Diagnose(reason,record,node,cell); MarkCell(j,cell); }
        else if (found<=expected) {
            U at=a.starts[dense-1]+found-1;
            a.csr[at]=slot;
            if (!j.rows) {
                a.cellX[at]=a.x[slot]; a.cellZ[at]=a.z[slot]; a.cellRadius[at]=a.radius[slot];
                a.cellTeam[at]=a.team[slot]; a.cellFlags[at]=a.flags[slot];
            }
        }
        previous=node;
    }
    LONG visits=_InterlockedExchangeAdd(&j.auditVisits,static_cast<LONG>(found));
    if (static_cast<U>(visits)>kMembers-found)
        RefuseCapacity(j,CapacityAuditMemberships,static_cast<U>(visits)+found,kMembers,record,cell);
    if (found!=expected) {
        Diagnose(ChainCount,record,reinterpret_cast<B*>(j.nativeCells[cell]),cell); MarkCell(j,cell);
    }
    if (a.badCell[cell]) _InterlockedIncrement(reinterpret_cast<volatile LONG*>(&words[UnsupportedCells]));
}
// Read-only original first-seen ID enumeration for native records on rebuild ticks.
// Native arithmetic/callbacks still execute only at their owner-ordered query position.
// Visits include repeated neighbours in different cells; bound them by the audited
// membership census/storage, not the deduplicated logical candidate ceiling.
bool NativeNeighbors(Job& j,U i,U* queued) {
    Arena& a=*arena; B* r=a.rec[i]; a.span[i]=0;
    if (!j.rebuild || !r || !(a.flags[i]&3)) return true;
    memset(a.scratch,0,0x2004);
    U visits=0,count=0,nodes=At<U>(r,0xac); B* base=At<B*>(r,0xa8);
    for (U n=0;n<nodes;++n) {
        B* current=base+n*0x1c;
        for (B* node=*At<B**>(current,24);node;node=At<B*>(node,20)) {
            if (++visits>kMembers) { RefuseCapacity(j,CapacityNativeQueryVisits,visits,kMembers,i,n); return false; }
            if (node==current) continue;
            U id=At<U>(node,4)&0xffff,mask=1u<<(id&31);
            if (a.scratch[id>>5]&mask) continue;
            a.scratch[id>>5]|=mask;
            // Unsupported native records enumerate original truncated IDs, never CSR slots.
            if (queued && !Enqueue(j,id,*queued)) return false;
            ++count;
        }
    }
    a.span[i]=count;
    return true;
}
bool BuildOrder(Job& j) {
    if (!j.rebuild) {
        for (U n=0;n<j.workCount;++n) {
            B* record=reinterpret_cast<B*>(j.work[n]);
            // Slot indices are hints only: registry replacements, permutations,
            // duplicate entries and nulls still go through the exact checks.
            const U previous=arena->order[n];
            if (!binding.no_pipeline && previous<j.primaryCount && record && arena->rec[previous]==record)
                continue;
            ++pipelineWords[OrderLookups];
            U slot=Slot(record);
            if (slot>=j.primaryCount) return false; // The worklist contains primary queries only.
            arena->order[n]=slot;
        }
        return true;
    }
    memset(arena->seen,0,((kRecords+31)/32)*sizeof(U));
    U seed=0,queued=0,next=0;
    while (seed<j.workCount) {
        U slot=kRecords;
        if (queued>next) slot=arena->order[next++];
        else {
            // Seed indices are full-width in the original; only neighbor IDs truncate.
            // Extend owned storage to 131072 bits rather than reproducing its stack overrun.
            if (!Seen(seed)) {
                if (seed>=j.primaryCount || !arena->rec[seed] || queued>=j.workCount) return false;
                See(seed); ++queued; slot=seed; arena->order[next++]=slot;
            }
            ++seed;
        }
        if (slot==kRecords) continue;
        if (arena->nativeRecord[slot]) {
            if (!NativeNeighbors(j,slot,&queued)) return false;
        } else if (!Enumerate<true>(j,0,slot,queued)) return false;
    }
    return next==j.workCount && queued==j.workCount;
}
// Entry identity of the borrowed publication against live manager/model/grid layout. Per-record
// serial/membership/geometry/node consistency is checked in Gather; no native chain is read.
bool ValidView(const Job& j,void* manager,B* model,B* grid) {
    const kntwr_loco::GridView& v=*j.view;
    float scale=v.inverse_scale; U published,live=At<U>(grid,0x24);
    memcpy(&published,&scale,sizeof(published));
    if (!v.record || !v.serial || !v.inserted || !v.left || !v.right || !v.top || !v.bottom ||
        !v.x || !v.y || !v.z || !v.extent || !v.radius ||
        !v.node_type || !v.cell_dense || !v.offsets || !v.occupants) return false;
    return v.manager==Address(manager) && v.model==Address(model) && v.grid==Address(grid) &&
        v.primary_count==j.primaryCount && v.primary_registry==At<U>(manager,0x250) &&
        v.secondary_count==At<U>(manager,0x278) && v.secondary_registry==At<U>(manager,0x27c) &&
        v.native_cells==Address(j.nativeCells) && v.row_shift==j.shift && v.origin==j.origin &&
        v.maximum==j.maximum && v.cell_count>=j.cells && published==live;
}
bool PrepareRegistryMap(Job& j,void* manager) {
    B** registry=At<B**>(manager,0x250);
    // Cache only the address-to-slot mapping, never a record's identity or contents.
    // Gather and the native/owned topology audits still run on every preparation.
    if (registryMap.valid && registryMap.manager==manager && registryMap.primary==registry &&
        registryMap.primaryCount==j.primaryCount &&
        (!j.primaryCount || !memcmp(registry,arena->rec,j.primaryCount*sizeof(B*))) &&
        At<U>(manager,0x278)==registryMap.secondaryCount &&
        At<B**>(manager,0x27c)==registryMap.secondary &&
        (!registryMap.secondaryCount || !memcmp(registryMap.secondary,arena->secondarySnapshot,
                                                registryMap.secondaryCount*sizeof(B*)))) {
        j.count=registryMap.mergedCount;
        ++registryMapHits;
        return true;
    }
    registryMap.valid=false;
    ++registryMapBuilds;
    memset(arena->pointerHash,0,kHash*sizeof(U));
    for (U i=0;i<j.count;++i) {
        B* r=arena->rec[i]=registry[i]; if (!r) continue;
        U h=(Address(r)>>4)*2654435761u & (kHash-1);
        while (arena->pointerHash[h]) {
            if (arena->rec[arena->pointerHash[h]-1]==r) { Fail(j,LayoutFallbacks); return false; }
            h=(h+1)&(kHash-1);
        }
        arena->pointerHash[h]=i+1;
    }
    // 7EB935 registers the alternate population through manager+26C using the SAME
    // 483D40 wrapper as primary+240: count/data are wrapper+0C/+10 => +278/+27C.
    // These records are destinations, not additional queries or primary BFS ID entries.
    U secondaryCount=At<U>(manager,0x278);
    if (secondaryCount>kSecondaryRegistrySlots) {
        RefuseCapacity(j,CapacitySecondaryRecords,secondaryCount,kSecondaryRegistrySlots); return false;
    }
    B** secondary=At<B**>(manager,0x27c);
    for (U n=0;n<secondaryCount;++n) {
        B* r=arena->secondarySnapshot[n]=secondary[n]; if (!r) continue;
        U h=(Address(r)>>4)*2654435761u & (kHash-1);
        while (arena->pointerHash[h] && arena->rec[arena->pointerHash[h]-1]!=r) h=(h+1)&(kHash-1);
        if (arena->pointerHash[h]) continue;
        if (j.count==kRecords) { RefuseCapacity(j,CapacityMergedRecords,j.count+1,kRecords,0xffffffffu,n); return false; }
        arena->rec[j.count]=r; arena->pointerHash[h]=++j.count;
    }
    registryMap.manager=manager; registryMap.primary=registry; registryMap.primaryCount=j.primaryCount;
    registryMap.secondary=secondary; registryMap.secondaryCount=secondaryCount; registryMap.mergedCount=j.count;
    registryMap.valid=true;
    return true;
}
void ClearCellMap() {
    Arena& a=*arena;
    for (U n=0;n<a.occupiedCount;++n) a.cellDense[a.occupied[n]]=0;
    for (U n=0;n<static_cast<U>(a.badCount);++n) a.badCell[a.badList[n]]=0;
    a.occupiedCount=0; a.badCount=0;
}
// Dirty cells alone follow native links. Derive their exact expected counts
// from the old publication minus departing rectangles plus live rectangles.
bool AdjustCells(Job& j,U i,U count,U left,U right,U top,U bottom,bool add) {
    if (!count) return true;
    Arena& a=*arena;
    const auto& v=*j.view;
    if (left>right || top>bottom || right>j.maximum || bottom>j.maximum ||
        (right-left+1)*(bottom-top+1)!=count) return false;
    for (U y=top;y<=bottom;++y) for (U x=left;x<=right;++x) {
        const U cell=(y<<j.shift)+x;
        U dense=a.cellDense[cell];
        if (!dense) {
            if (a.occupiedCount>=kMembers) return false;
            const U old=v.cell_dense[cell];
            if (old>v.cells || (old && (v.offsets[old]<v.offsets[old-1] || v.offsets[old]>v.memberships))) return false;
            dense=a.cellDense[cell]=++a.occupiedCount;
            a.occupied[dense-1]=cell; a.firstRecord[dense-1]=i+1;
            a.counts[dense-1]=old?v.offsets[old]-v.offsets[old-1]:0;
        }
        U& expected=a.counts[dense-1];
        if (add) ++expected;
        else if (expected) --expected;
        else return false;
    }
    return true;
}
bool RepairView(Job& j) {
    Arena& a=*arena;
    const auto& v=*j.view;
    ClearCellMap();
    U* list=a.incomingFirst;
    const U changed=static_cast<U>(j.changes);
    std::sort(list,list+changed);
    // Gather captured live geometry only for changed rows. The cold path
    // completes its private columns without ever mutating the LOCO view.
    U from=0;
    for (U n=0;n<=changed;++n) {
        const U i=n==changed?j.count:list[n];
        if (i>from) {
            const U bytes=(i-from)*sizeof(U);
            memcpy(a.auditX+from,v.x+from,bytes); memcpy(a.auditY+from,v.y+from,bytes);
            memcpy(a.auditZ+from,v.z+from,bytes); memcpy(a.auditRadius+from,v.radius+from,bytes);
            memcpy(a.auditExtent+from,v.extent+from,bytes);
            memcpy(a.auditLeft+from,v.left+from,bytes); memcpy(a.auditRight+from,v.right+from,bytes);
            memcpy(a.auditTop+from,v.top+from,bytes); memcpy(a.auditBottom+from,v.bottom+from,bytes);
            memcpy(a.incomingCursor+from,v.inserted+from,bytes);
        }
        if (n==changed) break;
        from=i+1;
        const U live=a.incomingCursor[i]=At<U>(a.rec[i],0xac);
        const bool moved=live!=v.inserted[i] || a.auditLeft[i]!=v.left[i] || a.auditRight[i]!=v.right[i] ||
            a.auditTop[i]!=v.top[i] || a.auditBottom[i]!=v.bottom[i];
        ++tailWords[moved?RepairMembership:RepairGeometry];
        if (!AdjustCells(j,i,v.inserted[i],v.left[i],v.right[i],v.top[i],v.bottom[i],false) ||
            (live && !AdjustCells(j,i,live,a.auditLeft[i],a.auditRight[i],a.auditTop[i],a.auditBottom[i],true))) return false;
    }
    a.x=a.auditX; a.y=a.auditY; a.z=a.auditZ; a.extent=a.auditExtent; a.radius=a.auditRadius;
    a.left=a.auditLeft; a.right=a.auditRight; a.top=a.auditTop; a.bottom=a.auditBottom;
    j.inserted=a.incomingCursor;
    // Changed cell rows live in the unused tail of the geometry cache. A
    // tight arena or invalid chain still takes the complete prewrite audit.
    U next=v.memberships;
    for (U n=0;n<a.occupiedCount;++n) {
        if (a.counts[n]>kMembers-next) return false;
        a.starts[n]=next; next+=a.counts[n];
        AuditCell(j,a.occupied[n]);
        if (j.failure || a.badCount) return false;
    }
    tailWords[RepairCells]+=a.occupiedCount;
    tailWords[RepairRecords]+=changed;
    ++tailWords[RepairUses];
    return true;
}
// Prior accepted contacts and candidate visits give a deterministic work
// estimate for each 64-record tile. The prefix is a scheduling hint only.
void BalancePackets(Job& j) {
    const U blocks=(j.primaryCount+kBlock-1)/kBlock;
    j.balanced=!binding.no_tail && j.owned && blocks>=j.chunks;
    ++tailWords[j.balanced?BalanceUses:BalanceFallbacks];
    if (!j.balanced) return;
    ULONGLONG total=0;
    if (previousPrimary==j.primaryCount)
        for (U i=0;i<blocks;++i) total+=blockCost[i];
    previousPrimary=0;
    U first=0;
    ULONGLONG sum=0;
    for (U c=1;c<j.chunks;++c) {
        if (total) {
            const U stop=blocks-(j.chunks-c);
            const ULONGLONG target=ChunkPrefix(j,c,j.chunks,total);
            do { sum+=blockCost[first++]; } while (first<stop && sum<target);
        } else first=static_cast<U>(ChunkPrefix(j,c,j.chunks,blocks));
        j.packetStart[c]=first*kBlock;
    }
    j.packetStart[j.chunks]=j.primaryCount;
}
bool Prepare(Job& j,void* manager) {
    ownerClock.Next(OwnerRegistry);
    const ULONGLONG registryStart=Clock();
    j.manager=static_cast<B*>(manager);
    // High-serial publication refusal can safely retry the preallocated native-chain audit.
    // Low-serial worlds retain the original publication/fallback behavior.
    if (binding.read_grid && !j.forceNative) {
        j.view=binding.read_grid(manager);
        if (!j.view) { Fail(j,LayoutFallbacks); return false; }
        j.owned=true;
    }
    j.count=j.primaryCount=At<U>(manager,0x24c); j.workCount=At<U>(manager,0x260);
    if (j.count>kPrimary || j.workCount>kPrimary || j.workCount>j.primaryCount ||
        At<U>(manager,0x25c)<j.workCount) {
        if (j.count>kPrimary) RefuseCapacity(j,CapacityPrimaryRecords,j.count,kPrimary);
        else if (j.workCount>kPrimary) RefuseCapacity(j,CapacityWorkRecords,j.workCount,kPrimary);
        else if (j.workCount>j.primaryCount) RefuseCapacity(j,CapacityWorkPrimary,j.workCount,j.primaryCount);
        else RefuseCapacity(j,CapacityWorkStorage,j.workCount,At<U>(manager,0x25c));
        return false;
    }
    j.work=At<U*>(manager,0x264);
    B* root=At<B*>(manager,0), *model=At<B*>(root,8), *grid=At<B*>(model,0xa4);
    j.rebuild=At<B>(manager,0x268)==1 || At<U>(model,0x58)%100==0;
    // A partial worklist still needs visibility traversal to select its
    // members. Keep the original native/truncated-ID contracts on those paths.
    j.slotOrder=j.rebuild && j.fullIdentity && j.owned && !binding.no_slot_order && j.workCount==j.primaryCount;
    j.shift=At<U>(grid,8); j.origin=At<U>(grid,0x10); j.maximum=At<U>(grid,0x14);
    if (j.shift>20 || j.maximum>1023 || j.maximum>=(1u<<j.shift)) { Fail(j,LayoutFallbacks); return false; }
    ULONGLONG cells=(static_cast<ULONGLONG>(j.maximum)<<j.shift)+j.maximum+1;
    j.cells=static_cast<U>(cells); j.nativeCells=At<U*>(grid,0); j.scale=At<float>(grid,0x24);
    if (j.owned && !ValidView(j,manager,model,grid)) { Fail(j,LayoutFallbacks); return false; }
    if (cells>kCells) { RefuseCapacity(j,CapacityGridCells,j.cells,kCells); return false; }
    if (j.owned && (j.view->count>kRecords || j.view->memberships>kMembers || j.view->cells>kCells)) {
        if (j.view->count>kRecords) RefuseCapacity(j,CapacityOwnedRecords,j.view->count,kRecords);
        else if (j.view->memberships>kMembers) RefuseCapacity(j,CapacityOwnedMemberships,j.view->memberships,kMembers);
        else RefuseCapacity(j,CapacityOwnedCells,j.view->cells,kCells);
        return false;
    }
    if (j.owned) {
        arena->x=j.view->x; arena->y=j.view->y; arena->z=j.view->z;
        arena->extent=j.view->extent; arena->radius=j.view->radius;
        arena->left=j.view->left; arena->right=j.view->right;
        arena->top=j.view->top; arena->bottom=j.view->bottom;
    }
    else {
        arena->x=arena->auditX; arena->y=arena->auditY; arena->z=arena->auditZ;
        arena->extent=arena->auditExtent; arena->radius=arena->auditRadius;
        arena->left=arena->auditLeft; arena->right=arena->auditRight;
        arena->top=arena->auditTop; arena->bottom=arena->auditBottom;
    }
    j.bump=*reinterpret_cast<float*>(V(0x1318038)); j.one=*reinterpret_cast<float*>(V(0x1318048));
    j.weightR=*reinterpret_cast<float*>(V(0x1325cb8)); j.weightS=*reinterpret_cast<float*>(V(0x1325d1c));
    j.crossover=*reinterpret_cast<float*>(V(0x1331b04)); j.farScale=*reinterpret_cast<float*>(V(0x1335a50));
    // Runtime .data/.bss, not a file-backed constant or a SOURCE pin.
    j.headingBias=*reinterpret_cast<volatile uint16_t*>(V(0x150fbc4));
    if (!PrepareRegistryMap(j,manager)) return false;
    // Unique-secondary append must reproduce the publication's slot count and order.
    if (j.owned && j.count!=j.view->count) { Fail(j,LayoutFallbacks); return false; }
    j.owner=GetCurrentThreadId(); j.mxcsr=_mm_getcsr();
    unsigned short cw;
    __asm { fnstcw cw }
    j.cw=cw;
    // The pool claims chunks dynamically. Only the native packet path needs
    // one activation-sized epoch table per chunk; never index past that slab.
    U target=j.owned && !binding.no_pipeline ? (std::min)(kChunks,4*kLanes) : kLanes;
    j.packetSlots=PacketSlots(kContacts);
    j.tile=PacketTile(kContacts);
    j.chunkSize=(std::max)(64u,(j.count+target-1)/target);
    j.chunks=(std::max)(1u,(j.count+j.chunkSize-1)/j.chunkSize);
    if (!j.owned) ClearCellMap();
    else {
        j.inserted=j.view->inserted;
        j.repair=j.fullIdentity && !binding.no_tail;
    }
    U members=0;
    phaseWords[RegistryUs]+=Micros(registryStart);
    ownerClock.Next(OwnerOther);
    j.fusedGather=j.owned && !binding.no_fused_gather;
    if (j.fusedGather && !binding.no_packet_rows && kLanes>=2 && (j.mxcsr&0x1f80)==0x1f80) {
        j.rows=reinterpret_cast<PacketRow*>(arena->sum70);
        j.project=!binding.no_projection && j.view->sig_nodes && j.view->sig_cap && j.view->sig_bump &&
            j.view->cw==j.cw && j.view->mxcsr==(j.mxcsr&0xffc0u) &&
            !memcmp(&j.bump,&j.view->bump_bits,sizeof(float));
        j.fold=!binding.no_fold && !binding.no_dense_redistribution && !binding.no_stream &&
            binding.contact_mode==kntwr_contact::ModeWorkers;
        j.vx=reinterpret_cast<float*>(arena->team);
        j.vz=reinterpret_cast<float*>(arena->adjust);
        // A native retry lazily clears both borrowed stamp lanes on first use.
        arena->epochs[0]=arena->epochs[1]=0xffffffffu;
    }
    // Compact Gather only range-checks the bounded occupant IDs. The
    // published counts are folded in the same chunks before enumeration.
    const auto checkMembers=[&] {
        for (U i=0;i<j.count;++i) {
            const U count=arena->rec[i]?j.view->inserted[i]:0;
            if (count>kMembers-members) { RefuseCapacity(j,CapacityTotalMemberships,members+count,kMembers,i); return false; }
            members+=count;
        }
        if (members!=j.view->memberships) { Fail(j,LayoutFallbacks); return false; }
        return true;
    };
    if (j.owned && !j.rows && !checkMembers()) return false;
    arena->serial=j.project?j.view->serial:arena->auditSerial;
    Timing start=Begin(j); Dispatch(j,GatherPhase); End(j,start,GatherUs,GatherThreadUs);
    if (j.failure) return false;
    if (j.rows) {
        ULONGLONG total=0;
        // An eligible slot sees at most kMembers visits. Doubling its
        // accounting cannot overflow the per-query ceiling on this route.
        j.reciprocal=!binding.no_reciprocal && !binding.no_stream && (!j.rebuild || j.slotOrder) &&
            j.workCount==j.primaryCount && kPairs>=2*kMembers;
        for (U c=0;c<j.chunks;++c) {
            total+=j.membership[c];
            if (j.permuted[c]) j.reciprocal=false;
        }
        if (total!=j.view->memberships && !checkMembers()) return false;
    }
    start=Begin(j);
    if (j.owned) {
        if (!j.fusedGather) {
            Dispatch(j,CachePhase); if (j.failure) return false;
            phaseWords[OwnedCacheUs]+=Micros(start.wall);
        }
        if (j.changes) {
            ownerClock.Next(OwnerBin);
            if (!RepairView(j)) { Fail(j,LayoutFallbacks); return false; }
            End(j,start,BinUs,BinThreadUs);
        }
    } else {
        ownerClock.Next(OwnerBin);
        // First encounter fixes diagnostic order; AuditCell fills each range in native chain order.
        Arena& a=*arena;
        for (U i=0;i<j.count;++i) {
            const U count=(a.right[i]-a.left[i]+1)*(a.bottom[i]-a.top[i]+1);
            if (count>kMembers-members) { RefuseCapacity(j,CapacityTotalMemberships,members+count,kMembers,i); return false; }
            members+=count;
            for (U y=a.top[i];y<=a.bottom[i];++y) for (U x=a.left[i];x<=a.right[i];++x) {
                U cell=(y<<j.shift)+x,dense=a.cellDense[cell];
                if (!dense) {
                    dense=a.cellDense[cell]=++a.occupiedCount;
                    a.occupied[dense-1]=cell; a.firstRecord[dense-1]=i+1;
                    a.counts[dense-1]=1;
                } else ++a.counts[dense-1];
            }
        }
        U next=0;
        for (U n=0;n<a.occupiedCount;++n) {
            a.starts[n]=next;
            next+=a.counts[n];
        }
        // Bounded cell keys form a perfect direct-address hash; clear only occupied keys next stage.
        // Add bad-only cells once, keeping the compact occupied-cell IDs unchanged.
        j.auditCount=arena->occupiedCount;
        for (U n=0;n<static_cast<U>(arena->badCount);++n) {
            U cell=arena->badList[n];
            if (!arena->cellDense[cell]) arena->occupied[j.auditCount++]=cell;
        }
        Timing audit=Begin(j); Dispatch(j,AuditPhase); End(j,audit,AuditUs,AuditThreadUs);
        End(j,start,BinUs,BinThreadUs); if (j.failure) return false;
    }
    ownerClock.Next(OwnerRank);
    const ULONGLONG rankStart=Clock();
    const U beforeOrder=words[RebuildUs];
    if (!j.owned && arena->badCount) { Dispatch(j,NativeClassifyPhase); if (j.failure) return false; }
    if (j.fullIdentity && !j.owned) {
        // A record-local stock query still deduplicates truncated serials. Unsupported
        // topology must refuse before numeric commit, never leak into NativeQuery.
        for (U i=0;i<j.primaryCount;++i) if (arena->nativeRecord[i]) {
            j.terminal=1; Fail(j,LayoutFallbacks); return false;
        }
    }
    const U lookups=pipelineWords[OrderLookups];
    ownerClock.Next(OwnerOrder);
    U hits=0;
    if (j.slotOrder) hits=j.workCount;
    else if (!binding.no_stream && !j.rebuild) {
        for (U c=0;c<j.chunks;++c) {
            pipelineWords[OrderLookups]+=j.orderMiss[c];
            hits+=j.rankHits[c];
        }
    } else {
        start=Begin(j); bool valid=BuildOrder(j); End(j,start,RebuildUs,RebuildThreadUs);
        if (!valid) { Fail(j,LayoutFallbacks); return false; }
    }
    if (!j.rebuild) pipelineWords[OrderHits]+=j.workCount-(pipelineWords[OrderLookups]-lookups);
    ownerClock.Next(OwnerRank);
    // Unique registry addresses imply that two slots cannot verify the same
    // work index. Full coverage therefore proves a permutation without a scan.
    if (hits!=j.workCount || !j.owned) {
        memset(arena->seen,0,((kRecords+31)/32)*sizeof(U));
        for (U n=0;n<j.workCount;++n) {
            U slot=arena->order[n];
            if (Seen(slot)) { Fail(j,LayoutFallbacks); return false; }
            See(slot);
            if ((arena->flags[slot]&3)) {
                arena->rank[slot]=n;
                if (j.rows) j.rows[slot].rank=n;
                if (arena->nativeRecord[slot]) ++j.nativeQueries;
            }
        }
    }
    // Mixed native records have no streamed packets, but their rebuild candidate counts still
    // participate in the same fixed stage capacity. BFS already enumerated ranked queries.
    if (!j.owned) for (U i=0;i<j.primaryCount;++i) if (arena->nativeRecord[i]) {
        if (j.rebuild && arena->rank[i]==0xffffffffu && !NativeNeighbors(j,i,nullptr)) return false;
        if (!AccountCandidates(j,j.totalPairs,arena->span[i],CapacityNativePairFold,i,0xffffffffu)) return false;
    }
    phaseWords[RankUs]+=Micros(rankStart)-(words[RebuildUs]-beforeOrder);
    ownerClock.Next(OwnerFold);
    BalancePackets(j);
    j.linked=j.reciprocal && j.balanced && j.fold && binding.workers;
    start=Begin(j); Dispatch(j,PacketPhase); End(j,start,PairsUs,PairsThreadUs); if (j.failure) return false;
    if (j.balanced) previousPrimary=j.primaryCount;
    // Fold the single-writer chunk totals before the dispatch-snapshot check and before any game write.
    U measuredContacts=static_cast<U>(j.contactCount);
    pipelineWords[PacketReservations]+=measuredContacts/j.tile;
    if (j.chunks>kLanes) pipelineWords[ExtraChunks]+=j.chunks-kLanes;
    for (U n=0;n<j.chunks;++n) {
        if (!AccountCandidates(j,j.totalPairs,j.chunkPairs[n],CapacityGlobalPairFold,0xffffffffu,n)) return false;
        measuredContacts-=j.unused[n];
        pipelineWords[RankRejects]+=j.rankRejects[n];
        reciprocalWords[ReverseOmitted]+=j.mirrors[n];
    }
    if (measuredContacts>kNoPacket) {
        j.terminal=1;
        RefuseCapacity(j,CapacityContactLinks,measuredContacts,kNoPacket); return false;
    }
    if (measuredContacts>kContacts) {
        RefuseCapacity(j,CapacityContactPackets,measuredContacts,kContacts); return false;
    }
    // This runtime word is not a SOURCE pin. Refuse a changed dispatch snapshot before any writes.
    if (*reinterpret_cast<volatile uint16_t*>(V(0x150fbc4))!=j.headingBias) { Fail(j,LayoutFallbacks); return false; }
    start=Begin(j);
    U contacts=0;
    if (!binding.no_stream) {
        // The exact measuredContacts bound above covers every linked packet.
        for (U c=0;c<j.chunks;++c) {
            const U count=j.chunkContacts[c];
            j.chunkContacts[c]=contacts;
            contacts+=count;
            words[ShapedPairs]+=j.chunkShaped[c];
        }
    } else for (U i=0;i<j.primaryCount;++i) {
        arena->acceptedFirst[i]=contacts;
        words[ShapedPairs]+=arena->shaped[i];
        if (arena->accepted[i]>kContacts-contacts) {
            RefuseCapacity(j,CapacityContactFold,contacts+arena->accepted[i],kContacts,i); return false;
        }
        contacts+=arena->accepted[i];
    }
    j.acceptedTotal=contacts;
    j.dense=!binding.no_dense_redistribution && !j.nativeQueries && binding.workers && contacts>=kPlanGrain;
    ownerClock.Next(OwnerScatter);
    // Keep plan deferrals and opaque fences disjoint from the still-live
    // incoming list. Packet enumeration was the last reader of cell bounds.
    j.fold=j.fold && j.dense && contacts<=4ull*kRecords;
    j.sparse=j.fold?arena->auditLeft:arena->incoming;
    if (!j.fold) { j.vx=arena->auditX; j.vz=arena->auditZ; }
    // Retire the three contiguous cell geometry columns and the three CSR
    // columns only after all packet reads. Keep the bounded path for denser
    // worlds rather than reserving another worst-case contact arena.
    j.prepareStream=!binding.no_stream && !binding.no_pipeline && !j.nativeQueries &&
        binding.contact_mode==kntwr_contact::ModeWorkers && !binding.no_effect_log &&
        !binding.no_contact_validation_workers && (binding.workers || !binding.no_tail) && contacts>=2*kPlanGrain &&
        ULONGLONG(contacts)*sizeof(kntwr_contact::EffectRow)<=ULONGLONG(kMembers)*3*sizeof(float) &&
        ULONGLONG(contacts)*sizeof(kntwr_contact::EffectRun)<=ULONGLONG(kMembers)*3*sizeof(U);
    if (j.linked && j.fold && j.prepareStream) {
        // Split at record boundaries, weighted by this stage's actual contacts.
        // The links are immutable. Plan and redistribution consume them directly
        // while Scatter publishes the stable dense lists for commit and replay.
        const U blocks=(j.primaryCount+kBlock-1)/kBlock;
        U block=0,prefix=0;
        for (U c=1;c<j.chunks;++c) {
            const U boundary=static_cast<U>(ChunkPrefix(j,c,j.chunks,contacts));
            const U limit=blocks-(j.chunks-c);
            do { prefix+=blockContacts[block++]; } while (block<limit && prefix<boundary);
            j.planRecord[c]=block*kBlock;
            j.planOffset[c]=prefix;
        }
        j.planOffset[j.chunks]=contacts;
    } else {
        Dispatch(j,IncomingFillPhase); if (j.failure) return false;
        j.linked=false;
    }
    if (!j.fold) {
        Scatter(j);
        Dispatch(j,ReducePhase);
    }
    U previousWall=words[ReductionUs],previousCpu=words[ReductionThreadUs];
    End(j,start,ReductionUs,ReductionThreadUs);
    words[ApplyUs]+=words[ReductionUs]-previousWall;
    words[ApplyThreadUs]+=words[ReductionThreadUs]-previousCpu;
    ownerClock.Next(OwnerOther);
    return !j.failure;
}
template<bool Dense> void Redistribute(Job& j,U i,const Packet& p) {
    Arena& a=*arena;
    if ((Dense?(j.project ? a.flags[p.other]&kFixedAny : a.fixed[p.other]):At<B>(a.rec[p.other],0x66)) ||
        (!(p.flags&2) && !((Dense?a.flags[i]:At<U>(a.rec[i],0x38))&0x20))) return;
    float& rx=Dense?j.vx[i]:At<float>(a.rec[i],0x80);
    float& rz=Dense?j.vz[i]:At<float>(a.rec[i],0x84);
    float& sx=Dense?j.vx[p.other]:At<float>(a.rec[p.other],0x80);
    float& sz=Dense?j.vz[p.other]:At<float>(a.rec[p.other],0x84);
    float rd=Add(Mul(rx,p.dx),Mul(rz,p.dz));
    if (!Greater(rd,0)) {
        // The neighbor dot has the reverse ADDSS operand order in the original.
        float sd=Add(Mul(sz,p.dz),Mul(sx,p.dx));
        if (!Greater(0,sd)) return;
    }
    float z=Add(sz,rz), x=Add(rx,sx);
    float rm=Dense?a.mass[i]:At<float>(a.rec[i],0x68), sm=Dense?a.mass[p.other]:At<float>(a.rec[p.other],0x68);
    float inv=Div(j.one,Add(rm,sm)),wr=Mul(rm,inv);
    rz=Mul(z,wr); rx=Mul(x,wr);
    float ws=Mul(sm,inv);
    sx=Mul(x,ws); sz=Mul(z,ws);
    U rl=j.nativeQueries?At<U>(a.rec[i],0x88):a.labels[i];
    U sl=j.nativeQueries?At<U>(a.rec[p.other],0x88):a.labels[p.other];
    // Conditional sequential unsigned MAX is not an order-independent component reduction.
    U label=(std::max)(rl,sl);
    if (j.nativeQueries) { At<U>(a.rec[i],0x88)=label; At<U>(a.rec[p.other],0x88)=label; }
    else {
        a.labels[i]=a.labels[p.other]=label;
        a.labelDirty[i]=a.labelDirty[p.other]=1;
    }
    ++words[Redistributions]; if (rl!=sl) ++words[LabelChanges];
}
template<bool Dense> void RedistributePass(Job& j) {
    Arena& a=*arena;
    for (U n=0;n<j.workCount;++n) {
        U i=a.order[n];
        if (a.rank[i]==0xffffffffu) continue;
        if (Dense && j.linked) {
            for (U p=a.first[i];p!=kNoPacket;p=a.packets[p].flags>>2)
                Redistribute<true>(j,i,a.packets[p]);
            continue;
        }
        for (U p=0;p<a.accepted[i];++p) {
            const Packet& packet=a.packets[a.outgoing[a.acceptedFirst[i]+p]];
            Redistribute<Dense>(j,i,packet);
        }
    }
}
void RedistributeAll(Job& j) {
    Timing redistribution=Begin(j);
    if (j.dense) {
        ++phaseWords[DenseStages]; phaseWords[DenseContacts]+=j.acceptedTotal;
        RedistributePass<true>(j);
    } else RedistributePass<false>(j);
    End(j,redistribution,RedistributeUs,RedistributeThreadUs);
}
void CommitLabels(Job& j) {
    ownerClock.Next(OwnerStores);
    Timing stores=Begin(j); Dispatch(j,LabelCommitPhase); End(j,stores,StoreUs,StoreThreadUs);
    ownerClock.Next(OwnerOther);
}
using Callback=void (__thiscall*)(void*,void*);
using Query=void (__thiscall*)(void*,void*);
// A callback fault has potentially committed side effects: never replay that callback or restart the stage.
bool CallbackGuard(Job& j,B* s,B* r) {
    __try { reinterpret_cast<Callback>(At<U>(At<void*>(s,0),0x44))(s,r); return true; }
    __except(Fault(j,GetExceptionCode())) { return false; }
}
bool ContactOriginal(void* context,void* s,void* r) {
    return CallbackGuard(*static_cast<Job*>(context),static_cast<B*>(s),static_cast<B*>(r));
}
// Model of the stage manager G: [[G+0]+8] (analysis/native-softcollision-spec.md, manager layout).
void* ContactModel(B* manager) {
    __try { B* root=At<B*>(manager,0); return root?At<void*>(root,8):nullptr; }
    __except(EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
}
void NativeQuery(B* r) {
    ++words[NativeQueries];
    memset(arena->scratch,0,0x2004);
    arena->scratch[0x2008/4]=65536;
    arena->scratch[0x200c/4]=0;
    arena->scratch[0x2010/4]=Address(arena->ids);
    reinterpret_cast<Query>(V(0x81a790))(r,arena->scratch);
}
void CallbackFailed(bool& continued) {
    faulted=true;
    if (!continued) {
        continued=true; ++words[OwnerContinuations]; ++words[FallbackTicks];
    }
}
void DrainTrackers(Job& j,bool& continued) {
    ++phaseWords[TrackerBatches]; phaseWords[TrackerOps]+=batch.opCount;
    phaseWords[Remainders]+=batch.remainderCount;
    if (batch.opCount) {
        U end=0;
        for (U i=0;i<batch.hostCount;++i) {
            end+=batch.hosts[i].count;
            batch.hosts[i].first=end;
        }
        // Reverse scatter into exclusive ends preserves R then S and contact order.
        for (U i=batch.opCount;i;--i) {
            const auto& op=batch.ops[i-1];
            batch.sorted[--batch.hosts[op.host].first]=op;
        }
        batch.chunks=(std::min)(kChunks,batch.hostCount);
        if (batch.opCount>=kPlanGrain && batch.chunks>1) Dispatch(j,TrackerPhase);
        else { batch.chunks=1; TrackChunk(0); }
    } else batch.chunks=0;
    U appends=0,completed=batch.rows;
    for (U n=0;n<batch.chunks;++n) appends+=batch.appends[n];
    for (U n=0;n<batch.remainderCount;++n) {
        const auto& item=batch.remainder[n];
        if (batch.failed[item.row]) continue;
        --completed; // PublishPlan accounts for this row.
        if (!kntwr_contact::ReplayRemainder(*j.contact,*item.plan,item.r,item.s)) CallbackFailed(continued);
    }
    if (batch.faults) CallbackFailed(continued);
    kntwr_contact::CountBatch(completed-batch.faults,appends,batch.faults);
    batch.faults=0;
    if (batch.hostCount) memset(batch.slots,0,sizeof(batch.slots));
    batch.rows=batch.hostCount=batch.opCount=batch.remainderCount=0;
}
U HostIndex(U address) {
    U slot=((address*2654435761u) >> 16)%(kHosts*2);
    while (batch.slots[slot]) {
        U index=batch.slots[slot]-1;
        if (batch.hosts[index].tracker.address==address) return index;
        slot=(slot+1)%(kHosts*2);
    }
    if (batch.hostCount==kHosts) return kHosts;
    auto& host=batch.hosts[batch.hostCount];
    if (!kntwr_contact::BindTracker(host.tracker,address,batch.full)) return kHosts;
    host.count=0; host.first=kEnd; host.parent=batch.hostCount; host.blocked=false;
    batch.slots[slot]=batch.hostCount+1;
    return batch.hostCount++;
}
bool QueueTrackers(Job& j,const kntwr_contact::Plan& p,B* r,B* s,bool& continued,bool validated) {
    using namespace kntwr_contact;
    if (batch.rows==kBatchRows || batch.hostCount>kHosts-2) DrainTrackers(j,continued);
    if (!validated && !CanBatch(*j.contact,p,r,s)) return false;
    if (!batch.rows) batch.full=kntwr_query_identity::FullSerials();
    const bool first=p.trackerR && (p.flags&FlagSUnit),second=p.trackerS && (p.flags&FlagRUnit);
    const U a=first?HostIndex(p.trackerR):0,b=second?HostIndex(p.trackerS):0;
    if (a==kHosts || b==kHosts) return false;
    if (first) { ++batch.hosts[a].count; batch.ops[batch.opCount++]={a,p.keyS,batch.rows}; }
    if (second) { ++batch.hosts[b].count; batch.ops[batch.opCount++]={b,p.keyR,batch.rows}; }
    if (p.flags&(FlagWriteR|FlagWriteS|FlagAvoid))
        batch.remainder[batch.remainderCount++]={&p,r,s,batch.rows};
    batch.failed[batch.rows++]=0;
    return true;
}
U Root(U i) {
    while (i!=batch.hosts[i].parent) {
        auto& parent=batch.hosts[i].parent;
        parent=batch.hosts[parent].parent;
        i=parent;
    }
    return i;
}
// Join hosts touched by the same callback, then chain runs backwards into
// each component. No worker ever observes another worker's host, even for
// A-B, B-C, A-C sequences spanning three different validation chunks.
U DispatchRuns(Job& j,bool full) {
    batch.full=full;
    const U chunks=batch.chunks;
    U processed=0,appends=0;
    bool admitted=true;
    U previous=kEnd,ready=0;
    for (U c=0;c<chunks && admitted;++c) {
        const U first=batch.offset[c];
        U offset=0;
        for (U k=0;k<batch.logs[c].runs;++k) {
            const U index=first+k;
            const auto& run=batch.runs[index];
            const U a=run.trackerR,b=run.trackerS,start=offset;
            offset=run.end;
            if (!a && !b) continue;
            const U left=HostIndex(a?a:b);
            const U right=!a || !b || a==b?left:HostIndex(b);
            if (left==kHosts || right==kHosts) { admitted=false; break; }
            if (!j.stream && (a!=b || (run.flags&kntwr_contact::FlagEnemyArm))) {
                batch.hosts[left].blocked=batch.hosts[right].blocked=true;
                continue;
            }
            if (left!=right) {
                U l=Root(left),r=Root(right);
                if (l!=r) {
                    if (batch.hosts[l].count<batch.hosts[r].count) std::swap(l,r);
                    batch.hosts[r].parent=l;
                    batch.hosts[l].count+=batch.hosts[r].count+1;
                }
            }
            batch.links[index]={first+start,offset-start,previous,left,right};
            previous=index;
        }
    }
    for (U i=0;i<batch.hostCount;++i) batch.hosts[i].count=0;
    if (admitted) while (previous!=kEnd) {
        const U index=previous;
        auto& link=batch.links[index];
        previous=link.next;
        auto& host=batch.hosts[Root(link.left)];
        if (host.blocked) continue;
        link.next=host.first;
        host.first=index;
        host.count+=link.count;
        ready+=link.count;
    }
    if (ready>=2*kPlanGrain && (batch.hostCount>1 || j.stream)) {
        batch.chunks=(std::min)(kChunks,(std::min)(batch.hostCount,ready/kPlanGrain));
        Dispatch(j,RunPhase);
        for (U n=0;n<batch.chunks;++n) {
            appends+=batch.appends[n]; processed+=batch.processed[n];
            pipelineWords[CrossHostRows]+=batch.cross[n];
            pipelineWords[GrowthRows]+=batch.growth[n];
            pipelineWords[EnemyRows]+=batch.enemy[n];
        }
        batch.chunks=chunks;
        kntwr_contact::CountBatch(0,appends,0);
    }
    if (batch.hostCount) memset(batch.slots,0,sizeof(batch.slots));
    batch.hostCount=0;
    return processed;
}
// A window contains only pinned LAND plans. Validation is read-only and joins
// before the first effect. A refusal or an opaque callback invalidates the suffix.
void DrainPending(Job& j,bool& continued) {
    bool validated=j.validate && batch.pendingCount>=2*kPlanGrain;
    if (validated) {
        if (j.clean) {
            batch.chunks=j.chunks;
            ++pipelineWords[FusedValidations];
        } else {
            batch.chunks=(std::min)(kChunks,batch.pendingCount/kPlanGrain);
            Dispatch(j,ValidationPhase);
        }
        ++phaseWords[ValidationBatches]; phaseWords[ValidationRows]+=batch.pendingCount;
        for (U n=0;n<batch.chunks;++n) validated &= batch.valid[n];
        if (!validated) ++phaseWords[ValidationRefusals];
    }
    if (validated && j.effects) {
        ownerClock.Next(OwnerDrain);
        const auto start=Clock();
        const bool full=kntwr_query_identity::FullSerials();
        const U processed=binding.no_pipeline?0:DispatchRuns(j,full);
        pipelineWords[WorkerTrackerRows]+=processed;
        pipelineWords[OwnerTrackerRows]+=batch.pendingCount-processed;
        for (U n=0;n<batch.chunks;++n) {
            const U first=batch.offset[n];
            if (!batch.logs[n].runs) continue;
            effectWords[LogRuns]+=batch.logs[n].runs;
            if (!kntwr_contact::ApplyEffects(*j.contact,batch.pending+first,batch.runs+first,
                    batch.logs[n],full,phaseWords[TrackerOps],phaseWords[Remainders])) CallbackFailed(continued);
        }
        pipelineWords[DrainUs]+=Micros(start);
        ownerClock.Next(OwnerWalk);
        effectWords[LogUses]+=batch.pendingCount;
        batch.pendingCount=0;
        return;
    }
    if (j.partition) {
        // A refused log has published nothing. Ignore the packed enemy
        // suffixes here: they are consumed by the second pass below.
        for (U c=0;c<j.chunks;++c) {
            const auto& out=j.streamChunk[c];
            const U end=out.first+out.tracker+out.writes+out.avoid;
            for (U n=out.first;n<end;++n) {
                const auto& row=batch.pending[n];
                kntwr_contact::CountPlan(*row.plan);
                ++effectWords[SerialContacts];
                U calls=0;
                if (!kntwr_contact::Replay(*j.contact,*row.plan,row.r,row.s,&ContactOriginal,&j,calls))
                    CallbackFailed(continued);
            }
        }
        batch.pendingCount=0;
        return;
    }
    // A rejected window has published nothing. Keep native growth and any opaque
    // stale-plan callback on the owner; only the opt-out uses tracker buckets.
    for (U n=0;n<batch.pendingCount;++n) {
        const auto& item=batch.pending[n];
        if (j.effects) kntwr_contact::CountPlan(*item.plan);
        if (!j.effects && QueueTrackers(j,*item.plan,static_cast<B*>(item.r),static_cast<B*>(item.s),continued,validated)) continue;
        if (batch.rows || batch.hostCount) DrainTrackers(j,continued);
        U calls=0;
        ++effectWords[SerialContacts];
        if (!kntwr_contact::Replay(*j.contact,*item.plan,item.r,item.s,&ContactOriginal,&j,calls)) CallbackFailed(continued);
        validated=false;
    }
    batch.pendingCount=0;
}
void ApplyRecord(Job& j,U i,bool& continuedAfterFault,U& contactIndex) {
    Arena& a=*arena; B* r=a.rec[i];
    ++words[Records];
    if (!(a.flags[i]&3)) return;
    ++words[EligibleQueries];
    if (a.nativeRecord[i]) { ++words[NodeFallbacks]; NativeQuery(r); return; }
    words[Pairs]+=a.span[i];
    for (U n=0;n<a.accepted[i];++n) {
        const Packet& p=a.packets[a.outgoing[a.acceptedFirst[i]+n]];
        B* s=a.rec[p.other];
        // Native-local queries need their original +40 progression. Only this cold mixed
        // path interleaves redistribution and callbacks; supported stages time whole passes.
        if (j.nativeQueries) {
            Timing redistribution=Begin(j); Redistribute<false>(j,i,p);
            End(j,redistribution,RedistributeUs,RedistributeThreadUs);
        }
        Timing callback={}; if (j.nativeQueries) callback=Begin(j);
        ++words[Contacts]; ++words[Callbacks];
        bool completed;
        if (j.contact) {
            // Opaque callbacks see every preceding effect and fence the next validation window.
            const kntwr_contact::Plan& plan=a.plans[a.acceptedFirst[i]+n];
            using namespace kntwr_contact;
            const bool pending=j.validate && (plan.kind==KindPort || (plan.flags&FlagEnemyArm));
            if (!j.effects || !pending) CountPlan(plan);
            if (plan.kind==KindPort)
                ++effectWords[(plan.flags&FlagAvoid)?AvoidContacts:
                    (plan.flags&(FlagWriteR|FlagWriteS))?WriteContacts:TrackerOnly];
            else ++effectWords[plan.kind==KindDiffTeam?EnemyContacts:plan.kind==KindForeign?OpaqueContacts:UnsupportedContacts];
            std::uint32_t native_callbacks=0;
            if (pending) {
                batch.pending[batch.pendingCount++]={&plan,r,s};
                if (batch.pendingCount==kBatchRows) DrainPending(j,continuedAfterFault);
                completed=true;
            } else if (j.overlap && binding.workers && !j.validate && QueueTrackers(j,plan,r,s,continuedAfterFault,false)) completed=true;
            else {
                // Original callbacks can inspect, append or clear the very same tracker.
                if (batch.pendingCount) DrainPending(j,continuedAfterFault);
                if (batch.rows || batch.hostCount) DrainTrackers(j,continuedAfterFault);
                ++effectWords[SerialContacts];
                completed=kntwr_contact::Replay(*j.contact,plan,r,s,&ContactOriginal,&j,native_callbacks);
            }
        } else {
            ++effectWords[UnplannedContacts]; ++effectWords[SerialContacts];
            completed=CallbackGuard(j,s,r);
        }
        ++contactIndex;
        if (!completed) CallbackFailed(continuedAfterFault);
        if (j.nativeQueries) End(j,callback,CallbackUs,CallbackThreadUs);
    }
    if (j.nativeQueries) At<B>(r,0x40)=1;
}
void PrepareStream(Job& j) {
    if (!j.prepareStream || !j.contact || !kntwr_contact::CanValidateOnWorkers(*j.contact)) {
        j.direct=false;
        return;
    }
    bool enemy=false,opaque=false;
    j.clean=true;
    for (U c=0;c<j.planChunks;++c) {
        if (j.chunkDeferred[c]) { j.direct=j.clean=false; return; }
        if (j.nonPort[c]) j.clean=false;
        enemy|=j.enemyFence[c];
        opaque|=j.opaque[c];
    }
    // Fixed LAND-before-enemy order, independent of the pool size. A foreign
    // virtual, a deferred frame or an unsupported plan retains every fence.
    j.partition=!binding.no_tail && enemy && !opaque;
    if (!j.effects && !j.partition) return;
    if (j.partition) j.clean=true;
    j.stream=true;
    if (j.direct && !j.clean) {
        // A foreign or partially admitted enemy stream retains the old
        // exact fence positions. No provisional row has been published.
        j.direct=false;
        for (U c=0;c<j.chunks;++c) {
            j.streamChunk[c]={};
            const U start=c*j.chunkSize;
            CountStream(j,c,start,(std::min)(start+j.chunkSize,j.count));
        }
    }
    U first=0;
    for (U c=0;c<j.chunks;++c) {
        auto& out=j.streamChunk[c];
        if (j.direct) {
            out.first=j.planOffset[c];
            // Only the totals are published. These independent partitions
            // count every eligible query and every candidate exactly once.
            out.eligible=j.eligible[c];
            out.pairs=j.chunkPairs[c];
        } else {
            const U count=out.first;
            out.first=first;
            first+=count;
        }
    }
    batch.pending=reinterpret_cast<kntwr_contact::EffectRow*>(arena->cellX);
    batch.runs=reinterpret_cast<kntwr_contact::EffectRun*>(arena->csr);
    // Packet data remains live through BuildStream. Links are written only
    // after the store/stream join, when no plan or redistribution can read it.
    batch.links=reinterpret_cast<TrackerBatch::RunLink*>(arena->packets);
}
void ApplyStream(Job& j,bool& continued) {
    auto* rows=batch.pending;
    U first=0;
    words[Records]+=j.workCount;
    words[Contacts]+=j.acceptedTotal;
    words[Callbacks]+=j.acceptedTotal;
    for (U c=0;c<j.chunks;++c) {
        const auto& out=j.streamChunk[c];
        words[EligibleQueries]+=out.eligible;
        words[Pairs]+=out.pairs;
        effectWords[TrackerOnly]+=out.tracker;
        effectWords[WriteContacts]+=out.writes;
        effectWords[AvoidContacts]+=out.avoid;
        effectWords[EnemyContacts]+=j.partition?out.fences:out.enemy;
        effectWords[OpaqueContacts]+=out.opaque;
        effectWords[UnsupportedContacts]+=out.unsupported;
        if (j.partition) { first+=out.fences; continue; }
        for (U n=0;n<out.fences;++n) {
            const U fence=j.sparse[out.first+n];
            if (first<fence) {
                batch.pending=rows+first;
                batch.pendingCount=fence-first;
                DrainPending(j,continued);
            }
            const auto& row=rows[fence];
            kntwr_contact::CountPlan(*row.plan);
            ++effectWords[SerialContacts];
            U calls=0;
            if (!kntwr_contact::Replay(*j.contact,*row.plan,row.r,row.s,&ContactOriginal,&j,calls))
                CallbackFailed(continued);
            first=fence+1;
        }
    }
    if (j.partition) {
        tailWords[EnemyDeferred]+=first;
        batch.pendingCount=j.acceptedTotal-first;
        if (batch.pendingCount) DrainPending(j,continued);
        for (U c=0;c<j.chunks;++c) {
            U end=c+1<j.chunks?j.streamChunk[c+1].first:j.acceptedTotal;
            for (U n=0;n<j.streamChunk[c].fences;++n) {
                const auto& row=rows[--end];
                kntwr_contact::CountPlan(*row.plan);
                ++effectWords[SerialContacts];
                U calls=0;
                if (!kntwr_contact::Replay(*j.contact,*row.plan,row.r,row.s,&ContactOriginal,&j,calls))
                    CallbackFailed(continued);
            }
        }
    } else if (first<j.acceptedTotal) {
        batch.pending=rows+first;
        batch.pendingCount=j.acceptedTotal-first;
        DrainPending(j,continued);
    }
}
void Apply(Job& j) {
    Arena& a=*arena;
    batch.pending=batch.localRows;
    batch.runs=batch.localRuns;
    batch.links=batch.localLinks;
    // All speculative phases were read-only. Parallel stores begin only after admission.
    // Store faults are not caught as restartable preparation faults.
    if (j.nativeQueries) {
        Timing stores=Begin(j); Dispatch(j,CommitPhase); End(j,stores,StoreUs,StoreThreadUs);
    }
    if (j.rebuild) {
        At<B>(j.manager,0x268)=0; ++words[Rebuilds];
        ++orderWords[j.slotOrder?SlotUses:SlotFallbacks];
        if (j.slotOrder) orderWords[SlotRecords]+=j.workCount;
        // The streaming path publishes this permutation at commit.
        if (binding.no_stream)
            for (U n=0;n<j.workCount;++n) j.work[n]=Address(a.rec[a.order[n]]);
    }
    kntwr_contact::Stage contactStage;
    bool contactStageOpen=binding.contact_mode && a.plans &&
        kntwr_contact::BeginStage(contactStage,ContactModel(j.manager));
    j.contact=contactStageOpen?&contactStage:nullptr;
    if (contactStageOpen) contactStage.fold=j.fold;
    // Below one grain keep the no-wake serial path. Mixed native queries still redistribute
    // at callback positions; without a pool the serial order is also the reference order.
    j.overlap=contactStageOpen && !j.nativeQueries && (binding.workers || j.prepareStream) && j.acceptedTotal>=kPlanGrain;
    j.validate=j.overlap && binding.workers && binding.contact_mode==kntwr_contact::ModeWorkers &&
        !binding.no_contact_validation_workers && kntwr_contact::CanValidateOnWorkers(*j.contact);
    j.effects=j.validate && !binding.no_effect_log;
    if (!j.nativeQueries && !j.overlap) {
        if (j.fold) Scatter(j);
        RedistributeAll(j);
        CommitLabels(j);
    }
    if (contactStageOpen) {
        j.planChunks=j.linked?j.chunks:(std::max)(1u,(std::min)(kChunks,j.acceptedTotal/kPlanGrain));
        j.direct=j.project && j.linked && j.effects && j.prepareStream;
        if (j.direct) batch.pending=reinterpret_cast<kntwr_contact::EffectRow*>(a.cellX);
        const U beforeRedistribute=words[RedistributeUs];
        ULONGLONG wall=Clock();
        Dispatch(j,ContactPlanPhase);
        phaseWords[PlanDispatchUs]+=Micros(wall);
        phaseWords[OverlapRedistributeUs]+=words[RedistributeUs]-beforeRedistribute;
        if (j.failure) {
            // A plan chunk fault invalidates every plan, never the already admitted stores.
            // Drain redistribution, finish the numeric commit and run original callbacks once.
            j.contact=nullptr;
            j.failure=0;
        }
        if (j.overlap) {
            PrepareStream(j);
            CommitLabels(j);
        }
        // End the pristine prediction epoch before any owner continuation.
        contactStage.fold=false;
        ULONGLONG end=wall,busy=0,deferred=0;
        for (U n=0;n<j.planChunks;++n) {
            if (kntwr_attribution::enabled) {
                end=(std::max)(end,j.chunkPlanEnd[n]);
                busy+=j.chunkBusy[n];
            }
            if (j.contact && j.chunkDeferred[n]) {
                if (!deferred) deferred=Clock();
                const U* rows=j.sparse+PlanStart(j,n);
                for (U i=0;i<j.chunkDeferred[n];++i) {
                    auto& plan=a.plans[rows[i]];
                    B *r=a.rec[plan.keyR],*s=a.rec[plan.keyS];
                    kntwr_contact::Predict(*j.contact,plan,r,s);
                    if ((j.effects || j.prepareStream) && plan.kind==kntwr_contact::KindDiffTeam)
                        kntwr_contact::PredictEnemyArm(*j.contact,plan,r,s);
                }
                planPredicted+=j.chunkDeferred[n];
                phaseWords[DeferredRows]+=j.chunkDeferred[n];
            }
            planPredicted+=j.chunkPlanned[n];
        }
        if (deferred) {
            deferred=Clock()-deferred;
            phaseWords[DeferredUs]+=static_cast<U>(deferred*1000000/frequency.QuadPart);
        }
        planRows=j.acceptedTotal;
        if (kntwr_attribution::enabled)
            kntwr_contact::AddPlanTime(static_cast<U>((end-wall+deferred)*1000000/frequency.QuadPart),
                static_cast<U>((busy+deferred)*1000000/frequency.QuadPart));
    }
    // Approved split-pass visibility: all supported callbacks see final sums,
    // velocities, conditional labels and processed bytes.
    ++tailWords[j.partition?EnemyUses:EnemyFallbacks];
    ++effectWords[j.fusedGather?FusedGathers:UnfusedGathers];
    ++pipelineWords[binding.no_pipeline?PipelineFallbacks:PipelineUses];
    const U beforeLogs=effectWords[LogUses];
    bool continuedAfterFault=false; U contactIndex=0; Timing callbacks=Begin(j);
    ownerClock.Next(OwnerWalk);
    ++pipelineWords[j.stream?StreamUses:StreamFallbacks];
    ++reciprocalWords[j.linked?LinkedUses:LinkedFallbacks];
    if (j.stream) {
        ApplyStream(j,continuedAfterFault);
        contactIndex=j.acceptedTotal;
    } else for (U n=0;n<j.workCount;++n) ApplyRecord(j,a.order[n],continuedAfterFault,contactIndex);
    if (batch.pendingCount) DrainPending(j,continuedAfterFault);
    if (batch.rows) DrainTrackers(j,continuedAfterFault);
    effectWords[LogFallbacks]+=contactIndex-(effectWords[LogUses]-beforeLogs);
    if (contactStageOpen) kntwr_contact::EndStage(contactStage,contactIndex);
    if (!j.nativeQueries) End(j,callbacks,CallbackUs,CallbackThreadUs);
    ownerClock.Next(OwnerOther);
    // After numeric commit, native-query fallback for a solver suffix would apply impulses twice.
    // Finish its precomputed owner work instead; sticky ORIGINAL-stage fallback begins next tick.
}
constexpr U kStockStageBits=0x10020, kGuardRecords=131072;
volatile LONG rebuildGuards;
struct NativeQueryContext {
    U bits[0x2004/4],reserved,capacity,count;
    uint16_t* ids;
};
static_assert(offsetof(NativeQueryContext,capacity)==0x2008 &&
    offsetof(NativeQueryContext,ids)==0x2010,"native collision query context ABI");
U GuardedRebuild(void* manager,U queryFn,U freeFn) {
    B* m=static_cast<B*>(manager);
    U primary=At<U>(m,0x24c),workCount=At<U>(m,0x260);
    B** registry=At<B**>(m,0x250); B** work=At<B**>(m,0x264);
    ResetDiagnostic();
    // Rebuild may enqueue every primary, even when workCount is smaller. Refuse before
    // the first native write if its real vector cannot hold that permutation.
    if (primary>kGuardRecords || workCount>primary || At<U>(m,0x25c)<primary ||
        !registry || !work || !queryFn || !freeFn) {
        Job refused={}; refused.forceNative=true; refused.rebuild=true; refused.terminal=1;
        if (primary>kGuardRecords) RefuseCapacity(refused,CapacityPrimaryRecords,primary,kGuardRecords);
        else if (workCount>primary) RefuseCapacity(refused,CapacityWorkPrimary,workCount,primary);
        else if (At<U>(m,0x25c)<primary) RefuseCapacity(refused,CapacityWorkStorage,primary,At<U>(m,0x25c));
        else Fail(refused,LayoutFallbacks);
        PublishRefusal(refused,false);
        return 0xffffffffu;
    }
    for (U i=0;i<primary;++i)
        if (!registry[i] || At<U>(registry[i],0x2c)>=kntwr_contact::kAvoidSerialCap) {
            Job refused={}; refused.forceNative=true; refused.rebuild=true; refused.terminal=1;
            if (registry[i])
                RefuseCapacity(refused,CapacityRecordSerial,At<U>(registry[i],0x2c),kntwr_contact::kAvoidSerialCap-1,i);
            else Fail(refused,LayoutFallbacks);
            PublishRefusal(refused,false);
            return 0xffffffffu;
        }
    U seen[kGuardRecords/32]={};
    NativeQueryContext query={};
    using QueryFn=void (__thiscall*)(void*,NativeQueryContext*);
    using FreeFn=void (__cdecl*)(void*);
    U seed=0,queued=0,next=0;
    At<B>(m,0x268)=0;
    while (seed<workCount) {
        B* record;
        if (queued>next) record=work[next++];
        else {
            U bit=1u<<(seed&31);
            if (seen[seed>>5]&bit) { ++seed; continue; }
            seen[seed>>5]|=bit; ++queued;
            record=work[next++]=registry[seed++];
        }
        reinterpret_cast<QueryFn>(queryFn)(record,&query);
        for (U n=0;n<query.count;++n) {
            // Deliberately retain the native ABI's u16 SERIAL -> primary-slot alias.
            // Full-width seed safety is not a full-ID neighbor/query correctness claim.
            U id=query.ids[n],bit=1u<<(id&31);
            if (id<primary && !(seen[id>>5]&bit)) {
                seen[id>>5]|=bit; work[queued++]=registry[id];
            }
            query.bits[id>>5]&=~bit;
        }
        query.count=0;
    }
    if (query.ids) reinterpret_cast<FreeFn>(freeFn)(query.ids);
    return 0;
}
U Original(void* manager) {
    return GuardedStage(manager,V(0x57dc30),V(0x81a790),V(0xff7ef0));
}
U StageImpl(void* manager,bool nativeOnly);
} // namespace
U GuardedStage(void* manager,U stageFn,U queryFn,U freeFn,volatile U* guardCounter) {
    B* m=static_cast<B*>(manager);
    // +1F0 is the next shared creation serial, not the number of live primaries.
    // The avoidance allocation has an explicit serial domain; never retry stock outside it.
    if (At<U>(m,0x1f0)>kntwr_contact::kAvoidSerialCap) {
        Job refused={}; refused.fullIdentity=true; refused.forceNative=true; refused.terminal=1;
        ResetDiagnostic();
        RefuseCapacity(refused,CapacityNextSerial,At<U>(m,0x1f0),kntwr_contact::kAvoidSerialCap);
        PublishRefusal(refused,false);
        return 0xffffffffu;
    }
    B* root=At<B*>(m,0),*model=At<B*>(root,8);
    bool rebuild=At<B>(m,0x268)==1 || At<U>(model,0x58)%100==0;
    if (At<U>(m,0x1f0)>65536) {
        if (rebuild) {
            _InterlockedIncrement(&rebuildGuards);
            if (guardCounter) _InterlockedIncrement(reinterpret_cast<volatile LONG*>(guardCounter));
        }
        return StageImpl(manager,true);
    }
    if (rebuild && (std::max)(At<U>(m,0x24c),At<U>(m,0x260))>kStockStageBits) {
        _InterlockedIncrement(&rebuildGuards);
        if (guardCounter) _InterlockedIncrement(reinterpret_cast<volatile LONG*>(guardCounter));
        return GuardedRebuild(manager,queryFn,freeFn);
    }
    using StageFn=U (__thiscall*)(void*);
    return reinterpret_cast<StageFn>(stageFn)(manager);
}
U RebuildGuards() { return static_cast<U>(rebuildGuards); }
void SamplePacket(U out[PacketWordCount]) { memcpy(out,packetWords,sizeof packetWords); }
void SampleFold(U out[FoldWordCount]) { memcpy(out,foldWords,sizeof foldWords); }
void SampleReciprocal(U out[ReciprocalWordCount]) { memcpy(out,reciprocalWords,sizeof reciprocalWords); }
void SampleProjection(U out[ProjectionWordCount]) { memcpy(out,projectionWords,sizeof projectionWords); }
bool Start(const Binding& value) {
    Stop(); binding=value; memset(words,0,sizeof(words)); memset(sourceWords,0,sizeof(sourceWords));
    memset(phaseWords,0,sizeof(phaseWords));
    memset(effectWords,0,sizeof(effectWords));
    memset(pipelineWords,0,sizeof(pipelineWords));
    memset(tailWords,0,sizeof(tailWords));
    memset(orderWords,0,sizeof(orderWords));
    memset(stallWords,0,sizeof stallWords);
    memset(worstWords,0,sizeof worstWords);
    memset(packetWords,0,sizeof packetWords);
    memset(foldWords,0,sizeof foldWords);
    memset(reciprocalWords,0,sizeof reciprocalWords);
    memset(projectionWords,0,sizeof projectionWords);
    stageTick=0;
    faulted=false; diagnosticClaim=0; rebuildGuards=0;
    registryMapBuilds=registryMapHits=0;
    kntwr_contact::Start(binding.image_delta,binding.contact_mode);
    if (kntwr_attribution::enabled) QueryPerformanceFrequency(&frequency);
    kntwr_pool_observer::Name(&Chunk, "contact");
    return true;
}
U EstimateActivationBytes(const kntwr_workload::Capacity& capacity) {
    Limits limits;
    if (!CapacityLimits(capacity,limits,binding.workers)) return 0xffffffffu;
    U base=ReservationBytes(limits),contacts=ContactReservationBytes(limits.contacts,binding.contact_mode!=0);
    return RoundedReservation(static_cast<ULONGLONG>(base)+contacts);
}
static bool AllocateArena(void* manager,const Limits& limits,bool plans,bool (*admit)(U)) {
    const U bytes=ReservationBytes(limits), contacts=ContactReservationBytes(limits.contacts,plans);
    const U total=RoundedReservation(static_cast<ULONGLONG>(bytes)+contacts);
    if (total==UINT32_MAX || (admit && !admit(total))) return false;
    B* base=static_cast<B*>(VirtualAlloc(nullptr,bytes,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if (!base) return false;
    B* packets=contacts ? static_cast<B*>(AllocateContacts(contacts)) : nullptr;
    if (contacts && !packets) { VirtualFree(base,0,MEM_RELEASE); return false; }
    memset(base,0,bytes);
    if (packets) memset(packets,0,contacts);
    if (admit && !admit(0)) {
        if (packets) VirtualFree(packets,0,MEM_RELEASE);
        VirtualFree(base,0,MEM_RELEASE);
        return false;
    }
    if (arena) Stop();
    kPrimary=limits.primary; kRecords=limits.records; kCells=limits.cells;
    kMembers=limits.members; kPairs=limits.pairs; kLanes=limits.lanes;
    kHash=limits.hash; kContacts=limits.contacts;
    allocation=base; contactAllocation=packets;
    contactPlansReserved=plans; contactBytes=contacts;
    Layout(storage,allocation,limits);
    ContactLayout(storage,contactAllocation,limits.contacts,plans);
    storageBytes=total; arena=&storage; activationManager=manager;
    return true;
}
bool Activate(void* manager,const kntwr_workload::Capacity& capacity) {
    Stop();
    Limits limits;
    return manager && CapacityLimits(capacity,limits,binding.workers) &&
        AllocateArena(manager,limits,binding.contact_mode!=0,nullptr);
}
bool ResumeFromOwnerAudit(void* manager,const Binding& requested,const kntwr_workload::Capacity& capacity,
                          bool (*admit)(U)) {
    Limits limits;
    if (!manager || (arena && manager!=activationManager) || faulted ||
        !CapacityLimits(capacity,limits,requested.workers)) return false;
    const bool plans=requested.contact_mode!=0, addPlans=plans && !contactPlansReserved;
    if (!arena || limits.primary>kPrimary || limits.records>kRecords || limits.cells>kCells ||
        limits.members>kMembers || limits.pairs>kPairs || limits.lanes>kLanes || addPlans) {
        // Keep the measured contact high-water mark when restoring lanes after audit-only growth.
        if (arena) limits.contacts=(std::max)(limits.contacts,kContacts);
        if (!AllocateArena(manager,limits,plans,admit)) return false;
        if (addPlans) kntwr_contact::Start(requested.image_delta,requested.contact_mode);
    } else if (!admit(0)) return false;
    registryMap=RegistryMapCache{};
    previousPrimary=0;
    binding=requested;
    return true;
}
U StorageBytes() { return storageBytes; }
U EstimateContactGrowthBytes(U contacts) {
    if (!arena || contacts<=kContacts || contacts>kPairs || contacts>kNoPacket) return 0xffffffffu;
    U bytes=ContactReservationBytes(contacts,contactPlansReserved);
    if (bytes==0xffffffffu) return 0xffffffffu;
    if (static_cast<ULONGLONG>(storageBytes)-contactBytes+bytes>0xffffffffu) return 0xffffffffu;
    return bytes<=contactBytes?0:bytes;
}
bool GrowContactStorage(void* manager,U contacts) {
    if (manager!=activationManager) return false;
    U bytes=EstimateContactGrowthBytes(contacts);
    if (bytes==0xffffffffu) return false;
    B* replacement=contactAllocation;
    if (bytes) {
        replacement=static_cast<B*>(AllocateContacts(bytes));
        if (!replacement) return false;
        memset(replacement,0,bytes);
    } else bytes=contactBytes; // Re-carve existing allocation-granularity slack.
    Arena next{};
    ContactLayout(next,replacement,contacts,contactPlansReserved);
    // Dispatch has drained and no game writes have begun. Publish all four arrays
    // together only after reservation/prefault succeeds; no stale packets need copying.
    B* previous=contactAllocation;
    arena->packets=next.packets; arena->outgoing=next.outgoing;
    arena->incoming=next.incoming; arena->plans=next.plans;
    contactAllocation=replacement; kContacts=contacts;
    storageBytes=storageBytes-contactBytes+bytes; contactBytes=bytes;
    if (previous && previous!=replacement) VirtualFree(previous,0,MEM_RELEASE);
    return true;
}
void Stop() {
    registryMap=RegistryMapCache{};
    previousPrimary=0;
    if (allocation) VirtualFree(allocation,0,MEM_RELEASE);
    if (contactAllocation) VirtualFree(contactAllocation,0,MEM_RELEASE);
    allocation=contactAllocation=nullptr; arena=nullptr; activationManager=nullptr;
    storageBytes=contactBytes=0; contactPlansReserved=false;
    storage=Arena{};
}
void RetireToOwnerAudit() {
    binding.read_grid=nullptr; binding.contact_mode=0;
    binding.workers=0; binding.dispatch=nullptr; binding.pool=0;
    planRows=planPredicted=0;
}
void Sample(U out[WordCount]) { memcpy(out,words,sizeof(words)); }
void SampleSource(U out[SourceWordCount]) { memcpy(out,sourceWords,sizeof(sourceWords)); }
void SamplePhases(U out[PhaseWordCount]) { memcpy(out,phaseWords,sizeof(phaseWords)); }
void SampleEffects(U out[EffectWordCount]) { memcpy(out,effectWords,sizeof(effectWords)); }
void SamplePipeline(U out[PipelineWordCount]) { memcpy(out,pipelineWords,sizeof(pipelineWords)); }
void SampleTail(U out[TailWordCount]) { memcpy(out,tailWords,sizeof(tailWords)); }
void SampleOrder(U out[OrderWordCount]) { memcpy(out,orderWords,sizeof(orderWords)); }
void SampleStalls(U out[StallWordCount]) { memcpy(out,stallWords,sizeof(stallWords)); }
void BeginTick(U tick) { stageTick=tick; }
void SampleWorst(U out[WorstWordCount]) { memcpy(out,worstWords,sizeof(worstWords)); }
void RegistryMapOperations(U& builds,U& hits) { builds=registryMapBuilds; hits=registryMapHits; }
const kntwr_contact::Plan* ContactPlans(U& rows,U& predicted) {
    rows=planRows; predicted=planPredicted;
    return arena?arena->plans:nullptr;
}
namespace {
U StageImpl(void* manager,bool nativeOnly) {
    ++words[Calls]; ULONGLONG start=Clock(); Job job={};
    const bool timed=kntwr_attribution::enabled;
    U before[PipelineWordCount];
    if (timed) {
        memset(stageStalls,0,sizeof stageStalls);
        memset(stageInline,0,sizeof stageInline);
        stageRecord[4]=stageRecord[5]=0;
        memcpy(before,pipelineWords,sizeof(before));
        ownerClock={start,before[DispatchUs],0,OwnerOther};
    }
    planRows=planPredicted=0; ResetDiagnostic(); bool auditRetried=false;
    job.fullIdentity=At<U>(manager,0x1f0)>65536; job.forceNative=nativeOnly;
    if (At<U>(manager,0x1f0)>kntwr_contact::kAvoidSerialCap) {
        job.terminal=1;
        RefuseCapacity(job,CapacityNextSerial,At<U>(manager,0x1f0),kntwr_contact::kAvoidSerialCap);
    } else if (!arena) job.failure=ArenaFallbacks;
    else if (manager!=activationManager) job.failure=LayoutFallbacks;
    else if (faulted) job.failure=StickyFallbacks;
    else if ((binding.workers && !binding.dispatch) ||
        (!job.fullIdentity && (!binding.dispatch || !binding.workers))) job.failure=PoolFallbacks;
    else {
        __try { if (!Prepare(job,manager) && !job.failure) Fail(job,LayoutFallbacks); }
        __except(Fault(job,GetExceptionCode())) {}
    }
    if (job.failure) registryMap.valid=false;
    if (job.failure && job.fullIdentity && !job.terminal && !nativeOnly && binding.read_grid &&
        job.refusalReason!=CapacityContactPackets && arena && manager==activationManager &&
        !faulted && (!binding.workers || binding.dispatch)) {
        ++sourceWords[OwnedRefusals];
        ++tailWords[RepairFallbacks];
        const U issue=words[DiagnosticReason];
        ++tailWords[issue==OwnId || issue==OwnOwner?RefusedIdentity:RefusedTopology];
        job=Job{}; job.fullIdentity=true; job.forceNative=true;
        ResetDiagnostic(); auditRetried=true;
        __try { if (!Prepare(job,manager) && !job.failure) Fail(job,LayoutFallbacks); }
        __except(Fault(job,GetExceptionCode())) {}
    }
    U result=0;
    if (job.failure) {
        registryMap.valid=false;
        if (job.failure==StickyFallbacks) faulted=true;
        ++words[FallbackTicks]; ++words[job.failure];
        // Owned mode requested: every original-stage fallback (missing/stale view included) is a refusal.
        if (binding.read_grid) ++sourceWords[OwnedRefusals];
        sourceWords[Source]=SourceNone;
        PublishRefusal(job,auditRetried);
        result=(job.terminal || job.fullIdentity)?0xffffffffu:Original(manager);
    } else {
        Timing apply=Begin(job); Apply(job); End(job,apply,ApplyUs,ApplyThreadUs);
        if (faulted) registryMap.valid=false;
        ++words[SolverTicks]; words[Cells]+=job.owned?job.view->cells:arena->occupiedCount;
        sourceWords[Source]=job.owned?SourceOwned:SourceNativeAudit;
        ++sourceWords[job.owned?OwnedStages:NativeStages];
        words[MaxPairs]=(std::max)(words[MaxPairs],job.totalPairs);
        words[MaxRecords]=(std::max)(words[MaxRecords],job.workCount);
        if (kntwr_capacity::active) {
            kntwr_capacity::Record(kntwr_capacity::Collision,allocation,storageBytes-contactBytes,
                kPrimary,kRecords,kMembers,kCells,kHash,kLanes,job.primaryCount,job.workCount,job.count,
                job.owned ? job.view->cells : arena->occupiedCount,
                job.owned ? job.view->memberships : static_cast<U>(job.auditVisits),
                job.owned,job.rows!=nullptr,job.prepareStream);
            // ContactLayout places outgoing immediately after the carved packet array.
            const U packetCapacity=(reinterpret_cast<U>(arena->outgoing)-reinterpret_cast<U>(arena->packets))/sizeof(Packet);
            kntwr_capacity::Record(kntwr_capacity::Contacts,contactAllocation,contactBytes,
                kContacts,packetCapacity,sizeof(Packet),2*sizeof(U),contactPlansReserved ? sizeof(kntwr_contact::Plan) : 0,
                job.acceptedTotal,job.contactCount,planRows,job.fold,job.totalPairs);
        }
    }
    const U elapsed=Micros(start);
    ++packetWords[job.rows && !job.failure?RowUses:RowFallbacks];
    ++foldWords[job.fold && !job.failure?FoldUses:FoldFallbacks];
    ++reciprocalWords[job.reciprocal && !job.failure?ReciprocalUses:ReciprocalFallbacks];
    ++projectionWords[job.project && !job.failure?ProjectionUses:ProjectionFallbacks];
    if (job.project && !job.failure) {
        for (U n=0;n<job.chunks;++n) {
            projectionWords[ProjectedRecords]+=job.reused[n];
            projectionWords[RecomputedRecords]+=job.recomputed[n];
        }
        if (job.direct) projectionWords[ProjectedPlans]+=job.acceptedTotal;
    }
    if (job.fold && !job.failure) foldWords[FoldContacts]+=job.acceptedTotal;
    if (!timed) return result;
    words[StageUs]+=elapsed; words[MaxUs]=(std::max)(words[MaxUs],elapsed);
    ownerClock.Finish(elapsed);
    pipelineWords[BetweenUs]+=elapsed-(pipelineWords[DispatchUs]-before[DispatchUs]);
    U* cohort=stallWords+(elapsed>18000?StallWordCount/2:0);
    if (stageTick>=2502 && stageTick<=4001) {
        ++packetWords[MiddleStages];
        for (U i=0;i<13;++i) for (U field=0;field<3;++field)
            packetWords[MiddleDispatch+3*i+field]+=stageStalls[StallStride*i+field];
    }
    for (U i=0;i<13;++i) worstWords[(elapsed>18000?13:0)+i]+=stageInline[i];
    U* worst=worstWords+WorstCounts;
    if (elapsed>worst[(WorstRows-1)*WorstStride+1]) {
        U i=WorstRows-1;
        while (i && elapsed>worst[(i-1)*WorstStride+1]) --i;
        U* const row=worst+i*WorstStride;
        if (i+1<WorstRows) memmove(row+WorstStride,row,(WorstRows-1-i)*sizeof stageRecord);
        stageRecord[0]=stageTick; stageRecord[1]=elapsed;
        stageRecord[2]=job.totalPairs; stageRecord[3]=job.acceptedTotal;
        memcpy(row,stageRecord,(6+4*(std::min)(stageRecord[4],static_cast<U>(WorstDispatches)))*sizeof(U));
    }
    for (U i=0;i<_countof(stageStalls);i+=StallStride) if (stageStalls[i]) {
        for (U field=0;field<StallWakeMax;++field) cohort[i+field]+=stageStalls[i+field];
        for (U field=StallWakeMax;field<StallStride;++field)
            cohort[i+field]=(std::max)(cohort[i+field],stageStalls[i+field]);
    }
    if (elapsed>18000) {
        ++tailWords[SlowStages]; tailWords[SlowStageUs]+=elapsed;
        tailWords[SlowAudit]+=auditRetried; tailWords[SlowRepaired]+=job.changes!=0;
        tailWords[SlowBalanced]+=job.balanced; tailWords[SlowEnemy]+=job.partition;
        tailWords[SlowGrowth]+=pipelineWords[GrowthRows]-before[GrowthRows];
        for (U n=0;n<4;++n) tailWords[SlowDispatches+n]+=pipelineWords[Dispatches+n]-before[Dispatches+n];
        tailWords[SlowContacts]+=job.acceptedTotal; tailWords[SlowPairs]+=job.totalPairs;
        tailWords[SlowRebuilds]+=job.rebuild;
        tailWords[SlowValidations]+=pipelineWords[DispatchDetail+3*ValidationPhase]-before[DispatchDetail+3*ValidationPhase];
        tailWords[SlowRuns]+=pipelineWords[DispatchDetail+3*RunPhase]-before[DispatchDetail+3*RunPhase];
        for (U n=0;n<=RunPhase;++n) {
            const U i=DispatchDetail+3*n+1;
            tailWords[SlowPhases+n]+=pipelineWords[i]-before[i];
        }
        for (U n=0;n<10;++n) tailWords[SlowOwner+n]+=pipelineWords[OwnerRegistry+n]-before[OwnerRegistry+n];
    }
    return result;
}
} // namespace
U __fastcall Stage(void* manager) { return StageImpl(manager,false); }
}
#pragma float_control(pop)
