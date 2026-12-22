#pragma once
#include "formation/native_formation_batch.h"
#include "formation/native_formation_solver.h"
#include "native_army_solver.h"
#include "native_army_samples.h"
#include "kntwr_runtime.h"
#include <windows.h>
#include <atomic>
#include <initializer_list>
#include <xmmintrin.h>

// Predict slot geometry and the single limited swap. Native allocation,
// command effects, member publication and destructors remain on the owner.
namespace kntwr_army_queue_slots {
using U = uint32_t;
namespace nf = ntw_formation_layout;
namespace va = ntw_formation_batch::va;
using Dispatch = void (__stdcall*)(U, U, U, void*);
constexpr U maxJobs = 256, maxPieces = 64;
struct RowDispatch {
    Dispatch dispatch;
    U pool;
    struct Fill {
        ntw_solver::Workspace* workspace;
        U blocks, csr;
    };
    static void __fastcall Rows(void* context, U i) {
        const auto& job=*static_cast<Fill*>(context);
        const U saved = _mm_getcsr();
        _mm_setcsr(job.csr);
        ntw_solver::FillCostRowBlocks(*job.workspace,4*i,4*i+4 < job.blocks ? 4*i+4 : job.blocks);
        _mm_setcsr(saved);
    }
    static void __fastcall Group(void* context,U i) {
        const auto& job=*static_cast<Fill*>(context);
        const U saved=_mm_getcsr();
        _mm_setcsr(job.csr);
        ntw_solver::SearchGroup(*job.workspace,i,job.blocks);
        _mm_setcsr(saved);
    }
    static void Search(void* context,ntw_solver::Workspace& workspace,U groups) {
        const auto& route=*static_cast<RowDispatch*>(context);
        Fill job{&workspace,groups,_mm_getcsr()&~63u};
        namespace sm=kntwr_army_samples;
        sm::DispatchMeasured(route.dispatch,route.pool,&Group,groups,&job,sm::ExchangeTeam);
    }
    static bool Run(void* context, ntw_solver::Workspace& workspace, U blocks) {
        const auto& route = *static_cast<RowDispatch*>(context);
        Fill job{&workspace,blocks,_mm_getcsr() & ~63u};
        namespace sm=kntwr_army_samples;
        sm::DispatchMeasured(route.dispatch,route.pool,&Rows,(blocks+3)/4,&job,sm::FillTeam);
        return true; // SolveImpl checks all rowDone bits before publishing.
    }
};
inline RowDispatch solverRows;
struct Job {
    U command, formation, layout, generator, selected, man, x, z, cursor[2], mxcsr;
    U height, header[10], path, mode, prior[2], owner, ringSerial;
    nf::HeightField terrain;
    nf::Input input;
    nf::Piece pieces[maxPieces];
    nf::Result result;
    nf::Slot slots[ntw_solver::kMaxM];
    kntwr_army_samples::Roster roster;
    ntw_solver::StepRow rows[ntw_solver::kMaxM];
    ntw_solver::StepResult swap;
    U included, vector, prefix, active, requested;
    bool tail, mounted, initial, due, lazy, issued;
    bool tagged;
    U officers[2],officerFree;
    U original[ntw_solver::kMaxM], roles[ntw_solver::kMaxM];
    float distance;
    bool ready;
};
constexpr U bytes = sizeof(Job) * maxJobs;
inline Job* jobs;
inline bool limited;
inline U count, command, delta, forcedHelper;
// 555CD3 emits one vector immediately before 555CEB. Remember its
// provenance, not the address of a job that a replacement can recycle.
inline kntwr_army_samples::PolicyWord emitted=kntwr_army_samples::R2Unprojected;
enum Word : U { Precomputed, Consumed, Mismatched, Unused, Fallbacks, ForcedUses, ForcedFallbacks, Words };
static_assert(Words == KNTWR_ARMY_QUEUE_WORDS);
inline std::atomic<U> counts[Words];
inline void Add(Word w, U n = 1) {
    const U value = counts[w].load(std::memory_order_relaxed);
    counts[w].store(n > UINT32_MAX - value ? UINT32_MAX : value + n, std::memory_order_relaxed);
}
inline void Snapshot(volatile U* out) {
    for (U i = 0; i < Words; ++i) out[i] = counts[i].load(std::memory_order_relaxed);
}
inline bool Start(U imageDelta, bool slots, U helper) {
    for (auto& c : counts) c.store(0, std::memory_order_relaxed);
    delta = imageDelta;
    forcedHelper = helper;
    if (slots) jobs = static_cast<Job*>(VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    return !slots || jobs;
}
inline void Stop() {
    if (jobs) VirtualFree(jobs, 0, MEM_RELEASE);
    jobs = nullptr;
    count = command = forcedHelper = 0;
}
inline U D(U p) { return *reinterpret_cast<const U*>(p); }
inline uint16_t Control() {
    uint16_t cw;
    __asm fnstcw cw
    return cw;
}
inline U Height(U piece) {
    return D(D(D(D(D(piece + 0x1C) + 0xB4)) + 8) + 0x9C);
}
inline bool ReadPiece(U child, nf::Piece& p, bool geometryOnly=false) {
    const U vt = D(child) - delta;
    if ((vt != va::kChildClassA && vt != va::kChildClassB) ||
        (!geometryOnly && (D(child + 0x48) || D(child + 0x54)))) return false;
    memset(&p, 0, sizeof p);
    p.isArc = vt == va::kChildClassB;
    p.mode = D(child + 4);
    p.angle = *reinterpret_cast<const uint16_t*>(child + 8);
    memcpy(p.p0, reinterpret_cast<void*>(child + 0x0C), sizeof p.p0);
    memcpy(p.p1, reinterpret_cast<void*>(child + 0x14), sizeof p.p1);
    memcpy(p.step, reinterpret_cast<void*>(child + 0x60), sizeof p.step);
    memcpy(&p.width, reinterpret_cast<void*>(child + 0x70), sizeof p.width);
    memcpy(p.dir, reinterpret_cast<void*>(child + 0x8C), sizeof p.dir);
    if (p.isArc) {
        memcpy(p.arcStart, reinterpret_cast<void*>(child + 0x7C), sizeof p.arcStart);
        memcpy(p.center, reinterpret_cast<void*>(child + 0x98), sizeof p.center);
        memcpy(&p.arcWidth, reinterpret_cast<void*>(child + 0xA0), sizeof p.arcWidth);
    }
    return true;
}
// 582081 processes the unit queue before 5820DE visits formations.
inline U UnitCommand(U owner) {
    const U n=D(owner+0xA60);
    return n && n<=4 ? D(owner+0xA40+(n-1)*8) : 0;
}
inline bool Complete(U path) {
    return path && D(path+0x14)==3 && *reinterpret_cast<uint8_t*>(path+0x18) &&
           !*reinterpret_cast<uint8_t*>(path+0x19);
}
inline U ReadyMove(U owner,U f) {
    if (!owner || D(owner+0xADC)!=f) return 0;
    const U move=UnitCommand(owner);
    if (!move || D(move)!=delta+0x1323BB0 || D(move+4)!=owner ||
        *reinterpret_cast<uint8_t*>(move+0xC) || *reinterpret_cast<uint8_t*>(move+0x54) ||
        !Complete(D(move+0x50))) return 0;
    return move;
}
inline bool Terrain(Job& j,U height) {
    j.height=height;
    memcpy(j.header, reinterpret_cast<void*>(j.height), sizeof j.header);
    auto& h = j.terrain;
    h.samples = reinterpret_cast<const float*>(j.header[0]);
    h.sampleCount = j.header[1];
    h.shift = j.header[2];
    h.base = j.header[4];
    h.limit = j.header[5];
    memcpy(&h.half, j.header + 7, 12);
    if (!h.samples || h.shift >= 31 || h.limit < 0 || static_cast<U>(h.limit) >= j.header[3] ||
        (static_cast<uint64_t>(h.limit) << h.shift) + h.limit >= h.sampleCount) return false;
    j.input.terrain = &h;
    return true;
}
// Same units.class gate as the staged .sq4 governor, independent of skirmish mode.
inline bool WidthPenalty(U owner) {
    const U info=D(owner+0x2C);
    if (!info || D(info+0x1C)!=2) return false;
    const U subtype=D(info+0x20);
    if (subtype!=0x0F && subtype!=0x11 && subtype!=0x12) return false; // grenadiers, light, line
    const U army=D(owner+0x1EC);
    return !army || D(army+0x214)!=owner || !*reinterpret_cast<const uint8_t*>(army+0x1B0); // 55AC40
}
// 550A10 installs the ring order's multiplier *before* 584E2D reads
// 565030. Use the unscaled getter and preserve the x87 product until
// the final store. The governor uses the new width.
inline float InitialSpeed(U f,U type,U ring,U width) {
    const auto get=reinterpret_cast<float (__thiscall*)(U,U,U)>(delta+0x565030);
    if (!ring) return get(f,type,0);
    const U owner=D(f+0x510);
    const float raw=get(f,type,1),scale=kntwr_army_samples::F(ring+0x5C);
    const float multiplier=kntwr_army_samples::F(f+0x2780);
    const float w=WidthPenalty(owner) ? kntwr_army_samples::F(width) : 0.f;
    const float start=250.f, end=500.f, span=(end-start)/.35f, floorFactor=.65f;
    float result;
    const bool primary=D(owner+0xADC)==f;
    const bool taper=w>start && w<end, floor=w>=end;
    __asm {
        fld raw
        cmp primary,0
        je governor
        fmul scale
        fmul multiplier
    governor:
        cmp floor,0
        je ramp
        fmul floorFactor
        jmp done
    ramp:
        cmp taper,0
        je done
        fld w
        fsub start
        fdiv span
        fld1
        fsubrp st(1),st(0)
        fmulp st(1),st(0)
    done:
        fstp result
    }
    return result;
}
inline bool Project(Job& j, U f, U cmd,U ring=0) {
    const U n = D(f + 0x18), layout = D(f + 0x628), path = D(cmd + 0x18);
    if (!n || n > ntw_solver::kMaxM || !layout || !path || D(cmd + 4) != f || !D(cmd + 0x34)) return false;
    const U gen = D(D(layout) + 0x24);
    if (gen != delta + va::kGeneratorStock && gen != delta + va::kGeneratorMod) return false;
    j.command = cmd;
    j.formation = f;
    j.layout = layout;
    j.generator = gen;
    j.mxcsr = _mm_getcsr() & ~0x3Fu;
    auto& in = j.input;
    in = {};
    in.men = n;
    in.fpuControlWord = Control();
    if ((in.fpuControlWord & 63) != 63 || (j.mxcsr & 0x1F80) != 0x1F80) return false;
    in.modActive = gen == delta + va::kGeneratorMod;
    memcpy(&in.f, reinterpret_cast<void*>(path + 0x54), 4);
    memcpy(&in.layout8, reinterpret_cast<void*>(layout + 8), 16);

    // 572B00 clamps +30; 531A70 projects the chosen soldier onto the path at
    // +34/+38. Their only writes are to this private command prefix.
    U copy[0x3C / 4];
    memcpy(copy, reinterpret_cast<void*>(cmd), sizeof copy);
    using Projector = void (__thiscall*)(void*);
    j.owner=D(f+0x510);
    j.path=path;
    j.mode=copy[0x20/4];
    memcpy(j.prior,copy+0x34/4,sizeof j.prior);
    if (!j.initial) reinterpret_cast<Projector>(delta + 0x572B00)(copy);
    reinterpret_cast<Projector>(delta + 0x531A70)(copy);
    j.selected = copy[0x30 / 4];
    j.man = D(D(f + 0x1C) + 4 * j.selected);
    j.x = D(j.man + 0x48);
    j.z = D(j.man + 0x50);
    memcpy(j.cursor, copy + 0x34 / 4, sizeof j.cursor);
    if (!j.cursor[0]) return false;
    if (j.initial) {
        // 51A8F4 → 584E91. The first request uses index zero directly;
        // 572B00 only clamps the selected index after these slots exist.
        if (!D(j.man+0x1E8)) return false;
        const float speed=InitialSpeed(f,copy[9],ring,path+0x54);
        float distance[2];
        reinterpret_cast<void (__thiscall*)(U*,float*,float)>(delta+0x54C650)(copy,distance,speed);
        reinterpret_cast<void (__thiscall*)(U*,float,U)>(delta+0x7F0790)(j.cursor,distance[0],j.mode || !copy[10]);
    }

    // 576B3D passes zero: 7F2DA0 walks node+4 predecessors, constructing
    // 63EC00's child from node+C. Empty rings make 624030 allocation-free.
    in.pieces = j.pieces;
    for (U node = j.cursor[0]; node; node = D(node + 4)) {
        if (in.pieceCount == maxPieces || D(node + 0x50) || D(node + 0x5C)) return false;
        U child[0xA4 / 4];
        const U ctor = D(node + 0xC) ? 0x61DEC0 : 0x61DEA0;
        reinterpret_cast<void (__thiscall*)(void*, U)>(delta + ctor)(child, node + 0xC);
        if (!ReadPiece(reinterpret_cast<U>(child), j.pieces[in.pieceCount])) return false;
        const U h = Height(reinterpret_cast<U>(child));
        if (!in.pieceCount) j.height = h;
        else if (j.height != h) return false;
        ++in.pieceCount;
    }
    U origin[5];
    reinterpret_cast<void (__thiscall*)(void*, U*)>(delta + 0x80AEA0)(j.cursor, origin);
    if (origin[4]) return false;
    memcpy(&in.origin.x, origin, 12);
    in.origin.frame = -1;
    return Terrain(j,j.height);
}
// 531A70 projects just the selected soldier onto the command's path.
// 572B00 has already clamped the index on the owner. The path nodes are
// stage-entry inputs; changes of path, cursor or selected pose are misses.
inline void __fastcall ProjectCursor(U cmd) {
    namespace sm=kntwr_army_samples;
    for (U i=0;i<count;++i) {
        const auto& j=jobs[i];
        if (j.command!=cmd || !j.ready) continue;
        if (j.formation!=D(cmd+4) || j.path!=D(cmd+0x18) || j.mode!=D(cmd+0x20) ||
            j.selected!=D(cmd+0x30) || D(j.formation+0x18)!=j.input.men ||
            D(D(j.formation+0x1C)+4*j.selected)!=j.man || D(j.man+0x48)!=j.x || D(j.man+0x50)!=j.z ||
            memcmp(j.prior,reinterpret_cast<void*>(cmd+0x34),sizeof j.prior) || !sm::Environment()) break;
        memcpy(reinterpret_cast<void*>(cmd+0x34),j.cursor,sizeof j.cursor);
        sm::Add(sm::Cursor);
        return;
    }
    sm::Add(sm::CursorFallback);
    reinterpret_cast<void (__thiscall*)(U)>(delta+0x531A70)(cmd);
}
inline void Gather(U f) {
    if (!f || D(f) != delta + va::kFormationVtable || count == maxJobs) return;
    namespace sm=kntwr_army_samples;
    if (sm::issue && sm::batch) {
        const U move=ReadyMove(D(f+0x510),f);
        if (move) {
            // A unit can replace an existing R2. Do not conflate the two
            // jobs or make the earlier projection depend on this one.
            auto& j=jobs[count++];
            j.initial=true; j.formation=f; j.command=move;
            sm::NoteIssue(sm::SlotJobs);
            if (count==maxJobs) return;
        }
    }
    const U n = D(f + 0x460);
    if (!n || n > 8) return; // 8-byte active rows between F+420 and F+460
    const U cmd = D(f + 0x420 + 8 * (n - 1));
    if (!cmd || D(cmd) != delta + 0x1325470) return;
    for (U i = 0; i < count; ++i) if (jobs[i].command == cmd) return;
    jobs[count].initial=false;
    if (kntwr_army_samples::batch) {
        auto& j = jobs[count++];
        j.formation = f; j.command = cmd;
    } else if (Project(jobs[count], f, cmd)) ++count;
}
// 64FA80 tests the result of vtable+A8. For 6A7DD0 it is the
// first rider with a non-null role; don't dispatch unknown getters.
inline bool Role(U m,U vt,bool& anchor,bool& mounted) {
    if (vt==delta+0x1333714) { anchor=false; return true; }
    if (D(vt+0xF4)!=delta+0x64FA80) return false;
    const U getter=D(vt+0xA8)-delta;
    if (getter==0x4470B0) { anchor=true; return true; }
    if (!kntwr_army_samples::projected || !kntwr_army_samples::stageRows) return false;
    if (getter==0x461180) { anchor=false; return true; }
    if (getter!=0x6A7DD0) return false;
    mounted=true;
    anchor=false;
    for (U k=0;k<D(m+0x66C);++k) {
        const U rider=D(D(m+0x670)+4*k);
        const U role=D(D(rider)+0xA8)-delta;
        if (role==0x4470B0) { anchor=true; break; }
        if (role!=0x461180) return false;
    }
    return true;
}
struct Slot { U flag,x,y,z,cell,frame; uint16_t angle; U a,b; };
static_assert(sizeof(Slot)==36);
inline void CopySlots(Slot* out,const nf::Slot* slots,U n) {
    for (U i=0;i<n;++i) {
        const auto& s=slots[i];
        out[i]={s.flag,D(reinterpret_cast<U>(&s.x)),0,D(reinterpret_cast<U>(&s.z)),0,0,s.angle,0,0};
    }
}
// 18F0200 reads the roster and slot poses, writing only its marker block.
// 18F12EC exchanges men, then 18F1349 partitions complete rows. The slot
// permutation must survive the solve: 18F12AF restores slot order afterwards.
inline bool ApplyMarkers(U f,Slot* slots,ntw_solver::Entry12* rows,U n,U& first,U active,U* officers=nullptr) {
    U marker[8]{},vector[4]={0,n,n,reinterpret_cast<U>(slots)};
    const U move=reinterpret_cast<U (__thiscall*)(U,U*,U*)>(delta+0x18F0200)(f,vector,marker);
    if (officers) { officers[0]=marker[0]; officers[1]=marker[1]; }
    if (move!=1) return true;
    for (U k=0;k<2;++k) if (marker[k]) {
        U src=n,dst=n;
        for (U i=0;i<n;++i) {
            if (rows[i].man==marker[k]) src=i;
            if (rows[i].slot==marker[k+3]) dst=i;
        }
        if (src==n || dst==n) return false;
        auto& other=rows[dst].man;
        // The first exchange may have moved a free man into an anchor's
        // former position. 18F1336 tests the current occupant, not dst.
        bool anchor,mounted=false;
        if (!Role(other,D(other),anchor,mounted)) return false;
        if (other==marker[0] || other==marker[1] || !anchor) {
            const U tmp=other; other=rows[src].man; rows[src].man=tmp;
        }
    }
    first=0;
    for (U i=0;i<n;++i) {
        bool anchor,mounted=false;
        const U m=rows[i].man;
        if (!Role(m,D(m),anchor,mounted)) return false;
        if (anchor) {
            const auto tmp=rows[first]; rows[first++]=rows[i]; rows[i]=tmp;
        }
    }
    return first+active==n;
}
inline bool OfficerStep(Job& j,const U* anchors,U fixed,U free) {
    const U n=j.roster.n;
    Slot slots[ntw_solver::kMaxM];
    CopySlots(slots,j.slots,n);
    ntw_solver::Entry12 entries[ntw_solver::kMaxM];
    for (U i=0;i<n;++i) {
        const U m=i<fixed ? anchors[i] : i<fixed+free ? j.rows[i-fixed].man : j.roster.men[i];
        entries[i]={m,reinterpret_cast<U>(slots+i),0};
    }
    if (!ApplyMarkers(j.formation,slots,entries,n,fixed,free,j.officers)) return false;
    float xz[2*ntw_solver::kMaxM];
    for (U i=0;i<free;++i) {
        const auto& e=entries[fixed+i];
        const U m=e.man;
        j.rows[i]={m,kntwr_army_samples::F(m+0x48),kntwr_army_samples::F(m+0x50),
                   *reinterpret_cast<const uint16_t*>(m+0x64),0};
        xz[2*i]=kntwr_army_samples::F(e.slot+4);
        xz[2*i+1]=kntwr_army_samples::F(e.slot+12);
    }
    j.swap=ntw_solver::LimitedStep(j.rows,xz,free,reinterpret_cast<float*>(delta+0x176CFF8),
                                  kntwr_army_samples::F(delta+0x1325D48));
    auto& left=entries[fixed+j.swap.a];
    auto& right=entries[fixed+j.swap.b];
    const U man=left.man; left.man=right.man; right.man=man;
    for (U i=0;i<free;++i) entries[fixed+i].cost=j.rows[i].cost;
    for (U i=0;i<n;++i) {
        const auto& e=entries[i];
        const U slot=(e.slot-reinterpret_cast<U>(slots))/sizeof(Slot);
        j.roster.men[slot]=e.man;
        j.rows[slot].cost=e.cost;
    }
    j.tagged=true; j.prefix=0; j.active=n; j.officerFree=free;
    kntwr_army_samples::Compact(kntwr_army_samples::OfficerPrepared);
    return true;
}
inline void Predict(Job& j) {
    const U n = j.roster.n;
    const U selected = *reinterpret_cast<const uint8_t*>(j.command + 0x7C) ? j.selected : UINT32_MAX;
    U anchors[ntw_solver::kMaxM], fixed = 0, free = 0, chosen = 0;
    j.requested = selected;
    j.mounted=j.tagged=false;
    bool tagged=false;
    j.tail=kntwr_army_samples::projected && j.owner &&
        reinterpret_cast<U (__thiscall*)(U)>(delta+0x54C8B0)(j.owner);
    for (U i = 0; i < n; ++i) {
        const U m = j.roster.men[i], vt = D(m);
        if (kntwr_army_samples::batch) { j.original[i]=m; j.roles[i]=vt; }
        bool anchor;
        if (!Role(m,vt,anchor,j.mounted)) return;
        if (!anchor) {
            if (i == selected) chosen = m;
            else j.rows[free++] = {m, kntwr_army_samples::F(m+0x48), kntwr_army_samples::F(m+0x50),
                *reinterpret_cast<const uint16_t*>(m+0x64), 0};
        } else {
            if (j.tail && i==selected) return; // 537687 omits this row
            if (vt==delta+0x134841C && D(m+0x66C)-0x57460001u<2) tagged=true;
            anchors[fixed++]=m;
        }
    }
    if (!free) return;
    if (j.tail) {
        memcpy(j.roster.men+n-fixed,anchors,4*fixed);
        fixed=0;
    }
    if (chosen) anchors[fixed++] = chosen;
    if (tagged && selected==UINT32_MAX && j.generator==delta+va::kGeneratorMod &&
        kntwr_army_samples::compact && kntwr_army_samples::stageRows && kntwr_army_samples::batch &&
        j.owner && D(j.owner+0x2C) && D(D(j.owner+0x2C)+0x1C)==2) {
        if (j.mounted || !OfficerStep(j,anchors,fixed,free)) {
            kntwr_army_samples::Compact(kntwr_army_samples::OfficerMiss);
            j.active=0;
        }
        return;
    }
    float xz[2*ntw_solver::kMaxM];
    for (U i = 0; i < free; ++i) {
        const auto& s = j.slots[fixed+i];
        xz[2*i] = s.x;
        xz[2*i+1] = s.z;
    }
    j.swap = ntw_solver::LimitedStep(j.rows, xz, free, reinterpret_cast<float*>(delta + 0x176CFF8),
                                      kntwr_army_samples::F(delta + 0x1325D48));
    j.prefix = fixed;
    j.active = free;
    for (U i = 0; i < fixed; ++i) j.roster.men[i] = anchors[i];
    auto* out = j.roster.men + fixed;
    for (U i = 0; i < free; ++i) out[i] = j.rows[i].man;
    out[j.swap.a] = j.rows[j.swap.b].man;
    out[j.swap.b] = j.rows[j.swap.a].man;
}
inline void Retire(Job& j) {
    j.ready=false;
    j.vector=j.active=0;
}
// An intervening assignment can replace the layout even when it happens
// to rebuild the same member list. Do not reuse the earlier projection.
inline void Invalidate(U f) {
    if (!kntwr_army_samples::stageRows) return;
    // The first issue job contains only geometry, not assignment rows.
    // It is checked against the actual container after the new assignment.
    for (U i=0;i<count;++i) if (jobs[i].formation==f && !jobs[i].initial) Retire(jobs[i]);
}
// The same role partition and best exchange that produced the distance
// prediction also supply the final rows. Validate against the original order,
// never the predicted (post-exchange) member array.
inline bool CommitPacked(U f, U vector, ntw_solver::Entry12* rows, U selected, U n, bool overlay, bool tail=false) {
    namespace sm=kntwr_army_samples;
    for (U i=0; i<count; ++i) {
        auto& j = jobs[i];
        if (j.command!=command || j.formation!=f || j.vector!=vector) continue;
        if (!j.active || j.tail!=tail || j.requested!=selected || j.roster.n!=n || (_mm_getcsr()&~63u)!=j.mxcsr ||
            j.owner!=D(f+0x510) || j.roster.data!=D(f+0x1C) ||
            memcmp(j.original,reinterpret_cast<void*>(j.roster.data),4*n)) {
            sm::Note(!j.active ? sm::RowRole : j.tail!=tail ? sm::RowTail :
                j.requested!=selected ? sm::RowSelected : sm::RowChanged);
            j.vector=0;
            return false;
        }
        // The ordered live roster is the lifetime authority. For a tagged
        // overlay also check both winning tags, roles and free-row poses.
        const bool stage=kntwr_army_samples::stageRows;
        if (j.tagged) {
            // The native scan retains the last officer of each type.
            U tag[2]{};
            bool same=overlay;
            for (U k=0;k<n && same;++k) {
                const U m=j.original[k],vt=D(m);
                same=vt==j.roles[k];
                if (vt==delta+0x134841C) {
                    const U id=D(m+0x66C)-0x57460001u;
                    if (id<2) tag[id]=m;
                }
            }
            for (U k=0;k<j.officerFree && same;++k) {
                const auto& r=j.rows[k];
                same=D(r.man+0x48)==D(reinterpret_cast<U>(&r.x)) && D(r.man+0x50)==D(reinterpret_cast<U>(&r.z)) &&
                     *reinterpret_cast<const uint16_t*>(r.man+0x64)==r.angle;
            }
            if (!same || tag[0]!=j.officers[0] || tag[1]!=j.officers[1]) {
                sm::Compact(sm::OfficerMiss); j.vector=0; return false;
            }
            sm::Compact(sm::OfficerUsed);
        } else if (stage && overlay) for (U k=0;k<n;++k) {
            if (k==j.prefix) {
                k+=j.active;
                if (k==n) break;
            }
            const U m=j.roster.men[k];
            if (D(m)==delta+0x134841C && D(m+0x66C)-0x57460001u<2) {
                sm::Note(sm::RowOverlay);
                j.vector=0;
                return false;
            }
        }
        U free=0;
        if (!stage) for (U k=0; k<n; ++k) {
            const U m=j.original[k], vt=D(m);
            if (j.roles[k]!=vt || (overlay && vt==delta+0x134841C && D(m+0x66C)-0x57460001u<2)) return false;
            if (k==selected || vt!=delta+0x1333714) continue;
            const auto& r=j.rows[free++];
            if (memcmp(&r.x,reinterpret_cast<void*>(m+0x48),4) ||
                memcmp(&r.z,reinterpret_cast<void*>(m+0x50),4) ||
                r.angle!=*reinterpret_cast<const uint16_t*>(m+0x64)) {
                j.vector=0;
                return false;
            }
        }
        if (stage) kntwr_army_samples::Count(kntwr_army_samples::SnapshotRows);
        if (j.mounted) sm::Note(sm::Mounted);
        if (tail) sm::Note(sm::TailPacked);
        const U data=D(vector+12);
        for (U k=0; k<j.prefix; ++k) rows[k]={j.roster.men[k],data+36*k,0};
        const U end=j.prefix+j.active;
        for (U k=j.prefix; k<end; ++k) rows[k]={j.roster.men[k],data+36*k,j.rows[k-j.prefix].cost};
        for (U k=end;k<n;++k) rows[k]={j.roster.men[k],data+36*k,0};
        j.active=0;
        return true;
    }
    sm::Note(sm::RowMissing);
    return false;
}
inline bool CommitLimited(U f, U vector, ntw_solver::Entry12* rows, U prefix, U end) {
    for (U i = 0; i < count; ++i) {
        auto& j = jobs[i];
        if (j.command != command || j.formation != f || j.vector != vector) continue;
        if (!j.active || j.tagged || j.prefix != prefix || j.active != end-prefix || (_mm_getcsr() & ~63u) != j.mxcsr) return false;
        rows += prefix;
        for (U k = 0; k < j.active; ++k) {
            const auto& r = j.rows[k];
            if (r.man != rows[k].man || memcmp(&r.x, reinterpret_cast<void*>(r.man+0x48), 4) ||
                memcmp(&r.z, reinterpret_cast<void*>(r.man+0x50), 4) ||
                r.angle != *reinterpret_cast<const uint16_t*>(r.man+0x64)) {
                j.vector = 0; // The native retry can finish in the predicted order even with stale positions.
                return false;
            }
        }
        for (U k = 0; k < j.active; ++k) rows[k].cost = j.rows[k].cost;
        rows[j.swap.a].man = j.rows[j.swap.b].man;
        rows[j.swap.b].man = j.rows[j.swap.a].man;
        j.active = 0;
        return true;
    }
    return false;
}
// 51A729..51A8CE: project the destination rectangle onto the final
// segment. Only an existing, completed action can supply these inputs.
struct Crossing {
    U index, man, id, limit, x, z;
};
inline bool InitialCrossing(const Job& j,Crossing* proof=nullptr) {
    namespace sm=kntwr_army_samples;
    const U route=D(j.path+0x80);
    if (!j.mode || !route || route!=j.cursor[0] || D(route+8) || D(j.path+0x50) ||
        D(D(j.layout)+8)!=delta+0x63A850 || D(D(j.layout)+0x10)!=delta+0x642D00) return false;
    if (!proof && sm::F(reinterpret_cast<U>(j.cursor+1))>=1.f) return true;
    const U angle=*reinterpret_cast<const uint16_t*>(j.command+0x42);
    const auto* a=reinterpret_cast<const float*>(delta+0x176CFF8+8*angle);
    const float width=j.input.f;
    const float depth=reinterpret_cast<float (__thiscall*)(U,float,U)>(delta+0x63A850)(j.layout,width,j.input.men);
    float box[9]={sm::F(j.path+0x40)-a[0]*depth*.5f,sm::F(j.path+0x48)-a[1]*depth*.5f,
                  0,width,depth,a[1],-a[0],a[0],a[1]};
    *reinterpret_cast<U*>(box+2)=angle;
    float dir[2]={-sm::F(route+0x94),-sm::F(route+0x98)},point[2],extent[2];
    reinterpret_cast<void (__thiscall*)(float*,float*,float*,float*)>(delta+0x550EC0)(box,dir,point,extent);
    const float x=sm::F(route+0x8C),z=sm::F(route+0x90);
    const float limit=(point[0]-x)*dir[0]+(point[1]-z)*dir[1];
    const bool all=sm::F(reinterpret_cast<U>(j.cursor+1))>=1.f ||
        limit>reinterpret_cast<float (__thiscall*)(U)>(delta+0x7FE8A0)(route);
    for (U i=0;i<j.input.men;++i) {
        if (!all && !((j.slots[i].worldZ-z)*dir[1]+(j.slots[i].worldX-x)*dir[0]>=limit)) continue;
        if (proof) {
            proof->index=i;
            proof->man=D(D(j.formation+0x1C)+4*i);
            proof->id=D(proof->man+0x1F4);
            memcpy(&proof->limit,&limit,4);
            memcpy(&proof->x,&j.slots[i].worldX,4);
            memcpy(&proof->z,&j.slots[i].worldZ,4);
        }
        return true;
    }
    return false;
}
// Evaluate the first 585269 branch, not mere proximity. R2's single
// exchange precedes the periodic order loop, so use its projected roster.
inline bool PeriodicCrossing(Job& j) {
    namespace sm=kntwr_army_samples;
    const U cmd=j.command, f=j.formation;
    if (!j.mode || *reinterpret_cast<uint8_t*>(cmd+0x44) || !D(cmd+0x78) || !j.active ||
        D(cmd+0x50)!=j.roster.n || !D(cmd+0x54) ||
        (*reinterpret_cast<uint8_t*>(f+0x278C) && !D(f+0x2788))) return false;
    const U model=D(D(cmd+0x14)+8);
    if (!(float(D(model+0x58))*.1f>sm::F(cmd+0x2C)+1.f)) return false;
    j.due=true;
    const bool finished=*reinterpret_cast<uint8_t*>(cmd+0x3C)!=0;
    const bool reorder=!finished && (!*reinterpret_cast<uint8_t*>(cmd+0x7C) || !*reinterpret_cast<uint8_t*>(f+0x734));
    const auto* men=reorder ? j.roster.men : j.original;
    if (!D(men[0]+0x1E8)) return false;
    const U speedClass=D(cmd+0x24);
    if (speedClass<=3 && D(j.original[0]+0x1E8)!=D(men[0]+0x1E8)) return false;
    const float speed=reinterpret_cast<float (__thiscall*)(U,U,U)>(delta+0x565030)(f,speedClass,0);
    float distance[2];
    reinterpret_cast<void (__thiscall*)(U,float*,float)>(delta+0x54C650)(cmd,distance,speed);
    U cursor[]={j.cursor[0],j.cursor[1]};
    reinterpret_cast<void (__thiscall*)(U*,float,U)>(delta+0x7F0790)(cursor,distance[0],1);
    const U node=cursor[0];
    if (D(node+8)) return false;
    const float t=sm::F(reinterpret_cast<U>(cursor+1));
    const bool terminal=t>=1.f;
    const bool whole=terminal || sm::F(cmd+0x40)>reinterpret_cast<float (__thiscall*)(U)>(delta+0x7FE8A0)(node);
    nf::Slot advanced[ntw_solver::kMaxM];
    if (!whole) {
        if (node!=j.cursor[0]) return false;
        auto in=j.input;
        in.terrain=nullptr;
        const float x=sm::F(node+0x8C),z=sm::F(node+0x90);
        in.origin.x=x+(sm::F(node+0x84)-x)*t;
        in.origin.z=z+(sm::F(node+0x88)-z)*t;
        nf::Result result;
        if (nf::Generate(in,advanced,in.men,&result)!=nf::kOk || result.count!=in.men) return false;
    }
    for (U i=0;i<j.roster.n;++i) {
        const U m=men[i];
        // 63E290 may dispatch a request predicate for a non-null target.
        // Its result isn't needed when another known row crosses first.
        const auto active=*reinterpret_cast<uint8_t*>(m+0x35B);
        if (!(active==1 && *reinterpret_cast<uint8_t*>(m+0x2E4)!=1 && !D(m+0x224)) &&
            !(!terminal && !finished && active && D(m+0x2F0)==1)) continue;
        if (whole) return true;
        const float xz[]={advanced[i].worldX,advanced[i].worldZ};
        if (reinterpret_cast<bool (__thiscall*)(U,U*,U,const float*)>(delta+0x5516D0)(cmd,cursor,m,xz)) return true;
    }
    return false;
}
inline void __fastcall Compute(void* context, U index) {
    auto& j = static_cast<Job*>(context)[index];
    const U saved = _mm_getcsr();
    j.vector = j.active = 0;
    j.issued=j.lazy=j.due=false;
    if (kntwr_army_samples::batch) {
        j.ready = false;
        if (j.initial) {
            // Same path/mode as 65D740 → 51A530. No native constructor,
            // reference acquisition, or command queue mutation on workers.
            const U path=D(j.command+0x50);
            U prefix[0x3C/4]{};
            prefix[1]=j.formation;
            prefix[6]=path;
            prefix[8]=*reinterpret_cast<const uint8_t*>(j.command+0x44);
            prefix[9]=*reinterpret_cast<const uint8_t*>(j.command+0x4C);
            prefix[10]=1;
            memcpy(prefix+13,reinterpret_cast<void*>(path+0x84),8);
            const U move=j.command;
            const bool ok=Project(j,j.formation,reinterpret_cast<U>(prefix));
            j.command=move;
            if (!ok) return;
        } else if (!Project(j,j.formation,j.command)) return;
    }
    _mm_setcsr(j.mxcsr);
    j.ready = nf::Generate(j.input, j.slots, j.input.men, &j.result) == nf::kOk;
    if (!j.initial && j.ready && kntwr_army_samples::storage && j.result.count == j.input.men && j.roster.Read(j.formation + 0x18)) {
        if (limited) Predict(j);
        __m128 total = _mm_setzero_ps();
        j.included = 0;
        for (U k = 0; k < j.roster.n; ++k) {
            const U m = j.roster.men[k];
            if (*reinterpret_cast<const uint8_t*>(m + 0x1A8)) continue;
            const auto& s = j.slots[k];
            const auto dx = _mm_sub_ss(_mm_load_ss(reinterpret_cast<float*>(m + 0x48)), _mm_set_ss(s.x));
            const auto dz = _mm_sub_ss(_mm_load_ss(reinterpret_cast<float*>(m + 0x50)), _mm_set_ss(s.z));
            total = _mm_add_ss(total, _mm_sqrt_ss(_mm_add_ss(_mm_mul_ss(dx, dx), _mm_mul_ss(dz, dz))));
            ++j.included;
        }
        j.distance = _mm_cvtss_f32(total);
        j.vector = UINT32_MAX;
    }
    if (kntwr_army_samples::lazyMoves && kntwr_army_samples::batch && j.ready &&
        j.result.count==j.input.men && j.input.men>=128) {
        if (j.initial) j.lazy=InitialCrossing(j);
        else if (limited) j.lazy=PeriodicCrossing(j);
    }
    _mm_setcsr(saved);
}
// One work list at the first 581F30, after 580390 has prepared the army.
// Use the same FP environment for projection as on the owner.
inline void __fastcall Combined(void*, U i) {
    namespace sm=kntwr_army_samples;
    const U saved=_mm_getcsr();
    const uint16_t cw=Control(), desired=sm::control;
    _mm_setcsr(sm::mxcsr);
    __asm fldcw desired
    // Keep all visits to a unit's soldiers on one worker. Prefix ranges
    // describe the original order even for multiple or no formations.
    auto& unit=sm::storage->units[i];
    const auto* prior=i ? &sm::storage->units[i-1] : nullptr;
    sm::SampleUnit(unit,sm::unitKeys[i]);
    for (U k=prior ? prior->formEnd : 0; k<unit.formEnd; ++k)
        sm::SampleFormation(sm::storage->formations[k],sm::formKeys[k]);
    for (U k=prior ? prior->slotEnd : 0; k<unit.slotEnd; ++k) Compute(jobs,k);
    __asm fldcw cw
    _mm_setcsr(saved);
}
inline void BeginBatch(U army, Dispatch dispatch, U pool) {
    namespace sm=kntwr_army_samples;
    sm::Prepare(army);
    count=0;
    if (!sm::unitCount) { sm::Add(sm::BatchFallback); return; }
    U first=0;
    for (U i=0; i<sm::unitCount; ++i) {
        auto& unit=sm::storage->units[i];
        while (first<unit.formEnd) Gather(sm::formKeys[first++]-0x62C);
        unit.slotEnd=count;
    }
    sm::DispatchMeasured(dispatch,pool,&Combined,sm::unitCount,jobs,sm::SamplesTeam);
    U ready=0;
    for (U i=0; i<count; ++i) if (jobs[i].ready) {
        if (jobs[i].due) sm::LazyCount(sm::LazyDue);
        if (jobs[i].initial) sm::NoteIssue(sm::SlotReady);
        else ++ready;
    }
    Add(Precomputed,ready);
    sm::Add(sm::Batch);
}
inline void Begin(U army, Dispatch dispatch, U pool) {
    count = 0;
    for (U list : {0xF0u, 0x1A4u}) {
        const U n = D(army + list), units = D(army + list + 4);
        for (U i = 0; i < n && count < maxJobs; ++i) {
            const U unit = D(units + 4 * i);
            for (U off : {0xAB0u, 0xACCu}) {
                const U size = D(unit + off), data = D(unit + off + 4);
                for (U k = 0; k < size; ++k) Gather(D(data + 4 * k));
            }
        }
    }
    if (!count) return;
    kntwr_army_samples::DispatchMeasured(dispatch,pool,&Compute,count,jobs,kntwr_army_samples::SamplesTeam);
    U ready = 0;
    for (U i = 0; i < count; ++i) ready += jobs[i].ready;
    Add(Precomputed, ready);
}
inline void End() {
    U unused = 0;
    for (U i = 0; i < count; ++i) unused += jobs[i].ready && !jobs[i].initial;
    Add(Unused, unused);
    count = 0;
}
inline bool Matches(const Job& j, U layout, U container, U width, U men) {
    const auto& in = j.input;
    if (!j.initial) {
        const U f=D(j.command+4);
        if (f!=j.formation || D(j.command+0x30)!=j.selected || men!=in.men ||
            D(D(f+0x1C)+4*j.selected)!=j.man || D(j.man+0x48)!=j.x || D(j.man+0x50)!=j.z ||
            memcmp(j.cursor,reinterpret_cast<void*>(j.command+0x34),sizeof j.cursor)) return false;
    }
    if (men!=in.men || layout != j.layout || D(D(layout) + 0x24) != j.generator || memcmp(&width, &in.f, 4) ||
        memcmp(&in.layout8, reinterpret_cast<void*>(layout + 8), 16) || Control() != in.fpuControlWord ||
        (_mm_getcsr() & ~0x3Fu) != j.mxcsr || D(container + 0x10) != in.pieceCount || D(container + 0x28) ||
        memcmp(&in.origin.x, reinterpret_cast<void*>(container + 0x18), 12)) return false;
    const U pieces = D(container + 0x14);
    for (U i = 0; i < in.pieceCount; ++i) {
        nf::Piece current;
        const U child = D(pieces + 4 * i);
        if (!ReadPiece(child, current) || memcmp(&current, &j.pieces[i], sizeof current) || Height(child) != j.height) return false;
    }
    // Samples come from the fixed stage boundary; an in-place height edit later
    // in this stage is visible next step. Never reuse a replaced/resized field.
    return !memcmp(j.header, reinterpret_cast<void*>(j.height), sizeof j.header);
}
inline void EmitSlots(const Job& j,U out,U men) {
    // Allocate at the original point (621090); preserve 65D150's padding,
    // data pointer identity and the caller's original FF7EF0 release.
    reinterpret_cast<void (__thiscall*)(U,U)>(delta+0x621090)(out,men);
    auto* vector=reinterpret_cast<U*>(out);
    auto* p=reinterpret_cast<uint8_t*>(vector[3]);
    for (U k=0;k<j.result.count;++k,p+=36) {
        const auto& s=j.slots[k];
        *p=s.flag;
        memcpy(p+4,&s.x,12);
        memset(p+16,0,8);
        memcpy(p+24,&s.angle,2);
        memset(p+28,0,8);
    }
    vector[2]=j.result.count;
    vector[4]=j.result.mark;
}
inline U __fastcall FirstSlots(U layout,U cmd,U out,U container,U width,U men) {
    namespace sm=kntwr_army_samples;
    if (sm::issue && !D(cmd+0x10)) {
        for (U i=0;i<count;++i) {
            auto& j=jobs[i];
            if (!j.initial || !j.command || j.formation!=D(cmd+4)) continue;
            const bool ok=j.ready && j.path==D(cmd+0x18) && j.command==UnitCommand(j.owner) &&
                Matches(j,layout,container,width,men);
            j.ready=false;
            sm::NoteIssue(ok ? sm::SlotUsed : sm::SlotMiss);
            if (ok) { EmitSlots(j,out,men); return out; }
            break;
        }
    }
    return reinterpret_cast<decltype(&FirstSlots)>(D(D(layout)+0x24))(layout,cmd,out,container,width,men);
}
inline U __fastcall Generate(void* layout, void* edx, U out, U container, U width, U men) {
    const U l = reinterpret_cast<U>(layout);
    for (U i = 0; i < count; ++i) {
        auto& j = jobs[i];
        if (j.initial || !j.ready || j.command != command) continue;
        j.ready = false;
        if (!Matches(j, l, container, width, men)) {
            if (j.issued) kntwr_army_samples::RecordRegen(kntwr_army_samples::R2Miss);
            Add(Mismatched);
            break;
        }
        if (j.issued) kntwr_army_samples::RecordRegen(kntwr_army_samples::R2Published);
        EmitSlots(j,out,men);
        emitted=j.issued ? kntwr_army_samples::R2Issued : kntwr_army_samples::R2Existing;
        if (j.vector) j.vector = out;
        Add(Consumed);
        return out;
    }
    Add(Fallbacks);
    emitted=kntwr_army_samples::R2Unprojected;
    return reinterpret_cast<decltype(&Generate)>(D(D(l) + 0x24))(layout, edx, out, container, width, men);
}
// Assignment at 555CEB can reorder the same data array. Only reuse the
// distance for the actual vector just emitted and the exact post-rebuild order.
inline U __fastcall Distance(void* formation, void* edx, U vector, U threshold) {
    namespace sample = kntwr_army_samples;
    const U f = reinterpret_cast<U>(formation);
    auto reason = sample::DistanceNoVector;
    for (U i = 0; i < count; ++i) {
        auto& j = jobs[i];
        if (j.command != command || j.formation != f || j.vector != vector) continue;
        j.vector = 0;
        if ((_mm_getcsr() & ~63u) != j.mxcsr) { reason = sample::DistanceEnvironment; break; }
        // 555D38/56 may grow the backing array. Distance depends on its
        // ordered contents only, not the address that held them at Gather.
        if (D(f+0x18) != j.roster.n || memcmp(j.roster.men, reinterpret_cast<void*>(D(f+0x1C)), j.roster.n*4)) {
            reason = sample::DistanceOrder;
            break;
        }
        float limit;
        memcpy(&limit, &threshold, 4);
        const bool close = !j.included || limit > j.distance / static_cast<float>(j.included);
        const U result = close ? D(D(D(f + 4) + 8) + 0x58) : 0;
        *reinterpret_cast<U*>(f + 0x2784) = result;
        sample::Add(sample::Distance);
        return result;
    }
    sample::Add(reason);
    sample::Add(sample::DistanceFallback);
    return reinterpret_cast<decltype(&Distance)>(delta + 0x557C80)(formation, edx, vector, threshold);
}
inline U __fastcall Forced(void* self, void* edx, U container, U width, U flag, U selected) {
    const auto before = kntwr_army_solver::SolvedCount();
    const U result = reinterpret_cast<decltype(&Forced)>(forcedHelper)(self, edx, container, width, flag, selected);
    Add(kntwr_army_solver::SolvedCount() != before ? ForcedUses : ForcedFallbacks);
    return result;
}
} // namespace kntwr_army_queue_slots
