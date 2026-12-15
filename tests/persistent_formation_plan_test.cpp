#include "../src/formation/native_formation_slot.h"
#include "../src/formation/persistent_formation_plan.h"
#include <cstring>
#include <cstdio>
#include <vector>
#include <xmmintrin.h>
#include <float.h>
#include <algorithm>
#include <cmath>
#include <limits>
#include <chrono>
#include <cstdlib>

int StatelessControl() {
    _mm_setcsr(0x1F80);
    unsigned cw = 0;
    _controlfp_s(&cw, _PC_53 | _RC_NEAR | _MCW_EM, _MCW_PC | _MCW_RC | _MCW_EM);
    namespace nf = ntw_formation;
    namespace ns = ntw_solver;
    float x[4]{0, 1, 2, 3}, z[4]{};
    uint16_t angles[4]{};
    uint8_t flags[4]{};
    std::vector<float> table(131072, 0.0f);
    table[1] = 1.0f;
    nf::SlotInput in;
    in.men = in.slots = 4;
    in.manX = in.slotX = x; in.manZ = in.slotZ = z;
    in.manAngle = in.slotAngle = angles;
    in.manAnchored = flags; in.angleTable = table.data(); in.flagParam = 1;
    nf::Entry entries[ns::kMaxM]{};
    uint32_t scratch[ns::kMaxM]{};
    auto* workspace = ns::CreateWorkspace();
    if (!workspace) return 2;
    unsigned solves = 0;
    for (unsigned request = 0; request < 3; ++request) {
        nf::SlotResult result;
        if (nf::AssignUnitOwned(in, {}, *workspace, entries, scratch, &result, nullptr, nullptr) != nf::kOk) return 2;
        solves += result.solverRan;
    }
    ns::DestroyWorkspace(workspace);
    std::printf("same_plan_requests=3 actual_stateless_full_solves=%u required_full_solves=1\n", solves);
    if (solves != 1) {
        std::puts("FAIL: valid retained-plan requests must retire complete assignment solving");
        return 1;
    }
    return 0;
}

namespace pf = ntw_formation_plan;
struct PlanStorage {
    std::vector<pf::Binding> bindings[2];
    std::vector<pf::Slot> slots[2];
    std::vector<pf::Target> targets[2];
    std::vector<uint32_t> order, owners, rankMembers, rankSlots;
    std::vector<pf::Projection> projections;
    pf::State state;
    pf::Scratch scratch;
    explicit PlanStorage(uint32_t capacity) : order(capacity), owners(capacity),
        rankMembers(capacity), rankSlots(capacity), projections(capacity) {
        for (unsigned i = 0; i < 2; ++i) {
            bindings[i].resize(capacity); slots[i].resize(capacity); targets[i].resize(capacity);
        }
        state.bindings = bindings[0].data(); state.slots = slots[0].data(); state.targets = targets[0].data();
        state.capacity = capacity;
        scratch.bindings = bindings[1].data(); scratch.slots = slots[1].data(); scratch.targets = targets[1].data();
        scratch.order = order.data(); scratch.owners = owners.data(); scratch.capacity = capacity;
        scratch.rankMembers=rankMembers.data(); scratch.rankSlots=rankSlots.data(); scratch.projections=projections.data();
    }
};

unsigned checks = 0;
void Check(bool condition, const char* label) {
    ++checks;
    if (!condition) { std::printf("FAIL: %s\n", label); std::exit(1); }
}
struct Fixture {
    std::vector<pf::Member> members;
    std::vector<pf::Slot> slots;
    pf::Request request;
    explicit Fixture(uint32_t n) : members(n), slots(n) {
        for (uint32_t i = 0; i < n; ++i) {
            const float x = static_cast<float>(i % 40), z = static_cast<float>(i / 40);
            members[i] = {{i + 1, 1}, x, z};
            slots[i] = {i + 1, x, z};
        }
        request.key = {{1,1},{2,1},1};
        Refresh();
    }
    void Refresh() {
        request.members = members.data(); request.slots = slots.data();
        request.count = static_cast<uint32_t>(members.size());
    }
};
bool Complete(const pf::Request& r, const pf::Scratch& s) {
    if (!s.ready || s.count != r.count || !(s.key == r.key)) return false;
    std::vector<bool> seen(r.count, false);
    for (uint32_t i = 0; i < r.count; ++i) {
        const auto& b = s.bindings[i];
        if (b.slot >= r.count || seen[b.slot]) return false;
        seen[b.slot] = true;
        const auto m = std::find_if(r.members, r.members + r.count, [&](const auto& x) { return x.id == b.member; });
        if (m == r.members + r.count || m->role != r.slots[b.slot].role ||
            (m->pinnedSlot && m->pinnedSlot != r.slots[b.slot].id)) return false;
        if (i && (b.member == s.bindings[i - 1].member)) return false;
        const auto& t = s.targets[b.slot];
        const auto& slot = r.slots[b.slot];
        const float x = r.frame.x + slot.x * r.frame.cosine - slot.z * r.frame.sine;
        const float z = r.frame.z + slot.x * r.frame.sine + slot.z * r.frame.cosine;
        const float dx = m->x - x, dz = m->z - z;
        if (!(t.member == b.member) || !std::isfinite(t.cost) ||
            t.x != x || t.z != z || std::fabs(t.cost - (dx * dx + dz * dz)) > 0.0001f) return false;
    }
    return true;
}
pf::Counts Update(PlanStorage& p, Fixture& f) {
    f.Refresh();
    pf::Counts counts;
    Check(pf::Prepare(p.state, f.request, p.scratch, &counts) == pf::Result::Ready, "prepare");
    Check(Complete(f.request, p.scratch), "complete fresh unique constrained publication");
    Check(counts.qualityDistanceEvaluations<=2ull*f.request.count && counts.rankPairVisits<=f.request.count &&
        counts.qualityApplyVisits<=f.request.count && counts.qualityFloatCosts<=f.request.count,
        "one bounded rank gate, no quadratic quality-distance scan");
    Check(pf::Commit(p.state, p.scratch), "commit");
    return counts;
}
void Refusal(PlanStorage& p, Fixture& f, pf::Result expected) {
    f.Refresh();
    const auto digest = pf::Digest(p.state);
    Check(pf::Prepare(p.state, f.request, p.scratch) == expected, "expected refusal");
    Check(pf::Digest(p.state) == digest && !p.scratch.ready, "refusal rolls back state");
    Check(!pf::Commit(p.state, p.scratch), "refused proposal cannot commit");
}
void Events() {
    Fixture f(8); PlanStorage p(850);
    Check(Update(p,f).fullSolves == 1, "cold plan");
    for (auto& m : f.members) { m.x += 0.25f; m.z -= 0.5f; }
    auto c = Update(p,f);
    Check(c.fullSolves == 0 && c.candidatePairs == 0 && c.changedAssignments == 0, "moving identities retain assignment");
    f.request.frame.x = 2; f.request.frame.z = 1;
    c = Update(p,f);
    Check(c.fullSolves == 0 && c.candidatePairs == 0, "translation refresh without solve");
    Check(p.state.targets[0].x == 2 && p.state.targets[0].z == 1, "current projected geometry");
    f.request.frame.cosine = 0.8f; f.request.frame.sine = 0.6f;
    Check(Update(p,f).fullSolves == 0, "compatible turn");
    f.request.frame.cosine = -1; f.request.frame.sine = 0;
    Check(Update(p,f).fullSolves == 1, "reversal replans");
    ++f.request.key.command.incarnation;
    Check(Update(p,f).fullSolves == 1, "command replacement replans");
    ++f.request.key.layout; f.slots[1].z += 1;
    Check(Update(p,f).fullSolves == 1, "frontage topology replans");
    f.slots[1].z += 1;
    Check(Update(p,f).fullSolves == 1, "unannounced changed logical geometry replans");
    f.request.frame = {};
    Update(p,f);
    const auto casualtySlot = p.state.bindings[2].slot;
    f.members.erase(f.members.begin() + 2);
    f.slots.erase(f.slots.begin() + casualtySlot);
    c = Update(p,f);
    Check(c.fullSolves == 0 && c.repairs == 0 && c.changedAssignments == 0, "casualty preserves unaffected logical slots");
    f.members.push_back({{9,1},9,0}); f.slots.push_back({9,9,0});
    c = Update(p,f);
    Check(c.fullSolves == 0 && c.repairs == 1, "addition repairs one member");
    ++f.members.back().id.incarnation;
    c = Update(p,f);
    Check(c.repairs == 1 && c.changedAssignments == 1, "address reuse new generation cannot retain");
    f.members.back().pinnedSlot = f.slots[0].id;
    c = Update(p,f);
    Check(c.fullSolves == 0 && c.repairs == 1 && p.state.bindings[p.state.count-1].slot==0,
        "new pin evicts incumbent and remains fixed through quality repair");
    f.members[0].pinnedSlot = f.members.back().pinnedSlot;
    Refusal(p,f,pf::Result::Constraints);
    f.members[0].pinnedSlot = 0; f.members.back().pinnedSlot = 0;
    f.members[0].role = pf::Role::Anchored; f.slots[0].role = pf::Role::Anchored;
    f.members[1].role = pf::Role::LeftOfficer; f.slots[1].role = pf::Role::LeftOfficer;
    f.members[2].role = pf::Role::RightOfficer; f.slots[2].role = pf::Role::RightOfficer;
    f.members[3].role = pf::Role::Selected; f.slots[3].role = pf::Role::Selected;
    Check(Update(p,f).fullSolves == 1, "special role topology change");
    std::swap(f.members[0].role,f.members[1].role);
    c=Update(p,f);
    Check(c.fullSolves==0 && c.repairs==2,"capability changes repair only affected roles before quality pass");
    f.members[4].role = pf::Role::Anchored;
    Refusal(p,f,pf::Result::Constraints);
    f.members[4].role = pf::Role::Line;
    // Transfer is an explicit owner event, never an inferred pointer/class coincidence.
    pf::Reset(p.state,p.scratch); f.request.supported = false;
    Refusal(p,f,pf::Result::Unsupported);
    f.request.supported = true;
    Check(Update(p,f).fullSolves == 1, "disengage cold plan after transfer");
    ++f.request.key.formation.incarnation;
    Check(Update(p,f).fullSolves == 1, "formation reuse replans");
    const auto before = pf::Digest(p.state);
    f.request.frame.x += 1;
    Check(pf::Prepare(p.state,f.request,p.scratch) == pf::Result::Ready, "stage before failed publication");
    Check(pf::Digest(p.state) == before, "unpublished proposal cannot alter state");
    pf::Reset(p.state,p.scratch);
    Check(!pf::Commit(p.state,p.scratch), "reset invalidates outstanding proposal");
    Update(p,f);
    f.members[0].x = (std::numeric_limits<float>::infinity)();
    Refusal(p,f,pf::Result::Invalid); f.members[0].x = 0;
    f.members[0].x=(std::numeric_limits<float>::quiet_NaN)();
    Refusal(p,f,pf::Result::Invalid); f.members[0].x=0;
    f.members[0].id = f.members[1].id;
    Refusal(p,f,pf::Result::Invalid); f.members[0].id = {1,1};
    f.request.key.command.incarnation = 0;
    Refusal(p,f,pf::Result::Invalid); f.request.key.command.incarnation = 1;
    f.request.frame.cosine = 2;
    Refusal(p,f,pf::Result::Invalid); f.request.frame = {};
    f.members[0].x = 1000;
    Check(Update(p,f).fullSolves == 1, "excess retained travel replans");
}
void Sizes() {
    for (uint32_t n : {0u,1u,16u,64u,200u,800u,850u}) {
        Fixture f(n); PlanStorage p(n);
        auto c = Update(p,f);
        Check(c.fullSolves == 1 && c.memberVisits == n && c.publicationVisits == n, "size cold complete");
        const auto coldPairs = c.candidatePairs;
        c = Update(p,f);
        Check(c.fullSolves == 0 && c.candidatePairs == 0 && c.repairs == 0, "size retained retired work");
        std::printf("size=%u full_pairs=%llu retained_pairs=%llu bank_bytes=%zu scratch_index_bytes=%zu\n",
            n, coldPairs, c.candidatePairs,
            2 * n * (sizeof(pf::Binding) + sizeof(pf::Slot) + sizeof(pf::Target)), 4 * n * sizeof(uint32_t));
        std::printf("retained probes n=%u sort=%llu member=%llu slot=%llu initial_auth=%llu publication=%llu\n",
            n,c.sortComparisons,c.memberProbes,c.slotProbes,c.memberVisits,c.publicationVisits);
        Check(c.projectionVisits==n && c.rankPairVisits==n && c.qualityDistanceEvaluations==0 &&
            c.qualityRepairMembers==0 && c.incumbentFloatCosts==n,"stable quality pass visits all eligible members without changes");
        const double bound=n?64.0*n*(std::log2(double(n))+1):0;
        Check(c.rankSortComparisons<=bound,"quality sorts scale within N log N comparison bound");
        std::printf("quality_work n=%u projection=%llu rank_sort=%llu rank_pairs=%llu double_distances=%llu candidate_float_costs=%llu incumbent_float_costs=%llu roles=%llu accepted=%llu rejected=%llu changed=%llu projection_bytes=%zu\n",
            n,c.projectionVisits,c.rankSortComparisons,c.rankPairVisits,c.qualityDistanceEvaluations,c.qualityFloatCosts,
            c.incumbentFloatCosts,c.roleDecisions,c.acceptedRoles,c.rejectedRoles,c.qualityRepairMembers,n*sizeof(pf::Projection));
    }
    Fixture f(8); PlanStorage p(7);
    Refusal(p,f,pf::Result::Capacity);
}
uint64_t Sequence(bool perturb) {
    Fixture f(24); PlanStorage p(32);
    if(perturb) {
        const auto old=f.members.data();
        f.members.reserve(101);
        Check(f.members.data()!=old,"explicit address relocation without identity changes");
    }
    uint64_t digest = 0;
    for (unsigned step = 0; step < 12; ++step) {
        f.request.frame.x += 0.125f;
        for (auto& m : f.members) m.z += 0.0625f;
        if (step == 3) ++f.request.key.command.serial;
        if (step == 4) {
            f.members.erase(std::find_if(f.members.begin(),f.members.end(),[](const auto& m){return m.id.serial==6;}));
            f.slots.erase(f.slots.begin()+5);
        }
        if (step == 6) {
            auto it = std::find_if(f.members.begin(),f.members.end(),[](const auto& m){return m.id.serial==10;});
            ++it->id.incarnation;
        }
        if (step == 8) { pf::Reset(p.state,p.scratch); }
        if (perturb) {
            std::reverse(f.members.begin(),f.members.end());
            std::rotate(f.members.begin(),f.members.begin()+(step%f.members.size()),f.members.end());
        }
        f.Refresh();
        Check(pf::Prepare(p.state,f.request,p.scratch)==pf::Result::Ready,"deterministic pending proposal");
        Check(Complete(f.request,p.scratch),"deterministic proposal complete");
        digest = (digest * 1099511628211ull) ^ pf::Digest(p.state,p.scratch);
        Check(pf::Commit(p.state,p.scratch),"deterministic proposal commit");
        digest = (digest * 1099511628211ull) ^ pf::Digest(p.state);
    }
    return digest;
}
void MutantOutputs() {
    Fixture f(8); PlanStorage p(8); Update(p,f);
    Check(pf::Prepare(p.state,f.request,p.scratch)==pf::Result::Ready, "mutant preparation");
    auto saved = p.scratch.bindings[0];
    p.scratch.bindings[0].member.incarnation++;
    Check(!Complete(f.request,p.scratch), "stale generation mutant detected"); p.scratch.bindings[0]=saved;
    p.scratch.bindings[0].slot=p.scratch.bindings[1].slot;
    Check(!Complete(f.request,p.scratch), "duplicate slot mutant detected"); p.scratch.bindings[0]=saved;
    --p.scratch.count;
    Check(!Complete(f.request,p.scratch), "omitted member mutant detected"); ++p.scratch.count;
    ++f.request.key.command.incarnation;
    Check(!Complete(f.request,p.scratch), "ignored command mutant detected"); --f.request.key.command.incarnation;
    f.members.pop_back(); f.slots.pop_back(); f.Refresh();
    Check(!Complete(f.request,p.scratch), "ignored casualty mutant detected");
    std::puts("output_fault_injections=5 detected=5 (not implementation mutation builds)");
}
void RecreatedState() {
    Fixture f(4); PlanStorage p(4);
    Check(pf::Prepare(p.state,f.request,p.scratch)==pf::Result::Ready,"uncommitted proposal before teardown");
    pf::Reset(p.state,p.scratch);
    p.state={};
    Check(!pf::Commit(p.state,p.scratch),"same-address reconstructed state rejects old proposal");
}
void FarStable() {
    Fixture f(8); PlanStorage p(8);
    f.request.frame.x=100;
    Check(Update(p,f).fullSolves==1,"far destination cold plan");
    const auto c=Update(p,f);
    Check(c.fullSolves==0 && c.candidatePairs==0,"far unchanged plan must not solve again");
    for(auto& member:f.members) member.x+=17;
    Check(Update(p,f).fullSolves==0,"converging march must not replan valid assignment");
    f.request.frame.x+=20;
    for(auto& member:f.members) member.x+=20;
    Check(Update(p,f).fullSolves==0,"members moving with frame retain plan");
    f.members[0].pinnedSlot=1; Update(p,f);
    f.members[0].x=10000;
    Check(Update(p,f).fullSolves==0,"pinned straggler cannot benefit from replan");
    f.request.supported=false;
    Refusal(p,f,pf::Result::Unsupported);
}
void Thresholds() {
    for (float x : {15.999f,16.0f,16.001f}) {
        Fixture f(1); PlanStorage p(1); Update(p,f);
        f.members[0].x=x;
        const auto c=Update(p,f);
        Check(c.fullSolves==(x>16 ? 1u:0u), "distance-increase threshold strict boundary");
        std::printf("policy_boundary distance_increase=%.6f full=%llu\n",x,c.fullSolves);
    }
    for (float cosine : {0.5001f,0.5f,0.4999f}) {
        Fixture f(1); PlanStorage p(1); Update(p,f);
        f.request.frame.cosine=cosine; f.request.frame.sine=std::sqrt(1-cosine*cosine);
        const auto c=Update(p,f);
        Check(c.fullSolves==(cosine<=0.5f ? 1u:0u), "turn threshold inclusive boundary");
        std::printf("policy_boundary heading_cosine=%.6f full=%llu\n",cosine,c.fullSolves);
    }
    Fixture f(1); PlanStorage p(1); unsigned replans=0;
    for(unsigned step=0;step<40;++step) { f.request.frame.x=static_cast<float>(step); replans+=static_cast<unsigned>(Update(p,f).fullSolves); }
    std::printf("stationary_member_translated_target requests=40 full=%u (distance-increase guard)\n",replans);
    Check(replans==3,"distance-increase guard amortizes unchanged/far requests");
    Fixture end(8); PlanStorage ep(8); Update(ep,end);
    end.members.pop_back(); end.slots.pop_back();
    Check(Update(ep,end).repairs==0,"end casualty");
    end.members[0].role=pf::Role::LeftOfficer; end.slots[0].role=pf::Role::LeftOfficer; Update(ep,end);
    end.members.erase(end.members.begin()); end.slots.erase(end.slots.begin());
    Check(Update(ep,end).repairs==0,"officer removal preserves survivors");
    end.members[0].id={99,1};
    Check(Update(ep,end).repairs==1,"same-count replacement repairs new identity");
}
struct Quality { double squared=0, maximum=0; unsigned crossings=0; };
Quality Measure(const Fixture& f,const pf::State& state) {
    struct Segment { double x,z,tx,tz; };
    std::vector<Segment> paths;
    Quality q;
    for(uint32_t i=0;i<state.count;++i) {
        const auto& t=state.targets[i];
        const auto m=std::find_if(f.members.begin(),f.members.end(),[&](const auto& x){return x.id==t.member;});
        Check(m!=f.members.end(),"quality member present");
        const double dx=double(t.x)-m->x,dz=double(t.z)-m->z;
        q.squared+=dx*dx+dz*dz; q.maximum=(std::max)(q.maximum,std::sqrt(dx*dx+dz*dz));
        paths.push_back({m->x,m->z,t.x,t.z});
    }
    auto side=[](double ax,double az,double bx,double bz,double x,double z){return (bx-ax)*(z-az)-(bz-az)*(x-ax);};
    for(size_t i=0;i<paths.size();++i) for(size_t j=0;j<i;++j) {
        const auto a=paths[i],b=paths[j];
        if(side(a.x,a.z,a.tx,a.tz,b.x,b.z)*side(a.x,a.z,a.tx,a.tz,b.tx,b.tz)<0 &&
           side(b.x,b.z,b.tx,b.tz,a.x,a.z)*side(b.x,b.z,b.tx,b.tz,a.tx,a.tz)<0) ++q.crossings;
    }
    return q;
}
void QualityCases() {
    Fixture f(4); PlanStorage persistent(4),fresh(4);
    f.slots={{1,0,0},{2,2,0},{3,0,2},{4,2,2}};
    for(unsigned i=0;i<4;++i) { f.members[i].x=f.slots[i].x; f.members[i].z=f.slots[i].z; }
    Update(persistent,f);
    f.members[0].x=2;f.members[0].z=2;
    f.members[1].x=0;f.members[1].z=2;
    f.members[2].x=2;f.members[2].z=0;
    f.members[3].x=0;f.members[3].z=0;
    const auto retained=Update(persistent,f); Update(fresh,f);
    const auto a=Measure(f,persistent.state),b=Measure(f,fresh.state);
    std::printf("quality adversarial retained squared=%.9g max=%.9g crossings=%u churn=%llu; fresh squared=%.9g max=%.9g crossings=%u\n",
        a.squared,a.maximum,a.crossings,retained.changedAssignments,b.squared,b.maximum,b.crossings);
    Check(a.squared==0 && a.crossings==0 && b.squared==0,"same-command square quality repair reaches zero travel and target-segment intersections");
    Check(retained.fullSolves==0 && retained.repairs==0 && retained.candidatePairs==0,"quality repair does not rerun nearest-free assignment");
    for(unsigned i=0;i<4;++i) Check(persistent.state.bindings[i].slot==3-i,"square expected logical mapping");
    Check(Update(persistent,f).changedAssignments==0,"identical repaired square has no recurring churn");
    ++f.request.key.command.incarnation;
    Check(Update(persistent,f).fullSolves==1 && Measure(f,persistent.state).squared==0,"explicit command replan recovers quality");
}
void SetSquare(Fixture& f) {
    f.slots={{1,0,0},{2,2,0},{3,0,2},{4,2,2}};
    for(unsigned i=0;i<4;++i) {
        f.members[i].x=f.slots[i].x+f.request.frame.x;
        f.members[i].z=f.slots[i].z+f.request.frame.z;
    }
    f.Refresh();
}
void PermuteSquare(Fixture& f) {
    for(unsigned i=0;i<4;++i) {
        f.members[i].x=f.slots[3-i].x+f.request.frame.x;
        f.members[i].z=f.slots[3-i].z+f.request.frame.z;
    }
}
void RankGates() {
    Fixture f(4); PlanStorage p(4); f.request.frame.z=100; SetSquare(f);
    for(auto& m:f.members) m.z-=100;
    Update(p,f);
    SetSquare(f); Update(p,f); // Arrive without tightening the original generous bounds.
    Check(p.state.bindings[0].replanCost>10000,"far initial assignment retains original generous bound");
    PermuteSquare(f);
    const auto before=pf::Digest(p.state);
    pf::Counts c;
    Check(pf::Prepare(p.state,f.request,p.scratch,&c)==pf::Result::Ready && Complete(f.request,p.scratch),
        "accepted far-bound quality proposal is complete");
    Check(c.fullSolves==0 && c.repairs==0 && c.candidatePairs==0 && c.qualityRepairMembers==4,
        "far-bound blind spot repaired without growth-triggered full solve");
    Check(p.scratch.bindings[0].replanCost==256,"accepted quality repair refreshes far assignment bound");
    Check(pf::Digest(p.state)==before,"accepted but abandoned quality proposal never touches committed state");
    pf::Reset(p.state,p.scratch);
    Check(!pf::Commit(p.state,p.scratch),"reset rejects accepted abandoned proposal");
    Update(p,f);
    Check(Measure(f,p.state).squared==0,"far-bound square cold quality result");
    Check(Update(p,f).changedAssignments==0,"far-bound square is idempotent");

    Fixture veto(2); PlanStorage v(2); veto.slots[1].x=2;veto.members[1].x=2;Update(v,veto);
    veto.members[1].x=-1;
    c=Update(v,veto);
    Check(v.state.bindings[0].slot==0 && v.state.bindings[1].slot==1 && c.qualityRepairMembers==0 &&
        c.rejectedRoles==1,"individual regression veto rejects aggregate-improving role candidate");

    Fixture mixed(6); PlanStorage mix(6);
    mixed.slots={{1,0,0},{2,2,0},{3,10,0,pf::Role::Anchored},{4,12,0,pf::Role::Anchored},{5,-100,0},{6,100,0}};
    for(unsigned i=0;i<6;++i) { mixed.members[i].x=mixed.slots[i].x; mixed.members[i].role=mixed.slots[i].role; }
    mixed.members[4].pinnedSlot=5; mixed.members[5].pinnedSlot=6;Update(mix,mixed);
    mixed.members[1].x=-1; mixed.members[2].x=12; mixed.members[3].x=10;
    c=Update(mix,mixed);
    Check(c.acceptedRoles==1 && c.rejectedRoles==1 && c.qualityRepairMembers==2 &&
        c.projectionVisits==4 && c.rankPairVisits==4,"roles decide independently with pinned geometric extremes excluded");
    Check(mix.state.bindings[0].slot==0 && mix.state.bindings[1].slot==1 &&
        mix.state.bindings[2].slot==3 && mix.state.bindings[3].slot==2 &&
        mix.state.bindings[4].slot==4 && mix.state.bindings[5].slot==5,"mixed role/pin final mapping");
    Check(Update(mix,mixed).changedAssignments==0,"mixed rejected and accepted roles are idempotent");

    Fixture march(16); PlanStorage moving(16);march.request.frame.x=100;Update(moving,march);
    for(unsigned step=1;step<=20;++step) {
        for(auto& m:march.members) m.x+=4;
        c=Update(moving,march);
        Check(c.fullSolves==0 && c.changedAssignments==0,"long common-progress march preserves valid assignment");
    }
    for(unsigned step=0;step<20;++step) {
        march.request.frame.x+=8;for(auto& m:march.members) m.x+=8;
        c=Update(moving,march);
        Check(c.fullSolves==0 && c.changedAssignments==0,"common frame/member translation has no recurring churn");
    }
}
void PinnedBoundCompatibility() {
    Fixture f(2);PlanStorage p(2);Update(p,f);
    f.members[0].pinnedSlot=1;f.members[0].x=100;Update(p,f);
    Check(p.state.bindings[0].replanCost==13456,"v1 pinned-request travel bound remains refreshed");
    f.members[0].pinnedSlot=0;
    const auto c=Update(p,f);
    Check(c.fullSolves==0 && c.changedAssignments==0,"unpin preserves existing full-plan trigger semantics");
}
void KnownRankLimits() {
    Fixture f(2);PlanStorage p(2);
    f.slots={{1,0,0},{2,0,2}};f.members[0].x=0;f.members[1].x=0;f.members[1].z=2;Update(p,f);
    f.members[0].x=-0.25f;f.members[0].z=2;f.members[1].x=0.25f;f.members[1].z=0;
    auto c=Update(p,f);const auto q=Measure(f,p.state);
    Check(c.qualityRepairMembers==0 && c.qualityDistanceEvaluations==0 && q.squared==8.125,
        "known limit: lexicographic identity rank misses strict improving depth swap");
    std::printf("known_limit depth_swap retained_travel=%.9g better_swap_travel=0.125 target_segment_intersections=%u\n",q.squared,q.crossings);

    Fixture jitter(4);PlanStorage j(4);
    jitter.slots={{1,0,0},{2,0,1},{3,1,0},{4,1,1}};
    for(unsigned i=0;i<4;++i) {jitter.members[i].x=jitter.slots[i].x;jitter.members[i].z=jitter.slots[i].z;}
    Update(j,jitter);jitter.members[0].x=0.125f;jitter.members[1].x=-0.125f;
    jitter.members[2].z=1;jitter.members[3].z=0;
    for(unsigned repeat=0;repeat<2;++repeat) {
        c=Update(j,jitter);
        Check(c.rejectedRoles==1 && c.qualityDistanceEvaluations==8 && c.qualityRepairMembers==0 && c.changedAssignments==0,
            "known limit: unrelated jitter vetoes beneficial subset and repeats gate work");
    }
    Fixture rotated(2);PlanStorage rot(2);
    rotated.slots={{1,0,0},{2,0,1}};rotated.request.frame={100,0,0.6f,0.8f};
    rotated.members[0].x=100;rotated.members[0].z=0;
    rotated.members[1].x=99.1999969482421875f;rotated.members[1].z=0.60000002384185791f;
    Update(rot,rotated);c=Update(rot,rotated);
    Check(c.rejectedRoles==1 && c.qualityDistanceEvaluations==4 && c.changedAssignments==0 &&
        Measure(rotated,rot.state).squared==0,"known limit: float target rounding changes inverse rank, strict gate vetoes");

    for(unsigned n:{800u,850u}) {
        Fixture large(n);PlanStorage plan(n);Update(plan,large);
        for(unsigned i=0;i<n;++i) large.members[i].x+=(i/40)%2?-0.125f:0.125f;
        c=Update(plan,large);
        Check(c.fullSolves==0 && c.repairs==0 && c.candidatePairs==0 && c.rejectedRoles==1 &&
            c.qualityRepairMembers==0 && c.qualityDistanceEvaluations>0,"large jitter rejects rank without nearest-free solver");
        std::printf("jitter_work n=%u sort=%llu pairs=%llu distances=%llu float_costs=%llu rejected=%llu\n",
            n,c.rankSortComparisons,c.rankPairVisits,c.qualityDistanceEvaluations,c.qualityFloatCosts,c.rejectedRoles);
    }
    Fixture chatter(2);PlanStorage ch(2);Update(ch,chatter);
    const float delta=1.0f/1024;
    for(unsigned step=0;step<6;++step) {
        chatter.members[0].x=0.5f+(step%2?delta:-delta);
        chatter.members[1].x=0.5f+(step%2?-delta:delta);
        c=Update(ch,chatter);
        Check(c.changedAssignments==(step?2u:0u),"known limit: alternating near-tie input can churn every member");
    }
}
void PinAndFullChurn() {
    Fixture far(3);PlanStorage keep(3);
    far.members[2].role=pf::Role::Anchored;far.slots[2].role=pf::Role::Anchored;far.members[2].z=-100;
    Update(keep,far);const float unchangedBound=keep.state.bindings[2].replanCost;
    far.members[0].x=1;far.members[1].x=0;
    Check(Update(keep,far).qualityRepairMembers==2 && keep.state.bindings[2].replanCost==unchangedBound,
        "quality repair preserves unaffected generous bound");
    Fixture pins(2);PlanStorage p(2);
    pins.members[0].pinnedSlot=1;pins.members[1].pinnedSlot=2;Update(p,pins);
    pins.members[0].x=1;pins.members[1].x=0;
    auto c=Update(p,pins);
    Check(c.qualityRepairMembers==0 && p.state.bindings[0].slot==0 && p.state.bindings[1].slot==1,
        "quality ranking must not exchange improving pinned members");
    Fixture turn(2);PlanStorage t(2);turn.slots[1].x=2;turn.members[1].x=2;Update(t,turn);
    turn.request.frame.cosine=0.8f;turn.request.frame.sine=0.6f;
    turn.members[0].x=1.6f;turn.members[0].z=1.2f;turn.members[1].x=0;turn.members[1].z=0;
    c=Update(t,turn);
    Check(c.fullSolves==0 && c.qualityRepairMembers==2 && t.state.cosine==1 && t.state.sine==0,
        "quality repair preserves last-full-plan heading anchor");
    for(unsigned n:{800u,850u}) {
        Fixture many(n);PlanStorage plan(n);
        for(unsigned i=0;i<n;++i) {
            const unsigned g=i/4,k=i%4;
            many.slots[i].x=float((g%20)*4+(k%2)*2);many.slots[i].z=float((g/20)*4+(k/2)*2);
            many.members[i].x=many.slots[i].x;many.members[i].z=many.slots[i].z;
        }
        Update(plan,many);
        for(unsigned i=0;i<n;++i) {
            const unsigned g=i/4*4,size=(n-g<4?n-g:4),to=g+size-1-(i-g);
            many.members[i].x=many.slots[to].x;many.members[i].z=many.slots[to].z;
        }
        c=Update(plan,many);
        Check(c.fullSolves==0 && c.repairs==0 && c.candidatePairs==0 && c.qualityRepairMembers==n &&
            c.changedAssignments==n && c.qualityDistanceEvaluations==2ull*n,"bounded quality pass can visibly churn N");
        std::printf("accepted_work n=%u sort=%llu pairs=%llu distances=%llu float_costs=%llu accepted_members=%llu final_churn=%llu\n",
            n,c.rankSortComparisons,c.rankPairVisits,c.qualityDistanceEvaluations,c.qualityFloatCosts,c.qualityRepairMembers,c.changedAssignments);
        Check(Update(plan,many).changedAssignments==0,"large accepted permutation is idempotent");
    }
}
uint64_t ActiveRankSequence(bool perturb) {
    Fixture f(4);PlanStorage p(4);
    f.slots={{1,0,0},{2,1,0},{3,10,0},{4,11,0}};
    for(unsigned i=0;i<4;++i) f.members[i].x=f.slots[i].x;
    Update(p,f);
    f.members[0].x=10;f.members[1].x=11;f.members[2].x=f.members[3].x=0.5f;
    if(perturb) { f.members.reserve(101);std::reverse(f.members.begin(),f.members.end()); }
    f.Refresh();pf::Counts c;
    Check(pf::Prepare(p.state,f.request,p.scratch,&c)==pf::Result::Ready && Complete(f.request,p.scratch),
        "decision-active coincident-member proposal");
    Check(c.qualityRepairMembers==4,"coincident tie plus beneficial role exchange is accepted");
    uint64_t digest=pf::Digest(p.state,p.scratch);
    Check(pf::Commit(p.state,p.scratch),"decision-active commit");
    Check(p.state.bindings[2].slot==0 && p.state.bindings[3].slot==1,"coincident-member tie uses identity, not ingestion order");
    digest=(digest*1099511628211ull)^pf::Digest(p.state);
    Fixture veto(2);PlanStorage v(2);veto.slots[1].x=2;veto.members[1].x=2;Update(v,veto);
    veto.members[1].x=-1;
    if(perturb) std::reverse(veto.members.begin(),veto.members.end());
    c=Update(v,veto);Check(c.rejectedRoles==1,"decision-active role veto");
    return (digest*1099511628211ull)^pf::Digest(v.state);
}
void PolicyTransactions() {
    Fixture f(4);PlanStorage p(4),other(4);Update(p,f);
    const auto currentPolicyDigest=pf::Digest(p.state);
    p.state.policy=1;const auto incompatible=pf::Digest(p.state);
    Check(incompatible!=currentPolicyDigest,"committed policy stamp affects digest");
    Refusal(p,f,pf::Result::PolicyMismatch);
    ++f.request.key.command.incarnation;Refusal(p,f,pf::Result::PolicyMismatch);
    Check(pf::Digest(p.state)==incompatible,"new command cannot adopt mismatched valid policy state");
    pf::Reset(p.state,p.scratch);Update(p,f);
    Check(p.state.policy==pf::kPolicyVersion,"reset admits current policy");
    Check(pf::Prepare(p.state,f.request,p.scratch)==pf::Result::Ready,"transaction proposal");
    const auto stateDigest=pf::Digest(p.state),proposalDigest=pf::Digest(p.state,p.scratch);
    p.scratch.policy=1;
    Check(pf::Digest(p.state,p.scratch)!=proposalDigest && !pf::Commit(p.state,p.scratch) &&
        pf::Digest(p.state)==stateDigest,"mismatched proposal stamp hashed and refused");
    p.scratch.policy=pf::kPolicyVersion;
    Check(!pf::Commit(other.state,p.scratch),"wrong owner cannot commit ready proposal");
    ++p.state.revision;
    Check(!pf::Commit(p.state,p.scratch),"stale revision cannot commit");
    --p.state.revision;p.state.policy=1;
    Check(!pf::Commit(p.state,p.scratch),"state policy change between prepare and commit is refused");
    pf::Reset(p.state,p.scratch);
}
void NumericRankEdges() {
    Fixture ties(2);PlanStorage p(2);
    ties.slots[0].x=-0.0f;ties.slots[1].x=0.0f;ties.members[0].x=0;ties.members[1].x=-0.0f;
    auto c=Update(p,ties);
    Check(c.qualityRepairMembers==0 && Update(p,ties).changedAssignments==0,"signed-zero/coincident ranks retain incumbent on ties");
    pf::Reset(p.state,p.scratch);
    const float tiny=(std::numeric_limits<float>::denorm_min)();
    Fixture coldTiny(2);PlanStorage cold(2);
    coldTiny.slots[1].x=tiny;coldTiny.members[0].x=tiny;coldTiny.members[1].x=0;
    c=Update(cold,coldTiny);
    Check(c.fullSolves==1 && c.qualityRepairMembers==2 && cold.state.bindings[0].slot==1,
        "cold plan runs rank gate before first publication despite float cost ties");
    Check(Update(cold,coldTiny).changedAssignments==0,"cold quality work is not deferred to identical next request");
    ++coldTiny.members[0].id.incarnation;++coldTiny.members[1].id.incarnation;
    c=Update(cold,coldTiny);
    Check(c.fullSolves==0 && c.repairs==2 && c.qualityRepairMembers==2 && cold.state.bindings[0].slot==1,
        "membership repair also applies rank gate before publication");
    ties.slots[1].x=tiny;ties.members[1].x=tiny;Update(p,ties);
    ties.members[0].x=tiny;ties.members[1].x=0;
    c=Update(p,ties);
    Check(c.qualityRepairMembers==2 && p.state.bindings[0].slot==1 && p.state.bindings[1].slot==0,
        "strict double gate distinguishes distances whose float squares both underflow");
    Check(Update(p,ties).changedAssignments==0,"near-tie accepted candidate does not oscillate");

    Fixture large(2);PlanStorage lp(2);
    large.slots={{1,0,-1.0e19f},{2,1,1.0e19f}};
    large.members[0].x=0;large.members[0].z=-1.0e19f;large.members[1].x=1;large.members[1].z=1.0e19f;
    large.members[0].pinnedSlot=1;large.members[1].pinnedSlot=2;Update(lp,large);
    large.members[0].pinnedSlot=large.members[1].pinnedSlot=0;
    large.members[0].x=1;large.members[1].x=0;
    c=Update(lp,large);
    Check(c.rejectedRoles==1 && c.qualityRepairMembers==0 && c.qualityFloatCosts==2,
        "worse rank candidate with float overflow is vetoed; not isolated proof of float-finiteness guard");

    Fixture extremes(1);PlanStorage ep(1);
    extremes.request.frame.x=(std::numeric_limits<float>::max)();
    extremes.members[0].x=extremes.request.frame.x;
    c=Update(ep,extremes);
    Check(c.projectionVisits==1 && ep.state.targets[0].cost==0,"finite extreme world coordinates project before subtract overflow");
    extremes.request.frame.cosine=(std::numeric_limits<float>::infinity)();
    Refusal(ep,extremes,pf::Result::Invalid);
}
volatile double benchmarkSink=0;
void Benchmark() {
    namespace nf=ntw_formation;
    namespace ns=ntw_solver;
    auto* workspace=ns::CreateWorkspace();
    Check(workspace!=nullptr,"benchmark native-port workspace");
    std::vector<float> table(131072,0); table[1]=1;
    for(unsigned n:{64u,800u}) {
        Fixture f(n); PlanStorage p(n);
        std::vector<float> x(n),z(n),sx(n),sz(n);
        std::vector<uint16_t> angle(n);
        std::vector<uint8_t> anchored(n);
        std::vector<nf::Entry> entries(ns::kMaxM);
        std::vector<uint32_t> scratch(ns::kMaxM);
        nf::SlotInput input;
        input.men=input.slots=n; input.manX=x.data();input.manZ=z.data();input.slotX=sx.data();input.slotZ=sz.data();
        input.manAngle=angle.data();input.manAnchored=anchored.data();input.angleTable=table.data();input.flagParam=1;
        constexpr unsigned requests=16;
        const auto start=std::chrono::steady_clock::now();
        int status=0;
        for(unsigned step=0;step<requests;++step) {
            const float offset=step*0.03125f;
            for(unsigned i=0;i<n;++i) { x[i]=f.slots[i].x+offset;z[i]=f.slots[i].z;sx[i]=f.slots[i].x+offset+0.125f;sz[i]=f.slots[i].z; }
            nf::SlotResult result;
            status|=nf::AssignUnitOwned(input,{},*workspace,entries.data(),scratch.data(),&result,nullptr,nullptr);
            benchmarkSink=benchmarkSink+entries[0].cost;
        }
        const auto middle=std::chrono::steady_clock::now();
        bool okay=true;
        for(unsigned step=0;step<requests;++step) {
            const float offset=step*0.03125f;
            for(unsigned i=0;i<n;++i) { f.members[i].x=f.slots[i].x+offset;f.members[i].z=f.slots[i].z; }
            f.request.frame.x=offset+0.125f;
            okay=okay && pf::Prepare(p.state,f.request,p.scratch,nullptr)==pf::Result::Ready && pf::Commit(p.state,p.scratch);
            benchmarkSink=benchmarkSink+p.state.targets[0].cost;
        }
        const auto end=std::chrono::steady_clock::now();
        Check(status==nf::kOk && okay,"real code uninstrumented workload completes");
        std::printf("offline_timing n=%u requests=%u stateless_us=%.3f persistent_us=%.3f sink=%.9g\n",n,requests,
            std::chrono::duration<double,std::micro>(middle-start).count(),
            std::chrono::duration<double,std::micro>(end-middle).count(),double(benchmarkSink));
    }
    ns::DestroyWorkspace(workspace);
}
int main(int argc, char** argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--stateless-control")) return StatelessControl();
    _mm_setcsr(0x1F80);
    _control87(_PC_53|_RC_NEAR|_MCW_EM,_MCW_PC|_MCW_RC|_MCW_EM);
    if (argc == 2 && !std::strcmp(argv[1], "--benchmark")) { Benchmark(); return 0; }
    pf::Member members[4] = {{{1,1},0,0},{{2,1},1,0},{{3,1},2,0},{{4,1},3,0}};
    pf::Slot slots[4] = {{1,0,0},{2,1,0},{3,2,0},{4,3,0}};
    pf::Request request{{{1,1},{2,1},1},members,slots,4};
    PlanStorage storage(4);
    uint64_t solves = 0, pairs = 0;
    for (unsigned i = 0; i < 3; ++i) {
        pf::Counts counts;
        if (pf::Prepare(storage.state, request, storage.scratch, &counts) != pf::Result::Ready ||
            !pf::Commit(storage.state, storage.scratch)) return 2;
        solves += counts.fullSolves;
        if (i) pairs += counts.candidatePairs;
    }
    std::printf("same_plan_requests=3 candidate_full_solves=%llu retained_candidate_pairs=%llu\n", solves, pairs);
    Check(solves == 1 && pairs == 0, "persistence work retirement");
    QualityCases(); PinnedBoundCompatibility(); PinAndFullChurn(); RankGates(); PolicyTransactions();
    NumericRankEdges(); KnownRankLimits(); Events(); Sizes(); MutantOutputs(); RecreatedState(); FarStable(); Thresholds();
    const auto rankDigest=ActiveRankSequence(false),rankRepeat=ActiveRankSequence(false),rankPerturbed=ActiveRankSequence(true);
    Check(rankDigest==rankRepeat && rankDigest==rankPerturbed,"accepted/rejected rank decisions deterministic under address and ingestion perturbation");
    std::printf("active_rank_digest=%016llx repeat=%016llx perturbed=%016llx\n",rankDigest,rankRepeat,rankPerturbed);
    const auto first = Sequence(false), second = Sequence(false), perturbed = Sequence(true);
    std::printf("event_digest=%016llx repeated=%016llx perturbed=%016llx\n",first,second,perturbed);
    Check(first == second && first == perturbed, "same-version determinism under address/order perturbation");
    std::printf("PASS checks=%u\n", checks);
    return 0;
}
