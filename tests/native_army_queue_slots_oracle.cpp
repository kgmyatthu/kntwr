// Real 581AE0/581200 twin runs on the authenticated image from the solver oracle.
#define main ExistingChainOracleMain
#include "native_army_solver_chain_oracle.cpp"
#undef main
#include "army/native_army_queue_slots.h"
#include "army/native_unit_update_phases.h"
#include "worker/native_worker_dispatch.h"
#include <array>
#include <cmath>
#include <map>

extern "C" {
U __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
U __stdcall ntw_pool_shutdown(ntw_pool*);
void __stdcall ntw_pool_dispatch(U, U, U, void*);
U __stdcall ntw_pool_worker_start(void*);
}

namespace {
namespace qs = kntwr_army_queue_slots;
namespace phases = kntwr_unit_phases;
namespace sm = kntwr_army_samples;
void Check(bool ok, const char* message) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", message); std::exit(1); }
}
// Record the slot bytes at the original free. Poison padding and any unwritten
// tail so a whole-block comparison also checks the generator's write footprint.
std::vector<uint8_t> generated;
void* __cdecl TrackAlloc(size_t size, void* context) {
    void* p = HostAlloc(size, context);
    if (size == 36 * g_genM) {
        g_genBlock = p;
        std::memset(p, 0xDD, size);
    }
    return p;
}
void __cdecl TrackFree(void* p) {
    if (p == g_genBlock) {
        auto* data = static_cast<uint8_t*>(p);
        generated.assign(data, data + 36 * g_genM);
    }
    HostFree(p);
}
struct Fixture {
    Mock m;
    uint8_t node[0xB0]{}, path[0x90]{}, height[0x28]{};
    U world[0xB8/4]{}, map[2]{}, link[4]{}, terrain[0xA0/4]{};
    float samples[2*16*16]{};
    U formation;
    void Init(U n, bool stock) {
        Build(HandCase("r2", std::vector<uint8_t>(n, kNormal), 0, 0, -1, stock), m);
        formation = Addr(m.formation);
        Put<U>(m.formation, 0, NativeAddress(0x13211D8));
        Put<U>(m.formation, 0x14, n);
        Put<U>(m.formation, 0x420, Addr(m.cmdObj));
        Put<U>(m.formation, 0x460, 1);
        Put<U>(m.unit, 0xAB0, 1);
        Put<U>(m.unit, 0xAB4, Addr(&formation));
        Put<U>(m.unit, 0x27C, 1); // force selection to advance before projecting
        Put<U>(m.cmdObj, 0, NativeAddress(0x1325470));
        Put<U>(m.cmdObj, 0x14, Addr(m.tickObj));
        Put<U>(m.cmdObj, 0x18, Addr(path));
        Put<float>(m.cmdObj, 0x2C, 10000); // no periodic cache update
        Put<U>(m.cmdObj, 0x34, Addr(node));
        Put<U>(path, 0x34, Addr(m.unit));
        Put<float>(path, 0x54, 72);
        Put<U>(node, 0, Addr(path));
        Put<U>(node, 0x24, Addr(world));
        Put<float>(node, 0x1C, 120);
        Put<float>(node, 0x68, 1);
        Put<float>(node, 0x78, 120);
        Put<float>(node, 0x84, 120);
        Put<float>(node, 0x94, 1);
        for (U off : {8u, 12u, 16u, 20u}) Put<float>(m.layout, off, 1);
        world[0xB4/4] = Addr(map); map[0] = Addr(link); link[2] = Addr(terrain); terrain[0x9C/4] = Addr(height);
        Put<U>(height, 0, Addr(samples));
        Put<U>(height, 4, 256); Put<U>(height, 8, 4); Put<U>(height, 12, 16);
        Put<U>(height, 16, 8); Put<U>(height, 20, 15);
        Put<float>(height, 28, 64); Put<float>(height, 32, 8); Put<float>(height, 36, 0.125f);
        for (U i = 0; i < 256; ++i) samples[2*i] = (i % 17) * 0.17f;
    }
    void Forced() {
        using BuildPath = U (__thiscall*)(void*, void*, U);
        const U container = reinterpret_cast<BuildPath>(NativeAddress(0x7F2D70))(path, m.cmdObj + 0x34, 0);
        Put<U>(m.cmdObj, 0, NativeAddress(0x13239F0));
        Put<U>(m.cmdObj, 0x18, container);
        Put<float>(m.cmdObj, 0x1C, 72);
        Put<U>(m.cmdObj, 0x24, Addr(m.unit));
        Put<uint8_t>(m.formation, 0x278C, 1);
    }
    uint64_t Run(U entry, DumpResult& result, bool warm = false, U moved = UINT32_MAX) {
        ResetList();
        std::vector<U> list;
        if (warm) {
            list.resize(m.n);
            auto* p = reinterpret_cast<U*>(NativeAddress(0x14A40A4));
            p[0] = m.n; p[2] = Addr(list.data());
            Put<U>(m.formation, 0x51C, m.n);
            Put<U>(m.formation, 0x524, Addr(std::calloc(m.n, 12)));
        }
        g_genM = m.n;
        g_genBlock = nullptr;
        generated.clear();
        const U csr = _mm_getcsr() & ~0x3Fu, cw = qs::Control();
        s_argCount = 0; s_F = Addr(m.cmdObj); s_fn = entry;
        const auto start=phases::Clock();
        ChainStub();
        const auto elapsed=phases::Clock()-start;
        result.ebx = s_ebx; result.edi = s_edi; result.esi = s_esi; result.ebp = s_ebp;
        result.espDelta = s_espBefore - s_espAfter;
        result.csr = (_mm_getcsr() & ~0x3Fu) ^ csr; result.cw = qs::Control() ^ cw;
        Check(generated.size() == 36 * m.n && Get<U>(m.formation, 0x520) == m.n, "full slot generation and assignment");
        // These two fixture-owned pointers aren't among Capture's normalized regions.
        Put<U>(m.formation, 0x420, 0);
        Put<U>(m.unit, 0xAB4, 0);
        // Stock twin runs on the snapshot; model the intervening pose
        // update before comparing its final image to the live member.
        if (moved!=UINT32_MAX) Put<float>(m.men[moved],0x48,-1000);
        Capture(m, result);
        result.hashes.emplace_back("command progress", Get<U>(m.cmdObj, 0xC));
        result.hashes.emplace_back("cursor", Get<U>(m.cmdObj, 0x38));
        if (Get<U>(m.cmdObj, 0) == NativeAddress(0x13239F0)) {
            void* container = Get<void*>(m.cmdObj, 0x18);
            reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x623BD0))(container);
            HostFree(container);
        }
        return elapsed;
    }
};
// Use the original loop (no relative calls) with only its unrelated tail cut.
__declspec(naked) void __fastcall Fatigue(void*, U) {
    __asm {
        push ebx
        push edi
        push esi
        push ebp
        mov ebx, ecx
        mov edi, [ebx+0x2CC]
        sub esp, 0x14
        call edx
        add esp, 0x14
        pop ebp
        pop esi
        pop edi
        pop ebx
        ret
    }
}
__declspec(naked) void __fastcall Aggregate(void*, U) {
    __asm {
        // Same nonzero temporary padding in both runs.
        mov word ptr [esp-0x16], 0xBEEF
        push 1
        call edx
        ret
    }
}
U navigations;
U corners[4];
__declspec(naked) void Navigation() {
    // Observe the four selected men at the actual query boundary.
    __asm {
        inc navigations
        mov corners[0], ecx
        mov eax, [esp+0x68]
        mov corners[4], eax
        mov eax, [esp+0x64]
        mov corners[8], eax
        mov eax, [esp+0x60]
        mov corners[12], eax
        pop edi
        pop esi
        add esp, 0x74
        ret 4
    }
}
U __fastcall SideSize(void*) { return 4; }
U __fastcall LayoutCapacity(void*, U, U, U n) { return n; }
U __fastcall MarkNearby(U* record, U, U, U) { return record[3]=1; }
U __fastcall FirstNearby(U* records, U, U, U) { return records[3]; }
U __fastcall CandidateIndex(U* index) { return index[1]; }
U __fastcall DeclineOffer(U* policy,U,U unit,U target) {
    policy[7]=policy[7]*31+unit;
    policy[8]=target;
    return 0;
}
void GeneratorOrder() {
    namespace gen=phases::generation;
    for (U target : gen::targets) Check(target != 0,"mapped generator and row bodies authenticated");
    U side[0x4C/4]{},policy[12]{},manager[0x8C/4]{},policyTable[5]{},offers[5]{};
    U targetTable[20]{},target[]={Addr(targetTable),77},rows[4][0x70/4]{},rowList[4]{};
    targetTable[0x48/4]=Addr(&CandidateIndex);
    policy[0]=Addr(policyTable); policyTable[2]=Addr(&DeclineOffer);
    policyTable[4]=NativeAddress(0x74A090);
    policy[6]=Addr(side); policy[3]=Addr(offers);
    offers[3]=4; offers[4]=Addr(rowList);
    for (U i=0;i<4;++i) {
        rowList[i]=Addr(rows[i]); rows[i][0x60/4]=i+1; rows[i][0x68/4]=i==2;
    }
    U obj=Addr(policy);
    manager[0x80/4]=1; manager[0x84/4]=Addr(&obj);
    gen::Generate(Addr(manager));
    using Run=void (__thiscall*)(U,U);
    reinterpret_cast<Run>(NativeAddress(0x792440))(Addr(policy),Addr(target));
    const U order=policy[7]; policy[7]=policy[8]=0;
    reinterpret_cast<Run>(gen::targets[7])(Addr(policy),Addr(target));
    Check(policy[7]==order && order==(31+2)*31+4 && policy[8]==77,
        "generator preserves native unit order, eligibility and arguments");
}
void ObjectivePairs(U* side,U workers) {
    namespace g=phases::generation;
    Check(g::flank!=0,"private flank policy authenticated");
    U units[2][0xE80/4]{},type[2][0x28/4]{},army[0x220/4]{},layout[0x28/4]{};
    U formations[2][0x2790/4]{},policy[8]{},groups[0x500/4]{},manager[8]{},state[3]{},model[0xBC/4]{};
    U region[0x234/4]{},link[6]{},weapon[0x64/4]{},ammo[0x28/4]{};
    auto put=[](U* p,U offset,float value) { Put<float>(reinterpret_cast<uint8_t*>(p),offset,value); };
    const U a=Addr(units[0]),b=Addr(units[1]),self=Addr(policy);
    policy[0]=NativeAddress(0x1344124); policy[1]=Addr(state); policy[6]=Addr(manager);
    manager[3]=Addr(groups); state[2]=Addr(model); model[0xB0/4]=Addr(army);
    army[0xD8/4]=Addr(side);
    link[5]=Addr(region);
    put(layout,0x24,29);
    for (U i=0;i<2;++i) {
        U* u=units[i];
        u[0x14/4]=Addr(state); u[0x2C/4]=Addr(type[i]);
        u[0x1EC/4]=Addr(army); u[0xAA0/4]=1; u[0x2CC/4]=790;
        u[0xADC/4]=Addr(formations[i]); u[0x384/4]=Addr(layout);
        formations[i][(0x62C+0x11C)/4]=Addr(link);
        put(formations[i],0x62C+0xB0,float(i)*40);
        type[i][0x1C/4]=4;
    }
    U form=Addr(formations[1]),owner[]={0,0,Addr(model)},world[0x2708/4]{};
    units[0][0xC00/4]=Addr(owner);
    units[1][0xAB0/4]=1; units[1][0xAB4/4]=Addr(&form);
    model[0xB0/4]=Addr(world);
    const auto primary=reinterpret_cast<decltype(&g::PrimaryTest)>(NativeAddress(0x7D05F0));
    Check(!(primary(a,b)&255) && !(g::PrimaryTest(a,b)&255),"no contacts excludes the primary engagement");
    U contact[]={a,0,0};
    units[1][0xC00/4]=Addr(owner); units[0][0xB14/4]=b;
    formations[1][0x764/4]=1; formations[1][0x768/4]=Addr(contact);
    Check((primary(a,b)&255) && (g::PrimaryTest(a,b)&255),"existing contact and order still reach native primary selection");
    model[0xB0/4]=Addr(army);
    const U n=side[0x44/4];
    side[0x44/4]=0;
    using Eligibility=bool (__thiscall*)(U,U,U*,U);
    const auto stock=reinterpret_cast<Eligibility>(NativeAddress(0x798800));
    g::NextObjective();
    const U prefix=g::counts[g::PrefixHit],geometries=g::counts[g::GeometryMiss];
    for (float z:{5.f,5.f,38.f,38.f,-38.f}) {
        U objective[6]{},copy[6]{};
        put(objective,0,88); put(objective,4,z);
        memcpy(copy,objective,sizeof copy);
        const bool expected=stock(self,a,objective,b);
        const bool got=bool(uint8_t(g::FlankTest(self,0,a,Addr(copy),b)));
        Check(got==expected && expected && !memcmp(copy,objective,sizeof copy),
              "same pair, distinct flank endpoints: native eligibility and bid payload");
    }
    Check(g::counts[g::PrefixHit]==prefix+4 && g::counts[g::GeometryMiss]==geometries+3 &&
          g::counts[g::GeometryHit]>=2,"shared pair does not merge different geometries");
    side[0x44/4]=n;
    // The regular grid has one box centred exactly on the source. Move
    // it out before the next generation to allow unobstructed short paths.
    const U middle=sm::D(side[0x48/4]+4*(6*16+8));
    put(reinterpret_cast<U*>(sm::D(middle+0xADC)),0x644,2000.f);
    g::NextObjective();
    const auto original=reinterpret_cast<bool (__thiscall*)(U,U,const U*)>(
        g_clones.entries[KNTWR_CLONE_NEIGHBOR_790C70]);
    U obstacles=0;
    uint64_t native=0,projected=0;
    for(U i=0;i<300;++i) {
        float destination[2]={float(int(i%23)-11)*42+5,float(int(i/23)-7)*32+7};
        const U* end=reinterpret_cast<const U*>(destination);
        const auto t=sm::Clock();
        const bool old=original(self,a,end);
        const auto t1=sm::Clock();
        const bool now=g::Direct(self,0,a,end);
        const auto t2=sm::Clock();
        native+=t1-t; projected+=t2-t1;
        obstacles+=!old;
        Check(old==now && old==g::Direct(self,0,a,end) && !g_queryDepth,
              "widened 790C70 preserves jump-table cases and depth on misses and hits");
    }
    Check(obstacles && obstacles<300,"both blocked and unobstructed flank corridors");
    printf("flank workers=%u corridor=300 blocked=%u native_us=%llu projected_us=%llu\n",
           workers,obstacles,sm::Micros(native),sm::Micros(projected));
    put(formations[1],0x62C+0xB0,601.f);
    g::NextObjective();
    U objective[6]{};
    Check(!uint8_t(g::FlankTest(self,0,a,Addr(objective),b)) && !stock(self,a,objective,b),
          "next generation does not inherit earlier acceptance");
    policy[0]=NativeAddress(0x134403C);
    const U rejected=g::counts[g::MeleeReject];
    using Eligible=bool (__thiscall*)(U,U,U);
    const auto melee=reinterpret_cast<Eligible>(NativeAddress(0x7980E0));
    for (float d:{181.f,180.f,179.f,600.f}) {
        g::NextObjective();
        put(formations[1],0x62C+0xB0,d);
        Check(melee(self,a,b)==bool(uint8_t(g::MeleeTest(self,0,a,b))),
              "melee range uses the front centre and includes an exact tie");
    }
    Check(g::counts[g::MeleeReject]==rejected+2,"melee rejection and surviving stock policy");
    policy[0]=NativeAddress(0x13440B0);
    const U missile=g::counts[g::MissileReject];
    units[0][0xDC4/4]=Addr(weapon);
    weapon[0x24/4]=Addr(ammo); ammo[4]=19;
    weapon[0x60/4]=120;
    g::NextObjective();
    for (float d:{200.f,250.f,501.f}) {
        put(formations[1],0x644,d);
        put(formations[1],0x650,8);
        put(formations[1],0x654,6);
        const U method=NativeAddress(0x798230);
        const auto stockMissile=reinterpret_cast<Eligible>(method);
        Check(!stockMissile(self,a,b) && !uint8_t(g::MissileTest(self,method,a,b)),
              "missile rejection agrees with native rectangular distance upper bound");
    }
    Check(g::counts[g::MissileReject]==missile+3,"missile cache reused for three out-of-range targets");
}
void Regeneration(U workers) {
    namespace cr=phases::corridor;
    using Box=cr::Box;
    const auto routes=phases::ProjectionRoutes();
    kntwr_clone_set wide{};
    Check(!kntwr_build_army_projection(&g_clones,Addr(g_base),g_bindings,&routes,&wide),
          "regeneration routes replace guarded large-mode targets");
    phases::widened=&wide;
    constexpr U n=192;
    U side[0x4C/4]{},enemies[n],reference[KNTWR_NEIGHBOR_CAPACITY+1],actual[KNTWR_NEIGHBOR_CAPACITY+1];
    std::vector<std::array<U,0xAE0/4>> units(n);
    std::vector<std::array<U,0x668/4>> formations(n);
    for(U i=0;i<n;++i) {
        enemies[i]=Addr(units[i].data()); units[i][0xADC/4]=Addr(formations[i].data());
        const float angle=float(i)*.353f,c=std::cos(angle),s=std::sin(angle);
        Box b{float(int(i%16)-8)*70,float(int(i/16)-6)*50,0,30,5,c,s,-s,c};
        memcpy(formations[i].data()+0x644/4,&b,sizeof b);
    }
    side[0x44/4]=n; side[0x48/4]=Addr(enemies);
    U army[0xF8/4]{},next[0xF8/4]{},armies[]={Addr(army),Addr(next)};
    side[0x20/4]=2; side[0x24/4]=Addr(armies);
    army[0xF0/4]=51; army[0xF4/4]=Addr(enemies); army[0xD8/4]=Addr(side);
    next[0xF0/4]=n-52; next[0xF4/4]=Addr(enemies+51);
    for (U i=0;i<n;++i) {
        units[i][1]=i/2; // duplicate IDs must both be excluded
        units[i][0x10/4]=NativeAddress(0x13212EC);
        units[i][0x1EC/4]=Addr(army);
    }
    const auto allies=reinterpret_cast<decltype(&cr::Collect<true>)>(g_clones.entries[KNTWR_CLONE_NEIGHBOR_6C9C60]);
    const auto old=reinterpret_cast<decltype(&cr::Collect<false>)>(g_clones.entries[KNTWR_CLONE_NEIGHBOR_701140]);
    const U before=sm::regenWords[sm::Culled];
    sm::regeneration=true;
    cr::Begin();
    if (phases::generation::objectives) GeneratorOrder();
    else phases::generation::NextObjective();
    uint64_t oldAlly=0,newAlly=0;
    for (U i=0;i<200;++i) {
        const float angle=float(i)*.063f,c=std::cos(angle),s=std::sin(angle);
        Box q{float(i)-100,0,0,32,450,c,s,-s,c};
        memset(reference,0x35,sizeof reference);
        memset(actual,0x35,sizeof actual);
        old(0,0,reference,Addr(side),&q);
        cr::Collect<false>(0,0,actual,Addr(side),&q);
        Check(!memcmp(reference,actual,sizeof actual),"regeneration preserves native order and untouched slots");
        const U source=enemies[(i+104)%n];
        const auto t0=sm::Clock();
        allies(0,0,reference,source,&q);
        const auto t1=sm::Clock();
        cr::Collect<true>(0,0,actual,source,&q);
        oldAlly+=t1-t0; newAlly+=sm::Clock()-t1;
        Check(!memcmp(reference,actual,sizeof actual) && cr::allied.n==n-1,
              "ally lists preserve ID exclusions, army order, unfilled lanes, and native tail");
    }
    cr::End();
    printf("ally workers=%u native_us=%llu projected_us=%llu\n",workers,sm::Micros(oldAlly),sm::Micros(newAlly));
    const U culled=sm::regenWords[sm::Culled]-before;
    cr::Begin();
    ObjectivePairs(side,workers);
    cr::End();
    Check(culled && culled<(2*n-3)*200 && !g_queryDepth,"both separation and exact geometry execute");
    printf("regeneration workers=%u culled=%u\n",workers,culled);
    phases::widened=nullptr;
    VirtualFree(wide.allocation,0,MEM_RELEASE);
}
void WideQueries(ntw_pool& pool,U unit,U* side,U* army,U* members,U workers) {
    namespace corridor=phases::corridor;
    using Box=corridor::Box;
    const auto routes=phases::ProjectionRoutes();
    kntwr_clone_set wide{};
    const U saved=g_bindings[KNTWR_BIND_QUERY_DEPTH];
    g_bindings[KNTWR_BIND_QUERY_DEPTH]=0;
    Check(kntwr_build_army_projection(&g_clones,Addr(g_base),g_bindings,&routes,&wide)!=0 &&
          !wide.allocation,"missing widened lifetime binding refuses before publication");
    g_bindings[KNTWR_BIND_QUERY_DEPTH]=saved;
    Check(!kntwr_build_army_projection(&g_clones,Addr(g_base),g_bindings,&routes,&wide),"private widened roots");
    const U original=sm::classifier;
    phases::nativeLists=&g_clones;
    sm::resultCapacity=KNTWR_NEIGHBOR_CAPACITY;
    sm::classifier=wide.entries[KNTWR_CLONE_NEIGHBOR_554E40];
    constexpr U capacity=KNTWR_NEIGHBOR_CAPACITY;
    U dense[capacity];
    std::fill_n(dense,capacity,members[0]);
    side[0x48/4]=Addr(dense);
    U expected[capacity+1], actual[capacity+1];
    for(U n:{101u,256u,capacity}) {
        side[0x44/4]=n;
        sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
        const auto* job=sm::FindUnit(unit);
        Check(job && (n>sm::maxJobs ? !job->flankSide : job->flankSide==Addr(side)),"bounded worker snapshot");
        using List=decltype(&phases::ControllerList<true>);
        for(bool allied:{false,true}) for(float radius:{100.f,160.f}) {
            memset(expected,0xAB,sizeof expected);
            memset(actual,0xAB,sizeof actual);
            const U id=allied ? KNTWR_CLONE_NEIGHBOR_6C9E40 : KNTWR_CLONE_NEIGHBOR_701310;
            reinterpret_cast<List>(g_clones.entries[id])(0,0,expected,unit,radius);
            (allied ? &phases::ControllerList<true> : &phases::ControllerList<false>)(0,0,actual,unit,radius);
            Check(expected[capacity]==(allied ? 0u : n) && !memcmp(expected,actual,sizeof actual),
                  "widened controller output and untouched tail match at and beyond snapshot bound");
        }
        if(n<=sm::maxJobs) {
            U outputs[2][6]{};
            const U center[]={job->candidates.x,job->candidates.z};
            sm::flankInput=&job->candidates;
            using Classify=void (__thiscall*)(U,U*,U*,U*,U*,U*,U*,const U*,U,U,U);
            for(U i:{0u,1u}) {
                U* o=outputs[i];
                reinterpret_cast<Classify>(i ? sm::classifier : g_clones.entries[KNTWR_CLONE_NEIGHBOR_554E40])(
                    unit,o,o+1,o+2,o+3,o+4,o+5,center,0,0,0);
            }
            sm::flankInput=nullptr;
            Check(!memcmp(outputs[0],outputs[1],sizeof outputs[0]),"widened classifier returns identical six outputs");
        }
    }
    const auto native=reinterpret_cast<decltype(&corridor::Intersects)>(NativeAddress(0x55A1B0));
    U seed=54321;
    auto random=[&]() { seed=1664525*seed+1013904223; return float(int(seed>>16)-32768)/512; };
    Box query={0,0,0,4,70,1,0,0,1};
    for(U i=0;i<16384;++i) {
        const float angle=random(), c=std::cos(angle), s=std::sin(angle);
        Box box={random(),random(),0,abs(random()),abs(random()),c,s,-s,c};
        if(i<4) box={float(i+1),0,0,2,0,1,0,0,1}; // touches at x=3
        if(i%8==4) { box.ux=box.vz=1; box.uz=box.vx=0; }
        if(i%8==5) { box.ux=box.vz=1; box.uz=.000001f; box.vx=-box.uz; }
        Check(native(&box,0,&query,0)==corridor::Intersects(&box,0,&query,0),"native oriented-box overlap");
    }
    using Query=U (__fastcall*)(U,U,U*,U,const Box*);
    const U sideAddr=Addr(side), n=capacity;
    auto* box=reinterpret_cast<Box*>(sm::D(members[0]+0xADC)+0x644);
    *box={100,100,0,10,10,1,0,0,1};
    for(U variant=0;variant<2;++variant) {
        auto* out=variant ? actual : expected;
        memset(out,0xAB,sizeof actual);
        const auto call=reinterpret_cast<Query>((variant ? wide : g_clones).entries[KNTWR_CLONE_NEIGHBOR_701140]);
        const auto start=phases::Clock();
        for(U k=0;k<16;++k) call(0,0,out,sideAddr,&query);
        std::printf("corridor workers=%u rows=%u private=%u us=%u\n",workers,n*16,variant,
            U(sm::Micros(phases::Clock()-start)));
        Check(!out[n],"separated corridor excludes all");
        box->x=box->z=0;
        call(0,0,out,sideAddr,&query);
        Check(out[n]==n,"widened corridor fills exactly 2048 entries");
        box->x=box->z=100;
    }
    Check(!memcmp(actual,expected,sizeof actual) && !g_queryDepth,"corridor order and invocation depth");
    side[0x44/4]=4; side[0x48/4]=Addr(members);
    phases::nativeLists=nullptr;
    sm::resultCapacity=100;
    sm::classifier=original;
    VirtualFree(wide.allocation,0,MEM_RELEASE);
}
U __fastcall ContinueOrder(U,U,U) { return 0; }
void Candidates(ntw_pool& pool,U workers) {
    Fixture f;
    f.Init(200,false);
    auto& m=f.m;
    U army[0x1B0/4]{}, side[0x50/4]{}, parent[0xDC/4]{}, unit=Addr(m.unit);
    U others[4][0xAE0/4]{}, forms[4][0x2790/4]{}, indices[4]{}, members[4]{}, entries[4][4]{};
    U vt=Addr(&CandidateIndex), layoutVt[5]={0,0,0,0,Addr(&LayoutCapacity)}, layout=Addr(layoutVt);
    army[0xF0/4]=1; army[0xF4/4]=Addr(&unit);
    Put<U>(m.unit,0x1EC,Addr(parent)); parent[0xD8/4]=Addr(side);
    Put<U>(m.unit,0xADC,f.formation);
    Put<U>(m.unit,0x14,Addr(m.tickObj)); Put<U>(m.formation,0x628,Addr(&layout));
    Put<float>(m.formation,0x670,5.f);
    side[0x44/4]=4; side[0x48/4]=Addr(members);
    for (U i=0;i<5;++i) {
        auto* box=i<4 ? reinterpret_cast<uint8_t*>(forms[i]) : m.formation;
        Put<float>(box,0x650,1.f); Put<float>(box,0x654,1.f);
        Put<float>(box,0x658,1.f); Put<float>(box,0x664,1.f);
    }
    U* scan=reinterpret_cast<U*>(m.unit+0xA80);
    scan[0]=unit; scan[2]=scan[3]=4; scan[4]=Addr(entries); scan[5]=Addr(indices); scan[6]=4;
    for(U i=0;i<4;++i) {
        others[i][0x10/4]=Addr(&vt); others[i][0x14/4]=i;
        others[i][0xADC/4]=Addr(forms[i]);
        Put<float>(reinterpret_cast<uint8_t*>(forms[i]),0x6DC,(i&1) ? 100000.f : 1.f);
        entries[i][0]=members[i]=Addr(others[i]);
    }
    U ally=Addr(army), id=NativeAddress(0x4470B0);
    side[0x20/4]=1; side[0x24/4]=Addr(&ally);
    Put<U>(m.unit,0x10,Addr(&id));
    Put<U>(m.cmdObj,0,NativeAddress(0x1324B54));
    sm::stageRows=true;
    sm::projected=false;
    sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    Check(!sm::FindUnit(unit)->flankSide,"legacy ID whitelist rejects native this getter on a populated side");
    sm::projected=true;
    sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    Check(sm::classifier && phases::controller,"pinned owner flank and controller scans");
    const auto& c=sm::FindUnit(unit)->candidates;
    Check(c.order==Addr(m.cmdObj) && c.chosen==members[0],"first nearest enemy survives an equal-distance tie");
    for (bool allied:{false,true}) for (float radius:{100.f,160.f}) {
        U stock[101]{}, cached[101]{};
        const auto fn=allied ? &phases::ControllerList<true> : &phases::ControllerList<false>;
        reinterpret_cast<decltype(&phases::ControllerList<true>)>(NativeAddress(allied ? 0x6C9E40 : 0x701310))(0,0,stock,unit,radius);
        fn(0,0,cached,unit,radius);
        Check(!memcmp(stock,cached,sizeof stock),"projected controller preserves both scans in native order");
    }
    Check(sm::projection[sm::Decay]==4,"both periodic controller neighborhoods consumed");
    // An earlier unit moved out of range without changing either roster.
    // A stale cached winner at command+30 can change the next FSM branch.
    U machine[3]={0,0,NativeAddress(0x461180)}, state[3]={Addr(&ContinueOrder),0,Addr(&ContinueOrder)}, next=Addr(state);
    Put<U>(m.cmdObj,0x18,Addr(machine)); Put<U>(m.cmdObj,0x1C,Addr(&next));
    auto compareTarget=[&](U wanted) {
        Put<U>(m.cmdObj,0x30,0);
        reinterpret_cast<phases::Native>(NativeAddress(0x5819D0))(m.cmdObj);
        Check(Get<U>(m.cmdObj,0x30)==wanted,wanted==members[0] ? "native first target" :
              Get<float>(reinterpret_cast<uint8_t*>(forms[0]),0x644) ? "native changed box" : "native changed center");
        Put<U>(m.cmdObj,0x30,0);
        phases::FindOrder(m.cmdObj);
        Check(Get<U>(m.cmdObj,0x30)==wanted,"committed target matches native after geometry change");
    };
    compareTarget(members[0]);
    Put<float>(reinterpret_cast<uint8_t*>(forms[0]),0x6DC,100000.f);
    compareTarget(members[2]);
    U live[101]{};
    sm::bursts=false;
    phases::ControllerList<false>(0,0,live,unit,160.f);
    Check(sm::projection[sm::DecayMiss]==1 && live[100]==1 && live[0]==members[2],
          "old controller refuses moved peers");
    sm::bursts=true;
    phases::ControllerList<false>(0,0,live,unit,160.f);
    Check(live[100]==1 && live[0]==members[2],"one-pass controller uses live distance");
    Put<float>(reinterpret_cast<uint8_t*>(forms[0]),0x6DC,1.f);
    Put<float>(reinterpret_cast<uint8_t*>(forms[0]),0x644,250.f);
    compareTarget(members[2]);
    Put<float>(reinterpret_cast<uint8_t*>(forms[0]),0x644,0.f);
    Put<float>(reinterpret_cast<uint8_t*>(forms[1]),0x670,100001.f);
    phases::ControllerList<false>(0,0,live,unit,160.f);
    Check(live[100]==3 && live[1]==members[1],"controller rejects stale peer radius");
    Put<float>(reinterpret_cast<uint8_t*>(forms[1]),0x670,0.f);
    Check(sm::projection[sm::Orders] && sm::projection[sm::OrdersMiss]>=2 &&
          sm::projection[sm::DecayMiss]==1 && sm::projection[sm::Decay]==6,
          "controller consumes both changed rows while order selection rejects stale winners");
    U dense[101];
    std::fill_n(dense,101,members[1]);
    dense[0]=members[0];
    side[0x44/4]=101; side[0x48/4]=Addr(dense);
    sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    U distant[101]{};
    phases::ControllerList<false>(0,0,distant,unit,160.f);
    Check(sm::projection[sm::Decay]==7 && distant[100]==1 && distant[0]==members[0],
          "controller capacity bounds results, not the side roster");
    U expected[3];
    reinterpret_cast<void (__thiscall*)(U)>(NativeAddress(0x5557E0))(unit);
    memcpy(expected,m.unit+0xD5C,sizeof expected);
    memset(m.unit+0xD5C,0xFF,sizeof expected);
    sm::PublishFlanks(unit);
    Check(sm::tail[sm::Flanks]==1 && !memcmp(expected,m.unit+0xD5C,sizeof expected),"worker produces native flank classes");
    WideQueries(pool,unit,side,army,members,workers);
    side[0x44/4]=4; side[0x48/4]=Addr(members);
    sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    sm::stageRows=false;
    const U before=sm::counts[sm::Nearby];
    using Scan=void (__thiscall*)(U*);
    reinterpret_cast<Scan>(NativeAddress(0x5821B0))(scan);
    Check(scan[3]==2 && indices[0] && indices[2] && !indices[1] && !indices[3],"stock candidate order");
    const U first=entries[0][0], second=entries[1][0];
    for(U i=0;i<4;++i) entries[i][0]=members[i];
    scan[3]=4;
    const auto routed=reinterpret_cast<Scan>(phases::candidateFiltered-0xCE);
    routed(scan);
    Check(sm::counts[sm::Nearby]==before+1 && scan[3]==2 && entries[0][0]==first && entries[1][0]==second &&
          indices[0] && indices[2] && !indices[1] && !indices[3],"worker side filter preserves ordered owner updates");
    side[0x44/4]=0;
    routed(scan);
    Check(!scan[3] && sm::counts[sm::NearbyFallback],"side mutation runs the native empty scan");
}
void Regions(ntw_pool& pool,U n) {
    Fixture f;
    f.Init(n,false);
    auto& m=f.m;
    U army[0x1B0/4]{}, manager[0x2B48/4]{}, unit=Addr(m.unit);
    U nav=Addr(m.tickObj), grid[16]{}, terrain[0x54/4]{};
    U area[2][8]{}, areas[]={Addr(area[0]),Addr(area[1])}, cells[2*8*8]{};
    sm::Region out[2]{}, expected[2]{};
    army[0xF0/4]=1; army[0xF4/4]=Addr(&unit);
    Put<U>(m.tickObj2,0xB0,Addr(manager)); Put<U>(m.tickObj2,0xB4,Addr(&nav));
    Put<U>(m.tickObj2,0xB8,Addr(grid)); Put<U>(m.unit,0x14,Addr(m.tickObj));
    grid[0]=Addr(cells); grid[2]=3; grid[3]=8; grid[4]=4; grid[5]=6; grid[9]=0x3F800000;
    grid[14]=Addr(m.tickObj); grid[15]=Addr(terrain);
    terrain[0x50/4]=Addr(areas); terrain[0x4C/4]=2;
    for (U i=0;i<4;++i) {
        Put<float>(m.tickObj2,0x74+4*i,i<2 ? -4.f : 4.f);
        Put<float>(m.tickObj2,0x84+4*i,i<2 ? -4.f : 4.f);
    }
    for(U i=0;i<64;++i) cells[i*2+1]=(i%8)>=4;
    auto* agg=m.formation+0x62C;
    Put<U>(agg,0,nav); Put<U>(agg,4,Addr(m.formation+12));
    Put<U>(agg,0xF4,2); Put<U>(agg,0xFC,Addr(out));
    for (U i=0;i<n;++i) {
        Put<float>(m.men[i],0x48,(i&1) ? 1.25f : -2.25f);
        Put<float>(m.men[i],0x50,(i%7)*0.2f);
        Put<float>(m.men[i],0x620,1.25f);
        Put<U>(m.men[i],0x10,0); Put<U>(m.men[i],0x18,i==2);
    }
    sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    auto& j=sm::storage->formations[0];
    Check(j.ready && j.regions.count==2,"uniform grid neighborhoods reduced on worker");
    U vec[]={0,n,n,Addr(j.records)}, scratch[4]{};
    auto* global=reinterpret_cast<U*>(NativeAddress(0x14D0A6C));
    global[1]=4; global[2]=0; global[3]=Addr(scratch); global[4]=0x80000000;
    uint8_t before[0x120], after[0x120];
    memcpy(before,agg,sizeof before);
    reinterpret_cast<void (__thiscall*)(U,U,U)>(NativeAddress(0x53E500))(Addr(agg),Addr(vec),j.nearest[18]);
    memcpy(after,agg,sizeof after); memcpy(expected,out,sizeof out);
    memcpy(agg,before,sizeof before); memset(out,0,sizeof out);
    const U uses=sm::counts[sm::Regions];
    sm::regions=&j.regions;
    sm::PublishRegions(Addr(agg),0,Addr(vec),j.nearest[18]);
    Check(sm::counts[sm::Regions]==uses+1 && !memcmp(agg,after,sizeof after) && !memcmp(out,expected,sizeof out),
          "region order, counts, centroids and front member match 53E500");
    for(U i=0;i<64;++i) cells[i*2+1]=0xFFFE;
    Check(!sm::SummarizeRegions(j,Addr(m.tickObj2)),"polygon neighborhoods stay on owner");
    global[1]=global[3]=global[4]=0;
}
void Summaries(ntw_pool& pool, U n, bool changed) {
    Fixture f;
    f.Init(n, false);
    auto& m = f.m;
    U army[0x1B0/4]{}, manager[0x2B48/4]{}, unit = Addr(m.unit);
    army[0xF0/4] = 1; army[0xF4/4] = Addr(&unit);
    Put<U>(m.unit, 0x14, Addr(m.tickObj));
    Put<U>(m.unit, 0xAA0, 1);
    Put<U>(m.unit, 0x2CC, n); Put<U>(m.unit, 0x2D0, Addr(m.menArray));
    Put<U>(m.tickObj2, 0xB0, Addr(manager));
    for (U k = 0; k < 4; ++k) Put<float>(m.tickObj2, 0x84+4*k, k < 2 ? -10000.0f : 10000.0f);
    auto* agg = m.formation + 0x62C;
    Put<U>(agg, 0, Addr(m.tickObj)); Put<U>(agg, 4, Addr(m.formation+12));
    Put<U>(agg, 0x8C, 7); Put<U>(agg, 0x90, 4);
    for (U k = 0; k < n; ++k) {
        Put<U>(m.men[k], 0x370, 0xA0000000u + k*311);
        Put<U>(m.men[k], 0x374, 7000-k);
        Put<float>(m.men[k], 0x58, 0.5f);
        Put<float>(m.men[k], 0x620, 1.25f);
        Put<U>(m.men[k], 0x10, k+1); Put<U>(m.men[k], 0x18, k*3);
        Put<uint8_t>(m.men[k], 0x1A8, static_cast<uint8_t>(k%4 == 0));
    }
    std::vector<sm::Record> records(n);
    std::vector<float> distances(n);
    auto* scratch = reinterpret_cast<U*>(NativeAddress(0x14A3ED8));
    scratch[1] = n; scratch[2] = 0; scratch[3] = Addr(records.data()); scratch[4] = 0x80000000;
    auto* dist = reinterpret_cast<U*>(NativeAddress(0x14A3EC4));
    dist[1] = n; dist[2] = 0; dist[3] = Addr(distances.data()); dist[4] = 0x80000000;
    manager[0x14/4] = 2;
    Put<U>(agg, 8, Get<U>(m.tickObj2, 0x58) ^ 1u);
    sm::Begin(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    Check(!sm::storage->formations[0].ready, "off-parity formation skips speculative geometry");
    Put<U>(agg, 8, Get<U>(m.tickObj2, 0x58));
    sm::Begin(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    qs::Begin(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    Check(sm::formCount == 1 && sm::unitCount == 1 && qs::count == 1, "real stage sample");
    U before[sm::Words], after[sm::Words];
    sm::Snapshot(before);
    if (changed) std::swap(reinterpret_cast<U*>(m.menArray)[0], reinterpret_cast<U*>(m.menArray)[n-1]);
    uint8_t saved[0x1000];
    std::memcpy(saved, m.unit, sizeof saved);
    reinterpret_cast<void (__fastcall*)(void*)>(NativeAddress(0x5857A0))(m.unit);
    Check(!std::memcmp(saved, m.unit, sizeof saved) && sm::Inside(unit) == !changed, "bounds bytes and roster admission");
    auto* end = reinterpret_cast<uint8_t*>(NativeAddress(0x57F1F9));
    const auto op = *end;
    *end = 0xC3;
    Fatigue(m.unit, NativeAddress(0x57F15E));
    const U a = Get<U>(m.unit, 0xC74), b = Get<U>(m.unit, 0xC70);
    std::memcpy(m.unit, saved, sizeof saved);
    if (!sm::Average(unit)) Fatigue(m.unit, NativeAddress(0x57F15E));
    *end = op;
    Put<U>(saved, 0xC74, a); Put<U>(saved, 0xC70, b);
    Check(!std::memcmp(saved, m.unit, sizeof saved), "native wrapped getter means and write footprint");
    uint8_t original[0x100], expected[0x100];
    std::memcpy(original, agg, sizeof original);
    navigations = 0;
    Aggregate(agg, NativeAddress(0x53C180));
    U selected[4]; memcpy(selected,corners,sizeof selected);
    std::memcpy(expected, agg, sizeof expected);
    const auto gathered = records;
    std::memcpy(agg, original, sizeof original);
    std::memset(records.data(), 0xDD, n * sizeof(sm::Record));
    Aggregate(agg, phases::Aggregate());
    Check(!memcmp(selected,corners,sizeof selected),"same four nearest soldiers at navigation handoff");
    Check(navigations == 2 && !scratch[2] && !dist[2] && !std::memcmp(expected, agg, sizeof expected),
          "aggregate geometry/history bytes and exactly one navigation/clear");
    Check(!std::memcmp(records.data(), gathered.data(), n * sizeof(sm::Record)), "native gather including stack padding");
    // A distance consumes the generated vector after assignment. Exercise an
    // unchanged order and a same-pointer permutation at the post-assignment gate.
    auto& job = qs::jobs[0];
    Check(job.vector == UINT32_MAX, "worker distance ready");
    qs::command = job.command;
    for (U k = 0; k < n; ++k) std::memcpy(m.slotRecs+36*k+4, &job.slots[k].x, 12);
    for (U limit : {0u, 0x47000000u}) {
        job.vector = Addr(m.slotVec);
        const auto stock = reinterpret_cast<decltype(&qs::Distance)>(NativeAddress(0x557C80));
        const U value = stock(m.formation, nullptr, job.vector, limit);
        const U stamp = Get<U>(m.formation, 0x2784);
        Put<U>(m.formation, 0x2784, 12345);
        Check(qs::Distance(m.formation, nullptr, job.vector, limit) == value && Get<U>(m.formation, 0x2784) == stamp,
              "native R2 distance result and tick stamp");
    }
    sm::Snapshot(after);
    for (U k = 0; k <= sm::Distance; k += 2)
        Check(after[k+changed] == before[k+changed] + (k == sm::Distance ? 2 : 1) && after[k+!changed] == before[k+!changed],
              "every precompute hits only the unchanged ordered roster");
    qs::End(); sm::End();
}
std::vector<U> swaps;
void Observe(U worst, U other) { swaps.push_back((worst << 16) | other); }
void Seeded(U workers, U shape, bool targets, ntw_solver::Workspace& ws, ntw_solver::Env env,
            const std::vector<ntw_solver::Entry12>& rows, const std::vector<ntw_solver::Entry12>& stock,
            U iterations, uint64_t exactUs) {
    namespace ns=ntw_solver;
    const U n=U(rows.size());
    const float ctx[]={0,FLT_MAX};
    auto actual=rows;
    env.spatialSeed=true;
    env.jointSeed=true;
    env.steep=true;
    env.searchGroups=&qs::RowDispatch::Search;
    env.rowContext=&qs::solverRows;
    env.observeSwap=nullptr;
    ns::Counters c{};
    U eax=0;
    uint64_t best=UINT64_MAX;
    for (U i=0;i<3;++i) {
        actual=rows;
        const auto start=phases::Clock();
        const auto outcome=targets ?
            ns::SolveTargets(ns::kIndexed,ws,env,ctx,actual.data(),actual.data()+n,&eax,&c) :
            ns::SolveWith(ns::kIndexed,false,ws,env,ctx,actual.data(),actual.data()+n,0,FLT_MAX,&eax,&c);
        best=(std::min)(best,phases::Clock()-start);
        Check(outcome==ns::kSolved && (eax&255)==1,"seeded search reaches terminal iteration");
        const bool complete=std::all_of(rows.begin(),rows.end(),[](const auto& e){return e.slot!=0;});
        Check(c.grouped==(n>=384 && complete),"only dense assignments evaluate disjoint worker exchange groups");
    }
    if (!targets && n<=ns::kMaxM) {
        auto direct=env;
        direct.rows=nullptr;
        direct.searchGroups=env.searchGroups ? &kntwr_army_settled::Groups : nullptr;
        uint64_t timings[2]={UINT64_MAX,UINT64_MAX};
        std::vector<U> reference;
        for (U pass:{0u,1u}) {
            auto copy=rows;
            direct.compactPairs=pass!=0;
            ns::Counters sample{};
            for (U rep=0;rep<4;++rep) {
                copy=rows;
                direct.observeSwap=rep ? nullptr : &Observe;
                swaps.clear();
                const auto start=phases::Clock();
                const auto outcome=ns::SolveWith(ns::kIndexed,false,ws,direct,ctx,copy.data(),copy.data()+n,0,FLT_MAX,&eax,&sample);
                if (rep) timings[pass]=(std::min)(timings[pass],phases::Clock()-start);
                else if (!pass) reference=swaps;
                else Check(reference==swaps,"compact formation retains each exchange in order");
                Check(outcome==ns::kSolved && sample.compactPairs==bool(pass) && sample.iterations==c.iterations &&
                      !memcmp(actual.data(),copy.data(),n*sizeof(copy[0])),"compact dense scan matches original order, costs and iterations");
            }
        }
        printf("compact workers=%u n=%u shape=%u iter=%u dense_us=%llu compact_us=%llu\n",
            workers,n,shape,c.iterations,sm::Micros(timings[0]),sm::Micros(timings[1]));
    }
    if (c.grouped) {
        auto prior=rows;
        uint64_t serial=UINT64_MAX;
        ns::Counters before{};
        env.searchGroups=nullptr;
        for (U i=0;i<3;++i) {
            prior=rows;
            const auto start=phases::Clock();
            const auto outcome=targets ?
                ns::SolveTargets(ns::kIndexed,ws,env,ctx,prior.data(),prior.data()+n,&eax,&before) :
                ns::SolveWith(ns::kIndexed,false,ws,env,ctx,prior.data(),prior.data()+n,0,FLT_MAX,&eax,&before);
            serial=(std::min)(serial,phases::Clock()-start);
            Check(outcome==ns::kSolved && (eax&255)==1,"ungrouped opt-out completes");
        }
        printf("groups workers=%u target=%u n=%u shape=%u iter=%u/%u us=%llu/%llu\n",workers,U(targets),n,shape,
            before.iterations,c.iterations,sm::Micros(serial),sm::Micros(best));
    }
    auto score=[](const auto& a) {
        double total=0;
        float worst=0;
        for (const auto& e:a) if (e.man && e.slot) { total+=e.cost; worst=(std::max)(worst,e.cost); }
        return std::make_pair(worst,total);
    };
    const auto old=score(stock), now=score(actual);
    printf("seed workers=%u target=%u n=%u shape=%u used=%u iter=%u/%u us=%llu/%llu worst=%.9g/%.9g sum=%.12g/%.12g\n",
           workers,U(targets),n,shape,U(c.seeded),iterations,c.iterations,exactUs,sm::Micros(best),
           old.first,now.first,old.second,now.second);
    Check(now.first<=old.first && now.second<=old.second,"no worse than native worst or total cost");
    if (!targets && shape==1) {
        auto prior=rows;
        auto baseline=env;
        baseline.jointSeed=false;
        baseline.searchGroups=&qs::RowDispatch::Search;
        ns::Counters before{};
        const auto begin=phases::Clock();
        const auto outcome=ns::SolveWith(ns::kIndexed,false,ws,baseline,ctx,prior.data(),prior.data()+n,0,FLT_MAX,&eax,&before);
        const auto elapsed=sm::Micros(phases::Clock()-begin);
        Check(outcome==ns::kSolved && before.seedResult==ns::SeedIdentity &&
              c.seedResult==ns::SeedRecovered && c.iterations*2<before.iterations,
              "joint rank projection escapes the original identity seed");
        printf("joint workers=%u n=%u iter=%u/%u us=%llu/%llu\n",workers,n,before.iterations,c.iterations,elapsed,sm::Micros(best));
    }
    if (!targets && (n==shape || n==787))
        Check(c.seeded && c.iterations*2<=iterations,"at least halve displaced-line search");
    std::vector<U> normalized;
    std::vector<bool> seen(n);
    for (U i=0;i<n;++i) {
        Check(actual[i].slot==stock[i].slot,"target slots never change");
        U k=0;
        while(k<n && (seen[k] || rows[k].man!=actual[i].man)) ++k;
        Check(k<n,"every shooter and padding row preserved");
        if(k<n) seen[k]=true;
        normalized.push_back(k);
        normalized.push_back(sm::D(Addr(&actual[i].cost)));
    }
    normalized.push_back(c.iterations);
    static std::vector<std::vector<U>> expected;
    static size_t index;
    if(workers==1) expected.push_back(normalized);
    else Check(index<expected.size() && expected[index++]==normalized,"worker count independent assignment and cost");
}
void Search(U workers, U n, U width=40) {
    namespace ns = ntw_solver;
    using Entry = ns::Entry12;
    const auto native = reinterpret_cast<U (__fastcall*)(const float*, void*, Entry*, Entry*, U, float)>(NativeAddress(0x502770));
    auto c = HandCase("turn", std::vector<uint8_t>(n, kNormal), 0, 1, -1, 1);
    for (U i = 0; i < n; ++i) {
        c.x[i] = static_cast<float>(i%width);
        c.z[i] = static_cast<float>(i/width);
        c.sx[i] = static_cast<float>((n-i-1)%width + (width==n ? n : 0));
        c.sz[i] = static_cast<float>((n-i-1)/width);
        // A steep diagonal rank splits on Z, but the two ranks have
        // positive dot product. Spatial matching proposes the starting
        // order; improving it requires the unrestricted exchange search.
        if (width==1) {
            c.x[i]=8.f*i; c.z[i]=-float(i);
            c.sx[i]=16.f*n-4.f*i; c.sz[i]=8.f*n-7.f*i;
        }
        if (width==79) {
            const float x=c.x[i],z=c.z[i];
            c.sx[i]=18.f+.5f*x-.8660254f*z;
            c.sz[i]=22.f+.8660254f*x+.5f*z;
        }
        if (width==393 && n==787) {
            // 392 reversed plus a final insertion with 301 inversions.
            // The second rank stays at its own slots throughout.
            c.x[i]=static_cast<float>(i); c.z[i]=c.sz[i]=i<393 ? 0.f : 2000.f;
            c.sx[i]=static_cast<float>(i>=393 ? i : 393+(i==392 ? 91 : 392-i-(i>=301)));
        }
    }
    Mock m;
    Build(c, m);
    auto* workspace = ns::CreateWorkspace();
    Check(workspace != nullptr, "solver workspace");
    std::vector<Entry> rows(n);
    std::vector<U> list(n);
    for (U i = 0; i < n; ++i) rows[i] = {Addr(m.men[i]),Addr(m.slotRecs+36*i),0};
    ResetList();
    auto* p = reinterpret_cast<U*>(NativeAddress(0x14A40A4));
    p[0] = n; p[2] = Addr(list.data());
    ns::Env env{};
    env.angleTable = reinterpret_cast<float*>(NativeAddress(0x176CFF8));
    env.pose = reinterpret_cast<decltype(env.pose)>(NativeAddress(0x80E9D0));
    env.one = 1; env.pairWeight = 0.5f;
    const float ctx[] = {0, FLT_MAX};
    for (U limit : {0u, 1u}) {
        const float threshold = limit ? 16.0f : FLT_MAX;
        auto reference = rows;
        const auto begin = phases::Clock();
        const U expected = native(ctx, nullptr, reference.data(), reference.data()+n, limit, threshold);
        const auto stockUs = sm::Micros(phases::Clock()-begin);
        std::vector<U> sequence;
        U iterations = 0;
        for (auto policy : {ns::kSimd,ns::kPruned,ns::kIndexed}) {
            auto actual = rows;
            ns::Counters cost{};
            U eax = 0;
            swaps.clear();
            env.observeSwap = &Observe;
            env.rows = policy==ns::kIndexed ? &qs::RowDispatch::Run : nullptr;
            env.rowContext = &qs::solverRows;
            const auto outcome = ns::SolveWith(policy, false, *workspace, env, ctx, actual.data(), actual.data()+n,
                                               limit, threshold, &eax, &cost);
            if (n > ns::kMaxM) {
                Check(outcome == ns::kFallback && cost.fallback == ns::kReasonTooLarge &&
                      !memcmp(rows.data(), actual.data(), n*sizeof(Entry)), "over-cap refuses without mutation");
                eax = native(ctx, nullptr, actual.data(), actual.data()+n, limit, threshold);
            } else Check(outcome == ns::kSolved, "accepted solve");
            Check(expected == eax && !memcmp(reference.data(), actual.data(), n*sizeof(Entry)), "stock entries and EAX");
            Check(swaps.size() == cost.swaps, "observed every swap");
            if (policy == ns::kSimd) { iterations = cost.iterations; sequence = swaps; }
            else Check(sequence == swaps && iterations == cost.iterations, "same ordered swaps and iteration count");
            uint64_t best = UINT64_MAX;
            env.observeSwap = nullptr;
            if (n <= ns::kMaxM) for (U rep = 0; rep < 3; ++rep) {
                actual = rows;
                const auto start = phases::Clock();
                ns::SolveWith(policy, false, *workspace, env, ctx, actual.data(), actual.data()+n, limit, threshold, &eax, &cost);
                best = (std::min)(best, phases::Clock()-start);
            }
            printf("workers=%u n=%u width=%u limit=%u policy=%u native_us=%llu solve_us=%llu iterations=%u swaps=%u\n",
                workers,n,width,limit,static_cast<U>(policy),stockUs,n>ns::kMaxM ? stockUs : sm::Micros(best),iterations,cost.swaps);
            if (!limit && n<=ns::kMaxM && policy==ns::kIndexed)
                Seeded(workers,width,false,*workspace,env,rows,reference,iterations,sm::Micros(best));
        }
        if (limit && n <= ns::kMaxM && width!=n && width!=393) {
            std::vector<ns::StepRow> step(n);
            std::vector<float> xz(2*n);
            for (U i=0; i<n; ++i) {
                step[i] = {rows[i].man,c.x[i],c.z[i],c.ang[i],0};
                xz[2*i] = c.sx[i];
                xz[2*i+1] = c.sz[i];
            }
            const auto swap = ns::LimitedStep(step.data(),xz.data(),n,env.angleTable,threshold);
            if (width==1 || width==79)
                Check(iterations==1 && sequence.empty() && swap.a==swap.b,"distant rank has no eligible limited swap");
            else
                Check(iterations==1 && sequence.size()==1 && sequence.front()==((swap.a<<16)|swap.b),
                      "projected single step chooses the same pair on tied rows");
            std::swap(step[swap.a].man,step[swap.b].man);
            for (U i=0; i<n; ++i)
                Check(reference[i].man==step[i].man && !memcmp(&reference[i].cost,&step[i].cost,4),
                      "projected man and cost equal stock");
        }
    }
    ns::DestroyWorkspace(workspace);
    ResetList();
}
// Both target routes use the 502C50 list, independently of 502770. Include
// arc penalties, identical positions, null padding, and repeated targets.
void Targets(U workers, U n) {
    namespace ns = ntw_solver;
    using Entry = ns::Entry12;
    using Solve = U (__fastcall*)(const float*,void*,Entry*,Entry*,U,float);
    const auto native = reinterpret_cast<Solve>(NativeAddress(0x502C50));
    // 502C50 is serial and touches no worker state. Reuse its result
    // (and the pointed-to soldiers) for both worker-count comparisons.
    struct Twin {
        Mock fixture;
        std::vector<Entry> result[3];
        U eax[3]{};
        uint64_t us[3]{};
    };
    static std::map<U,Twin> twins;
    auto& twin=twins[n];
    auto& m=twin.fixture;
    if (!m.n) Build(HandCase("targets",std::vector<uint8_t>(n,kNormal),0,1,-1,1),m);
    auto* w = ns::CreateTargetWorkspace();
    Check(w != nullptr,"target workspace");
    ns::Env env{};
    env.angleTable = reinterpret_cast<float*>(NativeAddress(0x176CFF8));
    env.pose = reinterpret_cast<decltype(env.pose)>(NativeAddress(0x80E9D0));
    env.one = 1; env.pairWeight = 0.5f;
    env.listGlobal = reinterpret_cast<U*>(NativeAddress(0x14A4134));
    env.listGuard = reinterpret_cast<int32_t*>(NativeAddress(0x14A4140));
    env.alloc = reinterpret_cast<decltype(env.alloc)>(NativeAddress(0x444B40));
    env.release = reinterpret_cast<decltype(env.release)>(NativeAddress(0xFF7EF0));
    std::vector<U> list(n);
    env.listGlobal[0]=n; env.listGlobal[1]=0; env.listGlobal[2]=Addr(list.data());
    *const_cast<int32_t*>(env.listGuard)=INT_MIN;
    const float ctx[]={0,FLT_MAX};
    std::vector<Entry> rows(n);
    U empty=0;
    const U expectedEmpty=native(ctx,nullptr,nullptr,nullptr,0,FLT_MAX);
    Check(ns::SolveTargets(ns::kIndexed,*w,env,ctx,nullptr,nullptr,&empty,nullptr)==ns::kSolved &&
          empty==expectedEmpty && !env.listGlobal[1],"empty target list preserves completion and list state");
    uint8_t weapon[0x68]{};
    Put<U>(m.unit,0xE30,Addr(weapon));
    Put<float>(weapon,0x64,0.4f);
    for (U i=0; i<n; ++i) {
        auto* p=m.men[i];
        Put<U>(p,0x388,Addr(p));
        Put<U>(p,0x1F0,Addr(m.unit));
        Put<float>(p,0x668,i%2 ? 1.f : 0.f);
        Put<float>(p,0x66C,i%2 ? 0.f : 1.f);
        Put<float>(p,0x48,static_cast<float>(i%40)*1.37f);
        Put<float>(p,0x50,static_cast<float>(i/40)*2.13f);
    }
    for (U variant : {0u,1u,2u}) {
        if (variant==2 && n<=ns::kMaxM) continue;
        if (n>1000 && variant==1) continue;
        Put<U>(m.unit,0xDC0,variant ? 14u : 0u);
        for (U i=0; i<n; ++i)
            rows[i]={i>=(variant==2 ? 790u : variant ? n-11 : n) ? 0 : Addr(m.men[i]),Addr(m.men[(n-1-i)%(variant ? n : n-5)]),-1};
        if (variant==1) rows[3].slot=0;
        auto& reference=twin.result[variant];
        if (reference.empty()) {
            reference=rows;
            const auto t=phases::Clock();
            twin.eax[variant]=native(ctx,nullptr,reference.data(),reference.data()+n,0,FLT_MAX);
            twin.us[variant]=sm::Micros(phases::Clock()-t);
        }
        const U expected=twin.eax[variant];
        const auto stock=twin.us[variant];
        std::vector<U> sequence;
        U iterations=0;
        for (auto policy : {ns::kPruned,ns::kIndexed}) {
            auto actual=rows;
            U eax=0;
            ns::Counters cost{};
            swaps.clear();
            env.observeSwap=&Observe;
            env.rows = policy==ns::kIndexed ? &qs::RowDispatch::Run : nullptr;
            env.rowContext = &qs::solverRows;
            const auto out=ns::SolveTargets(policy,*w,env,ctx,actual.data(),actual.data()+n,&eax,&cost);
            if (n>ns::kMaxTargets) {
                Check(out==ns::kFallback && cost.fallback==ns::kReasonTooLarge &&
                      !memcmp(actual.data(),rows.data(),n*sizeof(Entry)),"oversized targets refuse cleanly");
                eax=native(ctx,nullptr,actual.data(),actual.data()+n,0,FLT_MAX);
            } else Check(out==ns::kSolved,"ranged assignment admitted");
            Check(eax==expected && !memcmp(reference.data(),actual.data(),n*sizeof(Entry)) && !env.listGlobal[1],
                  "mapped 502C50 target rows, costs, EAX and list count");
            if (policy==ns::kPruned) { sequence=swaps; iterations=cost.iterations; }
            else Check(sequence==swaps && iterations==cost.iterations && cost.swaps==swaps.size(),"target ordered swaps");
            env.observeSwap=nullptr;
            uint64_t best=UINT64_MAX;
            if (n<=ns::kMaxTargets) for (U rep=0; rep<3; ++rep) {
                actual=rows;
                const auto start=phases::Clock();
                ns::SolveTargets(policy,*w,env,ctx,actual.data(),actual.data()+n,&eax,&cost);
                best=(std::min)(best, phases::Clock()-start);
            }
            printf("targets workers=%u n=%u variant=%u policy=%u native_us=%llu solve_us=%llu iterations=%u swaps=%u\n",
                   workers,n,variant,U(policy),stock,n>ns::kMaxTargets ? stock : sm::Micros(best),iterations,cost.swaps);
            if (n<=ns::kMaxTargets && policy==ns::kIndexed)
                Seeded(workers,variant,true,*w,env,rows,reference,iterations,sm::Micros(best));
        }
    }
    env.listGlobal[0]=env.listGlobal[2]=0;
    ns::DestroyWorkspace(w);
    if (workers==3) twins.erase(n);
}
// Enter the mapped and relocated order loops after slot generation. Mirror the
// 584E10 frame, including its saved registers, slot vector and current cursor.
__declspec(naked) void __fastcall Issue(U loop, U command, U force) {
    __asm {
        sub esp,0xec
        push esi
        push edi
        mov edi,edx
        mov eax,[edi+4]
        mov eax,[eax+0x18]
        mov [esp+0x8c],eax
        mov eax,[edi+0x34]
        mov [esp+0xd0],eax
        mov eax,[edi+0x38]
        mov [esp+0xd4],eax
        mov eax,[edi+0x80]
        mov [esp+0x48],eax
        mov dword ptr [esp+0xe0],0x3f800000
        mov dword ptr [esp+0x5c],0
        mov dword ptr [esp+0x60],0x40000000
        mov dword ptr [esp+0x70],42
        jmp ecx
    }
}
// The second getter returns with ECX still pointing at the formation. Check both
// governor exits, including the registers saved around the new class/role test.
void SpeedAbi(U f,U owner,float expected) {
    const U getter=NativeAddress(0x5650E0);
    U before,after,a,c,d,savedEsi;
    uint16_t swBefore,swAfter;
    float speed;
    __asm {
        mov before,esp
        fnstsw swBefore
        mov esi,0x0BADBEE5
        mov ecx,f
        mov edx,0x0DEDEDED
        push 0
        push 1
        call getter
        fstp speed
        fnstsw swAfter
        mov a,eax
        mov c,ecx
        mov d,edx
        mov savedEsi,esi
        mov after,esp
        mov esp,before
    }
    Check(before==after && a==owner && c==f && d==0x0DEDEDED && savedEsi==0x0BADBEE5 &&
          !((swBefore^swAfter)&0x3800) && speed==expected,"width getter registers, stack and x87 result");
}
void WidthSpeeds() {
    Check(qs::Start(static_cast<U>(g_delta),false,0),"width getter mapping");
    Fixture fixture;
    fixture.Init(1,true);
    auto& m=fixture.m;
    const U f=fixture.formation,owner=Addr(m.unit);
    uint8_t army[0x218]{},ring[0x60]{},speed[0x30]{};
    Put<U>(m.men[0],0x1E8,Addr(speed));
    Put<float>(speed,0x1C,2.f); Put<float>(speed,0x20,4.f); Put<float>(speed,0x2C,8.f);
    Put<U>(m.unit,0x384,Addr(m.layout));
    Put<float>(m.formation,0x2780,1.5f);
    Put<float>(ring,0x5C,.75f);
    using Getter=float (__thiscall*)(U,U,U);
    const auto byMode=reinterpret_cast<Getter>(NativeAddress(0x565030));
    const auto byRun=reinterpret_cast<Getter>(NativeAddress(0x5650E0));
    auto exercise=[&](U category,U subtype,bool eligible) {
        Put<U>(m.side,0x1C,category); Put<U>(m.side,0x20,subtype);
        for (bool primary : {false,true}) {
            Put<U>(m.unit,0xADC,primary ? f : 0);
            for (float width : {0.f,20.f,160.f,249.99998f,250.f,250.00002f,251.f,300.f,350.f,375.f,
                                400.f,450.f,499.99997f,500.f,500.00003f,10000.f}) {
                const double factor=!eligible || width<=250 ? 1. : width>=500 ? .65 : 1.-.35*(width-250.)/250.;
                Put<float>(fixture.path,0x54,width);
                for (U mode : {0u,1u,2u,3u}) {
                    const float raw=mode==0 ? 2.f : mode==2 ? 8.f : 4.f;
                    const float expected=static_cast<float>(raw*(primary ? 1.125 : 1.)*factor);
                    // Predict before the new width and ring order scale have been published.
                    Put<float>(m.layout,0x24,0.f); Put<float>(m.unit,0xAF0,.25f);
                    const float predicted=qs::InitialSpeed(f,mode,Addr(ring),Addr(fixture.path+0x54));
                    Put<float>(m.layout,0x24,width); Put<float>(m.unit,0xAF0,.75f);
                    const float actual=byMode(f,mode,0);
                    // The native divisor and floor are floats; the ideal linear curve can differ by one ULP.
                    Check((actual==expected || (factor<1. && std::nextafter(expected,actual)==actual)) &&
                          predicted==actual && qs::InitialSpeed(f,mode,0,0)==actual,
                          "mode getter and ring/no-ring predictions match class, role, width and scale");
                    Check(byMode(f,mode,1)==raw,"raw mode bypasses both scales and width");
                    if (mode<2) {
                        const float run=byRun(f,mode,0);
                        Check(run==actual && byRun(f,mode,1)==raw,"walk/run getter and raw bypass");
                        if (primary && mode && width==375.f) SpeedAbi(f,owner,actual);
                    }
                }
            }
        }
    };
    // 767C80 dispatches every defined units.class through 0x16 (skirmishers).
    for (U id=0;id<=0x16;++id) exercise(2,id,id==0x0F || id==0x11 || id==0x12);
    for (U id : {0x17u,0x10Fu,0x10011u,0x80000012u,0xFFFFFFFFu}) exercise(2,id,false);
    Put<U>(m.unit,0x1EC,Addr(army));
    for (U id : {0x0Fu,0x11u,0x12u}) {
        for (U category : {0u,1u,3u,4u,0x102u}) exercise(category,id,false);
        Put<U>(army,0x214,owner); Put<U>(army,0x1B0,0x100);
        exercise(2,id,true); // only the low byte is the general flag
        Put<uint8_t>(army,0x1B0,2);
        exercise(2,id,false);
        Put<U>(army,0x214,Addr(m.men[0]));
        exercise(2,id,true);
    }
    // Non-dyadic input products expose an intermediate float store before the taper.
    Put<float>(speed,0x1C,3.7f); Put<float>(m.formation,0x2780,.91f);
    Put<float>(ring,0x5C,.73f); Put<float>(m.unit,0xAF0,.73f);
    for (float w : {250.00002f,297.1f,395.3f,499.99997f,500.00003f}) {
        Put<float>(m.layout,0x24,w);
        const float expected=byMode(f,0,0);
        Check(qs::InitialSpeed(f,0,Addr(ring),Addr(&w))==expected,"ring preserves x87 products until final store");
    }
    Put<float>(speed,0x1C,2.f); Put<float>(m.formation,0x2780,1.5f); Put<float>(ring,0x5C,.75f);
    Put<U>(m.unit,0x2C,0);
    exercise(2,0x12,false);
    qs::Stop();
    std::puts("width penalty: native getters, ABI and initial speed predictions passed");
}
void InitialOrders(ntw_pool& pool,U workers,U n,bool stale) {
    Fixture f;
    f.Init(n,true);
    auto& m=f.m;
    U army[0x1B0/4]{}, move[0x5C/4]{}, unit=Addr(m.unit), speed[12]{}, display[0x23A4/4]{};
    army[0xF0/4]=1; army[0xF4/4]=Addr(&unit);
    move[0]=NativeAddress(0x1323BB0); move[1]=unit; move[0x50/4]=Addr(f.path);
    Put<U>(m.unit,0xA40,Addr(move)); Put<U>(m.unit,0xA60,1);
    Put<U>(m.unit,0xADC,f.formation); Put<float>(m.unit,0xAF0,1);
    Put<float>(m.formation,0x2780,1);
    Put<U>(m.formation,0x460,0);
    Put<U>(m.tickObj2,0xB0,Addr(display));
    Put<U>(f.path,0x14,3); Put<U>(f.path,0x18,1); Put<U>(f.path,0x84,Addr(f.node));
    Put<U>(m.men[0],0x1E8,Addr(speed)); speed[7]=0x40000000;
    Put<float>(m.men[0],0x48,18.f);
    Put<U>(m.cmdObj,0x28,1);
    sm::issue=true;
    const U h=sm::issueWords[sm::SlotUsed], b=sm::issueWords[sm::SlotMiss];
    qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    Check(qs::count==1 && qs::jobs[0].initial && qs::jobs[0].ready==(n<=ntw_solver::kMaxM),"ready unit order projects first slots");
    move[0x54/4]=1;
    if (stale) Put<float>(m.layout,8,1.5f);
    std::vector<uint8_t> expected;
    for(U entry:{NativeAddress(0x584E10),Addr(phases::code+phases::ordersOffset)}) {
        g_genM=n; g_genBlock=nullptr; generated.clear();
        Put<U>(m.cmdObj,0x30,0); Put<U>(m.cmdObj,0x34,Addr(f.node)); Put<U>(m.cmdObj,0x38,0);
        reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x531A70))(m.cmdObj);
        const auto start=phases::Clock();
        reinterpret_cast<void (__thiscall*)(void*,U)>(entry)(m.cmdObj,0);
        const auto us=sm::Micros(phases::Clock()-start);
        Check(generated.size()==36*n,"native first slot vector released");
        if (expected.empty()) expected=generated;
        else Check(expected==generated,"first slot bytes including height and padding match stock");
        printf("first slots workers=%u n=%u stale=%u native=%u us=%llu\n",workers,n,U(stale),U(entry==NativeAddress(0x584E10)),us);
    }
    const bool use=!stale && n<=ntw_solver::kMaxM;
    Check(sm::issueWords[sm::SlotUsed]==h+use && sm::issueWords[sm::SlotMiss]==b+!use,
          "initial slot projection used only when owner inputs still match");
    qs::End(); sm::End(); sm::issue=false;
}
void Reissue(U workers,U n,bool directed=false) {
    Fixture f;
    f.Init(n,true);
    auto& m=f.m;
    U display[0x23a4/4]{}, model[0xb8/4]{};
    model[0xb0/4]=Addr(display);
    Put<U>(m.tickObj,8,Addr(model));
    Put<uint8_t>(m.cmdObj,0x3c,n==790 ? 0 : 1);
    Put<U>(m.cmdObj,0x30,0);
    std::vector<uint8_t> markers(n);
    const U straight=sm::ringWords[sm::StraightMen];
    if (directed) {
        Put<U>(m.cmdObj,0x20,1);
        Put<float>(m.cmdObj,0x40,80);
        Put<U>(m.cmdObj,0x78,Addr(markers.data()));
        Put<float>(f.node,0x94,1);
        for (U i=0;i<n;++i) Put<U>(m.men[i],0x1F4,i);
    }
    for(auto* p:m.men) {
        Put<U>(p,0x2cc,Addr(p));
        Put<U>(p,0x28,Addr(m.tickObj));
        Put<U>(p,0x2d4,NativeAddress(0x13493b8));
        Put<uint8_t>(p,0x35b,1);
    }
    std::vector<uint8_t> expected(n*0x90);
    const U before=sm::counts[sm::Requests];
    sm::settled=true;
    for(U loop : {NativeAddress(0x5850cd),Addr(phases::code+phases::ordersOffset+(0x5850cd-0x584e10))}) {
        uint64_t best=UINT64_MAX;
        for(U rep=0;rep<8;++rep) {
            auto* slots=static_cast<uint8_t*>(HostAlloc(36*n,nullptr));
            memset(slots,0,36*n);
            for(U i=0;i<n;++i) {
                slots[36*i]=1;
                Put<float>(slots,36*i+4,1.f*i);
                Put<float>(slots,36*i+12,2.f*i);
            }
            Put<U>(m.cmdObj,0x80,Addr(slots));
            model[0x5c/4]=31;
            const auto start=phases::Clock();
            Issue(loop,Addr(m.cmdObj),0);
            best=(std::min)(best,phases::Clock()-start);
            Check(model[0x5c/4]==31+n,"reissue global sequence advanced once per soldier");
            for(U i=0;i<n;++i) {
                const auto* p=m.men[i]+0x2cc;
                Check(Get<U>(p,12)==31+i && Get<float>(p,0x28)==float(i) && p[0x8f]==1,"ordered request and latch");
                if(loop==NativeAddress(0x5850cd)) memcpy(expected.data()+0x90*i,p,0x90);
                else Check(!memcmp(expected.data()+0x90*i,p,0x90),"relocated and native soldier request bytes");
            }
        }
        printf("reissue workers=%u men=%u stock=%u us=%llu\n",workers,n,U(loop==NativeAddress(0x5850cd)),sm::Micros(best));
    }
    Check(sm::counts[sm::Requests]==before+8*n,"per-loop request tally");
    if (directed) Check(sm::ringWords[sm::StraightMen]==straight+8*n,"nonterminal orders use the straight loop");
    sm::settled=false;
}
void Bids(U workers) {
    namespace b=phases::bids;
    Check(b::entry && b::resolve,"known planner and resolver pinned");
    if (!b::resolve) return;
    constexpr U count=72;
    U manager[0x98/4]{}, row[count][0x70/4]{}, units[count], offers[count][4]{};
    U tasks[4][0x78/4]{}, bids[count][4][0x44/4]{}, model[0x9c/4]{};
    model[2]=Addr(model);
    std::vector<U> unit(count*0xB64/4);
    tasks[0][0]=NativeAddress(0x1343FE4);
    tasks[1][0]=NativeAddress(0x13441B4);
    tasks[2][0]=NativeAddress(0x1344228);
    tasks[3][0]=NativeAddress(0x1344058); // missile scorer with zero priority
    manager[0x6C/4]=count;
    manager[0x70/4]=Addr(units);
    for (U i=0;i<count;++i) {
        units[i]=Addr(row[i]);
        row[i][0x10/4]=4;
        row[i][0x14/4]=Addr(offers[i]);
        auto* u=unit.data()+i*0xB64/4;
        u[0x14/4]=u[0x2C/4]=Addr(model);
        u[0xB34/4]=7; // native melee scorer: unavailable
        row[i][0x60/4]=Addr(u);
        for (U k=0;k<4;++k) {
            bids[i][k][0]=Addr(tasks[k]);
            bids[i][k][0x38/4]=0x3F800000;
            offers[i][k]=Addr(bids[i][k]);
        }
    }
    auto run=[&](b::ResolveFn fn) {
        manager[0x90/4]=count;
        for (auto& r:row) r[0x5C/4]=r[0x68/4]=0;
        for (auto& t:tasks) t[0x38/4]=t[0x48/4]=0;
        const auto start=phases::Clock();
        fn(Addr(manager));
        const auto us=sm::Micros(phases::Clock()-start);
        Check(!manager[0x90/4] && tasks[1][0x48/4]==count && !tasks[2][0x48/4],"each unit committed once");
        for (U i=0;i<count;++i)
            Check(row[i][0x5C/4]==offers[i][1] && row[i][0x68/4]==256,"native winner and assigned flag");
        return us;
    };
    const auto stock=run(reinterpret_cast<b::ResolveFn>(NativeAddress(0x7496E0)));
    const auto fast=run(reinterpret_cast<b::ResolveFn>(&b::Resolve));
    Check(b::hits && sm::tail[sm::ResolveCalls]==1 && sm::projection[sm::BidBatch]==1,
          "worker-scored offers consumed by ordered resolver");
    const U objective=Addr(tasks[0]), method=NativeAddress(0x7D0D10);
    b::Score(objective,method,offers[0][0],Addr(unit.data()));
    const U misses=b::misses;
    tasks[0][0x38/4]=0x3F800000;
    b::Score(objective,method,offers[0][0],Addr(unit.data()));
    Check(b::misses==misses+1,"pressure changed by another commit invalidates an entry score");
    printf("bids workers=%u rows=%u stock_us=%llu memo_us=%llu hits=%u misses=%u\n",workers,count,stock,fast,b::hits,b::misses);
}
void Limited(ntw_pool& pool, U n, bool changed, bool repeat = false, bool coldStage = false) {
    Fixture stock, live;
    stock.Init(n, false); live.Init(n, false);
    if (repeat) for (auto* f : {&stock, &live}) {
        Put<uint8_t>(f->m.cmdObj, 0x7C, 1);
        Put<U>(f->m.men[3], 0, NativeAddress(0x13477F8));
        Put<U>(f->m.men[n-7], 0, NativeAddress(0x13477F8));
    }
    U army[0x1B0/4]{}, unit = Addr(live.m.unit);
    army[0xF0/4] = 1; army[0xF4/4] = Addr(&unit);
    auto& guard=*reinterpret_cast<int32_t*>(NativeAddress(0x14A40B0));
    const auto completed=guard;
    if (coldStage) guard=-1;
    as::StageLists stage(true);
    guard=completed; // the static completed after stage admission, before the first job
    qs::limited = true;
    U moved=UINT32_MAX;
    qs::BeginBatch(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    if (n <= ntw_solver::kMaxM) {
        Check(qs::count == 1, "R2 projection");
        const auto& job = qs::jobs[0];
        // Leave the projection man untouched and force an improving swap
        // between two close, eligible rows instead of an all-far no-op.
        U pair = 0;
        for (U i=8; i+1<n-10; ++i) {
            const auto& a = job.slots[i];
            const auto& b = job.slots[i+1];
            const float dx = a.x-b.x, dz = a.z-b.z, d = dx*dx+dz*dz;
            if (d > 0 && d < 14) { pair=i; break; }
        }
        Check(pair != 0, "two close positions on the generated path");
        for (auto* f : {&stock, &live}) {
            for (U k = 0; k < n; ++k) if (k != job.selected) Put<float>(f->m.men[k], 0x48, 4000.0f);
            for (U k : {pair, pair+1}) {
                const auto& s = job.slots[k == pair ? pair+1 : pair];
                const U index = repeat ? k-1 : k; // only the second anchor originally follows the test pair
                Put<float>(f->m.men[index], 0x48, s.x);
                Put<float>(f->m.men[index], 0x50, s.z);
            }
        }
        qs::End();
        qs::BeginBatch(Addr(army), &ntw_pool_dispatch, Addr(&pool));
        Check(job.active && job.swap.a != job.swap.b, "predicted a real best-improvement swap");
        if (repeat) Check(job.prefix == 3, "anchored rows followed by the selected man");
        if (changed) for (auto* f : {&stock, &live}) Put<float>(f->m.men[n-3], 0x48, -1000);
        if (sm::stageRows) {
            // The projected role and pose are this stage's inputs. Test a
            // change which would undo the predicted swap on a live retry.
            moved=repeat ? pair-1 : pair;
            Put<float>(live.m.men[moved],0x48,-1000);
            auto& j=qs::jobs[0];
            const auto vector=j.vector;
            U slot[4]{}, original=j.original[0];
            ntw_solver::Entry12 out[ntw_solver::kMaxM]{};
            j.vector=Addr(slot);
            qs::command=j.command;
            j.original[0]=j.original[1];
            Check(!qs::CommitPacked(j.formation,Addr(slot),out,j.requested,n,false) && !j.vector && !out[0].man,
                  "ordered roster mismatch rejects projection before any publish");
            j.original[0]=original;
            j.vector=vector;
        }
    } else Check(qs::count == 1 && !qs::jobs[0].ready, "over-cap projection refused by worker");
    DumpResult a, b;
    stock.Run(NativeAddress(0x581AE0), a, true, moved);
    const U used = sm::counts[sm::Limited], missed = sm::counts[sm::LimitedFallback], distance = sm::counts[sm::Distance];
    const U packed=sm::counts[sm::Packed];
    qs::command = Addr(live.m.cmdObj);
    live.Run(Addr(phases::code + phases::r2Offset), b, true);
    const auto diff = Diff(a,b);
    Check(diff.empty(), diff.c_str());
    if (n <= ntw_solver::kMaxM) {
        const bool refused=changed || coldStage;
        Check(sm::counts[sm::Limited] == used + !refused && sm::counts[sm::LimitedFallback] == missed + refused,
              "worker solve requires a completed stage guard and validates every man");
        Check(sm::counts[sm::Distance] == distance+!changed, "post-swap distance requires current poses");
        Check(sm::counts[sm::Packed] == packed+!refused, "validated worker role partition publishes once");
    }
    qs::End();
    qs::limited = false;
}
// First R2 after 51A530: no selected man, two tagged officers in the rank.
void OfficerRows(ntw_pool& pool,U workers,U n,bool stale,bool tail) {
    Fixture stock,live;
    for (auto* f:{&stock,&live}) {
        f->Init(n,false);
        for (U k=0;k<9;++k) {
            Put<U>(f->m.men[k],0,NativeAddress(k<3 ? 0x134841C : 0x13477F8));
            if (k<3) Put<U>(f->m.men[k],0x66C,0x57460000+k);
        }
    }
    U army[0x1B0/4]{},unit=Addr(live.m.unit);
    army[0xF0/4]=1; army[0xF4/4]=Addr(&unit);
    qs::limited=true;
    sm::stageRows=true;
    SetUnitPredicate(tail);
    as::StageLists lists(true);
    DumpResult before,after;
    uint64_t elapsed[2]{};
    for (U pass:{0u,1u}) {
        const auto used=sm::compactWords[sm::OfficerUsed].load(),miss=sm::compactWords[sm::OfficerMiss].load();
        auto& f=pass ? live : stock;
        unit=Addr(f.m.unit);
        sm::compact=pass!=0;
        qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
        Check(qs::count==1 && qs::jobs[0].active && qs::jobs[0].tagged==bool(pass),
            "first unselected R2 with nine anchored members uses officer projection only when enabled");
        if (stale) Put<U>(f.m.men[2],0x66C,0x57460000);
        qs::command=Addr(f.m.cmdObj);
        const auto fallback=sm::projection[sm::RowOverlay].load();
        elapsed[pass]=f.Run(Addr(phases::code+phases::r2Offset),pass ? after : before,true);
        Check(pass ? sm::compactWords[sm::OfficerUsed]==used+!stale && sm::compactWords[sm::OfficerMiss]==miss+stale :
            sm::projection[sm::RowOverlay]==fallback+1,"previous overlay refusal, exact worker use and changed-tag fallback");
        qs::End(); sm::End();
    }
    const auto diff=Diff(before,after);
    Check(diff.empty(),diff.c_str());
    printf("officer workers=%u n=%u stale=%u tail=%u owner_us=%llu projected_us=%llu\n",
        workers,n,stale,tail,sm::Micros(elapsed[0]),sm::Micros(elapsed[1]));
    SetUnitPredicate(0);
    qs::limited=false;
}
// Compare the previous two work lists and the unit batch on the same mapped
// 581AE0s. Include the worker barrier, exclude building fixtures and snapshots.
void BatchCost(ntw_pool& pool, U workers, U n) {
    constexpr U units=12;
    Fixture live[units];
    U army[0x1B0/4]{}, roster[units]{};
    army[0xF0/4]=units;
    army[0xF4/4]=Addr(roster);
    std::vector<U> list(n);
    ResetList();
    auto* scratch=reinterpret_cast<U*>(NativeAddress(0x14A40A4));
    scratch[0]=n; scratch[2]=Addr(list.data());
    qs::limited=true;
    for (U i=0;i<units;++i) {
        auto& m=live[i].m;
        live[i].Init(n,false);
        roster[i]=Addr(m.unit);
        Put<U>(m.formation,0x51C,n);
        Put<U>(m.formation,0x524,Addr(std::calloc(n,12)));
        Put<U>(m.unit,0x2cc,n);
        Put<U>(m.unit,0x2d0,Addr(m.menArray));
        Put<U>(m.unit,0x14,Addr(m.tickObj));
    }
    g_genM=n;
    s_argCount=0;
    s_fn=Addr(phases::code+phases::r2Offset);
    uint64_t best=UINT64_MAX, owner=0;
    for (U rep=0;rep<12;++rep) {
        for (auto& f:live) {
            auto& m=f.m;
            Put<U>(m.cmdObj,0x30,0);
            Put<U>(m.cmdObj,0x38,0);
            Put<U>(m.cmdObj,0x7c,0);
            memcpy(m.menArray,m.men.data(),n*4);
        }
        const U used=sm::counts[sm::Limited];
        const auto begin=phases::Clock();
        if(sm::batch) qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
        else {
            qs::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
            sm::Begin(Addr(army),&ntw_pool_dispatch,Addr(&pool));
        }
        const auto barrier=phases::Clock();
        for(auto& f:live) {
            s_F=qs::command=Addr(f.m.cmdObj);
            ChainStub();
        }
        const auto end=phases::Clock();
        if(end-begin<best) { best=end-begin; owner=end-barrier; }
        Check(sm::counts[sm::Limited]==used+units,"each warm unit consumes one worker result");
        qs::End(); sm::End();
    }
    printf("batch workers=%u men=%u units=%u enabled=%u prepare_us=%llu owner_us=%llu total_us=%llu\n",
           workers,n,units,U(sm::batch),sm::Micros(best-owner),sm::Micros(owner),sm::Micros(best));
    ResetList();
    qs::limited=false;
}
// Use an actual 7F2D70 container, then execute the private 57AFC0 ->
// 555CA0 -> 5373F0 chain. Dispatch order must not affect output, and
// changes between the two passes must leave the original solve authoritative.
// A ready 1323BB0 with path+8C clear creates its destination in 582DD0,
// not in the forced-path branch at 51A8E3. Use the real 7F2680 constructor
// and 538000/652BB0 handoff, including the no-surface layout capability.
U __fastcall NoSurface(U,U,U,U,U,U,U) { return 0; }
void __stdcall PartialTeam(U pool,U body,U lanes,void* context) {
    ntw_pool_dispatch(pool,body,lanes-1,context);
    reinterpret_cast<sm::BodyFn>(body)(context,lanes-1);
}
// Supply a completed, straight navigation query at the map boundary.
// 51E3B0, 8020B0 and 7E66F0 still allocate and initialize the native path.
void __fastcall CompleteQuery(U,U,U path) {
    auto* p=reinterpret_cast<U*>(path);
    p[0x14/4]=3; p[0x18/4]=1;
}
U __fastcall PlainMap(U,U,U) { return 1; }
uint64_t assignmentDigest;
enum class March { Straight, Implicit, Crossing, Replace };
void Destinations(ntw_pool& pool,U workers,U n,bool partial,bool ring=false,bool distant=false,bool readyFar=false,
                  March kind=March::Straight) {
    const bool implicit=kind==March::Implicit, replace=kind==March::Replace;
    const bool approach=kind==March::Crossing || replace;
    const U followHits=sm::regenWords[sm::R2Published],forcedHits=sm::regenWords[sm::R2ForcedUsed];
    const U limitedHits=sm::counts[sm::Limited];
    const U implicitHits=sm::burstWords[sm::ImplicitUsed], crossingHits=sm::burstWords[sm::CrossingUsed];
    const U firstHits=sm::burstWords[sm::ApproachUsed];
    constexpr U count=5;
    Fixture live[count];
    U moves[count][0x5C/4]{}, units[count], army[0x1B0/4]{}, models[count][0x2364/4]{};
    U maps[count][0x710/4]{}, paths[count][0xDC/4]{}, id=NativeAddress(0x461180);
    U nodes[count][2][0xA4/4]{}, links[count][2]{};
    const U terminal=sm::farWords[sm::FarSlots],farHit=sm::farWords[sm::FarPublished];
    const U readyHit=sm::lazyWords[sm::LazyReadyPublished];
    U speed[12]{}; speed[7]=0x40000000;
    if (distant) {
        // Restore the real 810D80 query; only the map occupancy answer
        // is supplied. 8102F0, both 7FC790 constructors and 555EA0 run.
        memcpy(reinterpret_cast<void*>(NativeAddress(0x810D80)),"\x81\xEC\xB4\x01\x00\x00\x56\x8B\xB4\x24\xBC\x01",12);
        PatchJump(0x7F1D40,reinterpret_cast<const void*>(&PlainMap));
    }
    const U published=sm::ringWords[sm::RingPublished], replaced=sm::ringWords[sm::RingReplaced],
            reordered=sm::ringWords[sm::RingReordered], cancelled=sm::ringWords[sm::RingCancelled];
    U cellVtbl[9]{}, cell=Addr(cellVtbl);
    cellVtbl[8]=NativeAddress(0x461180);
    const auto before=[](sm::DestinationWord w){ return sm::destinationWords[w].load(); };
    const U hits=before(sm::DestPath), layouts=before(sm::DestLayout), late=before(sm::DestLate),
        changed=before(sm::DestChanged), rows=before(sm::DestRows);
    for (U k=0;k<count;++k) {
        auto& f=live[k]; f.Init(n,k%2!=0);
        auto& m=f.m;
        auto& move=moves[k];
        units[k]=Addr(m.unit);
        Put<U>(m.unit,0x2CC,n); Put<U>(m.unit,0xADC,f.formation);
        Put<U>(m.unit,0xA40,Addr(move)); Put<U>(m.unit,0xA60,k==4 ? 0 : 1);
        Put<U>(m.formation,0x460,0); Put<U>(m.formation,0x480,f.formation);
        Put<U>(m.tickObj2,0xB0,Addr(models[k])); models[k][5]=2;
        Put<U>(m.unit,0x10,Addr(&id));
        models[k][0x2358/4]=1; models[k][0x2360/4]=3; // no targeting budget left in 55EB30
        Put<U>(m.tickObj2,0xB4,Addr(maps[k]));
        maps[k][2]=Addr(f.world);
        m.layoutVtbl[1]=Addr(&NoSurface);
        for (U i:{3u,4u,5u}) m.layoutVtbl[i]=qs::D(NativeAddress(0x1333AA8)+4*i);
        move[0]=NativeAddress(0x1323BB0); move[1]=units[k]; move[2]=units[k]+0x940;
        move[5]=Addr(m.tickObj); move[6]=0x43000000; move[8]=0x42800000;
        if (k==1 && !distant) move[0x24/4]=Addr(&cell);
        move[0x40/4]=(k%2 ? 0x3000u : 0xA000u)<<16;
        move[0x44/4]=1; move[0x48/4]=0x42900000; move[0x50/4]=Addr(f.path);
        Put<U>(f.path,0x14,3); Put<U>(f.path,0x18,1); Put<U>(f.path,0x84,Addr(f.node));
        Put<float>(m.formation,0x6DC,128); Put<float>(m.formation,0x6E4,64);
        if (readyFar) {
            m.layoutVtbl[2]=NativeAddress(0x63A850);
            Put<U>(f.path,0x80,Addr(f.node));
            Put<U>(m.men[0],0x1E8,Addr(speed));
            Put<float>(f.node,0x8C,120); Put<float>(f.node,0x84,0);
            Put<float>(m.men[0],0x48,2);
            Put<float>(m.formation,0x2780,1);
            Put<float>(m.unit,0xAF0,1);
        }
        if (ring) {
            // No internal action exists yet. Only the 51D770 command is
            // present at the army snapshot; 58203A must still issue it.
            Put<U>(m.unit,0x14,Addr(m.tickObj));
            Put<U>(m.unit,0x390,units[k]); Put<U>(m.unit,0x394,units[k]+0x940);
            Put<U>(m.unit,0x930,k==4 ? 0 : 1); Put<U>(m.unit,0xA60,0);
            Put<U>(m.unit,0xA40,0); Put<U>(m.unit,0xA68,0x100);
            Put<U>(m.tickObj2,0x54,1); // preview disabled, keep the actual move
            U args[15]{};
            memcpy(args,move+6,20);
            args[10]=move[0x40/4]; args[11]=!implicit; args[12]=move[0x48/4]; args[13]=0x10001;
            args[14]=k==0 ? 0x3F400000u : 0x3F800000u; // 550A10 replaces the previous speed
            reinterpret_cast<U (__thiscall*)(U,U,U,U*)>(NativeAddress(0x51D770))(
                units[k]+0x398,units[k]+0x390,0,args);
            maps[k][0x138/4]=Addr(paths[k]);
            if (distant) {
                maps[k][0]=Addr(m.tickObj);
                maps[k][0x144/4]=Addr(links[k]);
                maps[k][0x150/4]=Addr(nodes[k][0]); nodes[k][0][0]=Addr(nodes[k][1]);
                Put<U>(m.tickObj2,0x9C,Addr(f.height));
                Put<float>(m.formation,0x6C8,512);
                Put<float>(m.formation,0x6D0,64);
                Put<float>(m.formation,0x660,approach ? -1.f : 1.f);
                Put<float>(m.formation,0x6DC,512);
                if (approach) {
                    m.layoutVtbl[2]=NativeAddress(0x63A850);
                    Put<U>(m.formation,4,Addr(m.tickObj));
                    Put<float>(m.formation,0x2780,1);
                    Put<float>(m.unit,0xAF0,1);
                    Put<U>(m.unit,0xBF4,n);
                    Put<U>(m.unit,0x27C,0);
                    if (replace) {
                        // 53804C/53805A retire the previous queued R2.
                        // Only the command with no cached target stays clean.
                        Put<U>(m.formation,0x460,1);
                        Put<uint8_t>(m.formation,0x470,1);
                        Put<uint8_t>(m.cmdObj,0x44,k!=1);
                        Put<U>(f.path,0x10,1);
                    }
                    for (auto* man:m.men) {
                        Put<U>(man,0x1E8,Addr(speed)); Put<U>(man,0x1F0,units[k]);
                        Put<U>(man,0x28,Addr(m.tickObj)); Put<U>(man,0x2CC,Addr(man));
                        Put<U>(man,0x2D4,NativeAddress(0x13493B8));
                        Put<uint8_t>(man,0x35B,1);
                        Put<float>(man,0x48,replace ? 500.f : 128.f); Put<float>(man,0x50,64);
                    }
                }
            }
        }
    }
    army[0xF0/4]=count; army[0xF4/4]=Addr(units);
    sm::Prepare(Addr(army)); sm::settled=true;
    sm::cost={}; sm::destinations=ring; sm::ringMoves=sm::farMoves=false;
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(!sm::cost.prepared,"legacy snapshot misses ring moves without an internal action and ready moves without path+8C");
    as::EndSettled();
    sm::destinations=sm::ringMoves=true;
    if (implicit || approach) {
        sm::farMoves=sm::issue=sm::lazyMoves=true;
        sm::bursts=false;
        as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
        Check(!sm::cost.prepared,"previous ring selector misses implicit headings and immediate terminal crossings");
        as::EndSettled();
        sm::bursts=true;
        if (replace) {
            sm::regeneration=false;
            as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
            Check(!sm::cost.prepared,"previous selector has no job for a replacement R2");
            as::EndSettled();
            sm::regeneration=qs::limited=true;
            // Capture 80: the army already has a projected R2 at the
            // address where 51A530 will construct its replacement.
            qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
            Check(qs::count==count && qs::jobs[0].command==Addr(live[0].m.cmdObj) &&
                  qs::jobs[0].ready==(n<=800),"old command has a live stage projection before replacement");
        }
    } else if (n<=800) {
        // 6642C0 rejects the destination. 51A8E3 is not forced either:
        // the command will only issue ordinary path requests this tick.
        const auto counter=ring ? sm::RingFar : sm::ReadyFar;
        const U skipped=sm::ringWords[counter];
        for (auto& f:live) Put<float>(f.m.formation,0x6DC,8192);
        as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
        Check(!sm::cost.prepared && sm::ringWords[counter]==skipped+4,
              "outside the native destination bound, no unused solve is dispatched");
        as::EndSettled();
        for (auto& f:live) Put<float>(f.m.formation,0x6DC,distant ? 512.f : 128.f);
    }
    if (distant && !implicit && !approach) {
        sm::farMoves=true;
        if (n<=800) {
            const U forward=sm::farWords[sm::FarForward];
            for (auto& f:live) Put<float>(f.m.formation,0x660,-1);
            as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
            Check(!sm::cost.prepared && sm::farWords[sm::FarForward]==forward+4,
                "an unforced approach never dispatches a lazy solve");
            as::EndSettled();
            for (auto& f:live) Put<float>(f.m.formation,0x660,1);
        }
    } else if (!distant && ring && n<=800) {
        as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
        Put<U>(live[0].m.unit,0x930,0); Put<U>(live[1].m.unit,0x934,1);
        as::EndSettled();
        Check(sm::ringWords[sm::RingCancelled]==cancelled+1 && sm::ringWords[sm::RingReordered]==reordered+1,
              "cancelled and rotated heads retire without publication");
        Put<U>(live[0].m.unit,0x930,1); Put<U>(live[1].m.unit,0x934,0);
        sm::cost={};
    }
    if (readyFar) {
        for (auto& f:live) Put<float>(f.m.formation,0x6DC,8192);
        sm::issue=sm::lazyMoves=true;
        qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    }
    as::PrepareSettled(partial ? &PartialTeam : &ntw_pool_dispatch,Addr(&pool));
    const bool eligible=n<=800;
    Check(sm::cost.prepared==(eligible ? count-1-U(replace) : 0),"only moves already issued may prepare destinations");
    g_cmdTickOwner=GetCurrentThreadId(); g_cmdEpochMask=kCmdRouted;
    static std::map<std::pair<U,U>,std::vector<U>> results;
    assignmentDigest=14695981039346656037ull;
    for (U k=0;k<count;++k) {
        auto& f=live[k]; auto& m=f.m;
        sm::insideUnit=true;
        if (ring) {
            Put<U>(m.unit,0x930,1);
            if (k==2) Put<U>(m.unit,0x39C,9999); // same address, different order serial
            reinterpret_cast<void (__thiscall*)(U)>(phases::ringEntry)(units[k]+0x388);
            Check(qs::UnitCommand(units[k])==units[k]+0x940 && Get<U>(m.unit,0x990)==Addr(paths[k]) &&
                  Get<U>(m.unit,0x3AC)==1,"550D20 issued the action and ticked the ring once");
        } else {
            if (k==2) ++moves[k][6];
            Put<U>(m.unit,0xA60,1);
        }
        auto* move=reinterpret_cast<U*>(qs::UnitCommand(units[k]));
        reinterpret_cast<void (__thiscall*)(U*)>(phases::moveEntry)(move);
        ++move[4]; // 582094
        Check(move[0x54/4]==1 && Get<U>(m.formation,0x488)==NativeAddress(0x1333D6C),
              "native move installed after 582ECC");
        const U container=Get<U>(m.formation,0x4CC);
        Check(container && container==Get<U>(m.unit,0x30C),"destination retained by move and formation");
        Put<U>(m.formation,0x4A8,NativeAddress(!distant && !readyFar && k==1 ? 0x1452408 : 0x1452404));
        if (k==3) {
            if (approach) Put<float>(m.unit,0xAF0,.5f); // same roster/poses, different live 585269 cursor
            else Put<float>(m.men[n-1],0x48,-333);
        }
        ResetList();
        std::vector<U> list(n), assigned(n);
        auto* scratch=reinterpret_cast<U*>(NativeAddress(0x14A40A4));
        scratch[0]=n; scratch[2]=Addr(list.data());
        if (approach) {
            Check(!paths[k][0x8C/4],"forward command reaches the lazy cache, not the forced branch");
            U spec[]={Addr(paths[k]),move[0x40/4]>>16,container,0,1};
            using Ctor=U (__thiscall*)(void*,U,U,U*);
            const auto ctor=Addr(phases::code+phases::enterOffset+0xB0);
            reinterpret_cast<Ctor>(ctor)(m.cmdObj,f.formation,f.formation+0x41C,spec);
            if (replace) {
                Check(!m.cmdObj[0x44] && !!m.formation[0x278C]==(k!=1) && !Get<U>(f.path,0x10),
                      "521F94 sets dirty only for the displaced cached command");
                Put<U>(m.formation,0x420,Addr(m.cmdObj));
                Put<U>(m.formation,0x460,1);
                Put<U>(m.formation,0x51C,n);
                Put<U>(m.formation,0x524,Addr(std::calloc(n,12)));
                if (k==1 && eligible) {
                    // An unrelated FSM can request slots outside StormRoute2Gate.
                    // This must not consume either the retired job or the new R2.
                    U actual[5]{}, expected[5]{};
                    const U misses=qs::counts[qs::Fallbacks];
                    Check(!qs::command,"FSM generation has no R2 scope");
                    phases::Generate(m.layout,nullptr,Addr(actual),container,0x42900000,n);
                    reinterpret_cast<phases::Generator>(m.layoutVtbl[9])(m.layout,nullptr,Addr(expected),container,0x42900000,n);
                    Check(qs::counts[qs::Fallbacks]==misses+1 && actual[2]==n && expected[2]==n && actual[4]==expected[4],
                          "non-R2 call generates the native slot vector once");
                    for (U i=0;i<n;++i) {
                        auto* a=reinterpret_cast<const uint8_t*>(actual[3]+36*i);
                        auto* b=reinterpret_cast<const uint8_t*>(expected[3]+36*i);
                        Check(*a==*b && !memcmp(a+4,b+4,22) && !memcmp(a+28,b+28,8),
                              "non-R2 generation matches native after command address reuse");
                    }
                    HostFree(reinterpret_cast<void*>(actual[3]));
                    HostFree(reinterpret_cast<void*>(expected[3]));
                }
                const U unprojected=sm::policyCounters[sm::R2Unprojected];
                const U dirty=sm::burstWords[sm::NativeR2];
                qs::command=Addr(m.cmdObj);
                reinterpret_cast<void (__thiscall*)(void*)>(phases::code+phases::r2Offset)(m.cmdObj);
                qs::command=0;
                if (eligible && k==4)
                    Check(sm::burstWords[sm::NativeR2]==dirty+1 &&
                          sm::policyCounters[sm::R2Unprojected]==unprojected+1,
                          "late forced R2 has no issued projection and is not a slot validation miss");
                const U* rebuilt=Get<U*>(m.formation,0x1C);
                for (U i=0;i<n;++i) assigned[i]=qs::D(rebuilt[i]+0x1F4);
                Check(!m.formation[0x278C] && m.cmdObj[0x7C],"new R2 ran exactly at the owner's callback");
            } else {
                Check(m.cmdObj[0x44],"real 51A530 and 584E10 crossed on the initial request");
                const auto* slots=Get<U*>(m.cmdObj,0x68);
                const U base=Get<U>(m.cmdObj,0x54);
                for (U i=0;i<n;++i) {
                    const U off=slots[i]-base;
                    Check(off<36*n && !(off%36),"first assignment uses one live slot per member");
                    assigned[off/36]=i;
                }
            }
            for (U off:{0x54u,0x68u,0x78u}) HostFree(Get<void*>(m.cmdObj,off));
        } else if (distant) {
            Check(paths[k][0x8C/4] && paths[k][0x84/4],"native 810D3F immediately forces a reverse march");
            Put<U>(m.cmdObj,0x18,Addr(paths[k]));
            Put<U>(m.cmdObj,0x20,container);
            memcpy(m.cmdObj+0x34,paths[k]+0x84/4,8);
            U slots[5]{}, reference[5]{};
            const U used=sm::farWords[sm::FarSlots];
            kntwr_army_settled::TerminalSlots(Addr(m.layout),Addr(m.cmdObj),Addr(slots),container,0x42900000,n);
            Check(sm::farWords[sm::FarSlots]==used+U(eligible && k!=2 && k!=4 && !implicit),
                  "recycled ring slot and late head cannot consume terminal work");
            reinterpret_cast<U (__thiscall*)(void*,U*,U,float,U)>(m.layoutVtbl[9])(
                m.layout,reference,container,72.f,n);
            Check(slots[2]==n && reference[2]==n && slots[4]==reference[4],"terminal vector shape matches native");
            for (U i=0;i<n;++i) {
                const auto* a=reinterpret_cast<const uint8_t*>(slots[3]+36*i);
                const auto* b=reinterpret_cast<const uint8_t*>(reference[3]+36*i);
                Check(*a==*b && !memcmp(a+4,b+4,22) && !memcmp(a+28,b+28,8),
                      "terminal slot pose, marks and surface match native");
            }
            HostFree(reinterpret_cast<void*>(reference[3]));
            HostFree(reinterpret_cast<void*>(slots[3]));
            reinterpret_cast<void (__thiscall*)(void*,U)>(NativeAddress(0x576B30))(m.cmdObj,1);
            const U* rebuilt=Get<U*>(m.formation,0x1C);
            for (U i=0;i<n;++i) assigned[i]=qs::D(rebuilt[i]+0x1F4);
        } else if (k==1 && !readyFar) {
            // 51A9D7: solve the destination container and rebuild the roster.
            reinterpret_cast<void (__thiscall*)(void*,U,float,U,U)>(NativeAddress(0x57AFC0))(
                m.cmdObj,container,72.f,1,UINT32_MAX);
            const U* rebuilt=Get<U*>(m.formation,0x1C);
            for (U i=0;i<n;++i) assigned[i]=qs::D(rebuilt[i]+0x1F4);
        } else {
            // 51A70D materializes the lazy assignment vector; 585269 then
            // fills the slot lookup indexed by each soldier's original ID.
            auto* vector=reinterpret_cast<U*>(m.cache+0x48);
            reinterpret_cast<U (__thiscall*)(void*,U*,U,float,U)>(m.layoutVtbl[9])(
                m.layout,vector,container,72.f,n);
            Check(vector[2]==n,"native destination slots generated");
            reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x57AC10))(m.cache);
            for (U i=0;i<n;++i) {
                const U offset=m.cacheMap[i+1]-vector[3];
                Check(offset<36*n && !(offset%36),"cache points into live slot vector");
                assigned[offset/36]=i;
            }
            HostFree(reinterpret_cast<void*>(vector[3]));
        }
        for (const U index:assigned) assignmentDigest=(assignmentDigest^index)*1099511628211ull;
        sm::insideUnit=false;
        auto& expected=results[{n,k+(replace ? 6*count : approach ? 5*count : implicit ? 4*count : readyFar ? 3*count : distant ? 2*count : ring ? count : 0)}];
        if (expected.empty()) expected=assigned;
        else Check(assigned==expected,"destination assignment independent of workers and inline claims");
        reinterpret_cast<void (__thiscall*)(U)>(NativeAddress(0x623BD0))(container);
        HostFree(reinterpret_cast<void*>(container));
        Check(sm::cost.published==(eligible ? (k && !replace ? 2u : 1u) : 0u),
              "validated destination only, late, modified and stale poses fall back in this call");
    }
    g_cmdTickOwner=0; g_cmdEpochMask=0;
    ResetList();
    if (approach) {
        if (replace) {
            Check(sm::regenWords[sm::R2Published]==followHits+2u*eligible &&
                  sm::regenWords[sm::R2ForcedUsed]==forcedHits+eligible &&
                  sm::counts[sm::Limited]==limitedHits+eligible,
                  "new R2 publishes forced and limited rows only with the original ring, speed and cursor");
            sm::regeneration=qs::limited=false;
        }
        Check(sm::burstWords[sm::ApproachUsed]==firstHits+2u*eligible &&
              sm::burstWords[sm::CrossingUsed]==crossingHits+2u*eligible*!replace,
              "two pristine crossings; live speed, late and replaced orders stay on owner");
        PatchJump(0x810D80,reinterpret_cast<const void*>(&CompleteQuery));
    } else if (distant) {
        if (implicit) Check(sm::burstWords[sm::ImplicitUsed]==implicitHits+2*eligible,
            "native 582ED4 path matches implicit-heading worker assignment");
        Check(sm::farWords[sm::FarPublished]==farHit+2u*eligible && sm::cost.farPublished==2u*eligible &&
              sm::cost.forcedRing==3u*eligible && sm::cost.forcedOther==2u*eligible &&
              sm::farWords[sm::FarSlots]>=terminal+2*eligible*!implicit,
              "forced ring and later issue attribution is independent of the solver route");
        PatchJump(0x810D80,reinterpret_cast<const void*>(&CompleteQuery));
    } else if (readyFar) {
        Check(sm::lazyWords[sm::LazyReadyPublished]==readyHit+2*eligible &&
              sm::cost.publishedByOrigin[1]==2u*eligible,"ready-far terminal action publishes through the native cache gate");
        sm::lazyMoves=sm::issue=false;
        qs::End();
    } else Check(before(sm::DestPath)==hits+eligible && before(sm::DestLayout)==layouts+eligible &&
          before(sm::DestLate)==late+(ring ? (eligible ? 2 : count) : 1) &&
          before(sm::DestChanged)==changed+(!ring && eligible) &&
          before(sm::DestRows)==rows+eligible,"destination reasons separate late issue, gate input and final validation");
    if (ring && !distant) Check(sm::ringWords[sm::RingPublished]==published+2*eligible &&
                    sm::ringWords[sm::RingReplaced]==replaced+eligible,"ring publications exclude replaced commands");
    if (implicit || approach) sm::issue=sm::lazyMoves=false;
    printf("destination workers=%u men=%u partial=%u ring=%u prepared=%u published=%u\n",
           workers,n,U(partial),U(ring),sm::cost.prepared,sm::cost.published);
    as::EndSettled(); qs::End(); sm::End(); sm::settled=false;
}
// Same installed assignment gates, pool, route and mutable static guard;
// only the owner thread (and the helper who claims each block) changes.
struct MigratingOwner {
    ntw_pool* pool;
    U workers,owner;
    March kind;
    static DWORD WINAPI Tick(void* p) {
        auto& run=*static_cast<MigratingOwner*>(p);
        const bool migrated=run.owner!=GetCurrentThreadId();
        as::StageLists lists(true);
        if(run.kind==March::Straight) Regeneration(run.workers);
        Destinations(*run.pool,run.workers,790,migrated,true,true,false,run.kind);
        const U origin=run.kind==March::Crossing ? 1u : run.kind==March::Replace ? 0u : 2u;
        const U limited=run.kind==March::Replace;
        Check(sm::cost.byOrigin[origin]==5-limited && sm::cost.publishedByOrigin[origin]==2-limited,
              "two validated publications and three native owner solves on either owner");
        return 0;
    }
};
void Migrate(ntw_pool& pool,U workers,March kind) {
    MigratingOwner run{&pool,workers,GetCurrentThreadId(),kind};
    MigratingOwner::Tick(&run);
    const auto reference=assignmentDigest;
    DWORD tid=0,exitCode=0;
    HANDLE thread=CreateThread(nullptr,0,&MigratingOwner::Tick,&run,0,&tid);
    Check(thread && tid!=run.owner && WaitForSingleObject(thread,10000)==WAIT_OBJECT_0 &&
          GetExitCodeThread(thread,&exitCode) && !exitCode,"tick migrated to a fresh owner");
    CloseHandle(thread);
    Check(assignmentDigest==reference,"all normalized movement assignments match after migration");
    MigratingOwner::Tick(&run);
    Check(assignmentDigest==reference,"assignments match on return to original owner");
    printf("migrated march=%u workers=%u assignment digest=%016llx\n",U(kind),workers,reference);
}
void LazyOrders(ntw_pool& pool,U workers,U n,bool stale) {
    Fixture f;
    f.Init(n,true);
    auto& m=f.m;
    U army[0x1B0/4]{}, unit=Addr(m.unit), speed[12]{}, display[0x23A4/4]{};
    army[0xF0/4]=1; army[0xF4/4]=Addr(&unit);
    display[5]=2; // 55AD60: use the direct movement request, not the preview renderer
    Put<U>(m.tickObj2,0xB0,Addr(display));
    Put<U>(m.unit,0xADC,f.formation);
    Put<U>(m.unit,0x27C,0);
    Put<float>(m.unit,0xAF0,1); Put<float>(m.formation,0x2780,1);
    Put<U>(m.cmdObj,0x20,Addr(m.slotVec));
    Put<float>(m.cmdObj,0x40,130);
    Put<U>(m.cmdObj,0x3C,1);
    Put<float>(m.cmdObj,0x2C,0);
    memcpy(m.cmdObj+0x48,m.cache+0x48,0x24);
    std::vector<uint8_t> done(n);
    Put<U>(m.cmdObj,0x78,Addr(done.data()));
    for(auto* man:m.men) {
        Put<U>(man,0x1E8,Addr(speed));
        Put<U>(man,0x1F0,unit);
        Put<U>(man,0x28,Addr(m.tickObj));
        Put<U>(man,0x2CC,Addr(man));
        Put<U>(man,0x2D4,NativeAddress(0x13493B8));
        Put<uint8_t>(man,0x35B,1);
    }
    speed[7]=0x40000000;
    sm::settled=qs::limited=true;
    sm::lazyMoves=false;
    sm::cost={};
    qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(!sm::cost.prepared,"first periodic cache assignment was missing from old snapshot");
    as::EndSettled(); qs::End(); sm::End();
    sm::lazyMoves=true;
    for (U tick:{10u,777u}) {
        Put<U>(m.tickObj2,0x58,tick);
        qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
        as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
        const bool eligible=n<=800 && tick==777;
        Check(sm::cost.prepared==U(eligible),"first lazy solve needs the strict one-second trigger");
        if (tick==777) {
            if (stale) Put<float>(m.men[n-1],0x48,-2000.f);
            ResetList();
            std::vector<U> list(n),assigned(n);
            auto* scratch=reinterpret_cast<U*>(NativeAddress(0x14A40A4));
            scratch[0]=n; scratch[2]=Addr(list.data());
            g_cmdTickOwner=GetCurrentThreadId(); g_cmdEpochMask=kCmdRouted;
            sm::insideUnit=true;
            reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x581AE0))(m.cmdObj);
            sm::insideUnit=false;
            g_cmdTickOwner=g_cmdEpochMask=0;
            Check(m.cmdObj[0x44] && sm::cost.byOrigin[1]==1 &&
                sm::cost.publishedByOrigin[1]==U(eligible && !stale),"585269 fills the cache once, rejecting stale worker poses");
            for(U i=0;i<n;++i) {
                const U offset=m.cacheMap[i+1]-Addr(m.slotRecs);
                Check(offset<36*n && !(offset%36) && done[i],"each native order references one live terminal slot");
                assigned[offset/36]=i;
            }
            std::fill(m.cacheMap.begin(),m.cacheMap.end(),0);
            reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x57AC10))(m.cmdObj);
            for (U i=0;i<n;++i) Check(m.cacheMap[assigned[i]+1]==Addr(m.slotRecs)+36*i,
                "lazy publish matches same-stage owner assignment");
            ResetList();
            printf("lazy workers=%u n=%u stale=%u published=%u\n",workers,n,U(stale),sm::cost.published);
        }
        as::EndSettled(); qs::End(); sm::End();
    }
    sm::settled=qs::limited=sm::lazyMoves=false;
}
void QueuedGeometry(ntw_pool& pool,U workers,U n) {
    Fixture cached,r2;
    cached.Init(n,true); r2.Init(n,false);
    auto& m=cached.m;
    cached.Forced();
    const U container=Get<U>(m.cmdObj,0x18);
    auto* vector=reinterpret_cast<U*>(m.cmdObj+0x38);
    Put<U>(m.cmdObj,0,NativeAddress(0x1325428));
    Put<U>(m.cmdObj,0x1C,NativeAddress(0x1450C84));
    Put<U>(m.cmdObj,0x24,Addr(m.layout)); Put<U>(m.cmdObj,0x28,container);
    Put<float>(m.cmdObj,0x2C,72); Put<uint8_t>(m.cmdObj,0x35,1);
    // A native command already owns its poses even when a fresh projection
    // would exceed the piece budget. The generator reads only the prefix
    // needed for this roster; every piece in the fixture is a real line.
    auto* header=reinterpret_cast<U*>(container);
    const U original=header[5];
    U children[qs::maxPieces+1];
    for (auto& child:children) child=qs::D(original);
    header[4]=_countof(children); header[5]=Addr(children);
    reinterpret_cast<U (__thiscall*)(void*,U*,U,float,U)>(m.layoutVtbl[9])(
        m.layout,vector,container,72.f,n);
    Check(vector[2]==n,"mapped preexisting 51B3A2 slot vector");
    // 65D150 writes the angle but leaves the following two bytes alone.
    for (U i=0;i<n;++i) *reinterpret_cast<uint16_t*>(vector[3]+36*i+0x1A)=0xDDDD;
    Put<uint8_t>(r2.m.formation,0x278C,1);
    Put<uint8_t>(r2.m.cmdObj,0x7C,1);
    U units[]={Addr(m.unit),Addr(r2.m.unit)},army[0x1B0/4]{};
    army[0xF0/4]=2; army[0xF4/4]=Addr(units);
    qs::BeginBatch(Addr(army),&ntw_pool_dispatch,Addr(&pool));
    sm::settled=true; sm::destinations=false; sm::cost={};
    const U failed=sm::stageWords[sm::BuildFailed];
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(!sm::cost.prepared && sm::stageWords[sm::BuildFailed]==failed+1,
          "legacy projection misses the cached vector and selected R2");
    as::EndSettled();
    sm::destinations=true;
    const U past=sm::ringWords[sm::CachePast],busy=sm::ringWords[sm::CacheBusy];
    Put<U>(m.cmdObj,0x1C,NativeAddress(0x1450C88));
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(sm::cost.prepared==1 && sm::ringWords[sm::CachePast]==past+1,"already assigned command is not prepared again");
    as::EndSettled(); sm::cost={};
    Put<U>(m.cmdObj,0x1C,NativeAddress(0x1450C84));
    Put<uint8_t>(m.men.back(),0x35B,1);
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(sm::cost.prepared==1 && sm::ringWords[sm::CacheBusy]==busy+1,"active order prevents entry into the cached assignment");
    as::EndSettled(); sm::cost={};
    Put<uint8_t>(m.men.back(),0x35B,0);
    as::PrepareSettled(&ntw_pool_dispatch,Addr(&pool));
    Check(sm::cost.prepared==2,"cached and selected R2 solves prepared");
    g_cmdTickOwner=GetCurrentThreadId(); g_cmdEpochMask=kCmdRouted;
    std::vector<U> list(n);
    ResetList();
    auto* scratch=reinterpret_cast<U*>(NativeAddress(0x14A40A4));
    scratch[0]=n; scratch[2]=Addr(list.data());
    sm::insideUnit=true;
    reinterpret_cast<void (__thiscall*)(void*,void*,U,float,U)>(NativeAddress(0x57B000))(
        m.cmdObj,m.layout,container,72.f,1);
    Check(sm::cost.published==1,"57B021 accepts native cached geometry");
    auto* cmd=r2.m.cmdObj;
    for (U va:{0x572B00u,0x531A70u}) reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(va))(cmd);
    const U chosen=Get<U>(cmd,0x30);
    reinterpret_cast<void (__thiscall*)(void*,U)>(NativeAddress(0x576B30))(cmd,1);
    Check(sm::cost.published==2 && qs::D(Get<U>(r2.m.formation,0x1C))==Addr(r2.m.men[chosen]),
          "576B7D keeps the selected R2 man out of the exchange search");
    printf("queued workers=%u n=%u prior_failed=1 published=%u\n",workers,n,sm::cost.published);
    sm::insideUnit=false; g_cmdTickOwner=0; g_cmdEpochMask=0;
    ResetList();
    header[4]=1; header[5]=original;
    HostFree(reinterpret_cast<void*>(vector[3]));
    reinterpret_cast<void (__thiscall*)(U)>(NativeAddress(0x623BD0))(container);
    HostFree(header);
    as::EndSettled(); qs::End(); sm::End(); sm::settled=false;
}
void Settled(ntw_pool& pool,U workers,U n,bool callerOnly,bool stale) {
    // Tick 3121 required 16 independent solves. The retained top solves
    // all included 7–9 anchored members, not an all-normal roster.
    const U count=n==790 ? 16 : 4;
    Fixture live[16];
    U roster[16],army[0x1B0/4]{},query[0x4C/4]{};
    U moves[16][0x5C/4]{},model[8]{},cell[16]{};
    auto anchors=[](Mock& m) {
        if (m.n!=790) return;
        for (U k=0;k<9;++k) {
            Put<U>(m.men[k],0,NativeAddress(k<3 ? 0x134841C : 0x13477F8));
            if (k<3) Put<U>(m.men[k],0x66C,0x57460000+k);
        }
    };
    const U used=sm::issueWords[sm::UnitPublished], surfaces=sm::issueWords[sm::SurfacePublished],
            completed=sm::issueWords[sm::PendingPublished];
    for (U i=0;i<count;++i) {
        auto& f=live[i];
        f.Init(n,i%2!=0);
        anchors(f.m);
        f.Forced();
        roster[i]=Addr(f.m.unit);
        if (i==0) continue;
        auto* p=f.m.formation;
        Put<U>(p,0x508,1);
        Put<U>(p,0x480,Addr(p));
        Put<U>(p,0x488,NativeAddress(0x1333D6C));
        Put<U>(p,0x490,Addr(p+0x480));
        Put<U>(p,0x4CC,Get<U>(f.m.cmdObj,0x18));
        Put<float>(p,0x4D0,72);
        if (i!=3) {
            Put<U>(f.path,0x14,3);
            Put<U>(f.path,0x18,1);
            Put<U>(f.path,0x84,Addr(f.node));
            Put<U>(f.path,0x8C,1);
            if (i==1 || i>=5) {
                auto& move=moves[i];
                // 582081 dispatches the ready unit command before 5820DE.
                // The formation has no FSM or command when the army starts.
                memset(p+0x488,0,0x88);
                Put<U>(p,0x460,0);
                move[0]=NativeAddress(0x1323BB0); move[1]=Addr(f.m.unit);
                move[2]=Addr(f.m.unit+0x940); move[0x50/4]=Addr(f.path);
                Put<U>(f.m.unit,0xA40,Addr(move));
                Put<U>(f.m.unit,0xA60,1);
                Put<U>(f.m.unit,0xADC,Addr(p));
            } else if (i==4) {
                Put<U>(p,0x4D8,Addr(f.path));
                Put<U>(p,0x4A8,NativeAddress(0x14523F8));
                Put<uint8_t>(p,0x509,1);
            } else {
                Put<U>(p,0x4B0,Addr(f.path));
                // The owner keeps the real surface lookup. No projected
                // solve needs to allocate or follow this first cell list.
                Put<U>(f.node,0x28,Addr(cell));
                Put<U>(f.node,0x50,1);
            }
        } else {
            query[2]=1;
            query[0x48/4]=Get<U>(f.m.cmdObj,0x18);
            Put<U>(p,0x4CC,0);
            Put<U>(p,0x4DC,Addr(query));
            Put<U>(p,0x4A8,NativeAddress(0x1452400));
            Put<uint8_t>(p,0x509,1);
        }
    }
    army[0xF0/4]=count; army[0xF4/4]=Addr(roster);
    sm::Prepare(Addr(army)); sm::settled=true;
    sm::cost={};
    const bool timed=kntwr_attribution::enabled;
    const U prepared=sm::stageWords[sm::Prepared], published=sm::stageWords[sm::Published];
    const auto start=phases::Clock();
    as::PrepareSettled(&ntw_pool_dispatch,callerOnly ? 0 : Addr(&pool));
    const auto barrier=phases::Clock();
    const U expected=n>800 ? 0 : count;
    Check(sm::stageWords[sm::Prepared]==prepared+expected && sm::cost.prepared==(timed ? expected : 0),
          "settled direct, queued and path layouts solved independently of attribution");
    if (!timed) Check(!sm::cost.dispatches && !sm::cost.solveBatch,"untimed dispatch has no team or batch timing");
    if (timed && expected) Check(sm::cost.dispatches==1 && (!callerOnly || sm::cost.teams[0]==(sm::SettledTeam<<6)),
                        "busy-pool equivalent recorded with zero helpers");
    uint64_t owner=0,reference=0;
    for (U i=0;i<count;++i) {
        Fixture stock;
        stock.Init(n,i%2!=0);
        anchors(stock.m);
        stock.Forced();
        auto& f=live[i];
        if (i==1 || i>=5) {
            auto& move=moves[i];
            // 582EEC..582F18: materialize the formation order using the
            // mapped 6217D0 arguments and 652BB0 replacement/constructor.
            U layout[11]{}, args[10]{};
            layout[3]=Get<U>(f.m.cmdObj,0x18);
            model[5]=2;
            Put<U>(f.m.tickObj2,0xB0,Addr(model));
            move[0x54/4]=1;
            reinterpret_cast<void (__thiscall*)(U*,U*,U,U,U)>(NativeAddress(0x6217D0))(args,layout,Addr(f.path),0,0);
            reinterpret_cast<void (__thiscall*)(void*,U*)>(NativeAddress(0x652BB0))(f.m.formation,args);
            ++move[4];
            Check(Get<U>(f.m.formation,0x488)==NativeAddress(0x1333D6C) && Get<U>(f.m.tickObj2,0x5C)==1,
                "unit order installs the movement FSM and reserves one native serial");
            Put<U>(stock.m.tickObj2,0x5C,1);
            Put<U>(f.m.formation,0x460,1);
            for (auto* a:{&stock,&f}) {
                Put<U>(a->m.unit,0xA40,Addr(move)); Put<U>(a->m.unit,0xA60,1);
                Put<U>(a->m.unit,0xADC,Addr(a->m.formation));
                Put<U>(a->m.tickObj2,0xB0,Addr(model));
            }
        }
        if (i) Put<U>(f.m.formation,0x4A8,NativeAddress(i==3 ? 0x1452408 : 0x1452404));
        if (stale) for (auto* a:{&stock,&f}) {
            auto& m=a->m;
            if (!i) Put<float>(m.men[n-1],0x48,12345);
            if (i==1) Put<float>(m.layout,8,1.5f);
            if (i==2) Put<U>(m.formation,0x48C,27);
            if (i==3) std::swap(reinterpret_cast<U*>(m.menArray)[4],reinterpret_cast<U*>(m.menArray)[5]);
        }
        if (i) {
            memcpy(stock.m.formation+0x480,f.m.formation+0x480,0x90);
            Put<U>(stock.m.formation,0x480,Addr(stock.m.formation));
            Put<U>(stock.m.formation,0x490,Addr(stock.m.formation+0x480));
            if (i==1 || i>=5) Put<U>(stock.m.formation,0x4A0,Addr(stock.m.tickObj));
        }
        DumpResult a,b;
        reference+=stock.Run(Addr(phases::code+phases::relayoutOffset),a,true);
        sm::BeginUnit();
        owner+=f.Run(Addr(phases::code+phases::relayoutOffset),b,true);
        sm::insideUnit=false;
        const auto diff=Diff(a,b);
        Check(diff.empty(),diff.c_str());
    }
    if (timed) printf("settled workers=%u men=%u inline=%u stale=%u used=%u baseline_us=%llu batch_us=%llu owner_us=%llu compact=%u lanes=%u\n",
        workers,n,U(callerOnly),U(stale),sm::cost.published,sm::Micros(reference),sm::Micros(barrier-start),sm::Micros(owner),
        U(sm::compact),kntwr_army_settled::batch->lanes);
    const U hits=stale ? 0 : expected;
    Check(sm::issueWords[sm::UnitPublished]==used+(hits==16 ? 12 : U(hits!=0)) &&
          sm::issueWords[sm::SurfacePublished]==surfaces+(hits!=0) &&
          sm::issueWords[sm::PendingPublished]==completed+(hits==16),
          "ready orders, pending paths and cell-bearing nodes only publish after validation");
    Check(sm::stageWords[sm::Published]==published+hits && sm::cost.published==(timed ? hits : 0),
          "only pristine solves published independently of attribution");
    as::EndSettled(); sm::End(); sm::settled=false;
}
// Execute the installed 810C9C call with 555EA0's exact three stack
// arguments. Restore the caller before the full new-order fixture runs.
void CursorBurst(U workers) {
    using Call=U* (__fastcall*)(U,U,U*,U,U);
    auto* entry=reinterpret_cast<uint8_t*>(NativeAddress(0x810C90));
    constexpr uint8_t pushArgs[]={0xff,0x74,0x24,12,0xff,0x74,0x24,12,0xff,0x74,0x24,12};
    constexpr uint8_t ret[]={0xc2,12,0};
    uint8_t original[20];
    memcpy(original,entry,sizeof original);
    memcpy(entry,pushArgs,sizeof pushArgs);
    memcpy(entry+17,ret,sizeof ret);
    FlushInstructionCache(GetCurrentProcess(),entry,sizeof original);
    const Call native=reinterpret_cast<Call>(NativeAddress(0x555EA0)),routed=reinterpret_cast<Call>(entry);
    g_cmdTickOwner=GetCurrentThreadId(); g_cmdEpochMask=kCmdRouted;
    constexpr U units=96,n=790;
    struct Row { U form[8],roster[n]; uint8_t node[0x94],men[n][0x54]; };
    std::vector<Row> rows(units);
    for (U j=0;j<units;++j) {
        auto& r=rows[j];
        r.form[6]=n; r.form[7]=Addr(r.roster);
        Put<float>(r.node,0x84,128.75f+j); Put<float>(r.node,0x88,-4.125f);
        Put<float>(r.node,0x8C,-13.875f); Put<float>(r.node,0x90,1.75f+j);
        for (U i=0;i<n;++i) {
            r.roster[i]=Addr(r.men[i]);
            Put<float>(r.men[i],0x48,-15.f+i*0.171f);
            Put<float>(r.men[i],0x50,2.5f+j-i*0.013f);
        }
    }
    sm::insideUnit=true;
    uint64_t digest=0xcbf29ce484222325ull;
    auto check=[&](Row& r,bool hit) {
        U a[2]{},b[2]{};
        const U before=sm::compactWords[hit ? sm::CursorUsed : sm::CursorMiss];
        Check(native(Addr(r.form),0,a,0,Addr(r.node))==a && routed(Addr(r.form),0,b,0,Addr(r.node))==b &&
              !memcmp(a,b,sizeof a),"all member prefixes match native path cursor and return address");
        Check(sm::compactWords[hit ? sm::CursorUsed : sm::CursorMiss]==before+1,"terminal admission and same-call fallback");
        digest=(digest^b[1])*0x100000001b3ull;
    };
    auto& r=rows[0];
    for (U i=1;i<=n;++i) { r.form[6]=i; check(r,true); }
    Put<U>(r.node,8,Addr(rows[1].node));
    check(r,false);
    Put<U>(r.node,8,0);
    sm::insideUnit=false;
    check(r,false);
    sm::insideUnit=true;
    uint64_t best[2]={UINT64_MAX,UINT64_MAX};
    U result[2][units][2]{};
    for (U pass=0;pass<8;++pass) {
        const auto call=pass&1 ? routed : native;
        const auto begin=phases::Clock();
        for (U j=0;j<units;++j) call(Addr(rows[j].form),0,result[pass&1][j],0,Addr(rows[j].node));
        const auto elapsed=phases::Clock()-begin;
        if (elapsed<best[pass&1]) best[pass&1]=elapsed;
    }
    Check(!memcmp(result[0],result[1],sizeof result[0]) && sm::compactWords[sm::CursorUsed]==n+4*units,
          "all 96 simultaneous movement starts consume the terminal path");
    static uint64_t expected;
    if (!workers) expected=digest;
    Check(digest==expected,"terminal membership digest independent of pool size");
    printf("unit_rest cursor workers=%u 96x790 native_us=%llu routed_us=%llu digest=%016llx\n",
           workers,sm::Micros(best[0]),sm::Micros(best[1]),digest);
    memcpy(entry,original,sizeof original);
    FlushInstructionCache(GetCurrentProcess(),entry,sizeof original);
    sm::insideUnit=false;
    g_cmdTickOwner=0; g_cmdEpochMask=0;
}
void Stage(U workers, bool search=false,bool migrate=false,bool limits=false,bool approaches=false,bool bounded=false) {
    alignas(NTW_POOL_ALIGN) ntw_pool pool{};
    ntw_pool_config cfg{NTW_POOL_ABI, workers, 0, {
        reinterpret_cast<U>(&CreateEventW), reinterpret_cast<U>(&CloseHandle),
        reinterpret_cast<U>(&SetEvent), reinterpret_cast<U>(&WaitForSingleObject),
        reinterpret_cast<U>(&CreateThread), reinterpret_cast<U>(&ntw_pool_worker_start)}};
    Check(ntw_pool_init(&pool, &cfg) == NTW_POOL_OK, "pool start");
    Check(sm::Start(g_delta, true), "worker summaries");
    sm::batch = sm::reads = sm::bidCache = true;
    phases::generation::objectives=migrate;
    sm::stageRows = sm::projected = true;
    sm::farMoves=sm::ringMoves=sm::destinations=true;
    sm::bursts=true;
    qs::solverRows={&ntw_pool_dispatch,Addr(&pool)};
    if (search) {
        for (U n:{200u,790u,801u}) { Search(workers,n); Targets(workers,n); }
        Search(workers,420,420);
        Search(workers,394,394);
        Search(workers,200,1);
        Search(workers,790,1);
        Search(workers,790,79);
        Search(workers,787,393);
        Targets(workers,1600);
        Targets(workers,2361);
        sm::Stop();
        Check(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"search pool stop");
        return;
    }
    Check(qs::Start(g_delta, true, g_clones.entries[KNTWR_CLONE_SOLVER_57AFC0]), "queue workspace");
    Check(phases::Start(NativeAddress(0x581F30), g_delta, g_clones.entries[KNTWR_CLONE_SOLVER_581AE0],
                        &qs::Generate, reinterpret_cast<U>(&qs::Forced), reinterpret_cast<U>(&qs::Distance),
                        migrate ? g_clones.entries[KNTWR_CLONE_SOLVER_617510] : 0) != 0, "private routes");
    if (migrate || bounded) {
        if (bounded) {
            auto* b = kntwr_army_settled::batch;
            const auto bytes = sizeof(*b) + b->lanes*ntw_solver::WorkspaceBytes();
            Check(as::StorageBytes()==bytes, "settled startup counts owner once");
            for (bool compact : {true,false}) {
                sm::compact=b->env.compactPairs=compact;
                Settled(pool,workers,200,false,false);
                Check(as::StorageBytes()==bytes, "settled storage changed during solve");
            }
        } else if (approaches) {
            for (auto kind:{March::Crossing,March::Replace}) Migrate(pool,workers,kind);
        } else if (limits) {
            // The 801-row cases intentionally run the entire native search.
            // Keep them separate from repeated tick-owner migration.
            for (auto kind:{March::Implicit,March::Crossing,March::Replace}) {
                Destinations(pool,workers,200,false,true,true,false,kind);
                Destinations(pool,workers,801,false,true,true,false,kind);
            }
            Destinations(pool,workers,200,false,false,false,true);
            Destinations(pool,workers,790,true,false,false,true);
            for (U n:{200u,790u,801u}) LazyOrders(pool,workers,n,false);
            LazyOrders(pool,workers,790,true);
        } else {
            CursorBurst(workers);
            for (auto kind:{March::Straight,March::Implicit}) Migrate(pool,workers,kind);
        }
        if (!limits && !approaches && workers>3) {
            // Same 16-solve stage as the baseline. Exercise both the
            // previous four lanes and a full team on the same pool.
            auto* b=kntwr_army_settled::batch;
            const U lanes=b->lanes;
            sm::bursts=false;
            b->lanes=kntwr_army_settled::Lanes(workers);
            Settled(pool,workers,790,false,false);
            sm::bursts=true;
            b->lanes=lanes;
            sm::compact=b->env.compactPairs=false;
            Settled(pool,workers,790,false,false);
            sm::compact=b->env.compactPairs=true;
            Settled(pool,workers,790,false,false);
            Check(sm::burstWords[sm::PeakLanes]==workers+1,"all participants consumed the large batch");
        }
        phases::Stop(); qs::Stop(); sm::Stop();
        Check(ntw_pool_shutdown(&pool)==NTW_POOL_OK,"migrated pool stop");
        return;
    }
    sm::stageRows=false;
    U army[0x1B0/4]{}, units[6]{};
    Fixture live[6];
    constexpr U sizes[] = {760, 96, 77, 92, 16, 80};
    for (U i = 0; i < 6; ++i) {
        live[i].Init(sizes[i], i % 2 != 0);
        units[i] = Addr(live[i].m.unit);
    }
    live[4].Forced();
    army[0xF0/4] = 3; army[0xF4/4] = Addr(units);
    army[0x1A4/4] = 3; army[0x1A8/4] = Addr(units+3);
    (sm::batch ? qs::BeginBatch : qs::Begin)(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    Check(qs::count == 5, "five projections across both unit lists");
    for (U i = 0; i < 5; ++i) {
        Fixture stock;
        stock.Init(sizes[i], i % 2 != 0);
        if (i == 4) stock.Forced();
        for (Fixture* f : {&stock, &live[i]}) {
            if (i == 2) Put<float>(f->m.men[1], 0x48, 7.25f);
            if (i == 3) Put<float>(f->m.layout, 8, 1.75f);
        }
        DumpResult a, b;
        stock.Run(NativeAddress(i == 4 ? 0x581200 : 0x581AE0), a);
        const auto expected = generated;
        qs::command = Addr(live[i].m.cmdObj);
        live[i].Run(i == 4 ? Addr(phases::code + phases::relayoutOffset) :
                    Addr(phases::code + phases::r2Offset), b);
        Check(generated == expected, "native slot bytes including terrain, gaps and padding");
        const auto why = Diff(a, b);
        Check(why.empty(), why.c_str());
    }
    qs::End();
    U w[qs::Words]; qs::Snapshot(w);
    std::printf("workers=%u precomputed=%u consumed=%u mismatched=%u unused=%u fallback=%u forced=%u/%u\n",
        workers, w[0], w[1], w[2], w[3], w[4], w[5], w[6]);
    Check(w[qs::Precomputed] == 5 && w[qs::Consumed] == 2 && w[qs::Mismatched] == 2 &&
          w[qs::Unused] == 1 && w[qs::Fallbacks] == 2 && w[qs::ForcedUses] == 1 && !w[qs::ForcedFallbacks],
          "worker consume and forced memo paths");
    Summaries(pool, 96, false);
    Summaries(pool, 760, false);
    Summaries(pool, 96, true);
    Check(sm::nearest && sm::filter && sm::counts[sm::Nearest]==2 && sm::counts[sm::NearestFallback]==1 &&
          sm::counts[sm::Cursor],"private navigation and cursor reads used");
    Candidates(pool,workers);
    Bids(workers);
    for (U n : {200u,790u}) Regions(pool,n);
    for (U n : {200u,790u,801u}) {
        InitialOrders(pool,workers,n,false);
        Reissue(workers,n);
        Reissue(workers,n,true);
        Limited(pool,n,false);
    }
    InitialOrders(pool,workers,790,true);
    Limited(pool,200,false,false,true);
    Limited(pool,200,true);
    Limited(pool,790,false,true);
    sm::stageRows=true;
    Limited(pool,200,false);
    Limited(pool,790,false,true);
    Check(sm::tail[sm::SnapshotRows]==2,"ordered roster uses current-stage poses and roles");
    for (U n:{200u,790u}) {
        OfficerRows(pool,workers,n,false,false);
        OfficerRows(pool,workers,n,false,true);
    }
    OfficerRows(pool,workers,790,true,false);
    for (U n:{200u,790u}) {
        Fixture f;
        f.Init(n,false);
        auto& m=f.m;
        U rider=Addr(m.men[4]);
        SetUnitPredicate(1); // The chain oracle redirects 54C8B0.
        Put<U>(m.men[3],0,NativeAddress(0x132B7D8));
        Put<U>(m.men[3],0x66C,1);
        Put<U>(m.men[3],0x670,Addr(&rider));
        Put<U>(m.men[4],0,NativeAddress(0x13477F8));
        U roster=Addr(m.unit), a[0x1B0/4]{};
        a[0xF0/4]=1; a[0xF4/4]=Addr(&roster);
        qs::limited=true;
        qs::BeginBatch(Addr(a),&ntw_pool_dispatch,Addr(&pool));
        auto& j=qs::jobs[0];
        Check(j.mounted && j.tail && j.active==n-2 && !j.prefix,"mounted and infantry officers form a tail");
        Check(reinterpret_cast<bool (__thiscall*)(void*)>(NativeAddress(0x64FA80))(m.men[3]),
              "mapped rider getter classifies the mount as anchored");
        ntw_solver::Entry12 out[ntw_solver::kMaxM]{};
        j.vector=Addr(m.slotVec); qs::command=j.command;
        Check(qs::CommitPacked(j.formation,j.vector,out,j.requested,n,false,true) &&
            out[n-2].man==Addr(m.men[3]) && out[n-1].man==rider && out[n-1].slot==Addr(m.slotRecs+36*(n-1)),
            "same-stage tail preserves native anchor order and slot identity");
        qs::End(); qs::limited=false;
        SetUnitPredicate(0);
    }
    for (U n:{200u,790u,801u}) Destinations(pool,workers,n,false,true,true);
    Destinations(pool,workers,790,true,true,true);
    for (U n:{200u,790u,801u}) Destinations(pool,workers,n,false);
    for (U n:{200u,790u}) Destinations(pool,workers,n,true);
    for (U n:{200u,790u,801u}) Destinations(pool,workers,n,false,true);
    Destinations(pool,workers,790,true,true);
    for (U n:{200u,790u}) QueuedGeometry(pool,workers,n);
    for (U n:{200u,790u,801u}) Settled(pool,workers,n,false,false);
    Settled(pool,workers,200,true,false);
    Settled(pool,workers,200,false,true);
    for (bool batch : {true,false}) {
        if (!batch) {
            phases::Stop();
            sm::reads=sm::batch=false;
            sm::nearest=nullptr;
            sm::filter=false;
            Check(phases::Start(NativeAddress(0x581F30),g_delta,g_clones.entries[KNTWR_CLONE_SOLVER_581AE0],
                &qs::Generate,Addr(&qs::Forced),Addr(&qs::Distance))!=0,"clean opt-out paths");
        }
        BatchCost(pool,workers,200);
        BatchCost(pool,workers,790);
    }
    phases::Stop(); qs::Stop(); sm::Stop();
    Check(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "pool stop");
}
}
int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    std::vector<uint8_t> file, table;
    const bool width=argc==4 && !strcmp(argv[3],"--width-penalty");
    const bool search=argc==4 && !strcmp(argv[3],"--search");
    const bool bounded=argc==4 && !strcmp(argv[3],"--bounded");
    const bool limits=argc==4 && !strcmp(argv[3],"--move-limits");
    const bool approaches=argc==4 && !strcmp(argv[3],"--migrate-approaches");
    const bool migrate=limits || approaches || (argc==4 && !strcmp(argv[3],"--tick-digest-migrate"));
    Check((argc==3 || width || search || migrate || bounded) && ReadAll(argv[1], file) && ReadAll(argv[2], table) &&
          Sha256(file.data(), file.size()) == kImageSha && Sha256(table.data(), table.size()) == kTableSha &&
          MapImage(file, table), "pinned image and angle table");
    if (width || argc==3) WidthSpeeds();
    if (width) return 0;
    PatchJump(0xFF7F20, reinterpret_cast<const void*>(&TrackAlloc));
    PatchJump(0xFF7EF0, reinterpret_cast<const void*>(&TrackFree));
    SetUnitPredicate(0);
    PatchJump(0x53C5FF, reinterpret_cast<const void*>(&Navigation));
    PatchJump(0x810D80, reinterpret_cast<const void*>(&CompleteQuery));
    // Mapped image has no game TLS. Enter 67A790 with a prewarmed vector
    // after its one-time TLS initialization check, preserving its native frame.
    memcpy(reinterpret_cast<void*>(NativeAddress(0x67A790)),"\x83\xEC\x14\x56\x57\x8B\xF9",7);
    PatchJump(0x67A797,reinterpret_cast<const void*>(NativeAddress(0x67A7B7)));
    PatchJump(0x564190, reinterpret_cast<const void*>(&SideSize));
    PatchJump(0x544220, reinterpret_cast<const void*>(&MarkNearby));
    PatchJump(0x564420, reinterpret_cast<const void*>(&FirstNearby));
    kntwr_attribution::enabled=!bounded;
    sm::compact=true;
    auto binding = CommandBinding(as::ModeMemo, true);
    binding.pathAssignments = true;
    binding.targets = binding.indexSearch = true;
    binding.queuePack = true;
    if (migrate) {
        sm::terminalCursor=true;
        if (!limits) {
            auto* getter=reinterpret_cast<uint8_t*>(NativeAddress(0x816E40));
            *getter^=1;
            Check(as::Start(binding) && sm::compactWords[sm::CursorAuthMiss]==1 &&
                  sm::compactWords[sm::CursorMiss]==1 && CheckCall(0x810C9C,0x555EA0),
                  "unrecognized cursor getter leaves the call native without blocking startup");
            Check(as::Stop(),"unrecognized cursor stop");
            *getter^=1;
            FlushInstructionCache(GetCurrentProcess(),getter,1);
        }
        for (U workers:{0u,1u,3u,8u}) {
            sm::bursts=true;
            Check(as::Start(binding) && as::StartSettled(workers),"migrated owner and helper workspaces");
            Stage(workers,false,true,limits,approaches);
            Check(as::Stop() && CheckCall(0x810C9C,0x555EA0),"migrated solver restores the cursor call");
            qs::solverRows={};
        }
        return 0;
    }
    if (bounded) {
        for (bool timed : {false,true}) {
            kntwr_attribution::enabled=timed;
            Check(as::Start(binding) && as::StartSettled(3),"bounded per-lane solver workspace");
            Stage(3,false,false,false,false,true);
            Check(as::Stop() && !as::StorageBytes(),"owner and settled helper storage released");
            qs::solverRows={};
        }
        return 0;
    }
    Check(as::Start(binding), "solver start");
    if (search) {
        for (U workers : {1u,3u}) Stage(workers,true);
        Check(as::Stop(),"search stop");
        return 0;
    }
    Check(as::StartSettled(3),"bounded per-lane solver workspace");
    for (U workers : {1u, 3u}) Stage(workers);
    Fixture stock, routed;
    stock.Init(80, false); routed.Init(80, false);
    stock.Forced(); routed.Forced();
    DumpResult a, b;
    stock.Run(NativeAddress(0x581200), a);
    g_cmdTickOwner = GetCurrentThreadId(); g_cmdEpochMask = kCmdRouted;
    routed.Run(NativeAddress(0x581200), b);
    Check(Diff(a, b).empty() && sm::counts[sm::Assignment] == 1, "explicit-selection 57AFF3 owner memo matches native");
    const Case c = HandCase("path-cache", {kOfficer, kNormal, kNormal, kNormal}, 0, 1, -1, 0);
    auto cache = [&](U owner, DumpResult& result) {
        Mock fixture;
        Build(c, fixture);
        ResetList();
        g_cmdTickOwner = owner;
        Check(RunStub(NativeAddress(0x57AC10), fixture, c, result, 1), "path-ready indexed cache writeback");
    };
    DumpResult cached, native;
    as::Reset();
    cache(0, native);
    cache(GetCurrentThreadId(), cached);
    U words[KNTWR_ARMY_SOLVER_WORDS];
    as::Snapshot(words);
    Check(Diff(native, cached).empty() && words[as::CacheSolvedKernel] == 1 && sm::counts[sm::Assignment] == 2,
          "path-ready cache owner matches native");
    Check(as::Stop() && CheckCall(0x57AFF3, 0x555CA0) && CheckCall(0x57AC3B, 0x539C90) &&
          CheckCall(0x5004CF,0x502C50) && CheckCall(0x5001AF,0x502C50),"solver stop restores path and ranged calls");
    return 0;
}
