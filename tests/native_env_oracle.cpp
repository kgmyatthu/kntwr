// Untouched mapped 81AE40 against the private environment decision tree.
// Synthetic vtables RECORD effects (including intermediate fields); they do not
// stand in for the gameplay/RNG closure of the real transition implementations.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include "native_image_relocation.h"
#include "native_env.h"
#pragma fenv_access(on)
namespace e=kntwr_env;
using U=uint32_t; using B=uint8_t;
extern "C" unsigned long _tls_index;
__declspec(thread) static volatile U tlsPad[32];
static B* image; static U delta,checks,cases,rounding;
static const char* current="map";
static e::WorkerScratch work;
static e::Result observed;
static U native_queue[65536]; static uint16_t native_touched[65536];
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> static U Fn(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(delta+va); }
template<class T> static T Get(const void* p,U offset) { T v; std::memcpy(&v,static_cast<const B*>(p)+offset,sizeof(v)); return v; }
template<class T> static void Put(void* p,U offset,T v) { std::memcpy(static_cast<B*>(p)+offset,&v,sizeof(v)); }
static void Require(bool ok,const char* what) { ++checks; if(!ok) { std::fprintf(stderr,"FAIL [%s] %s\n",current,what); std::exit(1); } }
static void Equal(U expected,U actual,const char* what) { ++checks; if(expected!=actual) { std::fprintf(stderr,"FAIL [%s] %s expected=%08X actual=%08X\n",current,what,expected,actual); std::exit(1); } }
static U Bits(float f) { U bits; std::memcpy(&bits,&f,4); return bits; }
static void ResetFp() { unsigned short cw=static_cast<unsigned short>(0x27F|(rounding<<10)); __asm fninit
 __asm fldcw cw
 _mm_setcsr(0x1F80|(rounding<<13)); }
static void Map(const char* path) {
 FILE* f=std::fopen(path,"rb"); Require(f!=nullptr,"open image read-only");
 Require(!std::fseek(f,0,SEEK_END),"seek"); long n=std::ftell(f); std::rewind(f);
 Require(n>0 && n<256*1024*1024,"image size"); std::vector<B> bytes(static_cast<size_t>(n));
 Require(std::fread(bytes.data(),1,bytes.size(),f)==bytes.size(),"read image"); std::fclose(f);
 BCRYPT_ALG_HANDLE alg=nullptr; B digest[32];
 Require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0,"SHA provider");
 Require(BCryptHash(alg,nullptr,0,bytes.data(),static_cast<ULONG>(bytes.size()),digest,32)==0,"hash image"); BCryptCloseAlgorithmProvider(alg,0);
 char hex[65]; for(U i=0;i<32;++i) std::snprintf(hex+2*i,3,"%02x",digest[i]);
 Require(!std::strcmp(hex,"13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4"),"supported Steam image");
 const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
 const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data()+dos->e_lfanew);
 Require(nt->OptionalHeader.ImageBase==0x400000,"image base");
 image=static_cast<B*>(VirtualAlloc(nullptr,nt->OptionalHeader.SizeOfImage,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
 Require(image!=nullptr,"map image"); delta=A(image)-0x400000;
 std::memcpy(image,bytes.data(),nt->OptionalHeader.SizeOfHeaders); const auto* sections=IMAGE_FIRST_SECTION(nt);
 for(U i=0;i<nt->FileHeader.NumberOfSections;++i) std::memcpy(image+sections[i].VirtualAddress,bytes.data()+sections[i].PointerToRawData,std::min(sections[i].SizeOfRawData,sections[i].Misc.VirtualSize));
 Require(RelocateNativeImage(image,nt->OptionalHeader.SizeOfImage,reinterpret_cast<IMAGE_NT_HEADERS32*>(image+dos->e_lfanew),delta),"relocate image");
 // Data-only scratch publication: no allocator/init detours, no .text patches.
 Put<U>(At(0x1841BB8),0,_tls_index); tlsPad[0]=0;
 Put<U>(At(0x15A3904),0,0x80000000u); Put<U>(At(0x15A391C),0,0x80000000u);
 Put<U>(At(0x15A38F4),4,65536); Put<U>(At(0x15A38F4),8,0); Put<U>(At(0x15A38F4),12,A(native_touched));
 Put<U>(At(0x15A3908),0,65536); Put<U>(At(0x15A3908),4,A(native_queue));
 for(U i=0;i<nt->FileHeader.NumberOfSections;++i) if(sections[i].Characteristics&IMAGE_SCN_MEM_EXECUTE) {
  DWORD old; Require(VirtualProtect(image+sections[i].VirtualAddress,sections[i].Misc.VirtualSize,PAGE_EXECUTE_READ,&old)!=0,"protect original code read-only");
 }
 Require(FlushInstructionCache(GetCurrentProcess(),image,nt->OptionalHeader.SizeOfImage)!=0,"flush mapping");
}
static B __fastcall Eligible(void* p,void*) { return Get<B>(p,4); }
static B __fastcall OwnerPolicy(void* p,void*) { return Get<B>(p,0x40); }
static B __fastcall Capable(void* p,void*) { return Get<B>(p,0x120); }
static U __fastcall Identity(void* p,void*) { return Get<U>(p,0x124); }
static void Record(void* p,e::EventKind kind,U target) {
 Require(observed.event_count<2,"bounded transition trace"); auto& event=observed.events[observed.event_count++]; event={};
 event.kind=kind; event.receiver=A(p); event.target=target; event.owner=Get<U>(p,0x10); event.b4=Get<B>(p,0xB4); event.b5=Get<B>(p,0xB5);
}
static void __fastcall Leave(void* p,void*) { Record(p,e::EventKind::Leave,Fn(&Leave)); }
static void __fastcall Land(void* p,void*) { Record(p,e::EventKind::Land,Fn(&Land)); }
static void __fastcall Secondary(void* p,void*) { Record(p,e::EventKind::Secondary,Fn(&Secondary)); }
static B* notification_agent;
static void __fastcall Notify(void* p,void*,const U* packet) {
 Record(notification_agent,e::EventKind::Notification,Fn(&Notify)); auto& event=observed.events[observed.event_count-1]; event.receiver=A(p);
 std::memcpy(event.args,packet,sizeof(event.args));
}
struct Point { float x,z; };
struct Fixture {
 B agent[0x140]{}, owners[3][0x5C]{}, edges[3][4][0x50]{}, terrain[0x28]{}, environment[0xFF0]{};
 U agent_vt[28]{}, owner_vt[10]{}, eligible_vt[1]{}, notification_vt[3]{};
 U context[3]{},model[49]{},candidates[3]{},list[5]{},scratch[1]{},adjacency[3][4][4]{};
 float cells[32]{};
 Fixture() {
  agent_vt[0x14/4]=Fn(&Identity); agent_vt[0x50/4]=Fn(&Capable); agent_vt[0x64/4]=Fn(&Leave); agent_vt[0x68/4]=Fn(&Land); agent_vt[0x6C/4]=Fn(&Secondary);
  owner_vt[0x24/4]=Fn(&OwnerPolicy); eligible_vt[0]=Fn(&Eligible); notification_vt[2]=Fn(&Notify);
  Put<U>(agent,0,A(agent_vt)); Put<U>(agent,0x28,A(context)); context[2]=A(model); model[0x94/4]=A(environment); model[0x9C/4]=A(terrain);
  Put<U>(environment,0xFE0,A(notification_vt)); Put<U>(agent,0x124,A(agent)); Put<B>(agent,0x120,1);
  Put<float>(agent,0x54,1); Put<float>(agent,0xD4,1);
  Put<U>(terrain,0,A(cells)); Put<U>(terrain,8,2); Put<U>(terrain,0x10,1); Put<U>(terrain,0x14,3);
  Put<float>(terrain,0x1C,1); Put<float>(terrain,0x20,1); Put<float>(terrain,0x24,1);
  for(U i=0;i<16;++i) { cells[2*i]=0; cells[2*i+1]=-1; }
  list[2]=3; list[4]=A(candidates); scratch[0]=A(list);
  for(U o=0;o<3;++o) {
   candidates[o]=A(owners[o]); Put<U>(owners[o],0,A(owner_vt)); Put<U>(owners[o],8,A(edges[o][0])); Put<U>(owners[o],0x1C,A(eligible_vt)); Put<B>(owners[o],0x20,1);
   Put<uint16_t>(owners[o],0x2C,static_cast<uint16_t>(o)); Put<float>(owners[o],0x34,1);
   const float cx=static_cast<float>(o)*4; const Point points[4]={{cx-2,-2},{cx-2,2},{cx+2,2},{cx+2,-2}};
   for(U j=0;j<4;++j) { Put<U>(edges[o][j],8,A(edges[o][(j+1)%4])); Put<Point>(edges[o][j],0xC,points[j]); Put<U>(edges[o][j],0x48,A(adjacency[o][j])); }
  }
 }
 void Owner(U o) { Put<U>(agent,0x10,A(owners[o])); }
 void Position(float x,float y,float z) { Put<float>(agent,0x48,x); Put<float>(agent,0x4C,y); Put<float>(agent,0x50,z); }
 void Air(float y,float dy) { Put<B>(agent,0xB4,1); Put<float>(agent,0x4C,y); Put<float>(agent,0xD8,dy); }
 void Surface(float ground,float surface) { for(U i=0;i<16;++i) { cells[2*i]=ground; cells[2*i+1]=surface; } }
 void Adj(U o,U edge,U neighbor,U opposite) { Put<U>(edges[o][edge],0x44,1); adjacency[o][edge][0]=A(owners[neighbor]); adjacency[o][edge][1]=A(edges[neighbor][opposite]); }
};
static void Original(Fixture& f) {
 notification_agent=f.agent; observed={};
 reinterpret_cast<void(__thiscall*)(void*,void*)>(delta+0x81AE40)(f.agent,f.scratch);
}
static void Compare(Fixture& f,const char* name) {
 current=name; ++cases; ResetFp();
 B unchanged[sizeof(Fixture)]; std::memcpy(unchanged,&f,sizeof(f));
 e::AgentView a; e::Scene s; e::Capture(reinterpret_cast<e::Agent*>(f.agent),reinterpret_cast<e::Scratch*>(f.scratch),a,s);
 e::Result predicted; ResetFp(); e::Run(a,s,work,predicted); ResetFp(); Original(f);
 Equal(Get<U>(f.agent,0x10),a.owner,"owner"); Equal(Get<B>(f.agent,0xB4),a.b4,"B4"); Equal(Get<B>(f.agent,0xB5),a.b5,"B5"); Equal(observed.event_count,predicted.event_count,"event sequence length");
 Put<U>(unchanged,0x10,a.owner); Put<B>(unchanged,0xB4,a.b4); Put<B>(unchanged,0xB5,a.b5);
 Require(!std::memcmp(unchanged,&f,sizeof(f)),"only three direct agent outputs change; geometry/candidates untouched");
 for(U i=0;i<predicted.event_count;++i) {
  const auto& x=observed.events[i]; const auto& y=predicted.events[i];
  Equal(static_cast<U>(x.kind),static_cast<U>(y.kind),"event kind"); Equal(x.receiver,y.receiver,"event receiver"); Equal(x.target,y.target,"event concrete target");
  Equal(x.owner,y.owner,"owner at effect"); Equal(x.b4,y.b4,"B4 at effect"); Equal(x.b5,y.b5,"B5 at effect");
  for(U j=0;j<4;++j) Equal(x.args[j],y.args[j],"event argument bits");
 }
 Equal(0,work.count,"private FIFO drained"); Equal(0,work.touched_count,"private touched drained");
 for(U v:work.visited) Equal(0,v,"private bitmap clear");
 Equal(0,Get<U>(At(0x15A3908),8),"native FIFO drained"); Equal(0,Get<U>(At(0x15A38F4),8),"native touched drained");
}
static void Cases() {
 { Fixture f; Compare(f,"supported terrain no candidates"); }
 { Fixture f; f.list[3]=3; Compare(f,"first polygon acquisition"); }
 { Fixture f; f.list[3]=3; f.Position(4,0,0); Compare(f,"later polygon acquisition"); }
 for(B policy:{B(0),B(1),B(2)}) { Fixture f; f.list[3]=1; Put<B>(f.owners[0],0x40,policy); Put<float>(f.owners[0],0x3C,-5); Compare(f,"acquisition virtual exact-one"); }
 for(B policy:{B(0),B(1),B(2)}) { Fixture f; f.Owner(0); Put<B>(f.owners[0],0x20,policy); Compare(f,"retain predicate nonzero versus leave"); }
 { Fixture f; f.Owner(0); f.Position(3,0,0); f.Adj(0,2,1,0); f.Adj(1,0,0,2); Compare(f,"adjacent polygon exact containment"); }
 { Fixture f; f.Owner(0); f.Position(3,0,4); f.Adj(0,2,1,1); f.Adj(1,0,0,2); Compare(f,"projection fallback and cyclic adjacency"); }
 { Fixture f; f.Owner(0); f.Position(7,0,0); f.Adj(0,2,1,0); f.Adj(1,2,2,0); Compare(f,"FIFO traversal two hops"); }
 { Fixture f; f.Owner(0); f.Position(7,0,0); f.Adj(0,2,1,0); f.Adj(1,2,2,0); Put<uint16_t>(f.owners[1],0x2C,0); Compare(f,"low-u16 ID alias suppresses traversal"); }
 { Fixture f; f.Owner(0); f.Position(3,0,0); f.Adj(0,2,2,0); Put<U>(f.edges[0][2],0x44,2); f.adjacency[0][2][2]=A(f.owners[1]); f.adjacency[0][2][3]=A(f.edges[1][0]); Compare(f,"first eligible adjacency blocks later match"); }
 for(float y:{-2.0f,0.5f,0.50001f,-2.00001f}) { Fixture f; f.Owner(0); f.Position(4,y,0); f.list[3]=3; Compare(f,"fallback slope thresholds"); }
 for(float x:{-2.0f,2.0f,-2.00001f,2.00001f}) { Fixture f; f.list[3]=1; f.Position(x,0,0); Compare(f,"oriented polygon boundary"); }
 for(float dy:{-1.0f,0.0f,1.0f}) { Fixture f; f.list[3]=1; f.Air(0,dy); Compare(f,"plane crossing endpoint"); }
 { Fixture f; f.Owner(1); f.Air(20,0); Compare(f,"stale nonnull owner lands without candidate"); }
 { Fixture f; f.Air(-1,-2); Put<B>(f.agent,0xB5,1); Compare(f,"secondary flag early return"); }
 for(float surface:{-1.0f,0.0f,0.75f,0.75001f,1.0f,2.0f}) for(float dy:{-3.0f,-1.0f,0.0f,1.0f}) {
  Fixture f; f.Air(1,dy); f.Surface(0,surface); Compare(f,"terrain and secondary crossings");
 }
 for(B capable:{B(0),B(1),B(2)}) for(bool identity:{false,true}) { Fixture f; f.Air(0,-3); f.Surface(-1,1); Put<B>(f.agent,0x120,capable); if(!identity) Put<U>(f.agent,0x124,0); Compare(f,"capability exact-one and optional notification"); }
 const float nan=std::numeric_limits<float>::quiet_NaN(),inf=std::numeric_limits<float>::infinity();
 for(float value:{nan,inf,-inf,0.0f,-0.0f}) {
  { Fixture f; f.list[3]=1; Put<float>(f.owners[0],0x34,value); Compare(f,"exceptional plane denominator"); }
  { Fixture f; f.list[3]=1; f.Position(value,0,0); Compare(f,"exceptional position containment"); }
  { Fixture f; f.Air(value,-1); Compare(f,"exceptional current height"); }
  { Fixture f; f.Air(0,-1); f.Surface(value,1); Compare(f,"exceptional terrain height"); }
 }
 { Fixture f; f.Owner(0); f.Position(4,0,0); f.Adj(0,2,1,0); Put<Point>(f.edges[0][3],0xC,Get<Point>(f.edges[0][2],0xC)); Compare(f,"degenerate edge"); }
}
static void HighIdentityOracle() {
 current="full-serial two-hop environment traversal";
 U manager[0x1F4/4]{}; manager[0x1F0/4]=131074;
 kntwr_query_identity::SetManager(manager);
 Fixture f; f.Owner(0); f.Position(7,0,0); f.Adj(0,2,1,0); f.Adj(1,2,2,0);
 Put<U>(f.owners[0],0x2C,1); Put<U>(f.owners[1],0x2C,65537); Put<U>(f.owners[2],0x2C,131073);
 const size_t bytes=work.fullVisited.HeapBytes();
 for(U repeat=0;repeat<3;++repeat) {
  e::AgentView a; e::Scene s;
  e::Capture(reinterpret_cast<e::Agent*>(f.agent),reinterpret_cast<e::Scratch*>(f.scratch),a,s);
  e::Result result; ResetFp(); e::Run(a,s,work,result);
  Equal(A(f.owners[2]),a.owner,"distinct high-serial neighbors remain reachable in FIFO order");
  Equal(0,work.count,"full-serial FIFO drained");
  Require(work.fullVisited.HeapBytes()==bytes && work.fifo.capacity()==3 && work.touched.capacity()==3,
      "full-serial traversal cannot grow activation storage");
 }
 kntwr_query_identity::SetManager(nullptr);
 kntwr_query_identity::Stop();
}
static void TerrainOracle() {
 current="bilinear sampler bits"; Fixture f;
 for(U i=0;i<32;++i) f.cells[i]=static_cast<float>(static_cast<int>(i)*17-200)/31.0f;
 const float coordinates[]={-100,-1.25f,-1,-0.75f,-0.5f,-0.25f,-0.0f,0,0.25f,0.5f,0.75f,1,1.25f,2,100,std::numeric_limits<float>::quiet_NaN()};
 for(float x:coordinates) for(float z:coordinates) for(bool secondary:{false,true}) {
  const Point p{x,z}; ResetFp(); const float native=reinterpret_cast<float(__thiscall*)(void*,const Point*)>(delta+(secondary?0x679C50:0x64C5F0))(f.terrain,&p);
  ResetFp(); Equal(Bits(native),Bits(e::SampleTerrain(A(f.terrain),x,z,secondary)),"terrain bits");
 }
}
static void ShadowOracle() {
 current="shadow telemetry"; e::Start({delta,71,true,true}); Fixture f; f.Air(0,-3); f.Surface(-1,1);
 ResetFp(); e::ShadowBefore(reinterpret_cast<e::Agent*>(f.agent),reinterpret_cast<e::Scratch*>(f.scratch)); Original(f); e::ShadowAfter();
 U words[32],targets[64]; e::Sample(words,targets); Equal(1,words[e::Compared],"shadow compared"); Equal(0,words[e::Mismatches],"shadow direct mismatch"); Equal(0,words[e::Faults],"shadow faults"); Equal(1,words[e::NotificationUnobserved],"live notification not claimed observed"); Equal(1,words[e::SecondaryPredicted],"secondary predicted");
 Fixture g; g.Owner(0); Put<B>(g.owners[0],0x20,0);
 e::ShadowBefore(reinterpret_cast<e::Agent*>(g.agent),reinterpret_cast<e::Scratch*>(g.scratch)); Original(g); Put<B>(g.agent,0xB5,1); e::ShadowAfter();
 e::Sample(words,targets); Equal(1,words[e::MismatchB5],"callback-expanded output visible"); Equal(1,words[e::CallbackImplied],"callback-implied occurrence"); Equal(2,words[e::FirstField],"first mismatch field");
 e::Stop(); e::Sample(words,targets); Equal(0,words[e::Enabled],"stop disabled");
}
template<U N> static B __fastcall DistinctPolicy(void*,void*) { return static_cast<B>(N); }
static void TargetOracle() {
 current="top-eight target histogram"; e::Start({delta,72,true,true});
 const U functions[]={Fn(&DistinctPolicy<0>),Fn(&DistinctPolicy<1>),Fn(&DistinctPolicy<2>),Fn(&DistinctPolicy<3>),Fn(&DistinctPolicy<4>),Fn(&DistinctPolicy<5>),Fn(&DistinctPolicy<6>),Fn(&DistinctPolicy<7>),Fn(&DistinctPolicy<8>),Fn(&DistinctPolicy<9>)};
 for(U i=0;i<10;++i) {
  Fixture f; f.list[3]=1; f.Position(100,0,0); f.owner_vt[0x24/4]=functions[i];
  for(U j=0;j<=i;++j) { e::ShadowBefore(reinterpret_cast<e::Agent*>(f.agent),reinterpret_cast<e::Scratch*>(f.scratch)); Original(f); e::ShadowAfter(); }
 }
 U words[32],targets[64]; e::Sample(words,targets);
 Equal(55,words[e::Compared],"all histogram occurrences compared"); Equal(0,words[e::Mismatches],"histogram occurrences bit exact"); Equal(0,words[e::Faults],"histogram capture faults");
 Equal(10,targets[48],"all distinct targets retained"); Equal(55,targets[51],"target observations");
 for(U rank=0;rank<8;++rank) { Equal(functions[9-rank],targets[rank*2],"top target can arrive after initial eight"); Equal(10-rank,targets[rank*2+1],"top target exact count"); }
 e::Stop(); U stopped[64]; e::Sample(words,stopped); Require(!std::memcmp(stopped,targets,sizeof(targets)),"target evidence retained after stop");
}
// The ordered-owner oracle runs before any Capture/ShadowBefore in this process.
// It imports the same native rings through the production sweep scene builder;
// recording vtables retain the legacy oracle's explicit gameplay/RNG limitation.
struct OwnedFixture : Fixture {
 U nodes[3][7]{},heads[1]{},grid[10]{},tree[20]{},root[14]{};
 OwnedFixture() {
  for(U i=0;i<3;++i) {
   nodes[i][0]=0x40; nodes[i][3]=A(owners[i]); nodes[i][5]=i+1<3?A(nodes[i+1]):0;
   const float cx=static_cast<float>(i)*4;
   Put<float>(owners[i],0x44,cx-2); Put<float>(owners[i],0x4C,-2);
   Put<float>(owners[i],0x50,cx+2); Put<float>(owners[i],0x58,2);
  }
  heads[0]=A(nodes); grid[0]=A(heads); Put<float>(grid,0x24,1);
  tree[0x4C/4]=A(root)-0xC; model[0xA8/4]=A(grid); model[0xC0/4]=A(tree);
  Put<float>(root,4,-2); Put<float>(root,0xC,-2); Put<float>(root,0x10,10); Put<float>(root,0x18,2);
 }
};
struct OwnedProbe {
 e::WorkerContext* context; void* agent; const std::vector<U>* candidates; uint64_t token;
 bool attempted=false,begin_refused=false,env_refused=false,prepare_refused=false,stop_refused=false;
};
static OwnedProbe* owned_probe;
static U owned_policy_calls;
static bool ReentrantStopRefused() {
 bool refused=false;
 __try { e::Stop(); }
 __except(kntwr_sweep::RefusalFilter(GetExceptionCode())) { refused=true; }
 return refused;
}
static B __fastcall OwnedPolicy(void* p,void*) {
 ++owned_policy_calls;
 if(owned_probe && !owned_probe->attempted) {
  OwnedProbe& probe=*owned_probe; probe.attempted=true;
  probe.begin_refused=e::BeginOwned(*probe.context)==0;
  e::Result nested{};
  probe.env_refused=!e::EnvOwned(*probe.context,probe.agent,*probe.candidates,nested);
  probe.prepare_refused=!e::PrepareWorker(*probe.context,*probe.context->scene);
  e::EndOwned(*probe.context,probe.token);
  probe.stop_refused=ReentrantStopRefused();
 }
 return Get<B>(p,0x40);
}
static void RefusedOwned(e::WorkerContext& c,OwnedFixture& f,const std::vector<U>& candidates,const char* what) {
 B before[sizeof(f.agent)]; std::memcpy(before,f.agent,sizeof(before)); const U events=observed.event_count;
 const uint64_t epoch=e::OwnedMutationEpoch(c);
 e::Result out{};
 Require(!e::EnvOwned(c,f.agent,candidates,out),what);
 Require(!std::memcmp(before,f.agent,sizeof(before)),"refused owner entry leaves receiver unchanged");
 Equal(events,observed.event_count,"refused owner entry invokes no transition callback");
 Require(e::OwnedMutationEpoch(c)==epoch,"refused owner admission cannot invalidate captured suffixes");
}
static void CompareOwned(e::WorkerContext& c,OwnedFixture& f,const std::vector<U>& candidates,const char* name) {
 current=name; ++cases; ResetFp();
 Require(candidates.size()<=3,"native fixture candidate list remains in bounds");
 f.list[3]=static_cast<U>(candidates.size());
 for(U i=0;i<f.list[3];++i) f.candidates[i]=candidates[i];
 B before[sizeof(f)],native_after[sizeof(f)]; std::memcpy(before,&f,sizeof(f));
 Original(f); const e::Result native_events=observed; std::memcpy(native_after,&f,sizeof(f));
 std::memcpy(&f,before,sizeof(f)); observed={}; notification_agent=f.agent; owned_policy_calls=0;
 e::Result result{}; ResetFp();
 Require(e::EnvOwned(c,f.agent,candidates,result),"explicit owner executes without legacy capture initialization");
 Require(!std::memcmp(native_after,&f,sizeof(f)),"owned receiver outputs and unchanged geometry match mapped original");
 Equal(native_events.event_count,result.event_count,"owned result has native event count");
 Equal(native_events.event_count,observed.event_count,"owned replay invokes every native callback");
 for(U i=0;i<native_events.event_count;++i) {
  const auto& expected=native_events.events[i];
  const auto& actual=observed.events[i]; const auto& recorded=result.events[i];
  Equal(static_cast<U>(expected.kind),static_cast<U>(actual.kind),"owned callback kind");
  Equal(expected.receiver,actual.receiver,"owned callback receiver"); Equal(expected.target,actual.target,"owned callback target");
  Equal(expected.owner,actual.owner,"owned callback sees native owner"); Equal(expected.b4,actual.b4,"owned callback sees native B4"); Equal(expected.b5,actual.b5,"owned callback sees native B5");
  Equal(static_cast<U>(expected.kind),static_cast<U>(recorded.kind),"owned recorded event kind");
  Equal(expected.receiver,recorded.receiver,"owned recorded event receiver"); Equal(expected.target,recorded.target,"owned recorded event target");
  Equal(expected.owner,recorded.owner,"owned recorded event owner"); Equal(expected.b4,recorded.b4,"owned recorded event B4"); Equal(expected.b5,recorded.b5,"owned recorded event B5");
  for(U j=0;j<4;++j) { Equal(expected.args[j],actual.args[j],"owned callback argument bits"); Equal(expected.args[j],recorded.args[j],"owned recorded argument bits"); }
 }
 Equal(0,c.scratch.count,"owned FIFO drained"); Equal(0,c.scratch.touched_count,"owned touched list drained");
}
enum class OwnedThreadMode { Unauthorized, Migrate, Stop };
struct OwnedThread {
 e::WorkerContext* context; OwnedFixture* fixture; const std::vector<U>* candidates;
 OwnedThreadMode mode; uint64_t previous_token;
 HANDLE ready=nullptr,go=nullptr,done=nullptr;
 uint64_t token=0; bool entered=false; e::Result result{};
};
static DWORD WINAPI OwnedThreadMain(void* raw) {
 ResetFp();
 OwnedThread& call=*static_cast<OwnedThread*>(raw);
 SetEvent(call.ready);
 if(WaitForSingleObject(call.go,INFINITE)!=WAIT_OBJECT_0) return 1;
 if(call.mode==OwnedThreadMode::Stop) e::Stop();
 else {
  call.token=e::BeginOwned(*call.context);
  call.entered=e::EnvOwned(*call.context,call.fixture->agent,*call.candidates,call.result);
  e::EndOwned(*call.context,call.mode==OwnedThreadMode::Unauthorized?call.previous_token:call.token);
 }
 SetEvent(call.done); return 0;
}
static void OnOwnedThread(OwnedThread& call) {
 call.ready=CreateEventW(nullptr,TRUE,FALSE,nullptr); call.go=CreateEventW(nullptr,TRUE,FALSE,nullptr); call.done=CreateEventW(nullptr,TRUE,FALSE,nullptr);
 Require(call.ready && call.go && call.done,"create owner handoff barriers");
 HANDLE thread=CreateThread(nullptr,0,&OwnedThreadMain,&call,0,nullptr); Require(thread!=nullptr,"create owner handoff thread");
 Require(WaitForSingleObject(call.ready,INFINITE)==WAIT_OBJECT_0,"owner handoff reaches ready barrier");
 Require(SetEvent(call.go)!=0,"release owner handoff barrier");
 Require(WaitForSingleObject(call.done,INFINITE)==WAIT_OBJECT_0,"owner handoff reaches completion barrier");
 Require(WaitForSingleObject(thread,INFINITE)==WAIT_OBJECT_0,"join owner handoff thread");
 DWORD code=1; Require(GetExitCodeThread(thread,&code)!=0 && code==0,"owner handoff exits cleanly");
 CloseHandle(thread); CloseHandle(call.ready); CloseHandle(call.go); CloseHandle(call.done);
 call.ready=call.go=call.done=nullptr;
}
static void OwnedOracle() {
 current="owned environment without prior shadow capture"; ++cases;
 e::Stop(); Require(e::Start({delta,73,true,false}),"start enabled environment without shadow capture");
 OwnedFixture f; f.list[3]=1; f.owner_vt[0x24/4]=Fn(&OwnedPolicy);
 const std::vector<U> candidates{A(f.owners[0])};
 kntwr_sweep::WorkerScene scene;
 Require(kntwr_sweep::PrepareScene(scene,A(f.model),delta,73),"freeze actual native grid and polygon rings");
 Equal(3,static_cast<U>(scene.owners.size()),"scene imports all three native owners");
 Equal(12,static_cast<U>(scene.edges.size()),"scene imports all twelve native polygon edges");
 e::WorkerContext c,other;
 Require(e::PrepareWorker(c,scene) && e::PrepareWorker(other,scene),"prepare independent owner contexts");
 observed={}; RefusedOwned(c,f,candidates,"prepared context alone cannot authorize owner entry");
 const uint64_t token=e::BeginOwned(c); Require(token!=0,"begin owner scope without legacy initialization");
 Require(!e::BeginOwned(c),"nested owner scope refused");
 Require(!e::BeginOwned(other),"concurrent second context refused");
 RefusedOwned(other,f,candidates,"owner token cannot authorize another context");
 e::EndOwned(other,token); e::EndOwned(c,token+1);
 CompareOwned(c,f,candidates,"unattached in-bounds owner acquisition without shadow capture");
 Equal(A(f.owners[0]),Get<U>(f.agent,0x10),"owned path actually acquires containing polygon");
 Equal(1,owned_policy_calls,"owned path executes the live candidate policy");
 Equal(0,observed.event_count,"ordinary acquisition invents no native callback");
 B before[sizeof(f.agent)]; std::memcpy(before,f.agent,sizeof(before));
 OwnedThread unauthorized{&c,&f,&candidates,OwnedThreadMode::Unauthorized,token};
 OnOwnedThread(unauthorized);
 Require(!unauthorized.token && !unauthorized.entered,"nonowner thread cannot begin or execute active scope");
 Require(!std::memcmp(before,f.agent,sizeof(before)),"nonowner thread leaves live receiver untouched");
 Put<U>(f.agent,0x10,0);
 OwnedProbe probe{&c,f.agent,&candidates,token};
 notification_agent=f.agent; observed={}; owned_probe=&probe; e::Result reentrant{}; ResetFp();
 const bool reentrant_ok=e::EnvOwned(c,f.agent,candidates,reentrant); owned_probe=nullptr;
 Require(reentrant_ok && probe.attempted,"real owner policy reaches reentrant entry probe");
 Require(probe.begin_refused && probe.env_refused && probe.prepare_refused && probe.stop_refused,"callback rejects nested ownership, environment, preparation and teardown");
 Equal(A(f.owners[0]),Get<U>(f.agent,0x10),"reentrant refusal preserves outer owner acquisition");
 Put<U>(f.agent,0x10,0);
 CompareOwned(c,f,candidates,"scope survives foreign and reentrant End attempts");
 e::EndOwned(c,token); RefusedOwned(c,f,candidates,"matching End revokes owner entry");
 Put<U>(f.agent,0x10,0); f.Air(0,-1); notification_agent=f.agent; observed={}; ResetFp();
 OwnedThread migrated{&c,&f,&candidates,OwnedThreadMode::Migrate,0};
 OnOwnedThread(migrated);
 Require(migrated.token && migrated.token!=token && migrated.entered,"quiescent owner scope migrates to another thread");
 Equal(A(f.owners[0]),Get<U>(f.agent,0x10),"migrated owner attaches containing polygon");
 Equal(0,Get<B>(f.agent,0xB4),"migrated owner lands live receiver");
 Equal(1,observed.event_count,"migrated owner replays one native transition");
 Equal(static_cast<U>(e::EventKind::Land),static_cast<U>(observed.events[0].kind),"migrated transition is Land");
 Equal(Fn(&Land),observed.events[0].target,"migrated transition invokes actual receiver vtable");
 const uint64_t returned=e::BeginOwned(c); Require(returned!=0,"quiescent ownership migrates back to original thread");
 Put<U>(f.agent,0x10,0); f.Air(0,-3); f.Surface(-1,1);
 const std::vector<U> empty;
 CompareOwned(c,f,empty,"owned notification and secondary callback match mapped original");
 Equal(1,Get<B>(f.agent,0xB5),"owned surface crossing publishes secondary state");
 Equal(2,observed.event_count,"owned surface crossing replays notification then secondary");
 Equal(static_cast<U>(e::EventKind::Notification),static_cast<U>(observed.events[0].kind),"owned notification precedes transition");
 Equal(static_cast<U>(e::EventKind::Secondary),static_cast<U>(observed.events[1].kind),"owned secondary follows notification");
 OwnedThread stopped{&c,&f,&candidates,OwnedThreadMode::Stop,0}; OnOwnedThread(stopped);
 RefusedOwned(c,f,candidates,"Stop revokes an outstanding token on another thread");
 Require(!e::BeginOwned(c),"stopped environment cannot open owner scope");
 e::EndOwned(c,returned);
 Require(e::Start({delta,73,true,false}),"restart same generation creates fresh owner lifecycle");
 Require(!e::BeginOwned(c),"same-generation restart rejects stale prepared context");
 RefusedOwned(c,f,candidates,"stale context cannot execute after restart");
 Require(e::PrepareWorker(c,scene),"reprepare context in restarted lifecycle");
 const uint64_t fresh=e::BeginOwned(c); Require(fresh && fresh!=returned,"fresh prepared context gets new owner token");
 e::EndOwned(c,returned);
 Put<B>(f.agent,0xB4,0); Put<B>(f.agent,0xB5,0); Put<U>(f.agent,0x10,0); f.Position(0,0,0);
 CompareOwned(c,f,candidates,"stale token cannot end restarted owner scope");
 e::EndOwned(c,fresh); e::Stop();
}
static void OwnedMutationEpochOracle() {
 current="actual ordered policy mutation epochs"; ++cases;
 Require(e::Start({delta,74,true,false}),"start mutation-epoch lifecycle without shadow capture");
 OwnedFixture first,second; second.Position(4,0,0);
 first.owner_vt[0x24/4]=delta+0x447880; first.eligible_vt[0]=delta+0x54E920;
 kntwr_sweep::WorkerScene scene;
 Require(kntwr_sweep::PrepareScene(scene,A(first.model),delta,74),"freeze real geometry for mutation epochs");
 e::WorkerContext c; const uint64_t initial_epoch=e::OwnedMutationEpoch(c);
 Require(e::PrepareWorker(c,scene),"prepare mutation-epoch context");
 Require(e::OwnedMutationEpoch(c)==initial_epoch,"worker preparation does not report a native mutation");
 const std::vector<U> first_candidate{A(first.owners[0])},second_candidate{A(first.owners[1])};
 const uint64_t token=e::BeginOwned(c); Require(token!=0,"begin pure owner scope");
 OwnedThread foreign{&c,&second,&second_candidate,OwnedThreadMode::Unauthorized,token};
 OnOwnedThread(foreign);
 Require(!foreign.token && !foreign.entered,"owner scope does not authorize another thread");
 Require(e::OwnedMutationEpoch(c)==initial_epoch,"begin and foreign admission do not report native mutations");
 CompareOwned(c,first,first_candidate,"first ordinary receiver consumes mapped pure policy");
 Equal(A(first.owners[0]),Get<U>(first.agent,0x10),"first ordinary result attaches correct owner");
 Require(e::OwnedMutationEpoch(c)==initial_epoch,"first closed getter acquisition preserves captured suffix epoch");
 CompareOwned(c,second,second_candidate,"second ordinary receiver consumes mapped pure policy");
 Equal(A(first.owners[1]),Get<U>(second.agent,0x10),"second ordinary result attaches distinct owner");
 Require(e::OwnedMutationEpoch(c)==initial_epoch,"second closed getter acquisition preserves captured suffix epoch");
 e::EndOwned(c,token);
 Put<U>(first.agent,0x10,0); Put<U>(second.agent,0x10,0);
 Require(e::PrepareWorker(c,scene),"same-build preparation remains valid");
 Require(e::OwnedMutationEpoch(c)==initial_epoch,"End and same-build preparation preserve mutation epoch");
 first.owner_vt[0x24/4]=Fn(&OwnedPolicy);
 const uint64_t opaque=e::BeginOwned(c); Require(opaque!=0,"opaque policy retains real ordered owner capability");
 const uint64_t opaque_epoch=e::OwnedMutationEpoch(c);
 CompareOwned(c,first,first_candidate,"opaque actual Eligible override executes through ordered owner");
 Equal(1,owned_policy_calls,"opaque override really executes and supplies owner decision");
 Require(e::OwnedMutationEpoch(c)==opaque_epoch+1,"one actual opaque Eligible call advances captured suffix epoch once");
 first.owner_vt[0x24/4]=delta+0x447880; first.eligible_vt[0]=Fn(&Eligible);
 const uint64_t active_epoch=e::OwnedMutationEpoch(c);
 CompareOwned(c,first,first_candidate,"opaque actual Active override executes on retained owner");
 Equal(0,observed.event_count,"retained owner invokes no transition");
 Require(e::OwnedMutationEpoch(c)==active_epoch+1,"one actual opaque Active call advances captured suffix epoch once");
 first.eligible_vt[0]=delta+0x54E920; Put<U>(first.agent,0x10,0);
 const uint64_t pure_epoch=e::OwnedMutationEpoch(c);
 CompareOwned(c,first,first_candidate,"pure receiver still executes after opaque callback without rescan");
 CompareOwned(c,second,second_candidate,"later pure receiver still executes after opaque callback without rescan");
 Require(e::OwnedMutationEpoch(c)==pure_epoch,"pure suffix does not inherit earlier opaque callback classification");
 e::EndOwned(c,opaque);
 Put<U>(first.agent,0x10,0); Put<B>(first.agent,0xB4,1); Put<B>(first.agent,0xB5,1);
 const uint64_t landing=e::BeginOwned(c); Require(landing!=0,"begin callback and short-circuit owner scope");
 const uint64_t landing_epoch=e::OwnedMutationEpoch(c);
 CompareOwned(c,first,first_candidate,"B4+B5 early return executes without native policy");
 Require(e::OwnedMutationEpoch(c)==landing_epoch,"callback-free early return preserves mutation epoch");
 Put<B>(first.agent,0xB5,0); first.Air(0,-1);
 CompareOwned(c,first,first_candidate,"real opaque landing callback executes");
 Equal(1,observed.event_count,"landing actually invokes native callback");
 Require(e::OwnedMutationEpoch(c)==landing_epoch+1,"one actual native landing callback advances captured suffix epoch once");
 Put<U>(second.agent,0x10,0);
 CompareOwned(c,second,second_candidate,"ordinary receiver executes after native event without rescan");
 Require(e::OwnedMutationEpoch(c)==landing_epoch+1,"later closed getter does not repeat prior native event epoch");
 e::EndOwned(c,landing);
 const uint64_t callback_epoch=e::OwnedMutationEpoch(c);
 e::Stop();
 Require(e::Start({delta,74,true,false}),"restart mutation lifecycle at identical scene generation");
 Require(!e::BeginOwned(c),"stale prepared context cannot regain owner scope after restart");
 RefusedOwned(c,second,second_candidate,"stale same-generation context cannot execute after callback lifecycle");
 Require(e::PrepareWorker(c,scene),"fresh lifecycle preparation restores owner context");
 const uint64_t fresh=e::BeginOwned(c); Require(fresh!=0,"fresh lifecycle opens owner scope");
 Require(e::OwnedMutationEpoch(c)==callback_epoch,"Stop, restart, preparation and Begin retain the context mutation epoch");
 e::EndOwned(c,fresh); e::Stop();
}
int main(int argc,char** argv) {
 Require(argc==2,"usage: native_env_oracle Napoleon.exe"); Map(argv[1]); OwnedOracle(); OwnedMutationEpochOracle(); e::Start({delta,1,true,true});
 current="exact activation scratch after a larger scene";
 work.Prepare(65537);
 Equal(65537,static_cast<U>(work.fifo.capacity()),"FIFO retains the complete owner domain");
 Equal(65536,static_cast<U>(work.touched.capacity()),"touched list bounded by native low-u16 domain");
 work.Prepare(3);
 Equal(3,static_cast<U>(work.fifo.capacity()),"new activation releases prior large FIFO capacity");
 Equal(3,static_cast<U>(work.touched.capacity()),"new activation releases prior large touched capacity");
 for(rounding=0;rounding<4;++rounding) { Cases(); TerrainOracle(); }
 Equal(3,static_cast<U>(work.fifo.capacity()),"all native differential cases use exact owner-domain FIFO without growth");
 Equal(3,static_cast<U>(work.touched.capacity()),"low-u16 aliases and two-hop traversal use exact touched capacity");
 HighIdentityOracle();
 rounding=0; ShadowOracle(); TargetOracle(); ResetFp(); VirtualFree(image,0,MEM_RELEASE);
 std::printf("environment mapped-original oracle: %u cases, %u checks; transition trace uses synthetic recording vtables, no gameplay/RNG equivalence claim\n",cases,checks); return 0;
}
