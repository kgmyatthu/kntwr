#include "../src/render/native_vegetation_trace.h"
#include "../src/render/native_memory_trace.h"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

namespace {
namespace veg = kntwr_vegetation_trace;
using U = uint32_t;
using B = uint8_t;
U delta;
U V(U va) { return delta+va; }
B* At(U va) { return reinterpret_cast<B*>(V(va)); }
template<class T> U Ptr(T* p) { return reinterpret_cast<U>(p); }
void Require(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr,"vegetation oracle: %s\n",why); std::exit(1); }
}
void Bytes(U va, std::initializer_list<B> data) { std::memcpy(At(va),data.begin(),data.size()); }
void Put(U va, U value) { std::memcpy(At(va),&value,4); }
void Redirect(U va, U fn) { *At(va) = 0xe9; Put(va+1,fn-V(va)-5); }
struct Event { U category, owner, kind, base, size, flags; };
Event events[256];
U used, open, faults, lastFault, completed, hr, texture;
bool tryRemove;
void Record(Event e) {
    Require(used < _countof(events),"bounded fixture");
    events[used++] = e;
}
bool Has(U category, U owner, U kind, U base, U size, U flags) {
    for (U i=0; i<used; ++i) {
        const auto& e = events[i];
        if (e.category == category && e.owner == owner && e.kind == kind && e.base == base && e.size == size && e.flags == flags) return true;
    }
    return false;
}
using Unary = U (__fastcall*)(U);
using WithArg = U (__fastcall*)(U,U,U);
U __fastcall Setup(U, U, U, U) {
    return reinterpret_cast<WithArg>(At(0x11a2d68))(Ptr(&hr),0,texture);
}
U __cdecl Load(U,U) {
    return reinterpret_cast<Unary>(At(0x10a68f9))(texture);
}
struct Pin { U va, count; B bytes[8]; };
constexpr Pin pins[] = {
    {0xee8d0a,5,{0xe8,0x31,0x86,0x9e,0xff}}, {0xee8e63,7,{0x8d,0x8c,0x24,0x90,0,0,0}},
    {0x10a6900,8,{0x8b,0x4c,0x24,0x0c,0x8d,0x54,0x24,0x18}}, {0x115b562,5,{0xe8,0xb9,0x5f,8,0}},
    {0x11940bd,5,{0xff,0x52,0x5c,0x8b,0x16}}, {0x11a2d6c,5,{0xe8,0x2f,0xec,0xf9,0xff}},
    {0x11e4d50,5,{0x53,0x55,0x56,0x8b,0xf1}}, {0x11e72f0,6,{0x56,0x8b,0xf1,0x8d,0x4e,0x54}},
    {0x11f39f0,6,{0x55,0x8b,0xec,0x83,0xec,0x0c}}, {0x11f47f0,6,{0x83,0xec,0x5c,0x53,0x8b,0xd9}},
    {0x121582e,5,{0xe8,0xfd,0xd7,2,0}}, {0x1215933,6,{0x89,0x93,0xa8,1,0,0}},
    {0x1227f44,5,{0xe8,0xc7,0x8a,0xfa,0xff}}
};
void Stock() {
    for (const auto& p : pins) Require(!std::memcmp(At(p.va),p.bytes,p.count),"stock instructions restored");
}
constexpr U size = 0x1100000;
void Prepare() {
    auto* image = VirtualAlloc(nullptr,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    Require(image != nullptr,"allocate synthetic image");
    delta = Ptr(image)-0x400000;
    for (const auto& p : pins) std::memcpy(At(p.va),p.bytes,p.count);
    const U types[][2] = {{0x1426064,0x1238cc0},{0x141d634,0x1237840},{0x141d93c,0x12388d0},
                          {0x141dd98,0x12391a0},{0x141e084,0x1239690},{0x141e37c,0x1237160},
                          {0x141e514,0x1237160},{0x141e800,0x1237160}};
    for (const auto& t : types) { Put(t[0]+0x5c,V(t[1])); Redirect(t[1],Ptr(&Setup)); }
    // Real x86 call/return shapes, including the original callee-popped arguments.
    Bytes(0x11d0a10,{0x8b,0xc1,0xc2,8,0}); Bytes(0x1227f40,{0x6a,0,0x6a,0}); Bytes(0x1227f49,{0xc3});
    Bytes(0x11e1520,{0x8b,0xc1,0xc2,4,0}); Bytes(0x115b560,{0x6a,0}); Bytes(0x115b567,{0xc3});
    Bytes(0x11e4d55,{0x5e,0x5d,0x5b,0xc3}); Bytes(0x11e72f6,{0x5e,0xc3});
    Bytes(0x11f39f6,{0xc9,0xc2,4,0}); Bytes(0x11f47f6,{0x5b,0x83,0xc4,0x5c,0xc2,4,0});
    Bytes(0x121592e,{0x53,0x8b,0xd9,0x33,0xd2}); Bytes(0x1215939,{0x5b,0xc3});
    Bytes(0x1215827,{0x53,0x56,0x8b,0xd9,0x8b,0xf2,0x90}); Bytes(0x1215833,{0x5e,0x5b,0xc3}); Bytes(0x1243030,{0xc3});
    Bytes(0x11940b4,{0x56,0x8b,0xf1,0x8b,0x16,0x6a,0,0x6a,0}); Bytes(0x11940c2,{0x5e,0xc3});
    Bytes(0x11a2d68,{0xff,0x74,0x24,4}); Bytes(0x11a2d71,{0xc2,4,0}); Bytes(0x11419a0,{0x8b,1,0xc2,4,0});
    Bytes(0xee8d03,{0x55,0x8b,0xe9,0x6a,1,0x6a,0}); Bytes(0xee8d0f,{0x83,0xc4,8,0x5d,0xc3});
    Bytes(0xee8e60,{0x55,0x8b,0xe9}); Bytes(0xee8e6a,{0x5d,0xc3}); Redirect(0x8d1340,Ptr(&Load));
    Bytes(0x10a68f9,{0x83,0xec,0x18,0x89,0x4c,0x24,0x0c}); Bytes(0x10a6908,{0x8b,0xc1,0x83,0xc4,0x18,0xc3});
    DWORD old;
    Require(!!VirtualProtect(image,size,PAGE_EXECUTE_READ,&old),"protect fixture");
    Require(!!FlushInstructionCache(GetCurrentProcess(),image,size),"flush fixture");
}
void Change(U va, B value) {
    DWORD old, ignored;
    Require(!!VirtualProtect(At(va),1,PAGE_EXECUTE_READWRITE,&old),"open pin");
    *At(va) = value;
    Require(!!VirtualProtect(At(va),1,old,&ignored),"close pin");
    Require(!!FlushInstructionCache(GetCurrentProcess(),At(va),1),"flush pin");
}
void Grass() {
    U root[0xec/4]{}, child[12]{}, mesh[0x538/4]{}, cell[3]{}, work[10]{}, verts[24]{}, indices[3]{};
    const U g = Ptr(root), c = Ptr(child), m = Ptr(mesh);
    root[0] = V(0x1425fb4); root[1] = V(0x1425fd0);
    root[0x58/4] = Ptr(cell); root[0x5c/4] = 1; root[0x60/4] = Ptr(&c); root[0x64/4] = 1;
    root[0x6c/4] = 2; root[0x70/4] = 1; root[0x74/4] = Ptr(work);
    child[2] = Ptr(cell); child[11] = m;
    mesh[0] = V(0x1426064); mesh[1] = V(0x1426168); mesh[0x504/4] = 1;
    mesh[0x52c/4] = Ptr(verts); mesh[0x530/4] = 4; mesh[0x54/4] = Ptr(indices); mesh[0x58/4] = 6;
    tryRemove = true;
    const U mode = _mm_getcsr();
    SetLastError(0x9876);
    Require(reinterpret_cast<Unary>(At(0x1227f40))(g) == g,"grass ctor return");
    Require(GetLastError() == 0x9876 && _mm_getcsr() == mode && !tryRemove,"observer preserves LastError and MXCSR");
    Require(!faults && Has(veg::Grass,g,veg::GrassVertices,Ptr(verts),96,veg::Owned) &&
            Has(veg::Grass,g,veg::GrassIndices,Ptr(indices),12,veg::Owned) &&
            Has(veg::Grass,g,veg::GrassWorkA,Ptr(work),40,veg::Owned|veg::Capacity),"mesh byte strides and reserved capacity");
    const U before = completed;
    auto use = reinterpret_cast<WithArg>(At(0x11f39f0));
    use(g,0,0);
    Require(completed == before,"first use after constructor is not a new observation");
    reinterpret_cast<Unary>(At(0x11e4d50))(g);
    use(g,0,0); use(g,0,0);
    Require(completed == before+2 && !faults,"destruction allows one recovery for a reused address");
    root[0x70/4] = 3;
    reinterpret_cast<Unary>(At(0x1227f40))(g);
    Require(faults == 1 && lastFault == veg::BadCount,"reject vector count beyond capacity");
    root[0x70/4] = 1; mesh[0] = V(0x141d634);
    reinterpret_cast<Unary>(At(0x1227f40))(g);
    Require(faults == 2 && lastFault == veg::BadType,"reject an unrelated mesh class");
}
void Trees() {
    U root[0x24c/4]{}, model[0xe0/4]{}, sdk[0xf8/4]{}, instance[0x140/4]{}, compact[10]{}, q[16]{}, scratch[5]{};
    const U t = Ptr(root), a = t+0x88, p = Ptr(model), obj = Ptr(instance), row[] = {0,0,obj};
    root[0] = V(0x141ef28); root[0x54/4] = V(0x141e68c);
    Require(reinterpret_cast<Unary>(At(0x115b560))(t) == t,"tree ctor return");
    root[0x7c/4] = 1; root[0x80/4] = 1; root[0x84/4] = Ptr(row);
    root[0x90/4] = 1; root[0x94/4] = 1; root[0x98/4] = Ptr(&p);
    model[0x14/4] = Ptr(sdk); sdk[0] = V(0x1444040);
    model[0x1c/4] = 1; model[0x20/4] = 1; model[0x24/4] = Ptr(&obj);
    model[0xd4/4] = 2; model[0xd8/4] = 1; model[0xdc/4] = Ptr(compact);
    instance[0] = V(0x135fb0c); instance[0xcc/4] = V(0x141d1fc);
    q[0] = a; q[9] = 1; q[10] = 1; q[11] = Ptr(scratch);
    reinterpret_cast<void (__fastcall*)(U,U)>(At(0x1215827))(a,Ptr(q));
    root[(0x88+0x1a8)/4] = 7;
    reinterpret_cast<Unary>(At(0x121592e))(a);
    Require(root[(0x88+0x1a8)/4] == 0 && faults == 2,"finalization replays count store");
    Require(Has(veg::Trees,t,veg::Instance,obj,0x140,veg::Owned) && Has(veg::Trees,t,veg::Instance,obj,0x140,veg::Alias) &&
            Has(veg::Trees,t,veg::CompactInstances,Ptr(compact),40,veg::Owned|veg::Capacity) &&
            Has(veg::Trees,t,veg::QuadEntries,Ptr(scratch),20,veg::Owned|veg::Capacity|veg::Temporary),"tree alias vs compact and transient storage");
    reinterpret_cast<Unary>(At(0x11e72f0))(t);
    reinterpret_cast<WithArg>(At(0x11f47f0))(t+0x54,0,0);
    Require(!open && faults == 2,"tree first-use recovery");
}
void Textures() {
    U container[8]{}, bitmap[10]{}, pixels[6]{}, material = V(0x1426064);
    const U b = Ptr(container), m = Ptr(&material);
    container[7] = Ptr(bitmap); bitmap[0] = V(0x1358b58); bitmap[5] = 3; bitmap[6] = 2; bitmap[7] = 6; bitmap[8] = Ptr(pixels);
    texture = 0x193000;
    Require(reinterpret_cast<Unary>(At(0xee8d03))(b) == texture,"decode return");
    reinterpret_cast<Unary>(At(0xee8e60))(b);
    Require(Has(veg::Grass,b,veg::Pixels,Ptr(pixels),24,veg::Owned) &&
            Has(veg::Grass,b,veg::DecodeTexture,texture,0,0),"persistent CPU bitmap and temporary NULLREF identity");
    auto apply = reinterpret_cast<Unary>(At(0x11940b4));
    Require(!apply(m) && Has(veg::Grass,m,veg::EffectTexture,texture,0,0),"grass assignment");
    material = V(0x141e800);
    Require(!apply(m) && Has(veg::Other,m,veg::EffectTexture,texture,0,0),"same resource shared with other material");
    material = V(0x141d634);
    Require(!apply(m) && Has(veg::Trees,m,veg::EffectTexture,texture,0,0),"tree assignment");
    const U before = used;
    hr = 0x80004003;
    Require(apply(m) == hr && used == before,"failed assignment is not use");
    hr = 0; texture = 0;
    Require(!apply(m) && used == before,"null unbind is not use");
}
}
namespace kntwr_memory_trace {
uint64_t Begin(U, U, U) {
    Require(!open,"unexpected nested walk");
    open = completed+1;
    if (tryRemove) { tryRemove = false; Require(!veg::Remove(),"must not detach in callback"); }
    _mm_setcsr(0x3f80); SetLastError(191);
    return open;
}
void End(uint64_t span, U result) {
    Require(span == open && (!result || result == lastFault),"balanced walk result");
    ++completed; open = 0;
}
void Range(U c,U o,U k,U p,U n,U f) { Require(open != 0,"range outside snapshot"); Record({c,o,k,p,n,f}); }
void Relation(U c,U o,U resource,U kind) { Record({c,o,kind,resource,0,0}); }
void Fault(U,U,U reason) { ++faults; lastFault = reason; }
}
int main() {
    Prepare();
    Change(0x1227f44,0xcc);
    Require(!veg::Install(delta) && *At(0x1227f44) == 0xcc,"late pin mismatch refuses publication");
    Change(0x1227f44,0xe8); Stock();
    const B setup = *At(0x1426064+0x5c);
    Change(0x1426064+0x5c,B(setup^1));
    Require(!veg::Install(delta),"material method pin mismatch refuses publication");
    Change(0x1426064+0x5c,setup); Stock();
    Require(veg::Install(delta) && !veg::Install(delta),"single owner installation");
    Grass(); Trees(); Textures();
    Require(!open && faults == 2,"no silent fixture faults");
    Change(0x11940bd,0xcc);
    Require(!veg::Remove() && *At(0x11940bd) == 0xcc && *At(0x1227f44) == 0xe9,"foreign instruction survives failed detach");
    Change(0x11940bd,0xe9);
    Require(veg::Remove() && veg::Remove(),"idempotent removal"); Stock();
    MEMORY_BASIC_INFORMATION info{};
    for (const auto& p : pins) Require(VirtualQuery(At(p.va),&info,sizeof(info)) && info.Protect == PAGE_EXECUTE_READ,"protection restored");
    VirtualFree(At(0x400000),0,MEM_RELEASE);
    std::printf("vegetation ownership: %u snapshots, %u range/relation records\n",completed,used);
    return 0;
}
