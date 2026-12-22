#include "native_vegetation_trace.h"
#include "native_memory_trace.h"
#include "../core/kntwr_entry_patch.h"
#include "../core/kntwr_guard.h"
#include <cstdlib>

namespace kntwr_vegetation_trace {
namespace {
namespace trace = kntwr_memory_trace;
using B = uint8_t;
static_assert(sizeof(void*) == 4);
U bias;
volatile LONG busy;
bool installed;

struct Material { U table, size, setup; };
constexpr Material materials[] = {
    {0x1426064,0x538,0x1238cc0}, {0x141d634,0xe10,0x1237840}, {0x141d93c,0xd84,0x12388d0},
    {0x141dd98,0xdb0,0x12391a0}, {0x141e084,0xd8c,0x1239690},
    {0x141e37c,0x79c,0x1237160}, {0x141e514,0x7e4,0x1237160}
};
U Word(U p) { return *reinterpret_cast<const U*>(p); }
const Material* Class(U table) {
    for (const auto& m : materials) if (table == bias+m.table) return &m;
    return nullptr;
}
bool Extent(U p, U n) { return p >= 0x10000 && !(p & 3) && n && n-1 <= UINT32_MAX-p; }
struct Vector { U capacity, count, data; };
struct Walk {
    U category, owner, left = 1u << 20, error = 0;
    bool Fail(U reason) { error = reason; return false; }
    bool Block(U kind, U p, U bytes, U flags = Owned) {
        if (!Extent(p,bytes)) return Fail(BadRange);
        if (!left) return Fail(WalkLimit);
        --left;
        trace::Range(category,owner,kind,p,bytes,flags);
        return true;
    }
    bool Array(U kind, U p, U count, U stride, U flags = Owned) {
        if (!count) return !p || Fail(BadRange);
        if (count > (1u<<28)/stride) return Fail(BadCount);
        return Block(kind,p,count*stride,flags);
    }
    bool Vec(U kind, U at, U stride, Vector& v, U extra = 0) {
        memcpy(&v,reinterpret_cast<const void*>(at),sizeof(v));
        if (v.count > v.capacity) return Fail(BadCount);
        return Array(kind,v.data,v.capacity,stride,Owned|Capacity|extra);
    }
    bool GrassObjects() {
        const U g = owner;
        if (!Extent(g,0xec) || Word(g) != bias+0x1425fb4 || Word(g+4) != bias+0x1425fd0) return Fail(BadType);
        const U n = Word(g+0x64), cells = Word(g+0x58), children = Word(g+0x60);
        if (!n || n > 4096 || n != Word(g+0x5c)) return Fail(BadCount);
        Vector v;
        if (!Block(GrassRoot,g,0xec) || !Array(GrassCells,cells,n,12) || !Array(GrassPointers,children,n,4) ||
            !Vec(GrassWorkA,g+0x6c,20,v) || !Vec(GrassWorkB,g+0x7c,20,v) || !Vec(GrassPairs,g+0x8c,8,v) ||
            !Vec(GrassLayerPointers,g+0x9c,4,v)) return false;
        for (U i=0; i<v.count; ++i) if (!Block(GrassLayer,Word(v.data+4*i),0x88)) return false;
        for (U i=0; i<n; ++i) {
            const U c = Word(children+4*i);
            if (!Extent(c,0x30) || Word(c+8) != cells+12*i) return Fail(BadRange);
            const U m = Word(c+0x2c);
            if (!Extent(m,0x538) || Word(m) != bias+0x1426064 || Word(m+4) != bias+0x1426168) return Fail(BadType);
            const U quads = Word(m+0x504);
            if (!quads || quads > 65536 || Word(m+0x530) != 4*quads || Word(m+0x58) != 6*quads) return Fail(BadCount);
            if (!Block(GrassChild,c,0x30) || !Block(GrassMesh,m,0x538) ||
                !Array(GrassVertices,Word(m+0x52c),4*quads,24) || !Array(GrassIndices,Word(m+0x54),6*quads,2)) return false;
        }
        return true;
    }
    bool ModelObjects(U p) {
        if (!Extent(p,0xe0)) return Fail(BadRange);
        const U sdk = Word(p+0x14);
        if (!Extent(sdk,0xf8) || Word(sdk) != bias+0x1444040) return Fail(BadType);
        Vector instances, compact, meshes;
        if (!Block(Model,p,0xe0) || !Block(SpeedTree,sdk,0xf8) || !Vec(InstancePointers,p+0x1c,4,instances) ||
            !Vec(CompactInstances,p+0xd4,20,compact) || !Vec(MeshPointers,p+0x2c,4,meshes)) return false;
        for (U i=0; i<instances.count; ++i) {
            const U obj = Word(instances.data+4*i);
            if (!Extent(obj,0x140) || Word(obj) != bias+0x135fb0c || Word(obj+0xcc) != bias+0x141d1fc) return Fail(BadType);
            if (!Block(Instance,obj,0x140)) return false;
        }
        for (U i=0; i<meshes.count; ++i) {
            const U obj = Word(meshes.data+4*i);
            if (!Extent(obj,4)) return Fail(BadRange);
            const auto* type = Class(Word(obj));
            if (!type || type == materials) return Fail(BadType);
            if (!Block(TreeMesh,obj,type->size)) return false;
            Vector indices;
            if (type->table == 0x141e514 && !Vec(BillboardIndices,obj+0x7a8,4,indices)) return false;
        }
        return true;
    }
    bool TreeOwner() {
        return (Extent(owner,0x24c) && Word(owner) == bias+0x141ef28 && Word(owner+0x54) == bias+0x141e68c) || Fail(BadType);
    }
    bool TreeObjects() {
        const U n = owner+0x54, a = owner+0x88;
        if (!TreeOwner()) return false;
        Vector v, index, models;
        if (!Block(TreeRoot,owner,0x24c) || !Vec(TreeEntries,n+8,8,v) || !Vec(TreeIndex,n+0x28,12,index) ||
            !Vec(ModelPointers,a+8,4,models) || !Vec(QuadPointers,a+0x1a4,4,v)) return false;
        for (U i=0; i<models.count; ++i) if (!ModelObjects(Word(models.data+4*i))) return false;
        // N's secondary index aliases P's instances. Never charge its entries as second objects.
        for (U i=0; i<index.count; ++i) {
            const U row = index.data+12*i, model = Word(row), slot = Word(row+4), obj = Word(row+8);
            if (model >= models.count) return Fail(BadCount);
            const U p = Word(models.data+4*model);
            if (slot >= Word(p+0x20) || Word(Word(p+0x24)+4*slot) != obj) return Fail(BadRange);
            if (!Block(Instance,obj,0x140,Alias)) return false;
        }
        return true;
    }
    bool Scratch(U q, U depth = 0) {
        if (depth >= 24) return Fail(WalkLimit);
        if (!Extent(q,0x40) || Word(q) != owner+0x88) return Fail(BadRange);
        Vector v;
        if (!Block(Quad,q,0x40,Owned|Temporary) || !Vec(QuadEntries,q+0x24,20,v,Temporary)) return false;
        for (U i=0; i<4; ++i) {
            const U child = Word(q+0x30+4*i);
            if (child && !Scratch(child,depth+1)) return false;
        }
        return true;
    }
    bool Map(U obj) {
        if (!Extent(obj,0x28) || (Word(obj) != bias+0x131b6ec && Word(obj) != bias+0x1358b58)) return Fail(BadType);
        const U w = Word(obj+0x14), h = Word(obj+0x18), count = Word(obj+0x1c);
        if (!w || !h || uint64_t(w)*h != count) return Fail(BadCount);
        return Block(Bitmap,obj,0x28) && Array(Pixels,Word(obj+0x20),count,4);
    }
};

// A bounded set of seen roots only; addresses are forgotten on destruction. Heap/resource lifetimes live offline.
volatile LONG seen[2][32];
bool First(U category, U obj, bool erase) {
    auto& slots = seen[category-1];
    for (auto& s : slots) if (U(s) == obj) {
        if (erase) _InterlockedCompareExchange(&s,0,LONG(obj));
        return false;
    }
    if (erase) return false;
    for (auto& s : slots) {
        const U old = U(_InterlockedCompareExchange(&s,LONG(obj),0));
        if (!old || old == obj) return !old;
    }
    trace::Fault(category,obj,OwnerLimit);
    return false;
}
bool Snapshot(U category, U obj, U kind, U extra = 0) {
    Walk walk{category,obj};
    const auto span = trace::Begin(category,obj,kind);
    ++kntwr::probeDepth;
    __try {
        if (kind == BitmapLoad) walk.Map(Word(obj+0x1c));
        else if (kind == Quad) { if (walk.TreeOwner()) walk.Scratch(extra); }
        else if (kind != Destroy) {
            if (category == Grass) walk.GrassObjects();
            else walk.TreeObjects();
        }
    } __except(GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        walk.error = ReadFault;
    }
    --kntwr::probeDepth;
    if (walk.error) trace::Fault(category,obj,walk.error);
    trace::End(span,walk.error);
    return !walk.error;
}
struct Scope { U owner, table; };
struct Scopes {
    Scope stack[16];
    U depth;
    void Push(U value, U table = 0) {
        if (depth < _countof(stack)) stack[depth] = {value,table};
        else trace::Fault(Unknown,value,ScopeLimit);
        ++depth;
    }
    Scope Top() const { return depth && depth <= _countof(stack) ? stack[depth-1] : Scope{}; }
};
__declspec(thread) Scopes currentMaterial, currentBitmap;
struct Regs { U edi, esi, ebp, sp, ebx, edx, ecx, eax; };
enum Action { NewGrass=1, NewTree, FinalTree, UseGrass, UseTree, DropGrass, DropTree, QuadBuilt,
              MapEnter, MapLeave, MapComplete, Decode, MatEnter, MatLeave, Assigned };
void __cdecl Observe(U action, const Regs* r) {
    const U category = action == NewGrass || action == UseGrass || action == DropGrass ? Grass : Trees;
    switch (action) {
    case NewGrass: case NewTree:
        if (Snapshot(category,r->eax,Construct) && category == Grass) First(category,r->eax,false);
        break;
    case FinalTree:
        if (Snapshot(Trees,r->ebx-0x88,Finalize)) First(Trees,r->ebx-0x88,false);
        break;
    case UseGrass: case UseTree: {
        const U obj = category == Grass ? r->ecx : r->ecx-0x54;
        if (First(category,obj,false)) Snapshot(category,obj,Recover);
        break;
    }
    case DropGrass: case DropTree:
        First(category,r->ecx,true);
        Snapshot(category,r->ecx,Destroy);
        break;
    case QuadBuilt: Snapshot(Trees,r->ebx-0x88,Quad,r->esi); break;
    case MapEnter: currentBitmap.Push(r->ebp); break;
    case MapLeave: --currentBitmap.depth; break;
    case MapComplete: Snapshot(Grass,r->ebp,BitmapLoad); break;
    case Decode:
        if (const U obj = currentBitmap.Top().owner) trace::Relation(Grass,obj,r->ecx,DecodeTexture);
        break;
    case MatEnter: currentMaterial.Push(r->esi,r->edx); break;
    case MatLeave: --currentMaterial.depth; break;
    case Assigned: {
        // PUSHFD, CALL envelope and the action word are above PUSHAD's saved ESP.
        const U texture = Word(r->sp+12);
        if (LONG(r->eax) < 0 || !texture) break;
        const auto mat = currentMaterial.Top();
        const auto* type = Class(mat.table);
        trace::Relation(!mat.owner ? Unknown : !type ? Other : type == materials ? Grass : Trees,
                        mat.owner ? mat.owner : r->edi,texture,EffectTexture);
        break;
    }
    }
}

// Preserve the interrupted x86 machine state, including the game's floating point modes and LastError.
__declspec(naked) void Envelope() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        push dword ptr fs:[34h]
        and esp, -16
        sub esp, 512
        fxsave [esp]
        cld
        fninit
        push 1F80h
        ldmxcsr [esp]
        push ebp
        push dword ptr [ebp+40]
        call Observe
        add esp, 12
        fxrstor [esp]
        mov eax, [ebp-4]
        mov fs:[34h], eax
        mov esp, ebp
        popad
        popfd
        ret 4
    }
}
#define ENTER __asm pushfd __asm lock inc dword ptr [busy] __asm popfd
#define LEAVE __asm pushfd __asm lock dec dword ptr [busy] __asm popfd
#define NOTE(tag) __asm push tag __asm call Envelope
#define NEXT(target) LEAVE __asm jmp dword ptr [target]
U grassCtor, treeCtor, mapLoader, splitQuad, assignEffect;
U nextGrass, nextTree, nextFinal, nextUseGrass, nextUseTree, nextDropGrass, nextDropTree;
U nextQuad, nextMapLoad, nextMapDone, nextDecode, nextMaterial, nextAssign;
__declspec(naked) void GrassGate() {
    ENTER
    __asm call dword ptr [grassCtor]
    NOTE(NewGrass)
    NEXT(nextGrass)
}
__declspec(naked) void TreeGate() {
    ENTER
    __asm call dword ptr [treeCtor]
    NOTE(NewTree)
    NEXT(nextTree)
}
__declspec(naked) void FinalGate() {
    ENTER
    __asm mov [ebx+1a8h], edx
    NOTE(FinalTree)
    NEXT(nextFinal)
}
__declspec(naked) void UseGrassGate() {
    ENTER
    NOTE(UseGrass)
    __asm push ebp
    __asm mov ebp, esp
    __asm sub esp, 0ch
    NEXT(nextUseGrass)
}
__declspec(naked) void UseTreeGate() {
    ENTER
    NOTE(UseTree)
    __asm sub esp, 5ch
    __asm push ebx
    __asm mov ebx, ecx
    NEXT(nextUseTree)
}
__declspec(naked) void DropGrassGate() {
    ENTER
    NOTE(DropGrass)
    __asm push ebx
    __asm push ebp
    __asm push esi
    __asm mov esi, ecx
    NEXT(nextDropGrass)
}
__declspec(naked) void DropTreeGate() {
    ENTER
    NOTE(DropTree)
    __asm push esi
    __asm mov esi, ecx
    __asm lea ecx, [esi+54h]
    NEXT(nextDropTree)
}
__declspec(naked) void QuadGate() {
    ENTER
    __asm call dword ptr [splitQuad]
    NOTE(QuadBuilt)
    NEXT(nextQuad)
}
__declspec(naked) void MapLoadGate() {
    ENTER
    NOTE(MapEnter)
    __asm call dword ptr [mapLoader]
    NOTE(MapLeave)
    NEXT(nextMapLoad)
}
__declspec(naked) void MapDoneGate() {
    ENTER
    NOTE(MapComplete)
    __asm lea ecx, [esp+90h]
    NEXT(nextMapDone)
}
__declspec(naked) void DecodeGate() {
    ENTER
    __asm mov ecx, [esp+0ch]
    __asm lea edx, [esp+18h]
    NOTE(Decode)
    NEXT(nextDecode)
}
__declspec(naked) void MaterialGate() {
    ENTER
    NOTE(MatEnter)
    __asm call dword ptr [edx+5ch]
    NOTE(MatLeave)
    __asm mov edx, [esi]
    NEXT(nextMaterial)
}
__declspec(naked) void AssignGate() {
    ENTER
    __asm push dword ptr [esp]
    __asm call dword ptr [assignEffect]
    NOTE(Assigned)
    __asm lea esp, [esp+4]
    NEXT(nextAssign)
}
#undef ENTER
#undef LEAVE
#undef NOTE
#undef NEXT

struct Site {
    U va, size;
    B stock[8];
    void (*gate)();
    U* next;
};
constexpr Site sites[] = {
    {0xee8d0a,5,{0xe8,0x31,0x86,0x9e,0xff},MapLoadGate,&nextMapLoad},
    {0xee8e63,7,{0x8d,0x8c,0x24,0x90,0,0,0},MapDoneGate,&nextMapDone},
    {0x10a6900,8,{0x8b,0x4c,0x24,0x0c,0x8d,0x54,0x24,0x18},DecodeGate,&nextDecode},
    {0x115b562,5,{0xe8,0xb9,0x5f,8,0},TreeGate,&nextTree},
    {0x11940bd,5,{0xff,0x52,0x5c,0x8b,0x16},MaterialGate,&nextMaterial},
    {0x11a2d6c,5,{0xe8,0x2f,0xec,0xf9,0xff},AssignGate,&nextAssign},
    {0x11e4d50,5,{0x53,0x55,0x56,0x8b,0xf1},DropGrassGate,&nextDropGrass},
    {0x11e72f0,6,{0x56,0x8b,0xf1,0x8d,0x4e,0x54},DropTreeGate,&nextDropTree},
    {0x11f39f0,6,{0x55,0x8b,0xec,0x83,0xec,0x0c},UseGrassGate,&nextUseGrass},
    {0x11f47f0,6,{0x83,0xec,0x5c,0x53,0x8b,0xd9},UseTreeGate,&nextUseTree},
    {0x121582e,5,{0xe8,0xfd,0xd7,2,0},QuadGate,&nextQuad},
    {0x1215933,6,{0x89,0x93,0xa8,1,0,0},FinalGate,&nextFinal},
    {0x1227f44,5,{0xe8,0xc7,0x8a,0xfa,0xff},GrassGate,&nextGrass}
};

DWORD pendingProtection[_countof(sites)]{};
bool pendingFlush;
bool Finish(U delta) {
    if (pendingFlush && FlushInstructionCache(GetCurrentProcess(),nullptr,0)) pendingFlush = false;
    bool ok = !pendingFlush;
    for (U i=0; i<_countof(sites); ++i) if (pendingProtection[i]) {
        DWORD ignored;
        if (VirtualProtect(reinterpret_cast<void*>(delta+sites[i].va),sites[i].size,pendingProtection[i],&ignored))
            pendingProtection[i] = 0;
        else ok = false;
    }
    return ok;
}
bool Swap(U delta, bool install) {
    B patches[_countof(sites)][8]{};
    for (U i=0; i<_countof(sites); ++i) {
        const Site& site = sites[i];
        memset(patches[i],0x90,site.size);
        patches[i][0] = 0xe9;
        const U rel = reinterpret_cast<U>(site.gate)-(delta+site.va)-5;
        memcpy(patches[i]+1,&rel,4);
    }
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{0,0,&busy})) return false;
    for (U i=0; i<peers.count; ++i) {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i],&c)) return false;
        for (const auto& site : sites) {
            const U offset = c.Eip-(delta+site.va);
            // Includes the short naked entry/exit windows outside the busy counter.
            if ((offset && offset < site.size) || c.Eip-reinterpret_cast<U>(site.gate) < 128) return false;
        }
    }
    for (U i=0; i<_countof(sites); ++i) {
        const Site& site = sites[i];
        const U address = delta+site.va;
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<void*>(address),&m,sizeof(m)) || m.State != MEM_COMMIT ||
            (m.Protect != PAGE_EXECUTE_READ && m.Protect != PAGE_EXECUTE_READWRITE && m.Protect != PAGE_EXECUTE_WRITECOPY)) return false;
        const auto* bytes = reinterpret_cast<const volatile B*>(address);
        const auto* expected = install ? site.stock : patches[i];
        for (U j=0; j<site.size; ++j) if (bytes[j] != expected[j]) return false;
    }
    if (install) for (const auto& type : materials) {
        U value = 0;
        SIZE_T got = 0;
        if (!ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(delta+type.table+0x5c),&value,4,&got) ||
            got != 4 || value != delta+type.setup) return false;
    }
    // Preflight the entire set before publication; the two bitmap sites share a page.
    bias = delta;
    for (U i=0; i<_countof(sites); ++i) {
        if (i && (sites[i].va>>12) == (sites[i-1].va>>12)) continue;
        DWORD old;
        if (!VirtualProtect(reinterpret_cast<void*>(delta+sites[i].va),sites[i].size,PAGE_EXECUTE_READWRITE,&old)) {
            Finish(delta);
            return false;
        }
        pendingProtection[i] = old;
    }
    grassCtor = delta+0x11d0a10; treeCtor = delta+0x11e1520; mapLoader = delta+0x8d1340;
    assignEffect = delta+0x11419a0; splitQuad = delta+0x1243030;
    for (U i=0; i<_countof(sites); ++i) {
        const Site& site = sites[i];
        *site.next = delta+site.va+site.size;
        auto* bytes = reinterpret_cast<volatile B*>(delta+site.va);
        const auto* desired = install ? patches[i] : site.stock;
        for (U j=0; j<site.size; ++j) bytes[j] = desired[j];
    }
    installed = install;
    pendingFlush = true;
    for (auto& owners : seen) for (auto& slot : owners) slot = 0;
    return Finish(delta);
}
} // namespace

bool Install(U delta) {
    if (installed || (delta & 0xfff) || !Finish(bias)) return false;
    if (Swap(delta,true)) return true;
    Remove();
    return false;
}
bool Remove() {
    if (!Finish(bias)) return false;
    return !installed || Swap(bias,false);
}
} // namespace kntwr_vegetation_trace
