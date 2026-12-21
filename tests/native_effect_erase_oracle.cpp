// Win32 private-image differential: compare the actual installed production
// gate with stock, both through the full callback loop and at publication.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <xmmintrin.h>
#include "native_image_relocation.h"
#include "render/native_effect_erase.h"

extern "C" unsigned long _tls_index;
namespace {
using U = uint32_t;
using B = uint8_t;
static_assert(sizeof(void*) == 4);
__declspec(thread) volatile U tlsPad[4];
namespace erase = kntwr_effect_erase;
U delta, stock, extent;
const char* scenario = "image";
void Check(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr, "effect compaction [%s]: %s\n", scenario, why); std::exit(1); }
}
template<class T> U Addr(T p) { return reinterpret_cast<U>(p); }
U At(U va) { return va + delta; }
U& Word(U p, U offset = 0) { return *reinterpret_cast<U*>(p + offset); }
U& Global(U va) { return Word(At(va)); }
U Slot(U self, U offset) { return Word(Word(self), offset); }
using Method = void (__thiscall*)(U, U);
void Call(U self, U offset, U arg) { reinterpret_cast<Method>(Slot(self, offset))(self, arg); }

void Map(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Check(f && !std::fseek(f, 0, SEEK_END), "open stock executable");
    long n = std::ftell(f); std::rewind(f);
    Check(n > 0 && n < 256 * 1024 * 1024, "file size");
    std::vector<B> file(static_cast<size_t>(n));
    Check(std::fread(file.data(), 1, file.size(), f) == file.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg{}; B hash[32]; char hex[65];
    Check(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
          !BCryptHash(alg, nullptr, 0, file.data(), U(n), hash, sizeof hash), "hash image");
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::sprintf(hex + 2*i, "%02x", hash[i]);
    Check(!std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054"), "stock SHA256");
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(file.data() + dos->e_lfanew);
    const auto& pe = nt->OptionalHeader;
    auto image = static_cast<B*>(VirtualAlloc(nullptr, pe.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    Check(image && pe.ImageBase == 0x400000, "private mapping");
    delta = Addr(image) - pe.ImageBase;
    std::memcpy(image, file.data(), pe.SizeOfHeaders);
    auto s = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++s)
        std::memcpy(image + s->VirtualAddress, file.data() + s->PointerToRawData,
                    std::min(s->SizeOfRawData, s->Misc.VirtualSize));
    Check(RelocateNativeImage(image, pe.SizeOfImage, nt, delta), "PE relocations");
    s = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++s) {
        if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        DWORD old;
        Check(VirtualProtect(image + s->VirtualAddress, s->Misc.VirtualSize, PAGE_EXECUTE_READ, &old) != 0, "seal code");
    }
    Check(FlushInstructionCache(GetCurrentProcess(), image, pe.SizeOfImage) != 0, "publish code");
    stock = At(0x124b1e0); extent = pe.SizeOfImage;
    // Warm the two thread-safe statics without running unrelated game startup.
    // 10A7B00 still queries owner+4 through the actual 31104A83 interface.
    tlsPad[0] = 0; Global(0x1841bb8) = _tls_index;
    Global(0x1763c54) = Global(0x1768cd8) = 0x80000000u;
    std::memcpy(&Global(0x1768cc8), &Global(0x13ff570), 16);
    Global(0x13071a4) = Addr(&HeapAlloc); Global(0x13071a8) = Addr(&HeapFree);
    using Provider = U (__thiscall*)(U, U, HANDLE);
    Global(0x1462cfc) = reinterpret_cast<Provider>(At(0xff7c00))(At(0x1763a1c), 3, GetProcessHeap());
    reinterpret_cast<void (__cdecl*)(U)>(At(0xff8890))(1);
    Check(Global(0x1462cfc) == At(0x1763a1c) && !Global(0x1462ce8) &&
          Global(0x1768cd4) == 0x31104a83 && !Global(0x1832e90), "provider, owner IID and listener registry");
}

constexpr U Max = 16384, Cases = 2060, Canary = 0xdeadbeef, Now = 0x3f800000;
struct OwnerState {
    U owner[0x78/4], renderer[0x25c/4], manager[0x148/4], group[0x28/4], schedule[0x30/4];
    U name[6], secondary[2], renderSlot, renderRow[2];
};
struct Item { U child, backend, rows, size; };
struct World {
    OwnerState state;
    U* slots;
    U storage[Max+2], count, spare;
    Item item[Max+7];
};
alignas(4096) World w; // The compact oracle can protect the owner page without trapping unrelated globals.
U Owner() { return Addr(w.state.owner); }
U Count() { return Word(Owner(),0x28); }
struct Event { U kind, id, count, value; };
struct ObjectState { U child[0x8c/4], backend[0x24/4], rows[0x50/4]; };
struct Result {
    OwnerState state;
    U slots[Cases], observed[Cases], notifications, events, seed, cursor, lastError, mxcsr;
    U eax, ecx, edx, flags;
    unsigned short control, status;
    Event trace[Cases*12];
    ObjectState objects[Cases];
} reference, trial;
Result* output;
bool tracing;
enum Kind : U { Update, BackendUpdate, Reset, BackendReset, Destroy, Notify, BackendDelete,
                FreeRows, FreeBackend, FreeChild, Finalize, Observer };
U Id(U p) {
    for (U i = 0; i < w.count; ++i) if (w.item[i].child == p) return i + 1;
    Check(false, "unknown child or backing word"); return 0;
}
void Record(U kind, U id, U arg) {
    Check(output->events < Cases*12, "trace bounds");
    output->trace[output->events++] = {kind, id, Count(), arg};
}
// Additional trace passes interpose *only* forwarding probes on private data
// slots. No code bytes change; the uninstrumented differential and timings
// use the original slots and real HeapFree. IDs normalize fresh allocations.
template<U Target, Kind K> U __fastcall Probe(U self, U, U arg) {
    if (output) {
        U id = 0;
        if constexpr (K == Update || K == Reset) id = Id(self - 0x14);
        if constexpr (K == Destroy) id = Id(self);
        if constexpr (K == BackendUpdate || K == BackendDelete) id = Id(Word(self,8));
        if constexpr (K == Notify) { Check(self == Owner()+4, "queried notification receiver"); id = Id(arg); }
        Record(K, id, K == Notify ? self : arg);
    }
    return reinterpret_cast<U (__thiscall*)(U,U)>(At(Target))(self,arg);
}
template<U Target> void __fastcall ProbeReset(U self) {
    if (output) Record(BackendReset,Id(Word(self,8)),0);
    reinterpret_cast<void (__thiscall*)(U)>(At(Target))(self);
}
struct Binding { U slot, original, probe; };
Binding bindings[] = {
    {0x14270c0,0x124b190,Addr(&Probe<0x124b190,Update>)},
    {0x142728c,0x124b190,Addr(&Probe<0x124b190,Update>)},
    {0x14270c4,0x1231250,Addr(&Probe<0x1231250,Reset>)},
    {0x1427290,0x1231250,Addr(&Probe<0x1231250,Reset>)},
    {0x1427080,0x11eb630,Addr(&Probe<0x11eb630,Destroy>)},
    {0x1426ff4,0x44a780,Addr(&Probe<0x44a780,BackendUpdate>)},
    {0x1427024,0x44a780,Addr(&Probe<0x44a780,BackendUpdate>)},
    {0x1427054,0x1248df0,Addr(&Probe<0x1248df0,BackendUpdate>)},
    {0x1426fdc,0x11eee80,Addr(&ProbeReset<0x11eee80>)},
    {0x142700c,0x11eee80,Addr(&ProbeReset<0x11eee80>)},
    {0x1426fd4,0x11ebf10,Addr(&Probe<0x11ebf10,BackendDelete>)},
    {0x1427004,0x11ebf10,Addr(&Probe<0x11ebf10,BackendDelete>)},
    {0x1426f54,0x121ce40,Addr(&Probe<0x121ce40,Notify>)},
    {0x1426678,0x124c420,Addr(&Probe<0x124c420,Finalize>)},
    {0x1427308,0x124b2e0,Addr(&Probe<0x124b2e0,Update>)},
    {0x142730c,0x1231350,Addr(&Probe<0x1231350,Reset>)},
    {0x14272f4,0x11ebf80,Addr(&Probe<0x11ebf80,Destroy>)},
};
void Save(U i, Kind kind) {
    auto& o = output->objects[i]; const auto& a = w.item[i];
    if (kind == FreeChild) {
        std::memcpy(o.child, reinterpret_cast<void*>(a.child), a.size);
        Check(o.child[7] == a.backend, "backend attachment"); o.child[7] = i+1;
    } else if (kind == FreeBackend) {
        std::memcpy(o.backend, reinterpret_cast<void*>(a.backend), a.rows ? 0x24 : 0x20);
        Check(o.backend[2] == a.child && o.backend[6] == a.rows, "backend ownership");
        o.backend[2] = i+1; o.backend[6] = a.rows ? i+1 : 0;
    } else if (a.rows) std::memcpy(o.rows, reinterpret_cast<void*>(a.rows), sizeof o.rows);
}
BOOL WINAPI ObserveFree(HANDLE heap, DWORD flags, void* p) {
    if (output) {
        const DWORD savedError = GetLastError();
        U i = 0;
        for (; i < w.count; ++i) {
            const auto& a = w.item[i];
            if (Addr(p) != a.rows && Addr(p) != a.backend && Addr(p) != a.child) continue;
            const Kind kind = Addr(p) == a.rows ? FreeRows : Addr(p) == a.backend ? FreeBackend : FreeChild;
            Record(kind,i+1,flags); Save(i,kind); break;
        }
        Check(i < w.count && !flags && heap == GetProcessHeap(), "native provider release");
        SetLastError(savedError);
    }
    return HeapFree(heap,flags,p);
}
bool Pinned() {
    if (Global(0x1426f18) != At(0x11eeb97) || Global(0x1768cd4) != 0x31104a83 ||
        Global(0x1763a1c) != At(0x13ede38) || Global(0x13ede40) != At(0xff7fb0) ||
        Global(0x13071a8) != (tracing ? Addr(&ObserveFree) : Addr(&HeapFree))) return false;
    for (auto& b : bindings) if (Global(b.slot) != (tracing ? b.probe : At(b.original))) return false;
    return true;
}
void Probes(bool enabled) {
    Check(Pinned(), "original or forwarding dispatch");
    for (auto& b : bindings) Global(b.slot) = enabled ? b.probe : At(b.original);
    Global(0x13071a8) = enabled ? Addr(&ObserveFree) : Addr(&HeapFree);
    tracing = enabled;
}
void Append(U child) {
    Check(Count() < Word(Owner(),0x24), "append inside reserved capacity");
    reinterpret_cast<Method>(At(0x448b90))(Owner()+0x20,Addr(&child));
}
void __fastcall Listener(U, U, U ownerView, U removed) {
    Check(ownerView == Owner()+4 && output && !output->notifications++, "one listener notification");
    Record(Observer,Id(removed),ownerView);
    for (U i = 0; i < Count(); ++i) output->observed[i] = Id(w.slots[i]);
    Append(w.spare);
}
U listenerTable[4] = {0,0,0,Addr(&Listener)}, listener = Addr(listenerTable), listeners = Addr(&listener);
// Test-only change of observer state from the first update, before expiry.
U originalUpdate;
void __fastcall ArmListener(U self, U, U timeBits) {
    Global(0x1426ff4) = originalUpdate;
    reinterpret_cast<Method>(originalUpdate)(self,timeBits);
    Check(!Global(0x1832e90), "registry empty before callback mutation");
    Global(0x1832e94) = Addr(&listeners); Global(0x1832e90) = 1;
}

void __fastcall ExtendLifetime(U self, U, U timeBits) {
    Global(0x1426ff4) = originalUpdate;
    const U child = Word(self,8);
    Check(child == w.slots[0] && timeBits == Now, "live backend receiver and time");
    for (U i = 0; i < Count(); ++i) output->observed[i] = Id(w.slots[i]);
    Record(Observer,Id(child),timeBits);
    Word(child,0x70) = 0x40000000;
    reinterpret_cast<Method>(originalUpdate)(self,timeBits);
}
enum Pattern { None, Front, Last, Cluster, Scattered, Alternating, All, FloatEdges, Mixed, Unsupported,
               Listening, Invalidated, Extended };
U Alloc(U size) {
    U p = reinterpret_cast<U (__cdecl*)(U)>(At(0x10d3140))(size);
    Check(p && *reinterpret_cast<B*>(At(0x165f508) + (p >> 12)) == 3, "native provider-3 allocation");
    std::memset(reinterpret_cast<void*>(p),0,size); return p;
}
// Reconstruct post-creation fields, not a scene or emitter simulation. Invoke
// the stock backend constructor, attachment setter and reserved vector append.
U Make(bool dead, bool mixed = false, bool unsupported = false) {
    const U i = w.count++, size = mixed ? 0x8c : 0x84;
    const U p = Alloc(size), b = Alloc(unsupported ? 0x20 : 0x24);
    Word(p) = At(mixed ? 0x14272d4 : 0x1427060); Word(p,4) = At(0x1427084);
    Word(p,0xc) = At(0x131bb04); Word(p,0x10) = Addr(w.state.name); ++w.state.name[3];
    Word(p,0x14) = At(mixed ? 0x14272fc : (i&1) ? 0x1427280 : 0x14270b4);
    Word(p,0x1c) = b; Word(p,0x30) = Addr(w.state.manager);
    Word(p,0x70) = dead ? Now : 0x40000000; Word(p,0x78) = 0x3f000000;
    Call(p,0x14,Owner()+4);
    if (mixed) {
        auto& s = w.state;
        Word(p,0x84) = s.group[5] = s.schedule[4] = 7;
        Word(p,0x88) = s.schedule[3] = 19;
        s.manager[0x140/4] = 1; s.manager[0x144/4] = Addr(s.group);
        s.group[8] = 1; s.group[9] = Addr(s.schedule);
        // Disabled schedule: 124B2E0 expires, 1231350 unregisters it via 122ACE0.
    }
    if (unsupported) {
        // 1427030 with zero active rows runs the real 1248DF0 empty path.
        Word(b) = At(0x1427030); Word(b,8) = p;
    } else {
        using Init = U (__thiscall*)(U,U,U,U,U);
        Check(reinterpret_cast<Init>(At(0x11d80c0))(b,0,p,1,Now) == b, "backend constructor");
        if (i&1) Word(b) = At(0x1427000);
        Word(b,0x14) = 1; Word(b,0x1c) = i+1;
        std::memset(reinterpret_cast<void*>(Word(b,0x18)),int(i & 255),0x50);
    }
    w.item[i] = {p,b,Word(b,0x18),size};
    return p;
}
void Setup(U n, Pattern pattern) {
    std::memset(&w,0,sizeof w);
    w.slots = w.storage;
    std::fill_n(w.slots,Max+2,Canary);
    Global(0x1832e90) = Global(0x1832e94) = 0;
    Global(0x14692ec) = 0x12345678; Global(0x1837508) = 9;
    auto& s = w.state; s.name[3] = 1;
    U o = Owner(); Word(o) = At(0x1426eac); Word(o,4) = At(0x1426f18); Word(o,8) = At(0x1426f58);
    Word(o,0x10) = Addr(s.manager); Word(o,0x24) = Word(o,0x44) = n+1; Word(o,0x2c) = Addr(w.slots);
    Word(o,0x34) = Word(o,0x38) = 2; Word(o,0x3c) = Addr(s.secondary);
    Word(o,0x4c) = Addr(s.renderer); Word(o,0x50) = 31; Word(o,0x58) = 23;
    s.renderRow[0] = 1; s.renderRow[1] = 0x40000000; s.renderSlot = Addr(s.renderRow);
    s.renderer[0] = At(0x1426570); s.renderer[0x250/4] = s.renderer[0x258/4] = 1;
    s.renderer[0x254/4] = Addr(&s.renderSlot);
    for (U i = 0; i < n; ++i) {
        bool dead = pattern == All || (pattern == Alternating && !(i&1)) || (pattern == Last && i+1 == n) ||
                    (pattern == Cluster && i >= n/4 && i < n/2) || (pattern == Scattered && !(i&3)) ||
                    ((pattern == Front || pattern >= FloatEdges) && i == 0);
        U p = Make(dead, pattern == Mixed && i+1 == n, pattern == Unsupported && i+1 == n);
        if (pattern == FloatEdges) {
            if (i == 1 || i == 2 || i == 3) Word(p,0x70) = 0x7fc00001;
            if (i == 1) Word(p,0x78) = 0x7fc00001;
            if (i == 2) Word(p,0x80) = 1;
            if (i == 3) Word(p,0x78) = 0x40000000;
        }
        Append(p);
    }
    s.secondary[0] = Make(true); s.secondary[1] = Make(false);
    if (pattern == Extended) {
        originalUpdate = Global(0x1426ff4); Global(0x1426ff4) = Addr(&ExtendLifetime);
    }
    if (pattern == Listening || pattern == Invalidated) {
        w.spare = Make(false);
        if (pattern == Invalidated) {
            originalUpdate = Global(0x1426ff4); Global(0x1426ff4) = Addr(&ArmListener);
        } else {
            Global(0x1832e94) = Addr(&listeners); Global(0x1832e90) = 1;
        }
    }
}
void Cleanup() {
    output = nullptr; Global(0x1832e90) = Global(0x1832e94) = 0;
    for (U i = 0; i < Count(); ++i) Call(w.slots[i],0x20,1);
    for (U p : w.state.secondary) Call(p,0x20,1);
    Check(w.state.name[3] == 1, "all native child references released");
}

U esp0, esp1, ebxOut, esiOut, ediOut, ebpOut, flagsOut, eaxOut, ecxOut, edxOut;
__declspec(naked) void __cdecl Invoke(U, U) {
    __asm {
        pushad
        mov eax,[esp+36]
        mov ecx,[esp+40]
        mov ebx,11111111h
        mov esi,22222222h
        mov edi,33333333h
        mov ebp,44444444h
        mov edx,55555555h
        mov esp0,esp
        cld
        push 3f800000h
        call eax
        mov esp1,esp
        mov eaxOut,eax
        mov ecxOut,ecx
        mov edxOut,edx
        mov ebxOut,ebx
        mov esiOut,esi
        mov ediOut,edi
        mov ebpOut,ebp
        pushfd
        pop flagsOut
        popad
        ret
    }
}
void Run(Result& r, U entry, U n, Pattern pattern) {
    Setup(n,pattern);
    std::memset(&r,0,sizeof r); output = &r;
    unsigned short control = 0x27f, status;
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr(0x1f80); SetLastError(0x5a5a1234);
    Invoke(entry,Owner());
    r.lastError = GetLastError(); r.mxcsr = _mm_getcsr();
    __asm fnstcw word ptr [control]
    __asm fnstsw word ptr [status]
    r.control = control; r.status = status;
    // Stock pops its local (last primary receiver, or owner on an empty
    // primary list) into ECX. Child addresses differ across real allocations.
    r.eax = eaxOut; r.ecx = n ? Id(ecxOut) : ecxOut; r.edx = edxOut; r.flags = flagsOut & 0xcd5;
    Check(esp0 == esp1 && ebxOut == 0x11111111 && esiOut == 0x22222222 && ediOut == 0x33333333 &&
          ebpOut == 0x44444444 && !(flagsOut & 0x400) && !(status & 0x3800) && control == 0x27f,
          "stack, nonvolatile registers, direction and x87");
    Check(Count() <= n+1 && w.count <= Cases && w.slots[n+1] == Canary, "bounded vector and canary");
    r.state = w.state; r.seed = Global(0x14692ec); r.cursor = Global(0x1837508);
    Check(r.seed == 0x12345678 && r.cursor == 9 && Word(Owner(),0x54) == 31 && !Word(Owner(),0x58) &&
          *reinterpret_cast<B*>(Owner()+0x19) == 1, "RNG unchanged and native finalizer ran");
    for (U i = 0; i < n+2; ++i) r.slots[i] = w.slots[i] == Canary ? Canary : Id(w.slots[i]);
    auto survivor = [&](U p) {
        U i = Id(p)-1; Save(i,FreeChild); Save(i,FreeBackend); Save(i,FreeRows);
    };
    for (U i = 0; i < Count(); ++i) survivor(w.slots[i]);
    for (U& p : r.state.secondary) { survivor(p); p = Id(p); }
    Check(!Word(w.item[n].backend,0x14) && Word(w.item[n+1].backend,0x14) == 1,
          "secondary expiry resets without erasing");
    if (pattern == Listening || pattern == Invalidated) {
        Check(r.notifications == 1 && Count() == n && w.slots[n-1] == w.spare, "observer append visited");
        for (U i = 0; i+1 < n; ++i) Check(r.observed[i] == i+2, "observer sees published survivor order");
    }
    if (pattern == Extended) {
        Check(Count() == n && Word(w.slots[0],0x70) == 0x40000000, "backend changed survival before COMISS");
        for (U i = 0; i < n; ++i) Check(r.observed[i] == i+1, "update sees unmodified array");
    }
    if (pattern == Mixed) Check(!w.state.group[8], "mixed schedule unregistered");
    if (pattern == FloatEdges) Check(Count() == n-2 && r.slots[0] == 3 && r.slots[1] == 4, "ordered NaN and equality");
    if (tracing) {
        U updates = 0, deleted = 0, freed = 0;
        for (U i = 0; i < r.events; ++i) {
            auto& e = r.trace[i];
            if (e.kind == Update) ++updates;
            if (e.kind == Destroy) { ++deleted; Check(e.count == n-deleted && e.value == 1, "publish before delete"); }
            if (e.kind == FreeChild) ++freed;
        }
        Check(updates == w.count && freed == deleted && deleted + Count() == n+r.notifications &&
              r.trace[r.events-1].kind == Finalize, "whole update, deletion, append and finalize trace");
    }
    Cleanup();
}
constexpr U Start = 0x124b1e0, Window = 0x124b232, Shift = 0x124b241, End = 0x124b264;
constexpr U DrawStart = 0x11f4400, DrawSite = 0x11f4420, UpdateSite = 0x124b200, DrawCopy = 512;
constexpr U WindowSize = End-Window, Cutoff = 1024;
B* original;
void Branch(B* site, B opcode, U target) {
    site[0] = opcode;
    const U rel = target - Addr(site+5);
    std::memcpy(site+1,&rel,sizeof rel);
}
void ChangeByte(U address, B value) {
    auto p = reinterpret_cast<B*>(address);
    DWORD old;
    Check(VirtualProtect(p,1,PAGE_READWRITE,&old) != 0,"open private byte");
    *p = value;
    Check(VirtualProtect(p,1,old,&old) && FlushInstructionCache(GetCurrentProcess(),p,1),"seal private byte");
}
// Clone the original stock body once, before installation. All jumps are
// internal; only the direct call to the native finalizer needs rebasing.
void CopyReference() {
    original = static_cast<B*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(original != nullptr,"private reference page");
    std::memcpy(original,reinterpret_cast<void*>(stock),0x124b2d6-Start);
    B* call = original + (0x124b2c7-Start);
    Check(*call == 0xe8 && At(0x124b2cc)+Word(Addr(call)+1) == At(0x124a5c0),"original finalizer call");
    Branch(call,0xe8,At(0x124a5c0));
    std::memcpy(original+256,reinterpret_cast<void*>(At(Window)),WindowSize);
    original[256+WindowSize] = 0xc3;
    // Both loops and all branches of 11F4400 are self-contained.
    std::memcpy(original+DrawCopy,reinterpret_cast<void*>(At(DrawStart)),0x7f);
}
void SealReference(U gate) {
    // A parked instruction pointer already followed the production branch.
    // Replay the original prelude and transfer directly to that retained gate.
    B* parked = original+320;
    std::memcpy(parked,original+256,WindowSize);
    Branch(parked+(Shift-Window),0xe9,gate);
    parked[WindowSize] = 0xc3;
    DWORD old;
    Check(VirtualProtect(original,4096,PAGE_EXECUTE_READ,&old) &&
          FlushInstructionCache(GetCurrentProcess(),original,4096),"seal reference and parked entry");
}
bool Restored() {
    return !std::memcmp(original+256,reinterpret_cast<void*>(At(Window)),WindowSize) &&
           !std::memcmp(original+(UpdateSite-Start),reinterpret_cast<void*>(At(UpdateSite)),8) &&
           !std::memcmp(original+DrawCopy+(DrawSite-DrawStart),reinterpret_cast<void*>(At(DrawSite)),5);
}

struct alignas(16) Capture {
    U regs[9], entryEsp;
    alignas(16) B before[512], after[512];
};
static_assert(offsetof(Capture,before) == 48 && offsetof(Capture,after) == 560);
// The receiver saved at [ESP+10h] is not the slot overwritten by erasure.
// PUSHAD records EDI, ESI, EBP, ESP, EBX, EDX, ECX, EAX; then flags.
__declspec(naked) void __cdecl InvokeWindow(U, U*, U*, Capture*) {
    __asm {
        pushad
        mov esi, [esp+40]
        mov ebx, [esp+44]
        lea ebp, [ebx+4]
        mov edi, [ebx]
        push edi
        add edi, 14h
        sub esp, 12
        mov eax, [esp+64]
        mov [eax+36], esp
        fld1
        movd xmm0, edi
        movd xmm1, ebx
        movd xmm2, ebp
        movd xmm3, esi
        movd xmm4, eax
        movd xmm5, esp
        movd xmm6, ebx
        movd xmm7, edi
        fxsave [eax+48]
        call dword ptr [esp+52]
        pushfd
        pushad
        mov edi, [esp+100]
        fxsave [edi+560]
        fstp st(0)
        mov esi, esp
        mov ecx, 9
        rep movsd
        popad
        popfd
        lea esp, [esp+16]
        popad
        ret
    }
}

using Status = std::array<U,8>;
Status ReadStatus() {
    Status s{};
    erase::Snapshot(s.data());
    Check(s[erase::Version] == 1,"status version");
    return s;
}
void Progress(Status before, U uses, uint64_t words, U refusals = 0) {
    before[erase::LargeAttempts] += uses + refusals;
    before[erase::Uses] += uses;
    before[erase::Refusals] += refusals;
    if (refusals) before[erase::LastRefusal] = ERROR_INVALID_DATA;
    words += before[erase::ShiftedWordsLo];
    before[erase::ShiftedWordsLo] = U(words);
    before[erase::ShiftedWordsHi] += U(words >> 32);
    Check(ReadStatus() == before,"attempt/use/refusal, word sum, installed state or last refusal");
}
enum Storage { Regular, Alias, BadCapacity, OtherOwner };
void Fragment(U entry, U n, U index, Storage kind = Regular) {
    const auto before = ReadStatus();
    // For the refusal case the array overlaps the end of the owner, but
    // leaves +28/+2C intact, so the true stock loop is still well-defined.
    std::vector<U> buffer(n+48,Canary);
    U* owner = buffer.data()+4;
    U* list = owner + (kind == Alias ? 12 : 33);
    owner[0] = At(kind == OtherOwner ? 0x1426f18 : 0x1426eac);
    owner[0x24/4] = n-(kind == BadCapacity); owner[0x28/4] = n; owner[0x2c/4] = Addr(list);
    for (U i = 0; i < n; ++i) list[i] = 0x30800000 + 0x84*i;
    const auto initial = buffer;
    const U removed = list[index], tail = n-1-index;
    Capture expected{};
    std::vector<U> result;
    for (U code : {Addr(original+256),entry}) {
        std::copy(initial.begin(),initial.end(),buffer.begin());
        Capture out{};
        SetLastError(0x1234cdef);
        InvokeWindow(code,owner,list+index,&out);
        Check(GetLastError() == 0x1234cdef && out.regs[3]+4 == out.entryEsp && out.regs[5] == n &&
              out.regs[6] == removed && out.regs[7] == n-1 && owner[0x28/4] == n-1,
              "LastError, ESP, original receiver and native publication");
        Check(!std::memcmp(out.before,out.after,288),"x87, MXCSR or XMM mutation");
        if (code == Addr(original+256)) { expected = out; result = buffer; }
        else Check(buffer == result && !std::memcmp(out.regs,expected.regs,sizeof out.regs),
                   "all backing bytes, continuation GPRs or flags");
    }
    const bool large = before[erase::Installed] && tail >= Cutoff;
    Progress(before,large && kind == Regular,large && kind == Regular ? tail : 0,large && kind != Regular);
}
void Windows(U entry, bool edges) {
    // RET at the observation boundary, after all 50 original bytes and
    // immediately before PUSH 1 / virtual delete. Restore before whole runs.
    Check(*reinterpret_cast<B*>(At(End)) == 0x6a,"destructor boundary");
    ChangeByte(At(End),0xc3);
    if (edges) {
        Fragment(entry,1,0); Fragment(entry,32,31); Fragment(entry,64,0);
        Fragment(entry,Cutoff+4,4); // 1023
        Fragment(entry,Cutoff+5,4); // 1024
        Fragment(entry,Cutoff+6,4); // 1025
        Fragment(entry,12,2,Alias); Fragment(entry,2048,2,Alias);
        Fragment(entry,2048,2,BadCapacity); Fragment(entry,2048,2,OtherOwner);
    }
    Fragment(entry,16384,3);
    ChangeByte(At(End),0x6a);
}
void Compare(U n, Pattern pattern) {
    auto before = ReadStatus();
    Run(reference,Addr(original),n,pattern);
    Progress(before,0,0);
    Run(trial,stock,n,pattern);
    Check(!std::memcmp(&reference,&trial,sizeof trial),
          "owner, slots, objects, releases, events, RNG, FP or LastError");
    if (!tracing) return;
    // Each death's original ID determines the unprocessed suffix. The
    // listener appends only after the sole death in each observer fixture.
    U uses = 0; uint64_t words = 0;
    for (U i = 0; i < reference.events; ++i) {
        const auto& e = reference.trace[i];
        if (e.kind == Destroy && n-e.id >= Cutoff) { ++uses; words += n-e.id; }
    }
    Progress(before,uses,words);
}
void Whole() {
    const char* names[] = {"none","front","last","cluster","scattered","alternating","all","equality-NaN",
                           "mixed","unsupported-tail","observer","observer-during-update","extended-during-update"};
    for (bool trace : {false,true}) {
        Probes(trace);
        scenario = "empty primary"; Compare(0,None);
        for (U i = None; i <= Extended; ++i) {
            scenario = names[i];
            Compare(16,Pattern(i));
            Compare(1400,Pattern(i));
        }
    }
    Probes(false);
}
constexpr U CallbackFault = 0xe0566666;
U faultIp;
int Fault(EXCEPTION_POINTERS* e) {
    const auto r = e->ExceptionRecord;
    if (r->ExceptionCode != CallbackFault && r->ExceptionCode != EXCEPTION_FLT_INVALID_OPERATION)
        return EXCEPTION_CONTINUE_SEARCH;
    faultIp = Addr(r->ExceptionAddress);
    return EXCEPTION_EXECUTE_HANDLER;
}
U InvokeChecked(U entry, U owner) {
    __try { Invoke(entry,owner); }
    __except (Fault(GetExceptionInformation())) { return GetExceptionCode(); }
    return 0;
}

struct DrawState {
    U owner[0x78/4], slots[6], child[6][8], backend[6][2], table[2][10];
    U events[16], n, fault, error, flags, eax, ecx, mxcsr;
} draw;
bool throwOnVisit;
void __fastcall DrawActive(U self) {
    draw.events[draw.n++] = 0x100 + Word(self,4);
    SetLastError(0x77000000 + Word(self,4));
}
B __fastcall Predicate(U self) {
    const U id = Word(self,4);
    draw.events[draw.n++] = id;
    if (id == 1) {
        Check(draw.owner[10] == 4 && draw.slots[1] == Addr(draw.child[1]), "predicate sees live ordered array");
        // +20 is dispatched via a fresh backend read. An appended child
        // and a changed predicate on the next child must both be observed.
        draw.child[1][7] = Addr(draw.backend[4]);
        draw.backend[2][0] = Addr(draw.table[1]);
        draw.owner[10] = 5;
    }
    if (id == 2 && throwOnVisit) RaiseException(CallbackFault,0,0,nullptr);
    return id != 2;
}
void DrawRun(U code) {
    draw = {};
    draw.owner[10] = 4; draw.owner[11] = Addr(draw.slots);
    draw.owner[14] = 1; draw.owner[15] = Addr(draw.slots+5);
    draw.table[0][6] = At(0x462cb0);
    draw.table[1][6] = Addr(&Predicate);
    draw.table[0][8] = draw.table[1][8] = Addr(&DrawActive);
    for (U i = 0; i < 6; ++i) {
        draw.slots[i] = Addr(draw.child[i]);
        draw.child[i][7] = Addr(draw.backend[i]);
        draw.backend[i][0] = Addr(draw.table[i == 1 || i >= 4]);
        draw.backend[i][1] = i;
    }
    _mm_setcsr(0x1f80); SetLastError(0x1234abcd);
    draw.fault = InvokeChecked(code,Addr(draw.owner));
    draw.error = GetLastError(); draw.mxcsr = _mm_getcsr();
    if (!draw.fault) {
        Check(esp0 == esp1 && ebxOut == 0x11111111 && esiOut == 0x22222222 &&
              ediOut == 0x33333333 && ebpOut == 0x44444444, "draw stack and nonvolatiles");
        draw.flags = flagsOut & 0xcd5; draw.eax = eaxOut; draw.ecx = ecxOut;
    }
}
void Drawing() {
    scenario = "live draw predicates";
    const auto before = ReadStatus();
    for (bool exception : {false,true}) {
        throwOnVisit = exception;
        DrawRun(Addr(original+DrawCopy));
        const U expected[] = {1,0x104,2,4,0x104,5,0x105};
        Check(draw.fault == (exception ? CallbackFault : 0) && draw.n == (exception ? 3u : 7u) &&
              !std::memcmp(draw.events,expected,draw.n*4), "native predicate, redirected draw, append, secondary or throw");
        const auto saved = draw;
        DrawRun(At(DrawStart));
        Check(!std::memcmp(&draw,&saved,sizeof draw), "draw order, callback mutation, exception or return state");
    }
    throwOnVisit = false;
    // Same address, different code: MOV AL,C0; RET instead of XOR AL,AL; RET.
    ChangeByte(At(0x462cb0),0xb0);
    DrawRun(Addr(original+DrawCopy));
    const auto changed = draw;
    DrawRun(At(DrawStart));
    ChangeByte(At(0x462cb0),0x32);
    Check(changed.events[0] == 0x100 && changed.n == 9 && !std::memcmp(&draw,&changed,sizeof draw),
          "changed predicate body at stock address remains authoritative");
    Progress(before,0,0);
}

void UpdateEdges() {
    scenario = "changed update method";
    // Change MOV AL,1 to MOV AL,0 at the stock survival return.
    ChangeByte(At(0x124b1ce),0);
    for (U entry : {Addr(original),stock}) {
        Setup(8,None);
        Invoke(entry,Owner());
        Check(!Count() && !Word(w.item[9].backend,0x14), "modified survival result applied to both lists");
        Cleanup();
    }
    ChangeByte(At(0x124b1ce),1);
    scenario = "unmasked invalid COMISS";
    for (U entry : {Addr(original),stock}) {
        Setup(8,None);
        Word(w.slots[1],0x70) = 0x7fc00001;
        _mm_setcsr(0x1f00);
        const U code = InvokeChecked(entry,Owner());
        _mm_setcsr(0x1f80);
        Check(code == EXCEPTION_FLT_INVALID_OPERATION && faultIp == At(0x124b1b2) && Count() == 8,
              "native unmasked exception location and pre-publication state");
        Cleanup();
    }
}
LONGLONG Clock() { LARGE_INTEGER q; QueryPerformanceCounter(&q); return q.QuadPart; }
void Bench(U n, U deaths, LONGLONG frequency) {
    scenario = "paired whole loop";
    const auto before = ReadStatus();
    LONGLONG ticks[2]{}; U pairs = 0;
    const auto deadline = Clock()+frequency/10;
    do {
        for (U side = 0; side < 2; ++side) {
            U active = side ^ (pairs&1);
            Setup(n,None);
            for (U i = 0; i < deaths; ++i) Word(w.slots[n/4+i],0x70) = Now;
            const auto fn = reinterpret_cast<Method>(active ? stock : Addr(original));
            auto start = Clock(); fn(Owner(),Now); ticks[active] += Clock()-start;
            Check(Count() == n-deaths && w.slots[n+1] == Canary,"timed owner count and canary");
            for (U i = 0; i < n; ++i) {
                const U source = i < n/4 ? i : std::min(n-1,i+deaths);
                Check(w.slots[i] == w.item[source].child,"timed ordered slots including stale tail");
            }
            Cleanup();
        }
        ++pairs;
    } while ((pairs & 1) || Clock() < deadline);
    U uses = 0; uint64_t words = 0;
    for (U i = 0; i < deaths; ++i) {
        U tail = n-1-n/4-i;
        if (tail >= Cutoff) { ++uses; words += tail; }
    }
    Progress(before,pairs*uses,pairs*words);
    const double us = 1e6/double(frequency)/pairs;
    std::printf("whole n=%u deaths=%u pairs=%u stock_us=%.3f installed_us=%.3f speedup=%.3fx\n",
                n,deaths,pairs,ticks[0]*us,ticks[1]*us,double(ticks[0])/double(ticks[1]));
}
void DrawBench(LONGLONG frequency) {
    scenario = "paired primary draw loop";
    Setup(Max,None);
    LONGLONG ticks[2]{}; U pairs = 0;
    const auto deadline = Clock()+frequency/10;
    do {
        for (U side = 0; side < 2; ++side) {
            const U active = side ^ (pairs&1);
            const auto fn = reinterpret_cast<Method>(active ? At(DrawStart) : Addr(original+DrawCopy));
            const auto start = Clock(); fn(Owner(),Now); ticks[active] += Clock()-start;
        }
        ++pairs;
    } while ((pairs & 1) || Clock() < deadline);
    Check(Count() == Max && w.slots[Max] == Canary, "timed draw retained array");
    Cleanup();
    const double us = 1e6/double(frequency)/pairs;
    std::printf("draw n=%u pairs=%u stock_us=%.3f installed_us=%.3f speedup=%.3fx\n",
                Max,pairs,ticks[0]*us,ticks[1]*us,double(ticks[0])/double(ticks[1]));
}
void StartGate() {
    Check(!erase::Install(At(0x400000),extent,erase::EnableErase),"install pinned production gate");
    Check(ReadStatus() == Status{1,1,0,0,0,0,0,0},"fresh installation resets counters");
    Check(*reinterpret_cast<B*>(At(Shift)) == 0xe9 && *reinterpret_cast<B*>(At(Shift+5)) == 0x90 &&
          *reinterpret_cast<B*>(At(DrawSite)) == 0xe9 && *reinterpret_cast<B*>(At(UpdateSite)) == 0xe9 &&
          *reinterpret_cast<B*>(At(UpdateSite+7)) == 0x90, "production gates own complete instructions");
}
void StopGate() {
    auto before = ReadStatus();
    Check(!erase::Remove() && Restored(),"remove restores exact stock bytes");
    before[erase::Installed] = 0;
    Check(ReadStatus() == before,"stop retains totals");
}

// A guard on slot 1 parks the real gate *after* the first direct leaf.
// Removing in the exception filter tests the retained continuation without
// relying on the scheduler to land inside a short loop.
int StopInside(EXCEPTION_POINTERS* info, U gate, bool restart) {
    const auto r = info->ExceptionRecord;
    if (r->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    Check(Addr(r->ExceptionAddress)-gate < 512 && r->NumberParameters >= 2 &&
          r->ExceptionInformation[1] == Addr(w.slots+1), "second slot reached in retained gate");
    const DWORD error = GetLastError();
    StopGate();
    Check(erase::Install(At(0x400000),extent-1,erase::EnableErase) == ERROR_INVALID_PARAMETER,
          "parked gate forbids retargeting image extent");
    if (restart) StartGate();
    SetLastError(error);
    return EXCEPTION_CONTINUE_EXECUTION;
}
void ParkedLoops() {
    scenario = "stop during direct leaf run";
    SYSTEM_INFO info{}; GetSystemInfo(&info);
    const U page = info.dwPageSize;
    auto pages = static_cast<B*>(VirtualAlloc(nullptr,page*2,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(pages != nullptr,"guarded vector allocation");
    for (U site : {DrawSite,UpdateSite}) for (bool restart : {false,true}) {
        const bool update = site == UpdateSite;
        Setup(6,Last);
        U* split = reinterpret_cast<U*>(pages+page)-1;
        std::copy_n(w.slots,6,split);
        w.slots = split; Word(Owner(),0x2c) = Addr(split);
        const U gate = At(site+5)+Word(At(site+1));
        DWORD old;
        Check(VirtualProtect(pages+page,page,PAGE_READWRITE|PAGE_GUARD,&old) != 0,"arm second slot");
        __try {
            Invoke(update ? stock : At(DrawStart),Owner());
        } __except (StopInside(GetExceptionInformation(),gate,restart)) {
            Check(false,"unexpected guard handler exit");
        }
        Check(ReadStatus()[erase::Installed] == U(restart) && Count() == (update ? 5u : 6u) &&
              esp0 == esp1 && Word(Owner(),0x54) == (update ? 31u : 0u), "parked run finishes on native continuation");
        for (U i = 0; i < Count(); ++i) Check(split[i] == w.item[i].child,"parked run preserves child order");
        Cleanup();
        if (!restart) StartGate();
    }
    VirtualFree(pages,0,MEM_RELEASE);
}

constexpr auto TraceVariable = L"KNTWR_EFFECT_ELIGIBILITY_TRACE";
auto& stats = erase::kntwr_effect_eligibility_snapshot;
U manager[0xd0/4], row, dispatch;
__declspec(naked) void ManagerInvocation() {
    // Enter the actual manager virtual CALL and its stock one-owner epilogue.
    __asm {
        push 0
        push 0
        call dispatchRow
        ret 4
    dispatchRow:
        push edi
        push esi
        push ebx
        mov edi,offset manager
        mov esi,offset row
        push dword ptr [esp+28]
        mov eax,[ecx]
        jmp dword ptr [dispatch]
    }
}
void Born() {
    static U scene[0x3bc/4], graphics[0x69d34/4], effectTemplate[0x564/4], passes[4][0x80/4], passSlots[4][16];
    Global(0x182eb14)=Addr(graphics);
    std::memset(scene,0,sizeof scene);
    std::memset(effectTemplate,0,sizeof effectTemplate);
    std::memset(passes,0,sizeof passes);
    effectTemplate[0]=At(0x1422250);
    effectTemplate[0xd4/4]=2;
    scene[0x3a8/4]=scene[0x3ac/4]=Addr(passes);
    const U fields[]={0x3b0,0x3b4,0x3b8,0x384}, tables[]={0x1412ebc,0x142cdfc,0x142cdfc,0x140b38c};
    for (U i=0;i<4;++i) {
        scene[fields[i]/4]=Addr(passes[i]);
        passes[i][0]=At(tables[i]);
        passes[i][0x14/4]=16;
        passes[i][0x1c/4]=Addr(passSlots[i]);
    }
    // Install the same post-construction vectors and renderer as Setup.
    U fieldsAfter[16];
    std::memcpy(fieldsAfter,&Word(Owner(),0x24),sizeof fieldsAfter);
    using Ctor=U (__thiscall*)(U,U,U,U,U,U);
    const U m=Addr(w.state.manager);
    Check(reinterpret_cast<Ctor>(At(0x11dc2a0))(Owner(),Addr(scene),m,m,Addr(effectTemplate),m)==Owner() &&
          passes[0][0x18/4]==1,"actual owner constructor and draw registration");
    std::memcpy(&Word(Owner(),0x24),fieldsAfter,sizeof fieldsAfter);
}
void DestroyOwner() {
    // Cleanup has released the children. No fixture-owned arrays may be freed.
    std::memset(&Word(Owner(),0x24),0,0x40);
    reinterpret_cast<void(__thiscall*)(U)>(At(0x11e6680))(Owner());
}
U rawCalls;
void __fastcall Raw(U,U,U view,U child) {
    Check(view==Owner()+4 && Id(child)==5+rawCalls && Count()==15-rawCalls &&
          Id(w.slots[4])==6+rawCalls,"listener sees actual dense order at each notification");
    ++rawCalls;
}
BOOL WINAPI ForwardFree(HANDLE heap,DWORD flags,void* p) { return HeapFree(heap,flags,p); }
void PrepareManager() {
    row=Owner();
    manager[0xc8/4]=1;
    manager[0xcc/4]=Addr(&row);
    dispatch=At(0x124ac84);
}
void DiagnosticCase(U n, Pattern pattern, bool born=true, bool opaque=false, bool provider=false) {
    Setup(n,pattern);
    if (born) Born();
    U table[]={0,0,0,Addr(&Raw)}, object=Addr(table), list=Addr(&object);
    if (opaque) {
        rawCalls=0;
        Global(0x1832e90)=1;
        Global(0x1832e94)=Addr(&list);
    }
    if (provider) Global(0x13071a8)=Addr(&ForwardFree);
    PrepareManager();
    _mm_setcsr(0x1f80);
    SetLastError(0x12345678);
    Invoke(Addr(&ManagerInvocation),Owner());
    Check(GetLastError()==0x12345678 && _mm_getcsr()==0x1f80 && esp0==esp1 &&
          ebxOut==0x11111111 && esiOut==0x22222222 && ediOut==0x33333333 && ebpOut==0x44444444 &&
          Word(Owner(),0x54)==31 && (!opaque || rawCalls==4),"diagnostic native state and callbacks");
    Global(0x13071a8)=Addr(&HeapFree);
    Cleanup();
    if (born) DestroyOwner();
}
enum NameCase { Fresh, WithListener, Redirected, Queued, ZeroRefs };
struct NameResult {
    U slots[18], notifications, mxcsr, error;
    unsigned short control, status;
};
// Run the native descriptor stage only. Cut *after* 11DB9CA releases the
// temporary, returning through the constructor's own POPs and RET 1C.
void NativeNames(U (&names)[4]) {
    constexpr B originalBytes[]={0x8b,0x44,0x24,0x58,0x8b};
    constexpr B jump[]={0xe9,0x94,0x02,0,0}; // 11DB9CF -> 11DBC68
    const U cut=At(0x11db9cf);
    Check(!std::memcmp(reinterpret_cast<void*>(cut),originalBytes,sizeof jump),"descriptor stage boundary");
    for (U i=0;i<sizeof jump;++i) ChangeByte(cut+i,jump[i]);
    using Ctor=U (__thiscall*)(U,U,U,U,U,U,U,U);
    for (U i=0;i<4;++i) {
        const U p=w.slots[4+i];
        // Release the fixture's shared handle before constructing a native one.
        reinterpret_cast<void(__thiscall*)(U)>(At(0x4f55f0))(p+0xc);
        Check(reinterpret_cast<Ctor>(At(0x11db970))(p,0,0,0,0,0,0,0)==p,"descriptor construction");
        Word(p)=At(0x1427060);
        Word(p,4)=At(0x1427084);
        Call(p,0x14,Owner()+4);
        const U d=names[i]=Word(p,0x10);
        Check(d && Word(p,0xc)==At(0x131bb04) && Word(d)==At(0x131bb00) &&
              Word(d,4)==At(0x14a2f90) && !Word(d,8) && Word(d,0xc)==1 && !Word(d,0x14) &&
              std::find(names,names+i,d)==names+i,"unique native singleton at constructor return");
    }
    for (U i=0;i<sizeof jump;++i) ChangeByte(cut+i,originalBytes[i]);
}
NameResult SingletonRun(NameCase which) {
    scenario="native singleton release";
    Setup(16,Cluster);
    Born();
    Global(0x18427b8)=Addr(GetProcessHeap());
    Global(0x146d88c)=Global(0x183b9d8)=0x80000000u;
    reinterpret_cast<Method>(At(0x4f0330))(At(0x183b9c8),At(0x1427270));
    const U sentinel=reinterpret_cast<U(__cdecl*)()>(At(0x4f5360))();
    Global(0x14a2f90)=Global(0x14a2f94)=sentinel;
    U names[4];
    NativeNames(names);
    U alternate=sentinel;
    if (which==Redirected) Word(names[0],4)=Addr(&alternate);
    if (which==Queued) Word(names[0],0x14)=1;
    if (which==ZeroRefs) Word(names[0],0xc)=0;
    U table[]={0,0,0,Addr(&Raw)}, object=Addr(table), list=Addr(&object);
    rawCalls=0;
    if (which==WithListener) {
        Global(0x1832e90)=1;
        Global(0x1832e94)=Addr(&list);
    }
    PrepareManager();
    NameResult result{};
    unsigned short control=0x27f, status;
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr(0x1f80);
    SetLastError(0x12345678);
    Invoke(Addr(&ManagerInvocation),Owner());
    result.error=GetLastError();
    result.mxcsr=_mm_getcsr();
    __asm fnstcw word ptr [control]
    __asm fnstsw word ptr [status]
    result.control=control;
    result.status=status;
    result.notifications=rawCalls;
    Check(Count()==12 && rawCalls==(which==WithListener ? 4u : 0u) && esp0==esp1 &&
          ebxOut==0x11111111 && esiOut==0x22222222 && ediOut==0x33333333 && ebpOut==0x44444444 &&
          Word(Owner(),0x54)==31,"native singleton manager and callback state");
    for (U i=0;i<18;++i) {
        result.slots[i]=w.slots[i]==Canary ? Canary : Id(w.slots[i]);
        Check(result.slots[i]==(i<4 ? i+1 : i<12 ? i+5 : i<16 ? 16 : Canary),
              "singleton survivor order, stale slots and guard");
    }
    const bool detached=which==Redirected || which==Queued || which==ZeroRefs;
    U node=Global(0x14a2f90);
    for (U i=4;i>(detached ? 1u : 0u);--i) {
        Check(node==names[i-1] && !Word(node,0xc) && Word(node,0x14)==1,
              "last references enqueued in reverse deletion order");
        node=Word(node,8);
    }
    Check(node==sentinel && Global(0x14a2f94)==sentinel,"original queue sentinel retained");
    if (detached) {
        const U d=names[0];
        Check(which==Redirected ? alternate==d && Word(d,8)==sentinel && !Word(d,0xc) :
              which==Queued ? !Word(d,0xc) && Word(d,0x14)==2 :
                              Word(d,0xc)==UINT32_MAX && !Word(d,0x14),
              "refused descriptor still executes native release");
        reinterpret_cast<void(__cdecl*)(U)>(At(0x453880))(d);
    }
    Cleanup();
    DestroyOwner();
    reinterpret_cast<void(__thiscall*)(U)>(At(0x4f6000))(At(0x14a2f90));
    Check(!Global(0x14a2f90) && !Global(0x14a2f94),"native queue and sentinel disposed");
    reinterpret_cast<void(__cdecl*)()>(At(0x13055b0))();
    return result;
}
void CheckNames(const NameResult& baseline,NameCase which) {
    const auto observed=SingletonRun(which);
    Check(!std::memcmp(&baseline,&observed,sizeof observed),"singleton callbacks, slots, FP and LastError");
}
void DumpCases(const char* path,const NameResult& baseline) {
    scenario="eligibility mapped histogram";
    StartGate();
    DiagnosticCase(0,None,false);
    DiagnosticCase(16,None);
    DiagnosticCase(16,Cluster,false); // retired address is not a fresh birth
    DiagnosticCase(16,Front);
    DiagnosticCase(16,Last);
    DiagnosticCase(16,Cluster);
    DiagnosticCase(16,All);
    DiagnosticCase(1400,Cluster);
    DiagnosticCase(16,Mixed);
    DiagnosticCase(16,Cluster,true,true);
    DiagnosticCase(16,Cluster,true,false,true);
    CheckNames(baseline,Fresh);
    Check(stats.magic==0x31474545 && stats.version==1 && stats.byte_size==sizeof stats &&
          !(stats.sequence&1) && stats.enabled==1 && stats.hook_mask==255 && stats.generation &&
          stats.bin_count==576 && stats.starts==12 && stats.completes==12 && !stats.active &&
          !stats.partial && !stats.dropped && !stats.unpaired && !stats.ownerOverflow &&
          !stats.threadOverflow && !stats.fault && stats.ctors==10 && stats.dtors==10 &&
          stats.unknownBirth==2 && stats.modelOpened==4 && stats.preOpeningWords==1230 &&
          stats.zeroTailErases==3 && stats.listenerCalls==4,"diagnostic header conservation");
    auto check = [](const erase::EligibilityBin& b,U count,U erases,U words,U modeled,U covered,U writes) {
        Check(b.completed_scopes==count && b.actual_erases==erases && b.stock_suffix_words==words &&
              b.modeled_scopes==modeled && b.modeled_covered_suffix_words==covered &&
              b.modeled_normalization_writes==writes,"actual erases, second-erase model or barrier");
    };
    check(stats.bins[0][0][1][0],1,0,0,0,0,0);
    check(stats.bins[1][0][0][0],1,0,0,0,0,0);
    check(stats.bins[1][2][1][0],1,4,38,0,0,0);
    check(stats.bins[1][1][0][0],2,2,15,0,0,0);
    check(stats.bins[1][2][0][0],2,8,76,2,54,22);
    check(stats.bins[1][3][0][0],1,16,120,1,105,15);
    check(stats.bins[2][5][0][0],1,350,306075,1,305026,1049);
    check(stats.bins[1][2][0][1],1,2,15,0,0,0);
    check(stats.bins[1][2][0][2],1,4,38,0,0,0);
    check(stats.bins[1][2][0][3],1,4,38,0,0,0);
    if (path) {
        HANDLE file=CreateFileA(path,GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
        Check(file!=INVALID_HANDLE_VALUE,"exclusive new snapshot output");
        DWORD bytes=0;
        const BOOL ok=WriteFile(file,&stats,sizeof stats,&bytes,nullptr);
        Check(CloseHandle(file) && ok && bytes==sizeof stats,"write native snapshot");
    }
    StopGate();
}
DWORD WINAPI ForeignDraw(void*) {
    Call(Owner(),4,0);
    return 0;
}
int DrawAtFirstChild(EXCEPTION_POINTERS* e, bool foreign) {
    if (e->ExceptionRecord->ExceptionCode!=STATUS_GUARD_PAGE_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    Check(e->ExceptionRecord->ExceptionInformation[1]==Addr(w.slots),"guarded first primary read");
    if (foreign) {
        HANDLE worker=CreateThread(nullptr,0,ForeignDraw,nullptr,0,nullptr);
        Check(worker && WaitForSingleObject(worker,5000)==WAIT_OBJECT_0,"concurrent native draw returned");
        CloseHandle(worker);
    } else ForeignDraw(nullptr);
    return EXCEPTION_CONTINUE_EXECUTION;
}
void Overlap(bool foreign) {
    Setup(16,Cluster);
    Born();
    auto* page=static_cast<U*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(page!=nullptr,"guarded draw vector");
    std::copy_n(w.slots,18,page);
    w.slots=page;
    Word(Owner(),0x2c)=Addr(page);
    DWORD old;
    Check(VirtualProtect(page,4096,PAGE_READWRITE|PAGE_GUARD,&old)!=0,"arm nested draw");
    __try { Invoke(Addr(&ManagerInvocation),Owner()); }
    __except (DrawAtFirstChild(GetExceptionInformation(),foreign)) { Check(false,"unexpected draw exit"); }
    Check(Count()==12,"nested draw preserved removals");
    Cleanup();
    DestroyOwner();
    VirtualFree(page,0,MEM_RELEASE);
}
U recursion;
void __fastcall Reenter(U self,U,U time) {
    if (self==w.item[0].backend) {
        if (++recursion<11) Call(Owner(),0x18,time);
        --recursion;
    }
    reinterpret_cast<Method>(At(0x44a780))(self,time);
}
void Eligibility(const char* path) {
    Check(SetEnvironmentVariableW(TraceVariable,L"1")!=0,"opt in to passive trace");
    scenario="eligibility partial installation rollback";
    const B saved=*reinterpret_cast<B*>(At(0x11b1f50));
    ChangeByte(At(0x11b1f50),0xcc);
    Check(erase::Install(At(0x400000),extent,erase::EnableErase)==0x11b1f50 && Restored() &&
          !std::memcmp(original,reinterpret_cast<void*>(stock),0x124b2c7-Start),
          "foreign observer window rolls back all primary hooks");
    ChangeByte(At(0x11b1f50),saved);
    const auto baseline=SingletonRun(Fresh);
    const auto notified=SingletonRun(WithListener);
    DumpCases(path,baseline);
    StartGate();
    CheckNames(notified,WithListener);
    for (auto which : {Redirected,Queued,ZeroRefs}) CheckNames(baseline,which);
    const auto& rejected=stats.bins[1][2][0][1];
    const auto& listenerBin=stats.bins[1][2][0][3];
    Check(rejected.completed_scopes==3 && rejected.actual_erases==12 && rejected.stock_suffix_words==114 &&
          listenerBin.completed_scopes==1 && listenerBin.actual_erases==4 && listenerBin.stock_suffix_words==38 &&
          !stats.bins[1][2][0][2].completed_scopes && stats.listenerCalls==4 &&
          !stats.modelOpened && !stats.fault && !stats.partial,"singleton shape refusals and listener barrier");
    StopGate();
    StartGate();
    Whole();
    Drawing();
    UpdateEdges();
    StopGate();
    Check(stats.partial && !stats.active,"unwound update not in complete histogram");
    scenario="permanent barrier after a modeled opening";
    StartGate();
    Setup(16,Cluster);
    Born();
    U customView[5];
    std::memcpy(customView,reinterpret_cast<void*>(Word(w.slots[6],0x14)),sizeof customView);
    Word(w.slots[6],0x14)=Addr(customView);
    Invoke(Addr(&ManagerInvocation),Owner());
    const auto& stopped=stats.bins[1][2][0][1];
    Check(stopped.completed_scopes==1 && stopped.actual_erases==4 && stopped.stock_suffix_words==38 &&
          stopped.modeled_scopes==1 && stopped.modeled_covered_suffix_words==10 &&
          stopped.modeled_normalization_writes==11 && stats.preOpeningWords==11,
          "third erase has an unknown view, so only the second is covered");
    Cleanup();
    DestroyOwner();
    StopGate();
    scenario="eligibility overlapping access";
    StartGate();
    Overlap(false);
    Overlap(true);
    const auto& b=stats.bins[1][2][0][4];
    Check(b.completed_scopes==2 && b.actual_erases==8 && b.stock_suffix_words==76 &&
          !b.modeled_scopes && !stats.active,"nested and foreign arrival bar both models");
    Setup(1,None);
    Global(0x1426ff4)=Addr(&Reenter);
    Invoke(stock,Owner());
    Global(0x1426ff4)=At(0x44a780);
    Check(stats.threadOverflow && stats.dropped && stats.unpaired && stats.partial &&
          !stats.active && stats.starts==stats.completes+stats.partial+stats.dropped &&
          stats.completes==2,"bounded nesting refuses incomplete scopes");
    Cleanup();
    DiagnosticCase(16,Cluster,false);
    const auto& refused=stats.bins[1][2][1][7];
    Check(refused.completed_scopes==1 && refused.actual_erases==4 && refused.stock_suffix_words==38 &&
          !refused.modeled_scopes,"later complete work remains visible after overflow");
    StopGate();
    StartGate();
    stats.starts=UINT64_MAX;
    Setup(0,None);
    Invoke(stock,Owner());
    Check(stats.starts==UINT64_MAX && stats.enabled==2 && !(stats.sequence&1),"arithmetic overflow latches");
    Cleanup();
    StopGate();
    SetEnvironmentVariableW(TraceVariable,nullptr);
}
#include "native_effect_compact_oracle.inl"
} // namespace

int main(int argc, char** argv) {
    const bool dump = argc == 4 && !std::strcmp(argv[2],"--dump-eligibility");
    Check(argc == 2 || dump || (argc == 3 && !std::strcmp(argv[2],"--bench")),
          "usage: native_effect_erase_oracle <stock Napoleon.exe> [--bench | --dump-eligibility NEW_PATH]");
    SetEnvironmentVariableW(TraceVariable,nullptr);
    Map(argv[1]); CopyReference();
    for (U va : {Window,Shift,End-1,DrawSite,UpdateSite}) {
        const B old = *reinterpret_cast<B*>(At(va));
        ChangeByte(At(va),0xcc);
        const U expected = va == DrawSite || va == UpdateSite ? va : Shift;
        Check(erase::Install(At(0x400000),extent,erase::EnableErase) == expected && !ReadStatus()[erase::Installed] &&
              *reinterpret_cast<B*>(At(va)) == 0xcc,"refuse foreign window without taking ownership");
        ChangeByte(At(va),old);
        Check(Restored(),"failed installation no partial writes");
    }
    StartGate();
    const U parked = At(Shift+5) + Word(At(Shift+1));
    SealReference(parked);
    scenario = "installed publication"; Windows(At(Window),true);
    Whole();
    Drawing(); UpdateEdges(); ParkedLoops();
    if (argc == 3) {
        LARGE_INTEGER f; QueryPerformanceFrequency(&f);
        DrawBench(f.QuadPart);
        for (U n : {1024u,8192u,16384u}) for (U deaths : {0u,1u,128u}) Bench(n,deaths,f.QuadPart);
    }
    scenario = "foreign replacement at shutdown";
    ChangeByte(At(Shift+5),0xcc);
    auto failure = ReadStatus(); failure[erase::LastRefusal] = Shift;
    Check(erase::Remove() == Shift && ReadStatus() == failure &&
          *reinterpret_cast<B*>(At(Shift+5)) == 0xcc,"failed stop retains ownership and foreign bytes");
    ChangeByte(At(Shift+5),0x90);
    // Even before a successful retry, a retained gate must forward stock
    // without accepting any more work or updating counters.
    Run(reference,Addr(original),1400,Front); Run(trial,stock,1400,Front);
    Check(ReadStatus() == failure && !std::memcmp(&reference,&trial,sizeof trial),"failed stop closes admission");
    scenario = "closed and parked";
    StopGate();
    Windows(At(Window),false); Windows(Addr(original+320),false);
    scenario = "restarted";
    StartGate(); Windows(At(Window),true); StopGate();
    Eligibility(dump ? argv[3] : nullptr);
    compact_test::RunAll();
    VirtualFree(original,0,MEM_RELEASE);
    VirtualFree(reinterpret_cast<void*>(At(0x400000)),0,MEM_RELEASE);
    std::puts("PASS: effect erase, native 11F4400/124B1E0 dispatch, callback mutation, exceptions, publication, counters and lifecycle");
    return 0;
}
