#include "native_memory_trace.h"
#include "../core/kntwr_entry_patch.h"
#include <initializer_list>
#ifndef KNTWR_MEMORY_TRACE_ORACLE
#include "native_vegetation_trace.h"
#endif
#include <bcrypt.h>
#include <evntprov.h>
#include <evntrace.h>
#include <limits.h>

namespace kntwr_memory_trace {
namespace {
static_assert(sizeof(void*) == 4);
constexpr GUID Provider = {0x663e6e70,0xfbc2,0x4d73,{0xa8,0xd6,0x97,0xf7,0x4e,0x08,0xda,0x68}};
constexpr LONG Closed = LONG_MIN;
REGHANDLE provider;
alignas(8) volatile LONG64 sequence;
volatile LONG admission = Closed, failures;
__declspec(thread) U depth;
U d3d, game, coverageFlags;
bool ready;
#ifdef KNTWR_MEMORY_TRACE_ORACLE
Observer observe;
#endif

// The outer span owns admission through its End, including nested observations
// after Stop closes the gate. Range/Relation/Fault can also be standalone.
bool Enter() {
    if (depth) { ++depth; return true; }
    LONG n = admission;
    while (n >= 0) {
        const LONG prior = InterlockedCompareExchange(&admission,n+1,n);
        if (prior == n) { depth = 1; return true; }
        n = prior;
    }
    return false;
}
void Leave() { if (!--depth) InterlockedDecrement(&admission); }

template<class T> bool Emit(Event id, T& row) {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    row.stamp = {uint64_t(InterlockedIncrement64(&sequence)),uint64_t(now.QuadPart),GetCurrentThreadId()};
    bool sent;
#ifdef KNTWR_MEMORY_TRACE_ORACLE
    if (observe) sent = observe(id,&row,sizeof(row));
    else
#endif
    {
        const EVENT_DESCRIPTOR descriptor = {USHORT(id),1,0,5,0,0,1};
        EVENT_DATA_DESCRIPTOR data;
        EventDataDescCreate(&data,&row,sizeof(row));
        sent = EventEnabled(provider,&descriptor) && EventWrite(provider,&descriptor,1,&data) == ERROR_SUCCESS;
    }
    if (!sent) InterlockedIncrement(&failures);
    return sent;
}
template<class T> void Standalone(Event id, T row) {
    const DWORD error = GetLastError();
    if (Enter()) {
        Emit(id,row);
        Leave();
    }
    SetLastError(error);
}

U Word(U address) { return *reinterpret_cast<const U*>(address); }
U Byte(U address) { return *reinterpret_cast<const uint8_t*>(address); }

// The three constructors share a resource base. A driver Lock can also write
// the pointer field, so a non-null pointer alone is never a backing witness.
void Inspect(TextureBacking& t, U returned, U status) {
    const U r = t.root;
    const bool cube = t.kind == 5, volume = t.kind == 4;
    const U size = cube ? 0x158 : volume ? 0x128 : 0x100;
    t.result = Word(status);
    if (LONG(t.result) < 0) { t.flags |= ConstructorFailed; return; }
    if (returned != r || !r || r > UINT32_MAX-size || !t.device || t.device > UINT32_MAX-0x3218 ||
        Word(r) != d3d+(cube ? 0x46cc : volume ? 0x442c : 0x1490) ||
        Word(r+8) != d3d+(cube ? 0x4658 : volume ? 0x4488 : 0x141c) ||
        Word(r+0x60) != d3d+(cube ? 0x4674 : volume ? 0x43d4 : 0x1438) ||
        Word(r+0x14) != t.device || Word(r+(cube ? 0x70 : 0x6c)) != t.kind) {
        t.flags |= InvalidLayout;
        return;
    }
    t.deviceType = Word(t.device+0x2b38);
    t.resource = r+0x60;
    t.pool = Word(r+0x40);
    t.storagePool = Word(r+(cube ? 0x78 : 0x74));
    t.managedRecord = Word(r+0x28);
    t.usage = Word(r+0x54);
    t.format = Word(r+0x50);
    t.levels = Byte(r+0x58);
    t.storageLevels = Byte(r+0x5c);
    const U dimensions = r+(cube ? 0x84 : volume ? 0x78 : 0x80);
    t.width = Word(dimensions);
    t.height = Word(dimensions+4);
    t.depth = volume ? Word(dimensions+8) : 1;
    const U backing = r+(cube ? 0x120 : volume ? 0x118 : 0xec);
    t.bytes = Word(backing);
    t.aligned = Word(backing+4);
    if (!cube && !volume) {
        if (Word(r+0xf4) == 1) t.flags |= RuntimeOwned2D;
        else if (t.aligned && t.storagePool == 2) t.flags |= ExternalBacking;
    }
    if (!t.width || !t.height || !t.depth || !t.levels || !t.storageLevels || !Word(r+0x64)) {
        t.flags |= InvalidLayout;
        return;
    }
    const U child = Word(Word(r+0x64));
    t.childVtableRva = Word(child)-d3d;
    if (t.storagePool != 2 && t.storagePool != 3) return;
    if (t.childVtableRva != (cube ? 0x45ccu : volume ? 0x4398u : 0x14ecu) ||
        Word(child+(volume ? 4 : 8)) != r || !t.bytes || !t.aligned ||
        (cube && uint64_t(Word(r+0x68))*6 != t.bytes)) {
        t.flags |= InvalidLayout;
        return;
    }
    if ((t.flags & (SharedHandle|SourceResource)) || (!cube && !volume && !(t.flags & RuntimeOwned2D))) return;
    // 5adf0 aligns LocalAlloc(B+32) to the next 32-byte boundary and
    // stores its offset just before the payload. Never probe external pBits.
    if (t.aligned < 32 || (t.aligned & 31)) { t.flags |= InvalidLayout; return; }
    const U delta = Word(t.aligned-4);
    if (delta < 4 || delta > 32 || uint64_t(t.aligned-delta)+t.bytes+32 > (uint64_t(1)<<32)) {
        t.flags |= InvalidLayout;
        return;
    }
    t.delta = delta;
    t.raw = t.aligned-delta;
    t.flags = (t.flags & ~UnknownBacking) | OwnedBacking;
}

// Limit SEH recovery to observer reads; the native constructor unwinds normally.
__declspec(noinline) void InspectSafely(TextureBacking& row, U returned, U status) {
    __try { Inspect(row,returned,status); }
    __except(EXCEPTION_EXECUTE_HANDLER) { row.flags |= InvalidLayout; }
}

// x86 __fastcall leaves this in ECX and puts a by-value aggregate entirely
// on the stack, matching the native __thiscall's 15 (cube: 14) DWORDs.
template<U N> struct Arguments { U word[N]; };
template<U Kind, U Target, U N> __declspec(noinline) U __fastcall Constructor(U root, U, Arguments<N> args) {
    using Native = U (__thiscall*)(U,Arguments<N>);
    const auto original = reinterpret_cast<Native>(d3d+Target);
    const uint64_t span = Begin(TextureCategory,root,Kind);
    if (!span) return original(root,args);
    const U callRva = reinterpret_cast<U>(_ReturnAddress())-d3d-5;
    U returned = 0;
    __try {
        returned = original(root,args);
    } __finally {
        const DWORD error = GetLastError();
        TextureBacking row{};
        row.span = span;
        row.kind = Kind;
        row.callRva = callRva;
        row.root = root;
        row.device = args.word[0];
        row.inputPool = args.word[N-5];
        row.result = U(E_UNEXPECTED);
        row.flags = UnknownBacking;
        if (args.word[N-3]) row.flags |= SharedHandle;
        if (args.word[N-2]) row.flags |= SourceResource;
        if (row.callRva == 0xf04c7 || row.callRva == 0xf19e1 || row.callRva == 0xf3bc0) row.flags |= InternalClone;
        if (AbnormalTermination()) row.flags |= ConstructorFailed;
        else InspectSafely(row,returned,args.word[N-1]);
        Emit(TextureBackingId,row);
        End(span,row.result);
        SetLastError(error);
    }
    return returned;
}

// FF7F20 callers ending in `add esp,8; ret` (or `ret 4`). Their own return
// address immediately follows FF7F20's two words, with no saved registers
// or locals in between. Never probe a speculative stack slot on other paths.
constexpr U HeapLeaves[] = {
    0x444b1f,0x444b5a,0x445a6d,0x445ec9,0x445eea,0x446c47,0x446c6d,0x4478a5,
    0x449dfd,0x449e2a,0x4534fa,0x45351d,0x45354d,0x453581,0x4535ad,0x4535dd,
    0x45360d,0x45363d,0x45366d,0x48de3d,0x48de6a,0x48de8d,0x48debd,0x48deed,
    0x48df1d,0x48df53,0x4ffd0d,0x4ffd43,0x4ffd6a,0x4ffd8a,0x4ffdad,0x4ffdda,
    0x4ffdfd,0x4ffe2d,0x4ffe5d,0x58b47a,0x58b49d,0x58b4ca,0x58b4ea,0x682e4a,
    0x682e71,0x682e9a,0x7075dd,0x70760a,0x70762a,0x70764d,0x70767d,0x7076ad,
    0x7076da,0x7076fc,0x7df92d,0x869b73,0x869b8f,0x8fbe7d,0x9831ca,0xa2c12d,
    0xa2c161,0xac49cd,0xac49fd,0xac4a2d,0xb8072a,0xbdc0aa,0xc73add,0xdbb07a,
    0xdbb0a3,0xdbb0d1,0xdbb0fd,0xdbb12d,0xdbb161,0xdbb18d,0xdbb1bd,0xdbb1ea,
    0xdbb20a,0xdbb22d,0xdbb25d,0xdbb293,0xdbb2ba,0xdbb2da,0xdbb2fd,0xdbb32d,
    0xdbb35c,0xdec2cd,0xe3c48d,0xe3c4bd,0xe3c4ea,0xe3c50a,0xe3c52d,0xe3c55d,
    0xe3c58a,0xe3c5ad,0xe723cd,0xe723fa,0xe72421,0xe7244d,0xe7247d,0xe724ad,
    0xe724d3,0xef367d,0xef36aa,0xef36ca,0xef36ea,0xef370d,0xef373d,0xef376d,
    0xef379a,0xf262ad,0xf262dd,0xf2630a,0xf2632d,0xf2635d,0xf2638d,0xf65dad,
    0xf65ddd,0xf65e0d,0xf8e4dd,0xfafdfd,0xff834c,0xff89ad,0x10c788d,0x10ca44a,
    0x10d314f,0x110ac9d,0x110accd,0x11b546d,0x11b549d,0x11b54cd,0x11b54fd,0x124f38d
};
// Same two-push shape for 30 of 49 direct callers of 1271290. The rest
// have locals; report only the actual caller return address in that case.
constexpr U AlignedLeaves[] = {
    0x45368f,0x4536b2,0x48df6f,0x48df92,0x4c36eb,0x4c370f,0x4c372e,0x4c6c72,
    0x4c6c8f,0x4c6cb6,0x4c6cee,0x4c6d0f,0x4c6d2f,0x4c6d4b,0x4c92af,0x4c92cf,
    0x58b508,0x619a8f,0x8fbea2,0x8fbec2,0xe3c5cd,0x101d190,0x10429f2,0x1042a0d,
    0x1042a2f,0x110acf2,0x110ad16,0x110ad2d,0x110ad4d,0x110be1f
};
template<U N> bool HeapLeaf(U ret, const U (&leaves)[N], U target, U common) {
    const U va = ret-game+0x400000;
    if (va != common) {
        U lo = 0, hi = N;
        while (lo < hi) {
            const U mid = (lo+hi)/2;
            if (leaves[mid] < va) lo = mid+1;
            else hi = mid;
        }
        if (lo == N || leaves[lo] != va) return false;
    }
    if (Byte(ret-5) != 0xe8 || ret+Word(ret-4) != game+target) return false;
    const U tail = Word(ret);
    return tail == 0xc308c483 || (tail == 0xc208c483 && Byte(ret+4)==4 && !Byte(ret+5));
}

bool ReadHeapCaller(HeapCaller& row, const U* stack, U result, U aligned) {
    __try {
        row.ptr = result;
        if (aligned) {
            // 1271290: return, padded size, saved ESI, saved EBP, caller,
            // logical size, alignment, [verified leaf return]. The CRT has
            // not yet shifted the raw pointer or written its free prefix.
            if (stack[0]!=game+0xe712cb) return false;
            row.heap = Word(game+0x14427b8);
            row.size = stack[1];
            row.caller = stack[4];
            if (HeapLeaf(row.caller,AlignedLeaves,0xe71290,0x4c372e)) row.client = stack[7];
            return row.heap != 0;
        }
        // Stack: return, registration(ptr, owner), local Pair, FF7F20 return,
        // size, requested owner, [verified leaf return]. On fallback the
        // returned owner may differ; use only its actual HeapAlloc handle.
        if (stack[0]!=game+0xbf7f65 || result!=stack[1] || result!=stack[3] ||
            stack[2]!=stack[4] || Word(stack[2])!=game+0xfede38) return false;
        row.owner = stack[2];
        row.ownerId = Word(row.owner+4);
        row.heap = Word(row.owner+8);
        row.size = stack[6];
        row.caller = stack[5];
        if (HeapLeaf(row.caller,HeapLeaves,0xbf7f20,0x10d314f)) row.client = stack[8];
        return row.heap != 0;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

__declspec(noinline) U __fastcall ObserveAllocation(const U* stack, U aligned) {
    using Register = U (__cdecl*)(U,U);
    using Malloc = U (__cdecl*)(U);
    const bool admitted = Enter();
    U result = 0;
    __try {
        // Preserve native retries, failures and exceptions. Only the final
        // successful result is tagged, before the caller can publish it.
        result = aligned ? reinterpret_cast<Malloc>(game+0xe7d858)(stack[1])
                         : reinterpret_cast<Register>(game+0xbf7d50)(stack[1],stack[2]);
        if (admitted && result) {
            const DWORD error = GetLastError();
            HeapCaller row{};
            if (ReadHeapCaller(row,stack,result,aligned)) Emit(HeapCallerId,row);
            else InterlockedIncrement(&failures);
            SetLastError(error);
        }
    } __finally { if (admitted) Leave(); }
    return result;
}
__declspec(naked) void HeapGate() {
    __asm {
        mov ecx, esp
        xor edx, edx
        jmp ObserveAllocation
    }
}
__declspec(naked) void AlignedGate() {
    __asm {
        mov ecx, esp
        mov edx, 1
        jmp ObserveAllocation
    }
}

struct Site { U rva, target, gate; };
const Site sites[] = {
    {0x4a2e9,0x4a500,reinterpret_cast<U>(&Constructor<3,0x4a500,15>)},
    {0xf04c7,0x4a500,reinterpret_cast<U>(&Constructor<3,0x4a500,15>)},
    {0xf19e1,0xf102c,reinterpret_cast<U>(&Constructor<4,0xf102c,15>)},
    {0xf1df5,0xf102c,reinterpret_cast<U>(&Constructor<4,0xf102c,15>)},
    {0xf3bc0,0xf3148,reinterpret_cast<U>(&Constructor<5,0xf3148,14>)},
    {0xf3f5f,0xf3148,reinterpret_cast<U>(&Constructor<5,0xf3148,14>)},
    {0xbf7f60,0xbf7d50,reinterpret_cast<U>(&HeapGate)},
    {0xe712c6,0xe7d858,reinterpret_cast<U>(&AlignedGate)}
};
constexpr U SiteCount = sizeof(sites)/sizeof(sites[0]), HeapIndex = SiteCount-2;
bool heapCallers;
U SiteAddress(U i) { return (i>=HeapIndex ? game : d3d)+sites[i].rva; }

bool Authenticate() {
    HMODULE module = GetModuleHandleW(L"d3d9.dll");
    const U base = reinterpret_cast<U>(module);
    if (!base || (d3d && base != d3d)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || U(dos->e_lfanew) > 4096-sizeof(IMAGE_NT_HEADERS32)) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base+dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
        nt->FileHeader.TimeDateStamp != 0x0da5be64 || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        nt->OptionalHeader.SizeOfImage != 0x179000) return false;
    wchar_t path[MAX_PATH];
    const DWORD n = GetModuleFileNameW(module,path,MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    HANDLE file = CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    HANDLE map = GetFileSizeEx(file,&size) && size.QuadPart == 1550976 ?
        CreateFileMappingW(file,nullptr,PAGE_READONLY,0,0,nullptr) : nullptr;
    CloseHandle(file);
    if (!map) return false;
    auto* bytes = static_cast<PUCHAR>(MapViewOfFile(map,FILE_MAP_READ,0,0,0));
    CloseHandle(map);
    if (!bytes) return false;
    constexpr uint8_t expected[] = {
        0xda,0x33,0x2f,0x72,0x1a,0x59,0xdc,0x73,0xf8,0xfd,0xb3,0x2a,0xcd,0x67,0x55,0xdd,
        0x0d,0xda,0xe7,0x26,0xf7,0x83,0x42,0xd8,0xd7,0x3c,0x32,0xb1,0x4a,0xbb,0x21,0xe5
    };
    uint8_t digest[32];
    BCRYPT_ALG_HANDLE alg;
    bool matched = false;
    if (!BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)) {
        matched = !BCryptHash(alg,nullptr,0,bytes,size.LowPart,digest,sizeof(digest)) &&
                  !memcmp(digest,expected,sizeof(expected));
        BCryptCloseAlgorithmProvider(alg,0);
    }
    UnmapViewOfFile(bytes);
    if (!matched) return false;
    // A peer may have fetched the CALL but not entered admission at Stop.
    HMODULE pinned;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(module),&pinned) || pinned != module) return false;
    if (!d3d) d3d = base;
    return true; // BootstrapLargeRender already pins this runtime.
}

bool CodePage(U rva) {
    MEMORY_BASIC_INFORMATION m{};
    return VirtualQuery(reinterpret_cast<void*>(d3d+rva),&m,sizeof(m)) && m.State == MEM_COMMIT &&
        m.Type == MEM_IMAGE && m.AllocationBase == reinterpret_cast<void*>(d3d) &&
        !(m.Protect & PAGE_GUARD) && (m.Protect & (PAGE_EXECUTE_READ|PAGE_EXECUTE_WRITECOPY|PAGE_EXECUTE_READWRITE));
}
bool Pins() {
    const auto pin = [](U rva,const auto& bytes) {
        return CodePage(rva) && !memcmp(reinterpret_cast<const void*>(d3d+rva),bytes,sizeof(bytes)-1);
    };
    if (!CodePage(0x1000) || !CodePage(0x2000) || !CodePage(0x4000)) return false;
    for (U t : {0x1008u,0x2034u,0x2d44u}) {
        if (Word(d3d+t+23*4) != d3d+0x49920 || Word(d3d+t+24*4) != d3d+0xdd7a0 ||
            Word(d3d+t+25*4) != d3d+0xdd040) return false;
    }
    // Native prologues, type selectors, vptr pairs, sizes, aligned stores and allocator.
    return pin(0x4a500,"\x8b\xff\x55\x8b\xec\x83\xe4\xf8\x81\xec\x1c\x04\x00\x00") &&
        pin(0xf102c,"\x8b\xff\x55\x8b\xec\x83\xe4\xf8\x81\xec\xf4\x03\x00\x00") &&
        pin(0xf3148,"\x8b\xff\x55\x8b\xec\x83\xe4\xf8\xb8\x94\x15\x00\x00\xe8\x36\x8b\xf9\xff") &&
        pin(0x4f574,"\x8b\x45\x14\x89\x83\x38\x2b\x00\x00") &&
        pin(0x4a637,"\xc7\x07") && Word(d3d+0x4a639)==d3d+0x1490 && Word(d3d+0x4a640)==d3d+0x1438 &&
        pin(0xf10b0,"\xc7\x07") && Word(d3d+0xf10b2)==d3d+0x442c && Word(d3d+0xf10c0)==d3d+0x43d4 &&
        pin(0xf31bd,"\xc7\x03") && Word(d3d+0xf31bf)==d3d+0x46cc && Word(d3d+0xf31cd)==d3d+0x4674 &&
        pin(0x4a924,"\x89\x87\xec\x00\x00\x00") &&
        pin(0x4a961,"\x89\x87\xf0\x00\x00\x00\xc7\x44\x24\x28\x00\x00\x00\x00\xc6\x44\x24\x0f\x01\xeb\x50") &&
        pin(0x4a976,"\x6a\x01\x8b\xd0\x8d\x4c\x24\x1c\xe8\x6d\x04\x01\x00\x8b\x44\x24\x1c\x83\xc4\x04\x89\x87\xf0\x00\x00\x00\x85\xc0") &&
        pin(0x4a9bc,"\xc7\x87\xf4\x00\x00\x00\x01\x00\x00\x00\xc7\x47\x74\x02\x00\x00\x00") &&
        pin(0xf1169,"\x8b\x97\x18\x01\x00\x00\x8d\x4c\x24\x1c\x6a\x01\xe8\x76\x9c\xf6\xff\x8b\x44\x24\x20\x89\x87\x1c\x01\x00\x00") &&
        pin(0xf32a2,"\x89\xbb\x20\x01\x00\x00") &&
        pin(0xf32c8,"\x6a\x01\x8b\xd7\x8d\x4c\x24\x24\xe8\x1b\x7b\xf6\xff\x8b\x44\x24\x24\x89\x83\x24\x01\x00\x00") &&
        pin(0x5adf0,"\x8b\xff\x55\x8b\xec\x51\x56\x8b\xf1\x85\xf6\x74\x4d\x85\xd2\x74\x59\x83\x7d\x08\x00\x8d\x42\x20\x74\x28"
                    "\x8b\xd0\x8d\x4d\xfc\xe8\x50\x00\x00\x00\x85\xc0\x75\x39\x8b\x55\xfc\x8b\xc2\x6a\x20\x83\xe0\x1f\x59\x2b\xc8\x8d\x04\x11\x89\x48\xfc\x89\x06\x33\xc0\x5e\xc9\xc3") &&
        pin(0x5ae64,"\x8b\xff\x56\x8b\xf1\x85\xf6\x0f\x84\x41\xef\x03\x00\x85\xd2\x74\x1a\x52\x6a\x40\xff\x15") &&
        Word(d3d+0x5ae7a)==d3d+0x164344 && pin(0x5ae7e,"\x85\xc0\x74\x06\x89\x06\x33\xc0\x5e\xc3");
}

bool GameCode(U i) {
    MEMORY_BASIC_INFORMATION m{};
    return VirtualQuery(reinterpret_cast<void*>(SiteAddress(i)),&m,sizeof(m)) &&
        m.AllocationBase==reinterpret_cast<void*>(game) && m.State==MEM_COMMIT &&
        !(m.Protect & PAGE_GUARD) && (m.Protect & (PAGE_EXECUTE_READ|PAGE_EXECUTE_WRITECOPY|PAGE_EXECUTE_READWRITE));
}
bool HeapPins() {
    const U d = game-0x400000;
    const auto pin = [d](U va,const auto& bytes) {
        return !memcmp(reinterpret_cast<const void*>(d+va),bytes,sizeof(bytes)-1);
    };
    __try {
        // FF8350 thiscall(out Pair*,size) forwards size unchanged to
        // HeapAlloc([this+8],flags,size); success returns {raw,this}.
        return Word(d+0x13ede3c)==d+0xff8350 && Word(d+0x13ede40)==d+0xff7fb0 &&
            pin(0xff8350,"\x56\x57\x8b\x7c\x24\x10\x8b\xf1\x57\xff\x35") &&
            Word(d+0xff835b)==d+0x1462ce8 && pin(0xff835f,"\xff\x76\x08\xff\x15") &&
            Word(d+0xff8364)==d+0x13071a4 && pin(0xff8368,"\x8b\xc8\x85\xc9\x75\x6c") &&
            pin(0xff83da,"\x8b\x44\x24\x0c\x5f\x89\x70\x04\x89\x08\x5e\xc2\x08\x00") &&
            pin(0xff7f26,"\x83\xec\x08") &&
            pin(0xff7f3f,"\x8b\x4c\x24\x10\x8d\x14\x24\xff\x74\x24\x0c\x52\x8b\x01\xff\x50\x04"
                         "\x8b\x04\x24\x85\xc0\x75\x04\x83\xc4\x08\xc3\xff\x74\x24\x04\x50"
                         "\xe8\xeb\xfd\xff\xff\x83\xc4\x08\x83\xc4\x08\xc3") &&
            pin(0xff7d50,"\x8b\x4c\x24\x08\xe8\xf7\xcc\x4b\xff\x8b\x4c\x24\x04\xc1\xe9\x0c\x88\x81") &&
            Word(d+0xff7d62)==d+0x165f508 && pin(0xff7d66,"\x8b\x44\x24\x04\xc3") &&
            pin(0x4b4a50,"\x8b\x41\x04\xc3") &&
            // 1271290 grows the request by max(4,alignment)+3. Its malloc
            // thunk tail-jumps to 128C9F4; successful EAX is still raw.
            pin(0x1271290,"\x8b\xff\x55\x8b\xec\x56\x8b\x75\x0c\x85\xf6\x74\x43\x8d\x46\xff"
                          "\x85\xc6\x75\x3c\x83\xfe\x04\x77\x03\x6a\x04\x5e\x8b\x45\x08\x8d"
                          "\x48\x03\x03\xce\x3b\xc1\x76\x0d") &&
            pin(0x12712c5,"\x51\xe8\x8d\xc5\x00\x00\x59\x8b\xc8\x85\xc9\x74\x1e\x8d\x41\x03"
                          "\x03\xc6\xf7\xde\x23\xc6\x89\x48\xfc\xeb\x12") &&
            pin(0x12712f0,"\x33\xc0\x5e\x5d\xc3") &&
            pin(0x127d858,"\x8b\xff\x55\x8b\xec\x5d\xe9\x91\xf1\x00\x00") &&
            pin(0x128c9f4,"\x8b\xff\x55\x8b\xec\x56\x8b\x75\x08\x83\xfe\xe0\x77\x30\x85\xf6"
                          "\x75\x17\x46\xeb\x14\xe8\x64\xef\xff\xff\x85\xc0\x74\x20\x56\xe8"
                          "\xbb\xd8\x00\x00\x59\x85\xc0\x74\x15\x56\x6a\x00\xff\x35") &&
            Word(d+0x128ca22)==d+0x18427b8 && pin(0x128ca26,"\xff\x15") &&
            Word(d+0x128ca28)==d+0x13071a4 && pin(0x128ca2c,"\x85\xc0\x74\xd9\xeb\x0d") &&
            pin(0x128ca3f,"\x5e\x5d\xc3");
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// Single frozen transaction. Keep page protection and cache-flush debt across
// a refusal; never overwrite another owner's replacement during rollback.
DWORD protections[SiteCount];
bool installed, flush;
bool Swap(bool install) {
    uint8_t stock[SiteCount][5], patch[SiteCount][5];
    const U count = heapCallers ? SiteCount : HeapIndex;
    for (U i=0;i<count;++i) {
        const auto& s = sites[i];
        stock[i][0] = patch[i][0] = 0xe8;
        const U old = s.target-s.rva-5, jump = s.gate-SiteAddress(i)-5;
        memcpy(stock[i]+1,&old,4);
        memcpy(patch[i]+1,&jump,4);
    }
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{}) || (install && (!Pins() || (heapCallers && !HeapPins())))) return false;
    for (U i=0;i<peers.count;++i) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i],&context)) return false;
        for (U j=0;j<count;++j)
            if (context.Eip > SiteAddress(j) && context.Eip < SiteAddress(j)+5) return false;
    }
    bool ok = true;
    if (install || installed) {
        for (U i=0;i<count;++i) {
            if (!(i>=HeapIndex ? GameCode(i) : CodePage(sites[i].rva)) ||
                memcmp(reinterpret_cast<void*>(SiteAddress(i)),install ? stock[i] : patch[i],5)) ok = false;
        }
        for (U i=0;ok && i<count;++i) {
            if (i && (SiteAddress(i-1)>>12)==(SiteAddress(i)>>12)) continue;
            DWORD old;
            if (!VirtualProtect(reinterpret_cast<void*>(SiteAddress(i)),5,PAGE_EXECUTE_READWRITE,&old)) ok = false;
            else if (!protections[i]) protections[i] = old;
        }
        if (ok) {
            for (U i=0;i<count;++i)
                memcpy(reinterpret_cast<void*>(SiteAddress(i)),install ? patch[i] : stock[i],5);
            installed = install;
            flush = true;
        }
    }
    if (flush) {
        bool clean = true;
        for (U i=0;i<count;++i)
            if (!FlushInstructionCache(GetCurrentProcess(),reinterpret_cast<void*>(SiteAddress(i)),5)) clean = false;
        flush = !clean;
    }
    for (U i=0;i<SiteCount;++i) if (protections[i]) {
        DWORD old;
        if (VirtualProtect(reinterpret_cast<void*>(SiteAddress(i)),5,protections[i],&old)) protections[i] = 0;
        else ok = false;
    }
    return ok && !flush;
}

constexpr U AllSites = (1u<<HeapIndex)-1;
U LiveMask() {
    U mask = 0;
    __try {
        for (U i=0;i<HeapIndex;++i) {
            const U p = SiteAddress(i);
            if (Byte(p)==0xe8 && p+5+Word(p+1)==sites[i].gate) mask |= 1u<<i;
        }
        if (heapCallers) for (U i=HeapIndex;i<SiteCount;++i) {
            const U p = SiteAddress(i);
            if (Byte(p)!=0xe8 || p+5+Word(p+1)!=sites[i].gate) return 0;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
    return mask;
}
bool Coverage(U stage, U mask) {
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    CoverageRecord row{{},uint64_t(frequency.QuadPart),stage,coverageFlags,U(failures),d3d,game,mask};
    return Emit(CoverageId,row);
}
// WPR may save while the game remains alive. This acknowledges only the
// capture-state boundary, never a later write or an eventual process exit.
void NTAPI Control(LPCGUID, ULONG command, UCHAR, ULONGLONG, ULONGLONG, PEVENT_FILTER_DESCRIPTOR, PVOID) {
    if (command == EVENT_CONTROL_CODE_CAPTURE_STATE && Enter()) {
        Coverage(Snapshot,LiveMask());
        Leave();
    }
}
} // namespace

static bool Enabled(const wchar_t* key) {
    wchar_t value[2];
    return GetEnvironmentVariableW(key,value,2)==1 && value[0]==L'1';
}
bool Requested() { return Enabled(L"KNTWR_MEMORY_TRACE"); }
uint64_t Begin(U category, U owner, U kind) {
    const DWORD error = GetLastError();
    if (!Enter()) { SetLastError(error); return 0; }
    BeginRecord row{{},category,owner,kind};
    Emit(BeginId,row);
    SetLastError(error);
    return row.stamp.sequence;
}
void End(uint64_t span, U result) {
    if (!span) return;
    const DWORD error = GetLastError();
    EndRecord row{{},span,result};
    Emit(EndId,row);
    Leave();
    SetLastError(error);
}
void Range(U category, U owner, U kind, U base, U bytes, U flags) {
    Standalone(RangeId,RangeRecord{{},category,owner,kind,base,bytes,flags});
}
void Relation(U category, U owner, U resource, U kind) {
    Standalone(RelationId,RelationRecord{{},category,owner,resource,kind});
}
void Fault(U category, U owner, U reason) {
    Standalone(FaultId,FaultRecord{{},category,owner,reason});
}

bool Start(U gameDelta) {
    if (provider || admission != Closed) return false;
    if (!Requested()) return true;
    if (!Authenticate()) return false;
    if (EventRegister(&Provider,Control,nullptr,&provider)) { provider = 0; return false; }
    game = gameDelta+0x400000;
    heapCallers = Enabled(L"KNTWR_HEAP_CALLERS");
    coverageFlags = BeforeReadyUnknown;
    if (heapCallers) coverageFlags |= HeapCallersInstalled | AlignedCrtInstalled;
    failures = 0;
    bool ok = Swap(true);
#ifndef KNTWR_MEMORY_TRACE_ORACLE
    if (ok) {
        ok = kntwr_vegetation_trace::Install(gameDelta);
        if (ok) coverageFlags |= VegetationInstalled;
    }
#endif
    if (!ok || LiveMask()!=AllSites || !Coverage(Ready,AllSites)) { Stop(); return false; }
    ready = true;
    InterlockedExchange(&admission,0);
    return true;
}

bool Stop() {
    if (!provider) return true;
    InterlockedOr(&admission,Closed);
    const ULONGLONG deadline = GetTickCount64()+15000;
    while (admission != Closed) {
        if (GetTickCount64() >= deadline) return false;
        Sleep(1);
    }
    bool ok = true;
#ifndef KNTWR_MEMORY_TRACE_ORACLE
    ok = kntwr_vegetation_trace::Remove();
#endif
    if (!Swap(false) || !ok) return false;
    // A missing Final is an incomplete capture, not an unsafe physical teardown.
    if (ready) Coverage(Final,AllSites);
    ready = false;
    if (EventUnregister(provider)) return false;
    provider = 0;
    return true;
}
#ifdef KNTWR_MEMORY_TRACE_ORACLE
void ObserveForTest(Observer observer) { observe = observer; }
void CaptureForTest() { Control(nullptr,EVENT_CONTROL_CODE_CAPTURE_STATE,5,1,0,nullptr,nullptr); }
bool ClosedForTest() { return admission < 0; }
#endif
} // namespace kntwr_memory_trace
