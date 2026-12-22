#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include "render/native_memory_trace.h"

namespace m = kntwr_memory_trace;
using m::U;
namespace {
void Check(bool ok, const char* message) {
    if (!ok) { std::fprintf(stderr,"FAIL: %s\n",message); std::exit(1); }
}
void D3D(HRESULT hr, const char* message) {
    if (FAILED(hr)) { std::fprintf(stderr,"FAIL: %s HRESULT %08lx\n",message,hr); std::exit(1); }
}
constexpr U calls[] = {0x4a2e9,0xf04c7,0xf19e1,0xf1df5,0xf3bc0,0xf3f5f};
U d3d;
struct Original { uint8_t bytes[5]; DWORD protection; } original[6];
void* Address(U rva) { return reinterpret_cast<void*>(d3d+rva); }
DWORD Protection(U rva) {
    MEMORY_BASIC_INFORMATION info{};
    Check(VirtualQuery(Address(rva),&info,sizeof(info))!=0,"query code protection");
    return info.Protect;
}
void Restored() {
    for (U i=0;i<6;++i) {
        Check(!std::memcmp(Address(calls[i]),original[i].bytes,5),"restored original CALL");
        Check(Protection(calls[i])==original[i].protection,"restored page protection");
    }
}
// Only this oracle process's private copy, while no D3D API is running.
void Toggle(U rva) {
    DWORD old, unused;
    Check(VirtualProtect(Address(rva),1,PAGE_EXECUTE_READWRITE,&old)!=0,"open refusal fixture");
    *static_cast<uint8_t*>(Address(rva)) ^= 1;
    Check(FlushInstructionCache(GetCurrentProcess(),Address(rva),1) &&
        VirtualProtect(Address(rva),1,old,&unused),"restore refusal fixture page");
}

m::TextureBacking textures[256];
m::BeginRecord stack[16];
m::CoverageRecord coverage;
m::HeapCaller tag;
U tags, expectedFlags = m::BeforeReadyUnknown;
U count, nesting, events, rejectedStage;
uint64_t last;
bool dropFault;
HANDLE pending;
bool Observe(m::Event id,const void* data,U size) {
    const auto& stamp = *static_cast<const m::Stamp*>(data);
    Check(stamp.sequence>last && stamp.qpc && stamp.tid==GetCurrentThreadId(),"ordered monotonic stamp");
    last = stamp.sequence;
    ++events;
    if (id==m::CoverageId) {
        Check(size==sizeof(coverage),"coverage size");
        coverage = *static_cast<const m::CoverageRecord*>(data);
        Check(coverage.frequency && coverage.d3dBase==d3d && coverage.flags==expectedFlags,"coverage identity");
        return coverage.stage!=rejectedStage;
    }
    if (id==m::HeapCallerId) {
        Check(size==sizeof(tag),"caller tag size");
        tag = *static_cast<const m::HeapCaller*>(data);
        ++tags;
        SetLastError(0xbad); // must not escape the observation
        return true;
    }
    if (id==m::BeginId) {
        Check(nesting<16 && size==sizeof(stack[0]),"begin size/depth");
        stack[nesting++] = *static_cast<const m::BeginRecord*>(data);
        if (pending && nesting==1) {
            SetEvent(pending);
            const ULONGLONG deadline = GetTickCount64()+5000;
            while (!m::ClosedForTest() && GetTickCount64()<deadline) Sleep(1);
            Check(m::ClosedForTest(),"Stop closed admission during real constructor");
        }
    } else if (id==m::TextureBackingId) {
        Check(nesting && size==sizeof(textures[0]) && count<256,"backing inside span");
        auto& t = textures[count++];
        t = *static_cast<const m::TextureBacking*>(data);
        const auto& begin = stack[nesting-1];
        Check(begin.stamp.sequence==t.span && begin.category==m::TextureCategory &&
              begin.owner==t.root && begin.kind==t.kind,"constructor correlation");
        Check(bool(t.flags&m::OwnedBacking)!=bool(t.flags&m::UnknownBacking),"no implicit zero estimate");
        if (t.flags&m::UnknownBacking) Check(!t.raw && !t.delta,"no unproven heap identity");
    } else if (id==m::EndId) {
        Check(nesting && size==sizeof(m::EndRecord),"balanced end");
        const auto& end = *static_cast<const m::EndRecord*>(data);
        const auto& begin = stack[--nesting];
        Check(end.span==begin.stamp.sequence,"LIFO correlation");
        if (begin.category==m::TextureCategory)
            Check(count && textures[count-1].span==end.span && textures[count-1].result==end.result,"constructor result");
    } else if (id==m::FaultId && dropFault) return false;
    return true;
}

// Private x86 fixture. Enter FF7F20 with the CRT epoch check bypassed;
// execute the stock allocator, return-pair and page-registration instructions
// against real fixed/growable Windows heaps, including the failure branches.
U delta;
uint8_t* At(U va) { return reinterpret_cast<uint8_t*>(delta+va); }
void Put(U va, U value) { std::memcpy(At(va),&value,4); }
template<size_t N> void Code(U va, const char (&bytes)[N]) { std::memcpy(At(va),bytes,N-1); }
using Allocate = U (__cdecl*)(U,U);
bool AllocationFault(Allocate allocate, U arg) {
    __try { allocate(27,arg); }
    __except(GetExceptionCode()==EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
    return false;
}
HANDLE retryHeap;
void* spare;
U retryBytes;
int __cdecl ReleaseSpare(U size) {
    retryBytes = size;
    if (!spare || !HeapFree(retryHeap,0,spare)) return 0;
    spare = nullptr;
    return 1;
}
void AlignedImage(HANDLE heap) {
    // Stock aligned allocator and malloc retry loop. Supply this oracle's
    // thread errno and a new-handler which can relieve real heap pressure.
    Code(0x1271290,"\x8b\xff\x55\x8b\xec\x56\x8b\x75\x0c\x85\xf6\x74\x43\x8d\x46\xff"
                   "\x85\xc6\x75\x3c\x83\xfe\x04\x77\x03\x6a\x04\x5e\x8b\x45\x08\x8d"
                   "\x48\x03\x03\xce\x3b\xc1\x76\x0d\xe8\x34\xea\x00\x00\xc7\x00\x0c"
                   "\x00\x00\x00\xeb\x2b\x51\xe8\x8d\xc5\x00\x00\x59\x8b\xc8\x85\xc9"
                   "\x74\x1e\x8d\x41\x03\x03\xc6\xf7\xde\x23\xc6\x89\x48\xfc\xeb\x12");
    Code(0x12712f0,"\x33\xc0\x5e\x5d\xc3");
    Code(0x127d858,"\x8b\xff\x55\x8b\xec\x5d\xe9\x91\xf1\x00\x00");
    Code(0x128c9f4,"\x8b\xff\x55\x8b\xec\x56\x8b\x75\x08\x83\xfe\xe0\x77\x30\x85\xf6"
                   "\x75\x17\x46\xeb\x14\xe8\x64\xef\xff\xff\x85\xc0\x74\x20\x56\xe8"
                   "\xbb\xd8\x00\x00\x59\x85\xc0\x74\x15\x56\x6a\x00\xff\x35");
    Put(0x128ca22,delta+0x18427b8);
    Code(0x128ca26,"\xff\x15");
    Put(0x128ca28,delta+0x13071a4);
    Code(0x128ca2c,"\x85\xc0\x74\xd9\xeb\x0d\xe8\xba\x32\xff\xff\xc7\x00\x0c\x00\x00\x00\x33\xc0\x5e\x5d\xc3");
    Put(0x18427b8,reinterpret_cast<U>(heap));
    retryHeap = heap;
    Code(0x128b972,"\xa1");
    Put(0x128b973,delta+0x184223c);
    Code(0x128b977,"\x90\xc3");
    Put(0x184223c,1);
    Code(0x129a2d3,"\xe9");
    Put(0x129a2d4,reinterpret_cast<U>(&ReleaseSpare)-delta-0x129a2d8);
    Code(0x127fcf1,"\xe9");
    Put(0x127fcf2,reinterpret_cast<U>(&_errno)-delta-0x127fcf6);
    Code(0x4c3720,"\x8b\x44\x24\x04\x03\xc0\x6a\x02\x50\xe8\x62\xdb\xda\x00\x83\xc4\x08\xc2\x04\x00");
    Code(0x500020,"\xff\x74\x24\x04\xe8");
    Put(0x500025,0x4c3720u-0x500029u);
    Code(0x500029,"\xc3");
}
void AlignedCalls() {
    const auto leaf = reinterpret_cast<U (__cdecl*)(U)>(At(0x500020));
    const auto direct = reinterpret_cast<Allocate>(At(0x1271290));
    const U before = tags;
    SetLastError(0x734);
    U p = leaf(29);
    Check(GetLastError()==0x734 && p && tags==before+1 && tag.ptr+4==p && !tag.owner && !tag.ownerId &&
          tag.heap==reinterpret_cast<U>(retryHeap) && tag.size==2*29+7 && tag.caller==delta+0x4c372e &&
          tag.client==delta+0x500029 && *reinterpret_cast<U*>(p-4)==tag.ptr,"CRT raw prefix, padded request and leaf client");
    std::memset(reinterpret_cast<void*>(p),0xab,2*29);
    Check(HeapFree(retryHeap,0,reinterpret_cast<void*>(tag.ptr))!=0,"free raw aligned allocation");
    errno = 0;
    Check(!direct(0x200000,4) && errno==ENOMEM && retryBytes==0x200007 && tags==before+1,
          "native CRT failure and errno without successful tag");
    spare = HeapAlloc(retryHeap,0,0x9000);
    Check(spare!=nullptr,"fill fixed CRT heap for retry");
    p = direct(0x8000,32);
    Check(p && !spare && retryBytes==0x8023 && tags==before+2 && tag.size==retryBytes &&
          !tag.owner && !tag.ownerId && !tag.client && tag.caller && p==((tag.ptr+35)&~31u) &&
          *reinterpret_cast<U*>(p-4)==tag.ptr,"actual CRT retry, only final success, no speculative client");
    Check(HeapFree(retryHeap,0,reinterpret_cast<void*>(tag.ptr))!=0,"free retry allocation");
    DWORD old;
    Check(VirtualProtect(At(0x1842000),4096,PAGE_NOACCESS,&old) &&
          AllocationFault(direct,4) && tags==before+2 &&
          VirtualProtect(At(0x1842000),4096,old,&old),"CRT heap operand fault propagates and produces no tag");
}
bool HeapRestored() {
    return !std::memcmp(At(0xff7f60),"\xe8\xeb\xfd\xff\xff",5) &&
           !std::memcmp(At(0x12712c6),"\xe8\x8d\xc5\x00\x00",5) &&
           Protection(delta+0xff7f60-d3d)==PAGE_EXECUTE_READ &&
           Protection(delta+0x12712c6-d3d)==PAGE_EXECUTE_READ;
}
void HeapCalls() {
    constexpr U span = 0x1450000;
    void* image = VirtualAlloc(nullptr,span,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    Check(image!=nullptr,"private heap fixture");
    delta = reinterpret_cast<U>(image)-0x400000;
    Code(0x4b4a50,"\x8b\x41\x04\xc3");
    Code(0xff7d50,"\x8b\x4c\x24\x08\xe8\xf7\xcc\x4b\xff\x8b\x4c\x24\x04\xc1\xe9\x0c\x88\x81");
    Put(0xff7d62,delta+0x165f508);
    Code(0xff7d66,"\x8b\x44\x24\x04\xc3");
    Code(0xff7f20,"\xeb\x04");
    Code(0xff7f26,"\x83\xec\x08\xeb\x14");
    Code(0xff7f3f,"\x8b\x4c\x24\x10\x8d\x14\x24\xff\x74\x24\x0c\x52\x8b\x01\xff\x50\x04"
                  "\x8b\x04\x24\x85\xc0\x75\x04\x83\xc4\x08\xc3\xff\x74\x24\x04\x50"
                  "\xe8\xeb\xfd\xff\xff\x83\xc4\x08\x83\xc4\x08\xc3");
    Code(0xff8350,"\x56\x57\x8b\x7c\x24\x10\x8b\xf1\x57\xff\x35");
    Put(0xff835b,delta+0x1462ce8);
    Code(0xff835f,"\xff\x76\x08\xff\x15");
    Put(0xff8364,delta+0x13071a4);
    Code(0xff8368,"\x8b\xc8\x85\xc9\x75\x6c\x8b\x4e\x04\x8b\xc1\x83\xe8\x00\x74\x4c\x83\xe8\x01\x74\x47\x83\xe8\x01\x74\x42\xa1");
    Put(0xff8383,delta+0x1462d2c);
    Code(0xff8387,"\x48\x57\x3b\xc8\x75\x1f\x8b\xce\xe8\x3c\x01\x00\x00\x85\xc0\x74\x2c\x8b\x10\x8b\xc8"
                  "\x8b\x74\x24\x0c\x57\x56\xff\x52\x04\x5f\x8b\xc6\x5e\xc2\x08\x00\x8b\x0c\x8d");
    Put(0xff83af,delta+0x1462cf4);
    Code(0xff83b3,"\x8b\x74\x24\x10\x56\x8b\x11\xff\x52\x04\x5f\x8b\xc6\x5e\xc2\x08\x00"
                  "\x8b\x44\x24\x0c\x5f\x5e\xc7\x00\x00\x00\x00\x00\xc7\x40\x04\x00\x00\x00\x00\xc2\x08\x00"
                  "\x8b\x44\x24\x0c\x5f\x89\x70\x04\x89\x08\x5e\xc2\x08\x00");
    Put(0x13071a4,reinterpret_cast<U>(&HeapAlloc));
    Put(0x13ede3c,delta+0xff8350);
    Put(0x13ede40,delta+0xff7fb0);
    Code(0x10d3140,"\xff\x35");
    Put(0x10d3142,delta+0x1462cfc);
    Code(0x10d3146,"\xff\x74\x24\x08\xe8\xd1\x4d\xf2\xff\x83\xc4\x08\xc3");
    // An explicit call to operator new gives the outer frame an exact return IP.
    Code(0x500000,"\xff\x74\x24\x04\xe8");
    Put(0x500005,0x10d3140-0x500009);
    Code(0x500009,"\x83\xc4\x04\xc3");

    HANDLE fixed = HeapCreate(0,0,0x10000);
    HANDLE growing = HeapCreate(0,0,0);
    Check(fixed && growing,"real private test heaps");
    AlignedImage(fixed);
    U limitedOwner[] = {delta+0x13ede38,1,reinterpret_cast<U>(fixed)};
    U ordinary[] = {delta+0x13ede38,3,reinterpret_cast<U>(growing)};
    const U a = reinterpret_cast<U>(limitedOwner), b = reinterpret_cast<U>(ordinary);
    Put(0x1462cfc,b);
    Put(0x1462d2c,5);
    Put(0x1462d00,a);
    DWORD old;
    Check(VirtualProtect(image,0xf00000,PAGE_EXECUTE_READ,&old) &&
          FlushInstructionCache(GetCurrentProcess(),image,0xf00000),"seal fixture code");
    const auto direct = reinterpret_cast<Allocate>(At(0xff7f20));
    const auto leaf = reinterpret_cast<U (__cdecl*)(U)>(At(0x500000));
    SetEnvironmentVariableW(L"KNTWR_HEAP_CALLERS",L"1");
    for (U va : {0xff7f61u,0xff8352u,0xff7d60u,0x12712c7u,0x127d85eu,0x128ca22u}) {
        const U rva = delta+va-d3d;
        Toggle(rva);
        Check(!m::Start(delta) && m::Stop(),"changed heap CALL, allocator or registration refused");
        Toggle(rva);
        Check(HeapRestored(),"neither heap site patched on refusal");
        Restored();
    }
    expectedFlags |= m::HeapCallersInstalled | m::AlignedCrtInstalled;
    rejectedStage = m::Ready;
    Check(!m::Start(delta) && m::Stop() && HeapRestored(),"both heap sites rolled back after Ready failure");
    rejectedStage = 0;
    Check(m::Start(delta) && coverage.gameBase==delta+0x400000 && coverage.sites==0x3f,"caller capture started");
    SetLastError(0x722);
    U p = leaf(37);
    Check(GetLastError()==0x722 && p && tags==1 && tag.ptr==p && tag.heap==ordinary[2] && tag.size==37 &&
          tag.owner==b && tag.ownerId==3 && tag.caller==delta+0x10d314f && tag.client==delta+0x500009 &&
          *At(0x165f508+(p>>12))==3,"unaligned request, raw return, original registration and both return addresses");
    Check(HeapFree(growing,0,reinterpret_cast<void*>(p))!=0,"release raw returned pointer");
    p = direct(0,a);
    Check(p && tags==2 && tag.ptr==p && tag.size==0 && tag.heap==limitedOwner[2] && tag.ownerId==1 &&
          tag.caller && !tag.client && *At(0x165f508+(p>>12))==1,"direct zero allocation never guesses a client");
    Check(HeapFree(fixed,0,reinterpret_cast<void*>(p))!=0,"zero request is a live allocation");
    Check(!direct(0x200000,a) && tags==2,"real fixed-heap failure has no successful registration");
    ordinary[2] = reinterpret_cast<U>(fixed);
    limitedOwner[2] = reinterpret_cast<U>(growing);
    p = leaf(0x200000);
    Check(p && tags==3 && tag.ptr==p && tag.heap==limitedOwner[2] && tag.size==0x200000 &&
          tag.owner==a && tag.ownerId==1 && *At(0x165f508+(p>>12))==1,"retry uses actual owner, not requested owner");
    Check(HeapFree(growing,0,reinterpret_cast<void*>(p))!=0,"release successful retry");
    Check(VirtualProtect(At(0x165f000),0x101000,PAGE_READONLY,&old) &&
          AllocationFault(direct,a) && tags==3,"native page-write exception propagates without fabricated tag");
    AlignedCalls();
    m::CaptureForTest();
    Check(coverage.stage==m::Snapshot && !coverage.writeFailures && coverage.sites==0x3f,"live heap-call coverage");
    Check(m::Stop() && coverage.stage==m::Final && HeapRestored(),"drain after native exceptions and restore both heap CALLs");
    Restored();
    Check(HeapDestroy(fixed) && HeapDestroy(growing) && VirtualFree(image,0,MEM_RELEASE),"release private oracle state");
    SetEnvironmentVariableW(L"KNTWR_HEAP_CALLERS",nullptr);
    expectedFlags = m::BeforeReadyUnknown;
}

m::TextureBacking Find(U start, IDirect3DBaseTexture9* resource, IDirect3DDevice9* device,
                       D3DDEVTYPE type, D3DRESOURCETYPE kind, D3DFORMAT format, D3DPOOL pool, U w, U h, U z) {
    const U site = kind==D3DRTYPE_TEXTURE ? 0x4a2e9 : kind==D3DRTYPE_VOLUMETEXTURE ? 0xf1df5 : 0xf3f5f;
    const m::TextureBacking* found = nullptr;
    for (U i=start;i<count;++i) if (textures[i].resource==reinterpret_cast<U>(resource)) {
        Check(!found,"unique observation per public resource");
        found = &textures[i];
    }
    Check(found!=nullptr,"observed successful public resource");
    const auto& t = *found;
    Check(t.root+0x60==t.resource && t.device==reinterpret_cast<U>(device) && t.deviceType==U(type),"root and device identity");
    Check(t.kind==U(kind) && t.callRva==site && LONG(t.result)>=0 &&
          !(t.flags&(m::InternalClone|m::InvalidLayout|m::ConstructorFailed)),"successful public-path constructor");
    Check(t.width==w && t.height==h && t.depth==z && t.format==U(format) && t.pool==U(pool) &&
          t.levels==resource->GetLevelCount() && t.storageLevels,"native descriptor fields");
    if (t.flags&m::OwnedBacking) {
        Check((t.storagePool==2 || t.storagePool==3) && !(t.flags&(m::SharedHandle|m::SourceResource)) &&
            t.raw && t.delta>=4 && t.delta<=32 && t.aligned==t.raw+t.delta && !(t.aligned&31) && t.bytes,
            "strict runtime ownership");
        Check(LocalSize(reinterpret_cast<HLOCAL>(t.raw))>=t.bytes+32,"LocalAlloc base and requested extent");
        if (kind==D3DRTYPE_TEXTURE) Check((t.flags&m::RuntimeOwned2D)!=0,"2D owned marker");
    }
    return t;
}
void Inside(const m::TextureBacking& t,const void* bits) {
    Check((t.flags&m::OwnedBacking) && reinterpret_cast<U>(bits)-t.aligned<t.bytes,"natural lock inside witnessed allocation");
}
void Textures(IDirect3DDevice9* device,D3DDEVTYPE type) {
    for (auto pool : {D3DPOOL_SYSTEMMEM,D3DPOOL_SCRATCH,D3DPOOL_MANAGED,D3DPOOL_DEFAULT}) {
        for (auto format : {D3DFMT_A8R8G8B8,D3DFMT_DXT1,D3DFMT_DXT5}) {
            const U start = count;
            IDirect3DTexture9* texture = nullptr;
            const HRESULT hr = device->CreateTexture(64,32,0,0,format,pool,&texture,nullptr);
            if (FAILED(hr)) {
                if (format==D3DFMT_A8R8G8B8 && (type==D3DDEVTYPE_HAL || pool==D3DPOOL_SYSTEMMEM)) D3D(hr,"CreateTexture");
                std::printf("Unobserved: device %u pool %u format %u HRESULT %08lx\n",U(type),U(pool),U(format),hr);
                continue;
            }
            const auto t = Find(start,texture,device,type,D3DRTYPE_TEXTURE,format,pool,64,32,1);
            D3DSURFACE_DESC desc{};
            D3D(texture->GetLevelDesc(0,&desc),"GetLevelDesc");
            Check(desc.Width==t.width && desc.Height==t.height && desc.Format==format && desc.Pool==pool,"GetLevelDesc matches");
            if (pool==D3DPOOL_SYSTEMMEM || pool==D3DPOOL_SCRATCH || (t.flags&m::OwnedBacking)) {
                for (U level : {0u,t.levels-1}) {
                    D3DLOCKED_RECT lock{};
                    D3D(texture->LockRect(level,&lock,nullptr,0),"natural LockRect");
                    Inside(t,lock.pBits);
                    D3D(texture->UnlockRect(level),"natural UnlockRect");
                }
            }
            if (pool==D3DPOOL_SYSTEMMEM && format==D3DFMT_A8R8G8B8) {
                IDirect3DSurface9* child = nullptr;
                D3D(texture->GetSurfaceLevel(0,&child),"hold surface");
                texture->Release();
                RECT rect{4,4,12,12};
                D3DLOCKED_RECT lock{};
                D3D(child->LockRect(&lock,&rect,0),"child usable after parent Release");
                Inside(t,lock.pBits);
                D3D(child->UnlockRect(),"child unlock");
                child->Release();
            } else texture->Release();
        }
    }
    U start = count;
    IDirect3DCubeTexture9* cube = nullptr;
    HRESULT hr = device->CreateCubeTexture(32,0,0,D3DFMT_A8R8G8B8,D3DPOOL_SCRATCH,&cube,nullptr);
    if (SUCCEEDED(hr)) {
        const auto t = Find(start,cube,device,type,D3DRTYPE_CUBETEXTURE,D3DFMT_A8R8G8B8,D3DPOOL_SCRATCH,32,32,1);
        D3DLOCKED_RECT rect{};
        D3D(cube->LockRect(D3DCUBEMAP_FACE_NEGATIVE_Z,t.levels-1,&rect,nullptr,0),"last cube face/mip");
        Inside(t,rect.pBits);
        D3D(cube->UnlockRect(D3DCUBEMAP_FACE_NEGATIVE_Z,t.levels-1),"cube unlock");
        cube->Release();
    } else if (type==D3DDEVTYPE_HAL) D3D(hr,"CreateCubeTexture");
    else std::printf("Unobserved: NULLREF cube HRESULT %08lx\n",hr);
    start = count;
    IDirect3DVolumeTexture9* volume = nullptr;
    hr = device->CreateVolumeTexture(32,16,8,0,0,D3DFMT_A8R8G8B8,D3DPOOL_SCRATCH,&volume,nullptr);
    if (SUCCEEDED(hr)) {
        const auto t = Find(start,volume,device,type,D3DRTYPE_VOLUMETEXTURE,D3DFMT_A8R8G8B8,D3DPOOL_SCRATCH,32,16,8);
        D3DLOCKED_BOX box{};
        D3D(volume->LockBox(t.levels-1,&box,nullptr,0),"last volume mip");
        Inside(t,box.pBits);
        D3D(volume->UnlockBox(t.levels-1),"volume unlock");
        volume->Release();
    } else if (type==D3DDEVTYPE_HAL) D3D(hr,"CreateVolumeTexture");
    else std::printf("Unobserved: NULLREF volume HRESULT %08lx\n",hr);
}
void External(IDirect3DDevice9* device) {
    auto* page = static_cast<uint8_t*>(VirtualAlloc(nullptr,8192,MEM_RESERVE,PAGE_NOACCESS));
    Check(page && VirtualAlloc(page+4096,4096,MEM_COMMIT,PAGE_READWRITE),"external pixels with unreadable prefix");
    HANDLE input = page+4096;
    IDirect3DTexture9* texture = nullptr;
    const U start = count;
    const HRESULT hr = device->CreateTexture(32,32,1,0,D3DFMT_A8R8G8B8,D3DPOOL_SYSTEMMEM,&texture,&input);
    if (SUCCEEDED(hr)) {
        const auto t = Find(start,texture,device,D3DDEVTYPE_HAL,D3DRTYPE_TEXTURE,D3DFMT_A8R8G8B8,D3DPOOL_SYSTEMMEM,32,32,1);
        Check((t.flags&m::SharedHandle) && !(t.flags&m::OwnedBacking),"caller-provided storage not runtime-owned");
        texture->Release();
    } else std::printf("Unobserved: external SYSTEMMEM HRESULT %08lx\n",hr);
    VirtualFree(page,0,MEM_RELEASE);
}
DWORD WINAPI InFlight(void* arg) {
    auto* device = static_cast<IDirect3DDevice9*>(arg);
    IDirect3DTexture9* texture = nullptr;
    D3D(device->CreateTexture(16,16,1,0,D3DFMT_A8R8G8B8,D3DPOOL_SYSTEMMEM,&texture,nullptr),"draining constructor");
    texture->Release();
    return 0;
}
void Drain(IDirect3DDevice9* device) {
    const U before = count;
    pending = CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE worker = CreateThread(nullptr,0,InFlight,device,0,nullptr);
    Check(pending && worker && WaitForSingleObject(pending,5000)==WAIT_OBJECT_0,"in-flight Begin");
    Check(m::Stop() && WaitForSingleObject(worker,5000)==WAIT_OBJECT_0,"drain and unregister");
    CloseHandle(worker);
    CloseHandle(pending);
    pending = nullptr;
    Check(count>before && !nesting && coverage.stage==m::Final && !coverage.writeFailures,"drained through terminal acknowledgement");
    Restored();
    const U after = events;
    InFlight(device);
    m::CaptureForTest();
    Check(events==after,"no events after Stop");
}
void Refused(bool started) {
    Check(!started && m::ClosedForTest() && !m::Begin(1,2,3) && m::Stop() && !events,
          "unsupported D3D9 refused without admission or observations");
}
} // namespace

int main(int argc, char** argv) {
    const bool admission = argc==3 && !std::strcmp(argv[1],"--admission");
    const bool supported = argc==1 || (admission && !std::strcmp(argv[2],"supported"));
    Check(supported || (admission && !std::strcmp(argv[2],"unsupported")),
          "usage: native_memory_trace_oracle [--admission supported|unsupported]");
    d3d = reinterpret_cast<U>(GetModuleHandleW(L"d3d9.dll"));
    Check(d3d!=0,"D3D9 loaded");
    m::ObserveForTest(Observe);
    SetEnvironmentVariableW(L"KNTWR_HEAP_CALLERS",L"1");
    SetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE",L"10");
    Check(!m::Requested() && m::Start(0) && !m::Begin(1,2,3) && !events,"exact opt-in");
    SetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE",L"1");
    SetEnvironmentVariableW(L"KNTWR_HEAP_CALLERS",L"10");
    Check(m::Requested(),"memory trace requested");
    if (!supported) {
        Refused(m::Start(0));
        return 0;
    }
    if (admission) {
        // Change only the private mapped PE header, not the DLL on disk.
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(d3d);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(d3d+dos->e_lfanew);
        auto& stamp = nt->FileHeader.TimeDateStamp;
        DWORD old, unused;
        Check(VirtualProtect(&stamp,sizeof(stamp),PAGE_READWRITE,&old)!=0,"open timestamp fixture");
        stamp ^= 1;
        const bool started = m::Start(0);
        stamp ^= 1;
        Check(VirtualProtect(&stamp,sizeof(stamp),old,&unused)!=0,"restore timestamp page");
        Refused(started);
    }
    // Authenticate the loaded module even for a direct invocation or stale CMake build.
    Check(m::Start(0) && coverage.stage==m::Ready && coverage.sites==0x3f && !m::ClosedForTest(),
          "pinned D3D9 admitted");
    Check(m::Stop() && coverage.stage==m::Final && m::ClosedForTest(),"admission stopped");
    if (admission) return 0;

    events = 0;
    auto* api = Direct3DCreate9(D3D_SDK_VERSION);
    Check(api!=nullptr,"real x86 Direct3D9");
    for (U i=0;i<6;++i) {
        std::memcpy(original[i].bytes,Address(calls[i]),5);
        original[i].protection = Protection(calls[i]);
    }
    for (U rva : {0xf3f60u,0x5adf0u}) {
        Toggle(rva);
        Check(!m::Start(0) && m::Stop() && !events,"foreign CALL or allocator pin refused");
        Toggle(rva);
        Restored();
    }
    rejectedStage = m::Ready;
    Check(!m::Start(0) && m::Stop(),"missing Ready rolls back");
    Restored();
    rejectedStage = 0;
    Check(m::Start(0) && coverage.stage==m::Ready && coverage.sites==0x3f && !m::Start(0),"exclusive start");
    dropFault = true;
    m::Fault(1,2,3);
    dropFault = false;
    m::CaptureForTest();
    Check(coverage.stage==m::Snapshot && coverage.writeFailures==1 && coverage.sites==0x3f,"live capture-state loss accounting");
    rejectedStage = m::Final;
    Check(m::Stop() && m::Stop(),"failed terminal event does not retain hooks");
    Restored();
    rejectedStage = 0;
    HeapCalls();
    Check(m::Start(0) && coverage.stage==m::Ready && !coverage.writeFailures,"fresh admission after Stop");
    D3DPRESENT_PARAMETERS params{};
    params.hDeviceWindow = CreateWindowExW(WS_EX_NOACTIVATE|WS_EX_TOOLWINDOW,L"STATIC",L"",WS_POPUP,
        0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    Check(params.hDeviceWindow && !IsWindowVisible(params.hDeviceWindow),"hidden device window");
    params.Windowed = TRUE;
    params.SwapEffect = D3DSWAPEFFECT_DISCARD;
    params.BackBufferWidth = params.BackBufferHeight = 32;
    for (auto type : {D3DDEVTYPE_NULLREF,D3DDEVTYPE_HAL}) {
        IDirect3DDevice9* device = nullptr;
        auto present = params;
        const DWORD behavior = D3DCREATE_FPU_PRESERVE | (type==D3DDEVTYPE_HAL ?
            D3DCREATE_MULTITHREADED|D3DCREATE_HARDWARE_VERTEXPROCESSING : D3DCREATE_SOFTWARE_VERTEXPROCESSING);
        const HRESULT hr = api->CreateDevice(0,type,present.hDeviceWindow,behavior,&present,&device);
        if (FAILED(hr) && type==D3DDEVTYPE_NULLREF) {
            std::printf("Unobserved: NULLREF device HRESULT %08lx\n",hr);
            continue;
        }
        D3D(hr,"CreateDevice");
        Textures(device,type);
        if (type==D3DDEVTYPE_HAL) {
            External(device);
            IDirect3DTexture9* held = nullptr;
            D3D(device->CreateTexture(16,16,1,0,D3DFMT_A8R8G8B8,D3DPOOL_DEFAULT,&held,nullptr),"held DEFAULT texture");
            present = params;
            Check(FAILED(device->Reset(&present)),"held DEFAULT still prevents Reset");
            held->Release();
            present = params;
            D3D(device->Reset(&present),"Reset after actual release");
            Drain(device);
        }
        device->Release();
    }
    DestroyWindow(params.hDeviceWindow);
    api->Release();
    std::printf("PASS: %u real constructor observations\n",count);
    return 0;
}
