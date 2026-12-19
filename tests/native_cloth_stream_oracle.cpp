// Private stock mapping and a real, windowed HAL device. No game process, presentation or image capture.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#include <d3d9.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "kntwr_runtime.h"
#include "render/native_cloth_stream.h"
#include "render/native_frame_phases.h"

namespace cs = kntwr_cloth_stream;
namespace phase = kntwr_frame_phases;
using U = uint32_t;
using B = uint8_t;
using Body = B (__fastcall *)(void*, void*);
using Buffer = IDirect3DVertexBuffer9;
U base, extent, site;
U At(U va) { return base + va - 0x400000; }
U& Word(U va) { return *reinterpret_cast<U*>(At(va)); }
U Target(U va) { return At(va)+5+Word(va+1); }
void Check(bool ok, const char* what) {
    if (!ok) { std::fprintf(stderr,"FAIL: %s\n",what); std::exit(1); }
}
void D3D(HRESULT hr, const char* what) {
    if (hr != D3D_OK) { std::fprintf(stderr,"FAIL: D3D9 %s: 0x%08x\n",what,U(hr)); std::exit(1); }
}
void Map(const char* path) {
    FILE* f = std::fopen(path,"rb");
    Check(f && !std::fseek(f,0,SEEK_END),"open stock image");
    const long n = std::ftell(f); std::rewind(f);
    Check(n > 0 && n < 256*1024*1024,"stock image extent");
    std::vector<B> bytes(n);
    Check(std::fread(bytes.data(),1,n,f) == bytes.size(),"read stock image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg; B hash[32]; char hex[65];
    Check(!BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0) &&
          !BCryptHash(alg,nullptr,0,bytes.data(),n,hash,sizeof(hash)),"SHA-256");
    BCryptCloseAlgorithmProvider(alg,0);
    for (U i=0; i<32; ++i) std::snprintf(hex+2*i,3,"%02x",hash[i]);
    Check(!std::strcmp(hex,KNTWR_STOCK_IMAGE_SHA256),"exact stock image");
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data()+reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data())->e_lfanew);
    extent = nt->OptionalHeader.SizeOfImage;
    auto* image = static_cast<B*>(VirtualAlloc(nullptr,extent,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    Check(image != nullptr,"private mapping"); base = reinterpret_cast<U>(image);
    std::memcpy(image,bytes.data(),nt->OptionalHeader.SizeOfHeaders);
    const auto* first = IMAGE_FIRST_SECTION(nt);
    for (U i=0; i<nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = first[i];
        std::memcpy(image+s.VirtualAddress,bytes.data()+s.PointerToRawData,std::min(s.Misc.VirtualSize,s.SizeOfRawData));
    }
    Check(RelocateNativeImage(image,extent,nt,base-0x400000),"stock relocations");
    for (U i=0; i<nt->FileHeader.NumberOfSections; ++i) {
        const auto& s = first[i]; DWORD old;
        const DWORD protection = s.Characteristics & IMAGE_SCN_MEM_EXECUTE ? PAGE_EXECUTE_READ :
            s.Characteristics & IMAGE_SCN_MEM_WRITE ? PAGE_READWRITE : PAGE_READONLY;
        if (s.Misc.VirtualSize) Check(VirtualProtect(image+s.VirtualAddress,s.Misc.VirtualSize,protection,&old) != 0,"section protection");
    }
    Check(FlushInstructionCache(GetCurrentProcess(),image,extent) != 0,"mapped instructions");
    site = At(0x1194117);
}

// Redirect only the private fixture, after production pin validation. The actual upload,
// device calls and their error paths still run; the timed workload has no observers.
struct Patch {
    B* address; U length; B original[6];
    void Write(const B* bytes) {
        DWORD old, unused;
        Check(VirtualProtect(address,length,PAGE_EXECUTE_READWRITE,&old) != 0,"private writable fixture");
        std::memcpy(address,bytes,length);
        Check(FlushInstructionCache(GetCurrentProcess(),address,length) && VirtualProtect(address,length,old,&unused),"private fixture protection");
    }
    Patch(U va, U target=0, B op=0xe9, U n=5) : address(reinterpret_cast<B*>(At(va))), length(target ? n : 1) {
        std::memcpy(original,address,length);
        B bytes[6] = {target ? op : B(0xc3),0,0,0,0,0x90};
        const U delta = target-At(va)-5;
        std::memcpy(bytes+1,&delta,4); Write(bytes);
    }
    ~Patch() { Write(original); }
};

IDirect3DDevice9* device;
D3DPRESENT_PARAMETERS params;
U graphics[0xa34/4], manager[256], rendererVT[25], renderer, providers[2];
void DeviceState() {
    D3D(device->SetFVF(D3DFVF_XYZRHW|D3DFVF_DIFFUSE|D3DFVF_SPECULAR|D3DFVF_TEX1),"SetFVF");
    D3D(device->SetRenderState(D3DRS_LIGHTING,FALSE),"disable lighting");
    graphics[0x7b8/4] = reinterpret_cast<U>(device);
    graphics[0xa30/4] = 1; // 01200300 otherwise returns true without calling DrawPrimitive.
    Word(0x182ef6c) = reinterpret_cast<U>(graphics);
    Word(0x182eb20) = reinterpret_cast<U>(manager);
}
void OpenDevice() {
    params.hDeviceWindow = CreateWindowExW(WS_EX_NOACTIVATE|WS_EX_TOOLWINDOW,L"STATIC",L"",WS_POPUP,
        0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    Check(params.hDeviceWindow && !IsWindowVisible(params.hDeviceWindow),"hidden nonactivating window");
    params.Windowed = TRUE; params.SwapEffect = D3DSWAPEFFECT_DISCARD;
    params.BackBufferWidth = params.BackBufferHeight = 32;
    auto* d3d = Direct3DCreate9(D3D_SDK_VERSION);
    Check(d3d != nullptr,"Direct3D9 required; no simulated device fallback");
    D3D(d3d->CreateDevice(D3DADAPTER_DEFAULT,D3DDEVTYPE_HAL,params.hDeviceWindow,
        D3DCREATE_HARDWARE_VERTEXPROCESSING|D3DCREATE_FPU_PRESERVE,&params,&device),"CreateDevice HAL");
    d3d->Release(); DeviceState();
}
struct Vertex { float x,y,z,w; U color,specular; float u,v; };
static_assert(sizeof(Vertex) == 32);
struct Cloth {
    U mesh[0x6c0/4], descriptor[8], vb[16], ib[4], stream[7], wrapper[13];
    Buffer* Resource() const { return reinterpret_cast<Buffer*>(wrapper[4]); }
    void Release() {
        reinterpret_cast<void (__fastcall *)(U*,void*)>(At(0x11610f0))(wrapper,nullptr);
        Check(!Resource(),"native release clears wrapper");
    }
    void Create() {
        Check(reinterpret_cast<Body>(At(0x115c8d0))(wrapper,nullptr) && Resource(),"native CreateVertexBuffer");
        D3DVERTEXBUFFER_DESC info;
        D3D(Resource()->GetDesc(&info),"GetDesc");
        Check(info.Pool == D3DPOOL_DEFAULT && (info.Usage & D3DUSAGE_DYNAMIC) && info.Size == wrapper[6],"dynamic DEFAULT native VB");
    }
    void Init(U slot, Vertex* data, U count, bool readable) {
        mesh[0] = At(0x1429034); mesh[4] = 0x71; mesh[0x50/4] = count;
        mesh[0x25c/4] = reinterpret_cast<U>(providers); mesh[0x260/4] = slot;
        mesh[0x264/4] = At(0x1428f10); mesh[0x278/4] = 32;
        mesh[0x6a4/4] = At(0x140905c); mesh[0x6a8/4] = reinterpret_cast<U>(mesh);
        mesh[0x6b8/4] = reinterpret_cast<U>(data); mesh[0x6bc/4] = count/3;
        descriptor[0] = At(0x1407c90); descriptor[2] = reinterpret_cast<U>(mesh);
        descriptor[4] = reinterpret_cast<U>(vb); descriptor[5] = reinterpret_cast<U>(ib);
        vb[0] = reinterpret_cast<U>(stream); vb[1] = 1;
        stream[0] = reinterpret_cast<U>(wrapper); stream[2] = 32;
        wrapper[0] = At(0x141738c); wrapper[3] = 1; wrapper[5] = wrapper[6] = count*32;
        wrapper[9] = 0x101; wrapper[12] = 0x71;
        for (U j=0; j<count; ++j)
            data[j] = {j%3==1 ? 24.f : 2.f,j%3==2 ? 24.f : 2.f,0.5f,1.f,0xff003000u+slot*256+j,0,0,0};
        if (readable) {
            // Do not read a WRITEONLY mapping. Only the differential pass uses a readable dynamic buffer.
            Buffer* vbResource;
            D3D(device->CreateVertexBuffer(count*32,D3DUSAGE_DYNAMIC,0,D3DPOOL_DEFAULT,&vbResource,nullptr),"readable dynamic VB");
            wrapper[4] = reinterpret_cast<U>(vbResource);
        } else Create();
    }
};
constexpr U N = 8, Vertices = 360;
Cloth proof[2], work[N];
Vertex proofData[2][6], data[N][Vertices];

// Enter the actual E8. After the five arguments, the caller's descriptor local is
// at ESP+3c, ESI is the mesh and EBX is the descriptor. Its continuation is a RET.
__declspec(naked) U __cdecl Upload(U*, U) {
    __asm {
        push esi
        push ebx
        mov ebx, [esp+0ch]
        mov esi, [ebx+8]
        mov eax, [esp+10h]
        sub esp, 2ch
        mov [esp+24h], ebx
        call arguments
        lea esp, [esp+2ch]
        pop ebx
        pop esi
        ret
    arguments:
        push 0
        push eax
        push dword ptr [ebx+14h]
        push dword ptr [ebx+10h]
        push esi
        lea ecx, manager
        jmp dword ptr [site]
    }
}
void (*body)();
B __fastcall Dispatch(void* obj,void*) {
    Check(obj == &renderer,"renderer this"); body(); return 1;
}
void Run(void (*fn)()) {
    body = fn;
    Check(reinterpret_cast<Body>(At(0x1163530))(&renderer,nullptr) == 1,"native renderer result");
}
struct Command {
    U method, a, b, c, d; HRESULT result;
    bool operator==(const Command&) const = default;
};
std::vector<Command> commands;
U copies;
void* __cdecl Copy(void* dst,const void* src,U n) {
    ++copies;
    return reinterpret_cast<void* (__cdecl *)(void*,const void*,U)>(At(0x12a3480))(dst,src,n);
}
HRESULT __stdcall Bind(IDirect3DDevice9* dev,U index,Buffer* buffer,U offset,U stride) {
    const HRESULT hr = dev->SetStreamSource(index,buffer,offset,stride);
    commands.push_back({100,index,reinterpret_cast<U>(buffer),offset,stride,hr});
    D3D(hr,"SetStreamSource"); return hr;
}
HRESULT __stdcall Draw(IDirect3DDevice9* dev,D3DPRIMITIVETYPE type,U first,U count) {
    const HRESULT hr = dev->DrawPrimitive(type,first,count);
    commands.push_back({81,U(type),first,count,0,hr});
    D3D(hr,"DrawPrimitive"); return hr;
}
void Submit(Cloth& c) {
    using Set = B (__fastcall *)(void*,void*,U*,U*);
    using Primitive = B (__fastcall *)(void*,void*,U,U,U);
    Check(reinterpret_cast<Set>(At(0x119c650))(manager,nullptr,c.vb,c.ib) == 1,"native bind");
    Check(reinterpret_cast<Primitive>(At(0x1200300))(graphics,nullptr,D3DPT_TRIANGLELIST,0,c.vb[9]/3) == 1,"native draw");
}
void Differential() {
    for (U view=0; view<4; ++view) for (auto& c : proof) {
        c.vb[9] = c.ib[2] = UINT32_MAX;
        Check(B(Upload(c.descriptor,1)) == 1 && c.vb[9] == c.mesh[0x50/4] && !c.ib[2],"original AL and VB/IB bookkeeping");
        void* bytes;
        D3D(c.Resource()->Lock(0,c.vb[9]*32,&bytes,D3DLOCK_READONLY),"readback before draw");
        Check(!std::memcmp(bytes,reinterpret_cast<void*>(c.mesh[0x6b8/4]),c.vb[9]*32),"all bound input bytes match source");
        D3D(c.Resource()->Unlock(),"readback Unlock");
        const size_t i = commands.size();
        Submit(c);
        Check(commands.size() == i+2 && commands[i] == Command{100,0,c.wrapper[4],0,32,D3D_OK} &&
              commands[i+1] == Command{81,D3DPT_TRIANGLELIST,0,c.mesh[0x6bc/4],0,D3D_OK},"ordered actual bind and nonindexed draw");
    }
}
void Compare(bool enabled) {
    Patch copy(0x1204c52,reinterpret_cast<U>(&Copy),0xe8), bind(0x119c6ed,reinterpret_cast<U>(&Bind),0xe8,6),
          draw(0x1200322,reinterpret_cast<U>(&Draw),0xe8,6);
    commands.clear(); copies = 0;
    for (U frame=0; frame<2; ++frame) {
        for (auto& vertices : proofData) vertices[0].color = 0xffdaa000u+frame;
        D3D(device->BeginScene(),"BeginScene"); Run(Differential); D3D(device->EndScene(),"EndScene");
        const U expected = (frame+1)*(enabled ? 2u : 8u);
        if (copies != expected) {
            U words[cs::Words]; cs::Snapshot(words);
            std::fprintf(stderr,"cloth enabled=%d frame=%u copies=%u expected=%u snapshot:",enabled,frame,copies,expected);
            for (U word : words) std::fprintf(stderr," %u",word);
            std::fputc('\n',stderr);
        }
        Check(copies == (frame+1)*(enabled ? 2u : 8u),"one new write per mesh per renderer; three repeats");
    }
    Check(commands.size() == 32,"16 actual draws and 16 bindings");
    if (enabled) {
        U words[cs::Words]; cs::Snapshot(words);
        Check(words[cs::ReusedUploads] == 12 && words[cs::NativeFillRequests] == 4 &&
              words[cs::BytesAvoidedLo] == 6*(6+3)*32 && !words[cs::BytesAvoidedHi],"published savings agree with native copies");
    }
}
void Workload() {
    for (U view=0; view<4; ++view) for (auto& c : work) {
        Check(B(Upload(c.descriptor,1)) == 1,"timed upload"); Submit(c);
    }
}
void Drain() {
    IDirect3DQuery9* fence;
    D3D(device->CreateQuery(D3DQUERYTYPE_EVENT,&fence),"event query");
    D3D(fence->Issue(D3DISSUE_END),"event issue");
    const ULONGLONG start = GetTickCount64(); HRESULT hr;
    while ((hr = fence->GetData(nullptr,0,D3DGETDATA_FLUSH)) == S_FALSE)
        Check(GetTickCount64()-start < 3000,"GPU drain timeout");
    D3D(hr,"event completion"); fence->Release();
}
double Measure(bool enabled) {
    constexpr U frames = 64, warmup = 8;
    U before[cs::Words], after[cs::Words];
    if (enabled) cs::Snapshot(before);
    LARGE_INTEGER hz, start, end;
    QueryPerformanceFrequency(&hz);
    for (U i=0; i<frames+warmup; ++i) {
        if (i == warmup) { Drain(); QueryPerformanceCounter(&start); }
        D3D(device->BeginScene(),"BeginScene"); Run(Workload); D3D(device->EndScene(),"EndScene");
    }
    QueryPerformanceCounter(&end); Drain();
    if (enabled) {
        cs::Snapshot(after);
        Check(after[cs::ReusedUploads]-before[cs::ReusedUploads] == (frames+warmup)*N*3 &&
              after[cs::NativeFillRequests]-before[cs::NativeFillRequests] == (frames+warmup)*N,
              "timed run exercised three hits per stock-created VB per renderer");
    }
    return 1.e6*(end.QuadPart-start.QuadPart)/(hz.QuadPart*frames);
}

// Fault cases still use the mapped upload, native wrapper and a real D3D buffer.
// Only the explicitly failed HRESULT, producer and unavailable game heap are substituted.
U faultCase;
void Write(Cloth& c, U expected=1, U result=1, U fill=1) {
    const U old = copies, actual = B(Upload(c.descriptor,fill));
    if (actual != result || copies != old+expected) {
        std::fprintf(stderr,"FAIL: case %u fill=%u AL=%u expected=%u copies=%u expected=%u\n",
                     faultCase,fill,actual,result,copies-old,expected);
        std::exit(1);
    }
}
HRESULT __stdcall FailUnlock(Buffer* b) {
    D3D(b->Unlock(),"real Unlock before forced HRESULT"); return HRESULT(0x88760827);
}
U producerCalls, destroyed;
void __fastcall Produce(void*,void*,Vertex* dst,U stride,U triangles) {
    Check(stride == 32 && triangles == Vertices/3,"producer ABI"); ++producerCalls; dst[0].color ^= 1;
}
void __fastcall Destroy(void* obj,void*) { Check(obj == work[0].mesh,"destructor receiver"); ++destroyed; }
DWORD WINAPI ProduceThread(void*) {
    U vt[] = {reinterpret_cast<U>(&Produce)}, provider = reinterpret_cast<U>(vt);
    auto& m = work[0].mesh;
    m[0x25c/4] = reinterpret_cast<U>(&provider);
    reinterpret_cast<void (__fastcall *)(void*,void*)>(Word(0x1429138))(m,nullptr);
    m[0x25c/4] = reinterpret_cast<U>(providers); return 0;
}
void Reset() {
    D3D(device->SetStreamSource(0,nullptr,0,0),"unbind before Reset");
    for (auto& c : work) c.Release();
    for (auto& c : proof) c.Release();
    D3D(device->Reset(&params),"Reset"); DeviceState();
    for (auto& c : work) c.Create();
}
enum class Change { Source, Provider, Count, Stream, Wrapper, Resource, Collision, Overflow, Shared, Unknown,
                    Zero, Null, Fail, TooSmall, Rebind, Producer, Worker, Destruction, Alternate, Nested, Recreate, ResetFail, Reset };
void Mutate() {
    const Change change = Change(faultCase);
    auto& c = work[0]; const Cloth original = c;
    U stream[7], wrapper[13];
    Write(c);
    switch (change) {
    case Change::Source: c.mesh[0x6b8/4] = work[1].mesh[0x6b8/4]; break;
    case Change::Provider: c.mesh[0x25c/4] = reinterpret_cast<U>(&providers[1]); break;
    case Change::Count: c.mesh[0x50/4] -= 3; --c.mesh[0x6bc/4]; break;
    case Change::Stream: std::memcpy(stream,c.stream,sizeof(stream)); c.vb[0] = reinterpret_cast<U>(stream); break;
    case Change::Wrapper: std::memcpy(wrapper,c.wrapper,sizeof(wrapper)); c.stream[0] = reinterpret_cast<U>(wrapper); break;
    case Change::Resource: c.wrapper[4] = work[1].wrapper[4]; break;
    case Change::Collision:
        work[1].mesh[0x260/4] = c.mesh[0x260/4]; Write(work[1]);
        work[1].mesh[0x260/4] = 1; Write(c); return;
    case Change::Overflow: c.mesh[0x260/4] = 4096; break;
    case Change::Shared: c.descriptor[6] = 1; break;
    case Change::Unknown: providers[0] = At(0x1429034); Write(c); Write(c); providers[0] = At(0x1341138); return;
    case Change::Zero: c.mesh[0x50/4] = c.mesh[0x6bc/4] = 0; break;
    case Change::Null: c.wrapper[4] = 0; break;
    case Change::Fail: {
        // Request a new stream so the failure happens in a real native fill, not a cache hit.
        c.mesh[0x6b8/4] = work[1].mesh[0x6b8/4];
        { Patch fail(0x11ad048,reinterpret_cast<U>(&FailUnlock),0xe8); Write(c,1,0); }
        c = original; Write(c); return;
    }
    case Change::TooSmall: c.wrapper[5] = 1; Write(c,0,0); c = original; Write(c); return;
    case Change::Rebind: {
        using Rebind = void (__fastcall *)(U*,void*,U*,U);
        auto rebind = reinterpret_cast<Rebind>(Target(0x12257ae));
        rebind(c.mesh,nullptr,&providers[1],0);
        Check(c.mesh[0x25c/4] == reinterpret_cast<U>(&providers[1]),"native provider rebound");
        rebind(c.mesh,nullptr,providers,0); Write(c); return;
    }
    case Change::Producer: ProduceThread(nullptr); Write(c); return;
    case Change::Worker: {
        HANDLE t = CreateThread(nullptr,0,&ProduceThread,nullptr,0,nullptr);
        Check(t && WaitForSingleObject(t,3000) == WAIT_OBJECT_0,"worker producer join"); CloseHandle(t); Write(c); return;
    }
    case Change::Destruction: {
        Patch destroy(0x11e3f70,reinterpret_cast<U>(&Destroy));
        reinterpret_cast<void (__fastcall *)(U*,void*)>(Target(0x11eb400))(c.mesh,nullptr); Write(c); return;
    }
    case Change::Alternate: {
        using Fill = B (__fastcall *)(void*,void*,U*,U*,U);
        const U old = copies;
        Check(reinterpret_cast<Fill>(At(0x11b08d0))(manager,nullptr,c.mesh,c.vb,1) && copies == old+1,"other writer");
        Write(c); return;
    }
    case Change::Nested: Run([] { Write(work[0]); }); Write(c); return;
    case Change::Recreate: c.Release(); c.Create(); Write(c); return;
    case Change::ResetFail:
        graphics[0x7b8/4] = 0;
        Check(!reinterpret_cast<Body>(At(0x116cf26))(graphics,nullptr),"native missing-device Reset failure");
        graphics[0x7b8/4] = reinterpret_cast<U>(device); Write(c); return;
    case Change::Reset: Reset(); Write(c); return;
    }
    Write(c,change == Change::Zero || change == Change::Null ? 0 : 1);
    if (change == Change::Overflow || change == Change::Shared) Write(c);
    c = original;
    if (change != Change::Overflow) Write(c);
}
void ExceptionFrame() {
    __try {
        Run([] { Write(work[0]); RaiseException(0xe0004321,0,0,nullptr); });
        Check(false,"unwind escaped renderer");
    } __except (GetExceptionCode() == 0xe0004321 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
}
alignas(16) B saved[512];
U results[8], outputMx=0x5f80, probeDescriptor;
__declspec(naked) void ProbeBody() {
    __asm {
        mov eax, [esp+10h]
        mov results[0], eax
        mov eax, [esp+4]
        mov results[4], eax
        fld1
        ldmxcsr outputMx
        mov eax, 0A1B2C301h
        mov edx, 0BADF00Dh
        movd xmm7, eax
        mov dword ptr fs:[34h], 987
        stc
        ret 14h
    }
}
__declspec(naked) void Probe() {
    __asm {
        fxsave saved
        fninit
        push 1
        push probeDescriptor
        call Upload
        lea esp, [esp+8]
        mov results[8], eax
        mov results[12], edx
        movd results[16], xmm7
        stmxcsr results[20]
        pushfd
        pop results[24]
        fstp dword ptr results[28]
        fxrstor saved
        ret
    }
}
void Faults() {
    Patch copy(0x1204c52,reinterpret_cast<U>(&Copy),0xe8);
    Run([] { Write(work[0],0,1,0); Write(work[0]); Write(work[0],0); });
    Run([] {
        Write(work[0]);
        probeDescriptor = reinterpret_cast<U>(work[0].descriptor);
        Patch probe(0x11ad560,reinterpret_cast<U>(&ProbeBody)); Probe();
        Check(GetLastError() == 987 && !results[0] && results[1] == reinterpret_cast<U>(work[0].mesh) &&
              results[2] == 0xa1b2c301 && results[3] == 0xbadf00d && results[4] == results[2] &&
              results[5] == outputMx && (results[6]&1) && results[7] == 0x3f800000,"hit fill=false; AL, EAX, EDX, XMM, MXCSR, CF, x87, LastError");
    });
    Run([] {
        { Patch fail(0x11ad048,reinterpret_cast<U>(&FailUnlock),0xe8); Write(work[0],1,0); }
        Write(work[0]);
    });
    for (faultCase=0; faultCase<=U(Change::Reset); ++faultCase) Run(Mutate);
    Check(producerCalls == 2 && destroyed == 1,"lifecycle bodies forwarded");
    ExceptionFrame(); Write(work[0]); Run([] { Write(work[0]); Write(work[0],0); });
}
double Arm(bool enabled) {
    Patch begin(0x1189230), dispatch(0x1188530,reinterpret_cast<U>(&Dispatch)), end(0x1188390), continuation(0x119411c);
    rendererVT[0x60/4] = At(0x1189230); renderer = reinterpret_cast<U>(rendererVT);
    Compare(enabled);
    const double elapsed = Measure(enabled);
    if (enabled) Faults();
    return elapsed;
}
// Exercise both installed owners together with a real diagnostic Submission and
// its original batch counter. The witness should see only the first native write.
U batchBegin, batchEnd, view, queue[28], observed, uploadResult;
__declspec(naked) void Batch() {
    __asm {
        pushad
        sub esp, 32
        mov ebx, probeDescriptor
        mov esi, [ebx+8]
        lea edi, view
        mov ecx, [esi]
        mov dword ptr [esp+14h], 0
        call dword ptr [batchBegin]
        push 1
        push ebx
        call Upload
        add esp, 8
        mov uploadResult, eax
        mov dword ptr [esp+14h], 1
        add esp, 4
        call dword ptr [batchEnd]
        add esp, 28
        popad
        ret
    }
}
U __fastcall Submission(void*,void*,U*) {
    Batch(); Check(B(uploadResult) == 1,"combined upload result"); return 1;
}
void Observe(const void* bytes,U n) {
    if (n != 128) return;
    U row[32]; std::memcpy(row,bytes,sizeof(row));
    Check(!row[3] && row[16] == 1 && row[17] == 1 && row[18] == 1 && !row[19] &&
          !row[23] && !row[25] && row[29] == 1,"diagnostic observes exactly one qualified stock upload");
    ++observed;
}
void Coexist(U tid, bool trace, bool production = false) {
    SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES",production ? nullptr : L"1");
    SetEnvironmentVariableW(L"KNTWR_IMPOSTOR_REUSE_TRACE",trace ? L"1" : nullptr);
    Check(!(production ? phase::StartReuse(base,extent,tid) : phase::Start(base,extent,tid)),"install phase owner before cloth");
    const U decision = phase::ClothGate(base,0x1194112);
    Check(production ? decision && Target(0x1194112) == decision : !decision && Word(0x1194112) == 0x282474ff,
          "only production owns the pre-push decision site");
    if (production) {
        Patch foreign(0x1194112,reinterpret_cast<U>(&FailUnlock));
        Check(cs::Install(base,extent,tid) == 0x1194112 && Target(0x1194112) == reinterpret_cast<U>(&FailUnlock),
              "foreign pre-push redirect is not owned by production");
    }
    const bool guarded = production || trace;
    const U gate = phase::ClothGate(base,0x11ad048);
    Check(guarded ? gate && Target(0x11ad048) == gate : !gate && Word(0x11ad048) == 0x51ff088b,
          "raw Unlock observer requires a reuse owner");
    const U writer = phase::ClothGate(base,0x11b081b);
    Check(guarded ? writer && Target(0x11b081b) == writer : !writer && Word(0x11b081b) == 0xcd8b006a,
          "vertex callback redirect requires a reuse owner");
    if (trace) {
        Patch foreign(0x11b081b,reinterpret_cast<U>(&FailUnlock));
        Check(cs::Install(base,extent,tid) == 0x11b081b && Target(0x11b081b) == reinterpret_cast<U>(&FailUnlock),
              "a foreign writer redirect is not the exact owned observer");
    }
    if (trace) {
        Patch padding(0x11b0820);
        Check(cs::Install(base,extent,tid) == 0x11b081b && *padding.address == 0xc3,
              "a foreign final byte in the writer redirect refuses installation");
    }
    if (trace) {
        Patch foreign(0x11ad048,reinterpret_cast<U>(&FailUnlock));
        Check(cs::Install(base,extent,tid) == 0x11ad048 && Target(0x11ad048) == reinterpret_cast<U>(&FailUnlock),
              "owned Unlock observer cannot authorize a foreign redirect");
    }
    phase::ObserveForTest(&Observe);
    const U render = Word(0x140ce78), upload = Target(0x11b0924), copy = Target(0x1204c52);
    {
        Patch foreign(0x1204c52,reinterpret_cast<U>(&Copy),0xe8);
        Check(cs::Install(base,extent,tid) != 0 && Target(0x1204c52) == reinterpret_cast<U>(&Copy),
              "refuse foreign replacement even with active diagnostic owner");
    }
    Check(!cs::Install(base,extent,tid),"admit exact owned frame-phase gates");
    {
        Patch begin(0x1189230), dispatch(0x1188530,reinterpret_cast<U>(&Dispatch)), end(0x1188390), continuation(0x119411c);
        Patch submit(0x1193db0,reinterpret_cast<U>(&Submission)), beginReturn(0x1193eda+6), endReturn(0x1194873+7);
        batchBegin = At(0x1193eda); batchEnd = At(0x1194873);
        probeDescriptor = reinterpret_cast<U>(work[0].descriptor);
        body = [] {
            for (U vt : {0x140b38cu,0x140b89cu,0x140d73cu,0x1410958u}) {
                view = At(vt);
                Check(reinterpret_cast<decltype(&Submission)>(Target(0x1188e64))(queue,manager,&view) == 1,"diagnostic submission");
            }
        };
        const U prior = observed;
        Check(reinterpret_cast<Body>(Word(0x140ce78))(&renderer,nullptr) == 1 && observed == prior+!production,
              "shared renderer calls cloth; only diagnostics emit rows");
        if (production) {
            U words[cs::Words]; cs::Snapshot(words);
            Check(words[cs::ReusedUploads] == 3 && words[cs::NativeFillRequests] == 1,
                  "production impostor admission does not change native cloth reuse");
        }
    }
    Check(!cs::Remove() && Word(0x140ce78) == render && Target(0x11b0924) == upload && Target(0x1204c52) == copy,
          "removing reuse preserves diagnostic owners");
    phase::ObserveForTest(nullptr);
    Check(!phase::Stop() && Word(0x140ce78) == At(0x1163530) && Target(0x11b0924) == At(0x11b0760) &&
          Target(0x1204c52) == At(0x12a3480) && Word(0x11ad048) == 0x51ff088b &&
          Word(0x11b081b) == 0xcd8b006a && Word(0x11b081f) == 0x078bd6ff,"diagnostic restores stock owners");
}
int main(int argc,char** argv) {
    Check(argc == 2,"usage: native_cloth_stream_oracle <stock Napoleon.exe>");
    Map(argv[1]);
    const U tid = GetCurrentThreadId();
    for (U va : {0x1194117u,0x1163530u,0x1429138u,0x12257aeu,0x11eb400u,0x11610f0u,0x115c8d0u,0x116cf26u}) {
        Patch foreign(va);
        Check(cs::Install(base,extent,tid) != 0 && *foreign.address == 0xc3,"foreign pin refused and retained");
    }
    OpenDevice(); providers[0] = providers[1] = At(0x1341138);
    for (U i=0; i<2; ++i) proof[i].Init(i,proofData[i],3+3*i,true);
    for (U i=0; i<N; ++i) work[i].Init(i,data[i],Vertices,false);
    const double off = Arm(false); const auto expected = commands;
    const U refused = cs::Install(base,extent,tid);
    if (refused) std::fprintf(stderr,"Install refused 0x%08x\n",refused);
    Check(!refused,"install on exact mapped stock image");
    const U stale = Target(0x1194117);
    Check(stale != At(0x11ad560),"installed production upload gate");
    const double on = Arm(true);
    Check(commands == expected,"off/on ordered device calls, resources, args and HRESULTs");
    Check(!cs::Remove() && Target(0x1194117) == At(0x11ad560),"restore native upload");
    {
        Patch copy(0x1204c52,reinterpret_cast<U>(&Copy),0xe8);
        using Fill = B (__fastcall *)(U*,void*,U*,U*,U*,U,U);
        auto& c = work[0]; copies = 0;
        Check(reinterpret_cast<Fill>(stale)(manager,nullptr,c.mesh,c.vb,c.ib,1,0) == 1 && copies == 1,"stale post-stop gate forwards");
    }
    Coexist(tid,false);
    Coexist(tid,true);
    Coexist(tid,false,true);
    for (auto& c : work) c.Release();
    device->Release(); DestroyWindow(params.hDeviceWindow); VirtualFree(reinterpret_cast<void*>(base),0,MEM_RELEASE);
    std::printf("stock D3D9: 16 binds/draws per arm; copies 16 -> 4; input bytes equal; CPU submission us/32 batches off=%.2f on=%.2f\n",off,on);
    return 0;
}
