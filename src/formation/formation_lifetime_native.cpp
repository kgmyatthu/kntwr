#include "formation_lifetime_native.h"
#include <windows.h>
#include <intrin.h>
#include <cstddef>

static_assert(sizeof(void*)==4,"native lifetime adapters require Win32");
namespace ntw_formation_lifetime::native {
namespace {
struct SourcePin { U va,bytes,hash;const unsigned short* relocations;U relocationCount; };
#include "formation_lifetime_native_pins.inc"
SRWLOCK lock=SRWLOCK_INIT;
Registry* registry;
Binding binding{};
U targets[5]{};
volatile LONG started,calls;
__declspec(thread) U depth;
U Read(U address) { return *reinterpret_cast<const volatile U*>(address); }
bool PinImage(const Binding& b) {
    __try {
        const U delta=b.imageBase-0x400000;
        for(const auto& pin:sourcePins) {
            U hash=2166136261u,relocation=0;
            const auto* data=reinterpret_cast<const unsigned char*>(pin.va+delta);
            for(U i=0;i<pin.bytes;) {
                if(relocation<pin.relocationCount && i==pin.relocations[relocation]) {
                    U value=Read(pin.va+delta+i)-delta;
                    for(unsigned byte=0;byte<4;++byte) {hash=(hash^(value&255))*16777619u;value>>=8;}
                    i+=4;++relocation;
                } else hash=(hash^data[i++])*16777619u;
            }
            if(hash!=pin.hash) return false;
        }
        if(!b.creationClone || !b.cloneAllocation || b.cloneBytes<32 || !b.queryDepth ||
            b.creationClone<b.cloneAllocation ||
            static_cast<std::uint64_t>(b.creationClone)+32>static_cast<std::uint64_t>(b.cloneAllocation)+b.cloneBytes) return false;
        const auto* clone=reinterpret_cast<const unsigned char*>(b.creationClone);
        // Existing generated QUERY_CREATE entry depth and guard call remain intact.
        if(clone[0]!=0x9c || clone[1]!=0xf0 || clone[2]!=0xff || clone[3]!=0x05 || clone[8]!=0x9d || clone[9]!=0xe8 ||
            Read(b.creationClone+4)!=reinterpret_cast<U>(b.queryDepth)) return false;
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {return false;}
}
struct alignas(16) Cpu { unsigned char fx[512];U* registers; };
static_assert(offsetof(Cpu,registers)==512);
// Same save/restore discipline as CallSystemDestructionBody, with the native
// stack arguments copied before POPAD/POPFD. Native RET N removes only that copy.
#define CALL_BODY(name,args,bytes) \
__declspec(naked) void __cdecl name(Cpu*,U) { \
    __asm push ebp \
    __asm push ebx \
    __asm push esi \
    __asm push edi \
    __asm mov eax,[esp+20] \
    __asm mov edx,[esp+24] \
    __asm push eax \
    __asm push edx \
    __asm mov ecx,[eax+512] \
    args \
    __asm fxrstor [eax] \
    __asm push dword ptr [ecx+32] \
    __asm push dword ptr [ecx+28] \
    __asm push dword ptr [ecx+24] \
    __asm push dword ptr [ecx+20] \
    __asm push dword ptr [ecx+16] \
    __asm push dword ptr [ecx+12] \
    __asm push dword ptr [ecx+8] \
    __asm push dword ptr [ecx+4] \
    __asm push dword ptr [ecx] \
    __asm popad \
    __asm popfd \
    __asm call dword ptr [esp+bytes] \
    __asm pushfd \
    __asm pushad \
    __asm cld \
    __asm mov eax,[esp+40] \
    __asm fxsave [eax] \
    __asm mov edi,[eax+512] \
    __asm mov esi,esp \
    __asm mov ecx,9 \
    __asm rep movsd \
    __asm fninit \
    __asm push 1f80h \
    __asm ldmxcsr [esp] \
    __asm add esp,4 \
    __asm add esp,44 \
    __asm pop edi \
    __asm pop esi \
    __asm pop ebx \
    __asm pop ebp \
    __asm ret \
}
#define ARG1 __asm push dword ptr [ecx+40]
#define ARG7 __asm push dword ptr [ecx+64] \
    __asm push dword ptr [ecx+60] \
    __asm push dword ptr [ecx+56] \
    __asm push dword ptr [ecx+52] \
    __asm push dword ptr [ecx+48] \
    __asm push dword ptr [ecx+44] \
    __asm push dword ptr [ecx+40]
CALL_BODY(Call0,,0)
CALL_BODY(Call1,ARG1,4)
CALL_BODY(Call7,ARG7,28)
#undef ARG7
#undef ARG1
#undef CALL_BODY
bool Completion(Registry& r,Token token,U address,U returned,U delta,U owner) {
    __try {
        const U root=token.kind==Kind::Formation?Read(address+4):Read(Read(Read(address+0x28)+8));
        if(returned!=address || root!=r.Root()) { r.Abort(token,owner);return false; }
        return r.Complete(token,token.kind==Kind::Formation?0:Read(address+0x2c),Read(address)-delta,owner);
    } __except(EXCEPTION_EXECUTE_HANDLER) {r.Abort(token,owner);return false;}
}
void __cdecl Invoke(Cpu* cpu,U route) {
    const bool outer=depth==0;
    if(outer) AcquireSRWLockShared(&lock);
    InterlockedIncrement(&calls);++depth;
    Registry* const r=InterlockedCompareExchange(&started,0,0)?registry:nullptr;
    const U owner=GetCurrentThreadId(),address=cpu->registers[6],target=targets[route];
    const bool birth=route==0 || route==2 || route==3;
    Token token{};
    if(r) {
        if(depth!=1) r->Close(Refusal::Reentry);
        else if(owner!=r->Owner()) r->Close(Refusal::Owner);
        else token=birth?r->Begin(address,route==0?Kind::Formation:Kind::BaseMember,owner):r->Retire(address,owner);
    }
    volatile bool normal=false;
    __try {
        if(!target) RaiseFailFastException(nullptr,nullptr,0); // Never-published gates have no native forward target.
        if(route==0) Call1(cpu,target);
        else if(route==2 || route==3) Call7(cpu,target);
        else Call0(cpu,target);
        normal=true;
        if(r && token.id.birth) {
            if(birth) (void)Completion(*r,token,address,cpu->registers[7],binding.imageBase-0x400000,owner);
            else (void)r->Retired(token,owner);
        }
    } __finally {
        // Preserve unwind state, not the entry image; normal output already lives in cpu->fx.
        if(!normal) {
            __asm { mov eax,cpu }
            __asm { fxsave [eax] }
        }
        __asm { cld }
        __asm { fninit }
        __asm { push 1f80h }
        __asm { ldmxcsr [esp] }
        __asm { add esp,4 }
        if(!normal && r && token.id.birth) r->Abort(token,owner);
        --depth;InterlockedDecrement(&calls);
        if(outer) ReleaseSRWLockShared(&lock);
        if(!normal) {
            __asm { mov eax,cpu }
            __asm { fxrstor [eax] }
        }
    }
}
}
bool Start(Registry& r,const Binding& b) noexcept {
    if(depth || !r.Open() || r.Owner()!=GetCurrentThreadId() || !PinImage(b)) return false;
    AcquireSRWLockExclusive(&lock);
    const bool same=!binding.imageBase || (binding.imageBase==b.imageBase && binding.creationClone==b.creationClone && binding.queryDepth==b.queryDepth);
    if(registry || started || calls || !same || *b.queryDepth) { ReleaseSRWLockExclusive(&lock);return false; }
    binding=b;registry=&r;
    const U delta=b.imageBase-0x400000;
    targets[0]=0x518dc0+delta;targets[1]=0x521930+delta;
    targets[2]=0x7eb610+delta;targets[3]=b.creationClone;targets[4]=0x7ed120+delta;
    InterlockedExchange(&started,1);ReleaseSRWLockExclusive(&lock);return true;
}
bool Stop() noexcept {
    if(depth) { if(registry) registry->Close();InterlockedExchange(&started,0);return false; }
    AcquireSRWLockShared(&lock);
    if(registry && registry->Owner()!=GetCurrentThreadId()) {
        registry->Close(Refusal::Owner);ReleaseSRWLockShared(&lock);return false;
    }
    if(registry) registry->Close();
    InterlockedExchange(&started,0);ReleaseSRWLockShared(&lock);
    if(!TryAcquireSRWLockExclusive(&lock)) return false;
    if(calls || (binding.queryDepth && *binding.queryDepth)) {ReleaseSRWLockExclusive(&lock);return false;}
    registry=nullptr;ReleaseSRWLockExclusive(&lock);return true;
}
U ActiveCalls() noexcept { return static_cast<U>(InterlockedCompareExchange(&calls,0,0)); }
#define ENTRY(name,signature,route,popbytes) \
__declspec(naked) signature name { \
    __asm pushfd \
    __asm pushad \
    __asm mov ebp,esp \
    __asm sub esp,528 \
    __asm and esp,-16 \
    __asm fxsave [esp] \
    __asm mov dword ptr [esp+512],ebp \
    __asm cld \
    __asm fninit \
    __asm push 1f80h \
    __asm ldmxcsr [esp] \
    __asm add esp,4 \
    __asm mov eax,esp \
    __asm push route \
    __asm push eax \
    __asm call Invoke \
    __asm add esp,8 \
    __asm fxrstor [esp] \
    __asm mov esp,ebp \
    __asm popad \
    __asm popfd \
    __asm ret popbytes \
}
// Function-like names carry their fixed native RET shape, not an invented dispatch ABI.
ENTRY(FormationConstruct(void*,void*,const void*),void* __fastcall,0,4)
ENTRY(FormationDestroy(void*,void*),void __fastcall,1,0)
ENTRY(BaseMemberConstruct(void*,void*,U,U,U,U,U,U,U),U __fastcall,2,28)
ENTRY(PrivateBaseMemberConstruct(void*,void*,U,U,U,U,U,U,U),U __fastcall,3,28)
ENTRY(BaseMemberDestroy(void*,void*),void __fastcall,4,0)
#undef ENTRY
bool CaptureIdentity(Registry& r,U delta,U formation,U owner,ntw_formation_plan::Id* members,
                     Token* lease,U capacity,IdentitySnapshot& output) noexcept {
    if(!lease || !capacity || !formation || formation>UINT32_MAX-0x524u) return false;
    __try {
        if(Read(formation+4)!=r.Root()) return false;
        Token f;
        if(!r.Lookup(formation,Kind::Formation,0,Read(formation)-delta,owner,f)) return false;
        const U count=Read(formation+0x18),data=Read(formation+0x1c);
        if(count>=capacity || (count && (!members || !data)) ||
            static_cast<std::uint64_t>(data)+static_cast<std::uint64_t>(count)*4>(std::uint64_t{1}<<32)) return false;
        lease[0]=f;
        for(U i=0;i<count;++i) {
            const U member=Read(data+4*i);
            if(!member || member>UINT32_MAX-0x2cu || Read(Read(Read(member+0x28)+8))!=r.Root()) return false;
            Token token;
            if(!r.Lookup(member,Kind::OrdinaryMember,Read(member+0x2c),Read(member)-delta,owner,token)) return false;
            lease[i+1]=token;members[i]={token.id.birth,token.id.epoch};
        }
        output={f.id,count,r.Epoch()};return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {r.Close(Refusal::Authentication);return false;}
}
bool ValidatePlan(Registry& r,const Token* lease,U count,U owner,
                  ntw_formation_plan::State& state,ntw_formation_plan::Scratch& scratch) noexcept {
    if(CurrentLease(r,lease,count,owner)) return true;
    ntw_formation_plan::Reset(state,scratch);return false;
}
} // namespace ntw_formation_lifetime::native
