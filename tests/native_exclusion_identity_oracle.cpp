// Executes the emitted production constructor and original full-width target writers.
// The collision oracle independently verifies the real query/solver contact consequences.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "support/native_image_relocation.h"
#include "clones/kntwr_clones.h"
#include "collision/native_contact.h"
#include "collision/native_exclusion_identity.h"

using U = uint32_t;
using B = unsigned char;
namespace identity = kntwr_exclusion_identity;
static_assert(sizeof(void*) == 4,"native x86 oracle");
static B* image;
static U delta, checks;
static U queryManager;
alignas(4) static volatile LONG queryDepth = 0;
static kntwr_clone_set clones{};
[[noreturn]] static void Fail(const char* text) { std::fprintf(stderr,"FAIL: %s\n",text); std::exit(1); }
static void Require(bool value,const char* text) { ++checks; if (!value) Fail(text); }
static U A(const void* value) { return static_cast<U>(reinterpret_cast<uintptr_t>(value)); }
template<class T> static U Fn(T value) { return static_cast<U>(reinterpret_cast<uintptr_t>(value)); }
static B* At(U va) { return reinterpret_cast<B*>(static_cast<uintptr_t>(va+delta)); }
template<class T> static T Get(const void* pointer,size_t offset) {
    T value; std::memcpy(&value,static_cast<const B*>(pointer)+offset,sizeof(value)); return value;
}
template<class T> static void Put(void* pointer,size_t offset,T value) {
    std::memcpy(static_cast<B*>(pointer)+offset,&value,sizeof(value));
}
[[noreturn]] static void __cdecl UnexpectedBinding() { Fail("constructor reached an unrelated clone binding"); }
[[noreturn]] static void __cdecl UnexpectedFailure(U) { Fail("production guard rejected a supported constructor"); }
static void __cdecl ObserveCreationGuard(U contextRef) {
    Require(queryDepth == 1,"actual creation callback remains covered by native entry depth");
    kntwr_contact::CheckCreationSerial(contextRef);
}
static void Map(const char* path) {
    FILE* file = std::fopen(path,"rb"); Require(file != nullptr,"open pinned patched image read-only");
    Require(!std::fseek(file,0,SEEK_END),"seek image"); const long length = std::ftell(file); std::rewind(file);
    Require(length > 0 && length < 256*1024*1024,"bounded image size");
    std::vector<B> bytes(static_cast<size_t>(length));
    Require(std::fread(bytes.data(),1,bytes.size(),file) == bytes.size(),"read image"); std::fclose(file);
    BCRYPT_ALG_HANDLE algorithm = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0) == 0,"SHA provider");
    Require(BCryptHash(algorithm,nullptr,0,bytes.data(),static_cast<ULONG>(bytes.size()),digest,32) == 0,"image SHA");
    BCryptCloseAlgorithmProvider(algorithm,0);
    char hex[65]; for (U i=0;i<32;++i) std::snprintf(hex+2*i,3,"%02x",digest[i]);
    Require(!std::strcmp(hex,"13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4"),"approved patched oracle identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data()+dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000,"preferred image base");
    image = static_cast<B*>(VirtualAlloc(nullptr,nt->OptionalHeader.SizeOfImage,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
    Require(image != nullptr,"private image allocation"); delta = A(image)-0x400000;
    std::memcpy(image,bytes.data(),nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i=0;i<nt->FileHeader.NumberOfSections;++i)
        std::memcpy(image+sections[i].VirtualAddress,bytes.data()+sections[i].PointerToRawData,
            std::min(sections[i].SizeOfRawData,sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image,nt->OptionalHeader.SizeOfImage,
        reinterpret_cast<IMAGE_NT_HEADERS32*>(image+dos->e_lfanew),delta),"native image relocation");
    Require(Get<U>(At(0x14a418c),0) == 0,"private oracle starts before any native world");
}
static std::vector<identity::CloneSite> Emit() {
    U bindings[KNTWR_BIND_COUNT]; std::fill(std::begin(bindings),std::end(bindings),Fn(&UnexpectedBinding));
    bindings[KNTWR_BIND_QUERY_MANAGER] = A(&queryManager);
    bindings[KNTWR_BIND_QUERY_DEPTH] = static_cast<U>(reinterpret_cast<uintptr_t>(&queryDepth));
    bindings[KNTWR_BIND_QUERY_CREATION_GUARD] = Fn(&ObserveCreationGuard);
    bindings[KNTWR_BIND_QUERY_SCHEMA_GUARD] = Fn(&identity::CheckBeforeCreation);
    U detail = 0;
    Require(kntwr_build_clones(A(image),bindings,&clones,&detail) == 0,"build actual production clone set");
    U count = 0; const auto* metadata = kntwr_exclusion_clone_sites(&count);
    Require(metadata && count,"generated metadata finds actual copied producer/classifier sites");
    std::vector<identity::CloneSite> sites; sites.reserve(count);
    for (U i=0;i<count;++i) sites.push_back({clones.entries[metadata[i].clone]+metadata[i].offset,metadata[i].source_va});
    return sites;
}
struct Fixture {
    std::array<B,0x300> manager{};
    std::array<B,0xc8> model{};
    std::array<B,0x10> environment{};
    std::array<B,0x40> grid{};
    std::array<U,8> records{};
    U reference;
    Fixture() {
        Put(environment.data(),8,A(model.data())); reference = A(environment.data());
        Put(model.data(),0xb0,A(manager.data())); Put(model.data(),0xa4,A(grid.data()));
        Put(grid.data(),0x24,1.0f);
        Put(manager.data(),0x248,U(records.size())); Put(manager.data(),0x250,A(records.data()));
        queryManager = A(manager.data());
    }
    void Create(void* record,U serial) {
        Put(manager.data(),0x1f0,serial);
        using Constructor = U (__thiscall*)(void*,U*,U,float,float,float,U,U);
        const U result = reinterpret_cast<Constructor>(clones.entries[KNTWR_CLONE_QUERY_CREATE_7EB610])(
            record,&reference,0,1.0f,1.0f,1.0f,0,0);
        Require(queryDepth == 0,"actual creation clone balances native entry depth on normal return");
        Require(result == A(record) && Get<U>(record,0x2c) == serial,"real constructor assigns the full serial");
        Require(Get<U>(manager.data(),0x1f0) == serial+1,"real constructor increments the shared serial allocator");
        Require(records[Get<U>(manager.data(),0x24c)-1] == A(record),"real constructor registers its record");
    }
};
static void SetTarget(void* record,U target) {
    U wrapper[2] = {0,A(record)};
    reinterpret_cast<void (__thiscall*)(void*,U)>(At(0x662e40))(wrapper,target);
}
static void Request(void* order,void* record,U serial) {
    const float position[3]{};
    using Writer = void (__thiscall*)(void*,void*,U,U,U,U,const float*,U,float,float,float,U,U,U,U);
    reinterpret_cast<Writer>(At(0x662e90))(order,record,0,0,0,0,position,0,0.0f,0.0f,0.0f,serial,0,0,0);
    Require(Get<U>(record,0x658) == serial,"actual request writer preserves the full target serial");
}
// The copied regions contain only register-relative memory operations and an internal short branch.
// Execute their original instructions, not a reimplementation of the clamp/reset in C++.
static void* Snippet(U va,U length) {
    B* code = static_cast<B*>(VirtualAlloc(nullptr,length+1,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
    Require(code != nullptr,"instruction-boundary snippet allocation");
    std::memcpy(code,At(va),length); code[length] = 0xc3;
    Require(FlushInstructionCache(GetCurrentProcess(),code,length+1) != 0,"flush executable native instructions");
    return code;
}
static U NoTargetArgument(U va) {
    B* code = static_cast<B*>(VirtualAlloc(nullptr,7,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));
    Require(code != nullptr,"actual no-target push allocation");
    std::memcpy(code,At(va),5); code[5] = 0x58; code[6] = 0xc3; // balance the actual PUSH into EAX
    Require(FlushInstructionCache(GetCurrentProcess(),code,7) != 0,"flush no-target push instructions");
    const U result = reinterpret_cast<U (__cdecl*)()>(code)();
    VirtualFree(code,0,MEM_RELEASE); return result;
}
__declspec(naked) static void __cdecl Apply(void*,void*) {
    __asm {
        push edi
        push esi
        push ebp
        mov edi, [esp+16]
        mov esi, edi
        mov ebp, edi
        call dword ptr [esp+20]
        pop ebp
        pop esi
        pop edi
        ret
    }
}
int main(int argc,char** argv) {
    if (argc != 2) { std::fprintf(stderr,"usage: native_exclusion_identity_oracle Napoleon_patched.exe\n"); return 2; }
    Map(argv[1]); auto sites = Emit();
    identity::SetFailure(&UnexpectedFailure);
    kntwr_contact::SetAvoidCapacityFailure(&UnexpectedFailure);
    kntwr_contact::ConfigureAvoidHooks(delta);
    Require(identity::Install(A(image),sites.data(),U(sites.size()),false),"ordinary schema installs without changes");
    {
        Fixture low; std::array<B,0x700> record{};
        low.Create(record.data(),0);
        Require(Get<U>(record.data(),0x3c) == 65536,"ordinary constructor preserves stock numeric NONE");
        void* legacyReset = Snippet(0x66ce08,7); void* legacyParked = Snippet(0x67a4f3,16);
        SetTarget(record.data(),17); Apply(record.data(),legacyReset);
        Require(Get<U>(record.data(),0x3c) == 65536,"ordinary brain reset preserves stock numeric NONE");
        Put(record.data(),0x658,U(65537)); Apply(record.data(),legacyParked);
        Require(Get<U>(record.data(),0x3c) == 65536,"ordinary parked clamp retains its stock upper bound");
        for (U va : {0x672affu,0x672ddbu,0x673971u})
            Require(NoTargetArgument(va) == 65536,"ordinary no-target callers keep their original argument");
        VirtualFree(legacyReset,0,MEM_RELEASE); VirtualFree(legacyParked,0,MEM_RELEASE);
        Put(low.manager.data(),0x1f0,U(65536));
        Require(!identity::BeforeCreation(A(low.manager.data())) && Get<U>(low.manager.data(),0x1f0) == 65536,
            "ordinary mode refuses before allocating ambiguous serial 65536");
    }
    Require(identity::Restore(false),"ordinary schema can detach normally");
    // A partially published root is already too late, even with no model/registered records.
    std::array<B,0x100> partialEngine{}; Put(partialEngine.data(),0xf8,U(1));
    Put(At(0x14a418c),0,A(partialEngine.data()));
    Require(!identity::Install(A(image),sites.data(),U(sites.size()),true),"large mode refuses partial live-world admission before mutation");
    Put(At(0x14a418c),0,U(0));
    Require(identity::Install(A(image),sites.data(),U(sites.size()),true),"explicit prebattle large schema installs");
    Require(identity::Install(A(image),sites.data(),U(sites.size()),true),"identical prebattle installation is idempotent");
    Require(identity::FullSchema() && !identity::Restore(false),"large schema cannot detach in its early prefix");
    void* reset = Snippet(0x66ce08,7);
    void* parked = Snippet(0x67a4f3,16);
    void* orderCreate = Snippet(0x61c704,10); void* orderReset = Snippet(0x660a17,10);
    {
        Fixture high; std::array<std::array<B,0x700>,4> records{}; std::array<B,0x3fc> order{};
        Apply(order.data(),orderCreate);
        Require(Get<U>(order.data(),0x3e4) == 0xffffffffu,"actual order constructor writes the large-mode sentinel");
        Put(order.data(),0x3e4,U(119999)); Apply(order.data(),orderReset);
        Require(Get<U>(order.data(),0x3e4) == 0xffffffffu,"actual order reset invalidates a high target");
        high.Create(records[0].data(),0);
        Require(Get<U>(records[0].data(),0x3c) == 0xffffffffu,"large constructor writes reserved NONE even before the boundary");
        for (U i=0;i<3;++i) {
            const U serial = i == 0 ? 65536 : i == 1 ? 65537 : 119999;
            high.Create(records[i+1].data(),serial);
            Require(Get<U>(records[i+1].data(),0x3c) == 0xffffffffu,"actual high constructor does not exclude serial 65536 by accident");
            SetTarget(records[0].data(),serial);
            Require(Get<U>(records[0].data(),0x3c) == serial,"actual target setter distinguishes all three full-width targets from NONE");
            Request(order.data(),records[0].data(),serial); Apply(records[0].data(),reset);
            Require(Get<U>(records[0].data(),0x3c) == 0xffffffffu,"actual brain reset clears the previous target");
            Apply(records[0].data(),parked);
            Require(Get<U>(records[0].data(),0x3c) == serial,"actual parked clamp accepts high targets without dropping their writes");
        }
        Apply(records[0].data(),reset);
        Require(Get<U>(records[0].data(),0x658) == 119999 && Get<U>(records[0].data(),0x3c) == 0xffffffffu,
            "reset alone clears +3C while leaving stale +658 untouched; native state gate is not exercised");
        for (U va : {0x672affu,0x672ddbu,0x673971u}) {
            const U argument = NoTargetArgument(va);
            Require(argument == 0xffffffffu,"all actual no-target callers produce reserved NONE");
            Request(order.data(),records[0].data(),argument); Apply(records[0].data(),parked);
            Require(Get<U>(records[0].data(),0x3c) == 0xffffffffu,"invalidated request stays NONE through the actual parked classifier");
        }
        SetTarget(records[0].data(),65536); Apply(records[0].data(),reset);
        Require(Get<U>(records[0].data(),0x3c) == 0xffffffffu,"switching a real target 65536 back to NONE remains distinct");
        Require(!identity::Restore(false),"large live-world detach is refused after high serial creation");
    }
    Require(identity::Restore(true),"schema rollback occurs only after fixture world destruction");
    Require(!identity::FullSchema(),"restored schema is no longer advertised");
    VirtualFree(reset,0,MEM_RELEASE); VirtualFree(parked,0,MEM_RELEASE);
    VirtualFree(orderCreate,0,MEM_RELEASE); VirtualFree(orderReset,0,MEM_RELEASE);
    VirtualFree(clones.allocation,0,MEM_RELEASE); VirtualFree(image,0,MEM_RELEASE);
    std::printf("PASS native exclusion identity: %u checks\n",checks); return 0;
}
