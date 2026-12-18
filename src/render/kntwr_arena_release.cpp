// Levers 4a, 4b, and 7: render pose/scene 1 MB arena release + in-battle high-water trim
// + process/provider heap resource optimization (HeapOptimizeResources).
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <string.h>
#include <algorithm>
#include "render/kntwr_arena_release.h"
#include "render/native_frame_phases.h"
#include "core/kntwr_entry_patch.h"
#include "core/kntwr_root_join.h"
#include "core/kntwr_record_arena.h"

namespace kntwr_arena_release {
namespace {

using U = uint32_t;
using EngineFree = void (__cdecl *)(void*);
using CtxPassFn = void (__fastcall *)(void*, void*, U);
using SceneResetFn = U (__fastcall *)(void*, void*);
using ResolveSceneFn = U (__fastcall *)(U);
using RenderRootDtorFn = void* (__fastcall *)(void*, void*, U);

// Proven Napoleon.exe (preferred base 0x400000) VAs:
constexpr U kPreferredBase             = 0x00400000u;
// Pinned by tools/generate_clone_specs.py as AVOID_5A8A60_BODY.
constexpr U kSystemBodyEndVa           = 0x005A8D97u;
constexpr U kMaxSystemStackScanBytes   = 16u * 1024u * 1024u;
constexpr U kEngineFreeVa              = 0x00FF7EF0u; // cdecl free(ptr)
constexpr U kSceneSingletonPtrVa       = 0x0182EB14u; // global render device singleton; [mgr + 0x18] = scene
constexpr U kProviderVtableVa          = 0x013EDE38u; // Provider[0..3] vtable; [provider + 8] = HANDLE
constexpr U kProviderBaseVas[3]        = { 0x017639F8u, 0x01763A04u, 0x01763A10u };

// Vtable slots hooked when KNTWR_ARENA_RELEASE or KNTWR_HEAP_OPTIMIZE is enabled:
constexpr U kCtxPassSlotVa             = 0x01340AACu; // ctx->vtbl[1] = 0x00770450
constexpr U kCtxPassOrigVa             = 0x00770450u;
constexpr U kSceneResetSlotVa          = 0x0140ABDCu; // scene->vtbl[2] = 0x01148020 (called by 0x01157140 before rewind)
constexpr U kSceneResetOrigVa          = 0x01148020u;
constexpr U kResolveSceneVa            = 0x00611A60u; // __fastcall(root) -> scene (vtable 0x0140ABD4)
constexpr U kRenderRootDtorSlotVa      = 0x0134010Cu; // renderRoot->vtbl[2] = 0x0073E300
constexpr U kRenderRootDtorOrigVa      = 0x0073E300u;

// Arena block geometry (0x61A700 / 0x79AF00 / 0x10E9DC0):
constexpr U kArenaBlockAllocBytes      = 0x000F4248u; // 1,000,008 bytes per block
constexpr U kArenaBlockNextOffset      = 0x000F4240u; // uint32_t next pointer
constexpr U kArenaBlockUsedOffset      = 0x000F4244u; // uint32_t used byte offset

// Lever 4b high-water trim configuration:
constexpr U kTrimMarginBlocks          = 2u;          // keep high_water + 2 blocks (min 1 in battle)
constexpr U kTrimWindowFrames          = 600u;        // ~10 s at 60 FPS for per-frame arenas (A0, A3)
constexpr U kTrimWindowPingPongEvals   = 300u;        // 300 evals * 2 frames/eval = 600 frames for A1, A2

// Lever 7 watermark configuration:
constexpr U kWatermarkAvailMib         = 640u;        // trigger when ullAvailVirtual < 640 MiB
constexpr ULONGLONG kWatermarkCooldownMs = 60000ull;  // at most once per 60 s

struct ArenaSlot {
    U address;
    U original;
    U replacement;
    DWORD protection;
    bool owned;
    bool protection_dirty;
};

U g_base = 0u;
U g_delta = 0u;
U g_flags = 0u;
U g_root = 0u;
U g_main_tid = 0u;
U g_last_ctx = 0u;
U g_last_scene = 0u;
LONGLONG g_qpc_freq = 0;

volatile LONG g_active = 0;
volatile LONG g_teardown_req = 0;
volatile LONG g_teardown_done = 0;
volatile LONG g_heap_opt_teardown_done = 0;
volatile LONG g_heap_opt_lock = 0;
ULONGLONG g_last_watermark_ms = 0ull;

U g_words[KNTWR_ARENA_WORDS] = {};
U g_trim_under[4] = {}; // 0: scene+0x2D8, 1: ctx+0x80, 2: ctx+0xCC, 3: ctx+0x118
U g_trim_hw[4] = {};

ArenaSlot g_slots[3] = {};
volatile LONG g_observer_depth = 0;
volatile LONG g_observing = 0;
volatile LONG g_tracking_views = 0;
U g_empty_resume = 0, g_display_resume = 0;
U g_system_resume = 0, g_original_system_call = 0;
U g_scalar_factory_resume = 0;
U g_owner_native = 0;
SystemDestroyCall g_system_original_callback = nullptr;
ArenaSlot g_owner_slot = {};
// TEMP: actual native registration key, sampled while EBX still owns it.
// Private only; never dereference these captured addresses after the source call.
volatile U g_last_native_registration_key[3] = {};
// TEMP: M2, its vtable, and vt+0x60 target at the cold constructor reservation.
// Values only; no later access to the saved M2 or vtable is permitted.
volatile U g_last_scalar_factory_key[3] = {};
struct BirthHook {
    U address, span;
    unsigned char stock[10], patch[8];
    DWORD protection;
    bool owned, dirty;
};
// View/SYSTEM observers and the pose gates share one frozen install and rollback.
constexpr U kObserverSites = 4, kPoseSites = 9, kHookCount = kObserverSites + kPoseSites;
BirthHook g_birth[kHookCount] = {};
volatile LONG g_tracking_records;
U g_pose_resume[7] = {};
kntwr_native_view::Failure g_pose_failure = nullptr;
volatile U g_group_peak, g_request_peak;
volatile LONG g_jumbo_allocations;

inline U V(U va) { return va + g_delta; }

struct Block {
    unsigned char payload[kArenaBlockNextOffset];
    Block* next;
    U used;
};
struct Arena {
    Block* head;
    Block* current;
    U blocks;
    U unused[4];
    unsigned char threaded;
    U** provider;
    U slots_vector[3];
    Block** slots;
    CRITICAL_SECTION lock;
};
static_assert(sizeof(Block)==kArenaBlockAllocBytes && offsetof(Block,used)==kArenaBlockUsedOffset);
static_assert(offsetof(Arena,threaded)==0x1C && offsetof(Arena,provider)==0x20 &&
              offsetof(Arena,slots)==0x30 && offsetof(Arena,lock)==0x34);

__declspec(noreturn) void PoseFailure(U detail) {
    g_pose_failure(detail);
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}

void ObservePeak(volatile U& peak,U value) {
    U previous=peak;
    while(value>previous) {
        const U actual=static_cast<U>(_InterlockedCompareExchange(
            reinterpret_cast<volatile LONG*>(&peak),static_cast<LONG>(value),static_cast<LONG>(previous)));
        if(actual==previous) break;
        previous=actual;
    }
}

void __fastcall GuardPoseCount(U count,U caller) {
    // The first array has the largest stride and alignment of this whole group.
    if(count>(UINT32_MAX-kArenaBlockAllocBytes-15u)/48u) PoseFailure(0x10CD420u);
    if(caller==V(0x771465u)) ObservePeak(g_group_peak,count);
}

U BlockBytes(const Block* block) {
    struct Provider { U table, index; HANDLE heap; };
    struct Owner { const Block* base; Provider* provider; } owner;
    using Resolve = Owner* (__cdecl *)(Owner*,const Block*);
    reinterpret_cast<Resolve>(V(0xFF8950u))(&owner,block);
    const SIZE_T size=HeapSize(owner.provider->heap,0,block);
    if(size==SIZE_T(-1) || size<kArenaBlockAllocBytes) PoseFailure(0xFF8950u);
    return static_cast<U>(size);
}

U AlignedOffset(const Block* block,U offset,U alignment) {
    const U address=reinterpret_cast<U>(block)+offset;
    return offset+((0u-address)&(alignment-1u));
}

// A claimed worker block's next link is not its private continuation. Only
// the master can claim the first unclaimed successor, under the arena lock.
void* AllocatePose(Arena* arena,U bytes,U exponent,bool threaded) {
    if(exponent>=32) PoseFailure(0x79AF00u);
    const U alignment=1u<<exponent;
    if(bytes>UINT32_MAX-kArenaBlockAllocBytes-(alignment-1u)) PoseFailure(0x79AF00u);
    ObservePeak(g_request_peak,bytes);
    const U reserve=bytes+alignment;
    const bool jumbo=reserve>kArenaBlockNextOffset;
    const bool shared=threaded && arena->threaded;
    Block** slot=nullptr;
    if(shared && arena->provider) {
        using SlotIndex = U (__fastcall *)(U**,void*);
        const U index=reinterpret_cast<SlotIndex>((*arena->provider)[1])(arena->provider,nullptr);
        slot=arena->slots+index;
    } else if(shared) {
        EnterCriticalSection(&arena->lock);
    }

    Block* block=slot ? *slot : arena->current;
    U offset=0;
    bool fits=false;
    if(block && block->used<kArenaBlockNextOffset) {
        if(jumbo) {
            offset=AlignedOffset(block,kArenaBlockAllocBytes,alignment);
            fits=BlockBytes(block)>=offset+bytes;
        } else {
            offset=AlignedOffset(block,block->used,alignment);
            fits=reserve<=kArenaBlockNextOffset-block->used;
        }
    }
    if(!fits) {
        if(slot) EnterCriticalSection(&arena->lock);
        Block*& link=arena->head ? arena->current->next : arena->head;
        block=link;
        // A successor becomes current with logically zero usage. Check its
        // tail before publishing anything, retaining an undersized successor.
        if(block && jumbo) {
            offset=AlignedOffset(block,kArenaBlockAllocBytes,alignment);
            if(BlockBytes(block)<offset+bytes) block=nullptr;
        }
        if(!block) {
            const U size=jumbo ? kArenaBlockAllocBytes+alignment-1u+bytes : kArenaBlockAllocBytes;
            using Allocate = Block* (__cdecl *)(U);
            block=reinterpret_cast<Allocate>(V(0x10D3140u))(size);
            if(!block) {
                if(shared) LeaveCriticalSection(&arena->lock);
                PoseFailure(0x10D3140u);
            }
            block->next=link;
            block->used=0;
            link=block;
            ++arena->blocks;
            if(jumbo) {
                offset=AlignedOffset(block,kArenaBlockAllocBytes,alignment);
                _InterlockedIncrement(&g_jumbo_allocations);
            }
        } else {
            block->used=0;
        }
        arena->current=block;
        if(slot) {
            *slot=block;
            LeaveCriticalSection(&arena->lock);
        }
        if(!jumbo) offset=AlignedOffset(block,0,alignment);
    }
    block->used=jumbo ? kArenaBlockNextOffset : block->used+reserve;
    if(shared && !slot) LeaveCriticalSection(&arena->lock);
    return reinterpret_cast<unsigned char*>(block)+offset;
}

void* __fastcall SerialPose(Arena* arena,U bytes,U exponent) {
    return AllocatePose(arena,bytes,exponent,false);
}
void* __fastcall ThreadedPose(Arena* arena,U bytes,U exponent) {
    return AllocatePose(arena,bytes,exponent,true);
}

void __cdecl ObserveEmpty(U system) {
    if (kntwr_record_arena::Armed) kntwr_record_arena::BeginLoad(system);
    if(!_InterlockedCompareExchange(&g_tracking_views,0,0)) {
        *reinterpret_cast<volatile U*>(static_cast<uintptr_t>(system+0x28200u))=0;
        return;
    }
    kntwr_native_view::StoreEmptySystem(system);
}
void __cdecl ObserveDisplay(U system,U outer,U manager) {
    if(!_InterlockedCompareExchange(&g_tracking_views,0,0)) {
        *reinterpret_cast<volatile U*>(static_cast<uintptr_t>(system+0x28200u))=outer;
        return;
    }
    g_last_native_registration_key[0]=manager;
    const U table=manager ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(manager)) : 0;
    g_last_native_registration_key[1]=table;
    g_last_native_registration_key[2]=table ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(table)+4) : 0;
    kntwr_native_view::StoreDisplay(system,outer);
}
void __cdecl ObserveOwnedDisplay(U outer,U caller) {
    if(!_InterlockedCompareExchange(&g_tracking_views,0,0) ||
       caller!=g_delta+0x469554u || !outer) return;
    const U table=*reinterpret_cast<const U*>(static_cast<uintptr_t>(outer));
    if(table!=g_delta+0x1340104u ||
       g_owner_slot.original!=g_delta+0x76F5B0u) return;
    // Authority is the healthy M1 owner dispatch, not this non-owning cell.
    const U system=*reinterpret_cast<const U*>(static_cast<uintptr_t>(outer+0x14u));
    const U model=*reinterpret_cast<const U*>(static_cast<uintptr_t>(outer+0x1Cu));
    const U context=*reinterpret_cast<const U*>(static_cast<uintptr_t>(outer+0x70u));
    // AdoptLive owns the SYSTEM alias read under the retirement lock. A dead
    // SYSTEM can already be freed while this still-owned outer is dispatching.
    if(system && model) kntwr_native_view::AdoptLive(system,model,outer,context);
    // The healthy callback uses lookupRoot, but does not establish ownership
    // of its optional +0x54 factory. Do not dereference an unproven M2 here.
}

#pragma code_seg(push, ".text$nvh")
__declspec(naked) void SerialPoseGate() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov edx,[esp+4]
        push dword ptr [esp+8]
        call SerialPose
        lock dec dword ptr [g_observer_depth]
        ret 8
    }
}
__declspec(naked) void ThreadedPoseGate() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov edx,[esp+4]
        push dword ptr [esp+8]
        call ThreadedPose
        lock dec dword ptr [g_observer_depth]
        ret 8
    }
}
__declspec(naked) void PoseCountGate() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        push ecx
        mov edx,[esp+4]
        mov ecx,[esp+8]
        call GuardPoseCount
        pop ecx
        mov eax,[esp+4]
        push ebp
        push esi
        mov esi,ecx
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume]
    }
}
// Each inline allocation uses alignment exponent 2. Stack offsets are those
// of 770450, with the original nonvolatile registers live across the call.
__declspec(naked) void Pose770CBB() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov [esp+14h],eax
        mov edx,eax
        mov ecx,esi
        push 2
        call ThreadedPose
        mov [esp+10h],eax
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+4]
    }
}
__declspec(naked) void Pose770E57() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov edx,eax
        mov ecx,esi
        push 2
        call ThreadedPose
        mov [esp+2Ch],eax
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+8]
    }
}
__declspec(naked) void Pose770FE4() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov edx,[esp+20h]
        mov ecx,esi
        push 2
        call ThreadedPose
        mov edx,eax
        mov [esp+20h],edx
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+12]
    }
}
__declspec(naked) void Pose77148E() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov [esp+44h],eax
        mov edx,eax
        mov ecx,esi
        push 2
        call ThreadedPose
        mov esi,eax
        mov [esp+2Ch],esi
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+16]
    }
}
__declspec(naked) void Pose771630() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov [esp+4Ch],ecx
        mov edx,ecx
        mov ecx,eax
        push 2
        call ThreadedPose
        mov [esp+20h],eax
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+20]
    }
}
__declspec(naked) void Pose7717E5() {
    __asm {
        lock inc dword ptr [g_observer_depth]
        mov edx,[esp+4Ch]
        mov ecx,eax
        push 2
        call ThreadedPose
        mov edx,eax
        mov [esp+10h],edx
        lock dec dword ptr [g_observer_depth]
        jmp dword ptr [g_pose_resume+24]
    }
}
__declspec(naked) void EmptySystemCall() {
    __asm {
        pushfd
        cmp dword ptr [g_tracking_views],0
        jne observed
        cmp dword ptr [g_tracking_records],0
        jne observed
        mov dword ptr [ebp+28200h],0
        popfd
        ret
    observed:
        lock inc dword ptr [g_observer_depth]
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        cld
        push ebp
        call ObserveEmpty
        add esp,4
        fxrstor [esp]
        mov esp,esi
        popad
        lock dec dword ptr [g_observer_depth]
        popfd
        ret
    }
}
__declspec(naked) void EmptyStoreHook() {
    __asm {
        pushfd
        lock inc dword ptr [g_observer_depth]
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        cld
        push ebp
        call ObserveEmpty
        add esp,4
        fxrstor [esp]
        mov esp,esi
        popad
        lock dec dword ptr [g_observer_depth]
        popfd
        jmp dword ptr [g_empty_resume]
    }
}
__declspec(naked) void DisplayStoreHook() {
    __asm {
        pushfd
        lock inc dword ptr [g_observer_depth]
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        cld
        push ebx
        push ecx
        push eax
        call ObserveDisplay
        add esp,12
        fxrstor [esp]
        mov esp,esi
        popad
        lock dec dword ptr [g_observer_depth]
        popfd
        mov ecx,ebx
        jmp dword ptr [g_display_resume]
    }
}
__declspec(naked) void OriginalSystemHook() {
    __asm {
        pushfd
        lock inc dword ptr [g_observer_depth]
        popfd
        // The runtime CPU envelope owns this claim through its finally.
        // No C++ may run before that envelope or after its native output restore.
        jmp dword ptr [g_system_original_callback]
    }
}
__declspec(naked) void OriginalSystemBody() {
    __asm {
        sub esp,38h
        push ebx
        mov ebx,ecx
        jmp dword ptr [g_system_resume]
    }
}
__declspec(naked) void OwnedDisplayHook() {
    __asm {
        pushfd
        lock inc dword ptr [g_observer_depth]
        pushad
        mov esi,esp
        sub esp,210h
        and esp,0FFFFFFF0h
        fxsave [esp]
        cld
        push dword ptr [esi+36]
        push dword ptr [esi+24]
        call ObserveOwnedDisplay
        add esp,8
        fxrstor [esp]
        mov esp,esi
        popad
        lock dec dword ptr [g_observer_depth]
        popfd
        jmp dword ptr [g_owner_native]
    }
}
__declspec(naked) void ScalarFactoryHook() {
    __asm {
        pushfd
        lock inc dword ptr [g_observer_depth]
        pushad
        mov edx,dword ptr [esp+24]
        mov dword ptr [g_last_scalar_factory_key],edx
        mov edx,dword ptr [esp+28]
        mov dword ptr [g_last_scalar_factory_key+4],edx
        mov eax,dword ptr [edx+60h]
        mov dword ptr [g_last_scalar_factory_key+8],eax
        popad
        lock dec dword ptr [g_observer_depth]
        popfd
        push dword ptr [g_scalar_factory_resume]
        jmp dword ptr [eax+0BCh]
    }
}
#pragma code_seg(pop)

struct PoseSite {
    U entry, span, resume;
    void (*gate)();
};
const PoseSite kPose[kPoseSites]={
    {0x79AF00,5,0,SerialPoseGate},
    {0x10E9DC0,8,0,ThreadedPoseGate},
    {0x10CD420,8,0x10CD428,PoseCountGate},
    {0x770CBB,8,0x770E3B,Pose770CBB},
    {0x770E57,6,0x770FD3,Pose770E57},
    {0x770FE4,6,0x771174,Pose770FE4},
    {0x77148E,8,0x771616,Pose77148E},
    {0x771630,8,0x7717D2,Pose771630},
    {0x7717E5,6,0x77198C,Pose7717E5}
};

// Relocation-free in both the stock and patched images. Include the group
// producers, all skipped branches and the first eight bytes of each join.
bool PosePinsMatch() {
    static constexpr struct { U begin,end; uint64_t hash; } pins[]={
        {0x79AF00,0x79AFF5,0xE86E481408A44934ull},
        {0x10E9DC0,0x10E9F30,0x4481BBF796B44AABull},
        {0x10CD420,0x10CD48D,0xA17878701AD47ED1ull},
        {0x770C1D,0x77117C,0xC737CA44F0B45295ull},
        {0x7713FB,0x771994,0xDA7B30528064220Aull}
    };
    __try {
        for(const auto& pin:pins) {
            uint64_t hash=0xCBF29CE484222325ull;
            const auto* code=reinterpret_cast<const unsigned char*>(V(pin.begin));
            for(U i=0;i<pin.end-pin.begin;++i) hash=(hash^code[i])*0x100000001B3ull;
            if(hash!=pin.hash) return false;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
    return true;
}

U HookEnd(U begin,U resume_address) {
    const auto* code=reinterpret_cast<const unsigned char*>(static_cast<uintptr_t>(begin));
    for(U offset=0;offset+6<=256;++offset) {
        U operand=0;
        memcpy(&operand,code+offset+2,4);
        if(resume_address && code[offset]==0xFF && code[offset+1]==0x25 && operand==resume_address) return begin+offset+6;
        if(!resume_address && offset+10<=256 && code[offset]==0xF0 && code[offset+1]==0xFF &&
           code[offset+2]==0x0D && code[offset+7]==0xC2 && code[offset+8]==8 && code[offset+9]==0) {
            memcpy(&operand,code+offset+3,4);
            if(operand==reinterpret_cast<U>(&g_observer_depth)) return begin+offset+10;
        }
    }
    return 0;
}

U ScalarFactoryEnd(U begin) {
    const auto* code=reinterpret_cast<const unsigned char*>(static_cast<uintptr_t>(begin));
    for(U offset=0;offset+12<=256;++offset) {
        U operand=0;
        memcpy(&operand,code+offset+2,4);
        // PUSH [resume]; JMP [EAX+0xBC] preserves the native CALL's return address.
        if(code[offset]==0xFF && code[offset+1]==0x35 &&
           operand==static_cast<U>(reinterpret_cast<uintptr_t>(&g_scalar_factory_resume)) &&
           code[offset+6]==0xFF && code[offset+7]==0xA0 &&
           code[offset+8]==0xBC && code[offset+9]==0x00 &&
           code[offset+10]==0x00 && code[offset+11]==0x00) return begin+offset+12;
    }
    return 0;
}

U EmptyCallEnd(U begin) {
    const auto* code=reinterpret_cast<const unsigned char*>(static_cast<uintptr_t>(begin));
    for(U offset=0;offset+10<=256;++offset) {
        U operand=0;
        memcpy(&operand,code+offset+4,4);
        // The observed return is after POPAD; LOCK DEC [depth]; POPFD; RET.
        // Include the earlier non-observing return in the same guarded span.
        if(code[offset]==0x61 && code[offset+1]==0xF0 && code[offset+2]==0xFF && code[offset+3]==0x0D &&
           operand==static_cast<U>(reinterpret_cast<uintptr_t>(&g_observer_depth)) &&
           code[offset+8]==0x9D && code[offset+9]==0xC3) return begin+offset+10;
    }
    return 0;
}
bool ObserverGuard(U& begin,U& end) {
    const U starts[]={
        static_cast<U>(reinterpret_cast<uintptr_t>(&EmptyStoreHook)),
        static_cast<U>(reinterpret_cast<uintptr_t>(&DisplayStoreHook)),
        static_cast<U>(reinterpret_cast<uintptr_t>(&EmptySystemCall)),
        static_cast<U>(reinterpret_cast<uintptr_t>(&OriginalSystemHook)),
        static_cast<U>(reinterpret_cast<uintptr_t>(&OwnedDisplayHook)),
        static_cast<U>(reinterpret_cast<uintptr_t>(&ScalarFactoryHook))};
    const U ends[]={
        HookEnd(starts[0],static_cast<U>(reinterpret_cast<uintptr_t>(&g_empty_resume))),
        HookEnd(starts[1],static_cast<U>(reinterpret_cast<uintptr_t>(&g_display_resume))),
        EmptyCallEnd(starts[2]),
        HookEnd(starts[3],static_cast<U>(reinterpret_cast<uintptr_t>(&g_system_original_callback))),
        HookEnd(starts[4],static_cast<U>(reinterpret_cast<uintptr_t>(&g_owner_native))),
        ScalarFactoryEnd(starts[5])};
    begin=starts[0];end=ends[0];
    for(U i=0;i<6;++i) {
        if(!ends[i]) return false;
        begin=(std::min)(begin,starts[i]);end=(std::max)(end,ends[i]);
    }
    for(U i=0;i<kPoseSites;++i) {
        const U start=reinterpret_cast<U>(kPose[i].gate);
        const U finish=HookEnd(start,i<2 ? 0u : reinterpret_cast<U>(&g_pose_resume[i-2]));
        if(!finish) return false;
        begin=(std::min)(begin,start);end=(std::max)(end,finish);
    }
    return true;
}

bool ReadWordSafe(U address, U& out) {
    __try {
        out = *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(address));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out = 0u;
        return false;
    }
}

bool RestoreSlotProtection(ArenaSlot& slot) {
    if (!slot.protection_dirty) return true;
    DWORD ignored = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(slot.address)), 4, slot.protection, &ignored))
        return false;
    slot.protection_dirty = false;
    return true;
}

bool SwapArenaSlot(ArenaSlot& slot, bool install) {
    U current = 0u;
    if (!ReadWordSafe(slot.address, current)) return false;
    const U expected = install ? slot.original : slot.replacement;
    const U replacement = install ? slot.replacement : slot.original;
    if (!install && current == slot.original) {
        slot.owned = false;
        return RestoreSlotProtection(slot);
    }
    if (current != expected) {
        if (!install) RestoreSlotProtection(slot);
        return false;
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    if (!VirtualQuery(reinterpret_cast<const void*>(static_cast<uintptr_t>(slot.address)), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT ||
        mbi.AllocationBase != reinterpret_cast<void*>(static_cast<uintptr_t>(g_base)) ||
        (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
        return false;
    }
    if (install && mbi.Protect != PAGE_READONLY) return false;
    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(slot.address)), 4, PAGE_READWRITE, &old_prot))
        return false;
    if (install) slot.protection = old_prot;
    slot.protection_dirty = true;
    const U prior = static_cast<U>(_InterlockedCompareExchange(
        reinterpret_cast<volatile LONG*>(static_cast<uintptr_t>(slot.address)),
        static_cast<LONG>(replacement),
        static_cast<LONG>(expected)));
    if (prior == expected) slot.owned = install;
    const bool prot_ok = RestoreSlotProtection(slot);
    return prot_ok && (prior == expected);
}

bool SwapBirthFrozen(BirthHook& hook,bool install) {
    const auto* from=install ? hook.stock : hook.patch;
    const auto* to=install ? hook.patch : hook.stock;
    if(memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(hook.address)),from,8)) return false;
    DWORD old=0;
    if(!VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(hook.address)),8,PAGE_EXECUTE_READWRITE,&old)) return false;
    if(install) hook.protection=old;
    hook.dirty=true;
    LONGLONG expected=0,replacement=0;
    memcpy(&expected,from,8); memcpy(&replacement,to,8);
    const bool changed=_InterlockedCompareExchange64(
        reinterpret_cast<volatile LONGLONG*>(static_cast<uintptr_t>(hook.address)),replacement,expected)==expected;
    if(changed) {
        hook.owned=install;
        FlushInstructionCache(GetCurrentProcess(),reinterpret_cast<void*>(static_cast<uintptr_t>(hook.address)),8);
    }
    DWORD ignored=0;
    if(VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(hook.address)),8,hook.protection,&ignored)) hook.dirty=false;
    return changed && !hook.dirty;
}
bool BirthPeersQuiet(const kntwr_entry_patch::FrozenThreads& peers) {
    // Entry-instruction safety only: a pre-hook destructor can already be in
    // a native callee (or beyond the JOIN's tail jump) with an unrelated EIP.
    // This check does not establish destruction quiescence from that stack.
    for(U index=0;index<peers.count;++index) {
        CONTEXT context{}; context.ContextFlags=CONTEXT_CONTROL;
        if(!GetThreadContext(peers.handles[index],&context)) {
            if(WaitForSingleObject(peers.handles[index],0)==WAIT_OBJECT_0) continue;
            return false;
        }
        for(const auto& hook:g_birth)
            if(context.Eip>hook.address && context.Eip<hook.address+hook.span) return false;
    }
    return true;
}

struct ThreadBasicInformation {
    LONG exit_status;
    void* teb;
    HANDLE process_id;
    HANDLE thread_id;
    ULONG_PTR affinity;
    LONG priority;
    LONG base_priority;
};
using QueryThreadInformation = LONG (NTAPI*)(HANDLE,ULONG,void*,ULONG,ULONG*);
struct NativeSystemRanges {
    U body_begin, body_end;
    U join_begin, join_end;
    bool join_active;
};
struct NativeStackScan {
    U words[256];
};

bool ExecutableRange(U image_base,U preferred_begin,U preferred_end,U& begin,U& end) {
    if(preferred_begin<kPreferredBase || preferred_end<=preferred_begin) return false;
    const uint64_t rebased_begin=static_cast<uint64_t>(image_base)+preferred_begin-kPreferredBase;
    const uint64_t rebased_end=static_cast<uint64_t>(image_base)+preferred_end-kPreferredBase;
    if(rebased_end>UINT32_MAX || rebased_begin>=rebased_end) return false;
    begin=static_cast<U>(rebased_begin);end=static_cast<U>(rebased_end);
    uintptr_t cursor=begin;
    while(cursor<end) {
        MEMORY_BASIC_INFORMATION region{};
        if(!VirtualQuery(reinterpret_cast<const void*>(cursor),&region,sizeof(region)) ||
           region.State!=MEM_COMMIT ||
           region.AllocationBase!=reinterpret_cast<void*>(static_cast<uintptr_t>(image_base)) ||
           (region.Type!=MEM_IMAGE && region.Type!=MEM_PRIVATE) ||
           (region.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
        const DWORD access=region.Protect&0xFFu;
        if(access!=PAGE_EXECUTE && access!=PAGE_EXECUTE_READ &&
           access!=PAGE_EXECUTE_READWRITE && access!=PAGE_EXECUTE_WRITECOPY) return false;
        const uintptr_t region_begin=reinterpret_cast<uintptr_t>(region.BaseAddress);
        if(region.RegionSize>UINTPTR_MAX-region_begin) return false;
        const uintptr_t next=region_begin+region.RegionSize;
        if(cursor<region_begin || next<=cursor) return false;
        cursor=(std::min)(next,static_cast<uintptr_t>(end));
    }
    return cursor==end;
}

bool NativeSystemRangesValid(U image_base,bool native_join,NativeSystemRanges& ranges) {
    if(!ExecutableRange(image_base,KNTWR_ROOT_BODY_VA,kSystemBodyEndVa,
                        ranges.body_begin,ranges.body_end)) return false;
    ranges.join_active=native_join;
    if(!native_join) {
        ranges.join_begin=ranges.join_end=0;
        return true;
    }
    const uint64_t join_end=static_cast<uint64_t>(KNTWR_ROOT_JOIN_VA)+sizeof(kntwr_root_join);
    return join_end<=UINT32_MAX &&
        ExecutableRange(image_base,KNTWR_ROOT_JOIN_VA,static_cast<U>(join_end),
                        ranges.join_begin,ranges.join_end);
}

bool NativeSystemAddress(const NativeSystemRanges& ranges,U address) {
    return (address>=ranges.body_begin && address<ranges.body_end) ||
        (ranges.join_active && address>=ranges.join_begin && address<ranges.join_end);
}

bool StackSystemQuiet(HANDLE thread,const CONTEXT& context,QueryThreadInformation query,
                      const NativeSystemRanges& ranges,NativeStackScan& scan) {
    if(!query || NativeSystemAddress(ranges,context.Eip) || (context.Esp&3u)) return false;
    ThreadBasicInformation basic{};
    if(query(thread,0,&basic,sizeof(basic),nullptr)<0 || !basic.teb) return false;
    NT_TIB tib{};
    SIZE_T copied=0;
    if(!ReadProcessMemory(GetCurrentProcess(),basic.teb,&tib,sizeof(tib),&copied) ||
       copied!=sizeof(tib)) return false;
    const uintptr_t low=reinterpret_cast<uintptr_t>(tib.StackLimit);
    const uintptr_t top=reinterpret_cast<uintptr_t>(tib.StackBase);
    const uintptr_t esp=context.Esp;
    if(!low || !top || low>esp || esp>=top || top-esp>kMaxSystemStackScanBytes ||
       ((top-esp)&3u)) return false;
    MEMORY_BASIC_INFORMATION top_region{};
    if(!VirtualQuery(reinterpret_cast<const void*>(top-1),&top_region,sizeof(top_region)) ||
       !top_region.AllocationBase || top_region.Type!=MEM_PRIVATE) return false;
    const void* const allocation=top_region.AllocationBase;
    uintptr_t cursor=esp;
    while(cursor<top) {
        MEMORY_BASIC_INFORMATION region{};
        if(!VirtualQuery(reinterpret_cast<const void*>(cursor),&region,sizeof(region)) ||
           region.State!=MEM_COMMIT || region.Type!=MEM_PRIVATE ||
           region.AllocationBase!=allocation || (region.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
        const uintptr_t region_begin=reinterpret_cast<uintptr_t>(region.BaseAddress);
        if(region.RegionSize>UINTPTR_MAX-region_begin) return false;
        const uintptr_t next=region_begin+region.RegionSize;
        if(cursor<region_begin || next<=cursor || next>top) return false;
        cursor=next;
    }
    cursor=esp;
    while(cursor<top) {
        const SIZE_T bytes=(std::min)(sizeof(scan.words),static_cast<size_t>(top-cursor));
        copied=0;
        if(!ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<const void*>(cursor),
                              scan.words,bytes,&copied) || copied!=bytes) return false;
        for(SIZE_T index=0;index<bytes/sizeof(U);++index)
            if(NativeSystemAddress(ranges,scan.words[index])) return false;
        cursor+=bytes;
    }
    return true;
}

bool NativeSystemPeersQuiet(const kntwr_entry_patch::FrozenThreads& peers,
                            QueryThreadInformation query,const NativeSystemRanges& ranges,
                            NativeStackScan& scan) {
    for(U index=0;index<peers.count;++index) {
        CONTEXT context{};context.ContextFlags=CONTEXT_CONTROL;
        if(!GetThreadContext(peers.handles[index],&context) ||
           !StackSystemQuiet(peers.handles[index],context,query,ranges,scan)) {
            if(WaitForSingleObject(peers.handles[index],0)==WAIT_OBJECT_0) continue;
            return false;
        }
    }
    return true;
}

U GetGlobalScene() {
    if (g_last_scene) {
        U vtbl = 0u;
        if (ReadWordSafe(g_last_scene, vtbl) && vtbl == V(0x0140ABD4u)) return g_last_scene;
    }
    return 0u;
}

U ValidateLiveCtx() {
    if (!g_root) return 0u;
    U rr = 0u;
    if (!ReadWordSafe(g_root + 0x28200u, rr) || !rr) return 0u;
    U ctx = 0u;
    if (!ReadWordSafe(rr + 0x70u, ctx) || !ctx) return 0u;
    U vtbl = 0u;
    if (!ReadWordSafe(ctx, vtbl) || vtbl != V(0x01340AA8u)) return 0u;
    return ctx;
}

U CountQuadtreeBlocks() {
    if (!g_root) return 0u;
    U rr = 0u;
    if (ReadWordSafe(g_root + 0x28200u, rr) && rr) {
        U c1 = 0u;
        if (ReadWordSafe(rr + 0x28u, c1)) return c1;
    }
    return 0u;
}

U ReadVisualWorklistCount() {
    if (!g_root) return 0u;
    U rr = 0u;
    if (!ReadWordSafe(g_root + 0x28200u, rr) || !rr) return 0u;
    U vis = 0u;
    if (!ReadWordSafe(rr + 0x6Cu, vis) || !vis) return 0u;
    U cnt = 0u;
    if (ReadWordSafe(vis + 0xF8u, cnt)) return cnt;
    return 0u;
}

U CountUsedBlocks(U arena) {
    if (!arena) return 0u;
    const U head = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena));
    const U cur  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 4u));
    const U cnt  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 8u));
    if (!head || !cur || !cnt) return 0u;
    if (cur == head && *reinterpret_cast<const U*>(static_cast<uintptr_t>(head + kArenaBlockUsedOffset)) == 0u)
        return 0u;
    U b = head;
    U used = 1u;
    const U limit = cnt + 4u;
    while (b && b != cur && used < limit) {
        b = *reinterpret_cast<const U*>(static_cast<uintptr_t>(b + kArenaBlockNextOffset));
        ++used;
    }
    return (b == cur) ? used : cnt;
}

U CountBatchedPosedMen(U ctx) {
    if (!ctx) return 0u;
    U total = 0u;
    for (U off = 0x1E8u; off <= 0x1ECu; off += 4u) {
        const U mgr = *reinterpret_cast<const U*>(static_cast<uintptr_t>(ctx + off));
        if (!mgr) continue;
        const U group_count = *reinterpret_cast<const U*>(static_cast<uintptr_t>(mgr + 0x18u));
        const U groups_ptr  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(mgr + 0x1Cu));
        if (!groups_ptr || group_count > 16384u) continue;
        for (U i = 0u; i < group_count; ++i) {
            const U grp = *reinterpret_cast<const U*>(static_cast<uintptr_t>(groups_ptr + i * 4u));
            if (grp) total += *reinterpret_cast<const U*>(static_cast<uintptr_t>(grp + 8u));
        }
    }
    return total;
}

U TrimArenaTail(U arena, U keep_blocks) {
    if (!arena || keep_blocks == 0u) return 0u;
    // Never touch an arena while a worker slot provider is attached.
    if (*reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 0x20u)) != 0u) return 0u;
    const U head = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena));
    const U cur  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 4u));
    const U cnt  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 8u));
    if (!head || cnt <= keep_blocks) return 0u;

    U b = head;
    bool cur_in_kept = (cur == 0u || cur == head);
    for (U i = 1u; i < keep_blocks && b != 0u; ++i) {
        b = *reinterpret_cast<const U*>(static_cast<uintptr_t>(b + kArenaBlockNextOffset));
        if (b == cur) cur_in_kept = true;
    }
    if (!b || !cur_in_kept) return 0u;

    U tail = *reinterpret_cast<const U*>(static_cast<uintptr_t>(b + kArenaBlockNextOffset));
    if (!tail) return 0u;
    *reinterpret_cast<U*>(static_cast<uintptr_t>(b + kArenaBlockNextOffset)) = 0u;

    const EngineFree fn_free = reinterpret_cast<EngineFree>(static_cast<uintptr_t>(V(kEngineFreeVa)));
    U freed = 0u;
    const U max_steps = (cnt - keep_blocks) + 4u;
    while (tail && freed < max_steps) {
        const U next = *reinterpret_cast<const U*>(static_cast<uintptr_t>(tail + kArenaBlockNextOffset));
        g_words[kWTrimBytesFreed]+=BlockBytes(reinterpret_cast<const Block*>(tail));
        fn_free(reinterpret_cast<void*>(static_cast<uintptr_t>(tail)));
        ++freed;
        tail = next;
    }
    *reinterpret_cast<U*>(static_cast<uintptr_t>(arena + 8u)) = (cnt > freed) ? (cnt - freed) : keep_blocks;
    return freed;
}

void CheckTrimArena(U arena, U slot_idx, U used_blocks, U window_evals, U system, U context) {
    if (!(g_flags & KNTWR_ARENA_RELEASE) || !arena || slot_idx >= 4u) return;
    const U cnt = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 8u));
    if (used_blocks + kTrimMarginBlocks < cnt) {
        if (used_blocks > g_trim_hw[slot_idx]) g_trim_hw[slot_idx] = used_blocks;
        if (++g_trim_under[slot_idx] >= window_evals) {
            U keep = g_trim_hw[slot_idx] + kTrimMarginBlocks;
            if (keep < 1u) keep = 1u;
            if (keep < used_blocks) keep = used_blocks;
            kntwr_native_view::Mutation trim;
            (void)trim.Begin(system,context,false);
            const U freed = TrimArenaTail(arena, keep);
            if (freed) {
                ++g_words[kWTrimEvents];
                g_words[kWTrimBlocksFreed] += freed;
            }
            g_trim_under[slot_idx] = 0u;
            g_trim_hw[slot_idx] = used_blocks;
        }
    } else {
        g_trim_under[slot_idx] = 0u;
        g_trim_hw[slot_idx] = 0u;
    }
}

U FreeAllArenaBlocks(U arena) {
    if (!arena) return 0u;
    if (*reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 0x20u)) != 0u) return 0u;
    const U head = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena));
    const U cnt  = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena + 8u));
    *reinterpret_cast<U*>(static_cast<uintptr_t>(arena))      = 0u;
    *reinterpret_cast<U*>(static_cast<uintptr_t>(arena + 4u)) = 0u;
    *reinterpret_cast<U*>(static_cast<uintptr_t>(arena + 8u)) = 0u;
    if (!head) return 0u;

    const EngineFree fn_free = reinterpret_cast<EngineFree>(static_cast<uintptr_t>(V(kEngineFreeVa)));
    U freed = 0u;
    U cur = head;
    const U max_steps = cnt ? (cnt + 4u) : 512u;
    while (cur && freed < max_steps) {
        const U next = *reinterpret_cast<const U*>(static_cast<uintptr_t>(cur + kArenaBlockNextOffset));
        g_words[kWTeardownBytesFreed]+=BlockBytes(reinterpret_cast<const Block*>(cur));
        fn_free(reinterpret_cast<void*>(static_cast<uintptr_t>(cur)));
        ++freed;
        cur = next;
    }
    return freed;
}

void ExecuteTeardown(U scene, U ctx) {
    if (!(g_flags & KNTWR_ARENA_RELEASE)) {
        _InterlockedExchange(&g_teardown_done, 1);
        return;
    }
    if (_InterlockedCompareExchange(&g_teardown_done, 1, 0) != 0) return;
    // Close borrowed native views before the managed pools, not only before
    // the native destructor that runs after these releases.
    const U system=ctx ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(ctx+4u)) : g_root;
    kntwr_native_view::Mutation contextRetirement, sceneMutation;
    if(ctx) (void)contextRetirement.Begin(system,ctx,true);
    if(scene) (void)sceneMutation.Begin(system,0,false);

    U scene_freed = 0u, pose_freed = 0u, scratch_freed = 0u;
    if (scene) {
        scene_freed = FreeAllArenaBlocks(scene + 0x2D8u);
        g_words[kWSceneBlocksCur] = 0u;
    }
    if (ctx) {
        pose_freed += FreeAllArenaBlocks(ctx + 0x80u);
        pose_freed += FreeAllArenaBlocks(ctx + 0xCCu);
        scratch_freed += FreeAllArenaBlocks(ctx + 0x118u);
        // Advance [ctx + 0xC] (visual frame counter) by +2 and clear [ctx + 0x16C] so that if any
        // extra frame runs before process close, 0x7725D0 sees [esi + 0] != [ctx + 0xC] - 1 on every
        // soldier and zeroes [esi + 0x18] and [esi + 0x14] at 0x772620 before any dereference.
        *reinterpret_cast<U*>(static_cast<uintptr_t>(ctx + 0x0Cu)) += 2u;
        *reinterpret_cast<unsigned char*>(static_cast<uintptr_t>(ctx + 0x16Cu)) = 0u;
        g_words[kWPose0BlocksCur] = 0u;
        g_words[kWPose1BlocksCur] = 0u;
        g_words[kWScratchBlocksCur] = 0u;
    }
    const U total_freed = scene_freed + pose_freed + scratch_freed;
    ++g_words[kWTeardownReleases];
    g_words[kWTeardownSceneBlocks]   += scene_freed;
    g_words[kWTeardownPoseBlocks]    += pose_freed;
    g_words[kWTeardownScratchBlocks] += scratch_freed;
    g_words[kWTeardownBlocksFreed]   += total_freed;
}

void RunHeapOptimize(bool is_watermark) {
    if (!(g_flags & KNTWR_HEAP_OPTIMIZE)) return;
    if (_InterlockedCompareExchange(&g_heap_opt_lock, 1, 0) != 0) return;

    struct HeapOptimizeInfo {
        DWORD version;
        DWORD flags;
    };

    MEMORYSTATUSEX mem_before = {};
    mem_before.dwLength = sizeof(mem_before);
    const BOOL have_before = GlobalMemoryStatusEx(&mem_before);

    LARGE_INTEGER t0 = {}, t1 = {};
    QueryPerformanceCounter(&t0);

    U heaps_ok = 0u;
    const HEAP_INFORMATION_CLASS opt_class = static_cast<HEAP_INFORMATION_CLASS>(3); // HeapOptimizeResources
    HeapOptimizeInfo info = { 1u, 0u };

    const HANDLE proc_heap = GetProcessHeap();
    if (proc_heap && HeapSetInformation(proc_heap, opt_class, &info, sizeof(info)))
        ++heaps_ok;

    if (g_base) {
        for (U i = 0u; i < 3u; ++i) {
            const U prov = V(kProviderBaseVas[i]);
            U vtbl = 0u, h_val = 0u;
            if (ReadWordSafe(prov, vtbl) && vtbl == V(kProviderVtableVa) &&
                ReadWordSafe(prov + 8u, h_val) && h_val != 0u) {
                const HANDLE h = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(h_val));
                if (h != proc_heap) {
                    HeapOptimizeInfo pinfo = { 1u, 0u };
                    if (HeapSetInformation(h, opt_class, &pinfo, sizeof(pinfo)))
                        ++heaps_ok;
                }
            }
        }
    }

    QueryPerformanceCounter(&t1);
    MEMORYSTATUSEX mem_after = {};
    mem_after.dwLength = sizeof(mem_after);
    const BOOL have_after = GlobalMemoryStatusEx(&mem_after);

    const U us = (g_qpc_freq > 0 && t1.QuadPart > t0.QuadPart)
        ? static_cast<U>(((t1.QuadPart - t0.QuadPart) * 1000000ll) / g_qpc_freq)
        : 0u;

    ++g_words[kWHeapOptCalls];
    if (is_watermark) ++g_words[kWHeapOptWatermarkCalls];
    g_words[kWHeapOptHeapsOk] += heaps_ok;
    g_words[kWHeapOptTotalUs] += us;

    if (have_before && have_after) {
        g_words[kWHeapOptAvailBeforeMb] = static_cast<U>(mem_before.ullAvailVirtual >> 20);
        g_words[kWHeapOptAvailAfterMb]  = static_cast<U>(mem_after.ullAvailVirtual >> 20);
        if (mem_after.ullAvailVirtual > mem_before.ullAvailVirtual) {
            const U delta_kb = static_cast<U>((mem_after.ullAvailVirtual - mem_before.ullAvailVirtual) >> 10);
            g_words[kWHeapOptReclaimedKb] += delta_kb;
        }
    }

    _InterlockedExchange(&g_heap_opt_lock, 0);
}

void __fastcall CtxPassGate(void* ctx_ptr, void* edx, U arg) {
    // The diagnostic-only owner must not resolve scenes or run any arena policy.
    const U ctx = g_flags ? static_cast<U>(reinterpret_cast<uintptr_t>(ctx_ptr)) : 0;
    const U owner=ctx ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(ctx+4u)) : 0;
    if (ctx) {
        g_last_ctx = ctx;
        if (owner) {
            const ResolveSceneFn resolve_scene = reinterpret_cast<ResolveSceneFn>(static_cast<uintptr_t>(V(kResolveSceneVa)));
            const U sc = resolve_scene(owner);
            if (sc) g_last_scene = sc;
        }
    }

    const CtxPassFn orig = reinterpret_cast<CtxPassFn>(static_cast<uintptr_t>(V(kCtxPassOrigVa)));
    if (kntwr_frame_phases::Active())
        kntwr_frame_phases::InvokeOwner(ctx_ptr, edx, arg, kntwr_frame_phases::EntityDisplay, orig);
    else orig(ctx_ptr, edx, arg);

    if (_InterlockedCompareExchange(&g_teardown_req, 0, 0) != 0) {
        ExecuteTeardown(GetGlobalScene(), ctx ? ctx : ValidateLiveCtx());
        _InterlockedExchange(&g_teardown_req, 0);
        return;
    }

    if (!ctx || _InterlockedCompareExchange(&g_active, 0, 0) == 0) return;

    const U posed_men = CountBatchedPosedMen(ctx);
    const U vis_men = ReadVisualWorklistCount();
    ++g_words[kWFramesObserved];
    if (posed_men > 0u || g_words[kWPosedMenLast] == 0u) g_words[kWPosedMenLast] = posed_men;
    if (posed_men > g_words[kWPosedMenPeak]) g_words[kWPosedMenPeak] = posed_men;
    if (vis_men > 0u || g_words[kWWorklistMenLast] == 0u) g_words[kWWorklistMenLast] = vis_men;

    // At exit of 0x770450, [ctx + 0x168] holds the ping-pong index (0 or 1) that was just used in this frame.
    const U slot_used = *reinterpret_cast<const U*>(static_cast<uintptr_t>(ctx + 0x168u)) & 1u;
    const U arena_p0  = ctx + 0x80u;
    const U arena_p1  = ctx + 0xCCu;
    const U arena_used = ctx + 0x80u + slot_used * 0x4Cu;
    const U pose_used = CountUsedBlocks(arena_used);

    CheckTrimArena(arena_used, 1u + slot_used, pose_used, kTrimWindowPingPongEvals,owner,ctx);

    const U cnt0 = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena_p0 + 8u));
    const U cnt1 = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena_p1 + 8u));
    g_words[kWPose0BlocksCur] = cnt0;
    g_words[kWPose1BlocksCur] = cnt1;
    g_words[kWPoseBlocksUsed] = pose_used;
    if (cnt0 + cnt1 > g_words[kWPoseBlocksPeak]) g_words[kWPoseBlocksPeak] = cnt0 + cnt1;

    const U arena_scr = ctx + 0x118u;
    const U scr_used  = CountUsedBlocks(arena_scr);
    CheckTrimArena(arena_scr, 3u, scr_used, kTrimWindowFrames,owner,ctx);

    const U cnt_scr = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena_scr + 8u));
    g_words[kWScratchBlocksCur]  = cnt_scr;
    g_words[kWScratchBlocksUsed] = scr_used;
    if (cnt_scr > g_words[kWScratchBlocksPeak]) g_words[kWScratchBlocksPeak] = cnt_scr;

    const U sc = GetGlobalScene();
    if (sc) {
        const U arena_sc = sc + 0x2D8u;
        const U cnt_sc = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena_sc + 8u));
        g_words[kWSceneBlocksCur] = cnt_sc;
        if (cnt_sc > g_words[kWSceneBlocksPeak]) g_words[kWSceneBlocksPeak] = cnt_sc;
    }

    g_words[kWQuadtreeBlocksCur] = CountQuadtreeBlocks();
}

U __fastcall SceneResetGate(void* scene_ptr, void* edx) {
    (void)edx;
    const U scene = static_cast<U>(reinterpret_cast<uintptr_t>(scene_ptr));
    if (scene) g_last_scene = scene;
    const U arena_scene = scene ? (scene + 0x2D8u) : 0u;

    if (_InterlockedCompareExchange(&g_teardown_req, 0, 0) != 0) {
        ExecuteTeardown(scene, ValidateLiveCtx());
        _InterlockedExchange(&g_teardown_req, 0);
        return arena_scene;
    }

    if (arena_scene && _InterlockedCompareExchange(&g_active, 0, 0) != 0) {
        const U sc_used = CountUsedBlocks(arena_scene);
        CheckTrimArena(arena_scene, 0u, sc_used, kTrimWindowFrames,g_root,0);
        const U cnt_sc = *reinterpret_cast<const U*>(static_cast<uintptr_t>(arena_scene + 8u));
        g_words[kWSceneBlocksCur]  = cnt_sc;
        g_words[kWSceneBlocksUsed] = sc_used;
        if (cnt_sc > g_words[kWSceneBlocksPeak]) g_words[kWSceneBlocksPeak] = cnt_sc;
    }

    return arena_scene;
}

void* __fastcall RenderRootDtorGate(void* render_root, void* edx, U flags) {
    const U rr = static_cast<U>(reinterpret_cast<uintptr_t>(render_root));
    const U ctx = rr ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(rr + 0x70u)) : 0u;
    const U system=rr ? *reinterpret_cast<const U*>(static_cast<uintptr_t>(rr+0x14u)) : 0;
    kntwr_native_view::Mutation retirement;
    (void)retirement.Begin(system,ctx,true);
    ExecuteTeardown(GetGlobalScene(), ctx);

    const RenderRootDtorFn orig = reinterpret_cast<RenderRootDtorFn>(static_cast<uintptr_t>(V(kRenderRootDtorOrigVa)));
    void* const ret = orig(render_root, edx, flags);

    if ((g_flags & KNTWR_HEAP_OPTIMIZE) && _InterlockedCompareExchange(&g_heap_opt_teardown_done, 1, 0) == 0) {
        RunHeapOptimize(false);
    }
    return ret;
}

} // namespace

uint32_t EmptySystemCallAddress() {
    return static_cast<U>(reinterpret_cast<uintptr_t>(&EmptySystemCall));
}
uint32_t OriginalSystemBodyCallAddress() {
    return g_original_system_call;
}
void EndOriginalSystemObservation() {
    _InterlockedDecrement(&g_observer_depth);
}

bool ObserversInstalled() {
    return _InterlockedCompareExchange(&g_observing,0,0)!=0;
}

bool StartObservers(uint32_t image_base,kntwr_native_view::Failure on_failure,
                    SystemDestroyCall original_system,bool observe_views) {
    if(ObserversInstalled())
        return g_base==image_base && g_system_original_callback==original_system &&
            (_InterlockedCompareExchange(&g_tracking_views,0,0)!=0)==observe_views;
    if(!original_system || !on_failure) return false;
    g_tracking_records=kntwr_record_arena::Armed ? 1 : 0;
    g_base=image_base; g_delta=image_base-kPreferredBase;
    g_system_original_callback=original_system;
    g_pose_failure=on_failure;
    g_group_peak=0;
    g_request_peak=0;
    g_jumbo_allocations=0;
    if(!PosePinsMatch()) return false;
    if(observe_views && !kntwr_native_view::Start(on_failure)) return false;
    const unsigned char empty[10]={0xC7,0x85,0x00,0x82,0x02,0x00,0x00,0x00,0x00,0x00};
    const unsigned char display[8]={0x89,0x88,0x00,0x82,0x02,0x00,0x8B,0xCB};
    for(auto& hook:g_birth) hook={};
    if(kntwr_record_arena::Armed) {
        g_birth[0].address=V(0x593DBCu);g_birth[0].span=10;
    }
    if(observe_views) {
        g_birth[0].address=V(0x593DBCu);g_birth[0].span=10;
        g_birth[1].address=V(0x549199u);g_birth[1].span=8;
        g_birth[3].address=V(0x716321u);g_birth[3].span=6;
        const unsigned char scalar[8]={0xFF,0x90,0xBC,0x00,0x00,0x00,0x8B,0x4B};
        memcpy(g_birth[3].stock,scalar,sizeof(scalar));
    }
    g_birth[2].address=V(KNTWR_ROOT_ENTRY_VA);g_birth[2].span=6;
    memcpy(g_birth[0].stock,empty,sizeof(empty));memcpy(g_birth[1].stock,display,sizeof(display));
    memcpy(g_birth[2].stock,reinterpret_cast<const void*>(static_cast<uintptr_t>(g_birth[2].address)),8);
    const bool native_join=memcmp(g_birth[2].stock,kntwr_root_installed_entry,6)==0;
    if((!native_join && memcmp(g_birth[2].stock,kntwr_root_original_entry,6)) ||
       (native_join && memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(V(KNTWR_ROOT_JOIN_VA))),
                              kntwr_root_join,sizeof(kntwr_root_join)))) {
        (void)kntwr_native_view::Stop();return false;
    }
    g_system_resume=V(KNTWR_ROOT_BODY_VA);
    g_original_system_call=native_join ? V(KNTWR_ROOT_JOIN_VA) :
        static_cast<U>(reinterpret_cast<uintptr_t>(&OriginalSystemBody));
    const HMODULE ntdll=GetModuleHandleW(L"ntdll.dll");
    const auto query_thread=ntdll ? reinterpret_cast<QueryThreadInformation>(
        GetProcAddress(ntdll,"NtQueryInformationThread")) : nullptr;
    NativeSystemRanges system_ranges{};
    NativeStackScan stack_scan{};
    if(!NativeSystemRangesValid(image_base,native_join,system_ranges)) {
        (void)kntwr_native_view::Stop();return false;
    }
    g_empty_resume=V(0x593DC6u);g_display_resume=V(0x5491A1u);
    g_scalar_factory_resume=V(0x716327u);
    const U targets[4]={static_cast<U>(reinterpret_cast<uintptr_t>(&EmptyStoreHook)),
                        static_cast<U>(reinterpret_cast<uintptr_t>(&DisplayStoreHook)),
                        static_cast<U>(reinterpret_cast<uintptr_t>(&OriginalSystemHook)),
                        static_cast<U>(reinterpret_cast<uintptr_t>(&ScalarFactoryHook))};
    for(U i=0;i<kPoseSites;++i) {
        auto& hook=g_birth[kObserverSites+i];
        hook.address=V(kPose[i].entry);
        hook.span=kPose[i].span;
        memcpy(hook.stock,reinterpret_cast<const void*>(hook.address),8);
        if(i>=2) g_pose_resume[i-2]=V(kPose[i].resume);
    }
    for(U i=0;i<kHookCount;++i) {
        if(!g_birth[i].address) continue;
        memcpy(g_birth[i].patch,g_birth[i].stock,8);
        g_birth[i].patch[0]=0xE9;
        const U target=i<kObserverSites ? targets[i] : reinterpret_cast<U>(kPose[i-kObserverSites].gate);
        const U relative=target-g_birth[i].address-5;
        memcpy(g_birth[i].patch+1,&relative,4);
        if(g_birth[i].span==6) g_birth[i].patch[5]=0x90;
    }
    const U destructorTarget=static_cast<U>(reinterpret_cast<uintptr_t>(&RenderRootDtorGate));
    const bool destructorWasOwned=g_slots[2].owned;
    if(observe_views) {
    if(g_slots[2].owned || g_slots[2].protection_dirty) {
        if(g_slots[2].address!=V(kRenderRootDtorSlotVa) ||
           g_slots[2].original!=V(kRenderRootDtorOrigVa) || g_slots[2].replacement!=destructorTarget) {
            (void)kntwr_native_view::Stop(); return false;
        }
    } else g_slots[2]={V(kRenderRootDtorSlotVa),V(kRenderRootDtorOrigVa),destructorTarget,0,false,false};
    const U ownerTarget=static_cast<U>(reinterpret_cast<uintptr_t>(&OwnedDisplayHook));
    g_owner_native=V(0x76F5B0u);
    if(g_owner_slot.owned || g_owner_slot.protection_dirty) {
        if(g_owner_slot.address!=V(0x1340114u) || g_owner_slot.original!=g_owner_native ||
           g_owner_slot.replacement!=ownerTarget) { (void)kntwr_native_view::Stop();return false; }
    } else g_owner_slot={V(0x1340114u),g_owner_native,ownerTarget,0,false,false};
    }
    U guardBegin=0,guardEnd=0;
    if(!ObserverGuard(guardBegin,guardEnd)) { (void)kntwr_native_view::Stop();return false; }
    const kntwr_entry_patch::Guard guard(guardBegin,guardEnd,&g_observer_depth);
    const ULONGLONG deadline=GetTickCount64()+15000;
    for(;;) {
        bool finished=false,installed=false,retained=false;
        {
            kntwr_entry_patch::FrozenThreads peers;
            if(peers.Freeze(g_birth[2].address,g_birth[2].span,guard) && BirthPeersQuiet(peers) &&
               NativeSystemPeersQuiet(peers,query_thread,system_ranges,stack_scan)) {
                finished=true;
                bool matching=PosePinsMatch();
                for(const auto& hook:g_birth) if(hook.address)
                    matching=matching && !memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(hook.address)),hook.stock,8);
                if(observe_views)
                    matching=matching && !memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(g_birth[0].address)),
                                                  g_birth[0].stock,g_birth[0].span);
                if(native_join)
                    matching=matching && !memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(V(KNTWR_ROOT_JOIN_VA))),
                                                   kntwr_root_join,sizeof(kntwr_root_join));
                if(matching) {
                    U currentDestructor=0;
                    installed=true;
                    if(observe_views) {
                        installed=destructorWasOwned ?
                            (ReadWordSafe(g_slots[2].address,currentDestructor) && currentDestructor==g_slots[2].replacement) :
                            SwapArenaSlot(g_slots[2],true);
                        if(installed) installed=SwapArenaSlot(g_owner_slot,true);
                    }
                    for(U i=0;i<kHookCount && installed;++i)
                        if(g_birth[i].address) installed=SwapBirthFrozen(g_birth[i],true);
                    if(!installed) {
                        for(U i=kHookCount;i;--i) if(g_birth[i-1].owned) (void)SwapBirthFrozen(g_birth[i-1],false);
                        if(g_owner_slot.owned) (void)SwapArenaSlot(g_owner_slot,false);
                        if(g_slots[2].owned && !destructorWasOwned) (void)SwapArenaSlot(g_slots[2],false);
                    }
                    retained=!destructorWasOwned && (g_slots[2].owned || g_slots[2].protection_dirty);
                    retained=retained || g_owner_slot.owned || g_owner_slot.protection_dirty;
                    for(const auto& hook:g_birth) retained=retained || hook.owned || hook.dirty;
                    _InterlockedExchange(&g_observing,retained ? 1 : 0);
                    _InterlockedExchange(&g_tracking_views,observe_views && installed ? 1 : 0);
                }
            }
        }
        // Metadata allocation/free is never performed while peers are frozen.
        if(finished) {
            if(!installed) (void)kntwr_native_view::Stop();
            return installed;
        }
        if(GetTickCount64()>=deadline) { (void)kntwr_native_view::Stop(); return false; }
        Sleep(1);
    }
}

bool StopObservers() {
    if(!ObserversInstalled()) return !kntwr_native_view::Active() || kntwr_native_view::Stop();
    // Ordinary pass/reset slots must already be detached. Their shared
    // destructor slot intentionally remains owned by this session observer.
    for(U i=0;i<2;++i) if(g_slots[i].owned || g_slots[i].protection_dirty) return false;
    U guardBegin=0,guardEnd=0;
    if(!ObserverGuard(guardBegin,guardEnd)) return false;
    const kntwr_entry_patch::Guard guard(guardBegin,guardEnd,&g_observer_depth);
    const ULONGLONG deadline=GetTickCount64()+15000;
    // First close source admission, then drain callbacks that observed the old
    // value. Disabled birth thunks replay only the native store; in particular
    // they do not read a manager, model or context during metadata reclamation.
    // The destruction guards stay installed through the entire drain/Stop.
    _InterlockedExchange(&g_tracking_views,0);
    for(;;) {
        bool drained=false;
        {
            kntwr_entry_patch::FrozenThreads peers;
            drained=peers.Freeze(g_birth[2].address,g_birth[2].span,guard) && BirthPeersQuiet(peers);
        }
        // Registry locks and heap reclamation must run with peers resumed.
        // A newly-entered destructor can make Stop refuse; retry without
        // reopening source admission or removing its destruction guard.
        if(drained && kntwr_native_view::Stop()) break;
        if(GetTickCount64()>=deadline) return false;
        Sleep(1);
    }
    for(;;) {
        bool restored_this_pass=false;
        {
            kntwr_entry_patch::FrozenThreads peers;
            if(peers.Freeze(g_birth[2].address,g_birth[2].span,guard) && BirthPeersQuiet(peers)) {
                for(const auto& hook:g_birth) if(hook.address) {
                    const auto* expected=hook.owned ? hook.patch : hook.stock;
                    if(memcmp(reinterpret_cast<const void*>(static_cast<uintptr_t>(hook.address)),expected,8)) return false;
                }
                U slot=0;
                if((g_slots[2].owned || g_slots[2].protection_dirty) &&
                   (!ReadWordSafe(g_slots[2].address,slot) || slot!=
                    (g_slots[2].owned ? g_slots[2].replacement : g_slots[2].original))) return false;
                if((g_owner_slot.owned || g_owner_slot.protection_dirty) &&
                   (!ReadWordSafe(g_owner_slot.address,slot) || slot!=
                    (g_owner_slot.owned ? g_owner_slot.replacement : g_owner_slot.original))) return false;
                bool restored=true;
                for(U i=kHookCount;i;--i) if(g_birth[i-1].owned && !SwapBirthFrozen(g_birth[i-1],false)) restored=false;
                if((g_owner_slot.owned || g_owner_slot.protection_dirty) && !SwapArenaSlot(g_owner_slot,false)) restored=false;
                if((g_slots[2].owned || g_slots[2].protection_dirty) && !SwapArenaSlot(g_slots[2],false)) restored=false;
                for(auto& hook:g_birth) {
                    if(hook.dirty) {
                        DWORD ignored=0;
                        if(VirtualProtect(reinterpret_cast<void*>(static_cast<uintptr_t>(hook.address)),8,hook.protection,&ignored)) hook.dirty=false;
                        else restored=false;
                    }
                }
                if(!restored) return false;
                _InterlockedExchange(&g_observing,0);
                _InterlockedExchange(&g_tracking_views,0);
                restored_this_pass=true;
            }
        }
        if(restored_this_pass) return true;
        if(GetTickCount64()>=deadline) return false;
        Sleep(1);
    }
}

bool Start(uint32_t image_base, uint32_t va_watch_flags, uint32_t root, uint32_t main_thread_id) {
    if(ObserversInstalled() && g_base!=image_base) return false;
    g_base = image_base;
    g_delta = image_base - kPreferredBase;
    g_flags = va_watch_flags & (KNTWR_ARENA_RELEASE | KNTWR_HEAP_OPTIMIZE);
    g_root = root;
    g_main_tid = main_thread_id;
    g_last_ctx = 0u;
    g_last_scene = 0u;

    LARGE_INTEGER freq = {};
    if (QueryPerformanceFrequency(&freq)) g_qpc_freq = freq.QuadPart;

    memset(g_words, 0, sizeof(g_words));
    memset(g_trim_under, 0, sizeof(g_trim_under));
    memset(g_trim_hw, 0, sizeof(g_trim_hw));

    _InterlockedExchange(&g_teardown_req, 0);
    _InterlockedExchange(&g_teardown_done, 0);
    _InterlockedExchange(&g_heap_opt_teardown_done, 0);
    _InterlockedExchange(&g_heap_opt_lock, 0);
    g_last_watermark_ms = 0ull;

    if (!g_flags) {
        _InterlockedExchange(&g_active, 0);
        if (!kntwr_frame_phases::Active()) return true;
    }

    g_words[kWFlagsActive] = g_flags;

    // Slots kept installed by Stop(KeepHooks) keep their recorded protection; only fresh slots are initialised and swapped.
    const ArenaSlot fresh[3] = {
        { V(kCtxPassSlotVa),        V(kCtxPassOrigVa),        static_cast<U>(reinterpret_cast<uintptr_t>(&CtxPassGate)),        0, false, false },
        { V(kSceneResetSlotVa),     V(kSceneResetOrigVa),     static_cast<U>(reinterpret_cast<uintptr_t>(&SceneResetGate)),     0, false, false },
        { V(kRenderRootDtorSlotVa), V(kRenderRootDtorOrigVa), static_cast<U>(reinterpret_cast<uintptr_t>(&RenderRootDtorGate)), 0, false, false },
    };
    const U count = g_flags ? 3u : 1u;
    for (U i = 0u; i < count; ++i)
        if (!g_slots[i].owned) g_slots[i] = fresh[i];

    for (U i = 0u; i < count; ++i) {
        if (g_slots[i].owned) {
            U current;
            if (!i && kntwr_frame_phases::Active() &&
                (!ReadWordSafe(g_slots[i].address, current) || current != fresh[i].replacement)) return false;
            continue;
        }
        if (!SwapArenaSlot(g_slots[i], true)) {
            for (U j = i; j > 0u; --j)
                if(j-1u!=2u || !ObserversInstalled()) (void)SwapArenaSlot(g_slots[j - 1u], false);
            _InterlockedExchange(&g_active, 0);
            return false;
        }
    }

    _InterlockedExchange(&g_active, g_flags ? 1 : 0);
    return true;
}

bool HooksInstalled() {
    for (U i = 0u; i < 3u; ++i)
        if (g_slots[i].owned || g_slots[i].protection_dirty) return true;
    return false;
}

void Stop(StopMode mode) {
    if (mode == StopMode::Release) kntwr_record_arena::ReleaseDestroyed();
    _InterlockedExchange(&g_active, 0);
    if (!g_flags && !g_slots[0].owned && !g_slots[0].protection_dirty) return;
    if (mode == StopMode::KeepHooks) return;

    if (mode == StopMode::Release && (g_flags & KNTWR_ARENA_RELEASE) && _InterlockedCompareExchange(&g_teardown_done, 0, 0) == 0) {
        const U scene = GetGlobalScene();
        if (scene) {
            if (g_main_tid != 0u && GetCurrentThreadId() == g_main_tid) {
                ExecuteTeardown(scene, ValidateLiveCtx());
            } else {
                _InterlockedExchange(&g_teardown_req, 1);
                const ULONGLONG deadline = GetTickCount64() + 500ull;
                while (_InterlockedCompareExchange(&g_teardown_done, 0, 0) == 0 && GetTickCount64() < deadline) {
                    Sleep(1);
                }
                _InterlockedExchange(&g_teardown_req, 0);
            }
        }
    }

    for (U i = 3u; i > 0u; --i) {
        ArenaSlot& s = g_slots[i - 1u];
        if(i-1u==2u && ObserversInstalled()) continue;
        if (s.owned || s.protection_dirty) SwapArenaSlot(s, false);
    }

    if ((g_flags & KNTWR_HEAP_OPTIMIZE) && _InterlockedCompareExchange(&g_heap_opt_teardown_done, 1, 0) == 0) {
        RunHeapOptimize(false);
    }
    g_flags=0;
}

void Sample(uint32_t* out_words) {
    if (!out_words) return;
    for (U i = 0u; i < KNTWR_ARENA_WORDS; ++i) out_words[i] = g_words[i];
}

void SamplePose(volatile U* visual) {
    visual[KNTWR_POSE_GROUP_PEAK]=g_group_peak;
    visual[KNTWR_POSE_REQUEST_PEAK]=g_request_peak;
    visual[KNTWR_POSE_JUMBO_ALLOCS]=static_cast<U>(g_jumbo_allocations);
}

void OnVaWatch(uint32_t avail_mib) {
    if (!(g_flags & KNTWR_HEAP_OPTIMIZE)) return;
    if (avail_mib >= kWatermarkAvailMib) return;
    const ULONGLONG now = GetTickCount64();
    if (g_last_watermark_ms != 0ull && (now - g_last_watermark_ms) < kWatermarkCooldownMs) return;
    g_last_watermark_ms = now;
    RunHeapOptimize(true);
}

} // namespace kntwr_arena_release
