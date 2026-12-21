#include "native_effect_erase.h"
#include "../core/kntwr_entry_patch.h"
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <xmmintrin.h>

namespace kntwr_effect_erase {
extern "C" {
alignas(64) EligibilitySnapshot kntwr_effect_eligibility_snapshot{};
}
namespace {
static_assert(sizeof(void*) == 4);
constexpr U Base = 0x400000, Window = 0x124b232, Site = 0x124b241, Publish = 0x124b25a;
constexpr U Draw = 0x11f4420, Update = 0x124b200;
constexpr U OwnerSize = 0x78;
constexpr LONG Closed = LONG_MIN;
constexpr uint8_t stock[] = {
    0x8b,0x56,0x28,0x8b,0xcd,0x8b,0x46,0x2c,0x8d,0x04,0x90,0x3b,0xe8,0x74,0x19,
    0x8b,0xfb,0x2b,0xfd,0x8b,0x01,0x89,0x04,0x0f,0x83,0xc1,0x04,0x8b,0x56,0x28,
    0x8b,0x46,0x2c,0x8d,0x04,0x90,0x3b,0xc8,0x75,0xeb,
    0x8b,0x4c,0x24,0x10,0x8d,0x42,0xff,0x89,0x46,0x28
};
static_assert(Window + sizeof(stock) == 0x124b264);
constexpr uint8_t drawLoop[] = {
    0x8b,0x1f,0x8b,0x4b,0x1c,0x8b,0x01,0x8b,0x40,0x18,0xff,0xd0,0x84,0xc0,0x74,0x08,
    0x8b,0x4b,0x1c,0x8b,0x01,0xff,0x50,0x20,0x8b,0x4e,0x28,0x83,0xc7,0x04,0x8b,0x46,
    0x2c,0x8d,0x04,0x88,0x3b,0xc7,0x75,0xd8
};
constexpr uint8_t updateLoop[] = {
    0x8b,0x03,0xf3,0x0f,0x10,0x44,0x24,0x18,0x89,0x44,0x24,0x10,0x51,0x8d,0x78,0x14,
    0xf3,0x0f,0x11,0x04,0x24,0x8b,0x07,0x8b,0xcf,0x8b,0x40,0x0c,0xff,0xd0,0x84,0xc0,
    0x74,0x08,0x83,0xc3,0x04,0x83,0xc5,0x04,0xeb,0x41
};
constexpr uint8_t updateBody[] = {
    0xf3,0x0f,0x10,0x44,0x24,0x04,0x56,0x8b,0xf1,0x8b,0x4e,0x08,0x51,0xf3,0x0f,0x11,
    0x04,0x24,0x8b,0x01,0xff,0x50,0x24,0xf3,0x0f,0x10,0x46,0x5c,0xf3,0x0f,0x10,0x4c,
    0x24,0x08,0x0f,0x2f,0xc1,0x77,0x16,0x80,0x7e,0x6c,0x00,0x75,0x10,0xf3,0x0f,0x10,
    0x46,0x64,0x0f,0x2f,0xc1,0x77,0x06,0x32,0xc0,0x5e,0xc2,0x04,0x00,0xb0,0x01,0x5e,
    0xc2,0x04,0x00,0xcc
};
static_assert(Draw + sizeof(drawLoop) == 0x11f4448 && Update + sizeof(updateLoop) == 0x124b22a);
static_assert(sizeof(updateBody) == 68);
U image, imageSize, publish, ownerTable;
U drawResume, drawCall, drawDone, falseLeaf;
U updateResume, updateCall, updateTest, updateDone, childUpdate, emptyLeaf;
volatile LONG admission = Closed, installed, lastRefusal;
struct EraseTotals { U attempts, uses, refusals; uint64_t shifted; };
EraseTotals eraseTotals[2];
volatile LONG eraseSequence;
SRWLOCK eraseGuard=SRWLOCK_INIT;
void PublishErase(bool used,U words) {
    AcquireSRWLockExclusive(&eraseGuard);
    const U next=U(eraseSequence)+1;
    auto& totals=eraseTotals[next&1];
    totals=eraseTotals[(next-1)&1];
    ++totals.attempts;
    if (used) { ++totals.uses; totals.shifted+=words; }
    else { ++totals.refusals; InterlockedExchange(&lastRefusal,ERROR_INVALID_DATA); }
    InterlockedExchange(&eraseSequence,LONG(next));
    ReleaseSRWLockExclusive(&eraseGuard);
}

bool TryShift(U owner, U current, U next, U end) {
    if ((owner & 3) || owner > UINT32_MAX-OwnerSize) return false;
    const auto* header = reinterpret_cast<const U*>(owner);
    const U base = header[0x2c/4], count = header[0x28/4];
    if (header[0] != ownerTable || !base || ((base | current) & 3) ||
        count > header[0x24/4] || header[0x24/4] > (UINT32_MAX-base)/4 || end != base + count*4 ||
        current < base || current >= next || next != current+4 || next >= end ||
        (end > owner && base < owner+OwnerSize)) return false;

    // Preserve every forward read/store pair. The x86 CRT overlap path
    // is considerably slower for this exact one-word displacement.
    auto src = reinterpret_cast<volatile U*>(next);
    U remain = (end-next)/4;
    while (remain >= 8) {
        src[-1] = src[0]; src[0] = src[1]; src[1] = src[2]; src[2] = src[3];
        src[3] = src[4]; src[4] = src[5]; src[5] = src[6]; src[6] = src[7];
        src += 8;
        remain -= 8;
    }
    for (; remain; --remain, ++src) src[-1] = *src;
    return true;
}

__declspec(noinline) bool __cdecl Shift(U owner, U current, U next, U end) {
    LONG active = admission;
    for (;;) {
        if (active < 0) return false;
        const LONG prior = InterlockedCompareExchange(&admission,active+1,active);
        if (prior == active) break;
        active = prior;
    }
    bool used = false;
    __try {
        used = TryShift(owner,current,next,end);
        PublishErase(used,(end-next)/4);
    } __finally { InterlockedDecrement(&admission); }
    return used;
}

// Stock already skipped an empty suffix. EAX=end, EDX=count, EBX=current,
// ECX=EBP=next. Neither arm touches the saved receiver at [entry ESP+10h].
__declspec(naked) void Gate() {
    __asm {
        mov edi, eax
        sub edi, ebp
        cmp edi, 4096
        jb replay
        pushad
        mov edi, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        mov ecx, fs:[34h]
        mov [esp+512], ecx
        push eax
        push ebp
        push ebx
        push esi
        call Shift
        add esp, 16
        mov ecx, [esp+512]
        mov fs:[34h], ecx
        fxrstor [esp]
        test al, al
        mov esp, edi
        popad
        jz replay
        mov edi, -4
        mov ecx, eax
        cmp ecx, eax
        jmp dword ptr [publish]

        // The back edge at 124B258 targets 124B245, inside the six displaced
        // bytes. Replay the entire original loop in the pinned DLL.
    replay:
        mov edi, ebx
        sub edi, ebp
    copyWord:
        mov eax, [ecx]
        mov [edi+ecx], eax
        add ecx, 4
        mov edx, [esi+28h]
        mov eax, [esi+2ch]
        lea eax, [eax+edx*4]
        cmp ecx, eax
        jne copyWord
        jmp dword ptr [publish]
    }
}

// There is no per-child cache: even two adjacent children may have different
// backends. Only 462CB0 (XOR AL,AL; RET) cannot dispatch +20 or mutate the
// vector. Every other predicate runs at the original CALL with incoming flags.
__declspec(naked) void DrawGate() {
    __asm {
        pushfd
        cmp admission, 0
        jl replayDraw
        mov ebx, [edi]
        mov ecx, [ebx+1ch]
        mov eax, [ecx]
        mov eax, [eax+18h]
        cmp eax, falseLeaf
        jne nativeDraw
        cmp dword ptr [eax], 0ccc3c032h
        jne nativeDraw
        lea esp, [esp+4]
        push ebp
        mov ecx, [esi+28h]
        mov ebp, [esi+2ch]
        lea ebp, [ebp+ecx*4]
    advance:
        add edi, 4
        cmp ebp, edi
        je done
        mov ebx, [edi]
        mov ecx, [ebx+1ch]
        mov eax, [ecx]
        mov eax, [eax+18h]
        cmp eax, falseLeaf
        je advance
        cmp ebp, edi
        pop ebp
        jmp dword ptr [drawCall]
    done:
        mov eax, ebp
        mov ecx, [esi+28h]
        pop ebp
        jmp dword ptr [drawDone]
    nativeDraw:
        popfd
        jmp dword ptr [drawCall]
    replayDraw:
        popfd
        mov ebx, [edi]
        mov ecx, [ebx+1ch]
        jmp dword ptr [drawResume]
    }
}

// Authenticate 124B190 once per uninterrupted run, then both live slots
// per child. A callback or death ends the run. Stock still owns all calls,
// RESET, publication, destruction, secondary children and finalization.
__declspec(naked) void UpdateGate() {
    __asm {
        pushfd
        cmp admission, 0
        jl replayUpdate
        // Unmasked COMISS exceptions must originate in the native method.
        push eax
        stmxcsr [esp]
        mov eax, [esp]
        and eax, 180h
        cmp eax, 180h
        pop eax
        jne replayUpdate
        push esi
        push edi
        push ecx
        mov esi, childUpdate
        mov edi, offset updateBody
        mov ecx, 17
    compareWord:
        mov eax, [esi+ecx*4-4]
        cmp eax, [edi+ecx*4-4]
        jne compared
        dec ecx
        jne compareWord
    compared:
        pop ecx
        pop edi
        pop esi
        jne replayUpdate
        mov eax, emptyLeaf
        cmp dword ptr [eax], 0cc0004c2h
        jne replayUpdate
        push edx
        push ebx
        mov edx, eax
    child:
        mov eax, [ebx]
        movss xmm0, [esp+24h]
        mov [esp+1ch], eax
        lea edi, [eax+14h]
        mov eax, [edi]
        mov eax, [eax+0ch]
        cmp eax, childUpdate
        jne nativeUpdate
        mov ecx, [edi+8]
        mov eax, [ecx]
        cmp [eax+24h], edx
        jne backend
        // 44A780 RET 4 leaves EAX=backend vtable, ECX=backend. Retain
        // COMISS (not UCOMISS), unordered fall-through, MXCSR and both XMMs.
        movss xmm0, [edi+5ch]
        movss xmm1, [esp+24h]
        comiss xmm0, xmm1
        ja alive
        cmp byte ptr [edi+6ch], 0
        jne alive
        movss xmm0, [edi+64h]
        comiss xmm0, xmm1
        ja alive
        xor al, al
        lea ebp, [ebx+4]
        mov edx, [esp+4]
        lea esp, [esp+12]
        jmp dword ptr [updateTest]
    alive:
        add ebx, 4
        mov ecx, [esi+28h]
        mov ebp, [esi+2ch]
        lea ebp, [ebp+ecx*4]
        cmp ebp, ebx
        jne child
        mov eax, ebp
        lea ebp, [ebx+4]
        mov edx, [esp+4]
        lea esp, [esp+12]
        jmp dword ptr [updateDone]
    backend:
        mov eax, childUpdate
    nativeUpdate:
        // First iteration inherits the incoming flags. Later iterations
        // inherit CMP end,cursor from the preceding survivor.
        cmp ebx, [esp]
        lea esp, [esp+4]
        pop edx
        je firstChild
        lea esp, [esp+4]
        cmp ebp, ebx
        lea ebp, [ebx+4]
        jmp dispatch
    firstChild:
        popfd
    dispatch:
        mov ecx, edi
        push ecx
        movss [esp], xmm0
        jmp dword ptr [updateCall]
    replayUpdate:
        popfd
        mov eax, [ebx]
        movss xmm0, [esp+18h]
        jmp dword ptr [updateResume]
    }
}

// Opt-in discovery only. A barrier even before the second erase permanently
// closes this model; an empty bin is not proof that no other policy can work.
namespace trace {
using Q = uint64_t;
enum Reason : U { None, Shape, Provider, Listener, Nested, Mutation, Domain, Lost };
enum Event : U {
    Primary, Constructor, Drawing, Clearing, Indexing, Appending,
    PrimaryEnd, Constructed, DrawEnd, ClearEnd, IndexEnd, AppendEnd,
    Retire, Notify, Child, Reset, Erase
};
struct Frame {
    U edi, esi, ebp, savedEsp, ebx, edx, ecx, eax, flags, ret, event;
    U Sp() const { return savedEsp + 12; } // event, CALL return and flags
};
struct Live {
    U owner;
    volatile U reason;
    bool partial;
};
struct Scope {
    U kind, sp, owner, initial, base, capacity, child, unknown, halted;
    bool invalid, manager;
    Live* live;
    Q deaths, words, covered, writes, before, tails, listeners;
};
struct Thread {
    U epoch, depth;
    Scope stack[8];
};
__declspec(thread) Thread local;
SRWLOCK guard = SRWLOCK_INIT;
auto& data = kntwr_effect_eligibility_snapshot;
U owners[1024];
Live live[128];
volatile U epoch;
bool lost;
U delta, processHeap;
static_assert(offsetof(EligibilitySnapshot, bins) == 160 && offsetof(EligibilitySnapshot, sequence) == 12);

void Overflow() {
    data.enabled = 2;
    epoch = 0;
}
void Add(Q& n, Q value = 1) {
    if (value > UINT64_MAX - n) Overflow();
    else n += value;
}
void BeginWrite() {
    // All writers hold guard. Never clear the sequence while resetting totals.
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&data.sequence));
}
void EndWrite() {
    if (data.sequence == UINT32_MAX-2) Overflow();
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&data.sequence));
}
void Start() {
    AcquireSRWLockExclusive(&guard);
    BeginWrite();
    memset(owners,0,sizeof owners);
    memset(live,0,sizeof live);
    lost = false;
    memset(&data.starts,0,sizeof(data)-offsetof(EligibilitySnapshot,starts));
    data.magic = 0x31474545;
    data.version = 1;
    data.byte_size = sizeof data;
    data.hook_mask = 0xff;
    data.bin_count = 576;
    data.enabled = 1;
    epoch = ++data.generation;
    EndWrite();
    ReleaseSRWLockExclusive(&guard);
}
void Stop() {
    AcquireSRWLockExclusive(&guard);
    if (epoch) {
        BeginWrite();
        epoch = 0;
        data.enabled = 0;
        Add(data.partial,data.active);
        data.active = 0;
        EndWrite();
    }
    ReleaseSRWLockExclusive(&guard);
}
U Read(U p, U offset = 0) { return *reinterpret_cast<const volatile U*>(p+offset); }
U Global(U va) { return Read(delta+va); }
bool Known(U table, U target) { return Global(table) == delta+target; }
bool Owner(U o) {
    return Read(o) == ownerTable && Read(o,4) == delta+0x1426f18 && Read(o,8) == delta+0x1426f58;
}
bool Valid(U o, U base, U count, U capacity) {
    return !((base|o)&3) && o <= UINT32_MAX-OwnerSize && (!capacity || base) &&
        count <= capacity && capacity <= (UINT32_MAX-base)/4 &&
        (base+capacity*4 <= o || base >= o+OwnerSize);
}
bool Tagged(U p) {
    return !p || *reinterpret_cast<const volatile BYTE*>(delta+0x165f508+(p>>12)) == 3;
}
bool Heap() {
    return !Global(0x1462ce8) && Known(0x1462cfc,0x1763a1c) &&
        Known(0x1763a1c,0x13ede38) && Global(0x1763a20) == 3 &&
        Global(0x1763a24) == processHeap && Known(0x13ede40,0xff7fb0) &&
        Global(0x13071a8) == reinterpret_cast<U>(&HeapFree);
}
// 11DB970 creates a fresh descriptor and drops the temporary reference.
// On the last release 4F55F0 publishes it to a separate deferred-free list.
// Its only indirect store is through name+4; the old head is NOT dereferenced.
bool Singleton(U o, U p, U name) {
    const U base = Read(o,0x2c), cap = Read(o,0x24), head = delta+0x14a2f90;
    if (((name|p)&3) || name > UINT32_MAX-0x2c || p > UINT32_MAX-0x84 ||
        !Valid(o,base,Read(o,0x28),cap)) return false;
    struct Span { U begin, end; };
    const Span spans[] = {{o,o+OwnerSize}, {base,base+4*cap}, {p,p+0x84},
                          {name,name+0x2c}, {head,head+4}};
    for (U i=1; i<_countof(spans); ++i)
        for (U j=0; j<i; ++j)
            if (spans[i].begin < spans[j].end && spans[j].begin < spans[i].end) return false;

    const U handle = delta+0x131bb04;
    if (Read(p,0xc) != handle || Read(name) != delta+0x131bb00 ||
        Read(name,4) != head || Read(name,8) || Read(name,0x14)) return false;
    const auto* code = reinterpret_cast<const uint8_t*>(delta+0x4f55f0);
    // MOV [ECX],imm32 has a relocated immediate; the rest is position-independent.
    constexpr uint8_t tail[] = {
        0x90,0x8b,0x51,0x04,0x83,0xc8,0xff,0xf0,0x0f,0xc1,0x42,0x0c,0x48,0x40,
        0x83,0xf8,0x01,0x75,0x17,0xf0,0x0f,0xc1,0x42,0x14,0x40,0x83,0xe8,0x01,
        0x75,0x0c,0x8b,0x42,0x04,0x8b,0xca,0x87,0x08,0x8d,0x42,0x08,0x87,0x08,0xc3
    };
    return code[0] == 0xc7 && code[1] == 1 && !memcmp(code+2,&handle,sizeof handle) &&
           !memcmp(code+6,tail,sizeof tail);
}
U Support(U o, U p, U event) {
    if (Read(p) != delta+0x1427060 || Read(p,8) != o+4) return Shape;
    const U view = Read(p,0x14), b = Read(p,0x1c);
    if ((view != delta+0x14270b4 && view != delta+0x1427280) || !b) return Shape;
    const U vt = Read(b);
    if ((vt != delta+0x1426fd0 && vt != delta+0x1427000) || Read(b,8) != p ||
        Read(view,0xc) != childUpdate || Read(vt,0x24) != emptyLeaf) return Shape;
    if (event == Child) return None;
    if (Read(view,0x10) != delta+0x1231250 || Read(vt,0xc) != delta+0x11eee80 ||
        !Known(0x1427080,0x11eb630) || Read(vt,4) != delta+0x11ebf10 ||
        !Owner(o) || !Known(0x1426f18,0x11eeb97) || !Known(0x1426f54,0x121ce40) ||
        Global(0x1768cd4) != 0x31104a83 ||
        memcmp(reinterpret_cast<const void*>(childUpdate),updateBody,sizeof updateBody) ||
        Read(emptyLeaf) != 0xcc0004c2) return Shape;
    const U name = Read(p,0x10);
    if (!name || name > UINT32_MAX-0xf) return Shape;
    const U refs = Read(name,0xc);
    if (!refs || (refs == 1 && !Singleton(o,p,name))) return Shape;
    return Heap() && Tagged(p) && Tagged(b) && Tagged(Read(b,0x18)) && Tagged(Read(p,0x2c))
        ? None : Provider;
}
void Barrier(Live& a, U why) {
    if (!a.reason) a.reason = why;
}
void Block(Scope& s, U why) {
    AcquireSRWLockExclusive(&guard);
    if (epoch == local.epoch) Barrier(*s.live,why);
    ReleaseSRWLockExclusive(&guard);
    s.halted = why;
}
void Forget(U owner) {
    for (U& o : owners) if (o == owner) { o = 0; break; }
}
void Remember(U owner) {
    for (U& o : owners) if (!o) { o = owner; return; }
    Add(data.ownerOverflow);
}
void Finish(Scope& s, bool paired) {
    const U why = s.live->reason;
    s.live->owner = 0;
    if (!paired) Add(data.unpaired);
    if (s.kind == Constructor) {
        if (paired && !why) { Remember(s.owner); Add(data.ctors); }
        return;
    }
    if (s.kind != Primary) return;
    --data.active;
    if (!paired || s.invalid || s.live->partial) { Add(data.partial); return; }
    const U n = s.initial;
    const U sizeBin = !n ? 0 : n < 1024 ? 1 : n < 4096 ? 2 : n < 16384 ? 3 : n < 65536 ? 4 : 5;
    const Q d = s.deaths;
    const U deathBin = !d ? 0 : d == 1 ? 1 : d < 8 ? 2 : d < 64 ? 3 : d < 256 ? 4 : 5;
    auto& b = data.bins[sizeBin][deathBin][s.unknown][why ? why : s.manager ? None : Domain];
    Add(data.completes);
    Add(data.unknownBirth,s.unknown);
    Add(data.modelOpened,s.writes != 0);
    Add(data.preOpeningWords,s.writes ? s.before : s.words);
    Add(data.zeroTailErases,s.tails);
    Add(data.listenerCalls,s.listeners);
    Add(b.completed_scopes);
    Add(b.actual_erases,d);
    Add(b.stock_suffix_words,s.words);
    Add(b.modeled_scopes,s.writes != 0);
    Add(b.modeled_covered_suffix_words,s.covered);
    Add(b.modeled_normalization_writes,s.writes);
}
void Lose() {
    lost = true;
    for (auto& a : live) if (a.owner) a.partial = true;
}
void Enter(U kind, U sp, U o, U mxcsr) {
    if (kind == Primary) Add(data.starts);
    if (kind == Constructor) Forget(o);
    Live* vacant = nullptr;
    bool nested = false;
    for (auto& a : live) {
        if (!a.owner) { if (!vacant) vacant = &a; }
        else if (a.owner == o) {
            Barrier(a,kind == Constructor ? Mutation : Nested);
            nested = true;
        }
    }
    if (local.depth == _countof(local.stack) || !vacant) {
        Add(data.threadOverflow);
        if (kind == Primary) Add(data.dropped);
        Lose();
        return;
    }
    auto& s = local.stack[local.depth++];
    s = {};
    s.kind = kind;
    s.sp = sp;
    s.owner = o;
    s.live = vacant;
    vacant->owner = o;
    vacant->partial = false;
    // A missed access may still be running. Keep later complete updates in
    // the denominator but refuse all further modeling for this installation.
    vacant->reason = lost ? Lost : nested ? Nested : None;
    if (kind != Primary) return;
    Add(data.active);
    s.unknown = 1;
    for (U known : owners) if (known == o) { s.unknown = 0; break; }
    s.manager = Read(sp) == delta+0x124ac87;
    s.initial = Read(o,0x28);
    s.capacity = Read(o,0x24);
    s.base = Read(o,0x2c);
    if (!Valid(o,s.base,s.initial,s.capacity) || (mxcsr & 0x1f80) != 0x1f80) Barrier(*vacant,Domain);
    else if (!Owner(o) || memcmp(reinterpret_cast<const void*>(childUpdate),updateBody,sizeof updateBody) ||
             Read(emptyLeaf) != 0xcc0004c2) Barrier(*vacant,Shape);
    s.halted = vacant->reason;
}
void Edge(const Frame& f, U mxcsr) {
    const U e = f.event;
    if (local.epoch != epoch) { local.depth = 0; local.epoch = epoch; }
    if (e <= Appending) {
        // The native ESP identifies a particular activation, not just an
        // owner. A later entry at or above it proves a skipped normal exit.
        while (local.depth && local.stack[local.depth-1].sp <= f.Sp())
            Finish(local.stack[--local.depth],false);
        const U o = f.ecx - (e == Indexing ? 4 : e == Appending ? 0x20 : 0);
        Enter(e,f.Sp(),o,mxcsr);
    } else if (e == Retire || e == Notify) {
        const U o = e == Retire ? f.ecx : f.ebx-4;
        if (e == Retire) { Forget(o); Add(data.dtors); }
        for (auto& a : live) if (a.owner == o) Barrier(a,e == Retire ? Mutation : Listener);
        if (e == Notify) {
            for (U i = local.depth; i; --i) {
                auto& s = local.stack[i-1];
                if (s.kind == Primary && s.owner == o) { Add(s.listeners); break; }
            }
        }
    } else {
        constexpr U offsets[] = {16,8,12,20,4,U(-4)};
        U kind = e-PrimaryEnd, key = f.Sp()+offsets[kind];
        while (local.depth && local.stack[local.depth-1].sp < key)
            Finish(local.stack[--local.depth],false);
        if (!local.depth || local.stack[local.depth-1].sp != key || local.stack[local.depth-1].kind != kind) {
            Add(data.unpaired);
            return;
        }
        auto& s = local.stack[local.depth-1];
        if (kind == Primary && s.owner == f.esi) {
            if (Read(f.esi,0x2c) != s.base || Read(f.esi,0x24) != s.capacity ||
                Read(f.esi,0x28)+s.deaths != s.initial) Barrier(*s.live,Mutation);
        }
        const bool paired = (kind != Primary && kind != Constructor) || s.owner == f.esi;
        --local.depth;
        Finish(s,paired);
    }
}
void Visit(const Frame& f, U mxcsr) {
    if (!local.depth || local.epoch != epoch) return;
    auto& s = local.stack[local.depth-1];
    if (s.kind != Primary || f.esi != s.owner || f.Sp()+20 != s.sp) {
        // A skipped nested exit must not hide any erases from its parent.
        for (U i = 0; i < local.depth; ++i) {
            auto& parent = local.stack[i];
            if (parent.kind == Primary && parent.sp == f.Sp()+20) parent.invalid = true;
        }
        return;
    }
    if (f.event == Child) s.child = f.eax;
    if (s.invalid || (s.halted && f.event != Erase)) return;
    if (!s.halted) {
        U why = (mxcsr & 0x1f80) != 0x1f80 ? Domain : Support(f.esi,s.child,f.event);
        if (why) Block(s,why);
    }
    if (f.event != Erase) return;
    const U base = Read(f.esi,0x2c), count = Read(f.esi,0x28), cap = Read(f.esi,0x24);
    if (f.ebx < base || f.ebp != f.ebx+4 || f.ebp < f.ebx ||
        ((f.ebp-base)&3) || count > (UINT32_MAX-base)/4 || f.ebp > base+count*4) {
        s.invalid = true;
        return;
    }
    if (!s.halted && (Read(f.Sp(),16) != s.child || Read(f.ebx) != s.child ||
        base != s.base || cap != s.capacity || count+s.deaths != s.initial)) Block(s,Mutation);
    const Q suffix = count-(f.ebp-base)/4;
    if (s.deaths == UINT64_MAX || suffix > UINT64_MAX-s.words) {
        s.invalid = true;
        AcquireSRWLockExclusive(&guard);
        if (local.epoch == epoch) { BeginWrite(); Overflow(); EndWrite(); }
        ReleaseSRWLockExclusive(&guard);
        return;
    }
    ++s.deaths;
    if (!suffix) ++s.tails;
    if (!s.halted && !s.live->reason && !s.unknown && s.manager) {
        if (s.deaths == 2) {
            s.before = s.words;
            s.writes = suffix+1; // survivors plus final suffix and stale-tail restoration
        }
        if (s.writes) s.covered += suffix;
    }
    s.words += suffix;
}
void __cdecl Observe(const Frame* f, U mxcsr) {
    const U current = epoch;
    if (!current) return;
    const bool edge = f->event < Child;
    if (edge) {
        AcquireSRWLockExclusive(&guard);
        if (current != epoch) { ReleaseSRWLockExclusive(&guard); return; }
        BeginWrite();
    }
    __try {
        if (edge) Edge(*f,mxcsr);
        else Visit(*f,mxcsr);
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        // Only the passive reads above are guarded, never native execution.
        if (!edge) { AcquireSRWLockExclusive(&guard); BeginWrite(); }
        if (current == epoch) {
            Add(data.fault);
            if (local.depth) local.stack[local.depth-1].invalid = true;
        }
        if (!edge) { EndWrite(); ReleaseSRWLockExclusive(&guard); }
    }
    if (edge) { EndWrite(); ReleaseSRWLockExclusive(&guard); }
}
__declspec(naked) void Record() {
    __asm {
        pushfd
        pushad
        mov edi,esp
        sub esp,528
        and esp,-16
        fxsave [esp]
        mov eax,fs:[34h]
        mov [esp+512],eax
        push dword ptr [esp+24]
        push edi
        call Observe
        add esp,8
        mov eax,[esp+512]
        mov fs:[34h],eax
        fxrstor [esp]
        mov esp,edi
        popad
        popfd
        ret 4
    }
}
#define TRACE_EDGE(kind) __asm push kind __asm call Record
U startResume, secondary, finalizer, resetCall, eraseResume, ctorResume, retireResume, listenerResume;
U drawingResume, clearingResume, indexResume, appendCall, appendReturn[5];
__declspec(naked) void StartGate() {
    TRACE_EDGE(Primary)
    __asm {
        push ecx
        push ebx
        push esi
        mov esi,ecx
        jmp dword ptr [startResume]
    }
}
__declspec(naked) void EndGate() {
    TRACE_EDGE(PrimaryEnd)
    __asm {
        cmp dword ptr [esi+38h],0
        je finish
        jmp dword ptr [secondary]
    finish:
        jmp dword ptr [finalizer]
    }
}
__declspec(naked) void ChildGate() {
    __asm mov eax,[ebx]
    TRACE_EDGE(Child)
    __asm movss xmm0,[esp+18h]
    __asm jmp dword ptr [updateResume]
}
__declspec(naked) void ResetGate() {
    TRACE_EDGE(Reset)
    __asm {
        mov eax,[edi]
        mov ecx,edi
        push esi
        jmp dword ptr [resetCall]
    }
}
__declspec(naked) void EraseGate() {
    TRACE_EDGE(Erase)
    __asm mov edx,[esi+28h]
    __asm mov ecx,ebp
    __asm jmp dword ptr [eraseResume]
}
__declspec(naked) void ConstructorGate() {
    TRACE_EDGE(Constructor)
    __asm mov eax,[esp+8]
    __asm push esi
    __asm jmp dword ptr [ctorResume]
}
__declspec(naked) void ConstructedGate() {
    TRACE_EDGE(Constructed)
    __asm pop edi
    __asm mov eax,esi
    __asm pop esi
    __asm ret 14h
}
__declspec(naked) void RetireGate() {
    TRACE_EDGE(Retire)
    __asm push esi
    __asm mov esi,ecx
    __asm mov ecx,[esi+64h]
    __asm jmp dword ptr [retireResume]
}
__declspec(naked) void ListenerGate() {
    TRACE_EDGE(Notify)
    __asm mov ecx,[esi]
    __asm push edi
    __asm push ebx
    __asm mov eax,[ecx]
    __asm jmp dword ptr [listenerResume]
}
__declspec(naked) void DrawStart() {
    TRACE_EDGE(Drawing)
    __asm push ebx
    __asm push esi
    __asm mov esi,ecx
    __asm push edi
    __asm jmp dword ptr [drawingResume]
}
__declspec(naked) void NativeDraw() {
    __asm mov ebx,[edi]
    __asm mov ecx,[ebx+1ch]
    __asm jmp dword ptr [drawResume]
}
__declspec(naked) void DrawDone() {
    TRACE_EDGE(DrawEnd)
    __asm pop edi
    __asm pop esi
    __asm pop ebx
    __asm ret 4
}
__declspec(naked) void ClearStart() {
    TRACE_EDGE(Clearing)
    __asm push ecx
    __asm push ebx
    __asm push ebp
    __asm push esi
    __asm mov esi,ecx
    __asm jmp dword ptr [clearingResume]
}
__declspec(naked) void ClearDone() {
    TRACE_EDGE(ClearEnd)
    __asm pop edi
    __asm pop esi
    __asm pop ebp
    __asm pop ebx
    __asm pop ecx
    __asm ret
}
__declspec(naked) void IndexStart() {
    TRACE_EDGE(Indexing)
    __asm mov ecx,[ecx+28h]
    __asm mov eax,[esp+4]
    __asm jmp dword ptr [indexResume]
}
__declspec(naked) void IndexGood() {
    TRACE_EDGE(IndexEnd)
    __asm mov eax,[esp+8]
    __asm pop edi
    __asm ret 4
}
__declspec(naked) void IndexNull() {
    TRACE_EDGE(IndexEnd)
    __asm xor eax,eax
    __asm pop edi
    __asm ret 4
}
#define APPEND_GATE(name, index) \
    __declspec(naked) void name() { \
        TRACE_EDGE(Appending) \
        __asm call dword ptr [appendCall] \
        TRACE_EDGE(AppendEnd) \
        __asm jmp dword ptr [appendReturn + 4*index] \
    }
APPEND_GATE(Append0,0)
APPEND_GATE(Append1,1)
APPEND_GATE(Append2,2)
APPEND_GATE(Append3,3)
APPEND_GATE(Append4,4)
#undef APPEND_GATE
#undef TRACE_EDGE
} // namespace trace

struct Hook {
    U site, window, length, width, span;
    const void* bytes;
    void (*gate)();
    bool owned, flush;
    DWORD protection;
    bool Resident() const { return owned || flush || protection; }
};
Hook hooks[] = {
    {Site,Window,sizeof(stock),6,Publish-Site,stock,Gate},
    {Draw,Draw,sizeof(drawLoop),5,5,drawLoop,DrawGate},
    {Update,Update,sizeof(updateLoop),8,8,updateLoop,UpdateGate}
};

namespace trace {
template<size_t N> constexpr Hook Probe(U site, const char (&bytes)[N], void (*gate)()) {
    static_assert(N >= 6 && N <= 9);
    return {site,site,N-1,N-1,N-1,bytes,gate};
}
Hook extra[] = {
    Probe(0x124b1e0,"\x51\x53\x56\x8b\xf1",StartGate),
    Probe(0x124b279,"\x83\x7e\x38\x00\x74\x3a",EndGate),
    Probe(0x124b22a,"\x8b\x07\x8b\xcf\x56",ResetGate),
    Probe(0x124b232,"\x8b\x56\x28\x8b\xcd",EraseGate),
    Probe(0x11dc2a0,"\x8b\x44\x24\x08\x56",ConstructorGate),
    Probe(0x11dc3d2,"\x5f\x8b\xc6\x5e\xc2\x14\x00",ConstructedGate),
    Probe(0x11dc40b,"\x5f\x8b\xc6\x5e\xc2\x14\x00",ConstructedGate),
    Probe(0x11e6680,"\x56\x8b\xf1\x8b\x4e\x64",RetireGate),
    Probe(0x11b1f50,"\x8b\x0e\x57\x53\x8b\x01",ListenerGate),
    Probe(0x11f4400,"\x53\x56\x8b\xf1\x57",DrawStart),
    Probe(0x11f4479,"\x5f\x5e\x5b\xc2\x04\x00",DrawDone),
    Probe(0x1231270,"\x51\x53\x55\x56\x8b\xf1",ClearStart),
    Probe(0x1231348,"\x5f\x5e\x5d\x5b\x59\xc3",ClearDone),
    Probe(0x11fb0d0,"\x8b\x49\x28\x8b\x44\x24\x04",IndexStart),
    Probe(0x11fb0f7,"\x8b\x44\x24\x08\x5f\xc2\x04\x00",IndexGood),
    Probe(0x11fb0ff,"\x33\xc0\x5f\xc2\x04\x00",IndexNull),
    Probe(0x1246419,"\xe8\x72\x27\x20\xff",Append0),
    Probe(0x1231b56,"\xe8\x35\x70\x21\xff",Append1),
    Probe(0x11ff3d0,"\xe8\xbb\x97\x24\xff",Append2),
    Probe(0x121bbcb,"\xe8\xc0\xcf\x22\xff",Append3),
    Probe(0x121bae0,"\xe8\xab\xd0\x22\xff",Append4)
};
void Bind(U base) {
    if (startResume) return; // pinned, like the production continuations
    delta = base-Base;
    processHeap = reinterpret_cast<U>(GetProcessHeap());
    startResume = delta+0x124b1e5;
    secondary = delta+0x124b27f;
    finalizer = delta+0x124b2b9;
    resetCall = delta+0x124b22f;
    eraseResume = delta+0x124b237;
    ctorResume = delta+0x11dc2a5;
    retireResume = delta+0x11e6686;
    listenerResume = delta+0x11b1f56;
    drawingResume = delta+0x11f4405;
    clearingResume = delta+0x1231276;
    indexResume = delta+0x11fb0d7;
    appendCall = delta+0x448b90;
    for (U i=0; i<5; ++i) appendReturn[i] = delta+extra[_countof(extra)-5+i].site+5;
}
} // namespace trace

#include "native_effect_compact.inl"

U Swap(Hook& h, U base, U size, bool install) {
    if (!install && !h.Resident()) return 0;
    const U site = base + (h.site-Base);
    auto* p = reinterpret_cast<uint8_t*>(site);
    const auto* window = reinterpret_cast<const uint8_t*>(base + (h.window-Base));
    const auto* original = static_cast<const uint8_t*>(h.bytes) + (h.site-h.window);
    uint8_t patch[] = {0xe9,0,0,0,0,0x90,0x90,0x90};
    const U rel = reinterpret_cast<U>(h.gate)-site-5;
    memcpy(patch+1,&rel,4);

    // Only the shift's back edge targets the interior of a displaced span.
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(site,h.span,{})) return h.site;
    MEMORY_BASIC_INFORMATION m{};
    if (!VirtualQuery(window,&m,sizeof(m)) || m.State != MEM_COMMIT ||
        m.AllocationBase != reinterpret_cast<void*>(base) || (m.Protect & PAGE_GUARD) ||
        !(m.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY | PAGE_EXECUTE_READWRITE)) ||
        reinterpret_cast<U>(window)-reinterpret_cast<U>(m.BaseAddress)+h.length > m.RegionSize) return h.site;
    U refused = 0;
    if (install) {
        if (memcmp(window,h.bytes,h.length)) return h.site;
    } else if (h.owned) {
        if (!memcmp(p,original,h.width)) h.owned = false;
        else if (memcmp(p,patch,h.width)) refused = h.site;
    }
    DWORD old;
    if (!refused && (install || h.owned)) {
        if (!VirtualProtect(p,h.width,PAGE_EXECUTE_READWRITE,&old)) return h.site;
        if (!h.protection) h.protection = old;
        // A parked gate can still forward after removal. Never retarget it.
        if (!image) {
            image = base;
            imageSize = size;
            const U delta = base-Base;
            publish = delta+Publish;
            ownerTable = delta+0x1426eac;
            drawResume = delta+Draw+5;
            drawCall = delta+0x11f442a;
            drawDone = delta+0x11f4448;
            falseLeaf = delta+0x462cb0;
            updateResume = delta+Update+8;
            updateCall = delta+0x124b21c;
            updateTest = delta+0x124b21e;
            updateDone = delta+0x124b278;
            childUpdate = delta+0x124b190;
            emptyLeaf = delta+0x44a780;
        }
        memcpy(p,install ? patch : original,h.width);
        h.owned = install;
        h.flush = true;
    }
    if (h.flush && FlushInstructionCache(GetCurrentProcess(),p,h.width)) h.flush = false;
    if (h.protection && VirtualProtect(p,h.width,h.protection,&old)) h.protection = 0;
    return h.flush || h.protection ? h.site : refused;
}
U Refuse(U reason) {
    InterlockedExchange(&lastRefusal,static_cast<LONG>(reason));
    return reason;
}
} // namespace

U Install(U base, U size, U options) {
    const bool erase=(options&EnableErase)!=0, compacting=(options&EnableCompact)!=0;
    if (options&~(EnableErase|EnableCompact)) return Refuse(ERROR_INVALID_PARAMETER);
    if (!base || size < Window-Base+sizeof(stock) || size > UINT32_MAX-base ||
        (image && (image != base || imageSize != size)) || admission != Closed) return Refuse(ERROR_INVALID_PARAMETER);
    for (const auto& h : hooks) if (h.Resident()) return Refuse(h.site);
    for (const auto& h : trace::extra) if (h.Resident()) return Refuse(h.site);
    for (const auto& h : compact::extra) if (h.Resident()) return Refuse(h.site);
    if (!options) return 0;
    wchar_t option[2]{};
    const bool observe = GetEnvironmentVariableW(L"KNTWR_EFFECT_ELIGIBILITY_TRACE",option,2) == 1 &&
                         option[0] == L'1';
    if ((observe && (compacting || trace::data.enabled == 2)) ||
        ((observe || compacting) && size < 0x1841bbc-Base)) {
        if (compacting) compact::Fail(ERROR_INVALID_DATA);
        return Refuse(ERROR_INVALID_DATA);
    }
    hooks[1].gate = observe ? trace::NativeDraw : DrawGate;
    hooks[2].gate = observe ? trace::ChildGate : compacting ? compact::ChildEdge : UpdateGate;
    for (auto& h : hooks) {
        if (!erase && h.site!=Update) continue;
        if (const U error = Swap(h,base,size,true)) {
            const U rollback = Remove();
            if (compacting) compact::Fail(rollback ? rollback : error);
            return Refuse(rollback ? rollback : error);
        }
    }
    if (compacting) {
        trace::Bind(base);
        compact::Bind();
        for (auto& h:compact::extra) {
            if (h.site==Window) h.length=erase ? Site-Window : sizeof(stock);
            if (const U error=Swap(h,base,size,true)) {
                const U rollback=Remove();
                compact::Fail(rollback ? rollback : error);
                return Refuse(rollback ? rollback : error);
            }
        }
    }
    if (observe) {
        trace::Bind(base);
        for (auto& h : trace::extra) {
            if (const U error = Swap(h,base,size,true)) {
                const U rollback = Remove();
                return Refuse(rollback ? rollback : error);
            }
        }
        trace::Start();
    }
    eraseTotals[(U(eraseSequence)+1)&1]={};
    InterlockedIncrement(&eraseSequence);
    lastRefusal = 0;
    installed = erase;
    InterlockedExchange(&admission,0);
    if (compacting) compact::Start();
    return 0;
}
U Remove() {
    InterlockedOr(&admission,Closed);
    if (!compact::Stop() || admission!=Closed) return Refuse(ERROR_BUSY);
    trace::Stop();
    U error = 0;
    for (U i=_countof(compact::extra);i;--i) {
        if (const U refused=Swap(compact::extra[i-1],image,imageSize,false)) error=refused;
    }
    for (U i = _countof(trace::extra); i; --i) {
        if (const U refused = Swap(trace::extra[i-1],image,imageSize,false)) error = refused;
    }
    for (auto& h : hooks) {
        if (const U refused = Swap(h,image,imageSize,false)) error = refused;
    }
    if (error) {
        if (compact::enabled) compact::Fail(error);
        return Refuse(error);
    }
    compact::enabled=0;
    installed = 0;
    return 0;
}
void SnapshotCompact(volatile U* words) {
    // Sequence selects the last complete copy even if the writer is frozen.
    U before;
    do {
        before=compact::sequence;
        MemoryBarrier();
        for (U i=Scopes;i<=UnknownOwners;++i) words[i]=compact::published[before&1][i];
        MemoryBarrier();
    } while (before!=U(compact::sequence));
    words[CompactVersion]=1;
    words[CompactInstalled]=compact::enabled;
    words[BusyStops]=compact::busy;
    words[Failures]=compact::failures;
    words[CompactLastRefusal]=compact::refusal;
    words[Reserved]=0;
}
void Snapshot(volatile U* words) {
    U before;
    EraseTotals totals;
    do {
        before=eraseSequence;
        MemoryBarrier();
        totals=eraseTotals[before&1];
        MemoryBarrier();
    } while (before!=U(eraseSequence));
    words[Version]=1;
    words[Installed]=installed;
    words[LargeAttempts]=totals.attempts;
    words[Uses]=totals.uses;
    words[Refusals]=totals.refusals;
    words[ShiftedWordsLo]=U(totals.shifted);
    words[ShiftedWordsHi]=U(totals.shifted>>32);
    words[LastRefusal]=lastRefusal;
}
} // namespace kntwr_effect_erase
