#include "native_frame_phases.h"
#include "../core/kntwr_entry_patch.h"
#include <windows.h>
#include <evntprov.h>
#include <intrin.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

namespace kntwr_frame_phases {
namespace {
constexpr U Base = 0x400000;
constexpr LONG Closed = LONG_MIN;
const GUID Provider = {0xa9fd22a1,0x66ce,0x4a2b,{0x84,0xe4,0x9f,0x37,0xb8,0x4c,0x5d,0x16}};
const EVENT_DESCRIPTOR Completion = {1,1,0,4,0,0,1};
const EVENT_DESCRIPTOR BatchSummary = {2,1,0,4,0,0,1};
const EVENT_DESCRIPTOR UploadSummary = {3,1,0,4,0,0,1};
struct Record {
    U version, phase, tid, sequence;
    LARGE_INTEGER begin, end;
    U count0, count1, count2, flags;
};
static_assert(sizeof(void*) == 4 && sizeof(Record) == 48 && offsetof(Record,begin) == 16 && offsetof(Record,flags) == 44);
REGHANDLE provider;
U image, imageSize, mainThread, sequence;
volatile LONG admission = Closed;
#ifdef KNTWR_FRAME_PHASE_ORACLE
Observer observe;
#endif

bool Enabled() {
#ifdef KNTWR_FRAME_PHASE_ORACLE
    if (observe) return true;
#endif
    return EventEnabled(provider, &Completion) != FALSE;
}
template<class T> void Emit(const EVENT_DESCRIPTOR& descriptor, T& r) {
    r.sequence = ++sequence; // Only the selected thread emits; nested calls complete first.
#ifdef KNTWR_FRAME_PHASE_ORACLE
    if (observe) { observe(&r, sizeof(r)); return; }
#endif
    EVENT_DATA_DESCRIPTOR data;
    EventDataDescCreate(&data, &r, sizeof(r));
    EventWrite(provider, &descriptor, 1, &data);
}

struct Summary {
    U version, tid, sequence, mesh;
    LARGE_INTEGER begin, end;
    uint64_t ticks;
    U view, calls, work, attempts, flags, unclosed;
};
static_assert(sizeof(Summary) == 64 && offsetof(Summary,ticks) == 32 && offsetof(Summary,unclosed) == 60);
constexpr U Unknown = UINT32_MAX;
constexpr U CountFault = 1, Unfinished = 2, Capacity = 4, Ambiguous = 8;
struct Scope {
    Scope* parent;
    U phase, view, depth, table;
    bool valid;
    int64_t nestedTicks;
    const U* counter; // Non-null only across a matched begin/end in this Submission.
    U mesh, descriptor, attempts, work, flags;
    LARGE_INTEGER begin;
};
// Selected-thread only. Every inline update is covered by the admission held
// by the outer Dispatch. A parked inline gate otherwise just replays stock.
Scope* current;
U spriteDepth; // Selected thread only; the battle listener also runs in unrelated UI modes.
Summary rows[256];
U used, failures, failedFlags;

// No geometry cache: this table describes only the last observed completed
// native write in the current Renderer. Every call still executes stock.
struct UploadRecord {
    U version, tid, sequence, flags;
    LARGE_INTEGER begin, end;
    uint64_t ticks, repeatTicks, bytes, repeatBytes;
    U calls, copies, first, repeats, failures, early, changes, unqualified;
    U collisions, mismatches, samples, different, skipped, views, repeatViews, reserved;
};
static_assert(sizeof(UploadRecord) == 128 && offsetof(UploadRecord,calls) == 64 && offsetof(UploadRecord,views) == 116);
struct Stream {
    U mesh, provider, source, vertices, adapter, stream, wrapper, resource, offset, stride, initialized;
};
struct LastWrite {
    U epoch, owner;
    bool valid, collision;
    Stream id;
};
struct Upload {
    Stream id;
    LastWrite* slot;
    U view, copies;
    bool matched, qualified;
    LARGE_INTEGER start;
};
struct Witness {
    LastWrite slots[4096];
    uint8_t sample[65536];
    U epoch, renderers, rotation, ordinal, selected;
    LastWrite* sampled;
    UploadRecord row;
    Upload* pending;
};
Witness* witness;
constexpr U Validation = 4, Outside = 8;
void OpenUploads(U phase) {
    auto& w = *witness;
    if (++w.epoch == 0) {
        memset(w.slots,0,sizeof(w.slots));
        ++w.epoch;
    }
    w.sampled = nullptr;
    w.ordinal = 0;
    const bool validate = phase == Renderer && !(++w.renderers & 63);
    if (validate) w.selected = w.row.first ? w.rotation++ % w.row.first : 0;
    w.row = {};
    w.row.version = 1;
    w.row.tid = mainThread;
    w.row.flags = phase != Renderer ? Outside : validate ? Validation : 0;
}
void FlushUploads(const Record& r) {
    auto& w = *witness;
    auto& row = w.row;
    if (!row.calls && !row.mismatches) return;
    if (failedFlags || w.pending) row.flags |= Unfinished;
    if (r.phase == Renderer) { row.begin = r.begin; row.end = r.end; }
    if ((row.flags & Validation) && !row.samples && !row.skipped) ++row.skipped;
    Emit(UploadSummary,row);
}
void Fail(U flags) {
    failedFlags |= flags;
    if (failures < Unknown-1) ++failures;
    else failedFlags |= CountFault;
}
void Open(Scope& scope, const Record& r) {
    scope.parent = current;
    scope.phase = r.phase;
    scope.view = r.count2;
    scope.table = 0;
    scope.counter = nullptr;
    if (!current) {
        used = failures = failedFlags = 0;
        OpenUploads(r.phase);
    }
    scope.depth = current ? current->depth+1 : 0;
    scope.valid = r.phase == Renderer ? !current :
        current && current->valid && scope.depth <= 8 && scope.view != Unknown;
    if (!scope.valid) {
        Fail(Ambiguous);
        if (current && current->counter) {
            current->counter = nullptr;
            current->valid = false;
            failedFlags |= Unfinished;
        }
    }
    current = &scope;
}
void Flush(const Record& r) {
    for (U i=0; i<used; ++i) {
        auto& row = rows[i];
        row.begin = r.begin; row.end = r.end;
        Emit(BatchSummary,row);
    }
    if (failedFlags) {
        Summary loss{1,mainThread,0,Unknown,{}, {},0,Unknown,0,Unknown,0,failedFlags,failures};
        if (r.phase == Renderer) { loss.begin = r.begin; loss.end = r.end; }
        Emit(BatchSummary,loss);
    }
}
void Complete(Record& r, bool abnormal) {
    QueryPerformanceCounter(&r.end);
    const bool scoped = r.phase == Renderer || r.phase == Submission;
    if (scoped) {
        if (current->counter) Fail(Unfinished);
        if (abnormal) failedFlags |= Unfinished;
        current = current->parent;
        // An inner queue has a different native draw counter. Remove its whole
        // interval from the suspended parent batch so their typed sums are disjoint.
        if (current && current->counter) current->nestedTicks += r.end.QuadPart-r.begin.QuadPart;
    }
    if (!Enabled()) {
        if (scoped && current) failedFlags |= Ambiguous;
        return;
    }
    if (abnormal) r.flags |= 2;
    Emit(Completion,r);
    if (scoped && !current) { Flush(r); FlushUploads(r); }
}
// On exception the normal return envelope is bypassed. Leave the unwind's FP
// state and LastError alone, even if EventWrite itself uses the FP registers.
__declspec(noinline) void CompleteAbnormal(Record& r) {
    alignas(16) uint8_t fx[512];
    __asm {
        fxsave fx
        cld
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp, 4
    }
    const DWORD error = GetLastError();
    Complete(r, true);
    SetLastError(error);
    __asm { fxrstor fx }
}
U Word(U address) { return *reinterpret_cast<const volatile U*>(address); }
bool Range(U address, U bytes) {
    return address >= 0x10000 && !(address & 3) && bytes <= UINT32_MAX - address;
}
U ViewTable(U view) {
    if (!Range(view,4)) return UINT32_MAX;
    const U table = Word(view);
    return !(table & 3) && table-image <= imageSize-4 ? table-image+Base : UINT32_MAX;
}
// Only walk descriptor arrays, never the queued pointers or individual billboards.
// A cap is a refusal, not a partial sum. UINT32_MAX is reserved for unknown.
U DescriptorSum(U self, U count, U phase) {
    if (!count) return 0;
    if (count > 4096) return UINT32_MAX;
    const bool queue = phase != ImpostorPublication;
    const U entries = Word(self + (queue ? 0x38 : 0x84));
    const U active = phase == Submission ? Word(self+0x68) : 0;
    if (!Range(entries,count*(queue ? 16 : 4)) || (phase == Submission && !Range(active,count*4))) return UINT32_MAX;
    U sum = 0;
    for (U i=0; i<count; ++i) {
        if (active && !Word(active+4*i)) continue;
        const U entry = queue ? entries+16*i : Word(entries+4*i);
        if (!Range(entry,12)) return UINT32_MAX;
        const U n = Word(entry+8);
        if (n >= UINT32_MAX-sum) return UINT32_MAX;
        sum += n;
    }
    return sum;
}
// 124AC47 walks manager+C8/CC; 124B1E0 consumes each owner's primary
// vector at +28/+2C. Census at entry only: no child reads or expiry inference.
bool EffectCounts(Record& r, U self) {
    if (!Range(self,0x58)) return false;
    const U manager = Word(self+0x54);
    if (!manager) return true;
    if (!Range(manager,0xd0)) return false;
    const U count = r.count0 = Word(manager+0xc8);
    if (count > 4096 || count > Word(manager+0xc4)) return false;
    const U nodes = Word(manager+0xcc);
    if (count && !Range(nodes,count*4)) return false;
    const U ownerTable = image+0x1426eac-Base;
    U sum = 0, largest = 0;
    for (U i=0; i<count; ++i) {
        const U slot = nodes+4*i, owner = Word(slot);
        if (!Range(owner,0x30) || Word(owner) != ownerTable || Word(owner+0x10) != manager)
            return false;
        const U n = Word(owner+0x28);
        if (n > Word(owner+0x24) || n > UINT32_MAX/4 || n >= Unknown-sum ||
            (n && !Range(Word(owner+0x2c),n*4)) || Word(owner+0x28) != n ||
            Word(owner) != ownerTable || Word(slot) != owner)
            return false;
        sum += n;
        if (n > largest) largest = n;
    }
    if (Word(manager+0xc8) != count || Word(manager+0xcc) != nodes || Word(self+0x54) != manager)
        return false;
    r.count1 = sum;
    r.count2 = largest;
    return true;
}
void Counts(Record& r, U self, const U* args) {
    r.count0 = r.count1 = r.count2 = UINT32_MAX;
    __try {
        switch (r.phase) {
        case EntityDisplay: // group counts, not entities or men
            r.count0 = Word(self+0x38); r.count1 = Word(self+0x48); r.count2 = Word(self+0x58); break;
        case EntityPublication: r.count0 = Word(self+0x18); break; // nullable slot range
        case Verlet:
            r.count0 = Word(self+0xf8); r.count1 = *reinterpret_cast<const volatile uint8_t*>(self+0x130); break;
        case BulkEffects:
            if (!EffectCounts(r,self)) r.flags = CountFault;
            break;
        case RegisteredSweep:
        case ShadowSweep: {
            const U offset = r.phase == RegisteredSweep ? 0x18 : 0x8dc;
            if (Range(self,offset+4)) {
                r.count0 = Word(self+offset);
                r.count1 = ViewTable(self);
            }
            if (r.count0 == UINT32_MAX || r.count1 == UINT32_MAX) r.flags = 1;
            break;
        }
        case Submission: // active-bin queue containers, not accepted meshes, draws or men
            if (Range(self,0x6c)) {
                r.count0 = Word(self+0x14);
                r.count1 = DescriptorSum(self,r.count0,r.phase);
            }
            r.count2 = ViewTable(args[0]);
            if (r.count1 == UINT32_MAX || r.count2 == UINT32_MAX) r.flags = 1;
            break;
        case ImpostorPublication: // reserved quads before the native exchange, not drawn vertices
            if (Range(self,0x88)) {
                r.count1 = Word(self+0x80);
                r.count0 = DescriptorSum(self,r.count1,r.phase);
            }
            if (r.count0 == UINT32_MAX) r.flags = 1;
            break;
        case QueueCleanup: // 11570D0 releases every bin, including those skipped by Submission.
            if (Range(self,0x3c)) {
                r.count0 = Word(self+0x34);
                r.count1 = DescriptorSum(self,r.count0,r.phase);
            }
            if (r.count1 == Unknown) r.flags = CountFault;
            break;
        case SpriteDispatch: {
            // 118914A reloads the renderer singleton, not the caller's ECX.
            r.count0 = args[0]; // native selector 0/1, before increment to mode 1/2
            const U renderer = Word(image+0x182eb14-Base);
            if (Range(renderer,0x69c10)) r.count1 = Word(renderer+0x69c0c);
            if (r.count1 == Unknown) r.flags = CountFault;
            break;
        }
        case BattleUiSprite: {
            if (!Range(self,0x9c)) { r.flags = CountFault; break; }
            const U root = Word(self-0x14+0xac);
            if (!root) break;
            if (Range(root,0x90)) r.count0 = Word(root+0x8c); // direct child span, not descendants
            if (r.count0 == Unknown) r.flags = CountFault;
            break;
        }
        }
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        if (r.phase != BulkEffects) r.count0 = UINT32_MAX;
        r.count1 = r.count2 = UINT32_MAX;
        r.flags = CountFault;
    }
}

U MeshWork(U mesh, U table, U& flags) {
    U offset;
    switch (table) {
    case 0x1425c14: offset = 0x60; break;  // impostor quads
    case 0x1426570: offset = 0x258; break; // particle quads
    case 0x1429034: offset = 0x6bc; break; // cloth triangles; +0x50 is the tripled vertex count
    case 0x142d6ec: case 0x142d828: offset = 0x80; break; // base vertices
    default: return Unknown;
    }
    __try {
        if (Range(mesh,offset+4)) {
            const U work = Word(mesh+offset);
            if (work != Unknown) return work;
        }
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
    flags |= CountFault;
    return Unknown;
}
void Add(U& total, U n, U& flags) {
    if (n >= Unknown-total) { total = Unknown; flags |= CountFault; }
    else total += n;
}
void Accumulate(const Scope& scope, uint64_t ticks, U attempts) {
    U i = 0;
    while (i < used && (rows[i].mesh != scope.table || rows[i].view != scope.view)) ++i;
    if (i == used) {
        if (used == sizeof(rows)/sizeof(rows[0])) { Fail(Capacity); return; }
        rows[used++] = {1,mainThread,0,scope.table,{}, {},0,scope.view,0,0,0,0,0};
    }
    auto& row = rows[i];
    row.flags |= scope.flags;
    row.ticks += ticks;
    Add(row.calls,1,row.flags);
    if (scope.work == Unknown) row.work = Unknown;
    else Add(row.work,scope.work,row.flags);
    if (attempts < scope.attempts) { row.attempts = Unknown; row.flags |= CountFault; }
    else Add(row.attempts,attempts-scope.attempts,row.flags);
}
// PUSHAD, EFLAGS, helper return, marker, then the untouched native stack.
// The extra pushed word at begin is consumed by the mesh acceptance call.
void __cdecl ObserveBatch(const U* s) {
    Scope& scope = *current;
    const bool begin = s[10] != 0;
    if (!scope.valid) return;
    if (scope.phase != Submission) { if (begin) Fail(Ambiguous); return; }
    const U* counter = s+11+(begin ? 6 : 5);
    if (begin) {
        if (scope.counter) {
            Fail(Unfinished | Ambiguous);
            scope.counter = nullptr;
            scope.valid = false;
            return;
        }
        const U table = s[6];
        if (!Range(table,4) || table-image > imageSize-4) {
            Fail(Ambiguous | CountFault);
            scope.valid = false;
            return;
        }
        scope.table = table-image+Base;
        scope.mesh = s[1];
        scope.descriptor = s[4];
        scope.counter = counter;
        scope.attempts = *counter;
        scope.nestedTicks = 0;
        scope.flags = 0;
        scope.work = MeshWork(scope.mesh,scope.table,scope.flags);
        QueryPerformanceCounter(&scope.begin);
    } else {
        LARGE_INTEGER end;
        QueryPerformanceCounter(&end);
        if (scope.counter != counter || scope.mesh != s[1] || end.QuadPart-scope.begin.QuadPart < scope.nestedTicks)
            Fail(Unfinished | Ambiguous);
        else Accumulate(scope,end.QuadPart-scope.begin.QuadPart-scope.nestedTicks,*counter);
        scope.counter = nullptr;
        scope.table = 0;
    }
}
__declspec(naked) void CaptureBatch() {
    __asm {
        pushfd
        pushad
        mov eax, fs:[24h]
        cmp eax, mainThread
        jne done
        cmp dword ptr [current], 0
        je done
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
        call ObserveBatch
        add esp, 8
        fxrstor [esp]
        mov eax, [ebp-4]
        mov fs:[34h], eax
        mov esp, ebp
    done:
        popad
        popfd
        ret 4
    }
}
U beginNext, endNext;
__declspec(naked) void BeginGate() {
    __asm {
        push 1
        call CaptureBatch
        mov edx, [ecx+0FCh]
        jmp dword ptr [beginNext]
    }
}
__declspec(naked) void EndGate() {
    __asm {
        push 0
        call CaptureBatch
        mov eax, [edi]
        mov ecx, edi
        mov eax, [eax+0Ch]
        jmp dword ptr [endNext]
    }
}

// The saved frame belongs to this invocation, including when a native phase nests another.
struct Cpu {
    uint8_t fx[512];
    U* regs; // PUSHAD, flags, envelope return, phase, native return, arguments
    U lastError;
};
static_assert(offsetof(Cpu,regs) == 512 && offsetof(Cpu,lastError) == 516);
__declspec(naked) void __cdecl CallBody(Cpu*, U, U) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        mov eax, [esp+20]
        mov ebx, [esp+28]
        mov esi, [eax+512]
        push eax
        push dword ptr [esp+28]
        cmp ebx, 3
        jb fewerThanThree
        push dword ptr [esi+56]
    fewerThanThree:
        cmp ebx, 2
        jb oneOrNone
        push dword ptr [esi+52]
    oneOrNone:
        test ebx, ebx
        jz restore
        push dword ptr [esi+48]
    restore:
        sub esp, 36
        mov edi, esp
        mov ecx, 9
        rep movsd
        mov edx, [eax+516]
        mov fs:[34h], edx
        fxrstor [eax]
        test ebx, ebx
        jz zeroArgs
        cmp ebx, 2
        je twoArgs
        cmp ebx, 3
        je threeArgs
        ja cdeclThree
        popad
        popfd
        call dword ptr [esp+4]
        jmp capture
    zeroArgs:
        popad
        popfd
        call dword ptr [esp]
        jmp capture
    twoArgs:
        popad
        popfd
        call dword ptr [esp+8]
        jmp capture
    threeArgs:
        popad
        popfd
        call dword ptr [esp+12]
        jmp capture
    cdeclThree:
        popad
        popfd
        call dword ptr [esp+12]
        lea esp, [esp+12]
    capture:
        pushfd
        pushad
        cld
        mov eax, [esp+40]
        fxsave [eax]
        mov edx, fs:[34h]
        mov [eax+516], edx
        mov edi, [eax+512]
        mov esi, esp
        mov ecx, 9
        rep movsd
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp, 48
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
void __cdecl Dispatch(Cpu* cpu);
__declspec(naked) void Envelope() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        mov [esp+512], ebp
        mov eax, fs:[34h]
        mov [esp+516], eax
        cld
        fninit
        push 1F80h
        ldmxcsr [esp]
        add esp, 4
        mov eax, esp
        push eax
        call Dispatch
        add esp, 4
        mov eax, [esp+516]
        mov fs:[34h], eax
        fxrstor [esp]
        mov esp, ebp
        popad
        popfd
        ret 4
    }
}
#define PHASE_GATE(name, phase, bytes) \
    __declspec(naked) void name() { __asm push phase __asm call Envelope __asm ret bytes }
PHASE_GATE(PublicationGate, EntityPublication, 4)
PHASE_GATE(EffectsGate, BulkEffects, 8)
PHASE_GATE(UpdateGate, BattleUiUpdate, 4)
PHASE_GATE(DisplayGate, BattleUiDisplay, 4)
PHASE_GATE(RendererGate, Renderer, 0)
PHASE_GATE(PresentGate, DelayedPresent, 0)
PHASE_GATE(PreparationGate, ViewPreparation, 0)
PHASE_GATE(RegisteredGate, RegisteredSweep, 0)
PHASE_GATE(ShadowGate, ShadowSweep, 0)
PHASE_GATE(SubmissionGate, Submission, 4)
PHASE_GATE(ImpostorGate, ImpostorPublication, 4)
PHASE_GATE(CleanupGate, QueueCleanup, 0)
PHASE_GATE(SpriteGate, SpriteDispatch, 4)
PHASE_GATE(ListenerGate, BattleUiSprite, 8)
// Internal envelope tags only, never emitted as ID1 phases.
enum : U { UploadCall = BattleUiSprite+1, CopyCall };
PHASE_GATE(CopyGate, CopyCall, 0)
#undef PHASE_GATE
U nativeUpload;
static_assert(offsetof(Scope,table) == 16);
__declspec(naked) void UploadGate() {
    __asm {
        pushfd
        push eax
        mov eax, fs:[24h]
        cmp eax, mainThread
        jne forward
        mov eax, current
        test eax, eax
        jz forward
        cmp dword ptr [eax+16], 01429034h
        jne forward
        pop eax
        popfd
        push UploadCall
        call Envelope
        ret 12
    forward:
        pop eax
        popfd
        jmp dword ptr [nativeUpload]
    }
}

struct Pin {
    U slot, native;
    void (*gate)(); // Null: validate only (existing owner or read-only dependency).
    uint8_t bytes[12];
    U prefix = 12, absolute = 0; // optional relocated operand immediately following the prefix
    bool direct = false;
    U suffix = 0; // bytes[prefix..] after the relocated operand
    bool owned = false, dirty = false;
};
constexpr Pin Registered(U slot) {
    return {slot,0x1143360,RegisteredGate,{0x56,0x57,0x8b,0xf9,0x8b,0x77,0x1c,0x8b,0x47,0x18,0x8d,0x04}};
}
Pin pins[] = {
    {0x1340aac, 0x770450, nullptr,         {0x55,0x8b,0xec,0x83,0xe4,0xf0,0x81,0xec,0x24,0x02,0x00,0x00}},
    {0x1340aa8, 0x79fe50, PublicationGate, {0x83,0xec,0x1c,0x56,0x8b,0xf1,0x57,0x8a,0x86,0x29,0x02,0x00}},
    {0x1341178, 0x779e60, nullptr,         {0x83,0xec,0x14,0x53,0x8b,0xd9,0x55,0x56,0x57,0x80,0xbb,0x30}},
    {0x1426e44,0x1247e40, EffectsGate,     {0x8b,0x49,0x54,0x85,0xc9,0x74,0x15,0xff,0x74,0x24,0x08,0xf3}},
    {0x132dce4, 0x5e2ad0, UpdateGate,      {0x83,0xec,0x1c,0x53,0x8b,0xd9,0x55,0x56,0x57,0x8d,0x4b,0xe8}},
    {0x132dce0, 0x5c5bb0, DisplayGate,     {0x83,0xec,0x30,0x53,0x8b,0x5c,0x24,0x38,0x56,0x57,0x8b,0xf9}},
    {0x140ce78,0x1163530, RendererGate,    {0x53,0x56,0x8b,0xf1,0xe8,0xf7,0x5c,0x02,0x00,0x8b,0xce,0xe8}},
    {0x1188680,0x1188aa0, PresentGate,     {0x83,0xec,0x10,0x56,0x57,0x8b,0xf9,0x8b,0x0d},9,0x182eb18,true},
    {0x11886be,0x1188f40, PreparationGate, {0x83,0xec,0x68,0x56,0x8b,0xf1,0x57,0x8b,0x7e,0x18,0x85,0xff},12,0,true},
    Registered(0x140b3f0),
    {0x140b900,0x11433b0, ShadowGate,      {0x83,0xec,0x0c,0x55,0x8b,0xe9,0x8b,0x0d},8,0x182eb14},
    {0x1188e64,0x1193db0, SubmissionGate,  {0x83,0xec,0x70,0x53,0x55,0x56,0x8b,0xf1,0xb9},9,0x1832d18,true},
    {0x1425ef8,0x1248db0, ImpostorGate,    {0x56,0x8b,0xf1,0x57,0x33,0xff,0x39,0xbe,0x80,0x00,0x00,0x00}},
    {0x1188e6f,0x11570d0, CleanupGate,     {0x51,0x53,0x8b,0xd9,0x55,0x33,0xed,0x39,0x6b,0x34,0x76,0x3f},12,0,true},
    {0x1188ea3,0x1189120, SpriteGate,      {0x53,0x55,0x56,0x57,0x68,0x68,0x00,0xff,0xff,0xff},5,0x14171e4,true,5},
    {0x132dd18, 0xdb2100, ListenerGate,    {0x56,0x8b,0xf1,0x8b,0x86,0xc4,0x00,0x00,0x00,0x8b,0x48,0x24}},
    {0x11b0924,0x11b0760, UploadGate,      {0x83,0xec,0x18,0x53,0x55,0x56,0x57,0x8b,0x7c,0x24,0x2c,0x8b},12,0,true},
    {0x1204c52,0x12a3480, CopyGate,        {0x57,0x56,0x8b,0x74,0x24,0x10,0x8b,0x4c,0x24,0x14,0x8b,0x7c},12,0,true},
    Registered(0x1412f20), Registered(0x142ce60), // FX views share the primary sweep gate and target.
    // Read-only identities for the standard cloth materialization chain.
    {0x1429138,0x12405c0,nullptr,{0x8b,0xd1,0x8b,0x8a,0x5c,2,0,0,0xff,0xb2,0xbc,6}},
    {0x142913c,0x1204c40,nullptr,{0x8b,0x44,0x24,0x0c,0xc1,0xe0,5,0x50,0xff,0xb1,0xb8,6}},
    {0x1409068,0x11696f0,nullptr,{0x83,0xec,0x18,0x53,0x8b,0x99,0xc0,0xfb,0xff,0xff,0x55,0x56}},
    {0x1428f1c,0x1205520,nullptr,{0x8b,0x54,0x24,4,0x53,0x55,0x56,0x8b,2,0x8b,0x72,4}},
    {0x14173bc,0x1183540,nullptr,{0x53,0x8b,0x5c,0x24,0x0c,0x55,0x8b,0x6c,0x24,0x14,0x57,0x8b}},
    {0x1341138,0x78cb40, nullptr,{0x83,0xec,0x30,0x8b,0x54,0x24,0x34,0x56,0x8b,0xf1,0x89,0x54}},
    {0x1429078,0x4a4190, nullptr,{0x8b,0x41,0x50,0xc3},4},
    {0x1429080,0x47af90, nullptr,{0xb8,1,0,0,0,0xc3},6},
    {0x1429084,0x124df20,nullptr,{0x8d,0x81,0xa4,6,0,0,0xc2,4,0},9},
    {0x14290d0,0x447880, nullptr,{0xb0,1,0xc3},3},
    {0x14290e8,0x447880, nullptr,{0xb0,1,0xc3},3},
    {0x1428f10,0x4e74c0, nullptr,{0x8b,0x41,0x14,0xc3},4},
    // Direct dependencies of AL success: wrapper Unlock and HRESULT handling.
    {0,0x11b08ad,nullptr,{0x8b,0x0b,0xe8,0x7c,0xc7,0xff,0xff,0x84,0xc0,0x75,0x0c},11,0,true},
    {0,0x11ad030,nullptr,{0x56,0x8b,0xf1,0x83,0x7e,0x20,0,0x75,0x40},9,0,true},
    {0,0x11ad044,nullptr,{0x8b,0x46,0x10,0x50,0x8b,8,0xff,0x51,0x30,0x85,0xc0,0x79},12,0,true},
    {0,0x115fcc0,nullptr,{0x8b,0x44,0x24,4,0x85,0xc0,0x78,3,0xb0,1,0xc3,0x3d},12,0,true}
};
constexpr U PinCount = sizeof(pins) / sizeof(pins[0]);
static_assert(PinCount == CopyCall + 2 + 16);

bool Enter() {
    LONG n = admission;
    while (n >= 0) {
        const LONG prior = InterlockedCompareExchange(&admission, n+1, n);
        if (prior == n) return true;
        n = prior;
    }
    return false;
}
U ViewMask(U view) {
    switch (view) {
    case 0x140b38c: return 1;
    case 0x140b89c: return 2;
    case 0x140d73c: return 4;
    case 0x1410958: return 8;
    default: return 0x80000000;
    }
}
bool Identify(Upload& upload, const U* s) {
    auto& w = *witness;
    auto& id = upload.id;
    __try {
        id.mesh = s[12]; id.adapter = s[13]; id.stream = s[14];
        if (id.mesh != current->mesh || !Range(id.mesh,0x6c0) || Word(id.mesh) != image+0x1429034-Base ||
            !Range(current->descriptor,12) || Word(current->descriptor+8) != id.mesh) {
            w.row.flags |= Unfinished;
            return false;
        }
        id.vertices = Word(id.mesh+0x50);
        id.source = Word(id.mesh+0x6b8);
        const U index = Word(id.mesh+0x260);
        if (index >= sizeof(w.slots)/sizeof(w.slots[0])) { w.row.flags |= CountFault; return false; }
        auto& slot = w.slots[index];
        upload.slot = &slot;
        if (slot.epoch != w.epoch) {
            slot.epoch = w.epoch;
            slot.owner = id.mesh;
            slot.valid = slot.collision = false;
        } else if (slot.owner != id.mesh) {
            slot.collision = true;
            Add(w.row.collisions,1,w.row.flags);
        }
        id.provider = Word(id.mesh+0x25c);
        // At 11B0924 EBP is the vertex buffer, [EBP] the first stream;
        // EDI is the stream index. Mesh +264/+6A4 are the two adapter VTs.
        if (slot.collision || !Range(id.provider,4) || Word(id.provider) != image+0x1341138-Base ||
            id.adapter != id.mesh+0x6a4 || Word(id.adapter) != image+0x140905c-Base ||
            Word(id.adapter+4) != id.mesh || Word(id.mesh+0x264) != image+0x1428f10-Base ||
            Word(id.mesh+0x278) != 32 || s[0] || !Range(s[2],4) || Word(s[2]) != id.stream ||
            !Range(id.stream,0x1c) || !id.vertices || id.vertices > UINT32_MAX/32 ||
            !Range(id.source,id.vertices*32)) return false;
        id.offset = Word(id.stream+4); id.stride = Word(id.stream+8);
        id.wrapper = Word(id.stream);
        if (id.offset || id.stride != 32 || !Range(id.wrapper,0x28) ||
            Word(id.wrapper) != image+0x141738c-Base) return false;
        id.resource = Word(id.wrapper+0x10);
        id.initialized = Word(id.wrapper+0x18);
        return id.resource && id.initialized >= id.vertices*32 && Word(id.wrapper+0x14) == id.initialized &&
            !Word(id.wrapper+0x20) && (Word(id.wrapper+0xc)&0xff) && (Word(id.wrapper+0x24)&0xff00);
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        w.row.flags |= CountFault;
        return false;
    }
}
void FinishUpload(Upload& u, bool ok) {
    auto& w = *witness;
    auto& r = w.row;
    const auto& id = u.id;
    uint64_t ticks = 0;
    if (!(r.flags & Validation)) {
        LARGE_INTEGER end;
        QueryPerformanceCounter(&end);
        ticks = end.QuadPart-u.start.QuadPart;
        r.ticks += ticks;
    }
    if (!ok) Add(r.failures,1,r.flags);
    else if (!u.copies) Add(r.early,1,r.flags);
    if (u.copies && (u.copies != 1 || !u.matched)) Add(r.mismatches,1,r.flags);
    const bool prior = u.slot && u.slot->valid;
    if (u.slot) u.slot->valid = false; // A failed DISCARD cannot preserve a previous candidate.
    __try {
        if (!ok || !u.qualified || !u.matched || u.copies != 1 || (r.flags & (CountFault|Unfinished|Outside)) ||
            Word(id.stream) != id.wrapper || Word(id.stream+4) != id.offset || Word(id.stream+8) != id.stride ||
            Word(id.stream+0xc) != id.vertices*32 || Word(id.stream+0x10) != 1 ||
            Word(id.wrapper+0x10) != id.resource || Word(id.wrapper+0x20) ||
            Word(id.wrapper+0x18) != id.initialized || Word(id.mesh+0x6b8) != id.source ||
            Word(id.mesh+0x25c) != id.provider || Word(id.mesh+0x50) != id.vertices ||
            Word(id.adapter+4) != id.mesh || Word(id.mesh+0x260) != static_cast<U>(u.slot-w.slots)) {
            Add(r.unqualified,1,r.flags);
            if (w.sampled && u.slot == w.sampled) { w.sampled = nullptr; ++r.skipped; }
            return;
        }
        auto& slot = *u.slot;
        const U bytes = id.vertices*32;
        Add(r.copies,1,r.flags);
        r.bytes += bytes;
        if (prior && !memcmp(&slot.id,&id,sizeof(id))) {
            Add(r.repeats,1,r.flags);
            r.repeatViews |= u.view;
            r.repeatTicks += ticks;
            r.repeatBytes += bytes;
            if (w.sampled == &slot) {
                Add(r.samples,1,r.flags);
                if (memcmp(w.sample,reinterpret_cast<const void*>(id.source),bytes)) Add(r.different,1,r.flags);
            }
            slot.valid = true;
            return;
        }
        if (prior) {
            Add(r.changes,1,r.flags);
            Add(r.unqualified,1,r.flags);
            if (w.sampled == &slot) { w.sampled = nullptr; ++r.skipped; }
        } else {
            Add(r.first,1,r.flags);
            if ((r.flags & Validation) && w.ordinal++ == w.selected) {
                if (bytes > sizeof(w.sample)) ++r.skipped;
                else {
                    memcpy(w.sample,reinterpret_cast<const void*>(id.source),bytes);
                    w.sampled = &slot;
                }
            }
        }
        slot.id = id; // The most recent successful write, even when the identity changed.
        slot.valid = true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        r.flags |= CountFault;
        Add(r.unqualified,1,r.flags);
    }
}
// Both gates run inside the selected thread's admitted scope. A bare native
// call (including one fetched across shutdown) never dereferences the witness.
void ObserveUpload(Cpu* cpu, U body, U phase) {
    const U* s = cpu->regs;
    const U shape = phase == UploadCall ? 3 : 4; // RET 12 / cdecl
    if (GetCurrentThreadId() != mainThread || !current) { CallBody(cpu,body,shape); return; }
    auto& w = *witness;
    auto& r = w.row;
    if (phase == CopyCall) {
        auto* u = w.pending;
        if (!u) {
            Add(r.mismatches,1,r.flags);
            r.flags |= Unfinished;
        } else Add(u->copies,1,r.flags);
        CallBody(cpu,body,shape);
        if (u) u->matched = s[12] && s[7] == s[12] && s[13] == u->id.source &&
            u->id.vertices <= UINT32_MAX/32 && s[14] == u->id.vertices*32;
        return;
    }
    Add(r.calls,1,r.flags);
    const U view = ViewMask(current->view);
    r.views |= view;
    if (w.pending || !current->valid || !current->counter || current->phase != Submission || current->depth != 1) {
        r.flags |= Unfinished;
        Add(r.unqualified,1,r.flags);
        CallBody(cpu,body,shape);
        return;
    }
    Upload upload{};
    upload.view = view;
    upload.qualified = Identify(upload,s);
    w.pending = &upload;
    if (!(r.flags & Validation)) QueryPerformanceCounter(&upload.start);
    __try {
        CallBody(cpu,body,shape);
    } __finally {
        w.pending = nullptr;
        if (AbnormalTermination()) {
            r.flags |= Unfinished;
            Add(r.failures,1,r.flags);
            Add(r.unqualified,1,r.flags);
            if (upload.slot) upload.slot->valid = false;
        } else FinishUpload(upload,(s[7]&0xff) != 0);
    }
}
void __cdecl Dispatch(Cpu* cpu) {
    const U* s = cpu->regs;
    const U phase = s[10];
    const Pin& pin = pins[phase-1];
    const U body = pin.gate ? image + pin.native - Base : s[14];
    if (phase == UploadCall || phase == CopyCall) { ObserveUpload(cpu,body,phase); return; }
    const U args = (phase >= Renderer && phase <= ShadowSweep) || phase == QueueCleanup ? 0 :
        phase == BulkEffects || phase == BattleUiSprite ? 2 : 1;
    const bool entered = Enter();
    Record r;
    Scope scope;
    const bool record = entered && GetCurrentThreadId() == mainThread &&
        (phase != BattleUiSprite || spriteDepth) && Enabled();
    if (record) {
        r.version = 1; r.phase = phase; r.tid = mainThread; r.flags = 0;
        Counts(r, s[6], s+12);
        if (phase == Renderer || phase == Submission) Open(scope,r);
        if (phase == SpriteDispatch) ++spriteDepth;
        QueryPerformanceCounter(&r.begin);
    }
    __try {
        CallBody(cpu, body, args);
    } __finally {
        if (record) {
            if (phase == SpriteDispatch) --spriteDepth;
            if (AbnormalTermination()) CompleteAbnormal(r);
            else Complete(r, false);
        }
        if (entered) InterlockedDecrement(&admission);
    }
}

bool Page(U base, U address, DWORD protection) {
    MEMORY_BASIC_INFORMATION m{};
    return VirtualQuery(reinterpret_cast<void*>(address), &m, sizeof(m)) && m.State == MEM_COMMIT &&
        m.AllocationBase == reinterpret_cast<void*>(base) && !(m.Protect & PAGE_GUARD) && (m.Protect & protection);
}
constexpr DWORD Executable = PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY | PAGE_EXECUTE_READWRITE;
struct CodeSite {
    U va, size;
    uint8_t stock[7];
    void (*gate)();
    U* next;
    bool owned = false, flush = false;
    DWORD protection = 0;
};
CodeSite Direct(const Pin& pin, U alias = 0) {
    CodeSite site{alias ? alias : pin.slot,5,{0xe8},pin.gate,nullptr};
    const U rel = pin.native-site.va-5;
    memcpy(site.stock+1,&rel,4);
    return site;
}
// All six queue calls load ECX from 182EB24 and push the view (EDI in the
// main path, ESI elsewhere). The inline mesh loop is shared by all of them.
CodeSite sites[] = {
    Direct(pins[Submission-1],0x114be5f), Direct(pins[Submission-1],0x114c54d),
    Direct(pins[Submission-1],0x11634ff), Direct(pins[Submission-1],0x116dd8d),
    Direct(pins[DelayedPresent-1]), Direct(pins[ViewPreparation-1]), Direct(pins[Submission-1]),
    Direct(pins[QueueCleanup-1]), Direct(pins[SpriteDispatch-1]), Direct(pins[SpriteDispatch-1],0x1188eda),
    {0x1193eda,6,{0x8b,0x91,0xfc,0,0,0},BeginGate,&beginNext},
    {0x1194873,7,{0x8b,0x07,0x8b,0xcf,0x8b,0x40,0x0c},EndGate,&endNext},
    Direct(pins[Submission-1],0x119493f),
    Direct(pins[UploadCall-1]), Direct(pins[CopyCall-1])
};
constexpr U SiteCount = sizeof(sites)/sizeof(sites[0]);
// Frozen whole-instruction transaction. In particular 1194873 spans three
// instructions, so a thread between them must refuse publication and rollback.
U SwapCode(bool install) {
    uint8_t patch[SiteCount][7]{};
    bool selected[SiteCount]{};
    U any = 0;
    for (U i=0; i<SiteCount; ++i) {
        const auto& site = sites[i];
        if (!install && !site.owned && !site.protection && !site.flush) continue;
        any = site.va;
        patch[i][0] = site.next ? 0xe9 : 0xe8;
        const U rel = reinterpret_cast<U>(site.gate)-(image+site.va-Base)-5;
        memcpy(patch[i]+1,&rel,4);
        patch[i][5] = patch[i][6] = 0x90;
    }
    if (!any) return 0;
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{})) return any;
    for (U i=0; i<peers.count; ++i) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i],&context)) return any;
        for (const auto& site : sites) {
            const U address = image+site.va-Base;
            if (context.Eip > address && context.Eip < address+site.size) return site.va;
        }
    }
    U refused = 0;
    for (U i=0; i<SiteCount; ++i) {
        auto& site = sites[i];
        if (!install && !site.owned) continue;
        const U address = image+site.va-Base;
        if (!Page(image,address,Executable)) return site.va;
        auto* code = reinterpret_cast<void*>(address);
        if (!install && !memcmp(code,site.stock,site.size)) site.owned = false;
        else if (memcmp(code,install ? site.stock : patch[i],site.size)) {
            if (install) return site.va;
            refused = site.va; // A foreign replacement must survive rollback.
        } else selected[i] = true;
    }
    bool ready = true;
    U writablePage = 0;
    for (U i=0; i<SiteCount; ++i) if (selected[i]) {
        auto& site = sites[i];
        // Sites are in VA order. Protect each x86 page once, even when three
        // CALLs share it, so a failed restore retains only its true protection.
        const U page = site.va & ~0xfffu;
        if (page == writablePage) continue;
        writablePage = page;
        DWORD old;
        if (!VirtualProtect(reinterpret_cast<void*>(image+site.va-Base),site.size,PAGE_EXECUTE_READWRITE,&old)) {
            refused = site.va; ready = false; break;
        }
        if (!site.protection) site.protection = old;
    }
    if (ready) for (U i=0; i<SiteCount; ++i) if (selected[i]) {
        auto& site = sites[i];
        memcpy(reinterpret_cast<void*>(image+site.va-Base),install ? patch[i] : site.stock,site.size);
        site.owned = install;
        site.flush = true;
    }
    for (U i=SiteCount; i; --i) {
        auto& site = sites[i-1];
        auto* code = reinterpret_cast<void*>(image+site.va-Base);
        DWORD old;
        if (site.flush && FlushInstructionCache(GetCurrentProcess(),code,site.size)) site.flush = false;
        if (site.protection && VirtualProtect(code,site.size,site.protection,&old)) site.protection = 0;
        if (site.flush || site.protection) refused = site.va;
    }
    return refused;
}
bool Swap(Pin& pin, bool install) {
    auto* slot = reinterpret_cast<volatile LONG*>(image + pin.slot - Base);
    const LONG native = image + pin.native - Base, gate = reinterpret_cast<LONG>(pin.gate);
    DWORD old;
    bool ok = true;
    if (install || pin.owned) {
        const LONG expected = install ? native : gate;
        if (!Page(image, image + pin.slot - Base, pin.dirty ? PAGE_READWRITE : PAGE_READONLY)) return false;
        const LONG current = *slot;
        if (!install && current == native) pin.owned = false;
        else if (current != expected) ok = false;
        else {
            if (!VirtualProtect(const_cast<LONG*>(slot), 4, PAGE_READWRITE, &old)) return false;
            pin.dirty = true;
            const LONG prior = InterlockedCompareExchange(slot, install ? gate : native, expected);
            ok = prior == expected || (!install && prior == native);
            if (ok) pin.owned = install;
        }
    }
    if (pin.dirty && VirtualProtect(const_cast<LONG*>(slot), 4, PAGE_READONLY, &old)) pin.dirty = false;
    return ok && !pin.dirty;
}
} // namespace

__declspec(naked) void __fastcall InvokeOwner(void*, void*, U, Phase, Body) {
    __asm {
        push dword ptr [esp+8]
        call Envelope
        ret 12
    }
}
bool Requested() {
    wchar_t value[2];
    return GetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", value, 2) == 1 && value[0] == L'1';
}
bool Active() { return admission >= 0; }
U ClothGate(U base, U site) {
    if (!Active() || image != base) return 0;
    const auto& renderer = pins[Renderer-1];
    if (site == renderer.slot && renderer.owned) return reinterpret_cast<U>(renderer.gate);
    if (site == pins[UploadCall-1].slot || site == pins[CopyCall-1].slot) {
        for (const auto& call : sites)
            if (call.va == site && call.owned) return reinterpret_cast<U>(call.gate);
    }
    return 0;
}
U Start(U base, U size, U tid) {
    if (!base || !tid || (image && (image != base || imageSize != size)) || provider ||
        admission != Closed) return ERROR_INVALID_PARAMETER;
    for (const auto& site : sites) {
        const U address = base+site.va-Base;
        if (site.owned || site.protection || site.flush || size < site.va-Base+site.size ||
            !Page(base,address,Executable) || memcmp(reinterpret_cast<void*>(address),site.stock,site.size)) return site.va;
    }
    for (const auto& pin : pins) {
        const U slot = base + pin.slot - Base, native = base + pin.native - Base;
        if (!pin.direct && (pin.owned || pin.dirty || size < pin.slot-Base+4 ||
            !Page(base,slot,PAGE_READONLY) || Word(slot) != native)) return pin.slot;
        if (size < pin.native-Base+pin.prefix+(pin.absolute ? 4 : 0)+pin.suffix || !Page(base,native,Executable) ||
            memcmp(reinterpret_cast<const void*>(native),pin.bytes,pin.prefix) ||
            (pin.absolute && Word(native+pin.prefix) != base+pin.absolute-Base) ||
            (pin.suffix && memcmp(reinterpret_cast<const void*>(native+pin.prefix+4),pin.bytes+pin.prefix,pin.suffix)))
            return pin.native;
    }
    witness = static_cast<Witness*>(VirtualAlloc(nullptr,sizeof(Witness),MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if (!witness) return GetLastError();
    const U error = EventRegister(&Provider, nullptr, nullptr, &provider);
    if (error) {
        provider = 0;
        VirtualFree(witness,0,MEM_RELEASE);
        witness = nullptr;
        return error;
    }
    if (!image) { // Pinned even across Stop, including fetched-but-not-entered gates.
        image = base; imageSize = size;
        nativeUpload = image+pins[UploadCall-1].native-Base;
        for (const auto& site : sites) if (site.next) *site.next = image+site.va-Base+site.size;
    }
    mainThread = tid;
    for (auto& pin : pins) if (!pin.direct && pin.gate && !Swap(pin, true)) {
        const U refused = Stop();
        return refused ? refused : pin.slot;
    }
    if (const U site = SwapCode(true)) {
        const U refused = Stop();
        return refused ? refused : site;
    }
    InterlockedExchange(&admission, 0);
    return 0;
}
U Stop() {
    InterlockedOr(&admission, Closed);
    const ULONGLONG deadline = GetTickCount64()+15000;
    while (admission != Closed) {
        if (GetTickCount64() >= deadline) return ERROR_TIMEOUT;
        Sleep(1);
    }
    if (witness) {
        VirtualFree(witness,0,MEM_RELEASE);
        witness = nullptr;
    }
    U refused = SwapCode(false);
    for (U i = PinCount; i; --i) {
        auto& pin = pins[i-1];
        if (!pin.direct && (pin.owned || pin.dirty) && !Swap(pin, false)) refused = pin.slot;
    }
    if (provider) {
        const U error = EventUnregister(provider);
        if (error) return error;
        provider = 0;
    }
    return refused;
}
#ifdef KNTWR_FRAME_PHASE_ORACLE
void ObserveForTest(Observer observer) { observe = observer; }
bool EnabledForTest() { return Enabled(); }
#endif
}
