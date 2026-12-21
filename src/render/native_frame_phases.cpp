#include "native_frame_phases.h"
#include "native_impostor_draw.h"
#include "../core/kntwr_entry_patch.h"
#include <windows.h>
#include <bcrypt.h>
#include <evntprov.h>
#include <intrin.h>
#include <initializer_list>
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
const EVENT_DESCRIPTOR ReuseSummary = {4,1,0,4,0,0,1};
const EVENT_DESCRIPTOR WriterSummary = {5,1,0,4,0,0,1};
const EVENT_DESCRIPTOR ConstantSummary = {6,1,0,4,0,0,1};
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

bool Enabled(const EVENT_DESCRIPTOR& descriptor = Completion) {
#ifdef KNTWR_FRAME_PHASE_ORACLE
    if (observe) return true;
#endif
    return EventEnabled(provider, &descriptor) != FALSE;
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
    U phase, view, depth, table, viewObject;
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

// ID4 is passive. Production shares its lifetime checks, not its sampling
// storage or events. ID6 below is an independent opt-in CPU-shadow census.
struct ReuseRecord {
    U version, tid, sequence, flags;
    LARGE_INTEGER begin, end;
    U period, ordinal, calls, first, repeats, equal, different, unknown, strict, disjoint;
    U overlap, discard, lifecycle, binding, writer, failure, capacity, scope;
    U locks, unlocks, successful, meshes, scratchUsed, reserved;
    uint64_t bytes, repeatBytes, equalBytes, strictBytes, disjointBytes, differentBytes, unknownBytes, scratchCapacity;
};
static_assert(sizeof(ReuseRecord) == 192 && offsetof(ReuseRecord,period) == 32 &&
              offsetof(ReuseRecord,bytes) == 128 && offsetof(ReuseRecord,scratchCapacity) == 184);
// ID5 counts (intervening +2C attempt, first reference) associations, not
// device traffic. Commit each association only at that mesh's next pre-fill.
struct WriterKey {
    U lockSite, writerSite, target, meshVT, providerVT;
};
struct WriterCounts {
    U calls, writerCalls, completed, unproven, discard, overlap, lifecycle, cursor;
    U failed, unknown, affected, reserved;
    uint64_t bytes, completedBytes;
};
struct WriterRecord {
    U version, tid, sequence, flags;
    LARGE_INTEGER begin, end;
    U ordinal, index, count;
    WriterKey key;
    WriterCounts totals;
};
static_assert(sizeof(WriterRecord) == 128 && offsetof(WriterRecord,key) == 44 &&
              offsetof(WriterRecord,totals) == 64 && offsetof(WriterCounts,bytes) == 48);
constexpr U WriterLimit = 64, Unresolved = 1, OverflowKey = 2, BadInterval = 4, Mixed = 8;
constexpr U Sample = 1, Period = 16, Scratch = 16*1024*1024;

// ID6 is independent of the production reuse decision. Only the admitted
// outer main-thread Renderer owns the row. Never retain a constant value.
struct ConstantBin {
    U observedCalls, observedVectors, comparedCalls, comparedVectors, wholeEqualCalls, wholeEqualVectors;
};
struct ConstantRecord {
    U version, tid, sequence, flags;
    LARGE_INTEGER begin, end;
    U ordinal, period, seed, observedCalls, observedVectors, zeroCalls;
    U foreignTid, foreignDevice, otherRoute, recording, invalid, fault, unlockedCalls;
    U eligibleCalls, eligibleVectors, randomSkipCalls, randomSkipVectors, budgetSkipCalls, budgetSkipVectors;
    U comparedCalls, comparedVectors, wholeEqualCalls, wholeEqualVectors;
    U equalPrefix, equalSuffix, equalInterior, changedVectors, changedRuns, oneRunCalls;
    U minStart, maxEnd, maxCount;
    ConstantBin bins[8];
};
static_assert(sizeof(ConstantRecord) == 352 && offsetof(ConstantRecord,ordinal) == 32 &&
              offsetof(ConstantRecord,bins) == 160);
constexpr U VectorBudget = 262144;
ConstantRecord constants;
U d3d9, constantNext, constantDevice, randomState, constantEpoch;
volatile LONG constantWindow; // high word: nonzero interval tag; low word: foreign arrivals

void OpenConstants(U ordinal) {
    if (!Enabled(ConstantSummary)) return;
    auto& r = constants;
    r = {};
    r.version = 1;
    r.tid = mainThread;
    r.ordinal = ordinal;
    r.period = Period;
    r.minStart = Unknown;
    QueryPerformanceCounter(&r.begin);
    if (ordinal % Period) return;
    r.flags = Sample;
    r.seed = randomState = ordinal*0x9e3779b9u;
    constantDevice = 0;
    constantEpoch = constantEpoch%0xffff + 1;
    InterlockedExchange(&constantWindow,LONG(constantEpoch<<16));
}
void CloseConstants() {
    auto& r = constants;
    if (!r.begin.QuadPart) return;
    if (r.flags & Sample) {
        r.foreignTid = U(InterlockedExchange(&constantWindow,0)) & 0xffff;
        if (r.foreignTid) r.flags |= Ambiguous;
        if (r.foreignTid == 0xffff) r.flags |= Capacity;
    }
    QueryPerformanceCounter(&r.end);
    if (failedFlags & (Unfinished|Ambiguous)) r.flags |= Unfinished;
    Emit(ConstantSummary,r);
    r.begin.QuadPart = 0;
}
enum Rejection : U { Overlap=1, Discard=2, Lifetime=4, Binding=8, Writer=16, Failure=32, Full=64, ScopeLoss=128 };
struct Identity {
    U mesh, group, source, count, capacity, length, maxQuads, descriptor, vb, ib, stream, ring;
};
struct Span {
    U resource, pages, page, size, offset, bytes, cursor;
};
struct IndexSpan {
    U wrapper, resource, offset, capacity;
};
struct Reference {
    Identity key;
    Span span;
    IndexSpan indices;
    U snapshot, rejected, generation, attemptReasons;
    bool intervened, associated;
    uint64_t pending;
};
struct Fill {
    Scope* scope;
    Reference* ref;
    Identity key;
    Span span;
    U rejected, completed, pending;
    bool repeat, intervened, exact, different, copied, uploaded, bound, indexed, drew;
};
struct Auxiliary {
    U mesh, stream, vb, source, vertices;
};
struct Attempt {
    U ring, bytes, output, map;
    Auxiliary aux;
    Span span;
    bool recognized, locked, wrote, unlocking;
    const U *stack, *callback;
    WriterKey key;
    U callbacks;
    bool mixed, returned;
};
struct Reuse {
    ReuseRecord row;
    U manager, groups, count, owner, ordinal, view, generations, rangeCount, taskCount;
    bool published, generating, dispatched, needsDispatch;
    LONG epoch;
    Fill fill;
    Attempt attempt;
    Reference refs[128];
};
struct Samples {
    U writerCount;
    WriterRecord writers[WriterLimit];
    WriterCounts pending[128][WriterLimit]; // Initialized lazily via Reference::pending.
    uint8_t scratch[Scratch];
};
Reuse* reuse;
Samples* samples;
Reuse guard;
U guardTable, hits, nativeFailures;
uint64_t avoided;
volatile LONG production;
volatile LONG receiptSequence;
volatile U receipt[ReuseWords] = {1};
bool Production() { return reuse == &guard; }
void PublishReuse() {
    const auto& r = guard.row;
    InterlockedIncrement(&receiptSequence);
    // Commit once per outer Renderer. Calls counts actual true-vfill
    // requests; unsupported excludes the first full copy of each mesh.
    receipt[ReuseRenderers] = receipt[ReuseRenderers]+1;
    receipt[ReuseCalls] = receipt[ReuseCalls]+r.calls;
    receipt[ReuseHits] = receipt[ReuseHits]+hits;
    receipt[ReuseNativeFills] = receipt[ReuseNativeFills]+r.calls-hits;
    receipt[ReuseUnsupported] = receipt[ReuseUnsupported]+r.calls-hits-r.first;
    receipt[ReuseInvalidated] = receipt[ReuseInvalidated]+!!(r.calls && (r.flags || r.binding || r.overlap ||
        r.discard || r.lifecycle || r.writer || r.failure || r.scope || r.capacity));
    receipt[ReuseFailures] = receipt[ReuseFailures]+nativeFailures;
    const uint64_t bytes = (uint64_t(receipt[ReuseBytesHi])<<32) + receipt[ReuseBytesLo] + avoided;
    receipt[ReuseBytesLo] = U(bytes);
    receipt[ReuseBytesHi] = U(bytes>>32);
    receipt[ReuseDiscards] = receipt[ReuseDiscards]+r.discard;
    receipt[ReuseOverlaps] = receipt[ReuseOverlaps]+r.overlap;
    receipt[ReuseUnknownWriters] = receipt[ReuseUnknownWriters]+r.writer;
    receipt[ReuseSourceInvalidations] = receipt[ReuseSourceInvalidations]+(r.calls ? r.scope : 0);
    InterlockedIncrement(&receiptSequence);
}
// Worker probes never touch the main-thread witness, including across Stop.
volatile LONG armed, foreignEpoch;
void CloseFill();
void FinishReuse(const Record& r, bool emit);
void RefuseScope() {
    auto& r = reuse->row;
    r.flags |= Outside;
    ++r.scope;
}
void OpenReuse() {
    auto& t = *reuse;
    t.row = {};
    t.row.version = 1;
    t.row.tid = mainThread;
    t.row.period = Period;
    t.row.ordinal = ++t.ordinal;
    if (provider && Production()) OpenConstants(t.ordinal);
    if (samples) {
        t.row.scratchCapacity = Scratch;
        if (!(t.ordinal % Period)) t.row.flags = Sample;
        samples->writerCount = 0;
    } else {
        hits = nativeFailures = 0;
        avoided = 0;
    }
    t.view = t.generations = 0;
    t.generating = false;
    if (!t.published || t.epoch != foreignEpoch) RefuseScope();
    t.published = false;
    InterlockedExchange(&armed,1);
}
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
        if (witness) OpenUploads(r.phase);
        if (reuse && r.phase == Renderer) OpenReuse();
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
    if (!Production()) QueryPerformanceCounter(&r.end);
    const bool scoped = r.phase == Renderer || r.phase == Submission;
    if (scoped) {
        if (reuse && reuse->fill.scope == current) {
            reuse->row.flags |= Unfinished;
            CloseFill();
        }
        if (current->counter) Fail(Unfinished);
        if (abnormal) {
            failedFlags |= Unfinished;
            if (Production()) ++nativeFailures;
        }
        current = current->parent;
        // An inner queue has a different native draw counter. Remove its whole
        // interval from the suspended parent batch so their typed sums are disjoint.
        if (!Production() && current && current->counter) current->nestedTicks += r.end.QuadPart-r.begin.QuadPart;
    }
    if (Production()) {
        if (r.phase == Renderer && !current) {
            if (provider) CloseConstants();
            FinishReuse(r,false);
        }
        return;
    }
    if (!Enabled()) {
        if (reuse && r.phase == Renderer && !current) FinishReuse(r,false);
        if (scoped && current) failedFlags |= Ambiguous;
        return;
    }
    if (abnormal) r.flags |= 2;
    Emit(Completion,r);
    if (scoped && !current) { Flush(r); FlushUploads(r); }
    if (reuse && r.phase == Renderer && !current) FinishReuse(r,true);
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
U At(U va) { return image+va-Base; }

void ConstantRefusal(U& count) {
    if (count == Unknown) constants.flags |= Capacity;
    else ++count;
}
// Only normal +66860 BODY traffic. A private table can dispatch straight
// here, so this is neither a count of public calls nor proof of FX origin.
// Invalid ranges and recording dispatches bypassing this gate are unseen.
void __cdecl ObserveConstants(const U* s) {
    if (GetCurrentThreadId() != mainThread) {
        // Do not touch the main-thread record or the production foreign epoch.
        // A suspended arrival cannot increment a later open window.
        LONG tag = LONG(s[9]);
        while ((U(tag)&0xffff) != 0xffff) {
            const LONG seen = InterlockedCompareExchange(&constantWindow,LONG(U(tag)+1),tag);
            if (seen == tag || (U(seen^tag)>>16)) break;
            tag = seen;
        }
        return;
    }
    if ((U(constantWindow)^s[9])>>16) return;
    auto& r = constants;
    if (r.flags & Capacity) return;
    __try {
        const auto* frame = reinterpret_cast<const U*>(s[2]); // saved EBP
        const U device = s[6], start = s[4]; // ECX and EBX
        if (frame[2] != device || frame[3] != start) {
            ConstantRefusal(r.otherRoute);
            return;
        }
        // +8C6B1 saves the original table, copies 175 entries into the
        // device itself and switches its vptr. The +2034 template has a
        // different backend slot 158; it is not covered by the HAL proof.
        const U table = device+0x2f5c;
        if ((constantDevice && device != constantDevice) || !Range(device,0x3218) ||
            Word(device) != table || Word(device+0x2f58) != d3d9+0x1008 ||
            Word(table+95*4) != d3d9+0x11c460 || Word(table+139*4) != d3d9+0x66860 ||
            Word(table+158*4) != d3d9+0x76280) {
            ConstantRefusal(r.foreignDevice);
            r.flags |= Ambiguous;
            return;
        }
        // Recording and error transitions restore the first 119 slots.
        // Neither condition can be inferred from the direct body alone.
        if (Word(device+0x30)&2) {
            ConstantRefusal(r.otherRoute);
            r.flags |= Ambiguous;
            return;
        }
        if (Word(device+0x2bcc)&4) { ConstantRefusal(r.recording); return; }
        const bool wrapped = (Word(device+0x48)&4) != 0; // effective mode, not public creation flags
        const bool unlocked = !Word(device+0x1c); // conditional lock helper, not a concurrency proof
        if (wrapped == unlocked || Word(table+94*4) != d3d9+(wrapped ? 0x11fcf0 : 0x66860) ||
            (frame[1] == d3d9+0x11fdf2) != wrapped) {
            ConstantRefusal(r.otherRoute);
            return;
        }
        const U n = frame[5], source = frame[4];
        if (start > 0xfffffff || n > 0xfffffff-start || start+n > Word(device+0x2ed0)) {
            ++r.invalid;
            r.flags |= Capacity;
            return;
        }
        const U shadow = n ? Word(device+0x2ef4) : 0;
        if (n && (source < 0x10000 || n*16 > Unknown-source || shadow < 0x10000 ||
                  (start+n)*16 > Unknown-shadow)) {
            ++r.invalid;
            r.flags |= Capacity;
            return;
        }
        constantDevice = device;
        if (r.observedCalls == Unknown || n > Unknown-r.observedVectors) {
            r.flags |= Capacity;
            return;
        }
        if (!n) {
            ++r.observedCalls;
            ++r.zeroCalls;
            r.unlockedCalls += unlocked;
            return;
        }
        // All positive counters and bins are bounded by the checked observed
        // totals. Commit nothing until a selected comparison succeeds.
        unsigned long bin = 0;
        if (_BitScanReverse(&bin,n-1)) bin = bin >= 6 ? 7 : bin+1;
        else bin = 0;
        auto& b = r.bins[bin];
        randomState ^= randomState<<13;
        randomState ^= randomState>>17;
        randomState ^= randomState<<5;
        if (randomState&3) {
            ++r.randomSkipCalls;
            r.randomSkipVectors += n;
        } else if (n > VectorBudget-r.comparedVectors) {
            ++r.budgetSkipCalls;
            r.budgetSkipVectors += n;
        } else {
            U first = n, end = 0, changed = 0, runs = 0;
            for (U i=0; i<n; ++i) {
                const U a = source+i*16, b0 = shadow+(start+i)*16;
                if (Word(a) == Word(b0) && Word(a+4) == Word(b0+4) &&
                    Word(a+8) == Word(b0+8) && Word(a+12) == Word(b0+12)) continue;
                if (!changed) first = i;
                if (!changed || i != end) ++runs;
                end = i+1;
                ++changed;
            }
            ++r.comparedCalls; ++b.comparedCalls;
            r.comparedVectors += n; b.comparedVectors += n;
            if (!changed) {
                ++r.wholeEqualCalls; ++b.wholeEqualCalls;
                r.wholeEqualVectors += n; b.wholeEqualVectors += n;
            } else {
                r.equalPrefix += first;
                r.equalSuffix += n-end;
                r.equalInterior += end-first-changed;
                r.changedVectors += changed;
                r.changedRuns += runs;
                r.oneRunCalls += runs == 1;
            }
        }
        ++r.observedCalls; ++b.observedCalls;
        r.observedVectors += n; b.observedVectors += n;
        r.unlockedCalls += unlocked;
        ++r.eligibleCalls;
        r.eligibleVectors += n;
        if (start < r.minStart) r.minStart = start;
        if (start+n > r.maxEnd) r.maxEnd = start+n;
        if (n > r.maxCount) r.maxCount = n;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        ++r.fault;
        r.flags |= Capacity;
    }
}
void Reject(U reasons) {
    auto& r = reuse->row;
    if (reasons & Overlap) ++r.overlap;
    if (reasons & Discard) ++r.discard;
    if (reasons & Lifetime) ++r.lifecycle;
    if (reasons & Binding) ++r.binding;
    if (reasons & Writer) ++r.writer;
    if (reasons & Failure) ++r.failure;
    if (reasons & Full) { ++r.capacity; r.flags |= Capacity; }
    if (reasons & ScopeLoss) ++r.scope;
}
void Publication(Record& r, const U* s) {
    auto& t = *reuse;
    t.published = false;
    if (current) { RefuseScope(); return; }
    t.owner = t.manager = 0;
    if (r.flags || s[11] != At(0x76f8e6) || !s[0]) return;
    __try {
        t.owner = s[0]; // EDI at the owner's +64 call, after both producer paths.
        t.manager = s[6];
        if (!Range(t.manager,t.taskCount+4) || Word(t.manager) != At(0x1425e94)) return;
        if (Production()) r.count1 = Word(t.manager+0x80);
        if (!r.count1 || r.count1 > 4096) return;
        t.groups = Word(t.manager+0x84);
        t.count = r.count1;
        t.published = Range(t.groups,t.count*4) && Word(t.manager+0x80) == t.count;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
}
bool Source(const Identity& k) {
    const U m = k.mesh, g = k.group;
    return Range(m,0x4b4) && Word(m) == At(0x1425c14) && Word(m+0x10) == 0x87 &&
        Word(m+0x4ac) == At(0x1425bf0) && Word(m+0x4b0) == m &&
        Word(m+0x5c) == g+12 && Range(g,28) && Word(g) == m && !Word(g+8) &&
        Word(g+16) == k.capacity && Word(g+20) == k.length && Word(g+24) == k.source &&
        k.length <= k.capacity && k.count <= k.length/4 && k.count <= k.maxQuads &&
        Word(m+0x50) == k.maxQuads && k.maxQuads <= Unknown/6 &&
        Word(m+0x54) == k.maxQuads*4 && Word(m+0x58) == k.maxQuads*6 &&
        Word(m+0x60) == k.count && k.count && k.count <= Unknown/256 && Range(k.source,k.count*256);
}
bool Published(const Identity& k) {
    const auto& t = *reuse;
    if (!t.generations || t.generating || current->viewObject != t.view || t.epoch != foreignEpoch ||
        !t.owner || Word(t.manager) != At(0x1425e94) || Word(t.manager+0x80) != t.count ||
        Word(t.manager+0x84) != t.groups || Word(t.manager+t.rangeCount) || Word(t.manager+t.taskCount)) return false;
    for (U i=0; i<t.count; ++i) if (Word(t.groups+4*i) == k.group) return true;
    return false;
}
bool Layout(const Identity& k) {
    const U d = k.descriptor, w = k.ring;
    return Range(d,28) && Word(d) == At(0x1407c90) && Word(d+8) == k.mesh && Word(k.mesh+12) == d &&
        !(Word(d+24)&0xffff) && Word(d+16) == k.vb && Word(d+20) == k.ib && Range(k.ib,16) &&
        Range(k.vb,40) && Word(k.vb+4) == 1 && Word(k.vb) == k.stream && Range(k.stream,0x1c) &&
        Word(k.stream+8) == 64 && Word(k.stream) == w && Range(w,0x60) && Word(w) == At(0x14173c4) &&
        Word(w+8) == 1 && (Word(w+12)&255) == 1 && !Word(w+0x20);
}
bool PageIdentity(U w, const Span& p) {
    const U n = Word(w+0x44);
    return n && n <= 50 && n <= Word(w+0x54) && p.page < n && p.size && p.size <= Unknown/n &&
        Word(w+0x48) == p.size && Word(w+0x5c) == p.size && Word(w+0x14) == n*p.size &&
        Word(w+0x18) == n*p.size && Word(w+0x58) == p.pages && Range(p.pages,n*4) &&
        Range(p.resource,4) && Word(p.pages+p.page*4) == p.resource &&
        p.bytes && p.offset <= p.size && p.bytes <= p.size-p.offset;
}
bool Bound(const Identity& k, const Span& p) {
    return Layout(k) && PageIdentity(k.ring,p) && Word(k.ring+0x10) == p.resource &&
        Word(k.ring+0x1c) == p.cursor && Word(k.stream+4) == p.offset &&
        Word(k.stream+12) == p.bytes && Word(k.stream+16) == 1 && p.bytes == k.count*256;
}
// 115C06D requests D3DFMT_INDEX16. 12031A0 truncates each quad's
// base to SI, not the vertex count: 11B0945 and 116346F retain 4*q.
// The draw guard rebases each cycle without changing the original IB.
// Validate the whole materialized stream and the original IB window.
bool IndexBinding(const Identity& k, IndexSpan& prior, bool first) {
    if (!Range(k.ib,16)) return false;
    const U wrapper = Word(k.ib);
    if (!Range(wrapper,16) || Word(wrapper) != At(0x1417338)) return false;
    const IndexSpan now{wrapper, Word(wrapper+8), Word(k.ib+12), Word(wrapper+12)};
    if (!Range(now.resource,4) || uint64_t(Word(k.ib+4))*2 != now.offset ||
        Word(k.ib+8) != uint64_t(k.count)*6 || now.offset + uint64_t(k.maxQuads)*12 > now.capacity)
        return false;
    if (first) prior = now;
    return !memcmp(&prior,&now,sizeof(now));
}
U Preferred(U address) {
    return address-image < imageSize ? address-image+Base : 0;
}
U WriterTable(U object) {
    if (!Range(object,4)) return 0;
    const U vt = Preferred(Word(object));
    return (vt & 3) ? 0 : vt;
}
U WriterIndex(const WriterKey& key, U flags) {
    auto& t = *samples;
    U i = 0;
    for (; i<t.writerCount; ++i) {
        const auto& row = t.writers[i];
        if (row.flags == OverflowKey || (row.flags == flags && !memcmp(&row.key,&key,sizeof(key)))) return i;
    }
    auto& row = t.writers[t.writerCount++];
    row = {};
    if (i == WriterLimit-1) row.flags = OverflowKey;
    else { row.flags = flags; row.key = key; }
    return i;
}
void AssociateWriters(bool succeeded) {
    if (!samples) return;
    auto& t = *reuse;
    auto& a = t.attempt;
    const auto& k = a.key;
    const U flags = a.mixed ? Mixed | Unresolved :
        !k.lockSite || !k.writerSite || !k.target || !k.meshVT || (!k.providerVT && k.writerSite != 0x11adf51) ?
        Unresolved : 0;
    const bool completed = succeeded && a.returned && !a.callback;
    U slot = Unknown;
    for (U i=0; i<t.row.meshes; ++i) {
        auto& ref = t.refs[i];
        if (!ref.associated) continue;
        ref.associated = false;
        if (slot == Unknown) slot = WriterIndex(k,flags);
        auto& c = samples->pending[i][slot];
        const uint64_t bit = uint64_t(1)<<slot;
        if (!(ref.pending & bit)) { ref.pending |= bit; c = {}; }
        const U reasons = ref.attemptReasons;
        ++c.calls;
        c.writerCalls += a.callbacks;
        c.completed += completed;
        c.unproven += !a.recognized || !a.wrote || !a.returned || a.callback;
        c.discard += !!(reasons & Discard);
        c.overlap += !!(reasons & Overlap);
        c.lifecycle += !!(reasons & Lifetime);
        c.cursor += !!(reasons & Binding);
        c.failed += !succeeded;
        c.unknown += !!(flags & Unresolved);
        c.bytes += a.span.bytes;
        if (completed) c.completedBytes += a.span.bytes;
    }
}
void CommitWriters(U mesh) {
    auto& t = *reuse;
    auto& mask = t.refs[mesh].pending;
    for (U i=0; mask; ++i, mask>>=1) {
        if (!(mask&1)) continue;
        auto& c = samples->writers[i].totals;
        const auto& p = samples->pending[mesh][i];
        c.calls += p.calls;
        c.writerCalls += p.writerCalls;
        c.completed += p.completed;
        c.unproven += p.unproven;
        c.discard += p.discard;
        c.overlap += p.overlap;
        c.lifecycle += p.lifecycle;
        c.cursor += p.cursor;
        c.failed += p.failed;
        c.unknown += p.unknown;
        ++c.affected;
        c.bytes += p.bytes;
        c.completedBytes += p.completedBytes;
    }
}
void Damage(U w, U resource, U reasons) {
    auto& t = *reuse;
    for (U i=0; i<t.row.meshes; ++i) {
        auto& ref = t.refs[i];
        if (ref.span.bytes && ((!w && !resource) || ref.key.ring == w || ref.span.resource == resource)) {
            ref.rejected |= reasons;
            if (ref.associated) ref.attemptReasons |= reasons;
        }
    }
    auto& f = t.fill;
    if (f.scope && ((!w && !resource) || f.key.ring == w || (resource && f.span.resource == resource)))
        f.rejected |= reasons;
}
void AbortAttempt() {
    auto& a = reuse->attempt;
    Damage(a.ring,a.span.resource,Failure | Writer);
    AssociateWriters(false);
    a = {};
}
void CloseFill() {
    auto& t = *reuse;
    auto& f = t.fill;
    auto& r = t.row;
    if (!f.scope) return;
    if (t.attempt.ring) AbortAttempt();
    if (!f.uploaded) f.rejected |= Failure;
    if (!f.bound || !f.indexed || !f.drew) f.rejected |= Binding;
    if ((r.flags & (Outside|Unfinished)) || t.epoch != foreignEpoch) f.rejected |= ScopeLoss;
    if (f.ref && ((f.uploaded && !f.repeat) || Production())) f.ref->rejected |= f.rejected;
    if (samples && f.repeat) {
        const uint64_t bytes = uint64_t(f.key.count)*256;
        if (!f.copied || !f.exact) { ++r.unknown; r.unknownBytes += bytes; }
        else if (f.different) { ++r.different; r.differentBytes += bytes; }
        else {
            ++r.equal; r.equalBytes += bytes;
            if (!f.rejected) {
                if (f.intervened) { ++r.disjoint; r.disjointBytes += bytes; }
                else { ++r.strict; r.strictBytes += bytes; }
            }
        }
    }
    Reject(f.rejected);
    f = {};
}
void FinishReuse(const Record& record, bool emit) {
    auto& t = *reuse;
    if (t.attempt.ring) AbortAttempt();
    InterlockedExchange(&armed,0);
    if (foreignEpoch != t.epoch || (failedFlags & Ambiguous)) RefuseScope();
    if (failedFlags || t.generating || (record.flags & Unfinished)) t.row.flags |= Unfinished;
    if (Production()) { PublishReuse(); return; }
    t.row.begin = record.begin;
    t.row.end = record.end;
    if (!emit) return;
    Emit(ReuseSummary,t.row);
    U count = 0, index = 0;
    for (U i=0; i<samples->writerCount; ++i) count += samples->writers[i].totals.calls != 0;
    for (U i=0; i<samples->writerCount; ++i) {
        auto& row = samples->writers[i];
        if (!row.totals.calls) continue;
        row.version = 1; row.tid = mainThread;
        if (t.row.flags & ~Sample) row.flags |= BadInterval;
        row.begin = record.begin; row.end = record.end;
        row.ordinal = t.ordinal; row.index = index++; row.count = count;
        Emit(WriterSummary,row);
    }
}
void BeforeFill(const U* s) {
    auto& t = *reuse;
    auto& r = t.row;
    const bool produce = Production();
    // At 1194112 the independent IB flag, vertex fill and IB are already on
    // the stack. At the earlier passive gate AL is the not-yet-pushed flag.
    const U* sp = s+11;
    if (current->table != 0x1425c14 || ((produce ? sp[1] : s[7])&255) != 1) return;
    const U* locals = sp+(produce ? 3 : 0);
    if (t.fill.scope) { RefuseScope(); CloseFill(); }
    if (t.attempt.ring) AbortAttempt();
    if (++r.calls == Unknown) r.flags |= Capacity;
    auto& f = t.fill;
    f.scope = current;
    auto& k = f.key;
    k.mesh = s[1];
    k.descriptor = locals[10];
    k.vb = locals[7];
    k.ib = locals[6];
    if (!current->valid || !current->counter || current->depth != 1 || current->phase != Submission ||
        k.mesh != current->mesh || k.descriptor != current->descriptor) {
        RefuseScope(); f.rejected |= ScopeLoss; return;
    }
    if (!Range(k.mesh,0x4b4)) { f.rejected |= Binding; return; }
    k.count = Word(k.mesh+0x60);
    if (!k.count || k.count > Unknown/256) { f.rejected |= Failure; return; }
    if (produce || (r.flags & Sample)) {
        U i = 0;
        while (i<r.meshes && t.refs[i].key.mesh != k.mesh) ++i;
        if (i == sizeof(t.refs)/sizeof(t.refs[0])) f.rejected |= Full;
        else {
            auto& ref = t.refs[i];
            if (i == r.meshes) { ++r.meshes; ref = {}; ref.key.mesh = k.mesh; }
            if (!ref.span.bytes) ref.snapshot = Unknown;
            f.ref = &ref;
            if (ref.span.bytes) {
                // Freeze eligibility BEFORE the stock repeat advances its own ring.
                if (samples) {
                    ++r.repeats; r.repeatBytes += uint64_t(k.count)*256;
                    CommitWriters(i);
                }
                f.repeat = true;
                f.intervened = ref.intervened;
                f.rejected = ref.rejected;
            }
        }
    }
    k.group = Word(k.mesh+0x5c)-12;
    if (!Range(k.group,28) || !Range(k.vb,40)) { f.rejected |= Binding; return; }
    k.capacity = Word(k.group+16); k.length = Word(k.group+20); k.source = Word(k.group+24);
    k.maxQuads = Word(k.mesh+0x50);
    k.stream = Word(k.vb);
    if (!Range(k.stream,0x1c)) { f.rejected |= Binding; return; }
    k.ring = Word(k.stream);
    if (!Source(k) || !Layout(k) || locals[15] || (produce && (sp[0] != k.ib ||
        uint64_t(k.maxQuads)*256 > Unknown || uint64_t(k.capacity)*64 > Unknown ||
        s[6] != Word(At(0x182eb20)) || !s[6]))) { f.rejected |= Binding; return; }
    if (!Published(k)) { f.rejected |= ScopeLoss; return; }
    if (!f.repeat) return;
    auto& ref = *f.ref;
    if (ref.generation == t.generations) f.rejected |= ScopeLoss;
    if (produce && !IndexBinding(k,ref.indices,false)) f.rejected |= Binding;
    if (produce && (ref.key.group != k.group || ref.key.source != k.source || ref.key.count != k.count ||
        ref.key.capacity != k.capacity || ref.key.length != k.length || ref.key.maxQuads != k.maxQuads))
        f.rejected |= ScopeLoss;
    if (memcmp(&ref.key,&k,sizeof(k)) || !Bound(k,ref.span) || Word(k.vb+0x24) != k.count*4)
        f.rejected |= Binding;
    if (produce) {
        // The publication follows BOTH direct producers. The first listener
        // returned from its synchronous scheduler join; a later empty listener
        // cannot rewrite that generation. A reservation, new root or lifetime
        // event invalidates this evidence, even if every address matches.
        if (f.rejected || r.flags || failedFlags || admission < 0 || t.epoch != foreignEpoch ||
            ref.generation != 1 || t.generations != 2 || t.dispatched || t.needsDispatch) return;
        f.span = ref.span;
        f.uploaded = true;
        ++hits;
        avoided += uint64_t(k.count)*256;
        // Preserve the native capacity check, VB+24 refresh, independent IB
        // generation, bind and draw. No synthetic allocation or cursor update.
        *reinterpret_cast<uint8_t*>(const_cast<U*>(sp+1)) = 0;
        return;
    }
    if (ref.snapshot == Unknown || ref.key.count != k.count) return;
    f.exact = true;
    f.different = memcmp(samples->scratch+ref.snapshot,reinterpret_cast<const void*>(k.source),k.count*256) != 0;
}
// Stack below PUSHAD, EFLAGS, helper return and operation is untouched stock ESP.
enum Probe : U {
    PreFill=2, DecideFill, RingAttempt, OtherMap, LockBegin, LockEnd, WriteVertices, UnlockBegin, UnlockEnd,
    BindBegin, BindEnd, IndexBegin, IndexEnd, IndexResult, DrawBegin, DrawEnd, Generate, Joined,
    DispatchRoot, Mutate, RingLife, DescriptorLife, BufferLife, DeviceLife,
    InitialPart, InitialWhole, InstancePart, InstanceVertices, InstanceIndices, MainVertices, ExtraVertices, WriterReturned
};
bool Separate(U p, U bytes, U q, U size) {
    return uint64_t(p)+bytes <= q || uint64_t(q)+size <= p;
}
bool LiveSource(U source, U bytes) {
    if (!Range(source,bytes)) return false;
    const U end = source+bytes;
    while (source < end) {
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<void*>(source),&m,sizeof(m)) || m.State != MEM_COMMIT ||
            (m.Protect & PAGE_GUARD) || !(m.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|
                PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))) return false;
        const U available = m.RegionSize-(source-reinterpret_cast<U>(m.BaseAddress));
        if (available >= end-source) break;
        source += available;
    }
    return true;
}
bool AuxiliaryLayout(const Attempt& a) {
    const auto& x = a.aux;
    const U m = x.mesh, s = x.stream, vt = a.key.meshVT;
    const bool rect = vt == 0x1409080;
    const U u = m+(rect ? 0x64 : 0x218), t = u+0x440;
    const U providerVT = rect ? 0x140905c : 0x140c7ac;
    return (rect || vt == 0x140c7d0) && Range(m,rect ? 0x4ac : 0x864) &&
        Word(m) == At(vt) && a.stack[15] == At(0x11b0929) && a.stack[16] == m &&
        a.stack[17] == t && a.stack[18] == s && a.stack[7] == x.vb &&
        Word(t) == At(providerVT) && Word(t+4) == m && Word(At(providerVT)) == At(0x11aaee6) &&
        Word(At(providerVT+12)) == At(rect ? 0x11696f0 : 0x116a8c0) &&
        Word(u) == At(rect ? 0x1409048 : 0x140c614) && Word(u+0x14) == 24 &&
        Word(Word(u)) == At(0x4e74c0) && Word(Word(m)+0x4c) == At(0x47af90) &&
        Word(Word(m)+0x50) == At(rect ? 0x11b11d0 : 0x11b11a0) &&
        Word(Word(m)+0x54) == At(0x461180) && Word(Word(m)+0x6c) == At(0x47af90) &&
        Word(Word(m)+0x9c) == At(0x447880) && Word(Word(m)+0xb4) == At(0x462cb0) &&
        Word(Word(m)+0xcc) == At(0x461180) && Word(Word(m)+0x44) == At(rect ? 0x4cdc70 : 0x5d66e0) &&
        (rect ? Word(Word(u)+12) == At(0x116ae00) && x.vertices == 4 :
            Word(Word(m)+0x3c) == At(0x1184070) && Word(m+0x860) == x.vertices && Word(m+0x85c) == x.source) &&
        x.vertices && uint64_t(x.vertices)*24 == a.bytes && Range(x.vb,40) && Word(x.vb) == s &&
        Range(s,28) && Word(s) == a.ring && Word(s+8) == 24 && Word(s+12) == a.bytes && Word(s+16) == 1 &&
        Range(a.ring,0x60) && Word(a.ring) == At(0x14173c4) && !Word(a.ring+0x20);
}
bool AuxiliaryBounds(const Attempt& a) {
    if (!AuxiliaryLayout(a) || a.callbacks != 1 || a.mixed || !Range(a.map,a.bytes)) return false;
    const auto& x = a.aux;
    const bool rect = a.key.meshVT == 0x1409080;
    const U stackLow = __readfsdword(8), stackHigh = __readfsdword(4);
    const U p = a.map, n = a.bytes;
    // Neither the caller's pairs nor anything the native formatter can
    // re-read may alias the WRITEONLY destination. Never read that destination.
    if (!Separate(p,n,stackLow,stackHigh-stackLow) || !Separate(p,n,image,imageSize) ||
        !Separate(p,n,x.mesh,rect ? 0x4ac : 0x864) || !Separate(p,n,x.vb,40) ||
        !Separate(p,n,x.stream,28) || !Separate(p,n,a.ring,0x60) ||
        !Separate(p,n,a.span.pages,Word(a.ring+0x44)*4) || !Separate(p,n,a.span.resource,4) ||
        (!rect && (!Separate(p,n,x.source,n) || !Separate(x.source,n,stackLow,stackHigh-stackLow)))) return false;
    return a.key.writerSite == 0x11b081f && a.key.target == (rect ? 0x11696f0 : 0x116a8c0) &&
        a.key.providerVT == (rect ? 0x140905c : 0x140c7ac) &&
        a.stack[9] == p && a.stack[10] == n && a.stack[11] == p && a.stack[12] == n &&
        Word(x.stream+4) == a.span.offset && PageIdentity(a.ring,a.span) &&
        Word(a.ring+0x10) == a.span.resource && Word(a.ring+0x1c) == a.span.cursor;
}
void BeginAttempt(const U* s, const U* sp) {
    auto& t = *reuse;
    auto& a = t.attempt;
    if (a.ring) {
        if (a.locked || a.span.bytes) RefuseScope();
        AbortAttempt();
    }
    a.ring = s[6]; a.bytes = sp[2];
    a.stack = sp;
    // Mesh registers/argument at the five actual +2C calls. Never attribute
    // an arbitrary ring writer to whatever queue batch happens to be open.
    if (t.row.meshes) {
        U mesh = 0;
        switch (Preferred(sp[0])) {
        case 0x1146529: a.key.lockSite = 0x1146526; mesh = s[0]; break;
        case 0x11ad516: a.key.lockSite = 0x11ad513; mesh = sp[12]; break;
        case 0x11ade60: a.key.lockSite = 0x11ade5d; mesh = s[2]; break;
        case 0x11adf0d: a.key.lockSite = 0x11adf0b; mesh = s[2]; break;
        case 0x11b07d9: a.key.lockSite = 0x11b07d7; mesh = s[0]; break;
        }
        a.key.meshVT = WriterTable(mesh);
    } else if (sp[0] == At(0x11b07d9)) a.key.lockSite = 0x11b07d7;
    auto& f = t.fill;
    const auto& k = f.key;
    // +2C -> 11B07D9; 11B0760's locals/saved regs occupy 0x28 bytes.
    a.recognized = f.scope && !f.uploaded && a.ring == k.ring && sp[0] == At(0x11b07d9) &&
        sp[15] == At(0x11b0929) && sp[16] == k.mesh && sp[17] == k.mesh+0x4ac && sp[18] == k.stream &&
        sp[7] == k.vb && sp[24] == At(0x11ad579) && sp[25] == k.mesh && sp[26] == k.vb &&
        (sp[27]&255) == 1 && sp[4] == k.stream+4 && sp[3] == a.bytes && a.bytes == k.count*256 &&
        Source(k) && Layout(k);
    // These two single-callback writers can certify a disjoint append.
    // They are never an impostor fill, census entry or source snapshot.
    if (!f.scope && a.key.lockSite == 0x11b07d7 && (a.key.meshVT == 0x1409080 || a.key.meshVT == 0x140c7d0) &&
        sp[1] == reinterpret_cast<U>(sp+11) && sp[3] == a.bytes && sp[4] == sp[18]+4 && sp[16] == s[0] &&
        sp[18] == s[4] && sp[15] == At(0x11b0929)) {
        auto& x = a.aux;
        x.mesh = s[0]; x.stream = sp[18]; x.vb = sp[7];
        if (a.key.meshVT == 0x1409080) x.vertices = 4;
        else if (Range(x.mesh,0x864)) {
            x.vertices = Word(x.mesh+0x860);
            x.source = Word(x.mesh+0x85c);
        }
        a.recognized = AuxiliaryLayout(a);
    }
    if (!a.recognized) Damage(a.ring,0,Writer);
    for (U i=0; i<t.row.meshes; ++i) {
        auto& ref = t.refs[i];
        if (!ref.span.bytes || ref.key.ring != a.ring) continue;
        ref.intervened = true;
        ref.associated = samples != nullptr;
        ref.attemptReasons = Word(a.ring+0x1c) != ref.span.cursor ? Binding : 0;
        ref.rejected |= ref.attemptReasons;
    }
}
void BeginLock(const U* s, const U* sp) {
    auto& t = *reuse;
    auto& a = t.attempt;
    if (++t.row.locks == Unknown) t.row.flags |= Capacity;
    if (a.ring != s[1] || a.span.bytes) {
        RefuseScope(); Damage(0,0,Writer); AbortAttempt(); a.ring = s[1];
    }
    auto& p = a.span;
    p.resource = sp[0]; p.offset = sp[1]; p.bytes = sp[2]; a.output = sp[3];
    p.pages = Word(a.ring+0x58); p.page = s[0]; p.size = Word(a.ring+0x48);
    const U flags = sp[4] & ~0x800u; // 1184A30 optionally adds NOSYSLOCK.
    const bool valid = PageIdentity(a.ring,p) && a.bytes == p.bytes && s[4] == p.bytes &&
        Word(a.ring+0x1c) == p.page*p.size+p.offset && uint64_t(p.page)*p.size+p.offset+p.bytes+31 <= Unknown &&
        (flags == 0x1000 || (flags == 0x2000 && !p.offset)) && Range(a.output,4);
    if (!valid) { Damage(a.ring,p.resource,Failure); a.recognized = false; }
    else p.cursor = (p.page*p.size+p.offset+p.bytes+31)&~31u;
    for (U i=0; i<t.row.meshes; ++i) {
        auto& ref = t.refs[i];
        auto& old = ref.span;
        if (!old.bytes || (ref.key.ring != a.ring && old.resource != p.resource)) continue;
        if (!ref.associated) ref.attemptReasons = 0;
        ref.intervened = true;
        ref.associated = samples != nullptr;
        U& reasons = ref.attemptReasons;
        if (old.resource != p.resource || old.page != p.page || old.pages != p.pages ||
            old.size != p.size || ref.key.ring != a.ring) reasons |= Lifetime;
        if (sp[4]&0x2000) reasons |= Discard;
        if (old.resource == p.resource && old.offset < uint64_t(p.offset)+p.bytes && p.offset < old.offset+old.bytes)
            reasons |= Overlap;
        if (!a.recognized) reasons |= Writer;
        if (old.cursor != p.page*p.size+p.offset) reasons |= Binding;
        ref.rejected |= reasons;
    }
}
void WriterGate();
void Callback(U op, const U* s, const U* sp) {
    auto& a = reuse->attempt;
    if (!a.locked || !a.stack) return;
    if (op == WriterReturned) {
        if (a.callback && sp == a.stack+(a.key.lockSite == 0x11adf0b ? 2 : 5)) {
            if (a.aux.mesh && a.recognized && !AuxiliaryBounds(a)) a.recognized = false;
            a.returned = true;
            a.callback = nullptr;
        }
        return;
    }
    // The +10 call gate saves the actual indirect target above the args.
    const U indirect = op == InstancePart ? *sp++ : 0;
    // The lock callee popped its four arguments. The writer takes four
    // arguments on this same native frame (three cdecl for the memset).
    if (sp != a.stack+(op == InstanceIndices ? 2 : 1)) return;
    U lock, site;
    switch (op) {
    case InitialPart: lock = 0x1146526; site = 0x11465b9; break;
    case InitialWhole: lock = 0x1146526; site = 0x11465ef; break;
    case InstancePart: lock = 0x11ad513; site = 0x11ad530; break;
    case InstanceVertices: lock = 0x11ade5d; site = 0x11adeaa; break;
    case InstanceIndices: lock = 0x11adf0b; site = 0x11adf51; break;
    case MainVertices: lock = 0x11b07d7; site = 0x11b081f; break;
    default: lock = 0x11b07d7; site = 0x11b088b; break;
    }
    auto& k = a.key;
    if (k.lockSite != lock) return;
    a.callback = sp;
    a.returned = false;
    ++a.callbacks;
    U target = 0x12a3320, vt = 0;
    if (op != InstanceIndices) {
        const U actual = op == InstancePart ? indirect : s[1];
        vt = WriterTable(s[6]);
        // Only undo our own vtable redirect; ESI is the loaded callee,
        // not a fresh lookup or a guess from the owning mesh type.
        target = actual == reinterpret_cast<U>(WriterGate) ? 0x1205f40 : Preferred(actual);
    }
    if (a.callbacks > 1 && (k.writerSite != site || k.target != target || k.providerVT != vt)) {
        a.mixed = true;
        k.writerSite = k.target = k.providerVT = 0;
        a.recognized = false;
        Damage(a.ring,a.span.resource,Writer);
    } else if (!a.mixed) {
        k.writerSite = site; k.target = target; k.providerVT = vt;
    }
    if (a.aux.mesh && a.recognized) {
        a.wrote = op == MainVertices && !a.wrote && s[0] == a.aux.mesh && s[6] == a.stack[17] &&
            !(s[8]&0x400) && !sp[0] && sp[1] == a.aux.vertices && sp[2] == reinterpret_cast<U>(a.stack+9) &&
            !sp[3] && AuxiliaryBounds(a) && (k.meshVT == 0x1409080 || LiveSource(a.aux.source,a.bytes));
        if (!a.wrote) a.recognized = false;
    }
}
void Vertices(const U* s, const U* sp) {
    auto& t = *reuse;
    auto& a = t.attempt;
    auto& f = t.fill;
    const auto& k = f.key;
    // Pair is the caller's local copy of the returned pair immediately above it.
    // Never dereference a WRITEONLY mapping or retain it in a reference.
    // The relocated CALL now returns inside MainWriterGate. Require entry
    // from that exact live callback frame and the pinned writer slot instead.
    if (!a.recognized || a.aux.mesh || !a.locked || a.wrote || a.callback != sp+1 || a.key.writerSite != 0x11b081f ||
        a.key.target != 0x1205f40 || a.key.providerVT != 0x1425bf0 || s[6] != k.mesh+0x4ac ||
        sp[1] || sp[2] != k.count*4 || sp[4] || !Range(sp[3],16) || !Range(Word(sp[3]),a.bytes) ||
        Word(sp[3]) != a.map || Word(sp[3]+8) != a.map || Word(sp[3]+4) != a.bytes || Word(sp[3]+12) != a.bytes ||
        !Separate(a.map,a.bytes,k.source,a.bytes) || !Source(k) || !Bound(k,a.span)) {
        Damage(a.ring,a.span.resource,Writer);
        a.recognized = false;
        return;
    }
    f.copied = a.wrote = true;
    if (!samples || !f.ref) return;
    if (f.repeat) {
        if (f.exact && memcmp(samples->scratch+f.ref->snapshot,reinterpret_cast<const void*>(k.source),a.bytes))
            f.different = true;
    } else if (a.bytes <= Scratch-t.row.scratchUsed) {
        memcpy(samples->scratch+t.row.scratchUsed,reinterpret_cast<const void*>(k.source),a.bytes);
        f.ref->snapshot = t.row.scratchUsed;
    } else f.rejected |= Full;
}
void EndUnlock(const U* s) {
    auto& t = *reuse;
    auto& a = t.attempt;
    if (!a.ring || s[1] != a.ring) return;
    const bool success = a.unlocking && LONG(s[7]) >= 0 && a.locked && a.span.cursor &&
        PageIdentity(a.ring,a.span) && Word(a.ring+0x10) == a.span.resource &&
        Word(a.ring+0x1c) == a.span.cursor && !Word(a.ring+0x20);
    // Cursor continuity is an observation about the allocator, not proof
    // that the callback stayed inside the requested range. Never clear Writer.
    if (success) for (U i=0; i<t.row.meshes; ++i) {
        auto& ref = t.refs[i];
        if (ref.span.bytes && ref.key.ring == a.ring) ref.span.cursor = a.span.cursor;
    }
    if (!success || !a.wrote || !a.recognized || !a.returned || a.callback) {
        Damage(a.ring,a.span.resource,success ? Writer : Failure);
        AssociateWriters(success);
        a = {};
        return;
    }
    auto& f = t.fill;
    if (a.aux.mesh) {
        AssociateWriters(true);
        a = {};
        return;
    }
    if (!Bound(f.key,a.span) || !Source(f.key)) { AbortAttempt(); return; }
    if (!Published(f.key)) f.rejected |= ScopeLoss;
    f.uploaded = true;
    f.span = a.span;
    if (samples) {
        ++t.row.successful;
        t.row.bytes += a.bytes;
    }
    AssociateWriters(true);
    if (f.ref && !f.repeat) {
        ++t.row.first;
        f.ref->key = f.key;
        f.ref->span = a.span;
        f.ref->generation = t.generations;
        if (samples && f.ref->snapshot != Unknown) t.row.scratchUsed += a.bytes;
    }
    a = {};
}
void ObserveReuse(const U* s) {
    auto& t = *reuse;
    auto& a = t.attempt;
    auto& f = t.fill;
    const auto& k = f.key;
    const U* sp = s+11;
    __try {
        const U op = s[10];
        if (LONG(s[7]) < 0 && (op == LockEnd || op == UnlockEnd || op == BindEnd || op == IndexResult || op == DrawEnd)) {
            if (Production() && (f.scope || a.ring)) ++nativeFailures;
            if (s[7] == 0x88760868 || s[7] == 0x88760869 || s[7] == 0x88760870 || s[7] == 0x88760874) {
                if (constantWindow) constants.flags |= Ambiguous;
                Damage(0,0,Lifetime | Failure); // D3D9 device lost, not reset, removed or hung.
            }
        }
        switch (op) {
        case PreFill: case DecideFill:
            // A fetched gate can outlive Stop. These two sites have distinct
            // native stacks; only the installed production site may edit one.
            if ((op == DecideFill) == Production()) BeforeFill(s);
            break;
        case RingAttempt: BeginAttempt(s,sp); break;
        case OtherMap: Damage(s[6],0,Writer); break;
        case LockBegin: BeginLock(s,sp); break;
        case LockEnd:
            if (!a.ring || s[1] != a.ring || LONG(s[7]) < 0 || !Range(a.output,4) || !Word(a.output))
                AbortAttempt();
            else { a.locked = true; a.map = Word(a.output); a.output = 0; }
            break;
        case WriteVertices: Vertices(s,sp); break;
        case InitialPart: case InitialWhole: case InstancePart: case InstanceVertices:
        case InstanceIndices: case MainVertices: case ExtraVertices: case WriterReturned:
            Callback(op,s,sp); break;
        case UnlockBegin:
            if (Word(s[1]) != At(0x14173c4)) break; // Also used by the dedicated cloth VB.
            if (++t.row.unlocks == Unknown) t.row.flags |= Capacity;
            if (a.ring != s[1] || a.unlocking || sp[0] != a.span.resource || Word(s[1]+0x20)) {
                Damage(s[1],sp[0],Failure); break;
            }
            if (sp[2] != At(0x11b08b4) || (a.aux.mesh && a.recognized && !AuxiliaryBounds(a))) a.recognized = false;
            a.unlocking = true;
            break;
        case UnlockEnd: EndUnlock(s); break;
        case BindBegin:
            if (f.scope && (!f.uploaded || f.bound || !Bound(k,f.span) || sp[1] || s[0] != k.ring ||
                sp[2] != f.span.resource || sp[3] != f.span.offset || sp[4] != 64 ||
                sp[11] != At(0x11946ca) || sp[12] != k.vb || sp[13] != k.ib || Word(k.vb+36) != k.count*4))
                f.rejected |= Binding;
            break;
        case BindEnd:
            if (f.scope) {
                if (LONG(s[7]) < 0) f.rejected |= Failure;
                else f.bound = true;
            }
            break;
        case IndexBegin:
            if (f.scope && (!f.bound || !sp[0] || !Range(Word(k.ib),12) || Word(Word(k.ib)+8) != sp[0] ||
                Word(k.ib+8) != k.count*6)) f.rejected |= Binding;
            break;
        case IndexResult:
            if (f.scope && LONG(s[7]) < 0) f.rejected |= Failure;
            break;
        case IndexEnd:
            if (f.scope) {
                if (!(s[7]&255)) f.rejected |= Failure;
                else f.indexed = true;
            }
            break;
        case DrawBegin:
            if (f.scope) {
                if (f.drew) f.completed = 0; // A new material pass needs the entire span again.
                f.drew = false;
                if (f.pending || !f.indexed || !Bound(k,f.span) || !Source(k) || !Published(k) ||
                    (Production() && f.ref && !IndexBinding(k,f.ref->indices,!f.repeat && !f.ref->indices.wrapper)) ||
                    sp[1] != 4 || sp[3] || Word(k.vb+36) != k.count*4) {
                    f.rejected |= Binding;
                    break;
                }
                const U first = Word(k.ib+4);
                const bool whole = sp[7] == At(0x1163485) && !f.completed && k.count <= 16384 &&
                    !sp[2] && sp[4] == k.count*4 && sp[5] == first && sp[6] == k.count*2;
                if (whole || kntwr_impostor_draw::Chunk(sp[7],sp[2],sp[4],sp[5],sp[6],k.count,first,f.completed))
                    f.pending = sp[4]/4;
                else f.rejected |= Binding;
            }
            break;
        case DrawEnd:
            if (f.scope) {
                if (LONG(s[7]) < 0) f.rejected |= Failure;
                else if (!f.pending) f.rejected |= Binding;
                else {
                    f.completed += f.pending;
                    f.drew = f.completed == k.count;
                }
                f.pending = 0;
            }
            break;
        case Generate: {
            // 11F3B20 saved ESI and EDI, then called 121ED40 on manager ECX.
            const U view = sp[3];
            if (!t.manager || t.manager != s[6]) { RefuseScope(); break; }
            if (t.generating || f.scope || current->phase != Renderer ||
                !Range(view,4) || !((sp[2] == At(0x1143379) && Word(view) == At(0x140b38c)) ||
                (sp[2] == At(0x11434f9) && Word(view) == At(0x140b89c))) ||
                (t.generations && (Word(t.manager+t.rangeCount) || Word(t.manager+t.taskCount)))) RefuseScope();
            t.view = view; t.generating = true; t.dispatched = false;
            t.needsDispatch = Word(t.manager+t.rangeCount) != 0;
            break;
        }
        case DispatchRoot:
            if (!t.generating || t.generations || t.dispatched || s[0] != t.manager) RefuseScope();
            t.dispatched = true;
            break;
        case Joined:
            // Normal return includes 11B5DE0's scheduler join (if nonempty)
            // and the tail exchange of both command counters at 11FBAF0.
            if (!t.generating || t.needsDispatch != t.dispatched ||
                Word(t.manager+t.rangeCount) || Word(t.manager+t.taskCount)) RefuseScope();
            ++t.generations; t.generating = false; break;
        case Mutate: RefuseScope(); Damage(0,0,ScopeLoss); break;
        case RingLife: Damage(s[6],0,Lifetime); break;
        case DescriptorLife:
            for (U i=0; i<t.row.meshes; ++i) if (t.refs[i].key.descriptor == s[6]) t.refs[i].rejected |= Lifetime;
            if (f.scope && k.descriptor == s[6]) f.rejected |= Lifetime;
            break;
        case BufferLife:
            for (U i=0; i<t.row.meshes; ++i) if (t.refs[i].key.vb == sp[2]) t.refs[i].rejected |= Lifetime;
            if (f.scope && k.vb == sp[2]) f.rejected |= Lifetime;
            break;
        case DeviceLife:
            if (constantWindow) constants.flags |= Ambiguous;
            Damage(0,0,Lifetime);
            break;
        }
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ?
                EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        t.row.flags |= Capacity;
        if (Production()) ++nativeFailures;
        if (f.scope) { f.exact = false; f.rejected |= Failure; }
        Damage(0,0,Failure);
    }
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
    if (s[10] >= PreFill) { ObserveReuse(s); return; }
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
        if (Production()) return;
        scope.attempts = *counter;
        scope.nestedTicks = 0;
        scope.flags = 0;
        scope.work = MeshWork(scope.mesh,scope.table,scope.flags);
        QueryPerformanceCounter(&scope.begin);
    } else {
        if (reuse && reuse->fill.scope == current) CloseFill();
        if (Production()) {
            if (scope.counter != counter || scope.mesh != s[1]) RefuseScope();
            scope.counter = nullptr;
            scope.table = 0;
            return;
        }
        LARGE_INTEGER end;
        QueryPerformanceCounter(&end);
        if (scope.counter != counter || scope.mesh != s[1] || end.QuadPart-scope.begin.QuadPart < scope.nestedTicks)
            Fail(Unfinished | Ambiguous);
        else Accumulate(scope,end.QuadPart-scope.begin.QuadPart-scope.nestedTicks,*counter);
        scope.counter = nullptr;
        scope.table = 0;
    }
}
enum : U { LockedOffset = offsetof(Reuse,attempt)+offsetof(Attempt,locked),
           RecognizedOffset = offsetof(Reuse,attempt)+offsetof(Attempt,recognized),
           RingOffset = offsetof(Reuse,attempt)+offsetof(Attempt,ring),
           OutputOffset = offsetof(Reuse,attempt)+offsetof(Attempt,output),
           MapOffset = offsetof(Reuse,attempt)+offsetof(Attempt,map),
           MeshCountOffset = offsetof(Reuse,row)+offsetof(ReuseRecord,meshes) };
__declspec(naked) void CaptureBatch() {
    // Only arithmetic flags change in the filter. Save those in AH and
    // OF in AL; ADD 7Fh restores OF from 0/1, SAHF restores the other five.
    // Unrelated native calls never need PUSHAD/POPAD or a POPFD.
    __asm {
        push eax
        lahf
        seto al
        push edx
        mov edx, fs:[24h]
        cmp dword ptr [esp+12], PreFill
        jb batch
        cmp armed, 0
        je done
        cmp edx, mainThread
        jne foreign
        cmp current, 0
        je foreign
        mov edx, [esp+12]
        cmp edx, InitialPart
        jb other
        mov edx, reuse
        cmp byte ptr [edx+LockedOffset], 0
        je done
        // Unknown writes were already refused at attempt AND at actual
        // Lock (including aliases). Only the passive ID5 needs their names.
        cmp production, 0
        je capture
        cmp byte ptr [edx+RecognizedOffset], 0
        je done
        jmp capture
    other:
        cmp edx, DecideFill
        jbe mesh
        cmp edx, BindBegin
        jae drawOrScope
        // Before the first tracked mesh, ring traffic cannot affect a
        // reference. Foreign writers have already invalidated the epoch.
        cmp production, 0
        je capture
        cmp dword ptr [guard+MeshCountOffset], 0
        je done
        cmp edx, LockEnd
        je lockReturned
        jmp capture
    drawOrScope:
        cmp edx, DrawEnd
        ja capture
        // Only the three COM returns carry HRESULTs. On entry EAX can
        // instead be a high address such as the graphics driver's vtable.
        cmp dword ptr [esp+4], 0
        jge mesh
        cmp edx, BindEnd
        je capture
        cmp edx, IndexResult
        je capture
        cmp edx, DrawEnd
        je capture
    mesh:
        mov edx, current
        cmp dword ptr [edx+16], 01425c14h
        je capture
    done:
        pop edx
        add al, 7fh
        sahf
        pop eax
        ret 4
    foreign:
        lock inc foreignEpoch
        jmp done
    batch:
        cmp edx, mainThread
        jne done
        cmp current, 0
        je done
        cmp production, 0
        je capture
        cmp dword ptr [esp+12], 0
        je mesh
        // A nested, unexpected batch must still invalidate a live one.
        cmp ecx, guardTable
        jne mesh
    capture:
        pop edx
        add al, 7fh
        sahf
        pop eax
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
        call ObserveBatch
        add esp, 8
        fxrstor [esp]
        mov eax, [ebp-4]
        mov fs:[34h], eax
        mov esp, ebp
        popad
        popfd
        ret 4
    lockReturned:
        // BeginLock already checked all aliases. Mirror only the successful
        // unrecognized LockEnd; errors and supported writers stay in C++.
        cmp dword ptr [esp+4], 0
        jl capture
        test esi, esi
        jz capture
        cmp esi, dword ptr [guard+RingOffset]
        jne capture
        cmp byte ptr [guard+RecognizedOffset], 0
        jne capture
        // 1183305 passes &nativeESP[10h]. COM popped all five arguments;
        // saved EDX/EAX, helper return and marker add another 10h here.
        lea edx, [esp+20h]
        cmp edx, dword ptr [guard+OutputOffset]
        jne capture
        test edx, 3
        jnz capture
        cmp edx, 10000h
        jb capture
        cmp edx, 0FFFFFFFBh
        ja capture
        mov edx, [esp+20h]
        test edx, edx
        jz capture
        mov byte ptr [guard+LockedOffset], 1
        mov dword ptr [guard+MapOffset], edx
        mov dword ptr [guard+OutputOffset], 0
        jmp done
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

#define PROBE(op) __asm push op __asm call CaptureBatch
#define FORWARD(name, op) \
    U name##Target; \
    __declspec(naked) void name() { PROBE(op) __asm jmp dword ptr [name##Target] }
// Per-quad reservations normally precede publication. JECXZ reads the
// same admission bit without changing flags, even on a producer thread.
#define PRODUCER(name) \
    U name##Target; \
    __declspec(naked) void name() { \
        __asm push ecx \
        __asm mov ecx, armed \
        __asm jecxz idle \
        __asm pop ecx \
        PROBE(Mutate) \
        __asm jmp dword ptr [name##Target] \
        __asm idle: \
        __asm pop ecx \
        __asm jmp dword ptr [name##Target] \
    }
PRODUCER(DirectProducerGate)
PRODUCER(ReserveGate)
PRODUCER(RangeGate)
#undef PRODUCER
FORWARD(RebuildGate, Mutate)
FORWARD(ClearGate, Mutate)
FORWARD(CreatePageGate, RingLife)
FORWARD(ReleasePageGate, RingLife)
FORWARD(ResetPageGate, RingLife)
FORWARD(DestroyPageGate, RingLife)
FORWARD(AttemptGate, RingAttempt)
FORWARD(OtherMapGate, OtherMap)
FORWARD(WriterGate, WriteVertices)
#undef FORWARD
U ownerNext, descriptorNext, managerNext, buffersNext, resetNext, deviceNext, deviceGlobal, fillNext, lockNext, unlockNext;
U generateNext, nativeGenerate, rootNext, nativeRoot, bindNext, indexNext, nativeIndex, resultNext, drawNext;
__declspec(naked) void OwnerGate() {
    PROBE(Mutate)
    __asm {
        sub esp, 0ch
        push esi
        push edi
        jmp dword ptr [ownerNext]
    }
}
__declspec(naked) void DescriptorGate() {
    PROBE(DescriptorLife)
    __asm {
        push edi
        mov edi, ecx
        cmp byte ptr [edi+18h], 0
        jmp dword ptr [descriptorNext]
    }
}
__declspec(naked) void ManagerGate() {
    PROBE(Mutate)
    __asm {
        push ecx
        push ebx
        push esi
        mov esi, ecx
        jmp dword ptr [managerNext]
    }
}
__declspec(naked) void BuffersGate() {
    PROBE(BufferLife)
    __asm {
        sub esp, 18h
        push ebx
        push ebp
        jmp dword ptr [buffersNext]
    }
}
__declspec(naked) void ResetGate() {
    PROBE(DeviceLife)
    __asm {
        cmp byte ptr [edi+0d18h], 0
        jmp dword ptr [resetNext]
    }
}
__declspec(naked) void DeviceGate() {
    PROBE(DeviceLife)
    __asm {
        mov ecx, deviceGlobal
        mov ecx, [ecx]
        jmp dword ptr [deviceNext]
    }
}
__declspec(naked) void GenerateGate() {
    PROBE(Generate)
    __asm call dword ptr [nativeGenerate]
    PROBE(Joined)
    __asm jmp dword ptr [generateNext]
}
__declspec(naked) void RootGate() {
    PROBE(DispatchRoot)
    __asm call dword ptr [nativeRoot]
    __asm jmp dword ptr [rootNext]
}
__declspec(naked) void PreFillGate() {
    // AL=1 reaches 1194117 through only tests, pushes and a singleton load.
    // The CALL itself belongs to the production cloth observer.
    PROBE(PreFill)
    __asm {
        mov byte ptr [esp+68h], al
        test bl, bl
        jmp dword ptr [fillNext]
    }
}
U decisionNext;
__declspec(naked) void DecisionGate() {
    PROBE(DecideFill)
    __asm {
        push dword ptr [esp+28h]
        push esi
        jmp dword ptr [decisionNext]
    }
}
__declspec(naked) void LockGate() {
    // End the redirect at the native return address, never across it: a peer
    // could be parked inside the driver during the frozen install.
    __asm mov eax, [ecx]
    __asm push ecx
    PROBE(LockBegin)
    __asm call dword ptr [eax+2ch]
    PROBE(LockEnd)
    __asm jmp dword ptr [lockNext]
}
__declspec(naked) void UnlockGate() {
    __asm mov ecx, [eax]
    PROBE(UnlockBegin)
    __asm call dword ptr [ecx+30h]
    PROBE(UnlockEnd)
    __asm jmp dword ptr [unlockNext]
}
// Each displaced span ends exactly at the stock return PC. Observe the
// loaded target and the *normal* return without touching the mapped bytes.
#define VERTEX_GATE(name, op, owner) \
    U name##Next; \
    __declspec(naked) void name() { \
        __asm push 0 \
        __asm mov ecx, owner \
        PROBE(op) \
        __asm call esi \
        PROBE(WriterReturned) \
        __asm jmp dword ptr [name##Next] \
    }
VERTEX_GATE(InitialPartGate, InitialPart, ebx)
VERTEX_GATE(InitialWholeGate, InitialWhole, ebx)
VERTEX_GATE(MainWriterGate, MainVertices, ebp)
VERTEX_GATE(ExtraWriterGate, ExtraVertices, ebp)
#undef VERTEX_GATE
U instancePartNext, instanceVerticesNext, instanceIndicesNext, nativeMemset;
__declspec(naked) void InstancePartGate() {
    __asm push eax
    __asm push 0
    // Resolve once like stock. CALL evaluates its ESP-relative operand
    // before it pushes the return address, replacing the saved target.
    __asm push dword ptr [edx+10h]
    PROBE(InstancePart)
    __asm lea esp, [esp+4]
    __asm call dword ptr [esp-4]
    PROBE(WriterReturned)
    __asm jmp dword ptr [instancePartNext]
}
__declspec(naked) void InstanceVerticesGate() {
    __asm push eax
    __asm push 0
    PROBE(InstanceVertices)
    __asm call esi
    PROBE(WriterReturned)
    __asm jmp dword ptr [instanceVerticesNext]
}
__declspec(naked) void InstanceIndicesGate() {
    PROBE(InstanceIndices)
    __asm call dword ptr [nativeMemset]
    PROBE(WriterReturned)
    __asm jmp dword ptr [instanceIndicesNext]
}
__declspec(naked) void BindGate() {
    PROBE(BindBegin)
    __asm call dword ptr [eax+190h]
    PROBE(BindEnd)
    __asm jmp dword ptr [bindNext]
}
__declspec(naked) void IndexGate() {
    PROBE(IndexBegin)
    __asm call dword ptr [nativeIndex]
    PROBE(IndexEnd)
    __asm jmp dword ptr [indexNext]
}
__declspec(naked) void ResultGate() {
    __asm call dword ptr [eax+1a0h]
    PROBE(IndexResult)
    __asm jmp dword ptr [resultNext]
}
__declspec(naked) void DrawGate() {
    PROBE(DrawBegin)
    __asm call dword ptr [eax+148h]
    PROBE(DrawEnd)
    __asm jmp dword ptr [drawNext]
}
#undef PROBE

// The idle path does not change flags. A selected gate saves its interval
// tag above PUSHFD/PUSHAD, and always replays both displaced instructions.
__declspec(naked) void ConstantGate() {
    __asm {
        push ecx
        mov ecx, constantWindow
        jecxz resumeCopy
        push ecx
        mov ecx, [esp+4]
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
        call ObserveConstants
        add esp, 8
        fxrstor [esp]
        mov eax, [ebp-4]
        mov fs:[34h], eax
        mov esp, ebp
        popad
        popfd
        lea esp, [esp+4]
    resumeCopy:
        pop ecx
        mov edx, [ebp+14h]
        mov eax, ebx
        jmp dword ptr [constantNext]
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
    U* forward = nullptr;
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

#define ROUTE(name) name, &name##Target
template<size_t N>
constexpr Pin Route(U slot, U native, void (*gate)(), U* target, const uint8_t (&bytes)[N]) {
    Pin p{slot,native,gate,{},U(N)};
    for (U i=0; i<N; ++i) p.bytes[i] = bytes[i];
    p.forward = target;
    return p;
}
Pin tracePins[] = {
    Route(0x1425ec0,0x1226610,ROUTE(RebuildGate),{0x55,0x8b,0xec,0x81,0xec,0xe8,0,0,0}),
    Route(0x1425efc,0x1222ce0,ROUTE(ReserveGate),{0x53,0x8b,0x5c,0x24,0x0c,0x57,0x8b,0xf9}),
    Route(0x1425f00,0x1222dd0,ROUTE(DirectProducerGate),{0x83,0xec,0x10,0x56,0x8b,0x74,0x24,0x18}),
    Route(0x1425f08,0x11fb4d0,ROUTE(ClearGate),{0xe9,0x1b,6,0,0}),
    Route(0x1425f0c,0x11f4bf0,ROUTE(RangeGate),{0x8b,0x54,0x24,4,0x8d,0x81}),
    Route(0x14173c4,0x113d020,ROUTE(DestroyPageGate),{0x56,0x8b,0xf1,0x8b,0x46,0x58}),
    Route(0x14173e0,0x115bc60,ROUTE(CreatePageGate),{0x83,0xec,8,0x53,0x55,0x56,0x8b,0xf1}),
    Route(0x14173e4,0x11616b0,ROUTE(ResetPageGate),{0x56,0x8b,0xf1,0x83,0x7e,0x18,0}),
    Route(0x14173e8,0x11610a0,ROUTE(ReleasePageGate),{0x56,0x8b,0xf1,0x57,0x33,0xff}),
    Route(0x14173f0,0x11831c0,ROUTE(AttemptGate),{0x51,0x53,0x56,0x8b,0xf1,0x8b,0x46,0x14}),
    Route(0x14173f4,0x1183520,ROUTE(OtherMapGate),{0x8b,0x44,0x24,4,0xc7,0,0,0,0,0}),
    Route(0x1425bfc,0x1205f40,ROUTE(WriterGate),{0x8b,0x41,4,0x8b,0x4c,0x24,0x0c,0x8b,0x54,0x24,8}),
    {0x1425be4,0x11f3b10,nullptr,{0x8b,0x49,8,0x8b,1,0xff,0x60,0x70},8},
    {0x1425f04,0x11f3b20,nullptr,{0x56,0x57,0x8b,0xf9},4},
    {0x1425c50,0x47b7e0,nullptr,{0x8b,0x41,0x54,0xc3},4},
    {0x1425c54,0x47b3a0,nullptr,{0x8b,0x41,0x58,0xc3},4},
    {0x1425c58,0x121cb80,nullptr,{0x8b,0x41,0x60,0xc1,0xe0,2,0xc3},7},
    {0x1425c5c,0x121c820,nullptr,{0x8b,0x41,0x60,0x8d,4,0x40,3,0xc0,0xc3},9},
    {0x1425ccc,0x4cdc50,nullptr,{0xb8,3,0,0,0,0xc3},6},
    // Provider +C4 writes six words per quad. Pin the truncation, format,
    // independent fill flag and byte-to-index conversion used by IndexBinding.
    {0x1425cd8,0x1203180,nullptr,{0x8b,0x44,0x24,4,0x83,0xec,8,0x53,0x8b,0xd9,0x8b,8}},
    {0,0x120318c,nullptr,{0x56,0x57,0x33,0xf6,0x33,0xff,0x39,0x73,0x50,0x76,0x39},11,0,true},
    {0,0x12031a0,nullptr,{0x0f,0xb7,0xd6,0x8d,0x49,0x0c,0x66,0x89,0x51,0xf4,0x47},11,0,true},
    {0,0x12031ab,nullptr,{0x66,0x89,0x51,0xfa,0x83,0xc6,4,0x8d,0x42,2},10,0,true},
    {0,0x12031b5,nullptr,{0x66,0x89,0x41,0xf6,0x8d,0x42,3,0x66,0x89,0x41,0xf8},11,0,true},
    {0,0x12031c0,nullptr,{0x66,0x89,0x41,0xfc,0x8d,0x42,1,0x66,0x89,0x41,0xfe},11,0,true},
    {0,0x12031cb,nullptr,{0x3b,0x7b,0x50,0x72,0xd0,0x5f,0x5e,0x5b,0x83,0xc4,8},11,0,true},
    {0,0x12031d6,nullptr,{0xc2,0xc,0},3,0,true},
    {0x141734c,0x115c020,nullptr,{0x55,0x8b,0xe9,0x83,0x7d,0xc,0,0x76,0x7c},9},
    {0,0x115c06d,nullptr,{0x6a,0x65,0x50,0xff,0x75,0xc,0x57,0xff,0xd6},9,0,true},
    {0,0x11ae4d9,nullptr,{0x80,0x7c,0x24,0x2c,1,0xf,0x85,0x37,1,0,0},11,0,true},
    {0,0x11ae56a,nullptr,{0xff,0x93,0xc4,0,0,0},6,0,true},
    {0,0x11ae61b,nullptr,{0x8b,0x45,0xc,0x8b,0xce,0xd1,0xe8,0x89,0x45,4},10,0,true},
    {0,0x11ae625,nullptr,{0x8b,6,0xff,0x50,0x48,0x5f,0x89,0x45,8},9,0,true},
    {0x1425c64,0x124df60,nullptr,{0x8d,0x81,0xac,4,0,0,0xc2,4,0},9},
    {0x1425cb0,0x447880,nullptr,{0xb0,1,0xc3},3},
    {0x1425ce0,0x461180,nullptr,{0x33,0xc0,0xc3},3},
    {0,0x11b0813,nullptr,{0x6a,0,0x8d,0x4c,0x24,0x14,0x51,0x50,0x6a,0,0x8b,0xcd},12,0,true},
    {0,0x11b081f,nullptr,{0xff,0xd6,0x8b,7,0x8b,0xcf,0xff,0x90,0xcc,0,0,0},12,0,true},
    {0,0x11940e4,nullptr,{0x75,0x1a,0x84,0xc0,0x75,0x16},6,0,true},
    {0,0x1194100,nullptr,{0xff,0x74,0x24,0x64,0xff,0x74,0x24,0x6c,0xff,0x74,0x24,0x20},12,0,true},
    {0,0x119410c,nullptr,{0x8b,0x0d,0xff,0x74,0x24,0x28,0x56},2,0x182eb20,true,5},
    {0,0x1194117,nullptr,{0xe8,0x44,0x94,1,0,0x84,0xc0},7,0,true},
    // Native vfill=false bypasses only the vertex loop. Validate its
    // independent index call, capacity test, branch and vertex-count refresh.
    {0,0x11ad560,nullptr,{0x8b,0x44,0x24,8,0x56,0x8b,0xf1,0x85,0xc0,0x74,0x12},11,0,true},
    {0,0x11ad56b,nullptr,{0xff,0x74,0x24,0x14,0x50,0xff,0x74,0x24,0x10},9,0,true},
    {0,0x11ad574,nullptr,{0xe8,0x57,0x33,0,0,0x84,0xc0,0x74,0x1c},9,0,true},
    {0,0x11ad57d,nullptr,{0x8b,0x44,0x24,0x10,0x85,0xc0,0x74,0x1a,0xff,0x74,0x24,0x18},12,0,true},
    {0,0x11ad589,nullptr,{0x8b,0xce,0x50,0xff,0x74,0x24,0x10,0xe8,0x9b,0x0e,0,0},12,0,true},
    {0,0x11b08d0,nullptr,{0x51,0x53,0x55,0x56,0x8b,0x74,0x24,0x14,0x89,0x4c,0x24,0x0c},12,0,true},
    {0,0x11b08ea,nullptr,{0xff,0x52,0x3c,0x3b,0xf8,0x77,0x5f,0x80,0x7c,0x24,0x20,1},12,0,true},
    {0,0x11b08f6,nullptr,{0x8b,0x6c,0x24,0x1c,0x75,0x40,0x8b,6,0x8b,0xce},10,0,true},
    {0,0x11b0924,nullptr,{0xe8,0x37,0xfe,0xff,0xff,0x84,0xc0,0x74,0x23},9,0,true},
    {0,0x11b093c,nullptr,{0x8b,6,0x8b,0xce,0xff,0x50,0x44,0x5f,0x5e,0x89,0x45,0x24},12,0,true},
    // Only the observed SCREEN_RECT_MESH formatter and GRID_SURFACE_MESH
    // provider. The shared 11696F0 prefix/slot is already in the cloth pins.
    {0x1409048,0x4e74c0,nullptr,{0x8b,0x41,0x14,0xc3},4},
    {0x1409054,0x116ae00,nullptr,{0x55,0x8b,0xec,0x83,0xe4,0xf0,0x83,0xec,0x28,0x8b,0x45,8}},
    {0x140c7b8,0x116a8c0,nullptr,{0x8b,0x41,4,0x56,0x8b,0xb0,0x5c,8,0,0,0x8b,0x44}},
    {0x14090c4,0x4cdc70,nullptr,{0xb8,4,0,0,0,0xc3},6},
    {0x14090d0,0x11b11d0,nullptr,{0x8d,0x81,0xa4,4,0,0,0xc2,4,0},9},
    {0x140c814,0x5d66e0,nullptr,{0x8b,1,0xff,0x60,0x3c},5},
    {0x140c80c,0x1184070,nullptr,{0x8b,0x81,0x60,8,0,0,0xc3},7},
    {0x140c820,0x11b11a0,nullptr,{0x8d,0x81,0x58,6,0,0,0xc2,4,0},9},
    {0x140905c,0x11aaee6,nullptr,{0x81,0xe9,0x40,4,0,0,0xe9,0xcf,0xc5,0x33,0xff},11},
    {0x1409134,0x462cb0,nullptr,{0x32,0xc0,0xc3},3},
    {0,0x11696fc,nullptr,{0x8d,0xa9,0xc0,0xfb,0xff,0xff,0x57,0x8b,0x7c,0x24,0x34,0x8b},12,0,true},
    {0,0x1169708,nullptr,{0xcd,0x8b,0x37,0xff,0x13,0x8b,0x4c,0x24,0x30,0x8b,0x54,0x24},12,0,true},
    {0,0x1169714,nullptr,{0x2c,0xff,0x74,0x24,0x38,0xf,0xaf,0xc1,0x89,0x6c,0x24,0x18},12,0,true},
    {0,0x1169720,nullptr,{0x89,0x6c,0x24,0x24,0x89,0x54,0x24,0x28,3,0xc6,0x89,0x44},12,0,true},
    {0,0x116972c,nullptr,{0x24,0x14,0x8d,4,0xa,0x89,0x44,0x24,0x1c,0x8b,0xcd,0x8b},12,0,true},
    {0,0x1169738,nullptr,{7,0x89,0x44,0x24,0x20,0x8d,0x44,0x24,0x14,0x50,0x8d,0x44},12,0,true},
    {0,0x1169744,nullptr,{0x24,0x24,0x50,0xff,0x53,0xc,0x5f,0x5e,0x5d,0x5b,0x83,0xc4},12,0,true},
    {0,0x1169750,nullptr,{0x18,0xc2,0x10,0},4,0,true},
    {0,0x116ae0c,nullptr,{0x56,0x57,0x8b,0xb9,0x44,4,0,0,0x8b,0x10,0x8b,0x70},12,0,true},
    {0,0x116ae18,nullptr,{4,0x8b,0xce,0xc7,0x44,0x24,0x18,0xbd,0x37,0x86,0x35,0xf3},12,0,true},
    {0,0x116ae24,nullptr,{0xf,0x10,0x47,0x50,0xf3,0xf,0x11,0x44,0x24,0x10,0xf3,0xf},12,0,true},
    {0,0x116ae30,nullptr,{0x10,0x47,0x54,0xf3,0xf,0x11,0x44,0x24,0x14,0xc7,0x44,0x24},12,0,true},
    {0,0x116ae3c,nullptr,{0x1c,0,0,0,0,0xf,0x10,0x44,0x24,0x10,0xc7,0x44},12,0,true},
    {0,0x116ae48,nullptr,{0x24,0x20,0,0,0x80,0x3f,0xc7,0x44,0x24,0x24,0xff,0xff},12,0,true},
    {0,0x116ae54,nullptr,{0xff,0xff,0xf,0x11,2,0x89,0x54,0x24,0xc,0xf3,0xf,0x7e},12,0,true},
    {0,0x116ae60,nullptr,{0x44,0x24,0x20,0x66,0xf,0xd6,0x42,0x10,0x8b,6,0x8b,0},12,0,true},
    {0,0x116ae6c,nullptr,{0xff,0xd0,0xf3,0xf,0x10,0x47,0x50,0x8b,0x4c,0x24,0xc,3},12,0,true},
    {0,0x116ae78,nullptr,{0xc8,0xf3,0xf,0x11,0x44,0x24,0x10,0xf3,0xf,0x10,0x47,0x5c},12,0,true},
    {0,0x116ae84,nullptr,{0xf3,0xf,0x11,0x44,0x24,0x14,0xc7,0x44,0x24,0x18,0xbd,0x37},12,0,true},
    {0,0x116ae90,nullptr,{0x86,0x35,0xc7,0x44,0x24,0x1c,0,0,0,0,0xf,0x10},12,0,true},
    {0,0x116ae9c,nullptr,{0x44,0x24,0x10,0xc7,0x44,0x24,0x20,0,0,0,0,0xc7},12,0,true},
    {0,0x116aea8,nullptr,{0x44,0x24,0x24,0xff,0xff,0xff,0xff,0xf,0x11,1,0x89,0x4c},12,0,true},
    {0,0x116aeb4,nullptr,{0x24,0xc,0xf3,0xf,0x7e,0x44,0x24,0x20,0x66,0xf,0xd6,0x41},12,0,true},
    {0,0x116aec0,nullptr,{0x10,0x8b,0xce,0x8b,6,0x8b,0,0xff,0xd0,0xf3,0xf,0x10},12,0,true},
    {0,0x116aecc,nullptr,{0x47,0x58,0x8b,0x4c,0x24,0xc,3,0xc8,0xf3,0xf,0x11,0x44},12,0,true},
    {0,0x116aed8,nullptr,{0x24,0x10,0xf3,0xf,0x10,0x47,0x54,0xf3,0xf,0x11,0x44,0x24},12,0,true},
    {0,0x116aee4,nullptr,{0x14,0xc7,0x44,0x24,0x18,0xbd,0x37,0x86,0x35,0xc7,0x44,0x24},12,0,true},
    {0,0x116aef0,nullptr,{0x1c,0,0,0x80,0x3f,0xf,0x10,0x44,0x24,0x10,0xc7,0x44},12,0,true},
    {0,0x116aefc,nullptr,{0x24,0x20,0,0,0x80,0x3f,0xc7,0x44,0x24,0x24,0xff,0xff},12,0,true},
    {0,0x116af08,nullptr,{0xff,0xff,0xf,0x11,1,0x89,0x4c,0x24,0xc,0xf3,0xf,0x7e},12,0,true},
    {0,0x116af14,nullptr,{0x44,0x24,0x20,0x66,0xf,0xd6,0x41,0x10,0x8b,0xce,0x8b,6},12,0,true},
    {0,0x116af20,nullptr,{0x8b,0,0xff,0xd0,0xf3,0xf,0x10,0x47,0x58,0x8b,0x4c,0x24},12,0,true},
    {0,0x116af2c,nullptr,{0xc,0xf3,0xf,0x11,0x44,0x24,0x10,0xf3,0xf,0x10,0x47,0x5c},12,0,true},
    {0,0x116af38,nullptr,{0xf3,0xf,0x11,0x44,0x24,0x14,0xc7,0x44,0x24,0x18,0xbd,0x37},12,0,true},
    {0,0x116af44,nullptr,{0x86,0x35,0xc7,0x44,0x24,0x1c,0,0,0x80,0x3f,0xf,0x10},12,0,true},
    {0,0x116af50,nullptr,{0x44,0x24,0x10,0xc7,0x44,0x24,0x20,0,0,0,0,0xc7},12,0,true},
    {0,0x116af5c,nullptr,{0x44,0x24,0x24,0xff,0xff,0xff,0xff,0xf,0x11,4,1,0x5f},12,0,true},
    {0,0x116af68,nullptr,{0xf3,0xf,0x7e,0x44,0x24,0x1c,0x66,0xf,0xd6,0x44,1,0x10},12,0,true},
    {0,0x116af74,nullptr,{0x5e,0x8b,0xe5,0x5d,0xc2,0xc,0},7,0,true},
    {0,0x116a8cc,nullptr,{0x24,0xc,0x8d,0x14,0x40,0x8b,0x44,0x24,8,0xc1,0xe2,3},12,0,true},
    {0,0x116a8d8,nullptr,{0x8d,0xc,0x40,0x8b,0x44,0x24,0x10,0x8b,0,0x8d,4,0xc8},12,0,true},
    {0,0x116a8e4,nullptr,{0x8b,0xc8,0xb,0xca,0xb,0xce,0xf6,0xc1,0xf,0x74,0xf,0x52},12,0,true},
    {0,0x116a8f0,nullptr,{0x56,0x50,0xe8,0x89,0x8b,0x13,0,0x83,0xc4,0xc,0x5e,0xc2},12,0,true},
    {0,0x116a8fc,nullptr,{0x10,0,0x85,0xd2,0x74,0x12,0x2b,0xf0,0xf,0x10,4,6},12,0,true},
    {0,0x116a908,nullptr,{0x8d,0x40,0x10,0xf,0x11,0x40,0xf0,0x83,0xea,0x10,0x75,0xf0},12,0,true},
    {0,0x116a914,nullptr,{0x5e,0xc2,0x10,0},4,0,true},
    {0,0x11b07c5,nullptr,{0x8b,0xb,0x8b,1,0x8b,0x50,0x2c,0x8d,0x43,4,0x50,0x55},12,0,true},
    {0,0x11b07d1,nullptr,{0x55,0x8d,0x44,0x24,0x24,0x50,0xff,0xd2,0xeb,0x12,0x8b,0xb},12,0,true},
    {0,0x11b07dd,nullptr,{0x8d,0x54,0x24,0x20,0x6a,1,0xff,0x73,4,0x8b,1,0x55},12,0,true},
    {0,0x11b07e9,nullptr,{0x52,0xff,0x50,0x30,0x8b,8,0x8b,0x40,4,0x89,0x4c,0x24},12,0,true},
    {0,0x11b07f5,nullptr,{0x10,0x89,0x44,0x24,0x14,0x85,0xc9,0xf,0x84,0xb6,0,0},12,0,true},
    {0,0x11b0801,nullptr,{0,0x8b,0x6c,0x24,0x30,0x8b,0xcf,0x8b,0x45,0,0x8b,0x70},12,0,true},
    {0,0x11b080d,nullptr,{0xc,0x8b,7,0xff,0x50,0x44},6,0,true},
    {0,0x11b082b,nullptr,{0xa8,1,0x74,0x7e},4,0,true},
    // Both branches of the entire 1205F40 body must be the bounded synchronous writer.
    {0,0x1205f4b,nullptr,{0x56,0x8b,0x40,0x5c,0xc1,0xe2,6,0x8b,0x70,0x0c},10,0,true},
    {0,0x1205f55,nullptr,{0x8b,0x44,0x24,8,0xc1,0xe0,6,3,1,0x8b,0xc8},11,0,true},
    {0,0x1205f60,nullptr,{0x0b,0xce,0xf6,0xc1,0x0f,0x74,0x0f,0x52,0x56,0x50},10,0,true},
    {0,0x1205f6a,nullptr,{0xe8,0x11,0xd5,9,0,0x83,0xc4,0x0c,0x5e,0xc2,0x10,0},12,0,true},
    {0,0x1205f76,nullptr,{0x85,0xd2,0x74,0x16,0x2b,0xf0,0x0f,0x1f,0x40,0},10,0,true},
    {0,0x1205f80,nullptr,{0x0f,0x10,4,6,0x8d,0x40,0x10,0x0f,0x11,0x40,0xf0},11,0,true},
    {0,0x1205f8b,nullptr,{0x83,0xea,0x10,0x75,0xf0,0x5e,0xc2,0x10,0},9,0,true},
    {0,0x121ed40,nullptr,{0x83,0xec,0x48,0x56,0x57,0x8b,0xf9},7,0,true},
    {0,0x11f4c0b,nullptr,{0xf0,0x0f,0xc1,0x81},4,0,true},
    {0,0x11fbaf0,nullptr,{0x33,0xd2,0x8d,0x81},4,0,true},
    {0,0x11fbaf8,nullptr,{0x87,0x10,0x33,0xd2,0x8d,0x81},6,0,true},
    {0,0x121edfc,nullptr,{0x8b,0x87},2,0,true},
    {0,0x11b5de0,nullptr,{0x57,0x8b,0x7c,0x24,8,0x8b,0x47,4},8,0,true},
    {0,0x123b5f0,nullptr,{0x56,0x8b,0xf1,0x57,0x8b,0x7c,0x24,0x0c},8,0,true}
};
#undef ROUTE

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
    if (GetCurrentThreadId() != mainThread || !current || !witness) { CallBody(cpu,body,shape); return; }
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
    Record r{};
    Scope scope;
    const bool guardScope = entered && Production();
    const bool record = entered && GetCurrentThreadId() == mainThread &&
        (guardScope ? (phase == Renderer || phase == ImpostorPublication || (phase == Submission && current)) :
                      (phase != BattleUiSprite || spriteDepth) && Enabled());
    if (entered && reuse && armed && (phase == Renderer || phase == ImpostorPublication || phase == Submission) &&
        !record) InterlockedIncrement(&foreignEpoch);
    if (record) {
        r.version = 1; r.phase = phase; r.tid = mainThread; r.flags = 0;
        if (!guardScope) Counts(r, s[6], s+12);
        if (reuse) {
            if (phase == ImpostorPublication) {
                if (!current) { reuse->epoch = foreignEpoch; InterlockedExchange(&armed,1); }
                Publication(r,s);
            }
            if (current && (phase == Renderer || (phase == Submission && reuse->fill.scope))) RefuseScope();
        }
        if (phase == Renderer || phase == Submission) {
            Open(scope,r);
            scope.viewObject = phase == Submission ? s[12] : 0;
        }
        if (phase == SpriteDispatch) ++spriteDepth;
        if (!guardScope) QueryPerformanceCounter(&r.begin);
    }
    __try {
        CallBody(cpu, body, args);
    } __finally {
        if (record) {
            if (phase == SpriteDispatch) --spriteDepth;
            if (reuse && phase == ImpostorPublication && AbnormalTermination()) reuse->published = false;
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
CodeSite traceSites[] = {
    {0x76f5b0,5,{0x83,0xec,0x0c,0x56,0x57},OwnerGate,&ownerNext},
    {0x1136680,7,{0x57,0x8b,0xf9,0x80,0x7f,0x18,0},DescriptorGate,&descriptorNext},
    {0x11465b5,6,{0x6a,0,0x8b,0xcb,0xff,0xd6},InitialPartGate,&InitialPartGateNext},
    {0x11465eb,6,{0x6a,0,0x8b,0xcb,0xff,0xd6},InitialWholeGate,&InitialWholeGateNext},
    {0x1161193,7,{0x80,0xbf,0x18,0x0d,0,0,0},ResetGate,&resetNext},
    {0x116cf20,6,{0x8b,0x0d},DeviceGate,&deviceNext},
    {0x1183315,6,{0x8b,1,0x51,0xff,0x50,0x2c},LockGate,&lockNext},
    {0x11940de,6,{0x88,0x44,0x24,0x68,0x84,0xdb},PreFillGate,&fillNext},
    {0x1194112,5,{0xff,0x74,0x24,0x28,0x56},DecisionGate,&decisionNext},
    {0x1197f70,5,{0x83,0xec,0x18,0x53,0x55},BuffersGate,&buffersNext},
    {0x119c6ed,6,{0xff,0x90,0x90,1,0,0},BindGate,&bindNext},
    {0x119c755,5,{0xe8,0x96,0xee,9,0},IndexGate,&indexNext},
    {0x11ad048,5,{0x8b,8,0xff,0x51,0x30},UnlockGate,&unlockNext},
    {0x11ad52d,6,{0x50,0x6a,0,0xff,0x52,0x10},InstancePartGate,&instancePartNext},
    {0x11adea7,5,{0x50,0x6a,0,0xff,0xd6},InstanceVerticesGate,&instanceVerticesNext},
    {0x11adf51,5,{0xe8,0xca,0x53,0x0f,0},InstanceIndicesGate,&instanceIndicesNext},
    {0x11b081b,6,{0x6a,0,0x8b,0xcd,0xff,0xd6},MainWriterGate,&MainWriterGateNext},
    {0x11b0887,6,{0x6a,0,0x8b,0xcd,0xff,0xd6},ExtraWriterGate,&ExtraWriterGateNext},
    {0x11e4f20,5,{0x51,0x53,0x56,0x8b,0xf1},ManagerGate,&managerNext},
    {0x11f3b24,5,{0xe8,0x17,0xb2,2,0},GenerateGate,&generateNext},
    {0x12000fe,6,{0xff,0x90,0x48,1,0,0},DrawGate,&drawNext},
    {0x121eebe,5,{0xe8,0x1d,0x6f,0xf9,0xff},RootGate,&rootNext},
    {0x123b60a,6,{0xff,0x90,0xa0,1,0,0},ResultGate,&resultNext}
};
CodeSite constantSites[] = {
    {0x66891,5,{0x8b,0x55,0x14,0x8b,0xc3},ConstantGate,&constantNext}
};
// The stock executable imports this module at load time. Authenticate the
// already loaded DLL, never load a substitute or scan for a similar routine.
bool ConstantImage() {
    const auto module = GetModuleHandleW(L"d3d9.dll");
    if (!module || (d3d9 && d3d9 != reinterpret_cast<U>(module))) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || U(dos->e_lfanew) > 4096-sizeof(IMAGE_NT_HEADERS32)) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(reinterpret_cast<U>(module)+dos->e_lfanew);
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
    static const uint8_t expected[] = {
        0xda,0x33,0x2f,0x72,0x1a,0x59,0xdc,0x73,0xf8,0xfd,0xb3,0x2a,0xcd,0x67,0x55,0xdd,
        0x0d,0xda,0xe7,0x26,0xf7,0x83,0x42,0xd8,0xd7,0x3c,0x32,0xb1,0x4a,0xbb,0x21,0xe5
    };
    uint8_t digest[32];
    BCRYPT_ALG_HANDLE alg = nullptr;
    bool matched = false;
    if (!BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)) {
        matched = !BCryptHash(alg,nullptr,0,bytes,size.LowPart,digest,sizeof(digest)) &&
                  !memcmp(digest,expected,sizeof(expected));
        BCryptCloseAlgorithmProvider(alg,0);
    }
    UnmapViewOfFile(bytes);
    if (!matched) return false;
    // A thread can have fetched the jump before Stop. Its continuation, like
    // the pinned runtime gate, must stay valid after the transaction drains.
    HMODULE pinned;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(module),&pinned) || pinned != module) return false;
    d3d9 = reinterpret_cast<U>(module);
    constantNext = d3d9+0x66896;
    return true;
}
bool ConstantPins() {
    for (U page : {0x1000u,0x48000u,0x56000u,0x66000u,0x7d000u,0x84000u,0x8c000u,
                   0xe1000u,0x11c000u,0x11f000u,0x123000u,0x124000u})
        if (!Page(d3d9,d3d9+page,Executable)) return false;
    const U table = d3d9+0x1008;
    if (Word(table+94*4) != d3d9+0x11fcf0 || Word(table+95*4) != d3d9+0x11c460 ||
        Word(table+139*4) != d3d9+0x66860 || Word(table+158*4) != d3d9+0x76280) return false;
    const auto pin = [](U offset,const auto& bytes) {
        return !memcmp(reinterpret_cast<const void*>(d3d9+offset),bytes,sizeof(bytes)-1);
    };
    // Template assignment, shadow pointer and extent, private table copy,
    // direct-mode slot promotion, Begin/EndStateBlock and error fallback.
    if (!pin(0x56c0d,"\xc7\x06") || Word(d3d9+0x56c0f) != table ||
        !pin(0x8c3b0,"\x89\x8b\xf4\x2e\x00\x00\x85\xc9\x0f\x84\x36\xc6\x00\x00\x8b\x83\xd0\x2e\x00\x00"
                     "\x33\xff\xc1\xe0\x04\x50\x57\x51\xe8\x75\xfc\xff\xff") ||
        !pin(0x8c6b1,"\x83\xbb\x58\x2f\x00\x00\x00\x75\x17\x8b\x33\x8d\xbb\x5c\x2f\x00\x00\xb9\xaf\x00"
                     "\x00\x00\x89\xb3\x58\x2f\x00\x00\x89\x3b\xf3\xa5\x8b\xcb\xe8\xd9\x10\xff\xff") ||
        !pin(0x7d7b1,"\xf6\x41\x48\x04\x0f\x85\xcc\x00\x00\x00") ||
        !pin(0x7d7f7,"\x8b\x81\x88\x31\x00\x00\x89\x81\xd4\x30\x00\x00") ||
        !pin(0x123df2,"\x83\x8e\xcc\x2b\x00\x00\x04\x8d\xbe\x5c\x2f\x00\x00\x8b\xb6\x58\x2f\x00\x00\x6a"
                      "\x77\x59\xf3\xa5") ||
        !pin(0x124229,"\x83\xe0\xfb\x89\x83\xcc\x2b\x00\x00\xe8\x62\x8d\x00\x00\x8b\xcb\xe8\x73\x95\xf5\xff") ||
        !pin(0xe1239,"\x83\x4b\x30\x02\x8d\xbb\x5c\x2f\x00\x00\x8b\x43\x30\x8b\xb3\x58\x2f\x00\x00\x6a"
                     "\x77\x59\xf3\xa5")) return false;
    // Verify the live EBP frame helper, bounds and normal/recording split,
    // internal call, conditional lock, copy loop and getter shadow address.
    return pin(0x84a21,"\x50\x64\xff\x35\x00\x00\x00\x00\x8d\x44\x24\x0c\x2b\x64\x24\x0c\x53\x56\x57\x89\x28\x8b\xe8\xa1") &&
        pin(0x489f4,"\x8b\xff\x55\x8b\xec\x83\x7d\x0c\x00\x8b\x45\x08\x57\x8b\xf9\x89\x07\x75\x14\x33"
                    "\xc0\x89\x47\x04\x8b\x07\x83\x78\x18\x00\x75\x21") &&
        pin(0x11fcf0,"\x6a\x10\xb8") && Word(d3d9+0x11fcf3) == d3d9+0x8fa7b &&
        pin(0x11fcf7,"\xe8\x25\x4d\xf6\xff\x8b\x7d\x08\x33\xdb\x8b\xcf\xf7\xd9\x53\x1b\xc9\x8d\x47\x04"
                     "\x23\xc8\x51\x8d\x4d\xe4\xe8\xde\x8c\xf2\xff\x89\x5d\xfc\xf7\x47\x30\x02\x00\x00"
                     "\x00\x75\x33\x8b\x4d\x0c\x33\xc0\x03\x4d\x14\x13\xc3\x3b\xc3\x72\x5b\x77\x08\x3b"
                     "\x8f\xd0\x2e\x00\x00\x76\x51") &&
        pin(0x11fd8b,"\xff\x75\x14\xc6\x45\xfc\x01\xf6\x87\xcc\x2b\x00\x00\x04\xff\x75\x10\xff\x75\x0c"
                     "\x74\x3e\x8b\x8f\xb8\x2c\x00\x00\xe8\xe0\xef\x00\x00") &&
        pin(0x11fddf,"\x8b\x07\x57\x8b\xb0\x2c\x02\x00\x00\x8b\xce\xff\x15") &&
        Word(d3d9+0x11fdec) == d3d9+0x164790 &&
        pin(0x11fdf0,"\xff\xd6\x83\x4d\xfc\xff\x8b\xf8\x8b\x75\xe4\x39\x5e\x18\x74\x07\x56\xff\x15") &&
        pin(0x66860,"\x6a\x14\xb8") && Word(d3d9+0x66863) == d3d9+0x8decf &&
        pin(0x66867,"\xe8\xb5\xe1\x01\x00\x8b\x5d\x0c\x33\xc0\x8b\x4d\x08\x8b\xd3\x03\x55\x14\x13\xc0"
                    "\x85\xc0\x72\x12\x0f\x87\xb4\x7e\x03\x00\x3b\x91\xd0\x2e\x00\x00\x0f\x87\xa8\x7e"
                    "\x03\x00\x8b\x55\x14\x8b\xc3\x8b\x7d\x10\x8b\xf2\xc1\xe0\x04\x03\x81\xf4\x2e\x00"
                    "\x00\x81\xe6\xff\xff\xff\x0f\x74\x26\x2b\xc7\x8b\xde\x8b\xd7\x66\x0f\x1f\x44\x00"
                    "\x00\x8b\xf2\x8d\x3c\x10\x83\xc2\x10\xa5\xa5\xa5\xa5\x83\xeb\x01\x75\xe9\x8b\x5d"
                    "\x0c\x8b\x7d\x10\x8b\x55\x14\x83\x65\xfc\x00") &&
        pin(0x11c5c0,"\xc1\xe2\x04\xc1\xe1\x04\x03\x8e\xf4\x2e\x00\x00\x52\x51\xff\x75\x10\xe8\xc6\x84\xf6\xff");
}
bool GuardSite(const CodeSite& site) {
    return site.gate == BeginGate || site.gate == EndGate || site.gate == SubmissionGate;
}
// Frozen whole-instruction transaction. In particular 1194873 spans three
// instructions, so a thread between them must refuse publication and rollback.
template<size_t SiteCount> U SwapCode(bool install, CodeSite (&sites)[SiteCount], bool scopeOnly = false,
                                      U module = image, U origin = Base) {
    const U bias = module-origin;
    uint8_t patch[SiteCount][7]{};
    bool selected[SiteCount]{};
    U any = 0;
    for (U i=0; i<SiteCount; ++i) {
        const auto& site = sites[i];
        if (install && ((scopeOnly && !GuardSite(site)) || (site.gate == PreFillGate && Production()) ||
            (site.gate == DecisionGate && !Production()))) continue;
        if (!install && !site.owned && !site.protection && !site.flush) continue;
        any = site.va;
        patch[i][0] = site.next ? 0xe9 : 0xe8;
        const U rel = reinterpret_cast<U>(site.gate)-(bias+site.va)-5;
        memcpy(patch[i]+1,&rel,4);
        patch[i][5] = patch[i][6] = 0x90;
    }
    if (!any) return 0;
    kntwr_entry_patch::FrozenThreads peers;
    if (!peers.Freeze(0,0,{})) return any;
    if (install && !origin && !ConstantPins()) return any;
    for (U i=0; i<peers.count; ++i) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(peers.handles[i],&context)) return any;
        for (const auto& site : sites) {
            const U address = bias+site.va;
            if (context.Eip > address && context.Eip < address+site.size) return site.va;
        }
    }
    U refused = 0;
    for (U i=0; i<SiteCount; ++i) {
        auto& site = sites[i];
        if (!patch[i][0] || (!install && !site.owned)) continue;
        const U address = bias+site.va;
        if (!Page(module,address,Executable)) return site.va;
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
        if (!VirtualProtect(reinterpret_cast<void*>(bias+site.va),site.size,PAGE_EXECUTE_READWRITE,&old)) {
            refused = site.va; ready = false; break;
        }
        if (!site.protection) site.protection = old;
    }
    if (ready) for (U i=0; i<SiteCount; ++i) if (selected[i]) {
        auto& site = sites[i];
        memcpy(reinterpret_cast<void*>(bias+site.va),install ? patch[i] : site.stock,site.size);
        site.owned = install;
        site.flush = true;
    }
    for (U i=SiteCount; i; --i) {
        auto& site = sites[i-1];
        auto* code = reinterpret_cast<void*>(bias+site.va);
        DWORD old;
        if (site.flush && FlushInstructionCache(GetCurrentProcess(),code,site.size)) site.flush = false;
        if (site.protection && VirtualProtect(code,site.size,site.protection,&old)) site.protection = 0;
        if (site.flush || site.protection) refused = site.va;
    }
    return refused;
}
template<size_t N, size_t M>
U CheckSites(U base, U size, CodeSite (&code)[N], Pin (&dependencies)[M], bool scopeOnly = false) {
    for (const auto& site : code) {
        if (scopeOnly && !GuardSite(site)) continue;
        const U address = base+site.va-Base;
        if (site.owned || site.protection || site.flush || size < site.va-Base+site.size ||
            !Page(base,address,Executable) || memcmp(reinterpret_cast<void*>(address),site.stock,site.size)) return site.va;
    }
    for (const auto& pin : dependencies) {
        if (scopeOnly && pin.gate != RendererGate && pin.gate != ImpostorGate &&
            pin.gate != SubmissionGate && pin.gate != UploadGate && pin.slot != 0x1409068 &&
            !(pin.direct && !pin.gate)) continue;
        const U slot = base + pin.slot - Base, native = base + pin.native - Base;
        if (!pin.direct && (pin.owned || pin.dirty || size < pin.slot-Base+4 ||
            !Page(base,slot,PAGE_READONLY) || Word(slot) != native)) return pin.slot;
        if (size < pin.native-Base+pin.prefix+(pin.absolute ? 4 : 0)+pin.suffix || !Page(base,native,Executable) ||
            memcmp(reinterpret_cast<const void*>(native),pin.bytes,pin.prefix) ||
            (pin.absolute && Word(native+pin.prefix) != base+pin.absolute-Base) ||
            (pin.suffix && memcmp(reinterpret_cast<const void*>(native+pin.prefix+4),pin.bytes+pin.prefix,pin.suffix)))
            return pin.native;
    }
    return 0;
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
bool Active() { return admission >= 0 && !production; }
U ClothGate(U base, U site) {
    if (admission < 0 || image != base) return 0;
    const auto& renderer = pins[Renderer-1];
    if (site == renderer.slot && renderer.owned) return reinterpret_cast<U>(renderer.gate);
    if ((site == 0x11ad048 || site == 0x11b081b || site == 0x1194112) && reuse)
        for (const auto& call : traceSites)
            if (call.va == site && call.owned) return reinterpret_cast<U>(call.gate);
    if (site == pins[UploadCall-1].slot || site == pins[CopyCall-1].slot) {
        for (const auto& call : sites)
            if (call.va == site && call.owned) return reinterpret_cast<U>(call.gate);
    }
    return 0;
}
static U Install(U base, U size, U tid, bool produce) {
    if (!base || !tid || size < 0x182ef70-Base || size > Unknown-base ||
        (image && (image != base || imageSize != size))) return ERROR_INVALID_PARAMETER;
    if (provider || production || admission != Closed || (produce && Requested())) return ERROR_BUSY;
    if (const U refused = CheckSites(base,size,sites,pins,produce)) return refused;
    const auto requested = [](const wchar_t* name) {
        wchar_t value[2];
        return GetEnvironmentVariableW(name,value,2) == 1 && value[0] == L'1';
    };
    const bool vs = requested(L"KNTWR_VS_CONSTANT_TRACE");
    if (vs && (!produce || requested(L"KNTWR_IMPOSTOR_REUSE_TRACE") || requested(L"KNTWR_RENDER_DIAGNOSTICS")))
        return ERROR_BUSY;
    const bool trace = produce || (Requested() && requested(L"KNTWR_IMPOSTOR_REUSE_TRACE"));
    U ranges = 0, tasks = 0;
    if (trace) {
        deviceGlobal = base+0x182ef6c-Base;
        for (auto& site : traceSites)
            if (site.next == &deviceNext) memcpy(site.stock+2,&deviceGlobal,4);
        if (const U refused = CheckSites(base,size,traceSites,tracePins)) return refused;
        // Stock, canonical gameplay patch, or the expanded large-battle task array.
        // Require matching operands at reservation, consumption and both exchanges.
        ranges = Word(base+0x121edfe-Base);
        tasks = Word(base+0x11f4bf6-Base);
        if (!((ranges == 0x400e8 && tasks == 0x1a00ec) ||
              (ranges == 0x800e8 && (tasks == 0x3400ec || tasks == 0xb800ec))) ||
            Word(base+0x11f4c0f-Base) != ranges || Word(base+0x11fbaf4-Base) != ranges ||
            Word(base+0x11fbafe-Base) != tasks) return 0x121edfe;
    }
    if (produce) {
        if (vs && !ConstantImage()) return ERROR_BAD_EXE_FORMAT;
        memset(&guard,0,sizeof(guard));
        guardTable = base+0x1425c14-Base;
        production = 1;
    } else {
        witness = static_cast<Witness*>(VirtualAlloc(nullptr,sizeof(Witness)+(trace ? sizeof(Reuse)+sizeof(Samples) : 0),
                                                    MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
        if (!witness) return GetLastError();
    }
    if (!produce || vs) {
        const U error = EventRegister(&Provider,nullptr,nullptr,&provider);
        if (error) {
            provider = 0;
            if (witness) VirtualFree(witness,0,MEM_RELEASE);
            witness = nullptr;
            production = 0;
            return error;
        }
    }
    if (!image) { // Pinned even across Stop, including fetched-but-not-entered gates.
        image = base; imageSize = size;
        nativeUpload = image+pins[UploadCall-1].native-Base;
        for (const auto& site : sites) if (site.next) *site.next = image+site.va-Base+site.size;
    }
    mainThread = tid;
    if (vs) {
        if (const U site = SwapCode(true,constantSites,false,d3d9,0)) {
            const U refused = Stop();
            return refused ? refused : site;
        }
    }
    if (trace) {
        static_assert(sizeof(Witness)%alignof(Reuse) == 0);
        static_assert(sizeof(Reuse)%alignof(Samples) == 0);
        reuse = produce ? &guard : reinterpret_cast<Reuse*>(witness+1);
        if (!produce) samples = reinterpret_cast<Samples*>(reuse+1);
        reuse->rangeCount = ranges;
        reuse->taskCount = tasks;
        nativeGenerate = At(0x121ed40); nativeRoot = At(0x11b5de0); nativeIndex = At(0x123b5f0);
        nativeMemset = At(0x12a3320);
        for (const auto& site : traceSites) *site.next = At(site.va)+site.size;
        for (auto& pin : tracePins) if (pin.forward) {
            *pin.forward = At(pin.native);
            if (!Swap(pin,true)) {
                const U refused = Stop();
                return refused ? refused : pin.slot;
            }
        }
        if (const U site = SwapCode(true,traceSites)) {
            const U refused = Stop();
            return refused ? refused : site;
        }
    }
    for (auto& pin : pins) if (!pin.direct && pin.gate &&
            (!produce || pin.gate == RendererGate || pin.gate == ImpostorGate) && !Swap(pin,true)) {
        const U refused = Stop();
        return refused ? refused : pin.slot;
    }
    if (const U site = SwapCode(true,sites,produce)) {
        const U refused = Stop();
        return refused ? refused : site;
    }
    if (produce) {
        InterlockedIncrement(&receiptSequence);
        for (U i=ReuseRenderers; i<ReuseWords; ++i) receipt[i] = 0;
        receipt[ReuseInstalled] = 1;
        InterlockedIncrement(&receiptSequence);
    }
    InterlockedExchange(&admission, 0);
    return 0;
}
U Start(U base, U size, U tid) { return Install(base,size,tid,false); }
U StartReuse(U base, U size, U tid) {
    const U error = Install(base,size,tid,true);
    if (error) receipt[ReuseLastRefusal] = error;
    return error;
}
void ReuseSnapshot(volatile U* words) {
    for (;;) {
        const LONG before = receiptSequence;
        if (before&1) { YieldProcessor(); continue; }
        for (U i=0; i<ReuseWords; ++i) words[i] = receipt[i];
        if (before == receiptSequence) return;
    }
}
U Stop() {
    InterlockedOr(&admission, Closed);
    const ULONGLONG deadline = GetTickCount64()+15000;
    while (admission != Closed) {
        if (GetTickCount64() >= deadline) {
            if (production) receipt[ReuseLastRefusal] = ERROR_TIMEOUT;
            return ERROR_TIMEOUT;
        }
        Sleep(1);
    }
    InterlockedExchange(&armed,0);
    reuse = nullptr;
    samples = nullptr;
    if (witness) {
        VirtualFree(witness,0,MEM_RELEASE);
        witness = nullptr;
    }
    U refused = SwapCode(false,sites);
    if (const U site = SwapCode(false,traceSites)) refused = site;
    if (const U site = SwapCode(false,constantSites,false,d3d9,0)) refused = site;
    for (U i=sizeof(tracePins)/sizeof(tracePins[0]); i; --i) {
        auto& pin = tracePins[i-1];
        if ((pin.owned || pin.dirty) && !Swap(pin,false)) refused = pin.slot;
    }
    for (U i = PinCount; i; --i) {
        auto& pin = pins[i-1];
        if (!pin.direct && (pin.owned || pin.dirty) && !Swap(pin, false)) refused = pin.slot;
    }
    if (production) {
        if (refused) receipt[ReuseLastRefusal] = refused;
        else { receipt[ReuseInstalled] = 0; production = 0; }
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
