#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstring>
#include "native_move_census.h"
#include "native_move_guard.h"
#include "core/kntwr_guard.h"
#include "kntwr_runtime.h"

namespace kntwr_move_census {
namespace {
namespace guard = kntwr_move_guard;
static_assert(sizeof(void*) == 4 && KNTWR_BRAIN_STAGE_WORDS == 71);
static_assert(KNTWR_STAGE_reason_local_quiet + U(guard::Reason::Count) == KNTWR_STAGE_quiet_zero_direct_no_commit);
using Row = U[KNTWR_BRAIN_STAGE_WORDS];
SRWLOCK lock = SRWLOCK_INIT;
Row totals;
Hooks hooks;
U delta, stock, ordinalMod;

// Only the tick owner touches the pending sample. Nothing here survives as
// readability, lifetime or alias evidence for the next native occurrence.
struct Sweep {
    Row words;
    U manager, base, count, run, callbackBin;
    LONGLONG callbackStart;
    bool active, failed;
} sweep;

void Add(Row& w, U index, U n = 1) {
    if (n > UINT32_MAX - w[index]) {
        w[index] = UINT32_MAX;
        w[KNTWR_STAGE_saturated] = 1;
    } else w[index] += n;
}
uint64_t Ticks(const Row& w, U i) { return w[i] | (uint64_t(w[i+1]) << 32); }
void AddTicks(Row& w, U i, uint64_t n) {
    const uint64_t prev = Ticks(w, i);
    if (n > UINT64_MAX - prev) {
        w[i] = w[i+1] = UINT32_MAX;
        w[KNTWR_STAGE_saturated] = 1;
    } else {
        w[i] = U(prev + n);
        w[i+1] = U((prev + n) >> 32);
    }
}
LONGLONG Now() {
    LARGE_INTEGER t;
    if (QueryPerformanceCounter(&t) && t.QuadPart >= 0) return t.QuadPart;
    sweep.failed = true;
    return 0;
}
void Elapsed(U i, LONGLONG start) {
    const LONGLONG end = Now();
    if (end < start) sweep.failed = true;
    else AddTicks(sweep.words, i, uint64_t(end - start));
}

// At most two identities per candidate, at most half full. Stamps avoid
// clearing the table at every refusal; collisions compare the complete key.
constexpr U MaxRun = 128;
struct Key { U value, stamp; } keys[4 * MaxRun];
U stamp;
Key& Slot(U value) {
    constexpr U mask = 4 * MaxRun - 1;
    U i = ((value >> 2) * 2654435761u) & mask;
    while (keys[i].stamp == stamp && keys[i].value != value) i = (i + 1) & mask;
    return keys[i];
}
void CloseRun() {
    const U n = sweep.run;
    if (!n) return;
    Add(sweep.words, KNTWR_STAGE_runs_1 + (n == 1 ? 0 : n < 4 ? 1 : n < 8 ? 2 : n < 16 ? 3 : n < 64 ? 4 : 5));
    sweep.run = 0;
}
void Candidate(U actor, U timer) {
    if (actor == timer) {
        CloseRun();
        Add(sweep.words, KNTWR_STAGE_timer_barriers);
        return;
    }
    if (sweep.run) {
        const U barrier = Slot(actor).stamp == stamp ? KNTWR_STAGE_actor_barriers :
            timer && Slot(timer).stamp == stamp ? KNTWR_STAGE_timer_barriers :
            sweep.run == MaxRun ? KNTWR_STAGE_capacity_barriers : 0;
        if (barrier) { Add(sweep.words, barrier); CloseRun(); }
    }
    if (!sweep.run && !++stamp) { std::memset(keys, 0, sizeof(keys)); stamp = 1; }
    Slot(actor) = {actor, stamp};
    if (timer) Slot(timer) = {timer, stamp};
    ++sweep.run;
}

bool Identify(U& model, U& tick) {
    bool ok = false;
    ++kntwr::probeDepth;
    __try { ok = hooks.identify(sweep.manager, totals[KNTWR_STAGE_generation], model, tick); }
    __except(EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    --kntwr::probeDepth;
    return ok;
}
void Publish(bool stale) {
    Row& w = sweep.words;
    CloseRun();
    AcquireSRWLockExclusive(&lock);
    Add(totals, KNTWR_STAGE_calls, w[KNTWR_STAGE_calls]);
    Add(totals, KNTWR_STAGE_attempts, w[KNTWR_STAGE_attempts]);
    if (sweep.failed || stale) {
        Add(totals, KNTWR_STAGE_partial, w[KNTWR_STAGE_attempts]);
        if (stale) Add(totals, KNTWR_STAGE_stale);
    } else {
        Add(totals, KNTWR_STAGE_completed);
        totals[KNTWR_STAGE_last_complete_tick] = w[KNTWR_STAGE_last_complete_tick];
        totals[KNTWR_STAGE_last_complete_model] = w[KNTWR_STAGE_last_complete_model];
        for (U i = KNTWR_STAGE_occurrences; i < KNTWR_STAGE_quiet_callback_qpc_lo; ++i) Add(totals, i, w[i]);
        for (U i = KNTWR_STAGE_quiet_callback_qpc_lo; i <= KNTWR_STAGE_guard_qpc_lo; i += 2) AddTicks(totals, i, Ticks(w, i));
        Add(totals, KNTWR_STAGE_list_changes, w[KNTWR_STAGE_list_changes]);
    }
    totals[KNTWR_STAGE_saturated] |= w[KNTWR_STAGE_saturated];
    ReleaseSRWLockExclusive(&lock);
    sweep.active = false;
}
bool Begin(U manager) {
    if (!hooks.owner()) return false;
    const bool selected = !ordinalMod;
    ordinalMod = (ordinalMod + 1) % KNTWR_BRAIN_STAGE_CADENCE;
    if (sweep.active) {
        sweep.failed = true;
        Add(sweep.words, KNTWR_STAGE_calls);
        if (selected) Add(sweep.words, KNTWR_STAGE_attempts);
        hooks.route(1);
        return false;
    }
    if (!selected) {
        AcquireSRWLockExclusive(&lock);
        Add(totals, KNTWR_STAGE_calls);
        ReleaseSRWLockExclusive(&lock);
        hooks.route(1);
        return false;
    }
    sweep = {};
    sweep.active = true;
    sweep.manager = manager;
    sweep.words[KNTWR_STAGE_calls] = sweep.words[KNTWR_STAGE_attempts] = 1;
    if (!Identify(sweep.words[KNTWR_STAGE_last_complete_model], sweep.words[KNTWR_STAGE_last_complete_tick])) {
        Publish(true);
        hooks.route(1);
        return false;
    }
    hooks.route(ObservedRoute);
    return true;
}
void Before(U actor) {
    const LONGLONG start = Now();
    guard::Result result{};
    ++kntwr::probeDepth;
    __try { result = guard::Classify(actor, delta); }
    __except(EXCEPTION_EXECUTE_HANDLER) { sweep.failed = true; }
    --kntwr::probeDepth;
    Elapsed(KNTWR_STAGE_guard_qpc_lo, start);
    if (sweep.failed) return;
    Row& w = sweep.words;
    Add(w, KNTWR_STAGE_occurrences);
    Add(w, KNTWR_STAGE_reason_local_quiet + U(result.reason));
    const U f = result.flags;
    if (f & guard::DirectEntry) Add(w, KNTWR_STAGE_direct_entry);
    if (f & guard::MoveNode) Add(w, KNTWR_STAGE_move_node);
    if (f & guard::Route4) Add(w, KNTWR_STAGE_route4);
    if (f & guard::Route5) Add(w, KNTWR_STAGE_route5);
    if (result.reason == guard::Reason::LocalQuiet) {
        const U driver = f & guard::ZeroDirect ? 0 : f & guard::ZeroWatcher ? 1 : 2;
        Add(w, KNTWR_STAGE_quiet_zero_direct_no_commit + 2 * driver + !!(f & guard::Commit));
        if (f & guard::HasTimer) Add(w, KNTWR_STAGE_quiet_timer_present);
        Candidate(actor, result.timer);
        sweep.callbackBin = KNTWR_STAGE_quiet_callback_qpc_lo;
    } else {
        CloseRun();
        sweep.callbackBin = KNTWR_STAGE_other_callback_qpc_lo;
    }
    sweep.callbackStart = Now();
}

// PUSHAD frame. The loop itself performs exactly the native game reads;
// capture the list pair from those registers, never from an extra dereference.
struct Registers { U edi, esi, ebp, esp, ebx, edx, ecx, eax; };
enum Event : U { SelectSweep, InitialList, Active, Skipped, Returned, Reloaded, Finished };
U __stdcall Observe(Event event, const Registers* r) {
    if (event == SelectSweep) return Begin(r->ecx);
    if (event == Finished) {
        U model = 0, tick = 0;
        const bool stale = !Identify(model, tick) || model != sweep.words[KNTWR_STAGE_last_complete_model] ||
                           tick != sweep.words[KNTWR_STAGE_last_complete_tick];
        Publish(stale);
    } else if (!sweep.failed) {
        switch (event) {
        case InitialList: sweep.base = r->esi; sweep.count = r->eax; break;
        case Active: Before(r->ecx); break;
        case Skipped: Add(sweep.words, KNTWR_STAGE_occurrences); Add(sweep.words, KNTWR_STAGE_skipped); break;
        case Returned: Elapsed(sweep.callbackBin, sweep.callbackStart); break;
        case Reloaded:
            if (sweep.base != r->eax || sweep.count != r->ecx) {
                Add(sweep.words, KNTWR_STAGE_list_changes);
                CloseRun();
                sweep.base = r->eax;
                sweep.count = r->ecx;
            }
            break;
        default: break;
        }
    }
    return 1;
}

// Save before entering any C++ (including struct-return copies). FS:[34h]
// is Win32 TEB.LastErrorValue. Only the observer gets a clean, masked FP
// environment; retain rounding, x87 precision, DAZ and FTZ for predicates.
__declspec(naked) void Probe() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        mov eax, dword ptr fs:[34h]
        mov [esp+520], eax
        cld
        fninit
        mov ax, word ptr [esp]
        or ax, 3fh
        mov [esp+512], ax
        fldcw word ptr [esp+512]
        mov eax, [esp+24]
        and eax, 0ffffffc0h
        or eax, 1f80h
        mov [esp+516], eax
        ldmxcsr dword ptr [esp+516]
        push ebp
        push dword ptr [ebp+40]
        call Observe
        mov ecx, [esp+520]
        mov dword ptr fs:[34h], ecx
        fxrstor [esp]
        mov esp, ebp
        test eax, eax
        jz original
        popad
        popfd
        ret 4
    original:
        popad
        popfd
        lea esp, [esp+8]
        jmp dword ptr [stock]
    }
}

__declspec(naked) void __fastcall Dispatch(void*) {
    __asm {
        push SelectSweep
        call Probe
        push esi
        push edi
        mov edi, ecx
        mov esi, [edi+264h]
        mov eax, [edi+260h]
        push InitialList
        call Probe
        lea eax, [esi+eax*4]
        cmp esi, eax
        je done
    next:
        mov ecx, [esi]
        cmp byte ptr [ecx+30h], 1
        jne skip
        mov eax, [ecx]
        push Active
        call Probe
        call dword ptr [eax+0ch]
        push Returned
        call Probe
        jmp advance
    skip:
        push Skipped
        call Probe
    advance:
        mov ecx, [edi+260h]
        add esi, 4
        mov eax, [edi+264h]
        push Reloaded
        call Probe
        lea eax, [eax+ecx*4]
        cmp esi, eax
        jne next
    done:
        push Finished
        call Probe
        pop edi
        pop esi
        ret
    }
}
} // namespace

void Reset() {
    AcquireSRWLockExclusive(&lock);
    std::memset(totals, 0, sizeof(totals));
    ReleaseSRWLockExclusive(&lock);
}
void Activate(U imageDelta, U generation, Hooks binding) {
    hooks = binding;
    delta = imageDelta;
    stock = delta + 0x585d10;
    ordinalMod = 0;
    sweep.active = false;
    AcquireSRWLockExclusive(&lock);
    std::memset(totals, 0, sizeof(totals));
    totals[KNTWR_STAGE_version] = KNTWR_BRAIN_STAGE_VERSION;
    totals[KNTWR_STAGE_generation] = generation;
    ReleaseSRWLockExclusive(&lock);
}
U Entry() { return static_cast<U>(reinterpret_cast<uintptr_t>(&Dispatch)); }
void EndTick() {
    if (!sweep.active) return;
    sweep.failed = true;
    Publish(false);
}
void Snapshot(volatile U* words) {
    AcquireSRWLockShared(&lock);
    for (U i = 0; i < KNTWR_BRAIN_STAGE_WORDS; ++i) words[i] = totals[i];
    ReleaseSRWLockShared(&lock);
}
} // namespace kntwr_move_census
