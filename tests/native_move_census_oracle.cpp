// Run the same receivers at the same addresses through the unmodified mapped
// 585D10 and the diagnostic entry. No engine import, detour or gameplay run.
#include "native_existing_route_fixture.h"
#include "brain2/native_move_census.h"
#include "core/kntwr_guard.h"
#include "kntwr_runtime.h"
#include <intrin.h>

namespace {
namespace census = kntwr_move_census;
constexpr U countMax = 132;
struct Population {
    B manager[0x268];
    U list[countMax];
    Actor rows[countMax];
    U order, calls;
};
Population pop, initialPop, expectedPop;
U words[KNTWR_BRAIN_STAGE_WORDS], lastRoute, observerFault;
bool owner = true;
using Loop = void(__thiscall*)(void*);

bool IdentifySweep(U manager, U generation, U& model, U& tick) {
    SetLastError(0xeeeeeeee);
    if (observerFault) RaiseException(observerFault, 0, 0, nullptr);
    model = A(world->model.data());
    tick = Get<U>(world->model.data(), 0x58);
    return manager == A(pop.manager) && generation == 7;
}
void Arm() {
    lastRoute = 0;
    census::Activate(U(delta), 7, {[] { return owner; }, &IdentifySweep, [](U route) { lastRoute = route; }});
}
void SetupList(U count) {
    std::memset(&pop, 0, sizeof(pop));
    Put(pop.manager, 0x260, count);
    Put(pop.manager, 0x264, A(pop.list));
    for (U i = 0; i < count; ++i) {
        Init(pop.rows[i], i);
        pop.rows[i].a[0x30] = 1;
        pop.list[i] = A(pop.rows[i].a);
    }
}

// Snapshot inside the naked entry/exit path, before a C++ result copy can
// clobber volatile XMM or integer registers. PUSHAD order includes caller ESP.
struct alignas(16) Machine {
    B fx[512];
    U registers[8], flags, lastError;
};
static_assert(sizeof(Machine) == 560);
Machine seed, snapshots[8], nativeSnapshots[8];
Machine* cursor;
__declspec(naked) void CaptureMachine() {
    __asm {
        pushfd
        pushad
        mov edi, [cursor]
        fxsave [edi]
        lea eax, [edi+560]
        mov [cursor], eax
        add edi, 512
        mov esi, esp
        mov ecx, 9
        cld
        rep movsd
        mov eax, dword ptr fs:[34h]
        mov [edi], eax
        popad
        popfd
        ret
    }
}
__declspec(naked) void __cdecl InvokeSerial(U, U) {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        mov eax, offset seed
        fxrstor [eax]
        mov ebp, 11111111h
        mov ebx, 22222222h
        mov esi, 33333333h
        mov edi, 44444444h
        mov edx, 55555555h
        mov eax, 66666666h
        mov ecx, [esp+24]
        mov dword ptr fs:[34h], 12344321h
        cld
        call dword ptr [esp+20]
        call CaptureMachine
        fninit
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
__declspec(naked) void __fastcall ForeignFp(void*) {
    __asm {
        call CaptureMachine
        mov dword ptr fs:[34h], 0abcd1234h
        mov edx, 778899aah
        pcmpeqd xmm0, xmm0
        pxor xmm4, xmm4
        pcmpeqd xmm7, xmm7
        fldpi
        push 0bfc5h
        ldmxcsr [esp]
        pop eax
        ret
    }
}
void __fastcall MutateList(B* a) {
    const U id = a[4];
    assert(++pop.calls <= 8);
    pop.order = 10 * pop.order + id;
    if (id == 1) {
        // New end = list + 7. Native keeps the original cursor at list + 1.
        Put(pop.manager, 0x264, A(pop.list + 5));
        Put(pop.manager, 0x260, 2u);
        pop.rows[1].a[0x30] = 0;
        pop.rows[2].a[0x30] = 1;
        pop.list[3] = pop.list[2];
    } else if (id == 5) {
        Put(pop.manager, 0x264, A(pop.list + 1));
        Put(pop.manager, 0x260, 5u);
    }
}
void CompareMachine(const Machine& expected, const Machine& actual) {
    assert(!std::memcmp(expected.registers, actual.registers, sizeof(actual.registers)));
    assert(expected.flags == actual.flags && expected.lastError == actual.lastError);
    assert(!std::memcmp(expected.fx, actual.fx, 5));
    assert(!std::memcmp(expected.fx + 6, actual.fx + 6, 22));
    for (U i = 0; i < 8; ++i)
        assert(!std::memcmp(expected.fx + 32 + 16*i, actual.fx + 32 + 16*i, 10));
    assert(!std::memcmp(expected.fx + 160, actual.fx + 160, 8*16));
}
void CompareSerial(U captures = 1) {
    Arm();
    initialPop = pop;
    for (U pass = 0; pass < 2; ++pass) {
        cursor = snapshots;
        const U target = pass ? census::Entry() : A(At(0x585D10));
        InvokeSerial(target, A(pop.manager));
        ResetFp();
        assert(cursor == snapshots + captures);
        if (!pass) {
            expectedPop = pop;
            std::memcpy(nativeSnapshots, snapshots, sizeof(snapshots));
            pop = initialPop;
        }
    }
    for (U i = 0; i < captures; ++i) CompareMachine(nativeSnapshots[i], snapshots[i]);
    assert(!std::memcmp(&expectedPop, &pop, sizeof(pop)));
    census::Snapshot(words);
    assert(lastRoute == census::ObservedRoute && words[KNTWR_STAGE_calls] == 1 && words[KNTWR_STAGE_completed] == 1);
    assert(!words[KNTWR_STAGE_partial] && !words[KNTWR_STAGE_saturated]);
}
void MutationAndAbi() {
    SetupList(0);
    Put(pop.manager, 0x264, 0u);
    CompareSerial();
    assert(!words[KNTWR_STAGE_occurrences]);
    SetupList(7);
    U table[] = {0, 0, 0, reinterpret_cast<U>(&MutateList)};
    for (U i = 0; i < 7; ++i) {
        Put(pop.rows[i].a, 0, A(table));
        pop.rows[i].a[4] = B(i+1);
    }
    pop.rows[2].a[0x30] = 2;
    pop.rows[5].a[0x30] = 255;
    Put(pop.manager, 0x260, 3u);
    CompareSerial();
    assert(pop.order == 1335 && words[KNTWR_STAGE_occurrences] == 6 && words[KNTWR_STAGE_skipped] == 2);
    assert(words[KNTWR_STAGE_list_changes] == 2 && words[KNTWR_STAGE_reason_foreign_entry] == 4);
    assert(words[KNTWR_STAGE_other_callback_qpc_lo] && !words[KNTWR_STAGE_quiet_callback_qpc_lo]);

    // Vtable ends at +0x0f and all later bytes are inaccessible. Neither a
    // foreign target nor the active-byte!=1 skip may walk sibling slots.
    B* pages = static_cast<B*>(VirtualAlloc(nullptr, 8192, MEM_RESERVE, PAGE_NOACCESS));
    assert(pages && VirtualAlloc(pages, 4096, MEM_COMMIT, PAGE_READWRITE));
    Put(pages, 4096 - 4, reinterpret_cast<U>(&ForeignFp));
    SetupList(3);
    for (U i = 0; i < 3; ++i) Put(pop.rows[i].a, 0, A(pages + 4096 - 16));
    pop.rows[1].a[0x30] = 2;
    Put(pop.rows[1].a, 0, A(pages + 4096));
    ResetFp();
    __asm fld1
    _mm_setcsr(0xdfc5);
    _fxsave(seed.fx);
    Put<W16>(seed.fx, 0, 0x0b7f);
    std::memset(seed.fx + 160, 0x69, 128);
    CompareSerial(3);
    assert(snapshots[0].lastError == 0x12344321 && snapshots[1].lastError == 0xabcd1234);
    assert(snapshots[2].lastError == 0xabcd1234 && snapshots[2].registers[5] == 0x778899aa);
    assert(words[KNTWR_STAGE_skipped] == 1 && words[KNTWR_STAGE_reason_foreign_entry] == 2);
    assert(VirtualFree(pages, 0, MEM_RELEASE));
    ResetFp();
    _fxsave(seed.fx);
}
void AuthenticSteps() {
    SetupList(6);
    for (U i = 0; i < 6; ++i) {
        B* a = pop.rows[i].a;
        a[0x414] = B(i & 1);
        if (i / 2 == 1) {
            a[0x35b] = a[0x35c] = 1;
            Put(a, 0x2d4, A(At(0x13493b8)));
            Put(a, 0x2e0, A(a + 0x228));
        }
        if (i / 2 == 2) Put(a, 0x224, 1u);
    }
    Put(pop.rows[0].a, 0x518, 0u);
    Put(pop.rows[2].a, 0x518, A(pop.rows[1].timer));
    CompareSerial();
    assert(words[KNTWR_STAGE_reason_local_quiet] == 6 && words[KNTWR_STAGE_direct_entry] == 6);
    assert(words[KNTWR_STAGE_move_node] == 6 && words[KNTWR_STAGE_route4] == 3 && words[KNTWR_STAGE_route5] == 3);
    for (U i = 0; i < 6; ++i) assert(words[KNTWR_STAGE_quiet_zero_direct_no_commit+i] == 1);
    assert(words[KNTWR_STAGE_quiet_timer_present] == 5 && words[KNTWR_STAGE_timer_barriers] == 1);
    assert(words[KNTWR_STAGE_runs_2_3] == 1 && words[KNTWR_STAGE_runs_4_7] == 1);
    assert(words[KNTWR_STAGE_quiet_callback_qpc_lo] && !words[KNTWR_STAGE_other_callback_qpc_lo] && words[KNTWR_STAGE_guard_qpc_lo]);

    SetupList(129);
    CompareSerial();
    assert(words[KNTWR_STAGE_reason_local_quiet] == 129 && words[KNTWR_STAGE_capacity_barriers] == 1);
    assert(words[KNTWR_STAGE_runs_64_plus] == 1 && words[KNTWR_STAGE_runs_1] == 1);
    SetupList(3);
    pop.list[2] = pop.list[0];
    CompareSerial();
    assert(words[KNTWR_STAGE_occurrences] == 3 && words[KNTWR_STAGE_actor_barriers] == 1);
    assert(words[KNTWR_STAGE_runs_2_3] == 1 && words[KNTWR_STAGE_runs_1] == 1);
}

constexpr U childException = 0xe0000055u;
void __fastcall AbortChild(void*) {
    ++pop.calls;
    assert(!kntwr::probeDepth);
    RaiseException(childException, 0, 0, nullptr);
}
void __fastcall ReenterChild(void*) {
    ++pop.calls;
    B empty[0x268]{};
    reinterpret_cast<Loop>(census::Entry())(empty);
}
void __fastcall CountChild(void*) { ++pop.calls; }
void ObservedTick() {
    __try { reinterpret_cast<Loop>(census::Entry())(pop.manager); }
    __finally { census::EndTick(); }
}
void FailurePaths() {
    SetupList(1);
    U table[] = {0, 0, 0, reinterpret_cast<U>(&CountChild)};
    Put(pop.rows[0].a, 0, A(table));
    Arm();
    owner = false;
    ObservedTick();
    owner = true;
    census::Snapshot(words);
    assert(pop.calls == 1 && !words[KNTWR_STAGE_calls]);
    observerFault = 0xe0000066u;
    ObservedTick();
    observerFault = 0;
    census::Snapshot(words);
    assert(pop.calls == 2 && words[KNTWR_STAGE_partial] == 1 && !words[KNTWR_STAGE_completed]);

    Arm();
    table[3] = reinterpret_cast<U>(&ReenterChild);
    ObservedTick();
    census::Snapshot(words);
    assert(pop.calls == 3 && words[KNTWR_STAGE_calls] == 2 && words[KNTWR_STAGE_partial] == 1);
    assert(!words[KNTWR_STAGE_completed] && !words[KNTWR_STAGE_occurrences]);
    Arm();
    table[3] = reinterpret_cast<U>(&AbortChild);
    U caught = 0;
    __try { ObservedTick(); }
    __except(EXCEPTION_EXECUTE_HANDLER) { caught = GetExceptionCode(); }
    census::Snapshot(words);
    assert(caught == childException && pop.calls == 4 && words[KNTWR_STAGE_partial] == 1);
    assert(!words[KNTWR_STAGE_completed] && !words[KNTWR_STAGE_occurrences]);
    table[3] = reinterpret_cast<U>(&CountChild);
    for (U i = 0; i < 64; ++i) {
        ObservedTick();
        assert(lastRoute == (i == 63 ? census::ObservedRoute : 1));
    }
    census::Snapshot(words);
    assert(pop.calls == 68 && words[KNTWR_STAGE_calls] == 65 && words[KNTWR_STAGE_attempts] == 2);
    assert(words[KNTWR_STAGE_partial] == 1 && words[KNTWR_STAGE_completed] == 1 && words[KNTWR_STAGE_occurrences] == 1);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    Map(argv[1]);
    Seal(argv[2]);
    ResetFp();
    _fxsave(seed.fx);
    MutationAndAbi();
    AuthenticSteps();
    FailurePaths();
    std::puts("PASS mapped serial vs observed: callbacks, list, actor/timer state, GPR/FX/flags/LastError, unwind and recovery");
    return 0;
}
