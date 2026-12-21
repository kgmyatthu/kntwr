// Synthetic x86 call frames execute the production redirects, not a counter API.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include "../src/render/native_render_diagnostics.h"

namespace {
using namespace kntwr_render_diagnostics;
using B = unsigned char;
constexpr U Size = 0x1040000, SubmitSite = 0x12519D0, GroupSite = 0x11941E0, SingleSite = 0x1194700, EffectSite = 0x11A2DAF;
constexpr U BufferSite = 0x11943BF, BindSite = 0x11943DB, DrawSite = 0x12000FE;
U base, delta, target, resume, cleanup, savedEsp, result, calls, table, receivedThis, receivedArgs[7];
U stackWords[64], list[5], fixtureGroup[4], observed[10], snapshot[Words];
U savedError, beforeError, beforeXmm, beforeMxcsr, outputMxcsr, outputXmm, outputFloat;
U initialMxcsr = 0x3F80, calleeMxcsr = 0x5F80;
alignas(16) B savedFp[512];
bool stopInside;
void Require(bool ok, const char* message) {
    if (!ok) { std::fprintf(stderr, "render oracle: %s\n", message); std::exit(1); }
}
template<class T> U Address(T p) { return reinterpret_cast<U>(p); }
B* At(U va) { return reinterpret_cast<B*>(va + delta); }
void Write(U va, U value) { std::memcpy(At(va), &value, sizeof(value)); }
void Redirect(U va, U dest) {
    At(va)[0] = 0xE9;
    Write(va + 1, dest - (va + delta + 5));
}
void CheckRefusal(U refusal, bool ownsSites) {
    Snapshot(snapshot);
    Require(snapshot[version] == 1 && snapshot[installed] == U(ownsSites) && snapshot[refused_va] == refusal, "wrong refused generation status");
    for (U i = refused_va + 1; i < Words; ++i) Require(snapshot[i] == 0, "refused generation leaked counters");
}
void __cdecl StopInCall() {
    Require(Remove() == 0, "detach during parked native return");
    Require(Install(base, Size) == SubmitSite, "cannot rearm while previous call is parked");
    CheckRefusal(SubmitSite, false);
}
__declspec(naked) void Callee() {
    __asm {
        mov receivedThis, ecx
        movd beforeXmm, xmm0
        stmxcsr beforeMxcsr
        mov eax, fs:[34h]
        mov beforeError, eax
        pushad
        lea esi, [esp+36]
        mov edi, offset receivedArgs
        mov ecx, 7
        rep movsd
        inc calls
        cmp stopInside, 0
        je noStop
        call StopInCall
    noStop:
        popad
        mov dword ptr fs:[34h], 7654321h
        mov ecx, 7654h
        mov edx, 89ABh
        movd xmm0, edx
        ldmxcsr calleeMxcsr
        fldz
        mov eax, result
        stc
        jmp dword ptr [cleanup]
    }
}
// Continuations use JMP [resume] rather than RET: the diagnostic site is in the
// middle of a function and must leave the caller's stack exactly where it was.
__declspec(naked) void Invoke() {
    __asm {
        pushfd
        pushad
        fxsave savedFp
        mov eax, fs:[34h]
        mov savedError, eax
        mov savedEsp, esp
        sub esp, 256
        mov edi, esp
        mov esi, offset stackWords
        mov ecx, 64
        rep movsd
        mov resume, offset returned
        fninit
        fld1
        ldmxcsr initialMxcsr
        mov ebx, 4567h
        movd xmm0, ebx
        mov ebp, 1234h
        mov ecx, offset table
        mov esi, ecx
        mov edi, offset fixtureGroup
        mov eax, table
        mov edx, table
        mov dword ptr fs:[34h], 1234567h
        stc
        jmp dword ptr [target]
    returned:
        mov observed[0], eax
        mov observed[4], ecx
        mov observed[8], edx
        mov observed[12], esi
        mov observed[16], edi
        mov observed[20], esp
        mov observed[24], ebx
        mov observed[28], ebp
        pushfd
        pop observed[32]
        mov eax, fs:[34h]
        mov observed[36], eax
        movd outputXmm, xmm0
        stmxcsr outputMxcsr
        fstp dword ptr outputFloat
        fxrstor savedFp
        mov eax, savedError
        mov fs:[34h], eax
        mov esp, savedEsp
        popad
        popfd
        ret
    }
}
void Run(U va, U argc, U status) {
    result = status;
    calls = 0;
    target = va + delta;
    cleanup = 0x410000 + delta + argc * 4;
    Invoke();
    Require(observed[5] == savedEsp - sizeof(stackWords) + argc * 4, "callee cleanup or observer stack drift");
    Require(observed[3] == Address(&table) && observed[4] == Address(fixtureGroup) && observed[6] == 0x4567 && observed[7] == 0x1234,
            "nonvolatile register drift");
    if (va == GroupSite || va == SingleSite) {
        Require(!calls && observed[0] == table && observed[1] == Address(&table) && observed[2] == table,
                "group dispatch registers");
        const bool equal = va == SingleSite ? stackWords[0x24 / 4] == 1 : stackWords[0x6C / 4] == 0;
        Require(!!(observed[8] & 0x40) == equal, "displaced CMP flags");
        Require(observed[9] == 0x1234567 && outputMxcsr == initialMxcsr && outputXmm == 0x4567 && outputFloat == 0x3F800000,
                "pre-call FP or LastError drift");
        return;
    }
    Require(calls == 1 && receivedThis == Address(&table) && !std::memcmp(receivedArgs, stackWords, argc * 4), "native ABI or call count");
    Require(beforeError == 0x1234567 && beforeXmm == 0x4567 && beforeMxcsr == initialMxcsr, "callee input state");
    Require(observed[0] == status && observed[1] == 0x7654 && observed[2] == 0x89AB && (observed[8] & 1), "result or flags changed");
    Require(observed[9] == 0x7654321 && outputXmm == 0x89AB && outputMxcsr == calleeMxcsr && outputFloat == 0,
            "post-call FP or LastError drift");
}
void Site(U va, const char* instruction, U length) {
    std::memcpy(At(va), instruction, length);
    At(va)[length] = 0xFF;
    At(va)[length + 1] = 0x25;
    Write(va + length + 2, Address(&resume));
}
void SetUp() {
    base = Address(VirtualAlloc(nullptr, Size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    Require(base != 0, "private image allocation");
    delta = base - 0x400000;
    Site(SubmitSite, "\xFF\x92\xBC\0\0\0", 6);
    Site(GroupSite, "\x83\x7C\x24\x6C\0", 5);
    Site(SingleSite, "\x83\x7C\x24\x24\x01", 5);
    Site(EffectSite, "\xE8\xEC\xEC\xF9\xFF", 5);
    Site(BufferSite, "\xE8\xEC\x91\x01\0", 5);
    Site(BindSite, "\xE8\xC0\x57\x01\0", 5);
    Site(DrawSite, "\xFF\x90\x48\x01\0\0", 6);
    Redirect(0x1144450, Address(Callee));
    Redirect(0x1141AA0, Address(Callee));
    Redirect(0x11AD5B0, Address(Callee));
    Redirect(0x11A9BA0, Address(Callee));
    Write(0x142D6EC + 0x74, 0x125C8D0 + delta);
    Write(0x142D828 + 0x74, 0x125C7F0 + delta);
    for (U va : {0x142D6ECu, 0x142D828u, 0x142D000u}) {
        Write(va + 0xBC, 0x1144450 + delta);
        Write(va + 0x148, Address(Callee));
    }
    for (U n : {2u, 3u, 7u}) Write(0x410000 + n * 4, 0xC2 | (n * 4 << 8));
    table = 0x142D6EC + delta;
    list[4] = 37;
    fixtureGroup[3] = Address(list);
    Require(FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0, "private image publication");
}
} // namespace

int main() {
    SetUp();
    constexpr U failure = 0x88760827, success = 0x12340001;
    stackWords[0] = 0x11223344;
    stackWords[1] = 1;
    Run(SubmitSite, 2, success);
    Snapshot(snapshot);
    Require(!snapshot[version] && !snapshot[weighted_submitted_at_12519d0], "disabled path touched counters");
    At(DrawSite)[0] = 0xCC;
    Require(Install(base, Size) == DrawSite && At(SubmitSite)[0] == 0xFF && At(EffectSite)[0] == 0xE8, "late conflict published early gates");
    At(DrawSite)[0] = 0xFF;
    Require(!Install(base, Size), "install");
    Run(SubmitSite, 2, success);
    table = 0x142D828 + delta;
    Run(SubmitSite, 2, failure);
    table = 0x142D000 + delta;
    Run(SubmitSite, 2, success);
    table = 0x142D6EC + delta;
    stackWords[0x3C / 4] = 2;
    Run(GroupSite, 0, 0);
    stackWords[0x6C / 4] = 4;
    Run(GroupSite, 0, 0);
    stackWords[0x24 / 4] = 1;
    Run(SingleSite, 0, 0);
    stackWords[0x24 / 4] = 3;
    Run(SingleSite, 0, 0);
    stackWords[2] = 0x125C92C + delta;
    stackWords[4] = 0xABCD;
    stackWords[5] = 0x7B0;
    Run(EffectSite, 2, success);
    stackWords[4] = 0xBCDE;
    Run(EffectSite, 2, failure);
    stackWords[2]++;
    Run(EffectSite, 2, failure);
    stackWords[3 + 0x34 / 4] = 37;
    for (U site : {BufferSite, BindSite}) {
        Run(site, 3, 0xABCDEF00);
        Run(site, 3, success);
    }
    U* s = stackWords + 7;
    s[0] = 0x1167119 + delta;
    s[4] = 234;
    s[6] = 99;
    s[9] = 0x1195861 + delta;
    s[16] = 0x1194417 + delta;
    s[17] = Address(&table);
    s[22] = 37;
    Run(DrawSite, 7, failure);
    s[16] = 0x1194484 + delta;
    Run(DrawSite, 7, success);
    s[9]++; // Plausible stale frames past a mismatched immediate caller must not be attributed.
    Run(DrawSite, 7, failure);
    s[0] = 0x1163485 + delta;
    s[10] = 0x1193DA5 + delta;
    s[18] = 0x11942A6 + delta;
    s[19] = Address(&table);
    s[24] = 4;
    table = 0x142D828 + delta;
    Run(DrawSite, 7, failure);
    s[18] = 0x1194316 + delta;
    Run(DrawSite, 7, success);
    s[18] = 0x1194590 + delta;
    Run(DrawSite, 7, failure);
    s[18] = 0x1194606 + delta;
    Run(DrawSite, 7, success);
    table = 0x142D6EC + delta;
    for (U caller : {0x1194763u, 0x11947D9u}) {
        s[0] = 0x1163485 + delta;
        s[10] = 0x1193DA5 + delta;
        s[18] = caller + delta;
        s[19] = Address(&table);
        s[24] = 1;
        s[25] = 0xF0000000;
        Run(DrawSite, 7, success);
        s[0] = 0x1163423 + delta;
        s[9] = 0x1193DA5 + delta;
        s[10] = 0;
        s[17] = caller + delta;
        s[18] = Address(&table);
        s[23] = 1;
        s[24] = 0xF0000001;
        s[4] = 4;
        s[6] = 2;
        Run(DrawSite, 7, failure);
    }
    Snapshot(snapshot);
    const U* w = snapshot + Row(Weighted, Stream);
    Require(snapshot[weighted_submitted_at_12519d0] == 1 && snapshot[weighted_tagged_at_12519d0] == 1 &&
            snapshot[rigid_submitted_at_12519d0] == 1 && snapshot[unknown_submitted_at_12519d0] == 1 &&
            w[consumed_instances] == 37 && snapshot[Row(Weighted, Replicated) + max_group] == 37, "queue attribution");
    Require(snapshot[weighted_upload_sequence] == 2 && snapshot[weighted_success_sequence] == 1 && snapshot[weighted_success_source] == 0xABCD &&
            snapshot[weighted_failure_sequence] == 2 && snapshot[weighted_failure_source] == 0xBCDE && snapshot[weighted_failure_hresult] == failure &&
            snapshot[other_effect_failures] == 1, "palette result/source association");
    Require(w[buffer_calls] == 2 && w[buffer_failures] == 1 && w[buffer_last_failed_instances] == 37 && w[bind_calls] == 2 &&
            w[bind_failures] == 1 && w[bind_last_failed_instances] == 37, "AL failure accounting");
    Require(w[draw_calls] == 2 && w[draw_instances] == 74 && w[draw_failures] == 1 && w[draw_last_failure_hresult] == failure &&
            w[draw_last_failed_vertices] == 234 && w[draw_last_failed_primitives] == 99 && snapshot[Row(Unknown, Other) + draw_failures] == 1 &&
            snapshot[Row(Rigid, Replicated) + draw_last_failed_instances] == 4 && snapshot[Row(Rigid, Replicated) + draw_instances] == 8 &&
            snapshot[Row(Rigid, Other) + draw_instances] == 8 && snapshot[Row(Rigid, Other) + draw_failures] == 1, "indexed draw classification");
    const U* single = snapshot + Row(Weighted, Single);
    Require(single[consumed_groups] == 2 && single[consumed_instances] == 2 && single[max_group] == 1 &&
            single[draw_calls] == 4 && single[draw_instances] == 4 && single[draw_failures] == 2 &&
            single[draw_last_failed_vertices] == 4 && single[draw_last_failed_primitives] == 2, "per-entry executor and quad stack");
    stopInside = true;
    Run(DrawSite, 7, failure);
    stopInside = false;
    CheckRefusal(SubmitSite, false);
    Require(At(DrawSite)[0] == 0xFF && At(BindSite)[0] == 0xE8 && !Install(base, Size), "resident restart");
    Snapshot(snapshot);
    Require(snapshot[installed] && !single[draw_calls], "restart retained prior generation");
    for (U reason : {0u, 1u, 2u, 3u}) {
        Run(DrawSite, 7, failure);
        Require(!Remove(), "detach populated generation");
        Snapshot(snapshot);
        Require(single[draw_failures] == 1, "missing restart baseline");
        if (reason == 0) {
            At(BindSite)[0] = 0xCC;
            Require(Install(base, Size) == BindSite, "foreign restart");
            CheckRefusal(BindSite, false);
            At(BindSite)[0] = 0xE8;
        } else if (reason == 3) {
            Require(Install(base, Size, 0x1163480) == 0x1163480 && At(SubmitSite)[0] == 0xFF && At(DrawSite)[0] == 0xFF,
                    "draw prerequisite refusal must not publish diagnostic hooks");
            CheckRefusal(0x1163480, false);
        } else {
            Require(Install(reason == 1 ? base : base + 0x1000, reason == 1 ? 1 : Size) == SubmitSite, "wrong image accepted");
            CheckRefusal(SubmitSite, false);
        }
        Require(!Install(base, Size), "old bindings changed during refusal");
    }
    Run(DrawSite, 7, failure);
    const B foreign = At(BindSite)[1];
    At(BindSite)[1] ^= 1;
    Require(Remove() == BindSite && At(BindSite)[1] == (foreign ^ 1) && At(SubmitSite)[0] == 0xE9, "foreign owner was overwritten");
    At(BindSite)[1] = foreign;
    Require(Install(base, Size) == SubmitSite, "owned restart accepted");
    CheckRefusal(SubmitSite, true);
    Run(DrawSite, 7, failure);
    CheckRefusal(SubmitSite, true);
    Require(!Remove(), "owned restore");
    Run(DrawSite, 7, success);
    Snapshot(snapshot);
    Require(!snapshot[installed] && !single[draw_calls], "detached observer still recording");
    VirtualFree(reinterpret_cast<void*>(base), 0, MEM_RELEASE);
    std::puts("render diagnostics: native ABI, attribution, failures and lifecycle passed");
    return 0;
}
