// Controller batch boundaries and histogram reuse. Owner thread only.
#include <stdint.h>
#include <string.h>
#include "kntwr_ai_ctrl_batch.h"
#include "clones/kntwr_clones.h"

static_assert(sizeof(void*) == 4, "Win32 native ABI");
using kntwr_ai_ctrl::U;
using namespace kntwr_ai_ctrl;

namespace {
AiCtrlBatch g_batch;
U g_flags, g_histNative, g_scorerNative, g_scorerClone;
U g_refreshNative, g_shared, g_cold;
bool g_share;
U g_words[kWords];
U g_batchScorer; // scorer calls inside the open batch (incremented by ScorerGate)
struct Cache { U epoch, count, list; bool valid; U out[7]; } g_cache;
void (*g_retire[4])(uint32_t);
U g_retireCount;
inline U Addr(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
inline const uint8_t* Bytes(U a) { return reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(a)); }
inline U Load32(const uint8_t* p) { U v; memcpy(&v, p, 4); return v; }

typedef void (__fastcall *NativeHistogram)(U* out, U edx, U C, U filter);
inline void Native(U* out, U C, U filter) { reinterpret_cast<NativeHistogram>(static_cast<uintptr_t>(g_histNative))(out, 0, C, filter); }
void __fastcall HistogramGate(U* out, U, U C, U filter) {
    ++g_words[WHistCalls];
    // This gate precedes even the empty-list branch and runs with histogram reuse disabled.
    if (g_batch.open && C == Addr(g_batch.C)) {
        const U count = Load32(Bytes(C) + 0xC);
        const U list = count ? Load32(Bytes(C) + 0x10) : 0;
        if (g_cache.count != count || g_cache.list != list) {
            g_cache.count = count; g_cache.list = list; g_cache.valid = false;
            ++g_batch.listRevision;
            g_batch.R = nullptr;
        }
    }
    if (!g_batch.open || (filter & 0xFF) != 1 || C != Addr(g_batch.C) || !(g_flags & KNTWR_AI_CTRL_HISTOGRAM)) {
        ++g_words[WHistOutside];
        Native(out, C, filter);
        return;
    }
    if (g_cache.valid && g_cache.epoch == g_batch.epoch) {
        ++g_words[WHistServed];
        memcpy(out, g_cache.out, sizeof(g_cache.out));
        return;
    }
    U eligible = 0;
    ++g_words[WHistFirst];
    Histogram(C, filter, out, &eligible);
    g_words[WEligible] += eligible;
    memcpy(g_cache.out, out, sizeof(g_cache.out));
    g_cache.epoch = g_batch.epoch;
    g_cache.valid = true;
}

// ECX = N, stack (U, C), RET 8. Exact scorer slot -> the scorer clone; anything else ends the batch (it is an unknown callback)
// and runs the native target. The rewritten call site keeps `lea eax,[ebx+68]; push eax; push esi`.
__declspec(naked) void ScorerGate() {
    __asm {
        mov eax, [ecx]
        mov eax, [eax + 0x18]
        cmp eax, dword ptr [g_scorerNative]
        jne foreign
        inc dword ptr [g_words + 4]   // WScorerCalls
        inc dword ptr [g_batchScorer]
        mov edx, edi                  // 749163: list ordinal for the exact fastcall scorer
        jmp dword ptr [g_scorerClone]
    foreign:
        push eax
        push ecx
        push 3                        // AI_CTRL_END_CALLBACK
        call ai_ctrl_batch_end
        add esp, 4
        pop ecx
        pop eax
        jmp eax
    }
}
// 7B5D80 reads the roster and writes only its node's aggregates and member
// vectors (+58). 7CF3F0, foreign calls and exits close the batch before any
// unit or list mutation. Never carry a node's demand or its private top-two.
void __fastcall RefreshNode(U node,U planner) {
    const U target=Load32(Bytes(Load32(Bytes(node)))+0x30);
    const U roster=g_batch.roster;
    const bool share=g_share && target==g_refreshNative && g_batch.open && Addr(g_batch.P)==planner &&
        g_cache.valid && g_cache.epoch==g_batch.epoch;
    ai_ctrl_batch_end(AI_CTRL_END_REFRESH);
    reinterpret_cast<void(__thiscall*)(U)>(target)(node);
    ai_ctrl_batch_begin(reinterpret_cast<void*>(planner),reinterpret_cast<void*>(node),reinterpret_cast<void*>(planner+0x68));
    if (share && g_cache.count==Load32(Bytes(planner)+0x74) && g_cache.list==Load32(Bytes(planner)+0x78)) {
        g_batch.roster=roster;
        g_cache.valid=true;
        g_cache.epoch=g_batch.epoch;
        ++g_shared;
    } else ++g_cold;
}
__declspec(naked) void RefreshGate() {
    __asm {
        mov edx, ebx
        jmp RefreshNode
    }
}
// Inserted before `push ecx; mov ecx,eax; call 0x7CF3F0`: EAX/ECX/EDX/EFLAGS preserved.
__declspec(naked) void AssignGate() {
    __asm {
        pushfd
        push eax
        push ecx
        push edx
        push 1                        // AI_CTRL_END_ASSIGN
        call ai_ctrl_batch_end
        add esp, 4
        pop edx
        pop ecx
        pop eax
        popfd
        ret
    }
}
void __cdecl ExitGate() { ai_ctrl_batch_end(AI_CTRL_END_EXIT); }
}

static_assert(WScorerCalls == 1, "ScorerGate increments word 1");

const AiCtrlBatch* ai_ctrl_batch_current(void) { return &g_batch; }

void ai_ctrl_batch_begin(void* P, void* N, void* C) {
    if (g_batch.open) ai_ctrl_batch_end(AI_CTRL_END_REFRESH);
    ++g_batch.epoch;
    g_batch.P = P; g_batch.N = N; g_batch.C = C; g_batch.R = nullptr;
    g_batch.open = 1;
    g_batch.roster = g_batch.epoch;
    g_cache.valid = false; g_batchScorer = 0;
    ++g_words[WBatches];
}

void ai_ctrl_batch_end(int reason) {
    if (reason == AI_CTRL_END_EXIT || reason == AI_CTRL_END_CALLBACK) ++g_batch.pass;
    if (!g_batch.open) return;
    switch (reason) {
    case AI_CTRL_END_ASSIGN: ++g_words[WEndAssign]; break;
    case AI_CTRL_END_REFRESH: ++g_words[WEndRefresh]; break;
    case AI_CTRL_END_CALLBACK: ++g_words[WEndCallback]; break;
    default: ++g_words[WEndExit]; break;
    }
    if (g_batchScorer > g_words[WMaxScorerBatch]) g_words[WMaxScorerBatch] = g_batchScorer;
    for (U i = 0; i < g_retireCount; ++i) g_retire[i](g_batch.epoch);
    g_batch.open = 0;
    ++g_batch.epoch;
    g_cache.valid = false;
}

void ai_ctrl_batch_register_retire(void (*fn)(uint32_t epoch)) {
    for (U i = 0; i < g_retireCount; ++i) if (g_retire[i] == fn) return;
    if (g_retireCount < sizeof(g_retire) / sizeof(g_retire[0])) g_retire[g_retireCount++] = fn;
}

void ai_ctrl_batch_set_region(void* R) { g_batch.R = R; }

namespace kntwr_ai_ctrl {
void Histogram(U C, U filter, U out[7], U* eligible) {
    for (U i = 0; i < 7; ++i) out[i] = 0;
    const U count = Load32(Bytes(C) + 0xC);
    const uint8_t* list = Bytes(Load32(Bytes(C) + 0x10));
    const bool filtered = (filter & 0xFF) != 0;
    U kept = 0;
    for (U i = 0; i < count; ++i) {
        const uint8_t* u = Bytes(Load32(list + 4 * i));
        if (filtered && (!u[0xB41] || !u[0xB44])) continue;
        ++kept;
        const uint8_t* type = Bytes(Load32(u + 0x2C));
        const U cls = Load32(type + 0x1C), sub = Load32(type + 0x20);
        if (cls == 2) ++out[sub == 4 ? 1 : sub == 8 ? 2 : sub == 0xD ? 3 : 0];
        else if (cls == 0) ++out[sub == 4 ? 5 : sub == 8 ? 6 : 4];
    }
    if (eligible) *eligible = kept;
}

const U* CurrentHistogram(U c) {
    if (!g_cache.valid || !g_batch.open || c != Addr(g_batch.C) || g_cache.count != Load32(Bytes(c) + 0xC) ||
        g_cache.list != Load32(Bytes(c) + 0x10)) return nullptr;
    ++g_words[WHistCalls];
    ++g_words[WHistServed];
    return g_cache.out;
}

void CountScoreRange(U count) {
    g_batchScorer += count;
    g_words[WScorerCalls] += count;
    g_words[WHistCalls] += count;
    g_words[WHistServed] += count;
}

void ShareRoster(bool enabled) { g_share=enabled; }
void RosterCounts(volatile U* row) { row[0]=g_shared; row[1]=g_cold; }

void Reset(U flags, U delta, U scorerClone) {
    g_batch = AiCtrlBatch();
    g_shared=g_cold=0;
    g_refreshNative=0x7B5D80u+delta;
    g_share=false;
    memset(g_words, 0, sizeof(g_words));
    memset(&g_cache, 0, sizeof(g_cache));
    g_retireCount = 0;
    for (auto& fn : g_retire) fn = nullptr;
    g_flags = flags;
    g_histNative = 0x749D90u + delta; g_scorerNative = 0x7B1270u + delta; g_scorerClone = scorerClone;
    g_batchScorer = 0;
}

bool Bind(U* bindings) {
    bindings[KNTWR_BIND_AI_CTRL_REFRESH] = Addr(reinterpret_cast<const void*>(&RefreshGate));
    bindings[KNTWR_BIND_AI_CTRL_SCORER] = Addr(reinterpret_cast<const void*>(&ScorerGate));
    bindings[KNTWR_BIND_AI_CTRL_BATCH_ASSIGN] = Addr(reinterpret_cast<const void*>(&AssignGate));
    bindings[KNTWR_BIND_AI_CTRL_BATCH_EXIT] = Addr(reinterpret_cast<const void*>(&ExitGate));
    bindings[KNTWR_BIND_AI_CTRL_HISTOGRAM] = Addr(reinterpret_cast<const void*>(&HistogramGate));
    return true;
}

void Snapshot(volatile U* row) {
    for (U i = 0; i < kAWords; ++i) row[i] = g_words[i];
    row[WFlags] = g_flags;
}
}
