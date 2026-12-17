// Opt-in owner diagnostics. A resident runtime can restart in either mode: never write the primary clones.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstring>
#include "kntwr_ai_ctrl_phases.h"
#include "kntwr_ai_ctrl_batch.h"
#include "clones/kntwr_clones.h"
#include "clones/kntwr_clone_specs.inc"

namespace kntwr_ai_ctrl_phases {
namespace {
using U = uint32_t;
using Byte = unsigned char;
struct Timer {
    U calls, samples;
    uint64_t qpc;
    bool Sample() {
        // One call per 64, but vary the offset: fixed strides alias cold first candidates.
        const U n = calls++;
        return (n & 63u) == (((n >> 6) * 2654435761u) >> 26);
    }
    static uint64_t Now() { LARGE_INTEGER t; QueryPerformanceCounter(&t); return t.QuadPart; }
    void End(uint64_t start) { qpc += Now() - start; ++samples; }
};
struct Status {
    U enabled, installFallbacks, ticks, distinct, retained, changed, moved, drops, untracked;
    Timer rebuild, greedy, scorer, top, assign;
};
Status g;
U g_rebuild, g_greedy, g_scorer, g_top, g_assign;
struct Pair { U tick, node, unit, id, score, x, z; };
constexpr U kSlots = 16384;
Pair* pairs;
U Read(U a) { U v; std::memcpy(&v, reinterpret_cast<const void*>(a), 4); return v; }

// Compare the first score per (node, unit address + unit ID) each tick, not later greedy
// rounds with a different survivor set. Track local pose movement separately, not as a memo key.
void Observe(U node, U unit, U score) {
    const U id = Read(unit + 4);
    const U h = ((node >> 4) * 2654435761u ^ (unit >> 4) * 2246822519u ^ id) >> 18;
    Pair* free = nullptr;
    for (U i = 0; i < 64; ++i) {
        Pair& p = pairs[(h + i) % kSlots];
        if (!p.tick) { if (!free) free = &p; break; }
        if (g.ticks - p.tick > 1) { if (!free) free = &p; continue; }
        if (p.node != node || p.unit != unit || p.id != id) continue;
        if (p.tick == g.ticks) return;
        free = &p;
        break;
    }
    if (!free) { ++g.drops; return; }
    const U pose = Read(unit + 0xADC) + 0x6DC;
    const U x = Read(pose), z = Read(pose + 8);
    ++g.distinct;
    if (free->tick && free->tick == g.ticks - 1) {
        ++g.retained;
        g.changed += free->score != score;
        g.moved += free->x != x || free->z != z;
    }
    *free = {g.ticks, node, unit, id, score, x, z};
}
U __fastcall TimedScorer(U n, U i, U u, U c) {
    const bool sample = g.scorer.Sample();
    const uint64_t start = sample ? Timer::Now() : 0;
    const U score = reinterpret_cast<U(__fastcall*)(U,U,U,U)>(g_scorer)(n, i, u, c);
    if (sample) g.scorer.End(start);
    if (ai_ctrl_batch_current()->open && g.ticks) Observe(n, u, score);
    else ++g.untracked;
    return score;
}
void __fastcall TimedTop(U row, U, U unit, U score) {
    const bool sample = g.top.Sample();
    const uint64_t start = sample ? Timer::Now() : 0;
    reinterpret_cast<void(__thiscall*)(U,U,U)>(g_top)(row, unit, score);
    if (sample) g.top.End(start);
}
void __fastcall TimedAssign(U n, U, U u) {
    ++g.assign.calls;
    const uint64_t start = Timer::Now();
    reinterpret_cast<void(__thiscall*)(U,U)>(g_assign)(n, u);
    g.assign.End(start);
}
void __fastcall TimedGreedy(U p, U) {
    ++g.greedy.calls;
    const uint64_t start = Timer::Now();
    reinterpret_cast<void(__thiscall*)(U)>(g_greedy)(p);
    g.greedy.End(start);
}
void __fastcall TimedRebuild(U p, U, U mode) {
    ++g.rebuild.calls;
    const uint64_t start = Timer::Now();
    reinterpret_cast<void(__thiscall*)(U,U)>(g_rebuild)(p, mode);
    g.rebuild.End(start);
}

// Both bodies contain only external REL32 fixups; copy all of them, substituting
// exactly the six pinned E8 operands. A changed spec or target refuses the whole copy.
bool Copy(U id, U src, U dst, U greedy, U delta) {
    const auto& spec = kntwr_specs[id];
    std::memcpy(reinterpret_cast<void*>(dst), reinterpret_cast<void*>(src), spec.size);
    U mask = 0;
    for (U i = 0; i < spec.operation_count; ++i) {
        const auto& op = spec.operations[i];
        if (op.kind == KNTWR_COPY || op.kind == KNTWR_LITERAL) continue;
        const U at = op.destination;
        if (op.kind != KNTWR_RELATIVE || op.size != 4 || !at || at > spec.size - 4 ||
            *reinterpret_cast<const Byte*>(src + at - 1) != 0xe8) return false;
        U target = src + at + 4 + Read(src + at);
        if (id == KNTWR_CLONE_AI_CTRL_REBUILD) {
            constexpr U sites[] = {0x12D,0x259,0x2BF,0x2CA};
            for (U j = 0; j < 4; ++j) if (at == sites[j]) {
                if (target != greedy) return false;
                target = reinterpret_cast<U>(&TimedGreedy); mask |= 1u << j;
            }
        } else if (at == 0x129 || at == 0x1D2) {
            const bool top = at == 0x129;
            if (target != delta + (top ? 0x7CDFC0u : 0x7CF3F0u)) return false;
            target = top ? reinterpret_cast<U>(&TimedTop) : reinterpret_cast<U>(&TimedAssign);
            mask |= top ? 1 : 2;
        }
        const U rel = target - (dst + at + 4);
        std::memcpy(reinterpret_cast<void*>(dst + at), &rel, 4);
    }
    return mask == (id == KNTWR_CLONE_AI_CTRL_REBUILD ? 15u : 3u);
}
}

void Build(const kntwr_clone_set& clones, U delta) {
    if (g_rebuild) { g.enabled = 1; return; }
    constexpr U rebuild = KNTWR_CLONE_AI_CTRL_REBUILD, greedy = KNTWR_CLONE_AI_CTRL_ASSIGN;
    const U second = (kntwr_specs[rebuild].size + 15u) & ~15u;
    const U bytes = second + kntwr_specs[greedy].size;
    void* memory = VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    const U start = reinterpret_cast<U>(memory), original = clones.entries[greedy];
    DWORD old;
    if (!memory || !Copy(rebuild, clones.entries[rebuild], start, original, delta) ||
        !Copy(greedy, original, start + second, original, delta) ||
        !VirtualProtect(memory, bytes, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), memory, bytes) ||
        !(pairs = static_cast<Pair*>(VirtualAlloc(nullptr, kSlots * sizeof(Pair), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)))) {
        if (memory) VirtualFree(memory, 0, MEM_RELEASE);
        ++g.installFallbacks;
        return;
    }
    g_top = delta + 0x7CDFC0; g_assign = delta + 0x7CF3F0;
    g_rebuild = start; g_greedy = start + second;
    g.enabled = 1;
}
void Reset() {
    g = {};
    if (pairs) std::memset(pairs, 0, kSlots * sizeof(Pair));
}
void Tick() { if (g.enabled) ++g.ticks; }
U Rebuild(U original) { return g.enabled ? reinterpret_cast<U>(&TimedRebuild) : original; }
U Scorer(U original) { g_scorer = original; return g.enabled ? reinterpret_cast<U>(&TimedScorer) : original; }
void Snapshot(volatile U* row) {
    static_assert(offsetof(Status, rebuild) == 40 && sizeof(Timer) == 16 && KNTWR_AI_CTRL_SCORE_WORDS == 32);
    std::memcpy(const_cast<U*>(row) + 3, &g, 9 * sizeof(U));
    std::memcpy(const_cast<U*>(row) + 12, &g.rebuild, 5 * sizeof(Timer));
}
}
