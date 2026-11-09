#include "native_army_solver_workers.h"
#include "../formation/native_formation_batch.h"
#include "../formation/native_formation_solver.h"
#include <windows.h>
#include <malloc.h>
#include <new>
#include <string.h>

namespace kntwr_army_solver_workers {
using U = uint32_t;
namespace {
constexpr size_t kArenaBytes = 16u * 1024u * 1024u;
__declspec(thread) U t_workerIndex;

struct State {
    Binding binding;
    ntw_formation_batch::Batch batch;
    void* storage = nullptr;
    size_t storageBytes = 0;
    ntw_solver::Workspace** workspaces = nullptr;
    U workspaceCount = 0;
    bool started = false;
    bool active = false;
    U words[kCounterWords] = {};
    struct ParkedHash { U formation; U command; uint64_t hash; } hashes[128] = {};
    U hashCount = 0;
    uint64_t workerUs = 0;
    uint64_t gatherUs = 0;
    U lastEax = 0;
    U route2Command = 0;
    struct Route2Parked {
        U command = 0, formation = 0, flag = 0;
        int32_t layoutIndex = 0;
        uint64_t hash = 0;
    } route2;
};
State g;

ntw_formation_batch::Config Config(U delta) {
    ntw_formation_batch::Config c;
    c.imageDelta = delta;
    c.maxUnits = 128;
    c.maxMen = ntw_solver::kMaxM;
    c.commandFOffset = 0x2C; // 0x5736CD loads this float; 0x57B000/0x555CA0 pass it to layout->vtbl+0x24.
    c.commandContainerOffset = 0x28; // 0x57B000 args are layout [cmd+0x24], container [cmd+0x28], float [cmd+0x2C], flag.
    return c;
}

U R32(U p) { return *reinterpret_cast<volatile U*>(p); }
U V(U preferred) { return preferred + g.binding.delta; }
void HashWord(uint64_t& h, U v) { h ^= v; h *= 1099511628211ull; }
uint64_t InputHash(U command, U resolvedFormation) {
    // Owner-only native fingerprint. Slot geometry is additionally recomputed and compared by Batch::Consume.
    if (!command) return 0;
    const U f = resolvedFormation ? resolvedFormation : R32(command + 4);
    const U men = f ? R32(f + 0x18) : 0, list = f ? R32(f + 0x1C) : 0;
    if (!f || !men || men > ntw_solver::kMaxM || !list) return 0;
    uint64_t h = 1469598103934665603ull;
    HashWord(h, f); HashWord(h, command); HashWord(h, R32(command + 0x24)); HashWord(h, R32(command + 0x28));
    HashWord(h, R32(command + 0x2C)); HashWord(h, R32(command + 0x35));
    // F+0x278C is only a route gate: army-formation-closure.asm "00555CB0 mov byte ptr [esi + 0x278c], 0" runs before
    // 0x555CEB when flag!=0, so hashing it would poison every nonzero-flag commit without protecting a solver input.
    HashWord(h, R32(f + 0x628)); HashWord(h, R32(f + 0x510)); HashWord(h, men);
    for (U i = 0; i < men; ++i) {
        const U man = R32(list + 4*i); HashWord(h, man);
        if (!man) continue;
        HashWord(h, R32(man)); HashWord(h, R32(man + 0x48)); HashWord(h, R32(man + 0x50));
        HashWord(h, *reinterpret_cast<volatile uint16_t*>(man + 0x64)); HashWord(h, R32(man + 0x66C));
        HashWord(h, R32(man + 0x1A8));
    }
    return h;
}
uint64_t SafeInputHash(U command, U formation = 0) {
    __try { return InputHash(command, formation); } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
uint64_t Route2InputHash(U command, U formation, U flag, int32_t layoutIndex) {
    uint64_t h = InputHash(command, formation);
    if (!h) return 0;
    // The temporary 0x576B3D container is gone from the 0x555CEB signature. PrepareGenerated snapshots its real
    // 36-byte output records; Batch::Consume repeats 0x80E9D0/native geometry comparisons before any commit.
    HashWord(h, flag); HashWord(h, static_cast<U>(layoutIndex));
    return h;
}
uint64_t SafeRoute2InputHash(U command, U formation, U flag, int32_t layoutIndex) {
    __try { return Route2InputHash(command, formation, flag, layoutIndex); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}
bool CommandLayoutMatches(U command, U formation) {
    // Chosen item-4 discipline: region-unit-520000-5c0000.asm has "005736DD push dword ptr [esi + 0x24]" for this
    // batch, and formation-command-callees.asm has "0057AFE0 mov ecx, dword ptr [eax + 0x628]"; require identity.
    __try { return R32(command + 0x24) == R32(formation + 0x628); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
bool Route2Eligible(U command, U formation) {
    // formation-command-executes.asm: "00581AF0 cmp byte ptr [esi + 0x3c], 0" short-circuits; otherwise
    // "00581AFD cmp byte ptr [eax + 0x278c], 0" and "00581B06 cmp dword ptr [eax + 0x2788], 0" gate 0x576B30.
    return *reinterpret_cast<volatile unsigned char*>(command + 0x3C) == 0 ||
           (formation && *reinterpret_cast<volatile unsigned char*>(formation + 0x278C) != 0 &&
            R32(formation + 0x2788) == 0);
}
U LastCommand(U formation) {
    const U count = R32(formation + 0x460);
    return count && count <= 0x1000 ? R32(formation + 0x420 + (count-1)*8) : 0;
}
uint64_t NowUs() {
    LARGE_INTEGER n, f;
    QueryPerformanceCounter(&n); QueryPerformanceFrequency(&f);
    if (n.QuadPart <= 0 || f.QuadPart <= 0) return 0;
    const uint64_t ticks = static_cast<uint64_t>(n.QuadPart), frequency = static_cast<uint64_t>(f.QuadPart);
    // Split before multiplying: only remainder (< QPC frequency, at most 10 MHz on Windows) is scaled by 1,000,000.
    return (ticks / frequency) * 1000000ull + ((ticks % frequency) * 1000000ull) / frequency;
}
ntw_solver::Workspace* CurrentWorkspace(void*) {
    return t_workerIndex < g.workspaceCount ? g.workspaces[t_workerIndex] : nullptr;
}

void ScanFormation(U formation, U& prepared) {
    if (!formation || R32(formation) != V(0x13211D8)) return;
    const U q = formation + 0x20;
    const U count = R32(q + 0x440);
    if (!count || count > 0x1000) return;
    // 0x580A30 calls vtbl+4 only for the last command; every earlier entry takes vtbl+8's no-op.
    const U command = R32(q + 0x400 + (count - 1) * 8);
    if (!command) return;
    const U vtable = R32(command);
    if (vtable == V(0x1325470)) {
        // army-storm-route-decode.md §2: class 0x1325470 vtbl+4 = 0x581AE0. The exact gate quoted in Route2Eligible
        // selects 0x576B30; formation-command-callees.asm "00576B3D call 0x7f2d70" constructs its container later on
        // the tick thread. Defer to Route2Begin/PrepareRoute2: an early 0x7F2D70 call would reorder native work.
        return;
    }
    // 0x1325428 vtbl+4 = 0x581CA0 -> 0x4F84C0 -> 0x5736B0 -> 0x57B000 (the command origin consumed at 555CEB).
    if (vtable != V(0x1325428) || !*reinterpret_cast<volatile unsigned char*>(command + 0x35)) return;
    U index = 0;
    if (g.batch.Prepare(command, &index) == ntw_formation_batch::kOk) {
        ++prepared;
        if (g.hashCount < 128) g.hashes[g.hashCount++] = {formation, command, InputHash(command, formation)};
    }
}

void ScanUnit(U unit, U& prepared) {
    if (!unit) return;
    // 0x585D54/0x585D84: unit+AB0/AB4 and +ACC/AD0 are the two formation arrays.
    const U offsets[2][2] = {{0xAB0, 0xAB4}, {0xACC, 0xAD0}};
    for (U a = 0; a < 2; ++a) {
        const U count = R32(unit + offsets[a][0]);
        const U data = R32(unit + offsets[a][1]);
        if (count > 256 || (count && !data)) return;
        for (U i = 0; i < count; ++i) ScanFormation(R32(data + i * 4), prepared);
    }
}
void ExecutePrepared() {
    const uint64_t workerBegin = NowUs();
    U jobs = 0;
    ntw_formation_batch::WorkspaceProvider provider = {&CurrentWorkspace, nullptr};
    g.batch.Execute({g.binding.dispatch, g.binding.pool}, &jobs, provider);
    g.workerUs += NowUs() - workerBegin;
    if (jobs) {
        ++g.words[kBatches];
        if (jobs > g.words[kHighWater]) g.words[kHighWater] = jobs;
    }
}
bool ConsumeParked(const ntw_formation_batch::AssignCall& call, U* eax) {
    const ntw_formation_batch::ConsumeResult r = g.batch.Consume(call);
    if (r.outcome != ntw_formation_batch::Outcome::kCommitted) {
        ++g.words[kInlineFallbacks]; // deep native/slot validation failure is not mislabeled as a stale hash
        return false;
    }
    ++g.words[kHits];
    const ntw_formation_batch::UnitJob* j = g.batch.Job(r.unit);
    g.lastEax = j && j->assign.secondSolverRan ? j->assign.secondSolverEax :
                (j ? j->assign.firstSolverEax : 0);
    if (eax) *eax = g.lastEax;
    return true;
}
} // namespace

uint64_t RequiredStorageBytes(U workers) {
    const ntw_formation_batch::Config c = Config(0);
    return static_cast<uint64_t>(ntw_formation_batch::Batch::StorageBytes(c, kArenaBytes)) +
           static_cast<uint64_t>(workers + 1) * ntw_solver::WorkspaceBytes();
}

bool Start(const Binding& b) {
    Stop();
    if (!b.dispatch || !b.pool || !b.workers || b.workers > 31 || !b.tickOwner) return false;
    g.binding = b;
    g.workerUs = 0;
    g.gatherUs = 0;
    g.lastEax = 0;
    g.route2Command = 0;
    g.route2 = {};
    memset(g.words, 0, sizeof(g.words));
    const ntw_formation_batch::Config c = Config(b.delta);
    g.storageBytes = ntw_formation_batch::Batch::StorageBytes(c, kArenaBytes);
    g.storage = _aligned_malloc(g.storageBytes, 64);
    g.workspaceCount = b.workers + 1;
    g.workspaces = new (std::nothrow) ntw_solver::Workspace*[g.workspaceCount]();
    if (!g.storage || !g.workspaces) { Stop(); return false; }
    memset(g.storage, 0, g.storageBytes);
    if (g.batch.Init(g.storage, g.storageBytes, c) != ntw_formation_batch::kOk) { Stop(); return false; }
    for (U i = 0; i < g.workspaceCount; ++i) {
        g.workspaces[i] = ntw_solver::CreateWorkspace();
        if (!g.workspaces[i]) { Stop(); return false; }
    }
    g.started = true;
    return true;
}

void Stop() {
    if (g.active) { g.batch.End(); g.active = false; }
    if (g.workspaces) {
        for (U i = 0; i < g.workspaceCount; ++i) ntw_solver::DestroyWorkspace(g.workspaces[i]);
        delete[] g.workspaces;
    }
    g.workspaces = nullptr; g.workspaceCount = 0;
    if (g.storage) _aligned_free(g.storage);
    g.storage = nullptr; g.storageBytes = 0;
    g.started = false; g.lastEax = 0;
    g.route2Command = 0; g.route2 = {};
}

void SetWorkerIndex(U index) { t_workerIndex = index; }

void TickBegin() {
    if (!g.started || *g.binding.tickOwner == 0) return;
    if (g.active) g.batch.End();
    g.hashCount = 0;
    g.route2Command = 0;
    g.route2 = {};
    g.batch.Begin();
    g.active = true;
}
void TickEnd() { if (g.active) { g.batch.End(); g.active = false; } }
void TickAbort() { TickEnd(); }

void PrefetchArmy(void* army) {
    if (!g.started || !g.active || *g.binding.tickOwner == 0 || !army) return;
    const uint64_t gatherBegin = NowUs();
    U prepared = 0;
    __try {
        // 0x580399/0x5804AA: primary army units are [army+F0] count and [army+F4] data.
        const U armyAddress = reinterpret_cast<U>(army);
        const U offsets[2][2] = {{0xF0, 0xF4}, {0x1A4, 0x1A8}};
        for (U a = 0; a < 2; ++a) {
            const U count = R32(armyAddress + offsets[a][0]);
            const U data = R32(armyAddress + offsets[a][1]);
            if (count > 4096 || (count && !data)) continue;
            for (U i = 0; i < count; ++i) ScanUnit(R32(data + i * 4), prepared);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // A malformed/torn queue only loses this prefetch; native execution remains authoritative.
    }
    g.gatherUs += NowUs() - gatherBegin;
    g.words[kPrefetched] += prepared;
    if (!prepared) return;
    ExecutePrepared();
}

void Route2Begin(void* command, void* resolvedFormation) {
    g.route2Command = 0;
    g.route2 = {};
    if (!g.started || !g.active || *g.binding.tickOwner == 0 || !command) return;
    __try {
        const U c = reinterpret_cast<U>(command), f = reinterpret_cast<U>(resolvedFormation);
        if (Route2Eligible(c, f)) g.route2Command = c;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Native 0x581AE0 remains authoritative if its command/container cannot be inspected.
    }
}

void Route2End() {
    g.route2Command = 0;
    g.route2 = {};
}

bool PrepareRoute2(void* formation, U slotVec, U flag, U assignVec, int32_t layoutIndex) {
    if (!g.route2Command || g.route2.hash || !formation) return false;
    const uint64_t gatherBegin = NowUs();
    bool prepared = false;
    __try {
        const U f = reinterpret_cast<U>(formation), c = g.route2Command;
        const ntw_formation_batch::AssignCall call = {f, slotVec, flag, assignVec, layoutIndex};
        U index = 0;
        if (g.batch.PrepareGenerated(c, f, call, &index) == ntw_formation_batch::kOk) {
            const uint64_t hash = Route2InputHash(c, f, flag, layoutIndex);
            if (hash) {
                g.route2.command = c; g.route2.formation = f;
                g.route2.flag = flag; g.route2.layoutIndex = layoutIndex; g.route2.hash = hash;
                ++g.words[kPrefetched]; // R2 folds into the existing ABI counters; no status-word growth.
                prepared = true;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // A failed post-layout gather leaves the native assignment solve untouched.
    }
    g.gatherUs += NowUs() - gatherBegin;
    return prepared;
}

bool TryCommitR2(void* formation, U slotVec, U flag, U assignVec, int32_t layoutIndex, U* eax) {
    if (!g.started || !g.active || *g.binding.tickOwner == 0 || !g.route2.hash) return false;
    const U f = reinterpret_cast<U>(formation);
    if (f != g.route2.formation || g.route2Command != g.route2.command) return false;
    if (flag != g.route2.flag || layoutIndex != g.route2.layoutIndex ||
        SafeRoute2InputHash(g.route2.command, f, flag, layoutIndex) != g.route2.hash) {
        ++g.words[kStaleMisses]; ++g.words[kInlineFallbacks];
        return false;
    }
    ExecutePrepared();
    const ntw_formation_batch::AssignCall call = {f, slotVec, flag, assignVec, layoutIndex};
    return ConsumeParked(call, eax);
}

bool TryCommit(void* formation, U slotVec, U flag, U assignVec, int32_t layoutIndex, U* eax) {
    if (!g.started || !g.active || *g.binding.tickOwner == 0) return false;
    const U f = reinterpret_cast<U>(formation);
    bool parked = false;
    for (U i = 0; i < g.batch.JobCount(); ++i) {
        const ntw_formation_batch::UnitJob* j = g.batch.Job(i);
        if (j && j->formation == f) { parked = true; break; }
    }
    if (!parked) return false;
    const U command = LastCommand(f);
    uint64_t parkedHash = 0;
    for (U i = 0; i < g.hashCount; ++i)
        if (g.hashes[i].formation == f && g.hashes[i].command == command) { parkedHash = g.hashes[i].hash; break; }
    if (!parkedHash) { ++g.words[kInlineFallbacks]; return false; }
    // Use the explicit identity guard rather than merely hashing two unequal pointers: 0x57AFE0 passes [F+0x628]
    // to native layout, so a batch prepared from [cmd+0x24] is consumable only when they are the same object.
    if (!CommandLayoutMatches(command, f)) {
        ++g.words[kStaleMisses]; ++g.words[kInlineFallbacks];
        return false;
    }
    if (SafeInputHash(command, f) != parkedHash) {
        ++g.words[kStaleMisses]; ++g.words[kInlineFallbacks];
        return false;
    }
    const ntw_formation_batch::AssignCall call = {f, slotVec, flag, assignVec, layoutIndex};
    return ConsumeParked(call, eax);
}

void Snapshot(U* words) {
    if (!words) return;
    memcpy(words, g.words, 5 * sizeof(U));
    words[5] = static_cast<U>(g.workerUs);
    words[6] = static_cast<U>(g.workerUs >> 32);
    words[7] = static_cast<U>(g.gatherUs);
    words[8] = static_cast<U>(g.gatherUs >> 32);
    words[9] = g.words[kHighWater];
}
uint64_t StorageBytes() {
    return static_cast<uint64_t>(g.storageBytes) +
           static_cast<uint64_t>(g.workspaceCount) * ntw_solver::WorkspaceBytes();
}

} // namespace kntwr_army_solver_workers
