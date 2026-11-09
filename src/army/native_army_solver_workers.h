#pragma once
#include <cstddef>
#include <cstdint>

// Opt-in gather/compute/commit batching for the 0x57B021 command route and R2 0x581AE0 solves at its 0x555CEB native-slot seam.
// No native function is called and no native object is read by a pool worker.
namespace kntwr_army_solver_workers {

enum Word : uint32_t {
    kBatches = 0, kPrefetched, kHits, kStaleMisses, kInlineFallbacks,
    kWorkerUs, kGatherUs, kHighWater, kCounterWords
};

struct Binding {
    uint32_t delta = 0;
    void(__stdcall* dispatch)(uint32_t user, uint32_t body, uint32_t chunks, void* ctx) = nullptr;
    uint32_t pool = 0;
    uint32_t workers = 0;
    const volatile long* tickOwner = nullptr;
};

uint64_t RequiredStorageBytes(uint32_t workers);
bool Start(const Binding&);
void Stop();
void SetWorkerIndex(uint32_t index); // pool thread_init: 1..31; tick thread remains 0

void TickBegin();
void TickEnd();
void TickAbort();
void PrefetchArmy(void* army);       // 0x580390 entry, owner thread only
void Route2Begin(void* command, void* resolvedFormation); // exact 0x581AE0 scope; formation may be null on first branch
void Route2End();
bool PrepareRoute2(void* formation, uint32_t slotVec, uint32_t flag, uint32_t assignVec, int32_t layoutIndex);
bool TryCommitR2(void* formation, uint32_t slotVec, uint32_t flag, uint32_t assignVec,
                 int32_t layoutIndex, uint32_t* eax);
bool TryCommit(void* formation, uint32_t slotVec, uint32_t flag, uint32_t assignVec,
               int32_t layoutIndex, uint32_t* eax);
void Snapshot(uint32_t* words);
uint64_t StorageBytes();

} // namespace kntwr_army_solver_workers
