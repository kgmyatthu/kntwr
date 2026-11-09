#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <initializer_list>
#include "core/kntwr_record_arena.h"
#include "kntwr_runtime.h"

using namespace kntwr_record_arena;
namespace {
unsigned checks, failures;
void Check(bool condition, const char* label) {
    ++checks;
    if (!condition) { ++failures; fprintf(stderr, "FAIL: %s\n", label); }
}
DWORD WINAPI ForeignLoad(void*) { Check(Allocate(0x660u) == 0, "foreign load thread refuses placement"); return 0; }
}
int main() {
    static_assert(KNTWR_RECORD_ARENA == 0x20u && KNTWR_RECORD_ARENA_SHIFT_MASK == 0x0FFF0000u);
    static_assert(KNTWR_RECORD_ARENA_WORD_BASE + KNTWR_RECORD_ARENA_WORDS == KNTWR_ALLOC_CENSUS_HEADER_WORDS);
    static_assert(sizeof(kntwr_config) == 76u);
    Bump bump{}; Plan plan{};
    Check(Initialize(bump, kReserveBytes, 0), "zero shift initializes");
    Check(Prepare(bump, 0x660u, plan) && plan.offset == 0 && plan.end == 0x660u && plan.commit == kCommitBytes,
          "first record commits one MiB");
    bump.used = 0x66Cu;
    Check(Prepare(bump, 0x670u, plan) && plan.offset == 0x670u, "sixteen-byte next-record alignment");
    Check(Initialize(bump, kReserveBytes, 4095u) && Prepare(bump, 0x660u, plan) && plan.offset == 4095u * 64u,
          "maximum placement shift is exact");
    Check(!Initialize(bump, kReserveBytes, 4096u), "shift range refuses without truncation");
    Check(!Initialize(bump, 32u, 1u), "shift cannot exceed capacity");
    bump = {kCommitBytes * 2u, kCommitBytes - 16u, kCommitBytes};
    Check(Prepare(bump, 32u, plan) && plan.commit == kCommitBytes * 2u, "boundary crossing grows by one MiB");
    bump = {64u, 0u, 0u};
    Check(Prepare(bump, 64u, plan) && plan.end == 64u, "exact capacity fits");
    bump.used = 64u;
    Check(!Prepare(bump, 1u, plan) && bump.used == 64u, "exhaustion leaves bump unchanged");
    Check(!Prepare(bump, UINT32_MAX, plan) && !Prepare(bump, 0u, plan), "oversized and zero requests refuse");
    bump = {UINT32_MAX, UINT32_MAX - 3u, 0u};
    Check(!Prepare(bump, 16u, plan), "alignment overflow refuses");
    Check(Contains(0x1000u, 0x1000u, 0x2000u) && Contains(0x1FFFu, 0x1000u, 0x2000u) &&
          !Contains(0x0FFFu, 0x1000u, 0x2000u) && !Contains(0x2000u, 0x1000u, 0x2000u) &&
          !Contains(0u, 0u, 0u), "range check is inclusive/exclusive and rejects empty range");
    for (uint32_t size : {0x660u, 0x66Cu, 0x670u, 0x69Cu, 0x75Cu}) Check(FamilySize(size), "all soldier-family sizes accepted");
    Check(!FamilySize(0x65Fu) && !FamilySize(0x661u) && !FamilySize(0u), "only exact family sizes eligible");

    uint32_t words[kWordCount]{}, mode = 0;
    Check(Configure(false, 0) && !Armed && !Begin, "default-off reserves nothing");
    Snapshot(words, &mode);
    Check(mode == 0 && words[Reserved] == 0, "default-off receipt is zero");
    Check(Shutdown(), "default-off shutdown");
    Check(Configure(true, 3u) && Armed && Begin && End - Begin == kReserveBytes, "early reserve owns one 136 MiB range");
    const uintptr_t base = Begin;
    MEMORY_BASIC_INFORMATION region{};
    VirtualQuery(reinterpret_cast<void*>(base), &region, sizeof(region));
    Check(region.State == MEM_RESERVE, "reserve does not commit eagerly");
    Installed();
    BeginLoad(0x12345678u);
    Check(HasLiveSystem() && !Shutdown(), "live world refuses detach");
    const uintptr_t first = Allocate(0x66Cu), second = Allocate(0x660u);
    Check(first == base + 3u * 64u && (first & 15u) == 0 && second == first + 0x670u, "real allocator follows deterministic shifted geometry");
    Check(Owns(first) && !Owns(End), "real free range excludes upper bound");
    *reinterpret_cast<volatile uint32_t*>(first) = 0xA55A5AA5u;
    Check(*reinterpret_cast<volatile uint32_t*>(first) == 0xA55A5AA5u, "placed storage is committed and writable");
    Check(Allocate(0x40u) == 0, "non-family request stays native");
    HANDLE foreign = CreateThread(nullptr, 0, ForeignLoad, nullptr, 0, nullptr);
    Check(foreign != nullptr, "foreign-thread oracle starts");
    if (foreign) { WaitForSingleObject(foreign, INFINITE); CloseHandle(foreign); }
    ObserveOwnedFree();
    EndLoad();
    Check(Allocate(0x660u) == 0, "after-load candidate refuses");
    Snapshot(words, &mode);
    Check(words[Reserved] == kReserveBytes && words[Committed] == kCommitBytes && words[Placed] == 2 &&
          words[Refused] == 2 && words[BirthsAfterLoad] == 1 && words[ForeignFree] == 1 && words[DeathsObserved] == 0,
          "receipt records placement, refusal, counted no-op and unsupported death census");
    Check(mode == (1u | (1u << 1) | (3u << 16)), "receipt proves installed mode, shift and one unfreed arena object");
    EndSystem(0xBADu);
    Check(HasLiveSystem() && Begin == base, "foreign SYSTEM teardown cannot release records");
    EndSystem(0x12345678u);
    Check(!HasLiveSystem() && Begin == base && HasLiveObjects(), "unfreed same-size object keeps the reservation alive");
    Check(!Shutdown() && Armed && Begin == base, "shutdown refuses to free live arena objects");
    ObserveOwnedFree();
    ReleaseDestroyed();
    Check(!HasLiveObjects() && !Begin && !End, "normal SYSTEM teardown releases the entire arena once every object is freed");
    BeginLoad(0x87654321u);
    Check(Begin && Allocate(0x660u) == Begin + 3u * 64u, "second battle restarts the identical placement sequence");
    ObserveOwnedFree();
    EndSystem(0x87654321u); // aborted load: no tick or runtime activation needed
    Check(!Begin && !HasLiveSystem(), "pre-activation aborted load releases reservation");
    Check(Shutdown() && !Armed, "quiescent shutdown disarms");
    Snapshot(words, &mode);
    Check(mode == (1u | (3u << 16)) && words[Placed] == 3, "completed receipt survives shutdown");
    Check(Configure(false, 0), "next disabled session resets");
    Snapshot(words, &mode);
    Check(mode == 0 && words[Placed] == 0, "next disabled session has no stale counters");
    Check(Shutdown(), "final shutdown");
    printf("native_record_arena: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
