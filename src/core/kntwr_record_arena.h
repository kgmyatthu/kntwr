#pragma once
#include <stdint.h>

namespace kntwr_record_arena {
constexpr uint32_t kReserveBytes = 136u << 20;
constexpr uint32_t kCommitBytes = 1u << 20;
constexpr uint32_t kMaxShift = 4095u;
constexpr uint32_t kWordCount = 7u;
enum Word : uint32_t { Reserved, Committed, Placed, Refused, ForeignFree, BirthsAfterLoad, DeathsObserved };

// Pure allocation geometry shared by the production path and the host oracle.
struct Bump { uint32_t capacity, used, committed; };
struct Plan { uint32_t offset, end, commit; };
constexpr bool FamilySize(uint32_t size) {
    return size == 0x660u || size == 0x66Cu || size == 0x670u || size == 0x69Cu || size == 0x75Cu;
}
constexpr bool Initialize(Bump& bump, uint32_t capacity, uint32_t shift) {
    if (shift > kMaxShift || shift * 64u > capacity) return false;
    bump = {capacity, shift * 64u, 0u};
    return true;
}
constexpr bool Prepare(const Bump& bump, uint32_t size, Plan& plan) {
    if (!size || bump.used > bump.capacity || bump.used > UINT32_MAX - 15u) return false;
    const uint32_t start = (bump.used + 15u) & ~15u;
    if (start > bump.capacity || size > bump.capacity - start) return false;
    const uint32_t end = start + size;
    const uint32_t rounded = (end / kCommitBytes + (end % kCommitBytes != 0u)) * kCommitBytes;
    if (rounded < end) return false;
    plan = {start, end, rounded > bump.capacity ? bump.capacity : rounded};
    return true;
}
constexpr bool Contains(uintptr_t pointer, uintptr_t begin, uintptr_t end) {
    return pointer >= begin && pointer < end;
}

// Stable throughout a battle. Provider gates check Armed first; the free gate's
// native-heap exclusion is exactly these two comparisons, without a lookup.
extern volatile uint32_t Armed;
extern uintptr_t Begin, End;
inline bool Owns(uintptr_t pointer) { return Contains(pointer, Begin, End); }
// Reserve before publishing any battle construction/provider hook.
bool Configure(bool armed, uint32_t shift);
void BeginLoad(uint32_t system);
void EndLoad();
uintptr_t Allocate(uint32_t size);
void ObserveOwnedFree();
// Only a normal SYSTEM destructor return establishes this lifetime boundary.
void EndSystem(uint32_t system);
void ReleaseDestroyed();
void Installed();
bool HasLiveSystem();
bool Shutdown();
// Placed objects not yet seen by the arena free no-op (teardown not complete or a same-size object outlived SYSTEM).
bool HasLiveObjects();
void Snapshot(volatile uint32_t* words, volatile uint32_t* mode);
}
