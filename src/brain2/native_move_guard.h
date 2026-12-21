#pragma once
#include <cstdint>

namespace kntwr_move_guard {
enum class Reason : uint32_t {
    LocalQuiet, Unreadable, ForeignEntry, ForeignSlot, UnknownKind,
    Inactive, AgentActive, EffectsActive, ForeignAttachment,
    WrongNode, WrongRoute, Phase, Driver, Watcher, Order, ChangedOrder,
    LabelsChanged, Reset, TerrainUnknown, TerrainBlocked, Gather, Unlink,
    Controller, Singleton, ColdStats, ColdClasses, BonusRow, TimerDue,
    UnresolvedCommand, UnresolvedQueue, Count
};
enum Flag : uint32_t {
    NativeStep = 1u << 13, IdleDraw = 1u << 14,
    DriverOwner = 1u << 15, DriverFrame = 1u << 16, DriverSecondary = 1u << 17,
    DeferSubjects = 1u << 18, DeferRequest = 1u << 19,
    BeginReceiver = 1u << 20, BeginNode = 1u << 21, BeginOrder = 1u << 22,
    BeginSubjects = 1u << 23, BeginController = 1u << 24,
    DeathDraw = 1u << 25, FollowPose = 1u << 26,
    IdleInstall = 1u << 27, PoseInstall = 1u << 28, RouteMotion = 1u << 29,
    RebuildIdle = 1u << 30
};
struct Result { Reason reason; uint32_t flags, timer; };
// Stream keyed by identity, not position.
inline uint32_t IdleSeed(uint32_t seed, uint32_t tick, uint32_t serial) noexcept {
    uint64_t z = (uint64_t(seed) << 32 | tick) + uint64_t(serial) * 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    z ^= z >> 31;
    return uint32_t(z) ^ uint32_t(z >> 32);
}
inline uint32_t NextSeed(uint32_t seed) noexcept { return seed * 0x343fdu + 0x269ec3u; }
// Private to one read-only classification chunk. Never carried across stock calls.
struct Stage {
    uint32_t table, unit, root, model, mode;
    float now;
    bool singletons, queueKind, first, commandChecked, queueChecked;
    bool leaf, commandLeaf, queueNative;
    bool acquired, clearsHolder, clearsTerrain, submitting, installingAttack, stoppingAttack, deferRider;
    uint32_t refusal;
};
// Live 585D10 occurrence only, before any mutation. NativeStep selects the
// original entry for closed arms outside the translated quiet move.
Result SplitCandidate(uint32_t actor, uint32_t imageDelta, Stage& stage) noexcept;
// 66D92C, for an unfinished pursuit node before its timer advances.
bool FollowTimeout(uint32_t actor, uint32_t imageDelta) noexcept;
// After the caller has proved the embedded 13493B8 begin and direct route.
Result ReissueTail(uint32_t actor, uint32_t imageDelta, Stage& stage) noexcept;
} // namespace kntwr_move_guard
