#pragma once
#include <cstdint>

namespace kntwr_move_guard {
// A control-flow observation, never a lease or permission to dispatch.
enum class Reason : uint32_t {
    LocalQuiet, Unreadable, ForeignEntry, ForeignSlot, UnknownKind, Type6,
    Inactive, AgentActive, EffectsActive, ForeignAttachment, MissingUnit,
    WrongNode, WrongRoute, Phase, Driver, Watcher, Order, ChangedOrder,
    LabelsChanged, Reset, TerrainUnknown, TerrainBlocked, Gather, Unlink,
    Controller, Singleton, ColdStats, ColdClasses, BonusRow, TimerDue,
    UnresolvedCommand, UnresolvedQueue, Count
};
enum Flag : uint32_t {
    DirectEntry = 1u << 0, MoveNode = 1u << 1, Route4 = 1u << 2, Route5 = 1u << 3,
    ZeroDirect = 1u << 4, ZeroWatcher = 1u << 5, NonzeroPhase = 1u << 6,
    Commit = 1u << 7, HasTimer = 1u << 8, CommandReached = 1u << 9,
    QueueReached = 1u << 10, CommitFrame = 1u << 11, FinalizerFrame = 1u << 12,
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
// Same SplitMix64 finalizer as brain workers, keyed by identity, not position.
inline uint32_t IdleSeed(uint32_t seed, uint32_t tick, uint32_t serial) noexcept {
    uint64_t z = (uint64_t(seed) << 32 | tick) + uint64_t(serial) * 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    z ^= z >> 31;
    return uint32_t(z) ^ uint32_t(z >> 32);
}
inline uint32_t NextSeed(uint32_t seed) noexcept { return seed * 0x343fdu + 0x269ec3u; }
// Owner only. Caller supplies the authenticated, resident image's relocation delta.
Result Classify(uint32_t actor, uint32_t imageDelta) noexcept;
// Private to one read-only classification chunk. Never carried across stock calls.
struct Stage {
    uint32_t table, unit, root, model, mode;
    float now;
    bool singletons, queueKind, first, commandChecked, queueChecked;
    bool noLeaves, leaf, commandLeaf, noCompact, queueNative;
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
