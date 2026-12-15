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
    QueueReached = 1u << 10, CommitFrame = 1u << 11, FinalizerFrame = 1u << 12
};
struct Result { Reason reason; uint32_t flags, timer; };
// Owner only. Caller supplies the authenticated, resident image's relocation delta.
Result Classify(uint32_t actor, uint32_t imageDelta) noexcept;
} // namespace kntwr_move_guard
