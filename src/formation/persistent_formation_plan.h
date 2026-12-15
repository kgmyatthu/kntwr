#pragma once
#include <cstdint>

namespace ntw_formation_plan {
// Detached experimental policy v2, not native constants or runtime admission.
inline constexpr std::uint32_t kPolicyVersion = 2;
inline constexpr float kReplanHeadingCosine = 0.5f;
inline constexpr float kReplanTravelIncrease = 16.0f;
struct Id {
    std::uint32_t serial = 0, incarnation = 0;
    bool operator==(const Id&) const = default;
};
enum class Role : std::uint32_t { Line, Anchored, LeftOfficer, RightOfficer, Selected };
struct Key {
    Id formation, command;
    std::uint64_t layout = 0;
    bool operator==(const Key&) const = default;
};
struct Member { Id id; float x, z; Role role = Role::Line; std::uint64_t pinnedSlot = 0; };
struct Slot {
    std::uint64_t id;
    float x, z;
    Role role = Role::Line;
    bool operator==(const Slot&) const = default;
};
struct Frame { float x = 0, z = 0, cosine = 1, sine = 0; };
struct Request {
    Key key;
    const Member* members = nullptr;
    const Slot* slots = nullptr; // Strictly increasing logical IDs; native publication order.
    std::uint32_t count = 0;
    Frame frame;
    bool supported = true; // False for melee ownership or unauthenticated callbacks/classes.
};
struct Binding {
    Id member;
    std::uint32_t slot;
    float replanCost = 0; // (distance at assignment/replan + allowed increase)^2.
};
struct Target { Id member; float x, z, cost; };
struct Projection { double u, v; float incumbentCost, candidateCost; };
struct State {
    Binding* bindings = nullptr; // Canonical member-ID order.
    Slot* slots = nullptr;
    Target* targets = nullptr; // Slot/publication order.
    std::uint32_t capacity = 0, count = 0;
    Key key;
    float cosine = 1, sine = 0; // Last full-plan heading, not the last request heading.
    std::uint64_t revision = 0;
    std::uint32_t policy = 0;
    bool valid = false;
};
struct Scratch {
    Binding* bindings = nullptr;
    Slot* slots = nullptr;
    Target* targets = nullptr;
    std::uint32_t* order = nullptr;
    std::uint32_t* owners = nullptr;
    std::uint32_t* rankMembers = nullptr;
    std::uint32_t* rankSlots = nullptr;
    Projection* projections = nullptr;
    std::uint32_t capacity = 0;
    Key key;
    Frame frame;
    std::uint32_t count = 0;
    const State* source = nullptr;
    std::uint64_t revision = 0;
    std::uint32_t policy = 0;
    bool ready = false, full = false, topologyChanged = false;
};
struct Counts {
    std::uint64_t fullSolves = 0, candidatePairs = 0, repairs = 0, changedAssignments = 0;
    std::uint64_t memberVisits = 0, slotVisits = 0, publicationVisits = 0;
    std::uint64_t sortComparisons = 0, memberProbes = 0, slotProbes = 0;
    std::uint64_t projectionVisits = 0, rankSortComparisons = 0, rankPairVisits = 0;
    std::uint64_t qualityDistanceEvaluations = 0, qualityFloatCosts = 0, incumbentFloatCosts = 0;
    std::uint64_t roleDecisions = 0, acceptedRoles = 0, rejectedRoles = 0, qualityRepairMembers = 0;
    std::uint64_t qualityApplyVisits = 0;
};
enum class Result { Ready, Unsupported, Capacity, Invalid, Constraints, PolicyMismatch };
// Disjoint caller-owned arrays of equal capacity; exactly one Scratch per State, single owner.
// Caller uses masked round-to-nearest FP. No callbacks, allocation or FP-control mutation.
// Each bank needs capacity bindings/slots/targets; Scratch also needs four index arrays and projections.
// Failed Prepare invalidates the proposal, never committed state. All outputs stay staged.
Result Prepare(const State&, const Request&, Scratch&, Counts* = nullptr) noexcept;
// Publish the complete staged targets first, then Commit with no intervening Prepare/Reset.
// A stale/wrong-owner proposal is refused. No native publication is performed by this module.
bool Commit(State&, Scratch&) noexcept;
// Required before destruction/reuse, melee/unsupported ownership transfer, uncertain publication.
// Clears the sole proposal too: a new State at the same address cannot accept it.
void Reset(State&, Scratch&) noexcept;
// Includes every behavior-affecting logical field and published output, never pointers/padding.
std::uint64_t Digest(const State&) noexcept;
// Also accounts for pending publication/reset token and proposed state, independently of addresses.
std::uint64_t Digest(const State&, const Scratch&) noexcept;
} // namespace ntw_formation_plan
