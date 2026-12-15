#pragma once
#include "persistent_formation_plan.h"
#include <cstdint>
#include <memory>

namespace ntw_shared_intent {
using Id = ntw_formation_plan::Id;
using Role = ntw_formation_plan::Role;
using Slot = ntw_formation_plan::Slot;

// Caller-ordered, store-local lifetime generations are distinct from source incarnations.
struct Formation {
    std::uint64_t epoch = 0, generation = 0;
    std::uint32_t index = 0;
    Id id;
    bool operator==(const Formation&) const = default;
};
struct Soldier {
    std::uint64_t epoch = 0, generation = 0;
    std::uint32_t index = 0;
    Id id;
    bool operator==(const Soldier&) const = default;
};
enum class Mode : std::uint8_t { Hold, Walk, Run };
struct Command {
    Id id;
    std::uint64_t revision = 0;
    float x = 0, y = 0, z = 0, speed = 0; // World destination, native speed units.
    std::uint16_t heading = 0; // Full turn = 65536, not radians.
    Mode mode = Mode::Hold;
    bool operator==(const Command&) const = default;
};
struct Frame {
    std::uint64_t revision = 0;
    float x = 0, y = 0, z = 0, cosine = 1, sine = 0;
    bool operator==(const Frame&) const = default;
};
struct Intent {
    std::uint64_t revision = 0, topology = 0, constraints = 0;
    Command command;
    Frame frame; // Desired slot frame, not authoritative physical pose.
    bool operator==(const Intent&) const = default;
};
struct Binding {
    Formation formation;
    std::uint64_t revision = 0, topology = 0, constraints = 0;
    Slot slot{}; // Stable logical ID and caller-assigned local X/Z, never a solver index.
    Role role = Role::Line;
    bool operator==(const Binding&) const = default;
};
enum class Exception : std::uint8_t { None, Detached, Blocked, IndividualCombat, Unsupported };
enum class Result : std::uint8_t { Applied, Unchanged, Invalid, Stale, Capacity, Overflow };
enum class Verdict : std::uint8_t {
    Shared, StaleSoldier, Unbound, Detached, Blocked, IndividualCombat, Unsupported,
    StaleFormation, NoCommand, StaleBinding, InvalidGeometry
};
struct View {
    Soldier soldier;
    Binding binding;
    Intent intent;
    float x = 0, y = 0, z = 0;
    bool operator==(const View&) const = default;
};
struct Resolution {
    Verdict verdict = Verdict::Unbound;
    View view;
};
// Index probes also count in aggregate row probes/memberVisits; clearedNodes accounts for whole-node initialization.
struct IndexWork {
    std::uint64_t probes = 0, comparisons = 0, linkWrites = 0, heightWrites = 0, rotations = 0, clearedNodes = 0;
    bool operator==(const IndexWork&) const = default;
};
struct Work {
    std::uint64_t initializedRows = 0, formationProbes = 0, soldierProbes = 0;
    std::uint64_t memberVisits = 0, bindingWrites = 0, publications = 0, unchanged = 0;
    std::uint64_t resolutions = 0, exceptions = 0, outputCopies = 0;
    std::uint64_t allocations = 0, deallocations = 0, reclaimedRows = 0, resetVisits = 0;
    IndexWork formationIndex, soldierIndex;
    // Cumulative successful bank bytes and embedded metadata bytes, not live bytes or incremental row-size overhead.
    std::uint64_t allocatedBytes = 0, deallocatedBytes = 0, indexNodeBytes = 0;
    bool saturated = false;
};

// Single owner, including reads/counters. No concurrent readers or callbacks. Work must outlive Store.
// Two bounded arrays allocated at construction; bad_alloc/invalid_argument propagate. No later allocation.
// Each bank embeds an AVL index keyed by full Id: worst-case O(log(live rows + 1)) create/retire.
// Caller picks a free index and supplies a strictly increasing generation for reuse of that index.
// Epoch namespaces must not be reused across stores while old tokens remain in circulation.
// Slot uniqueness/consistent geometry belong to the assignment owner, not this individual-binding validator.
// No lazy GC: formation retirement leaves members explicitly caller-owned until transfer/retirement/reset.
class Store {
public:
    Store(std::uint64_t epoch, std::uint32_t formations, std::uint32_t soldiers, Work&);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    Result CreateFormation(std::uint32_t index, Id, std::uint64_t generation, Formation&);
    Result CreateSoldier(std::uint32_t index, Id, std::uint64_t generation, Soldier&);
    Result Publish(Formation, const Intent&);
    Result Bind(Soldier, const Binding&); // Also the only explicit rejoin event.
    Result Override(Soldier, std::uint64_t revision, Exception); // None is invalid; use Bind.
    Result Cancel(Formation, std::uint64_t revision);
    Result Retire(Formation);
    Result Retire(Soldier);
    Result Reset(std::uint64_t nextEpoch); // Explicit O(F+N) reclamation, strictly increasing epoch.
    Resolution Resolve(Soldier) const;
    bool Current(const View&) const;
    std::uint64_t Epoch() const noexcept { return epoch_; }
    // There is deliberately no arrival/completion API: every member and exception remains caller-owned.
    // Views are value snapshots, never dangling references. Current must succeed before use after mutation.
    // Failed updates leave committed semantic state and output handles unchanged (work counts may advance).
    // Revisions are caller-issued ordered tokens, never inferred from native progress or incremented here.
    // Bind and Override share one member revision stream. Revision-only publications invalidate views.
private:
    static constexpr std::uint32_t NoNode = UINT32_MAX;
    struct IndexLinks {
        std::uint32_t left = NoNode, right = NoNode, height = 1;
    };
    struct FormationRow {
        Formation handle;
        Intent intent;
        bool alive = false, active = false;
        IndexLinks index;
    };
    struct SoldierRow {
        Soldier handle;
        Binding binding;
        Exception exception = Exception::None;
        bool alive = false, bound = false;
        IndexLinks index;
    };
    FormationRow* Find(Formation) const;
    SoldierRow* Find(Soldier) const;
    std::uint64_t epoch_;
    std::uint32_t formationCapacity_, soldierCapacity_;
    std::uint32_t formationRoot_ = NoNode, soldierRoot_ = NoNode;
    Work& work_;
    std::unique_ptr<FormationRow[]> formations_;
    std::unique_ptr<SoldierRow[]> soldiers_;
};
} // namespace ntw_shared_intent
