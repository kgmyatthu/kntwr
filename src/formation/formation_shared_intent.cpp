#include "formation_shared_intent.h"
#include <cmath>
#include <limits>
#include <stdexcept>
#include <algorithm>

namespace ntw_shared_intent {
namespace {
constexpr auto Max = (std::numeric_limits<std::uint64_t>::max)();
void Add(Work& w, std::uint64_t& counter, std::uint64_t n = 1) {
    if (n > Max - counter) { counter = Max; w.saturated = true; }
    else counter += n;
}
bool Valid(Id id) { return id.serial != 0 && id.incarnation != 0; }
bool Valid(Role role) { return role >= Role::Line && role <= Role::Selected; }
bool Valid(const Intent& i) {
    const auto& c = i.command;
    const auto& f = i.frame;
    const double norm = double(f.cosine) * f.cosine + double(f.sine) * f.sine;
    return i.revision && i.topology && i.constraints && c.revision && f.revision && Valid(c.id) &&
        std::isfinite(c.x) && std::isfinite(c.y) && std::isfinite(c.z) &&
        std::isfinite(c.speed) && c.speed >= 0 && c.mode >= Mode::Hold && c.mode <= Mode::Run &&
        std::isfinite(f.x) && std::isfinite(f.y) && std::isfinite(f.z) &&
        std::isfinite(norm) && std::abs(norm - 1.0) <= 0.0001;
}
Result Advance(std::uint64_t previous, std::uint64_t next) {
    if (previous == Max) return Result::Overflow;
    return next > previous ? Result::Applied : Result::Stale;
}

// Nodes live in the existing row banks. Rotations relink indices, never move entity values.
template<class Row> struct IdentityIndex {
    static constexpr std::uint32_t Empty = UINT32_MAX;
    Row* rows;
    std::uint32_t& root;
    Work& work;
    IndexWork& counts;
    bool member;

    Row& Touch(std::uint32_t at) noexcept {
        Add(work, counts.probes);
        if (member) {
            Add(work, work.memberVisits);
            Add(work, work.soldierProbes);
        } else Add(work, work.formationProbes);
        return rows[at];
    }
    std::uint32_t Height(std::uint32_t at) noexcept {
        return at == Empty ? 0 : Touch(at).index.height;
    }
    int Compare(Id a, Id b) noexcept {
        Add(work, counts.comparisons);
        if (a.serial != b.serial) return a.serial < b.serial ? -1 : 1;
        return a.incarnation == b.incarnation ? 0 : (a.incarnation < b.incarnation ? -1 : 1);
    }
    void Link(std::uint32_t& link, std::uint32_t value) noexcept {
        if (link != value) {
            link = value;
            Add(work, counts.linkWrites);
        }
    }
    int Refresh(auto& node) noexcept {
        const auto left = Height(node.left), right = Height(node.right);
        const auto height = 1 + (std::max)(left, right);
        if (node.height != height) {
            node.height = height;
            Add(work, counts.heightWrites);
        }
        return int(left) - int(right);
    }
    std::uint32_t Rotate(std::uint32_t at, bool left) noexcept {
        auto& a = Touch(at).index;
        const auto next = left ? a.right : a.left;
        auto& b = Touch(next).index;
        if (left) { Link(a.right, b.left); Link(b.left, at); }
        else { Link(a.left, b.right); Link(b.right, at); }
        Refresh(a);
        Refresh(b);
        Add(work, counts.rotations);
        return next;
    }
    std::uint32_t Balance(std::uint32_t at) noexcept {
        auto& node = Touch(at).index;
        const int difference = Refresh(node);
        if (difference > 1) {
            const auto& child = Touch(node.left).index;
            if (Height(child.left) < Height(child.right)) Link(node.left, Rotate(node.left, true));
            return Rotate(at, false);
        }
        if (difference < -1) {
            const auto& child = Touch(node.right).index;
            if (Height(child.right) < Height(child.left)) Link(node.right, Rotate(node.right, false));
            return Rotate(at, true);
        }
        return at;
    }
    bool Contains(Id id) noexcept {
        auto at = root;
        while (at != Empty) {
            const auto& row = Touch(at);
            const int order = Compare(id, row.handle.id);
            if (!order) return true;
            at = order < 0 ? row.index.left : row.index.right;
        }
        return false;
    }
    std::uint32_t InsertAt(std::uint32_t at, std::uint32_t inserted, Id id) noexcept {
        if (at == Empty) return inserted;
        auto& row = Touch(at);
        if (Compare(id, row.handle.id) < 0) Link(row.index.left, InsertAt(row.index.left, inserted, id));
        else Link(row.index.right, InsertAt(row.index.right, inserted, id));
        return Balance(at);
    }
    void Insert(std::uint32_t inserted, Id id) noexcept { Link(root, InsertAt(root, inserted, id)); }

    std::uint32_t PopMinimum(std::uint32_t at, std::uint32_t& minimum) noexcept {
        auto& node = Touch(at).index;
        if (node.left == Empty) { minimum = at; return node.right; }
        Link(node.left, PopMinimum(node.left, minimum));
        return Balance(at);
    }
    std::uint32_t EraseAt(std::uint32_t at, Id id) noexcept {
        auto& row = Touch(at); // Caller validated a live handle; this key must be present.
        auto& node = row.index;
        const int order = Compare(id, row.handle.id);
        if (order < 0) Link(node.left, EraseAt(node.left, id));
        else if (order > 0) Link(node.right, EraseAt(node.right, id));
        else {
            if (node.left == Empty) return node.right;
            if (node.right == Empty) return node.left;
            std::uint32_t successor = Empty;
            const auto right = PopMinimum(node.right, successor);
            auto& replacement = Touch(successor).index;
            Link(replacement.left, node.left);
            Link(replacement.right, right);
            return Balance(successor);
        }
        return Balance(at);
    }
    void Erase(Id id) noexcept { Link(root, EraseAt(root, id)); }
};
}
Store::Store(std::uint64_t epoch, std::uint32_t formations, std::uint32_t soldiers, Work& work)
    : epoch_(epoch), formationCapacity_(formations), soldierCapacity_(soldiers), work_(work) {
    if (!epoch) throw std::invalid_argument("shared intent epoch must be nonzero");
    if (formations) {
        formations_ = std::make_unique<FormationRow[]>(formations);
        Add(work_, work_.allocations);
        Add(work_, work_.initializedRows, formations);
        Add(work_, work_.formationIndex.clearedNodes, formations);
        Add(work_, work_.allocatedBytes, std::uint64_t(formations) * sizeof(FormationRow));
        Add(work_, work_.indexNodeBytes, std::uint64_t(formations) * sizeof(IndexLinks));
    }
    try {
        if (soldiers) {
            soldiers_ = std::make_unique<SoldierRow[]>(soldiers);
            Add(work_, work_.allocations);
            Add(work_, work_.initializedRows, soldiers);
            Add(work_, work_.soldierIndex.clearedNodes, soldiers);
            Add(work_, work_.allocatedBytes, std::uint64_t(soldiers) * sizeof(SoldierRow));
            Add(work_, work_.indexNodeBytes, std::uint64_t(soldiers) * sizeof(IndexLinks));
        }
    } catch (...) {
        if (formations_) {
            Add(work_, work_.deallocations);
            Add(work_, work_.deallocatedBytes, std::uint64_t(formations) * sizeof(FormationRow));
        }
        throw;
    }
}
Store::~Store() {
    if (formations_) {
        Add(work_, work_.deallocations);
        Add(work_, work_.deallocatedBytes, std::uint64_t(formationCapacity_) * sizeof(FormationRow));
    }
    if (soldiers_) {
        Add(work_, work_.deallocations);
        Add(work_, work_.deallocatedBytes, std::uint64_t(soldierCapacity_) * sizeof(SoldierRow));
    }
}
Store::FormationRow* Store::Find(Formation f) const {
    Add(work_, work_.formationProbes);
    if (f.epoch != epoch_ || f.index >= formationCapacity_) return nullptr;
    auto& row = formations_[f.index];
    return row.alive && row.handle == f ? &row : nullptr;
}
Store::SoldierRow* Store::Find(Soldier s) const {
    Add(work_, work_.soldierProbes);
    if (s.epoch != epoch_ || s.index >= soldierCapacity_) return nullptr;
    Add(work_, work_.memberVisits);
    auto& row = soldiers_[s.index];
    return row.alive && row.handle == s ? &row : nullptr;
}
Result Store::CreateFormation(std::uint32_t index, Id id, std::uint64_t generation, Formation& out) {
    if (index >= formationCapacity_) return Result::Capacity;
    auto& row = formations_[index];
    Add(work_, work_.formationProbes);
    if (row.alive) return Result::Capacity;
    if (row.handle.generation == Max) return Result::Overflow;
    if (!Valid(id) || !generation) return Result::Invalid;
    if (generation <= row.handle.generation) return Result::Stale;
    IdentityIndex indexer{formations_.get(), formationRoot_, work_, work_.formationIndex, false};
    if (indexer.Contains(id)) return Result::Invalid;
    row = {};
    row.handle = {epoch_, generation, index, id};
    row.alive = true;
    Add(work_, work_.formationIndex.clearedNodes);
    indexer.Insert(index, id);
    out = row.handle;
    Add(work_, work_.outputCopies);
    return Result::Applied;
}
Result Store::CreateSoldier(std::uint32_t index, Id id, std::uint64_t generation, Soldier& out) {
    if (index >= soldierCapacity_) return Result::Capacity;
    auto& row = soldiers_[index];
    Add(work_, work_.soldierProbes);
    Add(work_, work_.memberVisits);
    if (row.alive) return Result::Capacity;
    if (row.handle.generation == Max) return Result::Overflow;
    if (!Valid(id) || !generation) return Result::Invalid;
    if (generation <= row.handle.generation) return Result::Stale;
    IdentityIndex indexer{soldiers_.get(), soldierRoot_, work_, work_.soldierIndex, true};
    if (indexer.Contains(id)) return Result::Invalid;
    row = {};
    row.handle = {epoch_, generation, index, id};
    row.alive = true;
    Add(work_, work_.soldierIndex.clearedNodes);
    indexer.Insert(index, id);
    out = row.handle;
    Add(work_, work_.outputCopies);
    return Result::Applied;
}
Result Store::Publish(Formation f, const Intent& intent) {
    auto* row = Find(f);
    if (!row) return Result::Stale;
    if (row->active && row->intent == intent) {
        Add(work_, work_.unchanged);
        return Result::Unchanged;
    }
    if (!Valid(intent)) return Result::Invalid;
    const auto& old = row->intent;
    auto order = Advance(old.revision, intent.revision);
    if (order != Result::Applied) return order;
    if (intent.topology < old.topology || intent.constraints < old.constraints) return Result::Stale;
    if (intent.command != old.command || !row->active) {
        order = Advance(old.command.revision, intent.command.revision);
        if (order != Result::Applied) return order;
    }
    if (intent.frame != old.frame) {
        order = Advance(old.frame.revision, intent.frame.revision);
        if (order != Result::Applied) return order;
    }
    row->intent = intent;
    row->active = true;
    Add(work_, work_.publications);
    return Result::Applied;
}
Result Store::Bind(Soldier s, const Binding& binding) {
    auto* row = Find(s);
    if (!row) return Result::Stale;
    auto* formation = Find(binding.formation);
    if (!formation || !formation->active) return Result::Stale;
    if (!binding.revision || !binding.slot.id || !Valid(binding.role) || binding.role != binding.slot.role ||
        !std::isfinite(binding.slot.x) || !std::isfinite(binding.slot.z)) return Result::Invalid;
    if (binding.topology != formation->intent.topology || binding.constraints != formation->intent.constraints)
        return Result::Stale;
    if (row->bound && row->exception == Exception::None && row->binding == binding) {
        Add(work_, work_.unchanged);
        return Result::Unchanged;
    }
    const auto order = Advance(row->binding.revision, binding.revision);
    if (order != Result::Applied) return order;
    row->binding = binding;
    row->bound = true;
    row->exception = Exception::None;
    Add(work_, work_.bindingWrites);
    return Result::Applied;
}
Result Store::Override(Soldier s, std::uint64_t revision, Exception exception) {
    auto* row = Find(s);
    if (!row) return Result::Stale;
    if (!revision || exception < Exception::Detached || exception > Exception::Unsupported) return Result::Invalid;
    if (row->binding.revision == revision && row->exception == exception) {
        Add(work_, work_.unchanged);
        return Result::Unchanged;
    }
    const auto order = Advance(row->binding.revision, revision);
    if (order != Result::Applied) return order;
    row->binding.revision = revision;
    row->exception = exception;
    Add(work_, work_.bindingWrites);
    Add(work_, work_.exceptions);
    return Result::Applied;
}
Result Store::Cancel(Formation f, std::uint64_t revision) {
    auto* row = Find(f);
    if (!row) return Result::Stale;
    if (!revision) return Result::Invalid;
    if (!row->active && row->intent.revision == revision) {
        Add(work_, work_.unchanged);
        return Result::Unchanged;
    }
    const auto order = Advance(row->intent.revision, revision);
    if (order != Result::Applied) return order;
    row->intent.revision = revision;
    row->active = false;
    Add(work_, work_.publications);
    return Result::Applied;
}
Result Store::Retire(Formation f) {
    auto* row = Find(f);
    if (!row) return Result::Stale;
    IdentityIndex{formations_.get(), formationRoot_, work_, work_.formationIndex, false}.Erase(f.id);
    row->index = {};
    Add(work_, work_.formationIndex.clearedNodes);
    row->alive = row->active = false;
    Add(work_, work_.reclaimedRows);
    return Result::Applied;
}
Result Store::Retire(Soldier s) {
    auto* row = Find(s);
    if (!row) return Result::Stale;
    IdentityIndex{soldiers_.get(), soldierRoot_, work_, work_.soldierIndex, true}.Erase(s.id);
    row->index = {};
    Add(work_, work_.soldierIndex.clearedNodes);
    row->alive = row->bound = false;
    Add(work_, work_.reclaimedRows);
    return Result::Applied;
}
Result Store::Reset(std::uint64_t nextEpoch) {
    const auto order = Advance(epoch_, nextEpoch);
    if (order != Result::Applied) return order;
    for (std::uint32_t i = 0; i < formationCapacity_; ++i) {
        Add(work_, work_.resetVisits);
        Add(work_, work_.formationIndex.clearedNodes);
        if (formations_[i].alive) Add(work_, work_.reclaimedRows);
        formations_[i] = {};
    }
    for (std::uint32_t i = 0; i < soldierCapacity_; ++i) {
        Add(work_, work_.resetVisits);
        Add(work_, work_.soldierIndex.clearedNodes);
        Add(work_, work_.memberVisits);
        if (soldiers_[i].alive) Add(work_, work_.reclaimedRows);
        soldiers_[i] = {};
    }
    IdentityIndex{formations_.get(), formationRoot_, work_, work_.formationIndex, false}.Link(formationRoot_, NoNode);
    IdentityIndex{soldiers_.get(), soldierRoot_, work_, work_.soldierIndex, true}.Link(soldierRoot_, NoNode);
    epoch_ = nextEpoch;
    return Result::Applied;
}
Resolution Store::Resolve(Soldier s) const {
    Add(work_, work_.resolutions);
    auto* member = Find(s);
    if (!member) return {Verdict::StaleSoldier, {}};
    switch (member->exception) {
    case Exception::Detached: return {Verdict::Detached, {}};
    case Exception::Blocked: return {Verdict::Blocked, {}};
    case Exception::IndividualCombat: return {Verdict::IndividualCombat, {}};
    case Exception::Unsupported: return {Verdict::Unsupported, {}};
    case Exception::None: break;
    }
    if (!member->bound) return {Verdict::Unbound, {}};
    const auto& b = member->binding;
    auto* formation = Find(b.formation);
    if (!formation) return {Verdict::StaleFormation, {}};
    if (!formation->active) return {Verdict::NoCommand, {}};
    const auto& i = formation->intent;
    if (b.topology != i.topology || b.constraints != i.constraints) return {Verdict::StaleBinding, {}};
    const auto& f = i.frame;
    const float x = f.x + f.cosine * b.slot.x - f.sine * b.slot.z;
    const float z = f.z + f.sine * b.slot.x + f.cosine * b.slot.z;
    if (!std::isfinite(x) || !std::isfinite(z)) return {Verdict::InvalidGeometry, {}};
    Add(work_, work_.outputCopies);
    return {Verdict::Shared, {s, b, i, x, f.y, z}};
}
bool Store::Current(const View& view) const {
    auto* member = Find(view.soldier);
    auto* formation = Find(view.binding.formation);
    return member && formation && member->bound && formation->active && member->exception == Exception::None &&
        member->binding == view.binding && formation->intent == view.intent &&
        member->binding.topology == formation->intent.topology &&
        member->binding.constraints == formation->intent.constraints;
}
} // namespace ntw_shared_intent
