#include "persistent_formation_plan.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>

namespace ntw_formation_plan {
namespace {
constexpr std::uint32_t none = UINT32_MAX;
bool Valid(Id id) { return id.serial != 0 && id.incarnation != 0; }
bool Less(Id a, Id b) {
    return a.serial < b.serial || (a.serial == b.serial && a.incarnation < b.incarnation);
}
bool Valid(Role role) { return static_cast<unsigned>(role) <= static_cast<unsigned>(Role::Selected); }
template<bool measure>
std::uint32_t FindSlot(const Slot* slots, std::uint32_t count, std::uint64_t id, Counts& counters) {
    std::uint32_t lo = 0, hi = count;
    while (lo < hi) {
        if constexpr (measure) ++counters.slotProbes;
        const auto mid = lo + (hi - lo) / 2;
        if (slots[mid].id < id) lo = mid + 1; else hi = mid;
    }
    return lo < count && slots[lo].id == id ? lo : none;
}
template<bool measure>
const Binding* FindMember(const State& state, Id id, Counts& counters) {
    if (!state.valid) return nullptr;
    std::uint32_t lo = 0, hi = state.count;
    while (lo < hi) {
        if constexpr (measure) ++counters.memberProbes;
        const auto mid = lo + (hi - lo) / 2;
        if (Less(state.bindings[mid].member, id)) lo = mid + 1; else hi = mid;
    }
    return lo < state.count && state.bindings[lo].member == id ? state.bindings + lo : nullptr;
}
float Cost(const Member& m, const Target& t) {
    const float dx = m.x - t.x, dz = m.z - t.z;
    return dx * dx + dz * dz;
}
double Distance(const Member& m, const Target& t) {
    const double dx = static_cast<double>(m.x) - static_cast<double>(t.x);
    const double dz = static_cast<double>(m.z) - static_cast<double>(t.z);
    const double xx = dx * dx;
    const double zz = dz * dz;
    return xx + zz;
}
template<bool measure>
bool QualityCandidate(const Request& r, Scratch& s, Counts& c) {
    std::uint32_t eligible = 0;
    for (std::uint32_t i = 0; i < r.count; ++i) {
        const auto& m = r.members[s.order[i]];
        if (m.pinnedSlot) continue;
        auto& p = s.projections[i];
        const double dx = static_cast<double>(m.x) - static_cast<double>(r.frame.x);
        const double dz = static_cast<double>(m.z) - static_cast<double>(r.frame.z);
        const double ux = dx * static_cast<double>(r.frame.cosine);
        const double uz = dz * static_cast<double>(r.frame.sine);
        const double vx = -dx * static_cast<double>(r.frame.sine);
        const double vz = dz * static_cast<double>(r.frame.cosine);
        p.u = ux + uz; p.v = vx + vz;
        if (!std::isfinite(p.u) || !std::isfinite(p.v)) return false;
        if constexpr (measure) ++c.projectionVisits;
        s.rankMembers[eligible] = i;
        s.rankSlots[eligible++] = s.bindings[i].slot;
    }
    if (eligible) {
        std::sort(s.rankMembers, s.rankMembers + eligible, [&](auto a, auto b) {
            if constexpr (measure) ++c.rankSortComparisons;
            const auto& ma = r.members[s.order[a]]; const auto& mb = r.members[s.order[b]];
            if (ma.role != mb.role) return ma.role < mb.role;
            const auto& pa = s.projections[a]; const auto& pb = s.projections[b];
            if (pa.u != pb.u) return pa.u < pb.u;
            if (pa.v != pb.v) return pa.v < pb.v;
            return Less(ma.id, mb.id);
        });
        std::sort(s.rankSlots, s.rankSlots + eligible, [&](auto a, auto b) {
            if constexpr (measure) ++c.rankSortComparisons;
            const auto& sa = r.slots[a]; const auto& sb = r.slots[b];
            if (sa.role != sb.role) return sa.role < sb.role;
            if (sa.x != sb.x) return sa.x < sb.x;
            if (sa.z != sb.z) return sa.z < sb.z;
            return sa.id < sb.id;
        });
    }
    for (std::uint32_t begin = 0; begin < eligible;) {
        const auto role = r.members[s.order[s.rankMembers[begin]]].role;
        std::uint32_t end = begin;
        bool accept = true, changed = false;
        do {
            const auto i = s.rankMembers[end], slot = s.rankSlots[end];
            const auto& m = r.members[s.order[i]];
            if (r.slots[slot].role != role) return false;
            if constexpr (measure) ++c.rankPairVisits;
            if (s.bindings[i].slot != slot) {
                changed = true;
                const double incumbent = Distance(m, s.targets[s.bindings[i].slot]);
                const double candidate = Distance(m, s.targets[slot]);
                const float cost = Cost(m, s.targets[slot]);
                s.projections[i].candidateCost = cost;
                if constexpr (measure) { c.qualityDistanceEvaluations += 2; ++c.qualityFloatCosts; }
                if (!std::isfinite(incumbent) || !std::isfinite(candidate) ||
                    !(candidate < incumbent) || !std::isfinite(cost)) accept = false;
            }
            ++end;
        } while (end < eligible && r.members[s.order[s.rankMembers[end]]].role == role);
        if constexpr (measure) {
            ++c.roleDecisions;
            if (changed && accept) ++c.acceptedRoles;
            if (changed && !accept) ++c.rejectedRoles;
        }
        if (changed && accept) {
            for (auto rank = begin; rank < end; ++rank) {
                if constexpr (measure) ++c.qualityApplyVisits;
                auto& b = s.bindings[s.rankMembers[rank]];
                if (b.slot == s.rankSlots[rank]) continue;
                b.slot = s.rankSlots[rank];
                b.replanCost = -1.0f; // Refresh once from the final accepted cost.
                if constexpr (measure) ++c.qualityRepairMembers;
            }
        }
        begin = end;
    }
    return true;
}
}

template<bool measure>
static Result PrepareImpl(const State& state, const Request& r, Scratch& s, Counts* counts) noexcept {
    s.ready = false;
    Counts c{};
    if (!r.supported) return Result::Unsupported;
    if (state.valid && state.policy != kPolicyVersion) return Result::PolicyMismatch;
    const auto n = r.count;
    if (state.capacity != s.capacity || n > state.capacity) return Result::Capacity;
    if (!Valid(r.key.formation) || !Valid(r.key.command) || !r.key.layout ||
        (n && (!r.members || !r.slots || !state.bindings || !state.slots || !state.targets ||
               !s.bindings || !s.slots || !s.targets || !s.order || !s.owners ||
               !s.rankMembers || !s.rankSlots || !s.projections))) return Result::Invalid;
    const auto& f = r.frame;
    if (!std::isfinite(f.x) || !std::isfinite(f.z) || !std::isfinite(f.cosine) || !std::isfinite(f.sine) ||
        std::fabs(f.cosine * f.cosine + f.sine * f.sine - 1.0f) > 0.0001f) return Result::Invalid;
    bool full = !state.valid || !(state.key == r.key) ||
        state.cosine * f.cosine + state.sine * f.sine <= kReplanHeadingCosine;
    // Added/removed logical slots are repairable; changed surviving geometry/roles is a replan.
    std::uint32_t oldSlot = 0;
    for (std::uint32_t i = 0; i < n; ++i) {
        if constexpr (measure) { ++c.memberVisits; ++c.slotVisits; }
        const auto& m = r.members[i];
        const auto& slot = r.slots[i];
        if (!Valid(m.id) || !Valid(m.role) || !Valid(slot.role) || !slot.id ||
            !std::isfinite(m.x) || !std::isfinite(m.z) || !std::isfinite(slot.x) || !std::isfinite(slot.z) ||
            (i && r.slots[i - 1].id >= slot.id)) return Result::Invalid;
        s.order[i] = i;
        s.owners[i] = none;
        s.targets[i] = {{}, f.x + slot.x * f.cosine - slot.z * f.sine,
                            f.z + slot.x * f.sine + slot.z * f.cosine, 0};
        if (!std::isfinite(s.targets[i].x) || !std::isfinite(s.targets[i].z)) return Result::Invalid;
        if (!full) {
            while (oldSlot < state.count && state.slots[oldSlot].id < slot.id) ++oldSlot;
            if (oldSlot < state.count && state.slots[oldSlot].id == slot.id && !(state.slots[oldSlot] == slot)) full = true;
        }
    }
    if (n) std::sort(s.order, s.order + n, [&](auto a, auto b) {
        if constexpr (measure) ++c.sortComparisons;
        return Less(r.members[a].id, r.members[b].id);
    });
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto& m = r.members[s.order[i]];
        if (i && m.id == r.members[s.order[i - 1]].id) return Result::Invalid;
        s.bindings[i] = {m.id, none, -1.0f};
        if (m.pinnedSlot) {
            const auto slot = FindSlot<measure>(r.slots, n, m.pinnedSlot, c);
            if (slot == none || r.slots[slot].role != m.role || s.owners[slot] != none) return Result::Constraints;
            s.bindings[i].slot = slot;
            s.owners[slot] = i;
        }
    }
    if (!full) {
        for (std::uint32_t i = 0; i < n; ++i) {
            const auto& m = r.members[s.order[i]];
            const Binding* old = FindMember<measure>(state, m.id, c);
            if (s.bindings[i].slot == none && old) {
                const auto slot = FindSlot<measure>(r.slots, n, state.slots[old->slot].id, c);
                if (slot != none && s.owners[slot] == none && r.slots[slot].role == m.role) {
                    s.bindings[i].slot = slot;
                    s.bindings[i].replanCost = old->replanCost;
                    s.owners[slot] = i;
                }
            }
            if (!m.pinnedSlot && s.bindings[i].slot != none) {
                const auto& target = s.targets[s.bindings[i].slot];
                if (Cost(m, target) > s.bindings[i].replanCost) full = true;
            }
        }
        if (full) {
            for (std::uint32_t i = 0; i < n; ++i) s.owners[i] = none;
            for (std::uint32_t i = 0; i < n; ++i) {
                if (!r.members[s.order[i]].pinnedSlot) s.bindings[i].slot = none;
                else s.owners[s.bindings[i].slot] = i;
            }
        }
    }
    if constexpr (measure) c.fullSolves = full ? 1 : 0;
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto& m = r.members[s.order[i]];
        auto& binding = s.bindings[i];
        if (binding.slot == none) {
            if constexpr (measure) { if (!full) ++c.repairs; }
            float best = (std::numeric_limits<float>::max)();
            for (std::uint32_t j = 0; j < n; ++j) {
                if (s.owners[j] != none || r.slots[j].role != m.role) continue;
                if constexpr (measure) ++c.candidatePairs;
                const float cost = Cost(m, s.targets[j]);
                if (!std::isfinite(cost)) return Result::Invalid;
                if (binding.slot == none || cost < best) { binding.slot = j; best = cost; }
            }
            if (binding.slot == none) return Result::Constraints;
            s.owners[binding.slot] = i;
        }
        const float cost = Cost(m, s.targets[binding.slot]);
        if (!std::isfinite(cost)) return Result::Invalid;
        s.projections[i].incumbentCost = cost;
        if (full) binding.replanCost = -1.0f;
        if constexpr (measure) ++c.incumbentFloatCosts;
    }
    if (!QualityCandidate<measure>(r, s, c)) return Result::Invalid;
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto& m = r.members[s.order[i]];
        auto& binding = s.bindings[i];
        auto& target = s.targets[binding.slot];
        target.member = m.id;
        target.cost = s.owners[binding.slot] == i ? s.projections[i].incumbentCost : s.projections[i].candidateCost;
        if (binding.replanCost < 0) {
            const float limit = std::sqrt(target.cost) + kReplanTravelIncrease;
            const float squared = limit * limit;
            binding.replanCost = std::isfinite(squared) ? squared : (std::numeric_limits<float>::max)();
        }
        if constexpr (measure) {
            const Binding* old = FindMember<false>(state, m.id, c);
            if (!old || state.slots[old->slot].id != r.slots[binding.slot].id) ++c.changedAssignments;
            ++c.publicationVisits;
        }
    }
    // Topology is copied only when changed; mappings/targets are staged for atomic owner publication.
    bool topologyChanged = !state.valid || state.count != n;
    if (!topologyChanged) for (std::uint32_t i = 0; i < n; ++i)
        if (!(state.slots[i] == r.slots[i])) { topologyChanged = true; break; }
    if (topologyChanged) for (std::uint32_t i = 0; i < n; ++i) s.slots[i] = r.slots[i];
    s.key = r.key; s.frame = f; s.count = n; s.source = &state; s.revision = state.revision;
    s.full = full;
    // The slot bank is swapped only for a topology change, independently of solver choice.
    s.topologyChanged = topologyChanged;
    s.policy = kPolicyVersion;
    s.ready = true;
    if constexpr (measure) *counts = c;
    return Result::Ready;
}

Result Prepare(const State& state, const Request& r, Scratch& s, Counts* counts) noexcept {
    return counts ? PrepareImpl<true>(state, r, s, counts) : PrepareImpl<false>(state, r, s, nullptr);
}

bool Commit(State& state, Scratch& s) noexcept {
    if (!s.ready || s.source != &state || s.revision != state.revision || s.policy != kPolicyVersion ||
        (state.valid && state.policy != kPolicyVersion)) return false;
    std::swap(state.bindings, s.bindings);
    std::swap(state.targets, s.targets);
    if (s.topologyChanged) std::swap(state.slots, s.slots);
    state.key = s.key; state.count = s.count;
    if (s.full) { state.cosine = s.frame.cosine; state.sine = s.frame.sine; }
    state.policy = s.policy;
    state.valid = true; ++state.revision; s.ready = false;
    return true;
}
void Reset(State& state, Scratch& scratch) noexcept {
    scratch.ready = false; scratch.source = nullptr;
    state.policy = 0; scratch.policy = 0;
    state.valid = false; state.count = 0; state.key = {}; state.cosine = 1; state.sine = 0; ++state.revision;
}
std::uint64_t Digest(const State& state) noexcept {
    std::uint64_t hash = 14695981039346656037ull;
    auto word = [&](std::uint64_t value) {
        for (unsigned i = 0; i < 8; ++i) { hash = (hash ^ (value & 255)) * 1099511628211ull; value >>= 8; }
    };
    auto id = [&](Id value) { word(value.serial); word(value.incarnation); };
    auto fp = [&](float value) { std::uint32_t bits; std::memcpy(&bits, &value, 4); word(bits); };
    word(kPolicyVersion);
    word(state.capacity); word(state.count); word(state.revision); word(state.valid);
    word(state.policy);
    id(state.key.formation); id(state.key.command); word(state.key.layout); fp(state.cosine); fp(state.sine);
    for (std::uint32_t i = 0; i < state.count; ++i) {
        const auto& b = state.bindings[i]; id(b.member); word(b.slot);
        fp(b.replanCost);
        const auto& s = state.slots[i]; word(s.id); fp(s.x); fp(s.z); word(static_cast<unsigned>(s.role));
        const auto& t = state.targets[i]; id(t.member); fp(t.x); fp(t.z); fp(t.cost);
    }
    return hash;
}
std::uint64_t Digest(const State& state, const Scratch& s) noexcept {
    std::uint64_t hash = Digest(state);
    auto word = [&](std::uint64_t value) {
        for (unsigned i = 0; i < 8; ++i) { hash = (hash ^ (value & 255)) * 1099511628211ull; value >>= 8; }
    };
    word(s.capacity); word(s.ready);
    if (!s.ready) return hash;
    word(s.policy);
    word(s.source == &state); word(s.revision); word(s.full); word(s.topologyChanged);
    for (float value : {s.frame.x, s.frame.z, s.frame.cosine, s.frame.sine}) {
        std::uint32_t bits; std::memcpy(&bits, &value, 4); word(bits);
    }
    State proposed = state;
    proposed.bindings = s.bindings; proposed.targets = s.targets;
    if (s.topologyChanged) proposed.slots = s.slots;
    proposed.policy = s.policy;
    proposed.key = s.key; proposed.count = s.count; proposed.valid = true;
    proposed.revision = s.revision + 1;
    if (s.full) { proposed.cosine = s.frame.cosine; proposed.sine = s.frame.sine; }
    word(Digest(proposed));
    return hash;
}
} // namespace ntw_formation_plan
