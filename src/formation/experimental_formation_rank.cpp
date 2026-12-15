#include "experimental_formation_rank.h"
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <xmmintrin.h>
#include <intrin.h>

namespace ntw_rank {
namespace {
constexpr U N = ntw_solver::kMaxM;
struct Point { float x, z; U pointer, row; };
struct Span { U pointer, bytes; };
struct Result { U man; float cost; };
struct Scratch {
    Point men[N], slots[N];
    Span spans[2 * N + 3], temporary[2 * N + 3];
    U members[N], assigned[N], idsTemporary[N];
    Result result[N];
};
template<class T> T Read(U p) { T v; std::memcpy(&v, reinterpret_cast<const void*>(static_cast<uintptr_t>(p)), sizeof(v)); return v; }
U Address(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
bool Finite(float f) { U b; std::memcpy(&b, &f, 4); return (b & 0x7FFFFFFFu) < 0x7F800000u; }
bool Bounded(float f) { return Finite(f) && f >= -1.0e15f && f <= 1.0e15f; }
bool Less(const Point& a, const Point& b) { return a.x < b.x || (a.x == b.x && a.z < b.z); }
bool Same(const Point& a, const Point& b) { return a.x == b.x && a.z == b.z; }
bool ContextFinite(float value, U index, Observation* observation) {
    U bits; std::memcpy(&bits, &value, sizeof(bits));
    if (observation) {
        observation->words[Context0Bits + index] = bits;
        observation->words[ValidBits] |= index ? HasContext1 : HasContext0;
        _ReadWriteBarrier(); // Publish this successful read before a later original read can fault.
    }
    return (bits & 0x7FFFFFFFu) < 0x7F800000u;
}
// Four stable byte passes keep identity/overlap validation linear, including hostile pointer distributions.
template<class T, class Key> void Radix(T* values, T* temporary, U count, Key key) {
    for (U shift = 0; shift < 32; shift += 8) {
        U offsets[256] = {};
        for (U i = 0; i < count; ++i) ++offsets[(key(values[i]) >> shift) & 255];
        U total = 0;
        for (U& offset : offsets) { const U size = offset; offset = total; total += size; }
        for (U i = 0; i < count; ++i) temporary[offsets[(key(values[i]) >> shift) & 255]++] = values[i];
        std::swap(values, temporary);
    }
}
}
Reason Prepare(Scratch& g, const ntw_solver::Env& env, U delta, U formation, U slots, U entries,
               const float* context, ntw_solver::Entry12* begin, ntw_solver::Entry12* end,
               float threshold, Work& work, bool limited, Observation* observation) {
    const U b = Address(begin), e = Address(end);
    if (!b || e <= b || (e - b) % sizeof(*begin)) return Range;
    const U count = (e - b) / sizeof(*begin);
    if (observation) { observation->words[SuffixCount] = count; observation->words[ValidBits] |= HasSuffix; }
    if (count > N) return Capacity;
    if (!formation || !slots || !entries || !context) return Null;
    const U members = Read<U>(formation + 0x18);
    if (observation) { observation->words[MemberCount] = members; observation->words[ValidBits] |= HasMembers; _ReadWriteBarrier(); }
    const U array = Read<U>(formation + 0x1C);
    const U allCount = Read<U>(entries + 8);
    if (observation) { observation->words[EntryCount] = allCount; observation->words[ValidBits] |= HasEntries; _ReadWriteBarrier(); }
    const U all = Read<U>(entries + 12);
    if (observation && all && allCount <= 0xFFFFFFFFu / 12 && all <= 0xFFFFFFFFu - allCount * 12 &&
        b >= all && e == all + allCount * 12 && (b - all) % 12 == 0) {
        observation->words[PrefixCount] = (b - all) / 12;
        observation->words[ValidBits] |= HasPrefix; // Arithmetic shape only; not admission approval.
        _ReadWriteBarrier();
    }
    const U slotCount = Read<U>(slots + 8);
    if (observation) { observation->words[SlotCount] = slotCount; observation->words[ValidBits] |= HasSlots; _ReadWriteBarrier(); }
    const U slotData = Read<U>(slots + 12);
    if (members > N || allCount > N || slotCount > N) return Capacity;
    if (!array || !all || !slotData) return Null;
    if (members != allCount || members != slotCount || Read<U>(entries + 4) < allCount || Read<U>(slots + 4) < slotCount ||
        all > 0xFFFFFFFFu - allCount * 12 || slotData > 0xFFFFFFFFu - slotCount * 36 ||
        b < all || e != all + allCount * 12 || (b - all) % 12) return Range;
    const U prefix = (b - all) / 12;
    if ((_mm_getcsr() & 0xFFC0u) != 0x1F80u) return Fp;
    uint16_t cw; __asm { fnstcw cw }
    if (cw != 0x027Fu && cw != 0x007Fu) return Fp;  // PC24/PC53 both accepted: fp-pc-admit-1/proof (no PC-sensitive x87 on rank path)
    if (!ContextFinite(context[0], 0, observation) || !ContextFinite(context[1], 1, observation) || !Finite(threshold) ||
        context[0] != 0.0f || context[1] <= 0.0f || threshold <= 0.0f) return Context;
    if (!env.listGlobal || !ntw_solver::ListInitialized(env) || env.listGlobal[1] ||
        ((env.listGlobal[0] == 0) != (env.listGlobal[2] == 0))) return List;
    U spanCount = 0;
    for (U i = 0; i < members; ++i) {
        ++work.validation;
        g.members[i] = Read<U>(array + i * 4);
        const auto entry = Read<ntw_solver::Entry12>(all + i * 12);
        if (!g.members[i] || !entry.man || !entry.slot) return Null;
        if (entry.man > 0xFFFFFFFFu - 0x68 || entry.slot < slotData || entry.slot >= slotData + slotCount * 36 ||
            (entry.slot - slotData) % 36) return Range;
        g.assigned[i] = entry.man;
        g.spans[spanCount++] = {entry.man, 0x68};
        g.spans[spanCount++] = {entry.slot, 36};
        if (i < prefix) continue;
        const U vt = Read<U>(entry.man);
        if (observation && (i == prefix || vt != 0x1333714u + delta)) {
            observation->words[VtableRuntime] = vt;
            observation->words[F4Runtime] = observation->words[A8Runtime] = 0;
            observation->words[ValidBits] = (observation->words[ValidBits] & ~(HasF4 | HasA8)) | HasVtable;
            _ReadWriteBarrier();
        }
        if (vt != 0x1333714u + delta) return Role;
        const U f4 = Read<U>(vt + 0xF4);
        if (observation && (i == prefix || f4 != 0x64FA80u + delta)) {
            observation->words[VtableRuntime] = vt; observation->words[F4Runtime] = f4;
            observation->words[A8Runtime] = 0;
            observation->words[ValidBits] = (observation->words[ValidBits] & ~HasA8) | HasVtable | HasF4;
            _ReadWriteBarrier();
        }
        if (f4 != 0x64FA80u + delta) return Role;
        const U a8 = Read<U>(vt + 0xA8);
        if (observation && (i == prefix || a8 != 0x461180u + delta)) {
            observation->words[VtableRuntime] = vt; observation->words[F4Runtime] = f4; observation->words[A8Runtime] = a8;
            observation->words[ValidBits] |= HasVtable | HasF4 | HasA8;
            _ReadWriteBarrier();
        }
        if (a8 != 0x461180u + delta) return Role;
        const float x = Read<float>(entry.man + 0x48), z = Read<float>(entry.man + 0x50);
        float pose[3]; env.pose(reinterpret_cast<void*>(static_cast<uintptr_t>(entry.slot + 4)), nullptr, pose);
        if (!Bounded(x) || !Bounded(z) || !Bounded(pose[0]) || !Bounded(pose[1]) || !Bounded(pose[2])) return Geometry;
        const U row = i - prefix;
        g.men[row] = {x, z, entry.man, row};
        g.slots[row] = {pose[0], pose[2], entry.slot, row};
    }
    Radix(g.members, g.idsTemporary, members, [](U p) { return p; });
    Radix(g.assigned, g.idsTemporary, members, [](U p) { return p; });
    for (U i = 0; i < members; ++i)
        if (g.members[i] != g.assigned[i] || (i && g.members[i] == g.members[i - 1])) return Identity;
    g.spans[spanCount++] = {all, allCount * 12};
    g.spans[spanCount++] = {Address(context), 8};
    g.spans[spanCount++] = {Address(env.listGlobal), 12};
    Radix(g.spans, g.temporary, spanCount, [](const Span& s) { return s.pointer; });
    for (U i = 1; i < spanCount; ++i) {
        const Span& previous = g.spans[i - 1];
        if (previous.pointer > 0xFFFFFFFFu - previous.bytes || previous.pointer + previous.bytes > g.spans[i].pointer)
            return previous.pointer == g.spans[i].pointer ? Identity : Overlap;
    }
    std::sort(g.men, g.men + count, Less);
    std::sort(g.slots, g.slots + count, Less);
    for (U i = 1; i < count; ++i)
        if (Same(g.men[i - 1], g.men[i]) || Same(g.slots[i - 1], g.slots[i])) return Geometry;
    using CostFunction = float (__stdcall*)(const void*, const void*);
    const auto cost = reinterpret_cast<CostFunction>(static_cast<uintptr_t>(0x5281D0u + delta));
    if (limited) {
        U worst = count;
        // Refresh every incumbent, including inert rows, before considering the one permitted proposal.
        for (U i = 0; i < count; ++i) {
            const U row = g.slots[i].row;
            ++work.pairCosts;
            const float value = cost(reinterpret_cast<const void*>(static_cast<uintptr_t>(begin[row].man)),
                                     reinterpret_cast<const void*>(static_cast<uintptr_t>(g.slots[i].pointer)));
            if (!Finite(value) || value < 0.0f) return Cost;
            g.result[row] = {begin[row].man, value};
            // Geometric slot order breaks equal-cost ties independently of storage order.
            if (value < threshold && (worst == count || value > g.result[worst].cost)) worst = row;
        }
        work.done = worst == count ? 1u : 0u; // Native limit1 reports done only when no eligible worst exists.
        if (worst == count) return Ok;
        U eligible = 0;
        for (U i = 0; i < count; ++i)
            if (g.result[g.men[i].row].cost < threshold) g.men[eligible++] = g.men[i];
        U slotCount = 0, rank = 0;
        for (U i = 0; i < count; ++i) {
            if (g.result[g.slots[i].row].cost >= threshold) continue;
            if (g.slots[i].row == worst) rank = slotCount;
            ++slotCount;
        }
        const U partner = g.men[rank].row;
        if (partner == worst) return Ok; // A self proposal needs no redundant pair-cost calls.
        const U worstMan = g.result[worst].man, partnerMan = g.result[partner].man;
        ++work.pairCosts;
        const float a = cost(reinterpret_cast<const void*>(static_cast<uintptr_t>(partnerMan)),
                             reinterpret_cast<const void*>(static_cast<uintptr_t>(begin[worst].slot)));
        ++work.pairCosts;
        const float b = cost(reinterpret_cast<const void*>(static_cast<uintptr_t>(worstMan)),
                             reinterpret_cast<const void*>(static_cast<uintptr_t>(begin[partner].slot)));
        if (!Finite(a) || !Finite(b) || a < 0.0f || b < 0.0f) return Cost;
        if (static_cast<double>(a) + b < static_cast<double>(g.result[worst].cost) + g.result[partner].cost) {
            g.result[worst] = {partnerMan, a};
            g.result[partner] = {worstMan, b};
        }
        return Ok;
    }
    double chosenSum = 0.0, incumbentSum = 0.0;
    for (U i = 0; i < count; ++i) {
        ++work.pairCosts;
        const float value = cost(reinterpret_cast<const void*>(static_cast<uintptr_t>(g.men[i].pointer)),
                                 reinterpret_cast<const void*>(static_cast<uintptr_t>(g.slots[i].pointer)));
        if (!Finite(value) || value < 0.0f) return Cost;
        const U incumbent = begin[g.slots[i].row].man;
        float incumbentCost = value;
        if (incumbent != g.men[i].pointer) {
            ++work.pairCosts;
            incumbentCost = cost(reinterpret_cast<const void*>(static_cast<uintptr_t>(incumbent)),
                                 reinterpret_cast<const void*>(static_cast<uintptr_t>(g.slots[i].pointer)));
            if (!Finite(incumbentCost) || incumbentCost < 0.0f) return Cost;
        }
        chosenSum += static_cast<double>(value);
        incumbentSum += static_cast<double>(incumbentCost);
        g.result[g.slots[i].row] = {g.men[i].pointer, value};
    }
    // World-axis rank can scramble near-vertical lines; compare exact costs in canonical slot order before publication.
    if (chosenSum > incumbentSum) return Cost;
    return Ok;
}
Reason Run(const ntw_solver::Env& env, U delta, U formation, U slots, U entries,
           const float* context, ntw_solver::Entry12* begin, ntw_solver::Entry12* end,
           float threshold, Work& work, bool limited, Observation* observation) {
    Scratch g;
    Reason reason;
    work.done = 1;
    __try { reason = Prepare(g, env, delta, formation, slots, entries, context, begin, end, threshold, work, limited, observation); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return Fault; }
    if (reason != Ok) return reason;
    const U count = (Address(end) - Address(begin)) / sizeof(*begin);
    // No handler surrounds publication: an access fault must not replay native on a partial permutation.
    for (U i = 0; i < count; ++i) { begin[i].man = g.result[i].man; begin[i].cost = g.result[i].cost; }
    return Ok;
}
}
