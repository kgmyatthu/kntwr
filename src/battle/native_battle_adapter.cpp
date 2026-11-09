#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cmath>
#include <intrin.h>
#include <cstring>
#include <cstdlib>
#include <new>
#include <limits>
#include "native_battle_adapter.h"
#include "native_battle_identity.h"
#include "native_battle_collision.h"
#include "native_battle_movement.h"
#include "native_battle_schedule.h"
#include "../loco/native_loco.h"
#include "../loco/native_sweep.h"
#include "../loco/native_resolve.h"
#include "../loco/native_env.h"
#include "../worker/native_worker_dispatch.h"
#include "../collision/native_contact.h"
#include "../clones/kntwr_clones.h"
#include "../brain2/native_brain_hot_step.h"
#include "../formation/native_formation_layout.h"
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
#include <cassert>
#endif

static_assert(sizeof(void*) == 4, "battle adapter binds the native Win32 ABI");
namespace kntwr_battle {
// Independent PDB-discovered <II7Q> wires; existing probe layouts stay frozen.
struct alignas(8) AdapterCaptureProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    std::uint64_t collision_qpc = 0, brain_qpc = 0, movement_qpc = 0;
    std::uint64_t owner_rehash_rows = 0, receiver_verify_skips = 0, receiver_full = 0;
};
struct alignas(8) MovementEpochProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0, sites[6]{};
};
struct alignas(8) MovementFreshProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0, fresh_skips = 0, dirty_rehash = 0, dirty_rehash_refused = 0;
    std::uint64_t oracle_fresh_but_changed = 0, oracle_word_stale = 0, unbounded_bumps = 0;
};
static_assert(sizeof(MovementFreshProbe) == 64 && alignof(MovementFreshProbe) == 8 &&
    offsetof(MovementFreshProbe, sequence) == 4 && offsetof(MovementFreshProbe, completed) == 8 &&
    offsetof(MovementFreshProbe, fresh_skips) == 16 && offsetof(MovementFreshProbe, dirty_rehash) == 24 &&
    offsetof(MovementFreshProbe, dirty_rehash_refused) == 32 &&
    offsetof(MovementFreshProbe, oracle_fresh_but_changed) == 40 &&
    offsetof(MovementFreshProbe, oracle_word_stale) == 48 && offsetof(MovementFreshProbe, unbounded_bumps) == 56,
    "movement freshness wire must stay exactly <II7Q>");
// Stage-0 diagnostic wires. Payload semantics are documented at their commit.
struct alignas(8) AdapterStageProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0, q[6]{};
};
static_assert(sizeof(AdapterStageProbe) == 64 && alignof(AdapterStageProbe) == 8 &&
    offsetof(AdapterStageProbe, sequence) == 4 && offsetof(AdapterStageProbe, completed) == 8 &&
    offsetof(AdapterStageProbe, q) == 16, "adapter stage wire must stay exactly <II7Q>");
static_assert(sizeof(AdapterCaptureProbe) == 64 && alignof(AdapterCaptureProbe) == 8 &&
    offsetof(AdapterCaptureProbe, sequence) == 4 && offsetof(AdapterCaptureProbe, completed) == 8 &&
    offsetof(AdapterCaptureProbe, collision_qpc) == 16 && offsetof(AdapterCaptureProbe, brain_qpc) == 24 &&
    offsetof(AdapterCaptureProbe, movement_qpc) == 32 && offsetof(AdapterCaptureProbe, owner_rehash_rows) == 40 &&
    offsetof(AdapterCaptureProbe, receiver_verify_skips) == 48 && offsetof(AdapterCaptureProbe, receiver_full) == 56,
    "adapter capture wire must stay exactly <II7Q>");
static_assert(sizeof(MovementEpochProbe) == 64 && alignof(MovementEpochProbe) == 8 &&
    offsetof(MovementEpochProbe, sequence) == 4 && offsetof(MovementEpochProbe, completed) == 8 &&
    offsetof(MovementEpochProbe, sites) == 16, "movement epoch wire must stay exactly <II7Q>");
AdapterCaptureProbe g_adapter_capture_probe;
MovementEpochProbe g_movement_epoch_probe_0, g_movement_epoch_probe_1;
MovementFreshProbe g_movement_fresh_probe;
AdapterStageProbe g_movement_bump_probe, g_movement_callee_probe, g_capture_phase_probe;
AdapterStageProbe g_pose_window_probe, g_pose_field_probe;
struct alignas(8) CaptureDeltaProbe {
    std::uint32_t version = 1;
    std::atomic<std::uint32_t> sequence{0};
    std::uint64_t completed = 0;
    BattleCaptureDeltaCounts counts{};
};
static_assert(sizeof(CaptureDeltaProbe) == 64 && alignof(CaptureDeltaProbe) == 8 &&
    offsetof(CaptureDeltaProbe, sequence) == 4 && offsetof(CaptureDeltaProbe, completed) == 8 &&
    offsetof(CaptureDeltaProbe, counts) == 16 && sizeof(BattleCaptureDeltaCounts) == 48 &&
    offsetof(BattleCaptureDeltaCounts, patch_full_rows) == 8 &&
    offsetof(BattleCaptureDeltaCounts, retain_ranges_skipped) == 16 &&
    offsetof(BattleCaptureDeltaCounts, retain_ranges_full) == 24 &&
    offsetof(BattleCaptureDeltaCounts, assoc_skips) == 32 &&
    offsetof(BattleCaptureDeltaCounts, assoc_full) == 40, "capture delta wire stays <II7Q>");
CaptureDeltaProbe g_capture_delta_probe;
namespace {
using U = std::uint32_t;
using B = std::uint8_t;
template<class T> T& At(U p, U offset = 0) { return *reinterpret_cast<T*>(p + offset); }
U Address(const void* p) { return static_cast<U>(reinterpret_cast<std::uintptr_t>(p)); }
void* Pointer(U p) { return reinterpret_cast<void*>(static_cast<std::uintptr_t>(p)); }
U delta, manager_address;
enum class MovementEpochSite : U {
    Virtual, Sweep, WordGetter, ByteGetter, WrapperDirection, Selector,
    Children, ClassPrepare, Extent, SurfaceHeight, AttachmentRebind, Count
};
struct AdapterInterval {
    std::uint64_t capture_qpc[3]{}, owner_rehash_rows = 0;
    std::uint64_t receiver_verify_skips = 0, receiver_full = 0;
    std::uint64_t brain_admission_fast = 0, brain_admission_fallback = 0;
    std::uint64_t epoch_sites[12]{};
    std::uint64_t bump[6]{}, callees[6]{}, capture_phases[6]{}, pose_window[6]{};
    std::uint64_t fresh[6]{};
    U pose_fields[8]{};
    BattleCaptureDeltaCounts capture_delta{};
    std::uint64_t env_epoch = 0, resolve_epoch = 0;
    bool first_any = false, first_unbounded = false;
};
AdapterInterval adapter_interval{};
struct CapturePhaseTimer {
    LARGE_INTEGER begin{};
    U phase;
    explicit CapturePhaseTimer(BattlePhase value) noexcept :
        phase(value == BattlePhase::Collision ? 0u : value == BattlePhase::Brain ? 1u : 2u) {
        if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    }
    ~CapturePhaseTimer() noexcept {
        if (BattleProbeTimingActive()) {
            LARGE_INTEGER end{}; QueryPerformanceCounter(&end);
            adapter_interval.capture_qpc[phase] += static_cast<std::uint64_t>(end.QuadPart - begin.QuadPart);
        }
    }
};
struct CaptureSubphaseTimer {
    LARGE_INTEGER begin{};
    CaptureSubphaseTimer() noexcept {
        if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    }
    void Mark(U lane) noexcept {
        if (!BattleProbeTimingActive()) return;
        LARGE_INTEGER end{}; QueryPerformanceCounter(&end);
        adapter_interval.capture_phases[lane] += static_cast<std::uint64_t>(end.QuadPart - begin.QuadPart);
        begin = end;
    }
};
bool started, activated;
// Gated gather-range CPU spans plus fresh owner previews; never per-row lane QPC.
alignas(8) std::uint64_t movement_peek_needsfull_qpc = 0;
struct MovementPeekNeedsFullTimer {
    LARGE_INTEGER begin{};
    MovementPeekNeedsFullTimer() noexcept {
        if (BattleProbeTimingActive()) QueryPerformanceCounter(&begin);
    }
    ~MovementPeekNeedsFullTimer() noexcept {
        if (BattleProbeTimingActive()) {
            LARGE_INTEGER end{}; QueryPerformanceCounter(&end);
            movement_peek_needsfull_qpc += static_cast<std::uint64_t>(end.QuadPart - begin.QuadPart);
        }
    }
};
U V(U va) { return va + delta; }
using Method = void (__thiscall*)(void*);
void OpaqueMovementInteraction(MovementEpochSite, bool bounded = false);
bool BoundMovementVirtual(U receiver, U slot, U target);
void CountMovementCallee(U target) {
    if (!BattleProbeTimingActive()) return;
    const U va = target - delta;
    // First six distinct VAs, shared across Virtual/SetPose/ReadHeading.
    for (auto& lane : adapter_interval.callees) {
        if (!lane) { lane = (std::uint64_t(va) << 32) | 1u; return; }
        if (U(lane >> 32) == va) {
            if (U(lane) != UINT32_MAX) ++lane;
            return;
        }
    }
}
void Call(U target, U receiver) {
    reinterpret_cast<Method>(target)(Pointer(receiver));
    EstablishBattleFp();
}
void Virtual(U receiver, U slot) {
    const U target = At<U>(At<U>(receiver), slot);
    OpaqueMovementInteraction(MovementEpochSite::Virtual, BoundMovementVirtual(receiver, slot, target));
    if (slot == 0x10 && BattleProbeTimingActive()) CountMovementCallee(target);
    Call(target, receiver);
}
U Model(U manager) { const U root = At<U>(manager); return root ? At<U>(root, 8) : 0; }
constexpr U kLayoutFrame = 1u, kLayoutUnit = 2u, kLayoutArtillery = 4u;
U CaptureLayout(U table, U brain_hot_entry) {
    const U brain = At<U>(table, 0x0C), move = At<U>(table, 0x10);
    // Only source-authenticated full-core families give these offsets their
    // UnitAgent meaning. Worklist membership is not a dynamic type test.
    const bool unit = brain == V(0x66CE00) || brain == V(0x6F50F0) ||
        brain == brain_hot_entry || brain == V(0x602EB0) ||
        brain == V(0x5FCEB0) || brain == V(0x6F4660);
    const bool selector = move == V(0x62A290) || move == V(0x5B2CA0);
    return (unit ? kLayoutFrame | kLayoutUnit | kLayoutArtillery : 0u) |
        (selector ? kLayoutFrame | kLayoutArtillery : 0u) | (move == V(0x7F0260) ? kLayoutFrame : 0u);
}
U CaptureLayout(U p) { return CaptureLayout(At<U>(p), kntwr_brain_hot_step::Entry()); }

constexpr U kCaptureWrapper = 1u << 3, kCaptureHole = 1u << 4;
constexpr U kCaptureLayoutMask = kLayoutFrame | kLayoutUnit | kLayoutArtillery;
// Arena work plane, rewritten for [0,count) and consumed only in the same capture.
struct alignas(4) CaptureWord {
    U serial, attachment, platform, foreign, unit, artillery, formation, meta;
};
static_assert(sizeof(CaptureWord) == 32 && alignof(CaptureWord) == 4,
    "capture words occupy exactly 32 arena bytes per manager-list position");
constexpr U kMovementActive = 1u << 5, kMovementOrdered = 1u << 6, kMovementFull = 1u << 7;
struct alignas(4) MovementWord {
    CaptureWord capture;
    U record, target, extent_target, row;
};
static_assert(sizeof(MovementWord) == 48, "movement gather is 48 arena bytes per list position");
static_assert(sizeof(CaptureWord) + 2 * sizeof(U) <= sizeof(MovementWord),
    "wrapper capture pairs reuse the movement-word tail without growing the arena");
// Authentication gates accept/refuse only; these words never enter a SIM digest.
struct MovementInputAuth {
    U words[4];
    bool operator==(const MovementInputAuth& other) const noexcept {
        return words[0] == other.words[0] && words[1] == other.words[1] &&
            words[2] == other.words[2] && words[3] == other.words[3];
    }
};
static_assert(sizeof(MovementInputAuth) == 16, "movement auth retains its 16-byte wire field");
U RotateAuth(U value, U bits) noexcept { return (value << bits) | (value >> (32 - bits)); }
struct MovementInputHasher {
    U lanes[4]{0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u};
    U cursor = 0;
    void Word(U value) noexcept {
        U& h = lanes[cursor++ & 3u];
        h = (h ^ value) * 0x9E3779B1u;
        h ^= h >> 15;
    }
    void Bytes(const void* source, U bytes) noexcept {
        Word(bytes); // Segment length is part of the authenticated domain.
        const auto* input = static_cast<const B*>(source);
        while (bytes >= sizeof(U)) {
            U value; std::memcpy(&value, input, sizeof(value));
            Word(value); input += sizeof(value); bytes -= sizeof(value);
        }
        if (bytes) {
            U value = 0; std::memcpy(&value, input, bytes); Word(value);
        }
    }
    MovementInputAuth Finish() const noexcept {
        MovementInputAuth result{{lanes[0], lanes[1], lanes[2], lanes[3]}};
        auto* h = result.words;
        // Triangular lane mixing is invertible; each final avalanche uses only
        // scalar 32-bit arithmetic (the SSE2 baseline needs no SSE4.1 multiply).
        h[0] += RotateAuth(h[1], 7); h[1] ^= RotateAuth(h[2], 11);
        h[2] += RotateAuth(h[3], 17); h[3] ^= RotateAuth(h[0], 19);
        for (U i = 0; i < 4; ++i) {
            h[i] ^= h[i] >> 16; h[i] *= 0x85EBCA77u; h[i] ^= h[i] >> 15;
        }
        return result;
    }
};
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
struct LegacyMovementInputHasher {
    std::uint64_t first = 0xCBF29CE484222325ull, second = 0x9E3779B97F4A7C15ull;
    void Word(std::uint64_t value) noexcept {
        first = (first ^ value) * 0x100000001B3ull;
        second = (second ^ value) * 0x9E3779B185EBCA87ull;
    }
    void Bytes(const void* source, U bytes) noexcept {
        Word(bytes);
        const auto* input = static_cast<const B*>(source);
        while (bytes >= sizeof(std::uint64_t)) {
            std::uint64_t value; std::memcpy(&value, input, sizeof(value));
            Word(value); input += sizeof(value); bytes -= sizeof(value);
        }
        if (bytes) {
            std::uint64_t value = 0; std::memcpy(&value, input, bytes); Word(value);
        }
    }
    bool operator==(const LegacyMovementInputHasher& other) const noexcept {
        return first == other.first && second == other.second;
    }
};
BattleMovementAuthQualificationCounts auth_qualification_counts{};
#endif
enum class MovementPublicationState : U { Ready, Refused };
// Sparse native store planes. No borrowed lane scratch survives its joined range.
struct MovementPublication {
    MovementPublicationState state;
    U native, mode, flags_before, flags_after, feedback_count;
    float extent, feedback_previous_x, feedback_previous_z, feedback_x, feedback_z, c0, c4;
    float x, y, z, resolved_x, resolved_y, resolved_z;
    float velocity_x, velocity_y, velocity_z, wrapper_previous, wrapper_turn, wrapper_forward, wrapper_speed;
    std::uint16_t heading, resolver_flags;
    B enabled, inside, selector_latch, a3, b4, b5, b6, resolver_class, resolver_contact, resolver_199, resolver_1a8;
    B active;
    MovementInputAuth authentication;
    #if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    LegacyMovementInputHasher legacy_authentication;
    #endif
};
#if !defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
static_assert(sizeof(MovementPublication) <= 144, "publication plane stays sparse");
#endif
struct MovementLane {
    kntwr_sweep::WorkerContext sweep;
    kntwr_resolve::WorkerContext resolve;
    kntwr_env::WorkerContext environment;
    volatile LONG busy = 0;
};

// Address maps are adapter-only lookup indexes. Values are assigned by first
// structural SOURCE occurrence, never by pointer value or hash table position.
struct Layout {
    std::byte* base; std::size_t bytes = 0; bool valid = true;
    void* Take(std::size_t count, std::size_t width, std::size_t alignment) {
        const std::uint64_t start = (std::uint64_t(bytes) + alignment - 1) & ~(std::uint64_t(alignment) - 1);
        const std::uint64_t end = start + std::uint64_t(count) * width;
        if (end > (std::numeric_limits<std::size_t>::max)()) { valid = false; return nullptr; }
        bytes = static_cast<std::size_t>(end); return base ? base + start : nullptr;
    }
};
U MapSlots(U capacity) {
    if (!capacity) return 0;
    U n = 2; while (n < std::uint64_t(capacity) * 2) { if (n > 0x40000000u) return 0; n *= 2; } return n;
}
struct SourceMap {
    U *keys = nullptr, *slots = nullptr, *generation = nullptr, *addresses = nullptr;
    B *seen = nullptr, *used = nullptr;
    U size = 0, capacity = 0, count = 0, next_free = 0;
    void Bind(Layout& layout, U requested) {
        count = next_free = live_count = seen_count = 0;
        capacity = requested; size = MapSlots(requested);
        if (requested && !size) { layout.valid = false; return; }
        keys = static_cast<U*>(layout.Take(size, 4, 4)); slots = static_cast<U*>(layout.Take(size, 4, 4));
        generation = static_cast<U*>(layout.Take(capacity, 4, 4));
        addresses = static_cast<U*>(layout.Take(capacity, 4, 4));
        seen = static_cast<B*>(layout.Take(capacity, 1, 1)); used = static_cast<B*>(layout.Take(capacity, 1, 1));
    }
    U Find(U address, bool create) {
        if (address <= 1 || !size) return kNoBattleIndex;
        const U mask = size - 1; U i = ((address >> 3) * 2654435761u) & mask;
        for (U probe = 0; probe < size; ++probe, i = (i + 1) & mask) {
            if (keys[i] == address) { if (create) MarkSeen(slots[i]); return slots[i]; }
            if (!keys[i]) break;
        }
        if (!create || keys[i]) return kNoBattleIndex;
        while (next_free < capacity && used[next_free]) ++next_free;
        if (next_free == capacity || generation[next_free] == 0xFFFFFFFFu) return kNoBattleIndex;
        const U row = next_free++; ++generation[row]; used[row] = 1; ++live_count; MarkSeen(row);
        keys[i] = address; slots[i] = row; addresses[row] = address;
        count = (std::max)(count, row + 1); return row;
    }
    void Begin() {
        seen_count = 0;
        // Ordinals at or above the high-water count have never been assigned.
        if (count) std::memset(seen, 0, count);
    }
    void Retain(U address) { const U row = Find(address, false); if (row != kNoBattleIndex) MarkSeen(row); }
    bool Matches(U address, BattleStructuralId id) const {
        return id.source_ordinal < capacity && used[id.source_ordinal] &&
            generation[id.source_ordinal] == id.incarnation && addresses[id.source_ordinal] == address;
    }
    void Keep(BattleStructuralId id) {
        if (id.source_ordinal < capacity && used[id.source_ordinal] && generation[id.source_ordinal] == id.incarnation)
            MarkSeen(id.source_ordinal);
    }
    void Retire() {
        if (seen_count == live_count) { next_free = 0; return; }
        const U mask = size - 1;
        for (U i = 0; i < size; ++i) while (keys[i] && !seen[slots[i]]) {
            used[slots[i]] = 0; addresses[slots[i]] = 0; --live_count;
            U hole = i, next = (i + 1) & mask;
            while (keys[next]) {
                const U home = ((keys[next] >> 3) * 2654435761u) & mask;
                if (((next - home) & mask) >= ((next - hole) & mask)) {
                    keys[hole] = keys[next]; slots[hole] = slots[next]; hole = next;
                }
                next = (next + 1) & mask;
            }
            keys[hole] = 0;
        }
        next_free = 0;
    }
private:
    U live_count = 0, seen_count = 0;
    void MarkSeen(U row) {
        // Find supplies a live key; insertion sets used first; Keep validates it.
        if (!seen[row]) { seen[row] = 1; ++seen_count; }
    }
};
struct AdmissionWord { U record, serial, row, incarnation; };
struct PrefixWord {
    U x, y, z, extent, radius, state;
    std::uint16_t heading;
    B active, inserted;
};
static_assert(sizeof(PrefixWord) == 28, "prefix patches retain only the exact prefix store domain");
struct AdmissionRange {
    std::uint64_t hash = 0;
    U count = 0, retained = 0;
    bool skip = false;
};
void LogicalBounds(U count, U lane, U& begin, U& end) {
    const U quotient = count / 32, remainder = count % 32;
    begin = lane * quotient + (std::min)(lane, remainder);
    end = begin + quotient + (lane < remainder ? 1u : 0u);
}
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
bool capture_force_full = false;
#endif
bool CaptureForceFull() {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    return capture_force_full;
#else
    return false;
#endif
}
struct Ports {
    kntwr_sweep::WorkerContext sweep;
    kntwr_resolve::WorkerContext resolve;
    kntwr_env::WorkerContext environment;
    MovementLane lanes[kBattleScheduleMaxPartitions];
    U lane_count = 0;
    SourceMap references, units, formations;
    BattleIndex* parent = nullptr;
    CaptureWord* words = nullptr;
    U* wrapper_words = nullptr; // pairs in the unused tail of capture scratch
    MovementWord* movement_words = nullptr;
    MovementPublication* movement_publications = nullptr;
    ntw_pool* pool = nullptr;
    U partitions = 1;
    B* extended = nullptr;
    B* movement_dirty = nullptr; // bit 0 movement gather, bit 1 association capture; owner-only
    U* patch_rows = nullptr;
    PrefixWord* patch_prefix = nullptr;
    U patch_counts[32]{};
    BattleCaptureDeltaCounts prefix_counts[32]{};
    AdmissionWord *admission = nullptr, *retained_admission = nullptr;
    AdmissionRange admission_ranges[32]{}, retained_ranges[32]{};
    U admission_count = 0;
    std::uint64_t admission_lifetime = 0, admission_storage = 0;
    bool admission_valid = false;
    std::uint64_t* association_epoch = nullptr;
    U* association_incarnation = nullptr;
    std::uint64_t association_lifetime = 0, association_storage = 0;
    const BattleState* movement_battle = nullptr;
    // Final FinishMovement mirror stamps authenticate the following collision window.
    U *mirrored_tick = nullptr, *mirrored_record = nullptr, *mirrored_incarnation = nullptr;
    U entity_capacity = 0, occurrence_capacity = 0;
    U movement_manager = 0, movement_cursor = 0, movement_end = 0;
    bool movement_open = false;
    std::uint64_t movement_mutation_epoch = 0;
    std::uint64_t movement_owner_epoch = 0;
    U movement_gather_begin = 0, movement_gather_end = 0;
    std::uint64_t movement_gather_epoch = 0;
    BattleMovementCommitCounts movement_counts{};
};
Ports* ports;
bool AdapterStateFits(const BattleState& state) {
    if (!ports) return false;
    const auto& capacity = state.Capacity();
    return ports->entity_capacity == capacity.persistent_entities &&
        ports->occurrence_capacity == capacity.current_occurrences &&
        ports->references.capacity == capacity.structural_references &&
        ports->units.capacity == capacity.units && ports->formations.capacity == capacity.formations &&
        state.TableCounts().entities <= ports->entity_capacity &&
        (!ports->entity_capacity || (ports->parent && ports->patch_rows && ports->patch_prefix &&
            ports->association_incarnation && ports->movement_dirty));
}
void CompareAdmissionRange(const BattleState& state, U lane, U begin, U end) {
    auto& range = ports->admission_ranges[lane];
    range = {}; range.hash = 14695981039346656037ull; range.count = end - begin;
    bool equal = ports->admission_valid && ports->admission_lifetime == state.LifetimeEpoch() &&
        ports->admission_storage == state.StorageEpoch() && !CaptureForceFull();
    const auto add = [&range](U value) {
        for (U byte = 0; byte < 4; ++byte) {
            range.hash = (range.hash ^ (value & 255u)) * 1099511628211ull; value >>= 8;
        }
    };
    for (U i = begin; i < end; ++i) {
        auto& current = ports->admission[i]; const auto& previous = ports->retained_admission[i];
        add(current.record); add(current.serial);
        if (current.record) ++range.retained;
        // FNV is only a cheap reject. Exact identity words and the live admission
        // generation close hash collisions and intervening receiver admissions.
        const bool same = i < ports->admission_count && current.record == previous.record &&
            current.serial == previous.serial && (!current.record ||
                (previous.row < state.TableCounts().entities && state.IdentityPresent()[previous.row] &&
                 state.Hot().ids[previous.row].full_serial == current.serial &&
                 state.Hot().ids[previous.row].incarnation == previous.incarnation &&
                 state.Bindings()[previous.row].record == Pointer(current.record)));
        equal = equal && same;
        current.row = same ? previous.row : kNoBattleIndex;
        current.incarnation = same ? previous.incarnation : 0;
    }
    const auto& previous = ports->retained_ranges[lane];
    range.skip = equal && range.hash == previous.hash && range.count == previous.count &&
        range.retained == previous.retained;
}
bool RetainAdmission(BattleState& state, U count) {
    for (U lane = 0; lane < 32; ++lane) {
        U begin, end; LogicalBounds(count, lane, begin, end);
        const bool skip = ports->admission_ranges[lane].skip;
        if (skip) ++adapter_interval.capture_delta.retain_ranges_skipped;
        else ++adapter_interval.capture_delta.retain_ranges_full;
        for (U i = begin; i < end; ++i) {
            const auto& word = ports->admission[i]; if (!word.record) continue;
            if (skip) state.IdentitySeen()[word.row] = 2;
            else if (!BattleIdentityRetain(state, word.serial, Pointer(word.record))) return false;
        }
    }
    return true;
}
bool ObserveAdmission(BattleState& state, U count, bool capture_occurrences, U& occurrences) {
    occurrences = 0;
    for (U lane = 0; lane < 32; ++lane) {
        U begin, end; LogicalBounds(count, lane, begin, end);
        for (U i = begin; i < end; ++i) {
            auto& word = ports->admission[i]; if (!word.record) continue;
            BattleIndex row = word.row;
            if (ports->admission_ranges[lane].skip) {
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
                // Full lookup oracle: retention reserves these exact live rows
                // before registry admission, so they cannot be rebound/recycled.
                if (BattleIdentityFindCurrent(state, word.serial) != row ||
                    state.Bindings()[row].record != Pointer(word.record) ||
                    state.Hot().ids[row].incarnation != word.incarnation) std::abort();
#endif
                if (!state.ObserveRetainedIdentity(row, capture_occurrences ? i : kNoBattleIndex)) return false;
            } else if (!BattleIdentityObserve(state, word.serial, Pointer(word.record),
                capture_occurrences ? i : kNoBattleIndex, kNoBattleIndex, &row)) return false;
            word.row = row; word.incarnation = state.Hot().ids[row].incarnation;
            if (!capture_occurrences) {
                state.OccurrenceToSlot()[occurrences] = row;
                if (state.Hot().ordinals[row] == InvalidBattleStructuralId())
                    state.Hot().ordinals[row] = {i, word.incarnation};
            }
            ++occurrences; ports->extended[row] = 1;
        }
    }
    return true;
}
void SaveAdmission(const BattleState& state, U count) {
    // Admission-only closure: ordered (record,serial,hole) inputs plus current
    // row/incarnation binding. Registry retention/observation, wrapper discovery,
    // ordinals, occurrences, structural maps and all consumers still run. Unlike
    // C2c this never treats consumer equality as evidence of identity lifetime.
    // Any changed range uses both original Retain and Observe in canonical order.
    std::swap(ports->retained_admission, ports->admission); // publish the joined plane without copying rows
    for (U lane = 0; lane < 32; ++lane) ports->retained_ranges[lane] = ports->admission_ranges[lane];
    ports->admission_count = count; ports->admission_lifetime = state.LifetimeEpoch();
    ports->admission_storage = state.StorageEpoch(); ports->admission_valid = true;
}
struct CaptureGather {
    const BattleState& state;
    CaptureWord* words;
    U list, fields, brain_hot_entry;
    U* wrapper_words = nullptr;
    U count = 0;
    bool admission = false;
};
U __cdecl GatherWords(void* context, U, U, U begin, U end) {
    const auto& gather = *static_cast<const CaptureGather*>(context);
    for (U i = begin; i < end; ++i) {
        auto& word = gather.words[i]; word = {};
        const U native = At<U>(gather.list, i * 4);
        if (gather.admission) ports->admission[i] = {native, 0, kNoBattleIndex, 0};
        if (!native) { word.meta = kCaptureHole; continue; }
        word.serial = At<U>(native, 0x2C);
        if (gather.admission) ports->admission[i].serial = word.serial;
        const U table = At<U>(native);
        word.meta = table == V(0x132BA04) ? kCaptureWrapper : 0;
        if ((word.meta & kCaptureWrapper) && gather.wrapper_words) {
            gather.wrapper_words[i * 2] = At<U>(native, 0x66C);
            gather.wrapper_words[i * 2 + 1] = At<U>(native, 0x670);
        }
        if (!(gather.fields & (kBattleFieldAssociation | kBattleFieldRoles))) continue;
        const BattleIndex row = BattleIdentityFindCurrent(gather.state, word.serial);
        const U owned = row != kNoBattleIndex && gather.state.Bindings()[row].record == Pointer(native) ?
            gather.state.OwnedFields(row) : 0;
        const U fields = gather.fields & ~owned;
        const U layout = fields & (kBattleFieldAssociation | kBattleFieldRoles) ?
            CaptureLayout(table, gather.brain_hot_entry) : 0;
        word.meta |= layout;
        if (fields & kBattleFieldRoles) {
            const U description = layout & kLayoutUnit ? At<U>(native, 0x444) : 0;
            const U role = description ? static_cast<std::uint16_t>(At<U>(description)) : 0;
            word.meta |= role << 16;
        }
        // The owner is blocked at this dispatch. The ownership fence must precede
        // every association load, especially the possibly dangling unit dereference.
        if (!(fields & kBattleFieldAssociation)) continue;
        word.attachment = At<U>(native, 0x18); word.platform = At<U>(native, 0x10);
        word.foreign = layout & kLayoutFrame ? At<U>(native, 0x170) : 0;
        word.unit = layout & kLayoutUnit ? At<U>(native, 0x1F0) : 0;
        word.artillery = layout & kLayoutArtillery ? At<U>(native, 0x628) : 0;
        word.formation = word.unit ? At<U>(word.unit, 0xADC) : 0;
    }
    return 0;
}
U __cdecl GatherAdmissionWords(void* context, U phase, U range, U begin, U end) {
    const auto& gather = *static_cast<const CaptureGather*>(context);
    for (U lane = begin; lane < end; ++lane) {
        U first, last; LogicalBounds(gather.count, lane, first, last);
        GatherWords(context, phase, range, first, last);
        CompareAdmissionRange(gather.state, lane, first, last);
    }
    return 0;
}
void RecordMovementBump(bool bounded) {
    if (!ports->movement_open) return;
    const U position = (ports->movement_cursor - At<U>(ports->movement_manager, 0x264)) / 4;
    if (!adapter_interval.first_any) {
        adapter_interval.first_any = true; adapter_interval.bump[1] = position;
    }
    if (!bounded && !adapter_interval.first_unbounded) {
        adapter_interval.first_unbounded = true; adapter_interval.bump[0] = position;
    }
}
void ObserveMovementEpochs() {
    // Environment folds its locked epoch at the actual EnvOwned boundary. Resolve
    // is owner-local; fold it once at the movement loop boundary, never per row consumer.
    const auto resolve = kntwr_resolve::OwnedMutationEpoch(ports->resolve);
    const auto change = resolve - adapter_interval.resolve_epoch;
    adapter_interval.resolve_epoch = resolve;
    ports->movement_mutation_epoch += change;
    ports->movement_owner_epoch = ports->movement_mutation_epoch;
    if (change && ports->movement_open) {
        adapter_interval.bump[3] += change; adapter_interval.epoch_sites[11] += change;
        adapter_interval.fresh[5] += change;
        RecordMovementBump(false);
    }
}
bool MarkMovementRow(const BattleState& battle, U record) {
    if (!ports->movement_open || !record) return false;
    const auto row = BattleIdentityFindCurrent(battle, At<U>(record, 0x2C));
    if (row == kNoBattleIndex || row >= ports->entity_capacity ||
        battle.Bindings()[row].record != Pointer(record)) return false;
    ports->movement_dirty[row] |= 2; // association dirtiness survives movement gather resets
    if (battle.LatestOccurrence()[row] != kNoBattleIndex) return false;
    ports->movement_dirty[row] |= 1;
    return true;
}
bool BoundMovementChildren(const BattleState& battle, U child) {
    // These two authenticated callees write only the child/its empty intrusive
    // links. An unknown getter is opaque too, even when SetPose is the known one.
    const U table = At<U>(child);
    const bool bounded = At<U>(child, 0x10) == 0 && At<U>(child, 0x18) == 0 &&
        At<U>(table, 4) == V(0x80BAC0) && At<U>(table, 0xD8) == V(0x5E4C60);
    if (!bounded) ++adapter_interval.bump[4];
    else if (MarkMovementRow(battle, child)) ++adapter_interval.bump[5];
    return bounded;
}
bool BoundMovementVirtual(U receiver, U slot, U target) {
    if (!ports || !ports->movement_open || !ports->movement_battle ||
        slot != 0x10 || target != V(0x6A1920)) return false;
    // 6A1920 writes member+3C through precisely these two crew lists. Mark
    // before entry (I1); identity-equal uncommitted rows are the only consumers.
    for (const U offset : {0x690u, 0x6A4u}) {
        const U count = At<U>(receiver, offset), list = At<U>(receiver, offset + 4);
        for (U i = 0; i < count; ++i)
            MarkMovementRow(*ports->movement_battle, At<U>(list, i * 4));
    }
    return true;
}
void OpaqueMovementInteraction(MovementEpochSite site, bool bounded) {
    if (!ports) return;
    if (!bounded) {
        ++ports->movement_mutation_epoch;
        ports->movement_owner_epoch = ports->movement_mutation_epoch;
        if (ports->movement_open) ++adapter_interval.fresh[5];
    }
    if (BattleProbeTimingActive()) {
        ++adapter_interval.epoch_sites[static_cast<U>(site)];
        RecordMovementBump(bounded);
    }
    // Ready-store replay does not reset FP per action. Real opaque entry must
    // still receive the frozen controls/status, regardless of prior relink math.
    EstablishBattleFp();
}
void BeforeSweepOpaque(void*) { OpaqueMovementInteraction(MovementEpochSite::Sweep); }
kntwr_contact::Stage contact_stage{};
U contacts;
bool contact_open, contact_prepared;
BattleStructuralId Structural(U native) {
    if (!native) return InvalidBattleStructuralId();
    const U ordinal = ports->references.Find(native, true);
    if (ordinal == kNoBattleIndex) return InvalidBattleStructuralId();
    return {ordinal, ports->references.generation[ordinal]};
}
bool ValidBinding(const BattleState& state, U row, U& native) {
    if (row >= state.TableCounts().entities) return false;
    native = Address(state.Bindings()[row].record);
    return !native || (state.IdentityPresent()[row] && At<U>(native, 0x2C) == state.Hot().ids[row].full_serial);
}
bool MirrorEligible(const BattleState& state, U row, U native) {
    const U tick = static_cast<U>(state.NativeModelTick());
    return tick && ports->mirrored_tick[row] == tick - 1 &&
        ports->mirrored_record[row] == native &&
        ports->mirrored_incarnation[row] == state.Hot().ids[row].incarnation;
}
PrefixWord ReadPrefix(U native, U fields) {
    PrefixWord word{};
    if (fields & kBattleFieldLifecycle) {
        word.active = At<B>(native, 0x30); word.inserted = At<U>(native, 0xAC) != 0;
        word.state = At<U>(native, 0x34);
    }
    if (fields & kBattleFieldPose) {
        word.x = At<U>(native, 0x48); word.y = At<U>(native, 0x4C); word.z = At<U>(native, 0x50);
        word.extent = At<U>(native, 0x54); word.radius = At<U>(native, 0x58);
        word.heading = At<std::uint16_t>(native, 0x64);
    }
    return word;
}
bool PrefixEqual(const BattleState& state, U row, const PrefixWord& word, U fields) {
    const auto& hot = state.Hot();
    // Complete CaptureRowPrefix store domain, with bitwise FP operands.
    if ((fields & kBattleFieldLifecycle) &&
        (hot.active[row] != word.active || hot.inserted[row] != word.inserted ||
         hot.states[row] != word.state)) return false;
    return !(fields & kBattleFieldPose) ||
        (std::memcmp(&hot.x[row], &word.x, 4) == 0 && std::memcmp(&hot.y[row], &word.y, 4) == 0 &&
         std::memcmp(&hot.z[row], &word.z, 4) == 0 && std::memcmp(&hot.extent[row], &word.extent, 4) == 0 &&
         std::memcmp(&hot.radius[row], &word.radius, 4) == 0 && hot.headings[row] == word.heading);
}
void PatchPrefix(BattleState& state, U row, const PrefixWord& word, U fields) {
    auto& hot = state.Hot();
    if (fields & kBattleFieldLifecycle) {
        hot.active[row] = word.active; hot.inserted[row] = word.inserted; hot.states[row] = word.state;
    }
    if (fields & kBattleFieldPose) {
        std::memcpy(&hot.x[row], &word.x, 4); std::memcpy(&hot.y[row], &word.y, 4);
        std::memcpy(&hot.z[row], &word.z, 4); std::memcpy(&hot.extent[row], &word.extent, 4);
        std::memcpy(&hot.radius[row], &word.radius, 4); hot.headings[row] = word.heading;
    }
}
struct CapturePoseObservation {
    std::uint64_t window[6];
    U fields[8];
};
void ObserveCollisionPose(const BattleState& state, U row, U native, CapturePoseObservation* observation) {
    auto* window = observation ? observation->window : adapter_interval.pose_window;
    auto* fields = observation ? observation->fields : adapter_interval.pose_fields;
    const U tick = static_cast<U>(state.NativeModelTick());
    if (!tick || ports->mirrored_tick[row] != tick - 1 ||
        ports->mirrored_record[row] != native ||
        ports->mirrored_incarnation[row] != state.Hot().ids[row].incarnation) {
        ++window[5]; return;
    }
    ++window[0];
    const auto& hot = state.Hot();
    // Byte comparisons preserve signed zero and NaN payloads without FP work.
    const bool changed[8]{
        std::memcmp(&hot.x[row], Pointer(native + 0x48), 4) != 0,
        std::memcmp(&hot.y[row], Pointer(native + 0x4C), 4) != 0,
        std::memcmp(&hot.z[row], Pointer(native + 0x50), 4) != 0,
        std::memcmp(&hot.extent[row], Pointer(native + 0x54), 4) != 0,
        std::memcmp(&hot.radius[row], Pointer(native + 0x58), 4) != 0,
        hot.headings[row] != At<std::uint16_t>(native, 0x64),
        hot.active[row] != At<B>(native, 0x30),
        hot.states[row] != At<U>(native, 0x34)};
    bool any = false;
    for (U i = 0; i < 8; ++i) {
        fields[i] += changed[i]; any = any || changed[i];
    }
    if (any) {
        ++window[1];
        if (!hot.capabilities[row]) ++window[4];
    }
}
void CaptureRowPrefix(BattleState& state, U row, U native, U fields,
    CapturePoseObservation* observation = nullptr, bool observe = true) {
    auto& hot = state.Hot();
    // Compare before lifecycle stores too: q1 includes +0x30/+0x34.
    if (observe && (fields & kBattleFieldPose) && state.Phase() == BattlePhase::Collision && BattleProbeTimingActive())
        ObserveCollisionPose(state, row, native, observation);
    if (fields & kBattleFieldLifecycle) {
        hot.active[row] = At<B>(native, 0x30); hot.inserted[row] = At<U>(native, 0xAC) != 0;
        hot.states[row] = At<U>(native, 0x34);
    }
    if (fields & kBattleFieldPose) {
        hot.x[row] = At<float>(native, 0x48); hot.y[row] = At<float>(native, 0x4C);
        hot.z[row] = At<float>(native, 0x50); hot.extent[row] = At<float>(native, 0x54);
        hot.radius[row] = At<float>(native, 0x58); hot.headings[row] = At<std::uint16_t>(native, 0x64);
    }
}
struct IdentityCaptureScope {
    BattleState& state;
    ~IdentityCaptureScope() { state.CancelIdentityCapture(); }
};
struct CapturePrefixGather { BattleState& state; U dirty; };
U __cdecl ComparePrefixRange(void* context, U, U, U begin, U end) {
    auto& gather = *static_cast<CapturePrefixGather*>(context);
    auto& state = gather.state;
    const bool probe = BattleProbeTimingActive();
    CapturePoseObservation observation{};
    for (U lane = begin; lane < end; ++lane) {
        U first, last; LogicalBounds(state.TableCounts().entities, lane, first, last);
        U patches = 0;
        auto& counts = ports->prefix_counts[lane]; counts = {};
        for (U row = first; row < last; ++row) {
            if (!state.IdentityPresent()[row]) {
                if (probe) ++observation.window[5];
                continue;
            }
            const U fields = gather.dirty & state.CaptureFields() & ~state.OwnedFields(row);
            if (!(fields & (kBattleFieldLifecycle | kBattleFieldPose))) continue;
            const U native = Address(state.Bindings()[row].record);
            // Every native read, including forced/full rows, stays in the joined
            // SEH envelope. A fault refuses before the owner touches any hot row.
            const auto word = ReadPrefix(native, fields);
            if (probe && (fields & kBattleFieldPose)) ObserveCollisionPose(state, row, native, &observation);
            const bool eligible = MirrorEligible(state, row, native) && !CaptureForceFull();
            if (eligible && PrefixEqual(state, row, word, fields)) continue;
            if (eligible) ++counts.patch_mismatch_rows;
            else ++counts.patch_full_rows;
            ports->patch_rows[first + patches] = row;
            ports->patch_prefix[first + patches++] = word;
        }
        ports->patch_counts[lane] = patches;
    }
    if (probe) {
        for (U i = 0; i < 6; ++i)
            InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&adapter_interval.pose_window[i]),
                static_cast<LONG64>(observation.window[i]));
        for (U i = 0; i < 8; ++i)
            InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(&adapter_interval.pose_fields[i]),
                static_cast<LONG>(observation.fields[i]));
    }
    return 0;
}
U __cdecl CapturePrefixRange(void* context, U, U, U begin, U end) {
    auto& gather = *static_cast<CapturePrefixGather*>(context);
    auto& state = gather.state;
    const bool probe = state.Phase() == BattlePhase::Collision && BattleProbeTimingActive();
    CapturePoseObservation observation;
    if (probe) observation = {};
    for (U row = begin; row < end; ++row) {
        if (!state.IdentityPresent()[row]) {
            if (probe) ++observation.window[5];
            continue;
        }
        const U fields = gather.dirty & state.CaptureFields() & ~state.OwnedFields(row);
        CaptureRowPrefix(state, row, Address(state.Bindings()[row].record), fields, probe ? &observation : nullptr);
    }
    // One fold per joined range, not a contended diagnostic increment per row.
    if (probe) {
        for (U i = 0; i < 6; ++i)
            InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&adapter_interval.pose_window[i]),
                static_cast<LONG64>(observation.window[i]));
        for (U i = 0; i < 8; ++i)
            InterlockedExchangeAdd(reinterpret_cast<volatile LONG*>(&adapter_interval.pose_fields[i]),
                static_cast<LONG>(observation.fields[i]));
    }
    return 0;
}
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
void AuditCapturePrefix(const BattleState& state, U dirty) {
    const auto& hot = state.Hot();
    for (U row = 0; row < state.TableCounts().entities; ++row) {
        if (!state.IdentityPresent()[row]) continue;
        const U native = Address(state.Bindings()[row].record);
        const U fields = dirty & state.CaptureFields() & ~state.OwnedFields(row);
        bool equal = true;
        if (fields & kBattleFieldLifecycle)
            equal = hot.active[row] == At<B>(native, 0x30) &&
                hot.inserted[row] == (At<U>(native, 0xAC) != 0) && hot.states[row] == At<U>(native, 0x34);
        if (fields & kBattleFieldPose)
            equal = equal && std::memcmp(&hot.x[row], Pointer(native + 0x48), 4) == 0 &&
                std::memcmp(&hot.y[row], Pointer(native + 0x4C), 4) == 0 &&
                std::memcmp(&hot.z[row], Pointer(native + 0x50), 4) == 0 &&
                std::memcmp(&hot.extent[row], Pointer(native + 0x54), 4) == 0 &&
                std::memcmp(&hot.radius[row], Pointer(native + 0x58), 4) == 0 &&
                hot.headings[row] == At<std::uint16_t>(native, 0x64);
        // K3: Release qualification must kill a lane/serial disagreement too.
        if (!equal) std::abort();
    }
}
#endif
bool CapturePrefixes(BattleState& state, U dirty) {
    if (!AdapterStateFits(state)) return false;
    if (!(dirty & state.CaptureFields() & (kBattleFieldLifecycle | kBattleFieldPose))) return true;
    const bool compare = state.Phase() == BattlePhase::Collision;
    CapturePrefixGather prefix{state, dirty};
    const BattleScheduleRange range{0, compare ? 32u : state.TableCounts().entities,
        compare ? &ComparePrefixRange : &CapturePrefixRange, &prefix};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = ports->pool; request.partition_limit = ports->partitions;
    request.phases = &phase; request.phase_count = 1;
    if (ExecuteBattleSchedule(request).status != BattleScheduleStatus::Completed) return false;
    if (compare) {
        // The owner alone patches lane mismatch lists after the joined proof.
        // Quiescence extends through these stores; matching rows have no stores.
        for (U lane = 0; lane < 32; ++lane) {
            U begin, end; LogicalBounds(state.TableCounts().entities, lane, begin, end);
            adapter_interval.capture_delta.patch_mismatch_rows += ports->prefix_counts[lane].patch_mismatch_rows;
            adapter_interval.capture_delta.patch_full_rows += ports->prefix_counts[lane].patch_full_rows;
            for (U i = 0; i < ports->patch_counts[lane]; ++i) {
                const U row = ports->patch_rows[begin + i];
                const U fields = dirty & state.CaptureFields() & ~state.OwnedFields(row);
                PatchPrefix(state, row, ports->patch_prefix[begin + i], fields);
            }
        }
    }
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    AuditCapturePrefix(state, dirty); // full-capture shadow oracle, all live rows, also Release
#endif
    return true;
}
void AssociationScope(const BattleState& state) {
    if (ports->association_lifetime == state.LifetimeEpoch() &&
        ports->association_storage == state.StorageEpoch()) return;
    std::fill_n(ports->association_incarnation, ports->entity_capacity, 0u);
    ports->association_lifetime = state.LifetimeEpoch();
    ports->association_storage = state.StorageEpoch();
}
bool AssociationEqual(const BattleState& state, U row, const CaptureWord& word) {
    const auto& binding = state.Bindings()[row];
    const auto& association = state.Hot().associations[row];
    const auto& cold = state.Cold();
    if (CaptureForceFull() || (ports->movement_dirty[row] & 2) ||
        ports->association_epoch[row] != ports->movement_mutation_epoch ||
        ports->association_incarnation[row] != state.Hot().ids[row].incarnation ||
        binding.attachment != Pointer(word.attachment) || binding.platform != Pointer(word.platform) ||
        binding.foreign_frame != Pointer(word.foreign) || binding.unit_context != Pointer(word.unit) ||
        binding.artillery != Pointer(word.artillery) || binding.formation != Pointer(word.formation) ||
        association.parent != ports->parent[row]) return false;
    // Admission/retirement remains full. Reverse-address + generation checks
    // prove each retained ID is exactly Find(raw), not merely another live ID.
    const auto live = [](U raw, const SourceMap& map, BattleStructuralId id) {
        return raw > 1 ? map.Matches(raw, id) : id == InvalidBattleStructuralId();
    };
    return live(word.attachment, ports->references, cold.attachment[row]) &&
        live(word.platform, ports->references, cold.platform[row]) &&
        live(word.foreign, ports->references, cold.foreign_frame[row]) &&
        live(word.unit, ports->references, cold.unit_context[row]) &&
        live(word.artillery, ports->references, cold.artillery[row]) &&
        (word.unit ? (association.unit < state.TableCounts().units &&
            state.Units()[association.unit].id.source_ordinal == association.unit &&
            ports->units.Matches(word.unit, state.Units()[association.unit].id)) : association.unit == kNoBattleIndex) &&
        (word.formation ? (association.formation < state.TableCounts().formations &&
            state.Formations()[association.formation].id.source_ordinal == association.formation &&
            ports->formations.Matches(word.formation, state.Formations()[association.formation].id)) : association.formation == kNoBattleIndex);
}
bool CaptureAssociations(BattleState& state, U row, const CaptureWord& word, bool publish_counts) {
    AssociationScope(state);
    if (AssociationEqual(state, row, word)) {
        // Exact store-input closure: six gathered raw words, parent, binding
        // incarnation and exact map address/generation. Unit/formation records store IDs
        // only. Roles/capabilities, map retain/retire and table publication still
        // run; site2 being read-only is evidence, never the correctness premise.
        ++adapter_interval.capture_delta.assoc_skips;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
        // Independent full-capture lookup oracle for every skipped association.
        const auto& cold = state.Cold(); const auto& association = state.Hot().associations[row];
        const auto exact = [](U raw, BattleStructuralId id) {
            const U index = ports->references.Find(raw, false);
            return index == id.source_ordinal && (index == kNoBattleIndex ||
                ports->references.generation[index] == id.incarnation);
        };
        if (!exact(word.attachment, cold.attachment[row]) || !exact(word.platform, cold.platform[row]) ||
            !exact(word.foreign, cold.foreign_frame[row]) || !exact(word.unit, cold.unit_context[row]) ||
            !exact(word.artillery, cold.artillery[row]) ||
            association.unit != ports->units.Find(word.unit, false) ||
            association.formation != ports->formations.Find(word.formation, false)) std::abort();
#endif
        return true;
    }
    ++adapter_interval.capture_delta.assoc_full;
    auto& binding = state.Bindings()[row]; auto& hot = state.Hot(); auto& cold = state.Cold();
    binding.attachment = Pointer(word.attachment); binding.platform = Pointer(word.platform);
    binding.foreign_frame = Pointer(word.foreign); binding.unit_context = Pointer(word.unit);
    binding.artillery = Pointer(word.artillery); binding.formation = Pointer(word.formation);
    const U ui = ports->units.Find(word.unit, true), fi = ports->formations.Find(word.formation, true);
    if ((word.unit && (ui == kNoBattleIndex || ui >= state.Capacity().units)) ||
        (word.formation && (fi == kNoBattleIndex || fi >= state.Capacity().formations))) return false;
    hot.associations[row] = {ui, fi, ports->parent[row]};
    cold.attachment[row] = Structural(word.attachment); cold.platform[row] = Structural(word.platform);
    cold.foreign_frame[row] = Structural(word.foreign); cold.unit_context[row] = Structural(word.unit);
    cold.artillery[row] = Structural(word.artillery);
    if ((word.attachment > 1 && cold.attachment[row].source_ordinal == kNoBattleIndex) ||
        (word.platform > 1 && cold.platform[row].source_ordinal == kNoBattleIndex) ||
        (word.foreign > 1 && cold.foreign_frame[row].source_ordinal == kNoBattleIndex) ||
        (word.unit > 1 && cold.unit_context[row].source_ordinal == kNoBattleIndex) ||
        (word.artillery > 1 && cold.artillery[row].source_ordinal == kNoBattleIndex)) return false;
    if (word.unit) state.Units()[ui] = {{ui, ports->units.generation[ui]}};
    if (word.formation) state.Formations()[fi] = {{fi, ports->formations.generation[fi]}};
    if (ports->references.count > state.Capacity().structural_references) return false;
    if (publish_counts) {
        auto counts = state.TableCounts(); counts.units = ports->units.count; counts.formations = ports->formations.count;
        counts.structural_references = ports->references.count;
        if (!state.SetTableCounts(counts)) return false;
    }
    ports->association_incarnation[row] = state.Hot().ids[row].incarnation;
    ports->association_epoch[row] = ports->movement_mutation_epoch;
    ports->movement_dirty[row] &= ~B(2);
    return true;
}
bool CaptureRow(BattleState& state, U row, U native, U dirty, bool extended,
    const CaptureWord* word, bool publish_counts = true, bool capture_prefix = true) {
    auto& hot = state.Hot();
    const U fields = dirty & state.CaptureFields() & ~state.OwnedFields(row);
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (word) {
        // Qualification alone audits the quiescent native-read window. Keep the
        // comparison live under NDEBUG too, so Release qualification can refuse.
        const U table = At<U>(native);
        bool equal = word->serial == At<U>(native, 0x2C) &&
            bool(word->meta & kCaptureWrapper) == (table == V(0x132BA04)) &&
            !(word->meta & kCaptureHole);
        const U layout = fields & (kBattleFieldAssociation | kBattleFieldRoles) ?
            CaptureLayout(table, kntwr_brain_hot_step::Entry()) : 0;
        if (fields & (kBattleFieldAssociation | kBattleFieldRoles))
            equal = equal && (word->meta & kCaptureLayoutMask) == layout;
        if (fields & kBattleFieldAssociation) {
            const U unit = layout & kLayoutUnit ? At<U>(native, 0x1F0) : 0;
            equal = equal && word->attachment == At<U>(native, 0x18) &&
                word->platform == At<U>(native, 0x10) &&
                word->foreign == (layout & kLayoutFrame ? At<U>(native, 0x170) : 0) &&
                word->unit == unit &&
                word->artillery == (layout & kLayoutArtillery ? At<U>(native, 0x628) : 0) &&
                word->formation == (unit ? At<U>(unit, 0xADC) : 0);
        }
        if (fields & kBattleFieldRoles) {
            const U description = layout & kLayoutUnit ? At<U>(native, 0x444) : 0;
            const U role = description ? static_cast<std::uint16_t>(At<U>(description)) : 0;
            equal = equal && (word->meta >> 16) == role;
        }
        assert(equal && "native capture words changed inside the quiescent capture window");
        if (!equal) return false;
    }
#endif
    if (capture_prefix) CaptureRowPrefix(state, row, native, fields);
    if (!extended) return true; // secondary registry objects own only the collision prefix
    const U layout = fields & (kBattleFieldAssociation | kBattleFieldRoles) ?
        (word ? word->meta & kCaptureLayoutMask : CaptureLayout(native)) : 0;
    if (fields & kBattleFieldMotion) {
        hot.dx[row] = At<float>(native, 0xD4); hot.dy[row] = At<float>(native, 0xD8); hot.dz[row] = At<float>(native, 0xDC);
    }
    if (fields & kBattleFieldBrain) hot.brain[row] = At<U>(native, 0x3C);
    if (fields & kBattleFieldIntent) hot.intents[row] = {}; // no fabricated target from stale displacement
    if (fields & kBattleFieldAssociation) {
        CaptureWord live{};
        if (!word) {
            live.attachment = At<U>(native, 0x18); live.platform = At<U>(native, 0x10);
            live.foreign = layout & kLayoutFrame ? At<U>(native, 0x170) : 0;
            live.unit = layout & kLayoutUnit ? At<U>(native, 0x1F0) : 0;
            live.artillery = layout & kLayoutArtillery ? At<U>(native, 0x628) : 0;
            live.formation = live.unit ? At<U>(live.unit, 0xADC) : 0;
        }
        if (!CaptureAssociations(state, row, word ? *word : live, publish_counts)) return false;
    }
    if (fields & kBattleFieldRoles) {
        const U description = !word && (layout & kLayoutUnit) ? At<U>(native, 0x444) : 0;
        hot.roles[row].source_value = word ? static_cast<std::uint16_t>(word->meta >> 16) :
            (description ? static_cast<std::uint16_t>(At<U>(description)) : 0);
        // Roles can be captured while associations are owned or not requested.
        // Those lanes deliberately skipped association words; preserve fresh capabilities.
        const bool gathered_associations = word && (fields & kBattleFieldAssociation);
        const U attachment = gathered_associations ? word->attachment : At<U>(native, 0x18);
        const U platform = gathered_associations ? word->platform : At<U>(native, 0x10);
        const U foreign = gathered_associations ? word->foreign : ((layout & kLayoutFrame) ? At<U>(native, 0x170) : 0);
        const U artillery = gathered_associations ? word->artillery : ((layout & kLayoutArtillery) ? At<U>(native, 0x628) : 0);
        hot.capabilities[row] = (attachment ? kBattleCapabilityAttached : 0) |
            (platform ? kBattleCapabilityPlatform : 0) | (foreign ? kBattleCapabilityForeignFrame : 0) |
            (artillery ? kBattleCapabilityArtillery : 0);
    }
    return true;
}
// Discardable lookahead may refresh existing columns, never admit identities or
// structural rows. Changed dependency metadata is captured only as a singleton.
template<bool Full>
bool MovementCaptureNeedsFullImpl(const BattleState& state, U row, U native) {
    if (row == kNoBattleIndex || row >= state.TableCounts().entities ||
        state.Bindings()[row].record != Pointer(native) || !ports->extended[row]) return true;
    const U fields = state.CaptureFields() & ~state.OwnedFields(row);
    // No association read, including the unit dereference, may cross its owner fence.
    const U layout = fields & (kBattleFieldAssociation | kBattleFieldRoles) ? CaptureLayout(native) : 0;
    const U attachment = fields & (kBattleFieldAssociation | kBattleFieldRoles) ? At<U>(native, 0x18) : 0;
    const U platform = fields & (kBattleFieldAssociation | kBattleFieldRoles) ? At<U>(native, 0x10) : 0;
    const U foreign = layout & kLayoutFrame ? At<U>(native, 0x170) : 0;
    const U unit = (fields & kBattleFieldAssociation) && (layout & kLayoutUnit) ? At<U>(native, 0x1F0) : 0;
    const U artillery = layout & kLayoutArtillery ? At<U>(native, 0x628) : 0;
    if (fields & kBattleFieldAssociation) {
        const auto& binding = state.Bindings()[row];
        const U formation = unit ? At<U>(unit, 0xADC) : 0;
        if (binding.attachment != Pointer(attachment) || binding.platform != Pointer(platform) ||
            binding.foreign_frame != Pointer(foreign) || binding.unit_context != Pointer(unit) ||
            state.Hot().associations[row].parent != ports->parent[row]) return true;
        if constexpr (!Full) {
            // Structural 0/1 sentinels both denote an invalid reference.
            const U captured_artillery = Address(binding.artillery);
            if (((artillery > 1 || captured_artillery > 1) && captured_artillery != artillery) ||
                binding.formation != Pointer(formation)) return true;
        }
        // SourceMap identities/generations cannot change between captures. The
        // successful capture stored these raw words beside its canonical IDs.
        // The old lookups are retained only as the qualification oracle.
        if constexpr (Full) {
            const auto cold = state.Cold();
            const auto same_reference = [](U address, BattleStructuralId captured) {
                const U index = ports->references.Find(address, false);
                if (address > 1 && index == kNoBattleIndex) return false;
                const auto current = index == kNoBattleIndex ? InvalidBattleStructuralId() :
                    BattleStructuralId{index, ports->references.generation[index]};
                return current == captured;
            };
            if (!same_reference(attachment, cold.attachment[row]) || !same_reference(platform, cold.platform[row]) ||
                !same_reference(foreign, cold.foreign_frame[row]) || !same_reference(unit, cold.unit_context[row]) ||
                !same_reference(artillery, cold.artillery[row])) return true;
            const U ui = ports->units.Find(unit, false), fi = ports->formations.Find(formation, false);
            const auto association = state.Hot().associations[row];
            if ((unit && ui == kNoBattleIndex) || (formation && fi == kNoBattleIndex) ||
                association.unit != ui || association.formation != fi) return true;
        }
    }
    if (fields & kBattleFieldRoles) {
        const U description = layout & kLayoutUnit ? At<U>(native, 0x444) : 0;
        const auto role = description ? static_cast<std::uint16_t>(At<U>(description)) : 0;
        const U capabilities = (attachment ? kBattleCapabilityAttached : 0) |
            (platform ? kBattleCapabilityPlatform : 0) | (foreign ? kBattleCapabilityForeignFrame : 0) |
            (artillery ? kBattleCapabilityArtillery : 0);
        if (state.Hot().roles[row].source_value != role || state.Hot().capabilities[row] != capabilities) return true;
    }
    return false;
}
bool MovementCaptureNeedsFull(const BattleState& state, U row, U native) {
    const bool result = MovementCaptureNeedsFullImpl<false>(state, row, native);
    #if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    const bool full = MovementCaptureNeedsFullImpl<true>(state, row, native);
    assert(result == full && "raw-word NeedsFull disagrees with SourceMap oracle");
    if (result != full) std::abort(); // qualification failure, never a hidden recapture fallback
    #endif
    return result;
}
bool OriginalContact(void*, void* s, void* r) {
    using Callback = void (__thiscall*)(void*, void*);
    reinterpret_cast<Callback>(At<U>(At<U>(Address(s)), 0x44))(s, r); return true;
}
}

bool StartBattleAdapter(U base) noexcept {
    if (started || !base) return false;
    delta = base - 0x400000u;
    U bindings[KNTWR_BIND_COUNT]{}; kntwr_loco::Bind(delta, bindings);
    kntwr_loco::Binding binding{}; binding.image_delta = delta;
    binding.use_grid = binding.use_owned_services = binding.use_battle_dod = true;
    if (!kntwr_loco::Start(binding)) return false;
    kntwr_contact::Start(delta, kntwr_contact::ModeWorkers);
    started = true; return true;
}
bool ActivateBattleAdapter(U manager, const kntwr_workload::Capacity& capacity, ntw_pool* pool, U partitions) noexcept {
    if (!started || activated || ports || !manager || !capacity.records ||
        !partitions || partitions > kBattleScheduleMaxPartitions) return false;
        ports = new (std::nothrow) Ports;
        if (!ports) return false;
        ports->pool = pool; ports->partitions = kBattleScheduleMaxPartitions;
        const U model = Model(manager);
        if (!model || !kntwr_loco::ActivateOwned(Pointer(model), capacity)) return false;
        const auto* scene = kntwr_loco::ReadBattleScene(); const auto* catalog = kntwr_loco::ReadBattleCatalog();
        if (!scene || !catalog || !kntwr_sweep::PrepareWorker(ports->sweep, *scene) ||
            !kntwr_resolve::PrepareWorker(ports->resolve, *catalog) ||
            !kntwr_env::PrepareWorker(ports->environment, *scene)) return false;
        ports->lane_count = pool ? (std::min)(U(kBattleScheduleMaxPartitions), pool->workers + 1u) : 1u;
        for (U i = 0; i < ports->lane_count; ++i) {
            auto& lane = ports->lanes[i];
            if (!kntwr_sweep::PrepareWorker(lane.sweep, *scene) ||
                !kntwr_resolve::PrepareWorker(lane.resolve, *catalog) ||
                !kntwr_env::PrepareWorker(lane.environment, *scene)) return false;
            lane.sweep.fp_managed = lane.resolve.fp_managed = lane.environment.fp_managed = true;
        }
        manager_address = manager; activated = true; return true;
}
void StopBattleAdapter() noexcept {
    if (contact_open) { kntwr_contact::EndStage(contact_stage, contacts); contact_open = false; }
    delete ports; ports = nullptr; kntwr_loco::Stop(); started = activated = false; manager_address = 0;
}
std::uint64_t BattleAdapterStorageBytes() noexcept {
    std::uint64_t bytes = kntwr_loco::StorageBytes();
    if (ports) {
        bytes += sizeof(Ports) + kntwr_sweep::HeapBytes(ports->sweep) +
            kntwr_resolve::HeapBytes(ports->resolve) + kntwr_env::HeapBytes(ports->environment);
        for (U i = 0; i < ports->lane_count; ++i) {
            const auto& lane = ports->lanes[i];
            bytes += kntwr_sweep::HeapBytes(lane.sweep) + kntwr_resolve::HeapBytes(lane.resolve) +
                kntwr_env::HeapBytes(lane.environment);
        }
    }
    return bytes;
}
std::uint64_t BattleAdapterActivationOverheadBytes() noexcept { return ports ? 0 : sizeof(Ports); }
std::uint64_t BattleAdapterLegacySpeculationBytes() noexcept { return kntwr_loco::LegacySpeculationBytes(); }

BattleStorageRequirement BattleAdapterStorageRequirement(const BattleStateCapacity& capacity) noexcept {
    Layout layout{nullptr}; SourceMap references, units, formations;
    references.Bind(layout, capacity.structural_references); units.Bind(layout, capacity.units); formations.Bind(layout, capacity.formations);
    layout.Take(capacity.persistent_entities, sizeof(BattleIndex), alignof(BattleIndex));
    layout.Take(capacity.persistent_entities, sizeof(B), alignof(B));
    layout.Take(capacity.persistent_entities, sizeof(B), alignof(B));
    for (U i = 0; i < 3; ++i) layout.Take(capacity.persistent_entities, sizeof(U), alignof(U));
    layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)); // patch lists
    layout.Take(capacity.persistent_entities, sizeof(PrefixWord), alignof(PrefixWord));
    layout.Take(capacity.persistent_entities, sizeof(std::uint64_t), alignof(std::uint64_t));
    layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)); // association incarnation
    for (U i = 0; i < 2; ++i) layout.Take(capacity.current_occurrences, sizeof(AdmissionWord), alignof(AdmissionWord));
    layout.Take(capacity.current_occurrences, sizeof(MovementWord), alignof(MovementWord));
    layout.Take(capacity.current_occurrences, sizeof(MovementPublication), alignof(MovementPublication));
    constexpr auto alignment = (std::max)(alignof(MovementPublication), alignof(std::uint64_t));
    return layout.valid ? BattleStorageRequirement{layout.bytes, alignment, true} : BattleStorageRequirement{0, alignment, false};
}
bool ResetBattleAdapter(const BattleStorageLease& lease, const BattleStateCapacity& capacity) noexcept {
    const auto requirement = BattleAdapterStorageRequirement(capacity);
    if ((ports && ports->parent) || !requirement.valid || lease.bytes < requirement.bytes ||
        (requirement.bytes && !lease.data) || reinterpret_cast<std::uintptr_t>(lease.data) % requirement.alignment) return false;
    Layout layout{lease.data}; SourceMap references, units, formations;
    references.Bind(layout, capacity.structural_references); units.Bind(layout, capacity.units); formations.Bind(layout, capacity.formations);
    auto* parent = static_cast<BattleIndex*>(layout.Take(capacity.persistent_entities, sizeof(BattleIndex), alignof(BattleIndex)));
    auto* extended = static_cast<B*>(layout.Take(capacity.persistent_entities, sizeof(B), alignof(B)));
    auto* movement_dirty = static_cast<B*>(layout.Take(capacity.persistent_entities, sizeof(B), alignof(B)));
    auto* mirrored_tick = static_cast<U*>(layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)));
    auto* mirrored_record = static_cast<U*>(layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)));
    auto* mirrored_incarnation = static_cast<U*>(layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)));
    auto* patch_rows = static_cast<U*>(layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)));
    auto* patch_prefix = static_cast<PrefixWord*>(layout.Take(capacity.persistent_entities, sizeof(PrefixWord), alignof(PrefixWord)));
    auto* association_epoch = static_cast<std::uint64_t*>(layout.Take(capacity.persistent_entities, sizeof(std::uint64_t), alignof(std::uint64_t)));
    auto* association_incarnation = static_cast<U*>(layout.Take(capacity.persistent_entities, sizeof(U), alignof(U)));
    auto* admission = static_cast<AdmissionWord*>(layout.Take(capacity.current_occurrences, sizeof(AdmissionWord), alignof(AdmissionWord)));
    auto* retained_admission = static_cast<AdmissionWord*>(layout.Take(capacity.current_occurrences, sizeof(AdmissionWord), alignof(AdmissionWord)));
    auto* movement_words = static_cast<MovementWord*>(layout.Take(capacity.current_occurrences, sizeof(MovementWord), alignof(MovementWord)));
    auto* publications = static_cast<MovementPublication*>(layout.Take(capacity.current_occurrences, sizeof(MovementPublication), alignof(MovementPublication)));
    if (!layout.valid || layout.bytes != requirement.bytes) return false;
    if (!ports) { ports = new (std::nothrow) Ports; if (!ports) return false; }
    if (requirement.bytes) std::memset(lease.data, 0, requirement.bytes);
    std::fill_n(parent, capacity.persistent_entities, kNoBattleIndex);
    ports->references = references; ports->units = units; ports->formations = formations;
    ports->parent = parent; ports->extended = extended; ports->entity_capacity = capacity.persistent_entities;
    ports->movement_dirty = movement_dirty;
    ports->mirrored_tick = mirrored_tick; ports->mirrored_record = mirrored_record;
    ports->mirrored_incarnation = mirrored_incarnation;
    ports->patch_rows = patch_rows; ports->association_epoch = association_epoch;
    ports->patch_prefix = patch_prefix;
    ports->association_incarnation = association_incarnation;
    ports->admission = admission; ports->retained_admission = retained_admission;
    ports->admission_valid = false;
    ports->admission_count = 0; ports->admission_lifetime = ports->admission_storage = 0;
    ports->association_lifetime = ports->association_storage = 0;
    for (U lane = 0; lane < 32; ++lane) {
        ports->admission_ranges[lane] = {}; ports->retained_ranges[lane] = {};
        ports->patch_counts[lane] = 0; ports->prefix_counts[lane] = {};
    }
    // CaptureWord and MovementWord are disjoint phase scratch uses of this carve.
    ports->words = reinterpret_cast<CaptureWord*>(movement_words); ports->movement_words = movement_words;
    ports->wrapper_words = ports->words ?
        reinterpret_cast<U*>(ports->words + capacity.current_occurrences) : nullptr;
    ports->movement_publications = publications;
    if (!activated) ports->lane_count = 1; // exact owner-only qualification needs no scene
    ports->occurrence_capacity = capacity.current_occurrences;
    return true;
}
bool ReadBattlePresentationCount(U manager, U& count) noexcept {
    count = 0;
    if (!manager) return false;
    const U model = Model(manager);
    const U registry = model ? At<U>(model, 0xB0) : 0;
    if (!registry) return false;
    count = At<U>(registry, 0x98);
    return !count || At<U>(registry, 0x9C) != 0;
}

bool CaptureBattleState(BattleState& state, U manager, U dirty, BattleCaptureSource source) noexcept {
    if (!activated || manager != manager_address || !AdapterStateFits(state) ||
        state.InputsSealed() || !state.CanCapture(dirty)) return false;
    if (state.Phase() == BattlePhase::Collision) adapter_interval = {};
    const CapturePhaseTimer capture_timer(state.Phase());
    CaptureSubphaseTimer subphase_timer;
    kntwr_loco::RegistryView registry{};
    if (source == BattleCaptureSource::Geometry) {
        if (!kntwr_loco::CaptureGrid(Pointer(manager))) return false;
        const auto* grid = kntwr_loco::ReadGrid(); if (!grid) return false;
        registry = {grid->count, grid->record, grid->serial};
    } else if (source == BattleCaptureSource::Registry) {
        if (!kntwr_loco::CaptureRegistry(Pointer(manager), registry)) return false;
    } else return false;
    subphase_timer.Mark(0); // grid/registry
    const U count = At<U>(manager, 0x260), list = At<U>(manager, 0x264);
    if ((count && !list) || count > state.Capacity().current_occurrences) return false;
    if (!ports->parent || ports->entity_capacity != state.Capacity().persistent_entities ||
        count > ports->occurrence_capacity || (count && !ports->words)) return false;
    const bool capture_occurrences = state.Phase() != BattlePhase::Brain && state.Phase() != BattlePhase::Movement;
    const U fields = dirty & state.CaptureFields();
    const bool capture_associations = (fields & kBattleFieldAssociation) != 0;
    CaptureGather gather{state, ports->words, list, fields, kntwr_brain_hot_step::Entry(), ports->wrapper_words, count, true};
    const BattleScheduleRange range{0, 32, &GatherAdmissionWords, &gather};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = ports->pool; request.partition_limit = ports->partitions;
    request.phases = &phase; request.phase_count = 1;
    // Only scratch words can change until every lane joins successfully. Native
    // association writers must remain quiescent until this capture returns.
    if (ExecuteBattleSchedule(request).status != BattleScheduleStatus::Completed) {
        ports->admission_valid = false; return false;
    }
    ports->admission_valid = false; // only a successful complete admission republishes the cache
    subphase_timer.Mark(1); // gather and its joined dispatch
    if (!BattleIdentityBeginCapture(state)) return false;
    // A joined row-lane refusal leaves unsealed scratch, not an active identity
    // transaction that would reject the next complete capture.
    IdentityCaptureScope identity_capture_scope{state};
    if (capture_associations) {
        ports->references.Begin(); ports->units.Begin(); ports->formations.Begin();
        for (U i = 0; i < count; ++i) {
            const auto& word = ports->words[i]; if (word.meta & kCaptureHole) continue;
            const U p = At<U>(list, i * 4);
            const BattleIndex row = BattleIdentityFindCurrent(state, word.serial);
            if (row != kNoBattleIndex && state.Bindings()[row].record == Pointer(p) &&
                (state.OwnedFields(row) & kBattleFieldAssociation)) {
                const auto& cold = state.Cold(); const auto association = state.Hot().associations[row];
                for (auto id : {cold.attachment[row], cold.platform[row], cold.artillery[row], cold.foreign_frame[row], cold.unit_context[row]})
                    ports->references.Keep(id);
                if (association.unit < state.TableCounts().units) ports->units.Keep(state.Units()[association.unit].id);
                if (association.formation < state.TableCounts().formations) ports->formations.Keep(state.Formations()[association.formation].id);
                continue;
            }
            ports->references.Retain(word.attachment); ports->references.Retain(word.platform);
            ports->references.Retain(word.foreign); ports->references.Retain(word.artillery);
            ports->references.Retain(word.unit); ports->units.Retain(word.unit);
            ports->formations.Retain(word.formation);
        }
        ports->references.Retire(); ports->units.Retire(); ports->formations.Retire();
        for (U i = 0; i < ports->units.count; ++i) if (!ports->units.used[i]) { state.Units()[i] = {}; state.Units()[i].id = InvalidBattleStructuralId(); }
        for (U i = 0; i < ports->formations.count; ++i) if (!ports->formations.used[i]) { state.Formations()[i] = {}; state.Formations()[i].id = InvalidBattleStructuralId(); }
    }
    for (U i = 0; i < registry.count; ++i) if (registry.record[i] &&
        !BattleIdentityRetain(state, registry.serial[i], Pointer(registry.record[i]))) return false;
    if (!RetainAdmission(state, count)) return false;
    if (!BattleIdentityFinishRetention(state)) return false;
    subphase_timer.Mark(2); // retention, including structural-map retention
    std::fill_n(ports->parent, ports->entity_capacity, kNoBattleIndex);
    std::fill_n(state.LatestOccurrence(), ports->entity_capacity, kNoBattleIndex);
    std::fill_n(ports->extended, ports->entity_capacity, B{0});
    for (U i = 0; i < registry.count; ++i) if (registry.record[i]) {
        BattleIndex row;
        if (!BattleIdentityObserve(state, registry.serial[i], Pointer(registry.record[i]), kNoBattleIndex, kNoBattleIndex, &row)) return false;
        if (state.Hot().ordinals[row] == InvalidBattleStructuralId()) state.Hot().ordinals[row] = {i, state.Hot().ids[row].incarnation};
    }
    // Admit every list identity before resolving parents. Only phases that consume
    // this snapshot materialize actions; the others reuse the row array as scratch.
    // Registry ordinals remain canonical, followed by first-source list ordinals.
    U occurrences = 0;
    if (!ObserveAdmission(state, count, capture_occurrences, occurrences)) return false;
    // Complete wrapper lists retain source-order, last-parent-wins assignment.
    for (U i = 0; i < count; ++i) {
        if (!(ports->words[i].meta & kCaptureWrapper)) continue;
        const BattleIndex row = BattleIdentityFindCurrent(state, ports->words[i].serial);
        const U children = ports->wrapper_words[i * 2], child_list = ports->wrapper_words[i * 2 + 1];
        for (U c = 0; c < children; ++c) {
            const U child = At<U>(child_list, c * 4);
            const BattleIndex child_row = child ? BattleIdentityFindCurrent(state, At<U>(child, 0x2C)) : kNoBattleIndex;
            if (child_row != kNoBattleIndex && state.Bindings()[child_row].record == Pointer(child))
                ports->parent[child_row] = row;
        }
    }
    subphase_timer.Mark(3); // observe, fills and wrapper parent discovery
    // No native callbacks occur between discovery and these reads. Secondary-only
    // rows own just the collision prefix; list rows are captured in first-source
    // order so structural metadata admission keeps its original ordering.
    if (!CapturePrefixes(state, dirty)) return false;
    for (U i = 0, occurrence = 0; i < count; ++i) {
        const auto& word = ports->words[i]; if (word.meta & kCaptureHole) continue;
        const U index = occurrence++, row = state.OccurrenceToSlot()[index];
        if (state.LatestOccurrence()[row] != kNoBattleIndex) continue;
        if (!CaptureRow(state, row, Address(state.Bindings()[row].record), dirty, true, &word, false, false)) return false;
        state.LatestOccurrence()[row] = index;
    }
    subphase_timer.Mark(4); // row capture
    if (capture_associations) {
        auto counts = state.TableCounts();
        counts.units = ports->units.count; counts.formations = ports->formations.count;
        counts.structural_references = ports->references.count;
        if (!state.SetTableCounts(counts)) return false;
    }
    if (!BattleIdentityEndCapture(state)) return false;
    SaveAdmission(state, count);
    // Brain/Movement build their real actions later; scratch marks are not parents.
    if (!capture_occurrences) { subphase_timer.Mark(5); return true; }
    // Source holes are retained in the ordinal; occurrence indexes are dense actions.
    std::fill_n(state.LatestOccurrence(), ports->entity_capacity, kNoBattleIndex);
    for (U i = 0; i < state.TableCounts().occurrences; ++i) {
        const U row = state.OccurrenceToSlot()[i], parent = ports->parent[row];
        state.OccurrenceParents()[i] = parent == kNoBattleIndex ? kNoBattleIndex : state.LatestOccurrence()[parent];
        state.LatestOccurrence()[row] = i;
    }
    subphase_timer.Mark(5); // counts, identity seal and occurrence parents
    return true;
}
void CommitBattleAdapterProbes() noexcept {
    // Pull the presentation-staged c1 counters from the shared schedule slot first.
    TakePoseWindowC1(adapter_interval.pose_window[2], adapter_interval.pose_window[3]);
    CommitBattleProbe(g_adapter_capture_probe, [](AdapterCaptureProbe& probe) noexcept {
        probe.collision_qpc += adapter_interval.capture_qpc[0];
        probe.brain_qpc += adapter_interval.capture_qpc[1];
        probe.movement_qpc += adapter_interval.capture_qpc[2];
        probe.owner_rehash_rows += adapter_interval.owner_rehash_rows;
        probe.receiver_verify_skips += adapter_interval.receiver_verify_skips;
        probe.receiver_full += adapter_interval.receiver_full;
    });
    CommitBattleProbe(g_movement_fresh_probe, [](MovementFreshProbe& probe) noexcept {
        probe.fresh_skips += adapter_interval.fresh[0];
        probe.dirty_rehash += adapter_interval.fresh[1];
        probe.dirty_rehash_refused += adapter_interval.fresh[2];
        probe.oracle_fresh_but_changed += adapter_interval.fresh[3];
        probe.oracle_word_stale += adapter_interval.fresh[4];
        probe.unbounded_bumps += adapter_interval.fresh[5];
    });
    CommitBattleProbe(g_capture_delta_probe, [](CaptureDeltaProbe& probe) noexcept {
        auto& out = probe.counts; const auto& in = adapter_interval.capture_delta;
        out.patch_mismatch_rows += in.patch_mismatch_rows; out.patch_full_rows += in.patch_full_rows;
        out.retain_ranges_skipped += in.retain_ranges_skipped; out.retain_ranges_full += in.retain_ranges_full;
        out.assoc_skips += in.assoc_skips; out.assoc_full += in.assoc_full;
    });
    const auto commit_epochs = [](MovementEpochProbe& probe, U first) noexcept {
        CommitBattleProbe(probe, [first](MovementEpochProbe& output) noexcept {
            for (U i = 0; i < 6; ++i) output.sites[i] += adapter_interval.epoch_sites[first + i];
        });
    };
    commit_epochs(g_movement_epoch_probe_0, 0);
    commit_epochs(g_movement_epoch_probe_1, 6);
    if (!BattleProbeTimingActive()) return;
    const auto commit_sum = [](AdapterStageProbe& probe, const std::uint64_t* values) noexcept {
        CommitBattleProbe(probe, [values](AdapterStageProbe& output) noexcept {
            for (U i = 0; i < 6; ++i) output.q[i] += values[i];
        });
    };
    // q0/q1: zero-based first unbounded/any movement-list positions; list
    // length at BeginMovement if absent. Authenticated Children and gun crew
    // writers mark row bytes; unknown capabilities and env/resolve stay unbounded.
    // q2/q3: env/resolve epoch deltas; q4/q5: unauthenticated/effective Children.
    // Effective counts authenticated events with a matching bound row and no
    // committed occurrence yet; repeated candidate marks are not deduplicated.
    // epoch_sites[11] (wire _1 q5) carries the sum of env and resolve deltas.
    commit_sum(g_movement_bump_probe, adapter_interval.bump);
    // Six packed (preferred-image VA << 32)|saturating count32 lanes. First
    // six VAs encountered across committed ticks; later distinct VAs are omitted.
    CommitBattleProbe(g_movement_callee_probe, [](AdapterStageProbe& output) noexcept {
        for (const auto value : adapter_interval.callees) {
            if (!value) continue;
            for (auto& lane : output.q) {
                if (!lane) { lane = value; break; }
                if (U(lane >> 32) == U(value >> 32)) {
                    lane = (lane & 0xFFFFFFFF00000000ull) |
                        (std::min)(std::uint64_t(UINT32_MAX), std::uint64_t(U(lane)) + U(value));
                    break;
                }
            }
        }
    });
    // q0..5: grid, gather, retain, observe+fills, rows, occurrences/seal QPC.
    commit_sum(g_capture_phase_probe, adapter_interval.capture_phases);
    // q0/q1 c2 eligible/changed; q2/q3 joined presentation c1 eligible/changed;
    // q4 c2 changed with capabilities==0; q5 new/rebound or unbound row holes.
    commit_sum(g_pose_window_probe, adapter_interval.pose_window);
    // q0..3 pack low/high count32 pairs: x/y, z/extent, radius/heading,
    // active(+0x30)/state(+0x34). Each field saturates separately.
    // q4/q5 are cumulative Brain identity admission-word hits/Ensure fallbacks.
    CommitBattleProbe(g_pose_field_probe, [](AdapterStageProbe& output) noexcept {
        for (U i = 0; i < 4; ++i) {
            const auto low = (std::min)(std::uint64_t(UINT32_MAX), std::uint64_t(U(output.q[i])) + adapter_interval.pose_fields[2*i]);
            const auto high = (std::min)(std::uint64_t(UINT32_MAX), (output.q[i] >> 32) + adapter_interval.pose_fields[2*i + 1]);
            output.q[i] = low | (high << 32);
        }
        output.q[4] += adapter_interval.brain_admission_fast;
        output.q[5] += adapter_interval.brain_admission_fallback;
    });
}
// P5-B caller owns the joined read window and fault refusal. Layout
// authentication prevents interpreting a short inactive record as a UnitAgent.
bool Site2ProbeRowHashes(U record, U* hashes) noexcept {
    if (!record || !hashes || !BattleProbeTimingActive()) return false;
    const U layout = CaptureLayout(record);
    const bool full = At<B>(record, 0x30) != 0 || layout != 0;
    const auto add = [](U& hash, U value) noexcept {
        for (U i = 0; i < 4; ++i) { hash = (hash ^ (value & 0xFFu)) * 16777619u; value >>= 8; }
    };
    for (U i = 0; i < 5; ++i) hashes[i] = 2166136261u;
    for (U offset : {0x48u, 0x4Cu, 0x50u, 0x54u, 0x58u}) add(hashes[0], At<U>(record, offset));
    add(hashes[0], At<std::uint16_t>(record, 0x64));
    add(hashes[1], At<B>(record, 0x30));
    add(hashes[1], At<U>(record, 0x34)); add(hashes[1], At<U>(record, 0x38));
    add(hashes[2], At<U>(record, 0x10)); add(hashes[2], At<U>(record, 0x18));
    add(hashes[2], layout & kLayoutFrame ? At<U>(record, 0x170) : 0);
    const U unit = layout & kLayoutUnit ? At<U>(record, 0x1F0) : 0;
    add(hashes[2], unit);
    add(hashes[2], layout & kLayoutArtillery ? At<U>(record, 0x628) : 0);
    add(hashes[2], unit ? At<U>(unit, 0xADC) : 0);
    for (U offset : {0xD4u, 0xD8u, 0xDCu}) add(hashes[3], full ? At<U>(record, offset) : 0);
    add(hashes[3], full ? At<std::uint16_t>(record, 0xE0) : 0);
    add(hashes[3], At<U>(record, 0x3C));
    for (U offset : {0x1B8u, 0x1D8u, 0x224u}) add(hashes[4], full ? At<U>(record, offset) : 0);
    return true;
}
bool BattleBrainAdmit(BattleState& state, U receiver, U list_index, BattleIndex* result) noexcept {
    if (!receiver || state.InputsSealed() || state.Phase() != BattlePhase::Brain) return false;
    const U serial = At<U>(receiver, 0x2C);
    if (ports && ports->admission_valid && list_index < ports->admission_count &&
        ports->admission_lifetime == state.LifetimeEpoch() &&
        ports->admission_storage == state.StorageEpoch()) {
        // SaveAdmission swaps the just-joined plane into retained_admission.
        const AdmissionWord& word = ports->retained_admission[list_index];
        const BattleIndex row = word.row;
        if (word.record == receiver && word.serial == serial &&
            row < state.TableCounts().entities && state.IdentityPresent()[row] &&
            state.Bindings()[row].record == Pointer(receiver) &&
            state.Hot().ids[row].full_serial == serial &&
            state.Hot().ids[row].incarnation == word.incarnation) {
            ++adapter_interval.brain_admission_fast;
            if (result) *result = row;
            return true;
        }
    }
    ++adapter_interval.brain_admission_fallback;
    BattleIndex row;
    if (!AdapterStateFits(state) || !ports->parent ||
        !BattleIdentityEnsure(state, serial, Pointer(receiver), &row) ||
        row >= ports->entity_capacity) return false;
    if (result) *result = row;
    return true;
}
bool CaptureBattleReceiver(BattleState& state, U receiver, U dirty, BattleIndex* result) noexcept {
    const CapturePhaseTimer capture_timer(state.Phase());
    BattleIndex row;
    if (!AdapterStateFits(state) || !ports->parent || !receiver || state.InputsSealed() ||
        !BattleIdentityEnsure(state, At<U>(receiver, 0x2C), Pointer(receiver), &row)) return false;
    if (row >= ports->entity_capacity) return false;
    const U fields = dirty & state.CaptureFields() & ~state.OwnedFields(row);
    const auto& hot = state.Hot();
    // Only the three already-captured Motion words are eligible. Compare bytes
    // rather than floats so signed zero and NaN payloads remain observable.
    const bool same_motion = ports->extended[row] && fields == kBattleFieldMotion &&
        std::memcmp(&hot.dx[row], Pointer(receiver + 0xD4), sizeof(float)) == 0 &&
        std::memcmp(&hot.dy[row], Pointer(receiver + 0xD8), sizeof(float)) == 0 &&
        std::memcmp(&hot.dz[row], Pointer(receiver + 0xDC), sizeof(float)) == 0;
    if (same_motion) ++adapter_interval.receiver_verify_skips;
    else {
        ++adapter_interval.receiver_full;
        if (!CaptureRow(state, row, receiver, dirty, true, nullptr)) return false;
    }
    ports->extended[row] = 1; if (result) *result = row; return true;
}
namespace {
bool CaptureCollisionRow(const BattleState& state, U row, bool source,
    BattleCollisionInput& a, BattleShapeParameters& parameters) {
    a = {}; parameters = {};
    U p; if (!ValidBinding(state, row, p)) return false; if (!p) return true;
    a.flags = At<U>(p, 0x38); a.exclusion = At<U>(p, 0x3C); a.team = At<U>(p, 0x44);
    a.mass = At<float>(p, 0x68); a.inverse = At<float>(p, 0x6C);
    a.sum_x = At<float>(p, 0x70); a.sum_z = At<float>(p, 0x74);
    a.absolute_x = At<float>(p, 0x78); a.absolute_z = At<float>(p, 0x7C);
    a.active = At<B>(p, 0x30); a.done = At<B>(p, 0x40); a.adjust = At<B>(p, 0x5C);
    a.fixed = At<B>(p, 0x66);
    const U shape = At<U>(p, 0x60); a.has_shape = shape != 0;
    if (shape && ((source && a.active && (a.flags & 3u)) || (a.active == 1 && !a.done))) {
        // Raw supported producer parameters; native shape identities stay private.
        std::memcpy(&parameters, Pointer(shape + 4), sizeof(parameters));
    }
    return true;
}
struct CollisionCaptureGather {
    const BattleState& state;
    BattleCollisionInput* input;
    BattleShapeParameters* shapes;
};
U __cdecl CaptureCollisionRange(void* context, U, U, U begin, U end) {
    auto& gather = *static_cast<CollisionCaptureGather*>(context);
    for (U row = begin; row < end; ++row) {
        const bool source = gather.input[row].has_shape != 0;
        if (!CaptureCollisionRow(gather.state, row, source, gather.input[row], gather.shapes[row])) return 1;
    }
    return 0;
}
} // namespace
bool CaptureBattleCollision(const BattleState& state, BattleCollisionInput* input, BattleShapeParameters* shapes,
    U capacity, BattleCollisionConstants& constants) noexcept {
    const auto count = state.TableCounts().entities;
    if (!activated || capacity < count || (count && (!input || !shapes))) return false;
    // Admission precedes every selected numerical/publication side effect.
    contacts = 0; contact_prepared = true;
    contact_open = kntwr_contact::BeginOwnedStage(contact_stage, Pointer(Model(manager_address)));
    if (!contact_open) return false;
    // BeginOwnedStage reads manager state and updates only contact diagnostics;
    // it invokes no native callback or pose/shape writer after CollisionPose was sealed.
    constants = {At<float>(V(0x1318038)), At<float>(V(0x1318048)), At<float>(V(0x1325CB8)),
        At<float>(V(0x1325D1C)), At<float>(V(0x1331B04)), At<float>(V(0x1335A50)),
        At<std::uint16_t>(V(0x150FBC4))};
    // Reuse the not-yet-captured boolean as owner-only source-membership scratch.
    // Registry presence alone is not a source occurrence.
    for (U row = 0; row < count; ++row) input[row].has_shape = 0;
    for (U occurrence = 0; occurrence < state.TableCounts().occurrences; ++occurrence) {
        const auto row = state.OccurrenceToSlot()[occurrence];
        if (row >= count) return false;
        input[row].has_shape = 1;
    }
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    // Borrow bit 2 only, preserving movement/association dirtiness in bits 0/1.
    for (U row = 0; row < count; ++row)
        ports->movement_dirty[row] = (ports->movement_dirty[row] & 3) | (input[row].has_shape ? 4 : 0);
#endif
    CollisionCaptureGather gather{state, input, shapes};
    const BattleScheduleRange range{0, count, &CaptureCollisionRange, &gather};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = ports->pool; request.partition_limit = ports->partitions;
    request.phases = &phase; request.phase_count = 1;
    if (ExecuteBattleSchedule(request).status != BattleScheduleStatus::Completed) return false;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    for (U row = 0; row < count; ++row) {
        BattleCollisionInput expected;
        BattleShapeParameters expected_shape;
        if (!CaptureCollisionRow(state, row, (ports->movement_dirty[row] & 4) != 0, expected, expected_shape) ||
            std::memcmp(&input[row], &expected, offsetof(BattleCollisionInput, has_shape) + sizeof(B)) != 0 ||
            std::memcmp(&shapes[row], &expected_shape, sizeof(expected_shape)) != 0)
            std::abort(); // K3: serial/lane disagreement is never a fallback.
    }
#endif
    return true;
}
bool RefineBattleCollisionShape(const BattleState& state, BattleIndex r, BattleIndex s, float dx, float dz, float rr, float rs, float& threshold) noexcept {
    U rp, sp; if (!ValidBinding(state, r, rp) || !ValidBinding(state, s, sp) || !rp || !sp) return false;
    const float original = threshold;
    if (!kntwr_contact::OwnedShapeThreshold(delta, threshold, At<U>(rp, 0x60), At<U>(sp, 0x60), dx, dz, rr, rs,
        At<std::uint16_t>(rp, 0x64), At<std::uint16_t>(sp, 0x64))) threshold = original;
    return true;
}
bool PublishBattleCollision(BattleState& state, BattleIndex row, const BattleCollisionOutput& output) noexcept {
    U p; if (!ValidBinding(state, row, p)) return false; if (!p) return true;
    At<float>(p, 0x70) = output.sum_x; At<float>(p, 0x74) = output.sum_z;
    At<float>(p, 0x78) = output.absolute_x; At<float>(p, 0x7C) = output.absolute_z;
    At<B>(p, 0x40) = output.processed; return true;
}
bool InteractBattleCollision(BattleState& state, BattleIndex r, BattleIndex s, float dx, float dz,
    bool different, U& native_callbacks) noexcept {
    native_callbacks = 0;
    U rp, sp; if (!ValidBinding(state, r, rp) || !ValidBinding(state, s, sp) || !rp || !sp) return false;
    if (!contact_prepared || !contact_open) return false;
    if (!At<B>(sp, 0x66) && (different || (At<U>(rp, 0x38) & 0x20))) {
        const float rx = At<float>(rp, 0x80), rz = At<float>(rp, 0x84);
        if (rx * dx + rz * dz > 0 || At<float>(sp, 0x84) * dz + At<float>(sp, 0x80) * dx < 0) {
            const float x = rx + At<float>(sp, 0x80), z = At<float>(sp, 0x84) + rz;
            const float rm = At<float>(rp, 0x68), sm = At<float>(sp, 0x68), inverse = 1.0f / (rm + sm);
            At<float>(rp, 0x80) = x * (rm * inverse); At<float>(rp, 0x84) = z * (rm * inverse);
            At<float>(sp, 0x80) = x * (sm * inverse); At<float>(sp, 0x84) = z * (sm * inverse);
            const U label = (std::max)(At<U>(rp, 0x88), At<U>(sp, 0x88)); At<U>(rp, 0x88) = At<U>(sp, 0x88) = label;
        }
    }
    ++contacts;
    kntwr_contact::Plan plan{}; kntwr_contact::Predict(contact_stage, plan, Pointer(rp), Pointer(sp));
    return kntwr_contact::Replay(contact_stage, plan, Pointer(rp), Pointer(sp), OriginalContact, nullptr, native_callbacks);
}
bool FinishBattleCollision(U manager) noexcept {
    if (!activated || manager != manager_address) return false;
    if (contact_open) { kntwr_contact::EndStage(contact_stage, contacts); contact_open = false; }
    return true;
}

namespace {
using ReturnWord = U (__thiscall*)(void*);
using ReturnByte = B (__thiscall*)(void*);
U Word(U p, U slot) {
    OpaqueMovementInteraction(MovementEpochSite::WordGetter);
    const U result = reinterpret_cast<ReturnWord>(At<U>(At<U>(p), slot))(Pointer(p));
    EstablishBattleFp(); return result;
}
B Byte(U p, U slot) {
    OpaqueMovementInteraction(MovementEpochSite::ByteGetter);
    const B result = reinterpret_cast<ReturnByte>(At<U>(At<U>(p), slot))(Pointer(p));
    EstablishBattleFp(); return result;
}
constexpr U kWrapper = 0x100, kDamped = 0x200, kSelector = 0x400, kClassWrapper = 0x800, kNativeAction = 0x1000, kDeferredOperands = 0x2000;
void CaptureMovementOperands(U p, BattleMovementResult& out) {
    out.x = At<float>(p, 0x48); out.y = At<float>(p, 0x4C); out.z = At<float>(p, 0x50);
    out.dx = At<float>(p, 0xD4); out.dy = At<float>(p, 0xD8); out.dz = At<float>(p, 0xDC);
    out.heading = At<std::uint16_t>(p, 0x64); out.turn = At<std::uint16_t>(p, 0xE0);
    out.sum_x = At<float>(p, 0x70); out.sum_z = At<float>(p, 0x74); out.absolute_x = At<float>(p, 0x78); out.absolute_z = At<float>(p, 0x7C);
    out.mass = At<float>(p, 0x68); out.inverse = At<float>(p, 0x6C);
    out.velocity_x = At<float>(p, 0x8C); out.velocity_y = At<float>(p, 0x90); out.velocity_z = At<float>(p, 0x94);
    out.feedback_x = out.feedback_z = 0;
    if (At<U>(p, 0x88) && At<B>(p, 0xEC) == 1) { out.feedback_x = At<float>(p, 0x80) - At<float>(p, 0xC0); out.feedback_z = At<float>(p, 0x84) - At<float>(p, 0xC4); }
    out.pivot_x = At<float>(p, 0xE4); out.pivot_z = At<float>(p, 0xE8);
    out.enabled = At<B>(p, 0x30) ? At<B>(p, 0xA1) : 0; out.airborne = At<B>(p, 0xB4); out.secondary = At<B>(p, 0xB5); out.feedback_enabled = At<B>(p, 0xD0);
    out.mode = (out.mode & ~0xFFu) | (out.airborne && !out.secondary ? 7u : 5u);
}
bool NumericalMover(U target) {
    return target == V(0x7F08F0) || target == V(0x7F0260) || target == V(0x62A290) || target == V(0x5B2CA0);
}
bool RunOwnerEnvironment(kntwr_env::WorkerContext& context, void* agent,
    const std::vector<U>& candidates, kntwr_env::Result& result) {
    const std::uint64_t token = kntwr_env::BeginOwned(context);
    if (!token) return false;
    bool success = false;
    __try { success = kntwr_env::EnvOwned(context, agent, candidates, result); }
    __finally {
        kntwr_env::EndOwned(context, token);
        // One locked read at the service boundary, including fault/false exits.
        const auto epoch = kntwr_env::OwnedMutationEpoch(context);
        const auto change = epoch - adapter_interval.env_epoch;
        adapter_interval.env_epoch = epoch;
        ports->movement_mutation_epoch += change;
        ports->movement_owner_epoch = ports->movement_mutation_epoch;
        if (change && ports->movement_open) {
            adapter_interval.bump[2] += change; adapter_interval.epoch_sites[11] += change;
            adapter_interval.fresh[5] += change;
            RecordMovementBump(false);
        }
        EstablishBattleFp();
    }
    return success;
}
const float* HeadingPair(std::uint16_t heading) {
    return ntw_formation_layout::NativeAngleTable(delta + 0x400000) + U(heading)*2;
}
void RollSelector(U p) { At<B>(p, 0x5ED) = At<B>(p, 0x5EC); At<B>(p, 0x5EC) = 0; }
void FinishWrapper(U p, std::uint16_t before) {
    const auto difference = static_cast<std::int16_t>(At<std::uint16_t>(p, 0x64) - before);
    At<float>(p, 0x150) = float(difference == -32768 ? 32768 : difference) * .00095873803f;
    const float vx = At<float>(p, 0x8C), vz = At<float>(p, 0x94);
    float speed;
    if (const U attachment = At<U>(p, 0x18)) {
        using Direction = const float* (__thiscall*)(void*, U);
        const U carrier = At<U>(attachment, 0x24);
        OpaqueMovementInteraction(MovementEpochSite::WrapperDirection);
        const auto* line = reinterpret_cast<Direction>(At<U>(At<U>(carrier), 0x2C))(Pointer(carrier), At<U>(p, 0x20));
        EstablishBattleFp();
        const float vx = At<float>(p, 0x8C), vy = At<float>(p, 0x90), vz = At<float>(p, 0x94);
        const float x = line[3] - line[0], y = line[4] - line[1], z = line[5] - line[2], length = x*x + y*y + z*z;
        speed = length > 0 ? (vy*y + vx*x + vz*z) / std::sqrt(length) : std::sqrt(vx*vx + vy*vy + vz*vz);
        At<float>(p, 0x14C) = speed;
    } else if (At<B>(p, 0x13D)) {
        At<float>(p, 0x14C) = speed = At<float>(p, 0x12C);
    } else {
        const auto heading = At<std::uint16_t>(p, 0x64);
        const float forward = At<float>(V(0x176CFF8), U(heading)*8)*vx + At<float>(V(0x176CFFC), U(heading)*8)*vz;
        speed = std::sqrt(vx*vx + vz*vz);
        if (!At<B>(p, 0x18C) && ((At<U>(p, 0x110) & 0x2000) || (!At<B>(p, 0x175) && !At<B>(p, 0x176)))) {
            using Predicate = B (__thiscall*)(void*);
            if (!reinterpret_cast<Predicate>(V(0x814AA0))(Pointer(p))) speed = forward;
            else {
                float target[3]; using Transform = float* (__thiscall*)(void*, float*);
                reinterpret_cast<Transform>(V(0x80E9D0))(Pointer(p + 0x160), target);
                const float x = target[0] - At<float>(p, 0x48), z = target[2] - At<float>(p, 0x50), length = x*x + z*z;
                if (length > 0) speed = (x*vx + z*vz) / std::sqrt(length);
            }
        }
        At<float>(p, 0x14C) = forward;
    }
    At<float>(p, 0x194) = speed > 0 ? speed : 0;
    if (!(At<float>(p, 0x14C) > 0)) At<float>(p, 0x14C) = 0;
    At<B>(p, 0x18C) = 0;
}
void StageSelector(U p) {
    if (At<B>(p, 0xA3)) return;
    OpaqueMovementInteraction(MovementEpochSite::Selector);
    // The native singleton is a capability service, not a second simulation
    // authority. Preserve its compiler TLS once protocol and exact receiver.
    const U guard = V(0x14DCBA0), service = V(0x14DCB30);
    // Completed epochs may be negative; use the native per-thread epoch test.
    const U tls_array = static_cast<U>(__readfsdword(0x2C));
    const U tls_block = At<U>(tls_array + 4u * At<U>(V(0x1841BB8)));
    if (At<std::int32_t>(tls_block, 8) < At<std::int32_t>(guard)) {
        using Once = void (__cdecl*)(void*);
        reinterpret_cast<Once>(V(0x126DF40))(Pointer(guard));
        if (At<std::int32_t>(guard) == -1) {
            Call(V(0x7E3980), service);
            using AtExit = int (__cdecl*)(void (__cdecl*)());
            reinterpret_cast<AtExit>(V(0x126E299))(reinterpret_cast<void (__cdecl*)()>(V(0x12E5BF0)));
            reinterpret_cast<Once>(V(0x126DEF6))(Pointer(guard));
        }
    }
    using Register = void (__thiscall*)(void*, void*);
    reinterpret_cast<Register>(V(0x7FC120))(Pointer(service), Pointer(p));
    Call(V(0x8057F0), service); Call(V(0x7F7140), service);
}
void PublishChildren(const BattleState& battle, U p) {
    U cursor = At<U>(p, 0x670);
    while (cursor != At<U>(p, 0x670) + 4u * At<U>(p, 0x66C)) {
        const U child = At<U>(cursor), state = At<U>(p, 0x224);
        if (state != 8) {
            const bool bounded = BoundMovementChildren(battle, child);
            OpaqueMovementInteraction(MovementEpochSite::Children, bounded);
            using ReadHeading = std::uint16_t* (__thiscall*)(void*, std::uint16_t*);
            using SetPose = void (__thiscall*)(void*, const float*, U);
            std::uint16_t temporary{}, heading{}, relative{}; float position[3];
            if (state == 9) {
                U transform[5]{}; using Relative = void* (__thiscall*)(void*, void*, void*);
                reinterpret_cast<Relative>(V(0x5BE800))(Pointer(p), transform, Pointer(child));
                EstablishBattleFp();
                if (BattleProbeTimingActive()) CountMovementCallee(At<U>(At<U>(child), 0xD8));
                const auto child_heading = *reinterpret_cast<ReadHeading>(At<U>(At<U>(child), 0xD8))(Pointer(child), &temporary);
                EstablishBattleFp();
                if (BattleProbeTimingActive()) CountMovementCallee(V(0x5BE5A0));
                reinterpret_cast<ReadHeading>(V(0x5BE5A0))(Pointer(p), &relative);
                EstablishBattleFp();
                heading = static_cast<std::uint16_t>(child_heading + relative);
                using Transform = float* (__thiscall*)(void*, float*);
                reinterpret_cast<Transform>(V(0x80E9D0))(transform, position);
                EstablishBattleFp();
            } else {
                if (BattleProbeTimingActive()) CountMovementCallee(At<U>(At<U>(child), 0xD8));
                heading = static_cast<std::uint16_t>(*reinterpret_cast<ReadHeading>(At<U>(At<U>(child), 0xD8))(Pointer(child), &temporary) + At<std::uint16_t>(p, 0x64));
                EstablishBattleFp();
                if (BattleProbeTimingActive()) CountMovementCallee(At<U>(At<U>(child), 0xD8));
                relative = static_cast<std::uint16_t>(*reinterpret_cast<ReadHeading>(At<U>(At<U>(child), 0xD8))(Pointer(child), &temporary) + At<std::uint16_t>(p, 0x64));
                EstablishBattleFp();
                const auto* rotation = HeadingPair(relative); const float sine = rotation[0], cosine = rotation[1];
                const float x = At<float>(V(0x1451420)), y = At<float>(V(0x1451424)), z = At<float>(V(0x1451428));
                position[0] = x*cosine + z*sine + At<float>(p, 0x48);
                position[1] = At<float>(p, 0x4C) + y;
                position[2] = At<float>(p, 0x50) + (z*cosine - x*sine);
            }
            if (BattleProbeTimingActive()) CountMovementCallee(At<U>(At<U>(child), 4));
            reinterpret_cast<SetPose>(At<U>(At<U>(child), 4))(Pointer(child), position, heading);
            EstablishBattleFp();
        }
        cursor += 4; // native reloads the live end after every callback, retaining this absolute cursor
    }
}
void MirrorMovement(const BattleOutputSoA& output, U row, U p) {
    output.x[row] = At<float>(p, 0x48); output.y[row] = At<float>(p, 0x4C); output.z[row] = At<float>(p, 0x50);
    output.headings[row] = At<std::uint16_t>(p, 0x64); output.extent[row] = At<float>(p, 0x54);
    output.radius[row] = At<float>(p, 0x58); output.active[row] = At<B>(p, 0x30); output.inserted[row] = At<U>(p, 0xAC) != 0;
    output.states[row] = At<U>(p, 0x34);
    output.dx[row] = At<float>(p, 0xD4); output.dy[row] = At<float>(p, 0xD8); output.dz[row] = At<float>(p, 0xDC);
}
}

namespace {
bool OrderedMovementRecord(U p) {
    if (!At<B>(p, 0x30)) return false;
    const U target = At<U>(At<U>(p), 0x10);
    if (!NumericalMover(target) || target == V(0x5B2CA0)) return true;
    if (At<U>(At<U>(p), 0x74) != V(0x64C780) || At<U>(p, 0x10) || At<U>(p, 0x18) || At<B>(p, 0xF0))
        return true;
    if (!At<B>(p, 0xA1)) return target == V(0x62A290) && !At<B>(p, 0xA3);
    if (!ports || !activated) return true;
    const U model = Model(manager_address);
    if (!model || (At<B>(p, 0xB4) && At<B>(p, 0xB5) && At<U>(model, 0xE0))) return true;
    // Ordering classifies owner staging only. A later opaque mutation authenticates
    // each unpublished mover's own inputs; it never restarts this sweep.
    if (target == V(0x62A290) && !At<B>(p, 0xA3)) return true;
    return false;
}
bool MovementUsesExtended67C(U table) {
    const U resolve = At<U>(table, 0x3C), environment = At<U>(table, 0x50);
    return (resolve == V(0x62A620) || resolve == V(0x5B77A0) ||
        environment == V(0x62A620) || environment == V(0x5B77A0)) &&
        (At<U>(table, 0xE8) == V(0x5DB820) || At<U>(table, 0xEC) == V(0x5DB820) ||
            At<U>(table, 0xF0) == V(0x5DB820));
}
template<class Hasher>
Hasher MovementOwnSourceHash(U record) {
    Hasher authentication;
    authentication.Word(record);
    if (!record) return authentication;
    const B active = At<B>(record, 0x30);
    authentication.Word(active);
    // Inactive actions read only their latch and never publish mover stores.
    // They may be short collision-prefix records, not 0x200-byte movers.
    if (!active) return authentication;
    const U table = At<U>(record);
    // +4/+8 and +98 are intrusive links rewritten by neighboring relinks, not
    // numerical inputs. Only the closed 54E920 getter consumes the +4 byte.
    authentication.Bytes(Pointer(record), sizeof(U));
    if (At<U>(table, 0x3C) == V(0x54E920) || At<U>(table, 0x50) == V(0x54E920))
        authentication.Bytes(Pointer(record + 4), sizeof(B));
    authentication.Bytes(Pointer(record + 0xC), 0x98 - 0xC);
    authentication.Bytes(Pointer(record + 0x9C), 0x200 - 0x9C);
    if (MovementUsesExtended67C(table)) authentication.Bytes(Pointer(record + 0x67C), sizeof(U));
    if (At<U>(table, 0x10) == V(0x62A290)) {
        authentication.Bytes(Pointer(record + 0x5EC), sizeof(B));
        if (At<B>(record, 0xEC) != 1) {
            const U artillery = At<U>(record, 0x628);
            authentication.Word(artillery);
            if (artillery) authentication.Bytes(Pointer(record + 0x62C), sizeof(U));
        }
    }
    // Borrowed model, geometry, shape, attachment and unit contents are the
    // sealed-sweep snapshot. Their row-owned pointers are inside this prefix.
    return authentication;
}
MovementInputAuth MovementOwnSourceAuth(U record) {
    return MovementOwnSourceHash<MovementInputHasher>(record).Finish();
}
void CaptureMovementAuthentication(MovementPublication& publication, U record) {
    publication.authentication = MovementOwnSourceAuth(record);
    #if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    publication.legacy_authentication = MovementOwnSourceHash<LegacyMovementInputHasher>(record);
    #endif
}
const MovementWord* GatheredMovementWord() {
    if (!ports || ports->movement_cursor < ports->movement_gather_begin ||
        ports->movement_cursor >= ports->movement_gather_end) return nullptr;
    return ports->movement_words + (ports->movement_cursor - ports->movement_gather_begin) / 4;
}
bool MovementWordFresh(const MovementWord* word) {
    // I3/I4: an unbounded event invalidates every row; absent/new identities
    // never inherit a clean byte from the slot previously stored there.
    return word && word->row != kNoBattleIndex && word->row < ports->entity_capacity &&
        ports->movement_gather_epoch == ports->movement_owner_epoch && !(ports->movement_dirty[word->row] & 1);
}
const MovementWord* CurrentMovementWord() {
    const auto* word = GatheredMovementWord();
    // A duplicate already has owner stores; its caller will exact-redo it. Its
    // preview must likewise use live NeedsFull rather than pre-commit metadata.
    return MovementWordFresh(word) && ports->movement_battle &&
        ports->movement_battle->LatestOccurrence()[word->row] == kNoBattleIndex ? word : nullptr;
}
bool BeginMovementGather(const BattleState& state, U& count) {
    if (!ports || !ports->movement_open || state.InputsSealed() || !ports->movement_words ||
        ports->movement_end < ports->movement_cursor || ((ports->movement_end - ports->movement_cursor) & 3)) return false;
    count = (ports->movement_end - ports->movement_cursor) / 4;
    if (count > ports->occurrence_capacity) return false;
    ports->movement_gather_begin = ports->movement_cursor;
    ports->movement_gather_end = ports->movement_end;
    // Clear only gather marks; association dirtiness survives until its capture.
    for (U row = 0; row < ports->entity_capacity; ++row) ports->movement_dirty[row] &= B(2);
    ports->movement_gather_epoch = BattleMovementAdapter{}.MovementMutationEpoch();
    ports->movement_owner_epoch = ports->movement_gather_epoch;
    return true;
}
void ReadMovementWord(const BattleState& state, U cursor, MovementWord& word) {
    word = {}; word.row = kNoBattleIndex;
    CaptureGather gather{state, &word.capture, cursor, state.CaptureFields(), kntwr_brain_hot_step::Entry()};
    // Reuse the capture ownership fence before extended association dereferences.
    GatherWords(&gather, 0, 0, 0, 1);
    word.record = At<U>(cursor);
    if (!word.record) return;
    word.row = BattleIdentityFindCurrent(state, word.capture.serial);
    if (word.row != kNoBattleIndex && state.Bindings()[word.row].record != Pointer(word.record))
        word.row = kNoBattleIndex;
    word.target = At<U>(At<U>(word.record), 0x10);
    if (At<B>(word.record, 0x30)) {
        word.capture.meta |= kMovementActive;
        word.extent_target = At<U>(At<U>(word.record), 0x74);
    }
    if (OrderedMovementRecord(word.record)) word.capture.meta |= kMovementOrdered;
    if (MovementCaptureNeedsFull(state, word.row, word.record)) word.capture.meta |= kMovementFull;
}
U __cdecl GatherMovementRange(void* context, U, U, U begin, U end) {
    const auto& state = *static_cast<const BattleState*>(context);
    for (U i = begin; i < end; ++i)
        ReadMovementWord(state, ports->movement_gather_begin + i * 4, ports->movement_words[i]);
    return 0;
}
bool MovementAuthenticationAccepted(U record, const MovementPublication& publication) {
    const bool accepted = MovementOwnSourceAuth(record) == publication.authentication;
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    const bool legacy_accepted = MovementOwnSourceHash<LegacyMovementInputHasher>(record) ==
        publication.legacy_authentication;
    ++auth_qualification_counts.compared;
    if (accepted) ++auth_qualification_counts.accepted;
    else ++auth_qualification_counts.refused;
    if (accepted != legacy_accepted) {
        ++auth_qualification_counts.diverged;
        std::abort();
    }
#endif
    return accepted;
}
bool AuditFreshMovementWord(const BattleState& state, const MovementWord& word,
    const MovementPublication* publication = nullptr) {
#if !defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!BattleProbeTimingActive()) return true;
#endif
    MovementWord live;
    ReadMovementWord(state, ports->movement_cursor, live);
    MovementWord expected = word;
    if (publication) {
        // Owner admission may have fulfilled NeedsFull; it cannot change the
        // native word, its ordering classification, or any numerical input.
        expected.capture.meta &= ~kMovementFull;
        live.capture.meta &= ~kMovementFull;
    }
    const bool equal = std::memcmp(&expected, &live, sizeof(live)) == 0;
    if (!equal) ++adapter_interval.fresh[4];
    bool accepted = true;
    if (publication) {
        accepted = live.record == word.record &&
            MovementAuthenticationAccepted(word.record, *publication);
        if (!accepted) ++adapter_interval.fresh[3];
    }
    // K1: never silently turn a false-fresh oracle hit into exact fallback.
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    if (!equal || !accepted) std::abort();
#endif
    return equal && accepted;
}
} // namespace
// Private bridge to the movement census owner; not a lane-facing adapter API.
std::uint64_t MovementPeekNeedsFullQpc() noexcept { return movement_peek_needsfull_qpc; }
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
BattleMovementAuthQualification QualifyBattleMovementAuth(U record) noexcept {
    const auto current = MovementOwnSourceAuth(record);
    const auto legacy = MovementOwnSourceHash<LegacyMovementInputHasher>(record);
    return {{current.words[0], current.words[1], current.words[2], current.words[3]},
        {legacy.first, legacy.second}};
}
BattleMovementAuthQualificationCounts QualifyBattleMovementAuthCounts() noexcept {
    return auth_qualification_counts;
}
bool QualifyBattleMovementNeedsFull(const BattleState& state, BattleIndex row, U record,
    bool& optimized, bool& full) noexcept {
    if (!ports || !ports->extended || !record || row >= state.TableCounts().entities) return false;
    optimized = MovementCaptureNeedsFullImpl<false>(state, row, record);
    full = MovementCaptureNeedsFullImpl<true>(state, row, record);
    return true;
}
bool QualifyBattleMovementChildren(const BattleState& state, U child) noexcept {
    if (!ports || !ports->movement_open || !child) return false;
    const bool bounded = BoundMovementChildren(state, child);
    OpaqueMovementInteraction(MovementEpochSite::Children, bounded);
    return bounded;
}
bool QualifyBattleMovementVirtual(const BattleState& state, U receiver, U slot) noexcept {
    if (!ports || !ports->movement_open || ports->movement_battle != &state || !receiver) return false;
    const bool bounded = BoundMovementVirtual(receiver, slot, At<U>(At<U>(receiver), slot));
    OpaqueMovementInteraction(MovementEpochSite::Virtual, bounded);
    return bounded;
}
bool QualifyBattleMovementRowDirty(BattleIndex row) noexcept {
    return ports && row < ports->entity_capacity && (ports->movement_dirty[row] & 1) != 0;
}
BattleMovementFreshQualificationCounts QualifyBattleMovementFreshCounts() noexcept {
    const auto* values = adapter_interval.fresh;
    return {values[0], values[1], values[2], values[3], values[4], values[5]};
}
BattleCaptureDeltaCounts QualifyBattleCaptureDeltaCounts() noexcept {
    return adapter_interval.capture_delta;
}
void QualifyBattleCaptureForceFull(bool value) noexcept { capture_force_full = value; }
bool QualifyBattleCapturePrefix(BattleState& state, U dirty) noexcept {
    return ports && !state.InputsSealed() && state.PhaseActive() &&
        state.CanCapture(dirty) && CapturePrefixes(state, dirty);
}
void QualifyBattleCaptureMirror(const BattleState& state, BattleIndex row) noexcept {
    if (!AdapterStateFits(state) || row >= state.TableCounts().entities || row >= ports->entity_capacity ||
        !state.IdentityPresent()[row] || !state.NativeModelTick()) return;
    ports->mirrored_record[row] = Address(state.Bindings()[row].record);
    ports->mirrored_incarnation[row] = state.Hot().ids[row].incarnation;
    ports->mirrored_tick[row] = static_cast<U>(state.NativeModelTick() - 1);
}
bool QualifyBattleCaptureAdmission(BattleState& state, const U* records, const U* serials, U count) noexcept {
    if (!AdapterStateFits(state) || count > ports->occurrence_capacity || (count && (!records || !serials)) ||
        state.InputsSealed() || !state.PhaseActive()) return false;
    for (U i = 0; i < count; ++i)
        ports->admission[i] = {records[i], records[i] ? serials[i] : 0u, kNoBattleIndex, 0};
    for (U lane = 0; lane < 32; ++lane) {
        U begin, end; LogicalBounds(count, lane, begin, end);
        CompareAdmissionRange(state, lane, begin, end);
    }
    ports->admission_valid = false;
    if (!BattleIdentityBeginCapture(state)) return false;
    IdentityCaptureScope identity_capture_scope{state};
    if (!RetainAdmission(state, count) || !BattleIdentityFinishRetention(state)) return false;
    std::fill_n(ports->extended, ports->entity_capacity, B{0});
    U occurrences;
    if (!ObserveAdmission(state, count, true, occurrences) || !BattleIdentityEndCapture(state)) return false;
    SaveAdmission(state, count);
    return true;
}
bool QualifyBattleCaptureAssociation(BattleState& state, BattleIndex row, const U* words, bool dirty) noexcept {
    if (!AdapterStateFits(state) || !words || row >= state.TableCounts().entities || row >= ports->entity_capacity ||
        state.InputsSealed() || !state.PhaseActive() || !state.IdentityPresent()[row]) return false;
    CaptureWord word{};
    word.attachment = words[0]; word.platform = words[1]; word.foreign = words[2];
    word.unit = words[3]; word.artillery = words[4]; word.formation = words[5];
    if (dirty) ports->movement_dirty[row] |= 2;
    return CaptureAssociations(state, row, word, true);
}
#endif

bool BattleMovementAdapter::BeginMovement(BattleState& state, U manager) const noexcept {
    if (!ports || ports->movement_open || !manager || (activated && manager != manager_address) || state.InputsSealed() ||
        !state.PhaseActive() || state.Phase() != BattlePhase::Movement || !state.SetOccurrenceCount(0)) return false;
    std::fill_n(state.LatestOccurrence(), state.Capacity().persistent_entities, kNoBattleIndex);
    movement_peek_needsfull_qpc = 0;
    ports->movement_manager = manager; ports->movement_cursor = At<U>(manager, 0x264);
    ports->movement_end = ports->movement_cursor + 4u*At<U>(manager, 0x260);
    ports->movement_gather_begin = ports->movement_gather_end = 0;
    ports->movement_counts = {};
    ports->movement_battle = &state;
    ports->movement_owner_epoch = MovementMutationEpoch();
    adapter_interval.env_epoch = kntwr_env::OwnedMutationEpoch(ports->environment);
    adapter_interval.resolve_epoch = kntwr_resolve::OwnedMutationEpoch(ports->resolve);
    if (BattleProbeTimingActive()) {
        adapter_interval.bump[0] = adapter_interval.bump[1] = At<U>(manager, 0x260);
        adapter_interval.first_any = adapter_interval.first_unbounded = false;
    }
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
    auth_qualification_counts = {};
#endif
    ports->movement_open = true;
    return true;
}
bool BattleMovementAdapter::GatherMovementWords(const BattleState& state) const noexcept {
    U count; if (!BeginMovementGather(state, count)) return false;
    const MovementPeekNeedsFullTimer timer;
    const BattleScheduleRange range{0, count, &GatherMovementRange, const_cast<BattleState*>(&state)};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = ports->pool; request.partition_limit = kBattleScheduleMaxPartitions;
    request.phases = &phase; request.phase_count = 1;
    return ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed;
}
BattleMovementCommitCounts BattleMovementAdapter::MovementCommitCounts() const noexcept {
    return ports ? ports->movement_counts : BattleMovementCommitCounts{};
}
bool BattleMovementAdapter::PeekMovement(const BattleState& state, bool& finished, bool& ordered,
    BattleIndex& existing_row) const noexcept {
    if (!ports || !ports->movement_open || state.InputsSealed()) return false;
    for (;;) {
        // F2: one epoch snapshot per owner iteration, shared by Peek, capture and commit.
        ports->movement_owner_epoch = MovementMutationEpoch();
        if (ports->movement_cursor >= ports->movement_end) break;
        if ((ports->movement_end - ports->movement_cursor) % 4 != 0) return false;
        const auto* word = CurrentMovementWord();
        if (word ? word->record != 0 : At<U>(ports->movement_cursor) != 0) break;
        AdvanceMovement();
    }
    finished = ports->movement_cursor >= ports->movement_end; ordered = false; existing_row = kNoBattleIndex;
    if (finished) return true;
    if (const auto* word = CurrentMovementWord()) {
        if (!AuditFreshMovementWord(state, *word)) return false;
        // Earlier owner admissions may have created this serial after the gather.
        existing_row = word->row == kNoBattleIndex ? BattleIdentityFindCurrent(state, word->capture.serial) : word->row;
        ordered = (word->capture.meta & (kMovementOrdered | kMovementFull)) != 0;
        return true;
    }
    const U record = At<U>(ports->movement_cursor);
    const auto row = BattleIdentityFindCurrent(state, At<U>(record, 0x2C));
    existing_row = row; // drain a semantic pending row before native binding replacement
    ordered = OrderedMovementRecord(record) || MovementCaptureNeedsFull(state, row, record);
    return true;
}
bool BattleMovementAdapter::CaptureMovementOccurrence(BattleState& state, U occurrence,
    BattleIndex existing_row, bool ordered) const noexcept {
    if (!ports || !ports->movement_open || state.InputsSealed() || occurrence != state.TableCounts().occurrences ||
        ports->movement_cursor == ports->movement_end) return false;
    const auto* word = CurrentMovementWord();
    const U record = word ? word->record : At<U>(ports->movement_cursor);
    U dirty = 0;
    if (word) {
        if (word->capture.meta & kMovementFull) dirty = kBattleFieldAll;
    } else if (ordered && record) {
        const MovementPeekNeedsFullTimer timer;
        if (MovementCaptureNeedsFull(state, existing_row, record)) dirty = kBattleFieldAll;
    }
    BattleIndex row;
    if (!record) return false;
    if (word) {
        const U serial = At<U>(record, 0x2C);
        if (serial != word->capture.serial || !BattleIdentityEnsure(state, serial, Pointer(record), &row) ||
            row >= ports->entity_capacity || !CaptureRow(state, row, record, dirty, true, &word->capture)) return false;
        ports->extended[row] = 1;
    } else if (!CaptureBattleReceiver(state, record, dirty, &row)) return false;
    const auto parent = ports->parent[row];
    const auto parent_occurrence = parent != kNoBattleIndex ? state.LatestOccurrence()[parent] : kNoBattleIndex;
    const U source_ordinal = (ports->movement_cursor - At<U>(ports->movement_manager, 0x264)) / 4;
    if (!state.AppendOccurrence(row, source_ordinal, parent_occurrence)) return false;
    return true;
}
void BattleMovementAdapter::AdvanceMovement() const noexcept {
    if (!ports || !ports->movement_open) return;
    ObserveMovementEpochs();
    // Stock traversal keeps the committed absolute cursor, even when a callback
    // rebases/edits the list. Only its live end is refreshed before the next visit.
    ports->movement_cursor += 4;
    ports->movement_end = At<U>(ports->movement_manager, 0x264) + 4u*At<U>(ports->movement_manager, 0x260);
}
std::uint64_t BattleMovementAdapter::MovementMutationEpoch() const noexcept {
    return ports ? ports->movement_mutation_epoch : 0;
}
bool BattleMovementAdapter::CaptureOccurrence(const BattleState& state, U occurrence, BattleMovementResult& out) const noexcept {
    if (!state.InputsSealed() || occurrence >= state.TableCounts().occurrences) return false;
    out = {}; out.row = state.OccurrenceToSlot()[occurrence]; out.occurrence = occurrence;
    U p; if (!ValidBinding(state, out.row, p) || !p) return false;
    const U target = At<U>(At<U>(p), 0x10);
    if (!NumericalMover(target)) {
        out.mode = kNativeAction; out.fields = kBattleFieldLifecycle | kBattleFieldPose;
        return true;
    }
    if (At<B>(p, 0x30) && target == V(0x5B2CA0) && At<U>(p, 0x688)) {
        OpaqueMovementInteraction(MovementEpochSite::ClassPrepare); Call(V(0x5F3040), p);
    }
    if (target == V(0x62A290) || target == V(0x5B2CA0)) out.mode |= kSelector;
    if (target == V(0x5B2CA0)) out.mode |= kClassWrapper;
    if (target == V(0x7F0260) || ((out.mode & kSelector) &&
        (At<B>(p, 0xEC) == 1 || (At<U>(p, 0x628) && At<U>(p, 0x62C) == 4)))) out.mode |= kWrapper;
    if (At<U>(At<U>(p), 0x74) != V(0x64C780)) out.mode |= kDeferredOperands;
    else CaptureMovementOperands(p, out);
    out.fields = kBattleFieldPose | kBattleFieldMotion | kBattleFieldLifecycle;
    return true;
}
bool BattleMovementAdapter::ComputeOccurrence(const BattleState&, const BattleMovementResult& input,
    const BattleMovementResult*, const BattleMovementResult*, BattleMovementResult& out) const noexcept {
    out = input;
    if (out.mode & kDeferredOperands) return true;
    if (!out.enabled) return true;
    if (!out.airborne) {
        out.dx = out.sum_x*.1f + out.dx; out.dz = out.sum_z*.1f + out.dz;
        const float sum = out.sum_z*out.sum_z + out.sum_x*out.sum_x;
        if (sum > 0) {
            const float ratio = std::sqrt(out.absolute_x*out.absolute_x + out.absolute_z*out.absolute_z) / std::sqrt(sum);
            if (ratio > 3) {
                if (out.feedback_enabled) { const float scale = (std::max)(.1f, 3.0f/ratio); out.dx *= scale; out.dz *= scale; }
                out.feedback_x = out.feedback_z = 0; out.mode |= kDamped;
            }
        }
        out.dx = out.inverse*.1f*out.feedback_x*.7f + out.dx; out.dz += out.inverse*.1f*out.feedback_z*.7f;
    } else if (!out.secondary) {
        out.dx = out.velocity_x*.1f + out.dx; out.dz = out.velocity_z*.1f + out.dz; out.dy += (out.velocity_y - .98f)*.1f;
    }
    if (out.pivot_x*out.pivot_x + out.pivot_z*out.pivot_z > 0 && out.turn) {
        const auto* before = HeadingPair(out.heading); const auto* after = HeadingPair(static_cast<std::uint16_t>(out.heading + out.turn));
        const float sb = before[0], cb = before[1], sa = after[0], ca = after[1];
        out.dx += (cb*out.pivot_x + sb*out.pivot_z) - (sa*out.pivot_z + ca*out.pivot_x);
        out.dz += (cb*out.pivot_z - sb*out.pivot_x) - (ca*out.pivot_z - sa*out.pivot_x);
    }
    const float length = out.dx*out.dx + out.dz*out.dz;
    if (length > 4) { const float scale = 2/std::sqrt(length); out.dx *= scale; out.dy *= scale; out.dz *= scale; }
    return true;
}
namespace {
bool FinishPureWrapper(U p, std::uint16_t before) {
    const auto difference = static_cast<std::int16_t>(At<std::uint16_t>(p, 0x64) - before);
    At<float>(p, 0x150) = float(difference == -32768 ? 32768 : difference) * .00095873803f;
    const float vx = At<float>(p, 0x8C), vz = At<float>(p, 0x94);
    float speed;
    if (At<B>(p, 0x13D)) At<float>(p, 0x14C) = speed = At<float>(p, 0x12C);
    else {
        const auto heading = At<std::uint16_t>(p, 0x64);
        const float forward = At<float>(V(0x176CFF8), U(heading)*8)*vx + At<float>(V(0x176CFFC), U(heading)*8)*vz;
        speed = std::sqrt(vx*vx + vz*vz);
        if (!At<B>(p, 0x18C) && ((At<U>(p, 0x110) & 0x2000) || (!At<B>(p, 0x175) && !At<B>(p, 0x176)))) {
            // Closed 814AA0 -> 45C190: the latter reads singleton+5C only.
            const bool predicate = At<B>(V(0x150FBA4)) || (At<B>(p, 0x1C) & 0x40) || At<B>(p, 0x22) == 1;
            if (!predicate) speed = forward;
            else {
                // 80E9D0 is a three-word copy without a foreign frame. Its
                // foreign-transform arm remains an exact ordered owner call.
                if (At<U>(p, 0x170)) return false;
                const float x = At<float>(p, 0x160) - At<float>(p, 0x48), z = At<float>(p, 0x168) - At<float>(p, 0x50);
                const float length = x*x + z*z;
                if (length > 0) speed = (x*vx + z*vz) / std::sqrt(length);
            }
        }
        At<float>(p, 0x14C) = forward;
    }
    At<float>(p, 0x194) = speed > 0 ? speed : 0;
    if (!(At<float>(p, 0x14C) > 0)) At<float>(p, 0x14C) = 0;
    At<B>(p, 0x18C) = 0;
    return true;
}
bool PrepareMovementPublication(const BattleState& state, U occurrence, MovementLane& lane,
    BattleMovementResult& result, MovementPublication& publication) {
    publication = {}; publication.state = MovementPublicationState::Refused;
    const auto& word = ports->movement_words[occurrence];
    result = {}; result.row = word.row; result.occurrence = occurrence;
    const U native = word.record;
    publication.native = native;
    if (!native || !(word.capture.meta & kMovementActive)) {
        CaptureMovementAuthentication(publication, native);
        publication.state = MovementPublicationState::Ready;
        return true;
    }
    const U target = word.target;
    if (!activated || !NumericalMover(target) || target == V(0x5B2CA0) ||
        word.extent_target != V(0x64C780) || At<U>(native, 0x10) || At<U>(native, 0x18)) return true;
    CaptureMovementAuthentication(publication, native);
    if (target == V(0x62A290)) result.mode |= kSelector;
    if (target == V(0x7F0260) || ((result.mode & kSelector) &&
        (At<B>(native, 0xEC) == 1 || (At<U>(native, 0x628) && At<U>(native, 0x62C) == 4)))) result.mode |= kWrapper;
    CaptureMovementOperands(native, result);
    result.fields = kBattleFieldPose | kBattleFieldMotion | kBattleFieldLifecycle;
    if (!BattleMovementAdapter{}.ComputeOccurrence(state, result, nullptr, nullptr, result)) return false;
    __declspec(align(16)) unsigned char copy[0x680];
    // Exactly the existing LOCO prefix closure, not a 0x680 copy per action.
    std::memcpy(copy, Pointer(native), 0x200);
    const U p = Address(copy), model = Model(manager_address);
    At<U>(p, 0x67C) = 0;
    if (MovementUsesExtended67C(At<U>(native)))
        At<U>(p, 0x67C) = At<U>(native, 0x67C);
    if (!model) return false;
    const auto before = At<std::uint16_t>(p, 0x64);
    publication.active = 1; publication.mode = result.mode; publication.enabled = result.enabled;
    publication.selector_latch = (result.mode & kSelector) ? At<B>(native, 0x5EC) : 0;
    publication.wrapper_previous = At<float>(p, 0x194);
    if (result.mode & kWrapper) {
        At<float>(p, 0x190) = At<float>(p, 0x194); At<float>(p, 0x1A4) = 1;
        At<std::uint16_t>(p, 0x174) = 0; At<B>(p, 0x176) = At<B>(p, 0x199) = 0;
    }
    // Byte-authenticated 64C780: the 9..17 switch loads these two stock floats,
    // with FLD1 in its default arm. Keep the native multiply's float rounding.
    const U order = At<U>(p, 0x1D8);
    const float extent = order == 9 || order == 15 || order == 17 ? At<float>(V(0x1318038)) :
        order == 11 ? At<float>(V(0x131A7B0)) : 1.0f;
    publication.flags_before = At<U>(p, 0x34);
    At<U>(p, 0x38) = publication.flags_before;
    At<float>(p, 0x54) = extent * At<float>(p, 0xA4);
    publication.extent = At<float>(p, 0x54);
    publication.feedback_previous_x = At<float>(p, 0x80); publication.feedback_previous_z = At<float>(p, 0x84);
    publication.feedback_x = result.feedback_x; publication.feedback_z = result.feedback_z;
    const U feedback_count = At<U>(p, 0x88);
    publication.feedback_count = feedback_count ? feedback_count - 1 : 0;
    publication.c0 = At<float>(p, 0xD4)*At<float>(p, 0x68)*10;
    publication.c4 = At<float>(p, 0xDC)*At<float>(p, 0x68)*10;
    if (result.enabled) {
        At<float>(p, 0xD4) = result.dx; At<float>(p, 0xD8) = result.dy; At<float>(p, 0xDC) = result.dz;
        At<B>(p, 0xB6) = (result.mode & kDamped) != 0;
        if (result.mode & kDamped)
            publication.feedback_previous_x = publication.feedback_previous_z = publication.feedback_x = publication.feedback_z = 0;
        for (auto& output : lane.sweep.work.output) output.clear();
        U headers[3][6]{}; void* scratch[3]{headers[0], headers[1], headers[2]};
        const bool moving = result.dx*result.dx + result.dy*result.dy + result.dz*result.dz > 0;
        At<U>(p, 0x98) = 0; // the owner unlink's sole participant-side input effect
        if (moving) {
            const float radius = At<float>(p, 0x58), x = At<float>(p, 0x48), z = At<float>(p, 0x50);
            const float dx = At<float>(p, 0xD4), dz = At<float>(p, 0xDC);
            const kntwr_sweep::Aabb box{
                x + (std::min)({0.f, dx, -dz, dz}) - radius,
                z + (std::min)({0.f, dz, -dx, dx}) - radius,
                x + (std::max)({0.f, dx, -dz, dz}) + radius,
                z + (std::max)({0.f, dz, -dx, dx}) + radius};
            if (!kntwr_sweep::WorkerSweep(lane.sweep, copy, native, scratch, box, result.mode & 0xFF)) return true;
            B resolved{};
            if (!kntwr_resolve::WorkerResolve(lane.resolve, copy, native, scratch,
                {box.minX, box.minZ, box.maxX, box.maxZ}, resolved)) return true;
            if (resolved) At<B>(p, 0xB6) = 1;
            At<float>(p, 0x48) += At<float>(p, 0xD4); At<float>(p, 0x4C) += At<float>(p, 0xD8);
            At<float>(p, 0x50) += At<float>(p, 0xDC);
        }
        const float x = At<float>(p, 0x48), z = At<float>(p, 0x50), radius = At<float>(p, 0x58);
        const bool inside = x + radius <= At<float>(model, 0x7C) && At<float>(model, 0x74) <= x - radius &&
            z + radius <= At<float>(model, 0x80) && At<float>(model, 0x78) <= z - radius;
        publication.inside = inside;
        if (!inside) At<B>(p, 0xA3) = 0;
        else {
            if (At<B>(p, 0xF0) == 1) {
                const float cx = (std::max)(At<float>(model, 0x84), (std::min)(x, At<float>(model, 0x8C)));
                const float cz = (std::max)(At<float>(model, 0x88), (std::min)(z, At<float>(model, 0x90)));
                // A changed clamp invokes virtual+70 before any remaining row arithmetic.
                if (cx != x || cz != z) return true;
            }
            kntwr_env::Result environment{};
            if (!kntwr_env::WorkerEnv(lane.environment, copy, native, scratch, environment)) return true;
            // No event-bearing or owner-bearing partial replay is legal.
            if (environment.event_count || At<U>(p, 0x10)) return true;
            if (!At<B>(p, 0xB4))
                At<float>(p, 0x4C) = kntwr_env::SampleTerrain(At<U>(model, 0x9C), At<float>(p, 0x48), At<float>(p, 0x50), false);
            else if (At<B>(p, 0xB5) == 1) {
                if (At<U>(model, 0xE0)) return true;
                At<float>(p, 0x4C) = kntwr_env::SampleTerrain(At<U>(model, 0x9C), At<float>(p, 0x48), At<float>(p, 0x50), true) - .5f;
            }
        }
        publication.resolved_x = At<float>(p, 0xD4); publication.resolved_y = At<float>(p, 0xD8); publication.resolved_z = At<float>(p, 0xDC);
        At<std::uint16_t>(p, 0x64) = static_cast<std::uint16_t>(At<std::uint16_t>(p, 0x64) + result.turn);
        At<float>(p, 0x8C) = At<float>(p, 0xD4)*10; At<float>(p, 0x90) = At<float>(p, 0xD8)*10; At<float>(p, 0x94) = At<float>(p, 0xDC)*10;
        for (U offset : {0x70u, 0x74u, 0x78u, 0x7Cu, 0xD4u, 0xD8u, 0xDCu, 0xE4u, 0xE8u}) At<float>(p, offset) = 0;
        if (At<B>(p, 0xB5) == 1) At<U>(p, 0x38) &= ~3u;
        if (At<B>(p, 0xF1) == 1) At<U>(p, 0x38) &= ~1u;
        if (At<B>(p, 0xF2) == 1) At<U>(p, 0x38) &= ~2u;
        if (At<B>(p, 0xF3) == 1) At<U>(p, 0x38) &= ~4u;
    }
    if ((result.mode & kWrapper) && !FinishPureWrapper(p, before)) return true;
    if ((result.mode & kSelector) && !At<B>(p, 0xA3)) return true;
    publication.x = At<float>(p, 0x48); publication.y = At<float>(p, 0x4C); publication.z = At<float>(p, 0x50);
    publication.heading = At<std::uint16_t>(p, 0x64); publication.flags_after = At<U>(p, 0x38);
    publication.a3 = At<B>(p, 0xA3); publication.b4 = At<B>(p, 0xB4); publication.b5 = At<B>(p, 0xB5); publication.b6 = At<B>(p, 0xB6);
    publication.resolver_flags = At<std::uint16_t>(p, 0x174); publication.resolver_class = At<B>(p, 0x13C);
    publication.resolver_contact = At<B>(p, 0x176); publication.resolver_199 = At<B>(p, 0x199); publication.resolver_1a8 = At<B>(p, 0x1A8);
    publication.velocity_x = At<float>(p, 0x8C); publication.velocity_y = At<float>(p, 0x90); publication.velocity_z = At<float>(p, 0x94);
    publication.wrapper_turn = At<float>(p, 0x150); publication.wrapper_forward = At<float>(p, 0x14C); publication.wrapper_speed = At<float>(p, 0x194);
    publication.state = MovementPublicationState::Ready;
    return true;
}
struct MovementPrepare {
    BattleState& state;
    BattleMovementResult* results;
};
U __cdecl PrepareMovementRange(void* context, U, U, U begin, U end) {
    auto& prepare = *static_cast<MovementPrepare*>(context);
    end = (std::min)(end, (ports->movement_gather_end - ports->movement_gather_begin) / 4u);
    if (begin >= end) return 0;
    LARGE_INTEGER gather_begin{};
    if (BattleProbeTimingActive()) QueryPerformanceCounter(&gather_begin);
    const U gathered = GatherMovementRange(&prepare.state, 0, 0, begin, end);
    if (BattleProbeTimingActive()) {
        LARGE_INTEGER gather_end{}; QueryPerformanceCounter(&gather_end);
        InterlockedExchangeAdd64(reinterpret_cast<volatile LONG64*>(&movement_peek_needsfull_qpc),
            gather_end.QuadPart - gather_begin.QuadPart);
    }
    if (gathered) return gathered;
    MovementLane* lane = nullptr;
    for (U i = 0; i < ports->lane_count; ++i)
        if (InterlockedCompareExchange(&ports->lanes[i].busy, 1, 0) == 0) { lane = &ports->lanes[i]; break; }
    if (!lane) return 1; // participant-count reservation is an invariant, never a fallback
    U result = 0;
    __try {
        for (U i = begin; i < end; ++i)
            if (!PrepareMovementPublication(prepare.state, i, *lane, prepare.results[i], ports->movement_publications[i])) {
                result = 2; break;
            }
    } __finally { InterlockedExchange(&lane->busy, 0); }
    return result;
}
struct MovementSweep {
    U (__cdecl* commit)(void*);
    void* owner_context;
};
U __cdecl CommitMovementSweep(void* context, U) {
    auto& sweep = *static_cast<MovementSweep*>(context);
    return sweep.commit(sweep.owner_context);
}
}
bool BattleMovementAdapter::ExecuteMovementSweep(BattleState& state, ntw_pool* pool,
    BattleMovementResult* results, U (__cdecl* commit)(void*), void* owner_context) const noexcept {
    U count;
    if (!commit || !BeginMovementGather(state, count) || (count && !results)) return false;
    MovementPrepare prepare{state, results};
    MovementSweep sweep{commit, owner_context};
    // Each range gathers its own words before pure preparation. Ranges share no
    // publication inputs, so a single joined dispatch needs no intermediate barrier.
    const BattleScheduleRange range{0, count, &PrepareMovementRange, &prepare};
    const BattleSchedulePhase phase{static_cast<U>(BattlePhase::Movement), 0,
        &range, 1, &CommitMovementSweep, &sweep};
    BattleScheduleRequest request{};
    // Activation reserves participant-private services. An unreserved qualification
    // pool still executes the identical 32 logical ranges on the owner.
    request.pool = pool && pool->workers < ports->lane_count ? pool : nullptr;
    request.partition_limit = kBattleScheduleMaxPartitions;
    request.phases = &phase; request.phase_count = 1;
    const bool completed = ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed;
    if (!completed && state.InputsSealed()) {
        // Exact redo sealed one listed row before the callback fault/failed port.
        // The joined scheduler has restored FP; discard every unpublished output
        // with an empty prefix, retaining native commits and refusal accounting.
        state.PublishPhaseOutputs(0);
    }
    return completed;
}
bool BattleMovementAdapter::CommitMovementPublication(BattleState& state, const BattleMovementResult* prepared,
    U occurrence, bool force_exact) const noexcept {
    if (!ports || state.InputsSealed() || occurrence >= state.TableCounts().occurrences) return false;
    BattleMovementResult incoming{};
    incoming.row = state.OccurrenceToSlot()[occurrence]; incoming.occurrence = occurrence;
    U p; if (!ValidBinding(state, incoming.row, p) || !p) return false;
    const MovementPublication* prepared_publication = nullptr;
    if (!force_exact) {
        const auto* word = GatheredMovementWord();
        if (!word || !prepared || p != word->record) force_exact = true;
        else {
            const U position = static_cast<U>(word - ports->movement_words);
            prepared_publication = &ports->movement_publications[position];
            if (p != prepared_publication->native) force_exact = true;
            else if (prepared_publication->state == MovementPublicationState::Ready) {
                if (MovementWordFresh(word)) {
                    if (!AuditFreshMovementWord(state, *word, prepared_publication)) return false;
                    ++adapter_interval.fresh[0];
                } else {
                    const bool row_dirty = word->row != kNoBattleIndex &&
                        word->row < ports->entity_capacity && (ports->movement_dirty[word->row] & 1);
                    const bool active = At<B>(p, 0x30) != 0;
                    // Reject a changed capability before hashing a shorter replacement.
                    force_exact = active != (prepared_publication->active != 0) ||
                        (active && At<U>(At<U>(p), 0x10) != word->target);
                    if (!force_exact) {
                        ++adapter_interval.owner_rehash_rows;
                        if (row_dirty) ++adapter_interval.fresh[1];
                        force_exact = !MovementAuthenticationAccepted(p, *prepared_publication);
                        if (force_exact && row_dirty) ++adapter_interval.fresh[2];
                    }
                }
            }
            if (!force_exact) {
                incoming = prepared[position];
                incoming.row = state.OccurrenceToSlot()[occurrence]; incoming.occurrence = occurrence;
            }
        }
    }
    if (force_exact || prepared_publication->state != MovementPublicationState::Ready) {
        // Whole-row counted redo precedes the exact port. If that callback faults,
        // refusal remains observable, but no lane stores or callbacks were replayed.
        ++ports->movement_counts.refused;
        if (!state.SealPhaseInputs(&incoming.row, 1)) return false;
        BattleMovementResult exact;
        if (!CaptureOccurrence(state, incoming.occurrence, exact) ||
            !ComputeOccurrence(state, exact, nullptr, nullptr, exact) || !PublishOccurrence(state, exact)) return false;
        if (!state.PublishPhaseOutputs(1)) return false;
        ++ports->movement_counts.owner_exact;
        return true;
    }
    const auto& publication = *prepared_publication;
    if (publication.active) {
        if (publication.mode & kSelector) { At<B>(p, 0x5ED) = publication.selector_latch; At<B>(p, 0x5EC) = 0; }
        if (publication.mode & kWrapper) {
            At<float>(p, 0x190) = publication.wrapper_previous; At<float>(p, 0x1A4) = 1;
            At<std::uint16_t>(p, 0x174) = 0; At<B>(p, 0x176) = At<B>(p, 0x199) = 0;
        }
        At<U>(p, 0x38) = publication.flags_before; At<float>(p, 0x54) = publication.extent;
        At<float>(p, 0xB8) = publication.feedback_previous_x; At<float>(p, 0xBC) = publication.feedback_previous_z;
        At<float>(p, 0xC8) = publication.feedback_x; At<float>(p, 0xCC) = publication.feedback_z;
        At<U>(p, 0x88) = publication.feedback_count;
        At<float>(p, 0xC0) = At<float>(p, 0x80) = publication.c0;
        At<float>(p, 0xC4) = At<float>(p, 0x84) = publication.c4;
        if (publication.enabled) {
            At<float>(p, 0xD4) = incoming.dx; At<float>(p, 0xD8) = incoming.dy; At<float>(p, 0xDC) = incoming.dz;
            At<B>(p, 0xB6) = (incoming.mode & kDamped) != 0;
            // These four authenticated no-argument relinks cannot invoke opaque
            // capabilities. Preserve old-pose unlink / new-pose insert order.
            reinterpret_cast<Method>(V(0x811ED0))(Pointer(p));
            reinterpret_cast<Method>(V(0x811D50))(Pointer(p));
            At<float>(p, 0xD4) = publication.resolved_x; At<float>(p, 0xD8) = publication.resolved_y; At<float>(p, 0xDC) = publication.resolved_z;
            At<B>(p, 0x13C) = publication.resolver_class; At<std::uint16_t>(p, 0x174) = publication.resolver_flags;
            At<B>(p, 0x176) = publication.resolver_contact; At<B>(p, 0x199) = publication.resolver_199; At<B>(p, 0x1A8) = publication.resolver_1a8;
            At<B>(p, 0xB6) = publication.b6;
            At<float>(p, 0x48) = publication.x; At<float>(p, 0x4C) = publication.y; At<float>(p, 0x50) = publication.z;
            At<B>(p, 0xA3) = publication.a3; At<B>(p, 0xB4) = publication.b4; At<B>(p, 0xB5) = publication.b5;
            if (publication.inside) {
                reinterpret_cast<Method>(V(0x7EFDD0))(Pointer(p));
                reinterpret_cast<Method>(V(0x7EFA80))(Pointer(p));
            }
            At<std::uint16_t>(p, 0x64) = publication.heading;
            At<float>(p, 0x8C) = publication.velocity_x; At<float>(p, 0x90) = publication.velocity_y; At<float>(p, 0x94) = publication.velocity_z;
            At<B>(p, 0x40) = 0;
            for (U offset : {0x70u, 0x74u, 0x78u, 0x7Cu, 0xD4u, 0xD8u, 0xDCu, 0xE4u, 0xE8u}) At<float>(p, offset) = 0;
            At<std::uint16_t>(p, 0xE0) = 0; At<B>(p, 0xF0) = 0;
            At<U>(p, 0x38) = publication.flags_after;
            At<B>(p, 0xD0) = 1; At<B>(p, 0xF1) = At<B>(p, 0xF2) = At<B>(p, 0xF3) = 0;
        }
        if (publication.mode & kWrapper) {
            At<float>(p, 0x150) = publication.wrapper_turn; At<float>(p, 0x14C) = publication.wrapper_forward;
            At<float>(p, 0x194) = publication.wrapper_speed; At<B>(p, 0x18C) = 0;
        }
    }
    ++ports->movement_counts.lane_committed;
    return true;
}
bool PublishBattleMovementPose(BattleState& state, const BattleMovementResult& result) noexcept {
    U p; if (!ValidBinding(state, result.row, p) || !p || !state.InputsSealed()) return false;
    At<float>(p, 0x48) += result.dx; At<float>(p, 0x4C) += result.dy; At<float>(p, 0x50) += result.dz;
    MirrorMovement(state.PhaseView().output, result.row, p); return true;
}
bool BattleMovementAdapter::PublishOccurrence(BattleState& state, const BattleMovementResult& incoming) const noexcept {
    U p; if (!ports || !ValidBinding(state, incoming.row, p) || !p || !state.InputsSealed()) return false;
    const auto output = state.PhaseView().output;
    if (!At<B>(p, 0x30)) { MirrorMovement(output, incoming.row, p); return true; }
    // An unknown native action keeps its real vtable capability; no mover stores.
    if (!NumericalMover(At<U>(At<U>(p), 0x10))) {
        Virtual(p, 0x10); MirrorMovement(output, incoming.row, p); return true;
    }
    if (!activated || (incoming.mode & kNativeAction)) return false;
    const auto before = At<std::uint16_t>(p, 0x64);
    if (incoming.mode & kSelector) RollSelector(p);
    if (incoming.mode & kWrapper) { At<float>(p, 0x190) = At<float>(p, 0x194); At<float>(p, 0x1A4) = 1; At<std::uint16_t>(p, 0x174) = 0; At<B>(p, 0x176) = At<B>(p, 0x199) = 0; }
    using Extent = float (__thiscall*)(void*);
    const U extent_target = At<U>(At<U>(p), 0x74);
    if (extent_target != V(0x64C780)) OpaqueMovementInteraction(MovementEpochSite::Extent);
    const float extent = reinterpret_cast<Extent>(extent_target)(Pointer(p));
    EstablishBattleFp();
    At<U>(p, 0x38) = At<U>(p, 0x34);
    At<float>(p, 0x54) = extent * At<float>(p, 0xA4);
    BattleMovementResult deferred;
    const BattleMovementResult* numerical = &incoming;
    if (incoming.mode & kDeferredOperands) {
        // This actual callback may write its own physical inputs. Defer only
        // that singleton's arithmetic; never execute the callback twice.
        deferred = incoming; deferred.mode &= ~kDeferredOperands;
        CaptureMovementOperands(p, deferred);
        if (!ComputeOccurrence(state, deferred, nullptr, nullptr, deferred)) return false;
        numerical = &deferred;
    }
    const auto& result = *numerical;
    At<float>(p, 0xB8) = At<float>(p, 0x80); At<float>(p, 0xBC) = At<float>(p, 0x84);
    At<float>(p, 0xC8) = result.feedback_x; At<float>(p, 0xCC) = result.feedback_z;
    if (At<U>(p, 0x88)) --At<U>(p, 0x88);
    At<float>(p, 0xC0) = At<float>(p, 0xD4)*At<float>(p, 0x68)*10; At<float>(p, 0xC4) = At<float>(p, 0xDC)*At<float>(p, 0x68)*10;
    At<float>(p, 0x80) = At<float>(p, 0xC0); At<float>(p, 0x84) = At<float>(p, 0xC4);
    if (result.enabled) {
        At<float>(p, 0xD4) = result.dx; At<float>(p, 0xD8) = result.dy; At<float>(p, 0xDC) = result.dz;
        At<B>(p, 0xB6) = (result.mode & kDamped) != 0;
        if (result.mode & kDamped) At<float>(p, 0xB8) = At<float>(p, 0xBC) = At<float>(p, 0xC8) = At<float>(p, 0xCC) = 0;
        const U platform = At<U>(p, 0x10);
        const bool moving = (platform && !Byte(platform + 0x1C, 0)) ||
            At<float>(p, 0xD4)*At<float>(p, 0xD4) + At<float>(p, 0xD8)*At<float>(p, 0xD8) + At<float>(p, 0xDC)*At<float>(p, 0xDC) > 0;
        Call(V(0x811ED0), p); Call(V(0x811D50), p);
        auto& work = ports->sweep.work;
        for (auto& output : work.output) output.clear();
        if (moving) {
            const float radius = At<float>(p, 0x58), x = At<float>(p, 0x48), z = At<float>(p, 0x50);
            const float dx = At<float>(p, 0xD4), dz = At<float>(p, 0xDC);
            const float min_x = (std::min)({0.f, dx, -dz, dz});
            const float max_x = (std::max)({0.f, dx, -dz, dz});
            const float min_z = (std::min)({0.f, dz, -dx, dx});
            const float max_z = (std::max)({0.f, dz, -dx, dx});
            const kntwr_sweep::Aabb box{x + min_x - radius, z + min_z - radius, x + max_x + radius, z + max_z + radius};
            U mode = result.mode & 0xFF;
            if (!At<B>(p, 0xB4) && platform && Word(platform, 0xC)) mode = 13;
            const auto* scene = kntwr_loco::ReadBattleScene(); if (!scene) return false;
            kntwr_sweep::RunSelected(scene->topology, {p, platform, x, At<float>(p, 0x4C), z, At<float>(p, 0x54)},
                box, mode, work, {delta, nullptr, BeforeSweepOpaque});
            if (!At<U>(p, 0x18)) {
                B resolved{}; if (!kntwr_resolve::ResolveOwned(ports->resolve, Pointer(p), p, work, {box.minX, box.minZ, box.maxX, box.maxZ}, resolved)) return false;
                if (resolved) At<B>(p, 0xB6) = 1;
            }
            BattleMovementResult displacement = result;
            displacement.dx = At<float>(p, 0xD4); displacement.dy = At<float>(p, 0xD8); displacement.dz = At<float>(p, 0xDC);
            if (!PublishBattleMovementPose(state, displacement)) return false;
        }
        const U model = Model(manager_address); const float x = At<float>(p, 0x48), z = At<float>(p, 0x50), radius = At<float>(p, 0x58);
        const bool inside = x + radius <= At<float>(model, 0x7C) && At<float>(model, 0x74) <= x - radius &&
            z + radius <= At<float>(model, 0x80) && At<float>(model, 0x78) <= z - radius;
        if (!inside) At<B>(p, 0xA3) = 0;
        else {
            if (At<B>(p, 0xF0) == 1) {
                const float cx = (std::max)(At<float>(model, 0x84), (std::min)(x, At<float>(model, 0x8C)));
                const float cz = (std::max)(At<float>(model, 0x88), (std::min)(z, At<float>(model, 0x90)));
                At<float>(p, 0x48) = cx; At<float>(p, 0x50) = cz;
                if (cx != x || cz != z) Virtual(p, 0x70);
            }
            U attachment = At<U>(p, 0x18);
            if (!attachment) {
                kntwr_env::Result environment{};
                if (!RunOwnerEnvironment(ports->environment, Pointer(p), work.output[0], environment)) return false;
                if (!At<B>(p, 0xB4)) {
                    const U owner = At<U>(p, 0x10);
                    At<float>(p, 0x4C) = owner ?
                        (At<float>(owner, 0x38)*At<float>(p, 0x50) + At<float>(owner, 0x30)*At<float>(p, 0x48) + At<float>(owner, 0x3C)) * (-1/At<float>(owner, 0x34)) :
                        kntwr_env::SampleTerrain(At<U>(model, 0x9C), At<float>(p, 0x48), At<float>(p, 0x50), false);
                } else if (At<B>(p, 0xB5) == 1) {
                    const U surface = At<U>(model, 0xE0);
                    if (surface) {
                        const float point[2]{At<float>(p, 0x48), At<float>(p, 0x50)};
                        using Height = float (__thiscall*)(void*, const float*);
                        OpaqueMovementInteraction(MovementEpochSite::SurfaceHeight);
                        const float height = reinterpret_cast<Height>(At<U>(At<U>(surface), 8))(Pointer(surface), point);
                        EstablishBattleFp(); At<float>(p, 0x4C) = height - .5f;
                    } else At<float>(p, 0x4C) = kntwr_env::SampleTerrain(At<U>(model, 0x9C), At<float>(p, 0x48), At<float>(p, 0x50), true) - .5f;
                }
            } else {
                if (!At<B>(p, 0xEC)) attachment = 0;
                else if (!Byte(attachment, 0)) {
                    using Rebind = U (__thiscall*)(void*); OpaqueMovementInteraction(MovementEpochSite::AttachmentRebind);
                    attachment = reinterpret_cast<Rebind>(V(0x6C7190))(Pointer(attachment)); EstablishBattleFp();
                }
                At<U>(p, 0x18) = attachment;
                if (!attachment) { Virtual(p, 0x64); At<B>(p, 0xB4) = 1; }
            }
            Call(V(0x7EFDD0), p); Call(V(0x7EFA80), p);
        }
        At<std::uint16_t>(p, 0x64) = static_cast<std::uint16_t>(At<std::uint16_t>(p, 0x64) + result.turn);
        At<float>(p, 0x8C) = At<float>(p, 0xD4)*10; At<float>(p, 0x90) = At<float>(p, 0xD8)*10; At<float>(p, 0x94) = At<float>(p, 0xDC)*10;
        At<B>(p, 0x40) = 0;
        for (U offset : {0x70u, 0x74u, 0x78u, 0x7Cu, 0xD4u, 0xD8u, 0xDCu, 0xE4u, 0xE8u}) At<float>(p, offset) = 0;
        At<std::uint16_t>(p, 0xE0) = 0; At<B>(p, 0xF0) = 0;
        const U owner = At<U>(p, 0x10);
        if (!owner) { if (At<U>(p, 0x18)) At<U>(p, 0x38) &= ~3u; }
        else {
            if (!Byte(owner, 0x24) && !(At<B>(p, 0x34) & 0x40)) At<U>(p, 0x38) &= ~1u;
            if (Word(owner, 0xC)) { using Predicate = B (__thiscall*)(void*); if (!reinterpret_cast<Predicate>(V(0x80DBF0))(Pointer(p))) At<U>(p, 0x38) &= ~2u; }
        }
        if (At<B>(p, 0xB5) == 1) At<U>(p, 0x38) &= ~3u;
        if (At<B>(p, 0xF1) == 1) At<U>(p, 0x38) &= ~1u;
        if (At<B>(p, 0xF2) == 1) At<U>(p, 0x38) &= ~2u;
        if (At<B>(p, 0xF3) == 1) At<U>(p, 0x38) &= ~4u;
        At<B>(p, 0xD0) = 1; At<B>(p, 0xF1) = At<B>(p, 0xF2) = At<B>(p, 0xF3) = 0;
    }
    if (result.mode & kWrapper) FinishWrapper(p, before);
    if (result.mode & kSelector) StageSelector(p);
    if (result.mode & kClassWrapper) PublishChildren(state, p);
    MirrorMovement(output, result.row, p); return true;
}
namespace {
U __cdecl MirrorMovementRange(void* context, U, U, U begin, U end) {
    const auto& state = *static_cast<const BattleState*>(context);
    const auto output = state.PhaseView().output;
    for (U row = begin; row < end; ++row) {
        U p; if (!ValidBinding(state, row, p)) return 1; if (!p) continue;
        if (ports->extended[row]) MirrorMovement(output, row, p);
        else {
            output.x[row] = At<float>(p, 0x48); output.y[row] = At<float>(p, 0x4C); output.z[row] = At<float>(p, 0x50);
            output.headings[row] = At<std::uint16_t>(p, 0x64); output.active[row] = At<B>(p, 0x30); output.inserted[row] = At<U>(p, 0xAC) != 0;
            output.extent[row] = At<float>(p, 0x54); output.radius[row] = At<float>(p, 0x58); output.states[row] = At<U>(p, 0x34);
        }
        ports->mirrored_record[row] = p;
        ports->mirrored_incarnation[row] = state.Hot().ids[row].incarnation;
        ports->mirrored_tick[row] = static_cast<U>(state.NativeModelTick());
    }
    return 0;
}
}
bool BattleMovementAdapter::FinishMovement(BattleState& state) const noexcept {
    if (!ports) return false;
    if (ports->movement_open) ObserveMovementEpochs();
    ports->movement_open = false; ports->movement_battle = nullptr;
    if (ports->entity_capacity != state.Capacity().persistent_entities || !state.InputsSealed()) return false;
    const BattleScheduleRange range{0, state.TableCounts().entities, &MirrorMovementRange, &state};
    const BattleSchedulePhase phase{static_cast<U>(BattlePhase::Movement), 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = ports->pool; request.partition_limit = kBattleScheduleMaxPartitions;
    request.phases = &phase; request.phase_count = 1;
    return ExecuteBattleSchedule(request).status == BattleScheduleStatus::Completed;
}

} // namespace kntwr_battle
