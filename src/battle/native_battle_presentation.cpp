#include "native_battle_presentation.h"
#include "native_battle_identity.h"
#include "native_battle_adapter.h"
#include "native_battle_schedule.h"

#include <cstring>
#include <cstdint>
#include <limits>
#include <thread>
#include <intrin.h>
#include <xmmintrin.h>
#include <new>

namespace kntwr_battle {
namespace {

constexpr std::size_t kAlignment = 16;

struct Layout {
    std::size_t poses = 0, inputs = 0, tokens = 0, items = 0, records = 0, index = 0, occurrences = 0;
    std::size_t generation_bytes = 0, ledger = 0, bytes = 0;
    std::uint32_t index_capacity = 0;
    bool valid = false;
};

template<class T>
bool Reserve(std::size_t& bytes, std::uint32_t count, std::size_t& offset) {
    const std::size_t maximum = (std::numeric_limits<std::size_t>::max)();
    const std::size_t padding = (alignof(T) - bytes % alignof(T)) % alignof(T);
    if (padding > maximum - bytes) return false;
    bytes += padding;
    offset = bytes;
    if (count > (maximum - bytes) / sizeof(T)) return false;
    bytes += static_cast<std::size_t>(count) * sizeof(T);
    return true;
}

Layout MakeLayout(std::uint32_t entities, std::uint32_t occurrences) {
    Layout r;
    if (!entities || entities > 0x20000000u) return r;
    r.index_capacity = 2;
    while (r.index_capacity < entities * 2u) r.index_capacity *= 2u;
    std::size_t bytes = 0;
    if (!Reserve<BattlePresentationPose>(bytes, entities, r.poses) ||
        !Reserve<BattlePresentationInputs>(bytes, entities, r.inputs) ||
        !Reserve<std::uint32_t>(bytes, entities, r.tokens) ||
        !Reserve<std::uint32_t>(bytes, entities, r.items) ||
        !Reserve<const void*>(bytes, entities, r.records) ||
        !Reserve<BattleIndex>(bytes, r.index_capacity, r.index) ||
        !Reserve<BattleIndex>(bytes, occurrences, r.occurrences)) return r;
    const std::size_t pad = (kAlignment - bytes % kAlignment) % kAlignment;
    if (pad > (std::numeric_limits<std::size_t>::max)() - bytes) return r;
    r.generation_bytes = bytes + pad;
    if (r.generation_bytes > (std::numeric_limits<std::size_t>::max)() / 2) return r;
    r.bytes = r.generation_bytes * 2;
    if (!Reserve<std::atomic<std::uint64_t>>(r.bytes, entities, r.ledger)) return r;
    const std::size_t ledger_pad = (kAlignment - r.bytes % kAlignment) % kAlignment;
    if (ledger_pad > (std::numeric_limits<std::size_t>::max)() - r.bytes) return r;
    r.bytes += ledger_pad;
    r.valid = true;
    return r;
}

std::uint32_t HashSerial(std::uint32_t serial) {
    serial ^= serial >> 16;
    serial *= 0x7FEB352Du;
    serial ^= serial >> 15;
    serial *= 0x846CA68Bu;
    return serial ^ (serial >> 16);
}

template<class T>
T Native(std::uint32_t base, std::uint32_t offset) {
    T value;
    std::memcpy(&value, reinterpret_cast<const void*>(base + offset), sizeof(value));
    return value;
}

// PE44880ec1 pure sampler code, including all indirect dependencies. HIGHLOW operands are normalized
// back to their preferred-base values; absolute addresses are authenticated rather than ignored.
bool OrientationCode(std::uint32_t image) {
    struct Range { std::uint32_t va, size, reloc; std::uint64_t hash; };
    static const Range ranges[] = {
        {0x6C2FE0, 14, 0, 0x16B2A0453C29C582ull},
        {0x6C2FF0, 40, 0, 0x0474D3EC8671B950ull},
        {0x6CB740, 160, 0x23, 0xB639F4BFD0515C8Bull},
        {0x6D68F0, 112, 0, 0xBFCE75763AFD413Bull},
    };
    const std::uint32_t delta = image - 0x400000u;
    for (const Range& r : ranges) {
        std::uint64_t hash = 0xCBF29CE484222325ull;
        for (std::uint32_t offset = 0; offset < r.size;) {
            if (r.reloc && offset == r.reloc) {
                const std::uint32_t operand = Native<std::uint32_t>(delta + r.va, offset) - delta;
                for (unsigned byte = 0; byte != 4; ++byte)
                    hash = (hash ^ static_cast<std::uint8_t>(operand >> (8 * byte))) * 0x100000001B3ull;
                offset += 4;
            } else {
                hash = (hash ^ Native<std::uint8_t>(delta + r.va, offset)) * 0x100000001B3ull;
                ++offset;
            }
        }
        if (hash != r.hash) return false;
    }
    return true;
}

struct alignas(16) CaptureFp {
    unsigned char saved[512];
    CaptureFp() {
        _fxsave(saved);
        static const std::uint16_t control = 0x027F;
        __asm { fninit }
        __asm { fldcw word ptr [control] }
        _mm_setcsr(0x1F80);
    }
    ~CaptureFp() { _fxrstor(saved); }
};

bool CaptureOrientation(std::uint32_t object, std::uint32_t key, std::uint32_t image, float* out) {
    const std::uint32_t delta = image - 0x400000u;
    const std::uint32_t category = Native<std::uint32_t>(object, 0x30);
    if (category != 0 && category != 2 && category != 3 && category != 8 && category != 9) {
        std::memcpy(out, reinterpret_cast<const void*>(delta + 0x1452838), 16);
        return true; // the real 6CC950 false branch, not a missing-capability replacement
    }
    const std::uint32_t sampler = Native<std::uint32_t>(object, 0x24);
    if (!sampler) return false;
    const std::uint32_t table = Native<std::uint32_t>(sampler, 0);
    const std::uint32_t target = Native<std::uint32_t>(table, 0x38);
    if (table == delta + 0x1338F8C) {
        if (target != delta + 0x6C2FE0) return false;
    } else if (table == delta + 0x1338F0C || table == delta + 0x1338F4C) {
        if (target != delta + 0x6C2FF0 || Native<std::uint32_t>(table, 8) != delta + 0x6D68F0)
            return false;
    } else {
        return false;
    }
    float time;
    std::memcpy(&time, &key, sizeof(time));
    using Sample = float* (__thiscall*)(void*, float*, float);
    reinterpret_cast<Sample>(target)(reinterpret_cast<void*>(sampler), out, time);
    return true;
}

// The terrain normal path is source-authenticated read-only: 656D70 makes four calls to
// bilinear height reader64C5F0; neither writes its receiver or calls a capability virtual.
bool CaptureNativeInputs(std::uint32_t record, std::uint32_t model, std::uint32_t image,
                         const BattlePresentationPose& pose, BattlePresentationInputs& out) {
    using U = std::uint32_t;
    out = {};
    out.velocity_x = Native<float>(record, 0x8C);
    out.velocity_y = Native<float>(record, 0x90);
    out.velocity_z = Native<float>(record, 0x94);
    out.motion_98 = Native<U>(record, 0x98);
    out.flag_a0 = Native<std::uint8_t>(record, 0xA0);
    out.flag_a1 = Native<std::uint8_t>(record, 0xA1);
    out.flag_ec = Native<std::uint8_t>(record, 0xEC);
    const U native_tick = Native<U>(model, 0x58), changed_tick = Native<U>(record, 0x9C);
    out.reset_history = changed_tick == native_tick || changed_tick == native_tick - 1u;
    out.scalar_144 = Native<float>(record, 0x144);
    out.scalar_148 = Native<float>(record, 0x148);
    out.scalar_14c = Native<float>(record, 0x14C);
    out.scalar_150 = Native<float>(record, 0x150);
    out.scalar_154 = Native<float>(record, 0x154);
    out.category_1b8 = Native<U>(record, 0x1B8);
    out.parameter_1bc = Native<U>(record, 0x1BC);
    out.parameter_1c0 = Native<U>(record, 0x1C0);
    out.parameter_1c4 = Native<U>(record, 0x1C4);
    out.parameter_1c8 = Native<U>(record, 0x1C8);
    out.parameter_1cc = Native<U>(record, 0x1CC);
    out.time_1e0 = Native<float>(record, 0x1E0);
    out.event_time_1e4 = Native<float>(record, 0x1E4);
    out.normal_frame_token = Native<U>(record, 0x10);
    const U orientation = Native<U>(record, 0x18);
    out.orientation_gate_18 = orientation != 0;
    out.normal[1] = 1.0f;
    if (orientation) {
        if (!CaptureOrientation(orientation, Native<U>(record, 0x20), image, out.orientation_quaternion))
            return false;
    } else {
        if (out.normal_frame_token) {
            for (U i = 0; i != 3; ++i)
                out.normal[i] = Native<float>(out.normal_frame_token, 0x30 + 4 * i);
        } else {
            using Normal = float* (__thiscall*)(void*, float*, const float*);
            const U terrain = Native<U>(model, 0x9C);
            if (!terrain) return false;
            const float xz[2] = {pose.position[0], pose.position[2]};
            reinterpret_cast<Normal>(image + 0x656D70 - 0x400000)(
                reinterpret_cast<void*>(terrain), out.normal, xz);
        }
    }
    const U parent = Native<U>(record, 0x1D0);
    out.parent_record = reinterpret_cast<const void*>(parent);
    out.parent_serial = parent ? Native<U>(parent, 0x2C) : 0xFFFFFFFFu;
    const U relation = Native<U>(record, 0x1EC);
    out.relation_record = reinterpret_cast<const void*>(relation);
    out.relation_serial = relation ? Native<U>(relation, 0x2C) : 0xFFFFFFFFu;
    if (relation) {
        // Stock relation slot +0xF0 resolves, over all 23 stock receiver classes, to exactly two leaves
        // (work/tmp/kntwr-battle-relation-targets.json): 0x462CB0 (xor al,al; ret -> false; 22 classes)
        // and 0x447880 (mov al,1; ret -> true; class 0x132BA04). Both are authenticated by address AND
        // bytes and evaluated without a call. Any other target (e.g. a live override) is unsupported
        // by source proof and fails the publication rather than being guessed or called.
        const U table = Native<U>(relation, 0);
        const U target = Native<U>(table, 0xF0);
        const U delta_base = image - 0x400000u;
        static const std::uint8_t kFalseLeaf[3] = {0x32, 0xC0, 0xC3};
        static const std::uint8_t kTrueLeaf[3] = {0xB0, 0x01, 0xC3};
        if (target == delta_base + 0x462CB0u && std::memcmp(reinterpret_cast<const void*>(target), kFalseLeaf, 3) == 0)
            out.relation_eligible = 0;
        else if (target == delta_base + 0x447880u && std::memcmp(reinterpret_cast<const void*>(target), kTrueLeaf, 3) == 0)
            out.relation_eligible = 1;
        else
            return false;
    }
    const U attachment = Native<U>(record, 0x628);
    if (attachment) {
        const U table = Native<U>(attachment, 0);
        const U getter = Native<U>(table, 0);
        static const std::uint8_t kIdentityGetter[3] = {0x8B, 0xC1, 0xC3};
        static const std::uint8_t kNullGetter[3] = {0x33, 0xC0, 0xC3};
        // Real +628 classes: table1334250 returns self; table1334218 returns null. The latter is
        // exactly native79FF50's test-eax/je skip branch, not a missing-capability substitute.
        if (getter == image + 0x461180 - 0x400000 &&
            std::memcmp(reinterpret_cast<const void*>(getter), kNullGetter, 3) == 0) return true;
        if (getter != image + 0x4470B0 - 0x400000 ||
            std::memcmp(reinterpret_cast<const void*>(getter), kIdentityGetter, 3) != 0) return false;
        const U state = attachment;
        const U catalog = Native<U>(state, 0x64), slot_index = Native<U>(state, 0x7C);
        if (catalog && Native<std::uint8_t>(state, 0x9C) == 1 && slot_index < Native<U>(catalog, 0xD4)) {
            const U slot = Native<U>(catalog, 0xD8) + slot_index * 0x48;
            using Position = float* (__thiscall*)(void*, float*);
            using Heading = std::uint16_t* (__thiscall*)(void*, std::uint16_t*);
            reinterpret_cast<Position>(image + 0x65A840 - 0x400000)(
                reinterpret_cast<void*>(state + 0x68), out.attachment_position);
            reinterpret_cast<Heading>(image + 0x62F5D0 - 0x400000)(
                reinterpret_cast<void*>(state + 0x68), &out.attachment_heading);
            // Source asm 7A05FE..7A060A: x and z (not y) receive the rotated slot offsets.
            const U trig = image + 0x176CFF8 - 0x400000 + 8u * out.attachment_heading;
            const float sine = Native<float>(trig, 0), cosine = Native<float>(trig, 4);
            const float offset_x = sine * Native<float>(slot, 0x40) + cosine * Native<float>(slot, 0x3C);
            const float offset_z = cosine * Native<float>(slot, 0x40) - Native<float>(slot, 0x3C) * sine;
            out.attachment_position[0] = offset_x + out.attachment_position[0];
            out.attachment_position[2] = offset_z + out.attachment_position[2];
            out.attachment_heading = static_cast<std::uint16_t>(
                out.attachment_heading + Native<std::uint16_t>(slot, 0x3A));
            for (U i = 0; i != 3; ++i)
                out.attachment_vector[i] = Native<float>(state, 0xAC + 4 * i);
            out.attachment_valid = 1;
        }
    }
    return true;
}

enum class ScalarPredicate : std::uint8_t { False, True, Error };

struct ScalarCycle {
    std::uint32_t checkpoint;
    std::uint64_t power, distance;
};

// Supported capture owns the lifetime/coherence of the visited SIM receivers and child vectors.
// Authenticate the actual dispatch, not a roster/class guess; never call a SIM capability here.
ScalarPredicate EvaluateNativeA8(std::uint32_t receiver, std::uint32_t image,
                                const ScalarCycle& parent_cycle, std::uint8_t& code_proof) {
    using U = std::uint32_t;
    const U delta = image - 0x400000u;
    const U target = Native<U>(Native<U>(receiver, 0), 0xA8);
    if (target == delta + 0x461180u) {
        if (!(code_proof & 1u)) {
            if (Native<std::uint16_t>(target, 0) != 0xC033u ||
                Native<std::uint8_t>(target, 2) != 0xC3u) return ScalarPredicate::Error;
            code_proof |= 1u;
        }
        return ScalarPredicate::False;
    }
    if (target == delta + 0x4470B0u) {
        if (!(code_proof & 2u)) {
            if (Native<std::uint16_t>(target, 0) != 0xC18Bu ||
                Native<std::uint8_t>(target, 2) != 0xC3u) return ScalarPredicate::Error;
            code_proof |= 2u;
        }
        return ScalarPredicate::True;
    }
    if (target != delta + 0x6A7DD0u) return ScalarPredicate::Error;
    if (!(code_proof & 4u)) {
        // PE44880ec1 6A7DD0..6A7E18 has no relocated operands.
        std::uint64_t hash = 0xCBF29CE484222325ull;
        for (U offset = 0; offset != 73u; ++offset)
            hash = (hash ^ Native<std::uint8_t>(target, offset)) * 0x100000001B3ull;
        if (hash != 0x8768FB31FC0FCFD6ull) return ScalarPredicate::Error;
        code_proof |= 4u;
    }

    // Each recursive branch owns its checkpoint state. NULL/SELF leaves need no state copy;
    // siblings inherit the unchanged parent's state, so shared acyclic subgraphs remain valid.
    // The 64-bit counters cannot wrap before a cycle in the finite 32-bit receiver graph repeats.
    ScalarCycle cycle = parent_cycle;
    if (cycle.distance && receiver == cycle.checkpoint) return ScalarPredicate::Error;
    if (cycle.distance == cycle.power) {
        cycle.checkpoint = receiver;
        cycle.power *= 2u;
        cycle.distance = 0;
    }
    ++cycle.distance;
    U cursor = Native<U>(receiver, 0x670);
    U count = Native<U>(receiver, 0x66C);
    U end = cursor + count * 4u;
    while (cursor != end) {
        const ScalarPredicate child = EvaluateNativeA8(Native<U>(cursor, 0), image, cycle, code_proof);
        if (child != ScalarPredicate::False) return child;
        count = Native<U>(receiver, 0x66C);
        cursor += 4u;
        end = Native<U>(receiver, 0x670) + count * 4u;
    }
    return ScalarPredicate::False;
}

bool CaptureNativeScalar(std::uint32_t item, std::uint32_t image, BattlePresentationInputs& out,
                         std::uint8_t& code_proof) {
    using U = std::uint32_t;
    out.scalar_target_20 = Native<U>(Native<U>(item, 0), 0x20);
    out.scalar_receiver_8 = Native<U>(item, 8);
    out.scalar_flags = 0;
    if (out.scalar_target_20 != image + 0x793770u - 0x400000u) return true;
    if (!(code_proof & 8u)) {
        // Authenticate the translated scalar only when selected. Its 100 bytes have no relocations.
        std::uint64_t hash = 0xCBF29CE484222325ull;
        for (U offset = 0; offset != 100u; ++offset)
            hash = (hash ^ Native<std::uint8_t>(out.scalar_target_20, offset)) * 0x100000001B3ull;
        if (hash != 0xA7A2E54E3132F654ull) return false;
        code_proof |= 8u;
    }
    const U receiver = out.scalar_receiver_8;
    const ScalarPredicate predicate = EvaluateNativeA8(receiver, image, {receiver, 1u, 0u}, code_proof);
    if (predicate == ScalarPredicate::Error) return false;
    if (predicate == ScalarPredicate::False) return true;
    // Only the nonzero branch requires the supported original receiver's extended SIM fields.
    // NULL-getter receivers may be short; neither extended flags nor item+1B4 are read for them.
    out.scalar_flags = static_cast<std::uint8_t>(1u |
        (Native<std::uint8_t>(receiver, 0x1D4) != 0 ? 2u : 0u) |
        (Native<U>(receiver, 0x1D8) == 4u ? 4u : 0u));
    return true;
}

struct PresentationGather {
    const BattleState* state;
    const BattlePresentationView* previous;
    BattlePresentationPose* poses;
    BattlePresentationInputs* inputs;
    std::uint32_t* tokens;
    std::uint32_t* items;
    const void** records;
    std::uint32_t model, image, item_map, x_base, y_base, entities, lanes;
    std::uint8_t code_proof[kBattleScheduleMaxPartitions]{};
    bool measure_pose_window = false;
    struct PoseWindowCounters {
        std::uint64_t eligible = 0, changed = 0;
    } pose_window[kBattleScheduleMaxPartitions]{};
};

// The owner holds the source lease through the join and starts no State/native writer.
// FindCurrent -> FindSlot only reads identity slots/presence/bindings; its mutators require
// an active owner phase, whereas Publish requires !PhaseActive(). Const alone does not
// freeze the pointed-to tables: the owner bracket and join supply that guarantee.
// Inputs read sealed row/relationship/frame/catalog data. Terrain, orientation and attachment
// readers only produce caller-owned output. Scalar dispatch authenticates only visited bodies,
// lazily once per lane/attempt; immutable image proofs are OR-joined by the owner. Item+1B4
// and its x87 multiply chain stay at the render consumer's original read point.
std::uint32_t __cdecl GatherPresentationInputs(void* context, std::uint32_t, std::uint32_t,
                                              std::uint32_t begin, std::uint32_t end) {
    auto& gather = *static_cast<PresentationGather*>(context);
    const BattleState& state = *gather.state;
    const auto& hot = state.Hot();
    const auto* bindings = state.Bindings();
    // Schedule logical lanes, each owning the same contiguous row span as a direct row
    // dispatch. This also gives each callback a disjoint, stable proof byte without atomics.
    const std::uint32_t quotient = gather.entities / gather.lanes;
    const std::uint32_t remainder = gather.entities % gather.lanes;
    for (std::uint32_t lane = begin; lane != end; ++lane) {
        const std::uint32_t first = lane * quotient + (lane < remainder ? lane : remainder);
        const std::uint32_t last = first + quotient + (lane < remainder ? 1u : 0u);
        auto& code_proof = gather.code_proof[lane];
        for (BattleIndex row = first; row != last; ++row) {
            auto& pose = gather.poses[row];
            const void* record = gather.model ? nullptr : bindings[row].record;
            std::uint32_t item = 0;
            if (gather.model) {
                item = Native<std::uint32_t>(gather.item_map, row * 4u);
                const std::uint32_t x_slot = gather.x_base + row * 0xF0u;
                const std::uint32_t y_slot = gather.y_base + row * 0xFCu;
                if (item && Native<std::uint32_t>(item, 0x14) == x_slot &&
                    Native<std::uint32_t>(item, 0x18) == y_slot)
                    record = reinterpret_cast<const void*>(Native<std::uint32_t>(y_slot, 0));
                if (record && Native<std::uint32_t>(
                        static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(record)), 0x2C) != row)
                    record = nullptr;
            }
            gather.records[row] = record;
            gather.items[row] = record ? item : 0;
            gather.tokens[row] = kNoBattleIndex;
            if (!record) {
                pose = {};
                gather.inputs[row] = {};
                continue;
            }
            const auto receiver = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(record));
            // Native admission above proves token==row; duplicate native tokens are impossible.
            const std::uint32_t token = gather.model ? row : hot.ids[row].full_serial;
            BattleIndex battle_row = gather.model ? BattleIdentityFindCurrent(state, token) : row;
            if (battle_row != kNoBattleIndex && bindings[battle_row].record != record)
                battle_row = kNoBattleIndex;
            if (battle_row != kNoBattleIndex) {
                pose.id = hot.ids[battle_row];
            } else {
                if (state.PhaseSequence() > (std::numeric_limits<std::uint32_t>::max)()) return 1;
                const auto* old = gather.previous ? gather.previous->Find(token, record) : nullptr;
                pose.id = {token, old ? old->id.incarnation :
                    static_cast<std::uint32_t>(state.PhaseSequence())};
            }
            if (gather.model) {
                // Completed native-tail pose, not the earlier committed Movement pose.
                for (std::uint32_t component = 0; component != 3; ++component)
                    pose.position[component] = Native<float>(receiver, 0x48 + 4 * component);
                pose.heading = Native<std::uint16_t>(receiver, 0x64);
                pose.active = Native<std::uint8_t>(receiver, 0x30);
                if (gather.measure_pose_window && battle_row != kNoBattleIndex) {
                    auto& counters = gather.pose_window[lane];
                    ++counters.eligible;
                    // Compare the already-loaded tail pose bitwise, including signed zero/NaNs.
                    if (std::memcmp(&pose.position[0], &hot.x[battle_row], sizeof(float)) != 0 ||
                        std::memcmp(&pose.position[1], &hot.y[battle_row], sizeof(float)) != 0 ||
                        std::memcmp(&pose.position[2], &hot.z[battle_row], sizeof(float)) != 0 ||
                        pose.heading != hot.headings[battle_row] ||
                        pose.active != hot.active[battle_row])
                        ++counters.changed;
                }
                if (!CaptureNativeInputs(receiver, gather.model, gather.image, pose, gather.inputs[row]))
                    return 1;
                gather.inputs[row].shared_battle_identity = battle_row != kNoBattleIndex;
                if (!CaptureNativeScalar(item, gather.image, gather.inputs[row], code_proof)) return 1;
            } else {
                pose.position[0] = hot.x[battle_row];
                pose.position[1] = hot.y[battle_row];
                pose.position[2] = hot.z[battle_row];
                pose.heading = hot.headings[battle_row];
                pose.active = hot.active[battle_row];
            }
            pose.reserved = 0;
            gather.tokens[row] = token;
        }
    }
    // Nonzero returns and SEH faults are per-lane outcomes; only the joined owner calls Fail().
    return 0;
}

} // namespace

const BattlePresentationPose* BattlePresentationView::Find(std::uint32_t serial,
                                                          const void* native_record) const {
    if (!native_record) return nullptr;
    if (native_inputs_)
        return serial < entity_count_ && records_[serial] == native_record ? &poses_[serial] : nullptr;
    if (!index_) return nullptr;
    const std::uint32_t mask = index_capacity_ - 1;
    std::uint32_t slot = HashSerial(serial) & mask;
    for (std::uint32_t probe = 0; probe < index_capacity_; ++probe) {
        const BattleIndex row = index_[slot];
        if (row == kNoBattleIndex) return nullptr;
        if (tokens_[row] == serial)
            return records_[row] == native_record ? &poses_[row] : nullptr;
        slot = (slot + 1) & mask;
    }
    return nullptr;
}

const BattlePresentationInputs* BattlePresentationView::Inputs(const BattlePresentationPose* pose) const {
    if (!native_inputs_ || !pose || !poses_) return nullptr;
    const std::uintptr_t offset = reinterpret_cast<std::uintptr_t>(pose) -
                                  reinterpret_cast<std::uintptr_t>(poses_);
    if (offset % sizeof(*poses_) || offset / sizeof(*poses_) >= entity_count_) return nullptr;
    return inputs_ + offset / sizeof(*poses_);
}

const BattlePresentationPose* BattlePresentationView::FindPublished(std::uint32_t slot, const void* record,
                                                                    std::uint32_t item) const {
    const BattlePresentationPose* pose = Find(slot, record);
    return pose && items_[pose - poses_] == item ? pose : nullptr;
}

bool BattlePresentationView::NoteDeferred(std::uint32_t slot, std::uint32_t item) const {
    if (!deferred_ || slot >= slot_capacity_ || !item) return false;
    // Entry = item (high 32) | first-miss model tick + 1 (low 32). The next generation (one model tick
    // later) captures every legitimately late item, so the SAME item still deferred two ticks past its
    // first miss is not late publication. A different item in the slot is a fresh first miss.
    const std::uint32_t now = static_cast<std::uint32_t>(model_tick_) + 1u;
    const std::uint64_t fresh = (static_cast<std::uint64_t>(item) << 32) | now;
    std::uint64_t entry = deferred_[slot].load(std::memory_order_acquire);
    for (;;) {
        if (static_cast<std::uint32_t>(entry >> 32) != item || entry == 0) {
            if (deferred_[slot].compare_exchange_weak(entry, fresh, std::memory_order_acq_rel)) return true;
            continue;
        }
        return static_cast<std::uint32_t>(now - static_cast<std::uint32_t>(entry)) < 2u;
    }
}

void BattlePresentationView::NoteProduced(std::uint32_t slot) const {
    if (!deferred_ || slot >= slot_capacity_) return;
    if (deferred_[slot].load(std::memory_order_relaxed) != 0) deferred_[slot].store(0, std::memory_order_release);
}

bool BattlePresentationView::MatchesNativeLease(const kntwr_native_view::Lease& lease) const noexcept {
    const kntwr_native_view::View& current = lease.Get();
    return native_inputs_ && native_view_.system == current.system &&
        native_view_.model == current.model && native_view_.outer == current.outer &&
        native_view_.context == current.context &&
        native_view_.system_generation == current.system_generation &&
        native_view_.generation == current.generation;
}

BattleStorageRequirement BattlePresentation::StorageRequirement(std::uint32_t entities,
                                                               std::uint32_t occurrences) {
    const Layout layout = MakeLayout(entities, occurrences);
    return {layout.bytes, kAlignment, layout.valid};
}

bool BattlePresentation::Reset(BattleStorageLease lease, std::uint32_t entities,
                               std::uint32_t occurrences) {
    const Layout layout = MakeLayout(entities, occurrences);
    if (!layout.valid || !lease.data || lease.bytes < layout.bytes ||
        reinterpret_cast<std::uintptr_t>(lease.data) % kAlignment != 0 ||
        update_open_.load(std::memory_order_acquire)) return false;
    resetting_.store(true, std::memory_order_seq_cst);
    while (readers_[0].load(std::memory_order_seq_cst) || readers_[1].load(std::memory_order_seq_cst))
        std::this_thread::yield();
    front_.store(-1, std::memory_order_seq_cst);
    native_binding_.Reset();
    for (unsigned g = 0; g < 2; ++g) {
        std::byte* base = lease.data + g * layout.generation_bytes;
        BattlePresentationView& v = views_[g];
        v = BattlePresentationView();
        v.poses_ = reinterpret_cast<BattlePresentationPose*>(base + layout.poses);
        v.inputs_ = reinterpret_cast<BattlePresentationInputs*>(base + layout.inputs);
        v.tokens_ = reinterpret_cast<std::uint32_t*>(base + layout.tokens);
        v.items_ = reinterpret_cast<std::uint32_t*>(base + layout.items);
        v.records_ = reinterpret_cast<const void**>(base + layout.records);
        v.index_ = reinterpret_cast<BattleIndex*>(base + layout.index);
        v.occurrences_ = reinterpret_cast<BattleIndex*>(base + layout.occurrences);
        v.deferred_ = reinterpret_cast<std::atomic<std::uint64_t>*>(lease.data + layout.ledger);
        v.slot_capacity_ = entities;
        v.index_capacity_ = layout.index_capacity;
    }
    auto* ledger = reinterpret_cast<std::atomic<std::uint64_t>*>(lease.data + layout.ledger);
    for (std::uint32_t slot = 0; slot != entities; ++slot)
        ::new (static_cast<void*>(ledger + slot)) std::atomic<std::uint64_t>(0);
    entity_capacity_ = entities;
    occurrence_capacity_ = occurrences;
    native_model_ = native_image_base_ = 0;
    pool_ = nullptr;
    partitions_ = 1;
    closed_.store(false, std::memory_order_seq_cst);
    resetting_.store(false, std::memory_order_seq_cst);
    return true;
}

bool BattlePresentation::ConfigureNative(std::uint32_t model, std::uint32_t image_base) noexcept {
    if (!model || !image_base || front_.load(std::memory_order_acquire) >= 0 ||
        update_open_.load(std::memory_order_acquire) || closed_.load(std::memory_order_acquire) ||
        !OrientationCode(image_base)) return false;
    const kntwr_native_view::Result source = native_binding_.BindModel(model);
    if (source != kntwr_native_view::Result::Live &&
        source != kntwr_native_view::Result::Empty &&
        source != kntwr_native_view::Result::Retired) {
        native_binding_.Reset();
        return false;
    }
    native_model_ = model;
    native_image_base_ = image_base;
    return true;
}

bool BattlePresentation::ConfigureSchedule(ntw_pool* pool, std::uint32_t partitions) noexcept {
    if (!entity_capacity_ || !partitions || partitions > kBattleScheduleMaxPartitions ||
        front_.load(std::memory_order_acquire) >= 0 ||
        update_open_.load(std::memory_order_acquire) || closed_.load(std::memory_order_acquire))
        return false;
    pool_ = pool;
    partitions_ = partitions;
    return true;
}

bool BattlePresentation::BeginUpdate() {
    if (closed_.load(std::memory_order_acquire) || resetting_.load(std::memory_order_acquire)) return false;
    bool expected = false;
    return update_open_.compare_exchange_strong(expected, true, std::memory_order_acq_rel);
}

void BattlePresentation::RetireUpdate() noexcept {
    update_open_.store(false, std::memory_order_release);
}

void BattlePresentation::Fail() {
    closed_.store(true, std::memory_order_seq_cst);
    update_open_.store(false, std::memory_order_release);
}

BattlePresentationResult BattlePresentation::Publish(const BattleState& state, bool initial) {
    CaptureFp fp;
    if (!update_open_.load(std::memory_order_acquire) || closed_.load(std::memory_order_acquire)) {
        Fail();
        return BattlePresentationResult::Error;
    }
    const std::int32_t front = front_.load(std::memory_order_acquire);
    const BattleTableCounts& counts = state.TableCounts();
    const BattleHotSoA& hot = state.Hot();
    const bool phase_ok = !state.PhaseActive() && state.PhaseSequence() != 0 &&
        (initial ? state.Phase() == BattlePhase::Preparation
                 : state.Phase() == BattlePhase::Movement);
    const BattlePresentationView* previous = front >= 0 ? &views_[front] : nullptr;
    const bool order_ok = initial ? front < 0
        : previous && state.LifetimeEpoch() == previous->lifetime_epoch_ &&
          state.StorageEpoch() == previous->storage_epoch_ &&
          state.PhaseSequence() > previous->phase_sequence_ &&
          state.NativeModelTick() >= previous->model_tick_;
    // Native mode publishes the SPARSE completed-item map ctx+0x1C[slot] (stored by the native render
    // setup only after the item's constructor seeded its X/Y slots), whose extent is the slot count.
    // Dense D2 position is not item identity. Only the source can authorize an empty native display.
    std::uint32_t entities = counts.entities, item_map = 0, x_base = 0, y_base = 0;
    kntwr_native_view::Lease native_lease;
    if (native_model_) {
        const kntwr_native_view::Result source = native_binding_.Acquire(0, native_lease);
        if (source == kntwr_native_view::Result::Retired) {
            // Do not install even an empty bank or advance completed-frame evidence.
            RetireUpdate();
            return BattlePresentationResult::Retired;
        }
        if ((source != kntwr_native_view::Result::Live &&
             source != kntwr_native_view::Result::Empty) ||
            native_lease.Get().model != native_model_) {
            Fail();
            return BattlePresentationResult::Error;
        }
        entities = 0;
        if (source == kntwr_native_view::Result::Live) {
            const std::uint32_t context = native_lease.Get().context;
            if (!context) { Fail(); return BattlePresentationResult::Error; }
            // FIRST native resource read: the source lease already pins this exact incarnation.
            entities = Native<std::uint32_t>(context, 0x18);
            item_map = Native<std::uint32_t>(context, 0x1C);
            x_base = Native<std::uint32_t>(context, 0x28C);
            y_base = Native<std::uint32_t>(context, 0x290);
            if (entities && (!item_map || !x_base || !y_base)) {
                Fail();
                return BattlePresentationResult::Error;
            }
        }
    }
    if (!phase_ok || !order_ok || entities > entity_capacity_ ||
        counts.occurrences > occurrence_capacity_ || !hot.ids || !hot.x || !hot.y || !hot.z ||
        !hot.headings || !hot.active || !state.Bindings() ||
        (counts.occurrences && !state.OccurrenceToSlot())) {
        Fail();
        return BattlePresentationResult::Error;
    }
    const std::int32_t back = front < 0 ? 0 : 1 - front;
    // Only a task that started two publications ago can still hold the back generation; it
    // never waits for this thread, so the drain is bounded by one native snapshot task.
    while (readers_[back].load(std::memory_order_seq_cst)) std::this_thread::yield();
    BattlePresentationView& v = views_[back];
    // The back bank is unpublished, so its lookup mode/bounds can be installed before gathering.
    // Native tokens are direct row indices; only standalone State serials need a hash index.
    v.native_inputs_ = native_model_ != 0;
    v.entity_count_ = entities;
    if (!native_model_)
        for (std::uint32_t i = 0; i < v.index_capacity_; ++i) v.index_[i] = kNoBattleIndex;
    const BattleNativeBinding* bindings = state.Bindings();
    const std::uint32_t lanes = entities < partitions_ ? entities : partitions_;
    const auto* matching_previous = previous && previous->MatchesNativeLease(native_lease) ? previous : nullptr;
    PresentationGather gather{&state, matching_previous, v.poses_, v.inputs_, v.tokens_, v.items_,
        v.records_, native_model_, native_image_base_, item_map, x_base, y_base, entities, lanes};
    gather.measure_pose_window = !initial && native_model_ && BattleProbeTimingActive();
    const BattleScheduleRange range{0, lanes, &GatherPresentationInputs, &gather};
    const BattleSchedulePhase phase{kBattleScheduleGatherPhase, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request{};
    request.pool = pool_;
    request.partition_limit = partitions_;
    request.phases = &phase;
    request.phase_count = 1;
    // The executor catches lane faults and joins all writers. A refusal before dispatch runs
    // these identical partitions serially; no partial work is retried or made visible.
    if (ExecuteBattleSchedule(request).status != BattleScheduleStatus::Completed) {
        Fail();
        return BattlePresentationResult::Error;
    }
    // Attempt-local authentication evidence only: no code-proof bit enters a view or digest.
    for (std::uint32_t lane = 1; lane < lanes; ++lane)
        gather.code_proof[0] |= gather.code_proof[lane];
    if (!native_model_) {
        const std::uint32_t mask = v.index_capacity_ - 1;
        for (BattleIndex row = 0; row < entities; ++row) {
            if (!v.records_[row]) continue;
            const std::uint32_t token = v.tokens_[row];
            std::uint32_t slot = HashSerial(token) & mask;
            while (v.index_[slot] != kNoBattleIndex) {
                if (v.tokens_[v.index_[slot]] == token) {
                    Fail();
                    return BattlePresentationResult::Error;
                }
                slot = (slot + 1) & mask;
            }
            v.index_[slot] = row;
        }
    }
    for (std::uint32_t occurrence = 0; occurrence < counts.occurrences; ++occurrence) {
        const BattleIndex row = state.OccurrenceToSlot()[occurrence];
        if (row >= counts.entities || !bindings[row].record) {
            Fail();
            return BattlePresentationResult::Error;
        }
        // The occurrence belongs to committed SIM state. Its record may have retired/rebound in
        // the native tail: use its captured token and keep the record as an opaque identity key.
        const std::uint32_t occurrence_token = hot.ids[row].full_serial;
        const BattlePresentationPose* pose = v.Find(occurrence_token, bindings[row].record);
        if (!pose && !native_model_) { Fail(); return BattlePresentationResult::Error; }
        // A native record not yet in the completed-item map is a late publication, not an error: the
        // action stays attributable to State and joins the presentation view when its item is published.
        v.occurrences_[occurrence] = pose ? static_cast<BattleIndex>(pose - v.poses_) : kNoBattleIndex;
    }
    v.occurrence_count_ = counts.occurrences;
    v.lifetime_epoch_ = state.LifetimeEpoch();
    v.storage_epoch_ = state.StorageEpoch();
    v.model_tick_ = state.NativeModelTick();
    v.phase_sequence_ = state.PhaseSequence();
    v.phase_ = state.Phase();
    v.native_view_ = native_lease.Get();
    front_.store(back, std::memory_order_seq_cst);
    update_open_.store(false, std::memory_order_release);
    // Only the joined owner stages C1, after every publication refusal point.
    // Adapter tick commit owns the wire; failed/partial ticks publish no counters.
    if (gather.measure_pose_window) {
        std::uint64_t eligible = 0, changed = 0;
        for (std::uint32_t lane = 0; lane < lanes; ++lane) {
            eligible += gather.pose_window[lane].eligible;
            changed += gather.pose_window[lane].changed;
        }
        SetPoseWindowC1(eligible, changed);
    }
    return BattlePresentationResult::Published;
}

BattlePresentationResult BattlePresentation::Initialize(const BattleState& prepared) {
    return Publish(prepared, true);
}

BattlePresentationResult BattlePresentation::FinishUpdate(const BattleState& completed) {
    return Publish(completed, false);
}

void BattlePresentation::CancelUpdate() {
    Fail();
    while (readers_[0].load(std::memory_order_seq_cst) || readers_[1].load(std::memory_order_seq_cst))
        std::this_thread::yield();
    native_binding_.Reset();
    native_model_ = native_image_base_ = 0;
}

const BattlePresentationView* BattlePresentation::AcquireRead() const {
    for (;;) {
        if (closed_.load(std::memory_order_seq_cst) || resetting_.load(std::memory_order_seq_cst)) return nullptr;
        const std::int32_t g = front_.load(std::memory_order_seq_cst);
        if (g < 0) return nullptr;
        readers_[g].fetch_add(1, std::memory_order_seq_cst);
        if (front_.load(std::memory_order_seq_cst) == g && !closed_.load(std::memory_order_seq_cst) &&
            !resetting_.load(std::memory_order_seq_cst)) return &views_[g];
        readers_[g].fetch_sub(1, std::memory_order_seq_cst);
    }
}

void BattlePresentation::ReleaseRead(const BattlePresentationView* view) const {
    readers_[view == &views_[1] ? 1 : 0].fetch_sub(1, std::memory_order_seq_cst);
}

kntwr_native_view::Result BattlePresentation::AcquireNativeRead(
    std::uint32_t expected_context, kntwr_native_view::Lease& lease) const noexcept {
    return native_binding_.Acquire(expected_context, lease);
}

kntwr_native_view::Result BattlePresentation::ClassifyUnpublishedNative(
    std::uint32_t expected_context) const noexcept {
    // No front exists to pin. Keep binding access and local-lease release inside this pin;
    // no native resources may be consumed using the returned classification.
    readers_[0].fetch_add(1, std::memory_order_seq_cst);
    kntwr_native_view::Lease lease;
    kntwr_native_view::Result source = kntwr_native_view::Result::Unobserved;
    if (!closed_.load(std::memory_order_seq_cst) && !resetting_.load(std::memory_order_seq_cst))
        source = native_binding_.Acquire(expected_context, lease);
    lease.Release();
    readers_[0].fetch_sub(1, std::memory_order_seq_cst);
    return source;
}

} // namespace kntwr_battle
