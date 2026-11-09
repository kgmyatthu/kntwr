// Behavioral qualification of activation storage, schedule barriers and refusal lifecycle.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <xmmintrin.h>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>
#include <cstring>
#include "../src/battle/native_battle_state.h"
#include "../src/battle/native_battle_identity.h"
#include "../src/battle/native_battle_storage.h"
#include "../src/battle/native_battle_schedule.h"

namespace {
using namespace kntwr_battle;
struct Checks {
    unsigned failures = 0;
    bool Require(bool value, const char* name) {
        if (!value) { ++failures; std::fprintf(stderr, "battle capacity: %s\n", name); }
        return value;
    }
};
std::uint16_t ControlWord() {
    std::uint16_t value;
    __asm { fnstcw value }
    return value;
}
void SetControlWord(std::uint16_t value) {
    __asm { fldcw value }
    (void)value;
}
struct FPGuard {
    std::uint16_t cw = ControlWord();
    unsigned csr = _mm_getcsr();
    ~FPGuard() { SetControlWord(cw); _mm_setcsr(csr); }
};
struct ScheduleProbe {
    unsigned visits[41]{};
    unsigned second[41]{};
    unsigned completed = 0;
    unsigned mode = 0;
};
std::uint32_t __cdecl ProbeWork(void* opaque, std::uint32_t phase, std::uint32_t,
                               std::uint32_t begin, std::uint32_t end) {
    auto& probe = *static_cast<ScheduleProbe*>(opaque);
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) return 0xf001;
    if (probe.mode == 2) RaiseException(0xe0421021u, 0, 0, nullptr);
    if (phase == 2) {
        for (unsigned i = 0; i != 41; ++i) if (probe.visits[i] != 1) return 0xf002;
        if (probe.completed != 1) return 0xf003;
    }
    for (unsigned i = begin; i != end; ++i) {
        if (phase == 1) ++probe.visits[i]; else ++probe.second[i];
        const __m128 rounded = _mm_add_ss(_mm_set_ss(16777216.0f), _mm_set_ss(1.0f));
        if (_mm_cvtss_f32(_mm_sub_ss(rounded, _mm_set_ss(16777216.0f))) != 0.0f)
            return 0xf004;
    }
    SetControlWord(0x0e7f);
    _mm_setcsr(0x7f80);
    if (probe.mode == 1) return 100u + begin;
    return 0;
}
std::uint32_t __cdecl ProbeComplete(void* opaque, std::uint32_t phase) {
    auto& probe = *static_cast<ScheduleProbe*>(opaque);
    if (ControlWord() != 0x027f || _mm_getcsr() != 0x1f80) return 0xf005;
    for (unsigned i = 0; i != 41; ++i)
        if ((phase == 1 ? probe.visits[i] : probe.second[i]) != 1) return 0xf006;
    ++probe.completed;
    SetControlWord(0x0e7f);
    _mm_setcsr(0x7f80);
    if (probe.mode == 3) RaiseException(0xe0421022u, 0, 0, nullptr);
    return probe.mode == 4 ? 0xf007 : 0;
}
bool ScheduleLifecycle(Checks& check, ntw_pool* pool = nullptr) {
    FPGuard restore;
    SetControlWord(0x0a7f); _mm_setcsr(0x5f80);
    ScheduleProbe probe;
    BattleScheduleRange ranges[] = {{0, 41, &ProbeWork, &probe}, {0, 41, &ProbeWork, &probe}};
    BattleSchedulePhase phases[] = {
        {1, 0, &ranges[0], 1, &ProbeComplete, &probe},
        {2, 1, &ranges[1], 1, &ProbeComplete, &probe}
    };
    BattleScheduleRequest request{pool, 7, 0x027f, 0, 0x1f80, phases, 2};
    auto result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::Completed && result.completed_phases == 2 &&
                  probe.completed == 2, "all phase outputs visible before completion and dependent work");
    check.Require(ControlWord() == 0x0a7f && _mm_getcsr() == 0x5f80,
                  "dirty work and completion callbacks preserve caller FP controls");

    probe = ScheduleProbe{};
    phases[1].dependency_mask = 2;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status != BattleScheduleStatus::Completed && probe.visits[0] == 0 &&
                  probe.completed == 0, "invalid later dependency refuses entire request before first work");
    phases[1].dependency_mask = 1;
    ranges[1].ordinal_begin = 42;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status != BattleScheduleStatus::Completed && probe.visits[0] == 0,
                  "invalid later range cannot partially execute an earlier phase");
    ranges[1].ordinal_begin = 0;
    request.x87_control = 0x037f;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status != BattleScheduleStatus::Completed && probe.visits[0] == 0,
                  "noncanonical x87 backend is refused before computation");
    request.x87_control = 0x027f;
    request.mxcsr = 0x3f80;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status != BattleScheduleStatus::Completed && probe.visits[0] == 0,
                  "noncanonical SSE backend is refused before computation");
    request.mxcsr = 0x1f80;

    probe.mode = 1;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::WorkFailed && result.detail == 100 &&
                  result.partition == 0 && result.completed_phases == 0 && probe.completed == 0 &&
                  probe.second[0] == 0, "lowest failing partition wins and no failed phase publishes");
    for (unsigned i = 0; i != 41; ++i)
        check.Require(probe.visits[i] == 1, "failed dispatch drains each already-started partition without replay");
    probe = ScheduleProbe{}; probe.mode = 2;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::WorkFault && result.exception_code == 0xe0421021u &&
                  probe.completed == 0 && probe.second[0] == 0,
                  "work fault cannot publish or run dependent gameplay");
    probe = ScheduleProbe{}; probe.mode = 3;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::CompletionFault && result.exception_code == 0xe0421022u &&
                  result.completed_phases == 0 && probe.second[0] == 0,
                  "publication fault blocks later phases");
    probe = ScheduleProbe{}; probe.mode = 4;
    result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::CompletionFailed && result.detail == 0xf007 &&
                  result.completed_phases == 0 && probe.second[0] == 0,
                  "failed completion is not reported as a committed phase");
    probe = ScheduleProbe{};
    result = ExecuteBattleSchedule(request);
    check.Require(result.status == BattleScheduleStatus::Completed && probe.completed == 2 &&
                  probe.second[40] == 1, "failed native callbacks do not poison the next complete schedule on the same live team");
    check.Require(ControlWord() == 0x0a7f && _mm_getcsr() == 0x5f80,
                  "failure and SEH exits restore caller FP controls");
    return check.failures == 0;
}
bool MappedReservation(Checks& check, const BattleStorage& storage, const void* address,
                       MEMORY_BASIC_INFORMATION& first) {
    const auto initial_failures = check.failures;
    MEMORY_BASIC_INFORMATION region{};
    if (!check.Require(address && VirtualQuery(address, &first, sizeof(first)) == sizeof(first) &&
                       first.State == MEM_COMMIT && first.AllocationBase,
                       "arena storage resides in a real committed reservation")) return false;
    const auto base = reinterpret_cast<std::uintptr_t>(first.AllocationBase);
    auto cursor = base;
    std::size_t reserved = 0, committed = 0;
    bool tail = false;
    for (;;) {
        if (!check.Require(VirtualQuery(reinterpret_cast<void*>(cursor), &region, sizeof(region)) == sizeof(region),
                           "arena reservation is queryable through its end")) return false;
        if (reinterpret_cast<std::uintptr_t>(region.AllocationBase) != base) break;
        if (!check.Require(reinterpret_cast<std::uintptr_t>(region.BaseAddress) == cursor &&
                           region.RegionSize && region.Type == MEM_PRIVATE &&
                           (region.State == MEM_COMMIT || region.State == MEM_RESERVE) &&
                           region.RegionSize <= (std::numeric_limits<std::uintptr_t>::max)() - cursor,
                           "arena regions form one contiguous private allocation")) return false;
        if (region.State == MEM_COMMIT) {
            check.Require(!tail && region.Protect == PAGE_READWRITE,
                          "committed arena is a writable prefix, never a second reservation");
            committed += region.RegionSize;
        } else {
            tail = true;
        }
        reserved += region.RegionSize;
        cursor += region.RegionSize;
    }
    check.Require(reserved == storage.Accounting().arena_reserved_bytes &&
                  committed == storage.Accounting().arena_committed_bytes && committed <= reserved,
                  "accounted reserve and commit equal actual VirtualQuery regions including the reserved tail");
    return check.failures == initial_failures;
}
bool MappedArena(Checks& check, const BattleStorage& storage, const BattleStoragePlan& plan) {
    MEMORY_BASIC_INFORMATION region{};
    if (!MappedReservation(check, storage, storage.Lease(BattleStorageSlot::State).data, region))
        return false;
    const auto base = reinterpret_cast<std::uintptr_t>(region.AllocationBase);
    const auto committed = storage.Accounting().arena_committed_bytes;
    for (std::size_t i = 0; i != kBattleStorageSlots; ++i) {
        const auto lease = storage.Lease(static_cast<BattleStorageSlot>(i));
        if (!plan.slots[i].bytes) continue;
        const auto address = reinterpret_cast<std::uintptr_t>(lease.data);
        if (!check.Require(lease.bytes == plan.slots[i].bytes && address >= base &&
                           address - base <= committed && lease.bytes <= committed - (address - base) &&
                           address % plan.slots[i].alignment == 0,
                           "every aligned lease, including above-granularity slack, lies inside the committed prefix"))
            return false;
        lease.data[0] = std::byte{0x4b};
        lease.data[lease.bytes - 1] = std::byte{0x2a};
    }
    return check.failures == 0;
}
bool StorageSizing(Checks& check) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const std::size_t alignments[] = {64, system.dwPageSize,
                                     static_cast<std::size_t>(system.dwAllocationGranularity) * 2,
                                     static_cast<std::size_t>(system.dwAllocationGranularity) * 16};
    for (const auto alignment : alignments) {
        BattleStoragePlan plan;
        plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] =
            {static_cast<std::size_t>(system.dwPageSize) + 1, alignment, true};
        plan.slots[static_cast<unsigned>(BattleStorageSlot::Spatial)] = {17, 16, true};
        plan.external_reserved_bytes = 16384;
        plan.external_committed_bytes = 8192;
        std::size_t bytes = 93;
        BattleStorage storage;
        if (!check.Require(BattleStorage::RequiredBytes(plan, bytes) && storage.Reserve(plan) &&
                           storage.Activate(plan),
                           "checked arena sizing and staged activation accept supported alignment")) {
            check.Require(storage.Release(), "failed sizing activation releases any candidate");
            continue;
        }
        const auto lease = storage.Lease(BattleStorageSlot::State);
        check.Require(bytes == storage.Accounting().arena_reserved_bytes &&
                      storage.Accounting().arena_committed_bytes % system.dwPageSize == 0 &&
                      bytes % system.dwAllocationGranularity == 0 &&
                      lease.bytes == static_cast<std::size_t>(system.dwPageSize) + 1 &&
                      reinterpret_cast<std::uintptr_t>(lease.data) % alignment == 0 &&
                      storage.Accounting().total_reserved_bytes == bytes + 16384,
                      "normal, page and above-granularity layouts size exactly the one activated arena");
        MappedArena(check, storage, plan);
        check.Require(storage.Release(), "sized active arena releases successfully");
    }
    BattleStoragePlan empty;
    std::size_t bytes = 93;
    BattleStorage storage;
    const auto initial_epoch = storage.Epoch();
    if (check.Require(BattleStorage::RequiredBytes(empty, bytes) && bytes == 0 &&
                      storage.Reserve(empty) && storage.Activate(empty),
                      "empty staged layout requires no private arena allocation")) {
        check.Require(storage.Active() && storage.Epoch() != initial_epoch &&
                      !storage.Lease(BattleStorageSlot::State).data &&
                      storage.Accounting().arena_reserved_bytes == bytes &&
                      storage.Accounting().total_reserved_bytes == 0,
                      "empty activation has a real lifetime without a duplicate or dummy authority");
        const auto active_epoch = storage.Epoch();
        check.Require(storage.Release() && !storage.Active() && !storage.Reserved() &&
                      storage.Epoch() != active_epoch,
                      "empty active storage releases its lifetime without VirtualAlloc");
    }
    BattleStoragePlan invalid[8];
    invalid[0].slots[0].valid = false;
    invalid[1].slots[0].alignment = 0;
    invalid[2].slots[0].alignment = 3;
    const auto maximum = (std::numeric_limits<std::size_t>::max)();
    invalid[3].slots[0] = {maximum, 1, true};
    invalid[3].slots[1] = {1, 1, true};
    invalid[4].slots[0] = {maximum, 1, true};
    invalid[5].slots[0] = {maximum - system.dwPageSize, alignments[2], true};
    invalid[6].slots[0] = {maximum - system.dwPageSize + 1, 1, true};
    invalid[7].activation_scratch_bytes = maximum;
    for (const auto& plan : invalid) {
        bytes = 93;
        check.Require(!BattleStorage::RequiredBytes(plan, bytes) && bytes == 93,
                      "invalid slot, alignment and payload/page/reservation/slack overflow preserve sizing output");
        const auto epoch = storage.Epoch();
        check.Require(!storage.Reserve(plan) && !storage.Active() && !storage.Reserved() &&
                      storage.Epoch() == epoch &&
                      !storage.Lease(BattleStorageSlot::State).data &&
                      storage.Accounting().total_reserved_bytes == 0 &&
                      storage.Accounting().total_committed_bytes == 0,
                      "invalid reservation and commit sizing cannot publish partial arena state");
    }
    return check.failures == 0;
}
bool CandidateAdmission(Checks& check) {
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const std::size_t page = system.dwPageSize, granularity = system.dwAllocationGranularity;
    for (unsigned scratch_dominates = 0; scratch_dominates != 2; ++scratch_dominates) {
        BattleStoragePlan plan;
        plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] =
            {scratch_dominates ? page + 1 : granularity + page + 1, 64, true};
        plan.slots[static_cast<unsigned>(BattleStorageSlot::Spatial)] = {17, 16, true};
        plan.activation_scratch_bytes = scratch_dominates ? granularity + page + 1 : 17;
        plan.external_reserved_bytes = 16384;
        plan.external_committed_bytes = 8192;
        BattleStorage storage;
        const auto initial_epoch = storage.Epoch();
        std::size_t bytes = 0;
        if (!check.Require(BattleStorage::RequiredBytes(plan, bytes) && storage.Reserve(plan),
                           "admission reserves one candidate for either dominant layout")) return false;
        const auto scratch = storage.Scratch();
        if (!check.Require(scratch.data && scratch.bytes == plan.activation_scratch_bytes,
                           "candidate scratch exposes exactly the requested borrowed prefix")) {
            check.Require(storage.Release(), "invalid scratch candidate releases");
            return false;
        }
        MEMORY_BASIC_INFORMATION candidate{};
        if (!MappedReservation(check, storage, scratch.data, candidate)) {
            check.Require(storage.Release(), "unqualified candidate releases");
            return false;
        }
        const auto accounting = storage.Accounting();
        check.Require(storage.Reserved() && !storage.Active() && storage.Epoch() == initial_epoch &&
                      scratch.data == candidate.AllocationBase &&
                      bytes == 2 * granularity && accounting.arena_reserved_bytes == bytes &&
                      accounting.arena_committed_bytes == granularity + 2 * page &&
                      accounting.payload_bytes == (scratch_dominates ? page + 18 : granularity + page + 18) &&
                      accounting.payload_bytes + accounting.alignment_bytes == bytes &&
                      accounting.external_reserved_bytes == 16384 && accounting.external_committed_bytes == 8192 &&
                      accounting.total_reserved_bytes == bytes + 16384 &&
                      accounting.total_committed_bytes == granularity + 2 * page + 8192,
                      "candidate accounts max(normal layout,scratch), not their sum or duplicate external VA");
        for (std::size_t i = 0; i != kBattleStorageSlots; ++i) {
            const auto lease = storage.Lease(static_cast<BattleStorageSlot>(i));
            check.Require(!lease.data && !lease.bytes, "candidate cannot publish any module lease");
        }
        scratch.data[0] = std::byte{0x4b};
        scratch.data[scratch.bytes - 1] = std::byte{0x2a};
        check.Require(!storage.Reserve(plan) && storage.Epoch() == initial_epoch &&
                      storage.Scratch().data == scratch.data,
                      "a second reservation cannot replace the retained candidate");
        BattleStoragePlan rejected[7] = {plan, plan, plan, plan, plan, plan, plan};
        ++rejected[0].slots[static_cast<unsigned>(BattleStorageSlot::State)].bytes;
        ++rejected[1].activation_scratch_bytes;
        rejected[2].external_committed_bytes = rejected[2].external_reserved_bytes + 1;
        rejected[3].external_reserved_bytes = (std::numeric_limits<std::size_t>::max)();
        rejected[4].legacy_speculation_bytes = 1;
        rejected[5].slots[static_cast<unsigned>(BattleStorageSlot::State)].alignment = 128;
        rejected[6].slots[static_cast<unsigned>(BattleStorageSlot::Units)].alignment = 2;
        for (const auto& invalid : rejected) {
            check.Require(!storage.Activate(invalid) && storage.Reserved() && !storage.Active() &&
                          storage.Epoch() == initial_epoch && storage.Scratch().data == scratch.data &&
                          storage.Scratch().bytes == scratch.bytes &&
                          !storage.Lease(BattleStorageSlot::State).data &&
                          storage.Accounting().arena_reserved_bytes == accounting.arena_reserved_bytes &&
                          storage.Accounting().arena_committed_bytes == accounting.arena_committed_bytes &&
                          storage.Accounting().total_reserved_bytes == accounting.total_reserved_bytes &&
                          storage.Accounting().total_committed_bytes == accounting.total_committed_bytes &&
                          scratch.data[0] == std::byte{0x4b} &&
                          scratch.data[scratch.bytes - 1] == std::byte{0x2a},
                          "rejected layout or external approval preserves the candidate without lease or epoch publication");
        }
        plan.external_reserved_bytes = 32768;
        plan.external_committed_bytes = 12288;
        scratch.data[0] = scratch.data[scratch.bytes - 1] = std::byte{0};
        if (!check.Require(storage.Activate(plan), "valid final external approval activates the existing candidate")) {
            check.Require(storage.Release(), "rejected final activation releases its candidate");
            return false;
        }
        MEMORY_BASIC_INFORMATION active{};
        const auto state = storage.Lease(BattleStorageSlot::State);
        check.Require(state.data == scratch.data &&
                      VirtualQuery(state.data, &active, sizeof(active)) == sizeof(active) &&
                      active.AllocationBase == candidate.AllocationBase &&
                      storage.Accounting().arena_reserved_bytes == accounting.arena_reserved_bytes &&
                      storage.Accounting().arena_committed_bytes == accounting.arena_committed_bytes &&
                      storage.Accounting().external_reserved_bytes == 32768 &&
                      storage.Accounting().external_committed_bytes == 12288 &&
                      storage.Accounting().total_reserved_bytes == bytes + 32768 &&
                      storage.Accounting().total_committed_bytes == granularity + 2 * page + 12288 &&
                      storage.Active() && storage.Epoch() != initial_epoch &&
                      !storage.Scratch().data && !storage.Scratch().bytes,
                      "activation retains the real allocation and commit while replacing only external approval and publishing leases");
        MappedArena(check, storage, plan);
        check.Require(storage.Release(), "admitted candidate releases successfully");
    }
    BattleStoragePlan scratch_only;
    scratch_only.activation_scratch_bytes = page + 1;
    BattleStorage cancelled;
    const auto initial_epoch = cancelled.Epoch();
    if (!check.Require(cancelled.Reserve(scratch_only), "scratch-only admission reserves a cancellable candidate"))
        return false;
    MEMORY_BASIC_INFORMATION candidate{};
    MappedReservation(check, cancelled, cancelled.Scratch().data, candidate);
    check.Require(cancelled.Accounting().arena_reserved_bytes == granularity &&
                  cancelled.Accounting().arena_committed_bytes == 2 * page &&
                  cancelled.Accounting().payload_bytes == 0,
                  "scratch-only reservation is charged despite having no active module payload");
    check.Require(cancelled.Release() && !cancelled.Reserved() && !cancelled.Active() &&
                  cancelled.Epoch() == initial_epoch && !cancelled.Scratch().data &&
                  !cancelled.Lease(BattleStorageSlot::State).data &&
                  cancelled.Accounting().total_reserved_bytes == 0 &&
                  cancelled.Accounting().total_committed_bytes == 0,
                  "candidate cancellation releases actual storage without inventing an active lifetime");
    check.Require(cancelled.Release() && cancelled.Epoch() == initial_epoch,
                  "cancelled candidate release is idempotent");
    return check.failures == 0;
}
bool StorageLifecycle(Checks& check) {
    BattleStorage storage;
    BattleStoragePlan plan;
    for (auto& slot : plan.slots) slot = {0, 1, true};
    plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] = {137, 64, true};
    plan.slots[static_cast<unsigned>(BattleStorageSlot::Spatial)] = {4097, 256, true};
    plan.external_reserved_bytes = 16384;
    plan.external_committed_bytes = 8192;
    const auto initial_epoch = storage.Epoch();
    BattleStoragePlan invalid = plan;
    invalid.legacy_speculation_bytes = 448;
    check.Require(!storage.Reserve(invalid) && !storage.Active() && storage.Epoch() == initial_epoch,
                  "selected architecture refuses a coexisting legacy speculation arena");
    invalid = plan; invalid.external_committed_bytes = invalid.external_reserved_bytes + 1;
    check.Require(!storage.Reserve(invalid) && storage.Epoch() == initial_epoch,
                  "invalid external VA accounting is transactional");
    invalid = plan; invalid.slots[0].alignment = 3;
    check.Require(!storage.Reserve(invalid), "non-power-of-two alignment cannot publish a lease");
    invalid = plan; invalid.slots[0].valid = false;
    check.Require(!storage.Reserve(invalid), "invalid module requirement rejects complete reservation");
    invalid = plan; invalid.slots[0].bytes = (std::numeric_limits<std::size_t>::max)();
    check.Require(!storage.Reserve(invalid), "checked payload arithmetic rejects overflow before allocation");
    invalid = plan; invalid.slots[0].alignment = 0;
    check.Require(!storage.Reserve(invalid), "zero alignment rejects reservation before allocation");
    invalid = plan;
    invalid.external_reserved_bytes = (std::numeric_limits<std::size_t>::max)();
    check.Require(!storage.Reserve(invalid) && !storage.Active() && !storage.Reserved() &&
                  storage.Epoch() == initial_epoch && !storage.Lease(BattleStorageSlot::State).data &&
                  storage.Accounting().total_reserved_bytes == 0,
                  "arena plus external reservation overflow leaves no published authority");
    check.Require(!storage.Activate(plan) && storage.Epoch() == initial_epoch &&
                  !storage.Reserved() && !storage.Lease(BattleStorageSlot::State).data,
                  "activation without a candidate cannot allocate or publish a lifetime");
    if (!check.Require(storage.Reserve(plan) && storage.Activate(plan),
                       "valid staged activation publishes one reusable arena")) return false;
    const auto epoch = storage.Epoch();
    const auto state = storage.Lease(BattleStorageSlot::State);
    const auto spatial = storage.Lease(BattleStorageSlot::Spatial);
    const auto accounting = storage.Accounting();
    check.Require(state.data && state.bytes == 137 && spatial.data && spatial.bytes == 4097 &&
                  reinterpret_cast<std::uintptr_t>(state.data) % 64 == 0 &&
                  reinterpret_cast<std::uintptr_t>(spatial.data) % 256 == 0 &&
                  (state.data + state.bytes <= spatial.data || spatial.data + spatial.bytes <= state.data),
                  "aligned module leases are disjoint and expose requested payload only");
    check.Require(accounting.payload_bytes == 4234 && accounting.arena_reserved_bytes >= 4234 &&
                  accounting.arena_committed_bytes <= accounting.arena_reserved_bytes &&
                  accounting.total_reserved_bytes == accounting.arena_reserved_bytes + 16384 &&
                  accounting.total_committed_bytes == accounting.arena_committed_bytes + 8192,
                  "VA accounting includes shared authorities and page-rounded arena");
    check.Require(accounting.payload_bytes + accounting.alignment_bytes == accounting.arena_reserved_bytes &&
                  accounting.external_reserved_bytes == 16384 && accounting.external_committed_bytes == 8192,
                  "all interior and page padding belongs to the one arena accounting");
    state.data[0] = std::byte{0x4b};
    check.Require(!storage.Reserve(plan) && !storage.Activate(plan) && storage.Epoch() == epoch &&
                  storage.Lease(BattleStorageSlot::State).data == state.data && state.data[0] == std::byte{0x4b},
                  "reactivation cannot replace a live arena or transiently allocate duplicate state");
    check.Require(!storage.Lease(BattleStorageSlot::Count).data &&
                  !storage.Lease(BattleStorageSlot::Units).data &&
                  storage.Lease(BattleStorageSlot::Units).bytes == 0,
                  "invalid and empty module slots never alias another authority");
    check.Require(storage.Release() && !storage.Active() && !storage.Reserved() && storage.Epoch() != epoch &&
                  !storage.Lease(BattleStorageSlot::State).data && storage.Accounting().total_reserved_bytes == 0,
                  "release invalidates leases and accounts for no retained private VA");
    const auto released_epoch = storage.Epoch();
    check.Require(storage.Release() && storage.Epoch() == released_epoch, "empty release is idempotent");
    check.Require(storage.Reserve(plan) && storage.Activate(plan) && storage.Epoch() != released_epoch,
                  "a new activation gets a distinct storage lifetime");
    check.Require(storage.Release(), "reactivated arena releases successfully");
    return check.failures == 0;
}
bool IdentityReplacement(Checks& check) {
    const BattleStateCapacity capacity{2, 3, 0, 0, 0};
    const auto required = BattleState::StorageRequirement(capacity);
    BattleStoragePlan plan;
    plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] = required;
    BattleStorage arena;
    BattleState state;
    if (!check.Require(required.valid && arena.Reserve(plan),
                       "small identity state reserves the actual single candidate arena")) return false;
    const auto initial_lifetime = state.LifetimeEpoch(), initial_storage = state.StorageEpoch();
    check.Require(!state.Reset(arena.Lease(BattleStorageSlot::State), capacity) &&
                  state.LifetimeEpoch() == initial_lifetime && state.StorageEpoch() == initial_storage &&
                  !state.Lease().data,
                  "a real state consumer cannot bind a lease while its arena is only a candidate");
    if (!check.Require(arena.Activate(plan), "candidate activation admits the identity state lease")) return false;
    const auto lease = arena.Lease(BattleStorageSlot::State);
    if (!check.Require(state.Reset(lease, capacity), "state consumes its sole activation lease")) return false;
    unsigned original = 1, survivor = 2, replacement = 3, outsider = 4;
    constexpr std::uint32_t serial = UINT32_MAX;
    BattleIndex first = kNoBattleIndex, second = kNoBattleIndex, row = kNoBattleIndex;
    if (!check.Require(state.BeginPhase(BattlePhase::Preparation, 1) &&
                       BattleIdentityBeginCapture(state) &&
                       BattleIdentityRetain(state, serial, &original) &&
                       BattleIdentityRetain(state, 0, &survivor) &&
                       BattleIdentityFinishRetention(state) &&
                       BattleIdentityObserve(state, serial, &original, 0, kNoBattleIndex, &first) &&
                       BattleIdentityObserve(state, 0, &survivor, 1, 0, &second) &&
                       BattleIdentityEndCapture(state) && state.CommitPhase(BattlePhase::Preparation),
                       "zero and maximum uint32 serials are live identities, not sentinels")) return false;
    const auto old_incarnation = state.Hot().ids[first].incarnation;
    const auto survivor_incarnation = state.Hot().ids[second].incarnation;
    state.Hot().x[first] = 91.0f;
    if (!check.Require(state.BeginPhase(BattlePhase::Preparation, 2) &&
                       BattleIdentityBeginCapture(state), "replacement sweep begins at full capacity")) return false;
    check.Require(!BattleIdentityBeginCapture(state) &&
                  !BattleIdentityObserve(state, serial, &replacement, 0, kNoBattleIndex, &row) &&
                  row == kNoBattleIndex && BattleIdentityFindCurrent(state, serial) == first,
                  "nested capture and observation before complete retention leave old identity intact");
    if (!check.Require(BattleIdentityRetain(state, serial, &replacement) &&
                       BattleIdentityRetain(state, 0, &survivor) &&
                       BattleIdentityFinishRetention(state), "retention distinguishes rebound serial from survivor")) return false;
    check.Require(BattleIdentityFindCurrent(state, serial) == kNoBattleIndex &&
                  BattleIdentityFindCurrent(state, 0) == second &&
                  !BattleIdentityRetain(state, 9, &outsider) &&
                  !BattleIdentityFinishRetention(state),
                  "retirement hides old binding and retention cannot reopen after its barrier");
    if (!check.Require(BattleIdentityObserve(state, serial, &replacement, 10, kNoBattleIndex, &row),
                       "same full serial with a new native binding replaces at full capacity")) return false;
    check.Require(row == first && state.Hot().ids[row].incarnation != old_incarnation &&
                  state.Bindings()[row].record == &replacement && state.Hot().x[row] == 0.0f,
                  "binding replacement reuses the row but clears stale payload and changes incarnation");
    check.Require(!BattleIdentityEndCapture(state) && !state.CommitPhase(BattlePhase::Preparation),
                  "an unobserved retained survivor prevents capture and phase publication");
    check.Require(!BattleIdentityObserve(state, serial, &original, 11, kNoBattleIndex, &row) &&
                  row == kNoBattleIndex && state.Bindings()[first].record == &replacement &&
                  !BattleIdentityObserve(state, 0, &survivor, 11, 1, &row) &&
                  !BattleIdentityObserve(state, 9, &outsider, 11, kNoBattleIndex, &row) &&
                  BattleIdentityFindCurrent(state, 9) == kNoBattleIndex,
                  "contradictory binding, forward parent and third live identity refuse without consuming actions");
    if (!check.Require(BattleIdentityObserve(state, 0, &survivor, 11, 0, &row) && row == second &&
                       BattleIdentityObserve(state, serial, &replacement, 12, 1, &row) && row == first &&
                       BattleIdentityEndCapture(state), "refused actions leave capacity for both remaining real actions")) return false;
    check.Require(state.Hot().ids[second].incarnation == survivor_incarnation &&
                  state.TableCounts().entities == 2 && state.TableCounts().occurrences == 3 &&
                  state.OccurrenceToSlot()[0] == first && state.OccurrenceToSlot()[1] == second &&
                  state.OccurrenceToSlot()[2] == first &&
                  state.OccurrenceParents()[1] == 0 && state.OccurrenceParents()[2] == 1,
                  "survivor identity and canonical duplicate parent chain survive full-capacity rebinding");
    check.Require(state.SealPhaseInputs() && !BattleIdentityBeginCapture(state) &&
                  !BattleIdentityEnsure(state, serial, &original, &row) &&
                  state.Bindings()[first].record == &replacement &&
                  state.CommitPhase(BattlePhase::Preparation),
                  "sealed worker input refuses owner-thread identity replacement");
    check.Require(arena.Release(), "quiescent identity arena releases after its phase commits");
    return check.failures == 0;
}
bool IdentityKeyCycles(Checks& check, const std::uint32_t* keys,
                       const std::uint32_t* alternate_keys, unsigned count) {
    const BattleStateCapacity capacity{count, count + 1, 0, 0, 0};
    const auto required = BattleState::StorageRequirement(capacity);
    BattleStoragePlan plan;
    plan.slots[static_cast<unsigned>(BattleStorageSlot::State)] = required;
    BattleStorage arena;
    BattleState state;
    if (!check.Require(required.valid && arena.Reserve(plan) && arena.Activate(plan) &&
                       state.Reset(arena.Lease(BattleStorageSlot::State), capacity),
                       "key-cycle fixture activates the real capacity-limited state")) return false;
    struct Expected {
        std::uint32_t serial;
        unsigned binding;
        BattleIndex row;
        BattleId id;
        float marker;
    };
    std::vector<unsigned> records(count * 2);
    std::vector<Expected> expected(count);
    std::vector<BattleId> issued;
    for (unsigned i = 0; i != count; ++i)
        expected[i] = {keys[i], 0, kNoBattleIndex, {keys[i], 0}, 0.0f};
    for (unsigned cycle = 0; cycle != 13; ++cycle) {
        const auto previous = expected;
        if (cycle) {
            for (unsigned i = 0; i != count; ++i) {
                switch ((i + cycle) % 4) {
                case 0:
                    expected[i].serial = previous[i].serial == keys[i] ? alternate_keys[i] : keys[i];
                    break;
                case 1:
                    expected[i].binding ^= 1;
                    break;
                default:
                    break;
                }
            }
        }
        if (!check.Require(state.BeginPhase(BattlePhase::Preparation, 200 + cycle) &&
                           BattleIdentityBeginCapture(state),
                           "deterministic key cycle opens a complete identity capture")) return false;
        for (unsigned i = 0; i != count; ++i) {
            if (!check.Require(BattleIdentityRetain(state, expected[i].serial,
                                                   &records[2 * i + expected[i].binding]),
                               "all upcoming records participate in retention at full capacity")) return false;
        }
        if (!check.Require(BattleIdentityFinishRetention(state),
                           "full retention barrier retires departures and old bindings")) return false;
        if (cycle) {
            for (unsigned i = 0; i != count; ++i) {
                const bool survivor = expected[i].serial == previous[i].serial &&
                                      expected[i].binding == previous[i].binding;
                if (!check.Require(BattleIdentityFindCurrent(state, previous[i].serial) ==
                                       (survivor ? previous[i].row : kNoBattleIndex),
                                   "retention keeps exact survivors and hides every retired generation")) return false;
            }
        }
        for (unsigned step = 0; step != count; ++step) {
            // Change source order between cycles; row allocation must not define identity.
            const unsigned i = cycle % 2 ? (cycle + count - step) % count : (cycle + step) % count;
            auto& entity = expected[i];
            const bool survivor = cycle && entity.serial == previous[i].serial &&
                                  entity.binding == previous[i].binding;
            BattleIndex row = kNoBattleIndex;
            if (!check.Require(BattleIdentityObserve(state, entity.serial,
                                                    &records[2 * i + entity.binding], step,
                                                    step ? step - 1 : kNoBattleIndex, &row) &&
                               row < count && BattleIdentityFindCurrent(state, entity.serial) == row,
                               "every full-capacity mixed or high key resolves to its observed row")) return false;
            const auto id = state.Hot().ids[row];
            if (!check.Require(id.full_serial == entity.serial &&
                               state.Bindings()[row].record == &records[2 * i + entity.binding] &&
                               state.OccurrenceToSlot()[step] == row &&
                               state.OccurrenceOrdinals()[step] == BattleStructuralId{step, id.incarnation} &&
                               state.OccurrenceParents()[step] == (step ? step - 1 : kNoBattleIndex),
                               "lookup, binding and canonical occurrence expose the exact full identity")) return false;
            if (survivor) {
                if (!check.Require(row == previous[i].row && id == previous[i].id &&
                                   state.Hot().x[row] == previous[i].marker,
                                   "retained survivors preserve row, incarnation and payload across recycling")) return false;
            } else {
                for (const auto stale : issued) {
                    if (!check.Require(id.incarnation != stale.incarnation,
                                       "rebind and recycled addresses never revive any stale incarnation")) return false;
                }
                if (!check.Require(state.Hot().x[row] == 0.0f,
                                   "new generations clear the retired row payload")) return false;
                issued.push_back(id);
                entity.marker = static_cast<float>(cycle * count + i + 1);
                state.Hot().x[row] = entity.marker;
            }
            entity.row = row;
            entity.id = id;
            // Check after EACH insertion: later observations must not repair a lost survivor.
            for (unsigned j = 0; j != count; ++j) {
                if (cycle && expected[j].serial == previous[j].serial &&
                    expected[j].binding == previous[j].binding) {
                    const auto retained = BattleIdentityFindCurrent(state, expected[j].serial);
                    if (!check.Require(retained == previous[j].row &&
                                       state.Hot().ids[retained] == previous[j].id &&
                                       state.Bindings()[retained].record ==
                                           &records[2 * j + expected[j].binding],
                                       "cross-region deletion and probe compaction cannot displace survivors")) return false;
                }
                if (cycle && expected[j].serial != previous[j].serial &&
                    !check.Require(BattleIdentityFindCurrent(state, previous[j].serial) == kNoBattleIndex,
                                   "recycled rows never make a deleted serial resolve to a new occupant")) return false;
            }
        }
        const unsigned duplicate = cycle % count;
        BattleIndex row = kNoBattleIndex;
        if (!check.Require(BattleIdentityObserve(state, expected[duplicate].serial,
                                                &records[2 * duplicate + expected[duplicate].binding],
                                                count, count - 1, &row) &&
                           row == expected[duplicate].row && BattleIdentityEndCapture(state) &&
                           state.TableCounts().entities == count &&
                           state.TableCounts().occurrences == count + 1,
                           "all entity slots remain usable while duplicate actions keep one generation")) return false;
        unsigned outsider = 0;
        row = 0;
        if (!check.Require(!BattleIdentityEnsure(state, 0xa5a5a5a5u, &outsider, &row) &&
                           row == kNoBattleIndex &&
                           BattleIdentityFindCurrent(state, 0xa5a5a5a5u) == kNoBattleIndex,
                           "only a true extra entity is refused at full capacity")) return false;
        for (unsigned i = 0; i != count; ++i) {
            const auto found = BattleIdentityFindCurrent(state, expected[i].serial);
            if (!check.Require(found == expected[i].row &&
                               state.Hot().ids[found] == expected[i].id &&
                               state.Bindings()[found].record == &records[2 * i + expected[i].binding] &&
                               state.Hot().x[found] == expected[i].marker,
                               "capacity refusal preserves every exact identity and native record")) return false;
            for (unsigned j = 0; j != i; ++j) {
                if (!check.Require(found != expected[j].row,
                                   "different arbitrary serials never alias a persistent row")) return false;
            }
        }
        if (!check.Require(state.SealPhaseInputs(), "completed key cycle seals real consumer inputs")) return false;
        const auto view = state.PhaseView();
        if (!check.Require(state.IsCurrent(view) && view.counts.entities == count &&
                           view.counts.occurrences == count + 1 &&
                           view.occurrence_to_slot[count] == expected[duplicate].row &&
                           view.occurrence_ordinals[count] ==
                               BattleStructuralId{count, expected[duplicate].id.incarnation},
                           "immutable consumers see the current incarnation of repeated actions")) return false;
        for (unsigned i = 0; i != count; ++i) {
            if (!check.Require(view.hot.ids[expected[i].row] == expected[i].id,
                               "sealed phase exposes each expected full serial and incarnation")) return false;
        }
        if (!check.Require(state.CommitPhase(BattlePhase::Preparation) && !state.IsCurrent(view),
                           "committing a cycle invalidates old phase views without retiring survivors")) return false;
    }
    return check.Require(arena.Release(), "key-cycle arena releases after every phase commits");
}
bool IdentityKeyDomains(Checks& check) {
    // Fixed public inputs: 7/8 straddle the small fixture's dense-key boundary.
    const std::uint32_t mixed[] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, UINT32_MAX,
        0x80000019u, 0x80000029u, 0x8000003cu, 0x80000051u, 0x80000078u, 0x80000079u
    };
    const std::uint32_t mixed_alternate[] = {
        0xf0000000u, 0xf0000001u, 0xf0000002u, 0xf0000003u,
        0xf0000004u, 0xf0000005u, 0xf0000006u, 0xf0000007u,
        0xf0000008u, 0xf0000009u, 0xf000000au, 0xf000000bu,
        0xf000000cu, 0xf000000du, 0xf000000eu, 0xf000000fu
    };
    // Opaque adversarial corpus chosen to force a long wrapping collision cluster.
    // The test asserts only consumer behavior, never index slots or a hash formula.
    const std::uint32_t high[] = {
        0x80000019u, 0x80000029u, 0x8000003cu, 0x80000051u,
        0x80000078u, 0x80000079u, 0x800000a4u, 0x800000bcu,
        0x800000d6u, 0x800000e6u, 0x800000fau, 0x8000011fu,
        0x8000013fu, 0x80000142u, 0x80000162u, 0x8000016bu
    };
    const std::uint32_t single[] = {UINT32_MAX};
    const std::uint32_t single_alternate[] = {0};
    return IdentityKeyCycles(check, mixed, mixed_alternate, 16) &&
           IdentityKeyCycles(check, high, mixed_alternate, 16) &&
           IdentityKeyCycles(check, single, single_alternate, 1);
}
bool PopulationCapacity(Checks& check) {
    constexpr unsigned men = 120000, records = 129682, actions = 131072;
    const BattleStateCapacity capacity{262144, actions, 0, 0, 0};
    auto invalid_capacity = capacity;
    invalid_capacity.persistent_entities = (1u << 30) + 1u;
    check.Require(!BattleState::StorageRequirement(invalid_capacity).valid,
                  "identity index domain rejects an unrepresentable record capacity");
    invalid_capacity = capacity; invalid_capacity.current_occurrences = 0;
    check.Require(!BattleState::StorageRequirement(invalid_capacity).valid,
                  "a state without an action capacity cannot activate");
    const auto required = BattleState::StorageRequirement(capacity);
    if (!check.Require(required.valid && required.bytes != 0,
                       "complete 262144-record state layout fits the supported x86 domain")) return false;
    std::vector<std::byte> bytes(required.bytes + required.alignment);
    const auto aligned = (reinterpret_cast<std::uintptr_t>(bytes.data()) + required.alignment - 1) &
                         ~(required.alignment - 1);
    const BattleStorageLease lease{reinterpret_cast<std::byte*>(aligned), required.bytes};
    BattleState state;
    if (!check.Require(state.Reset(lease, capacity), "activation carves complete large population state")) return false;
    const auto lifetime = state.LifetimeEpoch(), storage = state.StorageEpoch();
    check.Require(!state.Reset({lease.data, lease.bytes - 1}, capacity) &&
                  state.LifetimeEpoch() == lifetime && state.StorageEpoch() == storage &&
                  state.Lease().data == lease.data, "undersized reset leaves the existing state lifetime intact");
    check.Require(!state.Reset({nullptr, lease.bytes}, capacity) &&
                  !state.Reset({lease.data + 1, lease.bytes}, capacity) &&
                  !state.Reset(lease, invalid_capacity) &&
                  state.LifetimeEpoch() == lifetime && state.StorageEpoch() == storage &&
                  state.Lease().data == lease.data,
                  "null, misaligned and invalid-capacity reset preserve the current state lease");
    struct Record { std::byte data[0x30]; };
    std::vector<Record> native(records);
    if (!check.Require(state.BeginPhase(BattlePhase::Preparation, 100) &&
                       BattleIdentityBeginCapture(state), "large native registry capture begins")) return false;
    for (unsigned i = 0; i != records; ++i) {
        const unsigned serial = i + 1 == records ? 262175u : i + 1;
        if (!check.Require(BattleIdentityRetain(state, serial, &native[i]),
                           "complete future registry participates in retention")) return false;
    }
    if (!check.Require(BattleIdentityFinishRetention(state), "large retention pass retires only departures")) return false;
    for (unsigned i = 0; i != records; ++i) {
        const unsigned serial = i + 1 == records ? 262175u : i + 1;
        std::memcpy(native[i].data + 0x2c, &serial, sizeof(serial));
        BattleIndex row = kNoBattleIndex;
        if (!check.Require(BattleIdentityObserve(state, serial, &native[i], i, kNoBattleIndex, &row),
                           "every primary record, not only a man, receives a live identity")) return false;
        state.Hot().active[row] = state.Hot().inserted[row] = 1;
        state.Hot().roles[row].source_value = static_cast<std::uint16_t>(i < men ? 1 : 8);
    }
    for (unsigned i = records; i != actions; ++i) {
        BattleIndex row = kNoBattleIndex;
        if (!check.Require(BattleIdentityObserve(state, 1, &native[0], i, kNoBattleIndex, &row) &&
                           row == BattleIdentityFindCurrent(state, 1),
                           "work capacity counts repeated actions separately from persistent records")) return false;
    }
    BattleIndex refused = 0;
    check.Require(!BattleIdentityObserve(state, 1, &native[0], actions, kNoBattleIndex, &refused) &&
                  refused == kNoBattleIndex, "the first action above 131072 fails before writing the sequence");
    check.Require(BattleIdentityEndCapture(state) && state.TableCounts().entities == records &&
                  state.TableCounts().occurrences == actions, "120000 men plus 9682 other primary records remain distinct");
    unsigned actual_men = 0;
    for (unsigned i = 0; i != state.TableCounts().entities; ++i)
        actual_men += state.Hot().roles[i].source_value == 1;
    check.Require(actual_men == men && records > men &&
                  BattleIdentityFindCurrent(state, 1) != BattleIdentityFindCurrent(state, 65537) &&
                  BattleIdentityFindCurrent(state, 262175) != kNoBattleIndex,
                  "population, full-serial and low-u16-collision domains are independent");
    const auto counts = state.TableCounts();
    auto invalid = counts; invalid.entities = capacity.persistent_entities + 1;
    check.Require(!state.SetTableCounts(invalid) && state.TableCounts().entities == counts.entities &&
                  state.TableCounts().occurrences == counts.occurrences,
                  "record-capacity refusal is transactional");
    check.Require(state.SealPhaseInputs(), "capacity boundary seals complete immutable input");
    const auto view = state.PhaseView();
    check.Require(view.counts.entities == records && view.counts.occurrences == actions &&
                  view.occurrence_to_slot[actions - 1] == BattleIdentityFindCurrent(state, 1) &&
                  view.occurrence_ordinals[actions - 1].source_ordinal == actions - 1,
                  "last legal action is visible to real phase consumers");
    check.Require(!state.Reset(lease, capacity) && state.IsCurrent(view),
                  "live worker input prevents arena replacement");
    check.Require(state.CommitPhase(BattlePhase::Preparation) && !state.IsCurrent(view),
                  "commit invalidates large immutable view without erasing identity");
    check.Require(state.Reset(lease, capacity) && state.LifetimeEpoch() != lifetime &&
                  state.StorageEpoch() != storage && !state.IsCurrent(view) &&
                  BattleIdentityFindCurrent(state, 1) == kNoBattleIndex,
                  "a reused allocation starts a new state lifetime with no leaked identities");
    return check.failures == 0;
}
}

bool RunBattlePoolScheduleQualification(ntw_pool* pool) {
    Checks check;
    return pool && ScheduleLifecycle(check, pool);
}

bool RunBattleCapacityQualification() {
    Checks check;
    StorageSizing(check);
    CandidateAdmission(check);
    StorageLifecycle(check);
    PopulationCapacity(check);
    IdentityReplacement(check);
    IdentityKeyDomains(check);
    ScheduleLifecycle(check);
    return check.failures == 0;
}
#ifndef KNTWR_BATTLE_QUALIFICATION_LIBRARY
int main() {
    const bool ok = RunBattleCapacityQualification();
    if (ok) std::puts("native battle capacity/failure/lifecycle qualification passed");
    return ok ? 0 : 1;
}
#endif
