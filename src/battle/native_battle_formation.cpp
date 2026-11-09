#include "native_battle_formation.h"
#include "native_battle.h"
#include "native_battle_schedule.h"
#include "../formation/native_formation_slot.h"
#include "../formation/native_formation_solver.h"
#include <windows.h>
#include <intrin.h>
#include <limits>

namespace kntwr_battle {
namespace formation {
namespace {
using U = std::uint32_t;
namespace nf = ntw_formation;
namespace ns = ntw_solver;
constexpr U kCapacity = ns::kMaxM;
constexpr U kSlotBytes = 36;
SRWLOCK g_lock = SRWLOCK_INIT;
Binding g_binding;
BattleStorageLease g_lease{};
ns::Workspace* g_workspace;
nf::ArenaViews g_views{};
U* g_men;
volatile LONG g_started;
volatile LONG g_busy;
// Forward addresses survive Stop and lease invalidation: an already-entering
// unselected native occurrence must not dereference arena storage.
U g_stock, g_overlay;
__declspec(thread) U t_depth;

struct Capture {
    U formation, slot_vec, entry_vec;
    U men, man_data, slot_count, slot_capacity, slot_data;
    U solver_calls = 0, cost_rows = 0;
};

template<class T> T Read(U address) {
    return *reinterpret_cast<const volatile T*>(static_cast<std::uintptr_t>(address));
}
template<class T> void Write(U address, T value) {
    *reinterpret_cast<volatile T*>(static_cast<std::uintptr_t>(address)) = value;
}
U Address(const void* pointer) { return static_cast<U>(reinterpret_cast<std::uintptr_t>(pointer)); }
void* Pointer(U address) { return reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)); }
U V(U preferred) { return preferred + g_binding.image_delta; }

[[noreturn]] void Refuse(U detail) {
    // Continuing native 555CA0 with stale/partial entries is not a fallback.
    // This is an execution refusal, never a successful-looking empty assignment.
    EXCEPTION_RECORD record{};
    record.ExceptionCode = 0xE04B4E46u;
    record.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    record.NumberParameters = 1;
    record.ExceptionInformation[0] = detail;
    RaiseFailFastException(&record, nullptr, 0);
    TerminateProcess(GetCurrentProcess(), record.ExceptionCode);
    __assume(0);
}

bool AddAligned(std::size_t& cursor, std::size_t bytes, std::size_t alignment) {
    const auto maximum = (std::numeric_limits<std::size_t>::max)();
    if (!alignment || (alignment & (alignment - 1)) || cursor > maximum - (alignment - 1)) return false;
    cursor = (cursor + alignment - 1) & ~(alignment - 1);
    if (bytes > maximum - cursor) return false;
    cursor += bytes;
    return true;
}
struct Layout { std::size_t workspace, views, men, bytes, alignment; };
bool MakeLayout(Layout& out) {
    const std::size_t alignment = ns::WorkspaceAlignment();
    if (!alignment || (alignment & (alignment - 1))) return false;
    Layout l{};
    l.alignment = alignment > 64u ? alignment : 64u;
    const std::uint64_t workspace_bytes = ns::WorkspaceBytes();
    if (workspace_bytes > (std::numeric_limits<std::size_t>::max)()) return false;
    std::size_t cursor = 0;
    if (!AddAligned(cursor, static_cast<std::size_t>(workspace_bytes), alignment)) return false;
    l.workspace = 0;
    if (!AddAligned(cursor, 0, 16)) return false;
    l.views = cursor;
    if (!AddAligned(cursor, nf::ArenaBytes(kCapacity, kCapacity), 16)) return false;
    if (!AddAligned(cursor, 0, alignof(U))) return false;
    l.men = cursor;
    if (!AddAligned(cursor, sizeof(U) * kCapacity, alignof(U))) return false;
    l.bytes = cursor;
    out = l;
    return true;
}

bool HeaderShape(const Capture& c) {
    return Read<U>(c.formation + 0x18) == c.men && Read<U>(c.formation + 0x1C) == c.man_data &&
        Read<U>(c.slot_vec + 4) == c.slot_capacity && Read<U>(c.slot_vec + 8) == c.slot_count &&
        Read<U>(c.slot_vec + 0xC) == c.slot_data;
}

bool Shape(const Capture& c) {
    if (!HeaderShape(c)) return false;
    for (U i = 0; i < c.men; ++i)
        if (Read<U>(c.man_data + 4u * i) != g_men[i]) return false;
    return true;
}

bool GatherSlots(const Capture& c) {
    using Pose = const float*(__thiscall*)(void*, float*);
    const auto pose = reinterpret_cast<Pose>(static_cast<std::uintptr_t>(V(0x80E9D0)));
    const U count = c.slot_count < kCapacity ? c.slot_count : kCapacity;
    for (U i = 0; i < count; ++i) {
        const U record = c.slot_data + kSlotBytes * i;
        float temporary[3];
        // Source-proved pure world-position getter, including actual parent frame.
        const float* world = pose(Pointer(record + 4), temporary);
        EstablishBattleFp();
        if (!world) return false;
        g_views.slotX[i] = world[0];
        g_views.slotZ[i] = world[2];
        g_views.slotAngle[i] = Read<std::uint16_t>(record + 0x18);
    }
    return true;
}

bool Anchored(void* context, U index, std::uint8_t* value) {
    const Capture& c = *static_cast<const Capture*>(context);
    if (!value || index >= c.men || !HeaderShape(c) ||
        Read<U>(c.man_data + 4u * index) != g_men[index]) return false;
    const U man = g_men[index];
    using Predicate = std::uint8_t(__thiscall*)(void*);
    const U target = Read<U>(Read<U>(man) + 0xF4);
    if (!target) return false;
    // Never substitute a cached class result or assume this virtual is pure.
    *value = reinterpret_cast<Predicate>(static_cast<std::uintptr_t>(target))(Pointer(man));
    EstablishBattleFp();
    return HeaderShape(c);
}

bool UnitFlag(void* context, std::uint8_t* value) {
    const Capture& c = *static_cast<const Capture*>(context);
    if (!value || !HeaderShape(c)) return false;
    const U unit = Read<U>(c.formation + 0x510);
    if (!unit) return false;
    using Predicate = U(__thiscall*)(void*);
    // 53740D: exactly once at body entry, AFTER the optional overlay pre-hook.
    const U result = reinterpret_cast<Predicate>(static_cast<std::uintptr_t>(V(0x54C8B0)))(Pointer(unit));
    EstablishBattleFp();
    if (result > 1u) return false; // pinned native predicate is a normalized bool
    *value = static_cast<std::uint8_t>(result);
    return HeaderShape(c);
}

bool BeforeSolve(void* context) {
    Capture& c = *static_cast<Capture*>(context);
    if (!Shape(c)) return false;
    EstablishBattleFp();
    // 5281D0 always reads these base pose fields. Do not read unproved class
    // extensions (+66C marker, +1A8 skip-distance) for arbitrary receivers.
    for (U i = 0; i < c.men; ++i) {
        const U man = g_men[i];
        g_views.manX[i] = Read<float>(man + 0x48);
        g_views.manZ[i] = Read<float>(man + 0x50);
        g_views.manAngle[i] = Read<std::uint16_t>(man + 0x64);
    }
    if (!GatherSlots(c) || !Shape(c)) return false;
    ++c.solver_calls;
    return true;
}

struct Rows { ns::Workspace* workspace; };
U __cdecl FillRows(void* context, U, U, U begin, U end) {
    return ns::FillCostRowBlocks(*static_cast<Rows*>(context)->workspace, begin, end) ? 0u : 1u;
}
bool DispatchRows(void* context, ns::Workspace& workspace, U blocks) {
    Rows rows{&workspace};
    const BattleScheduleRange range{0, blocks, &FillRows, &rows};
    const BattleSchedulePhase phase{0x464F524Du, 0, &range, 1, nullptr, nullptr};
    BattleScheduleRequest request;
    request.pool = g_binding.pool;
    request.partition_limit = g_binding.partitions;
    request.phases = &phase;
    request.phase_count = 1;
    const BattleScheduleResult result = ExecuteBattleSchedule(request);
    EstablishBattleFp();
    if (result.status != BattleScheduleStatus::Completed) return false;
    static_cast<Capture*>(context)->cost_rows += 4u * blocks;
    return true;
}

bool OverlayEligible(const Capture& c) {
    // 18F0200: do not turn this overlay-specific test into an assignment whitelist.
    const U layout = Read<U>(c.formation + 0x628);
    if (!layout || Read<U>(Read<U>(layout) + 0x24) != V(0x18ED200)) return false;
    const U unit = Read<U>(c.formation + 0x510);
    const U side = unit ? Read<U>(unit + 0x2C) : 0;
    return side && Read<U>(side + 0x1C) == 2;
}

void Publish(const Capture& c, const nf::SlotResult& result) {
    const U n = result.entryCount;
    if (n > kCapacity || n > c.slot_count || !Shape(c)) Refuse(10);
    for (U i = 0; i < n; ++i) {
        const nf::Entry& e = g_views.entries[i];
        if (e.man != nf::kNone && e.man >= c.men) Refuse(11);
        if (e.slot != nf::kNone && (e.slot >= c.slot_count || e.slot >= kCapacity)) Refuse(12);
    }
    U capacity = Read<U>(c.entry_vec + 4);
    const U old_data = Read<U>(c.entry_vec + 0xC);
    U data = old_data;
    const bool grow = n && (!old_data || capacity < n);
    if (grow) {
        if (!capacity) capacity = 1;
        while (capacity < n) {
            if (capacity > UINT32_MAX / 2u) Refuse(13);
            capacity *= 2u;
        }
        if (capacity > static_cast<U>((std::numeric_limits<int>::max)()) / 12u) Refuse(14);
        using Allocate = void*(__cdecl*)(int, int);
        data = Address(reinterpret_cast<Allocate>(static_cast<std::uintptr_t>(V(0x445A50)))(static_cast<int>(capacity), 0));
        EstablishBattleFp();
        if (!data || !Shape(c)) Refuse(15);
    }
    // Completed numeric result -> real native entry-vector authority. No F+1C
    // rebuild and no 557C80 statistic here: the original continuation owns both.
    for (U i = 0; i < n; ++i) {
        const nf::Entry& e = g_views.entries[i];
        Write<U>(data + 12u * i, e.man == nf::kNone ? 0u : g_men[e.man]);
        Write<U>(data + 12u * i + 4, e.slot == nf::kNone ? 0u : c.slot_data + kSlotBytes * e.slot);
        Write<float>(data + 12u * i + 8, e.cost);
    }
    if (grow) {
        Write<U>(c.entry_vec + 0xC, data);
        Write<U>(c.entry_vec + 4, capacity);
    }
    Write<U>(c.entry_vec + 8, n);
    if (grow && old_data) {
        using Free = void(__cdecl*)(void*);
        reinterpret_cast<Free>(static_cast<std::uintptr_t>(V(0xFF7EF0)))(Pointer(old_data));
        EstablishBattleFp();
    }
}

void Assign(U formation, U slot_vec, U flag, U entry_vec, U layout_index, bool overlay) {
    if (!formation || !g_workspace) Refuse(1);
    const U men = Read<U>(formation + 0x18);
    // Native zero-men body does not inspect either vector.
    if (!men) return;
    if (!slot_vec || !entry_vec) Refuse(1);
    Capture c{formation, slot_vec, entry_vec, men,
        Read<U>(formation + 0x1C), Read<U>(slot_vec + 8), Read<U>(slot_vec + 4), Read<U>(slot_vec + 0xC)};
    if (c.men > kCapacity || !c.man_data || c.slot_count > c.slot_capacity ||
        (c.slot_count && !c.slot_data)) Refuse(2);
    // Validate native vector address arithmetic, NOT a made-up generator count cap.
    if (c.slot_count && static_cast<std::uint64_t>(c.slot_data) +
        static_cast<std::uint64_t>(c.slot_count) * kSlotBytes > (std::uint64_t{1} << 32)) Refuse(3);
    for (U i = 0; i < c.men; ++i) {
        g_men[i] = Read<U>(c.man_data + 4u * i);
        if (!g_men[i]) Refuse(4);
        g_views.manMarker[i] = 0xFF;
    }
    nf::SlotInput input;
    input.men = c.men;
    input.slots = c.slot_count; // Actual native count, including unused extra slots.
    input.manX = g_views.manX; input.manZ = g_views.manZ;
    input.manAngle = g_views.manAngle;
    input.manAnchored = g_views.manAnchored;
    input.manMarker = g_views.manMarker;
    input.slotX = g_views.slotX; input.slotZ = g_views.slotZ;
    input.slotAngle = g_views.slotAngle;
    input.angleTable = reinterpret_cast<const float*>(static_cast<std::uintptr_t>(V(0x176CFF8)));
    input.flagParam = static_cast<std::uint8_t>(flag);
    input.layoutIndex = static_cast<std::int32_t>(layout_index);
    EstablishBattleFp();
    if (overlay && input.layoutIndex == -1 && OverlayEligible(c)) {
        input.modEligible = 1;
        // Only this exact native class proves +66C's extent and interpretation.
        if (c.slot_count == c.men && c.men >= 2 && c.men <= 0x1000) {
            bool has_marker = false;
            for (U i = 0; i < c.men; ++i) {
                const U man = g_men[i];
                if (Read<U>(man) == V(0x134841C)) {
                    const U marker = Read<U>(man + 0x66C) - 0x57460000u;
                    if (marker <= 2) {
                        g_views.manMarker[i] = static_cast<std::uint8_t>(marker);
                        has_marker = has_marker || marker != 0;
                    }
                }
            }
            if (has_marker && !GatherSlots(c)) Refuse(5);
        }
    }
    const nf::OwnedAssignmentCallbacks callbacks{&c, &Anchored, &BeforeSolve, &UnitFlag};
    nf::SlotResult result;
    const nf::Constants constants;
    const int status = nf::AssignUnitOwned(input, constants, *g_workspace, g_views.entries,
        g_views.scratch, &result, &DispatchRows, &c, &callbacks);
    if (status != nf::kOk) Refuse(6);
    Publish(c, result);
    RecordFormationAssignment(c.solver_calls, c.cost_rows, result.entryCount);
}

bool PinImage() {
    __try {
        return Read<U>(V(0x131A7A4)) == 0u && Read<U>(V(0x1318048)) == 0x3F800000u &&
            Read<U>(V(0x1318038)) == 0x3F000000u && Read<U>(V(0x1325DB4)) == 0x7F7FFFFFu &&
            Read<U>(V(0x1325D48)) == 0x41800000u;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

void Gate(void* formation, void* edx, U slot_vec, U flag, U entry_vec, U layout_index, bool overlay) {
    if (t_depth) Refuse(20);
    AcquireSRWLockShared(&g_lock);
    if (!g_started) {
        const U target = overlay ? g_overlay : g_stock;
        ReleaseSRWLockShared(&g_lock);
        if (!target) Refuse(21);
        return reinterpret_cast<NativeAssign>(static_cast<std::uintptr_t>(target))(
            formation, edx, slot_vec, flag, entry_vec, layout_index);
    }
    if (!g_binding.tick_owner || !g_binding.epoch_mask ||
        *g_binding.tick_owner != GetCurrentThreadId() || !(*g_binding.epoch_mask & g_binding.routed_mask))
        Refuse(23);
    if (InterlockedCompareExchange(&g_busy, 1, 0) != 0) Refuse(22);
    t_depth = 1;
    __try {
        Assign(Address(formation), slot_vec, flag, entry_vec, layout_index, overlay);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Refuse(GetExceptionCode());
    }
    t_depth = 0;
    InterlockedExchange(&g_busy, 0);
    ReleaseSRWLockShared(&g_lock);
}
} // namespace

BattleStorageRequirement StorageRequirement() noexcept {
    Layout l{};
    if (!MakeLayout(l)) return {0, 1, false};
    return {l.bytes, l.alignment, true};
}

bool Reset(BattleStorageLease lease) noexcept {
    if (t_depth) return false;
    AcquireSRWLockExclusive(&g_lock);
    if (g_started) { ReleaseSRWLockExclusive(&g_lock); return false; }
    if (!lease.data && !lease.bytes) {
        g_lease = BattleStorageLease{nullptr, 0}; g_workspace = nullptr; g_views = {}; g_men = nullptr;
        ReleaseSRWLockExclusive(&g_lock);
        return true;
    }
    Layout l{};
    if (!MakeLayout(l) || !lease.data || lease.bytes < l.bytes ||
        (reinterpret_cast<std::uintptr_t>(lease.data) & (l.alignment - 1))) {
        ReleaseSRWLockExclusive(&g_lock);
        return false;
    }
    auto* workspace = ns::BindWorkspace(lease.data + l.workspace, ns::WorkspaceBytes());
    if (!workspace) { ReleaseSRWLockExclusive(&g_lock); return false; }
    nf::ArenaViews views{};
    nf::BindArena(lease.data + l.views, kCapacity, kCapacity, &views);
    g_lease = lease; g_workspace = workspace; g_views = views;
    g_men = reinterpret_cast<U*>(lease.data + l.men);
    ReleaseSRWLockExclusive(&g_lock);
    return true;
}

bool Start(const Binding& binding) noexcept {
    if (t_depth || !binding.tick_owner || !binding.epoch_mask || !binding.routed_mask ||
        !binding.partitions || binding.partitions > kBattleScheduleMaxPartitions) return false;
    AcquireSRWLockExclusive(&g_lock);
    if (g_started || !g_workspace || !g_lease.data) { ReleaseSRWLockExclusive(&g_lock); return false; }
    g_binding = binding;
    if (!PinImage()) { g_binding = {}; ReleaseSRWLockExclusive(&g_lock); return false; }
    g_stock = V(0x5373F0); g_overlay = V(0x18F0A00);
    InterlockedExchange(&g_started, 1);
    ReleaseSRWLockExclusive(&g_lock);
    return true;
}

bool CanStop() noexcept { return t_depth == 0; }

bool Stop() noexcept {
    if (t_depth) return false;
    // Disarm first, then wait for all admitted synchronous assignment/cost work.
    // Only after this barrier may Reset(empty) / arena Release occur.
    InterlockedExchange(&g_started, 0);
    AcquireSRWLockExclusive(&g_lock);
    g_binding = {};
    ReleaseSRWLockExclusive(&g_lock);
    return true;
}
bool Started() noexcept { return InterlockedCompareExchange(&g_started, 0, 0) != 0; }

void __fastcall AssignStockGate(void* f, void* edx, U slots, U flag, U entries, U layout) {
    return Gate(f, edx, slots, flag, entries, layout, false);
}
void __fastcall AssignOverlayGate(void* f, void* edx, U slots, U flag, U entries, U layout) {
    return Gate(f, edx, slots, flag, entries, layout, true);
}

} // namespace formation
} // namespace kntwr_battle
