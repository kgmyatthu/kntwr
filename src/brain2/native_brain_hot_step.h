#pragma once

#include <cstdint>

namespace kntwr_battle {
class BattleState;
// P2b/P7 wires are owner-only, latest COMPLETED armed sweep, frozen <II7Q>.
// Every row: version:u32, sequence:u32, completed:u64, values[6]:u64.
// g_brain_mask_probe [1 row]: occurrences, all_quiet, all_four_small_quiet,
// rider occurrences, histogram overflow (including saturated counts), unclassified.
// g_brain_mask_histogram [43 rows]: flattened first 256 lanes are
// (called_mask << 32)|count32, open-addressed bucket order; final two lanes
// (row42 values4/5) are intent token misses / finalizer envelope skips.
// g_brain_mask_callees [11 rows]: flattened first 64 lanes are {called,quiet}
// per bit; final two (row10 values4/5) are canonical guard MXCSR-envelope
// skips / AllQuiet vtable memo hits, each a count within this completed sweep.
// g_brain_draw_probe [40 rows]: lanes {draw0,draw1,draw2,draw3plus,unknown,native};
// rows 0..31 match callee bits; rows 32..35 are 658C50, indexed by
// 32 + 2*(driver_flag != 0) + (rider != 0). Rows 36..39 are 602E00 deadline
// masks 0..3: bit0 provider0 due, bit1 provider1 due. Both are parent-call
// attribution, not an assertion that a nested provider/virtual was dispatched.
// Draw3plus means decoded 3..8 LCG steps; unknown means missing LCG context
// or not decoded within 8. Elisions have no draw sample: only native calls do.
// Bit order 0..15: 63C440,62DFF0,6718F0,658C50,602E00,805880,53EEE0,
// 6E9DA0,639200,55AC60,E202F0,E31490,vt+A8,command vt+0C,64DE80,other.
// Bits 16..31: vt+E8,+EC,+F0,+108,+1A8,+138,+150,node+18,node+20,
// selector+30,selector+28,related+1B0,+1A4,+128,+12C,other virtual.
// One native call can occupy its named bit AND its slot bit; draw rows overlap.
// called/quiet count invocations (including authenticated elisions). Occurrence
// quiet requires EVERY invocation of each reached bit to be quiet; all_four
// requires all four named guards reached AND quiet. Rider means +1EC != 0.
// g_brain_callee_probe remains collector-compatible VA:count32, now fixed lanes
// 63C440,62DFF0,6718F0,658C50,602E00,447880. Counts are genuine native entries,
// saturated only while packing the legacy wire, never first-six saturation.
// g_brain_vtable_targets [16 rows] preserves rows 0..4 (E8/EC/F0/108/A8):
// {total,false,null,identity,owned-fatigue,other}; TrueByte remains legacy other.
// Rows 5..15 are SLOT IDENTITIES at parent entry, not nested native-call counts:
// node18,node20,selector30,selector28,driver138,driver150,driver128,driver12C,
// mount98,timer-provider0,timer-provider1. Lanes are authenticated
// {false,null,identity,true,rdata-unknown,non-rdata}. Only slots in the stock
// image .rdata range are dereferenced. Conditional slots mean "if arm reached".
// g_brain_reestablish_by_site stays four frozen <II7Q> wires. Flattened lane
// 21 (DeferredLeaf) now counts all deferred native-entry materializations,
// including real native tails and owned-math status, not just elided leaves.
// Lane 22 counts pass-end materializations; lane 23 counts AllQuiet memo misses
// (including unknown/non-image vtables, which always use the original calls).
// Reestablish lanes accumulate across completed armed sweeps, unlike the
// latest-sweep mask/histogram/callee payloads; lane 23 is not an FP reset.
// Legacy CallVoid/Byte/Word/One/Two/WordTwo post-return lanes remain zero.
}

namespace kntwr_brain_hot_step {

// Bind relocated stock helpers and authenticate exact bytes of K0 leaves and
// K1 guard paths (including quiet returns and timer clamp); same-image binds reuse proof.
void Bind(uint32_t imageBase);
void ResetAuthentication() noexcept;
void SetKernelShadow(bool enabled) noexcept;
// Qualification library only: rerun every K0/K1 elision natively and assert its
// return, soldier[0x700], attached timer[0x40], LCG and FP controls match.
// Timer K1 owns the finite +20 result of the source-ordered SSE sum/clamp;
// its oracle snapshots AFTER that write, so native must reproduce it exactly.
// Nonfinite timer outputs, active guards and failed authentication stay native.
// Canonical guard MXCSR controls elide the set/restore pair; sticky status may
// remain as owner-pass debt. Qualification audits canonical CW/MXCSR controls
// at each following native/owned frontier and the ordered pass-end frontier.
// AllQuiet memoisation requires all three slots to be authenticated leaves in
// an immutable stock .rdata vtable; the memo is cleared at every sweep/bind.
struct KernelDiagnostics {
    std::uint64_t elided = 0, native_calls = 0, shadow_checks = 0, shadow_mismatches = 0;
    bool fp_dirty = false;
};
// Counters increment only while timing is armed or qualification shadow enabled.
KernelDiagnostics ReadKernelDiagnostics() noexcept;
// Source-ordered fatigue seams; the optional predicate slot annotates P2b only.
std::uint8_t CapturePredicate(std::uint32_t fn, std::uint32_t receiver,
                              std::uint32_t slot_bit = 32,
                              void (*beforeNative)(bool) = nullptr,
                              void (*afterNative)() = nullptr);
std::uint32_t CaptureGetter(std::uint32_t fn, std::uint32_t receiver,
                           void (*beforeNative)(bool) = nullptr,
                           void (*afterNative)() = nullptr, bool owned_fp = false);
void SetCensusReceiver(std::uint32_t receiver) noexcept;
void CaptureDriver(std::uint32_t fn, std::uint32_t receiver, std::uint32_t driver_flag);

// One owner-pass scope, inside ExecuteBattleSchedule's full FP/SEH envelope.
// RunOrdered requires this scope; it never saves/restores FP per occurrence.
// The destructor materializes a pending reset even on a normal refusal return.
class OrderedScope {
public:
    OrderedScope() noexcept;
    ~OrderedScope() noexcept;
    OrderedScope(const OrderedScope&) = delete;
    OrderedScope& operator=(const OrderedScope&) = delete;
private:
    std::uint16_t control_;
    std::uint32_t mxcsr_;
    bool previous_;
    bool previous_dirty_;
};

// Foreign callbacks share the pass's deferred-reset state with owned actions.
void PrepareForeignEntry() noexcept;
void AfterForeignCall() noexcept;

// Callable Win32 x86 thiscall entry: ECX = soldier, no stack arguments.
uint32_t Entry();

// Production site6 executes each complete action in native order, under the
// enclosing OrderedScope, with stack-local numeric inputs/outputs and no mirror.
// Within an admitted occurrence, production revalidation retains the Motion
// phase guard plus the live native serial. Qualification audits the former full
// identity predicate; native serial mutation must refuse, not fail that audit.
bool RunOrdered(void* receiver, kntwr_battle::BattleState&, std::uint32_t row);
bool Owns(void* receiver);
// Qualification-only proof predicate; production does not speculate past an
// action's native callbacks or assemble multi-action read-ahead frontiers.
bool CanReadAhead(void* receiver);

} // namespace kntwr_brain_hot_step
