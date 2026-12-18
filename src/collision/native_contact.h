#pragma once
#include <stdint.h>
// Collision contact responses: the type-8 callback 0x64CC70 -> argument vt+0x40 = 0x64CAD0
// (this = query record R, argument = neighbour S) that the soft-collision stage dispatches once
// per accepted contact. Design and closure: analysis/native-contact-response.md.
//
// Predict() is a pure port of the callback's decision logic for SAME-TEAM LAND contacts:
// tracker inputs of 0x52EDB0 (twice), 0x667260 -> 0x817160 (twice), the +0x13C gates and the
// avoidance predicate 0x664010 (0x6795D0, 0x62F1A0 -> 0x7E4BB0/0x80B5B0/0x81BD10/0x7FA690,
// 0x7FA590 -> original leaf 0x81A670). It reads only stage-entry state and writes the Plan.
// PredictEnemyArm also admits the opposing LAND arm with a proven true R+EC stub.
// All other enemy, foreign, unsupported or faulted contacts stay owner-original.
// Shared effects are never executed by Predict:
//   * tracker bitset/u16 append on R+0x388+0x74C and S+0x388+0x74C (one writer per tracker),
//   * conditional opposing-unit vector updates and +0x5EC at the first tracker visit,
//   * byte writes R+0x13C / S+0x13C,
//   * avoidance manager (model+0xCC, vtable 0x1334234) virtual +0x14 = 0x629140 -> 0x629240 (R, S):
//     appends one pool-allocated {R, S, d2} record to the manager queue (+0x10 cap/+0x14 count/+0x18 data).
// Replay() applies them on the owner in contact order; Shadow() runs the original callback
// instead and compares every predicted effect bit-for-bit (the avoidance effect through the
// manager queue). Neither installs anything: no vtable, slot or vptr is changed.
#define KNTWR_COLLIDE_CONTACT_WORD_LABELS \
 "version", "mode", "stages", "contacts", "port_contacts", "owner_diff_team", "owner_foreign_class", \
 "owner_unsupported", "owner_faults", "predicted_write_r", "predicted_write_s", "predicted_avoid", \
 "predicted_tracker_appends", "compared", "mismatches", "mismatch_write_r", "mismatch_write_s", \
 "mismatch_avoid", "mismatch_tracker", "mismatch_contact_pair", "unobservable_13c", "avoid_calls", \
 "combat_queue_appends", "owner_writes_13c", "owner_avoid_calls", "plan_us", "plan_thread_us", \
 "port_callback_us", "owner_callback_us", "replays", "owner_callbacks", "replay_faults", \
 "replay_revalidated", "globals_changed", "avoid_vtable", "avoid_slot14", "combat_vtable", \
 "first_mismatch_stage", "first_mismatch_contact", "first_mismatch_kind", "first_mismatch_r", \
 "first_mismatch_s", "identity_refusals", "max_contacts", "callback_faults", "tracker_replays", \
 "port_callbacks", "owner_kind_callbacks"
#ifdef __cplusplus
namespace kntwr_query_identity { struct Bank; }
namespace kntwr_contact {
using U = uint32_t;
enum Mode : U { ModeOff = 0, ModeShadow = 1, ModeWorkers = 2 };
enum Word : U {
    Version, ModeWord, Stages, Contacts, PortContacts, OwnerDiffTeam, OwnerForeignClass,
    OwnerUnsupported, OwnerFaults, PredictedWriteR, PredictedWriteS, PredictedAvoid,
    PredictedTrackerAppends, Compared, Mismatches, MismatchWriteR, MismatchWriteS,
    MismatchAvoid, MismatchTracker, MismatchContactPair, Unobservable13C, AvoidCalls,
    CombatQueueAppends, OwnerWrites13C, OwnerAvoidCalls, PlanUs, PlanThreadUs,
    PortCallbackUs, OwnerCallbackUs, Replays, OwnerCallbacks, ReplayFaults,
    ReplayRevalidated, GlobalsChanged, AvoidVtable, AvoidSlot14, CombatVtable,
    FirstMismatchStage, FirstMismatchContact, FirstMismatchKind, FirstMismatchR,
    FirstMismatchS, IdentityRefusals, MaxContacts, CallbackFaults, TrackerReplays,
    PortCallbacks, OwnerKindCallbacks,
    WordCount
};
constexpr U kVersion = 1;
constexpr U kStockAvoidBitsetBytes = 0x2004u, kStockAvoidSerialCap = (kStockAvoidBitsetBytes / 4u) * 32u; // 65,568
constexpr U kAvoidBitsetBytes = 0x8004u, kAvoidSerialCap = (kAvoidBitsetBytes / 4u) * 32u;               // 262,176
constexpr U kAvoidTrailerBytes = 16u, kAvoidAllocBytes = kAvoidBitsetBytes + kAvoidTrailerBytes;         // 0x8014
constexpr U kAvoidTrailerMagic = 0x4E545732u, kAvoidTrailerXor = 0xA5C35A3Cu;
enum Kind : uint16_t { KindPort, KindDiffTeam, KindForeign, KindUnsupported, KindFault, KindSerialOutOfBounds, KindDeferred };
enum Flag : uint16_t {
    FlagRUnit = 1,        // R+0x1F0 != 0 (S-side tracker appends R's key)
    FlagSUnit = 2,        // S+0x1F0 != 0 (R-side tracker appends S's key)
    FlagWriteR = 4,       // R+0x13C = 1
    FlagWriteS = 8,       // S+0x13C = 1
    FlagAvoid = 0x10,     // avoidance manager vt+0x14(R, S)
    FlagDistR = 0x20,     // 0x52EDB0(R side) distance gate (different teams only)
    FlagDistS = 0x40,     // 0x52EDB0(S side) distance gate
    FlagUsedAvail = 0x80, // 0x664010 evaluated: its manager bitset reads are revalidated at replay
    FlagBitR = 0x100,     // stage-entry manager+0x90 bit of R+0x2C
    FlagBitS = 0x200,     // stage-entry manager+0x90 bit of S+0x2C
    FlagEnemyArm = 0x400  // R's proven true +EC rejects combat and selects the LAND arm
};
// trackerX = X+0x388 ? X+0x388+0x74C : 0; keys retain the complete X+0x2C serial.
struct Plan { U trackerR, trackerS, keyR, keyS; uint16_t flags, kind; };
static_assert(sizeof(Plan) == 20, "plan retains both full serials");
// Stage-entry constants and identities, captured on the owner by BeginStage.
struct Stage {
    U delta, model, avoid, combat, avoidBits, avoidSerialCap;
    U callback40, thunk44, stubFalse, stubTrue, stubOwner, leaf;
    uint16_t headingBias, angleGate;
    float two, one, angleScale, minDistance, headingFactor, half, dominance, lead;
    // Selected battle ownership only; legacy BeginStage retains stock arithmetic.
    bool ownedArithmetic;
    bool fold; // Ordered solver only: reuse decisions within the read-only prediction.
    // Internal Replay owner continuation only. Predict stages never grant virtual execution.
    bool ownerCapabilities;
    // Borrowed only by a synchronous Replay continuation; never set on Predict stages.
    U* replayNativeCallbacks;
};
// Callback seam provided by the solver: runs the untouched original contact callback
// (S vt+0x44 with argument R) and returns false when it faulted.
using Original = bool (*)(void* context, void* s, void* r);

void Start(U image_delta, U mode);   // resets counters; mode is ModeShadow or ModeWorkers
U CurrentMode();
// Owner, before the callback pass. False: plans are not used this stage (every contact
// then runs the original callback); also refuses a manager that fails the identity pins.
bool BeginStage(Stage& stage, void* model);
// Selected battle owner seam. No legacy identity/mode refusal changes its numeric backend.
// Predict and OwnedShapeThreshold require canonical 0x027F/0x1F80 controls; Replay owns
// narrow native capabilities and reestablishes those controls after each call.
bool BeginOwnedStage(Stage& stage, void* model);
// 0x81A670's shaped-radius decision with fixed owned atan/full-turn conversion. False only
// when neither shape exists, leaving threshold untouched. Caller owns shape-table lifetime.
bool OwnedShapeThreshold(U image_delta, float& threshold, U shapeR, U shapeS,
    float dx, float dz, float rr, float rs, U headingR, U headingS) noexcept;
// Owner, after the callback pass (checks the runtime words, publishes timers and the maximum).
void EndStage(Stage& stage, U contacts);
// Pure; any thread with the owner's MXCSR/x87 control word installed. Never faults out.
// During redistribution, deferFrames returns KindDeferred without following either LAND
// frame. The owner must complete those rows with ordinary Predict after the label stores.
void Predict(const Stage& stage, Plan& plan, void* r, void* s, bool deferFrames = false);
void CountPlan(const Plan& plan);   // owner-side census of one plan
// wallUs: dispatch start through the last plan chunk (not a longer redistribution tail).
// threadUs: summed plan chunk QPC occupancy, not CPU time. Both include deferred owner work.
void AddPlanTime(U wallUs, U threadUs);
// Owner, in contact order. False on a fault, invalid live model/manager prerequisite or serial
// contract violation. Selected stale/unsupported plans use the same owned arithmetic and explicit
// ordered native capabilities; Replay uses Original only for a genuine foreign S+44/R+40 virtual.
// No invalid stage or unsupported numeric plan selects the old whole contact body.
bool Shadow(const Stage& stage, const Plan& plan, U index, void* r, void* s, Original original, void* context);
// Counts actual native entries (including tracker appends and high-serial allocation
// authentication), not port effects or proven stub results. Initialized even on refusal.
bool Replay(const Stage& stage, const Plan& plan, void* r, void* s, Original original, void* context,
    U& native_callbacks);
// Legacy solver only: admit before any effects, lend each tracker to one chunk,
// then publish sparse byte/queue effects on the owner after the join.
// False when checking a high serial could enter the native heap resolver.
bool CanValidateOnWorkers(const Stage&);
bool CanBatch(const Stage&, const Plan&, void* r, void* s);
// The plan is the per-contact payload. Workers compress consecutive tracker destinations
// into runs; the owner walks rows within runs, never grouping a soldier across a fence.
struct EffectRow { const Plan* plan; void *r,*s; };
struct EffectRun {
    U trackerR,trackerS,end;
    U completed; // In-capacity prefix published by the exclusive host-component writer.
    uint16_t flags;
    bool fault;
};
struct EffectLog { U runs,writeR,writeS,avoid; };
void PredictEnemyArm(const Stage&, Plan&, void* r, void* s);
EffectLog LogEffects(const Stage&, const EffectRow*, U count, EffectRun*);
bool ApplyEffects(const Stage&, const EffectRow*, const EffectRun*, const EffectLog&, bool full, U& ops, U& tails);
struct Tracker {
    U address;
    kntwr_query_identity::Bank* bank;
};
bool BindTracker(Tracker&, U address, bool full);
bool TrackKey(const Tracker&, U serial, U& appends);
// 52EDB0 for one borrowed host. Growth leaves this visit untouched; unit
// publication, including its own possible growth, remains on the tick thread.
enum class Visit : uint8_t { Original, Done, Unit };
Visit TrackVisit(const Tracker&, U serial, U member, U other);
void PublishUnitPair(U tracker,void* member,void* other);
// Both trackers belong to the same exclusive chain. No growth or shared tail on a worker.
void TrackRun(const Tracker& left, const Tracker& right, const EffectRow*, U count, EffectRun&, U& appends);
bool ReplayRemainder(const Stage&, const Plan&, void* r, void* s);
void CountBatch(U completed, U appends, U trackerFaults);
void Sample(U out[WordCount]);
// Avoidance bitset (model+0xC4, shared at combat+0x90 and avoid+0x90) enlargement hooks and counters.
// For native-backed constructors AllocBitset requests 0x8014
// bytes (0x8004 bitmap + validated identity trailer), zeroes the bitmap and records its generation.
// Identity requires the current owning native heap allocation to span the trailer: old addresses and
// trailers alone are never trusted. FreeBitset supplies the matched stock/enlarged allocation size.
// AdoptModelBitset upgrades a preconstructed model, updates every shared owner, and is idempotent
// within a generation. ClearAvoidRegistry is stop-only, after callbacks drain; a later adoption
// re-enlarges surviving blocks without losing high-serial bits.
void ConfigureAvoidHooks(U image_delta);
// Before publishing creation/writer entry guards, configure the shared nonreturning runtime failure
// handler. The checks preserve native in-range behavior; a violation never resumes the native body.
void SetAvoidCapacityFailure(void (__cdecl* failure)(U));
void __cdecl CheckCreationSerial(U context_ref); // 0x7EB610 first stack argument (pointer to env)
void __cdecl CheckAvoidWrite(U group, U agent);  // 0x629180 / 0x65FF20 this and first stack argument
void ResetAvoidCounters();
void ClearAvoidRegistry();
// Only the large constructor binding may issue, after the permanent destructor is installed.
// A slot can outlive any generation; exhaustion is permanent and selects native allocation.
void* TryIssueAvoidBitset(U model);
void* __cdecl AllocBitset(U requested_bytes);
// After Stop, classify private addresses but forward other blocks directly to the pinned native free.
void __cdecl FreeBitset(void* block, U passed_bytes, U stopped_native_free = 0);
bool IsEnlargedBitset(U bits_address);
bool AdoptModelBitset(U model);
void SampleAvoidWords(U& allocs, U& frees, U& serial_refusals, U& active_bytes);
// Highest native G+0x1F0 NEXT creation serial sampled at adoption/stage/free, retained until reset.
U AvoidSerialHighWater();

// Decision helpers, exposed for the mapped-original oracle. Addresses are live (relocated).
namespace port {
struct XZ { float x, z; };
XZ SlotPosition(U slot);                                   // 0x80E9D0 (x, z of the result)
bool Gate(U agent);                                        // 0x64CAA0
bool Blocks(const Stage&, U agent, U other);               // 0x817160
bool BlocksUnlessLinked(const Stage&, U agent, U other);   // 0x667260
uint16_t Heading(const Stage&, U agent);                   // 0x80B5B0
bool Far(U agent, float x, float z);                       // 0x81BD10
float Facing(const Stage&, U difference);                  // 0x7FA690 (low 16 bits)
void Facings(const Stage&, U r, U s, float out[4]);        // 0x7E4BB0
U Classify(const Stage&, U r, U s, bool& supported);       // 0x62F1A0 with mode 0
bool Available(U manager, U agent, U serial_cap = kStockAvoidSerialCap); // 0x6795D0
bool Overlap(const Stage&, U r, U s);                      // 0x7FA590
bool Avoid(const Stage&, U manager, U r, U s, bool& supported, U serial_cap = kStockAvoidSerialCap); // 0x664010
bool TrackerDistance(const Stage&, U a, U b);              // 0x52EDB0 distance gate
}
}
#endif
