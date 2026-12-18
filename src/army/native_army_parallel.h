#pragma once
#include <cstdint>

// Explicit --army-parallel Stage B: one joined private compute phase, then native-ordinal commits.
// No shared solver workspace, native callback, native allocator or recorder call
// runs on a participant. Command containers and solver scratch use bank backing;
// +F1 command writes publish as one-byte member spans, never implicit full images.
// Declared Stage B deviation: private computations read stage-start foreign/planner state.
// An interleaved native fallback may change non-own state; that does not invalidate later
// results. Own prehashes, model identity, recorder identity and complete list membership
// still gate every commit. S0 sampled 75.9M foreign cells with zero changes; e_members,
// e_attached and e_command were approximately zero. Kernel-serial and kernel-parallel
// comparisons use this same frozen-stage contract, not unrestricted native ordering.
namespace kntwr_army_parallel {
using U = std::uint32_t;
using Native = U (__fastcall*)(void*);
constexpr U kChunkUnits = 3;
constexpr U kExecutionBanks = 4; // Bounded leases, independent of configured pool size; no nested pool work.
constexpr U kMaxOccurrences = 128;
constexpr U kPostArenaBytes = 2u * 1024u * 1024u;
enum Lane : U { Eligible, Computed, Committed, RedoMismatch, RefusedTop, SerialFallback, kLanes };
// Frozen PDB/export probe wire: <II7Q>, version=1, odd/even seqlock, completed stages + six cumulative lanes.
// RefusedTop packs (exclusive reason << 32) | min(reason_count, UINT32_MAX).
struct Probe { U version, sequence; std::uint64_t completed, lane[kLanes]; };
static_assert(sizeof(Probe) == 64, "army parallel probe protocol");
// Measurement-only refusal wire, also frozen <II7Q>. Q0 packs the six lane reason
// IDs in bytes 0..5 (upper 16 bits zero); Q1..Q6 pack (preferred VA << 32) |
// saturating count32 for the first six distinct (reason, VA) pairs, cumulatively.
// Zero count means unused; later distinct pairs are omitted, never evict a row.
// Additional owner-only UnknownCallee diagnostics occupy spare B0 DWORDs 184..191:
// {leading site, slot, target, count, overflow, last54C717 slot, target, branch}.
// Slot/target are preferred VAs (zero preserved); leading ties retain first arrival.
// Branch IDs follow private::UnknownBranch (native_army_private.h): None=0,
// NavWord=1, IndirectWord=2, RecorderKind=3, TargetMissing=4, EntryMissing=5,
// InstructionRefusal=6 (generic metadata reason9 refusal).
// The fixed 64-tuple histogram counts refused occurrences after join, never workers;
// Start clears it and Stop retains the final snapshot, independent of shadow mode.
// Reasons 1..20 match private::Reason; 21..31 are PreUnreadable, PreAlloc,
// PreTransition, PreRecorder, PreFormation, PreQueue, PreScratch, StageSolver,
// StageCapacity, ReservedTls, StartAdmission. VA=0 means no instruction site.
// 32 = private capture's secondary formation-count gate (U+ACC == 0 or >8),
// before instruction execution, VA=581F30; 33 = eligible occurrence whose chunk
// did not produce any result (pre-compute sentinel), VA=0. Leases wait, not refuse.
// Published under its own seqlock alongside Probe at every EndStage, plus lifecycle
// publications; the existing parallel Probe.completed carries the stage count.
constexpr U kRefusalLanes = 6;
struct RefusalProbe { U version, sequence; std::uint64_t reasons, lane[kRefusalLanes]; };
static_assert(sizeof(RefusalProbe) == 64, "army refusal probe protocol");
struct Binding {
    U imageBase = 0;
    void (__stdcall* dispatch)(U user, U body, U chunks, void* ctx) = nullptr;
    U pool = 0, workers = 0;
    const volatile long* tickOwner = nullptr;
    // Optional authoritative planner-mutator counter; when supplied, equality is mandatory.
    U (*plannerVersion)() = nullptr;
};
std::uint64_t RequiredStorageBytes();
bool Start(const Binding& binding);
enum class StartFailure : U { None, Binding, Kernel, Storage, Bank, Budget };
// Optional admission: failures retain a counted diagnostic, disable only this module,
// and leave native army execution available for the rest of the activation.
void RefuseStartup(StartFailure reason, U detail = 0);
bool Started();
void Stop();
std::uint64_t StorageBytes();
// Owner only. Lazy capture/dispatch begins at the first Unit call, after native stage preparation.
// solverBlocked preserves active owner-only solver/storm routes. SerialFallback counts
// per-unit native redos (non-blocked stages) + once per stage for whole-stage blocks
// + once per activation admission refusal.
void BeginStage(void* container, U model, bool solverBlocked);
U Unit(void* unit, Native native);
void EndStage();
void Snapshot(Probe& out);
// Counts owner opaque calls; never invalidates frozen-stage results on its own.
// Detail lanes: commits after owner call, started, startup refusals, last startup detail,
// last StartFailure, packed saturating counts (PreCaptureFormationCount << 32) |
// PreComputeNotRun. Rows retain the frozen <II7Q> wire layout.
void BeforeOwnerCall();
}
extern "C" __declspec(dllexport) kntwr_army_parallel::Probe g_army_parallel_probe;

extern "C" __declspec(dllexport) kntwr_army_parallel::Probe g_army_parallel_detail_probe;
extern "C" __declspec(dllexport) kntwr_army_parallel::RefusalProbe g_army_refusal_probe;