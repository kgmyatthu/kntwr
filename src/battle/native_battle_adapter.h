#pragma once
#include "native_battle_state.h"
#include "../core/native_workload.h"
#include "../worker/native_worker_dispatch.h"

namespace kntwr_battle {
struct BattleMovementResult;
struct BattleCollisionInput;
struct BattleCollisionOutput;
struct BattleCollisionConstants;
struct BattleShapeParameters;

bool StartBattleAdapter(std::uint32_t image_base) noexcept;
bool ActivateBattleAdapter(std::uint32_t manager, const kntwr_workload::Capacity&,
    ntw_pool* pool, std::uint32_t partitions) noexcept;
void StopBattleAdapter() noexcept;
std::uint64_t BattleAdapterStorageBytes() noexcept;
std::uint64_t BattleAdapterActivationOverheadBytes() noexcept;
std::uint64_t BattleAdapterLegacySpeculationBytes() noexcept;
BattleStorageRequirement BattleAdapterStorageRequirement(const BattleStateCapacity&) noexcept;
bool ResetBattleAdapter(const BattleStorageLease&, const BattleStateCapacity&) noexcept;
// Snapshot-domain census only. These records are not admitted as physics entities.
bool ReadBattlePresentationCount(std::uint32_t manager, std::uint32_t& count) noexcept;
enum class BattleCaptureSource : std::uint8_t { Registry, Geometry };
// dirty is a BattleField bitmask. Native writers may refresh only fields not owned
// by an earlier compact producer; Intent and Brain therefore survive site 13.
// Manager-list capture gathers raw words in joined lanes. Native association and
// role writers must remain quiescent until return; receiver capture remains fresh.
// Collision prefix capture compares bitwise against final-mirror t-1 rows and
// owner-patches mismatches; missing/stale/rebound mirrors take full prefix capture.
// Manager admission uses 32 fixed identity ranges (FNV reject + exact words and
// live binding validation); registry, map retirement and consumer scans stay full.
// Association skips require all six gathered words, parent and exact live map IDs
// unchanged, with no bounded dirty mark or unbounded mutation-epoch change.
bool CaptureBattleState(BattleState&, std::uint32_t manager, std::uint32_t dirty,
    BattleCaptureSource) noexcept;
// Publish only after the enclosing tick completes. Retired/error intervals are
// discarded at the next Collision capture; probe wires never publish partial ticks.
void CommitBattleAdapterProbes() noexcept;
// Frozen g_capture_delta_probe payload order (<II7Q>, version 1): completed tick
// count, then these six cumulative counters. Full paths include forced-full
// qualification; prefix holes are excluded, and each admission capture counts 32
// ranges. Publish only on the enclosing completed tick, never a partial capture.
struct BattleCaptureDeltaCounts {
    std::uint64_t patch_mismatch_rows = 0, patch_full_rows = 0;
    std::uint64_t retain_ranges_skipped = 0, retain_ranges_full = 0;
    std::uint64_t assoc_skips = 0, assoc_full = 0;
};
bool CaptureBattleReceiver(BattleState&, std::uint32_t receiver, std::uint32_t dirty,
    BattleIndex* row = nullptr) noexcept;
// Identity-only admission at the live Brain cursor; no pose/Motion capture.
// list_index is the cursor's index in the originally captured action list.
// The joined admission-word hit requires exact serial/record/row/incarnation;
// appended/repointed/rebound occurrences use counted BattleIdentityEnsure.
// Frozen g_pose_field_probe <II7Q> q4/q5: brain_admission_fast/fallback;
// q0..q3 retain their existing packed pose-field counts, published at completed ticks.
bool BattleBrainAdmit(BattleState&, std::uint32_t receiver, std::uint32_t list_index,
    BattleIndex* row) noexcept;
// Actual pose integration frontier, shared by production publication and numerical qualification.
bool PublishBattleMovementPose(BattleState&, const BattleMovementResult&) noexcept;

bool CaptureBattleCollision(const BattleState&, BattleCollisionInput*, BattleShapeParameters*,
    std::uint32_t capacity, BattleCollisionConstants&) noexcept;
bool RefineBattleCollisionShape(const BattleState&, BattleIndex r, BattleIndex s,
    float dx, float dz, float rr, float rs, float& threshold) noexcept;
bool PublishBattleCollision(BattleState&, BattleIndex, const BattleCollisionOutput&) noexcept;
bool InteractBattleCollision(BattleState&, BattleIndex r, BattleIndex s,
    float dx, float dz, bool different, std::uint32_t& native_callbacks) noexcept;
bool FinishBattleCollision(std::uint32_t manager) noexcept;

// Numerical inputs/results are compact and contain no native address. Native
// interactions run only on the owner at ordered capture/publication frontiers.
struct BattleMovementCommitCounts {
    std::uint64_t lane_committed = 0, owner_exact = 0, refused = 0, fence_redo = 0;
};

struct BattleMovementAdapter {
    bool BeginMovement(BattleState&, std::uint32_t manager) const noexcept;
    // Joined, read-only native word gather. A fault refuses before table/native mutation.
    bool GatherMovementWords(const BattleState&) const noexcept;
    // One production pass: joined word gather -> pure lanes -> forward owner commit.
    // Dirty rows and unbounded epoch changes authenticate later publications; lanes never redispatch.
    bool ExecuteMovementSweep(BattleState&, ntw_pool*, BattleMovementResult* prepared,
        std::uint32_t (__cdecl* commit)(void*), void* owner_context) const noexcept;
    // Commit the current cursor's record after its identity/occurrence was admitted.
    // Refusal, changed-source auth, and duplicate redo are counted before the exact port.
    bool CommitMovementPublication(BattleState&, const BattleMovementResult* prepared,
        std::uint32_t occurrence, bool force_exact) const noexcept;
    BattleMovementCommitCounts MovementCommitCounts() const noexcept;
    // Preview has no native/table mutation. Cached metadata requires a bound row,
    // a clean per-gather dirty byte, and an unchanged unbounded epoch.
    bool PeekMovement(const BattleState&, bool& finished, bool& ordered,
        BattleIndex& existing_row) const noexcept;
    // Capture must immediately follow PeekMovement through host-only work, with
    // no native callback, state change, or cursor advance; pass its ordered result.
    // No native callback may intervene between preview and identity admission.
    bool CaptureMovementOccurrence(BattleState&, std::uint32_t occurrence,
        BattleIndex existing_row, bool ordered) const noexcept;
    void AdvanceMovement() const noexcept;
    std::uint64_t MovementMutationEpoch() const noexcept;
    // Qualification/exact-redo ports: production ready rows use lane publication.
    bool CaptureOccurrence(const BattleState&, std::uint32_t occurrence,
        BattleMovementResult&) const noexcept;
    bool ComputeOccurrence(const BattleState&, const BattleMovementResult& input,
        const BattleMovementResult* previous, const BattleMovementResult* parent,
        BattleMovementResult& output) const noexcept;
    bool PublishOccurrence(BattleState&, const BattleMovementResult&) const noexcept;
    // Final joined native mirror: Lifecycle/Pose for all bound rows, Motion for extended rows.
    bool FinishMovement(BattleState&) const noexcept;
};
#if defined(KNTWR_BATTLE_QUALIFICATION_LIBRARY)
struct BattleMovementAuthQualification {
    std::uint32_t words[4];
    std::uint64_t legacy[2];
};
struct BattleMovementAuthQualificationCounts {
    std::uint64_t compared, accepted, refused, diverged;
};
BattleMovementAuthQualification QualifyBattleMovementAuth(std::uint32_t record) noexcept;
BattleMovementAuthQualificationCounts QualifyBattleMovementAuthCounts() noexcept;
bool QualifyBattleMovementNeedsFull(const BattleState&, BattleIndex row, std::uint32_t record,
    bool& optimized, bool& full) noexcept;
struct BattleMovementFreshQualificationCounts {
    std::uint64_t fresh_skips, dirty_rehash, dirty_rehash_refused;
    std::uint64_t oracle_fresh_but_changed, oracle_word_stale, unbounded_bumps;
};
// Exercise production authentication/marking without executing native callbacks.
bool QualifyBattleMovementChildren(const BattleState&, std::uint32_t child) noexcept;
bool QualifyBattleMovementVirtual(const BattleState&, std::uint32_t receiver, std::uint32_t slot = 0x10) noexcept;
bool QualifyBattleMovementRowDirty(BattleIndex row) noexcept;
BattleMovementFreshQualificationCounts QualifyBattleMovementFreshCounts() noexcept;
BattleCaptureDeltaCounts QualifyBattleCaptureDeltaCounts() noexcept;
void QualifyBattleCaptureForceFull(bool) noexcept;
// Qualification paths share production logic; the force-full switch disables
// every delta. Prefix and skipped-association oracles run on all live/skipped rows.
bool QualifyBattleCapturePrefix(BattleState&, std::uint32_t dirty) noexcept;
bool QualifyBattleCaptureAdmission(BattleState&, const std::uint32_t* records,
    const std::uint32_t* serials, std::uint32_t count) noexcept;
// Association words: attachment, platform, foreign frame, unit, artillery, formation.
bool QualifyBattleCaptureAssociation(BattleState&, BattleIndex,
    const std::uint32_t* association_words, bool dirty = false) noexcept;
void QualifyBattleCaptureMirror(const BattleState&, BattleIndex) noexcept;
#endif
}
