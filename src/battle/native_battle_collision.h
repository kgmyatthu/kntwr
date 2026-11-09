#pragma once
#include "native_battle_spatial.h"
#include "native_battle_schedule.h"
#include "native_battle_shape.h"

namespace kntwr_battle {
// Captured once on the owner. Native shape addresses stay in the adapter;
// workers use only raw ellipse parameters and the sealed Collision pose.
struct BattleCollisionInput {
    std::uint32_t flags, exclusion, team;
    float mass, inverse, sum_x, sum_z, absolute_x, absolute_z;
    std::uint8_t active, done, adjust, fixed, has_shape;
};
static_assert(sizeof(BattleCollisionInput)==44 && alignof(BattleCollisionInput)==4,
    "Collision capture retains its existing 44-byte input layout");
struct BattleCollisionConstants {
    float bump, one, weight_r, weight_s, crossover, far_scale;
    std::uint16_t shape_bias;
};
struct BattleCollisionOutput {
    float sum_x, sum_z, absolute_x, absolute_z;
    std::uint8_t processed;
};

// Base-prefilter survivors, including shaped pairs rejected by numeric capture.
// Shape tables/headings are deliberately refined again at each owner occurrence.
struct BattleCollisionPair {
    static constexpr std::uint8_t kShaped=1, kDifferent=2;
    BattleIndex neighbor;
    std::uint16_t plan_flags; // Reserved: Phase 1 never retains a contact plan.
    std::uint8_t bits, reserved;
    float dx, dz, rr, rs;
};
static_assert(sizeof(BattleCollisionPair)==24,"Collision pair stream records must stay 24 bytes");
struct BattleCollisionRow {
    static constexpr std::uint32_t kRefused=kNoBattleIndex;
    BattleIndex first;
    std::uint32_t count; // kRefused means replay the whole row through the legacy query.
};
static_assert(sizeof(BattleCollisionRow)==8,"Collision row spans replace the former row contact tally");
struct alignas(64) BattleCollisionLane {
    std::uint32_t next, end;
    std::uint64_t contacts;
    std::uint32_t refused_rows, records;
    std::uint32_t rows_recorded, pool_highwater;
    std::uint64_t candidates;
    std::uint32_t pool_exhausted;
};
static_assert(sizeof(BattleCollisionLane)==64,"Collision stream lanes must not share cache lines");
struct BattleCollisionPairStream {
    const BattleCollisionRow* rows;
    const BattleCollisionPair* pairs;
    std::uint32_t pair_slots;
};
struct BattleCollisionStreamCounters {
    std::uint64_t rows_recorded=0, records=0, candidates=0, accepted=0, refused_rows=0, pool_highwater=0;
};

// Temporary coarse Collision diagnostic; never part of row storage or runtime ABI.
struct BattleCollisionTiming {
    std::uint64_t input_capture=0, compute_total=0, shaped_owner=0, publication=0;
};

class BattleCollision {
public:
    static BattleStorageRequirement StorageRequirement(std::uint32_t entities,std::uint32_t pair_slot_override=0);
    bool Reset(const BattleStorageLease&,std::uint32_t entities,std::uint32_t pair_slot_override=0);
    // Caller seals Collision and prepares the borrowed spatial publication first.
    // No native writes until every numeric range has completed.
    // The same numerical stage used by Run, without native publication/contact callbacks.
    // Both input planes are required for a nonempty entity domain.
    bool Compute(const BattleSpatialView&, const BattleCollisionInput*, const BattleShapeParameters*,
                 const BattleCollisionConstants&, ntw_pool*, std::uint32_t partitions);
    bool Run(BattleState&, const BattleSpatialView&, std::uint32_t manager,
             ntw_pool*, std::uint32_t partitions);
    const BattleCollisionOutput* Outputs() const { return outputs_; }
    std::uint64_t Contacts() const { return contacts_; }
    const BattleCollisionTiming& DiagnosticTiming() const { return timing_; }
    BattleCollisionPairStream PairStream() const { return {row_span_,pairs_,pair_slots_}; }
    const BattleCollisionStreamCounters& DiagnosticStream() const { return stream_counters_; }
private:
    struct Pair {
        float px,pz,nx,nz,dx,dz,rr,rs,threshold,distance;
        bool different,candidate;
    };
    struct alignas(64) PoolCursor { volatile long next; };
    bool PrefilterPair(BattleIndex source,BattleIndex destination,bool shaped,Pair&) const;
    bool RefinePairShape(BattleIndex source,BattleIndex destination,Pair&,bool& accepted);
    bool MakePair(BattleIndex source,BattleIndex destination,bool shaped,Pair&,bool& accepted,bool numeric=true);
    void RetainRow(BattleIndex row,BattleCollisionPair (&runs)[2][64],const std::uint32_t (&counts)[2],
                   bool refused,BattleCollisionLane&);
    bool ComputeRange(BattleIndex begin,BattleIndex end,std::uint32_t lane=0);
    bool Publish();
    static std::uint32_t __cdecl PublishComplete(void*,std::uint32_t);
    static std::uint32_t __cdecl Work(void*,std::uint32_t,std::uint32_t,std::uint32_t,std::uint32_t);
    static std::uint32_t __cdecl Complete(void*,std::uint32_t);
    std::uint32_t capacity_ = 0;
    BattleCollisionInput* inputs_ = nullptr;
    BattleShapeParameters* shapes_ = nullptr;
    BattleCollisionOutput* outputs_ = nullptr;
    BattleIndex* first_occurrence_ = nullptr;
    BattleCollisionRow* row_span_ = nullptr;
    BattleCollisionPair* pairs_ = nullptr;
    BattleCollisionLane* lane_ = nullptr;
    PoolCursor* pool_next_ = nullptr;
    std::uint32_t pair_slots_ = 0;
    std::uint64_t stream_preparation_ = 0;
    std::uint32_t partitions_ = 1;
    std::uint32_t* occurrences_ = nullptr;
    BattleState* state_ = nullptr;
    BattleSpatialView spatial_{};
    BattleCollisionConstants constants_{};
    std::uint32_t manager_ = 0;
    std::uint64_t contacts_ = 0;
    BattleCollisionTiming timing_{};
    BattleCollisionStreamCounters stream_counters_{};
};
} // namespace kntwr_battle
