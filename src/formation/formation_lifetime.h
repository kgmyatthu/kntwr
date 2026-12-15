#pragma once
#include <atomic>
#include <cstdint>

namespace ntw_formation_lifetime {
using U=std::uint32_t;
struct Id { U birth=0,epoch=0; bool operator==(const Id&) const = default; };
enum class Kind : U { Formation, BaseMember, OrdinaryMember };
enum class Phase : U { Unknown, Pending, Live, Retiring, Poisoned };
enum class Refusal : U { None, Closed, Owner, Reentry, Capacity, BirthOverflow, EpochOverflow,
    Contradiction, Authentication, Abort, EpochOrder };
struct Record {
    U address=0, nativeSerial=0, classTag=0;
    Id id;
    Kind kind=Kind::Formation;
    Phase phase=Phase::Unknown;
    // Bucket head belongs to this physical row; next links an active chain or the free list.
    U bucketHead=UINT32_MAX,next=UINT32_MAX;
};
struct Token { U slot=UINT32_MAX; Id id; Kind kind=Kind::Formation; };
struct Counts {
    std::uint64_t entries=0, completions=0, aborts=0, retirements=0, lookups=0, probes=0;
    std::uint64_t refused=0, unknown=0;
};
// One registry lifetime outlives every token/lease. Epoch and birth counters never wrap.
// Address hashing is only a locator; logical IDs and digest never contain addresses/bucket order.
// All operations except Close are single-owner. A foreign/reentrant event closes admission.
class Registry {
public:
    bool Bind(Record* storage,U capacity) noexcept; // power-of-two slots, quiescent/no epoch only
    bool BeginEpoch(U root,U owner) noexcept;
    bool CloseEpoch(U root,U owner) noexcept;
    bool EndEpoch(U root,U owner) noexcept; // matching normal teardown, no pending bodies
    void Close(Refusal reason=Refusal::Closed) noexcept;
    Token Begin(U address,Kind kind,U owner) noexcept;
    bool Complete(Token token,U nativeSerial,U classTag,U owner) noexcept;
    void Abort(Token token,U owner) noexcept;
    Token Retire(U address,U owner) noexcept; // invalidates BEFORE native cleanup
    bool Retired(Token token,U owner) noexcept;
    bool Lookup(U address,Kind kind,U nativeSerial,U classTag,U owner,Token& out) noexcept;
    bool Current(Token token,U owner) noexcept;
    bool Open() const noexcept { return reason_.load(std::memory_order_acquire)==Refusal::None; }
    Refusal Reason() const noexcept { return reason_.load(std::memory_order_acquire); }
    U Epoch() const noexcept { return epoch_; }
    U Owner() const noexcept { return owner_; }
    U Root() const noexcept { return root_; }
    U ActiveBodies() const noexcept { return pending_+retiring_; }
    const Counts& Statistics() const noexcept { return counts_; }
    std::uint64_t Digest() const noexcept;
    // Imported monotonic high-water values, only while detached from an epoch; used for overflow tests.
    bool SetHighWater(U epoch,U births) noexcept;
private:
    bool Owned(U owner) noexcept;
    U Find(U address,bool insert) noexcept;
    void ClearRecords() noexcept;
    bool Matches(Token token) const noexcept;
    Record* records_=nullptr;
    U capacity_=0,epoch_=0,births_=0,root_=0,pending_=0,retiring_=0;
    std::atomic<U> owner_{0};
    U freeHead_=UINT32_MAX;
    std::atomic<Refusal> reason_{Refusal::Closed};
    Counts counts_{};
};
// Logical validity of an associated pending/committed plan: no shared-state write or reader race.
// Call before consuming or publishing a plan. Retire/Close immediately invalidates its tokens.
bool CurrentLease(Registry&,const Token*,U count,U owner) noexcept;
} // namespace ntw_formation_lifetime
