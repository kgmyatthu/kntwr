#pragma once
#include <cstdint>

namespace kntwr_native_view {
// Unobserved is not an empty renderer: an authoritative birth/bootstrap is missing.
enum class Result : std::uint8_t { Live, Empty, Retired, Unobserved, Foreign };
struct View {
    std::uint32_t system = 0, model = 0, outer = 0, context = 0;
    std::uint64_t system_generation = 0, generation = 0;
};
struct Record;
class Binding;
class Mutation;

// A native-source lease is independent of the presentation arena's read lease.
// Its scope may call only the authenticated input leaves or pure prepared kernels.
// The tuple is this observation's own; aliases share their incarnation's reader gate.
class Lease {
public:
    Lease() noexcept = default;
    ~Lease() { Release(); }
    Lease(const Lease&) = delete;
    Lease& operator=(const Lease&) = delete;
    const View& Get() const noexcept {
        static constexpr View empty{};
        return view_ ? *view_ : empty;
    }
    void Release() noexcept;
private:
    friend class Binding;
    friend class Mutation;
    Record* record_ = nullptr;
    Lease* previous_ = nullptr;
    Lease* next_ = nullptr;
    std::uint32_t owner_ = 0;
    const View* view_ = nullptr;
};

// One cached reference per selected model; changing native displays does not
// replace this reference. Reset is quiescent with respect to this binding's users.
class Binding {
public:
    Binding() noexcept = default;
    ~Binding() { Reset(); }
    Binding(const Binding&) = delete;
    Binding& operator=(const Binding&) = delete;
    Result BindModel(std::uint32_t model) noexcept;
    void Reset() noexcept;
    // expected_context == 0 is the producer's current display. Consumers pass
    // their task's context VALUE before dereferencing any native context field.
    Result Acquire(std::uint32_t expected_context, Lease& lease) const noexcept;
private:
    Record* record_ = nullptr;
    std::uint64_t system_generation_ = 0;
};

// Excludes native-view readers while existing managed arena blocks are changed.
// No registry/metadata lock is held while the caller performs native frees.
// Context mutations close every observation of that incarnation, not newer births.
// Get() names the gate's birth observation, rather than the latest alias tuple.
class Mutation {
public:
    Mutation() noexcept = default;
    ~Mutation() { Finish(); }
    Mutation(const Mutation&) = delete;
    Mutation& operator=(const Mutation&) = delete;
    // Contention pins the original incarnation; obsolescence then fails without
    // returning to native frees. False retains inactive/untracked semantics.
    bool Begin(std::uint32_t system, std::uint32_t context, bool retire) noexcept;
    void Finish() noexcept;
    bool CoversContext() const noexcept { return covers_context_; }
    const View& Get() const noexcept { return view_; }
private:
    Record* record_ = nullptr;
    View view_{};
    std::uint32_t owner_ = 0;
    bool covers_context_ = false;
    bool reopen_ = false;
};

using Failure = void (*)(std::uint32_t detail);
bool Start(Failure failure) noexcept;
bool CanStop() noexcept;
// Disables new observations. Retained bindings/readers or refused HeapFree keep
// the real records and accounting owned; callers must retain their module image.
bool Stop() noexcept;
bool Active() noexcept;
std::uint64_t StorageBytes() noexcept;

// Authoritative native store adapters execute the original store exactly once.
// Each store retains its own tuple/generation; aliases of one live or closing
// context incarnation share admission. A retired context starts a distinct gate.
// A completed new context is independent of already leased older contexts.
void StoreEmptySystem(std::uint32_t system) noexcept;
void StoreDisplay(std::uint32_t system, std::uint32_t outer) noexcept;

// The caller owns genuine native lifetime authority for the supplied objects.
// Active common SYSTEM destruction coverage serializes selected-alias reads;
// absence of recorded death is not proof of pre-observation SYSTEM liveness.
// This call never rewrites a native cell and is not a raw-cell bootstrap.
void AdoptLive(std::uint32_t system, std::uint32_t model,
               std::uint32_t outer, std::uint32_t context) noexcept;

// World retirement closes only view leases, never native TickRoute admission.
// An unknown SYSTEM is recorded from its value alone while observation is active.
// The returned incarnation identifies EndSystem after native destruction. Its
// latest death authority persists until a real StoreEmptySystem birth or full
// observer Stop, without redirecting old operations to an address-reused system.
std::uint64_t RetireSystem(std::uint32_t system) noexcept;
void EndSystem(std::uint32_t system, std::uint64_t incarnation) noexcept;
}
