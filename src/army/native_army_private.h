#ifndef KNTWR_NATIVE_ARMY_PRIVATE_H
#define KNTWR_NATIVE_ARMY_PRIVATE_H
#include <stdint.h>
#include "clones/kntwr_clones.h"

namespace kntwr_army_private {
using U = uint32_t;
constexpr U kScratchCapacity = 1024;
// 28-byte aggregate records plus four-byte distances: 32 KiB at N=1024.
// The measured 24,064-byte high water corresponds to N=752, not N=1024.
constexpr U kScratchBytes = kScratchCapacity * 32;
constexpr U kGraphBytes = 48 * 1024, kMaxObjects = 96, kMaxMembers = 16;
constexpr U kContainerBytes = 128 * 1024;
constexpr U kMaxSpans = kMaxObjects, kMaxRecorders = 16;
enum class Reason : U {
    None, Unreadable, Eligibility, NodeId, Rng, Growth, Solver, Allocation,
    Callback, UnknownCallee, UnknownMember, UnknownQueue, Transition,
    GraphOverflow, MemberOverflow, RecorderOverflow, Reentrant, ForeignWrite,
    UnsupportedInstruction, SourceMismatch, StackMismatch, Count
};
// MemberFlag is the command's single owned +F1 byte, not a writable member image.
enum class Kind : U { Unit, Formation, Queue, Attached, Member, Vector, Transform, MemberFlag };
struct Span {
    U base, bytes;
    uint64_t preHash;
    U offset; // canonical native-identity post bytes in Result::data
    Kind kind;
    U changed; // zero spans are validation witnesses, never native stores
};
struct RecorderTuple { U word[5]; };
// Measurement-only provenance of the first UnknownCallee refusal. Source sites
// are preferred VAs; word/target retain live identity until owner publication.
enum class UnknownBranch : U {
    None = 0, NavWord = 1, IndirectWord = 2, RecorderKind = 3,
    TargetMissing = 4, EntryMissing = 5, InstructionRefusal = 6
};
struct UnknownCalleeTuple { UnknownBranch branch; U site, word, target; };
struct Result {
    Reason reason;
    U va, eax, spanCount, recorderCount, bytes, memberCount;
    UnknownCalleeTuple unknown;
    Span spans[kMaxSpans];
    RecorderTuple recorder[kMaxRecorders];
    uint8_t data[kGraphBytes];
    bool Computed() const { return reason == Reason::None; }
};
struct Object { U base, bytes, offset; Kind kind; };
struct HotRange { U base, bytes, bias; };
struct Bank {
    // Fixed backing only: command containers bump-allocate here, never on the
    // native heap. All arena pointers must die before publishing a result.
    U imageBase, imageDelta, ready, active, objects, members, used, queries;
    U stackLow, stackHigh, memberHint, unit, memberList, memberCount;
    U memberGroups, memberLists[8], memberCounts[8];
    // Six contiguous fast ranges; slots 0/1 pin unit/primary formation.
    // Other objects enter a fixed 96-row cold table and populate slots 2..5.
    U hotCursor;
    HotRange hot[6];
    U recordHeader[5], distanceHeader[5];
    // 502770's four-byte cursor vector and the overlay's PIC-backed flag.
    U solverHeader[6], overlayFlag;
    U arenaUsed;
    // Fixed scratch backing plus the local 7F2D70/layout allocation arena.
    alignas(16) uint8_t records[kScratchCapacity * 28];
    alignas(16) uint8_t distances[kScratchCapacity * 4];
    alignas(16) U solverRows[kScratchCapacity];
    alignas(16) uint8_t arena[kContainerBytes];
    Object object[kMaxObjects];
    alignas(16) uint8_t pristine[kGraphBytes], graph[kGraphBytes];
    Result result;
};
// Monitor-owned CAS8 bytes, bound before Initialize and cleared after Shutdown.
// Intercepted native owners must run on the owner, not in a stock worker frame.
void BindNeighborEntry(U clone, const uint8_t* patch);
// One source-pinned execution image is shared by banks; never patches the game.
// Initialize/Shutdown are owner-only and must bracket all joined participants.
// FilesPerRow accepts stock bytes or the hook's authenticated installed detour;
// the latter is owner-only (Callback refusal), because it updates shared counters.
bool Initialize(U imageBase, U* detail = nullptr);
void Shutdown();
bool InitializeBank(Bank& bank, U imageBase);
void ResetBank(Bank& bank);
void DestroyBank(Bank& bank);
// Caller establishes owner x87/MXCSR controls first; participant FP state is
// preserved across the occurrence. The stage dispatcher supplies those controls.
const Result& ComputeOccurrence(U unit, Bank& bank);
// Mapped-image oracle entry: same gates, memory translation and stack checking as
// ComputeOccurrence. ECX is a native-identity receiver; stack words are in call order.
const Result& ComputeEntry(U preferredVa, U receiver, const U* args, U count, Bank& bank);
// Shared scratch addresses are translated even though native pointers retain identity.
U Translate(Bank& bank, U address, U bytes, bool write, U sourceVa);
uint64_t Hash(const void* bytes, U count);
const char* ReasonName(Reason reason);
// Mutation tests use the actual emitted instruction stream, not a synthetic result.
U EntryAddress(U preferredVa);
bool ValidateCode(U* detail = nullptr);
}
#endif
