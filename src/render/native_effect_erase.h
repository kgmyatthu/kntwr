#pragma once
#include <stdint.h>

namespace kntwr_effect_erase {
using U = uint32_t;
enum Word : U {
    Version, Installed, LargeAttempts, Uses, Refusals, ShiftedWordsLo, ShiftedWordsHi, LastRefusal, Words
};
static_assert(Words == 8);

// Private diagnostic, read by symbol from a matching PDB. Not part of Snapshot.
struct EligibilityBin {
    uint64_t completed_scopes, actual_erases, stock_suffix_words;
    // Total modeled stores: surviving prefix compaction plus suffix and stale tail.
    uint64_t modeled_scopes, modeled_covered_suffix_words, modeled_normalization_writes;
};
struct EligibilitySnapshot {
    U magic, version, byte_size;
    volatile U sequence;
    U enabled, hook_mask, generation, bin_count;
    uint64_t starts, completes, active, partial, dropped, unpaired, ownerOverflow, threadOverflow;
    uint64_t fault, ctors, dtors, unknownBirth, modelOpened, preOpeningWords, zeroTailErases, listenerCalls;
    EligibilityBin bins[6][6][2][8];
};
static_assert(sizeof(EligibilityBin) == 48 && sizeof(EligibilitySnapshot) == 27808);
extern "C" EligibilitySnapshot kntwr_effect_eligibility_snapshot;

// Zero on success, refused preferred VA or Win32 error otherwise.
enum Option : U { EnableErase = 1u, EnableCompact = 2u };
enum CompactWord : U {
    CompactVersion, CompactInstalled, Scopes, CompactUses, LogicalErases,
    BypassedWordsLo, BypassedWordsHi, MaterializedWordsLo, MaterializedWordsHi,
    Normalizations, NativeFallbacks, UnknownOwners, BusyStops, Failures, CompactLastRefusal,
    Reserved, CompactWords
};
static_assert(CompactWords == 16);
U Install(U imageBase, U imageSize, U options);
U Remove();
void Snapshot(volatile U* words);
void SnapshotCompact(volatile U* words);
}
