#pragma once

#include <stdint.h>

namespace kntwr_variant_identity {

using U = uint32_t;

enum class Mode { stock, large };
struct Parts { U selector; U record; };
struct Limits { U max_selector; U max_record; U invalid_handle; };
struct MintResult { U handle; U record; bool ok; };

constexpr U kInvalidHandle = 0xFFFFFFFFu;

Limits GetLimits(Mode mode);
bool Encode(Mode mode, Parts parts, U* handle);
Parts Decode(Mode mode, U handle);
bool IsValid(Mode mode, U handle);
MintResult MintAppend(Mode mode, U selector, U record_count);
MintResult MintDedup(Mode mode, U selector, U found_index);
bool Resolve(Mode mode, U handle, U record_base, U record_count, U* record_address);

using Failure = void (*)(U detail);

// Large mode is installed by the launcher before the initial game thread runs;
// the monitor's later call is idempotent. Stock mode installs before battle
// construction. The selected representation is immutable while installed.
// Ordinary restore requires quiescent installed hooks, not world destruction;
// active hooks refuse teardown. Large mode remains resident through game-process
// exit. Large handles use a checked low-12-bit selector and high-20-bit record
// representation.
bool Install(U imageBase, bool largeBattle);
bool Restore();
bool LargeSchema();
U LastError();
void SetFailure(Failure failure);

}
