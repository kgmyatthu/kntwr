#pragma once
#include <stdint.h>

namespace kntwr_effect_erase {
using U = uint32_t;
enum Word : U {
    Version, Installed, LargeAttempts, Uses, Refusals, ShiftedWordsLo, ShiftedWordsHi, LastRefusal, Words
};
static_assert(Words == 8);

// Zero on success, refused preferred VA or Win32 error otherwise.
U Install(U imageBase, U imageSize);
U Remove();
void Snapshot(volatile U* words);
}
