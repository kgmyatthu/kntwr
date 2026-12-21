#pragma once
#include <stdint.h>

namespace kntwr_impostor_draw {
using U = uint32_t;
// Zero on success; a refused install/remove leaves the disputed code untouched.
U Install(U imageBase, U imageSize);
U Remove();
// The genuine DLL return from a chunk's call into the original device wrapper.
bool Chunk(U returnAddress, U baseVertex, U vertices, U startIndex, U primitives,
           U quads, U originalStart, U completed);
}
