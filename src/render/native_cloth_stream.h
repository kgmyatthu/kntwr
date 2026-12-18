#pragma once
#include <stdint.h>

namespace kntwr_cloth_stream {
using U = uint32_t;
enum Word : U {
    Version, Installed, Renderers, ClothCalls, ReusedUploads, NativeFillRequests,
    UnsupportedCalls, InvalidatedRenderers, Failures, BytesAvoidedLo, BytesAvoidedHi, LastRefusal, Words
};
static_assert(Words == 12);

// Zero on success, refused preferred VA or Win32 error otherwise.
U Install(U imageBase, U imageSize, U mainTid);
U Remove();
void Snapshot(volatile U* words);
}
