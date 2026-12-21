#pragma once
#include <stdint.h>

namespace kntwr_loco {

// ---- exact insert coverage (7EFA80: SSE scale, x87 `fadd st,st; fadd -0.5; fistp; sar 1`, origin, unsigned clamp) ----
// The arithmetic obeys the CALLER's current MXCSR rounding and x87 control word, like the native code does.
struct CoverGeometry {
    float scale;                // grid +0x24
    float bump;                 // [0x1318038] (+0.5): added to the radius when the record's +5C byte is 1
    uint32_t origin, maximum;   // grid +0x10, +0x14
};
struct CoverRect { uint32_t left, right, top, bottom; }; // inclusive; the native loops run rows top..bottom, columns left..right
// One coordinate: unsigned clamp(((fistp(2*(value*scale) - 0.5)) >> 1) + origin, maximum).
uint32_t CoverCoordinate(float value, const CoverGeometry& g);
// x/z = record +48/+50, radius = +58 and bump5c = (byte +5C == 1). left/right = x -/+ r, top = z - r, bottom = r + z with
// r = radius (+ bump when bump5c): the native operation order.
CoverRect CoverRecord(float x, float z, float radius, bool bump5c, const CoverGeometry& g);

} // namespace kntwr_loco
