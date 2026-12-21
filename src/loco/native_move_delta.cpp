#include <xmmintrin.h>
#include "native_move_delta.h"

static_assert(sizeof(void*) == 4, "native grid coverage is a Win32 x86 adapter");

namespace kntwr_loco {
namespace {
using U = uint32_t;
inline float Add(float a, float b) { return _mm_cvtss_f32(_mm_add_ss(_mm_set_ss(a), _mm_set_ss(b))); }
inline float Sub(float a, float b) { return _mm_cvtss_f32(_mm_sub_ss(_mm_set_ss(a), _mm_set_ss(b))); }
} // namespace

uint32_t CoverCoordinate(float value, const CoverGeometry& g) {
    float scaled = _mm_cvtss_f32(_mm_mul_ss(_mm_set_ss(value), _mm_set_ss(g.scale))), half = -0.5f;
    int rounded;
    __asm { fld scaled }
    __asm { fadd st(0), st(0) }
    __asm { fadd half }
    __asm { fistp rounded }
    const U coordinate = static_cast<U>(rounded >> 1) + g.origin;
    return coordinate < g.maximum ? coordinate : g.maximum;
}

CoverRect CoverRecord(float x, float z, float radius, bool bump5c, const CoverGeometry& g) {
    const float r = bump5c ? Add(radius, g.bump) : radius;
    CoverRect rect;
    rect.left = CoverCoordinate(Sub(x, r), g);
    rect.right = CoverCoordinate(Add(x, r), g);
    rect.top = CoverCoordinate(Sub(z, r), g);
    rect.bottom = CoverCoordinate(Add(r, z), g);
    return rect;
}

} // namespace kntwr_loco
