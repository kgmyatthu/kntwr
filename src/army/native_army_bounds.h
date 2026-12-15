#pragma once
#include "native_command_predicate.h"
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>

namespace kntwr_army_bounds {
// Only at 57F081, after 56CBF0, on the owner thread with the pinned image and
// live unit/member graph. This is not a validator for arbitrary member pointers.
inline bool CanSkip(const void* unit, uint32_t delta) {
    using U = uint32_t;
    static_assert(sizeof(void*) == 4);
    const auto word = [](U base, U offset) {
        U value;
        memcpy(&value, reinterpret_cast<const void*>(base + offset), sizeof value);
        return value;
    };
    const U u = reinterpret_cast<U>(unit);
    if (word(u, 0xAA0) != 1) return false;
    const U n = word(u, 0x2CC), capacity = word(u, 0x2C8), list = word(u, 0x2D0);
    if (!n || n > capacity || !list || (list & 3) || capacity > (UINT32_MAX - list) / 4) return false;
    const U mode = word(u, 0xC2C);
    if (mode == 4) return false;
    const U root = word(u, 0x14), context = word(u, 0xC00);
    if (!root || !context) return false;
    const U model = word(root, 8), managerModel = word(context, 8);
    if (!model || !managerModel) return false;
    const U manager = word(managerModel, 0xB0);
    if (!manager || ((mode == 2 || mode == 3) && *reinterpret_cast<const uint8_t*>(manager + 0x2704))) return false;

    // Integer ordering keeps even a rejected signaling NaN or denormal from
    // changing FP status. Collapse the two zeros before comparing.
    const auto key = [](U bits) { return bits >> 31 ? 0u - bits : bits | 0x80000000u; };
    for (U axis = 0x84; axis <= 0x88; axis += 4) {
        const U lo = word(model, axis), hi = word(model, axis + 8);
        if ((lo & 0x7FFFFFFFu) >= 0x7F800000u || (hi & 0x7FFFFFFFu) >= 0x7F800000u || key(lo) > key(hi)) return false;
    }
    const U count = word(u, 0x930);
    // The live unit and pinned image are resident at this gate.
    if (count && !kntwr_command::ActiveReturnsFalse(u, count, delta, [](U, U, U) { return true; })) return false;
    // Inside cannot notify from state 1; outside 53EEE0 returns false. Only
    // newly raised, unused masked SSE sticky bits may differ from the scan.
    unsigned short cw;
    __asm fnstcw cw
    return cw == 0x027F && (_mm_getcsr() & 0xFFC0) == 0x1F80;
}
// Bound once while building the resident clone set, before any entry is published.
inline uint32_t imageDelta;
#ifdef KNTWR_ARMY_BOUNDS_ORACLE
inline uint32_t skipped, forwarded;
#endif
inline void __fastcall BoundsGate(void* unit) {
    const bool skip = CanSkip(unit, imageDelta);
#ifdef KNTWR_ARMY_BOUNDS_ORACLE
    ++(skip ? skipped : forwarded);
#endif
    if (!skip) reinterpret_cast<void (__fastcall*)(void*)>(imageDelta + 0x5857A0)(unit);
}
inline uint32_t Bind(uint32_t delta) {
    imageDelta = delta;
    return reinterpret_cast<uint32_t>(&BoundsGate);
}
} // namespace kntwr_army_bounds
