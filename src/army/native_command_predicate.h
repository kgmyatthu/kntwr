#pragma once
#include <stdint.h>
#include <string.h>

namespace kntwr_command {
// 53EF05 on the authenticated image. False rejoins the empty-ring path at
// 53EF0F; it does not by itself prove the result of 53EEE0.
template<class Readable>
inline bool ActiveReturnsFalse(uint32_t unit, uint32_t count, uint32_t delta, const Readable& can) {
    using U = uint32_t;
    if (!count || count > 10 || !can(unit, 0x934, 4)) return false;
    U index, table, target;
    memcpy(&index, reinterpret_cast<const void*>(unit + 0x934), 4);
    if (index >= 10) return false; // Physical ring head, not an ordinal within count.
    const U offset = 0x398 + index * 0x90;
    if (!can(unit, offset, 4)) return false;
    memcpy(&table, reinterpret_cast<const void*>(unit + offset), 4);
    const U va = table - delta;
    if ((va & 3) || va < 0x1307000 || va > 0x144d400 - 0x38 || !can(table, 0x34, 4)) return false;
    memcpy(&target, reinterpret_cast<const void*>(table + 0x34), 4);
    return target - delta == 0x462cb0 || target - delta == 0x461180;
}
} // namespace kntwr_command
