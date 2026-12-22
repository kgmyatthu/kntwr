#pragma once
#include <stdint.h>

namespace kntwr_army_loss {
inline constexpr uint32_t kEntry = 0x532000u;
bool Install(uint32_t imageBase);
bool Remove();
bool Installed();
bool MatchesInstalled(uint32_t imageBase);
void ResetSnapshot();
} // namespace kntwr_army_loss
