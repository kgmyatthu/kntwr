#pragma once
#include <stdint.h>

namespace kntwr_weighted_render_list {
using U = uint32_t;
using Failure = void (*)(U detail);

// Bind the authenticated image before publishing the factory hook. A restart
// may confirm the same bindings but must never retarget existing objects.
bool Bind(U imageBase, Failure failure) noexcept;
U __fastcall Factory(U scheduler, U unusedEdx, U slot) noexcept;
bool CanStop() noexcept;
}
