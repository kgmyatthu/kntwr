#pragma once
#include <stdint.h>

// Native replacement for stock 0x585D10 (ECX = manager, plain RET). The manager's
// uint32_t count/data pair is at +0x260/+0x264. Each active receiver
// (byte +0x30 == 1) is called through vtable slot +0x0C in original order.
namespace kntwr_brain_hot_dispatch {
// This body has no relocated native helpers. Kept for the common hot-body binding
// contract; repeated binds with the same image base are therefore no-ops.
void Bind(uint32_t imageBase);
// Callable Win32 x86 thiscall-compatible entry address. Binding is not required by
// this helper-free body and Entry never installs a hook.
uint32_t Entry();
} // namespace kntwr_brain_hot_dispatch
