#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include "core/kntwr_alloc_census.h"
#include "kntwr_guard.h"

namespace kntwr_alloc_census {

namespace {

volatile LONG g_hookFaults = 0;
volatile LONG g_fixFreedBlocks = 0;
volatile LONG g_fixFreedBytes = 0;
volatile LONG g_fixActiveSites = 0;
__forceinline LONG Load(volatile LONG* p) {
    return _InterlockedCompareExchange(p, 0, 0);
}

} // namespace

void Reset() {
    _InterlockedExchange(&g_hookFaults, 0);
    _InterlockedExchange(&g_fixFreedBlocks, 0);
    _InterlockedExchange(&g_fixFreedBytes, 0);
    _InterlockedExchange(&g_fixActiveSites, 0);
}

void Snapshot(volatile U* words) {
    // ABI 3 retains the original allocation row; only the waypoint fix is live.
    words[0] = 1;
    words[1] = 1;
    words[2] = 2;
    words[8] = static_cast<U>(Load(&g_hookFaults));
    words[19] = static_cast<U>(Load(&g_fixFreedBlocks));
    words[20] = static_cast<U>(Load(&g_fixFreedBytes));
    words[21] = static_cast<U>(Load(&g_fixActiveSites));
}

namespace {
void RecordFixFreed(U blocks, U bytes, U siteBit) {
    _InterlockedExchangeAdd(&g_fixFreedBlocks, static_cast<LONG>(blocks));
    _InterlockedExchangeAdd(&g_fixFreedBytes, static_cast<LONG>(bytes));
    _InterlockedOr(&g_fixActiveSites, static_cast<LONG>(siteBit));
}
} // namespace

// Reclaims waypoint subnodes (`[node + 0x64]`) that `0x008021E0` (at `0x00802553`) and `0x0080ED40` (at `0x0080EEA0`)
// popped from `[pathfinder + 0x170]` (`0x70`-byte node pool, `0x007E1630`) and that `0x007FE270` (at `0x007FE2E3..0x007FE2EB`)
// pushed onto the dead freelist `[pathfinder + 0x17C]` (which no instruction in `Napoleon.exe` ever pops from).
// Splices the `[pathfinder + 0x17C]` freelist chain back onto `[pathfinder + 0x170]` on the tick owner thread.
void ReclaimTick(U model) {
    if (model < 0x10000u) return;
    ++kntwr::probeDepth;
    __try {
        const U pf = *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(model + 0xB4u));
        if (pf >= 0x10000u &&
            *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(pf + 0x178u)) == 0xC8u &&
            *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(pf + 0x184u)) == 0x3E8u) {
            const U deadHead = *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(pf + 0x17Cu));
            if (deadHead >= 0x10000u) {
                U cur = deadHead;
                U tail = deadHead;
                U count = 0;
                constexpr U kMaxChain = 65536u;
                while (cur >= 0x10000u && count < kMaxChain) {
                    tail = cur;
                    ++count;
                    cur = *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(cur));
                }
                if (cur == 0u && count > 0u) {
                    const U oldFreeHead = *reinterpret_cast<const volatile U*>(static_cast<uintptr_t>(pf + 0x170u));
                    *reinterpret_cast<volatile U*>(static_cast<uintptr_t>(tail)) = oldFreeHead;
                    *reinterpret_cast<volatile U*>(static_cast<uintptr_t>(pf + 0x170u)) = deadHead;
                    *reinterpret_cast<volatile U*>(static_cast<uintptr_t>(pf + 0x17Cu)) = 0u;
                    RecordFixFreed(count, count * 0x70u, 1u);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        _InterlockedIncrement(&g_hookFaults);
    }
    --kntwr::probeDepth;
}
} // namespace kntwr_alloc_census
