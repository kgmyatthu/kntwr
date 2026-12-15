#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <immintrin.h>

int main() {
    kntwr_timer_snapshot_v9 s{};
    s.session_id[0] = 1;
    s.producer_epoch = 1;
    s.sequence = 1;
    s.thread_id = 1;
    s.thread_instance = 1;
    s.invocation_id = 1;
    s.scope_end_qpc = 1;
    s.qpc_frequency = 10'000'000;
    s.enabled_mask = KNTWR_PROFILE;
    s.scheduling_flags = KNTWR_TIMER_STREAM;
    s.site_hits[5] = 1;
    s.site_us[5] = 3;
    s.tick_body_completed = 1;

    alignas(16) std::uint8_t before[512]{}, after[512]{};
    std::uint8_t frame[KNTWR_TIMER_FRAME_MAX_BYTES]{};
    unsigned short custom_cw = 0x037f;
    const unsigned custom_mxcsr = 0x1f80 | (1u << 15) | (1u << 6);
    __asm { fldcw custom_cw }
    _mm_setcsr(custom_mxcsr);
    __asm { fxsave before }
    const size_t n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    __asm { fxsave after }
    assert(n == KNTWR_TIMER_FRAME_CURRENT_BYTES);
    assert(std::memcmp(before, after, sizeof before) == 0);
    kntwr_timer_call_node_v9 nodes[2] = {
        {KNTWR_TIMER_CALL_NODE_NONE, 0xff, 0, 1, 3, 0}, {0, 5, 0, 1, 3, 0}
    };
    s.call_nodes = nodes;
    s.call_node_count = 2;
    __asm { fxsave before }
    const size_t tree_n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    __asm { fxsave after }
    assert(tree_n == KNTWR_TIMER_FRAME_CURRENT_BYTES + 80);
    assert(std::memcmp(before, after, sizeof before) == 0);
    return 0;
}
