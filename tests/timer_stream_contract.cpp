#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {
uint16_t u16(const std::uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t u32(const std::uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t u64(const std::uint8_t* p) { return u32(p) | (static_cast<uint64_t>(u32(p + 4)) << 32); }

kntwr_timer_snapshot_v9 sample() {
    kntwr_timer_snapshot_v9 s{};
    for (unsigned i = 0; i < 16; ++i) s.session_id[i] = static_cast<std::uint8_t>(i + 1);
    s.producer_epoch = 3;
    s.sequence = 9;
    s.thread_id = 77;
    s.thread_instance = 4;
    s.invocation_id = 11;
    s.scope_start_qpc = 1000;
    s.scope_end_qpc = 2000;
    s.qpc_frequency = 10'000'000;
    s.enabled_mask = KNTWR_PROFILE;
    s.scheduling_flags = KNTWR_TIMER_STREAM;
    s.site_hits[0] = 1;
    s.site_us[0] = 17;
    s.phase_hits[0] = 1;
    s.phase_us[0] = 23;
    s.tick_body_completed = 1;
    s.tick_body_us = 31;
    return s;
}
}

int main() {
    static_assert(KNTWR_TRACE_ABI == 8, "ABI8 trace remains ABI8");
    static_assert(sizeof(kntwr_trace_entry) == 944, "ABI8 entry layout must not change");

    auto s = sample();
    std::vector<std::uint8_t> frame(KNTWR_TIMER_FRAME_MAX_BYTES);
    const size_t n = kntwr_timer_encode_data_v9(&s, frame.data(), frame.size());
    assert(n == KNTWR_TIMER_FRAME_CURRENT_BYTES);
    assert(std::memcmp(frame.data(), "KNTWTM9", 7) == 0 && frame[7] == 0);
    assert(u16(frame.data() + 8) == 9 && u16(frame.data() + 10) == 0);
    assert(u16(frame.data() + 12) == KNTWR_TIMER_FRAME_HEADER_BYTES);
    assert(u16(frame.data() + 14) == KNTWR_TIMER_RECORD_BYTES);
    assert(u32(frame.data() + 16) == n);
    assert(u16(frame.data() + 20) == KNTWR_TIMER_FRAME_DATA);
    assert(u16(frame.data() + 120) == KNTWR_TIMER_RECORD_COUNT);
    assert(u64(frame.data() + 24) == s.sequence);
    assert(u64(frame.data() + 48) == s.producer_epoch);
    assert(u64(frame.data() + 72) == s.invocation_id);

    kntwr_timer_frame_view_v9 view{};
    assert(kntwr_timer_validate_frame_v9(frame.data(), n, &view) == KNTWR_TIMER_OK);
    assert(view.record_count == KNTWR_TIMER_RECORD_COUNT);
    const std::uint8_t* first = kntwr_timer_record_v9(&view, 0);
    const std::uint8_t* phase = kntwr_timer_record_v9(&view, 110);
    const std::uint8_t* body = kntwr_timer_record_v9(&view, 113);
    assert(first && u16(first) == 0 && first[2] == KNTWR_TIMER_METRIC_INCLUSIVE_WALL);
    assert(u64(first + 24) == 1 && u64(first + 32) == 17);
    assert(phase && u16(phase) == 256 && phase[2] == KNTWR_TIMER_METRIC_PHASE);
    assert(body && u16(body) == 259 && body[2] == KNTWR_TIMER_METRIC_TICK_BODY);

    // Same-major readers accept larger aligned prefixes/strides and skip unknown tails.
    const std::uint16_t header_bytes = 136, record_bytes = 88;
    const std::uint32_t extended_bytes = header_bytes + KNTWR_TIMER_RECORD_COUNT * record_bytes;
    std::vector<std::uint8_t> extended(extended_bytes, 0xA5);
    std::memcpy(extended.data(), frame.data(), KNTWR_TIMER_FRAME_HEADER_BYTES);
    extended[12] = static_cast<std::uint8_t>(header_bytes);
    extended[13] = static_cast<std::uint8_t>(header_bytes >> 8);
    extended[14] = static_cast<std::uint8_t>(record_bytes);
    extended[15] = static_cast<std::uint8_t>(record_bytes >> 8);
    for (unsigned i = 0; i < 4; ++i) extended[16 + i] = static_cast<std::uint8_t>(extended_bytes >> (8 * i));
    for (unsigned i = 0; i < KNTWR_TIMER_RECORD_COUNT; ++i)
        std::memcpy(extended.data() + header_bytes + i * record_bytes,
                    frame.data() + KNTWR_TIMER_FRAME_HEADER_BYTES + i * KNTWR_TIMER_RECORD_BYTES,
                    KNTWR_TIMER_RECORD_BYTES);
    assert(kntwr_timer_validate_frame_v9(extended.data(), extended.size(), &view) == KNTWR_TIMER_OK);
    assert(view.header_bytes == header_bytes && view.record_bytes == record_bytes);
    assert(u16(kntwr_timer_record_v9(&view, 113)) == 259);

    // Bounds and truncation are rejected without scanning for a later magic string.
    extended.resize(extended.size() - 1);
    assert(kntwr_timer_validate_frame_v9(extended.data(), extended.size(), &view) == KNTWR_TIMER_TRUNCATED);
    frame[120] = KNTWR_TIMER_RECORD_MAX_COUNT + 1;
    frame[121] = 0;
    assert(kntwr_timer_validate_frame_v9(frame.data(), n, &view) == KNTWR_TIMER_BOUNDS);

    // Semantic validation rejects recognized contradictions without weakening the valid control.
    frame.resize(KNTWR_TIMER_FRAME_MAX_BYTES);
    s = sample();
    const size_t valid_n = kntwr_timer_encode_data_v9(&s, frame.data(), frame.size());
    assert(kntwr_timer_validate_frame_v9(frame.data(), valid_n, &view) == KNTWR_TIMER_OK);
    auto mutant = frame;
    mutant[KNTWR_TIMER_FRAME_HEADER_BYTES + 2] = KNTWR_TIMER_METRIC_PHASE;
    assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_STATE);
    for (unsigned row : {0u, 110u, 113u}) {
        mutant = frame;
        mutant[KNTWR_TIMER_FRAME_HEADER_BYTES + row * KNTWR_TIMER_RECORD_BYTES + 2] = KNTWR_TIMER_METRIC_CALL_NODE;
        assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_STATE);
    }
    mutant = frame;
    mutant[KNTWR_TIMER_FRAME_HEADER_BYTES + 109 * KNTWR_TIMER_RECORD_BYTES] = 110;
    mutant[KNTWR_TIMER_FRAME_HEADER_BYTES + 109 * KNTWR_TIMER_RECORD_BYTES + 2] = KNTWR_TIMER_METRIC_CALL_NODE;
    assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_STATE);
    mutant = frame;
    std::memcpy(mutant.data() + KNTWR_TIMER_FRAME_HEADER_BYTES + KNTWR_TIMER_RECORD_BYTES,
                mutant.data() + KNTWR_TIMER_FRAME_HEADER_BYTES, KNTWR_TIMER_RECORD_BYTES);
    assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_RECORD_ORDER);
    mutant = frame;
    mutant[60] = 0;
    mutant[61] = mutant[62] = mutant[63] = 0;
    assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_STATE);

    // Same-major future frame kinds remain well-framed and skippable.
    mutant = frame;
    mutant[20] = 5;
    mutant[21] = 0;
    assert(kntwr_timer_validate_frame_v9(mutant.data(), valid_n, &view) == KNTWR_TIMER_OK);
    assert(view.frame_type == 5);
    // Four packed nodes per row, including a root-only recorded observation.
    kntwr_timer_call_node_v9 nodes[KNTWR_TIMER_CALL_NODE_MAX_COUNT]{};
    static_assert(sizeof(nodes[0]) == 16, "call node wire layout");
    nodes[0] = {KNTWR_TIMER_CALL_NODE_NONE, 0xff, 0, 1, 31, 0};
    s.call_nodes = nodes;
    s.call_node_count = 1;
    size_t tree_n = kntwr_timer_encode_data_v9(&s, frame.data(), frame.size());
    assert(tree_n == KNTWR_TIMER_FRAME_CURRENT_BYTES + KNTWR_TIMER_RECORD_BYTES);
    assert(u16(frame.data() + 10) == 1);
    const auto* tree = frame.data() + KNTWR_TIMER_FRAME_CURRENT_BYTES;
    assert(u16(tree) == 512 && tree[2] == KNTWR_TIMER_METRIC_CALL_NODE && tree[3] == 1);
    assert(u16(tree + 8) == 0xffff && tree[10] == 0xff && u32(tree + 16) == 31);
    for (unsigned i = 24; i < 80; ++i) assert(tree[i] == 0);
    for (unsigned i = 1; i < KNTWR_TIMER_CALL_NODE_MAX_COUNT; ++i)
        nodes[i] = {static_cast<uint16_t>((i - 1) / 110), static_cast<uint8_t>((i - 1) % 110), 0, 1, 17, 0};
    s.call_node_count = KNTWR_TIMER_CALL_NODE_MAX_COUNT;
    tree_n = kntwr_timer_encode_data_v9(&s, frame.data(), frame.size());
    assert(tree_n == 16368 && u16(frame.data() + 120) == KNTWR_TIMER_RECORD_MAX_COUNT);
    assert(kntwr_timer_validate_frame_v9(frame.data(), tree_n, &view) == KNTWR_TIMER_OK);
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), tree_n - 1) == 0);
    for (unsigned row = 0; row < 89; ++row) {
        const auto* packed = kntwr_timer_record_v9(&view, static_cast<uint16_t>(114 + row));
        assert(u16(packed) == 512 + row && packed[3] == 4 && u32(packed + 4) == 0);
        assert(u64(packed + 72) == 0);
    }
    // Tree corruption is diagnosed by the tree reader, not charged as aggregate frame loss.
    mutant = frame;
    std::memcpy(mutant.data() + KNTWR_TIMER_FRAME_CURRENT_BYTES + KNTWR_TIMER_RECORD_BYTES,
                mutant.data() + KNTWR_TIMER_FRAME_CURRENT_BYTES, KNTWR_TIMER_RECORD_BYTES);
    assert(kntwr_timer_validate_frame_v9(mutant.data(), tree_n, &view) == KNTWR_TIMER_OK);
    // Optional rows neither participate in nor reset aggregate ordering.
    std::memcpy(mutant.data() + KNTWR_TIMER_FRAME_HEADER_BYTES + KNTWR_TIMER_RECORD_BYTES,
                mutant.data() + KNTWR_TIMER_FRAME_CURRENT_BYTES, KNTWR_TIMER_RECORD_BYTES);
    assert(kntwr_timer_validate_frame_v9(mutant.data(), tree_n, &view) == KNTWR_TIMER_OK);
    std::memcpy(mutant.data() + KNTWR_TIMER_FRAME_HEADER_BYTES + 2 * KNTWR_TIMER_RECORD_BYTES,
                mutant.data() + KNTWR_TIMER_FRAME_HEADER_BYTES, KNTWR_TIMER_RECORD_BYTES);
    assert(kntwr_timer_validate_frame_v9(mutant.data(), tree_n, &view) == KNTWR_TIMER_RECORD_ORDER);
    frame[KNTWR_TIMER_FRAME_CURRENT_BYTES + 3] = 0;
    assert(kntwr_timer_validate_frame_v9(frame.data(), tree_n, &view) == KNTWR_TIMER_OK);
    s.call_node_count = KNTWR_TIMER_CALL_NODE_MAX_COUNT + 1;
    tree_n = kntwr_timer_encode_data_v9(&s, frame.data(), frame.size());
    assert(tree_n == KNTWR_TIMER_FRAME_CURRENT_BYTES + 80 && tree[3] == 0);
    s.call_node_count = 1;
    s.call_nodes = nullptr;
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), frame.size()) == tree_n && tree[3] == 0);
    s.call_nodes = nodes;
    s.call_node_count = 2;
    s.site_quality[0] = KNTWR_TIMER_QUALITY_CLOCK_INVALID;
    nodes[1] = {0, 0, 0, 1, 17, 0};
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), frame.size()) == tree_n);
    assert(u32(tree + 32) == 0); // structural invalid site nodes never claim a measured duration
    s.site_quality[0] = 0;
    nodes[1] = {0, 110, 0, 1, 23, 0};
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), frame.size()) == tree_n);
    assert(tree[26] == 110 && u32(tree + 32) == 23);
    s.phase_quality[0] = KNTWR_TIMER_QUALITY_CLOCK_INVALID;
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), frame.size()) == tree_n);
    assert(u32(tree + 32) == 0);
    s.phase_quality[0] = 0;
    s.scope_start_qpc = UINT64_MAX;
    s.scope_end_qpc = UINT64_MAX;
    assert(kntwr_timer_encode_data_v9(&s, frame.data(), frame.size()) == 0);
    s.scope_start_qpc = 1000;
    s.scope_end_qpc = 2000;
    // STATUS and old callers never acquire a fabricated tree.
    s.call_nodes = nodes;
    assert(kntwr_timer_encode_status_v9(&s, frame.data(), frame.size()) == KNTWR_TIMER_FRAME_CURRENT_BYTES);
    assert(u16(frame.data() + 10) == 0 && u16(frame.data() + 120) == 114);
    return 0;
}
