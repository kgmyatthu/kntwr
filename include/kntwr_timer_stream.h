#ifndef KNTWR_TIMER_STREAM_H
#define KNTWR_TIMER_STREAM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KNTWR_TIMER_STREAM_ABI_MAJOR 9u
#define KNTWR_TIMER_STREAM_ABI_MINOR 0u
#define KNTWR_TIMER_FRAME_HEADER_BYTES 128u
#define KNTWR_TIMER_RECORD_BYTES 80u
#define KNTWR_TIMER_RECORD_COUNT 114u
#define KNTWR_TIMER_RECORD_MAX_COUNT 203u
#define KNTWR_TIMER_CALL_NODE_MAX_COUNT 356u
#define KNTWR_TIMER_CALL_NODE_NONE 0xffffu
#define KNTWR_TIMER_CALL_NODE_OPEN 0x01u
#define KNTWR_TIMER_CALL_NODE_UNTIMED_BELOW 0x02u
#define KNTWR_TIMER_CALL_NODE_CLOCK_INVALID 0x04u
#define KNTWR_TIMER_CALL_NODE_SATURATED 0x08u
#define KNTWR_TIMER_CALL_NODE_OPEN_UNRECORDED 0x10u
#define KNTWR_TIMER_FRAME_CURRENT_BYTES 9248u
#define KNTWR_TIMER_FRAME_MAX_BYTES 16384u
#define KNTWR_TIMER_RING_BYTES 2099840u
#define KNTWR_TIMER_LANES 8u
#define KNTWR_TIMER_SLOTS_PER_LANE 16u
#define KNTWR_TIMER_SLOT_STRIDE 16400u
#define KNTWR_TIMER_LANE_STRIDE 262464u
#define KNTWR_TIMER_DIRECTORY_BYTES 128u

#define KNTWR_TIMER_DIRECTORY_INCOMPLETE 0x1u
#define KNTWR_TIMER_DIRECTORY_READY 0x2u
#define KNTWR_TIMER_DIRECTORY_LOSS_UNKNOWN 0x4u

#define KNTWR_TIMER_FRAME_UNJOINED 0x1u
#define KNTWR_TIMER_FRAME_INCOMPLETE 0x2u

#define KNTWR_TIMER_ROUTE_ASYNC_OBSERVED 0x100u
#define KNTWR_TIMER_ROUTE_PS_OBSERVER 0x200u
#define KNTWR_TIMER_ROUTE_COLLISION_LOD 0x400u
#define KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED 0x800u

#define KNTWR_TIMER_CAP_TIMER_PRESENT 0x01u
#define KNTWR_TIMER_CAP_HIT_COUNT_VALID 0x02u
#define KNTWR_TIMER_CAP_DURATION_VALID 0x04u
#define KNTWR_TIMER_CAP_THREAD_ID_VALID 0x08u
#define KNTWR_TIMER_CAP_LOSS_ACCOUNTING_VALID 0x10u
#define KNTWR_TIMER_CAP_RECURSION_VALID 0x20u
#define KNTWR_TIMER_CAP_OVERLAP_VALID 0x40u
#define KNTWR_TIMER_CAP_REQUIRED 0x1fu

#define KNTWR_TIMER_ARMED_AT_START 0x1u
#define KNTWR_TIMER_ARMED_WHOLE_SCOPE 0x2u

#define KNTWR_TIMER_QUALITY_PARTIAL 0x01u
#define KNTWR_TIMER_QUALITY_OVERFLOW 0x02u
#define KNTWR_TIMER_QUALITY_CLOCK_INVALID 0x04u
#define KNTWR_TIMER_QUALITY_UNJOINED 0x08u
#define KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN 0x10u
#define KNTWR_TIMER_QUALITY_STATE_INVALID 0x20u

enum kntwr_timer_frame_type_v9 {
    KNTWR_TIMER_FRAME_DATA = 1,
    KNTWR_TIMER_FRAME_END = 2,
    KNTWR_TIMER_FRAME_STATUS = 3,
    KNTWR_TIMER_FRAME_LOSS = 4
};

enum kntwr_timer_metric_kind_v9 {
    KNTWR_TIMER_METRIC_INCLUSIVE_WALL = 1,
    KNTWR_TIMER_METRIC_PHASE = 2,
    KNTWR_TIMER_METRIC_TICK_BODY = 3,
    KNTWR_TIMER_METRIC_CALL_NODE = 4
};

enum kntwr_timer_result_v9 {
    KNTWR_TIMER_OK = 0,
    KNTWR_TIMER_TRUNCATED = 1,
    KNTWR_TIMER_MAGIC = 2,
    KNTWR_TIMER_VERSION = 3,
    KNTWR_TIMER_BOUNDS = 4,
    KNTWR_TIMER_RECORD_ORDER = 5,
    KNTWR_TIMER_STATE = 6
};

typedef struct kntwr_timer_call_node_v9 {
    uint16_t parent;
    uint8_t site; /* 0..109 sites, 110..112 measured phases 256..258, 255 root */
    uint8_t flags;
    uint32_t hits;
    uint32_t inclusive_wall_us;
    uint32_t refused_direct_entries;
} kntwr_timer_call_node_v9;

typedef struct kntwr_timer_snapshot_v9 {
    uint8_t session_id[16];
    uint64_t producer_epoch;
    uint64_t sequence;
    uint64_t thread_instance;
    uint64_t invocation_id;
    uint64_t scope_start_qpc;
    uint64_t scope_end_qpc;
    uint64_t qpc_frequency;
    uint64_t dropped_frames_total;
    uint64_t unassigned_bypass_total;
    uint32_t clock_id;
    uint32_t thread_id;
    uint32_t enabled_mask;
    uint32_t scheduling_flags;
    uint32_t brain_flags;
    uint32_t collision_census;
    uint32_t frame_flags;
    uint32_t tick_body_completed;
    uint64_t site_hits[110];
    uint64_t site_us[110];
    uint64_t site_lost[110];
    uint64_t site_bypass[110];
    uint64_t site_recursive[110];
    uint32_t site_quality[110];
    uint64_t phase_hits[3];
    uint64_t phase_us[3];
    uint64_t phase_lost[3];
    uint32_t phase_quality[3];
    uint64_t tick_body_us;
    uint64_t tick_body_lost;
    uint32_t tick_body_quality;
    uint32_t executing_worker;
    uint32_t route_state_valid;
    uint32_t site_route[110];
    uint32_t phase_route[3];
    uint32_t tick_body_route;
    /* Owning-thread storage, consumed synchronously by the encoder. */
    const kntwr_timer_call_node_v9* call_nodes;
    uint32_t call_node_count;
} kntwr_timer_snapshot_v9;

typedef struct kntwr_timer_frame_view_v9 {
    const uint8_t* bytes;
    size_t size;
    uint16_t major;
    uint16_t minor;
    uint16_t header_bytes;
    uint16_t record_bytes;
    uint16_t frame_type;
    uint16_t frame_flags;
    uint16_t record_count;
    uint32_t frame_bytes;
    uint32_t clock_id;
    uint32_t thread_id;
    uint64_t sequence;
    uint64_t producer_epoch;
    uint64_t thread_instance;
    uint64_t invocation_id;
    uint64_t qpc_frequency;
} kntwr_timer_frame_view_v9;

size_t kntwr_timer_encode_data_v9(const kntwr_timer_snapshot_v9* snapshot, uint8_t* out, size_t capacity);
size_t kntwr_timer_encode_status_v9(const kntwr_timer_snapshot_v9* snapshot, uint8_t* out, size_t capacity);
int kntwr_timer_validate_frame_v9(const uint8_t* bytes, size_t size, kntwr_timer_frame_view_v9* out);
const uint8_t* kntwr_timer_record_v9(const kntwr_timer_frame_view_v9* frame, uint16_t index);

#ifdef __cplusplus
}
#endif

#endif
