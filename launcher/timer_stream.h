#ifndef KNTWR_LAUNCHER_TIMER_STREAM_H
#define KNTWR_LAUNCHER_TIMER_STREAM_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include "kntwr_timer_stream.h"

#define KNTWR_TIMER_WRITER_QUEUE_BYTES (1024u * 1024u)
#define KNTWR_TIMER_WRITER_SLOT_BYTES (KNTWR_TIMER_FRAME_MAX_BYTES + 4u)
#define KNTWR_TIMER_WRITER_QUEUE_SLOTS (KNTWR_TIMER_WRITER_QUEUE_BYTES / KNTWR_TIMER_WRITER_SLOT_BYTES)

typedef struct KntwrTimerCollector {
    HANDLE process;
    HANDLE file;
    uint32_t remote_base;
    const wchar_t *path;
    uint64_t lane_sequence[KNTWR_TIMER_LANES];
    uint64_t lane_dropped[KNTWR_TIMER_LANES];
    uint64_t control_sequence;
    uint64_t observed_loss;
    uint32_t producer_unregistered_attempts;
    uint64_t producer_epoch;
    uint64_t first_declared_epoch;
    uint64_t pending_data_epoch;
    uint64_t qpc_frequency;
    uint8_t session_id[16];
    BOOL requested;
    BOOL available;
    BOOL complete;
    BOOL failed;
    BOOL saw_status;
    BOOL saw_data;
    BOOL unknown_loss;
    BOOL incomplete;
    HANDLE writer_thread;
    HANDLE writer_event;
    HANDLE writer_drained;
    CRITICAL_SECTION queue_lock;
    uint8_t *queue_storage;
    uint32_t queue_head;
    uint32_t queue_tail;
    uint32_t queue_count;
    uint32_t queue_capacity_bytes;
    uint32_t queue_used_bytes;
    uint64_t queue_dropped_frames;
    uint64_t pending_queue_loss;
    uint64_t writer_bytes;
    volatile LONG writer_stop;
    volatile LONG writer_failed;
    BOOL queue_initialized;
    BOOL pending_loss_frame;
    BOOL pending_unknown_loss_frame;
    HANDLE test_writer_gate;
    DWORD test_write_chunk;
    uint64_t test_fail_after_bytes;
    HANDLE test_lane_payload_read;
    HANDLE test_lane_continue;
    volatile LONG test_lane_hook_once;
    HANDLE test_slot_payload_read;
    HANDLE test_slot_continue;
    volatile LONG test_slot_hook_once;
    HANDLE test_writer_before_idle;
    HANDLE test_writer_idle_continue;
    HANDLE test_after_declaration_scan;
    HANDLE test_continue_after_declaration_scan;
    volatile LONG test_declaration_scan_hook_once;
    char reason[160];
} KntwrTimerCollector;

typedef struct KntwrTimerReceiptView {
    BOOL available;
    BOOL declared;
    BOOL complete;
    const char *reason;
} KntwrTimerReceiptView;

void kntwr_timer_collector_init(KntwrTimerCollector *collector, HANDLE process, uint32_t remote_base,
                                const wchar_t *path, BOOL requested);
BOOL kntwr_timer_collector_poll(KntwrTimerCollector *collector);
BOOL kntwr_timer_collector_finish(KntwrTimerCollector *collector, BOOL producer_complete);
void kntwr_timer_collector_close(KntwrTimerCollector *collector);
void kntwr_timer_collector_receipt_view(const KntwrTimerCollector *collector, KntwrTimerReceiptView *view);
BOOL kntwr_timer_collector_receipt_json(const KntwrTimerCollector *collector,
                                        const char *image_sha256,
                                        const char *runtime_sha256,
                                        char *json,
                                        size_t capacity);
BOOL kntwr_timer_checked_remote_address(uint32_t base, uint64_t offset, uint32_t bytes, uint32_t *address);

#endif
