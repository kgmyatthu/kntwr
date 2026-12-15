#ifndef KNTWR_LAUNCHER_SAMPLE_STREAM_H
#define KNTWR_LAUNCHER_SAMPLE_STREAM_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include "kntwr_sample_stream.h"

#define KNTWR_SAMPLE_CHUNK_BYTES (16u + 256u * 192u)
#define KNTWR_SAMPLE_QUEUE_SLOTS 32u
#define KNTWR_SAMPLE_MAX_SEGMENTS 64u

typedef struct KntwrSampleCollector {
    HANDLE process, file;
    uint32_t remote_base;
    const wchar_t *path;
    BOOL requested, bound, available, complete, incomplete, unknown_loss, failed, finished, segment_open;
    uint8_t session_id[16];
    uint64_t qpc_frequency;
    uint32_t expected_image_base, expected_runtime_base;
    uint32_t header[64], first_header[64];
    uint64_t nonces[KNTWR_SAMPLE_MAX_SEGMENTS];
    uint32_t next, dict_count, segments, records, total_records, total_dict;
    uint32_t lost[4], total_lost[4];
    uint32_t polls, poll_failures, attach_attempts, attach_failures;
    HANDLE writer_thread, writer_event, writer_drained;
    CRITICAL_SECTION queue_lock;
    uint8_t *queue_storage;
    uint32_t queue_head, queue_tail, queue_count;
    BOOL queue_initialized;
    volatile LONG writer_stop, writer_failed;
    uint64_t writer_bytes;
    DWORD test_write_chunk;
    uint64_t test_fail_after_bytes;
    HANDLE test_writer_gate, test_record_read, test_record_continue;
    volatile LONG test_record_once;
    char reason[160];
} KntwrSampleCollector;

void kntwr_sample_collector_init(KntwrSampleCollector *collector, HANDLE process, uint32_t remote_base,
                                const wchar_t *path, BOOL requested);
BOOL kntwr_sample_collector_bind(KntwrSampleCollector *collector, const uint8_t session_id[16], uint64_t frequency);
BOOL kntwr_sample_collector_poll(KntwrSampleCollector *collector);
BOOL kntwr_sample_collector_finish(KntwrSampleCollector *collector, BOOL producer_complete);
void kntwr_sample_collector_close(KntwrSampleCollector *collector);
BOOL kntwr_sample_collector_receipt_json(const KntwrSampleCollector *collector, char *json, size_t capacity);
BOOL kntwr_sample_collector_binding_json(const KntwrSampleCollector *collector, BOOL terminal,
                                        BOOL timers_complete, char *json, size_t capacity);
#endif
