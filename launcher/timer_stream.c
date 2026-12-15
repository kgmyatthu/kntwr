#include "timer_stream.h"

#include <stdio.h>
#include <string.h>

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t get64(const uint8_t *p) { return get32(p) | ((uint64_t)get32(p + 4) << 32); }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { unsigned i; for (i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static void put64(uint8_t *p, uint64_t v) { unsigned i; for (i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }

static BOOL remote_read(HANDLE process, uint32_t address, void *out, size_t bytes)
{
    SIZE_T got = 0;
    return ReadProcessMemory(process, (LPCVOID)(uintptr_t)address, out, bytes, &got) && got == bytes;
}

BOOL kntwr_timer_checked_remote_address(uint32_t base, uint64_t offset, uint32_t bytes, uint32_t *address)
{
    uint64_t wide;
    if (!address || offset > UINT64_MAX - (uint64_t)base) return FALSE;
    wide = (uint64_t)base + offset;
    if (wide > UINT32_MAX || bytes > (uint64_t)UINT32_MAX - wide + 1u) return FALSE;
    *address = (uint32_t)wide;
    return TRUE;
}

static BOOL write_all(KntwrTimerCollector *c, const void *data, DWORD bytes)
{
    LARGE_INTEGER zero, start;
    const uint8_t *p = (const uint8_t *)data;
    DWORD remaining = bytes;
    zero.QuadPart = 0;
    if (!SetFilePointerEx(c->file, zero, &start, FILE_CURRENT)) return FALSE;
    while (remaining) {
        DWORD wrote = 0;
        DWORD request = remaining;
        if (c->test_write_chunk && request > c->test_write_chunk) request = c->test_write_chunk;
        if (c->test_fail_after_bytes) {
            uint64_t available = c->test_fail_after_bytes > c->writer_bytes
                ? c->test_fail_after_bytes - c->writer_bytes : 0;
            if (!available) {
                SetFilePointerEx(c->file, start, NULL, FILE_BEGIN);
                SetEndOfFile(c->file);
                return FALSE;
            }
            if (request > available) request = (DWORD)available;
        }
        if (!WriteFile(c->file, p, request, &wrote, NULL) || wrote == 0) {
            SetFilePointerEx(c->file, start, NULL, FILE_BEGIN);
            SetEndOfFile(c->file);
            return FALSE;
        }
        c->writer_bytes += wrote;
        p += wrote;
        remaining -= wrote;
    }
    return TRUE;
}

static void set_reason(KntwrTimerCollector *c, const char *reason)
{
    strncpy_s(c->reason, sizeof c->reason, reason, _TRUNCATE);
}

static DWORD WINAPI writer_main(void *raw)
{
    KntwrTimerCollector *c = (KntwrTimerCollector *)raw;
    uint8_t frame[KNTWR_TIMER_FRAME_MAX_BYTES];
    for (;;) {
        WaitForSingleObject(c->writer_event, INFINITE);
        for (;;) {
            uint32_t length = 0;
            EnterCriticalSection(&c->queue_lock);
            if (c->queue_count) {
                const uint8_t *slot = c->queue_storage + (size_t)c->queue_head * KNTWR_TIMER_WRITER_SLOT_BYTES;
                memcpy(&length, slot, sizeof length);
                if (length >= KNTWR_TIMER_FRAME_HEADER_BYTES && length <= KNTWR_TIMER_FRAME_MAX_BYTES)
                    memcpy(frame, slot + 4, length);
                else
                    length = 0;
            }
            LeaveCriticalSection(&c->queue_lock);
            if (!length) break;
            if (c->test_writer_gate) WaitForSingleObject(c->test_writer_gate, INFINITE);
            if (!write_all(c, frame, length)) {
                InterlockedExchange(&c->writer_failed, 1);
                c->failed = TRUE;
                c->complete = FALSE;
                c->incomplete = TRUE;
                set_reason(c, "asynchronous timer writer failed without leaving a partial frame");
            }
            EnterCriticalSection(&c->queue_lock);
            c->queue_head = (c->queue_head + 1) % KNTWR_TIMER_WRITER_QUEUE_SLOTS;
            --c->queue_count;
            c->queue_used_bytes = c->queue_count * KNTWR_TIMER_WRITER_SLOT_BYTES;
            if (c->writer_failed) {
                c->queue_head = c->queue_tail;
                c->queue_count = 0;
                c->queue_used_bytes = 0;
            }
            if (!c->queue_count) SetEvent(c->writer_drained);
            LeaveCriticalSection(&c->queue_lock);
            if (c->writer_failed) break;
        }
        EnterCriticalSection(&c->queue_lock);
        if (c->test_writer_before_idle) {
            SetEvent(c->test_writer_before_idle);
            if (c->test_writer_idle_continue) {
                LeaveCriticalSection(&c->queue_lock);
                WaitForSingleObject(c->test_writer_idle_continue, INFINITE);
                EnterCriticalSection(&c->queue_lock);
            }
        }
        if (c->writer_stop || c->writer_failed) {
            LeaveCriticalSection(&c->queue_lock);
            break;
        }
        ResetEvent(c->writer_event);
        if (c->queue_count) SetEvent(c->writer_event);
        LeaveCriticalSection(&c->queue_lock);
    }
    SetEvent(c->writer_drained);
    return 0;
}

static BOOL start_writer(KntwrTimerCollector *c)
{
    c->queue_capacity_bytes = KNTWR_TIMER_WRITER_QUEUE_BYTES;
    c->queue_storage = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, KNTWR_TIMER_WRITER_QUEUE_BYTES);
    if (!c->queue_storage) return FALSE;
    InitializeCriticalSection(&c->queue_lock);
    c->queue_initialized = TRUE;
    c->writer_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    c->writer_drained = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (!c->writer_event || !c->writer_drained) return FALSE;
    c->writer_thread = CreateThread(NULL, 0, writer_main, c, 0, NULL);
    return c->writer_thread != NULL;
}

static int queue_frame(KntwrTimerCollector *c, const uint8_t *frame, uint32_t length)
{
    int result = -1;
    if (!c->queue_initialized || c->writer_failed || length < KNTWR_TIMER_FRAME_HEADER_BYTES ||
        length > KNTWR_TIMER_FRAME_MAX_BYTES) return -1;
    EnterCriticalSection(&c->queue_lock);
    if (c->writer_stop || c->writer_failed) {
        result = -1;
    } else if (c->queue_count < KNTWR_TIMER_WRITER_QUEUE_SLOTS) {
        uint8_t *slot = c->queue_storage + (size_t)c->queue_tail * KNTWR_TIMER_WRITER_SLOT_BYTES;
        memcpy(slot, &length, sizeof length);
        memcpy(slot + 4, frame, length);
        c->queue_tail = (c->queue_tail + 1) % KNTWR_TIMER_WRITER_QUEUE_SLOTS;
        ++c->queue_count;
        c->queue_used_bytes = c->queue_count * KNTWR_TIMER_WRITER_SLOT_BYTES;
        ResetEvent(c->writer_drained);
        SetEvent(c->writer_event);
        result = 1;
    } else {
        result = 0;
    }
    LeaveCriticalSection(&c->queue_lock);
    return result;
}

static void request_writer_stop(KntwrTimerCollector *c)
{
    if (!c->queue_initialized) return;
    EnterCriticalSection(&c->queue_lock);
    InterlockedExchange(&c->writer_stop, 1);
    if (c->writer_event) SetEvent(c->writer_event);
    LeaveCriticalSection(&c->queue_lock);
}

static BOOL wait_writer(KntwrTimerCollector *c)
{
    if (!c->queue_initialized) return FALSE;
    if (WaitForSingleObject(c->writer_drained, 30000) != WAIT_OBJECT_0) {
        c->failed = TRUE;
        c->incomplete = TRUE;
        set_reason(c, "asynchronous timer writer did not drain");
        return FALSE;
    }
    return !c->writer_failed;
}

void kntwr_timer_collector_init(KntwrTimerCollector *c, HANDLE process, uint32_t remote_base,
                                const wchar_t *path, BOOL requested)
{
    memset(c, 0, sizeof *c);
    c->process = process;
    c->remote_base = remote_base;
    c->path = path;
    c->requested = requested;
    c->file = INVALID_HANDLE_VALUE;
    if (!requested) set_reason(c, "not requested");
    else if (!remote_base) set_reason(c, "runtime export kntwr_timers_v9 is absent");
    else set_reason(c, "producer declaration not published yet");
}

static BOOL validate_directory(const uint8_t *d)
{
    return memcmp(d, "KNTWTR9", 7) == 0 && d[7] == 0 && get16(d + 8) == 9 &&
           get32(d + 12) == KNTWR_TIMER_DIRECTORY_BYTES && get32(d + 16) == KNTWR_TIMER_RING_BYTES &&
           get32(d + 20) == KNTWR_TIMER_LANES && get32(d + 24) == KNTWR_TIMER_LANE_STRIDE &&
           get32(d + 28) == KNTWR_TIMER_SLOTS_PER_LANE && get32(d + 32) == KNTWR_TIMER_SLOT_STRIDE &&
           get32(d + 36) == KNTWR_TIMER_FRAME_MAX_BYTES && get64(d + 56) != 0;
}

static BOOL validate_frame(const KntwrTimerCollector *c, const uint8_t *f, uint32_t length, uint64_t sequence,
                           uint32_t lane_thread, uint64_t lane_instance)
{
    uint16_t header, record, count, type, flags;
    uint64_t expected;
    unsigned i;
    if (length < KNTWR_TIMER_FRAME_HEADER_BYTES || length > KNTWR_TIMER_FRAME_MAX_BYTES ||
        memcmp(f, "KNTWTM9", 7) != 0 || f[7] != 0 || get16(f + 8) != 9 || get64(f + 24) != sequence)
        return FALSE;
    header = get16(f + 12); record = get16(f + 14); count = get16(f + 120);
    type = get16(f + 20); flags = get16(f + 22);
    if (header < 128 || header > 256 || (header & 7) || record < 80 || record > 120 || (record & 7) || count > KNTWR_TIMER_RECORD_MAX_COUNT)
        return FALSE;
    expected = (uint64_t)header + (uint64_t)record * count;
    if (expected != length || get32(f + 16) != length || expected > KNTWR_TIMER_FRAME_MAX_BYTES) return FALSE;
    if (memcmp(f + 32, c->session_id, 16) != 0 || get64(f + 96) != c->qpc_frequency ||
        get64(f + 48) == 0 || get32(f + 56) != 1) return FALSE;
    if (type == KNTWR_TIMER_FRAME_STATUS) {
        if (get32(f + 60) != 0 || get64(f + 64) != 0 || get64(f + 72) != 0) return FALSE;
    } else if (type == KNTWR_TIMER_FRAME_DATA) {
        BOOL unjoined = (flags & KNTWR_TIMER_FRAME_UNJOINED) != 0;
        if (!get32(f + 60) || !get64(f + 64) || (!get64(f + 72) && !unjoined) || (get64(f + 72) && unjoined))
            return FALSE;
        if (get32(f + 60) != lane_thread || get64(f + 64) != lane_instance || get64(f + 88) < get64(f + 80))
            return FALSE;
    }
    if (type == KNTWR_TIMER_FRAME_STATUS || type == KNTWR_TIMER_FRAME_DATA) {
        uint16_t prior = 0;
        BOOL have_prior = FALSE;
        for (i = 0; i < count; ++i) {
            const uint8_t *row = f + header + (size_t)i * record;
            uint16_t site = get16(row);
            uint8_t metric = row[2];
            if (metric == KNTWR_TIMER_METRIC_CALL_NODE) {
                if (site < 512) return FALSE;
                continue; /* Preserve malformed optional trees for the reader's independent diagnostic. */
            }
            if ((have_prior && site <= prior) ||
                (site <= 109 && metric != KNTWR_TIMER_METRIC_INCLUSIVE_WALL) ||
                (site >= 256 && site <= 258 && metric != KNTWR_TIMER_METRIC_PHASE) ||
                (site == 259 && metric != KNTWR_TIMER_METRIC_TICK_BODY)) return FALSE;
            prior = site;
            have_prior = TRUE;
        }
    }
    return TRUE;
}

static BOOL append_control(KntwrTimerCollector *c, uint16_t type, uint16_t flags, uint64_t loss)
{
    uint8_t frame[KNTWR_TIMER_FRAME_HEADER_BYTES];
    uint64_t sequence;
    if (c->control_sequence == UINT64_MAX) return FALSE;
    sequence = c->control_sequence + 1;
    memset(frame, 0, sizeof frame);
    memcpy(frame, "KNTWTM9", 7);
    put16(frame + 8, 9); put16(frame + 10, 0);
    put16(frame + 12, KNTWR_TIMER_FRAME_HEADER_BYTES); put16(frame + 14, KNTWR_TIMER_RECORD_BYTES);
    put32(frame + 16, KNTWR_TIMER_FRAME_HEADER_BYTES); put16(frame + 20, type); put16(frame + 22, flags);
    put64(frame + 24, sequence); memcpy(frame + 32, c->session_id, 16);
    put64(frame + 48, c->producer_epoch ? c->producer_epoch : 1); put32(frame + 56, 1);
    put64(frame + 96, c->qpc_frequency); put64(frame + 104, loss);
    put16(frame + 120, 0); put16(frame + 122, 1);
    if (queue_frame(c, frame, sizeof frame) != 1) return FALSE;
    c->control_sequence = sequence;
    return TRUE;
}

static void record_loss(KntwrTimerCollector *c, uint64_t count)
{
    if (UINT64_MAX - c->observed_loss < count) c->observed_loss = UINT64_MAX;
    else c->observed_loss += count;
    if (UINT64_MAX - c->pending_queue_loss < count) c->pending_queue_loss = UINT64_MAX;
    else c->pending_queue_loss += count;
    c->pending_loss_frame = TRUE;
    c->complete = FALSE;
    c->incomplete = TRUE;
}

static void record_unknown_loss(KntwrTimerCollector *c)
{
    c->unknown_loss = TRUE;
    c->pending_unknown_loss_frame = TRUE;
    c->complete = FALSE;
    c->incomplete = TRUE;
}

static BOOL flush_pending_loss(KntwrTimerCollector *c)
{
    if (!c->saw_status) return TRUE;
    if (c->pending_loss_frame) {
        if (!append_control(c, KNTWR_TIMER_FRAME_LOSS, KNTWR_TIMER_FRAME_INCOMPLETE, c->observed_loss))
            return !c->writer_failed;
        c->pending_loss_frame = FALSE;
        c->pending_queue_loss = 0;
    }
    if (c->pending_unknown_loss_frame) {
        if (!append_control(c, KNTWR_TIMER_FRAME_LOSS, KNTWR_TIMER_FRAME_INCOMPLETE, c->observed_loss))
            return !c->writer_failed;
        c->pending_unknown_loss_frame = FALSE;
    }
    return TRUE;
}

static BOOL append_loss(KntwrTimerCollector *c, uint64_t count)
{
    if (count) record_loss(c, count);
    else record_unknown_loss(c);
    return flush_pending_loss(c);
}

static BOOL open_output(KntwrTimerCollector *c)
{
    if (c->file != INVALID_HANDLE_VALUE) return TRUE;
    c->file = CreateFileW(c->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_NEW,
                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (c->file == INVALID_HANDLE_VALUE) {
        set_reason(c, "unable to create timers.ntt9");
        c->failed = TRUE;
        return FALSE;
    }
    if (!start_writer(c)) {
        set_reason(c, "unable to start bounded asynchronous timer writer");
        c->failed = TRUE;
        return FALSE;
    }
    return TRUE;
}

static BOOL read_lane_header(KntwrTimerCollector *c, unsigned lane, uint8_t *out)
{
    uint32_t before = 0, after = 0;
    uint32_t address;
    unsigned retry;
    if (!kntwr_timer_checked_remote_address(c->remote_base,
            KNTWR_TIMER_DIRECTORY_BYTES + (uint64_t)lane * KNTWR_TIMER_LANE_STRIDE, 64u, &address)) return FALSE;
    for (retry = 0; retry < 3; ++retry) {
        if (!remote_read(c->process, address, &before, sizeof before) || (before & 1)) continue;
        if (!remote_read(c->process, address, out, 64)) continue;
        if (c->test_lane_payload_read && c->test_lane_continue &&
            !InterlockedCompareExchange(&c->test_lane_hook_once, 1, 0)) {
            SetEvent(c->test_lane_payload_read);
            WaitForSingleObject(c->test_lane_continue, INFINITE);
        }
        if (!remote_read(c->process, address, &after, sizeof after)) continue;
        if (before == after && get32(out) == before && !(after & 1)) return TRUE;
    }
    return FALSE;
}

enum {
    KNTWR_COPY_SEQUENCE_INVALID = 0,
    KNTWR_COPY_SEQUENCE_CONSUMED = 1,
    KNTWR_COPY_SEQUENCE_RETRY = 2
};

static int copy_sequence(KntwrTimerCollector *c, unsigned lane, uint64_t sequence,
                         uint32_t lane_thread, uint64_t lane_instance)
{
    uint8_t h1[16], h2[16], frame[KNTWR_TIMER_FRAME_MAX_BYTES];
    unsigned slot = (unsigned)((sequence - 1) % KNTWR_TIMER_SLOTS_PER_LANE), retry;
    uint32_t address;
    if (!kntwr_timer_checked_remote_address(c->remote_base,
            KNTWR_TIMER_DIRECTORY_BYTES + (uint64_t)lane * KNTWR_TIMER_LANE_STRIDE + 64u +
            (uint64_t)slot * KNTWR_TIMER_SLOT_STRIDE,
            16u + KNTWR_TIMER_FRAME_MAX_BYTES, &address)) return FALSE;
    for (retry = 0; retry < 3; ++retry) {
        uint32_t length;
        if (!remote_read(c->process, address, h1, sizeof h1) || (get32(h1) & 1)) continue;
        length = get32(h1 + 4);
        if (length < KNTWR_TIMER_FRAME_HEADER_BYTES || length > KNTWR_TIMER_FRAME_MAX_BYTES || get64(h1 + 8) != sequence)
            return FALSE;
        if (!remote_read(c->process, address + 16, frame, length)) continue;
        if (c->test_slot_payload_read && c->test_slot_continue &&
            !InterlockedCompareExchange(&c->test_slot_hook_once, 1, 0)) {
            SetEvent(c->test_slot_payload_read);
            WaitForSingleObject(c->test_slot_continue, INFINITE);
        }
        if (!remote_read(c->process, address, h2, sizeof h2)) continue;
        if (memcmp(h1, h2, sizeof h1) != 0 || (get32(h2) & 1)) continue;
        if (!validate_frame(c, frame, length, sequence, lane_thread, lane_instance)) return KNTWR_COPY_SEQUENCE_INVALID;
        {
            const uint16_t frame_type = get16(frame + 20);
            const uint64_t frame_epoch = get64(frame + 48);
            if (!c->saw_status && frame_type != KNTWR_TIMER_FRAME_STATUS)
                return KNTWR_COPY_SEQUENCE_INVALID;
            if (frame_type == KNTWR_TIMER_FRAME_STATUS && c->saw_status &&
                (c->producer_epoch == UINT64_MAX || frame_epoch != c->producer_epoch + 1))
                return KNTWR_COPY_SEQUENCE_INVALID;
            if (frame_type == KNTWR_TIMER_FRAME_DATA && frame_epoch < c->first_declared_epoch) {
                // The declaration ring advanced before attachment. This DATA
                // belongs to an epoch whose STATUS was never accepted, so omit
                // it as one known observation rather than serializing an
                // undeclared frame.
                record_loss(c, 1);
                return KNTWR_COPY_SEQUENCE_CONSUMED;
            }
            if (frame_type == KNTWR_TIMER_FRAME_DATA && frame_epoch > c->producer_epoch) {
                c->pending_data_epoch = frame_epoch;
                return KNTWR_COPY_SEQUENCE_RETRY;
            }
        }
        {
            const uint16_t frame_type = get16(frame + 20);
            uint64_t status_control_sequence = 0;
            int queued;
            if (frame_type == KNTWR_TIMER_FRAME_STATUS) {
                if (c->control_sequence == UINT64_MAX) return FALSE;
                status_control_sequence = c->control_sequence + 1;
                put64(frame + 24, status_control_sequence);
            } else if (!flush_pending_loss(c)) {
                return FALSE;
            }
            queued = queue_frame(c, frame, length);
            if (queued < 0) return FALSE;
            if (!queued) {
                if (frame_type == KNTWR_TIMER_FRAME_DATA) {
                    ++c->queue_dropped_frames;
                    record_loss(c, 1);
                    // DATA has an explicit omitted-observation accounting path,
                    // so consume its producer slot after recording the loss.
                    return KNTWR_COPY_SEQUENCE_CONSUMED;
                }
                record_unknown_loss(c);
                set_reason(c, "bounded timer writer queue delayed a producer declaration");
                // A declaration cannot be consumed until it is accepted by the
                // persisted stream. Retrying lane 0 keeps later DATA behind the
                // exact STATUS epoch it requires.
                return KNTWR_COPY_SEQUENCE_RETRY;
            }
            if (frame_type == KNTWR_TIMER_FRAME_STATUS) {
                c->control_sequence = status_control_sequence;
                c->producer_epoch = get64(frame + 48);
                if (!c->saw_status) c->first_declared_epoch = c->producer_epoch;
                if (c->pending_data_epoch && c->pending_data_epoch <= c->producer_epoch)
                    c->pending_data_epoch = 0;
                c->saw_status = TRUE;
                if (!flush_pending_loss(c)) return FALSE;
            }
            if (frame_type == KNTWR_TIMER_FRAME_DATA) c->saw_data = TRUE;
        }
        return KNTWR_COPY_SEQUENCE_CONSUMED;
    }
    return KNTWR_COPY_SEQUENCE_INVALID;
}

static BOOL mark_unknown_loss(KntwrTimerCollector *c, const char *reason)
{
    c->complete = FALSE;
    c->incomplete = TRUE;
    set_reason(c, reason);
    if (!c->available || c->file == INVALID_HANDLE_VALUE || !c->saw_status || c->unknown_loss) return TRUE;
    record_unknown_loss(c);
    return flush_pending_loss(c);
}

BOOL kntwr_timer_collector_poll(KntwrTimerCollector *c)
{
    uint8_t d1[KNTWR_TIMER_DIRECTORY_BYTES], d2[KNTWR_TIMER_DIRECTORY_BYTES], lane_header[64];
    uint32_t unregistered, write_budget = 32;
    unsigned lane;
    if (!c->requested || c->failed || !c->remote_base) return !c->failed;
    if (!remote_read(c->process, c->remote_base, d1, sizeof d1))
        return mark_unknown_loss(c, "runtime timer directory became unreadable");
    if (!(get32(d1 + 68) & KNTWR_TIMER_DIRECTORY_READY)) return TRUE;
    if (!remote_read(c->process, c->remote_base, d2, sizeof d2) || memcmp(d1, d2, sizeof d1) != 0 ||
        !(get32(d2 + 68) & KNTWR_TIMER_DIRECTORY_READY) || !validate_directory(d2))
        return mark_unknown_loss(c, "runtime timer directory is incoherent or unsupported");
    if (!c->available) {
        memcpy(c->session_id, d2 + 40, 16);
        c->qpc_frequency = get64(d2 + 56);
        c->available = TRUE;
        c->complete = FALSE;
        set_reason(c, "available");
        if (!open_output(c)) return FALSE;
    } else if (memcmp(c->session_id, d2 + 40, 16) != 0 || c->qpc_frequency != get64(d2 + 56)) {
        return mark_unknown_loss(c, "runtime timer stream identity changed");
    }
    if (get32(d2 + 68) & KNTWR_TIMER_DIRECTORY_INCOMPLETE) {
        c->complete = FALSE;
        c->incomplete = TRUE;
    }
    unregistered = get32(d2 + 64);
    for (lane = 0; lane < KNTWR_TIMER_LANES; ++lane) {
        uint64_t published, first, sequence, dropped;
        if (!read_lane_header(c, lane, lane_header))
            return mark_unknown_loss(c, "runtime timer lane became incoherent or unreadable");
        if (get32(lane_header + 4) != 2 && get32(lane_header + 4) != 3) continue;
        published = get64(lane_header + 24);
        if (published > c->lane_sequence[lane]) {
            first = c->lane_sequence[lane] + 1;
            if (published - first + 1 > KNTWR_TIMER_SLOTS_PER_LANE) {
                uint64_t lost = published - first + 1 - KNTWR_TIMER_SLOTS_PER_LANE;
                if (!c->saw_status && lane != 0) continue;
                if (!append_loss(c, lost)) { c->failed = TRUE; set_reason(c, "writing timer LOSS frame failed"); return FALSE; }
                first = published - KNTWR_TIMER_SLOTS_PER_LANE + 1;
                // The overwritten producer sequences were accounted exactly
                // once above. Commit that gap before a later sequence can
                // return RETRY waiting for its STATUS declaration.
                c->lane_sequence[lane] = first - 1;
            }
            for (sequence = first; sequence <= published && write_budget; ++sequence, --write_budget) {
                const int copy_result = copy_sequence(c, lane, sequence,
                                                      get32(lane_header + 8), get64(lane_header + 16));
                if (copy_result == KNTWR_COPY_SEQUENCE_RETRY) return TRUE;
                if (copy_result == KNTWR_COPY_SEQUENCE_INVALID) {
                    if (!c->saw_status) return mark_unknown_loss(c, "producer declaration is unreadable or contradictory");
                    if (lane == 0) {
                        set_reason(c, "producer declaration is unreadable, contradictory, or non-contiguous");
                        if (!append_loss(c, 0)) { c->failed = TRUE; return FALSE; }
                    } else if (!append_loss(c, 1)) {
                        c->failed = TRUE; set_reason(c, "writing timer stream failed"); return FALSE;
                    }
                }
                c->lane_sequence[lane] = sequence;
            }
            if (!write_budget) return TRUE;
        }
        dropped = get64(lane_header + 32);
        if (dropped < c->lane_dropped[lane]) return mark_unknown_loss(c, "producer loss counter regressed");
        if (dropped > c->lane_dropped[lane] && c->saw_status) {
            if (!append_loss(c, dropped - c->lane_dropped[lane])) { c->failed = TRUE; return FALSE; }
            c->lane_dropped[lane] = dropped;
        }
        if (lane == 0 && c->saw_status && unregistered > c->producer_unregistered_attempts) {
            if (!append_loss(c, (uint64_t)(unregistered - c->producer_unregistered_attempts))) {
                c->failed = TRUE; return FALSE;
            }
            c->producer_unregistered_attempts = unregistered;
        } else if (unregistered < c->producer_unregistered_attempts) {
            return mark_unknown_loss(c, "producer unregistered-attempt counter regressed");
        }
        if (lane == 0 && c->test_after_declaration_scan && c->test_continue_after_declaration_scan &&
            !InterlockedCompareExchange(&c->test_declaration_scan_hook_once, 1, 0)) {
            SetEvent(c->test_after_declaration_scan);
            WaitForSingleObject(c->test_continue_after_declaration_scan, INFINITE);
        }
    }
    if ((get32(d2 + 68) & KNTWR_TIMER_DIRECTORY_LOSS_UNKNOWN) && !c->unknown_loss)
        return mark_unknown_loss(c, "producer loss counter saturated or could not be advanced");
    return TRUE;
}

BOOL kntwr_timer_collector_finish(KntwrTimerCollector *c, BOOL producer_complete)
{
    BOOL ok = TRUE;
    unsigned drain;
    if (!c->requested) return TRUE;
    if (c->available && c->file != INVALID_HANDLE_VALUE) {
        for (drain = 0; drain < 8 && ok; ++drain) ok = kntwr_timer_collector_poll(c);
        if (!producer_complete) ok = ok && mark_unknown_loss(c, "producer completion was not authenticated");
        ok = ok && wait_writer(c);
        // A declaration may have been retained for retry while the bounded
        // writer drained. Poll again before END so queued STATUS always gets a
        // chance to precede dependent DATA.
        for (drain = 0; drain < 8 && ok; ++drain) ok = kntwr_timer_collector_poll(c);
        ok = ok && wait_writer(c);
        if (c->pending_data_epoch) {
            ok = ok && mark_unknown_loss(c, "DATA remained pending without an accepted producer declaration");
            c->pending_data_epoch = 0;
        }
        if (c->saw_status) {
            ok = ok && flush_pending_loss(c);
            ok = ok && wait_writer(c);
            c->complete = ok && producer_complete && !c->incomplete && !c->failed;
            ok = ok && append_control(c, KNTWR_TIMER_FRAME_END,
                                      c->complete ? 0 : KNTWR_TIMER_FRAME_INCOMPLETE, c->observed_loss);
            ok = ok && wait_writer(c);
        } else {
            c->complete = FALSE;
            c->incomplete = TRUE;
            if (strcmp(c->reason, "available") == 0)
                set_reason(c, "producer declaration was never collected");
        }
        request_writer_stop(c);
        if (c->writer_thread) ok = ok && WaitForSingleObject(c->writer_thread, 30000) == WAIT_OBJECT_0;
        if (ok) ok = FlushFileBuffers(c->file);
        if (!ok) { c->failed = TRUE; c->complete = FALSE; set_reason(c, "finalizing timers.ntt9 failed"); }
    } else if (!c->available) {
        set_reason(c, "runtime timer stream never became available");
        c->complete = FALSE;
    }
    return ok;
}

void kntwr_timer_collector_receipt_view(const KntwrTimerCollector *c, KntwrTimerReceiptView *view)
{
    if (!view) return;
    view->declared = c && c->available && c->saw_status;
    view->available = view->declared;
    view->complete = view->declared && c->complete;
    if (view->complete) view->reason = NULL;
    else if (c && c->reason[0] && strcmp(c->reason, "available") != 0) view->reason = c->reason;
    else if (c && !c->requested) view->reason = "not requested";
    else if (c && c->available && !c->saw_status) view->reason = "producer declaration was never collected";
    else view->reason = "runtime timer stream was unavailable";
}

static BOOL receipt_json_string(const char *text, char *out, size_t capacity)
{
    size_t used = 0;
    const unsigned char *p;
    if (!out || capacity == 0) return FALSE;
    if (!text) {
        if (capacity < 5) return FALSE;
        memcpy(out, "null", 5);
        return TRUE;
    }
    out[used++] = '"';
    for (p = (const unsigned char *)text; *p; ++p) {
        const char *escape = NULL;
        char unicode[7];
        size_t bytes = 1;
        if (*p == '"') escape = "\\\"";
        else if (*p == '\\') escape = "\\\\";
        else if (*p == '\n') escape = "\\n";
        else if (*p == '\r') escape = "\\r";
        else if (*p == '\t') escape = "\\t";
        else if (*p < 0x20) {
            sprintf_s(unicode, sizeof unicode, "\\u%04x", (unsigned)*p);
            escape = unicode;
        }
        if (escape) bytes = strlen(escape);
        if (used + bytes + 2 > capacity) return FALSE;
        if (escape) { memcpy(out + used, escape, bytes); used += bytes; }
        else out[used++] = (char)*p;
    }
    out[used++] = '"';
    out[used] = 0;
    return TRUE;
}

BOOL kntwr_timer_collector_receipt_json(const KntwrTimerCollector *c,
                                        const char *image_sha256,
                                        const char *runtime_sha256,
                                        char *json,
                                        size_t capacity)
{
    KntwrTimerReceiptView view;
    char reason[768], session[33];
    int written;
    unsigned i;
    if (!json || capacity == 0) return FALSE;
    kntwr_timer_collector_receipt_view(c, &view);
    if (!receipt_json_string(view.reason, reason, sizeof reason)) return FALSE;
    if (!view.declared) {
        written = _snprintf_s(json, capacity, _TRUNCATE,
            "{\"schema\": \"kntwr.timer-stream/9.0\", \"available\": false, "
            "\"file\": null, \"session_id\": null, \"image_sha256\": null, \"runtime_sha256\": null, "
            "\"catalog_id\": \"kntwr-sites-0-109-phases-v1\", \"producer_epoch\": null, "
            "\"clock_id\": null, \"qpc_frequency\": null, \"complete\": false, \"reason\": %s}", reason);
        return written >= 0;
    }
    for (i = 0; i < 16; ++i) sprintf_s(session + i * 2, sizeof session - i * 2, "%02x", c->session_id[i]);
    session[32] = 0;
    written = _snprintf_s(json, capacity, _TRUNCATE,
        "{\"schema\": \"kntwr.timer-stream/9.0\", \"available\": true, "
        "\"file\": \"timers.ntt9\", \"session_id\": \"%s\", \"image_sha256\": \"%s\", "
        "\"runtime_sha256\": \"%s\", \"catalog_id\": \"kntwr-sites-0-109-phases-v1\", "
        "\"producer_epoch\": %I64u, \"clock_id\": 1, \"qpc_frequency\": %I64u, "
        "\"complete\": %s, \"reason\": %s}",
        session, image_sha256 ? image_sha256 : "", runtime_sha256 ? runtime_sha256 : "",
        (unsigned long long)c->producer_epoch, (unsigned long long)c->qpc_frequency,
        view.complete ? "true" : "false", reason);
    return written >= 0;
}

void kntwr_timer_collector_close(KntwrTimerCollector *c)
{
    if (c->writer_thread) {
        request_writer_stop(c);
        WaitForSingleObject(c->writer_thread, INFINITE);
        CloseHandle(c->writer_thread);
    }
    if (c->writer_event) CloseHandle(c->writer_event);
    if (c->writer_drained) CloseHandle(c->writer_drained);
    if (c->queue_initialized) DeleteCriticalSection(&c->queue_lock);
    if (c->queue_storage) HeapFree(GetProcessHeap(), 0, c->queue_storage);
    c->writer_thread = c->writer_event = c->writer_drained = NULL;
    c->queue_storage = NULL;
    c->queue_initialized = FALSE;
    if (c->file != INVALID_HANDLE_VALUE) CloseHandle(c->file);
    c->file = INVALID_HANDLE_VALUE;
}
