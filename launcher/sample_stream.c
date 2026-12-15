#include "sample_stream.h"
#include <stdio.h>
#include <string.h>

static uint64_t pair(const uint32_t *p) { return p[0] | ((uint64_t)p[1] << 32); }
static void reason(KntwrSampleCollector *c, const char *text) {
    strncpy_s(c->reason, sizeof c->reason, text, _TRUNCATE);
}
static BOOL fail(KntwrSampleCollector *c, const char *text) {
    c->failed = c->incomplete = TRUE; c->complete = FALSE; reason(c, text); return FALSE;
}
static void unknown(KntwrSampleCollector *c, const char *text) {
    c->unknown_loss = c->incomplete = TRUE; c->complete = FALSE; reason(c, text);
}
static BOOL remote(KntwrSampleCollector *c, uint64_t offset, void *out, uint32_t bytes) {
    uint64_t address = (uint64_t)c->remote_base + offset;
    SIZE_T got = 0;
    if (offset > UINT32_MAX || address > UINT32_MAX || bytes > UINT32_MAX - address + 1u) return FALSE;
    return ReadProcessMemory(c->process, (LPCVOID)(uintptr_t)address, out, bytes, &got) && got == bytes;
}
static BOOL write_all(KntwrSampleCollector *c, const void *raw, DWORD bytes) {
    LARGE_INTEGER zero, start;
    const uint8_t *p = (const uint8_t *)raw;
    zero.QuadPart = 0;
    if (!SetFilePointerEx(c->file, zero, &start, FILE_CURRENT)) return FALSE;
    while (bytes) {
        DWORD wrote = 0, n = bytes;
        if (c->test_write_chunk && n > c->test_write_chunk) n = c->test_write_chunk;
        if (c->test_fail_after_bytes) {
            uint64_t left = c->writer_bytes < c->test_fail_after_bytes ? c->test_fail_after_bytes - c->writer_bytes : 0;
            if (n > left) n = (DWORD)left;
        }
        if (!n || !WriteFile(c->file, p, n, &wrote, NULL) || !wrote) {
            SetFilePointerEx(c->file, start, NULL, FILE_BEGIN);
            SetEndOfFile(c->file);
            return FALSE;
        }
        c->writer_bytes += wrote; p += wrote; bytes -= wrote;
    }
    return TRUE;
}
static DWORD WINAPI writer_main(void *raw) {
    KntwrSampleCollector *c = (KntwrSampleCollector *)raw;
    uint8_t chunk[KNTWR_SAMPLE_CHUNK_BYTES];
    for (;;) {
        WaitForSingleObject(c->writer_event, INFINITE);
        EnterCriticalSection(&c->queue_lock);
        if (!c->queue_count) {
            if (c->writer_stop || c->writer_failed) { LeaveCriticalSection(&c->queue_lock); break; }
            ResetEvent(c->writer_event);
            LeaveCriticalSection(&c->queue_lock);
            continue;
        }
        {
            const uint8_t *slot = c->queue_storage + (size_t)c->queue_head * (KNTWR_SAMPLE_CHUNK_BYTES + 4u);
            uint32_t n;
            memcpy(&n, slot, 4);
            memcpy(chunk, slot + 4, n);
            LeaveCriticalSection(&c->queue_lock);
            if (c->test_writer_gate) WaitForSingleObject(c->test_writer_gate, INFINITE);
            if (!write_all(c, chunk, n)) InterlockedExchange(&c->writer_failed, 1);
        }
        EnterCriticalSection(&c->queue_lock);
        c->queue_head = (c->queue_head + 1u) % KNTWR_SAMPLE_QUEUE_SLOTS;
        --c->queue_count;
        if (c->writer_failed) { c->queue_count = 0; c->queue_head = c->queue_tail; }
        if (!c->queue_count) SetEvent(c->writer_drained);
        LeaveCriticalSection(&c->queue_lock);
    }
    SetEvent(c->writer_drained);
    return 0;
}
/* Zero means backpressure: keep the producer sequence pending, never discard an unaccounted record. */
static int chunk(KntwrSampleCollector *c, const char tag[4], uint32_t segment, uint32_t aux,
                 const void *payload, uint32_t bytes) {
    uint8_t *slot;
    uint32_t words[4];
    if (c->writer_failed || bytes > KNTWR_SAMPLE_CHUNK_BYTES - 16u) return -1;
    EnterCriticalSection(&c->queue_lock);
    if (c->writer_stop || c->writer_failed) { LeaveCriticalSection(&c->queue_lock); return -1; }
    if (c->queue_count == KNTWR_SAMPLE_QUEUE_SLOTS) { LeaveCriticalSection(&c->queue_lock); return 0; }
    slot = c->queue_storage + (size_t)c->queue_tail * (KNTWR_SAMPLE_CHUNK_BYTES + 4u);
    words[0] = bytes + 16u;
    memcpy(slot, words, 4);
    memcpy(slot + 4, tag, 4);
    words[0] = segment; words[1] = bytes; words[2] = aux;
    memcpy(slot + 8, words, 12);
    if (bytes) memcpy(slot + 20, payload, bytes);
    c->queue_tail = (c->queue_tail + 1u) % KNTWR_SAMPLE_QUEUE_SLOTS;
    ++c->queue_count;
    ResetEvent(c->writer_drained); SetEvent(c->writer_event);
    LeaveCriticalSection(&c->queue_lock);
    return 1;
}
static BOOL drain_writer(KntwrSampleCollector *c) {
    if (WaitForSingleObject(c->writer_drained, 30000) != WAIT_OBJECT_0)
        return fail(c, "bounded sample writer did not drain");
    return !c->writer_failed || fail(c, "sample writer failed; partial chunk rolled back");
}
static BOOL open_output(KntwrSampleCollector *c) {
    uint32_t h[16] = {0};
    c->file = CreateFileW(c->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                          CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (c->file == INVALID_HANDLE_VALUE) return fail(c, "cannot create samples.nts1 without overwriting an existing file");
    memcpy(h, "NTS1STRM", 8);
    h[2] = 1; h[3] = 64; h[4] = 192; h[5] = 256; h[6] = 12; h[7] = 16; h[8] = GetCurrentProcessId();
    if (!write_all(c, h, sizeof h)) return fail(c, "writing sample file header failed");
    c->queue_storage = (uint8_t *)HeapAlloc(GetProcessHeap(), 0,
        (size_t)KNTWR_SAMPLE_QUEUE_SLOTS * (KNTWR_SAMPLE_CHUNK_BYTES + 4u));
    if (!c->queue_storage) return fail(c, "allocating bounded sample writer queue failed");
    InitializeCriticalSection(&c->queue_lock); c->queue_initialized = TRUE;
    c->writer_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    c->writer_drained = CreateEventW(NULL, TRUE, TRUE, NULL);
    if (!c->writer_event || !c->writer_drained) return fail(c, "creating sample writer events failed");
    c->writer_thread = CreateThread(NULL, 0, writer_main, c, 0, NULL);
    return c->writer_thread != NULL || fail(c, "starting sample writer failed");
}
static BOOL valid_header(KntwrSampleCollector *c, const uint32_t h[64]) {
    unsigned i;
    if (h[0] != 0x3153544Eu || h[1] != 1 || h[2] != 256 || h[3] != 192 || h[4] != 8192 ||
        !pair(h + 6) || h[14] != 4096 || h[15] > 4096 || h[17] != 256 || h[18] != 49408 ||
        h[19] != KNTWR_NTS1_TRAILER_BYTES || h[20] != 1024 || h[21] != 14 || h[22] != 8 ||
        (h[30] & ~7u) || h[31] != c->remote_base || !pair(h + 33) || !h[35] ||
        (c->expected_image_base && h[8] != c->expected_image_base) ||
        (c->expected_runtime_base && h[10] != c->expected_runtime_base)) return FALSE;
    for (i = 47; i < 64; ++i) if (h[i]) return FALSE;
    return TRUE;
}
static BOOL read_header(KntwrSampleCollector *c, uint32_t h[64]) {
    uint32_t again[64];
    unsigned retry;
    for (retry = 0; retry < 3; ++retry)
        if (remote(c, 0, h, 256) && remote(c, 0, again, 256) && !memcmp(h, again, 256) && valid_header(c, h)) return TRUE;
    return FALSE;
}
static BOOL same_identity(const uint32_t a[64], const uint32_t b[64]) {
    return a[31] == b[31] && pair(a + 33) == pair(b + 33) && pair(a + 6) == pair(b + 6) &&
           a[8] == b[8] && a[10] == b[10] && a[35] == b[35];
}
static BOOL valid_record(const uint32_t r[48], uint32_t seq) {
    uint32_t f = r[11], count = (f >> 16) & 255u, depth = f >> 24;
    uint32_t sites = (f & 0x4000u) ? (depth < 8u ? depth : 8u) : 0u;
    unsigned i, prior = 0;
    if (r[0] != seq || r[47] != seq || seq == UINT32_MAX || count > 14u || r[23] > 1024u || ((f >> 5) & 7u) > 6u)
        return FALSE;
    for (i = 0; i < 14; ++i) {
        unsigned index = (r[38 + i / 2] >> (16 * (i % 2))) & 65535u;
        if (i < count) { if (index >= r[23] || (i && index <= prior)) return FALSE; prior = index; }
        else if (r[24 + i] || index) return FALSE;
    }
    for (i = sites; i < 8; ++i) if (r[12 + i] || ((r[20 + i / 4] >> (8 * (i % 4))) & 255u)) return FALSE;
    if (!(f & 1u) && (r[8] || r[9] || r[10] || count || r[23])) return FALSE;
    return TRUE;
}
static int loss(KntwrSampleCollector *c, uint32_t count, unsigned why) {
    uint32_t p[2];
    int queued;
    if (!count) return 1;
    if (count > UINT32_MAX - c->next || count > UINT32_MAX - c->lost[why - 1] ||
        count > UINT32_MAX - c->total_lost[why - 1]) return -1;
    p[0] = c->next; p[1] = count;
    queued = chunk(c, "LOSS", c->segments - 1u, why, p, sizeof p);
    if (queued == 1) {
        c->next += count; c->lost[why - 1] += count; c->total_lost[why - 1] += count;
        c->incomplete = TRUE;
        if (!c->unknown_loss) reason(c, "sample transport records were lost");
    }
    return queued;
}
static int end_segment(KntwrSampleCollector *c, unsigned why) {
    uint32_t p[80] = {0};
    int queued;
    p[0] = why; p[1] = p[2] = c->next; p[3] = c->records;
    memcpy(p + 4, c->lost, sizeof c->lost); p[8] = p[9] = c->dict_count;
    memcpy(p + 16, c->header, 256);
    queued = chunk(c, "SEGE", c->segments - 1u, why, p, sizeof p);
    if (queued == 1) c->segment_open = FALSE;
    return queued;
}
void kntwr_sample_collector_init(KntwrSampleCollector *c, HANDLE process, uint32_t remote_base,
                                const wchar_t *path, BOOL requested) {
    memset(c, 0, sizeof *c);
    c->process = process; c->remote_base = remote_base; c->path = path; c->requested = requested;
    c->file = INVALID_HANDLE_VALUE;
    reason(c, !requested ? "not requested" : !remote_base ? "runtime export kntwr_samples_v1 is absent" : "sample session binding pending");
}
BOOL kntwr_sample_collector_bind(KntwrSampleCollector *c, const uint8_t session[16], uint64_t frequency) {
    uint8_t nonzero = 0;
    unsigned i;
    for (i = 0; i < 16; ++i) nonzero |= session[i];
    if (!nonzero || !frequency) return fail(c, "sample session binding has zero identity or frequency");
    if (c->bound) return (!memcmp(c->session_id, session, 16) && c->qpc_frequency == frequency) ||
        fail(c, "sample session binding changed");
    memcpy(c->session_id, session, 16); c->qpc_frequency = frequency; c->bound = TRUE;
    reason(c, "sample ring not published yet");
    return TRUE;
}
BOOL kntwr_sample_collector_poll(KntwrSampleCollector *c) {
    uint32_t h[64], records[256][48], dict[4096][3];
    unsigned budget = 1024;
    if (!c->requested || c->finished) return !c->failed;
    if (c->writer_failed) return fail(c, "sample writer failed; partial chunk rolled back");
    if (c->failed) return FALSE;
    if (!c->bound || !c->remote_base) return TRUE;
    ++c->polls;
    if (!read_header(c, h)) {
        ++c->poll_failures;
        if (c->available) unknown(c, "sample ring became unreadable or incoherent");
        else { ++c->attach_attempts; ++c->attach_failures; }
        return TRUE;
    }
    if (pair(h + 6) != c->qpc_frequency) return fail(c, "sample and session QPC frequency differ");
    if (c->segment_open && !same_identity(c->header, h)) {
        int q;
        unknown(c, "sample ring identity changed; detached prior segment");
        q = loss(c, c->header[5] - c->next, 4);
        if (!q) return TRUE;
        if (q < 0) return fail(c, "sample detached loss accounting failed");
        q = end_segment(c, 2);
        if (!q) return TRUE;
        if (q < 0) return fail(c, "sample detached segment could not be queued");
    }
    if (!c->segment_open) {
        unsigned i;
        ++c->attach_attempts;
        if (c->segments == KNTWR_SAMPLE_MAX_SEGMENTS) return fail(c, "sample ring exceeded bounded segment limit");
        for (i = 0; i < c->segments; ++i) if (c->nonces[i] == pair(h + 33)) return fail(c, "sample ring reused a segment nonce");
        if (c->file == INVALID_HANDLE_VALUE && !open_output(c)) return FALSE;
        {
            int q = chunk(c, "SEGH", c->segments, 0, h, sizeof h);
            if (!q) return TRUE;
            if (q < 0) return fail(c, "sample segment header could not be queued");
        }
        if (!c->segments) memcpy(c->first_header, h, sizeof h);
        c->nonces[c->segments++] = pair(h + 33);
        c->segment_open = c->available = TRUE;
        c->next = c->dict_count = c->records = 0; memset(c->lost, 0, sizeof c->lost);
        memcpy(c->header, h, sizeof h);
        if (!c->incomplete) reason(c, "available");
    }
    if (h[5] < c->next || h[15] < c->dict_count) return fail(c, "sample counters regressed without a new ring identity");
    memcpy(c->header, h, sizeof h);
    if (h[15] > c->dict_count) {
        uint32_t after[64];
        uint32_t count = h[15] - c->dict_count;
        if (!remote(c, 256u + (uint64_t)c->dict_count * 12u, dict, count * 12u) || !read_header(c, after)) {
            unknown(c, "sample dictionary unreadable"); return TRUE;
        }
        if (!same_identity(h, after)) return TRUE;
        if (after[15] < h[15]) return fail(c, "sample dictionary publication regressed");
        {
            int q = chunk(c, "DICT", c->segments - 1u, c->dict_count, dict, count * 12u);
            if (!q) return TRUE;
            if (q < 0 || count > UINT32_MAX - c->total_dict) return fail(c, "sample dictionary writer failed");
            c->dict_count += count; c->total_dict += count;
        }
    }
    while (c->next < h[5] && budget) {
        uint32_t count = 0, after[64], bad_reason = 0;
        int q;
        if (h[5] - c->next > 8192u) {
            q = loss(c, h[5] - c->next - 8192u, 1);
            if (!q) return TRUE;
            if (q < 0) return fail(c, "sample overwrite accounting failed");
        }
        while (count < 256u && count < budget && c->next + count < h[5]) {
            uint32_t seq = c->next + count, head = UINT32_MAX;
            uint64_t offset = 49408u + (uint64_t)(seq % 8192u) * 192u;
            unsigned retry;
            BOOL copied = FALSE;
            for (retry = 0; retry < 3; ++retry) {
                if (!remote(c, offset, &head, 4) || head != seq) continue;
                if (!remote(c, offset, records[count], 192)) continue;
                if (c->test_record_read && c->test_record_continue && !InterlockedCompareExchange(&c->test_record_once, 1, 0)) {
                    SetEvent(c->test_record_read); WaitForSingleObject(c->test_record_continue, INFINITE);
                }
                if (remote(c, offset, &head, 4) && head == seq && valid_record(records[count], seq)) { copied = TRUE; break; }
            }
            if (!copied) { bad_reason = head != UINT32_MAX && head > seq ? 2u : 3u; break; }
            ++count;
        }
        if (!read_header(c, after)) { unknown(c, "sample header unreadable after record copy"); return TRUE; }
        if (!same_identity(h, after)) return TRUE;
        if (after[5] < h[5]) return fail(c, "sample publication sequence regressed");
        if (count) {
            if (count > UINT32_MAX - c->total_records) return fail(c, "sample stream record count overflow");
            q = chunk(c, "RECS", c->segments - 1u, c->next, records, count * 192u);
            if (!q) return TRUE;
            if (q < 0) return fail(c, "sample records writer failed");
            c->next += count; c->records += count; c->total_records += count; budget -= count;
        }
        if (bad_reason) {
            q = loss(c, 1, bad_reason);
            if (!q) return TRUE;
            if (q < 0) return fail(c, "sample torn-record accounting failed");
            --budget;
        }
    }
    return TRUE;
}
BOOL kntwr_sample_collector_finish(KntwrSampleCollector *c, BOOL producer_complete) {
    uint32_t h[64], end[16] = {0};
    unsigned i;
    BOOL readable = FALSE;
    if (!c->requested) return TRUE;
    if (c->failed) return FALSE;
    if (c->finished) return !c->failed;
    if (!c->bound || !c->remote_base) return fail(c, "requested sample stream never acquired a session and ring export");
    for (i = 0; i < 16 && !c->failed; ++i) {
        if (!kntwr_sample_collector_poll(c)) break;
        if (c->available && !drain_writer(c)) break;
        if (c->segment_open && read_header(c, h) && same_identity(c->header, h) && h[5] == c->next && h[15] == c->dict_count) break;
    }
    if (c->failed) return FALSE;
    if (!c->available) return fail(c, "requested sample stream never became available");
    if (c->segment_open) {
        readable = read_header(c, h) && same_identity(c->header, h);
        if (readable) {
            if (h[5] < c->next || h[15] < c->dict_count) return fail(c, "final sample counters regressed");
            memcpy(c->header, h, sizeof h);
        } else unknown(c, "final sample ring unreadable; final published extent unknown");
        if (!producer_complete) unknown(c, "producer completion was not authenticated");
        if (c->header[5] > c->next && loss(c, c->header[5] - c->next, 4) != 1)
            return fail(c, "final sample undrained loss could not be queued");
        if (c->header[15] != c->dict_count) unknown(c, "published sample dictionary was not fully drained");
        if (end_segment(c, readable ? 1u : 3u) != 1) return fail(c, "final sample segment could not be queued");
    }
    end[0] = c->segments; end[1] = c->total_records; memcpy(end + 2, c->total_lost, sizeof c->total_lost);
    end[6] = c->total_dict; end[7] = c->polls; end[8] = c->poll_failures;
    end[9] = c->attach_attempts; end[10] = c->attach_failures;
    if (chunk(c, "END ", c->segments, 0, end, sizeof end) != 1)
        return fail(c, "queuing final sample END failed");
    if (!drain_writer(c)) return FALSE;
    if (!FlushFileBuffers(c->file)) return fail(c, "flushing samples.nts1 failed");
    c->finished = TRUE; c->complete = producer_complete && readable && !c->incomplete;
    if (c->complete) reason(c, "complete");
    return TRUE;
}
void kntwr_sample_collector_close(KntwrSampleCollector *c) {
    if (c->writer_thread) {
        EnterCriticalSection(&c->queue_lock);
        InterlockedExchange(&c->writer_stop, 1); SetEvent(c->writer_event);
        LeaveCriticalSection(&c->queue_lock);
        WaitForSingleObject(c->writer_thread, INFINITE); CloseHandle(c->writer_thread);
    }
    if (c->writer_event) CloseHandle(c->writer_event);
    if (c->writer_drained) CloseHandle(c->writer_drained);
    if (c->queue_initialized) DeleteCriticalSection(&c->queue_lock);
    if (c->queue_storage) HeapFree(GetProcessHeap(), 0, c->queue_storage);
    if (c->file && c->file != INVALID_HANDLE_VALUE) CloseHandle(c->file);
    c->writer_thread = c->writer_event = c->writer_drained = NULL;
    c->queue_initialized = FALSE; c->queue_storage = NULL; c->file = INVALID_HANDLE_VALUE;
}
BOOL kntwr_sample_collector_receipt_json(const KntwrSampleCollector *c, char *json, size_t capacity) {
    char session[33];
    const uint32_t *h = c->first_header;
    unsigned i;
    int n;
    /* Reasons are fixed ASCII strings from this module, never paths or remote text. */
    if (!c->available) return _snprintf_s(json, capacity, _TRUNCATE,
        "{\"schema\":\"ntw2.kntwr.nts1.v1\",\"available\":false,\"complete\":false,\"incomplete\":%s,\"loss_count_unknown\":%s,\"reason\":\"%s\"}",
        c->incomplete ? "true" : "false", c->unknown_loss ? "true" : "false", c->reason) >= 0;
    for (i = 0; i < 16; ++i) sprintf_s(session + i * 2, sizeof session - i * 2, "%02x", c->session_id[i]);
    n = _snprintf_s(json, capacity, _TRUNCATE,
        "{\"schema\":\"ntw2.kntwr.nts1.v1\",\"available\":true,\"file\":\"samples.nts1\","
        "\"session_id\":\"%s\",\"qpc_frequency\":%I64u,\"launcher_pid\":%lu,\"self_va\":\"0x%08lX\","
        "\"nonce\":%I64u,\"image_base\":\"0x%08lX\",\"runtime_base\":\"0x%08lX\",\"main_thread_id\":%lu,"
        "\"complete\":%s,\"incomplete\":%s,\"loss_count_unknown\":%s,\"reason\":\"%s\"}",
        session, (unsigned long long)c->qpc_frequency, (unsigned long)GetCurrentProcessId(), (unsigned long)h[31],
        (unsigned long long)pair(h + 33), (unsigned long)h[8], (unsigned long)h[10], (unsigned long)h[35],
        c->complete ? "true" : "false", c->incomplete ? "true" : "false", c->unknown_loss ? "true" : "false", c->reason);
    return n >= 0;
}
BOOL kntwr_sample_collector_binding_json(const KntwrSampleCollector *c, BOOL terminal,
                                        BOOL timers_complete, char *json, size_t capacity) {
    char session[33];
    unsigned i;
    if (!c->available) return _snprintf_s(json, capacity, _TRUNCATE,
        "\"schema\":\"kntwr.session/1.0\",\"binding_state\":\"pending\",\"terminal\":%s,\"receipt_complete\":false",
        terminal ? "true" : "false") >= 0;
    for (i = 0; i < 16; ++i) sprintf_s(session + i * 2, sizeof session - i * 2, "%02x", c->session_id[i]);
    return _snprintf_s(json, capacity, _TRUNCATE,
        "\"schema\":\"kntwr.session/1.0\",\"binding_state\":\"bound\",\"terminal\":%s,\"receipt_complete\":%s,"
        "\"session_id\":\"%s\",\"clock_id\":1,\"qpc_frequency\":%I64u",
        terminal ? "true" : "false", terminal && c->complete && timers_complete ? "true" : "false",
        session, (unsigned long long)c->qpc_frequency) >= 0;
}
