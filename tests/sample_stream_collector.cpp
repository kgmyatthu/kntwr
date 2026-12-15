#include "kntwr_runtime.h"
#include "kntwr_sample_stream.h"
#include "../src/profile/timer_stream.h"
extern "C" {
#include "../launcher/sample_stream.h"
#include "../launcher/timer_stream.h"
}
#include <bcrypt.h>
#include <intrin.h>
#include <cwchar>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {
uint32_t u32(const uint8_t *p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
std::vector<uint8_t> read_file(const wchar_t *path) {
    FILE *f = nullptr;
    assert(_wfopen_s(&f, path, L"rb") == 0 && f);
    std::vector<uint8_t> b;
    uint8_t buffer[4096];
    for (;;) {
        size_t n = std::fread(buffer, 1, sizeof buffer, f);
        b.insert(b.end(), buffer, buffer + n);
        if (n != sizeof buffer) break;
    }
    assert(!std::ferror(f)); std::fclose(f); return b;
}
struct Accounting { uint32_t records = 0, segments = 0, loss[4]{}, dict = 0, contexts = 0, candidates = 0; bool ended = false; };
Accounting check_stream(const wchar_t *path, bool ended) {
    auto b = read_file(path);
    assert(b.size() >= 64 && std::memcmp(b.data(), "NTS1STRM", 8) == 0);
    assert(u32(b.data() + 8) == 1 && u32(b.data() + 32) == GetCurrentProcessId());
    // Frozen NTS1 v1 bytes: tag, segment at +4, payload size at +8, auxiliary at +12.
    const uint8_t first_segment_header[16] = {'S','E','G','H', 0,0,0,0, 0,1,0,0, 0,0,0,0};
    assert(b.size() >= 80 && std::memcmp(b.data() + 64, first_segment_header, sizeof first_segment_header) == 0);
    Accounting a;
    uint32_t next = 0, dict = 0, records = 0, losses[4]{};
    bool open = false;
    size_t pos = 64;
    while (pos < b.size()) {
        assert(!a.ended && b.size() - pos >= 16);
        const uint8_t *ch = b.data() + pos;
        uint32_t segment = u32(ch + 4), size = u32(ch + 8), aux = u32(ch + 12);
        assert(size <= KNTWR_SAMPLE_CHUNK_BYTES && size <= b.size() - pos - 16);
        const uint8_t *p = ch + 16;
        if (!std::memcmp(ch, "SEGH", 4)) {
            assert(!open && size == 256 && aux == 0 && segment == a.segments);
            if (a.segments == 1) {
                const uint8_t second_segment_header[16] = {'S','E','G','H', 1,0,0,0, 0,1,0,0, 0,0,0,0};
                assert(std::memcmp(ch, second_segment_header, sizeof second_segment_header) == 0);
            }
            ++a.segments; next = dict = records = 0; std::memset(losses, 0, sizeof losses); open = true;
        } else if (!std::memcmp(ch, "DICT", 4)) {
            assert(open && segment == a.segments - 1 && aux == dict && size && size % 12 == 0);
            dict += size / 12; a.dict += size / 12;
        } else if (!std::memcmp(ch, "RECS", 4)) {
            assert(open && segment == a.segments - 1 && aux == next && size && size % 192 == 0);
            for (uint32_t offset = 0; offset < size; offset += 192) {
                assert(u32(p + offset) == next && u32(p + offset + 188) == next); ++next;
                const uint32_t flags = u32(p + offset + 44);
                if (flags & KNTWR_NTS1_CONTEXT_OK) { assert(u32(p + offset + 32)); ++a.contexts; }
                a.candidates += (flags >> 16) & 255u;
            }
            records += size / 192; a.records += size / 192;
        } else if (!std::memcmp(ch, "LOSS", 4)) {
            assert(open && segment == a.segments - 1 && size == 8 && aux >= 1 && aux <= 4);
            assert(u32(p) == next && u32(p + 4));
            next += u32(p + 4); losses[aux - 1] += u32(p + 4); a.loss[aux - 1] += u32(p + 4);
        } else if (!std::memcmp(ch, "SEGE", 4)) {
            assert(open && segment == a.segments - 1 && size == 320 && aux >= 1 && aux <= 3);
            assert(u32(p) == aux && u32(p + 4) == next && u32(p + 8) == next && u32(p + 12) == records);
            for (unsigned i = 0; i < 4; ++i) assert(u32(p + 16 + i * 4) == losses[i]);
            assert(u32(p + 32) == dict && u32(p + 36) == dict && u32(p + 64 + 20) <= next);
            open = false;
        } else {
            assert(!std::memcmp(ch, "END ", 4) && !open && segment == a.segments && size == 64 && aux == 0);
            const uint8_t end_payload_size[4] = {64,0,0,0};
            assert(std::memcmp(ch + 8, end_payload_size, sizeof end_payload_size) == 0);
            assert(u32(p) == a.segments && u32(p + 4) == a.records && u32(p + 24) == a.dict);
            for (unsigned i = 0; i < 4; ++i) assert(u32(p + 8 + i * 4) == a.loss[i]);
            a.ended = true;
        }
        pos += 16 + size;
    }
    assert(a.ended == ended); return a;
}
void fixture_header(uint32_t *h, uint64_t nonce) {
    std::memset(h, 0, KNTWR_NTS1_TRAILER_BYTES);
    LARGE_INTEGER frequency; assert(QueryPerformanceFrequency(&frequency));
    h[0] = 0x3153544E; h[1] = 1; h[2] = 256; h[3] = 192; h[4] = 8192;
    h[6] = static_cast<uint32_t>(frequency.QuadPart); h[7] = static_cast<uint32_t>(frequency.QuadPart >> 32);
    h[8] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
    h[10] = h[8]; h[14] = 4096; h[17] = 256; h[18] = 49408; h[19] = KNTWR_NTS1_TRAILER_BYTES;
    h[20] = 1024; h[21] = 14; h[22] = 8; h[31] = h[32] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(h));
    h[33] = static_cast<uint32_t>(nonce); h[34] = static_cast<uint32_t>(nonce >> 32); h[35] = GetCurrentThreadId();
    uint32_t *d = h + 64; d[0] = h[8]; d[1] = h[8]; d[2] = 0; h[15] = 1;
}
void fixture_record(uint32_t *h, uint32_t seq) {
    uint32_t *r = reinterpret_cast<uint32_t *>(reinterpret_cast<uint8_t *>(h) + 49408u) + (seq % 8192u) * 48u;
    std::memset(r, 0, 192);
    LARGE_INTEGER qpc; assert(QueryPerformanceCounter(&qpc));
    r[0] = UINT32_MAX; r[1] = GetCurrentThreadId();
    r[2] = static_cast<uint32_t>(qpc.QuadPart); r[3] = static_cast<uint32_t>(qpc.QuadPart >> 32);
    r[11] = 6u << 5; r[47] = seq;
    MemoryBarrier(); r[0] = seq; MemoryBarrier(); h[5] = seq + 1;
}
void hash_file(const wchar_t *path, char text[65]) {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    assert(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0);
    assert(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0);
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    assert(f != INVALID_HANDLE_VALUE);
    uint8_t buffer[4096], digest[32]; DWORD n = 0;
    for (;;) {
        assert(ReadFile(f, buffer, sizeof buffer, &n, nullptr)); if (!n) break;
        assert(BCryptHashData(hash, buffer, n, 0) >= 0);
    }
    assert(BCryptFinishHash(hash, digest, sizeof digest, 0) >= 0);
    CloseHandle(f); BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(alg, 0);
    for (unsigned i = 0; i < 32; ++i) sprintf_s(text + i * 2, 65 - i * 2, "%02x", digest[i]);
}
volatile LONG worker_stop = 0;
volatile uint32_t worker_result = 0;
__declspec(noinline) uint32_t busy_leaf(uint32_t value) {
    for (unsigned i = 0; i < 100000; ++i) { value = value * 1664525u + 1013904223u; _ReadWriteBarrier(); }
    return value;
}
DWORD WINAPI worker(void *) {
    uint32_t value = 1;
    while (!InterlockedCompareExchange(&worker_stop, 0, 0)) { value = busy_leaf(value); worker_result = value; }
    return value;
}
DWORD WINAPI poll_collector(void *raw) {
    return kntwr_sample_collector_poll(static_cast<KntwrSampleCollector *>(raw)) ? 0 : 1;
}
void actual_capture(const wchar_t *dll_path, const wchar_t *directory, bool combined) {
    assert(CreateDirectoryW(directory, nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
    wchar_t samples[MAX_PATH], timers[MAX_PATH], receipt_path[MAX_PATH], image_path[MAX_PATH];
    _snwprintf_s(samples, _TRUNCATE, L"%ls\\samples.nts1", directory);
    _snwprintf_s(timers, _TRUNCATE, L"%ls\\timers.ntt9", directory);
    _snwprintf_s(receipt_path, _TRUNCATE, L"%ls\\receipt.json", directory);
    HMODULE dll = LoadLibraryW(dll_path); assert(dll);
    using Probe = DWORD (WINAPI *)(uint32_t, uint32_t);
    auto probe = reinterpret_cast<Probe>(GetProcAddress(dll, "kntwr_sample_stream_probe_v1"));
    auto *ring = reinterpret_cast<uint32_t *>(GetProcAddress(dll, "kntwr_samples_v1"));
    assert(probe && ring);
    DWORD tid = 0; HANDLE thread = CreateThread(nullptr, 0, worker, nullptr, 0, &tid); assert(thread);
    kntwr_config cfg{}; cfg.enabled_mask = KNTWR_PROFILE; cfg.scheduling_flags = KNTWR_TIMER_STREAM;
    KntwrTimerCollector timer{};
    kntwr_timer_collector_init(&timer, GetCurrentProcess(),
        static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kntwr_timers_v9)), timers, combined);
    if (!combined) {
        char unrequested[2048];
        assert(kntwr_timer_collector_receipt_json(&timer, nullptr, nullptr, unrequested, sizeof unrequested));
        assert(std::strstr(unrequested, "\"available\": false") && std::strstr(unrequested, "\"reason\": \"not requested\"") &&
               !std::strstr(unrequested, "shared sample binding pending"));
    }
    if (combined) {
        assert(kntwr_timer_stream::Start(cfg));
        assert(kntwr_timer_collector_poll(&timer) && timer.available && timer.saw_status);
        const uint64_t invocation = kntwr_timer_stream::BeginInvocation(); assert(invocation);
        LARGE_INTEGER begin, end; assert(QueryPerformanceCounter(&begin));
        const uint32_t result = busy_leaf(3); worker_result = result;
        assert(QueryPerformanceCounter(&end));
        kntwr_timer_snapshot_v9 snapshot{};
        snapshot.thread_id = GetCurrentThreadId(); snapshot.invocation_id = invocation;
        snapshot.scope_start_qpc = static_cast<uint64_t>(begin.QuadPart); snapshot.scope_end_qpc = static_cast<uint64_t>(end.QuadPart);
        snapshot.tick_body_completed = 1;
        snapshot.tick_body_us = (snapshot.scope_end_qpc - snapshot.scope_start_qpc) * 1000000u / timer.qpc_frequency;
        kntwr_timer_stream::PublishOwner(snapshot);
        kntwr_timer_stream::RetireThread();
    }
    KntwrSampleCollector sample{};
    kntwr_sample_collector_init(&sample, GetCurrentProcess(), static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ring)), samples, TRUE);
    uint8_t session[16]{}; LARGE_INTEGER frequency; assert(QueryPerformanceFrequency(&frequency));
    if (combined) std::memcpy(session, timer.session_id, 16);
    else { DWORD pid = GetCurrentProcessId(); FILETIME created, exited, kernel, user;
        assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
        std::memcpy(session, &pid, 4); std::memcpy(session + 4, &created, 8); std::memcpy(session + 12, &tid, 4); }
    assert(kntwr_sample_collector_bind(&sample, session, static_cast<uint64_t>(frequency.QuadPart)));
    assert(probe(tid, KNTWR_SAMPLE_STREAM) == ERROR_SUCCESS);
    const ULONGLONG deadline = GetTickCount64() + 4000;
    while (GetTickCount64() < deadline && sample.total_records < 3) {
        assert(kntwr_sample_collector_poll(&sample));
        if (combined) assert(kntwr_timer_collector_poll(&timer));
        Sleep(5);
    }
    assert(probe(0, 0) == ERROR_SUCCESS);
    InterlockedExchange(&worker_stop, 1); assert(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0); CloseHandle(thread);
    assert(kntwr_sample_collector_finish(&sample, TRUE) && sample.complete && sample.total_records >= 3);
    if (combined) { kntwr_timer_stream::Stop(); assert(kntwr_timer_collector_finish(&timer, TRUE) && timer.complete && timer.saw_data); }
    char sample_json[2048], timer_json[2048], binding_json[512], image_sha[65], runtime_sha[65];
    assert(GetModuleFileNameW(nullptr, image_path, MAX_PATH));
    hash_file(image_path, image_sha); hash_file(dll_path, runtime_sha);
    assert(kntwr_sample_collector_receipt_json(&sample, sample_json, sizeof sample_json));
    assert(kntwr_timer_collector_receipt_json(&timer, image_sha, runtime_sha, timer_json, sizeof timer_json));
    assert(kntwr_sample_collector_binding_json(&sample, TRUE, !combined || timer.complete, binding_json, sizeof binding_json));
    FILETIME created, exited, kernel, user;
    assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
    SYSTEMTIME st; assert(FileTimeToSystemTime(&created, &st));
    char receipt[8192];
    int n = _snprintf_s(receipt, sizeof receipt, _TRUNCATE,
        "{%s,\"fixture\":\"owned native process; not a game capture\",\"pid\":%lu,"
        "\"process_created\":\"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ\",\"image_sha256\":\"%s\",\"runtime_sha256\":\"%s\","
        "\"image_base\":\"0x%08lX\",\"runtime_base\":\"0x%08lX\",\"sample_stream\":%s,\"timer_stream\":%s}",
        binding_json, GetCurrentProcessId(), st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        image_sha, runtime_sha, static_cast<unsigned long>(sample.first_header[8]), static_cast<unsigned long>(sample.first_header[10]),
        sample_json, timer_json);
    assert(n > 0);
    HANDLE receipt_file = CreateFileW(receipt_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD wrote = 0;
    assert(receipt_file != INVALID_HANDLE_VALUE && WriteFile(receipt_file, receipt, static_cast<DWORD>(n), &wrote, nullptr) &&
           wrote == static_cast<DWORD>(n) && FlushFileBuffers(receipt_file));
    CloseHandle(receipt_file);
    kntwr_sample_collector_close(&sample); kntwr_timer_collector_close(&timer);
    auto accounting = check_stream(samples, true);
    assert(accounting.records >= 3 && accounting.contexts > 0 && accounting.candidates > 0);
    FreeLibrary(dll);
}
}

int wmain(int argc, wchar_t **argv) {
    assert(argc >= 2);
    const std::wstring mode = argv[1];
    if (mode == L"combined" || mode == L"standalone") {
        assert(argc == 3 || (argc == 5 && std::wcscmp(argv[3], L"--output-dir") == 0));
        wchar_t temporary[MAX_PATH]{};
        bool retain = argc == 5;
        if (!retain) _snwprintf_s(temporary, _TRUNCATE, L"sample-stream-actual-%lu-%ls", GetCurrentProcessId(), mode.c_str());
        const wchar_t *directory = retain ? argv[4] : temporary;
        actual_capture(argv[2], directory, mode == L"combined");
        if (!retain) {
            for (const wchar_t *name : { L"samples.nts1", L"timers.ntt9", L"receipt.json" }) {
                wchar_t path[MAX_PATH]; _snwprintf_s(path, _TRUNCATE, L"%ls\\%ls", directory, name); DeleteFileW(path);
            }
            assert(RemoveDirectoryW(directory));
        }
        return 0;
    }
    assert(argc == 2);
    wchar_t path[MAX_PATH]; _snwprintf_s(path, _TRUNCATE, L"sample-stream-%lu-%ls.nts1", GetCurrentProcessId(), mode.c_str());
    assert(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    auto *ring = static_cast<uint32_t *>(VirtualAlloc(nullptr, KNTWR_NTS1_TRAILER_BYTES, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    assert(ring);
    fixture_header(ring, 1); fixture_record(ring, 0);
    uint8_t session[16] = {1}; LARGE_INTEGER frequency; assert(QueryPerformanceFrequency(&frequency));
    KntwrSampleCollector c{};
    kntwr_sample_collector_init(&c, GetCurrentProcess(), static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ring)), path, mode != L"disabled");
    char sample_json[2048], binding_json[512];
    if (mode == L"disabled") {
        assert(kntwr_sample_collector_poll(&c) && kntwr_sample_collector_finish(&c, TRUE));
        assert(!c.available && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
    } else {
        if (mode == L"pending") {
            assert(kntwr_sample_collector_poll(&c) && !c.available && !c.bound);
            assert(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
            assert(kntwr_sample_collector_receipt_json(&c, sample_json, sizeof sample_json));
            assert(!std::strstr(sample_json, "session_id") && !std::strstr(sample_json, "qpc_frequency") && !std::strstr(sample_json, "file"));
            assert(kntwr_sample_collector_binding_json(&c, TRUE, TRUE, binding_json, sizeof binding_json));
            assert(std::strstr(binding_json, "\"binding_state\":\"pending\"") && !std::strstr(binding_json, "session_id") &&
                std::strstr(binding_json, "\"receipt_complete\":false"));
            KntwrSampleCollector bad_binding{};
            kntwr_sample_collector_init(&bad_binding, GetCurrentProcess(), 0, path, TRUE);
            const uint8_t zero_session[16]{};
            assert(!kntwr_sample_collector_bind(&bad_binding, zero_session, static_cast<uint64_t>(frequency.QuadPart)));
            const std::string binding_failure = bad_binding.reason;
            assert(!kntwr_sample_collector_finish(&bad_binding, TRUE) && binding_failure == bad_binding.reason);
            assert(binding_failure == "sample session binding has zero identity or frequency");
            kntwr_sample_collector_close(&bad_binding);
            std::memset(ring, 0, KNTWR_NTS1_TRAILER_BYTES);
        }
        assert(kntwr_sample_collector_bind(&c, session, static_cast<uint64_t>(frequency.QuadPart) + (mode == L"frequency" ? 1 : 0)));
        if (mode == L"pending") {
            assert(kntwr_sample_collector_poll(&c) && !c.available && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
            fixture_header(ring, 1); fixture_record(ring, 0);
        }
        if (mode == L"unavailable") std::memset(ring, 0, KNTWR_NTS1_TRAILER_BYTES);
        if (mode == L"shortwrite") c.test_write_chunk = 7;
        if (mode == L"shortfail") { c.test_write_chunk = 17; c.test_fail_after_bytes = 64 + 272 + 28 + 50; }
        if (mode == L"torn") reinterpret_cast<uint32_t *>(reinterpret_cast<uint8_t *>(ring) + 49408u)[0] = UINT32_MAX;
        if (mode == L"overwrite") for (uint32_t seq = 1; seq < 8200; ++seq) fixture_record(ring, seq);
        if (mode == L"existing") {
            HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            DWORD wrote = 0;
            assert(file != INVALID_HANDLE_VALUE && WriteFile(file, "keep", 4, &wrote, nullptr) && wrote == 4);
            CloseHandle(file);
        }
        if (mode == L"queue") { c.test_writer_gate = CreateEventW(nullptr, TRUE, FALSE, nullptr); assert(c.test_writer_gate); }
        if (mode == L"duringcopy") {
            c.test_record_read = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            c.test_record_continue = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            assert(c.test_record_read && c.test_record_continue);
            HANDLE poll = CreateThread(nullptr, 0, poll_collector, &c, 0, nullptr); assert(poll);
            assert(WaitForSingleObject(c.test_record_read, 5000) == WAIT_OBJECT_0);
            for (uint32_t seq = 1; seq < 8193; ++seq) fixture_record(ring, seq);
            SetEvent(c.test_record_continue);
            assert(WaitForSingleObject(poll, 5000) == WAIT_OBJECT_0);
            DWORD exit_code = 1; assert(GetExitCodeThread(poll, &exit_code) && exit_code == 0);
            CloseHandle(poll);
            CloseHandle(c.test_record_read); CloseHandle(c.test_record_continue);
            c.test_record_read = c.test_record_continue = nullptr;
        }
        bool ok = kntwr_sample_collector_poll(&c) != FALSE;
        if (mode == L"existing" || mode == L"frequency" || mode == L"unavailable") {
            if (mode == L"unavailable") { assert(ok); ok = kntwr_sample_collector_finish(&c, TRUE) != FALSE; }
            assert(!ok && c.failed && !c.available && !c.complete);
            const std::string failure = c.reason;
            assert(!kntwr_sample_collector_finish(&c, TRUE) && failure == c.reason);
            if (mode == L"existing") assert(failure == "cannot create samples.nts1 without overwriting an existing file");
            if (mode == L"frequency") assert(failure == "sample and session QPC frequency differ");
            assert(kntwr_sample_collector_receipt_json(&c, sample_json, sizeof sample_json));
            assert(kntwr_sample_collector_binding_json(&c, TRUE, TRUE, binding_json, sizeof binding_json));
            assert(!std::strstr(sample_json, "session_id") && !std::strstr(sample_json, "qpc_frequency") &&
                   std::strstr(binding_json, "\"binding_state\":\"pending\"") &&
                   std::strstr(binding_json, "\"receipt_complete\":false"));
            if (mode == L"existing") { auto bytes = read_file(path); assert(bytes == std::vector<uint8_t>({'k','e','e','p'})); }
            else assert(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES);
        } else {
            assert(ok && c.available);
            assert(kntwr_sample_collector_binding_json(&c, FALSE, TRUE, binding_json, sizeof binding_json));
            assert(std::strstr(binding_json, "\"binding_state\":\"bound\"") && std::strstr(binding_json, "\"receipt_complete\":false"));
            if (mode == L"replace" || mode == L"reuse") {
                fixture_header(ring, 2); fixture_record(ring, 0); assert(kntwr_sample_collector_poll(&c));
                if (mode == L"reuse") { fixture_header(ring, 1); assert(!kntwr_sample_collector_poll(&c)); }
            }
            if (mode == L"unreadable") {
                DWORD old; assert(VirtualProtect(ring, KNTWR_NTS1_TRAILER_BYTES, PAGE_NOACCESS, &old));
                assert(kntwr_sample_collector_poll(&c) && c.unknown_loss);
            }
            if (mode == L"queue") {
                for (uint32_t seq = 1; seq < 100; ++seq) { fixture_record(ring, seq); assert(kntwr_sample_collector_poll(&c)); }
                assert(c.next < ring[5] && !c.failed);
                SetEvent(c.test_writer_gate);
            }
            ok = kntwr_sample_collector_finish(&c, mode != L"unreadable") != FALSE;
            if (mode == L"shortfail" || mode == L"reuse") assert(!ok && c.failed && !c.complete);
            else {
                assert(ok && c.finished);
                if (mode == L"torn" || mode == L"overwrite" || mode == L"duringcopy" || mode == L"replace" || mode == L"unreadable")
                    assert(!c.complete && c.incomplete);
                else assert(c.complete && !c.incomplete && !c.unknown_loss);
            }
            if (c.failed) {
                const std::string failure = c.reason;
                assert(!kntwr_sample_collector_finish(&c, TRUE) && failure == c.reason);
                if (mode == L"shortfail") assert(failure.find("writer failed") != std::string::npos);
            }
            assert(kntwr_sample_collector_receipt_json(&c, sample_json, sizeof sample_json));
            assert(kntwr_sample_collector_binding_json(&c, TRUE, TRUE, binding_json, sizeof binding_json));
            assert(std::strstr(binding_json, c.complete ? "\"receipt_complete\":true" : "\"receipt_complete\":false"));
            if (c.unknown_loss) assert(std::strstr(sample_json, "\"loss_count_unknown\":true"));
        }
    }
    HANDLE gate = c.test_writer_gate;
    kntwr_sample_collector_close(&c);
    if (gate) CloseHandle(gate);
    if (mode != L"disabled" && mode != L"existing" && mode != L"frequency" && mode != L"unavailable") {
        auto a = check_stream(path, mode != L"shortfail" && mode != L"reuse");
        if (mode == L"overwrite") assert(a.records == 8192 && a.loss[0] == 8);
        if (mode == L"torn") assert(a.records == 0 && a.loss[2] == 1);
        if (mode == L"duringcopy") assert(a.records == 8192 && a.loss[1] == 1 && a.loss[0] == 0);
        if (mode == L"replace") assert(a.segments == 2 && a.records == 2);
        if (mode == L"queue") assert(a.records == 100);
    }
    VirtualFree(ring, 0, MEM_RELEASE);
    if (mode != L"disabled" && mode != L"frequency" && mode != L"unavailable") assert(DeleteFileW(path));
    return 0;
}
