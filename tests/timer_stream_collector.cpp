#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"
#include "../src/profile/timer_stream.h"
extern "C" {
#include "../launcher/timer_stream.h"
}

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {
uint16_t u16(const std::uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t u32(const std::uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t u64(const std::uint8_t* p) { return u32(p) | (static_cast<uint64_t>(u32(p + 4)) << 32); }

std::vector<std::vector<std::uint8_t>> read_frames(const wchar_t* path) {
    FILE* file = nullptr;
    assert(_wfopen_s(&file, path, L"rb") == 0 && file);
    std::vector<std::uint8_t> bytes;
    std::uint8_t chunk[4096];
    for (;;) {
        const size_t n = std::fread(chunk, 1, sizeof chunk, file);
        bytes.insert(bytes.end(), chunk, chunk + n);
        if (n != sizeof chunk) break;
    }
    std::fclose(file);
    std::vector<std::vector<std::uint8_t>> frames;
    size_t offset = 0;
    while (offset < bytes.size()) {
        assert(bytes.size() - offset >= KNTWR_TIMER_FRAME_HEADER_BYTES);
        const uint32_t length = u32(bytes.data() + offset + 16);
        assert(length >= KNTWR_TIMER_FRAME_HEADER_BYTES && offset + length <= bytes.size());
        frames.emplace_back(bytes.begin() + offset, bytes.begin() + offset + length);
        offset += length;
    }
    return frames;
}

kntwr_timer_snapshot_v9 snapshot(uint64_t invocation) {
    kntwr_timer_snapshot_v9 s{};
    s.thread_id = GetCurrentThreadId();
    s.invocation_id = invocation;
    s.scope_start_qpc = 100;
    s.scope_end_qpc = 200;
    s.site_hits[18] = 1;
    s.site_us[18] = 10;
    s.tick_body_completed = 1;
    s.tick_body_us = 10;
    return s;
}

struct PollCall {
    KntwrTimerCollector* collector;
    BOOL result;
};
DWORD WINAPI poll_thread(void* raw) {
    auto* call = static_cast<PollCall*>(raw);
    call->result = kntwr_timer_collector_poll(call->collector);
    return 0;
}
struct FinishCall {
    KntwrTimerCollector* collector;
    BOOL result;
};
DWORD WINAPI finish_thread(void* raw) {
    auto* call = static_cast<FinishCall*>(raw);
    call->result = kntwr_timer_collector_finish(call->collector, TRUE);
    return 0;
}
DWORD WINAPI claim_retire_thread(void*) {
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    assert(invocation);
    auto s=snapshot(invocation);
    kntwr_timer_stream::PublishOwner(s);
    kntwr_timer_stream::RetireThread();
    return 0;
}
DWORD WINAPI abandon_retire_thread(void*) {
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    assert(invocation);
    kntwr_timer_stream::RetireThread();
    return 0;
}
DWORD WINAPI abandon_bypass_retire_thread(void*) {
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    assert(invocation);
    kntwr_timer_stream::NoteUnassignedBypass();
    kntwr_timer_stream::RetireThread();
    return 0;
}
DWORD WINAPI exhausted_bypass_retire_thread(void*) {
    assert(kntwr_timer_stream::BeginUnjoinedObservation());
    kntwr_timer_stream::NoteUnassignedBypass();
    auto s=snapshot(0);
    s.frame_flags=KNTWR_TIMER_FRAME_UNJOINED;
    kntwr_timer_stream::PublishOwner(s);
    kntwr_timer_stream::RetireThread();
    return 0;
}
DWORD WINAPI encoding_reject_bypass_retire_thread(void*) {
    assert(kntwr_timer_stream::BeginUnjoinedObservation());
    kntwr_timer_stream::NoteUnassignedBypass();
    auto s=snapshot(0);
    s.frame_flags=KNTWR_TIMER_FRAME_UNJOINED;
    s.scope_start_qpc=100;
    s.scope_end_qpc=99;
    kntwr_timer_stream::PublishOwner(s);
    kntwr_timer_stream::RetireThread();
    return 0;
}
}

int main(int argc, char** argv) {
    assert(argc == 2);
    uint32_t checked_address=0;
    assert(kntwr_timer_checked_remote_address(0x1000u,0x200u,64u,&checked_address) && checked_address==0x1200u);
    assert(!kntwr_timer_checked_remote_address(UINT32_MAX-8u,4u,16u,&checked_address));
    assert(!kntwr_timer_checked_remote_address(UINT32_MAX,UINT64_MAX,1u,&checked_address));
    const std::string mode = argv[1];
    const bool queue_mode = mode == "queue" || mode == "mixedunknown" || mode == "drainedunknown" ||
                            mode == "queuestop" || mode == "queuerestart";
    wchar_t path[MAX_PATH]{}, witness_dir[MAX_PATH]{};
    const DWORD witness_length = GetEnvironmentVariableW(L"KNTWR_TIMER_WITNESS_DIR", witness_dir, MAX_PATH);
    const bool preserve = witness_length > 0 && witness_length < MAX_PATH;
    if (preserve)
        _snwprintf_s(path, _TRUNCATE, L"%ls\\%hs.ntt9", witness_dir, mode.c_str());
    else
        _snwprintf_s(path, _TRUNCATE, L"timer-stream-collector-%lu-%hs.ntt9", GetCurrentProcessId(), mode.c_str());
    DeleteFileW(path);
    if (mode == "existing") {
        const char original[] = "previous capture must survive";
        HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD wrote = 0;
        assert(file != INVALID_HANDLE_VALUE && WriteFile(file, original, sizeof original, &wrote, nullptr) && wrote == sizeof original);
        CloseHandle(file);
        kntwr_config existing_config{};
        existing_config.enabled_mask = KNTWR_PROFILE;
        existing_config.scheduling_flags = KNTWR_TIMER_STREAM;
        assert(kntwr_timer_stream::Start(existing_config));
        KntwrTimerCollector existing{};
        kntwr_timer_collector_init(&existing, GetCurrentProcess(),
            static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kntwr_timers_v9)), path, TRUE);
        assert(!kntwr_timer_collector_poll(&existing) && existing.failed && !existing.complete);
        KntwrTimerReceiptView view{};
        kntwr_timer_collector_receipt_view(&existing, &view);
        assert(!view.available && !view.declared && !view.complete && view.reason);
        char receipt[2048]{};
        assert(kntwr_timer_collector_receipt_json(&existing, nullptr, nullptr, receipt, sizeof receipt));
        assert(std::strstr(receipt, "\"available\": false") && std::strstr(receipt, "\"session_id\": null"));
        kntwr_timer_collector_close(&existing);
        kntwr_timer_stream::Stop();
        file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        char retained[sizeof original]{};
        DWORD got = 0;
        assert(file != INVALID_HANDLE_VALUE && ReadFile(file, retained, sizeof retained, &got, nullptr) && got == sizeof retained);
        assert(std::memcmp(original, retained, sizeof original) == 0);
        CloseHandle(file);
        if (!preserve) DeleteFileW(path);
        return 0;
    }

    kntwr_config config{};
    config.enabled_mask = KNTWR_PROFILE;
    config.scheduling_flags = KNTWR_TIMER_STREAM;
    assert(kntwr_timer_stream::Start(config));

    KntwrTimerCollector collector{};
    kntwr_timer_collector_init(&collector, GetCurrentProcess(),
                               static_cast<uint32_t>(reinterpret_cast<uintptr_t>(kntwr_timers_v9)), path, TRUE);
    if (mode == "laneretry") {
        collector.test_lane_payload_read = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        collector.test_lane_continue = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        assert(collector.test_lane_payload_read && collector.test_lane_continue);
        PollCall call{&collector, FALSE};
        HANDLE thread = CreateThread(nullptr, 0, poll_thread, &call, 0, nullptr);
        assert(thread && WaitForSingleObject(collector.test_lane_payload_read, 5000) == WAIT_OBJECT_0);
        auto* lane = reinterpret_cast<std::uint8_t*>(kntwr_timers_v9) + KNTWR_TIMER_DIRECTORY_BYTES;
        auto* guard = reinterpret_cast<volatile LONG*>(lane);
        assert((InterlockedIncrement(guard) & 1) != 0);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(lane + 24), 0);
        assert((InterlockedIncrement(guard) & 1) == 0);
        SetEvent(collector.test_lane_continue);
        assert(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && call.result);
        assert(collector.available && !collector.saw_status && collector.lane_sequence[0] == 0);
        CloseHandle(thread);
        CloseHandle(collector.test_lane_payload_read);
        CloseHandle(collector.test_lane_continue);
        collector.test_lane_payload_read = collector.test_lane_continue = nullptr;
        kntwr_timer_collector_close(&collector);
        kntwr_timer_stream::Stop();
        if (!preserve) DeleteFileW(path);
        return 0;
    }
    HANDLE writer_gate = nullptr;
    volatile LONG* slot_retry_guard = nullptr;
    if (queue_mode) {
        writer_gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        assert(writer_gate);
        collector.test_writer_gate = writer_gate;
    } else if (mode == "shortwrite") {
        collector.test_write_chunk = 17;
    } else if (mode == "shortfail") {
        collector.test_write_chunk = 64;
        collector.test_fail_after_bytes = KNTWR_TIMER_FRAME_CURRENT_BYTES + 64;
    }
    if (mode == "late") {
        for (unsigned i = 0; i < KNTWR_TIMER_SLOTS_PER_LANE; ++i) {
            kntwr_timer_stream::Stop();
            assert(kntwr_timer_stream::Start(config));
        }
    }
    if (mode == "earlydata") {
        const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
        auto s = snapshot(invocation);
        s.scope_start_qpc = 900;
        s.scope_end_qpc = 1000;
        kntwr_timer_stream::PublishOwner(s);
        for (unsigned i = 0; i < KNTWR_TIMER_SLOTS_PER_LANE; ++i) {
            kntwr_timer_stream::Stop();
            assert(kntwr_timer_stream::Start(config));
        }
    }
    if (mode == "nostatus") {
        auto* slot = reinterpret_cast<std::uint8_t*>(kntwr_timers_v9) + KNTWR_TIMER_DIRECTORY_BYTES + 64;
        InterlockedExchange(reinterpret_cast<volatile LONG*>(slot), 1);
    }
    assert(kntwr_timer_collector_poll(&collector));

    if (mode == "nostatus") {
        assert(collector.available && !collector.saw_status && collector.incomplete);
        assert(kntwr_timer_collector_finish(&collector, TRUE));
        KntwrTimerReceiptView receipt{};
        kntwr_timer_collector_receipt_view(&collector, &receipt);
        assert(!receipt.available && !receipt.declared && !receipt.complete && receipt.reason);
        char receipt_json[2048]{};
        assert(kntwr_timer_collector_receipt_json(&collector, "image", "runtime",
                                                  receipt_json, sizeof receipt_json));
        assert(std::strstr(receipt_json, "\"available\": false"));
        assert(std::strstr(receipt_json, "\"file\": null"));
        assert(std::strstr(receipt_json, "\"session_id\": null"));
        assert(std::strstr(receipt_json, "\"producer_epoch\": null"));
        assert(std::strstr(receipt_json, "\"complete\": false"));
        assert(std::strstr(receipt_json, "producer declaration is unreadable or contradictory"));
        assert(!std::strstr(receipt_json, "timers.ntt9"));
        kntwr_timer_collector_close(&collector);
        const auto frames = read_frames(path);
        assert(frames.empty() && !collector.complete && collector.incomplete);
        assert(std::strcmp(receipt.reason, "producer declaration is unreadable or contradictory") == 0);
        if (!preserve) DeleteFileW(path);
        return 0;
    }

    if (mode == "shutdown") {
        HANDLE before_idle = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE idle_continue = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        assert(before_idle && idle_continue);
        assert(WaitForSingleObject(collector.writer_drained, 5000) == WAIT_OBJECT_0);
        EnterCriticalSection(&collector.queue_lock);
        collector.test_writer_before_idle = before_idle;
        collector.test_writer_idle_continue = idle_continue;
        LeaveCriticalSection(&collector.queue_lock);
        FinishCall call{&collector, FALSE};
        HANDLE thread = CreateThread(nullptr, 0, finish_thread, &call, 0, nullptr);
        assert(thread);
        assert(WaitForSingleObject(before_idle, 5000) == WAIT_OBJECT_0);
        SetEvent(idle_continue);
        assert(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && call.result);
        CloseHandle(thread);
        EnterCriticalSection(&collector.queue_lock);
        collector.test_writer_before_idle = collector.test_writer_idle_continue = nullptr;
        LeaveCriticalSection(&collector.queue_lock);
        CloseHandle(before_idle);
        CloseHandle(idle_continue);
        kntwr_timer_collector_close(&collector);
        const auto frames = read_frames(path);
        assert(!frames.empty() && u16(frames.front().data() + 20) == KNTWR_TIMER_FRAME_STATUS);
        assert(u16(frames.back().data() + 20) == KNTWR_TIMER_FRAME_END);
        if (!preserve) DeleteFileW(path);
        return 0;
    }

    if (mode == "earlydata") {
        assert(collector.saw_status);
    } else if (mode == "epochrace") {
        collector.test_after_declaration_scan = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        collector.test_continue_after_declaration_scan = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        assert(collector.test_after_declaration_scan && collector.test_continue_after_declaration_scan);
        PollCall poll{&collector, FALSE};
        HANDLE thread = CreateThread(nullptr, 0, poll_thread, &poll, 0, nullptr);
        assert(thread && WaitForSingleObject(collector.test_after_declaration_scan, 5000) == WAIT_OBJECT_0);
        // Publish two declarations and dependent DATA after this poll has
        // already completed its lane-0 declaration scan.
        kntwr_timer_stream::Stop();
        assert(kntwr_timer_stream::Start(config));
        for (unsigned i = 0; i < KNTWR_TIMER_SLOTS_PER_LANE + 1; ++i) {
            const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
            auto s = snapshot(invocation);
            s.scope_start_qpc = 700 + i * 2;
            s.scope_end_qpc = 800 + i * 2;
            kntwr_timer_stream::PublishOwner(s);
        }
        SetEvent(collector.test_continue_after_declaration_scan);
        assert(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0 && poll.result);
        assert(collector.pending_data_epoch == 3 && collector.producer_epoch == 1);
        CloseHandle(thread);
        CloseHandle(collector.test_after_declaration_scan);
        CloseHandle(collector.test_continue_after_declaration_scan);
        collector.test_after_declaration_scan = collector.test_continue_after_declaration_scan = nullptr;
        assert(kntwr_timer_collector_poll(&collector));
        assert(collector.pending_data_epoch == 0 && collector.producer_epoch == 3);
    } else if (queue_mode) {
        for (unsigned i = 0; i < 80; ++i) {
            const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
            auto s = snapshot(invocation);
            s.scope_start_qpc += i * 2;
            s.scope_end_qpc += i * 2;
            kntwr_timer_stream::PublishOwner(s);
            assert(kntwr_timer_collector_poll(&collector));
        }
        assert(collector.queue_capacity_bytes == KNTWR_TIMER_WRITER_QUEUE_BYTES);
        assert(collector.queue_used_bytes <= KNTWR_TIMER_WRITER_QUEUE_BYTES);
        assert(collector.queue_dropped_frames > 0);
        if (mode == "drainedunknown") {
            SetEvent(writer_gate);
            assert(WaitForSingleObject(collector.writer_drained, 5000) == WAIT_OBJECT_0);
            const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
            auto s = snapshot(invocation);
            s.scope_start_qpc = 300;
            s.scope_end_qpc = 400;
            kntwr_timer_stream::PublishOwner(s);
            assert(kntwr_timer_collector_poll(&collector));
            assert(WaitForSingleObject(collector.writer_drained, 5000) == WAIT_OBJECT_0);
            assert(!collector.pending_loss_frame);
        }
        if (mode == "mixedunknown" || mode == "drainedunknown") {
            const uint32_t remote_base = collector.remote_base;
            collector.remote_base = 1;
            assert(kntwr_timer_collector_poll(&collector));
            assert(collector.unknown_loss);
            collector.remote_base = remote_base;
        }
        if (mode == "queuestop" || mode == "queuerestart") {
            kntwr_timer_stream::Stop();
            assert(kntwr_timer_collector_poll(&collector));
        }
        if (mode == "queuerestart") {
            assert(kntwr_timer_stream::Start(config));
            // The restarted declaration is also observed while the bounded
            // writer remains full. Neither declaration may be consumed until
            // it can be accepted by the persisted stream.
            assert(kntwr_timer_collector_poll(&collector));
            SetEvent(writer_gate);
            assert(WaitForSingleObject(collector.writer_drained, 5000) == WAIT_OBJECT_0);
            const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
            auto s = snapshot(invocation);
            s.scope_start_qpc = 500;
            s.scope_end_qpc = 600;
            kntwr_timer_stream::PublishOwner(s);
            assert(kntwr_timer_collector_poll(&collector));
        }
        SetEvent(writer_gate);
        if (mode == "queuestop")
            assert(WaitForSingleObject(collector.writer_drained, 5000) == WAIT_OBJECT_0);
    } else if (mode == "lossboundarynear" || mode == "lossboundarysaturated") {
        const uint32_t seed = mode == "lossboundarynear" ? UINT32_MAX - 1u : UINT32_MAX;
        InterlockedExchange(reinterpret_cast<volatile LONG*>(kntwr_timers_v9 + 64),
                            static_cast<LONG>(seed));
        InterlockedOr(reinterpret_cast<volatile LONG*>(kntwr_timers_v9 + 68), 1);
        assert(kntwr_timer_collector_poll(&collector));
        assert(collector.observed_loss == seed && !collector.unknown_loss);

        HANDLE thread=CreateThread(nullptr,0,abandon_retire_thread,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
        assert(u32(kntwr_timers_v9+64)==UINT32_MAX);
        assert(kntwr_timer_collector_poll(&collector));
        assert(collector.observed_loss == UINT32_MAX);
        if (mode == "lossboundarynear")
            assert(!collector.unknown_loss);
        else
            assert(collector.unknown_loss);
    } else if (mode == "abandon" || mode == "abandonbypass" || mode == "publishedretire") {
        LPTHREAD_START_ROUTINE routine = mode == "publishedretire" ? claim_retire_thread :
                                         mode == "abandonbypass" ? abandon_bypass_retire_thread :
                                                                    abandon_retire_thread;
        HANDLE thread=CreateThread(nullptr,0,routine,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
        assert(kntwr_timer_collector_poll(&collector));
    } else if (mode == "doublecount") {
        for(unsigned lane=1;lane<KNTWR_TIMER_LANES;++lane) {
            HANDLE thread=CreateThread(nullptr,0,claim_retire_thread,nullptr,0,nullptr);
            assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
            CloseHandle(thread);
        }
        HANDLE thread=CreateThread(nullptr,0,exhausted_bypass_retire_thread,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
        assert(u32(kntwr_timers_v9+64)==1);
        assert(kntwr_timer_collector_poll(&collector));
    } else if (mode == "encodingloss") {
        HANDLE thread=CreateThread(nullptr,0,encoding_reject_bypass_retire_thread,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
        // The zero-length slot is the one omitted DATA observation. Its bypass
        // debt must not also appear in the directory loss counter.
        assert(u32(kntwr_timers_v9+64)==0);
        assert(kntwr_timer_collector_poll(&collector));
    } else if (mode == "encodingresident") {
        // Establish one independent omission first, then reject semantic
        // encoding on a resident publishing thread. Stop must not require
        // RetireThread to make that second omitted DATA observation visible.
        HANDLE thread=CreateThread(nullptr,0,abandon_retire_thread,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
        assert(kntwr_timer_collector_poll(&collector));
        assert(collector.observed_loss==1 && !collector.unknown_loss);

        assert(kntwr_timer_stream::BeginUnjoinedObservation());
        kntwr_timer_stream::NoteUnassignedBypass();
        auto s=snapshot(0);
        s.frame_flags=KNTWR_TIMER_FRAME_UNJOINED;
        s.scope_start_qpc=100;
        s.scope_end_qpc=99;
        kntwr_timer_stream::PublishOwner(s);
        assert(u32(kntwr_timers_v9+64)==1);
        kntwr_timer_stream::Stop();
        assert(kntwr_timer_collector_poll(&collector));
        assert(collector.observed_loss==2 || collector.unknown_loss);
    } else {
        const uint64_t invocation = kntwr_timer_stream::BeginInvocation();
        auto s = snapshot(invocation);
        kntwr_timer_call_node_v9 nodes[KNTWR_TIMER_CALL_NODE_MAX_COUNT]{};
        if (mode == "tree" || mode == "treebad" || mode == "treeduplicate") {
            nodes[0] = {KNTWR_TIMER_CALL_NODE_NONE, 0xff, 0, 1, 10, 0};
            for (unsigned i = 1; i < KNTWR_TIMER_CALL_NODE_MAX_COUNT; ++i)
                nodes[i] = {static_cast<uint16_t>((i - 1) / 110), static_cast<uint8_t>((i - 1) % 110), 0, 0, 0, 0};
            nodes[19].hits = 1;
            nodes[19].inclusive_wall_us = 10;
            s.call_nodes = nodes;
            s.call_node_count = mode == "treebad" ? KNTWR_TIMER_CALL_NODE_MAX_COUNT + 1 : KNTWR_TIMER_CALL_NODE_MAX_COUNT;
        }
        if (mode == "bypassunknown") kntwr_timer_stream::NoteUnassignedBypass();
        if (mode == "stop") kntwr_timer_stream::Stop();
        kntwr_timer_stream::PublishOwner(s);
        if (mode == "laneidentity" || mode == "backwards" || mode == "treeduplicate" || mode == "treeaggregate") {
            for (unsigned lane = 1; lane < KNTWR_TIMER_LANES; ++lane) {
                auto* base = reinterpret_cast<std::uint8_t*>(kntwr_timers_v9) + KNTWR_TIMER_DIRECTORY_BYTES +
                             lane * KNTWR_TIMER_LANE_STRIDE;
                if (u32(base + 8) != GetCurrentThreadId()) continue;
                const uint64_t sequence = u64(base + 24);
                auto* slot = base + 64 + ((sequence - 1) % KNTWR_TIMER_SLOTS_PER_LANE) * KNTWR_TIMER_SLOT_STRIDE;
                auto* guard = reinterpret_cast<volatile LONG*>(slot);
                assert((InterlockedIncrement(guard) & 1) != 0);
                if (mode == "laneidentity") {
                    const uint32_t wrong = GetCurrentThreadId() + 1;
                    std::memcpy(slot + 16 + 60, &wrong, sizeof wrong);
                } else if (mode == "treeduplicate") {
                    const uint16_t duplicate = 512;
                    std::memcpy(slot + 16 + KNTWR_TIMER_FRAME_CURRENT_BYTES + KNTWR_TIMER_RECORD_BYTES,
                                &duplicate, sizeof duplicate);
                } else if (mode == "treeaggregate") {
                    slot[16 + KNTWR_TIMER_FRAME_HEADER_BYTES + 2] = KNTWR_TIMER_METRIC_CALL_NODE;
                } else {
                    const uint64_t backwards = 99;
                    std::memcpy(slot + 16 + 88, &backwards, sizeof backwards);
                }
                assert((InterlockedIncrement(guard) & 1) == 0);
                break;
            }
        }
        if (mode == "slotretry") {
            collector.test_slot_payload_read=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            collector.test_slot_continue=CreateEventW(nullptr,TRUE,FALSE,nullptr);
            assert(collector.test_slot_payload_read && collector.test_slot_continue);
            PollCall poll{&collector,FALSE};
            HANDLE thread=CreateThread(nullptr,0,poll_thread,&poll,0,nullptr);
            assert(thread && WaitForSingleObject(collector.test_slot_payload_read,5000)==WAIT_OBJECT_0);
            for (unsigned lane = 1; lane < KNTWR_TIMER_LANES; ++lane) {
                auto* base = reinterpret_cast<std::uint8_t*>(kntwr_timers_v9) + KNTWR_TIMER_DIRECTORY_BYTES +
                             lane * KNTWR_TIMER_LANE_STRIDE;
                if (u32(base + 8) != GetCurrentThreadId()) continue;
                const uint64_t sequence=u64(base+24);
                auto* slot=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE;
                slot_retry_guard=reinterpret_cast<volatile LONG*>(slot);
                assert((InterlockedIncrement(slot_retry_guard)&1)!=0);
                break;
            }
            assert(slot_retry_guard);
            SetEvent(collector.test_slot_continue);
            assert(WaitForSingleObject(thread,5000)==WAIT_OBJECT_0 && poll.result);
            assert((InterlockedIncrement(slot_retry_guard)&1)==0);
            CloseHandle(thread);
            CloseHandle(collector.test_slot_payload_read);
            CloseHandle(collector.test_slot_continue);
            collector.test_slot_payload_read=collector.test_slot_continue=nullptr;
        } else {
            assert(kntwr_timer_collector_poll(&collector));
        }
    }
    if (mode == "unreadable") collector.remote_base = 1;
    const BOOL finished = kntwr_timer_collector_finish(
        &collector, (mode == "crash" || mode == "bypassunknown") ? FALSE : TRUE);
    KntwrTimerReceiptView receipt{};
    kntwr_timer_collector_receipt_view(&collector, &receipt);
    if (mode == "shortfail") assert(!finished && collector.failed);
    else assert(finished);
    kntwr_timer_collector_close(&collector);
    if (writer_gate) CloseHandle(writer_gate);

    const auto frames = read_frames(path);
    if (frames.empty() || u16(frames.front().data() + 20) != KNTWR_TIMER_FRAME_STATUS) {
        std::fprintf(stderr, "bad timer stream: frames=%llu first_type=%u reason=%s available=%d failed=%d status=%d control=%llu loss=%llu\n",
                     static_cast<unsigned long long>(frames.size()),
                     frames.empty() ? 0u : static_cast<unsigned>(u16(frames.front().data() + 20)),
                     collector.reason, collector.available, collector.failed, collector.saw_status,
                     static_cast<unsigned long long>(collector.control_sequence),
                     static_cast<unsigned long long>(collector.observed_loss));
    }
    assert(!frames.empty() && u16(frames.front().data() + 20) == KNTWR_TIMER_FRAME_STATUS);
    std::vector<uint64_t> controls;
    bool saw_data = false, saw_loss = false;
    std::vector<uint64_t> loss_totals;
    std::vector<uint64_t> declared_epochs;
    bool every_epoch_declared = true;
    uint64_t max_bypass = 0;
    const std::uint8_t* end = nullptr;
    for (const auto& frame : frames) {
        const uint16_t type = u16(frame.data() + 20);
        const uint64_t epoch = u64(frame.data() + 48);
        const bool epoch_declared = std::find(declared_epochs.begin(), declared_epochs.end(), epoch) !=
                                    declared_epochs.end();
        if (type == KNTWR_TIMER_FRAME_STATUS) declared_epochs.push_back(epoch);
        else if (!epoch_declared) every_epoch_declared = false;
        if (type != KNTWR_TIMER_FRAME_DATA) controls.push_back(u64(frame.data() + 24));
        if (type == KNTWR_TIMER_FRAME_DATA) saw_data = true;
        if (type == KNTWR_TIMER_FRAME_DATA && (mode == "tree" || mode == "treebad" || mode == "treeduplicate")) {
            assert(u16(frame.data() + 10) == 1);
            assert(u16(frame.data() + 120) == (mode == "treebad" ? 115 : 203));
            assert(frame.size() == (mode == "treebad" ? KNTWR_TIMER_FRAME_CURRENT_BYTES + 80 : 16368));
            const auto* packed = frame.data() + KNTWR_TIMER_FRAME_CURRENT_BYTES;
            assert(u16(packed) == 512 && packed[2] == KNTWR_TIMER_METRIC_CALL_NODE);
            assert(packed[3] == (mode == "treebad" ? 0 : 4));
            if (mode == "treeduplicate") {
                assert(u16(packed + KNTWR_TIMER_RECORD_BYTES) == 512);
                assert(packed[KNTWR_TIMER_RECORD_BYTES + 2] == KNTWR_TIMER_METRIC_CALL_NODE);
            }
            assert(u64(frame.data() + KNTWR_TIMER_FRAME_HEADER_BYTES + 18 * 80 + 24) == 1);
        }
        if (type == KNTWR_TIMER_FRAME_DATA) max_bypass = (std::max)(max_bypass, u64(frame.data() + 112));
        if (type == KNTWR_TIMER_FRAME_LOSS) {
            saw_loss = true;
            loss_totals.push_back(u64(frame.data() + 104));
        }
        if (type == KNTWR_TIMER_FRAME_END) end = frame.data();
    }
    if (mode == "shortfail") {
        assert(frames.size() == 1);
        assert(u16(frames.front().data() + 20) == KNTWR_TIMER_FRAME_STATUS);
        if (!preserve) DeleteFileW(path);
        return 0;
    }
    assert(end);
    for (size_t i = 0; i < controls.size(); ++i) assert(controls[i] == i + 1);
    if (mode == "clean" || mode == "shortwrite") {
        assert(saw_data && !saw_loss && (u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) == 0);
    } else if (mode == "unreadable" || mode == "crash") {
        assert(saw_loss && (u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) != 0 && !collector.complete);
        if (mode == "crash")
            assert(receipt.declared && !receipt.complete && receipt.reason &&
                   std::strcmp(receipt.reason, "producer completion was not authenticated") == 0);
    } else if (mode == "queue") {
        assert(saw_data && saw_loss);
        const uint64_t expected_queue_drops = 80u - (KNTWR_TIMER_WRITER_QUEUE_SLOTS - 1u);
        assert(collector.queue_dropped_frames == expected_queue_drops);
        assert(collector.observed_loss == expected_queue_drops);
        assert((u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) != 0 && !collector.complete);
        assert(loss_totals.size() == 1 && loss_totals[0] == expected_queue_drops && !collector.unknown_loss);
    } else if (mode == "queuestop") {
        assert(saw_data && saw_loss && collector.unknown_loss && !collector.complete);
        assert(every_epoch_declared);
        assert(declared_epochs.size() == 2);
        assert(declared_epochs[0] + 1 == declared_epochs[1]);
        const uint64_t expected_queue_drops = 80u - (KNTWR_TIMER_WRITER_QUEUE_SLOTS - 1u);
        assert(collector.observed_loss == expected_queue_drops);
        assert(loss_totals.size() == 2 && loss_totals[0] == expected_queue_drops &&
               loss_totals[1] == expected_queue_drops);
        assert(u64(end + 104) == expected_queue_drops);
    } else if (mode == "queuerestart") {
        assert(saw_data && saw_loss && collector.unknown_loss && !collector.complete);
        assert(every_epoch_declared);
        assert(declared_epochs.size() == 3);
        assert(declared_epochs[0] + 1 == declared_epochs[1] && declared_epochs[1] + 1 == declared_epochs[2]);
        const uint64_t expected_queue_drops = 80u - (KNTWR_TIMER_WRITER_QUEUE_SLOTS - 1u);
        assert(collector.observed_loss == expected_queue_drops);
        assert(loss_totals.size() == 2 && loss_totals[0] == expected_queue_drops &&
               loss_totals[1] == expected_queue_drops);
        assert(u64(end + 104) == expected_queue_drops);
    } else if (mode == "mixedunknown" || mode == "drainedunknown") {
        const uint64_t expected_queue_drops = 80u - (KNTWR_TIMER_WRITER_QUEUE_SLOTS - 1u);
        assert(saw_data && saw_loss && collector.unknown_loss && collector.observed_loss == expected_queue_drops);
        assert(loss_totals.size() == 2 && loss_totals[0] == expected_queue_drops &&
               loss_totals[1] == expected_queue_drops);
        assert((u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) != 0 && !collector.complete);
    } else if (mode == "bypassunknown") {
        assert(saw_data && saw_loss && collector.unknown_loss && collector.observed_loss == 0);
        assert(max_bypass == 1 && loss_totals.size() == 1 && loss_totals[0] == 0);
        assert((u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) != 0 && !collector.complete);
    } else if (mode == "late") {
        assert(saw_data && saw_loss && collector.observed_loss > 0);
    } else if (mode == "doublecount") {
        assert(saw_data && saw_loss && collector.observed_loss == 1 && !collector.complete);
    } else if (mode == "encodingloss") {
        assert(!saw_data && saw_loss && collector.observed_loss == 1 && !collector.complete);
    } else if (mode == "encodingresident") {
        assert(!saw_data && saw_loss && collector.observed_loss == 2 && !collector.unknown_loss &&
               !collector.complete);
        assert(loss_totals.size() == 2 && loss_totals[0] == 1 && loss_totals[1] == 2);
    } else if (mode == "lossboundarynear") {
        assert(!saw_data && saw_loss && !collector.unknown_loss && collector.observed_loss == UINT32_MAX &&
               !collector.complete);
        assert(loss_totals.size() == 2 && loss_totals[0] == UINT32_MAX - 1u &&
               loss_totals[1] == UINT32_MAX);
    } else if (mode == "lossboundarysaturated") {
        assert(!saw_data && saw_loss && collector.unknown_loss && collector.observed_loss == UINT32_MAX &&
               !collector.complete);
        assert(loss_totals.size() == 2 && loss_totals[0] == UINT32_MAX &&
               loss_totals[1] == UINT32_MAX);
    } else if (mode == "abandon" || mode == "abandonbypass") {
        assert(!saw_data && saw_loss && collector.observed_loss == 1 && !collector.unknown_loss &&
               !collector.complete);
        assert(loss_totals.size() == 1 && loss_totals[0] == 1);
    } else if (mode == "earlydata") {
        assert(!saw_data && saw_loss && !collector.unknown_loss && !collector.complete);
        assert(every_epoch_declared && declared_epochs.size() == KNTWR_TIMER_SLOTS_PER_LANE);
        assert(declared_epochs.front() == 18 && declared_epochs.back() == 33);
        assert(collector.observed_loss == 18);
        assert(loss_totals.size() == 2 && loss_totals[0] == 17 && loss_totals[1] == 18);
        assert(u64(end + 48) == 33 && u64(end + 104) == 18);
    } else if (mode == "epochrace") {
        assert(saw_data && saw_loss && !collector.unknown_loss && !collector.complete);
        assert(every_epoch_declared && declared_epochs.size() == 3);
        assert(declared_epochs[0] + 1 == declared_epochs[1] && declared_epochs[1] + 1 == declared_epochs[2]);
        assert(collector.observed_loss == 1 && loss_totals.size() == 1 && loss_totals[0] == 1);
        assert(u64(end + 104) == 1);
    } else if (mode == "publishedretire" || mode == "tree" || mode == "treebad" || mode == "treeduplicate") {
        assert(saw_data && !saw_loss && collector.observed_loss == 0 && !collector.unknown_loss);
        assert(collector.complete && receipt.complete && !(u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE));
    } else if (mode == "laneidentity" || mode == "backwards" || mode == "slotretry" || mode == "treeaggregate") {
        assert(!saw_data && saw_loss && !collector.complete);
    } else {
        assert(saw_data || saw_loss);
        assert(saw_data || ((u16(end + 22) & KNTWR_TIMER_FRAME_INCOMPLETE) != 0 && !collector.complete));
    }
    if (!preserve) DeleteFileW(path);
    return 0;
}