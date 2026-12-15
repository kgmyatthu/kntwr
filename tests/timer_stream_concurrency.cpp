#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"
#include "../src/profile/timer_stream.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <climits>
#include <cstdint>
#include <cstring>
#include <vector>
#include <windows.h>

namespace {
uint16_t u16(const std::uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t u32(const std::uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t u64(const std::uint8_t* p) { return u32(p) | (static_cast<uint64_t>(u32(p + 4)) << 32); }

kntwr_timer_snapshot_v9 make_snapshot(uint64_t invocation) {
    kntwr_timer_snapshot_v9 s{};
    s.thread_id = GetCurrentThreadId();
    s.invocation_id = invocation;
    s.scope_start_qpc = 100;
    s.scope_end_qpc = 200;
    s.site_hits[18] = 1;
    s.site_us[18] = 5;
    s.tick_body_completed = 1;
    s.tick_body_us = 5;
    return s;
}

struct WaveContext {
    HANDLE start;
    volatile LONG* ready;
    uint64_t ids[2];
    bool publish_unjoined;
};

DWORD WINAPI wave_worker(void* raw) {
    auto* c = static_cast<WaveContext*>(raw);
    InterlockedIncrement(c->ready);
    assert(WaitForSingleObject(c->start, 5000) == WAIT_OBJECT_0);
    for (unsigned i = 0; i < 2; ++i) {
        c->ids[i] = kntwr_timer_stream::BeginInvocation();
        assert(c->ids[i] != 0);
        assert(kntwr_timer_stream::BeginInvocation() == 0); // a thread cannot overlap its own observation
        auto s = make_snapshot(c->ids[i]);
        kntwr_timer_stream::PublishOwner(s);
    }
    if (c->publish_unjoined) {
        auto s = make_snapshot(0);
        s.frame_flags = KNTWR_TIMER_FRAME_UNJOINED;
        kntwr_timer_stream::PublishOwner(s);
    }
    kntwr_timer_stream::RetireThread();
    return 0;
}

struct StopContext {
    HANDLE begun;
    HANDLE release;
    uint64_t invocation;
};

DWORD WINAPI stopped_worker(void* raw) {
    auto* c = static_cast<StopContext*>(raw);
    c->invocation = kntwr_timer_stream::BeginInvocation();
    assert(c->invocation != 0 && kntwr_timer_stream::BeginInvocation() == 0);
    SetEvent(c->begun);
    assert(WaitForSingleObject(c->release, 5000) == WAIT_OBJECT_0);
    auto s = make_snapshot(c->invocation);
    kntwr_timer_stream::PublishOwner(s);
    kntwr_timer_stream::RetireThread();
    return 0;
}

struct ExhaustContext { uint64_t first; uint64_t second; };
DWORD WINAPI exhaust_worker(void* raw) {
    auto* c = static_cast<ExhaustContext*>(raw);
    c->first = kntwr_timer_stream::BeginInvocation();
    assert(c->first != 0);
    auto s = make_snapshot(c->first);
    kntwr_timer_stream::PublishOwner(s);
    c->second = kntwr_timer_stream::BeginInvocation();
    assert(c->second == 0);
    return 0;
}
struct AdmissionContext { uint64_t invocation; };
DWORD WINAPI admission_worker(void* raw) {
    auto* c = static_cast<AdmissionContext*>(raw);
    c->invocation = kntwr_timer_stream::BeginInvocation();
    return 0;
}
struct WorkerAdmissionContext { bool admitted; };
DWORD WINAPI worker_admission_loss_worker(void* raw) {
    auto* c=static_cast<WorkerAdmissionContext*>(raw);
    c->admitted=kntwr_timer_stream::BeginUnjoinedObservation();
    if(!c->admitted) kntwr_timer_stream::ReportLostObservation();
    return 0;
}
struct ReusedTidContext { uint32_t reported_tid; uint64_t invocation; };
DWORD WINAPI reused_tid_worker(void* raw) {
    auto* c=static_cast<ReusedTidContext*>(raw);
    c->invocation=kntwr_timer_stream::BeginInvocation();
    assert(c->invocation!=0);
    auto s=make_snapshot(c->invocation);
    s.thread_id=c->reported_tid;
    kntwr_timer_stream::PublishOwner(s);
    kntwr_timer_stream::RetireThread();
    return 0;
}

struct PendingBypassContext { HANDLE entered; HANDLE release; };
DWORD WINAPI pending_bypass_worker(void* raw) {
    auto* c=static_cast<PendingBypassContext*>(raw);
    kntwr_timer_stream::NoteUnassignedBypass();
    if(c->entered) SetEvent(c->entered);
    if(c->release) assert(WaitForSingleObject(c->release,5000)==WAIT_OBJECT_0);
    kntwr_timer_stream::RetireThread();
    return 0;
}

struct ExhaustedBypassContext {
    bool admitted;
    bool publication_finished;
    uint32_t after_publish;
    uint32_t after_retire;
};
DWORD WINAPI claim_and_retire_worker(void*) {
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    assert(invocation!=0);
    auto snapshot=make_snapshot(invocation);
    kntwr_timer_stream::PublishOwner(snapshot);
    kntwr_timer_stream::RetireThread();
    return 0;
}
DWORD WINAPI exhausted_bypass_worker(void* raw) {
    auto* context=static_cast<ExhaustedBypassContext*>(raw);
    context->admitted=kntwr_timer_stream::BeginUnjoinedObservation();
    assert(context->admitted);
    kntwr_timer_stream::NoteUnassignedBypass();
    auto snapshot=make_snapshot(0);
    snapshot.frame_flags=KNTWR_TIMER_FRAME_UNJOINED;
    kntwr_timer_stream::PublishOwner(snapshot);
    context->publication_finished=!kntwr_timer_stream::ObservationActive();
    context->after_publish=u32(kntwr_timers_v9+64);
    kntwr_timer_stream::RetireThread();
    context->after_retire=u32(kntwr_timers_v9+64);
    return 0;
}

void verify_pre_admission_bypass(const kntwr_config& config) {
    assert(kntwr_timer_stream::Start(config));
    kntwr_timer_stream::NoteUnassignedBypass();
    const uint64_t invocation=kntwr_timer_stream::BeginInvocation();
    assert(invocation!=0);
    auto snapshot=make_snapshot(invocation);
    kntwr_timer_stream::PublishOwner(snapshot);
    bool found=false;
    for(unsigned lane=1;lane<KNTWR_TIMER_LANES;++lane) {
        const auto* base=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published=u64(base+24);
        const uint64_t first=published>KNTWR_TIMER_SLOTS_PER_LANE ? published-KNTWR_TIMER_SLOTS_PER_LANE+1 : 1;
        for(uint64_t sequence=first;sequence<=published;++sequence) {
            const auto* frame=base+64+((sequence-1)%KNTWR_TIMER_SLOTS_PER_LANE)*KNTWR_TIMER_SLOT_STRIDE+16;
            if(u16(frame+20)!=KNTWR_TIMER_FRAME_DATA || u64(frame+72)!=invocation) continue;
            assert(u64(frame+112)==1);
            found=true;
        }
    }
    assert(found);
    kntwr_timer_stream::RetireThread();
    kntwr_timer_stream::Stop();
}

void verify_pending_bypass_retirement(const kntwr_config& config,bool stop_first) {
    assert(kntwr_timer_stream::Start(config));
    PendingBypassContext context{CreateEventW(nullptr,TRUE,FALSE,nullptr),
                                 stop_first ? CreateEventW(nullptr,TRUE,FALSE,nullptr) : nullptr};
    assert(context.entered && (!stop_first || context.release));
    HANDLE thread=CreateThread(nullptr,0,pending_bypass_worker,&context,0,nullptr);
    assert(thread && WaitForSingleObject(context.entered,5000)==WAIT_OBJECT_0);
    if(stop_first) {
        kntwr_timer_stream::Stop();
        SetEvent(context.release);
    }
    assert(WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
    assert(u32(kntwr_timers_v9+64)==1);
    assert((u32(kntwr_timers_v9+68)&1u)!=0);
    if(!stop_first) kntwr_timer_stream::Stop();
    CloseHandle(thread); CloseHandle(context.entered);
    if(context.release) CloseHandle(context.release);
}

void verify_exhausted_bypass_retirement(const kntwr_config& config) {
    assert(kntwr_timer_stream::Start(config));
    for(unsigned lane=1;lane<KNTWR_TIMER_LANES;++lane) {
        HANDLE thread=CreateThread(nullptr,0,claim_and_retire_worker,nullptr,0,nullptr);
        assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        CloseHandle(thread);
    }
    ExhaustedBypassContext context{};
    HANDLE thread=CreateThread(nullptr,0,exhausted_bypass_worker,&context,0,nullptr);
    assert(thread && WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
    CloseHandle(thread);
    assert(context.admitted && context.publication_finished);
    assert(context.after_publish==1);
    assert(context.after_retire==1);
    kntwr_timer_stream::Stop();
}
}

int main(int argc,char** argv) {
    kntwr_config config{};
    config.enabled_mask = KNTWR_PROFILE;
    config.scheduling_flags = KNTWR_TIMER_STREAM;
    if(argc==2 && std::strcmp(argv[1],"preadmission")==0) {
        verify_pre_admission_bypass(config);
        return 0;
    }
    if(argc==2 && std::strcmp(argv[1],"bypass-retire")==0) {
        verify_pending_bypass_retirement(config,false);
        return 0;
    }
    if(argc==2 && std::strcmp(argv[1],"bypass-stop")==0) {
        verify_pending_bypass_retirement(config,true);
        return 0;
    }
    if(argc==2 && std::strcmp(argv[1],"bypass-exhaust-retire")==0) {
        verify_exhausted_bypass_retirement(config);
        return 0;
    }
    if(argc==2 && std::strcmp(argv[1],"worker-stop-admission")==0) {
        assert(kntwr_timer_stream::Start(config));
        HANDLE entered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        HANDLE release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        assert(entered && release);
        kntwr_timer_stream::TestSetSnapshotPause(entered,release);
        WorkerAdmissionContext context{};
        HANDLE thread=CreateThread(nullptr,0,worker_admission_loss_worker,&context,0,nullptr);
        assert(thread && WaitForSingleObject(entered,5000)==WAIT_OBJECT_0);
        kntwr_timer_stream::Stop();
        SetEvent(release);
        assert(WaitForSingleObject(thread,5000)==WAIT_OBJECT_0);
        kntwr_timer_stream::TestSetSnapshotPause(nullptr,nullptr);
        assert(!context.admitted);
        assert(u32(kntwr_timers_v9+64)==1);
        CloseHandle(thread); CloseHandle(entered); CloseHandle(release);
        return 0;
    }
    if(argc==2 && std::strcmp(argv[1],"tidreuse")==0) {
        assert(kntwr_timer_stream::Start(config));
        ReusedTidContext firstReuse{0x1234u,0},secondReuse{0x1234u,0};
        HANDLE firstReuseThread=CreateThread(nullptr,0,reused_tid_worker,&firstReuse,0,nullptr);
        assert(firstReuseThread && WaitForSingleObject(firstReuseThread,5000)==WAIT_OBJECT_0);
        CloseHandle(firstReuseThread);
        HANDLE secondReuseThread=CreateThread(nullptr,0,reused_tid_worker,&secondReuse,0,nullptr);
        assert(secondReuseThread && WaitForSingleObject(secondReuseThread,5000)==WAIT_OBJECT_0);
        CloseHandle(secondReuseThread);
        uint64_t reusedInstances[2]={}; unsigned reusedCount=0;
        for(unsigned lane=1;lane<KNTWR_TIMER_LANES;++lane) {
            const auto* h=kntwr_timers_v9+KNTWR_TIMER_DIRECTORY_BYTES+lane*KNTWR_TIMER_LANE_STRIDE;
            if(u32(h+8)!=0x1234u) continue;
            assert(u32(h+4)==3 && reusedCount<2);
            reusedInstances[reusedCount++]=u64(h+16);
        }
        assert(reusedCount==2 && reusedInstances[0] && reusedInstances[1] &&
               reusedInstances[0]!=reusedInstances[1] && firstReuse.invocation!=secondReuse.invocation);
        kntwr_timer_stream::Stop();
        return 0;
    }
    assert(argc==1);
    assert(kntwr_timer_stream::Start(config));

    StopContext stop{CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr), 0};
    assert(stop.begun && stop.release);
    HANDLE stopped = CreateThread(nullptr, 0, stopped_worker, &stop, 0, nullptr);
    assert(stopped && WaitForSingleObject(stop.begun, 5000) == WAIT_OBJECT_0);
    kntwr_timer_stream::Stop();
    assert(!kntwr_timer_stream::Armed() && kntwr_timer_stream::BeginInvocation() == 0);
    SetEvent(stop.release);
    assert(WaitForSingleObject(stopped, 5000) == WAIT_OBJECT_0);
    CloseHandle(stopped); CloseHandle(stop.begun); CloseHandle(stop.release);

    assert(kntwr_timer_stream::Start(config));
    HANDLE start = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    assert(start);
    volatile LONG ready = 0;
    std::array<WaveContext, 6> contexts{};
    std::array<HANDLE, 6> threads{};
    std::vector<uint64_t> ids{stop.invocation};
    for (unsigned i = 0; i < threads.size(); ++i) {
        contexts[i] = WaveContext{start, &ready, {}, i == 0};
        threads[i] = CreateThread(nullptr, 0, wave_worker, &contexts[i], 0, nullptr);
        assert(threads[i]);
    }
    while (ready != 6) Sleep(0);
    SetEvent(start);
    assert(WaitForMultipleObjects(static_cast<DWORD>(threads.size()), threads.data(), TRUE, 10000) == WAIT_OBJECT_0);
    for (unsigned i = 0; i < threads.size(); ++i) {
        CloseHandle(threads[i]);
        ids.push_back(contexts[i].ids[0]);
        ids.push_back(contexts[i].ids[1]);
    }
    CloseHandle(start);

    std::array<uint64_t, 7> instances{};
    for (unsigned lane = 1; lane < KNTWR_TIMER_LANES; ++lane) {
        const auto* h = kntwr_timers_v9 + KNTWR_TIMER_DIRECTORY_BYTES + lane * KNTWR_TIMER_LANE_STRIDE;
        assert(u32(h + 4) == 3);
        instances[lane - 1] = u64(h + 16);
        assert(instances[lane - 1] != 0);
    }
    std::sort(instances.begin(), instances.end());
    for (size_t i = 0; i < instances.size(); ++i) assert(instances[i] == i + 1);
    std::sort(ids.begin(), ids.end());
    assert(std::adjacent_find(ids.begin(), ids.end()) == ids.end());
    for (size_t i = 0; i < ids.size(); ++i) assert(ids[i] == i + 1);

    ExhaustContext exhausted{};
    HANDLE extra = CreateThread(nullptr, 0, exhaust_worker, &exhausted, 0, nullptr);
    assert(extra && WaitForSingleObject(extra, 5000) == WAIT_OBJECT_0);
    CloseHandle(extra);
    assert(exhausted.first == ids.size() + 1 && exhausted.second == 0);
    assert(u32(kntwr_timers_v9 + 64) == 1);
    assert((u32(kntwr_timers_v9 + 68) & 1) != 0);

    bool found_stopped = false, found_unjoined = false;
    for (unsigned lane = 1; lane < KNTWR_TIMER_LANES; ++lane) {
        const auto* base = kntwr_timers_v9 + KNTWR_TIMER_DIRECTORY_BYTES + lane * KNTWR_TIMER_LANE_STRIDE;
        const uint64_t published = u64(base + 24);
        const uint64_t first_sequence = published > KNTWR_TIMER_SLOTS_PER_LANE
            ? published - KNTWR_TIMER_SLOTS_PER_LANE + 1 : 1;
        for (uint64_t sequence = first_sequence; sequence <= published; ++sequence) {
            const auto* slot = base + 64 + ((sequence - 1) % KNTWR_TIMER_SLOTS_PER_LANE) * KNTWR_TIMER_SLOT_STRIDE;
            const auto* frame = slot + 16;
            if (u16(frame + 20) != KNTWR_TIMER_FRAME_DATA) continue;
            if (u64(frame + 72) == stop.invocation) {
                assert(u64(frame + 48) == 1);
                found_stopped = true;
            }
            if (u64(frame + 72) == 0 && (u16(frame + 22) & KNTWR_TIMER_FRAME_UNJOINED)) found_unjoined = true;
        }
    }
    assert(found_stopped && found_unjoined);
    kntwr_timer_stream::Stop();

    assert(kntwr_timer_stream::Start(config));
    HANDLE admission_entered=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    HANDLE admission_release=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    assert(admission_entered && admission_release);
    kntwr_timer_stream::TestSetSnapshotPause(admission_entered,admission_release);
    AdmissionContext admission{};
    HANDLE admission_thread=CreateThread(nullptr,0,admission_worker,&admission,0,nullptr);
    assert(admission_thread && WaitForSingleObject(admission_entered,5000)==WAIT_OBJECT_0);
    kntwr_timer_stream::Stop();
    SetEvent(admission_release);
    assert(WaitForSingleObject(admission_thread,5000)==WAIT_OBJECT_0);
    assert(admission.invocation==0);
    kntwr_timer_stream::TestSetSnapshotPause(nullptr,nullptr);
    CloseHandle(admission_thread); CloseHandle(admission_entered); CloseHandle(admission_release);
    assert(u32(kntwr_timers_v9+64)==2);

    assert(kntwr_timer_stream::Start(config));
    kntwr_timer_stream::TestSetCounters(static_cast<uint64_t>(LLONG_MAX)-1,static_cast<uint64_t>(LLONG_MAX));
    const uint64_t lastInvocation=kntwr_timer_stream::BeginInvocation();
    assert(lastInvocation==static_cast<uint64_t>(LLONG_MAX));
    kntwr_timer_stream::TestClearObservation();
    assert(kntwr_timer_stream::BeginInvocation()==0 && !kntwr_timer_stream::Armed());
    assert(kntwr_timer_stream::TestAllocateThreadInstance()==0);
    assert((u32(kntwr_timers_v9+68)&1)!=0);
    kntwr_timer_stream::Stop();
    return 0;
}
