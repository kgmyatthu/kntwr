#ifndef KNTWR_PROFILE_TIMER_STREAM_H
#define KNTWR_PROFILE_TIMER_STREAM_H

#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"

#include <stdint.h>

extern "C" __declspec(dllexport) __declspec(align(64)) unsigned char kntwr_timers_v9[KNTWR_TIMER_RING_BYTES];

namespace kntwr_timer_stream {

bool Start(const kntwr_config& config);
void ConfigureRoutes(const uint32_t site_routes[110], const uint32_t phase_routes[3], uint32_t tick_body_route);
bool Armed();
uint64_t BeginInvocation();
bool BeginUnjoinedObservation();
bool ObservationActive();
void NoteUnassignedBypass();
void ReportLostObservation();
void PublishOwner(kntwr_timer_snapshot_v9& snapshot);
void RetireThread();
void Stop();
void TestSetCounters(uint64_t invocation, uint64_t thread_instance);
void TestClearObservation();
uint64_t TestAllocateThreadInstance();
void TestSetSnapshotPause(void* entered, void* release);

}

#endif
