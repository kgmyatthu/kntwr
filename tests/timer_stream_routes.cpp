#include "kntwr_runtime.h"
#include "kntwr_timer_stream.h"
#include "timer_stream.h"

#include <cassert>
#include <cstdint>
#include <cstring>

namespace {
uint32_t u32(const std::uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t u64(const std::uint8_t* p) { return u32(p) | (static_cast<uint64_t>(u32(p + 4)) << 32); }

const std::uint8_t* row(const std::uint8_t* frame, size_t n, unsigned index) {
    kntwr_timer_frame_view_v9 v{};
    assert(kntwr_timer_validate_frame_v9(frame, n, &v) == KNTWR_TIMER_OK);
    return kntwr_timer_record_v9(&v, index);
}

kntwr_timer_snapshot_v9 base() {
    kntwr_timer_snapshot_v9 s{};
    s.session_id[0] = 1;
    s.producer_epoch = 1;
    s.sequence = 1;
    s.thread_id = 10;
    s.thread_instance = 1;
    s.invocation_id = 1;
    s.scope_start_qpc = 10;
    s.scope_end_qpc = 20;
    s.qpc_frequency = 10'000'000;
    s.enabled_mask = KNTWR_PROFILE;
    s.scheduling_flags = KNTWR_TIMER_STREAM;
    s.tick_body_completed = 1;
    return s;
}
}

int main() {
    static_assert(KNTWR_TIMER_ROUTE_ASYNC_OBSERVED == 0x100u,
                  "ABI9 coverage revision 1 fixes bit 8 as the AI-worker marker");
    static_assert(KNTWR_TIMER_ROUTE_PS_OBSERVER == 0x200u,
                  "ABI9 coverage revision 1 fixes bit 9 as the PS-observer marker");
    static_assert(KNTWR_TIMER_ROUTE_COLLISION_LOD == 0x400u,
                  "ABI9 coverage revision 1 fixes bit 10 as the collision-LOD marker");
    static_assert(KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED == 0x800u,
                  "ABI9 coverage revision 1 fixes bit 11 as the runtime-fallback marker");
    std::uint8_t frame[KNTWR_TIMER_FRAME_MAX_BYTES]{};

    // Measured zero is represented by a positive completed-hit count and zero duration.
    auto s = base();
    s.site_hits[0] = 1;
    size_t n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    const std::uint8_t* r = row(frame, n, 0);
    assert((u32(r + 4) & KNTWR_TIMER_CAP_REQUIRED) == KNTWR_TIMER_CAP_REQUIRED);
    assert(u32(r + 8) == (KNTWR_TIMER_ARMED_AT_START | KNTWR_TIMER_ARMED_WHOLE_SCOPE));
    assert(u64(r + 24) == 1 && u64(r + 32) == 0);
    assert(u32(r + 16) == 1 && u32(r + 20) == 1);

    // A conditional canonical route that did not run stays armed with explicit zeroes.
    s = base();
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 1);
    assert((u32(r + 4) & KNTWR_TIMER_CAP_TIMER_PRESENT) != 0);
    assert(u32(r + 8) == (KNTWR_TIMER_ARMED_AT_START | KNTWR_TIMER_ARMED_WHOLE_SCOPE));
    assert(u64(r + 24) == 0 && u64(r + 32) == 0 && u64(r + 40) == 0 && u64(r + 48) == 0);

    // Legacy BRAIN instrumentation is unavailable when the BRAIN route is not active.
    r = row(frame, n, 46);
    assert(u32(r + 4) == 0 && u32(r + 8) == 0 && u32(r + 16) == 0 && u32(r + 20) == 0);

    // Known depth/forward bypass is retained rather than mislabeled disabled or measured.
    s = base();
    s.site_bypass[2] = 3;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 2);
    assert(u64(r + 48) == 3);
    assert((u32(r + 12) & KNTWR_TIMER_QUALITY_PARTIAL) != 0);

    // Conditional owner fallback may execute a timed child whose declared route
    // was disabled for the primary path. Preserve the measured child instead of
    // erasing it behind route zero, and mark the opaque outer route explicitly.
    s = base();
    s.route_state_valid = 1;
    s.site_hits[40] = 1;
    s.site_us[40] = 9;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 40);
    assert(u32(r + 20) == 0x801u);
    assert(u64(r + 24) == 1 && u64(r + 32) == 9);
    assert((u32(r + 12) & (KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN)) ==
           (KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN));

    // Recursion accounting is valid and cannot exceed completed hits.
    s = base();
    s.site_hits[18] = 2;
    s.site_recursive[18] = 1;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 18);
    assert(u64(r + 24) == 2 && u64(r + 56) == 1);
    assert((u32(r + 4) & KNTWR_TIMER_CAP_RECURSION_VALID) != 0);

    // Shared mechanism witnesses cover every registered ordinary-site family.
    s = base();
    s.site_hits[40] = 1; s.site_us[40] = 4; // stock synchronous AI route family
    s.enabled_mask |= KNTWR_BRAIN;
    s.site_hits[46] = 1; s.site_us[46] = 5; // BRAIN family
    s.collision_census = 1;
    s.site_hits[106] = 1; s.site_us[106] = 6; // collision-census family
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 40);
    assert(u64(r + 24) == 1 && u64(r + 32) == 4 && u32(r + 16) == 2);
    r = row(frame, n, 46);
    assert(u64(r + 24) == 1 && u64(r + 32) == 5 && u32(r + 16) == 3);
    r = row(frame, n, 106);
    assert(u64(r + 24) == 1 && u64(r + 32) == 6 && u32(r + 16) == 4);

    // Explicit loss is distinct from a completed zero-duration measurement.
    s.site_lost[106] = 2;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 106);
    assert(u64(r + 40) == 2 && (u32(r + 12) & KNTWR_TIMER_QUALITY_PARTIAL));

    // Phase/body rows are explicit and retain hit counts; disabled routes remain rows, not omissions.
    s = base();
    s.phase_hits[1] = 1;
    s.phase_us[1] = 7;
    s.tick_body_us = 9;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    r = row(frame, n, 111);
    assert(u64(r + 24) == 1 && u64(r + 32) == 7);
    assert(u32(r + 20) == 22); // phase 257 is ballistics
    r = row(frame, n, 112);
    assert(u32(r + 20) == 21); // phase 258 is path
    r = row(frame, n, 113);
    assert(u64(r + 24) == 1 && u64(r + 32) == 9);

    // A worker without a proven owner association is valid only as UNJOINED, and owner-only rows stay unavailable.
    s = base();
    s.invocation_id = 0;
    s.frame_flags = KNTWR_TIMER_FRAME_UNJOINED;
    s.executing_worker = 1;
    s.site_hits[40] = 1;
    s.site_us[40] = 3;
    n = kntwr_timer_encode_data_v9(&s, frame, sizeof frame);
    assert(n == KNTWR_TIMER_FRAME_CURRENT_BYTES);
    kntwr_timer_frame_view_v9 unjoined{};
    assert(kntwr_timer_validate_frame_v9(frame, n, &unjoined) == KNTWR_TIMER_OK);
    assert(unjoined.invocation_id == 0 && (unjoined.frame_flags & KNTWR_TIMER_FRAME_UNJOINED));
    r = row(frame, n, 41);
    assert(u32(r + 4) != 0 && u32(r + 8) == (KNTWR_TIMER_ARMED_AT_START | KNTWR_TIMER_ARMED_WHOLE_SCOPE));
    assert(u64(r + 24) == 0 && u64(r + 32) == 0);
    for (unsigned index = 110; index < KNTWR_TIMER_RECORD_COUNT; ++index) {
        r = row(frame, n, index);
        assert(u32(r + 4) == 0 && u32(r + 8) == 0 && u64(r + 24) == 0 && u64(r + 32) == 0);
    }
    s.frame_flags = 0;
    assert(kntwr_timer_encode_data_v9(&s, frame, sizeof frame) == 0);

    // A disarmed declaration may retain route provenance, but it cannot advertise ordinary arming.
    s = base();
    s.scheduling_flags &= ~KNTWR_TIMER_STREAM;
    s.route_state_valid = 1;
    for (auto& route : s.site_route) route = 1;
    n = kntwr_timer_encode_status_v9(&s, frame, sizeof frame);
    r = row(frame, n, 5);
    assert(u32(r + 4) == 0 && u32(r + 8) == 0 && u32(r + 20) == 0);

    // STATUS is declaration-only: invocation/thread identities and W are zero.
    n = kntwr_timer_encode_status_v9(&s, frame, sizeof frame);
    kntwr_timer_frame_view_v9 v{};
    assert(kntwr_timer_validate_frame_v9(frame, n, &v) == KNTWR_TIMER_OK);
    assert(v.frame_type == KNTWR_TIMER_FRAME_STATUS && v.thread_id == 0 && v.thread_instance == 0 && v.invocation_id == 0);
    r = kntwr_timer_record_v9(&v, 0);
    assert((u32(r + 8) & KNTWR_TIMER_ARMED_WHOLE_SCOPE) == 0);
    assert(u64(r + 24) == 0 && u64(r + 32) == 0);

    kntwr_config config{};
    config.enabled_mask = KNTWR_PROFILE;
    config.scheduling_flags = KNTWR_TIMER_STREAM;
    assert(kntwr_timer_stream::Start(config));
    const uint64_t retained = kntwr_timer_stream::BeginInvocation();
    assert(retained != 0);
    auto nested = base();
    nested.invocation_id = 0;
    nested.frame_flags = KNTWR_TIMER_FRAME_UNJOINED;
    kntwr_timer_stream::PublishOwner(nested);
    assert(kntwr_timer_stream::ObservationActive() && u32(kntwr_timers_v9 + 64) == 1);
    auto owner = base();
    owner.invocation_id = retained;
    kntwr_timer_stream::PublishOwner(owner);
    assert(!kntwr_timer_stream::ObservationActive());
    const auto* lane = kntwr_timers_v9 + KNTWR_TIMER_DIRECTORY_BYTES;
    assert(u64(lane + 24) == 1);
    kntwr_timer_stream::Stop();
    return 0;
}
