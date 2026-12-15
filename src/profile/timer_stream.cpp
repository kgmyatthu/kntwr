#include "kntwr_timer_stream.h"
#include "kntwr_runtime.h"
#include "timer_stream.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <climits>
#include <cstring>

namespace {
constexpr uint32_t kCoverageRevision = 1;
constexpr uint32_t kClockQpc = 1;
static_assert(KNTWR_TIMER_RECORD_COUNT + (KNTWR_TIMER_CALL_NODE_MAX_COUNT + 3) / 4 == KNTWR_TIMER_RECORD_MAX_COUNT);
static_assert(KNTWR_TIMER_FRAME_HEADER_BYTES + KNTWR_TIMER_RECORD_MAX_COUNT * KNTWR_TIMER_RECORD_BYTES <= KNTWR_TIMER_FRAME_MAX_BYTES);

void put16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}
void put32(uint8_t* p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
void put64(uint8_t* p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
uint16_t get16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t get32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t get64(const uint8_t* p) { return get32(p) | (static_cast<uint64_t>(get32(p + 4)) << 32); }

uint32_t coverage_id(uint16_t site) {
    if (site <= 39 || (site >= 95 && site <= 105)) return 1;
    if (site >= 40 && site <= 45) return 2;
    if (site >= 46 && site <= 94) return 3;
    if (site >= 106 && site <= 109) return 4;
    if (site >= 256 && site <= 258) return 5;
    return site == 259 ? 6u : 0u;
}

bool ordinary_armed(const kntwr_timer_snapshot_v9& s, uint16_t site) {
    if (!(s.scheduling_flags & KNTWR_TIMER_STREAM) || !(s.enabled_mask & KNTWR_PROFILE)) return false;
    if (site <= 39 || (site >= 95 && site <= 105)) return true;
    if (site >= 40 && site <= 45) return (s.enabled_mask & KNTWR_AI_ASYNC2) == 0;
    if (site >= 46 && site <= 94)
        return (s.enabled_mask & KNTWR_BRAIN) != 0 && (s.enabled_mask & KNTWR_BRAIN2) == 0 &&
               (s.scheduling_flags & KNTWR_BATTLE_DOD) == 0;
    if (site >= 106 && site <= 109) return s.collision_census != 0;
    return false;
}

void write_header(const kntwr_timer_snapshot_v9& s, uint16_t type, uint16_t flags, uint32_t thread_id,
                  uint64_t thread_instance, uint64_t invocation_id, uint16_t tree_rows, uint8_t* out) {
    std::memset(out, 0, KNTWR_TIMER_FRAME_HEADER_BYTES);
    std::memcpy(out, "KNTWTM9", 7);
    put16(out + 8, KNTWR_TIMER_STREAM_ABI_MAJOR);
    put16(out + 10, tree_rows ? 1u : KNTWR_TIMER_STREAM_ABI_MINOR);
    put16(out + 12, KNTWR_TIMER_FRAME_HEADER_BYTES);
    put16(out + 14, KNTWR_TIMER_RECORD_BYTES);
    put32(out + 16, KNTWR_TIMER_FRAME_CURRENT_BYTES + tree_rows * KNTWR_TIMER_RECORD_BYTES);
    put16(out + 20, type);
    put16(out + 22, flags);
    put64(out + 24, s.sequence);
    std::memcpy(out + 32, s.session_id, 16);
    put64(out + 48, s.producer_epoch);
    put32(out + 56, s.clock_id ? s.clock_id : kClockQpc);
    put32(out + 60, thread_id);
    put64(out + 64, thread_instance);
    put64(out + 72, invocation_id);
    put64(out + 80, type == KNTWR_TIMER_FRAME_STATUS ? 0 : s.scope_start_qpc);
    put64(out + 88, type == KNTWR_TIMER_FRAME_STATUS ? 0 : s.scope_end_qpc);
    put64(out + 96, s.qpc_frequency);
    put64(out + 104, s.dropped_frames_total);
    put64(out + 112, s.unassigned_bypass_total);
    put16(out + 120, static_cast<uint16_t>(KNTWR_TIMER_RECORD_COUNT + tree_rows));
    put16(out + 122, kCoverageRevision);
}

void write_record(uint8_t* p, uint16_t site, uint8_t metric, uint32_t capability, uint32_t arming,
                  uint32_t quality, uint32_t coverage, uint32_t route, uint64_t hits, uint64_t us,
                  uint64_t lost, uint64_t bypass, uint64_t recursion, uint64_t overlap) {
    std::memset(p, 0, KNTWR_TIMER_RECORD_BYTES);
    put16(p, site);
    p[2] = metric;
    put32(p + 4, capability);
    put32(p + 8, arming);
    put32(p + 12, quality);
    put32(p + 16, coverage);
    put32(p + 20, route);
    put64(p + 24, hits);
    put64(p + 32, us);
    put64(p + 40, lost);
    put64(p + 48, bypass);
    put64(p + 56, recursion);
    put64(p + 64, overlap);
}

size_t encode(const kntwr_timer_snapshot_v9* snapshot, uint16_t type, uint8_t* out, size_t capacity) {
    if (!snapshot || !out || capacity < KNTWR_TIMER_FRAME_CURRENT_BYTES || snapshot->producer_epoch == 0 ||
        snapshot->qpc_frequency == 0) return 0;
    const bool status = type == KNTWR_TIMER_FRAME_STATUS;
    const bool tree_requested = !status && (snapshot->call_nodes || snapshot->call_node_count);
    const bool tree_valid = snapshot->call_nodes && snapshot->call_node_count &&
                            snapshot->call_node_count <= KNTWR_TIMER_CALL_NODE_MAX_COUNT;
    const uint16_t tree_rows = tree_requested ? static_cast<uint16_t>(tree_valid ? (snapshot->call_node_count + 3) / 4 : 1) : 0;
    const size_t frame_bytes = KNTWR_TIMER_FRAME_CURRENT_BYTES + tree_rows * KNTWR_TIMER_RECORD_BYTES;
    if (capacity < frame_bytes) return 0;
    const bool unjoined = (snapshot->frame_flags & KNTWR_TIMER_FRAME_UNJOINED) != 0;
    if (!status && (snapshot->thread_id == 0 || snapshot->thread_instance == 0 ||
                    (snapshot->invocation_id == 0 && !unjoined) ||
                    (snapshot->invocation_id != 0 && unjoined) ||
                    snapshot->scope_start_qpc > LLONG_MAX || snapshot->scope_end_qpc > LLONG_MAX ||
                    snapshot->scope_end_qpc < snapshot->scope_start_qpc)) return 0;
    write_header(*snapshot, type, status ? 0u : static_cast<uint16_t>(snapshot->frame_flags),
                 status ? 0u : snapshot->thread_id, status ? 0u : snapshot->thread_instance,
                 status ? 0u : snapshot->invocation_id, tree_rows, out);
    uint8_t* p = out + KNTWR_TIMER_FRAME_HEADER_BYTES;
    const uint32_t capability = KNTWR_TIMER_CAP_REQUIRED | KNTWR_TIMER_CAP_RECURSION_VALID;
    for (uint16_t site = 0; site < 110; ++site, p += KNTWR_TIMER_RECORD_BYTES) {
        const bool enabled = (snapshot->scheduling_flags & KNTWR_TIMER_STREAM) != 0 &&
                             (snapshot->enabled_mask & KNTWR_PROFILE) != 0;
        const bool observed = snapshot->site_hits[site] || snapshot->site_lost[site] ||
                              snapshot->site_bypass[site] || snapshot->site_recursive[site];
        const bool worker_eligible = site >= 40 && site <= 45;
        uint32_t route = snapshot->route_state_valid ? snapshot->site_route[site] : 1u;
        const bool fallback_observed = !status && !snapshot->executing_worker &&
                                       snapshot->route_state_valid && route == 0 && observed;
        if (fallback_observed) route = KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED | 1u;
        const bool armed = enabled && (snapshot->route_state_valid ? route != 0
                                                                   : ordinary_armed(*snapshot, site)) &&
                           (!snapshot->executing_worker || worker_eligible || observed);
        uint32_t cap = armed ? capability : 0u;
        uint32_t arm = armed ? KNTWR_TIMER_ARMED_AT_START : 0u;
        if (armed && !status) arm |= KNTWR_TIMER_ARMED_WHOLE_SCOPE;
        uint32_t quality = (!status && armed) ? snapshot->site_quality[site] : 0u;
        if (fallback_observed)
            quality |= KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN;
        const uint64_t lost = (!status && armed) ? snapshot->site_lost[site] : 0;
        const uint64_t bypass = (!status && armed) ? snapshot->site_bypass[site] : 0;
        if (lost || bypass) quality |= KNTWR_TIMER_QUALITY_PARTIAL;
        write_record(p, site, KNTWR_TIMER_METRIC_INCLUSIVE_WALL, cap, arm, quality,
                     armed ? coverage_id(site) : 0u, armed ? route : 0u,
                     (!status && armed) ? snapshot->site_hits[site] : 0,
                     (!status && armed) ? snapshot->site_us[site] : 0,
                     lost, bypass, (!status && armed) ? snapshot->site_recursive[site] : 0, 0);
    }
    for (uint16_t phase = 0; phase < 3; ++phase, p += KNTWR_TIMER_RECORD_BYTES) {
        static const uint32_t default_phase_routes[3] = {20u, 22u, 21u};
        const uint32_t route = snapshot->route_state_valid ? snapshot->phase_route[phase] : default_phase_routes[phase];
        const bool armed = !snapshot->executing_worker && route != 0 && (snapshot->scheduling_flags & KNTWR_TIMER_STREAM) != 0 &&
                           (snapshot->enabled_mask & KNTWR_PROFILE) != 0;
        uint32_t arm = armed ? KNTWR_TIMER_ARMED_AT_START : 0u;
        if (armed && !status) arm |= KNTWR_TIMER_ARMED_WHOLE_SCOPE;
        const uint64_t lost = (!status && armed) ? snapshot->phase_lost[phase] : 0;
        const uint32_t quality = (!status && armed) ? snapshot->phase_quality[phase] : 0u;
        write_record(p, static_cast<uint16_t>(256 + phase), KNTWR_TIMER_METRIC_PHASE,
                     armed ? capability : 0u, arm, quality | (lost ? KNTWR_TIMER_QUALITY_PARTIAL : 0u),
                     armed ? 5u : 0u, armed ? route : 0u,
                     (!status && armed) ? snapshot->phase_hits[phase] : 0,
                     (!status && armed) ? snapshot->phase_us[phase] : 0,
                     lost, 0, 0, 0);
    }
    {
        const uint32_t route = snapshot->route_state_valid ? snapshot->tick_body_route : 1u;
        const bool armed = !snapshot->executing_worker && route != 0 && (snapshot->scheduling_flags & KNTWR_TIMER_STREAM) != 0 &&
                           (snapshot->enabled_mask & KNTWR_PROFILE) != 0;
        uint32_t arm = armed ? KNTWR_TIMER_ARMED_AT_START : 0u;
        if (armed && !status) arm |= KNTWR_TIMER_ARMED_WHOLE_SCOPE;
        const uint64_t lost = (!status && armed) ? snapshot->tick_body_lost : 0;
        const uint32_t quality = (!status && armed) ? snapshot->tick_body_quality : 0u;
        write_record(p, 259, KNTWR_TIMER_METRIC_TICK_BODY, armed ? capability : 0u, arm,
                     quality | (lost ? KNTWR_TIMER_QUALITY_PARTIAL : 0u), armed ? 6u : 0u, armed ? route : 0u,
                     (!status && armed) ? snapshot->tick_body_completed : 0,
                     (!status && armed) ? snapshot->tick_body_us : 0,
                     lost, 0, 0, 0);
    }
    p += KNTWR_TIMER_RECORD_BYTES;
    for (uint16_t row = 0; row < tree_rows; ++row, p += KNTWR_TIMER_RECORD_BYTES) {
        std::memset(p, 0, KNTWR_TIMER_RECORD_BYTES);
        put16(p, static_cast<uint16_t>(512 + row));
        p[2] = KNTWR_TIMER_METRIC_CALL_NODE;
        // A zero-count row reports invalid tree input without discarding valid aggregate timers.
        if (!tree_valid) continue;
        const uint32_t first = row * 4u;
        p[3] = static_cast<uint8_t>((snapshot->call_node_count - first) < 4 ? snapshot->call_node_count - first : 4);
        for (uint8_t i = 0; i < p[3]; ++i) {
            const kntwr_timer_call_node_v9& node = snapshot->call_nodes[first + i];
            uint8_t* encoded = p + 8 + i * 16;
            put16(encoded, node.parent);
            encoded[2] = node.site;
            encoded[3] = node.flags;
            put32(encoded + 4, node.hits);
            bool measured = !(node.flags & (KNTWR_TIMER_CALL_NODE_OPEN | KNTWR_TIMER_CALL_NODE_CLOCK_INVALID |
                                            KNTWR_TIMER_CALL_NODE_SATURATED));
            if (node.site < 113) {
                const uint8_t* site_row = out + KNTWR_TIMER_FRAME_HEADER_BYTES + node.site * KNTWR_TIMER_RECORD_BYTES;
                measured = measured && (get32(site_row + 8) & KNTWR_TIMER_ARMED_WHOLE_SCOPE) &&
                           !get32(site_row + 12) && !get64(site_row + 40) && !get64(site_row + 48);
            }
            put32(encoded + 8, measured ? node.inclusive_wall_us : 0);
            put32(encoded + 12, node.refused_direct_entries);
        }
    }
    return frame_bytes;
}
}

extern "C" __declspec(noinline) size_t __cdecl kntwr_timer_encode_impl_v9(
    const kntwr_timer_snapshot_v9* snapshot, uint32_t type, uint8_t* out, size_t capacity) {
    return encode(snapshot, static_cast<uint16_t>(type), out, capacity);
}

#if defined(_M_IX86)
extern "C" __declspec(naked) size_t kntwr_timer_encode_data_v9(
    const kntwr_timer_snapshot_v9*, uint8_t*, size_t) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        push dword ptr [ebp + 16]
        push dword ptr [ebp + 12]
        push KNTWR_TIMER_FRAME_DATA
        push dword ptr [ebp + 8]
        call kntwr_timer_encode_impl_v9
        add esp, 16
        fxrstor [esp]
        mov esp, ebp
        pop ebp
        ret
    }
}

extern "C" __declspec(naked) size_t kntwr_timer_encode_status_v9(
    const kntwr_timer_snapshot_v9*, uint8_t*, size_t) {
    __asm {
        push ebp
        mov ebp, esp
        sub esp, 528
        and esp, -16
        fxsave [esp]
        push dword ptr [ebp + 16]
        push dword ptr [ebp + 12]
        push KNTWR_TIMER_FRAME_STATUS
        push dword ptr [ebp + 8]
        call kntwr_timer_encode_impl_v9
        add esp, 16
        fxrstor [esp]
        mov esp, ebp
        pop ebp
        ret
    }
}
#else
extern "C" size_t kntwr_timer_encode_data_v9(const kntwr_timer_snapshot_v9* snapshot, uint8_t* out, size_t capacity) {
    return kntwr_timer_encode_impl_v9(snapshot, KNTWR_TIMER_FRAME_DATA, out, capacity);
}
extern "C" size_t kntwr_timer_encode_status_v9(const kntwr_timer_snapshot_v9* snapshot, uint8_t* out, size_t capacity) {
    return kntwr_timer_encode_impl_v9(snapshot, KNTWR_TIMER_FRAME_STATUS, out, capacity);
}
#endif

extern "C" int kntwr_timer_validate_frame_v9(const uint8_t* bytes, size_t size, kntwr_timer_frame_view_v9* out) {
    if (!bytes || size < KNTWR_TIMER_FRAME_HEADER_BYTES) return KNTWR_TIMER_TRUNCATED;
    if (std::memcmp(bytes, "KNTWTM9", 7) != 0 || bytes[7] != 0) return KNTWR_TIMER_MAGIC;
    const uint16_t major = get16(bytes + 8), minor = get16(bytes + 10);
    if (major != KNTWR_TIMER_STREAM_ABI_MAJOR) return KNTWR_TIMER_VERSION;
    const uint16_t header = get16(bytes + 12), record = get16(bytes + 14), count = get16(bytes + 120);
    const uint32_t frame = get32(bytes + 16);
    if (header < KNTWR_TIMER_FRAME_HEADER_BYTES || header > 256 || (header & 7) ||
        record < KNTWR_TIMER_RECORD_BYTES || record > 120 || (record & 7) || count > KNTWR_TIMER_RECORD_MAX_COUNT) return KNTWR_TIMER_BOUNDS;
    const uint64_t expected = static_cast<uint64_t>(header) + static_cast<uint64_t>(record) * count;
    if (expected > KNTWR_TIMER_FRAME_MAX_BYTES || frame != expected) return KNTWR_TIMER_BOUNDS;
    if (size < frame) return KNTWR_TIMER_TRUNCATED;
    const uint16_t type = get16(bytes + 20);
    const uint16_t flags = get16(bytes + 22);
    const uint32_t thread_id = get32(bytes + 60);
    const uint64_t thread_instance = get64(bytes + 64), invocation = get64(bytes + 72);
    const uint64_t start = get64(bytes + 80), end = get64(bytes + 88), frequency = get64(bytes + 96);
    if (!frequency || end < start) return KNTWR_TIMER_STATE;
    if (type == KNTWR_TIMER_FRAME_DATA) {
        const bool unjoined = (flags & KNTWR_TIMER_FRAME_UNJOINED) != 0;
        if (!thread_id || !thread_instance || (!invocation && !unjoined) || (invocation && unjoined))
            return KNTWR_TIMER_STATE;
    } else if ((type == KNTWR_TIMER_FRAME_STATUS || type == KNTWR_TIMER_FRAME_END || type == KNTWR_TIMER_FRAME_LOSS) &&
               (thread_id || thread_instance || invocation)) return KNTWR_TIMER_STATE;
    uint16_t prior = 0;
    bool have_prior = false;
    for (uint16_t i = 0; i < count; ++i) {
        const uint8_t* row = bytes + header + static_cast<size_t>(i) * record;
        const uint16_t site = get16(row);
        const uint8_t metric = row[2];
        if (metric == KNTWR_TIMER_METRIC_CALL_NODE) {
            if (site < 512) return KNTWR_TIMER_STATE;
            continue; // Optional tree defects belong to the tree reader, not aggregate frame loss.
        }
        if (have_prior && site <= prior) return KNTWR_TIMER_RECORD_ORDER;
        if ((site <= 109 && metric != KNTWR_TIMER_METRIC_INCLUSIVE_WALL) ||
            (site >= 256 && site <= 258 && metric != KNTWR_TIMER_METRIC_PHASE) ||
            (site == 259 && metric != KNTWR_TIMER_METRIC_TICK_BODY))
            return KNTWR_TIMER_STATE;
        prior = site;
        have_prior = true;
    }
    if (out) {
        out->bytes = bytes;
        out->size = frame;
        out->major = major;
        out->minor = minor;
        out->header_bytes = header;
        out->record_bytes = record;
        out->frame_type = type;
        out->frame_flags = flags;
        out->record_count = count;
        out->frame_bytes = frame;
        out->clock_id = get32(bytes + 56);
        out->thread_id = thread_id;
        out->sequence = get64(bytes + 24);
        out->producer_epoch = get64(bytes + 48);
        out->thread_instance = thread_instance;
        out->invocation_id = invocation;
        out->qpc_frequency = frequency;
    }
    return KNTWR_TIMER_OK;
}

extern "C" const uint8_t* kntwr_timer_record_v9(const kntwr_timer_frame_view_v9* frame, uint16_t index) {
    if (!frame || !frame->bytes || index >= frame->record_count) return nullptr;
    const size_t offset = static_cast<size_t>(frame->header_bytes) + static_cast<size_t>(index) * frame->record_bytes;
    return offset + KNTWR_TIMER_RECORD_BYTES <= frame->size ? frame->bytes + offset : nullptr;
}

extern "C" __declspec(dllexport) __declspec(align(64)) unsigned char kntwr_timers_v9[KNTWR_TIMER_RING_BYTES] = {};

namespace {
struct TimerRuntimeState {
    bool initialized;
    volatile LONG state_guard;
    volatile LONG armed;
    uint8_t session_id[16];
    uint64_t frequency;
    uint64_t epoch;
    __declspec(align(8)) volatile LONG64 invocation;
    __declspec(align(8)) volatile LONG64 next_thread_instance;
    uint64_t lane_sequence[KNTWR_TIMER_LANES];
    uint32_t lane_thread[KNTWR_TIMER_LANES];
    uint64_t lane_instance[KNTWR_TIMER_LANES];
    bool route_state_valid;
    uint32_t site_route[110];
    uint32_t phase_route[3];
    uint32_t tick_body_route;
    bool pending_route_state_valid;
    uint32_t pending_site_route[110];
    uint32_t pending_phase_route[3];
    uint32_t pending_tick_body_route;
    kntwr_config config;
};
TimerRuntimeState g_timer_runtime{};

struct ThreadObservation {
    bool active;
    uint64_t invocation;
    uint64_t epoch;
    uint64_t frequency;
    uint8_t session_id[16];
    bool route_state_valid;
    uint32_t site_route[110];
    uint32_t phase_route[3];
    uint32_t tick_body_route;
    kntwr_config config;
};
__declspec(thread) ThreadObservation g_thread_observation{};
__declspec(thread) unsigned g_thread_lane = 0;
__declspec(thread) bool g_thread_disabled = false;
__declspec(thread) uint64_t g_thread_unassigned_bypass = 0;
__declspec(thread) uint64_t g_thread_published_unassigned_bypass = 0;
__declspec(thread) uint64_t g_thread_bypass_epoch = 0;
HANDLE g_test_snapshot_entered = nullptr;
HANDLE g_test_snapshot_release = nullptr;
volatile LONG g_test_snapshot_once = 0;

uint8_t* lane_base(unsigned lane) {
    return kntwr_timers_v9 + KNTWR_TIMER_DIRECTORY_BYTES + static_cast<size_t>(lane) * KNTWR_TIMER_LANE_STRIDE;
}
uint8_t* slot_base(unsigned lane, uint64_t sequence) {
    const unsigned slot = static_cast<unsigned>((sequence - 1) % KNTWR_TIMER_SLOTS_PER_LANE);
    return lane_base(lane) + 64 + static_cast<size_t>(slot) * KNTWR_TIMER_SLOT_STRIDE;
}
volatile LONG* atomic32(uint8_t* p) { return reinterpret_cast<volatile LONG*>(p); }

void mark_incomplete() {
    InterlockedOr(atomic32(kntwr_timers_v9 + 68), KNTWR_TIMER_DIRECTORY_INCOMPLETE);
}

void mark_unknown_loss() {
    InterlockedOr(atomic32(kntwr_timers_v9 + 68),
                  KNTWR_TIMER_DIRECTORY_INCOMPLETE | KNTWR_TIMER_DIRECTORY_LOSS_UNKNOWN);
}

bool begin_state_write() {
    for (unsigned retry = 0; retry < 32; ++retry) {
        const LONG guard = InterlockedCompareExchange(&g_timer_runtime.state_guard, 0, 0);
        if (guard & 1) { Sleep(0); continue; }
        if (guard >= LONG_MAX - 2) return false;
        if (InterlockedCompareExchange(&g_timer_runtime.state_guard, guard + 1, guard) == guard) return true;
    }
    return false;
}
void end_state_write() { InterlockedIncrement(&g_timer_runtime.state_guard); }

bool capture_observation(ThreadObservation& out, uint64_t invocation) {
    for (unsigned retry = 0; retry < 3; ++retry) {
        const LONG before = InterlockedCompareExchange(&g_timer_runtime.state_guard, 0, 0);
        if (before & 1) { YieldProcessor(); continue; }
        if (g_test_snapshot_entered && g_test_snapshot_release &&
            !InterlockedCompareExchange(&g_test_snapshot_once, 1, 0)) {
            SetEvent(g_test_snapshot_entered);
            WaitForSingleObject(g_test_snapshot_release, INFINITE);
        }
        const bool armed = InterlockedCompareExchange(&g_timer_runtime.armed, 0, 0) != 0;
        out.invocation = invocation;
        out.epoch = g_timer_runtime.epoch;
        out.frequency = g_timer_runtime.frequency;
        std::memcpy(out.session_id, g_timer_runtime.session_id, sizeof out.session_id);
        out.route_state_valid = g_timer_runtime.route_state_valid;
        if (out.route_state_valid) {
            std::memcpy(out.site_route, g_timer_runtime.site_route, sizeof out.site_route);
            std::memcpy(out.phase_route, g_timer_runtime.phase_route, sizeof out.phase_route);
            out.tick_body_route = g_timer_runtime.tick_body_route;
        }
        out.config = g_timer_runtime.config;
        MemoryBarrier();
        const LONG after = InterlockedCompareExchange(&g_timer_runtime.state_guard, 0, 0);
        if (before == after && !(after & 1) && armed) { out.active = true; return true; }
        if (before != after) return false;
    }
    return false;
}

bool next_u64(volatile LONG64* value, uint64_t& result) {
    for (unsigned retry = 0; retry < 32; ++retry) {
        const LONG64 current = InterlockedCompareExchange64(value, 0, 0);
        if (current < 0 || current == LLONG_MAX) return false;
        const LONG64 next = current + 1;
        if (InterlockedCompareExchange64(value, next, current) == current) {
            result = static_cast<uint64_t>(next);
            return true;
        }
    }
    return false;
}

void saturating_unregistered_count(uint64_t count) {
    if (!count) return;
    volatile LONG* value = atomic32(kntwr_timers_v9 + 64);
    bool fully_recorded = false;
    for (unsigned retry = 0; retry < 16; ++retry) {
        const uint32_t current = static_cast<uint32_t>(InterlockedCompareExchange(value, 0, 0));
        if (current == UINT32_MAX) break;
        const uint64_t room=static_cast<uint64_t>(UINT32_MAX)-current;
        const uint32_t add=static_cast<uint32_t>(count<room ? count : room);
        const LONG next=static_cast<LONG>(current+add);
        if (InterlockedCompareExchange(value,next,static_cast<LONG>(current))==static_cast<LONG>(current)) {
            fully_recorded = count <= room;
            break;
        }
    }
    if (fully_recorded) mark_incomplete();
    else mark_unknown_loss();
}

void saturating_unregistered_attempt() { saturating_unregistered_count(1); }

void report_pending_thread_bypass() {
    if (g_thread_unassigned_bypass>g_thread_published_unassigned_bypass)
        saturating_unregistered_count(g_thread_unassigned_bypass-g_thread_published_unassigned_bypass);
    g_thread_published_unassigned_bypass=g_thread_unassigned_bypass;
}

void rebase_thread_bypass(uint64_t epoch) {
    if (g_thread_bypass_epoch==epoch) return;
    report_pending_thread_bypass();
    g_thread_bypass_epoch=epoch;
    g_thread_unassigned_bypass=0;
    g_thread_published_unassigned_bypass=0;
}

void publish_lane_header(unsigned lane, uint32_t state = 2) {
    uint8_t* p = lane_base(lane);
    const LONG guard = *atomic32(p);
    if (guard >= LONG_MAX - 2) { mark_incomplete(); InterlockedExchange(&g_timer_runtime.armed, 0); return; }
    InterlockedExchange(atomic32(p), guard + 1);
    put32(p + 4, state);
    put32(p + 8, g_timer_runtime.lane_thread[lane]);
    put64(p + 16, g_timer_runtime.lane_instance[lane]);
    put64(p + 24, g_timer_runtime.lane_sequence[lane]);
    put64(p + 32, 0);
    InterlockedExchange(atomic32(p), guard + 2);
}

bool publish_slot(unsigned lane, kntwr_timer_snapshot_v9& snapshot, bool status) {
    if (g_timer_runtime.lane_sequence[lane] == UINT64_MAX) {
        mark_incomplete();
        InterlockedExchange(&g_timer_runtime.armed, 0);
        return false;
    }
    const uint64_t sequence = ++g_timer_runtime.lane_sequence[lane];
    snapshot.sequence = sequence;
    uint8_t* slot = slot_base(lane, sequence);
    const LONG guard = *atomic32(slot);
    if (guard >= LONG_MAX - 2) {
        mark_incomplete();
        InterlockedExchange(&g_timer_runtime.armed, 0);
        return false;
    }
    InterlockedExchange(atomic32(slot), guard + 1);
    const size_t length = status ? kntwr_timer_encode_status_v9(&snapshot, slot + 16, KNTWR_TIMER_FRAME_MAX_BYTES)
                                 : kntwr_timer_encode_data_v9(&snapshot, slot + 16, KNTWR_TIMER_FRAME_MAX_BYTES);
    if (!length) {
        put32(slot + 4, 0);
        put64(slot + 8, sequence);
        InterlockedExchange(atomic32(slot), guard + 2);
        // The sequence was consumed even though semantic encoding rejected the
        // frame. Publish that frontier now so a resident thread cannot hide the
        // omitted observation until RetireThread (which may never run).
        publish_lane_header(lane);
        return false;
    }
    put32(slot + 4, static_cast<uint32_t>(length));
    put64(slot + 8, sequence);
    InterlockedExchange(atomic32(slot), guard + 2);
    publish_lane_header(lane);
    return true;
}

void base_snapshot(kntwr_timer_snapshot_v9& s) {
    std::memset(&s, 0, sizeof s);
    std::memcpy(s.session_id, g_timer_runtime.session_id, 16);
    s.producer_epoch = g_timer_runtime.epoch;
    s.clock_id = 1;
    s.qpc_frequency = g_timer_runtime.frequency;
    s.enabled_mask = g_timer_runtime.config.enabled_mask;
    s.scheduling_flags = g_timer_runtime.config.scheduling_flags;
    s.brain_flags = g_timer_runtime.config.brain_flags;
    s.collision_census = (g_timer_runtime.config.collide_lod_m & KNTWR_COLLIDE_CENSUS) != 0 &&
                         (g_timer_runtime.config.enabled_mask & KNTWR_COLLIDE) == 0;
    s.route_state_valid = g_timer_runtime.route_state_valid ? 1u : 0u;
    if (s.route_state_valid) {
        std::memcpy(s.site_route, g_timer_runtime.site_route, sizeof s.site_route);
        std::memcpy(s.phase_route, g_timer_runtime.phase_route, sizeof s.phase_route);
        s.tick_body_route = g_timer_runtime.tick_body_route;
    }
}

bool publish_declaration() {
    kntwr_timer_snapshot_v9 s{};
    base_snapshot(s);
    return publish_slot(0, s, true);
}

unsigned claim_lane(uint32_t tid) {
    if (g_thread_lane && g_timer_runtime.lane_instance[g_thread_lane] &&
        *atomic32(lane_base(g_thread_lane) + 4) == 2) return g_thread_lane;
    for (unsigned lane = 1; lane < KNTWR_TIMER_LANES; ++lane) {
        uint8_t* p = lane_base(lane);
        if (InterlockedCompareExchange(atomic32(p + 4), 1, 0) != 0) continue;
        uint64_t instance = 0;
        if (!next_u64(&g_timer_runtime.next_thread_instance, instance)) {
            InterlockedExchange(atomic32(p + 4), 3);
            mark_incomplete();
            return 0;
        }
        g_timer_runtime.lane_thread[lane] = tid;
        g_timer_runtime.lane_instance[lane] = instance;
        put32(p + 8, tid);
        put64(p + 16, g_timer_runtime.lane_instance[lane]);
        publish_lane_header(lane);
        g_thread_lane = lane;
        return lane;
    }
    saturating_unregistered_attempt();
    g_thread_disabled = true;
    return 0;
}
}

namespace kntwr_timer_stream {
void ConfigureRoutes(const uint32_t site_routes[110], const uint32_t phase_routes[3], uint32_t tick_body_route) {
    if (!begin_state_write()) { mark_incomplete(); return; }
    if (!site_routes || !phase_routes) {
        g_timer_runtime.pending_route_state_valid = false;
    } else {
        std::memcpy(g_timer_runtime.pending_site_route, site_routes, sizeof g_timer_runtime.pending_site_route);
        std::memcpy(g_timer_runtime.pending_phase_route, phase_routes, sizeof g_timer_runtime.pending_phase_route);
        g_timer_runtime.pending_tick_body_route = tick_body_route;
        g_timer_runtime.pending_route_state_valid = true;
    }
    end_state_write();
}

bool Start(const kntwr_config& config) {
    const bool requested = (config.scheduling_flags & KNTWR_TIMER_STREAM) != 0 &&
                           (config.enabled_mask & KNTWR_PROFILE) != 0;
    if (!requested) { InterlockedExchange(&g_timer_runtime.armed, 0); return false; }
    if (!begin_state_write()) { mark_incomplete(); return false; }
    InterlockedExchange(&g_timer_runtime.armed, 0);
    g_timer_runtime.config = config;
    g_timer_runtime.route_state_valid = g_timer_runtime.pending_route_state_valid;
    if (g_timer_runtime.route_state_valid) {
        std::memcpy(g_timer_runtime.site_route, g_timer_runtime.pending_site_route, sizeof g_timer_runtime.site_route);
        std::memcpy(g_timer_runtime.phase_route, g_timer_runtime.pending_phase_route, sizeof g_timer_runtime.phase_route);
        g_timer_runtime.tick_body_route = g_timer_runtime.pending_tick_body_route;
    }
    bool ok = true;
    if (!g_timer_runtime.initialized) {
        std::memset(kntwr_timers_v9, 0, KNTWR_TIMER_RING_BYTES);
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, g_timer_runtime.session_id, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            ok = false;
        } else {
            bool nonzero = false;
            for (unsigned i = 0; i < 16; ++i) nonzero = nonzero || g_timer_runtime.session_id[i] != 0;
            if (!nonzero) g_timer_runtime.session_id[0] = 1;
            LARGE_INTEGER frequency{};
            if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) ok = false;
            else {
                g_timer_runtime.frequency = static_cast<uint64_t>(frequency.QuadPart);
                g_timer_runtime.epoch = 1;
                std::memcpy(kntwr_timers_v9, "KNTWTR9", 7);
                put16(kntwr_timers_v9 + 8, KNTWR_TIMER_STREAM_ABI_MAJOR);
                put16(kntwr_timers_v9 + 10, KNTWR_TIMER_STREAM_ABI_MINOR);
                put32(kntwr_timers_v9 + 12, KNTWR_TIMER_DIRECTORY_BYTES);
                put32(kntwr_timers_v9 + 16, KNTWR_TIMER_RING_BYTES);
                put32(kntwr_timers_v9 + 20, KNTWR_TIMER_LANES);
                put32(kntwr_timers_v9 + 24, KNTWR_TIMER_LANE_STRIDE);
                put32(kntwr_timers_v9 + 28, KNTWR_TIMER_SLOTS_PER_LANE);
                put32(kntwr_timers_v9 + 32, KNTWR_TIMER_SLOT_STRIDE);
                put32(kntwr_timers_v9 + 36, KNTWR_TIMER_FRAME_MAX_BYTES);
                std::memcpy(kntwr_timers_v9 + 40, g_timer_runtime.session_id, 16);
                put64(kntwr_timers_v9 + 56, g_timer_runtime.frequency);
                put32(lane_base(0) + 4, 2);
                g_timer_runtime.initialized = true;
                if (!publish_declaration()) ok = false;
                else InterlockedExchange(atomic32(kntwr_timers_v9 + 68), KNTWR_TIMER_DIRECTORY_READY);
            }
        }
    } else {
        if (g_timer_runtime.epoch == UINT64_MAX) ok = false;
        else {
            ++g_timer_runtime.epoch;
            if (!publish_declaration()) ok = false;
        }
    }
    if (ok) InterlockedExchange(&g_timer_runtime.armed, 1);
    else mark_incomplete();
    end_state_write();
    return ok;
}

bool Armed() { return InterlockedCompareExchange(&g_timer_runtime.armed, 0, 0) != 0; }

void TestSetCounters(uint64_t invocation, uint64_t thread_instance) {
    InterlockedExchange64(&g_timer_runtime.invocation,static_cast<LONG64>(invocation));
    InterlockedExchange64(&g_timer_runtime.next_thread_instance,static_cast<LONG64>(thread_instance));
}
void TestClearObservation() { g_thread_observation.active=false; }
uint64_t TestAllocateThreadInstance() {
    uint64_t value=0;
    return next_u64(&g_timer_runtime.next_thread_instance,value) ? value : 0;
}
void TestSetSnapshotPause(void* entered, void* release) {
    g_test_snapshot_entered = static_cast<HANDLE>(entered);
    g_test_snapshot_release = static_cast<HANDLE>(release);
    InterlockedExchange(&g_test_snapshot_once, 0);
}

uint64_t BeginInvocation() {
    if (!Armed() || g_thread_disabled || g_thread_observation.active) return 0;
    ThreadObservation observation{};
    if (!capture_observation(observation, 0)) { saturating_unregistered_attempt(); return 0; }
    uint64_t invocation = 0;
    if (!next_u64(&g_timer_runtime.invocation, invocation)) {
        InterlockedExchange(&g_timer_runtime.armed, 0);
        mark_incomplete();
        return 0;
    }
    observation.invocation = invocation;
    rebase_thread_bypass(observation.epoch);
    g_thread_observation = observation;
    return invocation;
}

bool BeginUnjoinedObservation() {
    if (!Armed() || g_thread_disabled || g_thread_observation.active) return false;
    ThreadObservation observation{};
    // Admission itself does not know whether the caller had promised one
    // observation. The caller that owns that expectation reports one loss on
    // failure; charging here as well double-counts a Stop race.
    if (!capture_observation(observation, 0)) return false;
    rebase_thread_bypass(observation.epoch);
    g_thread_observation = observation;
    return true;
}

bool ObservationActive() { return g_thread_observation.active; }

void NoteUnassignedBypass() {
    if (!Armed() && !g_thread_observation.active) return;
    uint64_t epoch=0;
    if (g_thread_observation.active) {
        epoch=g_thread_observation.epoch;
    } else {
        ThreadObservation observation{};
        if (!capture_observation(observation,0)) {
            saturating_unregistered_attempt();
            return;
        }
        epoch=observation.epoch;
    }
    rebase_thread_bypass(epoch);
    if (g_thread_unassigned_bypass == UINT64_MAX) mark_incomplete();
    else ++g_thread_unassigned_bypass;
}

void ReportLostObservation() { saturating_unregistered_attempt(); }

void PublishOwner(kntwr_timer_snapshot_v9& snapshot) {
    const bool unjoined = snapshot.invocation_id == 0 && (snapshot.frame_flags & KNTWR_TIMER_FRAME_UNJOINED) != 0;
    if (g_thread_disabled || !snapshot.thread_id || (!unjoined && snapshot.invocation_id == 0)) return;
    ThreadObservation current{};
    ThreadObservation* observation = nullptr;
    const bool consume = g_thread_observation.active;
    if (consume) {
        if ((unjoined && g_thread_observation.invocation != 0) ||
            (!unjoined && snapshot.invocation_id != g_thread_observation.invocation)) {
            saturating_unregistered_attempt();
            return;
        }
        observation = &g_thread_observation;
    } else {
        if (!unjoined || !capture_observation(current, 0)) return;
        rebase_thread_bypass(current.epoch);
        observation = &current;
    }
    const unsigned lane = claim_lane(snapshot.thread_id);
    if (!lane) {
        // claim_lane already charged this omitted DATA observation. Its
        // cumulative bypass belongs to that same missing frame and must not be
        // charged again when the thread later retires.
        g_thread_published_unassigned_bypass = g_thread_unassigned_bypass;
        if (consume) g_thread_observation.active = false;
        return;
    }
    std::memcpy(snapshot.session_id, observation->session_id, sizeof snapshot.session_id);
    snapshot.producer_epoch = observation->epoch;
    snapshot.thread_instance = g_timer_runtime.lane_instance[lane];
    snapshot.clock_id = 1;
    snapshot.qpc_frequency = observation->frequency;
    const kntwr_config& config = observation->config;
    snapshot.enabled_mask = config.enabled_mask;
    snapshot.scheduling_flags = config.scheduling_flags;
    snapshot.brain_flags = config.brain_flags;
    snapshot.collision_census = (config.collide_lod_m & KNTWR_COLLIDE_CENSUS) != 0 &&
                                  (config.enabled_mask & KNTWR_COLLIDE) == 0;
    uint32_t route_override[110];
    std::memcpy(route_override, snapshot.site_route, sizeof route_override);
    if (!snapshot.route_state_valid) {
        snapshot.route_state_valid = observation->route_state_valid ? 1u : 0u;
        if (snapshot.route_state_valid) {
            std::memcpy(snapshot.site_route, observation->site_route, sizeof snapshot.site_route);
            std::memcpy(snapshot.phase_route, observation->phase_route, sizeof snapshot.phase_route);
            snapshot.tick_body_route = observation->tick_body_route;
        }
    }
    if (snapshot.route_state_valid) {
        for (unsigned site = 0; site < 110; ++site) {
            if (!route_override[site]) continue;
            snapshot.site_route[site] = route_override[site];
            if (route_override[site] == UINT32_MAX)
                snapshot.site_quality[site] |= KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN;
        }
    }
    if (!snapshot.executing_worker && snapshot.route_state_valid) {
        for (unsigned site = 0; site < 110; ++site) {
            const bool observed = snapshot.site_hits[site] || snapshot.site_bypass[site] ||
                                  snapshot.site_recursive[site] || snapshot.site_lost[site];
            if (!observed || snapshot.site_route[site]) continue;
            snapshot.site_route[site] = KNTWR_TIMER_ROUTE_FALLBACK_OBSERVED | 1u;
            snapshot.site_quality[site] |= KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN;
        }
    }
    if (snapshot.executing_worker && snapshot.route_state_valid) {
        for (unsigned site = 0; site < 110; ++site) {
            if (!snapshot.site_hits[site] && !snapshot.site_bypass[site] && !snapshot.site_recursive[site] &&
                !snapshot.site_lost[site]) continue;
            if (snapshot.site_route[site] == UINT32_MAX) {
                snapshot.site_quality[site] |= KNTWR_TIMER_QUALITY_PARTIAL | KNTWR_TIMER_QUALITY_COVERAGE_UNKNOWN;
            } else {
                snapshot.site_route[site] = KNTWR_TIMER_ROUTE_ASYNC_OBSERVED |
                                            (snapshot.site_route[site] ? snapshot.site_route[site] : 1u);
            }
        }
    }
    if (snapshot.unassigned_bypass_total) {
        if (UINT64_MAX - g_thread_unassigned_bypass < snapshot.unassigned_bypass_total) {
            g_thread_unassigned_bypass = UINT64_MAX;
            mark_incomplete();
        } else {
            g_thread_unassigned_bypass += snapshot.unassigned_bypass_total;
        }
    }
    snapshot.unassigned_bypass_total = g_thread_unassigned_bypass;
    if (!publish_slot(lane, snapshot, false)) mark_incomplete();
    // Whether DATA was published or rejected by semantic encoding, this
    // observation owns the bypass cumulative captured in its slot attempt.
    // The failed attempt already contributes one omitted DATA observation.
    g_thread_published_unassigned_bypass=g_thread_unassigned_bypass;
    if (consume) g_thread_observation.active = false;
}

void RetireThread() {
    if (g_thread_observation.active) {
        // An admitted observation that retires without publication is one
        // omitted DATA observation. Any bypass accumulated inside that same
        // observation belongs to the omitted frame and must not be charged a
        // second time by the pending-bypass retirement path.
        saturating_unregistered_attempt();
        g_thread_published_unassigned_bypass=g_thread_unassigned_bypass;
        g_thread_observation.active = false;
    }
    report_pending_thread_bypass();
    g_thread_unassigned_bypass=0;
    g_thread_published_unassigned_bypass=0;
    g_thread_bypass_epoch=0;
    if (!g_thread_lane) return;
    publish_lane_header(g_thread_lane, 3);
    g_thread_lane = 0;
}

void Stop() {
    if (!g_timer_runtime.initialized || !Armed()) { InterlockedExchange(&g_timer_runtime.armed, 0); return; }
    if (!begin_state_write()) { mark_incomplete(); InterlockedExchange(&g_timer_runtime.armed, 0); return; }
    InterlockedExchange(&g_timer_runtime.armed, 0);
    if (g_timer_runtime.epoch == UINT64_MAX) {
        mark_incomplete();
    } else {
        ++g_timer_runtime.epoch;
        g_timer_runtime.config.scheduling_flags &= ~KNTWR_TIMER_STREAM;
        if (!publish_declaration()) mark_incomplete();
    }
    end_state_write();
}
}
