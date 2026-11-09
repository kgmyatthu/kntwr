#pragma once
#include <stddef.h>
#include <stdint.h>

/* Qualification only. Compile the implementation with KNTWR_QUALIFICATION=1;
 * otherwise every function is an inert stub (arm/window/report return zero).
 *
 * Integration: after battle storage init establishes a stable base/bytes, call
 * select (optional), then arm(base, bytes, output_path). arm opens phase 0;
 * immediately disarm if load-time accesses are not wanted. Around the desired
 * FinishTick phase, with worker dispatch joined, call window_begin(phase_id),
 * execute that phase serially, then disarm. report disarms and writes CSV.
 * Call release before battle storage teardown or unloading this module.
 *
 * IMPORTANT: all other threads that could touch ANY selected PAGE must remain
 * quiescent throughout each window, including heap users sharing fringe pages.
 * PAGE_GUARD is process-wide and opens a page until the faulting instruction's
 * single step. Concurrent accesses during that interval cannot be observed.
 * A foreign-thread fault is counted and disarms the run, but cannot detect an
 * access during an already-open interval. This is not a concurrent completeness
 * oracle. Never use these results to certify a parallel window's reader closure.
 * Guarded pages must be private committed PAGE_READWRITE data, never stacks,
 * executable memory, this module's state, or memory accessed by a VEH/debugger.
 *
 * Controls/report/release are serialized by the caller, outside sampled code,
 * with no instruction awaiting our single-step. No live reconfiguration.
 * One record stride describes a uniform region; use separate runs for leaders
 * or other layouts. Selection protects pages intersecting the per-record field
 * interval and the region byte interval. Faults on those pages are logged,
 * including unrelated fields; fringe accesses outside base/bytes are counted.
 * Offsets are the hardware-reported faulting byte, not a decoded operand extent.
 * Multiple operands in one instruction sharing an open page are not separately
 * observed. RMW is classified as write by Windows. Auditing those instructions
 * remains necessary before treating a per-field set as a closure certificate.
 *
 * Default: all bytes, stride 0x660, budget 2,097,152 guard traps. The ordinary
 * one-page access takes seven interlocked operations across two VEH dispatches,
 * five event-word stores, one address/page division, TLS bookkeeping, one
 * GetCurrentThreadId and one VirtualProtect. Cross-page instructions cost more.
 * No allocation, hashing, sorting, application locks or I/O in the VEH.
 * Win32 events occupy 40 MiB (20 bytes each); metadata is 8 bytes/page, plus
 * 72 bytes of pending-page TLS per thread and a 64 KiB output-path buffer.
 * Both tables are page-touched before arming to move initial demand-zero faults
 * out of the VEH. Windows can still trim their working set later.
 * Kernel exception handling dominates: this is NEVER a shipping performance run.
 * At the budget's final guard trap the event is retained and every page restored;
 * budget_exhaustions increments once and later windows refuse until a new arm.
 * Protection/foreign-thread/pending overflow failures also disarm and are counted.
 * A failed protection restore keeps metadata/VEH alive for retry; never unload
 * until release succeeds. report returning zero means no usable output.
 */
#ifdef __cplusplus
extern "C" {
#endif

struct kntwr_veh_census_stats {
    uint32_t version;
    uint32_t armed;
    uint32_t guard_traps;
    uint32_t single_steps;
    uint32_t recorded;
    uint32_t outside_region;
    uint32_t budget_exhaustions;
    uint32_t protection_failures;
    uint32_t foreign_thread_faults;
    uint32_t pending_overflows;
    uint32_t pending_steps;
    uint32_t setup_refusals;
    uint32_t report_failures;
    uint32_t selected_pages;
    uint32_t trap_budget;
    uint32_t event_bytes;
};

/* select is optional and must precede arm. region_bytes=0 means through the
 * region end; field_bytes=0 means the entire record. Returns zero on refusal.
 * Page selection is coarse: +0x48..+0x64 fields usually share pages with every
 * other soldier field. The report preserves those extra offsets honestly. */
int kntwr_veh_census_select(size_t region_begin, size_t region_bytes,
                            size_t record_stride, size_t field_begin,
                            size_t field_bytes, uint32_t max_traps);
int kntwr_veh_census_arm(void* base, size_t bytes, const wchar_t* out_path);
int kntwr_veh_census_window_begin(uint32_t phase_id);
int kntwr_veh_census_disarm(void);
int kntwr_veh_census_report(void);
int kntwr_veh_census_release(void);
void kntwr_veh_census_snapshot(struct kntwr_veh_census_stats* out);

#ifdef __cplusplus
}
#endif
