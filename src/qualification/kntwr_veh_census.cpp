#include "kntwr_veh_census.h"

#if defined(KNTWR_QUALIFICATION) && KNTWR_QUALIFICATION
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <algorithm>
#include <stdio.h>
#include <wchar.h>
#include <string.h>

#if !defined(_M_IX86) && !defined(_M_X64)
#error The qualification VEH requires an x86 or x64 Windows CONTEXT.
#endif

namespace {
constexpr uint32_t kCapacity = 1u << 21;
constexpr uint32_t kPendingPages = 16;
struct Selection {
    size_t begin = 0;
    size_t bytes = 0;
    size_t stride = 0x660;
    size_t field_begin = 0;
    size_t field_bytes = 0;
    uint32_t budget = kCapacity;
};
struct Event {
    uintptr_t eip;
    uint32_t offset;
    uint32_t thread;
    uint32_t phase;
    uint32_t access;
};
#if defined(_M_IX86)
static_assert(sizeof(Event) == 20, "Win32 census storage budget");
#endif
struct Page {
    DWORD original;
    // 0: unselected, 1: selected, 2: protection owned and must be restored.
    DWORD state;
};
struct Pending {
    uint32_t count;
    uint32_t pages[kPendingPages];
    bool inherited_tf;
};
__declspec(thread) Pending pending = {};
struct Counters {
    volatile LONG traps, steps, recorded, outside, exhausted, protection;
    volatile LONG foreign, overflow, pending_steps, setup, report;
};
Selection selection;
Counters counters = {};
Event* events = nullptr;
Page* pages = nullptr;
PVOID handler = nullptr;
uintptr_t region_base = 0, region_end = 0, page_base = 0;
size_t page_size = 0;
uint32_t page_count = 0, selected_pages = 0, phase = 0;
DWORD owner_thread = 0;
volatile LONG active = 0;
wchar_t output_path[32768] = {};

LONG Load(volatile LONG* value) {
    return InterlockedCompareExchange(value, 0, 0);
}
uintptr_t Instruction(const CONTEXT* context) {
#if defined(_M_IX86)
    return context->Eip;
#else
    return static_cast<uintptr_t>(context->Rip);
#endif
}

// Exceptional stop only: O(selected pages), including at the final budget trap.
// Keep the VEH and allocations installed if any restore failed, allowing retry.
bool Restore() {
    InterlockedExchange(&active, 0);
    if (!pages) return true;
    bool ok = true;
    for (uint32_t i = 0; i < page_count; ++i) {
        if (pages[i].state != 2) continue;
        DWORD old = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(page_base + i * page_size),
                            page_size, pages[i].original, &old)) {
            InterlockedIncrement(&counters.protection);
            ok = false;
        } else {
            pages[i].state = 1;
        }
    }
    return ok;
}

LONG CALLBACK Handle(EXCEPTION_POINTERS* exception) {
    const DWORD code = exception->ExceptionRecord->ExceptionCode;
    CONTEXT* context = exception->ContextRecord;
    if (code == EXCEPTION_SINGLE_STEP && pending.count != 0) {
        InterlockedIncrement(&counters.steps);
        for (uint32_t n = 0; n < pending.count; ++n) {
            const uint32_t i = pending.pages[n];
            if (Load(&active) && pages[i].state == 2) {
                DWORD old = 0;
                if (!VirtualProtect(reinterpret_cast<void*>(page_base + i * page_size),
                                    page_size, pages[i].original | PAGE_GUARD, &old)) {
                    InterlockedIncrement(&counters.protection);
                    Restore();
                    break;
                }
            }
        }
        const bool inherited = pending.inherited_tf;
        pending.count = 0;
        InterlockedDecrement(&counters.pending_steps);
        if (!inherited) context->EFlags &= ~0x100u;
        // Do not swallow a debugger's pre-existing TF or hardware breakpoint.
        return inherited || (context->Dr6 & 15u) ? EXCEPTION_CONTINUE_SEARCH
                                               : EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code != EXCEPTION_GUARD_PAGE || !pages ||
        exception->ExceptionRecord->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    const uintptr_t address = static_cast<uintptr_t>(
        exception->ExceptionRecord->ExceptionInformation[1]);
    if (address < page_base || address - page_base >= page_count * page_size)
        return EXCEPTION_CONTINUE_SEARCH;
    const uint32_t index = static_cast<uint32_t>((address - page_base) / page_size);
    if (pages[index].state != 2) return EXCEPTION_CONTINUE_SEARCH;
    if (!Load(&active)) {
        Restore();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (GetCurrentThreadId() != owner_thread) {
        InterlockedIncrement(&counters.foreign);
        Restore();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    const LONG ordinal = InterlockedIncrement(&counters.traps);
    if (address >= region_base && address < region_end) {
        const LONG slot = InterlockedIncrement(&counters.recorded) - 1;
        Event& event = events[slot];
        event.eip = Instruction(context);
        event.offset = static_cast<uint32_t>(address - region_base);
        event.thread = owner_thread;
        event.phase = phase;
        event.access = static_cast<uint32_t>(
            exception->ExceptionRecord->ExceptionInformation[0]);
    } else {
        InterlockedIncrement(&counters.outside);
    }
    if (static_cast<uint32_t>(ordinal) >= selection.budget) {
        InterlockedIncrement(&counters.exhausted);
        Restore();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (pending.count == kPendingPages) {
        InterlockedIncrement(&counters.overflow);
        Restore();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (pending.count == 0) {
        pending.inherited_tf = (context->EFlags & 0x100u) != 0;
        InterlockedIncrement(&counters.pending_steps);
    }
    pending.pages[pending.count++] = index;
    context->EFlags |= 0x100u;
    return EXCEPTION_CONTINUE_EXECUTION;
}

bool IntersectsField(uintptr_t start, uintptr_t end, size_t begin, size_t bytes) {
    const size_t lo = (start > region_base + begin)
        ? static_cast<size_t>(start - region_base) : begin;
    const size_t hi = (end < region_base + begin + bytes)
        ? static_cast<size_t>(end - region_base) : begin + bytes;
    if (lo >= hi) return false;
    const uint64_t stride = selection.stride;
    const uint64_t width = selection.field_bytes ? selection.field_bytes : stride;
    uint64_t record = lo / stride;
    if (record * stride + selection.field_begin + width <= lo) ++record;
    return record * stride + selection.field_begin < hi;
}

bool Less(const Event& a, const Event& b) {
    if (a.phase != b.phase) return a.phase < b.phase;
    if (a.offset != b.offset) return a.offset < b.offset;
    if (a.eip != b.eip) return a.eip < b.eip;
    return a.thread < b.thread;
}
bool Same(const Event& a, const Event& b) {
    return a.phase == b.phase && a.offset == b.offset &&
           a.eip == b.eip && a.thread == b.thread;
}
} // namespace

extern "C" int kntwr_veh_census_select(size_t begin, size_t bytes,
        size_t stride, size_t field_begin, size_t field_bytes, uint32_t budget) {
    if (pages || !stride || field_begin >= stride ||
        (field_bytes ? field_bytes > stride - field_begin : field_begin != 0) ||
        !budget || budget > kCapacity) {
        InterlockedIncrement(&counters.setup);
        return 0;
    }
    selection = {begin, bytes, stride, field_begin, field_bytes, budget};
    return 1;
}

extern "C" int kntwr_veh_census_release(void) {
    if (Load(&counters.pending_steps) || !Restore()) return 0;
    if (handler && !RemoveVectoredExceptionHandler(handler)) return 0;
    handler = nullptr;
    if (events) VirtualFree(events, 0, MEM_RELEASE);
    if (pages) VirtualFree(pages, 0, MEM_RELEASE);
    events = nullptr;
    pages = nullptr;
    page_count = selected_pages = 0;
    region_base = region_end = page_base = 0;
    return 1;
}

extern "C" int kntwr_veh_census_arm(void* base, size_t bytes,
                                      const wchar_t* out_path) {
    if (!kntwr_veh_census_release()) return 0;
    counters = {};
    const uintptr_t start = reinterpret_cast<uintptr_t>(base);
    const size_t path_length = out_path ? wcsnlen_s(out_path, 32768) : 0;
    if (!start || !bytes || bytes > UINT32_MAX || start > UINTPTR_MAX - bytes ||
        !path_length || path_length >= 32768 || selection.begin >= bytes ||
        (selection.bytes && selection.bytes > bytes - selection.begin)) {
        InterlockedIncrement(&counters.setup);
        return 0;
    }
    SYSTEM_INFO info = {};
    GetSystemInfo(&info);
    page_size = info.dwPageSize;
    region_base = start;
    region_end = start + bytes;
    page_base = start & ~(static_cast<uintptr_t>(page_size) - 1);
    // Avoid overflow when rounding the upper address to a page boundary.
    const size_t count = (region_end - 1 - page_base) / page_size + 1;
    if (count > UINT32_MAX || count > SIZE_MAX / sizeof(Page)) {
        InterlockedIncrement(&counters.setup);
        return 0;
    }
    page_count = static_cast<uint32_t>(count);
    pages = static_cast<Page*>(VirtualAlloc(nullptr, count * sizeof(Page),
                                           MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    events = static_cast<Event*>(VirtualAlloc(nullptr, selection.budget * sizeof(Event),
                                            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!pages || !events) {
        InterlockedIncrement(&counters.setup);
        kntwr_veh_census_release();
        return 0;
    }
    // Commit does not populate the working set. Touch one byte per page now,
    // rather than taking the initial demand-zero faults inside the VEH. Avoid
    // clearing the entire event table: no event payload needs initialization.
    auto* page_bytes = reinterpret_cast<volatile unsigned char*>(pages);
    for (size_t i = 0; i < count * sizeof(Page); i += page_size) page_bytes[i] = 0;
    auto* event_bytes = reinterpret_cast<volatile unsigned char*>(events);
    for (size_t i = 0; i < selection.budget * sizeof(Event); i += page_size)
        event_bytes[i] = 0;
    const size_t span = selection.bytes ? selection.bytes : bytes - selection.begin;
    for (uint32_t i = 0; i < page_count; ++i) {
        const uintptr_t lo = page_base + i * page_size;
        // The last page cannot wrap because a committed user page ends below VA max.
        const uintptr_t hi = lo > UINTPTR_MAX - page_size ? UINTPTR_MAX : lo + page_size;
        if (!IntersectsField(lo, hi, selection.begin, span)) continue;
        MEMORY_BASIC_INFORMATION memory = {};
        if (!VirtualQuery(reinterpret_cast<void*>(lo), &memory, sizeof(memory)) ||
            memory.State != MEM_COMMIT || memory.Type != MEM_PRIVATE ||
            memory.Protect != PAGE_READWRITE) {
            InterlockedIncrement(&counters.setup);
            kntwr_veh_census_release();
            return 0;
        }
        pages[i].original = memory.Protect;
        pages[i].state = 1;
        ++selected_pages;
    }
    if (!selected_pages) {
        InterlockedIncrement(&counters.setup);
        kntwr_veh_census_release();
        return 0;
    }
    memcpy(output_path, out_path, (path_length + 1) * sizeof(wchar_t));
    handler = AddVectoredExceptionHandler(1, Handle);
    if (!handler) {
        InterlockedIncrement(&counters.setup);
        kntwr_veh_census_release();
        return 0;
    }
    return kntwr_veh_census_window_begin(0);
}

extern "C" int kntwr_veh_census_disarm(void) {
    return Restore() && !Load(&counters.pending_steps) ? 1 : 0;
}

extern "C" int kntwr_veh_census_window_begin(uint32_t phase_id) {
    if (!pages || !handler || Load(&active) || Load(&counters.pending_steps) ||
        Load(&counters.exhausted) || Load(&counters.protection) ||
        Load(&counters.foreign) || Load(&counters.overflow)) {
        InterlockedIncrement(&counters.setup);
        return 0;
    }
    phase = phase_id;
    owner_thread = GetCurrentThreadId();
    // No sampled thread may run while the caller is arming the page sweep.
    InterlockedExchange(&active, 1);
    for (uint32_t i = 0; i < page_count; ++i) {
        if (pages[i].state == 0) continue;
        DWORD old = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(page_base + i * page_size),
                            page_size, pages[i].original | PAGE_GUARD, &old)) {
            InterlockedIncrement(&counters.protection);
            Restore();
            return 0;
        }
        pages[i].state = 2;
    }
    return 1;
}

extern "C" void kntwr_veh_census_snapshot(kntwr_veh_census_stats* out) {
    if (!out) return;
    *out = {};
    out->version = 1;
    out->armed = static_cast<uint32_t>(Load(&active));
    out->guard_traps = static_cast<uint32_t>(Load(&counters.traps));
    out->single_steps = static_cast<uint32_t>(Load(&counters.steps));
    out->recorded = static_cast<uint32_t>(Load(&counters.recorded));
    out->outside_region = static_cast<uint32_t>(Load(&counters.outside));
    out->budget_exhaustions = static_cast<uint32_t>(Load(&counters.exhausted));
    out->protection_failures = static_cast<uint32_t>(Load(&counters.protection));
    out->foreign_thread_faults = static_cast<uint32_t>(Load(&counters.foreign));
    out->pending_overflows = static_cast<uint32_t>(Load(&counters.overflow));
    out->pending_steps = static_cast<uint32_t>(Load(&counters.pending_steps));
    out->setup_refusals = static_cast<uint32_t>(Load(&counters.setup));
    out->report_failures = static_cast<uint32_t>(Load(&counters.report));
    out->selected_pages = selected_pages;
    out->trap_budget = selection.budget;
    out->event_bytes = static_cast<uint32_t>(selection.budget * sizeof(Event));
}

extern "C" int kntwr_veh_census_report(void) {
    if (!events || !kntwr_veh_census_disarm()) {
        InterlockedIncrement(&counters.report);
        return 0;
    }
    FILE* file = nullptr;
    if (_wfopen_s(&file, output_path, L"wb") || !file) {
        InterlockedIncrement(&counters.report);
        return 0;
    }
    kntwr_veh_census_stats s = {};
    kntwr_veh_census_snapshot(&s);
    fprintf(file, "# version=%u,guard_traps=%u,single_steps=%u,recorded=%u,"
                  "outside_region=%u,budget_exhaustions=%u,protection_failures=%u,"
                  "foreign_thread_faults=%u,pending_overflows=%u,pending_steps=%u,"
                  "setup_refusals=%u,report_failures=%u,selected_pages=%u,"
                  "trap_budget=%u,event_bytes=%u,record_stride=%zu,"
                  "requires_quiescent_other_threads=1,operand_widths_decoded=0,same_instruction_operands_decoded=0\n",
            s.version, s.guard_traps, s.single_steps, s.recorded,
            s.outside_region, s.budget_exhaustions, s.protection_failures,
            s.foreign_thread_faults, s.pending_overflows, s.pending_steps,
            s.setup_refusals, s.report_failures, s.selected_pages,
            s.trap_budget, s.event_bytes, selection.stride);
    fprintf(file, "phase,region_offset,record_offset,eip,thread_id,read_count,write_count,execute_count,other_count\n");
    std::sort(events, events + s.recorded, Less);
    for (uint32_t i = 0; i < s.recorded;) {
        const Event& key = events[i];
        uint32_t reads = 0, writes = 0, executes = 0, other = 0, j = i;
        do {
            switch (events[j].access) {
            case 0: ++reads; break;
            case 1: ++writes; break;
            case 8: ++executes; break;
            default: ++other; break;
            }
            ++j;
        } while (j < s.recorded && Same(key, events[j]));
        fprintf(file, "%u,%u,%zu,0x%llX,%u,%u,%u,%u,%u\n", key.phase,
                key.offset, key.offset % selection.stride,
                static_cast<unsigned long long>(key.eip), key.thread,
                reads, writes, executes, other);
        i = j;
    }
    const bool failed = ferror(file) != 0;
    const int closed = fclose(file);
    if (failed || closed != 0) {
        InterlockedIncrement(&counters.report);
        return 0;
    }
    return 1;
}

#else
extern "C" int kntwr_veh_census_select(size_t, size_t, size_t, size_t, size_t, uint32_t) { return 0; }
extern "C" int kntwr_veh_census_arm(void*, size_t, const wchar_t*) { return 0; }
extern "C" int kntwr_veh_census_window_begin(uint32_t) { return 0; }
extern "C" int kntwr_veh_census_disarm(void) { return 1; }
extern "C" int kntwr_veh_census_report(void) { return 0; }
extern "C" int kntwr_veh_census_release(void) { return 1; }
extern "C" void kntwr_veh_census_snapshot(kntwr_veh_census_stats* out) {
    if (out) *out = {};
}
#endif
