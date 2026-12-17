#pragma once
#include <windows.h>
#include <atomic>
#include <initializer_list>
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"
#include "native_formation_queue.h"

namespace kntwr_unit_phases {
using U = uint32_t;
struct Row { uint64_t calls, total, peak; };
inline Row totals[KNTWR_UNIT_PHASE_COUNT];
inline uint8_t* code;

// Only the tick owner enters the private copy. Publish once per tick, never
// rounding individual calls to microseconds or exposing torn pairs to the monitor.
constexpr U phaseWords = KNTWR_UNIT_PHASE_WORDS + KNTWR_QUEUE_PHASE_WORDS;
inline std::atomic<U> sequence, published[phaseWords];
inline void Publish() {
    U words[phaseWords];
    static_assert(sizeof words == sizeof totals && std::atomic<U>::is_always_lock_free);
    memcpy(words, totals, sizeof words);
    const U seq = sequence.load(std::memory_order_relaxed);
    sequence.store(seq + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    for (U i = 0; i < phaseWords; ++i) published[i].store(words[i], std::memory_order_relaxed);
    sequence.store(seq + 2, std::memory_order_release);
}
inline void Snapshot(volatile U* out, volatile U* queue) {
    const U seq = sequence.load(std::memory_order_acquire);
    if (seq & 1) return;
    U words[phaseWords];
    for (U i = 0; i < phaseWords; ++i) words[i] = published[i].load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (seq != sequence.load(std::memory_order_relaxed)) return;
    memcpy(const_cast<U*>(out), words, KNTWR_UNIT_PHASE_WORDS * sizeof(U));
    memcpy(const_cast<U*>(queue), words + KNTWR_UNIT_PHASE_WORDS, KNTWR_QUEUE_PHASE_WORDS * sizeof(U));
}

inline void Record(kntwr_unit_phase phase, uint64_t elapsed) {
    auto& row = totals[phase];
    ++row.calls;
    row.total += elapsed;
    if (elapsed > row.peak) row.peak = elapsed;
}

using Native = U (__fastcall*)(void*);
inline U imageDelta;
inline bool inQueue;
inline void QueueEnd(U table, U slot, unsigned long long elapsed, bool, U) {
    const U vt = table - imageDelta;
    Record(slot != kntwr_formation_queue::kSlotLast ? KNTWR_FORM_PHASE_queue_other :
           vt == 0x1325470 ? KNTWR_FORM_PHASE_queue_r2 :
           vt == 0x1325428 ? KNTWR_FORM_PHASE_queue_command_fsm :
           vt == 0x13239F0 ? KNTWR_FORM_PHASE_queue_relayout :
           vt == 0x1324B54 ? KNTWR_FORM_PHASE_queue_order : KNTWR_FORM_PHASE_queue_other, elapsed);
}
inline void RunQueue(void* queue, kntwr_formation_queue::EraseFn erase, const kntwr_formation_queue::Probe& probe) {
    const bool saved = inQueue;
    inQueue = true;
    __try { kntwr_formation_queue::Run(queue, erase, &probe); }
    __finally { inQueue = saved; }
}
inline U __fastcall Queue(void* queue, void*) {
    const kntwr_formation_queue::Probe probe{0, 0, nullptr, &QueueEnd};
    RunQueue(queue, reinterpret_cast<kntwr_formation_queue::EraseFn>(kntwr_formation_queue::kNativeEraseVa + imageDelta), probe);
    return 0; // EAX dead at 580B7F.
}
constexpr U prepOffset = 0x280, formOffset = 0x510, aggregateOffset = 0x6F0;
inline U Aggregate() { return reinterpret_cast<U>(code + aggregateOffset); }

// Entries used by both stock and patched images. Normalize HIGHLOW words just
// for the source pin; the copy itself retains live addresses.
struct Body {
    U va, source;
    uint8_t* copy;
    bool Pin(U size, uint64_t expected, const uint16_t* relocations = nullptr, U count = 0) const {
        memcpy(copy, reinterpret_cast<const void*>(source), size);
        uint64_t hash = 0xcbf29ce484222325ull;
        for (U i = 0; i < size;) {
            const bool absolute = count && *relocations == i;
            U word = copy[i];
            if (absolute) {
                memcpy(&word, copy + i, sizeof word);
                word -= imageDelta;
                ++relocations;
                --count;
            }
            const U bytes = absolute ? 4 : 1;
            for (U j = 0; j < bytes; ++j) {
                hash = (hash ^ static_cast<uint8_t>(word)) * 0x100000001b3ull;
                word >>= 8;
            }
            i += bytes;
        }
        return !count && hash == expected;
    }
    U Target(U site) const {
        const U at = source + (site - va);
        U rel;
        memcpy(&rel, reinterpret_cast<const void*>(at + 1), sizeof rel);
        return at + 5 + rel;
    }
    void Redirect(U site, U target) const {
        uint8_t* p = copy + (site - va);
        const U rel = target - (reinterpret_cast<U>(p) + 5);
        memcpy(p + 1, &rel, sizeof rel);
    }
};

template<U Site, kntwr_unit_phase Phase, class... Args> struct Call {
    using TargetFn = U (__fastcall*)(void*, void*, Args...);
    static inline TargetFn target;
    static U __fastcall Gate(void* self, void* edx, Args... args) {
        LARGE_INTEGER begin, end;
        QueryPerformanceCounter(&begin);
        const U result = target(self, edx, args...);
        QueryPerformanceCounter(&end);
        Record(Phase, end.QuadPart - begin.QuadPart);
        return result;
    }
    static bool Bind(const Body& body, U entry = 0) {
        if (body.copy[Site - body.va] != (Site == 0x57F2F5 ? 0xE9 : 0xE8)) return false;
        target = reinterpret_cast<TargetFn>(entry ? entry : body.Target(Site));
        body.Redirect(Site, reinterpret_cast<U>(&Gate));
        return true;
    }
};

inline U __cdecl Recorder(U a, U b, U c, U d, U e) {
    LARGE_INTEGER begin, end;
    QueryPerformanceCounter(&begin);
    const U result = reinterpret_cast<U (__cdecl*)(U,U,U,U,U)>(0xDACDC0 + imageDelta)(a,b,c,d,e);
    QueryPerformanceCounter(&end);
    Record(KNTWR_FORM_PHASE_recorder, end.QuadPart - begin.QuadPart);
    return result;
}

// 585D50 keeps the cursor but reloads both end operands after each callback.
template<class Visit> inline void Walk(U unit, U loop, Visit visit) {
    const U list = unit + (loop ? 0xAD0 : 0xAB4);
    U cursor = *reinterpret_cast<const volatile U*>(list);
    U end = cursor + 4 * *reinterpret_cast<const volatile U*>(list - 4);
    while (cursor != end) {
        const U obj = *reinterpret_cast<const volatile U*>(cursor);
        const U callee = *reinterpret_cast<const U*>(*reinterpret_cast<const U*>(obj) + 0xC);
        visit(callee, reinterpret_cast<void*>(obj), loop);
        const U count = *reinterpret_cast<const volatile U*>(list - 4);
        cursor += 4;
        end = *reinterpret_cast<const volatile U*>(list) + 4 * count;
    }
}
inline void Member(U callee, U loop, uint64_t elapsed) {
    Record(loop ? KNTWR_FORM_PHASE_list_ad0 : KNTWR_FORM_PHASE_list_ab4, elapsed);
    if (callee == 0x580A30 + imageDelta) Record(KNTWR_FORM_PHASE_infantry, elapsed);
}
inline U __fastcall Formation(void* unit) {
    for (U i = 0; i < 2; ++i) {
        Walk(reinterpret_cast<U>(unit), i, [](U callee, void* obj, U loop) {
            const U entry = callee == 0x580A30 + imageDelta ? reinterpret_cast<U>(code + formOffset) : callee;
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            reinterpret_cast<Native>(entry)(obj);
            QueryPerformanceCounter(&end);
            Member(callee, loop, end.QuadPart - begin.QuadPart);
        });
    }
    return 0; // EAX dead at 5820E3.
}

using Regroup = Call<0x57F07A, KNTWR_PREP_PHASE_regroup, U>;
using Bounds = Call<0x57F081, KNTWR_PREP_PHASE_bounds>;
inline Native Preparation(U prefix) {
    // These are the only two calls replaced in ARMY_PREP_BOUNDS. Select
    // their real targets at the same owner-epoch decision as the untimed path.
    const Body first{0x57F070, prefix, nullptr};
    Regroup::target = reinterpret_cast<Regroup::TargetFn>(first.Target(0x57F07A));
    Bounds::target = reinterpret_cast<Bounds::TargetFn>(first.Target(0x57F081));
    return reinterpret_cast<Native>(code + prepOffset);
}
inline void Stop() {
    if (code) VirtualFree(code, 0, MEM_RELEASE);
    code = nullptr;
}
inline U Start(U resident, U delta) {
    constexpr U size = aggregateOffset + 0x24A;
    code = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return 0;
    imageDelta = delta;
    const Body unit{0x581F30, resident, code};
    const Body prep{0x57F070, 0x57F070 + delta, code + prepOffset};
    const Body form{0x580A30, 0x580A30 + delta, code + formOffset};
    const Body agg{0x53C180, 0x53C180 + delta, code + aggregateOffset};
    constexpr uint16_t formRel[] = {0x1CC};
    constexpr uint16_t aggRel[] = {
        0x3C,0x44,0x7D,0x84,0x92,0xC7,0xD6,0xDE,0x10C,0x117,0x127,0x138,
        0x169,0x16F,0x1B8,0x1D3,0x1DF,0x1EB,0x1F7,0x204,0x215,0x223,0x22F,0x239
    };
    if (!prep.Pin(0x28A, 0xDC488FFCB0E29DA7ull) ||
        !form.Pin(0x1DF, 0x6930AC89DE68DCC9ull, formRel, _countof(formRel)) ||
        !agg.Pin(0x24A, 0xBFFF5B12D16F0241ull, aggRel, _countof(aggRel))) {
        Stop();
        return 0;
    }
    // ARMY_UNIT is already authenticated by the clone builder. Keep its three
    // runtime gates; a stock image has no gates, and enters our copies directly.
    memcpy(code, reinterpret_cast<const void*>(resident), 0x277);
    const bool stock = resident == 0x581F30 + delta;
    if (!Call<0x581F67, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581F9B, KNTWR_UNIT_PHASE_command_pop>::Bind(unit) ||
        !Call<0x581FBF, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581FCB, KNTWR_UNIT_PHASE_command_check, U>::Bind(unit) ||
        !Call<0x581FD6, KNTWR_UNIT_PHASE_other>::Bind(unit) ||
        !Call<0x581FFB, KNTWR_UNIT_PHASE_preparation>::Bind(unit, stock ? reinterpret_cast<U>(prep.copy) : 0) ||
        !Call<0x582002, KNTWR_UNIT_PHASE_post_preparation>::Bind(unit) ||
        !Call<0x58202E, KNTWR_UNIT_PHASE_fsm>::Bind(unit) ||
        !Call<0x58203A, KNTWR_UNIT_PHASE_commands>::Bind(unit) ||
        !Call<0x5820A0, KNTWR_UNIT_PHASE_driver_remove, U>::Bind(unit) ||
        !Call<0x5820DE, KNTWR_UNIT_PHASE_formations>::Bind(unit, stock ? reinterpret_cast<U>(&Formation) : 0) ||
        !Call<0x582112, KNTWR_UNIT_PHASE_attachment_remove, U>::Bind(unit) ||
        !Call<0x582125, KNTWR_UNIT_PHASE_unit_flags>::Bind(unit) ||
        !Call<0x582134, KNTWR_UNIT_PHASE_controller_dc8>::Bind(unit) ||
        !Call<0x582143, KNTWR_UNIT_PHASE_controller_dcc>::Bind(unit) ||
        !Call<0x58214A, KNTWR_UNIT_PHASE_engagement>::Bind(unit) ||
        !Call<0x582187, KNTWR_UNIT_PHASE_bookkeeping>::Bind(unit) ||

        !Regroup::Bind(prep) ||
        !Bounds::Bind(prep) ||
        !Call<0x57F08E, KNTWR_PREP_PHASE_candidates>::Bind(prep) ||
        !Call<0x57F099, KNTWR_PREP_PHASE_controller_c78>::Bind(prep) ||
        !Call<0x57F0A4, KNTWR_PREP_PHASE_other>::Bind(prep) ||
        !Call<0x57F0C0, KNTWR_PREP_PHASE_transition, U,U,U,U,U>::Bind(prep) ||
        !Call<0x57F138, KNTWR_PREP_PHASE_controller_c00, U,U>::Bind(prep) ||
        !Call<0x57F232, KNTWR_PREP_PHASE_reset_formation>::Bind(prep) ||
        !Call<0x57F286, KNTWR_PREP_PHASE_other>::Bind(prep) ||
        !Call<0x57F28E, KNTWR_PREP_PHASE_order, U,U,U,U,U,U>::Bind(prep) ||
        !Call<0x57F2B3, KNTWR_PREP_PHASE_command, U>::Bind(prep) ||
        !Call<0x57F2E4, KNTWR_PREP_PHASE_attachment, U,U>::Bind(prep) ||
        !Call<0x57F2F5, KNTWR_PREP_PHASE_other>::Bind(prep) || // E9 tail; same plain ret

        !Call<0x580A3F, KNTWR_FORM_PHASE_dirty_a>::Bind(form) ||
        !Call<0x580A56, KNTWR_FORM_PHASE_dirty_b>::Bind(form) ||
        !Call<0x580A7C, KNTWR_FORM_PHASE_aggregate, U>::Bind(form, Aggregate()) ||
        !Call<0x580AB5, KNTWR_FORM_PHASE_fsm>::Bind(form) ||
        !Call<0x580AFA, KNTWR_FORM_PHASE_command_predicate, U>::Bind(form) ||
        !Call<0x580B34, KNTWR_FORM_PHASE_command_constructor, U,U,U>::Bind(form) ||
        !Call<0x580B7A, KNTWR_FORM_PHASE_queue>::Bind(form, reinterpret_cast<U>(&Queue)) ||
        !Call<0x580B85, KNTWR_FORM_PHASE_tail>::Bind(form) ||
        !Call<0x53C371, KNTWR_FORM_PHASE_geometry, U>::Bind(agg)) {
        Stop();
        return 0;
    }
    form.Redirect(0x580C00, reinterpret_cast<U>(&Recorder));
    for (U site : {0x580B05u,0x580B1Fu,0x580BADu,0x580BB4u}) form.Redirect(site, form.Target(site));

    for (U site : {0x53C19Du,0x53C1F6u,0x53C24Fu,0x53C2A0u,0x53C327u,0x53C359u,
                   0x53C365u,0x53C37Du,0x53C399u,0x53C3B3u,0x53C3BDu}) agg.Redirect(site, agg.Target(site));

    DWORD old;
    if (!VirtualProtect(code, size, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), code, size)) {
        Stop();
        return 0;
    }
    memset(totals, 0, sizeof totals);
    Publish();
    return reinterpret_cast<U>(code);
}
} // namespace kntwr_unit_phases
