#pragma once
#include <windows.h>
#include <atomic>
#include <stdint.h>
#include <string.h>
#include "kntwr_runtime.h"

namespace kntwr_unit_phases {
using U = uint32_t;
struct Row { uint64_t calls, total, peak; };
inline Row totals[KNTWR_UNIT_PHASE_COUNT];
inline uint8_t* code;

// Only the tick owner enters the private copy. Publish once per tick, never
// rounding individual calls to microseconds or exposing torn pairs to the monitor.
inline std::atomic<U> sequence, published[KNTWR_UNIT_PHASE_WORDS];
inline void Publish() {
    U words[KNTWR_UNIT_PHASE_WORDS];
    static_assert(sizeof words == sizeof totals && std::atomic<U>::is_always_lock_free);
    memcpy(words, totals, sizeof words);
    const U seq = sequence.load(std::memory_order_relaxed);
    sequence.store(seq + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    for (U i = 0; i < KNTWR_UNIT_PHASE_WORDS; ++i) published[i].store(words[i], std::memory_order_relaxed);
    sequence.store(seq + 2, std::memory_order_release);
}
inline void Snapshot(volatile U* out) {
    const U seq = sequence.load(std::memory_order_acquire);
    if (seq & 1) return;
    U words[KNTWR_UNIT_PHASE_WORDS];
    for (U i = 0; i < KNTWR_UNIT_PHASE_WORDS; ++i) words[i] = published[i].load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (seq == sequence.load(std::memory_order_relaxed)) memcpy(const_cast<U*>(out), words, sizeof words);
}

// Same thiscall adapter as the army gates: ECX receiver, zero or one
// callee-cleaned stack word, only AL/EAX used by the continuation.
template<U Site, kntwr_unit_phase Phase, class... Args> struct Call {
    using Native = U (__fastcall*)(void*, void*, Args...);
    static inline Native target;
    static U __fastcall Gate(void* self, void* edx, Args... args) {
        LARGE_INTEGER begin, end;
        QueryPerformanceCounter(&begin);
        const U result = target(self, edx, args...);
        QueryPerformanceCounter(&end);
        const uint64_t elapsed = end.QuadPart - begin.QuadPart;
        auto& row = totals[Phase];
        ++row.calls;
        row.total += elapsed;
        if (elapsed > row.peak) row.peak = elapsed;
        return result;
    }
    static bool Bind(U resident) {
        constexpr U offset = Site - 0x581F30;
        if (code[offset] != 0xE8) return false;
        U rel;
        memcpy(&rel, code + offset + 1, sizeof rel);
        target = reinterpret_cast<Native>(resident + offset + 5 + rel);
        rel = reinterpret_cast<U>(&Gate) - (reinterpret_cast<U>(code) + offset + 5);
        memcpy(code + offset + 1, &rel, sizeof rel);
        return true;
    }
};
inline void Stop() {
    if (code) VirtualFree(code, 0, MEM_RELEASE);
    code = nullptr;
}
inline U Start(U resident) {
    // ARMY_UNIT is one hash-checked span with exactly these 17 rel32 fixups.
    // Keep the resident destinations, including the prep/FSM/formation gates.
    constexpr U size = 0x277;
    code = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return 0;
    memcpy(code, reinterpret_cast<const void*>(resident), size);
    DWORD old;
    if (!Call<0x581F67, KNTWR_UNIT_PHASE_other>::Bind(resident) ||
        !Call<0x581F9B, KNTWR_UNIT_PHASE_command_pop>::Bind(resident) ||
        !Call<0x581FBF, KNTWR_UNIT_PHASE_other>::Bind(resident) ||
        !Call<0x581FCB, KNTWR_UNIT_PHASE_command_check, U>::Bind(resident) ||
        !Call<0x581FD6, KNTWR_UNIT_PHASE_other>::Bind(resident) ||
        !Call<0x581FFB, KNTWR_UNIT_PHASE_preparation>::Bind(resident) ||
        !Call<0x582002, KNTWR_UNIT_PHASE_post_preparation>::Bind(resident) ||
        !Call<0x58202E, KNTWR_UNIT_PHASE_fsm>::Bind(resident) ||
        !Call<0x58203A, KNTWR_UNIT_PHASE_commands>::Bind(resident) ||
        !Call<0x5820A0, KNTWR_UNIT_PHASE_driver_remove, U>::Bind(resident) ||
        !Call<0x5820DE, KNTWR_UNIT_PHASE_formations>::Bind(resident) ||
        !Call<0x582112, KNTWR_UNIT_PHASE_attachment_remove, U>::Bind(resident) ||
        !Call<0x582125, KNTWR_UNIT_PHASE_unit_flags>::Bind(resident) ||
        !Call<0x582134, KNTWR_UNIT_PHASE_controller_dc8>::Bind(resident) ||
        !Call<0x582143, KNTWR_UNIT_PHASE_controller_dcc>::Bind(resident) ||
        !Call<0x58214A, KNTWR_UNIT_PHASE_engagement>::Bind(resident) ||
        !Call<0x582187, KNTWR_UNIT_PHASE_bookkeeping>::Bind(resident) ||
        !VirtualProtect(code, size, PAGE_EXECUTE_READ, &old) || !FlushInstructionCache(GetCurrentProcess(), code, size)) {
        Stop();
        return 0;
    }
    memset(totals, 0, sizeof totals);
    Publish();
    return reinterpret_cast<U>(code);
}
} // namespace kntwr_unit_phases
