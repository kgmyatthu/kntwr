#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stdint.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <xmmintrin.h>
#include "kntwr_runtime.h"
#include <intrin.h>
#include "kntwr_sample_stream.h"

namespace {
using U = uint32_t;
using Probe = U (__stdcall*)(U, U);
volatile LONG done, ready;
volatile U result, fpChanged, callerReturn;
__declspec(noinline) U Leaf() {
    U value = 1;
    callerReturn = static_cast<U>(reinterpret_cast<uintptr_t>(_ReturnAddress()));
    while (!InterlockedCompareExchange(&done, 0, 0)) value = value * 1664525u + 1013904223u;
    return value;
}
__declspec(noinline) U Caller() {
    const U value = Leaf();
    result = value;
    return value + 1;
}
DWORD WINAPI Worker(void*) {
    const U saved = _mm_getcsr();
    const U configured = (saved & ~0x6000u) | 0x4000u;
    _mm_setcsr(configured);
    InterlockedExchange(&ready, 1);
    const U value = Caller();
    fpChanged = _mm_getcsr() != configured;
    _mm_setcsr(saved);
    result = value;
    return 0;
}
bool WaitAtLeast(const volatile U* value, U minimum) {
    const ULONGLONG deadline = GetTickCount64() + 2000;
    while (*value < minimum && GetTickCount64() < deadline) Sleep(1);
    return *value >= minimum;
}
uint64_t Wide(const U* words) { return words[0] | (static_cast<uint64_t>(words[1]) << 32); }
void CopyHeader(const volatile U* ring, U* header) {
    for (U i = 0; i < KNTWR_NTS1_HEADER_WORDS; ++i) header[i] = ring[i];
}
void ValidateHeader(const U* h, DWORD tid, unsigned char* ring, HMODULE runtime) {
    LARGE_INTEGER frequency;
    assert(QueryPerformanceFrequency(&frequency));
    assert(h[KNTWR_NTS1_H_MAGIC] == KNTWR_NTS1_MAGIC && h[KNTWR_NTS1_H_VERSION] == 1);
    assert(h[KNTWR_NTS1_H_HEADER_BYTES] == KNTWR_NTS1_HEADER_BYTES);
    assert(h[KNTWR_NTS1_H_RECORD_BYTES] == KNTWR_NTS1_RECORD_BYTES);
    assert(h[KNTWR_NTS1_H_CAPACITY] == KNTWR_NTS1_CAPACITY);
    assert(Wide(h + KNTWR_NTS1_H_QPC_FREQ_LO) == static_cast<uint64_t>(frequency.QuadPart));
    assert(h[KNTWR_NTS1_H_IMAGE_BASE] == reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
    assert(h[KNTWR_NTS1_H_RUNTIME_BASE] == reinterpret_cast<uintptr_t>(runtime));
    assert(h[KNTWR_NTS1_H_IMAGE_CODE_BYTES] && h[KNTWR_NTS1_H_RUNTIME_CODE_BYTES]);
    assert(h[KNTWR_NTS1_H_IMAGE_SIZE] >= h[KNTWR_NTS1_H_IMAGE_CODE_BYTES]);
    assert(h[KNTWR_NTS1_H_RUNTIME_SIZE] >= h[KNTWR_NTS1_H_RUNTIME_CODE_BYTES]);
    assert(h[KNTWR_NTS1_H_DICT_CAPACITY] == KNTWR_NTS1_DICT_CAPACITY);
    assert(h[KNTWR_NTS1_H_DICT_OFFSET] == KNTWR_NTS1_DICT_OFFSET);
    assert(h[KNTWR_NTS1_H_RECORDS_OFFSET] == KNTWR_NTS1_RECORDS_OFFSET);
    assert(h[KNTWR_NTS1_H_TRAILER_BYTES] == KNTWR_NTS1_TRAILER_BYTES);
    assert(h[KNTWR_NTS1_H_SCAN_WORDS] == KNTWR_NTS1_SCAN_WORDS);
    assert(h[KNTWR_NTS1_H_MAX_CANDIDATES] == KNTWR_NTS1_MAX_CANDIDATES);
    assert(h[KNTWR_NTS1_H_MAX_SITES] == KNTWR_NTS1_MAX_SITES);
    assert(h[KNTWR_NTS1_H_SELF_VA] == reinterpret_cast<uintptr_t>(ring));
    assert(Wide(h + KNTWR_NTS1_H_NONCE_LO) != 0);
    assert(h[KNTWR_NTS1_H_MAIN_THREAD_ID] == tid && h[KNTWR_NTS1_H_SAMPLER_THREAD_ID] != 0);
    assert(h[KNTWR_NTS1_H_SAMPLER_THREAD_ID] != tid);
    assert(h[KNTWR_NTS1_H_FLAGS] == 0);
    assert(h[KNTWR_NTS1_H_DICT_COUNT] == 0 && h[KNTWR_NTS1_H_DICT_OVERFLOW] == 0);
    assert(h[KNTWR_NTS1_H_CLONE_BASE] == 0 && h[KNTWR_NTS1_H_CLONE_BYTES] == 0);
    const U* dict = reinterpret_cast<const U*>(ring + KNTWR_NTS1_DICT_OFFSET);
    for (U i = 0; i < KNTWR_NTS1_DICT_CAPACITY * 3; ++i) assert(dict[i] == 0);
    for (U i = KNTWR_NTS1_H_USED_WORDS; i < KNTWR_NTS1_HEADER_WORDS; ++i) assert(h[i] == 0);
}
void ValidateRecords(const U* h, unsigned char* ring, DWORD tid) {
    bool sawCandidate = false;
    uint64_t previous = 0;
    const U count = h[KNTWR_NTS1_H_WRITE_SEQ];
    assert(count >= 3 && count < KNTWR_NTS1_CAPACITY);
    for (U seq = 0; seq < count; ++seq) {
        const U* r = reinterpret_cast<const U*>(ring + KNTWR_NTS1_RECORDS_OFFSET) + seq * KNTWR_NTS1_RECORD_WORDS;
        assert(r[KNTWR_NTS1_R_SEQ] == seq && r[KNTWR_NTS1_R_TAIL] == seq);
        assert(r[KNTWR_NTS1_R_TID] == tid);
        const uint64_t qpc = Wide(r + KNTWR_NTS1_R_QPC_LO);
        assert(qpc && qpc >= previous);
        previous = qpc;
        assert(r[KNTWR_NTS1_R_ACTUAL_GATE] == 0 && r[KNTWR_NTS1_R_SELECTED_GATE] == 0);
        assert(Wide(r + KNTWR_NTS1_R_TICK_START_LO) == 0 && Wide(r + KNTWR_NTS1_R_TICK_END_LO) == 0);
        const U flags = r[KNTWR_NTS1_R_FLAGS];
        assert((flags & (KNTWR_NTS1_CONTEXT_OK | KNTWR_NTS1_MAIN | KNTWR_NTS1_RESUME_OK)) ==
               (KNTWR_NTS1_CONTEXT_OK | KNTWR_NTS1_MAIN | KNTWR_NTS1_RESUME_OK));
        assert(!(flags & (KNTWR_NTS1_OWNER | KNTWR_NTS1_SELECTED | KNTWR_NTS1_AI_WORKER | 0xC000u)));
        assert(((flags >> 5) & 7) <= 6 && (flags >> 24) == 0);
        assert(r[KNTWR_NTS1_R_EIP] && r[KNTWR_NTS1_R_ESP]);
        MEMORY_BASIC_INFORMATION memory;
        assert(VirtualQuery(reinterpret_cast<void*>(r[KNTWR_NTS1_R_EIP]), &memory, sizeof(memory)));
        assert(memory.State == MEM_COMMIT && (memory.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)));
        assert(r[KNTWR_NTS1_R_SUSPEND_WINDOW] && r[KNTWR_NTS1_R_STACK_WORDS] <= KNTWR_NTS1_SCAN_WORDS);
        const U candidates = (flags >> 16) & 0xFF;
        assert(candidates <= KNTWR_NTS1_MAX_CANDIDATES);
        U lastIndex = 0;
        for (U i = 0; i < KNTWR_NTS1_MAX_CANDIDATES; ++i) {
            const U index = (r[KNTWR_NTS1_R_INDICES + i / 2] >> (16 * (i % 2))) & 0xFFFF;
            const U address = r[KNTWR_NTS1_R_CANDIDATES + i];
            if (i >= candidates) { assert(!address && !index); continue; }
            assert(address && index < r[KNTWR_NTS1_R_STACK_WORDS] && (!i || index > lastIndex));
            lastIndex = index;
            if (address == callerReturn) sawCandidate = true;
        }
        for (U i = KNTWR_NTS1_R_SITE_RETURNS; i < KNTWR_NTS1_R_SUSPEND_WINDOW; ++i) assert(r[i] == 0);
    }
    assert(sawCandidate);
    assert(h[KNTWR_NTS1_H_SITE_STACK_UNAVAILABLE] == count);
    assert(h[KNTWR_NTS1_H_CONTEXT_FAILED] == 0 && h[KNTWR_NTS1_H_RESUME_FAILED] == 0);
}
}

int wmain(int argc, wchar_t** argv) {
    assert(argc == 2);
    HMODULE runtime = LoadLibraryW(argv[1]);
    assert(runtime);
    const auto probe = reinterpret_cast<Probe>(GetProcAddress(runtime, "kntwr_sample_stream_probe_v1"));
    auto ring = reinterpret_cast<unsigned char*>(GetProcAddress(runtime, "kntwr_samples_v1"));
    auto profile = reinterpret_cast<const volatile kntwr_profile_status*>(GetProcAddress(runtime, "kntwr_profile"));
    assert(probe && ring && profile);
    auto words = reinterpret_cast<const volatile U*>(ring);
    DWORD tid;
    HANDLE worker = CreateThread(nullptr, 0, Worker, nullptr, 0, &tid);
    assert(worker && WaitAtLeast(reinterpret_cast<const volatile U*>(&ready), 1));

    U before[KNTWR_NTS1_HEADER_WORDS], h[KNTWR_NTS1_HEADER_WORDS];
    CopyHeader(words, before);
    assert(probe(tid, 0) == 0);
    assert(WaitAtLeast(&profile->rounds, 3));
    assert(probe(0, 0) == 0);
    CopyHeader(words, h);
    assert(memcmp(before, h, sizeof(h)) == 0);

    assert(probe(tid, KNTWR_SAMPLE_STREAM) == 0);
    assert(WaitAtLeast(words + KNTWR_NTS1_H_WRITE_SEQ, 3));
    assert(probe(0, 0) == 0);
    CopyHeader(words, h);
    ValidateHeader(h, tid, ring, runtime);
    ValidateRecords(h, ring, tid);
    const uint64_t nonce = Wide(h + KNTWR_NTS1_H_NONCE_LO);
    const U finalSequence = words[KNTWR_NTS1_H_WRITE_SEQ];
    Sleep(15);
    assert(words[KNTWR_NTS1_H_WRITE_SEQ] == finalSequence);

    // The sampler must undo only its own suspension, including an already-suspended target.
    assert(SuspendThread(worker) == 0);
    assert(probe(tid, KNTWR_SAMPLE_STREAM) == 0);
    assert(WaitAtLeast(words + KNTWR_NTS1_H_WRITE_SEQ, 3));
    assert(probe(0, 0) == 0);
    CopyHeader(words, h);
    ValidateHeader(h, tid, ring, runtime);
    ValidateRecords(h, ring, tid);
    assert(Wide(h + KNTWR_NTS1_H_NONCE_LO) != nonce);
    assert(ResumeThread(worker) == 1);

    assert(probe(tid, 0) == 0);
    assert(WaitAtLeast(&profile->rounds, 2));
    assert(probe(0, 0) == 0);
    assert(words[KNTWR_NTS1_H_MAGIC] == 0);
    assert(words[KNTWR_NTS1_H_WRITE_SEQ] == h[KNTWR_NTS1_H_WRITE_SEQ]);
    InterlockedExchange(&done, 1);
    assert(WaitForSingleObject(worker, 2000) == WAIT_OBJECT_0);
    assert(!fpChanged);
    CloseHandle(worker);
    FreeLibrary(runtime);
    puts("real sample stream: disabled, context/scan, publication, restart, resume count and FP state passed");
    return 0;
}
