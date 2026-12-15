#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <wchar.h>
#include <algorithm>
#include "kntwr_runtime.h"
#include "kntwr_profile.h"
#include "core/kntwr_guard.h"
#include "clones/kntwr_clones.h"
#include "ai/kntwr_ai_census.h"

extern "C" {
extern volatile kntwr_status kntwr_state;
__declspec(dllexport) volatile kntwr_profile_status kntwr_profile = {
    KNTWR_PROFILE_ABI, sizeof(kntwr_profile_status), KNTWR_PROFILE_BUCKET_BYTES
};
__declspec(dllexport) __declspec(align(64)) unsigned char kntwr_samples_v1[KNTWR_NTS1_TRAILER_BYTES];
}
volatile uint32_t* kntwr_profile_tick_gate;
volatile uint32_t* kntwr_profile_main_tick_gate;
volatile uint32_t kntwr_profile_storm_threshold_ms;
volatile uint32_t kntwr_profile_storm_admitted;
volatile uint32_t kntwr_profile_storm_rejected;
volatile uint32_t kntwr_grid_census_site;

namespace {
using U = uint32_t;
SRWLOCK sampleLock = SRWLOCK_INIT;
HANDLE sampler, stopEvent, timer;
HANDLE threads[KNTWR_PROFILE_THREADS];
bool active;
U imageBase, imageSize, runtimeBase, runtimeSize, cloneBase, cloneSize, tbbBase, tbbSize;
U imageCodeBytes, runtimeCodeBytes, histogramBytes;
U waitStubs[6];
U* histogram;
U* tickHistogram;
U* framesHistogram;
U* mainHistograms[KNTWR_PROFILE_MAIN_PHASES];
U* framesSeen;
kntwr_profile_runtime_header* runtimeProfile;
U* runtimeHistograms[KNTWR_PROFILE_RUNTIME_HISTOGRAMS];
U frameBuckets[1024];
U frameChain[KNTWR_PROFILE_CHAIN_DEPTH];
LARGE_INTEGER frequency;
__declspec(align(8)) volatile LONGLONG lastTickEnd;
__declspec(align(8)) volatile LONGLONG lastTickStart;
__declspec(align(8)) volatile LONGLONG stormEntry; // QPC when the selected site (18) was entered, set before its gate word
LONGLONG postTickWindow, startTickWindow;
U mainWaitHandles[MAXIMUM_WAIT_OBJECTS];
// Preallocated exact handle counts, not a misleading first-eight or approximate
// heavy-hitter counter. Overflow is explicit if an unusually diverse run fills it.
struct WaitCount { U handle, count; } waitCounts[4096];
struct PhaseWaitCount { U handle, kind, count; } mainWaitCounts[KNTWR_PROFILE_MAIN_PHASES][4096];
struct ModuleRange { U base, size, kind; } modules[256];
U moduleCount;
bool sampleStream;
const kntwr_clone_set* sampleClones;
uint64_t lastSampleNonce;
U streamRecord[KNTWR_NTS1_RECORD_WORDS];
volatile U* StreamHeader() { return reinterpret_cast<volatile U*>(kntwr_samples_v1); }

void ResetSampleStream() {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t nonce = static_cast<uint64_t>(now.QuadPart);
    if (nonce <= lastSampleNonce) nonce = lastSampleNonce + 1;
    lastSampleNonce = nonce;
    volatile U* h = StreamHeader();
    InterlockedExchange(reinterpret_cast<volatile LONG*>(h), 0);
    ZeroMemory(kntwr_samples_v1 + sizeof(U), KNTWR_NTS1_TRAILER_BYTES - sizeof(U));
    h[KNTWR_NTS1_H_VERSION] = KNTWR_NTS1_VERSION;
    h[KNTWR_NTS1_H_HEADER_BYTES] = KNTWR_NTS1_HEADER_BYTES;
    h[KNTWR_NTS1_H_RECORD_BYTES] = KNTWR_NTS1_RECORD_BYTES;
    h[KNTWR_NTS1_H_CAPACITY] = KNTWR_NTS1_CAPACITY;
    h[KNTWR_NTS1_H_QPC_FREQ_LO] = static_cast<U>(frequency.QuadPart);
    h[KNTWR_NTS1_H_QPC_FREQ_HI] = static_cast<U>(static_cast<uint64_t>(frequency.QuadPart) >> 32);
    h[KNTWR_NTS1_H_IMAGE_BASE] = imageBase;
    h[KNTWR_NTS1_H_IMAGE_CODE_BYTES] = imageCodeBytes;
    h[KNTWR_NTS1_H_RUNTIME_BASE] = runtimeBase;
    h[KNTWR_NTS1_H_RUNTIME_CODE_BYTES] = runtimeCodeBytes;
    h[KNTWR_NTS1_H_CLONE_BASE] = cloneBase;
    h[KNTWR_NTS1_H_CLONE_BYTES] = cloneSize;
    h[KNTWR_NTS1_H_DICT_CAPACITY] = KNTWR_NTS1_DICT_CAPACITY;
    h[KNTWR_NTS1_H_DICT_OFFSET] = KNTWR_NTS1_DICT_OFFSET;
    h[KNTWR_NTS1_H_RECORDS_OFFSET] = KNTWR_NTS1_RECORDS_OFFSET;
    h[KNTWR_NTS1_H_TRAILER_BYTES] = KNTWR_NTS1_TRAILER_BYTES;
    h[KNTWR_NTS1_H_SCAN_WORDS] = KNTWR_NTS1_SCAN_WORDS;
    h[KNTWR_NTS1_H_MAX_CANDIDATES] = KNTWR_NTS1_MAX_CANDIDATES;
    h[KNTWR_NTS1_H_MAX_SITES] = KNTWR_NTS1_MAX_SITES;
    h[KNTWR_NTS1_H_SELF_VA] = static_cast<U>(reinterpret_cast<uintptr_t>(kntwr_samples_v1));
    MEMORY_BASIC_INFORMATION memory = {};
    if (VirtualQuery(kntwr_samples_v1, &memory, sizeof(memory)))
        h[KNTWR_NTS1_H_ALLOC_VA] = static_cast<U>(reinterpret_cast<uintptr_t>(memory.AllocationBase));
    h[KNTWR_NTS1_H_NONCE_LO] = static_cast<U>(nonce);
    h[KNTWR_NTS1_H_NONCE_HI] = static_cast<U>(nonce >> 32);
    h[KNTWR_NTS1_H_MAIN_THREAD_ID] = kntwr_profile.main_thread_id;
    h[KNTWR_NTS1_H_SAMPLER_THREAD_ID] = sampler ? GetThreadId(sampler) : 0;
    h[KNTWR_NTS1_H_IMAGE_SIZE] = imageSize;
    h[KNTWR_NTS1_H_RUNTIME_SIZE] = runtimeSize;
    ZeroMemory(streamRecord, sizeof(streamRecord));
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG*>(h), KNTWR_NTS1_MAGIC);
}

void RememberSampleAddress(U address) {
    if (!sampleClones || address < cloneBase || address - cloneBase >= cloneSize) return;
    volatile U* h = StreamHeader();
    U* hash = reinterpret_cast<U*>(kntwr_samples_v1 + KNTWR_NTS1_SCAN_OFFSET + KNTWR_NTS1_SCAN_WORDS * sizeof(U));
    U* dict = reinterpret_cast<U*>(kntwr_samples_v1 + KNTWR_NTS1_DICT_OFFSET);
    U index = (address * 2654435761u) & (KNTWR_NTS1_DICT_CAPACITY - 1);
    for (U probe = 0; probe < KNTWR_NTS1_DICT_CAPACITY; ++probe, index = (index + 1) & (KNTWR_NTS1_DICT_CAPACITY - 1)) {
        if (hash[index] && dict[(hash[index] - 1) * 3] == address) return;
        if (hash[index]) continue;
        const U count = h[KNTWR_NTS1_H_DICT_COUNT];
        if (count == KNTWR_NTS1_DICT_CAPACITY) break;
        U clone = UINT32_MAX;
        h[KNTWR_NTS1_H_CLONE_ORIGIN_CALLS] = h[KNTWR_NTS1_H_CLONE_ORIGIN_CALLS] + 1;
        const U origin = kntwr_clone_origin(sampleClones, address, &clone);
        dict[count * 3] = address;
        dict[count * 3 + 1] = origin;
        dict[count * 3 + 2] = clone;
        hash[index] = count + 1;
        MemoryBarrier();
        h[KNTWR_NTS1_H_DICT_COUNT] = count + 1;
        return;
    }
    h[KNTWR_NTS1_H_DICT_OVERFLOW] = h[KNTWR_NTS1_H_DICT_OVERFLOW] + 1;
}

void PublishSample() {
    volatile U* h = StreamHeader();
    // 0xFFFFFFFF is reserved for partial publication; rotate identity before exhausting sequences.
    if (h[KNTWR_NTS1_H_WRITE_SEQ] == KNTWR_NTS1_PARTIAL - 1) {
        U saved[KNTWR_NTS1_RECORD_WORDS];
        CopyMemory(saved, streamRecord, sizeof(saved));
        ResetSampleStream();
        CopyMemory(streamRecord, saved, sizeof(saved));
    }
    RememberSampleAddress(streamRecord[KNTWR_NTS1_R_EIP]);
    const U count = (streamRecord[KNTWR_NTS1_R_FLAGS] >> 16) & 0xFF;
    for (U i = 0; i < count; ++i) RememberSampleAddress(streamRecord[KNTWR_NTS1_R_CANDIDATES + i]);
    const U flags = streamRecord[KNTWR_NTS1_R_FLAGS];
    if (!(flags & KNTWR_NTS1_CONTEXT_OK)) h[KNTWR_NTS1_H_CONTEXT_FAILED] = h[KNTWR_NTS1_H_CONTEXT_FAILED] + 1;
    if (!(flags & KNTWR_NTS1_RESUME_OK)) h[KNTWR_NTS1_H_RESUME_FAILED] = h[KNTWR_NTS1_H_RESUME_FAILED] + 1;
    if (flags & KNTWR_NTS1_STACK_UNREADABLE) h[KNTWR_NTS1_H_STACK_UNREADABLE] = h[KNTWR_NTS1_H_STACK_UNREADABLE] + 1;
    if (flags & KNTWR_NTS1_CANDIDATES_TRUNCATED) h[KNTWR_NTS1_H_CANDIDATES_TRUNCATED] = h[KNTWR_NTS1_H_CANDIDATES_TRUNCATED] + 1;
    // The measured timer's TLS stacks have no safe foreign-thread accessor; never invent site hints.
    h[KNTWR_NTS1_H_SITE_STACK_UNAVAILABLE] = h[KNTWR_NTS1_H_SITE_STACK_UNAVAILABLE] + 1;
    const U seq = h[KNTWR_NTS1_H_WRITE_SEQ];
    volatile U* record = reinterpret_cast<volatile U*>(kntwr_samples_v1 + KNTWR_NTS1_RECORDS_OFFSET) +
        (seq & (KNTWR_NTS1_CAPACITY - 1)) * KNTWR_NTS1_RECORD_WORDS;
    InterlockedExchange(reinterpret_cast<volatile LONG*>(record), static_cast<LONG>(KNTWR_NTS1_PARTIAL));
    for (U i = 1; i < KNTWR_NTS1_RECORD_WORDS - 1; ++i) record[i] = streamRecord[i];
    record[KNTWR_NTS1_R_TAIL] = seq;
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG*>(record), static_cast<LONG>(seq));
    MemoryBarrier();
    h[KNTWR_NTS1_H_WRITE_SEQ] = seq + 1;
}

bool InRange(U address, U base, U size) { return address >= base && address - base < size; }
U MainPhase() {
    // No retry/spin: the gate and boundary are observational near transitions.
    // Atomic 64-bit access prevents torn QPC reads on the 32-bit runtime.
    const LONGLONG ended = InterlockedCompareExchange64(&lastTickEnd, 0, 0);
    const bool during = kntwr_profile_main_tick_gate && *kntwr_profile_main_tick_gate;
    const LONGLONG started = during ? InterlockedCompareExchange64(&lastTickStart, 0, 0) : 0;
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (during)
        return started && now.QuadPart >= started && now.QuadPart - started < startTickWindow
            ? KNTWR_PROFILE_PHASE_A1 : KNTWR_PROFILE_PHASE_A2;
    return ended && now.QuadPart >= ended && now.QuadPart - ended <= postTickWindow
        ? KNTWR_PROFILE_PHASE_B : KNTWR_PROFILE_PHASE_C;
}

U WaitKind(U eip) {
    for (U i = 0; i < 6; ++i)
        if (waitStubs[i] && InRange(eip, waitStubs[i], 16)) return i;
    return 6;
}

U ModuleSize(U base) {
    if (!base) return 0;
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    return reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew)->OptionalHeader.SizeOfImage;
}
U ExecutableSpan(U base,U bytes) {
    const auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(base+dos->e_lfanew);
    const IMAGE_SECTION_HEADER* section=IMAGE_FIRST_SECTION(nt);
    U end=0;
    for(U i=0;i<nt->FileHeader.NumberOfSections;++i) {
        if (!(section[i].Characteristics&IMAGE_SCN_MEM_EXECUTE)) continue;
        const U size=(std::max)(section[i].Misc.VirtualSize,section[i].SizeOfRawData);
        if(section[i].VirtualAddress>bytes || size>bytes-section[i].VirtualAddress) return 0;
        end=(std::max)(end,static_cast<U>(section[i].VirtualAddress)+size);
    }
    return end;
}

U NamedModuleKind(const wchar_t* name) {
    if (!_wcsicmp(name, L"d3d9.dll")) return KNTWR_PROFILE_MODULE_D3D9;
    if (!_wcsnicmp(name, L"nv", 2) || !_wcsnicmp(name, L"atiu", 4) || !_wcsnicmp(name, L"ig", 2))
        return KNTWR_PROFILE_MODULE_DRIVER;
    if (!_wcsicmp(name, L"ntdll.dll")) return KNTWR_PROFILE_MODULE_NTDLL;
    if (!_wcsicmp(name, L"kernel32.dll")) return KNTWR_PROFILE_MODULE_KERNEL32;
    if (!_wcsicmp(name, L"tbb.dll")) return KNTWR_PROFILE_MODULE_TBB;
    if (!_wcsnicmp(name, L"msvcr", 5)) return KNTWR_PROFILE_MODULE_MSVCR;
    return KNTWR_PROFILE_MODULE_OTHER;
}

void RefreshModules() {
    // Toolhelp/CRT/module-name work only between rounds, never under suspension.
    moduleCount = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snapshot == INVALID_HANDLE_VALUE) {
        kntwr_profile.module_refresh_failed = kntwr_profile.module_refresh_failed + 1;
        return;
    }
    MODULEENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    BOOL more = Module32FirstW(snapshot, &entry);
    if (!more) kntwr_profile.module_refresh_failed = kntwr_profile.module_refresh_failed + 1;
    for (; more; more = Module32NextW(snapshot, &entry)) {
        const U kind = NamedModuleKind(entry.szModule);
        if (kind == KNTWR_PROFILE_MODULE_OTHER) continue;
        if (moduleCount == sizeof(modules) / sizeof(modules[0])) {
            kntwr_profile.module_omitted = kntwr_profile.module_omitted + 1;
            continue;
        }
        ModuleRange& range = modules[moduleCount++];
        range.base = static_cast<U>(reinterpret_cast<uintptr_t>(entry.modBaseAddr));
        range.size = entry.modBaseSize;
        range.kind = kind;
    }
    CloseHandle(snapshot);
}

U MainModule(U eip) {
    if (InRange(eip, imageBase, imageSize)) return KNTWR_PROFILE_MODULE_IMAGE;
    if (InRange(eip, runtimeBase, runtimeSize) || InRange(eip, cloneBase, cloneSize))
        return KNTWR_PROFILE_MODULE_KNTWR;
    for (U i = 0; i < moduleCount; ++i)
        if (InRange(eip, modules[i].base, modules[i].size)) return modules[i].kind;
    return KNTWR_PROFILE_MODULE_OTHER;
}

void SetThread(U slot, HANDLE handle, U id) {
    if (threads[slot]) CloseHandle(threads[slot]);
    if (kntwr_profile.thread_id[slot])
        kntwr_profile.thread_replaced = kntwr_profile.thread_replaced + 1;
    threads[slot] = handle;
    kntwr_profile.thread_id[slot] = id;
    kntwr_profile.thread_samples[slot] = 0;
    kntwr_profile.in_image[slot] = kntwr_profile.in_wait[slot] = kntwr_profile.in_tbb[slot] = 0;
}

void RefreshThreads() {
    for (U i = 0; i < KNTWR_PROFILE_THREADS; ++i) {
        DWORD exitCode;
        if (threads[i] && (!GetExitCodeThread(threads[i], &exitCode) || exitCode != STILL_ACTIVE)) {
            CloseHandle(threads[i]);
            threads[i] = nullptr; // Preserve the row until its slot is needed.
        }
    }
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        kntwr_profile.enumeration_failed = kntwr_profile.enumeration_failed + 1;
        return;
    }
    THREADENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    BOOL more = Thread32First(snapshot, &entry);
    if (!more) kntwr_profile.enumeration_failed = kntwr_profile.enumeration_failed + 1;
    const DWORD pid = GetCurrentProcessId();
    for (; more; more = Thread32Next(snapshot, &entry)) {
        if (entry.th32OwnerProcessID != pid || entry.th32ThreadID == GetCurrentThreadId()) continue;
        U freeSlot = KNTWR_PROFILE_THREADS;
        bool found = false;
        for (U i = 0; i < KNTWR_PROFILE_THREADS; ++i) {
            if (threads[i] && kntwr_profile.thread_id[i] == entry.th32ThreadID) { found = true; break; }
            if (!threads[i] && freeSlot == KNTWR_PROFILE_THREADS) freeSlot = i;
        }
        if (found) continue;
        if (freeSlot == KNTWR_PROFILE_THREADS) {
            kntwr_profile.thread_limit = kntwr_profile.thread_limit + 1;
            continue;
        }
        HANDLE handle = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                   FALSE, entry.th32ThreadID);
        if (!handle) continue; // A thread may exit between snapshot and open.
        if (GetProcessIdOfThread(handle) != pid) { CloseHandle(handle); continue; }
        SetThread(freeSlot, handle, entry.th32ThreadID);
    }
    CloseHandle(snapshot);
    // Retain the module while reading its PE header, never while a thread is suspended.
    HMODULE tbb;
    if (GetModuleHandleExW(0, L"tbb.dll", &tbb)) {
        tbbBase = static_cast<U>(reinterpret_cast<uintptr_t>(tbb));
        tbbSize = ModuleSize(tbbBase);
        FreeLibrary(tbb);
    } else { tbbBase = tbbSize = 0; }
}

bool ReadWords(U address, U* values, U count) {
    if (!count || count > MAXIMUM_WAIT_OBJECTS || address > UINT32_MAX - count * sizeof(U)) return false;
    MEMORY_BASIC_INFORMATION memory;
    // Do not consume a stack-growth guard page while observing a suspended thread.
    if (!VirtualQuery(reinterpret_cast<void*>(address), &memory, sizeof(memory)) ||
        memory.State != MEM_COMMIT || (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(memory.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
        static_cast<uintptr_t>(address) + count * sizeof(U) > reinterpret_cast<uintptr_t>(memory.BaseAddress) + memory.RegionSize)
        return false;
    __try {
        for (U i = 0; i < count; ++i) values[i] = reinterpret_cast<const volatile U*>(address)[i];
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool ReadWaitHandle(U esp, U& value) {
    return esp <= UINT32_MAX - 8 && ReadWords(esp + 4, &value, 1);
}

bool ReadMainWaitHandles(U esp, U kind, U& count) {
    if (kind != 1) {
        count = 1; // Single-object and both keyed-event stubs take HANDLE first.
        return ReadWaitHandle(esp, mainWaitHandles[0]);
    }
    U args[2];
    if (esp > UINT32_MAX - 12 || !ReadWords(esp + 4, args, 2) ||
        !args[0] || args[0] > MAXIMUM_WAIT_OBJECTS) return false;
    count = args[0];
    return ReadWords(args[1], mainWaitHandles, count);
}

bool FollowsCall(U address, U base = imageBase) {
    const U offset = address - base;
    const auto p = reinterpret_cast<const volatile unsigned char*>(address);
    // Only inspect bytes inside the caller-validated module range.
    __try {
        if (offset >= 5 && p[-5] == 0xe8) return true;
        if (offset >= 2 && p[-2] == 0xff) {
            const U modrm = p[-1];
            if (modrm >= 0xd0 && modrm <= 0xd7) return true;
            // [esp] needs a SIB byte; mod=00/rm=5 needs an absolute address.
            if (modrm >= 0x10 && modrm <= 0x17 && modrm != 0x14 && modrm != 0x15) return true;
        }
        if (offset >= 3 && p[-3] == 0xff) {
            const U modrm = p[-2];
            if (modrm >= 0x50 && modrm <= 0x57 && modrm != 0x54) return true;
            if (modrm == 0x14 && p[-1] == 0x24) return true;
        }
        if (offset >= 4 && p[-4] == 0xff && p[-3] == 0x54 && p[-2] == 0x24) return true;
        if (offset >= 6 && p[-6] == 0xff) {
            const U modrm = p[-5];
            if (modrm == 0x15 || (modrm >= 0x90 && modrm <= 0x97 && modrm != 0x94)) return true;
        }
        return offset >= 7 && p[-7] == 0xff && p[-6] == 0x94 && p[-5] == 0x24;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

U ReadFrameBuckets(U esp, U& chainLength, bool countFrames) {
    MEMORY_BASIC_INFORMATION memory;
    if (!VirtualQuery(reinterpret_cast<void*>(esp), &memory, sizeof(memory)) ||
        memory.State != MEM_COMMIT || (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(memory.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
        if (sampleStream) streamRecord[KNTWR_NTS1_R_FLAGS] |= KNTWR_NTS1_STACK_UNREADABLE;
        return 0;
    }
    // Subtract before adding so even a region ending at 4 GiB cannot wrap.
    const SIZE_T available = memory.RegionSize - (esp - reinterpret_cast<uintptr_t>(memory.BaseAddress));
    const U words = available < sizeof(frameBuckets) ? static_cast<U>(available / sizeof(U)) : 1024;
    U count = 0, candidates = 0;
    __try {
        const auto stack = reinterpret_cast<const volatile U*>(esp);
        for (U i = 0; i < words; ++i) {
            const U address = stack[i];
            const bool inImage = InRange(address, imageBase, imageCodeBytes);
            bool followsCall = false;
            if (sampleStream) {
                streamRecord[KNTWR_NTS1_R_STACK_WORDS] = i + 1;
                const U base = inImage ? imageBase :
                    InRange(address, runtimeBase, runtimeCodeBytes) ? runtimeBase :
                    InRange(address, cloneBase, cloneSize) ? cloneBase : 0;
                followsCall = base && FollowsCall(address, base);
                if (followsCall) {
                    if (candidates == KNTWR_NTS1_MAX_CANDIDATES) {
                        streamRecord[KNTWR_NTS1_R_FLAGS] |= KNTWR_NTS1_CANDIDATES_TRUNCATED;
                    } else {
                        streamRecord[KNTWR_NTS1_R_CANDIDATES + candidates] = address;
                        streamRecord[KNTWR_NTS1_R_INDICES + candidates / 2] |= i << (16 * (candidates % 2));
                        ++candidates;
                    }
                }
            }
            if (!countFrames || !inImage) continue;
            const U bucket = (address - imageBase) / KNTWR_PROFILE_BUCKET_BYTES;
            const U bit = 1u << (bucket & 31);
            const bool seen = (framesSeen[bucket / 32] & bit) != 0;
            if ((seen && chainLength == KNTWR_PROFILE_CHAIN_DEPTH) ||
                !(sampleStream ? followsCall : FollowsCall(address))) continue;
            // Preserve stack-word order, exact addresses and repeated frames.
            if (chainLength < KNTWR_PROFILE_CHAIN_DEPTH)
                frameChain[chainLength++] = 0x400000u + (address - imageBase);
            if (seen) continue;
            frameBuckets[count++] = bucket;
            framesSeen[bucket / 32] |= bit;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (sampleStream) streamRecord[KNTWR_NTS1_R_FLAGS] |= KNTWR_NTS1_STACK_UNREADABLE;
    }
    if (sampleStream) streamRecord[KNTWR_NTS1_R_FLAGS] |= candidates << 16;
    return count;
}

U ReadRuntimeWaitCaller(U esp, bool& direct) {
    MEMORY_BASIC_INFORMATION memory;
    if (!VirtualQuery(reinterpret_cast<void*>(esp), &memory, sizeof(memory)) ||
        memory.State != MEM_COMMIT || (memory.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(memory.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) return 0;
    const SIZE_T available = memory.RegionSize - (esp - reinterpret_cast<uintptr_t>(memory.BaseAddress));
    const U words = available < 1024 ? static_cast<U>(available / sizeof(U)) : 256;
    __try {
        const auto stack = reinterpret_cast<const volatile U*>(esp);
        for (U i = 0; i < words; ++i) {
            const U address = stack[i];
            if (InRange(address, runtimeBase, runtimeCodeBytes) && FollowsCall(address, runtimeBase)) {
                direct = i == 0;
                return address;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}

void CountRuntimePair(U rva, U frameRva) {
    auto rows = KNTWR_PROFILE_RUNTIME_PAIR_TABLE(runtimeProfile);
    U index = ((rva / KNTWR_PROFILE_BUCKET_BYTES) * 2654435761u ^ (frameRva / KNTWR_PROFILE_BUCKET_BYTES)) &
              (KNTWR_PROFILE_RUNTIME_PAIRS - 1);
    for (U probe = 0; probe < KNTWR_PROFILE_RUNTIME_PAIRS;
         ++probe, index = (index + 1) & (KNTWR_PROFILE_RUNTIME_PAIRS - 1)) {
        auto& row = rows[index];
        if (row.count && (row.rva != rva || row.frame_rva != frameRva)) continue;
        if (!row.count) { row.rva = rva; row.frame_rva = frameRva; ++runtimeProfile->pair_count; }
        ++row.count;
        return;
    }
    ++runtimeProfile->pair_overflow;
}

void CountRuntimeWait(U address, U kind, bool direct) {
    ++runtimeProfile->wait_samples;
    if (!address) { ++runtimeProfile->wait_unresolved; return; }
    if (direct) ++runtimeProfile->wait_direct;
    else ++runtimeProfile->wait_scanned;
    const U rva = address - runtimeBase;
    auto rows = KNTWR_PROFILE_RUNTIME_WAIT_TABLE(runtimeProfile);
    U index = ((rva * 2654435761u) ^ kind) & (KNTWR_PROFILE_RUNTIME_WAITS - 1);
    for (U probe = 0; probe < KNTWR_PROFILE_RUNTIME_WAITS;
         ++probe, index = (index + 1) & (KNTWR_PROFILE_RUNTIME_WAITS - 1)) {
        auto& row = rows[index];
        if (row.count && (row.rva != rva || row.kind != kind)) continue;
        if (!row.count) { row.rva = rva; row.kind = kind; ++runtimeProfile->wait_count; }
        ++row.count;
        return;
    }
    ++runtimeProfile->wait_overflow;
}

void CountFrameChain(U length, volatile U* counts, volatile U* lengths,
                     volatile U (*chains)[KNTWR_PROFILE_CHAIN_DEPTH], volatile U& uncaptured) {
    if (length) {
        for (U i = 0; i < KNTWR_PROFILE_CHAINS; ++i) {
            const U storedLength = lengths[i];
            if (!storedLength) {
                for (U j = 0; j < length; ++j) chains[i][j] = frameChain[j];
                lengths[i] = length;
                counts[i] = 1;
                return;
            }
            if (storedLength != length) continue;
            U j = 0;
            for (; j < length; ++j)
                if (chains[i][j] != frameChain[j]) break;
            if (j == length) {
                counts[i] = counts[i] + 1;
                return;
            }
        }
    }
    // First 64 distinct nonempty chains only; never imply these are heavy hitters.
    uncaptured = uncaptured + 1;
}

void CountWaitHandle(U handle) {
    U index = (handle * 2654435761u) & 4095u;
    for (U probe = 0; probe < 4096; ++probe, index = (index + 1) & 4095u) {
        WaitCount& entry = waitCounts[index];
        if (entry.count && entry.handle != handle) continue;
        entry.handle = handle;
        ++entry.count;
        U least = 0;
        for (U i = 0; i < KNTWR_PROFILE_WAIT_HANDLES; ++i) {
            if (kntwr_profile.wait_count[i] && kntwr_profile.wait_handle[i] == handle) {
                kntwr_profile.wait_count[i] = entry.count;
                return;
            }
            if (kntwr_profile.wait_count[i] < kntwr_profile.wait_count[least]) least = i;
        }
        if (entry.count > kntwr_profile.wait_count[least]) {
            kntwr_profile.wait_handle[least] = handle;
            kntwr_profile.wait_count[least] = entry.count;
        }
        return;
    }
    kntwr_profile.wait_overflow = kntwr_profile.wait_overflow + 1;
}

void CountMainWaitHandle(U phase, U kind, U handle) {
    volatile U* counts = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_count);
    volatile U* handles = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_handle);
    volatile U* kinds = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_handle_kind);
    U index = ((handle * 2654435761u) ^ kind) & 4095u;
    for (U probe = 0; probe < 4096; ++probe, index = (index + 1) & 4095u) {
        PhaseWaitCount& entry = mainWaitCounts[phase][index];
        if (entry.count && (entry.handle != handle || entry.kind != kind)) continue;
        entry.handle = handle;
        entry.kind = kind;
        ++entry.count;
        U least = 0;
        for (U i = 0; i < KNTWR_PROFILE_WAIT_HANDLES; ++i) {
            if (counts[i] && handles[i] == handle && kinds[i] == kind) {
                counts[i] = entry.count;
                return;
            }
            if (counts[i] < counts[least]) least = i;
        }
        if (entry.count > counts[least]) {
            handles[least] = handle;
            kinds[least] = kind;
            counts[least] = entry.count;
        }
        return;
    }
    volatile U& overflow = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_overflow);
    overflow = overflow + 1;
}

// ---- opt-in grid reader census -------------------------------------------------------------------------------------
// Exact edge calls come from the private clone gates; sampler rows are EIP occupancy only. They never substitute for each other.
volatile LONG censusOn;
volatile U censusTick;
volatile kntwr_grid_census_status census;
volatile U* CensusWords() { return reinterpret_cast<volatile U*>(&census); }
U CensusSite() {
    const U s = kntwr_grid_census_site;
    return s && s - 1 < KNTWR_GRID_UNKNOWN_SITE ? s - 1 : KNTWR_GRID_UNKNOWN_SITE;
}
void CensusAdd(volatile U& word) { InterlockedIncrement(reinterpret_cast<volatile LONG*>(&word)); }
void CensusBump(volatile U& word) { word = word + 1; } // sampler-thread-only fields
U CensusReader(U eip, bool* clone) {
    U best = UINT32_MAX;
    if (InRange(eip, imageBase, imageCodeBytes)) {
        const U rva = eip - imageBase;
        for (U i = 0; i < census.reader_count; ++i) {
            const U lo = census.readers[i].va - 0x400000u, hi = census.readers[i].end - 0x400000u;
            if (rva >= lo && rva < hi && (best == UINT32_MAX || census.readers[i].va > census.readers[best].va)) best = i;
        }
        *clone = false;
        return best;
    }
    if (InRange(eip, runtimeBase, runtimeSize)) return UINT32_MAX;
    *clone = true;
    return kntwr_clones_grid_reader(eip);
}
void CensusSample(U eip, U phase, bool owner, bool main) {
    CensusBump(census.sample_attempts);
    bool clone = false;
    const U reader = CensusReader(eip, &clone);
    if (reader == UINT32_MAX || reader >= census.reader_count) { CensusBump(census.unknown_samples); return; }
    volatile kntwr_grid_reader_status& row = census.readers[reader];
    const U cls = owner ? 0u : main ? 1u : 2u;
    CensusBump(clone ? row.clone_samples : row.original_samples);
    CensusBump(row.samples_phase[phase]); CensusBump(row.samples_thread[cls]); CensusBump(row.samples_site[CensusSite()]);
}

void Sample(U slot, CONTEXT& context) {
    const bool main = kntwr_profile.thread_id[slot] == kntwr_profile.main_thread_id;
    if (!main && !(kntwr_profile_main_tick_gate && *kntwr_profile_main_tick_gate)) {
        kntwr_profile.overflow[5] = kntwr_profile.overflow[5] + 1;
        if (sampleStream) StreamHeader()[KNTWR_NTS1_H_SKIPPED_NOT_IN_TICK] = StreamHeader()[KNTWR_NTS1_H_SKIPPED_NOT_IN_TICK] + 1;
        return;
    }
    LARGE_INTEGER suspendedAt = {};
    if (sampleStream) {
        ZeroMemory(streamRecord, sizeof(streamRecord));
        streamRecord[KNTWR_NTS1_R_TID] = kntwr_profile.thread_id[slot];
        QueryPerformanceCounter(&suspendedAt);
    }
    context.ContextFlags = CONTEXT_CONTROL;
    if (SuspendThread(threads[slot]) == static_cast<DWORD>(-1)) {
        kntwr_profile.failed = kntwr_profile.failed + 1;
        if (sampleStream) StreamHeader()[KNTWR_NTS1_H_SUSPEND_FAILED] = StreamHeader()[KNTWR_NTS1_H_SUSPEND_FAILED] + 1;
        return;
    }
    // No allocation, loader/CRT locks or runtime locks while any target is suspended.
    const BOOL got = GetThreadContext(threads[slot], &context);
    const U phase = main ? MainPhase() : KNTWR_PROFILE_PHASE_C;
    U tickThread = kntwr_profile_tick_gate ? *kntwr_profile_tick_gate : 0;
    if (tickThread && kntwr_profile_storm_threshold_ms) {
        // --army-storm-sample-ms: measure from the selected site's outermost entry.
        const LONGLONG entry = InterlockedCompareExchange64(&stormEntry, 0, 0);
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        const bool admit = entry && now.QuadPart - entry >= frequency.QuadPart * kntwr_profile_storm_threshold_ms / 1000;
        if (kntwr_profile.thread_id[slot] == tickThread) { // count the site thread's visits only, not every sampled thread
            if (admit) kntwr_profile_storm_admitted = kntwr_profile_storm_admitted + 1;
            else kntwr_profile_storm_rejected = kntwr_profile_storm_rejected + 1;
        }
        if (!admit) tickThread = 0;
    }
    const bool gated = tickThread != 0;
    const bool tick = gated && kntwr_profile.thread_id[slot] == tickThread;
    const U actualTickThread = kntwr_profile_main_tick_gate ? *kntwr_profile_main_tick_gate : 0;
    if (sampleStream) {
        LARGE_INTEGER now;
        QueryPerformanceCounter(&now);
        const uint64_t started = static_cast<uint64_t>(InterlockedCompareExchange64(&lastTickStart, 0, 0));
        const uint64_t ended = static_cast<uint64_t>(InterlockedCompareExchange64(&lastTickEnd, 0, 0));
        streamRecord[KNTWR_NTS1_R_QPC_LO] = static_cast<U>(now.QuadPart);
        streamRecord[KNTWR_NTS1_R_QPC_HI] = static_cast<U>(static_cast<uint64_t>(now.QuadPart) >> 32);
        streamRecord[KNTWR_NTS1_R_TICK_START_LO] = static_cast<U>(started);
        streamRecord[KNTWR_NTS1_R_TICK_START_HI] = static_cast<U>(started >> 32);
        streamRecord[KNTWR_NTS1_R_TICK_END_LO] = static_cast<U>(ended);
        streamRecord[KNTWR_NTS1_R_TICK_END_HI] = static_cast<U>(ended >> 32);
        streamRecord[KNTWR_NTS1_R_ACTUAL_GATE] = actualTickThread;
        streamRecord[KNTWR_NTS1_R_SELECTED_GATE] = kntwr_profile_tick_gate ? *kntwr_profile_tick_gate : 0;
    }
    const bool runtimeTick = actualTickThread && kntwr_profile.thread_id[slot] == actualTickThread;
    const U aiThread = kntwr_state.ai_slice_words[7];
    const U waitKind = got ? WaitKind(context.Eip) : 6;
    if (sampleStream) {
        streamRecord[KNTWR_NTS1_R_FLAGS] = (got ? KNTWR_NTS1_CONTEXT_OK : 0) | (main ? KNTWR_NTS1_MAIN : 0) |
            (runtimeTick ? KNTWR_NTS1_OWNER : 0) | (tick ? KNTWR_NTS1_SELECTED : 0) |
            (kntwr_profile.thread_id[slot] == aiThread ? KNTWR_NTS1_AI_WORKER : 0) | (waitKind << 5);
        if (got) {
            streamRecord[KNTWR_NTS1_R_EIP] = context.Eip;
            streamRecord[KNTWR_NTS1_R_ESP] = context.Esp;
            streamRecord[KNTWR_NTS1_R_EBP] = context.Ebp;
        }
    }
    U waitHandle = 0, mainWaitCount = 0;
    const bool singleWait = got && tick && waitKind == 0;
    const bool readWait = singleWait && ReadWaitHandle(context.Esp, waitHandle);
    const bool mainHandleWait = main && (waitKind == 0 || waitKind == 1 || waitKind == 4 || waitKind == 5);
    const bool readMainWait = mainHandleWait && ReadMainWaitHandles(context.Esp, waitKind, mainWaitCount);
    U chainLength = 0;
    const bool mainChain = main && (phase == KNTWR_PROFILE_PHASE_A1 || phase == KNTWR_PROFILE_PHASE_B);
    const bool countFrames = tick || runtimeTick || mainChain;
    const U frameCount = got && (sampleStream || countFrames) ? ReadFrameBuckets(context.Esp, chainLength, countFrames) : 0;
    bool waitDirect = false;
    const U runtimeWaitCaller = got && runtimeTick && waitKind < 6
        ? ReadRuntimeWaitCaller(context.Esp, waitDirect) : 0;
    // Exactly one resume for our one suspension; preserve pre-existing suspend counts.
    const DWORD resumed = ResumeThread(threads[slot]);
    if (sampleStream) {
        LARGE_INTEGER resumedAt;
        QueryPerformanceCounter(&resumedAt);
        const uint64_t window = static_cast<uint64_t>(resumedAt.QuadPart - suspendedAt.QuadPart);
        streamRecord[KNTWR_NTS1_R_SUSPEND_WINDOW] = window > UINT32_MAX ? UINT32_MAX : static_cast<U>(window);
        if (resumed != static_cast<DWORD>(-1)) streamRecord[KNTWR_NTS1_R_FLAGS] |= KNTWR_NTS1_RESUME_OK;
        PublishSample();
    }
    for (U i = 0; i < frameCount; ++i) {
        const U bucket = frameBuckets[i];
        framesSeen[bucket / 32] &= ~(1u << (bucket & 31));
        if (tick && resumed != static_cast<DWORD>(-1)) ++framesHistogram[bucket];
    }
    if (!got || resumed == static_cast<DWORD>(-1)) {
        kntwr_profile.failed = kntwr_profile.failed + 1;
        if (censusOn) { CensusBump(census.sample_attempts); CensusBump(census.sample_failures); }
        return;
    }
    const U eip = context.Eip;
    if (censusOn) CensusSample(eip, phase, runtimeTick, main);
    kntwr_ai_census::Sample(eip, runtimeTick ? 0u : kntwr_profile.thread_id[slot] == aiThread ? 1u : main ? 2u : 3u);
    const bool inImage = InRange(eip, imageBase, imageCodeBytes);
    if (InRange(eip, runtimeBase, runtimeCodeBytes)) {
        const U bucket = (eip - runtimeBase) / KNTWR_PROFILE_BUCKET_BYTES;
        ++runtimeHistograms[0][bucket];
        ++runtimeProfile->all_runtime_samples;
        if (runtimeTick) {
            ++runtimeHistograms[1][bucket];
            ++runtimeProfile->tick_runtime_samples;
            for (U i = 0; i < frameCount; ++i)
                CountRuntimePair(bucket * KNTWR_PROFILE_BUCKET_BYTES, frameBuckets[i] * KNTWR_PROFILE_BUCKET_BYTES);
        } else if (actualTickThread && kntwr_profile.thread_id[slot] != aiThread) {
            ++runtimeHistograms[2][bucket];
            ++runtimeProfile->worker_runtime_samples;
        }
        if (runtimeTick && tick) {
            ++runtimeHistograms[3][bucket];
            ++runtimeProfile->selected_runtime_samples;
        }
    }
    if (runtimeTick && waitKind < 6) CountRuntimeWait(runtimeWaitCaller, waitKind, waitDirect);
    if (main) {
        volatile U& samples = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, samples);
        samples = samples + 1;
        volatile U& module = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, modules)[MainModule(eip)];
        module = module + 1;
        if (inImage) ++mainHistograms[phase][(eip - imageBase) / KNTWR_PROFILE_BUCKET_BYTES];
        if (waitKind < 6) {
            volatile U& waits = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait);
            volatile U& kind = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_kind)[waitKind];
            waits = waits + 1;
            kind = kind + 1;
        }
        if (mainHandleWait) {
            if (readMainWait) {
                for (U i = 0; i < mainWaitCount; ++i) {
                    U j = 0;
                    for (; j < i; ++j) if (mainWaitHandles[j] == mainWaitHandles[i]) break;
                    if (j == i) CountMainWaitHandle(phase, waitKind, mainWaitHandles[i]);
                }
            } else {
                volatile U& failed = KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, phase, wait_read_failed);
                failed = failed + 1;
            }
        }
        if (phase == KNTWR_PROFILE_PHASE_B)
            CountFrameChain(chainLength, kntwr_profile.main_post_chain_count, kntwr_profile.main_post_chain_len,
                            kntwr_profile.main_post_chains, kntwr_profile.main_post_chain_uncaptured);
        else if (phase == KNTWR_PROFILE_PHASE_A1)
            CountFrameChain(chainLength, kntwr_profile.main_start_chain_count, kntwr_profile.main_start_chain_len,
                            kntwr_profile.main_start_chains, kntwr_profile.main_start_chain_uncaptured);
    }
    // Preserve the original selected-gate semantics for all pre-ABI-5 counters.
    if (!gated) {
        kntwr_profile.overflow[5] = kntwr_profile.overflow[5] + 1;
        return;
    }
    if (tick) kntwr_profile.tick_thread_id = tickThread;
    if (inImage) {
        const U bucket = (eip - imageBase) / KNTWR_PROFILE_BUCKET_BYTES;
        ++histogram[bucket];
        if (tick) ++tickHistogram[bucket];
        kntwr_profile.in_image[slot] = kntwr_profile.in_image[slot] + 1;
    } else {
        U kind = 4;
        if (InRange(eip, runtimeBase, runtimeSize)) kind = 0;
        else if (InRange(eip, cloneBase, cloneSize)) kind = 1;
        else if (InRange(eip, tbbBase, tbbSize)) kind = 2;
        else if (waitKind < 6) {
            kind = 3;
            if (tick) kntwr_profile.tick_wait_kind[waitKind] = kntwr_profile.tick_wait_kind[waitKind] + 1;
        }
        kntwr_profile.overflow[kind] = kntwr_profile.overflow[kind] + 1;
        if (kind == 2) kntwr_profile.in_tbb[slot] = kntwr_profile.in_tbb[slot] + 1;
        if (kind == 3) kntwr_profile.in_wait[slot] = kntwr_profile.in_wait[slot] + 1;
        if (kind == 3 && tick) kntwr_profile.overflow[7] = eip;
    }
    if (singleWait) {
        if (readWait) CountWaitHandle(waitHandle);
        else kntwr_profile.wait_read_failed = kntwr_profile.wait_read_failed + 1;
    }
    kntwr_profile.thread_samples[slot] = kntwr_profile.thread_samples[slot] + 1;
    kntwr_profile.samples = kntwr_profile.samples + 1;
    if (tick) {
        CountFrameChain(chainLength, kntwr_profile.chain_count, kntwr_profile.chain_len,
                        kntwr_profile.chains, kntwr_profile.chain_uncaptured);
        kntwr_profile.tick_samples = kntwr_profile.tick_samples + 1;
    }
}

DWORD WINAPI Sampler(void*) {
    kntwr::probeDepth = 1; // every __try on this thread is a deliberate probe of another thread's stack/image bytes (not a crash)
    if (sampleStream) StreamHeader()[KNTWR_NTS1_H_SAMPLER_THREAD_ID] = GetCurrentThreadId();
    CONTEXT context = {};
    const HANDLE waits[2] = {stopEvent, timer};
    LONGLONG delay = 0, nextRefresh = 0;
    for (;;) {
        LARGE_INTEGER begin, end;
        QueryPerformanceCounter(&begin);
        AcquireSRWLockExclusive(&sampleLock);
        if (begin.QuadPart >= nextRefresh) {
            RefreshThreads();
            RefreshModules();
            nextRefresh = begin.QuadPart + frequency.QuadPart * 2;
        }
        const bool attempted = active;
        if (attempted) {
            kntwr_profile.rounds = kntwr_profile.rounds + 1;
            // --army-storm-sample-ms: only the thread inside the selected site matters; skipping the other ~20 threads
            // keeps a round near the 5 ms target instead of ~30 ms, so a 500 ms tail yields ~100 samples instead of ~15.
            const U gatedThread = kntwr_profile_storm_threshold_ms && kntwr_profile_tick_gate ? *kntwr_profile_tick_gate : 0;
            for (U i = 0; i < KNTWR_PROFILE_THREADS; ++i)
                if (threads[i] && (kntwr_profile_storm_threshold_ms ? kntwr_profile.thread_id[i] == gatedThread : true)) Sample(i, context);
        }
        ReleaseSRWLockExclusive(&sampleLock);
        QueryPerformanceCounter(&end);
        const LONGLONG work = (end.QuadPart - begin.QuadPart) * 10000000 / frequency.QuadPart;
        // Nine units idle per measured unit of work bounds sampler duty to 10%.
        // The 5 ms round period is a target, not a catch-up deadline.
        delay = work * 9;
        if (delay < 50000 - work) delay = 50000 - work;
        if (!attempted && delay < 1000000) delay = 1000000;
        LARGE_INTEGER due;
        due.QuadPart = -delay;
        if (!SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) break;
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) break;
    }
    return 0;
}
}

void kntwr_profile_tick_start(uint64_t qpc_start) {
    InterlockedExchange64(&lastTickStart, static_cast<LONGLONG>(qpc_start));
}

void kntwr_profile_tick_end(uint64_t qpc_end) {
    InterlockedExchange64(&lastTickEnd, static_cast<LONGLONG>(qpc_end));
}

void kntwr_profile_storm_entry(uint64_t qpc) {
    InterlockedExchange64(&stormEntry, static_cast<LONGLONG>(qpc));
}

void kntwr_grid_census_reset(bool enabled) {
    for (U i = 0; i < sizeof(census) / sizeof(U); ++i) CensusWords()[i] = 0;
    InterlockedExchange(&censusOn, 0);
    censusTick = 0; kntwr_grid_census_site = 0;
    if (!enabled) return;
    U readers = 0, edges = 0;
    const kntwr_grid_reader_spec* readerSpecs = kntwr_grid_reader_specs(&readers);
    const kntwr_grid_edge_spec* edgeSpecs = kntwr_grid_edge_specs(&edges);
    census.version = 1;
    census.reader_count = (std::min)(readers, KNTWR_GRID_READERS);
    census.edge_count = (std::min)(edges, KNTWR_GRID_EDGES);
    census.edge_dropped = (readers > KNTWR_GRID_READERS ? readers - KNTWR_GRID_READERS : 0) + (edges > KNTWR_GRID_EDGES ? edges - KNTWR_GRID_EDGES : 0);
    census.unresolved_edges = kntwr_grid_unresolved_edges();
    for (U i = 0; i < census.reader_count; ++i) { census.readers[i].va = readerSpecs[i].va; census.readers[i].end = readerSpecs[i].end; }
    for (U i = 0; i < census.edge_count; ++i) {
        census.edges[i].reader = edgeSpecs[i].reader; census.edges[i].site = edgeSpecs[i].site;
        census.edges[i].source_clone = edgeSpecs[i].clone; census.edges[i].route = kntwr_grid_edge_route(i);
    }
    InterlockedExchange(&censusOn, 1);
}

void kntwr_grid_census_snapshot(volatile kntwr_grid_census_status* out) {
    volatile U* dst = reinterpret_cast<volatile U*>(out);
    for (U i = 0; i < sizeof(census) / sizeof(U); ++i) dst[i] = CensusWords()[i];
}

void kntwr_grid_census_tick(uint32_t tick) {
    if (!censusOn) return;
    censusTick = tick;
    CensusAdd(census.routed_ticks);
}

void __cdecl kntwr_grid_census_call(uint32_t edge) {
    if (!censusOn) return;
    if (edge >= census.edge_count || census.edges[edge].reader >= census.reader_count) { CensusAdd(census.attribution_dropped); return; }
    volatile kntwr_grid_edge_status& e = census.edges[edge];
    volatile kntwr_grid_reader_status& row = census.readers[e.reader];
    const U tid = GetCurrentThreadId();
    const U tickThread = kntwr_profile_main_tick_gate ? *kntwr_profile_main_tick_gate : 0;
    const bool inTick = tickThread != 0;
    const U cls = inTick && tid == tickThread ? 0u : tid == kntwr_profile.main_thread_id ? 1u : 2u;
    const U phase = tid == kntwr_profile.main_thread_id ? MainPhase() : KNTWR_PROFILE_PHASE_C;
    const U site = CensusSite();
    CensusAdd(e.route_calls); CensusAdd(row.route_calls);
    if (inTick) { CensusAdd(e.route_tick_calls); CensusAdd(row.route_tick_calls); }
    if (e.route == KNTWR_GRID_ROUTE_IMAGE) { CensusAdd(row.entry_calls); if (inTick) CensusAdd(row.entry_tick_calls); }
    CensusAdd(row.calls_phase[phase]); CensusAdd(row.calls_thread[cls]); CensusAdd(row.calls_site[site]);
    e.last_tick = censusTick; row.last_tick = censusTick; e.last_thread = tid; row.last_thread = tid;
    row.last_site = site; row.last_phase = phase;
}

void kntwr_profile_set_active(bool value) {
    AcquireSRWLockExclusive(&sampleLock);
    active = value;
    ReleaseSRWLockExclusive(&sampleLock);
}

void kntwr_profile_stop() {
    kntwr_profile_set_active(false);
    if (sampler) {
        SetEvent(stopEvent);
        WaitForSingleObject(sampler, INFINITE);
        CloseHandle(sampler);
        sampler = nullptr;
    }
    kntwr_profile.hist_va = kntwr_profile.tick_hist_va = kntwr_profile.frames_hist_va = 0;
    for (U i = 0; i < KNTWR_PROFILE_MAIN_PHASES; ++i) {
        KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, i, hist_va) = 0;
        mainHistograms[i] = nullptr;
    }
    if (histogram) VirtualFree(histogram, 0, MEM_RELEASE);
    histogram = tickHistogram = framesHistogram = framesSeen = nullptr;
    histogramBytes=0;
    runtimeProfile = nullptr;
    for (U i = 0; i < KNTWR_PROFILE_RUNTIME_HISTOGRAMS; ++i) runtimeHistograms[i] = nullptr;
    for (U i = 0; i < KNTWR_PROFILE_THREADS; ++i) {
        if (threads[i]) CloseHandle(threads[i]);
        threads[i] = nullptr;
    }
    if (timer) CloseHandle(timer);
    if (stopEvent) CloseHandle(stopEvent);
    timer = stopEvent = nullptr;
}
uint32_t kntwr_profile_storage_bytes() { return histogramBytes; }

uint32_t kntwr_profile_start(U threadId, U base, U bytes, U self, U clones, U cloneBytes,
                            U schedulingFlags, const kntwr_clone_set* cloneSet) {
    kntwr_profile_stop();
    if (sampleStream) InterlockedExchange(reinterpret_cast<volatile LONG*>(StreamHeader()), 0);
    sampleStream = (schedulingFlags & KNTWR_SAMPLE_STREAM) != 0;
    sampleClones = cloneSet;
    imageBase = base; imageSize = bytes; runtimeBase = self; runtimeSize = ModuleSize(self);
    // Histograms are RVA-indexed code coverage, not storage for .data/.bss.
    // Keep full module extents for attribution while reserving only code buckets.
    imageCodeBytes=ExecutableSpan(base,bytes);
    runtimeCodeBytes=ExecutableSpan(self,runtimeSize);
    if(!imageCodeBytes || !runtimeCodeBytes) return ERROR_BAD_EXE_FORMAT;
    cloneBase = clones; cloneSize = cloneBytes; tbbBase = tbbSize = 0;
    moduleCount = 0;
    const U buckets = (imageCodeBytes + KNTWR_PROFILE_BUCKET_BYTES - 1) / KNTWR_PROFILE_BUCKET_BYTES;
    const U runtimeBuckets = (runtimeCodeBytes + KNTWR_PROFILE_BUCKET_BYTES - 1) / KNTWR_PROFILE_BUCKET_BYTES;
    const SIZE_T imageWords = static_cast<SIZE_T>(buckets) * (3 + KNTWR_PROFILE_MAIN_PHASES);
    const SIZE_T runtimeWords = KNTWR_PROFILE_RUNTIME_BYTES(runtimeBuckets) / sizeof(U);
    const SIZE_T histogramWords = imageWords + runtimeWords + (buckets + 31) / 32;
    kntwr_profile_status fresh = {};
    fresh.abi = KNTWR_PROFILE_ABI; fresh.size = sizeof(fresh);
    fresh.bucket_bytes = KNTWR_PROFILE_BUCKET_BYTES; fresh.bucket_count = buckets;
    fresh.main_thread_id = threadId;
    fresh.main_post_tick_ms = KNTWR_PROFILE_POST_TICK_MS;
    fresh.main_start_tick_ms = KNTWR_PROFILE_START_TICK_MS;
    // The sampler is stopped, so publishing a fresh observational header is safe.
    const U* words = reinterpret_cast<const U*>(&fresh);
    volatile U* exported = reinterpret_cast<volatile U*>(&kntwr_profile);
    for (U i = 0; i < sizeof(fresh) / sizeof(U); ++i) exported[i] = words[i];
    ZeroMemory(waitCounts, sizeof(waitCounts));
    ZeroMemory(mainWaitCounts, sizeof(mainWaitCounts));
    ZeroMemory(mainWaitHandles, sizeof(mainWaitHandles));
    InterlockedExchange64(&lastTickEnd, 0);
    InterlockedExchange64(&lastTickStart, 0);
    InterlockedExchange64(&stormEntry, 0);
    kntwr_profile_storm_admitted = 0; kntwr_profile_storm_rejected = 0; // the threshold is runtime-configured before start
    ZeroMemory(frameChain, sizeof(frameChain));
    static const char* const names[6] = { "NtWaitForSingleObject", "NtWaitForMultipleObjects",
        "NtDelayExecution", "NtWaitForAlertByThreadId", "NtReleaseKeyedEvent", "NtWaitForKeyedEvent" };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    for (U i = 0; i < 6; ++i) waitStubs[i] = static_cast<U>(reinterpret_cast<uintptr_t>(GetProcAddress(ntdll, names[i])));
    kntwr_profile.overflow[6] = waitStubs[0]; // resolved NtWaitForSingleObject stub (diagnostic)
    threads[0] = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, threadId);
    DWORD error = ERROR_INVALID_PARAMETER;
    if (!threads[0]) { error = GetLastError(); goto failed; }
    if (GetProcessIdOfThread(threads[0]) != GetCurrentProcessId() || threadId == GetCurrentThreadId()) goto failed;
    kntwr_profile.thread_id[0] = threadId;
    histogram = static_cast<U*>(VirtualAlloc(nullptr, histogramWords * sizeof(U),
                                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!histogram) { error = GetLastError(); goto failed; }
    {
        MEMORY_BASIC_INFORMATION memory={};
        histogramBytes=VirtualQuery(histogram,&memory,sizeof(memory)) ? static_cast<U>(memory.RegionSize) :
            static_cast<U>((histogramWords*sizeof(U)+4095u)&~size_t(4095u));
    }
    tickHistogram = histogram + buckets;
    framesHistogram = tickHistogram + buckets;
    for (U i = 0; i < KNTWR_PROFILE_MAIN_PHASES; ++i) {
        mainHistograms[i] = framesHistogram + buckets * (i + 1);
        KNTWR_PROFILE_PHASE_FIELD(&kntwr_profile, i, hist_va) = static_cast<U>(reinterpret_cast<uintptr_t>(mainHistograms[i]));
    }
    runtimeProfile = reinterpret_cast<kntwr_profile_runtime_header*>(histogram + imageWords);
    runtimeProfile->magic = KNTWR_PROFILE_RUNTIME_MAGIC;
    runtimeProfile->version = KNTWR_PROFILE_RUNTIME_VERSION;
    runtimeProfile->bytes = static_cast<U>(runtimeWords * sizeof(U));
    runtimeProfile->runtime_base = runtimeBase;
    runtimeProfile->runtime_size = runtimeSize;
    runtimeProfile->bucket_bytes = KNTWR_PROFILE_BUCKET_BYTES;
    runtimeProfile->bucket_count = runtimeBuckets;
    runtimeProfile->histogram_count = KNTWR_PROFILE_RUNTIME_HISTOGRAMS;
    runtimeProfile->pair_capacity = KNTWR_PROFILE_RUNTIME_PAIRS;
    runtimeProfile->wait_capacity = KNTWR_PROFILE_RUNTIME_WAITS;
    runtimeProfile->flags = 15; // bit 3: dense RVA histograms end at the last executable section
    for (U i = 0; i < KNTWR_PROFILE_RUNTIME_HISTOGRAMS; ++i)
        runtimeHistograms[i] = KNTWR_PROFILE_RUNTIME_HIST(runtimeProfile) + runtimeBuckets * i;
    framesSeen = histogram + imageWords + runtimeWords;
    // Fault in histogram and scratch pages before suspending any game thread.
    for (SIZE_T i = 0; i < histogramWords; i += 1024) {
        volatile U* page = histogram + i;
        const U value = *page;
        *page = value;
    }
    for (U i = 0; i < 1024; ++i) static_cast<volatile U*>(frameBuckets)[i] = 0;
    kntwr_profile.hist_va = static_cast<U>(reinterpret_cast<uintptr_t>(histogram));
    kntwr_profile.tick_hist_va = static_cast<U>(reinterpret_cast<uintptr_t>(tickHistogram));
    kntwr_profile.frames_hist_va = static_cast<U>(reinterpret_cast<uintptr_t>(framesHistogram));
    stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    timer = CreateWaitableTimerExW(nullptr, nullptr, 0x2 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
    if (!timer) timer = CreateWaitableTimerW(nullptr, FALSE, nullptr);
    if (!stopEvent || !timer || !QueryPerformanceFrequency(&frequency)) { error = GetLastError(); goto failed; }
    postTickWindow = frequency.QuadPart * KNTWR_PROFILE_POST_TICK_MS / 1000;
    startTickWindow = frequency.QuadPart * KNTWR_PROFILE_START_TICK_MS / 1000;
    if (sampleStream) ResetSampleStream();
    sampler = CreateThread(nullptr, 0, Sampler, nullptr, 0, nullptr);
    if (!sampler) { error = GetLastError(); goto failed; }
    return 0;
failed:
    kntwr_profile_stop();
    if (sampleStream) InterlockedExchange(reinterpret_cast<volatile LONG*>(StreamHeader()), 0);
    return error ? error : ERROR_GEN_FAILURE;
}

extern "C" __declspec(dllexport) uint32_t __stdcall kntwr_sample_stream_probe_v1(U threadId, U schedulingFlags) {
    if (!threadId) { kntwr_profile_stop(); return 0; }
    HMODULE self = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&kntwr_sample_stream_probe_v1), &self)) return GetLastError();
    const U base = static_cast<U>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
    const U error = kntwr_profile_start(threadId, base, ModuleSize(base),
        static_cast<U>(reinterpret_cast<uintptr_t>(self)), 0, 0, schedulingFlags, nullptr);
    if (!error) kntwr_profile_set_active(true);
    return error;
}
