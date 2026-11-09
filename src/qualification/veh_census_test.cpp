#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "kntwr_veh_census.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_M_IX86)
#error This host-side mechanics test targets the project's MSVC Win32 toolchain.
#endif

// Return the exact faulting EIP, not a guessed function address range. Each
// instruction is a single-byte operand, so classification/offset is unambiguous.
__declspec(naked) static uintptr_t __cdecl ReadByte(volatile unsigned char*, unsigned char*) {
    __asm {
        mov ecx, [esp + 4]
        mov eax, offset sample_read
    sample_read:
        movzx edx, byte ptr [ecx]
        mov ecx, [esp + 8]
        mov byte ptr [ecx], dl
        ret
    }
}
__declspec(naked) static uintptr_t __cdecl WriteByte(volatile unsigned char*, uint32_t) {
    __asm {
        mov ecx, [esp + 4]
        mov edx, [esp + 8]
        mov eax, offset sample_write
    sample_write:
        mov byte ptr [ecx], dl
        ret
    }
}

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "VEH census check failed at line %d: %s\n", __LINE__, #condition); \
    return 1; } } while (0)

int main() {
    SYSTEM_INFO info = {};
    GetSystemInfo(&info);
    const size_t page = info.dwPageSize;
    // malloc'd ownership, but guard only complete interior pages so heap
    // metadata and unrelated allocator bookkeeping cannot share our pages.
    auto* allocation = static_cast<unsigned char*>(malloc(page * 5));
    CHECK(allocation != nullptr);
    memset(allocation, 0x31, page * 5);
    const uintptr_t aligned = (reinterpret_cast<uintptr_t>(allocation) + page * 2 - 1) &
                              ~(static_cast<uintptr_t>(page) - 1);
    auto* base = reinterpret_cast<volatile unsigned char*>(aligned);
    wchar_t directory[MAX_PATH] = {}, path[MAX_PATH] = {};
    CHECK(GetTempPathW(MAX_PATH, directory) != 0);
    CHECK(GetTempFileNameW(directory, L"veh", 0, path) != 0);
    CHECK(kntwr_veh_census_select(0, page, 0x660, 0x48, 0x1c, 16));
    CHECK(kntwr_veh_census_arm(const_cast<unsigned char*>(base), page * 2, path));
    CHECK(kntwr_veh_census_disarm());
    unsigned char observed = 0;
    WriteByte(base + 0x49, 0x72); // A disarmed access must not appear.
    CHECK(kntwr_veh_census_window_begin(7));
    const uintptr_t reader = ReadByte(base + 0x48, &observed);
    CHECK(observed == 0x31);
    CHECK(ReadByte(base + 0x48, &observed) == reader);
    const uintptr_t writer = WriteByte(base + 0x49, 0x91);
    WriteByte(base + page + 0x48, 0x55); // Outside selected page range.
    CHECK(kntwr_veh_census_disarm());
    kntwr_veh_census_stats stats = {};
    kntwr_veh_census_snapshot(&stats);
    CHECK(stats.recorded == 3 && stats.guard_traps == 3 && stats.single_steps == 3);
    CHECK(stats.selected_pages == 1 && !stats.armed && !stats.pending_steps);
    CHECK(!stats.protection_failures && !stats.foreign_thread_faults);
    CHECK(kntwr_veh_census_report());
    FILE* file = nullptr;
    CHECK(_wfopen_s(&file, path, L"rb") == 0 && file);
    char line[2048];
    unsigned read_rows = 0, write_rows = 0, total_rows = 0;
    while (fgets(line, sizeof(line), file)) {
        unsigned phase = 0, offset = 0, record_offset = 0, thread = 0;
        unsigned reads = 0, writes = 0, executes = 0, other = 0;
        unsigned long long eip = 0;
        if (sscanf_s(line, "%u,%u,%u,0x%llX,%u,%u,%u,%u,%u", &phase,
                     &offset, &record_offset, &eip, &thread, &reads, &writes,
                     &executes, &other) != 9) continue;
        ++total_rows;
        CHECK(phase == 7 && thread == GetCurrentThreadId() && !executes && !other);
        if (offset == 0x48) {
            CHECK(record_offset == 0x48 && eip == reader && reads == 2 && writes == 0);
            ++read_rows;
        } else if (offset == 0x49) {
            CHECK(record_offset == 0x49 && eip == writer && reads == 0 && writes == 1);
            ++write_rows;
        } else {
            CHECK(false);
        }
    }
    CHECK(fclose(file) == 0);
    CHECK(total_rows == 2 && read_rows == 1 && write_rows == 1);
    CHECK(kntwr_veh_census_release());

    // Budget counts guard faults, including the final recorded access. The
    // instruction still executes, all pages become writable, and re-arm refuses.
    CHECK(kntwr_veh_census_select(0, page, 0x660, 0, 0, 2));
    CHECK(kntwr_veh_census_arm(const_cast<unsigned char*>(base), page * 2, path));
    WriteByte(base + 0x48, 0x41);
    WriteByte(base + 0x49, 0x42);
    WriteByte(base + 0x50, 0x43);
    kntwr_veh_census_snapshot(&stats);
    CHECK(stats.guard_traps == 2 && stats.recorded == 2);
    CHECK(stats.budget_exhaustions == 1 && !stats.armed && !stats.pending_steps);
    CHECK(base[0x49] == 0x42 && base[0x50] == 0x43);
    CHECK(!kntwr_veh_census_window_begin(8));
    MEMORY_BASIC_INFORMATION memory = {};
    CHECK(VirtualQuery(const_cast<unsigned char*>(base), &memory, sizeof(memory)) != 0);
    CHECK(memory.Protect == PAGE_READWRITE);
    CHECK(kntwr_veh_census_report());
    CHECK(kntwr_veh_census_release());
    CHECK(DeleteFileW(path));
    free(allocation);
    puts("VEH census: exact EIPs, offsets, read/write counts, phase/page selection and budget restore passed");
    return 0;
}
