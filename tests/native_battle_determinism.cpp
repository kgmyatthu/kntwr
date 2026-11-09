// Owned-state process proof only: the runtime has no native peer handshake/hash exchange.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Implemented by native_battle_consumers.cpp, compiled with
// KNTWR_BATTLE_QUALIFICATION_LIBRARY for this target. Every child checks independent
// behavioral invariants before returning its canonical production-consumer digest.
// Collision qualification serializes every retained row's semantic neighbor IDs,
// flags and float bits into that digest, excluding schedule-dependent pool offsets.
// Brain qualification asserts both authenticated K0 elisions and real native
// fallbacks execute before its target/heading/motion/fatigue digest is accepted.
extern bool RunBattleQualificationScenario(unsigned workers, unsigned partitions,
                                           unsigned layout, unsigned perturbation,
                                           std::uint64_t* digest);
extern bool RunBattleSnapshotFailureScenario(unsigned mode, void* writer);
extern bool SetBattleQualificationImage(const char* path);
static const char* image_path = nullptr;

struct ChildResult {
    std::uint32_t magic;
    std::uint32_t success;
    std::uint64_t digest;
};

static bool RunChild(unsigned workers, unsigned partitions, unsigned layout,
                     unsigned perturbation, std::uint64_t& digest) {
    char self[MAX_PATH];
    if (!GetModuleFileNameA(nullptr, self, MAX_PATH)) return false;
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE reader = nullptr, writer = nullptr;
    if (!CreatePipe(&reader, &writer, &security, sizeof(ChildResult))) return false;
    if (!SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(reader); CloseHandle(writer); return false;
    }
    char command[2 * MAX_PATH + 160];
    const int length = snprintf(command, sizeof(command),
        "\"%s\" --image \"%s\" --child %u %u %u %u %llu", self, image_path, workers, partitions, layout,
        perturbation, static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(writer)));
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const bool created = length > 0 && static_cast<std::size_t>(length) < sizeof(command) &&
        CreateProcessA(nullptr, command, nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &startup, &process);
    CloseHandle(writer);
    if (!created) { CloseHandle(reader); return false; }
    const bool finished = WaitForSingleObject(process.hProcess, 90000) == WAIT_OBJECT_0;
    if (!finished) TerminateProcess(process.hProcess, 3);
    DWORD code = 1, bytes = 0;
    ChildResult result{};
    const bool ok = finished && GetExitCodeProcess(process.hProcess, &code) && code == 0 &&
        ReadFile(reader, &result, sizeof(result), &bytes, nullptr) && bytes == sizeof(result) &&
        result.magic == 0x42544C51u && result.success == 1;
    if (ok) digest = result.digest;
    else fprintf(stderr, "battle child workers=%u partitions=%u layout=%u perturbation=%u finished=%u exit=%lu\n",
                 workers, partitions, layout, perturbation, finished, code);
    CloseHandle(reader);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return ok;
}

static bool RunSnapshotFailureChild(unsigned mode) {
    char self[MAX_PATH];
    if (!GetModuleFileNameA(nullptr, self, MAX_PATH)) return false;
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE reader = nullptr, writer = nullptr;
    if (!CreatePipe(&reader, &writer, &security, 16)) return false;
    if (!SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(reader); CloseHandle(writer); return false;
    }
    char command[2 * MAX_PATH + 128];
    const int length = snprintf(command, sizeof(command), "\"%s\" --image \"%s\" --snapshot-failure %u %llu",
        self, image_path, mode, static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(writer)));
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const bool created = length > 0 && static_cast<std::size_t>(length) < sizeof(command) &&
        CreateProcessA(nullptr, command, nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &startup, &process);
    CloseHandle(writer);
    if (!created) { CloseHandle(reader); return false; }
    const bool finished = WaitForSingleObject(process.hProcess, 10000) == WAIT_OBJECT_0;
    if (!finished) TerminateProcess(process.hProcess, 3);
    DWORD code = 1, bytes = 0;
    std::uint32_t receipt[4]{};
    const bool ok = finished && GetExitCodeProcess(process.hProcess, &code) && code == 0xc0000409u &&
        ReadFile(reader, receipt, sizeof(receipt), &bytes, nullptr) && bytes == 2 * sizeof(std::uint32_t) &&
        receipt[0] == 0x534e5046u && receipt[1] == mode;
    if (!ok) fprintf(stderr, "snapshot fail-closed child mode=%u finished=%u exit=%08lX receipt_bytes=%lu\n",
                     mode, finished, code, bytes);
    CloseHandle(reader);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return ok;
}

int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (argc < 3 || strcmp(argv[1], "--image") || !SetBattleQualificationImage(argv[2])) return 2;
    image_path = argv[2];
    argc -= 2; argv += 2; // Keep the established child argument positions after the shared image setup.
    if (argc == 4 && !strcmp(argv[1], "--snapshot-failure")) {
        const unsigned mode = static_cast<unsigned>(strtoul(argv[2], nullptr, 10));
        void* const writer = reinterpret_cast<void*>(static_cast<std::uintptr_t>(_strtoui64(argv[3], nullptr, 10)));
        RunBattleSnapshotFailureScenario(mode, writer);
        return 1; // Neither a returned reporter nor a missing generation may resume native rendering.
    }
    if (argc == 7 && !strcmp(argv[1], "--child")) {
        ChildResult result{0x42544C51u, 0, 0};
        result.success = RunBattleQualificationScenario(
            static_cast<unsigned>(strtoul(argv[2], nullptr, 10)),
            static_cast<unsigned>(strtoul(argv[3], nullptr, 10)),
            static_cast<unsigned>(strtoul(argv[4], nullptr, 10)),
            static_cast<unsigned>(strtoul(argv[5], nullptr, 10)), &result.digest) ? 1u : 0u;
        const HANDLE writer = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(
            _strtoui64(argv[6], nullptr, 10)));
        DWORD bytes = 0;
        const bool written = WriteFile(writer, &result, sizeof(result), &bytes, nullptr) &&
                             bytes == sizeof(result);
        CloseHandle(writer);
        return result.success && written ? 0 : 1;
    }
    if (argc != 1) return 2;
    struct Variant { unsigned workers, partitions, layout, perturbation; };
    // Vary workers, logical partitions, address layout and caller FP independently.
    // Consumer fixtures also compare null/live/busy pools at 1/8/32 partitions.
    const Variant variants[] = {
        {0, 1, 0, 0}, {0, 7, 3, 1}, {1, 2, 7, 2}, {3, 5, 11, 3},
        {7, 13, 19, 4}, {3, 1, 23, 5}, {1, 13, 31, 6}, {7, 7, 47, 7},
        {0, 1, 61, 7}, {3, 5, 11, 3}, {0, 3, 67, 2}, {3, 9, 71, 5},
        {7, 32, 79, 6}, {0, 8, 83, 1}, {3, 8, 89, 7}, {0, 32, 97, 3},
        {1, 1, 101, 2}, {1, 8, 103, 4}, {1, 32, 107, 5},
        {3, 32, 109, 1}, {7, 1, 113, 3}, {7, 8, 127, 7}
    };
    std::uint64_t expected = 0;
    unsigned k0_partition_coverage = 0;
    for (unsigned i = 0; i != sizeof(variants) / sizeof(variants[0]); ++i) {
        const Variant& variant = variants[i];
        std::uint64_t actual = 0;
        if (!RunChild(variant.workers, variant.partitions, variant.layout,
                      variant.perturbation, actual)) return 1;
        if (i == 0) expected = actual;
        else if (actual != expected) {
            fprintf(stderr, "canonical K0-active owned-state mismatch at variant %u: %016llX != %016llX\n",
                    i, static_cast<unsigned long long>(actual),
                    static_cast<unsigned long long>(expected));
            return 1;
        }
        if (variant.partitions == 1) k0_partition_coverage |= 1;
        if (variant.partitions == 8) k0_partition_coverage |= 2;
        if (variant.partitions == 32) k0_partition_coverage |= 4;
    }
    if (k0_partition_coverage != 7) {
        std::fprintf(stderr, "K0-active digest proof must include logical partitions {1,8,32}\n");
        return 1;
    }
    for (unsigned mode = 0; mode != 7; ++mode)
        if (!RunSnapshotFailureChild(mode)) return 1;
    printf("native battle K0-active owned-state process proof: %u processes, partitions={1,8,32}, 7 fatal presentation cases, digest=%016llX; not multiplayer certification\n",
           static_cast<unsigned>(sizeof(variants) / sizeof(variants[0])),
           static_cast<unsigned long long>(expected));
    return 0;
}
