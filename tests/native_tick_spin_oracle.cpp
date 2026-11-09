// --tick-spin-assist: pinned import-slot proof and deterministic wait/QPC policy. No game process is launched.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include "kntwr_runtime.h"
#include "core/kntwr_tick_spin.h"

#pragma comment(lib, "bcrypt.lib")
namespace spin = kntwr_tick_spin;
using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static_assert(spin::kWords == 16, "tick spin status ABI");
static_assert(spin::PoolBarrierSpins == 12 && spin::PoolBarrierHits == 13 &&
              spin::PoolWorkerPollHits == 14 && spin::PoolWorkerPollFallbacks == 15,
              "native pool counters reuse the final four tick spin words");
static U checks;
static void Require(bool ok, const char* what) {
    ++checks;
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", what); std::exit(1); }
}

using Words = std::array<U, spin::kWords>;
static Words Snapshot() {
    Words words;
    words.fill(0xccccccccu);
    spin::CopyWords(words.data());
    return words;
}
static void ExpectWords(U calls, U entered, U hits, U fallbacks, U us,
                        U inactive, U finite, U active) {
    // CopyWords covers the legacy shim only; the runtime overlays the four
    // native pool counters at publication, so they remain zero in this oracle.
    const Words expected = {calls, entered, hits, fallbacks, us, inactive, finite,
                            1, 0, active, 40, 1, 0, 0, 0, 0};
    const Words actual = Snapshot();
    for (size_t i = 0; i < actual.size(); ++i) {
        if (actual[i] != expected[i]) {
            std::fprintf(stderr, "status word %zu: got %u, expected %u\n", i, actual[i], expected[i]);
        }
        Require(actual[i] == expected[i], "complete status/counter snapshot");
    }
}
static void TestFeatureOffFirst() {
    const Words words = Snapshot();
    for (U value : words) Require(value == 0, "feature-off words are zero before any Install/Reset");
}

struct Image {
    std::vector<B> bytes;
    U base;
    IMAGE_DATA_DIRECTORY imports;
};
static void Span(size_t offset, size_t size, size_t length, const char* what) {
    Require(offset <= length && size <= length - offset, what);
}
template<class T> static const T* At(const std::vector<B>& bytes, size_t offset) {
    Span(offset, sizeof(T), bytes.size(), "PE structure bounds");
    return reinterpret_cast<const T*>(bytes.data() + offset);
}
static const char* Text(const Image& image, U rva) {
    Span(rva, 1, image.bytes.size(), "PE string RVA bounds");
    const char* text = reinterpret_cast<const char*>(image.bytes.data() + rva);
    Require(std::memchr(text, 0, image.bytes.size() - rva) != nullptr, "terminated PE import string");
    return text;
}
static Image ReadImage(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Require(f != nullptr, "open pinned image");
    Require(std::fseek(f, 0, SEEK_END) == 0, "seek pinned image");
    const long length = std::ftell(f);
    Require(length > 0 && length < 256 * 1024 * 1024, "pinned image size");
    std::rewind(f);
    std::vector<B> file(static_cast<size_t>(length));
    Require(std::fread(file.data(), 1, file.size(), f) == file.size(), "read pinned image");
    std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr;
    B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, file.data(), static_cast<ULONG>(file.size()), digest, 32) == 0,
            "SHA pinned image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(std::strcmp(hex, KNTWR_IMAGE_SHA256) == 0, "pinned image identity");

    const auto* dos = At<IMAGE_DOS_HEADER>(file, 0);
    Require(dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= 0, "DOS header");
    const auto* nt = At<IMAGE_NT_HEADERS32>(file, static_cast<size_t>(dos->e_lfanew));
    Require(nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386,
            "x86 PE header");
    Require(nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
            nt->FileHeader.SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32), "PE32 optional header");
    Require(nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT, "PE import directory exists");
    Require(nt->OptionalHeader.SizeOfImage > 0 && nt->OptionalHeader.SizeOfImage < 256 * 1024 * 1024,
            "mapped image size");
    Image image{std::vector<B>(nt->OptionalHeader.SizeOfImage, 0), nt->OptionalHeader.ImageBase,
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]};
    Span(0, nt->OptionalHeader.SizeOfHeaders, file.size(), "file header bounds");
    Span(0, nt->OptionalHeader.SizeOfHeaders, image.bytes.size(), "mapped header bounds");
    std::memcpy(image.bytes.data(), file.data(), nt->OptionalHeader.SizeOfHeaders);
    const size_t sections = static_cast<size_t>(dos->e_lfanew) + offsetof(IMAGE_NT_HEADERS32, OptionalHeader) +
                            nt->FileHeader.SizeOfOptionalHeader;
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const auto* section = At<IMAGE_SECTION_HEADER>(file, sections + i * sizeof(IMAGE_SECTION_HEADER));
        Span(section->PointerToRawData, section->SizeOfRawData, file.size(), "raw section bounds");
        Span(section->VirtualAddress, section->SizeOfRawData, image.bytes.size(), "mapped section bounds");
        if (section->SizeOfRawData) {
            std::memcpy(image.bytes.data() + section->VirtualAddress, file.data() + section->PointerToRawData,
                        section->SizeOfRawData);
        }
    }
    return image;
}
static void TestImportSlot(const Image& image) {
    Require(image.imports.VirtualAddress != 0 && image.imports.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR),
            "nonempty PE import directory");
    Span(image.imports.VirtualAddress, image.imports.Size, image.bytes.size(), "PE import directory bounds");
    U matches = 0;
    bool terminated = false;
    for (size_t offset = 0; offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= image.imports.Size;
         offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* descriptor = At<IMAGE_IMPORT_DESCRIPTOR>(image.bytes, image.imports.VirtualAddress + offset);
        if (!descriptor->Name) { terminated = true; break; }
        if (_stricmp(Text(image, descriptor->Name), "kernel32.dll") != 0) continue;
        Require(descriptor->OriginalFirstThunk != 0 && descriptor->FirstThunk != 0, "kernel32 named import tables");
        bool thunkEnd = false;
        for (size_t i = 0; i < image.bytes.size() / sizeof(IMAGE_THUNK_DATA32); ++i) {
            const auto* thunk = At<IMAGE_THUNK_DATA32>(image.bytes,
                static_cast<size_t>(descriptor->OriginalFirstThunk) + i * sizeof(IMAGE_THUNK_DATA32));
            if (!thunk->u1.AddressOfData) { thunkEnd = true; break; }
            if (IMAGE_SNAP_BY_ORDINAL32(thunk->u1.Ordinal)) continue;
            const U nameRva = thunk->u1.AddressOfData;
            At<WORD>(image.bytes, nameRva);
            if (std::strcmp(Text(image, nameRva + offsetof(IMAGE_IMPORT_BY_NAME, Name)), "WaitForSingleObject") != 0)
                continue;
            const size_t slotRva = static_cast<size_t>(descriptor->FirstThunk) + i * sizeof(IMAGE_THUNK_DATA32);
            At<IMAGE_THUNK_DATA32>(image.bytes, slotRva);
            Require(static_cast<uint64_t>(image.base) + slotRva == 0x01307140ull,
                    "kernel32 WaitForSingleObject IAT VA is exactly 0x1307140");
            ++matches;
        }
        Require(thunkEnd, "terminated kernel32 import thunk table");
    }
    Require(terminated, "terminated PE import descriptor table");
    Require(matches == 1, "exactly one kernel32 WaitForSingleObject import");
}

struct Call { HANDLE handle; DWORD timeout; };
struct Fake {
    std::array<Call, 32> calls{};
    U count = 0;
    U polls = 0;
    U hitAt = 0;
    DWORD pollResult = WAIT_OBJECT_0;
    DWORD originalResult = WAIT_OBJECT_0;
    int64_t counter = 0;
    int64_t step = 10;
    U counterCalls = 0;
};
static Fake fake;
static HANDLE TestHandle() { return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0x1234)); }
static DWORD WINAPI Original(HANDLE handle, DWORD timeout) {
    Require(handle == TestHandle(), "original receives unchanged handle");
    Require(fake.count < fake.calls.size(), "bounded deterministic original calls");
    fake.calls[fake.count++] = {handle, timeout};
    DWORD result = fake.originalResult;
    if (timeout == 0) {
        ++fake.polls;
        result = fake.hitAt && fake.polls == fake.hitAt ? fake.pollResult : WAIT_TIMEOUT;
    }
    if (result == WAIT_FAILED) SetLastError(ERROR_ACCESS_DENIED);
    return result;
}
static BOOL WINAPI Counter(LARGE_INTEGER* value) {
    Require(fake.counterCalls++ < 32, "bounded deterministic clock calls");
    value->QuadPart = fake.counter;
    fake.counter += fake.step;
    return TRUE;
}
static void Reset() {
    fake = Fake{};
    spin::testing::Reset(Original, Counter, 1000000);
    ExpectWords(0, 0, 0, 0, 0, 0, 0, 0);
}
static void TestFiniteTimeouts() {
    Reset();
    spin::TickBegin();
    fake.originalResult = WAIT_ABANDONED_0;
    const DWORD timeouts[] = {0, 1, 17, INFINITE - 1};
    for (DWORD timeout : timeouts) {
        // A zero-timeout call is a caller-requested poll, not an assisted wait.
        const DWORD expected = timeout == 0 ? WAIT_TIMEOUT : WAIT_ABANDONED_0;
        Require(spin::testing::Wait(TestHandle(), timeout) == expected, "finite result unchanged");
        Require(fake.calls[fake.count - 1].timeout == timeout, "finite timeout unchanged");
    }
    Require(fake.count == 4 && fake.counterCalls == 0, "finite waits never consult spin clock");
    ExpectWords(4, 0, 0, 0, 0, 0, 4, 1);
    spin::TickEnd();
    ExpectWords(4, 0, 0, 0, 0, 0, 4, 0);
}
static void TestInactive() {
    Reset();
    fake.originalResult = WAIT_FAILED;
    SetLastError(ERROR_SUCCESS);
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_FAILED, "inactive original result unchanged");
    Require(GetLastError() == ERROR_ACCESS_DENIED, "inactive WAIT_FAILED preserves original last error");
    Require(fake.count == 1 && fake.calls[0].timeout == INFINITE && fake.counterCalls == 0,
            "inactive INFINITE passes through once without polling or clock");
    ExpectWords(1, 0, 0, 0, 0, 1, 0, 0);
}
static void TestNthPollHit() {
    Reset();
    spin::TickBegin();
    fake.hitAt = 3;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "Nth poll returns signaled result");
    Require(fake.count == 3 && fake.polls == 3 && fake.counterCalls == 4, "Nth poll hit avoids blocking fallback");
    for (U i = 0; i < fake.count; ++i) Require(fake.calls[i].timeout == 0, "spin uses only zero-timeout polls");
    ExpectWords(1, 1, 1, 0, 30, 0, 0, 1);
    spin::TickEnd();
}
static void TestBudgetExpiry() {
    Reset();
    spin::TickBegin();
    fake.originalResult = WAIT_ABANDONED_0;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_ABANDONED_0, "fallback result unchanged");
    Require(fake.polls == 5 && fake.count == 6 && fake.counterCalls == 6,
            "40us budget expires at first strictly greater sample (50us)");
    for (U i = 0; i < 5; ++i) Require(fake.calls[i].timeout == 0, "expiry polls are nonblocking");
    Require(fake.calls[5].timeout == INFINITE, "expiry falls back to original INFINITE wait exactly once");
    ExpectWords(1, 1, 0, 1, 50, 0, 0, 1);
    spin::TickEnd();
}
static void TestNonTimeoutResults() {
    const DWORD results[] = {WAIT_ABANDONED_0, WAIT_FAILED, 0x12345678u};
    for (DWORD result : results) {
        Reset();
        spin::TickBegin();
        fake.hitAt = 1;
        fake.pollResult = result;
        SetLastError(ERROR_SUCCESS);
        Require(spin::testing::Wait(TestHandle(), INFINITE) == result, "non-timeout poll result preserved exactly");
        if (result == WAIT_FAILED) {
            Require(GetLastError() == ERROR_ACCESS_DENIED, "assisted WAIT_FAILED preserves original last error");
        }
        Require(fake.count == 1 && fake.calls[0].timeout == 0, "non-timeout result never falls back or polls again");
        ExpectWords(1, 1, 0, 0, 10, 0, 0, 1);
        spin::TickEnd();
    }
}
static void TestAccumulatedCounters() {
    Reset();
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "accumulated inactive wait");
    spin::TickBegin();
    Require(spin::testing::Wait(TestHandle(), 7) == WAIT_OBJECT_0, "accumulated finite wait");
    fake.hitAt = 1;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "accumulated first-poll hit");
    fake.hitAt = fake.polls + 3;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "accumulated third-poll hit");
    fake.hitAt = 0;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "accumulated fallback");
    ExpectWords(5, 3, 2, 1, 90, 1, 1, 1);
    spin::TickEnd();
    ExpectWords(5, 3, 2, 1, 90, 1, 1, 0);
}
static void TestElapsedSaturation() {
    Reset();
    spin::TickBegin();
    fake.step = 0x100000010ll;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "large elapsed fallback");
    ExpectWords(1, 1, 0, 1, std::numeric_limits<U>::max(), 0, 0, 1);
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "saturated elapsed second fallback");
    ExpectWords(2, 2, 0, 2, std::numeric_limits<U>::max(), 0, 0, 1);
    Require(fake.count == 4 && fake.polls == 2 && fake.calls[1].timeout == INFINITE &&
            fake.calls[3].timeout == INFINITE, "large elapsed retains one poll and one fallback per wait");
    spin::TickEnd();
}
static void TestResetRowClearsWords() {
    Reset();
    spin::TickBegin();
    fake.hitAt = 1;
    Require(spin::testing::Wait(TestHandle(), INFINITE) == WAIT_OBJECT_0, "wait before resetting the row");
    spin::TickEnd();
    spin::ResetRow();
    const Words words = Snapshot();
    for (U value : words) Require(value == 0, "row reset clears all shim and native pool slots");
}

struct ProtectionCall { LPVOID address; SIZE_T size; DWORD protection; };
struct ProtectionFake {
    std::array<ProtectionCall, 32> calls{};
    volatile LONG* slot = nullptr;
    DWORD current = PAGE_READONLY;
    U count = 0;
    U restoreFailures = 0;
    bool failRestore = false;
};
static ProtectionFake protection;
static BOOL WINAPI Protect(LPVOID address, SIZE_T size, DWORD newProtection, PDWORD oldProtection) {
    Require(address == const_cast<LONG*>(protection.slot), "protection operates on the owned IAT slot");
    Require(size == sizeof(LONG), "protection spans one IAT pointer");
    Require(newProtection == PAGE_READWRITE || newProtection == PAGE_READONLY,
            "protection changes only writable/restored access");
    Require(protection.count < protection.calls.size(), "bounded protection calls");
    protection.calls[protection.count++] = {address, size, newProtection};
    if (newProtection == PAGE_READONLY && protection.failRestore) {
        ++protection.restoreFailures;
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    *oldProtection = protection.current;
    protection.current = newProtection;
    return TRUE;
}
static LONG OriginalSlot() {
    return static_cast<LONG>(reinterpret_cast<uintptr_t>(&Original));
}
static void ExpectHookFailureState(U state) {
    const Words words = Snapshot();
    Require(words[7] == state, "hook cleanup state is externally observable");
    Require(words[8] == ERROR_ACCESS_DENIED, "protection failure error survives cleanup retries");
}
static void ExpectReadonlyRestored(volatile LONG* slot) {
    Require(protection.count != 0, "protection restoration requested");
    const auto& last = protection.calls[protection.count - 1];
    Require(last.address == const_cast<LONG*>(slot) && last.protection == PAGE_READONLY &&
            protection.current == PAGE_READONLY, "retry restores original readonly protection at same slot");
    Require(*slot == OriginalSlot(), "cleanup leaves original wait pointer");
}
static void TestInstallProtectionFailure() {
    Reset();
    volatile LONG slot = OriginalSlot();
    protection = ProtectionFake{};
    protection.slot = &slot;
    protection.failRestore = true;
    Require(!spin::testing::InstallSlot(&slot, Original, Protect), "failed install protection restore refuses install");
    ExpectHookFailureState(3); // InstallRefused
    Require(slot == OriginalSlot(), "failed install rolls IAT pointer back to original");
    Require(protection.restoreFailures == 2, "install and rollback both attempt original protection");
    Require(!spin::Remove(), "dirty failed install cannot report removal success while protection still fails");
    ExpectHookFailureState(4); // RemoveFailed
    Require(slot == OriginalSlot(), "failed dirty removal retains original pointer");
    protection.failRestore = false;
    Require(spin::Remove(), "failed-install dirty protection can be retried");
    ExpectHookFailureState(2); // Removed, with the original failure retained
    ExpectReadonlyRestored(&slot);
}
static void TestRemoveProtectionFailure() {
    Reset();
    volatile LONG slot = OriginalSlot();
    protection = ProtectionFake{};
    protection.slot = &slot;
    Require(spin::testing::InstallSlot(&slot, Original, Protect), "owned-slot install succeeds");
    Require(slot != OriginalSlot() && protection.current == PAGE_READONLY,
            "successful install publishes hook and restores readonly protection");
    protection.failRestore = true;
    Require(!spin::Remove(), "removal refuses success when protection restore fails");
    ExpectHookFailureState(4); // RemoveFailed
    Require(slot == OriginalSlot(), "failed removal still restores original wait pointer");
    Require(protection.restoreFailures == 2, "removal retries failed original protection before retaining dirty state");
    protection.failRestore = false;
    Require(spin::Remove(), "dirty removal retries saved original protection");
    ExpectHookFailureState(2); // Removed, with the original failure retained
    ExpectReadonlyRestored(&slot);
}
int main(int argc, char** argv) {
    TestFeatureOffFirst();
    Require(argc == 2, "usage: native_tick_spin_oracle PINNED_Napoleon.exe");
    TestImportSlot(ReadImage(argv[1]));
    TestFiniteTimeouts();
    TestInactive();
    TestNthPollHit();
    TestBudgetExpiry();
    TestNonTimeoutResults();
    TestAccumulatedCounters();
    TestElapsedSaturation();
    TestResetRowClearsWords();
    TestInstallProtectionFailure();
    TestRemoveProtectionFailure();
    std::printf("PASS tick spin import/wait oracle: %u checks\n", checks);
    return 0;
}
