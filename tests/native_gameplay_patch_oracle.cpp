// Byte-identity and native-root lifetime oracle for the in-memory gameplay patch (src/core/kntwr_gameplay_patch.c).
//
// The game files on disk are stock; the launcher turns the loader-mapped stock image into the patched image in memory. The
// proof obligation is that the live image is exactly what the Windows loader would have produced from the PATCHED file
// at the same base. This test builds that loader-equivalent image independently of the applier (sections mapped by raw/virtual
// size, base relocations of the patched file applied) and compares it, byte for byte over the whole image above the PE
// header, against:
//   1. private x86 mappings of the STOCK file at several bases (delta 0 and non-zero) after kntwr_gp_apply;
//   2. (optional) the same for mss32.dll;
//   3. (optional) a REAL game process created from the STOCK file with the launcher's creation-time reservation (one
//      PS_ATTRIBUTE_MEMORY_RESERVE input attribute, attached through a scoped wrapper of this process's own KernelBase
//      import of NtCreateUserProcess and restored immediately), CREATE_SUSPENDED: the same applier through the process
//      backend before the process executes a single instruction, then a full read of the live image.
// Negative cases prove refusal without a single write: occupied appended-section range (committed, reserved-only and mapped
// foreign pages), a tampered stock byte, a wrong preferred base, an already-patched image, a non-PE target, a tampered pinned
// heap-serialization site, and a recorded creation-time reservation that does not match the live layout (wrong base, wrong
// size, foreign range): the reservation is never released unless it matches exactly. The failure-reporting boundary
// (phase 0 vs mutated) is proven with exact assertions. An isolated oracle child also executes the root safety stub and
// production-emitted private destructor caller against native scheduler/destroy/cleanup seams; no game teardown runs.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "native_image_relocation.h"
#include "kntwr_runtime.h"
#include "core/kntwr_gameplay_patch.h"
#include "clones/kntwr_clones.h"
#pragma comment(lib, "bcrypt.lib")

using Bytes = std::vector<uint8_t>;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static uint32_t g_checks;

static void Require(bool ok, const char* what) {
    ++g_checks;
    if (!ok) { std::fprintf(stderr, "FAIL %s\n", what); std::exit(1); }
}
static void RequireF(bool ok, const char* fmt, ...) {
    ++g_checks;
    if (ok) return;
    va_list ap;
    va_start(ap, fmt);
    std::fprintf(stderr, "FAIL ");
    std::vfprintf(stderr, fmt, ap);
    std::fprintf(stderr, "\n");
    va_end(ap);
    std::exit(1);
}

static Bytes ReadAll(const char* path) {
    FILE* f = std::fopen(path, "rb");
    if (!f) { std::fprintf(stderr, "FAIL cannot open %s\n", path); std::exit(1); }
    std::fseek(f, 0, SEEK_END);
    long n = std::ftell(f);
    std::rewind(f);
    Bytes b(static_cast<size_t>(n));
    if (n > 0 && std::fread(b.data(), 1, b.size(), f) != b.size()) { std::fprintf(stderr, "FAIL read %s\n", path); std::exit(1); }
    std::fclose(f);
    return b;
}

static std::string Sha256Hex(const Bytes& b) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    uint8_t d[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA-256 provider");
    Require(BCryptHash(alg, nullptr, 0, const_cast<uint8_t*>(b.data()), static_cast<ULONG>(b.size()), d, 32) == 0, "SHA-256");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65];
    for (int i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", d[i]);
    return hex;
}

// ---------------------------------------------------------------------------------------------------- wide-path helpers
static std::wstring Widen(const char* s) {
    const int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    Require(n > 0, "widen path");
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, -1, &w[0], n);
    w.resize(static_cast<size_t>(n - 1));
    return w;
}
static std::wstring ParentOf(const std::wstring& p) {
    const size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? std::wstring() : p.substr(0, s);
}
static HANDLE OpenSource(const std::wstring& p) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    RequireF(h != INVALID_HANDLE_VALUE, "open %ls (error %lu)", p.c_str(), GetLastError());
    return h;
}

// In-process memory backend without a recorded creation-time reservation: only MEM_FREE pages may be claimed.
static kntwr_gp_memory SelfMemory(kntwr_gp_pm* pm) {
    kntwr_gp_pm_init(pm, GetCurrentProcess());
    return kntwr_gp_pm_memory(pm);
}

// ---------------------------------------------------------------------------------------------------- independent PE model
struct Pe {
    const Bytes* file = nullptr;
    const IMAGE_NT_HEADERS32* nt = nullptr;
    const IMAGE_SECTION_HEADER* sec = nullptr;
    uint32_t nsec = 0, soi = 0, soh = 0, base = 0;
};

static Pe ParsePe(const Bytes& f, const char* what) {
    Pe p;
    p.file = &f;
    RequireF(f.size() > 0x400 && f[0] == 'M' && f[1] == 'Z', "%s is not a PE", what);
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(f.data());
    p.nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(f.data() + dos->e_lfanew);
    RequireF(p.nt->Signature == IMAGE_NT_SIGNATURE && p.nt->FileHeader.Machine == IMAGE_FILE_MACHINE_I386, "%s is not x86 PE", what);
    p.sec = IMAGE_FIRST_SECTION(p.nt);
    p.nsec = p.nt->FileHeader.NumberOfSections;
    p.soi = p.nt->OptionalHeader.SizeOfImage;
    p.soh = p.nt->OptionalHeader.SizeOfHeaders;
    p.base = p.nt->OptionalHeader.ImageBase;
    return p;
}

static uint32_t AlignUp(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

// The image the loader builds for `file` at `base`: headers, every section's raw data at its RVA (page-rounded virtual
// extent), HIGHLOW relocations with delta = base - ImageBase, the actual base written into the header.
static Bytes LoaderImage(const Bytes& file, uint32_t base, const char* what) {
    Pe p = ParsePe(file, what);
    Bytes out(p.soi, 0);
    std::memcpy(out.data(), file.data(), p.soh);
    for (uint32_t i = 0; i < p.nsec; ++i) {
        const IMAGE_SECTION_HEADER& s = p.sec[i];
        uint32_t n = std::min<uint32_t>(s.SizeOfRawData, AlignUp(s.Misc.VirtualSize, 0x1000));
        RequireF(static_cast<uint64_t>(s.PointerToRawData) + n <= file.size() && static_cast<uint64_t>(s.VirtualAddress) + n <= p.soi,
                 "%s section %u raw data out of range", what, i);
        if (n) std::memcpy(out.data() + s.VirtualAddress, file.data() + s.PointerToRawData, n);
    }
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(out.data() + reinterpret_cast<const IMAGE_DOS_HEADER*>(out.data())->e_lfanew);
    RequireF(RelocateNativeImage(out.data(), out.size(), nt, base - p.base), "%s relocation", what);
    nt->OptionalHeader.ImageBase = base;
    return out;
}

static uint32_t SectionProtection(uint32_t c) {
    bool e = c & IMAGE_SCN_MEM_EXECUTE, r = c & IMAGE_SCN_MEM_READ, w = c & IMAGE_SCN_MEM_WRITE;
    if (e && w) return PAGE_EXECUTE_READWRITE;
    if (e && r) return PAGE_EXECUTE_READ;
    if (e) return PAGE_EXECUTE;
    if (w) return PAGE_READWRITE;
    return r ? PAGE_READONLY : PAGE_NOACCESS;
}

static std::string SectionName(const Pe& p, uint32_t rva) {
    if (rva < p.soh) return "header";
    for (uint32_t i = 0; i < p.nsec; ++i)
        if (rva >= p.sec[i].VirtualAddress && rva < p.sec[i].VirtualAddress + AlignUp(p.sec[i].Misc.VirtualSize, 0x1000))
            return std::string(reinterpret_cast<const char*>(p.sec[i].Name), strnlen(reinterpret_cast<const char*>(p.sec[i].Name), 8));
    return "?";
}

// Compare live[0..soi) against the loader-equivalent PATCHED image over the whole image (when sections are appended, the PE
// header is updated too so ParseImage/ValidateSource see the appended sections; when no sections are appended, the header keeps
// the stock bytes). Returns the number of mismatching bytes (first 6 printed).
static uint64_t CompareImage(const char* label, const uint8_t* live, const Bytes& patchedImage, const Bytes& stockImage,
                             const Pe& pp, const Pe& sp, bool imageBaseMayBePreferred) {
    uint64_t bad = 0;
    const uint32_t soh = pp.soh;
    const bool headerPatched = pp.soi > sp.soi;
    const uint32_t ibOff = reinterpret_cast<const uint8_t*>(&sp.nt->OptionalHeader.ImageBase) - sp.file->data();
    for (uint32_t i = 0; i < patchedImage.size(); ++i) {
        uint8_t want = (i < soh && !headerPatched) ? stockImage[i] : patchedImage[i];
        if (i >= ibOff && i < ibOff + 4 && imageBaseMayBePreferred && live[i] != want) {
            const uint32_t pref = sp.base;
            want = reinterpret_cast<const uint8_t*>(&pref)[i - ibOff];
        }
        if (live[i] != want) {
            if (bad < 6) std::fprintf(stderr, "  %s mismatch rva %#x (%s): live %02x want %02x\n", label, i, SectionName(pp, i).c_str(), live[i], want);
            ++bad;
        }
    }
    return bad;
}

// ---------------------------------------------------------------------------------------------------- private mappings
struct Mapping {
    uint8_t* base = nullptr;
    uint32_t stockSoi = 0, patchedSoi = 0;
};

// Probe that [base, base+patchedSoi) is entirely free, then commit only the stock part (the applier must claim the rest).
static bool MapStock(const Bytes& stock, const Pe& sp, const Pe& pp, uint32_t base, Mapping* m) {
    void* probe = VirtualAlloc(reinterpret_cast<void*>(base), pp.soi, MEM_RESERVE, PAGE_NOACCESS);
    if (!probe) return false;
    VirtualFree(probe, 0, MEM_RELEASE);
    void* p = VirtualAlloc(reinterpret_cast<void*>(base), sp.soi, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return false;
    Bytes image = LoaderImage(stock, base, "stock");
    std::memcpy(p, image.data(), image.size());
    DWORD old;
    VirtualProtect(p, sp.soh, PAGE_READONLY, &old);
    for (uint32_t i = 0; i < sp.nsec; ++i)
        VirtualProtect(static_cast<uint8_t*>(p) + sp.sec[i].VirtualAddress, AlignUp(sp.sec[i].Misc.VirtualSize, 0x1000),
                       SectionProtection(sp.sec[i].Characteristics), &old);
    m->base = static_cast<uint8_t*>(p);
    m->stockSoi = sp.soi;
    m->patchedSoi = pp.soi;
    return true;
}

static void Unmap(Mapping* m) {
    if (!m->base) return;
    // MapStock commits privately (VirtualFree), but after kntwr_gp_apply remaps [base, base+patchedSoi) into an image
    // section view (pm_remalloc maps a header-only SEC_IMAGE backing), so free whichever mapping is live now.
    if (!VirtualFree(m->base, 0, MEM_RELEASE)) UnmapViewOfFile(m->base);
    m->base = nullptr;
}

struct Case {
    const char* name;
    const uint8_t* blob;
    uint32_t blobSize;
    Bytes stock, patched;
    Pe sp, pp;
    bool hasAppended;
    bool hasOverlay;  // mandatory allocator and native-root lifetime safety runs (Napoleon only)
};

static Case MakeCase(const char* name, const uint8_t* blob, uint32_t blobSize, const Bytes& stock, const Bytes& patched) {
    Case c;
    c.name = name;
    c.blob = blob;
    c.blobSize = blobSize;
    c.stock = stock;
    c.patched = patched;
    c.sp = ParsePe(c.stock, "stock");
    c.pp = ParsePe(c.patched, "patched");
    c.hasAppended = c.pp.soi > c.sp.soi;
    kntwr_gp_blob_info info;
    c.hasOverlay = kntwr_gp_blob_describe(blob, blobSize, &info) == 0 &&
                   std::strcmp(info.stock_sha256, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") == 0;
    return c;
}

static void ReportLine(const char* what, const kntwr_gp_report& r) {
    std::printf("  %-26s runs %u (header %u, applied %u, %u B in windows)  fixups in windows: stock %u un-relocated, patched %u re-relocated  "
                "tables: stock %u patched %u  sections %u (%#x B, %u fixups)\n",
                what, r.runs_total, r.runs_header, r.runs_applied, r.bytes_applied, r.fixups_stock_unrelocated, r.fixups_patched_relocated,
                r.fixups_stock_total, r.fixups_patched_total, r.sections_mapped, r.section_bytes, r.section_fixups);
}

// Mandatory safety overlays: independent expected bytes, not read back from the production definitions.
// Every branch/call is relative and the stub contains no loader fixups.
static const uint8_t kRootEntry[] = {0xE9, 0x97, 0xDE, 0xD5, 0x00, 0x90};
static const uint8_t kRootOriginal[] = {0x83, 0xEC, 0x38, 0x53, 0x8B, 0xD9};
static const uint8_t kRootJoin[] = {
    0x9C, 0x60, 0x8B, 0xEC, 0x81, 0xEC, 0x10, 0x02, 0x00, 0x00, 0x83, 0xE4, 0xF0, 0x0F, 0xAE, 0x04, 0x24, 0xFC,
    0x8B, 0xD9, 0x8B, 0x83, 0xA0, 0x82, 0x02, 0x00, 0x85, 0xC0, 0x74, 0x21,
    0x8B, 0x48, 0xE8, 0x8B, 0x11, 0x6A, 0x00, 0x50, 0xFF, 0x52, 0x04,
    0x8B, 0x8B, 0xA0, 0x82, 0x02, 0x00, 0x51, 0xE8, 0xEA, 0x10, 0xFA, 0xFF,
    0xC7, 0x83, 0xA0, 0x82, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0F, 0xAE, 0x0C, 0x24, 0x8B, 0xE5, 0x61, 0x9D,
    0x83, 0xEC, 0x38, 0x53, 0x8B, 0xD9, 0xE9, 0x18, 0x21, 0x2A, 0xFF
};
static const struct { uint32_t rva; uint32_t len; const uint8_t* bytes; } kHsOverlay[] = {
    {0x1A8A60u, sizeof kRootEntry, kRootEntry},
    {0xBF809Cu, 5u, reinterpret_cast<const uint8_t*>("\x68\x00\x00\x10\x00")},
    {0xBF8895u, 3u, reinterpret_cast<const uint8_t*>("\x31\xC0\x90")},
    {0xF068FCu, sizeof kRootJoin, kRootJoin},
    {0x1062CE8u, 4u, reinterpret_cast<const uint8_t*>("\x00\x00\x00\x00")},
};
static const uint32_t kHsOverlayCount = static_cast<uint32_t>(sizeof(kHsOverlay) / sizeof(kHsOverlay[0]));
static void PokeHsOverlay(Bytes* image) {
    for (const auto& o : kHsOverlay) std::memcpy(image->data() + o.rva, o.bytes, o.len);
    // These edits are in the appended section, not additional stock runs.
    static const uint8_t gate[] = {
        0x8B,0x4A,0x20,0x83,0xF9,0x0F,0x74,0x0A,0x83,0xE9,0x11,0x83,0xF9,1,0x76,2,
        0xEB,0x89,0x8B,0x88,0xEC,1,0,0,0x85,0xC9,0x74,0x11,0x39,0x81,0x14,2,
        0,0,0x75,9,0x80,0xB9,0xB0,1,0,0,0,0x75,0xE3,0x8B,0x90,0x84,
        3,0,0,0xE9,0x15,0xFF,0xFF,0xFF
    };
    static_assert(sizeof gate == 0x38);
    std::memcpy(image->data() + 0x14EB70F, "\xE9\xB4\0\0\0\x90", 6);
    std::memcpy(image->data() + 0x14EB7C8, gate, sizeof gate);
    constexpr float start=250.f, end=500.f, divisor=(end-start)/.35f;
    std::memcpy(image->data() + 0x14EB72A, &start, sizeof start);
    std::memcpy(image->data() + 0x14EB732, &end, sizeof end);
    std::memcpy(image->data() + 0x14EB739, &start, sizeof start);
    std::memcpy(image->data() + 0x14EB746, &divisor, sizeof divisor);
}
static void RequireHsOverlayLive(const uint8_t* live, const char* where) {
    for (const auto& o : kHsOverlay)
        RequireF(std::memcmp(live + o.rva, o.bytes, o.len) == 0, "%s: pinned overlay bytes at RVA %#x are live", where, o.rva);
}

static void RunPrivate(const Case& c, uint32_t base, bool* unrelocatedWindowSeen) {
    Mapping m;
    Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock image");
    kntwr_gp_report rep;
    kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
    int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
    if (rc != 0) std::fprintf(stderr, "  apply failed: status %u phase %u: %s (run %u va %#x)\n", rep.status, rep.phase, rep.error, rep.fail_run, rep.fail_va);
    Require(rc == 0, "kntwr_gp_apply on a private stock mapping");
    char label[64];
    std::snprintf(label, sizeof label, "%s @ %#010x (delta %+d)", c.name, base, static_cast<int>(base - c.sp.base));
    ReportLine(label, rep);
    Require(rep.runs_applied + rep.runs_header == rep.runs_total + (c.hasOverlay ? kHsOverlayCount : 0u), "every run is applied or header-verified");
    Require(rep.status == KNTWR_GP_OK && rep.phase == 1, "report status");
    Require(rep.remap.stage == KNTWR_GP_RA_NONE && !rep.remap.mutated, "a successful remap reports no failure stage");
    Bytes patchedImage = LoaderImage(c.patched, base, "patched");
    if (c.hasOverlay) PokeHsOverlay(&patchedImage);
    Bytes stockImage = LoaderImage(c.stock, base, "stock");
    const uint64_t bad = CompareImage(label, m.base, patchedImage, stockImage, c.pp, c.sp, false);
    RequireF(bad == 0, "live image differs from the loader-equivalent patched image (%llu bytes)", static_cast<unsigned long long>(bad));
    if (c.hasOverlay) RequireHsOverlayLive(m.base, label);
    // The appended range exists with section protections; patched stock pages keep their original protection.
    for (uint32_t i = 0; i < c.pp.nsec; ++i) {
        MEMORY_BASIC_INFORMATION mbi;
        Require(VirtualQuery(m.base + c.pp.sec[i].VirtualAddress, &mbi, sizeof mbi) == sizeof mbi, "VirtualQuery section");
        RequireF(mbi.Protect == SectionProtection(c.pp.sec[i].Characteristics), "section %s protection %#lx", SectionName(c.pp, c.pp.sec[i].VirtualAddress).c_str(),
                 static_cast<unsigned long>(mbi.Protect));
        Require(mbi.AllocationBase == m.base, "every section shares AllocationBase == imageBase");
    }
    if (c.hasAppended) {
        Require(rep.sections_mapped == c.pp.nsec - c.sp.nsec && rep.section_bytes == c.pp.soi - c.sp.soi, "section accounting");
        Require(rep.proof_site_va && rep.proof_target_va >= base + c.sp.soi && rep.proof_target_va < base + c.pp.soi, "trampoline proof site");
        Require(std::memcmp(m.base + (rep.proof_site_va - base), rep.proof_site_bytes, 5) == 0, "trampoline proof bytes live");
        Require(std::memcmp(m.base + (rep.proof_section_va - base), rep.proof_section_bytes, 8) == 0, "section proof bytes live");
    }
    if (rep.fixups_stock_unrelocated + rep.fixups_patched_relocated) *unrelocatedWindowSeen = true;
    Unmap(&m);
}

static void RunNegatives(const Case& c, uint32_t base) {
    // 1. A foreign page in the appended range (committed private, reserved-only private, mapped view): refused before any
    //    write or unmap, image untouched, the refusal names stage TAIL_FOREIGN and the deciding region.
    if (c.hasAppended) {
        static const struct { const char* name; int kind; DWORD state, type; } kinds[] = {
            {"committed private page", 0, MEM_COMMIT, MEM_PRIVATE},
            {"reserved-only private range", 1, MEM_RESERVE, MEM_PRIVATE},
            {"mapped (MEM_MAPPED) view", 2, MEM_COMMIT, MEM_MAPPED}};
        for (const auto& k : kinds) {
            Mapping m;
            Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (occupied)");
            uint8_t* at = m.base + AlignUp(c.sp.soi, 0x10000);
            void* blocker = nullptr;
            HANDLE section = nullptr;
            if (k.kind == 0) blocker = VirtualAlloc(at, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            else if (k.kind == 1) blocker = VirtualAlloc(at, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            else {
                section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 0x10000, nullptr);
                Require(section != nullptr, "create the mapped blocker section");
                blocker = MapViewOfFileEx(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x10000, at);
            }
            RequireF(blocker == at, "place a %s inside the appended range", k.name);
            Bytes before(m.base, m.base + c.sp.soi);
            kntwr_gp_report rep;
            kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
            int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
            RequireF(rc == KNTWR_GP_E_ALLOC && rep.phase == 0, "%s: refused with E_ALLOC before writing", k.name);
            RequireF(rep.remap.stage == KNTWR_GP_RA_TAIL_FOREIGN && rep.remap.mutated == 0 && rep.remap.code_is_ntstatus == 0 &&
                         rep.remap.code == ERROR_INVALID_ADDRESS,
                     "%s: diagnostic names stage TAIL_FOREIGN / ERROR_INVALID_ADDRESS / nothing mutated", k.name);
            RequireF(rep.remap.region_state == k.state && rep.remap.region_type == k.type &&
                         rep.remap.region_base <= reinterpret_cast<uintptr_t>(at) &&
                         reinterpret_cast<uintptr_t>(at) < static_cast<uint64_t>(rep.remap.region_base) + rep.remap.region_size,
                     "%s: diagnostic carries the deciding region (state %#x type %#x base %#x size %#x)", k.name, rep.remap.region_state,
                     rep.remap.region_type, rep.remap.region_base, rep.remap.region_size);
            RequireF(std::strstr(rep.error, kntwr_gp_remalloc_stage_name(KNTWR_GP_RA_TAIL_FOREIGN)) != nullptr, "%s: the message names the stage", k.name);
            Require(std::memcmp(before.data(), m.base, c.sp.soi) == 0, "occupied range: stock image untouched");
            std::printf("  negative: occupied range (%s) -> %s\n", k.name, rep.error);
            if (k.kind == 2) { UnmapViewOfFile(blocker); CloseHandle(section); }
            else VirtualFree(blocker, 0, MEM_RELEASE);
            Unmap(&m);
        }
    }
    // 2. Tampered stock byte (first byte of the first non-header run's site): E_STOCK, nothing written.
    {
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (tamper)");
        kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
        // Tamper with the first stock byte the patch changes above the header (found by diffing the two files).
        uint32_t firstCode = 0;
        const uint32_t common = static_cast<uint32_t>(std::min(c.stock.size(), c.patched.size()));
        for (uint32_t i = c.sp.soh; i < common; ++i)
            if (c.stock[i] != c.patched[i]) { firstCode = i; break; }
        Require(firstCode != 0, "stock and patched files differ above the header");
        uint32_t rva = 0;
        for (uint32_t i = 0; i < c.sp.nsec; ++i)
            if (firstCode >= c.sp.sec[i].PointerToRawData && firstCode < c.sp.sec[i].PointerToRawData + c.sp.sec[i].SizeOfRawData)
                rva = c.sp.sec[i].VirtualAddress + (firstCode - c.sp.sec[i].PointerToRawData);
        Require(rva != 0, "first differing file offset maps to a stock section");
        DWORD old;
        VirtualProtect(m.base + rva, 1, PAGE_EXECUTE_READWRITE, &old);
        m.base[rva] ^= 0x5A;
        Bytes before(m.base, m.base + c.sp.soi);
        kntwr_gp_report rep;
        int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
        Require(rc == KNTWR_GP_E_STOCK && rep.phase == 0, "tampered stock byte is refused with E_STOCK before writing");
        Require(rep.fail_va == base + rva, "failure names the tampered address");
        Require(std::memcmp(before.data(), m.base, c.sp.soi) == 0, "tamper: image untouched");
        std::printf("  negative: tampered byte -> %s\n", rep.error);
        Unmap(&m);
    }
    // 3. Wrong preferred base: every fixup-bearing run mismatches (or, without any, the identity result still holds).
    {
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (wrong delta)");
        Bytes before(m.base, m.base + c.sp.soi);
        kntwr_gp_report rep;
        kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
        int rc = kntwr_gp_apply(&mem, base, c.sp.base + 0x10000, c.blob, c.blobSize, &rep);
        if (rep.fixups_stock_unrelocated + rep.fixups_patched_relocated != 0 || rc != 0) {
            Require(rc == KNTWR_GP_E_STOCK && rep.phase == 0, "a wrong relocation delta is refused with E_STOCK before writing");
            Require(std::memcmp(before.data(), m.base, c.sp.soi) == 0, "wrong delta: image untouched");
            std::printf("  negative: wrong delta -> %s\n", rep.error);
        } else {
            std::printf("  negative: wrong delta -> no run touches a relocation, nothing to refuse (identity already proven)\n");
        }
        Unmap(&m);
    }
    // 4. Non-PE target.
    {
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (garbage header)");
        DWORD old;
        VirtualProtect(m.base, 0x1000, PAGE_READWRITE, &old);
        m.base[0] = 'X';
        kntwr_gp_report rep;
        kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
        Require(kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep) == KNTWR_GP_E_HEADER, "a non-PE target is refused with E_HEADER");
        Unmap(&m);
    }
    // 5. Tampered pinned-overlay sites: refused like any run, naming the pinned run, with the image untouched.
    //    Covers allocator bytes, the root entry and its formerly-zero executable padding.
    if (c.hasOverlay) {
        const struct { uint32_t rva; uint8_t stock; uint8_t tampered; const char* what; } sites[] = {
            {0x1062CE8u, 0x01, 0x02, "flags dword"},
            {0xBF809Cu, 0x68, 0x69, "heap-size push opcode"},
            {0xBF809Fu, 0x40, 0x41, "heap-size push immediate"},
            {0x1A8A60u, 0x83, 0x82, "root destructor entry"},
            {0xF068FCu, 0x00, 0x01, "root join padding"},
        };
        for (const auto& s : sites) {
            Mapping m;
            Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (overlay tamper)");
            RequireF(m.base[s.rva] == s.stock, "stock %s byte is %#x before tampering", s.what, s.stock);
            DWORD oldProtect = 0, ignoredProtect = 0;
            Require(VirtualProtect(m.base + s.rva, 1, PAGE_EXECUTE_READWRITE, &oldProtect) != 0,
                    "make the fixture byte writable for tampering");
            m.base[s.rva] = s.tampered;
            Require(VirtualProtect(m.base + s.rva, 1, oldProtect, &ignoredProtect) != 0,
                    "restore the fixture page protection after tampering");
            Bytes before(m.base, m.base + c.sp.soi);
            kntwr_gp_report rep;
            kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
            int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
            RequireF(rc == KNTWR_GP_E_STOCK && rep.phase == 0, "tampered %s is refused with E_STOCK before writing", s.what);
            Require(rep.fail_run == 0xFFFFFFFEu, "the refusal names the pinned run (0xFFFFFFFE)");
            RequireF(rep.fail_va >= base + s.rva - 4u && rep.fail_va <= base + s.rva, "the refusal names the %s site", s.what);
            RequireF(rep.runs_applied == 0, "%s tamper: nothing was applied", s.what);
            Require(std::memcmp(before.data(), m.base, c.sp.soi) == 0, "overlay tamper: image untouched");
            std::printf("  negative: overlay tamper (%s) -> %s\n", s.what, rep.error);
            Unmap(&m);
        }
        // The generic applier also supports mss32. A nonmatching blob identity must never authorize Napoleon-only
        // safety bytes; source SHA authentication remains the launcher's/CheckBlob's existing responsibility.
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (overlay identity)");
        Bytes differentIdentity(c.blob, c.blob + c.blobSize);
        differentIdentity[20] ^= 1; // NTWPATCH v1 stock_sha follows magic/version/stock_len.
        kntwr_gp_filter none = {}; none.mode = KNTWR_GP_ONLY;
        kntwr_gp_report rep;
        kntwr_gp_pm pm; kntwr_gp_memory mem = SelfMemory(&pm);
        Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, differentIdentity.data(),
                                       static_cast<uint32_t>(differentIdentity.size()), &none, &rep) == 0,
                "generic patch with another identity cannot select Napoleon safety overlays");
        Require(rep.runs_applied == 0 && std::memcmp(m.base + 0x1A8A60, kRootOriginal, sizeof kRootOriginal) == 0,
                "wrong stock hash cannot authorize the native root detour");
        const uint8_t empty[sizeof kRootJoin] = {};
        Require(std::memcmp(m.base + 0xF068FC, empty, sizeof empty) == 0, "wrong stock hash leaves root-join padding untouched");
        Require(std::memcmp(m.base + 0x14EB70F, c.patched.data() + 0x111170F, 0x800 - 0x70F) == 0,
                "wrong stock hash leaves the width governor and padding untouched");
        Unmap(&m);
    }
}

// An already-patched image is not a valid input: applying twice must refuse.
static void RunDoubleApply(const Case& c, uint32_t base) {
    Mapping m;
    Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (double apply)");
    kntwr_gp_report rep;
    kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
    Require(kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep) == 0, "first apply");
    Bytes after(m.base, m.base + c.pp.soi);
    kntwr_gp_report again;
    int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &again);
    Require(rc != 0, "second apply on the patched image must refuse");
    // The refusal happens in verification (header/run mismatch) or on the now-occupied appended range; never after a write.
    Require(again.runs_applied == 0, "second apply wrote nothing");
    Require(std::memcmp(after.data(), m.base, c.pp.soi) == 0, "second apply left the patched image intact");
    std::printf("  negative: double apply -> %s\n", again.error);
    Unmap(&m);
}

// ---------------------------------------------------------------------------------------------------- real suspended process
typedef LONG(NTAPI* NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static ULONG_PTR Peb32(HANDLE process) {
    auto nq = reinterpret_cast<NtQueryInformationProcessFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    Require(nq != nullptr, "NtQueryInformationProcess");
    ULONG_PTR peb = 0;
    ULONG got = 0;
    if (nq(process, 26 /* ProcessWow64Information */, &peb, sizeof peb, &got) != 0 || peb == 0) {
        struct { PVOID exit, peb, aff, prio, pid, ppid; } pbi = {};
        Require(nq(process, 0, &pbi, sizeof pbi, &got) == 0, "ProcessBasicInformation");
        peb = reinterpret_cast<ULONG_PTR>(pbi.peb);
    }
    Require(peb != 0, "a PEB address for the child");
    return peb;
}

static uint32_t Peb32ImageBase(HANDLE process) {
    const ULONG_PTR peb = Peb32(process);
    uint32_t imageBase = 0;
    SIZE_T rd = 0;
    Require(ReadProcessMemory(process, reinterpret_cast<LPCVOID>(peb + 8), &imageBase, 4, &rd) && rd == 4, "read PEB.ImageBaseAddress");
    return imageBase;
}

// A REAL game process created from the STOCK file with the launcher's creation-time reservation: the wrapper attaches one
// PS_ATTRIBUTE_MEMORY_RESERVE input attribute (exactly the computed aligned tail above the stock image) to this process's own
// NtCreateUserProcess call, is restored immediately, and the applier is then driven through the process backend carrying the
// recorded reservation. The installed file is never touched.
static void RunProcess(const Case& c, const char* stockPath) {
    const std::wstring stockW = Widen(stockPath);
    const std::string stockSha = Sha256Hex(c.stock);
    const uint32_t stockSoi = c.sp.soi, patchedSoi = c.pp.soi;
    const uint32_t lfanew = reinterpret_cast<const IMAGE_DOS_HEADER*>(c.stock.data())->e_lfanew;
    const uint32_t soiField = lfanew + 24u + 56u;

    // Plan: the SizeOfImage pair comes from the trusted patch headers; the reservation is exactly the aligned tail.
    HANDLE src = OpenSource(stockW);
    kntwr_gp_reserve rsv;
    kntwr_gp_reserve_report rrep;
    int rc = kntwr_gp_reserve_plan(src, c.blob, c.blobSize, &rsv, &rrep);
    CloseHandle(src);
    if (rc != 0)
        std::fprintf(stderr, "  reserve plan failed: status %u stage %s code %u: %s\n", rrep.status, kntwr_gp_reserve_stage_name(rrep.stage), rrep.code,
                     rrep.error);
    Require(rc == 0, "kntwr_gp_reserve_plan from the stock game file");
    Require(rsv.section != nullptr, "the plan pins the read-only SEC_IMAGE section through creation (released by dispose)");
    RequireF(rsv.stock_soi == stockSoi && rsv.patched_soi == patchedSoi, "the plan derives the SizeOfImage pair from the blob (%#x -> %#x)",
             rsv.stock_soi, rsv.patched_soi);
    const uint64_t tailLo = (static_cast<uint64_t>(rsv.predicted_base) + stockSoi + 0xFFFFu) & ~static_cast<uint64_t>(0xFFFFu);
    const uint64_t tailHi = (static_cast<uint64_t>(rsv.predicted_base) + patchedSoi + 0xFFFFu) & ~static_cast<uint64_t>(0xFFFFu);
    RequireF(tailHi > tailLo && rsv.reserve_base == tailLo && rsv.reserve_size == tailHi - tailLo,
             "the plan reserves exactly the aligned tail [%#llx, %#llx)", static_cast<unsigned long long>(tailLo),
             static_cast<unsigned long long>(tailHi));

    rc = kntwr_gp_reserve_hook(&rsv, &rrep);
    if (rc != 0 || !rsv.hook_installed) kntwr_gp_reserve_dispose(&rsv);
    RequireF(rc == 0 && rsv.hook_installed, "install the creation wrapper on the own KernelBase import (stage %s code %u: %s)",
             kntwr_gp_reserve_stage_name(rrep.stage), rrep.code, rrep.error);

    std::wstring cmdW = L"\"" + stockW + L"\"";
    std::vector<wchar_t> cmd(cmdW.begin(), cmdW.end());
    cmd.push_back(0);
    const std::wstring cwd = ParentOf(stockW);
    STARTUPINFOW si = {};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi = {};
    const BOOL created = CreateProcessW(stockW.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, cwd.c_str(), &si, &pi);
    const DWORD cpErr = GetLastError();
    if (created) {
        // Reliable owned-child cleanup on EVERY exit path (Require/must/helpers end in std::exit; plain RAII would not
        // run): the child joins a kill-on-close job immediately, so the closing of this process's handles on any exit,
        // assert or crash terminates it.  The job handle is deliberately kept open until this process exits.
        static HANDLE childJob = nullptr;
        childJob = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jel = {};
        jel.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        const bool owned = childJob != nullptr &&
                           SetInformationJobObject(childJob, JobObjectExtendedLimitInformation, &jel, sizeof jel) != 0 &&
                           AssignProcessToJobObject(childJob, pi.hProcess) != 0;
        if (!owned) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 10000);
        }
        Require(owned, "the child is owned by a kill-on-close job (cleanup on every exit path)");
    }

    // The import is always restored before the child is inspected; the wrapper must have wrapped exactly one call, once.
    kntwr_gp_reserve_report urep;
    rc = kntwr_gp_reserve_unhook(&rsv, &urep);
    RequireF(rc == 0 && rsv.hook_restored, "the import is restored immediately after creation (stage %s code %u: %s)",
             kntwr_gp_reserve_stage_name(urep.stage), urep.code, urep.error);
    RequireF(rsv.calls_seen == 1 && rsv.calls_modified == 1 && rsv.reject == 0,
             "exactly one NtCreateUserProcess call, wrapped once (seen %u modified %u reject %u)", rsv.calls_seen, rsv.calls_modified, rsv.reject);
    Require(rsv.hook_has_status && (rsv.hook_ntstatus & 0x80000000u) == 0, "the wrapped NtCreateUserProcess reported success");
    kntwr_gp_reserve_dispose(&rsv);
    Require(rsv.section == nullptr, "the pinned image section is released after creation");
    kntwr_gp_reserve_dispose(&rsv); // idempotent: a second dispose is a no-op
    RequireF(created != 0, "CreateProcess(CREATE_SUSPENDED) of the stock game file (error %lu)", cpErr);
    auto must = [&](bool ok, const char* what) { if (!ok) TerminateProcess(pi.hProcess, 1); Require(ok, what); };
    auto query = [&](uint64_t va) {
        MEMORY_BASIC_INFORMATION m = {};
        must(VirtualQueryEx(pi.hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(va)), &m, sizeof m) == sizeof m, "VirtualQueryEx");
        return m;
    };
    const ULONG_PTR peb = Peb32(pi.hProcess);
    const uint32_t base = Peb32ImageBase(pi.hProcess);
    std::printf("  suspended reserved stock process pid %lu, image base %#010x (preferred %#010x, delta %+d)\n", pi.dwProcessId, base, c.sp.base,
                static_cast<int>(base - c.sp.base));
    const PVOID basePtr = reinterpret_cast<PVOID>(static_cast<uintptr_t>(base));

    // (1) The child and its reservation are exactly what creation was asked for: stock image, predicted base, one owned
    //     MEM_RESERVE|MEM_PRIVATE tail, and the PEB outside it.
    rc = kntwr_gp_reserve_verify(&rsv, pi.hProcess, base, &rrep);
    if (rc != 0)
        std::fprintf(stderr, "  reserve verify failed: stage %s code %u: %s\n", kntwr_gp_reserve_stage_name(rrep.stage), rrep.code, rrep.error);
    must(rc == 0, "kntwr_gp_reserve_verify on the suspended stock child");
    must(base == rsv.predicted_base, "the child's image base is the predicted base");
    MEMORY_BASIC_INFORMATION mbi = query(rsv.reserve_base);
    must(mbi.BaseAddress == reinterpret_cast<PVOID>(static_cast<uintptr_t>(rsv.reserve_base)) && mbi.AllocationBase == mbi.BaseAddress &&
             mbi.RegionSize == rsv.reserve_size && mbi.State == MEM_RESERVE && mbi.Type == MEM_PRIVATE,
         "the recorded tail is one owned MEM_RESERVE|MEM_PRIVATE reservation");
    must(static_cast<uint64_t>(base) + stockSoi <= rsv.reserve_base &&
             static_cast<uint64_t>(rsv.reserve_base) + rsv.reserve_size <= static_cast<uint64_t>(base) + patchedSoi + 0x10000u,
         "the reservation sits inside the aligned patched extent");
    must(!(static_cast<uint64_t>(peb) >= rsv.reserve_base && static_cast<uint64_t>(peb) < static_cast<uint64_t>(rsv.reserve_base) + rsv.reserve_size),
         "the PEB is outside the reservation");
    std::printf("  creation-time reservation [%#x, %#x) verified (one owned region; PEB %#llx outside)\n", rsv.reserve_base,
                rsv.reserve_base + rsv.reserve_size, static_cast<unsigned long long>(peb));

    // (2) The live image is the stock image: the stock SizeOfImage, and the installed file was never modified.
    uint32_t liveSoi = 0;
    SIZE_T rd = 0;
    must(ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base) + soiField), &liveSoi, 4, &rd) && rd == 4 &&
             liveSoi == stockSoi,
         "the live SizeOfImage is the stock value (nothing was changed on disk)");

    kntwr_gp_report rep;

    // (3) Guarded release: a reservation recording that does not match the live layout is refused as foreign; the real
    //     reservation is NOT released and nothing is written.
    static const struct { const char* name; uint32_t baseOff; uint32_t sizeAdj; } wrong[] = {
        {"wrong reserve base", 0x10000u, 0u},
        {"wrong reserve size", 0u, 0x10000u},
    };
    for (const auto& w : wrong) {
        kntwr_gp_pm bad = {};
        kntwr_gp_pm_init(&bad, pi.hProcess);
        bad.owned_reserve_base = rsv.reserve_base + w.baseOff;
        bad.owned_reserve_size = rsv.reserve_size + w.sizeAdj;
        kntwr_gp_memory wmem = kntwr_gp_pm_memory(&bad);
        rc = kntwr_gp_apply(&wmem, base, c.sp.base, c.blob, c.blobSize, &rep);
        must(rc == KNTWR_GP_E_ALLOC && rep.phase == 0 && rep.remap.stage == KNTWR_GP_RA_TAIL_FOREIGN && !rep.remap.mutated, w.name);
        mbi = query(rsv.reserve_base);
        must(mbi.State == MEM_RESERVE && mbi.Type == MEM_PRIVATE, "a refused recording releases nothing");
        std::printf("  negative: %s -> %s\n", w.name, rep.error);
    }
    {
        kntwr_gp_pm bad = {};
        kntwr_gp_pm_init(&bad, pi.hProcess);
        bad.owned_reserve_base = base;  // a recording that names the image, not the real reservation
        bad.owned_reserve_size = 0x1000;
        kntwr_gp_memory wmem = kntwr_gp_pm_memory(&bad);
        rc = kntwr_gp_apply(&wmem, base, c.sp.base, c.blob, c.blobSize, &rep);
        must(rc == KNTWR_GP_E_ALLOC && rep.phase == 0 && rep.remap.stage == KNTWR_GP_RA_TAIL_FOREIGN && rep.remap.region_type == MEM_PRIVATE,
             "a recording that does not match the real reservation is refused (the reservation itself declines the walk)");
        std::printf("  negative: mismatched recording -> %s\n", rep.error);
    }

    // A page committed INSIDE the owned reservation changes/splits it: the preflight must refuse the mismatch and must
    // NOT release what is still our reservation; after the page is decommitted (the full reserve is restored) the real
    // apply below succeeds.
    {
        void* inner = reinterpret_cast<void*>(static_cast<uintptr_t>(rsv.reserve_base) + 0x1000);
        must(rsv.reserve_size >= 0x2000, "the reservation is large enough for the split test");
        must(VirtualAllocEx(pi.hProcess, inner, 0x1000, MEM_COMMIT, PAGE_READWRITE) != nullptr,
             "commit one page inside the owned reservation");
        kntwr_gp_pm bp = {};
        kntwr_gp_pm_init(&bp, pi.hProcess);
        bp.owned_reserve_base = rsv.reserve_base;
        bp.owned_reserve_size = rsv.reserve_size;
        kntwr_gp_memory bmem = kntwr_gp_pm_memory(&bp);
        rc = kntwr_gp_apply(&bmem, base, c.sp.base, c.blob, c.blobSize, &rep);
        must(rc == KNTWR_GP_E_ALLOC && rep.phase == 0 && rep.remap.stage == KNTWR_GP_RA_TAIL_FOREIGN && !rep.remap.mutated,
             "a changed/split reservation is refused before any change");
        must(bp.owned_reserve_size == rsv.reserve_size, "a pre-remap refusal never consumes the reservation recording");
        mbi = query(rsv.reserve_base + 0x1000);
        must(mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE, "the committed page survives the refusal (nothing was released)");
        must(VirtualFreeEx(pi.hProcess, inner, 0x1000, MEM_DECOMMIT) != 0, "decommit the page (the full reservation is restored)");
        mbi = query(rsv.reserve_base);
        must(mbi.State == MEM_RESERVE && mbi.Type == MEM_PRIVATE && mbi.RegionSize == rsv.reserve_size && mbi.AllocationBase == mbi.BaseAddress,
             "the reservation is whole again after the decommit");
        std::printf("  negative: committed page inside the reservation -> %s (reservation retained)\n", rep.error);
    }

    // (4) The real apply releases the reservation exactly once and patches the stock image in memory.
    kntwr_gp_pm pm;
    kntwr_gp_pm_init(&pm, pi.hProcess);
    pm.owned_reserve_base = rsv.reserve_base;
    pm.owned_reserve_size = rsv.reserve_size;
    kntwr_gp_memory mem = kntwr_gp_pm_memory(&pm);
    rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
    if (rc != 0)
        std::fprintf(stderr, "  apply failed: status %u phase %u: %s (run %u va %#x)\n", rep.status, rep.phase, rep.error, rep.fail_run, rep.fail_va);
    must(rc == 0, "kntwr_gp_apply on the suspended reserved stock process");
    must(rep.status == KNTWR_GP_OK && rep.phase == 1 && rep.remap.stage == KNTWR_GP_RA_NONE && !rep.remap.mutated, "apply report");
    must(pm.owned_reserve_size == 0, "the reservation recording is consumed exactly once");
    ReportLine("suspended reserved process", rep);
    mbi = query(rsv.reserve_base);
    must(!(mbi.State == MEM_RESERVE && mbi.Type == MEM_PRIVATE), "the creation-time reservation was released by the remap");
    must(mbi.Type == MEM_IMAGE && mbi.AllocationBase == basePtr, "the released tail is now part of the image mapping");

    // (5) The live image is exactly the loader-equivalent patched image over the whole extent.
    Bytes live(patchedSoi);
    uint32_t done = 0;
    while (done < live.size()) {
        const uint32_t n = std::min<uint32_t>(1u << 20, static_cast<uint32_t>(live.size()) - done);
        SIZE_T got = 0;
        const bool readOk =
            ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base) + done), live.data() + done, n, &got) && got == n;
        if (!readOk) std::fprintf(stderr, "  read of the live image failed at rva %#x (error %lu)\n", done, GetLastError());
        must(readOk, "read the live image of the reserved process");
        done += n;
    }
    Bytes patchedImage = LoaderImage(c.patched, base, "patched");
    if (c.hasOverlay) PokeHsOverlay(&patchedImage);
    Bytes stockImage = LoaderImage(c.stock, base, "stock");
    // The kernel may or may not rewrite OptionalHeader.ImageBase of a relocated image; either value is the loader's output.
    if (c.hasOverlay) RequireHsOverlayLive(live.data(), "process");
    const uint64_t bad = CompareImage("process", live.data(), patchedImage, stockImage, c.pp, c.sp, true);
    for (uint32_t i = 0; i < c.pp.nsec && bad == 0; ++i) {
        mbi = query(static_cast<uint64_t>(base) + c.pp.sec[i].VirtualAddress);
        must(mbi.Protect == SectionProtection(c.pp.sec[i].Characteristics) && mbi.AllocationBase == basePtr,
             "every section of the live process has its section protection and AllocationBase == imageBase");
    }
    const DWORD pid = pi.dwProcessId;
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    RequireF(bad == 0, "live game image differs from the loader-equivalent patched image (%llu bytes)", static_cast<unsigned long long>(bad));
    std::printf("  live game image == loader image of the patched file over [0x0, %#x) (every section + patched PE header)\n", patchedSoi);
    Require(Sha256Hex(ReadAll(stockPath)) == stockSha, "the installed stock file is byte-identical after the reserved run");
    std::printf("  reserved stock child of pid %lu verified and terminated; the installed file is unchanged\n", pid);
}

// ---------------------------------------------------------------------------------------------------- driver
// ---------------------------------------------------------------------------------------------------- rollback of a live module
// Fault-injecting memory backend over the current process: fails or silently corrupts the Nth write.
struct FaultMem {
    kntwr_gp_pm pm;
    kntwr_gp_memory inner;
    int mode;      // 0 pass, 1 fail only write N, 2 fail every write from N on, 3 corrupt write N (reports success)
    uint32_t n;
    uint32_t writes;
};
static void FmInit(FaultMem* f, int mode, uint32_t n) {
    kntwr_gp_pm_init(&f->pm, GetCurrentProcess());
    f->inner = kntwr_gp_pm_memory(&f->pm);
    f->mode = mode;
    f->n = n;
    f->writes = 0;
}
static int FmRead(void* c, uint32_t va, void* d, uint32_t n) { auto f = static_cast<FaultMem*>(c); return f->inner.read(f->inner.ctx, va, d, n); }
static int FmWrite(void* c, uint32_t va, const void* s, uint32_t n) {
    auto f = static_cast<FaultMem*>(c);
    const uint32_t w = ++f->writes;
    if ((f->mode == 1 && w == f->n) || (f->mode == 2 && w >= f->n)) return 1;
    if (f->mode == 3 && w == f->n) {
        Bytes bad(static_cast<const uint8_t*>(s), static_cast<const uint8_t*>(s) + n);
        bad[0] ^= 0xFF;
        return f->inner.write(f->inner.ctx, va, bad.data(), n);
    }
    return f->inner.write(f->inner.ctx, va, s, n);
}
static int FmRemalloc(void* c, uint32_t va, uint32_t o, uint32_t n, const uint8_t* hdr, uint32_t hl, kntwr_gp_remalloc_diag* d) {
    auto f = static_cast<FaultMem*>(c);
    return f->inner.remalloc(f->inner.ctx, va, o, n, hdr, hl, d);
}
static int FmProtect(void* c, uint32_t va, uint32_t s, uint32_t p) { auto f = static_cast<FaultMem*>(c); return f->inner.protect(f->inner.ctx, va, s, p); }

static void RunWidthPreflight(const Case& c, uint32_t base) {
    Mapping m;
    Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock for width preflight");
    FaultMem fm;
    FmInit(&fm, 0, 0);
    kntwr_gp_memory mem = {&fm, FmRead, FmWrite, FmRemalloc, FmProtect};
    Bytes altered(c.blob, c.blob + c.blobSize);
    // NTWPATCH ends with the appended file bytes, then a 32-byte digest.
    auto* sq4 = altered.data() + altered.size() - 32 - (c.patched.size() - c.pp.sec[c.sp.nsec].PointerToRawData);
    for (unsigned offset : {0x6F6u, 0x709u, 0x70Fu, 0x714u, 0x72Au, 0x732u, 0x739u, 0x746u, 0x759u,
                            0x763u, 0x7C3u, 0x7C8u, 0x7FFu}) {
        sq4[offset] ^= 1;
        kntwr_gp_report rep{};
        const int rc = kntwr_gp_apply(&mem, base, c.sp.base, altered.data(), c.blobSize, &rep);
        RequireF(rc == KNTWR_GP_E_LAYOUT && !rep.phase && !fm.writes && !rep.rollback,
                 "changed width governor at .sq4+%#x refused before remap", offset);
        sq4[offset] ^= 1;
    }
    Unmap(&m);
}

// Malformed/truncated blobs are refused by the parser before any out-of-bounds decode (run-header guard included).
static void RunBlobNegatives(const Case& c) {
    kntwr_gp_blob_info info;
    static const size_t cuts[] = {0, 8, 128, 139, 140}; // below the 144-byte minimum-size gate -> "too short"
    for (size_t n : cuts)
        RequireF(kntwr_gp_blob_describe(c.blob, static_cast<uint32_t>(n), &info) == KNTWR_GP_E_BLOB, "blob truncated to %u bytes is refused", (unsigned)n);
    {   // Past the 144-byte gate, 11 bytes into the SECOND run header: exercises the run-header guard
        // (body - pos == 11 < 12), not the minimum-size check.  Run 0 header sits at offset 96 (off 8 + len 4),
        // followed by 2*len bytes of old+new data; the trailing 32-byte checksum is outside `body`.
        uint32_t run0Len = 0;
        std::memcpy(&run0Len, c.blob + 96 + 8, 4);
        const uint32_t n = 96u + 12u + 2u * run0Len + 32u + 11u;
        RequireF(n < c.blobSize, "the blob has at least two runs (computed cut %u)", n);
        RequireF(kntwr_gp_blob_describe(c.blob, n, &info) == KNTWR_GP_E_BLOB, "a blob cut 11 bytes into the second run header is refused (guard fired)");
    }
    Require(kntwr_gp_blob_describe(c.blob, c.blobSize - 1, &info) == KNTWR_GP_E_BLOB, "a blob missing its last byte is refused");
    Require(kntwr_gp_blob_describe(c.blob, c.blobSize, &info) == 0, "the intact blob still parses");
    std::printf("  negatives: truncated/malformed blobs refused (run-header guard exercised at the second run header)\n");
}

static void RunRollback(const Case& c, uint32_t base) {
    struct Inj { const char* name; int mode; uint32_t n; bool expectRestored; };
    const Inj cases[] = {{"second write fails", 1, 2, true}, {"first write fails", 1, 1, true}, {"first write silently corrupted (read-back)", 3, 1, true},
                         {"last write silently corrupted (read-back)", 3, 2, true}, {"write fails and so does the restore", 2, 2, false}};
    for (const Inj& inj : cases) {
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock (rollback)");
        Bytes before(m.base, m.base + c.sp.soi);
        FaultMem fm; FmInit(&fm, inj.mode, inj.n);
        kntwr_gp_memory mem = {&fm, FmRead, FmWrite, FmRemalloc, FmProtect};
        kntwr_gp_report rep;
        int rc = kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep);
        RequireF(rc != 0, "%s: apply must fail", inj.name);
        std::printf("  rollback: %s -> status %u, rollback %u: %s\n", inj.name, rep.status, rep.rollback, rep.error);
        if (inj.expectRestored) {
            Require(rep.rollback == KNTWR_GP_ROLLBACK_RESTORED, "failed write/verify of a live module is rolled back");
            Require(std::memcmp(before.data(), m.base, c.sp.soi) == 0, "rollback left the stock image byte-identical");
            // The restored module can be patched again, and then equals the loader image of the patched file.
            kntwr_gp_report again;
            kntwr_gp_pm realPm; kntwr_gp_memory real = SelfMemory(&realPm);
            Require(kntwr_gp_apply(&real, base, c.sp.base, c.blob, c.blobSize, &again) == 0, "re-apply after rollback");
            Bytes want = LoaderImage(c.patched, base, "patched");
            Bytes stockImage = LoaderImage(c.stock, base, "stock");
            Require(CompareImage("after rollback", m.base, want, stockImage, c.pp, c.sp, false) == 0, "re-applied image equals the patched loader image");
        } else {
            Require(rep.rollback == KNTWR_GP_ROLLBACK_FAILED, "a failed restore is reported as ROLLBACK_FAILED");
        }
        Unmap(&m);
    }
}

static const char* Arg(int argc, char** argv, const char* key) {
    for (int i = 1; i + 1 < argc; ++i)
        if (!std::strcmp(argv[i], key)) return argv[i + 1];
    return nullptr;
}

static void CheckBlob(const char* name, const uint8_t* blob, uint32_t size, const Bytes& stock, const Bytes& patched) {
    kntwr_gp_blob_info info;
    Require(kntwr_gp_blob_describe(blob, size, &info) == 0, "embedded blob parses");
    RequireF(Sha256Hex(stock) == info.stock_sha256, "%s: stock file is not the blob's stock image", name);
    RequireF(Sha256Hex(patched) == info.patched_sha256, "%s: patched file is not the blob's patched image", name);
    RequireF(info.stock_len == stock.size() && info.patched_len == patched.size(), "%s: blob lengths match the files", name);
    std::printf("%s: blob %u bytes, %u runs, +%llu appended bytes, stock %.12s.. -> patched %.12s..\n", name, size, info.runs,
                static_cast<unsigned long long>(info.appended_bytes), info.stock_sha256, info.patched_sha256);
}

// Diagnostic bisection (--gameplay-patch-only-runs / --gameplay-patch-skip-runs): the filter only decides which non-header runs reach the live image.
//   ONLY={}  : no code run is written: the image is the stock loader image with the patched header and the appended sections;
//   SKIP={44,48}: the two relocated-operand runs (RVA 0x43C70C / 0x43F2F1) stay stock, every other byte is the loader-equivalent patched image;
//   --no-d3d9-swap (kntwr_gp_filter_exclude_d3d9_swap on ALL): exactly the rel32 fields of the two Direct3DCreate9 calls (RVA 0xCA6203 / 0xDFD3FF,
//   4 bytes after the E8 opcode) stay stock, every other byte is the loader-equivalent patched image.
static void RunFilter(const Case& c, uint32_t base) {
    kntwr_gp_filter parsed;
    std::memset(&parsed, 0, sizeof parsed);
    Require(kntwr_gp_filter_parse("14-16,36,44", &parsed) == 0, "filter list parses");
    Require((parsed.runs[0] & (7u << 14)) == (7u << 14) && (parsed.runs[1] & (1u << 4)) && (parsed.runs[1] & (1u << 12)) && !(parsed.runs[0] & (1u << 17)) && !(parsed.runs[0] & (1u << 13)),
            "filter bits: 14-16, 36, 44");
    const char* bad[] = {"", "x", "1-", "-3", "5-2", "3,,4", "3,", "128", "1 2"};
    for (const char* s : bad) { kntwr_gp_filter f; std::memset(&f, 0, sizeof f); RequireF(kntwr_gp_filter_parse(s, &f) != 0, "malformed run list \"%s\" refused", s); }
    {
        const uint32_t d3dA = 1u << (KNTWR_GP_RUN_D3D9_FACTORY_A & 31u), d3dB = 1u << (KNTWR_GP_RUN_D3D9_FACTORY_B & 31u);
        kntwr_gp_filter skip, only;
        std::memset(&skip, 0, sizeof skip); std::memset(&only, 0, sizeof only);
        skip.mode = KNTWR_GP_SKIP; Require(kntwr_gp_filter_parse("44", &skip) == 0, "skip list parses");
        only.mode = KNTWR_GP_ONLY; Require(kntwr_gp_filter_parse("14,65,92", &only) == 0, "only list parses");
        kntwr_gp_filter_exclude_d3d9_swap(&skip);
        kntwr_gp_filter_exclude_d3d9_swap(&only);
        Require(skip.mode == KNTWR_GP_SKIP && (skip.runs[1] & (1u << 12)) && (skip.runs[2] & d3dA) && (skip.runs[2] & d3dB), "exclude keeps a SKIP list and adds 65, 92");
        Require(only.mode == KNTWR_GP_ONLY && (only.runs[0] & (1u << 14)) && !(only.runs[2] & d3dA) && !(only.runs[2] & d3dB), "exclude keeps an ONLY list without 65, 92");
    }

    Bytes patchedImage = LoaderImage(c.patched, base, "patched");
    if (c.hasOverlay) PokeHsOverlay(&patchedImage);
    Bytes stockImage = LoaderImage(c.stock, base, "stock");
    const uint32_t windows[2] = {0x43C70Cu, 0x43F2F1u};
    const uint32_t d3dSites[2] = {0xCA6203u, 0xDFD3FFu};
    const char* names[3] = {"ONLY={}", "SKIP={44,48}", "no-d3d9"};
    const uint32_t ov = c.hasOverlay ? kHsOverlayCount : 0u;
    for (int variant = 0; variant < 3; ++variant) {
        Mapping m;
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock image (filter)");
        kntwr_gp_filter f;
        std::memset(&f, 0, sizeof f);
        if (variant == 0) f.mode = KNTWR_GP_ONLY;
        else if (variant == 1) { f.mode = KNTWR_GP_SKIP; Require(kntwr_gp_filter_parse("44,48", &f) == 0, "skip list parses"); }
        else kntwr_gp_filter_exclude_d3d9_swap(&f);
        if (variant == 2)
            for (uint32_t s : d3dSites)
                RequireF(std::memcmp(&stockImage[s], &patchedImage[s], 4) != 0 && patchedImage[s - 1] == 0xE8u && stockImage[s - 1] == 0xE8u,
                         "D3D9 swap site %#x is the rel32 of a patched call", s);
        kntwr_gp_report rep;
        kntwr_gp_pm selfPm; kntwr_gp_memory mem = SelfMemory(&selfPm);
        Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, c.blob, c.blobSize, &f, &rep) == 0, "filtered apply");
        Require(rep.status == KNTWR_GP_OK && rep.phase == 1, "filtered report status");
        const uint32_t soh = c.pp.soh;
        uint64_t filtered_mismatches = 0, stockWindowBytes = 0;
        for (uint32_t i = 0; i < c.pp.soi; ++i) {
            uint8_t want = patchedImage[i];
            if (variant == 0) {
                if (i >= soh && i < c.sp.soi) want = stockImage[i];
            } else if (variant == 1) {
                for (uint32_t w : windows)
                    if (i >= w && i < w + 8u && m.base[i] == stockImage[i] && m.base[i] != patchedImage[i]) { want = stockImage[i]; ++stockWindowBytes; }
            } else {
                for (uint32_t s : d3dSites)
                    if (i >= s && i < s + 4u) { want = stockImage[i]; if (stockImage[i] != patchedImage[i]) ++stockWindowBytes; }
            }
            if (c.hasOverlay)
                for (const auto& o : kHsOverlay)
                    if (i >= o.rva && i < o.rva + o.len) want = patchedImage[i];
            if (m.base[i] != want) {
                if (filtered_mismatches < 6) std::fprintf(stderr, "  filter variant %d mismatch rva %#x: live %02x want %02x\n", variant, i, m.base[i], want);
                ++filtered_mismatches;
            }
        }
        RequireF(filtered_mismatches == 0, "filter variant %d: live image differs from its expectation (%llu bytes)", variant, static_cast<unsigned long long>(filtered_mismatches));
        if (c.hasOverlay) RequireHsOverlayLive(m.base, names[variant]);
        if (variant == 0) {
            Require(rep.runs_applied == ov && rep.runs_skipped == rep.runs_total - rep.runs_header && rep.runs_skipped > 90, "ONLY={} writes no run (the pinned overlay always writes)");
            Require(rep.sections_mapped == c.pp.nsec - c.sp.nsec, "ONLY={} still maps the appended sections");
        } else if (variant == 1) {
            Require(rep.runs_skipped == 2 && rep.runs_applied + rep.runs_skipped + rep.runs_header == rep.runs_total + ov, "SKIP={44,48} skips exactly two runs");
            Require(stockWindowBytes >= 2, "the two skipped runs stay stock in the live image");
        } else {
            Require(rep.runs_skipped == 2 && rep.runs_applied + rep.runs_skipped + rep.runs_header == rep.runs_total + ov, "--no-d3d9-swap skips exactly the two D3D9 runs");
            Require(stockWindowBytes >= 2, "both Direct3DCreate9 call sites stay stock in the live image");
        }
        std::printf("  filter %-12s applied %u skipped %u header %u: live image matches its expectation over [0, %#x)\n", names[variant],
                    rep.runs_applied, rep.runs_skipped, rep.runs_header, c.pp.soi);
        Unmap(&m);
    }
}

static void RootWriteJump(const kntwr_gp_memory& mem, uint32_t from, const void* to) {
    uint8_t jmp[5] = {0xE9};
    const uint32_t delta = reinterpret_cast<uint32_t>(to) - (from + 5);
    std::memcpy(jmp + 1, &delta, 4);
    Require(mem.write(mem.ctx, from, jmp, sizeof jmp) == 0, "install isolated native ABI seam");
}

// Exercise both native task writers in the private mapping. The .aistbl writer returns through two
// continuations in the original function; stop there, before any vertex formatting or rendering.
static uint8_t* SecondaryTask(void* entry, uint8_t* manager, uint32_t range, uint32_t* batch) {
    uint8_t* result;
    __asm {
        push edi
        mov edi, manager
        lea eax, batch
        xor ecx, ecx
        push range
        push ecx
        push ecx
        push ecx
        call entry
        add esp, 16
        pop edi
        mov result, eax
    }
    return result;
}

static uint8_t* consumed[2];
static unsigned consumedCount;
static void __fastcall RecordTask(void*, void*, uint8_t* row, void*, void*) {
    Require(consumedCount < 2, "worker does not pass the exclusive cursor");
    consumed[consumedCount++] = row;
}

// Enter the worker's nonempty range loop with a single scheduled range, stopping before its epilogue.
__declspec(naked) static void __cdecl ConsumeRange(void*, uint32_t*) {
    __asm {
        mov eax, [esp + 4]
        mov edx, [esp + 8]
        pushad
        sub esp, 16
        mov esi, edx
        xor ebp, ebp
        call eax
        add esp, 16
        popad
        ret
    }
}

static void ExerciseImpostorTasks(const Mapping& m, const kntwr_gp_memory& mem, uint32_t capacity) {
    auto at = [&](uint32_t va) { return m.base + (va - 0x400000); };
    auto seam = [&](uint32_t va, const char* bytes, uint32_t size) {
        Require(mem.write(mem.ctx, reinterpret_cast<uint32_t>(at(va)), bytes, size) == 0, "install private impostor ABI seam");
    };
    auto reserve = reinterpret_cast<uint32_t(__thiscall*)(void*, uint32_t)>(at(0x11F4BF0));
    auto next = reinterpret_cast<uint8_t*(__thiscall*)(void*, uint32_t)>(at(0x11F4C40));
    auto reset = reinterpret_cast<void(__thiscall*)(void*)>(at(0x11FBAF0));
    auto setTail = reinterpret_cast<void(__thiscall*)(void*, uint32_t)>(at(0x1240410));
    constexpr uint32_t demand = 127482, taskBase = 0x800EC;
    const uint32_t count = taskBase + 44 * capacity;
    Bytes storage(count + 12, 0xCC);
    uint8_t* manager = storage.data();
    auto field = [&](uint32_t off) -> uint32_t& { return *reinterpret_cast<uint32_t*>(manager + off); };
    // Mark each constructor destination, without running unrelated resource initialization.
    seam(0x444E70, "\x89\x09\xC3", 3);
    seam(0x11D93A0, "\x89\x09\xC3", 3);
    seam(0x11D2015, "\xC3", 1);
    void* construct = at(0x11D1F8C);
    __asm {
        push ebx
        push esi
        push edi
        mov esi, manager
        lea edi, [esi + 0xE8]
        call construct
        pop edi
        pop esi
        pop ebx
    }
    Require(field(0x800E0) == reinterpret_cast<uint32_t>(manager + 0x800E0) &&
            field(count - 44) == reinterpret_cast<uint32_t>(manager + count - 44) &&
            !field(0x800E8) && !field(count) && !field(count + 4), "constructor reaches both last rows and initializes both counters and tail");
    setTail(manager, 0xABCD1234);
    Require(reserve(manager, demand) == 0, "first range starts at zero");
    for (uint32_t i = 0; i < std::min(demand, capacity); ++i)
        Require(next(manager, 0) == manager + taskBase + i * 44, "native writer returns every valid row at stride 44");
    if (capacity < demand)
        Require(!next(manager, 0) && reserve(manager, 1) == UINT32_MAX, "canonical writer drops the observed demand beyond 65536");
    else
        Require(reserve(manager, 1) == 1 && next(manager, 1) == manager + taskBase + demand * 44,
                "all 127482 tasks fit and the next reservation does not overlap");
    Require(*at(0x1202ABA) == 0x5B, "worker range loop exits to pop ebx");
    seam(0x1202ABA, "\xC3", 1);
    Require(*at(0x1202A9B) == 0xE8 && *reinterpret_cast<uint32_t*>(at(0x1202A9C)) == 0x1BD00, "worker calls the row formatter");
    RootWriteJump(mem, reinterpret_cast<uint32_t>(at(0x121E7A0)), reinterpret_cast<void*>(&RecordTask));
    const uint32_t cursor = std::min(demand, capacity);
    field(0xE8) = cursor - 2;
    uint32_t work[13] = {};
    work[1] = 1;
    work[4] = reinterpret_cast<uint32_t>(manager + 0xE8);
    work[5] = reinterpret_cast<uint32_t>(manager + taskBase);
    consumedCount = 0;
    ConsumeRange(at(0x1202A70), work);
    Require(consumedCount == 2 && consumed[0] == manager + taskBase + (cursor - 2) * 44 &&
            consumed[1] == manager + taskBase + (cursor - 1) * 44, "native consumer dispatches the same final rows as the producer");
    reset(manager);
    Require(!field(0x800E8) && !field(count) && field(count + 4) == 0xABCD1234, "reset preserves trailing state");
    field(0x800E8) = 65535;
    Require(reserve(manager, 1) == 65535 && reserve(manager, 1) == UINT32_MAX, "range guard stays at 65536");
    reset(manager);
    Require(reserve(manager, capacity - 1) == 0 && reserve(manager, 3) == 1 &&
            next(manager, 1) == manager + count - 44 && !next(manager, 1) && reserve(manager, 1) == UINT32_MAX,
            "straddling reservation may fill only the last valid row");
    seam(0x1222D72, "\x8B\xC7\x5E\xC3", 4); // mov eax,edi; pop esi; ret
    seam(0x1222DBA, "\x33\xC0\x5E\xC3", 4); // xor eax,eax; pop esi; ret
    uint32_t batch[7] = {};
    batch[5] = 8;
    auto secondary = [&](uint32_t id) { return SecondaryTask(at(0x1222D33), manager, id, batch); };
    field(0xF4) = capacity - 1;
    Require(secondary(1) == manager + count - 44 && !secondary(1) && !secondary(65536) &&
            batch[2] == 1 && field(0xF4) == capacity && field(count) == capacity + 3 &&
            field(count + 4) == 0xABCD1234 && field(count + 8) == 0xCCCCCCCC,
            "appended writer checks both bounds before consuming a quad or touching adjacent state");
}

static void RunImpostorTasks(const Case& c, uint32_t base) {
    Mapping m;
    kntwr_gp_report rep;
    FaultMem fm;
    FmInit(&fm, 0, 0);
    kntwr_gp_memory mem = {&fm, FmRead, FmWrite, FmRemalloc, FmProtect};
    Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock for task preflight");
    kntwr_gp_filter f = {};
    f.large_battle = 1;
    f.mode = KNTWR_GP_SKIP;
    for (unsigned run : {74u, 83u, 88u, 90u, 93u, 96u, 98u}) {
        f.runs[run / 32] = 1u << (run % 32);
        Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, c.blob, c.blobSize, &f, &rep) == KNTWR_GP_E_LAYOUT &&
                !rep.phase && !fm.writes && rep.fail_run == run, "partial impostor layout refused before remap");
        f.runs[run / 32] = 0;
    }
    Bytes altered(c.blob, c.blob + c.blobSize);
    altered[altered.size() - 33] ^= 1;
    Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, altered.data(), c.blobSize, &f, &rep) != 0 &&
            !rep.phase && !fm.writes, "noncanonical input refused before remap");
    const uint8_t bad = 0;
    Require(fm.inner.write(fm.inner.ctx, base + 0xD5B125, &bad, 1) == 0, "alter allocation operand outside one-byte run");
    Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, c.blob, c.blobSize, &f, &rep) != 0 &&
            !rep.phase && !fm.writes && !rep.rollback, "foreign operand refused without a write");
    Unmap(&m);
    for (bool large : {false, true}) {
        Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock for native task writers");
        f.large_battle = large;
        kntwr_gp_filter_exclude_d3d9_swap(&f);
        RequireF(!kntwr_gp_apply_filtered(&mem, base, c.sp.base, c.blob, c.blobSize, &f, &rep), "impostor apply: %s", rep.error);
        Bytes want = LoaderImage(c.patched, base, "patched");
        PokeHsOverlay(&want);
        Bytes stock = LoaderImage(c.stock, base, "stock");
        for (uint32_t rva : {0xCA6203u, 0xDFD3FFu}) std::memcpy(&want[rva], &stock[rva], 4);
        if (large) {
            auto set = [&](uint32_t va, uint32_t value) { std::memcpy(&want[va - c.sp.base], &value, 4); };
            for (uint32_t va : {0x115B125u, 0x11EBAD0u}) set(va, 0xB800F4);
            for (uint32_t va : {0x11D200Bu, 0x11F4BF6u, 0x11FBAFEu}) set(va, 0xB800EC);
            for (uint32_t va : {0x11D2011u, 0x1240046u, 0x1240416u}) set(va, 0xB800F0);
            for (uint32_t va : {0x11D1FF3u, 0x11F4C00u, 0x11F4C56u, 0x18F401Eu}) set(va, 262144);
        }
        Require(!CompareImage("impostor", m.base, want, stock, c.pp, c.sp, false), "only task bounds, allocation/free and moved fields differ");
        ExerciseImpostorTasks(m, mem, large ? 262144 : 65536);
        Unmap(&m);
    }
    Require(MapStock(c.stock, c.sp, c.pp, base, &m), "map stock for failed expanded write");
    FmInit(&fm, 3, 2);
    Require(kntwr_gp_apply_filtered(&mem, base, c.sp.base, c.blob, c.blobSize, &f, &rep) == KNTWR_GP_E_VERIFY &&
            rep.phase && !rep.rollback, "failed remap readback requires discarding the suspended image, not in-place rollback");
    Unmap(&m);
}
// ---------------------------------------------------------------------------------------------------- native root lifetime
// Execute the production-installed entry/stub, never the game body: only the continuation at +6 and task::destroy
// are redirected to controlled ABI seams. A real worker retains model ownership until the test releases its event.
// The old six-byte entry is a negative control: it reaches cleanup with the worker still blocked.
struct RootRegisters { uint32_t edi, esi, ebp, esp, ebx, edx, ecx, eax, flags; };
struct RootScheduler { void** vtable; };
struct RootTask {
    void* scheduler;
    uint8_t prefix[20];
    uint32_t body;
    volatile LONG refs;
};
static_assert(offsetof(RootTask, body) == 0x18, "native task scheduler lives at parent-0x18");
struct RootFixture {
    Bytes root = Bytes(0x282A8, 0);
    void* waitVtable[2] = {};
    RootScheduler scheduler = {waitVtable};
    RootTask task = {};
    HANDLE release = nullptr, completed = nullptr, waiting = nullptr;
    volatile LONG errors = 0, modelAlive = 1, workerSawDead = 0;
    volatile LONG clock = 0, workerOrder = 0, waitOrder = 0, taskOrder = 0, cleanupOrder = 0, freeOrder = 0;
    volatile LONG waits = 0, destroys = 0, continuations = 0, frees = 0;
    uint32_t pendingAtCleanup = 0;
};
static RootFixture* gRootFixture;
static void* gRootThis;
static void* gRootEntry;
static void* gRootPrivateBody;
static bool gRootThroughCaller;
static uint32_t gRootCallStack, gRootReturnStack, gRootSavedEbx;
static RootRegisters gRootRegisters, gRootReturnRegisters;
__declspec(align(16)) static uint8_t gRootFxOriginal[512], gRootFxBefore[512], gRootFxAfter[512], gRootFxReturned[512];
__declspec(align(16)) static const uint32_t kRootXmm[4] = {0x12345678, 0x9ABCDEF0, 0x13579BDF, 0x2468ACE0};
static const uint16_t kRootCw = 0x027F;
static const uint32_t kRootMxcsr = 0x5F80, kRootClobberMxcsr = 0x1F80;

static uint32_t& RootPending(RootFixture& f) { return *reinterpret_cast<uint32_t*>(f.root.data() + 0x282A0); }
static uint32_t& RootModel(RootFixture& f) { return *reinterpret_cast<uint32_t*>(f.root.data() + 8); }
static uint32_t RootParent(RootFixture& f) { return reinterpret_cast<uint32_t>(&f.task.body); }

__declspec(naked) static void RootClobberFp() {
    __asm {
        fninit
        fldz
        ldmxcsr kRootClobberMxcsr
        pxor xmm0, xmm0
        pxor xmm1, xmm1
        pxor xmm2, xmm2
        pxor xmm3, xmm3
        pxor xmm4, xmm4
        pxor xmm5, xmm5
        pxor xmm6, xmm6
        pxor xmm7, xmm7
        ret
    }
}
// __fastcall gives ECX=this and callee cleanup of the two stack arguments (RET 8), matching scheduler slot +4.
static void __fastcall RootWait(void* scheduler, void*, uint32_t parent, uint32_t child) {
    RootFixture& f = *gRootFixture;
    if (scheduler != &f.scheduler || parent != RootParent(f) || child != 0 ||
        RootPending(f) != parent || f.modelAlive != 1 || RootModel(f) == 0)
        InterlockedOr(&f.errors, 1);
    InterlockedIncrement(&f.waits);
    SetEvent(f.waiting);
    if (WaitForSingleObject(f.completed, 5000) != WAIT_OBJECT_0) InterlockedOr(&f.errors, 2);
    if (f.task.refs != 1 || f.workerOrder == 0 || f.continuations != 0) InterlockedOr(&f.errors, 4);
    f.waitOrder = InterlockedIncrement(&f.clock);
    RootClobberFp();
}
// ECX=parent AND one stack parent; callee pops four bytes, as native task::destroy does.
static void __fastcall RootDestroy(uint32_t parent, void*, uint32_t argument) {
    RootFixture& f = *gRootFixture;
    if (parent != RootParent(f) || argument != parent || RootPending(f) != parent ||
        f.waitOrder == 0 || f.modelAlive != 1 || f.task.refs != 1)
        InterlockedOr(&f.errors, 8);
    InterlockedIncrement(&f.destroys);
    f.taskOrder = InterlockedIncrement(&f.clock);
    RootClobberFp();
}
static void RootCleanup() {
    RootFixture& f = *gRootFixture;
    f.pendingAtCleanup = RootPending(f);
    InterlockedIncrement(&f.continuations);
    f.cleanupOrder = InterlockedIncrement(&f.clock);
    RootModel(f) = 0;
    InterlockedExchange(&f.modelAlive, 0);
}
// The real private 5BD6E0 caller invokes this sized-free boundary only after its root destructor returns.
static void __cdecl RootFree(void* root, uint32_t bytes) {
    RootFixture& f = *gRootFixture;
    if (root != f.root.data() || bytes != 0x282A8 || f.modelAlive != 0 ||
        RootModel(f) != 0 || RootPending(f) != 0 || f.cleanupOrder == 0 ||
        (f.waits != 0 && (f.destroys != 1 || f.taskOrder >= f.cleanupOrder)))
        InterlockedOr(&f.errors, 32);
    InterlockedIncrement(&f.frees);
    f.freeOrder = InterlockedIncrement(&f.clock);
}
static void RootUnexpectedNativeBody() {
    Require(false, "private joined entry must resume its private body, never live root cleanup");
}
static void RootUnexpectedBinding() {
    Require(false, "root lifetime path must not invoke unrelated clone bindings");
}
__declspec(naked) static void RootContinuation() {
    __asm {
        pushfd
        pushad
        mov eax, [esp + 36]
        mov gRootSavedEbx, eax
        mov esi, esp
        lea edi, gRootRegisters
        mov ecx, 9
        cld
        rep movsd
        fxsave gRootFxAfter
        call RootCleanup
        popad
        popfd
        pop ebx
        lea esp, [esp + 38h]
        ret
    }
}
// Native __thiscall body seam: the authored join no longer owns these six entry bytes.
// Replay 83 EC 38 53 8B D9 exactly once, then enter the pinned private BODY continuation.
__declspec(naked) static void __fastcall RootPrivateNativeBody(void*, void*) {
    __asm {
        sub esp, 38h
        push ebx
        mov ebx, ecx
        jmp gRootPrivateBody
    }
}
__declspec(naked) static void RootInvoke() {
    __asm {
        push ebp
        push ebx
        push esi
        push edi
        fxsave gRootFxOriginal
        fninit
        fldcw kRootCw
        fld1
        ldmxcsr kRootMxcsr
        movdqa xmm0, kRootXmm
        movdqa xmm1, kRootXmm
        movdqa xmm2, kRootXmm
        movdqa xmm3, kRootXmm
        movdqa xmm4, kRootXmm
        movdqa xmm5, kRootXmm
        movdqa xmm6, kRootXmm
        movdqa xmm7, kRootXmm
        fxsave gRootFxBefore
        mov eax, 12345678h
        mov ecx, gRootThis
        mov edx, 23456789h
        mov ebx, 3456789Ah
        mov ebp, 456789ABh
        mov esi, 56789ABCh
        mov edi, 6789ABCDh
        push 603h
        popfd
        mov gRootCallStack, esp
        call gRootEntry
        mov gRootReturnStack, esp
        pushfd
        pushad
        mov esi, esp
        lea edi, gRootReturnRegisters
        mov ecx, 9
        cld
        rep movsd
        fxsave gRootFxReturned
        popad
        popfd
        cld
        fxrstor gRootFxOriginal
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
static DWORD WINAPI RootWorker(void*) {
    RootFixture& f = *gRootFixture;
    if (WaitForSingleObject(f.release, 5000) != WAIT_OBJECT_0) InterlockedOr(&f.errors, 16);
    if (!f.modelAlive || !RootModel(f)) InterlockedExchange(&f.workerSawDead, 1);
    InterlockedDecrement(&f.task.refs);
    f.workerOrder = InterlockedIncrement(&f.clock);
    SetEvent(f.completed);
    return 0;
}
static DWORD WINAPI RootDestruction(void*) { RootInvoke(); return 0; }

static void RequireRootState() {
    const RootRegisters& r = gRootRegisters;
    Require(r.eax == 0x12345678 && r.ecx == reinterpret_cast<uint32_t>(gRootThis) && r.edx == 0x23456789 &&
            r.ebx == r.ecx && r.ebp == 0x456789AB &&
            r.esi == (gRootThroughCaller ? r.ecx : 0x56789ABC) && r.edi == 0x6789ABCD,
            "root join preserves caller registers before the original prologue (including the real caller's ESI)");
    const uint32_t callerFrame = gRootThroughCaller ? 8u : 0u;
    Require(gRootSavedEbx == 0x3456789A && r.esp == gRootCallStack - callerFrame - 68 &&
            gRootReturnStack == gRootCallStack,
            "original prologue and real private caller return with the caller stack unchanged");
    const uint32_t left = gRootCallStack - callerFrame - 4, result = left - 0x38;
    uint32_t parity = result & 0xFF;
    parity ^= parity >> 4; parity ^= parity >> 2; parity ^= parity >> 1;
    const uint32_t flags = 0x600 | (left < 0x38 ? 1 : 0) | ((parity & 1) ? 0 : 4) |
        ((left ^ 0x38 ^ result) & 0x10) | (result == 0 ? 0x40 : 0) | ((result >> 24) & 0x80) |
        (((left ^ 0x38) & (left ^ result) & 0x80000000) >> 20);
    Require((r.flags & 0xED5) == flags, "caller flags survive the join, then change exactly as original SUB ESP,0x38");
    Require(std::memcmp(gRootFxBefore, gRootFxAfter, 288) == 0,
            "scheduler clobbers cannot escape: x87 stack/environment, MXCSR and all eight XMM registers restored");
    const RootRegisters& returned = gRootReturnRegisters;
    Require(returned.ebx == 0x3456789A && returned.ebp == 0x456789AB &&
            returned.esi == 0x56789ABC && returned.edi == 0x6789ABCD,
            "destructor caller preserves the native nonvolatile register ABI through sized free");
    Require(std::memcmp(gRootFxBefore, gRootFxReturned, 288) == 0,
            "x87, MXCSR and all XMM registers remain intact through the destructor caller return");
}
static void RunRootScenario(bool oldEntry, bool async, bool pending, bool throughCaller = false) {
    RootFixture f;
    f.waitVtable[1] = reinterpret_cast<void*>(&RootWait);
    f.task.scheduler = &f.scheduler;
    f.task.refs = 2;
    f.root[0x2829C] = async ? 1 : 0;
    RootPending(f) = pending ? RootParent(f) : 0;
    RootModel(f) = reinterpret_cast<uint32_t>(&f.modelAlive);
    gRootFixture = &f;
    gRootThis = f.root.data();
    gRootThroughCaller = throughCaller;
    std::memset(gRootFxBefore, 0, sizeof gRootFxBefore);
    std::memset(gRootFxAfter, 0, sizeof gRootFxAfter);
    const bool workerActive = pending;
    HANDLE worker = nullptr;
    if (workerActive) {
        f.release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        f.completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        f.waiting = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Require(f.release && f.completed && f.waiting, "create deterministic root-lifetime gates");
        worker = CreateThread(nullptr, 0, RootWorker, nullptr, 0, nullptr);
        Require(worker != nullptr, "start model-owning worker");
    }
    HANDLE destruction = CreateThread(nullptr, 0, RootDestruction, nullptr, 0, nullptr);
    Require(destruction != nullptr, "start root destruction");
    if (workerActive) {
        HANDLE gates[] = {f.waiting, destruction};
        DWORD gate = WaitForMultipleObjects(2, gates, FALSE, 5000);
        if (oldEntry) {
            Require(gate == WAIT_OBJECT_0 + 1 && f.modelAlive == 0 && f.continuations == 1 &&
                    f.waits == 0 && f.destroys == 0 && RootPending(f) == RootParent(f),
                    "negative control: original entry destroys the model while its native child is pending");
        } else {
            Require(gate == WAIT_OBJECT_0 && f.modelAlive == 1 && f.continuations == 0 && f.destroys == 0 &&
                    RootPending(f) == RootParent(f) && WaitForSingleObject(destruction, 0) == WAIT_TIMEOUT,
                    "pending child holds root destruction before any original cleanup effects");
        }
        Require(SetEvent(f.release) != 0, "release the model-owning worker");
        Require(WaitForSingleObject(worker, 5000) == WAIT_OBJECT_0, "worker completes");
    }
    Require(WaitForSingleObject(destruction, 5000) == WAIT_OBJECT_0, "root destruction returns");
    Require(f.errors == 0, "native wait/destroy ABI, ownership and scheduler ordering");
    Require(f.continuations == 1 && f.modelAlive == 0 && RootModel(f) == 0, "original cleanup continuation executes exactly once");
    RequireRootState();
    if (workerActive && !oldEntry) {
        Require(f.workerSawDead == 0 && f.waits == 1 && f.destroys == 1 && RootPending(f) == 0 && f.pendingAtCleanup == 0 &&
                f.workerOrder < f.waitOrder && f.waitOrder < f.taskOrder && f.taskOrder < f.cleanupOrder,
                "worker completion precedes wait return, task destruction, pointer clear and model cleanup");
        // Only the join is idempotent. A real destructor is never called twice; our modeled continuation is safe to repeat.
        RootInvoke();
        Require(f.waits == 1 && f.destroys == 1 && f.continuations == 2 && RootPending(f) == 0,
                "already-joined entry does not wait or destroy its former task twice");
        RequireRootState();
    } else if (oldEntry) {
        Require(f.workerSawDead == 1 && f.cleanupOrder < f.workerOrder, "negative control exposes the shutdown lifetime violation");
    } else {
        Require(f.waits == 0 && f.destroys == 0 && RootPending(f) == 0,
                "synchronous/no-parent paths do not touch a task");
    }
    if (throughCaller)
        Require(f.frees == f.continuations && f.cleanupOrder < f.freeOrder,
                "actual private destructor caller frees the root only after joined model cleanup");
    CloseHandle(destruction);
    if (worker) { CloseHandle(worker); CloseHandle(f.release); CloseHandle(f.completed); CloseHandle(f.waiting); }
    gRootFixture = nullptr;
}

static void RequireRootCloneRejection(const Mapping& m, const kntwr_gp_memory& mem,
                                     const uint32_t* bindings, Bytes& before,
                                     uint32_t rva, uint32_t expectedDetail) {
    const uint32_t base = reinterpret_cast<uint32_t>(m.base);
    const uint8_t saved = before[rva], damaged = saved ^ 1u;
    Require(mem.write(mem.ctx, base + rva, &damaged, 1) == 0, "damage one private fixture source byte");
    before[rva] = damaged;
    kntwr_clone_set rejected = {};
    uint32_t detail = 0;
    const uint32_t rc = kntwr_build_clones(base, bindings, &rejected, &detail);
    RequireF(rc == 9 && (!expectedDetail || detail == expectedDetail),
             "strict root source pin refuses rva %#x (rc=%u detail=%#x)", rva, rc, detail);
    Require(rejected.allocation == nullptr && rejected.allocation_bytes == 0,
            "failed root pin publishes no private arena");
    for (uint32_t entry : rejected.entries)
        Require(entry == 0, "failed root pin publishes no executable entry");
    Require(std::memcmp(m.base, before.data(), before.size()) == 0,
            "root pin rejection leaves the entire mapped game unchanged");
    Require(mem.write(mem.ctx, base + rva, &saved, 1) == 0, "restore private fixture source byte");
    before[rva] = saved;
}

static void RunPrivateRootLifetime(const Case& c, uint32_t base, bool productionOverlay, bool negatives) {
    Mapping m;
    Require(productionOverlay ? MapStock(c.stock, c.sp, c.pp, base, &m)
                              : MapStock(c.patched, c.pp, c.pp, base, &m),
            "map read-only source image for actual private avoidance destructor");
    kntwr_gp_pm pm; kntwr_gp_memory mem = SelfMemory(&pm);
    if (productionOverlay) {
        kntwr_gp_report report;
        Require(kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &report) == 0,
                "apply real production overlay before private root source validation");
        RequireHsOverlayLive(m.base, "private clone source image");
    } else {
        Require(std::memcmp(m.base + 0x1A8A60, kRootOriginal, sizeof kRootOriginal) == 0,
                "historical image supplies the original unmodified root entry");
    }
    uint32_t bindings[KNTWR_BIND_COUNT];
    for (uint32_t& binding : bindings) binding = reinterpret_cast<uint32_t>(&RootUnexpectedBinding);
    bindings[KNTWR_BIND_VIEW_SYSTEM_DESTROY] = reinterpret_cast<uint32_t>(&RootPrivateNativeBody);
    Bytes before(m.base, m.base + c.pp.soi);
    if (negatives) {
        // Every entry byte is significant, including the installed detour displacement and its sixth-byte NOP.
        for (uint32_t i = 0; i < sizeof kRootOriginal; ++i)
            RequireRootCloneRejection(m, mem, bindings, before, 0x1A8A60 + i, 0x5A8A60);
        if (productionOverlay)
            // Validate the entire installed join, including scheduler dispatch, task::destroy, FP restore and resume.
            for (uint32_t i = 0; i < sizeof kRootJoin; ++i)
                RequireRootCloneRejection(m, mem, bindings, before, 0xF068FC + i, 0x13068FC);
        RequireRootCloneRejection(m, mem, bindings, before, 0x1A8A66, 0);
        RequireRootCloneRejection(m, mem, bindings, before, 0x1A8D96, 0);
    }
    kntwr_clone_set clones = {};
    uint32_t detail = 0;
    const uint32_t rc = kntwr_build_clones(base, bindings, &clones, &detail);
    RequireF(rc == 0, "%s actual private root emitter succeeds (rc=%u detail=%#x)",
             productionOverlay ? "production-overlay" : "historical", rc, detail);
    Require(std::memcmp(m.base, before.data(), before.size()) == 0,
            "successful private root emission never mutates the game image");
    Require(clones.entries[KNTWR_CLONE_AVOID_5BD6E0] && clones.entries[KNTWR_CLONE_AVOID_5A8A60] &&
            clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY],
            "actual destructor caller, joined root entry and pinned private body are emitted");
    // Install seams only AFTER the production cloner has validated every source and emitted its real caller/entry.
    // No call edge, join instruction or generated offset is replaced. The private body's cleanup boundary is the
    // same controlled continuation used by the native fixture; the live body is a failing sentinel, not a fallback.
    RootWriteJump(mem, clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY], reinterpret_cast<void*>(&RootContinuation));
    gRootPrivateBody = reinterpret_cast<void*>(clones.entries[KNTWR_CLONE_AVOID_5A8A60_BODY]);
    RootWriteJump(mem, base + 0x1A8A66, reinterpret_cast<void*>(&RootUnexpectedNativeBody));
    RootWriteJump(mem, base + 0xEA7A1B, reinterpret_cast<void*>(&RootDestroy));
    RootWriteJump(mem, base + 0xE6E016, reinterpret_cast<void*>(&RootFree));
    gRootEntry = reinterpret_cast<void*>(clones.entries[KNTWR_CLONE_AVOID_5BD6E0]);
    RunRootScenario(false, true, true, true);
    RunRootScenario(false, true, false, true);
    RunRootScenario(false, false, false, true);
    RunRootScenario(false, false, true, true);
    Require(VirtualFree(clones.allocation, 0, MEM_RELEASE) != 0, "release unpublished private fixture clones after joins");
    Unmap(&m);
}
static void RunRootLifetime(const Case& c) {
    unsigned used = 0;
    for (uint32_t base : {0x10000000u, 0x2A5B0000u, 0x5E170000u}) {
        Mapping m;
        if (!MapStock(c.stock, c.sp, c.pp, base, &m)) continue;
        kntwr_gp_pm pm; kntwr_gp_memory mem = SelfMemory(&pm);
        kntwr_gp_report rep;
        Require(kntwr_gp_apply(&mem, base, c.sp.base, c.blob, c.blobSize, &rep) == 0, "apply production root lifetime patch");
        RequireHsOverlayLive(m.base, "executable lifetime fixture");
        RootWriteJump(mem, base + 0x1A8A66, reinterpret_cast<void*>(&RootContinuation));
        RootWriteJump(mem, base + 0xEA7A1B, reinterpret_cast<void*>(&RootDestroy));
        gRootEntry = m.base + 0x1A8A60;
        Require(mem.write(mem.ctx, base + 0x1A8A60, kRootOriginal, sizeof kRootOriginal) == 0, "restore original entry for negative control");
        RunRootScenario(true, true, true);
        Require(mem.write(mem.ctx, base + 0x1A8A60, kRootEntry, sizeof kRootEntry) == 0, "restore production entry after negative control");
        RunRootScenario(false, true, true);
        RunRootScenario(false, true, false);
        RunRootScenario(false, false, false);
        RunRootScenario(false, false, true);
        Unmap(&m);
        RunPrivateRootLifetime(c, base, false, used == 0);
        RunPrivateRootLifetime(c, base, true, used == 0);
        if (++used == 2) break;
    }
    Require(used == 2, "real PIC root stub behavior exercised at two relocated bases");
    std::printf("native root lifetime: OK (%u checks)\n", g_checks);
}
static void RunRootLifetimeChild() {
    wchar_t exe[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    Require(n != 0 && n < MAX_PATH, "locate oracle executable for isolated lifetime test");
    std::wstring command = GetCommandLineW();
    command += L" --root-lifetime-child";
    STARTUPINFOW si = {}; si.cb = sizeof si;
    PROCESS_INFORMATION pi = {};
    Require(CreateProcessW(exe, &command[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) != 0,
            "launch isolated oracle child (not the game or the fixture executable)");
    const DWORD wait = WaitForSingleObject(pi.hProcess, 60000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    DWORD code = 1;
    const BOOL got = GetExitCodeProcess(pi.hProcess, &code);
    const DWORD exitError = got ? ERROR_SUCCESS : GetLastError();
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    RequireF(wait == WAIT_OBJECT_0 && got && code == 0,
             "isolated executable root-lifetime oracle passes (wait=%#lx got=%d error=%lu exit=%#010lx)",
             wait, got, exitError, code);
}

int main(int argc, char** argv) {
    const char* patchedPath = Arg(argc, argv, "--patched");
    const char* stockPath = Arg(argc, argv, "--stock");
    if (!patchedPath || !stockPath) {
        std::fprintf(stderr, "usage: native_gameplay_patch_oracle --patched Napoleon_patched.exe --stock Napoleon.exe [--mss32-patched F --mss32-stock F] [--process]\n");
        return 2;
    }
    uint32_t blobSize = 0;
    const uint8_t* blob = kntwr_gp_napoleon_blob(&blobSize);
    Bytes stock = ReadAll(stockPath), patched = ReadAll(patchedPath);
    CheckBlob("napoleon", blob, blobSize, stock, patched);
    RequireF(Sha256Hex(patched) == KNTWR_IMAGE_SHA256, "%s: the patched image is not KNTWR_IMAGE_SHA256", "napoleon");
    Case nap = MakeCase("napoleon", blob, blobSize, stock, patched);
    for (int i = 1; i < argc; ++i)
        if (!std::strcmp(argv[i], "--root-lifetime-child")) { RunRootLifetime(nap); return 0; }
    RunRootLifetimeChild();

    // Bases: the preferred base (delta 0) when free, plus relocated bases with distinct deltas.
    const uint32_t candidates[] = {0x00400000u, 0x10000000u, 0x2A5B0000u, 0x5E170000u, 0x6E7A0000u};
    uint32_t used = 0, firstNonZero = 0;
    bool delta0 = false, windowSeen = false;
    for (uint32_t base : candidates) {
        Mapping probe;
        if (!MapStock(nap.stock, nap.sp, nap.pp, base, &probe)) { std::printf("  base %#010x not free in this process; skipped\n", base); continue; }
        Unmap(&probe);
        RunPrivate(nap, base, &windowSeen);
        ++used;
        if (base == nap.sp.base) delta0 = true; else if (!firstNonZero) firstNonZero = base;
    }
    Require(used >= 2 && firstNonZero != 0, "at least two bases (one relocated) were exercised");
    std::printf("napoleon: %u private bases verified byte-identical%s\n", used, delta0 ? " (incl. delta 0)" : " (delta 0 base not free here)");
    Require(windowSeen, "at least one patch run overlaps a relocation fixup (the relocation arithmetic was exercised)");
    RunNegatives(nap, firstNonZero);
    RunWidthPreflight(nap, firstNonZero);
    RunDoubleApply(nap, firstNonZero);
    RunFilter(nap, firstNonZero);
    RunImpostorTasks(nap, firstNonZero);
    RunBlobNegatives(nap);

    const char* mp = Arg(argc, argv, "--mss32-patched");
    const char* ms = Arg(argc, argv, "--mss32-stock");
    if (mp && ms) {
        uint32_t msize = 0;
        const uint8_t* mblob = kntwr_gp_mss32_blob(&msize);
        Bytes mstock = ReadAll(ms), mpatched = ReadAll(mp);
        CheckBlob("mss32", mblob, msize, mstock, mpatched);
        Case mss = MakeCase("mss32", mblob, msize, mstock, mpatched);
        uint32_t mused = 0;
        bool mseen = false;
        uint32_t mssBase = 0;
        for (uint32_t base : {mss.sp.base, 0x20000000u, 0x4C310000u, 0x3A720000u}) {
            Mapping probe;
            if (!MapStock(mss.stock, mss.sp, mss.pp, base, &probe)) { std::printf("  base %#010x not free in this process; skipped\n", base); continue; }
            Unmap(&probe);
            RunPrivate(mss, base, &mseen);
            ++mused;
            if (base != mss.sp.base && !mssBase) mssBase = base;
        }
        Require(mused >= 2 && mssBase != 0, "mss32 verified at two bases (one relocated)");
        RunNegatives(mss, mssBase);
        RunDoubleApply(mss, mssBase);
        RunRollback(mss, mssBase);
    }

    for (int i = 1; i < argc; ++i)
        if (!std::strcmp(argv[i], "--process")) { RunProcess(nap, stockPath); break; }
    std::printf("native_gameplay_patch_oracle: OK (%u checks)\n", g_checks);
    return 0;
}
