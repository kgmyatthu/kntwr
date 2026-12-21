// Run the unmodified mapped 78BE50 task and 7D5110 solver, then the same
// entrypoints and addresses with the production call/slot substitutions.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "kntwr_runtime.h"
#include "native_image_relocation.h"
#include "render/native_actor_frame.h"

namespace {
namespace actor = kntwr_actor_frame;
using U = uint32_t;
using B = uint8_t;
U base, sizeOfImage;
U At(U va) { return base + va - 0x400000; }
U Ptr(const void* p) { return reinterpret_cast<U>(p); }
U& Image(U va) { return *reinterpret_cast<U*>(At(va)); }
U Bits(float value) { U bits; std::memcpy(&bits, &value, 4); return bits; }
void Check(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", why); std::exit(1); }
}
void Protect(U va, DWORD protection) {
    DWORD old;
    Check(VirtualProtect(reinterpret_cast<void*>(At(va)), 8, protection, &old) != 0, "private page protection");
}
void Map(const char* path) {
    FILE* file = std::fopen(path, "rb");
    Check(file && !std::fseek(file, 0, SEEK_END), "stock executable");
    const long n = std::ftell(file);
    Check(n > 0 && n < 256 * 1024 * 1024, "image extent");
    std::rewind(file);
    std::vector<B> bytes(n);
    Check(std::fread(bytes.data(), 1, n, file) == bytes.size(), "read stock image");
    std::fclose(file);
    BCRYPT_ALG_HANDLE alg;
    B hash[32]; char text[65];
    Check(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
          !BCryptHash(alg, nullptr, 0, bytes.data(), n, hash, sizeof(hash)), "image SHA-256");
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::snprintf(text + 2*i, 3, "%02x", hash[i]);
    Check(!std::strcmp(text, KNTWR_STOCK_IMAGE_SHA256), "stock identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    sizeOfImage = nt->OptionalHeader.SizeOfImage;
    auto* image = static_cast<B*>(VirtualAlloc(nullptr, sizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Check(image != nullptr, "private mapping");
    base = Ptr(image);
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    auto* section = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
        std::memcpy(image + section->VirtualAddress, bytes.data() + section->PointerToRawData,
                    std::min(section->Misc.VirtualSize, section->SizeOfRawData));
    Check(RelocateNativeImage(image, sizeOfImage, nt, base - 0x400000), "loader HIGHLOW relocations");
    Protect(0x78bf70, PAGE_EXECUTE_READ);
    Protect(0x1340f60, PAGE_READONLY);
    Check(FlushInstructionCache(GetCurrentProcess(), image, sizeOfImage) != 0, "mapped instructions");
}

// The original attachment copy includes two bytes of caller stack padding.
// Seed the same scratch on both sides so even that copy can be compared.
__declspec(naked) U __fastcall Execute(U, U) {
    __asm {
        push edi
        push ecx
        sub esp, 640
        mov edi, esp
        mov ecx, 160
        mov eax, 0a5a5a5a5h
        rep stosd
        add esp, 640
        pop ecx
        call edx
        pop edi
        ret
    }
}
struct Actor {
    U task[8], owner[4], context[0x298/4], item[0x1b8/4], x[0xf0/4], y[0xfc/4];
    U record[0x630/4], table[9], method[0xac/4], root[3], model[0x60/4], normal[16];
    U attached[0xb8/4], catalog[0xdc/4], entry[0x48/4], attachedTable, count;
    U observation[8];
};
struct Rope {
    U manager[0x88/4], rows[2], edge[2][0x40/4], wrapper[4][0x34/4], point[4][0x24/4], child;
};
struct Result {
    Actor actors[2];
    Rope rope;
    U status, control, csr, error;
} actual;
void Publish(Actor& a) {
    Check(Execute(Ptr(a.task), At(0x78be50)) == 0, "TBB leaf continuation");
}
float __fastcall Observe(U self, U x) {
    Actor& a = actual.actors[0];
    Check(self == Ptr(a.item) && x == Ptr(a.x), "scalar callback registers");
    ++a.count;
    const U slot = ((a.y[10]-1) & 1) * 26;
    a.observation[0] = a.x[0x5c/4]; a.observation[1] = a.y[10];
    a.observation[2] = a.y[slot+0x50/4]; a.observation[3] = a.y[slot+0x54/4];
    a.observation[4] = a.y[slot+0x64/4]; a.observation[5] = a.item[0x6c/4];
    a.observation[6] = a.y[slot+0x34/4]; a.observation[7] = a.y[slot+0x3c/4];
    // Native Y append must use captured simulation fields but late render
    // fields. A nested real task must not steal either set of values.
    a.record[0x1c8/4] ^= 0x55aa55aa;
    a.record[0x1e0/4] ^= 0x75100;
    a.y[4] ^= 0x88776655;
    a.y[2] ^= 0x79ac;
    if (a.count == 1) Publish(actual.actors[1]);
    return -17.25f;
}
void Seed(Actor& a, U n, bool nested) {
    a.task[1] = a.task[3] = 1;
    a.task[4] = Ptr(a.owner); a.task[5] = Ptr(a.context); a.task[6] = Bits(2.25f);
    a.owner[3] = Ptr(&a.context[0x20/4]); a.context[0x20/4] = Ptr(a.item);
    a.context[0x28c/4] = Ptr(a.x); a.context[0x290/4] = Ptr(a.y);
    a.context[0x228/4] = n & 1;
    a.item[0] = Ptr(a.table); a.item[2] = Ptr(a.record);
    a.item[5] = Ptr(a.x); a.item[6] = Ptr(a.y); a.item[0x1b4/4] = Bits(-2.9375f);
    a.table[8] = !nested && (n % 4 == 1) ? reinterpret_cast<U>(&Observe) : At(0x793770);
    a.method[0xa8/4] = At((n & 2) ? 0x4470b0 : 0x461180);
    std::memset(a.x, 0x6d, sizeof(a.x)); std::memset(a.y, 0xcd, sizeof(a.y));
    a.x[0x5c/4] = (n & 4) ? UINT32_MAX : n;
    a.x[0xbc/4] = Ptr(a.context); a.x[0xcc/4] = 0;
    a.y[0] = Ptr(a.record); a.y[3] = 0; a.y[10] = (n & 8) ? UINT32_MAX : n + 1;
    a.record[0] = Ptr(a.method); a.record[0x10/4] = Ptr(a.normal); a.normal[0x34/4] = Bits(1.0f);
    a.record[0x28/4] = Ptr(a.root); a.root[2] = Ptr(a.model);
    a.model[0x58/4] = (n & 8) ? 0 : 43;
    a.record[0x9c/4] = a.model[0x58/4] - (n % 3);
    a.record[0x30/4] = n & 1; a.record[0xa0/4] = 0xa500u | ((n >> 1) & 1);
    a.record[0x64/4] = 0x194a8c71u + n;
    for (U i = 0; i < 3; ++i) a.record[0x48/4+i] = 0x3f800000u + n * 2047 + i;
    for (U i = 0; i < 5; ++i) a.record[0x144/4+i] = 0xbf874285u + n * 19 + i;
    for (U i = 0; i < 6; ++i) a.record[0x1b8/4+i] = 0x3f9471u + n * 37 + i;
    a.record[0x1d4/4] = n & 1; a.record[0x1d8/4] = (n & 8) ? 4 : 0;
    a.record[0x1e0/4] = Bits(17.0f); a.record[0x1e4/4] = (n & 4) ? Bits(-1.0f) : 0;
    constexpr U velocity[] = {0,0x80000000,0x3f850104,0xbefafafa,1,0x7f800000,0x7fc12345,0xff812345};
    a.record[0x8c/4] = velocity[n % 8]; a.record[0x90/4] = 0x3d778899;
    a.record[0x94/4] = velocity[(n / 8) % 8]; a.record[0x98/4] = 0xadc0013u + n;
    if (!nested) {
        switch (n % 13) {
        case 0: a.record[0x1b8/4] = 0x18; break;
        case 1: a.record[0x1e4/4] = Bits(1.75f); break;
        case 2: a.y[3] = 1; break;
        case 3: a.record[0x1e4/4] = 0xff812345; break;
        case 4: a.record[0x1e4/4] = 0x80000000; break;
        case 5: a.record[0x1e4/4] = 0x7fc54321; break;
        case 6: a.record[0x1e4/4] = 0x80000001; break;
        case 7: a.record[0x1e4/4] = Bits(0.125f); break;
        case 8: a.record[0x1e4/4] = Bits(4.5f); break;
        case 9: a.record[0x1e4/4] = Bits(1.0f); a.task[6] = 0x7fc983ab; break;
        }
        if (n % 5 == 0) {
            a.record[0x628/4] = Ptr(a.attached); a.attached[0] = Ptr(&a.attachedTable);
            a.attachedTable = At(0x4470b0); a.attached[0x64/4] = Ptr(a.catalog);
            a.attached[0x9c/4] = 1; a.catalog[0xd4/4] = 1; a.catalog[0xd8/4] = Ptr(a.entry);
            a.attached[0x68/4] = Bits(3.5f); a.attached[0x6c/4] = Bits(-1.5f); a.attached[0x70/4] = Bits(4.25f);
            a.attached[0xac/4] = 0x7fcfab94; a.attached[0xb0/4] = 0x80000000; a.attached[0xb4/4] = 0xbf849ab2;
            a.entry[0x38/4] = 0x83fa0000; a.entry[0x3c/4] = Bits(1.125f); a.entry[0x40/4] = Bits(-7.25f);
        }
    }
}
void Solve(Rope& r, U n) {
    r.manager[0x24/4] = 2; r.manager[0x28/4] = Ptr(r.rows);
    for (U i = 0; i < 4; ++i) {
        r.wrapper[i][0] = Ptr(r.point[i]); r.wrapper[i][1] = Bits(1.25f + i);
        r.point[i][3] = Bits(-4.375f + 8.125f*i); r.point[i][4] = Bits(0.215f + 0.356f*i);
        r.point[i][5] = Bits(12.25f - i*i*2.6875f);
    }
    for (U i = 0; i < 2; ++i) {
        r.rows[i] = Ptr(r.edge[i]); r.edge[i][0] = At(i ? 0x1340f78 : 0x1340f50);
        r.edge[i][1] = 1; r.edge[i][12] = Ptr(r.wrapper[i]); r.edge[i][13] = Ptr(r.wrapper[i+1]);
        r.edge[i][14] = Bits(2.0f); r.edge[i][15] = Bits(4.0f);
    }
    switch (n % 9) {
    case 0: r.wrapper[1][0] = Ptr(r.point[0]); break;
    case 1: r.edge[0][15] = Bits(10000.0f); break;
    case 2: r.wrapper[0][1] = r.wrapper[1][1] = 0; break;
    case 3: r.point[1][3] = 0x7f803012; break;
    case 4: r.wrapper[1][1] = 0x7fc82314; break;
    case 5: r.point[1][4] = 0x7f800000; break;
    case 6:
        r.edge[1][10] = 1; r.child = Ptr(r.wrapper[3]); r.edge[1][11] = Ptr(&r.child);
        r.wrapper[3][10] = Bits(0.25f); break;
    case 7: r.edge[0][15] = Bits(-1.0f); r.wrapper[1][0] = Ptr(r.point[0]); break;
    case 8: r.edge[0][14] = 0xffc98765; r.wrapper[0][1] = 0x7fc98777; break;
    }
    using Step = void (__thiscall*)(void*, float, U);
    reinterpret_cast<Step>(At(0x7d5110))(r.manager, 0.016f, 3);
}
void Run(U n) {
    std::memset(&actual, 0, sizeof(actual));
    Seed(actual.actors[0], n, false); Seed(actual.actors[1], n + 17, true);
    unsigned short control = static_cast<unsigned short>(0x027f | (((n / 64) & 3) << 10)), status;
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr(0x1f80u | (((n / 16) & 3) << 13) | ((n & 8) ? 0x8040u : 0u));
    SetLastError(0x1bcd);
    Actor& a = actual.actors[0];
    Publish(a);
    // Same task, instant and receiver address: replace the record's inputs
    // and callback, then append to the other parity without reinstalling.
    a.record[0x144/4] ^= 0x5ff00; a.record[0x64/4] += 0x8001;
    a.record[0x90/4] ^= 0x007777; a.record[0x1c8/4] ^= 0x000f0f;
    a.table[8] = At(0x793770); a.y[3] = 0; a.record[0x1b8/4] = 3; a.record[0x1e4/4] = 0;
    if (n & 16) a.item[2] = a.y[0] = Ptr(actual.actors[1].record); // Same slot, new SIM lifetime.
    Publish(a);
    Solve(actual.rope, n);
    actual.error = GetLastError(); actual.csr = _mm_getcsr();
    __asm fnstsw word ptr [status]
    __asm fnstcw word ptr [control]
    actual.status = status; actual.control = control;
}
void Compare(const Result& expect, U n) {
    const auto* a = reinterpret_cast<const B*>(&actual);
    const auto* b = reinterpret_cast<const B*>(&expect);
    for (U i = 0; i < sizeof(Result); ++i) if (a[i] != b[i]) {
        std::fprintf(stderr, "FAIL: case %u offset %X: native %02x, actor %02x\n", n, i, b[i], a[i]);
        std::exit(1);
    }
}
// Each batch runs the real task and/or three solver iterations on independent
// two-edge chains. Restore positions between solves so a taut benchmark does
// not quietly become an early-return benchmark. Mixed uses one native fallback
// per 16 publications and one correcting chain per 16 chains.
enum Work { Publication, PubFallback, Loose, Taut, QuarterTaut, RareTaut, RopeFallback, Mixed };
constexpr U Batch = 512;
struct BenchState {
    Actor actors[Batch];
    Rope ropes[Batch];
    U manager[0x88/4], rows[2*Batch];
    U status, control, csr, error;
};
double Measure(Work work, BenchState& s, U rounds, U count) {
    std::memset(&s, 0, sizeof(s));
    for (U i = 0; i < count; ++i) {
        Actor& a = s.actors[i];
        Seed(a, i, true);
        a.record[0x8c/4] = Bits(0.5f + i); a.record[0x94/4] = Bits(-0.25f - i);
        if (work == PubFallback || (work == Mixed && i % 16 == 0)) a.record[0x1b8/4] = 0x18;
        Rope& r = s.ropes[i];
        const bool taut = work == Taut || work == RopeFallback ||
                          (work == QuarterTaut ? i % 4 == 0 : work != Loose && i % 16 == 0);
        for (U j = 0; j < 4; ++j) {
            r.wrapper[j][0] = Ptr(r.point[j]); r.wrapper[j][1] = Bits(1.0f);
        }
        for (U j = 0; j < 2; ++j) {
            s.rows[i*2+j] = Ptr(r.edge[j]); r.edge[j][0] = At(j ? 0x1340f78 : 0x1340f50);
            r.edge[j][1] = 1; r.edge[j][12] = Ptr(r.wrapper[j]); r.edge[j][13] = Ptr(r.wrapper[j+1]);
            r.edge[j][14] = Bits(taut ? 2.0f : 32.0f); r.edge[j][15] = Bits(taut ? 4.0f : 1024.0f);
            if (work == RopeFallback) {
                r.edge[j][10] = 1; r.child = Ptr(r.wrapper[3]); r.edge[j][11] = Ptr(&r.child);
                r.wrapper[3][10] = Bits(0.25f);
            }
        }
    }
    s.manager[9] = count*2; s.manager[10] = Ptr(s.rows);
    using Task = U (__thiscall*)(void*);
    using Step = void (__thiscall*)(void*, float, U);
    const auto task = reinterpret_cast<Task>(At(0x78be50));
    const auto step = reinterpret_cast<Step>(At(0x7d5110));
    LARGE_INTEGER freq, before, after;
    QueryPerformanceFrequency(&freq);
    unsigned short status, control = 0x27f;
    __asm fninit
    __asm fldcw word ptr [control]
    _mm_setcsr(0x1f80);
    SetLastError(0x1bcd);
    QueryPerformanceCounter(&before);
    for (U n = 0; n < rounds; ++n) {
        if (work <= PubFallback || work == Mixed)
            for (U i = 0; i < count; ++i) task(s.actors[i].task);
        if (work >= Loose) {
            for (U i = 0; i < count; ++i) {
                auto& r = s.ropes[i];
                r.point[0][3] = 0; r.point[1][3] = Bits(16.0f); r.point[2][3] = Bits(32.0f);
            }
            step(s.manager, 0.016f, 3);
        }
    }
    QueryPerformanceCounter(&after);
    s.error = GetLastError(); s.csr = _mm_getcsr();
    __asm fnstsw word ptr [status]
    __asm fnstcw word ptr [control]
    s.status = status; s.control = control;
    const U ops = (work >= Loose && work != Mixed) ? 6 : 1;
    return (after.QuadPart-before.QuadPart) * 1e9 / (double(freq.QuadPart)*rounds*count*ops);
}
void Benchmark() {
    const char* names[] = {"publication", "pub-fallback", "rope-early", "rope-correct", "rope-25%", "rope-6.25%", "rope-fallback", "mixed"};
    constexpr U trials = 9;
    std::vector<BenchState> state(2);
    for (U count : {64u, Batch}) for (Work work : {Publication, PubFallback, Loose, Taut, QuarterTaut, RareTaut, RopeFallback, Mixed}) {
        const U rounds = (work == Loose ? 4096 : work == RopeFallback ? 512 : 1536) * 64 / count;
        double times[2][trials];
        for (U trial = 0; trial < trials; ++trial) {
            for (U pass = 0; pass < 2; ++pass) {
                const U arm = pass ^ (trial & 1);
                U before[actor::Words], after[actor::Words];
                if (arm) {
                    Check(!actor::Install(base, sizeOfImage, GetCurrentThreadId()), "benchmark install");
                    actor::Snapshot(before);
                }
                times[arm][trial] = Measure(work, state[0], rounds, count);
                if (arm) {
                    actor::Snapshot(after);
                    const U items = rounds*count;
                    const U pubs = work <= PubFallback || work == Mixed ? items : 0;
                    const U fallback = work == PubFallback ? items : work == Mixed ? items/16 : 0;
                    const U corrections = work == Taut ? items : work == QuarterTaut ? items/4 :
                                          work == RareTaut || work == Mixed ? items/16 : 0;
                    Check(after[actor::PublicationUses] - before[actor::PublicationUses] == pubs - fallback &&
                          after[actor::PublicationFallbacks] - before[actor::PublicationFallbacks] == fallback &&
                          after[actor::RopeUses] - before[actor::RopeUses] == corrections*6 &&
                          after[actor::RopeFallbacks] - before[actor::RopeFallbacks] == (work == RopeFallback ? items*6 : 0),
                          "benchmark route and correction populations");
                    Check(!actor::Remove(), "benchmark detach");
                }
                if (!pass) state[1] = state[0];
                else Check(!std::memcmp(&state[0], &state[1], sizeof(BenchState)), "benchmark state and FP equivalence");
            }
        }
        for (auto& row : times) std::sort(row, row + trials);
        const double stock = times[0][trials/2], routed = times[1][trials/2];
        std::printf("%3u %-14s median ns/%s: native %.3f actor %.3f (%+.1f%%)\n", count, names[work],
                    work == Mixed ? "publication+6 edges" : work < Loose ? "publication" : "edge",
                    stock, routed, 100.0*(routed/stock-1));
    }
}
} // namespace

int main(int argc, char** argv) {
    Check(argc == 2 || (argc == 3 && !std::strcmp(argv[2], "--bench")), "expected stock Napoleon.exe path [--bench]");
    Map(argv[1]);
    Image(0x150ca7c) = Bits(1.5f);
    Image(0x176cff8) = Bits(0.375f); Image(0x176cffc) = Bits(0.625f);
    if (argc == 3) { Benchmark(); return 0; }
    constexpr U cases = 256;
    std::vector<Result> expected(cases);
    for (U n = 0; n < cases; ++n) { Run(n); expected[n] = actual; }
    const U tid = GetCurrentThreadId();
    const U oldCall = Image(0x78bf71), native = At(0x74e080);
    Image(0x75e0b7) ^= 1;
    Check(actor::Install(base, sizeOfImage, tid) == 0x75e080 && Image(0x78bf71) == oldCall &&
          Image(0x1340f60) == native, "changed solver dependency refuses before any site changes");
    Image(0x75e0b7) ^= 1;
    Check(!actor::Install(base, sizeOfImage, tid), "install actor substitutions");
    Check(Image(0x78bf71) != oldCall && Image(0x1340f60) != native &&
          Image(0x1340f88) == Image(0x1340f60), "both native solver slots and stock publication edge live");
    for (U n = 0; n < cases; ++n) { Run(n); Compare(expected[n], n); }
    U words[actor::Words]{};
    actor::Snapshot(words);
    Check(words[actor::Version] == 2 && words[actor::Installed] == 3 &&
          words[actor::PublicationUses] >= cases && words[actor::PublicationFallbacks] &&
          words[actor::PublicationUses] + words[actor::PublicationFallbacks] == 2*cases + cases/4 &&
          words[actor::RopeUses] && words[actor::RopeFallbacks] == 6*(cases/9),
          "actual hot, recursive and native fallback selections");
    // One childless, initially slack edge followed by a stretch. Only the
    // second dispatch must charge a completed correction in version 2.
    Rope& r = actual.rope;
    r.edge[0][15] = Bits(1024.0f);
    r.wrapper[0][0] = Ptr(r.point[0]); r.wrapper[1][0] = Ptr(r.point[1]);
    r.wrapper[0][1] = r.wrapper[1][1] = Bits(1.0f);
    for (U j : {0u, 1u}) r.point[j][3] = r.point[j][4] = r.point[j][5] = 0;
    using Constraint = void (__thiscall*)(void*, float);
    const auto constraint = reinterpret_cast<Constraint>(Image(0x1340f60));
    const U before = words[actor::RopeUses], fallback = words[actor::RopeFallbacks];
    constraint(r.edge[0], 0.016f);
    actor::Snapshot(words);
    Check(words[actor::RopeUses] == before && words[actor::RopeFallbacks] == fallback, "slack edge is not a correction");
    r.edge[0][14] = Bits(2.0f); r.edge[0][15] = Bits(4.0f); r.point[1][3] = Bits(16.0f);
    constraint(r.edge[0], 0.016f);
    actor::Snapshot(words);
    Check(words[actor::RopeUses] == before + 1 && words[actor::RopeFallbacks] == fallback &&
          r.point[0][3] == Bits(7.0f) && r.point[1][3] == Bits(9.0f), "count only the completed correction");
    const U routed = Image(0x1340f88);
    Protect(0x1340f88, PAGE_READWRITE); Image(0x1340f88) = At(0x461180); Protect(0x1340f88, PAGE_READONLY);
    Check(actor::Remove() == 0x1340f88 && Image(0x1340f88) == At(0x461180) &&
          Image(0x1340f60) == routed && Image(0x78bf71) != oldCall, "foreign slot preserved, no partial detachment");
    Protect(0x1340f88, PAGE_READWRITE); Image(0x1340f88) = routed; Protect(0x1340f88, PAGE_READONLY);
    Check(!actor::Remove() && Image(0x78bf71) == oldCall && Image(0x1340f60) == native &&
          Image(0x1340f88) == native, "restore all three native sites");
    actor::Snapshot(words);
    Check(!words[actor::Installed] && words[actor::Failures] == 2 && words[actor::LastRefusal] == 0x1340f88,
          "teardown failure evidence");
    // A worker may have loaded the slot before detachment. Retired gates
    // must keep a valid native target without charging a new solver use.
    const U uses = words[actor::RopeUses];
    r.point[1][3] = Bits(20.0f);
    reinterpret_cast<Constraint>(routed)(actual.rope.edge[0], 0.016f);
    actor::Snapshot(words);
    Check(words[actor::RopeUses] == uses, "retired vtable dispatch remains native");
    Check(!actor::Install(base, sizeOfImage, tid), "same-image reinstall");
    Run(73); Compare(expected[73], 73);
    Check(!actor::Remove(), "detach after restart");
    std::printf("PASS: %u actor task/solver native differentials, recursive callbacks, ownership and restart\n", cases);
    return 0;
}
