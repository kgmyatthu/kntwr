// Oracle for src/ai/kntwr_ai_ctrl_geometry.{h,cpp} against the real supported image mapped privately (0x76DCD0 center distance,
// 0x53FBE0 + 0x80E9D0 pose [both branches], 0x57E910 identity getter), then the full production scorer and assignment clones.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "kntwr_runtime.h"
#include "ai/kntwr_ai_ctrl_batch.h"
#include "clones/kntwr_clones.h"
#include "ai/kntwr_ai_ctrl_geometry.h"
#include "ai/kntwr_ai_ctrl_phases.h"
#include "native_ai_ctrl_stage.h"
#pragma comment(lib,"bcrypt.lib")
#pragma fenv_access(on)
namespace G = kntwr_ai_ctrl_geometry;
using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "owned x86 oracle");
static B* image;
static U delta, checks;
static void Require(bool ok, const char* what) { ++checks; if (!ok) { std::fprintf(stderr, "FAIL %s\n", what); std::exit(1); } }
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
static void Put(void* p, U offset, U v) { std::memcpy(static_cast<B*>(p) + offset, &v, 4); }
static U Get(const void* p, U offset) { U v; std::memcpy(&v, static_cast<const B*>(p) + offset, 4); return v; }
static U Bits(float f) { U u; std::memcpy(&u, &f, 4); return u; }
static float Flt(U u) { float f; std::memcpy(&f, &u, 4); return f; }

static void Map(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open owned image");
    Require(!std::fseek(f, 0, SEEK_END), "seek image"); long n = std::ftell(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size"); std::rewind(f);
    std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0, "SHA image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, KNTWR_IMAGE_SHA256), "supported image identity");
    auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "private image mapping"); delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    auto sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
        reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta), "relocation");
    Require(FlushInstructionCache(GetCurrentProcess(), image, nt->OptionalHeader.SizeOfImage) != 0, "flush image");
}

// ---------------- fixtures ----------------
struct Unit {   // unit object: +4 identity, +0x10 sub-object (vptr), +0xADC -> formation frame F; pose Q = F+0x6DC
    alignas(16) B raw[0xC00];
    alignas(16) B frame[0x2800];
    alignas(16) B parent[0x200];
};
static U vtableStd[4], vtableAlt[4];
__declspec(naked) static void AltGetter() { __asm { mov eax, dword ptr [ecx - 0xC]
                                                    add eax, 100
                                                    ret } }
static void MakeUnit(Unit& u, U id, bool alt, bool parented, float x, float y, float z, U seed) {
    std::memset(&u, 0, sizeof u);
    Put(u.raw, 4, id); Put(u.raw, 0x10, A(alt ? vtableAlt : vtableStd)); Put(u.raw, 0xADC, A(u.frame));
    B* q = u.frame + 0x6DC;
    Put(q, 0, Bits(x)); Put(q, 4, Bits(y)); Put(q, 8, Bits(z));
    if (parented) {
        Put(q, 0x10, A(u.parent));
        for (U k = 0x80; k < 0xC0; k += 4) {
            seed = seed * 1664525u + 1013904223u;
            Put(u.parent, k, Bits(static_cast<float>(static_cast<int>(seed >> 16) % 2001 - 1000) * 0.0173f));
        }
    }
}
static void SetPose(Unit& u, float x, float z) { Put(u.frame + 0x6DC, 0, Bits(x)); Put(u.frame + 0x6DC, 8, Bits(z)); }
struct Region { alignas(16) B raw[0x100]; };
static void SetCenter(Region& r, float x, float z) { Put(r.raw, 8, Bits(x)); Put(r.raw, 0xC, Bits(z)); }

// ---------------- native references ----------------
using SlotFn = U(__thiscall*)(U);
using PoseFn = U(__thiscall*)(U, float*);
using DistFn = float(__thiscall*)(U, const float*);
static U RefId(U object) { return reinterpret_cast<SlotFn>(Get(reinterpret_cast<void*>(Get(reinterpret_cast<void*>(object), 0)), 0))(object); }
static void RefPose(U v, U& px, U& pz) {
    float out[3];
    const U q = reinterpret_cast<SlotFn>(At(0x53FBE0))(Get(reinterpret_cast<void*>(v), 0xADC) + 0x62C);
    const U p = reinterpret_cast<PoseFn>(At(0x80E9D0))(q, out);
    Require(p == A(out), "80E9D0 returns its output pointer");
    px = Get(out, 0); pz = Get(out, 8);
}
static U RefDist(U v, U r) {
    U px, pz; RefPose(v, px, pz);
    float pt[2] = {Flt(px), Flt(pz)};
    return Bits(reinterpret_cast<DistFn>(At(0x76DCD0))(r, pt));
}

// ---------------- trampoline harness (scorer contract) ----------------
static U h_stack[4096];
static U h_top, h_binding, h_eaxIn, h_edxIn, h_ebxIn, h_saved;
static U h_eax, h_esi, h_edi, h_ebx, h_ebp, h_espAfter, h_fsw0, h_fswBefore, h_fswAfter;
static float h_fp;
#pragma optimize("", off)
static void RunIdentity() {
    __asm {
        pushad
        mov dword ptr [h_saved], esp
        mov esp, dword ptr [h_top]
        mov eax, dword ptr [h_eaxIn]
        mov edx, dword ptr [h_edxIn]
        mov ecx, edx
        mov ebx, dword ptr [h_ebxIn]
        mov ebp, 0x12345678
        mov esi, 0x11111111
        mov edi, 0x22222222
        call dword ptr [h_binding]
        mov dword ptr [h_eax], eax
        mov dword ptr [h_esi], esi
        mov dword ptr [h_edi], edi
        mov dword ptr [h_ebx], ebx
        mov dword ptr [h_ebp], ebp
        mov dword ptr [h_espAfter], esp
        mov esp, dword ptr [h_saved]
        popad
    }
}
static void RunDistance() {
    __asm {
        pushad
        fnstsw word ptr [h_fsw0]
        mov dword ptr [h_saved], esp
        mov esp, dword ptr [h_top]
        mov ebx, dword ptr [h_ebxIn]
        mov ebp, 0x12345678
        mov esi, 0x11111111
        mov edi, 0x22222222
        call dword ptr [h_binding]
        mov dword ptr [h_ebx], ebx
        mov dword ptr [h_ebp], ebp
        mov dword ptr [h_esi], esi
        mov dword ptr [h_edi], edi
        mov dword ptr [h_espAfter], esp
        fnstsw word ptr [h_fswBefore]
        fstp dword ptr [h_fp]
        fnstsw word ptr [h_fswAfter]
        mov esp, dword ptr [h_saved]
        popad
    }
}
#pragma optimize("", on)
static void Frame(U v, U r) { h_top = A(&h_stack[4000]); h_stack[4006] = r; h_stack[4009] = v; }
struct IdResult { U idU, idV, edi; };
static IdResult CallIdentity(U v, U uThis, U i, U r) {
    Frame(v, r); h_binding = A(G::IdentityBindingAddress()); h_eaxIn = v; h_edxIn = uThis; h_ebxIn = i;
    RunIdentity();
    Require(h_ebx == i && h_ebp == 0x12345678 && h_espAfter == h_top, "identity trampoline preserves EBX/EBP/ESP");
    return {h_esi, h_eax, h_edi};
}
static U CallDistance(U v, U r, U i) {
    Frame(v, r); h_binding = A(G::DistanceBindingAddress()); h_ebxIn = i;
    RunDistance();
    Require(h_ebx == i && h_ebp == 0x12345678 && h_esi == 0x11111111 && h_edi == 0x22222222 && h_espAfter == h_top,
            "distance trampoline preserves EBX/EBP/ESI/EDI/ESP");
    Require(((h_fswBefore >> 11) & 7) == (((h_fsw0 >> 11) & 7) + 7 & 7), "distance leaves exactly one x87 value");
    Require(((h_fswAfter >> 11) & 7) == ((h_fsw0 >> 11) & 7), "x87 stack balanced after the consumer's fstp");
    return Bits(h_fp);
}

// ---------------- tests ----------------
static const U kEdge[] = {0x00000000, 0x80000000, 0x00000001, 0x807fffff, 0x00800000, 0x3f800000, 0x7f7fffff, 0x7f800000,
                          0xff800000, 0x7fc00000, 0x7fa00001, 0xffc00001, 0x7fffffff, 0x3f9e0652, 0x42c80000, 0xc2c80000};
static void TestKernel() {
    static Region r;
    const U modes[2] = {0x1f80u, 0x9fc0u};   // default masked; FTZ|DAZ
    const U saved = _mm_getcsr();
    for (U mode : modes) {
        _mm_setcsr(mode);
        for (U rx : kEdge) for (U rz : kEdge) for (U px : kEdge) for (U pz : kEdge) {
            Put(r.raw, 8, rx); Put(r.raw, 0xC, rz);
            const float pt[2] = {Flt(px), Flt(pz)};
            const float nat = reinterpret_cast<DistFn>(At(0x76DCD0))(A(r.raw), pt);
            if (Bits(nat) != G::PointDistanceBits(rx, rz, px, pz)) {
                _mm_setcsr(saved);
                std::fprintf(stderr, "kernel mismatch mode=%x r=%08x %08x p=%08x %08x nat=%08x mine=%08x\n", mode, rx, rz, px, pz,
                             Bits(nat), G::PointDistanceBits(rx, rz, px, pz));
                Require(false, "0x76DCD0 byte-equal");
            }
            ++checks;
        }
    }
    // pseudo-random finite + mixed
    U s = 0x9e3779b9u;
    for (U n = 0; n < 200000; ++n) {
        U v[4];
        for (U& w : v) { s = s * 1664525u + 1013904223u; w = (s >> 7) % 11 == 0 ? kEdge[(s >> 3) & 15] : (s ^ (s << 13)); }
        Put(r.raw, 8, v[0]); Put(r.raw, 0xC, v[1]);
        const float pt[2] = {Flt(v[2]), Flt(v[3])};
        const float nat = reinterpret_cast<DistFn>(At(0x76DCD0))(A(r.raw), pt);
        Require(Bits(nat) == G::PointDistanceBits(v[0], v[1], v[2], v[3]), "0x76DCD0 byte-equal (random bits)");
    }
    _mm_setcsr(saved);
}

static constexpr U kList = 48, kCand = 7;
static Unit list[kList], cand[kCand];
static Region region;
static U listPtrs[kList];
static B listObj[0x40];   // C: count at +0xC, data pointer at +0x10

static void BuildWorld() {
    for (U i = 0; i < kList; ++i) {
        MakeUnit(list[i], 1000 + i % 7, false, (i & 1) != 0, static_cast<float>(i) * 3.5f - 40.f, 2.f, 17.f - static_cast<float>(i % 9) * 5.25f, 77 + i);
        listPtrs[i] = A(list[i].raw);
    }
    // exotic poses: -0, inf, NaN (payload), denormal, huge
    Put(list[6].frame + 0x6DC, 0, 0x80000000u); Put(list[6].frame + 0x6DC, 8, 0x00000001u); Put(list[6].parent, 0, 0);
    Put(list[6].frame + 0x6DC, 0x10, 0);
    Put(list[8].frame + 0x6DC, 0, 0x7f800000u); Put(list[8].frame + 0x6DC, 0x10, 0);
    Put(list[10].frame + 0x6DC, 8, 0x7fa00001u); Put(list[10].frame + 0x6DC, 0x10, 0);
    Put(list[12].frame + 0x6DC, 0, 0x7f7fffffu); Put(list[12].frame + 0x6DC, 8, 0xff7fffffu);
    for (U c = 0; c < kCand; ++c) MakeUnit(cand[c], 1000 + c % 7, false, (c & 1) != 0, 0, 0, 0, 5 + c);
    std::memset(listObj, 0, sizeof listObj); Put(listObj, 0xC, kList); Put(listObj, 0x10, A(listPtrs));
    SetCenter(region, 12.5f, -3.25f);
}
// One scorer-shaped pass: the candidate loop of 0x7B1270.  Returns number of distance bindings executed.
static U Pass(U c, bool distanceOnDifferent = true) {
    U dists = 0;
    const U uThis = A(cand[c].raw) + 0x10;
    for (U i = 0; i < kList; ++i) {
        const U v = listPtrs[i];
        const IdResult id = CallIdentity(v, uThis, i, A(region.raw));
        Require(id.edi == v + 0x10, "identity binding EDI = V+0x10");
        Require(id.idU == RefId(uThis) && id.idV == RefId(v + 0x10), "identity values equal native virtual getter");
        if (id.idU != id.idV && distanceOnDifferent) {
            const U bits = CallDistance(v, A(region.raw), i);
            Require(bits == RefDist(v, A(region.raw)), "distance equals native 0x76DCD0(R, 80E9D0 pose)");
            ++dists;
        }
    }
    return dists;
}
static void Counters(G::Status& s) { U w[G::kStatusWords]; G::FillStatus(w); std::memcpy(&s, w, sizeof s); }

static void TestPose() {
    BuildWorld();
    G::Configure(false, true, false); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    U served = 0;
    for (U i = 0; i < kList; ++i) {
        const U v = listPtrs[i];
        (void)CallIdentity(v, A(cand[0].raw) + 0x10, i, A(region.raw));
        (void)CallDistance(v, A(region.raw), i);   // forces the pose gather
        U px, pz, rx, rz;
        Require(G::CachedPose(i, v, &px, &pz), "pose cached after first distance");
        RefPose(v, rx, rz);
        Require(px == rx && pz == rz, (i & 1) ? "pose == 80E9D0 (parent transform branch)" : "pose == 80E9D0 (no-parent branch)");
        ++served;
    }
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
    U px, pz;
    Require(!G::CachedPose(0, listPtrs[0], &px, &pz), "pose cache retired at batch end");
    Require(served == kList, "all poses compared");
}
static void TestLiveTables() {
    BuildWorld();
    G::Configure(false, true, false); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    U totalDists = 0;
    for (U c = 0; c < kCand; ++c) totalDists += Pass(c);
    G::Status s; Counters(s);
    Require(s.id_calls == kCand * kList, "id_calls");
    Require(s.dist_calls == totalDists, "dist_calls");
    Require(s.distinct_rv <= kList && s.distinct_rv > 0, "distinct (R,V) keys are per list unit");
    Require(s.dist_served == s.dist_calls - s.distinct_rv, "every repeat of an (R,V) key is served");
    Require(s.pose_served == s.dist_served, "pose served == distance hits (single R)");
    Require(s.id_served > 0 && s.id_served < s.id_calls, "identity served after first gather");
    Require(s.dist_mismatch == 0 && !G::Latched(), "no mismatch");
    // Served from the table: mutating the pose mid-batch is invisible (contract: nothing mutates inside a batch).
    U v0 = 0, vi = 0; for (U i = 0; i < kList; ++i) if (RefId(listPtrs[i] + 0x10) != RefId(A(cand[0].raw) + 0x10)) { vi = i; v0 = listPtrs[i]; break; }
    const U before = CallDistance(v0, A(region.raw), vi);
    Unit& mutated = *reinterpret_cast<Unit*>(v0);
    const U sx = Get(mutated.frame + 0x6DC, 0), sz = Get(mutated.frame + 0x6DC, 8);
    SetPose(mutated, 999.f, -999.f);
    Require(CallDistance(v0, A(region.raw), vi) == before, "served from table, not recomputed");
    Put(mutated.frame + 0x6DC, 0, sx); Put(mutated.frame + 0x6DC, 8, sz);   // restore: the pose table must match native again
    // R change inside the batch invalidates the distance table
    SetCenter(region, -100.f, 55.f);
    Require(CallDistance(v0, A(region.raw), vi) == RefDist(v0, A(region.raw)) && RefDist(v0, A(region.raw)) != before, "R change recomputes");
    // Slot reuse by a different V recomputes
    Require(CallDistance(listPtrs[(vi + 1) % kList], A(region.raw), vi) == RefDist(listPtrs[(vi + 1) % kList], A(region.raw)), "slot holding another V recomputes");
    ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
    // Outside a batch every call is native
    Require(CallDistance(v0, A(region.raw), vi) == RefDist(v0, A(region.raw)), "closed batch: native");
    const IdResult id = CallIdentity(v0, A(cand[0].raw) + 0x10, vi, A(region.raw));
    Require(id.idV == RefId(v0 + 0x10), "closed batch: native identity");
    // New batch sees the new pose
    SetCenter(region, 12.5f, -3.25f);
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    Require(CallDistance(v0, A(region.raw), vi) == RefDist(v0, A(region.raw)), "new batch recomputes");
    // unsupported identity getter class (slot != 0x57E910) takes the native virtual call
    for (U i = 4; i < kList; i += 11) Put(list[i].raw, 0x10, A(vtableAlt));
    Put(cand[5].raw, 0x10, A(vtableAlt));
    for (U i = 0; i < kList; ++i) if (RefId(listPtrs[i] + 0x10) != Get(reinterpret_cast<void*>(listPtrs[i]), 4)) {
        const IdResult r = CallIdentity(listPtrs[i], A(cand[0].raw) + 0x10, i, A(region.raw));
        Require(r.idV == Get(reinterpret_cast<void*>(listPtrs[i]), 4) + 100, "alt-class V uses its own getter");
    }
    const IdResult ra = CallIdentity(listPtrs[0], A(cand[5].raw) + 0x10, 0, A(region.raw));
    Require(ra.idU == Get(cand[5].raw, 4) + 100, "alt-class candidate uses its own getter");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
    // index beyond capacity falls to native
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    Require(CallDistance(listPtrs[3], A(region.raw), G::kCapacity + 5) == RefDist(listPtrs[3], A(region.raw)), "index >= capacity: native");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
}
static void TestVerify() {
    BuildWorld();
    G::Configure(false, true, true); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    for (U c = 0; c < kCand; ++c) Pass(c);
    G::Status s; Counters(s);
    Require(s.dist_mismatch == 0 && !G::Latched() && s.dist_served > 0, "verify: clean run serves and matches");
    U vi = 0; for (U i = 0; i < kList; ++i) if (RefId(listPtrs[i] + 0x10) != RefId(A(cand[0].raw) + 0x10)) { vi = i; break; }
    SetPose(list[vi], 1234.f, 4321.f);   // forbidden mutation inside a batch: verify must catch it
    const U got = CallDistance(listPtrs[vi], A(region.raw), vi);
    Require(got == RefDist(listPtrs[vi], A(region.raw)), "verify: mismatch returns the native value");
    Counters(s);
    Require(s.dist_mismatch == 1 && G::Latched(), "verify: mismatch counted and feature latched off");
    SetPose(list[vi], -5.f, 6.f);
    Require(CallDistance(listPtrs[vi], A(region.raw), vi) == RefDist(listPtrs[vi], A(region.raw)), "latched: native");
    Counters(s); Require(s.dist_mismatch == 1, "latched: nothing further counted as served mismatch");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
    // identity mismatch (identity word changes inside a batch) is also caught
    BuildWorld(); G::Configure(false, true, true); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    (void)Pass(0);
    Put(list[1].raw, 4, 31337);
    const IdResult id = CallIdentity(listPtrs[1], A(cand[0].raw) + 0x10, 1, A(region.raw));
    Require(id.idV == 31337 && G::Latched(), "verify: identity mismatch returns native and latches");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
}
static void TestCensus() {
    BuildWorld();
    G::Configure(true, false, false); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    U dists = 0;
    for (U c = 0; c < 3; ++c) dists += Pass(c);
    (void)Pass(0);                                   // repeated (R, U) pair
    G::Status s; Counters(s);
    Require(s.id_calls == 4 * kList && s.id_served == 0 && s.dist_served == 0 && s.pose_served == 0, "census: nothing served");
    Require(s.dist_calls > 0 && s.distinct_rv > 0 && s.distinct_rv <= kList, "census: distinct (R,V)");
    Require(s.boundary_repeat == 1, "census: one repeated (R, U) region-boundary pair");
    // native executes: a mutated pose is visible immediately
    U vi = 0; for (U i = 0; i < kList; ++i) if (RefId(listPtrs[i] + 0x10) != RefId(A(cand[0].raw) + 0x10)) { vi = i; break; }
    SetPose(list[vi], 77.f, 78.f);
    Require(CallDistance(listPtrs[vi], A(region.raw), vi) == RefDist(listPtrs[vi], A(region.raw)), "census: native value");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
    // flags off: pure native, nothing counted
    BuildWorld(); G::Configure(false, false, false); G::Reset();
    ai_ctrl_batch_begin(nullptr, nullptr, listObj);
    (void)Pass(0);
    Counters(s);
    Require(s.id_calls == 0 && s.dist_calls == 0, "flags off: no counting");
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
}

// ---------------- production clones vs the mapped scorer ----------------
namespace AC = kntwr_ai_ctrl;
static kntwr_clone_set ranked, memo;
static U slots[G::kCapacity + 1], otherSlots[G::kCapacity + 1];
static B node[2][0x150], owner[0x240], type[0x30];
static U regionPtr, nodeVtable[13];
static Region otherRegion;
static U scoreTarget, scoreUnit, scoreContext, scoreNode, scoreOrdinal, mxIn, mxOut, cwIn, cwOut;

__declspec(naked) static void Decline() { __asm { mov eax, -1
                                                  ret } }
__declspec(naked) static void NoPost() { __asm { ret } }
static void BuildClones(U* bindings) {
    Require(AC::Bind(bindings), "controller bindings");
    for (U i = 0; i < KNTWR_BIND_COUNT; ++i)
        if (!bindings[i]) bindings[i] = A(At(0x7B1270)); // unrelated clones never entered
    U detail = 0;
    Require(!kntwr_build_clones(A(image), bindings, &ranked, &detail), "production scorer and assignment clones");
    bindings[KNTWR_BIND_AI_CTRL_RANK_PRE] = reinterpret_cast<U>(&Decline);
    bindings[KNTWR_BIND_AI_CTRL_RANK_POST] = reinterpret_cast<U>(&NoPost);
    Require(!kntwr_build_clones(A(image), bindings, &memo, &detail), "same scorer with only rank disabled");
}

static void Configure(U scorer, bool verify = false) {
    AC::Reset(KNTWR_AI_CTRL_GEOMETRY | KNTWR_AI_CTRL_HISTOGRAM | (verify ? KNTWR_AI_CTRL_VERIFY : 0), delta, scorer);
    G::Configure(false, true, verify);
    G::Reset();
}
static void World(U n, bool verify = false) {
    Configure(ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER], verify);
    region = {};
    Put(region.raw, 0x34, Bits(1.f)); Put(region.raw, 0x40, Bits(1.f)); // identity rectangle axes; zero extents
    regionPtr = A(region.raw);
    Put(owner, 0x174, 1); Put(owner, 0x178, A(&regionPtr)); // 754690 -> first region, id 0
    nodeVtable[6] = A(At(0x7B1270));
    std::memset(node, 0, sizeof node);
    for (auto& p : node) { Put(p, 0, A(nodeVtable)); Put(p, 0x30, A(owner)); }
    for (U i = 0; i < kList; ++i) {
        MakeUnit(list[i], i % 5, false, false, static_cast<float>(i), 0, 0, 0);
        Put(list[i].raw, 0x2C, A(type));
        list[i].raw[0xB41] = list[i].raw[0xB44] = 1;
        Put(list[i].raw, 0xAA0, 1); Put(list[i].raw, 0x2CC, 1);
    }
    for (U i = 0; i < kCand; ++i) MakeUnit(cand[i], i, false, false, 4.f, 0, 0, 0);
    for (U i = 0; i < n; ++i) slots[i] = A(list[i % kList].raw);
    Put(listObj, 0xC, n); Put(listObj, 0x10, A(slots));
    scoreNode = A(node[0]); scoreContext = A(listObj);
    mxIn = 0x1f80; cwIn = 0x37f;
    ai_ctrl_batch_begin(nullptr, node[0], listObj);
}

// Compare normal empty-stack calls and a fallback with a live x87 value below the scorer's temporaries.
static U occupied;
#pragma optimize("", off)
static void RunScore() {
    __asm {
        pushad
        mov h_saved, esp
        fninit
        fldcw word ptr [cwIn]
        ldmxcsr mxIn
        cmp occupied, 0
        je emptyStack
        fld1
    emptyStack:
        mov ebx, 12345678h
        mov ebp, 34567890h
        mov esi, 56789012h
        mov edi, 78901234h
        mov ecx, scoreNode
        mov edx, scoreOrdinal
        push scoreContext
        push scoreUnit
        call dword ptr [scoreTarget]
        mov h_eax, eax
        mov h_ebx, ebx
        mov h_ebp, ebp
        mov h_esi, esi
        mov h_edi, edi
        mov h_espAfter, esp
        stmxcsr mxOut
        fnstcw word ptr [cwOut]
        fnstsw word ptr [h_fswAfter]
        cmp occupied, 0
        je done
        fstp dword ptr [h_fp]
    done:
        mov esp, h_saved
        popad
    }
}
#pragma optimize("", on)
static U Score(U target) {
    alignas(16) B env[512];
    __asm {
        lea eax, env
        fxsave [eax]
    }
    scoreTarget = target;
    RunScore();
    __asm {
        lea eax, env
        fxrstor [eax]
    }
    Require(h_espAfter == h_saved && h_ebx == 0x12345678 && h_ebp == 0x34567890 &&
            h_esi == 0x56789012 && h_edi == 0x78901234, "scorer RET 8 and callee-saved registers");
    Require(cwOut == cwIn && (h_fswAfter & 0x3800) == (occupied ? 0x3800u : 0u) &&
            (!occupied || Bits(h_fp) == Bits(1.f)), "x87 control, depth and sentinel");
    return h_eax;
}
enum Path { Scan, Hit, Either };
static U Compare(U c, Path path) {
    scoreUnit = A(cand[c].raw);
    G::Status before, after; Counters(before);
    const U expected = Score(A(At(0x7B1270))), sw = h_fswAfter, mx = mxOut;
    const U actual = Score(ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER]);
    Counters(after);
    if (actual != expected || sw != h_fswAfter || mx != mxOut)
        std::fprintf(stderr, "candidate=%u native=%x/%x/%x clone=%x/%x/%x\n", c, expected, sw, mx, actual, h_fswAfter, mxOut);
    Require(expected == actual && sw == h_fswAfter && mx == mxOut, "whole score, x87 status and MXCSR");
    if (path == Scan) Require(after.id_calls - before.id_calls == Get(listObj, 0xC), "original scan executed");
    if (path == Hit) Require(after.id_calls == before.id_calls && after.dist_calls == before.dist_calls, "rank skips both helpers");
    mxIn = mx;
    return actual;
}
static U callbackOpen, callbackCalls;
static U __fastcall Foreign(U self, U) {
    ++callbackCalls;
    callbackOpen |= ai_ctrl_batch_current()->open;
    SetPose(list[3], 100.f, 0);
    return Get(reinterpret_cast<void*>(self - 0x10), 4);
}
static void TestScorer() {
    World(0); Require(Compare(0, Scan) == 60, "empty list");
    for (U n : {1u, 2u, 8u, G::kCapacity, G::kCapacity + 1}) {
        World(n);
        Compare(0, Scan); Compare(0, Scan); // same candidate cannot fill its own slots
        U px, pz;
        Require(!G::CachedPose(0, slots[0], &px, &pz), "excluded pose not gathered");
        Compare(1, Scan); Compare(0, n <= G::kCapacity ? Hit : Scan);
    }
    World(8);
    Compare(0, Scan); Compare(1, Scan); Compare(0, Hit);
    Put(listObj, 0xC, 0); Compare(0, Scan);
    Require(ai_ctrl_batch_current()->open, "empty list keeps the batch open");
    SetPose(list[2], 100.f, 0);
    Put(listObj, 0xC, 8); Compare(0, Scan);
    World(8);
    for (U i = 0; i < 8; ++i) {
        Put(list[i].raw, 4, 0);
        Put(list[i].raw, 0xADC, 0); // no legal pose access for an excluded ID
    }
    Require(Compare(0, Scan) == 68 && Compare(0, Scan) == 68, "all same ID, incomplete evidence");

    World(8);
    slots[1] = slots[2]; slots[6] = slots[0];
    Put(list[5].raw, 4, 0); SetPose(list[5], 1.f, 0);
    SetPose(list[7], Flt(Bits(4.f) - 1), 0);
    SetPose(list[3], Flt(Bits(4.f) + 1), 0);
    Compare(0, Scan); Compare(1, Scan);
    Require(Compare(0, Hit) == 65, "duplicate pointers and IDs; strict below, equal and above");
    for (U x : {0u, 0x80000000u, Bits(100.f), Bits(100.f) + 1, Bits(200.f), Bits(200.f) + 1}) {
        Put(cand[0].frame, 0x6DC, x);
        Compare(0, Hit);
    }
    // T comes from a distinct oriented rectangle, not the point-distance center.
    Put(region.raw, 0x20, Bits(3.f)); Put(region.raw, 0x2C, Bits(4.f)); Put(region.raw, 0x30, Bits(2.f));
    SetPose(cand[0], 6.f, 0);
    Require(Compare(0, Hit) == 68, "rectangle edge at x=5 gives T=1, not 36");
    Put(node[0], 0x138, 0xfffffff0u);
    Require(Compare(0, Hit) == 52, "score addition wraps");
    Put(node[0], 0x138, 0x80000000u);
    Put(node[0], 0x12C, 1);
    cand[0].frame[0x278D] = 1;
    Require(Compare(0, Hit) == 0x08000004u, "two logical shifts of a high-bit score");
    otherRegion = region; regionPtr = A(otherRegion.raw);
    Compare(0, Scan); Compare(1, Scan); Compare(1, Hit);
    SetCenter(otherRegion, 17.f, -5.f);
    Compare(0, Scan); Compare(1, Scan); Compare(1, Hit);
    for (U i = 0; i < 8; ++i) otherSlots[i] = A(list[i + 10].raw);
    Put(listObj, 0x10, A(otherSlots)); Compare(0, Scan);
    Put(listObj, 0xC, 7); Compare(0, Scan);
    ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
    SetPose(list[11], 300.f, -50.f);
    ai_ctrl_batch_begin(nullptr, node[0], listObj); Compare(0, Scan);
    ai_ctrl_batch_begin(nullptr, node[0], listObj); Compare(0, Scan);

    for (U x : {0x7fc00001u, 0x7f800000u, 0x1c800000u}) { // NaN, infinity, (2^-70)^2 subnormal
        World(8); Put(list[2].frame, 0x6DC, x);
        Compare(0, Scan); Compare(1, Scan); Compare(0, Scan);
        World(8); Compare(0, Scan); Compare(1, Scan);
        Put(cand[0].frame, 0x6DC, x); Compare(0, Scan);
    }
    World(8); SetPose(list[2], 1.1f, 0);
    Compare(0, Scan); Compare(1, Scan); Compare(0, Hit);
    Require(mxIn & 0x20, "inexact gather sets MXCSR precision");
    mxIn &= ~0x20u; Compare(0, Scan);
    mxIn |= 0x2000; Compare(0, Scan); Compare(1, Scan); Compare(0, Hit);
    cwIn |= 0x400; Compare(0, Scan);
    World(8); Compare(0, Scan); Compare(1, Scan); Compare(0, Hit);
    occupied = 1; Compare(0, Scan); occupied = 0;

    World(8); Compare(0, Scan); Compare(1, Scan); Compare(0, Hit);
    ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
    ai_ctrl_batch_begin(nullptr, node[0], listObj);
    Compare(0, Hit); Compare(1, Hit);
    ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
    SetPose(list[0], 100.f, 0); // still excluded by candidate 0; must invalidate for candidate 1
    ai_ctrl_batch_begin(nullptr, node[0], listObj);
    Compare(0, Hit); Compare(1, Scan); Compare(0, Scan); Compare(1, Hit);
    ai_ctrl_batch_begin(nullptr, node[0], listObj);
    SetPose(list[3], 100.f, 0); Compare(0, Scan);
    G::Status rounds; Counters(rounds);
    Require(rounds.round_hits == 3 && rounds.round_misses >= 3, "cross-round rank reuse and changed poses");

    for (bool candidate : {false, true}) {
        World(8);
        U foreign[] = {reinterpret_cast<U>(&Foreign)};
        if (candidate) { Compare(0, Scan); Compare(1, Scan); Compare(0, Hit); }
        Put(candidate ? cand[2].raw : list[2].raw, 0x10, A(foreign));
        callbackOpen = callbackCalls = 0;
        scoreUnit = A(cand[2].raw);
        const U actual = Score(ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER]);
        Require(callbackCalls == (candidate ? 8u : 1u) && !callbackOpen && !ai_ctrl_batch_current()->open,
                "foreign getter observes closed batch on every invocation");
        SetPose(list[3], 3.f, 0);
        Require(Score(A(At(0x7B1270))) == actual, "getter mutation visible to following pose");
    }
    World(8, true); Compare(0, Scan); Compare(1, Scan); Compare(0, Scan);
    Require(!G::Latched(), "verify agrees with native rank");
    slots[2] = A(list[12].raw); // same ID, new pointer: leaf is a miss; only the predicted rank is wrong
    Compare(0, Either);
    Require(G::Latched(), "verify rejects stale rank and retains native result");
    Compare(1, Either);
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
}

static void TestScoreMemo() {
    World(12);
    const U entry = G::Scorer(ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER], true);
    U members[] = {slots[6],slots[6],slots[3],slots[4],slots[7],slots[7],slots[1],slots[6],slots[5]};
    Put(node[0], 0x2C, A(members));
    Put(node[0], 0x144, 1);
    Put(node[0], 0x140, 3);
    Put(list[9].frame, 0x6EC, A(list[9].parent));
    Put(list[9].parent, 0x9C, Bits(1.f));
    for (U round = 0; round < 7; ++round) {
        ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
        Put(node[0], 0x28, round & 1 ? 9 : 0);
        Put(node[0], 0x138, round & 1 ? 0xfffffff0u : 0x80000000u);
        Put(node[0], 0x12C, round & 1 ? 10 : 0);
        Put(type, 0x20, round & 1 ? 8 : 0);
        list[6].frame[0x278D] = static_cast<B>(round & 1);
        if (round == 2) Put(region.raw, 0x20, Bits(209.f));
        if (round == 3) SetPose(list[0], 209.f, 3.f);
        if (round == 4) Put(list[9].parent, 0x80, Bits(202.f));
        if (round == 5) Put(list[7].raw, 4, 0);
        ai_ctrl_batch_begin(nullptr, node[0], listObj);
        U counts[3];
        G::ScoreCounts(counts);
        const U before = counts[1];
        for (scoreOrdinal = 0; scoreOrdinal < 12; ++scoreOrdinal) {
            scoreUnit = slots[scoreOrdinal];
            const U expected = Score(A(At(0x7B1270))), sw = h_fswAfter, mx = mxOut;
            const U actual = Score(entry);
            Require(actual == expected && sw == h_fswAfter && mx == mxOut, "memo matches each native score, x87 and MXCSR across mutable inputs");
            mxIn = mx;
        }
        G::ScoreCounts(counts);
        if (round == 1 || round == 6) Require(counts[1] > before, "stable geometry serves scores with changed demand and duplicate members");
    }
    Put(type, 0x20, 0);
    ai_ctrl_batch_end(AI_CTRL_END_EXIT);
}

// The mapped 749090 and its clone both execute the real candidate filters, 7CDFC0 top two,
// 7C7580 runner fallback and 749210 winner loop. Substitute only scratch ownership and the
// external assignment side effect in the private mapping, after both clones are built.
struct Top { U first, score, second, runner; };
struct Choice { U winner, unit; Top rows[2]; };
static Top scratch[8];
static Choice choices[kList];
static U assignments, refreshes;
static bool allocated;
static U __fastcall AllocateRows(U, U, U count) {
    Require(!allocated && count == 8, "caller scratch lifetime");
    allocated = true;
    return A(scratch);
}
static void __fastcall ReleaseRows(U, U, U p) {
    Require(allocated && p == A(scratch), "caller releases own rows");
    allocated = false;
}
static void __fastcall Refresh(U, U) {
    Require(!ai_ctrl_batch_current()->open, "node callback outside batch");
    ++refreshes;
}
static void __fastcall Assign(U winner, U, U unit) {
    Require(!ai_ctrl_batch_current()->open && assignments < kList, "assignment outside batch");
    choices[assignments++] = {winner, unit, {scratch[0], scratch[1]}};
    reinterpret_cast<B*>(unit)[0xB44] = 0;
}
template<class Fn> static void Redirect(U va, Fn fn) {
    B* p = At(va);
    p[0] = 0xe9;
    Put(p, 1, reinterpret_cast<U>(fn) - A(p + 5));
    Require(FlushInstructionCache(GetCurrentProcess(), p, 5) != 0, "private fixture redirect");
}
static U __cdecl Backup(U n, U) { return A(HeapAlloc(GetProcessHeap(), 0, n * sizeof(U))); }
static void __cdecl ReleaseBackup(void* p) { Require(HeapFree(GetProcessHeap(), 0, p) != 0, "release planner backup"); }
static void TestRebuild(bool bench) {
    namespace P = kntwr_ai_ctrl_phases;
    Redirect(0x453680, &ctrl_stage::Allocate);
    Redirect(0x453A60, &ctrl_stage::Release);
    Redirect(0x444B40, &Backup);
    Redirect(0xFF7EF0, &ReleaseBackup);
    const U n = bench ? ctrl_stage::kUnits : 24, passes = bench ? 12 : 4;
    U status[KNTWR_AI_CTRL_SCORE_WORDS] = {};
    const U clone = ranked.entries[KNTWR_CLONE_AI_CTRL_REBUILD];
    P::Reset();
    auto bad = ranked;
    bad.entries[KNTWR_CLONE_AI_CTRL_ASSIGN] += 1;
    P::Build(bad, delta);
    P::Snapshot(status);
    Require(!status[3] && status[4] == 1 && P::Rebuild(clone) == clone, "unmatched greedy target installs nothing");
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    for (bool clocks : {true, false}) for (U route : {0u, 1u, 2u, 3u, 4u, 5u, 6u}) {
        const bool nativeRefresh=route>=5;
        const bool reuse = route != 0, run = route >= 2;
        if (run && clocks) continue;
        P::Reset();
        if (clocks) P::Build(ranked, delta);
        G::Reset();
        G::ScoreTerms(route>=3);
        G::ScoreRange(route>=4);
        const U scorer = G::Scorer(ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER], reuse,
                                   run ? ranked.entries[KNTWR_CLONE_AI_CTRL_ASSIGN] : 0);
        AC::Reset(KNTWR_AI_CTRL_GEOMETRY | KNTWR_AI_CTRL_HISTOGRAM, delta, P::Scorer(scorer));
        AC::ShareRoster(route==6);
        G::Configure(false, true, false);
        const U target = P::Rebuild(clone);
        uint64_t elapsed = 0;
        for (U t = 0; t < passes; ++t) {
            ctrl_stage::Result expected, actual;
            Require(ctrl_stage::Run(delta, A(At(0x7492F0)), t, n, expected,nativeRefresh), "native moving planner rebuild");
            P::Tick();
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            const bool ok = ctrl_stage::Run(delta, target, t, n, actual,nativeRefresh);
            QueryPerformanceCounter(&end);
            elapsed += end.QuadPart - begin.QuadPart;
            Require(ok && ctrl_stage::Equal(expected, actual), "moving planner matches every winner, assignment and top-two score");
        }
        G::ScoreCounts(status); P::Snapshot(status);
        Require(status[0] == U(reuse) && (reuse ? status[1] && status[2] : !status[1] && !status[2]), "memo uses and cold fallbacks");
        const U pairs = ctrl_stage::kNodes * n, scores = pairs * (n + 1) / 2;
        if (clocks) {
            Require(status[3] && !status[4] && status[5] == passes && status[6] == pairs * passes &&
                    status[7] == pairs * (passes - 1) && status[8] && status[9] && !status[10] && !status[11], "first score and movement per pair per tick");
            Require(status[12] == passes && status[16] == passes && status[20] == scores * passes &&
                    status[24] == scores * passes && status[28] == n * passes, "all five native phase counts");
        } else Require(!status[3] && !status[12] && target == clone, "diagnostic-free clone restored");
        U runs[2];
        G::ScoreRunCounts(runs);
        U terms[2]; G::ScoreTermCounts(terms);
        U range[2]; G::ScoreRangeCounts(range);
        U roster[2]; AC::RosterCounts(roster);
        Require((roster[0]!=0)==(route==6) && roster[1],"known native refresh shares only within each assignment round");
        Require((range[0]!=0)==(route>=4) && range[0]+range[1]==status[1]+status[2],
                "only the range route scores through the final eligible candidate");
        Require(terms[0]==(route>=3 ? runs[0] : 0) && terms[0]+terms[1]==status[1]+status[2],
                "only uninterrupted assignment hits can reuse node terms");
        Require((runs[0] != 0) == run && runs[0] + runs[1] == status[1] + status[2],
                "only an uninterrupted assignment hit run reuses the floating-point proof");
        if (bench) {
            std::printf("stage n=%u ticks=%u clocks=%u reuse=%u run=%u ms/tick=%.4f hits=%u misses=%u pairs=%u retained=%u changed=%u moved=%u\n",
                        n, passes, clocks, reuse, runs[0], 1000. * elapsed / freq.QuadPart / passes, status[1], status[2], status[6], status[7], status[8], status[9]);
            if (clocks) for (U i = 12; i < 32; i += 4) {
                const double ns = 1.e9 * (status[i+2] + 4294967296. * status[i+3]) / freq.QuadPart / status[i+1];
                std::printf("  phase=%u calls=%u samples=%u ns/call=%.2f ms/tick=%.4f\n", (i - 12) / 4, status[i], status[i+1], ns, ns * status[i] / passes / 1.e6);
            }
        }
    }
}
static void TestAssignments() {
    Redirect(0x453680, &AllocateRows);
    Redirect(0x453A60, &ReleaseRows);
    Redirect(0x7CF3F0, &Assign);
    constexpr U n = 9;
    Choice expected[n];
    for (bool clone : {false, true}) {
        World(n);
        ai_ctrl_batch_end(AI_CTRL_END_EXIT);
        assignments = refreshes = 0;
        nodeVtable[11] = nodeVtable[12] = reinterpret_cast<U>(&Refresh);
        U nodes[] = {A(node[0]), A(node[1])};
        B planner[0xC0] = {};
        Put(planner, 0x74, n); Put(planner, 0x78, A(slots));
        Put(planner, 0x9C, 2); Put(planner, 0xA0, A(nodes));
        for (U i = 0; i < n; ++i) SetPose(list[i], 0, 0);
        // Both nodes tie for the global best. Only node 1 gives that unit a lead over the runner.
        Put(node[0], 0x138, 100); Put(node[1], 0x138, 40);
        Put(node[1], 0x28, 1); Put(node[1], 0x2C, A(slots));
        const U target = clone ? ranked.entries[KNTWR_CLONE_AI_CTRL_ASSIGN] : A(At(0x749090));
        reinterpret_cast<void(__thiscall*)(void*)>(target)(planner);
        Require(assignments == n && refreshes == 2 + 3 * n && !allocated && !ai_ctrl_batch_current()->open,
                "all assignments, refreshes and exit");
        Require(choices[0].winner == nodes[1] && choices[0].unit == slots[0] &&
                choices[0].rows[0].second == slots[1] && choices[0].rows[0].score == choices[0].rows[0].runner,
                "first tied unit retained, runner decides winning node");
        Require(choices[n - 1].rows[0].second == slots[n - 1] &&
                choices[n - 1].rows[0].score == choices[n - 1].rows[0].runner, "single survivor is own runner");
        if (!clone) std::memcpy(expected, choices, sizeof expected);
        else {
            Require(!std::memcmp(expected, choices, sizeof expected), "native top-two records, winners and assignment order");
            G::Status s; Counters(s);
            Require(s.id_calls && s.id_calls < n * n * (n + 1), "real assignment loop skipped scans");
        }
    }
}

static void Benchmark() {
    // One batch per node; include gather, sort, native threshold, histogram and score reduction.
    constexpr U n = 256, batches = 4, rounds = 5;
    World(n); ai_ctrl_batch_end(AI_CTRL_END_EXIT);
    std::vector<Unit> units(n);
    for (U i = 0; i < n; ++i) {
        MakeUnit(units[i], i, false, false, static_cast<float>((i * 47) % n), 0, static_cast<float>(i % 17), 0);
        Put(units[i].raw, 0x2C, A(type));
        units[i].raw[0xB41] = units[i].raw[0xB44] = 1;
        slots[i] = A(units[i].raw);
    }
    LARGE_INTEGER freq, start, stop;
    QueryPerformanceFrequency(&freq);
    using Scorer = U(__thiscall*)(void*, U, U);
    const U targets[] = {A(At(0x7B1270)), memo.entries[KNTWR_CLONE_AI_CTRL_SCORER], ranked.entries[KNTWR_CLONE_AI_CTRL_SCORER]};
    double times[3][rounds];
    U expected = 0, scans[3] = {};
    for (U r = 0; r < rounds; ++r) for (U j = 0; j < 3; ++j) {
        const U mode = (r + j) % 3;
        Configure(targets[mode]);
        const auto score = reinterpret_cast<Scorer>(targets[mode]);
        U checksum = 0;
        QueryPerformanceCounter(&start);
        for (U b = 0; b < batches; ++b) {
            if (mode) ai_ctrl_batch_begin(nullptr, node[0], listObj);
            for (U i = 0; i < n; ++i) checksum = checksum * 31 + score(node[0], slots[i], A(listObj));
            if (mode) ai_ctrl_batch_end(AI_CTRL_END_ASSIGN);
        }
        QueryPerformanceCounter(&stop);
        times[mode][r] = 1000. * (stop.QuadPart - start.QuadPart) / freq.QuadPart;
        if (!r && !j) expected = checksum;
        Require(checksum == expected, "whole-scoring benchmark checksum");
        G::Status s; Counters(s); scans[mode] = s.id_calls;
    }
    Require(scans[1] == batches * n * n && scans[2] < scans[1], "benchmark memo scans vs rank skips");
    for (auto& values : times) std::sort(values, values + rounds);
    std::printf("whole scorer %u x %u candidates (median of %u, ms): native=%.3f memo=%.3f rank=%.3f id_calls=%u/%u checksum=%08x\n",
                batches, n, rounds, times[0][rounds / 2], times[1][rounds / 2], times[2][rounds / 2], scans[1], scans[2], expected);
}

int main(int argc, char** argv) {
    if (argc != 2 && !(argc == 3 && !std::strcmp(argv[2], "--bench"))) {
        std::fprintf(stderr, "usage: native_ai_ctrl_geometry_oracle Napoleon.exe [--bench]\n"); return 2;
    }
    Map(argv[1]);
    U bindings[KNTWR_BIND_COUNT] = {};
    Require(G::Bind(A(image), bindings), "bind");
    Require(bindings[KNTWR_BIND_AI_CTRL_IDENTITY] == A(G::IdentityBindingAddress()) &&
            bindings[KNTWR_BIND_AI_CTRL_POINT_DISTANCE] == A(G::DistanceBindingAddress()), "binding addresses published");
    vtableStd[0] = A(At(0x57E910)); vtableAlt[0] = A(reinterpret_cast<void*>(&AltGetter));
    { const B* g = At(0x57E910); Require(g[0] == 0x8b && g[1] == 0x41 && g[2] == 0xf4 && g[3] == 0xc3, "0x57E910 is mov eax,[ecx-0xC]; ret"); }
    kntwr_ai_ctrl::Reset(KNTWR_AI_CTRL_MODE_MASK, delta, 0);
    TestKernel();
    TestPose();
    TestLiveTables();
    TestVerify();
    TestCensus();
    BuildClones(bindings);
    TestScorer();
    TestScoreMemo();
    TestRebuild(argc == 3);
    TestAssignments();
    if (argc == 3) Benchmark();
    std::printf("native_ai_ctrl_geometry_oracle: %u checks, 0 failures\n", checks);
    return 0;
}
