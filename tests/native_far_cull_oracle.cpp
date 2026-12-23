// Execute the real stock and emitted BATCH_CALLEE bodies. Visible mesh work
// reaches both native lists; hidden work reaches the real 7C4B20 release path.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include "kntwr_runtime.h"
#include "native_image_relocation.h"
#include "clones/kntwr_clones.h"
#include "core/kntwr_gameplay_patch.h"
#include "render/native_far_cull.h"

namespace kntwr_far_cull { extern void (*park)(); extern bool failSecondSwap; }
namespace fc = kntwr_far_cull;
using U = uint32_t;
using B = uint8_t;
// This EXE's collector uses the real stock append instead of the DLL's batch
// worker context. All other clone fixups come from the production builder.
U appendEntry;
extern "C" __declspec(naked) void OracleAppend() { __asm jmp dword ptr [appendEntry] }

namespace {
U base, imageSize, clone, released, impostors, overlays, categories;
constexpr U Body = 0x789bd0, Cached = 0x772600, Fresh = 0x7727d8;
static_assert(fc::Words == 4);
U At(U va) { return base + va - 0x400000; }
U Ptr(const void* p) { return reinterpret_cast<U>(p); }
U Bits(float f) { U value; std::memcpy(&value, &f, 4); return value; }
void Check(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", why); std::exit(1); }
}
void Unexpected() { Check(false, "unexpected clone binding"); }
void Map(const char* path) {
    FILE* file = std::fopen(path, "rb");
    Check(file && !std::fseek(file, 0, SEEK_END), "open stock executable");
    const long n = std::ftell(file);
    Check(n > 0 && n < 256 * 1024 * 1024, "stock extent");
    std::rewind(file);
    std::vector<B> bytes(n);
    Check(std::fread(bytes.data(), 1, n, file) == bytes.size(), "read stock executable");
    std::fclose(file);
    BCRYPT_ALG_HANDLE alg;
    B hash[32]; char text[65];
    Check(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
          !BCryptHash(alg, nullptr, 0, bytes.data(), n, hash, sizeof(hash)), "SHA-256");
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::snprintf(text + 2*i, 3, "%02x", hash[i]);
    Check(!std::strcmp(text, KNTWR_STOCK_IMAGE_SHA256), "stock identity");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    imageSize = nt->OptionalHeader.SizeOfImage;
    // The full clone set authenticates the production gameplay overlay too
    // (notably FORM_ASSIGN at 555CEB). Own its future tail until the remap.
    constexpr U patchedSize = 0x14f5000, reserved = (patchedSize + 0xffff) & ~0xffffu;
    const U tailOffset = (imageSize + 0xffff) & ~0xffffu;
    auto* range = static_cast<B*>(VirtualAlloc(nullptr, reserved, MEM_RESERVE, PAGE_NOACCESS));
    Check(range && tailOffset < reserved && VirtualFree(range, 0, MEM_RELEASE), "locate contiguous overlay extent");
    void* tail = VirtualAlloc(range + tailOffset, reserved - tailOffset, MEM_RESERVE, PAGE_NOACCESS);
    Check(tail == range + tailOffset, "own overlay tail reservation");
    auto* image = static_cast<B*>(VirtualAlloc(range, imageSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Check(image == range, "map stock PE");
    base = Ptr(image);
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    auto* section = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
        std::memcpy(image + section->VirtualAddress, bytes.data() + section->PointerToRawData,
                    std::min<DWORD>((section->Misc.VirtualSize + 0xfff) & ~0xfffu, section->SizeOfRawData));
    Check(RelocateNativeImage(image, imageSize, nt, base - 0x400000), "map HIGHLOW operands");
    U bytesInBlob = 0;
    const B* blob = kntwr_gp_napoleon_blob(&bytesInBlob);
    kntwr_gp_blob_info info{};
    Check(!kntwr_gp_blob_describe(blob, bytesInBlob, &info) && !std::strcmp(info.stock_sha256, text), "production overlay identity");
    kntwr_gp_pm pm;
    kntwr_gp_pm_init(&pm, GetCurrentProcess());
    pm.owned_reserve_base = Ptr(tail); pm.owned_reserve_size = reserved - tailOffset;
    kntwr_gp_memory memory = kntwr_gp_pm_memory(&pm);
    kntwr_gp_report report{};
    const int applied = kntwr_gp_apply(&memory, base, 0x400000, blob, bytesInBlob, &report);
    if (applied) std::fprintf(stderr, "overlay: %s (run %u va %#x)\n", report.error, report.fail_run, report.fail_va);
    Check(!applied && !pm.owned_reserve_base && !pm.owned_reserve_size, "remap private fixture with production overlay");
    imageSize = patchedSize;
    Check(FlushInstructionCache(GetCurrentProcess(), image, imageSize) != 0, "publish private image");
    appendEntry = At(0x747fb0);
    U bindings[KNTWR_BIND_COUNT];
    for (auto& binding : bindings) binding = reinterpret_cast<U>(&Unexpected);
    bindings[KNTWR_BIND_BATCH_APPEND] = reinterpret_cast<U>(&OracleAppend);
    kntwr_clone_set set{};
    U detail = 0;
    const U rc = kntwr_build_clones(base, bindings, &set, &detail);
    if (rc) std::fprintf(stderr, "clone rc=%u detail=%x\n", rc, detail);
    Check(!rc && set.entries[KNTWR_CLONE_BATCH_CALLEE], "build authentic private BATCH_CALLEE");
    clone = set.entries[KNTWR_CLONE_BATCH_CALLEE];
}
void Flip(U address) {
    auto* p = reinterpret_cast<B*>(address);
    DWORD old, ignored;
    Check(VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &old) != 0, "permit foreign-owner fixture");
    *p ^= 0x40;
    Check(VirtualProtect(p, 1, old, &ignored) && FlushInstructionCache(GetCurrentProcess(), p, 1), "seal foreign-owner fixture");
}
struct Status {
    U words[fc::Words];
    Status() { fc::Snapshot(words); }
    U operator[](fc::Word i) const { return words[i]; }
};
__declspec(naked) void NoMesh() { __asm xor eax, eax __asm ret 8 }
__declspec(naked) void Category() {
    __asm inc dword ptr [categories]
    __asm xor eax, eax
    __asm ret 4
}
__declspec(naked) void ReleaseHandle() {
    __asm mov eax, [esp+4]
    __asm mov released, eax
    __asm ret 8
}
__declspec(naked) void Impostor() {
    __asm inc dword ptr [impostors]
    __asm ret 1ch
}
__declspec(naked) void Overlay() {
    __asm inc dword ptr [overlays]
    __asm ret 20h
}
U arena[0x4c/4], meshes, attachments, pose;
__declspec(naked) void Arena() { __asm lea eax, arena __asm ret }
__declspec(naked) void InView() {
    __asm mov eax, [esp+4]
    __asm mov dword ptr [eax], 0
    __asm mov dword ptr [eax+4], 0
    __asm ret 14h
}
__declspec(naked) void One() { __asm mov eax, 1 __asm ret }
__declspec(naked) void Pose() { __asm mov eax, [esp+4] __asm mov pose, eax __asm ret 4 }
__declspec(naked) void Mesh() { __asm inc dword ptr [meshes] __asm ret 1ch }
__declspec(naked) void Attachment() { __asm inc dword ptr [attachments] __asm ret 10h }
__declspec(naked) void Self() { __asm mov eax, ecx __asm ret }
__declspec(naked) void Camera() {
    __asm {
        mov eax, [esp+4]
        xorps xmm0, xmm0
        movq qword ptr [eax], xmm0
        mov dword ptr [eax+8], 0
        ret 4
    }
}

struct X { U v[0xf0/4]; };
struct Y { U v[0xfc/4]; };
struct Actor { U v[0x1cc/4]; };
struct Fixture {
    U manager[0x298/4]{}, world[0x28238/4]{}, owner[2]{}, services[0x58/4]{}, methods[0x9c/4]{};
    U service = Ptr(methods), slots[2]{}, records[3][0x204/4]{}, options[0x90/4]{}, alternate[0x50/4]{};
    U groups[8]{}, bucket[4]{}, row, bucketTable[1]{}, groupList[2]{}, queue[2]{}, points[6]{};
    X bank[2]{};
    Y y[2]{}; Actor actor[2]{};
    float eye[3]{};
    Fixture() : row(0) {
        manager[1] = Ptr(world); manager[3] = 123; manager[0x18/4] = 2; manager[0x1c/4] = Ptr(slots);
        manager[0x16c/4] = 1; manager[0x1e8/4] = Ptr(groups); manager[0x25c/4] = Ptr(points);
        manager[0x28c/4] = Ptr(bank); manager[0x290/4] = Ptr(y);
        world[0x2804c/4] = Ptr(owner); world[0x2822c/4] = 1;
        owner[0] = Ptr(&service); owner[1] = Ptr(services);
        services[0x14/4] = services[0x1c/4] = services[0x20/4] = Ptr(&service);
        methods[0x98/4] = methods[0x1c/4] = reinterpret_cast<U>(&Self);
        methods[0x30/4] = reinterpret_cast<U>(&Camera);
        methods[0x44/4] = reinterpret_cast<U>(&Category);
        services[0x54/4] = Ptr(&service);
        methods[0x90/4] = reinterpret_cast<U>(&NoMesh);
        // Category zero has one actual resource for the native E5F760 selector.
        records[2][0x2c/4] = Ptr(records[2] + 0x40/4);
        records[2][0x3c/4] = Ptr(&row);
        records[2][0x40/4] = Ptr(alternate);
        records[2][0x54/4] = 1;
        methods[0x7c/4] = reinterpret_cast<U>(&ReleaseHandle);
        methods[0x68/4] = reinterpret_cast<U>(&Impostor);
        methods[0x60/4] = reinterpret_cast<U>(&Overlay);
        bucketTable[0] = Ptr(bucket); groups[3] = Ptr(bucketTable); groups[5] = 2; groups[7] = Ptr(groupList);
        bucket[1] = 2; bucket[3] = Ptr(queue);
        for (U i = 0; i < 2; ++i) {
            U* a = actor[i].v;
            a[1] = Ptr(world); a[2] = Ptr(records[i]); a[0xc0/4] = UINT32_MAX; a[0xa8/4] = Ptr(options);
            U* x = bank[i].v;
            x[0] = manager[3]; x[1] = 0x100; x[2] = 1; x[0x1c/4] = Ptr(&row);
            x[0xbc/4] = Ptr(manager); x[0xc0/4] = UINT32_MAX;
            slots[i] = Ptr(a); a[5] = Ptr(x); a[6] = Ptr(y[i].v); y[i].v[0] = a[2];
            a[0] = Ptr(methods);
            x[0xc4/4] = Bits(1.f); x[0xe4/4] = Ptr(records[2]);
        }
    }
    void Force() {
        using F = void (__thiscall*)(U*, U*);
        reinterpret_cast<F>(At(0x7911e0))(manager, actor[0].v);
    }
    bool Linked() {
        using F = B (__thiscall*)(U*, U*, U*);
        return reinterpret_cast<F>(At(0x76dbc0))(actor[0].v, bank[0].v, bank[0].v + 0xa8/4) == 1;
    }
    void Draw(U body, bool visible, float px, float py = 0, float pz = 0, U slot = 0) {
        U* x = bank[slot].v;
        const bool cached = x[0] == manager[3];
        const U xyz[] = {Bits(px), Bits(py), Bits(pz)};
        if (cached) std::memcpy(x + 0xa8/4, xyz, sizeof xyz);
        else {
            std::memcpy(x + 0x60/4, xyz, sizeof xyz);
            std::memcpy(x + 0x84/4, xyz, sizeof xyz);
        }
        const U priorFlags = x[1], priorPose = x[6], priorMesh = x[2];
        manager[0x260/4] = bucket[2] = groups[6] = 0;
        const U csr = _mm_getcsr();
        unsigned short sw, cw, afterSw, afterCw;
        __asm fnstsw word ptr [sw]
        __asm fnstcw word ptr [cw]
        SetLastError(0x13579);
        using Original = void (__thiscall*)(U*, U, U*, U, float*, float, U);
        using Batched = void (__thiscall*)(U*, U, U*, U, float*, float, U, U);
        if (body == clone) reinterpret_cast<Batched>(body)(manager, slots[slot], x, 0, eye, 0.0f, 0, 0);
        else reinterpret_cast<Original>(body)(manager, slots[slot], x, 0, eye, 0.0f, 0);
        const DWORD last = GetLastError();
        __asm fnstsw word ptr [afterSw]
        __asm fnstcw word ptr [afterCw]
        Check(last == 0x13579 && cw == afterCw, "TEB and x87 control preserved");
        if (cached) {
            Check(csr == _mm_getcsr() && sw == afterSw, "cached FP state preserved");
            Check(x[1] == priorFlags && x[6] == priorPose && x[2] == priorMesh, "cached dependency pose not modified");
        } else {
            Check(x[0] == manager[3] && !std::memcmp(x + 0xa8/4, xyz, sizeof xyz), "fresh native interpolation and stamp");
            Check((csr & ~0x3fu) == (_mm_getcsr() & ~0x3fu), "native FP control unchanged");
        }
        const U mesh = visible && !x[3] && x[2];
        const U appended = mesh || (visible && x[3]);
        Check(manager[0x260/4] == appended && bucket[2] == mesh && groups[6] == mesh,
              "actual position, mesh and deferred submission counts");
        if (mesh) Check(queue[0] == slots[slot] && groupList[0] == Ptr(bucket), "submitted exact registered actor");
        if (appended) Check(!std::memcmp(points, x + 0xa8/4, 12), "mapped position append");
    }
};

void Boundaries(U body) {
    Fixture f;
    const float inf = std::numeric_limits<float>::infinity();
    const float nan = std::numeric_limits<float>::quiet_NaN();
    for (U i = 0; i < 3; ++i) {
        f.Draw(body, true, 840, 1120, 0);
        f.Draw(body, true, std::nextafter(1400.f, 0.f));
        f.Draw(body, false, std::nextafter(1400.f, inf));
        f.Draw(body, true, 1400);
        f.Draw(body, false, 0, -1401);
        f.Draw(body, true, 1365.f);
    }
    f.eye[0] = 630; f.eye[1] = -350; f.eye[2] = 245;
    f.Draw(body, true, 1470, 770, 245);
    f.Draw(body, false, 1470, 770, 245.75f);
    f.Draw(body, true, 630, -350, 245);
    f.Draw(body, false, 630, -350, -1155.75f);
    f.eye[0] = f.eye[1] = f.eye[2] = 0;
    f.Draw(body, true, nan);
    f.Draw(body, true, 1365.f);
    f.Draw(body, false, 1540);
    f.eye[2] = inf; f.Draw(body, true, 1365.f); f.eye[2] = 0;
    f.Draw(body, true, 1365.f);
    f.Draw(body, true, -inf);
    f.Draw(body, true, (std::numeric_limits<float>::max)());
    U* x = f.bank[0].v;
    x[1] = 0; f.Draw(body, false, 1610);
    f.Draw(body, false, 1316);
    f.Draw(body, false, nan);
    x[1] = 0x100; f.Draw(body, true, 1365.f);
    released = impostors = overlays = 0;
    x[3] = Ptr(f.alternate); x[0xc0/4] = 0x5abc;
    x[0xb8/4] = 0x10000; f.manager[0x248/4] = 0x01000000; f.options[0x88/4] = 1;
    f.records[0][0x1f0/4] = Ptr(f.world); // native overlay eligibility: owner + D94 != 2
    f.Draw(body, false, 1470);
    Check(!impostors && released == 0x5abc && x[0xc0/4] == UINT32_MAX && overlays == 1,
          "hidden impostor released exactly through native cleanup; overlay tail still ran");
    f.Draw(body, true, 1190);
    Check(impostors == 1 && overlays == 2, "restored native impostor and overlay");
}

void ImmediateMesh(U body) {
    Fixture f;
    std::vector<U> block(0xf4248/4);
    arena[0] = arena[1] = Ptr(block.data());
    f.services[0x50/4] = f.services[0x54/4] = Ptr(&f.service);
    f.world[0x281b8/4] = Ptr(f.world);
    f.methods[1] = reinterpret_cast<U>(&Arena);
    f.methods[0x6c/4] = reinterpret_cast<U>(&InView);
    f.methods[0x88/4] = f.methods[0x94/4] = reinterpret_cast<U>(&One);
    f.methods[3] = reinterpret_cast<U>(&Pose);
    f.methods[4] = reinterpret_cast<U>(&Attachment);
    f.methods[0x70/4] = reinterpret_cast<U>(&Mesh);
    f.actor[0].v[0] = f.records[0][0] = Ptr(f.methods);
    f.actor[0].v[0xc0/4] = 23;
    f.bank[0].v[2] = 0; f.bank[0].v[6] = Ptr(f.records[2]);
    meshes = attachments = pose = 0;
    f.Draw(body, false, 1470);
    Check(!meshes && !attachments && !pose && !block[0xf4244/4], "no immediate mesh, attachment or palette allocation");
    f.Draw(body, true, 1260);
    Check(meshes == 1 && attachments == 1 && pose && block[0xf4244/4], "native palette, immediate mesh and attachment restored");
}

void FreshDraw(U body) {
    Fixture f;
    U* x = f.bank[0].v;
    x[0x7c/4] = 1; // active interpolation sample
    categories = impostors = 0;
    for (float dx : {1401.f, 1400.f, std::nextafter(1400.f, 1500.f), 1399.f}) {
        ++f.manager[3];
        f.Draw(body, dx <= 1400.f, dx);
        Check(x[1] == 0x100 && x[3] == Ptr(f.alternate), "native fresh LOD and visibility retained");
    }
    Check(categories == 4 && impostors == 2, "fresh native selection with strict draw cutoff");
    ++f.manager[3];
    f.eye[0] = 50;
    f.Draw(body, false, 1451);
    f.eye[0] = 51;
    f.Draw(body, true, 1451);
    f.eye[0] = 0;
    f.Draw(body, false, 1451);
    Check(categories == 5 && impostors == 3, "new camera rechecks cached draw without selecting a second pose");
    ++f.manager[3];
    f.Draw(body, true, (std::numeric_limits<float>::max)());
    Check(impostors == 4, "native infinite square falls through");
    // Native cone excludes this near actor, even though the radial limit passes.
    f.manager[0x204/4] = 1;
    f.manager[0x218/4] = Bits(-1.f);
    ++f.manager[3];
    f.Draw(body, false, 100);
    Check(x[1] == 0 && categories == 6 && impostors == 4, "real native cone exclusion survives");
}

void ForcedPoses(U body) {
    Fixture f;
    U* child = f.bank[0].v;
    U* parent = f.bank[1].v;
    child[0xcc/4] = Ptr(f.actor[1].v);
    for (auto& row : f.bank) {
        row.v[0] = f.manager[3] - 1;
        row.v[0x60/4] = row.v[0x84/4] = Bits(1575.f);
        row.v[0x18/4] = 0xbeef;
    }
    parent[0x7c/4] = 1;
    f.Force();
    for (auto& row : f.bank)
        Check(row.v[0] == f.manager[3] && row.v[0xa8/4] == Bits(1575.f) && !row.v[0x18/4] && row.v[0xd8/4],
              "both native forced evaluations and 78C020 ran");
    Check(parent[1] == 0x101 && child[1] == 1, "forced parent passed native visibility, inactive child did not");
    parent[0xc0/4] = 0x5abc; released = 0;
    f.Draw(body, false, 1575.f, 0, 0, 1);
    Check(released == 0x5abc, "forced-first cached draw took native hidden cleanup");
    // A completed forced mesh is shared with subsequent draws and linked calls.
    child[1] = 0x101;
    parent[2] = 1; parent[6] = 0xbeef; parent[7] = Ptr(&f.row);
    f.Draw(body, false, 1575.f, 0, 0, 1);
    Check(f.Linked(), "culled parent still supplies a linked pose");
    f.Force();
    Check(parent[6] == 0xbeef && parent[1] == 0x101 && f.Linked(), "force after draw reuses valid native dependency");
    f.eye[0] = 175;
    f.Draw(body, true, 1575.f, 0, 0, 1);
    parent[6] = 0;
    Check(f.Linked(), "mesh alone also satisfies native dependency");
    parent[2] = 0;
    Check(!f.Linked(), "missing linked pose is never promoted");

    // A normal fresh evaluation does not preempt the subsequent forced pass.
    child[0xcc/4] = 0;
    child[0x7c/4] = 1;
    ++f.manager[3];
    f.eye[0] = 0;
    f.Draw(body, false, 1575.f);
    Check(child[1] == 0x100 && child[3] == Ptr(f.alternate), "draw-first produced native impostor");
    child[0x60/4] = child[0x84/4] = Bits(1590.f);
    f.Force();
    Check(child[1] == 0x101 && !child[3] && child[0xa8/4] == Bits(1590.f), "later force refreshed the draw-first pose");
    using Evaluate = void (__thiscall*)(U*, U*, U*, U*, U, U, float*, float, U);
    reinterpret_cast<Evaluate>(At(0x7725d0))(f.actor[0].v, f.manager + 0x80/4, f.manager + 0x118/4,
                                           child, 0, f.manager[3], f.eye, 0.f, 0);
    Check(child[1] == 0x101 && child[0xa8/4] == Bits(1590.f), "unrelated normal caller returned with its native cache");
}

HANDLE entered, resumeGate;
void Park() {
    const DWORD last = GetLastError();
    Check(SetEvent(entered) && WaitForSingleObject(resumeGate, 5000) == WAIT_OBJECT_0, "parked callback resumed");
    SetLastError(last);
}
DWORD WINAPI Parked(void* data) {
    static_cast<Fixture*>(data)->Draw(clone, false, 1554);
    return 0;
}
DWORD WINAPI Parallel(void* data) {
    Fixture f;
    for (U i = 0; i < 64; ++i) {
        const U body = (i + Ptr(data)) & 1 ? clone : At(Body);
        f.Draw(body, false, 1554); f.Draw(body, true, 1365.f);
        f.Draw(body, false, 1401); f.Draw(body, true, 1400);
    }
    return 0;
}
void Workers() {
    HANDLE threads[4];
    for (U i = 0; i < 4; ++i) {
        threads[i] = CreateThread(nullptr, 0, Parallel, reinterpret_cast<void*>(i), 0, nullptr);
        Check(threads[i] != nullptr, "start submission worker");
    }
    Check(WaitForMultipleObjects(4, threads, TRUE, 5000) == WAIT_OBJECT_0, "join simultaneous workers");
    for (HANDLE thread : threads) CloseHandle(thread);
    Fixture parked;
    entered = CreateEventW(nullptr, FALSE, FALSE, nullptr); resumeGate = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    fc::park = Park;
    HANDLE thread = CreateThread(nullptr, 0, Parked, &parked, 0, nullptr);
    Check(thread && WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "park an in-flight cached draw");
    Check(!fc::Remove() && !Status()[fc::Installed], "removal does not retire any borrowed state");
    Check(SetEvent(resumeGate) && WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "resume to pinned clone continuation");
    fc::park = nullptr;
    CloseHandle(thread); CloseHandle(entered); CloseHandle(resumeGate);
    parked.Draw(At(Body), true, 1575.f); parked.Draw(clone, true, 1575.f);
    Check(!fc::Install(base, imageSize), "restart same image");
    parked.Draw(clone, false, 1575.f);
}
} // namespace

int main(int argc, char** argv) {
    Check(argc == 2, "usage: native_far_cull_oracle <stock-exe>");
    Map(argv[1]);
    Fixture original;
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    const auto stock = [](U va) { return *reinterpret_cast<const uint64_t*>(At(va)); };
    const uint64_t cachedBytes = stock(Cached), freshBytes = stock(Fresh);
    const uint64_t drawBytes = stock(0x789c25), cloneBytes = *reinterpret_cast<const uint64_t*>(clone + 0x55);
    Check(Status()[fc::Version] == 2 && !Status()[fc::Installed], "compact culling status");
    Check(fc::Install(base, 0x7912b0 - 0x400000) == ERROR_INVALID_PARAMETER, "reject undersized image before inspection");
    for (U va : {Cached, Fresh, 0x7726a5u, 0x7727bcu, 0x772b37u, 0x76dbd7u, 0x791271u, 0x7912a2u,
                 0x789c20u, 0x789c25u, 0x78a23du, 0x7c4b20u}) {
        const U prior = Status()[fc::Failures];
        Flip(At(va));
        const U rc = fc::Install(base, imageSize);
        const Status s;
        Check(rc && ((va != Cached && va != Fresh) || rc == va) && !s[fc::Installed] && s[fc::Failures] == prior + 1 &&
              s[fc::LastRefusal] == rc, "foreign site or native dependency prevents admission");
        Flip(At(va));
        Check(stock(Cached) == cachedBytes && stock(Fresh) == freshBytes, "refusal left both sites untouched");
    }
    fc::failSecondSwap = true;
    Check(fc::Install(base, imageSize) == Fresh && !Status()[fc::Installed] &&
          stock(Cached) == cachedBytes && stock(Fresh) == freshBytes, "second-site refusal rolls back first");
    fc::failSecondSwap = false;
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    Check(!fc::Install(base, imageSize) && Status()[fc::Installed], "install shared native evaluation gates");
    Check(stock(0x789c25) == drawBytes && *reinterpret_cast<const uint64_t*>(clone + 0x55) == cloneBytes,
          "neither draw body was patched");
    // A foreign branch or cleanup binding must not receive a redirected
    // return. These edits leave the native visible mesh path unchanged.
    for (U offset : {0x5bu, 0x678u}) {
        Flip(clone + offset);
        original.Draw(clone, true, 1610);
        Flip(clone + offset);
    }
    for (U body : {At(Body), clone}) {
        Boundaries(body); ImmediateMesh(body); FreshDraw(body); ForcedPoses(body);
    }
    Workers();
    fc::failSecondSwap = true;
    Check(fc::Remove() == Fresh && Status()[fc::Installed], "second-site stop failure rolls the first gate back");
    fc::failSecondSwap = false;
    original.Draw(At(Body), false, 1610);
    Flip(At(Fresh));
    Check(fc::Remove() == Fresh && Status()[fc::Installed], "alien owner prevents partial stop");
    original.Draw(At(Body), false, 1610);
    Flip(At(Fresh));
    Check(!fc::Remove() && !fc::Remove() && !Status()[fc::Installed] &&
          stock(Cached) == cachedBytes && stock(Fresh) == freshBytes, "both sites restored exactly");
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    std::puts("PASS: mapped stock and generated BATCH_CALLEE far cull");
    return 0;
}
