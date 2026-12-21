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

namespace kntwr_far_cull { extern bool failAllocation; extern void (*park)(); extern U parkEdge; }
namespace fc = kntwr_far_cull;
using U = uint32_t;
using B = uint8_t;
// This EXE's collector uses the real stock append instead of the DLL's batch
// worker context. All other clone fixups come from the production builder.
U appendEntry;
extern "C" __declspec(naked) void OracleAppend() { __asm jmp dword ptr [appendEntry] }
#pragma comment(linker, "/EXPORT:append_vec3=_OracleAppend")

namespace {
U base, imageSize, clone, bindEntry, released, impostors, overlays;
constexpr U Body = 0x789bd0, Branch = 0x789c25;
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
    bindEntry = At(0x78b900); appendEntry = At(0x747fb0);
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
__declspec(naked) U __fastcall Bind(U, U, U) {
    __asm {
        push ebx
        mov ebx, edx
        push dword ptr [esp+8]
        call dword ptr [bindEntry]
        pop ebx
        ret 4
    }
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
    X storage[2]{}; X* bank;
    Y y[2]{}; Actor actor[2]{};
    float eye[3]{};
    explicit Fixture(X* external = nullptr) : row(0), bank(external ? external : storage) {
        manager[1] = Ptr(world); manager[3] = 123; manager[0x18/4] = 2; manager[0x1c/4] = Ptr(slots);
        manager[0x16c/4] = 1; manager[0x1e8/4] = Ptr(groups); manager[0x25c/4] = Ptr(points);
        manager[0x28c/4] = Ptr(bank); manager[0x290/4] = Ptr(y);
        world[0x2804c/4] = Ptr(owner); world[0x2822c/4] = 1;
        owner[0] = Ptr(&service); owner[1] = Ptr(services);
        services[0x14/4] = services[0x1c/4] = services[0x20/4] = Ptr(&service);
        methods[0x98/4] = methods[0x1c/4] = reinterpret_cast<U>(&Self);
        methods[0x30/4] = reinterpret_cast<U>(&Camera);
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
            Register(i, i);
            Rebirth(i);
        }
    }
    void Register(U slot, U which) {
        U* a = actor[which].v;
        slots[slot] = Ptr(a); a[5] = Ptr(bank[slot].v); a[6] = Ptr(y[slot].v); y[slot].v[0] = a[2];
    }
    void Rebirth(U slot) {
        Check(Bind(Ptr(manager), slots[slot], slot) == Ptr(bank[slot].v), "constructor X accessor and ABI");
    }
    void Draw(U body, bool visible, float px, float py = 0, float pz = 0, U slot = 0) {
        U* x = bank[slot].v;
        x[0xa8/4] = Bits(px); x[0xac/4] = Bits(py); x[0xb0/4] = Bits(pz);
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
        Check(last == 0x13579 && csr == _mm_getcsr() && sw == afterSw && cw == afterCw, "FP and TEB preservation");
        Check(x[1] == priorFlags && x[6] == priorPose && x[2] == priorMesh, "cached dependency pose not modified");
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
    const Status prior;
    f.Draw(body, true, 1365.f);
    f.Draw(body, true, 840, 1120, 0);
    f.Draw(body, true, std::nextafter(1400.f, 0.f));
    f.Draw(body, true, 1400);
    f.Draw(body, false, std::nextafter(1400.f, inf));
    f.Draw(body, false, 1400);
    f.Draw(body, false, 1365.f);
    f.Draw(body, false, std::nextafter(1330.f, inf));
    f.Draw(body, false, 1330);
    f.Draw(body, true, std::nextafter(1330.f, 0.f));
    f.Draw(body, true, 1330);
    f.Draw(body, true, 1365.f);
    const Status band;
    Check(band[fc::ChecksLo] - prior[fc::ChecksLo] == 12 && band[fc::CulledLo] - prior[fc::CulledLo] == 5 &&
          band[fc::Restored] - prior[fc::Restored] == 1, "both strict hysteresis thresholds and cumulative evaluations");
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
    Check(Status()[fc::Refusals] - band[fc::Refusals] == 4, "invalid distances fall through and clear history");
    U* x = f.bank[0].v;
    x[1] = 0; f.Draw(body, false, 1610);
    x[1] = 0x100; f.Draw(body, false, 1365.f);
    x[1] = 0; f.Draw(body, false, 1316);
    x[1] = 0x100; f.Draw(body, true, 1365.f);
    const Status native;
    Check(native[fc::StockHidden] - band[fc::StockHidden] == 2 && native[fc::CulledLo] - band[fc::CulledLo] == 4,
          "stock-hidden history never promotes or counts as added suppression");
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

void Lifetimes() {
    constexpr U Gap = 0x40000 * 0xf0;
    auto* range = static_cast<B*>(VirtualAlloc(nullptr, Gap + 4096, MEM_RESERVE, PAGE_NOACCESS));
    Check(range && VirtualAlloc(range, 4096, MEM_COMMIT, PAGE_READWRITE) &&
          VirtualAlloc(range + Gap, 4096, MEM_COMMIT, PAGE_READWRITE), "reserve two exact modulo aliases");
    Fixture a(reinterpret_cast<X*>(range)), b(reinterpret_cast<X*>(range + Gap));
    a.Draw(At(Body), false, 1610);
    b.Draw(clone, true, 1365.f);
    a.Draw(clone, false, 1365.f);
    b.Draw(At(Body), true, 1365.f);
    a.Register(0, 1); a.Register(1, 0);
    a.Draw(clone, true, 1365.f); a.Draw(At(Body), false, 1365.f, 0, 0, 1);
    a.Register(0, 0); a.Register(1, 1);
    a.Draw(clone, false, 1365.f);
    a.bank = a.storage;
    std::memcpy(a.storage, range, sizeof(a.storage));
    a.manager[0x28c/4] = Ptr(a.bank); a.Register(0, 0); a.Register(1, 1);
    a.Draw(At(Body), false, 1365.f);
    a.actor[0].v[2] = a.y[0].v[0] = Ptr(a.records[2]);
    a.Draw(clone, true, 1365.f);
    a.Draw(At(Body), false, 1400.75f);
    a.Rebirth(0); a.Draw(clone, true, 1365.f);
    a.Draw(clone, false, 1400.75f);
    using Destructor = void (__thiscall*)(U*);
    a.bank[0].v[0xc0/4] = 0x7192;
    reinterpret_cast<Destructor>(At(0x73a970))(a.actor[0].v);
    Check(released == 0x7192 && a.actor[0].v[0] == At(0x1340910), "destructor replay and release");
    a.Draw(At(Body), true, 1365.f);
    a.Draw(clone, false, 1470);
    a.y[0].v[0] = 0; a.Draw(At(Body), true, 1470);
    a.y[0].v[0] = a.actor[0].v[2]; a.Draw(clone, true, 1365.f);
    a.Draw(clone, false, 1540);
    b.slots[0] = Ptr(a.actor[0].v);
    a.actor[0].v[5] = Ptr(b.bank); a.actor[0].v[6] = Ptr(b.y); b.y[0].v[0] = a.actor[0].v[2];
    b.Draw(At(Body), true, 1365.f); // same actor/record, different manager
    a.Register(0, 0); a.Draw(clone, true, 1365.f);
    Check(VirtualFree(range, 0, MEM_RELEASE) != 0, "release private alias fixture");
}

void ForcedPoses() {
    Fixture f;
    U* x = f.bank[0].v;
    x[0xcc/4] = Ptr(f.actor[1].v);
    for (auto& row : f.storage) {
        row.v[0] = f.manager[3] - 1;
        row.v[0x60/4] = row.v[0x84/4] = Bits(1575.f);
        row.v[0x18/4] = 0xbeef;
    }
    const Status before;
    using Force = void (__thiscall*)(U*, U*);
    reinterpret_cast<Force>(At(0x7911e0))(f.manager, f.actor[0].v);
    for (auto& row : f.storage)
        Check(row.v[0] == f.manager[3] && (row.v[1] & 0xff) == 1 && row.v[0xa8/4] == Bits(1575.f) &&
              row.v[0x18/4] == 0 && row.v[0xd8/4] != 0, "both native forced poses and 78C020 tail executed");
    Check(Status()[fc::ChecksLo] == before[fc::ChecksLo], "dependency-only poses never enter submission");
    U* parent = f.bank[1].v;
    parent[1] = 0x101; parent[2] = 1; parent[6] = 0xbeef; parent[0x1c/4] = Ptr(&f.row);
    f.Draw(clone, false, 1575.f, 0, 0, 1);
    x[1] = 0x101;
    using Dependency = B (__thiscall*)(U*, U*, U*);
    Check(reinterpret_cast<Dependency>(At(0x76dbc0))(f.actor[0].v, x, x + 0xa8/4) == 1,
          "real dependent actor still sees the culled parent's pose");
}

HANDLE entered, resumeGate;
void Park() {
    Check(SetEvent(entered) && WaitForSingleObject(resumeGate, 5000) == WAIT_OBJECT_0, "parked callback resumed");
}
DWORD WINAPI Parked(void* data) {
    static_cast<Fixture*>(data)->Draw(clone, fc::parkEdge == 1, 1554);
    return 0;
}
DWORD WINAPI Parallel(void* data) {
    Fixture f;
    for (U i = 0; i < 64; ++i) {
        const U body = (i + Ptr(data)) & 1 ? clone : At(Body);
        f.Draw(body, false, 1554); f.Draw(body, false, 1365.f);
        f.Draw(body, true, 1260); f.Draw(body, true, 1365.f);
    }
    return 0;
}
void Workers() {
    HANDLE threads[4];
    const Status before;
    for (U i = 0; i < 4; ++i) {
        threads[i] = CreateThread(nullptr, 0, Parallel, reinterpret_cast<void*>(i), 0, nullptr);
        Check(threads[i] != nullptr, "start submission worker");
    }
    Check(WaitForMultipleObjects(4, threads, TRUE, 5000) == WAIT_OBJECT_0, "join simultaneous workers");
    for (HANDLE thread : threads) CloseHandle(thread);
    const Status after;
    Check(after[fc::ChecksLo] - before[fc::ChecksLo] == 1024 && after[fc::CulledLo] - before[fc::CulledLo] == 512,
          "exact striped counts across worker threads");
    Fixture parked;
    entered = CreateEventW(nullptr, FALSE, FALSE, nullptr); resumeGate = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    fc::park = Park;
    for (U edge : {1u, 2u, 0u}) {
        fc::parkEdge = edge;
        HANDLE thread = CreateThread(nullptr, 0, Parked, &parked, 0, nullptr);
        Check(thread && WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "park clone gate at selected lifecycle edge");
        if (!edge) Check(fc::Remove() == ERROR_BUSY && Status()[fc::Installed] == 1, "leased table remains resident");
        else Check(!fc::Remove() && !Status()[fc::Installed], "pre/post lease gate needs no table at stop");
        Check(SetEvent(resumeGate) && WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "resume to pinned clone continuation");
        CloseHandle(thread);
        if (edge) Check(!fc::Install(base, imageSize, clone), "reinstall after pinned edge resumed");
    }
    fc::park = nullptr;
    CloseHandle(entered); CloseHandle(resumeGate);
    parked.Draw(At(Body), false, 1365.f);
    Check(!fc::Remove(), "remove after drain");
    parked.Draw(At(Body), true, 1575.f); parked.Draw(clone, true, 1575.f);
    Check(!fc::Install(base, imageSize, clone), "restart same image");
    parked.Draw(clone, true, 1365.f);
}
} // namespace

int main(int argc, char** argv) {
    Check(argc == 2, "usage: native_far_cull_oracle <stock-exe>");
    Map(argv[1]);
    Fixture original;
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    fc::failAllocation = true;
    Check(fc::Install(base, imageSize, clone) == ERROR_NOT_ENOUGH_MEMORY && !Status()[fc::Installed], "allocation refused cleanly");
    fc::failAllocation = false;
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    for (U foreign : {At(Branch), clone + 0x55, clone + 0x678, clone + 0x5f, clone + 0x9f4, At(0x78a23d)}) {
        Flip(foreign);
        Check(fc::Install(base, imageSize, clone) == Branch && !Status()[fc::Installed], "foreign branch, cleanup or relocation refused");
        Flip(foreign);
        original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    }
    Check(!fc::Install(base, imageSize, 0), "stock-only install");
    original.Draw(At(Body), false, 1610); original.Draw(clone, true, 1610);
    Check(!fc::Remove() && !fc::Install(base, imageSize, clone), "dual stock and generated gates");
    Boundaries(At(Body)); Boundaries(clone);
    ImmediateMesh(At(Body)); ImmediateMesh(clone);
    Lifetimes(); ForcedPoses(); Workers();
    Flip(clone + 0x5a);
    Check(fc::Remove() == Branch && Status()[fc::Installed], "alien clone owner prevents partial stop");
    original.Draw(At(Body), false, 1610);
    Flip(clone + 0x5a);
    Check(!fc::Remove() && !fc::Remove() && !Status()[fc::Installed], "all sites restored");
    original.Draw(At(Body), true, 1610); original.Draw(clone, true, 1610);
    std::puts("PASS: mapped stock and generated BATCH_CALLEE far cull");
    return 0;
}
