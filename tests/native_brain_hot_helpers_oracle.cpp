// Mapped-original differential oracle for 0x602E00, 0x63C440 and 0x64C5F0.
// Synthetic vtables record callback order and intermediate owner state; they
// do not claim equivalence of the gameplay callbacks themselves.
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
#include <limits>
#include <vector>
#include "native_image_relocation.h"
#include "native_brain_hot_helpers.h"
#pragma fenv_access(on)

using U = uint32_t; using B = uint8_t;
static B* image; static U delta, checks, cases, rounding; static const char* current = "map";
static U A(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
template<class T> static U Fn(T p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(delta + va); }
template<class T> static T Get(const void* p, U offset) { T v; std::memcpy(&v, static_cast<const B*>(p) + offset, sizeof(v)); return v; }
template<class T> static void Put(void* p, U offset, T v) { std::memcpy(static_cast<B*>(p) + offset, &v, sizeof(v)); }
static float Float(U bits) { float f; std::memcpy(&f, &bits, 4); return f; }
static U Bits(float f) { U bits; std::memcpy(&bits, &f, 4); return bits; }
static void Require(bool ok, const char* what) { ++checks; if (!ok) { std::fprintf(stderr, "FAIL [%s] %s\n", current, what); std::exit(1); } }
static void Equal(U expected, U actual, const char* what) {
    ++checks; if (expected != actual) { std::fprintf(stderr, "FAIL [%s] %s expected=%08X actual=%08X\n", current, what, expected, actual); std::exit(1); }
}
static void ResetFp() {
    unsigned short cw = static_cast<unsigned short>(0x27F | (rounding << 10));
    __asm fninit
    __asm fldcw cw
    _mm_setcsr(0x1F80 | (rounding << 13));
}
struct FpState { U mxcsr; uint16_t cw, sw; };
static FpState CaptureFp() {
    FpState s{}; unsigned short cw, sw; s.mxcsr = _mm_getcsr();
    __asm fnstcw cw
    __asm fnstsw sw
    s.cw = cw; s.sw = sw; return s;
}
static void CompareFp(const FpState& a, const FpState& b) {
    Equal(a.cw, b.cw, "x87 control word"); Equal(a.mxcsr, b.mxcsr, "MXCSR"); Equal(a.sw, b.sw, "x87 status word");
}
static void Map(const char* path) {
    FILE* f = std::fopen(path, "rb"); Require(f != nullptr, "open image read-only");
    Require(!std::fseek(f, 0, SEEK_END), "seek"); long n = std::ftell(f); std::rewind(f);
    Require(n > 0 && n < 256 * 1024 * 1024, "image size"); std::vector<B> bytes(static_cast<size_t>(n));
    Require(std::fread(bytes.data(), 1, bytes.size(), f) == bytes.size(), "read image"); std::fclose(f);
    BCRYPT_ALG_HANDLE alg = nullptr; B digest[32];
    Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Require(BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), digest, 32) == 0, "hash image");
    BCryptCloseAlgorithmProvider(alg, 0);
    char hex[65]; for (U i = 0; i < 32; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    Require(!std::strcmp(hex, "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054"), "supported stock oracle image");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    Require(nt->OptionalHeader.ImageBase == 0x400000, "preferred image base");
    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Require(image != nullptr, "map image"); delta = A(image) - 0x400000;
    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders); const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    std::min(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    Require(RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
            reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta), "relocate image");
}

struct Event { U kind, self, argument, field[8]; };
static Event events[8]; static U event_count;
static void ResetEvents() { event_count = 0; std::memset(events, 0, sizeof(events)); }
static Event& EventAt(U kind, U self, U argument) {
    Require(event_count < 8, "bounded callback trace"); Event& e = events[event_count++]; e = {};
    e.kind = kind; e.self = self; e.argument = argument; return e;
}
static float provider_results[2] = {0.125f, 0.25f};
static bool change_second_threshold, mutate_sums, clobber_provider_xmm;
static float second_threshold_after_first, provider0_sum, provider1_sum;
static void RecordTimer(Event& e, const void* timer) {
    static const U offsets[7] = {8, 0xC, 0x10, 0x14, 0x18, 0x1C, 0x20};
    for (U i = 0; i < 7; ++i) e.field[i] = Get<U>(timer, offsets[i]);
    const U root = Get<U>(timer, 4), model = Get<U>(reinterpret_cast<const void*>(static_cast<uintptr_t>(root)), 8);
    e.field[7] = Get<U>(reinterpret_cast<const void*>(static_cast<uintptr_t>(model)), 0x58);
}
static float __fastcall Provider0(void* timer) {
    Event& e = EventAt(1, A(timer), 0); RecordTimer(e, timer);
    if (change_second_threshold) Put<float>(timer, 0xC, second_threshold_after_first);
    if (mutate_sums) Put<float>(timer, 0x1C, provider0_sum);
    // All these XMM registers are caller-saved in the Win32 callback ABI.
    // A legal provider must not corrupt the caller's saved elapsed time.
    if (clobber_provider_xmm) {
        __asm {
            pcmpeqd xmm0, xmm0
            pcmpeqd xmm1, xmm1
            pcmpeqd xmm2, xmm2
            pcmpeqd xmm3, xmm3
            pcmpeqd xmm4, xmm4
            pcmpeqd xmm5, xmm5
        }
    }
    return provider_results[0];
}
static float __fastcall Provider1(void* timer) {
    Event& e = EventAt(2, A(timer), 0); RecordTimer(e, timer);
    if (mutate_sums) Put<float>(timer, 0x14, provider1_sum);
    return provider_results[1];
}
static void __fastcall Charge(void* receiver, void*, U agent_address) {
    void* agent = reinterpret_cast<void*>(static_cast<uintptr_t>(agent_address));
    Event& e = EventAt(3, A(receiver), agent_address);
    e.field[0] = Get<U>(agent, 0x4E8); e.field[1] = Get<U>(agent, 0xEC);
    e.field[2] = Get<U>(agent, 0x48); e.field[3] = Get<U>(agent, 0x50);
    e.field[4] = Get<U>(agent, 0x1C8); e.field[5] = Get<U>(agent, 0x1CC);
    Put<U>(agent, 0x4E8, 0xDEADBEEF); // the native body, not this callback, must clear it
    Put<float>(agent, 0x48, 19.25f);  // no post-callback geometry read is permitted
}
static void CompareEvents(const Event* expected, U count) {
    Equal(count, event_count, "callback count");
    for (U i = 0; i < count && i < event_count; ++i) {
        Equal(expected[i].kind, events[i].kind, "callback kind/order");
        Equal(expected[i].self, events[i].self, "callback receiver"); Equal(expected[i].argument, events[i].argument, "callback argument");
        for (U j = 0; j < 8; ++j) Equal(expected[i].field[j], events[i].field[j], "owner state at callback");
    }
}

struct ModifierFixture {
    B timer[0x24]{}, root[0xC]{}, model[0x5C]{};
    U vtable[2]{};
    ModifierFixture() {
        Put<U>(timer, 0, A(vtable)); Put<U>(timer, 4, A(root)); Put<U>(root, 8, A(model));
        vtable[0] = Fn(&Provider0); vtable[1] = Fn(&Provider1);
        Put<float>(timer, 8, 1); Put<float>(timer, 0xC, 1);
        Put<float>(timer, 0x10, 0.05f); Put<float>(timer, 0x14, 0.05f);
        Put<float>(timer, 0x18, 0.05f); Put<float>(timer, 0x1C, 0.05f);
    }
    void Tick(U tick) { Put<U>(model, 0x58, tick); }
};
static void CompareModifier(ModifierFixture& f, const char* name) {
    current = name; ++cases;
    B initial[sizeof(f)], expected[sizeof(f)]; std::memcpy(initial, &f, sizeof(f));
    Event expected_events[8]; ResetEvents(); ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(delta + 0x602E00)(f.timer);
    FpState expected_fp = CaptureFp(); std::memcpy(expected, &f, sizeof(f));
    const U expected_count = event_count; std::memcpy(expected_events, events, sizeof(events));
    std::memcpy(&f, initial, sizeof(f)); ResetEvents(); ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(kntwr_brain_hot_helpers::ModifierEntry())(f.timer);
    FpState actual_fp = CaptureFp(); CompareFp(expected_fp, actual_fp);
    Require(!std::memcmp(expected, &f, sizeof(f)), "complete modifier/timer state");
    CompareEvents(expected_events, expected_count);
}

struct AgentFixture {
    B agent[0x4F0]{}, root[0xC]{}, model[0x5C]{}, receiver[4]{};
    U vtable[2]{};
    AgentFixture() {
        Put<U>(agent, 0x28, A(root)); Put<U>(root, 8, A(model));
        Put<U>(receiver, 0, A(vtable)); vtable[1] = Fn(&Charge);
        Put<B>(agent, 0xEC, 1); Put<float>(agent, 0x4EC, 1);
        Put<U>(agent, 0x4E8, A(receiver)); Put<float>(agent, 0x48, 1);
    }
    void Tick(U tick) { Put<U>(model, 0x58, tick); }
};
static void CompareAgent(AgentFixture& f, const char* name) {
    current = name; ++cases;
    B initial[sizeof(f)], expected[sizeof(f)]; std::memcpy(initial, &f, sizeof(f));
    Event expected_events[8]; ResetEvents(); ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(delta + 0x63C440)(f.agent);
    FpState expected_fp = CaptureFp(); std::memcpy(expected, &f, sizeof(f));
    const U expected_count = event_count; std::memcpy(expected_events, events, sizeof(events));
    std::memcpy(&f, initial, sizeof(f)); ResetEvents(); ResetFp();
    reinterpret_cast<void(__thiscall*)(void*)>(kntwr_brain_hot_helpers::AgentHelperEntry())(f.agent);
    FpState actual_fp = CaptureFp(); CompareFp(expected_fp, actual_fp);
    Require(!std::memcmp(expected, &f, sizeof(f)), "complete agent/helper state");
    CompareEvents(expected_events, expected_count);
}

static void ModifierCases() {
    change_second_threshold = false; mutate_sums = false; clobber_provider_xmm = false;
    provider_results[0] = 0.125f; provider_results[1] = 0.25f;
    { ModifierFixture f; CompareModifier(f, "modifier idle sum"); }
    for (U tick : {0u, 1u, 9u, 10u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu}) {
        ModifierFixture f; f.Tick(tick); Put<float>(f.timer, 8, std::numeric_limits<float>::max());
        Put<float>(f.timer, 0xC, std::numeric_limits<float>::max()); CompareModifier(f, "modifier unsigned tick conversion");
        ModifierFixture firing; firing.Tick(tick); Put<float>(firing.timer, 8, 0); Put<float>(firing.timer, 0xC, 0);
        CompareModifier(firing, "modifier unsigned tick deadline bits");
    }
    { ModifierFixture f; f.Tick(11); Put<float>(f.timer, 8, 0); Put<float>(f.timer, 0xC, 0);
      clobber_provider_xmm = true; CompareModifier(f, "modifier provider clobbers volatile XMM0..5");
      Equal(2, event_count, "second threshold/provider still executes after XMM clobber");
      Equal(1, events[0].kind, "first provider executes before clobber");
      Equal(2, events[1].kind, "second provider executes after clobber");
      clobber_provider_xmm = false; }
    { ModifierFixture f; Put<float>(f.timer, 8, 0); Put<float>(f.timer, 0xC, 0); mutate_sums = true;
      provider0_sum = 0.0625f; provider1_sum = 0.03125f; CompareModifier(f, "modifier both providers and post-callback sum"); mutate_sums = false; }
    { ModifierFixture f; Put<float>(f.timer, 8, 0); Put<float>(f.timer, 0xC, 0); change_second_threshold = true;
      second_threshold_after_first = std::numeric_limits<float>::quiet_NaN(); CompareModifier(f, "modifier first callback controls second comparison"); change_second_threshold = false; }
    for (U bits : {0u, 0x80000000u, 0x3C23D70Au, 0x3E800000u, 0x3F000000u, 0x3F000001u, 0x3C23D709u,
                   0xBF800000u, 0x7FC12345u, 0x7F812345u, 0x7F800000u, 0xFF800000u, 1u}) {
        ModifierFixture f; Put<float>(f.timer, 0x10, 0); Put<float>(f.timer, 0x14, 0); Put<float>(f.timer, 0x18, 0);
        Put<float>(f.timer, 0x1C, Float(bits)); CompareModifier(f, "modifier clamp bits and NaN path");
    }
    for (U bits : {0x7FC12345u, 0x7F812345u, 0xFFC12345u}) {
        ModifierFixture f; Put<float>(f.timer, 8, Float(bits)); CompareModifier(f, "modifier NaN timer threshold");
    }
    for (U bits : {0u, 0x80000000u, 0x7FC12345u, 0x7F812345u, 0xFF812345u, 0x7F800000u, 0xFF800000u, 1u}) {
        ModifierFixture f; Put<float>(f.timer, 8, 0); Put<float>(f.timer, 0xC, 0);
        provider_results[0] = Float(bits); provider_results[1] = Float(bits ^ 0x400000u);
        CompareModifier(f, "modifier provider result bits");
    }
    provider_results[0] = 0.125f; provider_results[1] = 0.25f;
}
static void AgentCases() {
    for (B flag : {B(0), B(1), B(2)}) { AgentFixture f; Put<B>(f.agent, 0xEC, flag); CompareAgent(f, "agent exact-one gate"); }
    { AgentFixture f; Put<U>(f.agent, 0x4E8, 0); CompareAgent(f, "agent null receiver"); }
    for (U tick : {0u, 1u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu}) {
        AgentFixture f; f.Tick(tick); Put<float>(f.agent, 0x4EC, std::numeric_limits<float>::max()); CompareAgent(f, "agent unsigned tick conversion");
    }
    for (U bits : {0u, 0x80000000u, 0x3F800000u, 0x7FC12345u, 0x7F812345u, 0x7F800000u}) {
        AgentFixture f; Put<float>(f.agent, 0x4EC, Float(bits)); CompareAgent(f, "agent elapsed threshold bits");
    }
    for (uint16_t angle : {uint16_t(0), uint16_t(1), uint16_t(0x4000), uint16_t(0x8000), uint16_t(0xC000), uint16_t(0xFFFF)}) {
        for (float x : {-2.0f, -0.0f, 0.0f, 2.0f}) {
            AgentFixture f; Put<uint16_t>(f.agent, 0x64, angle); Put<float>(f.agent, 0x48, x);
            Put<float>(f.agent, 0x50, x * 0.25f); CompareAgent(f, "agent live angle-table dot product");
        }
    }
    for (U bits : {0x7FC12345u, 0x7F812345u, 0x7F800000u, 0xFF800000u, 1u, 0x80000001u}) {
        AgentFixture f; Put<float>(f.agent, 0x1C8, Float(bits)); CompareAgent(f, "agent exceptional geometry");
    }
}

struct TerrainFixture {
    B terrain[0x28]{}; float cells[32]{};
    TerrainFixture() {
        Put<U>(terrain, 0, A(cells)); Put<U>(terrain, 8, 2); Put<U>(terrain, 0x10, 1); Put<U>(terrain, 0x14, 3);
        Put<float>(terrain, 0x1C, 1); Put<float>(terrain, 0x20, 1); Put<float>(terrain, 0x24, 1);
        for (U i = 0; i < 32; ++i) cells[i] = static_cast<float>(static_cast<int>(i) * 17 - 200) / 31.0f;
    }
};
struct Point { float x, z; };
static void CompareTerrain(TerrainFixture& f, float x, float z) {
    current = "terrain bilinear bits/indexing/FP"; ++cases; const Point p{x, z}; ResetFp();
    const float expected = reinterpret_cast<float(__thiscall*)(void*, const Point*)>(delta + 0x64C5F0)(f.terrain, &p);
    FpState expected_fp = CaptureFp(); ResetFp();
    const float actual = reinterpret_cast<float(__thiscall*)(void*, const Point*)>(kntwr_brain_hot_helpers::TerrainEntry())(f.terrain, &p);
    FpState actual_fp = CaptureFp(); Equal(Bits(expected), Bits(actual), "terrain return bits"); CompareFp(expected_fp, actual_fp);
}
static void TerrainCases() {
    const float qnan = std::numeric_limits<float>::quiet_NaN();
    const float coordinates[] = {-100, -std::numeric_limits<float>::max(), -2, -1.25f, -1, -0.75f, -0.5f, -0.25f,
        -std::numeric_limits<float>::denorm_min(), -0.0f, 0, std::numeric_limits<float>::denorm_min(), 0.25f, 0.5f,
        0.75f, 1, 1.25f, 2, 100, std::numeric_limits<float>::max(), qnan, Float(0x7F812345),
        std::numeric_limits<float>::infinity(), -std::numeric_limits<float>::infinity()};
    TerrainFixture f; for (float x : coordinates) for (float z : coordinates) CompareTerrain(f, x, z);
}
// The game populates this writable table at startup; its stock file bytes are
// zero. Seed only private fixture inputs, never executable instructions. Keep
// the original zero-table cases too, and restore them for each rounding mode.
// These deterministic finite pairs isolate the body; they are not a captured
// gameplay trigonometry table and make no gameplay-angle equivalence claim.
static void SetAngleFixture(bool populated) {
    static const struct { U index; float x, z; } entries[] = {
        {0, 1.0f, 0.0f}, {1, 0.75f, 0.25f}, {0x4000, 0.0f, 1.0f},
        {0x8000, -1.0f, 0.0f}, {0xC000, 0.0f, -1.0f}, {0xFFFF, 0.75f, -0.25f}
    };
    for (const auto& e : entries) {
        Put<float>(At(0x176CFF8), e.index * 8, populated ? e.x : 0.0f);
        Put<float>(At(0x176CFF8), e.index * 8 + 4, populated ? e.z : 0.0f);
    }
}
int main(int argc, char** argv) {
    Require(argc == 2, "usage: native_brain_hot_helpers_oracle Napoleon.exe"); Map(argv[1]);
    kntwr_brain_hot_helpers::Bind(A(image)); kntwr_brain_hot_helpers::Bind(A(image));
    Require(kntwr_brain_hot_helpers::ModifierEntry() && kntwr_brain_hot_helpers::AgentHelperEntry() &&
            kntwr_brain_hot_helpers::TerrainEntry(), "native entries");
    for (rounding = 0; rounding < 4; ++rounding) {
        ModifierCases(); AgentCases();
        SetAngleFixture(true);
        { AgentFixture f; CompareAgent(f, "agent synthetic populated angle callback");
          Equal(1, event_count, "synthetic angle fixture reaches charge callback");
          Equal(3, events[0].kind, "charge callback executes");
          Equal(A(f.receiver), events[0].field[0], "receiver remains installed during charge callback");
          Equal(0, Get<U>(f.agent, 0x4E8), "native body clears callback-mutated receiver afterward");
          Equal(Bits(19.25f), Get<U>(f.agent, 0x48), "callback geometry mutation survives native return"); }
        AgentCases(); SetAngleFixture(false); TerrainCases();
    }
    ResetFp(); VirtualFree(image, 0, MEM_RELEASE);
    std::printf("brain hot helpers stock mapped-original oracle: %u cases, %u checks; synthetic recording vtables and finite angle pairs, no gameplay callback/angle-table equivalence claim\n", cases, checks);
    return 0;
}
