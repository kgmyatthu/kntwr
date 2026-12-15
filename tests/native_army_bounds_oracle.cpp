// Offline only: mapped patched 57F070 versus its relocated prefix and unchanged native tail.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "native_image_relocation.h"
#include "clones/kntwr_clones.h"
#define KNTWR_ARMY_BOUNDS_ORACLE
#include "army/native_army_bounds.h"
#include "army/native_army_regroup.h"
#include <memory>
#include <iterator>
#pragma comment(lib, "bcrypt.lib")
#pragma fenv_access(on)

using U = uint32_t;
using B = unsigned char;
static_assert(sizeof(void*) == 4, "native Win32 ABI");
extern "C" unsigned long _tls_index;
namespace {
static B* image;
static U delta, checks;
static const char* phase = "map";
template<class T> static U Addr(T* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
static B* At(U va) { return reinterpret_cast<B*>(va + delta); }
template<class T> static T Get(const void* p, U off) { T v; memcpy(&v, static_cast<const B*>(p) + off, sizeof(v)); return v; }
template<class T> static void Put(void* p, U off, T v) { memcpy(static_cast<B*>(p) + off, &v, sizeof(v)); }
static void Check(bool ok, const char* text) {
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL [%s] %s\n", phase, text); fflush(nullptr); ExitProcess(1); }
}
static std::vector<B> ReadPinned(const char* path, const char* wanted) {
    FILE* f = fopen(path, "rb"); Check(f != nullptr, "open pinned input read-only");
    Check(fseek(f, 0, SEEK_END) == 0, "input seek"); long n = ftell(f); rewind(f);
    Check(n > 0 && n < 256 * 1024 * 1024, "bounded input");
    std::vector<B> b(static_cast<size_t>(n));
    Check(fread(b.data(), 1, b.size(), f) == b.size(), "complete input read"); fclose(f);
    BCRYPT_ALG_HANDLE h = nullptr; B hash[32];
    Check(BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "SHA provider");
    Check(BCryptHash(h, nullptr, 0, b.data(), static_cast<ULONG>(b.size()), hash, 32) == 0, "SHA input");
    BCryptCloseAlgorithmProvider(h, 0);
    char hex[65]; for (U i = 0; i != 32; ++i) snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    Check(strcmp(hex, wanted) == 0, "approved input SHA-256"); return b;
}
static void Map(const char* path) {
    auto b = ReadPinned(path, "13fcab6298cd5e0072b3598a83cf02627c58f944edbee5258b637655c82cbad4");
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(b.data());
    Check(b.size() >= sizeof(*dos) && dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= 0 &&
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) <= b.size(), "DOS/PE extent");
    const auto* pe = reinterpret_cast<const IMAGE_NT_HEADERS32*>(b.data() + dos->e_lfanew);
    Check(pe->Signature == IMAGE_NT_SIGNATURE && pe->FileHeader.Machine == IMAGE_FILE_MACHINE_I386 &&
        pe->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && pe->OptionalHeader.ImageBase == 0x400000, "x86 image identity");
    const U size = pe->OptionalHeader.SizeOfImage;
    image = static_cast<B*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Check(image != nullptr, "private mapped image"); delta = Addr(image) - 0x400000;
    Check(delta != 0, "exercise relocated native addresses");
    Check(pe->OptionalHeader.SizeOfHeaders <= b.size() && pe->OptionalHeader.SizeOfHeaders <= size, "header extent");
    memcpy(image, b.data(), pe->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(pe);
    Check(reinterpret_cast<const B*>(sections + pe->FileHeader.NumberOfSections) <= b.data() + b.size(), "section table extent");
    for (U i = 0; i != pe->FileHeader.NumberOfSections; ++i) {
        const auto& s = sections[i]; const U n = std::min(s.SizeOfRawData, s.Misc.VirtualSize);
        Check(s.VirtualAddress <= size && n <= size - s.VirtualAddress && s.PointerToRawData <= b.size() && n <= b.size() - s.PointerToRawData, "section extent");
        memcpy(image + s.VirtualAddress, b.data() + s.PointerToRawData, n);
    }
    Check(RelocateNativeImage(image, size, pe, delta), "relocate native image");
}
struct Tls {
    U previous = __readfsdword(0x2c);
    alignas(16) U slots[2048]{};
    U block[1024]{};
    Tls() {
        Check(previous != 0 && _tls_index < 512, "known host TLS prefix");
        memcpy(slots, reinterpret_cast<void*>(previous), (_tls_index + 1) * sizeof(U));
        block[2] = 0x7fffffff; slots[512] = Addr(block);
        Put<U>(At(0x1841bb8), 0, 512);
        __writefsdword(0x2c, Addr(slots));
    }
    ~Tls() { __writefsdword(0x2c, previous); }
};

using Prep = void (__fastcall*)(void*);
using kntwr_army_bounds::skipped;
using kntwr_army_bounds::forwarded;
kntwr_clone_set clones{};
static bool ownerEpoch = true;
static U regroupEntry, discoveryEntry;
void __cdecl UnexpectedBinding() { Check(false, "unexpected clone binding"); }
B* MakePrefix() {
    constexpr B source[] = {0x83,0xec,8,0x53,0x55,0x56,0x6a,0,0x8b,0xd9,0xe8,0x71,0xdb,0xfe,0xff,
                            0x8b,0xcb,0xe8,0x1a,0x67,0,0,0x8d,0x83,0x80,0x0a,0,0,0x8b,0xc8,0xe8,0x1d,0x31,0,0};
    Check(!memcmp(At(0x57F070), source, sizeof source), "prep prefix and native continuation");
    Check(Get<U>(At(0x132BA04), 0xE4) == Addr(At(0x5CCF00)) && Get<U>(At(0x132BA04), 0xE0) == Addr(At(0x5CCF10)), "member getter pair");
    Check(Get<U>(At(0x1312328), 0) == Addr(At(0x462CB0)) && Get<U>(At(0x13121C8), 0) == Addr(At(0x461180)) &&
          Get<U>(At(0x13122D4), 0) == Addr(At(0x447880)), "command slots");
    Check(!memcmp(At(0x462CB0), "\x32\xc0\xc3", 3) && !memcmp(At(0x461180), "\x33\xc0\xc3", 3) &&
          !memcmp(At(0x447880), "\xb0\x01\xc3", 3), "constant AL returns");
    U bindings[KNTWR_BIND_COUNT], detail = 0;
    for (auto& binding : bindings) binding = Addr(&UnexpectedBinding);
    bindings[KNTWR_BIND_ARMY_BOUNDS] = kntwr_army_bounds::Bind(delta);
    kntwr_army_regroup::Bind(delta, bindings, [] { return ownerEpoch; });
    regroupEntry = bindings[KNTWR_BIND_ARMY_REGROUP];
    discoveryEntry = bindings[KNTWR_BIND_ARMY_REGROUP_DISCOVERY];
    for (U va : {0x57F081u, 0x57F086u, 0x462CB0u, 0x461180u}) {
        *At(va) ^= 1;
        const U rejected = kntwr_build_clones(Addr(image), bindings, &clones, &detail);
        *At(va) ^= 1;
        Check(rejected && !clones.allocation, "changed prep source, continuation or false leaf prevents publication");
    }
    const U rc = kntwr_build_clones(Addr(image), bindings, &clones, &detail);
    if (rc) fprintf(stderr, "clone emitter rc=%u detail=%08X\n", rc, detail);
    Check(!rc, "emit authenticated production prefix");
    kntwr_army_regroup::Configure(clones.entries[KNTWR_CLONE_ARMY_REGROUP]);
    return reinterpret_cast<B*>(clones.entries[KNTWR_CLONE_ARMY_PREP_BOUNDS]);
}

constexpr U kMax = 790;
struct Member { B data[0x660]; };
struct Event { U receiver, unit, state; };
struct Scene {
    alignas(16) B unit[0x1000], form[0x3000], extra[0x1000], root[0x1000], model[0x1000], side[0x3000];
    B dispatcher[2][0x1000], eventVt[12], commandVt[0x38];
    U list[kMax], avg370, avg374, eventCount;
    Event events[4];
    bool mutate;
    B* Man(U i) { return reinterpret_cast<B*>(list[i]); }
    void Init(Member* pool, const U* order, U n);
};
Scene* active;
void Record(void* receiver, B* unit) {
    auto& s = *active;
    Check(unit == s.unit && s.eventCount < 4, "callback unit and multiplicity");
    s.events[s.eventCount++] = {Addr(receiver), Addr(unit), Get<U>(unit, 0xAA0)};
}
void __fastcall Notify(void* receiver, void*, B** argument) {
    Record(receiver, *argument);
    auto& s = *active;
    if (s.mutate) {
        Put(s.unit, 0xAA0, 3u);
        Put(s.model, 0x94, Addr(s.dispatcher[1]));
    }
}
B __fastcall Command(B* command) {
    Record(command, active->unit);
    ++command[4];
    Put(active->unit, 0xC2C, 4u);
    return 0;
}
void Scene::Init(Member* pool, const U* order, U n) {
    memset(this, 0, sizeof *this);
    Put(root, 8, Addr(model)); Put(root, 0xD8, Addr(side));
    Put(model, 0, Addr(root)); Put(model, 0xB0, Addr(side)); Put(model, 0xDC, Addr(side + 0x100));
    Put(side, 0, Addr(root)); Put(side, 0x14, 2u); side[0x73] = 1;
    Put(model, 0x84, -50.f); Put(model, 0x88, -30.f); Put(model, 0x8C, 50.f); Put(model, 0x90, 30.f);
    Put(model, 0x94, Addr(dispatcher[0])); Put(eventVt, 8, Addr(&Notify)); Put(commandVt, 0x34, Addr(&Command));
    for (auto& d : dispatcher) for (U off : {0x608u, 0xA40u, 0xAB8u}) Put(d, off, Addr(eventVt));
    // Non-planner cadence (identity % 5 != model tick % 5), nonempty active formation.
    Put(unit, 4, 1u); Put(unit, 0x10, Addr(At(0x13212EC)));
    for (U off : {0x14u, 0x1ECu, 0xC00u, 0xC78u}) Put(unit, off, Addr(root));
    Put(unit, 0x2C, Addr(extra + 0x100)); Put(extra, 0x11C, 2u);
    Put(unit, 0xA80, Addr(unit)); Put(unit, 0xA94, Addr(extra + 0x900)); Put(unit, 0xA98, 64u);
    Put(unit, 0xAA0, 1u); Put(unit, 0xC04, Addr(unit)); Put(unit, 0xC7C, Addr(extra + 0x700));
    Put(unit, 0xC3C, Addr(unit + 0xC44)); Put(unit, 0xC40, Addr(unit + 0xC44));
    Put(unit, 0xCF0, Addr(extra + 0x500)); Put(unit, 0xD04, Addr(extra + 0x600));
    Put(unit, 0xCEC, 8u); Put(unit, 0xD00, 8u);
    Put(unit, 0xACC, 1u); Put(unit, 0xAD0, Addr(extra)); Put(extra, 0, Addr(form)); Put(unit, 0xADC, Addr(form));
    Put(form, 0, Addr(At(0x13211D8))); Put(form, 0x510, Addr(unit));
    Put(form, 0x628, Addr(form + 0x528)); Put(form, 0x528, Addr(At(0x1333AA8)));
    Put(form, 0x530, 2.4f); Put(form, 0x538, 2.4f); Put(form, 0x650, 8.f);
    Put(form, 0x62C, Addr(root)); Put(form, 0x630, Addr(extra + 0x200)); form[0x278D] = 1;
    Put(form, 0x14, kMax); Put(form, 0x18, n ? n : 1u); Put(form, 0x1C, Addr(list));
    Put(unit, 0x2C8, kMax); Put(unit, 0x2CC, n); Put(unit, 0x2D0, Addr(list));
    Put(unit, 0xC74, 0xA5u); Put(unit, 0xC70, 0x5Au);
    for (U i = 0; i < (n ? n : 1); ++i) {
        B* m = pool[order ? order[i] : i].data;
        list[i] = Addr(m);
        Put(m, 0, Addr(At(0x132BA04)));
        Put(m, 0x48, float(i % 75) - 37.f); Put(m, 0x50, float(i % 45) - 22.f); Put(m, 0x58, 0.5f);
        const U a = 13 + i % 29, b = 200 + (i * 7) % 83;
        Put(m, 0x370, a); Put(m, 0x374, b); avg370 += a; avg374 += b;
    }
    if (n) { avg370 /= n; avg374 /= n; }
}

unsigned short Cw() {
    unsigned short value;
    __asm fnstcw value
    return value;
}
void SetCw(unsigned short value) { __asm fldcw value }
unsigned short Sw() {
    unsigned short value;
    __asm fnstsw value
    return value;
}
__declspec(noinline) U Invoke(U target, B* unit) {
    U stackBefore, stackAfter, frameBefore, frameAfter, result, bxAfter, siAfter, diAfter;
    __asm {
        mov stackBefore, esp
        mov frameBefore, ebp
        mov ebx, 12345678h
        mov esi, 23456789h
        mov edi, 3456789ah
        mov ecx, unit
        call target
        mov result, eax
        mov stackAfter, esp
        mov esp, stackBefore
        mov frameAfter, ebp
        mov bxAfter, ebx
        mov siAfter, esi
        mov diAfter, edi
    }
    Check(stackBefore == stackAfter && frameBefore == frameAfter && bxAfter == 0x12345678 &&
          siAfter == 0x23456789 && diAfter == 0x3456789A, "stack and callee-saved registers");
    return result;
}
void CheckFatigue(Scene& s) {
    const U n = Get<U>(s.unit, 0x2CC);
    const bool reset = Get<U>(s.unit, 0xAA0) == 0;
    Check(Get<U>(s.unit, 0xC74) == (reset || !n ? 0 : s.avg370) &&
          Get<U>(s.unit, 0xC70) == (reset ? 0 : n ? s.avg374 : 0x5A), "exact independent fatigue averages");
    if (reset) for (U i = 0; i < n; ++i)
        Check(Get<U>(s.Man(i), 0x370) == 0 && Get<U>(s.Man(i), 0x374) == 0, "state zero clears both member fields");
}
struct Trial {
    Scene s, initial, expected;
    std::array<Member, kMax> pool{}, original{}, finalPool{};
    void Start(const char* label, U n = 750) {
        phase = label;
        active = &s;
        s.Init(pool.data(), nullptr, n);
    }
    void Outside(U i) { Put(s.Man(i), 0x50, 30.f); }
    void Queue(U slot, U index = 0) {
        Put(s.unit, 0x930, 1u); Put(s.unit, 0x934, index);
        Put(s.unit, 0x398 + index * 0x90, slot ? Addr(At(slot - 0x34)) : Addr(s.commandVt));
    }
    void Compare(B* prefix, bool admit, U state, std::initializer_list<U> events = {},
                 U mxcsr = 0x1F84, unsigned short cw = 0x027F, bool precision = false) {
        initial = s; original = pool;
        for (bool full : {false, true}) {
            U nativeReturn = 0, nativeFlags = 0;
            for (bool candidate : {false, true}) {
                s = initial; pool = original;
                skipped = forwarded = 0;
                const U target = candidate ? (full ? Addr(prefix) : Addr(&kntwr_army_bounds::BoundsGate)) : Addr(At(full ? 0x57F070 : 0x5857A0));
                // Test setup only. The gate never writes either control register or sticky flags.
                SetCw(cw); _mm_setcsr(mxcsr);
                const auto before = Sw();
                const U result = Invoke(target, s.unit);
                const U after = _mm_getcsr();
                const auto status = Sw();
                Check(Cw() == cw && (before & 0x3800) == (status & 0x3800) && (after & ~63u) == (mxcsr & ~63u) &&
                      (after & mxcsr & 63) == (mxcsr & 63), "FP controls, x87 TOP, existing SSE sticky flags");
                SetCw(0x027F); _mm_setcsr(0x1F80);
                Check(skipped == U(candidate && admit) && forwarded == U(candidate && !admit), "one skip or one original call");
                Check(Get<U>(s.unit, 0xAA0) == state && s.eventCount == events.size(), "native state and callback count");
                U i = 0;
                for (U code : events) {
                    const auto& ev = s.events[i++];
                    const U receiver = code == 0 ? Addr(s.unit + 0x398) : Addr(s.dispatcher[code >> 12] + (code & 0xFFF));
                    const U seen = code == 0 ? 1 : code == 0xA40 ? 0 : code == 0x1AB8 ? 3 : 2;
                    Check(ev.receiver == receiver && ev.unit == Addr(s.unit) && ev.state == seen, "callback receiver, order, argument and visible state");
                }
                if (full) CheckFatigue(s);
                if (!candidate) {
                    expected = s; finalPool = pool; nativeReturn = result; nativeFlags = after;
                } else {
                    Check(!memcmp(&expected, &s, sizeof s) && !memcmp(finalPool.data(), pool.data(), sizeof pool), "entire scene and members");
                    Check(!full || result == nativeReturn, "whole prep caller return");
                    Check(admit ? !(after & ~nativeFlags) : after == nativeFlags, "no new sticky differences on fallback or introduced by guard");
                    if (!full && precision) Check((nativeFlags & 32) && !(after & 32), "masked precision difference witnessed");
                }
            }
        }
    }
};
void Cases(B* prefix) {
    auto trial = std::make_unique<Trial>();
    auto& t = *trial; auto& s = t.s;
    t.Start("inside", 790); t.Compare(prefix, true, 1);
    t.Start("exact edge"); Put(s.Man(749), 0x48, -49.5f); Put(s.Man(749), 0x50, 29.5f); t.Compare(prefix, true, 1);
    t.Start("masked precision"); Put(s.Man(0), 0x58, 0.1f); t.Compare(prefix, true, 1, {}, 0x1F84, 0x027F, true);
    for (U i : {0u, 749u}) {
        t.Start(i ? "last outside" : "first outside"); t.Outside(i); t.Compare(prefix, true, 1);
    }
    t.Start("empty", 0); t.Compare(prefix, false, 1);
    t.Start("empty zero", 0); Put(s.unit, 0xAA0, 0u); t.Compare(prefix, false, 1, {0xA40});
    t.Start("inside zero mutated"); Put(s.unit, 0xAA0, 0u); s.mutate = true; t.Compare(prefix, false, 1, {0xA40});
    t.Start("outside zero"); Put(s.unit, 0xAA0, 0u); t.Outside(749); t.Compare(prefix, false, 0);
    for (U state : {2u, 3u}) {
        t.Start("other state"); Put(s.unit, 0xAA0, state); t.Outside(0); t.Compare(prefix, false, state);
    }
    for (U mode : {0u, 1u, 2u, 3u, 4u, 5u}) for (U flag : {0u, 1u}) {
        t.Start("mode and manager"); Put(s.unit, 0xC2C, mode); s.side[0x2704] = B(flag); t.Outside(749);
        if (mode == 4 || (flag && (mode == 2 || mode == 3))) t.Compare(prefix, false, 2, {0x608, 0xAB8});
        else t.Compare(prefix, true, 1);
    }
    t.Start("command false AL"); t.Queue(0x1312328, 9); t.Outside(749); t.Compare(prefix, true, 1);
    t.Start("command false EAX"); t.Queue(0x13121C8); t.Outside(0); t.Compare(prefix, true, 1);
    t.Start("command true"); t.Queue(0x13122D4); t.Outside(0); t.Compare(prefix, false, 2, {0x608, 0xAB8});
    t.Start("command and event mutation"); t.Queue(0); t.Outside(749); s.mutate = true;
    t.Compare(prefix, false, 3, {0, 0x608, 0x1AB8});
    t.Start("no speculative callback"); t.Queue(0); t.Compare(prefix, false, 1);
    t.Start("bad queue count"); t.Queue(0x1312328); Put(s.unit, 0x930, 11u); t.Outside(0); t.Compare(prefix, false, 1);
    t.Start("bad queue index"); t.Queue(0x1312328); Put(s.unit, 0x934, 10u); t.Compare(prefix, false, 1);
    t.Start("bad capacity"); Put(s.unit, 0x2C8, 749u); t.Compare(prefix, false, 1);
    t.Start("wrapped capacity"); Put(s.unit, 0x2C8, UINT32_MAX); t.Compare(prefix, false, 1);
    for (U bad : {0x7F800001u, 0x7F800000u, 0x42800000u}) {
        t.Start("nonfinite or inverted bounds"); Put(s.model, 0x84, bad); t.Compare(prefix, false, 1);
    }
    for (U csr : {0x3F84u, 0x9F84u, 0x1D80u}) {
        t.Start("noncanonical MXCSR"); t.Compare(prefix, false, 1, {}, csr);
    }
    for (unsigned short cw : std::array<unsigned short, 2>{0x037F, 0x027B}) {
        t.Start("noncanonical x87"); t.Compare(prefix, false, 1, {}, 0x1F84, cw);
    }
    // Invalid pointer ranges are guard-only: native dereferences them by contract.
    for (U list : {0u, 0xFFFFFFFCu}) {
        t.Start("unusable list"); Put(s.unit, 0x2D0, list);
        Check(!kntwr_army_bounds::CanSkip(s.unit, delta), "invalid member span rejected");
    }
}

void Benchmark(B* prefix) {
    constexpr U units = 156, rounds = 10;
    constexpr U members = units * 770;
    std::vector<Member> pool(members);
    std::vector<U> order(members);
    U seed = 1;
    for (U i = 0; i < members; ++i) {
        seed = seed * 1664525u + 1013904223u;
        const U j = U((uint64_t(seed) * (i + 1)) >> 32);
        order[i] = order[j]; order[j] = i;
    }
    std::vector<Scene> scenes(units), cold(units), reference(units);
    LARGE_INTEGER frequency;
    Check(QueryPerformanceFrequency(&frequency) != 0, "clock frequency");
    for (const char* label : {"inside", "last-outside", "first-outside", "rejected-mode4-inside"}) {
        phase = label;
        U next = 0;
        const bool reject = label[0] == 'r';
        for (U i = 0; i < units; ++i) {
            Scene& s = scenes[i];
            const U n = 750 + (i % 3) * 20;
            s.Init(pool.data(), order.data() + next, n); next += n;
            if (label[0] == 'l' || label[0] == 'f') Put(s.Man(label[0] == 'f' ? 0 : n - 1), 0x50, 30.f);
            if (reject) Put(s.unit, 0xC2C, 4u);
            if (i & 1) { Put(s.unit, 0x930, 1u); Put(s.unit, 0x398, Addr(At(0x1312328 - 0x34))); }
        }
        Check(next == members, "disjoint member set");
        cold = scenes;
        const auto pristine = pool;
        double times[2][rounds]{};
        for (U round = 0; round < rounds; ++round) for (U pass = 0; pass < 2; ++pass) {
            const U gated = pass ^ (round & 1);
            const Prep prep = reinterpret_cast<Prep>(gated ? prefix : At(0x57F070));
            memcpy(scenes.data(), cold.data(), units * sizeof(Scene));
            skipped = forwarded = 0;
            LARGE_INTEGER begin, end;
            QueryPerformanceCounter(&begin);
            for (auto& s : scenes) prep(s.unit);
            QueryPerformanceCounter(&end);
            times[gated][round] = 1000.0 * (end.QuadPart - begin.QuadPart) / frequency.QuadPart;
            Check(skipped == (gated && !reject ? units : 0) && forwarded == (gated && reject ? units : 0), "timed admission");
            for (auto& s : scenes) CheckFatigue(s);
            if (!round && !pass) reference = scenes;
            else Check(!memcmp(scenes.data(), reference.data(), units * sizeof(Scene)), "whole prep post-state across alternating pairs");
            // Stream both full arenas outside timing; no member gathering or cache priming in traversal order.
            Check(!memcmp(pool.data(), pristine.data(), sizeof(Member) * members), "timed member bytes unchanged");
        }
        double paired[rounds];
        for (U i = 0; i < rounds; ++i) paired[i] = times[0][i] - times[1][i];
        auto median = [](auto& data) {
            std::sort(std::begin(data), std::end(data));
            return (data[rounds / 2 - 1] + data[rounds / 2]) * 0.5;
        };
        printf("whole-prep scattered %s units=%u members=%u pairs=%u median_ms native=%.4f prefix=%.4f paired_saved=%.4f\n",
               label, units, members, rounds, median(times[0]), median(times[1]), median(paired));
    }
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 3 && !(argc == 4 && !strcmp(argv[3], "--bench"))) {
        fprintf(stderr, "usage: native_army_bounds_oracle Napoleon_patched.exe native-formation-angle-table-28252.bin [--bench]\n");
        return 2;
    }
    Map(argv[1]);
    const auto table = ReadPinned(argv[2], "405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581");
    memcpy(At(0x176CFF8), table.data(), table.size());
    *At(0x1459B00) = *At(0x1459DCC) = 1;
    B* prefix = MakePrefix();
    const auto originalCw = Cw();
    const U originalMxcsr = _mm_getcsr();
    const U hostTls = __readfsdword(0x2C);
    {
        Tls tls;
        Cases(prefix);
        active = nullptr;
        if (argc == 4) Benchmark(prefix);
        phase = "teardown";
        Check(__readfsdword(0x2C) == Addr(tls.slots) && tls.slots[512] == Addr(tls.block) &&
              tls.previous == hostTls, "mapped TLS intact");
    }
    Check(__readfsdword(0x2C) == hostTls, "host TLS restored");
    SetCw(originalCw); _mm_setcsr(originalMxcsr);
    kntwr_army_regroup::Stop();
    Check(VirtualFree(clones.allocation, 0, MEM_RELEASE) != 0, "release clone arena");
    Check(VirtualFree(image, 0, MEM_RELEASE) != 0, "release image");
    printf("native_army_bounds_oracle: PASS (%u checks)\n", checks);
    return 0;
}
