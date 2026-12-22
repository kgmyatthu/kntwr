// Private x86 image: exercise the predicate and its stock morale caller, including native list insertion.
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "army/kntwr_army_loss.h"
#include "kntwr_runtime.h"
#include "native_image_relocation.h"

extern "C" unsigned long _tls_index;
namespace {
namespace hook = kntwr_army_loss;
using U = uint32_t;
using B = uint8_t;
static_assert(sizeof(void*) == 4);
__declspec(thread) volatile U tlsPad[4];
U delta;
const char* scenario = "image";
void Check(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr, "army loss [%s]: %s\n", scenario, why); std::exit(1); }
}
template<class T> U Addr(T p) { return reinterpret_cast<U>(p); }
U At(U va) { return va + delta; }
U& Global(U va) { return *reinterpret_cast<U*>(At(va)); }

void Map(const char* path) {
    FILE* f = std::fopen(path, "rb");
    Check(f && !std::fseek(f, 0, SEEK_END), "open executable");
    const long n = std::ftell(f);
    Check(n > 0 && n < 256 * 1024 * 1024, "file size");
    std::rewind(f);
    std::vector<B> file(static_cast<size_t>(n));
    Check(std::fread(file.data(), 1, file.size(), f) == file.size(), "read image");
    std::fclose(f);
    BCRYPT_ALG_HANDLE alg{};
    B hash[32]; char hex[65];
    Check(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) &&
          !BCryptHash(alg, nullptr, 0, file.data(), U(n), hash, sizeof hash), "hash image");
    BCryptCloseAlgorithmProvider(alg, 0);
    for (U i = 0; i < 32; ++i) std::sprintf(hex + 2*i, "%02x", hash[i]);
    Check(!std::strcmp(hex, KNTWR_IMAGE_SHA256) || !std::strcmp(hex, KNTWR_STOCK_IMAGE_SHA256), "image identity");
    const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(file.data() + dos->e_lfanew);
    const auto& pe = nt->OptionalHeader;
    auto image = static_cast<B*>(VirtualAlloc(nullptr, pe.SizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    Check(image && pe.ImageBase == 0x400000, "private mapping");
    delta = Addr(image) - pe.ImageBase;
    std::memcpy(image, file.data(), pe.SizeOfHeaders);
    auto s = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++s)
        std::memcpy(image + s->VirtualAddress, file.data() + s->PointerToRawData,
                    std::min(s->SizeOfRawData, s->Misc.VirtualSize));
    Check(RelocateNativeImage(image, pe.SizeOfImage, nt, delta), "PE relocations");
    Check(FlushInstructionCache(GetCurrentProcess(), image, pe.SizeOfImage) != 0, "publish code");

    // 54E3C0 allocates effect nodes through 446C50. Use the image's heap provider without game startup.
    tlsPad[0] = 0;
    Global(0x1841BB8) = _tls_index;
    Global(0x1763C54) = 0x80000000u;
    Global(0x13071A4) = Addr(&HeapAlloc);
    using Provider = U (__thiscall*)(U, U, HANDLE);
    Global(0x1462CFC) = reinterpret_cast<Provider>(At(0xFF7C00))(At(0x1763A1C), 3, GetProcessHeap());
    reinterpret_cast<void (__cdecl*)(U)>(At(0xFF8890))(1);
}

// The stock LTCG caller may keep XMM3..7 live. Only AL is the predicate result.
__declspec(noinline) U Probe(U entry, U controller, const B* seed, B* saved) {
    U result, spBefore, spAfter, bpBefore, bpAfter, bxAfter, siAfter, diAfter, mx, mxAfter;
    U markedMx = 0x1F81; // masked exception sticky bit, round to nearest
    unsigned short status, statusAfter, cw, cwAfter;
    unsigned short markedCw = 0x037F;
    float top, next;
    __asm {
        mov eax, seed
        movups xmm3, [eax]
        movups xmm4, [eax + 16]
        movups xmm5, [eax + 32]
        movups xmm6, [eax + 48]
        movups xmm7, [eax + 64]
        mov ebx, 0x13579BDF
        mov esi, 0x2468ACE0
        mov edi, 0x0F1E2D3C
        mov spBefore, esp
        mov bpBefore, ebp
        stmxcsr mx
        fnstcw cw
        ldmxcsr markedMx
        fldcw markedCw
        fnstsw status
        fld1
        fldz
        mov ecx, controller
        mov edx, entry
        call edx
        movzx eax, al
        mov result, eax
        mov spAfter, esp
        mov bpAfter, ebp
        mov bxAfter, ebx
        mov siAfter, esi
        mov diAfter, edi
        fstp top
        fstp next
        fnstsw statusAfter
        fnstcw cwAfter
        stmxcsr mxAfter
        fldcw cw
        ldmxcsr mx
        mov eax, saved
        movups [eax], xmm3
        movups [eax + 16], xmm4
        movups [eax + 32], xmm5
        movups [eax + 48], xmm6
        movups [eax + 64], xmm7
    }
    Check(spBefore == spAfter && bpBefore == bpAfter && bxAfter == 0x13579BDF &&
          siAfter == 0x2468ACE0 && diAfter == 0x0F1E2D3C, "stack and nonvolatile registers");
    Check(top == 0 && next == 1 && !((status ^ statusAfter) & 0x3800) && markedCw == cwAfter &&
          (mxAfter & ~0x3Eu) == markedMx, "FP stack, controls and existing MXCSR flags");
    Check(!std::memcmp(seed, saved, 80), "XMM3..7");
    return result;
}

struct Alliance {
    U prefix[0x10/4], index, pad[3], count, armies, rest[(0x60-0x28)/4];
    float initial, current;
};
struct Unit {
    U fields[0xBE8/4];
    float melee, ranged;
    U pad[4], controller[0x70/4];
    void State(U grade, U mode = 0) {
        controller[0x28/4] = grade;
        controller[0x2C/4] = mode;
    }
};
static_assert(offsetof(Unit, controller) == 0xC00);
struct Battle {
    U root[3]{}, model[0xB4/4]{}, manager[0x2708/4]{};
    Alliance sides[3]{};
    U slots[3]{}, armies[3]{}, army[3][0x228/4]{}, members[3][2]{};
    Unit unit[3][2]{};
    Battle() {
        hook::ResetSnapshot();
        root[2] = Addr(model); model[0xB0/4] = Addr(manager);
        manager[0x14/4] = 2; manager[0x84/4] = 3; manager[0x88/4] = Addr(slots);
        manager[0x2704/4] = 1;
        for (U i = 0; i < 3; ++i) {
            slots[i] = Addr(&sides[i]);
            sides[i].index = i; sides[i].count = 1; sides[i].armies = Addr(&armies[i]);
            armies[i] = Addr(army[i]); army[i][0xD8/4] = slots[i];
            army[i][0xF0/4] = 2; army[i][0xF4/4] = Addr(members[i]);
            for (U j = 0; j < 2; ++j) {
                auto& u = unit[i][j];
                members[i][j] = Addr(&u); u.fields[0x1EC/4] = armies[i];
                u.controller[0] = Addr(root); u.controller[1] = Addr(&u);
                u.State(2);
            }
        }
    }
    void Set(U side, float initial, float main, float extra = 0, U grade = 2, U mode = 0) {
        sides[side].initial = initial;
        sides[side].current = main + extra;
        unit[side][0].melee = unit[side][0].ranged = main * .5f;
        unit[side][1].melee = extra * .25f;
        unit[side][1].ranged = extra * .75f;
        unit[side][1].State(grade, mode);
    }
    bool Lost(U side) {
        return reinterpret_cast<bool (__thiscall*)(U)>(At(0x532000))(Addr(unit[side][0].controller));
    }
    struct Scores { B pairs[3][3][8]; };
    Scores ReadScores() const {
        Scores result;
        for (U i = 0; i < 3; ++i) {
            std::memcpy(result.pairs[i][0], &sides[i].initial, 8);
            for (U j = 0; j < 2; ++j)
                std::memcpy(result.pairs[i][j+1], &unit[i][j].melee, 8);
        }
        return result;
    }
    void Unchanged(const Scores& before) const {
        const auto after = ReadScores();
        Check(!std::memcmp(&before, &after, sizeof before), "all unit and alliance strength bytes preserved");
    }
};
struct Effect { Effect *prev, *next; U id; int rank, value; };
struct Case {
    const char* name;
    float initial, own, first, second, enemyInitial;
    bool stock, installed;
    float ownExtra = 0, enemyExtra = 0;
    U grade = 2, mode = 0;
    bool routingEnabled = true;
};
const Case cases[] = {
    {"both equal",        100, 20, 60, 0, 100, false, true},
    {"scaled threshold",  250, 50, 80, 70, 200, false, true},
    {"smaller start",      50, 11, 40, 0, 100, false, false},
    {"below 20%",         100, std::nextafter(20.f, 0.f), 60, 0, 100, false, true},
    {"above 20% only",    100, std::nextafter(20.f, 21.f), 90, 0, 100, false, false},
    {"below 3x only",     100, 20, std::nextafter(60.f, 0.f), 0, 100, false, false},
    {"above 3x",          100, 20, std::nextafter(60.f, 61.f), 0, 100, false, true},
    {"sum opponents",     100, 20, 29, 31, 100, false, true},
    {"exclude own",       100, 20, 29, 30, 100, false, false},
    {"enemy starts high", 100, 20, 29, 31, 4000, false, true},
    {"enemy starts zero", 100, 20, 29, 31, 0, false, true},
    {"fraction not 3x",   100, 10, 20, 0, 20, true, false},
    {"unchanged loss",    100, 10, 80, 0, 100, true, true},
    {"both exhausted",    100, 0, 0, 0, 100, true, true},
    {"zero starts",         0, 0, 0, 0, 0, true, true},
    {"zero own initial",    0, 4, 9, 3, 100, true, true},
    {"zero initial <3x",    0, 4, 9, 2, 100, true, false},
    {"wavering still counts", 100, 20, 70, 20, 100, false, false, 10, 0, 5},
    {"broken own",            100, 20, 70, 20, 100, false, true,  10, 0, 6},
    {"shattered own",         100, 20, 40, 20, 100, false, true,  10, 0, 7},
    {"broken opponent",       100, 20, 39, 20, 100, false, false, 0, 10, 6},
    {"shattered opponent",    100, 20, 39, 20, 100, false, false, 0, 10, 7},
    {"mode 1 still counts",   100, 20, 40, 20, 100, false, false, 10, 0, 2, 1},
    {"routing own",           100, 20, 40, 20, 100, false, true,  10, 0, 2, 2},
    {"mode 3 own",            100, 20, 40, 20, 100, false, true,  10, 0, 2, 3},
    {"routing opponent",      100, 20, 39, 20, 100, false, false, 0, 10, 2, 2},
    {"mode 3 opponent",       100, 20, 39, 20, 100, false, false, 0, 10, 2, 3},
    {"routing disabled",      100, 20, 40, 20, 100, false, false, 10, 0, 2, 2, false},
    {"mode 3 disabled",       100, 20, 39, 20, 100, false, true,  0, 10, 2, 3, false},
    {"broken even disabled",  100, 20, 40, 20, 100, false, true,  10, 0, 6, 2, false},
};

void Exercise(bool installed) {
    Battle b;
    int db[0x1270/4]{};
    db[(0x1210+0x5C)/4] = 2; // unrelated effect 0x15 from the full caller
    B seed[80], out[80];
    for (U i = 0; i < sizeof seed; ++i) seed[i] = B(0xA5 ^ (37*i));
    for (U own = 0; own < 3; ++own) {
        U* controller = b.unit[own][0].controller;
        controller[0x6C/4] = Addr(db);
        for (U human : {0u, 1u}) {
            b.army[own][0x224/4] = human;
            const int penalty = human ? -137 : -20;
            db[(0x11B0+0x5C)/4] = penalty;
            for (const auto& c : cases) {
                scenario = c.name;
                ++b.model[0x58/4];
                b.manager[0x2704/4] = c.routingEnabled;
                b.Set(own, c.initial, c.own, c.ownExtra, c.grade, c.mode);
                b.Set((own+1)%3, c.enemyInitial, c.first, c.enemyExtra, c.grade, c.mode);
                b.Set((own+2)%3, 0, c.second);
                const auto before = b.ReadScores();
                const bool expected = installed ? c.installed : c.stock;
                Check(Probe(At(0x532000), Addr(controller), seed, out) == U(expected), installed ? "installed AL" : "stock AL");
                b.Unchanged(before);

                Effect end{};
                controller[0x3C/4] = controller[0x40/4] = Addr(&end);
                reinterpret_cast<void (__thiscall*)(U)>(At(0x53BC70))(Addr(controller));
                b.Unchanged(before);
                auto node = reinterpret_cast<Effect*>(controller[0x3C/4]);
                Check(node != &end && !node->prev, "native effect list head");
                if (expected) {
                    Check(node->id == 0x13 && node->value == penalty && node->rank == -2*penalty, "native DB penalty and order");
                    auto next = node->next;
                    Check(next->prev == node, "native penalty linkage");
                    Check(HeapFree(GetProcessHeap(), 0, node) != 0, "free penalty node");
                    node = next;
                }
                Check(node->id == 0x15 && node->value == 2 && node->next == &end && end.prev == node, "only the baseline effect remains");
                Check(HeapFree(GetProcessHeap(), 0, node) != 0, "native baseline node");
            }
        }
    }
}

void Snapshot() {
    scenario = "snapshot";
    Battle b;
    b.Set(0, 100, 20, 10, 6);
    b.Set(1, 200, 36, 4);
    b.Set(2, 100, 20);
    // The last four points needed for either opponent's 3x test belong to a second army.
    U ally[0x228/4]{}, armies[] = {Addr(b.army[1]), Addr(ally)};
    b.sides[1].count = 2; b.sides[1].armies = Addr(armies);
    b.army[1][0xF0/4] = 1;
    ally[0xD8/4] = b.slots[1]; ally[0xF0/4] = 1; ally[0xF4/4] = Addr(&b.members[1][1]);
    b.unit[1][1].fields[0x1EC/4] = Addr(ally);
    const auto before = b.ReadScores();
    for (U first : {0u, 2u}) {
        ++b.model[0x58/4];
        Check(b.Lost(first), "all armies counted on the first check");
        b.unit[1][1].State(6);
        Check(b.Lost(2-first) && b.Lost(first), "a later break cannot affect either side this tick");
        ++b.model[0x58/4];
        Check(!b.Lost(0) && !b.Lost(2), "next tick excludes the newly broken opponent");
        b.unit[1][1].State(2);
        Check(!b.Lost(2) && !b.Lost(0), "rally does not change the frozen opponent total");
    }
    ++b.model[0x58/4];
    Check(b.Lost(0) && b.Lost(2), "rallied opponent contributes again");
    b.unit[0][1].State(2);
    Check(b.Lost(0), "own rally is also frozen");
    b.model[0x58/4] = 0;
    Check(!b.Lost(0), "tick rewind includes the rallied unit");
    U nextModel[0xB4/4]{};
    nextModel[0xB0/4] = Addr(b.manager);
    b.root[2] = Addr(nextModel);
    b.unit[0][1].State(6);
    Check(b.Lost(0), "different model at the same tick and manager");
    U nextManager[0x2708/4];
    std::memcpy(nextManager, b.manager, sizeof nextManager);
    nextModel[0xB0/4] = Addr(nextManager);
    b.unit[0][1].State(2);
    Check(!b.Lost(0), "different manager at the same tick and model");
    b.Unchanged(before);

    scenario = "setup";
    b.unit[0][1].State(6);
    for (U phase : {0u, 1u}) {
        nextManager[0x14/4] = phase;
        b.sides[0].current = 30;
        Check(!b.Lost(0), "setup retains the native current including extra roster contributions");
        b.sides[0].current = 20;
        Check(b.Lost(0), "setup follows another native refresh at the same tick");
        b.sides[0].current = 30;
    }
    nextManager[0x14/4] = 2;
    Check(b.Lost(0), "live re-entry at the same tick re-filters the roster");
    b.Unchanged(before);
}

// Hold the helper on a real roster read, outside the thunk's protected EIP range.
U* guardedRoster;
HANDLE entered, releaseRead;
LONG CALLBACK RosterRead(EXCEPTION_POINTERS* fault) {
    auto r = fault->ExceptionRecord;
    if (r->ExceptionCode != STATUS_GUARD_PAGE_VIOLATION || r->NumberParameters < 2 ||
        r->ExceptionInformation[1] != Addr(guardedRoster)) return EXCEPTION_CONTINUE_SEARCH;
    SetEvent(entered);
    return WaitForSingleObject(releaseRead, 5000) == WAIT_OBJECT_0 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
DWORD WINAPI ReadOnPeer(void* battle) { return static_cast<Battle*>(battle)->Lost(0); }
void Drain(U base, B* entry) {
    scenario = "remove in flight";
    Battle b;
    b.Set(0, 100, 20, 10, 6); b.Set(1, 100, 60);
    guardedRoster = static_cast<U*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    releaseRead = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    auto handler = AddVectoredExceptionHandler(1, RosterRead);
    Check(guardedRoster && entered && releaseRead && handler, "create roster read rendezvous");
    std::memcpy(guardedRoster, b.members[1], sizeof b.members[1]);
    b.army[1][0xF4/4] = Addr(guardedRoster);
    DWORD old;
    Check(VirtualProtect(guardedRoster, 4096, PAGE_READWRITE | PAGE_GUARD, &old) != 0, "arm read guard");
    auto peer = CreateThread(nullptr, 0, ReadOnPeer, &b, CREATE_SUSPENDED, nullptr);
    CONTEXT saved{}; saved.ContextFlags = CONTEXT_CONTROL;
    Check(peer && GetThreadContext(peer, &saved), "save peer context");
    CONTEXT parked = saved;
    U displacement;
    std::memcpy(&displacement, entry + 1, 4);
    parked.Eip = Addr(entry) + 5 + displacement;
    Check(SetThreadContext(peer, &parked) && !hook::Remove() && hook::MatchesInstalled(base),
          "retain the entry with a peer at thunk entry before counting");
    Check(SetThreadContext(peer, &saved) && ResumeThread(peer) == 1 &&
          WaitForSingleObject(entered, 5000) == WAIT_OBJECT_0, "peer inside live strength helper");
    Check(!hook::Remove() && hook::MatchesInstalled(base), "retain the entry while the helper is in flight");
    DWORD result;
    Check(SetEvent(releaseRead) && WaitForSingleObject(peer, 5000) == WAIT_OBJECT_0 &&
          GetExitCodeThread(peer, &result) && result == 1, "normal predicate return after a refused removal");
    RemoveVectoredExceptionHandler(handler);
    CloseHandle(peer); CloseHandle(entered); CloseHandle(releaseRead);
    VirtualFree(guardedRoster, 0, MEM_RELEASE);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::fprintf(stderr, "usage: native_army_loss_oracle <Napoleon.exe>\n"); return 2; }
    Map(argv[1]);
    const U base = At(0x400000);
    auto entry = reinterpret_cast<B*>(At(0x532000));
    B original[10]; std::memcpy(original, entry, sizeof original);
    Exercise(false);
    scenario = "foreign entry";
    for (U offset : {2u, 9u}) {
        entry[offset] ^= 1;
        Check(!hook::Install(base) && !hook::Installed(), "reject changed stock instruction");
        entry[offset] ^= 1;
        Check(!std::memcmp(original, entry, sizeof original), "refused install wrote nothing");
    }
    for (U cycle = 0; cycle < 2; ++cycle) {
        scenario = "install";
        Check(hook::Install(base) && hook::MatchesInstalled(base), "install on authenticated entry");
        Exercise(true);
        Snapshot();
        Drain(base, entry);
        scenario = "removal";
        entry[2] ^= 1;
        const B foreign = entry[2];
        Check(!hook::MatchesInstalled(base) && !hook::Remove() && hook::Installed() && entry[2] == foreign, "retain foreign patch");
        entry[2] ^= 1;
        Check(hook::Remove() && !hook::Installed() && !std::memcmp(original, entry, sizeof original), "restore stock entry");
        Exercise(false);
    }
    std::puts("native_army_loss_oracle: stock and installed predicate, ABI, morale effects and reinstall passed");
    return 0;
}
