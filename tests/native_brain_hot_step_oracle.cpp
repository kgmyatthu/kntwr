#define NOMINMAX
#include "brain2/native_brain_hot_step.h"
#include "support/native_image_relocation.h"

#include <windows.h>
#include <bcrypt.h>
#include <xmmintrin.h>

#include <array>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

extern "C" DWORD _tls_index;

namespace {

using U = uint32_t;
using B = uint8_t;
using W16 = uint16_t;

static B* image = nullptr;
static uintptr_t delta = 0;

inline void* At(U va) {
    return image + (va - 0x400000);
}

inline U A(const void* ptr) {
    return static_cast<U>(reinterpret_cast<uintptr_t>(ptr));
}

template <typename T>
inline T Get(const void* base, size_t offset) {
    T val{};
    std::memcpy(&val, static_cast<const B*>(base) + offset, sizeof(T));
    return val;
}

template <typename T>
inline void Put(void* base, size_t offset, const T& val) {
    std::memcpy(static_cast<B*>(base) + offset, &val, sizeof(T));
}

struct FpState {
    W16 x87_cw;
    W16 x87_sw;
    B x87_tag;
    U mxcsr;
};

inline FpState CaptureFp() {
    alignas(16) B snapshot[512];
    __asm {
        lea eax, snapshot
        fxsave [eax]
    }
    FpState s{};
    s.x87_cw = Get<W16>(snapshot, 0);
    s.x87_sw = Get<W16>(snapshot, 2);
    s.x87_tag = snapshot[4];
    s.mxcsr = Get<U>(snapshot, 24);
    return s;
}

inline void ResetFp() {
    __asm {
        fninit
        push 0x27F
        fldcw [esp]
        add esp, 4
    }
    _mm_setcsr(0x1F80);
}

inline void CompareFp(const FpState& expected, const FpState& actual, const char* label) {
    if (expected.x87_cw != actual.x87_cw || expected.x87_sw != actual.x87_sw ||
        expected.x87_tag != actual.x87_tag || expected.mxcsr != actual.mxcsr) {
        std::cerr << "[FAIL] FP mismatch in " << label
                  << ": CW exp=0x" << std::hex << expected.x87_cw
                  << " act=0x" << actual.x87_cw
                  << " SW exp=0x" << expected.x87_sw << " act=0x" << actual.x87_sw
                  << " TAG exp=0x" << static_cast<U>(expected.x87_tag)
                  << " act=0x" << static_cast<U>(actual.x87_tag)
                  << " MXCSR exp=0x" << expected.mxcsr
                  << " act=0x" << actual.mxcsr << std::dec << "\n";
        std::exit(1);
    }
}

const char* g_currentCase = "init";
const char* g_currentRunner = "setup";

LONG WINAPI VectoredHandler(EXCEPTION_POINTERS* ep) {
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        std::cerr << "[FAULT] Access violation in " << g_currentCase
                  << " runner=" << g_currentRunner
                  << " at address " << ep->ExceptionRecord->ExceptionAddress
                  << " target=" << reinterpret_cast<void*>(ep->ExceptionRecord->ExceptionInformation[1])
                  << "\n";
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

struct Event {
    U code;
    U value;
    U index;
};

struct Probe {
    U ecValues[8];
    U f0Values[8];
    U e8Values[8];
    U kindValues[8];
    U ecCount;
    U f0Count;
    U e8Count;
    U kindCount;
    U related;
    U driverValue;
    U followerResult;
    U eventCount;
    Event events[64];

    void Log(U code, U value, U index) {
        if (eventCount < 64) {
            events[eventCount++] = Event{code, value, index};
        }
    }
};

Probe* ProbeFromAgent(U soldier) {
    return *reinterpret_cast<Probe**>(soldier + 0x7F8);
}

B __fastcall Hook_VirtualEC(U soldier, void*) {
    Probe* p = ProbeFromAgent(soldier);
    const U idx = p->ecCount++;
    const U val = (idx < 8) ? p->ecValues[idx] : 0;
    p->Log(1, val, idx);
    return static_cast<B>(val);
}

B __fastcall Hook_VirtualF0(U soldier, void*) {
    Probe* p = ProbeFromAgent(soldier);
    const U idx = p->f0Count++;
    const U val = (idx < 8) ? p->f0Values[idx] : 0;
    p->Log(2, val, idx);
    return static_cast<B>(val);
}

B __fastcall Hook_VirtualE8(U soldier, void*) {
    Probe* p = ProbeFromAgent(soldier);
    const U idx = p->e8Count++;
    const U val = (idx < 8) ? p->e8Values[idx] : 0;
    p->Log(3, val, idx);
    return static_cast<B>(val);
}

void __fastcall Hook_Virtual108(U soldier, void*) {
    Probe* p = ProbeFromAgent(soldier);
    p->Log(4, 0, 0);
    reinterpret_cast<void(__thiscall*)(U)>(At(0x670F40))(soldier);
}

void __fastcall Hook_Virtual1A8(U soldier, void*, B* outEngaged) {
    Probe* p = ProbeFromAgent(soldier);
    p->Log(5, p->driverValue, 0);
    if (outEngaged) *outEngaged = static_cast<B>(p->driverValue);
}

U __fastcall Hook_VirtualA8(U soldier, void*) {
    Probe* p = ProbeFromAgent(soldier);
    p->Log(6, p->related, 0);
    return p->related;
}

U __fastcall Hook_VirtualKind(U related, void*) {
    Probe* p = *reinterpret_cast<Probe**>(related + 8);
    const U idx = p->kindCount++;
    const U val = (idx < 8) ? p->kindValues[idx] : 0;
    p->Log(7, val, idx);
    return val;
}

B __fastcall Hook_MountedF0(U mounted, void*) {
    Probe* p = *reinterpret_cast<Probe**>(mounted + 8);
    p->Log(8, 1, 0);
    return 1;
}

B __fastcall Hook_FollowerResult(U follower, void*) {
    Probe* p = *reinterpret_cast<Probe**>(follower + 8);
    p->Log(9, p->followerResult, 0);
    return static_cast<B>(p->followerResult);
}

B __fastcall Hook_HolderVirtual18(U holder, void*) {
    Probe* p = *reinterpret_cast<Probe**>(holder + 8);
    const U val = Get<U>(reinterpret_cast<void*>(holder), 0x0C);
    p->Log(10, val, 0);
    return static_cast<B>(val);
}

struct World {
    std::array<B, 0x28200> root{};
    std::array<B, 0x2C> environment{};
    std::array<B, 0x1000> model{};
    std::array<B, 0x100> terrain{};
    float terrainData[32]{};
    std::array<B, 0x40> query{};
    std::array<B, 0x40> collisionGrid{};
    std::array<B, 0x54> emptyRegions{};
    std::array<B, 0x10> boundsOwner{};
    std::array<B, 0x84> boundsBuffer{};
    std::array<B, 0x2800> manager{};
    std::array<B, 0x100> state{};
    std::array<B, 0x100> stateTable{};
    std::array<B, 0x100> stateEntry{};
    std::array<B, 0x100> animationOwner{};
    std::array<B, 0x1000> animation{};
    std::array<B, 0x1000> warmStats{};
    std::array<B, 0x1000> warmClasses{};
    std::array<U, 1> warmClassPointers{};
    std::array<B, 0x24> warmClassRow{};
    std::array<B, 0x100> nodeMethods{};
    std::array<B, 0x100> target{};
    std::array<B, 0x1000> group{};
    std::array<B, 0x100> holder{};
    std::array<U, 0x40> holderVt{};
    std::array<B, 0x40> related{};
    std::array<U, 0x80> relatedVt{};
    std::array<B, 0x600> followerData{};
    std::array<B, 0x40> followerObject{};
    std::array<U, 0x20> followerVt{};
    std::array<B, 0x800> mounted{};
    std::array<U, 0x80> mountedVt{};
    std::array<B, 0x100> clip{};
    std::array<B, 0x100> clipData{};
    std::array<std::array<B, 0x18>, 2> motionKeys{};
    std::array<U, 2> motionKeyPointers{};
    std::array<B, 0x800> animSet{};

    World() {
        InitStructure();
    }

    void InitStructure() {
        Put(root.data(), 0x08, A(model.data()));
        Put(root.data(), 0x2804C, A(animationOwner.data()));
        Put(root.data(), 0x281AC, A(environment.data()));
        Put(environment.data(), 0x28, static_cast<U>(1));

        Put(model.data(), 0x00, A(root.data()));
        Put(model.data(), 0x58, 100);
        Put(model.data(), 0x64, A(terrain.data()));
        Put(model.data(), 0x9C, A(terrain.data()));
        Put(model.data(), 0xB0, A(manager.data()));
        Put(model.data(), 0xB4, A(query.data()));
        Put(model.data(), 0xB8, A(collisionGrid.data()));
        Put(collisionGrid.data(), 0x38, A(boundsOwner.data()));
        Put(collisionGrid.data(), 0x3C, A(emptyRegions.data()));
        Put(boundsOwner.data(), 0x08, A(boundsBuffer.data()));
        Put(boundsBuffer.data(), 0x74, 1000.0f);
        Put(boundsBuffer.data(), 0x78, 1000.0f);
        Put(boundsBuffer.data(), 0x7C, 1001.0f);
        Put(boundsBuffer.data(), 0x80, 1001.0f);

        for (int i = 0; i < 32; ++i) terrainData[i] = 0.0f;
        Put(terrain.data(), 0x00, A(terrainData));
        Put(terrain.data(), 0x08, static_cast<U>(1));
        Put(terrain.data(), 0x10, static_cast<U>(1));
        Put(terrain.data(), 0x14, static_cast<U>(1));
        Put(terrain.data(), 0x1C, 1.0f);
        Put(terrain.data(), 0x20, 1.0f);
        Put(terrain.data(), 0x24, 1.0f);

        Put(query.data(), 0x00, A(root.data()));

        Put(manager.data(), 0x14, 0);
        Put(manager.data(), 0x198, A(state.data()));
        Put(state.data(), 0x10, A(stateTable.data()));
        Put(state.data(), 0x24, 0);
        Put(stateTable.data(), 0x00, A(stateEntry.data()));
        Put(stateEntry.data(), 0x10, 1);

        Put(animationOwner.data(), 0x10, A(animation.data()));
        Put(animation.data(), 0x6C0, A(warmStats.data()));
        Put(animation.data(), 0x2C0, A(warmClasses.data()));
        Put(warmClasses.data(), 0x0C, static_cast<U>(warmClassPointers.size()));
        Put(warmClasses.data(), 0x10, A(warmClassPointers.data()));
        warmClassPointers[0] = A(warmClassRow.data());
        Put(warmClassRow.data(), 0x20, static_cast<U>(3));

        for (size_t i = 0; i < warmStats.size(); i += 4) Put(warmStats.data(), i, 4);
        Put(warmStats.data(), 0x850 + 0x5C, 0);
        Put(warmStats.data(), 0xA90 + 0x5C, 100000);

        for (size_t i = 0; i < nodeMethods.size(); i += 4) Put(nodeMethods.data(), i, A(At(0x444B60)));
        Put(nodeMethods.data(), 0x20, A(At(0x462CB0)));

        group.fill(0);
        Put(group.data(), 0xC00, A(root.data()));
        Put(group.data(), 0x14, A(root.data()));
        Put(group.data(), 0xADC, A(followerData.data()));

        followerData.fill(0);
        Put(followerData.data(), 0x460, 1);
        Put(followerData.data(), 0x420, A(followerObject.data()));

        followerVt.fill(A(At(0x444B60)));
        followerVt[0x0C / 4] = A(reinterpret_cast<void*>(Hook_FollowerResult));
        Put(followerObject.data(), 0x00, A(followerVt.data()));

        holderVt.fill(A(At(0x444B60)));
        holderVt[0x18 / 4] = A(reinterpret_cast<void*>(Hook_HolderVirtual18));
        Put(holder.data(), 0x00, A(holderVt.data()));

        relatedVt.fill(A(At(0x444B60)));
        relatedVt[0x1B0 / 4] = A(reinterpret_cast<void*>(Hook_VirtualKind));
        Put(related.data(), 0x00, A(relatedVt.data()));

        std::memcpy(mountedVt.data(), At(0x1333714), sizeof(mountedVt));
        mountedVt[0xF0 / 4] = A(reinterpret_cast<void*>(Hook_MountedF0));
        Put(mounted.data(), 0x00, A(mountedVt.data()));

        clip.fill(0);
        Put(clip.data(), 0x1C, 0);
        Put(clip.data(), 0x44, A(clipData.data()));
        Put(clip.data(), 0x50, 100);

        clipData.fill(0);
        Put(clipData.data(), 0x44, static_cast<B>(0));
        Put(clipData.data(), 0x48, 1.0f);
        Put(clipData.data(), 0x88, static_cast<U>(2));
        Put(clipData.data(), 0x8C, A(motionKeyPointers.data()));
        for (U i = 0; i != 2; ++i) {
            motionKeyPointers[i] = A(motionKeys[i].data());
            Put(motionKeys[i].data(), 0x0C, 1.0f + 2.0f * i);
            Put(motionKeys[i].data(), 0x10, 0.0f);
            Put(motionKeys[i].data(), 0x14, 2.0f + 2.0f * i);
        }
        Put(clipData.data(), 0x4C, 0.5f);

        animSet.fill(0);
        for (int row = 0; row < 8; ++row) {
            Put(animSet.data(), row * 0x18 + 0x00, A(clip.data()));
            Put(animSet.data(), row * 0x18 + 0x14, 1);
        }
    }
};

struct Fixture {
    std::array<B, 0x800> agent{};
    std::array<U, 0x1C0 / 4> agentVtable{};
    std::array<B, 0x80> timer{};
    std::array<B, 0x40> slot{};
    std::array<B, 0x80> animDb{};
    std::array<U, 5> animDbHandle{};
    std::array<U, 8> animationSlots{};
    Probe probe{};
};

void InitFixture(Fixture& f, World& w) {
    f.agent.fill(0);
    f.probe = Probe{};

    std::memcpy(f.agentVtable.data(), At(0x1333714), sizeof(f.agentVtable));
    f.agentVtable[0xA8 / 4] = A(reinterpret_cast<void*>(Hook_VirtualA8));
    f.agentVtable[0xE8 / 4] = A(reinterpret_cast<void*>(Hook_VirtualE8));
    f.agentVtable[0xEC / 4] = A(reinterpret_cast<void*>(Hook_VirtualEC));
    f.agentVtable[0xF0 / 4] = A(reinterpret_cast<void*>(Hook_VirtualF0));
    f.agentVtable[0x108 / 4] = A(reinterpret_cast<void*>(Hook_Virtual108));
    f.agentVtable[0x1A8 / 4] = A(reinterpret_cast<void*>(Hook_Virtual1A8));

    Put(f.agent.data(), 0x00, A(f.agentVtable.data()));
    Put(f.agent.data(), 0x28, A(w.root.data()));
    Put(f.agent.data(), 0x2C, 1);
    Put(f.agent.data(), 0x30, static_cast<B>(1));
    Put(f.agent.data(), 0x34, 0x401);
    Put(f.agent.data(), 0x38, 0x800);
    Put(f.agent.data(), 0x3C, 0);
    Put(f.agent.data(), 0x48, 1.25f);
    Put(f.agent.data(), 0x4C, 0.5f);
    Put(f.agent.data(), 0x50, -0.75f);
    Put(f.agent.data(), 0x5C, static_cast<B>(0));
    Put(f.agent.data(), 0x64, static_cast<W16>(0x0100));
    Put(f.agent.data(), 0x6C, 1.0f);
    Put(f.agent.data(), 0xA0, static_cast<B>(1));
    Put(f.agent.data(), 0xA1, static_cast<B>(0));
    Put(f.agent.data(), 0xA4, 2.0f);
    Put(f.agent.data(), 0xB4, static_cast<B>(0));
    Put(f.agent.data(), 0xB5, static_cast<B>(0));
    Put(f.agent.data(), 0xD4, 0.5f);
    Put(f.agent.data(), 0xD8, -0.25f);
    Put(f.agent.data(), 0xDC, 0.75f);
    Put(f.agent.data(), 0xE0, static_cast<W16>(17));
    Put(f.agent.data(), 0xEC, static_cast<B>(0));
    Put(f.agent.data(), 0xF0, static_cast<B>(0));
    Put(f.agent.data(), 0xF2, static_cast<B>(0));
    Put(f.agent.data(), 0x114, static_cast<B>(0));
    Put(f.agent.data(), 0x115, static_cast<B>(0));
    Put(f.agent.data(), 0x118, 0);
    Put(f.agent.data(), 0x18C, 1);
    Put(f.agent.data(), 0x19C, 25);
    Put(f.agent.data(), 0x1A4, 0.75f);
    Put(f.agent.data(), 0x1B8, 0x0E);
    Put(f.agent.data(), 0x1BC, 0);
    Put(f.agent.data(), 0x1C0, 0);
    Put(f.agent.data(), 0x1D8, 3);
    Put(f.agent.data(), 0x1E0, 1);
    Put(f.agent.data(), 0x1E4, 0.25f);
    Put(f.agent.data(), 0x1EC, 0);
    Put(f.agent.data(), 0x1F0, 0);
    Put(f.agent.data(), 0x1F8, 0);
    Put(f.agent.data(), 0x218, A(f.animDbHandle.data()));
    Put(f.agent.data(), 0x220, 0);
    Put(f.agent.data(), 0x224, 0);
    Put(f.agent.data(), 0x228, A(f.agent.data()));
    Put(f.agent.data(), 0x22C, A(w.nodeMethods.data()));
    Put(f.agent.data(), 0x2CC, A(w.holder.data()));
    Put(f.agent.data(), 0x35C, static_cast<B>(1));
    Put(f.agent.data(), 0x364, static_cast<B>(1));
    Put(f.agent.data(), 0x365, static_cast<B>(1));
    Put(f.agent.data(), 0x37A, static_cast<B>(0));
    Put(f.agent.data(), 0x444, 0);
    Put(f.agent.data(), 0x448, 0.625f);
    Put(f.agent.data(), 0x4B4, static_cast<B>(1));
    Put(f.agent.data(), 0x50C, 0x0E);
    Put(f.agent.data(), 0x514, A(w.warmStats.data()));
    Put(f.agent.data(), 0x518, A(f.timer.data()));
    Put(f.agent.data(), 0x534, static_cast<B>(0));
    Put(f.agent.data(), 0x5AB, static_cast<B>(0));
    Put(f.agent.data(), 0x5AC, static_cast<B>(1));
    Put(f.agent.data(), 0x5B8, 0);
    Put(f.agent.data(), 0x5EE, static_cast<B>(1));
    Put(f.agent.data(), 0x5F0, 0.0f);
    Put(f.agent.data(), 0x5F4, 0.0f);
    Put(f.agent.data(), 0x618, static_cast<B>(1));
    Put(f.agent.data(), 0x619, static_cast<B>(1));
    Put(f.agent.data(), 0x61C, static_cast<B>(0));
    Put(f.agent.data(), 0x628, 0);
    Put(f.agent.data(), 0x7F8, A(&f.probe));

    f.timer.fill(0);
    Put(f.timer.data(), 0x00, A(At(0x132B308)));
    Put(f.timer.data(), 0x04, A(w.root.data()));
    Put(f.timer.data(), 0x14, 0.25f);
    Put(f.timer.data(), 0x1C, 0.125f);

    f.slot.fill(0);
    Put(f.slot.data(), 0x00, 2);
    Put(f.slot.data(), 0x04, A(w.clip.data()));

    f.animDb.fill(0);
    Put(f.animDb.data(), 0x2C, A(w.animSet.data()));
    f.animDbHandle[0] = A(f.animDb.data());
    f.animationSlots.fill(A(f.slot.data()));
    f.animDbHandle[4] = A(f.animationSlots.data());

    Put(w.holder.data(), 0x08, A(&f.probe));
    Put(w.holder.data(), 0x0C, 0);
    Put(w.related.data(), 0x08, A(&f.probe));
    Put(w.followerObject.data(), 0x08, A(&f.probe));
    Put(w.mounted.data(), 0x08, A(&f.probe));

    f.probe.related = A(w.related.data());
}

struct ImageState {
    std::array<B, 0x1000> brainGlobals;
    std::array<B, 0x1100> heading;
    std::array<B, 0x2030> scratch;
    std::array<B, 0x70> staging;
};

ImageState CaptureImage() {
    ImageState s;
    std::memcpy(s.brainGlobals.data(), At(0x14D0000), s.brainGlobals.size());
    std::memcpy(s.heading.data(), At(0x176C000), s.heading.size());
    std::memcpy(s.scratch.data(), At(0x15ADB74), s.scratch.size());
    std::memcpy(s.staging.data(), At(0x14DED30), s.staging.size());
    return s;
}

void RestoreImage(const ImageState& s) {
    std::memcpy(At(0x14D0000), s.brainGlobals.data(), s.brainGlobals.size());
    std::memcpy(At(0x176C000), s.heading.data(), s.heading.size());
    std::memcpy(At(0x15ADB74), s.scratch.data(), s.scratch.size());
    std::memcpy(At(0x14DED30), s.staging.data(), s.staging.size());
}

void CompareBytes(const void* exp, const void* act, size_t size, const char* label) {
    const B* e = static_cast<const B*>(exp);
    const B* a = static_cast<const B*>(act);
    for (size_t i = 0; i < size; ++i) {
        if (e[i] != a[i]) {
            std::cerr << "[FAIL] Mismatch in " << label << " at offset 0x"
                      << std::hex << i << ": expected 0x" << static_cast<int>(e[i])
                      << " actual 0x" << static_cast<int>(a[i]) << std::dec << "\n";
            std::exit(1);
        }
    }
}

int g_passedTests = 0;

void RunCase(const char* name,
             void (*setup)(Fixture&, World&),
             void (*customCheck)(const Fixture&, const World&) = nullptr) {
    g_currentCase = name;
    World world{};
    Fixture fixture{};
    InitFixture(fixture, world);

    if (setup) setup(fixture, world);

    const ImageState imageBefore = CaptureImage();
    const Fixture fixtureBefore = fixture;
    const World worldBefore = world;

    ResetFp();
    const U originalEntry = A(At(0x66CE00));
    g_currentRunner = "reference";
    std::cout << "  [RUN] " << name << " reference" << std::endl;
    reinterpret_cast<void(__thiscall*)(U)>(originalEntry)(A(fixture.agent.data()));
    const FpState expFp = CaptureFp();

    const Fixture expFixture = fixture;
    const World expWorld = world;
    const ImageState expImage = CaptureImage();
    if (customCheck) {
        std::cout << "  [CHECK] " << name << " reference" << std::endl;
        customCheck(fixture, world);
    }

    fixture = fixtureBefore;
    world = worldBefore;
    RestoreImage(imageBefore);

    ResetFp();
    const U nativeEntry = kntwr_brain_hot_step::Entry();
    g_currentRunner = "native";
    std::cout << "  [RUN] " << name << " native" << std::endl;
    reinterpret_cast<void(__thiscall*)(U)>(nativeEntry)(A(fixture.agent.data()));
    const FpState actFp = CaptureFp();

    CompareFp(expFp, actFp, name);

    CompareBytes(expFixture.agent.data(), fixture.agent.data(), fixture.agent.size(), "agent");
    CompareBytes(expFixture.timer.data(), fixture.timer.data(), fixture.timer.size(), "timer");
    CompareBytes(expFixture.slot.data(), fixture.slot.data(), fixture.slot.size(), "slot");
    CompareBytes(expFixture.animDb.data(), fixture.animDb.data(), fixture.animDb.size(), "animDb");
    CompareBytes(expFixture.animDbHandle.data(), fixture.animDbHandle.data(),
                 sizeof(fixture.animDbHandle), "animDbHandle");

    assert(expFixture.probe.eventCount == fixture.probe.eventCount);
    for (U i = 0; i < expFixture.probe.eventCount; ++i) {
        assert(expFixture.probe.events[i].code == fixture.probe.events[i].code);
        assert(expFixture.probe.events[i].value == fixture.probe.events[i].value);
        assert(expFixture.probe.events[i].index == fixture.probe.events[i].index);
    }

    CompareBytes(expWorld.root.data(), world.root.data(), world.root.size(), "world.root");
    CompareBytes(expWorld.model.data(), world.model.data(), world.model.size(), "world.model");
    CompareBytes(expWorld.terrain.data(), world.terrain.data(), world.terrain.size(), "world.terrain");
    CompareBytes(expWorld.query.data(), world.query.data(), world.query.size(), "world.query");
    CompareBytes(expWorld.manager.data(), world.manager.data(), world.manager.size(), "world.manager");
    CompareBytes(&expFixture, &fixture, sizeof(fixture), "complete fixture");
    CompareBytes(&expWorld, &world, sizeof(world), "complete world");
    CompareBytes(expWorld.holder.data(), world.holder.data(), world.holder.size(), "world.holder");
    CompareBytes(expWorld.group.data(), world.group.data(), world.group.size(), "world.group");
    CompareBytes(expWorld.mounted.data(), world.mounted.data(), world.mounted.size(), "world.mounted");

    CompareBytes(expImage.brainGlobals.data(), At(0x14D0000), expImage.brainGlobals.size(), "brainGlobals");
    CompareBytes(expImage.heading.data(), At(0x176C000), expImage.heading.size(), "heading");
    CompareBytes(expImage.scratch.data(), At(0x15ADB74), expImage.scratch.size(), "scratch");
    CompareBytes(expImage.staging.data(), At(0x14DED30), expImage.staging.size(), "staging");

    if (customCheck) {
        std::cout << "  [CHECK] " << name << " native" << std::endl;
        customCheck(fixture, world);
    }

    RestoreImage(imageBefore);

    std::cout << "  [OK] " << name << std::endl;
    g_passedTests++;
}

void Map(const char* path, const char* expectedImage = "44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054") {
    FILE* f = std::fopen(path, "rb");
    if (!f) {
        std::cerr << "[FAIL] Failed to open image at " << path << "\n";
        std::exit(1);
    }
    std::fseek(f, 0, SEEK_END);
    const long size = std::ftell(f);
    std::rewind(f);
    if (size <= 0 || size > 256 * 1024 * 1024) {
        std::cerr << "[FAIL] Invalid image file size\n";
        std::exit(1);
    }
    std::vector<B> bytes(static_cast<size_t>(size));
    if (std::fread(bytes.data(), 1, bytes.size(), f) != bytes.size()) {
        std::cerr << "[FAIL] Failed to read complete image\n";
        std::exit(1);
    }
    std::fclose(f);

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        std::cerr << "[FAIL] BCryptOpenAlgorithmProvider failed\n";
        std::exit(1);
    }

    B imageHash[32];
    if (BCryptHash(alg, nullptr, 0, bytes.data(), static_cast<ULONG>(bytes.size()), imageHash, 32) != 0) {
        std::cerr << "[FAIL] BCryptHash failed for image\n";
        std::exit(1);
    }

    char hex[65];
    for (U i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", imageHash[i]);
    if (std::strcmp(hex, expectedImage) != 0) {
        std::cerr << "[FAIL] Unsupported oracle image SHA-256: " << hex << "\n";
        std::exit(1);
    }

    // Verify raw un-relocated 2236-byte target step span from .text section (raw offset 0x26C200)
    BCRYPT_HASH_HANDLE stepHash = nullptr;
    if (BCryptCreateHash(alg, &stepHash, nullptr, 0, nullptr, 0, 0) != 0) {
        std::cerr << "[FAIL] BCryptCreateHash failed\n";
        std::exit(1);
    }
    if (BCryptHashData(stepHash, const_cast<UCHAR*>(bytes.data() + 0x26C200), 2236, 0) != 0) {
        std::cerr << "[FAIL] BCryptHashData failed for step span\n";
        std::exit(1);
    }
    B stepDigest[32];
    if (BCryptFinishHash(stepHash, stepDigest, sizeof(stepDigest), 0) != 0) {
        std::cerr << "[FAIL] BCryptFinishHash failed for step span\n";
        std::exit(1);
    }
    BCryptDestroyHash(stepHash);
    BCryptCloseAlgorithmProvider(alg, 0);

    const B expectedStepHash[32] = {
        0x84, 0xa2, 0x91, 0x21, 0x80, 0x8e, 0xfb, 0x0c,
        0x35, 0x87, 0xe9, 0x3d, 0x22, 0x2b, 0x15, 0x5f,
        0x81, 0x3d, 0x12, 0xac, 0x81, 0x67, 0x43, 0x73,
        0xc9, 0x36, 0xc8, 0xa5, 0xda, 0x08, 0xf8, 0xf8
    };

    if (std::memcmp(stepDigest, expectedStepHash, sizeof(stepDigest)) != 0) {
        std::cerr << "[FAIL] 0x66CE00 un-relocated 2236-byte span SHA-256 does not match authority\n";
        std::exit(1);
    }
    std::cout << "[PASS] 0x66CE00 2236-byte raw span pinned against stock SHA-256 authority\n";

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes.data() + dos->e_lfanew);
    if (nt->OptionalHeader.ImageBase != 0x400000) {
        std::cerr << "[FAIL] Expected image base 0x400000\n";
        std::exit(1);
    }

    image = static_cast<B*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
                                         MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!image) {
        std::cerr << "[FAIL] VirtualAlloc failed for image\n";
        std::exit(1);
    }
    delta = A(image) - 0x400000;

    std::memcpy(image, bytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (U i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        std::memcpy(image + sections[i].VirtualAddress, bytes.data() + sections[i].PointerToRawData,
                    (std::min)(sections[i].SizeOfRawData, sections[i].Misc.VirtualSize));
    }

    if (!RelocateNativeImage(image, nt->OptionalHeader.SizeOfImage,
                             reinterpret_cast<IMAGE_NT_HEADERS32*>(image + dos->e_lfanew), delta)) {
        std::cerr << "[FAIL] RelocateNativeImage failed\n";
        std::exit(1);
    }

    Put(At(0x1841BB8), 0, static_cast<U>(_tls_index));
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: native_brain_hot_step_oracle <Napoleon.exe>\n");
        return 2;
    }

    AddVectoredExceptionHandler(1, VectoredHandler);

    std::cout << "=== Native Brain Hot Step 0x66CE00 Differential Oracle ===\n";

    Map(argv[1]);

    const U imageBase = A(image);
    std::cout << "Relocated image base: 0x" << std::hex << imageBase << std::dec << "\n";

    kntwr_brain_hot_step::Bind(imageBase);

    const U nativeEntry = kntwr_brain_hot_step::Entry();

    Put(At(0x176CFF8), 0, 1.0f);
    Put(At(0x176CFFC), 0, 0.0f);
    Put(At(0x14D0848), 0, 0.5f);
    Put(At(0x14D084C), 0, -0.25f);
    Put(At(0x14D05AC), 0, static_cast<W16>(0));
    Put(At(0x14D0844), 0, static_cast<int16_t>(0x7FFF));
    Put(At(0x14D060C), 0, static_cast<U>(0x12345678));
    Put(At(0x15ADB7C), 0, static_cast<U>(0));
    Put(At(0x15ADB80), 0, static_cast<U>(0));
    Put(At(0x15ADB84), 0, static_cast<U>(0));
    Put(At(0x15AFB98), 0, static_cast<U>(0));
    Put(At(0x14D0A74), 0, static_cast<U>(0));
    Put(At(0x15ADB88), 0, static_cast<U>(0x80000000));
    Put(At(0x15AFBA0), 0, static_cast<U>(0x80000000));
    Put(At(0x14D0A7C), 0, static_cast<U>(0x80000000));

    RunCase("01-base-normal-step", [](Fixture&, World&) {});

    RunCase("02-early-gate-quiet-exit", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x1B8, static_cast<U>(0x4B));
        f.probe.ecValues[0] = 0;
        f.probe.f0Values[0] = 0;
        f.probe.e8Values[0] = 0;
    }, [](const Fixture& f, const World&) {
        assert(f.probe.eventCount == 3);
        assert(f.probe.events[0].code == 1);
        assert(f.probe.events[1].code == 2);
        assert(f.probe.events[2].code == 3);
    });

    RunCase("02b-virtual-driver-zero-overrides-engaged-state", [](Fixture& f, World&) {
        Put(f.agent.data(), 0x37A, static_cast<B>(1));
        Put(f.agent.data(), 0x628, static_cast<U>(1));
        Put(f.agent.data(), 0x1B8, static_cast<U>(0x0E));
        f.probe.driverValue = 0;
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5C) == 0);
        assert(f.probe.events[0].code == 5);
    });

    RunCase("03-virtual-driver-engaged-state0e", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(1));
        Put(f.agent.data(), 0x628, static_cast<U>(1));
        f.probe.driverValue = 1;
        Put(f.agent.data(), 0x1B8, static_cast<U>(0x0E));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5C) == 1);
        assert(f.probe.events[0].code == 5);
    });

    RunCase("04-virtual-driver-engaged-state0d", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(1));
        Put(f.agent.data(), 0x628, static_cast<U>(1));
        f.probe.driverValue = 1;
        Put(f.agent.data(), 0x1B8, static_cast<U>(0x0D));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5C) == 1);
        assert(f.probe.events[0].code == 5);
    });

    RunCase("05-virtual-driver-quiet-state4f", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(1));
        Put(f.agent.data(), 0x628, static_cast<U>(1));
        f.probe.driverValue = 0;
        Put(f.agent.data(), 0x1B8, static_cast<U>(0x4F));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5C) == 0);
        assert(f.probe.events[0].code == 5);
    });

    RunCase("06-normal-all-quiet-true", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        f.probe.ecValues[0] = 0;
        f.probe.f0Values[0] = 0;
        f.probe.e8Values[0] = 0;
        f.probe.ecValues[1] = 0;
        f.probe.ecValues[2] = 0;
        f.probe.f0Values[1] = 0;
        f.probe.e8Values[1] = 0;
    }, [](const Fixture& f, const World&) {
        assert(Get<U>(f.agent.data(), 0x1B8) == 0x34);
    });

    RunCase("07-normal-all-quiet-false-f0", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        f.probe.ecValues[0] = 0;
        f.probe.f0Values[0] = 1;
        f.probe.e8Values[0] = 0;
    }, [](const Fixture& f, const World&) {
        assert(Get<U>(f.agent.data(), 0x1B8) == 0x2A);
    });

    RunCase("08-normal-terrain-elevation", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0x4C, 0.0f);
        for (U i = 1; i < 8; i += 2) w.terrainData[i] = 20.0f;
        f.probe.ecValues[0] = 1;
        f.probe.f0Values[0] = 0;
        f.probe.e8Values[0] = 0;
        f.probe.ecValues[1] = 0;
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x30) == 0);
        assert(f.probe.events[0].code == 1 && f.probe.events[0].value == 1);
    });

    RunCase("09-b5-quiet-engaged", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        f.probe.ecValues[0] = 0;
        f.probe.f0Values[0] = 0;
        f.probe.e8Values[0] = 0;
        f.probe.ecValues[1] = 0;
        f.probe.f0Values[1] = 0;
        f.probe.e8Values[1] = 0;
    }, [](const Fixture& f, const World&) {
        assert(Get<U>(f.agent.data(), 0x1B8) == 0x33);
        assert(Get<U>(f.agent.data(), 0x1BC) == 1);
        assert(Get<B>(f.agent.data(), 0x5AC) == 0);
        assert(Get<B>(f.agent.data(), 0x35C) == 0);
        assert(Get<B>(f.agent.data(), 0x364) == 0);
        assert(Get<B>(f.agent.data(), 0x618) == 0);
    });

    RunCase("10-b4-active-slot-advance", [](Fixture& f, World&) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(0));
        Put(f.agent.data(), 0xB4, static_cast<B>(1));
        Put(f.agent.data(), 0x224, static_cast<U>(0x12));
    });

    RunCase("11-motion-kind14-angle-sincos", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(f.agent.data(), 0x1C0, static_cast<U>(99));
        Put(w.clip.data(), 0x1C, 0x14);
        Put(f.agent.data(), 0x64, static_cast<W16>(0x2000));
        Put(f.agent.data(), 0xA4, 3.5f);
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 1);
    });

    RunCase("12-motion-kind0f-delta-query", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(f.agent.data(), 0x1C0, static_cast<U>(99));
        Put(w.clip.data(), 0x1C, 0x0F);
        Put(f.agent.data(), 0x5F0, 5.0f);
        Put(f.agent.data(), 0x5F4, -3.0f);
        Put(f.agent.data(), 0x48, 1.0f);
        Put(f.agent.data(), 0x50, 0.0f);
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 1);
    });

    RunCase("13-motion-zero-length-skip", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(f.agent.data(), 0x1C0, static_cast<U>(99));
        Put(w.clip.data(), 0x1C, 0x0F);
        Put(f.agent.data(), 0x5F0, 1.0f);
        Put(f.agent.data(), 0x5F4, 1.0f);
        Put(f.agent.data(), 0x48, 1.0f);
        Put(f.agent.data(), 0x50, 1.0f);
        Put(At(0x14D0848), 0, 0.0f);
        Put(At(0x14D084C), 0, 0.0f);
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 1);
    });

    RunCase("14-motion-clip-boundary-skip", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x37A, static_cast<B>(0));
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(w.clip.data(), 0x50, static_cast<U>(5));
        Put(f.agent.data(), 0x1C0, static_cast<U>(3));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 0);
    });

    RunCase("14b-motion-clip-boundary-equal", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(f.agent.data(), 0x1C0, static_cast<U>(4));
        Put(w.clip.data(), 0x50, static_cast<U>(5));
        Put(w.clip.data(), 0x1C, static_cast<U>(0x0F));
        Put(f.agent.data(), 0x5F0, Get<float>(f.agent.data(), 0x48));
        Put(f.agent.data(), 0x5F4, Get<float>(f.agent.data(), 0x50));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 1);
    });

    RunCase("14c-motion-clip-boundary-above", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0x5EE, static_cast<B>(0));
        Put(f.agent.data(), 0x1C0, static_cast<U>(5));
        Put(w.clip.data(), 0x50, static_cast<U>(5));
        Put(w.clip.data(), 0x1C, static_cast<U>(0x0F));
        Put(f.agent.data(), 0x5F0, Get<float>(f.agent.data(), 0x48));
        Put(f.agent.data(), 0x5F4, Get<float>(f.agent.data(), 0x50));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x5EE) == 1);
    });

    RunCase("15-mounted-rider-primary", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(0));
        Put(f.agent.data(), 0xB4, static_cast<B>(0));
        Put(f.agent.data(), 0x628, static_cast<U>(0));
        Put(f.agent.data(), 0x1EC, A(w.mounted.data()));
        Put(w.mounted.data(), 0x628, static_cast<U>(1));
        Put(w.mounted.data(), 0x66C, static_cast<U>(1));
        static U carrier[1];
        carrier[0] = A(f.agent.data());
        Put(w.mounted.data(), 0x670, A(carrier));
        Put(w.mounted.data(), 0x630, static_cast<U>(0));
        Put(w.mounted.data(), 0x634, static_cast<U>(2));
        Put(w.mounted.data(), 0x638, static_cast<U>(0));
        Put(f.agent.data(), 0x224, static_cast<U>(0));
        Put(f.agent.data(), 0x1D8, static_cast<U>(2));
    });

    RunCase("16-target-heading-threshold", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(0));
        Put(f.agent.data(), 0x5B8, A(w.target.data()));
        Put(w.target.data(), 0x34, static_cast<U>(3));
        Put(w.target.data(), 0x2C, static_cast<U>(0x99887766));
        Put(w.target.data(), 0x48, 5.0f);
        Put(w.target.data(), 0x50, -5.0f);
        Put(f.agent.data(), 0x48, 0.0f);
        Put(f.agent.data(), 0x50, 0.0f);
        Put(At(0x14D0844), 0, static_cast<int16_t>(0x7FFF));
    }, [](const Fixture& f, const World&) {
        assert(Get<U>(f.agent.data(), 0x3C) == 0x99887766);
    });

    RunCase("17-combat-holder-suppression", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        Put(f.agent.data(), 0xA1, static_cast<B>(1));
        Put(f.agent.data(), 0x1F0, A(w.group.data()));
        Put(f.agent.data(), 0x1EC, static_cast<U>(0));
        Put(f.agent.data(), 0xF0, static_cast<B>(1));
        Put(w.nodeMethods.data(), 0x18, A(reinterpret_cast<void*>(Hook_HolderVirtual18)));
        Put(f.agent.data(), 0x234, A(&f.probe));
        Put(f.agent.data(), 0x238, static_cast<U>(1));
        Put(w.holder.data(), 0x0C, static_cast<U>(1));
        Put(f.agent.data(), 0x2CC, A(w.holder.data()));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0xF0) == 1);
    });

    RunCase("17b-combat-live-unit-sets-flag", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        Put(f.agent.data(), 0xA1, static_cast<B>(1));
        Put(f.agent.data(), 0x1F0, A(w.group.data()));
        Put(f.agent.data(), 0xF0, static_cast<B>(0));
        Put(w.nodeMethods.data(), 0x18, A(reinterpret_cast<void*>(Hook_HolderVirtual18)));
        Put(f.agent.data(), 0x234, A(&f.probe));
        Put(f.agent.data(), 0x238, static_cast<U>(0));
        // 805880 reads the embedded object at soldier+2CC, not its first word.
        Put(f.agent.data(), 0x35B, static_cast<B>(0));
        Put(w.group.data(), 0xAA0, static_cast<U>(1));
        Put(w.group.data(), 0x2CC, static_cast<U>(1));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0xF0) == 1);
    });

    RunCase("17c-combat-zero-unit-clears-flag", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        Put(f.agent.data(), 0xA1, static_cast<B>(1));
        Put(f.agent.data(), 0x1F0, A(w.group.data()));
        Put(f.agent.data(), 0xF0, static_cast<B>(1));
        Put(w.nodeMethods.data(), 0x18, A(reinterpret_cast<void*>(Hook_HolderVirtual18)));
        Put(f.agent.data(), 0x234, A(&f.probe));
        Put(f.agent.data(), 0x238, static_cast<U>(0));
        Put(f.agent.data(), 0x35B, static_cast<B>(0));
        Put(w.group.data(), 0xAA0, static_cast<U>(0));
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0xF0) == 0);
    });

    RunCase("18-follower-formation-kinds", [](Fixture& f, World& w) {
        Put(f.agent.data(), 0xEC, static_cast<B>(1));
        Put(f.agent.data(), 0xB5, static_cast<B>(1));
        Put(f.agent.data(), 0x1F0, A(w.group.data()));
        Put(w.manager.data(), 0x14, static_cast<U>(2));
        f.probe.kindValues[0] = 3;
        f.probe.kindValues[1] = 7;
        f.probe.kindValues[2] = 0;
        f.probe.followerResult = 1;
    }, [](const Fixture& f, const World&) {
        assert(Get<B>(f.agent.data(), 0x61C) == 1);
    });

    std::cout << "\nVerifying Bind(imageBase) idempotence...\n";
    kntwr_brain_hot_step::Bind(imageBase);
    assert(kntwr_brain_hot_step::Entry() == nativeEntry);
    std::cout << "  [OK] Idempotent Bind passed\n";

    VirtualFree(image, 0, MEM_RELEASE);

    std::cout << "\nAll " << g_passedTests << " differential test cases PASSED bitwise!\n";
    return 0;
}
