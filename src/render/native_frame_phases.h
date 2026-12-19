#pragma once
#include <stdint.h>

namespace kntwr_frame_phases {
using U = uint32_t;
enum Phase : U {
    EntityDisplay = 1, EntityPublication, Verlet, BulkEffects, BattleUiUpdate, BattleUiDisplay, Renderer,
    DelayedPresent, ViewPreparation, RegisteredSweep, ShadowSweep, Submission, ImpostorPublication,
    QueueCleanup, SpriteDispatch, BattleUiSprite
};
using Body = void (__fastcall *)(void*, void*, U);

// Monitor thread only. Zero on success, refused preferred VA or Win32 error otherwise.
bool Requested();
U Start(U imageBase, U imageSize, U mainTid);
// Mutually exclusive with Start. Install before cloth; stop after cloth removal.
enum ReuseWord : U {
    ReuseVersion, ReuseInstalled, ReuseRenderers, ReuseCalls, ReuseHits, ReuseNativeFills,
    ReuseUnsupported, ReuseInvalidated, ReuseFailures, ReuseBytesLo, ReuseBytesHi, ReuseLastRefusal,
    ReuseDiscards, ReuseOverlaps, ReuseUnknownWriters, ReuseSourceInvalidations, ReuseWords
};
static_assert(ReuseWords == 16);
U StartReuse(U imageBase, U imageSize, U mainTid);
void ReuseSnapshot(volatile U* words);
U Stop();
bool Active();
// Actual destinations owned by either mode, for the cloth installer's frozen byte checks.
U ClothGate(U imageBase, U site);
// Called inside the existing display and visual owners; never replace their slots here.
void __fastcall InvokeOwner(void* self, void* edx, U arg, Phase phase, Body body);

#ifdef KNTWR_FRAME_PHASE_ORACLE
using Observer = void (*)(const void*, U);
void ObserveForTest(Observer observer);
bool EnabledForTest();
#endif
}
