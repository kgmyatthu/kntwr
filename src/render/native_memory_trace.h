#ifndef KNTWR_NATIVE_MEMORY_TRACE_H
#define KNTWR_NATIVE_MEMORY_TRACE_H
#include <stdint.h>

namespace kntwr_memory_trace {
using U = uint32_t;

// Diagnostic only: exact KNTWR_MEMORY_TRACE=1, installed before primary-thread resume.
bool Requested();
bool Start(U gameDelta);
bool Stop();

// Provider 663e6e70-fbc2-4d73-a8d6-97f74e08da68, level 5, keyword 1, descriptor version 1.
// Little-endian x86. Join by process lifetime and sequence; span is its Begin sequence.
enum Event : U { BeginId=1, EndId, RangeId, RelationId, FaultId, TextureBackingId, CoverageId, HeapCallerId };
enum : U { TextureCategory=4, Ready=1, Final=2, Snapshot=3, BeforeReadyUnknown=1, VegetationInstalled=2,
           HeapCallersInstalled=4, AlignedCrtInstalled=8 };
enum TextureFlag : U {
    OwnedBacking=1, SharedHandle=2, SourceResource=4, InternalClone=8,
    ConstructorFailed=16, UnknownBacking=32, InvalidLayout=64, ExternalBacking=128,
    RuntimeOwned2D=256
};
#pragma pack(push,4)
struct Stamp { uint64_t sequence, qpc; U tid; };
struct BeginRecord { Stamp stamp; U category, owner, kind; };
struct EndRecord { Stamp stamp; uint64_t span; U result; };
struct RangeRecord { Stamp stamp; U category, owner, kind, base, bytes, flags; };
struct RelationRecord { Stamp stamp; U category, owner, resource, kind; };
struct FaultRecord { Stamp stamp; U category, owner, reason; };
// kind = D3DRTYPE_TEXTURE/VOLUMETEXTURE/CUBETEXTURE (3/4/5). Result is the
// constructor's HRESULT, not API success. Only OwnedBacking authorizes a heap join.
struct TextureBacking {
    Stamp stamp;
    uint64_t span;
    U kind, callRva, result, flags, device, deviceType, root, resource;
    U pool, storagePool, usage, format, width, height, depth, levels;
    U storageLevels, bytes, aligned, raw, delta, inputPool, childVtableRva, managedRecord;
};
struct CoverageRecord {
    Stamp stamp;
    uint64_t frequency;
    U stage, flags, writeFailures, d3dBase, gameBase, sites;
};
// Additional KNTWR_HEAP_CALLERS=1. Raw process VAs, not preferred addresses.
// ptr/size are the raw HeapAlloc result and request. owner=ownerId=0 marks
// aligned CRT (includes prefix + padding, NOT the aligned client pointer).
// client=0 unless a pinned leaf establishes its exact return slot.
// Join to heap lifetimes before attributing.
struct HeapCaller {
    Stamp stamp;
    U ptr, heap, size, owner, ownerId, caller, client;
};
#pragma pack(pop)
static_assert(sizeof(Stamp)==20 && sizeof(BeginRecord)==32 && sizeof(EndRecord)==32);
static_assert(sizeof(RangeRecord)==44 && sizeof(RelationRecord)==36 && sizeof(FaultRecord)==32);
static_assert(sizeof(TextureBacking)==124 && sizeof(CoverageRecord)==52);
static_assert(sizeof(HeapCaller)==48);

#ifdef KNTWR_MEMORY_TRACE_ORACLE
using Observer = bool (*)(Event id, const void* record, U size);
void ObserveForTest(Observer observer);
void CaptureForTest();
bool ClosedForTest();
#endif
uint64_t Begin(U category, U owner, U kind);
void End(uint64_t span, U result);
void Range(U category, U owner, U kind, U base, U bytes, U flags);
void Relation(U category, U owner, U resource, U kind);
void Fault(U category, U owner, U reason);
}
#endif
