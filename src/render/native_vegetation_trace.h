#ifndef KNTWR_NATIVE_VEGETATION_TRACE_H
#define KNTWR_NATIVE_VEGETATION_TRACE_H
#include <stdint.h>

namespace kntwr_vegetation_trace {
using U = uint32_t;
enum Category : U { Unknown = 0, Grass = 1, Trees = 2, Other = 3 };
enum Flags : U { Owned = 1, Alias = 2, Temporary = 4, Capacity = 8 };
// Repeated observations describe ranges, not allocation events. Union by live generation.
enum Kind : U {
    GrassRoot = 0x100, GrassCells, GrassPointers, GrassChild, GrassMesh, GrassVertices, GrassIndices,
    GrassWorkA, GrassWorkB, GrassPairs, GrassLayerPointers, GrassLayer,
    TreeRoot = 0x110, TreeEntries, TreeIndex, ModelPointers, Model, SpeedTree, InstancePointers,
    Instance, CompactInstances, MeshPointers, TreeMesh, BillboardIndices, QuadPointers, Quad, QuadEntries,
    Bitmap = 0x120, Pixels, BitmapLoad, DecodeTexture,
    EffectTexture = 0x130, // successful effect SetTexture; neither a draw nor proof of sampling
    Construct = 0x140, Finalize, Recover, Destroy
};
enum Failure : U { BadType = 0x1e0, BadRange, BadCount, WalkLimit, ReadFault, ScopeLimit, OwnerLimit };

bool Install(U delta);
bool Remove();
}
#endif
