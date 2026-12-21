#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
#include <vector>
#include "native_sweep.h"
namespace kntwr_resolve {
#ifdef KNTWR_LOCO_ORACLE
struct Agent;
struct Scratch;
#endif
struct Aabb { float min_x, min_z, max_x, max_z; };
// Workers admit only recovered read-only closures.
struct AgentView {
    uint32_t entity, owner, state18, flags110, transform160, flag188, context1f0;
    float x, y, z, radius, dx, dy, dz, transformed_x, transformed_z;
    uint16_t heading;
    uint8_t radius_extra5c, flag117, flag13c, flag174, flag175, flag176;
    uint8_t flag199, flag1a8, result_b6;
    uint8_t inout, result, agent_predicate;
    bool has_shape;
    float shape_radii[256];
    // Shape construction remains stable while the owner is blocked.
    const float* live_shape_radii = nullptr;
    uint32_t pass;
    int32_t angle_limit;
};
struct Point { float x, z; };
struct Segment { Point a, b; };
struct Endpoint { Point point, normal; uint32_t type; uint8_t flag; };
struct PolygonPoint { Point point, normal; };
// A native +8 cycle is stored once. Each candidate retains its own starting
// node, so traversal and wraparound have exactly the original order. Offsets
// (not pointers) keep copied/moved snapshots independent of their source.
struct CycleRange {
    uint32_t offset = 0, count = 0, first = 0;
    uint32_t Index(uint32_t i) const {
        const uint32_t n = first + i;
        return offset + (n < count ? n : n - count);
    }
};
struct Capsule {
    uint32_t native, owner, eligible_target, secondary_target;
    Point point, tangent, normal, alternate_normal;
    Endpoint a, b;
    uint32_t type;
    uint8_t flag;
    CycleRange polygon;
    uint32_t endpoint_a, endpoint_b; // frozen identities; endpoint flags stay live
};
struct Edge {
    uint32_t native, predicate_target;
    Point point, next, tangent, normal, alternate_normal;
    float radius_cap;
    uint8_t blocking;
};
struct Ring { uint32_t native; float plane[4]; CycleRange edges; };
struct Wall { uint32_t native; Segment segment; };
struct Candidates {
    std::vector<Ring> rings;
    std::vector<Capsule> capsules;
    std::vector<Wall> walls;
    std::vector<Edge> edges;
    std::vector<PolygonPoint> polygon_points;
    uint32_t edge_cycles = 0, polygon_cycles = 0;
};
#ifdef KNTWR_LOCO_ORACLE
// Snapshot preserves native sweep order, duplicates, and ring boundaries.
void Capture(Agent* agent, Scratch* scratch, AgentView& view, Candidates& candidates, uint32_t image_delta);
// Mutates only the private view. Native predicates run on the owner thread;
// the return byte is also in view.result, not committed to agent+B6.
uint8_t Run(AgentView& view, const Candidates& candidates, const Aabb& box);
#endif
// Immutable geometry for every ring, capsule and wall reachable from one prepared
// sweep scene. Built by the owner and shared read-only by all worker contexts.
struct WorkerCatalog {
    uint32_t image_delta = 0, build = 0, generation = 0;
    size_t reserve[3]{}; // distinct-domain R0/R1 bounds; R2 preserves wall multiplicity
    bool attempted = false, prepared = false;
    const kntwr_sweep::WorkerScene* source = nullptr;
    Candidates geometry; // each list sorted by native address, duplicates removed
};
struct WorkerCandidates {
    std::vector<const Ring*> rings;
    std::vector<const Capsule*> capsules;
    std::vector<const Wall*> walls;
};
struct WorkerContext {
    const WorkerCatalog* catalog = nullptr;
    kntwr_sweep::FpState fp;
    uint32_t build = 0;
    bool fp_managed = false;
    // Off by default: 0x80E9D0 reads the +0x170 transform parent outside the copy.
    bool allow_foreign_transform = false;
    WorkerCandidates selected;
    AgentView view{};
};
// First call verifies the complete static catalog at activation. Same identity
// is O(1); mismatches refuse without rebuilding until the generation changes.
bool PrepareCatalog(WorkerCatalog&, const kntwr_sweep::WorkerScene&);
bool PrepareWorker(WorkerContext&, const WorkerCatalog&);
// Activation-cached diagnostic tail: five allocated byte totals followed by
// the five logical counts, in ring/capsule/wall/edge/polygon-point order.
enum : uint32_t { CatalogStorageWordCount = 10 };
void SampleCatalogStorage(const WorkerCatalog&, uint32_t out[CatalogStorageWordCount]);
size_t HeapBytes(const WorkerCatalog&);
size_t HeapBytes(const WorkerContext&);
// agent is the >=0x680-byte participant copy; originalIdentity is only recorded.
// nativeScratch is three pointers to the cloned R0/R1/R2 headers (read only).
// False leaves agent unchanged (unsupported); real faults propagate. On success writes D4/DC,
// 13C/174/175/176/199/1A8, and sets B6=1 only when the original would return 1.
bool WorkerResolve(WorkerContext&, void* agent, uint32_t originalIdentity,
    void* nativeScratch, const Aabb&, uint8_t& result);
}
#endif
