#pragma once
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
#include <vector>
#include "native_sweep.h"
namespace kntwr_env {
#ifdef KNTWR_LOCO_ORACLE
struct Agent; struct Scratch;
#endif
enum class EventKind : uint32_t { Leave = 0x66B0F0, Land = 0x66B2F0, Secondary = 0x66B200, Notification = 8 };
struct Event { EventKind kind; uint32_t receiver, target, args[4], owner; uint8_t b4, b5; };
struct AgentView {
 uint32_t entity, owner, terrain, notification;
 float x, y, z, scalar54, dx, dy, dz;
 uint8_t b4, b5;
 uint32_t transition_targets[3], policy_target, identity_target, notification_target;
};
// Workers use generation-frozen owner planes/rings/adjacency and live pure
// policies, serial visit IDs, and phase-stable read-only terrain.
#ifdef KNTWR_LOCO_ORACLE
struct Scene { std::vector<uint32_t> candidates; };
#endif
// Exactly one queue entry per serial (low-u16 only in legacy mode).
struct WorkerScratch {
 uint32_t visited[2048]{};
 std::vector<uint32_t> fifo;
 std::vector<uint16_t> touched;
 uint32_t count = 0, read = 0, touched_count = 0;
 kntwr_query_identity::Visited fullVisited;
 // Exact distinct-owner storage; replaces prior-build capacity.
 void Prepare(size_t ownerCapacity);
 void Clear();
};
struct Result { Event events[2]{}; uint32_t event_count = 0; };
#ifdef KNTWR_LOCO_ORACLE
void Capture(Agent*, Scratch*, AgentView&, Scene&);
#endif
// Worker context: private scratch only; no scene tape, histogram or diagnostics.
struct WorkerContext {
 uint32_t image_delta = 0, build = 0;
 const kntwr_sweep::WorkerScene* scene = nullptr;
 bool fp_managed = false;
 kntwr_sweep::FpState fp; WorkerScratch scratch; AgentView view{};
};
// Activation only: initializes/prefaults the complete owner-domain traversal scratch.
bool PrepareWorker(WorkerContext&, const kntwr_sweep::WorkerScene&);
size_t HeapBytes(const WorkerContext&);
// agent is the >=0x680-byte participant copy; nativeScratch is three pointers to
// cloned headers, only R0 (count@+12,data@+16) is read. Writes copy +10,+B4,+B5
// only on success. Notification and unclassified policies/targets return false.
// Events carry originalIdentity as receiver and the call-site owner/B4/B5.
bool WorkerEnv(WorkerContext&, void* agent, uint32_t originalIdentity, void* nativeScratch, Result&);
// OWNER THREAD ONLY. Restores call-site owner/B4/B5 on liveAgent, invokes the
// recorded native callback (Leave/Land/Secondary; Notification via packet), then
// applies Leave's post-call B4=1/owner=0. Returns false for unknown target/kind.
bool ReplayEvent(const Event&, void* liveAgent);
#ifdef KNTWR_LOCO_ORACLE
void Run(AgentView&, Scene&, WorkerScratch&, Result&);
#endif
float SampleTerrain(uint32_t terrain, float x, float z, bool secondary);
}
#endif
