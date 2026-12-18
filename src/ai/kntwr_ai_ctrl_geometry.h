// AI controller site 33 (0x7C8BD0 -> 0x7492F0 -> 0x749090 -> scorer 0x7B1270): identity / pose / center-distance reuse.
//
// Host bindings in the cloned scorer's list loop (call sites pinned in tools/generate_clone_specs.py):
//   AI_CTRL_RANK_PRE        before 0x7B146E: ECX=C, [EBP+8]=U, caller [ESP+0x18]=R, [ESP+0x1C]=T. EAX=count or ~0u to scan.
//   AI_CTRL_RANK_POST       before 0x7B150C: EAX=actual count from the nonempty scan; preserves the native result.
//   AI_CTRL_IDENTITY        run 0x7B1484..0x7B1492 (15 B): lea edi,[eax+10]; id slot calls at 0x7B1489 (U+0x10) and 0x7B1491 (V+0x10)
//                           In EAX=V, EDX=ECX=U+0x10, EBX=i, caller [ESP+0x18]=R.  Out EDI=V+0x10, ESI=id(U), EAX=id(V).
//   AI_CTRL_POINT_DISTANCE  region 0x7B1497..0x7B14DB (68 B): pose gather 0x53FBE0/0x80E9D0 of V and 0x76DCD0(R,pose.XZ)
//                           In EBX=i, caller [ESP+0x24]=V, [ESP+0x18]=R.  Out ST(0)=float32 distance (as native `fld dword`).
// Everything native computes per (candidate U, list unit V) pair that depends only on V (identity, pose) or on (R, V) (center
// distance) is gathered by list index in an open batch (src/ai/kntwr_ai_ctrl_batch.h). Only after every slot has been observed
// can an exact rank replace the scan. A validated round can also reuse the rank + rectangle bonus at the scorer slot.
// Outside an open batch, with the flags off, or after a verify mismatch, run the native work. Owner thread only; no allocation.
#pragma once
#include <cstdint>

namespace kntwr_ai_ctrl_geometry {

constexpr uint32_t kCapacity = 8192;   // list index slots; larger lists fall back to native per call
constexpr uint32_t kStatusWords = 11;

// B half of the ai_ctrl status row, in order: id_calls id_served pose_served dist_calls dist_served distinct_RV
// dist_mismatch (any identity/pose/distance verify mismatch) boundary_repeat.
struct Status {
    uint32_t id_calls, id_served, pose_served, dist_calls, dist_served, distinct_rv, dist_mismatch, boundary_repeat;
    uint32_t round_hits, round_misses, round_fallbacks;
};

// imageBase = load address of the (unrelocated 0x400000-based) game image.  Publishes the binding addresses and pins
// the native functions this module calls.  False when imageBase is 0.
bool Bind(uint32_t imageBase, uint32_t* bindings);
// census: count only (native always executes); live: serve from the per-batch tables; verify (with live): recompute native for
// every served value, mismatch -> native value + latch off.  Registers the batch retire callback; call after
// ai_ctrl_batch_reset.  All false = bindings are pure native.
void Configure(bool census, bool live, bool verify);
void Reset();                                     // zero counters, clear latch and caches
uint32_t Scorer(uint32_t clone, bool memo, uint32_t assignment = 0);
void ScoreTerms(bool enabled);
void ScoreRange(bool enabled);
void ScoreRangeCounts(volatile uint32_t* row);
void ScoreTermCounts(volatile uint32_t* row);
void ScoreRunCounts(volatile uint32_t* row);
void ScoreCounts(volatile uint32_t* row);
void FillStatus(uint32_t words[kStatusWords]);
bool Latched();
// Oracle probe: the pose cached for list slot i / unit v in the current batch generation.
bool CachedPose(uint32_t i, uint32_t v, uint32_t* px, uint32_t* pz);

// The 0x76DCD0 kernel on raw bits: subss, subss, mulss, mulss, addss (dest = R side), float32 result bits.
uint32_t PointDistanceBits(uint32_t rx, uint32_t rz, uint32_t px, uint32_t pz);

// Binding bodies (the naked trampolines call these; the oracle calls them and the trampolines).
// ~0u means run the original scan and pass its result to RankEndStep. Verify always takes that path.
uint32_t __fastcall RankStep(uint32_t c, uint32_t uThis, uint32_t r, uint32_t thresholdBits);
void __fastcall RankEndStep(uint32_t actual);
void* RankBindingAddress();
void* RankEndBindingAddress();
uint32_t __fastcall IdentityStep(uint32_t v, uint32_t uThis, uint32_t i, uint32_t r, uint32_t* idU);  // returns id(V+0x10)
uint32_t __fastcall DistanceStep(uint32_t v, uint32_t r, uint32_t i);                                 // returns float32 bits
void* IdentityBindingAddress();
void* DistanceBindingAddress();

}  // namespace kntwr_ai_ctrl_geometry
