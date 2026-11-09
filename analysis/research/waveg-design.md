# Next-wave plan from 176.7 ms toward 48.7 ms

48.7 is not reachable with these waves. With everything landed at design-estimate upper bounds the tick is about 117 ms. With a historical realization haircut it is about 150–157 ms. Even at the blueprint's own floors the sum is about 60–70 ms. No code was edited and nothing was run. The ms figures are [I] inference unless marked [M] measured or [D] derived.

## Summary

- **Baseline and decomposition.**
  - The baseline run (mask 1065752) is `KNTWR_ALL | CAVALRY_ORBIT`, so tick P-core pinning, the solver memo, the planner levers and `--loco-grid-incremental` are already on. There is no free config win.
  - Site5 at about 50 ms probed [M: `kntwr-view-common-20261109-profile300-waved-probes/collision_timing.json`, 1275 ticks] splits as capture_seal 12.48, spatial_prepare 3.66, input_capture 1.23, compute 17.15, publication 17.22.
  - Per tick: 61.6k stream records, 64.5k candidates, 41.3k accepted contacts, 1.19k refused rows, 28.0k rows recorded.
  - Lane CPU for compute is 131 ms (collision_cpu counter5 = 1.307M QPC ticks).
  - Owner publication replay is about 12.6 ms predict/replay plus 3.3 ms shaped refine [M, QPC-sampled ×16] (wavec 12.55 / 3.33; waveb2 13.15 / 3.71).
- **Authority cutover (W8) is a 1.5–3 ms lever, not 12.**
  - The compare reads touch about 3 lines (192 B) per row, about 14 MB per tick. That is about 1.4 ms at DRAM streaming rates.
  - The other native readers in the same window read the same lines. These are grid capture, `CaptureCollisionRow` (`adapter.cpp:1559-1570`, offsets 0x30–0x7C) and the first-toucher cache-miss cost. Dropping one reader moves the miss to the next.
  - That is consistent with Wave E: all skips engaged, site5 only −0.3 ms and the tick −2.8 ms.
  - Most of the 12.5 ms capture_seal is owner-serial identity work. Per tick, summed over the three captures, the probed subphases are:

    | subphase | ms |
    |---|---|
    | retain | 6.95 |
    | observe | 5.51 |
    | grid | 9.01 |
    | gather | 2.39 |
    | rows | 6.27 |

  - Wave E's `d3c` skips only the admission loops. Its ledger text says "registry/structural/consumers FULL". The two 74k-row registry loops (`BattleIdentityRetain`, then `BattleIdentityObserve`, `adapter.cpp:~1340-1355`) run in every capture, 3× per tick.
  - Evidence caveat: no per-phase `capture_phase` split exists for the Wave E build, so Step-0a below is a hard gate.
- **The P8 audit constrains the cutover.** `F:/NTW2/work/tmp/kntwr-pose-writer-audit-20261109.md` shows brain-phase pose writers inside the unowned 658C50 subtree.
  - These are heading at 0x65991E and the relocation virtuals 0x80E390 and 0x80E830 via 0x659D50, which is the node move seam.
  - A sparse `FinishMovement` therefore cannot be authority until that subtree is owned.
  - Only the quiet-window compare (R3, the collision capture's prefix compare) is removable now, and only for Tier-A rows.
  - Tier A covers roughly 75% of rows. It excludes riders (~11.3%, written by the mount's `SetPose`) and parked rows with `+0x628≠0` (7.43%).
- **Brain 658C50: kill the full-kernel option.** Details are under item 3.
- **Site2 has no owner-side quick win.** Details are under item 5.
- **Motion deletion (item 4):** ≈0.5 ms plus 1.8 MB, trivial.

## Files

| path | what it holds |
|---|---|
| `src/battle/native_battle.cpp:555-598` | `Collision()` driver: Capture(Pose, Geometry) → `SealPhaseInputs` → `Spatial::Prepare` → `collision.Run`. |
| `src/battle/native_battle.cpp:424-553` | Preparation/site2 owns no compute; only the probe-only Site2 scans. |
| `src/battle/native_battle_collision.cpp:96-285` | `PrefilterPair`, `RefinePairShape`, `MakePair`, `RetainRow`. |
| `src/battle/native_battle_collision.cpp:286-440` | `ComputeRange` (lanes) and `Publish` (owner continuation). |
| `src/battle/native_battle_collision.cpp:514-545` | `Run`. |
| `src/battle/native_battle_adapter.cpp:677-905` | `MirrorEligible`, `ReadPrefix`, `PrefixEqual`, `PatchPrefix`, `ComparePrefixRange`, `CapturePrefixes`, `AuditCapturePrefix`. |
| `src/battle/native_battle_adapter.cpp:1262-1385` | `CaptureBattleState` subphases (grid / gather / retain / observe / rows / seal) with `Mark(0..5)`. |
| `src/battle/native_battle_adapter.cpp:1579-1660` | `CaptureBattleCollision`, `CaptureCollisionRow`, `InteractBattleCollision`. |
| `src/battle/native_battle_adapter.cpp:2678-2705` | `MirrorMovementRange` and `FinishMovement` (the second full native read pass per tick). |
| `src/battle/native_battle_adapter.cpp:630-700, 2015-2026` | `MarkMovementRow`, `BoundMovementChildren`, `BoundMovementVirtual`, `OpaqueMovementInteraction`. The unbounded sites are: Virtual, Sweep, WordGetter, ByteGetter, WrapperDirection, Selector, Children, ClassPrepare, Extent, SurfaceHeight, AttachmentRebind. |
| `src/battle/native_battle_spatial.cpp:157-230` | `Prepare`: the owner-serial loops are `RadixRanks`, `FindCurrent` per grid record, the offset validation and the cell validation lane. |
| `src/battle/native_battle_adapter.cpp:2259-2290` | `PrepareMovementPublication`. It runs per row in lanes: it hashes the native source (`CaptureMovementAuthentication`) and copies 0x200 bytes. |
| `src/loco/native_loco.cpp:1141-1160, 1186` | `GridRegistryStable` and `job.stable` already exist. `CaptureRegistryImpl` is an owner-serial loop reading `D(record+0x2C)` for every record. |
| `src/collision/native_contact.cpp:423-460, 682-686` | `PredictBody` read-set. It reads trackers, `+0x1F0` and `+0x44`, and takes the decision from tracker bitmaps that earlier `Replay`/`Track` calls mutate. |
| `agent://BrainScaffoldDesign`, `agent://K2TargetScout`, `agent://B2Design` | The brain design reports; read in full. |
| `F:/NTW2/work/tmp/kntwr-pose-writer-audit-20261109.md` | Writer catalogue and Tier A/B/C predicate. |

## Architecture: the cost chain

- Native-record reads, in tick order:
  - R1: `FinishMovement` re-reads all rows in lanes at the end of Movement(t). It absorbs the brain-phase and movement-phase native writers.
  - R5: presentation re-reads pose after the tail.
  - R2: grid capture reads every record (incremental builds still re-read every record).
  - R3: collision prefix compare, Wave E's lane `ReadPrefix`.
  - R4: collision input capture.
- Only R3 and R4 sit in the quiet window, which the stage-0 proof covers.
  - Stage 0 measured ~103M row-samples with 0 changed [M: `waved_stage0`].
  - The window was probed with the probe's pose-field compare, not the audit's static writer catalogue.
- The sequence is: lane captures, then spatial prepare, then lane compute, then lane publish of the 0x70/0x74/0x78/0x7C/0x40 stores, then the owner `Publish` replay.
- That replay is serial: each `InteractBattleCollision` does a momentum exchange at `+0x80/0x84/0x88`, then `Predict`, then `Replay`. `Predict` reads tracker bitmaps that earlier `Replay`/`Track` calls mutate. That dependency is why the Predict hoist is frozen.

## Report

### Step-0 measurements, all on existing probes, one profile run

- **0a.** Split `adapter_interval.capture_phases` per phase, `[3][6]`. Gate for items 1 and 2.
- **0b.** QPC-bracket `ComparePrefixRange` and the `FinishMovement` lane pass.
- **0c.** EIP line-split `ComputeRange` using `kntwr-final600-waves-symbols-20261109`.
- **0d.** Census of the 582DD0 notify branch live share: `+54=0, +55=1, +58>=5, +C=0, request+14!=3, +19=0`.
- **0e.** Census of the 658C50 steady arm: (drv0, rider0) share, node-replace flag, RNG draws.
- Historical estimates have realized 15–60% of design (K0 −0.8 vs −5; K1 −3.6; scaffold −2.9 vs −5; Wave E −2.8). Treat anything under about 1.5 ms as unmeasurable in A/B and kill below it.

### Item 1. W8 authority cutover

- **Eligibility witnesses (existing).**
  - `MirrorEligible`: stamp is tick−1, record equals the mirrored record, incarnation matches.
  - `!CaptureForceFull()`.
  - `IdentityPresent`.
  - `!OwnedFields(row)`.
  - Bitwise `PrefixEqual` over active/inserted/state/x/y/z/extent/radius/heading.
- **New witnesses.**
  - A Tier-A predicate evaluated at capture and re-evaluated at `FinishMovement`. It requires:
    - table `T[+4]==0x80BAC0` and `T[+0x10]` in {0x62A290, 0x7F08F0, 0x7F0260};
    - `p+0x30==1`, `p+0xA1==1`, `+0x10==0`, `+0x18==0`, `+0x628==0`;
    - not a rider, `+0xED!=1`.
  - `capabilities==0` is only a proxy. The audit says capability bits are unreliable for other classes.
  - A tier flip mid-tick demotes the row.
  - An unbounded-bump epoch snapshot, so a bump in the quiet window forces full compare.
  - A sampled audit ring: for example 1/32 of rows rotating per tick get a full compare. Counters are `audit_rows`, `audit_mismatch` and `authority_revoked`.
- **Invalidation sources.**
  - Authenticated:
    - `BoundMovementChildren` (the 0x80BAC0 SetPose and 0x5E4C60 getter: ~9.3k bumps/tick, all bounded).
    - `BoundMovementVirtual` (0x6A1920 crew lists at `+0x690`/`+0x6A4`: 76 bumps/tick).
  - `MarkMovementRow` marks only identity-equal uncommitted rows. For authority it must also mark committed rows into a pose-dirty plane, cleared per tick.
  - Unbounded sites (the enum above) are an epoch bump with all rows ineligible. Late battle at 600 s shows about 54 unbounded bumps per tick.
  - Outside the movement epoch:
    - brain-phase heading 0x65991E and relocation 0x80E390/0x80E830;
    - rider `SetPose`;
    - platform-member 0x817A70, whose timing is unproven.
  - Tier A also needs the P8 runtime probe: c1/c2 equal zero over 600 s, plus a heading sweep for `+0x58/+0x5C/+0x60`.
- **Fallback semantics.**
  - An ineligible row takes the exact current path: `ReadPrefix`, compare, then patch. It is counted in `patch_full`.
  - A sampled-audit mismatch revokes authority for the tick and does a full compare. It is counted and never hidden.
  - Qualification keeps `AuditCapturePrefix`'s abort over all rows.
- **R1 stays.** `FinishMovement` stays as is, because the brain writers live in the unowned 658C50 subtree. Sparse `FinishMovement` is blocked until item 3 changes.
- **Savings.**
  - R3 alone: the compare ALU/stores only, 0.5–1.5 ms; the cache misses move to R4/R2.
  - R3 plus R4 fed from columns on Tier-A rows: 1.5–3 ms.
  - Presentation R5 on Tier-A rows (c1 proven zero): another 1–2 ms in the tail, same witnesses.
  - Capture-family: the whole family is now about 6 ms owner-serial plus the lane-side reads. Of that, the cutover removes about 2.5 ms.
- **Test matrix.**
  - The 3 battle ctests (capacity, consumers, determinism).
  - Loco 119 cases / 10,008 checks.
  - Partitions {1, 3, 9, 32}, digest bit-identical.
  - New injection fixtures for a quiet-window write to a plain row, an attached child, a crew member, a rider, a platform member, a rebound record, a birth/death, an unbounded epoch bump and a lifecycle flip. Each must give a counted revoke and a digest equal to the full capture.
  - A multi-map 600 s live matrix: field battle, siege/platform, cavalry/artillery, mass death. Audit mismatch must be 0 and c1/c2 must be 0.
- **Kill criteria.** Step-0b shows the compare-lane wall under 1.5 ms, or any audit mismatch, or a clean A/B gain under 1 ms.

### Item 2. Collision replay diet, site5 49.7

| piece | probed ms | mover | est ms | note |
|---|---|---|---|---|
| capture_seal | 12.5 | registry delta (item B below) plus authority | 5–10 | not a pair-stream cost |
| spatial_prepare | 3.7 | cache the rank permutation per identity epoch and lane the `FindCurrent` mapping | 1–2 | owner-serial loops over 74k |
| compute (lanes) | 17.1 | packed neighbor columns | 3–6 | 131 ms lane CPU, about 1.8 µs/row |
| publication replay | 17.2 | shaped refine to lanes plus prefetch | see below | 12.6 predict/replay, 3.3 refine |

- **Packed neighbor columns.**
  - Each neighbor visit does random SoA gathers: `first_occurrence`, `inputs_`, and hot `ids/x/y/z/extent/radius`. That is about 65 ns per visit [I].
  - A per-tick rank-ordered packed copy (~2 MB) built in lanes would make the neighbor reads sequential. It is layout only, with bit-identical pair order.
  - Gate: Step-0c must show the cost is cache-miss dominated.
- **Shaped refine to lanes (2–3 ms).**
  - It is currently owner-serial, using fresh native tables (`RefinePairShape` → `RefineBattleCollisionShape`).
  - It needs a qualification soak: the numeric kernel and the native refine must agree over the 600 s matrix. Kill on any disagreement.
  - The blueprint itself says this is "not universal alias-writer proof".
- **Replay prefetch (0–4 ms).** Software prefetch of the `rp`/`sp` lines a few pairs ahead in the `Publish` loop, SSE `_mm_prefetch` only. The brain prefetch precedent was NO-GO (`FINDINGS.md:672`: cost insensitive to lines touched). Kill under 1 ms.
- **Predict hoist (4–7 ms): frozen, needs explicit approval, not recommended.**
  - `PredictBody` is pure for its own reads, but `Replay`/`Track` mutate the tracker bitmaps that `PredictDecisions` reads.
  - It needs a conflict partition by shared tracker (per-`r` serialization) with replay-order revalidation. That is the old COLLIDE solver's packet/plan structure. RNG is not involved.
- **Subtotal:** the packed columns, spatial caching, refine and prefetch land 6–13 ms of design estimate across site5, plus the capture share counted in item B.

### Item 3. Brain 658C50 subtree: kill the full kernel

- **Closure.**
  - Body: 0x4D5 bytes (`kntwr_clone_specs.inc:873`), 64,758 calls per sweep.
  - Callees: the 66E780 watcher, the 663730 silent leaf, `vt+1A4`, and the node begin/step virtuals (816900, 816080, 815FF0; 819310, 66DD10, 818500, 818330).
  - The slots `+138/+150/+128/+12C` destruct the old node with `vt[0](1)` and construct a new one (0x61D7E0 / 0x7E1F90).
  - Rider arm: two 0x5AA400 pool allocations and 7E1D70/7E1ED0, which always draw RNG.
  - The target slots are rdata-unknown (census `vt_identities`).
- **RNG and ownership.**
  - 658C50 is the only drawing callee: draw0 44,919 (69.9%), draw1 4,245, draw2 14,932, draw3+ 145, of 64,241.
  - The (drv1, rider1) arm is 9,262 calls, all draw0. The steady arm is "mid-publication unstable".
  - Any kernel must be owner-inline and ordered. Lane execution is impossible, because RNG order is observable and the allocator is shared.
  - The contract would need these exact arm guards: `driver_flag`, `+0x1EC`, `+0x224`, node-replace not needed, draw-free. Fallback is native at the ordinal.
- **Estimate.**
  - About 10 ms of native image in site6 [I, from the S0 shares in B2Design].
  - A steady-arm-only kernel might save 2–5 ms at high risk.
  - The ledger already closed this line (`b2_k2k3_live`): three flat waves, so per-occurrence cost is the 658C50 subtree and owner scaffolding.
- **Verdict.** Kill the 658C50 kernel. Run Step-0e only. Reopen only if the steady arm is ≥60% of occurrences and draw0 with no node allocation.
- **Coupling.** The unowned 658C50 subtree also blocks sparse `FinishMovement`, so killing it caps authority at R3.

### Item 4. Motion column deletion, cut 6

- **Savings:** ≈0.5 ms (0.3–0.8), mostly in site13 and seal copies, plus about 1.8 MB. That is 24 B × 74.3k for the Hot and Output `dx/dy/dz`.
- **Exact steps.**
  1. `native_battle_state.h:275`: remove `kBattleFieldMotion`. Keep the bit gap so Association/Intent bits do not renumber.
  2. `native_battle_state.cpp:70, 82`: drop the Hot and Output `dx/dy/dz` `TAKE`s.
  3. `native_battle_state.cpp:109-115`: remove Motion from the Preparation, Collision and Movement field cases.
  4. `native_battle_state.cpp:139`: remove `COLUMN(dx..dz)`.
  5. `native_battle_identity.cpp:66`: drop the resets.
  6. `native_battle_adapter.cpp:1035-1037`: `CaptureRow`'s Motion store.
  7. `native_battle_adapter.cpp:1536-1540`: `same_motion`; `CaptureBattleReceiver` collapses to identity admission, as `BattleBrainAdmit` already is.
  8. `native_battle_adapter.cpp:1828`: `MirrorMovement`'s `dx` stores.
  9. `native_battle_adapter.cpp:2196, 2279`: drop the Motion bit from `out.fields`. `BattleMovementResult.dx..dz` stays; it is a native operand, not a column.
  10. Replace the four `CanCapture(kBattleFieldMotion)` phase-open predicates with `Phase()==Brain && PhaseActive()`: `brain.cpp:127`, `intent.cpp:48/58/103`, `hot_step.cpp:1792/1798`.
  11. `tests/native_battle_consumers.cpp`, about 30 refs: digests at 332 and 1908-1909; finalizer pins at 752-773.
  12. Same file, the `PublishPhaseOutputs` prefix tests at 4278-4302 use `dx` as the probe column and need re-pointing; also 2386-2391 (keep the native `0xd4` half), 5780, 6368-6373.
  13. Docs: `CHANGELOG.md:622-625` and blueprint §2.1.
- **Goldens.** I found no pinned digest goldens in `tests/`, and `native_battle_capacity.cpp` computes storage sizes rather than pinning them. The canonical digest value changes; ledger it as an observation change.
- **Do it last in the wave.** Both the cut-2 admission and `CaptureRow` are in `adapter.cpp`.

### Item 5. Site2 prep 23.1 vs 10

- **What it is.**
  - It is native Armies/formation/planner (`FinishPreparation` owns no compute).
  - Unit stage is 16.25 ms per tick (120 occurrences) [M: `p5_site2_census`], 96.9% dynamic-eligible by cost.
  - About 80% of units carry command 0x1321CA4; the queue classes are 92.4% of unit cost.
  - Solver memo, P-core pinning and the planner levers are already in the baseline.
- **Quick wins: none** that avoid the command closure.
- **The one live option** (`w9p2_live_diag`): the bounded retry/own-state slice, ~108 rows plus the 0x5C driver copy-on-write.
  - The branch is `+54=0, +55=1, +58>=5, +C=0, request+14!=3, +19=0`.
  - Its only side effect is incrementing driver `+58`.
  - Contingent on Step-0d. Estimate 3–10 ms if the branch share is large; otherwise 0. The Stage-A saving of 10–13 ms depended on the killed notify closure.
- **Risk:** high. It touches 582DD0, and W9 stays parked until the census exists.

### Ranked table

| # | cut | mechanism | est ms (design; range) | risk class | contract changes | kill criteria |
|---|---|---|---|---|---|---|
| 1 | Registry-stable capture skip (D3e; new, not in the candidate list) | skip `Retain`/`Observe`/fills per 32-range (or finer) when the serial/record fingerprint is unchanged; reuse the loco `GridRegistryStable` signal | 4–9 (6) | medium: identity transaction semantics | per-row presence marks epoch-stamped; digest bit-identical across {1,3,9,32} | Step-0a retain+observe under 5 ms probed, or changed-range share above 50% |
| 2 | Collision compute diet: packed neighbor columns plus `Spatial::Prepare` caching | rank-ordered packed SoA built in lanes; cached rank permutation | 4–8 (5.5) | low–medium (layout only) | none beyond new scratch ≈2 MB | Step-0c shows not cache-miss bound, or gain under 1.5 ms |
| 3 | Authority cutover R3 (+R4), Tier A | skip native reads for eligible rows; sampled audit | 1.5–3 (2.5) | medium: silent divergence | pose-dirty plane marking committed rows; Tier-A predicate; audit counters | Step-0b under 1.5 ms, or any audit mismatch |
| 4 | Shaped refine to lanes | numeric accept in lanes, owner shadow compare | 2–3 (2.5) | medium–high: exactness | none (bit-exact) | any disagreement in the 600 s soak |
| 5 | Replay prefetch | `_mm_prefetch` ahead in `Publish` | 0–4 (1.5) | low | none | under 1 ms |
| 6 | Motion deletion (cut 6) | delete columns, re-point tests | 0.3–0.8 (0.5) | low | digest observation change; tests re-pinned | none |
| 7 | Site2 notify slice | bounded own-state retry | 0–10 (4) conditional | high | 582DD0 slice, driver COW | Step-0d branch share too low |
| 8 | 658C50 steady-arm kernel | owner-inline guards | 0–5 | high | arm guards; RNG ordered | killed unless Step-0e: ≥60% steady, draw0, no allocation |
| 9 | Predict hoist | worker Predict plus ordered replay | 4–7 | high | needs explicit approval; conflict partition | frozen |
| 10 | M2 relink collapse (W6) | native-chain retirement | 7–9 | high | separate approval; closed-LIVE root | out of scope here |

### Recommended wave composition

- **Wave F (one wave, parallel by file ownership):**
  - Step-0 probes 0a–0e.
  - Owner 1, `adapter.cpp`/`identity.cpp`: item 1 (registry-stable capture skip), then item 6 (Motion deletion) after it.
  - Owner 2, `collision.cpp`/`spatial.cpp`: item 2, then item 5.
  - Design estimate: 8–17 ms (central about 12–14). Applying the historical realization haircut, expect about 6–9 ms realized; whole tick about 168–171.
- **Wave G, sequenced after Wave F data:**
  - Item 4 (soak first).
  - Item 3, only if Step-0b exceeds 1.5 ms after item 1 changes the capture composition.
  - Item 7, only if Step-0d justifies it.
  - Item 9, only with explicit approval.
- **Wave H:** item 10, separate approval.
- **Do not schedule:** item 8, the 658C50 full kernel.

### Floor estimate

| case | tick (ms) |
|---|---|
| All recommended landing, design central | about 153–157 |
| Plus items 7, 9, 10 and 8, design central | about 137 |
| Everything at upper-bound design estimates | about 117 |
| Blueprint floors (brain 8–10, movement 9–10, collision 15–22, site2 13, tail 10, residue 1.5, scheduling 3.2) | 60–70, even before the killed notify closure |

- **Can 48.7 be reached without the killed W9 notify closure? No.** With the notify slice the best case is site2 about 16–20, not 10–13.
- **Why the floor stays high.** What remains is native-order-dependent serial work. It is about 13 for site2, about 10 for collision replay, about 14 for movement owner replay (the blueprint's LOCO floor), about 25 for brain (the native 658C50 subtree plus owner-ordered scaffolding), and about 5 for three capture windows. It sums to about 70 ms. Going below that means replacing native-record storage, not trimming reads.