<!-- Saved verbatim by root from agent://BattleArchBlueprint, 2026-11-09. Evidence labels: [M] measured, [D] StepParallelDesign claim, [INFERENCE] derivation. -->

# KNTWR whole-battle architecture blueprint (gut-and-replace)

Target: owned tick ≤ 48.7 ms at 74,341 primaries, against native 97.345 ms and current 326.068 ms (`bg_225`, live 300 s). Headroom target is 80k+. Scope is deterministic for the same build, settings and input. Multiplayer is not certified.

## 0. Honest summary

- **Measured baseline:** `bg_225` mean 326.068 ms. Per-site means are site2 22.843, site5 76.53, site6 107.225 and site13 93.154. The sum is 299.8 ms, leaving 26.3 ms of presentation/tail. [M: ledger `performance_target`, `capture_lane_gather`]
- **Native control, same build:** brain 29.6, movement 16.9, collision 22.8, site2 22.8, remainder 26.3 (total 97.3). Our owned DOD paths run 3.4× to 5.5× slower per phase. [M: `work/tmp/kntwr-samebuild-20261108-profile300-native-control/receipt.json`]
- **What the design supports:** the ranked plan ends at about 140–150 ms. Its own floors table gives an honest ceiling of 60–65 ms without collision and site2 ownership. [D: `StepParallelDesign`]
- **What 48.7 ms needs:** four subsystems below their demonstrated floors at the same time. These are collision wall ≈ 11 ms, site2 ≈ 10 ms, brain ≈ 10 ms and tail ≈ 5.5 ms. Nothing measured shows any of them. Section 1 shows the sum and the gap. Waves W1–W7 are evidence-backed. W8–W10 are the unproven ones, each gated by a Round-0 probe.
- **Why collision is the hard part [INFERENCE]:** pooled chunk CPU is 145 ms per tick. Native collision is 22.8 ms serial. Even if all 145 ms were collision, we do about 6× the native CPU work. Pool wall is also only 52% efficient (overlap 4.69 over 9 participants). Reaching ~11 ms wall needs a roughly 2.5–3× CPU cut as well as better balance. Parallelism alone cannot get there.

## 1. Per-subsystem budget (74,341 primaries)

"Proven floor" is the best value with a mechanism and a measurement behind it. The gap column is what 48.7 ms demands beyond that.

| Subsystem | Now (bg_225) | Native | **Budget** | Mechanism that reaches budget | Proven floor / status |
|---|---|---|---|---|---|
| Brain (site6) | 107.2 | 29.6 | **10.0** | B1 fused ordered scaffolding strip, then B2 lane kernels with ordered effect log, then 0x658C50/0x64DE80 pure-arm ownership | B1 → 45–55 [D]. B2 → 20–25 if ≥60% of occurrences are pure-arm [D, unproven]. Floor 8–10 [D]. **Gap ~10–15 over proven.** |
| Movement (site13) | 93.2 | 16.9 | **9.0** | M0 `MovementWord` gather, M1 lane/owner split of `PublishOccurrence`, M2 relink collapse and chain retirement | M1 → 25–30. LOCO owner replay 14 ms at 74k [M: `analysis/checkpoints/MovementSlices.md` 9.0 ms at 48k, scaled]. Floor 9–10 only with chain retirement [D]. |
| Collision + spatial (site5) | 76.5 | 22.8 | **11.0** | Pose column as authority (no capture), parallel counting-sort spatial build, 32 logical ranges over 9 participants, collision CPU diet, pair stream, effect-free publication | Partition oversubscription only → ~66 [D]. Floor 15–22 [D]. **Unproven.** Gap ≥ 40 ms over proven. |
| Army prep / site2 | 22.8 | 22.8 | **10.0** | Own formation/Armies slice (sites 18/33/34 nest inside site2) | Floor ~13 [D]. **Unproven.** No ownership census yet. |
| Presentation / tail | 26.3 (incl. capture residue) | ~26.3 | **4.5** | `CaptureNativeInputs` lanes, ordered hash-index insert only; pose column read directly | Presentation lanes 13.4 → ~2.5 [D, accepted]. Remainder floor ~10 [D] for tail + presentation combined. |
| Capture / identity residue | in collision/brain/movement rows | n/a | **1.5** | Dirty-epoch deltas on non-sole-writer rows only | Capture family ≈ 27% of owner samples [M: 600 s attribution]. Floor unproven. |
| Scheduling overhead | in each window | n/a | **3.2** | One FP envelope per phase (fxsave/SEH/fxrstor today) not per batch; 3 phases × ~1 ms barrier | FP-envelope fusion ~5–8 ms saving [D]. |
| **Sum of budget** | **326.1** | **97.3** | **49.2 — trim 0.5 from brain's scaffold share to land at 48.7** | | |

The rows sum to 10.0 + 9.0 + 11.0 + 10.0 + 4.5 + 1.5 + 3.2 = 49.2 ms.
- **Closing 0.5 ms:** brain is the only row whose shape I can adjust, and its sync cost overlaps scheduling. Allow brain 9.5 ms.
- **Floors sum:** the demonstrated and design floors for the same rows sum to 60–65 ms. The 11–16 ms difference is the unproven region and the real risk of this document.

## 2. Owned architecture

### 2.1 Data authority map

Columns live in the existing `BattleHotSoA` and `BattleColdSoA` (`src/battle/native_battle_state.h:121-153`). Today these are mirrors, rebuilt by capture each phase. Once we own the writers, they become the truth.

| Column group | Authority after cutover | Writer | Native consumer |
|---|---|---|---|
| `x, y, z, headings, dx, dy, dz, extent, radius` (pose/motion) | Compact column, **only for rows whose sole writer is the owned mover** (non-attached, non-platform, non-foreign-frame, non-artillery-tail) | Movement owner-commit phase | Native render/animation reads native pose. The commit publishes column → native in occurrence order. |
| Same, for rows with a native-tail writer (cavalry orbit, attached, foreign-frame, artillery) | Native record stays authoritative | Native tail | Dirty-epoch delta (`MovementMutationEpoch` plus per-row dirty bitmap) refreshes only these rows. |
| `ids, ordinals, active, inserted, roles, states, capabilities` | Column, identity-indexed via `BattleIdentityIndex` (`state.h:249-256`) | Registry capture at lifecycle events | Never a native consumer. |
| `associations` (unit/formation/parent) | Column | Site2 prep (after W9) or registry delta | Brain and movement read it. |
| `brain`, `intents`, `brain_outputs` | **Dies in production** (root decision) | n/a | No production consumer: Movement rebuilds its own table (`adapter.cpp:822`), and `PublishBattleState` has no src caller. [M: design] |
| `BattleNativeBinding` | Native addresses are lookup/publish only | n/a | Never canonical identity, partition key, schedule order or hash input (`state.h:209-218`). |
| Gather words (`CaptureWord` 32 B, `MovementWord` 32–48 B, `BrainWord` ~32 B) | Per-tick scratch indexed by manager-list position | Lane gather phase | Consumed by compute lanes and then discarded. |

**Capture that dies:**
- Pose capture in the collision window (16.6 ms).
- The per-action `CaptureBattleSingle` fatigue capture.
- The Brain Hot()/intents mirror.

**Capture that survives:** registry association/role capture, now lane-gathered. Delta-only on non-sole-writer rows. Never full-table.

### 2.2 Tick pipeline as a dependency graph

Each phase is `BeginPhase → SealPhaseInputs → lanes → CommitPhase`. Lane outputs are disjoint and unpublished until the owner's completion callback. This is the double-buffered read/write discipline: lanes read only `BattleHotInput` const views and write only `BattleOutputSoA` slots. [M: `native_battle_state.h:155-205`, `native_battle_schedule.h` contract]

```
S0 Prep (site2, owner, native Armies/formation until W9)
  └─► S1 GatherWords      (lanes: CaptureWord, MovementWord, BrainWord from native; read-only on native)   ◄ barrier B1
        ├─► S2 Spatial    (lanes: count → owner scan of 32 counts → lanes scatter; deterministic counting sort)  ◄ B2
        │     └─► S3 Collision compute (lanes: prefilter+refine into per-range pair/contact buffers)       ◄ B3
        │           └─► S4 Collision publish (owner, ordinal order: contact summaries into columns/native sinks)
        ├─► S5 Brain compute (lanes: pure-arm kernels → per-range effect log)  needs S4 results         ◄ B4
        │     └─► S6 Brain commit (owner, ordinal order: replay effect log + ordered-arm occurrences, RNG in native order)
        └─► S7 Movement compute (lanes: MovementWord → LaneResult by ordinal)                           ◄ B5
              └─► S8 Movement commit (owner, occurrence order: field diff, 4 relinks, native publish)
S9 Presentation (lanes: CaptureNativeInputs; owner: ordered hash-index insert)                          ◄ B6
```

Sync points: B1–B6 are the only owner joins. The current four-window order (collision → brain → movement → tail) is kept because native order determines what each consumer reads. Phases cannot overlap: Brain consumes the collision result and Movement consumes Brain intents. A pipelined frame is a CANNOT (§5).

### 2.3 Deterministic parallel scheme

- **Layout independent of worker count:** `ExecuteBattleSchedule` partitions N ordinals into P = min(partition_limit, N) contiguous ranges (`partition c gets [c*(N/P)+min(c,N%P), (c+1)*(N/P)+min(c+1,N%P))`). Serial and pooled runs use the same body and formula. [M: `native_battle_schedule.h`] The design rule: set `partition_limit` to a fixed 32, up to the pool cap of 32 participants (`NTW_POOL_MAX_WORKERS=31`, `native_worker_dispatch.h:68`). Never derive it from worker count.
- **Why this is safe today:**
  - The canonical digest is bit-identical across partitions {1, 3, 9, 32} (`native_battle_consumers.cpp:5332-5335`, CHANGELOG:136-138).
  - The determinism ctest `#8C5F` runs 13 processes at partitions 3/9/32. [M: ledger `collision_pair_stream`]
- **Stable order:** work is addressed by ordinal (occurrence/manager-list position), never by native address. Output slots are ordinal-indexed. Owner replay is in ordinal order.
- **Fixed reductions:** no atomic-append results consumed in arrival order. Per-range buffers are concatenated in range order (Box2D-style local sets, then ordered scan; [research/deterministic-parallel-simulation.md]). Any FP reduction is per-ordinal or a fixed-shape tree. Numeric profile: x87 control 0x027F, MXCSR 0x1F80 per worker (`kBattleX87Control`, `kBattleMxcsr`), no fast-math or contraction.
- **Digest discipline:** every wave adds its new state to the canonical digest (or to a ledgered observation change when it is a legal behavior change). Partitions {1,3,9,32} must agree. Add a per-tick prefix digest D[t] = H(D[t-1], tick, state_hash, effect_hash) as a probe so divergence localizes to a tick and phase.

### 2.4 Effect/commit log for ordered native-visible effects

For brain, and for any movement step with native side effects. Lane code is RNG-free and native-write-free. (Collision publication uses the same owner-replay pattern, but its record kinds are mostly pair records, not these.)

```
EffectRecord { u32 ordinal; u16 kind; u16 seq; u32 a, b, c; }   // 16 B [INFERENCE]
kinds: CALL_62DFF0, BACKLINK_6718F0, ORDER_ISSUE, NODE_CTOR, NODE_DTOR, VIRTUAL_REQ, RNG_DRAW_MARK
```

- Per-range append buffers are preallocated from census-sized bounds. **Overflow is a fatal `BattleFail`, never a silent cap or fallback.**
- The owner commit merges lane effect records and owner-only ordinals into one stream sorted by (ordinal, seq) and executes it on the owner thread. RNG draws therefore keep native order.
- **RNG rule:** lanes never draw. An arm is lane-eligible only if the P7 probe proves zero draws on that arm. Any arm with draws is an owner-ordered arm that executes at its ordinal position.
- **Commit validation:** each word records the read-set guards (the `CanReadAhead` bytes `+0xEC`, `+0x5EE`, `+0x518`, `+0x1F8`, leaf slot, and the movement epoch). On mismatch the owner re-runs that ordinal through the existing exact ordered port.
  - This is a counted redo, never a hidden fallback: counters `lane_committed`, `owner_exact`, `redo`.
  - A gate caps the redo rate (below).
  - It never reuses `BattleFail` for ordinary speculation, because that would kill the battle on a legal order.
- **Ordering fidelity is verified by differential:** the mapped-image differential compares owned commit against the legacy `PublishOccurrence` and brain path.

### 2.5 32-bit VA budget

- **Known ground truth:**
  - Per-soldier persistent VA is ~2.4 KB (agent 0x660 = 1,632 B, grid nodes 112–252 B, render-context slot 500 B).
  - Per posed man, pose/palette arenas add ~4.6–4.9 KB (1,000,008 B blocks, never freed).
  - The slope is 2.4–7.4 KB/man. [M: recalled census 2026-10-18]
  - Our storage is one `VirtualAlloc(MEM_RESERVE)` arena plus external reserves (`native_battle_storage.cpp:146-171`), and `receipt[12..19]` carry reserved/committed bytes.
- **New-state estimate at 80k [INFERENCE]:**

| Item | Size at 80k |
|---|---|
| Hot SoA (~114 B/entity) | 9.1 MB |
| Output SoA (double buffer) | 9.1 MB |
| `CaptureWord` / `MovementWord` / `BrainWord` | 2.6 + 3.8 + 2.6 MB |
| Pair/contact buffers (`P = max(4096, entities/2)` × 24 B) | 1.0 MB |
| Effect-log worst case (16 B × ~8 effects × 74k) | ~9.5 MB |
| Spatial counts (32 × 10,000 B bitsets + sort keys) | ~1 MB |
| Lane context sets (~9, LOCO precedent) | census needed |
| Worker stack reservations | counted VA; check `stack_bytes` |
| **Total new** | **~38–45 MB** |

- **VA released:** killing the brain mirror frees ~8 MB (`brain` 4 B + `intents` 32 B + `brain_outputs` ~60 B, ×80k).
- **Gate:** every wave reports `arena_reserved_bytes + external_reserved_bytes` before and after, and the live A/B runs with `--va-watch`. A wave that adds more than its budgeted VA does not ship. The total new budget is ≤ 48 MB. [INFERENCE: set by me, to be ratified against P6]

## 3. Native boundary contract

**Stock code that remains** (we do not own it):
- Render and animation consumption of native pose and palette.
- UI.
- Replay input decode.
- All out-of-battle code.
- Until W9: site2 (Armies/formation).
- Until W6: the native relink chains.

**Where data crosses:**
1. **Native → us**, only in gather phases (S1) and the capture-delta phase. Lanes read native memory only through snapshotted words. The owner mutates nothing during a gather barrier.
2. **Us → native**, only on the owner thread, inside the existing `Collision/Brain/Movement/FinishTick` windows, in occurrence order. Publication is the field-diff plus the four relinks (811ED0/811D50/7EFDD0/7EFA80) and `62DFF0` and `6718F0`.
3. **Presentation**: lanes read native inputs. The ordered hash-index insert stays on the owner.

**Obligations that must not widen** (open items per ledger readiness: startup 348/2, closed-LIVE root, callback reentry):
- No new call-site hooks and no new native callbacks. The only hooks stay `FormationAssignGate` and `FormationCacheAssignGate` (`native_battle.cpp`).
- The invocation phase machine (`Closed → Idle → Preparation → Prepared → Collision → Brain → Movement → Closed`) is unchanged. Any out-of-sequence call still ends in `FailInvocation`.
- Workers never call into native code and never take locks the game holds. Native code is called from the owner thread only, from inside an existing hooked window.
- `Stop()` and `DisarmFormation()` ordering is unchanged. Effect-log buffers are released with the arena (`storage.Release()`).
- No persistent raw native pointers across ticks. Rows are keyed by `BattleId`/`BattleStructuralId`, and the address binding is rebuilt per capture.
- Lane faults refuse before mutation (existing `CaptureGatherFaults` behavior). Pool refusal runs the identical partitions serially, which is not a different algorithm.

## 4. Staged waves

Ranked by measured (or designed) ceiling per risk. Each wave has one owner per file and is independently buildable. The standing gate for every wave, called **G**: the 3 battle ctests (capacity/consumers/determinism, canonical digest bit-identical, or a ledgered observation change), 38 movement cases / 4,914 checks, oracles, partitions {1,3,9,32}, and a live 300 s A/B with exits 0/0.

| Rank | Wave | Expected saving | Risk | Tick after (est.) |
|---|---|---|---|---|
| 0 | **W0 probes** | 0 | none | 326 |
| 1 | W1 partition oversubscription | 8–11 | low | ~316 |
| 2 | W2 presentation lanes | ~10 | low | ~306 |
| 3 | W3 M0+M1 movement split | 60–68 | medium | ~242 |
| 4 | W4 B1 brain fused ordered | 52–62 | medium | ~187 [D: Round 1 total ≈190] |
| 5 | W5 lane-compare capture sweeps | 10–15 | low-medium | ~175 |
| 6 | W6 M2 relink collapse / chain retirement | 7–9 | high | ~167 |
| 7 | W7 B2 brain lanes + effect log | ~28 | high | ~140–150 [D] |
| 8 | W8 collision CPU diet + owned spatial + authority cutover | up to ~55 | **unproven** | ~90 |
| 9 | W9 site2 ownership | up to ~13 | **unproven** | ~77 |
| 10 | W10 tail/residue + brain to 10 + FP-envelope fusion | ~28 | **unproven** | ~48.7 [INFERENCE] |

### W0 — Round-0 probes (no behavior change)

All new measurements use the existing probe pattern: a 64 B `<II7Q>` struct (sequence, version = 1, 7 counters) published through a seqlock, as with `g_collision_stream_probe` (`native_battle.cpp:41-54`).
- **P1 phase-labelled pool census:** chunk CPU, wall, max/mean imbalance per `phase_id`. This replaces the current whole-pool figure of 145 ms CPU and 4.69× overlap.
- **P2 brain census:** per occurrence, `CanReadAhead` pass/fail with the reason, arm taken, and RNG draws per arm. This feeds the B1 gate and P7.
- **P3 movement census:** fraction of occurrences owner-only/fenced, `PublishOccurrence` inclusive cost.
- **P4 collision CPU split:** prefilter / refine / predict / publication CPU per tick, against native. This is the go/no-go probe for W8. If collision CPU cannot fall to roughly 55–65 ms, the ≤ 48.7 target is not reachable.
- **P5 site2 census:** `--profile-site 2` plus who consumes sites 18/33/34 output and what they write. Gate for W9.
- **P6 VA census:** lane context set size, stack reservations, effect-log bounds at 74k and 80k.
- **P7 RNG draw trace:** draw count and ordinal per arm and per occurrence, and the order against native.
- **P8 pose-writer audit:** list every writer of pose/heading outside the owned mover (native tail, attached, platform, artillery) to define sole-writer rows for authority cutover.

### W1 — Partition oversubscription
- **Change:** `partition_limit` → 32 fixed logical ranges across 9 participants. Collision currently uses `workers+1 = 9` static contiguous partitions, and the straggler sum is 19.1 s of 20.5 s wall in the 600 s profile. [M: ledger `scalar_profile_parallelism_audit`]
- **Files:** the binding/partitions source (`BattleBinding.partitions`), and `native_battle_schedule.cpp` only if the formula needs dynamic claim ordering. The result remains ordinal-addressed.
- **Gate:** G, plus P1 imbalance must drop and total chunk CPU must not rise materially.
- **Rollback:** revert one constant. No state changes.

### W2 — Presentation lanes
- **Change:** `CaptureNativeInputs` becomes lane-gathered. Only the hash-index insert stays ordered (`native_battle_presentation.cpp:146+`, publish ~565–625).
- **Gate:** G, and the presentation digest identical across partitions.
- **Rollback:** the serial path is kept for qualification only, not as a runtime fallback.

### W3 — Movement M0 + M1
- **M0:** `MovementWord` of 32–48 B per list position: record, serial, row, target (`vt+0x10`), `vt+0x74`, flags (A1/A3/F0/B4/B5/EC), owner `+0x10`, pending `+0x18`. It is fenced by `MovementMutationEpoch` plus the per-row dirty bitmap. `FinishMovement` becomes a lane pass instead of the owner mirror (`adapter.cpp:1059-1073`).
- **M1:** split `PublishOccurrence` (`adapter.cpp:930-1057`) into a lane half and an owner half.
  - **Lane half:** compute, extent leaf `0x64C780`, sweep, resolve, env, terrain height. It writes an ordinal-indexed `LaneResult`.
  - **Owner half:** field diff and four relinks in occurrence order. Owner-only or fence-redo occurrences run the exact legacy path. Epoch check per commit.
- **Files:** `native_battle_movement.cpp:57-143,193-323`, `native_battle_adapter.cpp:313-351,435-557,805-1073`, and `native_loco.h` for the worker-shaped services (`kntwr_env::WorkerContext`, `kntwr_resolve::WorkerCatalog`, `kntwr_sweep::WorkerScene`). A single owner per file.
- **Probes first:** P3. Gate M1: `PublishOccurrence` inclusive ≥ 35% of site13 and ≥ 85% of occurrences owner-only-free.
- **Gate:** G, plus a mapped-image differential against legacy `PublishOccurrence`. **No-go if site13 > 40 ms after the wave.**
- **Floor:** the LOCO owner replay at 0.19 µs/occurrence including relinks gives ~14 ms at 74k. [M, scaled]
- **Rollback:** the qualification library keeps the legacy `PublishOccurrence` as the oracle. The shipped runtime has no fallback toggle: the wave is reverted at build level.

### W4 — Brain B1
- **Change:** `kntwr_brain_hot_step::RunOrdered` fuses Begin → Motion → Continue → Fatigue → Complete → Heading → End under one `OrderedScope`. `BrainWord` is lane-gathered (active, `vt+0x0C` class, `CanReadAhead`, stat). The `BattleIntentRecord` row is built from the word.
- **What it removes:** the per-singleton scaffolding of `RunBattleBrain` (`native_battle_brain.cpp:136-281`): 3× `CaptureBattleReceiver`, 3× `RunBatch`, `ExecuteBattleSchedule` fxsave/SEH/fxrstor (`native_battle_schedule.cpp:22-48`), 4× `OrderedScope` (`native_brain_hot_step.cpp:58-72`), and per-action fatigue capture (`native_battle_units.cpp:57`).
- **Probes first:** P2. Gate B1: scaffolding ≥ 55% of site6. **No-go if site6 > 70 ms after the wave.**
- **Gate:** G. Brain digest identical.
- **Rollback:** build-level revert. The legacy per-singleton path remains the qualification oracle.

### W5 — Lane-compare capture sweeps
- **Change:** extend the existing lane-gather precedent (`capture_lane_gather`, `CaptureWord` 32 B, qualification audit oracle re-reads native and asserts equality, production `native_battle_adapter.cpp#E181`).
- **Gate:** G, plus the audit oracle.

### W6 — M2 relink collapse / native-chain retirement
- **Change:** stages A–G in `analysis/native-grid-reader-closure.md`. Chain retirement is a committed root decision. Any order-changing delta relink still needs a separate approval.
- **Risk:** high, because it touches native grid readers and the closed-LIVE root.
- **Gate:** G, plus closure of every native reader named in the stage doc.

### W7 — Brain B2 lanes and effect log
- **Change:** the MOVE-node marching arm and finalizer run as lane kernels; effects go to the ordered log (§2.4). The 0x819770 closure's own-state writes (`R+0xD4..R+0x1A7`, `R+0x44C..457`) are lane-local. Reuse `native_move_node.cpp`, `native_node.cpp`, `native_idle_node.cpp`.
- **Proof obligations:**
  - P2/P7 show ≥ 60% pure-arm occurrences.
  - The read-set guards cover the cursor semantics. The `0x585D10` cursor advances by 4 even if a callback repoints the list, and only `end` is reloaded.
- **Risk:** this is the closest design to the documented negative result on lane step bodies (§5). It proceeds only if B1 data shows a pure-arm fraction above the gate and redo rate stays below a ledgered bound.
- **Gate:** G, plus redo rate ≤ a bound set from P2, plus a mapped differential.

### W8 — Collision CPU diet, owned spatial, authority cutover (unproven)
- **Contents:**
  - Pose column as authority on sole-writer rows. Pose capture (16.6 ms) is then gone.
  - Spatial build as counting sort in lanes (9.0 → target ~1.5 ms).
  - Pair stream already cuts publication 68.1 → 19.6 ms [M]. The next step is effect-free publication into columns.
  - CPU diet on compute (27.6 ms wall, ~130 ms CPU [INFERENCE]), guided by P4.
- **Files:** `native_battle_collision.cpp` (`PrefilterPair:96`, `RefinePairShape:125`, `RetainRow:178`, `ComputeRange:214`, `Publish:296`), `native_battle_spatial.cpp`, `native_battle_state.cpp`.
- **Floor:** the design lists 15–22 ms. The 11 ms budget is below it. **Do not schedule this wave until P4 is on file.**
- **Open design item:** the "Phase 2 worker Predict hoist" is FROZEN and unapproved. Do not start it without separate approval.

### W9 — Site2 ownership (unproven)
- **Change:** own the formation/Armies slice that nests sites 18/33/34. Needs P5.
- **Floor:** ~13 ms [D]. The 10 ms budget is below it.
- **Risk:** it contains the formation assign hooks and the startup 348/2 path. It must not widen the open readiness items.

### W10 — Residue, brain to 10 ms, FP-envelope fusion (unproven)
- **Change:** one FP envelope per phase (−5–8 ms [D]), dirty-epoch deltas only, and the last brain pure-arm ownership (0x658C50/0x64DE80 approved).
- **Gate:** the final 600 s acceptance run. Mean ≤ 48.7 ms at 74k and a partition-invariant digest.

## 5. Counterexamples, risks, and what CANNOT work

**Carried-forward negative results:**
- **Speculative lane step bodies in brain-hot.** Agents run slower than serial. `BRAIN_WORKERS` measured 10.3 µs/occurrence at 71% commit (`analysis/native-brain2-design.md:212-228`). A lane needs the snapshotted list, words and per-member guards. W7 differs only by being pure over a gathered word with guards. If P2 does not show the pure-arm fraction, W7 is dead.
- **Frontier parallelism.** Frontiers are singletons and a wide frontier never forms for ordinary men (`+0xEC != 0`, `CanReadAhead` fails at `native_brain_hot_step.cpp:646-680`). Wide frontier lane-run covers only Motion/Fatigue/Heading, so the ceiling is ~1.2×. [M: `FINDINGS.md:107`]
- **Native-call batching.** Native calls are order-dependent. Only FP-envelope fusion (~5–8 ms) survives.
- **Epoch-gated skip.** Not viable. The columns change every tick, so change filters buy nothing. [research: ecs-dod-architectures]
- **Accepted-only shaped streams.** Streams that retain only accepted pairs are refused. The retained design keeps all prefilter survivors per row, with all-or-nothing `kRefused` row fallback (1.5% of rows).
- **Cross-phase pipelining.** Phases cannot overlap, because each consumes the previous result and native order is observable.
- **Factorio-style failure modes:** memory-bound parallelism gave only 0.5 → 0.39 ms (electric networks), and false sharing on adjacent per-lane outputs hurts. Lane outputs must be cache-line separated.

**Per-wave risks:**
- **W1:** more ranges mean more claim overhead. Mitigation: P1 must show total CPU flat.
- **W2:** presentation hash-index insert order. Keep it owner-ordered.
- **W3:** the legacy `PublishOccurrence` order of the four relinks is the contract. A lane half that reads state another occurrence's relinks changes would be wrong, so the fence/epoch check is mandatory.
- **W4:** the saving rests on the 55% scaffolding claim [D]. P2 settles it.
- **W5:** capture words go stale if native mutates mid-gather. Barriers prevent that.
- **W6:** order-changing relink, so separate approval. Touches the closed-LIVE root.
- **W7:** redo-rate blow-up. Unknown pure-arm fraction. Closest to the prior negative.
- **W8:** the whole wave's premise (CPU 2.5–3× cut) is unmeasured. Authority cutover needs P8 to prove sole-writer rows.
- **W9:** touches the startup hook path. Readiness items 348/2, closed-LIVE root and callback reentry must stay open and not widen.
- **W10:** the arithmetic sum of unproven floors. If any of W8–W10 misses, the end state is 60–90 ms.

**Failure outcomes, stated plainly:**
- If P4 shows collision CPU cannot fall below ~75 ms, W8 does not land and the owned tick ceiling is ~60–65 ms (still ~1.5× faster than native, not 2×).
- If P2 shows a low pure-arm fraction, brain stops at ~45–55 ms and the budget row of 10 ms is unreachable.
- Multiplayer remains uncertified, and no wave claims otherwise.

**Rollback model for every wave:** the shipped runtime has no hidden fallbacks and no runtime toggles. Each wave is reverted at build level (the previous ship stays in `F:\NTW2\dist`). The legacy paths remain in the qualification library as oracles, with differential tests against the owned paths. Redo/refusal paths are counted in the receipt and reported, never silent.