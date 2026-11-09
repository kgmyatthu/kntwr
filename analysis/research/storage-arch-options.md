# Storage-ownership staging strategy for KNTWR

## Summary

- **Placement ownership does not remove capture or replay.** Capture and replay exist because native readers and writers run concurrently or in unknown order. They do not exist because records are scattered. The ledger says this directly: `waveg_design.floor_verdict` reads "Remaining mass is native-order-dependent serial work (site2 ~13, collision replay ~10, movement owner replay ~14, brain 658C50+ordered scaffolding ~25, capture windows ~5). Below ~70 requires replacing native-record storage, not trimming reads."
- **Stage 1 should be option A for the soldier-agent family, behind a measurement stage S0.** It is the only option that is fully reversible, needs no native-code closure, and can be judged by a cheap discriminating test: does stock native, with no owned paths, get faster from placement alone?
- **48.7 ms is only reachable if the brain and site2 closures are eventually translated.** That is the S5 point of no return below. A+D+S3 alone should land around 135–150 ms [I].
- **Evidence gaps.**
  - The StorageInventory and BoundaryCensus outputs are not on disk. My grep of `work/tmp` and `analysis` found no BoundaryCensus artifact. Per-family cost is therefore a parametric model, with the one measured calibration point being the W9 notify closure.
  - Items marked [I] are inference.
  - Realisation discount: waves historically realised 15–60% of their design estimate. W8 predicted a larger win and delivered −2.8 ms. W9 predicted 10–13 ms and delivered +2.7 ms, a net loss.

## Why the cost families survive each option

Native readers (brain 658C50, UI, others) need current native bytes at the moment they read. Only three ways satisfy that:

1. **Write eagerly.** This is today's replay. It costs the same stores wherever the record lives.
2. **Intercept reads.** This is page guard or VEH. It is infeasible on hot arrays: `native_grid_probation` measured 1.84 M traps from a single reader (a main-thread UI ray-pick, 0 writes) in one run. It is usable only for census builds.
3. **Translate every reader.** This is closure. W9's notify subtree needed at least 21,479 rows with 52 unresolved indirects, and the closure was killed because it writes shared state through an unregistered vtable (0x1323BB0 → 582DD0).

Everything below is a different trade among these three.

## What each option buys

### (A) Layout-preserving owned arenas

**Mechanism.** Hook the allocation site (the 0x660 agent `new`, the render slots, the grid nodes) and route free by arena-range check. Records stay bit-identical and native code is unchanged. Exhaustion falls back to the native heap with a counted refusal.

**Genuinely buys:**
- Dense, creation-ordered placement. The replay and capture sweeps stop chasing scattered heap pointers.
- Fixed per-family strides, so sequential sweeps are possible and software prefetch (SSE `_mm_prefetch`, portable) becomes useful. The Factorio linked-list precedent is a 9–13% gain from prefetch alone.
- Page-aligned per-unit regions.
- A precondition for D and for page-level undo journals.

**Does not buy:**
- Dirty tracking of native writes. Generation stamps at fixed offsets are only bumped by writers we control. Native writers never bump them.
- Any deletion of serial native work.

**Cost families touched** (all [I], single-digit ms):

| Family | Floor ms | Estimated saving |
|---|---|---|
| capture | 5 | −2 to −3 |
| movement replay | 14 | −3 to −5 |
| collision replay | 10 | −2 to −3 |
| brain | 25 | −2 to −4 (native code itself gets faster) |
| site2 | 13 | −1 to −2 |

Total is roughly −8 to −15 theoretical. Realisation-discounted, about −5 to −8.

**Determinism.**
- Allocation addresses change, which is a hazard if native logic is pointer-value-sensitive: pointer-keyed containers, pointer-ordered sorts, address hashes. This is unknown.
- Arena bump order must be main-thread-only or otherwise deterministic. The game heap has TLS arenas (`allocator-thread-init-evidence.json`), so confirm where `new 0x660` runs.

**Multiplayer.** Same-build only, identical arena policy on all peers.

**VA.** Roughly neutral because it is 1:1 placement, plus page-alignment slack. It needs an early `MEM_RESERVE`, because the process is 32-bit and a late reservation may fragment. The existing precedent is `native_battle_storage.cpp:158`.

**Failure and rollback.** Arena exhaustion falls back to the heap, counted. Counted refusal is still possible. The whole change reverts at build level.

**Length.** 2–3 waves.

### (B) Per-family column migration with translated accessors

**Mechanism.** The W9 operand-translation kernel at scale.

**Hard constraint.** Operand translation only applies inside cloned code. Any native function that is not cloned still dereferences the native record. So B only deletes native storage for a family whose entire reader and writer set is cloned. Otherwise it degenerates into option C.

**Cost model per family f:**
- `cost_f ≈ Σ_{functions touching f}(rows) + I_f`, where `I_f` is unresolved indirects that must be proven or fail-closed.
- Calibration: one subtree cost ≥21.5k rows and 52 indirects and was killed.
- The model has three inputs I could not obtain: touchers per family, rows per toucher, and indirect density. These are the BoundaryCensus outputs.
- The pose audit gives one data point: 840 call sites through `[reg+4]` pose-setter virtuals, 52 through `[reg+0x54]`, 32 through `[reg+0x58]`. Those are untypable statically, so a hidden writer can exist, and only a runtime probe closes that gap.
- The kill criterion is the W9 lesson: a closure with unresolved indirects, or one writing foreign state, is refused.

**Which families can plausibly close** (ordered by likely closure ease [I]):
1. Collision records and grid nodes. The relink alone is only 1.6–2.0 ms/tick, with M2 relink 7–9 ms awaiting separate approval.
2. Driver 0x5C. This is the bounded ~108-row notify slice, 0x5C COW, contingent on the live branch share.
3. Command queue nodes (8 B) and the shared manager queue 8020B0.
4. Soldier-agent hot columns (pose, Tier-A sole writers, about 75% of rows).
5. Unit 0xE38.
6. Formation 0x2794.

**Deletes (end state).** Brain 25 (the 658C50 subtree), site2 13, and both replays, because translated readers read columns directly. This is the only option that does.

**Determinism.** Matches the existing blueprint scheme: 32 logical ranges, ordinal addressing, per-range buffers concatenated in range order, x87 0x027F and MXCSR 0x1F80, and digests bit-identical across partitions {1,3,9,32}.

**VA.** Adds 38–45 MB of state at 80k (blueprint §2.5, budget ≤48 MB). The native layout cannot be freed while any uncloned reader exists.

**Failure and rollback.** A counted refusal is possible while the native record is still maintained. Once native writes are removed, refusal means a full materialize-all, which is the replay cost.

**Length.** 4–6 waves per closed family. The brain family is open-ended and has an unknown-closure risk of the same kind that killed W9.

### (C) Hybrid: hot columns plus a native cold mirror with write-through

**Mechanism.** Hot columns are authoritative for owned phases, and the native record is written through.

**Honest assessment.** This is essentially today's architecture. `BattleHotSoA` and `BattleColdSoA` (`src/battle/native_battle_state.h:121-153`) are mirrors, with pose-column authority only for sole-writer rows. Eager write-through is the replay cost already being paid. C only saves anything if write-through becomes sparse (only the fields native readers will read) or lazy.

**Sparse write-through is the productive form.**
- It needs a per-field live-reader census. The static route is the BoundaryCensus. The dynamic route is the VEH census in S0.
- It removes the capture reads of fields whose sole writer is owned, and the replay stores of fields no native reader reads in the next phase.
- Prior evidence: W8 compare-and-patch skips all engaged with zero mismatches but gave only −2.8 ms, because the lane prefix reads remain. Skipping stores without eliminating reads is not enough.

**Deletes** (estimated, [I]): partial replay, collision 10 → ~5 to 7, movement 14 → ~8 to 11, so −6 to −10 combined. Brain and site2 untouched.

**Determinism.** Same as B for the owned side. The mirror is exact for the live-field set.

**Multiplayer.** Same-build only.

**VA.** About +5 MB for 64 B/entity hot columns at 80k (5.12 MB, ecs digest).

**Failure and rollback.** Counted refusal is possible. Falling back to full write-through is simply today's behaviour.

**Length.** 3–5 waves.

**Point of no return.** The first field that loses its eager write-through. If the census is wrong, a native reader silently reads stale bytes, and there is no fail-closed backstop. This is the key risk, so it is gated on a census that shows zero native reads in the stale window.

### (D) Own the allocators plus write-detection

**Do not use faulting detection in production.** Page-protection faults on hot arrays are dead, per the 1.84 M trap measurement.

**Use `GetWriteWatch`/`ResetWriteWatch` instead.** It needs `VirtualAlloc(MEM_WRITE_WATCH)` and so presupposes arenas (A).

**What it delivers.**
- A kernel-tracked dirty-page set with no fault per write. `WRITE_WATCH_FLAG_RESET` makes the read-and-reset atomic against concurrent writers.
- A page-granular dirty set (4 KB ≈ 2.5 soldier records) that replaces compare-reads of clean pages.
- Capture skips only for pages that were not written, so the speed-up depends on the dirty density.

**Weaknesses.**
- The brain writes all moving soldiers every tick, and pose is changed for ~75% of rows. A moving battle gives a dense dirty set and little saving. A stationary or melee phase gives more.
- It cannot attribute writes to a thread or function, so it cannot repair W9's closure death. W9 failed because 80% of units hit the notify path that writes shared manager state. Every batch would dirty the shared page, forcing a serial redo.
- Whether Windows implements write-watch by hardware dirty bits or by write-protect faults is unverified [I]. If faults, a dense 32k-page dirty set is dead (~65–100 ms at ~2–3 µs a page).

**Deletes** (estimated, [I]): capture, −3 to −6 within the capture 5 plus the capture_seal 12.5 stalls. The ledger's lever 1 (D3e registry-stable skip, 4–9 ms) overlaps this, so these are not additive.

**Determinism.** The dirty set is a conservative superset and is deterministic given identical writes. It only decides which reads are skipped, so a false positive is harmless. A missed dirty page would be a defect. Kernel-mode writes (file I/O into the arena) may not be tracked [I], so arena pages must be kept off I/O targets.

**Multiplayer.** Same-build only.

**VA.** Neutral on top of A, plus a 128 KB result array at 32k pages.

**Failure and rollback.** If the API fails or the cost exceeds budget, fall back to full capture. Counted refusal is possible.

**Length.** 2 waves on top of A.

**Qualification use (the stronger role).**
- A VEH page-guard census build, non-production, gives exact per-field reader and writer EIP sets. This is the dynamic BoundaryCensus, and it closes the pose-audit probe gap (c1 tail-writer = 0, c2 inter-tick writer = 0).
- It is not a proof, because it only observes live paths. That is why S3 and S5 are gated on closure rather than trusted to the census.

## Comparison

| | A arenas | B columns | C hybrid | D write-watch |
|---|---|---|---|---|
| **Replay (movement 14, collision 10)** | partial: −5 to −8 [I] | deletes at end state | sparse: −6 to −10 [I] | 0 |
| **Capture 5 (+12.5 seal)** | −2 to −3 | deletes | partial | −3 to −6 [I] |
| **Brain 25** | −2 to −4 (locality only) | deletes only if 658C50 closure translated; W9-class risk | 0 | 0 |
| **Site2 13** | −1 to −2 | deletes only if notify closure translated | 0 | 0 |
| **Native code changes** | none | cloned readers required | none for the mirror | none |
| **Determinism** | pointer-value sensitivity unknown | blueprint scheme | same as B | superset, deterministic |
| **VA** | ~neutral | +38 to 45 MB; native layout kept | ~+5 MB | ~neutral |
| **Counted refusal possible?** | yes (heap fallback) | yes until native writes removed, then materialize-all | yes (full write-through) | yes (full capture) |
| **Reversible?** | build and runtime fallback | until native write-through removed | until a field loses write-through | build and runtime fallback |
| **Length** | 2–3 waves | 4–6 per family | 3–5 | 2 |

## Staged roadmap

Each stage lists mechanism, estimated deletion in ms, and the gate to proceed.

**S0: measure before building (1–2 waves). Reversible; nothing shipped to the game path.**
- Mechanism:
  - A `GetWriteWatch` micro-benchmark on a 130 MB `VirtualAlloc` region in a 32-bit process, both dense and sparse dirty.
  - A placement-invariance test: run the same battle twice with different arena base offsets and compare tick digests.
  - A VEH field-level census build (qualification only) to produce BoundaryCensus numbers and close the pose-writer probe.
  - A check of whether `new 0x660` runs only on the sim thread.
- Deletes: 0 ms.
- Gate:
  - `GetWriteWatch` plus reset ≤ 0.5 ms/tick on dense dirty, with no per-write fault cost.
  - Digest identical under placement shift.
  - Census complete, per-family touchers counted.

**S1: A for the soldier-agent family (2–3 waves). Reversible.**
- Mechanism: hook the allocation site, route free by arena-range check, fall back to the heap with a counted refusal.
- Deletes: −5 to −8 ms realised, estimated [I].
- Gate:
  - Native-control A/B with owned paths off: ≥4% (≈4 ms of 97.3) faster. If stock native does not speed up from placement, locality is not the lever and A is dropped.
  - Or owned-path capture plus replay down ≥6 ms.
  - Digest bit-identical, zero unintended refusals, VA within +X where X is set after S0.

**S2: D on the A arenas (2 waves). Reversible.**
- Mechanism: write-watch dirty pages replace compare-reads on clean pages.
- Deletes: −3 to −6 ms [I], overlapping lever 1.
- Gate:
  - Skip fraction ≥50% of pages on a stationary phase.
  - Net capture reduction ≥3 ms in a 600 s moving replay.
  - Zero mismatches against full capture (the audit oracle compares skipped pages).

**S3: C, sparse write-through by field (3–5 waves). One-way per field.**
- Mechanism: stop writing fields no native reader reads in the stale window.
- Deletes: −6 to −10 ms [I].
- Gate: a census showing zero native readers of that field in the stale window, plus a post-hoc audit oracle at zero divergence.

**S4: B for closed families (4–6 waves per family). One-way at the point native writes are removed.**
- Candidates: collision and grid, driver 0x5C slice, command queue.
- Deletes: site2 toward 13 → single digits (unmeasured), plus the M2 relink 7–9 ms if approved.
- Gate: the family's BoundaryCensus shows closure rows within budget and 0 unresolved indirects. Otherwise kill, as W9 was. Do not start a family without the numbers.

**S5: B for brain and soldier-agent 658C50 (open-ended). Point of no return.**
- Deletes: brain 25 and the remaining site2.
- Gate: the same closure criteria, with a parallel-determinism digest across partitions {1,3,9,32}.
- This is where 48.7 is decided. Without it the ledger's own bounds say ~117 at best with everything else.

## Reversibility and point of no return

- **S0 through S2 are reversible.** Native records stay bit-correct at every native-read time, so any of these can be reverted at build level, and the runtime fallback (heap, full capture) is retained.
- **S3 is the first one-way step, per field.** It removes eager write-through. If the census missed a native reader, that reader gets stale bytes silently, so the gate is a census plus an audit oracle.
- **S4 is one-way per family.** It is reversible only while the materialize-all path is retained.
- **S5 is the full point of no return.** Once the brain is translated and native records are no longer maintained for it, reversal is a rebuild. Keep the materialize-all refusal path until the cutover is complete.

## Recommendation

**Stage 1 is S0 followed by S1 (A on the soldier-agent family).** The cheapest discriminating gate is the native-control A/B: if placement alone does not make stock native ≥4% faster, locality is not the lever and the program should skip to the census-driven C and B work. If it does, A is also the prerequisite for D, for the page-level undo journal, and for a deterministic arena policy.