# Changelog

All notable changes are recorded here. Versions follow `X.Y.Z`; the single source of truth is
`project(kntwr VERSION X.Y.Z)` in `CMakeLists.txt`.

## [Unreleased]
- For players and AI, the native army-loss morale penalty now requires an alliance to have at most 20% of
  its starting weighted strength left and opponents to have at least three times its current weighted strength combined.
  Only this check excludes broken and routing units on both sides. Rallied units count again next tick.
- Crash dump writing is now off by default. Use `--crash-dumps` to capture up to two dumps per process.
  Qualifying first-chance exceptions can cause a hitch while a dump is written, even if the game continues.
- Run `KNTWR.exe` without flags for large battles, eight workers, mounted officers with normal infantry spacing,
  cavalry orbit and drag-out formation rounding. Wounded animations for shot casualties are disabled.
  AI controller histogram and geometry optimizations are on; KNTWR no longer pins the tick to a performance core.
  Multiplayer requires matching builds and settings. Remove old presets and individual feature switches from
  shortcuts: the launcher rejects them, including opt-outs mentioned in earlier entries below. See
  [Launcher options](README.md#launcher-options) for the remaining controls. Profiling and render diagnostics
  add overhead; render diagnostics disable impostor upload reuse automatically.
- KNTWR now falls back below 128 MiB of free virtual address space or 64 MiB in the largest contiguous block
  for two consecutive samples. Optimizations return automatically once enough space stays available.
- Removed retired experiments and their receipt fields. The launcher no longer requires army-parallel probe
  exports from the runtime DLL. `--profile-site` accepts sites 0–105; sites 106–109 belonged to
  the retired collision census. Gameplay defaults are unchanged.
- Large battles now reserve 262,144 impostor submission tasks instead of 65,536, preventing crowd-dependent
  omissions at the old limit. This adds 8.25 MiB per manager; range capacity is unchanged.
- Oversized impostor batches are split into index-safe draws instead of wrapping 16-bit indices and repeating
  earlier soldiers in place of later ones.
- Distant-actor hiding now uses the native visibility path with one 1400-world-unit cutoff instead of a separate
  actor-tracking table. Actors can reappear at 1400 units rather than below 1330, subject to native visibility.
  There is no fade or hysteresis; crossing or hovering near the cutoff can cause visible popping.
  The `far_cull` receipt block now reports installation and failures without per-actor counters.
- Identical impostor vertex uploads are now reused within a frame by default with `VISUAL` or `--features all`.
  Use `--no-impostor-stream-reuse` to opt out or run frame or render diagnostics. One fixed replay measured 1.78%
  lower average frame time (27.34 → 26.85 ms); outliers remain. See the README for measurement limits.
- Visual preparation that starts while the worker pool is busy now rejoins workers once available, without restarting
  completed work. The existing global `--no-pool-rejoin` opt-out restores the legacy fallback. One matched 120,253-man
  fixture measured about 14.6% lower average frame time (32.10 → 27.43 ms); see README for limits.
- Cloth uploads repeated across render passes in a frame are now reused instead of re-sent; native draws are unchanged.
  On by default with a `--no-cloth-stream-reuse` opt-out and receipt counters. One matched fixture measured about 10%
  lower average frame time (31.7 → 28.5 ms); other scenes and machines are not measured.
- Large effect-list erases avoid repeatedly recalculating the copy boundary. Every erase still shifts its remaining
  pointers immediately, and native callbacks and destruction keep their original order. Applies to remaining suffixes
  of at least 1,024 pointers; shorter suffixes use the stock path. On by default (`--features all`) with a
  `--no-effect-erase` opt-out and receipt large-shift attempt/use/refusal counters. One separate matched fixture
  measured about 3.1% lower average frame time (28.6 → 27.7 ms) with equal tick digests over 1,284 common records;
  the 13 ms target is still not met.
- 120,000-man large battles: soldier, unit, collision, locomotion and AI stages now do most of their work on the
  worker pool with ordered owner publication. On a 120,253-man replay the tick measured median 62.8 ms, p95 75.8,
  p99 81.8, max 113.5 on efficiency cores (was median 148 ms). Each feature is default-on with a `--no-…` opt-out
  and receipt uses/fallbacks counters. Results are identical between runs of the same build and flags and between
  `--workers 4` and `--workers 8`; they can differ from the stock game. New `--tick-digest[=end]` and
  `tools/compare_tick_digests.py` check this. KNTWR issues no software prefetches and sets no affinity or priority.
- Fixed: a stall at about tick 1046 and a crash at tick 1100 in 120,000-man battles (cavalry pursuit requests were
  handled on workers for 1.0 s where the game stops at 0.5 s); address-space exhaustion from retained soldier link
  buffers; a crash at tick 1018 when an army queue slot was recycled.
- Large battles: pose scratch requests larger than one 1,000,000-byte block (20,834 or more actors sharing a pose
  group) now get a block of their own instead of overrunning it.


- P1 storage ownership: explicit `--arena` reserves 136 MiB early and places
  load-only soldier-family records in a 16-byte-aligned bump arena, committing
  1 MiB at a time without changing native layouts. Default remains off, including
  `--features all`. `--arena-shift=N` requires `--arena`, accepts 0..4095, and
  offsets the first placement by N*64 bytes for placement-invariance probes.
  The native SYSTEM constructor store (0x593DBC) opens the single-threaded load
  window; the first tick closes it. Provider allocation/free slots are shared
  with the existing allocator census, arena frees are counted no-ops, and normal
  SYSTEM teardown releases the reservation, including pre-activation load aborts.
  Exhaustion, commit failure, off-owner load requests and out-of-window family
  sizes stay on the native heap with counted refusals. Receipt `record_arena`
  includes installed mode and shift, `arena_reserved`, `arena_committed`,
  `arena_placed_count`, `arena_refused_count`, `arena_foreign_free_count`,
  `births_after_load` and `deaths_observed`. Births count family-sized candidates;
  deaths remain explicitly unsupported/zero because no existing capture keeps
  the death flip across ticks. Live-world detach is refused to keep provider
  ownership safe. The reservation is only released when every placed object has
  reached the arena free no-op; a same-sized non-agent object outliving SYSTEM
  keeps the reservation and provider hooks (receipt `retained_live_objects`,
  mode bits 1..15) and fails the stop cleanly instead of risking a use-after-free.
  Adds an image-independent allocation/lifetime oracle.

- P2 storage-ownership qualification: a non-shipping `KNTWR_QUALIFICATION`
  PAGE_GUARD/VEH census records fault EIP, byte/record offset, thread, phase and
  read/write counts in a preallocated table, aggregates CSV only at report time,
  and restores protections on phase exit or the final budgeted trap. Adds an
  image-independent Win32 mechanics test for exact EIPs, offsets, classification,
  page/phase selection and budget restoration. Other page touchers must be
  quiescent; same-instruction operands are not decoded, so this is not by itself
  a concurrent or complete per-field closure certificate. Disabled builds are
  inert stubs; launcher/runtime wiring is separate.

- Battle instrumentation wave (measurement-only, zero behavior change): four-row pool-phase probe
  (`kntwr_battle::g_pool_phase_probe`: Gather/Collision/Brain/Movement envelope counts, chunk counts,
  summed chunk/wall/max-chunk QPC, pooled dispatches), brain census (`g_brain_census_probe`), movement
  census (`g_movement_census_probe`), collision CPU split (`g_collision_cpu_probe`), shared
  `CommitBattleProbe` seqlock commit helper, and presentation input gather lanes. Live 300 s probe run
  measured 194,409 brain and 129,441 movement one-chunk schedule envelopes per tick (per-action
  scheduling scaffolding), owner movement publication 37.9 ms/tick, and a +52 ms/tick per-call QPC
  instrumentation tax — motivating the Wave B fused brain pass, movement lane publication, and
  flag-gated probe timing. Dead `PublishBattleState` (zero callers) removed.
- Wave B battle restructuring: the brain sweep is one owner completion envelope per sweep (fused
  Begin→Motion→Continue→Fatigue→Complete→Heading→End under one FP scope; per-action schedule
  envelopes, Seal/Publish cycles and the consumerless brain/intent mirror removed; retained Motion
  only; serial-rebinding refusal kept at the Continue/End frontiers). Fatigue keeps genuine
  per-action ordered capture because its own loader callbacks mutate operands mid-capture
  (`native_unit_fatigue.cpp:252-321`) — no fatigue speedup is claimed. Movement gained MovementWord
  lane gather plus lane-computed publication with an owner-ordered commit replay: 16-byte own-row
  input authentication at commit (intrusive link bytes excluded), counted whole-row exact redo for
  changed/new/duplicate/refused rows, strictly forward absolute-cursor owner loop with one fused
  fixed-32-range dispatch per sweep, and joined final mirror (`MovementCommitCounts()`
  observability). Shared dynamic sweep geometry is read under declared sealed-sweep snapshot
  semantics (a `--battle-dod` simulation divergence, `native_sweep.h`); attachments stay owner-exact.
  Battle schedules run 32 fixed logical partitions, and all per-call probe QPC reads are gated behind
  `BattleProbeTimingActive()` (profile/pool-census flags), removing the +52 ms/tick instrumentation
  tax from default runs. A live-only movement livelock (quadratic suffix respeculation) was fixed by
  the forward-only authenticated commit. Qualification: 5/5 battle ctests, movement oracle 74 cases /
  7,159 checks, digests bit-identical across partitions and pool-variant matrices. Live 300 s:
  whole-update mean 326.1→261.4 ms (p99 339.9), brain window −32.5 ms, movement −15.0 ms,
  collision −9.6 ms; brain schedule envelopes 194,409→1 per tick; exact-redo set 12.7 % of
  occurrences per tick. Evidence keys `wave_b_decisions`, `wave_b_live`.
- Wave C hot-path cuts (hardware-portable: baseline SSE2, no topology/core-count assumptions): the
  movement commit authentication hash is four interleaved 32-bit lanes (per word
  `h=(h^w)*0x9E3779B1; h^=h>>15`, rotation finish) replacing 64-bit multiply chains that emitted CRT
  `_allmul` per word — the legacy hash had a real two-bit63-flip collision the new hash rejects;
  NeedsFull gained a cached-raw-source elision with an always-on qualification oracle; spatial
  Prepare runs a stable radix sort, an inverse permutation (no per-record `lower_bound`), and
  lane-parallel cell validation; collision skips the per-pair FP re-establish when the contact Replay
  reports zero native callbacks and lane-dispatches pre-interaction output stores; the brain pass
  authenticates three stock leaf getters at Bind (`32 C0 C3`/`33 C0 C3`/`8B C1 C3`) and elides those
  calls plus redundant FP re-establishes with a pending-deferred-reset bit so every real native entry
  still sees frozen FP state; presentation uses direct native token lookup (token==row proven by
  admission) and lane-side row/scalar capture. Probes-ON QPC is now 1-in-16 sampled in collision.
  Qualification: 5/5 battle ctests, movement oracle 83 cases / 7,681 checks. Live 300 s:
  whole-update mean 261.4→216.0 ms (p99 260.1, 1,272 ticks, exits 0/0), movement −18.6 ms,
  collision −12.0 ms, brain −6.6 ms. Evidence keys `wave_c_decisions`, `wave_c_live`.
- Wave D hot-path cuts (portable, probe-gated evidence from the Stage-0 measurement run): per-row
  movement freshness replaces global-epoch staleness for authenticated bounded writers — Children
  publications (`+0x10/+0x18` zero, slot4 is the stock pose writer) and crew-list Virtual updates
  mark exactly the written rows dirty via one byte per entity, unknown targets keep the global
  invalidation, and clean bound rows commit without rehash (live: 64,879 fresh skips/tick, zero
  owner rehash rows, zero unbounded bumps; always-on qualification oracle counters stayed zero);
  the owner reads the mutation epoch once per iteration step instead of ~4 locked reads per row;
  the brain pass runs ONE ordered FP scope per pass with a lazy FP-dirty bit materialized only at
  native-entry/numeric frontiers (FP control writes ~1.03M→~0.2M/tick; fatigue capture gained a
  before-native hook that preserves the literal frozen-entry invariant); collision row capture and
  pose/lifecycle row capture run in joined lanes (identity admission, SourceMaps, association and
  native callbacks stay owner-serial); a refused capture now clears identity-transaction
  bookkeeping (`CancelIdentityCapture`) so the retry rebuilds retention cleanly. Qualification:
  5/5 battle ctests, movement oracle 110 cases / 9,591 checks. Live 300 s: whole-update mean
  216.0→180.7 ms (p99 212.5, 1,487 ticks, exits 0/0), movement −19.5 ms, collision −9.4 ms,
  brain −5.2 ms. Evidence keys `waved_stage0`, `wave_d_decisions`, `wave_d_live`.
- Wave E capture-delta cuts (retained on counted evidence, not headline speed): W8 lane
  compare-and-patch (lanes gather the full requested prefix into local payloads under the scheduler
  SEH; eligible rows patch from the t-1 mirror, owner `PatchPrefix` never dereferences native),
  D3c admission-only delta over 32 fixed ranges (FNV reject filter plus exact ordered
  record/serial/binding/state-epoch verification; registry/structural/consumer changes force full),
  D3d association delta sharing the per-row dirty plane, and lazy fatigue FP-debt marking
  (`AfterFatigueNative` resets deferred to the next owned-FP frontier; 132,683→≤1 resets/tick).
  Live 300 s: mean 180.7→177.9 ms — not material by itself; retained because every skip engaged with
  zero patch mismatches and zero oracle divergence, and the compare-and-patch plane is the
  prerequisite for a later authority cutover. Evidence keys `wave_e_decisions`, `wave_e_live`.
- W9 army per-unit parallel execution, Stage B (`--army-parallel`, explicit opt-in, OFF; requires
  `--battle-dod`): source-pinned private instruction closure for the army unit step
  (operand-translating kernel over ≤6 contiguous own-graph blocks, integer-only flag preservation,
  member copy-on-write capped at 16×0x660, ~180 KiB leased banks ×4), forward-only stage dispatch
  with per-ordinal full own-span witnesses and counted owner redo, fail-closed `UnknownCallee`
  refusal for any unregistered word, and a monitor drag-ladder hook authenticator
  (`MatchesInstalled`) that demotes an active `0x642C90` detour to a counted callback refusal.
  Serial-vs-parallel digests bit-identical across worker counts in the oracle. First live A/B:
  eligible 169,316/t but computed 0 — ~89 % of live units carry command `0x1321CA4`, whose
  execution closure was not yet registered; net −1.9 ms regression, so the flag stays opt-in-OFF
  until the command closure lands. Evidence keys `w9_s0_census`, `w9_live_ab`,
  `w9p2_refusal_census`.
- B2 brain callee-elision line (K0–K3, now closed): bind-time byte-authenticated elisions of
  no-op/forwarder native callees in the fused brain sweep (K0 node/leaf arms), one `GuardQuiet`
  FP envelope per guard kernel with an owned timer sum/clamp/store (K1), decoded-semantics inline
  kernels for `0x639200`/`0x805880`/`0x53EEE0` quiet arms and an `0xE202F0` loader fast path
  (K2/K3). Every elision is census-counted with a P7 LCG draw-position oracle; missing LCG context
  reports unknown rather than fabricating a draw. Measured: K0 −0.8 ms, K1 −3.6 ms (site 6
  60.7→57.1 ms), K2/K3 flat — line closed with mean 174.1 ms; remaining brain cost is the still-
  native `0x658C50` subtree and owner scaffolding. Evidence keys `b2_k0_decisions`,
  `b2_p2b_p7_census`, `b2_k1_live`, `b2_k2k3_live`.
- Brain owner-scaffolding cuts (design-reviewed, cuts 1–5; Motion column deletion deferred): finalizer
  occurrence-token fast path (`RunOwner` publishes `{receiver, serial, row}`, `Resolve` compares two
  words instead of five loads + `FindCurrent`), the posture `NativeInteraction` now wraps only the
  real native call (the verified-rest path pays no FP envelope), canonical FP-control skip when
  CW/MXCSR already read `0x027F`/`0x1F80`, receiver-only `BattleIntentRecord` (dead Hot dx/dy/dz
  stores removed; Motion storage and `MirrorMovement` unchanged), identity-only brain receiver
  admission (`BattleBrainAdmit` over the retained admission plane with a counted `Ensure` fallback),
  serial-compare-only `StillCurrent` (full legacy predicate retained as a qualification abort
  audit), conditional MXCSR guard envelopes, and a per-sweep authenticated vtable leaf-class memo.
  All fast paths are census-counted in documented spare probe lanes. Live 300 s matched A/B:
  whole-update mean 179.6→176.7 ms, brain 57.6→55.2 ms, p99 229.4→216.4 ms. Evidence keys
  `brain_scaffold_cuts`, `brain_scaffold_live`.
- W9 command-closure round (`--army-parallel` still opt-in OFF; line parked): registered the
  `0x1325470` command class and its measured Tier A/B execution closure (+4,079 instruction rows,
  +142 words; 42k row headroom), typed one-byte member copy-on-write, completion-transition and
  `0x584E10` refusal gates, a private container arena with an exact allocation-site whitelist, and
  byte-grounded corrections to the scout tables (layout-helper virtual `+10`, driver-stack class
  chain, queue offsets confirmed). A spare-lane B0 diagnostic (first-refusal provenance tuple +
  owner histogram, read live at `kntwr_state+0x1AE1C`) identified the live refusal mass as ONE
  unregistered driver vtable `0x1323BB0`; its trivial `+8`/`+10` leaves are now registered, but the
  unit loop statically always dispatches the `+4` notify body `0x582DD0` when drivers are queued,
  and the notify closure is unbounded under the ownership contract (≥21,479 inventoried rows, 52
  unresolved indirect calls, shared manager/terrain/solver mutation) — full closure KILLED; only a
  bounded retry/own-state slice remains as a costed future option. A real intermittent oracle AV
  was root-caused to a test-side `OwnedTls` loader-TLS over-read (racing thread-exit decommit) and
  fixed with an exact host-slot bound plus canary/guard regression; 20/20 loop iterations clean.
  Evidence keys `w9p2_command_closure`, `w9p2_live_diag`.
### Added

- `--battle-dod` (experimental, simulation-divergent explicit opt-in; off by default and never implied by
  `--features all`): owns preparation, collision, brain, formation, movement, and generation-based presentation,
  rather than only movement/cache. Requires a manager-routed tick and main-thread binding, rejects legacy
  experimental FORMATION, and implies snapshot workers plus the brain-hot finalizer. `--large-battle` remains
  a separate selection with its existing restrictions. Example: `KNTWR.exe --battle-dod --features all --workers 8`.
  Compact full-serial/incarnation identities and structurally ordered action occurrences preserve duplicate
  effects; unit/formation/brain preparation, fixed-SSE2 formation computation, assignment solver and spatial/
  collision/movement work are shared with deterministic coarse pool scheduling. Animation/render callbacks
  consume immutable completed generations. One checked battle arena does not include all native external
  storage or retained resident clones; receipt accounting distinguishes shared capacities, private grid and
  worker-stack VA, and padded formation cost-plane rows (not men). No memory saving is claimed.
  Determinism is bounded to matching build/settings/inputs with canonical x87 `0x027F` and MXCSR `0x1F80`;
  multiplayer peers must match, but multiplayer is not certified. Coherent activation/stop forbids local stock
  fallback after active numeric failure. Precommit restore refusal retains coherent owned mode/dependencies;
  postcommit cleanup failure is fatal (runtime diagnostic reason `0xD0D0000D`, not the process exit code).
  A fully cleaned final route-restoration refusal may retain
  a native-only resident bridge in `FAILED`, without restart/retry. This is not a release or speedup claim.
- `--brain-hot=finalizer,dispatch,step,modifier,helper,terrain|all` (experimental explicit opt-in; accepts
  individual names or comma lists): independently replaces six native bodies without requiring BRAIN2:
  `finalizer` (`0x819770`), posture/heading/turn-rate/distance finalizer; `dispatch` (`0x585D10`), manager
  active-receiver `vt+0x0C` loop with callback-sensitive list/count reloads; `step` (`0x66CE00`), per-soldier
  behavior/state step; `modifier` (`0x602E00`), provider timer modifier; `helper` (`0x63C440`), angle-table/
  dot-product agent helper; `terrain` (`0x64C5F0`), heightfield sampler through the shared `native_env` port.
  Defaults remain `--features all,cavalry_orbit`; these bodies are not implied by `all`. The existing optimization
  stack and cavalry remain enabled, with no approximate math or simulation-work skipping. Incompatible with
  `--features brain`/`brain2` and every legacy BRAIN2 `--brain-*` routing/body option.
  Lifecycle binds one image per process, prevalidates every requested stock prefix, and publishes entry jumps
  with atomic 8-byte compare-exchange while peer threads are quiesced; later install failures roll back earlier
  hooks. The DLL is process-pinned and stop restores in reverse order. A foreign restore mismatch retains the
  installed bit and live hook, fails stop, and refuses restart rather than claiming a clean detach.
  Diagnostics include `brain_hot_requested`, `brain_hot_requested_mask`, a nullable `brain_hot` object, and
  appended `brain_hot_words`.
- `--pool-census` (measurement-only explicit opt-in, off by default and never implied by `--features all`):
  records pool dispatch walls, summed owner/worker chunk occupancy, longest-chunk stragglers, dispatch/chunk
  counts and per-dispatch chunk-count bounds in 24 body-VA/short-label rows plus a fixed overflow row.
  Receipt `pool_census_requested` is separate from the nullable `pool_census` object; decoded microseconds use
  paired TSC/QPC endpoint calibration, whose samples and validity are included alongside the raw words.
  Status prints the same measurements; unavailable calibration yields null receipt times, not fabricated zero costs.
  Timing/accounting adds overhead and is not a scheduling or simulation optimization. Serial/outside-pool residual
  attribution uses existing tick duration minus matching non-overlapping dispatch walls, never summed chunk occupancy.
  Uses `scheduling_flags` bit `0x2` without changing the 76-byte configuration and appends 437 status words.
- `--snapshot-workers` (experimental explicit opt-in, never implied by `--features all`): gates the verified
  `0x1345368` execute slot for native task `0x78BE50`, replacing recursive TBB decomposition with 256-item chunks
  on the existing `ntw_pool`. Chunks preserve null skipping, item identity, X/Y strides and raw `0x79FF50` argument
  bits; empty/malformed ranges use the pinned original and unavailable-pool dispatch runs every chunk inline.
  Adds `scheduling_flags` bit `0x4` without changing the 76-byte configuration, an appended 16-word status row,
  launcher help/live/receipt decode, lifecycle assertions, and a stock-image plus serial/parallel/fallback oracle.
  No live performance or multiplayer certification is claimed.
- `--tick-spin-assist` (experimental scheduling-only opt-in; off by default and never implied by `--features all`): targets the measured 72% tick wait occupancy with KNTWR worker-pool spins on the tick path. The barrier spins up to 20000 memory-poll iterations after the caller releases its own token while workers remain outstanding; workers make up to 96 zero-time event polls with 64 PAUSE between them before the unchanged infinite wait. Outside ticks workers remain parked; stop/dead semantics are unchanged; spinning can raise CPU use during ticks. Simulation state, order, and results remain bit-identical; no live speedup or multiplayer certification is claimed. The earlier IAT poll measured inert over a ten-minute live battle (`calls_seen=0`; hot waits bypass the image IAT); the shim and its telemetry remain, but are not the effective mechanism. Adds `tick_spin_requested`, the nullable `tick_spin` receipt object, a live status line, four receipt words previously reserved (`pool_barrier_spins`, `pool_barrier_hits`, `pool_worker_poll_hits`, `pool_worker_poll_fallbacks`), and a 16-word append-only status row after capacity diagnostics (version at index 11; all zero when off). Configuration appends `scheduling_flags` at offset 72 (76-byte configuration), preserving existing packed VA flags and status offsets.
- `--army-solver-workers` (explicit opt-in; requires `--workers 1` or more and a manager-routed tick; independent of
  memo/shadow and absent from `--features all`): gathers supported `0x1325428` formation re-layout inputs on the tick
  owner, executes ported generation and both kSimd solves on the existing pool, then revalidates live native inputs and
  slot geometry before ordered commit at the original assign site. Covers the last-entry `0x1325470` R2 family through
  its exact `0x581AE0` scope: native `0x7F2D70` container/layout generation stays serial, the existing `0x555CEB` seam
  snapshots the real 36-byte slots, and only the two assignment solves move to workers. Native generation and all
  formation/queue writes stay serial; stale, missing, unsupported, and out-of-contract jobs use the unchanged inline
  path. Command commit additionally requires command/layout identity. R2 folds into the existing batch/hit/stale/
  fallback/timing/high-water receipt counters without an ABI change. The synthetic scalar-versus-parallel oracle now
  requires the second solve and explicitly compares both EAX words, commit order, and stale fallback. Worker/gather
  timing accumulators reset at module start and QPC conversion uses overflow-safe quotient/remainder arithmetic. No
  live performance or multiplayer certification is claimed.
- `--deferred-tick-join` (explicit opt-in, not implied by `--features all`; independent of `--large-battle`): when the
  asynchronous tick is still in flight, the frame gate can render against the last completed tick instead of blocking
  on its join. Native in-flight state drives the decision; the armed/first-call path and every non-pending gate remain
  stock. An owned, dynamically sized FIFO deep-copies and prepends player-order records before the next native join,
  preserves both stock merge paths, and forces joins at 32 queued records to bound latency. Simulation results are
  bit-identical to a blocking join; orders issued during skip frames apply at the next tick. Order application can
  shift by one tick; every multiplayer peer must run the same setting. The existing destructor pin still joins pending
  native work at exit, and `defer` receipt/live diagnostics cover skips, stash depth, flushes, forced joins, and spawn
  suppressions.
  Measured outcome (2026-11-06, 120,000-man live A/B, 120-second fields): the feature installed cleanly (both hooks
  active, 587 gate passes) but recorded zero skips and zero spawn suppressions. At this load the stock engine already
  serializes tick dispatch upstream on the native in-flight word, so the gate never observes a running tick and the
  blocking join is not the stutter mechanism; tick counts and duration histograms matched the baseline run. The flag
  remains a correct, inert opt-in at 120k populations.
- `--large-battle` (explicit opt-in, not implied by `--features all`; the default feature set is unchanged): expands
  large-army handling while preserving the stock SHA-256 launch gate. The gameplay overlay and runtime hooks change the
  live process only, never the stock executable or other game files on disk. Unsupported experimental FORMATION and
  BALLISTICS combinations are rejected; collision remains enabled and the battle workload is not reduced.
- Large-battle runtime capacity: collision IDs remain 32-bit, with repaired bitmap, 16-bit query, and exclusion handling;
  the 20/12 visual paths have full producer/consumer handling. Merged-ID storage provides 262,144 slots versus 131,072
  primary slots, contact arenas grow within the measured virtual-address budget, and streamed candidate counts use the
  derived candidate-count domain rather than an arbitrary four-million cap; no candidate array is allocated. Native TBB joining and true outer-destructor
  completion are preserved for normal exit. The large visual schema and DLL remain pinned for the process lifetime;
  stopping monitoring is not a full visual detach.
- `--wounded[=PCT]` (implied by `--features all` at the default 33%; `--no-wounded` opts out): PCT percent
  of shot deaths whose death clip carries a `FACE_DOWN`/`FACE_UP` orientation tag enter the stock
  wounded state (idle/injury/crawl loops) instead of becoming a static corpse. Uses only stock
  clips and the stock wounded state machine; two 8-byte entry detours: the death state commit, and
  the animation-table unique-clip builder, where the render pose-category remap is repaired before
  clip slots are assigned (the stock table maps every `WOUNDED_*`/`FALL_OVER_*` category to "no
  pose", which froze wounded men visually; repairing it after slot assignment instead crashed the
  keyframe sampler with slot -1). Untagged men death clips are FACE-tagged at table build from a generated orientation table (221 clips classified by final-frame forward kinematics; generator tools/gen_wounded_orient.py), raising wounded eligibility from ~2% to ~90% of shot deaths. Gameplay change: every multiplayer peer must run the same setting.
- `--gameplay-only`: replace the default `all,cavalry_orbit` feature set with no optimizations and
  every gameplay feature (cavalry orbit plus the implied `--mounted-officer`, `--drag-ladder`,
  `--wounded` at the default 33%). The `--no-*` opt-outs and an explicit `--wounded=PCT` still
  apply; exclusive with `--features`.

### Fixed

- Live `--receipt` publishing no longer aborts for the rest of the run when a concurrent reader
  (tail/poller) holds the receipt open during the atomic replace; sharing violations are retried
  briefly (up to 500 ms) before failing.

### Changed

- `--drag-ladder` (60-file drag-out frontage ladder) is now implied by `--features all`;
  `--no-drag-ladder` opts out. Gameplay change: every multiplayer peer must run the same setting.
- `--features all` now implies `cavalry_orbit` (already in the default set); `--no-cavalry-orbit`
  opts out, and listing the exclusive `ai_async2`/`brain2` suppresses the implication.
- `--wounded` is now implied by `--features all` at the default 33% (user acceptance after live
  battles); `--no-wounded` opts out, an explicit `--wounded=PCT` keeps its percent. Gameplay
  change: every multiplayer peer must run the same setting.

### Validation

- 2026-11-09 lane-gathered capture words: the Brain/Movement capture sweeps' native raw-word reads moved to
  pool lanes. A 32-byte `CaptureWord` per manager-list position (arena-carved, rewritten for `[0,count)` in
  the same `CaptureBattleState` call — a work buffer, never a cache) is filled by a `GatherWords` lane body
  before `BeginCapture`; the sweep, list retention and `CaptureRow` consume the words while `Observe` and the
  wrapper pass keep fresh serial reads, and a lane ownership fence skips association words for owned rows. All
  mutation loops/order are unchanged; pool refusal runs identical serial lanes; a lane fault refuses before
  any mutation. The quiescent-capture-window premise is audited under `KNTWR_BATTLE_QUALIFICATION_LIBRARY`
  (fresh re-read equality in `CaptureRow`). `ActivateBattleAdapter` gained pool/partition arguments (all four
  callers migrated). Step-0 gate passed first: line-level sample split showed ≈16 ms of native-read stall in
  the `CaptureRow` association block plus ≈6 ms in sweep retention. Qualification (first attempt):
  capacity/consumers/determinism 3/3 with a bit-identical canonical digest, new pool-variant differential
  (null/busy pools, partitions {1,3,9,32}, full semantic digests) and gather-fault cases (unreadable lane,
  nil-1 unit refusal without mutation, owned dangling-unit success), 38 movement cases/4,914 checks. Live
  300 s A/B (`kntwr-view-common-20261109-profile300-lanegather`, 300.198 field seconds/873 ticks, exits 0/0,
  inspected PNG): whole-update mean 351.228→326.068 ms (−7.2%), brain site-6 118.772→107.225, movement
  site-13 105.162→93.154, `CaptureBattleState`/`CaptureRow` owner shares 10.35→4.29%/7.36→4.53%; collision
  stages flat. Progression this date: 415→361→351→326 ms against the user's target of beating the 97.345 ms
  native reference by ≥2× (≤ ~48.7 ms); no readiness claim. Symbols:
  `F:/NTW2/work/tmp/kntwr-profile300-lanegather-symbols-20261109` (DLL SHA-256
  `fc1a7f322d4238e72a842d2f68b653f108d54532eb0eae11d35d55b6df8a1434`). Evidence key `capture_lane_gather`.
- 2026-11-09 movement FP-envelope elision: four `EstablishBattleFp()` calls at pure owned capture-driver
  steps (post-`CaptureOccurrence` in the Capture lambda, post-`PeekMovement`,
  post-`CaptureMovementOccurrence`, post-`AdvanceMovement`) were removed from
  `src/battle/native_battle_movement.cpp` with contract comments; those steps are owned raw-memory reads
  and cursor arithmetic with no native callee, so the surrounding establishes keep controls canonical
  (verified against the adapter bodies). The begin/per-publish/resume/finish and single-level-compute
  establishes remain. Step-0 confirmed the shipped-DLL attribution first: `EstablishBattleFp` (RVA 0x334B0,
  FNCLEX/FLDCW 0x27F/LDMXCSR 0x1F80) straddles the hot bucket labelled `vector::_Tidy`, a combined ≈5.96%
  of owner samples (~17 ms/tick, ~1.04 M calls). Qualification: capacity/consumers/determinism 3/3 (incl.
  the FP-control perturbation digest), 38 movement cases/4,914 checks. Live 300 s A/B
  (`kntwr-view-common-20261109-profile300-fpelision`, 300.304 field seconds/823 ticks, exits 0/0, inspected
  PNG): movement site-13 mean 113.108→105.162 ms (−7.9, localized at the elided sites), envelope share
  5.96%→4.64%, whole-update mean 351.228 ms, collision stages flat. Window variance caveats apply to
  whole-tick deltas; the localized site and share drops carry the attribution. Symbols:
  `F:/NTW2/work/tmp/kntwr-profile300-fpelision-symbols-20261109` (DLL SHA-256
  `628335be1d8baa8238342bf7d68dc9fc91152454d558749b07690a83e78fa72d`). Evidence key `fp_envelope_elision`.
- 2026-11-09 600-second field acceptance on the pair-stream build: 600.185 field seconds/1,617 ticks,
  game/launcher exit 0, no failures, inspected combat PNG (67 FPS OSD). 1,616 interior full updates:
  mean/p50/p90/p95/p99/p99.9/max 348.868/343.982/376.371/386.881/430.642/464.392/481.435 ms; site 2/5/6/13
  means 23.621/70.361/117.686/111.707 ms; collision stages capture 17.194/spatial 9.241/input 3.988/
  compute 24.210/publication 15.523 ms per tick. No retention blowup at double scale: stream pool
  high-water ≈73%, refused rows 1.5% (exact fallback). Owner occupancy (runtime NTR8, 18,654 tick
  samples): capture family ≈27% (CaptureBattleState 9.92%, CaptureRow 7.42%, CaptureNativeInputs 3.48%,
  MovementCaptureNeedsFull 3.04%), RunPartition 6.82%, scratch `vector::_Tidy` 2.68%; `MakePair`/
  `NextNeighbor` left the top buckets. This is field-performance acceptance for this build only: the
  native 97.345 ms reference remains ~3.6× faster, and startup (2/348), closed-LIVE original-root
  protection and callback-reentry closure stay open, so no overall readiness claim follows.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-final600-pairstream`; evidence key
  `final600_acceptance`.
- 2026-11-09 collision pair-stream retention (Phase 1): workers now record each source row's base-prefilter
  survivors (24-byte records; shaped candidates retained even when compute's numeric verdict rejects; incoming
  pairs remain sums-only) into per-lane chunks of one arena-carved pool (`max(4096, entities/2)` slots, no
  per-tick allocation); owner publication replays the stream in native occurrence × ascending-rank order
  instead of re-running the grid query and `MakePair` prefilter per occurrence. Shaped pairs are re-refined
  fresh against the live TABLE/headings at pair time through one shared function used by both replay and the
  legacy body; the view is re-validated at every non-empty occurrence start and after every native contact;
  a preparation tag rejects stale streams; row overflow or pool exhaustion refuses the whole row to the exact
  legacy path (never truncation). `Predict`/`Replay`/`Track` stay owner-serial in native order; the worker
  `Predict` hoist (Phase 2) remains unapproved. A second self-contained 64-byte probe
  (`g_collision_stream_probe`) and a harness `--collision-stream-descriptor` publish stream counters.
  Qualification: first run failed its own new `CanonicalWorkerShapes` guard (fixture lacked a numeric-rejected
  shaped sample — test gap, no production fix); after the fixture fix, capacity/consumers/determinism 3/3
  (determinism now 13 processes incl. partitions 3/9/32 with a partition-invariant per-row stream digest),
  38 movement cases/4,914 checks, snapshot/query-identity oracles PASS. Live 300 s
  (`kntwr-view-common-20261109-profile300-pairstream`, 300.140 field seconds/798 ticks, exits 0/0, inspected
  combat PNG): collision publication 68.095→19.607 ms/tick (−71%), site-5 mean 128.866→79.497, whole-update
  mean 414.731→361.492 ms (−12.8%, p99 487.5→430.6), +103 ticks in the same window; capture/spatial/input/
  compute stages flat. Stream: 31.5k rows/71.2k records/47k accepted per tick, 767 refused rows/tick (2.4%,
  exact fallback), pool high-water ≈91%. First material whole-tick reduction; native 97.345 ms reference
  remains ~3.7× faster, and no readiness claim follows. Symbols:
  `F:/NTW2/work/tmp/kntwr-profile300-pairstream-symbols-20261109` (DLL SHA-256
  `69b734a86505a5a927ca64f4eb3b45bd3aeb50a37a8708d8630ec55b41381d81`). Evidence key `collision_pair_stream`.
- 2026-11-09 query-bank identity index: `kntwr_query_seen`'s per-thread bank lookup replaced the linear
  newest-first `FindBank` list scan with 256 fixed TLS bucket heads (+1,020 bytes/thread, multiplicative
  high-8 pointer hash, full pointer equality, generation check before any bucket dereference); guard,
  ownership and native-bit semantics are unchanged and no eviction/fallback/cap exists. Motivation: live
  census (FullSerials true, `next_serial` 90,869; banks 333→1,526, longest chain 143 in one 300 s field).
  Synthetic A/B bench (preserved baseline vs frozen candidate, 24/24 semantic checks, forward+reverse
  order, `F:/NTW2/work/tmp/kntwr-query-bank-bench-20261109`): 143-bank late-census shape 86–95→7–10
  ns/call; 1,024-bank 32–84×; 1-bank degenerate ≤8% slower. Qualification: capacity/consumers/determinism
  3/3, `kntwr_query_identity_oracle` (pigeonhole >256 banks, native-bit/high-page resets, Stop reuse,
  thread isolation), 38 movement cases/4,914 checks. Live 300 s run (`kntwr-view-common-20261109-profile300-querybankindex`,
  300.038 field seconds/695 ticks, game/launcher exit 0, inspected battle PNG): collision publication
  stage 75.527→68.095 ms/tick (−10%); whole-update mean 414.731 ms vs 414.959 — flat within window
  noise; `Seen`/`FindBank` disappeared from top owner EIP buckets. Retained for the stage win and for
  removing the chain-growth risk at 600 s scale; it is not a whole-tick speedup claim. Post-index owner
  attribution (runtime NTR8 histograms vs preserved PDB): tick-owner occupancy 83% inside `kntwr_runtime`
  (capture family ≈23%, collision ≈19%, no single function >7.6%), so remaining work targets owner-serial
  capture/publication, not original-code call counts. Symbols:
  `F:/NTW2/work/tmp/kntwr-profile300-querybankindex-symbols-20261109` (DLL SHA-256
  `8fcd682dd47b9f0a19c1b89f84d77848e863eb220448fa0e34c4da772e0dda6b`). Evidence key `query_bank_index`.
- 2026-11-09 native-view duplicate-context alias gate: root reproduced a RED registry hole — a second
  `StoreDisplay` of the same live native context created a new record, so `Mutation::Begin` drained only
  the newest record and a retire could reach its native free while an older lease on the same context was
  still held (oracle: "duplicate context observation must not hide the older lease and permit an early
  real native free"). Fix (`src/render/native_view_lifetime.cpp`): every observation now carries a
  `Record* gate` leader shared per (system incarnation, context); the gate owns readers/closed/writer/
  depth/resume/state while observations keep their own view/generation/references, births alias only into
  Live/Closing gates (Retired is terminal), `Begin` resolves the gate, fires `D01109` on a same-thread
  alias lease, and its waited re-validation preserves `D0110C` without redirecting into replacements;
  reclaim order (aliases before leader) is unchanged. Five oracle cases added (Closing alias, pinned
  waiter without spurious `D0110C`, alias-then-rebirth, same-thread `D01109` fatal child, distinct
  outers). Red→green: `native_snapshot_workers_oracle` 4,465 checks PASS, snapshot/battle ctests 5/5,
  38 movement cases/4,914 checks. Observation generations and per-context independence (B's birth/retire
  never drains A) are preserved. Evidence key `native_view_alias_bug`.
- 2026-11-08 owned battle consumer/process proof: `native_battle_consumers` and
  `native_battle_determinism` built and executed successfully.
  Actual stock `E:/steam/steamapps/common/Napoleon Total War/Napoleon.exe` image execution passed with consumer
  digest `98840F445D891F1F`; ten processes varying workers, partitions, layout and FP controls retained the
  digest, with six fatal presentation cases also exercised (10.18 seconds total). Coverage includes the real
  ACTIVE orchestrator, `0x62FD60` generator → `0x555CA0` assignment/native member rebuild → `0x557C80`,
  real `0x539C90` cache path, shared solver, semantic outputs/counters and genuine `0x670F40` shared fatigue.
  The runtime/launcher/capacity build, `native_battle_capacity.exe` capacity/failure/lifecycle
  qualification, and read-only `KNTWR.exe --game <stockdir> --features all --large-battle --battle-dod --check`
  passed (4.48 seconds total). The check reported DLL size 2,745,344 bytes, mask `0x00104318`, scheduling `0x0C`,
  selection-not-activation, and nothing launched. Before the census correction below, the integrated runtime
  passed all 81 registered
  tests: 80/80 non-lifecycle CTests in 86.75 seconds (189.00 seconds including build) plus the full
  `kntwr_runtime_lifecycle` suite in 44.69 seconds (49.14 seconds including build and isolated fatal cases).
  Preserved failing-DLL first-activation and stop-transition cases both produced `0xE04B4E46`; the corrected
  and then-final runtimes passed those unchanged cases. That cohort's activation, stop-transition, restore-conflict and
  existing-lifecycle checks had zero failures. The inter-world unpatch-refusal case passed actual saved-route/
  native-output validation of terminal native-only operation. Post-pair cleanup-failure exposed truthful
  `FAILED` state, disabled mask and current live resources before real fatal exception `0xC0000602` (proof flag 1).
  The staged-admission build before the identity-index/scheduler changes re-exercised the stock consumers and
  ten-process/six-fatal-case cohort after the census and ACTIVE-publication corrections, retaining digest
  `98840F445D891F1F`. The first
  2026-11-08 live 64,000-man replay attempt with `--battle-dod --features all --workers 8 --large-battle`
  failed before activation with runtime `ModuleError` 5/detail 8, generation 0 and no owned ticks.
  Artifacts: `F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run1`. That attempt establishes no
  live readiness, multiplayer certification, or measured speedup/memory saving.
  A source-proven census bug incorrectly applied the movement-membership `2^21` cap to aggregate geometry occurrences.
  The correction uses checked-wide aggregate counts bounded by actual x86 allocator/VA limits while retaining
  chain/cycle limits and raw verification/candidate charges. The unchanged repeated capsule/wall regression on
  the supported mapped image failed the intended admission assertion before the fix and passed afterward:
  1 case, 16,952 checks, 15.04 seconds including build. Its 32,768 raw nodes and 2,113,536 polygon visits resolve
  to one canonical capsule, 129 points and one wall; the query retains one capsule and 16,384 wall occurrences.
  That targeted proof alone did not establish live admission or full-suite qualification.
  The subsequent real replay passed the old census-count refusal but failed before activation at
  `VirtualAddressBudget` error 15/detail 1276 after 61.944 seconds, with no owned ticks or PNG.
  Evidence: `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`;
  live attempt: `F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run5-wide`.
  A separate unchanged real-tick/assignment fixture held the first monitor sample through the actual Sleep IAT
  and exposed stale owned proof at first `ACTIVE` publication: 344 checks, one failure (`0xE711`, 4.25 seconds).
  Sampling current storage and publishing storage/retained fields and memory under the same `ACTIVE` status
  sequence made it pass all 344 checks (2.43 seconds), not full-suite or live qualification.
  The next budget run still failed before activation at error 15/detail 1314 (available MiB); floor-MiB requested
  components were arena 219, shared VA 17 and CRT/adapter 1,052.
  Current staged admission uses one checked candidate arena, borrowed for census with the maximum of layout/
  scratch requirements and reused for battle storage; geometry uses a canonical cycle union including rotations.
  Raw verification and candidate costs remain charged. The candidate arena is budgeted first, then remaining
  shared storage; post-approval checks complete before any owned publication. The staged build passed capacity,
  two real geometry cases (18,542 checks), stock consumers/process determinism and the patched-image forced-ACTIVE
  fixture (344 checks, zero failures), in 27.58 seconds including build. All 81 registered CTests then passed
  on that build in 99.82 seconds (134.48 seconds including build; lifecycle 43.78 seconds, locomotion 99.82
  seconds; 79 targets built). These 81 passes predate the two later performance changes below.
  The subsequent staged live replay completed 600.117 field seconds with sustained owned execution and inspected
  loaded/final battle frames, but failed overall: `WM_CLOSE` at 692.085 seconds was followed by game exit
  `0xC0000005` by 698.439 seconds, not normal shutdown. Its final receipt was `ACTIVE`, error 0, generation 1;
  all owned phases recorded 755 executions, with 65,500 formation assignments, 56,375 solves, approximately
  30 million entries and 70.8 million prepared items. Across 751 interior full updates, mean latency was
  782.446 ms and p99 871.083 ms versus the earlier control's 92.535 ms and 120.137 ms respectively
  (approximately 8.46× observed mean ratio, not causal attribution). Sustained visible battle execution is proved, but quit access violation
  and latency remain unresolved. The 81 test passes remain valid, not a readiness, speedup, memory-saving or
  multiplayer certification.
  The earlier control is `F:/NTW2/work/tmp/kntwr-brainhot-20261107-control10`, not a same-build A/B.
  Both used `replayborodino-kntwr-750perunit.replay` (64,659 serialized men; 74,341 primary and work registry
  records each, 16,528 secondary records, next serial 90,869), `--features all --workers 8 --large-battle
  --no-focus --va-watch`; the control additionally used `--snapshot-workers`, while the candidate used
  `--battle-dod` and its implied prepared snapshots. The control DLL was a different build. Identical strict
  `NTW2TLOG` ABI 8/944-byte-entry parsing excluded endpoint model IDs: control ticks 12..5345 yielded 5,145
  full updates over 600.126611 seconds; candidate ticks 202..954 yielded 751 over 600.117063 seconds.
  Candidate artifacts: `F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run7-staged`.
  Bounded performance work co-locates `{fullserial, row}` identity-index entries while preserving hash/probe/
  erase/incarnation semantics, adding 2,097,152 bytes (2 MiB) at capacity 165,376. Seven warm passes of
  5,815,616 actual-API lookups at population 90,869 changed sequential median 7.505→6.767 ns and permuted
  median 9.842→8.773 ns, with one post-change outlier. Three semantic digests and full-32-bit/replacement checks
  matched. These are warm microbenchmarks, not live speedup or net-memory savings. A single canonical scheduler
  partition now uses the full FXSAVE/canonical-FP/SEH serial path without pool bookkeeping; production callbacks
  were audited for no `BUSY` dependency, but arbitrary custom callbacks and telemetry can differ.
  Capacity, stock consumers and the ten-process/six-fatal-case cohort passed after both changes (27 seconds),
  retaining digest `98840F445D891F1F`. The 81-test pass predates these changes and the fresh-association
  correction below.
  An authentic constructor-order regression exposed a missing fresh association: native `0x593C31` sets
  `SYSTEM+8=0` before EMPTY `0x593DBC`; the model is assigned at `0x594B03`, and completed-holder births at
  `0x71023C`/`0x549199` must fill the initially zero association. The unchanged regression failed in 2.12 seconds
  and passed 4,275 checks after correction in 4.17 seconds. A fresh-association live run then sustained
  60.1525 seconds/74 ticks, exiting game and launcher with code 0, no forced termination or failures, and an
  inspected real-battle final PNG. Final owned phases were 77, presentation 76, active 0, `WAITING_BATTLE`/error 0:
  a retired tail, not a fabricated frame. Runtime SHA-256:
  `84f1fed4c3d2cc753348c5862c822b8ea6c150e5784a50b64e1e1cf026fd034e`.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-lifetime-20261108-fresh-association60`.
  This 60-second profile is diagnostic only: profile qualification requires at least 300 seconds of actual field
  time, excluding loading/shutdown. Its 73 interior full updates had mean 802.210 ms and p99 838.878 ms;
  site 2/5/6/13 means were 61.041/341.090/151.129/156.369 ms. The subsequent baseline on the same runtime
  completed 300.24994 field seconds/368 tick advances, with game and launcher exit 0 and an inspected real-battle
  final PNG. Its 367 interior full updates had mean 800.763 ms, p50 798.832 ms, p99 860.266 ms and max
  885.086 ms; all exceeded 150 ms. Site 2/5/6/13 means were 72.165/307.408/161.990/160.456 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-lifetime-20261108-profile300-baseline`;
  symbols: `F:/NTW2/work/tmp/kntwr-profile300-baseline-symbols-20261108`.
  The query-reuse/lifetime comparison completed 300.245253 field seconds/376 tick advances, with normal game
  and launcher exit 0 and an inspected final battle PNG. Its 375 interior full updates had mean 783.666 ms,
  p99 836.447 ms, versus baseline 800.763/860.266 ms. Site 5 mean was 291.354 versus 307.408 ms;
  site 2/6/13 means were 72.179/162.646/159.651 ms. The harness failed solely because its requested scalar
  probe was unavailable: all 595 reads were zero. Field/exit success does not supply the missing observation.
  Mixed query-reuse/lifetime changes are not an isolated causal A/B or robust speedup/readiness result.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-queryreuse`.
  Among 11,126 runtime-tick samples, `FindSlot` appeared in 1,524, `CaptureRow` 971, `CaptureState` 709,
  `MakePair` 642, `BeginCellQuery` 389 and `NextNeighbor` 206: occupancy, not elapsed-time attribution.
  The SYSTEM original/private production-route regression exposed loss of incoming GPR/full-FX state
  and outgoing EAX/flags. Unchanged assertions/seeds first failed 6 of 352 checks, then passed all 352 after
  correction. The original gate protects flags before depth increment and directly tail-calls the callback;
  observer decrement stays in the runtime's existing `finally`, without duplicate FX saves, heap work or locks.
  This cold per-SYSTEM destruction path is not frame-hot; proof covers observed-body ABI, not full native free.
  A later CPU-state fixture run also passed all 352 checks. Display-retirement testing was initially blocked by
  `Capacity` 12/`0xCA0C0000`, not a retirement red result. Removing the invalid fixture bitmap let initial
  publication/native display-retirement assertions execute: 341 checks, zero failures, retirement entry installed
  1, including the actual held item `+14` read and native `0x73E300` → `0x739A20` → `0x73A660`/free path.
  Two bounded identity changes remove one canonical pre-observation hash and one
  movement dirty-decision hash; fresh receiver capture, ensure operations and native field reads remain unchanged,
  without allocation, copying, locks or batch growth. Capacity/consumers/determinism passed 3/3, plus 38 movement
  cases/4,914 checks (27.68 seconds total); that check run did not measure live impact.
  The presentation-capture cutover passed capacity/consumers/determinism 3/3 and 38 movement cases/4,914 checks.
  Its live run completed 300.136342 field seconds/434 tick advances, game and launcher exit 0, with an inspected
  final battle PNG. The 433 interior full updates had mean 677.016 ms and p99 747.349 ms;
  site 2/5/6/13 means were 62.336/281.536/152.924/149.724 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-presentationcut`.
  It removes presentation simulation-state capture/grid/seal/spatial-prepare/commit, retaining fresh native pose
  capture under lease and no substitute phase. The earlier capture-once mean was 731.077 ms, not an isolated
  causal comparison or readiness proof; both remain far behind the native approximately 97 ms reference.
  Capture-once artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-captureonce`
  (300.162717 field seconds/402 tick advances; game and launcher exit 0).
  Later metadata pruning reduces payload by deleting write-only fields and associated loads;
  collision eligibility filters role/rank/shape without extra memory. Capacity/consumers/determinism passed 3/3,
  plus 38 movement cases/4,914 checks, in 9.81 seconds after case-local image-delta restoration in the fixture
  (production unchanged). The eligibility run completed 300.153423 field seconds/465 tick advances, normal
  game/launcher exits, mean latency 632.297 ms and p99 689.678 ms. The final PNG was separately visually inspected:
  rendered units, terrain, smoke and minimap, no error; the harness does not self-certify that visual review. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-eligibility`.
  This remains severely slower than native, not an isolated causal speedup or measured memory-saving claim.
  Registry-only capture retains full grid builds for activation/collision; preparation/brain/movement use fresh
  registry count/record/serial views, and the owned path drops its trailing movement grid build (legacy unchanged).
  Each registry attempt invalidates public grid-view currency without changing published identity, caches or epochs.
  Geometry tripwires are deferred to the next actual geometry consumer; registry refusal remains fail-closed.
  Scratch reuses an existing inactive pair, without extra arrays, caches, counters or ABI changes.
  The full locomotion oracle passed in 93.74 seconds; coherent capacity/consumers/determinism passed 3/3 in
  1.35 seconds (4.95 seconds total), digest `0EFE02E0083C5A13`. The fixture was corrected to seal/commit movement
  between modes instead of leaving it active, without weakening assertions. New geometry/registry differential cases
  changed fixture/hash scope: `0EFE02E0083C5A13` is the completed current fixture digest, equal across its ten
  matching-build process variants. Historical `98840F445D891F1F` has a different fixture scope; no old/new digest
  identity or production numeric change is inferred. The registry-only live run completed 300.187862 field seconds/
  492 tick advances, game and launcher exit 0, mean latency 595.518 ms. Its harness still records visual review
  as pending; no separate reviewed-frame claim is made here. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-registryonly`.
  Phase capture masks/unit-preparation trimming preserve
  association generations/per-receiver freshness, without API changes or new memory. Capacity/consumers/determinism
  passed 3/3 and 38 movement cases passed 4,914 checks. The live run completed 300.155703 field seconds/494 tick
  advances, normal game and launcher exits, and a visually inspected final battle PNG. Across 493 interior full updates,
  mean latency was 593.246 ms and p99 646.388 ms; site 2/5/6/13 means were 55.197/231.521/143.646/132.434 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-phasemasks`.
  Versus the preceding registry-only mean of 595.518 ms, this is barely changed, not a meaningful net performance
  win; both remain far slower than the native reference below, without a readiness claim.
  The brain-output revision completed 300.126013 field seconds/498 tick advances, game and launcher exit 0
  (392.36 seconds total harness time), with a visually inspected real-battle final PNG. Its 497 interior full updates had
  mean/p99 588.911/640.734 ms; site 2/5/6/13 means were 55.926/233.232/135.701/133.361 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-brainoutputs`.
  The change from 593.246 ms is small, still far behind native, without isolated causal attribution.
  Its private collision census accepted attempt 4, reading for 23.767 ms at the post-collision/pre-brain boundary:
  private sequence 358 unchanged, admission gate 0/active 1. Of 90,869 persistent rows, SRC was 64,663,
  DST 90,285, `has_shape` 9,538, `shaped_candidate` 36,345, `processed` 64,663;
  584 rows had none of these flags.
  SRC means first occurrence exists; DST means active 1/done 0. This pre-insertion potential domain is not exact
  worker eligibility, men, pairs, utilization or CPU time; `inserted` is unavailable, not inferred.
  `collision_census.json` and three binary planes record hash/manifest/live-identity checks, without a public-status
  coherence fence or new ABI.
  The later pure-unshaped collision reduction checks the query view on entry and row exit, removing only redundant
  internal materialized-reduction checks. All public begin/next per-candidate checks, owner-shaped and publish guards
  remain, relying on synchronous pure workers/disjoint lanes/no callbacks. No API, allocation, memory or lock changes.
  Capacity/consumers/determinism passed 3/3 in 1.37 seconds and 38 movement cases/4,914 checks (7.22 seconds total).
  DLL SHA-256: `47ed0c355afdd58c40e71b2dfbb2db19d5e7a70e65f5e135b8b496d1cbb0b677`.
  The pure-guard live run completed 300.260746 field seconds/501 tick advances, game and launcher exit 0
  (394.52 seconds total harness time), with a visually inspected real-battle final PNG. Its 500 interior full updates
  had mean/p99 584.342/651.761 ms versus the brain-output revision's 588.911/640.734 ms.
  Collision mean was 228.916 versus 233.232 ms; brain/movement/preparation means were 135.447/133.477/56.028 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-pureguard`;
  symbols preserved at `F:/NTW2/work/tmp/kntwr-profile300-pureguard-symbols-20261108`.
  The small mean change and worse p99 are not a robust win: latency remains roughly six times the 97.345 ms
  matched-window native mean below.
  A later Run/Publish regression exercises repeated callback order, forces, sinks, momentum, callback-mutated
  fresh shape and stale-grid refusal; its baseline passed with digest `55CBF4C783BF4E4D`.
  The publication cut skips only already-proven-zero outgoing contact rows with neither captured shape nor a
  potential shaped candidate. Current-view guard, all rank stores, shaped/nonzero rows and native callbacks remain,
  without allocation, copying, locks, API or numeric changes. Capacity/consumers/ten-process determinism with six
  fatal cases and 38 movement cases/4,914 checks passed (7.75 seconds), retaining the new regression's digest.
  Its hash scope differs from the older `0EFE02E0083C5A13` fixture; no cross-fixture digest identity follows,
  and those tests alone did not measure live benefit.
  Shaped collision uses an explicitly bounded canonical worker algorithm with fresh native TABLE publication.
  Native golden checks matched 324 cases/82,944 values exactly on the exercised host/corpus, not a cross-CPU
  state-identity certificate. Fixture corrections used TABLE × radius and one collision commit per case,
  without weakening production guards. Capacity/consumer/determinism/contact passed 4/4 in 1.42 seconds,
  plus 38 movement cases/4,914 checks (6.59 seconds total). Added storage is eight bytes per collision-capacity
  row plus a 2,048-byte fixed basis, without hot allocation, not a net memory-saving claim.
  The shaped-worker run completed 300.011021 field seconds/555 tick advances, normal game/launcher exits,
  and a visually inspected final battle PNG (393.91 seconds total harness time). Its 554 interior full updates had
  mean/p50/p99/max 525.783/527.165/565.143/600.482 ms; site 2/5/6/13 means were
  57.142/167.325/136.338/133.167 ms. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-shapeworkers`.
  Across 555 collision intervals, capture/spatial/input/compute/owner-shape/publication means were
  40.160137/13.348485/4.042452/29.433130/0/80.099324 ms. No isolated causal speedup or simulation-state
  identity is established; latency remains approximately five times the 97.345 ms native reference below,
  not final readiness.
  The single-array identity partition retains the same eight-byte entries/storage: the lower quarter directly
  addresses low keys, all other u32 keys hash only into the remaining region, retaining at least 1.5 slots per
  entity-capacity row and wrap/backshift/arbitrary-key behavior. A 72,000-transition Python model passed
  (model evidence only); the unchanged C++ benchmark retained three semantic digests and 69,574,492 state bytes.
  Warm sequential/permuted medians were 6.866→2.915 ns and 8.556→4.677 ns, not live tick timings.
  Capacity/consumer/determinism passed 3/3 plus 38 movement cases/4,914 checks (8.74 seconds total).
  Evidence: `F:/NTW2/work/tmp/kntwr-identity-range-index-20261108.json`.
  The identity-range run completed 300.395134 field seconds/617 tick advances, game/launcher exit 0 and
  a visually inspected final battle PNG (391.73 seconds total harness time). Its 616 interior full updates had
  mean/p50/p99/max 472.434/473.362/543.996/585.496 ms; site 2/5/6/13 means were
  50.359/156.346/120.121/118.435 ms. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-identityrange`.
  Across 617 collision intervals, capture/spatial/input/compute/owner-shape/publication means were
  33.552925/8.960971/3.986422/29.332088/0/80.340620 ms. The prior shaped-worker full-update mean was
  525.783 ms. No isolated causal or simulation-state-equivalence certificate follows; native latency near
  97 ms remains much lower, not final readiness.
  A later view-reference cut removed copies and reduced the observed `CaptureRow` frame from `0xD8` to `0x68`;
  capacity/consumer/determinism and 38 movement cases/4,914 checks passed (7.90 seconds total).
  Its later live run completed 300.498032 field seconds/615 tick advances, game/launcher exit 0; mean latency
  was 474.326 ms versus 472.434 ms, a neutral result rather than a measured improvement.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-captureviewrefs`;
  the harness still labels visual review pending.
  Structural-retirement elision adds two u32 counters per source map (24 bytes metadata total), accounted
  through `sizeof(Ports)`. First `MarkSeen` transitions count retained entries; unchanged all-retained captures
  skip 2,621,440 bucket visits, and `Begin` clears high-water entries rather than capacity.
  Partial retirement preserves backshift, ordinals and generations; no arrays, caches or locks are added.
  Capacity/consumers/determinism passed 3/3 plus 38 movement cases/4,914 checks (14.97 seconds total).
  CollisionPose-only capture omits Association because the current consumer audit finds no association
  consumer before fresh Brain recapture. Its contract preserves entity incarnations, numeric values, callbacks
  and bounds, not identical intermediate address-keyed structural generations, ordinals or failure timing.
  No capacity-excess advantage is claimed: retirement already precedes creation.
  Capacity/consumers/determinism and 38 movement cases/4,914 checks passed (7.01 seconds total).
  The combined metadata-elision run completed 300.246075 field seconds/639 tick advances, game/launcher exit 0.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-metadataelision`;
  the harness records measured completion but leaves visual review pending.
  The later publication trim removes redundant FP resets around pure rank-store/refinement work and skips
  owned-shadow-only `TrackerDistance` work, retaining all native/opaque/Track boundaries, fresh-table reads
  and callback order. Capacity/consumer/determinism/contact passed 4/4 plus 38 movement cases/4,914 checks
  (12.02 seconds total). Its live run completed 300.030203 field seconds/648 tick advances, game/launcher exit 0,
  with a visually inspected final battle PNG (393.93 seconds total harness time). Its 647 interior full updates
  had mean/p99 448.396/496.207 ms. Collision publication mean was 75.203193 ms; compute mean was
  28.571442 ms.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-publicationtrim`.
  This does not certify identical simulation state or load; the 97.345 ms native reference remains much faster.
  Safety qualification and final 600-second acceptance remain open.
  The later movement singleton-scope cut removes only the nested generic envelope for exact-one-ordinal Compute
  under the existing outer FX/SEH scope, retaining canonicalization, native phases and general scheduler.
  Capacity/consumer/determinism passed 3/3 plus 38 movement cases/4,914 checks (10.80 seconds total).
  Its live run completed 300.397131 field seconds/656 tick advances, game/launcher exit 0, with a visually
  inspected final PNG showing troops, terrain, combat and minimap (396.07 seconds total harness time).
  Its 655 interior full updates had mean/p50/p99/max 443.544/443.709/491.078/533.905 ms versus the
  publication-trim run's 448.396 ms mean; site 13 mean was 113.106 versus 117.035 ms.
  Collision publication/compute/owner-shape means were 75.354992/28.570914/0 ms, not worker CPU utilization.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-movementsingleton`;
  matching symbols: `F:/NTW2/work/tmp/kntwr-profile300-movementsingleton-symbols-20261108`.
  DLL SHA-256: `9181ca475c82a4c129ccfd203477a544c16ab499a252bec203b40ffd308b457e`.
  This modest observed change is not an isolated same-state or noise certificate; latency remains far above
  the earlier 97.345 ms matched-window native mean. Final safety and 600-second acceptance remain open.
  The subsequent broad qualification predates the Preparation capture/seal candidate: 79 targets built,
  80/80 non-lifecycle CTests passed in 98.32 seconds, CPU-state fixture 352/0 and genuine initial-display
  retirement fixture 341/0, in 184.24 seconds total. Full `kntwr_runtime_lifecycle` remains not green because
  chained startup qualification is open; this is not an all-81 pass or final safety acceptance.
  The later Preparation capture/seal-elision change subsequently passed targeted qualification and a live profile.
  Its new consumer fixture initially failed; investigation found an expected bootstrap phase sequence of 2 rather
  than the actual 0→4 advance and an omitted real contact callback at vtable offset `0x44`.
  The actual phase order is BeginPreparation → native Armies → FinishPreparation, then native `0x585960`
  reaping and `0x57DA70` visibility before Collision, not immediate preparation/collision adjacency.
  `Evidence(2, 0)` records a completed Preparation phase with zero converted rows, not fabricated conversion
  work. The corrected full-orchestrator consumer case then passed in 3.45 seconds, digest `279BD7962AF31243`.
  Fixture-only corrections supplied real native grid nodes for inserted rows and the genuine mutating
  `vt+0x44` contact callback with FP checks. Collision retains holes/duplicates, followed by valid non-null
  Brain input `[a, b, a]` required by native `0x585D10`; render-zero versus SIM-three publication domains are explicit.
  No production null-skip, serial-65,537 check weakening or enum repin was introduced. The expanded orchestrator
  case changes the digest's test scope, not cross-fixture digest identity. Clean capacity/consumer/determinism
  passed 3/3 plus 38 movement cases/4,914 checks. Recurring Preparation's whole compact-state capture/seal/
  conversion is removed, retaining native Armies work and phase commit, not hiding conversion in telemetry.
  On 2026-11-09, its live run completed 300.213861 field seconds/700 tick advances, game/launcher exit 0,
  with a visually inspected final battle PNG (394.53 seconds total harness time). Its 699 interior full updates
  had mean/p50/p90/p95/p99/max 414.565/414.554/438.039/443.744/466.378/525.398 ms.
  Site 2/5/6/13 means were 22.931/134.096/117.895/112.252 ms; the preceding movement-singleton mean was
  443.544 ms, with site 2 at 50.096 ms. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-preparationcut`.
  Across 700 collision intervals, capture/spatial/input/compute/owner-shape/publication means were
  17.173059/9.065673/4.047432/28.595543/0/74.983028 ms.
  No identical-state or isolated-causal certificate follows; latency remains far above the 97.345 ms native
  reference. Final safety, final 600-second acceptance and a current all-81 pass remain unproved.
  The subsequent scalar-readset cut captures actual `0x793770` predicates/conditional SIM flags without native
  `+0xA8` calls, following only visited NULL/SELF/recursive paths with read-only short-circuit order and
  path-local cycle detection. ORIGINAL retains item `+0x8` flags; NULL never reads `+0x1D4/+0x1D8`;
  the consumer keeps fresh `+0x1B4` and x87 multiply order. Lazy per-attempt authentication covers at most
  four selected bodies, without persistent caching. The 160-byte inputs add 16 payload bytes per slot
  across two banks, with no new hot allocation, array or lock. Prewrite identity refusal defers; opaque
  post-mutation failure drains and becomes fatal. This is a bounded supported-native-producer contract,
  not universal alias/purity or startup/original/reentry closure.
  Build/capacity/snapshot checks passed. A test-only correction moved eight approximately 0.5 MiB fixtures
  off the stack after `0xC00000FD` at EXE RVA `0x9B447` and restored the `0x80000000` byte-flag oracle,
  without production changes or assertion relaxation. Consumer/determinism passed 2/2 in 1.68 seconds;
  38 movement cases passed 4,914 checks. The live profile completed 300.099565 field seconds/679 tick
  advances, game/launcher exit 0, no recorded failures and an inspected final battle PNG.
  Across 678 interior full updates, mean/p99/max were 420.997/476.019/570.684 ms, versus the preceding
  Preparation cut's 414.565/466.378 ms mean/p99: no improvement, isolated causality or identical evolved-state/
  camera/load certificate. Native's 97.345 ms reference remains much faster.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-scalarreadset`;
  DLL/PDB: `F:/NTW2/work/tmp/kntwr-profile300-scalarreadset-symbols-20261109`.
  No current full-suite/lifecycle or final 600-second qualification follows.
  The later phase-products cut removes discarded Brain/Movement occurrence metadata and the final `Latest`
  clear/parent pass in non-extended captures without Locomotion/Presentation, retaining identity/structural/
  complete-parent checks, first-source canonicalization and necessary clears. Capture occurrences remain zero
  until real consumers reconstruct them. The dead `PrepareBattleUnits` API/eager formation pass is removed,
  retaining per-row refresh/shared fatigue. Consumed malformed formations are checked at End rather than
  Brain entry, an explicit failure-timing change. Capacity/consumer/determinism passed 3/3 in 1.64 seconds
  plus 38 movement cases/4,914 checks (8.32 seconds total), including 15 identity/seven action cases,
  Geometry/Registry replacement, real callback commands and native-tail proof.
  The frozen candidate completed 300.325243 field seconds/698 tick advances, game/launcher exit 0 and an
  inspected real-combat PNG. Its 697 full updates had mean/p99/max 416.069/484.438/507.315 ms versus
  scalar-readset's 420.997/476.019 ms mean/p99: modest mean decrease but worse p99, not an isolated causal
  win or completed performance goal. Native's 97.345 ms reference remains far better; evolved state/camera/
  load are not certified identical. Artifacts:
  `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-phaseproducts`;
  symbols: `F:/NTW2/work/tmp/kntwr-profile300-phaseproducts-symbols-20261109`
  (DLL SHA-256 `f641e4a907642ce79d0241e31285291c5e1b8c52c4d3d2fa6ae11e88ddd13af5`).
  Those phase-products results do not cover the later per-action masks; separate qualification follows.
  Per-action masks use `Association|Motion|Brain|Intent` for non-owned Brain helper pre/post captures and
  Brain-only capture for non-full Movement. Full `All` captures, structural checks, native effects, FP behavior
  and the final mirror remain unchanged; intermediate `Hot` fields and fault timing can differ.
  The real inactive-Brain → prefix-only-Movement fixture zeros native Motion after Brain and confirms committed
  `(0.25, -0.5, 0.75)` survives. An initial structural-order failure came from a zero fixture count leaking into
  the following case; restoring seven required no production fix or assertion repinning.
  Capacity/consumer/determinism passed 3/3 in 1.69 seconds plus 38 movement cases/4,914 checks
  (9.35 seconds total). The live run completed 300.190548 field seconds/699 tick advances, normal game/launcher
  exits and an inspected combat PNG. Its 698 interior full updates had mean/p99/max 414.959/457.011/490.268 ms.
  The preceding mean was 416.069 ms: no material mean win or isolated causal result, and evolved state/camera/
  load are not certified identical. Source-level 34-byte/40-byte elisions do not prove millisecond savings;
  larger structural duplication and serial publication, not more field trims, are now the performance priority.
  Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-peractionmasks`;
  symbols: `F:/NTW2/work/tmp/kntwr-profile300-peractionmasks-symbols-20261109`
  (DLL SHA-256 `bf164465fbf95b5ccae75a64b89cbefc3d639a6a6e776b400e5411e38d03891d`).
  Evidence: `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`, key `per_action_capture_masks`.
  Full performance/safety, startup (2/348 failures), closed-LIVE original protection, callback reentry and final
  600-second acceptance remain open; no current full-suite or readiness claim follows.
  Measurement limit: all 48 sampler slots filled before activation, omitting all eight pool workers plus AI;
  153 EIP samples heuristically labelled runtime workers are neither 153 threads nor pool-utilization evidence.
  Actual `RunPartition` recorded 47,786 dispatches, max nine chunks and 4.356 chunk-wall overlap, proving pool
  work. No sampler/ABI change was made. Evidence:
  `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`, key `scalar_profile_parallelism_audit`.
  The separate same-build native control is
  `F:/NTW2/work/tmp/kntwr-samebuild-20261108-profile300-native-control`, DLL SHA-256
  `291e3760d18154acc9efd4760a3048b57579fc0878a25001e1d727c2a63a8e47`, matching the earlier owned identity-reuse
  run, not every later candidate.
  The owned side is `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-identityreuse`, with
  300.073222 field seconds/363 tick advances, game and launcher exit 0; its harness records visual review pending.
  It predates registry-only and phase-mask changes: the ratio describes this older build, not the later ~593 ms
  candidate. Both used all/8 workers/large-battle/no-focus/profiling/pool census; native selected `--snapshot-workers`
  instead of `--battle-dod`. Native completed 300.309437 field seconds; 2,284 full updates
  had mean/p99 95.946/126.109 ms. The matched `202 < modeltick < 565` window had 362 updates each:
  native 97.345/124.228 ms versus owned 808.103/969.919 ms (8.301433× observed mean ratio).
  Build/window matching does not equalize evolved simulation state, camera or ambient load; no isolated causal
  attribution follows. This is distinct from historical different-build control10's 92.535 ms mean.
  The chained-startup genuine-callee/nested test still fails 2 of 348 checks: `READY` appears while a pre-hook
  destructor is held, leaving startup qualification open. Clean short runs do not independently close the earlier
  600-second run's quit access violation. There is no final 600-second qualification or speedup evidence;
  latency remains unresolved. An earlier pre-association cohort passed 80/81, with the existing-world lifecycle
  case failing. The newer broad result is 80/80 non-lifecycle tests; lifecycle/startup qualification remains open,
  not a current 81/81 pass. Late attach/bootstrap, SYSTEM coverage, closed-LIVE original-root protection,
  callback reentry and performance qualification remain open; chained startup still fails 2 of 348 checks.
  Earlier brain-hot live evidence below remains separate and its no-robust-speedup conclusion is unchanged.
- 2026-11-07 `--brain-hot` regression run: 78/78 CTests passed in 424.71 seconds. Stock finalizer/dispatch/step
  differential tests compare bytes/state, callback order, floating-point behavior and ABI as appropriate.
  Helper-body differential tests compare modifier, helper, and terrain against the actual stock implementation under
  rounding modes, including explicit charge cases and a volatile-XMM-clobber callback case, using synthetic
  recording callbacks (not gameplay proof). Lifecycle tests cover individual/all selections plus cavalry, clean
  restoration, preinstall conflict, late-install rollback and foreign restore mismatch. These tests do not prove
  universal gameplay correctness or multiplayer correctness.
  The revised step generated hot body shrank from 2,522 to 1,410 bytes with the stack frame from 108 to 4 bytes,
  removing the first run's ~30% regression without beating stock, and the revised modifier body shrank from 436 to
  202 bytes and fixes a volatile-XMM clobber; these are implementation-size facts, not benchmark claims. Eleven
  final live runs (two controls, six isolated candidates, two revisions, and the combined selection) each covered
  ~600 field seconds with frozen inputs and ended with clean game/launcher exits, no bind/install/rollback/restore
  failures, and visually inspected PNGs; the final tested local runtime is SHA-256
  `f123cd0411551ba31f512b1a166d302fed0c13b7e5acfe11b8e3ecb514ab2d77`. The first finalizer run lasted 600.351
  seconds with 5,069 tick advances at installed mask `0x00100000`; dispatch ran 600.3207 seconds with 5,137
  advances at mask `0x00200000`; the first step run ran 600.0967 seconds with 4,875 advances at mask `0x00400000`.
  Cameras varied between runs, so no causal claims are made. Initial six isolated candidates versus `control10`
  (matched full updates; candidate mean delta relative to control):

  | candidate | N     | brain delta | full-tick delta |
  |-----------|-------|-------------|-----------------|
  | finalizer | 4,877 | +1.4335%    | +1.3165%        |
  | dispatch  | 4,944 | +3.7887%    | +2.5800%        |
  | step      | 4,686 | +30.068%    | +10.567%        |
  | modifier  | 5,086 | +5.630%     | +3.035%         |
  | helper    | 5,012 | +6.421%     | +4.340%         |
  | terrain   | 5,138 | +6.352%     | +4.458%         |

  Revised candidates and the combined selection versus `control2-10` (N = 5,006 matched full updates, tick IDs
  200..5,205; control brain mean 29.403 ms, control full-tick mean 95.503 ms):

  | run        | brain ms      | brain delta | full-tick ms    | full-tick delta |
  |------------|---------------|-------------|-----------------|-----------------|
  | step2      | 29.403→29.453 | +0.169%     | 95.503→95.370   | -0.139%         |
  | modifier2  | 29.403→29.232 | -0.583%     | 95.503→94.635   | -0.909%         |
  | combined   | 29.403→28.928 | -1.61855%   | 95.503→94.012   | -1.56121%       |

  The combined run installed mask `0x03F00000` with no failures, ran 600.020 seconds with 5,252 advances
  (8.753/s) versus control2's 600.1775 seconds with 5,195 advances (8.656/s), and improved the tail: p99
  125.318→122.573 ms, ticks over 100 ms 1,291→1,091, ticks over 150 ms 0 in both. Control1→control2 matched brain
  +4.608% and full-tick +3.305%, so camera/time/build variation exceeds the small combined differences: no robust
  speedup, causal regression, or pure-CPU attribution is claimed. All six bodies remain explicit opt-ins and are
  not promoted into defaults or release performance; the ports are complete but the whole brain and its callbacks
  are not fully ported, and nothing here is multiplayer- or determinism-certified. Evidence directories (candidate
  comparison directories contain `comparison.json` and `performance.json`; control directories contain the control run
  artifacts):
  `F:/NTW2/work/tmp/kntwr-brainhot-20261107-{control10,finalizer10,dispatch10,step10,modifier10,helper10,terrain10,control2-10,step2-10,modifier2-10,all10}`.
- 2026-11-06 candidate 11 (`F:/NTW2/work/tmp/kntwr-visible-capacity-proof-20261106-candidate-11-normal-exit/`) used
  `--large-battle --features all --workers 8 --no-focus --va-watch` with the 120,000-man replay. The stock Steam game
  completed a 60.204996-second, 120-unit/120,000-serialized-man checkpoint. Ticks advanced from 12 to 374; 129,682
  distinct valid primary registry records and 129,682 distinct valid work registry records had no invalid records or
  duplicates, with 16,528 secondary records excluded. These registry-record counts are not gameplay-entity headcounts.
  Final-frame inspection showed formed units, cavalry, firing, and both sides on the minimap. Owned normal `WM_CLOSE`
  teardown exited game PID 41404 and launcher PID 24192 with code 0. This single checkpoint is not continuous visual
  verification, a long-duration or multiplayer/determinism test, a performance certification, or a distribution update.
  The final local native regression gate passed all 70 tests in 354.82 seconds. The known serial ceiling is 262,176 (last valid 262,175), including secondary and lifetime-created
  IDs; capacity is not unlimited.

## [1.0.0] - 2026-10-28

First tagged release.

### Added
- `KNTWR.exe` launcher: starts stock Steam `Napoleon.exe` suspended, applies the gameplay patch in memory, and installs
  `kntwr_runtime.dll`. Game files on disk are never modified; unsupported executables are rejected by SHA-256.
- Game discovery: saved `config.json`, then every Steam library, then an interactive folder picker. `--game`, `--setup`,
  `--check`/`--validate-only`, `--no-launch`, and `--replay` options.
- Multithreaded runtime (`kntwr_runtime.dll`) with the shipping feature set `all,cavalry_orbit`: batched work dispatch
  (batch64), asynchronous AI planning, visual loop sharding, native locomotion with an owned soldier grid, and the soft
  collision solver with contact workers.
- Default-on helpers in the shipping set: tick P-core pinning on hybrid CPUs, bit-exact army solver memoisation, AI
  claim-once and target-cull, mounted officers, cavalry orbit, and allocator/arena release fixes that lower virtual-address
  pressure in large battles.
- Opt-in diagnostics and profiling (`--profile`, `--va-watch`, censuses) that never change simulation results.
- `--version`: prints `KNTWR 1.0.0` and exits before any game lookup.
- Windows VERSIONINFO (company, product, description, file/product version) on `KNTWR.exe` and `kntwr_runtime.dll`.
- Native test suite registered with CTest (oracles against the original game code, synthetic tests, PE/payload audits,
  `kntwr_launcher_version`).
- GitHub Actions CI (build + image-free tests on every push to `main` and pull request) and tag-driven releases with
  `SHA256SUMS.txt` and a build-provenance attestation. Dependabot keeps the workflow actions current.

### Notes
- Binaries are not code signed.
- CI cannot run the `image`/`assets` tests (they need the proprietary game image and local captures); the full suite is run
  locally before each release.

[Unreleased]: https://github.com/kgmyatthu/kntwr/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/kgmyatthu/kntwr/releases/tag/v1.0.0
