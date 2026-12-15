# Current-checkout replay performance investigation

Status: preliminary profiling, not an accepted optimization or sustained 80k/100k qualification. Current sizing target: 800 men per major line-infantry unit.

Latest direction: user resumed autonomous work and prefers Borodino for primary gameplay benchmarks; Fronteir remains secondary population stress coverage. Task coordination is now Hermes Kanban board `ntw2`, fresh card `t_8ea5b526`; Beads was purged at the user's request and `.omp` instructions are ignored. No historical tickets are to be migrated or restored. The already-started sampler-off Fronteir A-B-C-C-B-A sequence is finishing unchanged before the Borodino comparison. Older pause/pending statements below are historical checkpoints, not current instructions. No performance gain is accepted yet.

## Current workload correction

The latest user instruction is **800 men per major line-infantry unit**. Do not shrink or inflate these units merely to hit a round army total. The earlier 850-men maximum is a ceiling, not the sizing target. The user dropped the 120k composition goal; aggregate workload interests remain around 80k and 100k. Historical oversized-unit and 120k results below are diagnostic history, not representative acceptance evidence. The exact-total fronteir fixtures at 643/644 and 825/826 also no longer represent the latest per-unit target.

An unanswered clarification left guards/grenadiers/light/militia inclusion unresolved. The conservative working interpretation selects only serialized keys beginning `Inf_Line_`. This is an explicit assumption, not user confirmation or independent game-database classification. Other unit classes remain unchanged. A private `fronteir-line800.replay` now has 78 selected units at exactly 800 and 84,625 serialized setup men across the original 160 records; maximum setup unit count is 800. All unrelated bytes and the source replay were preserved. Output SHA-256: `c3a5f417c705c93e583e40d1227f7230c50fe419292fc991bae92eb048288850`. Its manifest records selection and both ordered count lists. Launcher preflight passed; live qualification remains separate.

The 1,600-entry owner-solver objective has been withdrawn and the implementation worker redirected. Establish the actual solver-entry count for units up to 850 men (including any genuine extra membership) before selecting the smallest necessary capacity adjustment. Do not infer entry capacity directly from men count. No further oversized-fixture qualification runs are planned.

The implementation worker stopped before runtime integration. Its incomplete 800/1600 workspace refactor, synthetic test and intentionally failing lifecycle assertion have been archived in `build/perf-20261130/withdrawn-1600-experiment.patch` and `withdrawn-native_formation_capacity_synthetic.cpp`, then removed from the active source. Parent verified the four affected tracked files exactly match HEAD; only the earlier collision optimization remains in the tracked source diff. Runtime memo capacity is still 800. The restored solver/chain/batch targets rebuilt successfully against the recovered authentic table. All five focused CTest gates passed: `kntwr_army_solver_workers`, `kntwr_army_solver_chain`, `kntwr_army_solver_chain_stock_cache`, `kntwr_formation_batch`, and `kntwr_formation_solver` (231.37 seconds total). This validates the restored existing solver paths, not an 850-capacity extension, whole-runtime determinism or performance improvement. The earlier two unrelated full-suite failures remain unresolved.

## User-approved determinism contract

The user explicitly accepts divergence from stock simulation results. The required determinism is between peers/runs using the same runtime version, identical initial state, inputs, seeds and gameplay settings. Supported worker scheduling must not introduce simulation-state divergence.

Stock differential oracles remain diagnostic references, not a requirement to reproduce every stock bit or ordering when an algorithm intentionally changes. Intentional differences must be documented and validated against same-runtime canonical state digests and behavioral invariants. This permission does not waive memory safety, lifecycle correctness, collision/gameplay correctness, or authorize silently reducing simulation work. Existing activation/test failures are not excused by this change in determinism requirements.

## Baseline and evidence

Source baseline: `5da1335895ebead8ca0f362021613576f7495b12`.
Build: `build/perf-20261130`, MSVC Win32 Release.
Installed stock image SHA-256: `44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054`.
Source replay: AppData Napoleon `borodino800.replay`, SHA-256 `b5eeb4acf4ec3bb47a74bf5015e462e6c642a6fc2d3ef5e9f80961420ec90a8d`.
The filename is not a troop count: parser investigation reports 68,259 serialized setup men across 120 units, with 72 units at 800. Separate larger fixtures must be validated independently.

All three completed runs used the same existing runtime and source replay, `--features all --workers 8 --large-battle --no-focus --va-watch --profile`. Only `arena-probe` added `--arena`. These are existing KNTWR native-stack controls, NOT unmodified stock gameplay controls. The effective active list was ai, batch64, visual, collide, profile, loco, cavalry_orbit.

Evidence directories relative to `build/perf-20261130/evidence/`:

| Run | Monitor budget | Whole-update mean ms | p99 ms |
| --- | ---: | ---: | ---: |
| native-smoke | 120 s | 98.108945 | 133.549 |
| arena-probe | 180 s | 95.648058 | 142.711 |
| native-repeat | 180 s | 99.374080 | 137.315 |
| mapcache-probe (new candidate DLL) | 180 s | 97.288882 | 127.219 |

Preliminary extraction: `ticks.bin` magic `NTW2TLOG`, ABI 8, 944-byte entries; filter model ticks 200 through 563 inclusive and nonzero site-5 call count. Each Borodino run supplies 364 rows. Mean is `duration_us`; p99 here is sorted index `int(n * .99)` (zero-based). The incomplete analysis utility is blocked pending authorization; these calculations use inline Python instead. These are update latencies, not rendered FPS. This Borodino window is not transferable to fronteir: its first site-5-bearing tick was 750.

Every completed receipt above was complete, reached ACTIVE with requested features active, last error zero, no tick-log loss, launcher exit zero, game exit zero, and `game_shutdown.forced=false`. The map-cache candidate used the same flags, without `--arena`, and the same 364-row window. Its site-5 mean was 25.593 ms. This is one candidate run: the small whole-update difference is preliminary, not a confirmed repeatable improvement.

The monitor budget includes loading and is NOT field time. Profiling remained enabled; clean non-sampler acceptance, camera equality at matching ticks, behavioral/determinism coverage, and a 600-second field interval have NOT been established. Arena's better preliminary mean and worse tail do not justify enabling it by default.

## Measured phase clues

Mean site timings for the same 364 rows (milliseconds):

| Site | native-smoke | arena-probe | native-repeat |
| --- | ---: | ---: | ---: |
| 2 | 18.277 | 17.617 | 18.300 |
| 5 collision | 26.122 | 26.034 | 26.664 |
| 6 brain | 29.392 | 27.511 | 29.957 |
| 13 movement | 17.822 | 17.880 | 17.913 |
| 18 | 12.846 | 12.096 | 12.890 |

Some site timers are inclusive/nested: do not sum these into a total.

The native-smoke sampler was symbolized with the matching runtime DLL/PDB using `analysis/tools/profile_symbolize.py`. Runtime-local sample hotspots included collision enumeration, locomotion ownership guards/commit, collision preparation, and contact serial-domain validation. Samples identify hypotheses; they do not directly measure phase milliseconds. Investigate repeated per-contact enlarged-bitset validation without removing allocation-lifetime or pointer-reuse protections.

## Correctness gate still blocked

Fresh registered suite: 72/74 passed. Both failures reproduced serially:

- `kntwr_formation_layout`
- `kntwr_runtime_lifecycle` (owned activation stage detail `0x00030008`, not a successful owned-battle admission)

Ten capture-dependent tests are unavailable with the present assets; omitted tests are not passes. These pre-existing failures remain explicit. After the collision-map change, the parent completed a full rebuild and reran all 74 registered tests: 72 passed and the same two tests failed, with no new failing tests. The updated runtime is a performance-unqualified candidate, not an accepted release.

## Fixture verification and selected candidate

The parent independently reran all 13 replay-fixture tests successfully and parsed both derived files using the external ESF parser, without relying on the fixture tool's own inspection functions. Each has 120 unit records and equal count pairs; restoring only the 72 selected units' count pairs reproduces the original replay byte-for-byte. The source hash is unchanged.

- `private-inputs/replays/borodino80000-serialized.replay`: total 80,000; SHA-256 `d475ee110572ab42f9fa96e29cd950dad996ef51492bdfc887c68e7ccfb4804c`.
- `private-inputs/replays/borodino120000-serialized.replay`: total 120,000; SHA-256 `ae2b2e26e714631872022bb89d1768927f0607ba715ed525d56a1565a0a68961`.

Both pass launcher `--check` using the preserved baseline. Both larger fixtures have since loaded and advanced in-game; completed and interrupted runs are distinguished below. Neither serialized counts nor registry records establish actual gameplay headcount.

Baseline executable/configuration/DLL/PDB were copied and hash-verified under `build/perf-20261130/baseline-bin`. Baseline runtime DLL SHA-256: `68ccf6148eaeb9e46eddf3b7604d545a522ab40be6130430fd25c0e100bdacd6`.

The selected implementation experiment is collision pointer-to-slot map reuse after exact primary and raw-secondary registry comparisons. All live serial, topology, geometry and contact checks must remain. Contact allocation verdict caching was rejected: the existing oracle explicitly exercises same-address shrinking allocations, so pointer equality cannot authenticate current heap extent. Implementation is complete in `src/collision/native_collision_solver.cpp`, its internal header, and `tests/native_collision_solver_oracle.cpp`. Exact-registry hit/build tests passed, as did focused collision/contact/locomotion gates. An independent read-only review found no blocking defects. Fixed extra activation storage is 524,288 bytes; no per-contact timing was added and no runtime status ABI changed. Candidate DLL SHA-256: `8151d7200783ce41be89aed0b7dab986f990634e503a4a21ee29c88af64febc0`. Parent readback confirmed both candidate and preserved baseline hashes. The completed `evidence/mapcache-probe` and 80k pair show preliminary small differences recorded above and below; repeatable performance improvement remains unproven.

The tick-log analyzer is incomplete and must not be used for benchmark certification. Its edit approval expired and further edits await authorization. In particular, the current partial implementation does not reject all malformed binary envelopes or validate receipts.

## Requested-size experiments

80,000 serialized setup troops, same ticks 200–563 inclusive with 364 site-5-bearing updates, profiling enabled:

| Build | Mean update ms | p99 ms | Mean collision site 5 ms |
| --- | ---: | ---: | ---: |
| Preserved baseline | 121.544934 | 252.624 | 30.767 |
| Registry-map candidate | 119.169544 | 249.792 | 29.285 |

Both runs completed with game exit zero, no forced shutdown, no lost log entries, no reported runtime error, collision fallbacks or collision faults, and no memory-budget refusals/errors. Maximum collision worklist records were 89,682 on each side; this is not gameplay headcount. Minimum available process virtual-address space was 709,259,264 bytes for baseline and 700,182,528 for candidate. Saved preferences and user scripts compared byte-for-byte equal before the two runs. Evidence: `evidence/80k-baseline` and `evidence/80k-mapcache`.

This is one paired experiment, not a repeated/clean non-sampler performance acceptance. Same-version peer determinism and sustained 600-second field behavior have not been established by these timings. The 120,000 serialized-troop baseline completed under `evidence/120k-baseline`; see the measured hitch diagnosis below.

## 120k stress-fixture result and oversized-solver diagnosis

The 300-second monitor-budget baseline completed with launcher/game exit zero, no forced shutdown and no lost log entries. Parent revalidated the binary envelope and the 364 unique ticks 200–563: mean 232.227275 ms, p99 943.419 ms. Maximum collision registry records: 129,682, not live troop count. One collision capacity fallback occurred, without collision faults. Minimum available VA was 504,983,552 bytes; largest free region minimum 436,994,048 bytes; no budget refusals/memory errors.

The initial `120k-mapcache` candidate run was interrupted by gateway shutdown (tracked launcher exit -15, termination source gateway_shutdown). Its receipt remained incomplete. Do not promote its default game-exit field or partial timings into clean-exit or A/B acceptance. Both original artifacts remain unchanged. The map-cache executable/DLL/PDB/config were copied and hash-verified into `mapcache-bin` before subsequent solver work.

The receipt independently identifies the major hitch: memo enabled, 344 flag-1 calls, 160 kernel completions, 184 `fb_too_large` fallbacks, maximum solve size 1,516. At tick 306, three 1,514-entry native fallbacks took 4,519.440 ms of the whole 4,706.291 ms tick (96.03%). At tick 483, a 1,511-entry native fallback took 1,230.303 ms. Site 101 is the inclusive per-unit update inside site 18, not a solver-exclusive timer. This evidence does not attribute those hitches to the separate collision capacity fallback.

`native_army_solver.cpp::SolveGate` refuses `m > ntw_solver::kMaxM`, currently 800. More workers do not remove that bound; worker/batch capacities also use 800. The previously proposed 1,600-entry owner-workspace experiment was withdrawn and archived following the user's unit-size clarification. No capacity expansion is currently implemented. Measure the representative 800-man line-infantry workload before revisiting capacity. Beads task: `ntw2-0sg`.

These derived replay formations are oversized-unit stress diagnostics, not proof of a representative roster or a change to the earlier approximately 800-man line-infantry design preference. The fixture and source replay remain immutable.

## Replacement fixtures respecting the 850-men ceiling

The parent parsed and checked `fronteir_numbers.replay`: 160 setup records, 53,971 serialized men, 110 records at 407, all with serialized `Inf_` key prefixes. Source SHA-256 `fccefc7cd431602b4af78e99c1e26db4221585e19a2635a0b1678b3e40098d6e`. These prefixes are not an independent game-database classification. Other records total 9,201 men and remain untouched.

Two new private fixtures were created with the existing tested tool (all 13 fixture tests passed again):

| Fixture | Setup total | Selected infantry counts | Max across all units | SHA-256 |
| --- | ---: | --- | ---: | --- |
| `private-inputs/replays/fronteir-80000-max850.replay` | 80,000 | 643–644 | 644 | `d081eff7875947161fe18e403b767c25cb1d0ab94b58ffedfd4519fafea84318` |
| `private-inputs/replays/fronteir-100000-max850.replay` | 100,000 | 825–826 | 826 | `9b401a06c28665af7b1aab150e791d115276dbb3dd841f19a5ab7ab8375010c0` |

Parent independently traversed the external parser's output, verified both ordered count fields and the 160-record roster, asserted max<=850, checked unselected counts, and restored changed count pairs to reproduce the original bytes exactly. Both manifests were read back and the source remained byte-identical. Both pass launcher `--check` with the preserved mapcache runtime. No records were added or duplicated. Live playback, runtime headcount, same-version determinism and performance are not yet verified for these new fixtures.

The user has dropped the 120k composition goal; its absence is no longer an acceptance blocker. The two current workload targets are 80k and 100k. The ESF-to-live-members bridge also remains unproven; native members and solver subrange lengths are separate quantities, and changing native predicates can increase entry counts.

## Completed fronteir exact-80k profiling pair (superseded sizing)

`evidence/fronteir80k-baseline-1` and `evidence/fronteir80k-mapcache-1` completed with launcher/game exit zero, no forced shutdown, no lost tick-log entries and no reported runtime errors. Saved scripts matched byte-for-byte before the candidate. These runs used the earlier 643/644 fixture and are diagnostic history after the user's 800-man target correction.

The original Borodino window 200–563 contained no site-5-bearing updates. First site-5 activity was tick 750, so a replacement window 950–1313 was declared from the baseline before candidate completion (`evidence/fronteir-comparison-plan.json`). Each side contains all 364 unique active ticks. Whole-update mean was 117.683011 ms baseline versus 116.213217 ms candidate; p99 156.224 versus 144.818 ms; collision site-5 mean 22.023242 versus 21.529629 ms. This is one sampler-enabled pair, not a repeatable clean-run speedup claim.

Both runs reported max solver size 641, max native formation membership 646 and zero oversized-solver fallbacks. Baseline completed 739 flag-1 kernel solves; candidate completed 796 over its longer tick coverage within the same wall-time monitor budget. Do not compare these cumulative counts as matched-work speed evidence. Maximum collision registry records were 87,490 on both sides, not live troop headcount. Same-version state equality, exact camera equality and sustained field behavior remain unverified.

## 800-man line-infantry repeated profiling (A-B-B-A)

`evidence/line800-baseline-1` and `evidence/line800-mapcache-1` used the same new 84,625-serialized-man fixture, matching scripts and flags, with a 270-second monitor budget each. The declared window (`evidence/line800-comparison-plan.json`) is ticks 950–1313; both logs provide all 364 unique site-5-bearing rows, with first site-5 activity at tick 750.

| Build | Mean update ms | p99 ms | Collision site 5 ms | Brain site 6 ms |
| --- | ---: | ---: | ---: | ---: |
| Baseline 1 | 126.958321 | 185.621 | 23.119989 | 45.386904 |
| Mapcache 1 | 122.042266 | 164.062 | 22.344802 | 43.162140 |
| Mapcache 2 | 122.306637 | 165.505 | 21.557104 | 43.139813 |
| Baseline 2 | 120.800931 | 161.315 | 22.471132 | 42.551168 |

Both receipts are complete: launcher/game exit zero, no forced shutdown, no lost log entries, no reported collision faults/fallbacks or memory refusals/errors. Maximum registry records were 92,115, not live troop count. Minimum available VA was 686,759,936 bytes baseline and 655,798,272 candidate; minimum largest hole was 615,972,864 and 601,604,096 respectively.

Both reported maximum solver size 793 and maximum native formation membership 802, with zero oversized-solver fallbacks; baseline completed 669 flag-1 kernel solves and candidate 643 across their different total tick coverage. The baseline's recorded solve at tick 1417 explicitly pairs formation pointer 807010752, 802 members and 793 entries. This links members to entries for that solve, not its identity to a serialized unit key. No capacity expansion is justified by these observations alone; they are not a proof of an upper bound for every possible 800-man formation.

The reverse-order pair (`line800-mapcache-2`, then `line800-baseline-2`) is complete. All four receipts passed clean-exit/error/loss checks, matched requested and active masks, matched saved scripts, and supplied the same complete 364-tick window. Their receipt runtime/stock hashes were verified. Both repeats also reported zero collision faults/fallbacks, zero memory refusals/errors, max solver size 793, max formation membership 802 and zero oversized-solver fallbacks.

The equal-window mean across baseline runs is 123.879626 ms versus 122.174452 ms for candidate runs, a preliminary 1.705174 ms (1.376477%) reduction. However, Baseline 2 is faster than BOTH candidate runs, and baseline run-to-run variation exceeds the average delta. **Whole-update speedup did not reproduce; do not accept the collision-cache candidate as a performance win.** The collision stage was lower in each adjacent comparison, but that alone does not satisfy the whole-update acceptance criterion. The initial total delta also included substantial brain-stage movement, so it cannot all be attributed to map reuse.

Structured evidence with artifact hashes, checks, per-run metrics and aggregate calculation: `evidence/line800-profile-abba-summary.json`. The candidate remains preserved and uncommitted, not promoted. Clean non-sampler timing, same-version canonical-state determinism, authenticated live population, exact camera matching and sustained600-second field qualification remain open; the two preexisting regression failures are unchanged.

## Formation/combat coverage and population-identity limitation

A read-only investigation was checked against the saved receipts and source. The earlier fronteir pair did perform formation work inside the measured window: the baseline retained solve records include ticks 1024, 1068, 1231 and 1278. These are top-cost samples, not an exhaustive solve history. The `solves_seen` totals 94,322/105,763 count solver invocations, NOT entries or troops. Cumulative wounded-hook calls were 733/791, with 158/165 conversions. `src/animation/kntwr_wounded_hook.cpp:192–204` increments calls in the state-commit decision path, so this is not merely idle animation-table initialization. These counters do not certify unique casualties or equal combat exposure throughout the timing window.

The documented native bridge (`src/formation/kntwr_formation_census.h:17–23`) is model -> sides -> armies -> unit U; unit members are `[U+0x2CC]`, active formation is `[U+0xADC+4*selector]` with selector `[U+0xAE8]`, formation members are `[F+0x18]`, and formation backlink `[F+0x510]` identifies U. Solver records already link F, members and m for individual observations. No authenticated serialized-unit-key -> U join has been established. Do not infer it from equal sizes, list order, or process-specific pointers across separate runs.

The investigation located a read-only battle snapshot script at `F:/NTW2/dist/KNTWR/kntwr-battle-snapshot.ps1`, but it does not enumerate unit members and was not executed for this investigation. The existing launch-based external census also does not supply the missing serialized-key join. Neither source inspection nor registry totals certify the intended live soldier population. Keep diagnostic probes separate from performance windows.

## Restored solver test input

A fresh read-only capture from the owned stock-hash-validated game process restored the initialized 524,288-byte heading table. It exactly matches the existing oracle SHA-256 `405383e324f986ad1972b9da231b2bb6d1d496c23067af8de60faf359e2a3581`. File: `private-inputs/captures/native-formation-angle-table-28252.bin`, with adjacent `angle-table-provenance.json`. The historical filename satisfies existing test lookup; the provenance records the actual new capture, not historical PID 28252. Evidence launch: `evidence/angle-table-capture`, explicitly not a benchmark. This enables restoration of the solver/chain/batch registrations; it does not itself mean those tests passed. Other missing capture inputs remain missing.

## Native brain follow-on investigation

Beads task `ntw2-p2b` tracks the next measured phase, not a promotion of the collision-cache candidate. An exact site-6 capture on the preserved baseline completed cleanly in `evidence/line800-brain-profile`, with matching DLL/PDB symbolization in `symbolized.txt`. Its ticks 950–1313 yield 122.007637 ms mean update, 161.869 ms p99, and site-6 mean 42.404868 ms / p99 64.353 ms. This is a new profiling control, not a non-sampler result.

The selected capture has 2,427 tick samples. Main-image buckets include `0x585D00` (266), `0x602E00` (139), `0x819840` (136), and `0x63C440` (94). Authenticated stock disassembly reviewed independently shows that `0x585D00` includes the preceding function's epilogue/padding before dispatcher entry `0x585D10`; do not attribute the entire bucket to dispatch. The finalizer bucket contains native `FPATAN`; standalone `--brain-hot finalizer` retains that instruction and must not be represented as removing it. Whole-tick AI geometry buckets are not automatically site-6 hotspots.

Only 94 runtime-module samples belong to the exact site-6 gate, primarily `CapacityQuerySeen` (46) and `kntwr_query_identity::Seen` (36). The much larger whole-tick runtime histograms include collision and locomotion and are not interchangeable with the selected-gate histogram.

The existing `native_brain_hot_dispatch_oracle` was rebuilt and passed; its log is preserved as `evidence/line800-brain-profile/dispatch-oracle.log`. Source/oracle review covers activation filtering, duplicates, callback ordering, live list changes and ABI preservation, but does not prove concurrent mutation, deletion or reallocation safety. No new production code was added.

The one-variable dispatch pilot completed cleanly in `evidence/line800-dispatch-profile-1`, using the same baseline DLL and profile-site6 settings, adding only `--brain-hot dispatch`. Saved scripts matched byte-for-byte. Requested/installed/bound masks all equaled `0x00200000`, with zero bind/install/rollback/restore failure counters. The complete 364-tick window yielded mean update 122.093508 ms, p99 159.635 ms, and brain mean 42.539758 ms: no useful gain versus control. Structured checks and hashes are in `evidence/line800-dispatch-pilot-summary.json`.

The modifier-only pilot (`evidence/line800-modifier-profile-1`) completed with launcher/game exit zero, no forced shutdown or lost ticks, matching scripts, and no reported collision faults/fallbacks or memory refusals/errors. Mean update was 120.596508 ms, p99 162.132 ms, brain mean 41.831717 ms. Requested/installed mask was `0x00800000`; bound mask `0x03800000` is expected because `native_brain_hot.cpp:194-195` binds the three helper bodies together without installing the unrequested bodies. Both existing helpers and finalizer oracles passed (2836 cases/14676 checks and 70 cases/1000 checks respectively; log in the pilot directory). This small single-run difference is not accepted as a gain. The sequential modifier-2 then control-2 repeat completed under `evidence/line800-modifier-repeat-plan.json`. Modifier-2 mean was 124.605931 ms (p99 168.517, brain 43.999731), versus control-2 123.150280 ms (p99 156.597, brain 43.493299). The first pair improved by 1.411129 ms, but the reverse pair worsened by 1.455651 ms. Equal-window pooled means are 122.578959 ms control versus 122.601220 ms modifier (+0.018161%); brain delta is -0.033360 ms. **The modifier gain did not reproduce; leave it experimental and disabled by default.** All four logs contain the same 364 unique ticks 950–1313, nonzero site-5/site-6 calls, matching saved settings and baseline DLL hash, complete clean exits, zero lost entries, matching requested/active feature masks, and no reported collision faults/fallbacks or memory errors/refusals. Candidate hook installation and shared-helper binding masks were verified. Structured results and artifact hashes: `evidence/line800-modifier-repeat-summary.json`. These are sampler-enabled results with unverified exact camera equality and peer state digests, not sustained-playability qualification. The initial modifier pilot reused the existing window/settings but did not have its own separately saved pre-launch plan.

A read-only follow-on review initially withheld approval for an unconditional exact-zero heading shortcut pending callback-visible floating-point-state tests. Parent source checks confirmed the eager `AtanHeading` call precedes callbacks and standalone `NativeInteraction` does not canonicalize floating-point state. The original oracle compared floating-point state only after the finalizer returned; the completed callback-entry extension below now covers the identified signed-zero fixture. Moving the computation past callbacks is not approved. Owned battle arithmetic remains a separate path and cannot justify standalone semantics.

Engine population must remain database-driven: the user's 800-man target applies only to derived benchmark replay fixtures, not an engine count override or silent truncation. No engine population change was made in this phase.

## Secondary reconstructed-source cross-check

Located the user-described reference at `F:/distant-seas-source` (plural), HEAD `6c16f5586e3a5428cd2006d448a78eaa68a28c94`. README and three host files have preexisting local modifications; nothing in that tree was edited. Its README describes an x64 Unicorn host and source preservation, not a playable archive or universal stock equivalence. The snapshot records source commit `e8694a4a2e4adbe4c478cc160e102b780a3117d8`.

Verified the preservation manifest's SHA and four selected file hashes: `src/battle-sim/185D10.cpp`, `202E00.cpp`, `23C440.cpp`, and `419770.cpp`. These are RVA filenames, not preferred-base VAs. The finalizer file contains generated exact-frame code and explicitly advisory Ghidra pseudocode. Direct disassembly of the authenticated installed stock image corroborates FPATAN at VA `0x819845`, float store at `0x81984D`, SSE scaling at `0x819857`, integer conversion at `0x81986F`, then attachment callback at `0x8198AE`. Evidence: `evidence/distant-seas-source-crosscheck.json`. This verifies a narrow instruction-order cross-check, not the entire translation or callback-visible equivalence.

## Completed finalizer callback-entry mutation gate

The retained change is test-only: `tests/native_brain_hot_finalizer_oracle.cpp` captures x87 control/status and MXCSR in fixed storage at attachment-heading and custom-turn callback entry, before callback bodies or trace allocation. Naked shim instruction order was checked in generated code. The existing output, callback-order, ABI and final-FP checks remain. Added one no-frame signed-zero fixture; comprehensive signed-zero/rounding/seeded-status coverage is not yet implemented.

Original oracle: 70 cases / 1000 checks pass. Extended unchanged implementation: 71 cases / 1195 checks pass. A temporary unconditional exact-zero atan-skip mutant fails specifically at `AttachedHeading` entry after output and trace comparisons pass. Both observed callbacks report stock/unchanged CW `027f`, SW `0020`, MXCSR `00001fa0`; mutant CW `027f`, SW `0000`, MXCSR `00001f80`. This proves an observable floating-point-state difference, not gameplay failure or same-version nondeterminism. Stock equality is diagnostic under the user's contract, not an automatic prohibition on intentionally changed algorithms.

Production source was restored byte-identically, SHA-256 `f5f3818c7c9fe9491b54bcd195a13f5f2ee3559e954423fa42a4c0f687f9f7cf`. Parent independently verified byte equality/hash, reviewed the test diff, ran `git diff --check`, reran CTest and directly executed the restored oracle: 71 cases / 1195 checks pass. No production finalizer change remains and no performance claim follows from this test. Evidence: `evidence/finalizer-fp-boundary/slice-b667732f3a-*` (baseline, mutant, restored logs, mutation diff, restoration record, entry-shim disassembly and result JSON).

## Bounded positive-zero finalizer candidate and fresh isolated gate

A subsequent candidate changes only non-owned `AtanHeading`: integer bit checks recognize `dx=+0/-0, dz=+0`, replace FPATAN with the signed-zero FLD/FSTP, and retain the common scaling/FISTP tail. Negative-zero Z and all nonzero operands keep the original path; eager callback ordering and owned arithmetic are unchanged. This is experimental, not a measured or deployed win. Production SHA-256: `1d5f515be9206ad6e57339970306b656a0aa711204eee019e03107fe7d191639`.

The extended oracle adds 256 zero-sign/x87-rounding/SSE-rounding/seeded-status combinations and eight instruction-path cases. A test-only Windows single-step observer established the operation-count RED before implementation and calibrated one FPATAN on stock. Candidate executes zero for the two eligible cases and one for the other six. Full output, trace, ABI, final FP and early callback-entry comparisons remain. Masked exceptions and an initially empty x87 stack are coverage limitations.

Parent completed the previously blocked expanded unchanged-control verification WITHOUT temporarily restoring the main source: a detached HEAD worktree at `build/perf-20261130/isolated-brain-src` received only the expanded test, then built the original production with MSVC Win32 Release /MT. The `--baseline-fpatan` run passed 335 cases / 7,329 checks. After preserving its binaries, only the finalizer production delta was applied to that isolated source; the rebuilt candidate independently passed 335 / 7,329. The main tree's unaccepted collision-map experiment is excluded from both builds.

Fresh configuration registered 81 tests; three capture-dependent ballistics tests remain unregistered. Control ran 80 CTests (78 pass, two fail), plus the separately passing finalizer oracle in baseline-count mode. Candidate ran all 81 (79 pass, the same two fail). `kntwr_formation_layout` fails because its live_replay family has no capture and runs zero cases; synthetic families report no mismatches. `kntwr_runtime_lifecycle` still fails the owned-battle activation branch at `00030008`. These failures are reproduced on the clean control, not cleared by the new finalizer tests. Logs and hashes: `evidence/finalizer-positive-zero/parent-validation.json` and `parent-*.log`.

Pinned fresh binaries: control DLL `277eff8dc63b168145f3c71955d729dd34e1216021c4b97087e84fcd237fee44`, candidate DLL `9e8154c4b65b4892bf136b78ee0ce8d875139446fea7a5b1aa81f6dce8c8970e`, identical launcher `c20c22652e82db7de6507477b1d42ed64a2bb91747d4e8d5e618d2da659b9b46`. Independent review passed with no correctness/security blockers (`evidence/finalizer-positive-zero/independent-review.json`). Its unchanged-control suggestion was already satisfied by the parent run; its nonzero heading-override and FP-environment coverage suggestions remain explicit limitations. The predeclared clean sampler-disabled comparison uses A=native control, B=original finalizer replacement, C=bounded candidate, ordered A-B-C-C-B-A (`evidence/line800-finalizer-clean-plan.json`). Control A1 completed cleanly: all 364 ticks 950-1313, mean 121.144596 ms, p99 154.051 ms, maximum 256.578 ms, site-5 mean 21.611791 ms and site-6 mean 42.530027 ms. Both sites have 364 calls. Requested/active mask is 1065752 (profile bit absent), eight workers, zero log loss/errors/refusals, clean launcher/game exits without forced shutdown. Max registry records 92,115 is not a live-men count. Evidence: `evidence/line800-finalizer-clean-A1/validated.json`. No B or C run has started, so no candidate speedup can be inferred. User requested a pause after this run to restart the Hermes gateway; work is paused and must not automatically continue until the user resumes it. Tick logging remained enabled independently of the sampler.

## Completed sampler-off Fronteir finalizer comparison

Parent revalidated all six receipts and binary tick logs after the resumed sequence exited successfully. Each has all 364 ticks 950..1313, matching saved settings and pinned binaries, expected feature/hot masks, no sampler, zero reported log loss, runtime faults or refusal counters, and clean non-forced shutdown. Means (ms/update): A1 121.144596; B1 122.850126; C1 120.944363; C2 122.982813; B2 124.582786; A2 128.781657. A is native control, B original finalizer replacement, C bounded positive-zero candidate. Pooled A 124.963126, B 123.716456, C 121.963588: C is 1.416843% below B and 2.400339% below A. These averages are NOT an accepted speedup: native-control spread is 7.637060 ms, A1 beats C2, candidate tails do not consistently improve, and C1 overlapped user-requested Beads maintenance filesystem I/O. Runtime-clean receipt validation does not erase that timing confound. Raw results and interpretation: `evidence/line800-finalizer-clean-summary.json`.

No game/compiler processes remained after the parent validation. Per the user's changed workload preference, OMP is now assigned the separate primary Borodino comparison plus a read-only measured next-candidate investigation; no production editing in that task. Specification and durable evidence: `evidence/omp-borodino/`; orchestration process `proc_feb9e8ad26dc`. Same-version determinism, authenticated live population, sustained field time, visual behavior and the two baseline test failures remain open.

## Follow-up work-reduction candidates (not implemented)

A read-only investigation identified two next boundaries: a warm, nonallocating integer-only spatial-identity lookup that could avoid FXSAVE/FXRSTOR in generated query wrappers while retaining the fully protected slow path and lifecycle guards; and a census of exact unchanged soft-grid memberships before considering removal of redundant unlink/reinsert pairs. Neither has measured eligibility or saved time yet. The latter requires an intervening-observer audit and an explicit deterministic list-order policy; retaining links is not automatically stock-order equivalent.

Parent verified the profile implementation's selected-gate semantics at `src/profile/kntwr_profile.cpp:574-608`: the selected owner histogram is site 6, not an unrestricted whole-tick main-image histogram. Whole-tick runtime-module histograms remain separate. Do not infer exclusive callback costs from stack-scan frame counts or extrapolate capture-wide histograms directly into the 950-1313 timing window. Full finalizer/callback parallelization and pointer-only caching of contact allocation extents remain unjustified.

## Acceptance still required

1. Complete and independently exercise the tick-analysis tool after edit authorization; replay-fixture tests and byte-safety checks have passed.
2. Registry-map implementation, focused tests, full baseline-aware regression comparison, and independent review are complete. Performance acceptance remains open; do not extrapolate the historically slower battle-DOD rewrite into a win.
3. Preserve a baseline binary and match all effective gameplay/worker/instrumentation settings for candidate A/B runs.
4. Validate representative rosters with 800 men per major line-infantry unit, around the 80k/100k aggregate workloads; establish actual runtime population/capacity counters, address-space headroom, visual behavior, and clean exits separately. Do not resume 120k qualification.
5. Report mean/tail and complete observation windows, with no claim of sustained playability until demonstrated.
