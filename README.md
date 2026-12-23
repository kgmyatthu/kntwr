# KNTWR

KNTWR (Kaung's Napoleon Total War Runtime) is a native multithreading launcher and runtime for **Napoleon: Total War**.
`KNTWR.exe` starts the game suspended, applies an in-memory gameplay patch, injects `kntwr_runtime.dll`, and lets the
runtime run selected parts of the battle simulation (pathing, movement, collision, AI planning, rendering preparation) on
worker threads. Nothing on disk is modified: your game files stay stock.

## Requirements

- Windows, x86 or x64 (the launcher and runtime are 32-bit, like the game).
- The **stock Steam** `Napoleon.exe` (SHA-256 `44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054`).
  Modified, cracked, or pre-patched executables are rejected. If in doubt, use Steam > Properties > Installed Files >
  Verify integrity of game files.
- No game files are shipped here.

## Quick start

1. Download `KNTWR-X.Y.Z-windows-x86.zip` from [Releases](../../releases) and verify it (below).
2. Extract `KNTWR.exe` and `kntwr_runtime.dll` into the **same** folder (any folder; they do not go into the game folder).
3. Run `KNTWR.exe`. It finds the game through the saved configuration, then your Steam libraries; if nothing is found it
   opens a folder picker and remembers the choice in `config.json` next to `KNTWR.exe`.

**No launch options are needed.** `KNTWR.exe` enables large battles, mounted officers for eligible infantry
(ordinary infantry spacing), cavalry orbit, and drag-out formations rounded down to multiples of 60 files
above 60. Wounded animations for shot casualties are disabled.

The formation-width speed penalty applies only to the game's line infantry, grenadier and light infantry
classes. All other classes are exempt, including skirmishers, cavalry, militia and elite infantry.
Generals are exempt even when attached to an otherwise eligible unit. Classification follows the unit's
database class, not its name: elite-class Grenadier Guards are exempt. Eligible units have no width
penalty through 250 game units, then a linear reduction to 65% speed at width 500, with no further
reduction for wider formations. The active order's width determines the penalty, including during
reforming; other movement modifiers remain unchanged.

The native army-loss morale penalty applies to players and AI when their alliance has at most 20% of its
starting weighted strength left and the opposing alliances together have at least three times its current
weighted strength. Only this check excludes broken and routing units from both sides’ current strength.
Rallied units count again on the next simulation tick. Starting strength and the scores used for AI and
rally checks stay unchanged. The game still determines the penalty and how units respond.

**Multiplayer requires every player to use the same KNTWR build and simulation settings.** Stock replays can diverge.
Matching settings are necessary, not a guarantee of cross-machine determinism.

The accepted performance optimizations run together with eight workers by default, including AI controller
histogram and geometry optimizations. KNTWR does not pin the simulation tick to a performance core.
If low memory forces a fallback, KNTWR can automatically restore optimizations once enough memory stays available.
The best earlier performance capture (78) had mounted officers, drag-out rounding and wounded animations
disabled. Its timings are not a prediction for the current gameplay defaults.

## Launcher options

Remove old feature lists, presets and individual optimization switches from shortcuts and scripts. They are
no longer accepted. Run `KNTWR.exe --console --help` to see the available options in a console window.

| Purpose | Options |
|---|---|
| Information | `--help`, `--version`, `--check` (read-only environment and configuration check) |
| Game folder | `--game DIR` selects a folder; `--setup` opens the picker and saves; `--no-launch` validates and saves without starting the game |
| Launch | `--replay FILE`, `--workers N` (1–16), `--no-steam` (omit the Steam app ID), `--focus` (request normal window activation), `--console`, `--no-console` |
| Verification | `--allow-concurrent` permits a second instance; do not compare timings from concurrent runs |
| Monitoring | `--receipt FILE` writes JSON status and outcome; `--tick-log FILE` records observed ticks with 10 ms polling (up to 200,000 entries); `--va-watch` samples virtual address space |
| Timing | `--inject-timeout N` sets the loader timeout in seconds (5–3600, default 120); `--observe-seconds N` limits monitoring (0–604800, 0 means until exit) |
| Shutdown | `--exit-game-after-observe` requires a positive observation limit and closes only the game it launched, forcibly if necessary |
| Attribution | `--attribution` collects tick timing, CPU cycles, page faults and foreign module/driver VA usage without statistical sampling |
| Profiling | `--profile` enables attribution and statistical sampling; `--profile-site N` restricts sampling without enabling it |
| Streams | `--timer-stream PATH` and `--sample-ring PATH` require profiling and filenames `timers.ntt9` and `samples.nts1` respectively; the sample ring also requires a receipt |
| Tracing | `--tick-digest[=end\|sites:N]` and `--unit-order-trace` require a receipt and write CSV files alongside it |
| Rendering | `--render-diagnostics` records submission and draw counters, not pixels |
| Crash diagnostics | `--crash-dumps` enables dump writing for this run only (off by default) |

`--crash-dumps` can write up to two dumps per process to `F:\NTW2\translated_code\analysis\crashdumps`.
Writing a dump can cause a hitch even if the game continues: qualifying first-chance exceptions trigger
capture before the game can handle them. Multiplayer peers need not match this diagnostic setting.
The receipt's `crash_dumps` field reports whether writing was enabled, not whether a dump was written.

Attribution is off by default. `--receipt` alone records status and health counters, not tick timing.
`--tick-log FILE` also enables attribution, but only `--profile` starts statistical sampling.
`--va-watch` includes the foreign module/driver report without enabling tick timing.

Memory and rendering traces are separate opt-ins. Set `KNTWR_MEMORY_TRACE=1` to trace memory and include
the foreign module/driver report; add `KNTWR_HEAP_CALLERS=1` to record heap callers.
`KNTWR_CAPACITY_PROBE=1` enables the capacity probe. `KNTWR_FRAME_PHASES=1` traces frame phases and,
like `--render-diagnostics`, disables impostor upload reuse. `KNTWR_EFFECT_ELIGIBILITY_TRACE=1` disables
effect compaction. Leave instrumentation off when measuring normal play.

Receipts report the runtime configuration and counters for supported features. Removed experiments no longer
produce empty sections or request flags. Use the launcher and runtime DLL from the same build.

## Large battles

Large-battle capacity is enabled automatically. Collision remains enabled and the battle workload is not reduced.
The following **historical command** records the checkpoint configuration, not current launcher syntax:

```powershell
KNTWR.exe --large-battle --features all --workers 8 --no-focus --va-watch
```

The stock executable requirement and SHA-256 launch check above still apply. The large-battle gameplay overlay and runtime
hooks are applied **in memory only**; `Napoleon.exe` and the other game files on disk remain stock.

### Observed 120,000-man checkpoint

On 2026-11-06, candidate 11 launched the stock Steam game and ran a 120-unit fixture containing 120,000 serialized men
for 60.204996 seconds. Simulation ticks advanced from 12 to 374 (362 ticks). The census recorded 129,682 distinct valid
primary registry records and 129,682 distinct valid work registry records, with no invalid records or duplicates; it
excluded 16,528 secondary records. These registry-record counts are not a gameplay-entity headcount. An owned, normal
`WM_CLOSE` exited both the game (PID 41404) and launcher (PID 24192) with code 0. Final-frame inspection showed formed
units, cavalry, firing, and both sides on the minimap.

This is one checkpoint, not certification: the final image does not establish continuous visual correctness, and tick
advancement does not establish long-duration stability, multiplayer/determinism safety, or performance. This is not a
release-distribution update. The final local native regression gate passed all 70 tests. Capacity remains bounded: merged-ID storage has 262,144 slots
(131,072 primary), and the known serial-allocation ceiling is 262,176, with 262,175 the last valid serial; secondary and
lifetime-created IDs count toward that ceiling. This is not an unlimited-army claim.

Optimized simulation may produce different outcomes from the stock game. Determinism targets matching KNTWR
builds, settings and inputs; multiplayer compatibility and cross-machine determinism still require qualification.

### 120,000-man tick latency (2026-12-18)

Same command as above on a 120,253-man replay, 600 s, about 5,400 simulation ticks, measured from tick 1002 on, with
the tick running on efficiency cores (the slower case) and no affinity or priority changes by KNTWR:

| Tick time | median | p95 | p99 | max | ticks over 100 ms |
|---|---:|---:|---:|---:|---:|
| ms | 62.8 | 75.8 | 81.8 | 113.5 | 1 of 2,717 |

Occasional ticks over 100 ms remain. The stock game restricts its task threads to one or two logical CPUs, and a tick
that lands on a one-CPU thread can wait for that CPU; KNTWR leaves this stock behaviour unchanged.

Two 600 s runs of the same build produced identical end-of-tick state digests for all 5,233 common ticks, and a run with
`--workers 4` matched the `--workers 8` runs for all 4,870 common ticks. To check a build yourself, run twice with
`--tick-digest=end --receipt FILE` using a different file each time and compare the resulting CSVs with
`python tools/compare_tick_digests.py A.csv B.csv` (exit 0 or 2 with "Equal
prefix" means no divergence; exit 1 names the first diverging tick and field). This is one machine and one replay.

The receipt records uses and fallbacks per feature. Compare digests with matching builds, settings and inputs.

### Frame checkpoint: cloth upload reuse

When the same cloth data is uploaded again in a later render pass of a frame, KNTWR reuses the identical upload instead
of repeating it. The native draws and their order are unchanged. The receipt counts reuses and fallbacks.
On one matched pair of runs (one machine, one view, ticks 1002–1250)
the average frame time went from 31.7 ms to 28.5 ms (p95 39.6 → 35.7 ms, about 10% lower). Tick digests with and without
reuse were equal for all 1,283 common records. This is a single fixture, not a cross-machine or battle-wide result, and
the 13 ms frame target is not reached.

### Frame checkpoint: effect erase

Large effect-list erases avoid repeatedly recalculating the copy boundary. Every erase still shifts its remaining
pointers immediately, and native callbacks and destruction keep their original order. It applies only when the remaining
suffix is at least 1,024 pointers; shorter suffixes use the stock path.
The receipt counts large-shift attempts, uses and refusals. On one
matched pair of runs (one machine, one view, ticks 1002–1250, measured separately from the cloth pair) the average frame
time went from 28.6 ms to 27.7 ms (p95 35.8 → 34.7 ms, p99 39.2 → 37.7 ms, about 3.1% lower). Tick digests with and
without it were equal for all 1,284 common records of that fixture; this is not proof for every battle. The two
checkpoints were measured in separate captures, so their gains are not added into a combined figure, and the 13 ms
frame target is still not reached.

### Distant actors

Native actor visibility hides individual actors beyond 1400 world units from the camera. Actors at or inside
1400 units are eligible to draw, subject to the game's visibility rules. There is no separate return threshold
or fade, so crossing the cutoff can visibly pop actors in or out and hovering near it can repeatedly switch them.
This affects drawing, not movement or combat. The receipt's `far_cull` block reports installation and failures,
not per-actor evaluation counts.

### Frame checkpoint: visual worker rejoin

When the worker pool is still busy, visual preparation starts serially and switches to workers once they become
available; completed work is never restarted.

| Order | Control mean | Candidate mean | Control p95 | Candidate p95 |
|---|---|---|---|---|
| control → candidate | 31.40 ms | 27.69 ms | 41.66 ms | 35.06 ms |
| candidate → control | 32.80 ms | 27.16 ms | 43.96 ms | 38.71 ms |

Same automatic 120,253-man replay, settings and machine, ticks 1002–1250. Mean of run means: 32.10 → 27.43 ms
(14.6% lower); do not combine with earlier checkpoint percentages. Tick p95 stayed 70.9–72.1 ms across these four
runs, and control vs candidate end records were identical over 1,279 common records. One candidate frame took
141.3 ms, so outliers remain; the 13 ms average target is not met.

### Crowded-view impostor limits

Large battles raise impostor submission storage from 65,536 to 262,144 tasks, adding 8.25 MiB per manager.
These slots include candidates later culled; they are not a limit on unique visible soldiers. Range storage remains
unchanged, and requests beyond the enlarged capacity still use the existing rejection checks.

Impostor batches above 16,384 quads are drawn in bounded chunks so 16-bit indices cannot wrap back to earlier
soldiers. This preserves quad order and vertex uploads rather than discarding excess geometry.

### Frame checkpoint: impostor upload reuse

KNTWR reuses identical impostor vertex uploads by default within a single frame,
never across frames. Changed source data, a buffer discard, an overlapping write, an uncertain buffer lifetime or
an unknown writer sends the upload back to the native path. Native indices, draw order and rendering workload stay
the same. The receipt counts uses, fallbacks and bytes. Frame and render diagnostics disable reuse automatically.

| Run order | Mean, reuse off | Mean, reuse on | p95, reuse off | p95, reuse on |
|---|---|---|---|---|
| off → on | 27.64 ms | 26.96 ms | 35.86 ms | 34.79 ms |
| on → off | 27.04 ms | 26.74 ms | 34.45 ms | 33.79 ms |

On one build and machine, the fixed 120,253-man replay (ticks 1002–1250) averaged 27.34 → 26.85 ms across run
means (1.78% lower). The first pair's maximum rose from 42.47 to 61.28 ms. Outliers remain and the 13 ms target
is unmet. Do not add this gain to earlier checkpoints.

All six 180-second captures exited normally (code 0) with no observed native failures. In a separate comparison,
end-of-tick digests matched for all 1,294 common records through tick 1295; unequal log lengths alone caused
comparison exit code 2. Hardware checks found identical vertex and index buffer bytes and unchanged draws even
when buffers wrapped differently, including batches above 16,384 quads. Those were stock-equivalence checks,
not proof that every quad was addressed correctly. Six focused CTest cases and three script self-checks passed.
This is not full release qualification or proof of determinism across battles or machines.

Large-battle mode can retain up to sixteen avoidance bitmaps for the process lifetime. Exhausting this bounded pool
uses the existing native allocator and validation; it does not drop collision work. Stopping monitoring leaves the
required release hook resident, including after an interrupted world load. Even a refused Stop disables new private
bitmap issuance until restart: existing bitmaps remain valid and new allocations use the native heap.
Ordinary-mode restart in that same process is refused; exit the game before changing modes.

## Historical experiments and measurements

The notes below through the owned battle experiments describe earlier builds. Their command lines and
opt-in settings are historical evidence, not instructions for the current [launcher](#launcher-options).

### Native brain hotspots (experimental)

The experiment tested independent native replacements of six stock function bodies, in measured-hotspot priority
order below. None is enabled in the shipping launcher.
They do not require `brain2` and do not replace the existing batch, AI, visual, locomotion, collision, or cavalry stack.

| Name | Stock entry VA | Body |
| --- | --- | --- |
| `finalizer` | `0x819770` | Per-receiver posture, heading, turn-rate, and movement-distance finalization. |
| `dispatch` | `0x585D10` | Manager worklist dispatch to active receivers' vtable `+0x0C` steps. |
| `step` | `0x66CE00` | Per-soldier behavior/state-machine step. |
| `modifier` | `0x602E00` | Provider-driven timer modifier, including ordered addition, clamping, and storage. |
| `helper` | `0x63C440` | Agent angle-table/dot-product helper and its ordered callback/state update. |
| `terrain` | `0x64C5F0` | Heightfield sampling through the shared native terrain port. |

These are body ports, not workload reductions: no approximate math, reduced update rate, or skipped
simulation work is introduced. Dispatch removes redundant manager reloads only on inactive receivers; it retains the
stock reload after every invoked callback, receiver order, and callback-driven list mutations.

Requested stock entry prefixes are validated before any patch is written. Entry jumps are published with an atomic
8-byte compare-exchange while peer threads are quiesced; a later installation failure rolls back owned entries.
Bindings are fixed to one process image, and enabling a candidate pins the runtime DLL for the process lifetime.
Stop restores owned entries in reverse order, but a foreign-byte restore mismatch is a failure: it leaves the live hook
tracked, refuses a clean stop/restart, and does not unload resident code. Even a successful stop ends monitoring rather
than fully detaching the pinned DLL or discarding immutable bindings.
Receipts separate `brain_hot_requested` and `brain_hot_requested_mask` from the nullable `brain_hot` object;
`brain_hot_words` and the live status expose requested/installed/bound masks plus bind, install, rollback, and restore diagnostics.

Stock-image differential oracles cover all six bodies: finalizer, dispatch, and step state/results, callback order,
and floating-point or calling-convention state as applicable; modifier, helper, and terrain outputs and floating-point
state across rounding modes with synthetic recording callbacks, including explicit charge and volatile-XMM-clobber
cases. Lifecycle coverage includes all six together, each individually,
cavalry compatibility, normal restoration, pre-install conflicts, late rollback, and foreign-byte stop refusal.
The latest observed full native regression gate passed **78/78 tests in 424.71 seconds**. These oracles exercise their fixtures;
they are not universal gameplay correctness, long-duration stability, or multiplayer/determinism certification.

### Live comparisons (2026-11-07)

Eleven approximately 600-second runs covered two controls, six isolated bodies, revised step/modifier bodies, and the
combined selection. All runs exited cleanly with zero failure masks and reviewed final PNG captures; all candidate runs
had their requested hook masks installed. Inputs were frozen. The final runtime SHA-256 was
`f123cd0411551ba31f512b1a166d302fed0c13b7e5acfe11b8e3ecb514ab2d77`.
Initial isolated comparisons used `control10`; camera and timing varied between runs:

| Candidate | Matched full updates | Brain mean, control → candidate | Brain change | Full-tick change |
| --- | ---: | ---: | ---: | ---: |
| Finalizer | 4,877 | 28.116 → 28.519 ms | +1.4335% | +1.3165% |
| Dispatch | 4,944 | 28.116 → 29.181 ms | +3.7887% | +2.5800% |
| Step, initial | 4,686 | 28.117 → 36.572 ms | +30.068% | +10.567% |
| Modifier, initial | 5,086 | 28.120 → 29.703 ms | +5.630% | +3.035% |
| Helper | 5,012 | 28.108 → 29.912 ms | +6.421% | +4.340% |
| Terrain | 5,138 | 28.139 → 29.927 ms | +6.352% | +4.458% |

Generated-code revision reduced step's hot body from **2,522 to 1,410 bytes** and its frame from **108 to 4 bytes**;
modifier's body went from **436 to 202 bytes**, including a volatile-XMM-clobber fix. Revised step/modifier and combined
runs used `control2-10` and **5,006 matched full updates, tick IDs 200–5205**:

| Candidate | Brain mean, control → candidate | Brain change | Full-tick change |
| --- | ---: | ---: | ---: |
| Step, revised | 29.403 → 29.453 ms | +0.169% | −0.139% |
| Modifier, revised | 29.403 → 29.232 ms | −0.583% | −0.909% |
| All six | 29.403 → 28.928 ms | −1.61855% | −1.56121% |

The initial step regression was removed in the revised comparison, but step still did not beat its control. The combined
full-tick mean was **95.503 → 94.012 ms**, p99 was **125.318 → 122.573 ms**, and samples over 100 ms numbered
**1,291 → 1,091**; both had zero samples over 150 ms. It ran **600.020 seconds**, advanced **5,252 ticks**
(**8.753/s**) versus control2's **600.1775 seconds**, **5,195 ticks** (**8.656/s**), with installed mask
`0x03F00000` and no bind/install/rollback/restore failures.

Control1 to control2 itself changed matched brain mean **+4.608%** and full-tick mean **+3.305%**. Variation across
camera, time, and build exceeds the small combined differences: none of these results supports a robust speedup,
causal regression, or pure-CPU attribution. All six remained experimental, with **no default or release
performance promotion**. The six body ports are complete and have synthetic differential plus live qualification;
this does **not** mean the whole brain or every callback is fully ported, or certify multiplayer/determinism.

Each evidence directory below contains its run artifacts; the candidate comparison directories also contain `performance.json`
and `comparison.json`:
`F:/NTW2/work/tmp/kntwr-brainhot-20261107-{control10,finalizer10,dispatch10,step10,modifier10,helper10,terrain10,control2-10,step2-10,modifier2-10,all10}`.

### Parallel formation solves (experimental)

The experiment used a manager-routed tick and the existing worker pool.
It can be combined with memo/shadow; a committed worker hit skips that inline assign target, so memo/shadow counters
observe only native fallbacks and routes outside the batch.
The tick owner gathers supported pending `0x1325428` formation re-layouts at the existing army site before the native
per-unit loop. For those commands, workers run the ported slot generator, both kSimd solver calls, and deterministic
post-processing from host-owned snapshots; they never read native objects or call the game heap. The last-entry
`0x1325470` R2 family is also covered through its exact `0x581AE0` execute scope. Its fresh `0x7F2D70` terrain
container does not exist at the army-entry scan, so R2 gathering uses the deepest existing safe seam at `0x555CEB`:
native container and layout generation first run on the tick thread, the real 36-byte slots are snapshotted, and only
the two assignment solves move to the pool. At the original assign call, live inputs and generated slot geometry are
revalidated and results are committed in native order; stale or unsupported jobs execute the unchanged inline path.
Jobs never cross a tick. R2 activity folds into the existing batch/prefetch/hit/stale/fallback/timing counters without
growing the status ABI.

The synthetic `kntwr_army_solver_workers` oracle compares parallel results against the serial scalar port, requires the
second solve to execute, and checks both solver EAX words, ordered commit, and stale-input fallback. The existing native
batch harness separately pins live-slot validation and fallback. Gameplay neutrality follows only when these oracles
pass; no live performance or multiplayer claim is made here.

### Tick spin assistance (experimental)

This scheduling experiment targeted the measured 72% tick wait occupancy with two bounded spins on the tick worker pool: a 20000-iteration barrier spin and 96 worker pre-park polls:
- Barrier spin: after the calling thread releases its own token and workers remain outstanding, it memory-polls the completion count before entering the unchanged blocking wait. A spin hit counts only when the outstanding count reaches zero during the spin.
- Worker pre-park polls: before parking on its wake event, a worker makes up to 96 zero-timeout waits with 64 `PAUSE` instructions between polls. A successful poll consumes the event once and skips the infinite wait; an exhausted budget or wait error falls through to the unchanged infinite `WaitForSingleObject` wait.

Outside ticks, workers remain parked and stop/dead semantics are unchanged. The spins can raise CPU use during ticks. This changes scheduling, not simulation state, order, or results: simulation remains bit-identical. No live speedup or multiplayer certification is claimed.

The earlier IAT-level design, a 40-microsecond poll on the shared native worker-wait import slot, measured inert: in a ten-minute live battle the shim recorded `calls_seen=0` because hot waits bypass the image IAT. The IAT shim and its existing telemetry remain, but the effective mechanism is the pool-level spin above; the IAT counters are not evidence for this path.

The receipt reports `tick_spin_requested` separately from the `tick_spin` telemetry object (`null` unless requested), and the live `tick spin` line reports calls, entered spins, hits, blocking fallbacks, spin microseconds, passthroughs, install state/error, active-tick state, and budget. Four receipt words previously reserved now carry `pool_barrier_spins`, `pool_barrier_hits`, `pool_worker_poll_hits`, and `pool_worker_poll_fallbacks`. The append-only 16-word status row keeps version at index 11; all words stay zero when off. Its configuration uses the appended `scheduling_flags` word (offset 72; configuration size 76 bytes), leaving the fully occupied `va_watch_flags` packing and all prior status offsets unchanged.

The shim installs only after the first successful runtime activation, not while waiting in the menu; pre-activation
receipts may show it uninstalled (or `null` when not requested). Enabling this experiment pins the runtime DLL for
the rest of the process lifetime: parked native waits can retain shim return addresses even after its IAT entry
is restored. Teardown still disables spinning and restores the original IAT entry, but the pinned DLL cannot unload.

### Brain stage census (measurement only)

The census observed actual serial site 6 callbacks on owner calls 1, 65, 129 and so on.
Other calls used the original loop. This diagnostic excluded Brain, Brain2, brain-hot and battle-DOD.
The version 2 receipt accumulates complete sampled sweeps within one activation. `partial` sweeps,
including `stale` model, tick or generation observations, contribute no occurrence counts or timings.
`list_changes` counts changes in the live list base or count, not rewrites of individual slots.
`occurrences - skipped` counts callbacks, including duplicates and foreign targets. Each has one
first reason. `reason_local_quiet` is split by driver and commit, with timer presence counted separately.

A quiet observation is not permission to run a callback elsewhere. Predicted runs require distinct
actor and nonzero timer identities; refusals, repeats, capacity limits, list changes and sweep end break
runs. Skipped entries alone do not. Borrowed aliases, shared roots, lifetimes and independence remain
unproven. QPC ticks measure elapsed wall time, not CPU: quiet and other callback brackets include
wrapper overhead, while guard time is separate. Site 6 and the full tick include observation overhead.
Use this for diagnosis, not performance acceptance; `saturated` means totals are lower bounds.
Older row versions are not decoded as actual callback counts.

Earlier builds could sample the executing thread after 1–255 ms at sites 6, 18 and 34
(site 34 required async AI off), independently of the per-unit census.

### Renderer diagnostics (measurement only)

`--render-diagnostics` remains available and is off by default.
It adds `render_diagnostics` to the receipt: observed weighted, rigid and unknown submissions, palette uploads,
buffer/binding failures, and actual draw results. It does not capture pixels or control the camera.

Submission counters cover the named observation site, not every possible submission. Counts are draw entries,
not soldiers; multiple passes can consume an entry more than once. Submission–consumption differences therefore
do not prove loss, and zero reported failures do not prove that every soldier body was visible.
The instrumentation adds work: use it for diagnosis, not performance acceptance.

### Pool census (measurement only)

The census observed pool work both inside and outside routed ticks without enabling spinning or changing
simulation work, ordering, or worker counts. Tick attribution required a routed tick.

The receipt has a separate `pool_census_requested` boolean and a `pool_census` object (`null` unless requested).
The object reports `have_status`, version, occupied `row_count`, decoded rows, the raw 437 status words, and
`calibration` containing paired `qpc0`/`tsc0`, `qpc1`/`tsc1` samples and QPC frequency `qpf`.
Elapsed cycles are converted to microseconds using
`us_per_tsc = (qpc1 - qpc0) * 1000000 / qpf / (tsc1 - tsc0)`;
`calibration.valid` is false and converted times are `null` until a valid positive calibration span exists.
The console status prints the same calibration and row measurements.

There are 24 rows keyed by body VA plus one fixed overflow row (marked `overflow` in JSON), not an unbounded
call-site table. Each used row reports `body_va`, an up-to-eight-character `label`, `dispatches`, `chunks`,
`wall_sum_us`, `wall_max_us`, `chunk_sum_us`, `straggler_sum_us`, `straggler_max_us`, `min_chunks`, and `max_chunks`.
Dispatch wall time is elapsed dispatch-to-completion time. Chunk sum is summed elapsed body occupancy over owner
and workers, **not CPU time**: preemption is included and parallel chunk sums can exceed dispatch wall time.
Straggler time is the longest chunk body duration in each dispatch; its sum accumulates those maxima and its max
is the largest such duration. It is not barrier-wait time or an estimate of time saved by adding a worker.
The table covers owned, nonzero-chunk pool dispatches while enabled, including out-of-tick callers such as visual
work. Reentrant, concurrent, unready, or oversized serial fallback paths are not measured dispatches; their work
remains in the enclosing tick's outside-pool residual when it executes there.

Use the existing routed-tick duration measurement (`tick_log_summary`, or the cumulative routed-tick duration
sum in `brain_words[1]`) for the enclosing cost. Only subtract non-overlapping, **tick-only** body-row dispatch
walls accumulated over the **same tick interval** to estimate the serial/outside-pool residual; never subtract
summed chunk occupancy. The table has no per-dispatch tick identity, so do not subtract all rows blindly:
exclude out-of-tick body rows, and mixed or overflow rows whose tick-only contribution cannot be isolated.
That residual includes untimed native work, serial fallbacks, dispatch/setup bookkeeping outside the measured
brackets, and instrumentation overhead: it is attribution, not proof that every residual microsecond is useful
serial work. Different activation intervals, wrapped 32-bit tick sums, and overlapping walls also invalidate subtraction.

This mode adds timer reads and accounting per dispatch and per chunk, plus calibration/publication work.
It perturbs the timings it measures, particularly for short chunks; no zero-overhead claim or live speedup is made.
Compare otherwise identical runs with and without the flag before treating an observed difference as a performance result.
The configuration remains 76 bytes: the census uses `scheduling_flags` bit `0x2`, independently of spin-assist bit
`0x1`. The 437-word census is appended at the end of status, leaving earlier status offsets unchanged.

### Snapshot workers (experimental)

This experiment replaces only
the `0x78BE50` snapshot task's recursive TBB range decomposition with 256-item chunks on the existing `ntw_pool`.
Each chunk preserves the native leaf semantics: skip null item-table entries and call `0x79FF50` with the same item,
X (`i * 0xF0`), Y (`i * 0xFC`), and raw argument bits. Items own distinct output records, so chunk completion order
does not change their outputs. Empty or malformed ranges use the pinned original execute function; if the pool is
unavailable, every chunk runs inline on the calling thread rather than dropping work. No threads are added.

The flag uses `scheduling_flags` bit `0x4`; the configuration remains 76 bytes. A 16-word `snapshot_words` row is
appended after `pool_census`, preserving all earlier status offsets. The nullable `snapshot_workers` receipt object
and live line report installations, dispatches, non-null body calls (`items_total`), chunks, inline fallbacks,
original fallbacks, cumulative/max wall microseconds, chunk size, active state, and the pinned body/execute/slot VAs.
This path was enabled in all eleven brain-hot comparison runs above; those runs do not isolate its performance effect.
No snapshot-worker speedup or multiplayer certification is claimed. The image oracle checks the
stock vtable and compares serial reference coverage against synthetic parallel and inline dispatch, including raw
NaN argument bits and every fallback.

### Deferred tick join (experimental)

In this experiment, while an asynchronous simulation tick is still in flight, rendering
continues against the last completed tick instead of waiting at the frame gate. Simulation results are bit-identical to
a blocking join: queued player orders are retained in an owned FIFO and prepended before the next native join/tick, so
orders issued during skip frames apply at the next tick. At 32 queued records the runtime forces a join until the FIFO
drains, bounding added order latency.

Order application can shift by one tick; every multiplayer peer must run the same setting. The receipt's `defer` object
and live `defer` line report skips, consecutive-skip and stash high-water marks, flushed records, forced joins, spawn
suppressions, and current FIFO depth for live A/B measurements.

Measured outcome at the 120,000-man checkpoint (2026-11-06 live A/B, 120-second fields): both hooks installed and the
gate ran 587 times, but zero skips and zero spawn suppressions were recorded. At that population the stock engine
already serializes tick dispatch upstream on its in-flight word, so the frame gate never meets a running tick; the
flag is correct but inert there, and tick counts and duration histograms matched the baseline.

### Owned battle architecture (experimental)

This divergent, data-oriented battle implementation required a manager-routed tick and the main-thread binding,
prepared snapshots and the brain-hot finalizer. Large-battle capacity was selected separately. A launcher selection
or successful read-only check was not proof of runtime activation or performance qualification.

This is not just a movement/cache substitution: the owned pipeline covers preparation, collision, brain,
formation, movement, and presentation. Compact persistent semantic identities use full serial/incarnation
identity; ordered action occurrences retain structural source order and duplicate effects. Unit, formation,
and brain preparation are shared, with actual fixed-SSE2 formation computation, a shared assignment solver,
shared spatial/collision/movement work, and deterministic coarse scheduling on the existing pool.
The qualified capture configuration retains full grid builds at activation/collision; brain and movement
capture fresh registry count/record/serial views, without the former trailing movement grid build.
Recurring Preparation keeps native Armies work and phase commit but no longer performs compact-state
capture, sealing or conversion; activation's initial capture remains separate.
Registry attempts invalidate public grid-view currency, not published identity, caches or epochs. Geometry
tripwires now run at the next actual geometry consumer; registry refusal still fails closed. Scratch reuses
an existing inactive pair, without extra arrays, caches, counters or ABI changes; the legacy stage is unchanged.
Animation/render consumers read immutable completed generations through real consumer callbacks.
Publication captures fresh native pose inputs under a lease after the native/AI/cavalry tail, without a second
simulation-state capture, grid rebuild, seal, spatial preparation or commit.

One checked battle-storage arena owns the compact battle state, not every allocation in the process.
External shared capacities, private grid and worker-stack virtual address space, and retained resident clones
remain real costs. The `battle_dod` receipt describes these accounting domains; formation cost rows include
padded cost-plane rows and are not men. No total-memory reduction has been measured.

Determinism is bounded to matching builds, settings, and inputs, with canonical x87 `0x027F` and MXCSR
`0x1F80` controls. This simulation-divergent path is not a promise of stock-equivalent outcomes or multiplayer
certification; every multiplayer peer would need matching builds, settings, and inputs.

Activation and stop require a coherent handoff. After activation, numeric/phase failures fail closed rather
than locally reverting to stock. A precommit restore refusal retains coherent owned mode and its dependencies;
postcommit cleanup failure is fatal (runtime diagnostic reason `0xD0D0000D`, not the process exit code),
not a retryable mixed mode. If cleanup completes but final
route restoration is refused, a native-only resident bridge may remain in `FAILED`, with no restart/retry claim.

Exercised consumer proof: `native_battle_consumers` executed against the actual stock
`E:/steam/steamapps/common/Napoleon Total War/Napoleon.exe` image and produced digest
`98840F445D891F1F`. `native_battle_determinism` exercised ten processes varying worker counts, partitions,
layout and floating-point controls, plus six fatal presentation cases; successful cases retained that digest.
The proof covers the real ACTIVE orchestrator, `0x62FD60` generator → `0x555CA0` assignment/native member
rebuild → `0x557C80`, the real `0x539C90` cache path, shared solver, semantic outputs/counters, and genuine
`0x670F40` shared fatigue. The staged-admission build before the identity-index/scheduler changes re-exercised
the stock consumers and ten-process/six-fatal-case cohort after the census and ACTIVE-publication corrections,
retaining digest `98840F445D891F1F`.
This is not multiplayer certification or a speedup/memory-saving measurement.
The older brain-hot live comparisons above remain separate evidence and still show no robust speedup.

On 2026-11-08, before the census correction below, the integrated runtime passed all 81 registered tests:
80/80 non-lifecycle CTests in 86.75 seconds
(189.00 seconds including build), plus `kntwr_runtime_lifecycle` in 44.69 seconds (49.14 seconds including
build and isolated fatal cases). The earlier first-activation and stop-transition regressions both produced
`0xE04B4E46` with the preserved failing DLL; the corrected and then-final runtimes passed those unchanged cases.
That cohort's activation, stop-transition, restore-conflict and existing-lifecycle checks passed with zero failures.
The inter-world unpatch-refusal case passed actual saved-route/native-output validation of terminal native-only
operation. The post-pair cleanup-failure case observed truthful `FAILED` state, a disabled mask and current live
resource accounting before the real fatal exception `0xC0000602` (proof flag 1).

The earlier runtime/launcher/capacity build, `native_battle_capacity.exe` capacity/failure/lifecycle qualification,
and read-only `KNTWR.exe --game <stockdir> --features all --large-battle --battle-dod --check` also passed.
That check reported DLL size 2,745,344 bytes, mask `0x00104318` and scheduling `0x0C`; it explicitly reported
selection rather than activation and launched nothing. The first 2026-11-08 live 64,000-man replay attempt
with `--battle-dod --features all --workers 8 --large-battle` failed before activation with runtime
`ModuleError` 5/detail 8, generation 0 and no owned ticks. That attempt establishes no live readiness,
multiplayer certification, or measured performance/memory savings. Run artifacts:
`F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run1`.

The source-proven geometry census bug applied the movement-membership cap (`2^21`) to aggregate native geometry
occurrences. The correction uses checked-wide aggregate counts bounded by actual x86 allocator/VA limits,
retaining chain/cycle limits and raw verification/candidate charges. An unchanged repeated capsule/wall fixture
on the supported mapped image failed the intended admission assertion before the fix and passed afterward
(1 case, 16,952 checks; 15.04 seconds including build): 32,768 raw nodes and 2,113,536 polygon visits resolve
to one canonical capsule, 129 points and one wall; the query retains one capsule and 16,384 wall occurrences.
That targeted proof alone did not establish live admission or full-suite qualification. The subsequent real replay
passed the old census-count refusal but still failed before activation
at `VirtualAddressBudget` error 15/detail 1276 after 61.944 seconds, with no owned ticks or PNG.
Evidence: `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`;
live attempt: `F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run5-wide`.

A separate unchanged real-tick/assignment regression held the first monitor sample through the actual Sleep IAT
and exposed stale owned proof at first `ACTIVE` publication: 344 checks, one failure (`0xE711`, 4.25 seconds).
Sampling current storage and publishing storage/retained fields and memory under the same `ACTIVE` status
sequence made that fixture pass all 344 checks (2.43 seconds). This targeted proof is not full-suite or live qualification.
The next budget run still failed before activation at error 15/detail 1314 (available MiB); floor-MiB requested
components were arena 219, shared VA 17 and CRT/adapter 1,052.

Current staged admission uses one checked candidate arena, borrowing it for the census with the maximum of
layout and scratch requirements, then reusing it for battle storage. Geometry uses a canonical union of cycles,
including rotated representations, while retaining raw verification and candidate costs. Admission budgets the
candidate arena first, then remaining shared storage; post-approval checks complete before any owned publication.
The staged-admission build, before the bounded performance changes below, passed capacity, two real geometry
cases (18,542 checks), stock consumers/process determinism, and the patched-image forced-ACTIVE fixture
(344 checks, zero failures), in 27.58 seconds including
build. All 81 registered CTests then passed on that build in 99.82 seconds (134.48 seconds including build;
lifecycle 43.78 seconds, locomotion 99.82 seconds; 79 targets built). These 81 passes predate the later
performance and fresh-association changes.
The subsequent staged live replay completed 600.117 field seconds with sustained owned execution and inspected
loaded/final battle frames, but failed overall: `WM_CLOSE` at 692.085 seconds was followed by game exit
`0xC0000005` by 698.439 seconds, not normal shutdown. The final receipt remained `ACTIVE`, error 0, generation 1;
all owned phases recorded 755 executions, with 65,500 formation assignments, 56,375 solves, approximately
30 million entries and 70.8 million prepared items. Across 751 interior full updates, mean latency was
782.446 ms and p99 871.083 ms versus the earlier control's 92.535 ms and 120.137 ms respectively
(approximately 8.46× observed mean ratio, not causal attribution). Sustained visible battle execution is proved;
that run's quit access violation and latency are not resolved by its test passes, which do not establish readiness,
speedup, memory saving or multiplayer certification.
The earlier control is `F:/NTW2/work/tmp/kntwr-brainhot-20261107-control10`, not a same-build A/B.
Both used `replayborodino-kntwr-750perunit.replay` (64,659 serialized men; 74,341 primary and work registry
records each, 16,528 secondary records, next serial 90,869), `--features all --workers 8 --large-battle
--no-focus --va-watch`; the control additionally used `--snapshot-workers`, while the candidate used
`--battle-dod` and its implied prepared snapshots. The control DLL was a different build. Identical strict
`NTW2TLOG` ABI 8/944-byte-entry parsing excluded endpoint model IDs: control ticks 12..5345 yielded 5,145
full updates over 600.126611 seconds; candidate ticks 202..954 yielded 751 over 600.117063 seconds.
Candidate artifacts: `F:/NTW2/work/tmp/kntwr-battle-dod-20261108-64k-600s-run7-staged`.

Bounded performance work, not a resolution of the live regression: co-locating `{fullserial, row}` identity-index
entries preserves hashing, probing, erasure and incarnation semantics at an additional 2,097,152 bytes (2 MiB)
for capacity 165,376. Seven warm passes of 5,815,616 actual-API lookups at population 90,869 changed sequential
median 7.505→6.767 ns and permuted median 9.842→8.773 ns, with one post-change outlier. Three semantic digests,
full-32-bit identity and replacement checks matched. These are microbenchmarks, not live speedup or net-memory savings.
The scheduler also executes a single canonical partition through the full FXSAVE/canonical-FP/SEH serial path,
avoiding pool bookkeeping. Production callbacks were audited for no dependency on pool `BUSY` state; arbitrary
custom callbacks and telemetry can differ. Capacity, stock consumers and the ten-process/six-fatal-case cohort
passed after both changes (27 seconds), retaining digest `98840F445D891F1F`. The 81-test pass predates these
changes and the fresh-association correction below.

The authentic constructor-order regression exposed a fresh association initially missing from the registry:
native `0x593C31` sets `SYSTEM+8=0` before EMPTY `0x593DBC`; the model is assigned at `0x594B03`, so
completed-holder births at `0x71023C`/`0x549199` must fill that initially zero association. The unchanged
regression failed in 2.12 seconds, then passed 4,275 checks after correction in 4.17 seconds.
A subsequent fresh-association live run sustained 60.1525 seconds/74 ticks and exited both game and launcher
with code 0, without forced termination or failures; the inspected final PNG showed the real battle.
Final owned phases were 77, presentation 76, active 0, `WAITING_BATTLE`/error 0: the tail was retired,
not a fabricated frame. Runtime SHA-256:
`84f1fed4c3d2cc753348c5862c822b8ea6c150e5784a50b64e1e1cf026fd034e`.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-lifetime-20261108-fresh-association60`.
This 60-second profile is diagnostic only: profile qualification requires at least 300 seconds of actual field
time, excluding loading and shutdown. Its 73 interior full updates had mean 802.210 ms and p99 838.878 ms;
site 2/5/6/13 means were 61.041/341.090/151.129/156.369 ms.
The subsequent baseline on the same runtime completed 300.24994 field seconds/368 tick advances, with game and
launcher exit 0 and an inspected real-battle final PNG. Its 367 interior full updates had mean 800.763 ms,
p50 798.832 ms, p99 860.266 ms and max 885.086 ms; all exceeded 150 ms. Site 2/5/6/13 means were
72.165/307.408/161.990/160.456 ms. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-lifetime-20261108-profile300-baseline`;
preserved symbols: `F:/NTW2/work/tmp/kntwr-profile300-baseline-symbols-20261108`.
The query-reuse/lifetime comparison completed 300.245253 field seconds/376 tick advances, with normal game and
launcher exit 0 and an inspected final battle PNG. Its 375 interior full updates had mean 783.666 ms and
p99 836.447 ms, versus baseline 800.763/860.266 ms. Site 5 mean was 291.354 versus 307.408 ms;
site 2/6/13 means were 72.179/162.646/159.651 ms. The harness nevertheless failed solely because its requested
scalar probe was unavailable: all 595 reads were zero. Successful field execution/exit does not supply that
missing observation. Query-reuse and lifetime source changes were mixed, not an isolated causal A/B or robust
speedup/readiness result. Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-queryreuse`.
Of 11,126 runtime-tick samples, `FindSlot` appeared in 1,524, `CaptureRow` 971, `CaptureState` 709, `MakePair` 642,
`BeginCellQuery` 389 and `NextNeighbor` 206: sampling occupancy, not elapsed-time attribution.
The SYSTEM original/private production-route regression exposed loss of incoming GPR/full-FX state
and outgoing EAX/flags: the unchanged assertions/seeds first failed 6 of 352 checks, then passed all 352 after
correction. The original gate protects flags before the depth increment and directly tail-calls the callback;
observer decrement remains in the runtime's existing `finally`, without duplicate FX saves, heap work or locks.
This is cold per-SYSTEM destruction, not frame-hot work; proof covers the observed-body ABI, not full native free.
The chained-startup genuine-callee/nested test still fails 2 of 348 checks: `READY` appears while a pre-hook
destructor is held. Startup qualification remains open.
A later CPU-state fixture run also passed all 352 checks. Display-retirement testing was initially blocked by
`Capacity` 12/`0xCA0C0000`, not a retirement red result. Removing the invalid fixture bitmap allowed initial
publication/native display-retirement assertions to execute: 341 checks, zero failures, retirement entry installed
1, including the actual held item `+14` read and native `0x73E300` → `0x739A20` → `0x73A660`/free path.
Two bounded identity changes remove one canonical pre-observation hash and one movement dirty-decision hash;
fresh receiver capture, ensure operations and native field reads remain unchanged, with no allocation, copying,
locks or batch growth. Capacity/consumers/determinism passed 3/3, and 38 movement cases passed 4,914 checks
(27.68 seconds total); that check run did not measure live impact.
The presentation-capture cutover passed capacity/consumers/determinism 3/3 and 38 movement cases/4,914 checks.
Its live run completed 300.136342 field seconds/434 tick advances, game and launcher exit 0, and an inspected
final battle PNG. Across 433 interior full updates, mean latency was 677.016 ms and p99 747.349 ms;
site 2/5/6/13 means were 62.336/281.536/152.924/149.724 ms.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-presentationcut`.
This removes the whole presentation simulation-state capture/grid/seal/spatial-prepare/commit path while retaining
fresh native pose capture under lease; no substitute phase is reported. The earlier capture-once mean was
731.077 ms, but these source revisions are not an isolated causal comparison or readiness proof, and remain far
behind the native approximately 97 ms reference.
The capture-once artifacts are `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-captureonce`
(300.162717 field seconds/402 tick advances; game and launcher exit 0).
Subsequent metadata pruning reduces payload by deleting write-only fields and associated loads.
Collision eligibility filters by role/rank/shape without extra memory. Capacity/consumers/determinism 3/3 and
38 movement cases/4,914 checks passed in 9.81 seconds after case-local image-delta restoration in the fixture
(production unchanged). The eligibility run completed 300.153423 field seconds/465 tick advances with normal
game/launcher exits, mean latency 632.297 ms and p99 689.678 ms. The final PNG was separately visually inspected:
rendered units, terrain, smoke and minimap, with no error. The harness does not self-certify that visual review.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-eligibility`.
This remains severely slower than native, not an isolated causal speedup or measured memory-saving claim.
The subsequent registry-only capture change passed the full locomotion oracle in 93.74 seconds and coherent
capacity/consumers/determinism 3/3 in 1.35 seconds (4.95 seconds total), with digest `0EFE02E0083C5A13`.
The fixture correction sealed/committed movement between modes rather than leaving it active; assertions were
not weakened. New geometry/registry differential cases changed the qualification fixture/hash scope:
`0EFE02E0083C5A13` is the completed current fixture's digest, equal across its ten matching-build process variants.
The older `98840F445D891F1F` belongs to a different historical fixture scope; no old/new digest identity or
production numeric change is inferred.
The registry-only live run completed 300.187862 field seconds/492 tick advances, game and launcher exit 0,
with mean latency 595.518 ms. Its harness still records visual review as pending; no separate reviewed-frame
claim is made here. Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-registryonly`.
Phase capture masks and unit-preparation trimming preserve association generations/per-receiver freshness,
without API changes or new memory. Capacity/consumers/determinism passed 3/3 and 38 movement cases passed
4,914 checks. Their live run completed 300.155703 field seconds/494 tick advances, normal game and launcher
exits, and a visually inspected final battle PNG. Across 493 interior full updates, mean latency was 593.246 ms
and p99 646.388 ms; site 2/5/6/13 means were 55.197/231.521/143.646/132.434 ms.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-phasemasks`.
The preceding registry-only mean was 595.518 ms: this is barely changed, not a meaningful net performance win.
Both remain far slower than the native reference below, without a readiness claim.
The brain-output revision completed 300.126013 field seconds/498 tick advances, game and launcher exit 0
(392.36 seconds total harness time), with a visually inspected real-battle final PNG. Its 497 interior full updates had mean
588.911 ms and p99 640.734 ms; site 2/5/6/13 means were 55.926/233.232/135.701/133.361 ms.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-brainoutputs`.
The change from 593.246 ms is small and remains far behind native; no isolated causal claim follows.
That run's private collision census accepted attempt 4: a 23.767 ms read at the post-collision/pre-brain boundary,
private sequence 358 unchanged, admission gate 0 and active 1. It observed 90,869 persistent rows:
SRC 64,663, DST 90,285, `has_shape` 9,538, `shaped_candidate` 36,345, `processed` 64,663;
584 rows had none of these flags.
SRC means a first occurrence exists; DST means active 1/done 0. This is a pre-insertion potential domain,
not exact worker eligibility, men, pair counts, utilization or CPU time. `inserted` remains unavailable, not inferred.
`collision_census.json` and its three binary planes record hash/manifest/live-identity checks; no public-status
coherence fence or new ABI was introduced.
The subsequent pure-unshaped collision reduction checks its query view on entry and row exit, removing redundant
internal materialized-reduction checks only. All public begin/next per-candidate checks, owner-shaped and publish
guards remain. This relies on synchronous pure workers/disjoint lanes/no callbacks, with no API, allocation,
memory or lock changes. Capacity/consumers/determinism passed 3/3 in 1.37 seconds, plus 38 movement cases/
4,914 checks (7.22 seconds total). DLL SHA-256:
`47ed0c355afdd58c40e71b2dfbb2db19d5e7a70e65f5e135b8b496d1cbb0b677`.
The subsequent pure-guard live run completed 300.260746 field seconds/501 tick advances, game and launcher
exit 0 (394.52 seconds total harness time), with a visually inspected real-battle final PNG. Across 500 interior
full updates, mean latency was 584.342 ms and p99 651.761 ms, versus the brain-output revision's
588.911/640.734 ms. Collision mean was 228.916 versus 233.232 ms; brain/movement/preparation means were
135.447/133.477/56.028 ms. Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-pureguard`;
symbols preserved at `F:/NTW2/work/tmp/kntwr-profile300-pureguard-symbols-20261108`.
The small mean change accompanied a worse p99, not a robust win; latency remains roughly six times the
97.345 ms matched-window native mean below.
A later Run/Publish regression exercises repeated callback order, forces, sinks, momentum, callback-mutated
fresh shape and stale-grid refusal. Its baseline passed with digest `55CBF4C783BF4E4D`.
The subsequent publication cut skips only already-proven-zero outgoing contact rows having neither captured
shape nor a potential shaped candidate; it retains the current-view guard, all rank stores, all shaped/nonzero
rows and native callbacks. No allocation, copying, locks, API or numeric changes accompany the cut.
Capacity/consumers/ten-process determinism with six fatal cases and 38 movement cases/4,914 checks passed
(7.75 seconds), retaining that new regression's digest. Its hash scope differs from the older `0EFE02E0083C5A13`
fixture; no old/new digest identity is implied. Those tests alone did not measure live benefit.
Shaped collision now uses an explicitly bounded canonical worker algorithm, retaining fresh native TABLE
publication. Native golden checks matched 324 cases/82,944 values exactly on the exercised host/corpus,
not a cross-CPU state-identity certificate. Fixture corrections used TABLE × radius and one collision commit per
case, without weakening production guards. Capacity/consumer/determinism/contact passed 4/4 in 1.42 seconds,
plus 38 movement cases/4,914 checks (6.59 seconds total). Storage adds eight bytes per collision-capacity row
and a 2,048-byte fixed basis, without hot allocation; this is not a net memory-saving claim.
The shaped-worker live run completed 300.011021 field seconds/555 tick advances, normal game/launcher exits,
and a visually inspected final battle PNG (393.91 seconds total harness time). Its 554 interior full updates had
mean 525.783 ms, p50 527.165 ms, p99 565.143 ms and max 600.482 ms; site 2/5/6/13 means were
57.142/167.325/136.338/133.167 ms. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-shapeworkers`.
Across 555 collision intervals, mean capture/spatial/input/compute/owner-shape/publication times were
40.160137/13.348485/4.042452/29.433130/0/80.099324 ms. No isolated causal speedup or simulation-state
identity is established; latency remains approximately five times the 97.345 ms native reference below,
not final readiness.
The later single-array identity partition keeps the same eight-byte entries/storage: the lower quarter of
index slots directly addresses low keys; every other u32 key hashes only into the remaining region.
That hash region retains at least 1.5 slots per entity-capacity row, including wrap/backshift and arbitrary-key
behavior. A 72,000-transition Python model passed (model evidence only); the unchanged C++ benchmark retained
three semantic digests and 69,574,492 state bytes. Warm sequential/permuted medians were 6.866→2.915 ns and
8.556→4.677 ns, not live tick timings. Capacity/consumer/determinism passed 3/3 plus 38 movement cases/
4,914 checks (8.74 seconds total). Evidence: `F:/NTW2/work/tmp/kntwr-identity-range-index-20261108.json`.
The identity-range live run completed 300.395134 field seconds/617 tick advances, game/launcher exit 0 and
a visually inspected final battle PNG (391.73 seconds total harness time). Its 616 interior full updates had
mean/p50/p99/max 472.434/473.362/543.996/585.496 ms; site 2/5/6/13 means were
50.359/156.346/120.121/118.435 ms. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-identityrange`.
Across 617 collision intervals, capture/spatial/input/compute/owner-shape/publication means were
33.552925/8.960971/3.986422/29.332088/0/80.340620 ms. The prior shaped-worker mean was 525.783 ms;
this comparison does not establish isolated causality or equivalent simulation state. Native latency near
97 ms remains much lower; no final-readiness claim follows.
A subsequent view-reference cut removed copies and reduced the observed `CaptureRow` frame from `0xD8`
to `0x68`; capacity/consumer/determinism and 38 movement cases/4,914 checks passed (7.90 seconds total).
Its subsequent live run completed 300.498032 field seconds/615 tick advances, game/launcher exit 0;
mean latency was 474.326 ms versus 472.434 ms, a neutral result rather than a measured improvement.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-captureviewrefs`;
the harness still labels its visual review pending.
Structural-retirement elision adds two u32 counters per source map (24 bytes total metadata), included in
`sizeof(Ports)` accounting. First `MarkSeen` transitions count retained entries; unchanged all-retained
captures skip 2,621,440 bucket visits, and `Begin` clears high-water entries rather than capacity.
Partial retirement preserves backshift, ordinals and generations; no arrays, caches or locks are added.
Capacity/consumers/determinism passed 3/3 plus 38 movement cases/4,914 checks (14.97 seconds total).
The later CollisionPose-only capture omits Association: the current consumer audit finds no association
consumer before fresh Brain recapture. Its contract preserves entity incarnations, numeric values, callbacks
and bounds, not identical intermediate address-keyed structural generations, ordinals or failure timing.
No capacity-excess advantage is claimed: retirement already precedes creation.
Capacity/consumers/determinism and 38 movement cases/4,914 checks passed (7.01 seconds total).
The subsequent combined metadata-elision run completed 300.246075 field seconds/639 tick advances, with game
and launcher exit 0. Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-metadataelision`;
the harness records measured completion but leaves visual review pending.
The later publication trim removes redundant FP resets around pure rank-store/refinement work and skips
owned-shadow-only `TrackerDistance` work. All native, opaque and Track boundaries, fresh-table reads and
callback order remain. Capacity/consumer/determinism/contact passed 4/4 plus 38 movement cases/4,914 checks
(12.02 seconds total). Its live run completed 300.030203 field seconds/648 tick advances, game/launcher exit 0,
with a visually inspected final battle PNG (393.93 seconds total harness time). Across 647 interior full updates,
mean/p99 were 448.396/496.207 ms. Collision publication mean was 75.203193 ms; compute mean was
28.571442 ms.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-publicationtrim`.
This run does not certify identical simulation state or load; the 97.345 ms native reference
remains much faster. Safety qualification and final 600-second acceptance remain open.
The subsequent movement singleton-scope cut removes only the nested generic envelope for exact-one-ordinal
Compute under the existing outer FX/SEH scope, retaining canonicalization, native phases and general scheduler.
Capacity/consumer/determinism passed 3/3 plus 38 movement cases/4,914 checks (10.80 seconds total).
Its live run completed 300.397131 field seconds/656 tick advances, game/launcher exit 0, with a visually
inspected final PNG showing troops, terrain, combat and minimap (396.07 seconds total harness time).
The 655 interior full updates had mean/p50/p99/max 443.544/443.709/491.078/533.905 ms, versus the
publication-trim run's 448.396 ms mean; site 13 mean was 113.106 versus 117.035 ms.
Collision publication/compute/owner-shape means were 75.354992/28.570914/0 ms, not worker CPU utilization.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-movementsingleton`;
matching symbols: `F:/NTW2/work/tmp/kntwr-profile300-movementsingleton-symbols-20261108`.
DLL SHA-256: `9181ca475c82a4c129ccfd203477a544c16ab499a252bec203b40ffd308b457e`.
This modest observed change is not an isolated same-state or noise certificate; latency remains far above
the earlier 97.345 ms matched-window native mean. Final safety and 600-second acceptance remain open.
The subsequent broad qualification, before the Preparation capture/seal candidate, built 79 targets and
passed all 80 non-lifecycle CTests in 98.32 seconds, plus the CPU-state fixture (352 checks, zero failures)
and genuine initial-display retirement fixture (341 checks, zero failures), in 184.24 seconds total.
The full `kntwr_runtime_lifecycle` suite is not green because chained startup qualification remains open;
this is not an all-81 pass or final safety acceptance.
The later Preparation capture/seal-elision change subsequently passed targeted qualification and a live profile.
Its new consumer fixture initially failed; investigation found an expected bootstrap phase sequence of 2 where the
actual sequence advances 0→4, and an omitted real contact callback at vtable offset `0x44`.
The actual phase order is BeginPreparation → native Armies → FinishPreparation, then native `0x585960`
reaping and `0x57DA70` visibility before Collision, not immediate adjacency of preparation and collision.
The candidate's `Evidence(2, 0)` records a completed Preparation phase with zero converted rows; it does not
fabricate conversion work. The corrected full-orchestrator consumer case then passed in 3.45 seconds,
digest `279BD7962AF31243`. Fixture-only corrections supplied real native grid nodes for inserted rows and
the genuine mutating `vt+0x44` contact callback with FP checks; Collision retains holes and duplicates, followed
by valid non-null Brain input `[a, b, a]` as required by native `0x585D10`.
Render-zero versus SIM-three publication domains are explicit. Production did not gain a null-skip path,
weaken serial-65,537 checks or repin enums. The expanded orchestrator case changes the digest's test scope;
no cross-fixture digest identity follows. Clean capacity/consumer/determinism passed 3/3 plus 38 movement
cases/4,914 checks. Recurring Preparation's whole compact-state conversion is removed, not hidden in telemetry.
On 2026-11-09, its live run completed 300.213861 field seconds/700 tick advances, game/launcher exit 0,
with a visually inspected final battle PNG (394.53 seconds total harness time). Its 699 interior full updates
had mean/p50/p90/p95/p99/max 414.565/414.554/438.039/443.744/466.378/525.398 ms.
Site 2/5/6/13 means were 22.931/134.096/117.895/112.252 ms. The preceding movement-singleton mean was
443.544 ms, with site 2 at 50.096 ms. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-preparationcut`.
Across 700 collision intervals, capture/spatial/input/compute/owner-shape/publication means were
17.173059/9.065673/4.047432/28.595543/0/74.983028 ms.
These observations do not certify identical state or isolated causality; latency remains far above the
97.345 ms native reference. Final safety, final 600-second acceptance and a current all-81 pass remain unproved.

The completed scalar-readset cut captures the actual `0x793770` predicate and conditional SIM flags without
native `+0xA8` calls. It follows only visited NULL/`0x461180`, SELF/`0x4470B0`, and recursive `0x6A7DD0`
paths, retaining read-only short-circuit order and path-local cycle detection. ORIGINAL uses item `+0x8`
flags; NULL never reads `+0x1D4/+0x1D8`. The consumer retains fresh item `+0x1B4` and x87 multiply order.
Selected-code authentication is lazy per attempt, bounded to four bodies with no persistent cache. Inputs are
160 bytes (+16 payload bytes per slot across two banks), with no new hot allocation, array or lock.
Identity refusal defers before writes; opaque post-mutation failure drains and becomes fatal. This is a bounded
supported-native-producer contract, not universal alias/purity, startup, closed-LIVE-original or reentry closure.
The build, capacity and snapshot checks passed. Consumer/determinism initially hit `STACK_OVERFLOW`
(`0xC00000FD`, EXE RVA `0x9B447`) from eight approximately 0.5 MiB automatic fixtures; test-only heap ownership
and restoration of the `0x80000000` byte-flag oracle changed no production behavior or relaxed assertions.
Consumer/determinism then passed 2/2 in 1.68 seconds; 38 movement cases passed 4,914 checks.
The live profile completed 300.099565 actual field seconds/679 tick advances, game/launcher exit 0 and no
recorded failures; the final PNG was inspected for units, terrain, combat, smoke and minimap.
Its 678 interior full updates had mean/p50/p90/p95/p99/p99.9/max
420.997/422.440/444.286/454.034/476.019/517.141/570.684 ms, versus the preceding
Preparation cut's mean/p99 414.565/466.378 ms. This is not an improvement, isolated attribution or an
identical evolved-state/camera/load certificate; the 97.345 ms native reference remains much faster.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-scalarreadset`;
DLL/PDB preserved at `F:/NTW2/work/tmp/kntwr-profile300-scalarreadset-symbols-20261109`
(DLL SHA-256 `d84d86491833ef8c6484b74ca6ad897c8398458a82fe922b9b52c93d73d64865`).
These targeted passes do not establish a current full-suite/lifecycle pass or final 600-second acceptance.

The subsequent phase-products cut removes discarded Brain/Movement occurrence metadata and the final
`Latest` clear/parent pass from non-extended captures without Locomotion/Presentation. It retains identity,
structural and complete-parent validation, first-source canonicalization and necessary clears; capture
occurrence counts stay zero until actual consumers reconstruct them. The dead `PrepareBattleUnits` API and
eager formation pass are removed, retaining actual per-row refresh and shared fatigue. Consumed malformed
formations are now checked at End, not Brain entry: this intentionally changes failure timing.
Targeted capacity/consumer/determinism checks passed 3/3 in 1.64 seconds, plus 38 movement cases/4,914 checks
(8.32 seconds total). Coverage includes all 15 identity and seven action cases, Geometry/Registry replacement,
real callback commands and native-tail proof.
The frozen phase-products candidate completed 300.325243 field seconds/698 tick advances, normal game and
launcher exits and an inspected real-combat PNG. Its 697 interior full updates had
mean/p50/p90/p95/p99/p99.9/max 416.069/416.105/437.473/444.995/484.438/505.446/507.315 ms.
The preceding scalar-readset mean/p99 was 420.997/476.019 ms; the modest mean decrease accompanies a
worse p99, not a completed performance goal or isolated causal win. The earlier Preparation mean was
414.565 ms and native's 97.345 ms reference remains far better. Evolved state, camera and load are not certified
identical. Site 2/5/6/13 means were 22.946/135.104/117.365/113.090 ms.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-phaseproducts`;
symbols: `F:/NTW2/work/tmp/kntwr-profile300-phaseproducts-symbols-20261109`
(DLL SHA-256 `f641e4a907642ce79d0241e31285291c5e1b8c52c4d3d2fa6ae11e88ddd13af5`).
Those phase-products results do not cover the later per-action masks; their separate qualification follows.

Per-action capture masks now use `Association|Motion|Brain|Intent` for the non-owned Brain helper's pre/post
captures, and Brain-only capture for non-full Movement. Full `All` captures, structural checks, all native effects,
floating-point behavior and the final mirror are unchanged; intermediate `Hot` fields and fault timing can differ.
The real inactive-Brain → prefix-only-Movement fixture zeroes native Motion after Brain and verifies that committed
motion `(0.25, -0.5, 0.75)` survives. Its initial structural-order failure was a fixture count leaking zero into the
following case; restoring seven required no production fix or assertion repinning.
Capacity/consumer/determinism passed 3/3 in 1.69 seconds, plus 38 movement cases/4,914 checks
(9.35 seconds total). The live run completed 300.190548 field seconds/699 tick advances, game/launcher exit 0
and an inspected combat PNG. Across 698 interior full updates, mean/p50/p90/p95/p99/p99.9/max were
414.959/415.280/436.887/441.540/457.011/486.257/490.268 ms. Site 2/5/6/13 means were
22.882/134.062/117.759/112.916 ms. Compared with the preceding 416.069 ms mean, this is no material mean
win or isolated causal result; evolved state, camera and load are not certified identical. Source-level
34-byte/40-byte elisions are not millisecond savings proof. Larger structural duplication and serial publication,
not more field trims, are now the performance priority; native's 97.345 ms reference remains far better.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-peractionmasks`;
symbols: `F:/NTW2/work/tmp/kntwr-profile300-peractionmasks-symbols-20261109`
(DLL SHA-256 `bf164465fbf95b5ccae75a64b89cbefc3d639a6a6e776b400e5411e38d03891d`).
Evidence: `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`, key `per_action_capture_masks`.
The full performance/safety goal, startup (2/348 failures), closed-LIVE original protection, callback reentry and
final 600-second acceptance remain open; these targeted passes establish no current full-suite or readiness claim.

The query-bank identity index (2026-11-09) replaced `kntwr_query_seen`'s linear per-thread `FindBank` list
scan with 256 fixed TLS bucket heads (+1,020 bytes/thread; multiplicative high-8 pointer hash, full pointer
equality, generation check before any bucket dereference; no eviction, fallback or cap). Live census first
measured the motivation: `FullSerials` true in the field (`next_serial` 90,869), banks growing 333→1,526 with
a longest chain of 143 inside one 300-second field. The synthetic A/B bench (preserved baseline vs frozen
candidate, 24/24 semantic checks, both execution orders) measured 86–95→7–10 ns/call at the 143-bank census
shape. Qualification passed capacity/consumers/determinism 3/3, the new `kntwr_query_identity_oracle`
(>256-bank pigeonhole, native-bit/high-page resets, Stop reuse with alive threads, thread isolation) and
38 movement cases/4,914 checks. The live 300-second run (300.038 field seconds/695 ticks, game/launcher
exit 0, inspected combat PNG) cut the collision publication stage 75.527→68.095 ms/tick (−10%) and removed
`Seen`/`FindBank` from the top owner EIP buckets; the whole-update mean 414.731 ms is flat against 414.959,
so this is a stage win and a 600-second chain-growth risk removal, not a whole-tick speedup claim.
Post-index attribution of the same run's runtime histograms shows the tick owner spending 83% of sampled
occupancy inside `kntwr_runtime` (capture family ≈23%, collision ≈19%, no function above 7.6%), so the
remaining regression mass is owner-serial capture/publication machinery, not original-code call counts.
Artifacts: `F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-querybankindex`; symbols:
`F:/NTW2/work/tmp/kntwr-profile300-querybankindex-symbols-20261109` (DLL SHA-256
`8fcd682dd47b9f0a19c1b89f84d77848e863eb220448fa0e34c4da772e0dda6b`). Evidence key `query_bank_index`.

The native-view duplicate-context alias gate (2026-11-09) closed a root-reproduced registry hole: a second
`StoreDisplay` of the same live context created a fresh record, so a retire drained only the newest record
and could reach its native free while an older lease on the same context was still held. Observations of one
context incarnation now share a leader gate owning readers/closed/writer/state (observations keep their own
view/generation/references); births alias only into Live/Closing gates, Retired is terminal, a same-thread
alias lease now fails `D01109` before effects, and the pinned-waiter re-validation keeps `D0110C` without
redirecting into replacements. Red→green: `native_snapshot_workers_oracle` 4,465 checks with five new alias
cases, snapshot/battle ctests 5/5, 38 movement cases/4,914 checks. Observation generations and per-context
independence are preserved. Evidence key `native_view_alias_bug`.

Collision pair-stream retention (2026-11-09, Phase 1) removed the owner's per-occurrence re-enumeration:
workers record each source row's base-prefilter survivors (24-byte records, shaped candidates retained even
when the compute-time numeric verdict rejects) into per-lane chunks of one arena-carved pool, and publication
replays that stream in native occurrence × ascending-rank order. Shaped pairs are still refined fresh against
the live TABLE/headings at pair time through one function shared with the legacy body; the collision view is
re-validated after every native contact; a preparation tag rejects stale streams; and an overflowing or
pool-exhausted row refuses whole to the exact legacy query path. `Predict`, `Replay` and `Track` stay
owner-serial in native order (the worker `Predict` hoist remains unapproved). Qualification passed
capacity/consumers/determinism 3/3 — determinism now runs 13 processes including partitions 3/9/32 with a
partition-invariant stream digest — plus 38 movement cases/4,914 checks and the snapshot/query-identity
oracles, after one test-side fixture fix (the new `CanonicalWorkerShapes` guard initially lacked a
numeric-rejected shaped sample). The live 300-second run (300.140 field seconds/798 ticks, exits 0/0,
inspected combat PNG) cut collision publication 68.095→19.607 ms/tick (−71%) and site-5 means
128.866→79.497, moving the whole-update mean 414.731→361.492 ms (−12.8%, p99 487.5→430.6) with +103 ticks
in the same window — the first material whole-tick reduction in this program. Stream telemetry
(`g_collision_stream_probe`, harness `--collision-stream-descriptor`): 31.5k rows/71.2k records/47k accepted
per tick, 767 refused rows/tick (2.4%, exact fallback), pool high-water ≈91%. The native 97.345 ms reference
remains ~3.7× faster; no readiness claim follows. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-common-20261109-profile300-pairstream`; symbols:
`F:/NTW2/work/tmp/kntwr-profile300-pairstream-symbols-20261109` (DLL SHA-256
`69b734a86505a5a927ca64f4eb3b45bd3aeb50a37a8708d8630ec55b41381d81`). Evidence key `collision_pair_stream`.

The 600-second field acceptance (2026-11-09, pair-stream build) completed 600.185 field seconds/1,617 ticks
with game/launcher exit 0, no failures and an inspected combat PNG: mean 348.868 ms (p99 430.642, max
481.435), collision publication 15.523 ms/tick, stream pool high-water ≈73% and refused rows 1.5% — no
retention blowup at double scale. Owner occupancy now concentrates in the capture family (≈27%:
CaptureBattleState 9.92%, CaptureRow 7.42%, CaptureNativeInputs 3.48%, MovementCaptureNeedsFull 3.04%),
with `MakePair`/`NextNeighbor` gone from the top buckets. This is field-performance acceptance for this
build only; startup (2/348), closed-LIVE original-root protection and callback-reentry closure remain open
and the native 97.345 ms reference remains ~3.6× faster, so no overall readiness claim follows. Artifacts:
`F:/NTW2/work/tmp/kntwr-view-common-20261109-final600-pairstream`; evidence key `final600_acceptance`.

The movement FP-envelope elision (2026-11-09) removed four `EstablishBattleFp()` calls at pure owned
capture-driver steps in `native_battle_movement.cpp` (the steps are owned raw-memory reads and cursor
arithmetic with no native callee; contract comments mark each site). Step-0 disassembly of the shipped DLL
confirmed the attribution first — the envelope body straddles the hot bucket labelled `vector::_Tidy`, a
combined ≈5.96% of owner samples. Qualification kept the FP-perturbation determinism digest and all battle/
movement suites green; the live 300 s A/B cut the movement site-13 mean 113.108→105.162 ms with the envelope
share dropping to 4.64%, collision stages flat (mean 351.228 ms, 823 ticks, exits 0/0, inspected PNG).
Evidence key `fp_envelope_elision`. The next capture-side option (lane-gathered capture words, est. 9–15 ms)
remains gated on a line-level stall split and the quiescent-capture-window premise; the dirty-row/epoch skip
and scratch-vector theories were rejected with evidence (see `capture_serial_design_round`).

Lane-gathered capture words (2026-11-09) moved the Brain/Movement capture sweeps' native raw-word reads onto
pool lanes: a 32-byte `CaptureWord` per manager-list position is gathered before `BeginCapture` (work buffer,
rewritten per call), the sweeps and `CaptureRow` consume the words, `Observe`/wrapper keep fresh serials, and
an ownership fence skips association words for owned rows. Mutation order is unchanged, pool refusal runs the
identical lanes serially, a lane fault refuses before any mutation, and the quiescent-window premise is
audited by a qualification-library re-read oracle. Qualification passed on the first attempt with a
bit-identical canonical digest (plus pool-variant differentials and gather-fault cases); the live 300 s A/B
cut the whole-update mean 351.228→326.068 ms with brain/movement windows −11.5/−12.0 ms and
`CaptureBattleState`/`CaptureRow` owner shares more than halved. The user's target is ≤ ~48.7 ms (2× faster
than the 97.345 ms native reference): the remaining mass is the serial per-action native step loops in the
brain (107 ms) and movement (93 ms) windows, now under a dedicated parallelization design round. Evidence key
`capture_lane_gather`.

The battle instrumentation wave (2026-11-09, Wave A) added always-committed cumulative probes — a four-row
pool-phase probe (Gather/Collision/Brain/Movement envelopes, chunks, chunk/wall/max-chunk QPC, pooled
dispatches), brain census, movement census, and a collision CPU split — plus presentation input gather lanes,
all measurement-only with frozen 64-byte seqlock wire layouts. The live 300 s probe run (755 ticks, PNG
inspected) measured 194,409 brain and 129,441 movement one-chunk schedule envelopes per tick — per-action
scheduling scaffolding, not compute — owner movement publication at 37.9 ms/tick, Peek/NeedsFull at
18.7 ms/tick, collision Predict at 13.7 ms/tick serial, and a +52 ms/tick per-call-QPC instrumentation tax
(mean 378.3 vs 326.1 clean). Brain `CanReadAhead` is never invoked in production; the ordered-early arm takes
87 % of occurrences. These numbers gate Wave B: a fused one-envelope-per-sweep brain pass, movement lane
publication with owner-ordered commit, 32 fixed logical partitions, and probe timing gated behind the
profile/pool-census flags. Evidence key `wave_a_probes`.

Wave B (2026-11-09) restructured the brain and movement windows. The brain sweep now runs as one
owner completion envelope per sweep — the probes had measured 194,409 one-chunk schedule envelopes
per tick of pure per-action scaffolding — with the consumerless brain/intent mirror deleted, Motion
retention and serial-rebinding refusal preserved, and fatigue kept on genuine per-action ordered
capture (its loader callbacks mutate operands mid-capture; no fatigue speedup is claimed). Movement
runs lane-computed publications with an owner-ordered commit: 16-byte own-row input authentication
decides between replaying the lane result and a counted whole-row exact redo (12.7 % of occurrences
per tick live, consistent with cross-row mount→rider pose writes), shared sweep geometry follows
declared sealed-sweep snapshot semantics, and the owner loop is strictly forward with one fused
32-range dispatch per sweep — fixing a live-only livelock where quadratic suffix respeculation
redispatched ~15k chunks/s while the simulation froze. Live 300 s: whole-update mean
326.068→261.417 ms (p99 339.881, 1,083 ticks, exits 0/0, inspected PNG), brain 107.2→74.7 ms,
movement 93.2→78.2 ms, collision 76.5→66.9 ms. Evidence keys `wave_b_decisions`, `wave_b_live`.

Wave C (2026-11-09) cut the remaining owner hot paths with hardware-portable mechanisms only
(baseline SSE2, no topology or core-count assumptions, per the project's portability directive): a
four-lane 32-bit authentication hash (replacing 64-bit multiply chains and a real legacy collision
class), NeedsFull cached-source elision with an always-on qualification oracle, radix-sorted and
lane-validated spatial preparation with an inverse permutation, callback-gated FP re-establish and
lane output stores in collision, Bind-authenticated stock-leaf elision with a deferred-FP-reset bit
in the brain pass, and direct-token presentation lookup with lane-side row/scalar capture. Live
300 s: whole-update mean 261.417→216.015 ms (p50 212.9, p99 260.1, 1,272 ticks, exits 0/0,
inspected PNG); movement 78.2→59.5 ms, collision 66.9→54.9 ms, brain 74.7→68.1 ms, site2 flat.
Owner rehash runs on ~87 % of occurrences per tick, keeping the epoch-narrowing follow-up (ledger
`wave_c_live`) open. Evidence keys `wave_c_decisions`, `wave_c_live`.

Wave D (2026-11-09) first shipped a measurement-only Stage 0 (bump/callee/capture-phase/pose-window/
site2 probes) whose live results were decisive: zero pose mutations in the inter-phase windows
across ~103M row-samples, zero site-2 soldier-column writes, all Children epoch bumps authenticated
as the stock pose writer, and the Virtual bumps 100% the crew-list updater. On that evidence the
wave replaced global-epoch staleness with per-row freshness (authenticated bounded writers mark
exactly the written rows; unknown targets keep global invalidation; an always-on oracle pins
fresh-row equality), hoisted the brain pass to one ordered FP scope with a lazy FP-dirty bit
(~1.03M→~0.2M FP control writes/tick), and laned collision/pose/lifecycle row capture. Live 300 s:
whole-update mean 216.015→180.728 ms (p50 178.4, p99 212.5, 1,487 ticks, exits 0/0, inspected PNG);
movement 59.5→40.0 ms, collision 54.9→45.5 ms, brain 68.1→62.9 ms; owner rehash rows 64,847→0 per
tick with zero oracle divergence. Evidence keys `waved_stage0`, `wave_d_decisions`, `wave_d_live`.

Wave E (2026-11-09) added the W8 lane compare-and-patch plane (lanes gather the full requested
prefix into local payloads; eligible rows patch from the t-1 mirror without owner native reads),
admission-only and association capture deltas over 32 fixed ranges, and lazy fatigue FP-debt
marking. Live 300 s mean moved 180.7→177.9 ms — retained on counted evidence (every skip engaged,
zero patch mismatches, zero oracle divergence) as the prerequisite for a later authority cutover,
not as a headline win. The B2 brain callee-elision line (K0–K3) then closed: bind-time
byte-authenticated no-op/forwarder elisions, one GuardQuiet FP envelope per guard kernel with an
owned timer kernel, and decoded quiet-arm kernels for `0x639200`/`0x805880`/`0x53EEE0` plus an
`0xE202F0` loader fast path. K1 was the only material cut (brain 60.7→57.1 ms); the line ends at
whole-update mean 174.1 ms with the remaining brain cost in the still-native `0x658C50` subtree
and owner scaffolding. W9 Stage B (`--army-parallel`, opt-in OFF) shipped the source-pinned
private execution kernel with fail-closed refusal and bit-identical serial/parallel digests, but
its first live A/B computed zero units (~89 % carry the then-unregistered command `0x1321CA4`
closure) and regressed −1.9 ms, so the flag stays OFF until the command closure lands. Evidence
keys `wave_e_decisions`, `wave_e_live`, `b2_k0_decisions`, `b2_k1_live`, `b2_k2k3_live`,
`w9_live_ab`, `w9p2_refusal_census`.

The brain owner-scaffolding cuts (2026-11-09) then landed: finalizer occurrence-token fast path
with the FP envelope confined to the one real native posture call, receiver-only intent recording,
identity-only receiver admission with a counted fallback, serial-compare `StillCurrent` with the
full legacy predicate kept as a qualification abort audit, conditional MXCSR envelopes, and an
authenticated vtable leaf-class memo — matched live A/B 179.6→176.7 ms (brain 57.6→55.2, p99
229.4→216.4). The W9 command-closure round registered the `0x1325470` command class and its
measured execution closure and used a spare-lane B0 provenance diagnostic to pin the entire live
refusal mass on one driver vtable (`0x1323BB0`); its trivial leaves are registered, but the unit
loop statically always calls the `+4` notify body `0x582DD0` when drivers are queued, and that
closure is unbounded under the ownership contract (≥21.5k inventoried rows, 52 unresolved
indirects, shared manager/terrain/solver mutation). The full notify closure is killed;
`--army-parallel` stays opt-in OFF and the W9 line is parked with only a bounded retry/own-state
slice as a costed future option. A real intermittent oracle AV (test-side loader-TLS over-read)
was root-caused and fixed (20/20 loop clean). Evidence keys `brain_scaffold_cuts`,
`brain_scaffold_live`, `w9p2_command_closure`, `w9p2_live_diag`.

The sampler is not pool-utilization evidence: its 48 slots filled before activation and omitted all eight pool
workers plus AI. Its 153 EIP samples heuristically labelled runtime workers are neither 153 threads nor pool-work
proof. Actual `RunPartition` telemetry recorded 47,786 dispatches, a maximum of nine chunks and 4.356
chunk-wall overlap, proving pool execution despite the sampler omission. No sampler or ABI change was made.
Evidence: `F:/NTW2/work/tmp/kntwr-battle-census-regression-20261108.json`,
key `scalar_profile_parallelism_audit`.

The separate same-build native control is
`F:/NTW2/work/tmp/kntwr-samebuild-20261108-profile300-native-control`, DLL SHA-256
`291e3760d18154acc9efd4760a3048b57579fc0878a25001e1d727c2a63a8e47`.
That DLL matches the earlier owned identity-reuse run, not a claim that every later candidate uses the same DLL.
The owned side is `F:/NTW2/work/tmp/kntwr-view-common-20261108-profile300-identityreuse`:
300.073222 field seconds/363 tick advances, game and launcher exit 0; its harness records visual review pending.
It predates registry-only and phase-mask changes: the ratio below describes this older build, not the later
approximately 593 ms candidate.
Both used `--features all --workers 8 --large-battle --no-focus`, profiling and pool census; native selected
`--snapshot-workers` instead of `--battle-dod`. The native control completed 300.309437 field seconds;
2,284 full updates had mean 95.946 ms and p99 126.109 ms. In the matched `202 < modeltick < 565` window,
362 updates each gave native mean/p99 97.345/124.228 ms versus owned 808.103/969.919 ms
(8.301433× observed mean ratio). Build/window matching does not make evolved simulation state, camera or
ambient load identical, so this is not isolated causal attribution. This reference is distinct from historical
different-build control10's 92.535 ms mean.
The clean short runs do not independently close the earlier 600-second run's quit access violation.
There is no final 600-second qualification or speedup evidence; latency remains unresolved. An earlier
pre-association cohort passed 80/81, with the existing-world lifecycle case failing. The newer broad result
is 80/80 non-lifecycle tests; lifecycle/startup qualification remains open, not a current 81/81 pass.
Late attach/bootstrap, SYSTEM coverage, closed-LIVE original-root protection, callback reentry and performance
qualification remain open; the pre-hook chained-startup fixture still fails 2 of 348 checks.

## Verify a download

Each release contains `KNTWR-X.Y.Z-windows-x86.zip` and `SHA256SUMS.txt` (lowercase hex, two spaces, filename).

```powershell
(Get-FileHash .\KNTWR-1.0.0-windows-x86.zip -Algorithm SHA256).Hash.ToLowerInvariant()
Get-Content .\SHA256SUMS.txt
```

The two hashes must match. Release archives also carry a GitHub build-provenance attestation, which ties the file to the
workflow run that built it:

```powershell
gh attestation verify .\KNTWR-1.0.0-windows-x86.zip --repo kgmyatthu/kntwr
```

## Build

Requires Visual Studio with the MSVC x86 toolset and CMake 3.21 or newer. Only MSVC / Win32 / Release is supported.

```powershell
cmake -S . -B build -A Win32 -DKNTWR_BUILD_TESTS=ON
cmake --build build --config Release --parallel
```

Outputs: `build/bin/Release/KNTWR.exe` and `build/bin/Release/kntwr_runtime.dll`. Presets for Ninja
(run from an x86 developer shell) and Visual Studio 2026 are in `CMakePresets.json`.

## Tests

```powershell
ctest --test-dir build -C Release --output-on-failure -LE "image|assets"
```

That is exactly what GitHub Actions runs: the self-contained native, synthetic, and audit tests. It needs no game data.

The other tests (labels `image` and `assets`) compare the port against the original game machine code and pinned
captures, so they need the private inputs that cannot be hosted here:

```powershell
cmake -S . -B build -A Win32 -DKNTWR_BUILD_TESTS=ON `
  -DKNTWR_TEST_IMAGE=<patched pinned image> -DKNTWR_STOCK_IMAGE=<stock Napoleon.exe> -DKNTWR_TEST_ASSETS=<captures dir>
ctest --test-dir build -C Release --output-on-failure
```

Tests whose input is missing are not registered, never registered as passing. CI is therefore a build-and-self-test gate;
the full image suite is a manual release prerequisite (see [docs/RELEASING.md](docs/RELEASING.md)).

## Safety and antivirus

KNTWR creates the game process suspended, patches it in memory, and loads a DLL into it. Tools that do this resemble what
some antivirus products flag, and the binaries are **not code signed**. Verify the hash and attestation, build from source
if you prefer, and add an exclusion only for the folder you trust. It does not touch your game files, but use it at your
own risk.

## Changes and releases

See [CHANGELOG.md](CHANGELOG.md). Release procedure: [docs/RELEASING.md](docs/RELEASING.md).
