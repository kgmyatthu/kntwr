<!-- Saved verbatim by root from agent BoundaryCensus (respawned), 2026-11-10. Scout had no write tool; recovered from transcript. -->

I couldn't write `boundary-census.md`: this session has no file-write tool, and its IRC `write` isn't available either. The full report is below for you to save to `F:/NTW2/translated_code/ntw2/analysis/research/boundary-census.md`. Everything below was read-only and observed unless marked [I].

# Boundary census: who touches soldier/unit/formation/command/driver/grid/collision outside the owned replay path

## Summary

- Toucher counts are the main finding. Fingerprinted by distinct hot-field displacements in code below 0x940000 (method in the next section), they come out as follows:

  | Family | Weak (≥1 field) | ≥2 distinct fields | Strong (≥4 fields) |
  |---|---|---|---|
  | Soldier agent | 943 | 258 | 68 |
  | Unit | 620 | 201 | 46 |
  | Formation | 199 | 47 | 4 |

- Registered share is small. At most 6–11% of weak touchers, and at most 15–18% of ≥2-field touchers, are inside the clone corpus. Over 85% of touchers are not registered.
- Unresolved-indirect density in unit/formation closures is 0.55–0.75 per function, about 3× the path-closure density of ~0.2. The W9 notify "52 indirects" is therefore not typical. It sits at the low end (details under indirect-call density).
- Scariest boundary: the soldier agent. Cheapest boundary: the grid/collision nodes.

## Method and honesty gaps

- **Per-function touchers.** I used `F:/NTW2/work/tmp/ntw_index.sqlite`: table `disps(site, displacement, base, mnemonic, size)` with 1.42 M rows, and table `calls(site, target)` with 414,494 direct edges.
  - Function = greatest distinct call-target ≤ site. That is a proxy; vtable-only functions get merged into their predecessor.
  - Fingerprints are the exact displacement sets listed under "Fingerprint sets", restricted to code in 0x401000–0x93FFFF.
  - Displacements alone do not type a base register, so counts are upper bounds. Other classes share offsets such as 0x390 and 0x628.
  - Mitigation: I also report ≥2 and ≥4 distinct-field thresholds. The ≥94 region is dropped from the family totals because it was dominated by noise (726 agent hits).
- **Registered share, two lenses.**
  - Lens A: sites falling inside the 215 code ranges of `kntwr_sources[]` (`src/clones/kntwr_clone_specs.inc:849-1141`, 293 entries including data tables).
  - Lens B: functions in `analysis/army-formation-closure.json` (774 functions) and `analysis/army-fsm-step-closure.json` (698 functions).
  - These generate the 55,985 `kntwr_army_instructions` rows (`kntwr_clone_specs.inc:13475-69459`), per `tools/generate_clone_specs.py:4121-4466`.
  - Those rows are instructions, not functions. They are not joinable to sqlite, so lens B was counted from the JSONs directly. The union with lens A is bounded by the sum.
- **Indirects.** `calls` holds direct edges only. There is no whole-exe indirect-site table, so indirect density comes only from the closure artifacts.
- **Image identity.** Index, closures and clone specs are pinned to `13fcab62…` (the modded image). The stock exe in your brief is `44880ec1…`, and `FINDINGS.md:97` says the patcher turns stock into `13fcab…`. Treat the VAs as `13fcab` VAs.
- **Not found.** I found no net/multiplayer reader census and no sound reader census.
  - Audio lives in `mss32.dll`, outside the exe.
  - Campaign is declared out of scope in `FINDINGS.md:5`.
  - I found no function-address map for UI. UI evidence is only the cursor ray-pick and drag-UI helpers (see render/UI under the grid/collision family).
- **Query gotchas.** The `?q=` read tool decodes `+` as a space and strips `<letter`. Use `%2B` and `BETWEEN` when rerunning.

## Fingerprint sets (exact displacements, hex)

- **Unit (0xE38):** 930, 934, 93C, 93D, A40, A60, A70, A71, A74, AA0, AB0, AB4, ACC, AD0, ADC, AE8, AF0, B60, C00, C70, C74, C8C, C9C, D48, D9E, DA0, DA4, DA5, DA8, DAC, DB8, DBC, DC0, DC8, DCC, DDC, E30, E34. Derived from `analysis/native-army-update-per-unit.md` §2–3.
- **Agent (0x660):** 170, 1B8, 1D8, 218, 21C, 224, 2D4, 35C, 364, 370, 374, 390, 3BC, 3C8, 441, 444, 4E8, 510, 51C, 524, 618, 619, 628. From `analysis/native-agent-shared-state.md`, `native-brain-kernel-closure.md`, and the pose audit.
- **Formation (0x2794):** 420, 460, 514, 650, 654, 670, 2780, 2784, 2788, 2790, 2791.

## Per-family results

| Family | Weak / ≥2 / ≥4 touchers | In `kntwr_sources` ranges, weak (≥2, ≥4) | Army-graph JSONs, weak | Registered share |
|---|---|---|---|---|
| Soldier agent | 943 / 258 / 68 | 53 (25, 10) = 5.6% (9.7%, 14.7%) | 41 + 12 | ≤~11% weak, ≤~16% ≥2 |
| Unit | 620 / 201 / 46 | 11 (7, 3) = 1.8% (3.5%, 6.5%) | 14 + 44 | ≤~11% weak, ≤~18% ≥2 |
| Formation | 199 / 47 / 4 | 8 (2, 1) = 4.0% (4.3%) | 11 + 13 | ≤~16% |

- In the Army-graph JSONs column, the two numbers are the formation closure + the fsm-step closure.
- Fully covered functions (every fingerprint site inside a registered range) are even fewer: agent 42, formation 7, unit 9.

### Region split (functions with ≥1 field / ≥2 fields)

| VA region | Unit | Agent | Formation |
|---|---|---|---|
| <0x520000 | 16 / 2 | 93 / 36 | 13 / 3 |
| 0x520000–5C | 261 / 119 | 218 / 54 | 53 / 13 |
| 0x5C0000–63 | 55 / 8 | 87 / 21 | 12 / 2 |
| 0x630000–6B (brain/query/grid walkers) | 39 / 13 | 148 / 62 | 29 / 5 |
| 0x6B0000–75 | 45 / 7 | 143 / 26 | 26 / 7 |
| 0x750000–7E (render batch/visual, AI planner) | 88 / 15 | 84 / 21 | 27 / 10 |
| 0x7E0000–84 (path/loco/collision) | 52 / 10 | 68 / 16 | 8 / 1 |
| 0x840000–94 | 64 / 27 | 102 / 22 | 31 / 6 |

- The unit family is only 42% in the unit/army/formation region.
- The agent family is spread thin across about eight regions, with no dominant owner.
- Region labels: render/visual and batch entries are 0x747FB0, 0x779E60/A4 and 0x789BD0/0x78BAC0, all in `kntwr_sources`. AI is 0x7A–0x7D. Path/loco/collision is 0x7E–0x83.

### Soldier agent

- This is the largest and most exposed family.
- Cross-row writers are untyped. There are 840 `[reg+4]`, 52 `[reg+0x54]` and 32 `[reg+0x58]` virtual pose-setter call sites that cannot be typed statically (`work/tmp/kntwr-pose-writer-audit-20261109.md` §E).
- Known writers outside owned code:
  - `0x65991E` heading.
  - Relocation virtuals `0x80E390` / `0x80E830`.
  - Frame applier `0x817A70`.
  - Launch setter `0x80A360`.
  - Mount→rider `0x80BAC0` (about 11.3% of rows).
  - `0x658C50` engage, which writes another agent's `+0x224`.
- Brain side: `native-agent-shared-state.md` reports about 75.3k still-locked common-path calls per dispatch and shared scratch (0x14DCC1C family).

### Unit

- Foreign cross-reads are proven: `0x53A9E0` reads another unit's D9E (`native-army-update-per-unit.md` §3.1).
- The second-pass census of `0x56E410`, `0x601500` and `0x600EF0` gave 498 entries and 273 indirect occurrences.

### Formation

- Few touchers by fingerprint. The notable one is `0x580A30`, with command allocation and a tail call into `DACDC0` that is not proven worker-safe.

### Command (0x90-byte rows, queue at F+420/F+460, queue nodes 8 B)

- Not fingerprint-measured. Command rows sit at `receiver+8+idx*0x90`.
- The set of command vtables is not exhaustive. Seven are known (`1324B54` plus six table words with `+4=581200`), and others are possible from constructors and saved rows.
- The second-pass closure shows 273 indirect stops across 498 entries.
- Shared manager queue `8020B0` is off-contract (`w9p2_command_closure`).

### Driver (0x5C)

- No toucher fingerprint is possible. Offsets 0x54–0x58 are too generic, and I did not measure them.
- Structural evidence from the ledger:
  - `581F30` rows 582050..582081 always call `driver+4` (`582DD0`).
  - The notify transitive inventory is ≥21,479 rows.
  - It has 13 direct bodies with 865 rows.
  - It shares the manager queue, the model `+5C` id counter, and deleting destructors.
- The only bounded slice is about 108 rows plus a 0x5C copy-on-write (COW), which is contingent on the branch's live share.

### Grid/collision nodes

- Writers are narrow. The relink services `0x811ED0` (4 call sites), `0x811D50` (10), `0x7EFA80` (8) and `0x7EFDD0` (8) have 30 call sites from at most 22 callers. The caller counts sum to 4+10+4+4=22, with some callers overlapping; all call sites are in the path range 0x7E–0x83.
- `native-grid-reader-census.md` lists 31 typed reader entries, of which 11 have exact cloned edges (35%).
  - Examples: `0x53C060`, `0x6392C0`, `0x6A6CB0`, `0x6DC9A0`, `0x81A790`.
  - Additional untyped candidates: 5,582 functions with large-field accesses, and 1,541 `.rdata` tables or runs.
- Readers outside the owned path:
  - Melee `0x649560` family.
  - `0x6D5CE0`.
  - `0x81B810`.
  - `0x6C6910`.
  - UI cursor ray-pick `0x5985D0 → 0x53C060 → 0x6392C0`. This is main-thread, between ticks; the census sampled 1.84 M traps from it with 0 writes.
  - Spotting `0x6A6CB0`.
- The Stage A census says NO-GO because it is not a closure certificate, and no buildings/walls map has been replayed.
- Native relink costs only 1.6–2.0 ms per tick (`FINDINGS.md:618`).

### Render

- Render is the one boundary that is mostly already owned or batched.
  - Registered: `VISUAL_ENTRY` `0x779E60`, `VISUAL_ITEM` `0x779EA4`, `PIN_BATCH_APPENDER` `0x747FB0`, `BATCH_CALLEE` `0x789BD0`, `BATCH_WORKER` `0x78BAC0`.
  - Shipped as the `visual` feature (`FINDINGS.md:98-99`).
- Render reads through the render-owner chain: root `+0x28200` → render context `+0x70` → render owner, with arrays 65,536/47,877.
- I could not confirm `78BE50`. It has 0 direct call sites in the index, so it is probably reached via a vtable or task. Unverified.

## Indirect-call density

| Closure | Functions | Unresolved indirects | Per function | Per 1000 instructions |
|---|---|---|---|---|
| Path inventory roots (`native-path-query-inventory.json`) | 79–240 | 16–52 | 0.17–0.24 | n/a |
| `7F2680` subtree inside the path inventory | 240 | 52 | 0.217 | n/a |
| Army formation closure | 774 (43,619 ins) | 484 | 0.63 | 11.1 |
| Army fsm-step closure | 698 (46,648 ins) | 522 | 0.75 | 11.2 |
| Army second-pass | 498 | 273 | 0.55 | n/a |
| W9 notify transitive | ≥21,479 rows | 52 | n/a | 2.4 |

- 199/774 (26%) and 183/698 (26%) of functions carry at least one indirect.
- The path-inventory floor is about 16 indirects at 78 functions, from the vector/allocator base.
- The W9 "52" matches the `7F2680` 240-function subtree (0.22 per function). The ledger's `notify_cost` text lists that subtree as one off-contract part of the notify closure.
- Unit and formation closures run 0.55–0.75 per function. A same-size subtree there would carry about 130–180 indirects, not 52.
- Treat 52 as the favourable, path-like end of the range.

## Choke points

Direct call sites and distinct caller functions, from `calls`:

| VA | Call sites / callers | Evidence | Verdict |
|---|---|---|---|
| `0x80E9D0` pose-object → world XYZ | 1,215 / 451 (261 in the path range, 197 in the unit range) | Complete two-function math closure with `0x7F4950`, no RNG or allocation (`native-army-update-per-unit.md` §8.3); already pinned (`PIN_ACTION_MATERIALIZE`) | Widest reader seam. It covers only reads that go through a pose object, not raw `+0x48..0x60` loads. |
| `0x53FBE0` unit pose accessor, returns `U+B0` | 635 / 226 | Body is `return U+0xB0`, no deref (`native-army-update-per-unit.md` §8.3) | Best accessor seam for unit pose. Redirecting it at entry is a patch idea [I]; its tiny body may not fit a 5-byte jump. |
| `0x659480` member pose getter | 45 / 29 | Reads `S+B4`, `+4F8..50B`, `+18/28/48/50/10`; alternate path through an unresolved `[S+18]+1C` virtual at `0x659513` | Soldier pose seam for brain/node readers. Owner-only until both paths close. |
| `0x585D10` brain loop; `0x531AF0` movement loop; `0x585D50` formation iteration | 1 call site each | `0x585D10` walks `[mgr+0x260..0x264]`, filters `[ecx+0x30]==1`, then `call [[ecx]+0xC]`; `0x531AF0` uses slot `+0x10` | Iteration seams, not accessors. They fix iteration order but do not cover readers. |
| Grid writer pair: `0x7EFA80` and `0x7EFDD0` (8 call sites each), with `0x811D50` (10) and `0x811ED0` (4) | 4–10 each | All in the path range | Cheapest writer choke. Pair this with the reader entries `0x6392C0` (4 call sites) and `0x53C060` (6). |

- A seam that gives the biggest coverage for the least work is `0x80E9D0` plus `0x53FBE0` for pose reads, plus the grid writer/reader entry set.

## Single scariest boundary

The **soldier agent**. It has the most weak/≥2/strong touchers (943/258/68), and at most about 11% of weak touchers are registered. It also has writers that cannot be typed (840 `[reg+4]`, 52 `[reg+0x54]`, 32 `[reg+0x58]` virtual call sites) and cross-row writes (`0x80BAC0` riders, `0x658C50` engage). On top of that, W8's pose authority was capped at Tier-A rows (~75% of rows) because of the brain-phase pose writers.

## Single cheapest boundary

The **grid/collision nodes**:
- Writers: 4 functions (24 call sites from at most 12 callers, all in the path range).
- Readers: 31 enumerated reader entries, of which 11 already have exact cloned edges.
- Native relink cost is only 1.6–2.0 ms per tick.
- Caveat: Stage A is NO-GO until the buildings/walls map is replayed and the UI ray-pick reader is handled. The M2 relink estimate remains 7–9 ms and is awaiting separate approval.

## Files to read next

- `F:/NTW2/work/tmp/ntw_index.sqlite`: `disps` and `calls`; re-run the fingerprints there.
- `analysis/army-formation-closure.json` and `analysis/army-fsm-step-closure.json`: `.functions[].{calls,indirect,instructions,memory}`.
- `analysis/native-grid-reader-census.md`: reader table.
- `analysis/native-army-update-per-unit.md` §8: indirect ledger.
- `src/clones/kntwr_clone_specs.inc:849-1141` for sources and `:13475-69459` for rows.
- `work/tmp/kntwr-pose-writer-audit-20261109.md` for pose writers.