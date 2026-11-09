# P3 seam-cutover plan (storage-ownership charter stage P3)

Inputs: `seam-map.md`, `queue-layout.md`, `storage-inventory.md`, `boundary-census.md`, charter v1.
Status: design ratified 2026-11-10 pending P1 gate verdict. Every step census-gated; build-level rollback only.

## P3a — contiguity + qualification census (prerequisite)

1. **Arena v2**: add unit `0xE38` (alloc `0x531322`) and formation `0x2794` (alloc `0x548330`→`0x5136A0`)
   to the record-arena family set `{0x660,0x66C,0x670,0x69C,0x75C}`. Same load-window placement,
   counted refusal, retained-live-objects teardown guard. Gives:
   - `row = (p - base) / stride` pure arithmetic for all three families (no registry hash);
   - contiguous regions for the PAGE_GUARD census (`kntwr_veh_census_select` stride per family).
   Receipt: per-family placed counts; `--arena-shift` digest invariance re-checked.
2. **Census run 1 (unit descriptor)**: qualification build, arm over unit-family arena span,
   `select(region, stride 0xE38, field 0xB0..0xC4)`; windows at each FinishTick phase, owner-serial.
   Deliverable: exact writer/reader EIP sets for `U+0xB0..0xC3` and null-ness of frame ptr `U+0xC0`.
   Same run, second pass: formation `0x2794`, field `0x6DC..0x6F0` (and `0x62C` aggregate use).
3. **Census run 2 (soldier cache)**: stride `0x660`, fields `0xB4` (flag) and `0x4F8..0x50C`
   (cached pose record) — gates the `0x659480` branch-1 stub.

Census is evidence, not a concurrency-closure proof (see `kntwr_veh_census.h` header); every cut
field additionally requires the digest suite green.

## P3b — unit/formation descriptor ownership via `0x53FBE0`/`0x53FBD0`

- Owned stable per-row descriptor columns (x, y, z, frame_obj, foreign_frame) in BattleStorage;
  rows addressed by arena arithmetic. Stable storage satisfies the 9 non-projection consumers
  (`0x56611A … 0x84FE0E`, see seam-map §2).
- `Swap8` entry patch on `0x53FBE0` (`e9 rel32 00 c3 cc`, span 6) and sibling `0x53FBD0` (+0x9C).
  Stub: owner-thread + in-range receiver → `&owned[row].desc`; else native `lea eax,[ecx+0xB0]; ret`.
  Preserve ECX/EDX and all XMM; lea-only fallback keeps EFLAGS contract.
- Cutover is per-field and one-way: a field moves only after census run 1 shows its writer set is
  fully inside owned/redirected code (or each native writer is explicitly mirrored at a defined
  sync point). If the frame ptr is observed always-null in battle, descriptor reduces to 3 floats
  (seam-map "single biggest unknown" resolution).
- `0x80E9D0` stays untouched (hash pins PIN_ACTION_MATERIALIZE/PIN_LOCO_PROJECT; redirect producers).

## P3c — soldier `0x659480` branch 1

- Stub tests `+0xB4` flag + arena-range; owned rows copy 5 dwords from soldier columns; branches
  2/3 (terrain, unresolved virtual `0x659513`) always native. Entry `e9` over
  `8bd1 83ec08`, trampoline re-executes 2 displaced instructions.
- Coverage is ≤7% of soldier pose reads; the remaining raw `+0x48..0x64` loads (12,126 upper bound)
  are NOT addressed by P3 — they fall to P5 functional replacement or stay native-layout (arena
  preserves layout precisely so raw loads keep working).

## P4 hooks noted from queue-layout

- pf queue `0x8020B0` OWNable only as owner-thread ordered submit log; three conditions
  (placeholder node handle, sync-drain `desc+0x51==1` inline, no `805630`/`809BD0` between deferral
  and replay). qB/qD protocol + `ev+4` consumers remain BLOCKERs; P4 design cannot start until
  those are decoded (candidate follow-up scout).
- 0x2C object is in-unit placement slot (`U+0x300..0x384`) — travels with unit rows for free once
  unit family is arena-placed.

## Gate G (every step)

- Full ctest suite green (modulo pre-existing `kntwr_runtime_lifecycle` HEAD break until fixed).
- 600 s acceptance run: no regression vs 173.4 ms baseline; digest invariance under
  `--arena-shift={0,17}`; zero unintended refusals; census word deltas ledgered.
