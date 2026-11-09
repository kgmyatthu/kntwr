<!-- Recovered from scout SeamMap (session 01a1c217), 2026-11-10.
     P3 read-seam patch design: 0x80E9D0, 0x53FBE0, 0x659480, iteration seams. -->

# P3 read-seam patch design: `0x80E9D0`, `0x53FBE0`, `0x659480` and the iteration seams

## Summary

- **The three read seams are not pose-column reads.** They are producers and consumers of a 0x14-byte pose descriptor.
  - Layout: `+0 x`, `+4 y`, `+8 z`, `+0xC` frame-object pointer, `+0x10` frame (transform owner) pointer.
  - `0x53FBE0` and `0x53FBD0` return the address of an embedded descriptor (`R+0xB0` and `R+0x9C`).
  - `0x659480` builds a descriptor for a soldier.
  - `0x80E9D0` projects any descriptor to world XYZ.
  - Evidence: bodies below; `analysis/native-army-update-per-unit.md:286-291,316-318,636`; the pose audit (`work/tmp/kntwr-pose-writer-audit-20261109.md:13`) says the `+0x160` target descriptor is read via `0x80E9D0(p+0x160)`.
- **Recommended P3 mechanism: patch the producers, not `0x80E9D0`.**
  - `0x80E9D0`'s receivers are heterogeneous: unit descriptor, formation descriptor, soldier `+0x160` target descriptor, stack descriptors, and `0x659480` outputs.
  - Patching it would put an address-class test on all 1,215 sites.
  - It is hash-pinned (`PIN_ACTION_MATERIALIZE`, `src/clones/kntwr_clone_specs.inc:956`; `PIN_LOCO_PROJECT`, `:1042`).
  - Redirecting `0x53FBE0` to return the address of an owned descriptor makes the unmodified `0x80E9D0` read owned memory. This covers the 626 sites that feed it.
- **Coverage is lopsided.** The seams serve unit and formation pose well, and soldier pose poorly.
  - Unit and formation: about 83% static [I].
  - Soldier: at most about 7% [I]. A raw x/z pair heuristic finds 707 sites against 45 `0x659480` callers.
  - Soldier Tier-A columns therefore still need write-through or per-site patches.
- **Patchability.** All six entries are 16-byte aligned. No `call` targets the interior of any of the six bodies, and I found no `jmp`/`jcc` into them. They have 1/1/1 direct call sites for the iteration seams, and 1,215, 635 and 45 for the read seams.
- **The three iteration seams need no new patch.** They are already hosted.
  - Site callees: `siteCallees[6]` and `[13]` (`src/core/kntwr_runtime.cpp:4957-4959`).
  - `LocoMoveGate`: `kntwr_runtime.cpp:909-918`.
  - The `585D50` gate is census-only (`kntwr_runtime.cpp:1021-1025`).
  - `0x585D10` also already has an entry-patch site (`src/brain2/native_brain_hot.cpp:25`).

## Files

| Path | What it holds |
|---|---|
| `translated_code/analysis/region-path-7e0000-820000.asm:50415-50431` | `0x80E9D0` body |
| same file `:22529-22563` | `0x7F4950` body |
| same file `:50439-50470` | `0x80EA10` (xz variant); `:50470-50520` `0x80EA60` (different class) |
| same file `:12189-12215` | `0x7EAD80` (descriptor builder) |
| same file `:30990-31060` | `0x7FCFF0` |
| `region-unit-520000-5c0000.asm:36216-36217` | `0x53FBE0` (`0x53FBD0` at `:36214`) |
| same file `:45373-45440` | `0x5473B0` |
| same file `:109571-109610` | `0x57E870` |
| same file `:117875-117931` | `0x585D10` and `0x585D50` |
| same file `:20999-21020` | `0x531AF0` |
| `region-misc-630000-6b0000.asm:44950-44995` | `0x659480` |
| `src/brain2/native_brain2.cpp:970-971` | existing `0x659480` gate (inactive iff own, `B(recv+0xB4)==1`, stack-local output) |
| same file `:1054-1066` | existing `0x80E9D0` projection gate |
| `src/battle/native_battle_state.h:121-153` | owned columns |
| same file `:252` | `BattleIdentityIndex` |
| `src/core/kntwr_entry_patch.h:1-133` | `Swap8` |
| `analysis/native-army-update-per-unit.md:286-291,316-318,636,653,676,799` | seam contracts and receiver notes |
| `work/tmp/kntwr-battle-census-regression-20261108.json:2412-2520` | identity lookup timing |

## Architecture

- **Descriptor model.**
  - `53FBE0(R)` returns `R+0xB0`. The receiver `R` is a unit `U`, or the formation aggregate `C=F+0x62C`, whose descriptor sits at `F+0x6DC`. `lea ecx,[eax+0x62c]` precedes the call at `0x56611A`, `0x57D231` and `0x7F1D26`. The audit says `53FBE0` means receiver+B0, not automatically U+B0 (`native-army-update-per-unit.md:799`).
  - `659480(S, &out)` fills a 0x14-byte descriptor for soldier `S`. `0x7FD070` consumes it (`native_brain_hot_step.cpp:898-934`).
  - `80E9D0(desc, &out)` writes only the 12-byte output. If the frame is non-null, `7F4950` applies the affine transform.
  - Typical native chain: `53FBE0` or `659480` → `80E9D0` → `7F4950`.
- **Iteration seams.** Worklists are walked in place. Each callee may repoint the manager's data, so count and base are reloaded after every call. `0x585D10` and `0x531AF0` iterate soldier agents: `[M+0x264]` is the data pointer and `[M+0x260]` the count. Each active agent (`byte[a+0x30]==1`) gets `call [[a]+0xC]` (brain) or `[+0x10]` (movement). `0x585D50` walks two unit-level formation lists.

## Per-seam report

### 1. `0x80E9D0` — descriptor to world XYZ (companion `0x7F4950`)

**Contract and body** (`region-path:50415-50431`):
- `__thiscall`: ECX = descriptor `D`; `[esp+4]` = out `vec3*`; `ret 4`; EAX = out.
- Code: `mov eax,[ecx+0x10]; test eax,eax; je L; push ecx; push [esp+8]; mov ecx,eax; call 7F4950; mov eax,[esp+4]; ret 4`.
- `L` (no frame): copies 12 bytes `D+0..+8` to out through `xmm0`, `xmm1`, `ecx`.
- Clobbers: EAX, ECX, `xmm0-xmm6` (via `7F4950`). No x87. No MXCSR or control-word change. No allocation. Writes nothing but the 12-byte output.
- Length is `0x39` (the pin length), with padding at `0x80EA09`.
- Siblings: `0x80EA10` is a 2-float variant (calls `7F4950` at `0x80EA3A`). `0x80EA60` is a different class (`[esi+4]==4`).

**`7F4950`** (`region-path:22529-22563`):
- ECX = frame `F`; `[esp+4]` = out; `[esp+8]` = in; `ret 8`.
- out.x = in.x·F[9C] + in.y·F[A0] + in.z·F[A4] + F[80].
- out.y = in.x·F[A8] + in.y·F[AC] + in.z·F[B0] + F[84].
- out.z = in.x·F[B4] + in.y·F[B8] + in.z·F[BC] + F[88].
- It reads 12 floats from the frame. It has 5 callers: `0x65A86D`, `0x80E9DE`, `0x80EA3A`, `0x80EDCE`, `0x80EE2D`. Query: `calls WHERE target=8341840`.
- Four of the five callers are inside the `0x80E9D0` family. There is no inlined copy of the matrix call.

**What it reads:**
- Descriptor cells `+0`, `+4`, `+8`, `+0x10`.
- If the frame is non-null: frame `+0x80/84/88` and `+0x9C..0xBC`.
- For the unit descriptor the frame pointer is `U+0xC0`. For the formation descriptor it is `F+0x6EC`.

**Owned-column replacement needs:**
- A descriptor in owned memory holding x, y, z, `+0xC`, and the native frame pointer.
- The frame pointer stays a native pointer. It is a frame dependency, `foreign_frame` in the cold SoA.
- LOCO already refuses rows needing a foreign transform as `OwnedNeedsForeignTransform` (`src/loco/native_loco.cpp:2268`; baseline count 0).
- Index mapping:
  - Soldier: serial at `S+0x2C` → `BattleIdentityIndex` row, 2.9 ns sequential and 4.6–5.2 ns permuted after the range index (ledger `:2474-2500`).
  - With P1 arena placement, `row = (S - arenaBase) / 0x660` is pure arithmetic and needs no lookup [I].
  - Unit or formation receivers have no serial. A pointer hash over about 120 units plus the formations is enough [I]. The formation count is an open gap in the charter.

**Patch plan:**

| Item | Value |
|---|---|
| Entry bytes | `8b 41 10 85 c0 74 13 51` |
| E9 coverage | Over bytes 0–4: two whole instructions (`mov eax,[ecx+10]; test eax,eax`) |
| Swap8 `to` | `e9 rel32 74 13 51` |
| Span | 5 |
| Trampoline | Required if patched: re-execute the 2 displaced instructions, then resume at `0x80E9D5` |
| Recommendation | **Do not patch for P3** |

- Reasons not to patch it:
  - Clone and pin hashes cover the original bytes (`:956`, `:1042`). `kntwr_clone_specs.inc:1721` and later entries use `KNTWR_TARGET_IMAGE 0x80E9D0` relocations. An entry patch would redirect clone callers too, which could conflict with pin verification [I].
  - A patch would put an address-class test on every call.
  - Inlined copies:
    - The 7F4950 matrix math: no inlined copies. Only 5 `7F4950` callers exist, and 4 sit in the `0x80E9D0` family.
    - The no-frame 12-byte copy: a multiline grep found none, but it covered only the first 4 MB of the unit file. It is not proven absent.
    - 35 `lea [reg+0xB0]` sites (and 113 `lea +0x9C`) exist across all classes. Some may be inlined `53FBE0`/`53FBD0` bodies; I did not verify each.

**Caller census** (query: `calls WHERE target=8448464`):
- 1,215 sites. Region distribution is in the table at the end.
- `0x820000-0x85FFFF` holds 294 sites (24%).
- 624 sites follow a `53FBE0` call, 130 follow `53FBD0`, 57 follow another `80E9D0`, 7 follow `659480`, and 231 follow none within 40 bytes.
- Direct `lea ecx` receivers (preceding-14-byte window): `+0x34` 36 sites, `+0x160` 8, `+0x18` 6, `+4` 5, `+0x704` 5, `+0x62C` 3.
- Clone-hosted calls: absolute and relative relocations in many clones, for example `:3053`, `:3523`, `:4000`, `:4004`.

**Coverage:** the seam carries the projection of all descriptor reads. Raw reads of descriptor cells bypass it.

**Risks:**
- Pure and reentrant.
- Callers span all four windows plus the formation and order paths.
- A worker thread must keep descriptor and frame cells frozen. `native-army-update-per-unit.md:288` calls it worker-safe only under that condition.

### 2. `0x53FBE0` — descriptor accessor

**Body** (`region-unit:36216-36217`): `8d 81 b0 00 00 00` (`lea eax,[ecx+0xB0]`), `c3`, `cc` padding. It is 7 bytes and the next function starts at `0x53FBF0`. `lea` leaves EFLAGS untouched.

**Contract:**
- ECX = receiver, EAX = receiver + 0xB0.
- Touches no other register, no stack, no memory, no FP state.
- `53FBD0` is the sibling with offset `0x9C`.

**What it reads:** nothing. It does no dereference.

**Replacement needs:**
- A registry from receiver pointer to an owned descriptor (row).
- Return `&owned[row].desc` when the receiver is registered, else `R+0xB0`.
- The stub must preserve ECX and EDX, and all XMM state.

**Patch plan:**

| Item | Value |
|---|---|
| Original 8 bytes | `8d 81 b0 00 00 00 c3 cc` |
| Swap8 `to` | `e9 rel32 00 c3 cc` |
| Span | 6 (the complete displaced instruction is the 6-byte `lea`) |
| Why 5 bytes is enough | `Swap8` already writes 8 bytes: a 5-byte jump plus the original tail `00 c3 cc` |
| Trampoline | Required, a small stub that does the lookup and falls back to `lea eax,[ecx+0xB0]; ret` |
| Alignment | Entry at 16 bytes |
| Interior entries | None |
| Mid-body calls | `calls BETWEEN 5503969 AND 5503973` returns 0 |
| Entry-patch precedent | `src/core/kntwr_entry_patch.h:1-18` |

**Caller census** (query: `calls WHERE target=5503968`):
- 635 sites, 226 callers.
- 626 feed `80E9D0` within 60 bytes. That is read-only projection.
- 9 do not: `0x56611A`, `0x57484A`, `0x57D231`, `0x5CBF07`, `0x5F5187`, `0x7F1D26`, `0x842FB3`, `0x846E44`, `0x84FE0E`. The first three, and `0x7F1D26`, pass the descriptor on to `54CED0` or `7F1CC0` after `lea ecx,[eax+0x62c]`.
- No `53FBE0` result is fed into a setter. The only `7EAD80` callers are 3 sites, none after `53FBE0`.
- Per-region counts are in the table at the end.

**Coverage:** about 626/635 of `53FBE0` consumers are `80E9D0` projections. Unit pose raw-pair proxy (`+0xB4` with `+0xB8` within 24 bytes): 129 sites. Static unit-pose coverage estimate: about 83% [I]. That proxy is an upper bound on raw loads.

**Risks:**
- No mid-body entry, so the patch is simple.
- The unknown is the native writers of `U+0xB0..0xC3` and `F+0x6DC..0x6EF`. No census covers them yet.
- If a native writer updates the descriptor in place, the owned copy needs write-through.
- The returned pointer is read later by 9 consumers (above), so a per-call temp is unsafe. Use stable per-row storage.
- Whether callers assume ECX/EDX survive the call (MSVC LTCG could exploit a trivial callee) is unverified [I]. The stub should preserve both anyway.

### 3. `0x659480` — soldier descriptor builder

**Body** (`region-misc:44955-44995`):
- ECX = soldier `S` (moved to EDX), `[esp+4]` = out descriptor, `ret 4`, EAX = out.
- `cmp byte [S+0xB4],1`:
  - Branch 1: copies five dwords `S+0x4F8..0x50B` to `out+0..0x10`.
  - Otherwise: if `[S+0x18]==0`, calls `0x5473B0` with the model (`[[S+0x28]+8]`), `{[S+0x48],[S+0x50]}`, `[S+0x10]`, and mode 3.
  - Otherwise: `ecx=[[S+0x18]+0x1C]; call [[ecx]+0x10]` with the out pointer. This is the unresolved virtual at `0x659513`.
- Clobbers: EAX, ECX, EDX, `xmm0`, `xmm1`; `sub esp,8` is rebalanced.
- The slow path reaches terrain and pathfinder code: `5473B0` → `7FCFF0` (→ `7EAE90`, `7FD730`) or `57E870` (→ `66BB40`, which uses x87 `fstp`) → `7EAD80`.

**Reads:** `S+0xB4`, `S+0x4F8..0x50B`, `S+0x18`, `S+0x28`, `S+0x48`, `S+0x50`, `S+0x10`.

**Replacement needs:**
- Only branch 1 is column-replaceable: a flag column for `+0xB4` and a 5-dword cached query record.
- The slow branches depend on terrain and unresolved virtuals, so they stay native. The existing brain gate takes the same line (`native_brain2.cpp:970-971`).
- Touchers of the cache cells across all classes: `+0x4F8` about 40 sites (8 immediate stores), `+0xB4` byte compare 29 sites and byte stores 18 sites. Queries: `disps` displacement 1272 and 180.

**Patch plan:**

| Item | Value |
|---|---|
| Entry bytes | `8b d1 83 ec 08 80 ba b4` |
| E9 coverage | Over bytes 0–4: two whole instructions (`mov edx,ecx; sub esp,8`) |
| Swap8 `to` | `e9 rel32 80 ba b4` |
| Span | 5 |
| Trampoline | Required, re-executing the 2 displaced instructions and resuming at `0x659485` |
| Alignment | 16 bytes |
| Mid-body calls | None (`calls BETWEEN 6657153 AND 6657311` returns 0) |

- The stub shape: test the `+0xB4` flag; if the row is owned and flagged, copy the 5 dwords from the column, else run the native body. It needs an owned-row test per call.

**Caller census** (query: `calls WHERE target=6657152`):
- 45 sites. Per-region: `52`:1, `53`:5, `54`:1, `55`:2, `56`:1, `57`:2, `5B`:2, `5E`:1, `5F`:5, `63`:5, `65`:3, `66`:5, `67`:3, `6C`:1, `6D`:1, `6F`:4, `7E`:2, `80`:1.
- Four are in `0x53C180` (`0x53C60D`, `0x53C64F`, `0x53C691`, `0x53C6D3`).
- Clone-hosted: `:3049`, `:3996`, `:4095`, `:9450`.

**Coverage:** about 45 callers against a raw x/z pair proxy of 707 sites across all classes. That is at most about 7% of soldier pose reads [I].

**Risks:**
- Owner-only. The audit marks every branch except branch 1 as not worker-safe (`native-army-update-per-unit.md:291,317,654`).
- The `0x659513` virtual's target is unresolved. It could not be identified from statically available data. It is reached only when `S+0x18!=0`, which is mount/platform/attachment territory.
- Branch 1 depends on the `+0xB4` writers, which a census must enumerate.

### 4. `0x585D10` — brain loop

**Body** (`region-unit:117875-117896`): `push esi; push edi; mov edi,ecx; esi=[edi+0x264]; eax=[edi+0x260]; end=esi+eax*4` and loop: `ecx=[esi]; cmp byte[ecx+0x30],1; jne skip; call [[ecx]+0xC]; reload count and base; esi+=4`. `ret`, no stack arguments, EAX unused by the caller. Only `esi`/`edi` are saved.

**Reads:** manager `+0x260/+0x264`, entity `+0x30`, vtable slot `+0xC`.

**Replacement needs:** an exact port of the cursor semantics. The cursor stays absolute and the end is recomputed after every call (`src/brain2/native_brain2.h:125`; `native_battle_brain.cpp:79`).

**Patch plan:**
- Already hosted. `siteCallees[6]` selects `BrainKernelGate` when `BattleDod() || KNTWR_BRAIN2`, else the original (`kntwr_runtime.cpp:4958`). The single call is at `0x5834C2`, inside the ACTIVE clone `0x583480`.
- An entry patch exists at `native_brain_hot.cpp:25`: `Site{KNTWR_BRAIN_HOT_DISPATCH,0x585D10,10,{56 57 8b f9 8b b7 64 02 00 00}}`.
- A second patch on the same bytes would fail the `cmpxchg8b` compare (`kntwr_entry_patch.h:15`).
- The census found 1 caller and 0 mid-body calls (queries with `target=5790992` and `BETWEEN 5790993 AND 5791052`).

**Coverage:** not an accessor. It fixes iteration order only.

**Risks:** reentrancy through the callee repointing the worklist, which the loop already handles. Only the owner thread should enter the module; other callers run the original.

### 5. `0x531AF0` — movement loop

**Body** (`region-unit:20999-21020`): identical to `0x585D10` except the vtable slot is `+0x10`. The single call site is `0x583520`.

**Patch plan:** hosted as `siteCallees[13]` with `LocoMoveGate` (`kntwr_runtime.cpp:909-918`). A non-owner caller runs the original. First 10 bytes: `56 57 8b f9 8b b7 64 02 00 00`, the same shape as `585D10`.

**Census:** 1 caller, 0 mid-body calls (`target=5446384`, `BETWEEN 5446385 AND 5446444`).

**Risks:** the movement window is where owner replay and the mover W1 writes occur. Pose writers are catalogued in `work/tmp/kntwr-pose-writer-audit-20261109.md:145-149`.

### 6. `0x585D50` — formation iteration

**Body** (`region-unit:117898-117931`): two member loops, over `U+0xAB4/0xAB0` then `U+0xAD0/0xACC`, each calling `[[m]+0xC]` with count/base reload. `ret`, EAX unused at `0x5820E3`. Called from `0x5820DE` inside the unit update `0x581F30`.

**Patch plan:** it is routed only inside the storm-census epoch. `kntwr_runtime.cpp:1021-1025` calls the exact C++ port `kntwr_form_residual::Formation` (`native_formation_residual.cpp:395`). It is a natural hosting point for P4. The entry prologue is the same 10-byte shape with displacement `0xab4`.

**Census:** 1 caller, 0 mid-body calls (`target=5791056`, `BETWEEN 5791057 AND 5791158`).

**Risks:** the callee `0x580A30` is the dominant formation update. It carries the unresolved layout virtuals noted in the per-unit doc.

## Summary table

| Seam | Contract | Reads | Patch plan | Callers | Coverage | Risks |
|---|---|---|---|---|---|---|
| `0x80E9D0` | thiscall, ECX=desc, `ret 4`, EAX=out | desc `+0..+8,+0x10`; frame 12 floats | Not recommended; if forced: E9 over 5, span 5, trampoline | 1,215 sites / 451 callers | Heterogeneous receivers | Hash pins; address-class test on every call |
| `0x53FBE0` | ECX=R, EAX=R+0xB0 | nothing | Swap8 `e9 rel32 00 c3 cc`, span 6, stub | 635 / 226; 626 feed `80E9D0` | About 83% unit pose [I] | Native descriptor writers unknown; flag preservation [I] |
| `0x659480` | thiscall, ECX=S, `ret 4`, EAX=out | `S+B4`, `+4F8..50B`, `+18/28/48/50/10` | E9 over 5 (`8bd1 83ec08`), span 5, trampoline; branch 1 only | 45 sites / 29 callers | At most about 7% soldier [I] | `0x659513` virtual unresolved; terrain branches |
| `0x585D10` | ECX=M, plain ret | `M+260/264`, `a+30` | Already hosted; entry patch exists | 1 (`0x5834C2`) | Order only | Second patch fails `cmpxchg8b` |
| `0x531AF0` | same, slot `+0x10` | same | Already hosted (`LocoMoveGate`) | 1 (`0x583520`) | Order only | Movement window |
| `0x585D50` | ECX=U, plain ret | `U+AB0/AB4/ACC/AD0` | Census-epoch gate only | 1 (`0x5820DE`) | Order only | `0x580A30` layout virtuals |

## Coverage bound: raw loads outside the seams

Query: `disps WHERE displacement IN (72,76,80,84,88,100) AND base<>30 AND site BETWEEN 4198400 AND 9699328`. Base register 30 is ESP, excluded. No read/write direction and no struct typing, so every count is an upper bound.

| Disp | All rows | Load/store/cmp/FP ops | `lea` | call/push |
|---|---|---|---|---|
| `0x48` | 2,272 | 1,939 | 142 | 139 |
| `0x4C` | 2,447 | 2,148 | 123 | 124 |
| `0x50` | 2,591 | 2,094 | 183 | 148 |
| `0x54` | 1,848 | 1,457 | 162 | 133 |
| `0x58` | 1,646 | 1,376 | 96 | 119 |
| `0x64` | 1,322 | 1,113 | 82 | 82 |
| Total | 12,126 | 10,127 | 788 | 745 |

- Seam bodies hold almost none of these. `0x659480` reads `+0x48` and `+0x50` once each; the others hold none.
- Owned-range subtraction was **not** done exactly. The sibling census found 5.6% of soldier toucher functions and 1.8% of unit toucher functions inside `kntwr_sources[]` ranges (`boundary-census.md`, per-family table). Subtracting owned ranges would change the counts by under 6% [I].
- Pair heuristics, same base register within 24 bytes:
  - x/z (`+0x48`, `+0x50`): 707 sites.
  - x/y/z triple: 285 sites.
  - unit descriptor (`+0xB4`, `+0xB8`): 129 sites.
- Raw loads by region, decimal-shifted counts converted to hex: `0x52-0x5B` 1,383; `0x5C-0x62` 935; `0x63-0x6A` 1,245; `0x6B-0x6F` 778; `0x70-0x7D` 3,056; `0x7E-0x81` 907; `0x82-0x85` 714; `0x86-0x93` 1,825.

### Per-region seam site counts (`80E9D0` / `53FBE0` / `659480`)

`4F` 60/0/0 · `50` 2 · `51` 6/3 · `52` 10/0/1 · `53` 23/9/5 · `54` 28/9/1 · `55` 44/22/2 · `56` 34/29/1 · `57` 29/18/2 · `58` 19/7/0 · `5B` 7/0/2 · `5C` 10/4 · `5D` 13/10 · `5E` 17/12/1 · `5F` 12/6/5 · `60` 16/12 · `63` 87/74/5 · `64` 31/3 · `65` 16/2/3 · `66` 18/8/5 · `67` 41/17/3 · `68` 17 · `6A` 14/4 · `6B` 39/6 · `6C` 16/3/1 · `6D` 23/2/1 · `6F` 9/0/4 · `70` 12/3 · `74` 9/9 · `75` 8/6 · `76` 30/17 · `79` 30/19 · `7A` 9/2 · `7B` 3/3 · `7C` 23/20 · `7D` 26/22 · `7E` 13/1/2 · `7F` 19/1 · `80` 24/0/1 · `81` 57/35 · `82` 44/43 · `83` 104/85 · `84` 110/73 · `85` 36/33.

## Risk notes

- **Threads.** I found no evidence of which threads call these seams. Existing gates take the owner thread and epoch and run the original otherwise (`LocoMoveGate`, `kntwr_runtime.cpp:909-918`). A seam stub should do the same. Render and UI callers of the `0x6D-0x71` and `0x74-0x7D` ranges are [I] and unverified.
- **Replay windows.** The four windows are Collision, Brain, Movement and FinishTick (`battle-architecture-blueprint.md:140`). Callers in `0x63-0x68`, `0x7E-0x81` and `0x50-0x58` sit inside the brain, mover and collision windows [I]. Callers in `0x83-0x85` sit in the formation and order paths [I].
- **Pins and clones.** Clones call the seams by original VA, so entry patches redirect them too. Hash pins `:956` and `:1042` verify the original `0x80E9D0` bytes. `0x53FBE0` and `0x659480` have no pin entries in the lines I read.
- **Rdata references.** I found no `push/mov/lea/cmp` immediate reference to any of the six VAs in the disassembly. Function-pointer references in `.rdata` vtables are not covered by my search.
- **Entry-patch conflicts.** `Swap8` refuses an interior EIP and any mismatch with the expected 8 bytes. `0x585D10` already has the hot-dispatch patch.

## Ranked cutover order

1. **`0x585D10` and `0x531AF0`.** Already hosted. They define owner thread, epoch and order, and P3/P4 drivers plug in there at no new patch risk.
2. **`0x53FBE0` (with `0x53FBD0`).** Trivial body, 626 of 635 sites are read-only projections, no mid-body entries, about 120 units. Make it return an owned stable descriptor.
3. **`0x659480` branch 1** (cached `+0xB4` record). Needs the owned-row test, ideally P1 arena arithmetic. Leave branches 2 and 3 native.
4. **`0x585D50`**, as the P4 formation hosting point, after the census gate becomes a live route.
5. **`0x80E9D0`**, only if upstream redirection cannot make all receivers owned. It needs the pin handled first.

## Single biggest unknown

The native writers of the unit and formation descriptor, `U+0xB0..0xC3` and `F+0x6DC..0x6EF`, and whether the frame pointer at `U+0xC0` / `F+0x6EC` is ever non-null. No census covers them. Redirecting `0x53FBE0` is only correct if the owned columns are the sole writers, or if every native write is mirrored. If native code writes in place and the frame is usually null, the owned descriptor reduces to a copy of three floats.

I made no changes.