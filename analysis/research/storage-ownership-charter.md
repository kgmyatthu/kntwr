# KNTWR storage-ownership program charter (v1, 2026-11-10)

User decision 2026-11-09T17:43:57Z, re-confirmed 2026-11-10: Option 3, "fully own states". Owned storage becomes the only truth for battle records; native code that still needs them runs through translated accessors, choke-point seams, or is replaced outright by functionally equivalent owned code. Purpose: performance for high entity count in the user's own legally owned game (Steam, `E:\steam\steamapps\common\Napoleon Total War\Napoleon.exe`).

Inputs: `battle-architecture-blueprint.md`, `waveg-design.md`, `storage-arch-options.md`, `storage-inventory.md`, `boundary-census.md`, ledger key `s0_writewatch_bench`.

## Why (settled facts)

- Replay architecture complete at 176.7 ms clean / 173.4 ms 600 s vs native 97.345 ms at 74,341 primaries. Target ≤48.7 ms = 2× native.
- The remaining ~70 ms is native-order serial work no trimming wave deletes: site2 ~13, collision replay ~10, movement owner replay ~14, brain 658C50 + ordered scaffolding ~25, capture windows ~5 (`waveg-design.md`).

## Design verdicts from the three reports

1. **S2 write-watch is DEAD for hot families.** Measured on this machine: write-watch re-arm = write-protect faults, ~375 ns per first page write after reset (32× dense-write tax, 12.9 ms vs 0.4 ms per full 130 MB sweep); dense reset query 0.99 ms > 0.5 gate. Sparse/cold families only, if ever. [ledger `s0_writewatch_bench`]
2. **Full reader-closure translation of the soldier family is unreachable.** Census: 943 weak / 258 ≥2-field / 68 strong touchers, ≤11% registered in the 55,985 clone rows; 840 untyped `[reg+4]` + 52 `[reg+0x54]` + 32 `[reg+0x58]` virtual sites; indirect density in unit/formation closures 0.55–0.75 per function (3× the favourable path-like 0.22 of the W9 "52"). A W9-size subtree there means 130–180 indirects, not 52.
3. **Choke-point seams are the practical cutover mechanism.** `0x80E9D0` pose-object→world XYZ (1,215 call sites / 451 callers, complete 2-function closure, already pinned) + `0x53FBE0` unit pose accessor (635/226, body `return U+0xB0`) + `0x659480` member pose getter (45/29) + iteration seams `0x585D10`/`0x531AF0`/`0x585D50` (1 site each) + grid writer set (4 functions, ≤24 sites, all path-range). Raw `+0x48..0x60` loads bypass the seams — the VEH census enumerates that tail.
4. **S1 arena placement is cheap and safe.** Soldier agent 0x660: one alloc site (`0x51C05E`, plus leaders `0x530805`/`0x53086B`, secondaries), zero in-battle churn (receipt: next_serial 90,869 = 74,341+16,528, no post-load births), zero frees before teardown `0x520110`, ~121 MB volume. The game heap is ONE thread-safe process heap, no TLS arenas (inventory correction to arch-options) — placement order is load-order deterministic.
5. **The functional-equivalence bar (user, 2026-11-10) unlocks replacement where translation died.** Brain 658C50 closure translation was killed (RNG-drawing callee, rdata-unknown slots); the census confirms translation cannot close the family. An owned, functionally equivalent brain/command implementation with behavioral differential oracles is the only route to the brain ~25 ms and site2 ~13 ms floors.
6. Cheapest column family: grid/collision nodes (4 writer functions; 31 reader entries, 11 already cloned); but native relink is only 1.6–2.0 ms — its value is enabling movement-replay deletion, not the relink cost itself.

## Program stages (v1)

| Stage | Mechanism | Deletes (est.) | Reversible | Gate |
|---|---|---|---|---|
| **P1 arena** (= old S1) | Own soldier-agent placement: bump arena behind provider hooks (`kntwr_alloc_census.h` precedent, slots `0x13EDE3C/40`), size-filtered during battle load; counted heap refusal; `--arena-shift` for the invariance probe. Instrument births/deaths per tick (gap #1). | −5 to −8 [I] | yes | A/B: native-control ≥4% faster from placement alone OR owned capture+replay −6 ms; digest identical under `--arena-shift`; VA within budget; zero unintended refusals |
| **P2 census** (= old S0-3) | VEH field-level census build, qualification only: exact reader/writer EIP sets for agent pose/hot fields, unit pose, grid slots. Closes pose-audit gaps (c1/c2), enumerates the raw-load tail that bypasses seams. | 0 | yes | per-field reader/writer sets on file for the P3 field list |
| **P3 seam cutover** | Owned pose/motion columns become authority for Tier-A rows; native readers served through the seams (`0x80E9D0`, `0x53FBE0`, `0x659480` redirected to column reads); raw-load tail from P2 either patched per-site or keeps write-through. Per-field, census-gated. | capture ~5 + part of movement/collision replay (−8 to −15 [I]) | one-way per field | P2 census zero stale-window native readers per cut field + audit oracle zero divergence |
| **P4 owned command/driver** | Bounded driver slice (~108 rows + 0x5C COW) and owned command queue execution, functional equivalence (not byte-exact); shared `8020B0` queue layout decoded first (gap #7). | site2 13 → single digits [I] | one-way per family (keep materialize-all) | behavioral oracle green; KNTWR-KNTWR determinism digest |
| **P5 owned brain** | Replace the 658C50 subtree with owned functionally equivalent kernels (effect-log pattern from blueprint §2.4); RNG owned and deterministic across KNTWR peers (stock order NOT preserved — allowed by the equivalence bar). | brain ~25 | point of no return | behavioral differential suite (orders, engagement outcomes, casualties within tolerance, formation integrity) + partition-invariant digest {1,3,9,32} + 600 s acceptance |
| **P6 replay deletion** | With columns authoritative and consumers seam-fed, delete the per-tick materialize/replay passes family by family. | remainder toward ≤48.7 | per family | 600 s acceptance ≤48.7 ms mean at 74,341 |

## Binding constraints

- SSE2-portable; counted refusal, never hidden; no runtime fallback toggles in the ship — build-level rollback only (previous ship in `F:\NTW2\dist`).
- **Determinism contract (user, 2026-11-10):** stock-vs-KNTWR divergence accepted (stock MP will not work). KNTWR-vs-KNTWR MP MUST work: same-build peers bit-deterministic against each other. Placement policy a pure function of simulation events; RNG order identical across peers; refusals deterministic or sim-neutral.
- **Equivalence bar (user, 2026-11-10):** "gut the entire battle system if you need to — just make sure they functionally behave the same if not byte for byte." Byte-exactness vs legacy/native is not required; behavioral equivalence is. Every relaxation is ledgered.
- Gate G per wave: battle ctests, movement checks, oracles, live 300 s A/B exits 0/0, STALE-GREEN (EXIT=0 AND " error "=0).
- 32-bit VA budget ≤48 MB new state; arena is ~VA-neutral (relocates existing 121 MB); every wave reports reserved bytes. Avoidance bitset serial overflow ≥65,568 (next_serial is already 90,869) is a known native hazard — do not widen it.
- Parked safety items block readiness claims: startup 348/2 RED, closed-LIVE view-lifetime root, callback reentry, menu E1A2D0. No wave may widen them.
- Known gaps to close en route (inventory §4): deaths/births per tick (P1), `8020B0` layout (P4), formation count, posed-men bound, `54E3C0` owner.

## Honesty ledger

W8 delivered −2.8 ms against a larger design estimate; W9 +2.7 ms net loss; historical realization 15–60% of design. P1+P3 alone land ~150–160 ms [I]. The 48.7 target is decided at P5. If P5's behavioral-equivalence suite cannot be made trustworthy, the floor is ~117 ms [arch-options bound].
