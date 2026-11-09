# KNTWR storage-ownership program charter (DRAFT — pending StorageInventory + BoundaryCensus)

User decision 2026-11-09T17:43:57Z, re-confirmed 2026-11-10: Option 3, "fully own states". Owned columnar/arena storage becomes the only truth for battle records; native code that still needs them runs on operand-translating accessor clones (the proven W9 kernel technique). Purpose: performance for high entity count in the user's own legally owned game.

## Why (settled facts)

- Replay architecture is complete at 176.7 ms clean / 173.4 ms 600 s vs native 97.3 ms at 74,341 primaries.
- The remaining ~70 ms is native-order serial work no trimming wave deletes: site2 ~13, collision replay ~10, movement owner replay ~14, brain 658C50 + ordered scaffolding ~25, capture windows ~5 (`waveg-design.md`, ledger `waveg_design.floor_verdict`).
- Target stays ≤48.7 ms = 2× native. Trimming-only best case is ~137 ms; without S5 (brain translation) the bound is ~117 ms.

## Program shape (from `storage-arch-options.md`)

| Stage | Mechanism | Deletes (est.) | Reversible | Gate to proceed |
|---|---|---|---|---|
| S0 measure | GetWriteWatch bench (130 MB region, dense+sparse); placement-invariance digest; VEH field census build (qualification only); `new 0x660` thread check | 0 | yes | watch+reset ≤0.5 ms/tick dense, no per-write faults; digest identical under placement shift; census complete |
| S1 = A, soldier 0x660 arenas | hook alloc site, free by range check, counted heap-refusal fallback; layouts bit-identical, native unchanged | −5 to −8 | yes | native-control A/B ≥4% faster from placement alone, else DROP A and skip to census-driven C/B |
| S2 = D, write-watch on arenas | **DEMOTED 2026-11-10: S0 bench FAILED the gate** — write-watch re-arm is write-protect faults (~375 ns/first-write/page after reset, 32× dense-write tax; dense reset query 0.99 ms). Sparse/cold families only, if ever | — | yes | ledger `s0_writewatch_bench` |
| S3 = C, sparse write-through | stop eager writes of fields with zero native readers in the stale window | −6 to −10 | ONE-WAY per field | census shows zero native stale-window readers + audit oracle zero divergence |
| S4 = B, closed families | translated-accessor column migration: collision/grid → driver 0x5C → command queue | site2 → single digits; +M2 7–9 if approved | one-way per family (keep materialize-all) | BoundaryCensus closure rows within budget AND 0 unresolved indirects, else kill (W9 precedent) |
| S5 = B, brain/658C50 | the point of no return; decides 48.7 | brain 25 + remaining site2 | rebuild-only reversal | closure criteria + parallel-determinism digest {1,3,9,32} |

Calibration honesty: W9 notify 582DD0 closure died at ≥21,479 rows / 52 unresolved indirects in one subtree; historical wave realization 15–60% of design estimate; W8 delivered −2.8 ms, W9 +2.7 ms net loss. Page-fault write detection is dead in production (1.84 M traps measured).

S0 status (2026-11-10): item 1 (GetWriteWatch bench) DONE — failed, S2 demoted. Items 2–4 (placement-invariance digest, VEH census build, `new 0x660` thread check) pending.

## Binding constraints

- SSE2-portable; counted refusal, never hidden; digests partition-invariant; no runtime fallback toggles in the ship — build-level rollback only (previous ship in `F:\NTW2\dist`).
- **Determinism contract (user, 2026-11-10):** divergence from the stock binary is allowed — stock-vs-KNTWR multiplayer will not work and that is accepted. KNTWR-vs-KNTWR multiplayer MUST work: same-build KNTWR peers must be bit-deterministic against each other. Consequences: arena/placement policy must be a pure function of simulation events (never thread timing, ASLR base, or allocation races); RNG draw order identical across peers; dirty-set usage may only skip reads, never change results; any counted refusal path must be deterministic too (a refusal on one peer = same refusal on every peer) or must not affect simulation state.
- **Equivalence bar (user, 2026-11-10):** "gut the entire battle system if you need to — just make sure they functionally behave the same if not byte for byte." Byte-for-byte equivalence with the legacy/native path is desirable but NOT required; functional behavioral equivalence is the acceptance bar. KNTWR-vs-KNTWR same-build determinism stays hard (MP contract). Differential oracles may compare behavioral summaries (orders obeyed, casualties, formation outcomes, paths within tolerance) where byte-exactness blocks a gut-and-replace step; every such relaxation is ledgered.
- Gate G for every wave: 3 battle ctests, 38 movement cases / 4,914 checks, oracles, live 300 s A/B exits 0/0, STALE-GREEN check (EXIT=0 AND " error "=0).
- 32-bit VA budget: new state ≤48 MB; every wave reports arena/external reserved bytes.
- Parked safety items stay open and block any readiness claim: startup 348/2 RED, closed-LIVE view-lifetime root, callback reentry, menu E1A2D0. No wave may widen them.
- Reuse existing code where there is no performance overhead; root alone builds/tests/runs the game.

## Pending inputs (to be merged when scouts land)

- `storage-inventory.md` — record families, layouts, allocators, lifetimes, link graph, "easiest to own first" ranking. → fixes S1 family scope and S4 ordering.
- `boundary-census.md` — per-family toucher counts, % in 55,985 clone rows, indirect density, choke points. → go/kill numbers for S4/S5; may replace S1's family choice if soldier 0x660 boundary is scarier than assumed.

## First implementation wave (S0) — ready to start once charter is ratified

1. `GetWriteWatch` micro-bench in a 32-bit process, 130 MB `MEM_RESERVE|MEM_WRITE_WATCH` region, dense (32k pages) and sparse dirty; measure watch+reset per tick cadence.
2. Placement-invariance probe: same replay, arena base shifted, compare canonical tick digests.
3. VEH field-level census build (qualification binary only, never shipped) for exact reader/writer EIP sets per family; closes pose-writer audit gaps (c1/c2 = 0).
4. Thread check: does `new 0x660` run only on the sim thread (TLS arena hazard).
