# Deterministic parallel simulation: scheduling, ordering, and numeric reproducibility

Research date: 2026-11-09. Scope: a replacement battle simulation for KNTWR, targeting 80,000+ entities, at most 48.7 ms/tick on eight workers, inside a 32-bit native process. These are assignment targets, not results established by this research. No KNTWR code was changed, built, or benchmarked.

**Evidence notation:** engine behavior and historical measurements below cite primary sources. **[INFERENCE: KNTWR proposal]** marks a derived design recommendation, not something measured in KNTWR or necessarily implemented by the cited engine. Numeric examples identified as calculations are arithmetic examples, not benchmarks.

## 1. Main conclusion and the determinism contract

The useful distinction is **deterministic simulation order versus deterministic physical execution order**. Independent jobs need not run on the same cores or finish in the same order. Their observable writes, interaction order, reductions, allocation decisions, and committed commands must be independent of those scheduling choices. Box2D achieves multithreaded ordering using creation order and worker-local bitsets; Rapier explicitly separates scene-dependent solver layout from actual pool size. Neither requires replaying a recorded OS thread schedule. [B2D][b2d] [B2DOC][b2doc] [RAPIER-STAGE][rapier-stage]

**[INFERENCE: KNTWR proposal]** Define the promise as:

> Given identical authoritative initial-state bits, tick-indexed inputs, simulation binary, settings, and numeric profile, every committed tick produces identical authoritative state and ordered events, regardless of which of the available workers executes each logical task.

The numeric profile includes the selected instruction path, math implementation, FP controls, and reduction topology. This is deliberately **not** a promise of stock-engine equivalence, cross-build compatibility, or arbitrary cross-machine replay. Microsoft documents CPU- and runtime-dependent math-library results even when source expressions are unchanged; Jolt separately distinguishes same-binary determinism from its optional stronger cross-platform mode. [MS-CRT][ms-crt] [JOLT][jolt]

Three properties must be established separately:

1. **Memory correctness:** no conflicting unsynchronized accesses; phases publish completed data correctly. C++ acquire/release and sequential consistency address ordering constraints, not a unique replay schedule. [CPP][cpp]
2. **Semantic ordering:** stable identities, input order, pair order, tie-breaking, structural changes, and event multiplicity. A race-free atomic append can still produce nondeterministic contact order. [B2D][b2d] [UNITY-ECB][unity-ecb]
3. **Numeric reproducibility:** fixed operand grouping, compiler behavior, FP environment, and math-library paths. IEEE-compliant individual additions are not associative. [NVIDIA][nvidia] [INTEL][intel] [MS-FP][ms-fp]

## 2. What lockstep RTS experience actually establishes

### Age of Empires and AoE2: exact inputs, not replicated positions

Bettner and Terrano's GDC 2001 paper describes AoE I/II. Its historical targets were **eight players**, a **16 MB Pentium 90**, a **28.8 modem**, and **15 fps**. Genie was explicitly single-threaded. Their calculation suggested transmitting even a small unit-state record would cap the game at about **250 moving units**, motivating identical local simulations driven by commands. The title *1500 Archers* is not an 80k-entity timing benchmark or evidence of a parallel scheduler. [AOE, pp. 1–2][aoe]

Commands issued on communications turn 1000 were scheduled for 1002. Communications turns were typically **200 ms**, but were distinct from rendering/simulation frames and adjusted by speed control. UDP packets carried execution-turn and sequence information. **Do not copy 200 ms as an alleged fixed AoE physics timestep.** The transferable mechanism is an unambiguous future execution point and identical ordered inputs. [AOE, pp. 3–5][aoe]

The authors synchronized seeds but also required the **same number of RNG calls**. Local free time, special hardware, or different settings could not select authoritative code paths. Cosmetic random terrain sounds were a hazard to simulation RNG consumption. They checksummed world state, objects, pathfinding, targeting, and other subsystems; tiny initial differences could appear much later as different food amounts. They describe **50 MB** message traces and object dumps, but do not specify a production checksum interval. [AOE, pp. 5–8][aoe]

AoE2 recorded games became portable deterministic bug reproductions. The paper's later RTS3 tooling discussion describes subsystem/code/data synchronization instrumentation rather than relying solely on a final whole-world checksum. [AOE, pp. 8–9 and “New Features and Better Tools”][aoe]

### Factorio: scale, diagnostics, and a concrete core-count failure

Factorio's developers describe lockstep supporting **hundreds of thousands of active entities** with player keyboard inputs costing only **a few hundred bytes/second**. This is a networking-scale claim, not a combat workload benchmark with disclosed tick time or hardware. Their latency-hiding design retained an authoritative simulation and rebuilt a separate latency state from it **every tick**, reapplying pending local inputs. Presentation prediction therefore did not authorize changing the authoritative order of actions. [F76][f76] [F83][f83]

Particularly relevant failures and diagnostic methods:

- **First divergent tick:** a special mode computed a whole-map CRC and wrote a human-tagged map **every tick**; replay computed corresponding CRCs. At the first mismatch, two same-tick dumps typically differed by only one variable. The combined saving/checking cost reduced speed to “at most units of FPS.” This is an expensive diagnostic configuration, not evidence of release-mode cadence or cheap whole-world serialization. [F47][f47]
- **Cross-platform test matrix:** in 2016 Wube reported **800 integration tests**, including CRCs for **all steps** compared between platforms/build types. Remaining 32/64-bit mismatches contributed to disabling 32-bit multiplayer in **0.14.10** and ending 32-bit releases in **0.15**. This is a warning about an extra determinism domain, not proof Win32 determinism is impossible. [F158][f158]
- **Save/load can change behavior without obvious value corruption:** a Lua serializer's `nil` placeholder removed keys, changing iteration order during cyclic-reference fix-up. Changing the placeholder to `0` preserved ordering. A separately reported unit-group speed cache was not saved and was recomputed from a member temporarily slowed by terrain, causing divergent behavior after loading. Ordering metadata and behavior-affecting caches belong in the replay-state analysis. [F340][f340]
- **Worker count can change semantics years after shipping:** a map-generation bug introduced on **2017-07-22**, described in 2024, required chunk-generation callbacks, tile changes, forced immediate generation, and computers with different core counts. Pretending a development machine had fewer cores reproduced it locally. The post announces a 2.0 fix but does **not** reveal its scheduling algorithm. [F415][f415]

### StarCraft II: verified API evidence, not invented scheduler internals

Blizzard's official protocol exposes `RequestCreateGame.random_seed`, `RequestStep.count`, executed `Action.game_loop`, and in-memory `quick_save`/`quick_load`. Its multiplayer stepping comment requires synchronized stepping while allowing different step sizes. These are concrete facilities for controlled simulation/reproduction; `Action.game_loop` describes when an observed action **was executed**, not a general promise that clients may arbitrarily assign future execution times. The protocol does not disclose SC2's internal parallel scheduler or state-hash cadence. [SC2-API][sc2-api]

The official GDC listing for Dominic Filion's 2010 *Designing for Performance, Scalability & Reliability: StarCraft II's Approach* was located. The player/recording existed, but no verified transcript or slide deck was obtained; this report attributes no technical implementation claims to untranscribed talk content. The AoE2 claims above come from the accessible original AoE I/II paper, not an unverified separate talk. [SC2-GDC][sc2-gdc]

## 3. Concrete mechanisms from parallel engines

### 3.1 Stable identity and canonical mutation order

Box2D documents multithreaded simulation order based on **body, shape, and joint creation order**, including deterministic event ordering. Its author warns that destroying/recreating everything in an existing world can differ from creating a fresh world because pooled free lists affect ordering. Rapier likewise requires identical object addition/removal order. [B2DOC][b2doc] [B2D][b2d] [RAPIER][rapier]

Unity Entities' command buffer addresses a related boundary: parallel recording order is scheduling-dependent, but playback can be deterministic if supplied **sort keys independent of scheduling**. Larger keys play later; `ChunkIndexInQuery` is its documented example. Playback is normally single-threaded; manually completing jobs to play immediately adds a synchronization point. This is an ordering guarantee for command playback, not a guarantee that every DOTS world is deterministic. [UNITY-ECB][unity-ecb]

**[INFERENCE: KNTWR proposal]** Use stable logical entity IDs, an explicit ID-reuse/generation policy, and a total mutation key such as `(tick, phase, issuer_id, issuer_sequence, local_ordinal)`. Each logical chunk emits into private/preassigned output storage; merge by that key before native commit. Sorting only by phase or worker ID leaves ties or pool layout as accidental semantics. Target selection similarly needs `(score, stable_target_id)` rather than “first visited”; define handling of non-finite scores rather than letting an incomplete float comparison choose a winner. Jolt specifically warns about equal-element heap order, platform-dependent sorting/hashing, and platform math functions. [UNITY-ECB][unity-ecb] [JOLT][jolt]

### 3.2 Commutative membership reduction: local bitsets, OR, ordered scan

Box2D's author describes each worker setting bits in its own bit array, followed by OR into a global array and deterministic enumeration of its set bits. Its `b2InPlaceUnion` source performs `setA->bits[i] |= setB->bits[i]`. This makes a useful distinction: producer completion order can vary because **set membership** has an order-independent merge, while downstream iteration is canonical. [B2D][b2d] [B2-BITSET][b2-bitset]

**Calculation:** 80,000 bits = **10,000 bytes** per worker; eight workers require **80,000 bytes** before capacity/alignment overhead. This is attractive for dirty, wake, death, or recomputation membership. It is **not** a representation for multiple hits on the same soldier, ordered commands, event payloads, or floating-point force accumulation: OR intentionally discards duplicate membership. [B2D][b2d]

### 3.3 Atomic scheduling can be safe; atomic semantic ordering is not

Catto's example uses atomic increment to give contacts unique output slots. It avoids a data race but gives contacts a scheduling-dependent order: “The atomic increment does not prevent randomness, it just prevents a data race.” C++ `seq_cst` supplies a total order subject to language constraints, but does not select the same interleaving across independent runs. Upgrading every atomic to `seq_cst` is therefore not a determinism fix. [B2D][b2d] [CPP][cpp]

Jolt demonstrates a constructive use of atomics: its island builder always links the **higher root to the lower root**, uses atomic operations for convergence, then enumerates bodies and constraints canonically. Connected-component membership can consequently be independent of the winning CAS. That alone does not determine the order of later solver interactions. [JOLT-ISLAND][jolt-island]

**[INFERENCE: KNTWR proposal]** Allow atomic claiming of a predetermined logical chunk or output range. Do not let the claim ticket become an entity ID, RNG stream index, append order, winner selection, or FP reduction position. For event lists, use counts → prefix offsets in chunk-ID order → private fill, or merge explicitly keyed records. Both approaches separate physical completion from semantic order. [B2D][b2d] [JOLT-ISLAND][jolt-island] [UNITY-ECB][unity-ecb]

### 3.4 Disjoint-write interaction stages and fixed semantic layout

Rapier's pinned staged-solver source states that contacts are colored so same-color constraints touch **pairwise-disjoint bodies**. Results depend on coloring, not batch distribution. Its unusually explicit constant is:

```rust
const LAYOUT_REF_WORKERS: usize = 8;
```

The accompanying explanation says the split must depend on the **scene alone**, never actual pool size: moving a color to serial overflow changes Gauss–Seidel order and hence results. In contrast, scheduler batch size may use actual worker count because it does not change that semantic layout. The inspected implementation has `BODY_BATCH = 256`, `CHUNK_BATCH = 8`, and `JOINT_BATCH = 16`; these are source-specific tuning values, not recommended KNTWR defaults. [RAPIER-STAGE][rapier-stage]

Rapier's stage synchronization permits stealing and advances after completion of all **work units**, with stage-tagged claims and release/acquire publication. This is stronger than “each worker visited the barrier”: work issued by one worker may finish on another. Its packed 64-bit atomic machinery is an implementation example, not proof such atomics are free or lock-free in KNTWR's Win32 target. [RAPIER-SYNC][rapier-sync]

**[INFERENCE: KNTWR proposal]** For two-body updates, choose one explicit semantic model:

- **Gather model:** read an immutable phase snapshot, produce per-pair contributions, then each entity gathers its contributions in canonical pair/source order and writes only its own next state.
- **Colored in-place model:** build coloring from canonical input, execute colors in fixed order, parallelize only disjoint-body interactions within one color, and process overflow in fixed order.

Eight spatial regions alone do not prove disjoint writes at their boundaries. Switching from serial, immediately visible updates to snapshot/Jacobi-style updates changes what neighbors observe; it is not automatically bit-equivalent to a serial Gauss–Seidel stock loop. Box2D's island discussion and Rapier's overflow warning explicitly show order sensitivity in iterative solvers. The chosen model needs its own behavioral validation, separate from demonstrating deterministic replay. [B2-ISLAND][b2-island] [RAPIER-STAGE][rapier-stage]

### 3.5 Logical chunks, not worker-local arithmetic identities

IEEE addition is nonassociative. A fixed serial sum, a fixed tree, and an FMA-based dot product can each be reproducible while disagreeing with one another. Changing parallel partitions changes parentheses. Summing “worker 0 total, then worker 1 total” does not solve this if worker membership changes through stealing or core count. [NVIDIA, §§2.2–3.2, 5.3][nvidia]

**[INFERENCE: KNTWR proposal]** Give every reduction a versioned logical decomposition: fixed entity/source order inside each block, fixed block IDs, and a fixed merge tree over block IDs. A worker may steal block 23, but block 23 retains the same input sequence and arithmetic. A fixed tree need not reproduce the old serial sum; it establishes the new simulation's stable arithmetic contract. SIMD reductions must preserve that logical tree, rather than silently changing grouping with SIMD width. [NVIDIA][nvidia] [RAPIER-STAGE][rapier-stage]

Where order independence is truly required, Demmel, Ahrens, and Nguyen describe reproducible accumulation using **six FP words**, **7n additions**, and one pass or one parallel reduction. Their **4096-element double dot product** was **4× slower than MKL** on an **i7-2600 at 3.4 GHz with 256 KB L2**. These are historical paper measurements, not KNTWR predictions. A fixed logical tree is the simpler option when only stable grouping is required; a reproducible accumulator solves a stronger, more expensive problem. [REPRO][repro]

## 4. A deterministic per-tick agent-update recipe

**[INFERENCE: KNTWR proposal]** The following is a semantic scheduling graph, not a claim about the current adapter implementation. It combines immutable-input phases, exclusive ownership, canonical command playback, and fixed interaction/reduction ordering from the sources above. Bulk-synchronous execution supplies the barrier/exchange model; it does not itself guarantee FP determinism. [BSP][bsp] [UNITY-ECB][unity-ecb] [RAPIER-STAGE][rapier-stage]

```text
ordered tick inputs + native boundary capture
                    |
             immutable state S[t]
                    |
        +-----------+------------+
        |                        |
  per-agent brain/intents   scene/candidate construction
  fixed logical chunks     canonical IDs/pair keys
        |                        |
        +-----------+------------+
                    |
       interaction contributions or colored solve
                    |
       per-entity fixed-order gather/integration
                    |
          next-state columns S[t+1]
                    |
   canonical structural/event/native-command commit
                    |
      authoritative state/event hashes; buffer swap
```

The dependencies are substantive: if an interaction consumes newly computed intent, it cannot start merely because its candidate pair list exists. A ready job may run anywhere; it may not observe a partially published prior phase. Completion must account for all outputs, including stolen work. [RAPIER-SYNC][rapier-sync]

**[INFERENCE: KNTWR proposal]** Practical rules for this graph:

1. Capture native inputs once at the boundary and identify their tick. Do not let individual workers sample changing stock objects, wall clocks, rendering state, or a shared native RNG during computation. The AoE paper explicitly forbids local-resource-dependent authoritative paths. [AOE][aoe]
2. Double-buffer only fields whose old values must remain observable while next values are produced. Each output entity/range has one owner; shared scratch has its own lifetime and ownership. A phase may read completed intent columns while still reading positions from `S[t]`; a whole duplicate object graph is unnecessary. [BSP][bsp] [RAPIER-STAGE][rapier-stage]
3. Define what happens to an entity that dies, wakes, changes formation, or spawns during the tick: which phase observes it and when its ID becomes live. Commit structural changes canonically; never let completion time decide. [B2DOC][b2doc] [UNITY-ECB][unity-ecb]
4. Preserve event multiplicity. A hit list needs stable event keys; a “was hit” bitset is only sufficient if the model intentionally requires membership alone. [B2D][b2d] [UNITY-ECB][unity-ecb]
5. Use a fixed iteration count, or a stopping predicate computed over canonical reductions, for authoritative iterative phases. A per-worker wall-time or completion-count budget must not determine how many interactions take effect. This follows from keeping semantic layout independent of resources. [AOE][aoe] [RAPIER-STAGE][rapier-stage]
6. Native calls that mutate stock state happen in ordered boundary commit, under an explicit FP/ABI contract. If a foreign routine's result feeds simulation, its inputs/output and behavior-affecting state are part of the replay boundary, not magically deterministic because the call was serialized. [MS-ABI][ms-abi] [MS-CRT][ms-crt]

## 5. Win32 numerical reproducibility: x87 and SSE are separate concerns

### 5.1 Why setting a single “precision flag” is insufficient

Intel specifies x87 precision-control bits **8–9** selecting **24-, 53-, or 64-bit significands**, and rounding bits **10–11**. Precision control applies to the listed arithmetic instructions, not every x87 instruction. Even at 53-bit significand precision, x87 retains a **15-bit exponent** versus SSE2 double's **11-bit exponent**. Thus `_PC_53` is not a universal x87-to-SSE equivalence switch. Agner Fog also explains extended intermediates versus SSE/SSE2 precision. [INTEL, Vol. 1 §§8.1.5.2–3, 11.4.1.3][intel] [FOG, §17.1][fog]

Current x86 MSVC defaults to SSE2; `/arch:IA32` selects x87. Microsoft nevertheless says scalar computations are **usually** SSE/AVX where available, with calling conventions able to mix the units. Assembly coprocessor floating returns use **ST(0)**, and such routines must preserve the control word and clean their x87 stack. `/arch:SSE2` therefore does not remove the need for native-boundary analysis. Modern MSVC `long double` equals `double`, not an 80-bit portable escape hatch. [MS-ARCH][ms-arch] [MS-ABI][ms-abi] [MS-CRT][ms-crt]

On x86, `__control87_2(new, mask, &x87, &sse2)` permits controlling/inspecting both environments separately. Combined `_controlfp` results can have `EM_AMBIGUOUS` if they differ. Microsoft documents `_MCW_DN` flushing control as ignored on x86; do not treat that CRT setting as proof MXCSR changed. [MS-CW][ms-cw]

### 5.2 MXCSR: choose a policy, do not inherit one accidentally

Intel's relevant MXCSR fields are: **rounding bits 13–14**, **FTZ bit 15**, **DAZ bit 6**, **exception masks 7–12**, and sticky exception flags **0–5**. FTZ changes the masked underflow response to signed zero and is ignored when underflow is unmasked. DAZ treats subnormal inputs as signed zero and suppresses their denormal-operand exception. These differ from gradual underflow and have no x87 counterpart. Reserved bits must remain zero; `FXSAVE`'s `MXCSR_MASK` identifies supported bits, with Intel specifying fallback **`0x0000FFBF`** when the saved mask is zero. [INTEL, §§10.2.3, 11.6.6][intel]

Jolt explicitly requires consistent nearest rounding, DAZ, and FTZ across threads/platforms; it does not prescribe that KNTWR should silently change its numeric semantics to flush-to-zero. [JOLT][jolt]

**[INFERENCE: KNTWR proposal]** Start with a versioned SSE2 profile: round-to-nearest-even, masked exceptions, **FTZ=0 and DAZ=0**, and explicitly handled status flags. **MXCSR `0x1F80`** is this SSE setting with clear status flags; use supported masks/named controls rather than copying arbitrary register constants. Set incidental x87 activity to nearest rounding and a documented precision policy, initially 53-bit significand, without claiming equivalence to SSE. Establish controls on **each executing worker**. Save the entering native thread's controls, apply the required environment for each side of the boundary, re-establish simulation settings after foreign calls, and restore the caller's environment on exit. Environment-changing adapters need compiler environment-access semantics. FTZ/DAZ-on may be a separately versioned profile after accuracy assessment, not an invisible optimization. [INTEL][intel] [MS-CW][ms-cw] [MS-FP][ms-fp]

### 5.3 Compiler flags are part of the replay format

| Toolchain | Primary-source behavior | KNTWR implication |
| --- | --- | --- |
| MSVC | `/fp:precise` preserves ordering/rounding but assumes the default FP environment and no runtime access/modification. `/fp:strict` supports environment access. `/fp:fast` permits result-changing reassociation and special-value changes. | **[INFERENCE]** Begin boundary-sensitive authoritative code with `/arch:SSE2 /fp:strict`; consider precise kernels only under its documented default-environment contract. [MS-FP][ms-fp] [MS-ARCH][ms-arch] |
| MSVC FMA | VS 2022 precise mode defaults to no contraction; earlier precise versions could contract. `/fp:contract` enables contractions; strict prohibits them. FMA rounds once rather than multiply/add's two roundings. | Pin compiler version and contraction policy; “precise” is not a version-independent guarantee. ISA availability and permission to contract are different settings. [MS-FP][ms-fp] |
| Clang | `-ffp-model=precise` still permits within-statement contraction; `-ffp-contract=off` disables it. Strict enables dynamic-rounding/strict-exception semantics. Denormal assumptions are separate. | **[INFERENCE]** Conservative baseline: `-ffp-model=strict -ffp-contract=off`, with an explicit compatible denormal profile. [CLANG][clang] |
| GCC | `-ffp-contract=off` disables contraction; associative math allows changed results. Fast math enables unsafe/excess-precision behavior. GCC warns `-mfpmath=sse+387` makes rounding unpredictable; `-frounding-math` is experimental, not complete protection. | **[INFERENCE]** Select the SSE path and fixed contraction/reassociation policy explicitly; do not assume one rounding flag establishes the whole contract. [GCC][gcc] |

Clang also documents target-dependent fast-math startup linkage that can alter MXCSR through `crtfastmath.o`, beyond one translation unit. This is a reason to inspect actual toolchain linkage, not a claim that every Windows Clang build uses that object. [CLANG][clang]

### 5.4 Math functions, initialization, SIMD, and engine guarantee scope

UCRT math generally approximates correctly rounded answers; most are within **±1 ULP**, with exceptions. Runtime CPU dispatch, UCRT/Windows versions, and debug/release implementations can change results. On x86 `_set_SSE2_enable` controls documented CRT alternatives, but `/Oi` compiler intrinsics can bypass that control. Strict expression evaluation does not force unrelated `sin`, `atan2`, or `pow` implementations to agree. [MS-CRT][ms-crt] [MS-SSECRT][ms-ssecrt]

Box2D uses custom sine/cosine/atan2 after observing an `atan2f` discrepancy. Rapier requires deterministic initialization math through the documented `nalgebra` traits instead of ordinary platform transcendental functions. Identical tick kernels cannot repair differing initial heading/position bits. [B2D][b2d] [RAPIER][rapier]

Important version/architecture boundaries:

- **Box2D 3.2.0:** its current documented cross-platform guarantee concerns **64-bit platforms**. The 2024 article describes compiler/architecture testing and reports no measurable performance penalty for its designed-in determinism approach; that is the author's result, not a Win32 or KNTWR speed guarantee. [B2DOC][b2doc] [B2D][b2d]
- **Jolt 5.3.0:** same-binary determinism is separate from `CROSS_PLATFORM_DETERMINISTIC`, documented as approximately **8% slower**. Its listed validation matrix explicitly includes **Windows MSVC x86 32-bit with SSE2**, alongside x64/ARM and other targets. This is directly relevant evidence that carefully implemented Win32 reproducibility is viable, not proof arbitrary native callbacks are covered. [JOLT][jolt]
- **Rapier current documentation:** `enhanced-determinism` works with parallel execution and promises identical sequential/parallel results regardless of Rayon pool count; it is not compatible with `simd8`, which is a separate determinism domain. The layout details in this report are pinned to commit `475caa3ff4646fd9a796b67d14116256f4962bc7`, not assumed true of all historical releases. [RAPIER][rapier] [RAPIER-STAGE][rapier-stage]
- **Unity Burst 1.8.31 documentation:** `FloatMode.Deterministic` is documented as implemented, using deterministic math and subnormal flushing, but **64-bit only**; it does not promise identical NaN payload bits and can be defeated by nondeterministic function pointers/intrinsics or differing precomputed inputs. Older statements that the mode is only reserved/unimplemented are not current. ECB ordering and Burst numeric guarantees are separate; neither is a drop-in solution for a Win32 injected runtime. [UNITY-BURST][unity-burst] [UNITY-ECB][unity-ecb]

## 6. Randomness independent of work scheduling

The AoE experience shows why a synchronized global seed is insufficient: changed call count or ordering changes the authoritative random stream. Random123 provides a stronger parallel mechanism: `value = CBRNGname(counter, key)`, a **stateless pure function** returning identical output for identical inputs. Its documented `Philox4x32` interface operates on four 32-bit words, avoiding a requirement to represent the application interface as one native 128-bit scalar. Pin the actual algorithm and round count. [AOE][aoe] [R123][r123]

**[INFERENCE: KNTWR proposal]** Address a draw by a collision-free, bounded encoding of `(battle_seed, tick, stable_entity_id, subsystem, local_draw_ordinal)`, allocating the key/counter fields explicitly. A rejection-sampling retry increments that entity/subsystem's ordinal, not a shared cursor; recycled IDs need generation/birth identity if streams must not repeat. Worker ID, task claim order, and rendering RNG never enter the address. A per-entity sequential generator is another possible model, but then its state and consumption are authoritative replay state. Converting raw integers to distributions must also use a versioned numeric path: a deterministic integer generator does not make a platform `log`/`sin` transform deterministic. [R123][r123] [AOE][aoe] [MS-CRT][ms-crt]

## 7. Parallel discrete-event simulation: what transfers and what does not

### Conservative synchronization: only advance into a proven safe horizon

Chandy and Misra's 1979 model uses logical processes connected like the physical system, communicating timestamped messages rather than shared variables. A process derives an output horizon from its known incoming histories and **lookahead**. In their notation, `TIN_i = min_k T_ki` and `TOUT_ij = TIN_i + L_ij(TIN_i)`. A `NULL` message communicates progress through an interval with no physical event. The proof relies on the model's predictability conditions, including positive lookahead on an arc in each cycle; arbitrary zero-lookahead mutual interaction is not automatically covered. [CM, pp. 440–445][cm]

**[INFERENCE: KNTWR proposal]** Snapshot-based phases deliberately create a safe observation horizon: no job in phase P reads another job's incomplete phase-P output. On a shared-memory eight-worker machine, a completion barrier and buffer publication are a simpler expression of that contract than implementing distributed null messages. If immediate same-phase neighbor effects are required, geographic regions do not acquire positive lookahead merely because they are far apart in an array; preserve dependencies, color disjoint interactions, or define explicit staged semantics. [CM][cm] [BSP][bsp] [RAPIER-STAGE][rapier-stage]

### Optimistic synchronization: Time Warp requires reversible state and outputs

Jefferson's *Virtual Time* defines deterministic local events and timestamped messages; only causally related events must execute in real-time causal order. Time Warp speculates. A late lower-timestamp message causes rollback, undoing intermediate effects, followed by ordered re-execution. Saved states, retained inputs, negative output-message copies, and antimessages support this. Global Virtual Time is a **commitment horizon**: events before it cannot be rolled back, allowing history reclamation and irrevocable commitment. [TW, pp. 406–407, 411–414, 417–418][tw]

The paper identifies four extra storage classes: old states, output messages, past input, and future input. Saving positions alone is not sufficient if event ordering, RNG, native allocations, callbacks, or foreign side effects also changed. Modern Jolt similarly notes that its saved physics state excludes application-modified properties that the application must restore itself. [TW, pp. 412, 418][tw] [JOLT][jolt]

**[INFERENCE: KNTWR proposal]** Do not start by adding Time Warp to a densely interacting battle with limited 32-bit address space and opaque stock/native side effects. Bulk-synchronous phases are the lower-risk baseline because they avoid speculative world history and anti-events. Optimism becomes a candidate only for a demonstrably separable subsystem with complete reversible state, bounded rollback storage, and delayed irreversible output; no source here establishes it will accelerate KNTWR. [TW][tw] [CM][cm]

## 8. Verifying determinism and locating the first divergence

### What real engines check

- Box2D's 2024 **Falling Hinges** example checked sleep step **310** and transform hash **`0x5e70e5fe`**. These are historical version-specific goldens. Its current tests sweep repeated worker counts, use built-in scheduler counts **2/4/6/8**, and compare width-4/native SIMD state hashes **each tick for 300 steps** in the SIMD-width test. These are inspected source tests, not tests executed for this report. [B2D][b2d] [B2-TEST][b2-test]
- Jolt's sample “Check Determinism” records state, steps, rewinds, and repeats the step. Tests randomly adding/removing bodies from different threads disable it because they violate ordered mutation. [JOLT][jolt]
- Factorio's every-tick CRC/tagged-save diagnostic finds the first differing tick, while delayed network desync reports accumulate secondary differences. Its save→load→save comparison isolates serialization instability; the 2016 post distinguishes an existing test technique from announced future report improvements. [F47][f47] [F158][f158]

### Proposed KNTWR replay evidence

**[INFERENCE: KNTWR proposal]** A determinism harness should retain:

1. A replay header: simulation binary/profile identifier, settings, map/initial-state identity, selected ISA/math path, and RNG scheme/version. Record exact boundary input bits and their canonical ordering, not only player commands if native state also supplies decisions. [AOE][aoe] [MS-CRT][ms-crt]
2. Per-committed-tick state hashes and ordered-event hashes. In diagnostic mode add per-phase and logical-chunk/entity hashes so a mismatch localizes to capture, intent, candidate construction, interaction, integration, or commit. Hash a canonical serialization of explicitly defined fields and logical references, not addresses or raw structure padding. Include behavior-affecting caches, pending events, IDs/generations/free-list policy, RNG state/counters, and scheduler budget state if the model makes it authoritative. [F47][f47] [F340][f340] [B2D][b2d]
3. Replays with **1/2/4/8 workers**, repeated runs, scheduling perturbations, save/load boundaries, spawn/death churn, tied target scores, dense interaction, and native-boundary capture. These are proposed coverage cases; only the external engines' described/source test coverage has been observed here. [B2-TEST][b2-test] [F415][f415]
4. Same-build numeric-profile matrices before claiming broader replay compatibility. Compare fixed SIMD paths separately first; changing compiler/runtime/FTZ policy is a new profile until shown equivalent. Reject or diagnose non-finite authoritative data explicitly rather than silently normalizing it to hide divergence. [JOLT][jolt] [UNITY-BURST][unity-burst] [MS-CRT][ms-crt]

**Divergence bisection — [INFERENCE: KNTWR proposal], not a claimed Factorio feature:** first compare per-tick histories to identify the earliest mismatching tick. If checkpointing a long run, bisect a **prefix history digest** such as `D[t] = H(D[t-1], tick, state_hash[t], event_hash[t])`, then replay the narrowed interval with per-phase/entity diagnostics. Equality of just the endpoint state is not a monotone “never diverged” predicate: transient divergence could reconverge. Prefix digests preserve the history distinction, subject to hash collisions. Hash equality is evidence, not a mathematical proof; finish diagnosis with same-tick field-level dumps. Keep expensive dumps near the mismatch rather than serialize the full world every production tick. [F47][f47] [F158][f158]

No current production checksum cadence for Factorio, AoE, or SC2 was verified. For KNTWR, every-tick harness hashing is a proposed acceptance tool; the cost and any always-on production cadence require measurement rather than being called free. [AOE][aoe] [F47][f47] [SC2-API][sc2-api]

## 9. Budget implications for 80k entities and eight workers

The following are **calculations from assignment targets**, not source-engine measurements:

- At 80,000 entities, **48.7 ms / 80,000 = 608.75 ns wall time/entity**. At ideal eight-way utilization this corresponds to **4.87 μs CPU time/entity**, before serial work, communication, and synchronization consume capacity.
- In the idealized unchanged-work model `T8 = S + (97 - S)/8`, reaching 48.7 ms requires **S ≤ 41.8 ms**, or at least **55.2 ms of the original 97 ms** to be perfectly parallelized. Overheads tighten the bound; an algorithmic redesign can change total work, so this is a diagnostic bound, not a prediction.
- One 4-byte scalar column for 80,000 entities is **320,000 bytes (312.5 KiB)**. A hypothetical 64-byte/entity snapshot is **5.12 MB**; double-buffering it costs **10.24 MB (9.77 MiB)**. This illustrates why immutable column views plus selective next-state columns are preferable to eight complete object copies, without asserting the current KNTWR record size.
- Eight 80k membership bitsets cost **80,000 bytes**; FP contribution/event storage instead scales with actual contributions and cannot be substituted by those bits without changing semantics. [B2D][b2d]

**[INFERENCE: KNTWR proposal]** Measure phase critical paths separately: boundary capture/commit, worker imbalance, candidate generation, fixed-order gather, coloring/overflow, and barrier time. Valiant's Multi-BSP explicitly models processor count, communication, synchronization latency, and memory capacity; dividing total CPU work by eight does not account for those costs. Preserve the semantic graph while tuning scheduler batch size, rather than changing authoritative chunk/reduction topology to chase the current core count. [BSP][bsp] [RAPIER-STAGE][rapier-stage]

## 10. Primary sources and evidence boundaries

All URLs below identify original papers, first-party engine source/docs, official compiler/hardware documentation, or original developers' posts. Mirrored PDFs retain the original authorship; mirrors are not treated as independent corroboration. Mutable `main`/current documentation was observed on the research date; the Rapier implementation and Jolt version are pinned as noted.

- **AOE:** Paul Bettner and Mark Terrano, GDC 2001, *1500 Archers on a 28.8*. [Original-author paper copy][aoe]; [original publication page](https://www.gamedeveloper.com/programming/1500-archers-on-a-28-8-network-programming-in-age-of-empires-and-beyond).
- **F76 / F83 / F47 / F158 / F340 / F415:** Wube developers' posts on lockstep scale, latency state, every-tick diagnostics, 32-bit testing, serialization/cache failures, and core-count divergence respectively. [F76][f76] [F83][f83] [F47][f47] [F158][f158] [F340][f340] [F415][f415]
- **SC2-API / SC2-GDC:** Blizzard protocol source and the official GDC talk listing; API statements are not attributed to an unverified talk transcript. [API][sc2-api] [GDC][sc2-gdc]
- **B2D / B2DOC / B2-BITSET / B2-ISLAND / B2-TEST:** Erin Catto's 2024 determinism article, current Box2D 3.2.0 simulation documentation, bitset source, 2023 simulation-islands article, and current determinism test source. [Article][b2d] [Docs][b2doc] [Bitsets][b2-bitset] [Islands][b2-island] [Tests][b2-test]
- **RAPIER / RAPIER-STAGE / RAPIER-SYNC:** current Rapier determinism guide and solver/stage synchronization pinned at commit `475caa3ff4646fd9a796b67d14116256f4962bc7`. [Guide][rapier] [Solver][rapier-stage] [Synchronization][rapier-sync]
- **JOLT / JOLT-ISLAND:** Jolt 5.3.0 determinism/rollback documentation and island-builder source. [Docs][jolt] [Source][jolt-island]
- **UNITY-ECB / UNITY-BURST:** Unity Entities 1.0.16 deterministic playback and Burst 1.8.31 FP-mode documentation. [ECB][unity-ecb] [Burst][unity-burst]
- **INTEL / FOG:** Intel SDM Vol. 1, September 2026, relevant chapters 8, 10, 11; Agner Fog's *Optimizing subroutines in assembly language*, §17.1. [Intel][intel] [Agner Fog][fog]
- **MS-ARCH / MS-ABI / MS-CW / MS-FP / MS-CRT / MS-SSECRT:** Microsoft official x86 ISA selection, x87 calling convention, control APIs, FP compiler semantics, UCRT math behavior, and CRT SSE2 dispatch documentation. [Architecture][ms-arch] [ABI][ms-abi] [Control][ms-cw] [FP][ms-fp] [Math][ms-crt] [SSE2 CRT][ms-ssecrt]
- **CLANG / GCC / NVIDIA:** official Clang and GCC compiler manuals; Whitehead and Fit-Florea's NVIDIA floating-point white paper. Historical statements in the white paper about CPUs lacking FMA are obsolete and are not relied upon. [Clang][clang] [GCC][gcc] [White paper][nvidia]
- **REPRO:** Demmel, Ahrens, and Nguyen, *Efficient Reproducible Floating Point Summation and BLAS*, UCB/EECS-2016-121, 2016. [Report and abstract][repro]
- **R123:** Salmon et al.'s Random123 authors' documentation for the counter-based generators introduced in *Parallel Random Numbers: As Easy as 1, 2, 3*, SC11. [API contract][r123]
- **CPP:** C++ working draft, `[atomics.order]`, including acquire/release, the SC total order, and RMW modification order. [Draft][cpp]
- **CM:** K. M. Chandy and Jayadev Misra, *Distributed Simulation: A Case Study in Design and Verification of Distributed Programs*, IEEE TSE SE-5(5), 1979, pp. 440–452, DOI `10.1109/TSE.1979.230182`. [Author-hosted scan][cm]. Relevant scanned pages were read directly; automatic PDF text extraction was incomplete.
- **TW:** David R. Jefferson, *Virtual Time*, ACM TOPLAS 7(3), 1985, pp. 404–425. [Original paper copy][tw]. The paper's text was extracted locally after the web extractor returned incomplete text.
- **BSP:** Leslie G. Valiant, *A Bridging Model for Multi-Core Computing*, 2010 preprint, particularly pp. 3, 6–10. [Author-hosted paper][bsp]

[aoe]: https://www.gamedevs.org/uploads/1500-archers-age-of-empires-network-programming.pdf
[f76]: https://www.factorio.com/blog/post/fff-76
[f83]: https://www.factorio.com/blog/post/fff-83
[f47]: https://factorio.com/blog/post/fff-47
[f158]: https://www.factorio.com/blog/post/fff-158
[f340]: https://factorio.com/blog/post/fff-340
[f415]: https://factorio.com/blog/post/fff-415
[sc2-api]: https://github.com/Blizzard/s2client-proto/blob/master/s2clientprotocol/sc2api.proto
[sc2-gdc]: https://www.gdcvault.com/play/1012369/Designing-for-Performance-Scalability-Reliability
[b2d]: https://box2d.org/posts/2024/08/determinism/
[b2doc]: https://box2d.org/documentation/md_simulation.html
[b2-bitset]: https://github.com/erincatto/box2d/blob/main/src/bitset.c
[b2-island]: https://box2d.org/posts/2023/10/simulation-islands/
[b2-test]: https://github.com/erincatto/box2d/blob/main/test/test_determinism.c
[rapier]: https://rapier.rs/docs/user_guides/rust/determinism/
[rapier-stage]: https://github.com/dimforge/rapier/blob/475caa3ff4646fd9a796b67d14116256f4962bc7/src/dynamics/solver/staged_island_solver/mod.rs
[rapier-sync]: https://github.com/dimforge/rapier/blob/475caa3ff4646fd9a796b67d14116256f4962bc7/src/dynamics/solver/staged_island_solver/sync.rs
[jolt]: https://jrouwe.github.io/JoltPhysicsDocs/5.3.0/index.html#deterministic-simulation
[jolt-island]: https://github.com/jrouwe/JoltPhysics/blob/v5.3.0/Jolt/Physics/IslandBuilder.cpp
[unity-ecb]: https://docs.unity3d.com/Packages/com.unity.entities@1.0/manual/systems-entity-command-buffer-playback.html
[unity-burst]: https://docs.unity3d.com/Packages/com.unity.burst@1.8/manual/compilation-burstcompile.html
[intel]: https://cdrdv2-public.intel.com/929351/253665-093-sdm-vol-1.pdf
[fog]: https://www.agner.org/optimize/optimizing_assembly.pdf
[ms-arch]: https://learn.microsoft.com/en-us/cpp/build/reference/arch-x86?view=msvc-170
[ms-abi]: https://learn.microsoft.com/en-us/cpp/cpp/floating-point-coprocessor-and-calling-conventions?view=msvc-170
[ms-cw]: https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/control87-controlfp-control87-2?view=msvc-170
[ms-fp]: https://learn.microsoft.com/en-us/cpp/build/reference/fp-specify-floating-point-behavior?view=msvc-170
[ms-crt]: https://learn.microsoft.com/en-us/cpp/c-runtime-library/floating-point-support?view=msvc-170
[ms-ssecrt]: https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/set-sse2-enable?view=msvc-170
[clang]: https://clang.llvm.org/docs/UsersManual.html#controlling-floating-point-behavior
[gcc]: https://gcc.gnu.org/onlinedocs/gcc/Optimize-Options.html#index-ffp-contract
[nvidia]: https://docs.nvidia.com/cuda/floating-point/index.html
[repro]: https://www2.eecs.berkeley.edu/Pubs/TechRpts/2016/EECS-2016-121.html
[r123]: https://random123.com/releases/1.08/docs/CBRNG.html
[cpp]: https://eel.is/c++draft/atomics.order
[cm]: https://www.cs.utexas.edu/~misra/scannedPdf.dir/DistrSimulation.pdf
[tw]: https://worrydream.com/refs/Jefferson_1985_-_Virtual_Time.pdf
[bsp]: https://people.seas.harvard.edu/~valiant/bridging-2010.pdf

## 11. Transferable to KNTWR

All choices in this table are **[INFERENCE: KNTWR proposal]**, grounded in the linked mechanisms, not implemented or benchmarked results.

| Mechanism | 32-bit/address-space fit | Deterministic replay / eight-worker rule | Native interop boundary |
| --- | --- | --- | --- |
| Immutable phase inputs + exclusive next-state writes | Double-buffer required columns, not eight object worlds; example 64-byte snapshot pair is 9.77 MiB at 80k | Fixed dependency graph; workers may steal logical chunks without changing observations | Capture once, publish coherent values; ordered commit after all producers finish. [BSP][bsp] [RAPIER-STAGE][rapier-stage] |
| Stable IDs + canonically keyed commands | Compact logical references avoid authoritative pointer order | ID reuse, spawn/death, target ties, and event multiplicity independent of completion time | Allocate/recycle native objects and emit callbacks in canonical order. [B2DOC][b2doc] [UNITY-ECB][unity-ecb] |
| Per-lane membership bitsets + OR + ascending scan | Eight 80k sets cost 80,000 bytes before overhead | Merge is commutative; subsequent enumeration is fixed; not a replacement for FP sums or hit lists | Resolve dirty/wake/death membership before native mutation. [B2D][b2d] |
| Canonical pair stream + deterministic gather, or fixed coloring | Store actual pair/contribution data; avoid a full entity-state copy per worker | Fixed pair order or scene-only coloring; scheduler batches may vary, semantic overflow may not | Workers do not independently mutate both native participants. [RAPIER-STAGE][rapier-stage] |
| Fixed logical-block FP reduction tree | Small block partials rather than full per-worker worlds | Block membership/tree independent of 1/2/4/8 executors and stealing; SIMD follows the same numeric contract | Commit only completed, reproducible aggregates. [NVIDIA][nvidia] [REPRO][repro] |
| Explicit SSE2/x87/MXCSR and compiler profile | Applicable to Win32; Jolt explicitly tests x86-32 SSE2 | Same rounding, contraction, denormal, ISA/math policy on all executing workers | Save/restore foreign FP controls; account for ST(0) ABI and CRT dispatch. [INTEL][intel] [MS-FP][ms-fp] [JOLT][jolt] |
| Counter-addressed authoritative RNG | 32-bit-word counter interfaces available | Draw identity belongs to tick/entity/subsystem/ordinal, never worker timing | Separate cosmetic/stock RNG; preserve or capture any foreign random decisions. [R123][r123] [AOE][aoe] |
| Every-tick replay evidence + first-divergence localization | Budget checkpoint/dump storage; do not retain speculative whole-world history by default | Compare worker-count matrix, phase hashes, and prefix histories; raw field diff at first mismatch | Include boundary input bits and behavior-affecting native/adapter state. [F47][f47] [F340][f340] [B2-TEST][b2-test] |
| Bulk-synchronous baseline rather than Time Warp | Avoid saved speculative worlds, retained messages, and antimessages in scarce VA | A tick/phase is the explicit causality horizon, not a wall-time race | Irreversible native effects occur only at committed boundaries. [CM][cm] [TW][tw] |

The architectural priority is to remove stock per-soldier serial dispatch from the authoritative hot path **without making worker scheduling a new source of game semantics**. The sources establish concrete ordering, numeric, and diagnostic mechanisms; none establishes that importing them alone meets the 48.7 ms target. That remains an end-to-end KNTWR workload measurement.
