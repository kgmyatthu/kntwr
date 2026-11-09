# Data-oriented ECS/DOD architectures for KNTWR

Research date: 2026-11-09. Primary-source research; no implementation, builds, or local performance experiments.

## Scope and evidence standard

The supplied project brief targets **80,000+ battle entities at ≤48.7 ms/tick**, versus a supplied stock baseline of **97 ms**, on an **eight-core desktop inside a 32-bit process**, with deterministic same-build/settings/input replay. These are project inputs, not measurements established by this report. Existing capture/collision/movement/brain adapters and the remaining serial soldier-dispatch bottleneck are likewise supplied context, not independently audited here.

**Conclusion:** borrow the storage, query, dependency, and deferred-commit mechanisms—not a claim that adopting an ECS library meets the deadline. Unity documents a particularly useful million-entity structural-change comparison, but no inspected source demonstrates the requested interacting battle workload, eight-worker scaling, and 32-bit memory ceiling together. The appropriate KNTWR design recommendations are explicitly marked **[INFERENCE]** below.

Versions matter: Unity layout/job examples are Entities **1.0.11**, the structural benchmark is Entities **1.4.2**, Burst semantics are **1.8.7**, EnTT source is pinned to **v4.0.0**, Bevy ECS API documentation to **0.19.1**, and Flecs documentation is its live v4.2 documentation. Historical Bevy **0.5** measurements are not measurements of 0.19.1. Source links appear beside claims; the source register precedes the final transfer section.

## 1. Memory layout: choose the transformation before the framework

### 1.1 Unity: archetypes, fixed-size chunks, and dense rows

An archetype is an exact component-type combination. Unity stores its entities in **16 KiB chunks**, with one array per component type and an entity-ID array. The same row index identifies an entity in all arrays. Removing a row fills its hole from the last row; adding/removing a component moves the entity to a different archetype. Archetypes remain allocated until the world is destroyed. Queries cache matching archetypes rather than repeatedly inspecting every entity's component set. [U1]

This is **SoA across component types**, not an automatic conversion of every component's internal fields into independent arrays. A `Position {x,y,z}` column still contains successive Position values. SIMD across entities may need separate x/y/z columns or an explicit lane-oriented tile; Unity's Unite intrinsics deck demonstrates precisely this distinction. [U1][T1]

The complete structural move is more than copying the new component: find/create the destination archetype and chunk, copy retained components, insert the new one, update the entity-location record, swap-remove the old row, repair the moved entity's location, and invalidate relevant query chunk caches. Unity says this overhead grows with the number of archetypes and queries. It recommends creating the final archetype directly and combining multiple add/removes, rather than walking entities through intermediate schemas. [U8]

**[INFERENCE]** This argues for a small number of genuinely different battle schemas, not an archetype for every animation/brain state. Independent optional tags can multiply possible component combinations: ten independent presence bits permit 1,024 combinations mathematically, though only instantiated combinations consume archetypes. Keep rapidly changing control state in values or masks unless grouping it delivers a measured benefit. This recommendation follows the migration cost above and Unity's enableable-component guidance. [U1][U4][U8]

### 1.2 EnTT: independent sparse sets, with optional aligned groups

EnTT stores each component type in an independent sparse-set pool: an entity-to-packed-position mapping plus packed entity/component storage. In v4.0.0 the defaults are **4,096 elements per sparse page** and **1,024 elements per packed payload page**; these are element counts, not byte sizes. Payload is paged: `raw()` provides page pointers, not a single guaranteed contiguous array covering the entire pool. [E1][E2][E3]

A multi-component view normally drives iteration from the smallest participating pool and tests membership in the others; `use<T>()` can select another driver. Full-owning groups align a matching prefix across their owned pools, removing entity-to-component lookups for that owned payload. Partial-owning groups still look up observed components. Non-owning groups keep an additional matching-entity set without rearranging the pools. Alignment is maintained as membership changes, so group choices constrain ownership and sorting and move work into structural updates. [E1]

Default movable-payload removal is **swap-and-pop**. Paged growth can preserve existing addresses, but deleting one element can move another into its slot. `in_place_delete = true` uses tombstones and preserves surviving addresses; views skip the holes. Compaction and sorting can relocate elements. The source disallows in-place deletion for **owned group pools**; that is not a blanket ban on all non-owning groups. [E1][E4]

**[INFERENCE]** Sparse sets suit infrequent optional battle components without copying an entity's common payload on every membership change. They do not eliminate join cost in the hot multi-component soldier loop. An aligned group can buy iteration locality, but KNTWR would still need explicit stable IDs and a canonical simulation order independent of packed row order. [E1]

### 1.3 Bevy: hybrid storage; archetype is not synonymous with table

Bevy assigns an archetype to each exact component combination, but archetypes differing only in **SparseSet** components share the same table. Adding/removing such a component changes archetype membership without moving the table-stored payload to a different table. Empty archetypes and tables persist until world destruction. Tables are column-oriented across component types. [B1][B2][B3]

Queries cache fetch/filter and archetype/table matching state. Eligible dense queries iterate tables; other queries iterate archetypes. Ordinary iteration promises matching entities, **not a deterministic ordering**; parallel iteration also does not specify worker assignment. `iter_many` can follow an explicitly supplied entity-list order. [B4]

**[INFERENCE]** The useful hybrid idea is to separate *logical membership* from *physical placement*: hot position/velocity/intent columns can stay put while rare capabilities or transient participation change elsewhere. Nevertheless, sparse storage does not mean there are no archetype metadata, membership, or query-maintenance costs. [B1][B3][B4]

### 1.4 Flecs: normal tables, sparse payload, nonfragmenting membership, toggles

Flecs normally groups identical component combinations into archetype tables with component columns. Cached queries hold matching **tables**, saving repeated table matching but not the actual entity processing. Caches cost initialization, memory, and table-lifecycle maintenance. `Auto` allows mixed cached/uncached terms; `All` requires every term to be cacheable. [F1]

Three distinct traits must not be conflated:

| Flecs mechanism | What it changes | What it does not imply |
|---|---|---|
| `Sparse` | Payload lives outside tables; component pointers remain stable across entity table moves. | Adding/removing the component still changes archetype. |
| `DontFragment` | Uses sparse storage without fragmenting tables for that component's membership. | Sparse access becomes a dense, automatically vectorizable join. |
| `CanToggle` | An existing component can be disabled/enabled with a bitset without moving tables. | The component was physically removed, or filtering is free. |

Flecs explicitly notes additional query-evaluation overhead for toggleable components, even when they have not toggled. A toggle also does not add a component that was never present. [F2]

### 1.5 Bitsquid and Fabian: a specialized component manager can be enough

Niklas Frykholm's Bitsquid design makes entities compact integer handles rather than heap-allocated game objects. Independent component managers own data and update whole collections. Its illustrative PointMass manager allocates one slab split into entity/mass/position/velocity/acceleration arrays, rather than allocating each array separately or storing a heap object per point mass. An entity-to-instance map resolves a handle once; hot processing then uses the dense instance index. Swap-last removal repairs that map. The author explicitly says PointMass is a fictitious example and that AoS versus SoA depends on the actual processing workload. [D1][D2]

Richard Fabian's *Data-Oriented Design* similarly organizes homogeneous data by the transformations being performed. His existential-processing discussion replaces repeated per-object type/validity dispatch with collections known to require a particular operation. His optimization chapter uses table processing, sorted joins, and batched event data rather than immediately invoking arbitrary callbacks for each object. These are mechanisms, not a mandate to remove essential gameplay conditionals or import a general-purpose ECS. [D3][D4]

**[INFERENCE]** For KNTWR's mostly homogeneous soldier population, a small battle-specific column store plus explicit stage kernels may be simpler than a fully dynamic ECS. Preserve specialized sparse stores for genuinely rare data and separate processing lists for expensive state-specific behavior; choose them using actual access frequency and churn, not an ideological “SoA everywhere” rule. [D2][D3][D4]

## 2. Query iteration and change detection: three different optimizations

**Schema caching, dirty detection, and incremental work queues are not interchangeable.** Unity/Flecs/Bevy cache structural query matches; their change filters have different granularity and notification semantics; EnTT offers reactive entity collection. None automatically supplies a canonically ordered gameplay event log. [U1][U7][F1][E1][B4][B5]

| System | What marks change | Granularity / cost | Consequence |
|---|---|---|---|
| Unity Entities | Writable access updates the component change version, even if values do not change. Compare the chunk version to the consumer's `LastSystemVersion`. | Component type **per chunk**, not per entity. | A write declaration can make every entity in a chunk eligible; this is conservative invalidation, not value inequality. [U7] |
| Flecs | Structural operations, `set`, `modified`, and writable query iteration; direct reference mutation needs the appropriate notification. | Explicitly enabled cached-query/table/component counters. `out`/`inout` iteration marks tables changed unless skipped. | Use read-only terms for observers of change; unnotified raw writes can evade detection. [F1] |
| Bevy | Addition or mutable dereference, measured since the observing system last ran; not a comparison with the old value. | `Changed<T>` scans otherwise matching entities. The docs explicitly say a million matching entities are scanned even if none changed. | It can skip expensive bodies, but it is not a dirty-entity queue with work proportional only to changed entities. [B5] |
| EnTT | `replace`, `emplace_or_replace`, or `patch` produces `on_update`; arbitrary writes through a reference do not. | Reactive storage collects/deduplicates entity IDs; subscriptions combine with OR and consumption requires clearing. | It is an affected-entity set, not an ordered history or automatic tracking of every memory write. [E1] |

Unity's chunk-job API also exposes the practical cost model: read/write component handles are acquired/cached and updated before scheduling; optional-component checks can happen once per chunk; arbitrary-entity `ComponentLookup` access is less efficient and can introduce write hazards. If enableable components are present, the loop must honor the enabled mask, for example through `ChunkEntityEnumerator`, rather than blindly processing every physical row. [U9]

Building a dense query-relative output index is not necessarily free: Unity offers an asynchronous base-entity-index calculation, which adds a prefix/index preparation pass and a dependency handle. Chunk indices can instead identify independent output regions when that layout is sufficient. [U9]

**[INFERENCE]** For battle dirty tracking, use coarse unit/chunk versions for infrequently changing configuration and derived spatial/formation metadata, and explicit stable-ID worklists when only a small minority require expensive work. Do not expect a version filter to help a position column that genuinely changes for almost every soldier each tick. Keep dirty-set membership, semantic events, and canonical event ordering separate. [U7][F1][B5][E1]

## 3. Parallel scheduling: access safety is not gameplay ordering

### 3.1 Unity's dependency handles and chunk jobs

Unity schedules dependencies from component read/write access: multiple readers can proceed, whereas writers must respect conflicting readers/writers. `SystemBase.Dependency` carries a `JobHandle`; explicitly scheduled handles must be combined/assigned appropriately. Dependencies involving separately managed `NativeArray` data are not inferred merely because component dependencies are known. [U3]

`IJobChunk.ScheduleParallel` distributes chunk work; it does not establish a stable execution order. `Run` executes immediately and completes dependencies; `Schedule` executes the chunk job sequentially on a worker. The important transferable contract is typed read/write sets plus disjoint output ownership, not one task per entity. [U9]

### 3.2 Bevy's executor and explicit semantic edges

Bevy system parameters declare resource/component access and rule out incompatible simultaneous accesses. The default execution order is explicitly parallel and nondeterministic. `before`, `after`, and `chain` impose ordering dependencies within a schedule. Thus “these systems cannot race” does not decide whether a gameplay consumer sees a producer's old or new state; that still needs the intended dependency/visibility edge. [B6][B7]

### 3.3 Flecs pipelines, staging, and workers

Flecs pipelines use declared inputs/outputs to determine **merge synchronization points** for staged changes. Structural operations during progression are staged, while direct writes through queried component arrays are immediate. A staged output not represented by the normal query needs the appropriate explicit access declaration for correct visibility. This should not be described as Bevy-style automatic concurrent execution of arbitrary independent systems. [F3]

A multithreaded Flecs system divides its matched entities among workers, each with a private staging context/command queue. The pipeline API exposes worker threads and task-thread integration with an external job system; manual staging is also available. Readonly phase transitions and merges require exclusive access. These APIs are scheduling mechanisms, not evidence of linear eight-core speedup. [F4][F5]

### 3.4 EnTT gives a graph, not a parallel runtime

EnTT's organizer infers RO/RW dependencies and builds a task graph, but its documentation explicitly states: **“The resulting tasks are not executed in any case.”** Execution belongs to the application. Its separate cooperative process scheduler is not an automatic parallel ECS executor. The registry is not generally thread-safe: independent/disjoint accesses can be arranged by the caller, but structural mutations and lazy pool creation need coordination. `ENTT_USE_ATOMIC` protects internal bookkeeping, not arbitrary simultaneous registry access. [E1][E5]

### 3.5 Dispatch granularity and false sharing

Mike Acton's CppCon slides distinguish throughput from serial latency and argue for understanding data, hardware, and actual costs before choosing abstractions. Later slides show hoisting invariant decisions, arranging similar-state data together, and the restrictions imposed by an existing ABI. Fabian discusses serialized pointer chains, avoiding repeated shared writes, and locally accumulating results before a final publication to avoid false sharing. Neither source supplies a universal best task size. [T2, slides 29–41, 132–138, 162, 169][D5]

**[INFERENCE]** Use more logical row-range tasks than workers so expensive brain states do not strand a fixed eighth of the army on one core. Keep each task's writable output disjoint; workers may steal tasks without changing logical range IDs. Local event buffers/counters and separated or suitably aligned write regions avoid shared append/counter hot spots. Canonical merge must use logical IDs, not whichever worker happened to execute a task. Benchmark task grain and cache behavior instead of treating Unity's 16 KiB chunk as a universal native-kernel optimum. [U1][U9][F4][D5]

## 4. Structural change: defer, batch, and define visibility

Unity classifies creation/destruction, component addition/removal, and shared-component value changes as structural. Ordinary component-value writes are not structural. Structural changes require synchronization and invalidate references; an entity command buffer can collect requests and consolidate their execution at a planned barrier. Enableable components avoid movement for frequent participation changes, reducing state-permutation archetypes. [U2][U4]

Unity parallel ECB recording order depends on scheduling. Playback sorts integer **sort keys** that should be independent of scheduling; `ChunkIndexInQuery` is the documented example. Playback itself is single-threaded. Explicit completion before playback introduces a barrier. This is deterministic ordering of recorded commands given appropriate keys and inputs—not a proof that arbitrary job bodies, RNG use, or numerical reductions are deterministic. [U5]

Bevy `Commands` are applied sequentially with exclusive world access at `ApplyDeferred`. Scheduling dependencies normally introduce the required deferred-application visibility points. `ParallelCommands` explicitly warns that thread-dependent order makes noncommutative operations nondeterministic. [B8][B9][B10]

Flecs stages structural commands and merges them at controlled points; direct array writes are not postponed with them. Observer ordering is explicitly undefined, as is event order across entities and `OnAdd`/`OnRemove` ordering. Default pipeline ordering uses system entity IDs, not an unconditional registration-order guarantee. [F3][F5][F6]

EnTT's ordinary structural APIs mutate immediately and signals execute inline; there is no implicit deferred commit that makes arbitrary mutation during iteration safe. Application-owned staging is therefore required if its registry is used behind parallel kernels. [E1][E6]

**[INFERENCE]** A KNTWR structural intent should contain a stable subject ID, operation kind, deterministic producer/stage ID, and local operation sequence. Merge by a defined total order; specify conflicts such as “destroy and apply damage to the same entity” in simulation semantics, not arrival order. A destruction should become visible at the designated barrier, with stock/native handles invalidated or repaired there. Do not retain raw ECS row pointers, query iterators, or native slices across a commit that can move/compact storage. [U2][U5][B10][F6][E1]

## 5. SIMD and compiler cooperation: Burst's useful lesson is the contract

Burst compiles .NET IL into optimized native code using LLVM. Its job model provides alias information: separate `NativeContainer` job members are assumed not to alias unless safety restrictions change those assumptions. This is useful only when the claimed disjointness is true. [U10][U11]

The first-party **Unite Copenhagen 2019, “Intrinsics: Low-level engine development with Burst”** deck distinguishes mathematical vectors from SIMD lanes. Its dot-product example uses one packed multiply, two shuffle/infrastructure operations, and two scalar additions to produce **one** float3 dot product. A lane-oriented layout of four independent products uses **five packed operations for four dot products**, with no scalar/shuffle infrastructure in that worked example. These are instruction-count examples, **not measured fourfold wall-clock speedups**. [T1, slides 12–19]

Fabian's particle example likewise processes four particles across SSE lanes rather than using a SIMD register merely as one particle's xyz vector. The book reports approximately **4×** improvement over both AoS and naive SoA for that example, but does not provide enough hardware/workload context there to treat it as a reproducible battle benchmark. [D4]

Floating-point optimization is a separate contract. Burst **1.8.7** documents `Strict` as the default and describes `Fast` as allowing rearrangement and lower-accuracy transformations, including fused operations. Its `Deterministic` enum option is explicitly **unsupported in that version**. The default/standard function precision is 3.5 ULP, High is 1 ULP, and some Low-precision functions have much looser bounds. None of this makes `Strict` alone a guarantee of KNTWR replay determinism. [U12]

**[INFERENCE]** Supply native kernels with contiguous range descriptors, explicit alignment, true nonaliasing where applicable, and one immutable input state / disjoint output state where dependencies require it. Preserve the chosen same-build floating-point contract; do not enable fast-math, unordered reductions, or schedule-dependent RNG just to obtain SIMD. Hoist unit-level constants and classify expensive behavior once per batch when that does not change semantics. [T1][T2][U11][U12]

## 6. What the published numbers actually establish

### 6.1 Unity: one component, one million entities

Entities **1.4.2** publishes these times. All command-buffer rows include playback. The first row **enables an already-present component**, unlike the actual additions in the other rows. [U8]

| Operation / submission strategy | Published time |
|---|---:|
| Enable existing disabled enableable component through query | **0.03 ms** |
| `EntityManager` + query, bulk addition | **3.5 ms** |
| ECB + query evaluated `AtPlayback` | **3.5 ms** |
| `EntityManager` + `NativeArray<Entity>` | **35 ms** |
| ECB + `NativeArray<Entity>` | **35 ms** |
| Parallel `IJobChunk`, array per chunk into ECB | **17 ms** |
| Parallel `IJobEntity`, individual commands into ECB | **170 ms** |

This is a powerful counterexample to “parallel submission must be faster”: the documented per-entity job/ECB route is much slower than chunk/query batching. Unity explains that query operations can act at chunk level, whereas entity-array playback performs entity lookups; input arrays ordered like storage improve locality. [U8]

The page does **not** identify CPU, worker count, component size, compiler/build settings, error bars, or a scaling curve. Therefore the numbers justify investigating batching and masks; they do not justify linearly predicting 80k battle performance or quoting an eight-core speedup. [U8]

### 6.2 Bevy: measured historical iterator improvements, bounded context

Bevy's first-party **0.5 announcement, 2021-04-06**, reports approximately **1.5–3×** faster fragmented iteration and **1.2×** faster unfragmented iteration for its then-new `for_each` path. Its nearby examples specify **27 archetypes × 20 entities** for a fragmented benchmark and **5 matched entities plus 100 unmatched archetypes** for a sparse-match benchmark. These test query matching/iterator costs, not massive interacting-agent simulation. [B11]

The same announcement describes adding/removing one 4×4 matrix component **10,000 times** on an entity with **five other 4×4 matrix components**, illustrating retained-payload movement versus sparse storage and archetype-graph transitions. Hardware/compiler details are absent beside these figures. Do not rebrand these historical results as current Bevy throughput or apply the relative speedups directly to battle ticks. [B11]

### 6.3 Megacity: a scale example, not a battle tick benchmark

Unity's 2019.1 announcement states that Megacity's Job System/Burst-capable DSPGraph powers **100,000 uniquely scattered 3D/spatial sound emitters**; it also describes subscenes converting millions of GameObjects to entities. Neither count specifies a soldier-equivalent interaction workload or per-tick timing. [T3]

Mike Acton's official **GDC 2019 “Connecting the DOTS”** abstract describes how the Megacity demo was built. Only the official abstract—not the full recording—was inspected here; no frame-time or entity benchmark is attributed to that talk. The reviewed Unite material is the actual slide deck cited above. [T4][T1]

**Evidence boundary:** entity-count slogans are not scaling curves. No inspected Flecs/EnTT source supplies a sufficiently specified workload/hardware/time result establishing this project's deadline. Architecture documentation demonstrates mechanisms, not achieved battle throughput. [F1][F4][E1]

## 7. 32-bit memory and native-boundary hazards

Unity dynamic buffers illustrate a common density trap: their default inline capacity is the element count fitting **128 bytes**. When a buffer exceeds inline capacity it moves to external storage; shrinking it does not move it back, and the reserved inline chunk space remains unused. Unity recommends zero inline capacity for highly variable buffers and immutable shared blobs for appropriate read-only data. Structural changes invalidate dynamic-buffer references. [U13]

Bitsquid's entity scheme uses **22 index bits + 8 generation bits** within its particular 30-bit handle, supporting 2²² simultaneous indices and 256 generations. Its FIFO reuse policy waits for more than 1,024 free indices, delaying repetition of an identical handle for at least 256×1,024 creation/destruction operations. Generation checking reduces stale-handle hazards; finite generation bits do not eliminate wraparound. The 30-bit choice came from Lua light-userdata pointer tagging, not a universal ECS rule. [D1]

EnTT defaults to a 32-bit entity identifier with entity/version parts, but its current v4.0.0 release requires C++20. Flecs entity IDs remain **64-bit**, including generation information, even in a 32-bit host; its CI source includes a Windows MSVC x86 test job, which indicates build intent—not a passing build observed here. Bevy entities are also 64-bit with representation not stable across releases. Standalone Bevy ECS avoids the renderer, but its default features do not enable `multi_threaded`; no Windows-i686 support guarantee was established by the inspected material. [E1][E7][F7][F8][B12][B13]

**[INFERENCE]** Do not equate process pointer width with ECS ID width, truncate library handles, or expose an implementation-specific entity/column representation in the stock ABI. Keep a stable simulation-ID-to-native-handle mapping and acquire worker slices only for a structural-stability phase. EnTT page boundaries, swap removal, Unity archetype moves, and Bevy column relocation all invalidate a naive “one permanent pointer per soldier” assumption. Allocate bounded reusable slabs/pages and shared read-only unit data rather than per-entity variable-length heap ownership, while accounting for sparse maps, metadata, queues, and temporary copies in the 32-bit address-space budget. [D1][D2][E1][E3][U2][U13][B14]

## Primary-source register

### Unity documentation

- **[U1]** [Entities 1.0: Archetypes and chunks](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/concepts-archetypes.html).
- **[U2]** [Entities 1.0: Structural changes](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/concepts-structural-changes.html).
- **[U3]** [Entities 1.0: Scheduling jobs and dependencies](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/scheduling-jobs-dependencies.html).
- **[U4]** [Entities 1.0: Enableable components](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/components-enableable-intro.html).
- **[U5]** [Entities 1.0: Entity command buffer playback](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/systems-entity-command-buffer-playback.html).
- **[U7]** [Entities 1.0: `ArchetypeChunk.DidChange`](https://docs.unity.cn/Packages/com.unity.entities@1.0/api/Unity.Entities.ArchetypeChunk.DidChange.html).
- **[U8]** [Entities 1.4: Optimize structural changes, including measured comparison](https://docs.unity.cn/Packages/com.unity.entities@1.4/manual/optimize-structural-changes.html).
- **[U9]** [Entities 1.0: Implement `IJobChunk`](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/iterating-data-ijobchunk-implement.html).
- **[U10]** [Burst 1.8 overview and official team talk links](https://docs.unity.cn/Packages/com.unity.burst@1.8/manual/index.html).
- **[U11]** [Burst 1.8: Aliasing and the Job System](https://docs.unity.cn/Packages/com.unity.burst@1.8/manual/aliasing-job-system.html).
- **[U12]** [Burst 1.8: Compilation and floating-point options](https://docs.unity.cn/Packages/com.unity.burst@1.8/manual/compilation-burstcompile.html).
- **[U13]** [Entities 1.0: Dynamic buffers](https://docs.unity.cn/Packages/com.unity.entities@1.0/manual/components-buffer-introducing.html).

### Engine/library maintainers

- **[F1]** [Flecs queries, caching, and change detection](https://www.flecs.dev/flecs/Queries.html).
- **[F2]** [Flecs component traits: Sparse, DontFragment, CanToggle](https://www.flecs.dev/flecs/ComponentTraits.html).
- **[F3]** [Flecs systems and pipelines](https://www.flecs.dev/flecs/Systems.html).
- **[F4]** [Flecs pipeline/worker API](https://www.flecs.dev/flecs/group__c__addons__pipeline.html).
- **[F5]** [Flecs staging/command API](https://www.flecs.dev/flecs/group__commands.html).
- **[F6]** [Flecs observer manual and ordering limitations](https://www.flecs.dev/flecs/ObserversManual.html).
- **[F7]** [Flecs entities/components and identifier representation](https://www.flecs.dev/flecs/EntitiesComponents.html).
- **[F8]** [Flecs official CI source](https://github.com/SanderMertens/flecs/blob/master/.github/workflows/ci.yml).
- **[E1]** [EnTT v4.0.0 entity guide: storage, views/groups, pointer stability, reactive storage, organizer, multithreading](https://github.com/skypjack/entt/blob/v4.0.0/docs/md/entity.md).
- **[E2]** [EnTT v4.0.0 configuration defaults](https://github.com/skypjack/entt/blob/v4.0.0/docs/md/config.md).
- **[E3]** [EnTT v4.0.0 payload storage source](https://github.com/skypjack/entt/blob/v4.0.0/src/entt/entity/storage.hpp).
- **[E4]** [EnTT v4.0.0 group source and ownership constraints](https://github.com/skypjack/entt/blob/v4.0.0/src/entt/entity/group.hpp).
- **[E5]** [EnTT v4.0.0 cooperative process scheduler](https://github.com/skypjack/entt/blob/v4.0.0/docs/md/process.md).
- **[E6]** [EnTT v4.0.0 registry source](https://github.com/skypjack/entt/blob/v4.0.0/src/entt/entity/registry.hpp).
- **[E7]** [EnTT v4.0.0 release](https://github.com/skypjack/entt/releases/tag/v4.0.0).
- **[B1]** [Bevy ECS 0.19.1 archetypes](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/archetype/index.html).
- **[B2]** [Bevy ECS 0.19.1 table storage](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/storage/struct.Table.html).
- **[B3]** [Bevy ECS 0.19.1 storage types](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/component/enum.StorageType.html).
- **[B4]** [Bevy ECS 0.19.1 queries and iteration guarantees](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/system/struct.Query.html).
- **[B5]** [Bevy ECS 0.19.1 `Changed<T>` semantics and scan complexity](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/query/struct.Changed.html).
- **[B6]** [Bevy ECS 0.19.1 systems](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/system/index.html).
- **[B7]** [Bevy ECS 0.19.1 explicit schedule ordering](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/schedule/trait.IntoScheduleConfigs.html).
- **[B8]** [Bevy ECS 0.19.1 `Commands`](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/system/struct.Commands.html).
- **[B9]** [Bevy ECS 0.19.1 `ApplyDeferred`](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/schedule/struct.ApplyDeferred.html).
- **[B10]** [Bevy ECS 0.19.1 `ParallelCommands` determinism warning](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/system/struct.ParallelCommands.html).
- **[B11]** [Bevy 0.5 first-party announcement and benchmarks](https://bevy.org/news/bevy-0-5/#uber-fast-for-each-query-iterators).
- **[B12]** [Bevy ECS 0.19.1 entity representation](https://docs.rs/bevy_ecs/0.19.1/bevy_ecs/entity/struct.Entity.html).
- **[B13]** [Bevy ECS 0.19.1 feature manifest](https://github.com/bevyengine/bevy/blob/v0.19.1/crates/bevy_ecs/Cargo.toml).
- **[B14]** [Bevy ECS 0.19.1 column storage source](https://github.com/bevyengine/bevy/blob/v0.19.1/crates/bevy_ecs/src/storage/table/column.rs).

### Books, engine authors, and first-party talks

- **[D1]** [Niklas Frykholm, Bitsquid: Building a Data-Oriented Entity System, Part 1](https://bitsquid.blogspot.com/2014/08/building-data-oriented-entity-system.html), 2014-08-31.
- **[D2]** [Niklas Frykholm, Bitsquid: Building a Data-Oriented Entity System, Part 2](https://bitsquid.blogspot.com/2014/09/building-data-oriented-entity-system.html), 2014-09-08.
- **[D3]** [Richard Fabian, Data-Oriented Design: Existential Processing](https://www.dataorienteddesign.com/dodbook/node4.html), free online reduced edition.
- **[D4]** [Richard Fabian, Data-Oriented Design: Optimisations](https://www.dataorienteddesign.com/dodbook/node9.html).
- **[D5]** [Richard Fabian, Data-Oriented Design: Helping the Compiler](https://www.dataorienteddesign.com/dodbook/node10.html).
- **[T1]** [Unity Technologies, Intrinsics: Low-level engine development with Burst, Unite Copenhagen 2019 slides](https://www.slideshare.net/slideshow/intrinsics-lowlevel-engine-development-with-burst/182083148); [official recording linked by Burst documentation](https://www.youtube.com/watch?v=BpwvXkoFcp8). Findings above derive from reviewed slides, not an uninspected video transcript.
- **[T2]** [Mike Acton, Data-Oriented Design and C++, CppCon 2014 original slides](https://raw.githubusercontent.com/CppCon/CppCon2014/master/Presentations/Data-Oriented%20Design%20and%20C%2B%2B/Data-Oriented%20Design%20and%20C%2B%2B%20-%20Mike%20Acton%20-%20CppCon%202014.pptx); [official CppCon recording](https://www.youtube.com/watch?v=rX0ItVEVjHc). Findings derive from slide text.
- **[T3]** [Unity Technologies, Introducing Unity 2019.1](https://unity.com/blog/engine-platform/introducing-unity-2019-1), 2019-04-16.
- **[T4]** [GDC 2019 official abstract: Connecting the DOTS: The Unity Data-Oriented Technology Stack, Mike Acton](https://www.gdcvault.com/play/1026171/Connecting-the-DOTS-The-Unity).

## Transferable to KNTWR

Everything in this section is **[INFERENCE]**, derived from the cited mechanisms and the supplied project constraints; it is not a claim about implemented code or observed timings.

### A. Recommended architecture and ownership

| Mechanism to borrow | KNTWR application | Constraint addressed / boundary |
|---|---|---|
| Bitsquid component managers; Unity dense component columns | Battle-owned narrow position/velocity/state/intent columns; stable simulation IDs separate from dense row indices. | 80k scans without per-soldier object dispatch; keep native ABI records at the boundary. [D1][D2][U1] |
| Unity enable bits; Flecs toggles; Bevy sparse/table separation | Values/masks for frequent state transitions; sparse rare capability data; only low-churn schema changes move hot rows. | Avoid archetype explosion and movement while preserving hot-array density. [U4][F2][B1][B3] |
| EnTT aligned groups and cached queries | Precompute recurring matching ranges/lists; do not join multiple sparse maps afresh in the hottest loop. | Reduce lookup/branch overhead, but account for maintenance and page boundaries. [E1][E3][F1] |
| Unity job handles; Bevy explicit dependencies | Typed per-stage read/write manifests, semantic producer→consumer edges, disjoint row-range outputs. | Eight-worker execution without confusing race freedom with deterministic semantics. [U3][U9][B6][B7] |
| ECB/staging and batch structural APIs | Reusable per-logical-range intent buffers; one defined merge/commit point; group same-operation contiguous subjects where semantics permit. | Bounded memory, fewer serial sync points, no worker-side native lifecycle calls. [U5][U8][F5][B8] |
| Change versions plus explicit worklists | Unit/chunk configuration versions for derived data; stable-ID worklists for rare expensive transitions. | Avoid scanning all entities for rare work without pretending a change filter is an incremental queue. [U7][B5][E1] |
| Lane-oriented SIMD examples | Batch independent soldiers across lanes and hoist shared unit constants; preserve nonalias and floating-point contracts. | Throughput on eight cores without silently changing replay semantics. [T1][T2][U11][U12] |
| Generation-checked IDs and bounded slice lifetimes | Resolve native objects once at capture/commit; never persist a relocatable row pointer as entity identity. | 32-bit host safety and stock/native interop. [D1][E1][U2][B14] |

A library migration is not the first required step. The common mechanisms can be implemented behind the existing boundary; replacing every soldier's stock `step()` with a call that still performs the same pointer chasing and dispatch would preserve the central bottleneck. Conversely, a specialized battle store must retain all necessary gameplay state and transitions—it is not permission to skip expensive semantics. This follows the transformation-first guidance and the supplied bottleneck description. [D3][D4][T2]

### B. A candidate dependency graph—not an asserted replacement for battle semantics

The following is a scheduling template. Actual edges must reflect the intended collision/brain/movement rules; in particular, choose explicitly whether contacts use current or predicted positions. The sources justify explicit access/visibility contracts, not this particular gameplay ordering. [U3][U9][B7]

```text
bounded native capture / input snapshot / stable-ID resolution
                           |
       structural-stable current-state columns
                           |
          +----------------+----------------+
          |                                 |
  perception / brain batches        contact-pair batches
  R: current, unit orders           R: chosen position snapshot
  W: intent, local events           W: pair contributions
          |                                 |
          |                        canonical per-entity reduction
          |                                 |
          +----------------+----------------+
                           |
                movement / state-next batches
                R: current, intent, corrections
                W: disjoint next-state rows
                           |
              canonical event + structural merge
                           |
               bounded native apply / publication
```

Use many logical ranges over eight workers, rather than binding the result order to eight worker identities. A worker can execute any ready range. Produce per-range events and pair contributions; define reduction/tie-break and RNG-consumption order by stable simulation keys. Only relax that ordering for operations proven order-independent under the chosen arithmetic. Stock callbacks, shared mutable native objects, or worker-completion order must not become hidden dependencies. [U5][B10][F6][T2]

Keep data ownership explicit: one authoritative simulation state for each replaced subsystem, a read snapshot where needed, outputs owned by one range or deterministically reduced, and bounded capture/apply at the native boundary. Do not maintain unsynchronized stock and replacement writers for the same field. This is the practical consequence of the sources' read/write and structural-lifetime contracts, not a verified claim that any existing stock function is worker-safe. [U2][U3][B6][E1]

### C. Concrete budget arithmetic

These are calculations from the supplied 80k/97 ms/48.7 ms/eight-worker inputs, **not measured ECS performance**.

- A **64-byte** battle hot payload per entity is **5,120,000 bytes ≈4.883 MiB** for 80,000 entities. Two such state planes are **≈9.766 MiB** before IDs, sparse indices, versions, contact streams, event queues, allocator overhead, and chunk slack. An additional **16-byte** column costs **≈1.221 MiB**. This demonstrates the importance of per-entity accounting; it does not establish available 32-bit virtual-address headroom.
- At an idealized **64 bytes per row**, a 16 KiB block holds at most **256 rows**, ignoring headers/alignment; 80,000 rows require at least **313 blocks**. This gives more than eight work items without per-entity jobs, but is not Unity's actual capacity for any proposed battle archetype. [U1]
- If `S` milliseconds of the supplied 97 ms remains serial and all other work scales perfectly across eight workers, with overhead `O`, then `T = S + (97-S)/8 + O = 12.125 + 0.875S + O`. Meeting 48.7 ms requires **S ≤41.8 ms when O=0**, or **S ≤36.09 ms when O=5 ms**. Equivalently, at zero overhead at least **56.91%** of the original time must become perfectly eight-way parallel. Real scaling can be worse; data-layout/algorithm improvements can also change total work. This simple model explains why a retained serial dispatch/commit loop cannot be ignored.
- A dense scalar column and a huge per-entity variable buffer have different address-space and traffic costs. Prefer shared immutable unit/weapon configuration, bounded reusable pair/event arenas, and explicit capacities over hidden high-water allocations; measure actual occupancy and overflow requirements rather than assuming that a million-entity demo fits this process. [U13][D2]

### D. Evidence needed before claiming the target

The research supports these acceptance measurements; none was run for this document. Fabian's optimization guidance explicitly favors measured budgets and tail behavior rather than average-only conclusions. [D4]

1. **End-to-end ticks:** capture, query/list preparation, job execution, worker wait, deterministic reductions, structural playback, native apply, and remaining stock work all included. Record entity/pair/state distributions and tail percentiles, not a movement-only or mean-only figure.
2. **Scaling curve:** identical 80k+ input on 1/2/4/8 workers; separate CPU work from critical-path wall time and synchronization. Include fragmented/mostly-idle and crowded/high-contact conditions; Unity's published comparison shows why task submission alone proves little. [U8]
3. **Memory:** payload bytes/entity, page/chunk utilization, metadata, sparse maps, queue peaks, high-water arenas, and actual remaining 32-bit virtual-address headroom. Do not count only the replacement's live component payload. [E2][U13]
4. **Replay:** identical build/settings/input across repeated runs with varied task completion order; compare canonical state/events each tick, including structural conflicts, IDs, deaths/spawns, tie breaks, RNG, and floating-point reductions. Default query/worker/observer ordering is not the replay contract. [U5][B4][B10][F6][U12]
5. **Boundary ownership:** prove workers operate only on owned snapshots/output slices and that native references are acquired/applied within their valid lifetime. A nominally data-oriented store does not establish thread safety of stock engine calls. [U2][E1][B14]

The strongest transferable result is therefore a **dense battle-specific data plane, explicit dependency graph, deterministic batch/event commit, and narrow native boundary**—with sparse/toggle mechanisms chosen for actual churn. Published ECS results justify those mechanisms and expose failure modes; the 48.7 ms claim must come from KNTWR's complete battle tick, not framework branding.
