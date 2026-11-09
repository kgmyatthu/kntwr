<!-- Saved verbatim by root from agent StorageInventory (respawned), 2026-11-10. Scout had no write tool; recovered from transcript. -->

The report is below, but I could not write it to `F:/NTW2/translated_code/ntw2/analysis/research/storage-inventory.md`. My toolset has no write or edit tool. Saving the text verbatim is the only step left. Everything is from static artifacts and receipts, and nothing was run. `[I]` marks inference and `[GAP]` marks unknown layout or allocator.

# KNTWR native record-family inventory (storage-ownership rewrite)

## 0. Summary and corrections to the sibling report

- **The heap is one thread-safe process heap with no per-thread arenas.**
  - `new` = `0x10D3140` → `0xFF7F20(size,[0x1462CFC])`. The heap object's vtable `0x13EDE38` has `+4 = 0xFF8350`, which is `HeapAlloc(GetProcessHeap)`, and `+8 = 0xFF7FB0`, which is `HeapFree`. Sizes are exact with no size-class pool.
  - Proof: `analysis/native-allocator-thread-init-evidence.json`, `functions` and `heapObj`. `analysis/native-per-man-memory.md` agrees.
  - Correction to `storage-arch-options.md`: it says the game heap has TLS arenas. That is false for `FF7F20`. The only multi-chunk arenas are the render pose/scene arenas (`0x4C`-byte arena objects, 1,000,008 B chunks, optional per-thread chunks).
  - Consequence: every heap record has a non-deterministic address under the process heap. Native logic is already tolerant of that, but pointer-value sensitivity is unproven.
- **Several "allocators" are embedded bump arenas inside unit/formation records.**
  - Drivers (`0x5C`), command objects (`0x34`) and the unit's `0x2C` container object never touch the heap.
  - `522DE0`, `522D70` and `522E50` are tiny leaf functions. Details are in F4, F5 and F5b.
- **The brief's "3C containers (51D2B0)" does not match the bytes.**
  - `51D2B0` is a `ret 0xC` constructor that writes `+0..+0x2A` of a **0x2C-byte** object. It is called once, at `0x53802F`. The object is placed by `522E50(0x2C, U+0x300)` at `0x53800E`.
  - `53BC70` is not an allocator or node. It is a per-tick metric computation that writes through `54E3C0`. See F11.
- **Soldier agents have effectively zero allocation churn in battle.**
  - Records are appended once at construction. Death never unlists or frees; teardown `0x520110` is the only free.
  - Receipt: `primary_highwater = primary_last = 74,341`, `secondary = 16,528`, `next_serial = 90,869`. That is exactly 74,341 + 16,528, so no serial was ever reused or created after load.
  - Sources: `native-rider-record-enumerators.md` §1; the `capacity_guards` section of `work/tmp/kntwr-samebuild-20261108-profile300-native-control/receipt.json`.
- **A provider-level allocation census already exists.**
  - `src/core/kntwr_alloc_census.h` hooks the provider vtable slots `0x13EDE3C` (alloc) and `0x13EDE40` (free) and keeps a pointer→callsite table of 4,194,304 slots.
  - It is the existing tool for closing every `[GAP]` allocator below.

Scale at 74k comes from `capacity_guards` and the native-control receipt: 74,341 primary records, 16,528 secondary, 120 units per tick, 2,289 stages, 170.17M movement occurrences, and `record_capacity` 90,880.

## 1. Family tables

Evidence tags: `PM` = `analysis/native-per-man-memory.md`; `RE` = `native-rider-record-enumerators.md`; `L64` = `native-engine-64k-limits.md`; `GR` = `native-grid-reader-closure.md` or `native-owned-grid-design.md`; `P8` = `work/tmp/kntwr-pose-writer-audit-20261109.md`; `AU` = `native-army-update-per-unit.md`; `CC` = `native-contact-response.md`; `LED` = ledger `work/tmp/kntwr-battle-census-regression-20261108.json`; `asm` = `analysis/region-*.asm`.

### F1. Soldier agent / collision record (the agent IS the record)

| Attribute | Value | Evidence |
|---|---|---|
| Size | `0x660` (1,632 B; ≈1,664 B after a 64-B LFH bucket [I]). Leaders `0x66C`/`0x670`, sub-leader `0x75C`, gun `0x69C`. | PM Per-man and Per-unit tables |
| Key offsets | `+0x28` context; `+0x2C` serial; `+0x30` active; `+0x34`/`+0x38` collision flag and kind masks; `+0x3C` exclusion serial; `+0x40` processed byte; `+0x44` team/group; `+0x48/4C/50` pose; `+0x54` extent; `+0x58` radius; `+0x64` heading; `+0xA1` mover-active; `+0xA8/AC/B0` grid node array, count, capacity; `+0xD4..DC` desired displacement; `+0xE0` turn; `+0x13C` contact byte; `+0x1F0/1F4` group mask; `+0x224` driver phase; `+0x5B8` reference agent; `+0x5EC` first-contact byte; `+0x628` crew/gun link; `+0x66C/+0x670` rider array. | RE §1; P8 A; L64 §2 |
| Allocator | `new(0x660)` at `0x51C05E` inside unit ctor `0x51B7D0`, via ctor chain `0x61CB90` ← `0x7EB3B0`… ← `0x7E4FB0` ← `0x7EB610`. Leaders at `0x530805`/`0x53086B`. Secondary record `0x66C` at `0x6BA815`; other secondary creators `0x5A7BE0`, `0x68B200`, `0x69A7B0` have unconfirmed sizes. Sub-allocs: `+0x518` rules object `0x40`/`0x3C` at `0x61D334`/`0x61D368`. | PM; L64 §2 |
| Registry append | `0x483D40` from `0x7EB610`'s tail. The serial counter `[G+0x1F0]` is shared by primary and secondary and is never recycled (`0x7EB67C`). | RE §1 |
| Lifetime | Battle-long. Death flips `+0x30`/`+0xEC` and stays listed. Only teardown `0x520110` deletes, walking `G+0x250`. | RE §1 |
| Birth/death rate | Births: none after load in the 300 s native control (see §0). Deaths per tick: **not recorded** [GAP]. Mount→rider writes: 8,377 per tick (about 11.3% of rows). `worker_inactive` ≈ 7,865 per tick. | P8 B; receipt |
| Count at 74k | 74,341 primary + 16,528 secondary. About 121 MB for primaries at 1,632 B each [I]. | `capacity_guards` |
| Intrusive links | Grid: `+0xA8` → nodes (F6). Owner/pending lists: `+4`/`+8` next/prev, `+0x10` owner, `+0x18` pending, `+0x98` mask receiver. A second membership list: `+0x178` owner, `+0x17C` next, `+0x180` prev, `+0x184` enum (0 linked, 2 unlinked), linked by `0x817010`, unlinked by `0x811BB0`. `+0x388` → a formation-sized object holding the tracker (F7). `+0x670` → riders. `+0x5B8` → reference agent. | GR §4; `native-pathfinder-subnode-leak.md` §2.4 row 9; `native_contact.cpp:433` |
| Fan-in from unowned code | Very high. 840 `[reg+4]`, 52 `[reg+0x54]` and 32 `[reg+0x58]` virtual call sites cannot be typed statically. | P8 E |
| Existing KNTWR mirror | `BattleHotSoA`/`BattleColdSoA` (`src/battle/native_battle_state.h:121-153`); `CaptureRow` (`native_battle_adapter.cpp:266-276`); identity index; `native_battle_storage.cpp`; loco `MovementWord`; `BattleNativeBinding` holds raw pointers only for lookup and publish. | state.h; blueprint §2.1 |

### F1b. Embedded behaviour nodes and holders inside the agent

| Attribute | Value | Evidence |
|---|---|---|
| Role | Per-agent embedded slots: `+0x228` holder, `+0x22C` node, `+0x2CC` and `+0x51C` holders, `+0x2C4` begin latch. | `native-driver-rewrite-scope.md` §1.2; `native-brain-kernel-closure.md` |
| Allocator | None. `0x5AA400` is a slot **recycler** that never reads its size argument, never allocates and returns H+4 (`region-unit-520000-5c0000.asm:158911-158930`). The sizes 0x30/0x24 are only constructor payload sizes. | `native-loco-node-interface.md` §5.1 |
| Churn | The reference-follow node (vtable `0x1334180`, ctor `0x61DA90`) is destroyed and rebuilt in the leader tail of `658C50`. This runs for essentially every kernel soldier every tick: 30,150 kernel soldiers in the brain census. | `native-brain-kernel-closure.md` rows 15 and 89 |
| Cross-record links | The node stores the reference pointer at `+0x1C` and reads the other soldier's pose. The engage arm writes the **target's** `+0x224` and `+0x228` (the only true cross-soldier write in the soldier step). | brain-kernel-closure row 86 |
| Mirror | `native_brain_hot_step.cpp`, `native_move_node.cpp`, `native_node.cpp`, `native_idle_node.cpp`, `native_finalizer.cpp`. | blueprint W7 |

### F2. Unit object

| Attribute | Value | Evidence |
|---|---|---|
| Size | `0xE38` (3,640 B). | PM Per-unit; `native_army_unit.h:kUnitObjectBytes` |
| Key offsets | `+0x2CC/+0x2D0` member array; `+0x1F4` attached list; `+0x300` single-slot container (F5b) and `+0x384` its pointer; `+0x398` command ring of `0x90`-byte rows (count `+0x930`, index `+0x934`); `+0x940` driver arena (F5); `+0xA40` driver rows (count `+0xA60`); `+0xA80` contact list; `+0xAA0` notification state; `+0xAB0/ACC/AD0/ADC/AE8` formation links; `+0xD68` FSM table; `+0xDAC` ability rows (stride `0x2C`, count `+0xDB8`, data `+0xDBC`); `+0xDC8/DCC` debug objects. | AU lines 41-63; `asm 537E40` |
| Allocator | `push 0xE38` at `0x531322` (alloc `0x531320`). Mounted-officer path `0x531340`. | PM |
| Lifetime and count | Battle-long, about 120 units per tick, about 0.44 MB total. | army storm census; p5 census |
| Churn | None. | — |
| Links | → members `+0x2CC` (F1), → formations (F3), → embedded F4/F5/F5b. Fan-in: army manager (site 2), planner nodes, brain and army code through `+0xADC`. | AU |
| Mirror | `src/army/native_army_unit.{h,cpp}` (Stage A/B0 shadow, `kUnitObjectBytes`); W9 bank `native_army_private.cpp` (`ObjectAt(b,f,kFormationBytes)` and U snapshots). | `native_army_unit.h` |

### F3. Formation / squad node

| Attribute | Value | Evidence |
|---|---|---|
| Size | `0x2794` (10,132 B) for infantry class `13211D8`. Other classes `0x6F0`. | PM; `native_army_unit.h:kInfantryFormationBytes/kOtherFormationBytes` |
| Key offsets | `+0x18/+0x1C` members count/data; `+0x20` command arena Q (F4); `+0x480` node T (`[T]=F`, `[F+0x484]=F+0x20`); `+0x508/+0x510` flag and backlink → U; `+0x628` layout object; `+0x62C` aggregate; `+0x6DC` pose; `+0x74C` collision tracker (F7); `+0x2788/278C/2790/2791` solve and dirty bytes. | AU lines 631-636, 819; `native_army_unit.h` B0 comment |
| Allocator | `0x548330` → `0x5136A0`, size `0x2794`. | PM |
| Lifetime and count | Battle-long. The count is **not recorded** [GAP]: at least one per unit (≥120), so at least 1.2 MB. | — |
| Churn | Low. About 0.36 R1 command builds per calm tick and 9.5 per storm tick (older stack); tick 2539 had 33. | `native-army-storm-census.md` |
| Links | `F+0x18` → members (F1); `F+0x510` → U; Q → commands (F4); tracker (F7). | AU |
| Mirror | `native_formation_*.cpp`, `native_army_solver.cpp`, `native_formation_queue.cpp` (the `581E80` port), `native_battle_formation.h`. | file listing |

### F4. Command queue (arena, rows, command objects) and unit command ring

| Attribute | Value | Evidence |
|---|---|---|
| Layout | Q = `F+0x20`, an embedded bump arena. `522D70(size, Q)` at `asm 3335-3360` pushes a `{ptr,size}` 8-byte row at `Q+0x400+8*count`. Count `Q+0x440`, used `Q+0x444`, remaining `Q+0x448`, pending `Q+0x44C`, flags `Q+0x450/451`, current index `Q+0x454`. | `asm 522D70`; AU line 631 |
| Command objects | `0x34` bytes via `522D70(0x34, Q)` at `580B1F`. Class `1324B54` with secondary `1324B98` at `+0x18`, ctor `51A3A0`. Other classes: `1323B64` (ctor `51B410`), `1325428` (`+4 = 581CA0`), `1325470` (assignment, executed by `581AE0`, built by state-enter `617510`), `1324DA0`, `13254D8`, `1321194`. | AU 631-632; `native-army-storm-census.md`; `native_army_private.cpp:200-201` |
| Capacity | The row region is 0x40 B, so at most 8 rows per formation [I]. The queue is "worker-safe" when Q is exclusive. | geometry of `522D70` |
| Allocator | No heap. Only the embedded bump (`522D70`). Free is `56D990` (truncates from the end, calls destructors). Generic class diversity remains: the destructor and persisted-class set is not exhaustive. | AU 668 |
| Unit command ring | `0x90`-byte rows at `U+0x398`, progression by `582680`. Selected command `1321CA4` is carried by about 80% of units. | AU line 73; p5 census |
| Churn | R1 builds are 0.36 per calm tick and 9.5 per storm tick. A single `57B000→555CA0` assignment solve is ≥99.4% of the slowest callback on storm ticks. | storm census |
| Fan-in | Unowned: `581E80`, `582680`, `5809D1/E6`, `580A0F`, `581EC4/EA`, `56D990`; unknown destructor classes. | stage-b-plan §5.3 |
| Mirror | `native_formation_queue.cpp` (`581E80` port); W9 bank (`ArenaAllocate/ArenaFree` 128 KiB private arena, 16-callsite whitelist); `native_army_solver.cpp` (`57B021` rewrite, assign gate). | ledger `w9p2_command_closure`; storm census |

### F5. Driver (0x5C)

| Attribute | Value | Evidence |
|---|---|---|
| Size and class | `0x5C`. Vtable `0x1323BB0`: `+4 = 582DD0` (notify), `+8 = 444B60`, `+0x10 = 461180`. Ctor `51E3B0` (store at `51E3D5`), dtor `522C00`. | ledger `w9p2_live_diag` |
| Allocator | `522DE0(0x5C, U+0x940)` called at `0x585B69`, push at `0x585B55`. It is an in-unit bump arena: row stride 8 at `U+0xA40`, count `U+0xA60`, used `U+0xA64`, remaining `U+0xA68`. | `asm 117736`, `asm 3361-3395` |
| Capacity | The data region is bounded by the row array, 0x100 B, so about 2 live drivers per unit [I]. | arena geometry |
| Live count and churn | About 115 notify events per tick: 142,460 events over 1,235 ticks, from one unregistered vtable. Total live ≈ 120 units × ≤2 [I]. | `w9p2_live_diag`, B0 words 184-191 |
| Fan-in | `581F30` rows 582050..582081 always call driver+4 (`582DD0`) when `U+A60 > 0`. The notify closure is ≥21,479 rows with 52 unresolved indirects and writes the shared manager queue `8020B0`, the container at `U+30C`, the model `+5C` counter and the `7F2680` scratch (a 240-function closure). It was killed. | ledger `w9p2_live_diag` |
| Mirror | W9 `native_army_private.cpp`. The bounded alternative is a ~108-row slice plus a `0x5C` copy-on-write. | ledger |

### F5b. Single-slot `0x2C` container object (brief's "3C containers / 51D2B0")

| Attribute | Value | Evidence |
|---|---|---|
| Size | `0x2C` (word at `+0x28`). Ctors: `51D2B0` (caller `53802F`, `ret 0xC`), `51D330` (`53803E`), `51D3A0` (`537F7C`). | `asm 154365-154410`; `asm 27560-27800` |
| Allocator | `522E50(0x2C, U+0x300)`: calls `542BB0`, sets the byte `[U+0x380]=1`, and returns the container. Reset `51D400` clears the flag. `[U+0x384]` stores the pointer. | `asm 522E50`; `537E40`/`538000` |
| Capacity, lifetime and count | One slot per unit, so 120 total. It is replaced on each `537E40`/`538000` call. | [I] |
| Fan-in | `5694D0` reads `U+0x384→+0x24` (layout `+0x10` virtual). W9 lists it as a "persistent container escape (`538000/51D2B0` at `U+30C`)". | AU line 766; `w9p2_live_diag` |
| Mirror | W9 bank, partial. | — |

### F6. Grid / spatial nodes

| Attribute | Value | Evidence |
|---|---|---|
| Node | Stride `0x1C`: `+0` type (8 = soldier), `+4` full serial, `+8` payload (`= record+0x30`), `+0xC` owner, `+0x10` prev, `+0x14` next, `+0x18` head-slot pointer. | GR §1 |
| Allocator | `0x52FB60` allocates one pool `[G+0x324]` of `Σ(record+0xB0) × 0x1C` bytes at battle start. Nodes are initialised by `7FD6F0 → 691600` (from `52FC77`/`52FCC7`). Capacity per record is `(ceil((2r+1.01)·s)+1)²` ≈ 4–9 nodes, 28× cells [I from PM]. Footprint nodes at `52FC31`. | L64 §2; PM |
| Head slots | Model `+0xA4` soft grid: 1024×1024×4 B = 4 MiB. Three 4 MiB hash grids at `0x620B95` (callers `5070E5`/`50713E`/`507197`). Model `+0xA8` env grid, `+0xC0` tree, `+0x9C` terrain and `+0xB4` path are distinct and must not be conflated. | PM; GR §1 |
| Lifetime and churn | The pool is battle-long. Relinks: 89,857,352 each of unlink-grid, unlink-owner, insert-owner and insert-grid over 2,280 stages, about 39,411 per service per stage. Writers: `7EFA80`, `811ED0`, `6E8400`, `69E680`, `811D50`, `7EFDD0`, `814950`, `7FD6F0`, `80BAC0`, `80E390`, `80E830`. | GR §2.1, §6 |
| Count at 74k | `record_capacity` 90,880; runtime `membership_capacity` 179,200. About 10–23 MB native pool if cap/record is 4–9 [I]. | receipt; PM |
| Fan-in | 31 reader entries, 23 clone edges. The closure verdict is **NO-GO**, with unresolved indirect and vtable-reached readers. | GR §0; `native-grid-reader-census.md` |
| Mirror | `loco::GridView`/`RegistryView` (`native_owned_grid.h`, `native_loco.cpp` `GridBuild`), `native_battle_spatial.cpp`, `native_relink.h`; `loco_grid_bytes` 23.9 MB. | receipt |

### F7. Collision / avoidance records and trackers

| Attribute | Value | Evidence |
|---|---|---|
| First-contact tracker | At `[agent+0x388]+0x74C`. Bitset `+0x20` (0x2000 B, u16 index); u16 vector `+0x2024` (wrapper `{…, count +8, data +0xC}`, appended by `56EE80`); 12-byte pair rows `+4/+8/+0xC` (grown via `445A50`). The only record large enough to host `+0x2024` is the `0x2794` formation, so the host object is the formation [I]. | `native_contact.cpp:433-461,491-492`; CC §2 |
| Allocator | Vector growth via the game heap (`445EB0`/`445A50`). The tracker bitset is embedded in the host. | CC §3 |
| Avoidance bitset | `model+0xC4`, 0x2004 B, allocated by `push 0x2004` at `0x507485`/`0x50749D` and freed at `0x51F403`. Indexed by the full 32-bit serial, so it overflows at serial ≥65,568. The live run has `next_serial 90,869`. | L64 table row 2; receipt |
| Avoidance queue | Appends via `0x629240` (model `+0xCC` object), allocating. | CC §3 |
| Contact byte and flags | Agent `+0x13C`, `+0x5EC`. | CC §2 |
| Contact list | `unit+0xA80`, 16-byte entries; ctor zero at `0x51D050`. Growth allocator **not found** [GAP]. | PM Per-unit |
| Per-call scratch | `0x57DC30` stack bitmap, 0x2004 B (not a record). `0x81A790` query context, 0x2004 B stack. | L64 rows 1 and 4 |
| Churn | 41.3k accepted contacts per tick at 74k (probed). Callbacks cost 5.7 ms in the old 47.9k run. | `waveg-design.md` |
| Mirror | `native_contact.cpp` (`Track`, `PredictBody`, `Replay`); `native_collision_solver.cpp` (CSR candidate path); `native_query_identity.cpp` (TLS banks keyed by serial). | CC; ledger `identity_range_index` |

### F8. Pose / render rows

| Attribute | Value | Evidence |
|---|---|---|
| Render context | `new 0x298` at `0x7105A0`, ctor `0x7159D0`. Per-agent state `count×0xF0` (`0x715E3D`) and `count×0xFC` (`0x715E67`), indexed by `[agent+0x2C]`. Item slot `0x715A23`, worklist `+0x6C`. Count = `[[[root+8]+0xB0]+0x98]`, sized for **all** registered agents, so about 44 MB at 90,880 [I]. | PM |
| Pose/palette arenas | `new 0xF4248` (1,000,008 B) at `0x79AF1B/0x79AF74`, `0x770D59`, `0x10E9E5E`. Never freed (`0x75D280` only zeroes `used`). About 4.6 KB per posed man (local pose 1,168 B, palette 3,460 B). Arena object is 0x4C bytes: unlocked bump when `+0x1C=0`. | PM; allocator evidence json |
| Scene nodes and instances | Pool `0x6D8870` with `new 0x100008` blocks; nodes `0x1CC/0x1C4/0x19C`. Instance lists `0xA4·N` and `0x88·N`. Per-man multiplicity not shown [GAP]. | PM |
| Lifetime and churn | Per-frame high-water. Posed men per frame **not bounded or recorded** [GAP]; the receipt `arena` words were all zero in the native-control run (arena flags off). | PM; receipt |
| Fan-in | Reads agent pose and serial. Pose writers W1–W10 are catalogued in P8. | P8 A |
| Mirror | `kntwr_arena_release.*` (release and trim), `native_snapshot_workers.h` (visual loop with a host provider), `native_view_lifetime.cpp`, `native_animation_pose_kernel.h`, `native_battle_presentation.cpp` (re-reads native pose after the tail). | file listing |

### F9. AI planner records

| Attribute | Value | Evidence |
|---|---|---|
| Structure | Per alliance, at most 2 per battle: side wrapper (`M+0x88`), `cmd` (`side+0xC`, about 0x720+ B), planner P (`cmd+0x2C`). P holds a tactic list `+0x28/+0x2C`, candidates `+0x74/+0x78`, node array `+0x98/+0x9C/+0xA0` (rebuilt every tick by `0x7492F0`, site 33), second list `+0xB0/+0xB4`, round-robin counter `+0xB8`. | `native-ai-planner-topology.md` §1 |
| Known sizes | Small delegate 0x28 (`0x6EA520`), composite delegate 0x44 (`0x6BA430`), observer 0x7E0 (`0x70AB70`). All via the game heap. | `native-ai-async-design.md` lines 27-29 |
| Count | About 11 nodes per alliance [I from topology §3]; 12-byte records into `0x74F430`. | topology; async-design line 34 |
| Churn | The node array is rebuilt per tick; one heavy node think per alliance per tick. Planner size and layout of nodes: **[GAP]**. | topology §3 |
| Fan-in | Planner reads both alliances' unit arrays; shares the model RNG, global walk scratch and the interest tree. | topology §5 |
| Mirror | `src/ai/kntwr_*` (async2, planner prepass/search, claim-once, `ai_census`). | file listing |

### F10. Pathfinder pools and graph (extra family, not in the brief)

| Attribute | Value | Evidence |
|---|---|---|
| Layout | pf = `[model+0xB4]`. Pool 1 `+0x170/174/178`: 0x70-byte slots, 200 per block (22,400 B), refilled by `7E1630` (callers `8021E0`/`80ED40`). Pool 2 `+0x17C/180/184` (1,000 per block) is never popped. Graph G = `pf+0x1BC`, 0x128 B; nodes `0x34`, entries `0x14`, hash rows 12 B, arena blocks `0x2808`. | `native-pathfinder-subnode-leak.md` §1; `native_path_workspace.h` |
| Allocator | The game heap through `7E1630`. Free at battle teardown by `7ECAE0`. | leak doc |
| Churn | The leak is 11.2 MiB/min. `--alloc-fix` `ReclaimTick` reclaimed 267,930 slots, 30,008,160 B (exactly 267,930 × 112 B), over the 300 s control run, about 108 slots per tick at 2,476 ticks [receipt + I]. | receipt `alloc_census`; leak doc §1 |
| Mirror | `native_path_workspace.*` (private, bit-exact graph port); `kntwr_alloc_census` `ReclaimTick`. | file listing |

### F11. Event / metric nodes (brief's 53BC70 / FF7F20)

| Attribute | Value | Evidence |
|---|---|---|
| What is known | `54E3C0` inserts **0x14-byte** keyed nodes into a sorted doubly-linked list with head/sentinel at `[this+0x3C]/[this+0x40]`. The list is capped at 0x2B (43) entries. The allocation is `446C50(1)` = `FF7F20(count×20)`. Caller `53BC70` (`this+0x6C` offsets `+0x10/+0x11B0/+0x1210/+0x1270`) runs inside the per-tick function at `0x584020`. | `asm 53431-53500`, `asm 31751-31905`, `asm 67813` |
| Unknown | The type of `this`, the free site, the live count and per-tick churn: **[GAP]**. | — |

### F12. Manager, registries and shared globals

| Attribute | Value | Evidence |
|---|---|---|
| Manager | `G` (army manager `M`), size `0x2DF8`, ctor `0x515340`, built by `0x506C00`. Primary registry wrapper `+0x240` (count `+0x24C`, data `+0x250`); worklist `+0x254` (`+0x260/+0x264`); secondary registry `+0x26C` (`+0x278/+0x27C`); node pool `+0x324`; serial counter `+0x1F0`; dead `+0x348` bitset. Wrappers use stride `0x14`, doubling through `0x483D40`, no shrink. | RE §1; L64 §2 |
| Shared mutable state off-contract for any private bank | model RNG `model+0x50` (LCG `343FD`/`269EC3`, inlined at `55F45C-55F469`); counter `model+0x5C` (`621220`); recorder (enable `1459B00`, manager `[15F8BC0]`, ring `DACCD0`); shared scratch vectors `14A4068`, `14A3E80`, `14A412C`, `0x14D0A6C`; manager queue `8020B0`. Layout of `8020B0`: **[GAP]**. | AU 671, 816, 772; `w9p2_live_diag` |
| Mirror | `BattleIdentityIndex`; `RegistryView`; recorder replay in the W9 bank. | `native_battle_state.h` |

## 2. Dependency graph

An arrow means "points into". `(I)` marks an inferred edge.

```
Manager G (0x2DF8)
 ├─ +0x240 primary registry ──► Agent(0x660) ◄── +0x254 worklist (permutation copy)
 ├─ +0x26C secondary registry ─► Secondary rec (0x66C…)
 ├─ +0x324 node pool ──────────► GridNode[] (0x1C) ◄──► Agent.+0xA8 (nodes) / node+0xC (owner)
 │                                  └─ node+0x18 ──► head slot in model+0xA4 grid (4 MiB)
 ├─ +0x84/+0x88 sides ─► side ─► cmd ─► Planner P ─► node array (+0x98..) ─► Unit members (+0x28/+0x2C)
 └─ model+0xC4 avoid bitset (0x2004), +0xC8 combat mgr, +0xCC avoidance mgr
Unit (0xE38)
 ├─ +0x2CC/+0x2D0 ─────────────► Agent (members)
 ├─ +0x1F4 attached list ──────► Agent
 ├─ +0xACC/+0xAD0, +0xADC ─────► Formation (0x2794 / 0x6F0)
 ├─ +0x300 container, +0x384 ──► 0x2C object (embedded, F5b)
 ├─ +0x398 cmd ring (0x90 rows)
 ├─ +0x940 arena ─► Driver 0x5C (rows +0xA40, count +0xA60)
 ├─ +0xA80 contact list (16 B)
 └─ +0xD68 FSM, +0xDAC ability rows (0x2C)
Formation F
 ├─ +0x18/+0x1C ─► Agent (members)
 ├─ +0x20 Q arena ─► Command objects (0x34; row ptrs at F+0x420, count F+0x460)
 ├─ +0x480 T ─► F (self), +0x510 ─► Unit (backlink)
 └─ +0x74C tracker (bitset 0x2000, u16 vec, 12 B pair rows) ◄── Agent.+0x388 (I)
Agent (0x660)
 ├─ +0x4/+0x8 next/prev, +0x10 owner, +0x18 pending ─► other Agent lists
 ├─ +0x178..+0x184 membership list ─► other Agents
 ├─ +0x228/+0x22C/+0x2CC/+0x51C embedded holders ─► Reference node ─► +0x5B8 other Agent
 ├─ +0x388 ─► Formation-sized object (tracker, I)
 ├─ +0x628 ─► crew/gun; +0x66C/+0x670 ─► Riders (cross-row SetPose, 11.3% of rows)
 ├─ +0x518 ─► rules object (0x40/0x3C); +0x1F0 ─► group mask receiver; +0x44 ─► team/group object
 └─ +0x2C serial ──indexes──► Render ctx per-agent arrays (0xF0/0xFC) ─► pose/palette arenas
pf = [model+0xB4]: Pool1 0x70 slots ─► Pathfinder graph G=pf+0x1BC (nodes 0x34 / entries 0x14 / hash rows 12)
```

Highest fan-in: the Agent (every native reader, plus 840 untyped `[reg+4]` call sites), then the grid nodes (31 reader entries, closure NO-GO), then the `U+0x384` object and the driver (the killed `582DD0` closure).

## 3. "Easiest to own first" ranking

Criteria: allocator localization, link fan-in from unowned code, churn. Layout-preserving placement ownership (option A) and column ownership (option B) differ in cost, so both orders are given.

**Placement ownership (redirect allocation, layout unchanged):**
1. **Soldier agent `0x660`.** One site (`0x51C05E`), plus the leader sites `0x530805`/`0x53086B` and secondary sites. Zero frees until teardown (`0x520110`), zero in-battle churn. Highest data volume (~121 MB), so highest locality gain. Fan-in is irrelevant for pure placement.
2. **Unit `0xE38` and formation `0x2794`.** One site each (`0x531322`; `0x548330→0x5136A0`), about 120 objects, battle-long. Low volume (~1.6 MB), so low value. Moving them carries the embedded F4/F5/F5b arenas with them.
3. **Grid node pool.** A single one-shot allocation at `0x52FB60`. No allocation churn, but 39k relinks per service per stage. Placement is easy and the reader closure is NO-GO.
4. **Pathfinder pools.** One refill site (`7E1630`), regular recurring churn (~108 slots per tick). Already has a private bit-exact workspace and an alloc-fix reclaim.
5. **Render arenas and per-agent ctx arrays.** Three-plus allocation sites, never freed; the posed-man count is unknown.
6. **Event/metric nodes (F11) and AI planner records (F9).** Allocator or lifetime is partly or wholly unknown.

**Column ownership (replace the native record as source of truth):**
1. **Grid nodes and collision.** Writers are enumerated (10 functions); the pose column is already the authority for Tier-A rows. Relink retirement is gated by the closure NO-GO.
2. **Pathfinder graph.** Private workspace already exists.
3. **Command objects, queue and driver.** Embedded arenas make allocation trivial, but the `582DD0` notify closure (≥21,479 rows, 52 unresolved indirects) was killed.
4. **Soldier hot columns (pose).** Tier A is about 75% of rows. Sole-writer proof is still missing: the brain-phase writers inside the unowned `658C50` subtree, 840+ untyped setter call sites, and the unproven `0x817A70` timing (P8 E).
5. **Unit, then formation.** Large layouts shared with many unowned callees.
6. **AI planner.** Cross-alliance reads, shared RNG and unknown allocators.

## 4. Explicit gaps

1. **Deaths and births per tick:** not recorded. The registry never shrinks.
2. **Secondary record classes and sizes:** only `0x66C` at `0x6BA815` is confirmed. `0x5A7BE0`, `0x68B200` and `0x69A7B0` creators have unknown sizes.
3. **Formation count and classes:** unrecorded. `[agent+0x388]` being the formation is inferred.
4. **Embedded arena capacities:** the queue (~8 rows) and driver (~2 live) limits are inferred from row-array geometry. The `+0x448`/`+0x128` initial remaining values were not found.
5. **`unit+0xA80` contact list:** growth allocator not found.
6. **Event/metric nodes:** the type of `this`, free site and live count unknown (F11).
7. **Manager queue `8020B0`:** layout unknown.
8. **AI planner:** node layout and allocators unknown; the army→side→cmd creation loop was never decoded.
9. **Posed men per frame and scene-node multiplicity per man:** unrecorded.
10. **Secondary registry meaning:** "static obstacles" is an unverified scout note.
11. **Other FF7F20 callers:** unknown. The existing alloc census (provider hooks `0x13EDE3C/0x13EDE40`) would enumerate them.

I did not verify the count of 7,865 `worker_inactive` rows per tick as riders. The ledger does not define the counter, and P8 labels the match only "consistent".