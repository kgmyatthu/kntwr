<!-- Recovered from scout QueueLayout (session 01a1c217), 2026-11-10.
     P4 evidence: pf request queue 0x8020B0, U+0x384 0x2C object, model+0x5C counter. -->

# Report: pf request queue `0x8020B0`, `U+0x384` 0x2C object, model `+0x5C` counter (P4 evidence)

The `0x8020B0` "shared manager queue" is the native pathfinder's request queue. Its manager `pf` is `[model+0xB4]`, which is the same pf that `native_path_runtime` already hooks. The queue is sim-relevant, so it cannot be neutralized. The `U+0x384` object is in-unit sim state with one owning heap pointer. The `+0x5C` counter is a creation-order serial whose consumers I could not enumerate.

Conventions: asm names are `path`=`region-path-7e0000-820000.asm`, `unit`=`region-unit-520000-5c0000.asm`, `4a`=`region-code-4a0000-520000.asm`, `ord`=`region-orders-5c0000-630000.asm`, `misc`/`misc2`=`region-misc(2)-…`, `crash` N/A. Line numbers are per file. SQL means `ntw_index.sqlite`. [I] marks inference.

## 1. `0x8020B0` = `Pathfinder::SubmitRequest(desc*)`

**Signature** (path 36575-36668): thiscall, `ecx` = pf, one stack arg `desc*` (0x52 bytes), `ret 4`, returns `node*` in `eax`.

**Flow:**
1. Pop a node from the free list `[pf+0x138]`.
2. If the list is empty, grow it:
   - `ff7f20(heap=[0x1462cfc], 8)` allocates an 8-byte block descriptor, linked into `[pf+0x13C]`.
   - `7E16F0(desc, [pf+0x140]=0x64, prev)` allocates `0x64 × 0xDC` bytes from the same heap and chains them (path 1805-1840).
3. Construct the node with `7E66F0(pf, serial=[pf+0x6BC], prev=tail [pf+0x134], 0, desc)`, `ret 0x14` (path 7638-7919). Then `inc [pf+0x6BC]`.
4. `810D80(pf,node)` begins the request (path 52596-52763). Its only caller is `0x802123`.
5. If `desc[0x51]==1 && node.state!=3`, drain synchronously (path 36590-36640):
   - Finish the active request `[pf+0x2E4]` with `80F5E0(pf,req)` until `state==3`. `80F5E0` is the stepper that runs the solver.
   - Reset the active slot with `7F71C0` (it writes a default 0x98-byte struct).
   - Run the new node the same way and set `[pf+0x37C]=0`.
6. Append at the tail (`0x8021C2-0x8021D3`): if head is 0, `head=node`; always `tail=node`.

**pf provenance.** `pf=[model+0xB4]`:
- `0x5072F5` calls `10d3140(0x71C)`.
- `0x507304` is the sole caller of ctor `7E6920`.
- `0x507311` stores the result at `[esi+0xB4]` (4a 132646-132656).
- `model+0xB0` is the army manager G, built just above at `0x5072B3` via `515340`.
- Every caller loads it as `mov eax,[X+0x14]; mov eax,[eax+8]; mov ecx,[eax+0xB4]`.
- It is a per-battle singleton. No embedded copy exists.

**Allocation.** Heap pool, never shrunk. A block holds `0x64 × 0xDC` = 22,000 B plus an 8-byte descriptor. Teardown is `7ECB00` (path 14179-14218): it walks queue A via `7FE1C0`, queue B via `7FE100`, and queue D via `7FE150`.

### Node (0xDC bytes; path 7638-7919, 7FE1C0; `native_path_runtime.cpp:344-347`)

| Off | Field |
|---|---|
| +0x00 | free-list next (live: unused) |
| +0x04 | `*pf` (= battle root; `[root+8]`=model) |
| +0x08 | serial (`[pf+0x6BC]++`) |
| +0x0C | byte 0 |
| +0x10 | **refcount**, init 1. Owner releases with `811920` (`dec [ecx+0x10]`). `Update` frees the node at 0 (path 53334, 62500). |
| +0x14 | **state**: 0 pending, 1/2 mid-solve, 3 done (stepper writes: path 51795, 51801, 51885, 52015, 52034, 52585, 52591) |
| +0x18 | byte "found" |
| +0x19 | byte "stale/replan". `809BD0` (tail of `805630`) sets it for every done+found node (path 45604-45613, 40458). `805630`/`8056B0` have no direct callers beyond `805644`/`8056B3`, so it is virtual-reached. |
| +0x1C | result kind (1/2) |
| +0x20 / +0x24 | prev / next (list links; `[prev+0x24]=node` fixed at `0x7E6907-16`) |
| +0x28..+0x79 | desc copy (Q = `req+0x28`; `[+0x30]`=desc+8; `+0x78/+0x79`=desc+0x50/0x51) |
| +0x7C | route sublist head (outer/inner chains recycled by `FreeNode` into pools `pf+0x144` and `pf+0x150`) |
| +0x80 | handle (path 51800) |
| +0x84 | sub-object (`444E70`) |
| +0x90..+0xD4 | position/angle vectors (`0x176cff8` table) |
| +0xD8, +0xD9, +0xDA | bytes. `+0xDA` is the effective flag the runtime checks. |

### Desc (0x52 bytes; builders `7EAA20`, `7EAAC0`, `7EAB80`, path 12000-12150)

| Off | Field |
|---|---|
| +0x00, +0x04 | 0 |
| +0x08 | 1 |
| +0x0C | `U+0x510` or ctx |
| +0x10 | U or 0 |
| +0x14 | 0 |
| +0x18..+0x28 | 5 dwords copied from `pos*` |
| +0x2C, +0x30 | float args |
| +0x34, +0x38 | 0 |
| +0x3C | sub-object (`7EAE90`) |
| +0x50 | word 0 (`+0x51` is the sync flag) |

Each builder ends with `801F70(desc)`.

### pf header (size 0x71C; ctor `7E6920`, path 7764-7919)

| Off | Field |
|---|---|
| +0x000 | root pointer |
| +0x004 | helper object (0x80 B, `7E6DF0`) |
| +0x008 | sub-object used as `this` of `7F2680`/`7F2D40` |
| +0x130 | **qA head** |
| +0x134 | **qA tail** |
| +0x138 | qA free list |
| +0x13C | qA block chain |
| +0x140 | qA nodes per block = 0x64 |
| +0x144/148/14C(0xC8), +0x150/154/158(0x3E8) | route sub-pools |
| +0x15C… | queue C (free `7FE270`) |
| +0x170/174/178(0xC8), +0x17C/180/184(0x3E8) | pools |
| +0x188 / +0x18C | queue B head / tail |
| +0x190 | qB free list |
| +0x194 | qB block chain |
| +0x198 | qB block size (0xC8) |
| +0x19C / +0x1A0 | queue D head / tail |
| +0x1A4 | qD free list |
| +0x1A8 | qD block chain |
| +0x1AC | qD block size (0xA) |
| +0x1BC | graph G (0x128 B, `7EB020`; port `native_path_workspace.h:6-8`) |
| +0x2E4 | active-request struct (0x98 B; first dword = active node) |
| +0x37C | step budget (stepper adds 0x32 / `[+0x2DC]`; `Update` caps at 0x32 and zeroes it at the end, `0x81A4AD`) |
| +0x380 | sub-object |
| +0x4A4 | sub-object (`7EB960`) |
| +0x5C4 | sub-object (`7E6CE0`) |
| +0x6BC | qA serial |
| +0x6D4 | abandoned-before-done count |
| +0x6D8 | active |
| +0x6DC | ok |
| +0x6E0 | fail |
| +0x6E4 | per-call counter (inc in `8021E0`) |
| +0x70C | qB serial |
| +0x710/714/718 | qB counters |

**Sibling queues** (same pf, different layouts):

| Queue | Enqueue | Links | Callers |
|---|---|---|---|
| B | `811F20` (node ctor `7E45A0`, free `7FE100`) | next at node+0x10, prev at +0x0C | `51D34E`, `53781D`, `539AC7`, `539B9B`, `539C78`, `55320E`, `621A7F`, `6489F8`, `649E40` |
| D | `802030` (ctor `7E46C0`, free `7FE150`) | next at node+0x0C, prev at +0x08 | only `5CDB08` |

`51D34E` is inside the 0x2C-object ctor `51D330`, so queue B is reached from the `U+0x384` path.

### Drain: `PathMgr::Update` = `0x81A2C0`

- **Body** (path 62485-62600): walk qA from head via +0x24.
  - refcount 0: `FreeNode` (+0x6D4++ if not done).
  - Otherwise, step `80F5E0` while `[pf+0x37C]<0x32` and `81B7B0(node+0x28)==1`, until `state==3`.
  - On done+found with a flag byte at `[[[pf]+8]+0xB0]+0x23E4`, call `7FDFD0`.
  - Then walk qB.
- **Single caller:** `0x57DFEA` inside `BattleModel::Tick` `0x57DF40` (unit 108866; `ret 8`).
  - Order: army manager `580640` on `[model+0xB0]` (`0x57DFD4`), `817D20([+0xC0])`, **`Update([+0xB4])`**, then `6F6BC0([+0xE4])`, `6F3D00([+0xE8])`, `600910([+0xEC])`.
  - `[model+0x58]++` is the tick counter.
- **`57DF40` callers** (SQL): `5CC3AC`, `5F94C0`, `5F952D`, `5F95D7` (battle controller `5F9440`).
- **Thread:** the owner (sim) thread, inside the TICK clone. [I] Nothing in the asm shows another thread.
- **Latency:** drivers submit during the army update, and `Update` runs later in the same tick. A non-sync driver therefore sees `state==3` at tick N+1 at the earliest. Sync callers drain inline.
- **KNTWR already owns the scheduler side:** `KNTWR_BIND_PATH_HOOK` (call `0x57DFEA` → `npr_scheduler_hook`), `KNTWR_CLONE_PATH_SCHEDULER` (`0x81A2C0`), `KNTWR_CLONE_PATH_STEPPER` (`0x80F5E0`, call `0x8101F5` → `npr_solve`).
  - Source: `kntwr_clones.h:18-19,216-217`, `kntwr_clone_specs.inc:849,1007-1008`, `kntwr_runtime.cpp:3377`.
  - `npr` only **reads** qA (`native_path_runtime.cpp:344`): it never allocates, links, or frees nodes.
- **RNG:** no `imul 0x343FD` in the bodies of `8020B0`, `810D80`, `80F5E0` or `81A2C0`, and none among their direct callees. The path-region RNG functions are `7E1ED0`, `7F1770`, `803010`, `80A1B0`, `80E020` (draws at `7E1F14`, `7F17AC`, `803085`, `80A21C`, `80E028`, all `[model+0x50]`).
  - Their call sites (SQL) are outside the queue code: `7E1ED0`←`658F39`; `7F1770`←`62E12B`, `6AFF67`, `6B03CF`; `803010`←`80233E`, `80EE0D`; `80E020`←`66E023`, `6794F7`, `67952C`.
  - Draws at `816689`/`816833`/`816896`/`8194BE`/`8194E1`/`819516` sit in functions I did not map to an entry. `817BD6` uses a non-model state word.
  - [I] The deep transitive closure of the stepper was **not** exhaustively checked.

## 2. Callers of `0x8020B0` (SQL `calls` target=8396976, 7 sites)

| Site | Function | Role | Node stored at | Direct callers of that function |
|---|---|---|---|---|
| `0x51E4B7` | `51E3B0` | driver ctor, vtable `0x1323BB0`. Submits only if `[drv+0x4D]!=0`; otherwise sets `[drv+0x54]=1` (4a 155441-155625). | `[drv+0x50]` | `0x550D20`, `0x585B87` |
| `0x54D965` | `54D900` | request via `4B4A50`+`[U+0x384]+0x24` and a virtual desc builder | `[obj+0x30]` | `0x4F9AED` |
| `0x552FFB` | `552F90` | desc via `7EAA20` | `[obj+0x30]` | `0x519E6B`, `0x5810BC` |
| `0x553099` | `553020` | releases the old `[obj+0x70]` (`811920`), then submits | `[obj+0x70]` | `0x4F7FCD` |
| **`0x582E30`** | **`582DD0`** | **driver +4 notify (vtable slot `0x1323BB4`); the killed W9 closure root** | `[drv+0x50]` | none (virtual) |
| `0x649D79` | `649D20` | desc via `7EAA20` | `[obj+0x50]` | `0x6173FD` |
| `0x6F8126` | `6F80A0` | state machine `[obj+8]` 1→2→3/4/5. Sets `desc+0x51=1` (misc2 78139), so **sync inline drain**. Reads node `+0x7C` route. | `[obj+0x38]` | `0x6EEBD4`, `0x6F71D4` |

**Inside the killed notify closure:** only `0x582E30`. The other six are ctor or re-request paths of sibling classes; I found no call path from `582DD0` to them [I, not exhaustively proven]. `582DD0`'s own transitive closure (>21k rows per W9) is not enumerated here.

**Classification: sim-relevant, not bookkeeping.**
- The node carries solver output: found flag, result kind, and the +0x7C route.
- The drivers consume it to steer units (`582DD0` → `7F2680`/`7F2D40` → route record → `538000`).

**`582DD0` state machine** (unit 114651-114790). Driver fields: `+4` unit, `+0xC` done byte, `+0x14` ctx, `+0x18` desc, `+0x44` mode byte, `+0x48` float, `+0x50` node, `+0x54` consumed byte, `+0x55` stall-event-sent byte, `+0x58` stall ticks.
1. If `node[+0x19]!=0`: set `[+0x54]=0`, `Release`, rebuild desc via `7EAB80`, call SubmitRequest (`0x582E30`), then `542CE0` and zero `+0x55`/`+0x58`.
2. If `[+0x54]==0`:
   - `state==3` and `[node+0x18]==0`: set `[+0xC]=1` (failed).
   - `state==3` and found: set `[+0x54]=1`, build the route (`7F2680`, or `7F2D40` if `[+0x44]==0`), call `538000`, build the 0x28-byte notify record via `6217D0`, then `652BB0` (sink).
   - Otherwise (waiting): if `+0x55==0 && +0x58>=5`, call `556FB0` and set `+0x55=1`; then `++[+0x58]`.
3. If `[+0x54]!=0`: `[+0xC]=531D80(this)`.

The W9 "bounded slice" (`+54=0, +55=1, +58>=5, +C=0, req+14!=3, req+19=0`, only `++driver+58`) is exactly the waiting branch with the event already sent. It touches neither pf, the `0x2C` object, nor `+0x5C`.

## 3. `U+0x30C` / `U+0x384` (the 0x2C object)

**Not a heap escape for the 0x2C part: it is placement-new into a fixed in-unit slot** (corrects storage-inventory F5b "Allocator").
- `522E50(0x2C, U+0x300)` (unit 3386-3392) calls `542BB0(slot)`, which runs the destructor `5226F0` if `[slot+0x80]` is set, then sets `[slot+0x80]=1` and returns the slot (unit 39907-39916).
- Layout: slot `U+0x300..0x37F`, constructed flag `U+0x380`, pointer `U+0x384` (= `&U+0x300` or NULL).
- Ctors, all placement-constructing into the slot:
  - `51D2B0` (caller `0x53802F` in `538000`).
  - `51D330` (caller `0x537F3E`, not `0x53803E`).
  - `51D3A0` (caller `0x537F7C`).
  - Reset: `51D400`.
- `538000`/`537E40` always replace the previous occupant.

**0x2C object layout** (4a 154336-154460, plus `5226F0`):

| Off | Field |
|---|---|
| +0x00 | `[U+0x14]` owner |
| +0x04 | U |
| +0x08 | 0, or pf queue-B handle from `811F20` (released in `5226F0` by `4C4EA0`) |
| **+0x0C** | **= U+0x30C**. `51D2B0` stores arg2 here. `51D330`/`51D3A0` store 0. `5226F0` destroys it with `623BD0` + `delete(0x3C)`. |
| +0x10..+0x23 | pose object (`80E9D0` runs on `U+0x384+0x10`) |
| +0x24 | float spacing/frontage |
| +0x28 | word angle index into the `0x176cff8` sin/cos table (`51D2B0` sets it as `(word)vcall + word[0x14a3a1c]`) |

**Meaning of `U+0x30C`:** an owning pointer to a **heap 0x3C route record**. `7F2DA0` allocates it (`10d3140(0x3C)` + `61DE40` ctor, path 21013-21030). `7F2680`/`7F2D40` return it, with `this`=`pf+8` as seen at `0x582ECD`.
- It is freed only when the slot is overwritten or the unit is torn down.
- Write-only: I found **no** direct dereference of `+0xC` through `U+0x384` (the join candidates inspected were other classes). [I]
- Do not confuse with G+0x30C (army manager, vtable `0x1322090`, dtor `0x520633`).

**Readers of `[U+0x384]→+0x24` besides `5694D0`:**
- `5694D0` (unit 83798-83821) returns `min(vcall([U+0x628]->+0x10)(…,[U+0x384]+0x24), [cmd+0x18])`.
- `569530` does the same shape for `+0x2C`.
- SQL join (disp 900 `mov` followed by a +0x24 use within 28 bytes, 104 loads) gives these per-64K counts:

| Block | 510000 | 520000 | 530000 | 540000 | 550000 | 560000 | 570000 | 580000 | 5E0000 | 630000 | 640000 | 650000 | 660000 | 670000 | 6A0000 | 700000 | 790000 | 7A0000 | 7C0000 | 7D0000 | 830000 | 840000 | E90000 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Loads | 12 | 4 | 8 | 9 | 10 | 20 | 12 | 2 | 2 | 1 | 16 | 3 | 1 | 4 | 1 | 1 | 2 | 4 | 1 | 1 | 10 | 14 | 1 |

  - [I] The join is heuristic (the destination register is not checked), so the `7x`/`83`/`84` blocks may include other classes.
- Named examples: `550E02`, `552EC1-ED0`, `57D792`, `57D8E7`, `51DA75`, `51DAAB`, `522 7AE`, `652BDE`/`652C01`, `582D07` (→ `538070`).
- Forwarders copy `(+0x10, +0x24, +0x28)` into `537E40` via `537FA0`/`538070`/`537FD0`.

**Verdict: sim state (formation destination spec), not presentation** (it feeds path requests and formation width/column math).

## 4. Model `+0x5C` counter

- `model+0x58` is the tick counter (`0x57E0BC`). `model+0x5C` is a creation-order serial.
- **Writers:** two base ctors, `621220` (ord 106953-106978) and `51D250` (4a 154336-154364). Both do `edx=[model+0x5C]; [model+0x5C]=edx+1; ev+4=edx; ev+8=parent; ev+0xC=[parent+4]; [parent+0x88]=1`.
- **Derived ctors** (SQL `calls` targets `621220`, `51D250`): 27 call sites in `0x621xxx-0x62Fxxx` and 16 in `0x51D4xx-0x51D8xx`, 43 total. Their vtables are the `0x1321210` base (`522 6E0` is the base dtor) with derived vtables `0x1323xxx`/`0x1333xxx`.
- **Readers:** none found. The join "load `[x+8]` then use `+0x5C`" turned up only other-class accesses (`550A0D`, `690A78`, `690E69`, etc.).
- **Consumers of the ids (`ev+4`):** **unresolved** (see section 6).
- **Is an owned deterministic counter sim-equivalent?** The word is a monotonic, single-owner, creation-order serial, deterministic under a deterministic single-thread sim. An independent clone is equivalent only if ids are opaque tokens, and I could not prove that. Keeping the native storage is the safe route.

## 5. Verdicts

| Shared object | Verdict | Why |
|---|---|---|
| pf request queue qA, pool, serial, active slot (`pf+0x130..0x140`, `+0x2E4`, `+0x37C`, `+0x6BC`) | **Not NEUTRALIZE (sim-relevant). OWN on the owner thread only, via an ordered submit log. BLOCKER for any off-owner-thread or private-bank enqueue.** | The queue is a pure ordered append plus pool pop and serial++, with no RNG in its bodies. List order is FIFO and `Update` visits in that order, so deferring non-sync submits to the end of the driver pass is sim-equivalent if three things hold (list below). |
| qB / qD (`811F20` ×9, `802030` ×1) | **BLOCKER** until the protocol is decoded | Different links and pools. qB handles live in the 0x2C object (`obj+8`), so any owned `537E40`/`538000` path needs them. |
| 0x2C object `U+0x300..U+0x384` | **OWN** (unit-embedded struct) | Sim state, in-unit placement slot. Only the route record at `+0xC` (heap 0x3C, `7F2DA0`/`61DE40`/`623BD0`) and the qB handle at `+0x8` are external. |
| Model `+0x5C` | **Bounded slice: untouched (no event ctor on its branch). Full closure / independent clone: BLOCKER** | Writers are enumerated, readers and consumers are not. |

The three conditions for an owner-thread submit log:
1. The returned `node*` is stored immediately at `[drv+0x50]` etc., so the owned side needs a placeholder handle that the owner patches.
2. Sync callers (`desc+0x51==1`, observed at `6F8126`) drain inline and cannot be deferred.
3. `805630`/`809BD0` (virtual-reached "mark all done paths stale") must not run between the deferral point and the replay.

## 6. What P4 cannot proceed without

1. **Consumers of `ev+4` / `[model+0x5C]`.** Needed to clear or to drop the "independent counter" option. I suggest a VEH/watch census on `ev+4` reads, and counting event-ctor sites reached from the bounded slice (expected 0).
2. **`desc+0x51` writers.** Only `6F8126` verified. `54D900` builds its desc through a virtual call and is unverified.
3. **Callers of `805630`/`8056B0`.** Both are virtual-only (SQL: `805644`, `8056B3` only). The timing of "mark stale" relative to the army phase decides whether submit deferral is safe.
4. **The transitive RNG closure of the stepper `80F5E0`.** Only direct callees were checked. I did not trace each RNG function's call chain from the stepper.
5. **A decision on queue B/D.** An owned driver reaching `537E40` needs the qB handle protocol.

Existing gaps this closes: storage-inventory gap #7 (`8020B0` layout) and the "[GAP]" in F13.