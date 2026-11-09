#pragma once
#include <stdint.h>
#include "../worker/native_worker_dispatch.h"
#include "../battle/native_battle_presentation.h"

namespace kntwr_snapshot_workers {

using Dispatch = void (__stdcall *)(uint32_t user, uint32_t body, uint32_t chunks, void* ctx);
struct Binding {
    uint32_t delta;
    Dispatch dispatch;
    ntw_pool* pool;
    // Zero in production; the synthetic oracle may pin both native targets directly.
    uint32_t original;
    uint32_t body;
};

constexpr uint32_t kExecuteVa = 0x0078BE50u;
constexpr uint32_t kBodyVa = 0x0079FF50u;
constexpr uint32_t kExecuteSlot = 0x01345368u;
constexpr uint32_t kChunkItems = 256u;
constexpr uint32_t kWords = 16u;

bool Start(const Binding& binding);
void Stop();
void Snapshot(volatile uint32_t* out);

// Selected-DOD prepared consumer. Start must have succeeded. A non-null presentation makes every snapshot
// task take an owned-storage lease on the FRONT generation (the last completed tick), then acquire the
// cached source binding with ONLY the opaque task+0x14 context VALUE. No native header/map/item/X/Y or
// model/root is read before that native lease. Its full private incarnation must match the completed
// generation; old banks never index replacement native storage. Both leases span actual dispatch AND
// its pool barrier. Each item must match (slot, item, X, Y, Y[0] opaque agent record) and the leased
// context's registration before ProduceSnapshot writes it. All simulation inputs are captured;
// render-owned X/Y/item history and links remain
// real native state written in the stock order. An item published by the renderer after the generation was
// captured (native setup stores it only after its constructor seeded X/Y) is DEFERRED: nothing is written
// for it, so its real constructor outputs stand until a later generation captures it; it is neither a
// zero/inactive pose nor a stock-body run. Visited minus produced items (words[3] - words[15]) count deferrals.
// Before any producer write, captured parent and eligible relation targets must match their captured
// serial AND record AND item in the current native registration. A slot empty in BOTH generations is
// the legitimate stock no-renderer case (target zero), not a deferral. Rebound targets defer the entire
// source item; resolved targets are passed into the producer, never looked up again by serial alone.
// Normal-mode retained-parent SIM inputs are validated after accounting for pending relinks. Fast mode
// only touches old links through real native render-owned E8 updates and never reads their SIM inputs.
// Source Retired or authoritative Empty is handled without any original renderer call or native walk.
// A live replacement incarnation awaits actual publication without recording deferrals or production.
// Foreign means another authoritatively live SYSTEM: its native caller keeps the unchanged original
// route with no selected-system lease. Unobserved is never Empty or permission to forward.
// BindBattlePresentation authenticates the stock 0x79FF50 body, 0x76C580 prefix and common helper
// ranges at bind (relocation-normalized byte FNV; false means nothing was bound). Selected scalar
// 793770 and visited A8 bodies are authenticated lazily before their first use in each publication
// attempt; capture leaves unused bodies untouched. A live source with no published generation, or
// closed/reset publication, calls
// failure(context) exactly once and terminates; authoritative Retired/Empty is handled even before a
// first publication exists. Prepared work never runs the stock body or waits for the simulation owner.
// Every prepared participant
// saves/restores full x87/SSE state and starts each item with x87=0x027F and MXCSR=0x1F80, including
// pool workers and inline dispatch. Worker failure is reported only after the real dispatch barrier
// and both leases are released; failure MUST NOT unbind or touch the presentation because its task
// admission remains held. nullptr closes task admission, drains all admitted dispatch barriers, then clears
// publication dependencies (never call from inside a task); admission stays closed until Start or a
// successful non-null bind. Stop() also unbinds. Tasks admitted before closure finish using their
// original binding regardless of Stop's active flag. Lifecycle calls are owner-thread serialized.
// An entry denied by explicit teardown closure immediately takes Binding.original task execution,
// whose stock range loop calls 0x79FF50 per non-null item without a prepared lease. This new entry
// never acquires a prepared lease or waits for admitted tasks; it is explicit teardown deselection.
// Active-mode identity/generation failure is not closure and still fails closed above.
// Snapshot word[0] is 2 once bound in this run; word[15] counts items served from rows.
using Failure = void (*)(void* context);
bool BindBattlePresentation(const kntwr_battle::BattlePresentation* presentation,
                            Failure failure, void* context);

// Raw TBB task::execute gate: ECX=task, EAX=NULL continuation.
void ExecuteGate();

} // namespace kntwr_snapshot_workers
