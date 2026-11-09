// Deferred tick join: render through an in-flight native tick, preserve orders, then resume the stock gate.
#include "kntwr_deferred_join.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <new>
#include <string.h>

#include "kntwr_entry_patch.h"

namespace kntwr_deferred_join {
namespace {

enum Word {
    wVersion, wRequested, wInstalled, wSkips, wMaxConsecutiveSkips, wStashHighWater,
    wRecordsFlushed, wForcedJoins, wSpawnSuppressions, wCurrentDepth, wRecordsStashed,
    wStashRefusals, wGateResumes, wSpawnResumes, wGateActive, wSpawnActive
};

constexpr uint32_t kRequestWord = 0x44465231u; // "DFR1"
constexpr uint32_t kGateEnd = 0x5f958eu;
constexpr uint32_t kSpawnBegin = 0x5ee050u;
constexpr uint32_t kSpawnEnd = 0x5ee0b5u;

volatile LONG g_gateDepth = 0;
volatile LONG g_spawnDepth = 0;
volatile uint32_t g_active = 0;
volatile uint32_t g_words[kWords] = {};
uint32_t g_gate = 0;
uint32_t g_spawn = 0;
uint32_t g_gateResume = 0;
uint32_t g_spawnResume = 0;
uint32_t g_consecutiveSkips = 0;
OrderQueue g_orders;

uint32_t Read32(const void* p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
void Write32(void* p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
uint32_t Resolve(uint32_t imageBase, uint32_t va) { return imageBase + va - 0x400000u; }

uint8_t* FrameRecords(void* frame) { return static_cast<uint8_t*>(frame) + kFrameRecordsOffset; }
const uint8_t* FrameRecords(const void* frame) {
    return static_cast<const uint8_t*>(frame) + kFrameRecordsOffset;
}
uint32_t FrameCount(const void* frame) {
    return Read32(static_cast<const uint8_t*>(frame) + kFrameCountOffset);
}
void SetFrameCount(void* frame, uint32_t count) {
    Write32(static_cast<uint8_t*>(frame) + kFrameCountOffset, count);
}

void MakePatch(uint32_t site, uint32_t target, uint32_t span, Patch& patch) {
    memcpy(patch.bytes, patch.stock, 8);
    patch.bytes[0] = 0xe9;
    const uint32_t next = site + 5u;
    const int32_t relative = static_cast<int32_t>(target - next);
    memcpy(patch.bytes + 1, &relative, 4);
    for (uint32_t i = 5; i < span; ++i) patch.bytes[i] = 0xcc;
    patch.span = span;
}

static void GateRoute();
static void SpawnRoute();
static void __fastcall NativeGateOriginal(void* root, void* unused, void* out, void* frame);

void UpdateDepth() { g_words[wCurrentDepth] = static_cast<uint32_t>(g_orders.Size()); }

void __fastcall GateHost(void* root, void*, void* out, void* frame) {
    uint8_t* r = static_cast<uint8_t*>(root);
    const bool asynchronous = r[0x2829c] != 0;
    const bool pending = Read32(r + 0x282a0) != 0;
    // Native proof: 0x5F34D0 locks +0x28040=1 before publishing +0x282A0; task 0x5CC390
    // clears it with `005CC3C1 33c9 xor ecx,ecx` / `005CC3CF 8708 xchg [eax],ecx` after tick return.
    const bool inFlight = Read32(r + 0x28040) == 1;
    const bool armed = r[0x28044] != 0; // The one-shot early-merge/synchronous-tick path must remain native.

    if (g_orders.ShouldSkip(g_active != 0, asynchronous, pending, inFlight, armed)) {
        if (g_orders.Stash(frame)) {
            ++g_words[wSkips];
            ++g_consecutiveSkips;
            if (g_consecutiveSkips > g_words[wMaxConsecutiveSkips])
                g_words[wMaxConsecutiveSkips] = g_consecutiveSkips;
            g_words[wRecordsStashed] += FrameCount(frame);
            if (g_orders.Size() > g_words[wStashHighWater]) g_words[wStashHighWater] = static_cast<uint32_t>(g_orders.Size());
            UpdateDepth();
            // Stock epilogue 0x5F9571..0x5F958C: word root+0x2803C then byte root+0x2803E.
            memcpy(out, r + 0x2803c, 2);
            memcpy(static_cast<uint8_t*>(out) + 2, r + 0x2803e, 1);
            return; // GateRoute emits ret 8: no join, ring read, end bracket, install, or merge.
        }
        ++g_words[wStashRefusals]; // Malformed input/allocation failure: join rather than lose an order.
    } else if (g_active && asynchronous && pending && inFlight && !armed && g_orders.ForcedJoin()) {
        ++g_words[wForcedJoins];
    }

    g_consecutiveSkips = 0;
    ++g_words[wGateResumes];
    // Prepend before either stock merge path. root+0x28044's early path and the common tail both
    // call 0x494F50 on this same param_2, so they observe the identical prepared record set.
    const size_t prepared = g_orders.Prepend(frame);
    NativeGateOriginal(root, nullptr, out, frame);
    // The records remain FIFO-owned throughout the native gate; pop only after its ret 8 completes here.
    g_orders.CommitPrepend(prepared);
    g_words[wRecordsFlushed] += static_cast<uint32_t>(prepared);
    UpdateDepth();
}

uint32_t __fastcall SpawnHost(void* root, uint32_t asynchronous) {
    if (g_active && asynchronous && Read32(static_cast<uint8_t*>(root) + 0x282a0) != 0) {
        ++g_words[wSpawnSuppressions];
        return 1;
    }
    ++g_words[wSpawnResumes];
    return 0;
}

// region-orders-5c0000-630000.asm:64415-64419:
// `005F9440 53 push ebx` / `005F9441 55 push ebp` / `005F9442 56 push esi` /
// `005F9443 8bf1 mov esi,ecx` / `005F9445 57 push edi`.
// Only the first five complete bytes are displaced; +5 (`push edi`) remains in the image.
// Naked __fastcall with ECX=root and stack [out][frame] matches the stock thiscall frame exactly;
// the native body's ret 8 provides the callee-pops-8 this signature promises.
__declspec(naked) static void __fastcall NativeGateOriginal(void*, void*, void*, void*) {
    __asm push ebx
    __asm push ebp
    __asm push esi
    __asm mov esi, ecx
    __asm mov eax, g_gateResume // 0x5F9445, the untouched `push edi`.
    __asm jmp eax
}

__declspec(naked) static void GateRoute() {
    __asm inc g_gateDepth
    __asm mov eax, g_active
    __asm test eax, eax
    __asm jnz callHost
    __asm dec g_gateDepth
    __asm jmp NativeGateOriginal
callHost:
    // GateHost obeys the native callee-saved register contract; skip frames execute no stock prologue/body.
    // Do not seed or otherwise touch native RNG/FPU state here: only the gate's defined outputs may change.
    __asm mov eax, [esp + 8]
    __asm push eax
    __asm mov eax, [esp + 8]
    __asm push eax
    __asm mov edx, esp // Ignored second fastcall argument.
    __asm call GateHost
    __asm mov eax, [esp + 4] // Stock 0x5F9571 returns param_1; adapter 0x57E110 propagates EAX.
    __asm dec g_gateDepth
    __asm ret 8
}

// The spawn detour starts at 0x5EE092, after native option/mode refresh and +0x2826C decrement.
// region-orders-5c0000-630000.asm:51152-51154:
// `005EE092 741f je 0x5ee0b3` and `005EE094 8b8ed4810200 mov ecx,[esi+0x281d4]`.
// EFLAGS from `005EE090 84c9 test cl,cl` is live and is preserved across the host call.
__declspec(naked) static void SpawnRoute() {
    __asm pushfd
    __asm inc g_spawnDepth
    __asm pushad
    __asm movzx edx, cl
    __asm mov ecx, esi
    __asm call SpawnHost
    __asm mov [esp + 0x0c], eax // PUSHAD's saved-ESP slot is ignored by popad: preserve every native register.
    __asm cmp dword ptr [esp + 0x0c], 0
    __asm popad
    __asm jnz suppressed
    __asm dec g_spawnDepth
    __asm popfd
    __asm je noAsync // Replay 0x5EE092 with the original test-cl flags.
    __asm mov ecx, [esi + 0x281d4]
    __asm mov eax, g_spawnResume // 0x5EE09A: native call 0xDAD030, begin/pre-tick/spawn.
    __asm jmp eax
suppressed:
    __asm dec g_spawnDepth
    __asm popfd
noAsync:
    __asm pop esi // Stock 0x5EE0B3..0x5EE0B4: pop esi; ret (no begin/pre-tick/spawn), EAX/countdown preserved.
    __asm ret
}

bool Swap(uint32_t site, const uint8_t* from, const uint8_t* to, uint32_t span,
          uint32_t rangeBegin, uint32_t rangeEnd, volatile LONG& busy) {
    const kntwr_entry_patch::Guard guard(rangeBegin, rangeEnd, &busy);
    return kntwr_entry_patch::Swap8(site, from, to, span, guard, [] {});
}

} // namespace

struct OrderQueue::Node {
    uint8_t bytes[kRecordStride];
    Node* next;
};

OrderQueue::~OrderQueue() { Clear(); }

bool OrderQueue::Stash(const void* frame) {
    const uint32_t count = FrameCount(frame);
    if (count > kFrameCapacity || prepared_ != 0) return false;
    const uint8_t* source = FrameRecords(frame);
    // 0x494EF0 clears destination+0x5000, then copies source+0x5000 bytes from the record base.
    // Validate the complete frame before allocating so a malformed length can never cause a partial stash.
    for (uint32_t i = 0; i < count; ++i) {
        if (Read32(source + i * kRecordStride + kRecordPayload) > kRecordPayload) return false;
    }
    Node* first = nullptr;
    Node* last = nullptr;
    for (uint32_t i = 0; i < count; ++i) {
        Node* node = new (std::nothrow) Node;
        if (!node) {
            while (first) { Node* next = first->next; delete first; first = next; }
            return false;
        }
        memset(node->bytes, 0, sizeof(node->bytes));
        const uint8_t* record = source + i * kRecordStride;
        const uint32_t length = Read32(record + kRecordPayload);
        memcpy(node->bytes, record, length);
        Write32(node->bytes + kRecordPayload, length);
        node->next = nullptr;
        if (last) last->next = node; else first = node;
        last = node;
    }
    if (tail_) tail_->next = first; else head_ = first;
    tail_ = last ? last : tail_;
    size_ += count;
    if (size_ >= kForcedJoinDepth) forced_ = true;
    return true;
}

size_t OrderQueue::Prepend(void* frame) {
    if (prepared_ != 0) return 0;
    const uint32_t current = FrameCount(frame);
    if (current > kFrameCapacity) return 0;
    const size_t room = kFrameCapacity - current;
    const size_t count = size_ < room ? size_ : room;
    if (count == 0) return 0;
    uint8_t* records = FrameRecords(frame);
    memmove(records + count * kRecordStride, records, current * kRecordStride);
    Node* node = head_;
    for (size_t i = 0; i < count; ++i) {
        memcpy(records + i * kRecordStride, node->bytes, kRecordStride);
        node = node->next;
    }
    SetFrameCount(frame, current + static_cast<uint32_t>(count));
    prepared_ = count;
    return count;
}

void OrderQueue::CommitPrepend(size_t count) {
    if (count != prepared_) return;
    while (count--) {
        Node* node = head_;
        head_ = head_->next;
        delete node;
        --size_;
    }
    if (!head_) tail_ = nullptr;
    if (!size_) forced_ = false;
    prepared_ = 0;
}

void OrderQueue::Clear() {
    while (head_) { Node* next = head_->next; delete head_; head_ = next; }
    tail_ = nullptr;
    size_ = 0;
    prepared_ = 0;
    forced_ = false;
}

void BuildPatches(uint32_t imageBase, bool enabled, Patch& gate, Patch& spawn) {
    // region-orders-5c0000-630000.asm:64414-64418 (five complete gate-entry bytes).
    static const uint8_t gateStock[8] = {0x53, 0x55, 0x56, 0x8b, 0xf1, 0x57, 0x80, 0xbe};
    // region-orders-5c0000-630000.asm:51152-51154 (eight complete spawn-guard bytes).
    static const uint8_t spawnStock[8] = {0x74, 0x1f, 0x8b, 0x8e, 0xd4, 0x81, 0x02, 0x00};
    memcpy(gate.stock, gateStock, 8);
    memcpy(spawn.stock, spawnStock, 8);
    memcpy(gate.bytes, gateStock, 8);
    memcpy(spawn.bytes, spawnStock, 8);
    gate.span = 5;
    spawn.span = 8;
    if (!enabled) return;
    MakePatch(Resolve(imageBase, kGateSite), reinterpret_cast<uint32_t>(&GateRoute), 5, gate);
    MakePatch(Resolve(imageBase, kSpawnGuardSite), reinterpret_cast<uint32_t>(&SpawnRoute), 8, spawn);
}

bool Install(uint32_t imageBase) {
    if (g_active) return true;
    g_words[wVersion] = 1;
    g_words[wRequested] = kRequestWord;
    g_gate = Resolve(imageBase, kGateSite);
    g_spawn = Resolve(imageBase, kSpawnGuardSite);
    g_gateResume = g_gate + 5;
    g_spawnResume = g_spawn + 8;
    Patch gate, spawn;
    BuildPatches(imageBase, true, gate, spawn);

    // Fail-safe order: spawn-only still lets the stock gate join/clear pending before every spawn.
    // Never expose gate-only, where a skipped join could be followed by an unguarded second spawn.
    bool spawnInstalled = false;
    for (unsigned i = 0; i < 256 && !spawnInstalled; ++i) {
        spawnInstalled = Swap(g_spawn, spawn.stock, spawn.bytes, spawn.span,
                              Resolve(imageBase, kSpawnBegin), Resolve(imageBase, kSpawnEnd), g_spawnDepth);
    }
    if (!spawnInstalled) return false;
    g_words[wInstalled] |= 2;
    bool gateInstalled = false;
    for (unsigned i = 0; i < 256 && !gateInstalled; ++i) {
        gateInstalled = Swap(g_gate, gate.stock, gate.bytes, gate.span,
                             g_gate, g_gate + (kGateEnd - kGateSite), g_gateDepth);
    }
    if (!gateInstalled) return false; // Inactive spawn-only is benign; Remove() still restores it.
    g_words[wInstalled] |= 1;
    g_words[wGateActive] = 1;
    g_words[wSpawnActive] = 1;
    g_active = 1;
    return true;
}

bool Remove() {
    g_active = 0;
    g_words[wGateActive] = 0;
    g_words[wSpawnActive] = 0;
    Patch gate, spawn;
    // The sites' absolute VAs are recovered from the resolved addresses, so removal needs no image-base global.
    BuildPatches(0x400000u + g_gate - kGateSite, true, gate, spawn);
    bool clean = true;
    if (g_words[wInstalled] & 1) {
        bool restored = false;
        for (unsigned i = 0; i < 256 && !restored; ++i)
            restored = Swap(g_gate, gate.bytes, gate.stock, gate.span,
                            g_gate, g_gate + (kGateEnd - kGateSite), g_gateDepth);
        if (restored) g_words[wInstalled] &= ~1u;
        else return false; // Keep the spawn guard and stash resident; never tear down into gate-only.
    }
    if (g_words[wInstalled] & 2) {
        bool restored = false;
        for (unsigned i = 0; i < 256 && !restored; ++i)
            restored = Swap(g_spawn, spawn.bytes, spawn.stock, spawn.span,
                            g_spawn - (kSpawnGuardSite - kSpawnBegin),
                            g_spawn + (kSpawnEnd - kSpawnGuardSite), g_spawnDepth);
        if (restored) g_words[wInstalled] &= ~2u; else clean = false;
    }
    if (!(g_words[wInstalled] & 1)) {
        // Native teardown still uses kntwr_root_join.h. With the stock gate restored there can be no future stash.
        // Discard old unapplied orders even if spawn restoration needs a retry; spawn-only is native and safe.
        g_orders.Clear();
        g_consecutiveSkips = 0;
        UpdateDepth();
    }
    return clean;
}

void ResetRow() {
    g_orders.Clear();
    g_consecutiveSkips = 0;
    for (uint32_t i = 0; i < kWords; ++i) g_words[i] = 0;
}

void Snapshot(volatile uint32_t* words) {
    for (uint32_t i = 0; i < kWords; ++i) words[i] = g_words[i];
}

} // namespace kntwr_deferred_join
