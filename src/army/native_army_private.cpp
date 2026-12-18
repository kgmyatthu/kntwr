#include "native_army_private.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <string.h>
#include <stddef.h>
#include "formation/kntwr_drag_ladder_hook.h"

// This module executes the pinned native instruction graph, not a C++ numerical
// approximation. Native pointer identity is retained; every explicit memory
// operand is redirected before it executes. Only the participant's own stack,
// copied objects and scratch can be written. No original callee is ever called.
namespace kntwr_army_private {
namespace {
constexpr U kPreferredBase = 0x400000, kPrivateException = 0xE04B4E54;
constexpr U kMemberBytes = 0x660, kFormationBytes = 0x2794;
struct ArenaBlock { U end, bytes, sourceVa, active; };
struct Node { U offset, bytes; uint64_t hash; };
struct Code {
    U base, delta, count, bytes;
    U layoutWord[18];
    bool dragLadder;
    const kntwr_army_instruction* spec;
    Node* node;
    uint8_t* text;
};
Code g_code{};
bool DragLadderRow(U va) { return va == 0x642C90 || va == 0x642C91 || va == 0x642C93; }
bool DragLadderRefusal(U va) { return g_code.dragLadder && DragLadderRow(va); }
const uint8_t* neighborPatches[KNTWR_CLONE_COUNT];
const uint8_t* NeighborPatch(U va) {
    switch (va) {
#define NEIGHBOR_ROW(address, id, span) case address: return neighborPatches[id];
        KNTWR_NEIGHBOR_ROOTS(NEIGHBOR_ROW)
#undef NEIGHBOR_ROW
    default: return nullptr;
    }
}
bool OwnerOnly(U va) { return DragLadderRefusal(va) || NeighborPatch(va); }
__declspec(thread) Bank* g_bank;
U Pointer(const void* p) { return static_cast<U>(reinterpret_cast<uintptr_t>(p)); }
U D(U p) { return *reinterpret_cast<const U*>(p); }
__declspec(noinline) Bank* __cdecl ActiveBank() { return g_bank; }
const kntwr_army_instruction* g_specs;
const U kRegisterOffset[8] = {28, 24, 20, 16, 12, 8, 4, 0};
enum : U {
    BankDelta = offsetof(Bank, imageDelta), BankHint = offsetof(Bank, memberHint),
    BankStackLow = offsetof(Bank, stackLow), BankStackHigh = offsetof(Bank, stackHigh),
    BankHot = offsetof(Bank, hot), BankRecordHeader = offsetof(Bank, recordHeader),
    BankDistanceHeader = offsetof(Bank, distanceHeader), BankRecords = offsetof(Bank, records),
    BankDistances = offsetof(Bank, distances), BankSolverHeader = offsetof(Bank, solverHeader),
    BankOverlayFlag = offsetof(Bank, overlayFlag), BankSolverRows = offsetof(Bank, solverRows),
    BankArena = offsetof(Bank, arena), BankArenaUsed = offsetof(Bank, arenaUsed),
    InstructionBytes = sizeof(kntwr_army_instruction),
    BankObjects = offsetof(Bank, objects), BankObjectRows = offsetof(Bank, object),
    BankGraph = offsetof(Bank, graph)
};
// The final DWORD ends at byte 76; uint64_t alignment adds four tail bytes.
// The generated C initializer array and the gate both use this padded stride.
static_assert(sizeof(kntwr_army_instruction) == 80, "private gate metadata stride");
static_assert(offsetof(kntwr_army_instruction, hash) == 8 &&
              offsetof(kntwr_army_instruction, relocations) == 16 &&
              offsetof(kntwr_army_instruction, base) == 32 &&
              offsetof(kntwr_army_instruction, index) == 36 &&
              offsetof(kntwr_army_instruction, scale) == 40 &&
              offsetof(kntwr_army_instruction, displacement) == 44 &&
              offsetof(kntwr_army_instruction, memory_bytes) == 48 &&
              offsetof(kntwr_army_instruction, write) == 52 &&
              offsetof(kntwr_army_instruction, temporary) == 56 &&
              offsetof(kntwr_army_instruction, address_end) == 64 &&
              offsetof(kntwr_army_instruction, reason) == 72, "private gate metadata fields");
__declspec(naked) void __cdecl IntegerCopy(void* destination, const void* source, U bytes) {
    __asm {
        push esi
        push edi
        mov edi, [esp+12]
        mov esi, [esp+16]
        mov ecx, [esp+20]
        cld
        rep movsb
        pop edi
        pop esi
        ret
    }
}
void Cache(Bank& b, const Object& o) {
    const U slot = o.kind == Kind::Unit ? 0 : o.kind == Kind::Formation ? 1 : 2 + (b.hotCursor++ & 3);
    b.hot[slot] = {o.base, o.bytes, Pointer(b.graph) + o.offset - o.base};
}
uint8_t B(U p) { return *reinterpret_cast<const uint8_t*>(p); }
U Live(U p) { return p + g_code.delta; }
[[noreturn]] void Refuse(Bank& b, Reason reason, U va) {
    // One occurrence has exactly one refusal bucket. The exception discards all
    // private effects and is caught only by its outer invocation boundary.
    if (b.result.reason == Reason::None) { b.result.reason = reason; b.result.va = va; }
    RaiseException(kPrivateException, 0, 0, nullptr);
    __assume(0);
}
[[noreturn]] void RefuseUnknown(Bank& b, UnknownBranch branch, U site, U word, U target, U reportedVa) {
    if (b.result.reason == Reason::None) b.result.unknown = {branch, site, word, target};
    Refuse(b, Reason::UnknownCallee, reportedVa);
}
U Find(U va) {
    U lo = 0, hi = g_code.count;
    while (lo < hi) { const U mid = lo + (hi - lo) / 2;
        if (g_code.spec[mid].va < va) lo = mid + 1; else hi = mid;
    }
    return lo < g_code.count && g_code.spec[lo].va == va ? lo : ~0u;
}
U Register(const U* f, U reg, U originalEsp) {
    static const uint8_t slot[8] = {7, 6, 5, 4, 3, 2, 1, 0};
    return reg == 8 ? 0 : reg == 4 ? originalEsp : f[slot[reg]];
}
U Effective(const kntwr_army_instruction& s, const U* f, U esp) {
    U displacement = s.displacement;
    if (s.address_end >= 4 && (s.relocations & (1u << (s.address_end - 4)))) displacement += g_code.delta;
    return Register(f, s.base, esp) + Register(f, s.index, esp) * s.scale + displacement;
}
void SetRegister(U* f, U reg, U value) {
    static const uint8_t slot[8] = {7, 6, 5, 4, 3, 2, 1, 0};
    f[slot[reg]] = value;
}
U ObjectAt(const Bank& b, U address, U bytes) {
    // Fixed bounded range table: no per-operand hash/map, graph walk or member
    // scan. Unit/formation are first; only written members enter this table.
    for (U i = 0; i < b.objects; ++i) {
        const Object& o = b.object[i];
        if (address >= o.base && address - o.base < o.bytes) {
            if (bytes > o.bytes - (address - o.base)) return ~1u;
            return i;
        }
        // A wider read must not skip a captured byte by starting just before it.
        if (address < o.base && bytes > o.base - address) return ~1u;
    }
    return ~0u;
}
U AddObject(Bank& b, U base, U bytes, Kind kind, U va) {
    if (!base || !bytes || base + bytes < base) Refuse(b, Reason::Unreadable, va);
    const U present = ObjectAt(b, base, bytes);
    if (present < b.objects) return present;
    for (U i = 0; i < b.objects; ++i) {
        const Object& o = b.object[i];
        if (base < o.base + o.bytes && o.base < base + bytes) Refuse(b, Reason::GraphOverflow, va);
    }
    const U offset = (b.used + 15u) & ~15u;
    if (b.objects == kMaxObjects || offset > kGraphBytes || bytes > kGraphBytes - offset)
        Refuse(b, Reason::GraphOverflow, va);
    const U index = b.objects++;
    b.object[index] = {base, bytes, offset, kind};
    IntegerCopy(b.pristine + offset, reinterpret_cast<const void*>(base), bytes);
    IntegerCopy(b.graph + offset, b.pristine + offset, bytes);
    Cache(b, b.object[index]);
    b.used = offset + bytes;
    return index;
}
bool MemberClass(U cls) {
    U count = 0; const auto* words = kntwr_army_private_tables(&count);
    for (U i = 0; i < count; ++i)
        if (words[i].value == 0x5CCF10 && Live(words[i].address - 0xE0) == cls) return true;
    return false;
}
void CaptureMember(Bank& b, U base, U address, U bytes, U va) {
    // The instruction's base register may point inside a member subobject.
    // Match the written range, not that register, against owned membership.
    U owner = 0;
    for (U group = 0; !owner && group < (b.memberGroups ? b.memberGroups : 1); ++group) {
        const U list = b.memberGroups ? b.memberLists[group] : b.memberList;
        const U count = b.memberGroups ? b.memberCounts[group] : b.memberCount;
        for (U i = 0; i < count; ++i) {
            const U candidate = D(list + i * 4);
            if (address >= candidate && address - candidate < kMemberBytes &&
                bytes <= kMemberBytes - (address - candidate)) { owner = candidate; break; }
        }
    }
    if (!owner) Refuse(b, Reason::ForeignWrite, va);
    base = owner;
    if (!MemberClass(D(base))) Refuse(b, Reason::UnknownMember, va);
    if (va != 0x581B8F) {
        for (U i = 0; i < b.objects; ++i) {
            Object& o = b.object[i];
            if (o.kind != Kind::MemberFlag || o.base != base + 0xF1) continue;
            for (U j = 0; j < b.objects; ++j)
                if (i != j && base < b.object[j].base + b.object[j].bytes &&
                    b.object[j].base < base + kMemberBytes) Refuse(b, Reason::GraphOverflow, va);
            // A later legacy member write promotes the byte COW, preserving
            // the command's private flag and the full native preimage.
            const uint8_t flag = b.graph[o.offset];
            const U offset = i + 1 == b.objects && b.used == o.offset + 1 ? o.offset : (b.used + 15u) & ~15u;
            if (offset > kGraphBytes || kMemberBytes > kGraphBytes - offset) Refuse(b, Reason::GraphOverflow, va);
            IntegerCopy(b.pristine + offset, reinterpret_cast<const void*>(base), kMemberBytes);
            IntegerCopy(b.graph + offset, b.pristine + offset, kMemberBytes);
            b.graph[offset + 0xF1] = flag;
            o = {base, kMemberBytes, offset, Kind::Member};
            for (auto& range : b.hot)
                if (range.base >= base && range.base - base < kMemberBytes) range = {};
            Cache(b, o); b.used = offset + kMemberBytes;
            return;
        }
    }
    if (b.members == kMaxMembers) Refuse(b, Reason::MemberOverflow, va);
    if (va == 0x581B8F) {
        if (address != base + 0xF1 || bytes != 1) Refuse(b, Reason::ForeignWrite, va);
        AddObject(b, address, 1, Kind::MemberFlag, va);
    } else {
        AddObject(b, base, kMemberBytes, Kind::Member, va);
    }
    ++b.members;
}
bool QueueClass(U cls, U command, U delta) {
    if (cls == 0x1324B54) { const U s = D(command + 0x1C) - delta; return s == 0x1450BDC || s == 0x1450BE4; }
    return cls == 0x1325428 || cls == 0x1325470 || cls == 0x1324DA0 || cls == 0x13254D8;
}
void CaptureFormation(Bank& b, U f, bool strict) {
    const U existing = ObjectAt(b, f, kFormationBytes);
    if (existing < b.objects && b.object[existing].kind == Kind::Formation) return;
    AddObject(b, f, kFormationBytes, Kind::Formation, 0x580A30);
    if (strict && (D(f) != Live(0x13211D8) || B(f + 0x2790) || B(f + 0x2791))) Refuse(b, Reason::Eligibility, 0x580A30);
    if (strict && D(f + 0x18) && B(f + 0x515) && (B(f + 0x508) != 1 || B(f + 0x498)) && !D(f + 0x460))
        Refuse(b, Reason::Allocation, 0x580B1F);
    const U n = D(f + 0x18), data = D(f + 0x1C);
    if (n > kScratchCapacity) Refuse(b, Reason::Growth, 0x53C180);
    if (n) AddObject(b, data, n * 4, Kind::Vector, 0x580A30);
    if (f == D(b.unit + 0xADC)) { b.memberList = data; b.memberCount = n; }
    if (b.memberGroups == 8) Refuse(b, Reason::GraphOverflow, 0x580A30);
    b.memberLists[b.memberGroups] = data; b.memberCounts[b.memberGroups++] = n;
    const U aggregate = D(f + 0x630);
    if (aggregate) {
        AddObject(b, aggregate, 0x14, Kind::Vector, 0x53C180);
        const U count = D(aggregate + 0xC), rows = D(aggregate + 0x10);
        if (count > kScratchCapacity) Refuse(b, Reason::Growth, 0x53C180);
        if (count) AddObject(b, rows, count * 4, Kind::Vector, 0x53C180);
    }
    // 555CA0 / 5373F0 reorder these owned 12-byte assignment rows in place.
    const U rowCapacity = D(f + 0x51C), rowCount = D(f + 0x520), rows = D(f + 0x524);
    if (rowCapacity > kScratchCapacity || rowCount > rowCapacity) Refuse(b, Reason::Growth, 0x5373F0);
    if (rowCapacity) AddObject(b, rows, rowCapacity * 12, Kind::Vector, 0x5373F0);
    const U count = D(f + 0x460);
    if (count > 8) Refuse(b, Reason::UnknownQueue, 0x580A30);
    for (U i = 0; i < count; ++i) {
        const U command = D(f + 0x420 + i * 8), bytes = D(f + 0x424 + i * 8);
        if (!command || bytes < 0x20 || bytes > 4096) Refuse(b, Reason::UnknownQueue, 0x580A30);
        if (!QueueClass(D(command) - b.imageDelta, command, b.imageDelta)) Refuse(b, Reason::UnknownQueue, D(command));
        AddObject(b, command, bytes, Kind::Queue, 0x580A30);
    }
}
void Capture(Bank& b, U receiver, bool strict) {
    b.unit = receiver;
    AddObject(b, receiver, 0xE38, Kind::Unit, 0x581F30);
    if (!strict) return;
    if (D(receiver + 0xD68) != Live(0x1320F28) || D(receiver + 0xD6C) != Live(0x1450908))
        Refuse(b, Reason::Eligibility, 0x582530);
    const U count = D(receiver + 0xACC), list = D(receiver + 0xAD0);
    if (!count || count > 8) Refuse(b, Reason::Eligibility, 0x581F30);
    AddObject(b, list, count * 4, Kind::Vector, 0x581F30);
    for (U i = 0; i < count; ++i) CaptureFormation(b, D(list + i * 4), true);
    const U attached = D(receiver + 0x1F4);
    if (attached) {
        AddObject(b, attached, 0x18, Kind::Attached, 0x581F30);
        const U n = D(attached + 0x10), rows = D(attached + 0x14);
        if (n > 64) Refuse(b, Reason::GraphOverflow, 0x581F30);
        if (n) AddObject(b, rows, n * 4, Kind::Attached, 0x581F30);
    }
    // These pointer-owned buffers are part of the unit's history/target graph,
    // not frozen foreign inputs (5821B0/5828A0/582B60).
    const U targetCapacity = D(receiver + 0xA98), targetRows = D(receiver + 0xA94);
    if (targetCapacity > kScratchCapacity) Refuse(b, Reason::GraphOverflow, 0x5821B0);
    if (targetCapacity) AddObject(b, targetRows, targetCapacity * 4, Kind::Vector, 0x5821B0);
    for (U index = 0; index < 2; ++index) {
        const U offset = index ? 0xD04 : 0xCF0;
        const U history = D(receiver + offset), capacity = D(receiver + offset - 4);
        if (capacity > kScratchCapacity) Refuse(b, Reason::GraphOverflow, 0x582B60);
        if (capacity) AddObject(b, history, capacity * 12, Kind::Vector, 0x582B60);
    }
    if (B(Live(0x1459B00))) {
        const U manager = D(Live(0x15F8BC0));
        if (!manager || D(Live(0x15F9054)) || D(manager + 0x18) || B(manager + 0x1C))
            Refuse(b, Reason::Callback, 0xDACDC0);
    }
}
U ArenaAllocate(Bank& b, U bytes, U va) {
    const U start = (b.arenaUsed + 15u) & ~15u;
    if (!bytes || bytes > kContainerBytes - sizeof(ArenaBlock) ||
        start > kContainerBytes - sizeof(ArenaBlock) - bytes)
        Refuse(b, Reason::Allocation, va);
    auto* block = reinterpret_cast<ArenaBlock*>(b.arena + start);
    block->end = (start + sizeof(ArenaBlock) + bytes + 15u) & ~15u;
    block->bytes = bytes; block->sourceVa = va; block->active = 1;
    b.arenaUsed = block->end;
    return Pointer(block + 1);
}
void ArenaFree(Bank& b, U pointer, U va) {
    if (!pointer) return;
    for (U at = 0; at < b.arenaUsed;) {
        auto* block = reinterpret_cast<ArenaBlock*>(b.arena + at);
        if (block->end < at + sizeof(ArenaBlock) || block->end > b.arenaUsed ||
            block->bytes > block->end - at - sizeof(ArenaBlock)) Refuse(b, Reason::Allocation, va);
        if (pointer == Pointer(block + 1)) {
            if (!block->active) Refuse(b, Reason::Allocation, va);
            block->active = 0;
            return;
        }
        at = block->end;
    }
    // An arena destructor must never release a pointer from the frozen world.
    Refuse(b, Reason::Allocation, va);
}
void RejectArenaEscape(Bank& b, const uint8_t* bytes, U count) {
    for (U i = 0; i + 4 <= count; i += 4) {
        const U value = *reinterpret_cast<const U*>(bytes + i);
        if (value < Pointer(b.arena) || value - Pointer(b.arena) >= b.arenaUsed) continue;
        for (U at = 0; at < b.arenaUsed;) {
            const auto* block = reinterpret_cast<const ArenaBlock*>(b.arena + at);
            if (block->end < at + sizeof(ArenaBlock) || block->end > b.arenaUsed ||
                block->bytes > block->end - at - sizeof(ArenaBlock)) Refuse(b, Reason::Allocation, 0x7F2D70);
            if (value >= Pointer(block + 1) && value - Pointer(block + 1) < block->bytes)
                Refuse(b, Reason::Allocation, block->sourceVa);
            at = block->end;
        }
        Refuse(b, Reason::Allocation, 0x7F2D70);
    }
}
void Finish(Bank& b) {
    Result& r = b.result;
    r.bytes = b.used; r.memberCount = b.members; r.spanCount = b.objects;
    if (b.arenaUsed) RejectArenaEscape(b, reinterpret_cast<const uint8_t*>(&r.eax), sizeof(r.eax));
    for (U i = 0; i < b.objects; ++i) {
        const Object& o = b.object[i];
        if (b.arenaUsed) RejectArenaEscape(b, b.graph + o.offset, o.bytes);
        r.spans[i] = {o.base, o.bytes, Hash(b.pristine + o.offset, o.bytes), o.offset, o.kind,
                      memcmp(b.pristine + o.offset, b.graph + o.offset, o.bytes) ? 1u : 0u};
        memcpy(r.data + o.offset, b.graph + o.offset, o.bytes);
    }
    if (b.arenaUsed)
        for (U i = 0; i < r.recorderCount; ++i)
            RejectArenaEscape(b, reinterpret_cast<const uint8_t*>(r.recorder[i].word), sizeof(r.recorder[i].word));
}
void __cdecl ResolveMemory(U* frame) {
    Bank& b = *g_bank;
    const U index = frame[10];
    if (index >= g_code.count) Refuse(b, Reason::SourceMismatch, 0);
    const auto& s = g_code.spec[index];
    // A true completion would destruct the command and compact its queue. The
    // whole occurrence is discarded before even the private completion store.
    if (s.va == 0x581BA2 && (frame[7] & 0xFF)) Refuse(b, Reason::Transition, s.va);
    if (s.va == 0x54C71A && frame[7]) {
        const U selected = frame[7], existing = ObjectAt(b, selected, kFormationBytes);
        if (existing >= b.objects || b.object[existing].kind != Kind::Formation) {
            // The selector may choose a different formation from this unit's
            // owned roster. Capture only the chosen one, not unused candidates.
            if (frame[1] != b.unit) Refuse(b, Reason::ForeignWrite, s.va);
            const U count = D(b.unit + 0xAB0), roster = D(b.unit + 0xAB4);
            if (!count || count > kScratchCapacity) Refuse(b, Reason::GraphOverflow, s.va);
            bool owned = false;
            for (U i = 0; i < count; ++i) if (D(roster + i * 4) == selected) { owned = true; break; }
            if (!owned) Refuse(b, Reason::ForeignWrite, s.va);
            AddObject(b, roster, count * 4, Kind::Vector, s.va);
            CaptureFormation(b, selected, true);
        }
    }
    const U esp = frame[3] + 16, address = Effective(s, frame, esp);
    b.memberHint = Register(frame, s.base, esp);
    SetRegister(frame, s.temporary, Translate(b, address, s.memory_bytes, s.write != 0, s.va));
}
void __cdecl ResolveString(U* frame) {
    Bank& b = *g_bank; const auto& s = g_code.spec[frame[10]];
    const U n = (s.condition & 2) ? frame[6] : 1, width = s.memory_bytes;
    if (n > kGraphBytes / width) Refuse(b, Reason::GraphOverflow, s.va);
    const bool backwards = (frame[8] & 0x400) != 0;
    const U delta = backwards ? 0u - width : width;
    U source = frame[1], destination = frame[0];
    // MOVS/STOS have overlap-sensitive, direction-sensitive native semantics.
    for (U i = 0; i < n; ++i) {
        U value = frame[7];
        if (!(s.condition & 1)) {
            const U p = Translate(b, source, width, false, s.va);
            value = width == 1 ? B(p) : width == 2 ? *reinterpret_cast<const uint16_t*>(p) : D(p);
        }
        b.memberHint = destination;
        const U p = Translate(b, destination, width, true, s.va);
        if (width == 1) *reinterpret_cast<uint8_t*>(p) = static_cast<uint8_t>(value);
        else if (width == 2) *reinterpret_cast<uint16_t*>(p) = static_cast<uint16_t>(value);
        else *reinterpret_cast<U*>(p) = value;
        if (!(s.condition & 1)) source += delta;
        destination += delta;
    }
    frame[0] = destination;
    if (!(s.condition & 1)) frame[1] = source;
    if (s.condition & 2) frame[6] = 0;
}
__declspec(naked) void RecorderReturn() { __asm { ret } }
bool ArenaCall(Bank& b, const kntwr_army_instruction& s, U target, U esp, U* frame) {
    struct Site { U va, target, stride, fixed; };
    static const Site sites[] = {
        {0x7F2DAF, 0x10D3140, 1, 0x3C}, {0x63EC0F, 0x10D3140, 1, 0x98},
        {0x63EC2A, 0x10D3140, 1, 0xA4}, {0x62A173, 0x444B40, 4, 0},
        {0x62A195, 0x444B40, 4, 0}, {0x6240D6, 0x444B40, 4, 0},
        {0x6240F9, 0x444B40, 4, 0}, {0x6210A8, 0x4FFCF0, 36, 0},
        {0x62A1C4, 0xFF7EF0, 0, 0}, {0x623C0E, 0xFF7EF0, 0, 0},
        {0x6229B4, 0xFF7EF0, 0, 0}, {0x624137, 0xFF7EF0, 0, 0},
        {0x555DDD, 0xFF7EF0, 0, 0}, {0x576B90, 0x126E016, 0, 0x3C},
        {0x62501E, 0x126E016, 0, 0x98}, {0x62504E, 0x126E016, 0, 0xA4}
    };
    for (const Site& site : sites) {
        if (site.va != s.va) continue;
        if (s.kind != KNTWR_ARMY_CALL || target != site.target) Refuse(b, Reason::SourceMismatch, s.va);
        const U first = D(esp);
        if (site.stride) {
            if ((site.fixed && first != site.fixed) || first > kContainerBytes / site.stride ||
                (site.stride != 1 && D(esp + 4))) Refuse(b, Reason::Allocation, s.va);
            frame[7] = ArenaAllocate(b, first * site.stride, s.va);
        } else {
            if (site.fixed && D(esp + 4) != site.fixed) Refuse(b, Reason::Allocation, s.va);
            ArenaFree(b, first, s.va);
        }
        return true;
    }
    return false;
}
bool CopiedLayoutWord(U address, U target) {
    // The infantry ctor writes a shared vtable copy. Authenticate its complete
    // contents for this occurrence, not at process initialization before ctor.
    const U copy = Live(0x18ED2A0), source = Live(0x1333AA8);
    if (address < copy || address - copy >= 0x48 || ((address - copy) & 3)) return false;
    for (U i = 0; i < 18; ++i) {
        const U expected = i == 9 ? Live(0x18ED200) : g_code.layoutWord[i];
        if (!expected || D(copy + i * 4) != expected ||
            (i != 9 && D(source + i * 4) != expected)) return false;
    }
    return D(address) == target;
}
bool RegisteredWord(U address, U target) {
    U count = 0; const auto* words = kntwr_army_private_tables(&count);
    for (U i = 0; i < count; ++i)
        if (Live(words[i].address) == address && Live(words[i].value) == target) return true;
    return CopiedLayoutWord(address, target);
}
U ResolveTarget(U* frame, const kntwr_army_instruction& s, U esp) {
    Bank& b = *g_bank;
    U target = s.target, word = 0;
    if (!target) {
        if (s.condition) {
            target = Register(frame, s.condition - 1, esp);
            if (s.va == 0x811902) {
                // 8118F0 adjusts ECX to the nav node's +8 subobject and loads
                // its vtable+2C into EAX. A known target alone is insufficient:
                // authenticate the actual word, even though this is JMP EAX.
                const U object = Register(frame, 1, esp);
                const U table = D(Translate(b, object, 4, false, s.va));
                word = table + 0x2C;
                if (D(Translate(b, word, 4, false, s.va)) != target || !RegisteredWord(word, target))
                    RefuseUnknown(b, UnknownBranch::NavWord, s.va, word, target, s.va);
            }
        }
        else {
            word = Effective(s, frame, esp);
            target = D(Translate(b, word, 4, false, s.va));
            // Virtual dispatch words must belong to the source-pinned table set.
            if (!RegisteredWord(word, target))
                RefuseUnknown(b, UnknownBranch::IndirectWord, s.va, word, target, s.va);
        }
        target -= b.imageDelta;
    }
    if ((target == 0x10D3140 || target == 0x444B40 || target == 0x4FFCF0 ||
         target == 0xFF7EF0 || target == 0x126E016) && ArenaCall(b, s, target, esp, frame))
        return Pointer(RecorderReturn);
    if (target == 0xDACDC0) {
        if (s.kind != KNTWR_ARMY_CALL)
            RefuseUnknown(b, UnknownBranch::RecorderKind, s.va, word, Live(target), s.va);
        if (b.result.recorderCount == kMaxRecorders) Refuse(b, Reason::RecorderOverflow, s.va);
        RecorderTuple& tuple = b.result.recorder[b.result.recorderCount++];
        for (U i = 0; i < 5; ++i) tuple.word[i] = D(esp + i * 4);
        if (tuple.word[0] != Live(0x1324BD8) || tuple.word[2] || tuple.word[3] || tuple.word[4] != 0x2CC)
            Refuse(b, Reason::Callback, s.va);
        return Pointer(RecorderReturn);
    }
    const U index = Find(target);
    if (index == ~0u) RefuseUnknown(b, UnknownBranch::TargetMissing, s.va, word, Live(target), target);
    return Pointer(g_code.text + g_code.node[index].offset);
}
void __cdecl ResolveCall(U* frame) {
    const auto& s = g_code.spec[frame[10]];
    const U target = ResolveTarget(frame, s, frame[3] + 12);
    frame[10] = frame[9]; // original emitted continuation becomes native return
    frame[9] = target;
}
void __cdecl ResolveJump(U* frame) {
    const auto& s = g_code.spec[frame[10]];
    frame[9] = ResolveTarget(frame, s, frame[3] + 12);
}
void __cdecl ResolveRefusal(U* frame) {
    const auto& s = g_code.spec[frame[10]];
    const Reason reason = OwnerOnly(s.va) ? Reason::Callback : static_cast<Reason>(s.reason);
    if (reason == Reason::UnknownCallee)
        RefuseUnknown(*g_bank, UnknownBranch::InstructionRefusal, s.va, 0, s.target ? Live(s.target) : 0, s.va);
    Refuse(*g_bank, reason, s.va);
}
// Cold call/dispatch paths preserve the entire FP environment. The operand hot
// gate below is handwritten integer-only x86 and never executes FXSAVE/FXRSTOR.
#define PRIVATE_GATE(name, helper, cleanup) \
    __declspec(naked) void name() { \
        __asm pushfd \
        __asm pushad \
        __asm mov ebp, esp \
        __asm sub esp, 528 \
        __asm and esp, 0FFFFFFF0h \
        __asm fxsave [esp] \
        __asm cld \
        __asm push ebp \
        __asm call helper \
        __asm add esp, 4 \
        __asm fxrstor [esp] \
        __asm mov esp, ebp \
        __asm popad \
        __asm popfd \
        __asm ret cleanup \
    }
// Saved frame is PUSHFD/PUSHAD; native ESP predates temp/index/return (48 bytes).
// The six-range hit path touches no floating-point/SIMD register or compiler
// helper except the pointer-only TLS accessor (no arithmetic/CRT/allocations).
__declspec(naked) void MemoryGate() {
    __asm {
        pushfd
        pushad
        mov ebp, esp
        call ActiveBank
        mov ebx, eax
        mov esi, [ebp+40]
        imul esi, InstructionBytes
        add esi, g_specs
        mov edi, [esi+44]
        cmp dword ptr [esi], 0581BA2h
        je memory_cold
        cmp dword ptr [esi], 054C71Ah
        je memory_cold
        mov eax, [esi+32]
        cmp eax, 8
        je memory_no_base
        cmp eax, 4
        jne memory_base_register
        lea eax, [ebp+48]
        jmp memory_add_base
    memory_base_register:
        mov eax, [kRegisterOffset+eax*4]
        mov eax, [ebp+eax]
    memory_add_base:
        add edi, eax
        mov [ebx+BankHint], eax
    memory_no_base:
        mov eax, [esi+36]
        cmp eax, 8
        je memory_relocation
        cmp eax, 4
        jne memory_index_register
        lea eax, [ebp+48]
        jmp memory_add_index
    memory_index_register:
        mov eax, [kRegisterOffset+eax*4]
        mov eax, [ebp+eax]
    memory_add_index:
        imul eax, [esi+40]
        add edi, eax
    memory_relocation:
        mov ecx, [esi+64]
        cmp ecx, 4
        jb memory_stack
        sub ecx, 4
        mov eax, [esi+16]
        bt eax, ecx
        jnc memory_stack
        add edi, [ebx+BankDelta]
    memory_stack:
        mov ecx, [esi+48]
        test ecx, ecx
        jz memory_cold
        mov eax, edi
        add eax, ecx
        jc memory_cold
        cmp edi, [ebx+BankStackLow]
        jb memory_scratch
        cmp eax, [ebx+BankStackHigh]
        jbe memory_identity
    memory_scratch:
        mov eax, edi
        sub eax, [ebx+BankDelta]
        sub eax, 014A3ED8h
        cmp eax, 20
        jae memory_distance_header
        add ecx, eax
        cmp ecx, 20
        ja memory_cold
        lea eax, [ebx+eax+BankRecordHeader]
        jmp memory_done
    memory_distance_header:
        mov eax, edi
        sub eax, [ebx+BankDelta]
        sub eax, 014A3EC4h
        cmp eax, 20
        jae memory_solver_header
        add ecx, eax
        cmp ecx, 20
        ja memory_cold
        lea eax, [ebx+eax+BankDistanceHeader]
        jmp memory_done
    memory_solver_header:
        mov eax, edi
        sub eax, [ebx+BankDelta]
        sub eax, 014A409Ch
        cmp eax, 24
        jae memory_overlay_flag
        add ecx, eax
        cmp ecx, 24
        ja memory_cold
        lea eax, [ebx+eax+BankSolverHeader]
        jmp memory_done
    memory_overlay_flag:
        mov eax, edi
        sub eax, [ebx+BankDelta]
        sub eax, 018ED160h
        cmp eax, 4
        jae memory_record_backing
        add ecx, eax
        cmp ecx, 4
        ja memory_cold
        lea eax, [ebx+eax+BankOverlayFlag]
        jmp memory_done
    memory_record_backing:
        lea edx, [ebx+BankRecords]
        mov eax, edi
        sub eax, edx
        cmp eax, 28672
        jae memory_distance_backing
        add ecx, eax
        cmp ecx, 28672
        ja memory_cold
        jmp memory_identity
    memory_distance_backing:
        lea edx, [ebx+BankDistances]
        mov eax, edi
        sub eax, edx
        cmp eax, 4096
        jae memory_solver_backing
        add ecx, eax
        cmp ecx, 4096
        ja memory_cold
        jmp memory_identity
    memory_solver_backing:
        lea edx, [ebx+BankSolverRows]
        mov eax, edi
        sub eax, edx
        cmp eax, 4096
        jae memory_arena
        add ecx, eax
        cmp ecx, 4096
        ja memory_cold
        jmp memory_identity
    memory_arena:
        lea edx, [ebx+BankArena]
        mov eax, edi
        sub eax, edx
        cmp eax, 131072
        jae memory_hot_ranges
        add ecx, eax
        cmp ecx, [ebx+BankArenaUsed]
        ja memory_cold
        jmp memory_identity
    memory_hot_ranges:
        lea edx, [ebx+BankHot]
        mov ecx, 6
    memory_range:
        mov eax, edi
        sub eax, [edx]
        cmp eax, [edx+4]
        jae memory_next_range
        add eax, [esi+48]
        jc memory_cold
        cmp eax, [edx+4]
        ja memory_cold
        mov eax, edi
        add eax, [edx+8]
        jmp memory_done
    memory_next_range:
        add edx, 12
        dec ecx
        jnz memory_range
        // Cold own blocks and previously written members still require address
        // translation; foreign reads pass through with integer-only machinery.
        mov ecx, [ebx+BankObjects]
        lea edx, [ebx+BankObjectRows]
        test ecx, ecx
        jz memory_foreign
    memory_object:
        mov eax, edi
        sub eax, [edx]
        cmp eax, [edx+4]
        jae memory_next_object
        add eax, [esi+48]
        jc memory_cold
        cmp eax, [edx+4]
        ja memory_cold
        mov eax, edi
        sub eax, [edx]
        add eax, [edx+8]
        lea eax, [ebx+eax+BankGraph]
        jmp memory_done
    memory_next_object:
        cmp edi, [edx]
        jae memory_skip_overlap
        mov eax, edi
        add eax, [esi+48]
        jc memory_cold
        cmp eax, [edx]
        ja memory_cold
    memory_skip_overlap:
        add edx, 16
        dec ecx
        jnz memory_object
    memory_foreign:
        cmp dword ptr [esi+52], 0
        jne memory_cold
        jmp memory_identity
    memory_identity:
        mov eax, edi
    memory_done:
        mov ecx, [esi+56]
        mov ecx, [kRegisterOffset+ecx*4]
        mov [ebp+ecx], eax
        mov esp, ebp
        popad
        popfd
        ret 4
    memory_cold:
        // First encounter of a cold own block or member COW. Only this miss
        // path enters C++; IntegerCopy uses REP MOVSB, never a CRT allocator.
        sub esp, 528
        and esp, 0FFFFFFF0h
        fxsave [esp]
        cld
        push ebp
        call ResolveMemory
        add esp, 4
        fxrstor [esp]
        mov esp, ebp
        popad
        popfd
        ret 4
    }
}
PRIVATE_GATE(StringGate, ResolveString, 4)
PRIVATE_GATE(CallGate, ResolveCall, 0)
PRIVATE_GATE(JumpGate, ResolveJump, 4)
PRIVATE_GATE(RefusalGate, ResolveRefusal, 4)
#undef PRIVATE_GATE
struct Writer {
    uint8_t* p; U at, origin;
    void Byte(U value) { if (p) p[at] = static_cast<uint8_t>(value); ++at; }
    void Word(U value) { for (U i = 0; i < 4; ++i) Byte(value >> (i * 8)); }
    void Copy(const uint8_t* bytes, U count) { for (U i = 0; i < count; ++i) Byte(bytes[i]); }
    void Relative(U opcode, U target) { Byte(opcode); Word(target - (origin + at + 4)); }
    void Gate(U index, U gate) { Byte(0x68); Word(index); Relative(0xE8, gate); }
};
U CodeAddress(U va) {
    const U index = Find(va);
    return index == ~0u ? 0 : Pointer(g_code.text) + g_code.node[index].offset;
}
// These pinned private bodies compare a static guard in EAX with [TLS+8].
// Their cold edges refuse at 126DF40; never base that choice on the worker.
bool EpochCompare(U va) {
    switch (va) {
    case 0x4F4E74: case 0x4FFFC7: case 0x502C6D: case 0x57B1B8: case 0x57B1D2:
    case 0x584A74: case 0x584A8E: case 0x67A7AB: case 0x7FD091: case 0x7FD0AB:
        return true;
    default: return false;
    }
}
bool Emit(U index, uint8_t* output, U origin, U& bytes) {
    const auto& s = g_code.spec[index];
    const uint8_t* source = reinterpret_cast<const uint8_t*>(Live(s.va));
    Writer w{output, 0, origin};
    if (OwnerOnly(s.va)) {
        // A speculative worker cannot reproduce an installed owner's effects.
        w.Gate(index, Pointer(RefusalGate)); w.Byte(0xCC);
        bytes = w.at;
        return true;
    }
    if (EpochCompare(s.va)) {
        w.Byte(0x83); w.Byte(0xF8); w.Byte(0xFE); // cmp eax,-2; jg init iff not completed
    } else if (s.va == 0x18F0209 || s.va == 0x18F0D02 || s.va == 0x18ED03A) {
        // Overlay PIC thunks pop the call's return as an image-identity base.
        // An emitted continuation is not that identity, so push the pinned
        // native PC explicitly and enter the next translated row.
        if (s.kind != KNTWR_ARMY_CALL || s.target != s.fallthrough) return false;
        w.Byte(0x68); w.Word(Live(s.fallthrough));
    } else if (s.va == 0x18F0D0D) {
        // The R2 shim compares its grandparent's return PC with 18F0A96.
        // Translate that code identity, not EAX or the arithmetic producing it.
        // CALL's native return points at its row-local JMP, ten bytes into Gate.
        const U caller = Find(0x18F0A91);
        if (caller == ~0u || g_code.spec[caller].kind != KNTWR_ARMY_CALL) return false;
        const U continuation = output ? Pointer(g_code.text) + g_code.node[caller].offset + 10 : 0;
        w.Byte(0x81); w.Byte(0x7C); w.Byte(0x24); w.Byte(0x58); w.Word(continuation);
    } else switch (s.kind) {
    case KNTWR_ARMY_REFUSE: w.Gate(index, Pointer(RefusalGate)); w.Byte(0xCC); break;
    case KNTWR_ARMY_WARM: for (U i = 0; i < s.size; ++i) w.Byte(0x90); break;
    case KNTWR_ARMY_CALL: w.Gate(index, Pointer(CallGate)); break;
    case KNTWR_ARMY_JUMP: w.Gate(index, Pointer(JumpGate)); w.Byte(0xCC); break;
    case KNTWR_ARMY_CONDITIONAL: {
        const U target = CodeAddress(s.target);
        if (output && !target) return false;
        w.Byte(0x0F); w.Byte(0x80 | s.condition); w.Word(target - (origin + w.at + 4));
        break;
    }
    case KNTWR_ARMY_STRING: w.Gate(index, Pointer(StringGate)); break;
    case KNTWR_ARMY_MEMORY: {
        w.Byte(0x50 + s.temporary); w.Gate(index, Pointer(MemoryGate));
        if (!s.modrm) {
            // A0..A3 moffs encodings have an implicit accumulator, no ModR/M.
            U opcode = 0; while (opcode < s.size && (source[opcode] == 0x66 || source[opcode] == 0x67)) w.Byte(source[opcode++]);
            const U op = source[opcode];
            if (op < 0xA0 || op > 0xA3) return false;
            w.Byte(op == 0xA0 ? 0x8A : op == 0xA1 ? 0x8B : op == 0xA2 ? 0x88 : 0x89);
            w.Byte(s.temporary);
        } else {
            w.Copy(source, s.modrm);
            w.Byte((source[s.modrm] & 0x38) | s.temporary);
            w.Copy(source + s.address_end, s.size - s.address_end);
        }
        if (source[0] == 0xFF && (source[s.modrm] & 0x38) == 0x30) {
            // PUSH [mem]: keep its result, remove the temporary below it.
            w.Byte(0x8B); w.Byte(0x44 | (s.temporary << 3)); w.Byte(0x24); w.Byte(0x04);
            w.Byte(0x8F); w.Byte(0x04); w.Byte(0x24);
        } else w.Byte(0x58 + s.temporary);
        break;
    }
    default: w.Copy(source, s.size); break;
    }
    if (s.kind != KNTWR_ARMY_RETURN && s.kind != KNTWR_ARMY_JUMP && s.kind != KNTWR_ARMY_REFUSE) {
        const U target = CodeAddress(s.fallthrough);
        if (output && !target) return false;
        w.Relative(0xE9, target);
    }
    bytes = w.at;
    return true;
}
uint64_t SourceHash(const kntwr_army_instruction& s) {
    uint8_t bytes[16];
    if (s.size > sizeof(bytes)) return 0;
    memcpy(bytes, reinterpret_cast<const void*>(Live(s.va)), s.size);
    for (U i = 0; i < s.size; ++i) if (s.relocations & (1u << i)) {
        if (i + 4 > s.size) return 0;
        U word; memcpy(&word, bytes + i, 4); word -= g_code.delta; memcpy(bytes + i, &word, 4);
    }
    return Hash(bytes, s.size);
}
bool SourceMatches(const kntwr_army_instruction& s) {
    if (const auto* patch = NeighborPatch(s.va)) {
        // Each overlapping W9 row is a six-byte stack allocation. The entire
        // rel32 fits inside it; all following rows retain their own source pins.
        return s.size == 6 && !memcmp(reinterpret_cast<const void*>(Live(s.va)), patch, 8);
    }
    if (DragLadderRefusal(s.va)) {
        const U bytes = s.va == 0x642C90 ? 1u : s.va == 0x642C91 ? 2u : 5u;
        return s.size == bytes && kntwr_drag_ladder_hook::MatchesInstalled(g_code.base);
    }
    return SourceHash(s) == s.hash;
}
int BoundaryFilter(U code, Bank& b) {
    if (code == kPrivateException) return EXCEPTION_EXECUTE_HANDLER;
    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR || code == EXCEPTION_ILLEGAL_INSTRUCTION || code == EXCEPTION_STACK_OVERFLOW) {
        if (b.result.reason == Reason::None) b.result.reason = Reason::Unreadable;
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
__declspec(naked) U __cdecl Invoke(U entry, U receiver, const U* args, U count, U* stackOk) {
    __asm {
        push ebp
        mov ebp, esp
        push ebx
        push esi
        push edi
        mov ebx, esp
        mov ecx, [ebp+20]
        mov esi, [ebp+16]
        test ecx, ecx
        jz invoke_call
    invoke_push:
        dec ecx
        push dword ptr [esi+ecx*4]
        test ecx, ecx
        jnz invoke_push
    invoke_call:
        mov ecx, [ebp+12]
        call dword ptr [ebp+8]
        mov ecx, [ebp+24]
        xor edx, edx
        cmp esp, ebx
        sete dl
        mov [ecx], edx
        mov esp, ebx
        pop edi
        pop esi
        pop ebx
        pop ebp
        ret
    }
}
const Result& Compute(U va, U receiver, const U* args, U count, Bank& b, bool strict) {
    if (b.active || g_bank) {
        // Do not erase an outer occurrence's private state on reentry.
        static __declspec(thread) Result nested;
        nested.reason = Reason::Reentrant; nested.va = va;
        nested.spanCount = nested.recorderCount = nested.bytes = nested.memberCount = nested.eax = 0;
        nested.unknown = {};
        return nested;
    }
    ResetBank(b);
    if (!b.ready || b.imageBase != g_code.base || count > 16 || (count && !args)) {
        b.result.reason = Reason::SourceMismatch; b.result.va = va; return b.result;
    }
    b.active = 1; g_bank = &b;
    const NT_TIB* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
    b.stackLow = Pointer(tib->StackLimit); b.stackHigh = Pointer(tib->StackBase);
    alignas(16) uint8_t floatingPoint[512];
    _fxsave(floatingPoint);
    __try {
        const U index = Find(va);
        if (index == ~0u) RefuseUnknown(b, UnknownBranch::EntryMissing, va, 0, Live(va), va);
        if (OwnerOnly(va)) Refuse(b, Reason::Callback, va);
        if (g_code.spec[index].kind == KNTWR_ARMY_REFUSE) {
            const auto& s = g_code.spec[index];
            if (s.reason == static_cast<U>(Reason::UnknownCallee))
                RefuseUnknown(b, UnknownBranch::InstructionRefusal, va, 0, s.target ? Live(s.target) : 0, va);
            Refuse(b, static_cast<Reason>(s.reason), va);
        }
        b.overlayFlag = D(Live(0x18ED160));
        Capture(b, receiver, strict);
        U stackOk = 0;
        b.result.eax = Invoke(CodeAddress(va), receiver, args, count, &stackOk);
        if (!stackOk) Refuse(b, Reason::StackMismatch, va);
        Finish(b);
    } __except (BoundaryFilter(GetExceptionCode(), b)) {
        // There are no externally visible stores to roll back.
        b.result.spanCount = b.result.recorderCount = b.result.bytes = b.result.memberCount = 0;
    }
    _fxrstor(floatingPoint);
    b.recordHeader[2] = b.distanceHeader[2] = 0;
    b.active = 0; g_bank = nullptr;
    return b.result;
}
} // namespace

void BindNeighborEntry(U clone, const uint8_t* patch) {
    neighborPatches[clone] = patch;
}
uint64_t Hash(const void* bytes, U count) {
    const uint8_t* p = static_cast<const uint8_t*>(bytes);
    uint64_t h = 0xCBF29CE484222325ull;
    for (U i = 0; i < count; ++i) h = (h ^ p[i]) * 0x100000001B3ull;
    return h;
}
U Translate(Bank& b, U address, U bytes, bool write, U va) {
    if (!bytes || address + bytes < address) Refuse(b, Reason::Unreadable, va);
    if (address >= b.stackLow && address - b.stackLow < b.stackHigh - b.stackLow && bytes <= b.stackHigh - address) return address;
    const U scratch[] = {Live(0x14A3ED8), Live(0x14A3EC4), Live(0x14A409C), Live(0x18ED160)};
    const U local[] = {Pointer(b.recordHeader), Pointer(b.distanceHeader), Pointer(b.solverHeader), Pointer(&b.overlayFlag)};
    const U headerBytes[] = {sizeof(b.recordHeader), sizeof(b.distanceHeader), sizeof(b.solverHeader), sizeof(b.overlayFlag)};
    for (U i = 0; i < 4; ++i)
        if (address >= scratch[i] && address - scratch[i] < headerBytes[i]) {
            if (bytes > headerBytes[i] - (address - scratch[i])) Refuse(b, Reason::Growth, va);
            return local[i] + address - scratch[i];
        }
    const U backing[] = {Pointer(b.records), Pointer(b.distances), Pointer(b.solverRows), Pointer(b.arena)};
    const U sizes[] = {sizeof(b.records), sizeof(b.distances), sizeof(b.solverRows), b.arenaUsed};
    for (U i = 0; i < 4; ++i)
        if (address >= backing[i] && address - backing[i] < sizes[i]) {
            if (bytes > sizes[i] - (address - backing[i])) Refuse(b, Reason::Growth, va);
            return address;
        }
    if (address >= Pointer(b.arena) && address - Pointer(b.arena) < sizeof(b.arena))
        Refuse(b, Reason::Allocation, va);
    U index = ObjectAt(b, address, bytes);
    if (index == ~1u && write) {
        for (U i = 0; i < b.objects; ++i) {
            const Object& o = b.object[i];
            if (o.kind != Kind::MemberFlag || address >= o.base + o.bytes || o.base >= address + bytes) continue;
            CaptureMember(b, b.memberHint, address, bytes, va);
            index = ObjectAt(b, address, bytes);
            break;
        }
    }
    if (index == ~1u) Refuse(b, Reason::GraphOverflow, va);
    if (index == ~0u && write) {
        CaptureMember(b, b.memberHint, address, bytes, va);
        index = ObjectAt(b, address, bytes);
    }
    if (index < b.objects) {
        Cache(b, b.object[index]);
        return Pointer(b.graph) + b.object[index].offset + address - b.object[index].base;
    }
    // Frozen foreign input is read in place. Unknown foreign writes never pass.
    return address;
}
bool Initialize(U imageBase, U* detail) {
    if (detail) *detail = 0;
    if (g_code.text) return g_code.base == imageBase;
    g_code.base = imageBase; g_code.delta = imageBase - kPreferredBase;
    g_code.spec = kntwr_army_private_specs(&g_code.count);
    g_specs = g_code.spec;
    if (!imageBase || !g_code.spec || !g_code.count) { Shutdown(); return false; }
    g_code.node = static_cast<Node*>(VirtualAlloc(nullptr, sizeof(Node) * g_code.count, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!g_code.node) { Shutdown(); return false; }
    bool ok = true;
    __try {
        // Authenticate the hook's complete 8-byte span, including its current
        // runtime Detour address. All other source rows retain their exact pins.
        g_code.dragLadder = kntwr_drag_ladder_hook::MatchesInstalled(imageBase);
        U count = 0; const auto* words = kntwr_army_private_tables(&count);
        for (U i = 0; i < count; ++i) {
            if (D(Live(words[i].address)) != Live(words[i].value)) {
                if (detail) *detail = words[i].address; ok = false; break;
            }
            const U offset = words[i].address - 0x1333AA8;
            if (offset < 0x48 && !(offset & 3)) g_code.layoutWord[offset / 4] = Live(words[i].value);
        }
        for (U i = 0; ok && i < 18; ++i)
            if (!g_code.layoutWord[i]) { if (detail) *detail = 0x1333AA8 + i * 4; ok = false; }
        for (U i = 0; ok && i < g_code.count; ++i) {
            const auto& s = g_code.spec[i];
            if ((i && g_code.spec[i - 1].va >= s.va) || !SourceMatches(s)) {
                if (detail) *detail = s.va; ok = false; break;
            }
            U bytes = 0;
            if (!Emit(i, nullptr, 0, bytes)) { if (detail) *detail = s.va; ok = false; break; }
            g_code.node[i] = {g_code.bytes, bytes, 0};
            g_code.bytes += bytes;
        }
        if (ok) {
            g_code.text = static_cast<uint8_t*>(VirtualAlloc(nullptr, g_code.bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
            ok = g_code.text != nullptr;
        }
        for (U i = 0; ok && i < g_code.count; ++i) {
            U bytes = 0; Node& n = g_code.node[i];
            if (!Emit(i, g_code.text + n.offset, Pointer(g_code.text + n.offset), bytes) || bytes != n.bytes) {
                if (detail) *detail = g_code.spec[i].va; ok = false; break;
            }
            n.hash = Hash(g_code.text + n.offset, n.bytes);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    DWORD old = 0;
    if (ok) ok = VirtualProtect(g_code.text, g_code.bytes, PAGE_EXECUTE_READ, &old) != 0;
    if (ok) FlushInstructionCache(GetCurrentProcess(), g_code.text, g_code.bytes);
    else Shutdown();
    return ok;
}
void Shutdown() {
    if (g_code.text) VirtualFree(g_code.text, 0, MEM_RELEASE);
    if (g_code.node) VirtualFree(g_code.node, 0, MEM_RELEASE);
    g_code = {};
}
bool InitializeBank(Bank& b, U imageBase) {
    if (!g_code.text || imageBase != g_code.base) return false;
    memset(&b, 0, sizeof(b));
    b.imageBase = imageBase; b.imageDelta = imageBase - kPreferredBase; b.ready = 1;
    ResetBank(b); return true;
}
void ResetBank(Bank& b) {
    b.objects = b.members = b.used = b.queries = b.memberHint = b.unit = b.memberList = b.memberCount = b.memberGroups = 0;
    b.hotCursor = 0;
    for (auto& range : b.hot) range = {};
    b.result.reason = Reason::None; b.result.va = b.result.eax = 0;
    b.result.spanCount = b.result.recorderCount = b.result.bytes = b.result.memberCount = 0;
    b.result.unknown = {};
    b.arenaUsed = b.overlayFlag = 0;
    b.solverHeader[0] = Live(0x1312358); b.solverHeader[1] = 0;
    b.solverHeader[2] = kScratchCapacity; b.solverHeader[3] = 0;
    b.solverHeader[4] = Pointer(b.solverRows); b.solverHeader[5] = 0;
    b.recordHeader[0] = b.distanceHeader[0] = 0;
    b.recordHeader[1] = b.distanceHeader[1] = kScratchCapacity;
    b.recordHeader[2] = b.distanceHeader[2] = 0;
    b.recordHeader[3] = Pointer(b.records); b.distanceHeader[3] = Pointer(b.distances);
    b.recordHeader[4] = b.distanceHeader[4] = 0;
}
void DestroyBank(Bank& b) { b.ready = 0; }
const Result& ComputeOccurrence(U unit, Bank& b) { return Compute(0x581F30, unit, nullptr, 0, b, true); }
const Result& ComputeEntry(U va, U receiver, const U* args, U count, Bank& b) { return Compute(va, receiver, args, count, b, false); }
U EntryAddress(U va) { return g_code.text ? CodeAddress(va) : 0; }
bool ValidateCode(U* detail) {
    if (detail) *detail = 0;
    if (!g_code.text) return false;
    bool ok = true;
    __try {
        for (U i = 0; i < g_code.count; ++i) {
            const Node& n = g_code.node[i];
            if (Hash(g_code.text + n.offset, n.bytes) != n.hash || !SourceMatches(g_code.spec[i])) {
                if (detail) *detail = g_code.spec[i].va; ok = false; break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { ok = false; }
    return ok;
}
const char* ReasonName(Reason reason) {
    static const char* const names[] = {"none", "unreadable", "eligibility", "node_id", "rng", "growth", "solver", "allocation", "callback", "unknown_callee", "unknown_member", "unknown_queue", "transition", "graph_overflow", "member_overflow", "recorder_overflow", "reentrant", "foreign_write", "unsupported_instruction", "source_mismatch", "stack_mismatch"};
    const U index = static_cast<U>(reason);
    return index < static_cast<U>(Reason::Count) ? names[index] : "invalid";
}
} // namespace kntwr_army_private
