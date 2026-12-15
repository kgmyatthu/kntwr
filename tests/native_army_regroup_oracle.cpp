// Offline Win32 /fp:strict. Reuse the pinned patched-image mapper, owned TLS,
// register sentinel and clock-independent checks. No game process or live hook.
#define main static unused_bounds_oracle_main
#include "native_army_bounds_oracle.cpp"
#undef main
#include <limits>
#include <unordered_map>

namespace regroup_test {
using namespace kntwr_army_regroup;
using kntwr_army_regroup::Record;
struct Trace {
    std::vector<U> heap, components;
    std::unordered_map<void*, U> live;
    U serial = 0, fast = 0, refused = 0, groups = 0;
};
static Trace* trace;
static U forwardedAllocations;
static void* WINAPI ForwardAlloc(HANDLE heap, DWORD flags, SIZE_T bytes) {
    ++forwardedAllocations;
    return HeapAlloc(heap, flags, bytes);
}
static void __fastcall ForwardFree(void* provider, void*, void* allocation) {
    reinterpret_cast<void (__thiscall*)(void*, void*)>(At(0xFF7FB0))(provider, allocation);
}

// Correctness runs observe only the imported calls, never the game allocator.
// Keep Win32 arguments, results and last error; no allocation headers or padding.
static void* WINAPI ObserveAlloc(HANDLE heap, DWORD flags, SIZE_T bytes) {
    void* p = HeapAlloc(heap, flags, bytes);
    const DWORD error = GetLastError();
    Check(heap == GetProcessHeap() && !flags && p && trace->live.emplace(p, ++trace->serial).second,
          "unique live allocation on serialized provider 3");
    trace->heap.push_back(bytes);
    SetLastError(error);
    return p;
}
static BOOL WINAPI ObserveFree(HANDLE heap, DWORD flags, void* p) {
    const BOOL ok = HeapFree(heap, flags, p);
    const DWORD error = GetLastError();
    auto i = trace->live.find(p);
    Check(heap == GetProcessHeap() && !flags && ok && i != trace->live.end(), "free of live provider-3 allocation");
    trace->heap.push_back(0x80000000u | i->second);
    trace->live.erase(i);
    SetLastError(error);
    return ok;
}
// Observe the provider's two imported calls in trace runs only. The IAT,
// vtable and FF7F20/FF7EF0 remain real; uninstrumented runs restore the two
// private operand words as well.
static B* ImportOperand(U start, U end, U slot) {
    B* found = nullptr;
    for (auto* p = At(start); p + 4 <= At(end); ++p) {
        if (Get<U>(p, 0) != Addr(At(slot))) continue;
        Check(!found, "unique provider import operand");
        found = p;
    }
    Check(found != nullptr, "mapped provider import");
    return found;
}
static void ObserveHeap(bool enabled) {
    static B* alloc = ImportOperand(0xFF8350, 0xFF84D0, 0x13071A4);
    static B* release = ImportOperand(0xFF7FB0, 0xFF8040, 0x13071A8);
    static const U allocObserver = Addr(&ObserveAlloc), freeObserver = Addr(&ObserveFree);
    Put(alloc, 0, enabled ? Addr(&allocObserver) : Addr(At(0x13071A4)));
    Put(release, 0, enabled ? Addr(&freeObserver) : Addr(At(0x13071A8)));
}
static U OwnerId(void* p, U bytes) {
    struct Owner { void* allocation; B* provider; } result{};
    using Lookup = Owner* (__cdecl*)(Owner*, void*);
    auto lookup = reinterpret_cast<Lookup>(At(0xFF8950));
    Check(lookup(&result, p) == &result && result.allocation == p && result.provider == At(0x1763A1C),
          "FF8950 resolves allocation to provider 3");
    const auto size = HeapSize(Get<HANDLE>(result.provider, 8), 0, p);
    const auto i = trace->live.find(p);
    Check(size != SIZE_T(-1) && size >= bytes && i != trace->live.end(), "live native vector extent");
    return i->second;
}
static CRITICAL_SECTION* ProviderLock() { return reinterpret_cast<CRITICAL_SECTION*>(At(0x14A2EF8)); }
static U ProviderCount() { return Get<U>(At(0x1462D2C), 0); }
static void InitHeap() {
    Put(At(0x13071A4), 0, Addr(&HeapAlloc));
    Put(At(0x13071A8), 0, Addr(&HeapFree));
    Put(At(0x13071AC), 0, Addr(&GetProcessHeap));
    Put(At(0x13071B4), 0, Addr(&EnterCriticalSection));
    Put(At(0x13071B8), 0, Addr(&LeaveCriticalSection));
    Put(At(0x1307230), 0, Addr(&HeapCreate));
    Put(At(0x1307234), 0, Addr(&HeapDestroy));
    Check(FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0, "publish mapped constructors");
    Check(InitializeCriticalSectionAndSpinCount(ProviderLock(), 10000) != 0, "provider extension lock");
    Check(ProviderCount() == 4 && Get<U>(At(0x13EDE38), 0) == Addr(At(0xFF7D30)) &&
          Get<U>(At(0x13EDE38), 4) == Addr(At(0xFF8350)) && Get<U>(At(0x13EDE38), 8) == Addr(At(0xFF7FB0)),
          "original provider registry and dispatch");
    // Only the heap subset of FF8040. No registry queries, process-wide LFH
    // changes or unrelated pool startup. FF7F20 observes a warm static guard.
    using PrivateHeap = B* (__thiscall*)(B*, U, U, U);
    using ProcessHeap = B* (__thiscall*)(B*, U, HANDLE);
    for (U id = 0; id < 4; ++id) {
        B* self = At(0x17639F8 + 12 * id);
        B* p = id == 3 ? reinterpret_cast<ProcessHeap>(At(0xFF7C00))(self, id, GetProcessHeap()) :
            reinterpret_cast<PrivateHeap>(At(0xFF7BC0))(self, id, id == 2 ? 0x6400000u : 0x100000u, 0);
        Check(p == self && Get<U>(p, 0) == Addr(At(0x13EDE38)) && Get<U>(p, 4) == id &&
              Get<U>(p, 8) && Get<U>(p, 8) == Get<U>(At(0x1763AF4), 4 * id), "native provider and mirrored handle");
        Put(At(0x1462CF0), 4 * id, Addr(p));
    }
    *At(0x1763C58) = 1;
    Put(At(0x1763C54), 0, 0x80000001u);
    // FF8890 stores (low argument byte XOR 1), so true clears HEAP_NO_SERIALIZE.
    reinterpret_cast<void (__cdecl*)(U)>(At(0xFF8890))(1);
    Check(!Get<U>(At(0x1462CE8), 0) && Get<HANDLE>(At(0x1763B00), 0) == GetProcessHeap(),
          "serialized native allocation on the process heap");
}
static void DestroyHeap() {
    const U count = ProviderCount();
    Check(count >= 4 && count <= 15, "provider registry extent");
    using Destroy = void (__thiscall*)(B*);
    for (U i = count; i-- > 0;) {
        auto* p = Get<B*>(At(0x1462CF0), i * 4);
        // FF7C90 explicitly excludes GetProcessHeap() from HeapDestroy.
        reinterpret_cast<Destroy>(At(0xFF7C90))(p);
    }
    DeleteCriticalSection(ProviderLock());
    Check(count == 4, "no exceptional provider extensions");
}

static U nativeLoop, afterSample, cleanup, entry, cloneEntry;
static bool stopOnRefusal, nest, changeHeap;
alignas(16) static B beforeFP[512], afterFP[512];
struct Registers {
    Component* edi; Record* esi; U ebp, savedEsp; void* ebx; U edx, ecx, eax, flags;
    U* Frame() { return reinterpret_cast<U*>(this + 1); }
};
static_assert(sizeof(Registers) == 36);
static void Jump(U address, U target) {
    auto* p = reinterpret_cast<B*>(address);
    *p = 0xE9; Put(p, 1, target - address - 5);
}
static void __fastcall ThrowFromClone(void*) {
    RaiseException(0xE056CC24, 0, 0, nullptr);
}
static bool Unwind(B* unit) {
    __try { Invoke(regroupEntry, unit); }
    __except (GetExceptionCode() == 0xE056CC24 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return true; }
    return false;
}
static std::vector<B> prior;
static U eventCount;
static void __fastcall SnapshotSeam(Registers* r, bool before) {
    // At this probe only, an extra word (the discovery return PC) separates
    // the pushad/pushfd frame from the original native locals.
    auto* frame = r->Frame() + 1;
    if (before && nest) {
        nest = false;
        auto* code = reinterpret_cast<B*>(cloneEntry);
        B saved[5]; memcpy(saved, code, sizeof saved);
        Jump(cloneEntry, Addr(&ThrowFromClone));
        Check(FlushInstructionCache(GetCurrentProcess(), code, 5) && Unwind(Get<B*>(frame, 0x14)),
              "nested clone exception propagates through the production wrapper");
        memcpy(code, saved, sizeof saved);
        Check(FlushInstructionCache(GetCurrentProcess(), code, 5) != 0, "restore nested entry");
    }
    if (before && changeHeap && trace->groups == 1)
        Put(At(0x1763B00), 0, 0u);
    std::vector<B> after;
    auto& bytes = before ? prior : after;
    bytes.clear();
    const auto bitBytes = ((frame[0x2C / 4] >> 5) + 1) * 4;
    auto add = [&](const void* p, U n) { auto b = static_cast<const B*>(p); bytes.insert(bytes.end(), b, b + n); };
    add(r, sizeof *r); add(frame, 0x94); add(At(0x14A3E4C), 0x28);
    add(r->edi, sizeof(Component)); add(r->edi->data, sizeof(Record));
    add(r->esi, (r->edx + 1) * sizeof(Record)); add(r->ebx, bitBytes);
    if (before) eventCount = static_cast<U>(trace->heap.size());
    else {
        Check(after == prior && trace->heap.size() == eventCount, "decline before writes, allocation or register change");
        Check(!memcmp(beforeFP, afterFP, 5) && Get<U>(beforeFP, 24) == Get<U>(afterFP, 24) &&
              !memcmp(beforeFP + 160, afterFP + 160, 128), "native fallback restores FP and XMM state");
        ++trace->refused;
    }
}
__declspec(naked) static void Declined() {
    __asm {
        push dword ptr [nativeLoop]
        pushfd
        pushad
        lea eax, afterFP
        fxsave [eax]
        mov ecx, esp
        xor edx, edx
        call SnapshotSeam
        lea eax, afterFP
        fxrstor [eax]
        cmp byte ptr [stopOnRefusal], 0
        je done
        mov eax, cleanup
        mov [esp+36], eax
    done:
        popad
        popfd
        ret
    }
}
__declspec(naked) static void Probe() {
    __asm {
        pushfd
        pushad
        lea eax, beforeFP
        fxsave [eax]
        mov ecx, esp
        mov edx, 1
        call SnapshotSeam
        lea eax, beforeFP
        fxrstor [eax]
        mov eax, offset Declined
        mov [esp+36], eax
        popad
        popfd
        jmp dword ptr [discoveryEntry]
    }
}
static void __fastcall Sample(Registers* r) {
    const auto* f = r->Frame();
    auto& c = *r->edi;
    auto* groups = Get<Component*>(At(0x14A3E58), 0);
    Check(r->savedEsp + 4 == Addr(f) && r->ebx == Get<void*>(f, 0x30) &&
          r->esi == Get<Record*>(At(0x14A3E6C), 0) && r->edx == Get<U>(At(0x14A3E68), 0) &&
          r->edi == Get<Component*>(f, 0x20) && r->edi == groups + trace->groups &&
          Get<U>(At(0x14A3E54), 0) == trace->groups + 1 && !Get<U>(f, 0x5C), "57B75B live register/frame contract");
    Check(c.count && c.count <= c.capacity, "native component capacity");
    auto& v = trace->components;
    v.insert(v.end(), {Get<U>(f, 0x14), Get<U>(f, 0x38),
        OwnerId(groups, Get<U>(At(0x14A3E50), 0) * sizeof(Component)),
        OwnerId(r->esi, Get<U>(At(0x14A3E64), 0) * sizeof(Record)),
        OwnerId(c.data, c.capacity * sizeof(Record)), c.capacity, c.count, Get<U>(&c, 0x18), r->edx});
    auto records = [&](Record* p, U n) {
        for (U i = 0; i < n; ++i) { v.push_back(Addr(p[i].member)); v.push_back(p[i].oldOrdinal); }
    };
    records(c.data, c.count); records(r->esi, r->edx);
    ++trace->groups;
}
__declspec(naked) static void Observe() {
    __asm {
        pushfd
        pushad
        mov ecx, esp
        call Sample
        popad
        popfd
        mov eax, [esp + 5ch]
        test eax, eax
        jmp dword ptr [afterSample]
    }
}
// Resolve every instrumentation PC through the emitted mapping, not a native
// offset assumption. Neither the entry nor the repeat edge is a live-image hook.
static U ClonePC(U va) {
    for (U pc = cloneEntry; pc < cloneEntry + 0x2000; ++pc) {
        U id;
        const U origin = kntwr_clone_origin(&clones, pc, &id);
        if (id != KNTWR_CLONE_ARMY_REGROUP) break;
        if (origin == va) return pc;
    }
    Check(false, "regroup clone source mapping");
    return 0;
}
struct Sites {
    U observation, tail, cleanup;
    B sampleBytes[6], tailBytes[6];
};
static Sites sites[2];
static void Install() {
    MakePrefix();
    cloneEntry = clones.entries[KNTWR_CLONE_ARMY_REGROUP];
    DWORD old;
    Check(VirtualProtect(clones.allocation, clones.allocation_bytes, PAGE_EXECUTE_READWRITE, &old) && old == PAGE_EXECUTE_READ,
          "private oracle instrumentation only");
    nativeLoop = ClonePC(0x57B4C0);
    entry = nativeLoop - 5;
    Check(*reinterpret_cast<B*>(entry) == 0xE8 && nativeLoop + Get<U>(reinterpret_cast<B*>(entry), 1) == discoveryEntry,
          "seed CALL binds the production discovery gate");
    for (U pass = 0; pass < 2; ++pass) {
        auto& s = sites[pass];
        auto pc = [&](U va) { return pass ? ClonePC(va) : Addr(At(va)); };
        s.observation = pc(0x57B75B); s.tail = pc(0x57B7EA); s.cleanup = pc(0x57BE03);
        memcpy(s.sampleBytes, reinterpret_cast<void*>(s.observation), 6);
        memcpy(s.tailBytes, reinterpret_cast<void*>(s.tail), 6);
        Check(!memcmp(s.sampleBytes, "\x8b\x44\x24\x5c\x85\xc0", 6), "live continuation");
    }
    Check(sites[1].observation == cloneEntry + KNTWR_ARMY_REGROUP_SUCCESS_OFFSET, "production success metadata");
}
static void Route(bool fast, bool whole) {
    ObserveHeap(trace != nullptr);
    auto& s = sites[fast && ownerEpoch];
    afterSample = s.observation + 6; cleanup = s.cleanup;
    Put(reinterpret_cast<void*>(entry), 1, (trace ? Addr(&Probe) : discoveryEntry) - nativeLoop);
    if (trace) Jump(s.observation, Addr(&Observe)); else memcpy(reinterpret_cast<void*>(s.observation), s.sampleBytes, 6);
    if (whole) memcpy(reinterpret_cast<void*>(s.tail), s.tailBytes, 6); else Jump(s.tail, cleanup);
    Check(FlushInstructionCache(GetCurrentProcess(), nullptr, 0) != 0, "publish private code");
}

struct Formation { B bytes[0x2800]; };
struct Fixture {
    B unit[0xC00]{}, root[12]{}, model[0xC0]{}, field[0x28]{}, frames[2][0x44]{};
    float samples[512]{};
    std::vector<Member> members;
    std::vector<B*> order, forms;
    std::vector<Formation> storage;
    explicit Fixture(U n, float step = 0, U perForm = 0) : members(n), order(n) {
        Put(unit, 0xBF4, n); Put(unit, 0x2CC, n); Put(unit, 0x2D0, Addr(order.data()));
        Put(root, 8, Addr(model)); Put(model, 0, Addr(root)); Put(model, 0x9C, Addr(field));
        Put(field, 0, Addr(samples)); Put(field, 8, 4u); Put(field, 0x10, 8u); Put(field, 0x14, 15u);
        Put(field, 0x1C, 32.f); Put(field, 0x20, 4.f); Put(field, 0x24, .25f);
        for (U i = 0; i < 256; ++i) samples[2 * i] = float(i) * .03125f;
        for (auto& frame : frames) Put(frame, 0x40, Addr(root));
        for (U i = 0; i < n; ++i) {
            auto* p = order[i] = members[i].data;
            Put(p, 0x28, Addr(root)); Put(p, 0x1F4, i); Put(p, 0x48, step * i);
        }
        if (perForm) {
            storage.resize((n + perForm - 1) / perForm);
            for (U i = 0; i < n; i += perForm) {
                auto* form = storage[forms.size()].bytes;
                forms.push_back(form);
                const U count = std::min(n - i, perForm);
                Put(form, 0x18, count); Put(form, 0x1C, Addr(order.data() + i)); Put(form, 0x510, Addr(unit));
                for (U j = 0; j < count; ++j) Put(order[i + j], 0x388, Addr(form));
            }
            Put(unit, 0xACC, static_cast<U>(forms.size())); Put(unit, 0xAD0, Addr(forms.data()));
        }
    }
    void Cached(U i, const void* frame) { order[i][0xB4] = 1; Put(order[i], 0x504, Addr(frame)); }
};

static U Run(B* unit, bool fast) {
    const bool nested = nest && fast;
    U before[kWords]{}, after[kWords]{};
    Snapshot(before);
    Invoke(fast ? regroupEntry : Addr(At(0x57B0E0)), unit);
    Snapshot(after);
    Check(after[0] - before[0] == U(fast && ownerEpoch) + U(nested) && !after[3], "actual owner invocations only");
    const U completed = after[1] - before[1];
    if (trace) {
        trace->fast = completed;
        Check(after[2] - before[2] == trace->refused, "actual native seed count");
    }
    return completed;
}
static void Clear() {
    Check(!Get<U>(At(0x14A3E54), 0) && !Get<U>(At(0x14A3E68), 0), "native cleanup consumed both vectors");
    for (U va : {0x14A3E50u, 0x14A3E64u}) {
        if (auto* p = Get<void*>(At(va), 8)) reinterpret_cast<void (__cdecl*)(void*)>(At(0xFF7EF0))(p);
        memset(At(va), 0, 12);
    }
    Check(!trace || trace->live.empty(), "all owned vectors released");
    if (ProviderCount() != 4) DestroyHeap(); // releases any extensions, then fails the normal-path check
}
static void Compare(Fixture& f, U fastGroups, U total, bool whole = false) {
    Trace pair[2];
    const auto original = f.members;
    const auto formations = f.storage;
    for (int pass = 0; pass != 2; ++pass) {
        trace = &pair[pass]; Route(pass != 0, whole);
        const auto mxcsr = _mm_getcsr(); const auto cw = Cw(); const auto top = Sw() & 0x3800;
        Run(f.unit, pass != 0);
        Check(Cw() == cw && (Sw() & 0x3800) == top && !((_mm_getcsr() ^ mxcsr) & 0xFFC0), "FP controls and x87 depth");
        Check(!memcmp(f.members.data(), original.data(), original.size() * sizeof(Member)) &&
            (formations.empty() || !memcmp(f.storage.data(), formations.data(), formations.size() * sizeof(Formation))), "members and matching formations unchanged");
        Clear();
    }
    trace = nullptr;
    Check(pair[0].components == pair[1].components && pair[0].heap == pair[1].heap, "component/pending order, old ordinals, allocation and free identities");
    Check(pair[0].groups == total && pair[1].groups == total && pair[1].fast == fastGroups &&
          pair[1].refused == (ownerEpoch ? total - fastGroups : 0), "expected admission and component count");
}

static void Opaque(U offset) {
    Fixture f(3);
    Put(f.order[0], 0x50, .31f); // first candidate builds on native terrain
    Put(f.order[1], offset, 1u);  // never dereference a foreign receiver
    Trace result;
    trace = &result; stopOnRefusal = true;
    Route(true, false);
    Run(f.unit, true);
    Check(!result.fast && result.refused == 1 && !result.groups &&
          !memcmp(beforeFP, afterFP, 5) && Get<U>(beforeFP, 24) == Get<U>(afterFP, 24) &&
          !memcmp(beforeFP + 160, afterFP + 160, 128),
          "native fallback PC reached with original FP state before opaque dispatch");
    Clear();
    stopOnRefusal = false; trace = nullptr;
}

static void Cases() {
    phase = "single seed";
    { Fixture f(1); Compare(f, 1, 1); }
    phase = "stable suffix and same-pass growth";
    {
        Fixture f(5);
        const float x[] = {20, 10, 30, 60, 0};
        for (U i = 0; i < 5; ++i) Put(f.order[i], 0x48, x[i]);
        Compare(f, 2, 2);
    }
    phase = "native ground branches and cached null";
    {
        Fixture f(48, 10, 48);
        for (U i = 0; i < 48; i += 2) f.Cached(i, nullptr);
        Compare(f, 1, 1, true);
        Put(f.model, 0xB4, Addr(f.model));
        Compare(f, 1, 1, true);
    }
    phase = "multiple matching native formations";
    { Fixture f(7, 20, 1); Compare(f, 7, 7, true); }
    phase = "cached equal non-null";
    {
        Fixture f(20);
        for (U i = 0; i < 20; ++i) f.Cached(i, f.frames[0]);
        Compare(f, 1, 1);
    }
    phase = "strict 9-12-15, adjacent floats and NaNs";
    {
        Fixture f(2);
        Put(f.order[0], 0x48, 9.f); Put(f.order[0], 0x50, 12.f);
        Compare(f, 2, 2);
        Put(f.order[0], 0x50, 0x413fffffu); Compare(f, 1, 1);
        Put(f.order[0], 0x50, 0x41400001u); Compare(f, 2, 2);
        Put(f.order[0], 0x50, std::numeric_limits<float>::quiet_NaN());
        Put(f.order[0], 0x18, 1u); Compare(f, 2, 2);
        Put(f.order[0], 0x50, 0.f); Put(f.unit, 0x140, 0x7fc00001u); Compare(f, 2, 2);
    }
    phase = "duplicate ID positive matrix alias, then native only";
    {
        Fixture f(5);
        const float x[] = {0, 40, 60, 100, 0};
        for (U i = 0; i < 5; ++i) Put(f.order[i], 0x48, x[i]);
        Put(f.order[1], 0x1F4, 0u);
        Compare(f, 0, 3);
    }
    phase = "out-of-range ID in final allocated matrix word";
    { Fixture f(3); Put(f.order[0], 0x1F4, 3u); Compare(f, 0, 1); }
    phase = "successful component, refused component, later native component";
    {
        Fixture f(5);
        Put(f.order[0], 0x48, 60.f); Put(f.order[4], 0x48, 150.f);
        for (U i = 1; i <= 3; ++i) f.Cached(i, f.frames[i == 2]);
        // Distinct frames, same +40: real 7F6F90 resolves both via 81C050.
        Compare(f, 1, 3);
    }
    phase = "attachment"; Opaque(0x18);
    phase = "surface"; Opaque(0x10);
    phase = "nested SEH invalidates outer proof";
    {
        Fixture f(3, 20);
        nest = true; Compare(f, 0, 3);
        Check(!nest, "nested invocation reached");
        Compare(f, 3, 3);
    }
    phase = "outside owner epoch";
    { Fixture f(4); ownerEpoch = false; Compare(f, 0, 1); ownerEpoch = true; }
    phase = "provider mirror changes after a successful component";
    {
        Fixture f(3, 20);
        changeHeap = true; Compare(f, 1, 3); changeHeap = false;
        Put(At(0x1763B00), 0, Addr(GetProcessHeap()));
        Compare(f, 3, 3);
    }
    phase = "wrapped provider slot";
    {
        Fixture f(4);
        Put(At(0x13EDE40), 0, Addr(&ForwardFree));
        Compare(f, 0, 1);
        Put(At(0x13EDE40), 0, Addr(At(0xFF7FB0)));
    }
    phase = "unmasked FP controls";
    {
        Fixture f(3, 20);
        __asm fnclex
        SetCw(0x027E); Compare(f, 0, 3); SetCw(0x027F);
        _mm_setcsr(0x1F00); Compare(f, 0, 3); _mm_setcsr(0x1F80);
    }
    phase = "unobserved native heap and production binding above solver cap";
    {
        Fixture f(801);
        Route(true, false);
        Check(Run(f.unit, true) == 1 && StorageBytes() >= 801 * sizeof(Slot), "admitted growing workspace");
        Clear();
        const auto highWater = StorageBytes();
        Fixture smaller(8, 0, 8);
        Route(true, true);
        Check(Run(smaller.unit, true) == 1 && StorageBytes() == highWater, "reusable high water");
        Clear();
        Put(At(0x13071A4), 0, Addr(&ForwardAlloc));
        Check(!Run(smaller.unit, true) && forwardedAllocations, "foreign HeapAlloc import forces native");
        Clear();
        Put(At(0x13071A4), 0, Addr(&HeapAlloc));
    }
    U row[kWords]{};
    Stop(); Snapshot(row);
    Check(!StorageBytes() && row[0] && row[1] && row[2], "quiescent release retains counters");
    Reset(); Snapshot(row);
    Check(!row[0] && !row[1] && !row[2] && !row[3], "fresh start clears counts");
}

static void Measure(const char* label, U n, float step, bool whole, U pairs) {
    phase = label;
    const U groups = step > 15 ? n : 1;
    Fixture f(n, step, whole ? n / groups : 0);
    Compare(f, groups, groups, whole);
    LARGE_INTEGER freq;
    Check(QueryPerformanceFrequency(&freq) != 0, "clock frequency");
    double ms[2]{};
    for (U round = 0; round < pairs; ++round) for (U pass = 0; pass < 2; ++pass) {
        const U fast = pass ^ (round & 1);
        Route(fast != 0, whole);
        LARGE_INTEGER a, b;
        QueryPerformanceCounter(&a);
        const U completed = Run(f.unit, fast != 0);
        QueryPerformanceCounter(&b);
        Check(completed == (fast ? groups : 0), "timed admission");
        ms[fast] += (b.QuadPart - a.QuadPart) * 1000.0 / freq.QuadPart;
        Clear();
    }
    printf("mapped-native-provider3/Win32 %s %s records=%u pairs=%u mean_ms native=%.5f planned=%.5f\n",
           whole ? "whole-57B0E0/matching-formations" : "57B0E0-through-discovery+cleanup/no-scoring",
           label, n, pairs, ms[0] / pairs, ms[1] / pairs);
}
} // namespace regroup_test

int main(int argc, char** argv) {
    if ((argc != 3 && argc != 4) || strcmp(argv[1], "--image") || (argc == 4 && strcmp(argv[3], "--bench"))) {
        fprintf(stderr, "usage: native_army_regroup_oracle --image Napoleon_patched.exe [--bench]\n");
        return 2;
    }
    Map(argv[2]);
    regroup_test::Install();
    const U tlsBefore = __readfsdword(0x2C), mxcsr = _mm_getcsr();
    const auto cw = Cw();
    {
        Tls tls;
        SetCw(0x027F); _mm_setcsr(0x1F80);
        regroup_test::InitHeap();
        regroup_test::Cases();
        if (argc == 4) {
            regroup_test::Measure("dense", 750, 0.f, false, 12);
            regroup_test::Measure("dense", 750, 0.f, true, 12);
            regroup_test::Measure("reverse-chain", 770, 10.f, true, 1);
            regroup_test::Measure("disconnected", 790, 20.f, false, 4);
            regroup_test::Measure("disconnected", 790, 20.f, true, 2);
        }
        kntwr_army_regroup::Stop();
        regroup_test::DestroyHeap();
        Check(__readfsdword(0x2C) == Addr(tls.slots) && tls.slots[512] == Addr(tls.block), "TLS ownership");
    }
    SetCw(cw); _mm_setcsr(mxcsr);
    Check(__readfsdword(0x2C) == tlsBefore, "restore TLS");
    Check(VirtualFree(clones.allocation, 0, MEM_RELEASE) != 0, "release production clone bank");
    Check(VirtualFree(image, 0, MEM_RELEASE) != 0, "release mapping");
    printf("native_army_regroup_oracle: PASS (%u checks)\n", checks);
    return 0;
}
