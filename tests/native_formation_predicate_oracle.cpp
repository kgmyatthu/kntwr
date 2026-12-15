// Offline retirement calibration through the production assignment clone chain.
// Reuse the existing authenticated mapper, fixtures and output/allocator comparison.
#define main ExistingChainOracleMain
#include "native_army_solver_chain_oracle.cpp"
#undef main

namespace {
constexpr U predicateSites[] = {0x537452, 0x5374B4, 0x537512, 0x537687};
struct Breakpoint { U address, kind; uint8_t byte; };
std::vector<Breakpoint> breakpoints;
int stepping = -1;
U observerSteps, observerHits, thunkHits, leafHits, siteHits[4], returnHits;
Mock* observedMock;
std::vector<U> occurrenceOrder;
U failures;
void Require(bool ok, const char* why) {
    if (!ok) { fprintf(stderr, "FAIL %s\n", why); fflush(nullptr); ExitProcess(1); }
}
void StoreByte(U at, uint8_t byte) {
    *reinterpret_cast<uint8_t*>(at) = byte;
    Require(FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(at), 1) != 0, "observer instruction flush");
}
LONG CALLBACK PredicateObserver(EXCEPTION_POINTERS* e) {
    auto& c = *e->ContextRecord;
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP && stepping >= 0) {
        Require(++observerSteps <= 100000, "bounded single-step budget");
        StoreByte(breakpoints[stepping].address, 0xCC);
        stepping = -1;
        c.EFlags &= ~0x100u; // Every armed TF executes exactly one original instruction.
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
    const U pc = Addr(e->ExceptionRecord->ExceptionAddress);
    for (size_t i = 0; i != breakpoints.size(); ++i) {
        const auto& b = breakpoints[i];
        if (b.address != pc) continue;
        Require(stepping == -1 && ++observerHits <= 100000, "bounded nonnested breakpoint observation");
        if (b.kind < 4) {
            ++siteHits[b.kind];
            U member = 0;
            while (member < observedMock->men.size() && Addr(observedMock->men[member]) != c.Ecx) ++member;
            Require(member < observedMock->men.size(), "predicate receiver belongs to fixture");
            occurrenceOrder.push_back(b.kind * 1000 + member);
        } else if (b.kind == 4) ++thunkHits;
        else if (b.kind == 5) ++leafHits;
        else {
            ++returnHits;
            const U vt = *reinterpret_cast<const U*>(c.Ecx);
            const U leaf = *reinterpret_cast<const U*>(vt + 0xA8);
            Require(leaf == NativeAddress(0x4470B0) || leaf == NativeAddress(0x461180), "calibration leaf identity");
            const U original = leaf == NativeAddress(0x4470B0) ? c.Ecx : 0;
            const U expected = (original & ~0xFFu) | (original != 0);
            Require(c.Eax == expected, "full predicate EAX including return-this upper bytes");
            U parity = original & 255u; parity ^= parity >> 4; parity ^= parity >> 2; parity ^= parity >> 1;
            const U flags = (original & 0x80000000u ? 0x80u : 0) | (original == 0 ? 0x40u : 0) | ((parity & 1) ? 0 : 4u);
            Require((c.EFlags & 0x8C5u) == flags, "defined TEST EAX flags at predicate return");
        }
        StoreByte(pc, b.byte); stepping = static_cast<int>(i);
        c.Eip = pc; c.EFlags |= 0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
void AddBreakpoint(U address, U kind) {
    DWORD old;
    Require(VirtualProtect(reinterpret_cast<void*>(address), 1, PAGE_EXECUTE_READWRITE, &old) != 0, "private observer page writable");
    breakpoints.push_back({address, kind, *reinterpret_cast<const uint8_t*>(address)});
}
void ArmObserver(bool clone, Mock& k) {
    breakpoints.clear(); occurrenceOrder.clear(); observedMock = &k;
    observerSteps = observerHits = thunkHits = leafHits = returnHits = 0;
    memset(siteHits, 0, sizeof(siteHits));
    for (U i = 0; i != 4; ++i) {
        const U site = clone ? g_clones.entries[KNTWR_CLONE_SOLVER_5373F0] + predicateSites[i] - 0x5373F0 : NativeAddress(predicateSites[i]);
        U owner = 0;
        if (clone) Require(kntwr_clone_origin(&g_clones, site, &owner) == predicateSites[i] && owner == KNTWR_CLONE_SOLVER_5373F0, "metadata-authenticated relocated occurrence");
        Require(*reinterpret_cast<const uint16_t*>(site) == 0xD0FF, "original CALL EAX occurrence bytes");
        printf("site preferred=%08x actual=%08x clone=%u\n", predicateSites[i], site, clone);
        AddBreakpoint(site, i); AddBreakpoint(site + 2, 6);
    }
    AddBreakpoint(NativeAddress(0x64FA80), 4);
    AddBreakpoint(NativeAddress(0x4470B0), 5);
    AddBreakpoint(NativeAddress(0x461180), 5);
    for (const auto& b : breakpoints) StoreByte(b.address, 0xCC);
}
void DisarmObserver() {
    Require(stepping == -1 && observerSteps == observerHits, "TF explicitly stopped after every observation");
    for (const auto& b : breakpoints) StoreByte(b.address, b.byte);
    breakpoints.clear();
}
struct Observation { std::vector<U> order; U sites[4], thunk, leaf; DumpResult output; };
Observation ObserveCase(const Case& c, bool clone) {
    Mock k; Build(c, k);
    // Warm output capacity; native allocation/growth elsewhere remains unchanged.
    k.assignVec[1] = c.n; k.assignVec[3] = Addr(std::calloc(c.n, 12));
    Require(k.assignVec[3] != 0, "warm assignment capacity");
    SetUnitPredicate(c.unitFlag); ResetList();
    ArmObserver(clone, k);
    Observation o;
    const bool ran = RunStub(clone ? g_bindings[KNTWR_BIND_SOLVER_ASSIGN] : NativeAddress(0x18F0A00), k, c, o.output);
    DisarmObserver();
    Require(ran && !o.output.faulted, "real assignment chain completed without swallowed fault");
    o.order = occurrenceOrder; memcpy(o.sites, siteHits, sizeof(siteHits)); o.thunk = thunkHits; o.leaf = leafHits;
    Require(returnHits == o.order.size(), "every predicate occurrence returned");
    Require(o.thunk == o.order.size() && o.leaf == o.order.size(), "native nested dispatch calibration");
    printf("observation clone=%u n=%u unit=%u layout=%d sites=%u,%u,%u,%u thunk=%u leaf=%u returns=%u steps=%u\n",
        clone, c.n, c.unitFlag, c.layoutIndex, siteHits[0], siteHits[1], siteHits[2], siteHits[3], thunkHits, leafHits, returnHits, observerSteps);
    return o;
}
}
int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    Require(argc == 4, "usage: oracle stock-image angle-table --baseline|--expect-retired");
    const bool red = strcmp(argv[3], "--expect-retired") == 0;
    Require(red || strcmp(argv[3], "--baseline") == 0, "explicit experiment mode");
    std::vector<uint8_t> file, table;
    Require(ReadAll(argv[1], file) && Sha256(file.data(), file.size()) == kImageSha, "stock image hash");
    Require(ReadAll(argv[2], table) && table.size() == 65536 * 8 && Sha256(table.data(), table.size()) == kTableSha, "angle table hash");
    Require(MapImage(file, table), "real overlay and production clones");
    as::Binding binding = {static_cast<U>(g_delta), as::ModeForward, g_clones.entries[KNTWR_CLONE_SOLVER_18F0A00], g_clones.entries[KNTWR_CLONE_SOLVER_5373F0], nullptr};
    Require(as::Start(binding), "activate real assignment gate workers OFF");
    void* handler = AddVectoredExceptionHandler(1, PredicateObserver); Require(handler != nullptr, "instruction observer installed");
    U totals[4]{}, dispatches = 0;
    for (U unit : {0u, 1u}) for (int layout : {-1, 0}) {
        std::vector<uint8_t> classes(800, kAnchored);
        for (U i = 0; i != 800; i += 2) classes[i] = kNormal;
        const Case c = HandCase("predicate-warm800", classes, static_cast<uint8_t>(unit), 0, layout, 1);
        auto a = ObserveCase(c, false), b = ObserveCase(c, true);
        Require(a.order == b.order, "native/clone predicate occurrence identity and order");
        const auto why = Diff(a.output, b.output); if (!why.empty()) fprintf(stderr, "%s\n", why.c_str());
        Require(why.empty(), "native/clone object bytes assignments allocator order and ABI");
        for (U i = 0; i != 4; ++i) totals[i] += a.sites[i];
        dispatches += b.thunk + b.leaf;
    }
    Require(RemoveVectoredExceptionHandler(handler) != 0 && as::Stop(), "observer removed and real solver stopped");
    for (U n : totals) Require(n != 0, "all four logical occurrences exercised");
    printf("CALIBRATED native and real clone totals=%u,%u,%u,%u nested_dispatches=%u\n", totals[0], totals[1], totals[2], totals[3], dispatches);
    fflush(nullptr);
    if (red) Require(dispatches == 0, "operation retirement: expected zero original nested thunk/leaf dispatches");
    return 0;
}
