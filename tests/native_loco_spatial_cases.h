#pragma once

namespace spatialcase {
using namespace kntwr_loco;
using Row = std::array<U, SpatialWordCount>;
// Target: native_loco_oracle; run: native_loco_oracle <supported-private-image.exe> --spatial-census-cases
static Row Read() { Row row{}; Require(SampleSpatial(row.data()), "uncontended spatial sample is available"); return row; }
static void Expect(const Row& actual, const Row& expected) {
    static const char* labels[] = {KNTWR_LOCO_SPATIAL_LABELS};
    static_assert(std::size(labels) == SpatialWordCount, "all census words are asserted");
    for (U i = 0; i < SpatialWordCount; ++i) EqU(labels[i], actual[i], expected[i]);
}
static Scenario One(bool stationary = false) {
    Scenario sc = OwnedScenario(1, false);
    Spec& s = sc.agents[0];
    // scale=.25, origin=16, shift=5: (22,26) and (+.125,+.125) cover only native cell725.
    s.pos[0] = 22.0f; s.pos[2] = 26.0f; s.radius = 0.125f; s.acc6c = 0.0f;
    s.disp[0] = s.disp[2] = stationary ? 0.0f : 0.125f;
    for (float& push : s.push) push = 0.0f;
    return sc;
}
static OwnedPlan Plan() { OwnedPlan p; p.precision = 3; p.ftzDaz = true; return p; }
static void SameObservation(const OwnedSpatialSample& off, const OwnedSpatialSample& on) {
    Require(off.callbacks == on.callbacks, "census preserves native callback sequence and arguments");
    Require(off.replay == on.replay, "census preserves replay sequence and full callback x87 control/status/MXCSR");
    Require(off.incomingFp == on.incomingFp && off.outgoingFp == on.outgoingFp,
        "census preserves complete incoming/outgoing x87 control/status and MXCSR");
    EqU("incoming x87 sticky flags are seeded", off.incomingFp[1] & 0x3f, 0x21);
    EqU("incoming MXCSR sticky flags are seeded", off.incomingFp[2] & 0x3f, 0x21);
    Require(off.beforePose == on.beforePose && off.afterPose == on.afterPose &&
        off.beforeCells == on.beforeCells && off.afterCells == on.afterCells,
        "census preserves actual native pose and authenticated cell observations");
    Expect(off.words, Row{});
}
static OwnedSpatialSample Pair(const Scenario& sc, OwnedPlan plan) {
    OwnedSpatialSample off, on;
    plan.spatial = false; const auto nativeOff = OwnedStageOnce(sc, plan, &off);
    plan.spatial = true; const auto nativeOn = OwnedStageOnce(sc, plan, &on);
    Require(nativeOff == nativeOn, "census preserves every native record, node chain, cell head and published grid word");
    SameObservation(off, on);
    EqU("case installs requested x87 controls", on.incomingFp[0], OwnerCwFor(plan.rounding, plan.precision));
    EqU("case installs requested MXCSR controls and sticky flags", on.incomingFp[2], OwnerMxcsrFor(plan.rounding, plan.ftzDaz) | 0x21);
    return on;
}
static void Signature(const OwnedSpatialSample& sample, bool stationary) {
    std::vector<U> expected{UnlinkGrid, UnlinkOwner};
    if (!stationary) { expected.push_back(Sweep); expected.push_back(Resolve); }
    expected.insert(expected.end(), {HeightOwner, InsertOwner, InsertGrid});
    EqU("exact native service count", U(sample.replay.size()), U(expected.size() * 5));
    for (size_t i = 0; i < expected.size(); ++i) EqU("exact native service order", sample.replay[i * 5], expected[i]);
}
static OwnedSpatialSample Single(const char* name, Scenario sc, OwnedPlan plan, SpatialWord classification, bool stationary = false) {
    currentCase = name;
    auto sample = Pair(sc, plan);
    Signature(sample, stationary);
    Row expected{}; expected[SpatialVersion] = expected[SpatialAttempts] = expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = 1;
    expected[classification] = 1;
    if (classification == SpatialUnchangedPose || classification == SpatialSameFootprintMover || classification == SpatialChangedFootprint) {
        expected[SpatialOldNodes] = U(sample.beforeCells.size()); expected[SpatialNewNodes] = U(sample.afterCells.size());
        expected[SpatialMultiNode] = sample.beforeCells.size() > 1 || sample.afterCells.size() > 1;
        expected[SpatialEmptyFootprint] = sample.beforeCells.empty() || sample.afterCells.empty();
        if (classification == SpatialChangedFootprint) Require(sample.beforeCells != sample.afterCells, "native grid independently demonstrates changed footprint");
        else Require(sample.beforeCells == sample.afterCells, "native grid independently demonstrates unchanged membership");
        Require((sample.beforePose == sample.afterPose) == stationary, "native committed pose matches stationary/moving case");
    }
    Expect(sample.words, expected);
    return sample;
}
static void CommonCases() {
    Single("spatial stationary exact native pair", One(true), Plan(), SpatialUnchangedPose, true);
    const auto sameCell = Single("spatial same-cell native mover", One(), Plan(), SpatialSameFootprintMover);
    Require(sameCell.beforeCells == std::vector<U>{725} && sameCell.afterCells == std::vector<U>{725},
        "native before/after cells equal independently calculated cell725");
    { auto sc = One(); sc.agents[0].disp[0] = 4.0f; Single("spatial cell crossing", sc, Plan(), SpatialChangedFootprint); }
    { auto sc = One(); sc.agents[0].radius = 3.0f; Single("spatial multiple native nodes", sc, Plan(), SpatialSameFootprintMover); }
    { auto plan = Plan(); plan.prepareSpatial = [](World& w) { Put(w.agents[0]->b.p(), 0x58, 3.0f); };
      Single("spatial radius changes after old membership construction", One(), plan, SpatialChangedFootprint); }
    { const U saved = Get<U>(At(0x1318038), 0); Put(At(0x1318038), 0, 3.0f);
      auto plan = Plan(); plan.prepareSpatial = [](World& w) { Put(w.agents[0]->b.p(), 0x5c, B(1)); };
      Single("spatial bump changes after old membership construction", One(), plan, SpatialChangedFootprint);
      Put(At(0x1318038), 0, saved); }
    { auto plan = Plan(); plan.prepareSpatial = [](World& w) { Put(w.soft.p(), 0x24, 0.5f); };
      Single("spatial geometry changes after old membership construction", One(), plan, SpatialChangedFootprint); }
    for (U rounding : {1u, 2u, 3u}) {
        auto plan = Plan(); plan.rounding = rounding;
        Single("spatial native pair with nondefault rounding and sticky flags", One(), plan, SpatialSameFootprintMover);
    }
    { auto sc = One(); sc.agents[0].vt = VtClass; auto plan = Plan(); plan.details[OwnedDetailClassWrapper] = 1;
      Single("spatial admitted class-wrapper remains unknown", sc, plan, SpatialClassWrapper); }
    StageGatherPatch gather;
    {
        currentCase = "spatial real inactive wrapper has no grid services";
        auto sc = One(); sc.agents[0].a1 = 0; sc.agents[0].ec = 1;
        const auto sample = Pair(sc, Plan());
        EqU("inactive wrapper replays only its genuine query service", U(sample.replay.size()), 5);
        EqU("no-grid case still exercises native wrapper query", sample.replay[0], WrapperQuery);
        Row expected{}; expected[SpatialVersion] = expected[SpatialAttempts] = expected[SpatialNoGrid] = 1;
        Expect(sample.words, expected);
    }
    for (U mode : {1u, 2u}) {
        currentCase = mode == 1 ? "spatial class-wrapper shadow falls back without observation" :
            "spatial class-wrapper live child replay remains class-wrapper unknown";
        auto sc = One(); sc.agents.push_back(sc.agents[0]); sc.list.push_back(1);
        sc.agents[1].vt = VtClass; sc.agents[1].kids = {0};
        auto plan = Plan(); plan.cw = mode; plan.cwAdmitted = plan.cwEvents = 1;
        plan.details[OwnedDetailClassWrapper] = 1;
        if (mode == 1) plan.owner[1] = plan.attempted[1] = true;
        const auto sample = Pair(sc, plan);
        Row expected{}; expected[SpatialVersion] = expected[SpatialSameFootprintMover] = expected[SpatialOldNodes] = expected[SpatialNewNodes] = 1;
        expected[SpatialAttempts] = expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = mode == 1 ? 1 : 2;
        expected[SpatialNativeFallback] = mode == 1 ? 1 : 0; expected[SpatialClassWrapper] = mode == 2 ? 1 : 0;
        Expect(sample.words, expected);
    }
    for (U kind : {0u, 1u, 2u}) {
        currentCase = kind == 0 ? "spatial native class-wrapper fallback" :
            kind == 1 ? "spatial native alternate-wrapper fallback" : "spatial native unknown-class callback fallback";
        auto sc = One(); auto plan = Plan(); plan.owner[0] = true;
        if (kind == 0) { sc.agents[0].vt = VtClass; sc.agents[0].b688 = 2; plan.classRefusals = 1; plan.details[OwnedDetailClassWrapper] = 1; }
        if (kind == 1) { sc.agents[0].b628 = 1; sc.agents[0].b62c = 4; plan.alternateRefusals = 1; plan.details[OwnedDetailAlternate] = 1; }
        if (kind == 2) { sc.agents[0] = Callback(0, 0, 0); plan.unitRefusals = 1; plan.details[OwnedDetailOtherClass] = 1; }
        const auto sample = Pair(sc, plan); Row expected{}; expected[SpatialVersion] = expected[SpatialNativeFallback] = 1;
        Expect(sample.words, expected);
    }
    for (U relinkMode : {1u, 2u}) for (bool barrier : {false, true}) for (bool singlePass : {false, true}) {
        currentCase = barrier ? "spatial relink class-wrapper flush barrier" : "spatial pending native relink batch is unknown";
        auto sc = One(); sc.agents.push_back(sc.agents[0]); sc.list.push_back(1);
        if (barrier) { sc.agents.push_back(sc.agents[0]); sc.list.push_back(2); sc.agents[1].vt = VtClass; sc.agents[1].b688 = 2; }
        auto plan = Plan(); plan.grid = true; plan.relink = relinkMode; plan.singlePass = singlePass;
        static bool originalOrder;
        static U entries;
        originalOrder = singlePass; entries = 0;
        if (barrier) {
            plan.owner[1] = true; plan.classRefusals = 1; plan.details[OwnedDetailClassWrapper] = 1;
            plan.inspectGrid = [](const World& w, bool end) {
                if (!end) ++entries;
                const U head = Get<U>(w.softCells.p(), 725 * 4);
                const U expected = end ? (originalOrder ? 2u : 1u) : (originalOrder ? 0u : 2u);
                EqU("native chain reflects every preceding insertion before fallback and at return",
                    head, A(w.agents[expected]->nodes.p()));
            };
        }
        const auto sample = Pair(sc, plan);
        if (barrier) EqU("both observations inspected the fallback's first native unlink", entries, 2);
        Row expected{}; expected[SpatialVersion] = 1; expected[SpatialAttempts] = expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = 2;
        const bool middleFlush = barrier && singlePass;
        expected[SpatialSameFootprintMover] = middleFlush ? 2 : 1; expected[SpatialRelinkPending] = middleFlush ? 0 : 1;
        expected[SpatialOldNodes] = expected[SpatialNewNodes] = middleFlush ? 2 : 1; expected[SpatialNativeFallback] = barrier ? 1 : 0;
        Expect(sample.words, expected);
    }
}
static Binding CensusBinding() {
    auto binding = MakeBinding(); binding.use_parallel = binding.use_owned_services = binding.use_spatial_census = true;
    binding.no_worker_stores = true; // Synthetic observations use the one-wave immutable OracleDispatch.
    binding.dispatch = &OracleDispatch; binding.pool = 0xc0111deu; binding.workers = 0;
    dispatchLanes = 1; reverseChunks = concurrentChunks = false;
    return binding;
}
static U Pack(std::initializer_list<U> services) {
    U packed = 0, i = 0;
    for (U service : services) { if (i < 8) packed |= service << (4 * i); ++i; }
    return packed;
}
// Synthetic edges enter the actual production observer; native state is still a mapped-image fixture, never a second classifier.
struct Observation {
    World world{One(true)};
    GridRegistry registry{world};
    Blob post{0x700};
    Observation() {
        registry.Set({0}, {});
        std::memcpy(post.p(), world.agents[0]->b.p(), post.size());
        Require(Start(CensusBinding()), "edge observation starts public owned-services binding");
    }
    ~Observation() { CallStop(); ResetFp(); }
    B* record() { return world.agents[0]->b.p(); }
    void Run(std::initializer_list<U> services = {UnlinkGrid, InsertGrid}) {
        ObserveSpatialForTest(A(record()), post.p(), Pack(services), U(services.size()));
        PublishSpatialForTest(); // Direct observations model one completed synthetic stage.
    }
    void Check(SpatialWord reason, std::initializer_list<U> services = {UnlinkGrid, InsertGrid}, bool pair = true, U oldNodes = 0, U newNodes = 0) {
        const auto before = Canon(world); const auto callbacks = CanonLog(world);
        Run(services);
        Require(before == Canon(world) && callbacks == CanonLog(world), "edge observation never mutates records/nodes/chains or invokes native callbacks");
        Row expected{}; expected[SpatialVersion] = expected[SpatialAttempts] = 1; expected[reason] = 1;
        expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = pair ? 1u : 0u;
        if (reason == SpatialUnchangedPose || reason == SpatialSameFootprintMover || reason == SpatialChangedFootprint) {
            expected[SpatialOldNodes] = oldNodes; expected[SpatialNewNodes] = newNodes;
            expected[SpatialMultiNode] = oldNodes > 1 || newNodes > 1;
            expected[SpatialEmptyFootprint] = !oldNodes || !newNodes;
        }
        Expect(Read(), expected); ++cases;
    }
};
static void SignatureCases() {
    currentCase = "spatial no grid signature"; { Observation o; o.Check(SpatialNoGrid, {Sweep}, false); }
    currentCase = "spatial incomplete unlink-only signature"; { Observation o; o.Check(SpatialIncomplete, {UnlinkGrid}, false); }
    currentCase = "spatial incomplete insert-only signature"; { Observation o; o.Check(SpatialIncomplete, {InsertGrid}, false); }
    currentCase = "spatial unknown service inside complete native pair"; { Observation o; o.Check(SpatialUnsupportedSignature, {UnlinkGrid, 15, InsertGrid}); }
    currentCase = "spatial reversed native grid pair"; { Observation o; o.Check(SpatialUnsupportedSignature, {InsertGrid, UnlinkGrid}, false); }
    currentCase = "spatial repeated native grid service"; { Observation o; o.Check(SpatialUnsupportedSignature, {UnlinkGrid, UnlinkGrid, InsertGrid}, false); }
    currentCase = "spatial owner commit precedes native unlink"; { Observation o; o.Check(SpatialUnsupportedSignature, {InsertOwner, UnlinkGrid, InsertGrid}); }
    currentCase = "spatial overlong captured service signature"; { Observation o; o.Check(SpatialUnsupportedSignature, {0, 1, 2, 3, 0, 1, 2, 3, 0}, false); }
    currentCase = "spatial unknown class wrapper takes precedence over geometry"; { Observation o; Put(o.record(), 0, A(At(0x132ba04))); Put(o.record(), 0x28, U(0)); o.Check(SpatialClassWrapper); }
}
static void GeometryNodeCases() {
    currentCase = "spatial null context"; { Observation o; Put(o.record(), 0x28, U(0)); o.Check(SpatialInvalidGeometry); }
    currentCase = "spatial null model"; { Observation o; Put(o.world.root.p(), 8, U(0)); o.Check(SpatialInvalidGeometry); }
    currentCase = "spatial null grid"; { Observation o; Put(o.world.model.p(), 0xa4, U(0)); o.Check(SpatialInvalidGeometry); }
    for (U shape : {0u, 1u, 2u, 3u}) {
        currentCase = "spatial malformed geometry/address arithmetic"; Observation o;
        if (shape == 0) Put(o.world.soft.p(), 8, U(21));
        if (shape == 1) Put(o.world.soft.p(), 0x14, U(32));
        if (shape == 2) Put(o.world.soft.p(), 0, U(0));
        if (shape == 3) Put(o.world.soft.p(), 0, U(0xfffffffcu));
        o.Check(SpatialInvalidGeometry);
    }
    for (U shape = 0; shape < 9; ++shape) {
        currentCase = "spatial malformed authenticated native nodes"; Observation o; B* nodes = o.world.agents[0]->nodes.p();
        if (shape == 0) Put(o.record(), 0xac, U(257));
        if (shape == 1) Put(o.record(), 0xa8, U(0));
        if (shape == 2) Put(nodes, 0, U(7));
        if (shape == 3) Put(nodes, 4, U(99));
        if (shape == 4) Put(nodes, 8, U(0));
        if (shape == 5) Put(nodes, 0xc, U(0));
        if (shape == 6) Put(nodes, 0x18, A(o.world.softCells.p()) + 1);
        if (shape == 7) Put(o.record(), 0xb0, U(0xffffffffu));
        if (shape == 8) { Put(o.record(), 0xac, U(2)); std::memcpy(nodes + 0x1c, nodes, 0x1c); }
        o.Check(SpatialInvalidNodes);
    }
    currentCase = "spatial exact 64-node bound remains classified"; {
        Observation o; cur = &o.world; vlog = &o.world.discard;
        NativeGridCall(*o.world.agents[0], false); Put(o.record(), 0x58, 14.0f); NativeGridCall(*o.world.agents[0], true);
        EqU("real native insertion reaches exactly the census bound", Get<U>(o.record(), 0xac), 64);
        const auto nativeCells = SpatialCells(o.world);
        EqU("64-node fixture retains its actual native capacity", Get<U>(o.record(), 0xb0), 256);
        for (U i = 0; i < 64; ++i)
            EqU("64-node fixture is the full authenticated native row-major rectangle", nativeCells[i], (19 + i / 8) * 32 + 18 + i % 8);
        std::memcpy(o.post.p(), o.record(), o.post.size()); o.Check(SpatialUnchangedPose, {UnlinkGrid, InsertGrid}, true, 64, 64);
    }
    currentCase = "spatial old node scan exceeds bound without truncation"; { Observation o; Put(o.record(), 0xac, U(65)); o.Check(SpatialOverLimit); }
    currentCase = "spatial predicted new coverage exceeds bound without truncation"; { Observation o; Put(o.record(), 0x58, 20.0f); o.Check(SpatialOverLimit); }
    currentCase = "spatial predicted coverage exceeds native capacity"; { Observation o; Put(o.record(), 0x58, 3.0f); Put(o.record(), 0xb0, U(1)); o.Check(SpatialInvalidNodes); }
    currentCase = "spatial empty native footprint"; {
        Observation o; cur = &o.world; vlog = &o.world.discard;
        // The wrapped lower x bound clamps to 31 while the upper bound is 0: native insertion visits no cells.
        NativeGridCall(*o.world.agents[0], false); Put(o.record(), 0x48, -64.0f); NativeGridCall(*o.world.agents[0], true);
        EqU("real native insert produces empty coverage", Get<U>(o.record(), 0xac), 0);
        std::memcpy(o.post.p(), o.record(), o.post.size()); o.Check(SpatialUnchangedPose, {UnlinkGrid, InsertGrid}, true, 0, 0);
    }
    for (U shape : {0u, 1u, 2u}) {
        currentCase = "spatial unsupported numeric result remains unknown"; Observation o;
        if (shape == 0) Put(o.post.p(), 0x48, U(0x7fc00000));
        if (shape == 1) Put(o.world.soft.p(), 0x24, U(0x7f800000));
        if (shape == 2) Put(o.world.soft.p(), 0x24, U(0x7f7fffff));
        o.Check(SpatialFpUnsupported);
    }
    for (DWORD protection : {DWORD(PAGE_NOACCESS), DWORD(PAGE_READWRITE | PAGE_GUARD)}) {
        for (bool nodes : {false, true}) {
            currentCase = "spatial unreadable/guarded observation does not consume guard page";
            Observation o;
            void* page = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            Require(page != nullptr, "private inaccessible observation page allocates");
            DWORD previous; Require(VirtualProtect(page, 4096, protection, &previous) != 0, "private page protection applies");
            Put(o.record(), nodes ? 0xa8 : 0x28, A(page)); o.Check(SpatialUnreadable);
            MEMORY_BASIC_INFORMATION memory{};
            Require(VirtualQuery(page, &memory, sizeof(memory)) == sizeof(memory), "private page protection remains queryable");
            EqU("diagnostic preserves inaccessible/guard page protection", memory.Protect, protection);
            const U offset = nodes ? 0xa8 : 0x28;
            Put(o.record(), offset, Get<U>(o.post.p(), offset));
            Require(VirtualFree(page, 0, MEM_RELEASE) != 0, "private observation page releases");
        }
    }
}
struct alignas(16) FpImage { B bytes[512]{}; };
static void SameFpImage(const FpImage& before, const FpImage& after) {
    for (U offset : {0u, 2u}) EqU("full x87 control/status survives observer", Get<uint16_t>(after.bytes, offset), Get<uint16_t>(before.bytes, offset));
    EqU("full x87 tag survives observer", Get<B>(after.bytes, 4), Get<B>(before.bytes, 4));
    Require(!std::memcmp(before.bytes, after.bytes, 24), "full x87 environment including instruction/data pointers survives observer");
    EqU("full MXCSR survives observer", Get<U>(after.bytes, 24), Get<U>(before.bytes, 24));
    for (U i = 0; i < 8; ++i)
        Require(!std::memcmp(before.bytes + 32 + i * 16, after.bytes + 32 + i * 16, 10), "every live x87 register survives observer bit-exactly");
}
static void FpCases() {
    for (U rounding : {0u, 1u, 2u, 3u}) for (U precision : {0u, 2u, 3u}) for (bool unreadable : {false, true}) {
        currentCase = "spatial full FP live-stack/sticky/control success and rejected read";
        Observation o; if (unreadable) Put(o.record(), 0x28, U(0xffffff00u));
        SetOwnerFp(rounding, precision, true); SeedSpatialFp();
        FpImage before{}, after{};
        __asm fld1
        __asm fldpi
        _fxsave(before.bytes);
        SetLastError(0x5a17u); o.Run(); const DWORD lastError = GetLastError(); _fxsave(after.bytes);
        ResetFp();
        SameFpImage(before, after); EqU("observer preserves owner LastError", lastError, 0x5a17u);
        const auto row = Read(); EqU("FP observation attempts once", row[SpatialAttempts], 1);
        EqU("FP observation classifies real success or unreadable reason", row[unreadable ? SpatialUnreadable : SpatialUnchangedPose], 1);
        ++cases;
    }
    currentCase = "spatial reserved x87 precision is unknown and preserved"; {
        Observation o; SetOwnerFp(3, 1, true); SeedSpatialFp(); const auto before = SpatialFp(); o.Run(); const auto after = SpatialFp(); ResetFp();
        Require(before == after, "unsupported precision still preserves complete FP environment");
        EqU("reserved precision not certified", Read()[SpatialFpUnsupported], 1); ++cases;
    }
}
static void LifecycleCases() {
    currentCase = "spatial serial reuse never caches pointer authentication";
    Row retained{};
    {
        Observation o; o.Run(); EqU("first incarnation classified", Read()[SpatialUnchangedPose], 1);
        Put(o.record(), 0x2c, U(123)); Put(o.world.agents[0]->nodes.p(), 4, U(123)); o.Run();
        EqU("same address new authenticated serial is observed", Read()[SpatialUnchangedPose], 2);
        Put(o.world.agents[0]->nodes.p(), 4, U(0)); o.Run();
        EqU("stale serial at reused address is invalid", Read()[SpatialInvalidNodes], 1);
        EqU("every incarnation is an independent attempt", Read()[SpatialAttempts], 3); ++cases;
        retained = Read();
    }
    Expect(Read(), retained);
    { Observation o; Row reset{}; reset[SpatialVersion] = 1; Expect(Read(), reset); o.Run(); EqU("restart has one fresh attempt", Read()[SpatialAttempts], 1); retained = Read(); }
    Expect(Read(), retained);
    currentCase = "spatial synthetic single-counter arithmetic seed (not a coherent census row)";
    for (SpatialWord slot : {SpatialAttempts, SpatialCompletePairs, SpatialOrderUnknown, SpatialUnchangedPose, SpatialOldNodes, SpatialNewNodes}) {
        Observation o; SetSpatialCounterForTest(slot, ~0u - 1); o.Run();
        EqU("last representable counter value is exact", Read()[slot], ~0u);
        EqU("reaching the limit is not overflow", Read()[SpatialSaturated], 0);
        o.Run(); EqU("counter never wraps", Read()[slot], ~0u); EqU("overflow sets sticky saturation", Read()[SpatialSaturated], 1);
        o.Run(); EqU("saturation remains sticky", Read()[SpatialSaturated], 1); ++cases;
    }
}
static std::vector<U> RefusalOnce(bool enabled, OwnedSpatialSample& sample) {
    auto sc = One(); sc.agents.push_back(sc.agents[0]); sc.list.push_back(1);
    sc.agents[0].vt = VtClass; sc.agents[0].classMutate = true; sc.agents[0].arg = 1;
    World native(sc), owned(sc);
    GridRegistry nativeRegistry(native), ownedRegistry(owned);
    nativeRegistry.Set({0, 1}, {}); ownedRegistry.Set({0, 1}, {});
    PrepareStagingFixture(); cur = &native; vlog = &native.log; SetOwnerFp(0, 3, true);
    const U nativeEnd = CallStageOriginal(native.mgr.p()); ResetFp();
    auto binding = CensusBinding(); binding.use_spatial_census = enabled;
    binding.single_pass = true; // This case needs the owner callback before the next commit.
    Require(Start(binding), "guard refusal starts"); Require(ActivateOwned(owned.model.p(), FixtureCapacity(owned, 2)), "guard refusal activates mapped scene");
    OwnedClear(); SetOwnedServiceObserverForTest(&ObserveOwned); ownedSpatialSample = &sample;
    PrepareStagingFixture(); cur = &owned; vlog = &owned.log; SetOwnerFp(0, 3, true); SeedSpatialFp(); sample.incomingFp = SpatialFp();
    const U end = CallStageModule(owned.mgr.p()); sample.outgoingFp = SpatialFp(); ResetFp();
    ownedSpatialSample = nullptr; SetOwnedServiceObserverForTest(nullptr);
    EqU("guard refusal returns native stage end", end - A(owned.list.data()), nativeEnd - A(native.list.data()));
    Same(native, owned, "guard refusal preserves actual native fields/chains"); SameLog(native, owned, "guard refusal preserves class-child callback order");
    EqU("real stale worker result refuses commit", OwnedStatus()[OwnedDuplicateRefusals], 1);
    sample.callbacks = CanonLog(owned); sample.words = Read(); auto result = Canon(owned); CallStop(); ++cases; return result;
}
static void GuardRefusalCase() {
    currentCase = "spatial real class child mutates later receiver before commit"; StageGatherPatch gather;
    classMutateOffset = 0xd4; classMutateBits = Bits(4.0f);
    OwnedSpatialSample off, on; const auto baseline = RefusalOnce(false, off); const auto observed = RefusalOnce(true, on);
    Require(baseline == observed, "guard-refused off/on native state is identical"); SameObservation(off, on);
    Row expected{}; expected[SpatialVersion] = expected[SpatialGuardRefused] = 1; expected[SpatialNativeFallback] = 2; Expect(on.words, expected);
}
static std::vector<U> Chain(const World& w) {
    std::vector<U> order; U node = Get<U>(w.softCells.p(), 725 * 4);
    for (U i = 0; i < 4 && node; ++i) {
        const B* p = reinterpret_cast<const B*>(static_cast<uintptr_t>(node));
        order.push_back(Get<U>(p, 4)); node = Get<U>(p, 0x14);
    }
    EqU("counterexample native chain terminates within four nodes", node, 0); return order;
}
static void ArrivalCounterexample() {
    currentCase = "spatial identical membership cannot certify unlink/prepend order safety";
    auto sc = One(true); while (sc.agents.size() < 4) sc.agents.push_back(sc.agents[0]);
    World native(sc), skipped(sc);
    GridRegistry nativeRegistry(native), skippedRegistry(skipped);
    for (U i = 0; i < 4; ++i) { nativeRegistry.Serial(i, i); skippedRegistry.Serial(i, i); }
    for (World* w : {&native, &skipped}) {
        cur = w; vlog = &w->discard; ResetFp();
        for (auto& agent : w->agents) NativeGridCall(*agent, false);
        for (U id : {0u, 1u, 2u}) NativeGridCall(*w->agents[id], true);
        Require(Chain(*w) == std::vector<U>({2, 1, 0}), "native A/B/C insertion starts C/B/A");
    }
    const auto before = SpatialCells(native);
    cur = &native; vlog = &native.discard; NativeGridCall(*native.agents[0], false); NativeGridCall(*native.agents[0], true);
    Require(before == SpatialCells(native), "real A unlink/prepend preserves membership");
    Require(Chain(native) == std::vector<U>({0, 2, 1}), "real A unlink/prepend changes observer-visible order");
    for (World* w : {&native, &skipped}) { cur = w; vlog = &w->discard; NativeGridCall(*w->agents[3], true); }
    Require(Chain(native) == std::vector<U>({3, 0, 2, 1}) && Chain(skipped) == std::vector<U>({3, 2, 1, 0}),
        "arrival D observes different native chains when equal-membership A maintenance is skipped");
    Require(Canon(native) != Canon(skipped), "equal memberships do not imply observer-equivalent native chain state");
    auto binding = CensusBinding(); Require(Start(binding), "counterexample census starts");
    ObserveSpatialForTest(A(native.agents[0]->b.p()), native.agents[0]->b.p(), Pack({UnlinkGrid, InsertGrid}), 2);
    PublishSpatialForTest();
    EqU("equal membership remains order unknown", Read()[SpatialOrderUnknown], 1);
    EqU("counterexample really classifies unchanged pose", Read()[SpatialUnchangedPose], 1);
    CallStop(); ++cases;
}
static void NodeSpanCases() {
    for (DWORD protection : {DWORD(PAGE_READONLY), DWORD(PAGE_NOACCESS), DWORD(PAGE_READWRITE | PAGE_GUARD)}) {
        currentCase = "spatial native node straddles RW and differently protected adjacent page";
        Observation o;
        EqU("source node is independently authenticated", U(SpatialCells(o.world).size()), 1);
        B* pages = static_cast<B*>(VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        Require(pages != nullptr, "two-page private native-node span allocates");
        B* node = pages + 4096 - 16;
        std::memcpy(node, o.world.agents[0]->nodes.p(), 0x1c);
        o.world.Reg(pages, 8192);
        Put(o.record(), 0xa8, A(node)); Put(o.record(), 0xb0, U(1));
        Put(o.world.softCells.p(), 725 * 4, A(node));
        DWORD previous; Require(VirtualProtect(pages + 4096, 4096, protection, &previous) != 0, "second native-node page protection applies");
        if (protection == PAGE_READONLY) o.Check(SpatialUnchangedPose, {UnlinkGrid, InsertGrid}, true, 1, 1);
        else o.Check(SpatialUnreadable);
        MEMORY_BASIC_INFORMATION memory{};
        Require(VirtualQuery(pages + 4096, &memory, sizeof(memory)) == sizeof(memory), "second native-node page remains queryable");
        EqU("spanning observation neither consumes guard nor alters access", memory.Protect, protection);
        Put(o.record(), 0xa8, Get<U>(o.post.p(), 0xa8)); Put(o.record(), 0xb0, Get<U>(o.post.p(), 0xb0));
        Put(o.world.softCells.p(), 725 * 4, A(o.world.agents[0]->nodes.p()));
        Require(VirtualFree(pages, 0, MEM_RELEASE) != 0, "two-page native-node span releases");
    }
}
static void SaturatingNodeSums() {
    for (SpatialWord slot : {SpatialOldNodes, SpatialNewNodes}) {
        currentCase = "spatial synthetic old/new sum seed (not a coherent census row)";
        Observation o; cur = &o.world; vlog = &o.world.discard;
        NativeGridCall(*o.world.agents[0], false); Put(o.record(), 0x58, 14.0f); NativeGridCall(*o.world.agents[0], true);
        EqU("saturating sum uses all 64 authenticated native nodes", U(SpatialCells(o.world).size()), 64);
        std::memcpy(o.post.p(), o.record(), o.post.size());
        SetSpatialCounterForTest(slot, ~0u - 64); o.Run();
        EqU("64-node addition reaches exact representable maximum", Read()[slot], ~0u);
        EqU("exact 64-node boundary has not overflowed", Read()[SpatialSaturated], 0);
        o.Run();
        const auto row = Read();
        EqU("another 64 memberships saturate without wrapping", row[slot], ~0u);
        EqU("64-node overflow sets sticky saturation", row[SpatialSaturated], 1);
        EqU("both observations actually classify", row[SpatialUnchangedPose], 2);
        EqU("both full native footprints are multi-node", row[SpatialMultiNode], 2);
        EqU("unseeded counterpart independently records 128 memberships", row[slot == SpatialOldNodes ? SpatialNewNodes : SpatialOldNodes], 128);
        ++cases;
    }
}
static void FaultCase() {
    currentCase = "spatial real SEH after sandbox initialization restores owner state";
    Observation o; const auto native = Canon(o.world); const auto callbacks = CanonLog(o.world);
    FaultNextSpatialObservationForTest();
    SetOwnerFp(3, 3, true); SeedSpatialFp();
    FpImage before{}, after{};
    __asm fld1
    __asm fldpi
    _fxsave(before.bytes);
    SetLastError(0x5a17u); o.Run(); const DWORD error = GetLastError(); _fxsave(after.bytes);
    ResetFp(); SameFpImage(before, after); EqU("real SEH preserves owner LastError", error, 0x5a17u);
    Require(native == Canon(o.world) && callbacks == CanonLog(o.world), "real SEH cannot mutate native state or invoke callbacks");
    Row expected{}; expected[SpatialVersion] = expected[SpatialAttempts] = expected[SpatialUnreadable] = 1; Expect(Read(), expected); ++cases;
}
#pragma float_control(except, off, push)
static void PendingFpObservation(U entity, const void* post, bool fault, FpImage& before, FpImage& after, DWORD& error) {
    const U services = Pack({UnlinkGrid, InsertGrid});
    if (fault) FaultNextSpatialObservationForTest();
    SetOwnerFp(1, 3, true); SeedSpatialFp();
    B environment[28];
    __asm fld1
    __asm fldpi
    __asm fnstenv [environment]
    Put<uint16_t>(environment, 0, Get<uint16_t>(environment, 0) & uint16_t(0xfffeu));
    Put<uint16_t>(environment, 4, Get<uint16_t>(environment, 4) | uint16_t(0x8081));
    SetLastError(0x5a17u);
    __asm fldenv [environment]
    _fxsave(before.bytes);
    ObserveSpatialForTest(entity, post, services, 2);
    _fxsave(after.bytes);
    __asm fninit
    error = GetLastError();
}
#pragma float_control(pop)
static void PendingFpCases() {
    for (bool fault : {false, true}) {
        currentCase = "spatial unmasked pending x87 exception survives success and real SEH";
        Observation o; FpImage before{}, after{}; DWORD error;
        PendingFpObservation(A(o.record()), o.post.p(), fault, before, after, error);
        PublishSpatialForTest();
        SameFpImage(before, after); EqU("pending exception path preserves owner LastError", error, 0x5a17u);
        Require(!(Get<uint16_t>(before.bytes, 0) & 1) && (Get<uint16_t>(before.bytes, 2) & 0x81) == 0x81,
            "test truly enters with an unmasked pending x87 exception");
        EqU("pending exception observation has its actual result", Read()[fault ? SpatialUnreadable : SpatialUnchangedPose], 1);
        ++cases;
    }
}
static void WrappedDeltaCase() {
    currentCase = "spatial legitimate wrapped image delta still addresses readable bump data";
    Observation o; void* page = nullptr;
    for (U address = 0x10000u; address < 0x1310000u && !page; address += 0x10000u)
        page = VirtualAlloc(reinterpret_cast<void*>(static_cast<uintptr_t>(address)), 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    Require(page != nullptr, "dedicated low-address bump page allocates");
    Put(page, 0, 0.0f);
    const U wrapped = A(page) - 0x1318038u;
    Require(uint64_t(wrapped) + 0x1318038u > ~0u, "test delta genuinely wraps at 32 bits");
    const U previous = SetSpatialImageDeltaForTest(wrapped);
    o.Run();
    SetSpatialImageDeltaForTest(previous); // restore before any native/lifecycle call
    Row expected{}; expected[SpatialVersion] = expected[SpatialAttempts] = expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] =
        expected[SpatialUnchangedPose] = expected[SpatialOldNodes] = expected[SpatialNewNodes] = 1;
    Expect(Read(), expected);
    Require(VirtualFree(page, 0, MEM_RELEASE) != 0, "dedicated wrapped-address data releases"); ++cases;
}
static void ObserverMicroMeasure() {
    currentCase = "spatial bounded observer cumulative overhead microcheck";
    Observation o; const auto native = Canon(o.world); const auto callbacks = CanonLog(o.world);
    LARGE_INTEGER frequency, begin, end;
    Require(QueryPerformanceFrequency(&frequency) != 0 && frequency.QuadPart > 0, "microcheck QPC frequency available");
    Require(QueryPerformanceCounter(&begin) != 0, "microcheck outer start available");
    for (U i = 0; i < 512; ++i) {
        Put(o.post.p(), 0x48, i < 256 ? 22.0f : 26.0f);
        o.Run(); // This measurement includes the explicit completed synthetic-stage publication.
    }
    Require(QueryPerformanceCounter(&end) != 0, "microcheck outer end available");
    Require(native == Canon(o.world) && callbacks == CanonLog(o.world), "bounded measurement never changes native state or callbacks");
    Row expected{}; expected[SpatialVersion] = 1;
    expected[SpatialAttempts] = expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = expected[SpatialOldNodes] = expected[SpatialNewNodes] = 512;
    expected[SpatialUnchangedPose] = expected[SpatialChangedFootprint] = 256; Expect(Read(), expected);
    const double elapsedUs = double(end.QuadPart - begin.QuadPart) * 1.0e6 / double(frequency.QuadPart);
    std::printf("spatial observer plus synthetic-stage publication microcheck invocations=512 stationary=256 changed=256 cumulative_us=%.3f (diagnostic only, not performance acceptance)\n", elapsedUs);
    ++cases;
}
static void Cases() {
    CommonCases(); SignatureCases(); GeometryNodeCases(); NodeSpanCases(); FpCases(); FaultCase(); PendingFpCases();
    LifecycleCases(); SaturatingNodeSums(); GuardRefusalCase(); ArrivalCounterexample(); WrappedDeltaCase(); ObserverMicroMeasure();
}
} // namespace spatialcase
