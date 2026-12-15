#pragma once

namespace spatialpublication {
using namespace kntwr_loco;
using spatialcase::Row;
static Row midObservation{};
static U pairHookCalls;
static void SampleAfterPair(uint32_t point) {
    if (point != SpatialAfterPair) return;
    ++pairHookCalls;
    SampleSpatial(midObservation.data());
}
static Row Initial() { Row row{}; row[SpatialVersion] = 1; return row; }
static Row Stationary(U count) {
    Row row = Initial();
    for (SpatialWord word : {SpatialAttempts, SpatialCompletePairs, SpatialOrderUnknown,
        SpatialUnchangedPose, SpatialOldNodes, SpatialNewNodes}) row[word] = count;
    return row;
}
static void Integrity(const Row& row) {
    if (!row[SpatialVersion]) { spatialcase::Expect(row, Row{}); return; }
    EqU("published schema stays version one", row[SpatialVersion], 1);
    if (row[SpatialSaturated]) return; // Saturated words are checked against exact seeded rows separately.
    uint64_t reasons = 0;
    for (SpatialWord word : {SpatialNoGrid, SpatialIncomplete, SpatialUnsupportedSignature, SpatialClassWrapper,
        SpatialRelinkPending, SpatialInvalidGeometry, SpatialInvalidNodes, SpatialUnreadable, SpatialOverLimit,
        SpatialUnchangedPose, SpatialSameFootprintMover, SpatialChangedFootprint, SpatialFpUnsupported}) reasons += row[word];
    Require(reasons == row[SpatialAttempts], "exact unsaturated attempt partition");
    EqU("every complete pair remains order unknown", row[SpatialOrderUnknown], row[SpatialCompletePairs]);
    const uint64_t classified = uint64_t(row[SpatialUnchangedPose]) + row[SpatialSameFootprintMover] + row[SpatialChangedFootprint];
    Require(classified + row[SpatialClassWrapper] <= row[SpatialCompletePairs], "classified and wrapper overlap stays inside complete pairs");
    Require(row[SpatialCompletePairs] <= row[SpatialAttempts], "complete pairs stay inside attempts");
    Require(row[SpatialEmptyFootprint] <= classified && row[SpatialMultiNode] <= classified, "footprint overlaps stay inside classified rows");
}
static void Expect(const Row& actual, const Row& expected) {
    spatialcase::Expect(actual, expected); Integrity(actual);
}
static void RawObservation(spatialcase::Observation& observation, bool noGrid = false) {
    ObserveSpatialForTest(A(observation.record()), observation.post.p(),
        noGrid ? spatialcase::Pack({Sweep}) : spatialcase::Pack({UnlinkGrid, InsertGrid}), noGrid ? 1u : 2u);
}
static void MidObservation() {
    currentCase = "spatial sample during real pair classification retains prior complete row";
    spatialcase::Observation observation;
    Row initial{}; initial[SpatialVersion] = 1;
    const Row prior = spatialcase::Read();
    spatialcase::Expect(prior, initial);
    midObservation.fill(0xdeadbeefu); pairHookCalls = 0;
    SetSpatialPublicationHookForTest(&SampleAfterPair);
    observation.Run();
    SetSpatialPublicationHookForTest(nullptr);
    EqU("real pair/order increment hook fires once", pairHookCalls, 1);
    spatialcase::Expect(midObservation, prior);
    ++cases;
}
static constexpr DWORD kWaitMs = 3000;
struct Pause {
    HANDLE entered = nullptr, release = nullptr, thread = nullptr;
    U point = 0;
    bool publish = false, sampled = false;
    volatile LONG claimed = 0;
    DWORD released = WAIT_FAILED;
    Row row{};
};
static Pause* activePause;
static void PauseHook(uint32_t point) {
    Pause& pause = *activePause;
    if (point != pause.point || InterlockedCompareExchange(&pause.claimed, 1, 0)) return;
    SetEvent(pause.entered);
    pause.released = WaitForSingleObject(pause.release, kWaitMs);
}
static DWORD WINAPI PausedOperation(void* context) {
    Pause& pause = *static_cast<Pause*>(context);
    if (pause.publish) PublishSpatialForTest();
    else pause.sampled = SampleSpatial(pause.row.data());
    return 0;
}
static void EndPause(Pause& pause) {
    SetEvent(pause.release);
    const DWORD joined = WaitForSingleObject(pause.thread, kWaitMs);
    if (joined != WAIT_OBJECT_0) Fail("paused publication thread exceeded bounded cleanup"); // Fail exits the process, never leaves a live stack borrower.
    SetSpatialPublicationHookForTest(nullptr); activePause = nullptr;
    CloseHandle(pause.thread); CloseHandle(pause.release); CloseHandle(pause.entered);
    Require(pause.released == WAIT_OBJECT_0, "forced overlap was released before its timeout");
}
static void BeginPause(Pause& pause, SpatialPublicationPointForTest point, bool publish) {
    pause.point = point; pause.publish = publish;
    pause.entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    pause.release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Require(pause.entered && pause.release, "bounded interleaving events allocate");
    activePause = &pause; SetSpatialPublicationHookForTest(&PauseHook);
    pause.thread = CreateThread(nullptr, 0, &PausedOperation, &pause, 0, nullptr);
    Require(pause.thread != nullptr, "real publication/read thread starts");
    if (WaitForSingleObject(pause.entered, kWaitMs) != WAIT_OBJECT_0) {
        EndPause(pause);
        Fail("publication thread did not reach forced ownership boundary");
    }
}
struct Reader { Row row{}; bool sampled = false; };
static DWORD WINAPI ReadOnThread(void* context) {
    Reader& reader = *static_cast<Reader*>(context);
    reader.sampled = SampleSpatial(reader.row.data());
    return 0;
}
static void ContendedReader() {
    Reader reader; reader.row.fill(0x5a17beefu); const Row untouched = reader.row;
    HANDLE thread = CreateThread(nullptr, 0, &ReadOnThread, &reader, 0, nullptr);
    Require(thread != nullptr, "second real reader starts");
    const DWORD joined = WaitForSingleObject(thread, kWaitMs); CloseHandle(thread);
    if (joined != WAIT_OBJECT_0) Fail("contending reader waited on the pinned reader");
    Require(!reader.sampled, "concurrent second reader returns false without waiting");
    spatialcase::Expect(reader.row, untouched);
}
static void PartialAfterCompleted() {
    currentCase = "spatial partial observation retains nonzero prior publication";
    spatialcase::Observation observation; observation.Run(); const Row prior = Stationary(1);
    Expect(spatialcase::Read(), prior);
    pairHookCalls = 0; SetSpatialPublicationHookForTest(&SampleAfterPair);
    RawObservation(observation);
    SetSpatialPublicationHookForTest(nullptr);
    EqU("second actual pair hook fires once", pairHookCalls, 1);
    Expect(midObservation, prior); Expect(spatialcase::Read(), prior);
    PublishSpatialForTest(); Expect(spatialcase::Read(), Stationary(2)); ++cases;
}
static void BeforeExchange() {
    currentCase = "spatial completed back copy is invisible before producer exchange";
    spatialcase::Observation observation; observation.Run(); RawObservation(observation, true);
    Pause pause; BeginPause(pause, SpatialBeforePublishExchange, true);
    Expect(spatialcase::Read(), Stationary(1));
    EndPause(pause);
    Row expected = Stationary(1); expected[SpatialAttempts] = 2; expected[SpatialNoGrid] = 1;
    Expect(spatialcase::Read(), expected); ++cases;
}
static void PinnedReuse() {
    currentCase = "spatial pinned reader survives repeated producer slot reuse and reader contention";
    spatialcase::Observation observation; observation.Run();
    Pause pause; BeginPause(pause, SpatialReadPinned, false);
    ContendedReader();
    for (U i = 0; i < 8; ++i) {
        if (i & 1) observation.Run();
        else observation.Run({Sweep});
    }
    ContendedReader();
    EndPause(pause);
    Require(pause.sampled, "pinned first reader succeeds");
    Expect(pause.row, Stationary(1));
    Row expected = Stationary(5); expected[SpatialAttempts] = 9; expected[SpatialNoGrid] = 4;
    Expect(spatialcase::Read(), expected); Expect(spatialcase::Read(), expected); ++cases;
}
static void PinnedRestart() {
    currentCase = "spatial pinned old generation survives stop and repeated start publications";
    spatialcase::Observation observation; observation.Run(); observation.Run();
    Pause pause; BeginPause(pause, SpatialReadPinned, false);
    CallStop();
    Require(Start(spatialcase::CensusBinding()), "new enabled generation starts with old front pinned");
    observation.Run({Sweep}); observation.Run({Sweep}); observation.Run({Sweep});
    CallStop();
    auto disabled = spatialcase::CensusBinding(); disabled.use_spatial_census = false;
    Require(Start(disabled), "disabled generation starts with old front pinned"); CallStop();
    Require(Start(spatialcase::CensusBinding()), "next initialized generation starts with old front pinned");
    ContendedReader();
    EndPause(pause);
    Require(pause.sampled, "old-generation reader completes across lifecycle transitions");
    Expect(pause.row, Stationary(2)); Expect(spatialcase::Read(), Initial());
    observation.Run(); Expect(spatialcase::Read(), Stationary(1)); ++cases;
}
static void Lifecycle() {
    currentCase = "spatial final unsampled completed publication survives stop and failed starts";
    spatialcase::Observation observation;
    Expect(spatialcase::Read(), Initial());
    observation.Run(); observation.Run();
    Require(!Start(spatialcase::CensusBinding()), "already started binding refuses without replacing publication");
    CallStop(); Expect(spatialcase::Read(), Stationary(2));
    auto invalid = spatialcase::CensusBinding(); invalid.image_delta ^= 1;
    Require(!Start(invalid), "invalid binding fails after stop");
    Expect(spatialcase::Read(), Stationary(2));
    Require(Start(spatialcase::CensusBinding()), "successful restart creates real initial row");
    Expect(spatialcase::Read(), Initial());
    observation.Run({Sweep});
    Row expected = Initial(); expected[SpatialAttempts] = expected[SpatialNoGrid] = 1;
    CallStop(); Expect(spatialcase::Read(), expected); ++cases;
}
static void RaiseAfterPair(uint32_t point) {
    if (point == SpatialAfterPair) RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 0, nullptr);
}
static void ExceptionalObservations() {
    currentCase = "spatial actual SEH observation reasons publish exactly at completed boundary";
    spatialcase::Observation observation; observation.Run();
    const auto native = Canon(observation.world), callbacks = CanonLog(observation.world);
    FaultNextSpatialObservationForTest(); RawObservation(observation);
    Expect(spatialcase::Read(), Stationary(1)); PublishSpatialForTest();
    Row expected = Stationary(1); expected[SpatialAttempts] = 2; expected[SpatialUnreadable] = 1;
    Expect(spatialcase::Read(), expected);
    SetSpatialPublicationHookForTest(&RaiseAfterPair); RawObservation(observation);
    SetSpatialPublicationHookForTest(nullptr);
    Expect(spatialcase::Read(), expected); PublishSpatialForTest();
    expected[SpatialAttempts] = 3; expected[SpatialCompletePairs] = expected[SpatialOrderUnknown] = expected[SpatialUnreadable] = 2;
    Expect(spatialcase::Read(), expected);
    Require(native == Canon(observation.world) && callbacks == CanonLog(observation.world),
        "actual exceptional observation leaves mapped native state and callbacks unchanged");
    ++cases;
}
static void Saturation() {
    currentCase = "spatial complete seeded rows retain exact saturation across publication";
    spatialcase::Observation observation; const Row seed = Stationary(~0u - 1);
    for (U i = 0; i < SpatialWordCount; ++i) SetSpatialCounterForTest(static_cast<SpatialWord>(i), seed[i]);
    PublishSpatialForTest(); Expect(spatialcase::Read(), seed);
    observation.Run(); Row expected = Stationary(~0u); Expect(spatialcase::Read(), expected);
    observation.Run(); expected[SpatialSaturated] = 1; Expect(spatialcase::Read(), expected);
    observation.Run({Sweep}); expected[SpatialNoGrid] = 1; Expect(spatialcase::Read(), expected); ++cases;
}
static U stagePublishes;
static void StageHook(uint32_t point) {
    if (point == SpatialBeforePublishExchange) ++stagePublishes;
    SampleAfterPair(point);
}
static void RunStage(spatialcase::Observation& observation) {
    PrepareStagingFixture(); cur = &observation.world; vlog = &observation.world.log; ResetFp();
    const U end = CallStageModule(observation.world.mgr.p()); ResetFp();
    EqU("real Stage retains one logical fixture occurrence", Get<U>(observation.world.mgr.p(), 0x260), 1);
    EqU("real Stage returns logical worklist end, not backing storage end", end,
        A(observation.world.list.data()) + U(observation.world.sc.list.size()) * 4);
}
static void StageBoundaries() {
    currentCase = "spatial real Stage alone publishes cumulative observations at stable exits";
    spatialcase::Observation observation;
    Require(ActivateOwned(observation.world.model.p(), FixtureCapacity(observation.world, 1)), "real Stage fixture activates");
    for (U stage = 0; stage < 2; ++stage) {
        pairHookCalls = stagePublishes = 0; SetSpatialPublicationHookForTest(&StageHook);
        RunStage(observation);
        SetSpatialPublicationHookForTest(nullptr);
        EqU("real Stage observes one actual pair", pairHookCalls, 1);
        EqU("real Stage publishes once without synthetic helper", stagePublishes, 1);
        Expect(midObservation, stage ? Stationary(1) : Initial());
        Expect(spatialcase::Read(), Stationary(stage + 1));
    }
    RunStage(observation); // Leave the last real Stage publication unconsumed until final drain.
    CallStop(); Expect(spatialcase::Read(), Stationary(3)); ++cases;
}
static constexpr DWORD kStageFault = 0xe05a17a1u;
static void FaultAfterObservation(U, Service, U ordinal, OwnedTestPhase phase) {
    if (phase == OwnedTestReplay && ordinal == 0) RaiseException(kStageFault, 0, 0, nullptr);
}
static bool ExceptionalStage(void* manager) {
    __try { Stage(manager); return false; }
    __except (GetExceptionCode() == kStageFault ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { return true; }
}
static void ExceptionalStageBoundary() {
    currentCase = "spatial Stage exceptional exit publishes completed observation before unwinding";
    spatialcase::Observation observation;
    Require(ActivateOwned(observation.world.model.p(), FixtureCapacity(observation.world, 1)), "exceptional Stage fixture activates");
    PrepareStagingFixture(); cur = &observation.world; vlog = &observation.world.log; ResetFp();
    Require(SetOwnedServiceObserverForTest(&FaultAfterObservation) == nullptr, "exceptional Stage installs real replay observer");
    stagePublishes = 0; SetSpatialPublicationHookForTest(&StageHook);
    const bool faulted = ExceptionalStage(observation.world.mgr.p()); ResetFp();
    SetSpatialPublicationHookForTest(nullptr); SetOwnedServiceObserverForTest(nullptr);
    Require(faulted, "actual Stage unwinds after completed observation");
    EqU("exceptional Stage publishes exactly once", stagePublishes, 1);
    Expect(spatialcase::Read(), Stationary(1));
    CallStop(); Expect(spatialcase::Read(), Stationary(1)); ++cases;
}
static void Disabled() {
    currentCase = "spatial disabled Start publishes true zero and disabled Stage does not publish";
    spatialcase::Observation observation; observation.Run(); CallStop();
    auto disabled = spatialcase::CensusBinding(); disabled.use_spatial_census = false;
    Require(Start(disabled), "disabled binding starts after nonzero generation");
    Expect(spatialcase::Read(), Row{});
    Require(ActivateOwned(observation.world.model.p(), FixtureCapacity(observation.world, 1)), "disabled real Stage activates");
    pairHookCalls = stagePublishes = 0; SetSpatialPublicationHookForTest(&StageHook);
    RunStage(observation);
    SetSpatialPublicationHookForTest(nullptr);
    EqU("disabled Stage has no observation hook", pairHookCalls, 0);
    EqU("disabled Stage has no publication", stagePublishes, 0);
    Expect(spatialcase::Read(), Row{}); CallStop(); Expect(spatialcase::Read(), Row{}); ++cases;
}
static void PublicationMicroMeasure() {
    currentCase = "spatial bounded real publication and sampling API overhead";
    LARGE_INTEGER frequency{}, begin{}, end{};
    Require(QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0, "publication microcheck QPC frequency available");
    spatialcase::Observation observation; observation.Run();
    for (bool enabled : {true, false}) {
        if (!enabled) {
            CallStop(); auto disabled = spatialcase::CensusBinding(); disabled.use_spatial_census = false;
            Require(Start(disabled), "microcheck initializes real disabled row");
        }
        Row row{}; U successes = 0;
        Require(QueryPerformanceCounter(&begin) != 0, "publication microcheck outer start available");
        for (U i = 0; i < 1024; ++i) { PublishSpatialForTest(); successes += SampleSpatial(row.data()) ? 1u : 0u; }
        Require(QueryPerformanceCounter(&end) != 0, "publication microcheck outer end available");
        EqU("all bounded API samples succeed", successes, 1024);
        Expect(row, enabled ? Stationary(1) : Row{});
        const double elapsedUs = double(end.QuadPart - begin.QuadPart) * 1.0e6 / double(frequency.QuadPart);
        std::printf("spatial publication API microcheck enabled=%u publish_sample_pairs=1024 cumulative_us=%.3f (explicit publisher API; disabled Stage only branches; diagnostic only)\n", enabled ? 1u : 0u, elapsedUs);
    }
    ++cases;
}
static void Cases() {
    currentCase = "spatial before first Start is genuinely initialized zero";
    Expect(spatialcase::Read(), Row{}); ++cases;
    MidObservation(); PartialAfterCompleted(); BeforeExchange(); PinnedReuse(); PinnedRestart(); Lifecycle();
    ExceptionalObservations(); Saturation(); StageBoundaries(); ExceptionalStageBoundary(); Disabled(); PublicationMicroMeasure();
}
} // namespace spatialpublication
