#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include "native_formation_slot.h"
#include "native_formation_solver.h"

namespace {

struct Synthetic {
    static constexpr uint32_t kMen = 24;
    static constexpr uint32_t kSlots = 24; // PreHook (0x18F0200) requires slots == men for the mod post-hook path
    std::vector<float> manX = std::vector<float>(kMen), manZ = std::vector<float>(kMen);
    std::vector<uint16_t> manAngle = std::vector<uint16_t>(kMen);
    std::vector<uint8_t> anchored = std::vector<uint8_t>(kMen), marker = std::vector<uint8_t>(kMen, 0xFF);
    std::vector<uint8_t> skip = std::vector<uint8_t>(kMen);
    std::vector<float> slotX = std::vector<float>(kSlots), slotZ = std::vector<float>(kSlots);
    std::vector<uint16_t> slotAngle = std::vector<uint16_t>(kSlots);
    std::vector<float> angles = std::vector<float>(2u * 65536u);
    ntw_formation::SlotInput input;

    explicit Synthetic(unsigned seed) {
        for (uint32_t i = 0; i < 65536; ++i) {
            const double a = static_cast<double>(i) * 6.28318530717958647692 / 65536.0;
            angles[2*i] = static_cast<float>(std::sin(a));
            angles[2*i+1] = static_cast<float>(std::cos(a));
        }
        for (uint32_t i = 0; i < kMen; ++i) {
            manX[i] = static_cast<float>((static_cast<int>(i%6)-3)*2 + static_cast<int>(seed%3));
            manZ[i] = static_cast<float>((static_cast<int>(i/6)-2)*3);
            manAngle[i] = static_cast<uint16_t>(i*1777u + seed*313u);
        }
        marker[0] = 0; marker[1] = 1; marker[2] = 2; // officer post-hook: exercises the second solve and cycle sort
        for (uint32_t i = 0; i < kSlots; ++i) {
            slotX[i] = static_cast<float>((static_cast<int>(i%8)-4)*2);
            slotZ[i] = static_cast<float>((static_cast<int>(i/8)-2)*3);
            // 0x18F0367 rejects mixed slot angles; angle 0 keeps the z==0 slot row inside the |along|<=0.25
            // band with distinct left/right extremes, so the second 0x18F1200 solve stays reachable.
            slotAngle[i] = 0;
        }
        input.men = kMen; input.slots = kSlots;
        input.manX = manX.data(); input.manZ = manZ.data(); input.manAngle = manAngle.data();
        input.manAnchored = anchored.data(); input.manMarker = marker.data(); input.manSkipDistance = skip.data();
        input.slotX = slotX.data(); input.slotZ = slotZ.data(); input.slotAngle = slotAngle.data();
        input.angleTable = angles.data(); input.unitFlag = 1; input.flagParam = 1;
        input.layoutIndex = -1; input.modEligible = 1;
    }
    uint64_t Hash() const {
        uint64_t h = 1469598103934665603ull;
        auto add = [&](const void* p, size_t n) {
            const auto* b = static_cast<const uint8_t*>(p);
            for (size_t i=0;i<n;++i) { h ^= b[i]; h *= 1099511628211ull; }
        };
        add(manX.data(), manX.size()*sizeof(float)); add(manZ.data(), manZ.size()*sizeof(float));
        add(slotX.data(), slotX.size()*sizeof(float)); add(slotZ.data(), slotZ.size()*sizeof(float));
        return h;
    }
};

struct Result {
    std::vector<ntw_formation::Entry> entries = std::vector<ntw_formation::Entry>(Synthetic::kMen);
    std::vector<uint32_t> scratch = std::vector<uint32_t>(Synthetic::kMen);
    ntw_formation::SlotResult out;
    int status = -1;
};

bool Same(const Result& a, const Result& b) {
    return a.status == b.status && std::memcmp(a.entries.data(), b.entries.data(),
               a.entries.size()*sizeof(ntw_formation::Entry)) == 0 &&
           a.out.entryCount == b.out.entryCount && a.out.solverRan == b.out.solverRan &&
           a.out.firstSolverEax == b.out.firstSolverEax && a.out.secondSolverRan == b.out.secondSolverRan &&
           a.out.secondSolverEax == b.out.secondSolverEax && a.out.distanceCount == b.out.distanceCount &&
           std::memcmp(&a.out.distanceSum, &b.out.distanceSum, sizeof(float)) == 0 &&
           a.out.refreshZero == b.out.refreshZero;
}

} // namespace

int main() {
    ntw_formation::Constants constants;
    constexpr unsigned kJobs = 4;
    std::vector<Synthetic> inputs;
    inputs.reserve(kJobs);
    for (unsigned i=0;i<kJobs;++i) inputs.emplace_back(i+1);
    std::vector<Result> serial(kJobs), parallel(kJobs), committed(kJobs);
    uint64_t parkedHashes[kJobs];
    for (unsigned i=0;i<kJobs;++i) parkedHashes[i] = inputs[i].Hash();
    for (unsigned i=0;i<kJobs;++i) {
        serial[i].status = ntw_formation::AssignUnit(inputs[i].input, constants, serial[i].entries.data(),
                                                      serial[i].scratch.data(), &serial[i].out);
    }
    std::vector<std::thread> threads;
    for (unsigned i=0;i<kJobs;++i) threads.emplace_back([&,i] {
        ntw_solver::Workspace* w = ntw_solver::CreateWorkspace();
        if (!w) { parallel[i].status = -2; return; }
        parallel[i].status = ntw_formation::AssignUnitSimd(inputs[i].input, constants, *w,
                                                           parallel[i].entries.data(), parallel[i].scratch.data(), &parallel[i].out);
        ntw_solver::DestroyWorkspace(w);
    });
    for (auto& t : threads) t.join();
    for (unsigned i=0;i<kJobs;++i) {
        if (!Same(serial[i], parallel[i])) {
            std::fprintf(stderr, "parallel job %u differs from scalar serial oracle\n", i);
            return 1;
        }
        if (!serial[i].out.solverRan || !serial[i].out.secondSolverRan ||
            !parallel[i].out.solverRan || !parallel[i].out.secondSolverRan) {
            std::fprintf(stderr, "job %u did not execute both 0x18F1200 solve observations\n", i);
            return 6;
        }
        if (serial[i].out.firstSolverEax != parallel[i].out.firstSolverEax ||
            serial[i].out.secondSolverEax != parallel[i].out.secondSolverEax) {
            std::fprintf(stderr, "job %u EAX mismatch: serial %08x/%08x parallel %08x/%08x\n", i,
                         serial[i].out.firstSolverEax, serial[i].out.secondSolverEax,
                         parallel[i].out.firstSolverEax, parallel[i].out.secondSolverEax);
            return 7;
        }
    }
    // Worker completion may be out of order; installation is always formation order 0..N-1.
    for (unsigned i=0;i<kJobs;++i) {
        const uint64_t live = inputs[i].Hash();
        if (live != parkedHashes[i]) return 2; // mismatch cannot install a parked result
        committed[i] = parallel[i];
    }
    for (unsigned i=0;i<kJobs;++i) {
        if (!Same(committed[i], serial[i])) return 3;
        if (!committed[i].out.secondSolverRan ||
            committed[i].out.firstSolverEax != serial[i].out.firstSolverEax ||
            committed[i].out.secondSolverEax != serial[i].out.secondSolverEax) return 8;
    }
    // A stale hash discards the parked result and executes the unchanged serial fallback.
    inputs[2].manX[0] += 1.0f;
    Result fallback;
    fallback.status = ntw_formation::AssignUnit(inputs[2].input, constants, fallback.entries.data(),
                                                fallback.scratch.data(), &fallback.out);
    if (inputs[2].Hash() == parkedHashes[2]) return 4; // mutation must invalidate the parked fingerprint
    if (fallback.status != ntw_formation::kOk) return 5;
    // The commit predicate rejects the parked result; the unchanged scalar path above is the fallback.
    std::puts("army solver worker oracle: 4 jobs, both EAX words, ordered commit and stale fallback OK");
    return 0;
}
