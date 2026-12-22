#include "core/kntwr_capacity_probe.h"
#include <cstdio>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "%d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main() {
    using namespace kntwr_capacity;
    Probe probe{};
    U buffers[2]{};
    active = &probe;
    probe.generation = 1;
    Record(Pose0, buffers, 5000040, 5, 4, 3333000, 5000000);
    Record(Pose0, buffers, 2000016, 2, 1, 77, 2000000);
    Row& row = probe.data[Pose0];
    CHECK(row.sequence == 4 && row.samples == 2 && row.generation == 1 && !row.changes);
    CHECK(row.bytes == 2000016 && row.peakBytes == 5000040);
    CHECK(row.last[2] == 77 && row.last[3] == 2000000);
    CHECK(row.peak[2] == 3333000 && row.peak[3] == 5000000);

    row.sequence = 5; // A concurrent writer has already claimed this row.
    Record(Pose0, buffers+1, 6000048, 6, 6, 5500000, 6000000);
    CHECK(probe.drops == 1 && row.sequence == 5 && row.samples == 2 && !row.changes);
    CHECK(row.last[2] == 77 && row.peak[2] == 3333000 && row.peakBytes == 5000040);
    row.sequence = 4;
    Record(Pose0, buffers+1, 2000016, 2, 2, 1300000, 2000000);
    CHECK(row.sequence == 6 && row.samples == 3 && row.changes == 1 && row.base == reinterpret_cast<U>(buffers+1));
    CHECK(row.last[2] == 1300000 && row.peak[2] == 3333000);

    Bind(0, buffers, 47000000, 2400);
    Bind(1, buffers+1, 5500000, 800);
    CHECK(workspaces[0] == buffers && workspaces[1] == buffers+1);
    CHECK(probe.data[Matrix].last[1] == 46233728 && probe.data[Matrix+1].last[1] == 5171328);
    CHECK(probe.data[Matrix].last[10] == 766272 && probe.data[Matrix+1].last[10] == 328672);
    CHECK(probe.data[Matrix].last[9] == reinterpret_cast<U>(buffers) + 766272);
    CHECK(probe.data[Matrix+1].last[9] == reinterpret_cast<U>(buffers+1) + 328672);
    CHECK(!probe.data[Matrix].last[8] && !probe.data[Matrix+1].last[8]);
    return 0;
}
