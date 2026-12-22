#pragma once
#include <intrin.h>
#include <stdint.h>

// Optional external read-only diagnostic. Rows describe completed observations,
// not ownership transfers or a coherent cross-stage game snapshot.
namespace kntwr_capacity {
using U = uint32_t;
enum Index : U { Movement, Grid, Collision, Contacts, Queue, Samples, Settled, Neighbors,
                 FarCull, Planner, Scene, Pose0, Pose1, Scratch, Matrix, Count = Matrix + 32 };
struct Row {
    volatile long sequence;
    U samples, base, bytes, peakBytes, changes, generation;
    volatile long invalid;
    U last[14], peak[14];
};
struct Probe {
    U magic, version, size, rowBytes, rows, enabled;
    volatile U generation;
    volatile long drops;
    Row data[Count];
};
static_assert(sizeof(Row) == 144 && sizeof(Probe) == 6656);
inline Probe* active;

// Owner after join, existing serialized mutation, or a distinct workspace per
// solve lane. Reject overlap rather than waiting or accepting a torn write.
template<class... T> inline void Record(U index, const void* base, U bytes, T... metrics) {
    static_assert(sizeof...(metrics) <= 14);
    Row& row = active->data[index];
    const long seq = row.sequence;
    if ((seq & 1) || _InterlockedCompareExchange(&row.sequence, seq + 1, seq) != seq) {
        _InterlockedIncrement(&active->drops);
        return;
    }
    const U address = reinterpret_cast<U>(base);
    if (row.samples && address != row.base) ++row.changes;
    ++row.samples;
    row.base = address;
    row.bytes = bytes;
    if (bytes > row.peakBytes) row.peakBytes = bytes;
    row.generation = active->generation;
    const U values[] = {static_cast<U>(metrics)...};
    for (U i = 0; i < sizeof...(metrics); ++i) {
        row.last[i] = values[i];
        if (values[i] > row.peak[i]) row.peak[i] = values[i];
    }
    _InterlockedIncrement(&row.sequence);
}

// Registered before worker publication, removed after drain. Lane zero also
// serves ordinary owner solves, never while the settled dispatch is in flight.
inline const void* workspaces[32];
inline void Bind(U lane, const void* workspace, U bytes, U rows) {
    workspaces[lane] = workspace;
    const U stride = (rows + 4u) & ~3u;
    const U tables = 8u * stride * stride;
    const U header = bytes - tables;
    Record(Matrix + lane, workspace, bytes, rows, tables, 0, 0, 0, 0, 0, 0, 0,
           reinterpret_cast<U>(workspace) + header, header);
}
}
