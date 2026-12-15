#pragma once
#include "native_formation_solver.h"

// Invocation-local rank policy; owns no native references between calls.
namespace ntw_rank {
using U = uint32_t;
enum Reason : U {
    Ok, Range, Capacity, Route, Limit, Null, Identity, Role, Geometry, Fp,
    Context, List, Overlap, Cost, Fault
};
struct Work { U validation, pairCosts, done; };
enum ObservationWord : U {
    Occurrences, AdmissionReason, ValidBits, CwRaw, MxcsrRaw, SuffixCount, MemberCount, EntryCount,
    SlotCount, PrefixCount, KernelCapacity, LimitRaw, ThresholdBits, FlagLow, OriginRaw,
    AssignmentDepth, Route2Depth, Context0Bits, Context1Bits, VtableRuntime, F4Runtime, A8Runtime,
    ImageDelta, SelectedIndexRaw, ObservationWords
};
enum ObservationValid : U {
    HasFp = 1u, HasSuffix = 2u, HasMembers = 4u, HasEntries = 8u, HasSlots = 16u,
    HasPrefix = 32u, HasContext0 = 64u, HasContext1 = 128u,
    HasVtable = 256u, HasF4 = 512u, HasA8 = 1024u
};
struct Observation { U words[ObservationWords]; };
// Refusal/fault before publication leaves native state untouched. Publication faults escape.
Reason Run(const ntw_solver::Env&, U delta, U formation, U slots, U entries,
           const float* context, ntw_solver::Entry12* begin, ntw_solver::Entry12* end,
           float threshold, Work&, bool limited = false, Observation* observation = nullptr);
}
