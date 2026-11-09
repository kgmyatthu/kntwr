#include "native_snapshot_workers.h"

#ifndef _WIN32
#error native_snapshot_workers requires Win32
#endif
#include <windows.h>
#include <intrin.h>
#include <xmmintrin.h>
#include <string.h>
#include <stddef.h>

namespace kntwr_snapshot_workers {
namespace {

static_assert(sizeof(void*) == 4, "native snapshot task ABI is x86-only");

enum Word : uint32_t {
    WVersion = 0, WInstalls, WDispatches, WItems, WChunks, WInlineFallbacks,
    WOriginalCalls, WWallLo, WWallHi, WWallMax, WChunkItems, WActive,
    WBodyVa, WExecuteVa, WSlotVa, WPrepared
};

using Presentation = kntwr_battle::BattlePresentation;
using Pose = kntwr_battle::BattlePresentationPose;
static_assert(offsetof(Pose, position) == 8 && offsetof(Pose, heading) == 20 &&
              offsetof(Pose, active) == 22, "ProduceSnapshot reads the compact pose by these offsets");

// ProduceSnapshot stands in for the whole stock 0x79FF50 body (5840 bytes, including its 0x76C580
// orientation prefix at 0x76C580..0x76C7C0), hard-codes their offsets/constants, and calls a small
// closed set of stock helpers by address. Admission authenticates every one of those ranges against
// the stock PE (SHA256 44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054) by hashing
// (64-bit FNV-1a) the RAW stock bytes: at each of the image's base-relocation sites inside a range the
// loaded absolute operand has the binding's image delta subtracted first, so every absolute
// constant/table/global address the code uses is verified too (not masked). Relative call/jump
// displacements are delta-invariant. Sites and digests come from that PE's .reloc directory and bytes.
// Callees of 0x10F2640 beyond these ranges are trusted to the same image identity.
struct AuthRange {
    uint32_t va, bytes, sites;
    const uint16_t* offsets;
    uint64_t digest;
};
constexpr uint32_t kMaxAuthBytes = 5840u;
const uint16_t kBodySites[27] = {
    0x00F, 0x0EE, 0x228, 0x247, 0x255, 0x300, 0x66F, 0x678, 0x7D1, 0x7FA, 0xA54, 0xA61, 0xAA8, 0xB74,
    0xD3F, 0xDA5, 0xEAA, 0xEDF, 0xF2B, 0x10D3, 0x111A, 0x11E6, 0x13AF, 0x150F, 0x154A, 0x1572, 0x15A8};
const uint16_t kPrefixSites[10] = {0x70, 0x77, 0x9A, 0xB0, 0xE3, 0x148, 0x152, 0x16E, 0x184, 0x1B7};
const uint16_t kInterpolateSites[3] = {0x17, 0x66, 0x8E};
const uint16_t kGateSites[1] = {0x32};
const uint16_t kGateStateSites[2] = {0x0B, 0x12};
const uint16_t kAcosSites[13] = {0x5A, 0x62, 0x9A, 0x17A, 0x191, 0x1BA, 0x225, 0x22D, 0x2EA, 0x386, 0x393, 0x3C6, 0x3CE};
// kAuthRanges[0] is the snapshot body (its address may be pinned by Binding.body).
const AuthRange kAuthRanges[8] = {
    {0x0079FF50u, 5840u, 27u, kBodySites, 0x3B382AB74D88D61Eull},
    {0x0076C580u, 577u, 10u, kPrefixSites, 0xB2184D2B116593E8ull},
    {0x00752A20u, 377u, 3u, kInterpolateSites, 0xB4A9871F9DD275C1ull},
    {0x010F2640u, 89u, 0u, nullptr, 0xBE308FA4A452FDFFull},
    {0x007C8480u, 121u, 0u, nullptr, 0x8CDDFCD1082C57C8ull},
    {0x006C2FA0u, 61u, 1u, kGateSites, 0x5F6835F30462DBE6ull},
    {0x006CC950u, 28u, 2u, kGateStateSites, 0xC6BE7E3D14547409ull},
    {0x0128448Cu, 989u, 13u, kAcosSites, 0x211A85EDC9C17FB8ull},
};
constexpr uint32_t kBodyVectorDisp = 0x0Fu; // movups xmm0,[0x1453780] displacement inside the body

struct Job {
    const uint8_t* items;
    uintptr_t xBase;
    uintptr_t yBase;
    uint32_t context;
    uint32_t registration;
    uint32_t bits;
    uint32_t begin;
    uint32_t count;
    const kntwr_battle::BattlePresentationView* view;
};

Binding g_binding = {};
volatile LONG g_words[kWords] = {};
volatile LONG g_active = 0;
volatile LONGLONG g_wallTotal = 0;
LONGLONG g_qpcFrequency = 0;
uint32_t g_original = 0;
uint32_t g_body = 0;
// The closed bit and admission count share one atomic word: Stop cannot miss a task that
// observed the gate open but had not yet incremented its count. An admitted task owns every
// binding/seam/publication dependency until its synchronous dispatch barrier completes.
constexpr LONG kAdmissionsClosed = static_cast<LONG>(0x80000000u);
constexpr LONG kAdmissionCount = 0x7FFFFFFF;
void* volatile g_presentation = nullptr;
volatile LONG g_admissions = kAdmissionsClosed;
volatile LONG g_failed = 0;
volatile LONG g_preparedSeen = 0;
Failure g_failure = nullptr;
void* g_failureContext = nullptr;
uint32_t g_seamVector = 0;


uint32_t Read32(uintptr_t at) {
    uint32_t value;
    memcpy(&value, reinterpret_cast<const void*>(at), sizeof(value));
    return value;
}

void AddWord(uint32_t index, uint32_t value) {
    _InterlockedExchangeAdd(g_words + index, static_cast<LONG>(value));
}

uint32_t ReadWord(uint32_t index) {
    return static_cast<uint32_t>(_InterlockedCompareExchange(g_words + index, 0, 0));
}

void AddWall(uint64_t value) {
    volatile LONGLONG* p = &g_wallTotal;
    LONGLONG before = _InterlockedCompareExchange64(p, 0, 0);
    for (;;) {
        const LONGLONG prior = _InterlockedCompareExchange64(
            p, static_cast<LONGLONG>(before + value), before);
        if (prior == before) return;
        before = prior;
    }
}

void MaxWord(uint32_t index, uint32_t value) {
    volatile LONG* p = g_words + index;
    LONG before = _InterlockedCompareExchange(p, 0, 0);
    while (static_cast<uint32_t>(before) < value) {
        const LONG prior = _InterlockedCompareExchange(p, static_cast<LONG>(value), before);
        if (prior == before) return;
        before = prior;
    }
}

uint64_t Microseconds(uint64_t ticks) {
    if (!g_qpcFrequency) return 0;
    const uint64_t frequency = static_cast<uint64_t>(g_qpcFrequency);
    return (ticks / frequency) * 1000000ull +
        ((ticks % frequency) * 1000000ull) / frequency;
}

// Forward the original three stack dwords verbatim, including float NaN bits.
// ECX=item, EDX=unused, stack={X,Y,raw argument bits}; target returns with ret 0xC.
__declspec(naked) void __fastcall BodyForward(void*, void*, void*, void*, uint32_t) {
    __asm {
        mov eax, g_body
        jmp eax
    }
}


volatile LONG g_reported = 0;

// Selected DOD never continues on stock. The callback terminates the selected path; if it returns
// the process still stops here.
__declspec(noreturn) void FailClosed() {
    if (_InterlockedExchange(&g_reported, 1) == 0 && g_failure) g_failure(g_failureContext);
    __fastfail(7);
}

// Every prepared participant (pool worker or inline caller) has the same numerical environment
// and restores its entire incoming x87/SSE state. Native cold work may alter controls/status,
// so no later item inherits it. Storage is fixed stack memory, never a per-item allocation.
struct PreparedFp {
    __declspec(align(16)) unsigned char saved[512];
    PreparedFp() {
        _fxsave(saved);
        Canonical();
    }
    static void Canonical() {
        const unsigned short control = 0x027F;
        const unsigned mxcsr = 0x1F80;
        __asm {
            fninit
            fldcw control
            ldmxcsr mxcsr
        }
    }
    ~PreparedFp() { _fxrstor(saved); }
};

// ---------------------------------------------------------------------------------------------
// Source-equivalent producer of 0x79FF50 (the per-man render snapshot). ECX=item, X=pose ctx slot
// (stride 0xF0), Y=misc ctx slot (stride 0xFC), time=float bits. Every simulation-owned input comes
// from the immutable completed publication (`in`/`pose`), captured coherently at the owner's
// publication seam; nothing here reads the live agent record. The render-owned side of the
// original stays real and in the original order: X two 0x24-byte slots (counter +0x5C, slots +0x60),
// Y two 0x68-byte slots (counter +0x28, slots +0x2C), the parent link (item vtbl+8), opaque render
// scalar callbacks (scalar793770 instead consumes captured SIM flags), the attachment slot (item
// counter +0x6C, slots +0x70, stride 0x1C), and the relationship tail including
// 0x752A20/0x10F2640/0x7C8480. Offsets/ordering follow 0x79FF50 and its 0x76C580 prefix.
using U = uint32_t;
using View = kntwr_battle::BattlePresentationView;
using Inputs = kntwr_battle::BattlePresentationInputs;
static_assert(sizeof(Inputs) == 160 && offsetof(Inputs, scalar_flags) == 150 &&
              offsetof(Inputs, scalar_target_20) == 152 && offsetof(Inputs, scalar_receiver_8) == 156,
              "Native scalar readset occupies the existing padding plus two opaque x86 words");
U g_delta = 0;
U g_acos = 0;

inline U Va(U preferred) { return preferred + g_delta; }
template<class T> inline T Rd(U at) { T v; memcpy(&v, reinterpret_cast<const void*>(at), sizeof(v)); return v; }
template<class T> inline void Wr(U at, T v) { memcpy(reinterpret_cast<void*>(at), &v, sizeof(v)); }
inline void* Ptr(U at) { return reinterpret_cast<void*>(at); }
inline float RdF(U preferred) { return Rd<float>(Va(preferred)); }

// Native helper 0x128448C takes/returns acos in XMM0; expose it as plain cdecl float.
__declspec(naked) float __cdecl NativeAcos(float) {
    __asm {
        movss xmm0, dword ptr [esp+4]
        call dword ptr [g_acos]
        sub esp, 4
        movss dword ptr [esp], xmm0
        fld dword ptr [esp]
        add esp, 4
        ret
    }
}

// A native callee may leave different x87/MXCSR controls; every later arithmetic step is canonical.
inline void RestoreCanonical() {
    const unsigned short control = 0x027F;
    const unsigned mxcsr = 0x1F80;
    __asm {
        fldcw control
        ldmxcsr mxcsr
    }
}

// round(atan2(y, x) * 10430.378) through x87 fpatan / fistp exactly like the image.
int AngleUnits(float y, float x) {
    volatile float t = 0.0f;
    volatile int r = 0;
    __asm {
        fld dword ptr [y]
        fld dword ptr [x]
        fpatan
        fstp dword ptr [t]
    }
    t = t * RdF(0x1325DAC);
    __asm {
        fld dword ptr [t]
        fistp dword ptr [r]
    }
    return r;
}

inline int NormalizeUnit(int16_t v) { return v == static_cast<int16_t>(-0x8000) ? 0x8000 : static_cast<int>(v); }

// 0x76C580(item, Y[3], &quat, agent+0x10 frame, agent+0x18 orientation object): returns EAX and the
// 16-byte quaternion. The captured normal is the 0x656D70/frame+0x30 data read at publication.
U Orientation(U y3, const Inputs& in, float* quat) {
    memcpy(quat, Ptr(g_seamVector), 16); // movups [0x1453780]: kept when the prefix returns 0
    if (!in.orientation_gate_18 && y3 == 0) return 0;
    if (in.orientation_gate_18) {
        memcpy(quat, in.orientation_quaternion, 16);
        return 1;
    }
    float out[4];
    memcpy(out, Ptr(Va(0x1331D50)), 16);
    const float limit = RdF(0x1331B4C), ny = in.normal[1];
    if (limit > ny) {
        const float nx = -in.normal[0], nz = in.normal[2];
        const float length = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(nx * nx + nz * nz)));
        const float inverse = RdF(0x1318048) / length;
        const float ax = inverse * nx, az = inverse * nz;
        volatile float half = NativeAcos(ny) * RdF(0x1318038);
        volatile float c = 0.0f, s = 0.0f;
        __asm {
            fld dword ptr [half]
            fsincos
            fstp dword ptr [c]
            fstp dword ptr [s]
        }
        out[0] = s * az;
        out[2] = s * ax;
        out[3] = c;
    }
    memcpy(quat, out, 16);
    return y3;
}

float Det3(const float* a) { // first-column expansion, same operation order as the image
    float sum = 0.0f;
    for (int k = 0; k != 3; ++k) {
        float v = a[3 * k];
        if (k & 1) v = -v;
        float l[4];
        int n = 0;
        for (int r = 0; r != 3; ++r)
            if (r != k) { l[n++] = a[3 * r + 1]; l[n++] = a[3 * r + 2]; }
        sum = sum + (l[3] * l[0] - l[1] * l[2]) * v;
    }
    return sum;
}

// 4x4 inverse through cofactors exactly as the image: det along column 0, adjugate scaled by 1/det,
// and the unchanged input when |det| < 0.001.
void InvertOrKeep(const float* m, float* out) {
    float det = 0.0f;
    for (int i = 0; i != 4; ++i) {
        float v = m[4 * i];
        if (i & 1) v = -v;
        float a[9];
        int n = 0;
        for (int r = 0; r != 4; ++r)
            if (r != i) { a[n++] = m[4 * r + 1]; a[n++] = m[4 * r + 2]; a[n++] = m[4 * r + 3]; }
        det = det + Det3(a) * v;
    }
    const float magnitude = det < 0.0f ? -det : det;
    if (!(0.001f <= magnitude)) { memcpy(out, m, 16 * sizeof(float)); return; }
    const float scale = 1.0f / det;
    for (int r = 0; r != 4; ++r) {
        for (int row = 0; row != 4; ++row) {
            float a[9];
            int n = 0;
            for (int rr = 0; rr != 4; ++rr) {
                if (rr == row) continue;
                for (int col = 0; col != 4; ++col) if (col != r) a[n++] = m[4 * rr + col];
            }
            const float cofactor = Det3(a) * (((row + r) & 1) ? -1.0f : 1.0f);
            out[r * 4 + row] = scale * cofactor;
        }
    }
}

// 0x7A06E4..0x7A1516: desired parent differs from the linked parent; rebuild the item's local
// offset, steer the 0x10F2640 controller, and let the real 0x7C8480 mutate the render link.
void RelinkItem(U item, U x, U desired) {
    float m[16], inverse[16];
    int16_t interpolated_heading = 0;
    if (!desired) {
        float out[9];
        using Interpolate = float* (__thiscall*)(void*, float*, float);
        reinterpret_cast<Interpolate>(Va(0x752A20))(Ptr(x + 0x50), out, 0.1f);
        RestoreCanonical();
        interpolated_heading = Rd<int16_t>(reinterpret_cast<U>(out) + 0x12);
        volatile float angle = static_cast<float>(NormalizeUnit(interpolated_heading)) * RdF(0x1325C60);
        volatile float c = 0.0f, s = 0.0f;
        __asm {
            fld dword ptr [angle]
            fsincos
            fstp dword ptr [c]
            fstp dword ptr [s]
        }
        const float values[16] = {c, 0.0f, s, out[0], 0.0f, 1.0f, 0.0f, out[1], -s, 0.0f, c, out[2], 0.0f, 0.0f, 0.0f, 1.0f};
        memcpy(m, values, sizeof(m));
    } else {
        memcpy(m, Ptr(desired + 0x1C), sizeof(m));
    }
    InvertOrKeep(m, inverse);
    const float a = Rd<float>(item + 0x28), b = Rd<float>(item + 0x38), c = Rd<float>(item + 0x48);
    const float z = a * inverse[8] + b * inverse[9] + c * inverse[10] + inverse[11];
    Wr<float>(item + 0xE8, a * inverse[0] + b * inverse[1] + c * inverse[2] + inverse[3]);
    Wr<float>(item + 0xEC, a * inverse[4] + b * inverse[5] + c * inverse[6] + inverse[7]);
    Wr<float>(item + 0xF0, z);
    Wr<int16_t>(item + 0xF4, Rd<int16_t>(Va(0x150BD18)));
    const U control = Rd<U>(x + 0x18);
    if (control) {
        if (Rd<uint8_t>(x + 0x10) == 0) {
            const int self = AngleUnits(Rd<float>(item + 0x24), Rd<float>(item + 0x44));
            const int other = desired ? AngleUnits(Rd<float>(desired + 0x24), Rd<float>(desired + 0x44))
                                      : static_cast<int>(interpolated_heading);
            const int16_t difference = static_cast<int16_t>(self - other);
            using Steer = void (__thiscall*)(void*, float);
            reinterpret_cast<Steer>(Va(0x10F2640))(Ptr(control),
                static_cast<float>(NormalizeUnit(difference)) * RdF(0x1325C60));
            RestoreCanonical();
        } else {
            Wr<U>(x + 0x18, 0);
        }
    }
    Wr<U>(x + 0x14, 0);
    using Link = void (__thiscall*)(void*, void*);
    reinterpret_cast<Link>(Va(0x7C8480))(Ptr(item), Ptr(desired));
    RestoreCanonical();
}


struct SnapshotTargets {
    U parent = 0, related = 0, current = 0, desired = 0;
    const Inputs* current_inputs = nullptr;
    const Inputs* desired_inputs = nullptr;
};

bool CurrentRegistration(U context, U vector, U item, U x, U y, U slot);

bool ScalarIdentityMatches(U item, const Inputs& in) {
    return Rd<U>(Rd<U>(item) + 0x20) == in.scalar_target_20 &&
        Rd<U>(item + 8) == in.scalar_receiver_8;
}

bool PreparedIdentityMatches(const Job& job, U index, U record, U item, U x, U y, const Inputs& in) {
    return CurrentRegistration(job.context, job.registration, item, x, y, index) &&
        Rd<U>(y) == record && ScalarIdentityMatches(item, in);
}

float CapturedNativeScalar(U item, uint8_t flags) {
    float value;
    if (flags & 1u) {
        const U first_factor = flags & 2u ? 0x3F800000u : 0x3ECCCCCDu;
        const U second_factor = flags & 4u ? 0x3ECCCCCDu : 0x3F800000u;
        // Keep item+1B4 consumer-timed, with both native x87 rounding points and one float store.
        __asm {
            mov eax, item
            fld dword ptr [eax+1B4h]
            fmul dword ptr [first_factor]
            fmul dword ptr [second_factor]
            fstp value
        }
    } else {
        // The native false branch never reads item+1B4, including NaN/uninitialized values.
        __asm {
            fldz
            fstp value
        }
    }
    return value;
}

bool ProduceSnapshot(U item, U x, U y, float time, const Inputs& in,
                     const kntwr_battle::BattlePresentationPose& pose, const SnapshotTargets& targets,
                     const Job& job, U index, U record) {
    float quat[4];
    const U prefix = Orientation(Rd<U>(y + 0xC), in, quat);
    const float vx = in.velocity_x, vz = in.velocity_z;
    const float speed = _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(vz * vz + vx * vx)));
    const int velocity_heading = AngleUnits(vx, vz);
    const bool active_event = in.flag_a0 != 0 && pose.active != 0;
    const bool event = active_event && time > in.event_time_1e4;
    float fade = 0.0f;
    if (in.event_time_1e4 > 0.0f && RdF(0x1325DB4) > time && Rd<float>(Va(0x150CA20) + 0x5C) > 0.0f) {
        const float duration = Rd<float>(Va(0x150CA20) + 0x5C);
        float f = RdF(0x1318048) - (time - in.event_time_1e4) / duration;
        f = !(f < 0.0f) ? _mm_cvtss_f32(_mm_min_ss(_mm_set_ss(f), _mm_set_ss(RdF(0x1318048)))) : 0.0f;
        fade = f;
    }
    // Category 0x18 heading-interpolation guard (Y+4 previous category, +8 delta, +0xA heading).
    bool interpolation = true;
    const U category = in.category_1b8;
    const uint16_t heading = pose.heading;
    if (category == 0x18) {
        const int16_t delta = static_cast<int16_t>(heading - Rd<uint16_t>(y + 0xA));
        if (Rd<U>(y + 4) != category) {
            interpolation = false;
            Wr<int16_t>(y + 8, delta);
        } else {
            const uint16_t magnitude = static_cast<uint16_t>(delta < 0 ? -delta : delta);
            const int absolute = magnitude == 0x8000 ? 0x8000 : static_cast<int>(static_cast<int16_t>(magnitude));
            const int threshold = NormalizeUnit(Rd<int16_t>(Va(0x150BD18)));
            if (absolute > threshold) {
                const int signed_delta = NormalizeUnit(delta);
                const int previous = NormalizeUnit(Rd<int16_t>(y + 8));
                if ((signed_delta > threshold) != (previous > threshold)) {
                    interpolation = false;
                    Wr<int16_t>(y + 8, delta);
                }
            }
        }
    }
    Wr<U>(y + 4, category);
    Wr<uint16_t>(y + 0xA, heading);

    uint8_t parent_flag = 0;
    const U parent_item = targets.parent;
    if (parent_item) {
            using ParentPose = float* (__thiscall*)(void*, float*);
            float scratch[3];
            const float* result = reinterpret_cast<ParentPose>(Rd<U>(Rd<U>(parent_item) + 8))(Ptr(parent_item), scratch);
            RestoreCanonical();
            if (!PreparedIdentityMatches(job, index, record, item, x, y, in)) return false;
            memcpy(Ptr(y + 0x10), result, 8);
            Wr<U>(y + 0x18, Rd<U>(reinterpret_cast<U>(result) + 8));
            parent_flag = Rd<U>(Rd<U>(item + 0xD4) + 0x1C) != 0xF;
    }

    // X slot.
    {
        const U counter = Rd<U>(x + 0x5C);
        Wr<U>(x + 0x5C, counter + 1);
        const U slot = x + 0x60 + (counter & 1) * 0x24;
        Wr<float>(slot + 0x00, pose.position[0]);
        Wr<float>(slot + 0x04, pose.position[1]);
        Wr<float>(slot + 0x08, pose.position[2]);
        Wr<float>(slot + 0x0C, fade);
        Wr<uint8_t>(slot + 0x10, interpolation);
        Wr<uint16_t>(slot + 0x12, heading);
        Wr<U>(slot + 0x14, category);
        Wr<U>(slot + 0x18, in.parameter_1bc);
        Wr<uint8_t>(slot + 0x1C, event);
        Wr<U>(slot + 0x20, in.parameter_1c4);
    }
    // Y slot.
    const U y_counter = Rd<U>(y + 0x28);
    {
        Wr<U>(y + 0x28, y_counter + 1);
        const U slot = y + 0x2C + (y_counter & 1) * 0x68;
        Wr<float>(slot + 0x00, in.scalar_14c);
        Wr<float>(slot + 0x04, in.scalar_150);
        Wr<float>(slot + 0x08, speed);
        Wr<float>(slot + 0x0C, in.velocity_y);
        Wr<uint16_t>(slot + 0x10, static_cast<uint16_t>(velocity_heading));
        memcpy(Ptr(slot + 0x14), quat, 16);
        Wr<float>(slot + 0x24, in.scalar_144);
        // Re-read the actual selector at the original callback point, not before ParentPose.
        const U scalar_target = Rd<U>(Rd<U>(item) + 0x20);
        if (scalar_target != in.scalar_target_20 || Rd<U>(item + 8) != in.scalar_receiver_8)
            return false; // already wrote this item: never convert this into a late-publication miss
        float item_scalar;
        if (scalar_target == Va(0x793770u)) {
            item_scalar = CapturedNativeScalar(item, in.scalar_flags);
            RestoreCanonical();
        } else {
            using ItemScalar = float (__thiscall*)(void*);
            item_scalar = reinterpret_cast<ItemScalar>(scalar_target)(Ptr(item));
            RestoreCanonical();
            if (!PreparedIdentityMatches(job, index, record, item, x, y, in)) return false;
        }
        Wr<float>(slot + 0x28, item_scalar);
        memcpy(Ptr(slot + 0x2C), Ptr(y + 0x10), 8);
        Wr<U>(slot + 0x34, Rd<U>(y + 0x18));
        Wr<U>(slot + 0x38, in.parameter_1c8);
        Wr<U>(slot + 0x3C, in.parameter_1cc);
        Wr<float>(slot + 0x40, in.scalar_148);
        Wr<U>(slot + 0x44, in.parameter_1c0);
        Wr<uint16_t>(slot + 0x48, Rd<uint16_t>(y + 8));
        Wr<float>(slot + 0x4C, in.scalar_154);
        Wr<uint8_t>(slot + 0x50, parent_flag);
        Wr<U>(slot + 0x54, in.motion_98);
        Wr<U>(slot + 0x58, prefix);
        Wr<U>(slot + 0x5C, in.normal_frame_token);
        Wr<uint8_t>(slot + 0x60, in.flag_a1);
        Wr<float>(slot + 0x64, in.time_1e0);
    }
    if (in.reset_history) { // 0x8175B0: both buffers of this item continue from the new sample
        const U x_counter = Rd<U>(x + 0x5C);
        memcpy(Ptr(x + 0x60 + (x_counter & 1) * 0x24), Ptr(x + 0x60 + ((x_counter - 1) & 1) * 0x24), 0x24);
        const U y_next = Rd<U>(y + 0x28);
        memcpy(Ptr(y + 0x2C + (y_next & 1) * 0x68), Ptr(y + 0x2C + ((y_next - 1) & 1) * 0x68), 0x68);
    }
    if (in.attachment_valid) {
        const U counter = Rd<U>(item + 0x6C);
        const U slot = item + 0x70 + (counter & 1) * 0x1C;
        memcpy(Ptr(slot), in.attachment_position, 12);
        Wr<U>(slot + 0xC, in.attachment_heading);
        memcpy(Ptr(slot + 0x10), in.attachment_vector, 12);
        Wr<U>(item + 0x6C, counter + 1);
    }

    // Relationship tail: the retained link, the desired parent and the real render-link update.
    const U context = Rd<U>(x + 0xBC);
    const U related = targets.related;
    using Link = void (__thiscall*)(void*, void*);
    if (context && Rd<uint8_t>(context + 0x228) != 0) {
        Wr<U>(item + 0xF8, related);
        U current = Rd<U>(x + 0xCC);
        const U desired = Rd<U>(item + 0xF8);
        if (desired != current) {
            reinterpret_cast<Link>(Va(0x7C8480))(Ptr(item), Ptr(desired));
            RestoreCanonical();
            current = Rd<U>(x + 0xCC);
            Wr<U>(x + 0x18, 0);
            Wr<U>(x + 0x14, 0);
        }
        Wr<U>(item + 0xF8, current);
        return true;
    }
    const U desired = Rd<U>(item + 0xF8);
    if (desired != Rd<U>(x + 0xCC)) RelinkItem(item, x, desired);
    Wr<U>(item + 0xF8, 0);
    const U current = Rd<U>(x + 0xCC);
    if (current) {
        const Inputs* linked_inputs = current == targets.current ? targets.current_inputs :
                                     current == targets.desired ? targets.desired_inputs : nullptr;
        if (!linked_inputs) return false;
        if (in.flag_ec == 0 && linked_inputs->flag_ec == 0) { Wr<U>(item + 0xF8, current); return true; }
    }
    Wr<U>(item + 0xF8, related);
    return true;
}

// The native renderer publishes an item into ctx+0x1C[slot] only after its constructor seeded the X/Y
// slots with the real pose. A completed generation therefore captures exactly the items published when
// it was taken; an item published later (birth, rebind) has no captured tuple yet. Such an item is
// DEFERRED: no X/Y/attachment/link write happens, so the constructor's real native outputs stand
// until a later generation captures it. This is source-proved late publication, not a zero/inactive
// fallback and not a stock-body run. The tuple is (slot, item, agent record, X, Y) and must also still be
// the native registration now.
bool CurrentRegistration(U context, U vector, U item, U x, U y, U slot) {
    return slot < Rd<U>(context + 0x18) &&
        Rd<U>(vector + slot * 4) == item &&
        Rd<U>(context + 0x28C) + slot * 0xF0 == x &&
        Rd<U>(context + 0x290) + slot * 0xFC == y &&
        Rd<U>(item + 0x14) == x && Rd<U>(item + 0x18) == y;
}

// Resolve a captured SIM relation only when the completed tuple is STILL registered. A serial alone
// can name a replacement item after slot reuse. Return the validated item itself, so the producer does
// not resolve the serial a second time after it has started writing native history.
bool CapturedTarget(const View& view, U context, U vector, U slot, const void* record, U& target) {
    target = 0;
    if (!record) return true;
    const U item = slot < Rd<U>(context + 0x18) ? Rd<U>(vector + slot * 4) : 0;
    // A simulation relation need not have a renderer at all. Stock skips an empty slot indefinitely;
    // only a change between the completed and current registrations is a deferrable publication gap.
    if (!view.HasPublishedSlot(slot) && !item) return true;
    if (!item || !view.FindPublished(slot, record, item)) return false;
    const U x = Rd<U>(context + 0x28C) + slot * 0xF0;
    const U y = Rd<U>(context + 0x290) + slot * 0xFC;
    if (!CurrentRegistration(context, vector, item, x, y, slot) ||
        Rd<U>(y) != reinterpret_cast<U>(record)) return false;
    target = item;
    return true;
}

bool ExistingTarget(const View& view, U context, U vector, U item, const Inputs*& inputs) {
    inputs = nullptr;
    if (!item) return true;
    const U x_base = Rd<U>(context + 0x28C);
    const U x = Rd<U>(item + 0x14);
    if (x < x_base || (x - x_base) % 0xF0u) return false;
    const U slot = (x - x_base) / 0xF0u;
    if (slot >= Rd<U>(context + 0x18)) return false;
    const U y = Rd<U>(context + 0x290) + slot * 0xFCu;
    const U agent = Rd<U>(y);
    if (!agent || Rd<U>(item + 8) != agent) return false;
    U registered = 0;
    if (!CapturedTarget(view, context, vector, slot, Ptr(agent), registered) || registered != item) return false;
    const Pose* pose = view.FindPublished(slot, Ptr(agent), item);
    inputs = pose ? view.Inputs(pose) : nullptr;
    return inputs != nullptr;
}

// Validate every SIM target used by the producer before its first write. In normal mode the final
// retained parent also supplies captured flag_ec. Fast mode never reads old-link SIM inputs: its real
// native 7C8480 call only clears/sets render-owned E8 flags, so an old render link must not block unlink.
bool ResolveTargets(const View& view, U context, U vector, U item, U x,
                    const Inputs& in, SnapshotTargets& targets) {
    if (!CapturedTarget(view, context, vector, in.parent_serial, in.parent_record, targets.parent) ||
        (in.relation_eligible &&
         !CapturedTarget(view, context, vector, in.relation_serial, in.relation_record, targets.related))) return false;
    const U link_context = Rd<U>(x + 0xBC);
    if (link_context && Rd<uint8_t>(link_context + 0x228) != 0) return true;
    targets.current = Rd<U>(x + 0xCC);
    targets.desired = Rd<U>(item + 0xF8);
    if (targets.desired != targets.current)
        return ExistingTarget(view, context, vector, targets.desired, targets.desired_inputs);
    return ExistingTarget(view, context, vector, targets.current, targets.current_inputs);
}

// One consumer of the published generation: a worker reads only const compact rows, runs the
// source-equivalent producer on its own item/X/Y records, and never reads simulation records live.
// Items are counted in WItems when visited and in WPrepared when produced; the difference is the
// number deferred as not yet published.
void __fastcall PreparedChunk(void* opaque, uint32_t chunk) {
    PreparedFp fp;
    const Job& job = *static_cast<const Job*>(opaque);
    const uint32_t start = chunk * kChunkItems;
    uint32_t count = job.count - start;
    if (count > kChunkItems) count = kChunkItems;
    uint32_t called = 0, produced = 0;
    for (uint32_t offset = 0; offset < count; ++offset) {
        const uint32_t index = job.begin + start + offset;
        const uint32_t item = Read32(reinterpret_cast<uintptr_t>(job.items) + index * 4u);
        if (!item) { job.view->NoteProduced(index); continue; } // empty slot: drop any stale miss record
        ++called;
        const uintptr_t x = job.xBase + index * 0xF0u;
        const uintptr_t y = job.yBase + index * 0xFCu;
        const uint32_t agent = Read32(y);
        const Pose* pose = nullptr;
        if (agent)
            pose = job.view->FindPublished(index, reinterpret_cast<const void*>(agent), item);
        const Inputs* inputs = pose ? job.view->Inputs(pose) : nullptr;
        SnapshotTargets targets;
        if (!inputs || !CurrentRegistration(job.context, job.registration, item, static_cast<U>(x), static_cast<U>(y), index) ||
            !ScalarIdentityMatches(item, *inputs) ||
            !ResolveTargets(*job.view, job.context, job.registration, item, static_cast<U>(x), *inputs, targets)) {
            // Late publication is captured by the next generation; a slot still deferred two model
            // ticks later is not late publication and must not stay frozen behind a shared counter.
            if (!job.view->NoteDeferred(index, item)) {
                _InterlockedExchange(&g_failed, 1);
                break;
            }
            continue;
        }
        float time;
        memcpy(&time, &job.bits, sizeof(time));
        const bool produced_item = ProduceSnapshot(item, static_cast<U>(x), static_cast<U>(y),
                                                   time, *inputs, *pose, targets, job, index, agent);
        PreparedFp::Canonical();
        if (!produced_item) {
            _InterlockedExchange(&g_failed, 1);
            break;
        }
        job.view->NoteProduced(index);
        ++produced;
    }
    AddWord(WItems, called);
    AddWord(WPrepared, produced);
    AddWord(WChunks, 1);
}

struct InflightGuard {
    bool held = false;
    ~InflightGuard() { if (held) _InterlockedDecrement(&g_admissions); }
};

struct PresentationRead {
    const Presentation* presentation;
    const View* view;
    ~PresentationRead() { Release(); }
    void Release() {
        if (view) presentation->ReleaseRead(view);
        view = nullptr;
    }
};

const Presentation* EnterPrepared(InflightGuard& guard) {
    LONG before = _InterlockedCompareExchange(&g_admissions, 0, 0);
    for (;;) {
        if (before & kAdmissionsClosed) return nullptr;
        if ((before & kAdmissionCount) == kAdmissionCount) FailClosed();
        const LONG prior = _InterlockedCompareExchange(&g_admissions, before + 1, before);
        if (prior == before) break;
        before = prior;
    }
    guard.held = true;
    return static_cast<const Presentation*>(g_presentation);
}

void CloseAdmissions() {
    _InterlockedOr(&g_admissions, kAdmissionsClosed);
    while (_InterlockedCompareExchange(&g_admissions, 0, 0) & kAdmissionCount) SwitchToThread();
}

bool AuthenticateRange(const AuthRange& range, uint32_t source) {
    uint8_t copy[kMaxAuthBytes];
    if (range.bytes > sizeof(copy)) return false;
    __try {
        memcpy(copy, reinterpret_cast<const void*>(static_cast<uintptr_t>(source)), range.bytes);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    for (uint32_t i = 0; i != range.sites; ++i) {
        if (range.offsets[i] + 4u > range.bytes) return false;
        uint32_t operand;
        memcpy(&operand, copy + range.offsets[i], sizeof(operand));
        operand -= g_delta;
        memcpy(copy + range.offsets[i], &operand, sizeof(operand));
    }
    uint64_t hash = 0xCBF29CE484222325ull;
    for (uint32_t i = 0; i != range.bytes; ++i) {
        hash ^= copy[i];
        hash *= 0x100000001B3ull;
    }
    return hash == range.digest;
}

bool CaptureSeam(uint32_t body) {
    uint32_t address;
    __try {
        memcpy(&address, reinterpret_cast<const void*>(static_cast<uintptr_t>(body + kBodyVectorDisp)), sizeof(address));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    // The relocated absolute operand must agree with the binding's image delta.
    if (address != Va(0x1453780u)) return false;
    for (uint32_t i = 0; i != 8; ++i)
        if (!AuthenticateRange(kAuthRanges[i], i == 0 ? body : Va(kAuthRanges[i].va))) return false;
    g_seamVector = address;
    return true;
}

void __fastcall ChunkEntry(void* opaque, uint32_t chunk) {
    const Job& job = *static_cast<const Job*>(opaque);
    const uint32_t start = chunk * kChunkItems;
    uint32_t count = job.count - start;
    if (count > kChunkItems) count = kChunkItems;
    uint32_t called = 0;
    for (uint32_t offset = 0; offset < count; ++offset) {
        const uint32_t index = job.begin + start + offset;
        const uint32_t item = Read32(reinterpret_cast<uintptr_t>(job.items) + index * 4u);
        if (!item) continue;
        BodyForward(reinterpret_cast<void*>(item), nullptr,
            reinterpret_cast<void*>(job.xBase + index * 0xF0u),
            reinterpret_cast<void*>(job.yBase + index * 0xFCu), job.bits);
        ++called;
    }
    AddWord(WItems, called);
    AddWord(WChunks, 1);
}

uint32_t __fastcall ExecuteHost(void* task, void*) {
    InflightGuard guard;
    const Presentation* presentation = EnterPrepared(guard);
    if (!guard.held || !task) {
        if (guard.held && presentation) FailClosed();
        AddWord(WOriginalCalls, 1);
        return 0;
    }
    PresentationRead read{presentation, presentation ? presentation->AcquireRead() : nullptr};
    kntwr_native_view::Lease native_lease;
    const uintptr_t self = reinterpret_cast<uintptr_t>(task);
    // This TBB-owned task field is an opaque context VALUE. Nothing it names is read until Acquire.
    const uint32_t task_context = Read32(self + 0x14u);
    if (presentation) {
        const kntwr_native_view::Result source = read.view
            ? presentation->AcquireNativeRead(task_context, native_lease)
            : presentation->ClassifyUnpublishedNative(task_context);
        if (source == kntwr_native_view::Result::Foreign) {
            // Authoritatively another system: preserve its native caller's ownership unchanged.
            AddWord(WOriginalCalls, 1);
            return 0;
        }
        if (source == kntwr_native_view::Result::Retired ||
            source == kntwr_native_view::Result::Empty) return 1;
        if (source != kntwr_native_view::Result::Live || !read.view) {
            native_lease.Release();
            read.Release();
            FailClosed();
        }
        // An old completed bank cannot index a replacement context, even with reused addresses.
        // Await its real producer publication without touching headers, maps, X/Y or miss ledgers.
        if (!read.view->MatchesNativeLease(native_lease)) return 1;
    }
    const uint32_t end = Read32(self + 4u);
    const uint32_t begin = Read32(self + 8u);
    if (end <= begin) {
        if (presentation) return 1;
        AddWord(WOriginalCalls, 1);
        return 0;
    }
    const uint32_t itemOwner = Read32(self + 0x10u);
    const uint32_t context = presentation ? native_lease.Get().context : task_context;
    if (!itemOwner || !task_context || !context) {
        if (presentation) {
            native_lease.Release();
            read.Release();
            FailClosed();
        }
        AddWord(WOriginalCalls, 1);
        return 0;
    }
    Job job = {};
    job.context = context;
    if (presentation) {
        // FIRST native resource reads: both the owned bank and exact native incarnation are leased.
        job.registration = Read32(context + 0x1Cu);
        job.items = reinterpret_cast<const uint8_t*>(job.registration);
        if (end > Read32(context + 0x18u)) {
            native_lease.Release();
            read.Release();
            FailClosed();
        }
    } else {
        job.items = reinterpret_cast<const uint8_t*>(Read32(itemOwner + 0xCu));
    }
    job.xBase = Read32(context + 0x28Cu);
    job.yBase = Read32(context + 0x290u);
    job.bits = Read32(self + 0x18u);
    job.begin = begin;
    job.count = end - begin;
    job.view = read.view;
    if (!job.items || !job.xBase || !job.yBase) {
        if (presentation) {
            native_lease.Release();
            read.Release();
            FailClosed();
        }
        AddWord(WOriginalCalls, 1);
        return 0;
    }
    using ChunkFn = void(__fastcall*)(void*, uint32_t);
    const ChunkFn chunkFn = presentation ? &PreparedChunk : &ChunkEntry;
    const uint32_t chunks = job.count / kChunkItems + ((job.count % kChunkItems) != 0u);
    LARGE_INTEGER started, ended;
    QueryPerformanceCounter(&started);
    if (g_binding.dispatch && g_binding.pool) {
        const uint32_t inlineBefore = g_binding.pool->st_inline;
        AddWord(WDispatches, 1);
        g_binding.dispatch(reinterpret_cast<uint32_t>(g_binding.pool),
            static_cast<uint32_t>(reinterpret_cast<uintptr_t>(chunkFn)), chunks, &job);
        if (g_binding.pool->st_inline != inlineBefore) AddWord(WInlineFallbacks, 1);
    } else {
        AddWord(WInlineFallbacks, 1);
        for (uint32_t chunk = 0; chunk < chunks; ++chunk) chunkFn(&job, chunk);
    }
    // Both leases span the ACTUAL pool dispatch barrier, not just preparation or queue submission.
    native_lease.Release();
    read.Release();
    if (presentation && g_failed) FailClosed();
    QueryPerformanceCounter(&ended);
    const uint64_t elapsed = static_cast<uint64_t>(ended.QuadPart - started.QuadPart);
    const uint64_t micros = Microseconds(elapsed);
    AddWall(micros);
    MaxWord(WWallMax, static_cast<uint32_t>(micros > 0xFFFFFFFFull ? 0xFFFFFFFFull : micros));
    return 1;
}

} // namespace

bool Start(const Binding& binding) {
    if (g_active || (!binding.dispatch && binding.pool)) return false;
    const uint32_t original = binding.original ? binding.original : binding.delta + kExecuteVa;
    const uint32_t body = binding.body ? binding.body : binding.delta + kBodyVa;
    if (!original || !body) return false;
    Stop();
    g_original = original;
    g_body = body;
    g_delta = binding.delta;
    g_acos = binding.delta + 0x128448Cu;
    g_binding = binding;
    for (uint32_t i = 0; i < kWords; ++i) _InterlockedExchange(g_words + i, 0);
    _InterlockedExchange(&g_failed, 0);
    _InterlockedExchange(&g_reported, 0);
    _InterlockedExchange(&g_preparedSeen, 0);
    for (LONGLONG current = g_wallTotal; _InterlockedCompareExchange64(&g_wallTotal, 0, current) != current; current = g_wallTotal) {}
    LARGE_INTEGER frequency;
    g_qpcFrequency = QueryPerformanceFrequency(&frequency) ? frequency.QuadPart : 0;
    AddWord(WInstalls, 1);
    _InterlockedExchange(&g_active, 1);
    _InterlockedExchange(&g_admissions, 0);
    return true;
}

bool BindBattlePresentation(const kntwr_battle::BattlePresentation* presentation,
                            Failure failure, void* context) {
    if (!presentation) {
        CloseAdmissions();
        _InterlockedExchangePointer(&g_presentation, nullptr);
        g_failure = nullptr;
        g_failureContext = nullptr;
        return true;
    }
    if (!g_active || !failure || g_presentation || !CaptureSeam(g_body)) return false;
    CloseAdmissions();
    g_failure = failure;
    g_failureContext = context;
    _InterlockedExchange(&g_failed, 0);
    _InterlockedExchange(&g_reported, 0);
    _InterlockedExchange(&g_preparedSeen, 1);
    _InterlockedExchangePointer(&g_presentation, const_cast<kntwr_battle::BattlePresentation*>(presentation));
    _InterlockedExchange(&g_admissions, 0);
    return true;
}

void Stop() {
    _InterlockedExchange(&g_active, 0);
    BindBattlePresentation(nullptr, nullptr, nullptr);
    g_binding = {};
}

void Snapshot(volatile uint32_t* out) {
    if (!out) return;
    for (uint32_t i = 0; i < kWords; ++i) out[i] = ReadWord(i);
    const uint64_t total = static_cast<uint64_t>(_InterlockedCompareExchange64(&g_wallTotal, 0, 0));
    out[WVersion] = g_preparedSeen ? 2u : 1u;
    out[WWallLo] = static_cast<uint32_t>(total);
    out[WWallHi] = static_cast<uint32_t>(total >> 32);
    out[WChunkItems] = kChunkItems;
    out[WActive] = static_cast<uint32_t>(g_active != 0);
    out[WBodyVa] = kBodyVa;
    out[WExecuteVa] = kExecuteVa;
    out[WSlotVa] = kExecuteSlot;
    out[WPrepared] = ReadWord(WPrepared);
}

__declspec(naked) void ExecuteGate() {
    __asm {
        push ecx
        call ExecuteHost
        test eax, eax
        pop ecx
        jz original
        xor eax, eax
        ret
    original:
        mov eax, g_original
        jmp eax
    }
}

} // namespace kntwr_snapshot_workers
