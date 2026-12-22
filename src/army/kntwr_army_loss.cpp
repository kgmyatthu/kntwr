#include "army/kntwr_army_loss.h"
#include "core/kntwr_entry_patch.h"
#include <memory>
#include <new>

namespace kntwr_army_loss {
namespace {
using U = uint32_t;
constexpr U kRva = kEntry - 0x400000u;
constexpr unsigned char kStock[] = {0x83,0xEC,0x0C,0x53,0x56,0x8B,0xF1,0x8B,0x5E,0x04};
volatile LONG g_site = 0, g_active = 0;
unsigned char g_patch[sizeof kStock];
kntwr_entry_patch::Guard g_gate;

struct Epoch {
    U model, manager, tick, phase, count, sides;
    bool operator==(const Epoch&) const = default;
};
Epoch g_epoch{};
std::unique_ptr<float[]> g_current;
U g_capacity = 0;
SRWLOCK g_lock = SRWLOCK_INIT;

template<class T = U> T Read(U address) {
    return *reinterpret_cast<const T*>(address);
}

bool BrokenOrRouting(U unit) {
    // 58451A tests grades independently of mode; 57EEA8 -> 55C780 gates routing.
    const U grade = Read(unit + 0xC28);
    if (grade == 6 || grade == 7) return true;
    const U mode = Read(unit + 0xC2C);
    if (mode != 2 && mode != 3) return false;
    const U model = Read(Read(unit + 0xC00) + 8);
    return Read<uint8_t>(Read(model + 0xB0) + 0x2704) != 0;
}

float Strength(U side) {
    // 539E80 order, using its cached scores without changing any shared weight.
    float total = 0;
    const U armies = Read(side + 0x24), armyCount = Read(side + 0x20);
    for (U i = 0; i < armyCount; ++i) {
        const U army = Read(armies + i * 4);
        const U units = Read(army + 0xF4), unitCount = Read(army + 0xF0);
        for (U j = 0; j < unitCount; ++j) {
            const U unit = Read(units + j * 4);
            if (BrokenOrRouting(unit)) continue;
            total += Read<float>(unit + 0xBE8);
            total += Read<float>(unit + 0xBEC);
        }
    }
    return total;
}

bool Evaluate(U controller) {
    const U model = Read(Read(controller) + 8), manager = Read(model + 0xB0);
    const U side = Read(Read(Read(controller + 4) + 0x1EC) + 0xD8);
    const U own = Read(side + 0x10), count = Read(manager + 0x84), sides = Read(manager + 0x88);
    const U phase = Read(manager + 0x14);
    const bool setup = phase <= 1; // 55AD60: native totals include the extra +108/+10C roster.
    if (setup) {
        g_epoch = {};
    } else {
        // Freeze all sides before the first morale effect, including on native fallback ticks.
        const Epoch now{model, manager, Read(model + 0x58), phase, count, sides};
        if (now != g_epoch) {
            g_epoch = now;
            if (count > g_capacity) {
                g_current.reset(new (std::nothrow) float[count]);
                g_capacity = g_current ? count : 0;
            }
            if (g_current) {
                for (U i = 0; i < count; ++i) g_current[i] = Strength(Read(sides + i * 4));
            }
        }
        // Never use a partial snapshot or retry a failed allocation mid-tick.
        if (!g_current || own >= count) return false;
    }
    const float initial = Read<float>(side + 0x60);
    const float current = setup ? Read<float>(side + 0x64) : g_current[own];
    if (initial != 0 && !(current / initial <= 0.20f)) return false;
    float opposing = 0;
    for (U i = 0; i < count; ++i) {
        if (i != own) opposing += setup ? Read<float>(Read(sides + i * 4) + 0x64) : g_current[i];
    }
    return opposing >= 3.0f * current;
}

bool __stdcall Check(U controller) {
    AcquireSRWLockExclusive(&g_lock);
    __try { return Evaluate(controller); }
    __finally { ReleaseSRWLockExclusive(&g_lock); }
}

// Stock thiscall: ECX = morale controller, AL = result. The caller can keep
// XMM3..7 live. The counter covers every excursion outside the guarded thunk.
__declspec(naked) void Predicate() {
    __asm {
        lock inc dword ptr [g_active]
        push ebp
        mov ebp, esp
        sub esp, 512
        and esp, -16
        fxsave [esp]
        cld
        push ecx
        call Check
        fxrstor [esp]
        mov esp, ebp
        pop ebp
        lock dec dword ptr [g_active]
        ret
        _emit 0xA5
        _emit 0x53
        _emit 0x20
        _emit 0xF0
    }
}

bool PrepareGate() {
    // Cover the windows before the increment and after the decrement through RET.
    U begin = reinterpret_cast<U>(&Predicate);
    const auto* p = reinterpret_cast<const unsigned char*>(begin);
    if (p[0] == 0xE9) {
        U displacement;
        memcpy(&displacement, p + 1, 4);
        begin += 5 + displacement;
        p = reinterpret_cast<const unsigned char*>(begin);
    }
    constexpr unsigned char tail[] = {0xC3,0xA5,0x53,0x20,0xF0};
    for (U i = 0; i < 192; ++i) {
        if (memcmp(p + i, tail, sizeof tail) != 0) continue;
        g_gate = {begin, begin + i + 1, &g_active};
        return true;
    }
    return false;
}

bool Matches(U site, const unsigned char* expected) {
    __try {
        return memcmp(reinterpret_cast<const void*>(site), expected, sizeof kStock) == 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

U Site() { return static_cast<U>(_InterlockedCompareExchange(&g_site, 0, 0)); }
} // namespace

void ResetSnapshot() {
    AcquireSRWLockExclusive(&g_lock);
    g_epoch = {};
    ReleaseSRWLockExclusive(&g_lock);
}

bool Installed() { return Site() != 0; }

bool MatchesInstalled(U imageBase) {
    const U site = Site();
    return imageBase && site && site == imageBase + kRva && Matches(site, g_patch);
}

bool Install(U imageBase) {
    if (!imageBase || Installed()) return false;
    const U site = imageBase + kRva;
    if (!Matches(site, kStock) || !PrepareGate()) return false;
    memcpy(g_patch, kStock, sizeof kStock);
    g_patch[0] = 0xE9;
    const U displacement = g_gate.begin - site - 5;
    memcpy(g_patch + 1, &displacement, 4);
    return kntwr_entry_patch::Swap8(site, kStock, g_patch, sizeof kStock, g_gate, [site] {
        _InterlockedExchange(&g_site, static_cast<LONG>(site));
    });
}

bool Remove() {
    const U site = Site();
    if (!site) return true;
    // The atomic swap covers eight bytes; authenticate the entire last instruction too.
    if (!Matches(site, g_patch) ||
        !kntwr_entry_patch::Swap8(site, g_patch, kStock, sizeof kStock, g_gate, [] {
            _InterlockedExchange(&g_site, 0);
        })) return false;
    // All helpers drained and peers resumed before freeing private storage.
    ResetSnapshot();
    g_current.reset();
    g_capacity = 0;
    return true;
}
} // namespace kntwr_army_loss
