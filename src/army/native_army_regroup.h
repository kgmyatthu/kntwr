#pragma once
#include <stdint.h>
#include <string.h>
#include <xmmintrin.h>

namespace kntwr_army_regroup {
using U = uint32_t;
using B = unsigned char;
constexpr U kWords = 4;
void Bind(U imageDelta, U* bindings, bool (*ownerEpoch)());
void Configure(U clone);
void Reset();
void Stop();
void Snapshot(volatile U* words);
U StorageBytes();

struct Record { const B* member; U oldOrdinal; };
struct Component { U unused, capacity, count; Record* data; U formation, score; float limit; };
static_assert(sizeof(Record) == 8 && sizeof(Component) == 28, "native Win32 layout");

struct Slot {
    struct Member { const B* address; float x, z; U frame; bool built; } member;
    struct Cursor { U index, next; } survivor;
    U accepted;
    bool seen;
};
constexpr U kMaxWidth = 46340; // width * width * 2 fits in the native matrix bit count
struct Scratch { Slot* slots; U capacity; };

struct Invocation {
    Scratch& scratch;
    const U delta;
    const void* unit;
    bool enabled;
    U completed = 0, refused = 0, remaining = 0, stride = 0;
    const void* matrix = nullptr;
    Record* pending = nullptr;

    template<class T> static T Read(const B* p, U offset) {
        T result; memcpy(&result, p + offset, sizeof result); return result;
    }
    template<class T> T& Global(U va) const { return *reinterpret_cast<T*>(va + delta); }

    bool Capture(U i, const B* p) {
        Slot* s = scratch.slots;
        const U id = Read<U>(p, 0x1F4);
        if (id >= stride || s[id].seen) return false;
        s[id].seen = true;
        s[i].member = {p, Read<float>(p, 0x48), Read<float>(p, 0x50), 0, false};
        return true;
    }

    bool Describe(Slot::Member& m) const {
        if (m.built) return true;
        const bool cached = m.address[0xB4] == 1;
        if (!cached && (Read<U>(m.address, 0x18) || Read<U>(m.address, 0x10))) return false;
        // 659480 either copies +4F8 or takes 5473B0(mode 3), with both surface
        // arguments null. 7EAD80 then leaves +C/+10 null without dispatch.
        U out[5];
        using Build = U* (__thiscall*)(const B*, U*);
        if (reinterpret_cast<Build>(delta + 0x659480)(m.address, out) != out ||
            (!cached && (out[3] || out[4]))) return false;
        m.frame = out[3];
        m.built = true;
        return true;
    }

    // 57AFA0 reads unit+144/+140, 572510 copies owned vectors and 5722F0
    // copies the seed. Scoring (54B930) starts only after the last component.
    // Thus only successful components within this certified window may carry
    // the ID proof and aligned survivor poses. No prior positive edge can
    // connect two survivors: its candidate would already have been removed.
    bool Plan(U n, float limit, U& left) {
        Slot* s = scratch.slots;
        s[0].accepted = n;
        U accepted = 1;
        left = n;
        bool first = true;
        while (left) {
            const U before = accepted, count = left;
            left = 0;
            for (U k = 0; k < count; ++k) {
                const auto c = first ? Slot::Cursor{k, 0} : s[k].survivor;
                if (!completed && first) {
                    if (!Capture(k, pending[k].member)) return false;
                    if (!k && !Capture(n, pending[n].member)) return false;
                }
                auto& a = s[c.index].member;
                U j = c.next;
                for (; j < accepted; ++j) {
                    auto& b = s[s[j].accepted].member;
                    const __m128 x = _mm_sub_ss(_mm_set_ss(a.x), _mm_set_ss(b.x));
                    const __m128 z = _mm_sub_ss(_mm_set_ss(a.z), _mm_set_ss(b.z));
                    const __m128 d = _mm_add_ss(_mm_mul_ss(x, x), _mm_mul_ss(z, z));
                    if (!_mm_comigt_ss(_mm_set_ss(limit), d)) continue;
                    if (!Describe(a) || !Describe(b) || a.frame != b.frame) return false;
                    break;
                }
                if (j == accepted) s[left++].survivor = {c.index, accepted};
                else s[accepted++].accepted = c.index;
            }
            if (accepted == before) break;
            first = false;
        }
        return true;
    }

    // Called once per seed, never on the 57B4C0 repeat edge. Caller preserves
    // the register frame and FP state across a declined plan. Only EDX is live
    // and changed at 57B75B; ESI/EDI/EBX and all live stack locals stay put.
    bool Try(Component* group, Record* data, U& edx, const void* bits, const U* esp) {
        if (!enabled) return false;
        const U n = edx, width = esp[0x38 / 4];
        U& count = Global<U>(0x14A3E68);
        if (esp[0x14 / 4] != reinterpret_cast<U>(unit) ||
            n != count || data != Global<Record*>(0x14A3E6C) || !data || !bits ||
            esp[0x30 / 4] != reinterpret_cast<U>(bits) || esp[0x20 / 4] != reinterpret_cast<U>(group) ||
            Global<U>(0x14A3E54) != completed + 1 || group != Global<Component*>(0x14A3E58) + completed ||
            group->count != 1 || !group->data || !group->capacity ||
            !width || width > scratch.capacity || n >= width ||
            esp[0x2C / 4] != width * width * 2 || memcmp(group->data, data + n, sizeof(Record))) return false;
        if (completed) {
            if (width != stride || bits != matrix || data != pending || n + 1 != remaining) return false;
        } else {
            stride = width; matrix = bits; pending = data;
            for (U i = 0; i < width; ++i) scratch.slots[i].seen = false;
        }
        U left = 0;
        if (n && !Plan(n, group->limit, left)) return false;
        if (!enabled) return false;

        // Point of no return. Source records are still in the unchanged pending
        // buffer; never retain group->data across native vector growth.
        using Append = void (__thiscall*)(Component*, const Record*);
        Slot* s = scratch.slots;
        for (U i = 1; i <= n - left; ++i)
            reinterpret_cast<Append>(delta + 0x5722F0)(group, data + s[i].accepted);
        if (left != n) for (U i = 0; i < left; ++i) {
            const U from = s[i].survivor.index;
            if (i != from) { data[i] = data[from]; s[i].member = s[from].member; }
        }
        count = edx = remaining = left;
        ++completed;
        return true;
    }
};
} // namespace kntwr_army_regroup
