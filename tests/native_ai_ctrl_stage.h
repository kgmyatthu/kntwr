#pragma once
#include <stdint.h>
#include <string.h>
// Private image only. Exercise 7492F0 through the real 749090, 7B1270, 7CDFC0 and
// 7CF3F0. Supply owned scratch and concrete planner objects, not replacement scorers.
namespace ctrl_stage {
using U = uint32_t;
using B = unsigned char;
static U A(const void* p) { return reinterpret_cast<U>(p); }
static void Put(B* p, U offset, U value) { memcpy(p + offset, &value, 4); }
constexpr U kNodes = 6, kUnits = 112;
struct Top { U first, score, second, runner; };
struct Choice { U winner, unit; Top top[kNodes]; };
struct Result { Choice choices[kUnits]; U count; };
static Top rows[8];
static Result* result;
static U nodes[kNodes], members[kNodes][kUnits], sizes[kNodes], units[kUnits];
static B node[kNodes][0x150], regions[kNodes][0x80], frames[kUnits][0x2800], unit[kUnits][0xC00];
static bool allocated, valid;
static U __fastcall Allocate(U, U, U n) {
    valid = valid && n == 8 && !allocated;
    allocated = true;
    return A(rows);
}
static void __fastcall Release(U, U, U array) {
    valid = valid && allocated && array == A(rows);
    allocated = false;
}
static U __fastcall Active(U, U) { return 1; }
static void __fastcall Refresh(U self, U) {
    const U k = (self - A(node)) / sizeof node[0];
    U n; memcpy(&n, node[k] + 0x28, 4);
    if (sizes[k] != n) {
        valid = valid && n == sizes[k] + 1 && n <= kUnits && result->count < kUnits;
        if (!valid) return;
        sizes[k] = n;
        auto& choice = result->choices[result->count++];
        choice.winner = self; choice.unit = members[k][n - 1];
        memcpy(choice.top, rows, sizeof choice.top);
        // Refresh can change demand and rectangle without moving its center.
        Put(node[k], 0x12C, n);
        if (n == 4) Put(regions[k], 0x2C, 0x42480000u);
    }
}
static void Float(B* p, U offset, float value) { memcpy(p + offset, &value, 4); }
static bool Run(U delta, U entry, U tick, U count, Result& out, bool nativeRefresh=false) {
    B planner[0xC0] = {}, owner[0x620] = {}, type[3][0x30] = {};
    static U refreshed[kNodes][kUnits];
    U vt[13] = {}, getter = 0x57E910 + delta, targets[kNodes];
    result = &out; out.count = 0; valid = true;
    vt[5] = vt[9] = reinterpret_cast<U>(&Active);
    vt[6] = 0x7B1270 + delta;
    vt[11] = vt[12] = reinterpret_cast<U>(&Refresh);
    if(nativeRefresh) vt[12]=0x7B5D80+delta;
    Put(planner, 0x74, count); Put(planner, 0x78, A(units));
    Put(planner, 0x98, kNodes); Put(planner, 0x9C, kNodes); Put(planner, 0xA0, A(nodes));
    Put(owner, 0x174, kNodes); Put(owner, 0x178, A(targets));
    memset(node, 0, sizeof node); memset(regions, 0, sizeof regions);
    for (U j = 0; j < kNodes; ++j) {
        nodes[j] = A(node[j]); targets[j] = A(regions[j]); sizes[j] = 0;
        Put(node[j], 0, A(vt)); Put(node[j], 0x24, count); Put(node[j], 0x2C, A(members[j]));
        Put(node[j], 0x30, A(owner)); Put(node[j], 0x138, 80 + j * 3); Put(node[j], 0x13C, j);
        Put(node[j], 0x140, j % 2); Put(node[j], 0x144, 3 + j);
        if(nativeRefresh) {
            Put(node[j],0xB0,count); Put(node[j],0xB8,A(refreshed[j]));
            Put(node[j],0x50,80+j*3);
        }
        Put(regions[j], 0x70, j);
        Float(regions[j], 8, 62.f * j); Float(regions[j], 0x20, 62.f * j);
        Float(regions[j], 0x34, 1.f); Float(regions[j], 0x40, 1.f);
    }
    Put(type[1], 0x20, 8); Put(type[2], 0x1C, 2); Put(type[2], 0x20, 4);
    for (U i = 0; i < count; ++i) {
        units[i] = A(unit[i]);
        Put(unit[i], 4, i % 19); Put(unit[i], 0x10, A(&getter)); Put(unit[i], 0x2C, A(type[i % 3]));
        Put(unit[i], 0xAA0, 1); Put(unit[i], 0x2CC, 1); Put(unit[i], 0xADC, A(frames[i]));
        Put(unit[i], 0xB2C, 0); unit[i][0xB41] = unit[i][0xB44] = 1;
        Float(frames[i], 0x6DC, float(i * 47 % 330) + (i % 3 ? 0.f : tick * 0.75f));
        Float(frames[i], 0x6E4, float(i * 7 % 50));
    }
    reinterpret_cast<void(__thiscall*)(void*, U)>(entry)(planner, 0);
    if(nativeRefresh) {
        // No observer in the refresh slot: compare each complete ordered
        // membership vector and the final top-two rows left by the engine.
        for(U k=0;k<kNodes;++k) {
            U n; memcpy(&n,node[k]+0x28,4);
            if(n>count-out.count) return false;
            for(U i=0;i<n;++i) {
                auto& choice=out.choices[out.count++];
                choice.winner=nodes[k]; choice.unit=members[k][i];
                memcpy(choice.top,rows,sizeof choice.top);
            }
        }
    }
    for (U i = 0; i < count; ++i) if (unit[i][0xB44]) valid = false;
    return valid && !allocated && out.count == count;
}
static bool Equal(const Result& a, const Result& b) {
    return a.count == b.count && !memcmp(a.choices, b.choices, a.count * sizeof(Choice));
}
}
